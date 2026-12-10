[CmdletBinding()]
param([string]$RepositoryRoot)
$ErrorActionPreference = 'Stop'
if (-not $RepositoryRoot) {
    $RepositoryRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
}
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Write-Host 'SKIP Windows package bootstrap'
    exit 0
}
if (Get-Module -ListAvailable -Name ActiveDirectory, GroupPolicy) {
    throw 'RSAT modules are installed on this test runner; a clean runner is required'
}
$module = Import-Module (Join-Path $RepositoryRoot 'ADEnvironment.psd1') -Force -PassThru -WarningAction SilentlyContinue
$expected = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'lib/Microsoft.ActiveDirectory.Management.dll'))
# List the parameter combinations from the directory collector, including scans without a search base.
$directoryRequests = [ordered]@{
    'Get-ADRootDSE' = @(
        @(),
        @('Properties')
    )
    'Get-ADDomain' = , @('Identity')
    'Get-ADForest' = , @()
    'Get-ADObject' = @(
        @('SearchBase', 'LDAPFilter', 'Properties'),
        @('Identity', 'Properties')
    )
    'Get-ADUser' = @(
        @('Filter', 'Properties', 'SearchBase'),
        @('Filter', 'Properties'),
        @('LDAPFilter', 'SearchBase', 'SearchScope', 'Properties', 'ResultPageSize', 'ResultSetSize')
    )
    'Get-ADComputer' = @(
        @('Filter', 'Properties', 'SearchBase'),
        @('Filter', 'Properties')
    )
    'Get-ADGroup' = @(
        @('Filter', 'Properties', 'SearchBase'),
        @('Filter', 'Properties')
    )
    'Get-ADTrust' = , @('Filter', 'Properties')
    'Get-ADDomainController' = , @('Filter')
    'Get-ADServiceAccount' = @(
        @('Filter', 'Properties', 'SearchBase'),
        @('Filter', 'Properties')
    )
    'Get-ADDefaultDomainPasswordPolicy' = , @('Identity')
    'Get-ADFineGrainedPasswordPolicy' = , @('Filter', 'Properties')
    'Get-ADOptionalFeature' = , @('Filter', 'Properties')
    'Get-ADUserResultantPasswordPolicy' = , @('Identity')
    'Get-ADOrganizationalUnit' = , @('Filter', 'SearchBase')
}
$packagedNames = @($directoryRequests.Keys) + @('Set-ADObject', 'Disable-ADAccount', 'Enable-ADAccount', 'Remove-ADObject')
$paths = & $module {
    param([string[]]$Names)

    foreach ($name in $Names) {
        $command = Get-Command $name -CommandType Cmdlet -ErrorAction Stop
        $command.Module.Path
    }
} $packagedNames
foreach ($path in $paths) {
    if ([IO.Path]::GetFullPath($path) -ne $expected) {
        throw "External AD dependency: $path"
    }
}
if (-not (Get-PSProvider ActiveDirectory -ErrorAction Stop)) {
    throw 'Bundled AD provider was not registered'
}
$driveCommand = Get-Command New-PSDrive `
    -ArgumentList @('ADAnalyzerMetadataProbe',
    'ActiveDirectory',
    'DC=example,DC=invalid') `
    -ErrorAction Stop
foreach ($parameter in @('Server', 'Credential', 'Root', 'Scope')) {
    if (-not $driveCommand.Parameters.ContainsKey($parameter)) {
        throw "Bundled AD drive is missing parameter: $parameter"
    }
}
Write-Host 'PASS bundled AD provider exposes drive server credential root and scope parameters without a live bind'
$localNames = @($directoryRequests.Keys) + 'New-ADUser'
foreach ($name in $localNames) {
    if (Get-Command $name -ListImported -ErrorAction SilentlyContinue) {
        throw "Private AD command was visible before the local import probe: $name"
    }
}
$localPaths = @(& {
        $provider = Import-Module -Name $expected -Scope Local -PassThru -ErrorAction Stop
        foreach ($name in $directoryRequests.Keys) {
            $command = $provider.ExportedCmdlets[$name]
            $visible = Get-Command $name -CommandType Cmdlet -ListImported -ErrorAction Stop
            if ($command -isnot [Management.Automation.CmdletInfo] -or
                [IO.Path]::GetFullPath($command.Module.Path) -ne $expected -or
                [IO.Path]::GetFullPath($visible.Module.Path) -ne $expected -or
                $command.ImplementingType -ne $visible.ImplementingType) {
                throw "Directory query did not resolve to the packaged cmdlet: $name"
            }

            foreach ($request in $directoryRequests[$name]) {
                $supplied = @('Server', 'ErrorAction') + $request
                $required = $supplied + 'Credential'
                $supported = $false
                foreach ($parameterSet in $visible.ParameterSets) {
                    $names = $parameterSet.Parameters.Name
                    $missing = @($required | Where-Object { $_ -notin $names })
                    $unbound = @($parameterSet.Parameters | Where-Object { $_.IsMandatory -and $_.Name -notin $supplied })
                    if ($missing.Count -eq 0 -and $unbound.Count -eq 0) {
                        $supported = $true
                        break
                    }
                }
                if (-not $supported) {
                    throw "Bundled cmdlet $name lacks a parameter set for $($required -join ', ') with optional credentials"
                }
            }
        }

        foreach ($name in @('Get-ADComputer', 'Get-ADGroup', 'Get-ADObject', 'Get-ADUser', 'New-ADUser')) {
            $command = Get-Command $name -CommandType Cmdlet -ListImported -ErrorAction Stop
            $required = if ($name -eq 'New-ADUser') {
                @('Name',
                    'SamAccountName',
                    'AccountPassword',
                    'Enabled',
                    'ChangePasswordAtLogon',
                    'Path',
                    'GivenName',
                    'Surname',
                    'DisplayName',
                    'Department',
                    'EmployeeID',
                    'UserPrincipalName',
                    'Server',
                    'Credential',
                    'WhatIf')
            }
            else {
                @('Identity', 'Properties', 'Server', 'Credential')
            }
            foreach ($parameter in $required) {
                if (-not $command.Parameters.ContainsKey($parameter)) {
                    throw ('Bundled command lacks ' + $parameter)
                }
            }
            if ($name -eq 'Get-ADGroup' -and -not $command.Parameters.ContainsKey('LDAPFilter')) {
                throw 'Bundled group command lacks literal LDAP filtering'
            }
            if ($name -eq 'Get-ADUser' -and
                (-not $command.Parameters.ContainsKey('LDAPFilter') -or
                -not $command.Parameters.ContainsKey('SearchBase'))) {
                throw 'Bundled user command lacks explicit domain-scoped literal filtering'
            }
            $command.Module.Path
        }
    })
foreach ($localPath in $localPaths) {
    if ([IO.Path]::GetFullPath($localPath) -ne $expected) {
        throw 'Scoped AD command came from an external dependency'
    }
}
foreach ($name in $localNames) {
    if (Get-Command $name -ListImported -ErrorAction SilentlyContinue) {
        throw "Local binary import leaked a private AD command: $name"
    }
}
Write-Host ('PASS {0} bundled directory query cmdlets are locally scoped and support their request parameter sets without a live bind' -f $directoryRequests.Count)
Write-Host 'PASS bundled AD computer metadata is locally scoped without invoking a directory query'
Write-Host 'PASS bundled group and object lookup metadata is locally scoped without a directory query'
Write-Host 'PASS bundled user creation metadata is locally scoped without account operations'
Add-Type -AssemblyName System.DirectoryServices.AccountManagement -ErrorAction Stop
$contextType = [System.DirectoryServices.AccountManagement.PrincipalContext]
$machineType = [System.DirectoryServices.AccountManagement.ContextType]
$identityType = [System.DirectoryServices.AccountManagement.IdentityType]
$groupType = [System.DirectoryServices.AccountManagement.GroupPrincipal]
foreach ($signature in @(@($machineType, [string]), @($machineType, [string], [string], [string]))) {
    if ($null -eq $contextType.GetConstructor([type[]]$signature)) {
        throw 'Missing host principal context constructor'
    }
}
if ($null -eq $groupType.GetMethod('FindByIdentity', [type[]]@($contextType, $identityType, [string]))) {
    throw 'Missing host group lookup signature'
}
foreach ($name in @('Name', 'SamAccountName', 'Sid', 'Description')) {
    if ($null -eq $groupType.GetProperty($name)) {
        throw ('Missing principal metadata getter ' + $name)
    }
}
if (-not [IDisposable].IsAssignableFrom($contextType) -or -not [IDisposable].IsAssignableFrom($groupType)) {
    throw 'Principal ownership contract is not disposable'
}
if (-not [Enum]::IsDefined($machineType, 'Machine') -or -not [Enum]::IsDefined($identityType, 'SamAccountName')) {
    throw 'Missing machine/SAM lookup enums'
}
Write-Host 'PASS host principal framework metadata supports detached snapshots without creating an authentication context'
$principalType = [System.DirectoryServices.AccountManagement.Principal]
$resultType = [System.DirectoryServices.AccountManagement.PrincipalSearchResult[System.DirectoryServices.AccountManagement.Principal]]
$enumeratorType = [Collections.Generic.IEnumerator[System.DirectoryServices.AccountManagement.Principal]]
$members = $groupType.GetMethod('GetMembers', [type[]]@([bool]))
if ($null -eq $members -or $members.IsStatic -or $members.ReturnType -ne $resultType) {
    throw 'Missing direct group-member enumeration contract'
}
$enumerator = $resultType.GetMethod('GetEnumerator', [type]::EmptyTypes)
if ($null -eq $enumerator -or $enumerator.IsStatic -or $enumerator.ReturnType -ne $enumeratorType) {
    throw 'Missing principal enumerator contract'
}
if (-not [IDisposable].IsAssignableFrom($resultType) -or
    -not [IDisposable].IsAssignableFrom($enumeratorType) -or
    -not [Collections.IEnumerator].IsAssignableFrom($enumeratorType)) {
    throw 'Principal enumeration ownership contract is unavailable'
}
foreach ($contract in @(@{
            Owner = $principalType
            Name = 'Context'
            Value = $contextType
        }, @{
            Owner = $principalType
            Name = 'SamAccountName'
            Value = [string]
        }, @{
            Owner = $contextType
            Name = 'Name'
            Value = [string]
        })) {
    $property = $contract.Owner.GetProperty($contract.Name)
    if ($null -eq $property -or
        $property.PropertyType -ne $contract.Value -or
        $null -eq $property.GetGetMethod() -or
        $property.GetGetMethod().IsStatic) {
        throw ('Missing readable principal property ' + $contract.Name)
    }
}
if (-not [Enum]::IsDefined($identityType, 'Sid')) {
    throw 'Missing SID lookup enum'
}
Write-Host 'PASS principal member enumeration metadata without authentication'
foreach ($spec in @(
        @{
            Name = 'New-CimSession'
            Parameters = @('ComputerName', 'Credential', 'OperationTimeoutSec')
        },
        @{
            Name = 'Get-CimInstance'
            Parameters = @('CimSession', 'ClassName', 'Property', 'OperationTimeoutSec')
        },
        @{
            Name = 'Remove-CimSession'
            Parameters = @('CimSession')
        }
    )) {
    $command = Get-Command $spec.Name -CommandType Cmdlet -ErrorAction Stop
    foreach ($parameter in $spec.Parameters) {
        if (-not $command.Parameters.ContainsKey($parameter)) {
            throw ('Missing CIM parameter ' + $spec.Name + '.' + $parameter)
        }
    }
}
Write-Host 'PASS CIM inventory operation metadata without connecting to a host'
& {
    . (Join-Path $RepositoryRoot 'etc/Get-LocalAdministrators.ps1')
    $cloud = 'S-1-12-1-1-2-3-4'
    $sid = [Security.Principal.SecurityIdentifier]::new($cloud)
    $bytes = [byte[]]::new($sid.BinaryLength)
    $sid.GetBinaryForm($bytes, 0)
    foreach ($value in @($cloud, ([object]$bytes))) {
        $evidence = ConvertTo-LocalAdminSidEvidence -Value $value
        if ($evidence.SidValid -ne $true -or $evidence.SID -cne $cloud) {
            throw 'Valid cloud SID failed native parsing'
        }
    }
    $bad = ConvertTo-LocalAdminSidEvidence -Value 'malformed'
    $missing = ConvertTo-LocalAdminSidEvidence -Value $null
    if ($bad.SidValid -ne $false -or $null -ne $missing.SidValid) {
        throw 'Invalid and absent native SID evidence were conflated'
    }
}
$entryType = [DirectoryServices.DirectoryEntry]
if (-not [IDisposable].IsAssignableFrom($entryType) -or
    $null -eq $entryType.GetConstructor([type[]]@([string])) -or
    $null -eq $entryType.GetMethod('Invoke',
        [type[]]@([string],
            [object[]]))) {
    throw 'Local ADSI ownership/invocation metadata is unavailable'
}
$localUser = Get-Command Get-LocalUser -CommandType Cmdlet -ErrorAction SilentlyContinue
if ($localUser -and -not $localUser.Parameters.ContainsKey('SID')) {
    throw 'Local account lookup lacks exact SID support'
}
Write-Host 'PASS local-admin SID and ADSI metadata without account translation or enumeration'
foreach ($name in @('Invoke-RestMethod', 'Invoke-WebRequest')) {
    $command = Get-Command $name -CommandType Cmdlet -Module Microsoft.PowerShell.Utility -ErrorAction Stop
    $timeout = @($command.Parameters.Values | Where-Object { $_.Name -eq 'TimeoutSec' -or $_.Aliases -contains 'TimeoutSec' })
    if ($timeout.Count -ne 1) {
        throw ('Missing compatible request timeout for ' + $name)
    }
    foreach ($parameter in @('Uri', 'Method', 'Body', 'WebSession', 'UseBasicParsing', 'UserAgent')) {
        if (-not $command.Parameters.ContainsKey($parameter)) {
            throw ('Missing SAML request parameter ' + $parameter)
        }
    }
}
Write-Host 'PASS native SAML request timeout metadata without HTTP'
if (Get-Module -Name GroupPolicy) {
    throw 'Unexpected external GroupPolicy module'
}
if ($module.ExportedCmdlets.Count -or $module.ExportedVariables.Count) {
    throw 'Internal AD commands or script variables leaked from the public package interface'
}
foreach ($name in @('Get-ADAnalyzerGpo', 'Get-ADAnalyzerGpoReport', 'Read-ADAnalyzerGpo')) {
    if (-not $module.ExportedFunctions.ContainsKey($name)) {
        throw "Missing package GPO command: $name"
    }
}
if (-not $module.ExportedFunctions.ContainsKey('New-ADAnalyzer')) {
    throw 'Missing the packaged scoped assessment factory.'
}
$reader = Get-Content -LiteralPath (Join-Path $RepositoryRoot 'bin/ADGpo.ps1') -Raw
if ($reader -match '(?i)\bGet-GPO(?:Report)?\b|\bNew-Object\s+-ComObject\b|Import-Module\s+GroupPolicy') {
    throw 'GPO reader depends on GPMC/GroupPolicy'
}
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('ad-bootstrap-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $temporary -ItemType Directory
try {
    $report = Read-ADAnalyzerGpo -Path $temporary
    if ($report.Files.Count -ne 0) {
        throw 'Unexpected empty-policy output'
    }
}
finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
$inspectionCommand = $module.ExportedFunctions['Get-ADAnalyzerRemediationReservation']
if ($inspectionCommand -isnot [Management.Automation.FunctionInfo]) {
    throw 'Missing packaged reservation inspection command'
}
$inspectionRoot = Join-Path ([IO.Path]::GetTempPath()) ('ad-reservation-bootstrap-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($inspectionRoot)
try {
    & $module {
        param([string]$InspectionRoot)

        $script:InspectionFixtureRoot = $InspectionRoot
        function script:Get-ADAnalyzerRemediationAuthorityDirectory {
            $script:InspectionFixtureRoot
        }
    } $inspectionRoot
    $account = [guid]'20000000-0000-4000-8000-000000000001'
    $result = & $inspectionCommand -ObjectGuid $account
    if ($result.ObjectGuid -isnot [guid] -or
        $result.ObjectGuid -ne $account -or
        $result.Status -cne 'NotObserved' -or
        [IO.Directory]::GetFileSystemEntries($inspectionRoot).Length -ne 0) {
        throw 'Packaged inspection changed the local authority or returned an unexpected observation'
    }
}
finally {
    [IO.Directory]::Delete($inspectionRoot)
}
Write-Host 'PASS packaged reservation inspection observes local state without RSAT'
Write-Host 'PASS manifest registers bundled AD commands and provider without installed RSAT'
Write-Host 'PASS package exports its own offline GPO reader without GPMC'
