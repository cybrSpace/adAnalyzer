[CmdletBinding()]
param([string]$RepositoryRoot)
$ErrorActionPreference = 'Stop'
if (-not $RepositoryRoot) {
    $RepositoryRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
}
foreach ($file in @('ADProfile', 'ADGpo', 'ADPolicyAnalysis', 'ADOperations')) {
    . (Join-Path $RepositoryRoot ('bin/' + $file + '.ps1'))
}
$script:Passed = 0
$script:Failed = 0
$script:Temporary = Join-Path ([IO.Path]::GetTempPath()) ('ad-auxiliary-tests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $script:Temporary -ItemType Directory
$script:LookupCalls = [Collections.Generic.List[object]]::new()
$script:ReportCalls = [Collections.Generic.List[object]]::new()
$script:Imports = [Collections.Generic.List[string]]::new()
$script:ExternalCalls = 0
$script:Credential = [pscredential]::new('fixture', (ConvertTo-SecureString 'fixture-only' -AsPlainText -Force))

function Assert-Equal($Expected, $Actual) {
    if ($Expected -ne $Actual) {
        throw "Expected [$Expected], got [$Actual]"
    }
}

function Assert-True($Value, [string]$Message = 'Assertion failed') {
    if (-not $Value) {
        throw $Message
    }
}

function Assert-Throws([scriptblock]$Body) {
    $caught = $null
    try {
        $null = & $Body
    }
    catch {
        $caught = $_
    }
    if ($null -eq $caught) {
        throw 'Expected a terminating failure'
    }
    return $caught
}

function Assert-NoSecret($Value) {
    $json = if ($Value -is [string]) {
        $Value
    }
    else {
        ConvertTo-Json -InputObject $Value -Depth 100
    }
    Assert-True ($json -notmatch 'AUXILIARY_FIXTURE_SECRET_8|REDACTED') 'A secret value or masked placeholder escaped'
}

function Write-FixtureText([string]$Path, [string]$Content, [Text.Encoding]$Encoding = [Text.Encoding]::UTF8) {
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    [IO.File]::WriteAllText($Path, $Content, $Encoding)
}

function Get-BytesFingerprint([string]$Path) {
    [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path))
}

function New-AuxiliaryReport([string]$Name, [guid]$Id) {
    $root = Join-Path $script:Temporary $Id.ToString('N')
    Write-FixtureText (Join-Path $root 'GPT.INI') ("[General]" + [Environment]::NewLine + 'Version=65538')
    Write-FixtureText (Join-Path $root 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') @'
[Unicode]
Unicode=yes
[Group Membership]
*S-1-5-32-544__Members=*S-1-5-21-1-2-3-1101
*S-1-5-21-1-2-3-1200__Memberof=*S-1-5-32-544
'@ ([Text.Encoding]::Unicode)
    Write-FixtureText (Join-Path $root 'Machine/Preferences/Groups/Groups.xml') @'
<Groups>
 <Group uid="members" name="Configured administrators"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators"><Members><Member action="ADD" sid="S-1-5-21-1-2-3-1101"/><Member action="REMOVE" sid="S-1-5-21-1-2-3-1102"/></Members></Properties><Filters><FilterComputer name="fixture-host"/></Filters></Group>
 <Group uid="cleared"><Properties action="R" groupSid="S-1-5-32-544" groupName="Administrators" deleteAllUsers="1"><Members/></Properties></Group>
 <User uid="disabled-user" disabled="1"><Properties action="U" userName="fixture-local" cpassword="AUXILIARY_FIXTURE_SECRET_8" password=""/></User>
 <User uid="unassessed-user"><Properties action="U" userName="fixture-other"/></User>
</Groups>
'@
    $metadata = [pscustomobject]@{
        Id = $Id
        DisplayName = $Name
        Domain = 'example.invalid'
        Server = 'dc.example.invalid'
        Flags = 0
        Version = 65538
        WmiFilter = 'fixture-filter'
        Links = @([pscustomobject]@{
                SOMPath = 'OU=Fixture,DC=example,DC=invalid'
                Enabled = $true
                Enforced = $false
            })
        CreationTime = [datetime]'2026-01-01T00:00:00Z'
        ModificationTime = [datetime]'2026-01-02T00:00:00Z'
    }
    [pscustomobject]@{
        Gpo = $metadata
        Policy = Read-ADAnalyzerGpo -Path $root
    }
}

function Reset-AuxiliaryMocks {
    $script:LookupCalls.Clear()
    $script:ReportCalls.Clear()
    $script:Imports.Clear()
    $script:Candidates = @($script:ReportA.Gpo)
    $script:ReadFailureId = ''
    $script:LookupFails = $false
    $script:ReportMap = @{
        ([string]$script:ReportA.Gpo.Id) = $script:ReportA
        ([string]$script:ReportB.Gpo.Id) = $script:ReportB
    }
    $script:XmlResponse = ConvertTo-AnalyzerGpoXml -Gpo $script:ReportA.Gpo -Parsed $script:ReportA.Policy
}

function Invoke-AuxiliaryTest([string]$Name, [scriptblock]$Body) {
    Reset-AuxiliaryMocks
    try {
        & $Body
        $script:Passed++
        Write-Host "PASS $Name"
    }
    catch {
        $script:Failed++
        Write-Host "FAIL $Name : $_"
        Write-Host $_.ScriptStackTrace
    }
}
# No fixture may use native imports, AD/SYSVOL, GPMC, WMI discovery or GUI actions.
function Import-Module {
    [CmdletBinding()]param(
        [Parameter(Position = 0)]$Name,
        [switch]$Force,
        [switch]$Global,
        [string]$Scope,
        [switch]$PassThru

    )
    if ([IO.Path]::GetFileName([string]$Name) -ne 'ADEnvironment.psd1') {
        throw 'Unexpected module import'
    }
    $script:Imports.Add([string]$Name)
}

function Get-ADAnalyzerGpo {
    [CmdletBinding()]param(
        [switch]$All,
        [string]$Name,
        [guid]$Guid,
        [string]$Domain,
        [string]$Server,
        [pscredential]$Credential

    )
    $copy = @{}
    foreach ($key in $PSBoundParameters.Keys) {
        $copy[$key] = $PSBoundParameters[$key]
    }
    $script:LookupCalls.Add([pscustomobject]$copy)
    if ($script:LookupFails) {
        throw 'fixture directory enumeration failure'
    }
    $script:Candidates
}

function Get-ADAnalyzerGpoReport {
    [CmdletBinding()]param(
        $Gpo,
        [pscredential]$Credential,
        [switch]$AsObject

    )
    $script:ReportCalls.Add([pscustomobject]@{
            Gpo = $Gpo
            Credential = $Credential
            AsObject = [bool]$AsObject
        })
    if ([string]$Gpo.Id -eq $script:ReadFailureId) {
        throw 'AUXILIARY_FIXTURE_SECRET_8'
    }
    if ($AsObject) {
        return $script:ReportMap[[string]$Gpo.Id]
    }
    return $script:XmlResponse
}

function Get-GPO {
    $script:ExternalCalls++
    throw 'Installed GPO command must not run'
}

function Get-GPOReport {
    $script:ExternalCalls++
    throw 'Installed GPO report command must not run'
}

function Get-WmiObject {
    $script:ExternalCalls++
    throw 'WMI fallback must not run'
}

function Invoke-Item {
    $script:ExternalCalls++
    throw 'GUI must not open'
}

function Get-ADRootDSE {
    $script:ExternalCalls++
    throw 'Actual directory query must not run'
}

function Get-ADDomain {
    $script:ExternalCalls++
    throw 'Actual directory query must not run'
}

function Get-ADObject {
    $script:ExternalCalls++
    throw 'Actual directory query must not run'
}
try {
    $script:ReportA = New-AuxiliaryReport -Name ('Fixture ' + [char]0x00FC + ' policy') -Id ([guid]'11111111-1111-1111-1111-111111111111')
    $script:ReportB = New-AuxiliaryReport -Name $script:ReportA.Gpo.DisplayName -Id ([guid]'22222222-2222-2222-2222-222222222222')
    foreach ($mode in @('Constructor', 'Flow', 'Tokens', 'Parse', 'Failures', 'Timeouts', 'Config', 'Measure', 'Export', 'Inert', 'Cli')) {
        Invoke-AuxiliaryTest ('SAML contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/SamlFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -WorkingDirectory (Join-Path $script:Temporary ('saml-' + $mode)) `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS SAML contract ' + $mode)) 'SAML child did not finish'
        }
    }
    foreach ($mode in @('Inert',
            'DuplicateCreate',
            'Idempotent',
            'Connections',
            'LookupFailures',
            'CreateFailures',
            'Validation',
            'WhatIf',
            'Cli',
            'SpecialFilter')) {
        Invoke-AuxiliaryTest ('user import contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/UserImportFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -WorkingDirectory (Join-Path $script:Temporary ('user-import-' + $mode)) `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS user import ' + $mode)) 'User import child did not finish'
        }
    }
    $pasImportCases = [ordered]@{
        Construction = 2
        Preview = 4
        Guards = 4
        Apply = 4
    }
    foreach ($case in $pasImportCases.Keys) {
        Invoke-AuxiliaryTest ('PAS user import class: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $fixture = Join-Path $PSScriptRoot 'UserImportClassFixture.ps1'
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File $fixture -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS PAS user import class {0} {1}' -f $case, $pasImportCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS PAS user import class *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected PAS import control.'
        }
    }

    foreach ($mode in @('Known', 'Unknown', 'Limits', 'Concurrent', 'ConcurrentLimit', 'Direct', 'ActualPool')) {
        Invoke-AuxiliaryTest ('formatter contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/FormatterFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS formatter contract ' + $mode)) 'Formatter child did not finish'
        }
    }
    foreach ($mode in @('Inert', 'Delegate', 'Credentials', 'Errors', 'Worker', 'Cli')) {
        Invoke-AuxiliaryTest ('connection contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/ConnectionFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -WorkingDirectory (Join-Path $script:Temporary ('connection-' + $mode)) `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS connection contract ' + $mode)) 'Connection child did not finish'
        }
    }
    foreach ($mode in @('Default', 'Explicit', 'Invalid', 'Failures')) {
        Invoke-AuxiliaryTest ('pool contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/PoolFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS pool contract ' + $mode)) 'Pool child did not finish'
        }
    }
    $retryModes = @('First', 'Final', 'Exhausted', 'NoRetry', 'Values', 'Invalid', 'Partial', 'NonTerminating', 'Delay', 'Defaults')
    $retryLaunchError = $null
    try {
        $retryOutput = @(& (Get-Process -Id $PID).Path `
                -NoLogo `
                -NoProfile `
                -NonInteractive `
                -File (Join-Path $RepositoryRoot 'tests/RetryFixture.ps1') `
                -RepositoryRoot $RepositoryRoot `
                -Batch)
        $retryExitCode = $LASTEXITCODE
    }
    catch {
        $retryLaunchError = $_
    }
    for ($retryIndex = 0; $retryIndex -lt $retryModes.Count; $retryIndex++) {
        $mode = $retryModes[$retryIndex]
        Invoke-AuxiliaryTest ('retry contract: ' + $mode) {
            if ($null -ne $retryLaunchError) {
                throw $retryLaunchError
            }
            Assert-Equal 0 $retryExitCode
            Assert-Equal $retryModes.Count $retryOutput.Count
            Assert-True ($retryOutput[$retryIndex] -ceq ('PASS retry contract ' + $mode)) 'Retry batch marker missing or out of order'
        }
    }
    foreach ($mode in @('ClassifierGroup',
            'ClassifierCloud',
            'ClassifierUnknown',
            'ClassifierLocal',
            'Inert',
            'Inventory',
            'LookupEvidence',
            'Partial',
            'Failures',
            'Empty',
            'Cli',
            'Project',
            'Direct')) {
        Invoke-AuxiliaryTest ('local-admin inventory contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/LocalAdminFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS local-admin inventory ' + $mode)) 'Local-admin inventory child did not finish'
        }
    }
    foreach ($mode in @('Inert',
            'States',
            'Connections',
            'Direct',
            'DiscoveryFailures',
            'HostFailures',
            'Validation',
            'Csv',
            'ExportFailures',
            'WhatIf',
            'Cli')) {
        Invoke-AuxiliaryTest ('SQL inventory contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/SqlInventoryFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -WorkingDirectory (Join-Path $script:Temporary ('sql-' + $mode)) `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS SQL inventory ' + $mode)) 'SQL inventory child did not finish'
        }
    }
    $sqlInventoryCases = [ordered]@{
        Construction = 2
        Validation = 4
        Discovery = 3
        Inventory = 4
        Failures = 4
    }
    foreach ($case in $sqlInventoryCases.Keys) {
        Invoke-AuxiliaryTest ('SQL inventory class: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $fixture = Join-Path $PSScriptRoot 'SqlInventoryClassFixture.ps1'
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File $fixture -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS SQL inventory class {0} {1}' -f $case, $sqlInventoryCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS SQL inventory class *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected SQL inventory control.'
        }
    }

    foreach ($mode in @('Inert',
            'Traversal',
            'SharedRoots',
            'Selection',
            'SpecialFilter',
            'Connection',
            'QueryFailures',
            'Csv',
            'ExportFailures',
            'WhatIf',
            'Cli')) {
        Invoke-AuxiliaryTest ('group inventory contract: ' + $mode) {
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/GroupInventoryFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -WorkingDirectory (Join-Path $script:Temporary ('groups-' + $mode)) `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS group inventory ' + $mode)) 'Group inventory child did not finish'
        }
    }
    $groupInventoryCases = [ordered]@{
        Construction = 2
        Traversal = 5
        Failures = 3
        Export = 5
        Isolation = 2
    }
    foreach ($case in $groupInventoryCases.Keys) {
        Invoke-AuxiliaryTest ('AD group inventory class: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $fixture = Join-Path $PSScriptRoot 'GroupInventoryClassFixture.ps1'
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File $fixture -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS AD group inventory class {0} {1}' -f $case, $groupInventoryCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS AD group inventory class *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected group inventory control.'
        }
    }

    $groupComparisonModes = @('Comparison', 'Sets', 'Connections', 'Validation', 'Failures')
    $groupComparisonFixture = Join-Path $PSScriptRoot 'GroupComparisonFixture.ps1'
    $groupComparisonEngine = (Get-Process -Id $PID).Path
    foreach ($mode in @('Inert',
            'Comparison',
            'Sets',
            'Connections',
            'Validation',
            'Failures',
            'Class',
            'Cli')) {
        if ($mode -ceq $groupComparisonModes[0]) {
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $groupComparisonOutput = @(& $groupComparisonEngine -NoLogo -NoProfile -NonInteractive -File $groupComparisonFixture `
                        -RepositoryRoot $RepositoryRoot -Batch 2>&1)
                $groupComparisonExit = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            $groupComparisonResults = @{}
            $groupComparisonFailed = $false
            if ($groupComparisonOutput.Count -eq $groupComparisonModes.Count) {
                for ($index = 0; $index -lt $groupComparisonModes.Count; $index++) {
                    $case = $groupComparisonModes[$index]
                    $result = $groupComparisonOutput[$index]
                    if ($result -is [string] -and $result -ceq ('PASS group comparison ' + $case)) {
                        $groupComparisonResults.Add($case, $result)
                    }
                    elseif ($result -is [string] -and $result -clike "FAIL group comparison ${case}: *") {
                        $groupComparisonResults.Add($case, $result)
                        $groupComparisonFailed = $true
                    }
                }
            }
            $groupComparisonComplete = $groupComparisonResults.Count -eq $groupComparisonModes.Count -and
                $groupComparisonExit -eq [int]$groupComparisonFailed
        }
        Invoke-AuxiliaryTest ('group comparison contract: ' + $mode) {
            $expected = 'PASS group comparison ' + $mode
            if ($mode -cin $groupComparisonModes) {
                if (-not $groupComparisonComplete) {
                    throw ('The group comparison batch evidence is incomplete. ' + ($groupComparisonOutput -join [Environment]::NewLine))
                }
                Assert-True ($groupComparisonResults[$mode] -ceq $expected) $groupComparisonResults[$mode]
                return
            }
            $childArguments = @(
                '-NoLogo'
                '-NoProfile'
                '-NonInteractive'
                '-File'
                $groupComparisonFixture
                '-RepositoryRoot'
                $RepositoryRoot
                '-Mode'
                $mode
            )
            $output = @(& $groupComparisonEngine @childArguments)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (@($output -ceq $expected).Count -eq 1) 'Group comparison child did not finish'
        }
    }
    $nameFixture = Join-Path $script:Temporary 'computer-admin-name-fixture.ps1'
    Write-FixtureText $nameFixture @"
param([string]`$Root,[string]`$WorkingDirectory)
`$ErrorActionPreference='Stop'
`$path=Join-Path `$Root 'etc/Get-ComputerADSI.ps1'
`$tokens=`$null;`$errors=`$null;`$ast=[Management.Automation.Language.Parser]::ParseFile(`$path,[ref]`$tokens,[ref]`$errors)
if(`$errors.Count -or -not `$ast.Find({param(`$n)`$n -is [Management.Automation.Language.FunctionDefinitionAst] -and `$n.Name -eq 'Get-ComputerAdministratorName'},`$true)){throw 'Missing explicit computer administrator name reader'}
`$global:NameAdapter=@{Calls=0;Fault=`$false}
function Add-Type {throw 'Unexpected native framework load'}
function Get-Credential {throw 'Unexpected credential prompt'}
`$null=[IO.Directory]::CreateDirectory(`$WorkingDirectory)
`$copy=Join-Path `$WorkingDirectory 'Get-ComputerADSI.ps1';[IO.File]::Copy(`$path,`$copy)
[IO.File]::WriteAllText((Join-Path `$WorkingDirectory 'Get-LocalGroup.ps1'),@'
param(`$CliComputerName,`$CliCredential)
function Get-LocalGroupMember {
 param(`$ComputerName,`$Credential,[switch]`$IncludeName)
 `$global:NameAdapter.Calls++;`$global:NameAdapter.Computers=`$ComputerName;`$global:NameAdapter.Credential=`$Credential;`$global:NameAdapter.IncludeName=[bool]`$IncludeName
 [pscustomobject]@{Name='Display One';samaccountname='sam-one'}
 if(`$global:NameAdapter.Fault){throw 'fixture late member error'}
 [pscustomobject]@{Name='Display Two';samaccountname='sam-two'}
}
'@)
`$computerName='caller-target';`$credential='caller-login'
`$output=@(. `$copy)
if(`$output.Count -or `$global:NameAdapter.Calls -or `$computerName -ne 'caller-target' -or `$credential -ne 'caller-login'){throw 'Loading performed work or changed caller inputs'}
`$login=[pscredential]::new('fixture',(ConvertTo-SecureString 'fixture-only' -AsPlainText -Force))
`$rows=@(Get-ComputerAdministratorName -ComputerName fixture-one,fixture-two -Credential `$login)
if((`$rows -join ',') -ne 'Display One,Display Two' -or -not `$global:NameAdapter.IncludeName -or (`$global:NameAdapter.Computers -join ',') -ne 'fixture-one,fixture-two' -or -not [object]::ReferenceEquals(`$login,`$global:NameAdapter.Credential)){throw 'Name-only adapter forwarding failed'}
`$global:NameAdapter.Fault=`$true;`$emitted=[Collections.Generic.List[object]]::new();`$caught=`$false
try{Get-ComputerAdministratorName -ComputerName fixture-one | ForEach-Object {`$emitted.Add(`$_)}}catch{`$caught=`$true}
if(-not `$caught -or `$emitted.Count){throw 'Late member failure emitted partial names'}
`$global:NameAdapter.Fault=`$false;`$before=`$global:NameAdapter.Calls;`$caught=`$false
try{& `$copy | Out-Null}catch{`$caught=`$true}
if(-not `$caught -or `$before -ne `$global:NameAdapter.Calls){throw 'CLI without computer inputs reached the adapter'}
`$rows=@(& `$copy -ComputerName fixture-one -Credential `$login)
if((`$rows -join ',') -ne 'Display One,Display Two'){throw 'Explicit name CLI failed'}
'PASS computer administrator name wrapper'
"@
    Invoke-AuxiliaryTest 'computer administrator name wrapper is explicit inert and buffers late failures' {
        $output = @(& (Get-Process `
                    -Id $PID).Path `
                -NoLogo `
                -NoProfile `
                -NonInteractive `
                -File $nameFixture `
                -Root $RepositoryRoot `
                -WorkingDirectory (Join-Path $script:Temporary 'computer-admin-name'))
        Assert-Equal 0 $LASTEXITCODE
        Assert-True (($output -join ' ') -match 'PASS computer administrator name wrapper') 'Name wrapper child did not finish'
    }
    foreach ($scriptName in @('Get-LocalGroup.ps1', 'Get-LocalGroup copy.ps1')) {
        foreach ($mode in @('Inert', 'Success', 'Name', 'Pipeline', 'Failures', 'Validation', 'Cli', 'Direct', 'Runspace')) {
            Invoke-AuxiliaryTest ('local group ownership contract: ' + $scriptName + ' ' + $mode) {
                $output = @(& (Get-Process `
                            -Id $PID).Path `
                        -NoLogo `
                        -NoProfile `
                        -NonInteractive `
                        -File (Join-Path $RepositoryRoot 'tests/LocalGroupFixture.ps1') `
                        -RepositoryRoot $RepositoryRoot `
                        -ScriptName $scriptName `
                        -Mode $mode)
                Assert-Equal 0 $LASTEXITCODE
                Assert-True (($output -join ' ') -match [regex]::Escape('PASS local group contract ' + $scriptName + ' ' + $mode)) 'Local group child did not finish'
            }
        }
    }
    foreach ($scriptName in @('Get-ServerHPA.ps1', 'Get-ServerHPA copy.ps1')) {
        foreach ($mode in @('Inert', 'Success', 'Failures', 'Validation', 'Cli', 'Direct', 'Worker')) {
            Invoke-AuxiliaryTest ('host-group principal contract: ' + $scriptName + ' ' + $mode) {
                $output = @(& (Get-Process `
                            -Id $PID).Path `
                        -NoLogo `
                        -NoProfile `
                        -NonInteractive `
                        -File (Join-Path $RepositoryRoot 'tests/PrincipalGroupFixture.ps1') `
                        -RepositoryRoot $RepositoryRoot `
                        -ScriptName $scriptName `
                        -Mode $mode)
                Assert-Equal 0 $LASTEXITCODE
                Assert-True (($output -join ' ') -match [regex]::Escape('PASS host-group principal contract ' + $scriptName + ' ' + $mode)) 'Principal child did not finish'
            }
        }
    }
    foreach ($mode in @('Inert', 'Validation', 'Rows', 'Credentials', 'Csv', 'QueryFailures', 'ExportFailures', 'WhatIf', 'Cli')) {
        Invoke-AuxiliaryTest ('standalone AD server inventory contract: ' + $mode) {
            $working = Join-Path $script:Temporary ('servers-' + $mode)
            $output = @(& (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File (Join-Path $RepositoryRoot 'tests/ServerInventoryFixture.ps1') `
                    -RepositoryRoot $RepositoryRoot `
                    -WorkingDirectory $working `
                    -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS standalone AD server inventory ' + $mode)) 'Server inventory child did not finish'
        }
    }
    $serverInventoryCases = [ordered]@{
        Construction = 2
        Collect = 5
        Export = 6
        Isolation = 2
    }
    foreach ($case in $serverInventoryCases.Keys) {
        Invoke-AuxiliaryTest ('AD server inventory class: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $fixture = Join-Path $PSScriptRoot 'ServerInventoryClassFixture.ps1'
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File $fixture -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS AD server inventory class {0} {1}' -f $case, $serverInventoryCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS AD server inventory class *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected server inventory control.'
        }
    }

    . (Join-Path $RepositoryRoot 'etc/Get-GPOXML.ps1')
    . (Join-Path $RepositoryRoot 'etc/Get-LocalAdminGPO.ps1')
    Invoke-AuxiliaryTest 'dot sourcing both GPO tools is inert and preserves caller state' {
        $Domain = 'caller-domain'
        $Server = 'caller-server'
        $Name = 'caller-name'
        $Guid = [guid]'33333333-3333-3333-3333-333333333333'
        $Credential = $script:Credential
        $location = (Get-Location).Path
        $output = @(. (Join-Path $RepositoryRoot 'etc/Get-GPOXML.ps1')
            . (Join-Path $RepositoryRoot 'etc/Get-LocalAdminGPO.ps1'))
        Assert-Equal 0 $output.Count
        Assert-Equal $location (Get-Location).Path
        Assert-Equal 'caller-domain' $Domain
        Assert-Equal 'caller-server' $Server
        Assert-Equal 'caller-name' $Name
        Assert-Equal ([guid]'33333333-3333-3333-3333-333333333333') $Guid
        Assert-True ([object]::ReferenceEquals($Credential, $script:Credential)) 'Caller credential changed'
        Assert-Equal 0 $script:LookupCalls.Count
        Assert-Equal 0 $script:ReportCalls.Count
        Assert-Equal 0 $script:Imports.Count
        Assert-Equal 0 $script:ExternalCalls
    }
    Invoke-AuxiliaryTest 'missing or conflicting live targets fail before import and collection' {
        $null = Assert-Throws { Get-ADAnalyzerGpoXml }
        $null = Assert-Throws { Get-ADAnalyzerGpoXml -Domain example.invalid }
        $null = Assert-Throws { Get-ADAnalyzerGpoXml -Domain example.invalid -Name one -Guid $script:ReportA.Gpo.Id }
        $null = Assert-Throws { Get-ADAnalyzerLocalAdminGpo }
        $null = Assert-Throws { Get-ADAnalyzerLocalAdminGpo -Domain example.invalid }
        $null = Assert-Throws { Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -All -Name one }
        Assert-Equal 0 $script:Imports.Count
        Assert-Equal 0 $script:LookupCalls.Count
    }
    Invoke-AuxiliaryTest 'offline XML uses supplied flags and canonical typed policy without native imports' {
        $provided = [pscustomobject]@{
            Gpo = $script:ReportA.Gpo.PSObject.Copy()
            Policy = $script:ReportA.Policy
        }
        $provided.Gpo.Flags = 2
        $text = Get-ADAnalyzerGpoXml -InputObject $provided
        $xml = [xml]$text
        Assert-Equal 'GPO' $xml.DocumentElement.LocalName
        Assert-Equal 'false' ([string]$xml.GPO.Computer.Enabled)
        Assert-Equal 'true' ([string]$xml.GPO.User.Enabled)
        Assert-True ($text -match 'Group Membership|Members|Memberof') 'Configured group policy disappeared'
        Assert-NoSecret $text
        Assert-Equal 0 $script:Imports.Count
        Assert-Equal 0 $script:LookupCalls.Count
        Assert-Equal 0 $script:ReportCalls.Count
    }
    Invoke-AuxiliaryTest 'raw offline XML and named registry payloads retain only secret presence' {
        $policy = [pscustomobject]@{
            SysvolVersion = 0
            Files = @()
            SecuritySettings = @()
            IniSettings = @()
            RegistrySettings = @([pscustomobject]@{
                    Scope = 'Computer'
                    Hive = 'HKLM'
                    Key = 'Software\Fixture'
                    ValueName = 'DefaultPassword'
                    Type = 1
                    Value = 'AUXILIARY_FIXTURE_SECRET_8'
                    RawData = [byte[]]@(1, 2, 3)
                })
            XmlFiles = @([pscustomobject]@{
                    Scope = 'Computer'
                    Kind = 'Preferences'
                    Path = 'Machine/Preferences/Groups/Groups.xml'
                    Xml = '<Groups><User uid="raw"><Properties cpassword="AUXILIARY_FIXTURE_SECRET_8"/></User></Groups>'
                })
        }
        $provided = [pscustomobject]@{
            Gpo = $script:ReportA.Gpo
            Policy = $policy
        }
        $text = Get-ADAnalyzerGpoXml -InputObject $provided
        Assert-NoSecret $text
        Assert-True ($text -match 'SecretPresent|cpasswordPresent') 'Presence indicator missing'
        Assert-True ($policy.XmlFiles[0].Xml -match 'AUXILIARY_FIXTURE_SECRET_8') 'Caller XML mutated'
        Assert-Equal 'AUXILIARY_FIXTURE_SECRET_8' $policy.RegistrySettings[0].Value
    }
    Invoke-AuxiliaryTest 'offline metadata is required rather than inventing GPO identity or flags' {
        foreach ($tool in @('Get-ADAnalyzerGpoXml', 'Get-ADAnalyzerLocalAdminGpo')) {
            foreach ($field in @('Id', 'Flags')) {
                $metadata = $script:ReportA.Gpo.PSObject.Copy()
                $metadata.PSObject.Properties.Remove($field)
                $provided = [pscustomobject]@{
                    Gpo = $metadata
                    Policy = $script:ReportA.Policy
                }
                $null = Assert-Throws { & $tool -InputObject $provided }
            }
            $provided = [pscustomobject]@{
                Gpo = $script:ReportA.Gpo
                Policy = $script:ReportA.Policy
            }
            $null = Assert-Throws { & $tool -InputObject $provided -Domain example.invalid }
        }
        Assert-Equal 0 $script:Imports.Count
        Assert-Equal 0 $script:LookupCalls.Count
    }
    Invoke-AuxiliaryTest 'XML live name selection forwards target credential and package import' {
        $text = Get-ADAnalyzerGpoXml `
            -Domain example.invalid `
            -Server dc.example.invalid `
            -Name 'Fixture policy' `
            -Credential $script:Credential
        Assert-Equal 1 $script:Imports.Count
        Assert-Equal 1 $script:LookupCalls.Count
        Assert-Equal 1 $script:ReportCalls.Count
        Assert-Equal 'example.invalid' $script:LookupCalls[0].Domain
        Assert-Equal 'dc.example.invalid' $script:LookupCalls[0].Server
        Assert-Equal 'Fixture policy' $script:LookupCalls[0].Name
        Assert-True ([object]::ReferenceEquals($script:Credential, $script:LookupCalls[0].Credential)) 'Lookup credential lost'
        Assert-True ([object]::ReferenceEquals($script:Credential, $script:ReportCalls[0].Credential)) 'Report credential lost'
        Assert-Equal $false $script:ReportCalls[0].AsObject
        Assert-NoSecret $text
    }
    Invoke-AuxiliaryTest 'XML GUID and FQDN aliases preserve the selected identity' {
        $null = Get-ADAnalyzerGpoXml -FQDN example.invalid -Guid $script:ReportA.Gpo.Id
        Assert-Equal $script:ReportA.Gpo.Id $script:LookupCalls[0].Guid
        Assert-Equal 'example.invalid' $script:LookupCalls[0].Domain
    }
    Invoke-AuxiliaryTest 'missing and ambiguous XML names never read or overwrite a report' {
        $path = Join-Path $script:Temporary 'ambiguous.xml'
        Write-FixtureText $path 'previous'
        $before = Get-BytesFingerprint $path
        foreach ($selected in @(@(), @($script:ReportA.Gpo, $script:ReportB.Gpo))) {
            $script:Candidates = $selected
            $null = Assert-Throws { Get-ADAnalyzerGpoXml -Domain example.invalid -Name duplicate -OutputPath $path }
            Assert-Equal $before (Get-BytesFingerprint $path)
        }
        Assert-Equal 0 $script:ReportCalls.Count
    }
    Invoke-AuxiliaryTest 'local-admin inventory retains states membership operations targeting and metadata' {
        $rows = @(Get-ADAnalyzerLocalAdminGpo -InputObject $script:ReportA)
        foreach ($status in @('Pass', 'Fail', 'Unknown', 'NotApplicable')) {
            Assert-True (@($rows | Where-Object Status -eq $status).Count -gt 0) ('Missing ' + $status + ' rows')
        }
        $members = @($rows | Where-Object { $_.RuleId -eq 'GPO.Preferences.LocalUsersGroups' -and
                $_.Evidence.ConfiguredSetting.Uid -eq 'members' })[0]
        Assert-Equal 'U' $members.Evidence.ConfiguredSetting.Action
        Assert-Equal 2 $members.Evidence.ConfiguredSetting.Members.Count
        Assert-Equal 'ADD' $members.Evidence.ConfiguredSetting.Members[0].Action
        Assert-Equal 'REMOVE' $members.Evidence.ConfiguredSetting.Members[1].Action
        Assert-Equal $true $members.Evidence.ConfiguredSetting.Targeted
        Assert-Equal ([string]$script:ReportA.Gpo.Id) $members.GpoId
        Assert-Equal 'Provided' $members.MetadataStatus
        Assert-Equal $script:ReportA.Gpo.DisplayName $members.GpoName
        Assert-Equal 'OU=Fixture,DC=example,DC=invalid' $members.Evidence.Gpo.Links[0].SOMPath
        $restricted = @($rows | Where-Object RuleId -eq 'GPO.RestrictedGroups.LocalAdministrators')
        Assert-True (@($restricted | Where-Object { $_.Evidence.ConfiguredSetting.Mode -ieq 'Members' }).Count -gt 0) 'Members lost'
        Assert-True (@($restricted | Where-Object { $_.Evidence.ConfiguredSetting.Mode -ieq 'Memberof' }).Count -gt 0) 'MemberOf lost'
        $secret = @($rows | Where-Object RuleId -eq 'GPO.Preferences.CPassword')[0]
        Assert-Equal 'Fail' $secret.Status
        Assert-Equal $true $secret.Evidence.ConfiguredSetting
        Assert-True ($secret.Evidence.RuleEvidence.Path -match 'Groups.xml') 'Secret location missing'
        Assert-NoSecret $rows
        Assert-Equal 0 $script:Imports.Count
        Assert-Equal 0 $script:LookupCalls.Count
    }
    Invoke-AuxiliaryTest 'empty policies remain explicit NotConfigured rather than an empty success report' {
        $empty = [pscustomobject]@{
            Gpo = $script:ReportA.Gpo
            Policy = [pscustomobject]@{
                SecuritySettings = @()
                RegistrySettings = @()
                IniSettings = @()
                XmlFiles = @()
                Files = @()
                UnparsedFiles = @()
            }
        }
        $rows = @(Get-ADAnalyzerLocalAdminGpo -InputObject $empty)
        Assert-True (@($rows | Where-Object Status -eq NotConfigured).Count -ge 2) 'Absent group policy hidden'
    }
    Invoke-AuxiliaryTest 'local-admin CSV includes configured members and GUID metadata without secrets' {
        $path = Join-Path $script:Temporary 'inventory.csv'
        $rows = @(Get-ADAnalyzerLocalAdminGpo -InputObject $script:ReportA -OutputPath $path)
        Assert-True ($rows.Count -gt 0) 'Typed rows missing'
        $csv = @(Import-Csv -LiteralPath $path)
        $text = Get-Content -LiteralPath $path -Raw
        Assert-True ($text -match 'S-1-5-21-1-2-3-1101' -and
            $text -match '11111111-1111-1111-1111-111111111111') 'CSV lost evidence or GUID'
        Assert-True ($csv[0].PSObject.Properties.Name -contains 'Evidence') 'CSV evidence column missing'
        Assert-NoSecret $text
    }
    Invoke-AuxiliaryTest 'live all-policy inventory retains duplicate names and forwards every read credential' {
        $script:Candidates = @($script:ReportA.Gpo, $script:ReportB.Gpo)
        $rows = @(Get-ADAnalyzerLocalAdminGpo -FQDN example.invalid -Server dc.example.invalid -All -Credential $script:Credential)
        Assert-Equal $true $script:LookupCalls[0].All
        Assert-Equal 'example.invalid' $script:LookupCalls[0].Domain
        Assert-Equal 'dc.example.invalid' $script:LookupCalls[0].Server
        Assert-Equal 2 $script:ReportCalls.Count
        foreach ($call in $script:ReportCalls) {
            Assert-Equal $true $call.AsObject
            Assert-True ([object]::ReferenceEquals($script:Credential, $call.Credential)) 'Read credential lost'
        }
        Assert-Equal 2 @($rows.GpoId | Select-Object -Unique).Count
        Assert-Equal 1 @($rows.GpoName | Select-Object -Unique).Count
        Assert-Equal 0 $script:ExternalCalls
    }
    Invoke-AuxiliaryTest 'read failures are explicit without export and preserve previous exports' {
        $script:Candidates = @($script:ReportA.Gpo, $script:ReportB.Gpo)
        $script:ReadFailureId = [string]$script:ReportB.Gpo.Id
        $rows = @(Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -All -Credential $script:Credential)
        $failure = @($rows | Where-Object RuleId -eq GPO.READ)
        Assert-Equal 1 $failure.Count
        Assert-Equal 'Unreadable' $failure[0].Status
        Assert-Equal ([string]$script:ReportB.Gpo.Id) $failure[0].GpoId
        Assert-NoSecret $rows
        $path = Join-Path $script:Temporary 'existing-inventory.csv'
        Write-FixtureText $path 'previous report'
        $before = Get-BytesFingerprint $path
        $null = Assert-Throws { Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -All -OutputPath $path }
        Assert-Equal $before (Get-BytesFingerprint $path)
    }
    Invoke-AuxiliaryTest 'WhatIf reads provided policy but creates no export directory' {
        $directory = Join-Path $script:Temporary 'whatif-new'
        $xml = Get-ADAnalyzerGpoXml -InputObject $script:ReportA -OutputPath (Join-Path $directory 'policy.xml') -WhatIf
        $rows = @(Get-ADAnalyzerLocalAdminGpo -InputObject $script:ReportA -OutputPath (Join-Path $directory 'inventory.csv') -WhatIf)
        Assert-True ([bool]$xml -and $rows.Count -gt 0) 'Read results missing under WhatIf'
        Assert-Equal $false (Test-Path -LiteralPath $directory)
    }
    Invoke-AuxiliaryTest 'live XML declarations agree with actual UTF8 BOM encoding' {
        $word = 'M' + [char]0x00FC + 'nchen'
        $script:XmlResponse = '<?xml version="1.0" encoding="utf-16"?><GPO><Label>' + $word + '</Label><Properties cpassword="AUXILIARY_FIXTURE_SECRET_8"/></GPO>'
        $path = Join-Path $script:Temporary 'encoded.xml'
        $text = Get-ADAnalyzerGpoXml -Domain example.invalid -Guid $script:ReportA.Gpo.Id -OutputPath $path
        $bytes = [IO.File]::ReadAllBytes($path)
        Assert-Equal 'EF-BB-BF' ([BitConverter]::ToString($bytes[0..2]))
        $xml = [xml]::new()
        $xml.Load($path)
        Assert-Equal $word ([string]$xml.GPO.Label)
        Assert-True ($text -match 'encoding="utf-8"') 'XML declaration disagrees with file bytes'
        Assert-NoSecret ([IO.File]::ReadAllText($path))
    }
    Invoke-AuxiliaryTest 'DTD reports fail before replacing previous XML bytes' {
        $script:XmlResponse = '<!DOCTYPE GPO [<!ENTITY fixture "value">]><GPO>&fixture;</GPO>'
        $path = Join-Path $script:Temporary 'dtd.xml'
        Write-FixtureText $path 'previous'
        $before = Get-BytesFingerprint $path
        $null = Assert-Throws { Get-ADAnalyzerGpoXml -Domain example.invalid -Name one -OutputPath $path }
        Assert-Equal $before (Get-BytesFingerprint $path)
    }
    Invoke-AuxiliaryTest 'shared writer resolves literal PSDrive paths and replaces complete files' {
        $directory = Join-Path $script:Temporary 'drive-root'
        $null = New-Item -Path $directory -ItemType Directory
        $driveName = 'Aux' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $null = New-PSDrive -Name $driveName -PSProvider FileSystem -Root $directory -Scope Global
        try {
            $provided = $driveName + ':/folder[1]/report[2].txt'
            $expected = Join-Path $directory 'folder[1]/report[2].txt'
            $null = Write-ADAnalyzerFile -Path $provided -Content 'first complete report'
            Assert-Equal 'first complete report' ([IO.File]::ReadAllText($expected))
            $null = Write-ADAnalyzerOperationFile -Path $provided -Content 'replacement complete report'
            Assert-Equal 'replacement complete report' ([IO.File]::ReadAllText($expected))
            Assert-Equal 0 @(Get-ChildItem -LiteralPath ([IO.Path]::GetDirectoryName($expected)) -Force -Filter '.ad-analyzer-*.tmp').Count
        }
        finally {
            Remove-PSDrive -Name $driveName -Force
        }
        $null = Assert-Throws { Write-ADAnalyzerFile -Path 'Env:ADANALYZER_AUXILIARY_INVALID_PROVIDER' -Content 'not a file' }
    }
    Invoke-AuxiliaryTest 'failed replacement preserves destination data and removes staging files' {
        $directory = Join-Path $script:Temporary 'destination-is-directory'
        $null = New-Item -Path $directory -ItemType Directory
        $sentinel = Join-Path $directory 'sentinel.txt'
        Write-FixtureText $sentinel 'preserve me'
        $null = Assert-Throws { Write-ADAnalyzerFile -Path $directory -Content 'replacement' }
        Assert-Equal 'preserve me' ([IO.File]::ReadAllText($sentinel))
        Assert-Equal 0 @(Get-ChildItem -LiteralPath $script:Temporary -Force -Filter '.ad-analyzer-*.tmp').Count
    }
    Invoke-AuxiliaryTest 'provided record projection preserves known presence and leaves input unchanged' {
        foreach ($case in @(@($true, ''), @($true, $null), @($false, 'AUXILIARY_FIXTURE_SECRET_8'))) {
            $record = [pscustomobject]@{
                Scope = 'Computer'
                Hive = 'HKLM'
                Key = 'Software\Fixture'
                ValueName = 'DefaultPassword'
                Type = 1
                Value = $case[1]
                SecretPresent = $case[0]
                Source = 'Machine/Registry.pol'
                KeyOnly = $false
            }
            $provided = [pscustomobject]@{
                Gpo = $script:ReportA.Gpo
                Policy = [pscustomobject]@{
                    Files = @()
                    UnparsedFiles = @()
                    SysvolVersion = 1
                    RegistrySettings = @($record)
                    SecuritySettings = @()
                    IniSettings = @()
                    XmlFiles = @()
                }
            }
            $before = ConvertTo-Json -InputObject $provided -Depth 50 -Compress
            $xml = [xml](Get-ADAnalyzerGpoXml -InputObject $provided)
            Assert-True ($xml.SelectNodes('//*[@SecretPresent="true"]|//*[local-name()="SecretPresent" and .="true"]').Count -gt 0) 'XML lost known presence'
            $rows = @(Get-ADAnalyzerLocalAdminGpo -InputObject $provided)
            $finding = @($rows | Where-Object RuleId -eq GPO.StoredSecret)[0]
            Assert-Equal $true $finding.Observed
            Assert-NoSecret $xml.OuterXml
            Assert-NoSecret $rows
            $first = ConvertTo-ADAnalyzerSecretRecord $record
            $second = ConvertTo-ADAnalyzerSecretRecord $first
            Assert-Equal $true $first.SecretPresent
            Assert-Equal (ConvertTo-Json -InputObject $first -Compress) (ConvertTo-Json -InputObject $second -Compress)
            Assert-Equal $before (ConvertTo-Json -InputObject $provided -Depth 50 -Compress)
        }
    }
    $binaryPolicyRoot = Join-Path $script:Temporary 'offline-binary-presence'
    $binaryPolicyFile = Join-Path $binaryPolicyRoot 'Machine/Registry.pol'
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($binaryPolicyFile))
    $fixtureBytes = [Text.Encoding]::ASCII.GetBytes('AUXILIARY_FIXTURE_SECRET_8')
    $registryWriter = [IO.BinaryWriter]::new([IO.File]::Create($binaryPolicyFile))
    try {
        $registryWriter.Write([Text.Encoding]::ASCII.GetBytes('PReg'))
        $registryWriter.Write([uint32]1)
        $registryWriter.Write([uint16][char]'[')
        $registryWriter.Write([Text.Encoding]::Unicode.GetBytes('Software\Fixture' + [char]0))
        $registryWriter.Write([uint16][char]';')
        $registryWriter.Write([Text.Encoding]::Unicode.GetBytes('DefaultPassword' + [char]0))
        $registryWriter.Write([uint16][char]';')
        $registryWriter.Write([uint32]3)
        $registryWriter.Write([uint16][char]';')
        $registryWriter.Write([uint32]$fixtureBytes.Length)
        $registryWriter.Write([uint16][char]';')
        $registryWriter.Write($fixtureBytes)
        $registryWriter.Write([uint16][char]']')
    }
    finally {
        $registryWriter.Dispose()
    }
    $nativeBinaryReport = [pscustomobject]@{
        Gpo = $script:ReportA.Gpo.PSObject.Copy()
        Policy = [ADAnalyzerGpoReader]::new().Read($binaryPolicyRoot)
    }
    $binaryReports = [ordered]@{
        Native = $nativeBinaryReport
        Json = ConvertTo-Json -InputObject $nativeBinaryReport -Depth 20 | ConvertFrom-Json
    }
    foreach ($inputKind in $binaryReports.Keys) {
        foreach ($entryPoint in @('Command', 'Standalone')) {
            Invoke-AuxiliaryTest ('strict offline GPO XML Type 3 presence via {0} with {1} input' -f $entryPoint, $inputKind) {
                Set-StrictMode -Version Latest
                $provided = $binaryReports[$inputKind]
                Assert-Equal 1 $provided.Policy.RegistrySettings.Count
                $inputRow = $provided.Policy.RegistrySettings[0]
                Assert-True (
                    $inputRow.Type -eq 3 -and
                    $inputRow.SecretPresent -is [bool] -and
                    $inputRow.SecretPresent -and
                    $null -eq $inputRow.PSObject.Properties['Value']
                ) 'The reader fixture did not supply a Type 3 presence-only row.'
                $before = ConvertTo-Json -InputObject $provided -Depth 20 -Compress

                $text = if ($entryPoint -ceq 'Command') {
                    Get-ADAnalyzerGpoXml -InputObject $provided
                }
                else {
                    & (Join-Path $RepositoryRoot 'etc/Get-GPOXML.ps1') -InputObject $provided
                }
                $xml = [xml]$text
                $xpath = '/GPO/Computer/ExtensionData[Name="Registry"]/Extension/Record'
                $records = $xml.SelectNodes($xpath)
                Assert-Equal 1 $records.Count
                $record = $records[0]
                Assert-True ($record.GetAttribute('SecretPresent') -ceq 'true') 'XML lost the positive presence indicator.'
                Assert-True ($null -eq $record.SelectSingleNode('./Value')) 'XML retained a Value for a secret.'
                Assert-Equal '3' $record.SelectSingleNode('./Type').PSBase.InnerText
                Assert-Equal 'HKLM\Software\Fixture\DefaultPassword' $record.SelectSingleNode('./Name').PSBase.InnerText
                Assert-NoSecret $text
                Assert-True (
                    -not $text.Contains([Convert]::ToBase64String($fixtureBytes))
                ) 'XML contained the encoded fixture data.'

                $after = ConvertTo-Json -InputObject $provided -Depth 20 -Compress
                Assert-True ($after -ceq $before) 'Offline XML changed the caller report.'
                Assert-Equal 0 $script:Imports.Count
                Assert-Equal 0 $script:LookupCalls.Count
                Assert-Equal 0 $script:ReportCalls.Count
            }
        }
    }

    Invoke-AuxiliaryTest 'strict standalone GPO XML retains offline INI secret presence' {
        $iniPolicyRoot = Join-Path $script:Temporary 'offline-ini-presence'
        $iniPolicyFile = Join-Path $iniPolicyRoot 'Machine/fixture.ini'
        Write-FixtureText $iniPolicyFile ("[Fixture]" + [Environment]::NewLine + 'Password=AUXILIARY_FIXTURE_SECRET_8')
        $provided = [pscustomobject]@{
            Gpo = $script:ReportA.Gpo.PSObject.Copy()
            Policy = [ADAnalyzerGpoReader]::new().Read($iniPolicyRoot)
        }

        Set-StrictMode -Version Latest
        Assert-Equal 0 $provided.Policy.RegistrySettings.Count
        Assert-Equal 1 $provided.Policy.IniSettings.Count
        $inputRow = $provided.Policy.IniSettings[0]
        Assert-True (
            -not $inputRow.Analyzed -and
            $inputRow.SecretPresent -is [bool] -and
            $inputRow.SecretPresent -and
            $null -eq $inputRow.PSObject.Properties['Value']
        ) 'The reader fixture did not supply an INI presence-only row.'
        $before = ConvertTo-Json -InputObject $provided -Depth 20 -Compress

        $text = & (Join-Path $RepositoryRoot 'etc/Get-GPOXML.ps1') -InputObject $provided
        $xml = [xml]$text
        $xpath = '/GPO/Computer/ExtensionData[Name="Ini"]/Extension/Record'
        $records = $xml.SelectNodes($xpath)
        Assert-Equal 1 $records.Count
        $record = $records[0]
        $presence = $record.SelectSingleNode('./SecretPresent')
        Assert-True (
            $null -ne $presence -and $presence.PSBase.InnerText -ceq 'true'
        ) 'INI XML lost the positive presence indicator.'
        Assert-True ($null -eq $record.SelectSingleNode('./Value')) 'INI XML retained a Value for a secret.'
        Assert-Equal ($inputRow.Source + ': [Fixture] Password') $record.SelectSingleNode('./Name').PSBase.InnerText
        Assert-NoSecret $text

        $after = ConvertTo-Json -InputObject $provided -Depth 20 -Compress
        Assert-True ($after -ceq $before) 'Offline INI XML changed the caller report.'
        Assert-Equal 0 $script:Imports.Count
        Assert-Equal 0 $script:LookupCalls.Count
        Assert-Equal 0 $script:ReportCalls.Count
    }

    Invoke-AuxiliaryTest 'offline GPO XML isolates malformed rows under strict uncaught Continue' {
        $fixture = Join-Path $script:Temporary 'offline-xml-row-isolation.ps1'
        Write-FixtureText $fixture @'
param([string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
$xmlScript = Join-Path $RepositoryRoot 'etc/Get-GPOXML.ps1'
. $xmlScript

function Import-Module {
    throw 'The offline fixture attempted to import a live provider.'
}

Set-StrictMode -Version Latest

function Test-Record([Xml.XmlElement]$Record, [string]$Label, [string]$Value) {
    $nameNode = $Record.SelectSingleNode('./Name')
    $valueNode = $Record.SelectSingleNode('./Value')
    return (
        $null -ne $nameNode -and
        $null -ne $valueNode -and
        $nameNode.PSBase.InnerText -ceq $Label -and
        $valueNode.PSBase.InnerText -ceq $Value
    )
}

function New-OfflinePolicy {
    return [pscustomobject]@{
        Path = 'fixture'
        SysvolVersion = 1
        SecuritySettings = @()
        RegistrySettings = @()
        IniSettings = @()
        XmlFiles = @()
        Files = @()
        UnparsedFiles = @()
    }
}

function New-OfflineReport([object]$Policy, [string]$InputShape) {
    $report = [pscustomobject]@{
        Gpo = [pscustomobject]@{
            Id = [guid]'11111111-1111-1111-1111-111111111111'
            DisplayName = 'Fixture'
            Domain = 'example.invalid'
            Server = 'dc.example.invalid'
            Flags = 0
            Version = 1
            Links = @()
        }
        Policy = $Policy
    }
    if ($InputShape -eq 'Json') {
        return (ConvertTo-Json -InputObject $report -Depth 16 -Compress | ConvertFrom-Json)
    }
    return $report
}

function Test-OfflineRow(
    [string]$Kind,
    [string]$Missing,
    [string]$Position,
    [string]$InputShape,
    [string]$EntryPoint
) {
    $prior = [pscustomobject]@{
        Scope = 'Computer'
        Hive = 'HKLM'
        Key = 'Software\Fixture'
        ValueName = 'Prior'
        Type = 7
        Source = 'Machine/fixture.ini'
        Section = 'Fixture'
        Name = 'Prior'
        Analyzed = $false
        Value = 'prior-value'
    }
    $current = $prior.PSObject.Copy()
    $current.Name = 'Current'
    $current.ValueName = 'Current'
    $current.Value = 'current-value'
    $current.PSObject.Properties.Remove($Missing)
    $tail = $prior.PSObject.Copy()
    $tail.Name = 'Tail'
    $tail.ValueName = 'Tail'
    $tail.Value = 'tail-value'
    $rows = @(
        if ($Position -eq 'Middle') {
            $prior
        }
        $current
        $tail
    )

    $policy = New-OfflinePolicy
    if ($Kind -eq 'Registry') {
        $policy.RegistrySettings = $rows
        $prefix = 'HKLM\Software\Fixture\'
    }
    else {
        $policy.IniSettings = $rows
        $prefix = 'Machine/fixture.ini: [Fixture] '
    }
    $report = New-OfflineReport $policy $InputShape
    $before = ConvertTo-Json -InputObject $report -Depth 16 -Compress

    # There must be no enclosing try around the native Continue call.
    $ErrorActionPreference = 'Continue'
    $stream = @(
        if ($EntryPoint -eq 'Command') {
            Get-ADAnalyzerGpoXml -InputObject $report 2>&1
        }
        else {
            & $xmlScript -InputObject $report 2>&1
        }
    )
    $ErrorActionPreference = 'Stop'
    $scenario = "$Kind $Missing $Position $InputShape $EntryPoint"
    if ($stream.Count -ne 2 -or
        $stream[0] -isnot [Management.Automation.ErrorRecord] -or
        ($stream[0].FullyQualifiedErrorId -split ',', 2)[0] -cne 'PropertyNotFoundStrict' -or
        $stream[0].Exception.GetBaseException().Message -notlike ("*'{0}'*" -f $Missing) -or
        $stream[1] -isnot [string]) {
        throw "$scenario did not emit one missing-field error followed by XML."
    }
    if ((ConvertTo-Json -InputObject $report -Depth 16 -Compress) -cne $before) {
        throw "$scenario changed the prefetched report."
    }

    $document = [xml]$stream[1]
    $records = $document.SelectNodes(('/GPO/Computer/ExtensionData[Name="{0}"]/Extension/Record' -f $Kind))
    $index = $rows.Count - 2
    if ($records.Count -ne $rows.Count -or
        ($index -eq 1 -and -not (Test-Record $records[0] ($prefix + 'Prior') 'prior-value')) -or
        -not (Test-Record $records[($index + 1)] ($prefix + 'Tail') 'tail-value')) {
        throw "$scenario changed its valid neighboring rows."
    }

    $label = if ($Missing -eq 'Value') {
        $prefix + 'Current'
    }
    else {
        ''
    }
    $value = if ($Missing -eq 'Value') {
        ''
    }
    else {
        'current-value'
    }
    if (-not (Test-Record $records[$index] $label $value)) {
        return $scenario
    }
}

function Test-OfflineSecurityRow([string]$Position, [string]$InputShape, [string]$EntryPoint) {
    $prior = [pscustomobject]@{
        Scope = 'Computer'
        Kind = 'Account'
        Name = 'Prior'
        Value = 'prior-setting'
    }
    $malformed = [pscustomobject]@{
        Scope = 'Computer'
        Name = 'Malformed'
        Value = 'malformed-setting'
        ValueValid = $false
    }
    $tail = [pscustomobject]@{
        Scope = 'Computer'
        Kind = 'Account'
        Name = 'Tail'
        Value = 'tail-setting'
        ValueValid = $true
    }
    $presence = [pscustomobject]@{
        Scope = 'Computer'
        Kind = 'Account'
        Name = 'Fixture\DefaultPassword'
        Source = 'Machine/fixture.inf'
        SecretPresent = $true
    }
    $policy = New-OfflinePolicy
    $policy.SecuritySettings = @(
        if ($Position -eq 'Middle') {
            $prior
        }
        $malformed
        $tail
        $presence
    )
    $report = New-OfflineReport $policy $InputShape
    $before = ConvertTo-Json -InputObject $report -Depth 16 -Compress

    $ErrorActionPreference = 'Continue'
    $stream = @(
        if ($EntryPoint -eq 'Command') {
            Get-ADAnalyzerGpoXml -InputObject $report 2>&1
        }
        else {
            & $xmlScript -InputObject $report 2>&1
        }
    )
    $ErrorActionPreference = 'Stop'
    $scenario = "Security missing Kind $Position $InputShape $EntryPoint"
    if ((ConvertTo-Json -InputObject $report -Depth 16 -Compress) -cne $before) {
        throw "$scenario changed its prefetched report."
    }
    $reports = @($stream | Where-Object { $_ -is [string] })
    if ($reports.Count -ne 1) {
        return "$scenario did not return one XML report."
    }

    $document = [xml]$reports[0]
    $extension = $document.SelectSingleNode('/GPO/Computer/ExtensionData[Name="Security"]/Extension')
    $priorNode = $extension.SelectSingleNode('./Account[Name="Prior"]')
    if ($null -ne $priorNode -and $null -ne $priorNode.SelectSingleNode('./ValueValid')) {
        return "$scenario copied invalidity to the prior Account row."
    }
    $names = @($extension.SelectNodes('./*/Name') | ForEach-Object { $_.PSBase.InnerText })
    $expectedNames = @(
        if ($Position -eq 'Middle') {
            'Prior'
        }
        'Tail'
        'Fixture\DefaultPassword'
    )
    if ($extension.SelectNodes('./*').Count -ne $expectedNames.Count -or
        ($names -join '|') -cne ($expectedNames -join '|')) {
        return "$scenario changed the surviving record order or rendered the malformed row."
    }
    if ($null -ne $priorNode -and $priorNode.SelectSingleNode('./SettingString').PSBase.InnerText -cne 'prior-setting') {
        return "$scenario changed the prior Account value."
    }
    $tailNode = $extension.SelectSingleNode('./Account[Name="Tail"]')
    if ($tailNode.SelectSingleNode('./SettingString').PSBase.InnerText -cne 'tail-setting' -or
        $tailNode.SelectSingleNode('./ValueValid').PSBase.InnerText -cne 'true') {
        return "$scenario changed the valid tail Account row."
    }
    $presenceNode = $extension.SelectSingleNode('./Account[Name="Fixture\DefaultPassword"]')
    if ($presenceNode.GetAttribute('SecretPresent') -cne 'true' -or
        $null -ne $presenceNode.SelectSingleNode('./Value|./SettingString') -or
        $presenceNode.SelectSingleNode('./Source').PSBase.InnerText -cne 'Machine/fixture.inf') {
        return "$scenario changed the valid presence-only row."
    }

    if ($stream.Count -ne 2 -or
        $stream[0] -isnot [Management.Automation.ErrorRecord] -or
        ($stream[0].FullyQualifiedErrorId -split ',', 2)[0] -cne 'PropertyNotFoundStrict' -or
        $stream[0].Exception.GetBaseException().Message -notlike "*'Kind'*" -or
        $stream[1] -isnot [string]) {
        return "$scenario did not emit just the primary Kind error followed by XML."
    }
}

$fields = [ordered]@{
    Registry = @('Value', 'Hive', 'Key', 'ValueName')
    Ini = @('Value', 'Source', 'Section', 'Name')
}
$count = 0
$mismatches = @(foreach ($kind in $fields.Keys) {
        foreach ($field in $fields[$kind]) {
            foreach ($position in @('First', 'Middle')) {
                foreach ($shape in @('Native', 'Json')) {
                    foreach ($entry in @('Command', 'Standalone')) {
                        Test-OfflineRow $kind $field $position $shape $entry
                        $count++
                    }
                }
            }
        }
    })
$mismatches += @(foreach ($position in @('First', 'Middle')) {
        foreach ($shape in @('Native', 'Json')) {
            foreach ($entry in @('Command', 'Standalone')) {
                Test-OfflineSecurityRow $position $shape $entry
                $count++
            }
        }
    })
if ($mismatches.Count) {
    throw ('{0} of {1} offline row isolation cases failed: {2}' -f
        $mismatches.Count, $count, ($mismatches -join ', '))
}
Write-Output ('PASS offline XML row isolation ' + $count)
'@
        $executable = (Get-Process -Id $PID).Path
        $arguments = @(
            '-NoLogo'
            '-NoProfile'
            '-NonInteractive'
            '-File'
            $fixture
            '-RepositoryRoot'
            $RepositoryRoot
        )
        $fixtureErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $output = @(& $executable @arguments 2>&1)
            $fixtureExitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $fixtureErrorPreference
        }

        if ($fixtureExitCode -ne 0) {
            throw ($output -join [Environment]::NewLine)
        }
        Assert-True (
            $output.Count -eq 1 -and $output[0] -ceq 'PASS offline XML row isolation 72'
        ) 'The isolated process did not execute all offline XML row cases.'
    }

    Invoke-AuxiliaryTest 'XML retains actual identity and Unicode metadata without fabricating optional fields' {
        $metadata = $script:ReportA.Gpo.PSObject.Copy()
        $metadata.PSObject.Properties.Remove('Domain')
        $metadata.PSObject.Properties.Remove('Server')
        $metadata.Flags = 0
        $xml = [xml](Get-ADAnalyzerGpoXml -InputObject ([pscustomobject]@{
                    Gpo = $metadata
                    Policy = $script:ReportA.Policy
                }))
        Assert-Equal ([string]$metadata.Id) ([string]$xml.GPO.Id)
        Assert-Equal $metadata.DisplayName ([string]$xml.GPO.DisplayName)
        Assert-Equal '0' ([string]$xml.GPO.Flags)
        Assert-Equal $null $xml.SelectSingleNode('/GPO/Domain')
        Assert-Equal $null $xml.SelectSingleNode('/GPO/Server')
        $live = [xml](Get-ADAnalyzerGpoXml -Domain example.invalid -Guid $script:ReportA.Gpo.Id)
        Assert-Equal ([string]$script:ReportA.Gpo.Id) ([string]$live.GPO.Id)
        Assert-Equal $script:ReportA.Gpo.DisplayName ([string]$live.GPO.DisplayName)
    }
    Invoke-AuxiliaryTest 'JSON report roundtrip preserves binary registry encoding and inventory identities' {
        $policy = $script:ReportA.Policy.PSObject.Copy()
        $policy.RegistrySettings = @([pscustomobject]@{
                Scope = 'Computer'
                Hive = 'HKLM'
                Key = 'Software\Fixture'
                ValueName = 'Bytes'
                Type = 3
                Value = [byte[]]@(1, 2)
                Source = 'Machine/Registry.pol'
                KeyOnly = $false
            })
        $provided = [pscustomobject]@{
            Gpo = $script:ReportA.Gpo
            Policy = $policy
        }
        $json = $provided | ConvertTo-Json -Depth 100 | ConvertFrom-Json
        $originalValue = $json.Policy.RegistrySettings[0].Value
        $originalType = $originalValue.GetType()
        $before = ConvertTo-Json -InputObject $json -Depth 100 -Compress
        $native = [xml](Get-ADAnalyzerGpoXml -InputObject $provided)
        $roundtrip = [xml](Get-ADAnalyzerGpoXml -InputObject $json)
        Assert-Equal $originalType $json.Policy.RegistrySettings[0].Value.GetType()
        Assert-True ([object]::ReferenceEquals($originalValue,
                $json.Policy.RegistrySettings[0].Value)) 'XML replaced the caller binary array'
        $xpath = '//Record[Name="HKLM\Software\Fixture\Bytes"]/Value'
        Assert-Equal 'AQI=' $native.SelectSingleNode($xpath).InnerText
        Assert-Equal $native.SelectSingleNode($xpath).InnerText $roundtrip.SelectSingleNode($xpath).InnerText
        $a = @(Get-ADAnalyzerLocalAdminGpo -InputObject $provided)
        $b = @(Get-ADAnalyzerLocalAdminGpo -InputObject $json)
        Assert-Equal ($a.CheckId -join ',') ($b.CheckId -join ',')
        Assert-NoSecret $b
        Assert-Equal $originalType $json.Policy.RegistrySettings[0].Value.GetType()
        Assert-True ([object]::ReferenceEquals($originalValue,
                $json.Policy.RegistrySettings[0].Value)) 'Inventory replaced the caller binary array'
        Assert-Equal $before (ConvertTo-Json -InputObject $json -Depth 100 -Compress)
    }
    Invoke-AuxiliaryTest 'unsupported dictionary rows and unreadable provided XML fail before replacing bytes' {
        foreach ($policy in @(
                [pscustomobject]@{
                    Files = @()
                    RegistrySettings = @(@{
                            Scope = 'Computer'
                            ValueName = 'DefaultPassword'
                            Value = 'AUXILIARY_FIXTURE_SECRET_8'
                        })
                    SecuritySettings = @()
                    IniSettings = @()
                    XmlFiles = @()
                }
                [pscustomobject]@{
                    Files = @()
                    RegistrySettings = @()
                    SecuritySettings = @()
                    IniSettings = @()
                    XmlFiles = @([pscustomobject]@{
                            Scope = 'Computer'
                            Kind = 'Preferences'
                            Path = 'bad.xml'
                            Xml = '<!DOCTYPE Groups [<!ENTITY secret "AUXILIARY_FIXTURE_SECRET_8">]><Groups>&secret;</Groups>'
                        })
                }
            )) {
            $provided = [pscustomobject]@{
                Gpo = $script:ReportA.Gpo
                Policy = $policy
            }
            foreach ($tool in @('Get-ADAnalyzerGpoXml', 'Get-ADAnalyzerLocalAdminGpo')) {
                $path = Join-Path $script:Temporary 'invalid-provided.txt'
                Write-FixtureText $path 'previous report'
                $before = Get-BytesFingerprint $path
                $error = Assert-Throws { & $tool -InputObject $provided -OutputPath $path }
                Assert-Equal $before (Get-BytesFingerprint $path)
                Assert-NoSecret $error.Exception.Message
            }
        }
    }
    Invoke-AuxiliaryTest 'directory and CSV serialization failures preserve the previous destination' {
        $path = Join-Path $script:Temporary 'serialization.csv'
        Write-FixtureText $path 'previous report'
        $before = Get-BytesFingerprint $path
        $script:LookupFails = $true
        $null = Assert-Throws { Get-ADAnalyzerGpoXml -Domain example.invalid -Name one -OutputPath $path }
        Assert-Equal $before (Get-BytesFingerprint $path)

        function script:ConvertTo-Csv {
            [CmdletBinding()]param(
                [Parameter(ValueFromPipeline)]$InputObject,
                [switch]$NoTypeInformation

            ) process {
                throw 'fixture serialization failure'
            }
        }
        try {
            $null = Assert-Throws { Get-ADAnalyzerLocalAdminGpo -InputObject $script:ReportA -OutputPath $path }
            Assert-Equal $before (Get-BytesFingerprint $path)
        }
        finally {
            Remove-Item Function:ConvertTo-Csv
        }
    }
    Invoke-AuxiliaryTest 'successful populated CSV export recovers after injected serialization failure' {
        Assert-Equal Cmdlet (Get-Command ConvertTo-Csv).CommandType
        $path = Join-Path $script:Temporary 'serialization-recovery.csv'
        $rows = @(Get-ADAnalyzerLocalAdminGpo -InputObject $script:ReportA -OutputPath $path)
        $csv = @(Import-Csv -LiteralPath $path)
        Assert-True ($rows.Count -gt 0) 'Recovery fixture produced no inventory'
        Assert-Equal $rows.Count $csv.Count
        Assert-Equal (($rows.RuleId | Sort-Object) -join ',') (($csv.RuleId | Sort-Object) -join ',')
        Assert-NoSecret ([IO.File]::ReadAllText($path))
    }
    foreach ($mode in @('Success',
            'Refused',
            'Throw',
            'Nonterminating',
            'Malformed',
            'Selection',
            'Inert',
            'Validation',
            'Class',
            'Csv',
            'ExportFailures',
            'WhatIf',
            'Cli')) {
        Invoke-AuxiliaryTest ('connection CSV contract: ' + $mode) {
            $childArguments = @(
                '-NoLogo'
                '-NoProfile'
                '-NonInteractive'
                '-File'
                (Join-Path $RepositoryRoot 'tests/ConnectionCsvFixture.ps1')
                '-RepositoryRoot'
                $RepositoryRoot
                '-WorkingDirectory'
                (Join-Path $script:Temporary ('connection-csv-' + $mode))
                '-Mode'
                $mode
            )
            $output = @(& (Get-Process -Id $PID).Path @childArguments)
            Assert-Equal 0 $LASTEXITCODE
            Assert-True (($output -join ' ') -match ('PASS connection CSV ' + $mode)) 'Connection CSV child did not finish'
        }
    }
    Invoke-AuxiliaryTest 'an empty all-policy selection exports explicit CSV headers and no fabricated rows' {
        $script:Candidates = @()
        $path = Join-Path $script:Temporary 'no-policies.csv'
        $rows = @(Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -All -OutputPath $path)
        Assert-Equal 0 $rows.Count
        Assert-Equal 0 @(Import-Csv -LiteralPath $path).Count
        Assert-True ((Get-Content `
                    -LiteralPath $path `
                    -Raw) -match '"RuleId","Target","Status","Severity","Evidence"') 'Empty CSV header missing'
        Assert-Equal 0 $script:ReportCalls.Count
    }
    Invoke-AuxiliaryTest 'clean live callers need only public module APIs and retain private helper scope' {
        $fixture = Join-Path $script:Temporary 'clean-public-api.ps1'
        Write-FixtureText $fixture @'
param([string]$Root)
$ErrorActionPreference='Stop'
$trace = [Collections.Generic.List[string]]::new()
$module=New-Module -Name ADAnalyzerPublicFixture -ArgumentList $Root, $trace -ScriptBlock {
    param($Root, $Trace)
    foreach($file in @('ADProfile','ADGpo','ADPolicyAnalysis','ADOperations')){. (Join-Path $Root ('bin/'+$file+'.ps1'))}
    function Get-ADAnalyzerGpo {
        param($Domain,$Server,$Credential,$Name,[guid]$Guid,[switch]$All)
        $Trace.Add('Catalog')
        [pscustomobject]@{Id=[guid]'11111111-1111-1111-1111-111111111111';DisplayName=$Name;Domain=$Domain;Server=$Server;Flags=0;Version=1;Links=@()}
    }
    function Get-ADAnalyzerGpoReport {
        param($Gpo,$Credential,[switch]$AsObject)
        $Trace.Add('Read')
        if ($Gpo.DisplayName -eq 'failure') {
            throw 'fixture read failure'
        }
        $mismatch = $Gpo.DisplayName -in 'clear-mismatch', 'present-mismatch'
        $version = 1
        if ($mismatch) {
            $version = 2
            Write-Warning 'Fixture directory and SYSVOL versions differ.'
        }
        elseif ($Gpo.DisplayName -eq 'missing-version') {
            $version = $null
        }
        $xml = @()
        if ($Gpo.DisplayName -eq 'present-mismatch') {
            $xml = @([pscustomobject]@{
                Scope = 'Computer'
                Kind = 'Preferences'
                Path = 'Machine/Preferences/Groups/Groups.xml'
                Xml = '<Groups><User uid="fixture"><Properties cpasswordPresent="true" /></User></Groups>'
            })
        }
        $report = [ADAnalyzerGpoReportService]::new().BuildReport(@{
            Gpo = $Gpo
            VersionMismatch = $mismatch
            Policy = [pscustomobject]@{
                Files = @()
                UnparsedFiles = @()
                SecuritySettings = @()
                RegistrySettings = @()
                IniSettings = @()
                XmlFiles = $xml
                SysvolVersion = $version
            }
        })
        if ($Gpo.DisplayName -ceq 'missing-marker') {
            $report.PSObject.Properties.Remove('VersionMismatch')
        }
        return $report
    }
    Export-ModuleMember -Function Get-ADAnalyzerGpo,Get-ADAnalyzerGpoReport,Test-ADAnalyzerGpoPolicy,Import-ADAnalyzerProfile,Export-ADAnalyzerAssessment
}
Microsoft.PowerShell.Core\Import-Module $module -Global
function Import-Module {
    [CmdletBinding()]param($Name)
    if([IO.Path]::GetFileName([string]$Name) -ne 'ADEnvironment.psd1'){throw 'Unexpected import'}
    $trace.Add('Import')
}
if(Get-Command New-ADAnalyzerCheck -ErrorAction SilentlyContinue){throw 'Private check helper leaked from fixture module'}
if(Get-Command ConvertTo-ADAnalyzerSafeData -ErrorAction SilentlyContinue){throw 'Private projection helper leaked from fixture module'}
if (Get-Command Set-ADAnalyzerUnverifiedCredentialAbsence -ErrorAction SilentlyContinue) {
    throw 'Private credential coverage helper leaked from fixture module.'
}
. (Join-Path $Root 'etc/Get-LocalAdminGPO.ps1')
$rows=@(Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -Name success)
if($rows.Count -lt 3 -or $rows[0].MetadataStatus -ne 'Collected'){throw 'Clean public live call failed'}
foreach ($case in @(
        @{ Name = 'clear-mismatch'; Status = 'Unknown'; Present = $null; Warns = $true }
        @{ Name = 'present-mismatch'; Status = 'Fail'; Present = $true; Warns = $true }
        @{ Name = 'success'; Status = 'Pass'; Present = $false; Warns = $false }
        @{ Name = 'missing-version'; Status = 'Pass'; Present = $false; Warns = $false }
        @{ Name = 'missing-marker'; Status = 'Pass'; Present = $false; Warns = $false }
    )) {
    $trace.Clear()
    $warnings = @()
    $rows = @(Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -Name $case.Name -WarningVariable warnings)
    if (($trace -join '|') -cne 'Import|Catalog|Read') {
        throw "Unexpected native acquisition for $($case.Name)."
    }
    $credential = @($rows | Where-Object RuleId -CEQ 'GPO.Preferences.CPassword')
    if ($credential.Count -ne 1 -or $credential[0].Status -cne $case.Status -or
        -not [object]::Equals($case.Present, $credential[0].Observed) -or
        -not [object]::Equals($case.Present, $credential[0].Evidence.RuleEvidence.SecretPresent) -or
        $credential[0].MetadataStatus -cne 'Collected' -or $warnings.Count -ne [int]$case.Warns) {
        throw "Unexpected native credential outcome for $($case.Name). Expected $($case.Status), observed $($credential.Status -join ',')."
    }
}
$failure=@(Get-ADAnalyzerLocalAdminGpo -Domain example.invalid -Name failure | Where-Object RuleId -eq GPO.READ)
if($failure.Count -ne 1 -or $failure[0].Status -ne 'Unreadable'){throw 'Clean read-error helper failed'}
if(Get-Command New-ADAnalyzerCheck -ErrorAction SilentlyContinue){throw 'Adapter check helper escaped its call'}
if(Get-Command ConvertTo-ADAnalyzerSafeData -ErrorAction SilentlyContinue){throw 'Adapter projection helper escaped its call'}
if (Get-Command Set-ADAnalyzerUnverifiedCredentialAbsence -ErrorAction SilentlyContinue) {
    throw 'Adapter credential coverage helper escaped its call.'
}
Write-Output 'PASS clean public API boundary'
'@
        $output = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File $fixture -Root $RepositoryRoot
        Assert-Equal 0 $LASTEXITCODE
        Assert-True (($output -join ' ') -match 'PASS clean public API boundary') 'Clean child did not finish'
    }
    $legacyFixture = Join-Path $script:Temporary 'legacy-export-fixture.ps1'
    Write-FixtureText $legacyFixture @'
param([string]$Root,[string]$Script,[string]$Mode,[string]$Work)
$ErrorActionPreference='Stop'
Microsoft.PowerShell.Core\Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
. (Join-Path $Root 'bin/ADFile.ps1')
$null=[IO.Directory]::CreateDirectory($Work);$path=Join-Path $Work 'report.csv'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Root ('etc/'+$Script)),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors.Message -join '; ')}
$types=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.TypeDefinitionAst]},$true))
if($Mode -eq 'Export'){$types=@($types | Where-Object Name -eq Collection)}
if(-not $types.Count){throw 'Fixture class extraction failed'}
function Assert-Legacy($Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Fingerprint-Legacy {[System.Convert]::ToBase64String([IO.File]::ReadAllBytes($path))}
$body=if($Mode -eq 'Export'){
    {
        $row=if($Script -eq 'Get-NTLMEvents.ps1'){
            [pscustomobject]@{Server=('server '+[char]0x00FC+' "quoted"');EventID='4624';LogName='Security';Time='fixture';UserName='fixture';WorkstationName='work';LogonType=3;ImpersonationLevel=2}
        }else{[pscustomobject]@{iteration=1;url='https://fixture.invalid/a,"quoted"';status='Success';seconds=1.25;timestamp='2026-01-01 00:00:00Z'}}
        $collection=[Collection]::new();$null=$collection.Add($row)
        $collection.Export($path);$copy=@(Import-Csv -LiteralPath $path)
        Assert-Legacy ($copy.Count -eq 1) 'Populated CSV row count changed'
        foreach($property in $row.PSObject.Properties){Assert-Legacy ([string]$copy[0].($property.Name) -ceq [string]$property.Value) ('CSV value changed: '+$property.Name)}
        $preference=$ErrorActionPreference
        try{
            $ErrorActionPreference='Continue'
            function ConvertTo-Csv {
                [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject,[switch]$NoTypeInformation)
                process{if($script:ExportFaultMode -eq 'Terminating'){throw 'fixture conversion failure'};Write-Error 'fixture conversion failure'}
            }
            function Export-Csv {
                [CmdletBinding(SupportsShouldProcess=$true)]param([Parameter(ValueFromPipeline)]$InputObject,$Path,[switch]$NoTypeInformation,$Encoding,[switch]$Force)
                process{if($script:ExportFaultMode -eq 'Terminating'){throw 'fixture conversion failure'};Write-Error 'fixture conversion failure'}
            }
            foreach($script:ExportFaultMode in @('Terminating','NonTerminating')){
                [IO.File]::WriteAllText($path,('previous '+[char]0x03A9));$before=Fingerprint-Legacy
                $caught=$false;try{$collection.Export($path)}catch{$caught=$true}
                Assert-Legacy $caught 'Conversion failure was reported as success'
                Assert-Legacy ([IO.File]::Exists($path) -and (Fingerprint-Legacy) -ceq $before) 'Conversion failure destroyed previous bytes'
            }
        }finally{Remove-Item Function:ConvertTo-Csv,Function:Export-Csv;$ErrorActionPreference=$preference}
        $empty=[Collection]::new();$empty.Export($path)
        Assert-Legacy ([IO.File]::Exists($path) -and @(Import-Csv -LiteralPath $path).Count -eq 0) 'Empty export removed or retained stale rows'
        $headers=if($Script -eq 'Get-NTLMEvents.ps1'){'"Server","EventID","LogName","Time","UserName","WorkstationName","LogonType","ImpersonationLevel"'}else{'"iteration","url","status","seconds","timestamp"'}
        Assert-Legacy ([IO.File]::ReadAllText($path).Trim() -eq $headers) 'Empty CSV schema changed'
        if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){
            [IO.File]::WriteAllText($path,'previous locked report');$before=Fingerprint-Legacy
            $held=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{$caught=$false;try{$collection.Export($path)}catch{$caught=$true}}finally{$held.Dispose()}
            Assert-Legacy ($caught -and (Fingerprint-Legacy) -ceq $before) 'Locked export failed to preserve its destination'
        }
        Assert-Legacy ([IO.Directory]::GetFiles($Work).Count -eq 1) 'Exporter silently renamed output or left a staging file'
    }.ToString()
}else{
    {
        $ErrorActionPreference='Continue'
        [IO.File]::WriteAllText($path,'previous query report');$before=Fingerprint-Legacy
        $script:QueryCalls=0
        function Get-Credential {
            [CmdletBinding()]param($UserName,$Message)
            [pscredential]::new('fixture',(ConvertTo-SecureString 'fixture-only' -AsPlainText -Force))
        }
        function Get-WinEvent {
            [CmdletBinding()]param($FilterHashtable,$Credential,$ComputerName)
            $script:QueryCalls++
            Write-Error 'fixture event query failure'
        }
        function Invoke-RestMethod {
            [CmdletBinding()]param($Uri,$Method,$WebSession,[switch]$UseBasicParsing,$UserAgent,[Alias('ConnectionTimeoutSeconds')]$TimeoutSec,$OperationTimeoutSeconds,$SslProtocol)
            $script:QueryCalls++
            Write-Error 'fixture measurement failure'
        }
        $caught=$false;$failureMessage=''
        try{
            if($Script -eq 'Get-NTLMEvents.ps1'){$target=[Target]::Scan([Collections.ArrayList]@('fixture-host'),@{},'fixture')}
            else{
                $target=[Target]::new(@{},@{limit=1;wait=0})
                $target.Analyze('https://fixture.invalid/')
            }
            $target.Export($path)
        }catch{$caught=$true;$failureMessage=$_.Exception.Message}
        $marker=if($Script -eq 'Get-NTLMEvents.ps1'){'fixture event query failure'}else{'fixture measurement failure'}
        Assert-Legacy ($script:QueryCalls -eq 1 -and $failureMessage.Contains($marker)) 'Fixture did not reach and propagate the intended query failure'
        Assert-Legacy ($caught -and [IO.File]::Exists($path) -and (Fingerprint-Legacy) -ceq $before) 'Failed query reached export or changed prior bytes'
    }.ToString()
}
$source="using namespace System.Collections"+[Environment]::NewLine+"using namespace System.Collections.Specialized"+[Environment]::NewLine+($types.Extent.Text -join [Environment]::NewLine)+[Environment]::NewLine+$body
. ([scriptblock]::Create($source))
Write-Output ('PASS legacy '+$Script+' '+$Mode)
'@
    foreach ($legacyScript in @('Get-NTLMEvents.ps1', 'Test-SAMLProtectedResponseTimes.ps1')) {
        foreach ($legacyMode in @('Export', 'Query')) {
            Invoke-AuxiliaryTest ('legacy ' + $legacyScript + ' ' + $legacyMode + ' preserves reports on failures and supports empty data') {
                $work = Join-Path $script:Temporary ([guid]::NewGuid().ToString('N'))
                $output = & (Get-Process `
                        -Id $PID).Path `
                    -NoLogo `
                    -NoProfile `
                    -NonInteractive `
                    -File $legacyFixture `
                    -Root $RepositoryRoot `
                    -Script $legacyScript `
                    -Mode $legacyMode `
                    -Work $work
                Assert-Equal 0 $LASTEXITCODE
                Assert-True (($output -join ' ') -match 'PASS legacy') 'Legacy child fixture did not finish'
            }
        }
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        Invoke-AuxiliaryTest 'Windows held destinations preserve bytes and clean failed staging files' {
            $path = Join-Path $script:Temporary 'held.txt'
            Write-FixtureText $path 'old report'
            $before = Get-BytesFingerprint $path
            $held = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $null = Assert-Throws { Write-ADAnalyzerFile -Path $path -Content 'replacement' }
            }
            finally {
                $held.Dispose()
            }
            Assert-Equal $before (Get-BytesFingerprint $path)
            Assert-Equal 0 @(Get-ChildItem -LiteralPath $script:Temporary -Force -Filter '.ad-analyzer-*.tmp').Count
        }
    }

    foreach ($case in @(
            'Inert',
            'Construction',
            'Direct',
            'Command',
            'Cli',
            'MissingCli',
            'EmptyCli',
            'WhitespaceCli',
            'CliWhatIf',
            'InvalidTargets',
            'Credential',
            'Defaults',
            'Legacy',
            'LegacyGuard',
            'Empty',
            'QueryFailure',
            'ProjectionFailure',
            'CleanupFailure',
            'Export',
            'WhatIf',
            'ExportFailure',
            'Isolation'
        )) {
        Invoke-AuxiliaryTest ('whole-file NTLM workflow: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $output = & $executable -NoLogo -NoProfile -NonInteractive -File (
                Join-Path $PSScriptRoot 'NtlmWorkflowFixture.ps1'
            ) -Case $case 2>&1
            if ($LASTEXITCODE -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            Assert-True (($output -join ' ') -like ('*PASS NTLM workflow ' + $case + '*')) 'Fresh process did not execute the selected NTLM case.'
        }
    }


    $jsonEncodingCases = [ordered]@{
        Utf8NoBom = 5
        Utf8Bom = 5
        Utf16LE = 5
        Utf16BE = 5
        Utf32LE = 5
        Utf32BE = 5
        SimulatedAnsi = 5
        Malformed = 5
        SharedWriter = 5
        InvalidUtf8NoBom = 5
        InvalidUtf8Bom = 5
        InvalidUtf16LE = 5
        InvalidUtf16BE = 5
        InvalidUtf32LE = 5
        InvalidUtf32BE = 5
        StandaloneProfile = 2
        Empty = 5
        BomOnly = 5
        ProviderDrive = 5
        AmbientEncoding = 5
    }
    foreach ($case in $jsonEncodingCases.Keys) {
        Invoke-AuxiliaryTest ('external JSON input encoding: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $output = & $executable -NoLogo -NoProfile -NonInteractive -File (
                Join-Path $PSScriptRoot 'JsonInputEncodingFixture.ps1'
            ) -Case $case 2>&1
            foreach ($line in $output | Where-Object {
                    [string]$_ -like 'Runtime JSON encoding:*' -or
                    [string]$_ -like 'PASS native old-default*'
                }) {
                Write-Host ([string]$line)
            }
            if ($LASTEXITCODE -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS JSON input encoding {0} {1}' -f $case, $jsonEncodingCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS JSON input encoding *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected JSON encoding reader.'
        }
    }

    $optionalMetadataCases = [ordered]@{
        Healthy = 18
        Unreadable = 36
        Required = 6
        Dictionary = 18
        Getters = 84
        Export = 72
        Presence = 12
    }
    foreach ($case in $optionalMetadataCases.Keys) {
        Invoke-AuxiliaryTest ('local-admin GPO optional metadata: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File (
                    Join-Path $PSScriptRoot 'LocalAdminGpoOptionalMetadataFixture.ps1'
                ) -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS local-admin GPO optional metadata {0} {1}' -f $case, $optionalMetadataCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS local-admin GPO optional metadata *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected optional metadata control.'
        }
    }

    $inventoryCases = [ordered]@{
        Construction = 3
        Analysis = 7
        Export = 5
        Isolation = 3
        Collection = 6
        VersionCoverage = 1
    }
    foreach ($case in $inventoryCases.Keys) {
        Invoke-AuxiliaryTest ('local-admin GPO inventory class: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $fixture = Join-Path $PSScriptRoot 'LocalAdminGpoInventoryClassFixture.ps1'
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File $fixture -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS local-admin GPO inventory class {0} {1}' -f $case, $inventoryCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS local-admin GPO inventory class *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected inventory control.'
        }
    }

    $xmlInventoryCases = [ordered]@{
        Construction = 2
        OtherFirst = 2
        Render = 5
        Export = 5
        Isolation = 2
        Collection = 6
    }
    foreach ($case in $xmlInventoryCases.Keys) {
        Invoke-AuxiliaryTest ('GPO XML inventory class: ' + $case) {
            $executable = (Get-Process -Id $PID).Path
            $fixture = Join-Path $PSScriptRoot 'GpoXmlInventoryClassFixture.ps1'
            $savedErrorActionPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $executable -NoLogo -NoProfile -NonInteractive -File $fixture -RepositoryRoot $RepositoryRoot -Mode $case 2>&1
                $childExitCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $savedErrorActionPreference
            }
            if ($childExitCode -ne 0) {
                foreach ($line in $output) {
                    Write-Host ('Fixture output: ' + [string]$line)
                }
                throw ($output -join [Environment]::NewLine)
            }
            $expected = 'PASS GPO XML inventory class {0} {1}' -f $case, $xmlInventoryCases[$case]
            $sentinels = @($output | Where-Object { [string]$_ -clike 'PASS GPO XML inventory class *' })
            Assert-True ($sentinels.Count -eq 1 -and [string]$sentinels[0] -ceq $expected) 'Fresh process did not execute every selected XML inventory control.'
        }
    }

    Assert-Equal 0 $script:ExternalCalls
}
finally {
    if (Test-Path -LiteralPath $script:Temporary) {
        Remove-Item -LiteralPath $script:Temporary -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Write-Host ("{0} auxiliary tests passed; {1} failed" -f $script:Passed, $script:Failed)
if ($script:Failed) {
    exit 1
}
