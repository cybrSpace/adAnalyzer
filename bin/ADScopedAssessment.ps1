# This host adapter keeps credentials and command lookup outside the typed assessment engine.
function New-ADAnalyzer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$DirectoryProfile
    )

    if (-not ('ADAnalyzer.Assessment.Analyzer' -as [type])) {
        $sourceFiles = @(
            Join-Path $PSScriptRoot 'ADScopedAssessmentModel.cs'
            Join-Path $PSScriptRoot 'ADScopedAssessment.cs'
        )
        Microsoft.PowerShell.Utility\Add-Type -LiteralPath $sourceFiles -ErrorAction Stop
    }

    $configuration = [ADAnalyzer.Assessment.ScopedAssessmentProfile]::new($DirectoryProfile)
    $reader = [Func[object, string]] {
        param($InputObject)

        if ($InputObject -is [pscredential]) {
            $InputObject.UserName
        }
    }
    $identity = [Func[ADAnalyzer.Assessment.ScopedDirectoryRequest, object, ADAnalyzer.Assessment.ScopedDirectoryIdentity]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerScopedDirectoryIdentity -Request $Request -Credential $Credential
    }
    $users = [Func[ADAnalyzer.Assessment.ScopedDirectoryRequest, object, ADAnalyzer.Assessment.ScopedUserPage]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerScopedDirectoryUserPage -Request $Request -Credential $Credential
    }
    [ADAnalyzer.Assessment.Analyzer]::new($configuration, $reader, $identity, $users)
}

function Get-ADAnalyzerScopedDirectoryCommand {
    param([string]$Name)

    # The manifest loads the bundle. Looking up an imported cmdlet cannot auto-load RSAT or bind a default drive.
    $assembly = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../lib/Microsoft.ActiveDirectory.Management.dll'))
    $commands = @(
        Get-Command -Name $Name -CommandType Cmdlet -ListImported -All -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Module -and $_.Module.Path -and
                [string]::Equals([IO.Path]::GetFullPath($_.Module.Path), $assembly, [StringComparison]::OrdinalIgnoreCase)
            }
    )
    if ($commands.Count -eq 1) {
        $commands[0]
    }
}

function Read-ADAnalyzerScopedDirectoryIdentity {
    param($Request, [pscredential]$Credential)

    $command = Get-ADAnalyzerScopedDirectoryCommand 'Get-ADRootDSE'
    if ($null -eq $command) {
        return [ADAnalyzer.Assessment.ScopedDirectoryIdentity]::new($null, $null, $false)
    }

    $arguments = @{
        Server = $Request.Server
        Credential = $Credential
        Properties = [string[]]@($Request.Properties)
        ErrorAction = 'Stop'
    }
    try {
        $response = @(& $command @arguments)
        if ($response.Count -eq 1) {
            return [ADAnalyzer.Assessment.ScopedDirectoryIdentity]::new(
                $response[0].DnsHostName, $response[0].DefaultNamingContext, $true
            )
        }
    }
    catch {
        # The typed result records an unavailable identity without exposing diagnostic values.
        Write-Verbose 'The selected directory identity could not be read.'
    }
    [ADAnalyzer.Assessment.ScopedDirectoryIdentity]::new($null, $null, $false)
}

function Read-ADAnalyzerScopedDirectoryUserPage {
    param($Request, [pscredential]$Credential)

    $command = Get-ADAnalyzerScopedDirectoryCommand 'Get-ADUser'
    if ($null -eq $command) {
        return [ADAnalyzer.Assessment.ScopedUserPage]::new($null, $false, $false, $false, [datetimeoffset]::UtcNow)
    }

    $arguments = @{
        Server = $Request.Server
        Credential = $Credential
        SearchBase = $Request.SearchBase
        SearchScope = $Request.SearchScope
        LDAPFilter = $Request.PopulationFilter
        Properties = [string[]]@($Request.Properties)
        ResultPageSize = $Request.PageSize
        ResultSetSize = $Request.PageSize
        ErrorAction = 'Stop'
    }
    try {
        $rows = @(
            foreach ($entry in @(& $command @arguments)) {
                [ADAnalyzer.Assessment.ScopedUserRecord]::new(
                    $entry.ObjectGUID,
                    $entry.DistinguishedName,
                    [string[]]@($entry.ObjectClass),
                    $entry.ObjectCategory,
                    $entry.UserAccountControl
                )
            }
        )
        # The cmdlet exposes neither verified reader visibility nor terminal-page evidence.
        return [ADAnalyzer.Assessment.ScopedUserPage]::new(
            $rows, $true, $false, $false, [datetimeoffset]::UtcNow
        )
    }
    catch {
        $reason = if ($_.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError') {
            'DirectoryReadDenied'
        }
        else {
            'DirectoryReadUnavailable'
        }
        [ADAnalyzer.Assessment.ScopedUserPage]::new($null, $false, $false, $false, [datetimeoffset]::UtcNow, $reason)
    }
}
