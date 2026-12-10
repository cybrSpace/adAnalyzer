# This host adapter keeps credentials and command lookup outside the typed assessment engine.
function Initialize-ADAnalyzerAssessmentTypes {
    if ('ADAnalyzer.Assessment.Analyzer' -as [type]) {
        return
    }

    $compile = @{
        LiteralPath = @(
            Join-Path $PSScriptRoot 'AssessmentModel.cs'
            Join-Path $PSScriptRoot 'AssessmentOperations.cs'
            Join-Path $PSScriptRoot 'AssessmentDocuments.cs'
            Join-Path $PSScriptRoot 'AssessmentReports.cs'
        )
        ErrorAction = 'Stop'
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $compile.ReferencedAssemblies = @('System.dll', 'System.Core.dll', 'System.Xml.dll', 'System.Runtime.Serialization.dll')
    }
    Microsoft.PowerShell.Utility\Add-Type @compile
}

function Read-ADAnalyzerAccountEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IO.FileStream]$InputStream,
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$Sha256,
        [Parameter(Mandatory)][string]$ArtifactId,
        [Parameter(Mandatory)][string]$ArtifactVersion
    )

    Initialize-ADAnalyzerAssessmentTypes
    [ADAnalyzer.Assessment.Documents]::Read($InputStream, $SourcePath, $Sha256, $ArtifactId, $ArtifactVersion)
}

function New-ADAnalyzer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$DirectoryProfile
    )

    Initialize-ADAnalyzerAssessmentTypes

    $configuration = [ADAnalyzer.Assessment.Profile]::new($DirectoryProfile)
    $reader = [Func[object, string]] {
        param($InputObject)

        if ($InputObject -is [pscredential]) {
            $InputObject.UserName
        }
    }
    $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerDirectoryIdentity -Request $Request -Credential $Credential
    }
    $users = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerUserPage -Request $Request -Credential $Credential
    }
    [ADAnalyzer.Assessment.Analyzer]::new($configuration, $reader, $identity, $users)
}

function Get-ADAnalyzerDirectoryCommand {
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

function Read-ADAnalyzerDirectoryIdentity {
    param($Request, [pscredential]$Credential)

    $command = Get-ADAnalyzerDirectoryCommand 'Get-ADRootDSE'
    if ($null -eq $command) {
        return [ADAnalyzer.Assessment.DirectoryIdentity]::new($null, $null, $false)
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
            return [ADAnalyzer.Assessment.DirectoryIdentity]::new(
                $response[0].DnsHostName, $response[0].DefaultNamingContext, $true
            )
        }
    }
    catch {
        # The typed result records an unavailable identity without exposing diagnostic values.
        Write-Verbose 'The selected directory identity could not be read.'
    }
    [ADAnalyzer.Assessment.DirectoryIdentity]::new($null, $null, $false)
}

function Read-ADAnalyzerUserPage {
    param($Request, [pscredential]$Credential)

    $command = Get-ADAnalyzerDirectoryCommand 'Get-ADUser'
    if ($null -eq $command) {
        return [ADAnalyzer.Assessment.UserPage]::new($null, $false, $false, $false, [datetimeoffset]::UtcNow)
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
                [ADAnalyzer.Assessment.UserRecord]::new(
                    $entry.ObjectGUID,
                    $entry.DistinguishedName,
                    [string[]]@($entry.ObjectClass),
                    $entry.ObjectCategory,
                    $entry.UserAccountControl
                )
            }
        )
        # The cmdlet exposes neither verified reader visibility nor terminal-page evidence.
        return [ADAnalyzer.Assessment.UserPage]::new(
            $rows, $true, $false, $false, [datetimeoffset]::UtcNow
        )
    }
    catch {
        $reason = if ($_.CategoryInfo.Category -eq 'PermissionDenied') {
            'DirectoryReadDenied'
        }
        else {
            'DirectoryReadUnavailable'
        }
        [ADAnalyzer.Assessment.UserPage]::new($null, $false, $false, $false, [datetimeoffset]::UtcNow, $reason)
    }
}
