[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Alias('Operation')][ValidateSet('assess',
        'report',
        'plan',
        'remediate',
        'apply',
        'undo',
        'recorded-report',
        'prerequisites')][string]$CliOperation = 'assess',
    [Alias('Domain', 'FQDN')][string]$CliFQDN,
    [Alias('Server')][string]$CliServer,
    [Alias('SearchBase')][string]$CliSearchBase,
    [Alias('Credential')][pscredential]$CliCredential = [pscredential]::Empty,
    [Alias('ProfilePath')][string]$CliProfilePath,
    [Alias('OutputPath')][string]$CliOutputPath,
    [Alias('PlanPath')][string]$CliPlanPath,
    [Alias('JournalPath')][string]$CliJournalPath,
    [Alias('ReferencePath')][string]$CliReferencePath,
    [Alias('ArtifactPath')][string]$CliArtifactPath,
    [Alias('ArtifactId')][string]$CliArtifactId,
    [Alias('ArtifactVersion')][string]$CliArtifactVersion,
    [Alias('ArtifactSha256')][string]$CliArtifactSha256,
    [Alias('IncludeAcl')][switch]$CliIncludeAcl,
    [Alias('IncludeHostChecks')][switch]$CliIncludeHostChecks,
    [Alias('SkipGpo')][switch]$CliSkipGpo,
    [Alias('Online')][switch]$CliOnline,
    [Alias('PassThru')][switch]$CliPassThru,
    [Alias('FailOnFindings')][switch]$CliFailOnFindings
)

function Start-ADAnalyzer {
    <#
    .SYNOPSIS
    Collects and evaluates AD hardening evidence, or executes a reviewed plan.
    .DESCRIPTION
    No interactive credential prompt or caller-state cleanup is performed.
    Assess/report collect read-only snapshots. Plan/remediate produce an inert
    plan; only apply executes approved DisableAccount actions from a plan file.
    The function throws on collection/export errors and never exits its caller.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [ValidateSet('assess', 'report', 'plan', 'remediate', 'apply', 'undo', 'prerequisites')][string]$Operation = 'assess',
        [Alias('Domain')][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')][string]$FQDN,
        [string]$Server,
        [string]$SearchBase,
        [pscredential]$Credential = [pscredential]::Empty,
        [string]$ProfilePath,
        [string]$OutputPath,
        [string]$PlanPath,
        [string]$JournalPath,
        [string]$ReferencePath,
        [switch]$IncludeAcl,
        [switch]$IncludeHostChecks,
        [switch]$SkipGpo,
        [switch]$Online

    )
    $repository = Split-Path -Parent $PSScriptRoot
    if ($Operation -eq 'prerequisites') {
        if (-not (Get-Command -Name Get-ADAnalyzerPrerequisite -ListImported -ErrorAction SilentlyContinue)) {
            . (Join-Path $PSScriptRoot 'ADProfile.ps1')
        }
        $configuration = if ($ProfilePath) {
            Import-ADAnalyzerProfile -Path $ProfilePath
        }
        else {
            Import-ADAnalyzerProfile
        }
        if (-not $Server) {
            $Server = $FQDN
        }
        if (-not $Server) {
            $Server = $configuration.Targets.Server
        }
        if (-not $Server) {
            $Server = $configuration.Targets.Domain
        }
        return @(Get-ADAnalyzerPrerequisite `
                -RepositoryRoot $repository `
                -Server $Server `
                -Credential $Credential `
                -Online:$Online `
                -Profile $configuration)
    }
    if (-not (Get-Command Get-ADAnalyzerAssessment -ErrorAction SilentlyContinue)) {
        Import-Module (Join-Path $repository 'ADEnvironment.psd1') -ErrorAction Stop
    }
    $profile = if ($ProfilePath) {
        Import-ADAnalyzerProfile -Path $ProfilePath
    }
    else {
        Import-ADAnalyzerProfile
    }
    if ($Operation -eq 'apply') {
        if (-not $PlanPath -or -not $JournalPath) {
            throw 'Apply requires PlanPath and JournalPath'
        }
        if (-not $Server) {
            $Server = $profile.Targets.Server
        }
        if (-not $Server) {
            $Server = $FQDN
        }
        $arguments = @{
            Plan = $PlanPath
            Server = $Server
            Credential = $Credential
            JournalPath = $JournalPath
            WhatIf = [bool]$WhatIfPreference
        }
        if ($PSBoundParameters.ContainsKey('Confirm')) {
            $arguments.Confirm = $PSBoundParameters.Confirm
        }
        return Invoke-ADAnalyzerRemediationPlan @arguments
    }
    if ($Operation -eq 'undo') {
        if (-not $JournalPath) {
            throw 'Undo requires JournalPath'
        }
        if (-not $Server) {
            $Server = $profile.Targets.Server
        }
        if (-not $Server) {
            $Server = $FQDN
        }
        $arguments = @{
            JournalPath = $JournalPath
            Server = $Server
            Credential = $Credential
            WhatIf = [bool]$WhatIfPreference
        }
        if ($PSBoundParameters.ContainsKey('Confirm')) {
            $arguments.Confirm = $PSBoundParameters.Confirm
        }
        return Undo-ADAnalyzerRemediation @arguments
    }
    $reference = $null
    if ($ReferencePath -and $Operation -in 'assess', 'report') {
        # Standalone execution has only the package's exported commands in scope.
        . (Join-Path $PSScriptRoot 'ADFile.ps1')
        $reference = Read-ADAnalyzerSavedComparisonReference $ReferencePath
    }

    $arguments = @{
        Credential = $Credential
        Profile = $profile
        IncludeAcl = $IncludeAcl
        IncludeHostChecks = $IncludeHostChecks
        SkipGpo = $SkipGpo
    }
    if ($FQDN) {
        $arguments.Domain = $FQDN
    }
    if ($Server) {
        $arguments.Server = $Server
    }
    if ($SearchBase) {
        $arguments.SearchBase = $SearchBase
    }
    $assessment = Get-ADAnalyzerAssessment @arguments
    if ($Operation -in 'plan', 'remediate') {
        $result = New-ADAnalyzerRemediationPlan -Assessment $assessment -Profile $profile
        if ($OutputPath) {
            if ($PSCmdlet.ShouldProcess($OutputPath, 'Export reviewed remediation plan')) {
                $safe = ConvertTo-ADAnalyzerSafeData -InputObject $result
                $null = Write-ADAnalyzerOperationFile -Path $OutputPath -Content (ConvertTo-Json -InputObject $safe -Depth 100)
            }
        }
        return $result
    }
    if ($null -ne $reference) {
        $assessment | Add-Member `
            -NotePropertyName Comparison `
            -NotePropertyValue (Compare-ADAnalyzerAssessment `
                -Reference $reference.Assessment `
                -Difference $assessment)
    }
    if ($OutputPath) {
        $export = @{
            Assessment = $assessment
            Path = $OutputPath
            Format = 'All'
            WhatIf = $WhatIfPreference
            Confirm = $false
        }
        if ($PSBoundParameters.ContainsKey('Confirm')) {
            $export.Confirm = $PSBoundParameters.Confirm
        }
        if ($null -ne $reference) {
            $export.ComparisonReferencePath = $reference.Path
        }
        $null = Export-ADAnalyzerAssessment @export
    }
    return $assessment
}

# Dot sourcing exposes the function only. Running the script is an unattended
# CLI with explicit exit semantics; it does not clear modules or change location.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        $artifactParameters = @('CliArtifactPath', 'CliArtifactId', 'CliArtifactVersion', 'CliArtifactSha256')
        if ($CliOperation -eq 'recorded-report') {
            $incompatible = @(
                'CliFQDN', 'CliServer', 'CliSearchBase', 'CliCredential', 'CliProfilePath',
                'CliOutputPath', 'CliPlanPath', 'CliJournalPath', 'CliReferencePath', 'CliIncludeAcl',
                'CliIncludeHostChecks', 'CliSkipGpo', 'CliOnline', 'CliFailOnFindings'
            )
            foreach ($name in $incompatible) {
                if ($PSBoundParameters.ContainsKey($name)) {
                    throw 'Recorded reporting accepts only the artifact selection and optional PassThru.'
                }
            }
            foreach ($value in $CliArtifactId, $CliArtifactVersion) {
                if ([string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 1024 -or
                    $value -cne $value.Trim() -or $value -match '\p{Cc}') {
                    throw 'Supply an independently approved ArtifactId and ArtifactVersion.'
                }
            }
            if ($CliArtifactSha256 -cnotmatch '\A[0-9a-fA-F]{64}\z') {
                throw 'Supply an independently approved ArtifactSha256.'
            }
            if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
                throw 'The recorded-report launcher requires Windows. The Class loader accepts an independently approved local handle.'
            }
            if ($CliArtifactPath -cnotmatch '\A[A-Za-z]:\\[^\\].*\z') {
                throw 'ArtifactPath must be an exact absolute path on a local fixed drive.'
            }

            # The caller controls a stable local tree; the independent digest binds the bytes from the single owned handle.
            $root = $CliArtifactPath.Substring(0, 3)
            if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) {
                throw 'ArtifactPath must select a local fixed drive.'
            }
            if (-not ('ADAnalyzer.Startup.LocalFileAdmission' -as [type])) {
                $source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'LocalFileAdmission.cs'))
                $source = "#define ADANALYZER_EARLY_FILE_ADMISSION`n" + $source
                Microsoft.PowerShell.Utility\Add-Type -TypeDefinition $source -ErrorAction Stop
            }
            $component = $root
            foreach ($part in $CliArtifactPath.Substring($root.Length).Split([IO.Path]::DirectorySeparatorChar)) {
                if (-not $part -or [ADAnalyzer.Startup.LocalFileAdmission]::HasInvalidName($part) -or
                    $part -match [ADAnalyzer.Startup.LocalFileAdmission]::ReservedDevicePattern) {
                    throw 'ArtifactPath must select an ordinary local file by its exact path.'
                }
                $component = [IO.Path]::Combine($component, $part)
                $attributes = [IO.File]::GetAttributes($component)
                if ([ADAnalyzer.Startup.LocalFileAdmission]::IsReparsePoint($attributes)) {
                    throw 'ArtifactPath cannot traverse a symbolic link or reparse point.'
                }
            }
            if (-not [ADAnalyzer.Startup.LocalFileAdmission]::IsOrdinaryFile($attributes)) {
                throw 'ArtifactPath must select an ordinary local file.'
            }
            # Windows can query the filesystem to expand short names. Establish locality first.
            if ([IO.Path]::GetFullPath($CliArtifactPath) -cne $CliArtifactPath) {
                throw 'ArtifactPath must be an exact absolute path on a local fixed drive.'
            }

            . (Join-Path $PSScriptRoot 'AssessmentHost.ps1')
            Initialize-ADAnalyzerAssessmentTypes
            $stream = [IO.File]::Open($CliArtifactPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $opened = [ADAnalyzer.Assessment.Documents]::Open(
                    $stream, $CliArtifactPath, $CliArtifactSha256, $CliArtifactId, $CliArtifactVersion
                )
            }
            finally {
                $stream.Dispose()
            }

            $report = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
            if ($CliPassThru) {
                $report
            }
            else {
                $fields = @(
                    'ArtifactId', 'ArtifactVersion', 'EvidenceSha256', 'RuleId', 'ObjectGuid', 'ObservedAt',
                    'Execution', 'Outcome', 'Coverage', 'ScopeId', 'Reason', 'Uncertainty', 'NextSafeObservation'
                )
                foreach ($name in $fields) {
                    '{0}: {1}' -f $name, $report.$name
                }
            }
            exit 0
        }
        foreach ($name in $artifactParameters) {
            if ($PSBoundParameters.ContainsKey($name)) {
                throw 'Artifact selection parameters require the recorded-report operation.'
            }
        }

        $arguments = @{
            Operation = $CliOperation
            Credential = $CliCredential
            IncludeAcl = $CliIncludeAcl
            IncludeHostChecks = $CliIncludeHostChecks
            SkipGpo = $CliSkipGpo
            Online = $CliOnline
            WhatIf = [bool]$WhatIfPreference
        }
        foreach ($name in @('FQDN', 'Server', 'SearchBase', 'ProfilePath', 'OutputPath', 'PlanPath', 'JournalPath', 'ReferencePath')) {
            if (Get-Variable -Name ('Cli' + $name) -ValueOnly) {
                $arguments[$name] = Get-Variable -Name ('Cli' + $name) -ValueOnly
            }
        }
        if ($PSBoundParameters.ContainsKey('Confirm')) {
            $arguments.Confirm = $PSBoundParameters.Confirm
        }
        if ($CliOperation -in 'plan', 'remediate') {
            if ($CliFQDN -and $CliFQDN -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
                throw 'Invalid domain name.'
            }
            $manifest = Join-Path (Split-Path -Parent $PSScriptRoot) 'ADEnvironment.psd1'
            $package = Import-Module -Name $manifest -Scope Local -PassThru -ErrorAction Stop
            $loadProfile = $package.ExportedCommands['Import-ADAnalyzerProfile']
            $collect = $package.ExportedCommands['Get-ADAnalyzerAssessment']
            $planner = $package.ExportedCommands['New-ADAnalyzerRemediationPlan']

            # Read once. The report's Configuration is redacted and the source file can change.
            $profile = if ($CliProfilePath) {
                & $loadProfile -Path $CliProfilePath -ErrorAction Stop
            }
            else {
                & $loadProfile -ErrorAction Stop
            }
            $request = @{ Profile = $profile }
            foreach ($name in 'Credential', 'IncludeAcl', 'IncludeHostChecks', 'SkipGpo', 'Server', 'SearchBase') {
                if ($arguments.ContainsKey($name)) {
                    $request[$name] = $arguments[$name]
                }
            }
            if ($CliFQDN) {
                $request.Domain = $CliFQDN
            }
            $statusSource = & $collect @request
            $result = & $planner -Assessment $statusSource -Profile $profile
            if ($CliOutputPath -and $PSCmdlet.ShouldProcess($CliOutputPath, 'Export reviewed remediation plan')) {
                # Keep the projection and atomic writer private to the owning package.
                & $package {
                    param($Plan, $Destination)
                    $ErrorActionPreference = 'Stop'
                    $safe = ConvertTo-ADAnalyzerSafeData -InputObject $Plan
                    $json = ConvertTo-Json -InputObject $safe -Depth 100 -ErrorAction Stop
                    $null = Write-ADAnalyzerOperationFile -Path $Destination -Content $json
                } $result $CliOutputPath
            }
        }
        else {
            $result = Start-ADAnalyzer @arguments
            $statusSource = $result
        }
        if ($CliPassThru) {
            $result
        }
        elseif ($CliOperation -eq 'prerequisites') {
            # Prerequisites return individual checks, so show what each check observed.
            $result | Format-List -Property RuleId, Target, Status, Observed, Expected, Message | Out-Host
        }
        else {
            $result | Select-Object RunId, Target, State, Coverage, Summary | Format-List | Out-Host
        }
        if ($statusSource.State -eq 'Failed') {
            exit 1
        }
        if ($statusSource.State -eq 'Partial') {
            exit 2
        }
        if ($CliOperation -eq 'prerequisites' -and @($result | Where-Object { $_.Status -in 'Fail', 'Unreadable' }).Count) {
            exit 2
        }
        if ($CliFailOnFindings -and @($statusSource.Findings | Where-Object { $_.Status -in 'Fail', 'Invalid' -and -not $_.Suppressed }).Count) {
            exit 3
        }
    }
    catch {
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        exit 1
    }
}
