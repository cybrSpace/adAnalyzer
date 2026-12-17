[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [Parameter(Mandatory)][ValidateSet('plan', 'remediate')][string]$Operation
)

$ErrorActionPreference = 'Stop'
$ConfirmPreference = 'High'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility -ErrorAction Stop
$PSModuleAutoLoadingPreference = 'None'
if (Get-Command Get-ADAnalyzerAssessment -ListImported -ErrorAction SilentlyContinue) {
    throw 'The fixture requires a fresh session without an assessment provider.'
}
$root = Join-Path ([IO.Path]::GetTempPath()) ('ad-standalone-plan-' + [guid]::NewGuid().ToString('N'))
$bin = Join-Path $root 'bin'
$entry = Join-Path $bin 'Start-ADAnalyzer.ps1'
$null = [IO.Directory]::CreateDirectory($bin)
try {
    # Load the real launcher, profile reader, planner and private writer behind a manifest.
    # No directory assembly, provider or production collector is loaded.
    [IO.File]::Copy((Join-Path $RepositoryRoot 'bin/Start-ADAnalyzer.ps1'), $entry)
    $manifest = @'
@{
    RootModule = 'bin/ADEnvironment.psm1'
    ModuleVersion = '1.0'
    FunctionsToExport = @(
        'Start-ADAnalyzer', 'Import-ADAnalyzerProfile',
        'Get-ADAnalyzerAssessment', 'New-ADAnalyzerRemediationPlan'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
}
'@
    $module = @'
. '__PROFILE__'
. '__OPERATIONS__'
. (Join-Path $PSScriptRoot 'Start-ADAnalyzer.ps1')
$script:RealPlanner = (Get-Command New-ADAnalyzerRemediationPlan -CommandType Function -ErrorAction Stop).ScriptBlock
function Get-ADAnalyzerAssessment {
    [CmdletBinding()]
    param($Domain, $Server, $SearchBase, $Credential, $Profile, [switch]$IncludeAcl,
        [switch]$IncludeHostChecks, [switch]$SkipGpo)
    $global:PlanFixtureScans++
    if ($Domain -cne 'fixture.invalid' -or $Server -cne 'dc.fixture.invalid' -or
        $SearchBase -cne 'fixture-base' -or
        -not $IncludeAcl -or -not $IncludeHostChecks -or -not $SkipGpo) {
        throw 'Collection parameters changed.'
    }
    $case = $global:PlanFixtureCase
    if ($case.Limit -and $Profile.Remediation.MaximumActions -ne $case.Limit) {
        throw 'The collector received a different profile.'
    }
    if ($case.Name -eq 'ChangedProfile') {
        [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'changed.psd1'), '@{Remediation=@{MaximumActions=3}}')
    }
    $configuration = ConvertTo-ADAnalyzerSafeData -InputObject $Profile
    if ($case.Name -eq 'ProjectedProfile' -and
        ($configuration.DependencyHashes.SecretPresent -ne $true -or $null -ne $configuration.DependencyHashes.Secret)) {
        throw 'The fixture did not exercise the lossy configuration projection.'
    }
    [pscustomobject]@{
        SchemaVersion = 1
        RunId = 'fixture-run'
        State = $case.State
        Configuration = $configuration
        Context = @{ Password = 'SYNTHETIC_PLAN_MARKER' }
        Target = $Domain
        Findings = @([pscustomobject]@{
            Status = $case.Finding
            Suppressed = [bool]$case.Suppressed
        })
    }
}
function New-ADAnalyzerRemediationPlan {
    param($Assessment, $Profile)
    $global:PlanFixturePlans++
    if ($global:PlanFixtureCase.Limit) {
        return & $script:RealPlanner -Assessment $Assessment -Profile $Profile
    }
    if ($Profile.Name -cne 'fixture' -or $Assessment.Target -cne 'fixture.invalid') {
        throw 'Plan did not use the collected assessment and profile.'
    }
    [pscustomobject][ordered]@{
        SchemaVersion = 1
        Target = $Assessment.Target
        Actions = @()
        Context = @{ Password = 'SYNTHETIC_PLAN_MARKER' }
    }
}
function Invoke-ADAnalyzerRemediationPlan { throw 'Unexpected executor invocation.' }
function Undo-ADAnalyzerRemediation { throw 'Unexpected executor invocation.' }
'@
    $profileReader = (Join-Path $RepositoryRoot 'bin/ADProfile.ps1').Replace("'", "''")
    $operations = (Join-Path $RepositoryRoot 'bin/ADOperations.ps1').Replace("'", "''")
    Set-Content -LiteralPath (Join-Path $root 'ADEnvironment.psd1') -Value $manifest -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $bin 'ADEnvironment.psm1') -Value (
        $module.Replace('__PROFILE__', $profileReader).Replace('__OPERATIONS__', $operations)
    ) -Encoding UTF8

    $profilePath = Join-Path $bin 'profile.json'
    $projectedPath = Join-Path $bin 'projected.json'
    $changedPath = Join-Path $bin 'changed.psd1'
    $invalidPath = Join-Path $bin 'invalid.json'
    [IO.File]::WriteAllText($profilePath, '{"Name":"fixture"}')
    [IO.File]::WriteAllText($projectedPath, (
        '{"Remediation":{"MaximumActions":7},"DependencyHashes":{"Secret":"' + ('a' * 64) + '"}}'
    ))
    [IO.File]::WriteAllText($changedPath, '@{Remediation=@{MaximumActions=6}}')
    [IO.File]::WriteAllText($invalidPath, '{"DependencyHashes":{"Secret":"invalid"}}')

    $cases = @(
        @{ Name = 'Save'; State = 'Complete'; Finding = 'Pass'; Code = 0; Save = $true }
        @{ Name = 'Failed'; State = 'Failed'; Finding = 'Fail'; Code = 1 }
        @{ Name = 'Partial'; State = 'Partial'; Finding = 'Fail'; Code = 2; Save = $true }
        @{ Name = 'Finding'; State = 'Complete'; Finding = 'Fail'; Code = 3 }
        @{ Name = 'Invalid'; State = 'Complete'; Finding = 'Invalid'; Code = 3; Save = $true }
        @{ Name = 'Suppressed'; State = 'Complete'; Finding = 'Fail'; Code = 0; Suppressed = $true }
        @{ Name = 'OptOut'; State = 'Complete'; Finding = 'Fail'; Code = 0 }
        @{ Name = 'Preview'; State = 'Complete'; Finding = 'Pass'; Code = 0 }
        @{ Name = 'Confirm'; State = 'Complete'; Finding = 'Pass'; Code = 1; Error = $true }
        @{ Name = 'WriteError'; State = 'Partial'; Finding = 'Fail'; Code = 1; Error = $true }
        @{ Name = 'ProjectedProfile'; State = 'Complete'; Finding = 'Pass'; Code = 0; Save = $true; Limit = 7 }
        @{ Name = 'ChangedProfile'; State = 'Complete'; Finding = 'Pass'; Code = 0; Save = $true; Limit = 6 }
        @{ Name = 'DefaultProfile'; State = 'Complete'; Finding = 'Pass'; Code = 0; Save = $true; Limit = 10 }
        @{ Name = 'InvalidProfile'; Code = 1; Error = $true; BeforeScan = 'DependencyHashes values must be SHA256' }
        @{ Name = 'InvalidDomain'; Code = 1; Error = $true; BeforeScan = 'Invalid domain name' }
    )
    foreach ($case in $cases) {
        $global:PlanFixtureCase = $case
        $global:PlanFixtureScans = 0
        $global:PlanFixturePlans = 0
        $destination = Join-Path $root ($case.Name + '.json')
        if ($case.Name -eq 'WriteError') {
            $destination = [IO.Path]::Combine($entry, 'blocked.json')
        }
        $arguments = @{
            Operation = $Operation
            Domain = 'fixture.invalid'
            Server = 'dc.fixture.invalid'
            SearchBase = 'fixture-base'
            ProfilePath = $profilePath
            ReferencePath = (Join-Path $root 'unused-reference.json')
            IncludeAcl = $true
            IncludeHostChecks = $true
            SkipGpo = $true
            FailOnFindings = $case.Name -ne 'OptOut'
            PassThru = $true
        }
        if ($case.Save -or $case.Error -or $case.Name -eq 'Preview') {
            $arguments.OutputPath = $destination
        }
        if ($case.Name -eq 'Preview') { $arguments.WhatIf = $true }
        if ($case.Name -eq 'Confirm') { $arguments.Confirm = $true }
        switch ($case.Name) {
            ProjectedProfile { $arguments.ProfilePath = $projectedPath }
            ChangedProfile { $arguments.ProfilePath = $changedPath }
            DefaultProfile { $arguments.Remove('ProfilePath') }
            InvalidProfile { $arguments.ProfilePath = $invalidPath }
            InvalidDomain { $arguments.Domain = 'invalid domain' }
        }
        $global:LASTEXITCODE = 0
        $output = @(& $entry @arguments 2>&1)
        $code = $LASTEXITCODE
        $label = $Operation + '/' + $case.Name
        $expectedCalls = if ($case.BeforeScan) { 0 } else { 1 }
        if ($code -ne $case.Code -or $global:PlanFixtureScans -ne $expectedCalls -or $global:PlanFixturePlans -ne $expectedCalls) {
            throw "$label expected $expectedCalls collections and plans with exit $($case.Code), got $code."
        }
        if ($case.Error) {
            if ($output.Count -ne 1 -or $output[0] -isnot [Management.Automation.ErrorRecord] -or
                ($case.BeforeScan -and $output[0].Exception.GetBaseException().Message -notmatch $case.BeforeScan) -or
                ($case.Name -eq 'Confirm' -and $output[0].Exception.GetBaseException().Message -notmatch 'NonInteractive')) {
                throw "$label did not report the expected terminal error."
            }
        }
        elseif ($case.Limit) {
            if ($output.Count -ne 1 -or $output[0].PlanType -cne 'ADAnalyzerRemediationPlan' -or
                $output[0].AssessmentRunId -cne 'fixture-run' -or $output[0].Remediation.MaximumActions -ne $case.Limit -or
                ($case.Name -eq 'ChangedProfile' -and [IO.File]::ReadAllText($changedPath) -notmatch 'MaximumActions=3')) {
                throw "$label did not use the original validated profile in the real planner."
            }
        }
        elseif ($output.Count -ne 1 -or $output[0].Target -cne 'fixture.invalid' -or
            ($output[0].PSObject.Properties.Name -join ',') -cne 'SchemaVersion,Target,Actions,Context') {
            throw "$label changed the plan returned by PassThru."
        }
        if ([IO.File]::Exists($destination) -ne [bool]$case.Save) {
            throw "$label changed the output decision."
        }
        if ($case.Save) {
            $text = [IO.File]::ReadAllText($destination)
            $saved = ConvertFrom-Json -InputObject $text
            if ($text.Contains('SYNTHETIC_PLAN_MARKER') -or $text.Contains(('a' * 64)) -or -not $saved.Context.PasswordPresent -or
                $saved.Target -cne 'fixture.invalid' -or $saved.Actions -isnot [array] -or $saved.Actions.Count -ne 0 -or
                ($saved.PSObject.Properties.Name -join ',') -cne ($output[0].PSObject.Properties.Name -join ',') -or
                ($case.Limit -and ($saved.PlanId -cne $output[0].PlanId -or $saved.Remediation.MaximumActions -ne $case.Limit))) {
                throw "$label did not save the projected plan."
            }
        }
        foreach ($name in 'ConvertTo-ADAnalyzerSafeData', 'Write-ADAnalyzerOperationFile') {
            if (Get-Command $name -ListImported -ErrorAction SilentlyContinue) {
                throw "$label exposed a private helper."
            }
        }
    }
    if ($cases.Count -ne 15 -or @(Get-ChildItem -LiteralPath $root -File).Count -ne 7) {
        throw 'Expected fifteen cases and only the manifest and six saved plans.'
    }
}
finally {
    [IO.Directory]::Delete($root, $true)
}
Write-Output ('PASS standalone inert plan ' + $Operation + ' 15')
