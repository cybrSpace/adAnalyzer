[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RepositoryRoot,

    [Parameter(Mandatory)]
    [ValidateSet('Pass', 'Fail', 'Unreadable')]
    [string]$Status,

    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$RepositoryRoot = (Resolve-Path -LiteralPath $RepositoryRoot).ProviderPath
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$env:ADPS_LoadDefaultDrive = '0'
$global:PrerequisiteCliFixtureState = @{
    EffectAttempts = 0
    PrerequisiteCalls = 0
    Profile = @{
        Targets = @{
            Server = 'profile-default.fixture.invalid'
        }
    }
}

function Stop-PrerequisiteCliFixtureEffect {
    $global:PrerequisiteCliFixtureState.EffectAttempts++
    throw 'Unexpected module, provider, or host access in prerequisite CLI fixture.'
}

foreach ($name in @(
        'Import-Module',
        'Get-ADAnalyzerAssessment',
        'Get-ADRootDSE',
        'Get-ADDomain',
        'Get-ADUser',
        'New-PSDrive',
        'New-CimSession',
        'Invoke-Command'
    )) {
    Set-Alias -Name $name -Value 'Stop-PrerequisiteCliFixtureEffect' -Scope Script
    $guard = Microsoft.PowerShell.Core\Get-Command -Name $name -CommandType Alias
    if ($guard.Definition -cne 'Stop-PrerequisiteCliFixtureEffect') {
        throw 'The prerequisite CLI fixture guard did not resolve.'
    }
}

try {
    Get-ADRootDSE
}
catch {
    if ($global:PrerequisiteCliFixtureState.EffectAttempts -ne 1) {
        throw
    }
}
if ($global:PrerequisiteCliFixtureState.EffectAttempts -ne 1) {
    throw 'The prerequisite CLI fixture did not observe its guard control.'
}
$global:PrerequisiteCliFixtureState.EffectAttempts = 0

$message = switch ($Status) {
    'Pass' { 'Probe observation is available.' }
    'Fail' { 'Probe requires operator action.' }
    'Unreadable' { 'Probe result was withheld.' }
}
$global:PrerequisiteCliFixtureState.Checks = @(
    [pscustomobject][ordered]@{
        RuleId = 'FIXTURE.PREREQUISITE'
        Status = $Status
        Target = 'requested.fixture.invalid'
        Message = $message
        Observed = [bool]($Status -eq 'Pass')
    }
    [pscustomobject][ordered]@{
        RuleId = 'FIXTURE.METADATA'
        Status = 'NotApplicable'
        Target = 'metadata.fixture.invalid'
        Message = 'Additional local metadata.'
        Observed = $null
    }
)

function Import-ADAnalyzerProfile {
    $global:PrerequisiteCliFixtureState.Profile
}

function Get-ADAnalyzerPrerequisite {
    [CmdletBinding()]
    param(
        [string]$RepositoryRoot,
        [string]$Server,
        [pscredential]$Credential,
        [switch]$Online,
        [hashtable]$Profile
    )

    $state = $global:PrerequisiteCliFixtureState
    $state.PrerequisiteCalls++
    if ($Server -cne 'requested.fixture.invalid' -or $Online.IsPresent -or
        -not [object]::ReferenceEquals($Profile, $state.Profile) -or
        -not [string]::IsNullOrEmpty($Credential.UserName) -or
        $RepositoryRoot -cne $state.ExpectedRoot) {
        throw 'The prerequisite CLI did not dispatch with its selected offline arguments.'
    }
    $state.Checks
}

$entry = Join-Path $RepositoryRoot 'bin/Start-ADAnalyzer.ps1'
$state = $global:PrerequisiteCliFixtureState
$state.ExpectedRoot = Split-Path -Parent (Split-Path -Parent $entry)
$global:LASTEXITCODE = 0
$rows = @(& $entry -Operation prerequisites -Domain requested.fixture.invalid -PassThru:$PassThru)
$code = $LASTEXITCODE
if ($state.EffectAttempts -or $state.PrerequisiteCalls -ne 1) {
    throw 'The prerequisite CLI attempted an effect or dispatched an unexpected number of calls.'
}

if ($PassThru) {
    if ($rows.Count -ne $state.Checks.Count) {
        throw 'Prerequisite PassThru did not return every row.'
    }
    for ($index = 0; $index -lt $rows.Count; $index++) {
        if ($rows[$index] -isnot [pscustomobject] -or
            -not [object]::ReferenceEquals($rows[$index], $state.Checks[$index]) -or
            ($rows[$index].PSObject.Properties.Name -join ',') -cne 'RuleId,Status,Target,Message,Observed') {
            throw 'Prerequisite PassThru changed row type, identity, or shape.'
        }
    }
    if ($rows[0].RuleId -cne 'FIXTURE.PREREQUISITE' -or $rows[0].Status -cne $Status -or
        $rows[0].Target -cne 'requested.fixture.invalid' -or $rows[0].Message -cne $message -or
        $rows[0].Observed -isnot [bool] -or $rows[0].Observed -ne ($Status -eq 'Pass') -or
        $rows[1].RuleId -cne 'FIXTURE.METADATA' -or $rows[1].Status -cne 'NotApplicable' -or
        $rows[1].Target -cne 'metadata.fixture.invalid' -or $rows[1].Message -cne 'Additional local metadata.' -or
        $null -ne $rows[1].Observed) {
        throw 'Prerequisite PassThru changed row values or ordering.'
    }
    Write-Output 'PASS typed prerequisite CLI rows'
}
elseif ($rows.Count) {
    throw 'Prerequisite display emitted success-stream records.'
}

exit $code
