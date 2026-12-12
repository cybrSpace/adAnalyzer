[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ApprovedDigests
)

$ErrorActionPreference = 'Stop'
$script:Attempts = [Collections.Generic.List[string]]::new()
function Stop-DisabledEvidenceEffect {
    $script:Attempts.Add($MyInvocation.InvocationName)
    throw 'The cold disabled-state fixture observed a forbidden attempt.'
}

function Assert-DisabledEvidence([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

foreach ($name in 'New-ADAnalyzer', 'Get-ADAnalyzerDirectoryCommand', 'Read-ADAnalyzerDirectoryIdentity',
    'Read-ADAnalyzerUserPage', 'Get-ADRootDSE', 'Get-ADUser', 'Import-Module', 'Resolve-Path',
    'Get-Content', 'Invoke-WebRequest', 'Invoke-RestMethod') {
    Set-Alias -Name $name -Value Stop-DisabledEvidenceEffect -Scope Script -Force
}
try {
    Resolve-Path 'disabled-evidence-canary:local'
}
catch {
    # A caught path resolution attempt must still be observed.
}
try {
    Get-ADUser
}
catch {
    # A caught acquisition attempt must still be observed.
}
Assert-DisabledEvidence (($script:Attempts -join ',') -ceq 'Resolve-Path,Get-ADUser') 'The cold observer missed a caught attempt.'
$script:Attempts.Clear()

. (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
$entry = Get-Command -Name Open-ADAnalyzerAccountEvidence -ErrorAction Stop
Assert-DisabledEvidence ($entry.ScriptBlock.File -ceq (Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1') -and
    -not ('ADAnalyzer.Assessment.Documents' -as [type])) 'The package consumer did not start cold through the Class loader.'

function Open-FixtureEvidence([string]$Name, [string]$Digest, [hashtable]$Decision, [string]$ArtifactName = $Name) {
    $path = Join-Path $Directory ($Name + '.json')
    $content = [IO.File]::ReadAllBytes($path)
    $selection = @{
        SourcePath = $path
        Sha256 = $Digest
        ArtifactId = 'disabled-' + $ArtifactName
        ArtifactVersion = 'evidence-v1'
    }
    $stream = [IO.File]::OpenRead($path)
    try {
        $opened = & $entry -InputStream $stream @selection @Decision
        Assert-DisabledEvidence ($stream.CanRead -and $stream.Position -eq $stream.Length -and
            [Convert]::ToBase64String($opened.Evidence.GetOriginalBytes()) -ceq [Convert]::ToBase64String($content) -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq [Convert]::ToBase64String($content)) (
            'Open changed the admitted bytes or closed the borrowed handle.'
        )
        $opened
    }
    finally {
        $stream.Dispose()
    }
}

$subject = [guid]'01234567-89ab-4def-8080-28292a5cff00'
$observed = [datetimeoffset]'2030-04-01T12:00:00+00:00'
$profile = @{
    RuleId = 'ACCOUNT.DISABLED_STATE'
    SubjectGuid = $subject
    ProfileId = 'profile-fixture-a/v1'
    CheckId = 'check-account-fixture'
    DirectoryAuthority = 'directory-fixture-a'
    NamingContext = 'DC=fixture,DC=invalid'
    SourceId = 'source-fixture-a'
    Server = 'dc1.fixture.invalid'
    ReaderViewId = 'reader-fixture-a'
    ReaderIdentity = 'reader-fixture-a@fixture.invalid'
    ScopeId = 'scope-fixture-users'
    SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
}
$decision = @{
    ApprovedProfile = $profile
    ApprovedRuleVersion = 'disabled-state-v1'
    ApprovedSubject = $subject
    ApprovedObservation = $observed
    ApprovedReaderView = $true
    ApprovedTerminalCoverage = $true
}
$cases = [ordered]@{
    Disabled = @('Finding', 'AccountDisabledSet', 'Complete', $false)
    Enabled = @('ScopedNonfinding', 'AccountDisabledClear', 'Complete', $true)
    Missing = @('Unknown', 'DecisiveAccountFactUnavailable', 'Limited', $null)
    PartialPresent = @('Finding', 'AccountDisabledSet', 'Limited', $false)
    PartialClear = @('Unknown', 'PageIncomplete', 'Limited', $null)
    Unverified = @('Unknown', 'IndependentDecisionProvenanceUnavailable', 'Limited', $null)
}
$digests = $ApprovedDigests.Split(',')
Assert-DisabledEvidence ($digests.Length -eq ($cases.Count + 2)) 'The cold fixture lacks independent digest selections.'
$admitted = @{}
$index = 0
foreach ($name in $cases.Keys) {
    $outcome, $reason, $coverage, $enabled = $cases[$name]
    $recorded = Open-FixtureEvidence $name $digests[$index] @{}
    $caseDecision = $decision.Clone()
    if ($name -ceq 'Enabled') {
        $caseDecision.ApprovedObservation = $observed.AddMinutes(1)
    }
    $explicit = Open-FixtureEvidence $name $digests[$index] $caseDecision
    $recordedReport = [ADAnalyzer.Assessment.Reports]::ForOpened($recorded)
    $explicitReport = [ADAnalyzer.Assessment.Reports]::ForOpened($explicit)
    Assert-DisabledEvidence ($null -eq $recorded.Evaluation -and $recordedReport.Execution -ceq 'Recorded' -and
        $recordedReport.Outcome -ceq $outcome -and $recordedReport.EvaluationId -ceq $recorded.Evidence.Recorded.EvaluationId -and
        $explicit.Evidence.Recorded.EvaluationId -ceq $recorded.Evidence.Recorded.EvaluationId -and
        $explicit.Evaluation.Execution -ceq 'Reevaluated' -and $explicitReport.Outcome -ceq $outcome -and
        $explicitReport.Reason -ceq $reason -and $explicitReport.Coverage -ceq $coverage -and
        $explicitReport.EvaluationId -ceq $explicit.Evaluation.EvaluationId -and
        $explicitReport.EvaluationId -cne $recordedReport.EvaluationId -and
        [object]::Equals($explicitReport.Enabled, $enabled) -and $null -eq $explicitReport.PasswordNeverExpires -and
        $explicitReport.ObjectGuid -eq $subject -and $explicitReport.ObservedAt.EqualsExact($caseDecision.ApprovedObservation)) (
        "Recorded and explicit Open-to-Report decisions were not independently preserved for $name."
    )
    $admitted.Add($name, $recorded.Evidence)
    $expectedExplanation = switch ($name) {
        'Missing' { 'The saved evidence has no usable account-control fact for the selected account.' }
        'PartialClear' { 'The saved capture did not establish complete coverage of the selected scope.' }
        'Unverified' { 'The saved observation lacks a verified reader view.' }
        default { 'This is the decision preserved in the saved account evidence.' }
    }
    Assert-DisabledEvidence ($recordedReport.Uncertainty -ceq $expectedExplanation -and
        $recordedReport.Reason -ceq 'RecordedDecision' -and $recordedReport.Coverage -ceq $coverage -and
        $recordedReport.FactStatus -ceq 'Retained' -and $null -eq $recordedReport.PasswordNeverExpires) (
        "The recorded disabled-state report did not retain the decision and explain its evidence limit for $name."
    )
    $index++
}

$profileWithWrongSubject = $profile.Clone()
$profileWithWrongSubject.SubjectGuid = [guid]'12345678-90ab-4cde-8790-123456789abc'
$otherProfile = $profile.Clone()
$otherProfile.RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
$otherProfile.Remove('SubjectGuid')
$invalidApprovals = @(
    @{ Field = 'ApprovedSubject'; Value = $profileWithWrongSubject.SubjectGuid; Execution = 'Reevaluated'; Reason = 'IndependentDecisionProvenanceUnavailable' }
    @{ Field = 'ApprovedProfile'; Value = $profileWithWrongSubject; Execution = 'Reevaluated'; Reason = 'IndependentDecisionProvenanceUnavailable' }
    @{ Field = 'ApprovedProfile'; Value = $otherProfile; Execution = 'Reevaluated'; Reason = 'IndependentDecisionProvenanceUnavailable' }
    @{ Field = 'ApprovedRuleVersion'; Value = '1'; Execution = 'UnsupportedImplementation'; Reason = 'CompatibleAccountRuleUnavailable' }
)
foreach ($probe in $invalidApprovals) {
    $changed = $decision.Clone()
    $changed[$probe.Field] = $probe.Value
    $refused = Open-FixtureEvidence 'Disabled' $digests[0] $changed
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($refused)
    Assert-DisabledEvidence ($refused.Evidence.Recorded.Outcome -ceq 'Finding' -and $report.Outcome -ceq 'Unknown' -and
        $report.Execution -ceq $probe.Execution -and $report.Reason -ceq $probe.Reason -and $null -eq $report.Enabled) (
        'An unqualified approval changed the recorded finding or received a resolved outcome.'
    )
}

$wrongVersion = Open-FixtureEvidence 'WrongVersion' $digests[$cases.Count] $decision 'Disabled'
$foreignFlag = Open-FixtureEvidence 'ForeignFlag' $digests[($cases.Count + 1)] $decision 'Disabled'
Assert-DisabledEvidence ($wrongVersion.Evidence.Recorded.Outcome -ceq 'Finding' -and
    $wrongVersion.Evaluation.Execution -ceq 'UnsupportedImplementation' -and $wrongVersion.Evaluation.Outcome -ceq 'Unknown' -and
    $foreignFlag.Evidence.Recorded.Outcome -ceq 'Finding' -and $foreignFlag.Evaluation.Outcome -ceq 'Unknown' -and
    $foreignFlag.Evaluation.Reason -ceq 'DecisiveAccountFactUnavailable') (
    'An unqualified stored version or conflicting password flag changed the recorded result or received a definite decision.'
)

$typed = [ADAnalyzer.Assessment.Profile]::new($profile)
$compared = $admitted.Disabled.Compare(
    $admitted.Enabled, $typed, 'disabled-state-v1', $subject, $observed, $observed.AddMinutes(1), $true, $true
)
Assert-DisabledEvidence ($compared.Status -ceq 'Changed' -and $compared.Reason -ceq 'DecisiveAccountFactsChanged' -and
    $compared.ObjectGuid -eq $subject -and $compared.EnabledChanged -eq $true -and
    $null -eq $compared.PasswordNeverExpiresChanged -and $compared.ReferenceSha256 -ceq $admitted.Disabled.Sha256 -and
    $compared.CandidateSha256 -ceq $admitted.Enabled.Sha256 -and $admitted.Disabled.Recorded.Outcome -ceq 'Finding' -and
    $admitted.Enabled.Recorded.Outcome -ceq 'ScopedNonfinding') (
    'The two independently admitted prepared artifacts did not preserve the named Enabled change and original decisions.'
)
$path = Join-Path $Directory 'Disabled.json'
$stream = [IO.File]::OpenRead($path)
try {
    $direct = [ADAnalyzer.Assessment.Documents]::Open(
        $stream, $path, $digests[0], 'disabled-Disabled', 'evidence-v1',
        $typed, 'disabled-state-v1', $subject, $observed, $true, $true
    )
    $directReport = [ADAnalyzer.Assessment.Reports]::ForOpened($direct)
    $comparison = $direct.Evidence.Compare($direct.Evidence, $typed, 'disabled-state-v1', $subject, $observed, $observed, $true, $true)
    Assert-DisabledEvidence ($stream.CanRead -and $directReport.Outcome -ceq 'Finding' -and
        $directReport.Enabled -eq $false -and $comparison.Status -ceq 'Incomparable' -and
        $comparison.Reason -ceq 'CandidateObservationNotNewer') 'Direct C# admission changed named reporting or allowed a non-later comparison.'
}
finally {
    $stream.Dispose()
}

Assert-DisabledEvidence ($script:Attempts.Count -eq 0 -and @(
        [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
            $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
        }
    ).Count -eq 0) 'The cold named evidence route attempted acquisition or loaded the native AD provider.'
'PASS cold disabled-state borrowed Open and Report'
