[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ExpiryDigests,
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

function Open-FixtureEvidence([string]$Name, [string]$Digest, [hashtable]$Decision, [string]$ArtifactName = $Name,
    [string]$Prefix = 'disabled-') {
    $path = Join-Path $Directory ($Name + '.json')
    $content = [IO.File]::ReadAllBytes($path)
    $selection = @{
        SourcePath = $path
        Sha256 = $Digest
        ArtifactId = $Prefix + $ArtifactName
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
    # Each call selects exactly one independently approved original. The source is unavailable for a second open.
    if ($index -eq 0) { $typed = [ADAnalyzer.Assessment.Profile]::new($profile) }
    $guard = [IO.File]::Open((Join-Path $Directory ($name + '.json')), [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $saved = $recorded.Evidence
        $original = $saved.Recorded
        $bytes = [Convert]::ToBase64String($saved.GetOriginalBytes())
        $issued = $saved.Evaluate($typed, 'disabled-state-v1', $subject, $caseDecision.ApprovedObservation, $true, $true)
        $directReport = [ADAnalyzer.Assessment.Reports]::Generate($saved, $issued)
        Assert-DisabledEvidence ($issued.Execution -ceq 'Reevaluated' -and $issued.EvaluationId -and
            $issued.EvaluationId -cne $original.EvaluationId -and $issued.EvaluationId -cne $explicitReport.EvaluationId -and
            $directReport.EvaluationId -ceq $issued.EvaluationId -and $directReport.Outcome -ceq $outcome -and
            $directReport.Reason -ceq $reason -and $directReport.Coverage -ceq $coverage -and
            $directReport.EvidenceSha256 -ceq $digests[$index] -and $directReport.ObjectGuid -eq $subject -and
            $directReport.ObservedAt.EqualsExact($caseDecision.ApprovedObservation) -and
            [object]::Equals($directReport.Enabled, $enabled) -and $null -eq $directReport.PasswordNeverExpires) (
            "Direct offline Evaluate lost the approved disabled-state decision for $name."
        )
        if ($name -ceq 'Disabled') {
            $unsupported = $saved.Evaluate($typed, '1', $subject, $observed, $true, $true)
            $refusal = [ADAnalyzer.Assessment.Reports]::Generate($saved, $unsupported)
            Assert-DisabledEvidence ($unsupported.Execution -ceq 'UnsupportedImplementation' -and
                $null -eq $unsupported.EvaluationId -and $null -eq $refusal.EvaluationId -and
                $refusal.Outcome -ceq 'Unknown' -and $refusal.Reason -ceq 'CompatibleAccountRuleUnavailable' -and
                $refusal.Coverage -ceq 'Limited' -and $null -eq $refusal.Enabled) (
                'An incompatible local version issued a disabled-state decision.'
            )
        }
        Assert-DisabledEvidence ([object]::ReferenceEquals($saved.Recorded, $original) -and
            $saved.Recorded.EvaluationId -ceq $recordedReport.EvaluationId -and
            [Convert]::ToBase64String($saved.GetOriginalBytes()) -ceq $bytes) 'Explicit Evaluate changed the original.'
    }
    finally { $guard.Dispose() }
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

# These are separate approved opens. An equal observation time does not imply a shared collection.
$expiryDefinition = $profile.Clone()
$expiryDefinition.RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
$expiryDefinition.Remove('SubjectGuid')
$expiryDefinition.CheckId = 'check-expiry-fixture'
$expiryProfile = [ADAnalyzer.Assessment.Profile]::new($expiryDefinition)
$issuedAt = $observed.AddMinutes(1)
$peer = [guid]'22222222-2222-4222-8222-222222222222'
$hashes = $ExpiryDigests.Split(',')
Assert-DisabledEvidence ($hashes.Length -eq 2 -and $hashes[0] -cne $hashes[1]) 'Two approved expiry digests are required.'
$expiryRecords = @{}
foreach ($name in 'Peer','First') {
    $isPeer = $name -ceq 'Peer'
    $id = if ($isPeer) { $peer } else { $subject }
    $hash = $hashes[[int]$isPeer]
    $grant = @{
        ApprovedProfile = $expiryDefinition; ApprovedRuleVersion = '1'; ApprovedSubject = $id
        ApprovedObservation = $issuedAt; ApprovedReaderView = $true; ApprovedTerminalCoverage = $true
    }
    $record = Open-FixtureEvidence $name $hash @{} -Prefix 'expiry-'
    $opened = Open-FixtureEvidence $name $hash $grant -Prefix 'expiry-'
    $source = $record.Evidence
    $expiryRecords[$name] = $source
    $separate = $source.Evaluate($expiryProfile, '1', $id, $issuedAt, $true, $true)
    $originalReason = if ($isPeer) { 'UserAccountControlMissing' } else { 'PasswordNeverExpiresClear' }
    $outcome = if ($isPeer) { 'Unknown' } else { 'ScopedNonfinding' }
    $reason = if ($isPeer) { 'DecisiveAccountFactUnavailable' } else { 'PasswordNeverExpiresClear' }
    $coverage = if ($isPeer) { 'Limited' } else { 'Complete' }
    Assert-DisabledEvidence ($null -eq $record.Evaluation -and $source.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
        $source.CheckId -ceq 'check-expiry-fixture' -and $source.Recorded.Reason -ceq $originalReason -and
        $source.Recorded.Coverage -ceq 'Limited' -and $source.Recorded.Outcome -ceq $outcome -and
        $opened.Evidence.Recorded.EvaluationId -ceq $source.Recorded.EvaluationId -and
        $opened.Evaluation.EvaluationId -cne $separate.EvaluationId) 'The separate expiry selections changed the original.'
    $reports = @(
        [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
        [ADAnalyzer.Assessment.Reports]::Generate($source, $separate)
    )
    foreach ($report in $reports) {
        Assert-DisabledEvidence ($report.ObjectGuid -eq $id -and $report.ObservedAt.EqualsExact($issuedAt) -and
            $report.EvidenceSha256 -ceq $hash -and $report.Execution -ceq 'Reevaluated' -and
            $report.EvaluationId -and $report.EvaluationId -cne $source.Recorded.EvaluationId -and
            $report.Outcome -ceq $outcome -and $report.Reason -ceq $reason -and $report.Coverage -ceq $coverage) (
            "Wrong explicit expiry result for $name."
        )
    }
}
$first = $expiryRecords.First
Assert-DisabledEvidence ($first.ObjectGuid -eq $admitted.Enabled.ObjectGuid -and
    $first.ObservedAt.EqualsExact($admitted.Enabled.ObservedAt) -and $first.CheckId -cne $admitted.Enabled.CheckId -and
    $first.Recorded.EvaluationId -cne $admitted.Enabled.Recorded.EvaluationId -and
    $first.ProvenanceIdentifier -cne $admitted.Enabled.ProvenanceIdentifier -and
    $first.Recorded.EvaluationId -ceq $expiryRecords.Peer.Recorded.EvaluationId -and
    $first.ProvenanceIdentifier -ceq $expiryRecords.Peer.ProvenanceIdentifier) 'The approved positions lost their distinct bindings.'
foreach ($other in $admitted.Enabled, $expiryRecords.Peer) {
    $failure = $null
    try { $null = [ADAnalyzer.Assessment.Reports]::Generate($first, $other.Recorded) }
    catch { $failure = $_.Exception.GetBaseException() }
    Assert-DisabledEvidence ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'selected') (
        'A check or subject substitution reused another recorded decision.'
    )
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
    if ($probe.Execution -ceq 'UnsupportedImplementation') {
        Assert-DisabledEvidence ($null -eq $refused.Evaluation.EvaluationId -and $null -eq $report.EvaluationId) (
            'An unsupported explicit Open issued an evaluation identity.'
        )
    }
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

# An explicit selection groups independent observations without turning them into one collection.
$disabled = [ADAnalyzer.Assessment.AccountSelection]::new($admitted.Disabled, $typed, 'disabled-state-v1',
    $subject, $observed, $true, $true)
$expiry = [ADAnalyzer.Assessment.AccountSelection]::new($first, $expiryProfile, '1', $subject, $issuedAt, $true, $true)
$gap = [ADAnalyzer.Assessment.AccountSelection]::new($expiryRecords.Peer, $expiryProfile, '1', $peer, $issuedAt, $true, $true)
$unknownContract = [ADAnalyzer.Assessment.AccountSelection]::new($wrongVersion.Evidence, $typed, 'disabled-state-v1',
    $subject, $observed, $true, $true)
$blocked = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($expiry, $unknownContract))
Assert-DisabledEvidence ($blocked.Execution -ceq 'UnsupportedImplementation' -and $blocked.Positions.Count -eq 0) (
    'An unknown retained contract allowed a partial decision.'
)
$rejected = $null
try { $null = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($disabled, $unknownContract)) }
catch { $rejected = $_.Exception.GetBaseException() }
Assert-DisabledEvidence ($rejected -is [ArgumentException] -and $rejected.ParamName -ceq 'selection') (
    'A conflicting artifact version was counted twice.'
)
$inputs = [ADAnalyzer.Assessment.AccountSelection[]]@($disabled, $expiry, $gap)
$batch = [ADAnalyzer.Assessment.AccountBatch]::Evaluate($inputs)
$inputs[0] = $gap
Assert-DisabledEvidence ($batch.Execution -ceq 'Completed' -and $batch.Coverage -ceq 'Limited' -and
    $batch.Findings -eq 1 -and $batch.Unknown -eq 1 -and $batch.Positions.Count -eq 3) 'Wrong cold batch totals.'
$ids = [Collections.Generic.HashSet[string]]::new()
$originals = @($admitted.Disabled, $first, $expiryRecords.Peer)
$reasons = @('AccountDisabledSet', 'PasswordNeverExpiresClear', 'DecisiveAccountFactUnavailable')
$outcomes = @('Finding', 'ScopedNonfinding', 'Unknown')
foreach ($i in 0..2) {
    $position = $batch.Positions[$i]
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($position)
    $original = $originals[$i]
    Assert-DisabledEvidence ([object]::ReferenceEquals($position.Evidence, $original) -and
        $report.EvidenceSha256 -ceq $original.Sha256 -and $report.ObjectGuid -eq $original.ObjectGuid -and
        $report.ObservedAt.EqualsExact($original.ObservedAt) -and $report.EvaluationId -cne $original.Recorded.EvaluationId -and
        $report.Reason -ceq $reasons[$i] -and $report.Outcome -ceq $outcomes[$i]) 'Batch position changed.'
    if ($i -eq 2) {
        Assert-DisabledEvidence ($report.Execution -ceq 'NotEvaluated' -and $null -eq $report.EvaluationId -and
            $report.Coverage -ceq 'Limited') 'A missing fact acquired a new evaluation identity.'
    }
    else {
        Assert-DisabledEvidence ($report.Execution -ceq 'Reevaluated' -and $report.EvaluationId -and
            $ids.Add($report.EvaluationId) -and $report.Coverage -ceq 'Complete') 'Wrong batch evaluation identity.'
    }
}
'PASS cold batch two checks and two subjects with independent recorded identities'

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
$reverse = $admitted.Enabled.Compare(
    $admitted.Disabled, $typed, 'disabled-state-v1', $subject, $observed.AddMinutes(1), $observed, $true, $true
)
Assert-DisabledEvidence ($reverse.Status -ceq 'Incomparable' -and $reverse.Reason -ceq 'CandidateObservationNotNewer' -and
    $reverse.ReferenceSha256 -ceq $digests[1] -and $reverse.CandidateSha256 -ceq $digests[0] -and
    $null -eq $reverse.EnabledChanged -and $null -eq $reverse.PasswordNeverExpiresChanged) (
    'The reverse comparison disclosed a change for an older original.'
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
Assert-DisabledEvidence ($admitted.Count -eq 6) 'Not all six approved decisions were exercised.'
'PASS cold disabled-state explicit Evaluate and Open, six single selections and version refusal'
'PASS cold separate originals, two checks for one subject and one check for two subjects'
'PASS cold disabled-state borrowed Open and Report'
