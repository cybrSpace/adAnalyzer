# Dot-sourced only by the fresh, guarded CompareAccountEvidenceFixture process.
$observed = $PairMode -ceq 'Observer'
if ($observed) {
    # Compile a second, disposable copy. Never credit the instrumented assembly as the shipped one.
    $source = Join-Path $RepositoryRoot 'bin'
    $hostPath = Join-Path $temporary 'AssessmentHost.ps1'
    [IO.File]::Copy((Join-Path $source 'AssessmentHost.ps1'), $hostPath)
    foreach ($inputPath in [IO.Directory]::GetFiles($source, '*.cs')) {
        [IO.File]::Copy($inputPath, (Join-Path $temporary ([IO.Path]::GetFileName($inputPath))))
    }
    $points = @{
        'public SavedEvaluation Evaluate(' = 'PairProbe.Deny("Evaluate");'
        'internal static FileStream Open(string path' = 'PairProbe.Opens.Add(path);'
        'public static SavedAccountEvidence Read(' = 'PairProbe.Admit(input);'
        'internal static SavedFields Parse(' = 'PairProbe.Decodes++;'
        'internal SavedAccountEvidence(' = 'PairProbe.Normalizations++;'
        'public AccountEvidenceComparison Compare(SavedAccountEvidence' = 'PairProbe.Decisions++;'
        'internal DirectoryCollector(' = 'PairProbe.Deny("Collect");'
        'internal AccountResult EvaluateSetting(AccountRule' = 'if (!PairProbe.Batch) PairProbe.Deny("Rule"); PairProbe.Rules++;'
        'private SavedEvaluation NewEvaluation(' = 'PairProbe.Identities++;'
        'internal SavedEvaluation(' = 'if (PairProbe.Batch) PairProbe.Results++;'
        'internal OpenedAccountEvidence(' = 'if (PairProbe.Batch) PairProbe.Positions++;'
        'var rows = new OpenedAccountEvidence[inputs.Length];' = 'PairProbe.Buffers++;'
        'private bool HasEvaluator(' = 'if (PairProbe.Withhold && ArtifactVersion == "v1") return false;'
        'private AuthorizedDirectoryReader(' = 'PairProbe.Deny("Reader");'
    }
    $encoding = [Text.UTF8Encoding]::new($false)
    # Every observer must bind once across the copied owners, including methods in different files.
    $bound = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($path in [IO.Directory]::GetFiles($temporary, '*.cs')) {
        $code = [IO.File]::ReadAllText($path)
        $before = $bound.Count
        foreach ($signature in $points.Keys) {
            $pattern = [regex]::Escape($signature)
            if (!$signature.EndsWith(';')) { $pattern += '[^{};]*\)\s*\{' }
            $hits = [regex]::Matches($code, $pattern)
            foreach ($hit in $hits) {
                Assert-AccountComparison ($hits.Count -eq 1 -and $bound.Add($signature)) ('Rebind the pair probe at ' + $signature)
                $code = $code.Insert($hit.Index + $hit.Length, ' ' + $points[$signature])
            }
        }
        if ($bound.Count -ne $before) { [IO.File]::WriteAllText($path, $code, $encoding) }
    }
    foreach ($signature in $points.Keys) {
        Assert-AccountComparison ($bound.Contains($signature)) ('Rebind the pair probe at ' + $signature)
    }
    $probeSource = @'
namespace ADAnalyzer.Assessment
{
    using global::System;
    using global::System.Collections.Generic;
    using global::System.IO;

    public static class PairProbe
    {
        public static readonly List<string> Opens = new List<string>();
        public static readonly List<string> Denied = new List<string>();
        public static readonly List<FileStream> Reads = new List<FileStream>();
        public static int Decodes, Normalizations, Decisions, Rules, Identities;
        public static int Buffers, Results, Positions;
        public static bool Batch, Withhold;
        private static Func<bool> contend;
        public static void Deny(string reason)
        {
            Denied.Add(reason);
            throw new InvalidOperationException("Forbidden cold operation.");
        }
        public static void Calibrate()
        {
            try { new DirectoryCollector(null, null, null, null, null); } catch (InvalidOperationException) { }
            try { new AuthorizedDirectoryReader((Profile)null, null, null); } catch (InvalidOperationException) { }
            try { new AccountSettingEvaluator().EvaluateSetting((AccountRule)null, false, Guid.Empty,
                false, false, true, true); } catch (InvalidOperationException) { }
        }
        public static void Contend(LocalAccountComparer owner, LocalAccountOriginal first, LocalAccountOriginal second,
            Profile profile, Guid subject)
        {
            contend = delegate {
                var bytes = owner.GetType().GetField("reservedBytes", System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.NonPublic);
                if ((int)bytes.GetValue(owner) != first.Length + second.Length) return false;
                try { owner.Compare(second, first, profile, "1", subject, true, true); }
                catch (InvalidOperationException ex) { return ex.Message == "This comparer already holds a pair."; }
                return false;
            };
        }
        internal static void Admit(FileStream stream)
        {
            Reads.Add(stream);
            if (Reads.Count != 2 || contend == null) return;
            var attempt = System.Threading.Tasks.Task.Factory.StartNew(contend,
                System.Threading.CancellationToken.None, System.Threading.Tasks.TaskCreationOptions.LongRunning,
                System.Threading.Tasks.TaskScheduler.Default);
            contend = null;
            if (!attempt.Wait(10000) || !attempt.Result)
                throw new InvalidOperationException("Opposing admission did not return busy.");
        }
    }
}
'@
    [IO.File]::AppendAllText((Join-Path $temporary 'AssessmentEngine.cs'), [Environment]::NewLine + $probeSource, $encoding)
    . $hostPath
}

Initialize-ADAnalyzerAssessmentTypes
$probe = [ADAnalyzer.Assessment.Documents].Assembly.GetType('ADAnalyzer.Assessment.PairProbe')
Assert-AccountComparison (($null -ne $probe) -eq $observed) 'The probe and ordinary loaders were mixed.'
if ($observed) {
    $probe::Calibrate()
    Assert-AccountComparison (($probe::Denied -join '|') -ceq 'Collect|Reader|Rule') 'The observer missed a caught operation.'
    $probe::Denied.Clear()
}
$subject = [guid]'11111111-1111-4111-8111-111111111111'
$profile = [ADAnalyzer.Assessment.Profile]::new(@{
    ProfileId = 'profile-fixture-a/v1'; CheckId = 'check-account-fixture'
    DirectoryAuthority = 'directory-fixture-a'; NamingContext = 'DC=fixture,DC=invalid'
    SourceId = 'source-fixture-a'; Server = 'dc1.fixture.invalid'
    ReaderViewId = 'reader-fixture-a'; ReaderIdentity = 'reader-fixture-a@fixture.invalid'
    ScopeId = 'scope-fixture-users'; SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
    AllowPasswordNeverExpires = $false
})
$later = [datetimeoffset]::ParseExact('2030-01-02T10:00:04.0000000+00:00', 'o', [Globalization.CultureInfo]::InvariantCulture)
$earlier = $later.AddMinutes(-1)
$setPath = Join-Path $PairRoot 'Set.json'
$clearPath = Join-Path $PairRoot 'Clear.json'
$gapPath = Join-Path $PairRoot 'Unavailable.json'
$original = [ADAnalyzer.Assessment.LocalAccountOriginal]::new($setPath, $SetLength, $SetDigest, 'prepared-account', 'v0', $earlier)
$clear = [ADAnalyzer.Assessment.LocalAccountOriginal]::new($clearPath, $ClearLength, $ClearDigest, 'prepared-account', 'v1', $later)
$gap = [ADAnalyzer.Assessment.LocalAccountOriginal]::new($gapPath, $GapLength, $GapDigest, 'prepared-account', 'v1', $later)
$owner = [ADAnalyzer.Assessment.LocalAccountComparer]::new()
$reservation = $owner.GetType().GetField('reservedBytes', [Reflection.BindingFlags]'Instance,NonPublic')

function Assert-PairSettlement([string]$Left, [string]$Right, [int]$Reads, [int]$Decisions,
    [int]$Decodes = $Reads, [int]$Normalizations = $Decodes) {
    Assert-AccountComparison ($reservation.GetValue($owner) -eq 0 -and $script:ForbiddenComparisonAttempts.Count -eq 0) (
        'Comparison retained its charge or attempted resolution.'
    )
    if ($observed) {
        Assert-AccountComparison ($probe::Denied.Count -eq 0 -and $probe::Decisions -eq $Decisions -and
            $probe::Decodes -eq $Decodes -and $probe::Normalizations -eq $Normalizations -and
            $probe::Identities -eq 0 -and $probe::Rules -eq 0 -and
            $probe::Opens.Count -eq 2 -and $probe::Opens[0] -ceq $Left -and $probe::Opens[1] -ceq $Right -and
            $probe::Reads.Count -eq $Reads -and @($probe::Reads | Where-Object { $_.CanRead }).Count -eq 0) (
            'Wrong capture order, partial decision, retained reader or cold effect.'
        )
        $probe::Opens.Clear()
        $probe::Reads.Clear()
        $probe::Decisions = 0
        $probe::Decodes = 0
        $probe::Normalizations = 0
    }
    foreach ($item in $Left,$Right) {
        if ([IO.File]::Exists($item)) {
            $handle = [IO.File]::Open($item, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            $handle.Dispose()
        }
    }
}

if ($observed) { $probe::Contend($owner, $original, $clear, $profile, $subject) }
$answer = $owner.Compare($original, $clear, $profile, '1', $subject, $true, $true)
Assert-AccountComparison ($answer.Status -ceq 'Changed' -and $answer.Reason -ceq 'DecisiveAccountFactsChanged' -and
    $answer.ReferenceSha256 -ceq $SetDigest -and $answer.CandidateSha256 -ceq $ClearDigest -and
    $answer.ReferenceObservedAt.EqualsExact($earlier) -and $answer.CandidateObservedAt.EqualsExact($later) -and
    $answer.ObjectGuid -eq $subject -and $answer.EnabledChanged -eq $false -and $answer.PasswordNeverExpiresChanged -eq $true) (
    'The set-to-clear pair lost its independently approved facts.'
)
Assert-PairSettlement $setPath $clearPath 2 1
if ($observed) { $probe::Contend($owner, $clear, $original, $profile, $subject) }
$reverse = $owner.Compare($clear, $original, $profile, '1', $subject, $true, $true)
Assert-AccountComparison ($reverse.Status -ceq 'Incomparable' -and $reverse.Reason -ceq 'CandidateObservationNotNewer' -and
    $null -eq $reverse.PasswordNeverExpiresChanged -and $null -eq $reverse.EnabledChanged) 'Wrong reverse-order decision.'
Assert-PairSettlement $clearPath $setPath 2 1
# A matching instant does not authorize a different recorded offset.
$offset = $later.ToOffset([timespan]::FromHours(1))
$stale = [ADAnalyzer.Assessment.LocalAccountOriginal]::new($clearPath, $ClearLength, $ClearDigest, 'prepared-account', 'v1', $offset)
$comparePair = {
    param($candidate)
    $owner.Compare($original, $candidate, $profile, '1', $subject, $true, $true)
}
$emitted = [Collections.Generic.List[object]]::new()
& $comparePair $stale *>&1 | ForEach-Object { $emitted.Add($_) }
$mismatch = $emitted[0]
Assert-AccountComparison ($emitted.Count -eq 1 -and $mismatch.Status -ceq 'Incomparable' -and
    $mismatch.Reason -ceq 'ComparisonProvenanceMismatch' -and $null -eq $mismatch.ObjectGuid -and
    $null -eq $mismatch.EnabledChanged -and $null -eq $mismatch.PasswordNeverExpiresChanged -and
    $mismatch.ReferenceSha256 -ceq $SetDigest -and $mismatch.CandidateSha256 -ceq $ClearDigest -and
    $mismatch.ReferenceObservedAt.EqualsExact($earlier) -and $mismatch.CandidateObservedAt.EqualsExact($later)) (
    'A stale approval changed the original observation or exposed a decision.'
)
Assert-PairSettlement $setPath $clearPath 2 1
$unknown = $owner.Compare($original, $gap, $profile, '1', $subject, $true, $true)
Assert-AccountComparison ($unknown.Status -ceq 'Limited' -and $unknown.Reason -ceq 'DecisiveAccountFactUnavailable' -and
    $null -eq $unknown.PasswordNeverExpiresChanged) 'A missing fact was treated as a change.'
Assert-PairSettlement $setPath $gapPath 2 1
$unproven = $owner.Compare($original, $clear, $profile, '1', $subject, $false, $true)
Assert-AccountComparison ($unproven.Status -ceq 'Limited' -and $unproven.Reason -ceq 'ReaderViewUnverified' -and
    $null -eq $unproven.EnabledChanged) 'An unqualified reader was trusted.'
Assert-PairSettlement $setPath $clearPath 2 1
$nonterminalPair = $owner.Compare($original, $clear, $profile, '1', $subject, $true, $false)
Assert-AccountComparison ($nonterminalPair.Status -ceq 'Limited' -and $nonterminalPair.Reason -ceq 'PageIncomplete' -and
    $null -eq $nonterminalPair.PasswordNeverExpiresChanged) 'An incomplete pair was trusted.'
Assert-PairSettlement $setPath $clearPath 2 1
Assert-BooleanApprovals 'LocalAccountComparer.Compare' {
    param($view, $coverage)
    $owner.Compare($original, $clear, $profile, '1', $subject, $view, $coverage)
}
Assert-AccountComparison ($reservation.GetValue($owner) -eq 0) 'Rejected approval retained a pair reservation.'
if ($observed) {
    Assert-AccountComparison ($probe::Opens.Count -eq 0 -and $probe::Reads.Count -eq 0 -and
        $probe::Decisions -eq 0 -and $probe::Denied.Count -eq 0) 'Malformed approvals reached pair admission or comparison.'
}

$badPath = Join-Path $temporary 'late.json'
$clearBytes = [IO.File]::ReadAllBytes($clearPath)
$body = [Text.Encoding]::UTF8.GetString($clearBytes)
$lateBytes = [Text.Encoding]::UTF8.GetBytes($body.Substring(0, $body.Length - 1) + ',"artifactId":"prepared-account"}')
[IO.File]::WriteAllBytes($badPath, $lateBytes)
$lateDigest = Get-AccountComparisonDigest $lateBytes
$externalPath = Join-Path $temporary 'late-external.json'
$externalBytes = [Text.Encoding]::UTF8.GetBytes($body.Substring(0, $body.Length - 1) +
    ',"requiredExternalReference":"fixture-comparison-canary:refuse-resolution"}')
[IO.File]::WriteAllBytes($externalPath, $externalBytes)
$externalDigest = Get-AccountComparisonDigest $externalBytes
foreach ($fault in 'Missing','Denied','Digest','Version','Late','LateExternal','Substitution') {
    $path = $clearPath
    $expected = [IO.InvalidDataException]
    $message = 'The selected account evidence does not match the approved bytes.'
    $length = $ClearLength
    $hash = $ClearDigest
    $version = 'v1'
    $reads = 2
    $held = $null
    switch ($fault) {
        'Missing' { $path = Join-Path $temporary 'absent.json'; $expected = [IO.IOException]; $reads = 0 }
        'Denied' { $expected = [IO.IOException]; $reads = 0 }
        'Digest' { $hash = $SetDigest }
        'Version' {
            $version = 'unapproved'
            $message = 'The selected account evidence does not match the approved artifact version.'
        }
        'Late' {
            $path = $badPath; $length = $lateBytes.Length; $hash = $lateDigest
            $message = 'The selected account evidence has an invalid or unsupported format.'
        }
        'LateExternal' {
            $path = $externalPath; $length = $externalBytes.Length; $hash = $externalDigest
            $message = 'Required account evidence would need external resolution.'
        }
        'Substitution' {
            $path = Join-Path $temporary 'selected.json'
            [IO.File]::WriteAllBytes($path, $clearBytes)
        }
    }
    if ($reads -eq 0) { $message = 'The approved pair could not be read.' }
    $second = [ADAnalyzer.Assessment.LocalAccountOriginal]::new($path, $length, $hash, 'prepared-account', $version, $later)
    if ($fault -ceq 'Substitution') {
        # Keep the same selection, path and length after a successful admission. Only replace the private copy.
        $before = & $comparePair $second
        Assert-AccountComparison ($before.Status -ceq 'Changed' -and $before.CandidateSha256 -ceq $ClearDigest) (
            'The pinned copy did not start with the admitted candidate.'
        )
        Assert-PairSettlement $setPath $path 2 1
        $replacement = [Text.Encoding]::UTF8.GetBytes($body.Replace('source-fixture-a', 'source-fixture-b'))
        $replacementDigest = Get-AccountComparisonDigest $replacement
        Assert-AccountComparison ($replacement.Length -eq $ClearLength -and $replacementDigest -cne $ClearDigest) (
            'The substitute must change the source without changing its length.'
        )
        [IO.File]::WriteAllBytes($path, $replacement)
    }
    $failure = $null
    $emitted.Clear()
    try {
        if ($fault -ceq 'Denied') {
            $held = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        }
        # Collect incrementally so a terminating failure cannot erase an earlier output.
        try { & $comparePair $second *>&1 | ForEach-Object { $emitted.Add($_) } }
        catch { $failure = $_.Exception.GetBaseException() }
    }
    finally { if ($null -ne $held) { $held.Dispose() } }
    Assert-AccountComparison ($emitted.Count -eq 0 -and $expected.IsInstanceOfType($failure) -and
        $failure.Message -ceq $message) (
        "The second input did not fail at the required boundary for $fault."
    )
    # The second input may fail before parse or after parse but before normalization.
    $decoded = if ($fault -in 'Digest','Substitution') { 1 } else { $reads }
    Assert-PairSettlement $setPath $path $reads 0 $decoded ([Math]::Min(1, $reads))
    if ($fault -ceq 'Substitution') {
        Assert-AccountComparison ((Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($path))) -ceq $replacementDigest) (
            'The refusal changed the substituted input.'
        )
        [IO.File]::WriteAllBytes($path, $clearBytes)
        $restored = & $comparePair $second
        Assert-AccountComparison ($restored.Status -ceq 'Changed' -and $restored.Reason -ceq 'DecisiveAccountFactsChanged' -and
            $restored.ReferenceSha256 -ceq $SetDigest -and $restored.CandidateSha256 -ceq $ClearDigest -and
            $restored.ObjectGuid -eq $subject -and $restored.PasswordNeverExpiresChanged -eq $true) (
            'The same selection could not be used after restoring the approved copy.'
        )
        Assert-PairSettlement $setPath $path 2 1
    }
}
$again = $owner.Compare($original, $clear, $profile, '1', $subject, $true, $true)
Assert-AccountComparison ($again.Reason -ceq 'DecisiveAccountFactsChanged' -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($setPath))) -ceq $SetDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($clearPath))) -ceq $ClearDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($gapPath))) -ceq $GapDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($badPath))) -ceq $lateDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($externalPath))) -ceq $externalDigest -and
    @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management' }).Count -eq 0) (
    'A refused pair changed an original or blocked a valid retry.'
)
Assert-PairSettlement $setPath $clearPath 2 1
'PASS paired original admission via ' + $PairMode

# Measure each admission separately, including the independent missing-fact control.
function Read-BatchOriginal($Path, $Digest, $Version, [switch]$RecordedOpen) {
    if ($observed) { $expected = $probe::Reads.Count + 1 }
    $stream = [IO.File]::OpenRead($Path)
    try {
        if ($RecordedOpen) {
            $opened = [ADAnalyzer.Assessment.Documents]::Open($stream, $Path, $Digest, 'prepared-account', $Version)
            Assert-AccountComparison ($null -eq $opened.Evaluation) 'Recorded Open requested an evaluation.'
            $admitted = $opened.Evidence
        }
        else { $admitted = [ADAnalyzer.Assessment.Documents]::Read($stream, $Path, $Digest, 'prepared-account', $Version) }
        Assert-AccountComparison ($stream.CanRead -and $stream.Position -eq $stream.Length) 'Wrong borrowed stream lifetime.'
    }
    finally { $stream.Dispose() }
    if ($observed) {
        Assert-AccountComparison ($probe::Reads.Count -eq $expected -and $probe::Decodes -eq $expected -and
            $probe::Normalizations -eq $expected -and -not $probe::Reads[$expected - 1].CanRead) (
            'Expected one closed input, one decode and one normalized account view per original.'
        )
    }
    $admitted
}
$prior = Read-BatchOriginal $setPath $SetDigest 'v0'
$laterClear = Read-BatchOriginal $clearPath $ClearDigest 'v1'
$laterGap = Read-BatchOriginal $gapPath $GapDigest 'v1' -RecordedOpen
$gapRecord = $laterGap.Recorded
$returnedPath = Join-Path $PairRoot 'Returned.json'
$returned = Read-BatchOriginal $returnedPath $ReturnedDigest 'v2'
$when = $later.AddMinutes(1)
$newFinding = $laterClear.Compare($returned, $profile, '1', $subject, $later, $when, $true, $true)
Assert-AccountComparison ($newFinding.Status -ceq 'Changed' -and $newFinding.Reason -ceq 'DecisiveAccountFactsChanged' -and
    $newFinding.PasswordNeverExpiresChanged -eq $true -and $newFinding.EnabledChanged -eq $false -and
    $newFinding.ObjectGuid -eq $subject -and $newFinding.ReferenceSha256 -ceq $ClearDigest -and
    $newFinding.CandidateSha256 -ceq $ReturnedDigest -and $newFinding.CandidateObservedAt.EqualsExact($when) -and
    $returned.GetOriginalBytes().Length -eq $ReturnedLength -and $returned.RuleVersion -ceq '1' -and
    $laterClear.Recorded.Outcome -ceq 'ScopedNonfinding' -and $returned.Recorded.Outcome -ceq 'Finding' -and
    $returned.Recorded.Reason -ceq 'PasswordNeverExpiresSet' -and
    $laterClear.Recorded.EvaluationId -cne $returned.Recorded.EvaluationId) (
    'The newly observed finding was lost or attributed to a different rule.'
)
if ($observed) {
    Assert-AccountComparison ($probe::Reads.Count -eq 4 -and $probe::Denied.Count -eq 0 -and
        $probe::Decisions -eq 1 -and $probe::Rules -eq 0 -and $probe::Identities -eq 0) 'Unexpected admission or comparison work.'
    $probe::Reads.Clear()
    $probe::Decisions = 0
    $probe::Batch = $true
}
$first = [ADAnalyzer.Assessment.AccountSelection]::new($prior, $profile, '1', $subject, $earlier, $true, $true)
$last = [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '1', $subject, $later, $true, $true)
$missing = [ADAnalyzer.Assessment.AccountSelection]::new($laterGap, $profile, '1', $subject, $later, $true, $true)
$expectedPair = @(
    @{ Evidence = $prior; Version = 'v0'; Digest = $SetDigest; Time = $earlier; Flag = $true
       Outcome = 'Finding'; Reason = 'PasswordNeverExpiresSet'; RecordedId = $prior.Recorded.EvaluationId }
    @{ Evidence = $laterClear; Version = 'v1'; Digest = $ClearDigest; Time = $later; Flag = $false
       Outcome = 'ScopedNonfinding'; Reason = 'PasswordNeverExpiresClear'; RecordedId = $laterClear.Recorded.EvaluationId }
)
Assert-BooleanApprovals 'AccountSelection' {
    param($view, $coverage)
    [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '1', $subject, $later, $view, $coverage)
}
$wrong = [guid]'22222222-2222-4222-8222-222222222222'
foreach ($invalid in @(
    [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '1', $subject, $later, $false, $true)
    [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '1', $wrong, $later, $true, $true)
)) {
    $denied = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($invalid))
    $decision = $denied.Positions[0].Evaluation
    Assert-AccountComparison ($denied.Unknown -eq 1 -and $denied.Coverage -ceq 'Limited' -and
        $decision.Reason -ceq 'IndependentDecisionProvenanceUnavailable' -and
        $decision.Execution -ceq 'NotEvaluated' -and $null -eq $decision.EvaluationId) 'Unapproved position was evaluated.'
}
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 0 -and $probe::Identities -eq 0) 'Missing authority called the rule or issued IDs.'
}
$nonterminal = [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '1', $subject, $later, $true, $false)
$limited = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($nonterminal))
Assert-AccountComparison ($limited.Unknown -eq 1 -and $limited.Coverage -ceq 'Limited' -and
    $limited.Positions[0].Evaluation.Reason -ceq 'PageIncomplete' -and
    $limited.Positions[0].Evaluation.EvaluationId) 'Missing terminal coverage established clearance.'
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 1 -and $probe::Identities -eq 1) 'Expected the original rule to withhold clearance.'
    $probe::Buffers = 0
    $probe::Results = 0
    $probe::Positions = 0
    $probe::Rules = 0
    $probe::Identities = 0
}
$calibration = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($first, $last))
Assert-AccountComparison ($calibration.Execution -ceq 'Completed' -and $calibration.Coverage -ceq 'Complete' -and
    $calibration.Positions.Count -eq 2 -and $calibration.Findings -eq 1 -and $calibration.Unknown -eq 0 -and
    $calibration.Positions[0].Evaluation.Reason -ceq 'PasswordNeverExpiresSet' -and
    $calibration.Positions[1].Evaluation.Reason -ceq 'PasswordNeverExpiresClear') 'The positive batch was incomplete.'
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 2 -and $probe::Identities -eq 2 -and $probe::Buffers -eq 1 -and
        $probe::Results -eq 2 -and $probe::Positions -eq 2) 'Unbound rule, ID or result observer.'
}

# v0 and v1 identify artifacts. Only expiry rule 1 is available. An absent implementation
# cannot establish a rule effect, even when both originals carry decisive facts.
$ids = [Collections.Generic.HashSet[guid]]::new()
foreach ($item in $expectedPair) {
    Assert-AccountComparison ($item.RecordedId -and [guid]$item.RecordedId -ne [guid]::Empty -and
        $ids.Add([guid]$item.RecordedId)) 'Missing or repeated original ID.'
    $absent = [ADAnalyzer.Assessment.AccountSelection]::new($item.Evidence, $profile, '2', $subject, $item.Time, $true, $true)
    $unsupported = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($absent))
    Assert-AccountComparison ($unsupported.Execution -ceq 'UnsupportedImplementation' -and
        $unsupported.Coverage -ceq 'Limited' -and $unsupported.Positions.Count -eq 0) (
        "An unavailable expiry version issued a result for $($item.Version)."
    )
}
$incompatible = $prior.Compare($laterClear, $profile, '2', $subject, $earlier, $later, $true, $true)
Assert-AccountComparison ($incompatible.Status -ceq 'Incomparable' -and $incompatible.Reason -ceq 'AccountRuleNotComparable' -and
    $null -eq $incompatible.EnabledChanged -and $null -eq $incompatible.PasswordNeverExpiresChanged -and
    $null -eq $incompatible.ObjectGuid) 'An unavailable expiry version produced a comparison.'

# Change only a caller-owned copy. Compare the admitted facts, then explicitly evaluate again.
$copy = $prior.GetOriginalBytes()
$copy[0] = $copy[0] -bxor 1
$delta = $prior.Compare($laterClear, $profile, '1', $subject, $earlier, $later, $true, $true)
Assert-AccountComparison ($delta.Status -ceq 'Changed' -and $delta.Reason -ceq 'DecisiveAccountFactsChanged' -and
    $delta.EnabledChanged -eq $false -and $delta.PasswordNeverExpiresChanged -eq $true -and
    $delta.ObjectGuid -eq $subject -and $delta.ReferenceSha256 -ceq $SetDigest -and
    $delta.CandidateSha256 -ceq $ClearDigest -and $delta.ReferenceObservedAt.EqualsExact($earlier) -and
    $delta.CandidateObservedAt.EqualsExact($later)) 'Comparison lost the selected evidence-only change.'
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 2 -and $probe::Identities -eq 2 -and $probe::Decisions -eq 2) (
        'Version refusal or comparison ran an evaluator or issued an identity.'
    )
}
$replay = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($first, $last))
foreach ($batch in $calibration, $replay) {
    Assert-AccountComparison ($batch.Execution -ceq 'Completed' -and $batch.Coverage -ceq 'Complete' -and
        $batch.Positions.Count -eq 2 -and $batch.Findings -eq 1 -and $batch.Unknown -eq 0) 'Replay changed batch coverage.'
    foreach ($i in 0,1) {
        $item = $expectedPair[$i]
        $position = $batch.Positions[$i]
        $report = [ADAnalyzer.Assessment.Reports]::ForOpened($position)
        Assert-AccountComparison ([object]::ReferenceEquals($position.Evidence, $item.Evidence) -and
            $item.Evidence.RuleVersion -ceq '1' -and $report.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
            $report.ArtifactId -ceq 'prepared-account' -and $report.ArtifactVersion -ceq $item.Version -and
            $report.EvidenceSha256 -ceq $item.Digest -and $report.ObservedAt.EqualsExact($item.Time) -and
            $report.ObjectGuid -eq $subject -and $report.ScopeId -ceq 'scope-fixture-users' -and
            $report.ReaderViewId -ceq 'reader-fixture-a' -and $report.Coverage -ceq 'Complete' -and
            $report.Enabled -eq $true -and $report.PasswordNeverExpires -eq $item.Flag -and
            $report.Outcome -ceq $item.Outcome -and $report.Reason -ceq $item.Reason -and
            $report.Execution -ceq 'Reevaluated' -and $report.EvaluationId -ceq $position.Evaluation.EvaluationId -and
            [guid]$report.EvaluationId -ne [guid]::Empty -and $ids.Add([guid]$report.EvaluationId)) (
            "The issued result lost its original, version, time, verdict or distinct identity at position $i."
        )
    }
}
$rejected = $false
try { $null = [ADAnalyzer.Assessment.Reports]::Generate($prior, $replay.Positions[1].Evaluation) }
catch {
    $cause = $_.Exception.GetBaseException()
    if ($cause -isnot [ArgumentException] -or $cause.ParamName -cne 'selected') { throw }
    $rejected = $true
}
Assert-AccountComparison ($rejected -and $script:ForbiddenComparisonAttempts.Count -eq 0) (
    'Replay mixed results across artifacts or attempted an external lookup.'
)
foreach ($item in $expectedPair) {
    $recorded = $item.Evidence.Recorded
    Assert-AccountComparison ($recorded.EvaluationId -ceq $item.RecordedId -and $recorded.Execution -ceq 'Recorded' -and
        $recorded.Coverage -ceq 'Complete' -and $recorded.Outcome -ceq $item.Outcome -and $recorded.Reason -ceq $item.Reason -and
        (Get-AccountComparisonDigest ($item.Evidence.GetOriginalBytes())) -ceq $item.Digest) 'Replay changed a sealed original.'
}
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 4 -and $probe::Identities -eq 4 -and $probe::Decisions -eq 2 -and
        $probe::Reads.Count -eq 0 -and $probe::Opens.Count -eq 0 -and $probe::Denied.Count -eq 0 -and
        $probe::Decodes -eq 4 -and $probe::Normalizations -eq 4) 'Replay reacquired, reprocessed or skipped evidence.'
    $probe::Decisions = 0
    $probe::Rules = 0
    $probe::Identities = 0
    # Withdraw the later implementation while leaving its versioned evidence contract intact.
    $probe::Buffers = 0
    $probe::Results = 0
    $probe::Positions = 0
    $probe::Withhold = $true
}
else {
    # In the shipped package withhold approval for the later evaluator.
    $last = [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '', $subject, $later, $true, $true)
    $missing = [ADAnalyzer.Assessment.AccountSelection]::new($laterGap, $profile, '', $subject, $later, $true, $true)
}
$refusal = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($first, $last))
Assert-AccountComparison ($refusal.Execution -ceq 'UnsupportedImplementation' -and $refusal.Coverage -ceq 'Limited' -and
    $refusal.Positions.Count -eq 0 -and
    (Get-AccountComparisonDigest ($prior.GetOriginalBytes())) -ceq $SetDigest -and
    (Get-AccountComparisonDigest ($laterClear.GetOriginalBytes())) -ceq $ClearDigest -and
    $prior.Recorded.Outcome -ceq 'Finding' -and $laterClear.Recorded.Outcome -ceq 'ScopedNonfinding') (
    'A late missing evaluator issued a partial batch or changed an original.'
)
# The same missing fact cannot establish answerability under a different approved offset.
# Also put a known gap first and withhold the final answerable row's local rule version.
$version = if ($observed) { '1' } else { '' }
$crossed = [ADAnalyzer.Assessment.AccountSelection]::new($laterGap, $profile, $version, $subject, $offset, $true, $true)
$unavailable = [ADAnalyzer.Assessment.AccountSelection]::new($returned, $profile, '2', $subject, $when, $true, $true)
$unclassified = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($first, $crossed))
$late = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($missing, $first, $unavailable))
foreach ($blocked in $unclassified, $late) {
    Assert-AccountComparison ($blocked.Execution -ceq 'UnsupportedImplementation' -and $blocked.Coverage -ceq 'Limited' -and
        $blocked.Positions.Count -eq 0 -and $blocked.Findings -eq 0 -and $blocked.Unknown -eq 0) (
        'An unqualified gap or unavailable final rule issued a partial result.'
    )
}
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 0 -and $probe::Identities -eq 0 -and $probe::Buffers -eq 0 -and
        $probe::Results -eq 0 -and $probe::Positions -eq 0) 'The batch ran or built results before refusal.'
}
$mixed = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($first, $missing))
$answer = [ADAnalyzer.Assessment.Reports]::ForOpened($mixed.Positions[0])
$held = [ADAnalyzer.Assessment.Reports]::ForOpened($mixed.Positions[1])
Assert-AccountComparison ($mixed.Execution -ceq 'Completed' -and $mixed.Coverage -ceq 'Limited' -and
    $mixed.Positions.Count -eq 2 -and $mixed.Findings -eq 1 -and $mixed.Unknown -eq 1 -and
    $answer.Outcome -ceq 'Finding' -and $answer.Execution -ceq 'Reevaluated' -and $answer.EvaluationId -and
    $answer.EvidenceSha256 -ceq $SetDigest -and $held.Outcome -ceq 'Unknown' -and $held.EvidenceSha256 -ceq $GapDigest -and
    $held.Reason -ceq 'DecisiveAccountFactUnavailable' -and $held.Execution -ceq 'NotEvaluated' -and
    $null -eq $held.EvaluationId -and $script:ForbiddenComparisonAttempts.Count -eq 0) 'Wrong batch gap or evidence.'
$recordedGap = [ADAnalyzer.Assessment.Reports]::Generate($laterGap, $gapRecord)
Assert-AccountComparison ([object]::ReferenceEquals($mixed.Positions[1].Evidence, $laterGap) -and
    $held.ObjectGuid -eq $subject -and $held.ObservedAt.EqualsExact($later) -and $held.Coverage -ceq 'Limited' -and
    $null -eq $held.Enabled -and $null -eq $held.PasswordNeverExpires -and $recordedGap.Execution -ceq 'Recorded' -and
    $recordedGap.Outcome -ceq 'Unknown' -and $recordedGap.EvaluationId -ceq $gapRecord.EvaluationId -and
    $gapRecord.Reason -ceq 'UserAccountControlMissing' -and (Get-AccountComparisonDigest ($laterGap.GetOriginalBytes())) -ceq $GapDigest -and
    (Get-AccountComparisonDigest ($returned.GetOriginalBytes())) -ceq $ReturnedDigest -and
    $reservation.GetValue($owner) -eq 0 -and $script:ForbiddenComparisonAttempts.Count -eq 0) 'Cold preflight changed a sealed original or retained custody.'
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 1 -and $probe::Identities -eq 1 -and $probe::Opens.Count -eq 0 -and
        $probe::Buffers -eq 1 -and $probe::Results -eq 2 -and $probe::Positions -eq 2 -and
        $probe::Decodes -eq 4 -and $probe::Normalizations -eq 4 -and
        $probe::Reads.Count -eq 0 -and $probe::Denied.Count -eq 0 -and $probe::Decisions -eq 0) 'Unexpected batch work.'
}
'PASS cold gap admission and refusal before result allocation via ' + $PairMode
'PASS selected originals preflight and missing decisive fact via ' + $PairMode
'PASS newly observed finding and sealed replay via ' + $PairMode
