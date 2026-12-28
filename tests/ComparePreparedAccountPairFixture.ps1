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
        'public AccountEvidenceComparison Compare(SavedAccountEvidence' = 'PairProbe.Decisions++;'
        'internal DirectoryCollector(' = 'PairProbe.Deny("Collect");'
        'internal AccountResult EvaluateSetting(AccountRule' = 'if (!PairProbe.Batch) PairProbe.Deny("Rule"); PairProbe.Rules++;'
        'private SavedEvaluation NewEvaluation(' = 'PairProbe.Identities++;'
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
            $hits = [regex]::Matches($code, ([regex]::Escape($signature) + '[^{};]*\)\s*\{'))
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
        public static int Decisions, Rules, Identities;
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

function Assert-PairSettlement([string]$Left, [string]$Right, [int]$Reads, [int]$Decisions) {
    Assert-AccountComparison ($reservation.GetValue($owner) -eq 0 -and $script:ForbiddenComparisonAttempts.Count -eq 0) (
        'Comparison retained its charge or attempted resolution.'
    )
    if ($observed) {
        Assert-AccountComparison ($probe::Denied.Count -eq 0 -and $probe::Decisions -eq $Decisions -and
            $probe::Identities -eq 0 -and $probe::Rules -eq 0 -and
            $probe::Opens.Count -eq 2 -and $probe::Opens[0] -ceq $Left -and $probe::Opens[1] -ceq $Right -and
            $probe::Reads.Count -eq $Reads -and @($probe::Reads | Where-Object { $_.CanRead }).Count -eq 0) (
            'Wrong capture order, partial decision, retained reader or cold effect.'
        )
        $probe::Opens.Clear()
        $probe::Reads.Clear()
        $probe::Decisions = 0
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
$body = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($clearPath))
$lateBytes = [Text.Encoding]::UTF8.GetBytes($body.Substring(0, $body.Length - 1) + ',"artifactId":"prepared-account"}')
[IO.File]::WriteAllBytes($badPath, $lateBytes)
$lateDigest = Get-AccountComparisonDigest $lateBytes
foreach ($fault in 'Missing','Denied','Digest','Version','Late') {
    $path = $clearPath
    $expected = [IO.InvalidDataException]
    $length = $ClearLength
    $hash = $ClearDigest
    $version = 'v1'
    $reads = 2
    $held = $null
    switch ($fault) {
        'Missing' { $path = Join-Path $temporary 'absent.json'; $expected = [IO.IOException]; $reads = 0 }
        'Denied' { $expected = [IO.IOException]; $reads = 0 }
        'Digest' { $hash = $SetDigest }
        'Version' { $version = 'unapproved' }
        'Late' { $path = $badPath; $length = $lateBytes.Length; $hash = $lateDigest }
    }
    $second = [ADAnalyzer.Assessment.LocalAccountOriginal]::new($path, $length, $hash, 'prepared-account', $version, $later)
    $failure = $exposed = $null
    try {
        if ($fault -ceq 'Denied') {
            $held = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        }
        try { $exposed = $owner.Compare($original, $second, $profile, '1', $subject, $true, $true) }
        catch { $failure = $_.Exception.GetBaseException() }
    }
    finally { if ($null -ne $held) { $held.Dispose() } }
    Assert-AccountComparison ($null -eq $exposed -and $expected.IsInstanceOfType($failure) -and
        ($fault -cne 'Late' -or $failure.Message -ceq 'The selected account evidence has an invalid or unsupported format.')) (
        "The second input did not fail at the required boundary for $fault."
    )
    Assert-PairSettlement $setPath $path $reads 0
}
$again = $owner.Compare($original, $clear, $profile, '1', $subject, $true, $true)
Assert-AccountComparison ($again.Reason -ceq 'DecisiveAccountFactsChanged' -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($setPath))) -ceq $SetDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($clearPath))) -ceq $ClearDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($gapPath))) -ceq $GapDigest -and
    (Get-AccountComparisonDigest ([IO.File]::ReadAllBytes($badPath))) -ceq $lateDigest -and
    @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management' }).Count -eq 0) (
    'A refused pair changed an original or blocked a valid retry.'
)
Assert-PairSettlement $setPath $clearPath 2 1
'PASS paired original admission via ' + $PairMode

# After the comparison controls, select three already admitted originals.
function Read-BatchOriginal($Path, $Digest, $Version) {
    $stream = [IO.File]::OpenRead($Path)
    try { [ADAnalyzer.Assessment.Documents]::Read($stream, $Path, $Digest, 'prepared-account', $Version) }
    finally { $stream.Dispose() }
}
$prior = Read-BatchOriginal $setPath $SetDigest 'v0'
$laterClear = Read-BatchOriginal $clearPath $ClearDigest 'v1'
$laterGap = Read-BatchOriginal $gapPath $GapDigest 'v1'
if ($observed) {
    Assert-AccountComparison ($probe::Reads.Count -eq 3 -and $probe::Denied.Count -eq 0) 'Missing admissions.'
    $probe::Reads.Clear()
    $probe::Batch = $true
}
$first = [ADAnalyzer.Assessment.AccountSelection]::new($prior, $profile, '1', $subject, $earlier, $true, $true)
$last = [ADAnalyzer.Assessment.AccountSelection]::new($laterClear, $profile, '1', $subject, $later, $true, $true)
$missing = [ADAnalyzer.Assessment.AccountSelection]::new($laterGap, $profile, '1', $subject, $later, $true, $true)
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
    $probe::Rules = 0
    $probe::Identities = 0
}
$calibration = [ADAnalyzer.Assessment.AccountBatch]::Evaluate(@($first, $last))
Assert-AccountComparison ($calibration.Execution -ceq 'Completed' -and $calibration.Coverage -ceq 'Complete' -and
    $calibration.Positions.Count -eq 2 -and $calibration.Findings -eq 1 -and $calibration.Unknown -eq 0 -and
    $calibration.Positions[0].Evaluation.Reason -ceq 'PasswordNeverExpiresSet' -and
    $calibration.Positions[1].Evaluation.Reason -ceq 'PasswordNeverExpiresClear') 'The positive batch was incomplete.'
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 2 -and $probe::Identities -eq 2) 'Unbound rule or ID observer.'
    $probe::Rules = 0
    $probe::Identities = 0
    # Withdraw the later implementation while leaving its versioned evidence contract intact.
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
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 0 -and $probe::Identities -eq 0) 'The batch ran or issued IDs before refusal.'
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
if ($observed) {
    Assert-AccountComparison ($probe::Rules -eq 1 -and $probe::Identities -eq 1 -and $probe::Opens.Count -eq 0 -and
        $probe::Reads.Count -eq 0 -and $probe::Denied.Count -eq 0 -and $probe::Decisions -eq 0) 'Unexpected batch work.'
}
'PASS selected originals preflight and missing decisive fact via ' + $PairMode
