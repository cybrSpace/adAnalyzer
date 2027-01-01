[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [Parameter(Mandatory)][ValidateSet('Class', 'Command')][string]$Loader,
    [switch]$ObserveInputs,
    [ValidateSet('Off','Start','Resume','CutUsers','CutComputers','CutTail','CutRestart')][string]$CheckpointChild = 'Off',
    [string]$CheckpointRequests,
    [string]$PauseRequests
)

$ErrorActionPreference = 'Stop'

function Assert-DomainFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Threading;

public static class DomainAssessmentFixture
{
    public static readonly ConcurrentQueue<string> Attempts = new ConcurrentQueue<string>();
    public static readonly ManualResetEventSlim WorkerReady = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim ReleaseWorker = new ManualResetEventSlim(true);
    public static readonly ManualResetEventSlim PageHeld = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim ReleasePage = new ManualResetEventSlim(true);
    public static Guid CallerRunspace { get; set; }
    public static Guid ProviderRunspace { get; set; }
    public static readonly ConcurrentQueue<Guid> ProviderRunspaces = new ConcurrentQueue<Guid>();
    public static string Scenario { get; private set; }
    public static int ExpectedPageSize { get; private set; }
    public static string CandidateUserName { get; set; }
    public static object ReplacementProfile { get; set; }
    public static bool ReplacementUsed { get; set; }
    public static int ComputedReads { get; set; }
    public static long HeldResponseMilliseconds { get; set; }
    public static object EarlierLinks { get; set; }
    public static object GroupReceipt { get; set; }
    public static DateTimeOffset GroupAnchor { get; set; }
    public static DateTimeOffset ApprovalDeadline { get; set; }

    public static void CrossApprovalDeadline()
    {
        if (DateTimeOffset.UtcNow >= ApprovalDeadline)
            throw new InvalidOperationException("The controlled boundary did not start under a valid approval.");
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (DateTimeOffset.UtcNow < ApprovalDeadline)
        {
            if (clock.Elapsed.TotalSeconds > 10)
                throw new TimeoutException("The approval cutoff was never reached.");
            Thread.Sleep(10);
        }
    }

    public static Guid MixedCollectionId { get; set; }
    public static object MixedReceipt { get; set; }
    // One explicit handoff from the successful Split worker to the stale-response control.
    public static object PriorTail { get; set; }
    public static Guid PriorCollection { get; set; }
    public static Guid PriorWorker { get; set; }
    public static bool ReturnedAfterExpiry { get; set; }
    public static uint? CapturedControl { get; set; }
    public static object GpoReceipt { get; set; }

    public static void TryReplaceCapturedRow(System.Collections.ICollection rows, object replacement)
    {
        var root = rows.SyncRoot as System.Collections.IList;
        if (root != null && !root.IsReadOnly)
            root[0] = replacement;
    }

    // Exercise the actual lazy source. foreach disposes the enumerator on
    // early break and normal completion. Keep only the current object.
    public static void CheckStream(System.Collections.IEnumerable source, int expected, Action<object, int> check)
    {
        if (source is System.Collections.ICollection)
            throw new InvalidOperationException("A report stream was materialized.");
        for (int pass = 0; pass < 3; pass++)
        {
            int seen = 0;
            foreach (var item in source)
            {
                check(item, seen++);
                if (pass == 0) break;
            }
            if (seen != (pass == 0 ? Math.Min(1, expected) : expected))
                throw new InvalidOperationException("A report stream skipped or repeated a subject.");
        }
    }

    public static void Reset(string scenario, int pageSize)
    {
        string discarded;
        while (Attempts.TryDequeue(out discarded)) { }
        Guid previous;
        while (ProviderRunspaces.TryDequeue(out previous)) { }
        Scenario = scenario;
        ExpectedPageSize = pageSize;
        CandidateUserName = null;
        ProviderRunspace = Guid.Empty;
        ReplacementProfile = null;
        ReplacementUsed = false;
        HeldResponseMilliseconds = 0;
        EarlierLinks = null;
        GroupReceipt = null;
        MixedCollectionId = Guid.Empty;
        ReturnedAfterExpiry = false;
        ApprovalDeadline = DateTimeOffset.MinValue;
        CapturedControl = null;
        GpoReceipt = null;
        PageHeld.Reset();
        ReleasePage.Set();
        WorkerReady.Reset();
        ReleaseWorker.Set();
    }
}
'@

function Assert-DomainAttempts([string]$Expected) {
    $actual = [DomainAssessmentFixture]::Attempts.ToArray() -join '|'
    Assert-DomainFixture ($actual -ceq $Expected) "Unexpected synthetic provider trace. Expected '$Expected', observed '$actual'."
}

function Assert-CatalogWorkerReads([int]$Count) {
    $worker = [DomainAssessmentFixture]::ProviderRunspace
    $reads = [DomainAssessmentFixture]::ProviderRunspaces.ToArray()
    Assert-DomainFixture (
        $worker -ne [guid]::Empty -and $worker -ne [DomainAssessmentFixture]::CallerRunspace -and
        $reads.Length -eq $Count
    ) 'Missing or unexpected catalog worker reads.'
    foreach ($read in $reads) {
        Assert-DomainFixture ($read -eq $worker) 'The catalog identity and pages must use the same worker.'
    }
}

function New-DomainFixtureProfile([int]$PageSize = 1, [int]$MaximumPages = 2) {
    @{
        ProfileId = 'domain-fixture/v1'
        Scope = 'Domain'
        ScopeId = 'domain-fixture-scope'
        DirectoryAuthority = 'directory-fixture'
        NamingContext = 'DC=domain,DC=fixture,DC=invalid'
        SourceId = 'domain-fixture-source'
        Server = 'dc.domain.fixture.invalid'
        ReaderViewId = 'domain-fixture-view'
        ReaderIdentity = 'reader@domain.fixture.invalid'
        SearchBase = 'DC=domain,DC=fixture,DC=invalid'
        PageSize = $PageSize
        MaximumPages = $MaximumPages
        Checks = @(
            @{
                CheckId = 'expiry-fixture'
                RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
                AllowPasswordNeverExpires = $false
            }
            @{
                CheckId = 'password-required-fixture'
                RuleId = 'ACCOUNT.PASSWORD_NOT_REQUIRED'
            }
        )
    }
}

function New-SelectedFamilyProfile([string[]]$Families) {
    $profile = New-DomainFixtureProfile 2 2
    $profile.ObjectFamilies = $Families
    $profile.Checks = @(
        if ($Families -ccontains 'Users') {
            $profile.Checks
        }
        if ($Families -ccontains 'Computers') {
            @{
                CheckId = 'computer-disabled-fixture'
                RuleId = 'COMPUTER.DISABLED_STATE'
            }
        }
    )
    $profile
}

function New-BudgetProfile([hashtable]$Limits, [bool]$Bounded = $false) {
    $profile = New-SelectedFamilyProfile @('Users', 'Groups', 'GPOs')
    $profile.Limits = $Limits.Clone()
    if ($Bounded) {
        $profile.MaximumPages = 5
    }
    else {
        $profile.Remove('MaximumPages')
    }
    $profile
}

function New-MembershipProfile {
    $profile = New-SelectedFamilyProfile @('Users', 'Groups')
    $profile.Remove('MaximumPages')
    $profile.Limits = @{ MaximumProviderAttempts = 5 }
    $profile.Checks = @(
        $profile.Checks[0]
        @{
            CheckId = 'prohibited-membership'
            RuleId = 'ACCOUNT.PROHIBITED_GROUP_MEMBERSHIP'
            GroupGuid = '00000000-0000-0000-0000-000000000512'
        }
    )
    $profile
}

function New-ConfiguredDomainProfile([int]$PageSize = 1) {
    $profile = New-DomainFixtureProfile $PageSize
    $profile.ObjectFamilies = @('Users')
    $profile.Checks = @(
        @{
            CheckId = 'expiry-strict'
            RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
            AllowPasswordNeverExpires = $false
        }
        @{
            CheckId = 'expiry-allowed'
            RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
            AllowPasswordNeverExpires = $true
        }
        @{
            CheckId = 'next-logon'
            RuleId = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
        }
    )
    $profile
}

function New-CatalogDomainProfile([string]$ThirdCheck, [bool]$AllowExpiry = $false) {
    $profile = New-DomainFixtureProfile
    $profile.ObjectFamilies = @('Users')
    $profile.Checks = @(
        $domainCatalog['account.expiry.flag'].Clone()
        $domainCatalog['playbook.attributes.password.not.required'].Clone()
        if ($ThirdCheck) {
            $domainCatalog[$ThirdCheck].Clone()
        }
    )
    $profile.Checks[0].configuredCheckId = 'catalog-expiry'
    $profile.Checks[0].parameters = @{ allowNeverExpires = $AllowExpiry }
    if ($ThirdCheck -and $ThirdCheck -cne 'playbook.hygiene.disabled.user') {
        $profile.ObjectFamilies += 'Computers'
        $profile.PageSize = 2
    }
    $profile
}

# Fixed synthetic costs, calculated before collection. The page envelope always reserves
# two rows (16 KiB + 2*(32 KiB + 512) for Computers). Each row has 1 KiB, 32 bytes
# per class, then UTF-16 DN, category and class names. User and Computer cost 1,252 and 1,382 before
# the 384 retained bytes per row. Three batch headers and two 'tail' cursors add 784.
$mixedLastPage = (2*1252 + 1382 + 3*384 + 784) + 333408 + 82944
# 641 Users over 321 pages cost 804880 + 82176 + 4374 + 641*384. At the next
# handoff 1,282 future decisions cost more than the 655,080 scratch bytes.
$mixedEvaluationPage = (804880 + 82176 + 4374 + 641*384) + 1282 * 512 + 82944

function Assert-MixedReservation($Collection, $Plan, $Mode) {
    # Two proof headers and four 36-character IDs cost 2*2048 + 4*(48 + 72).
    # The last short page has 128 KiB base + 192 KiB page + 4,576 proof + 3*384 index.
    # Expected peak reservation, peak scratch, retained bytes and bound allocation limit.
    $expected = switch ($Mode) {
        'MixedBudget' { 135648; 135648; 0; 256KB }
        'MixedFull' { 419496; 333024; 10388; 32MB }
        'MixedEvaluation' { $mixedEvaluationPage; 655080; 1798770; $mixedEvaluationPage }
        'MixedDenied' { $mixedLastPage; 333408; 8382; $mixedLastPage }
        'MixedByteShort' { 419760; 333024; 8382; $mixedLastPage - 1 }
        'MixedAttemptCap' { 419760; 333024; 8382; $mixedLastPage }
        { $_ -cin 'MixedShort', 'MixedGap', 'MixedDispute' } { $mixedLastPage; 333408; 10916; $mixedLastPage }
        default { return }
    }
    $usage = $Collection.GetBudgetUsage()
    $limits = $Plan.GetDomainSettings().GetLimits()
    Assert-DomainFixture (
        $limits.MaximumAllocationBytes -eq $expected[3] -and
        ($Mode -cne 'MixedAttemptCap' -or $limits.MaximumProviderAttempts -eq 6) -and
        $usage.PeakReservedBytes -eq $expected[0] -and $usage.PeakScratchBytes -eq $expected[1] -and
        $usage.RetainedBytes -eq $expected[2]
    ) "Unexpected bound limits, reservation, scratch or retained cost in $Mode."
}

function New-MixedWorkerProfile([string]$Mode) {
    $size = if ($Mode -ceq 'MixedBoundary') { 127 } else { 2 }
    $selected = New-DomainFixtureProfile $size
    $selected.PopulationAuthorityId = 'inventory-fixture'
    $selected.Remove('MaximumPages')
    $selected.ObjectFamilies = @('Users', 'Computers')
    $selected.Limits = @{ MaximumAllocationBytes = [int](32MB) }
    if ($Mode -ceq 'MixedBudget') { $selected.Limits.MaximumAllocationBytes = [int](256KB) }
    if ($Mode -cin 'MixedShort', 'MixedGap', 'MixedDenied', 'MixedDispute', 'MixedByteShort', 'MixedAttemptCap') {
        $selected.Limits.MaximumAllocationBytes = $mixedLastPage - [int]($Mode -ceq 'MixedByteShort')
    }
    if ($Mode -ceq 'MixedAttemptCap') { $selected.Limits.MaximumProviderAttempts = 6 }
    if ($Mode -ceq 'MixedEvaluation') { $selected.Limits.MaximumAllocationBytes = $mixedEvaluationPage }
    $selected.Checks = @(
        $domainCatalog['account.expiry.flag'].Clone()
        $domainCatalog['account.expiry.flag'].Clone()
        $domainCatalog['computer.disabled.flag'].Clone()
    )
    $selected.Checks[0].configuredCheckId = 'strict'
    $selected.Checks[0].parameters = @{ allowNeverExpires = $false }
    $selected.Checks[1].configuredCheckId = 'allow'
    $selected.Checks[1].parameters = @{ allowNeverExpires = $true }
    $selected
}

$mixedCohortCases = @(
    'MixedUnbound', 'MixedUnboundDrift',
    'MixedNoProofDrift', 'MixedNoProofOther', 'MixedNoProofOutsidePeer',
    'MixedCrossDrift', 'MixedCrossOther', 'MixedCrossOutside', 'MixedCrossInside'
)

# Count initial evaluations only. Replay and detached report checks must not inflate the ledger.
$mixedPrimary = @(
    'MixedFull', 'MixedStale', 'MixedShort', 'MixedSwap', 'MixedGap', 'MixedBoth', 'MixedDenied', 'MixedReplay',
    'MixedBudget', 'MixedBoundary', 'MixedEmpty', 'MixedNoProof', 'MixedForeign', 'MixedDrift', 'MixedEarlier',
    'MixedWrongSource', 'MixedFuture', 'MixedInvisible', 'MixedDispute', 'MixedCross',
    'MixedHiddenFirst', 'MixedHiddenLast', 'MixedHiddenBoth'
)
$mixedModes = $mixedPrimary + @('MixedLeadingEmpty', 'MixedByteShort', 'MixedAttemptCap', 'MixedEvaluation') +
    $mixedCohortCases + @('MixedInvalidControl')

function New-MixedLedger {
    [DomainAssessmentFixture]::MixedReceipt = $null
    @{
        Modes = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Collections = [Collections.Generic.HashSet[guid]]::new()
        Users = 0; Computers = 0; Proofs = 0; Withheld = 0; Attempts = 0; Batches = 0; Complete = 0; Closed = 0
        Outcomes = @{}; Reasons = @{}; Other = 0
    }
}

function Assert-MixedIntent($Plan, $Mode) {
    $intent = $Plan.GetDomainSettings()
    $declared = $intent.GetDeclaredChecks()
    Assert-DomainFixture (
        ($declared.CheckId -join '|') -ceq 'strict|allow|computer.disabled.flag' -and
        ($declared.Family -join '|') -ceq 'Users|Users|Computers' -and
        ($declared.RuleId -join '|') -ceq 'account.expiry.flag|account.expiry.flag|computer.disabled.flag' -and
        ($declared.DefinitionVersion -join '|') -ceq '1|1|1' -and
        ($declared.Expected -join '|') -ceq 'False|True|False' -and
        $intent.MaximumPages -eq 0 -and $null -ne $intent.GetLimits()
    ) "Mixed assessment changed configured checks, limits or automatic paging in $Mode."
    if ($Mode -ceq 'MixedStale') {
        Assert-DomainFixture ($null -ne [DomainAssessmentFixture]::MixedReceipt) 'No sealed receipt for the cross-run control.'
    }
    Assert-DomainAttempts ''
}

function Assert-MixedIssue($Check, $Definition, $Collection, $Mode) {
    $proof = $Check.GetCoverage()
    $flags = [Reflection.BindingFlags]'NonPublic, Instance'
    # Verify the actual issued objects, even when no row reached the predicate.
    $field = $Check.GetType().GetField('Issue', $flags)
    Assert-DomainFixture ($null -ne $field -and $field.IsInitOnly -and
        $field.FieldType.FullName -ceq 'ADAnalyzer.Assessment.ScalarIssue') "Missing scalar owner for $($Check.CheckId) in $Mode."
    $issue = $field.GetValue($Check)
    $type = $field.FieldType
    Assert-DomainFixture ($null -ne $issue -and $type.GetField('CollectionId', $flags).GetValue($issue) -eq $Collection.CollectionId -and
        [object]::ReferenceEquals($type.GetField('Definition', $flags).GetValue($issue), $Definition) -and
        [object]::ReferenceEquals($type.GetField('Results', $flags).GetValue($issue), $Check.Results) -and
        [object]::ReferenceEquals($type.GetField('Coverage', $flags).GetValue($issue), $proof)
    ) "Unbound typed scalar issue for $($Check.CheckId) in $Mode."
}

function Add-MixedReceipt($Ledger, $Scan, $Expected, $Mode) {
    $evaluation = $Scan.GetDomainEvaluation()
    $collection = $evaluation.Collection
    $definitions = $Scan.Plan.GetDomainSettings().GetDeclaredChecks()
    $primary = $Mode -cin $mixedPrimary
    Assert-DomainFixture ($Ledger.Modes.Add($Mode) -and $Ledger.Collections.Add($collection.CollectionId) -and
        ($Mode -ceq 'MixedFull') -eq ($null -ne [DomainAssessmentFixture]::MixedReceipt)
    ) "Repeated scenario, collection or retained cross-run grant in $Mode."
    for ($i=0; $i -lt 3; $i++) {
        $check = $evaluation.Checks[$i]
        $proof = $check.GetCoverage()
        Assert-MixedIssue $check $definitions[$i] $collection $Mode
        $reason = if ($Mode -ceq 'MixedBudget') { 'AllocationBudgetExhausted' }
            elseif ($i -lt 2 -and $Expected.NoClosure) { 'PopulationCoverageUnverified' }
            elseif ($i -eq 2 -and $Expected.Replaced) { 'PositionMismatch' }
            elseif ($i -eq 2 -and $Expected.ComputerReason) { $Expected.ComputerReason }
            else { 'Complete' }
        Assert-DomainFixture ($proof.Reason -ceq $reason -and $proof.Replayed -eq [int]($i -eq 2 -and $Expected.Dispute)) (
            "Unexpected proof reason or repeated position for $($check.CheckId) in $Mode."
        )
        if ($primary) {
            $Ledger.Proofs++
            $Ledger[$definitions[$i].Family] += $check.Results.Count
            foreach ($answer in $check.Results) {
                $Ledger.Outcomes[$answer.Outcome]++
                if ($answer.Outcome -ceq 'Unknown') { $Ledger.Reasons[$answer.Reason]++ }
            }
        }
        elseif ($Mode -cne 'MixedInvalidControl') { $Ledger.Other += $check.Results.Count }
    }
    if ($primary) {
        $Ledger.Withheld += [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan).GetSummary().WithheldUnknown
        $Ledger.Attempts += $collection.GetBudgetUsage().ProviderAttempts
        $Ledger.Batches += $collection.AcceptedBatchCount
        $Ledger.Complete += [int]($evaluation.Status -ceq 'Complete')
        $Ledger.Closed += [int]($collection.Coverage -ceq 'Complete')
    }
    Assert-DomainAttempts $Expected.Trace
}

function Assert-MixedLedger($Ledger, [string]$Route) {
    $counts = $Ledger.Outcomes
    $reasons = $Ledger.Reasons
    Assert-DomainFixture (
        $mixedPrimary.Count -eq 23 -and $Ledger.Modes.Count -eq 37 -and $Ledger.Proofs -eq 69 -and
        $Ledger.Users -eq 598 -and $Ledger.Computers -eq 32 -and $Ledger.Withheld -eq 5 -and
        $Ledger.Attempts -eq 154 -and $Ledger.Batches -eq 79 -and $Ledger.Complete -eq 4 -and $Ledger.Closed -eq 5 -and
        $counts.Finding -eq 22 -and $counts.ScopedNonfinding -eq 569 -and $counts.Unknown -eq 31 -and
        $counts.Observed -eq 4 -and $counts.NotObserved -eq 4 -and $reasons.PageIncomplete -eq 22 -and
        $reasons.UserAccountControlMissing -eq 4 -and $reasons.SubjectIdentityAmbiguous -eq 4 -and
        $reasons.ReaderViewUnverified -eq 1 -and $Ledger.Other -eq 1345 -and $Ledger.Modes.Contains('MixedInvalidControl')
    ) "Incomplete typed scalar proof via $Route."
    "PASS packaged Domain typed sufficiency via $Route (23 scenarios, 630 scalar positions, 69 proofs)"
    "PASS packaged Domain supplemental sufficiency via $Route (13 controls and invalid account control)"
}

function New-MixedExpectations([string]$Mode) {
    $replace = $Mode -cin 'MixedSwap', 'MixedBoth'
    $dispute = $Mode -cin 'MixedDispute', 'MixedHiddenFirst', 'MixedHiddenLast', 'MixedHiddenBoth'
    $hidden = switch ($Mode) {
        'MixedHiddenFirst' { 3 }
        'MixedHiddenBoth' { 3; 4 }
        'MixedHiddenLast' { 4 }
        'MixedInvisible' { 4 }
    }
    $gap = $Mode -cin 'MixedGap', 'MixedBoth', 'MixedInvalidControl'
    $noClosure = $Mode -cin 'MixedUnbound', 'MixedUnboundDrift', 'MixedCross', 'MixedCrossDrift', 'MixedCrossOther', 'MixedCrossOutside', 'MixedCrossInside'
    $unproved = $noClosure -or $Mode -cin 'MixedNoProof', 'MixedNoProofDrift', 'MixedNoProofOther',
        'MixedNoProofOutsidePeer', 'MixedForeign', 'MixedStale'
    $firstRefused = $Mode -cin 'MixedNoProofOther', 'MixedCrossOther', 'MixedCrossOutside'
    $stopped = $Mode -cin 'MixedByteShort', 'MixedAttemptCap'
    $refused = $stopped -or $Mode -cin 'MixedDenied', 'MixedReplay', 'MixedDrift', 'MixedEarlier', 'MixedWrongSource', 'MixedFuture',
        'MixedNoProofDrift', 'MixedCrossDrift', 'MixedUnboundDrift'
    $reason = switch ($Mode) {
        'MixedDenied' { 'DirectoryReadDenied' }
        'MixedReplay' { 'DirectoryPageBindingMismatch' }
        'MixedEarlier' { 'ObservationTimeUnverified' }
        'MixedFuture' { 'ObservationTimeUnverified' }
        'MixedWrongSource' { 'PopulationSourceUnverified' }
        { $hidden } { 'ReaderViewUnverified' }
        'MixedDispute' { 'SubjectIdentityAmbiguous' }
        { $_ -cin 'MixedDrift', 'MixedNoProofDrift', 'MixedNoProofOther' } { 'PopulationSourceUnverified' }
        'MixedBudget' { 'AllocationBudgetExhausted' }
        'MixedByteShort' { 'AllocationBudgetExhausted' }
        'MixedAttemptCap' { 'ProviderAttemptLimitExceeded' }
        default {
            if ($replace) { 'PopulationRosterMismatch' }
            elseif ($unproved) { 'PopulationCoverageUnverified' }
        }
    }
    # The collection reports the first family gap. Check the Computer refusal separately.
    $computerReason = switch ($Mode) {
        { $_ -cin 'MixedCrossDrift', 'MixedCrossOther', 'MixedUnboundDrift' } { 'PopulationSourceUnverified' }
        'MixedCrossOutside' { 'ObservationTimeUnverified' }
        default { $reason }
    }
    $trace = 'Identity|Proof/User|Proof/Computer'
    $userCount = 2
    $batchSizes = @(1, 1, 1, 1)
    switch ($Mode) {
        'MixedFull' { $batchSizes = @(2, 2); $trace += '|Users/|Computers/' }
        'MixedLeadingEmpty' {
            $batchSizes = @(0, 1, 1, 1, 1)
            $trace += '|Users/|Users/start|Users/tail|Computers/|Computers/tail'
        }
        'MixedBoundary' {
            $userCount = 257
            $batchSizes = @(127, 127, 3, 2)
            $trace += '|Users/|Users/next127|Users/next254|Computers/'
        }
        'MixedEmpty' { $batchSizes = @(1, 1, 0); $trace += '|Users/|Users/tail|Computers/' }
        'MixedBudget' { $batchSizes = @() }
        { $firstRefused } { $batchSizes = @(1, 1); $trace += '|Users/|Users/tail|Computers/' }
        { $stopped } { $batchSizes = @(1, 1, 1); $trace += '|Users/|Users/tail|Computers/' }
        'MixedEvaluation' {
            $userCount = 641
            $batchSizes = @(2) * 320 + @(1, 2)
            $trace += '|Users/'
            for ($i = 2; $i -le 640; $i += 2) { $trace += "|Users/next$i" }
            $trace += '|Computers/'
        }
        default {
            $trace += '|Users/|Users/tail|Computers/|Computers/tail'
            if ($refused) { $batchSizes = @(1, 1, 1) }
        }
    }
    $u = @(foreach ($n in 1..$userCount) { '10000000-0000-4000-8000-' + $n.ToString('d12') })
    $c1 = '20000000-0000-4000-8000-000000000001'
    $c2 = '20000000-0000-4000-8000-000000000002'
    $peer = '20000000-0000-4000-8000-000000000003'
    $c = @($c1, $c2)
    if ($Mode -ceq 'MixedEmpty') { $c = @() }
    $expected = [Collections.Generic.List[string]]::new()
    $issued = [Collections.Generic.List[string]]::new()
    foreach ($check in 'strict', 'allow') {
        $allow = $check -ceq 'allow'
        foreach ($user in $u) {
            $key = "Users/$user/$check/1/$allow"
            $expected.Add($key)
            if ($Mode -ceq 'MixedBudget') { continue }
            if ($user -ceq $u[1] -and $Mode -ceq 'MixedInvalidControl') { $issued.Add("$key|Unknown|UserAccountControlInvalid||") }
            elseif ($user -ceq $u[1] -and $gap) { $issued.Add("$key|Unknown|UserAccountControlMissing||") }
            elseif ($user -ceq $u[0] -and -not $allow) { $issued.Add("$key|Finding|ConditionMet|True|True") }
            elseif ($noClosure) { $issued.Add("$key|Unknown|PageIncomplete|True|$($user -ceq $u[0])") }
            else { $issued.Add("$key|ScopedNonfinding|ConditionNotMet|True|$($user -ceq $u[0])") }
        }
    }
    foreach ($id in $c) { $expected.Add("Computers/$id/computer.disabled.flag/1/False") }
    if ($replace) { $c = @($c1, $peer) }
    if ($refused -or $dispute) { $c = @($c1) }
    if ($firstRefused) { $c = @() }
    if ($Mode -ceq 'MixedBudget') { $u = @(); $c = @() }
    foreach ($id in $c) {
        $key = "Computers/$id/computer.disabled.flag/1/False"
        if ($dispute) { $issued.Add("$key|Unknown|SubjectIdentityAmbiguous||") }
        elseif ($Mode -ceq 'MixedInvisible' -and $id -ceq $c2) { $issued.Add("$key|Unknown|ReaderViewUnverified||") }
        elseif ($reason) { $issued.Add("$key|Unknown|PageIncomplete|$($id -cne $c1)|") }
        elseif ($id -ceq $c1) { $issued.Add("$key|Observed|ConditionMet|False|") }
        else { $issued.Add("$key|NotObserved|ConditionNotMet|True|") }
    }
    if ($dispute) { $c = @($c1, $c1) }
    @{
        Trace = $trace; Batches = $batchSizes; Reason = $reason
        Dispute = $dispute; Hidden = @($hidden)
        Users = $userCount; Rows = $u + $c; Expected = $expected; Issued = $issued
        Replaced = $replace; Unproved = $unproved; Refused = $refused; Gap = $gap
        NoClosure = $noClosure; FirstRefused = $firstRefused; ComputerReason = $computerReason; Computers = $c.Count
        FirstKey = "Computers/$c1/computer.disabled.flag/1/False"
        Missing = "Computers/$c2/computer.disabled.flag/1/False"
        Unexpected = "Computers/$peer/computer.disabled.flag/1/False"
    }
}

# Execute only report expressions from the marked packaged examples.
function Read-MixedReportExample([string]$Name) {
    $readme = [IO.File]::ReadAllText((Join-Path $PackageRoot 'README.md'))
    $blocks = [regex]::Matches($readme, ('(?ms)^<!-- mixed-account-' + $Name + ' -->\r?\n```powershell\r?\n(?<body>.*?)^```\r?$'))
    Assert-DomainFixture ($blocks.Count -eq 1) "Missing or duplicate README report example $Name."
    $source = $blocks[0].Groups['body'].Value.Trim()
    if ($Name -ceq 'advice') {
        Assert-DomainFixture ([string]::Equals($source, '$report.GetObservationAdvice()', [StringComparison]::Ordinal)) (
            'Unexpected expression in the packaged observation advice example.'
        )
        return [scriptblock]::Create($source)
    }
    foreach ($line in ($source -split '\r?\n')) {
        Assert-DomainFixture ($line -cmatch (
            '^if \(\$null -ne \$object\) \{ \$object\.Checks \}$|' +
            '^(?:\$(?:report|summary|object) = )?(?:\[ADAnalyzer\.Assessment\.Reports\]::ForDomainScan\(\$scan\)|' +
            '\$report\.(?:GetSummary|GetFindingsByObject|GetObject)\((?:\$objectGuid)?\)|\$(?:summary|object)(?:\.Checks)?)$'
        )) 'Unexpected expression in the packaged report example.'
    }
    [scriptblock]::Create($source)
}

function Assert-ObservationAdvice($Scan, [string]$Mode) {
    # Independent positions and labels. Do not derive expectations from the report or its totals.
    $u1 = '10000000-0000-4000-8000-000000000001'
    $u2 = '10000000-0000-4000-8000-000000000002'
    $c1 = '20000000-0000-4000-8000-000000000001'
    $c2 = '20000000-0000-4000-8000-000000000002'
    $g1 = '30000000-0000-4000-8000-000000000001'
    $g2 = '30000000-0000-4000-8000-000000000002'
    $page = 'Establish terminal coverage for the same approved scope before drawing an absence conclusion.'
    $ranked = @()
    $unrated = @()
    $omitted = 0
    switch -CaseSensitive ($Mode) {
        { $_ -cin 'MixedGap','MixedInvalidControl' } {
            $why = if ($Mode -ceq 'MixedGap') { 'UserAccountControlMissing' } else { 'UserAccountControlInvalid' }
            $next = 'Obtain a usable account-control fact for the same subject and approved reader view.'
            foreach ($check in 'allow','strict') {
                $ranked += "  Review Users/$u2 Check=$check Version=1 Reason=$why`r`n    $next"
            }
        }
        'MixedInvisible' {
            $ranked += "  Review Computers/$c1 Check=computer.disabled.flag Version=1 Reason=PageIncomplete`r`n    $page"
        }
        { $_ -cin 'MixedUnbound','Escaped' } {
            $id = if ($Mode -ceq 'Escaped') { ('~007E' * 127) + 'C' } else { 'computer.disabled.flag' }
            foreach ($computer in $c1,$c2) {
                $ranked += "  Review Computers/$computer Check=$id Version=1 Reason=PageIncomplete`r`n    $page"
            }
            if ($Mode -ceq 'MixedUnbound') {
                $ranked += "  Review Users/$u1 Check=allow Version=1 Reason=PageIncomplete`r`n    $page"
            }
            $omitted = 5 - $ranked.Count
        }
        { $_ -cin 'MixedGroupsNoApproval','MixedGroupsExpired' } {
            $why = if ($Mode -ceq 'MixedGroupsExpired') { 'InventoryExpired' } else { 'InventoryMissing' }
            $next = 'Confirm the current approved inventory for this check, domain and scope.'
            foreach ($group in $g1,$g2) {
                $ranked += "  Review Groups/$group Check=playbook.hygiene.recorded.group.owner Version=1 Reason=$why`r`n    $next"
                $unrated += "  Defect Groups/$group Check=group.privileged.foreign.member Version=1 Reason=$why`r`n    $next"
            }
        }
        'MixedGroupsIncomplete' {
            $suffix = "Version=1 Reason=InsufficientEvidence`r`n    Verify that all required object fields are visible and complete."
            $ranked += "  Review Groups/$g2 Check=playbook.hygiene.recorded.group.owner $suffix"
            $unrated += "  Warning Groups/$g2 Check=group.empty $suffix"
            $unrated += "  Defect Groups/$g2 Check=group.nested $suffix"
            $unrated += "  Defect Groups/$g2 Check=group.owner.missing $suffix"
        }
        { $_ -cin 'MixedFull','MixedDispute' } { }
        default { return }
    }
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $issued = $Scan.GetDomainEvaluation()
    $total = $ranked.Count + $unrated.Count + $omitted
    $expected = @(
        "Visible Unknown=$total Evaluation=$($issued.EvaluationId) Collection=$($issued.Collection.CollectionId)"
        'Cost unknown. Obtain separate approval before a new Plan and Scan.'
        "Ranked $($ranked.Count) of $($ranked.Count + $omitted)"
        $ranked
        "Unrated $($unrated.Count) of $($unrated.Count)"
        $unrated
        ''
    ) -join "`r`n"
    $example = @(. $script:MixedAdviceExample)
    Assert-DomainFixture ($example.Count -eq 1 -and $example[0] -is [string] -and
        [string]::Equals($example[0], $expected, [StringComparison]::Ordinal) -and
        [Text.Encoding]::UTF8.GetByteCount($example[0]) -le 4096 -and
        [string]::Equals($report.GetObservationAdvice(), $expected, [StringComparison]::Ordinal) -and
        [object]::ReferenceEquals($report.Evaluation, $issued) -and
        [object]::ReferenceEquals($Scan.GetDomainEvaluation(), $issued)
    ) "Changed visible advice, identity, order, limit or cost in $Mode."
}

function Assert-MixedObjectReport($Scan, $Expected, $Mode) {
    $example = @(. $script:MixedSummaryExample)
    $fresh = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    Assert-DomainFixture ([object]::ReferenceEquals($example[0],$summary) -and
        [object]::ReferenceEquals($fresh.GetSummary(),$summary)) 'The example did not reuse the issued summary.'
    $issued = $Scan.GetDomainEvaluation()
    $hidden = if ($Expected.Dispute) { '20000000-0000-4000-8000-000000000001' }
        elseif ($Mode -ceq 'MixedInvisible') { '20000000-0000-4000-8000-000000000002' }
    $bySubject = @{}
    $counts = @{}
    foreach ($line in $Expected.Issued) {
        $parts = $line.Split('|')
        $counts[$parts[1]]++
        $id = $parts[0].Split('/')[1]
        if ($id -cne $hidden) { $bySubject[$id] += @(($parts[0..2] -join '|')) }
    }
    $withheld = [int]($null -ne $hidden)
    Assert-DomainFixture (
        [object]::ReferenceEquals($summary,$report.GetSummary()) -and
        $summary.CollectionId -eq $issued.Collection.CollectionId -and $summary.EvaluationId -eq $issued.EvaluationId -and
        $summary.Coverage -ceq $issued.Collection.Coverage -and $summary.Status -ceq $issued.Status -and
        $summary.Issued -eq $Expected.Issued.Count -and $summary.Unknown -eq [int]$counts['Unknown'] -and
        $summary.VisibleObjects -eq $bySubject.Count -and $summary.WithheldObjects -eq $withheld -and
        $summary.WithheldUnknown -eq $withheld -and $summary.Totals.Count -eq $counts.Count -and
        $summary.Affected.Count -le 5 -and $summary.FindingsBySeverity.Count -eq [int]($counts['Finding'] -gt 0) -and
        [int]$summary.FindingsBySeverity['Review'] -eq [int]$counts['Finding']
    ) "Wrong issued summary in $Mode."
    foreach ($outcome in $counts.Keys) {
        Assert-DomainFixture ($summary.Totals[$outcome] -eq $counts[$outcome]) "Wrong $outcome count in $Mode."
    }
    $families = $issued.Collection.GetFamilyEvidence()
    $originals = @($families[0].GetPopulation(), $families[1].GetPopulation(), $issued.Checks[0].GetCoverage(),
        $issued.Checks[1].GetCoverage(), $issued.Checks[2].GetCoverage())
    $gaps = @($summary.Families) + @($summary.Checks)
    Assert-DomainFixture (($summary.Families.ObjectFamily -join '|') -ceq 'Users|Computers' -and
        ($summary.Checks.CheckId -join '|') -ceq 'strict|allow|computer.disabled.flag') 'Wrong coverage binding.'
    for ($i=0; $i -lt $originals.Count; $i++) {
        $proof = $originals[$i]
        $gap = $gaps[$i]
        $reason = if ($proof.Reason -cne 'Complete') { $proof.Reason }
        Assert-DomainFixture (-not [object]::ReferenceEquals($gap,$proof) -and $gap.Expected -eq $proof.Expected -and
            $gap.Observed -eq $proof.Observed -and $gap.Matched -eq $proof.Matched -and $gap.Missing -eq $proof.Missing -and
            $gap.Unexpected -eq $proof.Unexpected -and $gap.Reason -ceq $reason -and
            [bool]$gap.NextSafeObservation -eq [bool]$reason) "Changed coverage or guidance in $Mode."
    }

    $objects = @($report.GetObjects())
    $findings = @($example | Select-Object -Skip 1)
    $visibleIds = @($Expected.Rows | Where-Object { $_ -cne $hidden })
    Assert-DomainFixture (($objects.ObjectGuid -join '|') -ceq ($visibleIds -join '|') -and
        $findings.Count -eq [int]$counts['Finding'] -and
        (-not $findings.Count -or $findings[0].ObjectGuid -eq [guid]'10000000-0000-4000-8000-000000000001')
    ) "Missing, unexpected or hidden object in $Mode."
    $positions = @{}
    $index = 0
    foreach ($batch in $issued.Collection.Batches) {
        for ($i=0; $i -lt $batch.RowCount; $i++) {
            $id = $Expected.Rows[$index]
            if ($id -cne $hidden) { $positions[$id] = @($index,$batch.Ordinal,$batch.ObservedAt) }
            $index++
        }
    }
    foreach ($item in @($objects) + @($findings) + @($summary.Affected)) {
        $id = $item.ObjectGuid.ToString('D')
        $position = $positions[$id]
        Assert-DomainFixture ($null -ne $position -and $item.CollectionId -eq $issued.Collection.CollectionId -and
            $item.RowIndex -eq $position[0] -and $item.BatchOrdinal -eq $position[1] -and
            $item.ObservedAt.EqualsExact($position[2])) "Wrong admitted evidence reference in $Mode."
        $actual = @(foreach ($answer in $item.Checks) {
            $operator = if ($item.ObjectFamily -ceq 'Users') { 'Allow' } else { 'Equals' }
            Assert-DomainFixture ($answer.Operator -ceq $operator -and
                [bool]$answer.Guidance -eq ($answer.Outcome -ceq 'Finding')) "Wrong setting or guidance in $Mode."
            Assert-DomainFixture ($answer.Severity -ceq 'Review' -and $null -eq $answer.ObservationId -and
                [bool]$answer.NextSafeObservation -eq ($answer.Outcome -ceq 'Unknown')) "Wrong evidence or guidance in $Mode."
            $key = @($item.ObjectFamily,$id,$answer.CheckId,$answer.DefinitionVersion,$answer.Expected) -join '/'
            @($key,$answer.Outcome,$answer.Reason) -join '|'
        })
        Assert-DomainFixture (($actual -join ';') -ceq ($bySubject[$id] -join ';')) "Wrong object detail in $Mode."
    }
    foreach ($id in '10000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000002',
            '20000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000002',
            '20000000-0000-4000-8000-000000000003','10000000-0000-4000-8000-000000000257') {
        $objectGuid = [guid]$id
        $detail = @(. $script:MixedDetailExample)
        $lookup = $object
        if (-not $bySubject.ContainsKey($id)) {
            Assert-DomainFixture ($null -eq $lookup) "Unavailable identity surfaced in $Mode."
            continue
        }
        Assert-DomainFixture ([object]::ReferenceEquals($detail[0],$lookup) -and
            $detail.Count -eq $lookup.Checks.Count + 1) "The README omitted issued answers in $Mode."
        $peer = $objects | Where-Object ObjectGuid -EQ ([guid]$id)
        Assert-DomainFixture (-not [object]::ReferenceEquals($lookup,$peer) -and
            ($lookup | ConvertTo-Json -Compress -Depth 5) -ceq ($peer | ConvertTo-Json -Compress -Depth 5)
        ) "Detached lookup differed from object iteration in $Mode."
    }
    $wire = @($summary,$objects,$findings) | ConvertTo-Json -Compress -Depth 9
    Assert-DomainFixture ($wire -cnotmatch 'reader@|DC=domain|domain-fixture-source|inventory-fixture|"Plan"|"Rows"|"Definition"|"Result"|"Enabled"|"PasswordNeverExpires"' -and
        (-not $hidden -or -not $wire.Contains($hidden)) -and
        (-not $Expected.FirstRefused -or -not $wire.Contains('20000000-0000-4000-8000-000000000001')) -and
        ($bySubject.ContainsKey('20000000-0000-4000-8000-000000000002') -or
            -not $wire.Contains('20000000-0000-4000-8000-000000000002'))
    ) "Unexpected report disclosure in $Mode."
    Assert-ObservationAdvice $Scan $Mode
    Assert-DomainAttempts $Expected.Trace
}

function New-MixedCheckpointStore([string]$Path) {
    $null = [IO.Directory]::CreateDirectory($Path)
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $sid = $identity.User
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid)
        $acl.SetAccessRuleProtection($true, $false)
        $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [Security.AccessControl.InheritanceFlags]::ObjectInherit
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritance,
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow
        ))
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    finally {
        $identity.Dispose()
    }
}

function Get-MixedCheckpointDecisions($Scan) {
    $lines = foreach ($check in $Scan.GetDomainEvaluation().Checks) {
        foreach ($row in $check.Results) {
            @($check.CheckId, $row.ObjectGuid, $row.Outcome, $row.Reason, $row.Enabled, $row.PasswordNeverExpires) -join '|'
        }
    }
    $lines -join ';'
}

function Assert-MixedCheckpointRefusal($Owner, [scriptblock]$Call, [string]$Reason, [string]$Trace = '') {
    $operation = $failure = $null
    try {
        try {
            $operation = & $Call
            $null = $Owner.GetResult($operation)
        }
        catch { $failure = $_.Exception }
        $matched = $false
        for ($cause = $failure; $null -ne $cause; $cause = $cause.InnerException) {
            if ($cause.Message.Contains($Reason)) { $matched = $true; break }
        }
        Assert-DomainFixture $matched "Missing checkpoint refusal '$Reason'."
        if ($null -ne $operation) {
            $status = $Owner.Status($operation)
            $attempts = if ($Trace) { $Trace.Split('|').Length } else { 0 }
            Assert-DomainFixture ($status.Settled -and -not $status.ResultAvailable -and
                $status.DirectoryReadAttempts -eq $attempts -and $status.CleanupState -ceq 'Complete') (
                "A refused worker retained ownership or returned a result after '$Reason'."
            )
        }
        Assert-DomainAttempts $Trace
        if ($Trace) { Assert-CatalogWorkerReads ($Trace.Split('|').Length) }
    }
    finally {
        if ($null -ne $operation) {
            $null = $Owner.Shutdown($operation, [timespan]::FromSeconds(25))
            if ($Owner.Status($operation).Settled) { $operation.Dispose() }
        }
    }
    Assert-DomainAttempts $Trace
}

function Get-MixedCheckpointDigest([string]$Root, [guid]$RequestId, [int]$Position) {
    $prefix = $RequestId.ToString('N')
    $names = @('active.scan', "$prefix.scan") + @(foreach ($n in 1..$Position) { "$prefix.$n.progress" })
    $digests = foreach ($name in $names) {
        (Get-FileHash -LiteralPath (Join-Path $Root $name) -Algorithm SHA256).Hash
    }
    $digests -join '|'
}

function Assert-MixedCheckpointFiles([string]$Root, [guid]$RequestId, [bool]$Pending, [int]$Position = 2) {
    $prefix = $RequestId.ToString('N')
    $files = @([IO.Directory]::GetFiles($Root) | ForEach-Object { [IO.Path]::GetFileName($_) })
    Assert-DomainFixture ($files -ccontains "$prefix.scan" -and ($files -ccontains 'active.scan') -eq $Pending -and
        ($files -ccontains "$prefix.retention") -eq (-not $Pending)) 'Wrong checkpoint claim or retention boundary.'
    foreach ($n in 1..5) {
        Assert-DomainFixture (($files -ccontains "$prefix.$n.progress") -eq ($n -le $Position -or -not $Pending)) (
            "Wrong protected checkpoint generation $n."
        )
    }
}

function Invoke-MixedCheckpointChild([string]$Case, [guid]$RequestId) {
    $cut = $CheckpointChild -cin 'CutUsers','CutComputers','CutTail','CutRestart'
    $start = $CheckpointChild -cin 'Start','CutUsers'
    $split = $CheckpointChild -ceq 'CutTail' -or
        (-not $start -and $Case -cin 'Split','TailDenied','StaleTail','RepeatedTail')
    $root = Join-Path (Split-Path -Parent $temporary) ('mc-' + $Case)
    $mode = if ($start) { 'MixedCheckpointStart' } elseif ($cut) { 'MixedCheckpointComplete' } else { 'MixedCheckpoint' + $Case }
    if ($CheckpointChild -ceq 'CutTail') { $mode = 'MixedCheckpointCutTail' }
    [DomainAssessmentFixture]::Reset($mode, 2)
    $selected = New-MixedWorkerProfile 'MixedFull'
    $owner = (New-ADAnalyzer -UseScanWorker -WorkerProfile $selected).Assessment
    $plan = $owner.Plan()
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $store.Verify()
    Assert-DomainAttempts ''
    $trace = 'Identity|Proof/User|Proof/Computer'
    if ($start -and $Case -ceq 'Complete') {
        # A settled denial must leave this store available for a new, independent request.
        [DomainAssessmentFixture]::Reset('MixedCheckpointRefuseUsers', 2)
        $failedId = [guid]::NewGuid()
        $failed = $owner.StartDomainCheckpoint($plan, $failedId, $store, $credential)
        try {
            $rejected = $owner.GetResult($failed).GetDomainEvaluation().Collection
            Assert-DomainAttempts ($trace + '|Users/')
            Assert-CatalogWorkerReads 4
            Assert-DomainFixture ($rejected.AcceptedBatchCount -eq 0 -and $rejected.Reason -ceq 'DirectoryReadDenied' -and
                $owner.Status($failed).Settled) 'A denied first page became resumable.'
            Assert-MixedCheckpointFiles $root $failedId $false
        }
        finally {
            $null = $owner.Shutdown($failed, [timespan]::FromSeconds(25))
            if ($owner.Status($failed).Settled) { $failed.Dispose() }
        }
        [DomainAssessmentFixture]::Reset($mode, 2)
    }
    if (-not $start) {
        if ($Case -ceq 'Complete') {
            [DomainAssessmentFixture]::Reset('MixedReportNoIdentity', 2)
            Assert-MixedCheckpointRefusal $owner {
                $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $credential)
            } 'checkpoint source could not be reverified' 'Identity'
            Assert-MixedCheckpointFiles $root $RequestId $true
            [DomainAssessmentFixture]::Reset($mode, 2)
            $wrong = [pscredential]::new('other@domain.fixture.invalid', $credentialPassword)
            Assert-MixedCheckpointRefusal $owner {
                $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $wrong)
            } 'explicit credential selected by the plan'
            $changed = New-MixedWorkerProfile 'MixedFull'
            $changed.Checks[0].parameters.allowNeverExpires = $true
            $changed.Checks[1].parameters.allowNeverExpires = $false
            $other = (New-ADAnalyzer -UseScanWorker -WorkerProfile $changed).Assessment
            $changedPlan = $other.Plan()
            Assert-MixedCheckpointRefusal $other {
                $other.ResumeDomainCheckpoint($changedPlan, $RequestId, $store, $credential)
            } 'different assessment intent'
            Assert-MixedCheckpointRefusal $owner {
                $owner.StartDomainCheckpoint($plan, $RequestId, $store, $credential)
            } 'already owns a checkpoint'
        }
        if ($Case -ceq 'ExpiredTail') {
            Assert-MixedCheckpointRefusal $owner {
                $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $credential)
            } 'checkpoint population approval changed or expired' ($trace + '|Computers/')
            Assert-DomainFixture ([DomainAssessmentFixture]::ReturnedAfterExpiry) 'The held page did not cross expiry.'
            Assert-MixedCheckpointFiles $root $RequestId $false
            "CHECKPOINT~$Case~$RequestId~Refused"
            return
        }
        if ($Case -cin 'Stale','Split') {
            [DomainAssessmentFixture]::Reset('MixedCheckpointStale', 2)
            $before = Get-MixedCheckpointDigest $root $RequestId 2
            Assert-MixedCheckpointRefusal $owner {
                $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $credential)
            } 'checkpoint population approval changed' $trace
            Assert-MixedCheckpointFiles $root $RequestId $true
            Assert-DomainFixture ((Get-MixedCheckpointDigest $root $RequestId 2) -ceq $before) (
                'A stale approval changed the committed Users checkpoint.'
            )
            if ($Case -ceq 'Stale') {
                "CHECKPOINT~$Case~$RequestId~Refused"
                return
            }
            # Approval failed before dispatch. A new explicit Resume must bind both inventories again.
            [DomainAssessmentFixture]::Reset($mode, 2)
        }
    }
    $operation = $null
    if ($cut) { [DomainAssessmentFixture]::ReleasePage.Reset() }
    try {
        if ($start) {
            $operation = $owner.StartDomainCheckpoint($plan, $RequestId, $store, $credential)
            $trace += '|Users/'
        }
        elseif ($CheckpointChild -ceq 'CutRestart') {
            $operation = $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $credential,
                [ADAnalyzer.Assessment.DomainCheckpointRead]::RestartComputers)
            $trace += '|Computers/'
        }
        else {
            $operation = $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $credential)
            $trace += '|Computers/'
            if ($split) { $trace += '|Computers/tail' }
        }
        if ($cut) {
            Assert-DomainFixture ([DomainAssessmentFixture]::PageHeld.Wait([timespan]::FromSeconds(40))) (
                "The worker missed its requested callback in $CheckpointChild."
            )
            Assert-DomainAttempts $trace
            $heldReads = if ($split) { 5 } else { 4 }
            Assert-CatalogWorkerReads $heldReads
            $status = $owner.Status($operation)
            Assert-DomainFixture ($status.DirectoryReadAttempts -eq $heldReads -and -not $status.Settled -and
                -not $status.ResultAvailable) 'The held worker already settled.'
            $marker = Join-Path $temporary 'held.tmp'
            [IO.File]::WriteAllText($marker, "$CheckpointChild|$RequestId|$PID")
            [IO.File]::Move($marker, (Join-Path $temporary 'held'))
            $null = [DomainAssessmentFixture]::ReleasePage.Wait([timespan]::FromSeconds(100))
            throw 'The protected callback was not interrupted.'
        }
        $attempts = if ($split) { 5 } else { 4 }
        $scan = $owner.GetResult($operation)
        $status = $owner.Status($operation)
        Assert-DomainFixture ($status.Admissions -eq 1 -and $status.Settled -and $status.CleanupState -ceq 'Complete' -and
            $status.ResultAvailable -and $status.DirectoryReadAttempts -eq $attempts) "Wrong settlement in $mode."
        Assert-DomainAttempts $trace
        Assert-CatalogWorkerReads $attempts
        $complete = -not $start -and $Case -cin 'Complete','Split'
        $expected = New-MixedExpectations 'MixedFull'
        if ($split) {
            if ($complete) { $expected.Batches = @(2,1,1) }
            else {
                $expected = New-MixedExpectations 'MixedDenied'
                if ($Case -ceq 'StaleTail') { $expected.Reason = 'DirectoryPageBindingMismatch' }
                if ($Case -ceq 'RepeatedTail') { $expected.Reason = 'PageContinuationRepeated' }
                $expected.ComputerReason = $expected.Reason
                $expected.Batches = @(2,1)
            }
        }
        elseif (-not $complete) {
            $expected.FirstRefused = $true
            $expected.Rows = @($expected.Rows[0..1])
            $expected.Issued = $expected.Issued.GetRange(0, 4)
            $expected.Batches = @(2)
            $expected.Reason = if ($start) { 'CheckpointPending' }
                elseif ($Case -ceq 'Earlier') { 'ObservationTimeUnverified' }
                else { 'DirectoryReadDenied' }
        }
        $expected.Trace = $trace
        # Page evidence spans both processes, while attempts belong to the current worker.
        $expected.PageCalls = if ($start) { 1 } elseif ($split) { 3 } else { 2 }
        Assert-MixedDomainResult $scan $plan $expected $mode
        $evaluation = $scan.GetDomainEvaluation()
        $collection = $evaluation.Collection
        $families = $collection.GetFamilyEvidence()
        if ($split) {
            Assert-DomainFixture (($families.ProviderPageCalls -join '|') -ceq '1|2' -and
                $families[1].AcceptedBatchCount -eq (1 + [int]$complete)) "Wrong resumed page boundary in $mode."
        }
        $computerReason = if ($complete) { 'Complete' } else { $expected.Reason }
        Assert-DomainFixture ($families[0].TerminalPage -and $families[0].ReaderViewVerified -and
            $families[0].Coverage -ceq 'Complete' -and $families[1].TerminalPage -eq $complete -and
            $families[1].GetPopulation().Reason -ceq $computerReason -and
            $evaluation.Checks[2].GetCoverage().Reason -ceq $computerReason) "Wrong Computer closure in $mode."
        Assert-MixedCheckpointFiles $root $RequestId $start
        $receipt = @('CHECKPOINT', $Case, $RequestId, [DomainAssessmentFixture]::CallerRunspace,
            $collection.RunId, $collection.CollectionId, $evaluation.EvaluationId,
            $collection.Batches[0].ObservedAt.ToString('o'), (Get-MixedCheckpointDecisions $scan)) -join '~'
    }
    finally {
        if ($cut) { [DomainAssessmentFixture]::ReleasePage.Set() }
        if ($null -ne $operation) {
            $null = $owner.Shutdown($operation, [timespan]::FromSeconds(25))
            if ($owner.Status($operation).Settled) { $operation.Dispose() }
        }
    }
    Assert-DomainAttempts $trace
    if ($complete -or $split) {
        [DomainAssessmentFixture]::Reset($mode, 2)
        Assert-MixedCheckpointRefusal $owner {
            $owner.ResumeDomainCheckpoint($plan, $RequestId, $store, $credential)
        } 'no active claim'
        Assert-MixedCheckpointFiles $root $RequestId $false
    }
    $receipt
}

function Save-MixedComputerPrefix($Owner, $Plan, [guid]$Id, $Store, [string]$Root, [string]$ExpectedUsers) {
    [DomainAssessmentFixture]::Reset('MixedCheckpointSplit', 2)
    $step = $Owner.ResumeDomainCheckpoint($Plan, $Id, $Store, $credential,
        [ADAnalyzer.Assessment.DomainCheckpointRead]::FirstComputerPage)
    try {
        $scan = $Owner.GetResult($step)
        Assert-DomainAttempts 'Identity|Proof/User|Proof/Computer|Computers/'
        Assert-CatalogWorkerReads 4
        Assert-DomainCollection $scan 'Limited' 2 2 3 'Limited' 3
        $issued = $scan.GetDomainEvaluation()
        $progress = $Owner.Status($step)
        $first = $issued.Checks[2].Results
        if ($ExpectedUsers) {
            $decisions = (Get-MixedCheckpointDecisions $scan).Split(';')
            Assert-DomainFixture (($decisions[0..3] -join ';') -ceq $ExpectedUsers) 'Pausing changed committed User decisions.'
        }
        Assert-DomainFixture ($issued.Collection.Reason -ceq 'CheckpointRestartPending' -and
            $issued.Collection.GetBudgetUsage().ProviderAttempts -eq 4 -and
            $first.Count -eq 1 -and $first[0].ObjectGuid -eq [guid]'20000000-0000-4000-8000-000000000001' -and
            $first[0].Enabled -eq $false -and $first[0].Reason -ceq 'PageIncomplete' -and
            $progress.Settled -and $progress.CleanupState -ceq 'Complete' -and $progress.DirectoryReadAttempts -eq 4) (
            'The first Computer page was lost, completed or allowed to continue.'
        )
        Assert-MixedCheckpointFiles $Root $Id $true 4
        return $issued.Collection
    }
    finally {
        $null = $Owner.Shutdown($step, [timespan]::FromSeconds(25))
        if ($Owner.Status($step).Settled) { $step.Dispose() }
    }
}

function Restore-MixedFixtureClaim($Store, [byte[]]$Claim) {
    # Recreate a lost acknowledgement from the exact protected pre-settlement claim.
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $directory = $Store.GetType().GetMethod('Open', $flags).Invoke($Store.PSObject.BaseObject, $null)
    try {
        $name = [guid]::NewGuid().ToString('N') + '.fixture'
        $stage = $directory.GetType().GetMethod('OpenChild', $flags).Invoke($directory,
            [object[]]@($name, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write))
        try {
            $stage.Write($Claim, 0, $Claim.Length)
            $stage.Flush($true)
            Assert-DomainFixture ($directory.GetType().GetMethod('CommitChild', $flags).Invoke(
                $directory, [object[]]@($stage, 'active.scan'))) 'Could not recreate interrupted release.'
        }
        finally { $stage.Dispose() }
    }
    finally { ([IDisposable]$directory).Dispose() }
}

function Test-MixedReplacement($Owner, $Plan, [string[]]$Requests, [string[]]$Records, [string]$ExpectedUsers) {
    $cases = @('Changed','Omitted','Split')
    Assert-DomainFixture ($Records.Count -eq $cases.Count -and $Requests.Count -eq $cases.Count) 'Missing a paused Computer page.'
    for ($i = 0; $i -lt $cases.Count; $i++) {
        $case = $cases[$i]
        $id = [guid]$requests[$i]
        $prior = $records[$i].Split('~')
        Assert-DomainFixture ($prior.Count -eq 7 -and $prior[1] -ceq $id.ToString('D') -and
            $prior[6] -ceq $ExpectedUsers) 'Wrong paused request or committed User decisions.'
        $root = Join-Path $temporary ('mc-' + $id.ToString('N'))
        $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
        $hashes = Get-MixedCheckpointDigest $root $id 4
        $claim = [IO.File]::ReadAllBytes((Join-Path $root 'active.scan'))
        $restart = [ADAnalyzer.Assessment.DomainCheckpointRead]::RestartComputers
        [DomainAssessmentFixture]::Reset('MixedCheckpointStale', 2)
        if ($case -ceq 'Changed') {
            # Per-worker counters cannot authorize renewal of a whole-scan budget.
            foreach ($limit in @(@{ MaximumProviderAttempts = 1 }, @{ MaximumProviderAttempts = 32 },
                    @{ DeadlineMilliseconds = 60000 })) {
                $profile = New-MixedWorkerProfile 'MixedFull'
                $profile.Limits += $limit
                $bounded = (New-ADAnalyzer -UseScanWorker -WorkerProfile $profile).Assessment
                $boundedPlan = $bounded.Plan()
                Assert-MixedCheckpointRefusal $bounded {
                    $bounded.ResumeDomainCheckpoint($boundedPlan, $id, $store, $credential, $restart)
                } 'cannot renew a whole-scan attempt or time limit'
                Assert-MixedCheckpointFiles $root $id $true 4
                Assert-DomainFixture ((Get-MixedCheckpointDigest $root $id 4) -ceq $hashes) (
                    'Refusing an unsupported limit changed the pending restart.'
                )
            }
        }
        Assert-MixedCheckpointRefusal $Owner {
            $Owner.ResumeDomainCheckpoint($Plan, $id, $store, $credential)
        } 'explicit RestartComputers'
        Assert-MixedCheckpointRefusal $Owner {
            $Owner.ResumeDomainCheckpoint($Plan, $id, $store, $credential, $restart)
        } 'checkpoint population approval changed' 'Identity|Proof/User|Proof/Computer'
        Assert-MixedCheckpointFiles $root $id $true 4
        Assert-DomainFixture ((Get-MixedCheckpointDigest $root $id 4) -ceq $hashes) 'Stale approval changed the pause.'

        [DomainAssessmentFixture]::Reset(('MixedCheckpoint' + $case), 2)
        $operation = $Owner.ResumeDomainCheckpoint($Plan, $id, $store, $credential, $restart)
        try {
            $result = $Owner.GetResult($operation)
            $issued = $result.GetDomainEvaluation()
            $batch = $issued.Collection
            $fresh = $issued.Checks[2].Results
            $decisions = (Get-MixedCheckpointDecisions $result).Split(';')
            $proof = $batch.GetFamilyEvidence()[1].GetPopulation()
            $progress = $Owner.Status($operation)
            Assert-DomainAttempts 'Identity|Proof/User|Proof/Computer|Computers/'
            Assert-CatalogWorkerReads 4
            Assert-DomainFixture ($progress.Settled -and $progress.CleanupState -ceq 'Complete' -and
                $progress.DirectoryReadAttempts -eq 4 -and $batch.RunId -eq [guid]$prior[2] -and
                $batch.GetBudgetUsage().ProviderAttempts -eq 4 -and $issued.EvaluationId -ne [guid]$prior[5] -and
                ($decisions[0..3] -join ';') -ceq $prior[6] -and
                $batch.CollectionId -ne [guid]$prior[3] -and $batch.CollectionId -eq [DomainAssessmentFixture]::MixedCollectionId -and
                $batch.Batches[0].ObservedAt.ToString('o') -ceq $prior[4] -and $batch.GetFamilyEvidence()[0].Coverage -ceq 'Complete' -and
                $issued.Checks[0].Results.Count -eq 2 -and $issued.Checks[1].Results.Count -eq 2 -and
                $issued.Checks[0].Results[0].Outcome -ceq 'Finding') 'Replacement lost the committed User batch or its generation.'
            if ($case -ceq 'Changed') {
                Assert-DomainCollection $result 'Complete' 2 2 4 'Complete' 3
                Assert-DomainFixture ($proof.Matched -eq 2 -and $fresh.Count -eq 2 -and
                    $fresh[0].ObjectGuid -eq [guid]'20000000-0000-4000-8000-000000000001' -and
                    $fresh[0].Enabled -eq $true -and $fresh[0].Outcome -ceq 'NotObserved' -and
                    $fresh[1].ObjectGuid -eq [guid]'20000000-0000-4000-8000-000000000002' -and
                    $fresh[1].Enabled -eq $true -and $fresh[1].Outcome -ceq 'NotObserved' -and
                    ($fresh.Reason -join '|') -ceq 'ConditionNotMet|ConditionNotMet') (
                    'A regrouped Computer read kept the old flag or duplicated an identity.'
                )
            }
            elseif ($case -ceq 'Omitted') {
                Assert-DomainCollection $result 'Limited' 2 2 3 'Limited' 3
                Assert-DomainFixture ($proof.Reason -ceq 'PopulationRosterMismatch' -and $proof.Missing -eq 1 -and
                    $fresh.Count -eq 1 -and $fresh[0].ObjectGuid -eq [guid]'20000000-0000-4000-8000-000000000002') (
                    'The paused Computer incorrectly closed the replacement population.'
                )
            }
            else {
                Assert-DomainCollection $result 'Limited' 2 1 2 'Limited' 3
                Assert-DomainFixture ($proof.Reason -ceq 'CheckpointCursorExpired' -and $proof.Missing -eq 2 -and
                    $fresh.Count -eq 0) 'The released provider cursor was followed or credited.'
            }
            Assert-MixedCheckpointFiles $root $id $false
        }
        finally {
            $null = $Owner.Shutdown($operation, [timespan]::FromSeconds(25))
            if ($Owner.Status($operation).Settled) { $operation.Dispose() }
        }
        [DomainAssessmentFixture]::Reset('MixedCheckpointGuard', 2)
        if ($case -ceq 'Changed') {
            Restore-MixedFixtureClaim $store $claim
            $frozen = Get-MixedCheckpointDigest $root $id 5
            $ticketPath = Join-Path $root ($id.ToString('N') + '.retention')
            $ticket = [IO.File]::ReadAllBytes($ticketPath)
            try {
                [IO.File]::WriteAllBytes($ticketPath, [byte[]]::new(0))
                Assert-MixedCheckpointRefusal $Owner {
                    $Owner.ResumeDomainCheckpoint($Plan, $id, $store, $credential, $restart)
                } 'unsupported length'
                Assert-DomainFixture ((Get-MixedCheckpointDigest $root $id 5) -ceq $frozen) (
                    'A partial ticket released or changed the unfinished restart.'
                )
            }
            finally { [IO.File]::WriteAllBytes($ticketPath, $ticket) }
            Assert-MixedCheckpointRefusal $Owner {
                $Owner.ResumeDomainCheckpoint($Plan, $id, $store, $credential, $restart)
            } 'already finished'
            Assert-MixedCheckpointFiles $root $id $false
            Assert-DomainFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($ticketPath)) -ceq
                [Convert]::ToBase64String($ticket)) 'Recovering release changed the original retention ticket.'
        }
        Assert-MixedCheckpointRefusal $Owner {
            $Owner.ResumeDomainCheckpoint($Plan, $id, $store, $credential, $restart)
        } 'no active claim'
    }
}

function Test-MixedCheckpointCut([string]$Step) {
    $id = [guid]::NewGuid()
    $prefix = $id.ToString('N')
    $root = Join-Path $temporary ('mc-' + $prefix)
    $childRoot = Join-Path $temporary ('cut-' + $prefix)
    Assert-DomainFixture (-not (Test-Path -LiteralPath $root) -and -not (Test-Path -LiteralPath $childRoot)) (
        'A cut fixture directory already exists.'
    )
    New-MixedCheckpointStore $root
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $store.Verify()
    [DomainAssessmentFixture]::Reset('MixedCheckpointStart', 2)
    $owner = (New-ADAnalyzer -UseScanWorker -WorkerProfile (New-MixedWorkerProfile 'MixedFull')).Assessment
    $plan = $owner.Plan()
    Assert-DomainAttempts ''
    $position = 1
    if ($Step -cin 'CutComputers','CutTail','CutRestart') {
        # Commit a real Users batch in this process. Only the new child may resume it.
        $position = 3
        $first = $owner.StartDomainCheckpoint($plan, $id, $store, $credential)
        try {
            $null = $owner.GetResult($first)
            Assert-DomainAttempts 'Identity|Proof/User|Proof/Computer|Users/'
            Assert-CatalogWorkerReads 4
            Assert-MixedCheckpointFiles $root $id $true
        }
        finally {
            $null = $owner.Shutdown($first, [timespan]::FromSeconds(25))
            if ($owner.Status($first).Settled) { $first.Dispose() }
        }
    }

    if ($Step -ceq 'CutRestart') {
        $null = Save-MixedComputerPrefix $owner $plan $id $store $root
        $position = 5
    }
    [DomainAssessmentFixture]::Reset('MixedCheckpointGuard', 2)
    $engine = (Get-Process -Id $PID).Path
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -PackageRoot "{1}" -FixtureRoot "{2}" -Loader Command -CheckpointChild {3} -CheckpointRequests {4}' -f
        $PSCommandPath, $PackageRoot, $childRoot, $Step, $id.ToString('D')
    $held = Join-Path $childRoot 'held'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $launch = @{
        FilePath = $engine
        ArgumentList = $arguments
        PassThru = $true
        RedirectStandardOutput = $childRoot + '.out'
        RedirectStandardError = $childRoot + '.err'
    }
    $child = Start-Process @launch
    try {
        $null = $child.Handle
        while (-not [IO.File]::Exists($held)) {
            Assert-DomainFixture ($clock.Elapsed.TotalSeconds -lt 65 -and -not $child.WaitForExit(50)) (
                "No confirmed callback in $Step."
            )
        }
        Assert-DomainFixture ([IO.File]::ReadAllText($held) -ceq "$Step|$id|$($child.Id)") 'Wrong held worker.'
        $store.Verify()
        Assert-MixedCheckpointFiles $root $id $true $position
        $resume = { $owner.ResumeDomainCheckpoint($plan, $id, $store, $credential) }
        if ($Step -ceq 'CutRestart') {
            $resume = { $owner.ResumeDomainCheckpoint($plan, $id, $store, $credential,
                [ADAnalyzer.Assessment.DomainCheckpointRead]::RestartComputers) }
        }
        $otherId = [guid]::NewGuid()
        $competing = { $owner.StartDomainCheckpoint($plan, $otherId, $store, $credential) }
        Assert-MixedCheckpointRefusal $owner $resume 'already handling an active scan'
        Assert-MixedCheckpointRefusal $owner $competing 'already handling an active scan'

        $names = @('active.scan', "$prefix.scan") + @(foreach ($n in 1..$position) { "$prefix.$n.progress" })
        $hashes = Get-MixedCheckpointDigest $root $id $position
        $replacement = Join-Path $root 'stale.fixture'
        $backup = Join-Path $root 'displaced.fixture'
        [IO.File]::WriteAllBytes($replacement, [byte[]]@(1,2,3))
        foreach ($name in $names) {
            $file = Join-Path $root $name
            $blocked = $false
            try { [IO.File]::Replace($replacement, $file, $backup) }
            catch [IO.IOException] { $blocked = ($_.Exception.GetBaseException().HResult -band 0xffff) -eq 32 }
            Assert-DomainFixture ($blocked -and [IO.File]::Exists($replacement) -and -not [IO.File]::Exists($backup)) (
                "The pending worker did not pin $name."
            )
        }
        # The callback's own watchdog is longer. Expiry cannot count as a deliberate interruption.
        Assert-DomainFixture ($clock.Elapsed.TotalSeconds -lt 85 -and -not $child.HasExited) "Lost the held $Step worker."
        $child.Kill()
        Assert-DomainFixture ($child.WaitForExit(10000)) "The interrupted $Step worker did not stop."
        Assert-MixedCheckpointRefusal $owner $resume 'unresolved work'
        Assert-MixedCheckpointRefusal $owner {
            $owner.StartDomainCheckpoint($plan, $id, $store, $credential)
        } 'already owns a checkpoint'
        Assert-MixedCheckpointRefusal $owner $competing 'another unfinished scan'
        Assert-DomainFixture (-not [IO.File]::Exists((Join-Path $root ($otherId.ToString('N') + '.scan')))) (
            'The competing start created an admission.'
        )
        Assert-MixedCheckpointFiles $root $id $true $position
        Assert-DomainFixture ((Get-MixedCheckpointDigest $root $id $position) -ceq $hashes) (
            "Interrupted checkpoint records changed in $Step."
        )
        Assert-DomainAttempts ''
        # Establish that substitution itself works on an unpinned sibling in this private store.
        $control = Join-Path $root 'unheld.fixture'
        [IO.File]::WriteAllBytes($control, [byte[]]@(4))
        [IO.File]::Replace($replacement, $control, $backup)
        Assert-DomainFixture (([IO.File]::ReadAllBytes($control) -join ',') -ceq '1,2,3' -and
            ([IO.File]::ReadAllBytes($backup) -join ',') -ceq '4') 'The replacement control failed.'
    }
    finally {
        try {
            if (-not $child.HasExited) {
                $child.Kill()
                Assert-DomainFixture ($child.WaitForExit(10000)) "Could not stop disposable $Step worker."
            }
        }
        finally { $child.Dispose() }
    }
}

$mixedCheckpointCases = @('Complete', 'Denied', 'Stale', 'Earlier', 'Split', 'StaleTail', 'RepeatedTail', 'TailDenied', 'ExpiredTail')

function Test-MixedCheckpoint([string]$Ordinary) {
    # Same profile as recovery, with one uninterrupted Users batch and a denied second Computer page.
    [DomainAssessmentFixture]::Reset('MixedTailDenialControl', 2)
    $owner = (New-ADAnalyzer -UseScanWorker -WorkerProfile (New-MixedWorkerProfile 'MixedFull')).Assessment
    $plan = $owner.Plan()
    Assert-DomainAttempts ''
    $operation = $owner.Start($plan, $credential)
    try {
        $control = $owner.GetResult($operation)
        $expected = New-MixedExpectations 'MixedDenied'
        $expected.Trace = 'Identity|Proof/User|Proof/Computer|Users/|Computers/|Computers/tail'
        $expected.Batches = @(2,1)
        Assert-MixedWorkerResult $control $operation ($owner.Status($operation)) $plan $expected 'MixedTailDenialControl'
        $denied = Get-MixedCheckpointDecisions $control
    }
    finally {
        $null = $owner.Shutdown($operation, [timespan]::FromSeconds(25))
        if ($owner.Status($operation).Settled) { $operation.Dispose() }
    }
    $cases = $mixedCheckpointCases
    $requests = @(foreach ($case in $cases) {
        New-MixedCheckpointStore (Join-Path $temporary ('mc-' + $case))
        [guid]::NewGuid().ToString('D')
    })
    $engine = (Get-Process -Id $PID).Path
    $before = @{}
    $users = ($Ordinary.Split(';')[0..3] -join ';')
    # The first process must exit before a new loader can reacquire the pending requests.
    foreach ($step in 'Start', 'Resume') {
        $arguments = @('-NoLogo','-NoProfile','-NonInteractive','-File',$PSCommandPath,
            '-PackageRoot',$PackageRoot,'-FixtureRoot',(Join-Path $temporary ('mc-' + $step)),
            '-Loader','Command','-CheckpointChild',$step,'-CheckpointRequests',($requests -join ','))
        if ($step -ceq 'Resume') {
            $pauseIds = @(foreach ($index in 1..3) {
                $id = [guid]::NewGuid()
                New-MixedCheckpointStore (Join-Path $temporary ('mc-' + $id.ToString('N')))
                $id.ToString('D')
            })
            $arguments += @('-PauseRequests', ($pauseIds -join ','))
        }
        $output = @(& $engine @arguments)
        $exit = $LASTEXITCODE
        $records = @($output | Where-Object { $_ -clike 'CHECKPOINT~*' })
        if ($step -ceq 'Resume') {
            $paused = @($output | Where-Object { $_ -clike 'PAUSED~*' })
            Assert-DomainFixture ($paused.Count -eq 3) 'Missing a protected restart prefix.'
        }
        Assert-DomainFixture ($exit -eq 0 -and $records.Count -eq $cases.Count) "Incomplete checkpoint child $step."
        for ($index = 0; $index -lt $cases.Count; $index++) {
            $case = $cases[$index]
            $item = $records[$index].Split('~')
            Assert-DomainFixture ($item[1] -ceq $case -and $item[2] -ceq $requests[$index]) "Wrong receipt in $step."
            if ($step -ceq 'Resume' -and $case -cin 'Stale','ExpiredTail') {
                Assert-DomainFixture ($item.Count -eq 4 -and $item[3] -ceq 'Refused') "A stale or expired approval was accepted in $case."
                continue
            }
            $expected = if ($step -ceq 'Resume' -and $case -cin 'Complete','Split') { $Ordinary }
                elseif ($step -ceq 'Resume' -and $case -cin 'TailDenied','StaleTail','RepeatedTail') { $denied }
                else { $users }
            Assert-DomainFixture ($item.Count -eq 9 -and $item[8] -ceq $expected) "MixedFull decisions changed in $step."
            if ($step -ceq 'Start') { $before[$case] = $item; continue }
            $saved = $before[$case]
            Assert-DomainFixture ($item[3] -cne $saved[3] -and $item[4] -ceq $saved[4] -and $item[5] -ceq $saved[5] -and
                $item[6] -cne $saved[6] -and $item[7] -ceq $saved[7]) "Lost original User evidence after $case."
        }
    }
    'PASS packaged Domain worker fresh Resume preserved Users and read only pending Computers'
    'PASS packaged Domain worker checkpoint retained Users after Computer denial'
    'PASS packaged Domain worker checkpoint refused crossed approval intent reader and replay'
    'PASS packaged Domain worker checkpoint released settled rejection and preserved original approval bounds'
    'PASS packaged Domain worker resumed two Computer pages with uninterrupted decisions'
    'PASS packaged Domain worker rebound pending approval and refused a prior Computer reply and a repeated cursor'
    'PASS packaged Domain worker preserved admitted Users and Computers after later denial'
    'PASS packaged Domain worker refused a continuation after approval expired'
    Test-MixedCheckpointCut 'CutUsers'
    'PASS packaged Domain worker pinned interrupted Users and refused replay'
    Test-MixedCheckpointCut 'CutComputers'
    'PASS packaged Domain worker pinned interrupted Computers and refused replay'
    Test-MixedCheckpointCut 'CutTail'
    'PASS packaged Domain worker retained an unresolved Computer continuation with zero replay'
    Test-MixedReplacement $owner $plan $pauseIds $paused $users
    'PASS packaged Domain worker preserved four User decisions across Computer restarts and refused whole-scan limits before reads'
    Test-MixedCheckpointCut 'CutRestart'
    'PASS packaged Domain worker replaced only paused Computers, rejected stale cursors and refused an interrupted restart'
}

function Assert-MixedWorkerResult($Scan, $Operation, $Progress, $Plan, $Expected, $Mode) {
    $outstanding = $Progress.GetType().GetProperty('ReadOutstanding', [Reflection.BindingFlags]'NonPublic, Instance')
    Assert-DomainFixture ($outstanding.GetValue($Progress) -eq $false) "The settled worker retained an outstanding read in $Mode."

    $attempts = $Expected.Trace.Split('|').Length
    Assert-CatalogWorkerReads $attempts
    Assert-MixedReservation ($Scan.GetDomainEvaluation().Collection) $Plan $Mode
    Assert-DomainFixture (
        $Scan.GetDomainEvaluation().Collection.RunId -eq $Operation.Id -and $Progress.DirectoryReadAttempts -eq $attempts -and
        $Progress.Admissions -eq 1 -and $Progress.Settled -and $Progress.CleanupState -ceq 'Complete'
    ) "Mixed worker lost operation ownership or settlement in $Mode."
    Assert-MixedDomainResult $Scan $Plan $Expected $Mode
}

function Assert-MixedDomainResult($Scan, $Plan, $Expected, $Mode) {
    $evaluation = $Scan.GetDomainEvaluation()
    $collection = $evaluation.Collection
    $usage = $collection.GetBudgetUsage()
    $family = $collection.GetFamilyEvidence()
    $checks = $evaluation.Checks
    $attempts = $Expected.Trace.Split('|').Length
    $coverage = if ($Expected.Reason) { 'Limited' } else { 'Complete' }
    $status = if ($Expected.Gap) { 'Limited' } else { $coverage }
    Assert-DomainAttempts $Expected.Trace
    $pageCalls = if ($Expected.ContainsKey('PageCalls')) { $Expected.PageCalls } else { $attempts - 3 }
    Assert-DomainCollection $Scan $status $pageCalls $Expected.Batches.Count $Expected.Rows.Count $coverage 3
    Assert-DomainFixture (
        [object]::ReferenceEquals($Scan.Plan, $Plan) -and $usage.ProviderAttempts -eq $attempts -and
        $collection.CollectionId -eq [DomainAssessmentFixture]::MixedCollectionId -and
        $usage.PeakReservedBytes -gt 0 -and $usage.PeakReservedBytes -le $Plan.GetDomainSettings().GetLimits().MaximumAllocationBytes -and
        $collection.Reason -ceq $Expected.Reason -and ($family.ObjectFamily -join '|') -ceq 'Users|Computers'
    ) "Mixed assessment lost collection ownership, limits or reason in $Mode."

    # Inspect admitted row membership independently of the provider trace and issued checks.
    $flags = [Reflection.BindingFlags]'NonPublic, Instance'
    $rows = $collection.GetType().GetProperty('Rows', $flags).GetValue($collection)
    $offset = 0
    $ordinal = 0
    foreach ($batch in $collection.Batches) {
        $ordinal++
        Assert-DomainFixture (
            $batch.Ordinal -eq $ordinal -and $batch.FirstRowIndex -eq $offset -and $batch.RowCount -eq $Expected.Batches[$batch.Ordinal - 1] -and
            $batch.ReaderViewVerified -eq ($ordinal -notin $Expected.Hidden)
        ) "Wrong admitted batch in $Mode."
        for ($i = 0; $i -lt $batch.RowCount; $i++) {
            $row = $rows[$offset]
            $id = $row.GetType().GetProperty('ObjectGuid', $flags).GetValue($row)
            Assert-DomainFixture ($id.ToString('D') -ceq $Expected.Rows[$offset]) "Wrong batch member at $offset in $Mode."
            $offset++
        }
    }
    Assert-DomainFixture ($offset -eq $Expected.Rows.Count) "Wrong admission count in $Mode."

    $definitions = $Plan.GetDomainSettings().GetDeclaredChecks()
    $actual = [Collections.Generic.List[string]]::new()
    $left = [Collections.Generic.HashSet[string]]::new($Expected.Expected, [StringComparer]::Ordinal)
    $extra = [Collections.Generic.List[string]]::new()
    for ($index = 0; $index -lt 3; $index++) {
        $check = $checks[$index]
        $declaration = $definitions[$index]
        Assert-DomainFixture ($check.CheckId -ceq $declaration.CheckId -and $check.RuleId -ceq $declaration.RuleId -and
            $check.GetDefinitionVersion() -eq 1) "A mixed check lost its selection or version in $Mode."
        foreach ($result in $check.Results) {
            $key = @($declaration.Family, $result.ObjectGuid, $check.CheckId, $check.GetDefinitionVersion(), $declaration.Expected) -join '/'
            if (-not $left.Remove($key)) { $extra.Add($key) }
            $actual.Add((@($key, $result.Outcome, $result.Reason, $result.Enabled, $result.PasswordNeverExpires) -join '|'))
        }
    }
    if ($Mode -ceq 'MixedShort') {
        $retained = $checks[0].Results[0]
        $alternate = $checks[1].Results[0]
        [DomainAssessmentFixture]::TryReplaceCapturedRow($checks[0].Results, $alternate)
        Assert-DomainFixture ($retained.ObjectGuid -eq $alternate.ObjectGuid -and $retained.Outcome -cne $alternate.Outcome -and
            [object]::ReferenceEquals($retained, $checks[0].Results[0])) 'An issued result was replaceable by a same-ID peer.'
        $control = [DomainAssessmentFixture]::CapturedControl
        Assert-DomainFixture ($control -eq 0x10200) (
            "The first captured User row changed before admission. Account control '$control', strict result '$($actual[0])'."
        )
    }
    Assert-DomainFixture (($actual -join ';') -ceq ($Expected.Issued -join ';')) "Unexpected result, reason or evidence in $Mode."
    if ($Mode -ceq 'MixedBudget') {
        foreach ($proof in $family[0].GetPopulation(), $family[1].GetPopulation(), $checks[0].GetCoverage(),
                $checks[1].GetCoverage(), $checks[2].GetCoverage()) {
            Assert-DomainFixture ($proof.Expected -eq 2 -and $proof.Observed -eq 0 -and $proof.Matched -eq 0 -and
                $proof.Missing -eq 2 -and $proof.Unexpected -eq 0 -and $proof.Reason -ceq 'AllocationBudgetExhausted'
            ) 'A pre-page budget refusal lost the two known positions or claimed an observation.'
        }
    }
    else {
        $lost = [int]($Expected.Replaced -or $Expected.Refused -or $Expected.Dispute)
        if ($Expected.FirstRefused) { $lost = 2 }
        Assert-DomainFixture ($left.Count -eq $lost -and $extra.Count -eq [int]$Expected.Replaced -and
            (-not $Expected.FirstRefused -or $left.Contains($Expected.FirstKey)) -and
            (-not $lost -or $left.Contains($Expected.Missing)) -and
            (-not $Expected.Replaced -or $extra[0] -ceq $Expected.Unexpected)) "Wrong missing or extra key in $Mode."
        foreach ($proof in $family[0].GetPopulation(), $checks[0].GetCoverage(), $checks[1].GetCoverage()) {
            if ($Expected.NoClosure) {
                Assert-DomainFixture ($null -eq $proof.Expected -and $null -eq $proof.Matched -and
                    $null -eq $proof.Missing -and $null -eq $proof.Unexpected -and
                    $proof.Observed -eq 2 -and $proof.Reason -ceq 'PopulationCoverageUnverified') "A split cohort certified Users in $Mode."
                continue
            }
            Assert-DomainFixture ($proof.Reason -ceq 'Complete' -and $proof.Expected -eq $Expected.Users -and
                $proof.Observed -eq $Expected.Users -and $proof.Matched -eq $Expected.Users -and
                $proof.Missing -eq 0 -and $proof.Unexpected -eq 0) "Incomplete User or check coverage in $Mode."
        }
        $total = if ($Mode -ceq 'MixedEmpty') { 0 } else { 2 }
        foreach ($proof in $family[1].GetPopulation(), $checks[2].GetCoverage()) {
            if ($Expected.Unproved) {
                Assert-DomainFixture ($null -eq $proof.Expected -and $null -eq $proof.Matched -and
                    $null -eq $proof.Missing -and $null -eq $proof.Unexpected -and $proof.Observed -eq $Expected.Computers -and
                    $proof.Reason -ceq $Expected.ComputerReason) "Wrong Computer admission or denominator in $Mode."
            }
            else {
                $unseen = [int]($Expected.Refused -or $Mode -ceq 'MixedInvisible' -or $Expected.Dispute)
                if ($Mode -ceq 'MixedHiddenBoth' -or $Expected.FirstRefused) { $unseen = 2 }
                $absent = $unseen + [int]$Expected.Replaced
                Assert-DomainFixture ($proof.Expected -eq $total -and $proof.Observed -eq ($total - $unseen) -and
                    $proof.Matched -eq ($total - $absent) -and $proof.Missing -eq $absent -and
                    $proof.Unexpected -eq [int]$Expected.Replaced) "Wrong Computer or check coverage in $Mode."
            }
        }
        if ($Mode -cin 'MixedNoProofOutsidePeer', 'MixedCrossInside') {
            Assert-DomainFixture ($collection.Batches[2].ObservedAt -lt $collection.Batches[0].ObservedAt.AddMinutes(-30)) (
                "The first Computer observation failed to exercise the distinct User window in $Mode."
            )
        }
        if ($Expected.Dispute) {
            Assert-DomainFixture ($family[1].GetPopulation().IdentityConflicts -eq 1 -and
                $family[1].GetPopulation().UnqualifiedPositions -eq [int]($Mode -ceq 'MixedHiddenBoth') -and
                $family[1].GetPopulation().RepeatedRows -eq 1 -and $checks[2].GetCoverage().Replayed -eq 1
            ) 'A repeated disputed encounter lost its disposition.'
        }
        if (-not $Expected.Reason) {
            Assert-DomainFixture ($family[1].GetPopulation().Reason -ceq 'Complete' -and
                $checks[2].GetCoverage().Reason -ceq 'Complete') 'A complete or verified-empty Computer family lost its proof.'
        }
        if ($Expected.Replaced) {
            Assert-DomainFixture ($family[1].GetPopulation().Reason -ceq 'PopulationRosterMismatch' -and
                $checks[2].GetCoverage().Reason -ceq 'PositionMismatch') 'Substitution did not fail both proofs.'
        }
    }
    if ($Mode -cin 'MixedFull','MixedCross','MixedDenied') {
        # A qualified positive survives an unrelated closure gap. Its catalog page time
        # does not supply the controlled reader's individual observation and finding IDs.
        $subject = [guid]'10000000-0000-4000-8000-000000000001'
        $original = $checks[0].Results[0]
        Assert-DomainFixture ($checks[0].CheckId -ceq 'strict' -and $original.ObjectGuid -eq $subject -and
            $original.Outcome -ceq 'Finding' -and $original.Reason -ceq 'ConditionMet' -and
            $null -eq $original.GetFindingId() -and $null -eq $original.GetObservationId() -and
            $null -eq $original.GetObservationWindow()) "Unexpected original receipt in $Mode."
        $failure = $null
        try {
            $null = [ADAnalyzer.Assessment.Documents]::PreparePopulation($Scan, 'strict', $subject, 'catalog-fixture', 'v1')
        }
        catch { $failure = $_.Exception.GetBaseException() }
        Assert-DomainFixture ($failure -is [ArgumentException] -and
            $failure.Message -ceq 'Select the approved population and its configured Password never expires check.' -and
            [object]::ReferenceEquals($Scan.GetDomainEvaluation(), $evaluation) -and
            [object]::ReferenceEquals($checks[0].Results[0], $original)
        ) "The controlled original selector misclassified or replaced a catalog finding in $Mode."
    }
    Assert-DomainReport $Scan $Expected.Trace
    Assert-MixedObjectReport $Scan $Expected $Mode
    [void]$script:MixedReportModes.Add($Mode)
}

function Assert-CatalogOriginRefusals([string]$Route) {
    foreach ($mode in 'MixedFull','MixedCross','MixedDenied') {
        Assert-DomainFixture ($script:MixedReportModes.Contains($mode)) "Missing catalog original refusal in $mode."
    }
    "PASS packaged Domain catalog findings without individual receipts refused as controlled originals via $Route"
}

function Assert-MixedReportStreams($Scan, [string]$Mode) {
    $many = $Mode -ceq 'MixedReportMany'
    $dispute = $Mode -ceq 'MixedReportConflict'
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $summary = $report.GetSummary()
    $issued = $report.Evaluation.Collection
    if ($Mode -ceq 'MixedReportNoIdentity') {
        Assert-DomainFixture ($summary.Status -ceq 'Limited' -and $summary.Coverage -ceq 'Limited' -and
            $issued.Reason -ceq 'DirectoryIdentityUnavailable' -and $issued.AcceptedBatchCount -eq 0 -and
            $summary.Issued -eq 0 -and $summary.Unknown -eq 0 -and $summary.Affected.Count -eq 0 -and
            $summary.VisibleObjects -eq 0 -and $summary.WithheldObjects -eq 0 -and
            $summary.Families.Count -eq 2 -and $summary.Checks.Count -eq 3 -and
            $null -eq $report.GetObject([guid]'10000000-0000-4000-8000-000000000001')
        ) 'An unavailable directory produced objects or lost its coverage gap.'
        foreach ($gap in @($summary.Families) + @($summary.Checks)) {
            Assert-DomainFixture ($gap.Reason -ceq 'DirectoryIdentityUnavailable' -and $gap.NextSafeObservation -and
                $null -eq $gap.Expected -and $null -eq $gap.Matched -and $null -eq $gap.Missing -and $gap.Observed -eq 0
            ) 'An identity failure became an empty approved population or omitted the next observation.'
        }
        foreach ($family in $issued.GetFamilyEvidence()) {
            Assert-DomainFixture ($null -eq $family.GetPopulation()) 'Unexpected inventory after identity failure.'
        }
        [DomainAssessmentFixture]::CheckStream($report.GetObjects(),0,{ throw 'Unexpected object.' })
        [DomainAssessmentFixture]::CheckStream($report.GetFindingsByObject(),0,{ throw 'Unexpected finding.' })
        return
    }
    if ($Mode -ceq 'MixedReportReversed') {
        $declared = $Scan.Plan.GetDomainSettings().GetDeclaredChecks()
        Assert-DomainFixture (($declared.CheckId -join '|') -ceq 'allow|playbook.attributes.password.not.required|computer.disabled.flag|strict' -and
            ($declared.Enabled -join '|') -ceq 'True|False|True|True' -and
            ($summary.Families.ObjectFamily -join '|') -ceq 'Computers|Users' -and
            ($summary.Checks.CheckId -join '|') -ceq 'allow|computer.disabled.flag|strict' -and
            $summary.Status -ceq 'Complete' -and $summary.Issued -eq 6 -and $summary.VisibleObjects -eq 4 -and
            $summary.Affected.Count -eq 1 -and $summary.Totals['Finding'] -eq 1 -and
            $summary.CollectionId -eq [DomainAssessmentFixture]::MixedCollectionId
        ) 'Family traversal and enabled declaration order must be independent.'
        $inspect = [Action[object,int]] {
            param($item,$i)
            $family = if ($i -lt 2) { 'Computers' } else { 'Users' }
            $id = [guid]('{0}0000000-0000-4000-8000-{1:d12}' -f (2 - [int]($i -ge 2)),(1 + $i % 2))
            $ids = if ($i -lt 2) { 'computer.disabled.flag' } else { 'allow|strict' }
            $settings = if ($i -lt 2) { 'False' } else { 'True|False' }
            $answers = @('Observed','NotObserved','ScopedNonfinding|Finding','ScopedNonfinding|ScopedNonfinding')
            Assert-DomainFixture ($item.ObjectGuid -eq $id -and $item.ObjectFamily -ceq $family -and
                $item.RowIndex -eq $i -and $item.BatchOrdinal -eq ($i+1) -and
                $item.ObservedAt.EqualsExact($issued.Batches[$i].ObservedAt) -and
                ($item.Checks.CheckId -join '|') -ceq $ids -and ($item.Checks.Expected -join '|') -ceq $settings -and
                ($item.Checks.Outcome -join '|') -ceq $answers[$i]
            ) "Wrong object, setting or decision after reordering at $i."
        }
        [DomainAssessmentFixture]::CheckStream($report.GetObjects(),4,$inspect)
        [DomainAssessmentFixture]::CheckStream($report.GetFindingsByObject(),1,{ param($item,$i) $inspect.Invoke($item,2) })
        $inspect.Invoke($summary.Affected[0],2)
        $inspect.Invoke($report.GetObject([guid]'10000000-0000-4000-8000-000000000001'),2)
        return
    }
    $visible = if ($many) { 9 } elseif ($dispute) { 2 } else { 3 }
    $preview = if ($many) { 5 } elseif ($dispute) { 2 } else { 1 }
    $unknown = if ($many) { 0 } elseif ($dispute) { 6 } else { 4 }
    $withheld = if ($many) { 0 } elseif ($dispute) { 2 } else { 1 }
    $withheldAnswers = if ($many) { 0 } elseif ($dispute) { 3 } else { 2 }
    Assert-DomainFixture (
        $summary.VisibleObjects -eq $visible -and $summary.Affected.Count -eq $preview -and
        $summary.WithheldObjects -eq $withheld -and $summary.WithheldUnknown -eq $withheldAnswers -and
        $summary.Unknown -eq $unknown -and [long]$summary.Totals['Unknown'] -eq $unknown
    ) "The report confused family positions and answers in $Mode."
    if ($many) {
        Assert-DomainFixture ($summary.Status -ceq 'Complete' -and $summary.Issued -eq 23 -and
            $summary.Totals['Finding'] -eq 8 -and $summary.Totals['ScopedNonfinding'] -eq 13 -and
            $summary.FindingsBySeverity['Review'] -eq 8 -and $summary.FindingsBySeverity.Count -eq 1
        ) 'Two findings on one User must count twice at the issued severity.'
    }
    else {
        Assert-DomainFixture ($summary.Status -ceq 'Limited' -and $summary.Issued -eq 6 -and
            $summary.FindingsBySeverity.Count -eq 0 -and
            $null -eq $report.GetObject([guid]'10000000-0000-4000-8000-000000000001')
        ) "A withheld User surfaced in $Mode."
        if ($dispute) {
            Assert-DomainFixture (($summary.Families.Reason -join '|') -ceq 'SubjectIdentityAmbiguous|SubjectIdentityAmbiguous' -and
                $summary.Families[1].Missing -eq 1 -and $summary.Families[1].Unexpected -eq 1 -and
                $null -eq $report.GetObject([guid]'20000000-0000-4000-8000-000000000001')
            ) 'A cross-family dispute hid a coverage gap or invented a Computer.'
        }
    }

    # Independent small layouts. Each visible object is checked immediately,
    # including the first five in the preview and Users beyond the preview.
    $inspect = [Action[object,int]] {
        param($item,$i)
        $user = if ($many) { $i -lt 7 } else { $i -eq 0 }
        $row = if ($many) { $i } elseif ($dispute -and $i -eq 1) { 3 } else { $i + 1 }
        $batch = if ($many) { if ($user) { 1 } else { 2 } } else { $row + 1 }
        $family = if ($user) { 'Users' } else { 'Computers' }
        $n = if ($user) { $row + 1 } elseif ($many) { $row - 6 } else { $row - 1 }
        $prefix = if ($user) { '1' } else { '2' }
        $subject = [guid]($prefix + '0000000-0000-4000-8000-' + $n.ToString('d12'))
        $findings = 0
        $uncertain = 0
        if ($many -and $user) {
            $findings = if ($i -eq 0) { 2 } else { 1 }
            $ids = 'strict|allow|playbook.attributes.password.not.required'
            $outcomes = if ($i -eq 0) { 'Finding|ScopedNonfinding|Finding' }
                else { 'Finding|ScopedNonfinding|ScopedNonfinding' }
        }
        elseif ($user) {
            $ids = 'strict|allow'
            $outcomes = 'Unknown|Unknown'
            $uncertain = 2
        }
        else {
            $ids = 'computer.disabled.flag'
            $outcomes = if ($dispute) { 'Unknown' } elseif ($n -eq 1) { 'Observed' } else { 'NotObserved' }
            $uncertain = [int]$dispute
        }
        Assert-DomainFixture ($item.ObjectFamily -ceq $family -and $item.ObjectGuid -eq $subject -and
            $item.CollectionId -eq $issued.CollectionId -and $item.RowIndex -eq $row -and $item.BatchOrdinal -eq $batch -and
            $item.ObservedAt.EqualsExact($issued.Batches[$batch-1].ObservedAt) -and
            $item.Findings -eq $findings -and $item.Unknown -eq $uncertain -and
            ($item.Checks.CheckId -join '|') -ceq $ids -and ($item.Checks.Outcome -join '|') -ceq $outcomes
        ) "Wrong object or per-object counts at $i in $Mode."
    }
    for ($i=0; $i -lt $preview; $i++) { $inspect.Invoke($summary.Affected[$i],$i) }
    [DomainAssessmentFixture]::CheckStream($report.GetObjects(),$visible,$inspect)
    [DomainAssessmentFixture]::CheckStream($report.GetFindingsByObject(),(7 * [int]$many),$inspect)
    if ($many) { $inspect.Invoke($report.GetObject([guid]'10000000-0000-4000-8000-000000000007'),6) }
    Assert-DomainFixture ([object]::ReferenceEquals($summary,$report.GetSummary())) 'Reading a stream replaced the summary.'
}

$groupChecks = @(
    'group.owner.missing', 'group.privileged.foreign.member', 'group.builtin.operators.members',
    'group.nested', 'group.empty', 'playbook.hygiene.recorded.group.owner'
)

# Policy approval is independent of both the population authority and the returned Groups.
function New-GroupApproval($Arm) {
    if ($Arm -ceq 'NoApproval') { return $null }
    $inventory = @{
        Approved = $true; ApprovalId = 'group-policy'; SourceId = 'group-approval'; Version = 1
        DomainId = 'DC=domain,DC=fixture,DC=invalid'; ScopeId = 'domain-fixture-scope'
        ExpiresUtc = [DomainAssessmentFixture]::GroupAnchor.AddHours(1)
        Checks = @{
            'group.privileged.foreign.member' = @{ Parameters = @{ 'Policy.PrivilegedSids' = @('S-1-5-32-548') } }
            'playbook.hygiene.recorded.group.owner' = @{
                Parameters = @{ approvedOwnerIds = @('10000000-0000-4000-8000-000000000001') }
            }
        }
    }
    if ($Arm -ceq 'TwoApprovals') {
        $inventory.Checks = @{
            'approved-a' = @{ Parameters = @{ approvedOwnerIds = @('10000000-0000-4000-8000-000000000001') } }
            'approved-b' = @{ Parameters = @{ approvedOwnerIds = @('10000000-0000-4000-8000-000000000002') } }
        }
    }
    if ($Arm.StartsWith('ParentOwner', [StringComparison]::Ordinal)) {
        $inventory.Checks['approved-b'] = @{ Parameters = @{ approvedOwnerIds = @('10000000-0000-4000-8000-000000000002') } }
    }
    if ($Arm -cin 'ExpiryPage','ExpiryDecision') {
        [DomainAssessmentFixture]::ApprovalDeadline = [datetimeoffset]::UtcNow.AddSeconds(4)
        $inventory.ExpiresUtc = [DomainAssessmentFixture]::ApprovalDeadline
    }
    if ($Arm -ceq 'Expired') { $inventory.ExpiresUtc = [DomainAssessmentFixture]::GroupAnchor.AddHours(-1) }
    if ($Arm -ceq 'WrongScope') { $inventory.ScopeId = 'other-scope' }
    $inventory
}

function New-GroupExpectations([string]$Arm) {
    $g1 = '30000000-0000-4000-8000-000000000001'
    $g2 = '30000000-0000-4000-8000-000000000002'
    $gx = '30000000-0000-4000-8000-000000000003'
    $only = $Arm -cin 'Only', 'Selectors', 'NoApproval', 'Expired', 'WrongScope', 'Incomplete',
        'SharedSid','OwnerAlias','NestedParent','TwoApprovals','Narrow','ExpiryPage','ExpiryDecision'
    $gap = $Arm -cin 'ControlMissing', 'OmitMissing', 'SubstituteMissing'
    $parentOwner = $Arm.StartsWith('ParentOwner', [StringComparison]::Ordinal)
    $swap = $Arm -cin 'Substitute', 'SubstituteMissing', 'ParentOwnerSubstitute'
    $omit = $Arm -cin 'Omit', 'OmitMissing'
    $reason = switch ($Arm) {
        { $_ -cin 'Denied','ParentOwnerDenied' } { 'DirectoryReadDenied' }
        { $_ -cin 'Replay','ParentOwnerReplay' } { 'DirectoryPageBindingMismatch' }
        default { if ($omit -or $swap) { 'PopulationRosterMismatch' } }
    }
    $policy = switch ($Arm) {
        'NoApproval' { 'InventoryMissing' }
        'Expired' { 'InventoryExpired' }
        { $_ -cin 'ExpiryPage','ExpiryDecision' } { 'InventoryExpired' }
        'WrongScope' { 'InventoryScopeMismatch' }
    }
    $expected = @()
    $issued = @()
    $rows = @()
    $families = @('Groups')
    $selectedGroups = if ($Arm -cin 'Narrow','ExpiryPage') { 'group.owner.missing'; 'group.privileged.foreign.member' }
        elseif ($Arm -ceq 'TwoApprovals') { 'approved-a'; 'approved-b' }
        elseif ($parentOwner) { $groupChecks + 'approved-b' }
        else { $groupChecks }
    $checks = $selectedGroups
    $trace = 'Identity|Proof/Group|Groups/|Groups/tail'
    if (-not $only) {
        $users = if ($gap) { 'MixedGap' } else { 'MixedFull' }
        $accounts = New-MixedExpectations $users
        $expected += $accounts.Expected
        $issued += $accounts.Issued
        $rows += $accounts.Rows
        $families = @('Users','Computers','Groups')
        $checks = @('strict','allow','computer.disabled.flag') + $selectedGroups
        $trace = 'Identity|Proof/User|Proof/Computer|Proof/Group|Users/|Users/tail|Computers/|Computers/tail|Groups/|Groups/tail'
    }
    $groups = @($g1)
    if ($swap) { $groups += $gx } elseif (-not $reason) { $groups += $g2 }
    foreach ($check in $selectedGroups) {
        foreach ($id in $g1, $g2) { $expected += "Groups/$id/$check/1/True" }
        foreach ($id in $groups) {
            $answer = if ($parentOwner) {
                # The first group is nested and owned by U1. The second and its
                # replacement have the same empty membership and U2 owner.
                # Only negative results need Group closure. No new roster entry is admitted.
                if ($check -cin 'group.privileged.foreign.member','group.builtin.operators.members') {
                    'NotApplicable|OutsideRuleScope'
                }
                elseif (($id -ceq $g1 -and $check -cin 'group.nested','approved-b') -or
                    ($id -cne $g1 -and $check -cin 'group.empty','playbook.hygiene.recorded.group.owner')) {
                    'Finding|ConditionMet'
                }
                elseif ($reason) { 'Unknown|PageIncomplete' }
                else { 'ScopedNonfinding|ConditionNotMet' }
            }
            elseif ($policy -and $check -cin 'group.privileged.foreign.member','playbook.hygiene.recorded.group.owner') {
                "Unknown|$policy"
            }
            elseif ($Arm -ceq 'SharedSid' -and $check -cin 'group.privileged.foreign.member','group.builtin.operators.members') {
                'Unknown|ApplicabilityUnverified'
            }
            elseif ($Arm -ceq 'Narrow' -and $check -ceq 'group.privileged.foreign.member' -and $id -ceq $g1) {
                'Finding|ConditionMet'
            }
            elseif ($Arm -ceq 'TwoApprovals' -and $check -ceq 'approved-b') { 'Finding|ConditionMet' }
            elseif ($Arm -ceq 'NestedParent' -and $check -cin 'group.nested','group.empty') {
                if ($id -ceq $g1) { 'NotApplicable|OutsideRuleScope' } else { 'Unknown|ApplicabilityUnverified' }
            }
            elseif ($check -ceq 'playbook.hygiene.recorded.group.owner' -and
                ($Arm -ceq 'OwnerAlias' -or ($Arm -ceq 'OwnerCrossed' -and $id -ceq $g1))) { 'Unknown|InsufficientEvidence' }
            elseif ($Arm -ceq 'OwnerAlias' -and $check -ceq 'group.owner.missing') { 'ScopedNonfinding|ConditionNotMet' }
            elseif ($check -cin 'group.privileged.foreign.member','group.builtin.operators.members') {
                if ($Arm -cne 'Selectors') { 'NotApplicable|OutsideRuleScope' }
                elseif ($id -ceq $g1) { 'Finding|ConditionMet' }
                else { 'Unknown|ApplicabilityUnverified' }
            }
            elseif ($Arm -ceq 'Selectors' -and $id -ceq $g1 -and $check -cin 'group.nested','group.empty') {
                'NotApplicable|OutsideRuleScope'
            }
            elseif ($id -ceq $g2 -and $Arm -ceq 'Incomplete') { 'Unknown|InsufficientEvidence' }
            elseif ($id -ceq $g2 -and $check -cne 'group.nested') { 'Finding|ConditionMet' }
            elseif ($reason) { 'Unknown|PageIncomplete' }
            else { 'ScopedNonfinding|ConditionNotMet' }
            $issued += "Groups/$id/$check/1/True|$answer||"
        }
    }
    $rows += $groups
    @{
        Only = $only; Reason = $reason; Families = $families; Checks = $checks; Trace = $trace
        Coverage = if ($reason) { 'Limited' } else { 'Complete' }
        Status = if ($gap -or $reason -or $policy -or $Arm -cin 'Incomplete','Selectors','SharedSid','OwnerAlias',
            'OwnerCrossed','NestedParent') { 'Limited' } else { 'Complete' }
        SelectedGroups = $selectedGroups
        Rows = $rows; Batches = $rows.Count + [int]$omit; Expected = $expected; Issued = $issued
        Missing = @($expected | Where-Object { $reason -and $_.StartsWith("Groups/$g2/", [StringComparison]::Ordinal) })
        Extra = @(if ($swap) { foreach ($check in $selectedGroups) { "Groups/$gx/$check/1/True" } })
        Matched = if ($only) { 2 * $selectedGroups.Count }
            elseif ($parentOwner) { if ($reason) { 13 } else { 20 } }
            elseif ($reason) { 12 } else { 18 }
        G2 = $g2; GX = $gx
    }
}

# Match positions by identity, configured rule and settings before checking order or verdict.
function Measure-GroupPositions([string[]]$Expected, [string[]]$Keys) {
    $remaining = [Collections.Generic.HashSet[string]]::new($Expected, [StringComparer]::Ordinal)
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $subjects = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $extra = @()
    $repeated = @()
    foreach ($key in $Keys) {
        [void]$subjects.Add($key.Split('/')[1])
        if (-not $seen.Add($key)) { $repeated += $key }
        elseif (-not $remaining.Remove($key)) { $extra += $key }
    }
    @{
        Subjects = $subjects.Count; Matched = $Expected.Count - $remaining.Count; Extra = $extra; Repeated = $repeated
        Missing = @($Expected | Where-Object { $remaining.Contains($_) })
    }
}

function Assert-GroupCoverage($Proof, $Expected, [bool]$Group, [bool]$Position, $Arm) {
    $missing = [int]($Group -and $null -ne $Expected.Reason)
    $extra = [int]($Group -and $Expected.Extra.Count -gt 0)
    $reason = if (-not $missing) { 'Complete' }
        elseif ($Position -and $Expected.Reason -ceq 'PopulationRosterMismatch') { 'PositionMismatch' }
        else { $Expected.Reason }
    Assert-DomainFixture ($Proof.Expected -eq 2 -and $Proof.Observed -eq (2 - $missing + $extra) -and
        $Proof.Matched -eq (2 - $missing) -and $Proof.Missing -eq $missing -and $Proof.Unexpected -eq $extra -and
        $Proof.Reason -ceq $reason -and (-not $Position -or $Proof.Replayed -eq 0)
    ) "Incorrect coverage for $Arm. Expected $reason, observed $($Proof.Reason)."
}

function Assert-GroupEvaluation($Scan, $Expected, $Arm) {
    $evaluation = $Scan.GetDomainEvaluation()
    $collection = $evaluation.Collection
    $families = $collection.GetFamilyEvidence()
    $definitions = $Scan.Plan.GetDomainSettings().GetDeclaredChecks()
    $pages = 2 * $Expected.Families.Count
    Assert-DomainCollection $Scan $Expected.Status $pages $Expected.Batches $Expected.Rows.Count $Expected.Coverage $Expected.Checks.Count
    Assert-DomainFixture ($collection.CollectionId -eq [DomainAssessmentFixture]::MixedCollectionId -and
        $collection.GetBudgetUsage().ProviderAttempts -eq $Expected.Trace.Split('|').Length -and
        $collection.Reason -ceq $Expected.Reason -and ($families.ObjectFamily -join '|') -ceq ($Expected.Families -join '|') -and
        ($definitions.CheckId -join '|') -ceq ($Expected.Checks -join '|')
    ) "Wrong ownership, declaration, dispatch or population in $Arm."
    foreach ($family in $families) {
        Assert-GroupCoverage $family.GetPopulation() $Expected ($family.ObjectFamily -ceq 'Groups') $false $Arm
    }
    $actual = @()
    $keys = @()
    for ($i = 0; $i -lt $Expected.Checks.Count; $i++) {
        $check = $evaluation.Checks[$i]
        $definition = $definitions[$i]
        $rule = if ($Expected.Checks[$i] -cin 'strict','allow') { 'account.expiry.flag' }
            elseif ($Expected.Checks[$i] -cin 'approved-a','approved-b') { 'playbook.hygiene.recorded.group.owner' }
            else { $Expected.Checks[$i] }
        Assert-DomainFixture ($check.CheckId -ceq $Expected.Checks[$i] -and $check.RuleId -ceq $rule -and
            $definition.RuleId -ceq $rule -and $check.GetDefinitionVersion() -eq 1) "Wrong configured check in $Arm."
        Assert-MixedIssue $check $definition $collection $Arm
        Assert-GroupCoverage $check.GetCoverage() $Expected ($definition.Family -ceq 'Groups') $true $Arm
        foreach ($answer in $check.Results) {
            $key = @($definition.Family, $answer.ObjectGuid, $check.CheckId, $check.GetDefinitionVersion(), $definition.Expected) -join '/'
            $keys += $key
            $actual += @($key, $answer.Outcome, $answer.Reason, $answer.Enabled, $answer.PasswordNeverExpires) -join '|'
        }
    }
    $positions = Measure-GroupPositions $Expected.Expected $keys
    Assert-DomainFixture ($positions.Subjects -eq $Expected.Rows.Count -and $positions.Matched -eq $Expected.Matched -and
        ($positions.Missing -join '|') -ceq ($Expected.Missing -join '|') -and $positions.Repeated.Count -eq 0 -and
        ($positions.Extra -join '|') -ceq ($Expected.Extra -join '|')) "A Group key was lost, duplicated or misattributed in $Arm."
    Assert-DomainFixture ($actual.Count -eq $Expected.Issued.Count) "Unexpected result count in $Arm."
    if ($Arm.StartsWith('ParentOwner', [StringComparison]::Ordinal)) {
        $lost = if ($Arm -ceq 'ParentOwner') { 0 } else { 7 }
        $added = if ($Arm -ceq 'ParentOwnerSubstitute') { 7 } else { 0 }
        Assert-DomainFixture ($Expected.Expected.Count -eq 20 -and $definitions.Count -eq 10 -and
            $actual.Count -eq (20 - $lost + $added) -and $positions.Matched -eq (20 - $lost) -and
            $positions.Missing.Count -eq $lost -and $positions.Extra.Count -eq $added
        ) "The mixed owner policies or admitted group population changed in $Arm."
    }
    for ($i = 0; $i -lt $actual.Count; $i++) {
        Assert-DomainFixture ($actual[$i] -ceq $Expected.Issued[$i]) "Group $Arm expected '$($Expected.Issued[$i])', got '$($actual[$i])'."
    }
    if ($Arm -ceq 'Complete') {
        $bad = [string[]]$keys.Clone()
        $dropped = "Groups/$($Expected.G2)/group.empty/1/True"
        $duplicate = "Groups/$($Expected.G2)/group.owner.missing/1/True"
        $bad[[array]::IndexOf($bad, $dropped)] = $duplicate
        $trap = Measure-GroupPositions $Expected.Expected $bad
        Assert-DomainFixture ($trap.Subjects -eq 6 -and $bad.Length -eq 18 -and $trap.Matched -eq 17 -and
            ($trap.Missing -join '|') -ceq $dropped -and ($trap.Repeated -join '|') -ceq $duplicate -and
            $trap.Extra.Count -eq 0) 'The position verifier accepted a missing check hidden behind a duplicate.'
    }
}

function Assert-GroupReport($Scan, $Expected, $Arm) {
    Assert-DomainReport $Scan $Expected.Trace
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $summary = $report.GetSummary()
    Assert-DomainFixture ($report.GetGroups().Count -eq 0) "Assessed Groups were exposed as inventory in $Arm."
    if ($Expected.Reason) {
        foreach ($entry in $report.GetGuidance()) {
            Assert-DomainFixture ($entry.ObjectGuid -ne [guid]$Expected.G2 -and
                -not $entry.NextSafeObservation.Contains($Expected.G2)) "Unseen Group escaped in $Arm."
        }
    }
    $objects = @($report.GetObjects())
    $findings = @($report.GetFindingsByObject())
    $details = @{}
    $counts = @{}
    foreach ($line in $Expected.Issued) {
        $parts = $line.Split('|')
        $id = $parts[0].Split('/')[1]
        $details[$id] += @(($parts[0..2] -join '|'))
        $counts[$parts[1]]++
    }
    $affected = @($Expected.Rows | Where-Object { $details[$_] -cmatch '\|Finding\|' })
    Assert-DomainFixture ($summary.CollectionId -eq $Scan.GetDomainEvaluation().Collection.CollectionId -and
        $summary.EvaluationId -eq $Scan.GetDomainEvaluation().EvaluationId -and
        $summary.Status -ceq $Expected.Status -and $summary.Coverage -ceq $Expected.Coverage -and
        $summary.Issued -eq $Expected.Issued.Count -and $summary.Unknown -eq [int]$counts['Unknown'] -and
        $summary.Totals.Count -eq $counts.Count -and $summary.VisibleObjects -eq $Expected.Rows.Count -and
        $summary.WithheldObjects -eq 0 -and ($objects.ObjectGuid -join '|') -ceq ($Expected.Rows -join '|') -and
        ($findings.ObjectGuid -join '|') -ceq ($affected -join '|')
    ) "Incorrect report coverage, object order or affected objects in $Arm."
    foreach ($outcome in $counts.Keys) {
        Assert-DomainFixture ($summary.Totals[$outcome] -eq $counts[$outcome]) "Wrong $outcome total in $Arm."
    }
    foreach ($id in $Expected.G2, $Expected.GX) {
        Assert-DomainFixture (($null -ne $report.GetObject([guid]$id)) -eq $details.ContainsKey($id)) "Wrong Group presence in $Arm."
    }
    foreach ($item in $objects + $findings + @($summary.Affected)) {
        $id = $item.ObjectGuid.ToString('D')
        $index = [array]::IndexOf($Expected.Rows, $id)
        $actual = @(foreach ($answer in $item.Checks) {
            $key = @($item.ObjectFamily, $id, $answer.CheckId, $answer.DefinitionVersion, $answer.Expected) -join '/'
            @($key, $answer.Outcome, $answer.Reason) -join '|'
        })
        Assert-DomainFixture ($index -ge 0 -and $item.CollectionId -eq $summary.CollectionId -and $item.RowIndex -eq $index -and
            $item.BatchOrdinal -eq ($index + 1) -and $item.ObservedAt.EqualsExact([DomainAssessmentFixture]::GroupAnchor) -and
            ($actual -join ';') -ceq ($details[$id] -join ';')
        ) "Lost subject, check order or evidence reference for $id in $Arm."
    }
    Assert-ObservationAdvice $Scan "MixedGroups$Arm"
    Assert-DomainAttempts $Expected.Trace
}

function Edit-GroupCallerInputs($Selected, $Inventory) {
    $Selected.Checks[0].enabled = $false
    $Selected.ObjectFamilies[0] = 'GPOs'
    $Inventory.Checks['playbook.hygiene.recorded.group.owner'].Parameters.approvedOwnerIds[0] = '10000000-0000-4000-8000-000000000002'
    $Inventory.Checks['group.privileged.foreign.member'].Parameters['Policy.PrivilegedSids'][0] = 'S-1-5-32-545'
}

function Test-GroupCatalog($Module, $Credential, [scriptblock]$Create) {
    # Read the typed catalog only after the first packaged factory call on each loader.
    $templates = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates(
        [IO.Path]::Combine($temporary, 'profiles', 'Catalog-ADEnvironment.json'))
    $groupCatalog = $domainCatalog.Clone()
    foreach ($rule in $templates) {
        if ($rule.family -ceq 'Group') { $groupCatalog.Add($rule.id, $rule) }
    }
    Assert-DomainFixture ($templates.Count -eq 86 -and $groupCatalog.Count -eq ($domainCatalog.Count + 5)) (
        'The packaged ADEnvironment catalog must supply all five Group definitions.'
    )
    $route = if ($Create) { "$Loader direct" } else { 'Command worker' }
    $collections = [Collections.Generic.HashSet[guid]]::new()
    [DomainAssessmentFixture]::GroupAnchor = [datetimeoffset]::UtcNow
    $arms = @('Complete', 'Omit', 'Substitute', 'ControlMissing', 'OmitMissing', 'SubstituteMissing',
        'Denied', 'Replay', 'Only', 'Selectors', 'NoApproval', 'Expired', 'WrongScope', 'Incomplete',
        'SharedSid', 'OwnerAlias', 'OwnerCrossed', 'NestedParent', 'TwoApprovals', 'Narrow', 'ExpiryPage',
        'ParentOwner', 'ParentOwnerSubstitute', 'ParentOwnerReplay', 'ParentOwnerDenied')
    if ($Create) { $arms += 'ExpiryDecision' }
    foreach ($arm in $arms) {
        $expected = New-GroupExpectations $arm
        $selected = New-MixedWorkerProfile 'MixedFull'
        $selected.InventorySourceId = 'group-approval'
        $selected.InventoryVersion = 1
        if ($expected.Only) {
            $selected.ObjectFamilies = @('Groups')
            $selected.Checks = @()
        }
        else { $selected.ObjectFamilies += 'Groups' }
        foreach ($check in $expected.SelectedGroups) {
            if ($check -cin 'approved-a','approved-b') {
                $configured = $groupCatalog['playbook.hygiene.recorded.group.owner'].Clone()
                $configured.configuredCheckId = $check
                $selected.Checks += $configured
            }
            else { $selected.Checks += $groupCatalog[$check].Clone() }
        }
        $mode = "MixedGroups$arm"
        [DomainAssessmentFixture]::Reset($mode, 2)
        $inventory = New-GroupApproval $arm
        $scan = Invoke-MixedFixtureScan $Module $Credential $Create $selected $expected.Trace $mode $inventory
        Assert-DomainFixture ($collections.Add($scan.GetDomainEvaluation().Collection.CollectionId)) "Reused population grant in $arm."
        Assert-GroupEvaluation $scan $expected $arm
        Assert-GroupReport $scan $expected $arm
    }
    Assert-DomainFixture ($collections.Count -eq (25 + [int][bool]$Create)) "Missing assessed Group controls on $route."
    "PASS packaged Domain assessed Groups via $route (6 matched arms, 18 positions, duplicate trap, replay and denial)"
    "PASS packaged Domain nested Groups and two owner policies via $route (20 expected, 20/20/13/13 issued, 20/13/13/13 matched)"
    "PASS packaged Domain Group-only via $route (6 checks, SID conflicts, independent policy and incomplete facts)"
    "PASS packaged Domain Group owner, SID and parent reconciliation, approval isolation and page expiry via $route"
    if ($Create) { "PASS packaged Domain Group approval expired between collection and evaluation via $route" }
}

function Invoke-MixedFixtureScan($Module, $Credential, [scriptblock]$Create, $Selected, $Trace, $Mode, $Inventory) {
    $groups = $Mode.StartsWith('MixedGroups', [StringComparison]::Ordinal)
    if ($Create) {
        $profile = if ($groups) { [ADAnalyzer.Assessment.Profile]::FromDomainProfile($selected, $Inventory) }
            else { [ADAnalyzer.Assessment.Profile]::new($selected) }
        $owners = if ($Module) { & $Module $Create $profile -AssessGroups:$groups } else { & $Create $profile -AssessGroups:$groups }
        $plan = $owners[0].Plan()
        Assert-DomainAttempts ''
        if ($Mode -ceq 'MixedGroupsSelectors') { Edit-GroupCallerInputs $selected $Inventory }
        $capture = $owners[0].Collect($plan,$Credential)
        Assert-DomainAttempts $trace
        if ($Mode -ceq 'MixedGroupsExpiryDecision') { [DomainAssessmentFixture]::CrossApprovalDeadline() }
        $scan = $owners[0].Evaluate($plan,$capture)
        if ($groups) {
            $reads = [DomainAssessmentFixture]::ProviderRunspaces.ToArray()
            Assert-DomainFixture ($reads.Length -eq $trace.Split('|').Length -and
                -not ($reads -ne [DomainAssessmentFixture]::CallerRunspace)) "Non-direct provider in $mode."
            $repeat = $owners[0].Evaluate($plan,$capture)
            Assert-DomainFixture ([object]::ReferenceEquals($repeat.GetDomainEvaluation().Collection, $capture.GetDomainCollection()) -and
                $repeat.GetDomainEvaluation().EvaluationId -ne $scan.GetDomainEvaluation().EvaluationId
            ) "Detached Group evaluation replaced collection or replayed evaluation in $mode."
            $arm = $mode.Substring('MixedGroups'.Length)
            Assert-GroupEvaluation $repeat (New-GroupExpectations $arm) $arm
        }
    }
    else {
        $approval = @{}
        if ($null -ne $Inventory) { $approval.ApprovedInventory = $Inventory }
        $worker = (New-ADAnalyzer -UseScanWorker -WorkerProfile $selected @approval).Assessment
        $plan = $worker.Plan()
        Assert-DomainAttempts ''
        if ($Mode -ceq 'MixedGroupsSelectors') { Edit-GroupCallerInputs $selected $Inventory }
        $operation = $worker.Start($plan,$Credential)
        try {
            $scan = $worker.GetResult($operation)
            $progress = $worker.Status($operation)
            $attempts = $trace.Split('|').Length
            Assert-CatalogWorkerReads $attempts
            Assert-DomainFixture ($progress.Settled -and $progress.CleanupState -ceq 'Complete' -and
                $progress.Admissions -eq 1 -and $progress.DirectoryReadAttempts -eq $attempts
            ) "Worker settlement changed in $mode."
        }
        finally {
            $null = $worker.Shutdown($operation,[timespan]::FromSeconds(25))
            if ($worker.Status($operation).Settled) { $operation.Dispose() }
        }
    }
    Assert-DomainAttempts $trace
    return $scan
}

function Test-MixedReportStreams($Module,$Credential,[scriptblock]$Create) {
    foreach ($mode in 'MixedReportMany','MixedReportHiddenUser','MixedReportConflict','MixedReportReversed','MixedReportNoIdentity') {
        $selected = New-MixedWorkerProfile $mode
        $trace = 'Identity|Proof/User|Proof/Computer|Users/|Users/tail|Computers/|Computers/tail'
        if ($mode -ceq 'MixedReportMany') {
            $selected.PageSize = 7
            $selected.Checks += $domainCatalog['playbook.attributes.password.not.required'].Clone()
            $trace = 'Identity|Proof/User|Proof/Computer|Users/|Computers/'
        }
        elseif ($mode -ceq 'MixedReportReversed') {
            $selected.ObjectFamilies = @('Computers','Users')
            $off = $domainCatalog['playbook.attributes.password.not.required'].Clone()
            $off.enabled = $false
            $selected.Checks = @($selected.Checks[1],$off,$selected.Checks[2],$selected.Checks[0])
            $trace = 'Identity|Proof/Computer|Proof/User|Computers/|Computers/tail|Users/|Users/tail'
        }
        elseif ($mode -ceq 'MixedReportNoIdentity') { $trace = 'Identity' }
        [DomainAssessmentFixture]::Reset($mode,$selected.PageSize)
        $scan = Invoke-MixedFixtureScan $Module $Credential $Create $selected $trace $mode
        Assert-MixedReportStreams $scan $mode
        Assert-DomainAttempts $trace
    }
    # Expanded, escaped check IDs leave space for two whole rows in the ranked section.
    $selected = New-MixedWorkerProfile 'MixedUnbound'
    foreach ($i in 0..2) { $selected.Checks[$i].configuredCheckId = ('~' * 127) + 'ABC'[$i] }
    $trace = 'Identity|Proof/User|Proof/Computer|Users/|Users/tail|Computers/|Computers/tail'
    [DomainAssessmentFixture]::Reset('MixedUnbound', $selected.PageSize)
    $scan = Invoke-MixedFixtureScan $Module $Credential $Create $selected $trace 'MixedUnbound'
    Assert-ObservationAdvice $scan 'Escaped'
    Assert-DomainAttempts $trace
    $route = if ($Create) { "$Loader direct" } else { 'Command worker' }
    "PASS packaged Domain README ranked and unrated visible Unknown advice with bounded rows via $route"
}

function Test-MixedDirectoryNames($Module, $Credential, [scriptblock]$Create) {
    $tested = 0
    $first = '10000000-0000-4000-8000-000000000001'
    $second = '10000000-0000-4000-8000-000000000002'
    # Single-quoted data preserves each backslash. Change only the selected User DN.
    foreach ($case in @(
            @{ Prefix = 'CN=U1,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U1,OU=People\;DC=branch'; Worker = $true; Users = 2 }
            @{ Prefix = 'CN=U\,1,OU=People=West'; Users = 2 }
            @{ Prefix = 'CN=U\+1,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U\<1\>,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U\"1,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U\#1\/2,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U\C3\a91,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U1<,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U1>,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U\2C1,OU=People\3bDC=branch'; Users = 2 }
            @{ Prefix = 'CN=U1\\,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U1\\\;DC=branch,OU=People'; Users = 2 }
            @{ Prefix = 'CN=U1,OU=People,DC=branch'; Users = 0 }
            @{ Prefix = 'CN=U1,,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U+1,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U1,OU=People;DC=branch'; Worker = $true; Users = 0 }
            @{ Prefix = 'CN=U1;DC=branch,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U1\\;DC=branch,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U1\ZZ,OU=People'; Worker = $true; Users = 0 }
            @{ Prefix = 'CN=U1\2,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U1\2G,OU=People'; Users = 0 }
            @{ Prefix = 'CN=U2,OU=People;DC=branch'; Worker = $true; Users = 1; Tail = $true }
        )) {
        if (-not $Create -and -not $case.ContainsKey('Worker')) { continue }
        $tested++
        $mode = if ($case.ContainsKey('Tail')) { 'MixedName2' } else { 'MixedName1' }
        $selected = New-MixedWorkerProfile $mode
        [DomainAssessmentFixture]::Reset($mode, $selected.PageSize)
        [DomainAssessmentFixture]::CandidateUserName = $case.Prefix + ',DC=domain,DC=fixture,DC=invalid'
        $users = $case.Users
        $trace = 'Identity|Proof/User|Proof/Computer|Users/'
        if ($users) { $trace += '|Users/tail' }
        $trace += '|Computers/|Computers/tail'
        $status = if ($users -eq 2) { 'Complete' } else { 'Limited' }
        $reason = if ($users -lt 2) { 'DomainFamilyEvidenceUnverified' }
        $calls = 3 + [int]($users -gt 0)
        $scan = Invoke-MixedFixtureScan $Module $Credential $Create $selected $trace $mode
        Assert-DomainCollection $scan $status $calls ($users + 2) ($users + 2) $status 3
        $evaluation = $scan.GetDomainEvaluation()
        $family = $evaluation.Collection.GetFamilyEvidence()
        $checks = $evaluation.Checks
        Assert-DomainFixture ($evaluation.Collection.GetBudgetUsage().ProviderAttempts -eq ($calls + 3) -and
            $evaluation.Collection.Reason -ceq $reason -and ($family.ObjectFamily -join '|') -ceq 'Users|Computers' -and
            $family[0].Reason -ceq $reason -and $family[0].TerminalPage -eq ($users -eq 2) -and
            $family[0].ObservedRowCount -eq $users -and $family[0].AcceptedBatchCount -eq $users -and
            $family[1].Coverage -ceq 'Complete' -and $family[1].TerminalPage -and $family[1].AcceptedBatchCount -eq 2
        ) "Wrong family admission for $($case.Prefix)."
        foreach ($proof in $family[0].GetPopulation(), $checks[0].GetCoverage(), $checks[1].GetCoverage()) {
            Assert-DomainFixture ($proof.Expected -eq 2 -and $proof.Matched -eq $users -and
                $proof.Observed -eq $users -and $proof.Missing -eq (2 - $users) -and $proof.Unexpected -eq 0
            ) "Wrong User coverage for $($case.Prefix)."
        }
        $expected = @(
            if ($users) { "strict/$first/Finding/ConditionMet" }
            if ($users -eq 2) {
                "strict/$second/ScopedNonfinding/ConditionNotMet"
                "allow/$first/ScopedNonfinding/ConditionNotMet"
                "allow/$second/ScopedNonfinding/ConditionNotMet"
            }
            if ($users -eq 1) { "allow/$first/Unknown/PageIncomplete" }
            'computer.disabled.flag/20000000-0000-4000-8000-000000000001/Observed/ConditionMet'
            'computer.disabled.flag/20000000-0000-4000-8000-000000000002/NotObserved/ConditionNotMet'
        )
        $actual = foreach ($check in $checks) {
            foreach ($item in $check.Results) {
                @($check.CheckId, $item.ObjectGuid, $item.Outcome, $item.Reason) -join '/'
            }
        }
        $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($scan)
        $summary = $report.GetSummary()
        Assert-DomainFixture (($actual -join '|') -ceq ($expected -join '|') -and
            $summary.Issued -eq $expected.Count -and $summary.VisibleObjects -eq ($users + 2) -and
            $summary.WithheldObjects -eq 0 -and $summary.Unknown -eq [int]($users -eq 1) -and
            ($null -ne $report.GetObject([guid]$first)) -eq ($users -gt 0) -and
            ($null -ne $report.GetObject([guid]$second)) -eq ($users -eq 2)
        ) "A rejected name produced an answer or displaced retained evidence for $($case.Prefix)."
        Assert-DomainAttempts $trace
    }
    $expectedCount = if ($Create) { 23 } else { 4 }
    Assert-DomainFixture ($tested -eq $expectedCount) 'Missing directory name cases.'
}

# The same frozen profile and readers must not make evidence transferable between analyzers.
function Test-MixedDirectCollection($Module, $Credential) {
    $create = {
        param($profile, [switch]$AssessGroups)
        $reader = [Func[object, string]] { param($item) $item.UserName }
        $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
            param($request, $item)
            Read-ADAnalyzerDirectoryIdentity $request $item
        }
        $pages = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
            param($request, $item)
            Read-MixedFixturePage $request $item -Direct
        }
        $authority = [Func[ADAnalyzer.Assessment.CatalogPopulationRequest, ADAnalyzer.Assessment.CatalogPopulation]] {
            param($request)
            Read-ADAnalyzerDomainPopulation $request -Direct
        }
        $groups = $null
        if ($AssessGroups) {
            $groups = [System.Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.GroupPage]] {
                param($request, $item)
                Read-MixedGroupFixturePage $request $item -Direct
            }
        }
        foreach ($i in 1, 2) {
            [ADAnalyzer.Assessment.Analyzer]::CreateWithInventoryReaders(
                $profile, $reader, $identity, $pages, $groups, $null, $authority
            ).Assessment
        }
    }
    $ledger = New-MixedLedger
    foreach ($mode in $mixedModes) {
        $selected = New-MixedWorkerProfile $mode
        [DomainAssessmentFixture]::Reset($mode, $selected.PageSize)
        $expected = New-MixedExpectations $mode
        $profile = [ADAnalyzer.Assessment.Profile]::new($selected)
        $owners = if ($Module) { & $Module $create $profile } else { & $create $profile }
        $plan = $owners[0].Plan()
        $other = $owners[1].Plan()
        Assert-MixedIntent $plan $mode
        $evidence = $owners[0].Collect($plan, $Credential)
        Assert-DomainAttempts $expected.Trace
        $reads = [DomainAssessmentFixture]::ProviderRunspaces.ToArray()
        Assert-DomainFixture ($reads.Length -eq $expected.Trace.Split('|').Length -and
            -not ($reads -ne [DomainAssessmentFixture]::CallerRunspace)) "A direct provider handoff left the caller in $mode."
        $collection = $evidence.GetDomainCollection()
        Assert-MixedReservation $collection $plan $mode
        $initial = $owners[0].Evaluate($plan, $evidence)
        Assert-MixedDomainResult $initial $plan $expected $mode
        Add-MixedReceipt $ledger $initial $expected $mode
        $failure = $null
        try { $null = $owners[1].Evaluate($other, $evidence) }
        catch { $failure = $_.Exception.GetBaseException() }
        Assert-DomainFixture ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'evidence') (
            "A second analyzer accepted foreign evidence or refused the wrong input in $mode."
        )
        $repeat = $owners[0].Evaluate($plan, $evidence)
        Assert-DomainFixture (
            [object]::ReferenceEquals($initial.GetDomainEvaluation().Collection, $collection) -and
            [object]::ReferenceEquals($repeat.GetDomainEvaluation().Collection, $collection) -and
            $initial.GetDomainEvaluation().EvaluationId -ne $repeat.GetDomainEvaluation().EvaluationId
        ) "Direct evaluation replaced the evidence or reused an evaluation in $mode."
        Assert-MixedDomainResult $repeat $plan $expected $mode
        Assert-MixedDomainResult $initial $plan $expected $mode
        Assert-DomainAttempts $expected.Trace
    }
    Assert-MixedLedger $ledger "$Loader direct"
    Test-GroupCatalog $Module $Credential $create
    Test-MixedDirectoryNames $Module $Credential $create
    'PASS packaged Domain distinguished name boundaries and retained peer evidence via ' + $Loader
    Test-MixedReportStreams $Module $Credential $create
    'PASS packaged Domain incremental object streams via ' + $Loader
}

function New-FourCheckCatalogProfile {
    $profile = New-CatalogDomainProfile 'playbook.hygiene.disabled.user'
    $allowed = $domainCatalog['account.expiry.flag'].Clone()
    $allowed.configuredCheckId = 'catalog-expiry-allowed'
    $allowed.parameters = @{ allowNeverExpires = $true }
    $profile.Checks += $allowed
    $profile
}

function Assert-FourCheckCatalogPlan($Plan) {
    $settings = $Plan.GetDomainSettings()
    $declared = $settings.GetDeclaredChecks()
    $ids = 'catalog-expiry|playbook.attributes.password.not.required|playbook.hygiene.disabled.user|catalog-expiry-allowed'
    $rules = 'account.expiry.flag|playbook.attributes.password.not.required|playbook.hygiene.disabled.user|account.expiry.flag'
    Assert-DomainFixture (
        ($declared.CheckId -join '|') -ceq $ids -and ($settings.Checks.CheckId -join '|') -ceq $ids -and
        ($declared.RuleId -join '|') -ceq $rules -and ($settings.Checks.RuleId -join '|') -ceq $rules -and
        $declared[0].Expected -eq $false -and $declared[3].Expected -eq $true -and
        ($settings.GetObjectFamilies() -join '|') -ceq 'Users' -and $Plan.GetDomainRequests().Count -eq 1 -and
        $Plan.UserRequest.PageSize -eq 1 -and $Plan.UserRequest.SearchScope -ceq 'Subtree' -and
        ($Plan.UserRequest.Properties -join '|') -ceq 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
    ) 'The four catalog declarations, settings or field selection changed before dispatch.'
    Assert-DomainAttempts ''
}

function Assert-FourCheckCatalogResult($Scan) {
    $firstId = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    $secondId = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    $password = 'playbook.attributes.password.not.required'
    $disabled = 'playbook.hygiene.disabled.user'
    $evaluation = $Scan.GetDomainEvaluation()
    $checks = $evaluation.Checks
    $usage = $evaluation.Collection.GetBudgetUsage()
    Assert-DomainCollection $Scan 'Complete' 2 2 2 'Complete' 4
    Assert-DomainBatches $Scan @(1, 1)
    Assert-DomainFixture (
        ($checks.CheckId -join '|') -ceq ($Scan.Plan.GetDomainSettings().Checks.CheckId -join '|') -and
        ($checks.RuleId -join '|') -ceq ($Scan.Plan.GetDomainSettings().Checks.RuleId -join '|') -and
        $usage.ProviderAttempts -eq 3 -and $usage.RetainedBytes -gt (8 * 512) -and
        $usage.PeakReservedBytes -gt (272KB + 4 * 512)
    ) 'The catalog results lost a configured ID or the implicit operation budget.'
    foreach ($check in $checks) {
        Assert-DomainFixture (
            $check.Results.Count -eq 2 -and $check.Results[0].ObjectGuid -eq $firstId -and
            $check.Results[1].ObjectGuid -eq $secondId
        ) 'A configured catalog check lost or repeated a subject.'
        foreach ($row in $check.Results) {
            $isFirst = $row.ObjectGuid -eq $firstId
            if ($check.RuleId -ceq 'account.expiry.flag') {
                Assert-DomainFixture ($row.Enabled -eq $isFirst -and $row.PasswordNeverExpires -eq $isFirst) (
                    'The shared expiry facts changed between configured checks.'
                )
            }
            elseif ($check.CheckId -ceq $password) {
                Assert-DomainFixture ($null -eq $row.Enabled -and $null -eq $row.PasswordNeverExpires) (
                    'The password-required decision exposed unrelated facts.'
                )
            }
            else {
                Assert-DomainFixture ($row.Enabled -eq $isFirst -and $null -eq $row.PasswordNeverExpires) (
                    'The disabled-state observation included the expiry flag or lost its own fact.'
                )
            }
        }
    }
    Assert-DomainDecision $Scan 'catalog-expiry' $firstId 'Finding' 'ConditionMet'
    Assert-DomainDecision $Scan 'catalog-expiry-allowed' $firstId 'ScopedNonfinding' 'ConditionNotMet'
    foreach ($id in 'catalog-expiry', 'catalog-expiry-allowed') {
        Assert-DomainDecision $Scan $id $secondId 'NotApplicable' 'OutsideRuleScope'
    }
    Assert-DomainDecision $Scan $password $firstId 'ScopedNonfinding' 'ConditionNotMet'
    Assert-DomainDecision $Scan $password $secondId 'Finding' 'ConditionMet'
    Assert-DomainDecision $Scan $disabled $firstId 'NotObserved' 'ConditionNotMet'
    Assert-DomainDecision $Scan $disabled $secondId 'Observed' 'ConditionMet'
    Assert-DomainReport $Scan 'Identity|Page:initial|Page:fixture-page-two'
    Assert-DomainGuidance $Scan 'Identity|Page:initial|Page:fixture-page-two' @()
}

function Assert-CatalogDomainUsers($Scan, [string]$Scenario) {
    $firstId = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    $secondId = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    $password = 'playbook.attributes.password.not.required'
    $status = if ($Scenario -ceq 'MissingAttribute') { 'Limited' } else { 'Complete' }
    $count = if ($Scenario -ceq 'CatalogDisabledUser') { 3 } else { 2 }
    Assert-DomainCollection $Scan $status 2 2 2 'Complete' $count
    Assert-DomainBatches $Scan @(1, 1)
    foreach ($check in $Scan.GetDomainEvaluation().Checks) {
        Assert-DomainFixture ($check.Results.Count -eq 2) 'Incomplete catalog subject pairs.'
    }
    Assert-DomainDecision $Scan 'catalog-expiry' $firstId 'Finding' 'ConditionMet'
    Assert-DomainDecision $Scan $password $firstId 'ScopedNonfinding' 'ConditionNotMet'
    if ($Scenario -ceq 'MissingAttribute') {
        Assert-DomainDecision $Scan 'catalog-expiry' $secondId 'Unknown' 'UserAccountControlMissing'
        Assert-DomainDecision $Scan $password $secondId 'Unknown' 'UserAccountControlMissing'
    }
    else {
        Assert-DomainDecision $Scan $password $secondId 'Finding' 'ConditionMet'
        if ($Scenario -ceq 'CatalogDisabledUser') {
            Assert-DomainDecision $Scan 'catalog-expiry' $secondId 'NotApplicable' 'OutsideRuleScope'
            Assert-DomainDecision $Scan 'playbook.hygiene.disabled.user' $firstId 'NotObserved' 'ConditionNotMet'
            Assert-DomainDecision $Scan 'playbook.hygiene.disabled.user' $secondId 'Observed' 'ConditionMet'
        }
        else {
            Assert-DomainDecision $Scan 'catalog-expiry' $secondId 'ScopedNonfinding' 'ConditionNotMet'
        }
    }
    Assert-DomainReport $Scan 'Identity|Page:initial|Page:fixture-page-two'
}

function New-DeclaredDomainProfile([bool]$AllowExpiry = $false) {
    $profile = New-DomainFixtureProfile
    $profile.ObjectFamilies = @('Users')
    $profile.Checks[0].Remove('AllowPasswordNeverExpires')
    $profile.Checks += @{ CheckId = 'next-logon'; RuleId = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING' }
    foreach ($check in $profile.Checks) {
        $check.DefinitionVersion = 1
        $check.Enabled = $check.CheckId -cne 'next-logon'
        $check.Family = 'Users'
        $check.AppliesTo = 'Enabled'
        $check.Operator = 'Equals'
        $check.Expected = $true
        $check.Unit = 'Boolean'
        $check.Severity = 'Review'
        $check.Guidance = 'Review with the owner.'
    }
    $profile.Checks[0].Operator = 'Allow'
    $profile.Checks[0].Expected = $AllowExpiry
    $profile
}

function Assert-ConfiguredDomainChecks($Checks) {
    Assert-DomainFixture (
        ($Checks.CheckId -join '|') -ceq 'expiry-strict|expiry-allowed|next-logon' -and
        $Checks[0].RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
        $Checks[1].RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
        $Checks[2].RuleId -ceq 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
    ) 'The configured check IDs or rule selections were merged, changed or reordered.'
}

function Assert-ConfiguredDomainPlan($Plan, [int]$PageSize) {
    $settings = $Plan.GetDomainSettings()
    $checks = $settings.Checks
    $syncRoot = [Collections.ICollection].GetProperty('SyncRoot')
    foreach ($items in @($checks, $settings.GetObjectFamilies(), $Plan.GetDomainRequests(),
            $Plan.IdentityRequest.Properties, $Plan.UserRequest.Properties)) {
        $root = $syncRoot.GetValue($items)
        Assert-DomainFixture ($root -isnot [Collections.IList]) 'The issued plan exposed mutable intent through SyncRoot.'
    }
    Assert-ConfiguredDomainChecks $checks
    Assert-DomainFixture (
        ($settings.GetObjectFamilies() -join '|') -ceq 'Users' -and
        $checks[0].AllowPasswordNeverExpires -eq $false -and
        $checks[1].AllowPasswordNeverExpires -eq $true -and
        $settings.PageSize -eq $PageSize -and $settings.MaximumPages -eq 2 -and
        $Plan.GetDomainRequests().Count -eq 1 -and
        ($Plan.UserRequest.Properties -join '|') -ceq 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName|pwdLastSet'
    ) 'The configured Domain plan lost its frozen settings or requested an unexpected field union.'
}

function Assert-DomainPlan($Plan, [int]$PageSize, [int]$MaximumPages) {
    Assert-DomainFixture ($Plan.GetType().FullName -ceq 'ADAnalyzer.Assessment.Plan' -and
        $Plan.GetDomainSettings().PageSize -eq $PageSize -and $Plan.GetDomainSettings().MaximumPages -eq $MaximumPages -and
        $Plan.UserRequest.SearchScope -ceq 'Subtree' -and $Plan.UserRequest.Operation -ceq 'ReadDomainUserPage' -and
        $null -eq $Plan.UserRequest.ContinuationToken -and
        ($Plan.GetDomainSettings().Checks.CheckId -join '|') -ceq 'expiry-fixture|password-required-fixture' -and
        ($Plan.GetDomainSettings().Checks.RuleId -join '|') -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES|ACCOUNT.PASSWORD_NOT_REQUIRED') (
        'Plan did not preserve the explicit assessed Domain, limits and check selection.'
    )
}

function Assert-DomainCollection($Scan, [string]$Status, [int]$Calls, [int]$Batches, [int]$Rows,
    [string]$Coverage = $Status, [int]$CheckCount = 2) {
    $collection = $Scan.GetDomainEvaluation().Collection
    Assert-DomainFixture ($Scan.GetType().FullName -ceq 'ADAnalyzer.Assessment.ScanResult' -and
        $Scan.Status -ceq $Status -and $Scan.GetDomainEvaluation().Status -ceq $Status -and $collection.Coverage -ceq $Coverage -and
        $collection.ProviderPageCalls -eq $Calls -and $collection.AcceptedBatchCount -eq $Batches -and
        $collection.ObservedRowCount -eq $Rows -and $collection.Batches.Count -eq $Batches -and
        $collection.RunId -is [guid] -and $collection.RunId -ne [guid]::Empty -and
        $collection.CollectionId -is [guid] -and $collection.CollectionId -ne [guid]::Empty -and
        $Scan.GetDomainEvaluation().EvaluationId -is [guid] -and $Scan.GetDomainEvaluation().EvaluationId -ne [guid]::Empty -and
        $Scan.GetDomainEvaluation().EvaluationId -ne $collection.CollectionId -and
        $Scan.GetDomainEvaluation().Checks.Count -eq $CheckCount -and $Scan.GetDomainEvaluation().GetType().Assembly -eq $Scan.GetType().Assembly) (
        'Scan lost typed ownership, issued identities, bounded collection counts, check cardinality or truthful coverage.'
    )
}

function Assert-DomainBatches($Scan, [int[]]$RowCounts) {
    $batches = $Scan.GetDomainEvaluation().Collection.Batches
    Assert-DomainFixture ($batches.Count -eq $RowCounts.Count) 'The collection lost provider page boundaries.'
    $rowIndex = 0
    for ($index = 0; $index -lt $RowCounts.Count; $index++) {
        $batch = $batches[$index]
        Assert-DomainFixture ($batch.Ordinal -eq ($index + 1) -and $batch.FirstRowIndex -eq $rowIndex -and
            $batch.RowCount -eq $RowCounts[$index] -and $batch.ReaderViewVerified -and
            $batch.ObservedAt -eq [datetimeoffset]'2030-01-02T10:00:04Z') (
            'The acceptance record changed batch boundaries, observation time, or visibility.'
        )
        $rowIndex += $batch.RowCount
    }
}

function Assert-DomainCaptureMetadata($Capture, [bool]$ReaderViewVerified, [bool]$TerminalPage, [string]$Coverage,
    $Reason) {
    $collection = $Capture.GetDomainCollection()
    Assert-DomainFixture ($Capture.ReaderViewVerified -eq $ReaderViewVerified -and
        $Capture.TerminalPage -eq $TerminalPage -and $collection.Coverage -ceq $Coverage -and
        $collection.Reason -ceq $Reason) (
        'Accepted Domain reader and terminal facts do not match the expected values. ' +
        "Expected: $ReaderViewVerified, $TerminalPage, $Coverage, $Reason. " +
        "Observed: $($Capture.ReaderViewVerified), $($Capture.TerminalPage), $($collection.Coverage), $($collection.Reason)."
    )
}

function Assert-DomainDecision($Scan, [string]$CheckId, [guid]$Subject, [string]$Outcome, [string]$Reason) {
    $decisions = @(
        $Scan.GetDomainEvaluation().Checks | Where-Object CheckId -CEQ $CheckId |
            ForEach-Object { $_.Results } |
            Where-Object ObjectGuid -EQ $Subject
    )
    Assert-DomainFixture ($decisions.Count -eq 1 -and $decisions[0].Outcome -ceq $Outcome -and
        $decisions[0].Reason -ceq $Reason) "Unexpected $CheckId decision for $Subject."
}

function Assert-CompleteDomainDecisions($Scan, [bool]$AllowExpiry = $false) {
    $first = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    $second = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    if ($AllowExpiry) {
        Assert-DomainDecision $Scan 'expiry-fixture' $first 'ScopedNonfinding' 'AllowedByProfile'
    }
    else {
        Assert-DomainDecision $Scan 'expiry-fixture' $first 'Finding' 'PasswordNeverExpiresSet'
    }
    Assert-DomainDecision $Scan 'expiry-fixture' $second 'ScopedNonfinding' 'PasswordNeverExpiresClear'
    Assert-DomainDecision $Scan 'password-required-fixture' $first 'ScopedNonfinding' 'PasswordNotRequiredClear'
    Assert-DomainDecision $Scan 'password-required-fixture' $second 'Finding' 'PasswordNotRequiredSet'
    foreach ($check in $Scan.GetDomainEvaluation().Checks) {
        Assert-DomainFixture ($check.Results.Count -eq 2) 'The qualified two-subject scan returned extra or incomplete outcomes.'
    }
}

function Assert-DomainReport($Scan, [string]$Trace) {
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    Assert-DomainFixture ([object]::ReferenceEquals($report.Evaluation, $Scan.GetDomainEvaluation()) -and
        $report.ScopeId -ceq 'domain-fixture-scope' -and $report.NamingContext -ceq 'DC=domain,DC=fixture,DC=invalid' -and
        (($report.PSObject.Properties.Name | Sort-Object) -join '|') -ceq 'Evaluation|NamingContext|ScopeId' -and
        (($report.Evaluation.PSObject.Properties.Name | Sort-Object) -join '|') -ceq 'Checks|Collection|EvaluationId|Status') (
        'The structured report must consume the issued evaluation without reacquisition or reevaluation.'
    )
    Assert-DomainAttempts $Trace
}

function Assert-DomainGuidance($Scan, [string]$Trace, [string[]]$Expected) {
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $secondReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $guidance = $report.GetGuidance()
    Assert-DomainFixture ([object]::ReferenceEquals($guidance, $report.GetGuidance()) -and
        [object]::ReferenceEquals($guidance, $secondReport.GetGuidance()) -and
        [object]::ReferenceEquals($report.Evaluation, $Scan.GetDomainEvaluation())) (
        'Domain reports must return the same issued guidance without deriving it again.'
    )
    Assert-DomainFixture ($guidance.GetType().GetGenericTypeDefinition().FullName -ceq 'System.Collections.ObjectModel.ReadOnlyCollection`1' -and
        $guidance.Count -eq $Expected.Count) 'Unexpected Domain guidance shape or cardinality.'
    for ($index = 0; $index -lt $Expected.Count; $index++) {
        $entry = $guidance[$index]
        $actual = @($entry.Reason, $entry.CheckId, $entry.RowOrdinal, $entry.ObjectGuid, $entry.NextSafeObservation) -join '|'
        Assert-DomainFixture ($entry.GetType().FullName -ceq 'ADAnalyzer.Assessment.DomainGuidance' -and
            $actual -ceq $Expected[$index]) "Unexpected Domain guidance at index $index."
    }
    Assert-DomainAttempts $Trace
}

function Assert-ConfiguredDomainResult($Scan, [string]$Trace, [int[]]$Rows, [string]$Gap) {
    $status = 'Complete'
    if ($Gap) {
        $status = 'Limited'
    }
    Assert-DomainCollection $Scan $status $Rows.Count $Rows.Count 2 'Complete' 3
    Assert-DomainBatches $Scan $Rows
    Assert-DomainReport $Scan $Trace

    $first = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    $second = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $checks = $report.Evaluation.Checks
    Assert-ConfiguredDomainChecks $checks
    foreach ($check in $checks) {
        Assert-DomainFixture (
            $check.Results.Count -eq 2 -and
            $check.Results[0].ObjectGuid -eq $first -and $check.Results[1].ObjectGuid -eq $second
        ) 'Configured checks must retain the two observed subjects in order.'
    }
    foreach ($check in @($checks[0], $checks[1])) {
        Assert-DomainFixture (
            $check.Results[0].PasswordNeverExpires -eq $true -and $check.Results[1].PasswordNeverExpires -eq $false
        ) 'The shared account-control fact changed between checks.'
        foreach ($decision in $check.Results) {
            Assert-DomainFixture (
                (($decision.PSObject.Properties.Name | Sort-Object) -join '|') -ceq 'Enabled|ObjectGuid|Outcome|PasswordNeverExpires|Reason'
            ) 'The expiry report exposed an extra field.'
        }
        Assert-DomainDecision $Scan $check.CheckId $second 'ScopedNonfinding' 'PasswordNeverExpiresClear'
    }
    Assert-DomainDecision $Scan 'expiry-strict' $first 'Finding' 'PasswordNeverExpiresSet'
    Assert-DomainDecision $Scan 'expiry-allowed' $first 'ScopedNonfinding' 'AllowedByProfile'
    Assert-DomainDecision $Scan 'next-logon' $first 'ScopedNonfinding' 'PasswordNeverExpiresOverridesNextLogonChange'
    if ($Gap) {
        Assert-DomainDecision $Scan 'next-logon' $second 'Unknown' $Gap
        $guidance = $report.GetGuidance()
        Assert-DomainFixture (
            $guidance.Count -eq 1 -and $guidance[0].CheckId -ceq 'next-logon' -and
            $guidance[0].Reason -ceq $Gap -and $guidance[0].RowOrdinal -eq 2 -and
            $guidance[0].ObjectGuid -eq $second -and
            -not [string]::IsNullOrWhiteSpace($guidance[0].NextSafeObservation)
        ) 'The missing or invalid fact must limit only the dependent check on the second subject.'
    }
    else {
        Assert-DomainDecision $Scan 'next-logon' $second 'Finding' 'PasswordChangePendingAtNextLogon'
        Assert-DomainGuidance $Scan $Trace @()
    }
    Assert-DomainAttempts $Trace
}

function Assert-MembershipResult($Scan, [string]$Scenario) {
    $trace = 'Identity|Users:initial|Users:next|Groups:initial|Groups:next'
    $status = if ($Scenario -ceq 'MembershipComplete') { 'Complete' } else { 'Limited' }
    Assert-DomainAttempts $trace
    Assert-DomainCollection $Scan $status 4 4 8 'Complete'
    Assert-DomainReport $Scan $trace
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $collection = $report.Evaluation.Collection
    $families = $collection.GetFamilyEvidence()
    Assert-DomainFixture (
        $collection.GetBudgetUsage().ProviderAttempts -eq 5 -and
        ($families.ObjectFamily -join '|') -ceq 'Users|Groups' -and
        ($families.Coverage -join '|') -ceq 'Complete|Complete' -and
        ($families.ProviderPageCalls -join '|') -ceq '2|2' -and
        ($families.AcceptedBatchCount -join '|') -ceq '2|2' -and
        ($families.ObservedRowCount -join '|') -ceq '4|4' -and
        ($collection.Batches.RowCount -join '|') -ceq '2|2|2|2' -and
        $report.GetGroups().Count -eq 4
    ) 'Incomplete link evidence changed the acquired population or triggered another request.'

    $checks = $report.Evaluation.Checks
    $members = $checks[1].Results
    $subjects = @(1..4 | ForEach-Object { [guid]("00000000-0000-0000-0000-00000000100$_") })
    Assert-DomainFixture (
        ($checks.CheckId -join '|') -ceq 'expiry-fixture|prohibited-membership' -and
        ($checks[0].Results.ObjectGuid -join '|') -ceq ($subjects -join '|') -and
        ($checks[0].Results.Outcome -join '|') -ceq 'ScopedNonfinding|ScopedNonfinding|NotApplicable|ScopedNonfinding' -and
        ($members.ObjectGuid -join '|') -ceq ($subjects -join '|') -and
        @($members | Where-Object Outcome -CEQ 'Finding').Count -eq 3
    ) 'A duplicate path, dependency-only group or denied edge changed independent user decisions.'
    Assert-DomainDecision $Scan 'prohibited-membership' $subjects[0] 'Finding' 'PrimaryGroupMembership'
    Assert-DomainDecision $Scan 'prohibited-membership' $subjects[1] 'Finding' 'DirectGroupMembership'
    Assert-DomainDecision $Scan 'prohibited-membership' $subjects[2] 'Finding' 'NestedGroupMembership'
    $guidance = $report.GetGuidance()
    if ($status -ceq 'Complete') {
        Assert-DomainDecision $Scan 'prohibited-membership' $subjects[3] 'ScopedNonfinding' 'GroupMembershipAbsent'
        Assert-DomainFixture ($guidance.Count -eq 0) 'A fully resolved graph reported a gap.'
    }
    else {
        Assert-DomainDecision $Scan 'prohibited-membership' $subjects[3] 'Unknown' 'GroupMembershipUnverified'
        Assert-DomainFixture (
            $guidance.Count -eq 1 -and $guidance[0].CheckId -ceq 'prohibited-membership' -and
            $guidance[0].ObjectGuid -eq $subjects[3] -and $guidance[0].RowOrdinal -eq 4 -and
            $guidance[0].Reason -ceq 'GroupMembershipUnverified'
        ) "The $Scenario gap did not remain scoped to the affected user."
    }
    $output = ConvertTo-Json -InputObject @($report, $report.GetGroups(), $guidance) -Depth 12 -Compress
    Assert-DomainFixture ($output -notmatch 'S-1-5-21-|memberOf|00000000-0000-0000-0000-000000000999') (
        'Membership discovery exposed provider-only evidence in the report.'
    )
    Assert-DomainAttempts $trace
}

function Assert-BudgetResult($Scan, [string]$Reason, [string]$Route) {
    $trace = 'Identity|Users|Groups:initial'
    $batches = 2
    $status = 'Limited'
    if (-not $Reason) {
        $trace += '|Groups:next|GPOs:initial|GPOs:next'
        $batches = 5
        $status = 'Complete'
    }
    elseif ($Reason -ceq 'DeadlineExceeded') {
        $trace += '|Groups:next'
        Assert-DomainFixture ([DomainAssessmentFixture]::HeldResponseMilliseconds -ge 2000) (
            'The deadline test did not cross the limit inside the continuation read.'
        )
    }
    $attempts = $trace.Split('|').Length
    Assert-DomainAttempts $trace
    Assert-DomainCollection $Scan $status ($attempts - 1) $batches $batches
    Assert-DomainReport $Scan $trace
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $collection = $report.Evaluation.Collection
    $families = $collection.GetFamilyEvidence()
    $usage = $collection.GetBudgetUsage()
    Assert-DomainFixture (
        $usage.ProviderAttempts -eq $attempts -and
        $usage.RetainedBytes -gt 0 -and $usage.PeakScratchBytes -gt 0 -and
        $usage.PeakReservedBytes -ge $usage.PeakScratchBytes -and
        $usage.PeakReservedBytes -ge $usage.RetainedBytes
    ) 'The operation budget lost an attempt or an admitted allocation.'
    $ceiling = $Scan.Plan.GetDomainSettings().GetLimits().MaximumAllocationBytes
    if ($null -ne $ceiling) {
        Assert-DomainFixture ($usage.PeakReservedBytes -le $ceiling) 'The provider was admitted beyond the byte limit.'
    }
    Assert-DomainFixture (
        ($families.ObjectFamily -join '|') -ceq 'Users|Groups|GPOs' -and
        $families[0].Coverage -ceq 'Complete' -and $families[0].TerminalPage -and
        $families[0].ProviderPageCalls -eq 1 -and $families[0].AcceptedBatchCount -eq 1 -and
        $report.Evaluation.Checks[0].Results.Count -eq 1 -and
        $report.Evaluation.Checks[1].Results.Count -eq 1
    ) 'Later pressure changed the completed Users family.'
    $syncRoot = [Collections.ICollection].GetProperty('SyncRoot')
    foreach ($view in @($collection.Batches, $families, $report.GetGroups(), $report.GetGpos())) {
        Assert-DomainFixture ($syncRoot.GetValue($view) -isnot [Collections.IList]) (
            'An issued budgeted result exposed its shared mutable backing collection.'
        )
    }
    $secondReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    Assert-DomainFixture (
        [object]::ReferenceEquals($report.GetGroups(), $secondReport.GetGroups()) -and
        [object]::ReferenceEquals($report.GetGpos(), $secondReport.GetGpos())
    ) 'Repeated reports allocated new inventory projections for the budgeted collection.'
    $user = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    Assert-DomainDecision $Scan 'expiry-fixture' $user 'Finding' 'PasswordNeverExpiresSet'
    Assert-DomainDecision $Scan 'password-required-fixture' $user 'ScopedNonfinding' 'PasswordNotRequiredClear'
    if ($Reason) {
        $guidance = $report.GetGuidance()
        Assert-DomainFixture (
            $collection.Reason -ceq $Reason -and $guidance.Count -eq 1 -and $guidance[0].Reason -ceq $Reason -and
            ($families.Coverage -join '|') -ceq 'Complete|Limited|Limited' -and
            $families[1].Reason -ceq $Reason -and $families[2].Reason -ceq $Reason -and
            $families[1].ProviderPageCalls -eq ($attempts - 2) -and $families[2].ProviderPageCalls -eq 0 -and
            -not $families[1].TerminalPage -and -not $families[2].TerminalPage -and
            ($families.AcceptedBatchCount -join '|') -ceq '1|1|0' -and
            ($families.ObservedRowCount -join '|') -ceq '1|1|0' -and
            $report.GetGroups().Count -eq 1 -and $report.GetGpos().Count -eq 0
        ) "Unexpected partial or unstarted family evidence after $Reason."
    }
    else {
        Assert-DomainFixture (
            ($families.AcceptedBatchCount -join '|') -ceq '1|2|2' -and
            $report.GetGroups().Count -eq 2 -and $report.GetGpos().Count -eq 2 -and
            $report.GetGuidance().Count -eq 0
        ) 'The ordinary workload did not complete under the selected limit.'
    }
    Assert-DomainAttempts $trace
    'DOMAIN_BUDGET {0} {1} {2} attempts={3} batches={4} retained={5} scratch={6} reserved={7} heldMs={8}' -f (
        $Loader, $Route, $Reason, $attempts, $batches, $usage.RetainedBytes,
        $usage.PeakScratchBytes, $usage.PeakReservedBytes, [DomainAssessmentFixture]::HeldResponseMilliseconds
    )
}

Assert-DomainFixture (-not (Test-Path -LiteralPath $FixtureRoot)) 'Use a fresh owned fixture directory.'
# A second, disposable compile records the scalar arguments inside each actual evaluator.
# The ordinary packaged run separately verifies the unchanged implementation.
function Install-InputObserver([string]$Bin) {
    $encoding = [Text.UTF8Encoding]::new($false)
    $source = Join-Path $Bin 'AssessmentEngine.cs'
    $code = [IO.File]::ReadAllText($source)
    $calls = @{
        'EvaluateSetting' = 'rule.RuleId, allowPasswordNeverExpires, guid, enabled, flagSet, readerViewVerified, decisionCovered'
        'EvaluateNextLogonPasswordChange' = 'rule.RuleId, guid, lastSet, enabled, neverExpires, readerViewVerified, terminalPage'
    }
    foreach ($method in $calls.Keys) {
        $signature = 'internal AccountResult ' + $method + '\(AccountRule rule,([^)]*)\)\s*\{'
        $bindings = [regex]::Matches($code, $signature)
        Assert-DomainFixture ($bindings.Count -eq 1) 'The evaluator observer needs rebinding.'
        $binding = $bindings[0]
        $parameters = ($binding.Groups[1].Value.Trim() -split ',').Trim()
        $expected = ($calls[$method] -split ', ')[1..6]
        Assert-DomainFixture ($parameters.Count -eq 6 -and
            (($parameters -replace '^(bool|Guid|PasswordLastSetState) ', '') -join ',') -ceq ($expected -join ',')) (
            'The actual evaluator received an unapproved input.'
        )
        $trace = 'var trace = AppDomain.CurrentDomain.GetData("ADAnalyzerFixture.Inputs") as System.Collections.Concurrent.ConcurrentQueue<string>;' +
            'if (trace != null) trace.Enqueue(string.Join("|", new object[] { ' + $calls[$method] + ' }));'
        $code = $code.Insert($binding.Index + $binding.Length, $trace)
    }
    [IO.File]::WriteAllText($source, $code, $encoding)

    $source = Join-Path $Bin 'DomainAssessment.cs'
    $code = [IO.File]::ReadAllText($source)
    $method = 'internal AccountResult Decide(Guid subject, MembershipLinks links, int? primaryGroupId, bool usersComplete)'
    $bindings = [regex]::Matches($code, ([regex]::Escape($method) + '\s*\{'))
    Assert-DomainFixture ($bindings.Count -eq 1) 'The membership evaluator observer needs rebinding.'
    $trace = 'var trace = AppDomain.CurrentDomain.GetData("ADAnalyzerFixture.Inputs") as System.Collections.Concurrent.ConcurrentQueue<string>;' +
        'if (trace != null) trace.Enqueue("Membership|" + subject.ToString("D"));'
    $code = $code.Insert($bindings[0].Index + $bindings[0].Length, $trace)
    # Capture the actual facts sent to the rule, including any unapproved additions.
    $boundary = 'var result = Definition.Decide(observation);'
    Assert-DomainFixture ($code.Split([string[]]@($boundary), [StringSplitOptions]::None).Length -eq 2) (
        'The catalog input observer needs rebinding.'
    )
    $catalogTrace = @'
var observed = AppDomain.CurrentDomain.GetData("ADAnalyzerFixture.Inputs") as System.Collections.Concurrent.ConcurrentQueue<string>;
if (observed != null)
{
    var supplied = new List<string>();
    foreach (var fact in facts)
        supplied.Add(fact.Key + "=" + fact.Value);
    supplied.Sort(StringComparer.Ordinal);
    observed.Enqueue(Definition.CheckId + "|" + AllowExpiry + "|" + observation.Subject + "|" +
        string.Join(",", supplied) + "|" + System.Management.Automation.Runspaces.Runspace.DefaultRunspace.InstanceId);
}
'@
    $code = $code.Replace($boundary, $catalogTrace + [Environment]::NewLine + $boundary)
    [IO.File]::WriteAllText($source, $code, $encoding)

    # CatalogRule rebuilds the adapter's facts and binds settings separately.
    # In this disposable compile, inspect both maps at the two predicate calls.
    $source = Join-Path $Bin 'AssessmentCatalog.cs'
    $code = [IO.File]::ReadAllText($source)
    $predicateTrace = @'
{
    var trace = AppDomain.CurrentDomain.GetData("ADAnalyzerFixture.Inputs") as System.Collections.Concurrent.ConcurrentQueue<string>;
    if (trace != null)
    {
        Func<Dictionary<string, object>, string> snapshot = map =>
        {
            var values = new List<string>();
            foreach (var entry in map)
            {
                if (!(entry.Value is bool)) throw new InvalidOperationException("Expected Boolean catalog inputs.");
                values.Add(entry.Key + "=" + entry.Value);
            }
            values.Sort(StringComparer.Ordinal);
            return string.Join(",", values);
        };
        trace.Enqueue("STAGE|" + CheckId + "|" + row.Subject + "|" + snapshot(facts) + "|" + snapshot(parameters) +
            "|" + System.Management.Automation.Runspaces.Runspace.DefaultRunspace.InstanceId);
    }
}
'@
    $calls = @{
        applies = 'bool? applicable = applies.Test(facts, parameters);'
        when = 'bool? match = when.Test(facts, parameters);'
    }
    foreach ($stage in $calls.Keys) {
        $boundary = $calls[$stage]
        Assert-DomainFixture ($code.Split([string[]]@($boundary), [StringSplitOptions]::None).Length -eq 2) (
            "The catalog $stage observer needs rebinding."
        )
        $observer = $predicateTrace.Replace('STAGE', $stage)
        $code = $code.Replace($boundary, $observer + [Environment]::NewLine + $boundary)
    }
    [IO.File]::WriteAllText($source, $code, $encoding)
}

function Get-ExpectedCatalogInputs([string]$Check, [guid]$Subject, [string]$Facts, [guid]$Runspace,
    [Nullable[bool]]$AllowExpiry = $null, [switch]$OutsideScope) {
    $policy = if ($null -eq $AllowExpiry) { '' } else { "allowNeverExpires=$AllowExpiry" }
    "$Check|$([bool]$AllowExpiry)|$Subject|$Facts|$Runspace"
    "applies|$Check|$Subject|$Facts|$policy|$Runspace"
    if (-not $OutsideScope) {
        "when|$Check|$Subject|$Facts|$policy|$Runspace"
    }
}

function Assert-DecisionInputs($Trace, [string]$Scenario) {
    $state = switch ($Scenario) {
        'Configured' { 'Zero' }
        'ConfiguredMissing' { 'Missing' }
        'ConfiguredInvalid' { 'Invalid' }
        default { throw 'Unexpected input observation.' }
    }
    $expected = @(
        "ACCOUNT.PASSWORD_NEVER_EXPIRES|False|$first|True|True|True|True"
        "ACCOUNT.PASSWORD_NEVER_EXPIRES|False|$second|True|False|True|True"
        "ACCOUNT.PASSWORD_NEVER_EXPIRES|True|$first|True|True|True|True"
        "ACCOUNT.PASSWORD_NEVER_EXPIRES|True|$second|True|False|True|True"
        "ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING|$first|Zero|True|True|True|True"
        "ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING|$second|$state|True|False|True|True"
    )
    Assert-DomainFixture (($Trace.ToArray() -join ';') -ceq ($expected -join ';')) (
        'The actual check settings, subjects, input facts or invocation count differed.'
    )
}

$temporary = [IO.Directory]::CreateDirectory($FixtureRoot).FullName
$module = $null
$workerOperation = $null
$workerAssessment = $null
$credentialPassword = [Security.SecureString]::new()
$credential = [pscredential]::new('reader@domain.fixture.invalid', $credentialPassword)
$previousDrive = $env:ADPS_LoadDefaultDrive
$previousModulePath = $env:PSModulePath

try {
    foreach ($path in 'ADEnvironment.psd1', 'bin', 'profiles', 'lib') {
        Copy-Item -LiteralPath (Join-Path $PackageRoot $path) -Destination $temporary -Recurse
    }
    if ($ObserveInputs) {
        Install-InputObserver (Join-Path $temporary 'bin')
    }
    $hostSource = Join-Path $temporary 'bin/AssessmentHost.ps1'
    $overlay = @'

$script:DomainFixtureWorker = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId -ne [DomainAssessmentFixture]::CallerRunspace
$script:DomainFixtureNormalIdentity = (Get-Command Read-ADAnalyzerDirectoryIdentity -CommandType Function).ScriptBlock
$script:DomainFixtureNormalPage = (Get-Command Read-ADAnalyzerUserPage -CommandType Function).ScriptBlock
$script:DomainFixtureNormalGroupPage = (Get-Command Read-ADAnalyzerGroupPage -CommandType Function).ScriptBlock
$script:DomainFixtureNormalGpoPage = (Get-Command Read-ADAnalyzerGpoPage -CommandType Function).ScriptBlock
if ($script:DomainFixtureWorker) {
    [DomainAssessmentFixture]::WorkerReady.Set()
    if (-not [DomainAssessmentFixture]::ReleaseWorker.Wait([timespan]::FromSeconds(20))) {
        throw 'The synthetic worker preparation barrier was not released.'
    }
    if ($null -ne [DomainAssessmentFixture]::ReplacementProfile) {
        $script:DomainFixtureFactory = (Get-Command New-ADAnalyzerAssessmentInstance -CommandType Function).ScriptBlock
        function New-ADAnalyzerAssessmentInstance {
            param($Configuration, [switch]$UseScanWorker, $ReadApproval)

            [DomainAssessmentFixture]::ReplacementUsed = $true
            $PSBoundParameters['Configuration'] = [DomainAssessmentFixture]::ReplacementProfile
            & $script:DomainFixtureFactory @PSBoundParameters
        }
    }
}

function Get-ADAnalyzerDirectoryCommand([string]$Name) {
    [DomainAssessmentFixture]::Attempts.Enqueue('UnexpectedProvider:' + $Name)
    throw 'The Domain fixture refused a provider other than its explicitly substituted I/O leaves.'
}

function Assert-DomainProviderEnvelope($Request, [pscredential]$Credential) {
    if ($Request.DirectoryAuthority -cne 'directory-fixture' -or
        $Request.SourceId -cne 'domain-fixture-source' -or
        $Request.Server -cne 'dc.domain.fixture.invalid' -or
        $Request.ReaderViewId -cne 'domain-fixture-view' -or
        $Request.ReaderIdentity -cne 'reader@domain.fixture.invalid' -or
        $Credential.UserName -cne 'reader@domain.fixture.invalid') {
        [DomainAssessmentFixture]::Attempts.Enqueue('InvalidEnvelope')
        throw 'The synthetic provider did not receive the approved directory or reader.'
    }
    [DomainAssessmentFixture]::ProviderRunspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    [DomainAssessmentFixture]::ProviderRunspaces.Enqueue([DomainAssessmentFixture]::ProviderRunspace)
}

function Read-ADAnalyzerDirectoryIdentity {
    param($Request, [pscredential]$Credential)

    [DomainAssessmentFixture]::Attempts.Enqueue('Identity')
    Assert-DomainProviderEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainDirectoryIdentity' -or
        ($Request.Properties -join '|') -cne 'dnsHostName|defaultNamingContext' -or $null -ne $Request.ContinuationToken) {
        [DomainAssessmentFixture]::Attempts.Enqueue('InvalidIdentity')
        throw 'The synthetic provider received an unexpected identity request.'
    }
    if ([DomainAssessmentFixture]::Scenario -ceq 'UnqualifiedLegacyTransport') {
        return & $script:DomainFixtureNormalIdentity -Request $Request -Credential $Credential
    }
    if ([DomainAssessmentFixture]::Scenario -ceq 'MixedReportNoIdentity') {
        return [ADAnalyzer.Assessment.DirectoryIdentity]::new($null,$null,$false)
    }
    $server = if ([DomainAssessmentFixture]::Scenario -ceq 'WrongDirectory') {
        'different.domain.fixture.invalid'
    }
    else {
        'dc.domain.fixture.invalid'
    }
    [ADAnalyzer.Assessment.DirectoryIdentity]::new($server, 'DC=domain,DC=fixture,DC=invalid', $true)
}

function Read-MembershipPage {
    param($Request, [pscredential]$Credential, [string]$Family)

    Assert-DomainProviderEnvelope $Request $Credential
    $scenario = [DomainAssessmentFixture]::Scenario
    $users = $Family -ceq 'Users'
    $operation = 'ReadDomainGroupPage'
    $filter = '(&(objectClass=group)(objectCategory=group))'
    $properties = 'objectGUID|objectClass|objectCategory|distinguishedName|objectSid|memberOf'
    if ($users) {
        $operation = 'ReadDomainUserPage'
        $filter = '(&(objectClass=user)(objectCategory=person))'
        $properties = 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName|objectSid|primaryGroupID|memberOf'
    }
    $next = $null -ne $Request.ContinuationToken
    $marker = if ($next) { 'next' } else { 'initial' }
    [DomainAssessmentFixture]::Attempts.Enqueue($Family + ':' + $marker)
    if ($Request.Operation -cne $operation -or $Request.PageSize -ne 2 -or
        $Request.ScopeId -cne 'domain-fixture-scope' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or
        $Request.PopulationFilter -cne $filter -or ($Request.Properties -join '|') -cne $properties -or
        ($next -and $Request.ContinuationToken -cne ($Family + '-next'))) {
        throw 'The membership request exceeded its authorized projection or continuation.'
    }
    $continuation = if ($next) { $null } else { $Family + '-next' }
    $when = [datetimeoffset]'2030-01-02T10:00:04Z'
    $target = [guid]'00000000-0000-0000-0000-000000000512'
    $via = [guid]'00000000-0000-0000-0000-000000000514'
    $cycle = [guid]'00000000-0000-0000-0000-000000000515'
    $ordinals = if ($next) { 3, 4 } else { 1, 2 }
    $rows = foreach ($number in $ordinals) {
        $parents = [guid[]]@()
        if ($users) {
            $id = [guid]("00000000-0000-0000-0000-00000000100$number")
            $sid = "S-1-5-21-1-2-3-100$number"
            $complete = $true
            $primary = if ($number -eq 1) { 512 } else { 513 }
            $control = if ($number -eq 3) { 514 } else { 512 }
            if ($number -eq 2) {
                $parents = [guid[]]@($via, $target)
                $complete = $scenario -cne 'MembershipDenied'
            }
            elseif ($number -eq 3) {
                $parents = [guid[]]@($via)
            }
            elseif ($number -eq 4) {
                switch ($scenario) {
                    'MembershipDenied' {
                        $complete = $false
                    }
                    'MembershipUnresolved' {
                        $parents = [guid[]]@('00000000-0000-0000-0000-000000000999')
                    }
                    'MembershipForeign' {
                        $sid = 'S-1-5-21-1-2-9-1004'
                        $primary = 512
                    }
                    'MembershipOversize' {
                        $parents = [guid[]](@($via) * 33)
                    }
                    'MembershipOriginal' {
                        $parents = [guid[]]@($target)
                    }
                }
            }
            if ($number -eq 4 -and $scenario -ceq 'MembershipReplay') {
                $links = [DomainAssessmentFixture]::EarlierLinks
            }
            elseif ($number -eq 4 -and $scenario -ceq 'MembershipWrongSubject') {
                $wrong = [guid]'00000000-0000-0000-0000-000000001003'
                $links = $Request.CaptureMembershipLinks($wrong, $sid, [guid[]]@($target), $true)
            }
            else {
                $links = $Request.CaptureMembershipLinks($id, $sid, $parents, $complete)
            }
            if ($number -eq 4 -and $scenario -ceq 'MembershipOriginal') {
                [DomainAssessmentFixture]::EarlierLinks = $links
                $excess = $null
                try {
                    $null = $Request.CaptureMembershipLinks($id, $sid, $parents, $complete)
                }
                catch {
                    $excess = $_.Exception.GetBaseException()
                }
                if ($excess -isnot [InvalidOperationException]) {
                    throw 'The provider issued more membership receipts than its approved page size.'
                }
            }
            [ADAnalyzer.Assessment.UserRecord]::new(
                $id, "CN=User$number,OU=People,DC=domain,DC=fixture,DC=invalid",
                [string[]]@('top', 'person', 'user'), 'Person', $control, $null, $links, $primary
            )
        }
        else {
            $rid = 511 + $number
            $id = [guid]("00000000-0000-0000-0000-000000000$rid")
            if ($number -eq 3) {
                $parents = [guid[]]@($cycle, $target)
            }
            elseif ($number -eq 4) {
                $parents = [guid[]]@($via)
            }
            $complete = -not ($scenario -ceq 'MembershipNestedDenied' -and $number -eq 2)
            $links = $Request.CaptureMembershipLinks($id, "S-1-5-21-1-2-3-$rid", $parents, $complete)
            [ADAnalyzer.Assessment.GroupRecord]::new(
                $id, "CN=Group$number,OU=Groups,DC=domain,DC=fixture,DC=invalid",
                [string[]]@('top', 'group'), 'Group', $links
            )
        }
        [array]::Clear($parents, 0, $parents.Length)
    }
    if ($users) {
        return $Request.CaptureDomainPage($rows, $next, $true, $when, $continuation)
    }
    $Request.CaptureGroupPage($rows, $next, $true, $when, $continuation)
}

function Read-ADAnalyzerDomainPopulation {
    param($Request, [switch]$Direct)

    $family = $Request.Family
    [DomainAssessmentFixture]::Attempts.Enqueue("Proof/$family")
    $runspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    [DomainAssessmentFixture]::ProviderRunspaces.Enqueue($runspace)
    $mode = [DomainAssessmentFixture]::Scenario
    if ($script:DomainFixtureWorker -eq [bool]$Direct -or -not $mode.StartsWith('Mixed', [StringComparison]::Ordinal) -or
        $args.Count -or $Request.CollectionId -eq [guid]::Empty -or $Request.ProfileId -cne 'domain-fixture/v1' -or
        $Request.SourceId -cne 'domain-fixture-source' -or $Request.AuthorityId -cne 'inventory-fixture' -or
        $Request.NamingContext -cne 'DC=domain,DC=fixture,DC=invalid' -or
        $Request.ScopeId -cne 'domain-fixture-scope' -or $Request.ReaderViewId -cne 'domain-fixture-view' -or
        ($family -cnotin 'User', 'Computer' -and ($family -cne 'Group' -or
            -not $mode.StartsWith('MixedGroups', [StringComparison]::Ordinal)))) {
        throw 'Unexpected population request.'
    }
    # The inventory authority receives neither the credential nor the page replies.
    if ([DomainAssessmentFixture]::MixedCollectionId -eq [guid]::Empty) {
        [DomainAssessmentFixture]::MixedCollectionId = $Request.CollectionId
    }
    elseif ($Request.CollectionId -ne [DomainAssessmentFixture]::MixedCollectionId) { throw 'Mixed collection IDs.' }
    if ($mode -cin 'MixedUnbound', 'MixedUnboundDrift') { return $null }
    if ($family -ceq 'User') {
        $count = if ($mode -ceq 'MixedBoundary') { 257 } elseif ($mode -ceq 'MixedEvaluation') { 641 } else { 2 }
        if ($mode -ceq 'MixedReportMany') { $count = 7 }
        $subjects = @(foreach ($n in 1..$count) { '10000000-0000-4000-8000-' + $n.ToString('d12') })
    }
    elseif ($family -ceq 'Group') {
        $subjects = @('30000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000002')
    }
    else {
        if ($mode -ceq 'MixedStale') {
            $old = [DomainAssessmentFixture]::MixedReceipt
            [DomainAssessmentFixture]::MixedReceipt = $null
            return $old
        }
        if ($mode -cin 'MixedNoProof', 'MixedNoProofDrift', 'MixedNoProofOther', 'MixedNoProofOutsidePeer') { return $null }
        $subjects = @('20000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000002')
        if ($mode -ceq 'MixedEmpty') { $subjects = @() }
    }
    $now = [datetimeoffset]::UtcNow
    if ($mode.StartsWith('MixedGroups', [StringComparison]::Ordinal)) { $now = [DomainAssessmentFixture]::GroupAnchor }
    $reference = @{
        CollectionId = $Request.CollectionId
        ProfileId = 'domain-fixture/v1'
        ScopeId = 'domain-fixture-scope'
        ReaderViewId = 'domain-fixture-view'
        Family = $family
        AuthorityId = 'inventory-fixture'
        SourceId = 'domain-fixture-source'
        CohortId = 'cohort-one'
        ValidFrom = $now.AddMinutes(-1)
        ValidUntil = $now.AddMinutes(5)
        SubjectIds = [string[]]$subjects
    }
    if ($mode.StartsWith('MixedCheckpoint', [StringComparison]::Ordinal)) {
        # Each attempt issues its own inventory. Cover the earlier User observation after restart.
        $reference.ValidFrom = $now.AddMinutes(-10)
        if ($mode -ceq 'MixedCheckpointEarlier') { $reference.ValidFrom = $now.AddHours(-2) }
        if ($mode -ceq 'MixedCheckpointStale') { $reference.CohortId = 'other-cohort' }
        if ($mode -ceq 'MixedCheckpointExpiredTail' -and $family -ceq 'Computer') {
            $script:CheckpointUntil = $now.AddSeconds(5)
            $reference.ValidUntil = $script:CheckpointUntil
        }
    }
    if ($family -ceq 'Computer' -and $mode -ceq 'MixedForeign') { $reference.AuthorityId = 'other-authority' }
    if ($family -ceq 'Computer' -and $mode -cin 'MixedCross', 'MixedCrossDrift', 'MixedCrossOther', 'MixedCrossOutside', 'MixedCrossInside') {
        $reference.CohortId = 'cohort-two'
    }
    # Both references are current. Only one family's interval includes an hour-old observation.
    if (($mode -ceq 'MixedCrossOutside' -and $family -ceq 'User') -or
        ($mode -ceq 'MixedCrossInside' -and $family -ceq 'Computer')) {
        $reference.ValidFrom = $now.AddHours(-2)
    }
    $proof = $Request.Seal($reference)
    if ($mode -ceq 'MixedFull' -and $family -ceq 'Computer') { [DomainAssessmentFixture]::MixedReceipt = $proof }
    if ($subjects.Count) { $reference.SubjectIds[0] = 'changed-after-seal' }
    $proof
}

if ($script:DomainFixtureWorker -and [DomainAssessmentFixture]::Scenario.StartsWith('Mixed', [StringComparison]::Ordinal)) {
    foreach ($forbidden in 'Open-ADAnalyzerPopulationSession', 'Invoke-ADAnalyzerAuthorizedDirectoryRead',
        'Get-ADRootDSE', 'Get-ADUser', 'Get-ADComputer', 'Get-ADObject', 'Get-ADGroup') {
        Set-Item -LiteralPath "Function:$forbidden" -Value {
            [DomainAssessmentFixture]::Attempts.Enqueue("UnexpectedProvider:$($MyInvocation.MyCommand.Name)")
            throw 'Unexpected provider in the mixed worker.'
        }
    }
}

function Read-MixedFixturePage($Request, [pscredential]$Credential, [switch]$Direct) {
    Assert-DomainProviderEnvelope $Request $Credential
    $mode = [DomainAssessmentFixture]::Scenario
    $computer = $Request.Operation -ceq 'ReadDomainComputerPage'
    $family = if ($computer) { 'Computers' } else { 'Users' }
    $filter = if ($computer) { '(&(objectClass=computer)(objectCategory=computer))' }
        else { '(&(objectClass=user)(objectCategory=person))' }
    $cursor = $Request.ContinuationToken
    [DomainAssessmentFixture]::Attempts.Enqueue("$family/$cursor")
    if ($script:DomainFixtureWorker -eq [bool]$Direct -or $Request.Operation -cnotin 'ReadDomainUserPage', 'ReadDomainComputerPage' -or
        $Request.SearchScope -cne 'Subtree' -or $Request.ScopeId -cne 'domain-fixture-scope' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or $Request.PopulationFilter -cne $filter -or
        $Request.PageSize -ne [DomainAssessmentFixture]::ExpectedPageSize -or
        ($Request.Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName') {
        throw 'Unexpected mixed worker page request.'
    }

    # Data replies are generated without access to an expected subject list or check keys.
    if ($mode -ceq 'MixedLeadingEmpty' -and -not $computer -and $null -eq $cursor) {
        return $Request.CaptureDomainPage(@(), $false, $true, [datetimeoffset]::UtcNow, 'start',
            'domain-fixture-source', 'cohort-one')
    }
    $offset = switch -CaseSensitive ($cursor) {
        'start' { 0 }
        'tail' { 1 }
        'next127' { 127 }
        'next254' { 254 }
        default {
            if ($mode -ceq 'MixedEvaluation' -and -not $computer -and $cursor -cmatch '^next([1-9][0-9]{0,2})$' -and
                [int]$Matches[1] -le 640 -and ([int]$Matches[1] % 2) -eq 0) { [int]$Matches[1] }
            elseif ($null -ne $cursor) { throw 'Unexpected mixed worker cursor.' }
            else { 0 }
        }
    }
    $limit = 2
    $size = 1
    if ($mode -ceq 'MixedBoundary') {
        if (-not $computer) { $limit = 257 }
        $size = 127
    }
    elseif ($mode -ceq 'MixedEvaluation') {
        if (-not $computer) { $limit = 641 }
        $size = 2
    }
    elseif ($mode -ceq 'MixedFull' -or ($mode -ceq 'MixedTailDenialControl' -and -not $computer)) { $size = 2 }
    elseif ($mode.StartsWith('MixedCheckpoint', [StringComparison]::Ordinal)) {
        $split = $mode -cin 'MixedCheckpointSplit','MixedCheckpointTailDenied','MixedCheckpointExpiredTail',
            'MixedCheckpointCutTail','MixedCheckpointStaleTail','MixedCheckpointRepeatedTail'
        if (($null -ne $cursor -and (-not $split -or $cursor -cne 'tail')) -or $mode -ceq 'MixedCheckpointStale' -or
            $computer -eq ($mode -cin 'MixedCheckpointStart', 'MixedCheckpointRefuseUsers')) { throw 'Unapproved checkpoint acquisition.' }
        if (-not [DomainAssessmentFixture]::ReleasePage.IsSet -and
            ($mode -cne 'MixedCheckpointCutTail' -or $cursor -ceq 'tail')) {
            [DomainAssessmentFixture]::PageHeld.Set()
            $null = [DomainAssessmentFixture]::ReleasePage.Wait([timespan]::FromSeconds(100))
            throw 'The mixed checkpoint callback watchdog expired or was released early.'
        }
        if ($mode -ceq 'MixedCheckpointRefuseUsers') { return $Request.RefuseDomainPage($true) }
        if ($computer -and $mode -ceq 'MixedCheckpointDenied') { return $Request.RefuseDomainPage($true) }
        if (-not $split) { $size = 2 }
    }
    elseif ($mode -ceq 'MixedReportMany') {
        $size = 7
        if (-not $computer) { $limit = 7 }
    }
    if ($computer -and $offset -eq 1) {
        if ($mode -cin 'MixedDenied','MixedTailDenialControl','MixedCheckpointTailDenied') {
            return $Request.RefuseDomainPage($true)
        }
        if ($mode -ceq 'MixedCheckpointStaleTail') {
            # Same family, cursor, authority, reader and cohort. Only the issuing request can own this page.
            $prior = [DomainAssessmentFixture]::PriorTail
            [DomainAssessmentFixture]::PriorTail = $null
            if ($null -eq $prior -or -not $prior.Terminal -or
                [DomainAssessmentFixture]::PriorCollection -eq [DomainAssessmentFixture]::MixedCollectionId -or
                [DomainAssessmentFixture]::PriorWorker -eq [DomainAssessmentFixture]::ProviderRunspace) {
                throw 'Missing independently issued second page.'
            }
            return $prior
        }
        if ($mode -ceq 'MixedCheckpointRepeatedTail') {
            return $Request.CaptureDomainPage(@(), $false, $true, [datetimeoffset]::UtcNow, 'tail',
                'domain-fixture-source', 'cohort-one')
        }
        if ($mode -ceq 'MixedReplay') {
            $replay = $script:MixedFirstPage
            $script:MixedFirstPage = $null
            return $replay
        }
    }
    if ($mode -ceq 'MixedEmpty' -and $computer) { $limit = 0 }
    if ($mode -ceq 'MixedCheckpointOmitted' -and $computer) { $offset = 1 }
    $end = [Math]::Min($offset + $size, $limit)
    $rows = @(
        for ($n = $offset + 1; $n -le $end; $n++) {
            if ($computer) {
                $suffix = if ($n -eq 2 -and $mode -cin 'MixedSwap', 'MixedBoth') { 3 } else { $n }
                if ($mode -cin 'MixedDispute', 'MixedHiddenFirst', 'MixedHiddenLast', 'MixedHiddenBoth') { $suffix = 1 }
                $guid = [guid]('20000000-0000-4000-8000-{0:d12}' -f $suffix)
                if ($mode -ceq 'MixedReportConflict' -and $n -eq 1) {
                    $guid = [guid]'10000000-0000-4000-8000-000000000001'
                }
                $classes = [string[]]@('top', 'person', 'organizationalPerson', 'user', 'computer')
                $uac = if ($n -eq 1 -and $mode -cne 'MixedCheckpointChanged') { 0x1002 } else { 0x1000 }
                [ADAnalyzer.Assessment.UserRecord]::new(
                    $guid, "CN=C$suffix,OU=Computers,DC=domain,DC=fixture,DC=invalid", $classes, 'Computer', $uac)
            }
            else {
                $guid = [guid]('10000000-0000-4000-8000-{0:d12}' -f $n)
                $uac = if ($n -eq 1) { 0x10200 } elseif ($n -eq 2 -and
                    $mode -cin 'MixedGap', 'MixedBoth', 'MixedGroupsControlMissing', 'MixedGroupsOmitMissing',
                        'MixedGroupsSubstituteMissing') { $null } else { 0x200 }
                if ($mode -ceq 'MixedInvalidControl' -and $n -eq 2) { $uac = '512' }
                if ($mode -ceq 'MixedReportMany') {
                    $uac = if ($n -eq 1) { 0x10220 } else { 0x10200 }
                }
                $dn = if ($mode -ceq "MixedName$n") { [DomainAssessmentFixture]::CandidateUserName }
                    else { "CN=U$n,OU=People,DC=domain,DC=fixture,DC=invalid" }
                [ADAnalyzer.Assessment.UserRecord]::new(
                    $guid, $dn, [string[]]@('top', 'person', 'user'), 'Person', $uac)
            }
        }
    )
    $next = if ($end -lt $limit) { if ($end -eq 1) { 'tail' } else { "next$end" } }
    # Visibility is independent of expected membership. X is visible even before it replaces C2.
    $visible = @('20000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000002',
        '20000000-0000-4000-8000-000000000003')
    if ($mode -ceq 'MixedReportConflict') { $visible += '10000000-0000-4000-8000-000000000001' }
    if ($computer) {
        foreach ($row in $rows) {
            if ($row.ObjectGuid.ToString('D') -cnotin $visible) { throw 'Computer is not visible.' }
        }
    }
    $at = [datetimeoffset]::UtcNow
    if ($mode.StartsWith('MixedGroups', [StringComparison]::Ordinal)) { $at = [DomainAssessmentFixture]::GroupAnchor }
    if ($computer -and $mode -ceq 'MixedCheckpointEarlier') { $at = $at.AddHours(-1) }
    if ($computer -and $mode -ceq 'MixedCheckpointStaleTail' -and $offset -eq 0) {
        # Keep both page instants equal so time ordering cannot reject the old reply instead.
        $at = [DomainAssessmentFixture]::PriorTail.ObservedAt
    }
    if ($computer -and $offset -and $mode -ceq 'MixedEarlier') { $at = $at.AddSeconds(-15) }
    $cohort = if ($computer -and $offset -and $mode -ceq 'MixedDrift') { 'cohort-two' } else { 'cohort-one' }
    if ($computer) {
        # MixedCrossOther reports the User cohort on a Computer page, even on its first reply.
        if ($mode -cin 'MixedCross', 'MixedCrossOutside', 'MixedCrossInside', 'MixedNoProofOther') { $cohort = 'cohort-two' }
        if ($offset -and $mode -cin 'MixedNoProofDrift', 'MixedUnboundDrift') { $cohort = 'cohort-two' }
        if ($mode -ceq 'MixedCrossDrift' -and -not $offset) { $cohort = 'cohort-two' }
        if (-not $offset -and $mode -cin 'MixedCrossOutside', 'MixedCrossInside', 'MixedNoProofOutsidePeer') {
            $at = $at.AddHours(-1)
        }
    }
    $source = 'domain-fixture-source'
    $verified = $true
    if (-not $computer -and -not $offset -and $mode -ceq 'MixedReportHiddenUser') { $verified = $false }
    if ($computer -and $mode -ceq 'MixedHiddenBoth') { $verified = $false }
    if ($computer -and -not $offset -and $mode -ceq 'MixedHiddenFirst') { $verified = $false }
    if ($computer -and $offset) {
        if ($mode -cin 'MixedInvisible', 'MixedHiddenLast') { $verified = $false }
        if ($mode -ceq 'MixedWrongSource') { $source = 'other-fixture-source' }
        if ($mode -ceq 'MixedFuture') { $at = $at.AddSeconds(30) }
    }
    $probe = $mode -ceq 'MixedShort' -and -not $computer -and $offset -eq 0
    # Pass the actual typed input array so conversion at the PowerShell boundary cannot hide aliasing.
    if ($probe) { $rows = [ADAnalyzer.Assessment.UserRecord[]]$rows }
    $page = $Request.CaptureDomainPage($rows, $end -eq $limit, $verified, $at, $next, $source, $cohort)
    if ($probe) {
        $rows[0] = $null
        if ($page.Rows[0].UserAccountControl -ne 0x10200) { throw 'The captured page retained the input array.' }
        # Same GUID, DN and class. Only the never-expires bit changes, after capture and before return.
        $replacement = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'10000000-0000-4000-8000-000000000001', 'CN=U1,OU=People,DC=domain,DC=fixture,DC=invalid',
            [string[]]@('top', 'person', 'user'), 'Person', 0x200)
        [DomainAssessmentFixture]::TryReplaceCapturedRow($page.Rows, $replacement)
        [DomainAssessmentFixture]::CapturedControl = $page.Rows[0].UserAccountControl
    }
    if ($mode -ceq 'MixedCheckpointExpiredTail' -and $computer) {
        # The page was observed before expiry but returns after it. Never send its continuation.
        if ($at -ge $script:CheckpointUntil -or $next -cne 'tail') { throw 'Missing approved first Computer page.' }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while ([datetimeoffset]::UtcNow -lt $script:CheckpointUntil) {
            if ($watch.Elapsed.TotalSeconds -gt 8) { throw 'Clock did not reach the approval cutoff.' }
            [Threading.Thread]::Sleep(10)
        }
        [DomainAssessmentFixture]::ReturnedAfterExpiry = $true
    }
    if ($mode -ceq 'MixedCheckpointSplit' -and $computer -and $cursor -ceq 'tail') {
        [DomainAssessmentFixture]::PriorTail = $page
        [DomainAssessmentFixture]::PriorCollection = [DomainAssessmentFixture]::MixedCollectionId
        [DomainAssessmentFixture]::PriorWorker = [DomainAssessmentFixture]::ProviderRunspace
    }
    if ($mode -ceq 'MixedReplay' -and $computer) { $script:MixedFirstPage = $page }
    $page
}

function Read-ADAnalyzerUserPage {
    param($Request, [pscredential]$Credential)

    if ([DomainAssessmentFixture]::Scenario.StartsWith('Mixed', [StringComparison]::Ordinal)) {
        return Read-MixedFixturePage $Request $Credential
    }

    if ([DomainAssessmentFixture]::Scenario.StartsWith('Membership', [StringComparison]::Ordinal)) {
        return Read-MembershipPage $Request $Credential 'Users'
    }
    if ([DomainAssessmentFixture]::Scenario.StartsWith('Families', [StringComparison]::Ordinal)) {
        return Read-DomainFamilyFixture $Request $Credential
    }
    $token = $Request.ContinuationToken
    if ($null -eq $token) {
        [DomainAssessmentFixture]::Attempts.Enqueue('Page:initial')
    }
    else {
        [DomainAssessmentFixture]::Attempts.Enqueue('Page:' + $token)
    }
    Assert-DomainProviderEnvelope $Request $Credential
    $scenario = [DomainAssessmentFixture]::Scenario
    $automatic = $scenario.StartsWith('Dynamic', [StringComparison]::Ordinal)
    $configured = $scenario.StartsWith('Configured', [StringComparison]::Ordinal)
    $projection = 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
    if ($configured) {
        $projection += '|pwdLastSet'
    }
    if ($Request.Operation -cne 'ReadDomainUserPage' -or $Request.ScopeId -cne 'domain-fixture-scope' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.PopulationFilter -cne '(&(objectClass=user)(objectCategory=person))' -or
        ($Request.Properties -join '|') -cne $projection -or
        $Request.PageSize -ne [DomainAssessmentFixture]::ExpectedPageSize -or
        (-not $automatic -and $null -ne $token -and $token -cne 'fixture-page-two')) {
        [DomainAssessmentFixture]::Attempts.Enqueue('InvalidPage')
        throw 'The synthetic provider received an unapproved Domain page request.'
    }

    $observedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    $classes = [string[]]@('top', 'person', 'organizationalPerson', 'user')
    if ($configured) {
        $first = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'7625a91e-510d-4083-813b-210dfa6eda0c', 'CN=First,OU=Nested,DC=domain,DC=fixture,DC=invalid',
            $classes, 'person', 65536, 0
        )
        if ($null -eq $token -and $Request.PageSize -eq 1) {
            return $Request.CaptureDomainPage(@($first), $false, $true, $observedAt, 'fixture-page-two')
        }
        $lastSet = 0
        if ($scenario -ceq 'ConfiguredMissing') {
            $lastSet = $null
        }
        elseif ($scenario -ceq 'ConfiguredInvalid') {
            $lastSet = 'invalid'
        }
        $second = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77', 'CN=Second,CN=Users,DC=domain,DC=fixture,DC=invalid',
            $classes, 'person', 512, $lastSet
        )
        if ($Request.PageSize -eq 2) {
            return $Request.CaptureDomainPage(@($first, $second), $true, $true, $observedAt, $null)
        }
        return $Request.CaptureDomainPage(@($second), $true, $true, $observedAt, $null)
    }
    if ($automatic) {
        $number = [DomainAssessmentFixture]::Attempts.Count - 1
        $expected = if ($number -gt 1) { 'cursor-' + ($number - 1) }
        if ($number -gt 1025 -or $token -cne $expected) {
            throw 'Unexpected continuation or extra read in the automatic paging fixture.'
        }
        $next = 'cursor-' + $number
        if ($scenario -ceq 'DynamicHeld') {
            [DomainAssessmentFixture]::PageHeld.Set()
            if (-not [DomainAssessmentFixture]::ReleasePage.Wait([timespan]::FromSeconds(20))) {
                throw 'The held automatic page was never released.'
            }
        }
        if ($scenario -ceq 'DynamicStall' -or ($number -eq 2 -and $scenario -ceq 'DynamicSparse')) {
            if ($number -gt 32) {
                throw 'An empty provider was queried past the progress guard.'
            }
            return $Request.CaptureDomainPage(@(), $false, $true, $observedAt, $next)
        }
        if ($scenario -ceq 'DynamicLongName') {
            $dn = 'CN=Long,' + ('OU=x,' * 1024) + 'DC=domain,DC=fixture,DC=invalid'
            $oversized = [ADAnalyzer.Assessment.UserRecord]::new(
                [guid]'65ac5dcb-60ba-4baf-9484-2be115132587', $dn, $classes, 'Person', 512
            )
            return $Request.CaptureDomainPage(@($oversized), $true, $true, $observedAt, $null)
        }
        if ($scenario -ceq 'DynamicCharge' -and $number -eq 2) {
            # Share one string in the fixture so the logical input crosses the limit without a large allocation.
            $text = 'x' * 2097152
            $wide = [ADAnalyzer.Assessment.UserRecord]::new(
                [guid]'d33ec322-1159-4030-afec-4a21fa79977e', 'CN=Wide,DC=domain,DC=fixture,DC=invalid',
                [string[]]@('top', 'person', 'user', $text), 'Person', 512
            )
            return $Request.CaptureDomainPage((@($wide) * 128), $true, $true, $observedAt, $null)
        }
        $id = [guid]('00000001-0000-4000-8000-{0:x12}' -f $number)
        $row = [ADAnalyzer.Assessment.UserRecord]::new(
            $id, "CN=Row$number,DC=domain,DC=fixture,DC=invalid", $classes, 'Person', 512
        )
        if ($number -eq 1025) {
            return $Request.CaptureDomainPage(@($row), $true, $true, $observedAt, $null)
        }
        return $Request.CaptureDomainPage(@($row), $false, $true, $observedAt, $next)
    }
    $first = [ADAnalyzer.Assessment.UserRecord]::new(
        [guid]'7625a91e-510d-4083-813b-210dfa6eda0c', 'CN=First,OU=Nested,DC=domain,DC=fixture,DC=invalid',
        $classes, 'person', 0x10200
    )
    $secondControl = if ($scenario -ceq 'CatalogDisabledUser') { 0x222 } else { 0x220 }
    if ($scenario -ceq 'MissingAttribute' -or $scenario -ceq 'MissingAttributeWide') {
        $secondControl = $null
    }
    $secondGuid = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    if ($scenario -ceq 'LegacyDuplicateIdentity') {
        $secondGuid = $first.ObjectGuid
    }
    $second = [ADAnalyzer.Assessment.UserRecord]::new(
        $secondGuid, 'CN=Second,CN=Users,DC=domain,DC=fixture,DC=invalid',
        $classes, 'person', $secondControl
    )
    if ($scenario -ceq 'OnePage' -or $scenario -ceq 'MissingAttributeWide') {
        return $Request.CaptureDomainPage(@($first, $second), $true, $true, $observedAt, $null)
    }
    if ($scenario -ceq 'Oversized') {
        $reply = $Request.CaptureDomainPage(@($first, $second), $false, $true, $observedAt, 'fixture-page-two')
        if ($reply.Rows.Count -ne 0) {
            throw 'An oversized Domain reply retained rows before the collector received it.'
        }
        return $reply
    }
    if ($scenario -ceq 'UnboundPage') {
        return [ADAnalyzer.Assessment.UserPage]::new(@($first), $true, $true, $true, $observedAt)
    }
    if ($scenario -ceq 'EmptyTerminal') {
        return $Request.CaptureDomainPage($null, $true, $true, $observedAt, $null)
    }
    if ($scenario -ceq 'WrongKind') {
        $wrongKind = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77', 'CN=Second,CN=Users,DC=domain,DC=fixture,DC=invalid',
            [string[]]@('top', 'person', 'contact'), 'person', 0x220
        )
        return $Request.CaptureDomainPage(@($wrongKind), $true, $true, $observedAt, $null)
    }
    if ($null -eq $token) {
        $readerViewVerified = $scenario -cne 'FirstReaderUnverified'
        return $Request.CaptureDomainPage(@($first), $false, $readerViewVerified, $observedAt, 'fixture-page-two')
    }
    if ($scenario -ceq 'DeniedPage') {
        return $Request.RefuseDomainPage($true)
    }
    if ($scenario -ceq 'RepeatedToken') {
        return $Request.CaptureDomainPage(@($second), $false, $true, $observedAt, 'fixture-page-two')
    }
    if ($scenario -ceq 'MalformedContinuation') {
        $reply = $Request.CaptureDomainPage(@($second), $false, $true, $observedAt, ('x' * 4097))
        if ($reply.Rows.Count -ne 0) {
            throw 'A reply with an oversized continuation retained unsupported rows.'
        }
        return $reply
    }
    $readerViewVerified = $scenario -cne 'LastReaderUnverified'
    $Request.CaptureDomainPage(@($second), $true, $readerViewVerified, $observedAt, $null)
}

function Read-DomainFamilyFixture {
    param($Request, [pscredential]$Credential)

    Assert-DomainProviderEnvelope $Request $Credential
    $computer = $Request.Operation -ceq 'ReadDomainComputerPage'
    $filter = '(&(objectClass=user)(objectCategory=person))'
    $family = 'Users'
    if ($computer) {
        $filter = '(&(objectClass=computer)(objectCategory=computer))'
        $family = 'Computers'
    }
    if ($Request.Operation -cnotin 'ReadDomainUserPage', 'ReadDomainComputerPage' -or
        $Request.ScopeId -cne 'domain-fixture-scope' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or
        $Request.PopulationFilter -cne $filter -or $null -ne $Request.ContinuationToken -or
        $Request.PageSize -ne 2 -or
        ($Request.Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName') {
        [DomainAssessmentFixture]::Attempts.Enqueue('InvalidFamilyPage')
        throw 'The synthetic provider received an unapproved object family request.'
    }
    [DomainAssessmentFixture]::Attempts.Enqueue($family)
    $scenario = [DomainAssessmentFixture]::Scenario
    if ($scenario -ceq 'FamiliesHeldPage') {
        return & $script:DomainFixtureNormalPage -Request $Request -Credential $Credential
    }
    $observedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    $user = [ADAnalyzer.Assessment.UserRecord]::new(
        [guid]'7625a91e-510d-4083-813b-210dfa6eda0c', 'CN=User,OU=People,DC=domain,DC=fixture,DC=invalid',
        [string[]]@('top', 'person', 'user'), 'Person', 0x10200
    )
    if (-not $computer) {
        if ($scenario -ceq 'FamiliesDeniedUsers') {
            return $Request.RefuseDomainPage($true)
        }
        if ($scenario -ceq 'FamiliesUserGroup') {
            $conflict = [ADAnalyzer.Assessment.UserRecord]::new(
                $user.ObjectGuid, $user.DistinguishedName, [string[]]@('user', 'Group'), 'Person', 512
            )
            return $Request.CaptureDomainPage(@($conflict), $true, $true, $observedAt, $null)
        }
        if ($scenario -ceq 'FamiliesPageBudget') {
            return $Request.CaptureDomainPage(@($user), $false, $true, $observedAt, 'unread-unused-page')
        }
        return $Request.CaptureDomainPage(@($user), $true, $true, $observedAt, $null)
    }
    if ($scenario -ceq 'FamiliesWrongKind') {
        return $Request.CaptureDomainPage(@($user), $true, $true, $observedAt, $null)
    }
    $computerGuid = [guid]'25cad928-04c9-4382-bfd0-e146516a9574'
    if ($scenario -ceq 'FamiliesConflict') {
        $computerGuid = $user.ObjectGuid
    }
    $computerClasses = [string[]]@('top', 'person', 'organizationalPerson', 'user', 'computer')
    $disabled = [ADAnalyzer.Assessment.UserRecord]::new(
        $computerGuid, 'CN=Disabled,OU=Computers,DC=domain,DC=fixture,DC=invalid',
        $computerClasses, 'Computer', 0x1002
    )
    $enabledGuid = [guid]'2c2fdff8-c53b-47d6-ace2-a00773ddcffd'
    if ($scenario -ceq 'FamiliesDuplicateComputers') {
        $enabledGuid = $computerGuid
    }
    if ($scenario -ceq 'FamiliesComputerPolicy') {
        $computerClasses = [string[]]@('GROUPPOLICYCONTAINER', 'user', 'computer')
    }
    elseif ($scenario -ceq 'FamiliesLeafComputer') {
        $computerClasses = [string[]]@('computer')
    }
    $enabled = [ADAnalyzer.Assessment.UserRecord]::new(
        $enabledGuid, 'CN=Enabled,CN=Computers,DC=domain,DC=fixture,DC=invalid',
        $computerClasses, 'Computer', 0x1000
    )
    if ($scenario -ceq 'FamiliesCatalogComputerLimit') {
        return $Request.CaptureDomainPage(@($disabled, $enabled), $false, $true, $observedAt, 'more-computers')
    }
    $Request.CaptureDomainPage(@($disabled, $enabled), $true, $true, $observedAt, $null)
}

function Read-MixedGroupFixturePage($Request, [pscredential]$Credential, [switch]$Direct) {
    Assert-DomainProviderEnvelope $Request $Credential
    $mode = [DomainAssessmentFixture]::Scenario
    $cursor = $Request.ContinuationToken
    [DomainAssessmentFixture]::Attempts.Enqueue("Groups/$cursor")
    $narrow = $mode -cin 'MixedGroupsNarrow','MixedGroupsExpiryPage'
    $tail = $null -ne $cursor
    $trimmed = $mode -ceq 'MixedGroupsTwoApprovals' -or ($mode -ceq 'MixedGroupsExpiryPage' -and $tail)
    $fields = 'objectGUID|objectClass|objectCategory|distinguishedName'
    if ($trimmed) { $fields += '|managedBy' }
    elseif ($narrow) { $fields += '|objectSid|managedBy|member' }
    else { $fields += '|objectSid|managedBy|member|memberOf' }
    if (-not $mode.StartsWith('MixedGroups', [StringComparison]::Ordinal) -or $args.Count -or
        $script:DomainFixtureWorker -eq [bool]$Direct -or $Request.Operation -cne 'ReadDomainGroupPage' -or
        $Request.ScopeId -cne 'domain-fixture-scope' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or $Request.PageSize -ne 2 -or
        $Request.PopulationFilter -cne '(&(objectClass=group)(objectCategory=group))' -or
        ($Request.Properties -join '|') -cne $fields -or
        ($null -ne $cursor -and $cursor -cne 'tail')) {
        throw 'Unexpected assessed Group request.'
    }
    $replay = $mode -cin 'MixedGroupsReplay','MixedGroupsParentOwnerReplay'
    if ($tail -and $mode -cin 'MixedGroupsDenied','MixedGroupsParentOwnerDenied') { return $Request.RefuseGroupPage($true) }
    if ($tail -and $replay) { return [DomainAssessmentFixture]::GroupReceipt }

    $rows = @()
    if (-not $tail -or $mode -cnotin 'MixedGroupsOmit', 'MixedGroupsOmitMissing') {
        $n = if (-not $tail) { 1 }
            elseif ($mode -cin 'MixedGroupsSubstitute','MixedGroupsSubstituteMissing','MixedGroupsParentOwnerSubstitute') { 3 }
            else { 2 }
        $sid = "S-1-5-21-101-102-103-110$n"
        $facts = @{
            sid = $sid; groupSid = $sid
            managedBy = 'CN=U1,OU=People,DC=domain,DC=fixture,DC=invalid'
            managerId = '10000000-0000-4000-8000-000000000001'
            'members.count' = [long]1; 'memberOf.count' = 0; 'foreignSecurityPrincipalMembers.count' = 0
            membersComplete = $true; memberOfComplete = $true
        }
        if ($n -eq 2) {
            $facts.managedBy = $null
            $facts.managerId = $null
            $facts['members.count'] = [long]0
            if ($mode -ceq 'MixedGroupsIncomplete') {
                $facts.Remove('managedBy')
                $facts.Remove('managerId')
                $facts.membersComplete = $false
                $facts.memberOfComplete = $false
            }
        }
        $container = 'OU=Teams'
        if ($mode.StartsWith('MixedGroupsParentOwner', [StringComparison]::Ordinal)) {
            if (-not $tail) { $facts['memberOf.count'] = 1L }
            else {
                $facts['members.count'] = 0L
                $facts.managedBy = 'CN=U2,OU=People,DC=domain,DC=fixture,DC=invalid'
                $facts.managerId = '10000000-0000-4000-8000-000000000002'
            }
        }
        if ($mode -ceq 'MixedGroupsSelectors') {
            $facts.sid = 's-1-5-32-548'
            if ($tail) { $facts.groupSid = 'S-1-5-32-545' }
            else {
                $facts.groupSid = 'S-1-5-32-548'
                $container = 'CN=BUILTIN'
                $facts['foreignSecurityPrincipalMembers.count'] = 1
            }
        }
        if ($mode -ceq 'MixedGroupsOwnerCrossed' -and -not $tail) {
            # The admitted U1 DN and the U2 GUID identify different owners.
            $facts.managerId = '10000000-0000-4000-8000-000000000002'
        }
        if ($mode -ceq 'MixedGroupsOwnerAlias' -and $tail) {
            $facts.managedBy = 'CN=U2,OU=People,DC=domain,DC=fixture,DC=invalid'
            $facts.managerId = '10000000-0000-4000-8000-000000000001'
        }
        if ($mode -ceq 'MixedGroupsNestedParent') {
            $container = if ($tail) { 'OU=Te\,ams,OU=Teams' } else { 'CN=BUILTIN,OU=Teams' }
        }
        if ($mode -ceq 'MixedGroupsSharedSid' -or ($narrow -and -not $tail)) {
            $facts.sid = $facts.groupSid = if ($tail) { 's-1-5-32-548' } else { 'S-1-5-32-548' }
            if (-not $tail) { $facts['foreignSecurityPrincipalMembers.count'] = 1 }
        }
        if ($trimmed) { $facts = @{ managedBy = $facts.managedBy; managerId = $facts.managerId } }
        elseif ($narrow) {
            $facts.Remove('memberOf.count')
            $facts.Remove('memberOfComplete')
        }
        $rows = @([ADAnalyzer.Assessment.GroupRecord]::Observe(
            [guid]"30000000-0000-4000-8000-00000000000$n", "CN=G$n,$container,DC=domain,DC=fixture,DC=invalid",
            [string[]]@('top','group'), 'Group', $facts))
        $facts.Clear()
    }
    $next = if (-not $tail) { 'tail' }
    $page = $Request.CaptureGroupPage($rows, $tail, $true, [DomainAssessmentFixture]::GroupAnchor, $next,
        'domain-fixture-source', 'cohort-one')
    if (-not $tail -and $mode -ceq 'MixedGroupsExpiryPage') { [DomainAssessmentFixture]::CrossApprovalDeadline() }
    if (-not $tail -and $replay) { [DomainAssessmentFixture]::GroupReceipt = $page }
    $page
}

function Read-ADAnalyzerGroupPage {
    param($Request, [pscredential]$Credential)

    if ([DomainAssessmentFixture]::Scenario.StartsWith('MixedGroups', [StringComparison]::Ordinal)) {
        return Read-MixedGroupFixturePage $Request $Credential
    }

    if ([DomainAssessmentFixture]::Scenario.StartsWith('Membership', [StringComparison]::Ordinal)) {
        return Read-MembershipPage $Request $Credential 'Groups'
    }
    Assert-DomainProviderEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainGroupPage' -or
        $Request.ScopeId -cne 'domain-fixture-scope' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or $Request.PageSize -ne 2 -or
        $Request.PopulationFilter -cne '(&(objectClass=group)(objectCategory=group))' -or
        ($Request.Properties -join '|') -cne 'objectGUID|objectClass|objectCategory|distinguishedName') {
        throw 'The synthetic provider received an unapproved Group inventory request.'
    }
    $token = $Request.ContinuationToken
    if ($null -ne $token -and $token -cne 'groups-next') {
        throw 'Group inventory sent an unexpected continuation.'
    }
    $next = $null -ne $token
    [DomainAssessmentFixture]::Attempts.Enqueue($(if ($next) { 'Groups:next' } else { 'Groups:initial' }))
    $scenario = [DomainAssessmentFixture]::Scenario
    if ($scenario -ceq 'FamiliesGroupsHeld') {
        return & $script:DomainFixtureNormalGroupPage -Request $Request -Credential $Credential
    }
    if ($scenario -ceq 'FamiliesGroupsStale' -and $null -ne [DomainAssessmentFixture]::GroupReceipt) {
        return [DomainAssessmentFixture]::GroupReceipt
    }
    if ($scenario -ceq 'FamiliesGroupsDenied' -and $next) {
        return $Request.RefuseGroupPage($true)
    }
    $when = [datetimeoffset]'2030-01-02T10:00:05Z'
    if ($scenario -ceq 'FamiliesGroupsEmpty') {
        return $Request.CaptureGroupPage(@(), $true, $true, $when, $null)
    }

    $guid = [guid]'c129172e-e81b-4897-91ae-f7ca4df44b36'
    $dn = 'CN=First,OU=Groups,DC=domain,DC=fixture,DC=invalid'
    if ($scenario -ceq 'FamiliesBudgetWide' -and -not $next) {
        $dn = 'CN=First,' + ('OU=x,' * 720) + 'OU=Groups,DC=domain,DC=fixture,DC=invalid'
    }
    if ($next -and $scenario -cne 'FamiliesGroupsDuplicates') {
        $guid = [guid]'5a0d2ecd-ea26-4827-bb6f-0e19cef64500'
        $dn = 'CN=Second,CN=Users,DC=domain,DC=fixture,DC=invalid'
    }
    if ($scenario -ceq 'FamiliesGroupsCrossIdentity' -and -not $next) {
        $guid = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    }
    if ($scenario -ceq 'FamiliesGroupsWrongDomain') {
        $dn = 'CN=Outside,DC=child,DC=domain,DC=fixture,DC=invalid'
    }
    $classes = [string[]]@('top', 'group')
    if ($scenario -ceq 'FamiliesGroupsWrongClass') {
        $classes = [string[]]@('top', 'group', 'user')
    }
    elseif ($scenario -ceq 'FamiliesGroupsPolicyClass') {
        $classes = [string[]]@('top', 'group', 'GroupPolicyContainer')
    }
    elseif ($scenario -ceq 'FamiliesGroupsBlankClass') {
        $classes = [string[]]@('top', 'group', '  ')
    }
    $record = [ADAnalyzer.Assessment.GroupRecord]::new($guid, $dn, $classes, 'Group')
    $classes[1] = 'mutated-after-construction'
    $records = [ADAnalyzer.Assessment.GroupRecord[]]@($record)
    $terminal = $next -and $scenario -cne 'FamiliesGroupsRepeated'
    $visible = -not ($next -and $scenario -ceq 'FamiliesGroupsUnverified')
    $continuation = if ($terminal) { $null } else { 'groups-next' }
    $page = $Request.CaptureGroupPage($records, $terminal, $visible, $when, $continuation)
    if ($scenario -ceq 'FamiliesBudgetDeadline' -and $next) {
        # Keep the ordinary delay. Only the managed worker case holds this continuation for Status.
        if (-not [DomainAssessmentFixture]::ReleasePage.IsSet) {
            [DomainAssessmentFixture]::PageHeld.Set()
            if (-not [DomainAssessmentFixture]::ReleasePage.Wait([timespan]::FromSeconds(20))) {
                throw 'The budget continuation was not released by the fixture.'
            }
        }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        [Threading.Thread]::Sleep(2100)
        [DomainAssessmentFixture]::HeldResponseMilliseconds = $timer.ElapsedMilliseconds
    }
    $records[0] = $null
    if ($scenario -ceq 'FamiliesGroupsStale') {
        [DomainAssessmentFixture]::GroupReceipt = $page
    }
    $page
}


function Read-ADAnalyzerGpoPage {
    param($Request, [pscredential]$Credential)

    Assert-DomainProviderEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainGpoPage' -or
        $Request.ScopeId -cne 'domain-fixture-scope' -or $Request.SearchScope -cne 'OneLevel' -or
        $Request.SearchBase -cne 'CN=Policies,CN=System,DC=domain,DC=fixture,DC=invalid' -or $Request.PageSize -ne 2 -or
        $Request.PopulationFilter -cne '(objectClass=groupPolicyContainer)' -or
        ($Request.Properties -join '|') -cne 'objectGUID|name|objectClass|distinguishedName') {
        throw 'The synthetic provider received an unapproved GPO metadata request.'
    }
    $token = $Request.ContinuationToken
    if ($null -ne $token -and $token -cne 'gpos-next') {
        throw 'GPO inventory sent an unexpected continuation.'
    }
    $next = $null -ne $token
    [DomainAssessmentFixture]::Attempts.Enqueue($(if ($next) { 'GPOs:next' } else { 'GPOs:initial' }))
    $scenario = [DomainAssessmentFixture]::Scenario
    if ($scenario -ceq 'FamiliesGposHeld') {
        return & $script:DomainFixtureNormalGpoPage -Request $Request -Credential $Credential
    }
    if ($scenario -ceq 'FamiliesGposStale' -and $null -ne [DomainAssessmentFixture]::GpoReceipt) {
        return [DomainAssessmentFixture]::GpoReceipt
    }
    if ($scenario -ceq 'FamiliesGposDenied' -and $next) {
        return $Request.RefuseGpoPage($true)
    }

    $when = [datetimeoffset]'2030-01-02T10:00:06Z'
    if ($scenario -ceq 'FamiliesGposEmpty') {
        return $Request.CaptureGpoPage(@(), $true, $true, $when, $null)
    }

    $directoryGuid = [guid]'246988a7-e3cb-481e-972f-63a191a06eb3'
    $policyName = '{2d21f96b-6616-47b0-bbb2-d77643cf5e6c}'
    if ($next) {
        if ($scenario -cne 'FamiliesGposDirectoryDuplicate') {
            $directoryGuid = [guid]'da5b8847-27cf-4b1c-a8a4-e51dca249e9b'
        }
        if ($scenario -cne 'FamiliesGposPolicyDuplicate') {
            $policyName = '{45d9bdcd-e7dd-4519-9fe4-5ff97eeec21a}'
        }
    }
    elseif ($scenario -ceq 'FamiliesGposCrossIdentity') {
        $directoryGuid = [guid]'25cad928-04c9-4382-bfd0-e146516a9574'
    }
    $dn = "CN=$($policyName.ToUpperInvariant()),CN=Policies,CN=System,DC=domain,DC=fixture,DC=invalid"
    if ($scenario -ceq 'FamiliesGposWrongContainer') {
        $dn = "CN=$policyName,CN=Policies,CN=System,DC=outside,DC=fixture,DC=invalid"
    }
    if ($scenario -ceq 'FamiliesGposWrongPolicy') {
        $policyName = '{45d9bdcd-e7dd-4519-9fe4-5ff97eeec21a}'
    }
    $classes = [string[]]@('top', 'container', 'groupPolicyContainer')
    if ($scenario -ceq 'FamiliesGposWrongClass') {
        $classes[2] = 'group'
    }
    $rows = [ADAnalyzer.Assessment.GpoRecord[]]@(
        [ADAnalyzer.Assessment.GpoRecord]::new($directoryGuid, $policyName, $dn, $classes)
    )
    $classes[2] = 'mutated'
    $terminal = $next -and $scenario -cne 'FamiliesGposRepeated'
    $visible = -not ($next -and $scenario -ceq 'FamiliesGposUnverified')
    $continuation = if ($terminal) { $null } else { 'gpos-next' }
    $page = $Request.CaptureGpoPage($rows, $terminal, $visible, $when, $continuation)
    $rows[0] = $null
    if ($scenario -ceq 'FamiliesGposStale') {
        [DomainAssessmentFixture]::GpoReceipt = $page
    }
    $page
}

'@
    [IO.File]::AppendAllText($hostSource, $overlay, [Text.UTF8Encoding]::new($false))
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    [DomainAssessmentFixture]::CallerRunspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId

    if ($Loader -ceq 'Command') {
        $module = Import-Module -Name (Join-Path $temporary 'ADEnvironment.psd1') -PassThru -DisableNameChecking
        Assert-DomainFixture ($module.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
            $null -eq (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) 'The fixture did not load the real packaged factory without an ambient AD drive.'
        try {
            & $module { Get-ADAnalyzerDirectoryCommand 'FixtureNegativeControl' }
        }
        catch {
            Assert-DomainAttempts 'UnexpectedProvider:FixtureNegativeControl'
        }
        Assert-DomainAttempts 'UnexpectedProvider:FixtureNegativeControl'
    }
    else {
        . (Join-Path $temporary 'bin/ADAnalyzer.ps1')
    }

    $splitTrace = 'Identity|Page:initial|Page:fixture-page-two'
    $first = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    $second = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    # Exercise the first factory call with exact templates from the packaged profiles.
    $domainCatalog = @{}
    foreach ($shard in 'ResultantPolicy-01', 'HardeningPlaybook-06', 'HardeningPlaybook-07') {
        $path = Join-Path $temporary "profiles/Catalog-$shard.psd1"
        foreach ($rule in (Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $path).Rules) {
            $domainCatalog.Add($rule.id, $rule)
        }
    }
    if ($CheckpointChild -cne 'Off') {
        Assert-DomainFixture ($Loader -ceq 'Command' -and -not $ObserveInputs -and
            [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) 'Invalid checkpoint child arguments.'
        if ($CheckpointChild -cin 'CutUsers','CutComputers','CutTail','CutRestart') {
            $cutRequest = [guid]::ParseExact($CheckpointRequests, 'D')
            Invoke-MixedCheckpointChild ($cutRequest.ToString('N')) $cutRequest
            return
        }
        $ids = $CheckpointRequests.Split(',')
        Assert-DomainFixture ($mixedCheckpointCases.Count -eq 9 -and $ids.Count -eq $mixedCheckpointCases.Count) (
            'Invalid checkpoint request count.'
        )
        $script:MixedSummaryExample = Read-MixedReportExample 'summary'
        $script:MixedDetailExample = Read-MixedReportExample 'detail'
        $script:MixedAdviceExample = Read-MixedReportExample 'advice'
        $script:MixedReportModes = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $index = 0
        foreach ($case in $mixedCheckpointCases) {
            Invoke-MixedCheckpointChild $case ([guid]::ParseExact($ids[$index], 'D'))
            $index++
        }
        # This loader exits before the caller can restart the three independent stores.
        if ($CheckpointChild -ceq 'Resume') {
            $ids = $PauseRequests.Split(',')
            Assert-DomainFixture ($ids.Count -eq 3) 'Expected three independent paused requests.'
            foreach ($item in $ids) {
                $id = [guid]::ParseExact($item, 'D')
                $root = Join-Path (Split-Path -Parent $temporary) ('mc-' + $id.ToString('N'))
                [DomainAssessmentFixture]::Reset('MixedCheckpointStart', 2)
                $owner = (New-ADAnalyzer -UseScanWorker -WorkerProfile (New-MixedWorkerProfile 'MixedFull')).Assessment
                $plan = $owner.Plan()
                $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
                Assert-DomainAttempts ''
                $first = $owner.StartDomainCheckpoint($plan, $id, $store, $credential)
                try {
                    $originalScan = $owner.GetResult($first)
                    $originalEvaluation = $originalScan.GetDomainEvaluation()
                    $original = $originalEvaluation.Collection
                    $originalUsers = Get-MixedCheckpointDecisions $originalScan
                    Assert-DomainFixture ($original.GetBudgetUsage().ProviderAttempts -eq 4) 'Wrong initial checkpoint usage.'
                    Assert-DomainAttempts 'Identity|Proof/User|Proof/Computer|Users/'
                    Assert-CatalogWorkerReads 4
                }
                finally {
                    $null = $owner.Shutdown($first, [timespan]::FromSeconds(25))
                    if ($owner.Status($first).Settled) { $first.Dispose() }
                }
                $partial = Save-MixedComputerPrefix $owner $plan $id $store $root $originalUsers
                Assert-DomainFixture ($partial.CollectionId -eq $original.CollectionId -and
                    $partial.RunId -eq $original.RunId -and
                    $partial.Batches[0].ObservedAt.EqualsExact($original.Batches[0].ObservedAt)) 'Wrong paused generation.'
                @('PAUSED', $id, $original.RunId, $original.CollectionId, $original.Batches[0].ObservedAt.ToString('o'),
                    $originalEvaluation.EvaluationId, $originalUsers) -join '~'
            }
        }
        return
    }
    if (-not $ObserveInputs) {
        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        Assert-DomainFixture (-not ('ADAnalyzer.Assessment.Analyzer' -as [type])) 'Expected a fresh packaged loader.'
        $inputProfile = New-CatalogDomainProfile
        $reader = (New-ADAnalyzer -DirectoryProfile $inputProfile).Assessment
        $issued = $reader.Plan()
        $inputProfile.Checks[0].parameters.allowNeverExpires = $true
        $definitions = $issued.GetDomainSettings().GetDeclaredChecks()
        Assert-DomainFixture (
            ($definitions.CheckId -join '|') -ceq 'catalog-expiry|playbook.attributes.password.not.required' -and
            ($definitions.RuleId -join '|') -ceq 'account.expiry.flag|playbook.attributes.password.not.required' -and
            ($definitions.DefinitionVersion -join '|') -ceq '1|1' -and
            ($definitions.AppliesTo -join '|') -ceq 'Enabled|All' -and
            ($issued.UserRequest.Properties -join '|') -ceq 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
        ) 'Plan lost approved catalog identities or projected unrelated facts.'
        Assert-DomainAttempts ''
        foreach ($scenario in 'SplitPage', 'MissingAttribute', 'CatalogDisabledUser') {
            if ($scenario -ceq 'CatalogDisabledUser') {
                $reader = (New-ADAnalyzer -DirectoryProfile (New-CatalogDomainProfile 'playbook.hygiene.disabled.user')).Assessment
                $issued = $reader.Plan()
            }
            [DomainAssessmentFixture]::Reset($scenario, 1)
            Assert-CatalogDomainUsers ($reader.Scan($issued, $credential)) $scenario
            [DomainAssessmentFixture]::Reset($scenario, 1)
            $capture = $reader.Collect($issued, $credential)
            Assert-DomainAttempts $splitTrace
            Assert-CatalogDomainUsers ($reader.Evaluate($issued, $capture)) $scenario
        }
        foreach ($allowExpiry in $false, $true) {
            $policy = New-CatalogDomainProfile 'playbook.hygiene.disabled.user' $allowExpiry
            $catalogReader = (New-ADAnalyzer -DirectoryProfile $policy).Assessment
            $catalogPlan = $catalogReader.Plan()
            foreach ($route in 'Scan', 'Standalone') {
                [DomainAssessmentFixture]::Reset('DeniedPage', 1)
                if ($route -ceq 'Scan') {
                    $denied = $catalogReader.Scan($catalogPlan, $credential)
                }
                else {
                    $capture = $catalogReader.Collect($catalogPlan, $credential)
                    Assert-DomainAttempts $splitTrace
                    $denied = $catalogReader.Evaluate($catalogPlan, $capture)
                }
                Assert-DomainCollection $denied 'Limited' 2 1 1 'Limited' 3
                $partial = $denied.GetDomainEvaluation()
                Assert-DomainFixture ($partial.Collection.Reason -ceq 'DirectoryReadDenied') (
                    'A later denial lost the original provider reason.'
                )
                foreach ($check in $partial.Checks) {
                    Assert-DomainFixture ($check.Results.Count -eq 1 -and $check.Results[0].ObjectGuid -eq $first) (
                        'A later denial lost the admitted catalog subject or issued an unseen subject.'
                    )
                }
                if ($allowExpiry) {
                    Assert-DomainDecision $denied 'catalog-expiry' $first 'Unknown' 'PageIncomplete'
                }
                else {
                    Assert-DomainDecision $denied 'catalog-expiry' $first 'Finding' 'ConditionMet'
                }
                Assert-DomainDecision $denied 'playbook.attributes.password.not.required' $first 'Unknown' 'PageIncomplete'
                Assert-DomainDecision $denied 'playbook.hygiene.disabled.user' $first 'Unknown' 'PageIncomplete'
                Assert-DomainReport $denied $splitTrace
            }
        }
        foreach ($computerId in 'computer.disabled.flag', 'playbook.hygiene.disabled.computer') {
            [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
            $mixed = (New-ADAnalyzer -DirectoryProfile (New-CatalogDomainProfile $computerId $true)).Assessment
            $mixedPlan = $mixed.Plan()
            Assert-DomainAttempts ''
            $result = $mixed.Scan($mixedPlan, $credential)
            Assert-DomainCollection $result 'Complete' 2 2 3 'Complete' 3
            $decisions = $result.GetDomainEvaluation().Checks
            Assert-DomainFixture ($decisions[0].Results.Count -eq 1 -and $decisions[1].Results.Count -eq 1 -and
                $decisions[2].Results.Count -eq 2) 'Unexpected family multiplicity.'
            Assert-DomainDecision $result 'catalog-expiry' $first 'ScopedNonfinding' 'ConditionNotMet'
            Assert-DomainDecision $result 'playbook.attributes.password.not.required' $first 'ScopedNonfinding' 'ConditionNotMet'
            Assert-DomainDecision $result $computerId '25cad928-04c9-4382-bfd0-e146516a9574' 'Observed' 'ConditionMet'
            Assert-DomainDecision $result $computerId '2c2fdff8-c53b-47d6-ace2-a00773ddcffd' 'NotObserved' 'ConditionNotMet'
            Assert-DomainReport $result 'Identity|Users|Computers'
            $failure = $null
            try { $null = [ADAnalyzer.Assessment.Reports]::ForDomainScan($result).GetSummary() }
            catch { $failure = $_.Exception.GetBaseException() }
            Assert-DomainFixture ($failure -is [InvalidOperationException]) 'An unbound scan offered a mixed summary.'
            $failure = $null
            try { $null = [ADAnalyzer.Assessment.Reports]::ForDomainScan($result).GetObservationAdvice() }
            catch { $failure = $_.Exception.GetBaseException() }
            Assert-DomainFixture ($failure -is [InvalidOperationException] -and
                $failure.Message -ceq 'Select a population-bound User and Computer assessment.') (
                'An unbound report did not refuse observation advice.'
            )
            Assert-DomainAttempts 'Identity|Users|Computers'
            Assert-DomainAttempts 'Identity|Users|Computers'

            [DomainAssessmentFixture]::Reset('FamiliesDeniedUsers', 2)
            $partial = $mixed.Scan($mixedPlan, $credential)
            Assert-DomainCollection $partial 'Limited' 2 1 2 'Limited' 3
            Assert-DomainDecision $partial $computerId '25cad928-04c9-4382-bfd0-e146516a9574' 'Observed' 'ConditionMet'
            Assert-DomainDecision $partial $computerId '2c2fdff8-c53b-47d6-ace2-a00773ddcffd' 'NotObserved' 'ConditionNotMet'
            Assert-DomainReport $partial 'Identity|Users|Computers'

            [DomainAssessmentFixture]::Reset('FamiliesCatalogComputerLimit', 2)
            $partial = $mixed.Scan($mixedPlan, $credential)
            Assert-DomainCollection $partial 'Limited' 2 2 3 'Limited' 3
            Assert-DomainDecision $partial 'catalog-expiry' $first 'ScopedNonfinding' 'ConditionNotMet'
            Assert-DomainDecision $partial $computerId '25cad928-04c9-4382-bfd0-e146516a9574' 'Unknown' 'PageIncomplete'
            Assert-DomainDecision $partial $computerId '2c2fdff8-c53b-47d6-ace2-a00773ddcffd' 'Unknown' 'PageIncomplete'
            Assert-DomainReport $partial 'Identity|Users|Computers'
        }
        'PASS packaged Domain catalog family coverage via ' + $Loader
        $script:MixedSummaryExample = Read-MixedReportExample 'summary'
        $script:MixedDetailExample = Read-MixedReportExample 'detail'
        $script:MixedAdviceExample = Read-MixedReportExample 'advice'
        $script:MixedReportModes = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Test-MixedDirectCollection $module $credential
        'PASS packaged Domain phase reservations before evaluation via ' + $Loader
        'PASS packaged Domain mixed direct collection and owner isolation via ' + $Loader
        Assert-DomainFixture ($script:MixedReportModes.Count -eq 37) 'Missing direct mixed report cases.'
        Assert-CatalogOriginRefusals "$Loader direct"
        'PASS packaged Domain direct cohort and family window admission via ' + $Loader
        Assert-DomainFixture ($script:MixedReportModes.Contains('MixedShort')) 'Missing direct page mutation probe.'
        'PASS packaged Domain captured page resisted input and synchronization root changes via ' + $Loader
        'PASS packaged Domain detached mixed object report and README via ' + $Loader
        $script:MixedReportModes.Clear()
        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        foreach ($mismatch in 'Descriptor', 'Mixed', 'Unsupported', 'OneLevel', 'Inventory') {
            $bad = New-CatalogDomainProfile
            switch ($mismatch) {
                'Descriptor' { $bad.Checks[0].guidance = 'Unapproved replacement.' }
                'Mixed' { $bad.Checks[1] = (New-DomainFixtureProfile).Checks[1] }
                'Unsupported' { $bad.Checks[1] = $domainCatalog['resultant.length'] }
                'OneLevel' {
                    $bad.Checks = @($bad.Checks[0])
                    $bad.SearchScope = 'OneLevel'
                    $bad.SearchBase = 'OU=People,DC=domain,DC=fixture,DC=invalid'
                }
                'Inventory' { $bad.ObjectFamilies += 'Groups' }
            }
            $refusal = $null
            try { $null = (New-ADAnalyzer -DirectoryProfile $bad).Assessment.Plan() }
            catch { $refusal = $_.Exception.GetBaseException() }
            Assert-DomainFixture ($refusal -is [ArgumentException]) "Catalog accepted $mismatch."
        }
        Assert-DomainAttempts ''
        'PASS packaged Domain catalog definitions via ' + $Loader

        [DomainAssessmentFixture]::Reset('CatalogDisabledUser', 1)
        $reader = (New-ADAnalyzer -DirectoryProfile (New-FourCheckCatalogProfile)).Assessment
        $issued = $reader.Plan()
        Assert-FourCheckCatalogPlan $issued
        $capture = $reader.Collect($issued, $credential)
        Assert-DomainAttempts $splitTrace
        $replayed = $reader.Evaluate($issued, $capture)
        Assert-FourCheckCatalogResult $replayed
        Assert-DomainFixture ([object]::ReferenceEquals(
            $replayed.GetDomainEvaluation().Collection, $capture.GetDomainCollection()
        )) 'Four-check evaluation replaced the sealed evidence.'

        [DomainAssessmentFixture]::Reset('CatalogDisabledUser', 1)
        foreach ($mismatch in 'Legacy', 'Mixed', 'DuplicateId', 'DuplicateSetting', 'Descriptor', 'OverLimit') {
            $bad = New-FourCheckCatalogProfile
            switch ($mismatch) {
                'Legacy' {
                    $bad = New-ConfiguredDomainProfile
                    $bad.Checks += (New-DomainFixtureProfile).Checks[1]
                }
                'Mixed' { $bad.Checks[3] = (New-DomainFixtureProfile).Checks[1] }
                'DuplicateId' { $bad.Checks[3].configuredCheckId = 'CATALOG-EXPIRY' }
                'DuplicateSetting' { $bad.Checks[3].parameters.allowNeverExpires = $false }
                'Descriptor' { $bad.Checks[3].guidance = 'Unapproved fourth descriptor.' }
                'OverLimit' { $bad.Checks = [object[]]::new(4097) }
            }
            $refusal = $null
            try {
                if ($Loader -ceq 'Command') {
                    $null = (New-ADAnalyzer -UseScanWorker -WorkerProfile $bad).Assessment.Plan()
                }
                else {
                    $null = (New-ADAnalyzer -DirectoryProfile $bad).Assessment.Plan()
                }
            }
            catch { $refusal = $_.Exception.GetBaseException() }
            Assert-DomainFixture (
                $refusal -is [ArgumentException] -and -not [DomainAssessmentFixture]::WorkerReady.IsSet -and
                ($mismatch -cne 'OverLimit' -or $refusal.ParamName -ceq 'Checks')
            ) (
                "Invalid catalog selection admitted or processed before its length check for $mismatch."
            )
        }
        Assert-DomainAttempts ''
        'PASS packaged Domain four catalog checks and sealed evaluation via ' + $Loader
    }

    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    $assessment = (New-ADAnalyzer -DirectoryProfile (New-DomainFixtureProfile)).Assessment
    $plan = $assessment.Plan()
    Assert-DomainPlan $plan 1 2
    Assert-DomainAttempts ''
    $scan = $assessment.Scan($plan, $credential)
    Assert-DomainAttempts $splitTrace
    Assert-DomainCollection $scan 'Complete' 2 2 2
    Assert-DomainBatches $scan @(1, 1)
    Assert-CompleteDomainDecisions $scan
    Assert-DomainReport $scan $splitTrace
    Assert-DomainGuidance $scan $splitTrace @()

    [DomainAssessmentFixture]::Reset('LegacyDuplicateIdentity', 1)
    $legacyDuplicate = $assessment.Scan($plan, $credential)
    Assert-DomainAttempts $splitTrace
    Assert-DomainCollection $legacyDuplicate 'Limited' 2 2 2 'Complete'
    foreach ($check in $legacyDuplicate.GetDomainEvaluation().Checks) {
        Assert-DomainFixture (($check.Results.Outcome -join '|') -ceq 'Unknown|Unknown' -and
            ($check.Results.Reason -join '|') -ceq 'SubjectIdentityAmbiguous|SubjectIdentityAmbiguous') (
            'The unannotated Domain route no longer distinguishes collection coverage from evaluator ambiguity.'
        )
    }

    [DomainAssessmentFixture]::Reset('OnePage', 2)
    $alternate = (New-ADAnalyzer -DirectoryProfile (New-DomainFixtureProfile 2)).Assessment
    $onePagePlan = $alternate.Plan()
    Assert-DomainPlan $onePagePlan 2 2
    Assert-DomainAttempts ''
    $onePage = $alternate.Scan($onePagePlan, $credential)
    Assert-DomainAttempts 'Identity|Page:initial'
    Assert-DomainCollection $onePage 'Complete' 1 1 2
    Assert-DomainBatches $onePage @(2)
    Assert-CompleteDomainDecisions $onePage
    Assert-DomainFixture ($onePage.GetDomainEvaluation().EvaluationId -ne $scan.GetDomainEvaluation().EvaluationId -and
        $onePage.GetDomainEvaluation().Collection.CollectionId -ne $scan.GetDomainEvaluation().Collection.CollectionId) 'Independent work reused prior issued identities.'
    Assert-DomainReport $onePage 'Identity|Page:initial'
    'PASS packaged Domain shared decisions and structured report via ' + $Loader

    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    foreach ($invalid in 'Missing', 'Version', 'Type', 'Operator', 'Extra', 'Unsupported', 'Mixed', 'Duplicate', 'Empty', 'Family', 'Applies', 'State', 'Severity', 'Guidance', 'Unit', 'Target') {
        $definition = New-DeclaredDomainProfile
        switch ($invalid) {
            'Family' { $definition.Checks[0].Family = 'Computers' }
            'Applies' { $definition.Checks[0].AppliesTo = 'All' }
            'State' { $definition.Checks[0].Enabled = 1 }
            'Severity' { $definition.Checks[0].Severity = 'unsupported' }
            'Guidance' { $definition.Checks[0].Guidance = ' ' }
            'Unit' { $definition.Checks[0].Unit = 'Minutes' }
            'Target' { $definition.Checks[1].Expected = $false }
            'Missing' { $definition.Checks[0].Remove('Expected') }
            'Version' { $definition.Checks[0].DefinitionVersion = 2 }
            'Type' { $definition.Checks[0].Expected = 'False' }
            'Operator' { $definition.Checks[0].Operator = 'EvaluateExpression' }
            'Extra' { $definition.Checks[0].Script = 'unexpected' }
            'Unsupported' { $definition.Checks[0].RuleId = 'ACCOUNT.UNKNOWN' }
            'Mixed' { $definition.Checks[1] = (New-DomainFixtureProfile).Checks[1] }
            'Duplicate' { $definition.Checks[2].CheckId = 'EXPIRY-FIXTURE' }
            'Empty' { foreach ($check in $definition.Checks) { $check.Enabled = $false } }
        }
        $failure = $null
        try {
            $null = (New-ADAnalyzer -DirectoryProfile $definition).Assessment.Plan()
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($failure -is [ArgumentException]) "Invalid declaration $invalid escaped Plan validation."
        Assert-DomainAttempts ''
    }

    foreach ($allow in $false, $true) {
        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        $definition = New-DeclaredDomainProfile $allow
        $declaredAssessment = (New-ADAnalyzer -DirectoryProfile $definition).Assessment
        $declaredPlan = $declaredAssessment.Plan()
        $definition.Checks[0].Expected = -not $allow
        $definition.Checks[2].Enabled = $true
        $definition.Checks[2].CheckId = 'changed-after-plan'
        $settings = $declaredPlan.GetDomainSettings()
        $declared = $settings.GetDeclaredChecks()
        Assert-DomainPlan $declaredPlan 1 2
        Assert-DomainFixture (
            ($declared.CheckId -join '|') -ceq 'expiry-fixture|password-required-fixture|next-logon' -and
            ($declared.Enabled -join '|') -ceq 'True|True|False' -and
            $declared[0].DefinitionVersion -is [int] -and $declared[0].DefinitionVersion -eq 1 -and
            $declared[0].Family -ceq 'Users' -and $declared[0].AppliesTo -ceq 'Enabled' -and
            $declared[0].Operator -ceq 'Allow' -and $declared[0].Unit -ceq 'Boolean' -and
            $declared[0].Severity -ceq 'Review' -and $declared[0].Guidance -ceq 'Review with the owner.' -and
            $declared[0].Expected -is [bool] -and $declared[0].Expected -eq $allow -and
            $settings.Checks[0].AllowPasswordNeverExpires -eq $allow -and
            [Collections.ICollection].GetProperty('SyncRoot').GetValue($declared) -isnot [Collections.IList] -and
            ($declaredPlan.UserRequest.Properties -join '|') -ceq 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
        ) 'Plan changed the declared policy or requested a field solely for a disabled rule.'
        Assert-DomainAttempts ''
        foreach ($route in 'Scan', 'Standalone') {
            [DomainAssessmentFixture]::Reset('SplitPage', 1)
            if ($ObserveInputs) {
                $trace = [Collections.Concurrent.ConcurrentQueue[string]]::new()
                [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $trace)
            }
            if ($route -ceq 'Scan') {
                $decision = $declaredAssessment.Scan($declaredPlan, $credential)
            }
            else {
                $facts = $declaredAssessment.Collect($declaredPlan, $credential)
                Assert-DomainAttempts $splitTrace
                if ($ObserveInputs) { Assert-DomainFixture $trace.IsEmpty 'Collect evaluated a declared check.' }
                $decision = $declaredAssessment.Evaluate($declaredPlan, $facts)
            }
            Assert-DomainCollection $decision 'Complete' 2 2 2
            Assert-CompleteDomainDecisions $decision $allow
            Assert-DomainReport $decision $splitTrace
            if ($ObserveInputs) {
                $invocations = @($trace.ToArray() | ForEach-Object { ($_ -split '\|')[0] })
                Assert-DomainFixture (($invocations -join '|') -ceq (
                    'ACCOUNT.PASSWORD_NEVER_EXPIRES|ACCOUNT.PASSWORD_NEVER_EXPIRES|' +
                    'ACCOUNT.PASSWORD_NOT_REQUIRED|ACCOUNT.PASSWORD_NOT_REQUIRED'
                )) 'A disabled evaluator ran or an enabled check missed an observed user.'
                [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $null)
            }
        }
    }
    [DomainAssessmentFixture]::Reset('ConfiguredMissing', 1)
    $definition = New-DeclaredDomainProfile
    $definition.Checks[2].Enabled = $true
    $withDependency = (New-ADAnalyzer -DirectoryProfile $definition).Assessment
    $dependencyPlan = $withDependency.Plan()
    Assert-DomainFixture ($dependencyPlan.UserRequest.Properties -ccontains 'pwdLastSet') (
        'Enabling the next-logon check did not restore its evidence requirement.'
    )
    Assert-DomainAttempts ''
    $limited = $withDependency.Scan($dependencyPlan, $credential)
    Assert-DomainCollection $limited 'Limited' 2 2 2 'Complete' 3
    Assert-DomainDecision $limited 'next-logon' $first 'ScopedNonfinding' 'PasswordNeverExpiresOverridesNextLogonChange'
    Assert-DomainDecision $limited 'next-logon' $second 'Unknown' 'PasswordLastSetMissing'
    Assert-DomainDecision $limited 'expiry-fixture' $second 'ScopedNonfinding' 'PasswordNeverExpiresClear'
    Assert-DomainDecision $limited 'password-required-fixture' $second 'ScopedNonfinding' 'PasswordNotRequiredClear'
    Assert-DomainReport $limited $splitTrace
    if (-not $ObserveInputs) {
        'PASS packaged Domain declared policy and disabled checks via ' + $Loader
    }

    [DomainAssessmentFixture]::Reset('Configured', 1)
    foreach ($invalidCheck in 'DuplicateId', 'EquivalentSettings') {
        $invalidProfile = New-ConfiguredDomainProfile
        if ($invalidCheck -ceq 'DuplicateId') {
            $invalidProfile.Checks[1].CheckId = 'EXPIRY-STRICT'
        }
        else {
            $invalidProfile.Checks[1].Remove('AllowPasswordNeverExpires')
        }
        $refusal = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $invalidProfile
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($refusal -is [ArgumentException] -and $refusal.ParamName -ceq 'Checks') (
            "The $invalidCheck profile did not fail at the configured check boundary."
        )
        Assert-DomainAttempts ''
    }

    $configured = (New-ADAnalyzer -DirectoryProfile (New-ConfiguredDomainProfile)).Assessment
    $configuredPlan = $configured.Plan()
    Assert-ConfiguredDomainPlan $configuredPlan 1
    Assert-DomainAttempts ''
    $cases = [ordered]@{
        Configured = ''
        ConfiguredMissing = 'PasswordLastSetMissing'
        ConfiguredInvalid = 'PasswordLastSetInvalid'
    }
    foreach ($scenario in $cases.Keys) {
        [DomainAssessmentFixture]::Reset($scenario, 1)
        if ($ObserveInputs) {
            $trace = [Collections.Concurrent.ConcurrentQueue[string]]::new()
            [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $trace)
        }
        $direct = $configured.Scan($configuredPlan, $credential)
        Assert-ConfiguredDomainResult $direct $splitTrace @(1, 1) $cases[$scenario]

        [DomainAssessmentFixture]::Reset($scenario, 1)
        if ($ObserveInputs) {
            Assert-DecisionInputs $trace $scenario
            $trace = [Collections.Concurrent.ConcurrentQueue[string]]::new()
            [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $trace)
        }
        $captured = $configured.Collect($configuredPlan, $credential)
        if ($ObserveInputs) {
            Assert-DomainFixture $trace.IsEmpty 'Collect invoked a decision.'
        }
        Assert-DomainAttempts $splitTrace
        Assert-DomainCaptureMetadata $captured $true $true 'Complete' $null
        $recorded = $captured.GetDomainCollection()
        $original = $direct.GetDomainEvaluation()
        Assert-DomainFixture (
            $recorded.CollectionId -ne $original.Collection.CollectionId -and
            $recorded.RunId -ne $original.Collection.RunId -and
            $recorded.ObservedAt -eq $original.Collection.ObservedAt -and
            $null -eq $captured.PSObject.Properties['EvaluationId'] -and
            $null -eq $captured.PSObject.Properties['Checks']
        ) 'Standalone Collect must issue independent evidence without evaluation.'
        $evaluated = $configured.Evaluate($configuredPlan, $captured)
        Assert-ConfiguredDomainResult $evaluated $splitTrace @(1, 1) $cases[$scenario]
        if ($ObserveInputs) {
            Assert-DecisionInputs $trace $scenario
        }
        Assert-DomainFixture (
            [object]::ReferenceEquals($evaluated.GetDomainEvaluation().Collection, $recorded) -and
            $evaluated.GetDomainEvaluation().EvaluationId -ne $original.EvaluationId
        ) 'Standalone Evaluate must reuse the exact collection and issue a fresh evaluation.'

        # The ordinary complete worker is already covered by the frozen-settings case.
        if ($Loader -ceq 'Command' -and ($ObserveInputs -or $scenario -cne 'Configured')) {
            [DomainAssessmentFixture]::Reset($scenario, 1)
            if ($ObserveInputs) {
                $trace = [Collections.Concurrent.ConcurrentQueue[string]]::new()
                [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $trace)
            }
            $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile (New-ConfiguredDomainProfile)).Assessment
            $workPlan = $workerAssessment.Plan()
            Assert-ConfiguredDomainPlan $workPlan 1
            Assert-DomainAttempts ''
            if ($ObserveInputs) { Assert-DomainFixture $trace.IsEmpty 'Plan invoked a configured worker decision.' }

            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            $workerResult = $workerAssessment.GetResult($workerOperation)
            Assert-ConfiguredDomainResult $workerResult $splitTrace @(1, 1) $cases[$scenario]
            Assert-CatalogWorkerReads 3
            $progress = $workerAssessment.Status($workerOperation)
            $issued = $workerResult.GetDomainEvaluation()
            Assert-DomainFixture (
                [object]::ReferenceEquals($workerResult.Plan, $workPlan) -and
                $issued.Collection.RunId -eq $workerOperation.Id -and
                $issued.Collection.CollectionId -ne $recorded.CollectionId -and
                $progress.Admissions -eq 1 -and $progress.DirectoryReadAttempts -eq 3 -and $progress.Settled
            ) "Unexpected configured worker identity, attempts or settlement for $scenario."
            if ($ObserveInputs) {
                Assert-DecisionInputs $trace $scenario
                [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $null)
            }
            $workerOperation.Dispose()
            $workerOperation = $null
            if ($ObserveInputs) { 'PASS actual Domain worker evaluator inputs ' + $scenario }
            else { 'PASS packaged Domain worker isolated dependent field ' + $scenario }
        }
    }
    if ($ObserveInputs) {
        [DomainAssessmentFixture]::Reset('MembershipComplete', 2)
        $membership = (New-ADAnalyzer -DirectoryProfile (New-MembershipProfile)).Assessment
        $membershipPlan = $membership.Plan()
        Assert-DomainAttempts ''
        $expected = @(
            foreach ($number in 1..4) {
                $enabled = $number -ne 3
                "ACCOUNT.PASSWORD_NEVER_EXPIRES|False|00000000-0000-0000-0000-00000000100$number|$enabled|False|True|True"
            }
            foreach ($number in 1..4) {
                "Membership|00000000-0000-0000-0000-00000000100$number"
            }
        )
        foreach ($route in 'Scan', 'Standalone') {
            [DomainAssessmentFixture]::Reset('MembershipComplete', 2)
            $trace = [Collections.Concurrent.ConcurrentQueue[string]]::new()
            [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $trace)
            if ($route -ceq 'Standalone') {
                $capture = $membership.Collect($membershipPlan, $credential)
                Assert-DomainFixture $trace.IsEmpty 'Collect ran a membership decision.'
                $result = $membership.Evaluate($membershipPlan, $capture)
            }
            else {
                $result = $membership.Scan($membershipPlan, $credential)
            }
            Assert-MembershipResult $result 'MembershipComplete'
            Assert-DomainFixture (($trace.ToArray() -join ';') -ceq ($expected -join ';')) (
                "The $route membership or independent account rule invocation trace changed."
            )
        }
        [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $null)
        [DomainAssessmentFixture]::Reset('CatalogDisabledUser', 1)
        $trace = [Collections.Concurrent.ConcurrentQueue[string]]::new()
        [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $trace)
        if ($Loader -ceq 'Command') {
            $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile (New-FourCheckCatalogProfile)).Assessment
            $workPlan = $workerAssessment.Plan()
            Assert-FourCheckCatalogPlan $workPlan
            Assert-DomainFixture $trace.IsEmpty 'Plan invoked a catalog decision.'
            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            $result = $workerAssessment.GetResult($workerOperation)
            Assert-CatalogWorkerReads 3
            $runspaceId = [DomainAssessmentFixture]::ProviderRunspace
            $workerOperation.Dispose()
            $workerOperation = $null
        }
        else {
            $reader = (New-ADAnalyzer -DirectoryProfile (New-FourCheckCatalogProfile)).Assessment
            $issued = $reader.Plan()
            Assert-FourCheckCatalogPlan $issued
            $sealed = $reader.Collect($issued, $credential)
            Assert-DomainFixture $trace.IsEmpty 'Collect invoked a catalog decision.'
            $result = $reader.Evaluate($issued, $sealed)
            $runspaceId = [DomainAssessmentFixture]::CallerRunspace
        }
        Assert-FourCheckCatalogResult $result
        $firstExpiry = 'enabled=True,passwordNeverExpires=True'
        $secondExpiry = 'enabled=False,passwordNeverExpires=False'
        $expected = @(
            Get-ExpectedCatalogInputs 'catalog-expiry' $first $firstExpiry $runspaceId $false
            Get-ExpectedCatalogInputs 'catalog-expiry' $second $secondExpiry $runspaceId $false -OutsideScope
            Get-ExpectedCatalogInputs 'playbook.attributes.password.not.required' $first 'passwordNotRequired=False' $runspaceId
            Get-ExpectedCatalogInputs 'playbook.attributes.password.not.required' $second 'passwordNotRequired=True' $runspaceId
            Get-ExpectedCatalogInputs 'playbook.hygiene.disabled.user' $first 'enabled=True' $runspaceId
            Get-ExpectedCatalogInputs 'playbook.hygiene.disabled.user' $second 'enabled=False' $runspaceId
            Get-ExpectedCatalogInputs 'catalog-expiry-allowed' $first $firstExpiry $runspaceId $true
            Get-ExpectedCatalogInputs 'catalog-expiry-allowed' $second $secondExpiry $runspaceId $true -OutsideScope
        )
        Assert-DomainFixture (($trace.ToArray() -join ';') -ceq ($expected -join ';')) (
            'Unexpected catalog inputs, evaluator count, order or executing runspace.'
        )
        [AppDomain]::CurrentDomain.SetData('ADAnalyzerFixture.Inputs', $null)
        'PASS actual Domain four-check catalog evaluator inputs via ' + $Loader
        'PASS actual Domain membership evaluator invocations via ' + $Loader
        'PASS actual Domain evaluator inputs via ' + $Loader
        return
    }
    [DomainAssessmentFixture]::Reset('Configured', 2)
    $wide = (New-ADAnalyzer -DirectoryProfile (New-ConfiguredDomainProfile 2)).Assessment
    $widePlan = $wide.Plan()
    Assert-ConfiguredDomainPlan $widePlan 2
    Assert-DomainAttempts ''
    Assert-ConfiguredDomainResult ($wide.Scan($widePlan, $credential)) 'Identity|Page:initial' @(2) ''
    'PASS packaged Domain configured settings and dependent facts via ' + $Loader

    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    $capture = $assessment.Collect($plan, $credential)
    Assert-DomainAttempts $splitTrace
    Assert-DomainCaptureMetadata $capture $true $true 'Complete' $null
    Assert-DomainFixture ($capture.GetType().FullName -ceq 'ADAnalyzer.Assessment.DirectoryEvidence' -and
        $capture.GetDomainCollection().CollectionId -ne $scan.GetDomainEvaluation().Collection.CollectionId -and
        $capture.GetDomainCollection().RunId -ne $scan.GetDomainEvaluation().Collection.RunId -and
        $capture.GetDomainCollection().ObservedAt -eq $scan.GetDomainEvaluation().Collection.ObservedAt -and
        $null -eq $capture.PSObject.Properties['EvaluationId'] -and
        $null -eq $capture.PSObject.Properties['Checks']) 'Standalone Collect did not issue detached evidence-only work.'
    $evaluation = $assessment.Evaluate($plan, $capture)
    Assert-DomainCollection $evaluation 'Complete' 2 2 2
    Assert-CompleteDomainDecisions $evaluation
    Assert-DomainFixture ([object]::ReferenceEquals($evaluation.GetDomainEvaluation().Collection, $capture.GetDomainCollection()) -and
        $evaluation.GetDomainEvaluation().EvaluationId -ne $scan.GetDomainEvaluation().EvaluationId) (
        'Standalone Evaluate did not consume the admitted Collection with an independent Evaluation identity.'
    )
    Assert-DomainReport $evaluation $splitTrace
    $metadataCases = @(
        @{ Scenario = 'DeniedPage'; Reader = $true; Terminal = $false; Reason = 'DirectoryReadDenied'; Trace = $splitTrace }
        @{ Scenario = 'MalformedContinuation'; Reader = $true; Terminal = $false; Reason = 'PageContinuationInvalid'; Trace = $splitTrace }
        @{ Scenario = 'FirstReaderUnverified'; Reader = $false; Terminal = $true; Reason = 'ReaderViewUnverified'; Trace = $splitTrace }
        @{ Scenario = 'LastReaderUnverified'; Reader = $false; Terminal = $true; Reason = 'ReaderViewUnverified'; Trace = $splitTrace }
        @{ Scenario = 'EmptyTerminal'; Reader = $true; Terminal = $true; Reason = 'NoSubjectsObserved'; Trace = 'Identity|Page:initial' }
        @{ Scenario = 'UnboundPage'; Reader = $false; Terminal = $false; Reason = 'DirectoryPageBindingMismatch'; Trace = 'Identity|Page:initial' }
        @{ Scenario = 'Oversized'; Reader = $false; Terminal = $false; Reason = 'PageLimitExceeded'; Trace = 'Identity|Page:initial' }
        @{ Scenario = 'WrongDirectory'; Reader = $false; Terminal = $false; Reason = 'DirectoryIdentityMismatch'; Trace = 'Identity' }
        @{ Scenario = 'UnqualifiedLegacyTransport'; Reader = $false; Terminal = $false; Reason = 'DirectoryIdentityUnavailable'; Trace = 'Identity' }
    )
    foreach ($metadataCase in $metadataCases) {
        [DomainAssessmentFixture]::Reset($metadataCase.Scenario, 1)
        $metadata = $assessment.Collect($plan, $credential)
        Assert-DomainCaptureMetadata $metadata $metadataCase.Reader $metadataCase.Terminal 'Limited' $metadataCase.Reason
        Assert-DomainAttempts $metadataCase.Trace
    }
    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    $singlePageBudget = (New-ADAnalyzer -DirectoryProfile (New-DomainFixtureProfile 1 1)).Assessment
    $exhausted = $singlePageBudget.Collect($singlePageBudget.Plan(), $credential)
    Assert-DomainCaptureMetadata $exhausted $true $false 'Limited' 'PageBudgetExhausted'
    Assert-DomainAttempts 'Identity|Page:initial'
    'PASS packaged Domain standalone Collect and Evaluate via ' + $Loader

    [DomainAssessmentFixture]::Reset('MissingAttribute', 1)
    $missing = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $missing 'Limited' 2 2 2 'Complete'
    Assert-DomainDecision $missing 'expiry-fixture' $first 'Finding' 'PasswordNeverExpiresSet'
    Assert-DomainDecision $missing 'expiry-fixture' $second 'Unknown' 'UserAccountControlMissing'
    Assert-DomainDecision $missing 'password-required-fixture' $second 'Unknown' 'UserAccountControlMissing'
    Assert-DomainReport $missing $splitTrace
    $missingGuidance = @(
        "UserAccountControlMissing|expiry-fixture|2|$second|Obtain a usable account-control fact for the same subject and approved reader view."
        "UserAccountControlMissing|password-required-fixture|2|$second|Obtain a usable account-control fact for the same subject and approved reader view."
    )
    Assert-DomainGuidance $missing $splitTrace $missingGuidance

    [DomainAssessmentFixture]::Reset('MissingAttributeWide', 2)
    $wideMissing = $alternate.Scan($onePagePlan, $credential)
    Assert-DomainCollection $wideMissing 'Limited' 1 1 2 'Complete'
    Assert-DomainGuidance $wideMissing 'Identity|Page:initial' $missingGuidance

    [DomainAssessmentFixture]::Reset('DeniedPage', 1)
    $denied = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $denied 'Limited' 2 1 1
    Assert-DomainDecision $denied 'expiry-fixture' $first 'Finding' 'PasswordNeverExpiresSet'
    foreach ($check in $denied.GetDomainEvaluation().Checks) {
        Assert-DomainFixture (@($check.Results | Where-Object ObjectGuid -EQ $second).Count -eq 0) (
            'A later-page failure synthesized an observation for an unavailable subject.'
        )
    }
    Assert-DomainReport $denied $splitTrace
    Assert-DomainGuidance $denied $splitTrace @(
        'DirectoryReadDenied||||Confirm authorized read access for the existing scope and reader before requesting another observation.'
        "PageIncomplete|password-required-fixture|1|$first|Establish terminal coverage for the same approved scope before drawing an absence conclusion."
    )

    [DomainAssessmentFixture]::Reset('RepeatedToken', 1)
    $repeatAssessment = (New-ADAnalyzer -DirectoryProfile (New-DomainFixtureProfile 1 3)).Assessment
    $repeated = $repeatAssessment.Scan($repeatAssessment.Plan(), $credential)
    Assert-DomainCollection $repeated 'Limited' 2 1 1
    Assert-DomainFixture ($repeated.GetDomainEvaluation().Collection.Reason -ceq 'PageContinuationRepeated') 'A repeat cookie did not preserve refusal diagnostics.'
    Assert-DomainReport $repeated $splitTrace

    [DomainAssessmentFixture]::Reset('Oversized', 1)
    $oversized = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $oversized 'Limited' 1 0 0
    Assert-DomainFixture ($oversized.GetDomainEvaluation().Collection.Reason -ceq 'PageLimitExceeded') 'Missing bounded admission reason.'
    Assert-DomainReport $oversized 'Identity|Page:initial'

    [DomainAssessmentFixture]::Reset('MalformedContinuation', 1)
    $malformed = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $malformed 'Limited' 2 1 1
    Assert-DomainFixture ($malformed.GetDomainEvaluation().Collection.Reason -ceq 'PageContinuationInvalid') 'Missing malformed continuation reason.'
    Assert-DomainDecision $malformed 'expiry-fixture' $first 'Finding' 'PasswordNeverExpiresSet'
    Assert-DomainReport $malformed $splitTrace
    Assert-DomainGuidance $malformed $splitTrace @(
        'PageContinuationInvalid||||Verify bounded page continuation with the approved provider.'
        "PageIncomplete|password-required-fixture|1|$first|Establish terminal coverage for the same approved scope before drawing an absence conclusion."
    )

    [DomainAssessmentFixture]::Reset('UnboundPage', 1)
    $unbound = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $unbound 'Limited' 1 0 0
    Assert-DomainFixture ($unbound.GetDomainEvaluation().Collection.Reason -ceq 'DirectoryPageBindingMismatch') 'An unbound reply was accepted.'
    Assert-DomainReport $unbound 'Identity|Page:initial'

    [DomainAssessmentFixture]::Reset('WrongKind', 1)
    $wrongKind = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $wrongKind 'Limited' 1 1 1 'Complete'
    Assert-DomainDecision $wrongKind 'expiry-fixture' $second 'Unknown' 'SubjectOutOfSelector'
    Assert-DomainDecision $wrongKind 'password-required-fixture' $second 'Unknown' 'SubjectOutOfSelector'
    Assert-DomainReport $wrongKind 'Identity|Page:initial'
    Assert-DomainGuidance $wrongKind 'Identity|Page:initial' @(
        "SubjectOutOfSelector|expiry-fixture|1|$second|Verify that the returned object matches the approved user scope and selector."
        "SubjectOutOfSelector|password-required-fixture|1|$second|Verify that the returned object matches the approved user scope and selector."
    )
    'PASS packaged Domain request-bound admission and selector coverage via ' + $Loader

    [DomainAssessmentFixture]::Reset('WrongDirectory', 1)
    $wrongDirectory = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $wrongDirectory 'Limited' 0 0 0
    Assert-DomainReport $wrongDirectory 'Identity'
    Assert-DomainGuidance $wrongDirectory 'Identity' @(
        'DirectoryIdentityMismatch||||Confirm that the configured source is the approved directory before requesting another observation.'
    )

    [DomainAssessmentFixture]::Reset('UnqualifiedLegacyTransport', 1)
    $legacyTransport = $assessment.Scan($plan, $credential)
    Assert-DomainCollection $legacyTransport 'Limited' 0 0 0
    Assert-DomainReport $legacyTransport 'Identity'
    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    $expandedProfile = New-DomainFixtureProfile 1 783
    $expandedProfile.MaximumRows = 2
    $expanded = (New-ADAnalyzer -DirectoryProfile $expandedProfile).Assessment
    $expandedPlan = $expanded.Plan()
    Assert-DomainPlan $expandedPlan 1 783
    Assert-DomainFixture ($expandedPlan.GetDomainSettings().GetMaximumRows() -eq 2) 'Plan did not freeze the row budget.'
    Assert-DomainAttempts ''
    $expandedProfile.MaximumRows = 1
    $expandedEvidence = $expanded.Collect($expandedPlan, $credential)
    $expandedScan = $expanded.Evaluate($expandedPlan, $expandedEvidence)
    Assert-DomainCollection $expandedScan 'Complete' 2 2 2
    Assert-CompleteDomainDecisions $expandedScan
    Assert-DomainReport $expandedScan $splitTrace

    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    $bounded = (New-ADAnalyzer -DirectoryProfile $expandedProfile).Assessment
    $boundedPlan = $bounded.Plan()
    $refusal = $null
    try {
        $null = $bounded.Evaluate($boundedPlan, $expandedEvidence)
    }
    catch {
        $refusal = $_.Exception.GetBaseException()
    }
    Assert-DomainFixture ($refusal -is [ArgumentException] -and $refusal.ParamName -ceq 'evidence') (
        'Evaluation admitted evidence whose row budget differed from the selected Plan.'
    )
    Assert-DomainAttempts ''
    $boundedScan = $bounded.Scan($boundedPlan, $credential)
    Assert-DomainCollection $boundedScan 'Limited' 2 1 1
    Assert-DomainDecision $boundedScan 'expiry-fixture' $first 'Finding' 'PasswordNeverExpiresSet'
    Assert-DomainReport $boundedScan $splitTrace
    Assert-DomainGuidance $boundedScan $splitTrace @(
        'RowBudgetExhausted||||Review whether an independently approved row budget can cover the same scope.'
        "PageIncomplete|password-required-fixture|1|$first|Establish terminal coverage for the same approved scope before drawing an absence conclusion."
    )

    [DomainAssessmentFixture]::Reset('LastReaderUnverified', 1)
    $boundedEvidence = $bounded.Collect($boundedPlan, $credential)
    Assert-DomainCaptureMetadata $boundedEvidence $true $false 'Limited' 'RowBudgetExhausted'
    $boundedCollection = $boundedEvidence.GetDomainCollection()
    Assert-DomainFixture ($boundedCollection.ProviderPageCalls -eq 2 -and
        $boundedCollection.AcceptedBatchCount -eq 1 -and $boundedCollection.ObservedRowCount -eq 1 -and
        $boundedCollection.Batches[0].ReaderViewVerified) (
        'A rejected terminal page affected the accepted Domain batch evidence.'
    )
    Assert-DomainAttempts $splitTrace
    'PASS packaged Domain retained accepted reader and terminal metadata via ' + $Loader

    'PASS packaged Domain bounded partial and refused acquisition via ' + $Loader
    'PASS packaged Domain issued scope and row guidance via ' + $Loader

    [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
    $familyProfile = New-SelectedFamilyProfile @('Users', 'Computers')
    $mixedAssessment = (New-ADAnalyzer -DirectoryProfile $familyProfile).Assessment
    $mixedPlan = $mixedAssessment.Plan()
    Assert-DomainAttempts ''
    $familyProfile.ObjectFamilies[0] = 'not-the-issued-selection'
    Assert-DomainFixture (
        ($mixedPlan.GetDomainSettings().GetObjectFamilies() -join '|') -ceq 'Users|Computers' -and
        ($mixedPlan.GetDomainRequests().Operation -join '|') -ceq 'ReadDomainUserPage|ReadDomainComputerPage'
    ) 'The mixed Plan did not detach the selected families and actual requests.'
    $mixed = $mixedAssessment.Scan($mixedPlan, $credential)
    Assert-DomainAttempts 'Identity|Users|Computers'
    $mixedEvaluation = $mixed.GetDomainEvaluation()
    $familyEvidence = $mixedEvaluation.Collection.GetFamilyEvidence()
    Assert-DomainFixture ($mixed.Status -ceq 'Complete' -and
        ($familyEvidence.ObjectFamily -join '|') -ceq 'Users|Computers' -and
        ($familyEvidence.ObservedRowCount -join '|') -ceq '1|2' -and
        @($familyEvidence | Where-Object { $_.Coverage -cne 'Complete' -or
                -not $_.ReaderViewVerified -or -not $_.TerminalPage }).Count -eq 0 -and
        ($mixedEvaluation.Checks[2].Results.Outcome -join '|') -ceq 'Finding|ScopedNonfinding' -and
        ($mixedEvaluation.Checks[2].Results.Reason -join '|') -ceq 'ComputerDisabledSet|ComputerDisabledClear' -and
        ($mixedEvaluation.Checks[0].Results.ObjectGuid -join '|') -ceq '7625a91e-510d-4083-813b-210dfa6eda0c' -and
        [object]::ReferenceEquals($mixedEvaluation, [ADAnalyzer.Assessment.Reports]::ForDomainScan($mixed).Evaluation)) (
        'The selected families did not share the issued source or evaluate their own typed rows.'
    )
    Assert-DomainAttempts 'Identity|Users|Computers'

    [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
    $versioned = New-DeclaredDomainProfile
    $versioned.ObjectFamilies = @('Users', 'Computers')
    $versioned.PageSize = 2
    $computer = $versioned.Checks[2]
    $computer.CheckId = 'computer.disabled.flag'
    $computer.RuleId = 'COMPUTER.DISABLED_STATE'
    $computer.Family = 'Computers'
    $computer.AppliesTo = 'All'
    $computer.Expected = $false
    $computer.Enabled = $true
    $versionedAssessment = (New-ADAnalyzer -DirectoryProfile $versioned).Assessment
    $versionedPlan = $versionedAssessment.Plan()
    Assert-DomainAttempts ''
    $versionedResult = $versionedAssessment.Scan($versionedPlan, $credential)
    $checks = $versionedResult.GetDomainEvaluation().Checks
    Assert-DomainFixture (
        $checks[2].CheckId -ceq 'computer.disabled.flag' -and
        ($checks[2].Results.Reason -join '|') -ceq 'ComputerDisabledSet|ComputerDisabledClear' -and
        $checks[0].Results.Count -eq 1 -and $checks[1].Results.Count -eq 1
    ) 'Versioned computer and user definitions crossed family boundaries.'
    Assert-DomainReport $versionedResult 'Identity|Users|Computers'

    foreach ($selectedFamily in 'Users', 'Computers') {
        [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
        $selectedAssessment = (New-ADAnalyzer -DirectoryProfile (New-SelectedFamilyProfile @($selectedFamily))).Assessment
        $selected = $selectedAssessment.Scan($selectedAssessment.Plan(), $credential)
        Assert-DomainAttempts ('Identity|' + $selectedFamily)
        Assert-DomainFixture ($selected.Status -ceq 'Complete' -and
            $selected.GetDomainEvaluation().Collection.RunId -ne $mixedEvaluation.Collection.RunId) (
            'A single-family execution included unwanted work or reused a run.'
        )
    }

    foreach ($scenario in 'FamiliesDeniedUsers', 'FamiliesWrongKind', 'FamiliesConflict', 'FamiliesPageBudget') {
        [DomainAssessmentFixture]::Reset($scenario, 2)
        $limited = $mixedAssessment.Scan($mixedPlan, $credential).GetDomainEvaluation()
        $evidence = $limited.Collection.GetFamilyEvidence()
        Assert-DomainAttempts 'Identity|Users|Computers'
        Assert-DomainFixture ($limited.Status -ceq 'Limited' -and $limited.Collection.ProviderPageCalls -eq 2) (
            'An incomplete selection hid uncertainty or exceeded the total page cap.'
        )
        if ($scenario -ceq 'FamiliesConflict') {
            Assert-DomainFixture ($evidence[0].Reason -ceq 'SubjectIdentityAmbiguous' -and
                $evidence[1].Reason -ceq 'SubjectIdentityAmbiguous' -and
                $limited.Checks[0].Results[0].Outcome -ceq 'Unknown' -and
                $limited.Checks[2].Results[0].Outcome -ceq 'Unknown') 'A contradictory identity supported a definite result.'
        }
        elseif ($scenario -ceq 'FamiliesWrongKind') {
            Assert-DomainFixture ($evidence[0].Coverage -ceq 'Complete' -and
                $evidence[1].Reason -ceq 'DomainFamilyEvidenceUnverified' -and -not $evidence[1].TerminalPage -and
                $limited.Checks[2].Results.Count -eq 0) 'A different object family was admitted as computer evidence.'
        }
        else {
            $reason = if ($scenario -ceq 'FamiliesDeniedUsers') { 'DirectoryReadDenied' } else { 'PageBudgetExhausted' }
            Assert-DomainFixture ($evidence[0].Reason -ceq $reason -and -not $evidence[0].TerminalPage -and
                $evidence[1].Coverage -ceq 'Complete' -and
                ($limited.Checks[2].Results.Outcome -join '|') -ceq 'Finding|ScopedNonfinding') (
                'Incomplete user acquisition hid independently completed computer evidence.'
            )
        }
    }

    [DomainAssessmentFixture]::Reset('FamiliesDuplicateComputers', 2)
    $duplicate = $mixedAssessment.Scan($mixedPlan, $credential).GetDomainEvaluation()
    $duplicateEvidence = $duplicate.Collection.GetFamilyEvidence()
    Assert-DomainAttempts 'Identity|Users|Computers'
    Assert-DomainFixture ($duplicate.Status -ceq 'Limited' -and
        $duplicateEvidence[0].Coverage -ceq 'Complete' -and
        $duplicateEvidence[1].Coverage -ceq 'Limited' -and
        $duplicateEvidence[1].Reason -ceq 'SubjectIdentityAmbiguous' -and
        $duplicateEvidence[1].TerminalPage -and $duplicateEvidence[1].ReaderViewVerified -and
        ($duplicate.Checks[2].Results.Outcome -join '|') -ceq 'Unknown|Unknown' -and
        ($duplicate.Checks[2].Results.Reason -join '|') -ceq 'SubjectIdentityAmbiguous|SubjectIdentityAmbiguous') (
        'A completed family reply with repeated stable identity did not retain terminal and ambiguous evidence independently.'
    )
    'PASS packaged Domain distinguishes terminal and ambiguous family evidence via ' + $Loader

    [DomainAssessmentFixture]::Reset('FamiliesUserGroup', 2)
    $rejectedUsers = $mixedAssessment.Scan($mixedPlan, $credential).GetDomainEvaluation()
    $evidence = $rejectedUsers.Collection.GetFamilyEvidence()
    Assert-DomainAttempts 'Identity|Users|Computers'
    Assert-DomainFixture ($rejectedUsers.Status -ceq 'Limited' -and
        $evidence[0].Reason -ceq 'DomainFamilyEvidenceUnverified' -and $evidence[0].AcceptedBatchCount -eq 0 -and
        $rejectedUsers.Checks[0].Results.Count -eq 0 -and $rejectedUsers.Checks[1].Results.Count -eq 0 -and
        $evidence[1].Coverage -ceq 'Complete' -and
        ($rejectedUsers.Checks[2].Results.Outcome -join '|') -ceq 'Finding|ScopedNonfinding') (
        'Contradictory user and group classes qualified a user or suppressed independent computer results.'
    )

    [DomainAssessmentFixture]::Reset('FamiliesComputerPolicy', 2)
    $rejectedComputers = $mixedAssessment.Scan($mixedPlan, $credential).GetDomainEvaluation()
    $evidence = $rejectedComputers.Collection.GetFamilyEvidence()
    Assert-DomainAttempts 'Identity|Users|Computers'
    Assert-DomainFixture ($rejectedComputers.Status -ceq 'Limited' -and
        $evidence[1].Reason -ceq 'DomainFamilyEvidenceUnverified' -and $evidence[1].AcceptedBatchCount -eq 0 -and
        $rejectedComputers.Checks[2].Results.Count -eq 0 -and $evidence[0].Coverage -ceq 'Complete' -and
        $rejectedComputers.Checks[0].Results[0].Outcome -ceq 'Finding' -and
        $rejectedComputers.Checks[1].Results[0].Outcome -ceq 'ScopedNonfinding') (
        'A conflicting second computer row leaked a partial page or altered independent user results.'
    )

    [DomainAssessmentFixture]::Reset('FamiliesLeafComputer', 2)
    $leaf = $mixedAssessment.Scan($mixedPlan, $credential).GetDomainEvaluation()
    Assert-DomainAttempts 'Identity|Users|Computers'
    Assert-DomainFixture ($leaf.Status -ceq 'Complete' -and
        ($leaf.Checks[2].Results.Reason -join '|') -ceq 'ComputerDisabledSet|ComputerDisabledClear') (
        'A valid computer leaf class or its inherited user class failed to qualify.'
    )

    [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
    $rowBudget = New-SelectedFamilyProfile @('Computers', 'Users')
    $rowBudget.MaximumRows = 2
    $bounded = (New-ADAnalyzer -DirectoryProfile $rowBudget).Assessment
    $boundedResult = $bounded.Scan($bounded.Plan(), $credential).GetDomainEvaluation()
    $boundedEvidence = $boundedResult.Collection.GetFamilyEvidence()
    Assert-DomainAttempts 'Identity|Computers|Users'
    Assert-DomainFixture ($boundedResult.Collection.ObservedRowCount -eq 2 -and
        $boundedEvidence[0].Coverage -ceq 'Complete' -and
        $boundedEvidence[1].Reason -ceq 'RowBudgetExhausted' -and -not $boundedEvidence[1].TerminalPage) (
        'The shared row cap admitted a partial family page or altered a completed family.'
    )

    [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
    foreach ($invalidFamily in @(
            @{ Families = @(); Checks = 'Both' }
            @{ Families = @('Users', 'Users'); Checks = 'Both' }
            @{ Families = @('Users', 'Policies'); Checks = 'Both' }
            @{ Families = 'Computers'; Checks = 'Both' }
            @{ Families = @('Users'); Checks = 'Both' }
            @{ Families = @('Users', 'Computers'); Checks = 'Users' }
        )) {
        $invalidProfile = New-SelectedFamilyProfile @('Users', 'Computers')
        $invalidProfile.ObjectFamilies = $invalidFamily.Families
        if ($invalidFamily.Checks -ceq 'Users') {
            $invalidProfile.Checks = (New-DomainFixtureProfile).Checks
        }
        $refusal = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $invalidProfile
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($refusal -is [ArgumentException]) 'An unsupported family or its checks were admitted.'
    }
    Assert-DomainAttempts ''

    $malformedComputers = New-SelectedFamilyProfile @('Computers')
    $malformedComputers.Checks = $malformedComputers.Checks[0]
    $unexpectedSubject = New-SelectedFamilyProfile @('Computers')
    $unexpectedSubject.SubjectGuid = [guid]'25cad928-04c9-4382-bfd0-e146516a9574'
    $invalidComputerProfiles = @(
        @{ Profile = $malformedComputers; Field = 'Checks'; Message = 'The selected object families require a native array' }
        @{ Profile = $unexpectedSubject; Field = 'SubjectGuid'; Message = 'Explicit Domain profiles select object families' }
    )
    foreach ($invalidComputerProfile in $invalidComputerProfiles) {
        $refusal = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $invalidComputerProfile.Profile
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($refusal -is [ArgumentException] -and $refusal.ParamName -ceq $invalidComputerProfile.Field -and
            $refusal.Message.StartsWith($invalidComputerProfile.Message, [StringComparison]::Ordinal)) (
            'Invalid computer-family input lost its precise admission diagnostic.'
        )
    }
    Assert-DomainAttempts ''

    [DomainAssessmentFixture]::Reset('FamiliesHeldPage', 2)
    $held = $mixedAssessment.Scan($mixedPlan, $credential)
    Assert-DomainAttempts 'Identity|Users|Computers'
    Assert-DomainFixture ($held.Status -ceq 'Limited' -and
        ($held.GetDomainEvaluation().Collection.GetFamilyEvidence().Reason -join '|') -ceq 'DirectoryReadUnavailable|DirectoryReadUnavailable') (
        'A selected Domain family bypassed the held default transport.'
    )
    'PASS packaged Domain selected object family evaluation via ' + $Loader

    [DomainAssessmentFixture]::Reset('FamiliesGroupsComplete', 2)
    $groupProfile = New-SelectedFamilyProfile @('Groups')
    $groupAssessment = (New-ADAnalyzer -DirectoryProfile $groupProfile).Assessment
    $groupPlan = $groupAssessment.Plan()
    Assert-DomainAttempts ''
    $groupProfile.ObjectFamilies[0] = 'Users'
    $groupRequest = $groupPlan.GetDomainRequests()[0]
    Assert-DomainFixture ($groupPlan.GetDomainSettings().Checks.Count -eq 0 -and
        $groupRequest.Operation -ceq 'ReadDomainGroupPage' -and $null -eq $groupRequest.ContinuationToken) (
        'Group inventory did not retain its inert inventory-only Plan.'
    )

    $fullTrace = 'Identity|Groups:initial|Groups:next'
    $firstGroup = [guid]'c129172e-e81b-4897-91ae-f7ca4df44b36'
    $secondGroup = [guid]'5a0d2ecd-ea26-4827-bb6f-0e19cef64500'
    $groupCases = @(
        @{ Name = 'Complete'; Trace = $fullTrace; Reason = $null; Terminal = $true; Verified = $true; Observed = 2; Issued = 2 }
        @{ Name = 'Empty'; Trace = 'Identity|Groups:initial'; Reason = $null; Terminal = $true; Verified = $true; Observed = 0; Issued = 0 }
        @{ Name = 'Denied'; Trace = $fullTrace; Reason = 'DirectoryReadDenied'; Terminal = $false; Verified = $true; Observed = 1; Issued = 1 }
        @{ Name = 'Unverified'; Trace = $fullTrace; Reason = 'ReaderViewUnverified'; Terminal = $true; Verified = $false; Observed = 2; Issued = 1 }
        @{ Name = 'Repeated'; Trace = $fullTrace; Reason = 'PageContinuationRepeated'; Terminal = $false; Verified = $true; Observed = 1; Issued = 1 }
        @{ Name = 'Stale'; Trace = $fullTrace; Reason = 'DirectoryPageBindingMismatch'; Terminal = $false; Verified = $true; Observed = 1; Issued = 1 }
        @{ Name = 'Duplicates'; Trace = $fullTrace; Reason = 'SubjectIdentityAmbiguous'; Terminal = $true; Verified = $true; Observed = 2; Issued = 0 }
        @{ Name = 'WrongClass'; Trace = 'Identity|Groups:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'PolicyClass'; Trace = 'Identity|Groups:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'BlankClass'; Trace = 'Identity|Groups:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'WrongDomain'; Trace = 'Identity|Groups:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'Held'; Trace = 'Identity|Groups:initial'; Reason = 'DirectoryReadUnavailable'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
    )
    $previousRun = [guid]::Empty
    foreach ($case in $groupCases) {
        [DomainAssessmentFixture]::Reset(('FamiliesGroups' + $case.Name), 2)
        $groupResult = $groupAssessment.Scan($groupPlan, $credential)
        $groupReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($groupResult)
        $groupCollection = $groupReport.Evaluation.Collection
        $family = $groupCollection.GetFamilyEvidence()[0]
        $inventory = $groupReport.GetGroups()
        $status = if ($null -eq $case.Reason) { 'Complete' } else { 'Limited' }
        Assert-DomainAttempts $case.Trace
        Assert-DomainFixture ($groupReport.Evaluation.Checks.Count -eq 0 -and
            $groupResult.Status -ceq $status -and $groupCollection.RunId -ne $previousRun -and
            $family.ObjectFamily -ceq 'Groups' -and $family.Reason -ceq $case.Reason -and
            $family.TerminalPage -eq $case.Terminal -and $family.ReaderViewVerified -eq $case.Verified -and
            $groupCollection.ObservedRowCount -eq $case.Observed -and $inventory.Count -eq $case.Issued -and
            $inventory.GetType().GetGenericArguments()[0].FullName -ceq 'ADAnalyzer.Assessment.GroupRecord') (
            "Group inventory did not preserve qualification and issued shape for $($case.Name)."
        )
        if ($inventory.Count -ge 1) {
            Assert-DomainFixture ($inventory[0].ObjectGuid -eq $firstGroup -and
                $inventory[0].DistinguishedName -ceq 'CN=First,OU=Groups,DC=domain,DC=fixture,DC=invalid') (
                'Group inventory did not retain the first qualified identity after the source array changed.'
            )
        }
        if ($inventory.Count -eq 2) {
            Assert-DomainFixture ($inventory[1].ObjectGuid -eq $secondGroup) 'Group inventory changed page order.'
        }
        $previousRun = $groupCollection.RunId
    }
    'PASS packaged Domain object class and category qualification via ' + $Loader

    $groupUserProfile = New-SelectedFamilyProfile @('Groups', 'Users')
    $groupUserProfile.MaximumPages = 3
    $groupUserAssessment = (New-ADAnalyzer -DirectoryProfile $groupUserProfile).Assessment
    $groupUserPlan = $groupUserAssessment.Plan()
    [DomainAssessmentFixture]::Reset('FamiliesGroupsCrossIdentity', 2)
    $cross = [ADAnalyzer.Assessment.Reports]::ForDomainScan($groupUserAssessment.Scan($groupUserPlan, $credential))
    Assert-DomainAttempts ($fullTrace + '|Users')
    $crossEvidence = $cross.Evaluation.Collection.GetFamilyEvidence()
    Assert-DomainFixture ($cross.Evaluation.Status -ceq 'Limited' -and
        ($crossEvidence.ObjectFamily -join '|') -ceq 'Groups|Users' -and
        ($crossEvidence.Reason -join '|') -ceq 'SubjectIdentityAmbiguous|SubjectIdentityAmbiguous' -and
        $cross.Evaluation.Checks.Count -eq 2 -and $cross.Evaluation.Checks[0].Results[0].Outcome -ceq 'Unknown' -and
        $cross.GetGroups().Count -eq 1 -and $cross.GetGroups()[0].ObjectGuid -eq $secondGroup) (
        'Contradictory stable identity counted as independently qualified Group and User evidence.'
    )

    $groupUserProfile.MaximumRows = 2
    $boundedGroupUser = (New-ADAnalyzer -DirectoryProfile $groupUserProfile).Assessment
    [DomainAssessmentFixture]::Reset('FamiliesGroupsComplete', 2)
    $capped = [ADAnalyzer.Assessment.Reports]::ForDomainScan(
        $boundedGroupUser.Scan($boundedGroupUser.Plan(), $credential)
    )
    Assert-DomainAttempts ($fullTrace + '|Users')
    $cappedFamily = $capped.Evaluation.Collection.GetFamilyEvidence()
    Assert-DomainFixture ($cappedFamily[0].Coverage -ceq 'Complete' -and
        $cappedFamily[1].Reason -ceq 'RowBudgetExhausted' -and $capped.GetGroups().Count -eq 2 -and
        $capped.Evaluation.Collection.ObservedRowCount -eq 2) (
        'Group inventory did not share the admitted-row budget with account checks.'
    )
    'PASS packaged Domain Group inventory qualification, coverage and shared limits via ' + $Loader

    [DomainAssessmentFixture]::Reset('FamiliesGposComplete', 2)
    $gpoProfile = New-SelectedFamilyProfile @('GPOs')
    $gpoAssessment = (New-ADAnalyzer -DirectoryProfile $gpoProfile).Assessment
    $gpoPlan = $gpoAssessment.Plan()
    Assert-DomainAttempts ''
    $gpoRequest = $gpoPlan.GetDomainRequests()[0]
    Assert-DomainFixture ($gpoPlan.GetDomainSettings().Checks.Count -eq 0 -and
        $gpoRequest.Operation -ceq 'ReadDomainGpoPage' -and $null -eq $gpoRequest.ContinuationToken) (
        'GPO metadata discovery did not retain its inert inventory-only Plan.'
    )

    $gpoTrace = 'Identity|GPOs:initial|GPOs:next'
    $firstGpoDirectoryGuid = [guid]'246988a7-e3cb-481e-972f-63a191a06eb3'
    $firstGpoPolicyGuid = [guid]'2d21f96b-6616-47b0-bbb2-d77643cf5e6c'
    $secondGpoPolicyGuid = [guid]'45d9bdcd-e7dd-4519-9fe4-5ff97eeec21a'
    $gpoCases = @(
        @{ Name = 'Complete'; Trace = $gpoTrace; Reason = $null; Terminal = $true; Verified = $true; Observed = 2; Issued = 2 }
        @{ Name = 'Empty'; Trace = 'Identity|GPOs:initial'; Reason = $null; Terminal = $true; Verified = $true; Observed = 0; Issued = 0 }
        @{ Name = 'Denied'; Trace = $gpoTrace; Reason = 'DirectoryReadDenied'; Terminal = $false; Verified = $true; Observed = 1; Issued = 1 }
        @{ Name = 'Unverified'; Trace = $gpoTrace; Reason = 'ReaderViewUnverified'; Terminal = $true; Verified = $false; Observed = 2; Issued = 1 }
        @{ Name = 'Repeated'; Trace = $gpoTrace; Reason = 'PageContinuationRepeated'; Terminal = $false; Verified = $true; Observed = 1; Issued = 1 }
        @{ Name = 'Stale'; Trace = $gpoTrace; Reason = 'DirectoryPageBindingMismatch'; Terminal = $false; Verified = $true; Observed = 1; Issued = 1 }
        @{ Name = 'DirectoryDuplicate'; Trace = $gpoTrace; Reason = 'SubjectIdentityAmbiguous'; Terminal = $true; Verified = $true; Observed = 2; Issued = 0 }
        @{ Name = 'PolicyDuplicate'; Trace = $gpoTrace; Reason = 'PolicyIdentityAmbiguous'; Terminal = $true; Verified = $true; Observed = 2; Issued = 0 }
        @{ Name = 'WrongClass'; Trace = 'Identity|GPOs:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'WrongContainer'; Trace = 'Identity|GPOs:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'WrongPolicy'; Trace = 'Identity|GPOs:initial'; Reason = 'DomainFamilyEvidenceUnverified'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
        @{ Name = 'Held'; Trace = 'Identity|GPOs:initial'; Reason = 'DirectoryReadUnavailable'; Terminal = $false; Verified = $false; Observed = 0; Issued = 0 }
    )
    $priorGpoRun = [guid]::Empty
    foreach ($case in $gpoCases) {
        [DomainAssessmentFixture]::Reset(('FamiliesGpos' + $case.Name), 2)
        $gpoResult = $gpoAssessment.Scan($gpoPlan, $credential)
        $gpoReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($gpoResult)
        $gpoCollection = $gpoReport.Evaluation.Collection
        $family = $gpoCollection.GetFamilyEvidence()[0]
        $inventory = $gpoReport.GetGpos()
        $status = if ($null -eq $case.Reason) { 'Complete' } else { 'Limited' }
        Assert-DomainAttempts $case.Trace
        Assert-DomainFixture ($gpoReport.Evaluation.Checks.Count -eq 0 -and $gpoReport.GetGroups().Count -eq 0 -and
            $gpoResult.Status -ceq $status -and $gpoCollection.RunId -ne $priorGpoRun -and
            $family.ObjectFamily -ceq 'GPOs' -and $family.Reason -ceq $case.Reason -and
            $family.TerminalPage -eq $case.Terminal -and $family.ReaderViewVerified -eq $case.Verified -and
            $gpoCollection.ObservedRowCount -eq $case.Observed -and $inventory.Count -eq $case.Issued -and
            $inventory.GetType().GetGenericArguments()[0].FullName -ceq 'ADAnalyzer.Assessment.GpoRecord') (
            "GPO metadata did not preserve qualification and issued shape for $($case.Name)."
        )
        if ($inventory.Count -ge 1) {
            $publicNames = $inventory[0].GetType().GetProperties().Name | Sort-Object
            Assert-DomainFixture ($inventory[0].ObjectGuid -eq $firstGpoDirectoryGuid -and
                $inventory[0].PolicyGuid -eq $firstGpoPolicyGuid -and $inventory[0].DistinguishedName -ceq
                'CN={2D21F96B-6616-47B0-BBB2-D77643CF5E6C},CN=Policies,CN=System,DC=domain,DC=fixture,DC=invalid' -and
                ($publicNames -join '|') -ceq 'DistinguishedName|ObjectGuid|PolicyGuid') (
                'GPO metadata lost its distinct authoritative identities or published additional record fields.'
            )
        }
        if ($inventory.Count -eq 2) {
            Assert-DomainFixture ($inventory[1].PolicyGuid -eq $secondGpoPolicyGuid) 'GPO inventory changed page order.'
        }
        $priorGpoRun = $gpoCollection.RunId
    }

    [DomainAssessmentFixture]::Reset('WrongDirectory', 2)
    $wrongGpoSource = $gpoAssessment.Scan($gpoPlan, $credential).GetDomainEvaluation()
    Assert-DomainAttempts 'Identity'
    Assert-DomainFixture ($wrongGpoSource.Collection.Reason -ceq 'DirectoryIdentityMismatch') (
        'GPO metadata acquired a policy page for a mismatched directory source.'
    )

    $gpoComputerProfile = New-SelectedFamilyProfile @('Computers', 'GPOs')
    $gpoComputerProfile.MaximumPages = 3
    $gpoComputerAssessment = (New-ADAnalyzer -DirectoryProfile $gpoComputerProfile).Assessment
    $gpoComputerPlan = $gpoComputerAssessment.Plan()
    [DomainAssessmentFixture]::Reset('FamiliesGposCrossIdentity', 2)
    $crossGpo = [ADAnalyzer.Assessment.Reports]::ForDomainScan($gpoComputerAssessment.Scan($gpoComputerPlan, $credential))
    Assert-DomainAttempts 'Identity|Computers|GPOs:initial|GPOs:next'
    $crossGpoEvidence = $crossGpo.Evaluation.Collection.GetFamilyEvidence()
    Assert-DomainFixture ($crossGpo.Evaluation.Status -ceq 'Limited' -and
        ($crossGpoEvidence.ObjectFamily -join '|') -ceq 'Computers|GPOs' -and
        ($crossGpoEvidence.Reason -join '|') -ceq 'SubjectIdentityAmbiguous|SubjectIdentityAmbiguous' -and
        $crossGpo.Evaluation.Checks.Count -eq 1 -and $crossGpo.Evaluation.Checks[0].Results[0].Outcome -ceq 'Unknown' -and
        $crossGpo.GetGpos().Count -eq 1 -and $crossGpo.GetGpos()[0].PolicyGuid -eq $secondGpoPolicyGuid) (
        'A duplicated directory identity qualified both a computer and a policy.'
    )

    $gpoComputerProfile.MaximumRows = 3
    $cappedGpoComputer = (New-ADAnalyzer -DirectoryProfile $gpoComputerProfile).Assessment
    [DomainAssessmentFixture]::Reset('FamiliesGposComplete', 2)
    $cappedGpo = [ADAnalyzer.Assessment.Reports]::ForDomainScan(
        $cappedGpoComputer.Scan($cappedGpoComputer.Plan(), $credential)
    )
    Assert-DomainAttempts 'Identity|Computers|GPOs:initial|GPOs:next'
    $cappedGpoEvidence = $cappedGpo.Evaluation.Collection.GetFamilyEvidence()
    Assert-DomainFixture ($cappedGpoEvidence[0].Coverage -ceq 'Complete' -and
        $cappedGpoEvidence[1].Reason -ceq 'RowBudgetExhausted' -and $cappedGpo.GetGpos().Count -eq 1 -and
        $cappedGpo.Evaluation.Collection.ObservedRowCount -eq 3) (
        'GPO metadata did not share the admitted-row bound with the computer rule.'
    )

    $inventoryProfile = New-SelectedFamilyProfile @('GPOs', 'Groups')
    $inventoryProfile.MaximumPages = 4
    $inventoryAssessment = (New-ADAnalyzer -DirectoryProfile $inventoryProfile).Assessment
    [DomainAssessmentFixture]::Reset('FamiliesGposComplete', 2)
    $jointInventory = [ADAnalyzer.Assessment.Reports]::ForDomainScan(
        $inventoryAssessment.Scan($inventoryAssessment.Plan(), $credential)
    )
    Assert-DomainAttempts ($gpoTrace + '|Groups:initial|Groups:next')
    Assert-DomainFixture ($jointInventory.Evaluation.Checks.Count -eq 0 -and
        $jointInventory.GetGroups().Count -eq 2 -and $jointInventory.GetGpos().Count -eq 2) (
        'The jointly selected inventories required artificial checks or used the wrong projections.'
    )
    'PASS packaged Domain GPO metadata acquisition, identity and coverage via ' + $Loader

    [DomainAssessmentFixture]::Reset('FamiliesGroupsComplete', 2)
    $largeFamilyProfile = New-SelectedFamilyProfile @('Users', 'Groups')
    $largeFamilyProfile.PageSize = 128
    $largeFamilyProfile.MaximumPages = 1024
    $largeFamilyProfile.MaximumRows = 131072
    $largeFamilyPlan = (New-ADAnalyzer -DirectoryProfile $largeFamilyProfile).Assessment.Plan()
    Assert-DomainFixture ($largeFamilyPlan.GetDomainSettings().GetMaximumRows() -eq 131072 -and
        ($largeFamilyPlan.GetDomainSettings().GetObjectFamilies() -join '|') -ceq 'Users|Groups' -and
        ($largeFamilyPlan.GetDomainRequests().PageSize -join '|') -ceq '128|128') (
        'The explicit multi-family row limit did not bind to the frozen Plan.'
    )
    foreach ($invalidCapacity in @(
            @{ Families = @('Users', 'Groups'); Pages = 1024; Rows = 131073 }
            @{ Families = @('Users', 'Groups'); Pages = 800; Rows = 110000 }
            @{ Families = @('Users'); Pages = 1024; Rows = 100001 }
        )) {
        $largeFamilyProfile.ObjectFamilies = $invalidCapacity.Families
        $largeFamilyProfile.MaximumPages = $invalidCapacity.Pages
        $largeFamilyProfile.MaximumRows = $invalidCapacity.Rows
        $refusal = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $largeFamilyProfile
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($refusal -is [ArgumentException] -and $refusal.ParamName -ceq 'MaximumRows') (
            'The expanded budget exceeded the approved page envelope or a single-family limit.'
        )
    }
    Assert-DomainAttempts ''
    'PASS packaged Domain explicit shared capacity admission via ' + $Loader

    [DomainAssessmentFixture]::Reset('DynamicSparse', 128)
    $automaticProfile = New-SelectedFamilyProfile @('Users')
    $automaticProfile.Remove('MaximumPages')
    $automaticProfile.Remove('PageSize')
    $automatic = (New-ADAnalyzer -DirectoryProfile $automaticProfile).Assessment
    $automaticPlan = $automatic.Plan()
    Assert-DomainPlan $automaticPlan 128 0
    Assert-DomainFixture ($automaticPlan.GetDomainSettings().UsesAutomaticPaging() -and
        $automaticPlan.GetDomainSettings().GetMaximumRows() -eq 0 -and
        -not $expandedPlan.GetDomainSettings().UsesAutomaticPaging()) 'The Plan lost the paging policy.'
    Assert-DomainAttempts ''
    $automaticProfile.MaximumPages = 1
    $sparse = $automatic.Scan($automaticPlan, $credential)
    Assert-DomainCollection $sparse 'Complete' 1025 1025 1024
    $sparseCollection = $sparse.GetDomainEvaluation().Collection
    Assert-DomainFixture ($sparseCollection.Batches[1].RowCount -eq 0 -and
        $sparseCollection.Batches[2].FirstRowIndex -eq 1 -and
        $sparseCollection.GetFamilyEvidence()[0].TerminalPage -and
        ($sparse.GetDomainEvaluation().Checks[0].Results.Count -eq 1024 -and
            $sparse.GetDomainEvaluation().Checks[1].Results.Count -eq 1024)) 'Short or empty pages changed the approved scope.'
    Assert-DomainDecision $sparse 'expiry-fixture' ([guid]'00000001-0000-4000-8000-000000000401') 'ScopedNonfinding' 'PasswordNeverExpiresClear'
    Assert-DomainFixture ([DomainAssessmentFixture]::Attempts.Count -eq 1026) 'Unexpected provider work after terminal coverage.'

    [DomainAssessmentFixture]::Reset('DynamicStall', 128)
    $stalled = $automatic.Scan($automaticPlan, $credential)
    Assert-DomainCollection $stalled 'Limited' 32 31 0
    Assert-DomainFixture ($stalled.GetDomainEvaluation().Collection.Reason -ceq 'PageProgressUnavailable' -and
        [DomainAssessmentFixture]::Attempts.Count -eq 33) 'Empty nonterminal replies bypassed the progress guard.'

    [DomainAssessmentFixture]::Reset('DynamicLongName', 128)
    $longName = $automatic.Scan($automaticPlan, $credential)
    Assert-DomainFixture ($longName.GetDomainEvaluation().Collection.Reason -ceq 'PageFieldLimitExceeded') (
        'An oversized account selector reached automatic Domain evaluation.'
    )
    Assert-DomainCollection $longName 'Limited' 1 0 0
    Assert-DomainAttempts 'Identity|Page:initial'

    [DomainAssessmentFixture]::Reset('DynamicCharge', 128)
    $refusedPage = $automatic.Scan($automaticPlan, $credential)
    Assert-DomainCollection $refusedPage 'Limited' 2 1 1
    $refusedReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($refusedPage)
    Assert-DomainFixture ($refusedReport.GetGuidance()[0].Reason -ceq 'EvidenceBudgetExhausted' -and
        -not $refusedReport.Evaluation.Collection.GetFamilyEvidence()[0].TerminalPage -and
        $refusedReport.Evaluation.Checks[0].Results[0].Outcome -ceq 'Unknown' -and
        $refusedReport.Evaluation.Checks[1].Results[0].Outcome -ceq 'Unknown') (
        'A refused terminal page exposed partial data or implied absence.'
    )
    Assert-DomainAttempts 'Identity|Page:initial|Page:cursor-1'

    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    $continuationProfile = New-DomainFixtureProfile
    $continuationProfile.Remove('MaximumPages')
    $byResponse = (New-ADAnalyzer -DirectoryProfile $continuationProfile).Assessment
    $byResponsePlan = $byResponse.Plan()
    $dynamicEvidence = $byResponse.Collect($byResponsePlan, $credential)
    Assert-CompleteDomainDecisions ($byResponse.Evaluate($byResponsePlan, $dynamicEvidence))
    $rejected = $null
    try {
        $null = $assessment.Evaluate($plan, $dynamicEvidence)
    }
    catch {
        $rejected = $_.Exception.GetBaseException()
    }
    Assert-DomainFixture ($rejected -is [ArgumentException] -and $rejected.ParamName -ceq 'evidence') (
        'An explicitly bounded Plan accepted evidence acquired under a different paging policy.'
    )
    Assert-DomainAttempts $splitTrace
    [DomainAssessmentFixture]::Reset('RepeatedToken', 1)
    $cycle = $byResponse.Scan($byResponsePlan, $credential)
    Assert-DomainCollection $cycle 'Limited' 2 1 1
    Assert-DomainFixture ($cycle.GetDomainEvaluation().Collection.Reason -ceq 'PageContinuationRepeated') (
        'A repeated continuation was reissued under automatic paging.'
    )
    Assert-DomainAttempts $splitTrace
    [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
    $mixedAutomatic = New-SelectedFamilyProfile @('Users', 'Computers')
    $mixedAutomatic.Remove('MaximumPages')
    $byFamily = (New-ADAnalyzer -DirectoryProfile $mixedAutomatic).Assessment
    $familyScan = $byFamily.Scan($byFamily.Plan(), $credential)
    Assert-DomainFixture ($familyScan.Status -ceq 'Complete' -and
        ($familyScan.GetDomainEvaluation().Collection.GetFamilyEvidence().ObservedRowCount -join '|') -ceq '1|2') (
        'The automatic scan lost a selected family.'
    )
    Assert-DomainAttempts 'Identity|Users|Computers'

    [DomainAssessmentFixture]::Reset('FamiliesGposComplete', 2)
    $allFamilies = New-SelectedFamilyProfile @('Users', 'Groups', 'Computers', 'GPOs')
    $allFamilies.Remove('MaximumPages')
    $combined = (New-ADAnalyzer -DirectoryProfile $allFamilies).Assessment
    $combinedPlan = $combined.Plan()
    Assert-DomainAttempts ''
    $observed = $combined.Collect($combinedPlan, $credential)
    $combinedReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($combined.Evaluate($combinedPlan, $observed))
    Assert-DomainFixture ($combinedReport.Evaluation.Status -ceq 'Complete' -and
        $combinedReport.GetGroups().Count -eq 2 -and $combinedReport.GetGpos().Count -eq 2 -and
        ($combinedReport.Evaluation.Collection.GetFamilyEvidence().ObservedRowCount -join '|') -ceq '1|2|2|2') (
        'An automatic scan lost evidence or shared a continuation between families.'
    )
    Assert-DomainAttempts 'Identity|Users|Groups:initial|Groups:next|Computers|GPOs:initial|GPOs:next'
    [DomainAssessmentFixture]::Reset('FamiliesGroupsDenied', 2)
    $partial = $combined.Scan($combinedPlan, $credential).GetDomainEvaluation()
    $coverage = $partial.Collection.GetFamilyEvidence()
    Assert-DomainFixture ($partial.Status -ceq 'Limited' -and $coverage[1].Reason -ceq 'DirectoryReadDenied' -and
        ($coverage.Coverage -join '|') -ceq 'Complete|Limited|Complete|Complete') (
        'A denied continuation hid the failure or prevented independent work.'
    )
    Assert-DomainAttempts 'Identity|Users|Groups:initial|Groups:next|Computers|GPOs:initial|GPOs:next'

    [DomainAssessmentFixture]::Reset('SplitPage', 1)
    foreach ($invalid in @(@{ MaximumPages = 0 }, @{ MaximumPages = $null }, @{ MaximumRows = 1 },
            @{ PageSize = 0 }, @{ PageSize = '128' }, @{ PageSize = 129 })) {
        $invalidProfile = New-DomainFixtureProfile
        $invalidProfile.Remove('MaximumPages')
        foreach ($field in $invalid.Keys) {
            $invalidProfile[$field] = $invalid[$field]
        }
        $rejected = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $invalidProfile
        }
        catch {
            $rejected = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($rejected -is [ArgumentException]) 'An invalid explicit limit selected automatic paging.'
    }
    Assert-DomainAttempts ''
    'PASS packaged Domain automatic paging, partial replies and pressure limits via ' + $Loader

    # Compare with the route fingerprint issued before optional limits existed.
    $routeType = [ADAnalyzer.Assessment.ScanCoordinator].GetNestedType('Route', 'NonPublic')
    $fingerprint = $routeType.GetMethod('FingerprintDomainPlan', [Reflection.BindingFlags]'NonPublic, Static')
    $seenKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in 'Default', 'MaximumAllocationBytes', 'MaximumProviderAttempts', 'DeadlineMilliseconds') {
        $profile = New-SelectedFamilyProfile @('Users', 'Groups', 'GPOs')
        $profile.Remove('MaximumPages')
        if ($name -cne 'Default') {
            $profile.Limits = @{ $name = 2000000 }
        }
        $routePlan = (New-ADAnalyzer -DirectoryProfile $profile).Assessment.Plan()
        $key = [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($routePlan)))
        Assert-DomainFixture ($seenKeys.Add($key)) 'A changed budget reused an existing admission identity.'
        if ($name -ceq 'Default') {
            Assert-DomainFixture ($key -ceq 'l/fUoYLYWrJJgQWa7t/TSZaGki0j6ShzytiD3V6EbpY=') (
                'Adding optional Domain limits changed an existing admission identity.'
            )
        }
    }

    $duplicateLimits = [hashtable]::new([StringComparer]::Ordinal)
    $duplicateLimits.Add('MaximumProviderAttempts', 1)
    $duplicateLimits.Add('maximumproviderattempts', 2)
    $computed = [pscustomobject]@{}
    $computed | Add-Member -MemberType ScriptProperty -Name Value -Value {
        [DomainAssessmentFixture]::ComputedReads++
        1
    }
    [DomainAssessmentFixture]::ComputedReads = 0
    foreach ($invalidLimits in @(
        $duplicateLimits
        @{ MaximumAllocationBytes = $null }
        @{ MaximumProviderAttempts = 1.25 }
        @{ MaximumProviderAttempts = $computed }
        @{}
        @{ DeadlineMilliseconds = 0 }
        @{ MaximumAllocationBytes = 536870913 }
        @{ MaximumProviderAttempts = -1 }
        @{ MaximumProviderAttempts = '3' }
        @{ Unknown = 1 }
    )) {
        $rejected = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile (New-BudgetProfile $invalidLimits)
        }
        catch {
            $rejected = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($rejected -is [ArgumentException]) 'An invalid limit silently removed a bound.'
    }
    Assert-DomainAttempts ''

    Assert-DomainFixture ([DomainAssessmentFixture]::ComputedReads -eq 0) 'Budget validation executed supplied code.'
    $noRoom = New-BudgetProfile @{ MaximumAllocationBytes = 1 }
    $refusing = (New-ADAnalyzer -DirectoryProfile $noRoom).Assessment
    $noRoomPlan = $refusing.Plan()
    $emptyCapture = $refusing.Collect($noRoomPlan, $credential)
    Assert-DomainCaptureMetadata $emptyCapture $false $false 'Limited' 'AllocationBudgetExhausted'
    foreach ($emptyScan in @(
        $refusing.Evaluate($noRoomPlan, $emptyCapture)
        $refusing.Scan($noRoomPlan, $credential)
    )) {
        Assert-DomainCollection $emptyScan 'Limited' 0 0 0
        $emptyCollection = $emptyScan.GetDomainEvaluation().Collection
        Assert-DomainFixture (
            $emptyCollection.Reason -ceq 'AllocationBudgetExhausted' -and
            $emptyCollection.GetBudgetUsage().ProviderAttempts -eq 0 -and
            $emptyCollection.GetBudgetUsage().PeakReservedBytes -eq 0
        ) 'An unavailable identity reservation admitted provider work.'
    }
    Assert-DomainAttempts ''

    $workerBudgetCases = 0
    # Each operation has just one binding limit. The complete cases also warm both routes.
    foreach ($variant in @(
        @{
            Limits = @{ MaximumProviderAttempts = 6 }
            Scenario = 'FamiliesComplete'
        }
        @{
            Limits = @{ MaximumProviderAttempts = 3 }
            Scenario = 'FamiliesComplete'
            Reason = 'ProviderAttemptLimitExceeded'
        }
        @{
            Limits = @{ MaximumProviderAttempts = 3 }
            Scenario = 'FamiliesComplete'
            Reason = 'ProviderAttemptLimitExceeded'
            Bounded = $true
        }
        @{
            Limits = @{ MaximumAllocationBytes = 420000 }
            Scenario = 'FamiliesComplete'
        }
        @{
            Limits = @{ MaximumAllocationBytes = 420000 }
            Scenario = 'FamiliesBudgetWide'
            Reason = 'AllocationBudgetExhausted'
        }
        @{
            Limits = @{ DeadlineMilliseconds = 2000 }
            Scenario = 'FamiliesBudgetDeadline'
            Reason = 'DeadlineExceeded'
        }
    )) {
        [DomainAssessmentFixture]::Reset($variant.Scenario, 2)
        $definition = New-BudgetProfile $variant.Limits ([bool]$variant['Bounded'])
        $budgetAssessment = (New-ADAnalyzer -DirectoryProfile $definition).Assessment
        $budgetPlan = $budgetAssessment.Plan()
        $bound = @($variant.Limits.Keys)[0]
        $definition.Limits[$bound] = 1
        Assert-DomainFixture (
            $budgetPlan.GetDomainSettings().GetLimits().$bound -eq $variant.Limits[$bound] -and
            $budgetPlan.GetDomainSettings().UsesAutomaticPaging() -eq (-not $variant['Bounded'])
        ) 'Plan lost its original paging policy or shared a mutable budget.'
        Assert-DomainAttempts ''
        $expectedReason = $variant['Reason']
        $budgetScan = $budgetAssessment.Scan($budgetPlan, $credential)
        Assert-BudgetResult $budgetScan $expectedReason 'Scan'

        [DomainAssessmentFixture]::Reset($variant.Scenario, 2)
        $capture = $budgetAssessment.Collect($budgetPlan, $credential)
        $traceBeforeEvaluation = [DomainAssessmentFixture]::Attempts.ToArray() -join '|'
        $coverage = if ($expectedReason) { 'Limited' } else { 'Complete' }
        Assert-DomainCaptureMetadata $capture $true (-not $expectedReason) $coverage $expectedReason
        $standalone = $budgetAssessment.Evaluate($budgetPlan, $capture)
        Assert-DomainAttempts $traceBeforeEvaluation
        Assert-BudgetResult $standalone $expectedReason 'Collect'
        $original = $budgetScan.GetDomainEvaluation().Collection
        $collected = $capture.GetDomainCollection()
        Assert-DomainFixture (
            [object]::ReferenceEquals($standalone.GetDomainEvaluation().Collection, $collected) -and
            $original.CollectionId -ne $collected.CollectionId -and
            $original.RunId -ne $collected.RunId -and
            $original.GetBudgetUsage().RetainedBytes -eq $collected.GetBudgetUsage().RetainedBytes -and
            $original.GetBudgetUsage().PeakReservedBytes -eq $collected.GetBudgetUsage().PeakReservedBytes
        ) 'Independent collection or offline evaluation changed admitted work or reused a previous operation.'

        if ($Loader -ceq 'Command' -and -not $ObserveInputs) {
            [DomainAssessmentFixture]::Reset($variant.Scenario, 2)
            $submitted = New-BudgetProfile $variant.Limits ([bool]$variant['Bounded'])
            $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $submitted).Assessment
            $workPlan = $workerAssessment.Plan()
            $submitted.Limits[$bound] = 1
            Assert-DomainFixture ($workPlan.GetDomainSettings().GetLimits().$bound -eq $variant.Limits[$bound] -and
                $workPlan.GetDomainSettings().UsesAutomaticPaging() -eq (-not $variant['Bounded'])) (
                'The worker did not detach the same limits and paging intent.'
            )
            Assert-DomainAttempts ''
            $held = $expectedReason -ceq 'DeadlineExceeded'
            if ($held) { [DomainAssessmentFixture]::ReleasePage.Reset() }
            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            if ($held) {
                try {
                    Assert-DomainFixture ([DomainAssessmentFixture]::PageHeld.Wait([timespan]::FromSeconds(20))) (
                        'No worker continuation reached the deadline barrier.'
                    )
                    $pending = $workerAssessment.Status($workerOperation)
                    Assert-DomainAttempts 'Identity|Users|Groups:initial|Groups:next'
                    Assert-DomainFixture ($pending.Admissions -eq 1 -and $pending.DirectoryReadAttempts -eq 4 -and
                        -not $pending.Settled -and -not $pending.ResultAvailable -and
                        -not [DomainAssessmentFixture]::ReleasePage.IsSet) 'The held worker falsely settled.'
                } finally { [DomainAssessmentFixture]::ReleasePage.Set() }
            }
            $issued = $workerAssessment.GetResult($workerOperation)
            Assert-BudgetResult $issued $expectedReason 'WorkerParity'
            $progress = $workerAssessment.Status($workerOperation)
            $actual = $issued.GetDomainEvaluation().Collection
            $usage = $actual.GetBudgetUsage()
            Assert-CatalogWorkerReads $usage.ProviderAttempts
            Assert-DomainFixture ($progress.Settled -and $progress.CleanupState -ceq 'Complete' -and
                $progress.ResultAvailable -and $progress.Admissions -eq 1 -and
                $progress.DirectoryReadAttempts -eq $usage.ProviderAttempts -and
                [object]::ReferenceEquals($workPlan, $issued.Plan) -and $workerOperation.Id -eq $actual.RunId -and
                $actual.RunId -ne $original.RunId -and $actual.RunId -ne $collected.RunId -and
                $actual.CollectionId -ne $original.CollectionId -and $actual.CollectionId -ne $collected.CollectionId) (
                'The budgeted worker reused a collection, changed identity or lost the cleanup charge.'
            )
            foreach ($field in 'ProviderAttempts','RetainedBytes','PeakScratchBytes','PeakReservedBytes') {
                Assert-DomainFixture ($usage.$field -eq $original.GetBudgetUsage().$field -and
                    $usage.$field -eq $collected.GetBudgetUsage().$field) "Budget drift for $bound/$expectedReason/$field."
            }
            $workerOperation.Dispose()
            $workerOperation = $null
            $workerBudgetCases++
        }
    }
    if ($Loader -ceq 'Command' -and -not $ObserveInputs) {
        Assert-DomainFixture ($workerBudgetCases -eq 6) 'A required budget comparison did not execute.'
        'PASS packaged Domain worker budget parity across six Scan and Collect comparisons'
    }
    'PASS packaged Domain independent deadline, attempt and allocation limits via ' + $Loader

    [DomainAssessmentFixture]::Reset('MembershipComplete', 2)
    foreach ($invalid in 'MissingGroups', 'MissingTarget', 'EmptyTarget', 'DuplicateTarget') {
        $inputProfile = New-MembershipProfile
        switch ($invalid) {
            'MissingGroups' {
                $inputProfile.ObjectFamilies = @('Users')
            }
            'MissingTarget' {
                $inputProfile.Checks[1].Remove('GroupGuid')
            }
            'EmptyTarget' {
                $inputProfile.Checks[1].GroupGuid = [guid]::Empty.ToString('D')
            }
            'DuplicateTarget' {
                $extra = $inputProfile.Checks[1].Clone()
                $extra.CheckId = 'duplicate-membership'
                $inputProfile.Checks += $extra
            }
        }
        $refusal = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $inputProfile
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($refusal -is [ArgumentException]) "Membership profile admitted $invalid."
    }
    $only = New-MembershipProfile
    $only.Checks = @($only.Checks[1])
    $membershipOnly = (New-ADAnalyzer -DirectoryProfile $only).Assessment.Plan()
    Assert-DomainFixture (
        ($membershipOnly.UserRequest.Properties -join '|') -ceq
            'objectGUID|objectClass|objectCategory|distinguishedName|objectSid|primaryGroupID|memberOf'
    ) 'A membership-only plan requested unrelated account fields.'
    $refusal = $null
    try {
        $null = $membershipOnly.UserRequest.CaptureMembershipLinks(
            [guid]::NewGuid(), 'S-1-5-21-1-2-3-1004', [guid[]]@(), $true
        )
    }
    catch {
        $refusal = $_.Exception.GetBaseException()
    }
    Assert-DomainFixture ($refusal -is [InvalidOperationException]) 'An undispatched Plan issued membership links.'
    $membershipProfile = New-MembershipProfile
    $membership = (New-ADAnalyzer -DirectoryProfile $membershipProfile).Assessment
    $membershipPlan = $membership.Plan()
    $membershipProfile.Checks[1].GroupGuid = '00000000-0000-0000-0000-000000000513'
    $settings = $membershipPlan.GetDomainSettings()
    Assert-DomainFixture (
        ($settings.GetObjectFamilies() -join '|') -ceq 'Users|Groups' -and
        $null -eq $settings.Checks[0].GetGroupGuid() -and
        $settings.Checks[1].GetGroupGuid() -eq [guid]'00000000-0000-0000-0000-000000000512'
    ) 'The selected membership target was lost or shared across checks.'
    Assert-DomainAttempts ''

    $declaredMembership = New-MembershipProfile
    $declaredMembership.Checks[0] = (New-DeclaredDomainProfile).Checks[0]
    $groupCheck = $declaredMembership.Checks[1]
    $groupCheck.DefinitionVersion = 1
    $groupCheck.Enabled = $true
    $groupCheck.Family = 'Users'
    $groupCheck.AppliesTo = 'All'
    $groupCheck.Operator = 'Contains'
    $groupCheck.Unit = 'Guid'
    $groupCheck.Expected = $groupCheck.GroupGuid
    $groupCheck.Remove('GroupGuid')
    $groupCheck.Severity = 'High'
    $groupCheck.Guidance = 'Review membership with the group owner.'
    [DomainAssessmentFixture]::Reset('MembershipComplete', 2)
    $declaredReader = (New-ADAnalyzer -DirectoryProfile $declaredMembership).Assessment
    $declaredPlan = $declaredReader.Plan()
    Assert-DomainAttempts ''
    $declaredResult = $declaredReader.Scan($declaredPlan, $credential)
    Assert-MembershipResult $declaredResult 'MembershipComplete'
    Assert-DomainReport $declaredResult 'Identity|Users:initial|Users:next|Groups:initial|Groups:next'

    # Obtain a genuine positive edge for the same user on a different dispatch.
    [DomainAssessmentFixture]::Reset('MembershipOriginal', 2)
    $positive = $membership.Scan($membershipPlan, $credential)
    $fourth = [guid]'00000000-0000-0000-0000-000000001004'
    Assert-DomainAttempts 'Identity|Users:initial|Users:next|Groups:initial|Groups:next'
    Assert-DomainDecision $positive 'prohibited-membership' $fourth 'Finding' 'DirectGroupMembership'
    $earlier = [DomainAssessmentFixture]::EarlierLinks
    Assert-DomainFixture ($null -ne $earlier) 'The replay control did not capture its original positive edge.'

    foreach ($scenario in @(
        'MembershipComplete'
        'MembershipDenied'
        'MembershipNestedDenied'
        'MembershipUnresolved'
        'MembershipForeign'
        'MembershipOversize'
        'MembershipReplay'
        'MembershipWrongSubject'
        'MembershipComplete'
    )) {
        [DomainAssessmentFixture]::Reset($scenario, 2)
        if ($scenario -ceq 'MembershipReplay') {
            [DomainAssessmentFixture]::EarlierLinks = $earlier
        }
        $membershipScan = $membership.Scan($membershipPlan, $credential)
        Assert-MembershipResult $membershipScan $scenario
        [DomainAssessmentFixture]::Reset($scenario, 2)
        if ($scenario -ceq 'MembershipReplay') {
            [DomainAssessmentFixture]::EarlierLinks = $earlier
        }
        $capture = $membership.Collect($membershipPlan, $credential)
        Assert-DomainAttempts 'Identity|Users:initial|Users:next|Groups:initial|Groups:next'
        Assert-DomainCaptureMetadata $capture $true $true 'Complete' $null
        $standalone = $membership.Evaluate($membershipPlan, $capture)
        Assert-MembershipResult $standalone $scenario
        Assert-DomainFixture (
            [object]::ReferenceEquals($standalone.GetDomainEvaluation().Collection, $capture.GetDomainCollection()) -and
            $capture.GetDomainCollection().CollectionId -ne $membershipScan.GetDomainEvaluation().Collection.CollectionId -and
            $standalone.GetDomainEvaluation().EvaluationId -ne $membershipScan.GetDomainEvaluation().EvaluationId
        ) 'Standalone membership decisions lost their own issued identities.'
    }
    [DomainAssessmentFixture]::Reset('MembershipComplete', 2)
    $multi = New-MembershipProfile
    $multi.Remove('Limits')
    $multi.MaximumPages = 4
    $secondary = $multi.Checks[1].Clone()
    $secondary.GroupGuid = '00000000-0000-0000-0000-000000000513'
    $secondary.CheckId = 'other-membership'
    $multi.Checks += $secondary
    $both = (New-ADAnalyzer -DirectoryProfile $multi).Assessment
    $bothPlan = $both.Plan()
    Assert-DomainAttempts ''
    $outcomes = $both.Scan($bothPlan, $credential)
    Assert-DomainCollection $outcomes 'Complete' 4 4 8 'Complete' 3
    Assert-DomainAttempts 'Identity|Users:initial|Users:next|Groups:initial|Groups:next'
    $answers = $outcomes.GetDomainEvaluation().Checks
    Assert-DomainFixture (
        ($answers[1].Results.Outcome -join '|') -ceq 'Finding|Finding|Finding|ScopedNonfinding' -and
        ($answers[2].Results.Outcome -join '|') -ceq 'ScopedNonfinding|Finding|Finding|Finding'
    ) 'Reachability leaked between configured membership targets.'
    # Offline evaluation and reporting share these decisions and family receipts.
    $shared = $outcomes.GetDomainEvaluation()
    $syncRoot = [Collections.ICollection].GetProperty('SyncRoot')
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($outcomes)
    $row = [ADAnalyzer.Assessment.UserRecord]::new(
        $fourth, 'CN=User,DC=example,DC=test', [string[]]@('user'), 'person', 512
    )
    foreach ($view in @(
        $shared.Collection.GetFamilyEvidence(), $shared.Collection.Batches,
        $shared.Checks, $answers[1].Results, $report.GetGuidance(), $row.ObjectClasses
    )) {
        Assert-DomainFixture ($syncRoot.GetValue($view) -isnot [Collections.IList]) (
            'A membership input or issued decision exposed its mutable backing storage.'
        )
    }
    'PASS packaged Domain primary, direct, nested and unverified membership via ' + $Loader

    if ($Loader -ceq 'Command') {
        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        $computed = [pscustomobject]@{
            RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        }
        $computed | Add-Member -MemberType ScriptProperty -Name CheckId -Value {
            [DomainAssessmentFixture]::ComputedReads++
            'added-check'
        }
        $unadmitted = New-DomainFixtureProfile
        $unadmitted.Checks[0] = $computed
        $refusal = $null
        try {
            $null = New-ADAnalyzer -UseScanWorker -WorkerProfile $unadmitted
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        Assert-DomainFixture ($refusal -is [ArgumentException] -and
            [DomainAssessmentFixture]::ComputedReads -eq 0 -and -not [DomainAssessmentFixture]::WorkerReady.IsSet) (
            'The worker intake evaluated a computed property or accepted an unsupported nested shape.'
        )
        Assert-DomainAttempts ''

        $profile = New-DomainFixtureProfile
        $submittedChecks = $profile.Checks
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $profile).Assessment
        $workPlan = $workerAssessment.Plan()
        Assert-DomainPlan $workPlan 1 2
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
            'The real packaged worker did not enter the synthetic preparation barrier.'
        )
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture ($progress.Admissions -eq 1 -and $progress.DirectoryReadAttempts -eq 0 -and -not $progress.Settled) (
            'The worker did not hold one detached Plan before sending provider requests.'
        )
        $submittedChecks[0].AllowPasswordNeverExpires = $true
        $submittedChecks[1].CheckId = 'replaced-check'
        $profile.SearchBase = 'DC=changed,DC=fixture,DC=invalid'
        $profile.PageSize = 2
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $workerScan = $workerAssessment.GetResult($workerOperation)
        Assert-DomainCollection $workerScan 'Complete' 2 2 2
        Assert-DomainBatches $workerScan @(1, 1)
        Assert-CompleteDomainDecisions $workerScan
        Assert-DomainFixture ([object]::ReferenceEquals($workerScan.Plan, $workPlan) -and
            $workerScan.GetDomainEvaluation().Collection.RunId -eq $workerOperation.Id -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [DomainAssessmentFixture]::CallerRunspace -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [guid]::Empty -and
            $workerAssessment.Status($workerOperation).DirectoryReadAttempts -eq 3) (
            'Worker returned the wrong Plan, repeated dispatch or acquired evidence outside its owned runspace.'
        )
        Assert-DomainReport $workerScan $splitTrace
        $workerOperation.Dispose()
        $workerOperation = $null

        foreach ($change in 'Check', 'RowBudget', 'Automatic') {
            [DomainAssessmentFixture]::Reset('SplitPage', 1)
            $changedProfile = New-DomainFixtureProfile
            if ($change -ceq 'Check') {
                $changedProfile.Checks[0].AllowPasswordNeverExpires = $true
            }
            elseif ($change -ceq 'Automatic') {
                $changedProfile.Remove('MaximumPages')
            }
            else {
                $changedProfile.MaximumRows = 1
            }
            [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($changedProfile)
            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            $failure = $null
            try {
                $null = $workerAssessment.GetResult($workerOperation)
            }
            catch {
                $failure = $_.Exception
            }
            $bindingRefusal = $false
            for ($cause = $failure; $null -ne $cause; $cause = $cause.InnerException) {
                $bindingRefusal = $bindingRefusal -or $cause.Message -match 'must use the approved profile'
            }
            $progress = $workerAssessment.Status($workerOperation)
            Assert-DomainFixture ($bindingRefusal -and [DomainAssessmentFixture]::ReplacementUsed -and
                $progress.Settled -and $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable) (
                'The worker accepted or failed to settle a changed rebind, or dispatched before refusing it.'
            )
            Assert-DomainAttempts ''
            $workerOperation.Dispose()
            $workerOperation = $null
        }
        'PASS packaged Domain detached worker intent and refused changed rebind'

        [DomainAssessmentFixture]::Reset('Configured', 1)
        $submitted = New-ConfiguredDomainProfile
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $submitted).Assessment
        $workPlan = $workerAssessment.Plan()
        Assert-ConfiguredDomainPlan $workPlan 1
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
            'The configured worker did not reach the preparation barrier.'
        )
        $submitted.Checks[0].AllowPasswordNeverExpires = $true
        $submitted.Checks[1].CheckId = 'changed-after-admission'
        $submitted.Checks = $submitted.Checks[1, 0]
        $submitted.ObjectFamilies[0] = 'Computers'
        Assert-ConfiguredDomainPlan $workPlan 1
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $result = $workerAssessment.GetResult($workerOperation)
        Assert-ConfiguredDomainResult $result $splitTrace @(1, 1) ''
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            [object]::ReferenceEquals($result.Plan, $workPlan) -and
            $result.GetDomainEvaluation().Collection.RunId -eq $workerOperation.Id -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [guid]::Empty -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [DomainAssessmentFixture]::CallerRunspace -and
            $progress.Admissions -eq 1 -and $progress.DirectoryReadAttempts -eq 3 -and $progress.Settled
        ) 'The configured worker lost the admitted plan, request counts or settlement.'
        $workerOperation.Dispose()
        $workerOperation = $null

        foreach ($change in 'Settings', 'Order', 'Projection', 'Limits') {
            [DomainAssessmentFixture]::Reset('Configured', 1)
            $changedProfile = New-ConfiguredDomainProfile
            switch ($change) {
                'Settings' {
                    $changedProfile.Checks[0].AllowPasswordNeverExpires = $true
                    $changedProfile.Checks[1].AllowPasswordNeverExpires = $false
                }
                'Order' {
                    $changedProfile.Checks = $changedProfile.Checks[1, 0, 2]
                }
                'Projection' {
                    $changedProfile.Checks = $changedProfile.Checks[0, 1]
                }
                'Limits' {
                    $changedProfile.Limits = @{ MaximumProviderAttempts = 1 }
                }
            }
            [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($changedProfile)
            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            $failure = $null
            try {
                $null = $workerAssessment.GetResult($workerOperation)
            }
            catch {
                $failure = $_.Exception.GetBaseException()
            }
            $progress = $workerAssessment.Status($workerOperation)
            Assert-DomainFixture (
                $failure -is [ArgumentException] -and $failure.ParamName -ceq 'expected' -and
                [DomainAssessmentFixture]::ReplacementUsed -and $progress.Settled -and
                $progress.Admissions -eq 1 -and $progress.Phase -ceq 'Failed' -and
                $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable
            ) "The worker failed to refuse changed $change before dispatch."
            Assert-DomainAttempts ''
            $workerOperation.Dispose()
            $workerOperation = $null
        }
        'PASS packaged Domain configured worker frozen settings and refused rebind'

        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        $submitted = New-DeclaredDomainProfile
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $submitted).Assessment
        $workPlan = $workerAssessment.Plan()
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
            'The declared checks did not reach the worker preparation barrier.'
        )
        $submitted.Checks[0].Expected = $true
        $submitted.Checks[2].Enabled = $true
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $result = $workerAssessment.GetResult($workerOperation)
        Assert-CompleteDomainDecisions $result
        Assert-DomainCollection $result 'Complete' 2 2 2
        Assert-DomainReport $result $splitTrace
        $workerOperation.Dispose()
        $workerOperation = $null

        # Compare distinct plans too. Substituting the worker's profile alone can fail on reference identity.
        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        $intentMethod = $workPlan.GetType().GetMethod('MatchesDomainIntent', [Reflection.BindingFlags]'NonPublic, Instance')
        $approved = [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($workPlan)))
        foreach ($change in 'Same', 'Policy', 'DisabledId') {
            $replacement = New-DeclaredDomainProfile
            if ($change -ceq 'Policy') { $replacement.Checks[0].Expected = $true }
            if ($change -ceq 'DisabledId') { $replacement.Checks[2].CheckId = 'other-next-logon' }
            $otherPlan = (New-ADAnalyzer -DirectoryProfile $replacement).Assessment.Plan()
            $otherKey = [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($otherPlan)))
            $same = $change -ceq 'Same'
            Assert-DomainFixture (
                $intentMethod.Invoke($workPlan, [object[]]@($otherPlan)) -eq $same -and
                ($approved -ceq $otherKey) -eq $same
            ) "The worker or coordinator failed to bind the declared policy for $change."
        }
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($replacement)
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        $failure = $null
        try {
            $null = $workerAssessment.GetResult($workerOperation)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $failure -is [ArgumentException] -and $failure.ParamName -ceq 'expected' -and
            [DomainAssessmentFixture]::ReplacementUsed -and $progress.Settled -and
            $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable
        ) 'A changed disabled declaration crossed the worker boundary.'
        Assert-DomainAttempts ''
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain declared worker and coordinator intent'

        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        $submitted = New-CatalogDomainProfile
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $submitted).Assessment
        $workPlan = $workerAssessment.Plan()
        $submitted.Checks[0].parameters.allowNeverExpires = $true
        $replacement = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($submitted)
        $changedPlan = (New-ADAnalyzer -DirectoryProfile $submitted).Assessment.Plan()
        Assert-DomainFixture (
            -not $intentMethod.Invoke($workPlan, [object[]]@($changedPlan)) -and
            [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($workPlan))) -cne
            [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($changedPlan)))
        ) 'Changed catalog parameters reused the approved worker or coordinator selection.'
        Assert-DomainAttempts ''
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        Assert-CatalogDomainUsers ($workerAssessment.GetResult($workerOperation)) 'SplitPage'
        $workerOperation.Dispose()
        $workerOperation = $null

        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        [DomainAssessmentFixture]::ReplacementProfile = $replacement
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        $failure = $null
        try { $null = $workerAssessment.GetResult($workerOperation) }
        catch { $failure = $_.Exception.GetBaseException() }
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $failure -is [ArgumentException] -and $failure.ParamName -ceq 'expected' -and
            [DomainAssessmentFixture]::ReplacementUsed -and $progress.Settled -and
            $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable
        ) 'Changed catalog policy dispatched a worker read.'
        Assert-DomainAttempts ''
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain catalog worker rebind'

        [DomainAssessmentFixture]::Reset('CatalogDisabledUser', 1)
        $submitted = New-FourCheckCatalogProfile
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $submitted).Assessment
        $workPlan = $workerAssessment.Plan()
        Assert-FourCheckCatalogPlan $workPlan
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        try {
            Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
                'The four-check worker did not reach the preparation barrier.'
            )
            $submitted.Checks[0].parameters.allowNeverExpires = $true
            $submitted.Checks[3].parameters.allowNeverExpires = $false
            $submitted.Checks[3].configuredCheckId = 'changed-after-admission'
            $submitted.Checks = $submitted.Checks[2, 1, 0]
            Assert-FourCheckCatalogPlan $workPlan
        }
        finally {
            [DomainAssessmentFixture]::ReleaseWorker.Set()
        }
        $result = $workerAssessment.GetResult($workerOperation)
        Assert-FourCheckCatalogResult $result
        Assert-CatalogWorkerReads 3
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            [object]::ReferenceEquals($result.Plan, $workPlan) -and
            $result.GetDomainEvaluation().Collection.RunId -eq $workerOperation.Id -and
            $progress.Admissions -eq 1 -and $progress.DirectoryReadAttempts -eq 3 -and
            $progress.Settled -and $progress.CleanupState -ceq 'Complete'
        ) 'The four-check scan lost worker ownership, exceeded its reads or did not settle.'
        $workerOperation.Dispose()
        $workerOperation = $null

        # Semantic intent and coordinator equality must bind the fourth check independently of profile identity.
        [DomainAssessmentFixture]::Reset('CatalogDisabledUser', 1)
        $approved = [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($workPlan)))
        foreach ($change in 'Same', 'Order', 'Disabled', 'Omitted', 'Limit', 'FourthId', 'Settings') {
            $candidate = New-FourCheckCatalogProfile
            switch ($change) {
                'Order' { $candidate.Checks = $candidate.Checks[0, 1, 3, 2] }
                'Disabled' { $candidate.Checks[3].enabled = $false }
                'Omitted' { $candidate.Checks = $candidate.Checks[0, 1, 2] }
                'Limit' { $candidate.Limits = @{ MaximumAllocationBytes = 524288 } }
                'FourthId' { $candidate.Checks[3].configuredCheckId = 'replacement-id' }
                'Settings' {
                    $swapped = $candidate
                    $candidate.Checks[0].parameters.allowNeverExpires = $true
                    $candidate.Checks[3].parameters.allowNeverExpires = $false
                }
            }
            $otherPlan = (New-ADAnalyzer -DirectoryProfile $candidate).Assessment.Plan()
            $otherKey = [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($otherPlan)))
            $same = $change -ceq 'Same'
            Assert-DomainFixture (
                $intentMethod.Invoke($workPlan, [object[]]@($otherPlan)) -eq $same -and
                ($approved -ceq $otherKey) -eq $same
            ) "Catalog worker or coordinator intent missed $change."
        }
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($swapped)
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        $failure = $null
        try { $null = $workerAssessment.GetResult($workerOperation) }
        catch { $failure = $_.Exception.GetBaseException() }
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $failure -is [ArgumentException] -and $failure.ParamName -ceq 'expected' -and
            [DomainAssessmentFixture]::ReplacementUsed -and $progress.Settled -and
            $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable
        ) 'Swapped catalog settings crossed the worker boundary.'
        Assert-DomainAttempts ''
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain worker four catalog checks over two pages and exact rebind'

        # Full first page, one requested user. The identity, scratch and evidence
        # envelopes total 272 KiB before adding the active configured decisions.
        $exact = [int](272KB + 4 * 512)
        foreach ($case in @(
            @{ Active = 4; Limit = $exact - 1; Pages = 0 }
            @{ Active = 4; Limit = $exact;     Pages = 1 }
            @{ Active = 3; Limit = $exact - 1; Pages = 1 }
        )) {
            [DomainAssessmentFixture]::Reset('CatalogDisabledUser', 1)
            $submitted = New-FourCheckCatalogProfile
            $active = $case.Active
            $submitted.Checks[3].enabled = $active -eq 4
            $submitted.Limits = @{ MaximumAllocationBytes = $case.Limit }
            $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $submitted).Assessment
            $workPlan = $workerAssessment.Plan()
            Assert-DomainAttempts ''
            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            $result = $workerAssessment.GetResult($workerOperation)
            $collection = $result.GetDomainEvaluation().Collection
            $usage = $collection.GetBudgetUsage()
            $progress = $workerAssessment.Status($workerOperation)
            $pages = $case.Pages
            Assert-DomainCollection $result 'Limited' $pages $pages $pages 'Limited' $active
            Assert-CatalogWorkerReads (1 + $pages)
            Assert-DomainFixture (
                $collection.Reason -ceq 'AllocationBudgetExhausted' -and
                $usage.ProviderAttempts -eq (1 + $pages) -and $progress.DirectoryReadAttempts -eq (1 + $pages) -and
                $progress.Settled -and $progress.CleanupState -ceq 'Complete'
            ) 'Catalog allocation refusal occurred after dispatch or lost the operation receipt.'
            if ($pages -eq 0) {
                Assert-DomainFixture ($usage.PeakReservedBytes -eq 128KB -and $usage.RetainedBytes -eq 0) (
                    'A refused catalog page consumed a reservation.'
                )
                Assert-DomainReport $result 'Identity'
            }
            else {
                Assert-DomainFixture ($usage.PeakReservedBytes -eq (272KB + $active * 512) -and $usage.RetainedBytes -gt 0) (
                    'The catalog page reservation must charge each active check exactly once.'
                )
                Assert-DomainDecision $result 'catalog-expiry' $first 'Finding' 'ConditionMet'
                Assert-DomainDecision $result 'playbook.attributes.password.not.required' $first 'Unknown' 'PageIncomplete'
                Assert-DomainDecision $result 'playbook.hygiene.disabled.user' $first 'Unknown' 'PageIncomplete'
                if ($active -eq 4) {
                    Assert-DomainDecision $result 'catalog-expiry-allowed' $first 'Unknown' 'PageIncomplete'
                    $fourCheckBytes = $usage.RetainedBytes
                }
                else {
                    Assert-DomainFixture (($fourCheckBytes - $usage.RetainedBytes) -eq 512) (
                        'The fourth active decision must add exactly 512 retained bytes for one row.'
                    )
                }
                Assert-DomainReport $result 'Identity|Page:initial'
            }
            $workerOperation.Dispose()
            $workerOperation = $null
        }
        'PASS packaged Domain worker catalog allocation before dispatch'

        [DomainAssessmentFixture]::Reset('MixedShort', 2)
        foreach ($field in 'ReaderIdentity', 'ReaderViewId', 'DirectoryAuthority', 'SourceId') {
            $bad = New-MixedWorkerProfile 'MixedShort'
            $bad.PopulationAuthorityId = $bad[$field].ToUpperInvariant()
            $failure = $null
            try { $null = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($bad) }
            catch { $failure = $_.Exception.GetBaseException() }
            Assert-DomainFixture ($failure -is [ArgumentException]) "Inventory authority reused $field."
            Assert-DomainAttempts ''
        }

        $ledger = New-MixedLedger
        foreach ($mode in $mixedModes) {
            $selected = New-MixedWorkerProfile $mode
            $expected = New-MixedExpectations $mode
            [DomainAssessmentFixture]::Reset($mode, $selected.PageSize)
            $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $selected).Assessment
            $workPlan = $workerAssessment.Plan()
            Assert-MixedIntent $workPlan $mode
            $workerOperation = $workerAssessment.Start($workPlan, $credential)
            $result = $workerAssessment.GetResult($workerOperation)
            $progress = $workerAssessment.Status($workerOperation)
            Assert-MixedWorkerResult $result $workerOperation $progress $workPlan $expected $mode
            if ($mode -ceq 'MixedFull') { $ordinaryMixed = Get-MixedCheckpointDecisions $result }
            Add-MixedReceipt $ledger $result $expected $mode
            $workerOperation.Dispose()
            $workerOperation = $null
        }

        [DomainAssessmentFixture]::Reset('MixedShort', 2)
        $selected = New-MixedWorkerProfile 'MixedShort'
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $selected).Assessment
        $workPlan = $workerAssessment.Plan()
        $selected.PopulationAuthorityId = 'changed-authority'
        $otherPlan = (New-ADAnalyzer -UseScanWorker -WorkerProfile $selected).Assessment.Plan()
        Assert-DomainFixture (
            -not $intentMethod.Invoke($workPlan, [object[]]@($otherPlan)) -and
            [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($workPlan))) -cne
            [Convert]::ToBase64String($fingerprint.Invoke($null, [object[]]@($otherPlan)))
        ) 'The worker or coordinator lost the bound population authority.'
        [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($selected)
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        $failure = $null
        try { $null = $workerAssessment.GetResult($workerOperation) }
        catch { $failure = $_.Exception.GetBaseException() }
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $failure -is [ArgumentException] -and $failure.ParamName -ceq 'expected' -and
            [DomainAssessmentFixture]::ReplacementUsed -and $progress.Settled -and
            $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable
        ) 'A rebound worker accepted a foreign population authority.'
        Assert-DomainAttempts ''
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain worker exact allocation and one-byte refusal'
        'PASS packaged Domain worker mixed population and decisions'
        Assert-MixedLedger $ledger 'Command worker'
        Test-GroupCatalog $module $credential
        Assert-DomainFixture ($script:MixedReportModes.Count -eq 37) 'Missing worker mixed report cases.'
        Assert-CatalogOriginRefusals 'Command worker'
        'PASS packaged Domain worker cohort and family window admission'
        Assert-DomainFixture ($script:MixedReportModes.Contains('MixedShort')) 'Missing worker page mutation probe.'
        'PASS packaged Domain worker retained captured row decisions after mutation'
        'PASS packaged Domain worker detached mixed object report and README'
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            Test-MixedCheckpoint $ordinaryMixed
        }
        Test-MixedReportStreams $module $credential
        Test-MixedDirectoryNames $module $credential
        'PASS packaged Domain worker distinguished name boundaries and retained peer evidence'
        'PASS packaged Domain worker incremental object streams'

        [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
        $budgetProfile = New-BudgetProfile @{ MaximumProviderAttempts = 3 }
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $budgetProfile).Assessment
        $workPlan = $workerAssessment.Plan()
        $budgetProfile.Limits.MaximumProviderAttempts = 6
        Assert-DomainAttempts ''
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        $result = $workerAssessment.GetResult($workerOperation)
        Assert-BudgetResult $result 'ProviderAttemptLimitExceeded' 'Worker'
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            [object]::ReferenceEquals($result.Plan, $workPlan) -and
            $result.GetDomainEvaluation().Collection.RunId -eq $workerOperation.Id -and
            $progress.Admissions -eq 1 -and $progress.DirectoryReadAttempts -eq 3 -and
            $progress.Settled -and $progress.CleanupState -ceq 'Complete'
        ) 'Worker charged a refused request or failed to settle the approved operation.'
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain worker stopped at its admitted attempt budget'

        [DomainAssessmentFixture]::Reset('MembershipDenied', 2)
        $workerProfile = New-MembershipProfile
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $workerProfile).Assessment
        $workPlan = $workerAssessment.Plan()
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(15))) (
            'The membership fixture did not reach the worker preparation barrier.'
        )
        $workerProfile.Checks[1].GroupGuid = '00000000-0000-0000-0000-000000000513'
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $result = $workerAssessment.GetResult($workerOperation)
        Assert-MembershipResult $result 'MembershipDenied'
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $progress.Settled -and $progress.DirectoryReadAttempts -eq 5 -and
            [object]::ReferenceEquals($result.Plan, $workPlan) -and
            $result.GetDomainEvaluation().Collection.RunId -eq $workerOperation.Id -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [DomainAssessmentFixture]::CallerRunspace
        ) 'The membership worker lost its own dispatch or mismatched the admitted intent.'
        $workerOperation.Dispose()
        $workerOperation = $null

        [DomainAssessmentFixture]::Reset('MembershipComplete', 2)
        [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($workerProfile)
        $workerOperation = $workerAssessment.Start($workPlan, $credential)
        $failure = $null
        try {
            $null = $workerAssessment.GetResult($workerOperation)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $failure -is [ArgumentException] -and $failure.ParamName -ceq 'expected' -and
            [DomainAssessmentFixture]::ReplacementUsed -and $progress.Settled -and
            $progress.Phase -ceq 'Failed' -and $progress.DirectoryReadAttempts -eq 0
        ) 'A changed membership target reached dispatch during worker rebind.'
        Assert-DomainAttempts ''
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain worker preserves the approved membership target'

        [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
        $managedProfile = New-SelectedFamilyProfile @('Computers', 'Users')
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $managedProfile).Assessment
        $mixedWorkPlan = $workerAssessment.Plan()
        Assert-DomainAttempts ''
        $changedCoordinatorPlan = $workerAssessment.Plan()
        $secondRequest = $changedCoordinatorPlan.GetDomainRequests()[1]
        $setFilter = $secondRequest.GetType().GetProperty('PopulationFilter').GetSetMethod($true)
        $null = $setFilter.Invoke($secondRequest, [object[]]@('unapproved-coordinator-family-selector'))
        Assert-DomainFixture ($mixedWorkPlan.GetDomainRequests()[1].PopulationFilter -cne
            $secondRequest.PopulationFilter) 'The fixture did not isolate the changed family selector.'
        $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
        try {
            $refusal = $null
            try {
                $coordinator.RegisterScan([guid]::NewGuid(), 'S-1-5-21-1-2-3-1001', $workerAssessment,
                    $changedCoordinatorPlan, $credential)
            }
            catch {
                $refusal = $_.Exception.GetBaseException()
            }
            Assert-DomainFixture ($refusal -is [InvalidOperationException] -and
                $refusal.Message.Contains('do not match the approved intent')) (
                'A changed family selector reached the coordinator registration boundary.'
            )
        }
        finally {
            $coordinator.Dispose()
        }
        Assert-DomainAttempts ''

        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($mixedWorkPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
            'The packaged explicit-family worker did not reach its preparation barrier.'
        )
        $managedProfile.ObjectFamilies[0] = 'Users'
        $managedProfile.Checks[0].CheckId = 'changed-after-intake'
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $mixedWorkerResult = $workerAssessment.GetResult($workerOperation)
        $workerEvidence = $mixedWorkerResult.GetDomainEvaluation().Collection.GetFamilyEvidence()
        Assert-DomainAttempts 'Identity|Computers|Users'
        Assert-DomainFixture (
            $mixedWorkerResult.Status -ceq 'Complete' -and
            [object]::ReferenceEquals($mixedWorkerResult.Plan, $mixedWorkPlan) -and
            ($workerEvidence.ObjectFamily -join '|') -ceq 'Computers|Users' -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [DomainAssessmentFixture]::CallerRunspace -and
            $workerAssessment.Status($workerOperation).DirectoryReadAttempts -eq 3
        ) 'Worker did not retain exact family order or performed unrelated acquisition.'
        $workerOperation.Dispose()
        $workerOperation = $null

        [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
        [DomainAssessmentFixture]::ReplacementProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile(
            (New-SelectedFamilyProfile @('Users', 'Computers'))
        )
        $workerOperation = $workerAssessment.Start($mixedWorkPlan, $credential)
        $failure = $null
        try {
            $null = $workerAssessment.GetResult($workerOperation)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture ($null -ne $failure -and [DomainAssessmentFixture]::ReplacementUsed -and
            $progress.Settled -and $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable) (
            'The worker accepted reordered family intent or dispatched before refusing it.'
        )
        Assert-DomainAttempts ''
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain detached object families and held coordination'

        $mixedWorker = $workerAssessment
        $legacyWorker = (New-ADAnalyzer -UseScanWorker -WorkerProfile (New-DomainFixtureProfile)).Assessment
        foreach ($drift in 'LegacyAlias', 'FamilyAlias', 'FamilyOrder', 'FamilyContinuation', 'FamilySelector') {
            $workerAssessment = $mixedWorker
            if ($drift -ceq 'LegacyAlias') {
                [DomainAssessmentFixture]::Reset('SplitPage', 1)
                $workerAssessment = $legacyWorker
            }
            else {
                [DomainAssessmentFixture]::Reset('FamiliesComplete', 2)
            }
            $originalPlan = $workerAssessment.Plan()
            $changedPlan = $workerAssessment.Plan()
            $requests = $changedPlan.GetDomainRequests()
            $setAlias = $changedPlan.GetType().GetProperty('UserRequest').GetSetMethod($true)
            $setRequests = $changedPlan.GetType().GetProperty(
                'DomainRequests', [Reflection.BindingFlags]'NonPublic,Instance'
            ).GetSetMethod($true)
            $continueRequest = $requests[0].GetType().GetMethod(
                'ForContinuation', [Reflection.BindingFlags]'NonPublic,Instance'
            )
            switch ($drift) {
                { $_ -in 'LegacyAlias', 'FamilyAlias' } {
                    $changedRequest = $continueRequest.Invoke($requests[0], [object[]]@('unapproved-fixture-token', $null))
                    $setAlias.Invoke($changedPlan, [object[]]@($changedRequest))
                    Assert-DomainFixture (-not [object]::ReferenceEquals($changedPlan.UserRequest, $requests[0]) -and
                        $changedPlan.UserRequest.ContinuationToken -ceq 'unapproved-fixture-token') (
                        'The fixture did not isolate the changed request alias.'
                    )
                }
                'FamilyOrder' {
                    $swapped = [ADAnalyzer.Assessment.DirectoryRequest[]]@($requests[1], $requests[0])
                    $replacement = [Collections.ObjectModel.ReadOnlyCollection[ADAnalyzer.Assessment.DirectoryRequest]]::new($swapped)
                    $setRequests.Invoke($changedPlan, [object[]]@(, $replacement))
                    $setAlias.Invoke($changedPlan, [object[]]@($swapped[0]))
                    Assert-DomainFixture (
                        ($changedPlan.GetDomainRequests().Operation -join '|') -ceq 'ReadDomainUserPage|ReadDomainComputerPage' -and
                        [object]::ReferenceEquals($changedPlan.UserRequest, $swapped[0])
                    ) 'The fixture did not change only family request order and its consistent alias.'
                }
                'FamilyContinuation' {
                    $changedRequest = $continueRequest.Invoke($requests[1], [object[]]@('unapproved-fixture-token', $null))
                    $changed = [ADAnalyzer.Assessment.DirectoryRequest[]]@($requests[0], $changedRequest)
                    $replacement = [Collections.ObjectModel.ReadOnlyCollection[ADAnalyzer.Assessment.DirectoryRequest]]::new($changed)
                    $setRequests.Invoke($changedPlan, [object[]]@(, $replacement))
                    Assert-DomainFixture ($changedPlan.GetDomainRequests()[1].ContinuationToken -ceq 'unapproved-fixture-token' -and
                        $null -eq $changedPlan.UserRequest.ContinuationToken) 'The fixture did not change only the second family request.'
                }
                'FamilySelector' {
                    $setSelector = $requests[1].GetType().GetProperty('PopulationFilter').GetSetMethod($true)
                    $setSelector.Invoke($requests[1], [object[]]@('unapproved-fixture-selector'))
                    Assert-DomainFixture ($changedPlan.GetDomainRequests()[1].PopulationFilter -ceq 'unapproved-fixture-selector' -and
                        $originalPlan.GetDomainRequests()[1].PopulationFilter -cne 'unapproved-fixture-selector') (
                        'The fixture did not isolate the changed selector from the original plan.'
                    )
                }
            }
            Assert-DomainFixture ([object]::ReferenceEquals($changedPlan.Profile, $originalPlan.Profile)) (
                'The structural worker probe did not retain the same approved Profile.'
            )
            Assert-DomainAttempts ''
            $workerOperation = $workerAssessment.Start($changedPlan, $credential)
            $failure = $null
            try {
                $null = $workerAssessment.GetResult($workerOperation)
            }
            catch {
                $failure = $_.Exception
            }
            $structuralRefusal = $false
            for ($cause = $failure; $null -ne $cause; $cause = $cause.InnerException) {
                if ($cause -is [ArgumentException] -and $cause.ParamName -ceq 'expected' -and
                    $cause.Message.StartsWith('The worker could not rebind the exact Domain plan.', [StringComparison]::Ordinal)) {
                    $structuralRefusal = $true
                }
            }
            $progress = $workerAssessment.Status($workerOperation)
            Assert-DomainFixture ($structuralRefusal -and [DomainAssessmentFixture]::WorkerReady.IsSet -and
                -not [DomainAssessmentFixture]::ReplacementUsed -and $progress.Admissions -eq 1 -and $progress.Settled -and
                $progress.Phase -ceq 'Failed' -and $progress.CleanupState -ceq 'Complete' -and
                $progress.DirectoryReadAttempts -eq 0 -and -not $progress.ResultAvailable) (
                "Same-profile request drift ($drift) did not fail the exact structural worker guard before provider use."
            )
            Assert-DomainAttempts ''
            $workerOperation.Dispose()
            $workerOperation = $null
        }
        'PASS packaged Domain worker rejected same-profile request drift before provider I/O'
        'PASS packaged Domain worker rejected explicit family request drift before provider I/O'

        [DomainAssessmentFixture]::Reset('FamiliesGroupsComplete', 2)
        $workerGroupProfile = New-SelectedFamilyProfile @('Groups')
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $workerGroupProfile).Assessment
        $workerGroupPlan = $workerAssessment.Plan()
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workerGroupPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
            'The Group worker did not reach the fixture preparation barrier.'
        )
        $workerGroupProfile.ObjectFamilies[0] = 'Users'
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $workerGroup = $workerAssessment.GetResult($workerOperation)
        $workerGroupReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($workerGroup)
        Assert-DomainAttempts $fullTrace
        Assert-DomainFixture ([object]::ReferenceEquals($workerGroup.Plan, $workerGroupPlan) -and
            $workerGroupReport.GetGroups().Count -eq 2 -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [DomainAssessmentFixture]::CallerRunspace -and
            $workerAssessment.Status($workerOperation).DirectoryReadAttempts -eq 3) (
            'The Group worker did not retain the original inventory intent or used an unexpected provider.'
        )
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain Group inventory worker retained admitted intent'

        [DomainAssessmentFixture]::Reset('FamiliesGroupsComplete', 2)
        $inventorySelections = @(
            @{ Families = @('Groups') }
            @{ Families = @('Users', 'Groups') }
            @{ Families = @('GPOs') }
            @{ Families = @('Computers', 'GPOs') }
        )
        foreach ($selection in $inventorySelections) {
            $inventoryProfile = New-SelectedFamilyProfile $selection.Families
            $inventoryAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $inventoryProfile).Assessment
            $changedPlan = $inventoryAssessment.Plan()
            $changedRequest = $changedPlan.GetDomainRequests()[-1]
            $setFilter = $changedRequest.GetType().GetProperty('PopulationFilter').GetSetMethod($true)
            $null = $setFilter.Invoke($changedRequest, [object[]]@('unapproved-coordinator-inventory-selector'))
            $candidateCoordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
            try {
                $refusal = $null
                try {
                    $candidateCoordinator.RegisterScan([guid]::NewGuid(), 'S-1-5-21-1-2-3-1001',
                        $inventoryAssessment, $changedPlan, $credential)
                }
                catch {
                    $refusal = $_.Exception.GetBaseException()
                }
                Assert-DomainFixture ($refusal -is [InvalidOperationException] -and
                    $refusal.Message.Contains('do not match the approved intent')) (
                    'An altered inventory selector reached coordinator registration.'
                )
                Assert-DomainAttempts ''
            }
            finally {
                $candidateCoordinator.Dispose()
            }
        }
        'PASS packaged Domain inventory refused changed coordinator requests'

        [DomainAssessmentFixture]::Reset('FamiliesGposComplete', 2)
        $workerGpoProfile = New-SelectedFamilyProfile @('GPOs', 'Computers')
        $workerGpoProfile.MaximumPages = 3
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $workerGpoProfile).Assessment
        $workerGpoPlan = $workerAssessment.Plan()
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Reset()
        $workerOperation = $workerAssessment.Start($workerGpoPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::WorkerReady.Wait([timespan]::FromSeconds(20))) (
            'The GPO metadata worker did not reach the fixture preparation barrier.'
        )
        $workerGpoProfile.ObjectFamilies[0] = 'Computers'
        Assert-DomainAttempts ''
        [DomainAssessmentFixture]::ReleaseWorker.Set()
        $workerGpo = $workerAssessment.GetResult($workerOperation)
        $workerGpoReport = [ADAnalyzer.Assessment.Reports]::ForDomainScan($workerGpo)
        Assert-DomainAttempts ($gpoTrace + '|Computers')
        Assert-DomainFixture ([object]::ReferenceEquals($workerGpo.Plan, $workerGpoPlan) -and
            $workerGpoReport.GetGpos().Count -eq 2 -and $workerGpoReport.Evaluation.Checks.Count -eq 1 -and
            [DomainAssessmentFixture]::ProviderRunspace -ne [DomainAssessmentFixture]::CallerRunspace -and
            $workerAssessment.Status($workerOperation).DirectoryReadAttempts -eq 4) (
            'The GPO metadata worker lost the frozen family order or performed unapproved reads.'
        )
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain GPO metadata worker retained admitted intent'

        [DomainAssessmentFixture]::Reset('DynamicHeld', 1)
        [DomainAssessmentFixture]::ReleasePage.Reset()
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $continuationProfile).Assessment
        $dynamicPlan = $workerAssessment.Plan()
        Assert-DomainAttempts ''
        $workerOperation = $workerAssessment.Start($dynamicPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::PageHeld.Wait([timespan]::FromSeconds(20))) (
            'The worker did not reach the first automatic page.'
        )
        Assert-DomainFixture ($workerAssessment.Cancel($workerOperation) -and
            -not $workerAssessment.Status($workerOperation).Settled) 'A held page falsely settled on cancellation.'
        [DomainAssessmentFixture]::ReleasePage.Set()
        $null = $workerAssessment.Shutdown($workerOperation, [timespan]::FromSeconds(25))
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture ($progress.Settled -and $progress.CancellationRequested -and
            $progress.DirectoryReadAttempts -eq 2 -and -not $progress.ResultAvailable) 'Cancelled scan dispatched a later page.'
        Assert-DomainAttempts 'Identity|Page:initial'
        $workerOperation.Dispose()
        $workerOperation = $null

        [DomainAssessmentFixture]::Reset('SplitPage', 1)
        $workerOperation = $workerAssessment.Start($dynamicPlan, $credential)
        $workerResult = $workerAssessment.GetResult($workerOperation)
        Assert-CompleteDomainDecisions $workerResult
        Assert-DomainAttempts $splitTrace
        Assert-DomainFixture ($workerAssessment.Status($workerOperation).Settled -and
            [object]::ReferenceEquals($workerResult.Plan, $dynamicPlan)) 'Automatic worker admission did not recover.'
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain automatic worker cancellation and readmission'

        [DomainAssessmentFixture]::Reset('DynamicHeld', 1)
        [DomainAssessmentFixture]::ReleasePage.Reset()
        $boundedWorker = $continuationProfile.Clone()
        $boundedWorker.Limits = @{
            MaximumProviderAttempts = 2
            MaximumAllocationBytes = 1048576
        }
        $workerAssessment = (New-ADAnalyzer -UseScanWorker -WorkerProfile $boundedWorker).Assessment
        $boundedPlan = $workerAssessment.Plan()
        $workerOperation = $workerAssessment.Start($boundedPlan, $credential)
        Assert-DomainFixture ([DomainAssessmentFixture]::PageHeld.Wait([timespan]::FromSeconds(20))) (
            'The final admitted send did not reach the held provider.'
        )
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $progress.DirectoryReadAttempts -eq 2 -and -not $progress.Settled -and
            $workerAssessment.Cancel($workerOperation) -and -not $workerAssessment.Status($workerOperation).Settled
        ) 'Exhausting the attempt allowance released a live send or prevented cancellation.'
        [DomainAssessmentFixture]::ReleasePage.Set()
        $null = $workerAssessment.Shutdown($workerOperation, [timespan]::FromSeconds(25))
        $progress = $workerAssessment.Status($workerOperation)
        Assert-DomainFixture (
            $progress.Settled -and $progress.CancellationRequested -and $progress.CleanupState -ceq 'Complete' -and
            $progress.DirectoryReadAttempts -eq 2 -and -not $progress.ResultAvailable
        ) 'A cancelled limited operation failed to settle its outstanding send.'
        Assert-DomainAttempts 'Identity|Page:initial'
        $workerOperation.Dispose()
        $workerOperation = $null
        'PASS packaged Domain cancellation retained the last admitted send'
    }
}
finally {
    [DomainAssessmentFixture]::ReleasePage.Set()
    [DomainAssessmentFixture]::ReleaseWorker.Set()
    if ($null -ne $workerOperation) {
        $null = $workerAssessment.Shutdown($workerOperation, [timespan]::FromSeconds(25))
        if ($workerAssessment.Status($workerOperation).Settled) {
            $workerOperation.Dispose()
        }
    }
    $credentialPassword.Dispose()
    $env:PSModulePath = $previousModulePath
    $env:ADPS_LoadDefaultDrive = $previousDrive
    if ($module) {
        Remove-Module -ModuleInfo $module
    }
    # The invoking suite owns this directory until the child releases the package.
}
