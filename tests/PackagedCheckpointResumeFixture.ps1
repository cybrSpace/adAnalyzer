[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [ValidateSet('Parent', 'Normal', 'Committed', 'InspectCommitted', 'Restarted', 'Unacknowledged',
        'ResumeUnacknowledged', 'PreCommitFailure', 'InFlight', 'InspectHeld', 'InspectAbandoned', 'RetirementRestarted',
        'PublishResumed', 'ReportResumed', 'Sparse', 'FixedControl')]
    [string]$Role = 'Parent',
    [guid]$RequestId,
    [ValidateSet('Off', 'Qualified', 'Unverified', 'WrongBinding', 'WrongWindow', 'WrongRequest', 'Missing', 'Denied')]
    [string]$ExpiryCase = 'Off'
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'The packaged checkpoint Resume fixture requires Windows.'
}

$firstGuid = [guid]'01234567-89ab-4def-8080-28292a5cff00'
$secondGuid = [guid]'fedcba98-7654-4321-9090-001122334455'
$firstFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'
$secondFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\98\BA\DC\FE\54\76\21\43\90\90\00\11\22\33\44\55))'
$sourceServer = 'dc.checkpoint.fixture.invalid'
$readerIdentity = 'reader@checkpoint.fixture.invalid'
$wrapMarker = 'PASS packaged checkpoint retained the exact ticket set across wrap, interruption and a retired anchor'
$sparseMarker = 'PASS packaged checkpoint sparse retention across Start and Resume'
$privateRoot = if ($Role -ceq 'Sparse') {
    Join-Path $FixtureRoot 'sparse fixture store'
}
elseif ($Role -ceq 'PreCommitFailure') {
    Join-Path $FixtureRoot 'publication failure store'
}
else {
    Join-Path $FixtureRoot 'checkpoint store'
}
$fixed = $ExpiryCase -cne 'Off'
$expiryCohort = [guid]'3813f3a3-ec72-4a3a-834e-27c512ac8851'
$packageParent = if ($fixed) { Split-Path -Parent $FixtureRoot } else { $FixtureRoot }
$copiedPackage = Join-Path $packageParent 'fixture package'
$modulePath = Join-Path $copiedPackage 'ADEnvironment.psd1'
$committedMarker = Join-Path $FixtureRoot 'committed.ready'
$inFlightMarker = Join-Path $FixtureRoot 'inflight.ready'
$providerHeldMarker = Join-Path $FixtureRoot 'provider.held'
$preCommitHeldMarker = Join-Path $FixtureRoot 'precommit.provider.held'
$preCommitReleaseMarker = Join-Path $FixtureRoot 'precommit.provider.release'
$unacknowledgedAttempt = Join-Path $FixtureRoot 'unacknowledged.attempt'
$normalMarker = 'PASS packaged checkpoint acknowledged exact subject work'
$readbackMarker = 'PASS packaged checkpoint independent first subject readback'
$restartMarker = 'PASS packaged checkpoint same-host Resume dispatched pending subject only'
$heldMarker = 'PASS packaged checkpoint competing owner refused while provider held'
$abandonedMarker = 'PASS packaged checkpoint unresolved provider attempt retained after process loss'
$unboundClaimMarker = 'PASS packaged checkpoint refused expired readback with an unbound active claim'
$unacknowledgedMarker = 'PASS packaged checkpoint original caller left completed work unacknowledged'
$resumeUnacknowledgedMarker = 'PASS packaged checkpoint independently read unacknowledged work and resumed'
$preCommitMarker = 'PASS packaged checkpoint first publication failure preserved unresolved evidence'
$retirementMarker = 'PASS packaged checkpoint authenticated retirement resumed in a new process'
$retirementCursorMarker = 'PASS packaged checkpoint retention cursor resumed after interrupted replacement'
$retirementBoundMarker = 'PASS packaged checkpoint retention bounded wraparound and unsafe clock refusal'
$retirementStarted = Join-Path $FixtureRoot 'retirement.cutoff'
$retirementCursorWitness = Join-Path $FixtureRoot 'retirement.cursor.witness'
$retirementSentinel = Join-Path $privateRoot 'fixture-only.unmanaged'
$resumedArtifactId = 'resumed-checkpoint-account'
$resumedArtifactVersion = 'v1'
$resumedSaveStore = Join-Path $FixtureRoot 'resumed report store'
$resumedSavePath = Join-Path $resumedSaveStore 'selected.json'
$resumedSelection = Join-Path $FixtureRoot 'resumed issued selection'
$resumedApproval = Join-Path $FixtureRoot 'resumed approved selection'
$preparedMarker = 'PASS packaged checkpoint prepared the exact settled subject without acquisition'
$publishedMarker = 'PASS packaged checkpoint saved the independently approved resumed subject'
$coldMarker = 'PASS packaged checkpoint fresh Class report retained resumed Unknown and Limited'
$expiryMarker = 'PASS packaged checkpoint enforced the exact 30 UTC day access boundary'
$recoveryAccessMarker = 'PASS packaged checkpoint preserved provisional recovery access without publication'


function Assert-ResumeFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Assert-ResumeRefusal([scriptblock]$Probe, [string]$Detail, [string]$Boundary = 'request') {
    $failure = $null
    try {
        $null = & $Probe
    }
    catch {
        $failure = $_.Exception.ToString()
    }
    Assert-ResumeFixture ($null -ne $failure -and $failure.Contains($Detail)) (
        'Unexpected checkpoint ' + $Boundary + ' refusal. Expected ' + $Detail +
        [Environment]::NewLine + 'Observed: ' + $failure
    )
}

function Get-ResumeTracePath([string]$ReaderRole) {
    Join-Path $FixtureRoot ($ReaderRole + '.provider')
}

function Assert-ResumeTrace([string]$ReaderRole, [string]$Expected) {
    $path = Get-ResumeTracePath $ReaderRole
    $actual = if ([IO.File]::Exists($path)) {
        [IO.File]::ReadAllLines($path) -join '|'
    }
    else {
        ''
    }
    Assert-ResumeFixture ($actual -ceq $Expected) ('Unexpected provider trace for ' + $ReaderRole + ': ' + $actual)
}

function Write-ResumeWitness([string]$Path, [string]$Value) {
    $stage = $Path + '.stage'
    [IO.File]::WriteAllText($stage, $Value)
    [IO.File]::Move($stage, $Path)
}

function Read-ResumedSelection([string]$Path) {
    $fields = [IO.File]::ReadAllText($Path).Split('|')
    Assert-ResumeFixture ($fields.Count -eq 5 -and $fields[4] -cmatch '^[0-9a-f]{64}$') (
        'The synthetic assessment approval did not contain one exact artifact selection.'
    )
    @{
        Run = [guid]::ParseExact($fields[0], 'D')
        Evaluation = [guid]::ParseExact($fields[1], 'D')
        Capture = [guid]::ParseExact($fields[2], 'D')
        Observed = [DateTimeOffset]::ParseExact($fields[3], 'o', [Globalization.CultureInfo]::InvariantCulture)
        Digest = $fields[4]
    }
}

function Get-ResumeStoreWitness {
    $entries = @(Get-ChildItem -LiteralPath $privateRoot -Force | Sort-Object -Property Name)
    Assert-ResumeFixture ($entries.Count -gt 1 -and @($entries | Where-Object Name -CEQ 'scan.lease').Count -eq 1) (
        'The held store did not contain its expected lease and durable records.'
    )
    foreach ($entry in $entries) {
        $digest = ''
        # The lease file is exclusively open while the provider is held.
        if (-not $entry.PSIsContainer -and $entry.Name -cne 'scan.lease') {
            $digest = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash
        }
        '{0}|{1}|{2}|{3}' -f $entry.Name, $entry.Attributes, $entry.LastWriteTimeUtc.Ticks, $digest
    }
}

function Get-ResumedSaveStoreWitness {
    $entries = @(Get-ChildItem -LiteralPath $resumedSaveStore -Force | Sort-Object -Property Name)
    Assert-ResumeFixture (@($entries | Where-Object Name -CEQ 'selected.json').Count -eq 1) (
        'The publication store did not contain its selected artifact.'
    )
    $unexpected = [IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device
    foreach ($entry in $entries) {
        Assert-ResumeFixture (($entry.Attributes -band $unexpected) -eq 0) (
            'The publication store contains an unexpected nonordinary child.'
        )
        '{0}|{1}|{2}|{3}|{4}' -f $entry.Name, $entry.Attributes, $entry.Length, $entry.LastWriteTimeUtc.Ticks,
            (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash
    }
}

function New-ResumePublicationFixtureRecord($Store, [string]$Name, [byte[]]$Bytes) {
    $flags = [Reflection.BindingFlags]::Instance -bor [Reflection.BindingFlags]::NonPublic
    $open = $Store.GetType().GetMethod('Open', $flags)
    $directory = $open.Invoke($Store, @())
    try {
        $openChild = $directory.GetType().GetMethod('OpenChild', $flags)
        $publish = $directory.GetType().GetMethod('CommitChild', $flags)
        $stageName = [guid]::NewGuid().ToString('N') + '.fixture'
        $stage = $openChild.Invoke(
            $directory, [object[]]@($stageName, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        )
        try {
            if ($null -ne $Bytes) {
                $stage.Write($Bytes, 0, $Bytes.Length)
            }
            $stage.Flush($true)
            Assert-ResumeFixture ($publish.Invoke($directory, [object[]]@($stage, $Name))) (
                'The fixture could not publish its owned fault record.'
            )
        }
        finally {
            $stage.Dispose()
        }
        $observed = $openChild.Invoke(
            $directory, [object[]]@($Name, [IO.FileMode]::Open, [IO.FileAccess]::Read)
        )
        try {
            $expectedLength = if ($null -eq $Bytes) { 0 } else { $Bytes.Length }
            Assert-ResumeFixture ($observed.Length -eq $expectedLength) 'The fault record did not have its expected size.'
        }
        finally {
            $observed.Dispose()
        }
    }
    finally {
        $directory.Dispose()
    }
}

function Invoke-ResumedAccessClock($Selected, [guid]$Id, [DateTimeOffset]$ObservedUtc,
    [switch]$Prepare, [guid]$RunId = [guid]::Empty, [guid]$EvaluationId = [guid]::Empty) {
    $flags = [Reflection.BindingFlags]::Static -bor [Reflection.BindingFlags]::NonPublic
    $sessionType = $Selected.Store.GetType().Assembly.GetType('ADAnalyzer.Assessment.CheckpointSession', $true)
    $readClock = [Func[DateTimeOffset]]({ $ObservedUtc }.GetNewClosure())
    if ($Prepare) {
        $method = $sessionType.GetMethod('PrepareEvidence', $flags)
        $values = @($Selected.Plan, $Id, $Selected.Store, $RunId, $secondGuid, $EvaluationId,
            $resumedArtifactId, $resumedArtifactVersion, $readClock)
    }
    else {
        $signature = [type[]]@($Selected.Plan.GetType(), [guid], $Selected.Store.GetType(), [Func[DateTimeOffset]])
        $method = $sessionType.GetMethod('Read', $flags, $null, $signature, $null)
        $values = @($Selected.Plan, $Id, $Selected.Store, $readClock)
    }
    Assert-ResumeFixture ($null -ne $method) 'The existing checkpoint owner did not expose the internal clock seam.'
    $method.Invoke($null, $values)
}

function Assert-ResumedAccessExpiry($Selected, [guid]$Id, $Finished, [byte[]]$ProtectedClaim) {
    $receipt = $Finished.Completed[1]
    $expires = ([DateTimeOffset]$Finished.FinishedAt).AddDays(30)
    $baseline = @(Get-ResumeStoreWitness) -join '|'
    $prepareArgs = @{ Prepare = $true; RunId = $Finished.RunId; EvaluationId = $receipt.EvaluationId }
    $before = Invoke-ResumedAccessClock $Selected $Id ($expires.AddTicks(-1))
    $prepared = Invoke-ResumedAccessClock $Selected $Id ($expires.AddTicks(-1)) @prepareArgs
    Assert-ResumeFixture ($before.RunId -eq $Finished.RunId -and
        $before.Completed[1].EvaluationId -eq $receipt.EvaluationId -and
        $prepared.ArtifactId -ceq $resumedArtifactId) 'The retained record was not available immediately before expiry.'

    foreach ($instant in $expires, $expires.AddTicks(1)) {
        Assert-ResumeRefusal {
            Invoke-ResumedAccessClock $Selected $Id $instant
        } 'retention period has expired'
        Assert-ResumeRefusal {
            Invoke-ResumedAccessClock $Selected $Id $instant @prepareArgs
        } 'retention period has expired'
    }
    Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq $baseline) 'Expiry changed protected files.'

    $claim = Join-Path $privateRoot 'active.scan'
    Assert-ResumeFixture (-not [IO.File]::Exists($claim) -and $ProtectedClaim.Length -gt 0) (
        'The controlled lost-cleanup probe requires a genuine earlier protected claim.'
    )
    New-ResumePublicationFixtureRecord $Selected.Store 'active.scan' $ProtectedClaim
    try {
        $recoveryBaseline = @(Get-ResumeStoreWitness) -join '|'
        $historical = Invoke-ResumedAccessClock $Selected $Id ($expires.AddDays(1))
        Assert-ResumeFixture ($historical.RunId -eq $Finished.RunId -and
            $historical.Completed[1].EvaluationId -eq $receipt.EvaluationId) (
            'A selected outstanding claim did not preserve its recovery readback.'
        )
        Assert-ResumeRefusal {
            Invoke-ResumedAccessClock $Selected $Id ($expires.AddDays(1)) @prepareArgs
        } 'retains an active claim'
        Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq $recoveryBaseline) (
            'The retained claim was changed by disclosure or refusal.'
        )
    }
    finally {
        [IO.File]::Delete($claim)
    }
    Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq $baseline) (
        'The fixture-owned claim cleanup did not preserve the original journal.'
    )
}

function New-ResumeSelection([string]$Drift = '') {
    $first = @{
        ProfileId = 'checkpoint-progress-fixture'
        CheckId = 'checkpoint-progress-account-disabled'
        RuleId = 'ACCOUNT.DISABLED_STATE'
        DirectoryAuthority = 'checkpoint.fixture.invalid'
        NamingContext = 'DC=checkpoint,DC=fixture,DC=invalid'
        SourceId = 'checkpoint-progress-source'
        Server = $sourceServer
        ReaderViewId = 'checkpoint-progress-view'
        ReaderIdentity = $readerIdentity
        ScopeId = 'checkpoint-progress-scope'
        SearchBase = 'OU=Reviewed,DC=checkpoint,DC=fixture,DC=invalid'
        SubjectGuid = $firstGuid
    }
    if ($fixed) {
        $first.Remove('SubjectGuid')
        $first.CheckId = 'checkpoint-expiry'
        if ($Drift -ceq 'Settings') { $first.AllowPasswordNeverExpires = $true }
        $first.RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        if ($Drift -cin 'SourceId', 'ScopeId', 'ReaderViewId', 'CheckId', 'ProfileId') {
            $first[$Drift] = 'changed-fixture-value'
        }
        if ($Drift -ceq 'ReaderIdentity') { $first.ReaderIdentity = 'other@checkpoint.fixture.invalid' }
    }
    $second = $first.Clone()
    if (-not $fixed) { $second.SubjectGuid = $secondGuid }
    $operations = (New-ADAnalyzer -UseScanWorker -WorkerProfile $first).Assessment
    $window = [IO.File]::ReadAllLines((Join-Path $FixtureRoot 'approval.window'))
    $approval = @{
        Profile = $first
        ValidFrom = [DateTimeOffset]::ParseExact($window[0], 'o', [Globalization.CultureInfo]::InvariantCulture)
        ValidThrough = [DateTimeOffset]::ParseExact($window[1], 'o', [Globalization.CultureInfo]::InvariantCulture)
        MaximumDuration = [TimeSpan]::FromSeconds(30)
    }
    if ($fixed) {
        $cohort = if ($Drift -ceq 'Cohort') { [guid]::NewGuid() } else { $expiryCohort }
        $subjects = @($firstGuid, $secondGuid)
        if ($Drift -ceq 'Order') { [array]::Reverse($subjects) }
        if ($Role -cin 'Restarted', 'ResumeUnacknowledged') {
            $approval.ValidFrom = [DateTimeOffset]::UtcNow
            $approval.ValidThrough = $approval.ValidFrom.AddMinutes(5)
        }
        $firstApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::ForCheckpoint($approval, $subjects[0], $cohort)
        $approval.Profile = $second
        if ($Drift -ceq 'Expired') {
            $approval.ValidFrom = [DateTimeOffset]::UtcNow.AddHours(-2)
            $approval.ValidThrough = $approval.ValidFrom.AddHours(1)
        }
        $secondApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::ForCheckpoint($approval, $subjects[1], $cohort)
        if ($Role -ceq 'InspectCommitted' -and -not $Drift) {
            $ordinary = $operations.Plan()
            Assert-ResumeFixture ($ordinary.UserRequest.PopulationFilter -ceq '(&(objectClass=user)(objectCategory=person))' -and
                $ordinary.UserRequest.PageSize -eq 4) 'The fixed checkpoint changed the ordinary expiry population.'
            Assert-ResumeRefusal {
                $operations.PlanCheckpoint($firstApproval, $second, $firstApproval)
            } 'two distinct expiry subjects'
            Assert-ResumeRefusal {
                New-ADAnalyzer -DirectoryProfile $first -DirectoryReadApproval $approval
            } 'exact named disabled-state profile'
        }
    }
    else {
        $firstApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($approval)
        $approval.Profile = $second
        $secondApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($approval)
    }
    $plan = $operations.PlanCheckpoint($firstApproval, $second, $secondApproval)

    $expectedFilters = @($firstFilter, $secondFilter)
    if ($Drift -ceq 'Order') { [array]::Reverse($expectedFilters) }
    Assert-ResumeFixture (([Collections.ICollection]$plan.Requests).SyncRoot -isnot [Collections.IList]) (
        'The public checkpoint requests expose their backing storage.'
    )
    Assert-ResumeFixture ($plan.Requests.Count -eq 2 -and
        $plan.Requests[0].PopulationFilter -ceq $expectedFilters[0] -and
        $plan.Requests[1].PopulationFilter -ceq $expectedFilters[1] -and
        $plan.Requests[0].PageSize -eq 1 -and $plan.Requests[1].PageSize -eq 1) (
        'The inert checkpoint Plan did not freeze the two exact bounded requests in order.'
    )
    @{
        Operations = $operations
        Plan = $plan
        Store = [ADAnalyzer.Assessment.CheckpointProfile]::new($privateRoot)
        Credential = [pscredential]::new($readerIdentity, [Security.SecureString]::new())
    }
}

function Assert-ResumeProgress($Progress, [int]$Count, [bool]$Unresolved) {
    Assert-ResumeFixture (([Collections.ICollection]$Progress.Completed).SyncRoot -isnot [Collections.IList]) (
        'The issued progress exposes the journal receipt array.'
    )
    Assert-ResumeFixture ($null -ne $Progress -and
        $Progress.RequestId -eq $RequestId -and $Progress.RunId -is [guid] -and
        $Progress.RunId -ne [guid]::Empty -and $Progress.CreatedAt -gt [DateTimeOffset]::MinValue -and
        $Progress.Completed.Count -eq $Count -and $Progress.UnresolvedDispatch -eq $Unresolved -and
        -not $Progress.SettlementUnconfirmed -and (($null -ne $Progress.FinishedAt) -eq ($Count -eq 2))) (
        'The authenticated checkpoint progress did not match the expected stage.'
    )
}

function Get-ResumeEligibility($Result) {
    $flags = [Reflection.BindingFlags]::Instance -bor [Reflection.BindingFlags]::NonPublic
    $property = $Result.GetType().GetProperty('Eligible', $flags)
    Assert-ResumeFixture ($null -ne $property) 'The persisted result has no internal eligibility field.'
    return $property.GetValue($Result, $null)
}

function Assert-FixedReceipt($Receipt, [int]$Index, [guid]$Subject) {
    $result = $Receipt.Result
    Assert-ResumeFixture ($Receipt.Index -eq $Index -and $Receipt.SubjectGuid -eq $Subject -and
        $Receipt.CheckId -ceq 'checkpoint-expiry' -and $Receipt.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
        $Receipt.RuleVersion -ceq '1' -and $Receipt.Cohort -eq $expiryCohort -and
        $Receipt.AttemptId -is [guid] -and $Receipt.AttemptId -ne [guid]::Empty -and
        $Receipt.CollectionId -is [guid] -and $Receipt.CollectionId -ne [guid]::Empty -and
        $Receipt.EvaluationId -is [guid] -and $Receipt.EvaluationId -ne [guid]::Empty) (
        'The receipt changed the selected expiry rule, cohort or operation identities.'
    )
    if ($ExpiryCase -ceq 'Denied' -and $Index -eq 1) {
        Assert-ResumeFixture ($Receipt.Coverage -ceq 'Limited' -and -not $Receipt.ReaderViewVerified -and
            -not $Receipt.TerminalPage -and $null -eq $Receipt.ObservedAt -and $Receipt.CaptureId -eq [guid]::Empty -and
            $Receipt.UserReadStartedAt -is [DateTimeOffset] -and
            $Receipt.UserReadCompletedAt -ge $Receipt.UserReadStartedAt -and
            $result.Outcome -ceq 'Unknown' -and $result.Reason -ceq 'DirectoryReadDenied' -and
            $null -eq $result.ObjectGuid -and $null -eq $result.Enabled -and
            $null -eq (Get-ResumeEligibility $result) -and $null -eq $result.PasswordNeverExpires) (
            'The denied second read claimed observed facts or lost its failure reason.'
        )
        return
    }
    Assert-ResumeFixture ($Receipt.ObservedAt -is [DateTimeOffset] -and
        $Receipt.UserReadStartedAt -gt [DateTimeOffset]::MinValue -and
        $Receipt.UserReadCompletedAt -ge $Receipt.UserReadStartedAt -and
        $Receipt.UserReadCompletedAt -eq $Receipt.ObservedAt -and
        $Receipt.CaptureId -is [guid] -and $Receipt.CaptureId -ne [guid]::Empty -and
        $result.ObjectGuid -eq $Subject -and (Get-ResumeEligibility $result) -eq $true) (
        'The recorded expiry observation lost its exact subject, interval, eligibility or identity.'
    )
    if ($ExpiryCase -ceq 'Missing' -and $Index -eq 1) {
        Assert-ResumeFixture ($Receipt.Coverage -ceq 'Limited' -and $Receipt.ReaderViewVerified -and
            $Receipt.TerminalPage -and $result.Outcome -ceq 'Unknown' -and
            $result.Reason -ceq 'UserAccountControlMissing' -and $null -eq $result.Enabled -and
            $null -eq $result.PasswordNeverExpires) 'A missing flag became decisive.'
        return
    }
    $flag = $Index -eq 0
    Assert-ResumeFixture ($result.Enabled -is [bool] -and $result.Enabled -and
        $result.PasswordNeverExpires -is [bool] -and $result.PasswordNeverExpires -eq $flag) (
        'The enabled account or normalized expiry flag changed during checkpoint recovery.'
    )
    if ($ExpiryCase -cin 'Unverified', 'WrongBinding', 'WrongWindow', 'WrongRequest') {
        Assert-ResumeFixture ($Receipt.Coverage -ceq 'Limited' -and -not $Receipt.ReaderViewVerified -and
            -not $Receipt.TerminalPage -and $result.Outcome -ceq 'Unknown' -and
            $result.Reason -ceq 'ReaderViewUnverified') 'The raw reply self-certified an absent or unrelated grant.'
        return
    }
    $outcome = if ($flag) { 'Finding' } else { 'ScopedNonfinding' }
    $reason = if ($flag) { 'PasswordNeverExpiresSet' } else { 'PasswordNeverExpiresClear' }
    Assert-ResumeFixture ($Receipt.ReaderViewVerified -and $Receipt.TerminalPage -and
        $Receipt.Coverage -ceq 'Complete' -and $result.Outcome -ceq $outcome -and
        $result.Reason -ceq $reason) 'The independently qualified expiry decision was lost.'
}

function Assert-FixedEvaluation($Receipt) {
    $answer = $Receipt.Evaluate()
    Assert-ResumeFixture ($null -ne $answer -and -not [object]::ReferenceEquals($Receipt.Result, $answer) -and
        $answer.GetType() -eq [ADAnalyzer.Assessment.AccountResult] -and
        $answer.ObjectGuid -eq $Receipt.SubjectGuid -and $answer.Enabled -eq $Receipt.Result.Enabled -and
        $answer.PasswordNeverExpires -is [bool] -and
        $answer.PasswordNeverExpires -eq $Receipt.Result.PasswordNeverExpires -and
        $answer.Outcome -ceq $Receipt.Result.Outcome -and $answer.Reason -ceq $Receipt.Result.Reason) (
        'The independent evaluation did not recover the committed expiry decision.'
    )
}

function Assert-FixedSelection($Selection) {
    $before = @(Get-ResumeStoreWitness) -join '|'
    $wrong = [pscredential]::new('other@checkpoint.fixture.invalid', [Security.SecureString]::new())
    try {
        Assert-ResumeRefusal {
            $Selection.Operations.Resume($Selection.Plan, $RequestId, $Selection.Store, $wrong)
        } 'exact approved reader credential'
    }
    finally { $wrong.Password.Dispose() }
    foreach ($drift in 'SourceId', 'ScopeId', 'ReaderViewId', 'ReaderIdentity', 'ProfileId', 'CheckId',
        'Settings', 'Cohort', 'Order', 'Expired') {
        $other = New-ResumeSelection $drift
        try {
            Assert-ResumeRefusal {
                $other.Operations.ReadCheckpoint($Selection.Plan, $RequestId, $Selection.Store)
            } 'plan issued by this assessment'
            if ($drift -ceq 'Expired') {
                $pending = $other.Operations.Resume($other.Plan, $RequestId, $other.Store, $other.Credential)
                try {
                    Assert-ResumeRefusal { $other.Operations.GetCheckpointResult($pending) } 'current read approval'
                    Assert-ResumeFixture ($other.Operations.CheckpointStatus($pending).DirectoryReadAttempts -eq 0) (
                        'An expired grant reached acquisition.'
                    )
                }
                finally { $pending.Dispose() }
            }
            else {
                Assert-ResumeRefusal {
                    $other.Operations.ReadCheckpoint($other.Plan, $RequestId, $other.Store)
                } 'different assessment intent' $drift
            }
        }
        finally { $other.Credential.Password.Dispose() }
    }
    Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq $before) 'A refused binding changed protected work.'
    Assert-ResumeTrace $Role ''
}

function Assert-FixedJournal($Selection, $Progress) {
    # Exercise the decoder with copies of actual committed frames. Leave protected bytes in place.
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $store = $Selection.Store
    $before = @(Get-ResumeStoreWitness) -join '|'
    $directory = $store.GetType().GetMethod('Open', $instance).Invoke($store.PSObject.BaseObject, $null)
    $lease = $null
    try {
        $lease = $directory.GetType().GetMethod('TryAcquireScanLease', $instance).Invoke(
            $directory.PSObject.BaseObject, [object[]]@($false))
        Assert-ResumeFixture ($null -ne $lease) 'No exclusive checkpoint owner for the codec controls.'
        $assembly = $store.GetType().Assembly
        $reader = $assembly.GetType('ADAnalyzer.Assessment.CheckpointStore', $true).GetMethod(
            'ReadProtected', $static, $null, [type[]]@($directory.GetType(), [string], [int], [bool]), $null)
        $type = $assembly.GetType('ADAnalyzer.Assessment.CheckpointProgressStore', $true)
        $journal = $type.GetConstructor($instance, $null,
            [type[]]@($directory.GetType(), $Selection.Plan.GetType(), [guid], [guid]), $null).Invoke(
            [object[]]@($directory.PSObject.BaseObject, $Selection.Plan.PSObject.BaseObject, $RequestId, $Progress.RunId))
        $decode = $type.GetMethod('Decode', $instance)
        $prior = @{}
        foreach ($revision in 2, 3, 4) {
            $name = $RequestId.ToString('N') + '.' + $revision + '.progress'
            $bytes = $reader.Invoke($null, [object[]]@($directory.PSObject.BaseObject, $name, 4096, $true))
            $prior[$revision] = $decode.Invoke($journal, [object[]]@($bytes, $revision))
            Assert-ResumeFixture ([BitConverter]::ToInt32($bytes, 0) -eq 2) 'Unexpected fixed progress version.'
            if ($revision -eq 2) {
                # The v2 suffix is a nullable flag, the version string, two GUIDs and two UTC timestamps.
                $offset = $bytes.Length - (1 + 2 + 32 + 16)
                Assert-ResumeFixture ($bytes[$offset] -eq 2 -and $bytes[$offset + 1] -eq 1 -and
                    $bytes[$offset + 2] -eq 49 -and [guid]::new([byte[]]($bytes[($offset + 3)..($offset + 18)])) -eq $expiryCohort) (
                    'Unexpected first-receipt encoding.'
                )
                # The first subject ID precedes its observed row ID in the committed receipt.
                $oldId = [BitConverter]::ToString($firstGuid.ToByteArray())
                $wire = [BitConverter]::ToString($bytes)
                $at = $wire.IndexOf($oldId, [StringComparison]::Ordinal)
                Assert-ResumeFixture ($at -ge 0 -and $at % 3 -eq 0 -and
                    $at -lt $wire.LastIndexOf($oldId, [StringComparison]::Ordinal)) 'Missing fixed subject or recorded row identity.'
                $changed = $bytes.Clone()
                $secondGuid.ToByteArray().CopyTo($changed, [int]($at / 3))
                Assert-ResumeRefusal { $decode.Invoke($journal, [object[]]@($changed, $revision)) } 'could not be qualified'
                $changed = $bytes.Clone()
                $changed[$offset] = 1
                Assert-ResumeRefusal { $decode.Invoke($journal, [object[]]@($changed, $revision)) } 'invalid password expiry evidence'
                foreach ($position in 0, 4, $offset, ($offset + 2), ($offset + 3)) {
                    $changed = $bytes.Clone()
                    $changed[$position] = $changed[$position] -bxor 1
                    $reason = if ($position -lt $offset) { 'different bound intent' } else { 'invalid password expiry evidence' }
                    Assert-ResumeRefusal { $decode.Invoke($journal, [object[]]@($changed, $revision)) } $reason
                }
            }
            else {
                $key = if ($revision -eq 3) { 'AttemptId' } else { 'CaptureId' }
                $needle = [BitConverter]::ToString($Progress.Completed[1].$key.ToByteArray())
                $wire = [BitConverter]::ToString($bytes)
                $at = $wire.IndexOf($needle, [StringComparison]::Ordinal)
                Assert-ResumeFixture ($at -ge 0 -and $at % 3 -eq 0 -and
                    $at -eq $wire.LastIndexOf($needle, [StringComparison]::Ordinal)) 'Ambiguous identity in the fixture frame.'
                $Progress.Completed[0].$key.ToByteArray().CopyTo($bytes, [int]($at / 3))
                Assert-ResumeRefusal { $decode.Invoke($journal, [object[]]@($bytes, $revision)) } 'reuses a checkpoint identity'
            }
        }
        Assert-ResumeRefusal {
            $type.GetMethod('Commit', $instance).Invoke($journal, [object[]]@($prior[2], $prior[3]))
        } 'advanced since this attempt was admitted'
    }
    finally {
        if ($null -ne $lease) { $lease.Dispose() }
        ([IDisposable]$directory).Dispose()
    }
    Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq $before) 'A stale commit changed the recovered store.'
}

function Assert-ResumeReceipt($Receipt, [int]$Index, [guid]$Subject, [bool]$Enabled) {
    if ($fixed) {
        Assert-FixedReceipt $Receipt $Index $Subject
        return
    }
    Assert-ResumeFixture ($Receipt.Index -eq $Index -and
        $Receipt.AttemptId -is [guid] -and $Receipt.AttemptId -ne [guid]::Empty -and
        $Receipt.SubjectGuid -eq $Subject -and $Receipt.ObservedAt -gt [DateTimeOffset]::MinValue -and
        $Receipt.CaptureId -ne [guid]::Empty -and $Receipt.EvaluationId -ne [guid]::Empty -and
        $Receipt.Coverage -ceq 'Limited' -and -not $Receipt.ReaderViewVerified -and -not $Receipt.TerminalPage -and
        $Receipt.Result.ObjectGuid -eq $Subject -and $Receipt.Result.Enabled -is [bool] -and
        $Receipt.Result.Enabled -eq $Enabled -and (Get-ResumeEligibility $Receipt.Result) -eq $true -and
        $Receipt.Result.Outcome -ceq 'Unknown' -and $Receipt.Result.Reason -ceq 'ReaderViewUnverified' -and
        $null -eq $Receipt.Result.PasswordNeverExpires) (
        'The persisted work receipt changed raw mapper evidence or reported an unproved decision. ' +
        ('Index={0}; Coverage={1}; ReaderVerified={2}; Terminal={3}; Outcome={4}; Reason={5}' -f
            $Receipt.Index, $Receipt.Coverage, $Receipt.ReaderViewVerified, $Receipt.TerminalPage,
            $Receipt.Result.Outcome, $Receipt.Result.Reason)
    )
}

function Get-ResumeReceiptWitness($Progress) {
    $result = $Progress.Completed[0]
    @(
        $Progress.RequestId.ToString('D')
        $Progress.RunId.ToString('D')
        $Progress.CreatedAt.ToString('o')
        $result.Index
        $result.AttemptId.ToString('D')
        $result.SubjectGuid.ToString('D')
        $result.ObservedAt.ToString('o')
        $result.CaptureId.ToString('D')
        $result.EvaluationId.ToString('D')
        $result.Coverage
        $result.ReaderViewVerified
        $result.TerminalPage
        $result.Result.ObjectGuid.ToString('D')
        $result.Result.Enabled
        Get-ResumeEligibility $result.Result
        $result.Result.Outcome
        $result.Result.Reason
        if ($fixed) {
            $result.RuleId
            $result.CheckId
            $result.RuleVersion
            $result.Cohort.ToString('D')
            $result.CollectionId.ToString('D')
            $result.UserReadStartedAt.ToString('o')
            $result.UserReadCompletedAt.ToString('o')
            $result.Result.PasswordNeverExpires
        }
    ) -join '|'
}

function Get-SettledResumeStep($Selection, $Operation) {
    $progress = $Selection.Operations.GetCheckpointResult($Operation)
    $status = $Selection.Operations.CheckpointStatus($Operation)
    Assert-ResumeFixture ($status.Settled -and $status.ResultAvailable -and
        $status.CleanupState -ceq 'Complete' -and $status.DirectoryReadAttempts -eq 2 -and
        [object]::ReferenceEquals($progress, $Operation.LastCommittedProgress)) (
        'The exact provider operation did not finish with two bounded acquisitions and owned cleanup.'
    )
    $Operation.Dispose()
    $progress
}

$identityTrace = 'lookup:root|call:root|returned:root'
$firstTrace = $identityTrace + '|lookup:user|call:first|returned:first'
$secondTrace = $identityTrace + '|lookup:user|call:second|returned:second'
$heldTrace = $identityTrace + '|lookup:user|call:first'

function New-SparseRetentionTickets($Store, [DateTimeOffset]$Now) {
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $directory = $Store.GetType().GetMethod('Open', $instance).Invoke($Store.PSObject.BaseObject, $null)
    try {
        $assembly = $Store.GetType().Assembly
        $ticket = $assembly.GetType('ADAnalyzer.Assessment.CheckpointRetentionTicket', $true)
        $constructor = $ticket.GetConstructors($instance)[0]
        $publish = $assembly.GetType('ADAnalyzer.Assessment.CheckpointRetention', $true).GetMethod('EnsureTicket', $static)
        # Synthetic ticket-only residue after journal deletion. No placeholder journals can qualify for deletion.
        $digests = [byte[][]]::new(6)
        foreach ($index in 0..5) { $digests[$index] = [byte[]]::new(32) }
        foreach ($number in 1..1024) {
            if ($number -in 129,130) { continue }
            $id = [guid]::ParseExact($number.ToString('x32'), 'N')
            $finished = $Now
            if ($number -in 3,75,512,1023) { $finished = $Now.AddDays(-31) }
            $argsList = [object[]]@($id, [guid]::NewGuid(), $finished, $digests)
            $item = $constructor.Invoke($argsList)
            $null = $publish.Invoke($null, [object[]]@($directory.PSObject.BaseObject, $item.PSObject.BaseObject))
        }
    }
    finally {
        ([IDisposable]$directory).Dispose()
    }
}

function Invoke-FixtureCheckpointSweep($Store, [DateTimeOffset]$ObservedUtc, [switch]$Cancelled,
    [int]$StopAfterNames = 0, [switch]$MeasureLease) {
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $directory = $Store.GetType().GetMethod('Open', $instance).Invoke($Store.PSObject.BaseObject, $null)
    try {
        $lease = $directory.GetType().GetMethod('TryAcquireScanLease', $instance).Invoke(
            $directory.PSObject.BaseObject, [object[]]@($false)
        )
        Assert-ResumeFixture ($null -ne $lease) 'The native retention probe could not acquire the protected scan lease.'
        try {
            $held = [Diagnostics.Stopwatch]::StartNew()
            $state = @{
                First = $true
                Start = $ObservedUtc
                Elapsed = [Diagnostics.Stopwatch]::new()
                Cancel = $Cancelled.IsPresent
                Calls = 0
                StopAt = $StopAfterNames
            }
            $time = [Func[DateTimeOffset]]({
                if ($state.First) {
                    $state.First = $false
                    $state.Elapsed.Start()
                    return $state.Start
                }
                $state.Start + $state.Elapsed.Elapsed
            }.GetNewClosure())
            $cancel = [Func[bool]]({ $state.Cancel }.GetNewClosure())
            if ($StopAfterNames -gt 0) {
                $cancel = [Func[bool]]({
                    $state.Calls++
                    $state.Calls -gt $state.StopAt
                }.GetNewClosure())
            }
            $assembly = $Store.GetType().Assembly
            $retention = $assembly.GetType('ADAnalyzer.Assessment.CheckpointRetention', $true)
            $null = $retention.GetMethod('Sweep', $static).Invoke(
                $null, [object[]]@($directory.PSObject.BaseObject, [guid]::Empty, $time, $cancel)
            )
        }
        finally {
            $lease.Dispose()
        }
        if ($StopAfterNames -gt 0 -or $MeasureLease) {
            [pscustomobject]@{ Calls = $state.Calls; LeaseMs = $held.ElapsedMilliseconds }
        }
    }
    finally {
        ([IDisposable]$directory).Dispose()
    }
}

function Invoke-FixtureRetentionCursor(
    $Store,
    [guid]$Anchor = [guid]::Empty,
    [switch]$InterruptAfterOlderSlot
) {
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $directory = $Store.GetType().GetMethod('Open', $instance).Invoke($Store.PSObject.BaseObject, $null)
    try {
        $lease = $directory.GetType().GetMethod('TryAcquireScanLease', $instance).Invoke(
            $directory.PSObject.BaseObject, [object[]]@($false)
        )
        Assert-ResumeFixture ($null -ne $lease) 'The cursor fixture could not acquire the store lease.'
        try {
            $assembly = $Store.GetType().Assembly
            $storageType = $assembly.GetType('ADAnalyzer.Assessment.CheckpointRetentionCursorStore', $true)
            $load = $storageType.GetMethod('TryRead', $static)
            $readArguments = [object[]]@($directory.PSObject.BaseObject)
            $storage = $load.Invoke($null, $readArguments)
            Assert-ResumeFixture ($null -ne $storage) 'The protected cursor metadata did not authenticate.'
            if ($Anchor -ne [guid]::Empty) {
                $state = @{ Checks = 0; Interrupt = $InterruptAfterOlderSlot.IsPresent }
                $canWrite = [Func[bool]]({
                    $state.Checks++
                    -not $state.Interrupt -or $state.Checks -le 2
                }.GetNewClosure())
                $advance = $storageType.GetMethod('TryAdvance', $instance)
                $null = $advance.Invoke($storage.PSObject.BaseObject, [object[]]@($Anchor, $canWrite))
                $storage = $load.Invoke($null, $readArguments)
                Assert-ResumeFixture ($null -ne $storage) 'A cursor transition left no qualified generation.'
            }
            $cursor = $storageType.GetProperty('Cursor', $instance).GetValue($storage.PSObject.BaseObject)
            $cursorType = $cursor.GetType()
            [pscustomobject]@{
                Version = $cursorType.GetProperty('Version', $instance).GetValue($cursor.PSObject.BaseObject)
                Anchor = $cursorType.GetProperty('Anchor', $instance).GetValue($cursor.PSObject.BaseObject)
                Slot = $cursorType.GetProperty('Slot', $instance).GetValue($cursor.PSObject.BaseObject)
            }
        }
        finally {
            $lease.Dispose()
        }
    }
    finally {
        ([IDisposable]$directory).Dispose()
    }
}

if ($Role -ceq 'ReportResumed') {
    Assert-ResumeFixture (-not [IO.Directory]::Exists($privateRoot) -and
        -not ('ADAnalyzer.Assessment.Documents' -as [type])) 'The report receiver did not start cold without the originating store.'
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:PSModuleAnalysisCachePath = Join-Path $FixtureRoot ($Role + '.modulecache')
    $approved = Read-ResumedSelection $resumedApproval
    $script:coldAttempts = [Collections.Generic.List[string]]::new()
    function Stop-ResumedReportEffect {
        $script:coldAttempts.Add($MyInvocation.InvocationName)
        throw 'The cold checkpoint report attempted forbidden work.'
    }
    foreach ($name in 'New-ADAnalyzer', 'Get-ADAnalyzerDirectoryCommand', 'Get-ADRootDSE', 'Get-ADUser',
        'Read-ADAnalyzerDirectoryIdentity', 'Read-ADAnalyzerUserPage', 'Import-Module', 'Resolve-Path',
        'Invoke-WebRequest', 'Invoke-RestMethod') {
        Set-Alias -Name $name -Value Stop-ResumedReportEffect -Scope Script
    }
    try { Get-ADAnalyzerDirectoryCommand Get-ADUser } catch {}
    try { Resolve-Path 'resumed-report:canary' } catch {}
    Assert-ResumeFixture (($script:coldAttempts -join '|') -ceq 'Get-ADAnalyzerDirectoryCommand|Resolve-Path') (
        'The prepared report observer missed a caught effect attempt.'
    )
    $script:coldAttempts.Clear()
    . (Join-Path $PackageRoot 'bin/ADAnalyzer.ps1')
    $entry = Get-Command -Name Open-ADAnalyzerAccountEvidence
    Assert-ResumeFixture ($entry.ScriptBlock.File -ceq (Join-Path $PackageRoot 'bin/AssessmentHost.ps1')) (
        'The report did not start through the exact unmodified Class loader.'
    )
    $inputStream = [IO.File]::Open($resumedSavePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $selectionArgs = @{
            InputStream = $inputStream
            SourcePath = $resumedSavePath
            Sha256 = $approved.Digest
            ArtifactId = $resumedArtifactId
            ArtifactVersion = $resumedArtifactVersion
        }
        $opened = & $entry @selectionArgs
        Assert-ResumeFixture ($inputStream.CanRead -and $inputStream.Position -eq $inputStream.Length -and
            $null -eq $opened.Evaluation -and $opened.Evidence.Recorded.Reason -ceq 'ReaderViewUnverified' -and
            $opened.Evidence.ProvenanceIdentifier -ceq ('capture:' + $approved.Capture.ToString('D'))) (
            'Cold Open did not preserve the exact recorded-only selection and borrowed handle.'
        )
    }
    finally {
        $inputStream.Dispose()
    }
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
    Assert-ResumeFixture ($report.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountEvidenceReport' -and
        $report.EvidenceSha256 -ceq $approved.Digest -and $report.EvaluationId -ceq $approved.Evaluation.ToString('D') -and
        $report.ObservedAt.EqualsExact($approved.Observed) -and $report.ObjectGuid -eq $secondGuid -and
        $report.ScopeId -ceq 'checkpoint-progress-scope' -and $report.SourceId -ceq 'checkpoint-progress-source' -and
        $report.Execution -ceq 'Recorded' -and $report.Outcome -ceq 'Unknown' -and
        $report.Coverage -ceq 'Limited' -and $report.Enabled -eq $true -and $null -eq $report.PasswordNeverExpires -and
        $report.Uncertainty -ceq 'The saved observation lacks a verified reader view.') (
        'The report changed the settled observation, exact selection, result or uncertainty.'
    )
    Assert-ResumeFixture ($script:coldAttempts.Count -eq 0 -and @(
            [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }
        ).Count -eq 0) 'The cold report performed a guarded action or loaded the provider.'
    $coldMarker
    return
}

if ($Role -ne 'Parent') {
    Assert-ResumeFixture ($RequestId -ne [guid]::Empty -and
        [IO.Directory]::Exists($privateRoot) -and [IO.File]::Exists($modulePath)) (
        'The child requires the parent-owned local package, protected store and request.'
    )
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:PSModuleAnalysisCachePath = Join-Path $FixtureRoot ($Role + '.modulecache')
    $env:ADANALYZER_RESUME_FIXTURE_TRACE = Get-ResumeTracePath $Role
    $env:ADANALYZER_RESUME_FIXTURE_PROVIDER_HELD = if ($Role -ceq 'PreCommitFailure') {
        $preCommitHeldMarker
    }
    else {
        $providerHeldMarker
    }
    $env:ADANALYZER_RESUME_FIXTURE_PROVIDER_RELEASE = $preCommitReleaseMarker
    $env:ADANALYZER_RESUME_FIXTURE_ROLE = $Role
    $env:ADANALYZER_RESUME_EXPIRY = $ExpiryCase
    $env:ADANALYZER_RESUME_SUBJECT = if ($Role -cin 'Restarted', 'ResumeUnacknowledged') { 'second' } else { 'first' }
    $env:ADANALYZER_RESUME_FIXTURE_FOREGROUND = [string][Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId

    $module = Import-Module -Name $modulePath -PassThru -DisableNameChecking
    $factory = Get-Command -Name New-ADAnalyzer -CommandType Function
    $factoryPath = Join-Path $copiedPackage 'bin/AssessmentHost.ps1'
    Assert-ResumeFixture ($module.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
        $factory.ScriptBlock.File -eq $factoryPath -and -not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) (
        'The test did not load the actual packaged factory without an ambient AD drive.'
    )
    $selection = New-ResumeSelection
    $operations = $selection.Operations
    $plan = $selection.Plan
    $store = $selection.Store
    $credential = $selection.Credential
    Assert-ResumeTrace $Role ''

    switch ($Role) {
        'Sparse' {
            Assert-ResumeFixture ($RequestId -eq [guid]::ParseExact((129).ToString('x32'), 'N') -and
                [IO.Directory]::GetFileSystemEntries($privateRoot).Length -eq 0) 'Use the exact fresh sparse fixture store.'
            $olderId = $RequestId
            $olderStart = $operations.StartCheckpoint($plan, $olderId, $store, $credential)
            $started = Get-SettledResumeStep $selection $olderStart
            Assert-ResumeProgress $started 1 $false
            $olderFinish = $operations.Resume($plan, $olderId, $store, $credential)
            $finished = Get-SettledResumeStep $selection $olderFinish
            Assert-ResumeProgress $finished 2 $false
            $prefix = $olderId.ToString('N')
            $ticket = Join-Path $privateRoot ($prefix + '.retention')
            $digest = (Get-FileHash -LiteralPath $ticket -Algorithm SHA256).Hash
            $shadow = (130).ToString('x32') + '.retention'
            # Use the same private child ACL as production so only the mismatched ticket ID disqualifies this copy.
            New-ResumePublicationFixtureRecord $store $shadow ([IO.File]::ReadAllBytes($ticket))
            $prior = $firstTrace + '|' + $secondTrace
            Assert-ResumeTrace $Role $prior
            $now = [DateTimeOffset]::UtcNow
            if ($now -le $finished.FinishedAt) { $now = ([DateTimeOffset]$finished.FinishedAt).AddTicks(1) }
            New-SparseRetentionTickets $store $now
            $startDue = Join-Path $privateRoot ((3).ToString('x32') + '.retention')
            $resumeDue = Join-Path $privateRoot ((75).ToString('x32') + '.retention')
            Assert-ResumeFixture ([IO.Directory]::GetFiles($privateRoot, '*.retention').Length -eq 1024 -and
                [IO.File]::Exists($startDue) -and [IO.File]::Exists($resumeDue)) 'Missing protected sparse tickets.'
            $RequestId = [guid]::ParseExact((1025).ToString('x32'), 'N')
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $first = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            $one = Get-SettledResumeStep $selection $first
            $startMs = $timer.ElapsedMilliseconds
            Assert-ResumeProgress $one 1 $false
            Assert-ResumeReceipt $one.Completed[0] 0 $firstGuid $false
            Assert-ResumeTrace $Role ($prior + '|' + $firstTrace)
            $afterFirst = Invoke-FixtureRetentionCursor $store
            Assert-ResumeFixture ($afterFirst.Version -eq 1 -and $afterFirst.Anchor.ToString('N') -ceq (64).ToString('x32') -and
                -not [IO.File]::Exists($startDue) -and [IO.File]::Exists($resumeDue) -and
                [IO.Directory]::GetFiles($privateRoot, '*.retention').Length -eq 1023) 'Wrong first sweep.'
            $claim = Join-Path $privateRoot 'active.scan'
            $claimHash = (Get-FileHash -LiteralPath $claim -Algorithm SHA256).Hash
            $early = Invoke-FixtureCheckpointSweep $store ([DateTimeOffset]::UtcNow) -StopAfterNames 37
            $afterCancel = Invoke-FixtureRetentionCursor $store
            $readback = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeFixture ($early.Calls -eq 38 -and [IO.File]::Exists($resumeDue) -and
                $afterCancel.Version -eq $afterFirst.Version -and $afterCancel.Anchor -eq $afterFirst.Anchor -and
                (Get-ResumeReceiptWitness $readback) -ceq (Get-ResumeReceiptWitness $one) -and
                $claimHash -ceq (Get-FileHash -LiteralPath $claim -Algorithm SHA256).Hash) 'Cancelled maintenance changed active custody or cursor.'
            $timer.Restart()
            $second = $operations.Resume($plan, $RequestId, $store, $credential)
            $two = Get-SettledResumeStep $selection $second
            $resumeMs = $timer.ElapsedMilliseconds
            Assert-ResumeProgress $two 2 $false
            Assert-ResumeReceipt $two.Completed[1] 1 $secondGuid $true
            Assert-ResumeFixture ((Get-ResumeReceiptWitness $two) -ceq (Get-ResumeReceiptWitness $one) -and
                $two.Completed[1].AttemptId -eq $second.AttemptId -and $second.AttemptId -ne $first.AttemptId -and
                -not [IO.File]::Exists($claim)) 'Resume changed the original attempt or failed to retire its claim.'
            $afterSecond = Invoke-FixtureRetentionCursor $store
            $count = [IO.Directory]::GetFiles($privateRoot, '*.retention').Length
            Assert-ResumeFixture ($afterSecond.Version -eq 2 -and $afterSecond.Anchor.ToString('N') -ceq (128).ToString('x32') -and
                -not [IO.File]::Exists($resumeDue) -and $count -eq 1023) 'Wrong second sweep.'
            $due = ([DateTimeOffset]$finished.FinishedAt).AddDays(30)
            $before = @(Get-ResumeStoreWitness)
            Assert-ResumeRefusal { Invoke-ResumedAccessClock $selection $olderId $due } 'retention period has expired'
            # One cancellation check precedes enumeration, then one per name. Interrupt on the final name.
            $late = Invoke-FixtureCheckpointSweep $store $due -StopAfterNames $count
            Assert-ResumeFixture ($late.Calls -eq ($count + 1) -and
                (@(Get-ResumeStoreWitness) -join '|') -ceq ($before -join '|')) 'Readback or late cancellation changed protected records.'
            $follow = Invoke-FixtureCheckpointSweep $store $due -MeasureLease
            $advanced = Invoke-FixtureRetentionCursor $store
            Assert-ResumeFixture ($advanced.Version -eq 3 -and $advanced.Anchor.ToString('N') -ceq (192).ToString('x32') -and
                $digest -ceq (Get-FileHash -LiteralPath (Join-Path $privateRoot $shadow) -Algorithm SHA256).Hash -and
                [IO.Directory]::GetFiles($privateRoot, '*.retention').Length -eq 1022) 'Follow-up lost a due or mismatched ticket.'
            $keep = @($before | Where-Object { $_ -cnotlike 'retention.cursor.*' -and $_ -cnotlike ($prefix + '.*') })
            Assert-ResumeFixture ($keep.Length -eq ($before.Length - 9)) 'Expect two cursor slots, one ticket and six actual journal records.'
            foreach ($attempt in 1,2) {
                if ($attempt -eq 2) { Invoke-FixtureCheckpointSweep $store $due }
                $actual = @(Get-ResumeStoreWitness | Where-Object { $_ -cnotlike 'retention.cursor.*' })
                Assert-ResumeFixture (($actual -join '|') -ceq ($keep -join '|')) 'Retirement must remove only the older run, once.'
            }
            Assert-ResumeTrace $Role ($prior + '|' + $firstTrace + '|' + $secondTrace)
            Write-Output ('SPARSE tickets=1024 startUpperMs={0} resumeUpperMs={1} cancelSweepMs={2} followSweepMs={3}' -f
                $startMs, $resumeMs, $late.LeaseMs, $follow.LeaseMs)
            # Wrap through a live ticket, then resume from the now-retired anchor.
            $tail = [guid]::ParseExact((1023).ToString('x32'), 'N')
            $tailFile = Join-Path $privateRoot ($tail.ToString('N') + '.retention')
            $saved = $RequestId
            $RequestId = [guid]::ParseExact((1026).ToString('x32'), 'N')
            $cut = Invoke-FixtureRetentionCursor $store -Anchor ([guid]::ParseExact((1022).ToString('x32'), 'N'))
            Assert-ResumeFixture ($cut.Anchor.ToString('N') -ceq (1022).ToString('x32') -and
                [IO.File]::Exists($tailFile)) 'Missing tail or wrap anchor.'
            $inventory = @([IO.Directory]::GetFiles($privateRoot, '*.retention') | Sort-Object)
            $probe = New-ResumeSelection
            try {
                $inspected = $probe.Operations.ReadCheckpoint($probe.Plan, $saved, $probe.Store)
                Assert-ResumeFixture ($inspected.RunId -eq $two.RunId -and $inventory.Count -eq 1022 -and
                    ($inventory -join '|') -ceq (([IO.Directory]::GetFiles($privateRoot, '*.retention') | Sort-Object) -join '|')) (
                    'Plan or readback touched the pending tail.'
                )
            } finally { $probe.Credential.Password.Dispose() }
            $kept = @($inventory | Where-Object { $_ -cne $tailFile })
            $wrap = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            try {
                $step = $operations.GetCheckpointResult($wrap)
                Assert-ResumeProgress $step 1 $false
                Assert-ResumeReceipt $step.Completed[0] 0 $firstGuid $false
                $beforeStatus = @([IO.Directory]::GetFiles($privateRoot, '*.retention') | Sort-Object)
                $status = $operations.CheckpointStatus($wrap)
                $afterStatus = @([IO.Directory]::GetFiles($privateRoot, '*.retention') | Sort-Object)
                Assert-ResumeFixture ($status.Settled -and $status.ResultAvailable -and
                    $status.CleanupState -ceq 'Complete' -and $status.DirectoryReadAttempts -eq 2 -and
                    ($beforeStatus -join '|') -ceq ($kept -join '|') -and
                    ($afterStatus -join '|') -ceq ($kept -join '|')) 'Wrap or Status retired an unrelated ticket.'
            } finally { $wrap.Dispose() }
            # Three tail names and 61 from the start, with ticket 3 already gone.
            $wrapped = Invoke-FixtureRetentionCursor $store
            Assert-ResumeFixture ($wrapped.Version -eq ($cut.Version + 1) -and
                $wrapped.Anchor.ToString('N') -ceq (62).ToString('x32')) 'Start wrapped to the wrong position.'
            $stale = Invoke-FixtureRetentionCursor $store -Anchor $tail
            Assert-ResumeFixture ($stale.Anchor -eq $tail -and -not [IO.File]::Exists($tailFile)) 'Expected a retired anchor.'
            $interrupted = Invoke-FixtureCheckpointSweep $store ([DateTimeOffset]::UtcNow) -StopAfterNames $kept.Count
            $unchanged = Invoke-FixtureRetentionCursor $store
            Assert-ResumeFixture ($interrupted.Calls -eq ($kept.Count + 1) -and
                $unchanged.Anchor -eq $tail -and $unchanged.Version -eq $stale.Version) 'Cancellation moved the stale anchor.'
            $resumeWrap = $operations.Resume($plan, $RequestId, $store, $credential)
            $completed = Get-SettledResumeStep $selection $resumeWrap
            Assert-ResumeProgress $completed 2 $false
            Assert-ResumeReceipt $completed.Completed[1] 1 $secondGuid $true
            $next = Invoke-FixtureRetentionCursor $store
            $current = @([IO.Directory]::GetFiles($privateRoot, '*.retention') | Sort-Object)
            $own = Join-Path $privateRoot ($RequestId.ToString('N') + '.retention')
            Assert-ResumeFixture ($next.Version -eq ($stale.Version + 1) -and
                $next.Anchor.ToString('N') -ceq (63).ToString('x32') -and $current.Count -eq 1022 -and
                ($current -join '|') -ceq (($kept + $own) -join '|') -and
                (Get-ResumeReceiptWitness $completed) -ceq (Get-ResumeReceiptWitness $step) -and
                $digest -ceq (Get-FileHash -LiteralPath (Join-Path $privateRoot $shadow) -Algorithm SHA256).Hash -and
                -not [IO.File]::Exists($claim)) 'Resume changed the first receipt, protected set or stale-anchor progress.'
            Assert-ResumeTrace $Role ($prior + '|' + $firstTrace + '|' + $secondTrace + '|' + $firstTrace + '|' + $secondTrace)
            Write-Output $wrapMarker
            Write-Output $sparseMarker
            break
        }
        'FixedControl' {
            $first = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            $started = Get-SettledResumeStep $selection $first
            Assert-ResumeProgress $started 1 $false
            Assert-FixedReceipt $started.Completed[0] 0 $firstGuid
            Assert-ResumeFixture ($started.Completed[0].AttemptId -eq $first.AttemptId) 'Wrong initial expiry attempt.'
            Assert-ResumeTrace $Role $firstTrace
            $env:ADANALYZER_RESUME_SUBJECT = 'second'
            $second = $operations.Resume($plan, $RequestId, $store, $credential)
            $finished = Get-SettledResumeStep $selection $second
            Assert-ResumeProgress $finished 2 $false
            $loaded = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $loaded 2 $false
            Assert-FixedReceipt $loaded.Completed[0] 0 $firstGuid
            Assert-FixedReceipt $loaded.Completed[1] 1 $secondGuid
            Assert-ResumeFixture ((Get-ResumeReceiptWitness $started) -ceq (Get-ResumeReceiptWitness $loaded) -and
                $loaded.Completed[1].AttemptId -eq $second.AttemptId -and $first.AttemptId -ne $second.AttemptId -and
                $loaded.Completed[0].CollectionId -ne $loaded.Completed[1].CollectionId -and
                $loaded.Completed[0].EvaluationId -ne $loaded.Completed[1].EvaluationId -and
                $loaded.Completed[1].EvaluationId -eq $finished.Completed[1].EvaluationId) (
                'A later coverage gap changed the first receipt or manufactured a new second evaluation.'
            )
            Assert-FixedEvaluation $loaded.Completed[0]
            if ($ExpiryCase -cin 'Missing', 'Denied') {
                Assert-ResumeRefusal { $loaded.Completed[1].Evaluate() } 'requires committed password expiry facts'
            }
            else { Assert-FixedEvaluation $loaded.Completed[1] }
            $expected = if ($ExpiryCase -ceq 'Denied') {
                $firstTrace + '|' + $identityTrace + '|lookup:user|call:second|denied:second'
            }
            else { $firstTrace + '|' + $secondTrace }
            Assert-ResumeTrace $Role $expected
            Write-Output ('PASS fixed expiry control ' + $ExpiryCase)
            break
        }
        { $_ -in 'Normal', 'Committed' } {
            if ($Role -ceq 'Normal') {
                & $module {
                    try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADGroup -AuthorizedReader }
                    catch { }
                }
                Assert-ResumeTrace $Role 'refused:selector'
                [IO.File]::Delete((Get-ResumeTracePath $Role))
            }
            $first = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            $started = Get-SettledResumeStep $selection $first
            Assert-ResumeProgress $started 1 $false
            Assert-ResumeReceipt $started.Completed[0] 0 $firstGuid $false
            Assert-ResumeFixture ($started.Completed[0].AttemptId -eq $first.AttemptId) 'The first receipt was issued for the wrong attempt.'
            Assert-ResumeTrace $Role $firstTrace

            if ($Role -ceq 'Committed') {
                Write-ResumeWitness $committedMarker (Get-ResumeReceiptWitness $started)
                Start-Sleep -Seconds 120
                throw 'The parent did not stop its committed worker process.'
            }

            Assert-ResumeRefusal { $started.Completed[0].Evaluate() } 'requires committed password expiry facts'
            $beforeMaintenance = @(Get-ResumeStoreWitness)
            Invoke-FixtureCheckpointSweep $store ([DateTimeOffset]::UtcNow.AddDays(60))
            Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq ($beforeMaintenance -join '|')) (
                'Retention during the live claim changed unfinished app-managed records.'
            )
            $readback = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $readback 1 $false
            Assert-ResumeFixture ((Get-ResumeReceiptWitness $readback) -ceq (Get-ResumeReceiptWitness $started)) (
                'Acknowledgment and durable readback differ.'
            )
            $second = $operations.Resume($plan, $RequestId, $store, $credential)
            $finished = Get-SettledResumeStep $selection $second
            Assert-ResumeProgress $finished 2 $false
            Assert-ResumeReceipt $finished.Completed[1] 1 $secondGuid $true
            Assert-ResumeFixture ((Get-ResumeReceiptWitness $finished) -ceq (Get-ResumeReceiptWitness $started) -and
                $finished.Completed[1].AttemptId -eq $second.AttemptId -and
                $first.AttemptId -ne $second.AttemptId -and $finished.FinishedAt -ge $finished.Completed[1].ObservedAt) (
                'Finishing the run changed a prior receipt or did not bind the new attempt and termination.'
            )
            $name = $RequestId.ToString('N')
            $ticket = Join-Path $privateRoot ($name + '.retention')
            $admission = Join-Path $privateRoot ($name + '.scan')
            $third = Join-Path $privateRoot ($name + '.3.progress')
            $firstRecord = Join-Path $privateRoot ($name + '.1.progress')
            Assert-ResumeFixture ([IO.File]::Exists($ticket) -and
                -not [IO.File]::Exists((Join-Path $privateRoot 'active.scan'))) (
                'A completed production scan released its claim without committing the retention ticket.'
            )

            [IO.File]::WriteAllText($retirementSentinel, 'Fixture sentinel outside the checkpoint journal.')
            $due = ([DateTimeOffset]$finished.FinishedAt).AddDays(30)
            $beforeMaintenance = @(Get-ResumeStoreWitness | Where-Object { $_ -cnotlike 'retention.cursor.*|*' })
            Invoke-FixtureCheckpointSweep $store ($due.AddTicks(-1))
            $afterYoung = @(Get-ResumeStoreWitness)
            $unchangedJournal = @($afterYoung | Where-Object { $_ -cnotlike 'retention.cursor.*|*' })
            Assert-ResumeFixture (($unchangedJournal -join '|') -ceq ($beforeMaintenance -join '|')) (
                'An early maintenance pass changed the still-retained checkpoint journal.'
            )
            Invoke-FixtureCheckpointSweep $store $due -Cancelled
            Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq ($afterYoung -join '|')) (
                'A cancelled maintenance pass changed owned files or cursor progress.'
            )
            $held = [IO.File]::Open($third, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                Invoke-FixtureCheckpointSweep $store $due
                Assert-ResumeFixture (-not [IO.File]::Exists($firstRecord) -and [IO.File]::Exists($third) -and
                    [IO.File]::Exists($ticket) -and [IO.File]::Exists($admission) -and
                    [IO.File]::Exists($retirementSentinel)) (
                    'Partial native retirement failed to preserve its ticket, held child, admission or unrelated file.'
                )
            }
            finally {
                $held.Dispose()
            }
            $held = [IO.File]::Open($admission, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                Invoke-FixtureCheckpointSweep $store $due
                Assert-ResumeFixture ([IO.File]::Exists($ticket) -and [IO.File]::Exists($admission) -and
                    @([IO.Directory]::EnumerateFiles($privateRoot, ($name + '.*.progress'))).Count -eq 0) (
                    'The admission hold did not leave a partially retired request with no progress files.'
                )
            }
            finally {
                $held.Dispose()
            }
            $firstCursor = Invoke-FixtureRetentionCursor $store
            $advanced = Invoke-FixtureRetentionCursor $store -Anchor ([guid]::NewGuid())
            Assert-ResumeFixture ($advanced.Version -eq $firstCursor.Version + 1 -and $advanced.Slot -ne $firstCursor.Slot -and
                [IO.File]::Exists((Join-Path $privateRoot ('retention.cursor.' + $firstCursor.Slot))) -and
                [IO.File]::Exists((Join-Path $privateRoot ('retention.cursor.' + $advanced.Slot)))) (
                'Two protected cursor generations did not alternate or retain their predecessor.'
            )
            $interrupted = Invoke-FixtureRetentionCursor $store -Anchor ([guid]::NewGuid()) -InterruptAfterOlderSlot
            Assert-ResumeFixture ($interrupted.Version -eq $advanced.Version -and $interrupted.Anchor -eq $advanced.Anchor -and
                [IO.File]::Exists((Join-Path $privateRoot ('retention.cursor.' + $advanced.Slot))) -and
                -not [IO.File]::Exists((Join-Path $privateRoot ('retention.cursor.' + $firstCursor.Slot)))) (
                'An interruption after removing the older cursor discarded the newest confirmed progress.'
            )
            Write-ResumeWitness $retirementCursorWitness ($advanced.Version.ToString([Globalization.CultureInfo]::InvariantCulture) +
                '|' + $advanced.Anchor.ToString('D'))
            Write-ResumeWitness $retirementStarted ($due.ToString('o', [Globalization.CultureInfo]::InvariantCulture))
            Assert-ResumeTrace $Role ($firstTrace + '|' + $secondTrace)
            Write-Output $normalMarker
            break
        }
        'RetirementRestarted' {
            & (Join-Path $PSScriptRoot 'CheckpointRetentionCursorFixture.ps1') -Assembly ($store.GetType().Assembly)
            $retainedCursor = Invoke-FixtureRetentionCursor $store
            $cursorWitness = $retainedCursor.Version.ToString([Globalization.CultureInfo]::InvariantCulture) +
                '|' + $retainedCursor.Anchor.ToString('D')
            Assert-ResumeFixture ($cursorWitness -ceq [IO.File]::ReadAllText($retirementCursorWitness)) (
                'The new process did not recover the newest confirmed cursor generation after interruption.'
            )
            $nextAnchor = [guid]::NewGuid()
            $advanced = Invoke-FixtureRetentionCursor $store -Anchor $nextAnchor
            Assert-ResumeFixture ($advanced.Version -eq $retainedCursor.Version + 1 -and
                $advanced.Anchor -eq $nextAnchor -and $advanced.Slot -ne $retainedCursor.Slot) (
                'The new process could not continue the interrupted cursor update.'
            )
            $name = $RequestId.ToString('N')
            $ticket = Join-Path $privateRoot ($name + '.retention')
            Assert-ResumeFixture ([IO.File]::Exists($ticket) -and [IO.File]::Exists($retirementSentinel) -and
                [IO.File]::Exists((Join-Path $privateRoot ($name + '.scan'))) -and
                @([IO.Directory]::EnumerateFiles($privateRoot, ($name + '.*.progress'))).Count -eq 0) (
                'The new process did not receive a partially retired protected journal.'
            )
            $work = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            try {
                Assert-ResumeRefusal { $operations.GetCheckpointResult($work) } 'The checkpoint is already finished and has outstanding retirement cleanup.'
            }
            finally {
                $work.Dispose()
            }
            Assert-ResumeRefusal { $operations.ReadCheckpoint($plan, $RequestId, $store) } (
                'The checkpoint is already finished and has outstanding retirement cleanup.'
            )
            Assert-ResumeFixture ([IO.File]::Exists($ticket)) 'An attempted reuse dropped the retirement authority.'
            $due = [DateTimeOffset]::ParseExact(
                [IO.File]::ReadAllText($retirementStarted), 'o', [Globalization.CultureInfo]::InvariantCulture
            )
            Assert-ResumeTrace $Role ''
            $activeRequest = [guid]::NewGuid()
            $activeOperation = $operations.StartCheckpoint($plan, $activeRequest, $store, $credential)
            $activeProgress = Get-SettledResumeStep $selection $activeOperation
            Assert-ResumeFixture ($activeProgress.RequestId -eq $activeRequest -and $activeProgress.Completed.Count -eq 1) (
                'The unrelated checkpoint did not leave a genuine active claim.'
            )

            $activeName = $activeRequest.ToString('N')
            $activeAdmission = Join-Path $privateRoot ($activeName + '.scan')
            $heldAdmission = Join-Path $FixtureRoot 'fixture-only.active-admission.held'
            # Temporarily remove only the fixture-owned admission to exercise a protected but unbound active claim.
            [IO.File]::Move($activeAdmission, $heldAdmission)
            try {
                Invoke-FixtureCheckpointSweep $store $due
                Assert-ResumeFixture ([IO.File]::Exists($ticket)) (
                    'An active claim without its exact admission allowed retirement.'
                )
            }
            finally {
                [IO.File]::Move($heldAdmission, $activeAdmission)
            }
            Assert-ResumeTrace $Role $firstTrace
            $beforeRetirement = @(Get-ResumeStoreWitness | Where-Object {
                $_.StartsWith($activeName + '.', [StringComparison]::Ordinal) -or $_.StartsWith('active.scan|')
            })
            Assert-ResumeFixture ($beforeRetirement.Count -eq 4) 'The protected active run did not have its expected journal and claim.'

            $contender = $operations.StartCheckpoint($plan, [guid]::NewGuid(), $store, $credential)
            try {
                Assert-ResumeRefusal { $operations.GetCheckpointResult($contender) } (
                    'The approved store owns another unfinished scan.'
                )
            }
            finally {
                $contender.Dispose()
            }
            Assert-ResumeTrace $Role $firstTrace
            Assert-ResumeFixture ([IO.File]::Exists($ticket)) 'The current UTC clock prematurely retired the fixture ticket.'

            Invoke-FixtureCheckpointSweep $store $due
            $afterRetirement = @(Get-ResumeStoreWitness | Where-Object {
                $_.StartsWith($activeName + '.', [StringComparison]::Ordinal) -or $_.StartsWith('active.scan|')
            })
            Assert-ResumeFixture (-not [IO.File]::Exists($ticket) -and [IO.File]::Exists($retirementSentinel) -and
                @([IO.Directory]::EnumerateFiles($privateRoot, ($name + '.*'))).Count -eq 0 -and
                ($beforeRetirement -join '|') -ceq ($afterRetirement -join '|')) (
                'The fresh native process did not retire only the unrelated terminal journal.'
            )
            Assert-ResumeRefusal { $operations.ReadCheckpoint($plan, $RequestId, $store) } 'The checkpoint run was not found.'
            Assert-ResumeTrace $Role $firstTrace
            $activeResume = $operations.Resume($plan, $activeRequest, $store, $credential)
            $activeFinished = Get-SettledResumeStep $selection $activeResume
            Assert-ResumeFixture ($activeFinished.RunId -eq $activeProgress.RunId -and $activeFinished.Completed.Count -eq 2) (
                'The originally protected run could not resume after unrelated retirement.'
            )
            Assert-ResumeTrace $Role ($firstTrace + '|' + $secondTrace)
            Write-Output $retirementMarker
            Write-Output $retirementCursorMarker
            break
        }
        'Unacknowledged' {
            $operation = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            $watch = [Diagnostics.Stopwatch]::StartNew()
            do {
                Assert-ResumeFixture ($watch.Elapsed.TotalSeconds -lt 70) 'The first worker step did not settle.'
                $status = $operations.CheckpointStatus($operation)
                if (-not $status.Settled) {
                    Start-Sleep -Milliseconds 25
                }
            } while (-not $status.Settled)
            Assert-ResumeFixture ($status.ResultAvailable -and $status.DirectoryReadAttempts -eq 2 -and
                $status.CleanupState -ceq 'Complete') 'The unacknowledged step did not complete normally.'
            if ($fixed) {
                # The parent kills this settled child before it asks for or reads the issued result.
                Assert-ResumeTrace $Role $firstTrace
                Write-ResumeWitness $unacknowledgedAttempt ($operation.AttemptId.ToString('D'))
                Start-Sleep -Seconds 120
                throw 'The parent did not interrupt the unacknowledged expiry operation.'
            }
            $earlier = [guid]::ParseExact([IO.File]::ReadAllText($committedMarker).Split('|')[0], 'D')
            Assert-ResumeRefusal {
                Invoke-ResumedAccessClock $selection $earlier ([DateTimeOffset]::UtcNow.AddDays(31))
            } 'retention period has expired'
            # The active claim belongs to another run. Losing its admission cannot extend the first run.
            $otherAdmission = Join-Path $privateRoot ($RequestId.ToString('N') + '.scan')
            $heldAdmission = Join-Path $FixtureRoot 'unacknowledged.admission.held'
            [IO.File]::Move($otherAdmission, $heldAdmission)
            try {
                $before = @(Get-ResumeStoreWitness) -join '|'
                Assert-ResumeRefusal {
                    Invoke-ResumedAccessClock $selection $earlier ([DateTimeOffset]::UtcNow.AddDays(31))
                } 'retention period has expired'
                Assert-ResumeFixture ((@(Get-ResumeStoreWitness) -join '|') -ceq $before) (
                    'A refused expired read changed protected files.'
                )
            }
            finally {
                [IO.File]::Move($heldAdmission, $otherAdmission)
            }
            Write-Output $unboundClaimMarker
            Assert-ResumeTrace $Role $firstTrace
            $operation.Dispose()
            # The original caller never consumes the committed result or reads its receipt.
            Write-ResumeWitness $unacknowledgedAttempt ($operation.AttemptId.ToString('D'))
            Write-Output $unacknowledgedMarker
            break
        }
        { $_ -in 'InspectCommitted', 'Restarted', 'ResumeUnacknowledged' } {
            $readback = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $readback 1 $false
            Assert-ResumeReceipt $readback.Completed[0] 0 $firstGuid $false
            if ($Role -ceq 'ResumeUnacknowledged') {
                $expectedAttempt = [guid]::ParseExact([IO.File]::ReadAllText($unacknowledgedAttempt), 'D')
                Assert-ResumeFixture ($readback.Completed[0].AttemptId -eq $expectedAttempt) (
                    'The independently recovered receipt did not belong to the original unacknowledged attempt.'
                )
                $expected = Get-ResumeReceiptWitness $readback
            }
            else {
                $expected = [IO.File]::ReadAllText($committedMarker)
                Assert-ResumeFixture ((Get-ResumeReceiptWitness $readback) -ceq $expected) (
                    'The fresh process could not authenticate the exact committed first subject.'
                )
            }
            Assert-ResumeTrace $Role ''
            if ($fixed) {
                Assert-FixedEvaluation $readback.Completed[0]
                Assert-ResumeTrace $Role ''
                if ($Role -ceq 'InspectCommitted') { Assert-FixedSelection $selection }
            }
            if ($Role -ceq 'InspectCommitted') {
                Assert-ResumeRefusal {
                    $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $readback.RunId, $firstGuid,
                        $readback.Completed[0].EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                } 'has not confirmed settlement'
                Assert-ResumeTrace $Role ''
                Write-Output $readbackMarker
                break
            }

            $protectedClaim = if ($Role -ceq 'Restarted') {
                ,([IO.File]::ReadAllBytes((Join-Path $privateRoot 'active.scan')))
            }
            $operation = $operations.Resume($plan, $RequestId, $store, $credential)
            $resumed = Get-SettledResumeStep $selection $operation
            Assert-ResumeProgress $resumed 2 $false
            Assert-ResumeReceipt $resumed.Completed[1] 1 $secondGuid $true
            Assert-ResumeFixture ((Get-ResumeReceiptWitness $resumed) -ceq $expected -and
                $resumed.Completed[1].AttemptId -eq $operation.AttemptId -and
                $resumed.Completed[0].AttemptId -ne $operation.AttemptId -and
                $resumed.Completed[0].EvaluationId -ne $resumed.Completed[1].EvaluationId -and
                $resumed.Completed[0].CaptureId -ne $resumed.Completed[1].CaptureId -and
                $resumed.FinishedAt -ge $resumed.Completed[1].ObservedAt) (
                'Resume duplicated or rewrote prior evidence instead of settling the distinct pending work.'
            )
            $after = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $after 2 $false
            Assert-ResumeReceipt $after.Completed[1] 1 $secondGuid $true
            Assert-ResumeFixture ((Get-ResumeReceiptWitness $after) -ceq $expected -and
                $after.FinishedAt -eq $resumed.FinishedAt -and
                $after.Completed[1].EvaluationId -eq $resumed.Completed[1].EvaluationId) (
                'Terminal acknowledgment was not backed by the exact durable outcomes.'
            )

            $duplicate = $operations.Resume($plan, $RequestId, $store, $credential)
            Assert-ResumeRefusal { $operations.GetCheckpointResult($duplicate) } 'already finished'
            $duplicate.Dispose()
            Assert-ResumeTrace $Role $secondTrace
            if ($fixed) {
                Assert-ResumeFixture ($after.Completed[1].CollectionId -ne $after.Completed[0].CollectionId) (
                    'The second expiry read borrowed the first collection identity.'
                )
                Assert-FixedEvaluation $after.Completed[1]
                Assert-ResumeRefusal {
                    $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $after.RunId, $firstGuid,
                        $after.Completed[0].EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                } 'supports only disabled-state receipts'
                if ($Role -ceq 'Restarted') {
                    Assert-FixedJournal $selection $after
                    Assert-ResumeRefusal {
                        Invoke-ResumedAccessClock $selection $RequestId (([DateTimeOffset]$after.FinishedAt).AddDays(30))
                    } 'retention period has expired'
                    Write-Output $restartMarker
                }
                else { Write-Output $resumeUnacknowledgedMarker }
                Assert-ResumeTrace $Role $secondTrace
                break
            }
            if ($Role -ceq 'ResumeUnacknowledged') {
                Write-Output $resumeUnacknowledgedMarker
            }
            else {
                $receipt = $after.Completed[1]
                $journalBefore = @(Get-ResumeStoreWitness) -join '|'
                Assert-ResumeRefusal {
                    $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, [guid]::NewGuid(), $secondGuid,
                        $receipt.EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                } 'does not match the approved run'
                Assert-ResumeRefusal {
                    $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $after.RunId, $firstGuid,
                        $receipt.EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                } 'does not match the approved subject and evaluation'
                $differentOwner = New-ResumeSelection
                try {
                    Assert-ResumeRefusal {
                        $differentOwner.Operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $after.RunId,
                            $secondGuid, $receipt.EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                    } 'plan issued by this assessment'
                }
                finally {
                    $differentOwner.Credential.Password.Dispose()
                }
                $ticket = Join-Path $privateRoot ($RequestId.ToString('N') + '.retention')
                $heldTicket = Join-Path $FixtureRoot 'resumed retained ticket'
                [IO.File]::Move($ticket, $heldTicket)
                try {
                    Assert-ResumeRefusal {
                        $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $after.RunId, $secondGuid,
                            $receipt.EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                    } 'finish has no confirmed retention record'
                    $projected = Invoke-ResumedAccessClock $selection $RequestId (([DateTimeOffset]$after.FinishedAt).AddDays(30))
                    Assert-ResumeFixture ($projected.RunId -eq $after.RunId -and
                        $projected.Completed[1].EvaluationId -eq $receipt.EvaluationId) (
                        'The absence of an authenticated retention ticket removed provisional recovery access.'
                    )
                }
                finally {
                    [IO.File]::Move($heldTicket, $ticket)
                }
                $artifact = $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $after.RunId, $secondGuid,
                    $receipt.EvaluationId, $resumedArtifactId, $resumedArtifactVersion)
                Assert-ResumedAccessExpiry $selection $RequestId $after $protectedClaim
                $bytes = $artifact.GetBytes()
                $sha256 = [Security.Cryptography.SHA256]::Create()
                try {
                    $observedDigest = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
                }
                finally {
                    $sha256.Dispose()
                }
                $fields = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
                $restricted = @('readerIdentity', 'recordedFindingId', 'collectionObservationId', 'credential')
                Assert-ResumeFixture ($artifact.Sha256 -ceq $observedDigest -and [guid]$fields.subjectGuid -eq $secondGuid -and
                    $fields.recordedEvaluationId -ceq $receipt.EvaluationId.ToString('D') -and
                    $fields.recordedOutcome -ceq 'Unknown' -and $fields.recordedCoverage -ceq 'Limited' -and
                    @($restricted | Where-Object { $_ -in $fields.PSObject.Properties.Name }).Count -eq 0 -and
                    (@(Get-ResumeStoreWitness) -join '|') -ceq $journalBefore) 'Preparation changed evidence or wrote to the store.'
                Assert-ResumeTrace $Role $secondTrace

                $witness = @(
                    $after.RunId.ToString('D')
                    $receipt.EvaluationId.ToString('D')
                    $receipt.CaptureId.ToString('D')
                    $receipt.ObservedAt.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
                    $observedDigest
                ) -join '|'
                Write-ResumeWitness $resumedSelection $witness
                Write-Output $preparedMarker
                Write-Output $expiryMarker
                Write-Output $recoveryAccessMarker
                Write-Output $restartMarker
            }
            break
        }
        'PublishResumed' {
            $approved = Read-ResumedSelection $resumedApproval
            $journalBefore = @(Get-ResumeStoreWitness) -join '|'
            $artifact = $operations.PrepareCheckpointEvidence($plan, $RequestId, $store, $approved.Run, $secondGuid,
                $approved.Evaluation, $resumedArtifactId, $resumedArtifactVersion)
            Assert-ResumeFixture ($artifact.Sha256 -ceq $approved.Digest) 'Fresh preparation changed the approved bytes.'
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            try {
                $save = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new(
                    [guid]::NewGuid(), $resumedArtifactId, $resumedArtifactVersion, $approved.Digest, $resumedSavePath,
                    $identity.User.Value, [DateTimeOffset]::UtcNow.AddMinutes(5))
                $receipt = [ADAnalyzer.Assessment.Documents]::Save($artifact, $save)
                Assert-ResumeFixture ($receipt.Outcome -ceq 'Published' -and $receipt.PublicationAttributed -and
                    $receipt.RequestId -eq $save.RequestId -and $receipt.DestinationState -ceq 'ApprovedBytes' -and
                    (@(Get-ResumeStoreWitness) -join '|') -ceq $journalBefore) 'The protected Save did not publish the exact resumed result.'
            }
            finally {
                $identity.Dispose()
            }
            Assert-ResumeTrace $Role ''
            Write-Output $publishedMarker
            break
        }
        'PreCommitFailure' {
            $operation = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            $watch = [Diagnostics.Stopwatch]::StartNew()
            while (-not [IO.File]::Exists($preCommitHeldMarker)) {
                Assert-ResumeFixture ($watch.Elapsed.TotalSeconds -lt 70) 'The first raw provider did not reach the publication test barrier.'
                Assert-ResumeFixture (-not $operations.CheckpointStatus($operation).Settled) 'The first step stopped before the publication test.'
                Start-Sleep -Milliseconds 25
            }
            Assert-ResumeTrace $Role $heldTrace
            $before = $operation.LastCommittedProgress
            Assert-ResumeProgress $before 0 $true
            $name = $RequestId.ToString('N')
            $dispatch = Join-Path $privateRoot ($name + '.1.progress')
            $destination = Join-Path $privateRoot ($name + '.2.progress')
            $dispatchDigest = (Get-FileHash -LiteralPath $dispatch -Algorithm SHA256).Hash
            New-ResumePublicationFixtureRecord $store ($name + '.2.progress')
            $unexpectedDigest = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
            Write-ResumeWitness $preCommitReleaseMarker 'release'

            Assert-ResumeRefusal { $operations.GetCheckpointResult($operation) } 'stored checkpoint has an unsupported length' 'worker result'
            $status = $operations.CheckpointStatus($operation)
            $after = $operation.LastCommittedProgress
            Assert-ResumeProgress $after 0 $true
            Assert-ResumeFixture ($status.Settled -and -not $status.ResultAvailable -and
                $status.DirectoryReadAttempts -eq 2 -and $status.CleanupState -ceq 'Complete' -and
                $after.RunId -eq $before.RunId -and
                (Get-FileHash -LiteralPath $dispatch -Algorithm SHA256).Hash -ceq $dispatchDigest -and
                (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ceq $unexpectedDigest -and
                @([IO.Directory]::EnumerateFiles($privateRoot, ($name + '.*.progress'))).Count -eq 2) (
                'Publication failure accepted work, retried, or disturbed the existing durable records.'
            )
            $operation.Dispose()
            Assert-ResumeRefusal { $operations.ReadCheckpoint($plan, $RequestId, $store) } 'stored checkpoint has an unsupported length' 'durable readback'

            # Move only the fixture's inert empty record to preserve evidence and inspect the application-owned state.
            $evidencePath = Join-Path $FixtureRoot 'unexpected-publication-record'
            [IO.File]::Move($destination, $evidencePath)
            $readback = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $readback 0 $true
            Assert-ResumeFixture ($readback.RunId -eq $before.RunId -and
                (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash -ceq $unexpectedDigest) (
                'The protected run or preserved fixture evidence changed after the refusal.'
            )
            Assert-ResumeTrace $Role $firstTrace
            Write-Output $preCommitMarker
            break
        }
        'InFlight' {
            $operation = $operations.StartCheckpoint($plan, $RequestId, $store, $credential)
            $watch = [Diagnostics.Stopwatch]::StartNew()
            while (-not [IO.File]::Exists($providerHeldMarker)) {
                Assert-ResumeFixture ($watch.Elapsed.TotalSeconds -lt 70) 'Timed out waiting for the held synthetic provider.'
                Assert-ResumeFixture (-not $operations.CheckpointStatus($operation).Settled) 'The scan settled before provider hold.'
                Start-Sleep -Milliseconds 25
            }
            $status = $operations.CheckpointStatus($operation)
            Assert-ResumeFixture (-not $status.Settled -and -not $status.ResultAvailable -and
                $status.DirectoryReadAttempts -eq 2) 'Held provider did not leave the public operation unsettled.'
            Assert-ResumeFixture ($operations.CancelCheckpoint($operation)) 'The held operation did not accept cancellation.'
            $status = $operations.CheckpointStatus($operation)
            Assert-ResumeFixture ($status.CancellationRequested -and -not $status.Settled -and
                $status.DirectoryReadAttempts -eq 2) 'Cancellation changed ownership or initiated another provider request.'
            $pending = $operation.LastCommittedProgress
            Assert-ResumeProgress $pending 0 $true
            Assert-ResumeTrace $Role $heldTrace
            Write-ResumeWitness $inFlightMarker ($pending.RunId.ToString('D'))
            Start-Sleep -Seconds 120
            throw 'The parent did not stop its process while the synthetic provider was held.'
        }
        'InspectHeld' {
            $before = @(Get-ResumeStoreWitness)
            Assert-ResumeRefusal { $operations.ReadCheckpoint($plan, $RequestId, $store) } (
                'approved store is handling an active scan'
            )
            $challenger = $operations.Resume($plan, $RequestId, $store, $credential)
            Assert-ResumeRefusal { $operations.GetCheckpointResult($challenger) } 'already handling an active scan'
            $challenger.Dispose()
            Assert-ResumeRefusal { $operations.ReadCheckpoint($plan, $RequestId, $store) } (
                'approved store is handling an active scan'
            )
            $after = @(Get-ResumeStoreWitness)
            Assert-ResumeFixture (($before -join [Environment]::NewLine) -ceq ($after -join [Environment]::NewLine)) (
                'A busy readback or refused owner changed the held checkpoint store.'
            )
            Assert-ResumeTrace $Role ''
            Write-Output $heldMarker
            break
        }
        'InspectAbandoned' {
            $expected = [guid]::ParseExact([IO.File]::ReadAllText($inFlightMarker), 'D')
            $readback = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $readback 0 $true
            Assert-ResumeFixture ($readback.RunId -eq $expected) 'Pending readback changed the run identity.'
            $challenger = $operations.Resume($plan, $RequestId, $store, $credential)
            Assert-ResumeRefusal { $operations.GetCheckpointResult($challenger) } 'unresolved directory read'
            $challenger.Dispose()
            $after = $operations.ReadCheckpoint($plan, $RequestId, $store)
            Assert-ResumeProgress $after 0 $true
            Assert-ResumeFixture ($after.RunId -eq $readback.RunId -and $after.CreatedAt -eq $readback.CreatedAt) (
                'A refused owner disturbed the unresolved run.'
            )
            Assert-ResumeTrace $Role ''
            Write-Output $abandonedMarker
            break
        }
    }
    $credential.Password.Dispose()
    return
}

function New-ResumeFixtureStore([string]$Path) {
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

$engine = (Get-Process -Id $PID).Path
$fixturePath = $MyInvocation.MyCommand.Path
$children = [Collections.Generic.List[Diagnostics.Process]]::new()

function Start-ResumeFixtureChild([string]$ChildRole, [guid]$Id) {
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -PackageRoot "{1}" -FixtureRoot "{2}" -Role {3} -RequestId {4}' -f
        $fixturePath, $PackageRoot, $FixtureRoot, $ChildRole, $Id.ToString('D')
    if ($ExpiryCase -cne 'Off') { $arguments += ' -ExpiryCase ' + $ExpiryCase }
    $launch = @{
        FilePath = $engine
        ArgumentList = $arguments
        PassThru = $true
        RedirectStandardOutput = Join-Path $FixtureRoot ($ChildRole + '.out')
        RedirectStandardError = Join-Path $FixtureRoot ($ChildRole + '.err')
    }
    $child = Start-Process @launch
    $children.Add($child)
    # Preserve the handle after exit in Windows PowerShell 5.1.
    $null = $child.Handle
    $child
}

function Assert-ResumeFixtureChild([Diagnostics.Process]$Child, [string]$ChildRole, [string]$Marker) {
    Assert-ResumeFixture ($Child.WaitForExit(90000)) ('Timed out waiting for the ' + $ChildRole + ' child.')
    $Child.WaitForExit()
    $output = [IO.File]::ReadAllLines((Join-Path $FixtureRoot ($ChildRole + '.out')))
    if ($Child.ExitCode -ne 0 -or @($output | Where-Object { $_ -ceq $Marker }).Count -ne 1) {
        $detail = [IO.File]::ReadAllText((Join-Path $FixtureRoot ($ChildRole + '.err')))
        throw ('The ' + $ChildRole + ' child did not prove its scenario. ' + $detail)
    }
}

function Wait-ResumeWitness([Diagnostics.Process]$Child, [string]$ChildRole, [string]$Path) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path) -and -not $Child.HasExited) {
        Assert-ResumeFixture ($watch.Elapsed.TotalSeconds -lt 85) ('Timed out waiting for ' + $ChildRole + ' readiness.')
        Start-Sleep -Milliseconds 25
    }
    if ($Child.HasExited) {
        $Child.WaitForExit()
        $detail = [IO.File]::ReadAllText((Join-Path $FixtureRoot ($ChildRole + '.err')))
        throw ('The ' + $ChildRole + ' child exited before independent readback. ' + $detail)
    }
}

function Stop-ResumeFixtureChild([Diagnostics.Process]$Child) {
    Assert-ResumeFixture (-not $Child.HasExited) 'The held fixture child exited before deliberate termination.'
    $Child.Kill()
    Assert-ResumeFixture ($Child.WaitForExit(10000)) 'The deliberately terminated fixture child did not exit.'
}

function Invoke-FixedRecovery([string]$ExpiryCase) {
    # Each independent trial owns its approval, expected traces, witnesses and protected store.
    $FixtureRoot = Join-Path $FixtureRoot ('fixed-' + $ExpiryCase)
    $privateRoot = Join-Path $FixtureRoot 'checkpoint store'
    New-ResumeFixtureStore $privateRoot
    $now = [DateTimeOffset]::UtcNow
    [IO.File]::WriteAllLines((Join-Path $FixtureRoot 'approval.window'), [string[]]@(
        $now.AddMinutes(-1).ToString('o')
        $now.AddMinutes(15).ToString('o')
    ))
    $request = [guid]::NewGuid()
    if ($ExpiryCase -cne 'Qualified') {
        $control = Start-ResumeFixtureChild FixedControl $request
        Assert-ResumeFixtureChild $control FixedControl ('PASS fixed expiry control ' + $ExpiryCase)
        return
    }

    $ack = Start-ResumeFixtureChild Committed $request
    Wait-ResumeWitness $ack Committed (Join-Path $FixtureRoot 'committed.ready')
    Assert-ResumeTrace Committed $firstTrace
    Stop-ResumeFixtureChild $ack
    $inspect = Start-ResumeFixtureChild InspectCommitted $request
    Assert-ResumeFixtureChild $inspect InspectCommitted $readbackMarker
    $restart = Start-ResumeFixtureChild Restarted $request
    Assert-ResumeFixtureChild $restart Restarted $restartMarker

    $request = [guid]::NewGuid()
    $lost = Start-ResumeFixtureChild Unacknowledged $request
    Wait-ResumeWitness $lost Unacknowledged (Join-Path $FixtureRoot 'unacknowledged.attempt')
    Assert-ResumeTrace Unacknowledged $firstTrace
    Stop-ResumeFixtureChild $lost
    $recover = Start-ResumeFixtureChild ResumeUnacknowledged $request
    Assert-ResumeFixtureChild $recover ResumeUnacknowledged $resumeUnacknowledgedMarker

    $request = [guid]::NewGuid()
    $held = Start-ResumeFixtureChild InFlight $request
    Wait-ResumeWitness $held InFlight (Join-Path $FixtureRoot 'inflight.ready')
    $peer = Start-ResumeFixtureChild InspectHeld $request
    Assert-ResumeFixtureChild $peer InspectHeld $heldMarker
    Assert-ResumeTrace InFlight $heldTrace
    Stop-ResumeFixtureChild $held
    $abandoned = Start-ResumeFixtureChild InspectAbandoned $request
    Assert-ResumeFixtureChild $abandoned InspectAbandoned $abandonedMarker

    New-ResumeFixtureStore (Join-Path $FixtureRoot 'publication failure store')
    $blocked = Start-ResumeFixtureChild PreCommitFailure ([guid]::NewGuid())
    Assert-ResumeFixtureChild $blocked PreCommitFailure $preCommitMarker
}

Assert-ResumeFixture (-not (Test-Path -LiteralPath $FixtureRoot)) 'Use a fresh parent-owned fixture directory.'
$null = [IO.Directory]::CreateDirectory($FixtureRoot)
try {
    New-ResumeFixtureStore $privateRoot
    New-ResumeFixtureStore (Join-Path $FixtureRoot 'publication failure store')
    New-ResumeFixtureStore $resumedSaveStore
    $now = [DateTimeOffset]::UtcNow
    [IO.File]::WriteAllLines((Join-Path $FixtureRoot 'approval.window'), [string[]]@(
        $now.AddMinutes(-1).ToString('o')
        $now.AddMinutes(15).ToString('o')
    ))
    $null = [IO.Directory]::CreateDirectory($copiedPackage)
    foreach ($name in 'ADEnvironment.psd1', 'README.md', 'bin', 'lib', 'profiles') {
        Copy-Item -LiteralPath (Join-Path $PackageRoot $name) -Destination $copiedPackage -Recurse
    }

    $overlay = @'

function Write-ResumeProviderTrace([string]$Line) {
    [IO.File]::AppendAllText($env:ADANALYZER_RESUME_FIXTURE_TRACE, $Line + [Environment]::NewLine)
}

function Get-ADAnalyzerDirectoryCommand {
    param([string]$Name, [switch]$AuthorizedReader)

    $worker = [string][Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    if (-not $AuthorizedReader -or $worker -eq $env:ADANALYZER_RESUME_FIXTURE_FOREGROUND) {
        Write-ResumeProviderTrace 'refused:selector'
        throw 'The Resume fixture refuses provider lookup outside the authorized worker.'
    }

    switch -CaseSensitive ($Name) {
        'Get-ADRootDSE' {
            Write-ResumeProviderTrace 'lookup:root'
            Get-Command -Name Invoke-ResumeFixtureRoot -CommandType Function
        }
        'Get-ADUser' {
            Write-ResumeProviderTrace 'lookup:user'
            if ($env:ADANALYZER_RESUME_EXPIRY -cne 'Off') {
                # This grant comes from the oracle before the raw reply, independently of the request.
                $first = $env:ADANALYZER_RESUME_SUBJECT -ceq 'first'
                $expected = if ($first) { '__FIRST_FILTER__' } else { '__SECOND_FILTER__' }
                if ($Request.PopulationFilter -cne $expected -or $Request.Operation -cne 'ReadScopedUserPage' -or
                    $env:ADANALYZER_RESUME_SUBJECT -cnotin 'first', 'second') {
                    Write-ResumeProviderTrace 'refused:unplanned-read'
                    throw 'A checkpoint requested an unapproved subject.'
                }
                if ($env:ADANALYZER_RESUME_EXPIRY -cne 'Unverified') {
                    $subjectId = if ($first) { [guid]'01234567-89ab-4def-8080-28292a5cff00' }
                        else { [guid]'fedcba98-7654-4321-9090-001122334455' }
                    $cohort = [guid]'3813f3a3-ec72-4a3a-834e-27c512ac8851'
                    $now = [DateTimeOffset]::UtcNow
                    $grant = @{
                        Profile = @{
                            ProfileId = 'checkpoint-progress-fixture'
                            CheckId = 'checkpoint-expiry'
                            RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
                            DirectoryAuthority = 'checkpoint.fixture.invalid'
                            SourceId = 'checkpoint-progress-source'
                            NamingContext = 'DC=checkpoint,DC=fixture,DC=invalid'
                            Server = 'dc.checkpoint.fixture.invalid'
                            ReaderViewId = 'checkpoint-progress-view'
                            ReaderIdentity = 'reader@checkpoint.fixture.invalid'
                            ScopeId = 'checkpoint-progress-scope'
                            SearchBase = 'OU=Reviewed,DC=checkpoint,DC=fixture,DC=invalid'
                        }
                        ValidFrom = $now.AddMinutes(-1)
                        ValidThrough = $now.AddMinutes(1)
                        MaximumDuration = [TimeSpan]::FromSeconds(30)
                    }
                    if ($env:ADANALYZER_RESUME_EXPIRY -ceq 'WrongBinding') {
                        if ($first) { $subjectId = [guid]'fedcba98-7654-4321-9090-001122334455' }
                        else { $cohort = [guid]::NewGuid() }
                    }
                    if ($env:ADANALYZER_RESUME_EXPIRY -ceq 'WrongWindow') {
                        if ($first) { $grant.Profile.ReaderViewId = 'unapproved-view' }
                        else {
                            $grant.ValidFrom = $now.AddMinutes(-4)
                            $grant.ValidThrough = $now.AddMinutes(-2)
                        }
                    }
                    $actual = $Request
                    if ($env:ADANALYZER_RESUME_EXPIRY -ceq 'WrongRequest') {
                        if ($first) {
                            $actual = $Request.GetType().GetMethod('ForDispatch', [Reflection.BindingFlags]'NonPublic,Instance').Invoke(
                                $Request.PSObject.BaseObject, $null)
                            if ([object]::ReferenceEquals($actual, $Request) -or $actual.PopulationFilter -cne $expected) {
                                Write-ResumeProviderTrace 'refused:wrong-control'
                                throw 'The independent dispatch control did not select a distinct request.'
                            }
                        }
                        else { $grant.Profile.SourceId = 'different-source' }
                    }
                    $proof = [ADAnalyzer.Assessment.CheckpointVisibility]::new($grant, $subjectId, $cohort, $true)
                    $Response.BindCheckpointVisibility($actual, $proof)
                }
            }
            Get-Command -Name Invoke-ResumeFixtureUser -CommandType Function
        }
        default {
            Write-ResumeProviderTrace 'refused:selector'
            throw 'The Resume fixture refused an unrelated provider selector.'
        }
    }
}

function Invoke-ResumeFixtureRoot {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [string[]]$Properties)

    if ($PSBoundParameters.Count -ne 4 -or $PSBoundParameters.ErrorAction -ne 'Stop' -or
        $Server -cne 'dc.checkpoint.fixture.invalid' -or $Credential.UserName -cne 'reader@checkpoint.fixture.invalid' -or
        -not $Credential.Password.IsReadOnly() -or ($Properties -join '|') -cne 'dnsHostName|defaultNamingContext') {
        Write-ResumeProviderTrace 'refused:root-arguments'
        throw 'The Resume fixture refused an incorrect identity request.'
    }
    $script:ResumeFixtureWorkerCredential = $Credential
    Write-ResumeProviderTrace 'call:root'
    [pscustomobject]@{
        DnsHostName = 'dc.checkpoint.fixture.invalid'
        DefaultNamingContext = 'DC=checkpoint,DC=fixture,DC=invalid'
    }
    Write-ResumeProviderTrace 'returned:root'
}

function Invoke-ResumeFixtureUser {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [string[]]$Properties, [string]$SearchBase,
        [string]$SearchScope, [string]$LDAPFilter, [int]$ResultPageSize, [int]$ResultSetSize)

    if ($PSBoundParameters.Count -ne 9 -or $PSBoundParameters.ErrorAction -ne 'Stop' -or
        $Server -cne 'dc.checkpoint.fixture.invalid' -or
        -not [object]::ReferenceEquals($Credential, $script:ResumeFixtureWorkerCredential) -or
        $SearchBase -cne 'OU=Reviewed,DC=checkpoint,DC=fixture,DC=invalid' -or $SearchScope -cne 'OneLevel' -or
        $ResultPageSize -ne 1 -or $ResultSetSize -ne 1 -or
        ($Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName') {
        Write-ResumeProviderTrace 'refused:user-arguments'
        throw 'The Resume fixture refused an incorrect exact subject request.'
    }

    switch -CaseSensitive ($LDAPFilter) {
        '__FIRST_FILTER__' {
            $subject = 'first'
            $guid = [guid]'01234567-89ab-4def-8080-28292a5cff00'
            $control = if ($env:ADANALYZER_RESUME_EXPIRY -cne 'Off') { 66048 } else { 514 }
        }
        '__SECOND_FILTER__' {
            $subject = 'second'
            $guid = [guid]'fedcba98-7654-4321-9090-001122334455'
            $control = 512
        }
        default {
            Write-ResumeProviderTrace 'refused:subject-filter'
            throw 'The Resume fixture refused an unselected subject.'
        }
    }

    Write-ResumeProviderTrace ('call:' + $subject)
    if ($subject -ceq 'second') {
        if ($env:ADANALYZER_RESUME_EXPIRY -ceq 'Missing') { $control = $null }
        if ($env:ADANALYZER_RESUME_EXPIRY -ceq 'Denied') {
            Write-ResumeProviderTrace 'denied:second'
            $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
                [UnauthorizedAccessException]::new('Synthetic second account refusal.'), 'CheckpointFixtureDenied',
                [Management.Automation.ErrorCategory]::PermissionDenied, $null))
        }
    }
    if ($env:ADANALYZER_RESUME_FIXTURE_ROLE -in 'InFlight', 'PreCommitFailure') {
        $path = $env:ADANALYZER_RESUME_FIXTURE_PROVIDER_HELD
        [IO.File]::WriteAllText(($path + '.stage'), $subject)
        [IO.File]::Move(($path + '.stage'), $path)
        if ($env:ADANALYZER_RESUME_FIXTURE_ROLE -ceq 'InFlight') {
            Start-Sleep -Seconds 130
            throw 'The synthetic provider was not interrupted by the fixture parent.'
        }
        $hold = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($env:ADANALYZER_RESUME_FIXTURE_PROVIDER_RELEASE)) {
            if ($hold.Elapsed.TotalSeconds -ge 25) {
                Write-ResumeProviderTrace 'refused:publication-barrier'
                throw 'The fixture did not release its provider before the collection budget.'
            }
            Start-Sleep -Milliseconds 25
        }
    }
    [pscustomobject]@{
        ObjectGUID = $guid
        DistinguishedName = 'CN=' + $subject + ',OU=Reviewed,DC=checkpoint,DC=fixture,DC=invalid'
        ObjectClass = @('top', 'person', 'organizationalPerson', 'user')
        ObjectCategory = 'person'
        UserAccountControl = $control
    }
    Write-ResumeProviderTrace ('returned:' + $subject)
}
'@
    $overlay = $overlay.Replace('__FIRST_FILTER__', $firstFilter).Replace('__SECOND_FILTER__', $secondFilter)
    [IO.File]::AppendAllText((Join-Path $copiedPackage 'bin/AssessmentHost.ps1'), $overlay, [Text.UTF8Encoding]::new($false))

    New-ResumeFixtureStore (Join-Path $FixtureRoot 'sparse fixture store')
    $sparse = Start-ResumeFixtureChild Sparse ([guid]::ParseExact((129).ToString('x32'), 'N'))
    Assert-ResumeFixtureChild $sparse Sparse $sparseMarker
    $metrics = @([IO.File]::ReadAllLines((Join-Path $FixtureRoot 'Sparse.out')) | Where-Object { $_ -cmatch '^SPARSE tickets=1024 ' })
    Assert-ResumeFixture ($metrics.Count -eq 1) 'Missing or repeated sparse retention telemetry.'
    Write-Output $metrics[0]
    $proof = @([IO.File]::ReadAllLines((Join-Path $FixtureRoot 'Sparse.out')) | Where-Object { $_ -ceq $wrapMarker })
    Assert-ResumeFixture ($proof.Count -eq 1) 'Missing or repeated sparse cursor wrap control.'
    Write-Output $wrapMarker
    Write-Output $sparseMarker
    $normalRequest = [guid]::NewGuid()
    $normal = Start-ResumeFixtureChild Normal $normalRequest
    Assert-ResumeFixtureChild $normal Normal $normalMarker
    $retirement = Start-ResumeFixtureChild RetirementRestarted $normalRequest
    Assert-ResumeFixtureChild $retirement RetirementRestarted $retirementMarker
    Assert-ResumeFixtureChild $retirement RetirementRestarted $retirementCursorMarker
    Assert-ResumeFixtureChild $retirement RetirementRestarted $retirementBoundMarker

    $request = [guid]::NewGuid()
    $interrupted = Start-ResumeFixtureChild Committed $request
    Wait-ResumeWitness $interrupted Committed $committedMarker
    $inspector = Start-ResumeFixtureChild InspectCommitted $request
    Assert-ResumeFixtureChild $inspector InspectCommitted $readbackMarker
    Assert-ResumeTrace Committed $firstTrace
    Stop-ResumeFixtureChild $interrupted

    $restarted = Start-ResumeFixtureChild Restarted $request
    Assert-ResumeFixtureChild $restarted Restarted $restartMarker
    Assert-ResumeFixtureChild $restarted Restarted $preparedMarker
    Assert-ResumeFixtureChild $restarted Restarted $expiryMarker
    Assert-ResumeFixtureChild $restarted Restarted $recoveryAccessMarker
    $approved = Read-ResumedSelection $resumedSelection
    $committed = [IO.File]::ReadAllText($committedMarker).Split('|')
    Assert-ResumeFixture ($approved.Run -eq [guid]$committed[1] -and $approved.Evaluation -ne [guid]$committed[8] -and
        -not [IO.File]::Exists($resumedSavePath)) 'The receiver selection did not bind the separately resumed subject.'
    Write-ResumeWitness $resumedApproval ([IO.File]::ReadAllText($resumedSelection))
    [IO.File]::Delete($resumedSelection)
    $publisher = Start-ResumeFixtureChild PublishResumed $request
    Assert-ResumeFixtureChild $publisher PublishResumed $publishedMarker
    $publishedDigest = (Get-FileHash -LiteralPath $resumedSavePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-ResumeFixture ($publishedDigest -ceq $approved.Digest) 'The published bytes did not match the independent approval.'
    $reportFiles = @(Get-ResumedSaveStoreWitness) -join '|'
    $relocated = Join-Path $FixtureRoot 'fixture isolated checkpoint store'
    [IO.Directory]::Move($privateRoot, $relocated)
    try {
        $receiver = Start-ResumeFixtureChild ReportResumed $request
        Assert-ResumeFixtureChild $receiver ReportResumed $coldMarker
        Assert-ResumeFixture ((@(Get-ResumedSaveStoreWitness) -join '|') -ceq $reportFiles) (
            'The cold receiver modified its selected publication store.'
        )
    }
    finally {
        [IO.Directory]::Move($relocated, $privateRoot)
    }

    $request = [guid]::NewGuid()
    $unacknowledged = Start-ResumeFixtureChild Unacknowledged $request
    Assert-ResumeFixtureChild $unacknowledged Unacknowledged $unboundClaimMarker
    Assert-ResumeFixtureChild $unacknowledged Unacknowledged $unacknowledgedMarker
    $resumeUnacknowledged = Start-ResumeFixtureChild ResumeUnacknowledged $request
    Assert-ResumeFixtureChild $resumeUnacknowledged ResumeUnacknowledged $resumeUnacknowledgedMarker

    $request = [guid]::NewGuid()
    $held = Start-ResumeFixtureChild InFlight $request
    Wait-ResumeWitness $held InFlight $inFlightMarker
    $competitor = Start-ResumeFixtureChild InspectHeld $request
    Assert-ResumeFixtureChild $competitor InspectHeld $heldMarker
    Assert-ResumeTrace InFlight $heldTrace
    Stop-ResumeFixtureChild $held

    $abandoned = Start-ResumeFixtureChild InspectAbandoned $request
    Assert-ResumeFixtureChild $abandoned InspectAbandoned $abandonedMarker

    $failedPublication = Start-ResumeFixtureChild PreCommitFailure ([guid]::NewGuid())
    Assert-ResumeFixtureChild $failedPublication PreCommitFailure $preCommitMarker

    foreach ($mode in 'Qualified', 'Unverified', 'WrongBinding', 'WrongWindow', 'WrongRequest', 'Missing', 'Denied') {
        Invoke-FixedRecovery $mode
    }
    Write-Output 'PASS packaged fixed expiry recovered committed set and evaluated it before one approved clear read'
    Write-Output 'PASS packaged fixed expiry resumed only pending work after lost reply and refused precommit and stale replay'
    Write-Output 'PASS packaged fixed expiry refused foreign visibility and retained first findings after missing or denied evidence'
    Write-Output $normalMarker
    Write-Output $readbackMarker
    Write-Output $restartMarker
    Write-Output $preparedMarker
    Write-Output $expiryMarker
    Write-Output $recoveryAccessMarker
    Write-Output $publishedMarker
    Write-Output $coldMarker
    Write-Output $heldMarker
    Write-Output $abandonedMarker
    Write-Output $unboundClaimMarker
    Write-Output $unacknowledgedMarker
    Write-Output $resumeUnacknowledgedMarker
    Write-Output $preCommitMarker
    Write-Output $retirementMarker
    Write-Output $retirementCursorMarker
    Write-Output $retirementBoundMarker
}
finally {
    foreach ($child in $children) {
        try {
            if (-not $child.HasExited) {
                $child.Kill()
                Assert-ResumeFixture ($child.WaitForExit(10000)) 'A fixture child did not exit during cleanup.'
            }
        }
        finally {
            $child.Dispose()
        }
    }
    Remove-Item -LiteralPath $FixtureRoot -Recurse -Force
}
