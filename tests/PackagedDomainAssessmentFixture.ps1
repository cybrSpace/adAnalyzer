[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [Parameter(Mandatory)][ValidateSet('Class', 'Command')][string]$Loader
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
    public static Guid CallerRunspace { get; set; }
    public static Guid ProviderRunspace { get; set; }
    public static string Scenario { get; private set; }
    public static int ExpectedPageSize { get; private set; }
    public static object ReplacementProfile { get; set; }
    public static bool ReplacementUsed { get; set; }
    public static int ComputedReads { get; set; }

    public static void Reset(string scenario, int pageSize)
    {
        string discarded;
        while (Attempts.TryDequeue(out discarded)) { }
        Scenario = scenario;
        ExpectedPageSize = pageSize;
        ProviderRunspace = Guid.Empty;
        ReplacementProfile = null;
        ReplacementUsed = false;
        WorkerReady.Reset();
        ReleaseWorker.Set();
    }
}
'@

function Assert-DomainAttempts([string]$Expected) {
    $actual = [DomainAssessmentFixture]::Attempts.ToArray() -join '|'
    Assert-DomainFixture ($actual -ceq $Expected) "Unexpected synthetic provider trace. Expected '$Expected', observed '$actual'."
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

function Assert-DomainCollection($Scan, [string]$Status, [int]$Calls, [int]$Batches, [int]$Rows, [string]$Coverage = $Status) {
    $collection = $Scan.GetDomainEvaluation().Collection
    Assert-DomainFixture ($Scan.GetType().FullName -ceq 'ADAnalyzer.Assessment.ScanResult' -and
        $Scan.Status -ceq $Status -and $Scan.GetDomainEvaluation().Status -ceq $Status -and $collection.Coverage -ceq $Coverage -and
        $collection.ProviderPageCalls -eq $Calls -and $collection.AcceptedBatchCount -eq $Batches -and
        $collection.ObservedRowCount -eq $Rows -and $collection.Batches.Count -eq $Batches -and
        $collection.RunId -is [guid] -and $collection.RunId -ne [guid]::Empty -and
        $collection.CollectionId -is [guid] -and $collection.CollectionId -ne [guid]::Empty -and
        $Scan.GetDomainEvaluation().EvaluationId -is [guid] -and $Scan.GetDomainEvaluation().EvaluationId -ne [guid]::Empty -and
        $Scan.GetDomainEvaluation().EvaluationId -ne $collection.CollectionId -and
        $Scan.GetDomainEvaluation().Checks.Count -eq 2 -and $Scan.GetDomainEvaluation().GetType().Assembly -eq $Scan.GetType().Assembly) (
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

function Assert-CompleteDomainDecisions($Scan) {
    $first = [guid]'7625a91e-510d-4083-813b-210dfa6eda0c'
    $second = [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77'
    Assert-DomainDecision $Scan 'expiry-fixture' $first 'Finding' 'PasswordNeverExpiresSet'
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

Assert-DomainFixture (-not (Test-Path -LiteralPath $FixtureRoot)) 'Use a fresh owned fixture directory.'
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
    $hostSource = Join-Path $temporary 'bin/AssessmentHost.ps1'
    $overlay = @'

$script:DomainFixtureWorker = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId -ne [DomainAssessmentFixture]::CallerRunspace
$script:DomainFixtureNormalIdentity = (Get-Command Read-ADAnalyzerDirectoryIdentity -CommandType Function).ScriptBlock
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
    $server = if ([DomainAssessmentFixture]::Scenario -ceq 'WrongDirectory') {
        'different.domain.fixture.invalid'
    }
    else {
        'dc.domain.fixture.invalid'
    }
    [ADAnalyzer.Assessment.DirectoryIdentity]::new($server, 'DC=domain,DC=fixture,DC=invalid', $true)
}

function Read-ADAnalyzerUserPage {
    param($Request, [pscredential]$Credential)

    $token = $Request.ContinuationToken
    if ($null -eq $token) {
        [DomainAssessmentFixture]::Attempts.Enqueue('Page:initial')
    }
    else {
        [DomainAssessmentFixture]::Attempts.Enqueue('Page:' + $token)
    }
    Assert-DomainProviderEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainUserPage' -or $Request.ScopeId -cne 'domain-fixture-scope' -or
        $Request.SearchBase -cne 'DC=domain,DC=fixture,DC=invalid' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.PopulationFilter -cne '(&(objectClass=user)(objectCategory=person))' -or
        ($Request.Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName' -or
        $Request.PageSize -ne [DomainAssessmentFixture]::ExpectedPageSize -or
        ($null -ne $token -and $token -cne 'fixture-page-two')) {
        [DomainAssessmentFixture]::Attempts.Enqueue('InvalidPage')
        throw 'The synthetic provider received an unapproved Domain page request.'
    }

    $scenario = [DomainAssessmentFixture]::Scenario
    $observedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    $classes = [string[]]@('top', 'person', 'organizationalPerson', 'user')
    $first = [ADAnalyzer.Assessment.UserRecord]::new(
        [guid]'7625a91e-510d-4083-813b-210dfa6eda0c', 'CN=First,OU=Nested,DC=domain,DC=fixture,DC=invalid',
        $classes, 'person', 0x10200
    )
    $secondControl = 0x220
    if ($scenario -ceq 'MissingAttribute' -or $scenario -ceq 'MissingAttributeWide') {
        $secondControl = $null
    }
    $second = [ADAnalyzer.Assessment.UserRecord]::new(
        [guid]'43d48a22-b8cc-4e0d-94c2-aeca6a185a77', 'CN=Second,CN=Users,DC=domain,DC=fixture,DC=invalid',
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

        foreach ($change in 'Check', 'RowBudget') {
            [DomainAssessmentFixture]::Reset('SplitPage', 1)
            $changedProfile = New-DomainFixtureProfile
            if ($change -ceq 'Check') {
                $changedProfile.Checks[0].AllowPasswordNeverExpires = $true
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
    }
}
finally {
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
