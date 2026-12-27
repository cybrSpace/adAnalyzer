[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [switch]$Measure,
    [switch]$CleanupFailure
)

$ErrorActionPreference = 'Stop'

function Assert-WorkerFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

Add-Type -TypeDefinition @'
using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

public static class PackagedScanFixture
{
    public static readonly ConcurrentQueue<string> Trace = new ConcurrentQueue<string>();
    public static readonly ManualResetEventSlim Preparation = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim Provider = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim Cleanup = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim ReleasePreparation = new ManualResetEventSlim(true);
    public static readonly ManualResetEventSlim ReleaseProvider = new ManualResetEventSlim(true);
    public static readonly ManualResetEventSlim ReleaseCleanup = new ManualResetEventSlim(true);
    public static readonly ManualResetEventSlim ObserverReady = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim SelfTargetReady = new ManualResetEventSlim(false);
    public static readonly ManualResetEventSlim SelfCallsObserved = new ManualResetEventSlim(false);
    public static Guid Foreground { get; set; }
    public static Guid ProviderRunspace { get; set; }
    public static Type ProviderResultType { get; set; }
    public static string PopulationCase { get; set; }
    public static object PriorPage { get; set; }
    public static bool Named { get; set; }
    public static bool Warn { get; set; }
    public static bool FailCleanup { get; set; }
    public static bool AllowForeground { get; set; }
    public static object CallerCredential { get; set; }
    public static object WorkerCredential { get; set; }
    public static bool ProbeSelfCalls { get; set; }
    public static object SelfAssessment { get; set; }
    public static object SelfOperation { get; set; }

    public static void Pause(string phase, ManualResetEventSlim arrived, ManualResetEventSlim release)
    {
        Trace.Enqueue(phase);
        arrived.Set();
        AwaitRelease(release);
    }

    public static void AwaitRelease(ManualResetEventSlim release)
    {
        if (!release.Wait(TimeSpan.FromSeconds(25)))
            throw new InvalidOperationException("The controlled worker fixture barrier did not release.");
    }

    public static void Reset(bool named, bool warn)
    {
        string discarded;
        while (Trace.TryDequeue(out discarded)) { }
        Preparation.Reset();
        Provider.Reset();
        Cleanup.Reset();
        ObserverReady.Reset();
        ReleaseAll();
        WorkerCredential = null;
        ProviderResultType = null;
        ProviderRunspace = Guid.Empty;
        ProbeSelfCalls = false;
        SelfAssessment = null;
        SelfOperation = null;
        SelfTargetReady.Reset();
        SelfCallsObserved.Reset();
        AllowForeground = false;
        PopulationCase = null;
        Named = named;
        Warn = warn;
    }

    public static void ReleaseAll()
    {
        ReleasePreparation.Set();
        ReleaseProvider.Set();
        ReleaseCleanup.Set();
        SelfTargetReady.Set();
    }

    public static Task<object> ObserveResult(object assessment, object operation)
    {
        var method = assessment.GetType().GetMethod("GetResult", new[] { operation.GetType() });
        if (method == null)
            throw new InvalidOperationException("The packaged result observer could not bind to GetResult.");
        return Task.Factory.StartNew(() =>
        {
            ObserverReady.Set();
            try
            {
                return method.Invoke(assessment, new[] { operation });
            }
            catch (TargetInvocationException error)
            {
                return error.InnerException;
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }
}

public sealed class WorkerFixtureComputedMap : Hashtable
{
    public static int Probes;

    private static void RecordProbe()
    {
        Interlocked.Increment(ref Probes);
        throw new InvalidOperationException("Computed fixture map executed.");
    }

    public override int Count
    {
        get { RecordProbe(); return 0; }
    }

    public override IDictionaryEnumerator GetEnumerator()
    {
        RecordProbe();
        return null;
    }

    public override object this[object key]
    {
        get { RecordProbe(); return null; }
        set { RecordProbe(); }
    }
}

public sealed class WorkerFixtureComputedValue
{
    public static int Probes;

    public override string ToString()
    {
        Interlocked.Increment(ref Probes);
        throw new InvalidOperationException("Computed fixture value executed.");
    }
}
'@

function Assert-WorkerRefusal([scriptblock]$Invoke, [type]$ExpectedType, [string]$ExpectedDetail) {
    $failure = $null
    try {
        $null = & $Invoke
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    $actual = if ($null -eq $failure) { 'no exception' } else { $failure.GetType().FullName }
    Assert-WorkerFixture ($null -ne $failure -and $ExpectedType.IsInstanceOfType($failure) -and
        $failure.Message.Contains($ExpectedDetail)) (
            "Expected worker refusal '$ExpectedDetail' with $($ExpectedType.FullName). Observed $actual."
        )
}

function Wait-WorkerEvent([Threading.ManualResetEventSlim]$Event, [string]$Name) {
    Assert-WorkerFixture ($Event.Wait([timespan]::FromSeconds(15))) ('The worker did not reach the controlled ' + $Name + ' phase.')
}

function Assert-DisposedWorkerCredential($Assessment, $Plan, [pscredential]$Credential) {
    $failure = $null
    try {
        $null = $Assessment.Start($Plan, $Credential)
    }
    catch {
        $failure = $_.Exception.InnerException
    }
    Assert-WorkerFixture ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'credential' -and
        $failure.InnerException -is [ObjectDisposedException]) 'A disposed credential was not refused before admission.'
}

function Wait-WorkerResult($Observer) {
    Assert-WorkerFixture ($Observer.Wait([timespan]::FromSeconds(15))) 'The managed result observer did not settle.'
    $Observer.GetAwaiter().GetResult()
}

function Assert-WorkerTrace([string]$Expected) {
    $actual = [PackagedScanFixture]::Trace.ToArray() -join '|'
    Assert-WorkerFixture ($actual -ceq $Expected) ('The worker dispatched unexpected operations. Observed ' + $actual)
}

function Assert-WorkerInputRefusal([scriptblock]$Invoke, [string]$InputMarker = '') {
    $failure = $null
    try {
        $null = & $Invoke
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-WorkerFixture ($failure -is [ArgumentException] -or
        $failure -is [Management.Automation.ParameterBindingException]) (
            'Ineligible worker input did not return an argument or parameter binding error.'
        )
    Assert-WorkerFixture ([string]::IsNullOrEmpty($InputMarker) -or -not $failure.Message.Contains($InputMarker)) (
        'Worker profile rejection disclosed the submitted field value.'
    )
    Assert-WorkerTrace ''
}

function Assert-WorkerScan($Result, $Plan, [bool]$Enabled) {
    Assert-WorkerFixture ($Result -is [ADAnalyzer.Assessment.ScanResult] -and
        [object]::ReferenceEquals($Result.Plan, $Plan) -and $Result.Status -ceq 'Limited' -and
        $Result.Results.Count -eq 1 -and $Result.Results[0].Outcome -ceq 'Unknown' -and
        $Result.Results[0].Reason -ceq 'ReaderViewUnverified' -and
        $Result.Results[0].ObjectGuid -eq [guid]'01234567-89ab-4def-8080-28292a5cff00' -and
        [object]::Equals($Result.Results[0].Enabled, $Enabled)) (
        'The worker changed caller Plan identity, bounded raw mapping, or the unqualified native evidence verdict.'
    )
}

function Assert-WorkerCredentialReleased([pscredential]$Caller) {
    Assert-WorkerFixture ($null -ne [PackagedScanFixture]::WorkerCredential) 'No worker-owned credential was observed.'
    $failure = $null
    try {
        $null = [PackagedScanFixture]::WorkerCredential.Password.IsReadOnly()
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-WorkerFixture ($failure -is [ObjectDisposedException] -and
        $Caller.Password.Length -eq 0 -and -not $Caller.Password.IsReadOnly()) (
        'Cleanup did not release the owned credential while preserving the caller credential.'
    )
}

if (Test-Path -LiteralPath $FixtureRoot) {
    throw 'The worker fixture requires a fresh parent-owned directory.'
}
$temporary = [IO.Directory]::CreateDirectory($FixtureRoot).FullName
$manifest = Join-Path $temporary 'ADEnvironment.psd1'
$hostSource = Join-Path $temporary 'bin/AssessmentHost.ps1'
$module = $null
$currentOperation = $null
$currentAssessment = $null
$previousDrive = $env:ADPS_LoadDefaultDrive
$previousModulePath = $env:PSModulePath
try {
    foreach ($path in 'ADEnvironment.psd1', 'bin', 'profiles', 'lib') {
        Copy-Item -LiteralPath (Join-Path $PackageRoot $path) -Destination $temporary -Recurse
    }
    # Substitute only raw directory I/O and bracket the imported worker lifetime.
    $overlay = @'

$script:FixtureIsWorker = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId -ne [PackagedScanFixture]::Foreground
if ($script:FixtureIsWorker) {
    $ExecutionContext.SessionState.Module.OnRemove = {
        [PackagedScanFixture]::Pause('Cleanup', [PackagedScanFixture]::Cleanup, [PackagedScanFixture]::ReleaseCleanup)
        if ([PackagedScanFixture]::FailCleanup) {
            [PackagedScanFixture]::Trace.Enqueue('CleanupFailure')
            throw [InvalidOperationException]::new('Synthetic owned module cleanup did not complete.')
        }
    }
    [PackagedScanFixture]::Pause('Preparation', [PackagedScanFixture]::Preparation, [PackagedScanFixture]::ReleasePreparation)
}

function Get-ADAnalyzerDirectoryCommand([string]$Name) {
    if ($script:FixtureIsWorker -or [PackagedScanFixture]::AllowForeground) {
        switch -CaseSensitive ($Name) {
            'Get-ADRootDSE' { return Get-Command Invoke-FixtureWorkerIdentity -CommandType Function }
            'Get-ADUser' { return Get-Command Invoke-FixtureWorkerUser -CommandType Function }
        }
    }
    [PackagedScanFixture]::Trace.Enqueue('RefusedSelector:' + $Name)
    throw 'The packaged fixture refused a directory selector.'
}

# Keep all raw-provider controls. Only the qualified synthetic adapter can
# provide independently known subjects and evidence of reader visibility.
$script:WorkerNativeUserPage = (Get-Command Read-ADAnalyzerUserPage -CommandType Function).ScriptBlock
function Read-ADAnalyzerUserPage {
    param($Request, [pscredential]$Credential)

    $scenario = [PackagedScanFixture]::PopulationCase
    if ([string]::IsNullOrEmpty($scenario)) {
        return & $script:WorkerNativeUserPage -Request $Request -Credential $Credential
    }

    [PackagedScanFixture]::Trace.Enqueue('ScopedPage')
    if (-not $script:FixtureIsWorker -or
        -not [object]::ReferenceEquals($Credential, [PackagedScanFixture]::WorkerCredential) -or
        $Request.Operation -cne 'ReadScopedUserPage' -or $Request.PageSize -ne 4 -or
        $Request.DirectoryAuthority -cne 'worker.fixture.invalid' -or $Request.Server -cne 'dc.worker.fixture.invalid' -or
        $Request.SourceId -cne 'worker-fixture-source' -or $Request.ScopeId -cne 'worker-fixture-ou' -or
        $Request.ReaderViewId -cne 'fixture-reader-view' -or $Request.ReaderIdentity -cne 'reader@worker.fixture.invalid' -or
        $Request.SearchBase -cne 'OU=Reviewed,DC=worker,DC=fixture,DC=invalid' -or $Request.SearchScope -cne 'OneLevel' -or
        $Request.PopulationFilter -cne '(&(objectClass=user)(objectCategory=person))' -or
        ($Request.Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName') {
        throw 'The scoped worker made an unexpected request.'
    }
    $time = [datetimeoffset]::new(2026, 5, 1, 10, 0, 0, [timespan]::Zero)
    if ($scenario -ceq 'Denied') {
        return [ADAnalyzer.Assessment.UserPage]::new($null, $false, $false, $false, $time, 'DirectoryReadDenied')
    }
    if ($scenario -ceq 'Replay') {
        return [PackagedScanFixture]::PriorPage
    }

    $known = [guid[]]@(
        '00000000-1234-4321-8000-000000000001'
        '00000000-1234-4321-8000-000000000002'
        '00000000-1234-4321-8000-000000000003'
    )
    $classes = [string[]]@('person', 'user')
    $base = $Request.SearchBase
    $control = 512
    if ($scenario -ceq 'Missing') {
        $control = $null
    }
    $rows = [ADAnalyzer.Assessment.UserRecord[]]@(
        [ADAnalyzer.Assessment.UserRecord]::new($known[0], "CN=One,$base", $classes, 'person', $control)
        [ADAnalyzer.Assessment.UserRecord]::new($known[1], "CN=Two,$base", $classes, 'person', 66048)
        if ($scenario -ceq 'Substitution') {
            $extra = [guid]'00000000-1234-4321-8000-000000000004'
            [ADAnalyzer.Assessment.UserRecord]::new($extra, "CN=Four,$base", $classes, 'person', 512)
        }
        elseif ($scenario -cne 'Omission') {
            [ADAnalyzer.Assessment.UserRecord]::new($known[2], "CN=Three,$base", $classes, 'person', 512)
        }
        if ($scenario -ceq 'Conflict') {
            [ADAnalyzer.Assessment.UserRecord]::new($known[0], "CN=One,$base", $classes, 'person', 66048)
        }
    )
    if ($scenario -ceq 'Full') {
        foreach ($bad in 'EmptyId', 'Duplicate', 'Oversized') {
            $invalid = switch ($bad) {
                'EmptyId' { [guid]::Empty }
                'Duplicate' {
                    $known[0]
                    $known[0]
                }
                'Oversized' { $known + $known }
            }
            $caught = $null
            try {
                $null = $Request.CaptureScopedPage($rows, $true, $true, $time, [guid[]]$invalid)
            }
            catch {
                $caught = $_.Exception.GetBaseException()
            }
            if ($caught -isnot [ArgumentException] -or $caught.ParamName -cne 'knownSubjects') {
                throw 'The scoped provider admitted invalid population evidence.'
            }
        }
    }
    $page = $Request.CaptureScopedPage(
        $rows, ($scenario -cne 'Partial'), ($scenario -cne 'Hidden'), $time, $known
    )
    if ($scenario -ceq 'Full') {
        [PackagedScanFixture]::PriorPage = $page
    }
    $rows[0] = $null
    $known[0] = [guid]::Empty
    return $page
}

function Invoke-FixtureSelfCall {
    param([scriptblock]$Action, [string]$Marker)

    $failure = $null
    try {
        $null = & $Action
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    if ($failure -isnot [InvalidOperationException] -or
        -not $failure.Message.Contains('cannot wait for or dispose of its own operation')) {
        [PackagedScanFixture]::Trace.Enqueue($Marker + 'Unexpected')
        return
    }
    [PackagedScanFixture]::Trace.Enqueue($Marker + 'Refused')
}

function Invoke-FixtureWorkerIdentity {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [string[]]$Properties)
    if ($Server -cne 'dc.worker.fixture.invalid' -or $Credential.UserName -cne 'reader@worker.fixture.invalid' -or
        ($Properties -join '|') -cne 'dnsHostName|defaultNamingContext' -or $PSBoundParameters.ErrorAction -ne 'Stop') {
        [PackagedScanFixture]::Trace.Enqueue('RefusedIdentity')
        throw 'The synthetic identity request did not match the approved arguments.'
    }
    $caller = [PackagedScanFixture]::CallerCredential
    if ($script:FixtureIsWorker -and ([object]::ReferenceEquals($caller, $Credential) -or
            [object]::ReferenceEquals($caller.Password, $Credential.Password) -or -not $Credential.Password.IsReadOnly())) {
        [PackagedScanFixture]::Trace.Enqueue('RefusedCredentialOwnership')
        throw 'The worker did not provide a separate read-only synthetic credential.'
    }
    [PackagedScanFixture]::WorkerCredential = $Credential
    [PackagedScanFixture]::ProviderRunspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    [PackagedScanFixture]::ProviderResultType = 'ADAnalyzer.Assessment.ScanResult' -as [type]
    [PackagedScanFixture]::Trace.Enqueue('Identity')
    [PackagedScanFixture]::Provider.Set()
    if ([PackagedScanFixture]::ProbeSelfCalls) {
        try {
            [PackagedScanFixture]::AwaitRelease([PackagedScanFixture]::SelfTargetReady)
            $assessment = [PackagedScanFixture]::SelfAssessment
            $operation = [PackagedScanFixture]::SelfOperation
            Invoke-FixtureSelfCall { $assessment.GetResult($operation) } 'SelfWait'
            Invoke-FixtureSelfCall { $operation.Dispose() } 'SelfDispose'
        }
        finally {
            [PackagedScanFixture]::SelfCallsObserved.Set()
        }
    }
    [PackagedScanFixture]::AwaitRelease([PackagedScanFixture]::ReleaseProvider)
    if ([PackagedScanFixture]::Warn) {
        Write-Warning 'synthetic packaged scan identity warning'
    }
    [pscustomobject]@{
        DnsHostName = 'dc.worker.fixture.invalid'
        DefaultNamingContext = 'DC=worker,DC=fixture,DC=invalid'
    }
}

function Invoke-FixtureWorkerUser {
    [CmdletBinding()]
    param(
        [string]$Server, [pscredential]$Credential, [string]$SearchBase, [string]$SearchScope,
        [string]$LDAPFilter, [string[]]$Properties, [int]$ResultPageSize, [int]$ResultSetSize
    )
    $filter = if ([PackagedScanFixture]::Named) {
        '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'
    }
    else {
        '(&(objectClass=user)(objectCategory=person))'
    }
    if ($Server -cne 'dc.worker.fixture.invalid' -or $Credential.UserName -cne 'reader@worker.fixture.invalid' -or
        $SearchBase -cne 'OU=Reviewed,DC=worker,DC=fixture,DC=invalid' -or $SearchScope -cne 'OneLevel' -or
        $LDAPFilter -cne $filter -or $ResultPageSize -ne 4 -or $ResultSetSize -ne 4 -or
        ($Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName' -or
        $PSBoundParameters.ErrorAction -ne 'Stop') {
        [PackagedScanFixture]::Trace.Enqueue('RefusedUser')
        throw 'The synthetic user request did not match the approved arguments.'
    }
    if (-not [object]::ReferenceEquals($Credential, [PackagedScanFixture]::WorkerCredential) -or
        ($script:FixtureIsWorker -and -not $Credential.Password.IsReadOnly())) {
        [PackagedScanFixture]::Trace.Enqueue('RefusedCredentialOwnership')
        throw 'The user request did not reuse the owned synthetic credential.'
    }
    [PackagedScanFixture]::Trace.Enqueue('User')
    [pscustomobject]@{
        ObjectGUID = [guid]'01234567-89ab-4def-8080-28292a5cff00'
        DistinguishedName = 'CN=Fixture,OU=Reviewed,DC=worker,DC=fixture,DC=invalid'
        ObjectClass = @('top', 'person', 'organizationalPerson', 'user')
        ObjectCategory = 'person'
        UserAccountControl = $(if ([PackagedScanFixture]::Named) { 514 } else { 66048 })
    }
}
'@
    [IO.File]::AppendAllText($hostSource, $overlay, [Text.UTF8Encoding]::new($false))
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    [PackagedScanFixture]::Foreground = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    $module = Import-Module -Name $manifest -PassThru -ErrorAction Stop -DisableNameChecking
    Assert-WorkerFixture ($module.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
        -not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) 'The test did not load the packaged factory without an ambient AD drive.'

    Assert-WorkerRefusal {
        & $module { Get-ADAnalyzerDirectoryCommand 'FixtureUnexpected' }
    } ([Management.Automation.RuntimeException]) 'refused a directory selector'
    Assert-WorkerTrace 'RefusedSelector:FixtureUnexpected'

    $profile = @{
        ProfileId = 'worker-fixture'
        CheckId = 'worker-account-fixture'
        DirectoryAuthority = 'worker.fixture.invalid'
        NamingContext = 'DC=worker,DC=fixture,DC=invalid'
        SourceId = 'worker-fixture-source'
        Server = 'dc.worker.fixture.invalid'
        ReaderViewId = 'fixture-reader-view'
        ReaderIdentity = 'reader@worker.fixture.invalid'
        ScopeId = 'worker-fixture-ou'
        SearchBase = 'OU=Reviewed,DC=worker,DC=fixture,DC=invalid'
    }
    $credential = [pscredential]::new($profile.ReaderIdentity, [Security.SecureString]::new())
    [PackagedScanFixture]::CallerCredential = $credential
    [PackagedScanFixture]::Reset($false, $false)

    if ($CleanupFailure) {
        # This case holds the worker slot for the process lifetime, so run it in a separate child.
        [PackagedScanFixture]::FailCleanup = $true
        [PackagedScanFixture]::ReleaseCleanup.Reset()
        $currentAssessment = (New-ADAnalyzer -WorkerProfile $profile -UseScanWorker).Assessment
        $plan = $currentAssessment.Plan()
        Assert-WorkerTrace ''

        $currentOperation = $currentAssessment.Start($plan, $credential)
        Wait-WorkerEvent ([PackagedScanFixture]::Cleanup) 'cleanup failure injection'
        $observer = [PackagedScanFixture]::ObserveResult($currentAssessment, $currentOperation)
        Wait-WorkerEvent ([PackagedScanFixture]::ObserverReady) 'cleanup failure result observation'
        Assert-WorkerFixture (-not $observer.IsCompleted -and [PackagedScanFixture]::WorkerCredential.Password.IsReadOnly()) (
            'The worker resolved its waiter or retired the credential before cleanup was released.'
        )
        $available = $currentAssessment.GetAvailableResult($currentOperation)
        Assert-WorkerScan $available $plan $true
        Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'

        [PackagedScanFixture]::ReleaseCleanup.Set()
        $failure = Wait-WorkerResult $observer
        Assert-WorkerFixture ($failure -is [InvalidOperationException] -and
            $failure.Message -ceq 'The packaged scan worker failed.') 'The result waiter did not report the injected cleanup fault.'
        Assert-WorkerCredentialReleased $credential

        Assert-WorkerRefusal { $currentOperation.Dispose() } ([InvalidOperationException]) 'unsettled work'
        Assert-WorkerRefusal { $currentAssessment.Start($plan, $credential) } ([InvalidOperationException]) 'capacity for pending cleanup'
        Assert-WorkerFixture (-not $currentAssessment.Cancel($currentOperation)) 'Cancellation displaced the available result.'
        $shutdown = $currentAssessment.Shutdown($currentOperation, [timespan]::Zero)
        $pending = $currentAssessment.Status($currentOperation)
        foreach ($status in $shutdown, $pending) {
            Assert-WorkerFixture ($status -is [ADAnalyzer.Assessment.ScanProgress] -and
                $status.Phase -ceq 'CleanupPending' -and $status.CleanupState -ceq 'Pending' -and
                -not $status.Settled -and $status.ResultAvailable -and -not $status.CancellationRequested -and
                $status.DirectoryReadAttempts -eq 2 -and $status.Admissions -eq 1) 'Cleanup failure lost ownership or changed scan progress.'
        }
        Assert-WorkerFixture ([object]::ReferenceEquals($available, $currentAssessment.GetAvailableResult($currentOperation))) (
            'The result changed after the failed cleanup and subsequent operation calls.'
        )
        # Verify the actual failed worker snapshot independently of the pipe transport.
        $static = [Reflection.BindingFlags]'NonPublic,Static'
        $instance = [Reflection.BindingFlags]'NonPublic,Instance'
        $progress = [ADAnalyzer.Assessment.CoordinatorProgress]
        # Desktop can resolve these package types only after the worker assembly loads.
        $observeType = [System.Linq.Expressions.Expression]::GetDelegateType(
            [type[]]@([ADAnalyzer.Assessment.ScanProgress], [bool], [bool], $progress)
        )
        $encodeType = [System.Linq.Expressions.Expression]::GetDelegateType([type[]]@($progress, [bool], [byte[]]))
        $decodeType = [System.Linq.Expressions.Expression]::GetDelegateType([type[]]@([byte[]], [bool], $progress))
        $observe = $progress.GetMethod('Observe', $static).CreateDelegate($observeType)
        $encode = $progress.GetMethod('ToFrame', $instance).CreateDelegate($encodeType)
        $decode = $progress.GetMethod('FromFrame', $static).CreateDelegate($decodeType)
        $observation = $observe.Invoke($pending, $false, $false)
        $frame = $encode.Invoke($observation, $true)
        $legacy = $encode.Invoke($observation, $false)
        $view = $decode.Invoke($frame, $true)
        $rejected = $false
        try { $null = $decode.Invoke($frame, $false) }
        catch { $rejected = $_.Exception.GetBaseException() -is [IO.InvalidDataException] }
        Assert-WorkerFixture ($view.ReadOutstanding -eq $false -and
            $view.CleanupState -ceq 'Pending' -and $view.Phase -ceq 'Unresolved' -and
            $view.ResultAvailable -and -not $view.Settled -and $view.DirectoryReadAttempts -eq 2 -and
            -not $view.CancellationRequested -and ($legacy -join ',') -ceq '1,10,2,2,0,0,0' -and $rejected) (
            'Detailed cleanup uncertainty was lost or the legacy codec admitted unrequested flags.'
        )
        Assert-WorkerTrace 'Preparation|Identity|User|Cleanup|CleanupFailure'
        'PASS packaged cleanup-pending worker status round-tripped through the detailed coordinator codec'
        $currentOperation = $null
        'PASS packaged worker cleanup fault retires the credential and retains capacity'
        return
    }

    $cycle = @{}
    $cycle.Self = $cycle
    $cyclic = $profile.Clone()
    $cyclic.Server = $cycle
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -WorkerProfile $cyclic }
    $cycle.Remove('Self')

    $oversized = $profile.Clone()
    $oversizedMarker = 'synthetic-oversized-profile-'
    $oversized.ProfileId = $oversizedMarker + ('x' * 4097)
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -WorkerProfile $oversized } $oversizedMarker
    $tooMany = $profile.Clone()
    foreach ($index in 1..32) {
        $tooMany['UnapprovedFixtureField' + $index] = 'synthetic'
    }
    Assert-WorkerRefusal {
        New-ADAnalyzer -UseScanWorker -WorkerProfile $tooMany
    } ([ArgumentException]) 'too many fields'
    Assert-WorkerTrace ''

    $computedMap = [WorkerFixtureComputedMap]::new()
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -WorkerProfile $computedMap }
    $computedObject = [pscustomobject]$profile.Clone()
    $computedObject | Add-Member -MemberType ScriptProperty -Name Server -Value {
        [WorkerFixtureComputedMap]::Probes++
        throw 'Computed fixture object executed.'
    } -Force
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -WorkerProfile $computedObject }
    $computedField = $profile.Clone()
    $computedField.Server = [WorkerFixtureComputedValue]::new()
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -WorkerProfile $computedField }
    Assert-WorkerFixture ([WorkerFixtureComputedMap]::Probes -eq 0 -and [WorkerFixtureComputedValue]::Probes -eq 0) (
        'Worker profile intake evaluated a custom dictionary, computed property or type conversion.'
    )
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -DirectoryProfile $profile }
    Assert-WorkerInputRefusal { New-ADAnalyzer -UseScanWorker -ProfilePath 'unselected-worker-profile.psd1' }

    $submitted = $profile.Clone()
    $assessment = (New-ADAnalyzer -WorkerProfile $submitted -UseScanWorker).Assessment
    $submitted.Server = 'different.worker.fixture.invalid'
    $submitted.ReaderIdentity = 'different@worker.fixture.invalid'
    $submitted.SearchBase = 'OU=Different,DC=worker,DC=fixture,DC=invalid'
    $plan = $assessment.Plan()
    Assert-WorkerFixture ($plan.Profile.Server -ceq $profile.Server -and
        $plan.Profile.ReaderIdentity -ceq $profile.ReaderIdentity -and $plan.Profile.SearchBase -ceq $profile.SearchBase) (
        'Worker intake preserved an alias to the submitted dictionary.'
    )
    $ordered = [ordered]@{}
    foreach ($key in $profile.Keys) {
        $ordered[$key] = $profile[$key]
    }
    $other = (New-ADAnalyzer -WorkerProfile $ordered -UseScanWorker).Assessment
    $foreignPlan = $other.Plan()
    Assert-WorkerRefusal { $assessment.Start($foreignPlan, $credential) } ([ArgumentException]) 'issued by this assessment'
    Assert-WorkerRefusal { $assessment.Scan($foreignPlan, $credential) } ([ArgumentException]) 'issued by this assessment'
    $wrongCredential = [pscredential]::new('unapproved@worker.fixture.invalid', [Security.SecureString]::new())
    Assert-WorkerRefusal { $assessment.Start($plan, $wrongCredential) } ([ArgumentException]) 'credential'
    Assert-WorkerRefusal { $assessment.Start($plan, $null) } ([ArgumentException]) 'credential'
    $disposedPassword = [Security.SecureString]::new()
    $disposedCredential = [pscredential]::new($profile.ReaderIdentity, $disposedPassword)
    $disposedPassword.Dispose()
    Assert-DisposedWorkerCredential $assessment $plan $disposedCredential
    $env:ADPS_LoadDefaultDrive = '1'
    try {
        Assert-WorkerRefusal {
            New-ADAnalyzer -WorkerProfile $profile -UseScanWorker
        } ([Management.Automation.RuntimeException]) 'ADPS_LoadDefaultDrive'
        Assert-WorkerRefusal { $assessment.Start($plan, $credential) } ([InvalidOperationException]) 'ADPS_LoadDefaultDrive'
    }
    finally {
        $env:ADPS_LoadDefaultDrive = '0'
    }
    Assert-WorkerTrace ''
    'PASS packaged worker bounded admission and detached intent'

    [PackagedScanFixture]::ReleasePreparation.Reset()
    $currentAssessment = $assessment
    $admissionClock = [Diagnostics.Stopwatch]::StartNew()
    $currentOperation = $assessment.Start($plan, $credential)
    $admissionClock.Stop()
    Wait-WorkerEvent ([PackagedScanFixture]::Preparation) 'preparation'
    $preparing = $assessment.Status($currentOperation)
    Assert-WorkerFixture ($preparing.Phase -ceq 'Preparing' -and $preparing.DirectoryReadAttempts -eq 0 -and
        $preparing.Admissions -eq 1 -and $preparing.CleanupState -ceq 'NotStarted' -and
        -not $preparing.ResultAvailable -and $null -eq $assessment.GetAvailableResult($currentOperation) -and
        -not $preparing.CancellationRequested -and -not $preparing.Settled) 'Start or preparing status concealed prior dispatch.'
    Assert-WorkerRefusal { $other.Status($currentOperation) } ([ArgumentException]) 'issued by this assessment'
    Assert-DisposedWorkerCredential $other $foreignPlan $disposedCredential
    Assert-WorkerRefusal { $other.Start($foreignPlan, $credential) } ([InvalidOperationException]) 'at capacity'

    $approvedDisabled = $profile.Clone()
    $approvedDisabled.RuleId = 'ACCOUNT.DISABLED_STATE'
    $approvedDisabled.SubjectGuid = [guid]'01234567-89ab-4def-8080-28292a5cff00'
    $approvedNextLogon = $approvedDisabled.Clone()
    $approvedNextLogon.RuleId = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
    $now = [DateTimeOffset]::UtcNow
    $readApproval = @{
        DisabledProfile = $approvedDisabled
        NextLogonProfile = $approvedNextLogon
        ValidFrom = $now.AddMinutes(-1)
        ValidThrough = $now.AddMinutes(1)
        MaximumDuration = [TimeSpan]::FromSeconds(20)
    }
    $arguments = @{
        DisabledProfile = $approvedDisabled
        NextLogonProfile = $approvedNextLogon
        DirectoryReadApproval = $readApproval
    }
    $pair = New-ADAnalyzerAccountReadPair @arguments
    $pairPlan = $pair.Plan()
    Assert-WorkerRefusal { $pair.Scan($pairPlan, $credential) } ([InvalidOperationException]) 'at capacity'
    Assert-WorkerTrace 'Preparation'
    'PASS packaged pair refused while the scan worker owns capacity'

    Assert-WorkerFixture ($assessment.Cancel($currentOperation) -and -not $assessment.Cancel($currentOperation)) (
        'Cancellation during preparation was not responsive and single-winner.'
    )
    $cancelled = $assessment.Status($currentOperation)
    Assert-WorkerFixture ($cancelled.CancellationRequested -and -not $cancelled.Settled -and
        $cancelled.DirectoryReadAttempts -eq 0) 'Preparation cancellation reported premature settlement.'
    Assert-WorkerTrace 'Preparation'
    [PackagedScanFixture]::ReleasePreparation.Set()
    Assert-WorkerRefusal { $assessment.GetResult($currentOperation) } ([OperationCanceledException]) 'cancelled'
    $preparedCancellation = $assessment.Status($currentOperation)
    Assert-WorkerFixture ($preparedCancellation.Settled -and $preparedCancellation.CleanupState -ceq 'Complete' -and
        -not $preparedCancellation.ResultAvailable -and $null -eq $assessment.GetAvailableResult($currentOperation)) (
            'The cancelled preparation did not settle without an evaluation.'
        )
    Assert-WorkerTrace 'Preparation|Cleanup'
    $currentOperation.Dispose()
    $currentOperation = $null

    [PackagedScanFixture]::Reset($false, $false)
    [PackagedScanFixture]::ProbeSelfCalls = $true
    [PackagedScanFixture]::ReleaseProvider.Reset()
    [PackagedScanFixture]::ReleaseCleanup.Reset()
    $currentOperation = $assessment.Start($plan, $credential)
    Wait-WorkerEvent ([PackagedScanFixture]::Provider) 'provider'
    [PackagedScanFixture]::SelfAssessment = $assessment
    [PackagedScanFixture]::SelfOperation = $currentOperation
    [PackagedScanFixture]::SelfTargetReady.Set()
    Assert-WorkerFixture ([PackagedScanFixture]::SelfCallsObserved.Wait([timespan]::FromSeconds(5))) (
        'The real provider callback blocked on its own wait or disposal.'
    )
    Assert-WorkerTrace 'Preparation|Identity|SelfWaitRefused|SelfDisposeRefused'
    $collecting = $assessment.Status($currentOperation)
    Assert-WorkerFixture ($collecting.Phase -ceq 'Collecting' -and
        [PackagedScanFixture]::ProviderRunspace -ne [PackagedScanFixture]::Foreground -and
        [PackagedScanFixture]::ProviderRunspace -ne [guid]::Empty -and
        $collecting.Admissions -eq 1 -and $collecting.DirectoryReadAttempts -eq 1 -and
        $collecting.CleanupState -ceq 'NotStarted' -and -not $collecting.ResultAvailable -and
        -not $collecting.Settled -and -not $collecting.CancellationRequested) (
            'A self-call refusal altered the held worker handoff or lifecycle.'
        )
    Assert-WorkerRefusal { $currentOperation.Dispose() } ([InvalidOperationException]) 'unsettled work'
    Assert-WorkerRefusal { $other.Start($foreignPlan, $credential) } ([InvalidOperationException]) 'at capacity'
    $shutdownClock = [Diagnostics.Stopwatch]::StartNew()
    $boundedShutdown = $assessment.Shutdown($currentOperation, [timespan]::FromMilliseconds(200))
    $shutdownClock.Stop()
    Assert-WorkerFixture ($boundedShutdown -is [ADAnalyzer.Assessment.ScanProgress] -and
        $shutdownClock.ElapsedMilliseconds -ge 50 -and $shutdownClock.ElapsedMilliseconds -lt 5000 -and
        $boundedShutdown.CancellationRequested -and $boundedShutdown.DirectoryReadAttempts -eq 1 -and
        $boundedShutdown.Admissions -eq 1 -and -not $boundedShutdown.Settled -and -not $boundedShutdown.ResultAvailable -and
        $null -eq $assessment.GetAvailableResult($currentOperation)) (
            'Bounded shutdown during the provider hold did not preserve the charged, unsettled cancellation.'
        )
    Assert-WorkerRefusal { $other.Start($foreignPlan, $credential) } ([InvalidOperationException]) 'at capacity'
    $observer = [PackagedScanFixture]::ObserveResult($assessment, $currentOperation)
    Wait-WorkerEvent ([PackagedScanFixture]::ObserverReady) 'managed result observation'
    [PackagedScanFixture]::ReleaseProvider.Set()
    Wait-WorkerEvent ([PackagedScanFixture]::Cleanup) 'cleanup after cancellation'
    Assert-WorkerFixture (-not $observer.IsCompleted -and -not $assessment.Status($currentOperation).Settled -and
        $assessment.Status($currentOperation).DirectoryReadAttempts -eq 1) 'Result or capacity released before cleanup.'
    Assert-WorkerRefusal { $other.Start($foreignPlan, $credential) } ([InvalidOperationException]) 'at capacity'
    Assert-WorkerTrace 'Preparation|Identity|SelfWaitRefused|SelfDisposeRefused|Cleanup'
    [PackagedScanFixture]::ReleaseCleanup.Set()
    $outcome = Wait-WorkerResult $observer
    Assert-WorkerFixture ($outcome -is [OperationCanceledException] -and
        $assessment.Status($currentOperation).Settled -and $assessment.Status($currentOperation).Phase -ceq 'Cancelled' -and
        $assessment.Status($currentOperation).CleanupState -ceq 'Complete' -and
        $null -eq $assessment.GetAvailableResult($currentOperation)) (
        'The controlled cancelled worker did not settle through the managing observer.'
    )
    Assert-WorkerCredentialReleased $credential
    $currentOperation.Dispose()
    $currentOperation = $null
    'PASS packaged worker self-dependent wait and disposal refusal'

    # Change only the disposable worker's compiler input after the caller has issued its Plan.
    [PackagedScanFixture]::Reset($false, $false)
    [PackagedScanFixture]::ReleasePreparation.Reset()
    $inputPath = Join-Path $temporary 'bin/CheckpointProfile.cs'
    $originalBytes = [IO.File]::ReadAllBytes($inputPath)
    $currentOperation = $assessment.Start($plan, $credential)
    Wait-WorkerEvent ([PackagedScanFixture]::Preparation) 'generation rebind'
    [IO.File]::AppendAllText($inputPath, "`n// Different package generation.`n", [Text.UTF8Encoding]::new($false))
    $observer = [PackagedScanFixture]::ObserveResult($assessment, $currentOperation)
    [PackagedScanFixture]::ReleasePreparation.Set()
    $failure = Wait-WorkerResult $observer
    $failed = $assessment.Status($currentOperation)
    Assert-WorkerFixture ($failed.Settled -and $failed.CleanupState -ceq 'Complete') 'The changed worker package did not settle.'
    [IO.File]::WriteAllBytes($inputPath, $originalBytes)
    Assert-WorkerFixture ([Collections.StructuralComparisons]::StructuralEqualityComparer.Equals(
        $originalBytes, [IO.File]::ReadAllBytes($inputPath))) 'The original worker input was not restored.'
    Assert-WorkerFixture ($failed.Phase -ceq 'Failed' -and -not $failed.CancellationRequested -and
        $failed.Admissions -eq 1 -and $failed.DirectoryReadAttempts -eq 0 -and -not $failed.ResultAvailable -and
        $null -eq $assessment.GetAvailableResult($currentOperation)) 'The worker did not refuse the changed package before acquisition.'
    Assert-WorkerFixture ($failure -is [InvalidOperationException] -and
        $failure.Message -ceq 'The packaged scan worker failed.' -and
        $failure.GetBaseException().Message -ceq 'The loaded ADAnalyzer engine does not match this package. Start a fresh PowerShell process.') (
        'The worker failed for a reason other than the package generation mismatch.'
    )
    Assert-WorkerTrace 'Preparation|Cleanup'
    $currentOperation.Dispose()
    $currentOperation = $null
    'PASS packaged worker refused a changed engine generation before acquisition and settled without retry'

    [PackagedScanFixture]::Reset($false, $true)
    $records = @(& { $assessment.Scan($plan, $credential) } 3>&1)
    Assert-WorkerFixture ($records.Count -eq 2 -and $records[0] -is [Management.Automation.WarningRecord] -and
        $records[0].Message -ceq 'synthetic packaged scan identity warning') 'Foreground Scan changed warning and result cardinality or order.'
    Assert-WorkerScan $records[1] $plan $true
    Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'
    Assert-WorkerCredentialReleased $credential

    [PackagedScanFixture]::Reset($true, $false)
    [PackagedScanFixture]::ReleaseCleanup.Reset()
    $namedProfile = $profile.Clone()
    $namedProfile.RuleId = 'ACCOUNT.DISABLED_STATE'
    $namedProfile.SubjectGuid = '01234567-89ab-4def-8080-28292a5cff00'
    $named = (New-ADAnalyzer -WorkerProfile $namedProfile -UseScanWorker).Assessment
    $namedPlan = $named.Plan()
    $currentAssessment = $named
    $currentOperation = $named.Start($namedPlan, $credential)
    Wait-WorkerEvent ([PackagedScanFixture]::Cleanup) 'successful cleanup'
    $observer = [PackagedScanFixture]::ObserveResult($named, $currentOperation)
    Wait-WorkerEvent ([PackagedScanFixture]::ObserverReady) 'successful managed result observation'
    $cleaning = $named.Status($currentOperation)
    $available = $named.GetAvailableResult($currentOperation)
    Assert-WorkerScan $available $namedPlan $false
    Assert-WorkerFixture ($cleaning.Phase -ceq 'Settling' -and -not $observer.IsCompleted -and -not $cleaning.Settled -and
        $cleaning.CleanupState -ceq 'Running' -and $cleaning.ResultAvailable -and $cleaning.Admissions -eq 1 -and
        $cleaning.DirectoryReadAttempts -eq 2 -and -not $cleaning.CancellationRequested -and
        [object]::ReferenceEquals($available.GetType(), [PackagedScanFixture]::ProviderResultType) -and
        [object]::ReferenceEquals($available, $named.GetAvailableResult($currentOperation))) (
        'The selected result was unavailable, mutable, or did not use the effective worker type while cleanup held capacity.'
    )
    $accountResults = [Collections.IList]$available.Results
    Assert-WorkerFixture $accountResults.IsReadOnly 'The sealed result does not own a read-only account collection.'
    $accountItem = [Collections.IList].GetProperty('Item')
    Assert-WorkerRefusal {
        $accountItem.SetValue($accountResults, $null, [object[]]@(0))
    } ([NotSupportedException]) ''
    Assert-WorkerRefusal { $currentOperation.Dispose() } ([InvalidOperationException]) 'unsettled work'
    Assert-WorkerFixture ([PackagedScanFixture]::WorkerCredential.Password.IsReadOnly()) (
        'The worker credential was released before observed cleanup.'
    )
    Assert-WorkerRefusal { $other.Start($foreignPlan, $credential) } ([InvalidOperationException]) 'at capacity'
    Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'
    [PackagedScanFixture]::ReleaseCleanup.Set()
    $result = Wait-WorkerResult $observer
    Assert-WorkerScan $result $namedPlan $false
    $completed = $named.Status($currentOperation)
    Assert-WorkerFixture ($completed.Settled -and $completed.Phase -ceq 'Completed' -and $completed.Admissions -eq 1 -and
        $completed.CleanupState -ceq 'Complete' -and $completed.ResultAvailable) (
            'Named execution did not report actual managed settlement.'
        )
    Assert-WorkerFixture ([object]::ReferenceEquals($named.GetResult($currentOperation), $result) -and
        [object]::ReferenceEquals($available, $result)) (
        'Reading the settled result did not return the issued result.'
    )
    Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'
    Assert-WorkerCredentialReleased $credential
    $currentOperation.Dispose()
    $currentOperation = $null
    'PASS packaged worker usable result while cleanup owns capacity'

    [PackagedScanFixture]::Reset($false, $false)
    $next = $other.Scan($foreignPlan, $credential)
    Assert-WorkerScan $next $foreignPlan $true
    Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'
    Assert-WorkerCredentialReleased $credential

    # A foreground observer can call back into the operation. Settlement must not need its return.
    [PackagedScanFixture]::Reset($false, $false)
    [PackagedScanFixture]::ReleaseCleanup.Reset()
    $watch = @{ Entered = $false; Returned = $false }
    $observe = [Action] {
        if ($watch.Entered) { return }
        $watch.Entered = $true
        $progress = $currentAssessment.Status($currentOperation)
        Assert-WorkerFixture ($progress.ResultAvailable -and -not $progress.Settled -and
            $progress.CleanupState -ceq 'Running' -and -not $observer.IsCompleted -and
            -not $currentAssessment.Cancel($currentOperation) -and
            [object]::ReferenceEquals($available, $currentAssessment.GetAvailableResult($currentOperation)) -and
            [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId -eq [PackagedScanFixture]::Foreground) (
            'The foreground callback could not inspect the same issued result during cleanup.'
        )
        [PackagedScanFixture]::ReleaseCleanup.Set()
        $watch.Result = Wait-WorkerResult $observer
        $watch.Returned = $true
    }
    $rejectIdentity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
        throw 'Unexpected caller identity read.'
    }
    $rejectPage = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
        throw 'Unexpected caller page read.'
    }
    $currentAssessment = [ADAnalyzer.Assessment.Analyzer]::CreatePackagedWorker(
        $plan.Profile, [Func[object, string]] { throw 'Unexpected caller reader lookup.' }, $rejectIdentity,
        $rejectPage, $manifest, $observe, $null
    ).Assessment
    $observerPlan = $currentAssessment.Plan()
    $currentOperation = $currentAssessment.Start($observerPlan, $credential)
    Wait-WorkerEvent ([PackagedScanFixture]::Cleanup) 'reentrant observer cleanup'
    $available = $currentAssessment.GetAvailableResult($currentOperation)
    $observer = [PackagedScanFixture]::ObserveResult($currentAssessment, $currentOperation)
    Wait-WorkerEvent ([PackagedScanFixture]::ObserverReady) 'independent result waiter'
    $observed = $currentAssessment.GetResult($currentOperation)
    $settled = $currentAssessment.Status($currentOperation)
    Assert-WorkerFixture ($watch.Entered -and $watch.Returned -and $settled.Settled -and
        $settled.CleanupState -ceq 'Complete' -and $settled.Phase -ceq 'Completed' -and
        $settled.Admissions -eq 1 -and $settled.DirectoryReadAttempts -eq 2 -and
        [object]::ReferenceEquals($watch.Result, $available) -and [object]::ReferenceEquals($observed, $available)) (
        'The independent waiter did not receive the issued result while the observer was active.'
    )
    Assert-WorkerScan $observed $observerPlan $true
    Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'
    Assert-WorkerCredentialReleased $credential
    $currentOperation.Dispose()
    $currentOperation = $null
    'PASS packaged worker settled while its foreground observer reentered Status and waited for the issued result'

    $populationCases = [ordered]@{
        Full = 'Complete|ScopedNonfinding|PasswordNeverExpiresClear|3'
        Replay = 'Limited|Unknown|ScopedResponseUnverified|1'
        Omission = 'Limited|ScopedNonfinding|PasswordNeverExpiresClear|2'
        Substitution = 'Limited|ScopedNonfinding|PasswordNeverExpiresClear|3'
        Missing = 'Limited|Unknown|UserAccountControlMissing|3'
        Conflict = 'Limited|Unknown|SubjectIdentityAmbiguous|4'
        Denied = 'Limited|Unknown|DirectoryReadDenied|1'
        Hidden = 'Limited|Unknown|ReaderViewUnverified|3'
        Partial = 'Limited|Unknown|PageIncomplete|3'
    }
    foreach ($scenario in $populationCases.Keys) {
        [PackagedScanFixture]::Reset($false, $false)
        [PackagedScanFixture]::PopulationCase = $scenario
        $scoped = $assessment.Scan($plan, $credential)
        Assert-WorkerTrace 'Preparation|Identity|ScopedPage|Cleanup'
        Assert-WorkerCredentialReleased $credential
        $first = $scoped.Results[0]
        $actual = @($scoped.Status, $first.Outcome, $first.Reason, $scoped.Results.Count) -join '|'
        Assert-WorkerFixture ($actual -ceq $populationCases[$scenario] -and
            [object]::ReferenceEquals($scoped.Plan, $plan)) "Scoped $scenario returned $actual."
        $gap = $scoped.GetPopulationGuidance()
        if ($scenario -cin 'Omission', 'Substitution') {
            Assert-WorkerFixture ($gap -ceq 'A known account was not returned. Verify visibility for the same OU and reader before relying on population coverage.' -and
                $scoped.Results.ObjectGuid -notcontains [guid]'00000000-1234-4321-8000-000000000003') (
                'Missing membership was not reported independently of the observed accounts.'
            )
        }
        else {
            Assert-WorkerFixture ($null -eq $gap) "Unexpected population guidance for $scenario."
        }
        if ($scenario -cin 'Full', 'Omission', 'Substitution') {
            $peer = $scoped.Results[1]
            Assert-WorkerFixture ($first.ObjectGuid -eq [guid]'00000000-1234-4321-8000-000000000001' -and
                $first.Enabled -eq $true -and $first.PasswordNeverExpires -eq $false -and
                $peer.ObjectGuid -eq [guid]'00000000-1234-4321-8000-000000000002' -and
                $peer.Outcome -ceq 'Finding' -and $peer.Reason -ceq 'PasswordNeverExpiresSet' -and
                $scoped.ObservedAt -eq [datetimeoffset]::new(2026, 5, 1, 10, 0, 0, [timespan]::Zero)) (
                'The scoped decision, positive peer, or observation time changed with population coverage.'
            )
        }
        if ($scenario -ceq 'Conflict') {
            Assert-WorkerFixture ($scoped.Results[3].Outcome -ceq 'Unknown' -and
                $scoped.Results[3].Reason -ceq 'SubjectIdentityAmbiguous') 'Conflicting duplicate escaped Unknown.'
        }
    }
    [PackagedScanFixture]::PriorPage = $null
    [PackagedScanFixture]::Reset($false, $false)
    'PASS packaged worker independent scoped decisions and known population gaps'

    if ($Measure) {
        $inline = (New-ADAnalyzer -DirectoryProfile $profile).Assessment
        $inlinePlan = $inline.Plan()
        $samples = for ($pair = 1; $pair -le 5; $pair++) {
            $order = if ($pair % 2) { @('Inline', 'Worker') } else { @('Worker', 'Inline') }
            foreach ($mode in $order) {
                [PackagedScanFixture]::Reset($false, $false)
                [PackagedScanFixture]::AllowForeground = $mode -ceq 'Inline'
                $selected = if ($mode -ceq 'Inline') { $inline } else { $assessment }
                $selectedPlan = if ($mode -ceq 'Inline') { $inlinePlan } else { $plan }
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $scan = $selected.Scan($selectedPlan, $credential)
                $clock.Stop()
                Assert-WorkerScan $scan $selectedPlan $true
                if ($mode -ceq 'Inline') {
                    Assert-WorkerTrace 'Identity|User'
                }
                else {
                    Assert-WorkerTrace 'Preparation|Identity|User|Cleanup'
                    Assert-WorkerCredentialReleased $credential
                }
                [pscustomobject]@{
                    Pair = $pair
                    Mode = $mode
                    Milliseconds = $clock.Elapsed.TotalMilliseconds
                }
            }
        }
        $timing = @{
            StartWithPreparationHeldMilliseconds = $admissionClock.Elapsed.TotalMilliseconds
            MatchedScanSamples = $samples
        }
        'PACKAGED_WORKER_LOCAL_TIMING=' + (ConvertTo-Json -InputObject $timing -Depth 3 -Compress)
    }
    'PASS unpacked packaged scan worker lifetime and synthetic raw request parity'
}
finally {
    [PackagedScanFixture]::ReleaseAll()
    if ($null -ne $currentOperation -and -not $currentAssessment.Status($currentOperation).Settled) {
        $null = $currentAssessment.Cancel($currentOperation)
        $observer = [PackagedScanFixture]::ObserveResult($currentAssessment, $currentOperation)
        $null = $observer.Wait([timespan]::FromSeconds(15))
    }
    if ($null -ne $module) {
        Remove-Module -ModuleInfo $module -ErrorAction Stop
    }
    $env:ADPS_LoadDefaultDrive = $previousDrive
    $env:PSModulePath = $previousModulePath
}
