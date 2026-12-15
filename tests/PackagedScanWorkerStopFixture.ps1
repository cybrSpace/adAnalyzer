[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot
)

$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Threading;

public static class PackagedScanStopProbe
{
    public static readonly ConcurrentQueue<string> Trace = new ConcurrentQueue<string>();
    public static readonly ManualResetEventSlim ProviderEntered = new ManualResetEventSlim();
    public static readonly ManualResetEventSlim ReleaseProvider = new ManualResetEventSlim();
    public static readonly ManualResetEventSlim Cleanup = new ManualResetEventSlim();
    public static Guid Foreground;
    public static bool EmitDiagnostics;
    public static bool DenyUser;

    public static bool EmitHost { get; set; }

    public static void Reset(bool holdProvider, bool emitDiagnostics, bool denyUser)
    {
        string discarded;
        while (Trace.TryDequeue(out discarded)) { }
        ProviderEntered.Reset();
        Cleanup.Reset();
        if (holdProvider)
            ReleaseProvider.Reset();
        else
            ReleaseProvider.Set();
        EmitDiagnostics = emitDiagnostics;
        EmitHost = false;
        DenyUser = denyUser;
    }
}
'@

function Assert-ForegroundFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Assert-ForegroundTrace([string]$Expected) {
    $actual = [PackagedScanStopProbe]::Trace.ToArray() -join '|'
    Assert-ForegroundFixture ($actual -ceq $Expected) ('Foreground scan trace differed. Observed ' + $actual)
}

function Assert-ForegroundDiagnostics($Records, [string]$Scenario) {
    Assert-ForegroundFixture ($Records[0] -is [Management.Automation.WarningRecord] -and
        $Records[0].Message -ceq 'synthetic foreground identity warning' -and
        $Records[1] -is [Management.Automation.VerboseRecord] -and
        $Records[1].Message -ceq 'synthetic foreground identity verbose' -and
        $Records[2] -is [Management.Automation.DebugRecord] -and
        $Records[2].Message -ceq 'synthetic foreground identity debug' -and
        $Records[3] -is [Management.Automation.InformationRecord] -and
        [object]::Equals($Records[3].MessageData, [long]17) -and
        ($Records[3].Tags -join '|') -ceq 'Fixture|Ordered') (
        "The $Scenario Warning, Verbose, Debug and Information order or cardinality changed."
    )
}

function Assert-ForegroundResult($Result, $Plan, [string]$Reason) {
    Assert-ForegroundFixture ($Result -is [ADAnalyzer.Assessment.ScanResult] -and
        [object]::ReferenceEquals($Result.Plan, $Plan) -and $Result.Status -ceq 'Limited' -and
        $Result.Results.Count -eq 1 -and $Result.Results[0].Outcome -ceq 'Unknown' -and
        $Result.Results[0].Reason -ceq $Reason) 'Foreground Scan changed the caller Plan, typed result, or evidence verdict.'

    $account = $Result.Results[0]
    if ($Reason -ceq 'DirectoryReadDenied') {
        Assert-ForegroundFixture ($null -eq $account.ObjectGuid -and $null -eq $account.Enabled -and
            $null -eq $account.PasswordNeverExpires) 'A denied read must leave decisive account fields unavailable.'
    }
    else {
        Assert-ForegroundFixture ($account.ObjectGuid -eq [guid]'01234567-89ab-4def-8080-28292a5cff00' -and
            [object]::Equals($account.Enabled, $true) -and [object]::Equals($account.PasswordNeverExpires, $true)) (
            'The synthetic available row lost its typed facts even though the reader view remained unverified.'
        )
    }
}

if (Test-Path -LiteralPath $FixtureRoot) {
    throw 'The foreground Stop fixture requires a fresh parent-owned directory.'
}
$root = [IO.Directory]::CreateDirectory($FixtureRoot).FullName
$outer = $null
$inputBuffer = $null
$partial = $null
$previousDrive = $env:ADPS_LoadDefaultDrive
$previousModulePath = $env:PSModulePath
try {
    foreach ($entry in Get-ChildItem -LiteralPath $PackageRoot -Force) {
        Copy-Item -LiteralPath $entry.FullName -Destination $root -Recurse
    }

    $adapter = Join-Path $root 'bin/AssessmentHost.ps1'
    $fixture = @'

function Get-ADAnalyzerDirectoryCommand {
    param([string]$Name)

    switch -CaseSensitive ($Name) {
        'Get-ADRootDSE' { Get-Command Invoke-ScanStopRootReply -CommandType Function }
        'Get-ADUser' { Get-Command Invoke-ScanStopUserReply -CommandType Function }
        default { Stop-ScanStopAmbientRead }
    }
}

function Stop-ScanStopAmbientRead {
    [PackagedScanStopProbe]::Trace.Enqueue('UnexpectedRead')
    throw 'The foreground Stop fixture refused an unrelated directory call.'
}

Set-Alias Get-ADRootDSE Stop-ScanStopAmbientRead -Scope Script
Set-Alias Get-ADUser Stop-ScanStopAmbientRead -Scope Script
Set-Alias Get-ADGroup Stop-ScanStopAmbientRead -Scope Script

function Invoke-ScanStopRootReply {
    [CmdletBinding()]
    param($Server, $Credential, $Properties)

    if ($Server -cne 'dc.fixture.invalid' -or
        $Credential.UserName -cne 'reader@fixture.invalid' -or
        ($Properties -join '|') -cne 'dnsHostName|defaultNamingContext' -or
        $PSBoundParameters.Count -ne 4 -or $PSBoundParameters.ErrorAction -ne 'Stop') {
        Stop-ScanStopAmbientRead
    }
    [PackagedScanStopProbe]::Trace.Enqueue('Identity')
    if ([PackagedScanStopProbe]::EmitDiagnostics) {
        Write-Warning 'synthetic foreground identity warning'
        Write-Verbose 'synthetic foreground identity verbose'
        Write-Debug 'synthetic foreground identity debug'
        Write-Information -MessageData ([long]19) -Tags 'Ignored' -InformationAction Ignore
        Write-Information -MessageData ([long]17) -Tags 'Fixture', 'Ordered' -InformationAction Continue
        if ([PackagedScanStopProbe]::EmitHost) {
            Write-Host 'fixture replay host' -ForegroundColor Green -BackgroundColor Black -NoNewline
        }
    }
    [PackagedScanStopProbe]::ProviderEntered.Set()
    if (-not [PackagedScanStopProbe]::ReleaseProvider.Wait(30000)) {
        throw 'The synthetic identity barrier expired.'
    }
    [pscustomobject]@{
        DnsHostName = 'dc.fixture.invalid'
        DefaultNamingContext = 'DC=fixture,DC=invalid'
    }
}

function Invoke-ScanStopUserReply {
    [CmdletBinding()]
    param($Server, $Credential, $SearchBase, $SearchScope, $LDAPFilter, $Properties, $ResultPageSize, $ResultSetSize)

    if ($Server -cne 'dc.fixture.invalid' -or $Credential.UserName -cne 'reader@fixture.invalid' -or
        $SearchBase -cne 'OU=Users,DC=fixture,DC=invalid' -or $SearchScope -cne 'OneLevel' -or
        $LDAPFilter -cne '(&(objectClass=user)(objectCategory=person))' -or
        ($Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName' -or
        $ResultPageSize -ne 4 -or $ResultSetSize -ne 4 -or $PSBoundParameters.Count -ne 9 -or
        $PSBoundParameters.ErrorAction -ne 'Stop') {
        Stop-ScanStopAmbientRead
    }
    [PackagedScanStopProbe]::Trace.Enqueue('User')
    if ([PackagedScanStopProbe]::DenyUser) {
        Write-Error -Exception ([UnauthorizedAccessException]::new('synthetic scoped read denied')) `
            -Category PermissionDenied -ErrorId 'FixtureScopedReadDenied' -ErrorAction Stop
    }
    [pscustomobject]@{
        ObjectGUID = [guid]'01234567-89ab-4def-8080-28292a5cff00'
        DistinguishedName = 'CN=Fixture,OU=Users,DC=fixture,DC=invalid'
        ObjectClass = @('top', 'person', 'organizationalPerson', 'user')
        ObjectCategory = 'person'
        UserAccountControl = 66048
    }
}

if ([Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId -ne [PackagedScanStopProbe]::Foreground) {
    $ExecutionContext.SessionState.Module.OnRemove = {
        [PackagedScanStopProbe]::Trace.Enqueue('Cleanup')
        [PackagedScanStopProbe]::Cleanup.Set()
    }
}
'@
    [IO.File]::AppendAllText($adapter, $fixture, [Text.UTF8Encoding]::new($false))
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $manifest = Join-Path $root 'ADEnvironment.psd1'
    $foregroundScan = {
        param($Manifest, [string]$Mode, [string]$Consumer)

        $ErrorActionPreference = 'Stop'
        [PackagedScanStopProbe]::Foreground = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
        Import-Module $Manifest -DisableNameChecking
        $profile = @{
            ProfileId = 'worker-stop'
            CheckId = 'worker-stop'
            DirectoryAuthority = 'directory-fixture'
            NamingContext = 'DC=fixture,DC=invalid'
            SourceId = 'source-fixture'
            Server = 'dc.fixture.invalid'
            ReaderViewId = 'reader-fixture'
            ReaderIdentity = 'reader@fixture.invalid'
            ScopeId = 'scope-users'
            SearchBase = 'OU=Users,DC=fixture,DC=invalid'
        }
        $analyzer = if ($Mode -ceq 'Worker') {
            New-ADAnalyzer -UseScanWorker -WorkerProfile $profile
        }
        else {
            New-ADAnalyzer -DirectoryProfile $profile
        }
        $credential = [pscredential]::new('reader@fixture.invalid', [Security.SecureString]::new())
        $plan = $analyzer.Assessment.Plan()
        $scan = {
            $analyzer.Assessment.Scan($plan, $credential)
            [PackagedScanStopProbe]::Trace.Enqueue('AfterResult')
        }

        if ($Consumer -ceq 'Replay') {
            $VerbosePreference = 'Continue'
            $DebugPreference = 'Continue'
            $operation = $analyzer.Assessment.Start($plan, $credential)
            try {
                $first = @(& { $analyzer.Assessment.GetResult($operation) } 3>&1 4>&1 5>&1 6>&1)
                $firstHost = @($first | Where-Object {
                    $_ -is [Management.Automation.InformationRecord] -and $_.Tags -ccontains 'PSHOST'
                })
                if ($firstHost.Count -ne 1 -or $firstHost[0].MessageData -isnot [Management.Automation.HostInformationMessage]) {
                    throw 'The first result did not carry one native Write-Host record.'
                }
                $firstHost[0].MessageData.Message = 'caller changed host text'
                $firstHost[0].MessageData.ForegroundColor = [ConsoleColor]::Red
                $replay = @(& { $analyzer.Assessment.GetResult($operation) } 3>&1 4>&1 5>&1 6>&1)
                [pscustomobject]@{
                    Plan = $plan
                    Records = $replay
                    OriginalResult = $first[-1]
                }
            }
            finally {
                $operation.Dispose()
            }
            return
        }

        if ($Consumer -ceq 'Stop') {
            $VerbosePreference = 'Continue'
            $DebugPreference = 'Continue'
            & $scan 3>&1 4>&1 5>&1 6>&1
            return
        }

        $failure = $null
        if ($Consumer -ceq 'First') {
            $records = @(& $scan | Select-Object -First 1)
        }
        elseif ($Consumer -ceq 'Throw') {
            $seen = $null
            try {
                & $scan | ForEach-Object {
                    $seen = $_
                    [PackagedScanStopProbe]::Trace.Enqueue('ConsumerResult')
                    throw [InvalidOperationException]::new('synthetic downstream consumer stopped')
                }
            }
            catch {
                $failure = $_
            }
            $records = @($seen)
        }
        else {
            $VerbosePreference = 'Continue'
            $DebugPreference = 'Continue'
            $records = @(& $scan 3>&1 4>&1 5>&1 6>&1)
        }
        [pscustomobject]@{
            Plan = $plan
            Records = $records
            ConsumerFailure = $failure
        }
    }

    foreach ($mode in 'Inline', 'Worker') {
        $providerTrace = if ($mode -ceq 'Worker') { 'Identity|User|Cleanup' } else { 'Identity|User' }
        foreach ($consumer in 'Normal', 'Denied', 'First', 'Throw') {
            $diagnostics = $consumer -in 'Normal', 'Denied'
            [PackagedScanStopProbe]::Reset($false, $diagnostics, $consumer -ceq 'Denied')
            $outer = [powershell]::Create()
            $null = $outer.AddScript($foregroundScan).AddArgument($manifest).AddArgument($mode).AddArgument($consumer)
            $received = @($outer.Invoke())
            Assert-ForegroundFixture ($received.Count -eq 1 -and $outer.HadErrors -eq ($consumer -ceq 'Throw') -and
                $outer.Streams.Error.Count -eq 0 -and $outer.Streams.Warning.Count -eq 0 -and
                $outer.Streams.Verbose.Count -eq 0 -and $outer.Streams.Debug.Count -eq 0) (
                "The $mode $consumer envelope or separate error and diagnostic streams changed."
            )
            $result = $received[0]
            $resultIndex = 0
            $expectedTrace = $providerTrace
            if ($diagnostics) {
                Assert-ForegroundFixture ($result.Records.Count -eq 5) "The $mode $consumer returned an unexpected number of records."
                Assert-ForegroundDiagnostics $result.Records "$mode $consumer"
                $resultIndex = 4
                $expectedTrace += '|AfterResult'
            }
            else {
                Assert-ForegroundFixture ($result.Records.Count -eq 1) (
                    "The $mode $consumer downstream pipeline must receive exactly one result."
                )
            }

            if ($consumer -ceq 'Throw') {
                Assert-ForegroundFixture ($result.ConsumerFailure -is [Management.Automation.ErrorRecord] -and
                    $result.ConsumerFailure.Exception -is [InvalidOperationException] -and
                    $result.ConsumerFailure.FullyQualifiedErrorId -ceq 'synthetic downstream consumer stopped') (
                    "The $mode Scan changed the downstream consumer's terminating error."
                )
                $expectedTrace += '|ConsumerResult'
            }
            else {
                Assert-ForegroundFixture ($null -eq $result.ConsumerFailure) "The $mode $consumer raised an unexpected failure."
            }
            $reason = if ($consumer -ceq 'Denied') { 'DirectoryReadDenied' } else { 'ReaderViewUnverified' }
            Assert-ForegroundResult $result.Records[$resultIndex] $result.Plan $reason
            Assert-ForegroundTrace $expectedTrace
            $outer.Dispose()
            $outer = $null
        }
    }

    'PASS packaged worker foreground values, diagnostics and downstream cutoff'
    'PASS packaged worker ordered typed information and Ignore'
    [PackagedScanStopProbe]::Reset($false, $true, $false)
    [PackagedScanStopProbe]::EmitHost = $true
    $outer = [powershell]::Create()
    $null = $outer.AddScript($foregroundScan).AddArgument($manifest).AddArgument('Worker').AddArgument('Replay')
    $envelopes = @($outer.Invoke())
    Assert-ForegroundFixture (-not $outer.HadErrors -and $envelopes.Count -eq 1 -and
        $envelopes[0].Records.Count -eq 6) 'The Write-Host replay changed output cardinality.'
    $replayed = $envelopes[0]
    Assert-ForegroundDiagnostics $replayed.Records 'replayed worker'
    $hostRecord = $replayed.Records[4]
    Assert-ForegroundFixture ($hostRecord -is [Management.Automation.InformationRecord] -and
        $hostRecord.Tags -ccontains 'PSHOST' -and $hostRecord.MessageData.Message -ceq 'fixture replay host' -and
        $hostRecord.MessageData.ForegroundColor -eq [ConsoleColor]::Green -and
        $hostRecord.MessageData.BackgroundColor -eq [ConsoleColor]::Black -and $hostRecord.MessageData.NoNewLine -and
        [object]::ReferenceEquals($replayed.OriginalResult, $replayed.Records[5])) (
        'The caller changed the owned Write-Host replay or scan result.'
    )
    Assert-ForegroundResult $replayed.Records[5] $replayed.Plan 'ReaderViewUnverified'
    Assert-ForegroundTrace 'Identity|User|Cleanup'
    $outer.Dispose()
    $outer = $null
    'PASS packaged worker Write-Host replay isolation'

    [PackagedScanStopProbe]::Reset($true, $true, $false)
    $outer = [powershell]::Create()
    $inputBuffer = [Management.Automation.PSDataCollection[psobject]]::new()
    $inputBuffer.Complete()
    $partial = [Management.Automation.PSDataCollection[psobject]]::new()
    $null = $outer.AddScript($foregroundScan).AddArgument($manifest).AddArgument('Worker').AddArgument('Stop')
    $execution = $outer.BeginInvoke($inputBuffer, $partial)
    if (-not [PackagedScanStopProbe]::ProviderEntered.Wait(25000)) {
        throw ('The foreground worker never reached the synthetic provider. ' + ($outer.Streams.Error -join ' '))
    }

    $diagnosticsClock = [Diagnostics.Stopwatch]::StartNew()
    while ($partial.Count -lt 4 -and -not $execution.IsCompleted -and $diagnosticsClock.ElapsedMilliseconds -lt 5000) {
        [Threading.Thread]::Sleep(10)
    }
    Assert-ForegroundFixture ($partial.Count -eq 4 -and -not $execution.IsCompleted -and
        -not [PackagedScanStopProbe]::Cleanup.IsSet) 'The ordered diagnostics did not reach the foreground during the provider hold.'
    Assert-ForegroundDiagnostics $partial 'held worker'
    Assert-ForegroundTrace 'Identity'

    $stop = $outer.BeginStop($null, $null)
    $prompt = $stop.AsyncWaitHandle.WaitOne(5000)
    $settledEarly = [PackagedScanStopProbe]::Cleanup.IsSet
    [PackagedScanStopProbe]::ReleaseProvider.Set()
    $outer.EndStop($stop)
    $stopped = $false
    try {
        $null = $outer.EndInvoke($execution)
    }
    catch [Management.Automation.PipelineStoppedException] {
        $stopped = $true
    }
    $released = [PackagedScanStopProbe]::Cleanup.Wait(15000)
    if (-not $prompt -or -not $stopped -or $settledEarly -or -not $released -or
        $outer.InvocationStateInfo.State -ne [Management.Automation.PSInvocationState]::Stopped) {
        throw 'Foreground Stop, cancellation handoff, or provider cleanup did not preserve the supported boundary.'
    }
    Assert-ForegroundTrace 'Identity|Cleanup'
    Assert-ForegroundFixture ($partial.Count -eq 4) 'The stopped scan delivered a result or repeated a diagnostic.'
    Assert-ForegroundDiagnostics $partial 'stopped worker'
    'PASS unpacked package scan worker foreground Stop and provider settlement'
}
finally {
    [PackagedScanStopProbe]::ReleaseProvider.Set()
    if ($null -ne $outer) {
        $outer.Dispose()
    }
    if ($null -ne $partial) {
        $partial.Dispose()
    }
    if ($null -ne $inputBuffer) {
        $inputBuffer.Dispose()
    }
    $env:ADPS_LoadDefaultDrive = $previousDrive
    $env:PSModulePath = $previousModulePath
}
