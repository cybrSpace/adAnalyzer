[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Hold', 'Blocked', 'CancelOwner', 'BlockedAfterCancel', 'SettledOwner', 'Complete',
        'OrphanedOwner', 'Expired', 'DomainComplete', 'DomainReopened', 'DomainChanged', 'ScheduledCollision',
        'DomainAttestationRejected', 'ReceiptUnavailable', 'DomainStart', 'DomainSettling', 'DomainSettlingPeer',
        'FaultStart', 'FaultPeer', 'FaultCancel', 'FaultHeld',
        'IssuedReject', 'IssuedLost', 'IssuedAccepted', 'IssuedReopen', 'IssuedPeer', 'IssuedFull', 'IssuedFault', 'IssuedRetired',
        'JournalMissing', 'JournalReceipt', 'IndexedStore', 'RevokedReport', 'RevokedObject', 'IndexedOwner', 'IndexedContender',
        'CatalogHeld', 'CatalogSuccess', 'CatalogRetained', 'CatalogSummary', 'CatalogSummaryPeer', 'ConflictPeer',
        'SharedStarter', 'SharedPeer', 'ForegroundPeer', 'HeldOutput', 'OutputPeer', 'ForegroundRecovery', 'BackgroundStale', 'BackgroundLoss', 'BackgroundSlot', 'BackgroundReceipt', 'QuotaPeer', 'ProfileEditor', 'ProfileContender', 'PriorReceipt', 'RefreshedMember',
        'RestrictedOwner', 'RestrictedPeer', 'RestrictedPrevious', 'RestrictedCurrent',
        'HistoryRead', 'HistoryPeer', 'FramePeer', 'HistoryOwner', 'FrameOwner', 'IdleOwner',
        'CombinedHistory', 'CombinedOwner', 'CombinedStatus', 'CombinedCancel', 'ScheduledHistory', 'ScheduledProbe')]
    [string]$Role,
    [Parameter(Mandatory)][string]$PrivateRoot,
    [Parameter(Mandatory)][string]$OtherRoot,
    [Parameter(Mandatory)][string]$ExpectedSid,
    [Parameter(Mandatory)][string]$CoordinatorSid,
    [Parameter(Mandatory)][guid]$Route,
    [Parameter(Mandatory)][guid]$Request,
    [Parameter(Mandatory)][guid]$ForeignRequest
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$env:ADPS_LoadDefaultDrive = '0'

function Assert-ClientFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    Assert-ClientFixture ($identity.User.Value -ceq $ExpectedSid -and
        -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) (
        'The synthetic coordinator client did not run as its approved ordinary Windows account.'
    )
}
finally {
    $identity.Dispose()
}
Assert-ClientFixture ([IO.File]::ReadAllText((Join-Path $PrivateRoot 'scope.txt')) -ceq $ExpectedSid) (
    'The client could not read its own private fixture marker.'
)
$peerDenied = $false
try {
    $peer = [IO.File]::Open((Join-Path $OtherRoot 'scope.txt'), [IO.FileMode]::Open, [IO.FileAccess]::Read)
    $peer.Dispose()
}
catch {
    $peerDenied = $_.Exception.GetBaseException() -is [UnauthorizedAccessException]
}
Assert-ClientFixture $peerDenied 'The peer marker did not refuse this distinct Windows principal.'

$phaseFile = Join-Path $PrivateRoot ('phase-' + $Role + '-' + $Request.ToString('N'))
[IO.File]::WriteAllText($phaseFile, 'loading packaged types')
. (Join-Path $PSScriptRoot 'bin/ADAnalyzer.ps1')
$clientTypes = $null
if ($PSVersionTable.PSEdition -eq 'Desktop' -and $Role -cnotin 'IssuedReject', 'IssuedPeer') {
    # The owner publishes one read-only build per fixture. Each client still starts in a new process.
    $path = Join-Path $PSScriptRoot 'CoordinatorTests.dll'
    $clientTypes = [Reflection.Assembly]::LoadFrom($path)
    Assert-ClientFixture ($clientTypes.Location -ieq $path) 'Unexpected Desktop client assembly location.'
}
Initialize-ADAnalyzerAssessmentTypes
if ($null -ne $clientTypes) {
    Assert-ClientFixture ($clientTypes -eq [ADAnalyzer.Assessment.ScanCoordinatorClient].Assembly) (
        'The Desktop client did not use the fixture build.'
    )
}
$client = [ADAnalyzer.Assessment.ScanCoordinatorClient]::new($CoordinatorSid)
[IO.File]::WriteAllText($phaseFile, 'running coordinator requests')

function New-ClientPipeDelegate([type]$PipeType, [string]$Name) {
    # Desktop can fail to resolve nested generic delegate literals in a fresh client.
    $method = $PipeType.GetMethod($Name, [Reflection.BindingFlags]'NonPublic,Static')
    $signature = [type[]]@($method.GetParameters().ParameterType; $method.ReturnType)
    $method.CreateDelegate([System.Linq.Expressions.Expression]::GetDelegateType($signature))
}

function Wait-ClientSettlement([guid]$OperationId = $Request) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $progress = $client.Status($OperationId)
        if ($progress.Settled) {
            return $progress
        }
        Assert-ClientFixture ($watch.ElapsedMilliseconds -lt 12000) 'The exact coordinator operation did not settle.'
        Start-Sleep -Milliseconds 25
    } while ($true)
}

function Test-StaleForegroundAnswer([switch]$Background, [switch]$CloseBeforeEcho) {
    # Only the client-loss arm closes a live pipe before returning the fresh Detach challenge.
    $pipe = $client.GetType().Assembly.GetType('ADAnalyzer.Assessment.CoordinatorPipe', $true)
    $connect = New-ClientPipeDelegate $pipe 'Connect'
    $read = New-ClientPipeDelegate $pipe 'ReadFrame'
    $write = New-ClientPipeDelegate $pipe 'WriteFrame'
    $token = [Threading.CancellationToken]::None
    $frame = [byte[]]::new(72)
    $frame[0] = 4
    $frame[1] = 5
    $Route.ToByteArray().CopyTo($frame, 2)
    $Request.ToByteArray().CopyTo($frame, 18)
    $binding = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'ADAnalyzer.foreground'))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $sha.ComputeHash($binding).CopyTo($frame, 34) }
    finally { $sha.Dispose() }
    $frame[70] = if ($Background) { 14 } else { 2 }
    $stream = $connect.Invoke([Security.Principal.SecurityIdentifier]::new($CoordinatorSid))
    try {
        $null = $write.Invoke($stream, $frame, $token).GetAwaiter().GetResult()
        $kinds = if ($Background) { 7, 12, 17, 11 } else { 7, 12, 1 }
        foreach ($kind in $kinds) {
            $header = $read.Invoke($stream, 3, $token).GetAwaiter().GetResult()
            Assert-ClientFixture ($header[0] -eq $kind) 'Unexpected shared confirmation frame.'
            $size = [int]$header[1] + 256 * $header[2]
            $body = [Text.Encoding]::ASCII.GetString($read.Invoke($stream, $size, $token).GetAwaiter().GetResult())
            if ($kind -eq 1) {
                Assert-ClientFixture ($body -ceq 'Profile or approval unavailable. Check the selection and run again.') (
                    'A stale response was not explicitly refused.'
                )
                break
            }
            if ($kind -eq 11) {
                Assert-ClientFixture ($body -ceq 'Start unconfirmed.') 'Stale detach challenge was not refused.'
                break
            }
            if ($kind -eq 7) { $offer = [guid]::ParseExact($body, 'D') }
            else {
                Assert-ClientFixture ($body.Length -eq 73 -and $body.StartsWith($offer.ToString('D') + ' ') -and
                    [guid]::ParseExact($body.Substring(37), 'D') -notin $offer,[guid]::Empty) 'Missing fresh challenge.'
            }
            if ($Background -and $kind -eq 12) { $ready = [guid]::ParseExact($body.Substring(37), 'D') }
            if ($kind -eq 17) {
                Assert-ClientFixture ([guid]::ParseExact($body.Substring(37), 'D') -ne $ready) 'The broker reused the Ready challenge.'
                if ($CloseBeforeEcho) { break }
            }
            # Repeat Ready instead of answering Detach. Ordinary foreground still repeats the offer.
            $answer = if ($Background -and $kind -ne 7) { $ready } else { $offer }
            $null = $write.Invoke($stream, $answer.ToByteArray(), $token).GetAwaiter().GetResult()
        }
    }
    finally { $stream.Dispose() }
    if ($CloseBeforeEcho) { [IO.File]::WriteAllText($phaseFile + '.closed', $offer.ToString('D')) }
    elseif ($Background) { [IO.File]::WriteAllText($phaseFile + '.refused', $offer.ToString('D')) }
    else { Assert-EmptyReply ($client.StatusWithCleanup($offer)) Denied }
}

function Assert-EmptyReply($Progress, [string]$Phase) {
    Assert-ClientFixture ($Progress.Phase -ceq $Phase -and $null -eq $Progress.CleanupState -and $null -eq $Progress.ReadOutstanding -and
        $Progress.DirectoryReadAttempts -eq 0 -and
        -not $Progress.Settled -and -not $Progress.CancellationRequested -and -not $Progress.ResultAvailable) (
        'The coordinator did not preserve the empty ' + $Phase + ' reply.'
    )
}

function Wait-ClientSignal([string]$Name, [string]$SignalRoot = $phaseFile, [int]$Deadline = 55000) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($SignalRoot + '.' + $Name)) {
        Assert-ClientFixture ($timer.ElapsedMilliseconds -lt $Deadline) ('Missing controller signal ' + $Name + '.')
        Start-Sleep -Milliseconds 10
    }
}

function Wait-IndexedStep($Reader, [string]$Completed, [string]$Expected) {
    # Acknowledging the previous step also promises the next read is armed.
    $next = $Reader.ReadLineAsync()
    Assert-ClientFixture (-not $next.IsCompleted) 'Premature indexed reader signal.'
    [Console]::WriteLine($Completed)
    [Console]::Out.Flush()
    Assert-ClientFixture ($next.Wait(55000) -and $next.Result -ceq $Expected) "Missing indexed reader signal for $Expected."
}

function Assert-ReportRefusal([guid]$Id = $Request, [string]$Subject, [switch]$Busy) {
    $registration = Join-Path $PSScriptRoot 'ADAnalyzer.foreground'
    $priorOutput = [Console]::Out
    $priorError = [Console]::Error
    $display = [IO.StringWriter]::new()
    $diagnostic = [IO.StringWriter]::new()
    try {
        [Console]::SetOut($display)
        [Console]::SetError($diagnostic)
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
        $code = if ($Subject) {
            [ADAnalyzer.Assessment.ForegroundPilot]::ReadSharedObject($registration, 'synthetic', $Id, 'User', $Subject)
        }
        else {
            [ADAnalyzer.Assessment.ForegroundPilot]::ReadSharedReport($registration, 'synthetic', $Id)
        }
        $elapsed.Stop()
        $expected = if ($Busy) { 'Saved report reader busy.' } else { 'Saved report unavailable.' }
        $exitCode = if ($Busy) { 4 } else { 1 }
        Assert-ClientFixture ($code -eq $exitCode -and $display.ToString().Length -eq 0 -and
            $diagnostic.ToString() -ceq ($expected + [Environment]::NewLine)) (
            'Expected exactly one refusal and no disclosed bytes.'
        )
        if ($Busy) { Assert-ClientFixture ($elapsed.ElapsedMilliseconds -lt 3000) 'Reader busy response missed its budget.' }
    }
    finally {
        [Console]::SetOut($priorOutput)
        [Console]::SetError($priorError)
        $display.Dispose()
        $diagnostic.Dispose()
    }
}

function Initialize-OutputFixture {
    Add-Type -TypeDefinition @'
using System;
using System.IO;

public sealed class CoordinatorOutputFixture : StringWriter
{
    public Action<string> BeforeWrite;
    public bool FailAfterSignal;
    public override void WriteLine(string line)
    {
        BeforeWrite(line);
        if (FailAfterSignal) throw new IOException("Synthetic output closed.");
        base.WriteLine(line);
    }
}
'@
}

function Assert-PrivateCancelRefusal([guid]$Id) {
    # The client read and the private grant both expire at five seconds. Observe
    # the broker's actual Cancel reply on the same authenticated protocol with a
    # longer fixture-only read deadline. A client timeout cannot pass this check.
    $pipe = $client.GetType().Assembly.GetType('ADAnalyzer.Assessment.CoordinatorPipe', $true)
    $connect = New-ClientPipeDelegate $pipe 'Connect'
    $write = New-ClientPipeDelegate $pipe 'WriteFrame'
    $decode = New-ClientPipeDelegate ([ADAnalyzer.Assessment.CoordinatorProgress]) 'FromFrame'
    $frame = [byte[]]::new(34)
    $frame[0] = 1
    $frame[1] = 3
    $Id.ToByteArray().CopyTo($frame, 18)
    $stream = $connect.Invoke([Security.Principal.SecurityIdentifier]::new($CoordinatorSid))
    try {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $null = $write.Invoke($stream, $frame, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
        $reply = [byte[]]::new(7)
        $offset = 0
        while ($offset -lt $reply.Length) {
            $read = $stream.ReadAsync($reply, $offset, ($reply.Length - $offset))
            $left = 10000 - $watch.ElapsedMilliseconds
            Assert-ClientFixture ($left -gt 0 -and $read.Wait([int]$left) -and $read.Result -gt 0) (
                'The broker did not answer while private cancellation approval was held.'
            )
            $offset += $read.Result
        }
        Assert-ClientFixture ($watch.ElapsedMilliseconds -lt 10000) 'The private cancellation refusal stalled.'
        Assert-EmptyReply ($decode.Invoke($reply, $false)) Denied
    }
    finally { $stream.Dispose() }
}

function Assert-HeldControl($View, [bool]$Cancelled) {
    $phase = if ($Cancelled) { 'Cancelling' } else { 'Collecting' }
    Assert-ClientFixture ($View.Phase -ceq $phase -and $View.DirectoryReadAttempts -eq 2 -and
        $View.CancellationRequested -eq $Cancelled -and -not $View.Settled -and -not $View.ResultAvailable) (
        'The blocked page lost its exact attempt count, cancellation state or active charge.'
    )
}

$steps = $null
try {
    if ($Role -cin 'JournalMissing', 'JournalReceipt', 'ConflictPeer', 'RestrictedOwner', 'RestrictedCurrent', 'SharedStarter', 'SharedPeer', 'ForegroundPeer', 'HeldOutput', 'OutputPeer', 'ForegroundRecovery', 'BackgroundStale', 'BackgroundLoss', 'BackgroundSlot', 'BackgroundReceipt', 'QuotaPeer', 'ProfileEditor', 'ProfileContender', 'PriorReceipt', 'RefreshedMember') {
        $rawDenied = $false
        try { $null = [IO.Directory]::GetFileSystemEntries([ADAnalyzer.Assessment.ScanCoordinator]::StoragePath) }
        catch { $rawDenied = $_.Exception.GetBaseException() -is [UnauthorizedAccessException] }
        Assert-ClientFixture $rawDenied 'Direct operator approval must leave raw storage private.'
    }
    switch -CaseSensitive ($Role) {
        { $_ -cin 'JournalMissing', 'JournalReceipt' } {
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal start -Deadline 120000
            $state = @{ Id = [guid]::Empty; Calls = 0 }
            $remember = [Action[guid]]({
                param([guid]$Id)
                $state.Calls++
                $state.Id = $Id
            }.GetNewClosure())
            $accepted = $client.StartNew($Route, $remember)
            $id = $state.Id
            Assert-ClientFixture ($id -ne [guid]::Empty -and $state.Calls -eq 1 -and
                $accepted.Phase -cin 'Preparing','Collecting') 'The journal control did not start one scan.'
            [IO.File]::WriteAllText($phaseFile + '.issued', $id.ToString('D'))
            [IO.File]::WriteAllText($phaseFile + '.started', '')
            Wait-ClientSignal fault
            $view = $client.StatusWithCleanup($id)
            $summary = $client.ReadSummary($Route, $id)
            Assert-ClientFixture ($view.Phase -ceq 'Unresolved' -and -not $view.Settled -and
                $view.CleanupState -ceq 'Complete' -and $view.ReadOutstanding -eq $false -and
                $view.ResultAvailable -and -not $view.CancellationRequested -and
                $summary.RequestId -eq $id -and $summary.RouteId -eq $Route -and
                $summary.EvaluationStatus -ceq 'Complete' -and $summary.Decisions -eq 1 -and
                $summary.Findings -eq 1) 'Journal uncertainty lost the successful answer or implied settlement.'
            Assert-EmptyReply ($client.StartNew($Route, $remember)) Unavailable
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
            Wait-ClientSignal recovered
            $now = $client.StatusWithCleanup($id)
            Assert-ClientFixture (-not $now.ResultAvailable -and $null -eq $now.CleanupState -and
                $null -eq $client.ReadSummary($Route, $id)) 'Restart reconstructed a volatile answer.'
            Assert-EmptyReply ($client.Start($Route, $id)) Denied
            if ($Role -ceq 'JournalMissing') {
                Assert-ClientFixture ($now.Phase -ceq 'Unresolved' -and -not $now.Settled -and
                    $null -eq $now.DirectoryReadAttempts) 'Restart inferred a receipt for an unresolved reservation.'
                Assert-EmptyReply ($client.StartNew($Route, $remember)) Busy
            }
            else {
                Assert-ClientFixture ($now.Settled -and $now.Phase -ceq 'Completed' -and
                    $now.DirectoryReadAttempts -eq 0) 'Recovery did not authenticate the prior terminal receipt.'
                # Refuse a fresh offer before confirmation to prove capacity without running another scan.
                $reject = [Action[guid]]({
                    param([guid]$Offer)
                    $state.Offer = $Offer
                    throw 'declined recovery offer'
                }.GetNewClosure())
                $declined = $false
                try { $null = $client.StartNew($Route, $reject) }
                catch { $declined = $_.Exception.ToString().Contains('declined recovery offer') }
                Assert-ClientFixture ($declined -and $state.Offer -notin $id, [guid]::Empty) 'Expected a fresh offer.'
            }
            Assert-ClientFixture ($state.Calls -eq 1) 'A faulted or unresolved operation received another offer.'
        }
        'BackgroundStale' { Test-StaleForegroundAnswer -Background }
        'BackgroundLoss' { Test-StaleForegroundAnswer -Background -CloseBeforeEcho }
        'SharedStarter' {
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal offer
            $state = @{ Id = [guid]::Empty; Calls = 0; Signal = $phaseFile }
            $remember = [Action[guid]]({
                param([guid]$Id)
                $state.Id = $Id
                $state.Calls++
                if ($state.Calls -eq 1) {
                    # Keep the offer connection open across the roster change.
                    [IO.File]::WriteAllText($state.Signal + '.offered', '')
                    $timer = [Diagnostics.Stopwatch]::StartNew()
                    while (-not [IO.File]::Exists($state.Signal + '.confirm')) {
                        if ($timer.ElapsedMilliseconds -ge 3500) { throw 'Missing shared withdrawal.' }
                        [Threading.Thread]::Sleep(5)
                    }
                }
            }.GetNewClosure())
            Assert-EmptyReply ($client.StartNew($Route, $remember)) Denied
            $withdrawn = $state.Id
            Assert-ClientFixture ($state.Calls -eq 1 -and $withdrawn -ne [guid]::Empty) 'No shared offer to withdraw.'
            [IO.File]::WriteAllText($phaseFile + '.withdrawn', '')
            Wait-ClientSignal start
            $initial = $client.StartNew($Route, $remember)
            $id = $state.Id
            Assert-ClientFixture ($state.Calls -eq 2 -and $id -ne $withdrawn -and $id -ne [guid]::Empty -and
                $initial.Phase -cin 'Preparing', 'Collecting') 'Shared start lost its new operation.'
            [IO.File]::WriteAllText($phaseFile + '.issued', $id.ToString('D'))

            # Arm the single release before reporting readiness. EOF must never request cancellation.
            $control = [IO.StreamReader]::new([Console]::OpenStandardInput())
            try {
                $release = $control.ReadLineAsync()
                Assert-ClientFixture (-not $release.IsCompleted) 'Premature shared cancellation signal.'
                [IO.File]::WriteAllText($phaseFile + '.started', '')
                Assert-ClientFixture ($release.Wait(55000) -and $release.Result -ceq 'cancel') (
                    'Missing shared cancellation signal.'
                )
                Assert-EmptyReply ($client.Cancel($id)) Denied
            }
            finally { $control.Dispose() }
            [IO.File]::WriteAllText($phaseFile + '.bounded', '')
            Wait-ClientSignal revoked
            foreach ($target in $id, $withdrawn) {
                Assert-EmptyReply ($client.StatusWithCleanup($target)) Denied
                Assert-EmptyReply ($client.Cancel($target)) Denied
            }
            [IO.File]::WriteAllText($phaseFile + '.refusedControls', '')
            Wait-ClientSignal revokedStart
            Assert-EmptyReply ($client.StartNew($Route, $remember)) Denied
            Assert-ClientFixture ($state.Calls -eq 2) 'Revoked operator received an offer.'
            [IO.File]::WriteAllText($phaseFile + '.refused', '')

            Wait-ClientSignal saturate
            # One lookup is still blocked. Four more fill the bound. The sixth must not enter the reader.
            for ($index = 0; $index -lt 5; $index++) { Assert-EmptyReply ($client.Status($id)) Denied }
            [IO.File]::WriteAllText($phaseFile + '.denied', '')
            Wait-ClientSignal read
            $other = [guid]::ParseExact([IO.File]::ReadAllText($phaseFile + '.other'), 'D')
            $summary = $client.ReadSummary($Route, $other)
            Assert-ClientFixture ($null -ne $summary -and $summary.RequestId -eq $other -and $other -ne $id -and
                $summary.RouteId -eq $Route -and $summary.Findings -eq 1 -and $summary.Decisions -eq 1 -and
                $summary.EvaluationStatus -ceq 'Complete' -and $summary.PopulationCoverage -ceq 'Complete') (
                'The authorized operator lost the peer summary.'
            )
            [IO.File]::WriteAllText($phaseFile + '.readDone', '')
            foreach ($stage in 'Summary', 'Disclose') {
                Wait-ClientSignal $stage
                Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $other)) 'Withdrawn peer accessed a result.'
                [IO.File]::WriteAllText($phaseFile + '.denied' + $stage, '')
            }
        }
        'RefreshedMember' {
            Assert-EmptyReply ($client.StatusWithCleanup($Request)) Denied
            Assert-EmptyReply ($client.Cancel($Request)) Denied
            Assert-EmptyReply ($client.Status($ForeignRequest)) Denied
            Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $Request)) 'Unrelated registration exposed a result.'
            $state = @{ Calls = 0; Id = [guid]::Empty }
            $remember = [Action[guid]]({ param([guid]$Id) $state.Id = $Id; $state.Calls++ }.GetNewClosure())
            $null = $client.StartNew($Route, $remember)
            Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and $state.Id -ne $Request) (
                'The refreshed member did not receive a new operation.'
            )
            [IO.File]::WriteAllText($phaseFile + '.issued', $state.Id.ToString('D'))
            $result = Wait-ClientSettlement $state.Id
            Assert-ClientFixture ($result.Phase -ceq 'Completed') 'The refreshed operation did not complete.'
        }
        'PriorReceipt' {
            function Assert-PriorStatus($view) {
                Assert-ClientFixture ($view.Phase -ceq 'Completed' -and $view.Settled -and
                    $view.DirectoryReadAttempts -eq 0 -and -not $view.CancellationRequested -and
                    -not $view.ResultAvailable -and $null -eq $view.CleanupState -and $null -eq $view.ReadOutstanding) (
                    'The old receipt lost its terminal status or exposed live data.'
                )
            }
            Assert-PriorStatus ($client.Status($Request))
            Assert-PriorStatus ($client.StatusWithCleanup($Request))
            Assert-EmptyReply ($client.Cancel($Request)) Denied
            Assert-EmptyReply ($client.Start($Route, $Request)) Denied
            Assert-EmptyReply ($client.Status($ForeignRequest)) Denied
            Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $Request)) 'A retired edition supplied a summary.'
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            foreach ($stage in 'WrongEdition', 'Status', 'ReceiptStatus', 'Disclose', 'ReceiptDisclose', 'Removed',
                    'LateReceipt', 'RestoredReceipt', 'ReplayReceipt') {
                Wait-ClientSignal $stage
                Assert-EmptyReply ($client.StatusWithCleanup($Request)) Denied
                if ($stage -ceq 'Removed') { Assert-EmptyReply ($client.Status($ForeignRequest)) Denied }
                [IO.File]::WriteAllText($phaseFile + '.done' + $stage, '')
            }
            Wait-ClientSignal FreshReceipt
            Assert-PriorStatus ($client.StatusWithCleanup($Request))
        }
        { $_ -cin 'ProfileEditor', 'ProfileContender' } {
            # Both ordinary accounts select the same transition from the same predecessor.
            if ($Role -ceq 'ProfileEditor') {
                $pipe = $client.GetType().Assembly.GetType('ADAnalyzer.Assessment.CoordinatorPipe', $true)
                $owner = [Security.Principal.SecurityIdentifier]::new($CoordinatorSid)
                $connect = New-ClientPipeDelegate $pipe 'Connect'
                $write = New-ClientPipeDelegate $pipe 'WriteFrame'
                $header = [byte[]]::new(34)
                $header[0] = 5
                $header[1] = 8
                $Route.ToByteArray().CopyTo($header, 2)
                $Request.ToByteArray().CopyTo($header, 18)
                $stream = $connect.Invoke($owner)
                try {
                    # Disconnect before the broker has received a proposed edition.
                    $null = $write.Invoke($stream, $header, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
                }
                finally { $stream.Dispose() }
                $denied = $client.SelectProfileRevision($Route, $Request, $ForeignRequest)
                Assert-ClientFixture ($denied -ceq 'Refused') 'Revocation before edit publication was ignored.'
            }
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            if ($Role -ceq 'ProfileContender') {
                Wait-ClientSignal challenge $phaseFile 90000
                Test-StaleForegroundAnswer
                [IO.File]::WriteAllText($phaseFile + '.refused', '')
            }
            # Four additional cold shell starts and their drains precede the original r7 edit race.
            # Only the fixture's editor watchdog spans them. No command wait or approval budget changes.
            Wait-ClientSignal race $phaseFile (240000 + 4 * (60000 + 10000 + 10000 + 2000 + 2000 + 5000))
            $outcome = $client.SelectProfileRevision($Route, $Request, $ForeignRequest)
            Assert-ClientFixture ($outcome -cin 'Selected','Refused') 'The profile race was unresolved.'
            [IO.File]::WriteAllText($phaseFile + '.outcome', $outcome)
            [IO.File]::WriteAllText($phaseFile + '.done', '')
            if ($Role -ceq 'ProfileEditor') {
                Wait-ClientSignal restore
                $restored = [guid]::ParseExact([IO.File]::ReadAllText($phaseFile + '.revision'), 'D')
                $ForeignRequest.ToByteArray().CopyTo($header, 18)
                $stream = $connect.Invoke($owner)
                try {
                    $null = $write.Invoke($stream, $header, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
                    $null = $write.Invoke($stream, $restored.ToByteArray(), [Threading.CancellationToken]::None).GetAwaiter().GetResult()
                    # Keep the pipe open through publication, then lose the response without reading it.
                    Wait-ClientSignal published
                }
                finally { $stream.Dispose() }
            }
        }
        'ForegroundRecovery' {
            # A separate process gets only the retained offer, never a new Start.
            $view = $client.StatusWithCleanup($Request)
            if ($view.Phase -cne 'Denied') {
                [Console]::Error.WriteLine(('Recovery phase {0}, settled {1}, result available {2}.' -f
                    $view.Phase, $view.Settled, $view.ResultAvailable))
            }
            Assert-EmptyReply $view Denied
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
        }
        'HeldOutput' {
            # Stop in the packaged client's actual write, not in a relay copying a buffered pipe.
            Initialize-OutputFixture
            $sink = [CoordinatorOutputFixture]::new()
            $sink.BeforeWrite = [Action[string]]{
                param([string]$Line)
                if ($Line.StartsWith('ScanId=', [StringComparison]::Ordinal)) {
                    [IO.File]::WriteAllText($phaseFile + '.id', $Line.Substring(7))
                }
                if ($Line -ceq 'Status=Collecting') {
                    [IO.File]::WriteAllText($phaseFile + '.holding', '')
                    Wait-ClientSignal drain
                    [IO.File]::WriteAllText($phaseFile + '.released', '')
                }
                if ($Line -ceq 'Status=Cancelling') {
                    [IO.File]::WriteAllText($phaseFile + '.cancelling', '')
                }
            }
            $prior = [Console]::Out
            try {
                [Console]::SetOut($sink)
                $code = [ADAnalyzer.Assessment.ForegroundPilot]::RunShared(
                    (Join-Path $PSScriptRoot 'ADAnalyzer.foreground'), 'synthetic', '0', $false, $null)
            }
            finally {
                [Console]::SetOut($prior)
                $sink.Dispose()
            }
            $confirmed = [IO.File]::ReadAllText($phaseFile + '.id')
            $lines = @($sink.ToString() -split '\r?\n' | Where-Object { $_ -and $_ -cnotmatch '^Status=[A-Za-z]+$' })
            Assert-ClientFixture ($code -eq 5 -and $lines.Count -eq 3 -and
                $lines[0] -ceq ('RecoveryId=' + $confirmed) -and $lines[1] -ceq ('ScanId=' + $confirmed) -and
                $lines[2] -ceq 'Cancelled. No decisions issued. All selected families remain unassessed.') (
                'A blocked output consumer lost the exact confirmation or the cancelled outcome.'
            )
        }
        { $_ -cin 'ForegroundPeer', 'OutputPeer' } {
            if ($Role -ceq 'OutputPeer') {
                [IO.File]::WriteAllText($phaseFile + '.ready', '')
                Wait-ClientSignal inspect
                $Request = [guid]::ParseExact([IO.File]::ReadAllText($phaseFile + '.other'), 'D')
            }
            $view = $client.StatusWithCleanup($Request)
            Assert-ClientFixture ($view.Phase -ceq 'Collecting' -and $view.ReadOutstanding -and
                -not $view.CancellationRequested -and -not $view.Settled) 'Revocation cancelled or lost the shared scan.'
            $cancelled = $client.Cancel($Request)
            Assert-ClientFixture ($cancelled.Phase -ceq 'Cancelling' -and $cancelled.CancellationRequested -and
                -not $cancelled.Settled -and -not $cancelled.ResultAvailable) 'The authorized peer lost cancellation.'
            [IO.File]::WriteAllText($phaseFile + '.cancelled', '')
            Wait-ClientSignal settle
            $terminal = Wait-ClientSettlement $Request
            Assert-ClientFixture ($terminal.Phase -ceq 'Cancelled' -and -not $terminal.ResultAvailable -and
                $null -eq $client.ReadSummary($Route, $Request)) 'Peer saw a result for cancelled foreground work.'
        }
        'IndexedOwner' {
            Initialize-OutputFixture
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal expiry
            Assert-ReportRefusal -Subject u1
            [IO.File]::WriteAllText($phaseFile + '.expired', '')
            foreach ($stage in 'revoke','disconnect') {
                Wait-ClientSignal $stage
                $output = [CoordinatorOutputFixture]::new()
                $errorText = [IO.StringWriter]::new()
                $output.FailAfterSignal = $stage -ceq 'disconnect'
                $output.BeforeWrite = [Action[string]]{
                    param([string]$Line)
                    if ($Line.StartsWith("Catalog Version=1 Route=$Route Request=$Request ", [StringComparison]::Ordinal)) {
                        # The first row was delivered, but the real client has not written its ACK yet.
                        [IO.File]::WriteAllText($phaseFile + ".$stage-held", '')
                        Wait-ClientSignal "$stage-release" -Deadline 4000
                        [IO.File]::WriteAllText($phaseFile + ".$stage-released", '')
                    }
                }
                $priorOutput = [Console]::Out
                $priorError = [Console]::Error
                try {
                    [Console]::SetOut($output)
                    [Console]::SetError($errorText)
                    $code = [ADAnalyzer.Assessment.ForegroundPilot]::ReadSharedObject(
                        (Join-Path $PSScriptRoot 'ADAnalyzer.foreground'), 'synthetic', $Request, 'User', 'u1')
                }
                finally {
                    [Console]::SetOut($priorOutput)
                    [Console]::SetError($priorError)
                    $output.Dispose()
                    $errorText.Dispose()
                }
                $lines = @($output.ToString() -split '\r?\n' | Where-Object { $_ })
                Assert-ClientFixture ($code -eq 1 -and $lines.Count -eq [int]($stage -ceq 'revoke') -and
                    $errorText.ToString() -ceq ('Saved report interrupted.' + [Environment]::NewLine) -and
                    [IO.File]::Exists($phaseFile + ".$stage-released")) 'Refusal or pipe loss disclosed another row.'
                [IO.File]::WriteAllText($phaseFile + ".$stage-closed", '')
            }
        }
        'IndexedContender' {
            $steps = [IO.StreamReader]::new([Console]::OpenStandardInput())
            $completed = 'ready'
            foreach ($stage in 'object','wrongCase','absent','denied','delayed','stillHeld','start','validation','revoke','disconnect') {
                Wait-IndexedStep $steps $completed $stage
                switch ($stage) {
                    'object' { Assert-ReportRefusal -Busy -Subject u1 }
                    'wrongCase' { Assert-ReportRefusal -Busy -Subject U1 }
                    'absent' { Assert-ReportRefusal -Busy -Id $ForeignRequest }
                    'start' {
                        $state = @{ Id = [guid]::Empty; Calls = 0 }
                        $remember = [Action[guid]]({ param([guid]$Id) $state.Id = $Id; $state.Calls++ }.GetNewClosure())
                        $view = $client.StartNew($Route, $remember)
                        Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -notin [guid]::Empty,$Request -and
                            $view.Phase -cin 'Preparing','Collecting') 'The concurrent control scan was not admitted once.'
                        [IO.File]::WriteAllText($phaseFile + '.issued', $state.Id.ToString('D'))
                    }
                    { $_ -cin 'validation','revoke','disconnect' } {
                        $elapsed = [Diagnostics.Stopwatch]::StartNew()
                        Assert-ReportRefusal -Busy
                        if ($stage -ceq 'revoke') {
                            # A is holding the first report row without an ACK. Read the earlier
                            # settled request through the real broker under the same control budget.
                            $prior = $client.StatusWithCleanup($Request)
                            $summary = $client.ReadSummary($Route, $Request)
                            Assert-ClientFixture ($prior.Phase -ceq 'Completed' -and $prior.Settled -and
                                $prior.ResultAvailable -and -not $prior.CancellationRequested -and
                                $summary.RequestId -eq $Request -and $summary.RouteId -eq $Route -and
                                $summary.EvaluationStatus -ceq 'Limited' -and $summary.PopulationCoverage -ceq 'Limited' -and
                                $summary.Decisions -eq 10240 -and $summary.Findings -eq 40 -and $summary.Unknown -eq 40 -and
                                $summary.Diagnostics -eq 0 -and $summary.ActiveExceptions -eq 1 -and
                                $summary.BlockedChecks -eq 0 -and $summary.DimensionGaps -eq 0) (
                                'History lost the indexed assessment or returned the concurrent scan.'
                            )
                        }
                        $view = $client.StatusWithCleanup($state.Id)
                        $phase = if ($stage -ceq 'validation') { 'Collecting' } else { 'Cancelling' }
                        $cancel = $client.Cancel($state.Id)
                        Assert-ClientFixture ($view.Phase -ceq $phase -and $view.ReadOutstanding -and
                            -not $view.Settled -and $cancel.Phase -ceq 'Cancelling' -and
                            $cancel.CancellationRequested -and -not $cancel.Settled -and
                            $elapsed.ElapsedMilliseconds -lt 3000) 'Status or cancellation lost the held scan.'
                    }
                    default { Assert-ReportRefusal -Subject u1 }
                }
                $completed = $stage
            }
            Wait-IndexedStep $steps $completed settle
            $terminal = Wait-ClientSettlement $state.Id
            Assert-ClientFixture ($terminal.Phase -ceq 'Cancelled' -and $terminal.CancellationRequested -and
                -not $terminal.ResultAvailable -and $null -eq $client.ReadSummary($Route, $state.Id)) (
                'The cancelled control scan did not settle.'
            )
        }
        'IndexedStore' {
            # The parent verified this publication. Neither operator may read past the broker.
            $root = [IO.Path]::Combine([IO.Path]::GetDirectoryName($PSScriptRoot), 'limited-indexed')
            $name = 'report-' + $ForeignRequest.ToString('N') + '-' + $Request.ToString('N') + '.catalog'
            $listDenied = $fileDenied = $false
            try { $null = [IO.Directory]::GetFileSystemEntries($root) }
            catch { $listDenied = $_.Exception.GetBaseException() -is [UnauthorizedAccessException] }
            try { [IO.File]::OpenRead([IO.Path]::Combine($root, $name)).Dispose() }
            catch { $fileDenied = $_.Exception.GetBaseException() -is [UnauthorizedAccessException] }
            Assert-ClientFixture ($listDenied -and $fileDenied) 'Expected private report directory and indexed file.'
        }
        { $_ -cin 'RevokedReport','RevokedObject' } {
            if ($Role -ceq 'RevokedObject') { Assert-ReportRefusal -Subject u1 }
            else { Assert-ReportRefusal }
        }
        { $_ -cin 'QuotaPeer','BackgroundReceipt' } {
            $view = $client.StatusWithCleanup($Request)
            $summary = $client.ReadSummary($Route, $Request)
            Assert-ClientFixture ($view.Phase -ceq 'Completed' -and $view.Settled -and $view.ResultAvailable -and
                -not $view.CancellationRequested -and $view.DirectoryReadAttempts -eq 0 -and
                $null -ne $summary -and $summary.RequestId -eq $Request -and $summary.RouteId -eq $Route -and
                $summary.EvaluationStatus -ceq 'Complete' -and $summary.PopulationCoverage -ceq 'Complete' -and
                $summary.Decisions -eq 2 -and $summary.Findings -eq 1 -and $summary.Unknown -eq 0 -and
                $summary.Diagnostics -eq 0 -and $summary.ActiveExceptions -eq 0 -and
                $summary.BlockedChecks -eq 0 -and $summary.DimensionGaps -eq 0) (
                'The peer lost the completed business result while the report was unavailable.'
            )
            # Only the broker can reconcile Save. Unavailability alone proves no cause.
            Assert-ReportRefusal
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
            if ($Role -ceq 'BackgroundReceipt') {
                # Revocation after the successful status must cover the recovered report and a missing request alike.
                foreach ($stage in 'revoked','missing') {
                    Wait-ClientSignal $stage
                    $probe = if ($stage -ceq 'revoked') { $Request } else { $ForeignRequest }
                    Assert-EmptyReply ($client.StatusWithCleanup($probe)) Denied
                    Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $probe)) 'Revocation leaked a summary.'
                    Assert-ReportRefusal -Id $probe
                    [IO.File]::WriteAllText($phaseFile + '.done' + $stage, '')
                }
            }
        }
        'BackgroundSlot' {
            # Load before either barrier. Use the same ordinary account, listener and approved profile throughout.
            $registration = Join-Path $PSScriptRoot 'ADAnalyzer.foreground'
            $refuseOffer = [Action[guid]]{ throw 'The charged slot issued another request ID.' }
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            foreach ($stage in 'page', 'commit') {
                # Each signal follows one cold launch. The controller times the requests independently.
                Wait-ClientSignal $stage -Deadline 145000
                if ($stage -ceq 'page') {
                    $id = [guid]::ParseExact([IO.File]::ReadAllText($phaseFile + '.active'), 'D')
                    $view = $client.StatusWithCleanup($id)
                    Assert-ClientFixture ($view.Phase -ceq 'Collecting' -and $view.ReadOutstanding -and
                        -not $view.Settled -and -not $view.CancellationRequested -and -not $view.ResultAvailable) (
                        'The detached page was no longer charged.'
                    )
                }
                else {
                    $view = $client.StatusWithCleanup($id)
                    $late = $client.Cancel($id)
                    foreach ($answer in $view, $late) {
                        Assert-ClientFixture ($answer.Phase -ceq 'Unresolved' -and $answer.ResultAvailable -and
                            -not $answer.Settled -and -not $answer.CancellationRequested) (
                            'A late cancellation lost the issued answer or claimed journal settlement.'
                        )
                    }
                    Assert-ClientFixture ($view.CleanupState -ceq 'Complete' -and $view.ReadOutstanding -eq $false) (
                        'The journal barrier did not follow worker cleanup.'
                    )
                }
                Assert-EmptyReply ($client.StartNew($Route, $refuseOffer)) Busy

                # The full packaged foreground owner runs here. The fresh -File launch is a separate control.
                $priorOutput = [Console]::Out
                $text = [IO.StringWriter]::new()
                try {
                    [Console]::SetOut($text)
                    $code = [ADAnalyzer.Assessment.ForegroundPilot]::RunShared($registration, 'synthetic', '0', $false, 'Review')
                    Assert-ClientFixture ($code -eq 4 -and $text.ToString() -ceq ('Busy' + [Environment]::NewLine)) (
                        'A foreground contender received an offer or an unexpected answer.'
                    )
                }
                finally {
                    [Console]::SetOut($priorOutput)
                    $text.Dispose()
                }
                [IO.File]::WriteAllText($phaseFile + '.' + $stage + 'Checked', '')
            }
            Wait-ClientSignal settle
            $terminal = Wait-ClientSettlement $id
            $summary = $client.ReadSummary($Route, $id)
            Assert-ClientFixture ($terminal.Phase -ceq 'Completed' -and $terminal.ResultAvailable -and
                -not $terminal.CancellationRequested -and $summary.RequestId -eq $id -and $summary.RouteId -eq $Route) (
                'The peer lost the original completed scan.'
            )
        }
        'ConflictPeer' {
            $prior = $client.StatusWithCleanup($ForeignRequest)
            Assert-ClientFixture ($prior.Settled -and $prior.Phase -ceq 'Cancelled' -and
                -not $prior.ResultAvailable -and $null -eq $client.ReadSummary($Route, $ForeignRequest)) (
                'A cancelled prefix supplied a terminal result.'
            )
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal issued
            $view = $client.Cancel($Request)
            Assert-ClientFixture ($view.Phase -ceq 'Unresolved' -and -not $view.Settled -and
                -not $view.CancellationRequested -and $view.ResultAvailable) (
                'A late cancellation changed the issued result or claimed durable settlement.'
            )
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
            Wait-ClientSignal settle
            $terminal = Wait-ClientSettlement $Request
            $summary = $client.ReadSummary($Route, $Request)
            Assert-ClientFixture ($terminal.Phase -ceq 'Completed' -and $terminal.ResultAvailable -and
                -not $terminal.CancellationRequested -and $null -ne $summary -and $summary.RequestId -eq $Request -and
                $summary.RouteId -eq $Route -and $summary.PopulationCoverage -ceq 'Limited' -and
                $summary.EvaluationStatus -ceq 'Limited' -and $summary.Decisions -eq 2 -and
                $summary.Findings -eq 1 -and $summary.Unknown -eq 1) 'The issued conflict was lost at settlement.'
        }
        'SharedPeer' {
            # Prepare the callback before the controller times the four pipe operations.
            $state = @{ Id = [guid]::Empty; Calls = 0 }
            $remember = [Action[guid]]({
                param([guid]$Id)
                $state.Id = $Id
                $state.Calls++
            }.GetNewClosure())
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal pressure
            # Three real timeouts must retain all profile slots. Continue past the total reader bound.
            for ($i = 0; $i -lt 6; $i++) { Assert-EmptyReply ($client.StartNew($Route, $remember)) Denied }
            Assert-ClientFixture ($state.Calls -eq 0) 'Unconfirmed start received an offer.'
            [IO.File]::WriteAllText($phaseFile + '.pressured', '')
            Wait-ClientSignal inspect
            $id = [guid]::ParseExact([IO.File]::ReadAllText($phaseFile + '.other'), 'D')
            $view = $client.StatusWithCleanup($id)
            Assert-ClientFixture ($view.Phase -ceq 'Collecting' -and $view.ReadOutstanding -and
                -not $view.CancellationRequested -and -not $view.Settled) 'Peer lost the exact active request.'
            [IO.File]::WriteAllText($phaseFile + '.observed', '')
            Wait-ClientSignal cancel
            Assert-ClientFixture ($client.Status($id).Phase -ceq 'Collecting') 'A revoked client cancelled the worker.'
            $cancelled = $client.Cancel($id)
            Assert-ClientFixture ($cancelled.Phase -ceq 'Cancelling' -and $cancelled.CancellationRequested -and
                -not $cancelled.Settled -and -not $cancelled.ResultAvailable) 'The authorized peer lost cancellation.'
            $detail = $client.StatusWithCleanup($id)
            Assert-ClientFixture ($detail.Phase -ceq 'Cancelling' -and $detail.CancellationRequested -and
                $detail.ReadOutstanding -and -not $detail.Settled) 'The peer lost the outstanding page after cancellation.'
            [IO.File]::WriteAllText($phaseFile + '.controls', '')
            Wait-ClientSignal busy
            Assert-EmptyReply ($client.StartNew($Route, $remember)) Busy
            Assert-ClientFixture ($state.Calls -eq 0) 'A held page lost its charge.'
            [IO.File]::WriteAllText($phaseFile + '.cancelled', '')
            Wait-ClientSignal settle
            $terminal = Wait-ClientSettlement $id
            Assert-ClientFixture ($terminal.Phase -ceq 'Cancelled' -and -not $terminal.ResultAvailable) (
                'The peer did not observe cancelled settlement.'
            )
            $initial = $client.StartNew($Route, $remember)
            Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and $state.Id -ne $id -and
                $initial.Phase -cin 'Preparing','Collecting','Evaluating','Settling','Unresolved','Completed') (
                'The other operator could not start after settlement.'
            )
            $success = Wait-ClientSettlement $state.Id
            Assert-ClientFixture ($success.Phase -ceq 'Completed' -and $success.ResultAvailable) 'Missing second result.'
            [IO.File]::WriteAllText($phaseFile + '.issued', $state.Id.ToString('D'))
        }
        { $_ -cin 'CatalogHeld', 'CatalogSuccess' } {
            $state = @{ Id = [guid]::Empty; Calls = 0 }
            $remember = [Action[guid]]({
                param([guid]$Id)
                $state.Id = $Id
                $state.Calls++
            }.GetNewClosure())
            if ($Role -ceq 'CatalogHeld') {
                Assert-EmptyReply ($client.StartNew($Route, $remember)) Denied
                Assert-ClientFixture ($state.Calls -eq 1) 'Expected withdrawal on the confirmed offer.'
                [IO.File]::WriteAllText($phaseFile + '.withdrawn', '')
                Wait-ClientSignal rejectDispatch
                $state.Calls = 0
                $unconfirmed = $state.Id
                $initial = $client.StartNew($Route, $remember)
                Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and $state.Id -ne $unconfirmed -and
                    $initial.Phase -cin 'Preparing','Settling','Unresolved','Failed') 'Missing admitted catalog request.'
                $failed = Wait-ClientSettlement $state.Id
                Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $state.Id)) 'A failed dispatch exposed an answer.'
                Assert-ClientFixture ($failed.Phase -ceq 'Failed' -and $failed.DirectoryReadAttempts -eq 0 -and
                    -not $failed.CancellationRequested -and -not $failed.ResultAvailable) 'Wrong late catalog refusal.'
                [IO.File]::WriteAllText($phaseFile + '.failed', $state.Id.ToString('D'))
                [IO.File]::WriteAllText($phaseFile + '.failedDispatch', '')
                Wait-ClientSignal start
                $state.Calls = 0
            }
            $initial = $client.StartNew($Route, $remember)
            $id = $state.Id
            Assert-ClientFixture ($state.Calls -eq 1 -and $id -ne [guid]::Empty -and
                $initial.Phase -cin 'Preparing','Collecting') 'Catalog admission did not issue exactly one request.'
            [IO.File]::WriteAllText($phaseFile + '.issued', $id.ToString('D'))
            [IO.File]::WriteAllText($phaseFile + '.started', '')
            Wait-ClientSignal held
            $detail = $client.StatusWithCleanup($id)
            Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $id)) 'An unfinished page supplied a summary.'
            Assert-ClientFixture ($detail.Phase -ceq 'Collecting' -and $detail.ReadOutstanding -and
                $detail.DirectoryReadAttempts -eq 0 -and -not $detail.Settled -and -not $detail.ResultAvailable) (
                'Catalog callbacks were hidden or charged as raw directory reads.'
            )
            if ($Role -ceq 'CatalogHeld') {
                $cancelled = $client.Cancel($id)
                Assert-ClientFixture ($cancelled.Phase -ceq 'Cancelling' -and $cancelled.CancellationRequested -and
                    -not $cancelled.Settled) 'The held catalog worker reported false settlement.'
                $detail = $client.StatusWithCleanup($id)
                Assert-ClientFixture ($detail.Phase -ceq 'Cancelling' -and $detail.CancellationRequested -and
                    $detail.ReadOutstanding -and $detail.CleanupState -ceq 'NotStarted' -and
                    $detail.DirectoryReadAttempts -eq 0 -and -not $detail.Settled -and -not $detail.ResultAvailable) (
                    'Cancellation lost the outstanding catalog page before release.'
                )
                Assert-EmptyReply ($client.StartNew($Route, $remember)) Busy
                [IO.File]::WriteAllText($phaseFile + '.cancelled', '')
                Wait-ClientSignal notifying
                $detail = $client.StatusWithCleanup($id)
                Assert-ClientFixture ($detail.Phase -ceq 'Cancelling' -and $detail.CleanupState -ceq 'Running' -and
                    $detail.ReadOutstanding -eq $false -and -not $detail.Settled) 'Notification lost its charge.'
                Assert-EmptyReply ($client.StartNew($Route, $remember)) Busy
                Assert-ClientFixture ($state.Calls -eq 1) 'A busy request issued an ID.'
            }
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
            if ($Role -ceq 'CatalogSuccess') {
                Wait-ClientSignal pending
                Assert-EmptyReply ($client.StartNew($Route, $remember)) Busy
                Assert-ClientFixture ($state.Calls -eq 1) 'A second request was admitted during report capture.'
                [IO.File]::WriteAllText($phaseFile + '.busyCapture', '')
                $wait = [Diagnostics.Stopwatch]::StartNew()
                do {
                    $early = $client.ReadSummary($Route, $id)
                    if ($null -ne $early) { break }
                    Assert-ClientFixture ($wait.ElapsedMilliseconds -lt 3500) 'No answer while storage was held.'
                    [Threading.Thread]::Sleep(10)
                } while ($true)
                $pending = $client.StatusWithCleanup($id)
                Assert-ClientFixture ($pending.Phase -ceq 'Unresolved' -and -not $pending.Settled -and
                    $pending.ResultAvailable -and $early.RequestId -eq $id -and $early.Findings -eq 1) (
                    'The issued answer was lost or mistaken for durable settlement.'
                )
                [IO.File]::WriteAllText($phaseFile + '.captured', '')
            }

            Wait-ClientSignal settle
            $terminal = Wait-ClientSettlement $id
            $success = $Role -ceq 'CatalogSuccess'
            if (-not $success) {
                Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $id)) 'Pre-result cancellation exposed an answer.'
            }
            $expectedPhase = if ($success) { 'Completed' } else { 'Cancelled' }
            Assert-ClientFixture ($terminal.Phase -ceq $expectedPhase -and $terminal.DirectoryReadAttempts -eq 0 -and
                $terminal.ResultAvailable -eq $success -and $terminal.CancellationRequested -ne $success) (
                'The managed receipt disagreed with the real terminal state.'
            )
        }
        'CatalogSummary' {
            $state = @{ Id = [guid]::Empty; Calls = 0 }
            $remember = [Action[guid]]({
                param([guid]$Id)
                $state.Id = $Id
                $state.Calls++
            }.GetNewClosure())
            # Existing approved route, changed synthetic page. Only this explicit new Start may read again.
            $initial = $client.StartNew($Route, $remember)
            Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and $state.Id -ne $Request -and
                $initial.Phase -cin 'Preparing','Collecting','Evaluating','Settling','Unresolved','Completed') 'Missing second admission.'
            $terminal = Wait-ClientSettlement $state.Id
            Assert-ClientFixture ($terminal.Phase -ceq 'Completed' -and $terminal.ResultAvailable) 'Missing second result.'
            [IO.File]::WriteAllText($phaseFile + '.laterId', $state.Id.ToString('D'))
            [IO.File]::WriteAllText($phaseFile + '.replaced', '')
            foreach ($stage in 'Summary','Disclose') {
                Wait-ClientSignal $stage
                Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $Request)) 'Revoked approval disclosed a count.'
                [IO.File]::WriteAllText($phaseFile + '.denied' + $stage, '')
            }
            Wait-ClientSignal restored
            $prior = $client.ReadSummary($Route, $Request)
            $current = $client.ReadSummary($Route, $state.Id)
            Assert-ClientFixture ($null -ne $prior -and $null -ne $current -and $prior.RequestId -eq $Request -and
                $current.RequestId -eq $state.Id -and $prior.Findings -eq 1 -and $current.Findings -eq 0 -and
                $prior.PopulationCoverage -ceq 'Complete' -and $current.PopulationCoverage -ceq 'Limited' -and
                $null -eq $client.ReadSummary($Route, $ForeignRequest) -and
                $null -eq $client.ReadSummary([guid]::NewGuid(), $Request)) 'A different operation supplied a summary.'
            foreach ($answer in $prior, $current) {
                Assert-ClientFixture ($answer.RouteId -eq $Route -and $answer.EvaluationStatus -ceq 'Complete' -and
                    $answer.Decisions -eq 1 -and $answer.Unknown -eq 0 -and $answer.Diagnostics -eq 0 -and
                    $answer.BlockedChecks -eq 0 -and
                    $answer.DimensionGaps -eq 0 -and $answer.ActiveExceptions -eq 0) 'Incorrect issued counts or coverage.'
            }
            [IO.File]::WriteAllText($phaseFile + '.read', '')
        }
        'CatalogSummaryPeer' {
            Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $Request)) 'Another operator obtained a summary.'
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal go
            Assert-EmptyReply ($client.Status($Request)) Denied
        }

        'CatalogRetained' {
            Assert-ClientFixture ($null -eq $client.ReadSummary($Route, $Request)) 'Restart revived a volatile summary.'
            $status = $client.StatusWithCleanup($Request)
            Assert-ClientFixture ($status.Phase -ceq 'Completed' -and $status.DirectoryReadAttempts -eq 0 -and
                $status.Settled -and -not $status.ResultAvailable) 'A retained receipt invented a live result.'
            # Reuse this warm authenticated client only after the original receipt checks finish.
            [IO.File]::WriteAllText($phaseFile + '.retained', '')
            $state = @{ Id = [guid]::Empty; Calls = 0 }
            $remember = [Action[guid]]({ param([guid]$Id) $state.Id = $Id; $state.Calls++ }.GetNewClosure())
            foreach ($phase in 'recordComplete','recordGaps','recordCancelled') {
                Wait-ClientSignal $phase
                $prior = $state.Id
                $state.Calls = 0
                $null = $client.StartNew($ForeignRequest, $remember)
                Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -notin @([guid]::Empty, $prior, $Request)) (
                    'The recording client did not receive one new request.'
                )
                [IO.File]::WriteAllText($phaseFile + '.' + $phase + 'Id', $state.Id.ToString('D'))
                $cancel = $phase -ceq 'recordCancelled'
                if ($cancel) {
                    Wait-ClientSignal cancelRecording
                    $detail = $client.Cancel($state.Id)
                    Assert-ClientFixture ($detail.CancellationRequested -and -not $detail.Settled) (
                        'Cancellation settled before the held page returned.'
                    )
                    [IO.File]::WriteAllText($phaseFile + '.cancellationSeen', '')
                }
                $terminal = Wait-ClientSettlement $state.Id
                $expected = if ($cancel) { 'Cancelled' } else { 'Completed' }
                Assert-ClientFixture ($terminal.Phase -ceq $expected -and $terminal.ResultAvailable -ne $cancel -and
                    $terminal.CancellationRequested -eq $cancel) 'Missing final recording settlement.'
                [IO.File]::WriteAllText($phaseFile + '.' + $phase + 'Done', '')
            }
        }
        'RestrictedOwner' {
            $state = @{
                Id = [guid]::Empty
                Calls = 0
                Hold = $false
                Entered = $phaseFile + '.recording'
                Continue = $phaseFile + '.withdrawn'
            }
            $remember = [Action[guid]]({
                param([guid]$Id)
                $state.Id = $Id
                $state.Calls++
                if ($state.Hold) {
                    # The parent withdraws membership before this same pipe can confirm the ID.
                    [IO.File]::WriteAllText($state.Entered, '')
                    $timer = [Diagnostics.Stopwatch]::StartNew()
                    while (-not [IO.File]::Exists($state.Continue)) {
                        if ($timer.ElapsedMilliseconds -ge 3500) { throw 'No withdrawal while holding the offer.' }
                        [Threading.Thread]::Sleep(5)
                    }
                }
            }.GetNewClosure())
            Assert-EmptyReply ($client.Start($Route, $Request)) Denied
            Assert-EmptyReply ($client.Status($Request)) Denied
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            foreach ($stage in 'Offer', 'DiscloseOffer', 'Confirm', 'Admit') {
                Wait-ClientSignal $stage
                $state.Calls = 0
                $state.Id = [guid]::Empty
                $state.Hold = $stage -ceq 'Confirm'
                Assert-EmptyReply ($client.StartNew($Route, $remember)) Denied
                $offered = $stage -cin 'Confirm', 'Admit'
                Assert-ClientFixture ($state.Calls -eq [int]$offered -and ($state.Id -ne [guid]::Empty) -eq $offered) (
                    'An invalid authority disclosed an ID or missed its expected confirmation.'
                )
                [IO.File]::WriteAllText($phaseFile + '.' + $stage + 'Done', '')
            }
            Wait-ClientSignal rejectDispatch
            $state.Calls = 0
            $initial = $client.StartNew($Route, $remember)
            Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and
                $initial.Phase -cin 'Preparing','Settling','Unresolved','Failed') 'Missing admitted request before dispatch.'
            $failed = Wait-ClientSettlement $state.Id
            Assert-ClientFixture ($failed.Phase -ceq 'Failed' -and $failed.DirectoryReadAttempts -eq 0 -and
                -not $failed.ResultAvailable -and -not $failed.CancellationRequested) 'Unapproved worker made a read.'
            [IO.File]::WriteAllText($phaseFile + '.failed', $state.Id.ToString('D'))
            [IO.File]::WriteAllText($phaseFile + '.failedDispatch', '')
            Wait-ClientSignal start
            $state.Calls = 0
            $progress = $client.StartNew($Route, $remember)
            Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and
                $progress.Phase -cin 'Preparing','Collecting') 'The verified direct operator did not start.'
            $id = $state.Id
            [IO.File]::WriteAllText($phaseFile + '.issued', $id.ToString('D'))
            [IO.File]::WriteAllText($phaseFile + '.started', '')
            Wait-ClientSignal held
            Assert-HeldControl ($client.Status($id)) $false
            [IO.File]::WriteAllText($phaseFile + '.qualified', '')
            foreach ($mode in 'Replay','OtherGroup','OtherRoute','OtherRevision','OtherIntent','Stale','Future',
                'Indirect','Partial','Malformed','Missing','Unavailable','RemoveAtDisclose') {
                Wait-ClientSignal $mode
                Assert-EmptyReply ($client.StatusWithCleanup($id)) Denied
                [IO.File]::WriteAllText($phaseFile + '.' + $mode + 'Done', '')
            }
            Wait-ClientSignal revoked
            Assert-EmptyReply ($client.Status($id)) Denied
            Assert-EmptyReply ($client.Cancel($id)) Denied
            [IO.File]::WriteAllText($phaseFile + '.refused', '')
            Wait-ClientSignal lateCancel
            Assert-PrivateCancelRefusal $id
            Assert-HeldControl ($client.StatusWithCleanup($id)) $false
            [IO.File]::WriteAllText($phaseFile + '.lateDenied', '')
            # A separate operator request uses the unmodified public client. Its
            # read deadline can win the race with the broker's empty denial.
            Wait-ClientSignal publicHeld
            try { Assert-EmptyReply ($client.Cancel($id)) Denied }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -isnot [OperationCanceledException] -or $cause.StackTrace -notmatch 'ReadFrame') { throw }
            }
            Assert-HeldControl ($client.StatusWithCleanup($id)) $false
            [IO.File]::WriteAllText($phaseFile + '.publicReconciled', '')
            Wait-ClientSignal restored
            Assert-HeldControl ($client.StatusWithCleanup($id)) $false
            Assert-HeldControl ($client.Cancel($id)) $true
            [IO.File]::WriteAllText($phaseFile + '.cancelled', '')
            Wait-ClientSignal withholdDisclosure
            Assert-EmptyReply ($client.Cancel($id)) Denied
            [IO.File]::WriteAllText($phaseFile + '.withheld', '')
            Wait-ClientSignal reconfirm
            Assert-HeldControl ($client.StatusWithCleanup($id)) $true
            [IO.File]::WriteAllText($phaseFile + '.confirmedCancel', '')
            Wait-ClientSignal settled
            $terminal = Wait-ClientSettlement $id
            Assert-ClientFixture ($terminal.Phase -ceq 'Cancelled' -and $terminal.Settled -and
                $terminal.DirectoryReadAttempts -eq 2 -and $terminal.CancellationRequested -and
                -not $terminal.ResultAvailable) 'The exact cancelled receipt was lost.'
            [IO.File]::WriteAllText($phaseFile + '.verified', '')
            Wait-ClientSignal retired
            Assert-EmptyReply ($client.StatusWithCleanup($id)) Denied
        }
        'RestrictedPeer' {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            try {
                $step = 'Status'
                $statusReply = $client.Status($Request)
                $step = 'StatusWithCleanup'
                $cleanupReply = $client.StatusWithCleanup($Request)
                $step = 'Cancel'
                $cancelReply = $client.Cancel($Request)
                $step = 'denial assertions'
                foreach ($result in $statusReply, $cleanupReply, $cancelReply) { Assert-EmptyReply $result Denied }
                $step = 'Start'
                Assert-EmptyReply ($client.Start($Route, $ForeignRequest)) Denied
                $step = 'StartNew'
                $record = [Action[guid]]{ param([guid]$Id) throw 'The peer received an offer on a different route.' }
                Assert-EmptyReply ($client.StartNew($Route, $record)) Denied
            }
            catch {
                $cause = $_.Exception.GetBaseException()
                $frame = if ($cause.StackTrace -match 'WriteFrame') { 'write' }
                    elseif ($cause.StackTrace -match 'ReadFrame') { 'read' } else { 'unknown' }
                [Console]::Error.WriteLine(('Restricted peer failed at {0} after {1} ms total, frame={2}, cause={3}.' -f
                    $step, $watch.ElapsedMilliseconds, $frame, $cause.GetType().Name))
                throw
            }
        }
        'RestrictedCurrent' {
            $status = $client.StatusWithCleanup($Request)
            Assert-ClientFixture ($status.Phase -ceq 'Completed' -and $status.DirectoryReadAttempts -eq 3 -and
                $status.Settled -and -not $status.ResultAvailable) 'A valid owner lost the exact retained receipt.'
        }
        'RestrictedPrevious' {
            Assert-EmptyReply ($client.Status($Request)) Denied
            Assert-EmptyReply ($client.StatusWithCleanup($Request)) Denied
            Assert-EmptyReply ($client.Cancel($Request)) Denied
            Assert-EmptyReply ($client.Start($Route, $Request)) Denied
        }
        { $_ -cin 'IssuedReject', 'IssuedLost', 'IssuedAccepted', 'IssuedReopen', 'IssuedPeer', 'IssuedFull', 'IssuedFault', 'IssuedRetired' } {
            $pipe = $client.GetType().Assembly.GetType('ADAnalyzer.Assessment.CoordinatorPipe', $true)
            $owner = [Security.Principal.SecurityIdentifier]::new($CoordinatorSid)
            $connect = New-ClientPipeDelegate $pipe 'Connect'
            $read = New-ClientPipeDelegate $pipe 'ReadFrame'
            $write = New-ClientPipeDelegate $pipe 'WriteFrame'
            function Send-IssuedFrame($Stream, [byte]$Command, [guid]$RouteId, [guid]$RequestId) {
                $frame = [byte[]]::new(34)
                $frame[0] = 2
                $frame[1] = $Command
                $RouteId.ToByteArray().CopyTo($frame, 2)
                $RequestId.ToByteArray().CopyTo($frame, 18)
                $null = $write.Invoke($Stream, $frame, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
            }
            function Open-FixtureOffer {
                # A preceding rejected connection may still be unwinding. Only a definite Busy
                # with no assigned ID permits another offer. Never repeat a confirmation.
                $timer = [Diagnostics.Stopwatch]::StartNew()
                do {
                    $stream = $connect.Invoke($owner)
                    $keep = $false
                    try {
                        Send-IssuedFrame $stream 5 $Route ([guid]::Empty)
                        $reply = $read.Invoke($stream, 18, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
                        $id = [guid]::new([byte[]]($reply[2..17]))
                        if ($reply[0] -eq 2 -and $reply[1] -eq 0 -and $id -ne [guid]::Empty) {
                            $keep = $true
                            return @{ Stream = $stream; Id = $id }
                        }
                        Assert-ClientFixture ($reply[0] -eq 2 -and $reply[1] -eq 2 -and $id -eq [guid]::Empty) 'Unexpected offer.'
                    }
                    finally {
                        if (-not $keep) { $stream.Dispose() }
                    }
                    Start-Sleep -Milliseconds 10
                } while ($timer.ElapsedMilliseconds -lt 1500)
                throw 'An unconfirmed request retained ownership.'
            }
            function Assert-IssuedRefusal($Stream, [guid]$RouteId, [guid]$RequestId) {
                Send-IssuedFrame $Stream 6 $RouteId $RequestId
                $reply = $read.Invoke($Stream, 7, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
                Assert-ClientFixture (($reply -join ',') -ceq '1,1,0,0,0,0,0') 'A detached or altered confirmation was accepted.'
            }
            function Assert-NoIssuedStart([guid]$Id) {
                $forbidden = $client.Start($Route, $Id)
                Assert-EmptyReply $forbidden Unknown
            }
            function Wait-IssuedReceipt([guid]$Id) {
                $clock = [Diagnostics.Stopwatch]::StartNew()
                do {
                    $progress = $client.Status($Id)
                    if ($progress.Settled) { break }
                    Assert-ClientFixture ($clock.ElapsedMilliseconds -lt 12000) 'No retained receipt after accepted confirmation.'
                    Start-Sleep -Milliseconds 25
                } while ($true)
                Assert-ClientFixture ($progress.Phase -ceq 'Completed' -and $progress.DirectoryReadAttempts -eq 3 -and
                    -not $progress.CancellationRequested) 'Wrong terminal state or provider count.'
                return $progress
            }
            if ($Role -ceq 'IssuedReject') {
                $state = @{ Calls = 0; Id = [guid]::Empty }
                $reject = [System.Action[System.Guid]]({
                    param([guid]$Id)
                    $state.Calls++
                    $state.Id = $Id
                    throw 'fixture declined recording'
                }.GetNewClosure())
                $failure = $null
                try { $null = $client.StartNew($Route, $reject) }
                catch { $failure = $_.Exception }
                Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and
                    $null -ne $failure -and $failure.ToString().Contains('fixture declined recording')) 'Client did not abort on failed ID custody.'
                $abandoned = $state.Id
                Assert-NoIssuedStart $abandoned
                [IO.File]::WriteAllText($phaseFile + '.abandoned', $abandoned.ToString('D'))
                $seen = [Collections.Generic.HashSet[guid]]::new()
                $null = $seen.Add($abandoned)
                foreach ($probe in 'detached','other-route','other-id','abandoned') {
                    $offer = Open-FixtureOffer
                    $session = $offer.Stream
                    try {
                        $id = $offer.Id
                        Assert-ClientFixture ($seen.Add($id)) 'Repeated outstanding offer.'
                        if ($probe -ceq 'detached') {
                            # An exact confirmation on another pipe must not steal even a currently live offer.
                            $busyCalls = @{ Offers = 0 }
                            $busyRecord = [System.Action[System.Guid]]({ param([guid]$ignored) $busyCalls.Offers++ }.GetNewClosure())
                            Assert-EmptyReply ($client.StartNew($Route, $busyRecord)) Busy
                            Assert-ClientFixture ($busyCalls.Offers -eq 0) 'A competing client retained an ID.'
                            Assert-EmptyReply ($client.StatusWithCleanup($id)) Unknown
                            $other = $connect.Invoke($owner)
                            try { Assert-IssuedRefusal $other $Route $id }
                            finally { $other.Dispose() }
                        }
                        elseif ($probe -ceq 'other-route') { Assert-IssuedRefusal $session $ForeignRequest $id }
                        elseif ($probe -ceq 'other-id') { Assert-IssuedRefusal $session $Route $Request }
                        else { Assert-IssuedRefusal $session $Route $abandoned }
                    }
                    finally { $session.Dispose() }
                }
                Assert-NoIssuedStart $Request
            }
            elseif ($Role -ceq 'IssuedLost') {
                $offer = Open-FixtureOffer
                $session = $offer.Stream
                try {
                    $id = $offer.Id
                    [IO.File]::WriteAllText($phaseFile + '.issued', $id.ToString('D'))
                    Send-IssuedFrame $session 6 $Route $id
                    # Wait for only byte one to prove receipt of the send. Deliberately abandon the disposition.
                    $prefix = $read.Invoke($session, 1, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
                    Assert-ClientFixture ($prefix[0] -eq 1) 'No confirmed response prefix.'
                }
                finally { $session.Dispose() }
                $null = Wait-IssuedReceipt $id
                $other = $connect.Invoke($owner)
                try { Assert-IssuedRefusal $other $Route $id }
                finally { $other.Dispose() }
            }
            elseif ($Role -ceq 'IssuedAccepted') {
                $state = @{ Calls = 0; Id = [guid]::Empty; Path = $phaseFile + '.issued' }
                $remember = [System.Action[System.Guid]]({
                    param([guid]$Id)
                    $state.Calls++
                    $state.Id = $Id
                    [IO.File]::WriteAllText($state.Path, $Id.ToString('D'))
                }.GetNewClosure())
                $first = $client.StartNew($Route, $remember)
                Assert-ClientFixture ($state.Calls -eq 1 -and $state.Id -ne [guid]::Empty -and
                    $first.Phase -cin 'Preparing','Collecting','Evaluating','Settling','Completed','Unresolved') 'No exact initial receipt.'
                $null = Wait-IssuedReceipt $state.Id
            }
            elseif ($Role -ceq 'IssuedReopen') {
                $old = Wait-IssuedReceipt $Request
                Assert-ClientFixture (-not $old.ResultAvailable) 'Restart manufactured a local result.'
                $retained = $client.Start($Route, $Request)
                Assert-ClientFixture ($retained.Phase -ceq 'Completed' -and $retained.DirectoryReadAttempts -eq 3 -and
                    -not $retained.ResultAvailable) 'Retained legacy lookup created work.'
                foreach ($key in $Request, $ForeignRequest) {
                    $other = $connect.Invoke($owner)
                    try { Assert-IssuedRefusal $other $Route $key }
                    finally { $other.Dispose() }
                }
                Assert-NoIssuedStart $ForeignRequest
            }
            elseif ($Role -cin 'IssuedFull', 'IssuedFault') {
                $state = @{ Calls = 0 }
                $remember = [System.Action[System.Guid]]({ param([guid]$Id) $state.Calls++ }.GetNewClosure())
                $expected = if ($Role -ceq 'IssuedFull') { 'Busy' } else { 'Unavailable' }
                $watch = [Diagnostics.Stopwatch]::StartNew()
                Assert-EmptyReply ($client.StartNew($Route, $remember)) $expected
                $offerTicks = $watch.Elapsed.Ticks
                if ($Role -ceq 'IssuedFull') {
                    [IO.File]::WriteAllText($phaseFile + '.busy', '')
                    Wait-ClientSignal go
                }
                $watch.Restart()
                Assert-EmptyReply ($client.StatusWithCleanup($Request)) Unavailable
                if ($Role -ceq 'IssuedFull') {
                    [IO.File]::WriteAllText($phaseFile + '.ticks', ('{0}|{1}' -f $offerTicks, $watch.Elapsed.Ticks))
                    Assert-EmptyReply ($client.StartNew($Route, $remember)) Busy
                }
                Assert-ClientFixture ($state.Calls -eq 0) 'A pending or failed turnover issued a new ID.'
            }
            elseif ($Role -ceq 'IssuedRetired') {
                foreach ($key in $Request, $ForeignRequest) {
                    Assert-NoIssuedStart $key
                    foreach ($reply in $client.Status($key), $client.Cancel($key), $client.StatusWithCleanup($key)) {
                        Assert-EmptyReply $reply Unknown
                    }
                    $other = $connect.Invoke($owner)
                    try { Assert-IssuedRefusal $other $Route $key }
                    finally { $other.Dispose() }
                }
            }
            elseif ($Role -ceq 'IssuedPeer') {
                foreach ($reply in $client.Status($Request), $client.Cancel($Request), $client.StatusWithCleanup($Request)) {
                    Assert-EmptyReply $reply Unknown
                }
                $other = $connect.Invoke($owner)
                try { Assert-IssuedRefusal $other $Route $Request }
                finally { $other.Dispose() }
                $calls = @{ Value = 0 }
                $record = [System.Action[System.Guid]]({ param([guid]$Id) $calls.Value++ }.GetNewClosure())
                $denied = $client.StartNew($Route, $record)
                Assert-EmptyReply $denied Denied
                Assert-ClientFixture ($calls.Value -eq 0) 'Unapproved caller received an ID.'
            }
            break
        }
        { $_ -cin 'HistoryRead', 'CombinedHistory', 'ScheduledHistory' } {
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal go
            $old = $client.Status($Request)
            if ($Role -ceq 'ScheduledHistory') {
                Assert-ClientFixture ($old.Phase -ceq 'Completed' -and $old.DirectoryReadAttempts -eq 3 -and
                    -not $old.CancellationRequested -and $old.Settled -and -not $old.ResultAvailable) (
                    'The reopened broker did not return the original completed Domain receipt.'
                )
            }
            else {
                Assert-ClientFixture ($old.Phase -ceq 'Cancelled' -and $old.DirectoryReadAttempts -eq 1 -and
                    $old.CancellationRequested -and $old.Settled -and -not $old.ResultAvailable) (
                    'The stalled historical lookup did not return the original terminal receipt.'
                )
            }
        }
        'ScheduledProbe' {
            $probe = [guid]::NewGuid()
            Assert-EmptyReply ($client.Status($probe)) Unknown
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal go
            foreach ($id in $Request, $ForeignRequest, $probe) {
                Assert-EmptyReply ($client.Status($id)) Unavailable
                Assert-EmptyReply ($client.StatusWithCleanup($id)) Unavailable
                Assert-EmptyReply ($client.Cancel($id)) Unavailable
            }
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
        }
        { $_ -cin 'CombinedStatus', 'CombinedCancel' } {
            # Each process primes a separate connection. Both use the same release in the owner's private root.
            Assert-EmptyReply ($client.Status($ForeignRequest)) Unknown
            $shared = Join-Path $PrivateRoot ('phase-CombinedOwner-' + $Request.ToString('N'))
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal race $shared
            $watch = [Diagnostics.Stopwatch]::StartNew()
            if ($Role -ceq 'CombinedCancel') {
                $view = $client.Cancel($Request)
                $watch.Stop()
                Assert-HeldControl $view $true
            }
            else {
                $view = $client.Status($Request)
                $watch.Stop()
                # Either order is valid. The phase must agree with the cancellation bit.
                Assert-HeldControl $view $view.CancellationRequested
            }
            [IO.File]::WriteAllText($phaseFile + '.ticks', [string]$watch.Elapsed.Ticks)
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
        }
        { $_ -cin 'HistoryPeer', 'FramePeer' } {
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal go
            $expected = if ($Role -ceq 'HistoryPeer') { 'Unavailable' } else { 'Unknown' }
            foreach ($id in $Request, $ForeignRequest) {
                Assert-EmptyReply ($client.Status($id)) $expected
                Assert-EmptyReply ($client.StatusWithCleanup($id)) $expected
                Assert-EmptyReply ($client.Cancel($id)) $expected
            }
            Assert-EmptyReply ($client.Start($Route, $ForeignRequest)) Denied
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
        }
        { $_ -cin 'HistoryOwner', 'FrameOwner', 'IdleOwner', 'CombinedOwner' } {
            function Invoke-StallStart([string]$Stage, [guid]$Id) {
                $clock = [Diagnostics.Stopwatch]::StartNew()
                try { $client.Start($Route, $Id) }
                catch {
                    [Console]::Error.WriteLine(('Coordinator {0} Start stage={1} elapsedMs={2}' -f
                        $Role, $Stage, $clock.ElapsedMilliseconds))
                    throw
                }
            }
            $first = Invoke-StallStart admission $Request
            Assert-ClientFixture ($first.Phase -cin 'Preparing', 'Collecting' -and -not $first.Settled) (
                'The stall control failed to start the bounded Domain route.'
            )
            [IO.File]::WriteAllText($phaseFile + '.ready', '')
            Wait-ClientSignal go
            $partial = $null
            try {
                if ($Role -cin 'FrameOwner', 'CombinedOwner') {
                    # Split a real Status frame. Finishing it after Cancel proves the first
                    # connection stayed open, rather than timing out to admit the second.
                    $pipe = $client.GetType().Assembly.GetType('ADAnalyzer.Assessment.CoordinatorPipe', $true)
                    $owner = [Security.Principal.SecurityIdentifier]::new($CoordinatorSid)
                    $bytes = [byte[]]::new(34)
                    $bytes[0] = 1
                    $bytes[1] = 2
                    $Request.ToByteArray().CopyTo($bytes, 18)
                    $connect = New-ClientPipeDelegate $pipe 'Connect'
                    $readFrame = New-ClientPipeDelegate $pipe 'ReadFrame'
                    $partial = $connect.Invoke($owner)
                    $partial.Write($bytes, 0, 1)
                    [IO.File]::WriteAllText($phaseFile + '.frame', '')
                    Wait-ClientSignal control
                }
                $latency = [Diagnostics.Stopwatch]::StartNew()
                if ($Role -cne 'CombinedOwner') {
                    $before = $client.Status($Request)
                    $statusTicks = $latency.Elapsed.Ticks
                    Assert-HeldControl $before $false
                    $cancelWatch = [Diagnostics.Stopwatch]::StartNew()
                    $cancel = $client.Cancel($Request)
                    $cancelTicks = $cancelWatch.Elapsed.Ticks
                    Assert-HeldControl $cancel $true
                    [IO.File]::WriteAllText($phaseFile + '.ticks', ('{0}|{1}' -f $statusTicks, $cancelTicks))
                }
                Assert-HeldControl ($client.Status($Request)) $true
                $detail = $client.StatusWithCleanup($Request)
                Assert-HeldControl $detail $true
                Assert-ClientFixture ($detail.CleanupState -ceq 'NotStarted' -and $detail.ReadOutstanding -eq $true) 'The outstanding page reported premature cleanup.'
                Assert-EmptyReply (Invoke-StallStart competing $ForeignRequest) Busy
                if ($null -ne $partial) {
                    $partial.Write($bytes, 1, $bytes.Length - 1)
                    $read = $readFrame.Invoke($partial, 7, [Threading.CancellationToken]::None)
                    $reply = $read.GetAwaiter().GetResult()
                    # v1 Cancelling, cancellation requested, two directory attempts.
                    Assert-ClientFixture (($reply -join ',') -ceq '1,9,1,2,0,0,0') (
                        'The incomplete Status request did not survive until the owner had cancelled.'
                    )
                }
                Assert-ClientFixture ($latency.ElapsedMilliseconds -lt 5000) 'The owner controls exceeded five seconds.'
            }
            finally {
                if ($null -ne $partial) { $partial.Dispose() }
            }
            [IO.File]::WriteAllText($phaseFile + '.checked', '')
            Wait-ClientSignal settle
            $terminal = Wait-ClientSettlement
            [IO.File]::WriteAllText($phaseFile + '.settled', '')
            $repeat = Invoke-StallStart replay $Request
            foreach ($snapshot in $terminal, $repeat) {
                Assert-ClientFixture ($snapshot.Phase -ceq 'Cancelled' -and $snapshot.DirectoryReadAttempts -eq 2 -and
                    $snapshot.CancellationRequested -and $snapshot.Settled -and -not $snapshot.ResultAvailable) (
                    'Cancellation or replay lost the held two-read terminal receipt.'
                )
            }
        }
        'Expired' {
            $refused = $client.Start($Route, $Request)
            $status = $client.Status($Request)
            Assert-ClientFixture ($refused.Phase -ceq 'Unavailable' -and $refused.DirectoryReadAttempts -eq 0 -and
                $status.Phase -ceq 'Unknown') 'An expired approval did not fail before machine-wide reservation.'
        }
        'Hold' {
            $accepted = $client.Start($Route, $Request)
            Assert-ClientFixture (-not $accepted.Settled -and $accepted.Phase -cnotin @('Busy', 'Denied', 'Unknown', 'Unresolved')) (
                'The approved first coordinator call was not admitted.'
            )
            $witness = Join-Path $PrivateRoot 'admitted'
            [IO.File]::WriteAllText($witness, ('{0}|{1}|{2}' -f $PID, $ExpectedSid, $Request.ToString('D')))
            Start-Sleep -Seconds 70
            throw 'The operator child was not deliberately terminated.'
        }
        { $_ -cin 'Blocked', 'BlockedAfterCancel' } {
            $hidden = $client.Status($ForeignRequest)
            $rejected = $client.Cancel($ForeignRequest)
            Assert-ClientFixture ($hidden.Phase -ceq 'Unknown' -and $hidden.DirectoryReadAttempts -eq 0 -and
                -not $hidden.ResultAvailable -and $rejected.Phase -cin 'Unknown', 'Denied' -and
                $rejected.DirectoryReadAttempts -eq 0 -and -not $rejected.CancellationRequested) (
                'The peer control changed, or disclosed, an operation owned by another principal.'
            )
            $blocked = $client.Start($Route, $Request)
            Assert-ClientFixture ($blocked.Phase -ceq 'Busy' -and $blocked.DirectoryReadAttempts -eq 0 -and
                -not $blocked.ResultAvailable) 'A second principal did not receive the shared capacity refusal.'
        }
        'CancelOwner' {
            $held = $client.Status($Request)
            Assert-ClientFixture (-not $held.Settled -and -not $held.CancellationRequested -and
                $held.DirectoryReadAttempts -eq 1 -and -not $held.ResultAvailable) (
                'The first provider attempt was not held after its caller process exited.'
            )
            $cancel = $client.Cancel($Request)
            $pending = $client.Status($Request)
            Assert-ClientFixture ($cancel.CancellationRequested -and $pending.CancellationRequested -and
                -not $pending.Settled -and $pending.DirectoryReadAttempts -eq 1 -and
                -not $pending.ResultAvailable) 'Cancellation lost the outstanding provider and its shared slot.'
        }
        'SettledOwner' {
            $terminal = Wait-ClientSettlement
            Assert-ClientFixture ($terminal.Phase -ceq 'Cancelled' -and $terminal.DirectoryReadAttempts -eq 1 -and
                $terminal.CancellationRequested) 'The cancelled operation did not retain its exact terminal disposition.'
        }
        'OrphanedOwner' {
            $status = $client.Status($Request)
            $replay = $client.Start($Route, $Request)
            $cancel = $client.Cancel($Request)
            foreach ($snapshot in $status, $replay, $cancel) {
                Assert-ClientFixture ($snapshot.Phase -ceq 'Unresolved' -and -not $snapshot.Settled -and
                    $null -eq $snapshot.DirectoryReadAttempts -and
                    -not $snapshot.ResultAvailable -and -not $snapshot.CancellationRequested) (
                    'The restarted coordinator did not retain the owner-visible unresolved reservation.'
                )
            }
        }
        'Complete' {
            $accepted = $client.Start($Route, $Request)
            Assert-ClientFixture ($accepted.Phase -cnotin @('Busy', 'Denied', 'Unknown', 'Unresolved')) (
                'The second principal could not start after settlement.'
            )
            $terminal = Wait-ClientSettlement
            Assert-ClientFixture ($terminal.Phase -ceq 'Completed' -and $terminal.DirectoryReadAttempts -eq 2 -and
                $terminal.ResultAvailable -and -not $terminal.CancellationRequested) (
                'The next approved scan did not produce its two bounded provider reads and usable result.'
            )
        }
        'DomainAttestationRejected' {
            $null = $client.Start($Route, $Request)
            $terminal = Wait-ClientSettlement
            Assert-ClientFixture ($terminal.Phase -ceq 'Failed' -and $terminal.DirectoryReadAttempts -eq 0 -and
                -not $terminal.ResultAvailable -and -not $terminal.CancellationRequested) (
                'The worker attestation fault did not settle without a provider attempt.'
            )
        }
        'DomainComplete' {
            $accepted = $client.Start($Route, $Request)
            Assert-ClientFixture ($accepted.Phase -cnotin @('Unknown', 'Denied', 'Busy', 'Conflict', 'Unavailable')) (
                'The Domain request did not start after the shared slot was released.'
            )
            $terminal = Wait-ClientSettlement
            $replay = $client.Start($Route, $Request)
            foreach ($snapshot in $terminal, $replay) {
                Assert-ClientFixture ($snapshot.Phase -ceq 'Completed' -and $snapshot.DirectoryReadAttempts -eq 3 -and
                    $snapshot.ResultAvailable -and -not $snapshot.CancellationRequested) (
                    'The Domain result or same-intent replay did not retain the identity read and two settled pages.'
                )
            }
        }
        { $_ -cin @('DomainReopened', 'DomainChanged') } {
            $recorded = $client.Status($Request)
            $repeat = $client.Start($Route, $Request)
            $preserved = $client.Status($Request)
            foreach ($snapshot in $recorded, $preserved, $client.StatusWithCleanup($Request)) {
                Assert-ClientFixture ($snapshot.Phase -ceq 'Completed' -and $snapshot.DirectoryReadAttempts -eq 3 -and
                    $null -eq $snapshot.CleanupState -and $null -eq $snapshot.ReadOutstanding -and -not $snapshot.ResultAvailable -and -not $snapshot.CancellationRequested) (
                    'The restarted broker lost the durable Domain receipt or claimed a retained result.'
                )
            }
            if ($Role -ceq 'DomainReopened') {
                Assert-ClientFixture ($repeat.Phase -ceq 'Completed' -and $repeat.DirectoryReadAttempts -eq 3 -and
                    -not $repeat.ResultAvailable) 'The exact intent did not return its durable Domain receipt.'
            }
            else {
                Assert-ClientFixture ($repeat.Phase -ceq 'Conflict' -and $repeat.DirectoryReadAttempts -eq 0 -and
                    -not $repeat.ResultAvailable) 'Changed intent reused an already settled Domain request.'
            }
        }
        { $_ -cin 'DomainStart', 'FaultStart' } {
            $first = $client.Start($Route, $Request)
            Assert-ClientFixture ($first.Phase -cin 'Preparing', 'Collecting' -and -not $first.Settled) (
                'The ordinary Domain scan did not start.'
            )
        }
        'DomainSettlingPeer' {
            $latency = [Diagnostics.Stopwatch]::StartNew()
            # Carry both route IDs through the existing fixed desktop client frame.
            $ownerRoute = $ForeignRequest
            $probe = [guid]::NewGuid()
            foreach ($id in $Request, $probe) {
                Assert-EmptyReply ($client.Status($id)) Unavailable
                Assert-EmptyReply ($client.StatusWithCleanup($id)) Unavailable
                Assert-EmptyReply ($client.Cancel($id)) Unavailable
            }
            Assert-EmptyReply ($client.Start($ownerRoute, $probe)) Denied
            Assert-EmptyReply ($client.Start($Route, $probe)) Busy
            Assert-ClientFixture ($latency.ElapsedMilliseconds -lt 5000) 'Client controls exceeded five seconds during settlement.'
        }
        'DomainSettling' {
            $latency = [Diagnostics.Stopwatch]::StartNew()
            $detail = $client.StatusWithCleanup($Request)
            Assert-ClientFixture ($detail.Phase -ceq 'Unresolved' -and $detail.CleanupState -ceq 'Complete' -and
                $detail.ReadOutstanding -eq $false -and
                $detail.ResultAvailable -and -not $detail.Settled -and $detail.DirectoryReadAttempts -eq 3 -and
                -not $detail.CancellationRequested) 'The owner could not distinguish worker cleanup from durable settlement.'
            foreach ($view in $client.Status($Request), $client.Cancel($Request),
                $client.Start($Route, $Request), $client.Status($Request)) {
                Assert-ClientFixture ($view.Phase -ceq 'Unresolved' -and $null -eq $view.CleanupState -and $null -eq $view.ReadOutstanding -and
                    $view.DirectoryReadAttempts -eq 3 -and
                    $view.ResultAvailable -and -not $view.CancellationRequested -and -not $view.Settled) (
                    'Terminal delay lost the issued result or allowed late cancellation or replay.'
                )
            }
            Assert-EmptyReply ($client.Start($Route, $ForeignRequest)) Busy
            Assert-EmptyReply ($client.Status($ForeignRequest)) Unavailable
            Assert-EmptyReply ($client.Cancel($ForeignRequest)) Unavailable
            Assert-ClientFixture ($latency.ElapsedMilliseconds -lt 5000) 'Client controls exceeded five seconds during settlement.'
        }
        'FaultPeer' {
            foreach ($hidden in $client.Status($Request), $client.Cancel($Request)) {
                Assert-ClientFixture ($hidden.Phase -ceq 'Unknown' -and $hidden.DirectoryReadAttempts -eq 0 -and
                    -not $hidden.CancellationRequested -and -not $hidden.ResultAvailable) 'A peer gained control after a journal fault.'
            }
            Assert-ClientFixture ($client.Start($Route, $ForeignRequest).Phase -ceq 'Denied') 'A peer gained the owner route.'
        }
        { $_ -cin 'FaultCancel', 'FaultHeld' } {
            $detail = $client.StatusWithCleanup($Request)
            $expectedCleanup = if ($Role -ceq 'FaultHeld') { 'Complete' } else { 'NotStarted' }
            Assert-ClientFixture ($detail.Phase -ceq 'Unresolved' -and $detail.CleanupState -ceq $expectedCleanup -and
                $detail.ReadOutstanding -eq ($Role -ceq 'FaultCancel') -and
                $detail.DirectoryReadAttempts -eq 2 -and $detail.CancellationRequested -eq ($Role -ceq 'FaultHeld') -and
                -not $detail.ResultAvailable -and -not $detail.Settled) 'A journal fault obscured the actual cleanup state.'
            $before = $client.Status($Request)
            Assert-ClientFixture ($before.Phase -ceq 'Unresolved' -and $before.DirectoryReadAttempts -eq 2 -and
                $before.CancellationRequested -eq ($Role -ceq 'FaultHeld') -and -not $before.Settled -and
                -not $before.ResultAvailable) 'The faulted broker lost the local operation or accepted peer cancellation.'
            foreach ($held in $client.Cancel($Request), $client.Status($Request), $client.Start($Route, $Request)) {
                Assert-ClientFixture ($held.Phase -ceq 'Unresolved' -and $held.DirectoryReadAttempts -eq 2 -and
                    $held.CancellationRequested -and -not $held.Settled -and -not $held.ResultAvailable) (
                    'Owner cancellation lost the pending journal charge or its live worker snapshot.'
                )
            }
            $other = $client.Start($Route, $ForeignRequest)
            Assert-ClientFixture ($other.Phase -ceq 'Busy' -and $other.DirectoryReadAttempts -eq 0 -and
                -not $other.Settled -and -not $other.CancellationRequested -and -not $other.ResultAvailable) (
                'A fresh approved request did not receive the charged-slot refusal.'
            )
            $probe = $client.Status($ForeignRequest)
            Assert-ClientFixture ($probe.Phase -ceq 'Unknown' -and $probe.DirectoryReadAttempts -eq 0 -and
                -not $probe.Settled -and -not $probe.CancellationRequested -and -not $probe.ResultAvailable) (
                'The refused request acquired state.'
            )
        }
        'ReceiptUnavailable' {
            $responses = @(
                $client.Status($Request)
                $client.Cancel($Request)
                $client.Start($Route, $Request)
            )
            Assert-ClientFixture ($responses.Count -eq 3) 'A contended receipt lookup did not return a response.'
            foreach ($snapshot in $responses) {
                Assert-ClientFixture ($snapshot.Phase -ceq 'Unavailable' -and -not $snapshot.Settled -and
                    $snapshot.DirectoryReadAttempts -eq 0 -and -not $snapshot.CancellationRequested -and
                    -not $snapshot.ResultAvailable) 'An unreadable receipt was treated as missing or settled.'
            }
        }
        'ScheduledCollision' {
            $refused = $client.Start($Route, $Request)
            $status = $client.Status($Request)
            Assert-ClientFixture ($refused.Phase -ceq 'Conflict' -and $refused.DirectoryReadAttempts -eq 0 -and
                $status.Phase -ceq 'Unknown' -and -not $status.ResultAvailable) (
                'The ordinary pipe bypassed pending scheduled ownership or exposed its state.'
            )
        }
    }
    $engineMvid = [Management.Automation.PowerShell].Assembly.ManifestModule.ModuleVersionId
    [Console]::WriteLine(('{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}' -f $Role, $ExpectedSid, $PID,
            $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, [Environment]::Is64BitProcess,
            [Environment]::Version, $engineMvid))
}
finally {
    if ($null -ne $steps) { $steps.Dispose() }
    if ($client -is [IDisposable]) {
        $client.Dispose()
    }
}
