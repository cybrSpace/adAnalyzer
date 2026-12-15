[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [ValidateSet('Parent', 'Admission', 'Interrupted', 'Replay')][string]$Role = 'Parent',
    [guid]$RequestId,
    [guid]$ExpectedRunId
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'The packaged checkpoint fixture requires Windows.'
}

function Assert-CheckpointFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Assert-CheckpointRefusal([scriptblock]$Operation, [string]$Message) {
    $failure = $null
    try {
        $null = & $Operation
    }
    catch {
        $failure = $_
    }
    Assert-CheckpointFixture ($null -ne $failure) $Message
}

function New-CheckpointOperations([string]$ScopeId = 'checkpoint-fixture-scope') {
    $profile = @{
        ProfileId = 'checkpoint-fixture-profile'
        CheckId = 'checkpoint-fixture-check'
        DirectoryAuthority = 'checkpoint.fixture.invalid'
        NamingContext = 'DC=checkpoint,DC=fixture,DC=invalid'
        SourceId = 'checkpoint-fixture-source'
        Server = 'dc.checkpoint.fixture.invalid'
        ReaderViewId = 'checkpoint-fixture-view'
        ReaderIdentity = 'reader@checkpoint.fixture.invalid'
        ScopeId = $ScopeId
        SearchBase = 'OU=Reviewed,DC=checkpoint,DC=fixture,DC=invalid'
    }
    (New-ADAnalyzer -UseScanWorker -WorkerProfile $profile).Assessment
}

function Assert-CheckpointReceipt($Receipt, [guid]$ExpectedRequestId) {
    Assert-CheckpointFixture ($null -ne $Receipt -and
        $Receipt.State -ceq 'Admitted' -and
        $Receipt.RequestId -eq $ExpectedRequestId -and
        $Receipt.RunId -is [guid] -and $Receipt.RunId -ne [guid]::Empty -and
        $Receipt.CreatedAt -gt [DateTimeOffset]::MinValue) 'The commit did not return an undispatched admission receipt.'
}

function Get-FixtureCheckpointPath([guid]$Id) {
    Join-Path $privateRoot ($Id.ToString('N') + '.checkpoint')
}

function Assert-ProtectedCheckpointFile([string]$Path, [guid]$RunId) {
    Assert-CheckpointFixture ([IO.File]::Exists($Path)) 'The checkpoint file is missing.'
    $bytes = [IO.File]::ReadAllBytes($Path)
    $storedHex = [BitConverter]::ToString($bytes)
    $runHex = [BitConverter]::ToString($RunId.ToByteArray())
    Assert-CheckpointFixture ($bytes.Length -gt 0 -and -not $storedHex.Contains($runHex)) (
        'The stored checkpoint exposed its run identity in clear bytes.'
    )
}

$privateRoot = Join-Path $FixtureRoot 'checkpoint store'
$copiedPackage = Join-Path $FixtureRoot 'fixture package'
$barrierPath = Join-Path $FixtureRoot 'committed.run'
$providerMarker = Join-Path $FixtureRoot ($Role + '.provider')

if ($Role -ne 'Parent') {
    Assert-CheckpointFixture ([IO.Directory]::Exists($privateRoot) -and
        [IO.Directory]::Exists($copiedPackage)) 'Expected the parent-owned store and package.'
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:PSModuleAnalysisCachePath = Join-Path $FixtureRoot ($Role + '.modulecache')
    $env:ADANALYZER_CHECKPOINT_FIXTURE_GUARD = $providerMarker
    $module = Import-Module -Name (Join-Path $copiedPackage 'ADEnvironment.psd1') -PassThru -DisableNameChecking -ErrorAction Stop
    Assert-CheckpointFixture ($module.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
        -not (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) 'The worker factory did not load without the AD drive.'

    $assessment = New-CheckpointOperations
    $plan = $assessment.Plan()
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($privateRoot)
    $null = $store.Verify()
    Assert-CheckpointFixture (-not [IO.File]::Exists($providerMarker)) 'Planning attempted provider lookup.'

    if ($Role -eq 'Admission') {
        $missingPath = Join-Path $FixtureRoot 'missing directory'
        $missingStore = [ADAnalyzer.Assessment.CheckpointProfile]::new($missingPath)
        Assert-CheckpointFixture (-not [IO.Directory]::Exists($missingPath)) 'Checkpoint profile construction created the root.'
        Assert-CheckpointRefusal { $missingStore.Verify() } 'Verification accepted a missing directory.'
        Assert-CheckpointFixture (-not [IO.Directory]::Exists($missingPath)) 'Checkpoint verification created the root.'

        foreach ($invalid in 'ordinary file', 'shared directory') {
            $path = Join-Path $FixtureRoot $invalid
            $invalidStore = [ADAnalyzer.Assessment.CheckpointProfile]::new($path)
            Assert-CheckpointRefusal { $invalidStore.Verify() } ('Verification accepted the ' + $invalid + '.')
            Assert-CheckpointRefusal {
                $assessment.Checkpoint($plan, [guid]::NewGuid(), $invalidStore)
            } ('Admission accepted the ' + $invalid + '.')
        }
        Assert-CheckpointFixture (@([IO.Directory]::EnumerateFileSystemEntries(
                (Join-Path $FixtureRoot 'shared directory'))).Count -eq 0) 'The refused checkpoint changed the shared directory.'

        $id = [guid]::NewGuid()
        $initial = $assessment.Checkpoint($plan, $id, $store)
        Assert-CheckpointReceipt $initial $id
        $path = Get-FixtureCheckpointPath $id
        Assert-ProtectedCheckpointFile $path $initial.RunId
        $digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash

        $otherRoot = Join-Path $FixtureRoot 'other private directory'
        $otherStore = [ADAnalyzer.Assessment.CheckpointProfile]::new($otherRoot)
        $null = $otherStore.Verify()
        [IO.File]::Copy($path, (Join-Path $otherRoot ([IO.Path]::GetFileName($path))), $false)
        Assert-CheckpointRefusal {
            $assessment.Checkpoint($plan, $id, $otherStore)
        } 'The checkpoint accepted a record from a different approved store.'

        $again = $assessment.Checkpoint($plan, $id, $store)
        Assert-CheckpointReceipt $again $id
        Assert-CheckpointFixture ($again.RunId -eq $initial.RunId -and $again.CreatedAt -eq $initial.CreatedAt) (
            'Repeated same-intent admission produced a different receipt.'
        )
        $otherAssessment = New-CheckpointOperations -ScopeId 'checkpoint-fixture-other-scope'
        $otherPlan = $otherAssessment.Plan()
        Assert-CheckpointRefusal {
            $otherAssessment.Checkpoint($otherPlan, $id, $store)
        } 'The existing request accepted changed approved scope.'
        Assert-CheckpointRefusal {
            $assessment.Checkpoint($otherPlan, [guid]::NewGuid(), $store)
        } 'The checkpoint accepted a Plan from a different assessment.'
        $badId = [guid]::NewGuid()
        $badPath = Get-FixtureCheckpointPath $badId
        try {
            [IO.File]::WriteAllBytes($badPath, [byte[]]@(1, 2, 3, 4))
            $badDigest = (Get-FileHash -LiteralPath $badPath -Algorithm SHA256).Hash
            Assert-CheckpointRefusal {
                $assessment.Checkpoint($plan, $badId, $store)
            } 'The store treated unreadable committed data as an empty request.'
            Assert-CheckpointFixture ((Get-FileHash -LiteralPath $badPath -Algorithm SHA256).Hash -ceq $badDigest) (
                'Failed admission replaced unreadable committed data.'
            )
        }
        finally {
            if ([IO.File]::Exists($badPath)) {
                [IO.File]::Delete($badPath)
            }
        }
        Assert-CheckpointFixture ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ceq $digest) (
            'Replay or conflicting intent rewrote the committed record.'
        )

        $secondId = [guid]::NewGuid()
        $second = $assessment.Checkpoint($plan, $secondId, $store)
        Assert-CheckpointReceipt $second $secondId
        Assert-CheckpointFixture ($second.RunId -ne $initial.RunId) 'Distinct requests shared a run ID.'
        Assert-ProtectedCheckpointFile (Get-FixtureCheckpointPath $secondId) $second.RunId
        Assert-CheckpointFixture (@([IO.Directory]::EnumerateFiles($privateRoot, '*.checkpoint')).Count -eq 2 -and
            -not [IO.File]::Exists($providerMarker)) 'Admission duplicated a record or attempted provider lookup.'
        Write-Output 'PASS packaged checkpoint protected profile and idempotent admission'
        return
    }

    Assert-CheckpointFixture ($RequestId -ne [guid]::Empty) 'The child requires a fixture request ID.'
    if ($Role -eq 'Replay') {
        Assert-CheckpointFixture ($ExpectedRunId -ne [guid]::Empty -and
            [IO.File]::Exists((Get-FixtureCheckpointPath $RequestId))) 'Replay must begin with the existing committed record.'
    }
    $receipt = $assessment.Checkpoint($plan, $RequestId, $store)
    Assert-CheckpointReceipt $receipt $RequestId
    Assert-ProtectedCheckpointFile (Get-FixtureCheckpointPath $RequestId) $receipt.RunId
    Assert-CheckpointFixture (-not [IO.File]::Exists($providerMarker)) 'Checkpoint admission attempted provider lookup.'

    if ($Role -eq 'Replay') {
        Assert-CheckpointFixture ($receipt.RunId -eq $ExpectedRunId) 'The new process did not recover the same admission.'
        Write-Output 'PASS packaged checkpoint child recovered the committed admission'
        return
    }

    $staged = $barrierPath + '.staged'
    [IO.File]::WriteAllText($staged, $receipt.RunId.ToString('D'))
    [IO.File]::Move($staged, $barrierPath)
    # Hold after commit and before the child returns a receipt to the fixture caller.
    Start-Sleep -Seconds 60
    throw 'The parent did not terminate its child at the committed admission barrier.'
}

$engine = (Get-Process -Id $PID).Path
$fixturePath = $MyInvocation.MyCommand.Path
$children = [Collections.Generic.List[Diagnostics.Process]]::new()

function Start-CheckpointChild([string]$ChildRole, [guid]$Id, [guid]$RunId) {
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -PackageRoot "{1}" -FixtureRoot "{2}" -Role {3} -RequestId {4} -ExpectedRunId {5}' -f
        $fixturePath, $PackageRoot, $FixtureRoot, $ChildRole, $Id.ToString('D'), $RunId.ToString('D')
    $launch = @{
        FilePath = $engine
        ArgumentList = $arguments
        PassThru = $true
        RedirectStandardOutput = Join-Path $FixtureRoot ($ChildRole + '.out')
        RedirectStandardError = Join-Path $FixtureRoot ($ChildRole + '.err')
    }
    $child = Start-Process @launch
    $children.Add($child)
    # Keep a valid process handle after exit in Windows PowerShell 5.1.
    $null = $child.Handle
    return $child
}

function Assert-CheckpointChild([Diagnostics.Process]$Child, [string]$ChildRole, [string]$Marker) {
    Assert-CheckpointFixture ($Child.WaitForExit(60000)) ('Timed out waiting for the ' + $ChildRole + ' child.')
    $Child.WaitForExit()
    $output = @([IO.File]::ReadAllLines((Join-Path $FixtureRoot ($ChildRole + '.out'))))
    if ($Child.ExitCode -ne 0 -or @($output | Where-Object { $_ -ceq $Marker }).Count -ne 1) {
        $detail = [IO.File]::ReadAllText((Join-Path $FixtureRoot ($ChildRole + '.err')))
        throw ('The ' + $ChildRole + ' child did not prove its scenario. ' + $detail)
    }
}

function New-FixtureCheckpointDirectory([string]$Path, [Security.Principal.SecurityIdentifier]$Owner, [switch]$Shared) {
    $null = [IO.Directory]::CreateDirectory($Path)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($Owner)
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $Owner, [Security.AccessControl.FileSystemRights]::FullControl, $inheritance,
        [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow
    ))
    if ($Shared) {
        $other = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::WorldSid, $null)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $other, [Security.AccessControl.FileSystemRights]::Read, $inheritance,
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow
        ))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

Assert-CheckpointFixture (-not (Test-Path -LiteralPath $FixtureRoot)) 'Use a fresh parent-owned fixture directory.'
$null = [IO.Directory]::CreateDirectory($FixtureRoot)
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $sid = $identity.User
    }
    finally {
        $identity.Dispose()
    }
    New-FixtureCheckpointDirectory $privateRoot $sid
    New-FixtureCheckpointDirectory (Join-Path $FixtureRoot 'other private directory') $sid
    New-FixtureCheckpointDirectory (Join-Path $FixtureRoot 'shared directory') $sid -Shared
    [IO.File]::WriteAllText((Join-Path $FixtureRoot 'ordinary file'), 'fixture')

    $null = [IO.Directory]::CreateDirectory($copiedPackage)
    foreach ($name in 'ADEnvironment.psd1', 'README.md', 'bin', 'lib', 'profiles') {
        Copy-Item -LiteralPath (Join-Path $PackageRoot $name) -Destination $copiedPackage -Recurse
    }
    $observer = @'

function Get-ADAnalyzerDirectoryCommand {
    [IO.File]::WriteAllText($env:ADANALYZER_CHECKPOINT_FIXTURE_GUARD, 'attempted')
    throw 'The checkpoint fixture refuses all directory provider lookup.'
}
'@
    [IO.File]::AppendAllText((Join-Path $copiedPackage 'bin/AssessmentHost.ps1'),
        $observer, [Text.UTF8Encoding]::new($false))

    $admission = Start-CheckpointChild Admission ([guid]::Empty) ([guid]::Empty)
    $admissionMarker = 'PASS packaged checkpoint protected profile and idempotent admission'
    Assert-CheckpointChild $admission Admission $admissionMarker

    $id = [guid]::NewGuid()
    $interrupted = Start-CheckpointChild Interrupted $id ([guid]::Empty)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($barrierPath) -and -not $interrupted.HasExited) {
        Assert-CheckpointFixture ($watch.Elapsed.TotalSeconds -lt 55) 'Timed out waiting for the committed admission barrier.'
        Start-Sleep -Milliseconds 25
    }
    if ($interrupted.HasExited) {
        $interrupted.WaitForExit()
        $detail = [IO.File]::ReadAllText((Join-Path $FixtureRoot 'Interrupted.err'))
        throw ('The child exited before its commit could be observed. ' + $detail)
    }
    $observedRunId = [guid]::ParseExact([IO.File]::ReadAllText($barrierPath), 'D')
    Assert-CheckpointFixture ($observedRunId -ne [guid]::Empty) 'The commit barrier reported an empty run ID.'
    $committed = Get-FixtureCheckpointPath $id
    Assert-ProtectedCheckpointFile $committed $observedRunId
    $before = (Get-FileHash -LiteralPath $committed -Algorithm SHA256).Hash
    Assert-CheckpointFixture (-not $interrupted.HasExited) 'The child left the barrier before termination.'
    $interrupted.Kill()
    Assert-CheckpointFixture ($interrupted.WaitForExit(10000)) 'The terminated fixture child did not exit.'

    $replay = Start-CheckpointChild Replay $id $observedRunId
    Assert-CheckpointChild $replay Replay 'PASS packaged checkpoint child recovered the committed admission'
    Assert-CheckpointFixture ((Get-FileHash -LiteralPath $committed -Algorithm SHA256).Hash -ceq $before -and
        @([IO.Directory]::EnumerateFiles($privateRoot, '*.checkpoint')).Count -eq 3 -and
        @([IO.Directory]::EnumerateFiles($FixtureRoot, '*.provider')).Count -eq 0) (
        'The restarted process rewrote the receipt, added a record, or attempted provider lookup.'
    )
    Write-Output $admissionMarker
    Write-Output 'PASS packaged checkpoint same-host admission readback after process loss'
}
finally {
    foreach ($child in $children) {
        try {
            if (-not $child.HasExited) {
                $child.Kill()
                Assert-CheckpointFixture ($child.WaitForExit(10000)) 'A fixture child did not exit during cleanup.'
            }
        }
        finally {
            $child.Dispose()
        }
    }
    Remove-Item -LiteralPath $FixtureRoot -Recurse -Force
}
