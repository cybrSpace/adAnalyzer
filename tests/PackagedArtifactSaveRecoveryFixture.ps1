[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [ValidateSet('Parent', 'Seed', 'Acknowledged', 'Skipped', 'BeforeRename', 'AfterRename', 'AfterTerminal',
        'Competitor', 'ReadAcknowledged', 'ReadSkipped', 'ReadUnresolved', 'ReadConflict', 'ReadTerminal')]
    [string]$Role = 'Parent',
    [ValidateSet('seed', 'acknowledged', 'skipped', 'stopped', 'competing', 'terminal')]
    [string]$Scenario = 'seed',
    [switch]$PrepareOnly
)

$ErrorActionPreference = 'Stop'
$package = Join-Path $FixtureRoot 'fixture package'
$seedPath = Join-Path $FixtureRoot 'prepared bytes.json'
$leaf = 'approved.json'
$markers = @{
    Seed = 'PASS protected Save synthetic issued artifact seed'
    Writer = 'PASS protected Save originating operation completed its fixture transition'
    Competitor = 'PASS protected Save distinct actor created the approved bytes'
    ReadAcknowledged = 'PASS protected Save acknowledged and freshly recovered exact publication'
    ReadSkipped = 'PASS protected Save freshly recovered publication after caller ignored result'
    ReadUnresolved = 'PASS protected Save process loss preserved ambiguous publication without retry'
    ReadConflict = 'PASS protected Save preserved identical bytes from a distinct competing actor'
    ReadTerminal = 'PASS protected Save recovered terminal ownership without rewriting the artifact'
    HeldDestination = 'PASS protected Save held its selected directory through atomic publication'
}

function Assert-Fixture([bool]$Condition, [string]$Detail) {
    if (-not $Condition) { throw $Detail }
}

function Assert-Refusal([scriptblock]$Invoke, [string]$Detail) {
    $errorText = $null
    try { $null = & $Invoke }
    catch { $errorText = $_.Exception.ToString() }
    Assert-Fixture ($null -ne $errorText -and $errorText.Contains($Detail)) ('Expected Save refusal: ' + $Detail)
}

function Get-FixtureSid {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $identity.User }
    finally { $identity.Dispose() }
}

function New-PrivateStore([string]$Path) {
    $null = [IO.Directory]::CreateDirectory($Path)
    $sid = Get-FixtureSid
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

function Get-StoreWitness([string]$Root) {
    foreach ($entry in Get-ChildItem -LiteralPath $Root -Force | Sort-Object -Property Name) {
        $digest = ''
        if (-not $entry.PSIsContainer -and $entry.Name -cne 'scan.lease') {
            $digest = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash
        }
        '{0}|{1}|{2}|{3}' -f $entry.Name, $entry.Attributes, $entry.LastWriteTimeUtc.Ticks, $digest
    }
}

function Test-StoreLeaf([string]$Root, [string]$Leaf) {
    # Enumerate the held directory without opening the exclusively held file.
    @([IO.Directory]::EnumerateFileSystemEntries($Root, $Leaf) |
        Where-Object { [IO.Path]::GetFileName($_) -ceq $Leaf }).Count -eq 1
}

function Read-Transition([string]$Coordination) {
    $fields = [IO.File]::ReadAllText((Join-Path $Coordination 'transition.ready')).Split('|')
    Assert-Fixture ($fields.Count -eq 5 -and $fields[3].EndsWith('.save-stage') -and
        $fields[4] -cmatch '^[0-9A-F]{8}/[0-9A-F]{16}/[0-9A-F]{16}$') 'The held native transition did not report an exact file identity.'
    @{
        Transition = $fields[0]
        Request = [guid]::ParseExact($fields[1], 'D')
        Attempt = [guid]::ParseExact($fields[2], 'D')
        Stage = $fields[3]
        FileIdentity = $fields[4]
    }
}

function New-FixturePackage {
    $bin = Join-Path $package 'bin'
    $null = [IO.Directory]::CreateDirectory($package)
    Copy-Item -LiteralPath (Join-Path $PackageRoot 'bin') -Destination $bin -Recurse
    foreach ($file in 'SaveRecoveryFixtureBoundary.cs', 'ProtectedSavePrimitiveProbe.cs') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $bin
    }
    $encoding = [Text.UTF8Encoding]::new($false)
    $eol = [string][char]10
    $savePath = Join-Path $bin 'AssessmentDocuments.cs'
    $source = [IO.File]::ReadAllText($savePath)
    $before = 'if (directory.CommitChild(stage, approval.Leaf))'
    $after = 'PublishRecord(directory, prefix + ".save-done", Encode(admission, intent, "Published", identity));'
    foreach ($anchor in $before, $after) {
        Assert-Fixture ([regex]::Matches($source, [regex]::Escape($anchor)).Count -eq 1) 'The expected Save transition is absent or ambiguous.'
    }
    $source = $source.Replace($before,
        'SaveRecoveryFixtureBoundary.Pause("BeforeRename", directory, admission, stageName, identity);' +
        $eol + '                        ' + $before)
    $source = $source.Replace($after,
        'SaveRecoveryFixtureBoundary.Pause("AfterRename", directory, admission, stageName, identity);' +
        $eol + '                            ' + $after + $eol +
        '                            SaveRecoveryFixtureBoundary.Pause("AfterTerminal", directory, admission, stageName, identity);')
    [IO.File]::WriteAllText($savePath, $source, $encoding)

    $hostPath = Join-Path $bin 'AssessmentHost.ps1'
    $source = [IO.File]::ReadAllText($hostPath)
    $anchor = '[IO.Path]::Combine($PSScriptRoot, ''AssessmentDocuments.cs'')'
    Assert-Fixture ([regex]::Matches($source, [regex]::Escape($anchor)).Count -eq 1) 'The Class loader did not identify the artifact Save source.'
    $source = $source.Replace($anchor, $anchor + $eol +
        '            [IO.Path]::Combine($PSScriptRoot, ''SaveRecoveryFixtureBoundary.cs'')' + $eol +
        '            [IO.Path]::Combine($PSScriptRoot, ''ProtectedSavePrimitiveProbe.cs'')')
    [IO.File]::WriteAllText($hostPath, $source, $encoding)
}

if ($PrepareOnly) {
    Assert-Fixture ($Role -ceq 'Parent' -and -not (Test-Path -LiteralPath $FixtureRoot)) 'Use an unused overlay compile root.'
    $null = [IO.Directory]::CreateDirectory($FixtureRoot)
    try {
        New-FixturePackage
        . (Join-Path $package 'bin/ADAnalyzer.ps1')
        Initialize-ADAnalyzerAssessmentTypes
        $origin = $null
        $artifact = [ADAnalyzer.Assessment.ProtectedSavePrimitiveProbe]::PrepareSynthetic([ref]$origin)
        Assert-Fixture ($artifact.ArtifactId -ceq 'save-probe-artifact' -and $artifact.GetBytes().Length -gt 0) 'The isolated package path did not load the synthetic artifact.'
        Write-Output 'PASS portable Save recovery overlay compiled and prepared issued evidence'
    }
    finally { Remove-Item -LiteralPath $FixtureRoot -Recurse -Force }
    return
}

Assert-Fixture ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) 'The Save recovery fixture requires local Windows NTFS.'

if ($Role -ne 'Parent') {
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:ADANALYZER_SAVE_FIXTURE_GATE = if ($Role -in 'BeforeRename', 'AfterRename', 'AfterTerminal') { $Role } else { '' }
    . (Join-Path $package 'bin/ADAnalyzer.ps1')
    Initialize-ADAnalyzerAssessmentTypes

    if ($Role -ceq 'Seed') {
        $origin = $null
        $artifact = [ADAnalyzer.Assessment.ProtectedSavePrimitiveProbe]::PrepareSynthetic([ref]$origin)
        [IO.File]::WriteAllBytes($seedPath, $artifact.GetBytes())
        Write-Output $markers.Seed
        return
    }

    $coordination = Join-Path $FixtureRoot $Scenario
    $store = Join-Path $coordination 'protected store'
    $selection = [IO.File]::ReadAllText((Join-Path $coordination 'approved request.json')) | ConvertFrom-Json
    $bytes = [IO.File]::ReadAllBytes($seedPath)
    $request = [guid]::ParseExact($selection.RequestId, 'D')
    $expiryTicks = [long]::Parse($selection.ValidThroughUtcTicks, [Globalization.NumberStyles]::None,
        [Globalization.CultureInfo]::InvariantCulture)
    $expiry = [DateTimeOffset]::new($expiryTicks, [TimeSpan]::Zero)
    function New-ApprovedSave([guid]$Request, [string]$Sid) {
        [ADAnalyzer.Assessment.ArtifactSaveApproval]::new($Request, $selection.ArtifactId,
            $selection.ArtifactVersion, $selection.Sha256, $selection.Destination, $Sid, $expiry)
    }
    $approval = New-ApprovedSave $request $selection.OwnerSid
    $artifact = [ADAnalyzer.Assessment.SaveRecoveryFixtureBoundary]::ReadSeed($bytes, $selection.Sha256)
    $env:ADANALYZER_SAVE_FIXTURE_COORDINATION = $coordination
    $path = $approval.Destination

    if ($Role -ceq 'Competitor') {
        $identity = [ADAnalyzer.Assessment.SaveRecoveryFixtureBoundary]::CreateCompetingFile($store, $leaf, $bytes)
        [IO.File]::WriteAllText((Join-Path $coordination 'competitor.identity'), $identity)
        Write-Output $markers.Competitor
        return
    }

    if ($Role -ceq 'Skipped') {
        [void][ADAnalyzer.Assessment.Documents]::Save($artifact, $approval)
        Write-Output $markers.Writer
        return
    }
    if ($Role -cin 'AfterRename', 'AfterTerminal') {
        [void][ADAnalyzer.Assessment.Documents]::Save($artifact, $approval)
        throw 'The original process returned from the held publication barrier.'
    }

    if ($Role -cin 'Acknowledged', 'BeforeRename') {
        $result = [ADAnalyzer.Assessment.Documents]::Save($artifact, $approval)
        Assert-Fixture ($result.RequestId -eq $request -and $result.AttemptId -is [guid] -and
            $result.DestinationState -ceq 'ApprovedBytes') 'The synchronous caller did not receive the selected result.'
        if ($Role -ceq 'Acknowledged') {
            Assert-Fixture ($result.Outcome -ceq 'Published' -and $result.PublicationAttributed) 'The acknowledged Save had no attribution.'
            [IO.File]::WriteAllText((Join-Path $coordination 'acknowledged.attempt'), $result.AttemptId.ToString('D'))
        }
        else {
            $witness = Read-Transition $coordination
            Assert-Fixture ($result.AttemptId -eq $witness.Attempt -and $result.Outcome -ceq 'Conflict' -and
                -not $result.PublicationAttributed) 'The losing writer attributed the competitor or changed the attempt.'
        }
        Write-Output $markers.Writer
        return
    }

    $initialFiles = @(Get-StoreWitness $store)
    $initial = $initialFiles -join '|'
    $current = [ADAnalyzer.Assessment.Documents]::InspectSave($approval)
    Assert-Fixture ($current.RequestId -eq $request -and $current.AttemptId -is [guid] -and
        $current.AttemptId -ne [guid]::Empty -and $current.DestinationState -ceq 'ApprovedBytes' -and
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq $selection.Sha256 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq [Convert]::ToBase64String($bytes)) (
        'Fresh authorized readback did not preserve the exact original, request and destination bytes.'
    )

    $prefix = $request.ToString('N')
    $done = Join-Path $store ($prefix + '.save-done')
    $claim = Join-Path $store 'active.artifact-save'
    $recoveryApproval = $approval
    if ($Role -cin 'ReadAcknowledged', 'ReadSkipped') {
        Assert-Fixture ($current.Outcome -ceq 'Published' -and $current.PublicationAttributed -and
            [IO.File]::Exists($done) -and -not [IO.File]::Exists($claim)) 'The terminal publication was not independently recovered.'
        $ackPath = Join-Path $coordination 'acknowledged.attempt'
        if ($Role -ceq 'ReadAcknowledged') {
            Assert-Fixture ($current.AttemptId -eq [guid]::ParseExact([IO.File]::ReadAllText($ackPath), 'D')) (
                'Fresh recovery changed the historically acknowledged attempt.'
            )
        }
        else {
            Assert-Fixture (-not [IO.File]::Exists($ackPath)) 'The skipped-result case wrote a caller acknowledgment.'
        }
    }
    elseif ($Role -ceq 'ReadTerminal') {
        $witness = Read-Transition $coordination
        $actual = [ADAnalyzer.Assessment.SaveRecoveryFixtureBoundary]::ReadFileIdentity($store, $leaf)
        Assert-Fixture ($witness.Transition -ceq 'AfterTerminal' -and $witness.Attempt -eq $current.AttemptId -and
            $witness.Request -eq $request -and $current.Outcome -ceq 'Published' -and $current.PublicationAttributed -and
            [IO.File]::Exists($done) -and [IO.File]::Exists($claim) -and $actual -ceq $witness.FileIdentity) (
            'Read-only recovery failed to observe the exact terminal result and preserve its leftover claim.'
        )
        $expired = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new($request, $selection.ArtifactId,
            $selection.ArtifactVersion, $selection.Sha256, $selection.Destination, $selection.OwnerSid,
            [DateTimeOffset]::UtcNow.AddMinutes(-1))
        Assert-Refusal { [ADAnalyzer.Assessment.Documents]::Save($artifact, $expired) } 'approval is no longer current'
        $historical = [ADAnalyzer.Assessment.Documents]::InspectSave($expired)
        Assert-Fixture ($historical.AttemptId -eq $current.AttemptId -and $historical.PublicationAttributed -and
            (@(Get-StoreWitness $store) -join '|') -ceq $initial) (
            'Expired permission either obscured settled readback or changed protected state.'
        )
        $recoveryApproval = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new($request, $selection.ArtifactId,
            $selection.ArtifactVersion, $selection.Sha256, $selection.Destination, $selection.OwnerSid,
            $expiry.AddMinutes(5))
        $initial = @($initialFiles | Where-Object { $_ -cnotlike 'active.artifact-save|*' }) -join '|'
    }
    else {
        $witness = Read-Transition $coordination
        $actual = [ADAnalyzer.Assessment.SaveRecoveryFixtureBoundary]::ReadFileIdentity($store, $leaf)
        Assert-Fixture ($witness.Attempt -eq $current.AttemptId -and $witness.Request -eq $request -and
            -not $current.PublicationAttributed -and -not [IO.File]::Exists((Join-Path $store $witness.Stage))) (
            'Current approved bytes were attributed without the protected outcome of the exact attempt.'
        )
        if ($Role -ceq 'ReadUnresolved') {
            Assert-Fixture ($witness.Transition -ceq 'AfterRename' -and $current.Outcome -ceq 'Unresolved' -and
                $actual -ceq $witness.FileIdentity -and -not [IO.File]::Exists($done) -and [IO.File]::Exists($claim)) (
                'The real rename lost its original physical identity or gained unwarranted historical attribution.'
            )
            $fresh = New-ApprovedSave ([guid]::NewGuid()) $selection.OwnerSid
            Assert-Refusal { [ADAnalyzer.Assessment.Documents]::Save($artifact, $fresh) } 'retains an unresolved artifact Save'
        }
        else {
            $other = [IO.File]::ReadAllText((Join-Path $coordination 'competitor.identity'))
            Assert-Fixture ($witness.Transition -ceq 'BeforeRename' -and $current.Outcome -ceq 'Conflict' -and
                [IO.File]::Exists($done) -and -not [IO.File]::Exists($claim) -and
                $actual -ceq $other -and $actual -cne $witness.FileIdentity) 'The independent competing file identity was overwritten.'
        }
    }

    $wrongOwner = New-ApprovedSave $request 'S-1-0-0'
    Assert-Refusal { [ADAnalyzer.Assessment.Documents]::InspectSave($wrongOwner) } 'approved originating Windows identity'
    $wrongRequest = New-ApprovedSave ([guid]::NewGuid()) $selection.OwnerSid
    Assert-Refusal { [ADAnalyzer.Assessment.Documents]::InspectSave($wrongRequest) } 'exact artifact Save attempt was not found'
    $wrongLeaf = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new($request, $selection.ArtifactId,
        $selection.ArtifactVersion, $selection.Sha256, (Join-Path $store 'different.json'),
        $selection.OwnerSid, $expiry)
    Assert-Refusal { [ADAnalyzer.Assessment.Documents]::InspectSave($wrongLeaf) } 'different assessment intent'
    $foreignStore = Join-Path $coordination 'other protected store'
    $encryptedAdmission = [IO.File]::ReadAllBytes((Join-Path $store ($prefix + '.save')))
    $null = [ADAnalyzer.Assessment.SaveRecoveryFixtureBoundary]::CreateCompetingFile(
        $foreignStore, ($prefix + '.save'), $encryptedAdmission
    )
    $wrongStore = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new($request, $selection.ArtifactId,
        $selection.ArtifactVersion, $selection.Sha256, (Join-Path $foreignStore $leaf),
        $selection.OwnerSid, $expiry)
    Assert-Refusal { [ADAnalyzer.Assessment.Documents]::InspectSave($wrongStore) } 'different Windows identity or local store'
    $same = [ADAnalyzer.Assessment.Documents]::Save($artifact, $recoveryApproval)
    Assert-Fixture ($same.AttemptId -eq $current.AttemptId -and $same.Outcome -ceq $current.Outcome -and
        $same.PublicationAttributed -eq $current.PublicationAttributed -and
        (@(Get-StoreWitness $store) -join '|') -ceq $initial) (
        'Independent readback or exact replay changed persisted state, current bytes or ownership.'
    )
    if ($Role -ceq 'ReadTerminal') {
        Assert-Fixture (-not [IO.File]::Exists($claim) -and
            [ADAnalyzer.Assessment.SaveRecoveryFixtureBoundary]::ReadFileIdentity($store, $leaf) -ceq $witness.FileIdentity) (
            'Recovery did not release only its exact claim while retaining the physical artifact.'
        )
    }
    Write-Output $markers[$Role]
    return
}

$engine = (Get-Process -Id $PID).Path
$fixturePath = $MyInvocation.MyCommand.Path
$children = [Collections.Generic.List[Diagnostics.Process]]::new()

function Start-FixtureChild([string]$ChildRole, [string]$ChildScenario) {
    $log = Join-Path $FixtureRoot ($ChildRole + '-' + $ChildScenario)
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -PackageRoot "{1}" -FixtureRoot "{2}" -Role {3} -Scenario "{4}"' -f
        $fixturePath, $PackageRoot, $FixtureRoot, $ChildRole, $ChildScenario
    $launch = @{
        FilePath = $engine
        ArgumentList = $arguments
        PassThru = $true
        RedirectStandardOutput = $log + '.out'
        RedirectStandardError = $log + '.err'
    }
    $child = Start-Process @launch
    $children.Add($child)
    # Cache the process handle before exit on Windows PowerShell 5.1.
    $null = $child.Handle
    @{ Child = $child; Log = $log }
}

function Assert-FixtureChild($Entry, [string]$Marker) {
    $child = $Entry.Child
    Assert-Fixture ($child.WaitForExit(90000)) ('Timed out waiting for ' + $Entry.Log)
    $child.WaitForExit()
    $output = @([IO.File]::ReadAllLines($Entry.Log + '.out'))
    if ($child.ExitCode -ne 0 -or @($output | Where-Object { $_ -ceq $Marker }).Count -ne 1) {
        throw ('Child did not prove its outcome. ' + [IO.File]::ReadAllText($Entry.Log + '.err'))
    }
}

function Wait-Transition($Entry, [string]$Coordination) {
    $child = $Entry.Child
    $path = Join-Path $Coordination 'transition.ready'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($path) -and -not $child.HasExited) {
        Assert-Fixture ($watch.Elapsed.TotalSeconds -lt 80) 'The native Save transition was never witnessed.'
        Start-Sleep -Milliseconds 25
    }
    if ($child.HasExited) {
        throw ('The held writer exited early. ' + [IO.File]::ReadAllText($Entry.Log + '.err'))
    }
    Read-Transition $Coordination
}

Assert-Fixture (-not (Test-Path -LiteralPath $FixtureRoot)) 'Use an unused disposable fixture directory.'
$null = [IO.Directory]::CreateDirectory($FixtureRoot)
try {
    New-FixturePackage
    Assert-FixtureChild (Start-FixtureChild Seed seed) $markers.Seed
    $payload = [IO.File]::ReadAllText($seedPath) | ConvertFrom-Json
    $digest = (Get-FileHash -LiteralPath $seedPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Fixture ($payload.artifactId -ceq 'save-probe-artifact' -and $payload.artifactVersion -ceq 'fixture-v1' -and
        $payload.subjectGuid -ceq 'b6c4d7e2-5e0a-4810-9d08-de6488ab322f' -and
        $payload.recordedOutcome -ceq 'Finding' -and $payload.recordedReason -ceq 'PasswordNeverExpiresSet') (
        'Independent approval did not match the expected issued synthetic artifact.'
    )

    $sid = Get-FixtureSid
    foreach ($name in 'acknowledged', 'skipped', 'stopped', 'competing', 'terminal') {
        $coordination = Join-Path $FixtureRoot $name
        $store = Join-Path $coordination 'protected store'
        New-PrivateStore $store
        New-PrivateStore (Join-Path $coordination 'other protected store')
        $descriptor = [ordered]@{
            RequestId = [guid]::NewGuid().ToString('D')
            ArtifactId = 'save-probe-artifact'
            ArtifactVersion = 'fixture-v1'
            Sha256 = $digest
            Destination = Join-Path $store $leaf
            OwnerSid = $sid.Value
            ValidThroughUtcTicks = [DateTimeOffset]::UtcNow.AddMinutes(25).UtcTicks.ToString(
                [Globalization.CultureInfo]::InvariantCulture
            )
        }
        [IO.File]::WriteAllText((Join-Path $coordination 'approved request.json'), ($descriptor | ConvertTo-Json -Compress))
    }

    Assert-FixtureChild (Start-FixtureChild Acknowledged acknowledged) $markers.Writer
    Assert-FixtureChild (Start-FixtureChild ReadAcknowledged acknowledged) $markers.ReadAcknowledged
    Assert-FixtureChild (Start-FixtureChild Skipped skipped) $markers.Writer
    Assert-FixtureChild (Start-FixtureChild ReadSkipped skipped) $markers.ReadSkipped

    $entry = Start-FixtureChild AfterRename stopped
    $coordination = Join-Path $FixtureRoot 'stopped'
    $witness = Wait-Transition $entry $coordination
    $store = Join-Path $coordination 'protected store'
    $prefix = $witness.Request.ToString('N')
    Assert-Fixture ($witness.Transition -ceq 'AfterRename' -and (Test-StoreLeaf $store $leaf) -and
        -not (Test-StoreLeaf $store $witness.Stage) -and
        [IO.File]::Exists((Join-Path $store ($prefix + '.save-staged'))) -and
        -not [IO.File]::Exists((Join-Path $store ($prefix + '.save-done'))) -and -not $entry.Child.HasExited) (
        'The paused native writer did not hold the renamed file before terminal recording.'
    )
    $entry.Child.Kill()
    Assert-Fixture ($entry.Child.WaitForExit(10000)) 'The exact held fixture process did not exit.'
    Assert-FixtureChild (Start-FixtureChild ReadUnresolved stopped) $markers.ReadUnresolved

    $coordination = Join-Path $FixtureRoot 'competing'
    $store = Join-Path $coordination 'protected store'
    $relocated = Join-Path $coordination 'displaced store'
    # Calibrate that this fixture can move its own store before a writer holds it.
    [IO.Directory]::Move($store, $relocated)
    [IO.Directory]::Move($relocated, $store)
    $entry = Start-FixtureChild BeforeRename competing
    $witness = Wait-Transition $entry $coordination
    Assert-Fixture ($witness.Transition -ceq 'BeforeRename' -and
        (Test-StoreLeaf $store $witness.Stage) -and -not (Test-StoreLeaf $store $leaf)) (
        'The competing actor did not start after the durable protected stage.'
    )
    $moveFailure = $null
    try {
        [IO.Directory]::Move($store, $relocated)
    }
    catch {
        $moveFailure = $_.Exception.GetBaseException()
    }
    Assert-Fixture (($moveFailure -is [IO.IOException] -or $moveFailure -is [UnauthorizedAccessException]) -and
        [IO.Directory]::Exists($store) -and -not [IO.Directory]::Exists($relocated) -and -not $entry.Child.HasExited) (
        'The held Save allowed the approved physical destination directory to move.'
    )
    Assert-FixtureChild (Start-FixtureChild Competitor competing) $markers.Competitor
    Assert-Fixture (-not $entry.Child.HasExited) 'The original writer exited before atomic no-replace.'
    [IO.File]::WriteAllText((Join-Path $coordination 'transition.release'), 'release')
    Assert-FixtureChild $entry $markers.Writer
    Assert-FixtureChild (Start-FixtureChild ReadConflict competing) $markers.ReadConflict

    $entry = Start-FixtureChild AfterTerminal terminal
    $coordination = Join-Path $FixtureRoot 'terminal'
    $witness = Wait-Transition $entry $coordination
    $store = Join-Path $coordination 'protected store'
    Assert-Fixture ($witness.Transition -ceq 'AfterTerminal' -and (Test-StoreLeaf $store $leaf) -and
        [IO.File]::Exists((Join-Path $store ($witness.Request.ToString('N') + '.save-done'))) -and
        [IO.File]::Exists((Join-Path $store 'active.artifact-save'))) (
        'The test did not witness the terminal record while the original process owned the claim.'
    )
    $entry.Child.Kill()
    Assert-Fixture ($entry.Child.WaitForExit(10000)) 'The exact terminal witness process did not exit.'
    Assert-FixtureChild (Start-FixtureChild ReadTerminal terminal) $markers.ReadTerminal

    foreach ($marker in 'ReadAcknowledged', 'ReadSkipped', 'ReadUnresolved', 'ReadConflict', 'ReadTerminal', 'HeldDestination') {
        Write-Output $markers[$marker]
    }
}
finally {
    foreach ($child in $children) {
        try {
            if (-not $child.HasExited) {
                $child.Kill()
                Assert-Fixture ($child.WaitForExit(10000)) 'A fixture-owned process did not exit during cleanup.'
            }
        }
        finally { $child.Dispose() }
    }
    Remove-Item -LiteralPath $FixtureRoot -Recurse -Force
}
