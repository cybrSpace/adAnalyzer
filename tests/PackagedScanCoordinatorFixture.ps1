[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [Parameter(Mandatory)][switch]$HostedIdentityFixture,
    [switch]$WaitForPackageChecks,
    [switch]$DevelopmentChecks,
    [ValidateSet('Missing','Receipt')][string]$JournalFault,
    [ValidateSet('Left','Right')][string]$JournalClaim,
    [switch]$RecoverSaved,
    [switch]$ObserveReport,
    [switch]$CrashBroker,
    [ValidateSet('CurrentUser', 'AllUsers')][string]$SignedBroker,
    [string]$InstallerInputs,
    [string]$CrashOperator,
    [string]$CrashStore,
    [guid]$CrashRoute = [guid]::Empty,
    [guid]$CrashCheckpoint = [guid]::Empty,
    [string]$CrashApprovalTime,
    [guid]$CrashOccurrence = [guid]::Empty,
    [guid]$CrashWaiter = [guid]::Empty,
    [string]$CrashDueTime,
    [string]$CrashStorageSha256,
    [string]$FaultPeer
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-CoordinatorFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

Assert-CoordinatorFixture ($HostedIdentityFixture -and
    [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and [Environment]::Is64BitProcess -and
    $env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted' -and
    $env:RUNNER_OS -ceq 'Windows' -and $env:GITHUB_REPOSITORY -ieq 'cybrSpace/adAnalyzer' -and
    $env:GITHUB_RUN_ID -cmatch '^\d+$' -and $env:GITHUB_EVENT_NAME -cin 'pull_request', 'push' -and
    -not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) (
    'The coordinator identity fixture requires an explicitly opted-in disposable GitHub-hosted Windows job.'
)

function Assert-OrdinaryDirectory([string]$Path) {
    $directory = [IO.DirectoryInfo]::new($Path)
    while ($null -ne $directory) {
        Assert-CoordinatorFixture ($directory.Exists -and
            ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) (
            'The coordinator fixture requires ordinary directory ancestors.'
        )
        $directory = $directory.Parent
    }
}

function Assert-OwnedFixtureTree([string]$Path) {
    Assert-OrdinaryDirectory $Path
    $remaining = [Collections.Generic.Stack[string]]::new()
    $remaining.Push($Path)
    while ($remaining.Count -gt 0) {
        foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($remaining.Pop())) {
            $attributes = [IO.File]::GetAttributes($child)
            Assert-CoordinatorFixture (($attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) (
                'The disposable coordinator fixture tree contains an unexpected reparse point.'
            )
            if (($attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                $remaining.Push($child)
            }
        }
    }
}

$temporary = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\') + '\'
$fixtureParent = [IO.Path]::GetDirectoryName($FixtureRoot)
Assert-CoordinatorFixture ([IO.Path]::GetFullPath($FixtureRoot) -ceq $FixtureRoot -and
    $FixtureRoot.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase)) (
    'The coordinator fixture root must be an exact new path in the hosted runner temporary directory.'
)
Assert-OrdinaryDirectory $fixtureParent
Assert-CoordinatorFixture (-not [IO.Directory]::Exists($FixtureRoot) -and -not [IO.File]::Exists($FixtureRoot)) (
    'The coordinator identity fixture root already exists.'
)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $ownerSid = $identity.User
    Assert-CoordinatorFixture ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) (
        'The disposable coordinator identity fixture needs the provisioned hosted administrator.'
    )
}
finally {
    $identity.Dispose()
}

$osModules = Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/Modules'
$accountModule = Join-Path $osModules 'Microsoft.PowerShell.LocalAccounts'
$null = Import-Module -Name $accountModule -PassThru -ErrorAction Stop
Add-Type -LiteralPath (Join-Path $PSScriptRoot 'ScanCoordinatorFixtureState.cs') -ErrorAction Stop

$accounts = [Collections.Generic.List[object]]::new()
$children = [Collections.Generic.List[object]]::new()
$foregroundClients = [Collections.Generic.List[object]]::new()
$foregroundStorage = $false
$foregroundReceipts = @()
$pilotDrained = $true
$cutoverStores = [Collections.Generic.List[object]]::new()
$engine = (Get-Process -Id $PID).Path
$desktopClient = $null
$compilerRoot = $null
$compilerRootOwned = $false
$compilerDirectories = @{}
$runMarker = 'ADAnalyzer ' + [guid]::NewGuid().ToString('N')
$coordinator = $null
$module = $null
$credentials = [Collections.Generic.List[pscredential]]::new()
$storagePath = $null
$storageOwned = $false
$rootOwned = $false
$settlementObserved = $false
$stallPending = $false
$crashAttempted = $false
$orphanObserved = $false
$scheduledCrashStorage = $false
$primaryFailure = $null
$requestA = [guid]::Empty
$requestB = [guid]::Empty
$requestBResume = [guid]::Empty
$requestDomain = [guid]::Empty
$controlRequests = [Collections.Generic.List[guid]]::new()
$requestScheduled = [guid]::Empty
$requestExpiredSchedule = [guid]::Empty
$requestCancelledSchedule = [guid]::Empty
$requestExpiredWaiter = [guid]::Empty
$requestAfterScheduledCancellation = [guid]::Empty
$requestFamilies = [guid]::Empty
$requestScheduledFamilies = [guid]::Empty
$requestInteractiveInventory = [guid]::Empty
$requestScheduledInventory = [guid]::Empty
$originalModulePath = $env:PSModulePath
$originalCachePath = $env:PSModuleAnalysisCachePath
$originalDrive = $env:ADPS_LoadDefaultDrive

function New-CoordinatorDirectory([string]$Path, [Security.Principal.SecurityIdentifier[]]$Readers,
    [Security.Principal.SecurityIdentifier]$Writer, [switch]$ShallowRead) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($ownerSid)
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $propagate = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($ownerSid, $full, $inherit, $propagate, $allow))
    $readerInheritance = if ($ShallowRead) { [Security.AccessControl.InheritanceFlags]::None } else { $inherit }
    foreach ($reader in $Readers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($reader,
                [Security.AccessControl.FileSystemRights]::ReadAndExecute, $readerInheritance, $propagate, $allow))
    }
    if ($null -ne $Writer) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($Writer, $full, $inherit, $propagate, $allow))
    }
    [ScanCoordinatorFixtureState]::CreateOwnedDirectory($Path, $acl.GetSecurityDescriptorBinaryForm())
}

function Get-IssuedFixturePair([guid]$FirstId, [guid]$SecondId) {
    # The disposable fixed root may contain only this mode and the exact completed receipts.
    Assert-OrdinaryDirectory $storagePath
    $issuedFiles = @(Get-ChildItem -LiteralPath $storagePath -Force)
    $firstFile = @($issuedFiles | Where-Object { $_.Name.EndsWith('-' + $FirstId.ToString('N') + '.receipt', [StringComparison]::Ordinal) })
    Assert-CoordinatorFixture ($firstFile.Count -eq 1 -and
        $firstFile[0].Name -cmatch '^complete-[0-9a-f]{32}-[0-9a-f]{32}\.receipt$') 'Missing exact issued receipt.'
    $batch = [guid]::ParseExact($firstFile[0].Name.Substring(9, 32), 'N')
    $expectedFiles = @('scan.lease', 'coordinator.ready', 'coordinator.batches', $firstFile[0].Name,
        ('complete-' + $batch.ToString('N') + '-' + $SecondId.ToString('N') + '.receipt'))
    foreach ($extra in $args) {
        Assert-CoordinatorFixture ($extra -is [guid]) 'Expected an issued request ID.'
        if ($extra -ne [guid]::Empty) {
            $expectedFiles += 'complete-' + $batch.ToString('N') + '-' + $extra.ToString('N') + '.receipt'
        }
    }
    Assert-CoordinatorFixture ($batch -ne [guid]::Empty -and $issuedFiles.Count -eq $expectedFiles.Count -and
        @($issuedFiles | Where-Object {
            $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin $expectedFiles
        }).Count -eq 0) 'Unrecognized child in the fresh issued fixture store.'
    [pscustomobject]@{ Batch = $batch; Files = $issuedFiles; First = $firstFile; Names = $expectedFiles }
}

function New-ProfileAuthority([ADAnalyzer.Assessment.CatalogApproval[]]$Approved) {
    $type = [ScanCoordinatorFixtureState].Assembly.GetType('SyntheticProfileAuthority`1', $true)
    $closed = $type.MakeGenericType([type[]]@([ADAnalyzer.Assessment.CatalogApproval]))
    $witness = [Activator]::CreateInstance($closed)
    $witness.Approved = $Approved
    @{
        Witness = $witness
        Authority = [ADAnalyzer.Assessment.ProfileAuthority]::new($witness.Reader, $witness.Publisher)
    }
}

function New-OperatorRoster($RouteA, $RouteB) {
    $type = [ScanCoordinatorFixtureState].Assembly.GetType('CoordinatorRoster`3', $true)
    $closed = $type.MakeGenericType([type[]]@(
        [ADAnalyzer.Assessment.OperatorRequest], [ADAnalyzer.Assessment.OperatorGrant], [ADAnalyzer.Assessment.CatalogApproval]
    ))
    $roster = [Activator]::CreateInstance($closed)
    $roster.SidA = $a.Sid.Value
    $roster.SidB = $b.Sid.Value
    $roster.Revision = [guid]::NewGuid()
    $roster.RouteA = $RouteA.Id
    $roster.RouteB = $RouteB.Id
    $roster
}

function Assert-OperatorRefusal([scriptblock]$Action, [string]$Expected) {
    $failure = $null
    try { & $Action }
    catch { $failure = $_.Exception.GetBaseException() }
    Assert-CoordinatorFixture ($failure -is [InvalidOperationException] -and $failure.Message -ceq $Expected) (
        'Missing operator boundary refusal. Expected ' + $Expected
    )
}

function Assert-OperatorMode($Left, $Right, [bool]$Restricted) {
    # A store cannot be upgraded or downgraded by selecting a different broker.
    $seal = [IO.Path]::Combine($storagePath, 'coordinator.ready')
    $original = [Convert]::ToBase64String([IO.File]::ReadAllBytes($seal))
    if ($Restricted) {
        Assert-OperatorRefusal { [ADAnalyzer.Assessment.ScanCoordinator]::InitializeStorage() } (
            'Finish the approved coordinator storage transition.'
        )
        Assert-OperatorRefusal { [ADAnalyzer.Assessment.ScanCoordinator]::InitializeIssuedStorage() } (
            'Issued requests require fresh coordinator storage.'
        )
        Assert-OperatorRefusal { [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage() } (
            'Issued coordinator storage cannot accept scheduled occurrences.'
        )
        $other = [ADAnalyzer.Assessment.ScanCoordinator]::new()
    }
    else {
        Assert-OperatorRefusal { [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage() } (
            'Issued requests require fresh coordinator storage.'
        )
        $roster = New-OperatorRoster $Left $Right
        $other = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    }
    try {
        $other.RegisterScan($Left.Id, $a.Sid.Value, $Left.Assessment, $Left.Plan, $Left.Credential)
        Assert-OperatorRefusal { $other.StartListening() } (
            'The coordinator storage requires its original operator access mode.'
        )
    }
    finally { $other.Dispose() }
    Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($seal)) -ceq $original) (
        'The rejected startup changed the protected coordinator mode.'
    )
    Assert-SyntheticTrace ''
}

function Assert-RosterReads([string]$Expected) {
    $actual = [Collections.Generic.List[string]]::new()
    [string]$item = ''
    while ($roster.Calls.TryDequeue([ref]$item)) { $actual.Add($item) }
    Assert-CoordinatorFixture (($actual -join '|') -ceq $Expected) (
        'Unexpected roster consultations for ' + $roster.Mode + ' (' + ($actual -join '|') + ').'
    )
}

function Test-CatalogSummaryFrame($Definition, $Row, $Issued) {
    $profile = $Definition.Clone()
    $inactive = $profile.Rules[0].Clone()
    $inactive.enabled = $false
    $profile.Rules = @($inactive)
    $owner = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($profile).Assessment
    $inventory = $owner.Scan($owner.Plan(), @($Row))
    $flags = [Reflection.BindingFlags]'Static,NonPublic'
    $type = [ADAnalyzer.Assessment.CatalogSummary]
    $route = [guid]::NewGuid()
    $id = [guid]::NewGuid()
    foreach ($evaluation in $inventory, $Issued) {
        $summary = $type.GetMethod('Capture', $flags).Invoke($null, @($route, $id, $evaluation))
        $frame = $type.GetMethod('Encode', $flags).Invoke($null, @($summary))
        $decode = $type.GetMethod('Decode', $flags)
        $answer = $decode.Invoke($null, @($frame, $route, $id))
        if ($evaluation -eq $inventory) {
            Assert-CoordinatorFixture ($answer.EvaluationStatus -ceq 'InventoryOnly' -and
                $answer.Decisions -eq 0 -and $inventory.Evidence.Observed -eq 1) 'Valid inventory lost its observation.'
            continue
        }
        Assert-CoordinatorFixture ($answer.EvaluationStatus -ceq 'Complete' -and $answer.Decisions -eq 1 -and
            $answer.Findings -eq 1) 'Expected a complete finding before changing only its status.'
        $frame[34] = 2
        $refused = $false
        try { $null = $decode.Invoke($null, @($frame, $route, $id)) }
        catch { $refused = $_.Exception.GetBaseException() -is [IO.InvalidDataException] }
        Assert-CoordinatorFixture $refused 'An inventory-only summary cannot contain an issued decision.'
    }
}

function New-OperatorCatalog {
    $rule = (Import-PowerShellDataFile -LiteralPath (Join-Path $PackageRoot 'profiles/Catalog-ResultantPolicy-01.psd1')).Rules[0]
    Assert-CoordinatorFixture ($rule.id -ceq 'account.expiry.flag') 'The catalog fixture needs the original check.'
    $definition = @{ ProfileId = 'synthetic'; ScopeId = 'approved'; ReaderViewId = 'reader'; Families = @('User'); Rules = @($rule) }
    $bindings = @{ User = @{ SourceId = 'authority-target'; AuthorityId = 'independent' } }
    $data = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'authority-target'; Rows = [hashtable[]]@(
        @{ Family = 'User'; SubjectId = 'u1'; EvidenceId = 'e1'; Qualified = $true; ScopeId = 'approved'; ReaderViewId = 'reader'
            Facts = @{ enabled = $true; passwordNeverExpires = $true } }
    ) } }
    @{ Definition = $definition; Bindings = $bindings; Data = $data }
}

function Assert-CatalogCapture($Broker, $Issued, $Request, $Job) {
    Wait-SharedCatalogDrain $Broker
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $evaluation = $Issued.GetType().GetField('EvaluationId', $flags).GetValue($Issued)
    Assert-CoordinatorFixture ([object]::ReferenceEquals($Issued, $Broker.GetCatalogResult($Request)) -and
        $evaluation -notin @([guid]::Empty, $Request, $Issued.Evidence.CollectionId)) 'The issued result changed.'
    foreach ($family in $Issued.Plan.Families) {
        $proof = $Issued.Evidence.Population[$family]
        $expected = $Job.Proofs.Inputs[$family].Grant
        $window = $proof.GetType().GetProperty('Reference', $flags).GetValue($proof, $null)
        $binding = $window.GetType()
        Assert-CoordinatorFixture ($binding.GetField('Source', $flags).GetValue($window) -ceq $expected.SourceId -and
            $binding.GetField('Cohort', $flags).GetValue($window) -ceq $expected.CohortId -and
            $binding.GetField('From', $flags).GetValue($window) -eq $expected.ValidFrom -and
            $binding.GetField('Until', $flags).GetValue($window) -eq $expected.ValidUntil) (
            'The independent reference was lost at catalog issuance.'
        )
    }
    $evaluation
}

function Get-CatalogRecording($Broker, $Job, $Roster, $Request, $Result, $Evaluation) {
    $bindings = [guid[]]@($Job.Id, $Roster.Revision, $Request)
    foreach ($index in 0..2) {
        $other = $bindings.Clone()
        $other[$index] = [guid]::NewGuid()
        Assert-CoordinatorFixture ($null -eq $Broker.GetCatalogCapture($other[0], $other[1], $other[2])) (
            'A substituted catalog binding qualified.'
        )
    }
    $recording = $Broker.GetCatalogCapture($Job.Id, $Roster.Revision, $Request)
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $completed = $recording.CompletedAt
    $binding = $recording.GetType().GetField('Selection', $flags).GetValue($recording)
    $bytes = $recording.GetType().GetMethod('Copy', $flags).Invoke($recording, $null)
    Assert-CoordinatorFixture ($recording.Status -ceq 'Captured' -and
        $recording.GetType().GetField('OperatorSid', $flags).GetValue($recording) -ceq $b.Sid.Value -and
        $recording.GetType().GetField('BrokerSid', $flags).GetValue($recording) -ceq $ownerSid.Value -and
        $recording.GetType().GetField('ReaderSid', $flags).GetValue($recording) -ceq $Roster.ReaderSid -and
        $recording.GetType().GetField('Intent', $flags).GetValue($recording) -ceq $Roster.IntentB -and
        $recording.OperationId -notin @([guid]::Empty, $Request, $Evaluation, $Result.Evidence.CollectionId) -and
        $recording.RequestId -eq $Request -and $recording.Revision -eq $Roster.Revision -and
        $recording.RouteId -eq $Job.Id -and $recording.CollectionId -eq $Result.Evidence.CollectionId -and
        $recording.EvaluationId -eq $Evaluation -and $completed -ne [DateTimeOffset]::MinValue -and
        $binding -cmatch '^Catalog1:\d+:[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=$' -and
        [Text.Encoding]::UTF8.GetString($bytes) -cnotmatch 'S-1-|passwordNeverExpires|private-left|private-right') (
        'A completed capture lost the issuing owner or exposed raw evidence.'
    )
    $mode = $Roster.Mode
    try {
        $Roster.Mode = 'RemoveAtDisclose'
        $refused = $false
        try { $null = $Broker.GetCatalogCapture($Job.Id, $Roster.Revision, $Request) }
        catch { $refused = $_.Exception.GetBaseException() -is [UnauthorizedAccessException] }
        Assert-CoordinatorFixture $refused 'A revoked issuer still received a report.'
    }
    finally { $Roster.Mode = $mode }
    [pscustomobject]@{
        Bytes = $bytes
        Selection = $binding
        Report = $recording
        Bindings = @($Job.Id, $Roster.Revision, $Request, $Result.Evidence.CollectionId, $Evaluation) -join '|'
    }
}

function Assert-RecordedOwner($Capture) {
    # Read again from the detached broker answer after a later operation replaced the slot.
    $reader = $Capture.Report.Read()
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $document.PreserveWhitespace = $true
    try { $document.Load($reader) }
    finally { $reader.Dispose() }
    $issued = $document.DocumentElement
    Assert-CoordinatorFixture ($issued.GetAttribute('Request') -ceq $Capture.Report.RequestId.ToString('D') -and
        $issued.GetAttribute('CompletedAt') -ceq $Capture.Report.CompletedAt.ToString('o', [Globalization.CultureInfo]::InvariantCulture) -and
        $issued.GetAttribute('Operation') -ceq $Capture.Report.OperationId.ToString('D') -and
        $issued.GetAttribute('Evaluation') -ceq $Capture.Report.EvaluationId.ToString('D') -and
        $issued.SelectNodes('Decision').Count -eq [int]$issued.GetAttribute('Decisions') -and
        [Text.Encoding]::UTF8.GetString($Capture.Bytes) -ceq $document.OuterXml) (
        'The production reader did not return the exact original positions and owner after turnover.'
    )
}

function New-RecordedReadObserver {
    # Only a private copy gets probes. The unmodified package runs first in a separate shell.
    $root = Join-Path $FixtureRoot 'recorded-observer'
    $bin = Join-Path $root 'bin'
    New-CoordinatorDirectory $root @() $null
    New-CoordinatorDirectory $bin @() $null
    $source = Join-Path $PackageRoot 'bin'
    [IO.File]::Copy((Join-Path $source 'AssessmentHost.ps1'), (Join-Path $bin 'AssessmentHost.ps1'))
    foreach ($path in [IO.Directory]::GetFiles($source, '*.cs')) {
        [IO.File]::Copy($path, (Join-Path $bin ([IO.Path]::GetFileName($path))))
    }
    $boundaries = @{
        'internal CatalogEvidence(CatalogPlan plan, Func<' = 'Pages'
        'internal CatalogEvidence(CatalogPlan plan, object[]' = 'Rows'
        'internal CatalogResult(CatalogEvidence evidence,' = 'Evaluate'
        'internal DirectoryCollector(' = 'Directory'
        'private AuthorizedDirectoryReader(' = 'Reader'
        'internal static ScanResult Evaluate(Plan plan,' = 'Domain'
        'internal static FileStream Open(string path' = 'Resolve'
        'internal static ArtifactSaveReceipt Execute(' = 'Save'
        'internal ScanCoordinator.SavedCatalog OpenPublished(' = 'Transfer'
        'internal static RecordedReport Create(' = 'Produce'
        'internal static XmlReader ReadReport(' = 'Read'
    }
    $encoding = [Text.UTF8Encoding]::new($false)
    # Every observer must bind once across the copied owners, including methods in different files.
    $bound = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($path in [IO.Directory]::GetFiles($bin, '*.cs')) {
        $code = [IO.File]::ReadAllText($path)
        $before = $bound.Count
        foreach ($signature in $boundaries.Keys) {
            $hits = [regex]::Matches($code, ([regex]::Escape($signature) + '[^{};]*\)\s*\{'))
            foreach ($hit in $hits) {
                Assert-CoordinatorFixture ($hits.Count -eq 1 -and $bound.Add($signature)) ('Rebind the cold observer for ' + $signature)
                $insert = ' RecordedReadProbe.Enter("' + $boundaries[$signature] + '");'
                $code = $code.Insert($hit.Index + $hit.Length, $insert)
            }
        }
        if ($bound.Count -ne $before) { [IO.File]::WriteAllText($path, $code, $encoding) }
    }
    foreach ($signature in $boundaries.Keys) {
        Assert-CoordinatorFixture ($bound.Contains($signature)) ('Rebind the cold observer for ' + $signature)
    }
    # The actual entry points reject inert inputs. The observer must keep the caught attempts.
    $probe = @'

namespace ADAnalyzer.Assessment
{
    using global::System;

    public static class RecordedReadProbe
    {
        private static readonly System.Collections.Concurrent.ConcurrentQueue<string> calls =
            new System.Collections.Concurrent.ConcurrentQueue<string>();

        internal static void Enter(string name)
        {
            calls.Enqueue(name);
            if (name != "Read" && name != "Transfer") throw new InvalidOperationException("Forbidden cold operation.");
        }

        public static string Drain()
        {
            var trace = new System.Collections.Generic.List<string>();
            string item;
            while (calls.TryDequeue(out item)) trace.Add(item);
            return String.Join("|", trace.ToArray());
        }

        public static void Calibrate()
        {
            var none = System.Threading.CancellationToken.None;
            try { new CatalogEvidence(null, null, none, null, null); } catch (InvalidOperationException) { }
            try { new CatalogEvidence(null, (object[])null, none); } catch (InvalidOperationException) { }
            try { new CatalogResult(null, none, false); } catch (InvalidOperationException) { }
            try { new DirectoryCollector(null, null, null, null, null); } catch (InvalidOperationException) { }
            try { new AuthorizedDirectoryReader((Profile)null, null, null); } catch (InvalidOperationException) { }
            try { DomainEvaluation.Evaluate(null, null, null); } catch (InvalidOperationException) { }
            try { ApprovedLocalFile.Open(null); } catch (InvalidOperationException) { }
            try { ArtifactSave.Execute(null, null); } catch (InvalidOperationException) { }
            try { ScanCoordinator.RecordedReport.Create(null, 0); } catch (InvalidOperationException) { }
        }
    }
}
'@
    [IO.File]::AppendAllText((Join-Path $bin 'AssessmentEngine.cs'), [Environment]::NewLine + $probe, $encoding)
    $root
}

function Test-DetachedCatalogRead($Limited, $Complete) {
    # Pass the two small synthetic payloads and their separate issuer selections through stdin.
    $program = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$phase = 'Input'
trap {
    # Only return fixed diagnostic fields. Never print report contents or the admission proof.
    [Console]::Error.WriteLine(('Reader/{0}/{1}/{2}' -f $phase, $_.InvocationInfo.ScriptLineNumber,
        $_.Exception.GetBaseException().GetType().Name))
    exit 1
}
$env:ADPS_LoadDefaultDrive = '0'
# Consume all eight synthetic records before host initialization, independent of console encoding.
$source = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.UTF8Encoding]::new($false,$true), $true)
try {
    $frame = [string[]]::new(8)
    for ($i = 0; $i -lt $frame.Length; $i++) {
        $frame[$i] = $source.ReadLine()
        if ([string]::IsNullOrEmpty($frame[$i])) { throw 'Missing reader input.' }
    }
    if ($null -ne $source.ReadLine()) { throw 'Excess reader input.' }
}
finally { $source.Dispose() }
$env:PSModulePath = Join-Path $PSHOME 'Modules'
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility -ErrorAction Stop
$PSModuleAutoLoadingPreference = 'None'
$root = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($frame[0]))
$mode = $frame[1]
if ($mode -cnotin 'RecordedOnly', 'ObservedRead' -or ('ADAnalyzer.Assessment.ScanCoordinator' -as [type])) {
    throw 'Expected a fresh reader.'
}
$phase = 'Guards'
$script:attempts = [Collections.Generic.List[string]]::new()
function Stop-RecordedEffect {
    $script:attempts.Add($MyInvocation.InvocationName)
    throw 'Forbidden cold operation.'
}
foreach ($name in 'Resolve-DnsName','Resolve-Path','Resolve-ADAnalyzerFilePath','Get-ADAnalyzerDirectoryCommand',
    'Read-ADAnalyzerDirectoryIdentity','Read-ADAnalyzerUserPage','Read-ADAnalyzerDomainPopulation',
    'Read-ADAnalyzerGroupPage','Read-ADAnalyzerGpoPage','New-ADAnalyzer','Get-ADRootDSE','Get-ADUser',
    'Get-ADObject','Import-Module','New-PSDrive','Get-CimInstance','Invoke-WebRequest','Invoke-RestMethod') {
    Set-Alias -Name $name -Value Stop-RecordedEffect -Scope Script -Force
    if ((Get-Command -Name $name -CommandType Alias).Definition -cne 'Stop-RecordedEffect') { throw 'Missing cold guard.' }
}
try { Resolve-DnsName } catch { }
try { Get-ADUser } catch { }
try { Get-ADAnalyzerDirectoryCommand Get-ADUser } catch { }
try { Resolve-ADAnalyzerFilePath 'fixture:unapproved' } catch { }
if (($script:attempts -join '|') -cne 'Resolve-DnsName|Get-ADUser|Get-ADAnalyzerDirectoryCommand|Resolve-ADAnalyzerFilePath') {
    throw 'Observer calibration failed.'
}
$script:attempts.Clear()
$phase = 'Load'
. (Join-Path $root 'bin/AssessmentHost.ps1')
Initialize-ADAnalyzerAssessmentTypes
$phase = 'Observe'
$read = [ADAnalyzer.Assessment.ScanCoordinator].GetMethod('ReadReport', [Reflection.BindingFlags]'Static,NonPublic')
$observer = $read.DeclaringType.Assembly.GetType('ADAnalyzer.Assessment.RecordedReadProbe')
if ($mode -ceq 'ObservedRead') {
    $observer::Calibrate()
    if ($observer::Drain() -cne 'Pages|Rows|Evaluate|Directory|Reader|Domain|Resolve|Save|Produce') {
        throw 'Managed observer missed a caught attempt.'
    }
}
elseif ($null -ne $observer) { throw 'Probes reached the packaged reader.' }
function Assert-ExactRead {
    if ($null -ne $observer -and $observer::Drain() -cne 'Read') {
        throw 'Missing managed read or unexpected cold activity.'
    }
}
function Refuse([byte[]]$Payload, [string]$Approval, [switch]$Substitution) {
    try { $unexpected = $read.Invoke($null, [object[]]@($Payload, $Approval)) }
    catch {
        $inner = $_.Exception.GetBaseException()
        if ($inner -isnot [IO.InvalidDataException] -or
            ($Substitution -and $inner.Message -cne 'The recorded catalog position sequence changed.')) { throw }
        Assert-ExactRead
        return
    }
    if ($null -ne $unexpected) { $unexpected.Dispose() }
    throw 'An unqualified input returned a reader.'
}
foreach ($expected in 'Limited','Complete') {
    $phase = $expected
    $index = if ($expected -ceq 'Limited') { 2 } else { 5 }
    $selection = $frame[$index]
    $binding = $frame[$index + 1]
    $bytes = [Convert]::FromBase64String($frame[$index + 2])
    if ($expected -ceq 'Limited') { $other = $selection }
    else {
        $phase = 'Refuse'
        Refuse $bytes $other
        Refuse ([byte[]]::new(16MB + 1)) $selection
        Refuse $bytes[0..($bytes.Length - 2)] $selection
        $needle = 'Subject="u1" Check="account.expiry.soft"'
        $altered = [Text.Encoding]::UTF8.GetString($bytes).Replace($needle, 'Subject="u1" Check="account.expiry.flag"')
        $duplicate = [Text.Encoding]::UTF8.GetBytes($altered)
        Refuse $duplicate $selection
        # Admit the new byte digest but retain the independent ordered position selection.
        $parts = $selection.Split(':')
        $hash = [Security.Cryptography.SHA256]::Create()
        try { $parts[2] = [Convert]::ToBase64String($hash.ComputeHash($duplicate)) }
        finally { $hash.Dispose() }
        Refuse $duplicate ($parts -join ':') -Substitution
        $moved = [Text.Encoding]::UTF8.GetString($bytes).Replace('<Exception Index="1"', '<Exception Index="2"')
        $shifted = [Text.Encoding]::UTF8.GetBytes($moved)
        $hash = [Security.Cryptography.SHA256]::Create()
        try { $parts[2] = [Convert]::ToBase64String($hash.ComputeHash($shifted)) }
        finally { $hash.Dispose() }
        Refuse $shifted ($parts -join ':') -Substitution
    }
    $phase = $expected
    $reader = $read.Invoke($null, [object[]]@($bytes, $selection))
    [Array]::Clear($bytes, 0, $bytes.Length)
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    try { $document.Load($reader) }
    finally { $reader.Dispose() }
    Assert-ExactRead
    $catalog = $document.DocumentElement
    $ids = foreach ($attribute in 'Route','Revision','Request','Collection','Evaluation') { $catalog.GetAttribute($attribute) }
    if (($ids -join '|') -cne $binding -or $catalog.GetAttribute('Coverage') -cne $expected -or
        $catalog.GetAttribute('Profile') -cne 'synthetic' -or $catalog.GetAttribute('Scope') -cne 'approved' -or
        $catalog.GetAttribute('ReaderView') -cne 'reader' -or $catalog.GetAttribute('Status') -cne 'Complete') {
        throw 'The recorded context changed.'
    }
    $answers = foreach ($row in $catalog.SelectNodes("Decision[@Family='User']")) {
        ($row.Subject, $row.Check, $row.Outcome, $row.Reason, $row.Evidence) -join '/'
    }
    if ($expected -ceq 'Limited') {
        if (($answers -join '|') -cne 'u1/account.expiry.flag/ScopedNonfinding/ConditionNotMet/e1' -or
            $null -eq $catalog.SelectSingleNode("Family[@Family='User' and @Reason='PopulationRosterMismatch' and @Missing='1']")) {
            throw 'The Limited recording lost the omission or assigned the missing object a verdict.'
        }
    }
    else {
        $inventory = $catalog.SelectNodes("Inventory[@Family='Computer' and @Subject='pc=1' and @Evidence='e3']")
        if ($catalog.SelectNodes("Exception[@Index='1' and @Approval='fixture-waiver']").Count -ne 1 -or
            $catalog.SelectNodes("Decision[@Family='DomainController' and @Outcome='ScopedNonfinding']").Count -ne 4 -or
            @($answers).Count -ne 4 -or $answers[0] -cne 'u1/account.expiry.flag/Finding/ConditionMet/e1' -or
            $answers[1] -cne 'u1/account.expiry.soft/ScopedNonfinding/ConditionNotMet/e1' -or
            $answers[2] -cne 'u2/account.expiry.flag/ScopedNonfinding/ConditionNotMet/e2' -or
            $answers[3] -cne 'u2/account.expiry.soft/ScopedNonfinding/ConditionNotMet/e2' -or
            $inventory.Count -ne 2 -or $inventory[0].Position -cne '1' -or $inventory[1].Position -cne '2') {
            throw 'The recording changed a decision or collapsed two inventory positions.'
        }
    }
}
$phase = 'Final'
if ($script:attempts.Count -or ($null -ne $observer -and $observer::Drain()) -or
    @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management' }).Count) {
    throw 'Forbidden cold activity.'
}
[Console]::WriteLine($mode)
'@
    # Use the same file host as the other child fixtures. Keep stdin for the approved inputs only.
    $directory = Join-Path $FixtureRoot 'recorded-reader'
    New-CoordinatorDirectory $directory @() $null
    $scriptPath = Join-Path $directory 'Read.ps1'
    $stream = [IO.File]::Open($scriptPath, 'CreateNew', 'Write', 'None')
    try {
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($true))
        try { $writer.Write($program) } finally { $writer.Dispose() }
    }
    finally { $stream.Dispose() }
    foreach ($mode in 'RecordedOnly', 'ObservedRead') {
        $root = if ($mode -ceq 'RecordedOnly') { $PackageRoot } else { New-RecordedReadObserver }
        $lines = @(
            [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($root))
            $mode
            foreach ($sample in $Limited, $Complete) {
                $sample.Selection
                $sample.Bindings
                [Convert]::ToBase64String($sample.Bytes)
            }
        )
        $child = Start-CoordinatorCrashChild ('-NoLogo -NoProfile -NonInteractive -File "{0}"' -f $scriptPath) -RedirectInput
        $inputBytes = [Text.Encoding]::ASCII.GetBytes(($lines -join [Environment]::NewLine) + [Environment]::NewLine)
        $send = $close = 'OK'
        try {
            $sent = $child.Process.StandardInput.BaseStream.WriteAsync($inputBytes, 0, $inputBytes.Length)
            if (-not $sent.Wait(30000)) { $send = 'Timeout' }
        }
        catch { $send = $_.Exception.GetBaseException().GetType().Name }
        try { $child.Process.StandardInput.Close() }
        catch { $close = $_.Exception.GetBaseException().GetType().Name }
        Assert-CoordinatorFixture ($child.Process.WaitForExit(60000)) ('Reader timeout for ' + $mode)
        $stdoutDone = $child.Out.Wait(5000)
        $stderrDone = $child.Error.Wait(5000)
        Assert-CoordinatorFixture ($stdoutDone -and $stderrDone) ('Reader streams did not close for ' + $mode)
        $stderr = $child.Error.Result
        $marker = $child.Out.Result.Trim() -ceq $mode
        $detail = if ($stderr.Trim() -cmatch '^Reader/(Input|Guards|Load|Observe|Refuse|Limited|Complete|Final)/[0-9]{1,5}/[A-Za-z]{1,64}Exception$') {
            $stderr.Trim()
        } else { 'No stage receipt' }
        Assert-CoordinatorFixture ($send -ceq 'OK' -and $close -ceq 'OK' -and
            $child.Process.ExitCode -eq 0 -and $stderr.Length -eq 0 -and $marker) (
            'Fresh packaged recorded inspection failed for {0} ({1}, exit {2}, stdout {3}, stderr {4}, marker {5}, write {6}, close {7})' -f
            $mode, $detail, $child.Process.ExitCode, $child.Out.Result.Length, $stderr.Length, $marker, $send, $close
        )
    }
    'PASS supplemental cold catalog probes observed each accepted and refused read without managed reacquisition or evaluation'
}

# A distinct registration and profile keep the one-check foreground and cancellation oracles unchanged.
function Test-RecordedCatalog($Client, [guid]$Route) {
    $sample = New-SharedDetailCase
    $second = $sample.Definition.Rules[0].Clone()
    $second.configuredCheckId = 'account.expiry.soft'
    $second.parameters = @{ allowNeverExpires = $true }
    $audit = (Import-PowerShellDataFile -LiteralPath (Join-Path $PackageRoot 'profiles/Catalog-HardeningPlaybook-03.psd1')).Rules[0]
    Assert-CoordinatorFixture ($audit.id -ceq 'playbook.dc.audit.effective.subcategory') 'Expected the audit dimension rule.'
    $sample.Definition.Rules += @($second, $audit)
    $sample.Definition.Families += 'DomainController'
    $sample.Definition.DomainPolicy = @{ Version = 1; DomainId = 'approved'; InventorySourceId = 'independent-list'; InventoryVersion = 12 }
    $expiration = [DateTimeOffset]::UtcNow.AddDays(1)
    $inventory = @{
        ScopeId = 'approved'; DomainId = 'approved'; Approved = $true; ApprovalId = 'list'
        SourceId = 'independent-list'; Version = 12; ExpiresUtc = $expiration.AddDays(1)
        Exceptions = @(@{
            ScopeId = 'approved'; DomainId = 'approved'; Family = 'User'; SubjectId = 'u1'
            CheckId = 'account.expiry.flag'; RuleId = 'account.expiry.flag'; DefinitionVersion = 1
            Approved = $true; ApprovalId = 'fixture-waiver'; Owner = 'private-owner'
            Reason = 'private-reason'; ExpiresUtc = $expiration
        })
    }
    $sample.Bindings.DomainController = @{ SourceId = 'audit-source'; AuthorityId = 'audit-proof' }
    $sample.Roster.DomainController = [string[]]@('dc1')
    $rows = foreach ($name in 'Logon','CredentialValidation') {
        foreach ($flag in 'Failure','Success') {
            @{
                Family = 'DomainController'; SubjectId = 'dc1'; EvidenceId = ('audit-' + $name + '-' + $flag)
                ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
                Dimensions = @{ auditSubcategory = $name; requiredAuditFlag = $flag }
                Facts = @{ effectiveRequiredFlagEnabled = $true }
            }
        }
    }
    $sample.Data['DomainController/'] = @{ Reply = 'CompleteFrom'; Source = 'audit-source'; Rows = [hashtable[]]$rows }
    $one = $sample.Data['Computer/'].Rows[0]
    $two = $one.Clone()
    $one.Dimensions = @{ test = 'private-left' }
    $two.Dimensions = @{ test = 'private-right' }
    $sample.Data['Computer/'].Rows = [hashtable[]]@($one, $two)
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data $inventory
    $job.Id = $Route
    $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $ids = [Collections.Generic.List[guid]]::new()
    $failure = $null
    try {
        $captureProfile = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($sample.Definition, $inventory)
        $roster.Approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare(
            $ownerSid.Value, $Route, $roster.Revision, $roster.ReaderSid, $captureProfile,
            $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $operators = [string[]]@($a.Sid.Value, $b.Sid.Value)
        $plan = $broker.RegisterSharedCatalog($Route, $operators, $roster.ReaderSid, $captureProfile,
            $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($Route)
        $broker.EnableCatalogCapture($Route, 64KB)
        $broker.StartListening()
        Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $plan.ActiveChecks.Count -eq 3) (
            'Unexpected recorded profile or provider work before admission.'
        )
        foreach ($phase in 'recordComplete','recordGaps','recordCancelled') {
            if ($phase -ceq 'recordGaps') {
                $users = $job.Pages.Inputs['User/'].Rows
                $missing = $users[0].Clone()
                $missing.SubjectId = 'u3'
                $missing.EvidenceId = 'absent-proof'
                $missing.Facts = @{}
                $disabled = $users[0].Clone()
                $disabled.SubjectId = 'u4'
                $disabled.EvidenceId = 'e4'
                $disabled.Facts = @{ enabled = $false }
                $withheld = $one.Clone()
                $withheld.SubjectId = 'hidden-peer'
                $withheld.EvidenceId = 'hidden-proof'
                $withheld.Qualified = $false
                $job.Pages.Inputs['User/'].Rows = [hashtable[]]@($users[0], $users[1], $missing, $disabled)
                $job.Proofs.Inputs.User.Grant.SubjectIds = [string[]]@('u1','u2','u3','u4')
                $job.Pages.Inputs['Computer/'].Rows = [hashtable[]]@($one, $two, $withheld)
                $job.Pages.Inputs['DomainController/'].Rows = [hashtable[]]($rows[0..2])
            }
            if ($phase -ceq 'recordCancelled') { $job.Pages.HoldAt = $job.Pages.Calls.Count + 1 }
            Send-ControlSignal $Client $phase
            if ($phase -ceq 'recordCancelled') {
                Assert-CoordinatorFixture ($job.Pages.Entered.Wait(12000)) 'The cancellation page was not held.'
                Send-ControlSignal $Client cancelRecording
                Wait-ControlSignal $Client cancellationSeen
                $job.Pages.Release.Set()
            }
            Wait-ControlSignal $Client ($phase + 'Done')
            Wait-SharedCatalogDrain $broker
            $id = [guid]::ParseExact([IO.File]::ReadAllText($Client.PhaseFile + '.' + $phase + 'Id'), 'D')
            Assert-CoordinatorFixture (-not $ids.Contains($id)) 'A new recording reused a request.'
            $ids.Add($id)
            $issued = $broker.GetCatalogResult($id)
            if ($phase -ceq 'recordCancelled') {
                Assert-CoordinatorFixture ($null -eq $issued -and
                    $null -eq $broker.GetCatalogCapture($Route, $roster.Revision, $id) -and
                    $null -eq $broker.GetCatalogCapture($Route, $roster.Revision, $ids[1]) -and
                    $broker.GetCatalogProgress($id).Phase -ceq 'Cancelled') (
                    'Cancelled work retained a provisional answer or the replaced capture.'
                )
                break
            }
            $evaluation = Assert-CatalogCapture $broker $issued $id $job
            $held = Get-CatalogRecording $broker $job $roster $id $issued $evaluation
            $reader = $held.Report.Read()
            $document = [Xml.XmlDocument]::new()
            $document.XmlResolver = $null
            try { $document.Load($reader) }
            finally { $reader.Dispose() }
            $root = $document.DocumentElement
            $finding = $root.SelectSingleNode("Decision[@Subject='u1' and @Check='account.expiry.flag' and @Outcome='Finding' and @Evidence='e1']")
            $waiver = $root.SelectSingleNode("Exception[@Approval='fixture-waiver' and @OwnerDisclosure='Withheld' and @ReasonDisclosure='Withheld']")
            Assert-CoordinatorFixture ($issued.ActiveExceptions.Count -eq 1 -and
                [object]::ReferenceEquals($issued.ActiveExceptions[0].Finding, $issued.Decisions[0]) -and
                $null -ne $finding -and $null -ne $waiver -and $root.SelectNodes('Exception').Count -eq 1 -and
                $finding.GetAttribute('Index') -ceq '1' -and $waiver.GetAttribute('Index') -ceq '1' -and
                $waiver.GetAttribute('Expires') -ceq $expiration.ToString('o', [Globalization.CultureInfo]::InvariantCulture) -and
                $document.OuterXml -cnotmatch 'private-owner|private-reason|hidden-peer|hidden-proof|absent-proof') (
                'A recorded exception hid or changed its finding, or exposed withheld details.'
            )
            if ($phase -ceq 'recordComplete') {
                Assert-CoordinatorFixture ($issued.Status -ceq 'Complete' -and $issued.PopulationCoverage -ceq 'Complete' -and
                    $issued.Decisions.Count -eq 8 -and $issued.DimensionGaps.Count -eq 0 -and
                    $root.SelectNodes("Decision[@Family='DomainController' and @Outcome='ScopedNonfinding']").Count -eq 4 -and
                    $root.SelectNodes('Gap').Count -eq 0) 'The complete recording lost an audit position.'
                $script:pairedRecording = $held
            }
            else {
                Assert-CoordinatorFixture ($issued.Status -ceq 'Limited' -and $issued.DimensionGaps.Count -eq 1 -and
                    $issued.Decisions.Count -eq 11 -and $evaluation -ne $script:pairedRecording.Report.EvaluationId -and
                    $null -eq $broker.GetCatalogCapture($Route, $roster.Revision, $ids[0]) -and
                    $root.SelectNodes("Gap[@Family='DomainController' and @Subject='dc1' and @Check='playbook.dc.audit.effective.subcategory' and @Expected='4' and @Observed='3' and @Missing='1']").Count -eq 1 -and
                    $root.SelectNodes("Decision[@Family='DomainController' and @Outcome='ScopedNonfinding']").Count -eq 3 -and
                    $root.SelectNodes("Decision[@Subject='u3' and @Outcome='Unknown' and not(@Evidence)]").Count -eq 2 -and
                    $root.SelectNodes("Decision[@Subject='u4' and @Outcome='NotApplicable' and @Reason='OutsideRuleScope' and @Evidence='e4']").Count -eq 2 -and
                    $root.SelectNodes("Inventory[@Reason='UnqualifiedEvidence' and not(@Subject) and not(@Evidence)]").Count -eq 1) (
                    'The partial recording changed an observed position or the independent coverage gap.'
                )
            }
        }
        Assert-CoordinatorClientExit $Client
        Assert-RecordedOwner $script:pairedRecording
        $proofs = 'proof/User|proof/Computer|proof/DomainController|'
        $pages = 'page/User/|page/Computer/|page/DomainController/|'
        Assert-CoordinatorFixture (($job.Order.ToArray() -join '|') -ceq (($proofs + $pages) * 2 + $proofs + 'page/User/') -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'B.Dispatch|B.Dispatch|B.Dispatch' -and
            -not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread -and -not $job.Pages.TimedOut) (
            'Recorded access lost an approved read, dispatched a new scan or used the caller thread.'
        )
        $ids.ToArray()
    }
    catch { $failure = $_; throw }
    finally {
        $job.Pages.Release.Set()
        try {
            Wait-SharedCatalogDrain $broker
            $broker.Dispose()
            $job.Pages.Entered.Dispose()
            $job.Pages.Release.Dispose()
        }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('The recording fixture did not settle after its primary failure.')
        }
    }
}

function New-JournalOwner([guid]$Route, [guid]$Revision) {
    $sample = New-OperatorCatalog
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings @{ User = [string[]]@('u1') } $sample.Data
    $job.Id = $Route
    $roster = New-OperatorRoster $job $job
    $roster.Revision = $Revision
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($Revision, $roster.Callback)
    try {
        $null = $broker.RegisterCatalog($Route, $a.Sid.Value, $sample.Definition,
            $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $broker.GetApprovedIntent($Route)
        @{ Broker = $broker; Job = $job; Roster = $roster }
    }
    catch { $broker.Dispose(); throw }
}

# Only the barrier files are shared. Each process gets a private cache and dialogue.
function Invoke-JournalClaim($Actor, $Dialogue, $Barrier, [guid]$Route, $Side, $Mode) {
    $owner = $Actor.Broker
    $busy = 'This machine already has a coordinator storage owner.'
    $failed = $false
    try {
        Send-ReportSignal $Dialogue 'ready' ($Side + '|' + $PID)
        # Start the live-owner wait after both shells finish their cold load.
        Assert-CoordinatorFixture ((Receive-ReportSignal $Barrier 'armed' 120000) -ceq $Route.ToString('D')) (
            'The recovery launch was for another route.'
        )
        Assert-CoordinatorFixture ((Receive-ReportSignal $Barrier 'live' 200000) -ceq $Route.ToString('D')) (
            'The live-owner barrier was for another route.'
        )
        Assert-OperatorRefusal { $owner.StartListening() } $busy
        Send-ReportSignal $Dialogue 'refused' $Side
        $id = [guid]::ParseExact((Receive-ReportSignal $Barrier 'recover' 120000), 'D')
        $state = 'Owner'
        try { $owner.StartListening() }
        catch {
            $reason = $_.Exception.GetBaseException()
            if ($reason -isnot [InvalidOperationException] -or $reason.Message -cne $busy) { throw }
            $state = 'Busy'
        }
        Send-ReportSignal $Dialogue 'claim' $state
        Assert-CoordinatorFixture ((Receive-ReportSignal $Dialogue 'finish' 60000) -ceq $id.ToString('D')) (
            'The claimant was released for a different request.'
        )
        if ($state -ceq 'Owner') {
            $name = Get-IssuedReceiptName $owner $Route $a.Sid.Value $Actor.Roster.IntentA $id
            Assert-CoordinatorFixture ($null -eq $owner.GetCatalogResult($id) -and
                ($null -ne $name) -eq ($Mode -ceq 'Receipt')) 'The new owner reconstructed an answer or changed terminal state.'
            if ($null -ne $name) { Send-ReportSignal $Dialogue 'receipt' $name }
        }
    }
    catch { $failed = $true; throw }
    finally {
        try { $owner.Dispose() }
        catch {
            if (-not $failed) { throw }
            [Console]::Error.WriteLine('Journal/ClaimCleanup/0/Failed')
        }
    }
    Assert-CoordinatorFixture ($Actor.Job.Order.Count -eq 0 -and $Actor.Roster.Dispatches.Count -eq 0) (
        'A recovery contender replayed work.'
    )
    Assert-SyntheticTrace ''
    [Console]::Out.WriteLine($state)
}

function Start-JournalSiblings($Barrier, $Mode, $Route, $Revision) {
    New-CoordinatorDirectory $Barrier @() $null
    $pair = foreach ($side in 'Left', 'Right') {
        $fresh = Join-Path $Barrier ('journal-' + $Mode + '-' + $side)
        $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -JournalFault {1} -JournalClaim {2} -FixtureRoot "{3}" -PackageRoot "{4}"' -f
            $PSCommandPath, $Mode, $side, $fresh, $PackageRoot
        $shell = Start-CoordinatorCrashChild $arguments -ReportDialogue -JournalFrame (
            @($route, $revision, $a.Sid.Value, $b.Sid.Value) -join '|'
        )
        @{ Side = $side; Shell = $shell }
    }
    foreach ($entry in $pair) {
        $shell = $entry.Shell
        Assert-CoordinatorFixture ((Receive-ReportSignal $shell.Dialogue 'ready' 90000 $shell) -ceq
            ($entry.Side + '|' + $shell.Process.Id)) 'Wrong recovery process.'
    }
    Assert-CoordinatorFixture ($pair.Count -eq 2 -and $pair[0].Shell.Process.Id -ne $pair[1].Shell.Process.Id) 'Recovery needs independent shells.'
    Send-ReportSignal $Barrier 'armed' $Route.ToString('D')
    $pair
}

function Assert-JournalClaimExit($Shell, $State) {
    Assert-CoordinatorFixture ($Shell.Process.WaitForExit(12000) -and $Shell.Out.Wait(2000) -and
        $Shell.Error.Wait(2000) -and $Shell.Process.ExitCode -eq 0 -and $Shell.Error.Result.Length -eq 0 -and
        $Shell.Out.Result.Trim() -ceq $State) "The $State claimant did not settle cleanly."
}

function Confirm-JournalClaim($Pair, $Barrier, $Peer, $Id, $Receipt) {
    $owner = $loser = $null
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Send-ReportSignal $Barrier 'recover' $Id.ToString('D')
    foreach ($entry in $Pair) {
        $shell = $entry.Shell
        $state = Receive-ReportSignal $shell.Dialogue 'claim' (15000 - $watch.ElapsedMilliseconds) $shell
        if ($state -ceq 'Owner') { $owner = $shell }
        elseif ($state -ceq 'Busy') { $loser = $shell }
    }
    Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 15000 -and $null -ne $owner -and $null -ne $loser) (
        'Expected one storage owner and one refused contender.'
    )
    Send-ReportSignal $loser.Dialogue 'finish' $Id.ToString('D')
    Assert-JournalClaimExit $loser 'Busy'
    Assert-CoordinatorFixture (-not $owner.Process.HasExited) 'The winner released its lease before the original peer checked.'
    Send-ControlSignal $Peer recovered
    Assert-CoordinatorClientExit $Peer
    Send-ReportSignal $owner.Dialogue 'finish' $Id.ToString('D')
    Assert-JournalClaimExit $owner 'Owner'
    if ($Receipt) { Receive-ReportSignal $owner.Dialogue 'receipt' 2000 $owner }
}

function Assert-JournalOwnerExit($Child, [guid]$Request, $Mode, [bool]$Siblings) {
    # Confirm the retained result independently of shell shutdown and stream delivery.
    # Never release a claimant on a timeout, even if the owner acknowledged the result.
    $label = "Journal $Mode siblings=$Siblings"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $exited = $Child.Process.WaitForExit(12000)
    $ack = [IO.File]::Exists([IO.Path]::Combine($Child.Dialogue, 'retained'))
    Assert-CoordinatorFixture $exited "$label owner exit timed out (acknowledged=$ack)."
    Assert-CoordinatorFixture ($Child.Out.Wait(2000)) "$label owner stdout did not close."
    Assert-CoordinatorFixture ($Child.Error.Wait(2000)) "$label owner stderr did not close."
    Assert-CoordinatorFixture ($Child.Process.ExitCode -eq 0) "$label owner exit code $($Child.Process.ExitCode)."
    Assert-CoordinatorFixture ($Child.Error.Result.Length -eq 0) "$label owner wrote diagnostics."
    Assert-CoordinatorFixture ($ack -and (Receive-ReportSignal $Child.Dialogue 'retained' 0 $Child) -ceq
        ($Request.ToString('D') + '|' + $Child.Process.Id)) "$label missing or wrong retained result acknowledgement."
    Assert-CoordinatorFixture ($Child.Out.Result.Trim() -ceq 'Retained') "$label wrong owner stdout."
    Write-Host "$label retained result and clean exit ms $($clock.ElapsedMilliseconds)"
}

function Test-JournalRecovery([string]$Mode, [switch]$Siblings) {
    $receipt = $Mode -ceq 'Receipt'
    $route, $revision = [guid]::NewGuid(), [guid]::NewGuid()
    $claims = [Collections.Generic.List[object]]::new()
    $firstChild = $children.Count
    $script:pilotDrained = $false
    try {
        $root = $FixtureRoot
        if ($Siblings) {
            $preload = [Diagnostics.Stopwatch]::StartNew()
            $root = Join-Path $FixtureRoot ('sibling-' + $Mode)
            $pair = @(Start-JournalSiblings $root $Mode $route $revision)
            $preload.Stop()
        }
        $fresh = Join-Path $root ('journal-' + $Mode)
        $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -JournalFault {1} -FixtureRoot "{2}" -PackageRoot "{3}"' -f
            $PSCommandPath, $Mode, $fresh, $PackageRoot
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $child = Start-CoordinatorCrashChild $arguments -ReportDialogue -JournalFrame (
            @($route, $revision, $a.Sid.Value, $b.Sid.Value) -join '|'
        )
        # Both cold shells load independently. No admission or held page until both are ready.
        $peer = Start-CoordinatorClient $a ('Journal' + $Mode) $pathA $pathB $route ([guid]::NewGuid()) $revision -FreshCache:$Siblings
        Assert-CoordinatorFixture ((Receive-ReportSignal $child.Dialogue 'ready' 90000 $child) -ceq $Mode) 'Wrong fault owner.'
        Wait-ControlSignal $peer ready 60000
        if ($Siblings) {
            $refusal = [Diagnostics.Stopwatch]::StartNew()
            Send-ReportSignal $root 'live' $route.ToString('D')
            foreach ($entry in $pair) {
                $shell = $entry.Shell
                $remaining = 15000 - $refusal.ElapsedMilliseconds
                Assert-CoordinatorFixture ((Receive-ReportSignal $shell.Dialogue 'refused' $remaining $shell) -ceq
                    $entry.Side -and $refusal.ElapsedMilliseconds -lt 15000) 'Missing timely refusal by a sibling.'
            }
        }
        else {
            foreach ($which in 0,1) {
                $claim = New-JournalOwner $route $revision
                $claims.Add($claim)
                Assert-OperatorRefusal { $claim.Broker.StartListening() } 'This machine already has a coordinator storage owner.'
            }
        }
        $loadMs = $timer.ElapsedMilliseconds
        Send-ControlSignal $peer start
        Wait-ControlSignal $peer started
        $id = [guid]::ParseExact([IO.File]::ReadAllText($peer.PhaseFile + '.issued'), 'D')
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        Send-ReportSignal $child.Dialogue 'request' $id.ToString('D')
        Assert-CoordinatorFixture ((Receive-ReportSignal $child.Dialogue 'fault' 20000 $child) -ceq $id.ToString('D')) (
            'The journal fault lost the issued ID.'
        )
        Send-ControlSignal $peer fault
        Wait-ControlSignal $peer checked 25000
        $files = @(Get-ChildItem -LiteralPath $storagePath -Filter '*.receipt' -Force)
        Assert-CoordinatorFixture ($files.Count -eq [int]$receipt -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) 'Wrong fault boundary.'
        if ($receipt) { $bytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($files[0].FullName)) }
        Send-ReportSignal $child.Dialogue 'checked' $id.ToString('D')
        Assert-JournalOwnerExit $child $id $Mode $Siblings.IsPresent
        if ($Siblings) {
            $name = Confirm-JournalClaim $pair $root $peer $id $receipt
        }
        else {
            $starts = @(foreach ($claim in $claims) {
                $claim.Broker.GetType().GetMethod('StartListening').CreateDelegate([Action], $claim.Broker)
            })
            $winner = [ScanCoordinatorFixtureState]::RaceListeners($starts[0], $starts[1])
            $live = $claims[$winner]
            Send-ControlSignal $peer recovered
            Assert-CoordinatorClientExit $peer
            $name = Get-IssuedReceiptName $live.Broker $route $a.Sid.Value $live.Roster.IntentA $id
            Assert-CoordinatorFixture ($null -eq $live.Broker.GetCatalogResult($id)) 'A recovered result was invented.'
        }
        Assert-CoordinatorFixture ([IO.File]::Exists($issuedActive) -ne $receipt -and
            [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq [int]$receipt) 'A recovered result or claim was invented.'
        if ($receipt) {
            Assert-CoordinatorFixture ($name -ceq $files[0].Name -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($files[0].FullName)) -ceq $bytes) 'The terminal receipt changed.'
            $foregroundReceipts = @($name)
        }
        else {
            Assert-CoordinatorFixture ($null -eq $name -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) 'The unresolved charge changed.'
            $foregroundReceipts = @('coordinator.active')
        }
        foreach ($claim in $claims) {
            Assert-CoordinatorFixture ($claim.Job.Order.Count -eq 0 -and $claim.Roster.Dispatches.Count -eq 0) 'Recovery replayed work.'
        }
        Assert-SyntheticTrace ''
    }
    catch {
        # Include failed cold launches, even if the pair was never returned.
        for ($i = $firstChild; $i -lt $children.Count; $i++) {
            $shell = $children[$i]
            try {
                if ($shell.Process.HasExited -and $shell.Error.Wait(2000)) {
                    foreach ($stage in ($shell.Error.Result.Trim() -split '\r?\n')) {
                        if ($stage -cmatch '^Journal/[A-Za-z]{1,24}/[0-9]{1,6}/[A-Za-z0-9]{1,80}$') {
                            [Console]::Error.WriteLine($stage)
                        }
                    }
                }
            }
            catch { [Console]::Error.WriteLine('Journal/Diagnostic/0/Unavailable') }
        }
        throw
    }
    finally {
        foreach ($claim in $claims) { $claim.Broker.Dispose() }
    }
    # Only this disposable journal is removed, after matching the observed outstanding claim or receipt.
    Remove-CoordinatorFixtureStorage
    $script:pilotDrained = $true
    if ($Siblings) {
        Write-Host ('Journal sibling {0} preload ms {1} total ms {2}' -f $Mode, $preload.ElapsedMilliseconds,
            ($preload.ElapsedMilliseconds + $timer.ElapsedMilliseconds))
        return
    }
    Write-Host ('Journal {0} cold shells ms {1} total ms {2}' -f $Mode, $loadMs, $timer.ElapsedMilliseconds)
}

function Test-RestrictedCatalog {
    $inputCase = New-OperatorCatalog
    $definition = $inputCase.Definition
    $rule = $definition.Rules[0]
    $bindings = $inputCase.Bindings
    $data = $inputCase.Data
    $left = New-CatalogWorkerCase $definition $bindings @{ User = [string[]]@('u1') } $data
    $right = New-CatalogWorkerCase $definition $bindings @{ User = [string[]]@('u1') } $data
    foreach ($job in $left, $right) {
        $job.Id = [guid]::NewGuid()
        $job.Pages.HoldAt = 1
        $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
        $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    }
    $left.Pages.Notifying = [Threading.ManualResetEventSlim]::new()
    $left.Pages.FinishNotification = [Threading.ManualResetEventSlim]::new()
    $roster = New-OperatorRoster $left $right
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    try {
        $null = $broker.RegisterCatalog($left.Id, $a.Sid.Value, $definition, $left.Pages.Callback, $left.Proofs.Callback, $bindings)
        $plan = $broker.RegisterCatalog($right.Id, $b.Sid.Value, $definition, $right.Pages.Callback, $right.Proofs.Callback, $bindings)
        $roster.IntentA = $broker.GetApprovedIntent($left.Id)
        $roster.IntentB = $broker.GetApprovedIntent($right.Id)
        $broker.EnableCatalogCapture($right.Id, 64KB)
        $rule.parameters.allowNeverExpires = $true
        $roster.Mode = 'RemoveAtAdmit'
        $broker.StartListening()
        $first = Start-CoordinatorClient $a CatalogHeld $pathA $pathB $left.Id ([guid]::NewGuid()) $right.Id
        Wait-ControlSignal $first withdrawn
        Assert-RosterReads 'A.Offer|A.DiscloseOffer|A.Confirm|A.Admit'
        Assert-CoordinatorFixture ($left.Order.Count -eq 0 -and $right.Order.Count -eq 0 -and
            -not [IO.File]::Exists($issuedActive)) 'Withdrawn approval reached a reader or reserved a slot.'
        $roster.Mode = 'RemoveAtDispatch'
        Send-ControlSignal $first rejectDispatch
        Wait-ControlSignal $first failedDispatch
        $failedId = [guid]::ParseExact([IO.File]::ReadAllText($first.PhaseFile + '.failed'), 'D')
        $failure = $broker.GetCatalogProgress($failedId)
        Assert-CoordinatorFixture ($failure.Admissions -eq 1 -and $failure.Phase -ceq 'Failed' -and $failure.Settled -and
            $failure.CleanupState -ceq 'Complete' -and -not $failure.CancellationRequested -and -not $failure.ResultAvailable -and
            $failure.DirectoryReadAttempts -eq 0 -and $failure.CatalogPopulationAttempts -eq 0 -and $failure.CatalogPageAttempts -eq 0 -and
            $null -eq $broker.GetCatalogResult($failedId) -and $left.Order.Count -eq 0 -and $right.Order.Count -eq 0 -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and -not [IO.File]::Exists($issuedActive) -and
            [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 1) 'Denied catalog dispatch crossed the first read or lost settlement.'
        Assert-SyntheticTrace ''
        $roster.Mode = 'Allow'
        Send-ControlSignal $first start
        foreach ($job in $left, $right) {
            $cancel = $job.Id -eq $left.Id
            $child = if ($cancel) { $first } else {
                Start-CoordinatorClient $b CatalogSuccess $pathB $pathA $right.Id ([guid]::NewGuid()) $leftId
            }
            Wait-ControlSignal $child started
            $id = [guid]::ParseExact([IO.File]::ReadAllText($child.PhaseFile + '.issued'), 'D')
            if ($cancel) { $leftId = $id } else { $rightId = $id }
            Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000)) 'Managed page not observed.'
            $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
            $progress = $broker.GetCatalogProgress($id)
            Assert-CoordinatorFixture ($progress.Admissions -eq 1 -and $progress.CatalogPopulationAttempts -eq 1 -and
                $progress.CatalogPageAttempts -eq 1 -and $progress.Phase -ceq 'Collecting' -and -not $progress.DirectoryReadAttempts -and
                -not $progress.Settled -and $null -eq $broker.GetCatalogResult($id)) 'Unbound managed progress or early result.'
            Assert-OperatorRefusal { $broker.Dispose() } 'The coordinator still owns unsettled work.'
            Send-ControlSignal $child held
            if ($cancel) {
                Wait-ControlSignal $child cancelled
                Assert-CoordinatorFixture ($job.Pages.Notifying.Wait(5000)) 'Missing catalog cancellation.'
                $job.Pages.Release.Set()
                $timer = [Diagnostics.Stopwatch]::StartNew()
                do {
                    $progress = $broker.GetCatalogProgress($id)
                    if ($progress.CleanupState -ceq 'Running') { break }
                    Assert-CoordinatorFixture ($timer.ElapsedMilliseconds -lt 5000) 'Catalog cleanup did not start.'
                    Start-Sleep -Milliseconds 10
                } while ($true)
                Assert-OperatorRefusal { $broker.Dispose() } 'The coordinator still owns unsettled work.'
                Send-ControlSignal $child notifying
            }
            Wait-ControlSignal $child checked
            Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                'Reservation changed before the callback returned.'
            )
            if ($cancel) { $job.Pages.FinishNotification.Set() }
            else {
                $flags = [Reflection.BindingFlags]'NonPublic,Instance'
                $journal = $broker.GetType().GetField('journal', $flags).GetValue($broker)
                $directory = $journal.GetType().GetField('directory', $flags).GetValue($journal)
                $storage = $directory.GetType().GetField('gate', $flags).GetValue($directory)
                $held = @{
                    Ready = [Threading.ManualResetEventSlim]::new()
                    Resume = [Threading.ManualResetEventSlim]::new()
                    Delay = $null
                }
                try {
                    $held.Delay = [ScanCoordinatorFixtureState]::HoldJournal($storage, $held.Ready, $held.Resume)
                    Assert-CoordinatorFixture ($held.Ready.Wait(6000)) 'The terminal write barrier did not arm.'
                    $roster.Held = [Threading.ManualResetEventSlim]::new()
                    $roster.Release = [Threading.ManualResetEventSlim]::new()
                    $roster.Drained = [Threading.CountdownEvent]::new(1)
                    $roster.Mode = 'HoldCaptureB'
                    $job.Pages.Release.Set()
                    Assert-CoordinatorFixture ($roster.Held.Wait(6000)) 'The capture grant was never requested.'
                    Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForSettlementOwner($broker, $id)) (
                        'The catalog did not reach settlement.'
                    )
                    Send-ControlSignal $child pending
                    Wait-ControlSignal $child busyCapture 3000
                    Assert-CoordinatorFixture (-not $roster.Drained.IsSet -and
                        $null -eq $broker.GetCatalogCapture($right.Id, $roster.Revision, $id)) (
                        'The held grant exposed a candidate or failed to retain the reservation.'
                    )
                    $roster.Release.Set()
                    Assert-CoordinatorFixture ($roster.Drained.Wait(2000) -and -not $roster.TimedOut) 'Capture grant did not return.'
                    $roster.Mode = 'Allow'
                    Wait-ControlSignal $child captured 4500
                    Assert-CoordinatorFixture (-not $held.Delay.IsCompleted -and
                        [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                        'Summary access released the active charge.'
                    )
                }
                finally {
                    if ($null -ne $roster.Release) { $roster.Release.Set() }
                    Close-HistoryBarrier $held
                }
            }
            Send-ControlSignal $child settle
            Assert-CoordinatorClientExit $child
            $settled = $broker.GetCatalogProgress($id)
            Assert-CoordinatorFixture ($settled.Settled -and $settled.CleanupState -ceq $(if ($cancel) { 'NotificationFailed' } else { 'Complete' }) -and
                -not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread -and -not $job.Pages.TimedOut -and
                ($job.Order.ToArray() -join '|') -ceq 'proof/User|page/User/') 'Catalog settlement lost or repeated a read.'
            if ($cancel) {
                Assert-CoordinatorFixture ($settled.CleanupState -ceq 'NotificationFailed' -and $job.Pages.Notifications -eq 1 -and
                    $null -eq $broker.GetCatalogResult($id)) 'The failed observer was hidden or exposed a false result.'
            }
        }
        $result = $broker.GetCatalogResult($rightId)
        Assert-CoordinatorFixture ($leftId -ne $rightId -and [object]::ReferenceEquals($plan, $result.Plan) -and
            $result.Status -ceq 'Complete' -and $result.PopulationCoverage -ceq 'Complete' -and
            $result.Decisions.Count -eq 1 -and $result.Decisions[0].SubjectId -ceq 'u1' -and
            $result.Decisions[0].Outcome -ceq 'Finding' -and
            $null -eq $broker.GetCatalogResult($leftId) -and $null -eq $broker.GetScanResult($rightId)) (
            'Result identity or frozen registered rule changed.'
        )
        $originalEvaluation = Assert-CatalogCapture $broker $result $rightId $right
        $firstRecording = Get-CatalogRecording $broker $right $roster $rightId $result $originalEvaluation
        Test-CatalogSummaryFrame $definition $right.Pages.Inputs['User/'].Rows[0] $result
        $peer = Start-CoordinatorClient $a CatalogSummaryPeer $pathA $pathB $right.Id $rightId $leftId
        Wait-ControlSignal $peer ready
        $right.Proofs.Inputs['User'].Grant.SubjectIds = [string[]]@('u1', 'u2')
        $right.Pages.Inputs['User/'].Rows[0].Facts.passwordNeverExpires = $false
        $later = Start-CoordinatorClient $b CatalogSummary $pathB $pathA $right.Id $rightId $leftId
        Wait-ControlSignal $later replaced
        $laterId = [guid]::ParseExact([IO.File]::ReadAllText($later.PhaseFile + '.laterId'), 'D')
        $laterResult = $broker.GetCatalogResult($laterId)
        $coverage = $laterResult.Evidence.Population['User']
        $laterEvaluation = Assert-CatalogCapture $broker $laterResult $laterId $right
        $script:limitedRecording = Get-CatalogRecording $broker $right $roster $laterId $laterResult $laterEvaluation
        Assert-RecordedOwner $firstRecording
        Assert-CoordinatorFixture ($null -eq $broker.GetCatalogCapture($right.Id, $roster.Revision, $rightId)) (
            'A replaced recording remained selectable through the current slot.'
        )
        Assert-CoordinatorFixture ($laterEvaluation -ne $originalEvaluation -and $null -eq $broker.GetCatalogResult($rightId) -and $laterId -ne $rightId -and
            $laterResult.Status -ceq 'Complete' -and $laterResult.PopulationCoverage -ceq 'Limited' -and
            $coverage.Reason -ceq 'PopulationRosterMismatch' -and $coverage.Expected -eq 2 -and
            $coverage.Observed -eq 1 -and $coverage.Matched -eq 1 -and
            $laterResult.Decisions.Count -eq 1 -and $laterResult.Decisions[0].SubjectId -ceq 'u1' -and
            $laterResult.Decisions[0].Outcome -ceq 'ScopedNonfinding' -and
            $result.Decisions[0].Outcome -ceq 'Finding') 'The next operation did not replace the last-result slot.'
        [string]$traceItem = ''
        while ($roster.Calls.TryDequeue([ref]$traceItem)) { }
        foreach ($stage in 'Summary','Disclose') {
            $roster.Mode = 'RemoveAt' + $stage
            Send-ControlSignal $later $stage
            Wait-ControlSignal $later ('denied' + $stage)
            Assert-RosterReads $(if ($stage -ceq 'Summary') { 'B.Summary' } else { 'B.Summary|B.Disclose' })
        }
        $roster.Mode = 'Allow'
        $barrier = Open-HistoryBarrier $broker $peer
        try {
            Send-ControlSignal $later restored
            Wait-ControlSignal $later read 4500
            Assert-HistoryHeld $barrier $peer
        }
        finally { Close-HistoryBarrier $barrier }
        Assert-CoordinatorClientExit $later
        Assert-CoordinatorClientExit $peer
        Assert-RosterReads 'B.Summary|B.Disclose|B.Summary|B.Disclose|B.Summary'
        Assert-CoordinatorFixture (($right.Order.ToArray() -join '|') -ceq 'proof/User|page/User/|proof/User|page/User/') (
            'Summary retrieval repeated an approved page or changed its route.'
        )

    }
    finally {
        $left.Pages.Release.Set()
        $left.Pages.FinishNotification.Set()
        $right.Pages.Release.Set()
        $broker.Dispose()
        foreach ($signal in $left.Pages.Entered, $left.Pages.Release, $left.Pages.Notifying, $left.Pages.FinishNotification,
            $right.Pages.Entered, $right.Pages.Release, $roster.Held, $roster.Release, $roster.Drained) {
            if ($null -ne $signal) { $signal.Dispose() }
        }
    }

    $originalIntent = $roster.IntentB
    $recordRoute = [guid]::NewGuid()
    foreach ($mode in 'CatalogRetained', 'RestrictedPrevious') {
        # Change the approved rule alone. Same revision and route cannot authorize the old receipt.
        $rule.parameters.allowNeverExpires = $mode -ceq 'RestrictedPrevious'
        $reopened = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
        try {
            $null = $reopened.RegisterCatalog($right.Id, $b.Sid.Value, $definition, $right.Pages.Callback, $right.Proofs.Callback, $bindings)
            $roster.IntentB = $reopened.GetApprovedIntent($right.Id)
            Assert-CoordinatorFixture (($roster.IntentB -ceq $originalIntent) -eq ($mode -ceq 'CatalogRetained')) (
                'Catalog fingerprint ignored a setting or changed at restart.'
            )
            $reopened.StartListening()
            if ($mode -ceq 'CatalogRetained') {
                $retained = Start-CoordinatorClient $b $mode $pathB $pathA $right.Id $rightId $recordRoute
                Wait-ControlSignal $retained retained
            }
            else {
                Assert-CoordinatorClientExit (Start-CoordinatorClient $b $mode $pathB $pathA $right.Id $rightId $leftId)
            }
            Assert-CoordinatorFixture ($null -eq $reopened.GetCatalogResult($rightId) -and $right.Order.Count -eq 4) (
                'Receipt access invented a result or repeated collection.'
            )
        }
        finally { $reopened.Dispose() }
        if ($mode -ceq 'CatalogRetained') {
            $recordIds = @(Test-RecordedCatalog $retained $recordRoute)
            Assert-CoordinatorFixture ($recordIds.Count -eq 3) 'Expected the three distinct recording receipts.'
        }
    }
    Assert-SyntheticTrace ''
    Assert-CoordinatorFixture (($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|A.Dispatch|B.Dispatch|B.Dispatch') (
        'A catalog dispatch was repeated, skipped or performed while reopening a receipt.'
    )
    $pair = Get-IssuedFixturePair $leftId $rightId $failedId $laterId ($recordIds[0]) ($recordIds[1]) ($recordIds[2])
    foreach ($file in $pair.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
}

function Wait-SharedCatalogDrain($Broker) {
    # A settled worker can still own a terminal journal write.
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $type = $Broker.GetType()
    $gate = $type.GetField('gate', $flags).GetValue($Broker)
    $active = $type.GetField('activeWork', $flags)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ([Threading.Monitor]::TryEnter($gate, 100)) {
            try {
                if ($null -eq $active.GetValue($Broker) -and -not [IO.File]::Exists($issuedActive)) { return }
            }
            finally { [Threading.Monitor]::Exit($gate) }
        }
        Start-Sleep -Milliseconds 20
    } while ($watch.ElapsedMilliseconds -lt 10000)
    throw 'Shared catalog retained an unsettled reservation.'
}

function Invoke-HeldCancellation($Child, $Roster) {
    # The trigger and both approval stages share the original 4.5-second deadline.
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $Child.Process.StandardInput.WriteLine('cancel')
    $Child.Process.StandardInput.Flush()
    $remaining = 4500 - $watch.ElapsedMilliseconds
    $held = $remaining -gt 0 -and $Roster.Held.Wait([int]$remaining)
    $elapsed = $watch.ElapsedMilliseconds
    $calls = $Roster.Calls.ToArray() -join '|'
    if (-not $held -or $elapsed -gt 4500 -or $calls -cne 'A.Lookup|A.Cancel') {
        $returned = [IO.File]::Exists($Child.PhaseFile + '.bounded')
        $exited = $Child.Process.HasExited
        if ($exited) { Assert-CoordinatorClientExit $Child }
        throw ('Shared Cancel barrier failed at {0} ms. Calls=[{1}] held={2} returned={3} exited={4}' -f
            $elapsed, $calls, $held, $returned, $exited)
    }
    Write-Host "Shared Cancel barrier calls=$calls elapsedMs=$elapsed"
}

function Wait-ApprovalCharge($Broker, [int]$Expected, [int]$ExpectedProfile = -1) {
    # The fixture signals from inside the callback. Check the broker's accounting too.
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $pool = $Broker.GetType().GetField('approvals', $flags).GetValue($Broker)
    $poolGate = $pool.GetType().GetField('readers', $flags).GetValue($pool)
    $charged = $pool.GetType().GetField('outstanding', $flags)
    $profileCharged = $pool.GetType().GetField('profileOutstanding', $flags)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Assert-CoordinatorFixture ([Threading.Monitor]::TryEnter($poolGate, 500)) 'Reader accounting stalled.'
        try {
            $remaining = $charged.GetValue($pool)
            $profileMatches = $ExpectedProfile -lt 0 -or $profileCharged.GetValue($pool) -eq $ExpectedProfile
        }
        finally { [Threading.Monitor]::Exit($poolGate) }
        if ($remaining -eq $Expected -and $profileMatches) { break }
        Assert-CoordinatorFixture ($timer.ElapsedMilliseconds -lt 3500) (
            "Expected $Expected charged authorization readers, observed $remaining. Profile count matched=$profileMatches."
        )
        [Threading.Thread]::Sleep(10)
    } while ($true)
}

function Test-SharedCatalog {
    $sample = New-OperatorCatalog
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings @{ User = [string[]]@('u1') } $sample.Data
    $job.Id = [guid]::NewGuid()
    $job.Pages.HoldAt = 1
    $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Held = [Threading.ManualResetEventSlim]::new()
    $roster.Release = [Threading.ManualResetEventSlim]::new()
    $roster.Drained = [Threading.CountdownEvent]::new(5)
    $profileRoot = Join-Path $FixtureRoot ('pressure-' + [guid]::NewGuid().ToString('N'))
    New-CoordinatorDirectory $profileRoot @() $null
    $history = [ADAnalyzer.Assessment.CheckpointProfile]::new($profileRoot)
    $approved = foreach ($copy in 1,2) {
        $source = New-OperatorCatalog
        [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $job.Id, $roster.Revision,
            $roster.ReaderSid, $source.Definition, $job.Pages.Callback, $job.Proofs.Callback, $source.Bindings)
    }
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeProfileEdits($history, $approved[0])
    $selection = New-ProfileAuthority @($approved[1])
    $witness = $selection.Witness
    $witness.Release = [Threading.ManualResetEventSlim]::new()
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $script:pilotDrained = $false
    $failure = $first = $peer = $null
    try {
        $operators = [string[]]@($a.Sid.Value, $b.Sid.Value)
        $refused = $false
        try {
            $null = $broker.RegisterSharedCatalog($job.Id, $operators, $operators[1], $sample.Definition,
                $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        }
        catch { $refused = $_.Exception.GetBaseException() -is [ArgumentException] }
        Assert-CoordinatorFixture $refused 'Shared reader must be separate from both operators.'
        $plan = $broker.RegisterSharedCatalog($job.Id, $operators, $roster.ReaderSid, $sample.Definition,
            $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $broker.GetApprovedIntent($job.Id)
        $roster.IntentB = $roster.IntentA
        Assert-OperatorRefusal { $broker.EnableForegroundPilot($job.Id) } 'Select one restricted catalog before listening.'
        Assert-OperatorRefusal {
            $null = $broker.RegisterCatalog([guid]::NewGuid(), $operators[0], $sample.Definition,
                $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        } 'Use one shared catalog on a separate restricted coordinator.'
        foreach ($reader in $null, 'S-1-5-21-1-2-3-1191') {
            $other = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
            try {
                if ($null -eq $reader) {
                    $null = $other.RegisterCatalog($job.Id, $operators[0], $sample.Definition,
                        $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
                }
                else {
                    $null = $other.RegisterSharedCatalog($job.Id, $operators, $reader, $sample.Definition,
                        $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
                }
                Assert-CoordinatorFixture ($roster.IntentA -cne $other.GetApprovedIntent($job.Id)) (
                    'Shared approval did not distinguish a different reader or an owner-only registration.'
                )
            }
            finally { $other.Dispose() }
        }
        $operators[1] = $roster.ReaderSid
        $sample.Definition.Rules[0].parameters.allowNeverExpires = $true
        $broker.EnableProfileEdits($history, [ADAnalyzer.Assessment.CatalogApproval[]]@($approved[0]), $selection.Authority)
        $broker.StartListening()

        # Load both ordinary Windows clients before starting any timed operation.
        $first = Start-CoordinatorClient $a SharedStarter $pathA $pathB $job.Id ([guid]::NewGuid()) ([guid]::NewGuid())
        Wait-ControlSignal $first ready 45000
        $peer = Start-CoordinatorClient $b SharedPeer $pathB $pathA $job.Id ([guid]::NewGuid()) ([guid]::NewGuid())
        Wait-ControlSignal $peer ready 45000
        Send-ControlSignal $first offer
        Wait-ControlSignal $first offered
        $roster.Mode = 'RemoveA'
        Send-ControlSignal $first confirm
        Wait-ControlSignal $first withdrawn
        Assert-RosterReads 'A.Offer|A.DiscloseOffer|A.Confirm'
        Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and
            -not [IO.File]::Exists($issuedActive) -and [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) (
            'Revocation before confirmation admitted work.'
        )

        $roster.Mode = 'Allow'
        Send-ControlSignal $first start
        Wait-ControlSignal $first started
        $id = [guid]::ParseExact([IO.File]::ReadAllText($first.PhaseFile + '.issued'), 'D')
        Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000)) 'Missing held shared catalog page.'
        Assert-RosterReads 'A.Offer|A.DiscloseOffer|A.Confirm|A.Admit|A.Disclose'
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        [IO.File]::WriteAllText($peer.PhaseFile + '.other', $id.ToString('D'))
        # Independent confirmation stops after admission. The operator roster remains available.
        $witness.Mode = 'Hold'
        $initialReads = $witness.Reads
        Send-ControlSignal $peer pressure
        Wait-ControlSignal $peer pressured 10000
        Assert-RosterReads 'B.Offer|B.Offer|B.Offer'
        Wait-ApprovalCharge $broker 3 3
        Assert-CoordinatorFixture ($witness.Held -eq 3 -and $witness.Returned -eq 0 -and
            -not $witness.TimedOut -and -not $job.Pages.TimedOut -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|page/User/' -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Timed-out confirmations changed the admission or exceeded their capacity.'
        )
        $roster.Mode = 'HoldCancelA'
        Invoke-HeldCancellation $first $roster
        Send-ControlSignal $peer inspect
        Wait-ControlSignal $peer observed 4500
        Wait-ControlSignal $first bounded 4500
        Assert-RosterReads 'A.Lookup|A.Cancel|B.Lookup|B.Status|B.Disclose'
        $roster.Mode = 'RemoveA'
        Send-ControlSignal $first revoked
        Wait-ControlSignal $first refusedControls 4500
        Assert-RosterReads 'A.Lookup|A.Lookup|A.Lookup|A.Lookup'
        Send-ControlSignal $peer cancel
        try { Wait-ControlSignal $peer controls 4500 }
        catch {
            [Console]::Error.WriteLine('Shared peer control stages: ' + ($roster.Calls.ToArray() -join '|'))
            throw
        }
        Assert-RosterReads ('B.Lookup|B.Status|B.Disclose|B.Lookup|B.Cancel|B.Disclose|' +
            'B.Lookup|B.Status|B.Disclose')
        Wait-ApprovalCharge $broker 4 3
        $held = $broker.GetCatalogProgress($id)
        Assert-CoordinatorFixture ($witness.Held -eq 3 -and $witness.Returned -eq 0 -and
            -not $witness.TimedOut -and -not $witness.Release.IsSet -and -not $job.Pages.Release.IsSet -and
            $held.Admissions -eq 1 -and $held.CancellationRequested -and -not $held.Settled -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'The cancelled request or its late authorization callbacks lost their charge.'
        )
        $witness.Mode = 'Allow'
        $witness.Release.Set()
        Wait-ApprovalCharge $broker 1 0
        Assert-CoordinatorFixture ($witness.Returned -eq 3 -and -not $witness.TimedOut -and
            $witness.Reads -eq $initialReads + 3 -and $witness.Advances -eq 0) 'Late confirmation did not drain.'
        Send-ControlSignal $first revokedStart
        Wait-ControlSignal $first refused
        Assert-RosterReads 'A.Offer'
        Send-ControlSignal $peer busy
        Wait-ControlSignal $peer cancelled 4500
        Assert-RosterReads 'B.Offer|B.DiscloseOffer'

        # Timed-out calls continue to occupy their reader slots until their actual return.
        $roster.Mode = 'HoldStatusA'
        Send-ControlSignal $first saturate
        Wait-ControlSignal $first denied 10000
        Assert-RosterReads 'A.Lookup|A.Status|A.Lookup|A.Status|A.Lookup|A.Status|A.Lookup|A.Status'
        $progress = $broker.GetCatalogProgress($id)
        Assert-CoordinatorFixture (-not $roster.TimedOut -and -not $job.Pages.TimedOut -and
            $progress.Admissions -eq 1 -and $progress.CancellationRequested -and -not $progress.Settled -and
            $progress.CatalogPopulationAttempts -eq 1 -and $progress.CatalogPageAttempts -eq 1 -and
            $job.Pages.Entered.IsSet -and -not $job.Pages.Release.IsSet -and
            $job.Pages.Calls.ToArray()[0].CancellationToken.IsCancellationRequested -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|page/User/' -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'The blocked reader or page timed out, lost capacity or changed the reservation.'
        )
        $roster.Mode = 'RemoveA'
        $roster.Release.Set()
        Assert-CoordinatorFixture ($roster.Drained.Wait(4500) -and -not $roster.TimedOut) (
            'Shared readers did not all return after release.'
        )
        Wait-ApprovalCharge $broker 0
        $job.Pages.Release.Set()
        Send-ControlSignal $peer settle
        Assert-CoordinatorClientExit $peer
        $second = [guid]::ParseExact([IO.File]::ReadAllText($peer.PhaseFile + '.issued'), 'D')
        $result = $broker.GetCatalogResult($second)
        Wait-ApprovalCharge $broker 0 0
        Assert-CoordinatorFixture ($witness.Reads -eq $initialReads + 3 + 2 + 5 -and
            $witness.Held -eq 3 -and $witness.Advances -eq 0 -and -not $job.Pages.TimedOut) (
            'Expected three late returns, two busy confirmations and a fresh five-step start through Dispatch.'
        )
        Assert-CoordinatorFixture ($second -ne $id -and [object]::ReferenceEquals($plan, $result.Plan) -and
            $result.Decisions.Count -eq 1 -and $result.Decisions[0].Outcome -ceq 'Finding' -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|B.Dispatch') (
            'The second operator lost the unchanged shared intent or started more than once.'
        )
        $trace = $roster.Calls.ToArray() -join '|'
        # A poll may lose a race with the terminal write. Require full authorization on both terminal replies.
        $poll = '(B[.]Lookup[|](B[.]Status[|](B[.]Disclose[|])?)?)*B[.]Lookup[|]B[.]Status[|]B[.]Disclose'
        Assert-CoordinatorFixture ($trace -cmatch ('^' + $poll + '[|]' +
            'B[.]Offer[|]B[.]DiscloseOffer[|]B[.]Confirm[|]B[.]Admit[|]B[.]Disclose' +
            '[|]' + $poll + '$')) 'Missing authorization on settlement or readmission.'
        Assert-RosterReads $trace
        [IO.File]::WriteAllText($first.PhaseFile + '.other', $second.ToString('D'))
        $roster.Mode = 'Allow'
        Send-ControlSignal $first read
        Wait-ControlSignal $first readDone
        Assert-RosterReads 'A.Summary|A.Disclose'
        foreach ($stage in 'Summary', 'Disclose') {
            $roster.Mode = 'RemoveAt' + $stage
            Send-ControlSignal $first $stage
            Wait-ControlSignal $first ('denied' + $stage)
            Assert-RosterReads $(if ($stage -ceq 'Summary') { 'A.Summary' } else { 'A.Summary|A.Disclose' })
        }
        Assert-CoordinatorClientExit $first
        Assert-CoordinatorFixture (-not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|page/User/|proof/User|page/User/') (
            'Shared control or retrieval repeated collection.'
        )
        Assert-SyntheticTrace ''

        # A peer control cannot transfer the original durable issuer.
        $script:foregroundReceipts = @(foreach ($client in $first, $peer) {
            $issued = [guid]::ParseExact([IO.File]::ReadAllText($client.PhaseFile + '.issued'), 'D')
            Get-IssuedReceiptName $broker $job.Id $client.Sid $roster.IntentA $issued
        })
        Assert-CoordinatorFixture ($foregroundReceipts.Count -eq 2) 'Lost original shared issuer or intent.'
    }
    catch {
        $failure = $_
        throw
    }
    finally {
        $witness.Release.Set()
        $roster.Release.Set()
        $job.Pages.Release.Set()
        if ($null -ne $first) {
            try { $first.Process.StandardInput.Close() }
            catch [IO.IOException] { [Console]::Error.WriteLine('Shared starter input cleanup failed.') }
        }
        if ($null -ne $failure) {
            try {
                Wait-SharedCatalogDrain $broker
                $script:foregroundReceipts = @(foreach ($client in $first, $peer) {
                    if ($null -eq $client) { continue }
                    $path = $client.PhaseFile + '.issued'
                    if (-not [IO.File]::Exists($path)) { continue }
                    $file = [IO.FileInfo]::new($path)
                    if ($file.Length -ne 36 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
                    $issued = [guid]::ParseExact([IO.File]::ReadAllText($path), 'D')
                    Get-IssuedReceiptName $broker $job.Id $client.Sid $roster.IntentA $issued
                })
            }
            catch { [Console]::Error.WriteLine('Shared control receipts remain unverified.') }
        }
        try {
            $broker.Dispose()
            $script:pilotDrained = $true
            foreach ($signal in $witness.Release, $roster.Held, $roster.Release, $roster.Drained, $job.Pages.Entered, $job.Pages.Release) {
                $signal.Dispose()
            }
        }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('Shared coordinator cleanup did not finish.')
        }
    }
    $pair = Get-IssuedFixturePair $id $second
    $null = Get-PublicationFixtureFiles $profileRoot @('profile.origin')
    $null = Get-PublicationFixtureIdentity $history 'profile.origin'
    [IO.File]::Delete((Join-Path $profileRoot 'profile.origin'))
    [IO.Directory]::Delete($profileRoot)
    Assert-CoordinatorFixture (@($foregroundReceipts | Sort-Object -Unique).Count -eq 2 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $pair.Names }).Count -eq 0) 'Wrong shared receipt set.'
    foreach ($file in $pair.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
}

function Start-ForegroundPilotClient($Account, [string]$Root, [string]$Options,
    [switch]$FromCmd, [switch]$ObserveRequest, [string]$SharedPhase, [switch]$Interrupt,
    [ValidateSet('detail','repeat','closed')][string]$DisplayCase, [switch]$PrepareOnly, [switch]$ObserveIndexed) {
    if ($ObserveIndexed -and ($PrepareOnly -or $SharedPhase -or $Interrupt -or $ObserveRequest -or $DisplayCase -or $FromCmd)) {
        throw 'Only a direct indexed report client can use the byte probe.'
    }
    if ($PrepareOnly -and (-not $SharedPhase -or $Interrupt -or $ObserveRequest -or $DisplayCase)) {
        throw 'Only shared wait clients can prepare a logon.'
    }
    # Only the display controls use a -File wrapper to attach an output sink before the packaged script.
    if ($Interrupt -and ($FromCmd -or -not $SharedPhase)) { throw 'Interrupt requires a direct shared client.' }
    if ($DisplayCase -and (-not $SharedPhase -or ($FromCmd.IsPresent -ne ($DisplayCase -eq 'closed')) -or
            ($Interrupt.IsPresent -eq $FromCmd.IsPresent))) { throw 'Invalid foreground display control.' }
    $mode = if ($DisplayCase) { $DisplayCase } elseif ($Interrupt) { 'interrupt' } elseif ($FromCmd) { 'cmd' } else { 'direct' }
    if ($SharedPhase) { $Options = '-Shared -Verbose ' + $Options }
    Assert-CoordinatorFixture (($engine + $assets) -notmatch '[%"\r\n]' -and $Options -cmatch '^[-a-zA-Z0-9 ]+$') (
        'Unsupported foreground shell fixture arguments.'
    )
    $arguments = '"{0}" {1} {2}' -f $engine, $mode, $Options
    $startup = [Diagnostics.ProcessStartInfo]::new($foregroundHost, $arguments)
    $startup.UserName = $Account.Name
    $startup.Domain = [Environment]::MachineName
    $startup.Password = $Account.Password
    $startup.LoadUserProfile = $true
    $startup.UseShellExecute = $false
    $startup.CreateNoWindow = $true
    $startup.WorkingDirectory = $Root
    $startup.RedirectStandardInput = $true
    $startup.RedirectStandardOutput = $true
    $startup.RedirectStandardError = $true
    $startup.EnvironmentVariables.Clear()
    foreach ($name in 'WINDIR', 'SYSTEMROOT', 'SYSTEMDRIVE', 'COMSPEC') {
        $startup.EnvironmentVariables[$name] = [Environment]::GetEnvironmentVariable($name)
    }
    $startup.EnvironmentVariables['PATH'] = $PSHOME + ';' + (Join-Path $env:WINDIR 'System32')
    $startup.EnvironmentVariables['PSModulePath'] = Join-Path $PSHOME 'Modules'
    $startup.EnvironmentVariables['ADPS_LoadDefaultDrive'] = '0'
    $startup.EnvironmentVariables['POWERSHELL_TELEMETRY_OPTOUT'] = '1'
    $startup.EnvironmentVariables['POWERSHELL_UPDATECHECK'] = 'Off'
    $scratch = $Root
    if ($compilerDirectories.ContainsKey($Account.Sid.Value)) {
        $scratch = $compilerDirectories[$Account.Sid.Value]
    }
    $scratch = Join-Path $scratch ('foreground-' + [guid]::NewGuid().ToString('N'))
    # Let the disposable account create its own cache files in the inherited private directory.
    $startup.EnvironmentVariables['PSModuleAnalysisCachePath'] = $scratch
    $startup.EnvironmentVariables['TEMP'] = [IO.Path]::GetDirectoryName($scratch)
    $startup.EnvironmentVariables['TMP'] = [IO.Path]::GetDirectoryName($scratch)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $child = [pscustomobject]@{
        Process = [Diagnostics.Process]::Start($startup)
        Job = $null
        MinimumProcesses = 2 + [int]$FromCmd.IsPresent
        PreparedWaiter = $PrepareOnly.IsPresent
        StartupWatch = $watch
        Phase = $SharedPhase
        Loaded = $null
        Output = $null
        Error = $null
        Interrupt = $Interrupt.IsPresent
        Control = $null
        First = $null
        Decision = $null
        ReadProbe = $null
    }
    $foregroundClients.Add($child)
    $process = $child.Process
    $child.Job = [ForegroundClientJob]::new($process.Handle)
    if ($PrepareOnly) {
        $process.StandardInput.WriteLine('prepare')
        $process.StandardInput.Flush()
        $child.Loaded = $process.StandardOutput.ReadLineAsync()
        Assert-CoordinatorFixture ($child.Loaded.Wait(60000) -and $child.Loaded.Result -ceq 'Host ready' -and
            -not $process.HasExited) "Failed to prepare the logon for $SharedPhase."
        $watch.Stop()
        Write-Host ("Prepared host {0} setupMs={1}" -f $SharedPhase, $watch.ElapsedMilliseconds)
        return $child
    }
    Start-PreparedForegroundClient $child $ObserveRequest.IsPresent $DisplayCase -ObserveIndexed:$ObserveIndexed
}

function Start-PreparedForegroundClient($child, [bool]$ObserveRequest = $false, [string]$DisplayCase = '', [switch]$ObserveIndexed) {
    $watch = $child.StartupWatch
    Assert-CoordinatorFixture ($null -ne $watch) 'Foreground client has already been started.'
    $child.StartupWatch = $null
    $watch.Start()
    $process = $child.Process
    $SharedPhase = $child.Phase
    $Interrupt = $child.Interrupt
    $child.Error = if ($child.PreparedWaiter -or $ObserveIndexed) {
        [ScanCoordinatorFixtureState]::ReadClientStream($process.StandardError, $false)
    } else { $process.StandardError.ReadToEndAsync() }
    if ($Interrupt) { $child.Control = $process.StandardInput }
    if ($ObserveIndexed) {
        # The host waits for 'start'. Arm the only stdout reader before it can launch the shell.
        $child.ReadProbe = [IndexedReportProbe]::new($process.StandardOutput.BaseStream)
        $child.Output = $child.ReadProbe.Completion
        $child.First = $child.ReadProbe.Line(0)
        Assert-CoordinatorFixture ($child.ReadProbe.Started.Wait(5000) -and
            -not $child.ReadProbe.FirstByte.IsCompleted) 'The indexed stdout reader was not ready before launch.'
    }
    $process.StandardInput.WriteLine('start')
    if ($Interrupt) { $process.StandardInput.Flush() }
    if (-not $Interrupt) { $process.StandardInput.Close() }
    if ($SharedPhase) {
        $child.Loaded = $process.StandardOutput.ReadLineAsync()
        $loadBudget = 60000
        if ($DisplayCase -and $PSVersionTable.PSEdition -eq 'Desktop') {
            # Account for the wrapper and real launcher within the original startup deadline.
            $loadWait = [Diagnostics.Stopwatch]::StartNew()
            Assert-CoordinatorFixture ($child.Loaded.Wait($loadBudget) -and
                $child.Loaded.Result -cmatch '^DisplaySetup hashMs=[0-9]+ loadMs=[0-9]+ bindMs=[0-9]+ attachMs=[0-9]+ utilityMs=[0-9]+$') (
                "Missing display setup timings for $SharedPhase."
            )
            $setupMs = $watch.ElapsedMilliseconds
            $setup = $child.Loaded.Result
            $child.Loaded = $process.StandardOutput.ReadLineAsync()
            $loadBudget -= [int]$loadWait.ElapsedMilliseconds
        }
        Assert-CoordinatorFixture ($loadBudget -gt 0 -and $child.Loaded.Wait($loadBudget) -and
            $child.Loaded.Result -clike '*Foreground client loaded*') "Shared startup failed for $SharedPhase."
        $startupMs = $watch.ElapsedMilliseconds
        $child.First = $process.StandardOutput.ReadLineAsync()
        Assert-CoordinatorFixture ($child.First.Wait(10000)) "No shared foreground response for $SharedPhase."
        Write-Host ("Shared foreground {0} startupMs={1} firstOutputMs={2}" -f
            $SharedPhase, $startupMs, ($watch.ElapsedMilliseconds - $startupMs))
        if ($DisplayCase -and $PSVersionTable.PSEdition -eq 'Desktop') {
            Write-Host ("{0} case={1} throughSetupMs={2} launcherMs={3}" -f
                $setup, $DisplayCase, $setupMs, ($startupMs - $setupMs))
        }
    }
    elseif ($ObserveRequest) {
        $child.First = $process.StandardOutput.ReadLineAsync()
    }
    elseif (-not $ObserveIndexed) {
        $child.Output = $process.StandardOutput.ReadToEndAsync()
    }
    $child
}

function Send-ForegroundInterrupt($Child) {
    Assert-CoordinatorFixture ($Child.Interrupt -and $null -ne $Child.Control -and
        -not $Child.Process.HasExited) 'The isolated foreground console was unavailable.'
    $Child.Control.WriteLine('interrupt')
    $Child.Control.Close()
    $Child.Control = $null
}

function Assert-ForegroundExit($Child, [int]$Expected, [string]$Scenario, [int]$ExitMilliseconds,
    [string]$DisplayError = '') {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Assert-CoordinatorFixture ($Child.Process.WaitForExit($ExitMilliseconds)) "Foreground child stalled for $Scenario."
    $exitMs = $watch.ElapsedMilliseconds
    if (-not $Child.Output.Wait(2000)) {
        throw ('Foreground stdout stalled for {0}. Exit={1} exitMs={2} stdout={3} stderr={4}' -f
            $Scenario, $Child.Process.ExitCode, $exitMs, $Child.Output.Status, $Child.Error.Status)
    }
    Assert-CoordinatorFixture ($Child.Error.Wait(2000)) "Foreground stderr stalled for $Scenario."
    Assert-CoordinatorFixture ($Child.Job.Drain($false) -ge $Child.MinimumProcesses) (
        "Foreground $Scenario did not run the expected process tree."
    )
    if ($null -ne $Child.Loaded) {
        Write-Host ("Shared foreground {0} remainingToExitMs={1} drainMs={2}" -f
            $Scenario, $exitMs, ($watch.ElapsedMilliseconds - $exitMs))
    }
    $stderr = $Child.Error.Result
    $actual = $Child.Process.ExitCode
    $validError = if ($DisplayError) {
        $null -eq $Child.Control -and $stderr -ceq $DisplayError
    }
    elseif ($Child.Interrupt) {
        $null -eq $Child.Control -and $stderr -ceq ('FixtureCtrlC' + [Environment]::NewLine)
    }
    else { $Expected -eq 1 -or $stderr.Length -eq 0 }
    Assert-CoordinatorFixture ($actual -eq $Expected -and $validError) (
        "Foreground $Scenario expected exit $Expected, got $actual with $($stderr.Length) stderr characters."
    )
}

function Assert-ForegroundPilotExit($Child, [int]$Expected, [string]$Scenario, [string[]]$ExpectedText = @(),
    [int]$ExitMilliseconds = 30000) {
    Assert-ForegroundExit $Child $Expected $Scenario $ExitMilliseconds
    $stdout = $Child.Output.Result
    $stderr = $Child.Error.Result
    $requests = @($stdout -split '\r?\n' | Where-Object { $_ -clike 'Request=*' })
    if ($Expected -in 1, 4) {
        Assert-CoordinatorFixture ($requests.Count -eq 0 -and ($stdout + $stderr) -notmatch 'Subject=u1|Evidence=e1|Findings=') (
            "Foreground $Scenario issued an ID or disclosed results."
        )
        return
    }
    foreach ($item in $ExpectedText) {
        Assert-CoordinatorFixture ($stdout.Contains($item)) "Foreground $Scenario missed $item."
    }
    Assert-CoordinatorFixture ($requests.Count -eq 1) "Foreground $Scenario needs one request ID."
    [guid]::ParseExact($requests[0].Substring(8), 'D')
}

function Assert-ForegroundRefusal($Account, [string]$Root, [string]$ProfileId, [string]$Scenario, [string]$Expected) {
    # Cold compilation, the access decision, and process cleanup have independent deadlines.
    $startup = $authorization = $shutdown = -1
    $stage = 'startup'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $client = Start-ForegroundPilotClient $Account $Root "-Profile $ProfileId -WaitSeconds 0 -Verbose" -ObserveRequest
        Assert-CoordinatorFixture ($client.First.Wait(60000) -and
            $client.First.Result -clike '*Foreground client loaded*') "Foreground startup failed for $Scenario."
        $startup = $watch.ElapsedMilliseconds

        $stage = 'authorization'
        $client.Decision = $client.Process.StandardOutput.ReadLineAsync()
        Assert-CoordinatorFixture ($client.Decision.Wait(10000) -and
            $client.Decision.Result -clike "*$Expected*") "Foreground refusal mismatch for $Scenario."
        $authorization = $watch.ElapsedMilliseconds - $startup

        $stage = 'shutdown'
        $client.Output = $client.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundPilotExit $client 1 $Scenario -ExitMilliseconds 10000
        $shutdown = $watch.ElapsedMilliseconds - $startup - $authorization
        $stage = 'validation'
        Assert-CoordinatorFixture ($client.Output.Result.Length -eq 0 -and
            ($client.First.Result + $client.Decision.Result) -notmatch 'Request=|Subject=|Evidence=|Findings=' -and
            $client.Error.Result.Trim() -ceq 'Foreground pilot unavailable. Verify the registered synthetic profile, owner and options.') (
            "Unexpected foreground refusal output for $Scenario."
        )
        Assert-CoordinatorFixture ($roster.Dispatches.Count -eq 0 -and $left.Order.Count -eq 0 -and
            -not [IO.File]::Exists($issuedActive) -and [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) (
            "Invalid foreground selection admitted work for $Scenario."
        )
        $stage = 'complete'
    }
    finally {
        Write-Host ("Foreground {0} startupMs={1} authorizationMs={2} shutdownMs={3} stage={4} elapsedMs={5}" -f
            $Scenario, $startup, $authorization, $shutdown, $stage, $watch.ElapsedMilliseconds)
    }
}

function Close-ForegroundClients {
    $failed = $false
    foreach ($entry in $foregroundClients) {
        try {
            if ($null -ne $entry.Job) {
                $null = $entry.Job.Drain($true)
            }
            elseif (-not $entry.Process.HasExited) {
                # Assignment failed before the release signal, so no shell could start.
                $entry.Process.Kill()
            }
            Assert-CoordinatorFixture ($entry.Process.WaitForExit(5000)) 'Foreground host did not exit.'
            foreach ($reader in @($entry.Loaded, $entry.First, $entry.Decision, $entry.Output, $entry.Error)) {
                if ($null -ne $reader -and -not $reader.Wait(2000)) {
                    throw 'Foreground streams did not close.'
                }
            }
        }
        catch { $failed = $true }
        finally {
            if ($null -ne $entry.Control) {
                try { $entry.Control.Close() }
                catch { $failed = $true }
            }
            if ($null -ne $entry.Job) { $entry.Job.Dispose() }
            $entry.Process.Dispose()
        }
    }
    if ($failed) {
        throw 'A foreground client tree or stream did not settle.'
    }
    $foregroundClients.Clear()
}

function Get-IssuedReceiptName($Broker, $RouteId, $OperatorSid, $ApprovedIntent, [guid]$Id) {
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $journal = $Broker.GetType().GetField('journal', $flags).GetValue($Broker)
    $type = $journal.GetType()
    $batch = $type.GetField('current', $flags).GetValue($journal)
    Assert-CoordinatorFixture ($batch -ne [guid]::Empty -and
        $type.GetField('previous', $flags).GetValue($journal) -eq [guid]::Empty) 'Unexpected foreground batch.'
    $find = $type.GetMethod('FindCompleted', $flags)
    $record = $find.Invoke($journal, [object[]]@($id))
    if ($null -eq $record) { return }
    $request = $record.GetType().GetField('Request', $flags).GetValue($record)
    $requestType = $request.GetType()
    $intent = $requestType.GetField('Intent', $flags).GetValue($request)
    Assert-CoordinatorFixture ($id -ne [guid]::Empty -and
        $requestType.GetField('Id', $flags).GetValue($request) -eq $id -and
        $requestType.GetField('Route', $flags).GetValue($request) -eq $RouteId -and
        $requestType.GetField('OperatorSid', $flags).GetValue($request) -ceq $OperatorSid -and
        [Convert]::ToBase64String($intent) -ceq $ApprovedIntent) 'Unexpected foreground receipt owner.'
    'complete-' + $batch.ToString('N') + '-' + $id.ToString('N') + '.receipt'
}

function Get-ForegroundReceiptNames($Broker, $RouteId, $OperatorSid, $ApprovedIntent, $Clients, [switch]$Shared) {
    # Client output is only a lead. Require a terminal receipt from this fixture's single batch.
    $pattern = if ($Shared) { '^RecoveryId=([0-9a-f-]{36})$' } else { '^Request=([0-9a-f-]{36})$' }
    foreach ($client in $Clients) {
        if ($null -eq $client) { continue }
        foreach ($reader in @($client.First, $client.Output)) {
            if ($null -eq $reader -or $reader.Status -ne 'RanToCompletion') { continue }
            foreach ($line in ($reader.Result -split '\r?\n')) {
                if ($line -cnotmatch $pattern) { continue }
                $id = [guid]::ParseExact($Matches[1], 'D')
                Get-IssuedReceiptName $Broker $RouteId $OperatorSid $ApprovedIntent $id
            }
        }
    }
}

function Test-ForegroundPilot {
    $rule = (Import-PowerShellDataFile -LiteralPath (Join-Path $PackageRoot 'profiles/Catalog-ResultantPolicy-01.psd1')).Rules[0]
    Assert-CoordinatorFixture ($rule.id -ceq 'account.expiry.flag' -and $rule.severity -ceq 'Review') 'Unexpected pilot rule.'
    $definition = @{ ProfileId = 'synthetic'; ScopeId = 'approved'; ReaderViewId = 'reader'; Families = @('User'); Rules = @($rule) }
    $bindings = @{ User = @{ SourceId = 'authority-target'; AuthorityId = 'independent' } }
    $data = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'authority-target'; Rows = [hashtable[]]@(
        @{ Family = 'User'; SubjectId = 'u1'; EvidenceId = 'e1'; Qualified = $true; ScopeId = 'approved'; ReaderViewId = 'reader'
            Facts = @{ enabled = $true; passwordNeverExpires = $true } }
    ) } }
    $left = New-CatalogWorkerCase $definition $bindings @{ User = [string[]]@('u1') } $data
    $left.Id = [guid]::NewGuid()
    $left.Pages.HoldAt = 1
    # Keep the original page held across zero wait, expired approval, polling and cmd admission.
    $defaultHold = $left.Pages.HoldSeconds
    $left.Pages.HoldSeconds = 4 * 30 + $defaultHold
    $left.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $left.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $left.Proofs.HoldAt = 2
    $left.Proofs.Entered = [Threading.ManualResetEventSlim]::new()
    $left.Proofs.Release = [Threading.ManualResetEventSlim]::new()
    $roster = New-OperatorRoster $left @{ Id = [guid]::NewGuid() }
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $config = Join-Path $assets 'ADAnalyzer.pilot'
    $pilotFailure = $null
    $script:pilotDrained = $false
    $phase = 'register'
    try {
        $plan = $broker.RegisterCatalog($left.Id, $a.Sid.Value, $definition, $left.Pages.Callback, $left.Proofs.Callback, $bindings)
        $roster.IntentA = $broker.GetApprovedIntent($left.Id)
        $broker.EnableCatalogCapture($left.Id, 1)
        $binding = $broker.EnableForegroundPilot($left.Id)
        [IO.File]::WriteAllBytes($config, $binding)
        [ScanCoordinatorFixtureState]::VerifyMalformedReply([ADAnalyzer.Assessment.ForegroundPilot], $ownerSid, $config)
        Write-Host 'Foreground rejected a malformed success reply before display.'
        $stale = [Text.Encoding]::UTF8.GetString($binding).Replace($roster.Revision.ToString('D'), [guid]::NewGuid().ToString('D'))
        [IO.File]::WriteAllBytes($config, [Text.Encoding]::UTF8.GetBytes($stale))
        $broker.StartListening()

        $phase = 'stale registration'
        $changed = Start-ForegroundPilotClient $a $pathA '-Profile synthetic'
        Assert-ForegroundPilotExit $changed 1 'obsolete registration'
        Assert-CoordinatorFixture ($changed.Error.Result.Contains('current profile')) 'A stale binding was not rejected by the broker.'
        [IO.File]::WriteAllBytes($config, $binding)
        $phase = 'wrong owner'
        Assert-ForegroundRefusal $b $pathB synthetic $phase 'Foreground access denied'
        $phase = 'wrong profile'
        Assert-ForegroundRefusal $a $pathA other $phase 'Foreground invalid data'

        $phase = 'held page'
        $held = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Detail -FailOn Review'
        Assert-CoordinatorFixture ($left.Pages.Entered.Wait(30000)) 'Foreground worker missed the held page.'
        $heldClock = [Diagnostics.Stopwatch]::StartNew()
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        $phase = 'immediate busy'
        # A client can exit before the broker releases its attachment and waiter.
        Wait-ForegroundAttachments $broker 1 0
        $busy = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -WaitSeconds 0'
        Assert-ForegroundPilotExit $busy 4 'immediate busy'
        Wait-ForegroundAttachments $broker 1 0
        # The deadline starts before approval. Prove expiry without a poll separately from Waiting then Busy.
        $phase = 'expiry during approval'
        $beforeExpiry = $roster.Calls.Count
        $roster.Mode = 'ExpireOfferA'
        try {
            $expired = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -WaitSeconds 1' -ObserveRequest
            Assert-CoordinatorFixture ($expired.First.Wait(30000)) 'No decision after the slow approval.'
            $expired.Output = $expired.Process.StandardOutput.ReadToEndAsync()
            Assert-ForegroundPilotExit $expired 4 'expired approval' -ExitMilliseconds 5000
            Wait-ForegroundAttachments $broker 1 0
        }
        finally { $roster.Mode = 'Allow' }
        $expiryOffers = @($roster.Calls.ToArray() | Select-Object -Skip $beforeExpiry | Where-Object { $_ -ceq 'A.Offer' })
        Assert-CoordinatorFixture ($roster.OfferDelayMs -ge 1000 -and $expiryOffers.Count -eq 1 -and
            $expired.First.Result -ceq 'Busy' -and $expired.Output.Result.Length -eq 0) (
            'Expired approval did not return only Busy without polling.'
        )
        Write-Host ('Foreground expiry before polling, approvalMs={0}.' -f $roster.OfferDelayMs)

        $phase = 'bounded wait'
        $beforeWait = $roster.Calls.Count
        $launchClock = [Diagnostics.Stopwatch]::StartNew()
        $timeout = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -WaitSeconds 3' -ObserveRequest
        Assert-CoordinatorFixture ($timeout.First.Wait(30000)) 'The bounded client stalled before its first line.'
        $busyClock = [Diagnostics.Stopwatch]::StartNew()
        $timeout.Output = $timeout.Process.StandardOutput.ReadToEndAsync()
        if ($timeout.First.Result -cne 'Waiting') {
            # Never include arbitrary client output or an issued request ID in diagnostics.
            $offers = @($roster.Calls.ToArray() | Select-Object -Skip $beforeWait | Where-Object { $_ -ceq 'A.Offer' })
            throw ('Expected Waiting on the held slot. Busy={0}, EOF={1}, offers={2}, launchMs={3}, exited={4}.' -f
                ($timeout.First.Result -ceq 'Busy'), ($null -eq $timeout.First.Result), $offers.Count,
                $launchClock.ElapsedMilliseconds, $timeout.Process.HasExited)
        }
        Assert-ForegroundPilotExit $timeout 4 'bounded busy' -ExitMilliseconds 5000
        Write-Host ("Foreground bounded wait through exit and drain {0} ms, page held {1} ms." -f
            $busyClock.ElapsedMilliseconds, $heldClock.ElapsedMilliseconds)
        Assert-CoordinatorFixture ($timeout.Output.Result.TrimEnd() -ceq 'Busy' -and $busy.Output.Result.TrimEnd() -ceq 'Busy') (
            'The bounded wait did not exercise expiry separately from immediate Busy.'
        )
        if ($held.Process.HasExited) {
            $reason = 'no terminal diagnostic'
            if ($held.Output.Wait(2000)) {
                if ($held.Output.Result.Contains('Approval unavailable.')) { $reason = 'approval unavailable' }
                elseif ($held.Output.Result.Contains('Settlement unresolved.')) { $reason = 'settlement unresolved' }
                elseif ($held.Output.Result.Contains('Cancelled.')) { $reason = 'cancelled' }
            }
            throw ('Foreground holder exited during bounded wait. Exit {0}, {1}.' -f $held.Process.ExitCode, $reason)
        }
        Assert-CoordinatorFixture ($roster.Dispatches.Count -eq 1) 'Foreground wait changed the number of dispatches.'
        Assert-CoordinatorFixture (($left.Order.ToArray() -join '|') -ceq 'proof/User|page/User/') (
            'Foreground wait changed the held proof or page sequence.'
        )
        Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Foreground wait changed the active journal charge.'
        )
        # The next client must wait on the original attachment until this slot settles.
        Wait-ForegroundAttachments $broker 1 0
        $phase = 'cmd admission'
        $command = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -FromCmd -ObserveRequest
        Assert-CoordinatorFixture ($command.First.Wait(30000) -and $command.First.Result -ceq 'Waiting') (
            'The waiting command did not report the busy slot.'
        )
        $command.Output = $command.Process.StandardOutput.ReadToEndAsync()
        Assert-CoordinatorFixture (-not $left.Pages.TimedOut -and -not $left.Proofs.Entered.IsSet -and
            -not $held.Process.HasExited -and $roster.Dispatches.Count -eq 1 -and $left.Order.Count -eq 2) (
            'The waiting command did not preserve the initial page barrier.'
        )
        Write-Host ("Foreground held page across four cold clients {0} ms." -f $heldClock.ElapsedMilliseconds)
        $left.Pages.Release.Set()
        $expected = @('Coverage=Complete Evaluation=Complete', 'Findings=1', 'Severity=Review Count=1', 'Family=User Subject=u1')
        $phase = 'detail and severity'
        $threshold = Assert-ForegroundPilotExit $held 3 'severity and detail' ($expected + @('Check=account.expiry.flag', 'Evidence=e1'))
        $result = $broker.GetCatalogResult($threshold)
        Assert-CoordinatorFixture ([object]::ReferenceEquals($result.Plan, $plan) -and
            $result.Decisions.Count -eq 1 -and $result.Decisions[0].Outcome -ceq 'Finding' -and
            $result.Decisions[0].EvidenceId -ceq 'e1' -and $broker.GetCatalogProgress($threshold).Settled) (
            'Foreground detail was not the issued result.'
        )

        $phase = 'cmd completion'
        Assert-CoordinatorFixture ($left.Proofs.Entered.Wait(10000)) 'The waiting command did not acquire the released slot.'
        $left.Proofs.Release.Set()
        $normal = Assert-ForegroundPilotExit $command 0 'cmd default with finding' $expected
        Assert-CoordinatorFixture ($normal -ne $threshold -and $broker.GetCatalogProgress($normal).Settled) (
            'cmd did not start and settle distinct foreground work.'
        )

        # End this one terminal tree. Keep its managed page held until the broker observes loss.
        $left.Pages.Entered.Reset()
        $left.Pages.Release.Reset()
        $left.Pages.HoldAt = 3
        $left.Pages.HoldSeconds = $defaultHold
        $phase = 'terminal loss'
        $abandoned = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -ObserveRequest
        Assert-CoordinatorFixture ($abandoned.First.Wait(30000) -and $abandoned.First.Result -clike 'Request=*') (
            'The client did not emit its recoverable ID before waiting.'
        )
        $lost = [guid]::ParseExact($abandoned.First.Result.Substring(8), 'D')
        $abandoned.Output = $abandoned.Process.StandardOutput.ReadToEndAsync()
        Assert-CoordinatorFixture ($left.Pages.Entered.Wait(10000) -and -not $abandoned.Process.HasExited -and
            $broker.GetCatalogProgress($lost).Phase -ceq 'Collecting') 'Missing live foreground request.'
        Assert-CoordinatorFixture ($abandoned.Job.Drain($true) -ge $abandoned.MinimumProcesses) (
            'The terminal loss control did not contain the active shell.'
        )
        Assert-CoordinatorFixture ($abandoned.Process.WaitForExit(5000) -and $abandoned.Output.Wait(2000) -and
            $abandoned.Error.Wait(2000)) 'The fixture-owned foreground process did not stop.'
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while (-not $broker.GetCatalogProgress($lost).CancellationRequested -or
            -not $left.Pages.Calls.ToArray()[2].CancellationToken.IsCancellationRequested) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'Terminal loss did not request cancellation.'
            Start-Sleep -Milliseconds 20
        }
        Assert-CoordinatorFixture (-not $broker.GetCatalogProgress($lost).Settled -and
            [IO.File]::Exists($issuedActive)) (
            'Terminal loss released a held page or failed to cancel it.'
        )
        $left.Pages.Release.Set()
        $watch.Restart()
        while ([IO.File]::Exists($issuedActive) -or -not $broker.GetCatalogProgress($lost).Settled) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'Cancellation did not settle the held operation.'
            Start-Sleep -Milliseconds 20
        }
        $cancelled = $broker.GetCatalogProgress($lost)
        Assert-CoordinatorFixture ($cancelled.Phase -ceq 'Cancelled' -and $cancelled.CleanupState -ceq 'Complete' -and
            $null -eq $broker.GetCatalogResult($lost)) 'Terminal loss invented an issued result.'

        # Deliberately omit a peer without changing the finding. Limited takes precedence over severity.
        $left.Proofs.Inputs['User'].Grant.SubjectIds = [string[]]@('u1', 'u2')
        $phase = 'omission'
        $omission = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -FailOn Review'
        $limited = Assert-ForegroundPilotExit $omission 2 'omitted peer' @(
            'Coverage=Limited Evaluation=Complete', 'Findings=1', 'Family=User Subject=u1'
        )
        $result = $broker.GetCatalogResult($limited)
        $failed = $broker.GetCatalogCapture($left.Id, $roster.Revision, $limited)
        Assert-CoordinatorFixture ($failed.Status -ceq 'CaptureLimitExceeded' -and
            $failed.CollectionId -eq $result.Evidence.CollectionId) 'A failed capture was not attached to the successful scan.'
        Assert-OperatorRefusal { $failed.Read() } 'No recorded answer was issued.'
        Assert-CoordinatorFixture ($result.Evidence.Population['User'].Reason -ceq 'PopulationRosterMismatch' -and
            $result.Decisions.Count -eq 1 -and $result.Decisions[0].SubjectId -ceq 'u1' -and
            -not $omission.Output.Result.Contains('Subject=u2') -and -not [IO.File]::Exists($issuedActive)) (
            'The CLI lost the coverage gap or invented an object.'
        )
        Assert-CoordinatorFixture (($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|A.Dispatch|A.Dispatch|A.Dispatch' -and
            ($left.Order.ToArray() -join '|') -ceq (('proof/User|page/User/|' * 4).TrimEnd('|')) -and
            -not $left.Pages.TimedOut -and -not $left.Proofs.TimedOut -and
            -not $left.Pages.WrongThread -and -not $left.Proofs.WrongThread) (
            'Foreground work timed out, bypassed the worker or issued unexpected reads.'
        )
        Assert-SyntheticTrace ''
    }
    catch {
        $pilotFailure = $_
        [Console]::Error.WriteLine(('Foreground phase {0}, line {1}, {2}.' -f $phase,
                $_.InvocationInfo.ScriptLineNumber, $_.Exception.GetType().Name))
        if ($phase -in 'immediate busy', 'expiry during approval', 'bounded wait', 'cmd admission') {
            [Console]::Error.WriteLine(('Held {0} ms, page timeout={1}, second proof entered={2}, dispatches={3}.' -f
                    $heldClock.ElapsedMilliseconds, $left.Pages.TimedOut, $left.Proofs.Entered.IsSet, $roster.Dispatches.Count))
        }
        throw
    }
    finally {
        $problems = [Collections.Generic.List[string]]::new()
        $clients = $foregroundClients.ToArray()
        try { Close-ForegroundClients }
        catch { $problems.Add('client tree') }
        $left.Pages.Release.Set()
        $left.Proofs.Release.Set()
        try {
            if ($null -ne $pilotFailure) {
                $drain = [Diagnostics.Stopwatch]::StartNew()
                while ([IO.File]::Exists($issuedActive) -and $drain.ElapsedMilliseconds -lt 10000) {
                    Start-Sleep -Milliseconds 20
                }
            }
            if ($clients.Count -gt 0 -and $foregroundClients.Count -eq 0 -and -not [IO.File]::Exists($issuedActive)) {
                try {
                    $script:foregroundReceipts = @(Get-ForegroundReceiptNames $broker $left.Id $a.Sid.Value $roster.IntentA $clients)
                }
                catch {
                    $problems.Add(('receipt binding at line {0} ({1})' -f
                        $_.InvocationInfo.ScriptLineNumber, $_.Exception.GetType().Name))
                }
            }
            $broker.Dispose()
            $script:pilotDrained = $true
            $left.Proofs.Entered.Dispose()
            $left.Proofs.Release.Dispose()
            $left.Pages.Entered.Dispose()
            $left.Pages.Release.Dispose()
        }
        catch { $problems.Add('broker settlement') }
        if ($problems.Count -ne 0) {
            $message = 'Foreground cleanup failed for ' + ($problems -join ', ') + '.'
            if ($null -eq $pilotFailure) { throw $message }
            [Console]::Error.WriteLine($message)
        }
    }
    $receipts = Get-IssuedFixturePair $threshold $normal $lost $limited
    Assert-CoordinatorFixture ($foregroundReceipts.Count -eq 4 -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq 4 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $receipts.Names }).Count -eq 0) (
        'The client and broker did not agree on the four terminal receipts.'
    )
    foreach ($file in $receipts.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
    [IO.File]::Delete($config)
}

function Read-SharedStart($Child, [string]$Scenario, [switch]$WatchProgress) {
    Assert-CoordinatorFixture ($Child.First.Result -cmatch '^RecoveryId=([0-9a-f-]{36})$') "Missing recovery ID for $Scenario."
    $id = [guid]::ParseExact($Child.First.Result.Substring(11), 'D')
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $Child.Decision = $Child.Process.StandardOutput.ReadLineAsync()
    Assert-CoordinatorFixture ($id -ne [guid]::Empty -and $Child.Decision.Wait(10000) -and
        $Child.Decision.Result -ceq ('ScanId=' + $id.ToString('D'))) "Unconfirmed start for $Scenario."
    if (-not $WatchProgress) { $Child.Output = $Child.Process.StandardOutput.ReadToEndAsync() }
    Write-Host ("Shared foreground {0} confirmationMs={1}" -f $Scenario, $watch.ElapsedMilliseconds)
    $id
}

function Wait-SharedProgress($Child, [string]$Status) {
    # The first progress update can precede the worker entering the held read.
    $Child.Output = $Child.Process.StandardOutput.ReadLineAsync()
    Assert-CoordinatorFixture ($Child.Output.Wait(5000)) "Shared console stalled before $Status."
    if ($Status -ceq 'Collecting' -and $Child.Output.Result -ceq 'Status=Preparing') {
        $Child.Output = $Child.Process.StandardOutput.ReadLineAsync()
        Assert-CoordinatorFixture ($Child.Output.Wait(5000)) 'Shared console stalled after preparation.'
    }
    Assert-CoordinatorFixture ($Child.Output.Result -ceq ('Status=' + $Status)) (
        "Missing $Status progress from the shared console."
    )
}

function New-SharedDetailCase {
    $sample = New-OperatorCatalog
    $sample.Definition.Families = @('User','Computer')
    $sample.Bindings.Computer = @{ SourceId = 'host-fixture'; AuthorityId = 'inventory-fixture' }
    $clean = $sample.Data['User/'].Rows[0].Clone()
    $clean.SubjectId = 'u2'
    $clean.EvidenceId = 'e2'
    $clean.Facts = @{ enabled = $true; passwordNeverExpires = $false }
    $sample.Data['User/'].Rows = [hashtable[]]@($sample.Data['User/'].Rows[0], $clean)
    $sample.Data['Computer/'] = @{
        Reply = 'CompleteFrom'
        Source = 'host-fixture'
        Rows = [hashtable[]]@(
            @{ Family = 'Computer'; SubjectId = 'pc=1'; EvidenceId = 'e3'; Qualified = $true
               ScopeId = 'approved'; ReaderViewId = 'reader'; Facts = @{} }
        )
    }
    $sample.Roster = @{ User = [string[]]@('u1','u2'); Computer = [string[]]@('pc=1') }
    $sample
}

function Test-InventoryDetail {
    # The command below exercises the authenticated disclosure. Check mixed evidence at the same renderer.
    $type = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.PilotReport', $true)
    $render = $type.GetMethod('Lines', [Reflection.BindingFlags]'NonPublic,Static')
    foreach ($case in 'missing','unqualified','conflict','unbound','distinct positions') {
        $sample = New-SharedDetailCase
        $page = $sample.Data['Computer/']
        $first = $page.Rows[0]
        $sample.Roster.Computer = [string[]]@('pc=1','peer')
        if ($case -ceq 'unbound') {
            $page.Source = 'alternate-fixture'
        }
        elseif ($case -cne 'missing') {
            $peer = $first.Clone()
            $peer.SubjectId = 'peer'
            $peer.EvidenceId = 'peer-first'
            $peer.Qualified = $case -cne 'unqualified'
            $page.Rows = [hashtable[]]@($first, $peer)
            if ($case -cin 'conflict','distinct positions') {
                $again = $peer.Clone()
                $again.EvidenceId = 'peer-next'
                if ($case -ceq 'conflict') { $again.Qualified = $false }
                else { $again.Dimensions = @{ test = 'extra' } }
                $page.Rows = [hashtable[]]@($first, $peer, $again)
            }
        }
        $work = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
        $report = Invoke-CatalogWorkerCase $work @('User/','Computer/')
        $issued = $report.Evaluation
        $revision = [guid]::NewGuid()
        $lines = @($render.Invoke($null, [object[]]@($issued, $true, $revision)))
        $summary = @($render.Invoke($null, [object[]]@($issued, $false, $revision)))
        $privateDetail = @($render.Invoke($null, [object[]]@($issued, $true, $null)))
        $expected = @(
            if ($case -cne 'unbound') {
                'InventoryRow Family=Computer Subject=pc~003D1 Evidence=e3 Scope=PositionOnly ObjectVerdict=None'
            }
            switch ($case) {
                'unbound' { 'InventoryRow Family=Computer Subject=~missing Reason=PopulationCoverageUnverified' }
                'unqualified' { 'InventoryRow Family=Computer Subject=~missing Reason=UnqualifiedEvidence' }
                'conflict' { 'InventoryRow Family=Computer Subject=~missing Reason=ConflictingEvidence' }
                'distinct positions' {
                    'InventoryRow Family=Computer Subject=peer Evidence=peer-first Scope=PositionOnly ObjectVerdict=None'
                    'InventoryRow Family=Computer Subject=peer Evidence=peer-next Scope=PositionOnly ObjectVerdict=None InventoryPosition=3'
                }
            }
        )
        Assert-CoordinatorFixture ((($lines -clike 'InventoryRow *') -join '|') -ceq ($expected -join '|') -and
            -not (($summary + $privateDetail) -cmatch '^(InventoryRow |PopulationProof=|Profile=)') -and
            $issued.Decisions.Count -eq 2 -and $work.Order.Count -eq 4) "Wrong inventory disclosure for $case."
    }
}

function Get-SharedFixtureIntent($Revision, $Definition, $Sample, $Job, $Roster, $Operators) {
    # Register without listening. Use the production revision and reader binding.
    $registration = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($Revision, $Roster.Callback)
    try {
        $null = $registration.RegisterSharedCatalog($Job.Id, $Operators, $Roster.ReaderSid, $Definition,
            $Job.Pages.Callback, $Job.Proofs.Callback, $Sample.Bindings)
        $registration.GetApprovedIntent($Job.Id)
    }
    finally { $registration.Dispose() }
}

function New-IndependentApproval([string]$BrokerSid, [guid]$Route, [guid]$Revision, [string]$Change) {
    # Rebuild the trusted inputs before registration. Never use the listening route's digest as approval.
    $approved = New-SharedDetailCase
    $reader = 'S-1-5-21-1-2-3-1190'
    switch ($Change) {
        'Broker'    { $BrokerSid = 'S-1-5-21-1-2-3-1192' }
        'Route'     { $Route = [guid]::NewGuid() }
        'Revision'  { $Revision = [guid]::NewGuid() }
        'Reader'    { $reader = 'S-1-5-21-1-2-3-1193' }
        'Profile'   { $approved.Definition.ProfileId = 'other-profile' }
        'View'      { $approved.Definition.ReaderViewId = 'other-view' }
        'Source'    { $approved.Bindings.User.SourceId = 'other-source' }
        'Authority' { $approved.Bindings.Computer.AuthorityId = 'other-inventory' }
        'Rule'      { $approved.Definition.Rules[0].parameters.allowNeverExpires = $true }
        'Scope'     { $approved.Definition.ScopeId = 'other-scope' }
        'Approved'  { }
        default     { throw 'Unknown approval control.' }
    }
    $approval = [ADAnalyzer.Assessment.CatalogApproval]::new(
        $BrokerSid, $Route, $Revision, $reader, $approved.Definition, $approved.Bindings)
    $approved.Definition.ScopeId = 'changed-after-approval'
    $approved.Bindings.User.SourceId = 'changed-after-approval'
    $approval
}

function Assert-PublicationRefusal([scriptblock]$Action, [type]$Kind, [string]$Reason) {
    try { $null = & $Action }
    catch {
        $cause = $_.Exception.GetBaseException()
        if (-not $Kind.IsInstanceOfType($cause) -or $cause.Message -cne $Reason) { throw }
        return
    }
    throw "Expected a publication refusal. $Reason"
}

function Get-PublicationFixtureIdentity($Store, [string]$Name, [byte[]]$Create) {
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $directory = $Store.GetType().GetMethod('Open', $flags).Invoke($Store, $null)
    $stream = $null
    $failure = $null
    try {
        $options = [object[]]@($Name, [IO.FileMode]::Open, [IO.FileAccess]::Read)
        if ($PSBoundParameters.ContainsKey('Create')) {
            $options[1] = [IO.FileMode]::CreateNew
            $options[2] = [IO.FileAccess]::ReadWrite
        }
        $stream = $directory.GetType().GetMethod('OpenChild', $flags).Invoke($directory, $options)
        if ($PSBoundParameters.ContainsKey('Create')) {
            $stream.Write($Create, 0, $Create.Length)
            $stream.Flush($true)
        }
        $directory.GetType().GetMethod('GetProtectedChildIdentity', $flags).Invoke(
            $directory, [object[]]@($stream, $Name))
    }
    catch { $failure = $_; throw }
    finally {
        $cleanup = $null
        foreach ($owned in @($stream, $directory)) {
            if ($null -eq $owned) { continue }
            try { $owned.Dispose() }
            catch { if ($null -eq $cleanup) { $cleanup = $_ } }
        }
        if ($null -eq $failure -and $null -ne $cleanup) { throw $cleanup }
    }
}

function Get-PublicationFixtureFiles([string]$Root, [string[]]$Expected) {
    Assert-OrdinaryDirectory $Root
    $files = @(Get-ChildItem -LiteralPath $Root -Force)
    Assert-CoordinatorFixture ($files.Count -eq $Expected.Count -and @($files | Where-Object {
        $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin $Expected
    }).Count -eq 0) 'Unexpected report store children.'
    $files
}

function Remove-PublicationFixtureStore($Store, [string]$Custody, [string]$Root, [string[]]$Expected) {
    Assert-CoordinatorFixture ([ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($Store) -ceq $Custody) (
        'Report custody changed before cleanup.'
    )
    $files = @(Get-PublicationFixtureFiles $Root $Expected)
    # Check private ownership and reject aliases before removing any file.
    foreach ($file in $files) { $null = Get-PublicationFixtureIdentity $Store $file.Name }
    foreach ($file in $files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($Root)
}

function Add-PublicationConflict($Store, $Operation, $Recording, $Selection, $Prefix, $Scenario) {
    # Only in a new disposable arm after authenticating the original NoReport.
    # Add one protected contradiction without replacing any prior file.
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $type = $Operation.GetType()
    $choice = $type.GetField('choice', $instance).GetValue($Operation)
    if ($Scenario -cin 'SameActive','MalformedActive') {
        $name = 'catalog-publication.active'
        $digest = $type.GetMethod('Digest', $static)
        $binding = $digest.Invoke($null, [object[]]@(,$choice))
        [string[]]$fields = @('Intent', $binding, $Selection, $Recording.OperationId.ToString('D'),
            $Recording.CollectionId.ToString('D'), $Recording.EvaluationId.ToString('D'),
            $Recording.CompletedAt.ToString('o', [Globalization.CultureInfo]::InvariantCulture), '30')
        if ($Scenario -ceq 'MalformedActive') {
            # Keep a well-formed distinct digest but omit a required member.
            $other = [Text.Encoding]::UTF8.GetBytes('unrelated')
            $fields[1] = $digest.Invoke($null, [object[]]@(,$other))
            Assert-CoordinatorFixture ($fields[1] -cne $binding) 'Expected a distinct binding.'
            $fields = $fields[0..5]
        }
        $payload = $type.GetMethod('Encode', $static).Invoke($null, [object[]]@(,$fields))
    }
    elseif ($Scenario -cin 'LateSettled','LateRetiring') {
        $name = $Prefix + $(if ($Scenario -ceq 'LateSettled') { '.settled' } else { '.retiring' })
        # A protected record in the wrong role cannot confer retirement authority.
        $payload = $choice
    }
    else { throw 'Unexpected publication conflict.' }
    $directory = $Store.GetType().GetMethod('Open', $instance).Invoke($Store, $null)
    try {
        $lease = $directory.GetType().GetMethod('TryAcquireScanLease', $instance).Invoke($directory, [object[]]@($false))
        Assert-CoordinatorFixture ($null -ne $lease) 'Missing publication conflict lease.'
        try {
            $null = $type.GetMethod('Confirm', $static).Invoke($null, [object[]]@($directory, $name, $payload))
        }
        finally { $lease.Dispose() }
    }
    finally { $directory.Dispose() }
    $name
}

function Assert-PendingRefusal($Recording, $Approval, $Store, $Custody, $Partition, $Request, $Root, $Names,
    $Case, $Expected, $Witness = 'catalog-publication.active') {
    # A fresh broker must not dispatch the scan or change the retained evidence.
    $snapshot = @{ Root = $Root; Partition = $Partition; Remaining = $Names; Original = @{} }
    foreach ($file in Get-PublicationFixtureFiles $Root $Names) {
        $snapshot.Original[$file.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))
    }
    $claim = Get-PublicationFixtureIdentity $Store $Witness
    $sample = New-SharedDetailCase
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = $Recording.RouteId
    $roster = New-OperatorRoster $job $job
    $roster.Revision = $Recording.Revision
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Approval = $Approval
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $script:pilotDrained = $false
    try {
        $null = $broker.RegisterSharedCatalog($job.Id, [string[]]@($a.Sid.Value,$b.Sid.Value), $roster.ReaderSid,
            $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $broker.GetApprovedIntent($job.Id)
        $roster.IntentB = $roster.IntentA
        $broker.EnableReportStore($Store, $Custody, $Partition, $Approval, 1MB, 1MB)
        $broker.StartListening()
        foreach ($read in 1,2) {
            $answer = $broker.ReconcileReport($Request)
            Assert-RetainedFiles $snapshot
            Assert-CoordinatorFixture ((Get-PublicationFixtureIdentity $Store $Witness) -ceq $claim -and
                $job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and $roster.Calls.Count -eq 0) (
                "Lookup $read replaced evidence or repeated work at $Case."
            )
            Assert-CoordinatorFixture ($answer -ceq $Expected) (
                "Refusal returned $answer at $Case on lookup $read. Expected $Expected."
            )
        }
    }
    finally { $broker.Dispose(); $script:pilotDrained = $true }
    Assert-RetainedFiles $snapshot
    Assert-CoordinatorFixture ((Get-PublicationFixtureIdentity $Store $Witness) -ceq $claim) (
        "Broker shutdown changed protected evidence at $Case."
    )
}

function Test-CatalogPublicationFaults($Recording, $Approval, [string]$Parent, $QuotaCapture) {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $owner = [ADAnalyzer.Assessment.ScanCoordinator]
    $type = $owner.Assembly.GetType('ADAnalyzer.Assessment.CatalogPublication', $true)
    $constructors = @($type.GetConstructors($flags))
    Assert-CoordinatorFixture ($constructors.Count -eq 1 -and
        $constructors[0].GetParameters().Length -eq 10 -and
        $Recording.GetType() -eq $owner.GetNestedType('RecordedReport') -and
        $Recording.Status -ceq 'Captured' -and $Approval -is [ADAnalyzer.Assessment.CatalogApproval] -and
        $QuotaCapture.Status -ceq 'Captured' -and $QuotaCapture.RequestId -ne $Recording.RequestId -and
        $Recording.GetType().GetField('Audience', $flags).GetValue($Recording) -ceq 'BrokerMediated/DirectOperators/S-1-5-32-544') (
        'Rebind the publication fixture to the exact package and shared recording.'
    )
    $ctor = $constructors[0]
    $select = $type.GetMethod('Select', $flags)
    $publish = $type.GetMethod('Publish', $flags)
    $noReport = $type.GetMethod('NoReport', $flags)
    $reconcile = $type.GetMethod('Reconcile', $flags)
    $recover = $type.GetMethod('RecoverChoice', [Reflection.BindingFlags]'NonPublic,Static')
    $issuer = $Recording.GetType().GetField('OperatorSid', $flags).GetValue($Recording)
    $selection = $Recording.GetType().GetField('Selection', $flags).GetValue($Recording)
    $request = $Recording.RequestId
    foreach ($field in 'ProfileId','Revision','Route','Intent','Reader','Broker') {
        $approved = $Approval.GetType().GetProperty($field, $flags).GetValue($Approval, $null)
        $actual = switch ($field) {
            'ProfileId' { $Recording.ProfileId }
            'Revision' { $Recording.Revision }
            'Route' { $Recording.RouteId }
            'Intent' { $Recording.GetType().GetField($field,$flags).GetValue($Recording) }
            default { $Recording.GetType().GetField(($field + 'Sid'),$flags).GetValue($Recording) }
        }
        Assert-CoordinatorFixture ($null -ne $approved -and $actual -ceq $approved) "Wrong original $field."
    }
    Assert-OrdinaryDirectory $Parent
    Assert-CoordinatorFixture ([IO.Path]::GetFullPath($Parent) -ceq $Parent -and
        $Parent.StartsWith($temporary,[StringComparison]::OrdinalIgnoreCase) -and
        [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and $HostedIdentityFixture) (
        'Use the existing owned Windows coordinator scratch directory.'
    )
    $private = [ADAnalyzer.Assessment.CheckpointProfile]::new($Parent)
    $private.Verify()
    $denial = 'Current report authority could not be established.'
    $busy = 'Resolve the existing report request first.'
    $sequence = @('Select1','Select2','Reserve1','Reserve2','Stage1','Write1','Prepare1','Publish1','Commit1','Settle1','Release1')
    $cases = @('Ordinary','LostReply','Competitor','CommitCompetitor','RootSwap','LeaseBusy','Quota','Withheld','Failed') + $sequence
    $createTarget = ${function:Get-PublicationFixtureIdentity}
    $bytes = $Recording.GetType().GetMethod('Copy',$flags).Invoke($Recording,$null)
    try {
        $encoded = [Convert]::ToBase64String($bytes)
        # The fresh child roots keep failed arms isolated and the longest staging path short on 5.1.
        $arm = $refusalChecks = $conflictChecks = 0
        $conflicts = @('SameActive','MalformedActive','LateSettled','LateRetiring')
        foreach ($scenario in ($cases + $conflicts)) {
            $case = if ($scenario -cin $conflicts) { 'Failed' } else { $scenario }
            $arm++
            $root = [IO.Path]::Combine($Parent, ('p' + $arm))
            New-CoordinatorDirectory $root @() $null
            $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
            $custody = [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($store)
            $partition = [guid]::NewGuid()
            $attempt = [guid]::NewGuid()
            $prefix = 'report-' + $partition.ToString('N') + '-' + $request.ToString('N')
            $file = $prefix + '.catalog'
            $leaf = [IO.Path]::Combine($root, $file)
            $stage = [IO.Path]::Combine($root, ($prefix + '-' + $attempt.ToString('N') + '.stage'))
            $claim = [IO.Path]::Combine($root, 'catalog-publication.active')
            $choice = [IO.Path]::Combine($root, ($prefix + '.choice'))
            $otherName = 'report-' + [guid]::NewGuid().ToString('N') + '-' + [guid]::NewGuid().ToString('N') + '.catalog'
            $otherId = Get-PublicationFixtureIdentity $store $otherName $bytes
            $otherPath = [IO.Path]::Combine($root, $otherName)
            $names = @($otherName)
            if ($case -cne 'Select1') { $names += 'scan.lease' }
            $competing = $case -cin 'Competitor','CommitCompetitor'
            $state = @{ Cut = $case; Counts = @{}; Trace = [Collections.Generic.List[string]]::new(); Rival = $null }
            # Func's input type is contravariant. No runtime type emitted for an internal C# owner.
            $callback = {
                param($operation, $purpose, $binding)
                $n = 1 + [int]$state.Counts[$purpose]
                $state.Counts[$purpose] = $n
                $at = $purpose + $n
                $state.Trace.Add($at)
                if ($binding -cne $selection -and
                    ($purpose -cnotin 'Select','Reconcile','NoReport' -or -not [string]::IsNullOrEmpty($binding))) {
                    throw 'Wrong report selection.'
                }
                if ($state.Cut -ceq 'CommitCompetitor' -and $at -ceq 'Commit1') {
                    # Claim the destination during the final approval, after staging and before the rename.
                    if ($null -ne $state.Rival -or [IO.File]::Exists($leaf) -or
                        -not [IO.File]::Exists([IO.Path]::Combine($root, ($prefix + '.prepared')))) {
                        throw 'The final competing publication missed its intended window.'
                    }
                    $state.Rival = & $createTarget $store $file $bytes
                }
                return ($state.Cut -cne $at)
            }.GetNewClosure()
            $grant = [Func[object,string,string,bool]]$callback
            Assert-CoordinatorFixture ($ctor.GetParameters()[9].ParameterType.IsInstanceOfType($grant)) (
                'This engine did not bind the publication grant.'
            )
            [long]$limit = [long]$bytes.Length * 3
            [long]$profileLimit = $bytes.Length
            # Charge the competing file too, so this arm reaches create-only commit.
            if ($competing) { $profileLimit *= 2 }
            if ($case -ceq 'Quota') { $limit = [long]$bytes.Length * 2 - 1 }
            $arguments = [object[]]@($store, $custody, $partition, $Approval, $issuer,
                $request, $attempt, $limit, $profileLimit, $grant)
            $checkRefusal = $case -cin 'Stage1','Settle1','Release1'
            if ($checkRefusal) {
                # Use the other issued scan with an actual refusal before a different reservation.
                $withhold = $case -ceq 'Stage1'
                $priorSelection = $QuotaCapture.GetType().GetField('Selection', $flags).GetValue($QuotaCapture)
                $priorCalls = [Collections.Generic.List[string]]::new()
                $priorGrant = {
                    param($operation, $purpose, $binding)
                    $priorCalls.Add($purpose)
                    return (($purpose -cin 'Select','Reconcile' -and [string]::IsNullOrEmpty($binding)) -or
                        ($withhold -and $purpose -ceq 'NoReport' -and [string]::IsNullOrEmpty($binding)) -or
                        (-not $withhold -and $purpose -ceq 'Reserve' -and $binding -ceq $priorSelection))
                }.GetNewClosure()
                $earlier = $arguments.Clone()
                $earlier[5] = $QuotaCapture.RequestId
                $earlier[6] = [guid]::NewGuid()
                $earlier[7] = [long]1MB
                $earlier[8] = 1L
                $earlier[9] = [Func[object,string,string,bool]]$priorGrant
                $refused = $ctor.Invoke($earlier)
                $null = $select.Invoke($refused, $null)
                if ($withhold) {
                    $priorResult = $noReport.Invoke($refused, [object[]]@($true))
                    $priorReason = 'Withheld'
                    $priorTrace = 'Select|Select|NoReport|Reconcile'
                }
                else {
                    $priorResult = $publish.Invoke($refused, [object[]]@($QuotaCapture))
                    $priorReason = 'Failed'
                    $priorTrace = 'Select|Select|Reserve|Reconcile'
                }
                $priorArgs = [object[]]@($false, $null)
                $priorOutcome = $reconcile.Invoke($refused, $priorArgs)
                $priorExpected = $priorReason + '/Unverified'
                Assert-CoordinatorFixture ($priorResult -ceq $priorReason -and
                    ($priorOutcome + '/' + $priorArgs[1]) -ceq $priorExpected -and
                    ($priorCalls -join '|') -ceq $priorTrace) 'Missing prior confirmed refusal.'
                $priorPrefix = 'report-' + $partition.ToString('N') + '-' + $QuotaCapture.RequestId.ToString('N')
                $names += ($priorPrefix + '.choice'), ($priorPrefix + '.failed')
                $null = Get-PublicationFixtureFiles $root $names
            }
            $operation = $ctor.Invoke($arguments)
            $cut = [array]::IndexOf($sequence, $case)
            if ($case -cin 'Select1','Select2') {
                Assert-PublicationRefusal { $select.Invoke($operation, $null) } ([UnauthorizedAccessException]) $denial
                Assert-CoordinatorFixture (-not [IO.File]::Exists($choice) -and -not [IO.File]::Exists($stage) -and
                    -not [IO.File]::Exists($leaf) -and ($state.Trace -join '|') -ceq ($sequence[0..$cut] -join '|')) (
                    "Unexpected choice or boundary at $case."
                )
            }
            else {
                $null = $select.Invoke($operation, $null)
                Assert-CoordinatorFixture ([IO.File]::Exists($choice)) 'Missing durable Save choice.'
                $names += $prefix + '.choice'
                if ($case -ceq 'RootSwap') {
                    $saved = $root + '-original'
                    [IO.Directory]::Move($root, $saved)
                    New-CoordinatorDirectory $root @() $null
                    $replacement = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
                    $freshCustody = [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($replacement)
                    Assert-CoordinatorFixture ($freshCustody -cne $custody) 'The replacement reused the former custody proof.'
                    Assert-PublicationRefusal { $publish.Invoke($operation, [object[]]@($Recording)) } (
                        [UnauthorizedAccessException]) $denial
                    Assert-CoordinatorFixture ([IO.Directory]::GetFileSystemEntries($root).Length -eq 0 -and
                        [IO.File]::Exists([IO.Path]::Combine($saved, ($prefix + '.choice'))) -and
                        -not [IO.File]::Exists([IO.Path]::Combine($saved, $file))) 'Swapped root accepted a Save.'
                    Remove-PublicationFixtureStore $replacement $freshCustody $root @()
                    $root = $saved
                    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
                    $otherPath = [IO.Path]::Combine($root, $otherName)
                }
                else {
                    if ($case -ceq 'Competitor') {
                        $state.Rival = Get-PublicationFixtureIdentity $store $file $bytes
                    }
                    if ($case -ceq 'LeaseBusy') {
                        $lease = [IO.File]::Open([IO.Path]::Combine($root,'scan.lease'),
                            [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
                        $failure = $null
                        try {
                            Assert-PublicationRefusal { $publish.Invoke($operation, [object[]]@($Recording)) } (
                                [InvalidOperationException]) 'The report store is occupied.'
                        }
                        catch { $failure = $_; throw }
                        finally {
                            try { $lease.Dispose() }
                            catch { if ($null -eq $failure) { throw } }
                        }
                    }
                    elseif ($case -cin 'Withheld','Failed') {
                        $reason = $noReport.Invoke($operation, [object[]]@(($case -ceq 'Withheld')))
                        Assert-CoordinatorFixture ($reason -ceq $case -and
                            ($state.Trace -join '|') -ceq 'Select1|Select2|NoReport1') 'Missing nonpublication receipt.'
                        Assert-PublicationRefusal { $publish.Invoke($operation, [object[]]@($Recording)) } (
                            [InvalidOperationException]) 'A report attempt needs reconciliation.'
                    }
                    elseif ($cut -ge 0) {
                        Assert-PublicationRefusal { $publish.Invoke($operation, [object[]]@($Recording)) } (
                            [UnauthorizedAccessException]) $denial
                        Assert-CoordinatorFixture (($state.Trace -join '|') -ceq ($sequence[0..$cut] -join '|')) (
                            "Missing or repeated permission boundary at $case."
                        )
                    }
                    else {
                        $reply = $publish.Invoke($operation, [object[]]@($Recording))
                        # Discard the call result. The recovery assertion below sees only the durable choice.
                        if ($case -ceq 'LostReply') { $reply = $null }
                        elseif ($case -ceq 'Quota') {
                            Assert-CoordinatorFixture ($reply -ceq 'Failed') 'One byte over host quota succeeded.'
                        }
                        elseif ($competing) {
                            Assert-CoordinatorFixture ($reply -ceq 'Conflict' -and $null -ne $state.Rival -and
                                ($state.Trace -join '|') -ceq ($sequence -join '|')) 'The competing report was replaced.'
                        }
                        else {
                            Assert-CoordinatorFixture ($reply -ceq 'Published' -and
                                ($state.Trace -join '|') -ceq ($sequence -join '|')) 'Ordinary publication failed.'
                        }
                    }
                    $state.Cut = ''
                    $held = $cut -ge 4
                    $staged = $cut -ge 5 -and $cut -le 8
                    Assert-CoordinatorFixture ([IO.File]::Exists($claim) -eq $held -and
                        [IO.File]::Exists($stage) -eq $staged) "Wrong retained claim or staging entry at $case."
                    if ($staged) {
                        $length = if ($case -ceq 'Write1') { 0 } else { $bytes.Length }
                        Assert-CoordinatorFixture ([IO.FileInfo]::new($stage).Length -eq $length) "Wrong stage length at $case."
                    }
                    $expected = 'Published/OriginalBytes'
                    if ($case -cin 'Reserve1','Reserve2','LeaseBusy') { $expected = 'NoConfirmedIntent/Unverified' }
                    elseif ($case -cin 'Quota','Failed') { $expected = 'Failed/Unverified' }
                    elseif ($case -ceq 'Withheld') { $expected = 'Withheld/Unverified' }
                    elseif ($case -cin 'Stage1','Write1','Prepare1') { $expected = 'Unresolved/Unverified' }
                    elseif ($case -cin 'Publish1','Commit1') { $expected = 'Unresolved/Missing' }
                    elseif ($case -ceq 'Settle1') { $expected = 'Unresolved/OriginalBytes' }
                    elseif ($competing) { $expected = 'Conflict/OtherFile' }
                    $visible = $expected -clike '*/OriginalBytes' -or $competing
                    Assert-CoordinatorFixture ([IO.File]::Exists($leaf) -eq $visible) "Wrong final visibility at $case."
                    if ($visible) {
                        Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($leaf)) -ceq $encoded) (
                            "The visible file differs from the exact approved bytes at $case."
                        )
                    }
                    if ($competing) {
                        Assert-CoordinatorFixture ((Get-PublicationFixtureIdentity $store $file) -ceq $state.Rival) (
                            'The matching file belonged to the competitor.'
                        )
                    }
                    if ($held) {
                        if ($checkRefusal) {
                            $pending = $names + @('catalog-publication.active', ($prefix + '.intent'))
                            if ($case -cne 'Stage1') { $pending += $file, ($prefix + '.owned'), ($prefix + '.prepared') }
                            if ($case -ceq 'Release1') { $pending += $prefix + '.done' }
                            Assert-PendingRefusal $Recording $Approval $store $custody $partition $QuotaCapture.RequestId $root $pending $case $priorExpected
                            $refusalChecks++
                        }
                        $different = $arguments.Clone()
                        $different[5] = [guid]::NewGuid()
                        $different[6] = [guid]::NewGuid()
                        $second = $ctor.Invoke($different)
                        Assert-PublicationRefusal { $select.Invoke($second, $null) } ([InvalidOperationException]) $busy
                    }

                    # Reconstruct using only a fresh lookup of the original choice. No second Publish.
                    $lookup = [object[]]@($store,$custody,$partition,$request,$null,[guid]::Empty)
                    $recoveredIntent = $recover.Invoke($null,$lookup)
                    Assert-CoordinatorFixture ($recoveredIntent -ceq $Recording.GetType().GetField('Intent',$flags).GetValue($Recording)) (
                        "Recovery selected the wrong approval at $case."
                    )
                    Assert-CoordinatorFixture ($lookup[4] -ceq $issuer -and $lookup[5] -eq $attempt) (
                        "Wrong request provenance at $case."
                    )
                    $restored = $arguments.Clone()
                    $restored[4] = $lookup[4]
                    $restored[6] = $lookup[5]
                    $fresh = $ctor.Invoke($restored)
                    if ($case -cin 'LostReply','Release1') {
                        $wrong = $restored.Clone()
                        $wrong[6] = [guid]::NewGuid()
                        $wrongOwner = $ctor.Invoke($wrong)
                        Assert-PublicationRefusal { $reconcile.Invoke($wrongOwner, [object[]]@($true, $null)) } (
                            [IO.InvalidDataException]) 'The protected report record does not identify this attempt.'
                        foreach ($point in 'Reconcile1','Reconcile2','Reconcile3') {
                            $state.Cut = $point
                            $state.Counts = @{}
                            Assert-PublicationRefusal { $reconcile.Invoke($fresh, [object[]]@($true, $null)) } (
                                [UnauthorizedAccessException]) $denial
                            Assert-CoordinatorFixture ([IO.File]::Exists($claim) -eq $held) (
                                "A refused $point released the report."
                            )
                        }
                        $state.Cut = ''
                    }
                    foreach ($release in $false, $true, $true) {
                        $params = [object[]]@($release, $null)
                        $outcome = $reconcile.Invoke($fresh, $params)
                        if ($release -and $case -ceq 'Release1') { $held = $false }
                        Assert-CoordinatorFixture (($outcome + '/' + $params[1]) -ceq $expected -and
                            [IO.File]::Exists($claim) -eq $held -and [IO.File]::Exists($stage) -eq $staged) (
                            "Recovery changed or retried $case."
                        )
                    }
                    $settled = $competing -or $case -cin 'Ordinary','LostReply','Release1'
                    $records = @{ choice = $true; intent = ($settled -or $cut -ge 4)
                        owned = ($settled -or $cut -ge 5); prepared = ($settled -or $cut -ge 7)
                        done = $settled; failed = ($case -cin 'Quota','Failed','Withheld') }
                    if ($visible) { $names += $file }
                    if ($staged) { $names += [IO.Path]::GetFileName($stage) }
                    if ($held) { $names += 'catalog-publication.active' }
                    foreach ($name in $records.Keys) {
                        if ($name -cne 'choice' -and $records[$name]) { $names += $prefix + '.' + $name }
                        $receipt = [IO.Path]::Combine($root, ($prefix + '.' + $name))
                        Assert-CoordinatorFixture ([IO.File]::Exists($receipt) -eq $records[$name]) (
                            "Unexpected retention of $name at $case."
                        )
                    }
                }
            }
            if ($scenario -cin $conflicts) {
                $witness = Add-PublicationConflict $store $operation $Recording $selection $prefix $scenario
                $names += $witness
                Assert-PendingRefusal $Recording $Approval $store $custody $partition $request $root $names $scenario 'Unresolved/Unverified' $witness
                $conflictChecks++
            }
            Assert-CoordinatorFixture ((Get-PublicationFixtureIdentity $store $otherName) -ceq $otherId -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($otherPath)) -ceq $encoded) (
                "An unrelated profile's report changed at $case."
            )
            Remove-PublicationFixtureStore $store $custody $root $names
        }
        Assert-CoordinatorFixture ($cases.Count -eq 20 -and $arm -eq 24 -and $conflictChecks -eq 4 -and
            $refusalChecks -eq 3) 'Incomplete publication, conflict or independent refusal controls.'
    }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Assert-DetachedSlot($Broker, $Peer, [string]$Stage) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Send-ControlSignal $Peer $Stage
    Wait-ControlSignal $Peer ($Stage + 'Checked') 18000
    Wait-ForegroundAttachments $Broker 0 0
    Write-Host ('Detached scan {0} peer control and contention ms {1}' -f $Stage, $watch.ElapsedMilliseconds)
}

function Assert-SharedSaveCharge($Broker, $Job, $Client, [guid]$Request, [string]$Done, [switch]$LoseReply, $ReportClock = $null, [switch]$Background, $SlotClient = $null) {
    # Hold the scan journal, not the report directory, through publication.
    Assert-CoordinatorFixture ($Job.Pages.Entered.Wait(5000)) 'The Save worker missed its held first page.'
    if ($LoseReply) { Wait-SharedProgress $Client Collecting }
    $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $journal = $Broker.GetType().GetField('journal', $flags).GetValue($Broker)
    $directory = $journal.GetType().GetField('directory', $flags).GetValue($journal)
    $storage = $directory.GetType().GetField('gate', $flags).GetValue($directory)
    $held = @{
        Ready = [Threading.ManualResetEventSlim]::new()
        Resume = [Threading.ManualResetEventSlim]::new()
        Delay = $null
    }
    $failure = $null
    try {
        $held.Delay = [ScanCoordinatorFixtureState]::HoldJournal($storage, $held.Ready, $held.Resume)
        Assert-CoordinatorFixture ($held.Ready.Wait(6000)) 'The Save journal barrier did not arm.'
        $Job.Pages.Release.Set()
        Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForSettlementOwner($Broker, $Request)) (
            'The Save worker did not reach settlement.'
        )
        $issued = $Broker.GetCatalogResult($Request)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists($Done) -and $clock.ElapsedMilliseconds -lt 10000) {
            Start-Sleep -Milliseconds 20
        }
        Assert-CoordinatorFixture ($null -ne $issued -and [IO.File]::Exists($Done) -and
            -not $held.Delay.IsCompleted -and $Client.Process.HasExited -eq $Background.IsPresent -and
            -not [IO.File]::Exists([IO.Path]::ChangeExtension($Done, '.settled')) -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Save did not retain the issued result and charge through the report commit.'
        )
        if ($Background) {
            Assert-DetachedSlot $Broker $SlotClient 'commit'
            Assert-CoordinatorFixture (-not $held.Delay.IsCompleted -and
                [object]::ReferenceEquals($issued, $Broker.GetCatalogResult($Request)) -and
                -not [IO.File]::Exists([IO.Path]::ChangeExtension($Done, '.settled')) -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                'A detached scan lost its result or original reservation during the terminal write.'
            )
        }
        if ($null -ne $ReportClock) {
            # The publisher has committed the file but the scan's terminal journal is still held.
            $before = $ReportClock.Reads
            $ReportClock.Set([DateTimeOffset]::UtcNow.AddDays(31))
            try {
                $null = $Broker.GetType().GetMethod('SweepExpiredReports', $flags).Invoke($Broker, $null)
                Assert-CoordinatorFixture ($ReportClock.Reads -gt $before -and -not $held.Delay.IsCompleted -and
                    [IO.File]::Exists($Done) -and [IO.File]::Exists([IO.Path]::ChangeExtension($Done, '.catalog')) -and
                    -not [IO.File]::Exists([IO.Path]::ChangeExtension($Done, '.settled')) -and
                    -not [IO.File]::Exists([IO.Path]::ChangeExtension($Done, '.retiring')) -and
                    [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                    'A held terminal journal permitted retirement or released the scan.'
                )
            }
            finally { $ReportClock.Set([DateTimeOffset]::UtcNow) }
        }
        if ($LoseReply) {
            # The terminal journal still owns the slot. Wait for an actual progress frame before ending this job.
            $Client.Output = $Client.Process.StandardOutput.ReadLineAsync()
            Assert-CoordinatorFixture ($Client.Output.Wait(5000)) 'No Save progress before terminal loss.'
            if ($Client.Output.Result -ceq 'Status=Evaluating') { Wait-SharedProgress $Client Settling }
            Assert-CoordinatorFixture ($Client.Output.Result -ceq 'Status=Settling') 'The client missed the settlement barrier.'
            $Client.Output = $Client.Process.StandardOutput.ReadToEndAsync()
            Wait-ForegroundAttachments $Broker 1 0
            Assert-CoordinatorFixture (-not $held.Delay.IsCompleted -and -not $Client.Process.HasExited -and
                $Client.Job.Drain($true) -ge $Client.MinimumProcesses -and $Client.Process.WaitForExit(5000) -and
                $Client.Output.Wait(2000) -and $Client.Error.Wait(2000) -and $Client.Process.ExitCode -eq 1223 -and
                $Client.Output.Result.Length -eq 0 -and $Client.Error.Result.Length -eq 0) (
                'The controlled client escaped its assigned job or received a terminal reply.'
            )
            Wait-ForegroundAttachments $Broker 0 0
            $receipt = 'complete-*-' + $Request.ToString('N') + '.receipt'
            Assert-CoordinatorFixture (-not $held.Delay.IsCompleted -and [IO.File]::Exists($Done) -and
                [IO.Directory]::GetFiles($storagePath, $receipt).Length -eq 0 -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge -and
                [object]::ReferenceEquals($issued, $Broker.GetCatalogResult($Request)) -and
                -not $Broker.GetCatalogProgress($Request).CancellationRequested) (
                'Loss of the Save client released the original charge or withdrew the issued answer.'
            )
        }
        $issued
    }
    catch { $failure = $_; throw }
    finally {
        try { Close-HistoryBarrier $held }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('The Save journal barrier did not drain after failure.')
        }
    }
}

# New-SharedDetailCase has two decisions and one inventory-only Computer.
# Freeze these rows independently of both the capture and the transfer renderer.
function Assert-SharedDecisionPair([string[]]$Rows, [string]$Boundary) {
    $expected = @(
        'Decision Index=1 Family=User Subject=u1 Check=account.expiry.flag Rule=account.expiry.flag Version=1 Kind=decision Outcome=Finding Reason=ConditionMet Severity=Review Evidence=e1'
        'Decision Index=2 Family=User Subject=u2 Check=account.expiry.flag Rule=account.expiry.flag Version=1 Kind=decision Outcome=ScopedNonfinding Reason=ConditionNotMet Severity=Review Evidence=e2'
    )
    function Test-ExactPair([string[]]$Candidate) {
        return $Candidate.Count -eq 2 -and
            [string]::Equals($Candidate[0], $expected[0], [StringComparison]::Ordinal) -and
            [string]::Equals($Candidate[1], $expected[1], [StringComparison]::Ordinal)
    }
    Assert-CoordinatorFixture (Test-ExactPair $Rows) "Wrong ordered positions at $Boundary."

    # Change detached strings only. Each negative preserves the original totals.
    $positive = 'Outcome=Finding Reason=ConditionMet'
    $negative = 'Outcome=ScopedNonfinding Reason=ConditionNotMet'
    $swap = $Rows.Clone()
    $swap[0] = $Rows[0].Replace($positive, $negative)
    $swap[1] = $Rows[1].Replace($negative, $positive)
    $wrong = $Rows.Clone()
    $wrong[1] = $Rows[1].Replace('Check=account.expiry.flag ', 'Check=other ')
    Assert-CoordinatorFixture (-not (Test-ExactPair $swap) -and -not (Test-ExactPair $wrong) -and
        $swap[0].Contains($negative) -and $swap[1].Contains($positive) -and $wrong[1].Contains('Check=other ') -and
        (Test-ExactPair $Rows)) "A detached control failed at $Boundary."
}

function Assert-SharedIssuePair($Issued) {
    $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($Issued)
    $computer = $report.InspectObject('Computer', 'pc=1')
    Assert-CoordinatorFixture ($Issued.Plan.ProfileId -ceq 'synthetic' -and $Issued.Plan.ScopeId -ceq 'approved' -and
        $Issued.Plan.ReaderViewId -ceq 'reader' -and $Issued.Status -ceq 'Complete' -and
        $Issued.PopulationCoverage -ceq 'Complete' -and $Issued.ActiveExceptions.Count -eq 0 -and
        $Issued.DimensionGaps.Count -eq 0 -and $Issued.Decisions.Count -eq 2 -and
        $null -ne $computer -and $computer.InventoryOnly -and @($computer.Decisions).Count -eq 0) (
        'Wrong issued scope, inventory or exceptions.'
    )
    $rows = foreach ($i in 0,1) {
        $d = $Issued.Decisions[$i]
        Assert-CoordinatorFixture ($d.Dimensions.Count -eq 0 -and $null -eq $d.Policy) 'Unexpected decision context.'
        'Decision Index={0} Family={1} Subject={2} Check={3} Rule={4} Version={5} Kind={6} Outcome={7} Reason={8} Severity={9} Evidence={10}' -f
            ($i + 1), $d.Family, $d.SubjectId, $d.CheckId, $d.RuleId, $d.DefinitionVersion, $d.Kind, $d.Outcome, $d.Reason, $d.Severity, $d.EvidenceId
    }
    Assert-SharedDecisionPair $rows 'issuance'
}

function Assert-SharedPeerPair([string]$Text, $Capture) {
    $lines = @($Text -split '\r?\n' | Where-Object { $_ })
    $header = $lines[0].Split(' ')
    foreach ($token in 'Catalog','Version=1','Profile=synthetic','Scope=approved','ReaderView=reader',
        'Status=Complete','Coverage=Complete','Decisions=2','Exceptions=0','Gaps=0',
        "Route=$($Capture.RouteId)","Request=$($Capture.RequestId)","Operation=$($Capture.OperationId)",
        "Revision=$($Capture.Revision)","Collection=$($Capture.CollectionId)","Evaluation=$($Capture.EvaluationId)") {
        Assert-CoordinatorFixture (@($header -ceq $token).Count -eq 1) 'Wrong protected report binding.'
    }
    Assert-CoordinatorFixture ($lines[-1] -ceq "ReportTransfer=Complete Request=$($Capture.RequestId)" -and
        @($lines -clike 'Inventory *').Count -eq 1 -and
        $lines -ccontains 'Inventory Index=1 Family=Computer Subject=pc~003D1 Evidence=e3' -and
        @($lines -cmatch '^(Dimension|Exception|Gap|Policy) ').Count -eq 0) 'Wrong protected inventory or extra positions.'
    $suffix = ' GuidanceDisclosure=Withheld'
    $rows = foreach ($line in ($lines -clike 'Decision *')) {
        Assert-CoordinatorFixture ($line.EndsWith($suffix, [StringComparison]::Ordinal)) 'Wrong guidance disclosure.'
        $line.Substring(0, $line.Length - $suffix.Length)
    }
    Assert-SharedDecisionPair $rows 'peer reopen'
}

function Get-ExpectedReportRows($Capture) {
    # Byte fidelity is separate from the independent decision pair. Never read the store or reuse the CLI renderer here.
    $reader = $Capture.Read()
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    try { $document.Load($reader) }
    finally { $reader.Dispose() }
    $issued = $document.DocumentElement
    Assert-CoordinatorFixture ($issued.GetAttribute('Request') -ceq $Capture.RequestId.ToString('D') -and
        $issued.GetAttribute('Operation') -ceq $Capture.OperationId.ToString('D') -and
        $issued.GetAttribute('Collection') -ceq $Capture.CollectionId.ToString('D') -and
        $issued.GetAttribute('Evaluation') -ceq $Capture.EvaluationId.ToString('D') -and
        $issued.GetAttribute('Revision') -ceq $Capture.Revision.ToString('D') -and
        $issued.GetAttribute('Profile') -ceq 'synthetic' -and $issued.GetAttribute('Scope') -ceq 'approved' -and
        $issued.GetAttribute('Coverage') -ceq 'Complete' -and $issued.GetAttribute('Status') -ceq 'Complete' -and
        $null -ne $issued.SelectSingleNode("Family[@Family='User' and @Expected='2' and @Matched='2']") -and
        $null -ne $issued.SelectSingleNode("Family[@Family='Computer' and @Expected='1' and @Matched='1']") -and
        $null -ne $issued.SelectSingleNode("Inventory[@Family='Computer' and @Subject='pc=1' and @Evidence='e3']") -and
        $issued.SelectNodes('Decision').Count -eq 2 -and
        $null -ne $issued.SelectSingleNode("Decision[1][@Subject='u1' and @Check='account.expiry.flag' and @Outcome='Finding' and @Reason='ConditionMet' and @Evidence='e1']") -and
        $null -ne $issued.SelectSingleNode("Decision[2][@Subject='u2' and @Check='account.expiry.flag' and @Outcome='ScopedNonfinding' and @Reason='ConditionNotMet' and @Evidence='e2']") -and
        $document.OuterXml -cnotmatch 'S-1-|passwordNeverExpires|private-left|private-right') (
        'The saved answer lost the expected evidence or disclosed private inputs.'
    )
    $rows = [Collections.Generic.List[string]]::new()
    $prefix = 0
    $escape = [Text.RegularExpressions.MatchEvaluator]{ param($m) '~{0:X4}' -f [int]$m.Value[0] }
    foreach ($element in $document.SelectNodes('//*')) {
        $line = $element.LocalName
        foreach ($attribute in $element.Attributes) {
            $value = [regex]::Replace($attribute.Value, '[^A-Za-z0-9._-]', $escape)
            $line += ' ' + $attribute.Name + '=' + $value
        }
        Assert-CoordinatorFixture ($line.Length -le 4093) 'Rebind the disclosure count for a multi-frame fixture row.'
        $rows.Add($line)
        if ($element.LocalName -ceq 'Decision' -and $prefix -eq 0) { $prefix = $rows.Count }
    }
    $nl = [Environment]::NewLine
    [pscustomobject]@{
        Count = $rows.Count
        PrefixCount = $prefix
        Prefix = ($rows.GetRange(0, $prefix) -join $nl) + $nl
        Full = ($rows -join $nl) + $nl + ('ReportTransfer=Complete Request={0:D}' -f $Capture.RequestId) + $nl
    }
}

function Send-RecoveryControl($Child, [object[]]$Fields) {
    $frame = [Text.Encoding]::ASCII.GetBytes(($Fields -join [Environment]::NewLine) + [Environment]::NewLine)
    $write = $Child.Process.StandardInput.BaseStream.WriteAsync($frame, 0, $frame.Length)
    Assert-CoordinatorFixture ($write.Wait(10000)) 'Recovery child input stalled.'
}

# Only fixture barriers use the private per-child directory. The report still travels on the broker pipe.
function Send-ReportSignal($Root, $Name, [string]$Value, [Threading.Tasks.Task]$Pending) {
    Assert-CoordinatorFixture ($Value -cmatch '^[ -~]{1,4096}$') 'Invalid recovery signal.'
    $path = [IO.Path]::Combine($Root, $Name)
    $bytes = [Text.Encoding]::ASCII.GetBytes($Value)
    $stream = [IO.File]::Open($path + '.pending', [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $stream.Write($bytes, 0, $bytes.Length) }
    finally { $stream.Dispose() }
    if ($null -ne $Pending -and $Pending.IsCompleted) { throw 'Reader output preceded lookup release.' }
    [IO.File]::Move($path + '.pending', $path)
}

function Receive-ReportSignal($Root, $Name, $Limit, $Child = $null, [scriptblock]$OnContention = $null) {
    $path = [IO.Path]::Combine($Root, $Name)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($path)) {
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt $Limit -and
            ($null -eq $Child -or -not $Child.Process.HasExited)) "Missing recovery signal $Name."
        [Threading.Thread]::Sleep(10)
    }
    # A published barrier may be visible before Windows allows a reader to open it.
    # Only retry sharing or lock violations on this fixture file, never the broker request.
    for ($retry = 0; ; $retry++) {
        $file = [IO.FileInfo]::new($path)
        Assert-CoordinatorFixture ($file.Length -gt 0 -and $file.Length -le 4096 -and
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'Unexpected recovery signal file.'
        try { return [IO.File]::ReadAllText($path, [Text.Encoding]::ASCII) }
        catch {
            $cause = $_.Exception.GetBaseException()
            if ($cause -isnot [IO.IOException] -or $cause.HResult -notin 0x80070020,0x80070021 -or
                $retry -ge 25 -or $watch.ElapsedMilliseconds + 10 -ge $Limit) { throw }
            if ($OnContention) { & $OnContention }
            [Threading.Thread]::Sleep(10)
            if ($watch.ElapsedMilliseconds -ge $Limit) { throw }
        }
    }
}

function Test-RecoverySignalLock {
    $name = 'recovery-lock-' + [guid]::NewGuid().ToString('N')
    $path = Join-Path $FixtureRoot $name
    Send-ReportSignal $FixtureRoot $name 'original'
    try {
        $hold = [IO.File]::Open($path, 'Open', 'Read', 'None')
        try {
            $refused = $false
            try { $null = Receive-ReportSignal $FixtureRoot $name 50 }
            catch {
                $errorCause = $_.Exception.GetBaseException()
                if ($errorCause -isnot [IO.IOException] -or $errorCause.HResult -ne 0x80070020) { throw }
                $refused = $true
            }
            $seen = @{ Count = 0 }
            $value = Receive-ReportSignal $FixtureRoot $name 2000 -OnContention {
                $seen.Count++
                $hold.Dispose()
            }
            Assert-CoordinatorFixture ($refused -and $seen.Count -ge 1 -and $value -ceq 'original') (
                'A locked recovery signal was skipped or changed.'
            )
        }
        finally { $hold.Dispose() }
    }
    finally { [IO.File]::Delete($path) }
}

function Assert-RestartedReport($Root, $Custody, $Partition, $Route, $Revision, $Request, $Capture,
    [switch]$Observe, [switch]$CheckPositions, $Indexed) {
    $fresh = Join-Path $Root 'recovery-child'
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -RecoverSaved -FixtureRoot "{1}" -PackageRoot "{2}"' -f
        $PSCommandPath, $fresh, $PackageRoot
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $oversized = $null -ne $Indexed
    $options = '-Profile synthetic -Report ' + $Capture.RequestId.ToString('D')
    $phases = @('denied','withdrawn','interrupted','complete')
    if ($oversized) {
        Assert-CoordinatorFixture ((Split-Path -Leaf $Root) -ceq 'limited-indexed' -and -not $Observe -and
            -not $CheckPositions -and $Capture.Status -ceq 'CaptureLimitExceeded' -and
            $Request -eq $Capture.RequestId -and $Capture.RouteId -eq $Route -and $Capture.Revision -eq $Revision -and
            $Capture.OperationId -notin @([guid]::Empty, $Request, $Capture.CollectionId, $Capture.EvaluationId)) (
            'Expected an oversized original without an in-memory report.'
        )
        $phases = @('indexed')
    }
    else { $oracle = Get-ExpectedReportRows $Capture }
    if ((Split-Path -Leaf $Root) -ceq 'background') {
        Assert-CoordinatorFixture (-not $Observe -and $Request -eq $Capture.RequestId) 'Expected the exact detached request.'
        $phases = @('complete')
    }
    if ($Observe) {
        $arguments += ' -ObserveReport'
        $phases = @('complete')
    }
    $script:pilotDrained = $false
    $failure = $null
    $verified = 0
    $transfer = 'Input'
    $closed = $false
    $child = Start-CoordinatorCrashChild $arguments -RedirectInput -ReportDialogue
    try {
        # Supply only the identifiers and policy expiry or test cutoffs. Keep every expected result in the parent.
        $fields = @($Custody, $Partition, $Route, $Revision, $Request, $a.Sid.Value, $b.Sid.Value, $Capture.RequestId)
        if ($oversized) { $fields += $Indexed.Until.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
        else { $fields += $oracle.Count, $oracle.PrefixCount }
        Send-RecoveryControl $child $fields
        $child.Process.StandardInput.Close()
        $closed = $true
        $transfer = 'Registration'
        $registration = Receive-ReportSignal $child.Dialogue 'registration' 90000 $child
        $binding = [Convert]::FromBase64String($registration)
        $parts = [Text.Encoding]::UTF8.GetString($binding).Split([char]10)
        $intent = $Capture.GetType().GetField('Intent', [Reflection.BindingFlags]'NonPublic,Instance').GetValue($Capture)
        Assert-CoordinatorFixture ($parts.Length -eq 9 -and $parts[0] -ceq 'ADAnalyzer.SharedForeground.2' -and
            $parts[1] -ceq $ownerSid.Value -and $parts[2] -ceq $Route.ToString('D') -and
            $parts[3] -ceq $Revision.ToString('D') -and [guid]::ParseExact($parts[4], 'D') -ne [guid]::Empty -and
            $parts[5] -ceq 'synthetic' -and $parts[6] -ceq 'approved' -and
            $parts[7] -ceq $intent -and $parts[8] -ceq 'S-1-5-21-1-2-3-1190') 'Wrong recovery registration.'
        $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($binding, 0, $binding.Length) }
        finally { $stream.Dispose() }
        foreach ($phase in $phases) {
            $transfer = 'Peer'
            $signal = Receive-ReportSignal $child.Dialogue "phase-$verified" 10000 $child
            Assert-CoordinatorFixture ($signal -ceq $phase) "Wrong recovery phase before $phase."
            if ($oversized) {
                Assert-SelectedUserReport $Route $Request $Capture.CollectionId $Capture.EvaluationId -Oversized -ColdChild $child -Capture $Capture -Indexed $Indexed
                Send-ReportSignal $child.Dialogue "ack-$verified" $phase
                $verified++
                continue
            }
            $complete = $phase -ceq 'complete'
            $peer = Start-ForegroundPilotClient $b $pathB $options -SharedPhase $phase -FromCmd:$complete
            $peer.Output = $peer.Process.StandardOutput.ReadToEndAsync()
            $expected = ''
            $diagnostic = 'Saved report unavailable.' + [Environment]::NewLine
            if ($complete) {
                $expected = $oracle.Full
                $diagnostic = ''
            }
            elseif ($phase -ceq 'interrupted') {
                $expected = $oracle.Prefix
                $diagnostic = 'Saved report interrupted.' + [Environment]::NewLine
            }
            Assert-ForegroundExit $peer ([int](-not $complete)) $phase 15000 $diagnostic
            $actual = $peer.Output.Result
            if ($null -ne $peer.First.Result) { $actual = $peer.First.Result + [Environment]::NewLine + $actual }
            Assert-CoordinatorFixture ([string]::Equals($actual, $expected, [StringComparison]::Ordinal)) (
                "Wrong exact saved report or disclosure boundary for $phase."
            )
            $transfer = 'Acknowledgement'
            Send-ReportSignal $child.Dialogue "ack-$verified" $phase
            $verified++
        }
        $transfer = 'Receipt'
        Assert-CoordinatorFixture ($child.Process.WaitForExit(90000)) 'Report recovery process timed out.'
        Assert-CoordinatorFixture ($child.Out.Wait(5000) -and $child.Error.Wait(5000)) 'Recovery streams are still open.'
        Assert-CoordinatorFixture ($verified -eq $phases.Count -and $child.Process.ExitCode -eq 0 -and $child.Error.Result.Length -eq 0 -and
            $child.Out.Result.Trim() -ceq 'RecoveredOnce') 'Report recovery child failed.'
    }
    catch { $failure = $_; throw }
    finally {
        $cleanup = $null
        if (-not $closed) {
            try { $child.Process.StandardInput.Close() }
            catch { $cleanup = $_ }
        }
        if ($null -ne $failure) {
            # A failed pipe write can follow an earlier child error. Preserve both without printing the input or output.
            try {
                $close = if ($null -eq $cleanup) { 'OK' } else { $cleanup.Exception.GetBaseException().GetType().Name }
                $diagnostic = 'Unavailable'
                if ($child.Error.Wait(5000) -and
                    $child.Error.Result.Trim() -cmatch '^Recovery/[A-Za-z]{1,24}/[0-9]{1,5}/[A-Za-z]{1,64}Exception$') {
                    $diagnostic = $child.Error.Result.Trim()
                }
                Write-Host ('Saved report parent={0}/{1} peers={2} close={3} child={4}' -f $transfer,
                    $failure.Exception.GetBaseException().GetType().Name, $verified, $close, $diagnostic)
            }
            catch { Write-Host 'Saved report process diagnostic unavailable.' }
        }
        try { Close-ForegroundClients }
        catch { if ($null -eq $cleanup) { $cleanup = $_ } }
        if ($null -ne $cleanup) {
            if ($null -eq $failure) { throw $cleanup }
            [Console]::Error.WriteLine('Report peer cleanup is unverified.')
        }
    }
    $script:pilotDrained = $true
    Assert-CoordinatorFixture (([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) (
        'The disposable reader registration changed before recovery completed.'
    )
    [IO.File]::Delete($config)
    if ($oversized) { 'PASS packaged cold indexed peer reopened 40 exact decisions after a held lookup with no dispatch' }
    if ($CheckPositions) {
        Assert-CoordinatorFixture ($phase -ceq 'complete' -and -not $Observe) 'Expected a completed peer read.'
        Assert-SharedPeerPair $actual $Capture
    }
}

function New-ReportClock($Broker, [DateTimeOffset]$At) {
    $clock = [SyntheticReportClock]::new()
    $clock.Set($At)
    $Broker.GetType().GetField('reportClock', [Reflection.BindingFlags]'NonPublic,Instance').SetValue(
        $Broker, $clock.Callback)
    $clock
}

function Assert-RetainedFiles($Retention, [guid]$Retired = [guid]::Empty, [guid]$Partition = $Retention.Partition) {
    if ($Retired -ne [guid]::Empty) {
        $key = 'report-' + $Partition.ToString('N') + '-' + $Retired.ToString('N')
        $old = $Retention.Remaining.Count
        $Retention.Remaining = @($Retention.Remaining | Where-Object { -not $_.StartsWith($key + '.', [StringComparison]::Ordinal) })
        Assert-CoordinatorFixture ($old - $Retention.Remaining.Count -eq 7) 'Expected one settled publication.'
    }
    foreach ($file in Get-PublicationFixtureFiles $Retention.Root $Retention.Remaining) {
        Assert-CoordinatorFixture ($Retention.Original[$file.Name] -ceq
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))) 'A retained report or receipt changed.'
    }
}

function Test-SavedCutoff($Broker, $Clock, $Roster, $Route, $Capture, $Retention) {
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $open = $Broker.GetType().GetMethod('OpenSavedCatalog', $flags)
    $sweep = $Broker.GetType().GetMethod('SweepExpiredReports', $flags)
    $short = [object[]]@($Route, $Retention.Short, $b.Sid.Value)
    $sweeps = $Broker.GetType().GetField('completedReportSweeps', $flags)
    $normal = [object[]]@($Route, $Capture.RequestId, $b.Sid.Value)
    $lookup = @('B.ReportLookup','B.ReportRead','B.ReceiptReportRead','B.ReportRead','B.ReceiptReportRead')
    $disclosure = @('B.ReportDisclose','B.ReceiptReportDisclose')
    $calls = @($Roster.Calls.ToArray())
    # Preserve the pre-expiry read and turnover controls before making any retirement eligible.
    Assert-RetainedFiles $Retention
    $view = $open.Invoke($Broker, $short)
    try {
        $authorize = $view.GetType().GetMethod('RequireDisclosure', $flags)
        $null = $authorize.Invoke($view, $null)
        $xml = $view.GetType().GetField('Reader', $flags).GetValue($view)
        Assert-CoordinatorFixture ($xml.Read() -and $xml.Name -ceq 'Catalog' -and
            $xml.GetAttribute('Request') -ceq $Retention.Short.ToString('D') -and
            $xml.GetAttribute('Evaluation') -ceq $Retention.Evaluation.ToString('D')) 'Wrong short-period report.'
        # Calculate from the issued completion, independently of metadata, file timestamps and the current policy.
        $finished = [DateTimeOffset]::ParseExact($xml.GetAttribute('CompletedAt'), 'o', [Globalization.CultureInfo]::InvariantCulture)
        $due = $finished.AddDays(7)
    }
    finally { $view.Dispose() }
    $calls += $lookup + $disclosure
    $Clock.Set($due.AddTicks(-1))
    $null = $sweep.Invoke($Broker, $null)
    Assert-RetainedFiles $Retention
    $view = $open.Invoke($Broker, $short)
    try {
        $null = $authorize.Invoke($view, $null)
        $pending = $view.GetType().GetField('Reader', $flags).GetValue($view)
        Assert-CoordinatorFixture ($pending.Read() -and $pending.Name -ceq 'Catalog' -and
            $pending.GetAttribute('Request') -ceq $Retention.Short.ToString('D')) 'No authorized pre-expiry header.'
        $calls += $lookup + $disclosure
        $Clock.Set($due)
        $null = $sweep.Invoke($Broker, $null)
        Assert-RetainedFiles $Retention
        $withdrawn = $false
        try { $null = $authorize.Invoke($view, $null) }
        catch { $withdrawn = $_.Exception.GetBaseException() -is [UnauthorizedAccessException] }
        Assert-CoordinatorFixture $withdrawn 'The existing reader could obtain another row at expiry.'
        $calls += $disclosure
        # Exercise a real new peer while the existing controlled read still pins the exact file.
        $peer = Start-ForegroundPilotClient $b $pathB ('-Profile synthetic -Report ' + $Retention.Short.ToString('D')) -SharedPhase 'expired'
        $peer.Output = $peer.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $peer 1 'expired' 15000 ('Saved report unavailable.' + [Environment]::NewLine)
        $calls += $lookup
        Assert-CoordinatorFixture ($null -eq $peer.First.Result -and $peer.Output.Result.Length -eq 0 -and
            ($Roster.Calls.ToArray() -join '|') -ceq ($calls -join '|')) 'Expired peer received data or skipped authority.'
    }
    finally {
        $previous = $sweeps.GetValue($Broker)
        $view.Dispose()
    }
    # Join the pass before inspecting the lease and remaining protected files.
    $ticket = Join-Path $Retention.Root ('report-' + $Retention.Partition.ToString('N') + '-' + $Retention.Short.ToString('N') + '.retiring')
    $choice = [IO.Path]::ChangeExtension($ticket, '.settled')
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while ($sweeps.GetValue($Broker) -eq $previous -and $wait.ElapsedMilliseconds -lt 10000) {
        [Threading.Thread]::Sleep(10)
    }
    Assert-CoordinatorFixture ($sweeps.GetValue($Broker) -gt $previous -and
        -not [IO.File]::Exists($choice) -and -not [IO.File]::Exists($ticket)) 'Expired reader cleanup did not finish.'
    Assert-RetainedFiles $Retention $Retention.Short
    $Clock.Set($due.AddTicks(1))
    $null = $sweep.Invoke($Broker, $null)
    Assert-RetainedFiles $Retention
    $Clock.Set($Retention.DefaultDue.AddTicks(-1))
    $null = $sweep.Invoke($Broker, $null)
    Assert-RetainedFiles $Retention
    $view = $open.Invoke($Broker, $normal)
    try { $null = $authorize.Invoke($view, $null) }
    finally { $view.Dispose() }
    $Clock.Set($Retention.DefaultDue)
    Assert-PublicationRefusal {
        $unexpected = $open.Invoke($Broker, $normal)
        $unexpected.Dispose()
    } ([IO.InvalidDataException]) 'A settled report is required.'
    $calls += $lookup + $disclosure + $lookup
    Assert-CoordinatorFixture (($Roster.Calls.ToArray() -join '|') -ceq ($calls -join '|')) (
        'The original report bypassed current or historical approval at the default cutoff.'
    )
    Assert-RetainedFiles $Retention
}

function Assert-ReportTurnover($Store, $Custody, $Partition, $History, $Editions, $Route, $Revision, $Capture, $Retention, $Selection) {
    $sample = New-SharedDetailCase
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = $Route
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Revision = $Revision
    $roster.Approval = $Editions[2]
    $roster.DirectMembers = [string[]]@($b.Sid.Value)
    $oracle = Get-ExpectedReportRows $Capture
    $options = '-Profile synthetic -Report ' + $Capture.RequestId.ToString('D')
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($Revision, $roster.Callback)
    $script:pilotDrained = $false
    $failure = $null
    try {
        $null = $broker.RegisterSharedCatalog($Route, [string[]]@($a.Sid.Value, $b.Sid.Value), $roster.ReaderSid,
            $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($Route)
        $broker.EnableProfileEdits($History, $Editions, $Selection.Authority)
        $broker.EnableReportStore($Store, $Custody, $Partition, $Editions[2], 1MB, 1MB, 2)
        $reportClock = New-ReportClock $broker ([DateTimeOffset]::UtcNow)
        $binding = $broker.EnableSharedForeground($Route)
        $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($binding, 0, $binding.Length) }
        finally { $stream.Dispose() }
        $broker.StartListening()
        $calls = @()
        foreach ($phase in 'wrong profile', 'wrong prior grant', 'restored profile') {
            $complete = $phase -ceq 'restored profile'
            $roster.ReceiptApproval = if ($complete) { $Editions[0] } else { $Editions[2] }
            $command = $options
            $diagnostic = 'Saved report unavailable.' + [Environment]::NewLine
            $expected = ''
            if ($phase -ceq 'wrong profile') { $command = $options.Replace('synthetic', 'different') }
            else { $calls += 'B.ReportLookup','B.ReportRead','B.ReceiptReportRead' }
            if ($complete) {
                $calls += 'B.ReportRead','B.ReceiptReportRead'
                $calls += @('B.ReportDisclose','B.ReceiptReportDisclose') * ($oracle.Count + 1)
                $diagnostic = ''
                $expected = $oracle.Full
            }
            $peer = Start-ForegroundPilotClient $b $pathB $command -SharedPhase $phase
            $peer.Output = $peer.Process.StandardOutput.ReadToEndAsync()
            Assert-ForegroundExit $peer ([int](-not $complete)) $phase 15000 $diagnostic
            $actual = $peer.Output.Result
            if ($null -ne $peer.First.Result) { $actual = $peer.First.Result + [Environment]::NewLine + $actual }
            Assert-CoordinatorFixture ([string]::Equals($actual, $expected, [StringComparison]::Ordinal) -and
                ($roster.Calls.ToArray() -join '|') -ceq ($calls -join '|') -and $job.Order.Count -eq 0 -and
                $roster.Dispatches.Count -eq 0 -and $broker.SelectedProfileRevision -eq $Revision -and
                $null -eq $broker.GetCatalogResult($Capture.RequestId)) "Historical read mismatch for $phase."
        }
        Test-SavedCutoff $broker $reportClock $roster $Route $Capture $Retention
        Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) (
            'A retention check dispatched a new assessment.'
        )
    }
    catch { $failure = $_; throw }
    finally {
        try {
            try { Close-ForegroundClients }
            finally { $broker.Dispose() }
            $script:pilotDrained = $true
        }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('Historical report cleanup is unverified.')
        }
    }
    Assert-CoordinatorFixture (([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) (
        'Historical report binding changed.'
    )
    [IO.File]::Delete($config)
}

function Test-DormantCharge($Store, $Custody, $History, $Editions, $Route, $Revision, $Retention, [ValidateSet('Refuse','Retire','Reclaimed')]$Trial, $Selection) {
    # Keep the same host limit and approved edition across both refusals, retirement and the next Save.
    $reclaimed = $Trial -ceq 'Reclaimed'
    $retire = $Trial -ceq 'Retire'
    $active = if ($retire) { $Retention.OtherPartition } else { $Retention.Partition }
    $sample = New-SharedDetailCase
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = $Route
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Revision = $Revision
    $roster.Approval = $Editions[2]
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($Revision, $roster.Callback)
    $script:pilotDrained = $false
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $phase = 'dormant charge ' + $Retention.Trials.Count
    $failure = $null
    try {
        $null = $broker.RegisterSharedCatalog($Route, [string[]]@($a.Sid.Value,$b.Sid.Value), $roster.ReaderSid,
            $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($Route)
        $broker.EnableProfileEdits($History, $Editions, $Selection.Authority)
        $limit = [long]$Retention.HostLimit
        $broker.EnableReportStore($Store, $Custody, $active, $Editions[2], $limit, $limit, 60)
        $clock = New-ReportClock $broker $Retention.DormantDue
        if ($retire) {
            $roster.Mode = 'Removed'
            $broker.StartListening()
            Assert-CoordinatorFixture ($clock.Reads -gt 0 -and $job.Order.Count -eq 0 -and
                $roster.Dispatches.Count -eq 0 -and $roster.Calls.Count -eq 0) 'Retirement required a scan or operator grant.'
            Assert-RetainedFiles $Retention $Retention.OtherRequest $active
            return
        }
        $broker.EnableCatalogCapture($Route, 64KB)
        $binding = $broker.EnableSharedForeground($Route)
        $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($binding, 0, $binding.Length) }
        finally { $stream.Dispose() }
        $broker.StartListening()
        Assert-CoordinatorFixture ($clock.Reads -gt 0 -and $job.Order.Count -eq 0 -and
            $roster.Dispatches.Count -eq 0 -and $broker.SelectedProfileRevision -eq $Revision) 'Wrong maintenance start.'
        Assert-RetainedFiles $Retention
        $client = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Detail -Save' -SharedPhase $phase
        $id = Read-SharedStart $client $phase
        Assert-ForegroundExit $client ([int](-not $reclaimed)) $phase 15000
        Wait-SharedCatalogDrain $broker
        $result = $broker.GetCatalogResult($id)
        $evaluation = Assert-CatalogCapture $broker $result $id $job
        $status = $broker.GetCatalogProgress($id)
        $recording = $broker.GetCatalogCapture($Route, $Revision, $id)
        $bytes = $recording.GetType().GetMethod('Copy', [Reflection.BindingFlags]'NonPublic,Instance').Invoke($recording, $null)
        $calls = $roster.Calls.ToArray()
        Assert-CoordinatorFixture ($status.Settled -and $status.Phase -ceq 'Completed' -and $status.Admissions -eq 1 -and
            $status.CleanupState -ceq 'Complete' -and $status.DirectoryReadAttempts -eq 0 -and
            $result.Status -ceq 'Complete' -and $recording.Status -ceq 'Captured' -and $recording.RequestId -eq $id -and
            $recording.EvaluationId -eq $evaluation -and $recording.CollectionId -eq $result.Evidence.CollectionId -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and $calls -cnotcontains 'Unexpected' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/' -and
            @($calls -ceq 'A.SaveReserve').Count -eq (1 + [int]$reclaimed) -and
            @($calls -ceq 'A.SaveStage').Count -eq [int]$reclaimed) 'Unexpected scan or Save dispatch.'
        # In all three trials the incoming bytes fit this partition but cannot coexist with the dormant file.
        $needed = $bytes.LongLength
        Assert-CoordinatorFixture ($needed -gt 0 -and $needed -le $limit -and
            $needed + $Retention.DormantBytes -gt $limit) 'Quota control did not isolate the dormant host charge.'
        $prefix = 'report-' + $active.ToString('N') + '-' + $id.ToString('N')
        $suffixes = if ($reclaimed) { 'choice','intent','owned','prepared','catalog','done','settled' }
                    else { 'choice','failed' }
        $names = @($suffixes | ForEach-Object { $prefix + '.' + $_ })
        $files = @(Get-PublicationFixtureFiles $Retention.Root ($Retention.Remaining + $names))
        $catalog = $choice = $failed = $other = 0L
        foreach ($file in $files) {
            switch ($file.Extension) {
                '.catalog' { $catalog += $file.Length }
                '.choice'  { $choice += $file.Length }
                '.failed'  { $failed += $file.Length }
                default    { $other += $file.Length }
            }
            if ($file.Name -cnotin $names) { continue }
            Assert-CoordinatorFixture ($file.Length -gt 0 -and -not $Retention.Original.ContainsKey($file.Name)) 'Reused report receipt.'
            $Retention.Original[$file.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))
        }
        $Retention.Remaining += $names
        $outcome = if ($reclaimed) { 'Published' } else { 'Failed' }
        Assert-CoordinatorFixture (($client.Output.Result -split '\r?\n') -ccontains
            ('Save={0} Request={1:D}' -f $outcome, $id)) 'Missing exact CLI Save outcome.'
        if ($reclaimed) {
            Assert-CoordinatorFixture ($catalog -eq $needed) 'Unexpected catalog charge after reclamation.'
            Assert-CoordinatorFixture ($broker.ReconcileReport($id) -ceq 'Published/OriginalBytes' -and
                $Retention.Original[$prefix + '.catalog'] -ceq [Convert]::ToBase64String($bytes)) 'Next Save lost its issued bytes.'
        }
        else {
            Assert-CoordinatorFixture ($catalog -eq $Retention.DormantBytes) 'An expired file lost its charge.'
            Assert-CoordinatorFixture ($broker.ReconcileReport($id) -ceq 'Failed/Unverified' -and
                $client.Error.Result.TrimEnd() -ceq 'Assessment settled. Report save was not confirmed. Check the original request ID.') (
                'Host quota refusal was not preserved separately from the completed scan.'
            )
        }
        Assert-RetainedFiles $Retention
        $Retention.Trials.Add($id)
        $receipt = Get-IssuedReceiptName $broker $Route $a.Sid.Value $roster.IntentA $id
        Assert-CoordinatorFixture ($null -ne $receipt) 'Missing dormant-trial settlement.'
        $script:foregroundReceipts += $receipt
        $journalBytes = [IO.FileInfo]::new([IO.Path]::Combine($storagePath, $receipt)).Length
        Write-Host ('Dormant trial {0} bytes catalog={1} choice={2} failed={3} otherStore={4} newJournal={5} remainingStage=0' -f
            $Retention.Trials.Count, $catalog, $choice, $failed, $other, $journalBytes)
    }
    catch { $failure = $_; throw }
    finally {
        try {
            try { Close-ForegroundClients }
            finally { $broker.Dispose() }
            $script:pilotDrained = $true
        }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('Dormant report cleanup is unverified.')
        }
    }
    Assert-CoordinatorFixture (([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) (
        'Dormant report binding changed.'
    )
    [IO.File]::Delete($config)
}

function Add-RetirementFixtureRecord($Store, $Name, [byte[]]$Payload) {
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $type = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.CatalogPublication', $true)
    $directory = $Store.GetType().GetMethod('Open', $instance).Invoke($Store, $null)
    try {
        $lease = $directory.GetType().GetMethod('TryAcquireScanLease', $instance).Invoke($directory, [object[]]@($false))
        Assert-CoordinatorFixture ($null -ne $lease) 'No retirement fixture lease.'
        try { $null = $type.GetMethod('Confirm', $static).Invoke($null, [object[]]@($directory, $Name, $Payload)) }
        finally { $lease.Dispose() }
    }
    finally { $directory.Dispose() }
    @{ Name = $Name; Identity = Get-PublicationFixtureIdentity $Store $Name }
}

function Test-SettlementAttempt($Store, $Custody, $Approval, $Root, [guid]$Partition, [guid]$Request,
    [byte[]]$Ticket, $Names, $Original) {
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $type = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.CatalogPublication', $true)
    $key = 'report-' + $Partition.ToString('N') + '-' + $Request.ToString('N')
    $name = $key + '.settled'
    $path = Join-Path $Root $name
    Assert-CoordinatorFixture (-not [IO.File]::Exists($path) -and
        [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($Store) -ceq $Custody) 'Expected a missing settlement ticket.'
    $binding = $type.GetMethod('PartitionBinding', $static).Invoke($null, [object[]]@($Custody, $key, $Approval))
    $fields = $type.GetMethod('Fields', $static).Invoke($null, [object[]]@($Ticket, 'Settled', $binding, 11))
    # Only the repeated attempt changes. Keep the original choice, all five digests and the due date.
    $lookup = [object[]]@($Store, $Custody, $Partition, $Request, $null, [guid]::Empty)
    $null = $type.GetMethod('RecoverChoice', $static).Invoke($null, $lookup)
    $other = [guid]::NewGuid().ToString('N')
    Assert-CoordinatorFixture ($fields[3] -ceq $lookup[5].ToString('N') -and $fields[3] -cne $other) (
        'Expected the original settlement attempt to agree with the saved choice.'
    )
    $fields[3] = $other
    [string[]]$changed = @('Settled', $binding) + $fields
    $payload = $type.GetMethod('Encode', $static).Invoke($null, [object[]]@(,$changed))
    $added = Add-RetirementFixtureRecord $Store $name $payload
    $snapshot = @{ Root = $Root; Partition = $Partition; Remaining = $Names; Original = $Original.Clone() }
    $snapshot.Original[$name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
    $clock = [SyntheticReportClock]::new()
    $clock.Set([DateTimeOffset]::ParseExact($fields[0], 'o', [Globalization.CultureInfo]::InvariantCulture))
    $observed = @{ Checks = 0 }
    $current = [Func[bool]]{ $observed.Checks++; return $true }
    $repair = [Action[guid]]{ throw 'Unexpected settlement repair.' }
    $null = $type.GetMethod('Sweep', $static).Invoke($null, [object[]]@(
        $Store, $Custody, $Partition, $Approval, $clock.Callback, $current, $repair, $false))
    Assert-RetainedFiles $snapshot
    Assert-CoordinatorFixture ($observed.Checks -gt 1 -and (Get-PublicationFixtureIdentity $Store $name) -ceq $added.Identity) (
        'The due settlement attempt conflict was skipped or replaced.'
    )
    # Remove only this synthetic contradiction so the original missing-ticket repair runs unchanged.
    [IO.File]::Delete($path)
}

# Model a stop immediately before removing the final claim. Use a real retired
# ticket from this store. No surviving report, stage or receipt is replaced.
function Add-RetirementFixtureClaim($Store, $Custody, $Approval, $Retention, [guid]$Request, [byte[]]$Ticket, [switch]$WrongDone) {
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $type = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.CatalogPublication', $true)
    $key = 'report-' + $Retention.Partition.ToString('N') + '-' + $Request.ToString('N')
    $name = $key + '.retiring'
    $files = Get-PublicationFixtureFiles $Retention.Root $Retention.Remaining
    Assert-CoordinatorFixture (@($files | Where-Object { $_.Name.StartsWith($key, [StringComparison]::Ordinal) }).Count -eq 0 -and
        [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($Store) -ceq $Custody) 'Expected an already retired request.'
    $binding = $type.GetMethod('PartitionBinding', $static).Invoke($null, [object[]]@($Custody, $key, $Approval))
    $fields = $type.GetMethod('Fields', $static).Invoke($null, [object[]]@($Ticket, 'Settled', $binding, 11))
    $encode = $type.GetMethod('Encode', $static)
    if ($WrongDone) {
        # Substitute another well-formed digest, changing only the final required member.
        Assert-CoordinatorFixture ($fields.Length -eq 9 -and $fields[8] -cne $fields[4]) 'Expected a distinct Done digest.'
        $fields[8] = $fields[4]
        [string[]]$changed = @('Settled', $binding) + $fields
        $Ticket = $encode.Invoke($null, [object[]]@(,$changed))
    }
    [string[]]$claim = @('Retiring', $binding, [Convert]::ToBase64String($Ticket))
    $payload = $encode.Invoke($null, [object[]]@(,$claim))
    Add-RetirementFixtureRecord $Store $name $payload
}

function Test-ReportHistory($store, $custody, $partition, $route, $revision, $approval, $savedCapture, $Retention) {
    $sample = New-SharedDetailCase
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = $route
    $roster = New-OperatorRoster $job $job
    $roster.Revision = $revision
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($revision, $roster.Callback)
    $script:pilotDrained = $false
    try {
        $null = $broker.RegisterSharedCatalog($route, [string[]]@($a.Sid.Value, $b.Sid.Value), $roster.ReaderSid,
            $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $historyRoot = Join-Path $FixtureRoot 'report-editions'
        New-CoordinatorDirectory $historyRoot @() $null
        $history = [ADAnalyzer.Assessment.CheckpointProfile]::new($historyRoot)
        $middle, $latest = [guid]::NewGuid(), [guid]::NewGuid()
        $editions = [ADAnalyzer.Assessment.CatalogApproval[]]@(
            $approval
            foreach ($edition in $middle, $latest) {
                $source = New-SharedDetailCase
                if ($edition -eq $middle) { $source.Definition.Rules[0].parameters.allowNeverExpires = $true }
                [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $route, $edition,
                    $roster.ReaderSid, $source.Definition, $job.Pages.Callback, $job.Proofs.Callback, $source.Bindings)
            }
        )
        [ADAnalyzer.Assessment.ScanCoordinator]::InitializeProfileEdits($history, $approval)
        $selection = New-ProfileAuthority $editions
        $broker.EnableProfileEdits($history, $editions, $selection.Authority)
        $roster.EditApprovals = $editions
        $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($route)
        $roster.Approval = $approval
        $broker.EnableReportStore($store, $custody, [guid]::NewGuid(), $approval, 1MB, 1MB)
        $broker.StartListening()
        # Keep the approved profile and request unchanged. Only the stable partition differs.
        $open = $broker.GetType().GetMethod('OpenSavedCatalog', [Reflection.BindingFlags]'NonPublic,Instance')
        $refused = $false
        try {
            $unexpected = $open.Invoke($broker, [object[]]@($route, $savedCapture.RequestId, $b.Sid.Value))
            $unexpected.Dispose()
        }
        catch { $refused = $_.Exception.GetBaseException() -is [InvalidOperationException] }
        Assert-CoordinatorFixture $refused 'An unrelated partition returned the original report.'
        # Drive the same two protected transitions as the separate authenticated editor race.
        $edit = $broker.GetType().GetMethod('SelectRevision', [Reflection.BindingFlags]'NonPublic,Instance')
        $current = $revision
        foreach ($next in $middle, $latest) {
            $changed = $edit.Invoke($broker, [object[]]@($a.Sid.Value, $route, $current, $next))
            Assert-CoordinatorFixture ($changed -eq 1 -and $broker.SelectedProfileRevision -eq $next) (
                'Could not advance the saved report registration.'
            )
            $current = $next
        }
        Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and
            ($roster.Calls.ToArray() -join '|') -ceq 'B.ReportLookup|A.EditCurrent|A.EditNext|A.EditCurrent|A.EditNext') (
            'Unexpected work during report registration turnover.'
        )
    }
    finally { $broker.Dispose(); $script:pilotDrained = $true }
    Assert-ReportTurnover $store $custody $partition $history $editions $route $latest $savedCapture $Retention $selection
    $bad = Add-RetirementFixtureClaim $store $custody $approval $Retention $Retention.Short $Retention.ShortTicket -WrongDone
    $badPath = Join-Path $Retention.Root $bad.Name
    $Retention.Remaining += $bad.Name
    $Retention.Original[$bad.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($badPath))
    # Same host and restored profile. Only the approved partition can claim the first report at equality.
    $roster.Revision = $latest
    $roster.Mode = 'Removed'
    $calls = $roster.Calls.Count
    foreach ($registered in @([guid]::NewGuid(), $partition, $Retention.OtherPartition)) {
        $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($latest, $roster.Callback)
        $script:pilotDrained = $false
        try {
            $null = $broker.RegisterSharedCatalog($route, [string[]]@($a.Sid.Value,$b.Sid.Value), $roster.ReaderSid,
                $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            $broker.EnableProfileEdits($history, $editions, $selection.Authority)
            $broker.EnableReportStore($store, $custody, $registered, $editions[2], 1MB, 1MB, 60)
            $clock = New-ReportClock $broker $Retention.DefaultDue
            $broker.StartListening()
            Assert-CoordinatorFixture ($clock.Reads -gt 0 -and $job.Order.Count -eq 0 -and
                $roster.Dispatches.Count -eq 0 -and $roster.Calls.Count -eq $calls) 'Retirement skipped maintenance or replayed work.'
            if ($registered -eq $partition) {
                # Startup must preserve the malformed claim while retiring the other due publication.
                Assert-CoordinatorFixture ([IO.File]::Exists($badPath)) 'Startup discarded a claim with a contradictory Done digest.'
                Assert-RetainedFiles $Retention $savedCapture.RequestId
                $good = Add-RetirementFixtureClaim $store $custody $approval $Retention $savedCapture.RequestId $Retention.DefaultTicket
                Assert-CoordinatorFixture ($good.Identity -cne $bad.Identity) 'Retirement controls shared an identity.'
                $sweep = $broker.GetType().GetMethod('SweepExpiredReports', [Reflection.BindingFlags]'NonPublic,Instance')
                foreach ($pass in 1, 2) {
                    $reads = $clock.Reads
                    $null = $sweep.Invoke($broker, $null)
                    Assert-CoordinatorFixture ($clock.Reads -gt $reads -and -not [IO.File]::Exists((Join-Path $Retention.Root $good.Name))) (
                        "The valid final claim was not cleared at retirement pass $pass."
                    )
                    Assert-RetainedFiles $Retention
                    Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and
                        $roster.Calls.Count -eq $calls) 'Pending retirement replayed a scan or requested operator access.'
                }
            }
            else {
                Assert-RetainedFiles $Retention
                if ($registered -eq $Retention.OtherPartition) {
                    Assert-CoordinatorFixture ($broker.ReconcileReport($Retention.OtherRequest) -ceq 'Published/OriginalBytes' -and
                        $broker.ReconcileReport($Retention.OtherRefusal) -ceq 'Failed/Unverified' -and
                        $roster.Calls.Count -eq $calls -and $job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) (
                        'A same-label partition lost its own published report or quota refusal after the first partition expired.'
                    )
                    Assert-RetainedFiles $Retention
                }
            }
        }
        finally { $broker.Dispose(); $script:pilotDrained = $true }
    }
    # Remove only our injected malformed claim after all listeners close.
    Assert-RetainedFiles $Retention
    Assert-CoordinatorFixture ((Get-PublicationFixtureIdentity $store $bad.Name) -ceq $bad.Identity -and
        [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($store) -ceq $custody) 'The malformed claim was replaced.'
    [IO.File]::Delete($badPath)
    $Retention.Remaining = @($Retention.Remaining | Where-Object { $_ -cne $bad.Name })
    $Retention.Original.Remove($bad.Name)
    Assert-RetainedFiles $Retention
    $expected = $retention.Remaining
    Assert-CoordinatorFixture ($expected.Count -eq 16 -and @($expected -clike '*.failed').Count -eq 4 -and
        @($expected -clike '*.catalog').Count -eq 1) (
        'Retirement must preserve the lease, four quota refusals and the second partition publication.'
    )
    # Only the clock moves to the other partition's cutoff. Do not reactivate it until both refusals settle.
    foreach ($trial in 'Refuse','Refuse','Retire','Reclaimed') {
        Test-DormantCharge $store $custody $history $editions $route $latest $Retention $trial $selection
    }
    Assert-OrdinaryDirectory $historyRoot
    $edits = @('profile.origin', ('profile-' + $revision.ToString('N') + '.next'), ('profile-' + $middle.ToString('N') + '.next'))
    $entries = @(Get-ChildItem -LiteralPath $historyRoot -Force)
    Assert-CoordinatorFixture ($entries.Count -eq 3 -and @($entries | Where-Object {
        $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin $edits
    }).Count -eq 0) 'Unexpected saved profile edition store contents.'
    foreach ($file in $entries) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($historyRoot)
}

function Assert-DetachedAdmission($Broker, $Job, $Roster, $Client, [guid]$Request, [string]$Phase) {
    # The process acknowledges admission before the worker can know the report outcome.
    Assert-ForegroundExit $Client 0 $Phase 10000
    Wait-ForegroundAttachments $Broker 0 0
    Assert-CoordinatorFixture ($Client.Output.Result.Length -eq 0 -and $Job.Pages.Entered.Wait(5000) -and
        -not $Job.Pages.Release.IsSet -and [IO.File]::Exists($issuedActive) -and
        -not $Broker.GetCatalogProgress($Request).Settled -and $null -eq $Broker.GetCatalogResult($Request) -and
        @($Roster.Calls.ToArray() -ceq 'A.Background').Count -eq 2 -and
        ($Roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and
        ($Job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/') (
        "Background launch did not detach from one held scan in $Phase."
    )
    $Job.Pages.Release.Set()
    Wait-SharedCatalogDrain $Broker
    $status = $Broker.GetCatalogProgress($Request)
    Assert-CoordinatorFixture ($status.Phase -ceq 'Completed' -and $status.Settled -and
        $status.CleanupState -ceq 'Complete' -and $status.Admissions -eq 1 -and
        $status.CatalogPopulationAttempts -eq 2 -and $status.CatalogPageAttempts -eq 2 -and
        $status.DirectoryReadAttempts -eq 0 -and -not $status.CancellationRequested -and
        -not $Job.Pages.TimedOut -and -not $Job.Pages.WrongThread -and -not $Job.Proofs.WrongThread) (
        "The accepted background scan did not settle once in $Phase."
    )
}

function Test-SharedSave {
    $root = Join-Path $FixtureRoot 'saved'
    New-CoordinatorDirectory $root @() $null
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $custody = [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($store)
    $partition = [guid]::NewGuid()
    $route = [guid]::NewGuid()
    $revision = [guid]::NewGuid()
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $ids = [Collections.Generic.List[guid]]::new()
    $expected = @('scan.lease')
    $published = @{}
    $payloadBytes = 0L
    # Reuse the profile label, route, revision and operator. Only the report partition changes.
    $otherPartition = [guid]::NewGuid()
    $otherBytes = 0L
    foreach ($phase in 'publish', 'one byte', 'full profile', 'other publish', 'other full', 'detached quota', 'client loss') {
        $first = $phase -ceq 'publish'
        $detached = $phase -ceq 'detached quota'
        $lost = $phase -ceq 'client loss'
        $second = $phase -ceq 'other publish'
        $other = $second -or $phase -ceq 'other full'
        $selectedPartition = if ($other) { $otherPartition } else { $partition }
        $committed = $first -or $second -or $lost
        $hostLimit = if ($phase -ceq 'one byte') { 1L } else { 1MB }
        $profileLimit = if ($phase -ceq 'full profile' -or $detached) { $payloadBytes }
            elseif ($second) { $payloadBytes + ($payloadBytes -shr 1) }
            elseif ($other) { $otherBytes }
            else { $hostLimit }
        $sample = New-SharedDetailCase
        $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
        $job.Id = $route
        $roster = New-OperatorRoster $job $job
        $roster.Revision = $revision
        $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
        $roster.Approval = New-IndependentApproval $ownerSid.Value $route $revision 'Approved'
        $approved = New-SharedDetailCase
        $approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $route, $revision,
            $roster.ReaderSid, $approved.Definition, $job.Pages.Callback, $job.Proofs.Callback, $approved.Bindings)
        $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($revision, $roster.Callback)
        $script:pilotDrained = $false
        $client = $failure = $null
        try {
            if ($committed -or $detached) {
                $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
                $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
                $job.Pages.HoldAt = 1
            }
            $plan = $broker.RegisterSharedCatalog($route, [string[]]@($a.Sid.Value, $b.Sid.Value), $roster.ReaderSid,
                $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            $roster.IntentA = $broker.GetApprovedIntent($route)
            $roster.IntentB = $roster.IntentA
            if ($first -or $second -or $detached) { $broker.EnableCatalogCapture($route, 64KB) }
            $reportClock = $null
            if ($lost) {
                Assert-PublicationRefusal {
                    $broker.EnableReportStore($store, $custody, $partition, $approval, [long]$hostLimit, [long]$profileLimit, 0)
                } ([ArgumentException]) 'Approve a private report store, profile and capacity.'
                $broker.EnableReportStore($store, $custody, $partition, $approval, [long]$hostLimit, [long]$profileLimit, 7)
            }
            elseif ($other) {
                $broker.EnableReportStore($store, $custody, $otherPartition, $approval, [long]$hostLimit, [long]$profileLimit, 60)
            }
            else {
                $broker.EnableReportStore($store, $custody, $partition, $approval, [long]$hostLimit, [long]$profileLimit)
                if ($first) { $reportClock = New-ReportClock $broker ([DateTimeOffset]::UtcNow) }
            }
            $binding = $broker.EnableSharedForeground($route)
            $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try { $stream.Write($binding, 0, $binding.Length) }
            finally { $stream.Dispose() }
            $broker.StartListening()
            if (-not $committed) {
                $prior = if ($other) { $otherRequest } else { $ids[0] }
                # The trusted listener can recover without granting the former operator a new read.
                $before = $roster.Calls.Count
                $roster.Mode = 'Removed'
                try {
                    Assert-CoordinatorFixture ($broker.ReconcileReport($prior) -ceq 'Published/OriginalBytes' -and
                        $roster.Calls.Count -eq $before -and $null -eq $broker.GetCatalogResult($prior) -and
                        $null -eq $broker.GetCatalogCapture($route,$revision,$prior)) (
                        'Recovery needed the former operator or returned the old in-memory report.'
                    )
                }
                finally { $roster.Mode = 'Allow' }
            }
            Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) (
                'Registration or exact report recovery dispatched work.'
            )
            $options = if ($detached) { '-Profile synthetic -Background -Save' } else { '-Profile synthetic -Detail -Save' }
            $client = Start-ForegroundPilotClient $a $pathA $options -SharedPhase $phase
            $id = Read-SharedStart $client $phase -WatchProgress:$lost
            Assert-CoordinatorFixture (-not $ids.Contains($id)) 'Save reused a request ID.'
            $ids.Add($id)
            if ($second) { $otherRequest = $id }
            elseif ($other) { $otherRefusal = $id }
            elseif ($detached) { $quotaRequest = $id }
            elseif ($lost) { $lostRequest = $id }
            $prefix = 'report-' + $selectedPartition.ToString('N') + '-' + $id.ToString('N')
            $expected += $prefix + '.choice'
            if ($committed) {
                foreach ($suffix in '.intent', '.owned', '.prepared', '.catalog', '.done', '.settled') { $expected += $prefix + $suffix }
                $issued = Assert-SharedSaveCharge $broker $job $client $id (Join-Path $root ($prefix + '.done')) -LoseReply:$lost -ReportClock $reportClock
                if (-not $lost) { Assert-ForegroundExit $client 0 $phase 15000 }
                $outcome = 'Published'
            }
            elseif ($detached) {
                Assert-DetachedAdmission $broker $job $roster $client $id $phase
                $outcome = 'Failed'
                $expected += $prefix + '.failed'
                Assert-CoordinatorFixture ($broker.ReconcileReport($id) -ceq 'Failed/Unverified') (
                    'A detached quota refusal did not retain its exact failed Save receipt.'
                )
            }
            else {
                Assert-ForegroundExit $client 1 $phase 15000
                $outcome = 'Failed'
                $expected += $prefix + '.failed'
                Assert-CoordinatorFixture ($client.Error.Result.TrimEnd() -ceq
                    'Assessment settled. Report save was not confirmed. Check the original request ID.' -and
                    $broker.ReconcileReport($id) -ceq 'Failed/Unverified') (
                    'A failed Save lost its protected quota-refusal record.'
                )
            }
            Wait-SharedCatalogDrain $broker
            $result = $broker.GetCatalogResult($id)
            $evaluation = Assert-CatalogCapture $broker $result $id $job
            $status = $broker.GetCatalogProgress($id)
            $lines = @($client.Output.Result -split '\r?\n' | Where-Object { $_ -and $_ -cnotlike 'Status=*' })
            $save = 'Save={0} Request={1:D}' -f $outcome, $id
            $context = 'Profile=synthetic Scope=approved Revision={0} Collection={1}' -f $revision, $result.Evidence.CollectionId
            Assert-CoordinatorFixture ($status.Phase -ceq 'Completed' -and $status.Settled -and
                $status.CleanupState -ceq 'Complete' -and $status.Admissions -eq 1 -and
                $status.DirectoryReadAttempts -eq 0 -and [object]::ReferenceEquals($plan, $result.Plan) -and
                $result.Decisions.Count -eq 2 -and $result.Decisions[0].SubjectId -ceq 'u1' -and
                $result.Decisions[0].Outcome -ceq 'Finding' -and $result.Decisions[0].EvidenceId -ceq 'e1' -and
                $result.Decisions[1].SubjectId -ceq 'u2' -and $result.Decisions[1].Outcome -ceq 'ScopedNonfinding' -and
                $result.Decisions[1].EvidenceId -ceq 'e2' -and -not $status.CancellationRequested) (
                "Save changed the completed business result for $phase."
            )
            if ($lost) {
                Assert-CoordinatorFixture ($lines.Count -eq 0 -and [object]::ReferenceEquals($issued, $result) -and
                    $savedCapture.EvaluationId -ne $evaluation -and $savedCapture.CollectionId -ne $result.Evidence.CollectionId -and
                    $result.Status -ceq 'Complete' -and $null -eq $broker.GetCatalogCapture($route,$revision,$id)) (
                    'The disconnected run changed its outcome or retained an unrequested in-memory report.'
                )
            }
            elseif ($detached) {
                $capture = $broker.GetCatalogCapture($route, $revision, $id)
                $quotaCapture = $capture
                $bytes = $copy.Invoke($capture, $null)
                Assert-CoordinatorFixture ($lines.Count -eq 0 -and $result.Status -ceq 'Complete' -and
                    $result.PopulationCoverage -ceq 'Complete' -and $capture.Status -ceq 'Captured' -and
                    $capture.RequestId -eq $id -and $capture.EvaluationId -eq $evaluation -and
                    $capture.CollectionId -eq $result.Evidence.CollectionId -and
                    $bytes.LongLength -gt 0 -and $profileLimit -eq $payloadBytes -and
                    ($payloadBytes + $otherBytes + $bytes.LongLength) -le $hostLimit) (
                    'Detached Save changed the complete result or exhausted the host instead of this profile.'
                )
                $peer = Start-CoordinatorClient $b QuotaPeer $pathB $pathA $route $id $revision
                Wait-ControlSignal $peer checked 60000
                Assert-CoordinatorClientExit $peer
                $peerCalls = @($roster.Calls.ToArray() -clike 'B.*')
                Assert-CoordinatorFixture (($peerCalls -join '|') -ceq
                    'B.Lookup|B.Status|B.Disclose|B.Summary|B.Disclose|B.ReportLookup|B.ReportRead' -and
                    [object]::ReferenceEquals($result, $broker.GetCatalogResult($id)) -and
                    $broker.ReconcileReport($id) -ceq 'Failed/Unverified') (
                    'The quota peer did not reach the original listener or changed its Save outcome.'
                )
            }
            else {
                Assert-CoordinatorFixture ($lines -ccontains $context -and
                    $lines -ccontains 'Coverage=Complete Evaluation=Complete' -and $lines -ccontains 'Findings=1' -and
                    $lines -ccontains 'InventoryRow Family=Computer Subject=pc~003D1 Evidence=e3 Scope=PositionOnly ObjectVerdict=None' -and
                    @($lines -clike 'Decision *').Count -eq 2 -and @($lines -clike 'InventoryRow *').Count -eq 1 -and
                    @($lines -clike 'Save=*').Count -eq 1 -and $lines -ccontains $save -and
                    ($committed -eq ($lines[-1] -ceq 'Settled')) -and $client.Output.Result -cnotmatch 'S-1-|passwordNeverExpires|private-left|private-right') (
                    "Save lost terminal output or disclosed private data for $phase."
                )
            }
            $files = @(Get-PublicationFixtureFiles $root $expected)
            if ($first) {
                $savedApproval = $approval
                $savedCapture = $broker.GetCatalogCapture($route, $revision, $id)
                Assert-SharedIssuePair $result
                $copy = $savedCapture.GetType().GetMethod('Copy', [Reflection.BindingFlags]'NonPublic,Instance')
                $exact = $copy.Invoke($savedCapture, $null)
                $payload = [IO.File]::ReadAllBytes((Join-Path $root ($prefix + '.catalog')))
                $payloadBytes = $payload.LongLength
                Assert-CoordinatorFixture ([object]::ReferenceEquals($issued, $result) -and
                    $savedCapture.Status -ceq 'Captured' -and $savedCapture.RequestId -eq $id -and
                    $savedCapture.CollectionId -eq $result.Evidence.CollectionId -and
                    $savedCapture.EvaluationId -eq $evaluation -and $payloadBytes -gt 1 -and
                    $payloadBytes -le 64KB -and [Convert]::ToBase64String($payload) -ceq [Convert]::ToBase64String($exact)) (
                    'The saved file changed the issued answer, evaluation or bytes.'
                )
                foreach ($file in $files) { $published[$file.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName)) }
            }
            else {
                foreach ($name in $published.Keys) {
                    Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $root $name))) -ceq
                        $published[$name]) 'A quota failure or reconciliation changed a published file.'
                }
                if ($second) {
                    $otherCapture = $broker.GetCatalogCapture($route, $revision, $id)
                    $otherPayload = [IO.File]::ReadAllBytes((Join-Path $root ($prefix + '.catalog')))
                    $otherBytes = $otherPayload.LongLength
                    # The second report fits alone but would exceed its limit if the first were charged to it.
                    Assert-CoordinatorFixture ($otherPartition -ne $partition -and [object]::ReferenceEquals($issued, $result) -and
                        $otherCapture.Status -ceq 'Captured' -and $otherCapture.RequestId -eq $id -and
                        $otherCapture.ProfileId -ceq $savedCapture.ProfileId -and $otherCapture.ProfileId -ceq 'synthetic' -and
                        $otherCapture.CollectionId -eq $result.Evidence.CollectionId -and $otherCapture.EvaluationId -eq $evaluation -and
                        $otherBytes -gt 1 -and $otherBytes -le $profileLimit -and ($payloadBytes + $otherBytes) -gt $profileLimit -and
                        [Convert]::ToBase64String($otherPayload) -ceq [Convert]::ToBase64String($copy.Invoke($otherCapture, $null))) (
                        'A second same-label partition failed to publish its own exact report under its own quota.'
                    )
                }
                if ($other) {
                    foreach ($file in $files) {
                        if ($file.Name.StartsWith($prefix + '.', [StringComparison]::Ordinal)) {
                            $published[$file.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))
                        }
                    }
                }
                $original = if ($other) { $otherRequest } else { $ids[0] }
                Assert-CoordinatorFixture ($broker.ReconcileReport($original) -ceq 'Published/OriginalBytes') (
                    'A later attempt displaced the exact original in its partition.'
                )
            }
            $calls = $roster.Calls.ToArray()
            Assert-CoordinatorFixture (($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and
                ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/' -and
                $calls -cnotcontains 'Unexpected' -and $calls -ccontains 'A.SaveReserve' -and
                @($calls -ceq 'A.SavePublish').Count -eq [int]$committed -and
                @($calls -ceq 'A.SaveCommit').Count -eq [int]$committed -and
                @($calls -ceq 'A.SaveSettle').Count -eq [int]$committed -and
                @($calls -ceq 'A.SaveRelease').Count -eq [int]$committed -and
                -not $job.Pages.TimedOut -and -not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread) (
                'The requested Save replayed a scan or skipped a required approval.'
            )
            Assert-SyntheticTrace ''
        }
        catch { $failure = $_; throw }
        finally {
            $problems = [Collections.Generic.List[string]]::new()
            if ($null -ne $job.Pages.Release) { $job.Pages.Release.Set() }
            try { Close-ForegroundClients }
            catch { $problems.Add('client tree') }
            try { Wait-SharedCatalogDrain $broker }
            catch { $problems.Add('reservation') }
            if ($foregroundClients.Count -eq 0 -and -not [IO.File]::Exists($issuedActive)) {
                try {
                    $script:foregroundReceipts += @(Get-ForegroundReceiptNames $broker $route $a.Sid.Value $roster.IntentA @($client) -Shared)
                }
                catch { $problems.Add('receipt binding') }
            }
            try {
                $broker.Dispose()
                $script:pilotDrained = $true
                if ($null -ne $job.Pages.Entered) { $job.Pages.Entered.Dispose() }
                if ($null -ne $job.Pages.Release) { $job.Pages.Release.Dispose() }
            }
            catch { $problems.Add('broker settlement') }
            if ($problems.Count -ne 0) {
                $message = 'Save cleanup failed for ' + ($problems -join ', ') + '.'
                if ($null -eq $failure) { throw $message }
                [Console]::Error.WriteLine($message)
            }
        }
        Assert-CoordinatorFixture (([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) (
            'The disposable registration changed before listener turnover.'
        )
        [IO.File]::Delete($config)
    }
    $beforeRead = @{}
    foreach ($file in Get-PublicationFixtureFiles $root $expected) {
        $beforeRead[$file.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))
    }
    # Model interruption after journal completion but before recording the retirement ticket.
    # Only the trusted broker may recover this metadata. No report may be republished.
    $ticketName = 'report-' + $partition.ToString('N') + '-' + $lostRequest.ToString('N') + '.settled'
    $ticketPath = Join-Path $root $ticketName
    $null = Get-PublicationFixtureIdentity $store $ticketName
    $readTicket = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.CheckpointStore').GetMethod(
        'ReadProtected', [Reflection.BindingFlags]'Static,NonPublic', $null, [type[]]@([IO.FileStream],[int],[bool]), $null)
    $stream = [IO.File]::OpenRead($ticketPath)
    try { $initialTicket = $readTicket.Invoke($null, [object[]]@($stream, 4096, $true)) }
    finally { $stream.Dispose() }
    [IO.File]::Delete($ticketPath)
    Test-SettlementAttempt $store $custody $savedApproval $root $partition $lostRequest $initialTicket $expected $beforeRead
    Assert-RestartedReport $root $custody $partition $route $revision $lostRequest $savedCapture -CheckPositions
    $null = Get-PublicationFixtureIdentity $store $ticketName
    $stream = [IO.File]::OpenRead($ticketPath)
    try { $restoredTicket = $readTicket.Invoke($null, [object[]]@($stream, 4096, $true)) }
    finally { $stream.Dispose() }
    Assert-CoordinatorFixture ([Convert]::ToBase64String($initialTicket) -ceq [Convert]::ToBase64String($restoredTicket)) (
        'Restart reconciliation did not recover the exact retirement authority.'
    )
    $beforeRead[$ticketName] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($ticketPath))
    Assert-RestartedReport $root $custody $partition $route $revision $lostRequest $savedCapture -Observe
    $defaultName = 'report-' + $partition.ToString('N') + '-' + $savedCapture.RequestId.ToString('N') + '.settled'
    $null = Get-PublicationFixtureIdentity $store $defaultName
    $stream = [IO.File]::OpenRead((Join-Path $root $defaultName))
    try { $defaultTicket = $readTicket.Invoke($null, [object[]]@($stream, 4096, $true)) }
    finally { $stream.Dispose() }
    $retention = @{
        Root = $root; Partition = $partition; Short = $lostRequest; Evaluation = $evaluation
        ShortTicket = $restoredTicket; DefaultTicket = $defaultTicket
        OtherPartition = $otherPartition; OtherRequest = $otherRequest; OtherRefusal = $otherRefusal
        Original = $beforeRead; Remaining = $expected; DefaultDue = $savedCapture.CompletedAt.AddDays(30)
        DormantDue = $otherCapture.CompletedAt.AddDays(60); DormantBytes = $otherBytes
        HostLimit = $otherBytes + ($otherBytes -shr 1); Trials = [Collections.Generic.List[guid]]::new()
    }
    Test-ReportHistory $store $custody $partition $route $revision $savedApproval $savedCapture $retention
    $expected = $retention.Remaining
    Assert-CoordinatorFixture ($retention.Trials.Count -eq 3 -and $expected.Count -eq 20 -and
        @($expected -clike '*.failed').Count -eq 6 -and @($expected -clike '*.catalog').Count -eq 1) (
        'Expected six retained refusal pairs, one new publication and the original lease.'
    )
    $extra = $retention.Trials
    $pair = Get-IssuedFixturePair ($ids[0]) ($ids[1]) ($ids[2]) $otherRequest $otherRefusal $quotaRequest $lostRequest ($extra[0]) ($extra[1]) ($extra[2])
    Assert-CoordinatorFixture ($ids.Count -eq 7 -and $foregroundReceipts.Count -eq 10 -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq 10 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $pair.Names }).Count -eq 0) 'Wrong Save scan receipts.'
    # Reuse two issued captures. Recovery must leave the original issued receipts intact.
    $savedReceipts = @{}
    foreach ($file in $pair.Files) {
        if ($file.Extension -ceq '.receipt') {
            $savedReceipts[$file.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))
        }
    }
    Assert-CoordinatorFixture ($savedReceipts.Count -eq 10) 'Missing original scan receipt.'
    Test-CatalogPublicationFaults $savedCapture $savedApproval $root $quotaCapture
    foreach ($file in Get-PublicationFixtureFiles $storagePath $pair.Names) {
        if ($file.Extension -ceq '.receipt') {
            Assert-CoordinatorFixture ($savedReceipts[$file.Name] -ceq
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($file.FullName))) 'A scan receipt changed during recovery.'
        }
    }
    Assert-SyntheticTrace ''
    Remove-PublicationFixtureStore $store $custody $root $expected
    foreach ($file in $pair.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
}

# A new -Save request issues the operator audience. Ordinary capture-only recordings stay broker-only.
function New-LimitedReportCase([DateTimeOffset]$Until, [switch]$Oversized) {
    $sample = New-SharedDetailCase
    $sample.Definition.DomainPolicy = @{ Version = 1; DomainId = 'approved'; InventorySourceId = 'independent-list'; InventoryVersion = 12 }
    $sample.Inventory = @{
        ScopeId = 'approved'; DomainId = 'approved'; Approved = $true; ApprovalId = 'list'
        SourceId = 'independent-list'; Version = 12; ExpiresUtc = $Until.AddDays(1)
        Exceptions = @(@{
            ScopeId = 'approved'; DomainId = 'approved'; Family = 'User'; SubjectId = 'u1'
            CheckId = 'account.expiry.flag'; RuleId = 'account.expiry.flag'; DefinitionVersion = 1
            Approved = $true; ApprovalId = 'fixture-waiver'; Owner = 'private-owner'
            Reason = 'private-reason'; ExpiresUtc = $Until
        })
    }
    $sample.Roster.User = [string[]]@('u1','u2','u3')
    $sample.Data['User/'].Rows[1].Facts = @{}
    if ($Oversized) {
        # 254 peers x 40 decisions x 360 escaped ampersands exceed 16 MiB in XML alone.
        # Put the chosen user last and give an inventory-only Computer the same ID.
        $rule = $sample.Definition.Rules[0]
        foreach ($number in 1..39) {
            $copy = $rule.Clone()
            $copy.configuredCheckId = "expiry-$number"
            $sample.Definition.Rules += $copy
        }
        $selected = $sample.Data['User/'].Rows[0]
        $rows = [Collections.Generic.List[hashtable]]::new()
        $rows.Add($sample.Data['User/'].Rows[1])
        foreach ($number in 1..254) {
            $row = $selected.Clone()
            $row.SubjectId = "peer$number" + ('&' * 240)
            $row.EvidenceId = "ref$number" + ('&' * 120)
            $row.Facts = @{ enabled = $true; passwordNeverExpires = $false }
            $rows.Add($row)
        }
        $rows.Add($selected)
        $sample.Data['User/'].Rows = $rows.ToArray()
        $sample.Roster.User = [string[]]@($rows.SubjectId) + [string[]]@('u3')
        $sample.Data['Computer/'].Rows[0].SubjectId = 'u1'
        $sample.Roster.Computer = [string[]]@('u1')
    }
    $sample
}

function Start-ReadmeSharedClient($Account, $Root, [string]$Options, [guid]$ReportId = [guid]::Empty,
    [switch]$SelectedUser, $ColdChild) {
    # Compare with the shipped example, but launch only fixture-owned arguments.
    $expected = 'pwsh.exe -NoProfile -NonInteractive -File ".\bin\Invoke-ADAnalyzerForeground.ps1" -Shared ' + $Options
    if ($ReportId -ne [guid]::Empty) {
        $expected += ' 12345678-1234-4321-9876-123456789abc'
        $Options += ' ' + $ReportId.ToString('D')
        if ($SelectedUser) {
            $expected += ' -Family User -Subject u1'
            $Options += ' -Family User -Subject u1'
        }
    }
    Assert-CoordinatorFixture ([IO.File]::ReadAllLines((Join-Path $PackageRoot 'README.md')) -ccontains $expected) (
        'The shared command differs from its packaged README example.'
    )
    if ($null -eq $ColdChild) {
        $client = Start-ForegroundPilotClient $Account $Root ('-Shared ' + $Options) -ObserveRequest
        Assert-CoordinatorFixture ($client.First.Wait(60000)) 'Shared README command produced no response.'
    }
    else {
        $client = Start-ForegroundPilotClient $Account $Root ('-Shared ' + $Options) -ObserveIndexed
        $firstByte = $client.ReadProbe.FirstByte
        $wait = [Diagnostics.Stopwatch]::StartNew()
        $signal = Receive-ReportSignal $ColdChild.Dialogue 'lookup' 60000 $ColdChild
        Assert-CoordinatorFixture ($signal -ceq 'held' -and -not $firstByte.Wait(75) -and
            -not $client.Process.HasExited) 'The indexed reader produced output or exited before authorization.'
        Send-ReportSignal $ColdChild.Dialogue 'lookup-release' 'release' -Pending $firstByte
        $left = 60000 - $wait.ElapsedMilliseconds
        Assert-CoordinatorFixture ($left -gt 0 -and $firstByte.Wait([int]$left) -and
            $firstByte.Result -eq [int][char]'C') 'Missing first catalog byte after approval.'
        $left = 60000 - $wait.ElapsedMilliseconds
        Assert-CoordinatorFixture ($left -gt 0 -and $client.First.Wait([int]$left)) 'Cold indexed header timed out.'
    }
    $client
}

function Assert-IndexedReportFile($Store, [guid]$Partition, [guid]$Request, [switch]$ReturnSelection, [switch]$Compact) {
    $key = 'report-' + $Partition.ToString('N') + '-' + $Request.ToString('N')
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $type = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.CatalogPublication', $true)
    $read = $type.GetMethod('Read', [Reflection.BindingFlags]'NonPublic,Static')
    $directory = $Store.GetType().GetMethod('Open', $flags).Invoke($Store, $null)
    try {
        $intent = $read.Invoke($null, [object[]]@($directory, ($key + '.intent')))
        $fields = [IO.BinaryReader]::new([IO.MemoryStream]::new($intent, $false))
        try {
            Assert-CoordinatorFixture ($fields.ReadString() -ceq 'ADAnalyzer.CatalogPublication.1' -and
                $fields.ReadString() -ceq 'Intent') 'Unexpected protected receipt version.'
            $null = $fields.ReadString()
            $selection = $fields.ReadString().Split(':')
        }
        finally { $fields.Dispose(); [Array]::Clear($intent, 0, $intent.Length) }
        $options = [object[]]@(($key + '.catalog'), [IO.FileMode]::Open, [IO.FileAccess]::Read)
        $file = $directory.GetType().GetMethod('OpenChild', $flags).Invoke($directory, $options)
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $digest = [Convert]::ToBase64String($sha.ComputeHash($file)) }
            finally { $sha.Dispose() }
            Assert-CoordinatorFixture ($selection.Length -eq 4 -and $selection[0] -ceq 'Catalog2' -and
                $selection[1] -ceq $file.Length.ToString([Globalization.CultureInfo]::InvariantCulture) -and
                $selection[2] -ceq $digest -and [Convert]::FromBase64String($selection[3]).Length -eq 32) (
                'The protected selection did not bind the entire indexed file.'
            )
            $null = $file.Seek(-32, [IO.SeekOrigin]::End)
            $reader = [IO.BinaryReader]::new($file, [Text.Encoding]::UTF8, $true)
            try { $footer = $reader.ReadBytes(32) }
            finally { $reader.Dispose() }
            $xmlBytes = [BitConverter]::ToInt64($footer, 0)
            if ($Compact) {
                Assert-CoordinatorFixture ($xmlBytes -gt 1 -and $file.Length -le 1MB) 'Wrong compact indexed report size.'
            }
            else { Assert-CoordinatorFixture ($xmlBytes -gt 16MB) 'Missing oversized XML.' }
            Assert-CoordinatorFixture ($xmlBytes -lt $file.Length - 32 -and
                [Text.Encoding]::ASCII.GetString($footer, 28, 4) -ceq 'IDX2') 'Missing in-file index.'
            if ($ReturnSelection) { $selection -join ':' }
        }
        finally { $file.Dispose() }
    }
    finally { $directory.Dispose() }
}

function Get-IndexedTimestamp([DateTimeOffset]$Value) {
    $Value.ToString('o', [Globalization.CultureInfo]::InvariantCulture).Replace(':', '~003A').Replace('+', '~002B')
}

function Assert-IndexedMetadata($Capture, $Indexed, [string]$Header, $Lines) {
    # Keep the private authority opaque. All other fields come from the fixture or the original issuance.
    $expected = "Catalog Version=1 Route=$($Capture.RouteId) Request=$($Capture.RequestId) " +
        "Operation=$($Capture.OperationId) Authority=opaque Profile=synthetic Revision=$($Capture.Revision) " +
        'Domain=approved Scope=approved ReaderView=reader InventorySource=independent-list InventoryVersion=12 ' +
        "Collection=$($Capture.CollectionId) CompletedAt=$(Get-IndexedTimestamp $Capture.CompletedAt) " +
        "SealedAt=$(Get-IndexedTimestamp $Indexed.Sealed) Evaluation=$($Capture.EvaluationId) " +
        "EvaluatedAt=$(Get-IndexedTimestamp $Indexed.Evaluated) Status=Limited Coverage=Limited " +
        'Families=2 Checks=40 Disabled=0 Pages=2 Excluded=0 Dependencies=0 Repeated=0 Blocked=0 Gaps=0 ' +
        'Decisions=10240 Findings=40 Unknown=40 Diagnostics=0 Exceptions=1'
    $authority = ' Authority=(?:[A-Za-z0-9]|~002B|~002F){43}~003D '
    $masked = $Header -creplace $authority, ' Authority=opaque '
    Assert-CoordinatorFixture ($masked -cne $Header -and [string]::Equals($masked, $expected, [StringComparison]::Ordinal)) (
        'Unexpected catalog binding, fields or totals after restart.'
    )
    $window = "Cohort=sample ValidFrom=$(Get-IndexedTimestamp $Indexed.From) ValidUntil=$(Get-IndexedTimestamp $Indexed.Through)"
    $user = 'Family Family=User State=Terminal Checks=40 Reason=PopulationRosterMismatch ' +
        "ApprovedSource=authority-target Authority=independent Source=authority-target $window " +
        'Admitted=256 Repeated=0 Conflicts=0 Unqualified=0 Expected=257 Observed=256 Matched=256 Missing=1 Unexpected=0'
    $computer = 'Family Family=Computer State=Terminal Checks=0 Reason=Complete ' +
        "ApprovedSource=host-fixture Authority=inventory-fixture Source=host-fixture $window " +
        'Admitted=1 Repeated=0 Conflicts=0 Unqualified=0 Expected=1 Observed=1 Matched=1 Missing=0 Unexpected=0'
    Assert-CoordinatorFixture ([string]::Equals($Lines[0], $user, [StringComparison]::Ordinal) -and
        [string]::Equals($Lines[1], $computer, [StringComparison]::Ordinal)) 'Unexpected sealed family evidence.'
}

function Assert-SelectedUserReport([guid]$Route, [guid]$Request, [guid]$Collection, [guid]$Evaluation,
    [switch]$Oversized, $ColdChild, $Capture, $Indexed) {
    $count = if ($Oversized) { 40 } else { 1 }
    $users = if ($Oversized) { 256 } else { 2 }
    $first = 1 + ($users - 1) * $count * [int]$Oversized.IsPresent
    $total = $users * $count
    $start = [Diagnostics.Stopwatch]::GetTimestamp()
    $client = Start-ReadmeSharedClient $b $pathB '-Profile synthetic -Report' $Request -SelectedUser -ColdChild $ColdChild
    $header = $client.First.Result
    Assert-CoordinatorFixture ($header -clike "Catalog Version=1 Route=$Route Request=$Request *" -and
        $header.Contains("Collection=$Collection ") -and $header.Contains("Evaluation=$Evaluation ") -and
        $header.Contains('Status=Limited Coverage=Limited ') -and $header.Contains("Decisions=$total ") -and
        $header.Contains("Findings=$count ") -and $header.Contains("Unknown=$count ") -and
        $header -cnotmatch 'S-1-|private-owner|private-reason|passwordNeverExpires') 'Wrong catalog or totals on object read.'

    # Bound the result even if the broker accidentally sends the entire catalog.
    $lines = [Collections.Generic.List[string]]::new()
    do {
        if ($null -ne $ColdChild) {
            $next = $client.ReadProbe.Line($lines.Count + 1)
        }
        else {
            $client.Output = $client.Process.StandardOutput.ReadLineAsync()
            $next = $client.Output
        }
        Assert-CoordinatorFixture ($next.Wait(10000)) 'Object transfer stalled.'
        $line = $next.Result
        if ($null -eq $line) { break }
        Assert-CoordinatorFixture ($lines.Count -lt 2 * $count + 5 -and $line.Length -lt 4096 -and
            $line -cmatch '^(Family|Check|Decision|Exception|ReportTransfer=Complete) ' -and
            $line -cnotmatch 'Subject=(?!u1 )|S-1-|private-owner|private-reason|passwordNeverExpires') (
            'The object selection leaked a peer, unrelated record or private field.'
        )
        $lines.Add($line)
    } while ($true)
    Assert-ForegroundExit $client 0 'selected user report' 15000
    $exitAt = [Diagnostics.Stopwatch]::GetTimestamp()
    $answers = @($lines -clike 'Decision *')
    $waivers = @($lines -clike 'Exception *')
    $checks = @($lines -clike 'Check Family=User *')
    Assert-CoordinatorFixture ($answers.Count -eq $count -and $waivers.Count -eq 1 -and
        @($lines -clike 'Family Family=User *Reason=PopulationRosterMismatch *').Count -eq 1 -and
        $checks.Count -eq $count -and
        $waivers[0] -clike "Exception Index=$first Approval=fixture-waiver Expires=*OwnerDisclosure=Withheld ReasonDisclosure=Withheld" -and
        $lines[-1] -ceq "ReportTransfer=Complete Request=$Request") 'Missing selected detail, annotation or completion.'
    for ($i = 0; $i -lt $count; $i++) {
        $check = if ($i) { "expiry-$i" } else { 'account.expiry.flag' }
        if ($null -ne $ColdChild) {
            $identity = "Check Family=User Check=$check Rule=account.expiry.flag Version=1"
            Assert-CoordinatorFixture ([string]::Equals($checks[$i], $identity, [StringComparison]::Ordinal)) (
                'The cold reader changed a configured check or its order.'
            )
            $expected = "Decision Index=$($first + $i) Family=User Subject=u1 Check=$check Rule=account.expiry.flag " +
                'Version=1 Kind=decision Outcome=Finding Reason=ConditionMet Severity=Review Evidence=e1 GuidanceDisclosure=Withheld'
            Assert-CoordinatorFixture ([string]::Equals($answers[$i], $expected, [StringComparison]::Ordinal)) (
                'The cold reader changed a selected decision.'
            )
        }
        Assert-CoordinatorFixture ($answers[$i] -clike "Decision Index=$($first + $i) Family=User Subject=u1 Check=$check Rule=account.expiry.flag *Outcome=Finding Reason=ConditionMet *Evidence=e1 *") (
            'A selected position was dropped, renumbered, duplicated or substituted.'
        )
    }
    if ($null -ne $ColdChild) {
        Assert-IndexedMetadata $Capture $Indexed $header $lines
        $expires = Get-IndexedTimestamp $Indexed.Until
        $annotation = "Exception Index=$first Approval=fixture-waiver Expires=$expires OwnerDisclosure=Withheld ReasonDisclosure=Withheld"
        Assert-CoordinatorFixture ([string]::Equals($waivers[0], $annotation, [StringComparison]::Ordinal)) (
            'Cold selection changed the linked approval or its expiry.'
        )
        Assert-CoordinatorFixture ($lines.Count -eq 84 -and $lines[43] -ceq $annotation -and $header.Length -le 4093 -and
            @($lines | Where-Object { $_.Length -gt 4093 }).Count -eq 0) (
            'Cold selection changed annotation order or frame bounds.'
        )
        # Timestamp on arrival, independent of the parent-side validation loop.
        # These are observable CLI bytes and lines, not internal storage reads.
        $probe = $client.ReadProbe
        Assert-CoordinatorFixture ($probe.RowsThroughDecision -eq 44 -and $probe.HeaderAt -ge $start -and
            $probe.FirstDecisionAt -ge $probe.HeaderAt -and $probe.FirstDecisionAt -le $exitAt -and
            $probe.BytesThroughDecision -gt 0 -and $probe.BytesThroughDecision -lt $probe.BytesRead) (
            'Missing first selected decision or out-of-order observation.'
        )
        $ms = 1000.0 / [Diagnostics.Stopwatch]::Frequency
        $timing = 'Cold indexed peer headerMs={0:F1} firstDecisionMs={1:F1} exitMs={2:F1} positions=10201-10240 ' +
            'stdoutRowsThroughDecision={3} stdoutBytesThroughDecision={4} stdoutBytes={5}'
        Write-Host ($timing -f (($probe.HeaderAt - $start) * $ms), (($probe.FirstDecisionAt - $start) * $ms),
            (($exitAt - $start) * $ms), $probe.RowsThroughDecision, $probe.BytesThroughDecision, $probe.BytesRead)
    }
}

function Assert-SavedObjectClient($Job, $Roster, [guid]$Request, $Issued, [guid]$Evaluation, [switch]$Oversized) {
    $Roster.DirectMembers = [string[]]@($b.Sid.Value)
    Assert-SelectedUserReport $Job.Id $Request $Issued.Evidence.CollectionId $Evaluation -Oversized:$Oversized
    if ($Oversized) {
        $before = $Roster.Calls.Count
        $miss = Start-ForegroundPilotClient $b $pathB "-Shared -Profile synthetic -Report $Request -Family User -Subject U1" -ObserveRequest
        Assert-CoordinatorFixture ($miss.First.Wait(60000)) 'Indexed miss did not settle.'
        $miss.Output = $miss.Process.StandardOutput.ReadLineAsync()
        Assert-ForegroundExit $miss 1 'ordinal miss' 15000 ('Saved report unavailable.' + [Environment]::NewLine)
        $calls = @($Roster.Calls.ToArray() | Select-Object -Skip $before)
        Assert-CoordinatorFixture ($null -eq $miss.First.Result -and $null -eq $miss.Output.Result -and
            $calls -ccontains 'B.ReportLookup' -and $calls -ccontains 'B.ReportRead' -and
            $calls -cnotcontains 'B.ReportDisclose') 'A nonmatching selector disclosed data or missed the real broker.'
    }
}

function Wait-ReportIdle($Broker, $Field) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($Field.GetValue($Broker) -ne 0) {
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) ('Unreleased reader charge: ' + $Field.Name)
        [Threading.Thread]::Sleep(5)
    }
}

function Invoke-IndexedStep($Child, [string]$Stage, [Diagnostics.Stopwatch]$Watch, [int]$Limit = 18000) {
    $process = $Child.Process
    if ($Stage -cne 'ready') {
        $process.StandardInput.WriteLine($Stage)
        $process.StandardInput.Flush()
    }
    $left = $Limit - $Watch.ElapsedMilliseconds
    if ($left -le 0 -or -not $Child.Out.Wait([int]$left) -or $Child.Out.Result -cne $Stage -or
        $Watch.ElapsedMilliseconds -ge $Limit) {
        throw ('Indexed reader {0} missed its reply at {1} ms. Stream={2} exited={3}' -f
            $Stage, $Watch.ElapsedMilliseconds, $Child.Out.Status, $process.HasExited)
    }
    # After the last step, retain the ordinary identity and exit proof.
    $Child.Out = [ScanCoordinatorFixtureState]::ReadClientStream($process.StandardOutput, ($Stage -cne 'disconnect'))
}

function Test-IndexedContention($Broker, $Roster, $Job, [guid]$Request, $Clock, [ref]$ControlFile) {
    $saved = $Broker.GetCatalogResult($Request)
    $receipt = Get-IssuedReceiptName $Broker $Job.Id $a.Sid.Value $Roster.IntentA $Request
    $digest = Get-IndexedReceiptDigest $receipt
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $reader = $Broker.GetType().GetField('readingReport', $flags)
    $reply = $Broker.GetType().GetField('answeringReportBusy', $flags)
    $checks = $Broker.GetType().GetField('approvals', $flags).GetValue($Broker)
    $late = $checks.GetType().GetField('checkingBusy', $flags)
    $Roster.DirectMembers = [string[]]@($a.Sid.Value, $b.Sid.Value)
    $Roster.Held = [Threading.ManualResetEventSlim]::new()
    $Roster.Release = [Threading.ManualResetEventSlim]::new()
    $Roster.Drained = [Threading.CountdownEvent]::new(1)
    # Bound only test-owned barriers across the independent launch, reply and drain deadlines.
    $Clock.HoldSeconds = 45 + 30 + 2 + 2 + 5 + 18 + 6 * 3 + 18
    $Job.Pages.HoldSeconds += 18 + 5 + 10 + 2 * (18 + 4 + 18 + 5) + 18 + 2 + 2
    $Clock.Held = [Threading.ManualResetEventSlim]::new()
    $Clock.Release = [Threading.ManualResetEventSlim]::new()
    $Job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $Job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $Job.Pages.HoldAt = $Job.Pages.Calls.Count + 1
    $absent = [guid]::NewGuid()
    try {
        $holder = Start-CoordinatorClient $a IndexedOwner $pathA $pathB $Job.Id $Request $absent
        function Test-ContentionReply([string]$Stage) {
            $before = $Roster.Calls.Count
            $watch = [Diagnostics.Stopwatch]::StartNew()
            Invoke-IndexedStep $other $Stage $watch 3000
            $responseMs = $watch.ElapsedMilliseconds
            Wait-ReportIdle $Broker $reply
            $calls = @($Roster.Calls.ToArray() | Select-Object -Skip $before)
            $expected = switch ($Stage) {
                'stillHeld' { '' }
                'revoke' { 'B.ReportLookup|B.Lookup|B.Status|B.Disclose|B.Summary|B.Disclose|B.Lookup|B.Status|B.Disclose|B.Lookup|B.Cancel|B.Disclose' }
                { $_ -cin 'validation','disconnect' } { 'B.ReportLookup|B.Lookup|B.Status|B.Disclose|B.Lookup|B.Cancel|B.Disclose' }
                default { 'B.ReportLookup' }
            }
            Assert-CoordinatorFixture (($calls -join '|') -ceq $expected -and $reader.GetValue($Broker) -eq 1 -and
                $watch.ElapsedMilliseconds -lt 3000) "Wrong authorization sequence, transfer charge or delay during $Stage."
            Write-Host ("Indexed reader {0} response and drain {1} ms (reply {2} ms)" -f $Stage, $watch.ElapsedMilliseconds, $responseMs)
        }

        Wait-ControlSignal $holder ready
        Wait-ReportIdle $Broker $reader
        # Hold ValidateReport in the existing OpenPublished check before pinning and hashing.
        $Clock.HoldAt = $Clock.Reads + 1
        $before = $Roster.Calls.Count
        Send-ControlSignal $holder expiry
        Assert-CoordinatorFixture ($Clock.Held.Wait(15000) -and $reader.GetValue($Broker) -eq 1 -and
            (@($Roster.Calls.ToArray() | Select-Object -Skip $before) -join '|') -ceq
                'A.ReportLookup|A.ReportRead|A.ReportRead') 'The validation hold missed the approved open.'
        Assert-CoordinatorFixture (-not $Clock.HeldOnPool) 'Blocked report storage occupied the pipe worker pool.'
        $heldAt = $Roster.Calls.Count

        # Exercise the fresh, client-only build as well as the two preloaded callers.
        $before = $Roster.Calls.Count
        $shell = Start-ForegroundPilotClient $b $pathB "-Shared -Profile synthetic -Report $Request"
        Assert-ForegroundExit $shell 4 'indexed report busy' 30000 ('Saved report reader busy.' + [Environment]::NewLine)
        Wait-ReportIdle $Broker $reply
        Assert-CoordinatorFixture ($shell.Output.Result.Length -eq 0 -and
            (@($Roster.Calls.ToArray() | Select-Object -Skip $before) -join '|') -ceq 'B.ReportLookup') (
            'A fresh contender disclosed a result or looked up the requested publication.'
        )

        # The preloaded contender does not wait on cold CLI startup.
        $other = Start-CoordinatorClient $b IndexedContender $pathB $pathA $Job.Id $Request $absent
        Invoke-IndexedStep $other ready ([Diagnostics.Stopwatch]::StartNew())
        Test-ContentionReply object
        Test-ContentionReply wrongCase
        Test-ContentionReply absent
        $Roster.DirectMembers = [string[]]@($a.Sid.Value)
        Test-ContentionReply denied
        $Roster.DirectMembers = [string[]]@($a.Sid.Value, $b.Sid.Value)
        $Roster.Mode = 'HoldLookupB'
        Test-ContentionReply delayed
        Assert-CoordinatorFixture ($Roster.Held.IsSet -and $late.GetValue($checks)) 'The late approval was not charged.'
        Test-ContentionReply stillHeld
        $Roster.Mode = 'Allow'
        $Roster.Release.Set()
        Assert-CoordinatorFixture ($Roster.Drained.Wait(3000) -and -not $Roster.TimedOut) 'The late approval did not drain.'
        Wait-ReportIdle $checks $late

        # One separately requested scan permits real control checks during both transfer phases.
        $ControlFile.Value = $other.PhaseFile + '.issued'
        $mixed = [Diagnostics.Stopwatch]::StartNew()
        Invoke-IndexedStep $other start ([Diagnostics.Stopwatch]::StartNew())
        Assert-CoordinatorFixture ($Job.Pages.Entered.Wait(5000)) 'The control scan did not hold its page.'
        $pageMs = $mixed.ElapsedMilliseconds
        $marker = [IO.FileInfo]::new($ControlFile.Value)
        Assert-CoordinatorFixture ($marker.Exists -and $marker.Length -eq 36 -and
            -not ($marker.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Invalid mixed control ID.'
        $control = [guid]::ParseExact([IO.File]::ReadAllText($marker.FullName), 'D')
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        Test-ContentionReply validation
        $cancelMs = $mixed.ElapsedMilliseconds
        $premature = @($Roster.Calls.ToArray() | Select-Object -Skip $heldAt | Where-Object { $_ -clike 'A.*' })
        Assert-CoordinatorFixture (-not $Clock.TimedOut -and $Clock.Reads -eq $Clock.HoldAt -and
            $premature.Count -eq 0) 'The holder requested disclosure before validation completed.'
        Assert-CoordinatorFixture (-not $holder.Process.HasExited -and -not [IO.File]::Exists($holder.PhaseFile + '.expired')) (
            'The report client stopped waiting before expiry was triggered.'
        )

        # The admission sample remains valid. Expire at the first actual disclosure check under the pin.
        $sweeps = $Broker.GetType().GetField('completedReportSweeps', $flags)
        $previous = $sweeps.GetValue($Broker)
        $before = $Roster.Calls.Count
        $Clock.Set([DateTimeOffset]::UtcNow.AddDays(31))
        $Clock.Release.Set()
        Wait-ControlSignal $holder expired
        Wait-ReportIdle $Broker $reader
        $calls = @($Roster.Calls.ToArray() | Select-Object -Skip $before)
        Assert-CoordinatorFixture (($calls -join '|') -ceq 'A.ReportDisclose') (
            "Expected one pinned disclosure check. Observed $($calls.Count) approval calls."
        )
        Assert-CoordinatorFixture ($Clock.Reads -ge ($Clock.HoldAt + 2)) 'Missing pinned disclosure or close clock sample.'
        # The close must wake maintenance. The active control scan prevents retirement in this trial.
        $wait = [Diagnostics.Stopwatch]::StartNew()
        while ($sweeps.GetValue($Broker) -eq $previous -and $wait.ElapsedMilliseconds -lt 10000) {
            [Threading.Thread]::Sleep(10)
        }
        Assert-CoordinatorFixture ($sweeps.GetValue($Broker) -gt $previous -and
            -not $Job.Pages.TimedOut -and -not $Job.Pages.Release.IsSet) 'The expired pin did not wake maintenance.'
        # The sweep samples time even when the active scan prevents retirement.
        Assert-CoordinatorFixture ($Clock.Reads -ge ($Clock.HoldAt + 3)) 'The sweep masked a missing expiry sample.'
        Write-Host ('Indexed expiry disclosure=1 postAdmissionReads={0} maintenance=observed' -f ($Clock.Reads - $Clock.HoldAt))
        # Restore the independent current-report control only after the maintenance pass.
        $Clock.Set([DateTimeOffset]::UtcNow)
        foreach ($stage in 'revoke','disconnect') {
            $delivery = [Diagnostics.Stopwatch]::StartNew()
            Send-ControlSignal $holder $stage
            Wait-ControlSignal $holder "$stage-held"
            $headerMs = $delivery.ElapsedMilliseconds
            $before = $Roster.Calls.Count
            Test-ContentionReply $stage
            if ($stage -ceq 'revoke') { $Roster.DirectMembers = [string[]]@($b.Sid.Value) }
            Send-ControlSignal $holder "$stage-release"
            Wait-ControlSignal $holder "$stage-closed"
            Wait-ReportIdle $Broker $reader
            $grants = @($Roster.Calls.ToArray() | Select-Object -Skip $before | Where-Object { $_ -clike 'A.*' })
            Assert-CoordinatorFixture ($grants.Count -eq [int]($stage -ceq 'revoke') -and
                @($grants -cne 'A.ReportDisclose').Count -eq 0) 'A client disconnect was mistaken for revocation.'
            Write-Host ('Mixed indexed {0} headerObservedMs={1} readerReleasedMs={2}' -f $stage, $headerMs, $delivery.ElapsedMilliseconds)
            $Roster.DirectMembers = [string[]]@($a.Sid.Value, $b.Sid.Value)
        }
        Assert-CoordinatorClientExit $holder
        $pending = $Broker.GetCatalogProgress($control)
        Assert-CoordinatorFixture ($null -ne $saved -and $control -notin [guid]::Empty,$Request -and $pending.Admissions -eq 1 -and
            $pending.CancellationRequested -and -not $pending.Settled -and -not $pending.ResultAvailable -and
            $pending.CatalogPopulationAttempts -eq 2 -and $pending.CatalogPageAttempts -eq 1 -and
            [object]::ReferenceEquals($saved, $Broker.GetCatalogResult($Request)) -and
            (Get-IndexedReceiptDigest $receipt) -ceq $digest -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'The held read lost its charge or the previous result changed across interruption.'
        )
        Assert-CoordinatorFixture ($Job.Pages.Calls.ToArray()[-1].CancellationToken.IsCancellationRequested -and
            -not $Job.Pages.TimedOut -and -not $Job.Pages.Release.IsSet) 'The held scan did not retain cancellation.'
        $releaseMs = $mixed.ElapsedMilliseconds
        $Job.Pages.Release.Set()
        $other.Process.StandardInput.WriteLine('settle')
        $other.Process.StandardInput.Close()
        Assert-CoordinatorClientExit $other
        Wait-SharedCatalogDrain $Broker
        $settled = $Broker.GetCatalogProgress($control)
        $cancelReceipt = Get-IssuedReceiptName $Broker $Job.Id $b.Sid.Value $Roster.IntentB $control
        Assert-CoordinatorFixture ($settled.Phase -ceq 'Cancelled' -and $settled.Admissions -eq 1 -and
            $settled.Settled -and $settled.CancellationRequested -and $settled.CleanupState -ceq 'Complete' -and
            $settled.CatalogPopulationAttempts -eq 2 -and $settled.CatalogPageAttempts -eq 1 -and
            $settled.DirectoryReadAttempts -eq 0 -and $null -eq $Broker.GetCatalogResult($control) -and
            $null -ne $cancelReceipt -and $cancelReceipt -cne $receipt -and
            (Get-IndexedReceiptDigest $receipt) -ceq $digest -and $reader.GetValue($Broker) -eq 0 -and
            $reply.GetValue($Broker) -eq 0) 'The control did not settle independently of its indexed peer.'
        Write-Host ('Mixed scan pageMs={0} cancelObservedMs={1} pageReleaseMs={2} settlementObservedMs={3}' -f
            $pageMs, $cancelMs, $releaseMs, $mixed.ElapsedMilliseconds)
        Assert-CoordinatorFixture (($Roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|B.Dispatch' -and
            ($Job.Order.ToArray() -join '|') -ceq
            'proof/User|proof/Computer|page/User/|page/Computer/|proof/User|proof/Computer|page/User/') (
            'The reader started an additional scan or repeated an acquisition.'
        )
    }
    finally {
        $Roster.Release.Set()
        $Clock.Release.Set()
        $Job.Pages.Release.Set()
    }
}

function Get-IndexedReceiptDigest([string]$Name) {
    Assert-OrdinaryDirectory $storagePath
    $path = Join-Path $storagePath $Name
    Assert-CoordinatorFixture ($Name -cmatch '^complete-[a-f0-9]{32}-[a-f0-9]{32}\.receipt$' -and
        ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'Unexpected indexed receipt path.'
    (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function New-IndexedDomainCase([string]$Scope) {
    $sample = New-OperatorCatalog
    $sample.Definition.ScopeId = $Scope
    $sample.Definition.ReaderViewId = "reader-$Scope"
    $sample.Definition.DomainPolicy = @{ Version = 1; DomainId = "$Scope.example.invalid" }
    $sample.Definition.Rules[0].configuredCheckId = "expiry-$Scope"
    $sample.Bindings.User = @{ SourceId = "source-$Scope"; AuthorityId = "issuer-$Scope" }
    $page = $sample.Data['User/']
    $page.Source = "source-$Scope"
    # Equal totals. u1 is a finding at position 1 in alpha and clear at position 2 in beta.
    $first = $page.Rows[0]
    $first.ScopeId = $Scope
    $first.ReaderViewId = "reader-$Scope"
    $first.SubjectId = if ($Scope -ceq 'alpha') { 'u1' } else { 'peer' }
    $first.EvidenceId = "first-$Scope"
    $second = $first.Clone()
    $second.SubjectId = if ($Scope -ceq 'alpha') { 'peer' } else { 'u1' }
    $second.EvidenceId = "second-$Scope"
    $second.Facts = @{ enabled = $true; passwordNeverExpires = $false }
    $page.Rows = [hashtable[]]@($first, $second)
    $sample
}

function Assert-IndexedDomainPeer($Broker, $Roster, $Record, [guid]$OtherRequest) {
    $scope = $Record.Scope
    $capture = $Record.Capture
    $id = $capture.RequestId
    $slot = $Broker.GetType().GetField('readingReport', [Reflection.BindingFlags]'NonPublic,Instance')
    $peer = Start-ReadmeSharedClient $b $pathB '-Profile synthetic -Report' $id -SelectedUser
    $peer.Output = $peer.Process.StandardOutput.ReadToEndAsync()
    Assert-ForegroundExit $peer 0 "indexed $scope peer" 15000
    Wait-ReportIdle $Broker $slot
    $header = $peer.First.Result
    $rows = @($peer.Output.Result -split '\r?\n' | Where-Object { $_ })
    $expected = "Catalog Version=1 Route=$($Record.Route) Request=$id Operation=$($capture.OperationId) " +
        "Authority=opaque Profile=synthetic Revision=$($Record.Revision) Domain=$scope.example.invalid Scope=$scope ReaderView=reader-$scope " +
        "Collection=$($capture.CollectionId) CompletedAt=$(Get-IndexedTimestamp $capture.CompletedAt) " +
        "SealedAt=$(Get-IndexedTimestamp $Record.Sealed) Evaluation=$($capture.EvaluationId) " +
        "EvaluatedAt=$(Get-IndexedTimestamp $Record.Evaluated) Status=Complete Coverage=Complete " +
        'Families=1 Checks=1 Disabled=0 Pages=1 Excluded=0 Dependencies=0 Repeated=0 Blocked=0 Gaps=0 ' +
        'Decisions=2 Findings=1 Unknown=0 Diagnostics=0 Exceptions=0'
    $masked = $header -creplace ' Authority=(?:[A-Za-z0-9]|~002B|~002F){43}~003D ', ' Authority=opaque '
    $family = "Family Family=User State=Terminal Checks=1 Reason=Complete ApprovedSource=source-$scope " +
        "Authority=issuer-$scope Source=source-$scope Cohort=sample ValidFrom=$(Get-IndexedTimestamp $Record.From) " +
        "ValidUntil=$(Get-IndexedTimestamp $Record.Until) Admitted=2 Repeated=0 Conflicts=0 Unqualified=0 " +
        'Expected=2 Observed=2 Matched=2 Missing=0 Unexpected=0'
    $decision = "Decision Index=$($Record.Index) Family=User Subject=u1 Check=expiry-$scope Rule=account.expiry.flag " +
        "Version=1 Kind=decision Outcome=$($Record.Outcome) Reason=$($Record.Reason) Severity=Review " +
        "Evidence=$($Record.Evidence) GuidanceDisclosure=Withheld"
    Assert-CoordinatorFixture ($masked -cne $header -and [string]::Equals($masked, $expected, [StringComparison]::Ordinal) -and
        $rows.Count -eq 4 -and $rows[0] -ceq $family -and
        $rows[1] -ceq "Check Family=User Check=expiry-$scope Rule=account.expiry.flag Version=1" -and
        $rows[2] -ceq $decision -and $rows[3] -ceq "ReportTransfer=Complete Request=$id") (
        "Indexed $scope selection changed its authority, position or verdict."
    )
    $calls = $Roster.Calls.ToArray()
    Assert-CoordinatorFixture ($calls -ccontains 'B.ReportLookup' -and $calls -ccontains 'B.ReportRead' -and
        $calls -ccontains 'B.ReportDisclose') 'The approved peer did not pass the real report checks.'
    $miss = Start-ForegroundPilotClient $b $pathB "-Shared -Profile synthetic -Report $OtherRequest -Family User -Subject u1" -ObserveRequest
    Assert-CoordinatorFixture ($miss.First.Wait(60000)) 'Foreign domain lookup did not settle.'
    $miss.Output = $miss.Process.StandardOutput.ReadToEndAsync()
    Assert-ForegroundExit $miss 1 'foreign domain report' 15000 ('Saved report unavailable.' + [Environment]::NewLine)
    Wait-ReportIdle $Broker $slot
    $denied = @($Roster.Calls.ToArray() | Select-Object -Skip $calls.Length)
    Assert-CoordinatorFixture ($null -eq $miss.First.Result -and $miss.Output.Result.Length -eq 0 -and
        $denied -ccontains 'B.ReportLookup' -and $denied -cnotcontains 'B.ReportDisclose') 'A foreign request disclosed a domain report.'
}

function Test-IndexedDomainReports {
    $root = Join-Path $FixtureRoot 'domain-index'
    New-CoordinatorDirectory $root @() $null
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $custody = [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($store)
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $expected = @('scan.lease')
    $alpha = @{ Scope = 'alpha'; Index = 1; Outcome = 'Finding'; Reason = 'ConditionMet'; Evidence = 'first-alpha' }
    $beta = @{ Scope = 'beta'; Index = 2; Outcome = 'ScopedNonfinding'; Reason = 'ConditionNotMet'; Evidence = 'second-beta' }
    foreach ($record in $alpha, $beta) {
        $record.Route = [guid]::NewGuid()
        $record.Revision = [guid]::NewGuid()
        $record.Partition = [guid]::NewGuid()
    }
    # Settle both original issuers before opening either report on a fresh listener.
    foreach ($record in $alpha, $beta, $beta, $alpha) {
        $reopen = $record.ContainsKey('Capture')
        $scope = $record.Scope
        $sample = New-IndexedDomainCase $scope
        $approved = New-IndexedDomainCase $scope
        $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings @{ User = @('u1','peer') } $sample.Data $null $scope "reader-$scope"
        $job.Id = $record.Route
        $roster = New-OperatorRoster $job $job
        $roster.Revision = $record.Revision
        $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
        $roster.Approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $job.Id, $roster.Revision,
            $roster.ReaderSid, $approved.Definition, $job.Pages.Callback, $job.Proofs.Callback, $approved.Bindings)
        $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
        $script:pilotDrained = $false
        $scan = $failure = $null
        try {
            $plan = $broker.RegisterSharedCatalog($job.Id, [string[]]@($a.Sid.Value,$b.Sid.Value), $roster.ReaderSid,
                $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($job.Id)
            # This limit is for in-memory capture only. Save retains the ordinary protected quota.
            if (-not $reopen) { $broker.EnableCatalogCapture($job.Id, 1) }
            $broker.EnableReportStore($store, $custody, $record.Partition, $roster.Approval, 1MB, 1MB)
            $binding = $broker.EnableSharedForeground($job.Id)
            $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try { $stream.Write($binding, 0, $binding.Length) }
            finally { $stream.Dispose() }
            $broker.StartListening()
            if ($reopen) {
                $roster.DirectMembers = [string[]]@($b.Sid.Value)
                $other = if ($scope -ceq 'alpha') { $beta } else { $alpha }
                Assert-IndexedDomainPeer $broker $roster $record $other.Capture.RequestId
                Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and
                    $roster.Calls.ToArray() -cnotcontains 'Unexpected') 'A domain report read dispatched work or changed authority.'
            }
            else {
                $scan = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Save' -SharedPhase "indexed-$scope"
                $id = Read-SharedStart $scan "indexed-$scope"
                Assert-ForegroundExit $scan 0 "indexed-$scope" 15000
                Wait-SharedCatalogDrain $broker
                $result = $broker.GetCatalogResult($id)
                $evaluation = Assert-CatalogCapture $broker $result $id $job
                $capture = $broker.GetCatalogCapture($job.Id, $roster.Revision, $id)
                $selected = $result.Decisions[$record.Index - 1]
                $calls = $roster.Calls.ToArray()
                Assert-CoordinatorFixture (($scan.Output.Result -split '\r?\n') -ccontains "Save=Published Request=$id" -and
                    $broker.ReconcileReport($id) -ceq 'Published/OriginalBytes' -and $capture.Status -ceq 'CaptureLimitExceeded' -and
                    $capture.CollectionId -eq $result.Evidence.CollectionId -and $capture.EvaluationId -eq $evaluation -and
                    [object]::ReferenceEquals($result.Plan, $plan) -and $plan.DomainId -ceq "$scope.example.invalid" -and
                    $result.Decisions.Count -eq 2 -and $result.PopulationCoverage -ceq 'Complete' -and
                    $selected.SubjectId -ceq 'u1' -and $selected.CheckId -ceq "expiry-$scope" -and
                    $selected.Outcome -ceq $record.Outcome -and $selected.EvidenceId -ceq $record.Evidence -and
                    ($job.Order.ToArray() -join '|') -ceq 'proof/User|page/User/' -and
                    $calls -cnotcontains 'Unexpected' -and $calls -ccontains 'A.SaveReserve' -and
                    @($calls -ceq 'A.SavePublish').Count -eq 1 -and @($calls -ceq 'A.SaveCommit').Count -eq 1 -and
                    @($calls -ceq 'A.SaveSettle').Count -eq 1 -and @($calls -ceq 'A.SaveRelease').Count -eq 1 -and
                    ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch') 'The indexed domain issue lost its scoped evidence.'
                $record.Capture = $capture
                $flags = [Reflection.BindingFlags]'NonPublic,Instance'
                $record.Sealed = $result.Evidence.GetType().GetField('SealedAt', $flags).GetValue($result.Evidence)
                $record.Evaluated = $result.GetType().GetField('EvaluatedAt', $flags).GetValue($result)
                $record.From = $job.Proofs.Inputs.User.Grant.ValidFrom
                $record.Until = $job.Proofs.Inputs.User.Grant.ValidUntil
                $record.Selection = Assert-IndexedReportFile $store $record.Partition $id -Compact -ReturnSelection
                $prefix = 'report-' + $record.Partition.ToString('N') + '-' + $id.ToString('N')
                foreach ($suffix in '.choice','.intent','.owned','.prepared','.catalog','.done','.settled') { $expected += $prefix + $suffix }
                $record.File = $prefix + '.catalog'
                $record.Identity = Get-PublicationFixtureIdentity $store $record.File
            }
            Assert-SyntheticTrace ''
        }
        catch { $failure = $_; throw }
        finally {
            try {
                Close-ForegroundClients
                Wait-SharedCatalogDrain $broker
                if ($null -ne $scan) {
                    $script:foregroundReceipts += @(Get-ForegroundReceiptNames $broker $job.Id $a.Sid.Value $roster.IntentA @($scan) -Shared)
                }
            }
            catch {
                if ($null -eq $failure) { throw }
                [Console]::Error.WriteLine('Indexed domain clients or receipts did not settle.')
            }
            finally {
                try { $broker.Dispose(); $script:pilotDrained = $true }
                catch {
                    if ($null -eq $failure) { throw }
                    [Console]::Error.WriteLine('Indexed domain listener did not settle.')
                }
            }
        }
        Assert-CoordinatorFixture (([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) 'Wrong domain binding.'
        [IO.File]::Delete($config)
        if (-not $reopen) {
            $record.Receipt = $foregroundReceipts[-1]
            $record.Digest = Get-IndexedReceiptDigest $record.Receipt
        }
    }
    $pair = Get-IssuedFixturePair $alpha.Capture.RequestId $beta.Capture.RequestId
    Assert-CoordinatorFixture ($alpha.Capture.CollectionId -ne $beta.Capture.CollectionId -and
        $alpha.Capture.EvaluationId -ne $beta.Capture.EvaluationId -and $alpha.Capture.RequestId -ne $beta.Capture.RequestId -and
        $foregroundReceipts.Count -eq 2 -and $alpha.Receipt -cne $beta.Receipt) 'The domain pair lost independent issuance.'
    foreach ($record in $alpha, $beta) {
        Assert-CoordinatorFixture ($record.Receipt -cin $pair.Names -and
            (Get-IndexedReceiptDigest $record.Receipt) -ceq $record.Digest -and
            (Get-PublicationFixtureIdentity $store $record.File) -ceq $record.Identity -and
            (Assert-IndexedReportFile $store $record.Partition $record.Capture.RequestId -Compact -ReturnSelection) -ceq $record.Selection) (
            'Indexed selection changed the original domain report or settled receipt.'
        )
    }
    Remove-PublicationFixtureStore $store $custody $root $expected
    Remove-CoordinatorFixtureStorage
}

function Test-LimitedSavedReport([switch]$Background, [switch]$Readme, [switch]$Oversized, $Retained) {
    $clock = $null
    $controlFile = $null
    $folder = if ($Background) { 'limitedB' } else { 'limited' }
    if ($Readme) { $folder += '-example' }
    if ($Oversized) { $folder += '-indexed' }
    $root = Join-Path $FixtureRoot $folder
    New-CoordinatorDirectory $root @() $null
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $custody = [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($store)
    $partition = [guid]::NewGuid()
    $until = [DateTimeOffset]::UtcNow.AddDays(1)
    $sample = New-LimitedReportCase $until -Oversized:$Oversized
    $approved = New-LimitedReportCase $until -Oversized:$Oversized
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data $sample.Inventory
    $job.Id = [guid]::NewGuid()
    if ($Oversized) {
        Assert-CoordinatorFixture ($Retained.Route -ne $job.Id -and $Retained.Partition -ne $partition -and
            $foregroundReceipts.Count -eq 1 -and $foregroundReceipts[0] -ceq $Retained.Name -and
            (Get-IndexedReceiptDigest $Retained.Name) -ceq $Retained.Digest) 'Missing independent background receipt.'
    }
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $job.Id, $roster.Revision,
        $roster.ReaderSid, [ADAnalyzer.Assessment.DomainProfile]::WithInventory($approved.Definition, $approved.Inventory),
        $job.Pages.Callback, $job.Proofs.Callback, $approved.Bindings)
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $script:pilotDrained = $false
    $scan = $failure = $null
    try {
        if ($Background) {
            $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
            $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
            $job.Pages.HoldAt = 1
        }
        $profile = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($sample.Definition, $sample.Inventory)
        $null = $broker.RegisterSharedCatalog($job.Id, [string[]]@($a.Sid.Value,$b.Sid.Value), $roster.ReaderSid,
            $profile, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($job.Id)
        $quota = if ($Oversized) { 32MB } else { 1MB }
        if ($Oversized) { $broker.EnableCatalogCapture($job.Id, 16MB) }
        $broker.EnableReportStore($store, $custody, $partition, $roster.Approval, $quota, $quota)
        $binding = $broker.EnableSharedForeground($job.Id)
        $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($binding, 0, $binding.Length) }
        finally { $stream.Dispose() }
        $broker.StartListening()
        $phase = if ($Background) { 'limited-background' } else { 'limited-save' }
        $options = if ($Background) { '-Profile synthetic -Background -Save' }
            elseif ($Readme) { '-Profile synthetic -Detail -Save' }
            else { '-Profile synthetic -Save' }
        if ($Readme) { $scan = Start-ReadmeSharedClient $a $pathA $options }
        else { $scan = Start-ForegroundPilotClient $a $pathA $options -SharedPhase $phase }
        $id = Read-SharedStart $scan $phase
        if ($Background) {
            Assert-DetachedAdmission $broker $job $roster $scan $id $phase
            Assert-CoordinatorFixture ($broker.ReconcileReport($id) -ceq 'Published/OriginalBytes') (
                'An accepted Limited scan did not publish its exact report.'
            )
        }
        else {
            $saveDeadline = if ($Oversized) { 60000 } else { 15000 }
            Assert-ForegroundExit $scan 2 'limited-save' $saveDeadline
            Assert-CoordinatorFixture (($scan.Output.Result -split '\r?\n') -ccontains "Save=Published Request=$id") (
                'The foreground Limited scan lost its Save confirmation.'
            )
        }
        $issued = $broker.GetCatalogResult($id)
        $evaluation = Assert-CatalogCapture $broker $issued $id $job
        $positions = if ($Oversized) { 256 * 40 } else { 2 }
        $linked = if ($Oversized) { 255 * 40 } else { 0 }
        $capture = $broker.GetCatalogCapture($job.Id,$roster.Revision,$id)
        Assert-CoordinatorFixture ($issued.Status -ceq 'Limited' -and $issued.PopulationCoverage -ceq 'Limited' -and
            $issued.Decisions.Count -eq $positions -and $issued.ActiveExceptions.Count -eq 1 -and
            [object]::ReferenceEquals($issued.ActiveExceptions[0].Finding, $issued.Decisions[$linked]) -and
            $(if ($Oversized) { $capture.Status -ceq 'CaptureLimitExceeded' } else { $null -eq $capture })) (
            'The issued answer, memory capture or separate Save outcome changed.'
        )

        if ($Oversized) {
            Assert-CoordinatorFixture ($broker.ReconcileReport($id) -ceq 'Published/OriginalBytes') 'Indexed report was not settled.'
            Assert-CoordinatorFixture ($capture.CollectionId -eq $issued.Evidence.CollectionId -and
                $capture.EvaluationId -eq $evaluation) 'The oversized capture lost its issued identity.'
            $selection = Assert-IndexedReportFile $store $partition $id -ReturnSelection
            Assert-CoordinatorClientExit (Start-CoordinatorClient $a IndexedStore $pathA $pathB $job.Id $id $partition)
            Assert-CoordinatorClientExit (Start-CoordinatorClient $b IndexedStore $pathB $pathA $job.Id $id $partition)
            Assert-SavedObjectClient $job $roster $id $issued $evaluation -Oversized

            # A busy reader could also return no bytes. Require a fresh lookup and no grant to read or disclose.
            $roster.DirectMembers = [string[]]@($a.Sid.Value)
            $slot = $broker.GetType().GetField('readingReport', [Reflection.BindingFlags]'NonPublic,Instance')
            foreach ($kind in 'RevokedReport','RevokedObject') {
                $watch = [Diagnostics.Stopwatch]::StartNew()
                while ($slot.GetValue($broker) -ne 0 -and $watch.ElapsedMilliseconds -lt 5000) {
                    [Threading.Thread]::Sleep(10)
                }
                Assert-CoordinatorFixture ($slot.GetValue($broker) -eq 0) 'A saved read retained the slot.'
                $before = $roster.Calls.Count
                Assert-CoordinatorClientExit (Start-CoordinatorClient $b $kind $pathB $pathA $job.Id $id $partition)
                $calls = @($roster.Calls.ToArray() | Select-Object -Skip $before)
                Assert-CoordinatorFixture (($calls -join '|') -ceq 'B.ReportLookup') 'Wrong revoked approval boundary.'
            }
            Assert-IndexedReportFile $store $partition $id
        }
        elseif ($Readme -and -not $Background) {
            $lines = @($scan.Output.Result -split '\r?\n' | Where-Object { $_ -and $_ -cnotlike 'Status=*' })
            $details = @($lines -clike 'Decision *')
            Assert-CoordinatorFixture ($lines[0] -ceq "Save=Published Request=$id" -and
                $lines[1] -ceq 'Coverage=Limited Evaluation=Limited' -and
                $lines -ccontains "Profile=synthetic Scope=approved Revision=$($roster.Revision) Collection=$($issued.Evidence.CollectionId)" -and
                $details.Count -eq 2 -and $details[0] -clike 'Decision Family=User Subject=u1 Check=account.expiry.flag *' -and
                $details[1] -clike 'Decision Family=User Subject=u2 *' -and $lines -ccontains 'Exception=fixture-waiver' -and
                $lines[-1] -ceq 'Settled' -and $scan.Output.Result -cnotmatch 'Subject=u3|private-owner|private-reason|S-1-|passwordNeverExpires' -and
                $broker.ReconcileReport($id) -ceq 'Published/OriginalBytes') 'Unexpected foreground README output or publication.'
            Assert-SavedObjectClient $job $roster $id $issued $evaluation
            # The in-memory format locates positions without the on-disk directory.
            $open = $broker.GetType().GetMethod('OpenReportSelection', [Reflection.BindingFlags]'Instance,NonPublic')
            $miss = $false
            try {
                $unexpected = $open.Invoke($broker, [object[]]@($job.Id, $id, $b.Sid.Value, 'User', 'U1'))
                $unexpected.Dispose()
            }
            catch { $miss = $_.Exception.GetBaseException() -is [IO.InvalidDataException] }
            Assert-CoordinatorFixture $miss 'Small report accepted a wrong-case subject.'
        }
        else {
            $roster.DirectMembers = [string[]]@($b.Sid.Value)
            if ($Readme) { $peer = Start-ReadmeSharedClient $b $pathB '-Profile synthetic -Report' $id }
            else { $peer = Start-ForegroundPilotClient $b $pathB "-Profile synthetic -Report $id" -SharedPhase 'limited-read' }
            $peer.Output = $peer.Process.StandardOutput.ReadToEndAsync()
            Assert-ForegroundExit $peer 0 'limited-read' 15000
            $rows = @($peer.Output.Result -split '\r?\n' | Where-Object { $_ })
            $decisions = @($rows -clike 'Decision *')
            $waivers = @($rows -clike 'Exception *')
            Assert-CoordinatorFixture ($peer.First.Result -clike "Catalog Version=1 Route=$($job.Id) Request=$id *" -and
                $peer.First.Result.Contains("Collection=$($issued.Evidence.CollectionId) ") -and
                $peer.First.Result.Contains("Evaluation=$evaluation ") -and
                $peer.First.Result.Contains('Status=Limited Coverage=Limited ') -and
                @($rows -clike 'Family Family=User *Reason=PopulationRosterMismatch *Expected=3 Observed=2 Matched=2 Missing=1 *').Count -eq 1 -and
                $decisions.Count -eq 2 -and $decisions[0] -clike 'Decision Index=1 Family=User Subject=u1 Check=account.expiry.flag *Outcome=Finding Reason=ConditionMet *Evidence=e1 *' -and
                $decisions[1] -clike 'Decision Index=2 Family=User Subject=u2 *Outcome=Unknown *' -and
                $decisions[1] -cnotlike '* Evidence=*' -and $waivers.Count -eq 1 -and
                $waivers[0] -clike 'Exception Index=1 Approval=fixture-waiver Expires=*OwnerDisclosure=Withheld ReasonDisclosure=Withheld' -and
                $rows[-1] -ceq "ReportTransfer=Complete Request=$id" -and
                ($peer.First.Result + $peer.Output.Result) -cnotmatch 'Subject=u3|private-owner|private-reason|S-1-|passwordNeverExpires') (
                'Protected retrieval changed the issued gap, exception or finding.'
            )
        }
        Assert-CoordinatorFixture (($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/') (
            'The Limited command sequence changed the approved provider work.'
        )
        if ($Oversized) {
            $clock = New-ReportClock $broker ([DateTimeOffset]::UtcNow)
            Test-IndexedContention $broker $roster $job $id $clock ([ref]$controlFile)
            $order = $job.Order.Count
            Assert-SavedObjectClient $job $roster $id $issued $evaluation -Oversized
            Assert-CoordinatorFixture ($job.Order.Count -eq $order -and $roster.Dispatches.Count -eq 2) (
                'A clean read following contention dispatched work.'
            )
        }
        Assert-SyntheticTrace ''
    }
    catch { $failure = $_; throw }
    finally {
        if ($null -ne $job.Pages.Release) { $job.Pages.Release.Set() }
        try {
            Close-ForegroundClients
            Wait-SharedCatalogDrain $broker
            $script:foregroundReceipts += @(Get-ForegroundReceiptNames $broker $job.Id $a.Sid.Value $roster.IntentA @($scan) -Shared)
            # An assertion can interrupt the control scan. Only the drained journal proves ownership.
            if ($controlFile) {
                $file = [IO.FileInfo]::new($controlFile)
                Assert-CoordinatorFixture ($file.Exists -and $file.Length -eq 36 -and
                    -not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Invalid control receipt marker.'
                $control = [guid]::ParseExact([IO.File]::ReadAllText($controlFile), 'D')
                $receipt = Get-IssuedReceiptName $broker $job.Id $b.Sid.Value $roster.IntentB $control
                Assert-CoordinatorFixture ($null -ne $receipt) 'Missing cancelled control receipt.'
                $script:foregroundReceipts += $receipt
            }
        }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('Limited report client cleanup or receipt unavailable.')
        }
        finally {
            try {
                $broker.Dispose()
                $script:pilotDrained = $true
                if ($null -ne $job.Pages.Entered) { $job.Pages.Entered.Dispose() }
                if ($null -ne $job.Pages.Release) { $job.Pages.Release.Dispose() }
                if ($null -ne $clock) {
                    foreach ($signal in $clock.Held,$clock.Release,$roster.Held,$roster.Release,$roster.Drained) {
                        if ($null -ne $signal) { $signal.Dispose() }
                    }
                }
            }
            catch {
                if ($null -eq $failure) { throw }
                [Console]::Error.WriteLine('Limited report listener did not settle.')
            }
        }
    }
    $expectedCount = if ($Oversized) { 3 } else { 1 }
    Assert-CoordinatorFixture ($foregroundReceipts.Count -eq $expectedCount -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq $expectedCount -and
        ([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) 'Unexpected registration or receipt.'
    [IO.File]::Delete($config)
    $prefix = 'report-' + $partition.ToString('N') + '-' + $id.ToString('N')
    $expected = @('scan.lease')
    foreach ($suffix in '.choice','.intent','.owned','.prepared','.catalog','.done','.settled') { $expected += $prefix + $suffix }
    if ($Oversized) {
        # Keep the original store and both settled receipts alongside the independent background request.
        $null = Get-IssuedFixturePair $id $control $Retained.Id
        Assert-CoordinatorFixture ((Get-IndexedReceiptDigest $Retained.Name) -ceq $Retained.Digest) (
            'Mixed contention changed a receipt from the earlier registration.'
        )
        $original = Get-PublicationFixtureIdentity $store ($prefix + '.catalog')
        $before = @{}
        foreach ($name in $foregroundReceipts) { $before[$name] = Get-IndexedReceiptDigest $name }
        $flags = [Reflection.BindingFlags]'NonPublic,Instance'
        $indexed = @{
            Until = $until
            From = $job.Proofs.Inputs.User.Grant.ValidFrom
            Through = $job.Proofs.Inputs.User.Grant.ValidUntil
            Sealed = $issued.Evidence.GetType().GetField('SealedAt', $flags).GetValue($issued.Evidence)
            Evaluated = $issued.GetType().GetField('EvaluatedAt', $flags).GetValue($issued)
        }
        $coldWitness = Assert-RestartedReport $root $custody $partition $job.Id $roster.Revision $id $capture -Indexed $indexed
        Assert-CoordinatorFixture ((Get-PublicationFixtureIdentity $store ($prefix + '.catalog')) -ceq $original -and
            (Assert-IndexedReportFile $store $partition $id -ReturnSelection) -ceq $selection) (
            'Cold selection replaced or changed the original indexed publication.'
        )
        foreach ($name in $foregroundReceipts) {
            Assert-CoordinatorFixture ((Get-IndexedReceiptDigest $name) -ceq $before[$name]) 'Cold selection changed a settled receipt.'
        }
    }
    Remove-PublicationFixtureStore $store $custody $root $expected
    if ($Background -and $null -ne $Retained) {
        # The listener and report store are gone. Keep only its real terminal receipt in this disposable journal.
        $Retained.Id = $id
        $Retained.Route = $job.Id
        $Retained.Partition = $partition
        $Retained.Name = $foregroundReceipts[0]
        $Retained.Digest = Get-IndexedReceiptDigest $Retained.Name
        return
    }
    if ($Oversized) {
        # This is fixture teardown after all listeners exit. Never infer ownership from a filename alone.
        $batch = Get-IssuedFixturePair $id $control $Retained.Id
        $owned = @($foregroundReceipts | Where-Object { $_ -cne $Retained.Name })
        Assert-CoordinatorFixture ($owned.Count -eq 2 -and $Retained.Name -cin $batch.Names -and
            @($owned | Where-Object { $_ -cnotin $batch.Names }).Count -eq 0 -and
            (Get-IndexedReceiptDigest $Retained.Name) -ceq $Retained.Digest) 'Unexpected mixed receipt ownership.'
        foreach ($file in $batch.Files) {
            if ($file.Name -cnotin $owned) { continue }
            Assert-CoordinatorFixture ((Get-IndexedReceiptDigest $file.Name) -ceq $before[$file.Name]) 'Receipt changed before cleanup.'
            [IO.File]::Delete($file.FullName)
        }
        $remaining = [IO.Directory]::GetFiles($storagePath, '*.receipt')
        Assert-CoordinatorFixture ($remaining.Length -eq 1 -and [IO.Path]::GetFileName($remaining[0]) -ceq $Retained.Name -and
            (Get-IndexedReceiptDigest $Retained.Name) -ceq $Retained.Digest) 'Mixed cleanup displaced the independent receipt.'
        $script:foregroundReceipts = @($Retained.Name)
    }
    Remove-CoordinatorFixtureStorage
    if ($Oversized) {
        Write-Host 'Indexed storage cleanup verified both settled receipts'
        $coldWitness
        'PASS packaged indexed report bounded the second reader during validation and row ACK while controls stayed responsive'
    }
}

function Get-BackgroundFileProof($Store, $Root, [string]$Name) {
    $identity = Get-PublicationFixtureIdentity $Store $Name
    $digest = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Join-Path $Root $Name) -Algorithm SHA256 -ErrorAction Stop).Hash
    "$identity/$digest"
}

function Assert-LostBackgroundSave($Broker, $Job, $Roster, $Store, $Root, $Prefix, $Original, $Attempt) {
    # Keep the previous cancellation control. Lose a separate Started reply, then refuse only
    # the release after the publication has its durable outcome. The scan can still settle.
    $before = $Roster.Calls.Count
    $reads = $Job.Order.Count
    $dispatches = $Roster.Dispatches.Count
    $Job.Pages.Entered.Reset()
    $Job.Pages.Release.Reset()
    $Job.Pages.HoldAt = $Job.Pages.Calls.Count + 1
    $now = [DateTimeOffset]::UtcNow
    foreach ($proof in $Job.Proofs.Inputs.Values) {
        $proof.Grant.ValidFrom = $now.AddMinutes(-1)
        $proof.Grant.ValidUntil = $now.AddMinutes(5)
    }
    $Roster.Mode = 'RemoveAtSaveRelease'
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $send = $Broker.GetType().GetField('sendStarted', $flags)
    $ordinary = $send.GetValue($Broker)
    $fault = [InterruptedStartReply]::new()
    $send.SetValue($Broker, $fault.Callback)
    try {
        $Attempt.Client = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Background -Save' -SharedPhase 'lost published reply'
        $launch = $Attempt.Client
        $launch.Output = $launch.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $launch 1 'lost published reply' 15000
        Wait-ForegroundAttachments $Broker 0 0
    }
    finally { $send.SetValue($Broker, $ordinary) }
    $request = [guid]::ParseExact($launch.First.Result.Substring(11), 'D')
    Assert-CoordinatorFixture ($request -notin [guid]::Empty,$Original.RequestId -and
        $launch.First.Result -ceq "RecoveryId=$request" -and $launch.Output.Result.Length -eq 0 -and
        $launch.Error.Result -cmatch '^Background start unresolved\. Original recovery status: (Preparing|Collecting)\. Do not resubmit\.\r?\n\z' -and
        $fault.Calls -eq 1 -and $fault.Request -ceq $request.ToString('D') -and $Job.Pages.Entered.Wait(5000) -and
        -not $Broker.GetCatalogProgress($request).Settled -and $null -eq $Broker.GetCatalogResult($request)) (
        'The lost reply claimed launch, Save or settlement before the held page returned.'
    )
    $Job.Pages.Release.Set()
    Wait-SharedCatalogDrain $Broker
    $status = $Broker.GetCatalogProgress($request)
    $issued = $Broker.GetCatalogResult($request)
    $evaluation = Assert-CatalogCapture $Broker $issued $request $Job
    Assert-SharedIssuePair $issued
    $saved = $Broker.GetCatalogCapture($Job.Id, $Roster.Revision, $request)
    Assert-CoordinatorFixture ($status.Phase -ceq 'Completed' -and $status.Settled -and $status.Admissions -eq 1 -and
        $status.CleanupState -ceq 'Complete' -and $status.ResultAvailable -and -not $status.CancellationRequested -and
        $status.CatalogPopulationAttempts -eq 2 -and $status.CatalogPageAttempts -eq 2 -and $status.DirectoryReadAttempts -eq 0 -and
        $saved.RequestId -eq $request -and $saved.Status -ceq 'Captured' -and $saved.EvaluationId -eq $evaluation -and
        $saved.CollectionId -eq $issued.Evidence.CollectionId -and $saved.CollectionId -ne $Original.CollectionId -and
        $saved.EvaluationId -ne $Original.EvaluationId -and $saved.OperationId -notin [guid]::Empty,$Original.OperationId,$request) (
        'The detached scan lost its original result, operation or cleanup state.'
    )
    $Attempt.Capture = $saved
    $key = $Prefix + $request.ToString('N')
    $old = $Prefix + $Original.RequestId.ToString('N')
    $claim = 'catalog-publication.active'
    $ticket = $key + '.settled'
    $pending = Get-BackgroundFileProof $Store $Root $claim
    $bound = @{}
    foreach ($part in '.choice','.intent','.owned','.prepared','.catalog','.done') {
        foreach ($name in ($key + $part),($old + $part)) { $bound[$name] = Get-BackgroundFileProof $Store $Root $name }
    }
    $bound[$old + '.settled'] = Get-BackgroundFileProof $Store $Root ($old + '.settled')
    $receipts = @{}
    foreach ($id in $Original.RequestId,$request) {
        $receipt = Get-IssuedReceiptName $Broker $Job.Id $a.Sid.Value $Roster.IntentA $id
        $receipts[$receipt] = Get-IndexedReceiptDigest $receipt
    }
    $slot = $Broker.GetType().GetField('readingReport', $flags)
    $start = $Roster.Calls.Count
    $peer = Start-CoordinatorClient $b BackgroundReceipt $pathB $pathA $Job.Id $request ([guid]::NewGuid())
    Wait-ControlSignal $peer checked 60000
    Wait-ReportIdle $Broker $slot
    $calls = @($Roster.Calls.ToArray() | Select-Object -Skip $start)
    Assert-CoordinatorFixture (($calls -join '|') -ceq
        'B.Lookup|B.Status|B.Disclose|B.Summary|B.Disclose|B.ReportLookup|B.ReportRead|B.ReportRead') (
        'The peer did not distinguish a settled scan from its unconfirmed publication.'
    )
    $Roster.DirectMembers = [string[]]@($a.Sid.Value)
    foreach ($pass in 1,2) {
        Assert-CoordinatorFixture ($Broker.ReconcileReport($Original.RequestId) -ceq 'Published/OriginalBytes' -and
            (Get-BackgroundFileProof $Store $Root $claim) -ceq $pending -and
            -not [IO.File]::Exists((Join-Path $Root $ticket))) 'Older recovery released or settled the newer Save.'
    }
    Assert-CoordinatorFixture ($Broker.ReconcileReport($request) -ceq 'Published/OriginalBytes' -and
        -not [IO.File]::Exists((Join-Path $Root $claim))) 'Exact recovery failed to release the matching Save.'
    $bound[$ticket] = Get-BackgroundFileProof $Store $Root $ticket
    Assert-CoordinatorFixture ($Broker.ReconcileReport($request) -ceq 'Published/OriginalBytes') 'Repeated recovery lost the publication.'
    foreach ($stage in 'revoked','missing') {
        $start = $Roster.Calls.Count
        Send-ControlSignal $peer $stage
        Wait-ControlSignal $peer ('done' + $stage)
        Wait-ReportIdle $Broker $slot
        $calls = @($Roster.Calls.ToArray() | Select-Object -Skip $start)
        Assert-CoordinatorFixture (($calls -join '|') -ceq 'B.Lookup|B.Summary|B.ReportLookup') 'Revoked lookup reached disclosure.'
    }
    Assert-CoordinatorClientExit $peer
    foreach ($name in $bound.Keys) {
        Assert-CoordinatorFixture ((Get-BackgroundFileProof $Store $Root $name) -ceq $bound[$name]) 'Recovery replaced a report or receipt.'
    }
    $calls = @($Roster.Calls.ToArray() | Select-Object -Skip $before)
    foreach ($step in 'Lookup','Status','Admit','SavePublish','SaveCommit','SaveSettle','SaveRelease') {
        Assert-CoordinatorFixture (@($calls -ceq "A.$step").Count -eq 1) "Unexpected detached $step count."
    }
    foreach ($receipt in $receipts.Keys) {
        Assert-CoordinatorFixture ((Get-IndexedReceiptDigest $receipt) -ceq $receipts[$receipt]) 'Recovery changed a terminal receipt.'
    }
    Assert-CoordinatorFixture ($receipts.Count -eq 2 -and @($calls -ceq 'A.Background').Count -eq 2 -and
        (($Job.Order.ToArray() | Select-Object -Skip $reads) -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/' -and
        (($Roster.Dispatches.ToArray() | Select-Object -Skip $dispatches) -join '|') -ceq 'A.Dispatch' -and
        $calls -cnotcontains 'Unexpected' -and $calls -cnotcontains 'A.Cancel' -and -not $Job.Pages.TimedOut -and
        -not $Job.Pages.WrongThread -and -not $Job.Proofs.WrongThread -and
        [object]::ReferenceEquals($issued, $Broker.GetCatalogResult($request))) 'Recovery replayed work or changed the terminal receipt.'
}

function Test-SharedBackground {
    $root = Join-Path $FixtureRoot 'background'
    New-CoordinatorDirectory $root @() $null
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $custody = [ADAnalyzer.Assessment.ScanCoordinator]::InspectReportStore($store)
    $partition = [guid]::NewGuid()
    $prefix = 'report-' + $partition.ToString('N') + '-'
    $sample = New-SharedDetailCase
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $route = $job.Id = [guid]::NewGuid()
    $roster = New-OperatorRoster $job $job
    $revision = $roster.Revision
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Approval = New-IndependentApproval $ownerSid.Value $route $revision 'Approved'
    $approved = New-SharedDetailCase
    $approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $route, $revision,
        $roster.ReaderSid, $approved.Definition, $job.Pages.Callback, $job.Proofs.Callback, $approved.Bindings)
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $options = '-Profile synthetic -Background -Save'
    $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    # Each held page spans one additional cold shell. No permission or pipe deadline changes.
    $job.Pages.HoldSeconds += 60 + 10 + 10 + 2 + 2 + 5
    $job.Pages.HoldAt = 1
    $roster.Held = [Threading.ManualResetEventSlim]::new()
    $roster.Release = [Threading.ManualResetEventSlim]::new()
    $roster.Drained = [Threading.CountdownEvent]::new(1)
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($revision, $roster.Callback)
    $script:pilotDrained = $false
    $scan = $lost = $refused = $failure = $null
    $attempt = @{ Client = $null; Capture = $null }
    $closedId = $staleId = [guid]::Empty
    try {
        $plan = $broker.RegisterSharedCatalog($route, [string[]]@($a.Sid.Value, $b.Sid.Value), $roster.ReaderSid,
            $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $broker.GetApprovedIntent($route)
        $roster.IntentB = $roster.IntentA
        $broker.EnableCatalogCapture($route, 64KB)
        $broker.EnableReportStore($store, $custody, $partition, $approval, 1MB, 1MB)
        $binding = $broker.EnableSharedForeground($route)
        $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($binding, 0, $binding.Length) }
        finally { $stream.Dispose() }
        $broker.StartListening()

        $invalid = Start-ForegroundPilotClient $a $pathA '-Shared -Profile synthetic -Background'
        Assert-ForegroundExit $invalid 1 'background without Save' 60000 ('Background requires -Shared and -Save.' + [Environment]::NewLine)
        Assert-CoordinatorFixture ($invalid.Output.Result.Length -eq 0 -and $roster.Calls.Count -eq 0) (
            'Missing Save reached the broker or emitted an offer.'
        )
        $roster.Mode = 'RemoveAtBackground'
        $denied = Start-ForegroundPilotClient $a $pathA $options -SharedPhase 'denied background'
        $denied.Output = $denied.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $denied 1 'denied background' 10000 ('Profile or approval unavailable. Check the selection and run again.' + [Environment]::NewLine)
        Wait-ForegroundAttachments $broker 0 0
        Assert-CoordinatorFixture ($null -eq $denied.First.Result -and $denied.Output.Result.Length -eq 0 -and
            ($roster.Calls.ToArray() -join '|') -ceq 'A.Offer|A.SaveOffer|A.Offer|A.Background' -and
            -not [IO.File]::Exists($issuedActive) -and [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0 -and
            [IO.Directory]::GetFiles($root, '*.choice').Length -eq 0) 'An unauthorized launch left a request or a Save choice.'

        # A stale confirmation must not detach. A fresh challenge must still require current approval.
        $roster.Mode = 'Allow'
        $stale = Start-CoordinatorClient $a BackgroundStale $pathA $pathB $route $revision ([guid]::NewGuid())
        Wait-ControlSignal $stale refused 60000
        Assert-CoordinatorClientExit $stale
        $staleId = [guid]::ParseExact([IO.File]::ReadAllText($stale.PhaseFile + '.refused'), 'D')
        Wait-ForegroundAttachments $broker 0 0
        Wait-SharedCatalogDrain $broker
        Assert-CoordinatorFixture ($broker.GetCatalogProgress($staleId).Phase -ceq 'Failed' -and
            $broker.ReconcileReport($staleId) -ceq 'Withheld/Unverified') 'A Ready challenge authorized a detached launch.'

        # This approved client received the fresh Detach challenge, then closed without answering.
        $beforeClose = $roster.Calls.Count
        $closed = Start-CoordinatorClient $a BackgroundLoss $pathA $pathB $route $revision ([guid]::NewGuid())
        Wait-ControlSignal $closed closed 60000
        Assert-CoordinatorClientExit $closed
        $closedId = [guid]::ParseExact([IO.File]::ReadAllText($closed.PhaseFile + '.closed'), 'D')
        Wait-ForegroundAttachments $broker 0 0
        Wait-SharedCatalogDrain $broker
        $closedView = $broker.GetCatalogProgress($closedId)
        $closeCalls = @($roster.Calls.ToArray() | Select-Object -Skip $beforeClose)
        Assert-CoordinatorFixture ($closedId -notin [guid]::Empty,$staleId -and
            $closedView.Phase -ceq 'Failed' -and $closedView.Settled -and $closedView.CleanupState -ceq 'Complete' -and
            $closedView.Admissions -eq 1 -and $closedView.CatalogPopulationAttempts -eq 0 -and
            $closedView.CatalogPageAttempts -eq 0 -and $closedView.DirectoryReadAttempts -eq 0 -and
            -not $closedView.ResultAvailable -and $null -eq $broker.GetCatalogResult($closedId) -and
            $broker.ReconcileReport($closedId) -ceq 'Withheld/Unverified' -and
            @($closeCalls -ceq 'A.Background').Count -eq 1 -and @($closeCalls -ceq 'A.Admit').Count -eq 1 -and
            $job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) (
            'A closed approval pipe dispatched or retained the reserved background request.'
        )

        $roster.Mode = 'RevokeDetachA'
        $refused = Start-ForegroundPilotClient $a $pathA $options -SharedPhase 'withdrawn detach grant'
        $refused.Output = $refused.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $refused 1 'withdrawn detach grant' 15000
        Wait-ForegroundAttachments $broker 0 0
        Wait-SharedCatalogDrain $broker
        $refusedId = [guid]::ParseExact($refused.First.Result.Substring(11), 'D')
        Assert-CoordinatorFixture ($refused.First.Result -ceq ('RecoveryId=' + $refusedId.ToString('D')) -and
            $refused.Output.Result.Length -eq 0 -and $refused.Error.Result.TrimEnd() -cmatch
            '^Background start unresolved\. Original recovery status: [A-Za-z]+\. Do not resubmit\.$' -and
            $roster.Disclosures -eq 2 -and @($roster.Calls.ToArray() -ceq 'A.Lookup').Count -eq 1 -and
            $broker.GetCatalogProgress($refusedId).Phase -ceq 'Failed' -and
            $broker.ReconcileReport($refusedId) -ceq 'Withheld/Unverified' -and
            $job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) 'A revoked detach grant started or retried work.'

        $roster.Mode = 'Allow'
        $slotClient = Start-CoordinatorClient $b BackgroundSlot $pathB $pathA $route ([guid]::NewGuid()) $revision
        Wait-ControlSignal $slotClient ready 60000
        $now = [DateTimeOffset]::UtcNow
        foreach ($proof in $job.Proofs.Inputs.Values) {
            $proof.Grant.ValidFrom = $now.AddMinutes(-1)
            $proof.Grant.ValidUntil = $now.AddMinutes(5)
        }
        $scan = Start-ForegroundPilotClient $a $pathA $options -SharedPhase 'detach through cmd' -FromCmd
        $id = Read-SharedStart $scan 'detach through cmd'
        Assert-ForegroundExit $scan 0 'detach through cmd' 10000
        Wait-ForegroundAttachments $broker 0 0
        $key = $prefix + $id.ToString('N')
        $done = Join-Path $root ($key + '.done')
        Assert-CoordinatorFixture ($scan.Output.Result.Length -eq 0 -and $job.Pages.Entered.Wait(5000) -and
            [IO.File]::Exists((Join-Path $root ($key + '.choice'))) -and -not [IO.File]::Exists($done) -and
            -not $broker.GetCatalogProgress($id).Settled -and $null -eq $broker.GetCatalogResult($id)) (
            'A detached launcher waited for the report or claimed completion before the first page.'
        )
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        [IO.File]::WriteAllText($slotClient.PhaseFile + '.active', $id.ToString('D'))
        Assert-DetachedSlot $broker $slotClient 'page'
        $busy = Start-ForegroundPilotClient $b $pathB ($options + ' -WaitSeconds 0') -SharedPhase 'background busy'
        $busy.Output = $busy.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $busy 4 'background busy' 10000
        Wait-ForegroundAttachments $broker 0 0
        Assert-CoordinatorFixture ($busy.First.Result -ceq 'Busy' -and $busy.Output.Result.Length -eq 0 -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/' -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'A competing zero wait obtained an ID, started or displaced the held scan.'
        )
        $issued = Assert-SharedSaveCharge $broker $job $scan $id $done -Background -SlotClient $slotClient
        Send-ControlSignal $slotClient settle
        Assert-CoordinatorClientExit $slotClient
        Assert-CoordinatorFixture (@($roster.Calls.ToArray() -ceq 'B.Cancel').Count -eq 1 -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch') 'A peer control was missing or started another scan.'
        $evaluation = Assert-CatalogCapture $broker $issued $id $job
        $capture = $broker.GetCatalogCapture($route, $revision, $id)
        $expected = Get-ExpectedReportRows $capture
        $status = $broker.GetCatalogProgress($id)
        Assert-CoordinatorFixture ($status.Phase -ceq 'Completed' -and $status.Settled -and
            $status.CleanupState -ceq 'Complete' -and $status.Admissions -eq 1 -and
            [object]::ReferenceEquals($issued.Plan, $plan) -and $capture.EvaluationId -eq $evaluation -and
            $capture.CollectionId -eq $issued.Evidence.CollectionId -and $capture.RequestId -eq $id -and
            $broker.ReconcileReport($id) -ceq 'Published/OriginalBytes' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/') (
            'The broker lost or repeated work after the accepted launcher exited.'
        )

        # The worker cannot enter its first provider before the authenticated detach echo
        # and its last disclosure grant. Interrupt only the subsequent Started write.
        $job.Pages.Entered.Reset()
        $job.Pages.Release.Reset()
        $job.Pages.HoldAt = $job.Pages.Calls.Count + 1
        $now = [DateTimeOffset]::UtcNow
        foreach ($proof in $job.Proofs.Inputs.Values) {
            $proof.Grant.ValidFrom = $now.AddMinutes(-1)
            $proof.Grant.ValidUntil = $now.AddMinutes(5)
        }
        $roster.Disclosures = 0
        $roster.Mode = 'HoldDetachA'
        $before = $roster.Calls.Count
        $send = $broker.GetType().GetField('sendStarted', [Reflection.BindingFlags]'NonPublic,Instance')
        $ordinary = $send.GetValue($broker)
        $fault = [InterruptedStartReply]::new()
        $send.SetValue($broker, $fault.Callback)
        try {
            $lost = Start-ForegroundPilotClient $a $pathA $options -SharedPhase 'lost detached reply'
            $lost.Output = $lost.Process.StandardOutput.ReadToEndAsync()
            $lostId = [guid]::ParseExact($lost.First.Result.Substring(11), 'D')
            $choice = Join-Path $root ($prefix + $lostId.ToString('N') + '.choice')
            Assert-CoordinatorFixture ($lost.First.Result -ceq ('RecoveryId=' + $lostId.ToString('D')) -and
                $roster.Held.Wait(5000) -and $roster.Disclosures -eq 2 -and -not $lost.Process.HasExited -and
                [IO.File]::Exists($choice) -and $fault.Calls -eq 0 -and $job.Order.Count -eq 4 -and
                $roster.Dispatches.Count -eq 1) 'The last detach grant was not held after selection and before dispatch.'
            $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
            $roster.Release.Set()
            Assert-ForegroundExit $lost 1 'lost detached reply' 15000
            Wait-ForegroundAttachments $broker 0 0
        }
        finally {
            $roster.Release.Set()
            $send.SetValue($broker, $ordinary)
        }
        # The disconnected client may query before the first provider enters. The page
        # remains held, so only Preparing or Collecting can describe this specific request.
        $recent = @($roster.Calls.ToArray() | Select-Object -Skip $before)
        Assert-CoordinatorFixture ($roster.Drained.Wait(5000) -and -not $roster.TimedOut -and
            $fault.Calls -eq 1 -and $fault.Request -ceq $lostId.ToString('D') -and
            $lost.Output.Result.Length -eq 0 -and $lost.Error.Result -cmatch
            '^Background start unresolved\. Original recovery status: (Preparing|Collecting)\. Do not resubmit\.\r?\n\z' -and
            @($recent -ceq 'A.Lookup').Count -eq 1 -and @($recent -ceq 'A.Status').Count -eq 1 -and
            @($recent -ceq 'A.Admit').Count -eq 1 -and $job.Pages.Entered.Wait(5000) -and
            $broker.GetCatalogProgress($lostId).Phase -ceq 'Collecting' -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'The lost acknowledgement did not recover the accepted ID exactly once with the original charge.'
        )
        $roster.Mode = 'RemoveA'
        $peer = Start-CoordinatorClient $b ForegroundPeer $pathB $pathA $route $lostId ([guid]::NewGuid())
        Wait-ControlSignal $peer cancelled 45000
        $page = $job.Pages.Calls.ToArray()[-1]
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (-not $page.CancellationToken.IsCancellationRequested) {
            Assert-CoordinatorFixture ($timer.ElapsedMilliseconds -lt 5000) 'Peer cancellation missed the detached read.'
            Start-Sleep -Milliseconds 20
        }
        $view = $broker.GetCatalogProgress($lostId)
        Assert-CoordinatorFixture ($view.Admissions -eq 1 -and $view.CancellationRequested -and
            -not $view.Settled -and -not $view.ResultAvailable -and $view.CatalogPopulationAttempts -eq 2 -and
            $view.CatalogPageAttempts -eq 1 -and -not $job.Pages.Release.IsSet -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Losing a reply or cancelling the detached scan released its charge before settlement.'
        )
        # Restore the starter's permission to record the withheld outcome before settlement.
        $roster.Mode = 'Allow'
        $job.Pages.Release.Set()
        Send-ControlSignal $peer settle
        Assert-CoordinatorClientExit $peer
        Wait-SharedCatalogDrain $broker
        Assert-CoordinatorFixture ($broker.GetCatalogProgress($lostId).Phase -ceq 'Cancelled' -and
            $null -eq $broker.GetCatalogResult($lostId) -and $broker.ReconcileReport($lostId) -ceq 'Withheld/Unverified') (
            'Cancellation before issuance published a report or lost its own outcome.'
        )
        $roster.Mode = 'RemoveA'
        $reader = Start-ForegroundPilotClient $b $pathB "-Profile synthetic -Report $id" -SharedPhase 'detached report'
        $reader.Output = $reader.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $reader 0 'detached report' 15000
        $calls = $roster.Calls.ToArray()
        Assert-CoordinatorFixture (($reader.First.Result + [Environment]::NewLine + $reader.Output.Result) -ceq $expected.Full -and
            $broker.ReconcileReport($id) -ceq 'Published/OriginalBytes' -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|A.Dispatch' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/|proof/User|proof/Computer|page/User/' -and
            $calls -cnotcontains 'Unexpected' -and @($calls -ceq 'A.Lookup').Count -eq 2 -and
            @($calls -ceq 'A.SavePublish').Count -eq 1 -and @($calls -ceq 'A.SaveReserve').Count -eq 2 -and
            $calls -cnotcontains 'A.Cancel' -and @($calls -ceq 'B.Cancel').Count -eq 2 -and
            $calls -ccontains 'B.Status' -and $calls -ccontains 'B.ReportRead' -and
            -not $job.Pages.TimedOut -and -not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread) (
            'An operator lost the exact saved report, replayed the request or made an extra read.'
        )
        Assert-LostBackgroundSave $broker $job $roster $store $root $prefix $capture $attempt
        Assert-SyntheticTrace ''
    }
    catch { $failure = $_; throw }
    finally {
        $roster.Release.Set()
        $job.Pages.Release.Set()
        $problems = [Collections.Generic.List[string]]::new()
        try { Close-ForegroundClients }
        catch { $problems.Add('client tree') }
        try { Wait-SharedCatalogDrain $broker }
        catch { $problems.Add('reservation') }
        if ($foregroundClients.Count -eq 0 -and -not [IO.File]::Exists($issuedActive)) {
            try {
                if ($staleId -ne [guid]::Empty) {
                    $script:foregroundReceipts += @(Get-IssuedReceiptName $broker $route $a.Sid.Value $roster.IntentA $staleId)
                }
                if ($closedId -ne [guid]::Empty) {
                    $script:foregroundReceipts += @(Get-IssuedReceiptName $broker $route $a.Sid.Value $roster.IntentA $closedId)
                }
                $script:foregroundReceipts += @(Get-ForegroundReceiptNames $broker $route $a.Sid.Value $roster.IntentA @($refused,$scan,$lost,$attempt.Client) -Shared)
            }
            catch { $problems.Add('receipt binding') }
        }
        try {
            $broker.Dispose()
            $script:pilotDrained = $true
            $job.Pages.Entered.Dispose()
            $job.Pages.Release.Dispose()
            $roster.Held.Dispose()
            $roster.Release.Dispose()
            $roster.Drained.Dispose()
        }
        catch { $problems.Add('broker settlement') }
        if ($problems.Count -ne 0) {
            $message = 'Background cleanup failed for ' + ($problems -join ', ') + '.'
            if ($null -eq $failure) { throw $message }
            [Console]::Error.WriteLine($message)
        }
    }
    Assert-CoordinatorFixture ($foregroundReceipts.Count -eq 6 -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq 6 -and
        ([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) (
        'Unexpected background registration or receipt.'
    )
    [IO.File]::Delete($config)
    $recovered = $attempt.Capture.RequestId
    $null = Get-IssuedFixturePair $staleId $closedId $refusedId $id $lostId $recovered
    $digests = @{}
    foreach ($name in $foregroundReceipts) { $digests[$name] = Get-IndexedReceiptDigest $name }
    $files = @('scan.lease')
    foreach ($suffix in '.choice','.intent','.owned','.prepared','.catalog','.done','.settled') {
        $files += $key + $suffix
        $files += $prefix + $recovered.ToString('N') + $suffix
    }
    foreach ($item in $staleId,$closedId,$refusedId,$lostId) {
        $files += $prefix + $item.ToString('N') + '.choice'
        $files += $prefix + $item.ToString('N') + '.failed'
    }
    # The first broker has been disposed and the parent still owns the exact reports and receipts.
    $prior = @{}
    foreach ($entry in Get-PublicationFixtureFiles $root $files) {
        $prior[$entry.Name] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($entry.FullName))
    }
    Assert-RestartedReport $root $custody $partition $route $revision $id $capture
    Assert-RestartedReport $root $custody $partition $route $revision $recovered $attempt.Capture -CheckPositions
    foreach ($entry in Get-PublicationFixtureFiles $root $files) {
        Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($entry.FullName)) -ceq
            $prior[$entry.Name]) 'The fresh broker changed background publication evidence.'
    }
    $null = Get-IssuedFixturePair $staleId $closedId $refusedId $id $lostId $recovered
    foreach ($name in $foregroundReceipts) {
        Assert-CoordinatorFixture ((Get-IndexedReceiptDigest $name) -ceq $digests[$name]) 'Restart changed a background journal receipt.'
    }
    Remove-PublicationFixtureStore $store $custody $root $files
    Remove-CoordinatorFixtureStorage
}

function Test-SharedLateConflict {
    $sample = New-SharedDetailCase
    # Identical first page. Only the continuation can contradict u2's apparent nonfinding.
    $page = $sample.Data['User/']
    $page.Reply = 'ContinueFrom'
    $page.Next = 'later'
    $repeat = $page.Rows[1].Clone()
    $repeat.EvidenceId = 'disputed'
    $repeat.Facts = @{ enabled = $true; passwordNeverExpires = $true }
    $duplicate = @{ Reply = 'CompleteFrom'; Source = $page.Source; Rows = [hashtable[]]@($repeat) }
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = [guid]::NewGuid()
    $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $job.Pages.HoldAfterCapture = $true
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $roster.Approval = New-IndependentApproval $ownerSid.Value $job.Id $roster.Revision 'Approved'
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $script:pilotDrained = $false
    $failure = $null
    $clients = @()
    $ids = [Collections.Generic.List[guid]]::new()
    $prefix = 'proof/User|proof/Computer|page/User/|page/User/later'
    try {
        $plan = $broker.RegisterSharedCatalog($job.Id, [string[]]@($a.Sid.Value, $b.Sid.Value), $roster.ReaderSid,
            $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        $roster.IntentA = $broker.GetApprovedIntent($job.Id)
        $roster.IntentB = $roster.IntentA
        $binding = $broker.EnableSharedForeground($job.Id)
        $stream = [IO.File]::Open($config, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $stream.Write($binding, 0, $binding.Length) }
        finally { $stream.Dispose() }
        $broker.StartListening()
        foreach ($phase in 'cancel missing','issue missing','cancel duplicate','issue duplicate') {
            $cancel = $phase.StartsWith('cancel', [StringComparison]::Ordinal)
            $missing = $phase.EndsWith('missing', [StringComparison]::Ordinal)
            $job.Pages.Inputs['User/later'] = if ($missing) { @{ Reply = 'Missing' } } else { $duplicate }
            $asOf = [DateTimeOffset]::UtcNow
            foreach ($proof in $job.Proofs.Inputs.Values) {
                $proof.Grant.ValidFrom = $asOf.AddMinutes(-1)
                $proof.Grant.ValidUntil = $asOf.AddMinutes(5)
            }
            $job.Pages.Entered.Reset()
            $job.Pages.Release.Reset()
            $job.Pages.HoldAt = $job.Pages.Calls.Count + 2
            $job.Pages.LastHeldReply = $null
            # The final arm includes the cold startup of a second Windows identity.
            $job.Pages.HoldSeconds = if ($phase -ceq 'issue duplicate') { 105 } else { 45 }
            $offset = $job.Order.Count
            $client = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Detail -FailOn Review' -SharedPhase $phase -Interrupt:$cancel
            $clients += $client
            $id = Read-SharedStart $client $phase -WatchProgress
            Assert-CoordinatorFixture (-not $ids.Contains($id)) 'The foreground client reused a request ID.'
            $ids.Add($id)
            Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000) -and
                (($job.Order.ToArray() | Select-Object -Skip $offset) -join '|') -ceq $prefix) 'Missing held continuation.'
            Wait-SharedProgress $client Collecting
            $read = $job.Pages.Calls.ToArray()[-1]
            $view = $broker.GetCatalogProgress($id)
            Assert-CoordinatorFixture ($view.Phase -ceq 'Collecting' -and -not $job.Pages.Release.IsSet -and
                $view.CatalogPageAttempts -eq 2 -and $view.CatalogPopulationAttempts -eq 2 -and
                -not $view.ResultAvailable -and $null -eq $broker.GetCatalogResult($id)) (
                'An unresolved first page issued a decision.'
            )
            $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
            if ($cancel) {
                Send-ForegroundInterrupt $client
                Wait-SharedProgress $client Cancelling
                $watch = [Diagnostics.Stopwatch]::StartNew()
                while (-not $read.CancellationToken.IsCancellationRequested) {
                    Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) 'Cancellation missed the held page.'
                    Start-Sleep -Milliseconds 10
                }
                $view = $broker.GetCatalogProgress($id)
                Assert-CoordinatorFixture ($view.CancellationRequested -and -not $view.Settled -and
                    -not $view.ResultAvailable -and -not $client.Process.HasExited -and
                    [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                    'Cancellation released the slot or exposed a provisional answer.'
                )
            }
            $client.Output = $client.Process.StandardOutput.ReadToEndAsync()
            if ($phase -ceq 'issue duplicate') {
                # Hold durable settlement, not evaluation. A peer must not withdraw a result already issued.
                $peer = Start-CoordinatorClient $b ConflictPeer $pathB $pathA $job.Id $id ($ids[2])
                Wait-ControlSignal $peer ready 60000
                $flags = [Reflection.BindingFlags]'NonPublic,Instance'
                $journal = $broker.GetType().GetField('journal', $flags).GetValue($broker)
                $directory = $journal.GetType().GetField('directory', $flags).GetValue($journal)
                $storage = $directory.GetType().GetField('gate', $flags).GetValue($directory)
                $held = @{
                    Ready = [Threading.ManualResetEventSlim]::new()
                    Resume = [Threading.ManualResetEventSlim]::new()
                    Delay = $null
                }
                $journalFailure = $null
                try {
                    $held.Delay = [ScanCoordinatorFixtureState]::HoldJournal($storage, $held.Ready, $held.Resume)
                    Assert-CoordinatorFixture ($held.Ready.Wait(6000)) 'The terminal write barrier did not arm.'
                    $job.Pages.Release.Set()
                    Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForSettlementOwner($broker, $id)) (
                        'The conflict did not reach settlement.'
                    )
                    $issued = $broker.GetCatalogResult($id)
                    Assert-CoordinatorFixture ($null -ne $issued) 'The completed evaluation had no issued result.'
                    Send-ControlSignal $peer issued
                    Wait-ControlSignal $peer checked 4500
                    Assert-CoordinatorFixture (-not $held.Delay.IsCompleted -and -not $client.Process.HasExited -and
                        [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                        'A late cancellation released the terminal charge.'
                    )
                }
                catch { $journalFailure = $_; throw }
                finally {
                    try { Close-HistoryBarrier $held }
                    catch {
                        if ($null -eq $journalFailure) { throw }
                        [Console]::Error.WriteLine('The terminal barrier did not drain after failure.')
                    }
                }
                Send-ControlSignal $peer settle
                Assert-CoordinatorClientExit $peer
            }
            else { $job.Pages.Release.Set() }
            $exitCode = if ($cancel) { 5 } else { 2 }
            Assert-ForegroundExit $client $exitCode $phase 10000
            Wait-SharedCatalogDrain $broker
            $view = $broker.GetCatalogProgress($id)
            $result = $broker.GetCatalogResult($id)
            $returned = if ($missing) { 'Missing' } else { 'CompleteFrom' }
            Assert-CoordinatorFixture ($job.Pages.LastHeldReply -ceq $returned) 'The held continuation did not return its configured reply.'
            $trace = ($job.Order.ToArray() | Select-Object -Skip $offset) -join '|'
            Assert-CoordinatorFixture ($view.Settled -and $view.CleanupState -ceq 'Complete' -and
                $view.Admissions -eq 1 -and $view.DirectoryReadAttempts -eq 0 -and
                -not [IO.File]::Exists($issuedActive) -and -not $job.Pages.TimedOut -and
                -not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread) 'Worker did not settle independently.'
            if ($cancel) {
                $expected = @(
                    'Unassessed=User ActiveChecks=1'
                    'Unassessed=Computer ActiveChecks=0'
                    'Cancelled. No decisions issued. All selected families remain unassessed.'
                )
                $receipt = ($expected -join [Environment]::NewLine) + [Environment]::NewLine
                Assert-CoordinatorFixture ($view.Phase -ceq 'Cancelled' -and $null -eq $result -and
                    -not $view.ResultAvailable -and ($client.Output.Result -ceq $receipt -or
                    $client.Output.Result -ceq ('Status=Settling' + [Environment]::NewLine + $receipt)) -and
                    $trace -ceq $prefix) 'The cancelled prefix escaped or work continued.'
                continue
            }
            $lines = @($client.Output.Result -split '\r?\n' | Where-Object { $_ -and $_ -cnotlike 'Status=*' })
            $context = 'Profile=synthetic Scope=approved Revision={0} Collection={1}' -f $roster.Revision, $result.Evidence.CollectionId
            $decision = 'Decision Family=User Subject=u2 Check=account.expiry.flag Rule=account.expiry.flag'
            $subject = $result.Decisions[1]
            $coverage = $result.Evidence.Population['User']
            Assert-CoordinatorFixture ($view.Phase -ceq 'Completed' -and $view.ResultAvailable -and
                -not $view.CancellationRequested -and $trace -ceq ($prefix + '|page/Computer/') -and
                [object]::ReferenceEquals($result.Plan, $plan) -and $result.Decisions.Count -eq 2 -and
                $result.Decisions[0].SubjectId -ceq 'u1' -and $result.Decisions[0].Outcome -ceq 'Finding' -and
                $result.Decisions[0].EvidenceId -ceq 'e1' -and $subject.SubjectId -ceq 'u2' -and
                $lines -ccontains $context -and $lines -ccontains 'Coverage=Limited Evaluation=Limited' -and
                $lines[-1] -ceq 'Settled' -and @($lines -clike 'Decision *').Count -eq 2 -and
                @($lines -clike 'Outcome=*').Count -eq 2) 'The final report lost scope, a finding or a decision.'
            if ($missing) {
                $scoped = 'Outcome=ScopedNonfinding Reason=ConditionNotMet Severity=Review Evidence=e2'
                Assert-CoordinatorFixture ($coverage.Reason -ceq 'InvalidPage' -and $coverage.RepeatedRows -eq 0 -and
                    $subject.Outcome -ceq 'ScopedNonfinding' -and $subject.EvidenceId -ceq 'e2' -and
                    ($lines -join '|').Contains($decision + '|' + $scoped) -and
                    @($lines -clike 'Population=User Reason=InvalidPage *').Count -eq 1) 'A missing continuation lost its gap or first-page fact.'
            }
            else {
                $unknown = 'Outcome=Unknown Reason=ConflictingIdentity Severity=Review Evidence=~missing'
                Assert-CoordinatorFixture ([object]::ReferenceEquals($issued, $result) -and
                    $coverage.Reason -ceq 'PopulationIdentityUnverified' -and $coverage.IdentityConflicts -eq 1 -and
                    $coverage.RepeatedRows -eq 1 -and $subject.Outcome -ceq 'Unknown' -and
                    $subject.Reason -ceq 'ConflictingIdentity' -and $null -eq $subject.EvidenceId -and
                    ($lines -join '|').Contains($decision + '|' + $unknown) -and
                    -not ($lines -cmatch 'ScopedNonfinding|Evidence=(e2|disputed)|^Unassessed=')) (
                    'A late cancellation replaced the issued conflict or exposed a superseded decision.'
                )
            }
        }
        $calls = $roster.Calls.ToArray()
        Assert-CoordinatorFixture (($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|A.Dispatch|A.Dispatch|A.Dispatch' -and
            @($calls -ceq 'A.Cancel').Count -eq 2 -and @($calls -ceq 'B.Cancel').Count -eq 1 -and
            $calls -cnotcontains 'Unexpected') 'Unexpected acquisition or cancellation.'
        Assert-SyntheticTrace ''
    }
    catch { $failure = $_; throw }
    finally {
        $problems = [Collections.Generic.List[string]]::new()
        $job.Pages.Release.Set()
        try { Close-ForegroundClients }
        catch { $problems.Add('client tree') }
        try { Wait-SharedCatalogDrain $broker }
        catch { $problems.Add('reservation') }
        if ($foregroundClients.Count -eq 0 -and -not [IO.File]::Exists($issuedActive)) {
            try {
                $script:foregroundReceipts = @(Get-ForegroundReceiptNames $broker $job.Id $a.Sid.Value $roster.IntentA $clients -Shared)
            }
            catch { $problems.Add('receipt binding') }
        }
        try {
            $broker.Dispose()
            $script:pilotDrained = $true
            $job.Pages.Entered.Dispose()
            $job.Pages.Release.Dispose()
        }
        catch { $problems.Add('broker settlement') }
        if ($problems.Count -ne 0) {
            $message = 'Conflict cleanup failed for ' + ($problems -join ', ') + '.'
            if ($null -eq $failure) { throw $message }
            [Console]::Error.WriteLine($message)
        }
    }
    $pair = Get-IssuedFixturePair ($ids[0]) ($ids[1]) ($ids[2]) ($ids[3])
    Assert-CoordinatorFixture ($foregroundReceipts.Count -eq 4 -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq 4 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $pair.Names }).Count -eq 0) 'Wrong late-conflict receipts.'
    foreach ($file in $pair.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
    Assert-CoordinatorFixture (([IO.File]::GetAttributes($config) -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -ceq [Convert]::ToBase64String($binding)) (
        'The controlled foreground binding changed before cleanup.'
    )
    [IO.File]::Delete($config)
}

function Test-SharedForeground {
    $sample = New-SharedDetailCase
    # One piece of evidence can describe two positions on the same object.
    $one = $sample.Data['Computer/'].Rows[0]
    $two = $one.Clone()
    $one.Dimensions = @{ test = 'private-left' }
    $two.Dimensions = @{ test = 'private-right' }
    $sample.Data['Computer/'].Rows = [hashtable[]]@($one, $two)
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = [guid]::NewGuid()
    $job.Pages.HoldAt = 1
    # Only this provider watchdog spans both the cold waiting shell and the peer control client.
    $defaultHold = $job.Pages.HoldSeconds
    $job.Pages.HoldSeconds += 60 + 45 + 10 + 2 * (10 + 2 + 2 + 5)
    $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $roster = New-OperatorRoster $job $job
    $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $script:pilotDrained = $false
    $displayClients = [Collections.Generic.List[object]]::new()
    $displayIds = [Collections.Generic.List[guid]]::new()
    $outputId = [guid]::Empty
    $held = $command = $lost = $uncertain = $interrupted = $cancelled = $holder = $failure = $null
    $phase = 'registration'
    try {
        $roster.Approval = New-IndependentApproval $ownerSid.Value $job.Id $roster.Revision 'Approved'
        $roster.Mismatches = @(
            foreach ($change in 'Broker','Route','Revision','Reader','Profile','View','Source','Authority','Rule','Scope') {
                New-IndependentApproval $ownerSid.Value $job.Id $roster.Revision $change
            }
        )
        $operators = [string[]]@($a.Sid.Value, $b.Sid.Value)
        $plan = $broker.RegisterSharedCatalog($job.Id, $operators, $roster.ReaderSid, $sample.Definition,
            $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
        # Retain the actual intent only to check what the broker presented and persisted.
        $roster.IntentA = $broker.GetApprovedIntent($job.Id)
        $roster.IntentB = $roster.IntentA
        $binding = $broker.EnableSharedForeground($job.Id)
        [IO.File]::WriteAllBytes($config, $binding)
        $broker.StartListening()

        $phase = 'independent approval'
        $roster.Mode = 'Independent'
        $denied = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -SharedPhase $phase
        $denied.Output = $denied.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $denied 1 $phase 10000
        Assert-CoordinatorFixture ($roster.Refusals -eq 10 -and $null -eq $denied.First.Result -and
            $denied.Output.Result.Length -eq 0 -and
            $denied.Error.Result.Trim() -ceq 'Check the current profile and approval before running again.' -and
            $job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and
            -not [IO.File]::Exists($issuedActive) -and [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) (
            'A different approval was accepted or a refused registration reached admission.'
        )
        Assert-RosterReads 'A.Offer'

        $phase = 'withdrawn confirmation'
        $roster.Mode = 'RemoveAtConfirm'
        $withdrawn = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -SharedPhase $phase
        $withdrawn.Output = $withdrawn.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $withdrawn 1 $phase 10000
        $refusal = 'Profile or approval unavailable. Check the selection and run again.'
        Assert-CoordinatorFixture ($withdrawn.First.Result -cmatch '^RecoveryId=([0-9a-f-]{36})$' -and
            $withdrawn.Output.Result.Length -eq 0 -and
            $withdrawn.Error.Result.Trim() -ceq $refusal -and $job.Order.Count -eq 0 -and
            $roster.Dispatches.Count -eq 0 -and -not [IO.File]::Exists($issuedActive) -and
            [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) 'A refused offer looked like a scan.'
        $unused = [guid]::ParseExact($withdrawn.First.Result.Substring(11), 'D')
        Assert-RosterReads 'A.Offer|A.Offer|A.DiscloseOffer|A.Confirm'

        $phase = 'PowerShell admission'
        $roster.Mode = 'Allow'
        $held = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -SharedPhase $phase
        $id = Read-SharedStart $held $phase
        Assert-CoordinatorFixture ($unused -ne [guid]::Empty -and $id -ne $unused -and
            $job.Pages.Entered.Wait(5000)) 'Missing fresh foreground offer or held page.'
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))

        $phase = 'changed waiting approval'
        $waiter = Start-ForegroundPilotClient $b $pathB '-Profile synthetic' -FromCmd -SharedPhase $phase
        Assert-CoordinatorFixture ($waiter.First.Result -ceq 'Waiting') (
            'Shared cmd client did not reach its wait before the revision change.'
        )
        $waiter.Output = $waiter.Process.StandardOutput.ReadToEndAsync()
        $roster.Mode = 'ChangedWaitingProfile'
        Assert-ForegroundExit $waiter 1 $phase 10000
        Assert-CoordinatorFixture ($roster.ChangedOffers -eq 1 -and $waiter.Output.Result.Length -eq 0 -and
            $waiter.Error.Result.Trim() -ceq $refusal -and -not $held.Process.HasExited -and
            $job.Order.Count -eq 3 -and $roster.Dispatches.Count -eq 1) 'Changed approval admitted a waiting client.'

        $phase = 'current operator withdrawal'
        $roster.Mode = 'RemoveA'
        Assert-ForegroundExit $held 1 $phase 10000
        $lines = @($held.Output.Result -split '\r?\n' | Where-Object { $_.Length -ne 0 })
        Assert-CoordinatorFixture ($held.Error.Result.Trim() -ceq 'Approval unavailable. Check the original request ID.' -and
            $lines -ccontains 'Status=Collecting' -and @($lines | Where-Object { $_ -cnotmatch '^Status=[A-Za-z]+$' }).Count -eq 0) (
            'A revoked attachment disclosed results or lost the authorized progress.'
        )

        $phase = 'peer cancellation'
        $peer = Start-CoordinatorClient $b ForegroundPeer $pathB $pathA $job.Id $id ([guid]::NewGuid())
        Wait-ControlSignal $peer cancelled 45000
        $progress = $broker.GetCatalogProgress($id)
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while (-not $job.Pages.Calls.ToArray()[0].CancellationToken.IsCancellationRequested) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) 'Missing peer cancellation at the held page.'
            Start-Sleep -Milliseconds 20
        }
        Assert-CoordinatorFixture (-not $job.Pages.TimedOut -and $progress.Admissions -eq 1 -and
            $progress.CatalogPopulationAttempts -eq 2 -and $progress.CatalogPageAttempts -eq 1 -and
            $job.Pages.Entered.IsSet -and -not $job.Pages.Release.IsSet -and
            $progress.CancellationRequested -and -not $progress.Settled -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/' -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Peer cancellation lost the outstanding page or its charge.'
        )
        $job.Pages.Release.Set()
        Send-ControlSignal $peer settle
        Assert-CoordinatorClientExit $peer
        Assert-CoordinatorFixture (-not [IO.File]::Exists($issuedActive) -and
            $broker.GetCatalogProgress($id).Settled) 'A cancelled foreground operation did not release capacity.'

        Wait-SharedCatalogDrain $broker
        $phase = 'cmd result'
        $command = Start-ForegroundPilotClient $b $pathB '-Profile synthetic -Detail -FailOn Review' -FromCmd -SharedPhase $phase
        $second = Read-SharedStart $command $phase
        Assert-ForegroundExit $command 3 $phase 10000
        $output = $command.Output.Result
        foreach ($item in 'Coverage=Complete Evaluation=Complete', 'Findings=1', 'Severity=Review Count=1',
            'Family=User Subject=u1', 'Check=account.expiry.flag', 'Evidence=e1') {
            Assert-CoordinatorFixture ($output.Contains($item)) "Shared foreground cmd missed $item."
        }
        $result = $broker.GetCatalogResult($second)
        Assert-CoordinatorFixture ($second -ne $id -and $second -ne $unused -and
            $output -notmatch 'Request=|RecoveryId=|ScanId=' -and $output.TrimEnd().EndsWith('Settled') -and
            [object]::ReferenceEquals($result.Plan, $plan) -and $result.Decisions.Count -eq 2 -and
            $result.Decisions[1].SubjectId -ceq 'u2' -and $result.Decisions[1].Outcome -ceq 'ScopedNonfinding' -and
            $result.Decisions[1].EvidenceId -ceq 'e2' -and
            $result.Decisions[0].Outcome -ceq 'Finding' -and $result.Decisions[0].EvidenceId -ceq 'e1' -and
            $broker.GetCatalogProgress($second).Settled -and -not [IO.File]::Exists($issuedActive) -and
            -not $job.Pages.TimedOut -and -not $job.Pages.WrongThread -and -not $job.Proofs.WrongThread -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|B.Dispatch' -and
            $roster.Calls.ToArray() -cnotcontains 'Unexpected' -and
            ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|proof/User|proof/Computer|page/User/|page/Computer/') (
            'The shared result lost its registered plan, repeated work or failed settlement.'
        )
        $detail = @($output -split '\r?\n')
        $contextLine = 'Profile=synthetic Scope=approved Revision={0} Collection={1}' -f $roster.Revision, $result.Evidence.CollectionId
        foreach ($line in @(
            $contextLine
            'PopulationProof=User ActiveChecks=1 Expected=2 Matched=2 AdmittedRows=2 RepeatedRows=0 IdentityConflicts=0 UnqualifiedPositions=0'
            'PopulationProof=Computer ActiveChecks=0 Expected=1 Matched=1 AdmittedRows=2 RepeatedRows=0 IdentityConflicts=0 UnqualifiedPositions=0'
            'InventoryRow Family=Computer Subject=pc~003D1 Evidence=e3 Scope=PositionOnly ObjectVerdict=None InventoryPosition=1'
            'InventoryRow Family=Computer Subject=pc~003D1 Evidence=e3 Scope=PositionOnly ObjectVerdict=None InventoryPosition=2'
            'Decision Family=User Subject=u2 Check=account.expiry.flag Rule=account.expiry.flag'
            'Outcome=ScopedNonfinding Reason=ConditionNotMet Severity=Review Evidence=e2'
        )) {
            Assert-CoordinatorFixture (@($detail -ceq $line).Count -eq 1) 'Missing or repeated shared detail.'
        }
        Assert-CoordinatorFixture (@($detail -clike 'Decision *').Count -eq 2 -and
            @($detail -clike 'InventoryRow *').Count -eq 2 -and
            $output -cnotmatch 'S-1-|passwordNeverExpires|private-left|private-right') (
            'Shared detail returned a synthetic identifier, a raw value or an extra verdict.'
        )

        $phase = 'shared terminal loss'
        $roster.Mode = 'Allow'
        $job.Pages.Entered.Reset()
        $job.Pages.Release.Reset()
        $job.Pages.HoldAt = 4
        $job.Pages.HoldSeconds = $defaultHold
        $lost = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -SharedPhase $phase
        $lostId = Read-SharedStart $lost $phase
        Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000) -and -not $lost.Process.HasExited -and
            $broker.GetCatalogProgress($lostId).Phase -ceq 'Collecting') 'Missing attached shared page.'
        Assert-CoordinatorFixture ($lost.Job.Drain($true) -ge $lost.MinimumProcesses -and
            $lost.Process.WaitForExit(5000) -and $lost.Output.Wait(2000) -and $lost.Error.Wait(2000)) (
            'Shared fixture terminal tree did not stop.'
        )
        $watch = [Diagnostics.Stopwatch]::StartNew()
        while (-not $broker.GetCatalogProgress($lostId).CancellationRequested -or
            -not $job.Pages.Calls.ToArray()[3].CancellationToken.IsCancellationRequested) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'Shared terminal loss did not cancel.'
            Start-Sleep -Milliseconds 20
        }
        Assert-CoordinatorFixture (-not $broker.GetCatalogProgress($lostId).Settled -and
            [IO.File]::Exists($issuedActive) -and -not $job.Pages.TimedOut -and
            @($roster.Calls.ToArray() | Where-Object { $_ -ceq 'A.Cancel' }).Count -eq 1) (
            'Shared loss lacked a unique current authorization or dropped the slot.'
        )
        $job.Pages.Release.Set()
        $watch.Restart()
        while ([IO.File]::Exists($issuedActive) -or -not $broker.GetCatalogProgress($lostId).Settled) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'Shared terminal loss did not settle.'
            Start-Sleep -Milliseconds 20
        }
        $state = $broker.GetCatalogProgress($lostId)
        Assert-CoordinatorFixture ($state.Phase -ceq 'Cancelled' -and $state.CleanupState -ceq 'Complete' -and
            $null -eq $broker.GetCatalogResult($lostId) -and $job.Order.Count -eq 10 -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|B.Dispatch|A.Dispatch') (
            'Terminal loss invented a shared result or repeated acquisition.'
        )

        # No permission to disclose the start or execute. The client can only resolve its original ID.
        Wait-SharedCatalogDrain $broker
        $phase = 'unconfirmed reservation'
        $roster.Mode = 'Unconfirmed'
        $uncertain = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -SharedPhase $phase
        $uncertain.Output = $uncertain.Process.StandardOutput.ReadToEndAsync()
        Assert-ForegroundExit $uncertain 1 $phase 15000
        Assert-CoordinatorFixture ($uncertain.First.Result -cmatch '^RecoveryId=([0-9a-f-]{36})$' -and
            $uncertain.Output.Result.Length -eq 0 -and
            $uncertain.Error.Result.Trim() -cmatch '^Start unresolved\. Original recovery status: (Denied|Unavailable)\. Do not resubmit\.$' -and
            @($roster.Calls.ToArray() | Where-Object { $_ -ceq 'A.Lookup' }).Count -eq 1) (
            'Ambiguous start did not use one recovery lookup or disclosed a scan ID.'
        )
        $pending = [guid]::ParseExact($uncertain.First.Result.Substring(11), 'D')
        $watch.Restart()
        while ([IO.File]::Exists($issuedActive) -or -not $broker.GetCatalogProgress($pending).Settled) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'Unconfirmed work did not settle.'
            Start-Sleep -Milliseconds 20
        }
        Wait-SharedCatalogDrain $broker
        Assert-CoordinatorFixture ($broker.GetCatalogProgress($pending).Phase -ceq 'Failed' -and
            $job.Order.Count -eq 10 -and $null -eq $broker.GetCatalogResult($pending) -and
            @($roster.Calls.ToArray() | Where-Object { $_ -ceq 'A.Confirm' }).Count -eq 3) (
            'An unconfirmed start retried, reached a provider or produced results.'
        )

        $phase = 'withdrawn detail'
        # Admit the start or last progress and the report, then stop after its first inventory position.
        $roster.DisclosureLimit = 2 + 11
        $roster.Mode = 'InterruptDetail'
        $interrupted = Start-ForegroundPilotClient $b $pathB '-Profile synthetic -Detail' -SharedPhase $phase
        $last = Read-SharedStart $interrupted $phase
        Assert-ForegroundExit $interrupted 1 $phase 10000
        Wait-SharedCatalogDrain $broker
        $lines = @($interrupted.Output.Result -split '\r?\n' | Where-Object { $_ -and $_ -cnotlike 'Status=*' })
        $retained = $broker.GetCatalogResult($last)
        Assert-CoordinatorFixture ($lines.Count -eq 11 -and $roster.Mode -ceq 'Removed' -and
            $roster.Disclosures -eq ($roster.DisclosureLimit + 1) -and
            $lines[-1] -ceq 'InventoryRow Family=Computer Subject=pc~003D1 Evidence=e3 Scope=PositionOnly ObjectVerdict=None InventoryPosition=1' -and
            $interrupted.Error.Result.Trim() -ceq 'Report interrupted. Access is no longer approved.' -and
            $interrupted.Output.Result -cnotmatch 'InventoryPosition=2|Decision Family=|Outcome=|Settled|private-left|private-right' -and
            $last -ne $second -and $retained.Evidence.CollectionId -ne $result.Evidence.CollectionId -and
            $retained.Decisions.Count -eq 2 -and $broker.GetCatalogProgress($last).Settled -and
            $job.Order.Count -eq 14 -and $roster.Dispatches.ToArray()[-1] -ceq 'B.Dispatch' -and
            ($job.Order.ToArray()[10..13] -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/') (
            'Revocation failed to stop detail or changed the settled assessment.'
        )

        $phase = 'cancel after first family'
        $priorDispatches = $roster.Dispatches.Count
        $roster.Mode = 'Allow'
        $job.Pages.Entered.Reset()
        $job.Pages.Release.Reset()
        $job.Pages.HoldAt = $job.Pages.Calls.Count + 2
        # Both a cold waiter and a peer must attach before this read can return.
        $job.Pages.HoldSeconds = $defaultHold + 60 + 10 + 45
        $cancelled = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Detail -FailOn Review' -SharedPhase $phase
        $cancelledId = Read-SharedStart $cancelled $phase
        Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000) -and $job.Order.Count -eq 18 -and
            ($job.Order.ToArray()[14..17] -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/') (
            'The provisional User page did not precede the held Computer page.'
        )
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        # The trusted fixture stages an edit and restores the original definition
        # under a new revision. Make it current at the slot's disclosure fence.
        $edited = $sample.Definition.Clone()
        $edited.ScopeId = 'edited'
        $revision8 = [guid]::NewGuid()
        $revision9 = [guid]::NewGuid()
        $intent8 = Get-SharedFixtureIntent $revision8 $edited $sample $job $roster $operators
        $restored = $sample.Definition.Clone()
        $repeat = Get-SharedFixtureIntent $roster.Revision $restored $sample $job $roster $operators
        $roster.RestoredRevision = $revision9
        $roster.RestoredIntent = Get-SharedFixtureIntent $revision9 $restored $sample $job $roster $operators
        Assert-CoordinatorFixture ($repeat -ceq $roster.IntentB -and $restored.ScopeId -ceq 'approved' -and
            $intent8 -cne $repeat -and $roster.RestoredIntent -cne $repeat -and
            $roster.RestoredIntent -cne $intent8 -and $roster.RestoredOffers -eq 0) (
            'Restored contents did not retain an independent approval revision.'
        )
        # Prepare the independent peer before polling starts. Keep the holder charged
        # and the original approval current until the second client actually waits.
        $control = Start-CoordinatorClient $b OutputPeer $pathB $pathA $job.Id ([guid]::NewGuid()) ([guid]::NewGuid()) -FreshCache
        Wait-ControlSignal $control ready 45000
        $restorePriorCalls = $roster.Calls.Count
        $waiting = Start-ForegroundPilotClient $b $pathB '-Profile synthetic' -FromCmd -SharedPhase 'restore while waiting'
        Assert-CoordinatorFixture ($waiting.First.Result -ceq 'Waiting') 'Missing wait before profile restoration.'
        $waiting.Output = $waiting.Process.StandardOutput.ReadToEndAsync()

        $roster.Mode = 'RestoreAtOffer'
        [IO.File]::WriteAllText($control.PhaseFile + '.other', $cancelledId.ToString('D'))
        Send-ControlSignal $control inspect
        Wait-ControlSignal $control cancelled 45000
        $watch.Restart()
        while (-not $job.Pages.Calls.ToArray()[-1].CancellationToken.IsCancellationRequested) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) 'Cancellation missed the Computer page.'
            Start-Sleep -Milliseconds 20
        }
        $view = $broker.GetCatalogProgress($cancelledId)
        Assert-CoordinatorFixture ($view.CancellationRequested -and -not $view.Settled -and -not $view.ResultAvailable -and
            $view.CatalogPopulationAttempts -eq 2 -and $view.CatalogPageAttempts -eq 2 -and
            -not $waiting.Process.HasExited -and -not $cancelled.Process.HasExited -and
            $roster.RestoredOffers -eq 0 -and -not $job.Pages.Release.IsSet -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Cancellation issued provisional decisions or released the slot early.'
        )
        $job.Pages.Release.Set()
        Send-ControlSignal $control settle
        Assert-CoordinatorClientExit $control
        Assert-ForegroundExit $cancelled 5 $phase 10000
        Assert-ForegroundExit $waiting 1 'restore while waiting' 10000
        Wait-SharedCatalogDrain $broker
        $lines = @($cancelled.Output.Result -split '\r?\n' | Where-Object { $_ -and $_ -cnotlike 'Status=*' })
        $expected = @(
            'Unassessed=User ActiveChecks=1'
            'Unassessed=Computer ActiveChecks=0'
            'Cancelled. No decisions issued. All selected families remain unassessed.'
        )
        Assert-CoordinatorFixture (($lines -join '|') -ceq ($expected -join '|') -and
            $cancelled.Error.Result.Length -eq 0 -and $broker.GetCatalogProgress($cancelledId).Phase -ceq 'Cancelled' -and
            $null -eq $broker.GetCatalogResult($cancelledId) -and -not $job.Pages.TimedOut) (
            'Cancellation lost unassessed scope or exposed provisional decisions.'
        )
        $restoreCalls = @($roster.Calls.ToArray() | Select-Object -Skip $restorePriorCalls)
        $offers = @($restoreCalls -ceq 'B.Offer').Count
        $disclosures = @($restoreCalls -ceq 'B.DiscloseOffer').Count
        $confirms = @($restoreCalls -ceq 'B.Confirm').Count
        Write-Host ("Restored waiter offers={0} disclosures={1} restored={2} confirms={3} dispatches={4}" -f
            $offers, $disclosures, $roster.RestoredOffers, $confirms, ($roster.Dispatches.Count - $priorDispatches))
        Assert-CoordinatorFixture ($offers -gt 0 -and $disclosures -eq 1 -and $roster.RestoredOffers -eq 1) (
            'The waiting client did not reach the restored approval exactly once.'
        )
        Assert-CoordinatorFixture ($waiting.Output.Result.Length -eq 0 -and $waiting.Error.Result.Trim() -ceq $refusal) (
            'The restored profile did not produce the expected refusal.'
        )
        Assert-CoordinatorFixture ($confirms -eq 0 -and $job.Order.Count -eq 18 -and
            $roster.Dispatches.Count -eq ($priorDispatches + 1) -and $roster.Dispatches.ToArray()[-1] -ceq 'A.Dispatch' -and
            $roster.Calls.ToArray() -cnotcontains 'Unexpected') (
            'A restored profile admitted a stale waiter or repeated acquisition.'
        )

        $phase = 'Ctrl+C holder'
        $roster.Mode = 'Allow'
        $priorDispatches = $roster.Dispatches.Count
        $priorCalls = $roster.Calls.Count
        $job.Pages.Entered.Reset()
        $job.Pages.Release.Reset()
        $job.Pages.HoldAt = $job.Pages.Calls.Count + 1
        # Allow for cold startup and drain of the other disposable console.
        $job.Pages.HoldSeconds = $defaultHold + 60 + 10 + 10 + 2 + 2 + 5
        $holder = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Detail' -SharedPhase $phase -Interrupt
        $consoleId = Read-SharedStart $holder $phase -WatchProgress
        Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000) -and $job.Order.Count -eq 21 -and
            ($job.Order.ToArray()[18..20] -join '|') -ceq 'proof/User|proof/Computer|page/User/') (
            'Missing the held User page for an admitted console scan.'
        )
        Wait-SharedProgress $holder Collecting
        $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
        $read = $job.Pages.Calls.ToArray()[-1]

        $phase = 'Ctrl+C waiter'
        $queued = Start-ForegroundPilotClient $b $pathB '-Profile synthetic' -SharedPhase $phase -Interrupt
        Assert-CoordinatorFixture ($queued.First.Result -ceq 'Waiting') 'Missing wait before Ctrl+C.'
        $queued.Output = $queued.Process.StandardOutput.ReadToEndAsync()
        Send-ForegroundInterrupt $queued
        Assert-ForegroundExit $queued 5 $phase 10000
        $view = $broker.GetCatalogProgress($consoleId)
        Assert-CoordinatorFixture ($queued.Output.Result -ceq ('Cancelled before confirmation.' + [Environment]::NewLine) -and
            $view.Phase -ceq 'Collecting' -and -not $view.CancellationRequested -and -not $view.Settled -and
            -not $read.CancellationToken.IsCancellationRequested -and -not $holder.Process.HasExited -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Interrupting the waiting console admitted a request or disturbed the held scan.'
        )

        $phase = 'Ctrl+C held read'
        Send-ForegroundInterrupt $holder
        Wait-SharedProgress $holder Cancelling
        $holder.Output = $holder.Process.StandardOutput.ReadToEndAsync()
        $watch.Restart()
        while (-not $read.CancellationToken.IsCancellationRequested) {
            Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) 'Ctrl+C did not reach the held page.'
            Start-Sleep -Milliseconds 20
        }
        $view = $broker.GetCatalogProgress($consoleId)
        Assert-CoordinatorFixture ($view.CancellationRequested -and -not $view.Settled -and -not $view.ResultAvailable -and
            $view.CatalogPopulationAttempts -eq 2 -and $view.CatalogPageAttempts -eq 1 -and
            -not $holder.Process.HasExited -and -not $job.Pages.Release.IsSet -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
            'Console cancellation reported completion or freed capacity with an outstanding read.'
        )
        $job.Pages.Release.Set()
        Assert-ForegroundExit $holder 5 $phase 10000
        Wait-SharedCatalogDrain $broker
        $view = $broker.GetCatalogProgress($consoleId)
        $receipt = ($expected -join [Environment]::NewLine) + [Environment]::NewLine
        $calls = @($roster.Calls.ToArray() | Select-Object -Skip $priorCalls)
        Assert-CoordinatorFixture (($holder.Output.Result -ceq $receipt -or
                $holder.Output.Result -ceq ('Status=Settling' + [Environment]::NewLine + $receipt)) -and
            $view.Settled -and $view.Phase -ceq 'Cancelled' -and $view.CleanupState -ceq 'Complete' -and
            $null -eq $broker.GetCatalogResult($consoleId) -and $job.Order.Count -eq 21 -and -not $job.Pages.TimedOut -and
            $roster.Dispatches.Count -eq ($priorDispatches + 1) -and $roster.Dispatches.ToArray()[-1] -ceq 'A.Dispatch' -and
            @($calls -ceq 'A.Cancel').Count -eq 1 -and $calls -ccontains 'B.Offer' -and
            -not ($calls -cmatch '^(Unexpected|B\.(?!Offer)|A\.Lookup)')) (
            'Ctrl+C lost the cancelled result, repeated work, or confirmed a withdrawn waiter.'
        )

        $complete = @($detail | Where-Object { $_ -and $_ -cnotlike 'Status=*' })
        foreach ($case in 'detail', 'repeat', 'closed') {
            $phase = "issued detail $case"
            # Each independent run receives a current synthetic reference, even after slow cold launches.
            $asOf = [DateTimeOffset]::UtcNow
            foreach ($proof in $job.Proofs.Inputs.Values) {
                $proof.Grant.ValidFrom = $asOf.AddMinutes(-1)
                $proof.Grant.ValidUntil = $asOf.AddMinutes(5)
            }
            $priorCalls = $roster.Calls.Count
            $priorDispatches = $roster.Dispatches.Count
            $priorReads = $job.Order.Count
            $options = @{
                SharedPhase = $phase
                DisplayCase = $case
                Interrupt = $case -ne 'closed'
                FromCmd = $case -eq 'closed'
            }
            $display = Start-ForegroundPilotClient $b $pathB '-ProfileId synthetic -Detail -FailOn Review' @options
            $displayClients.Add($display)
            $displayId = Read-SharedStart $display $phase -WatchProgress
            $displayIds.Add($displayId)
            $prefix = [Collections.Generic.List[string]]::new()
            $watch.Restart()
            while ($prefix.Count -lt 11) {
                Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'No first inventory position.'
                $display.Output = $display.Process.StandardOutput.ReadLineAsync()
                Assert-CoordinatorFixture ($display.Output.Wait(5000) -and $display.Output.Result) 'Missing shared detail prefix.'
                if ($display.Output.Result -cnotlike 'Status=*') { $prefix.Add($display.Output.Result) }
            }
            $issued = $broker.GetCatalogResult($displayId)
            $expectedPrefix = ($complete[0..10] -join '|').Replace($result.Evidence.CollectionId.ToString(), $issued.Evidence.CollectionId.ToString())
            $receiptName = Get-IssuedReceiptName $broker $job.Id $b.Sid.Value $roster.IntentB $displayId
            Assert-CoordinatorFixture (($prefix -join '|') -ceq $expectedPrefix -and
                $prefix[10] -ceq 'InventoryRow Family=Computer Subject=pc~003D1 Evidence=e3 Scope=PositionOnly ObjectVerdict=None InventoryPosition=1' -and
                $issued.Evidence.CollectionId -ne $result.Evidence.CollectionId -and $receiptName -and
                $broker.GetCatalogProgress($displayId).Settled -and -not [IO.File]::Exists($issuedActive)) (
                "Unexpected prefix or unsettled issuer at $phase."
            )
            $display.Output = $display.Process.StandardOutput.ReadToEndAsync()
            $nl = [Environment]::NewLine
            if ($display.Interrupt) {
                # The shell cannot release its write until it observes every requested Ctrl+C.
                Send-ForegroundInterrupt $display
                $count = if ($case -eq 'repeat') { 2 } else { 1 }
                $diagnostic = (('FixtureCtrlC' + $nl) * $count) + 'FixtureChildExit=1' + $nl +
                    (('FixtureDisplayCtrlC' + $nl) * $count)
            }
            else { $diagnostic = 'FixtureClosedConsumer' + $nl }
            $diagnostic += 'Report display interrupted. Check the original request ID. Do not resubmit.' + $nl
            Assert-ForegroundExit $display 1 $phase 15000 $diagnostic
            Wait-ForegroundAttachments $broker 0 0
            Wait-SharedCatalogDrain $broker
            $view = $broker.GetCatalogProgress($displayId)
            $calls = @($roster.Calls.ToArray() | Select-Object -Skip $priorCalls)
            $reads = @($job.Order.ToArray() | Select-Object -Skip $priorReads)
            Assert-CoordinatorFixture ($display.Output.Result.Length -eq 0 -and
                [object]::ReferenceEquals($issued, $broker.GetCatalogResult($displayId)) -and
                $view.Settled -and $view.Phase -ceq 'Completed' -and -not $view.CancellationRequested -and
                $view.CleanupState -ceq 'Complete' -and $issued.Decisions.Count -eq 2 -and
                $issued.Decisions[0].Outcome -ceq 'Finding' -and $issued.Decisions[1].Outcome -ceq 'ScopedNonfinding' -and
                $roster.Dispatches.Count -eq ($priorDispatches + 1) -and $roster.Dispatches.ToArray()[-1] -ceq 'B.Dispatch' -and
                -not ($calls -cmatch '^(Unexpected|B\.(Lookup|Cancel))') -and
                ($reads -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/') (
                "Changed work, repeated acquisition or output beyond the prefix at $phase."
            )
        }

        $phase = 'blocked foreground output'
        $priorReads = $job.Order.Count
        Wait-ForegroundAttachments $broker 0 0
        $priorCalls = $roster.Calls.Count
        $priorDispatches = $roster.Dispatches.Count
        $job.Pages.Entered.Reset()
        $job.Pages.Release.Reset()
        $job.Pages.HoldAt = $job.Pages.Calls.Count + 1
        $job.Pages.HoldSeconds = $defaultHold
        # Warm the independent peer before holding stdout. No cold shell launch is on the control clock.
        $reader = Start-CoordinatorClient $b OutputPeer $pathB $pathA $job.Id ([guid]::NewGuid()) ([guid]::NewGuid())
        Wait-ControlSignal $reader ready 45000
        # Reissue both synthetic proofs for this run after all preceding display and peer startups.
        $asOf = [DateTimeOffset]::UtcNow
        foreach ($proof in $job.Proofs.Inputs.Values) {
            $proof.Grant.ValidFrom = $asOf.AddMinutes(-1)
            $proof.Grant.ValidUntil = $asOf.AddMinutes(5)
        }
        $writer = $null
        try {
            $writer = Start-CoordinatorClient $a HeldOutput $pathA $pathB $job.Id ([guid]::NewGuid()) ([guid]::NewGuid())
            Wait-ControlSignal $writer holding 45000
            $outputId = [guid]::ParseExact([IO.File]::ReadAllText($writer.PhaseFile + '.id'), 'D')
            Assert-CoordinatorFixture ($outputId -ne [guid]::Empty -and $job.Pages.Entered.Wait(5000) -and
                (@($job.Order.ToArray() | Select-Object -Skip $priorReads) -join '|') -ceq 'proof/User|proof/Computer|page/User/') (
                'The held output did not overlap the first page of the confirmed scan.'
            )
            $read = $job.Pages.Calls.ToArray()[-1]
            $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
            [IO.File]::WriteAllText($reader.PhaseFile + '.other', $outputId.ToString('D'))
            Send-ControlSignal $reader inspect
            Wait-ControlSignal $reader cancelled 4500
            $watch.Restart()
            while (-not $read.CancellationToken.IsCancellationRequested) {
                Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) 'Peer cancellation missed the held page.'
                Start-Sleep -Milliseconds 20
            }
            $view = $broker.GetCatalogProgress($outputId)
            $calls = @($roster.Calls.ToArray() | Select-Object -Skip $priorCalls)
            Assert-CoordinatorFixture ($view.Admissions -eq 1 -and $view.CatalogPopulationAttempts -eq 2 -and
                $view.CancellationRequested -and
                -not $view.Settled -and -not $view.ResultAvailable -and $view.CatalogPageAttempts -eq 1 -and
                -not $writer.Process.HasExited -and -not [IO.File]::Exists($writer.PhaseFile + '.released') -and
                -not $job.Pages.Release.IsSet -and -not $job.Pages.TimedOut -and
                $calls -ccontains 'B.Status' -and @($calls -ceq 'B.Cancel').Count -eq 1 -and
                $calls -cnotcontains 'A.Cancel' -and $calls -cnotcontains 'Unexpected' -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                'Peer control required output progress or released the charge before settlement.'
            )
            Send-ControlSignal $writer drain
            Wait-ControlSignal $writer cancelling 5000
            Assert-CoordinatorFixture ([IO.File]::Exists($writer.PhaseFile + '.released') -and
                -not $job.Pages.Release.IsSet -and -not $writer.Process.HasExited) 'Output did not drain independently.'
            $job.Pages.Release.Set()
            Send-ControlSignal $reader settle
            Assert-CoordinatorClientExit $reader
            Assert-CoordinatorClientExit $writer
        }
        finally {
            if ($null -ne $writer -and -not [IO.File]::Exists($writer.PhaseFile + '.drain')) { Send-ControlSignal $writer drain }
            $job.Pages.Release.Set()
            if (-not [IO.File]::Exists($reader.PhaseFile + '.settle')) { Send-ControlSignal $reader settle }
        }
        Wait-SharedCatalogDrain $broker
        Wait-ForegroundAttachments $broker 0 0
        $view = $broker.GetCatalogProgress($outputId)
        Assert-CoordinatorFixture ($view.Settled -and $view.Phase -ceq 'Cancelled' -and $view.CleanupState -ceq 'Complete' -and
            $null -eq $broker.GetCatalogResult($outputId) -and $job.Order.Count -eq ($priorReads + 3) -and -not $job.Pages.TimedOut -and
            $roster.Dispatches.Count -eq ($priorDispatches + 1) -and $roster.Dispatches.ToArray()[-1] -ceq 'A.Dispatch') (
            'Blocked foreground output lost settlement, replayed the scan or published a result.'
        )
        Assert-SyntheticTrace ''
    }
    catch {
        $failure = $_
        [Console]::Error.WriteLine(('Shared foreground phase {0}, line {1}, {2}.' -f $phase,
            $_.InvocationInfo.ScriptLineNumber, $_.Exception.GetType().Name))
        throw
    }
    finally {
        $problems = [Collections.Generic.List[string]]::new()
        try { Close-ForegroundClients }
        catch { $problems.Add('client tree') }
        $job.Pages.Release.Set()
        try {
            if ($null -ne $failure) {
                try { Wait-SharedCatalogDrain $broker }
                catch { $problems.Add('pending reservation') }
            }
            if ($foregroundClients.Count -eq 0 -and -not [IO.File]::Exists($issuedActive)) {
                try {
                    $script:foregroundReceipts = @(
                        Get-ForegroundReceiptNames $broker $job.Id $a.Sid.Value $roster.IntentA @(
                            $held, $lost, $uncertain, $cancelled, $holder
                        ) -Shared
                        Get-ForegroundReceiptNames $broker $job.Id $b.Sid.Value $roster.IntentB @($command, $interrupted) -Shared
                        Get-ForegroundReceiptNames $broker $job.Id $b.Sid.Value $roster.IntentB $displayClients -Shared
                        if ($outputId -ne [guid]::Empty) {
                            Get-IssuedReceiptName $broker $job.Id $a.Sid.Value $roster.IntentA $outputId
                        }
                    )
                }
                catch { $problems.Add('receipt binding') }
            }
            $broker.Dispose()
            $script:pilotDrained = $true
            $job.Pages.Entered.Dispose()
            $job.Pages.Release.Dispose()
        }
        catch { $problems.Add('broker settlement') }
        if ($problems.Count -ne 0) {
            $message = 'Shared foreground cleanup failed for ' + ($problems -join ', ') + '.'
            if ($null -eq $failure) { throw $message }
            [Console]::Error.WriteLine($message)
        }
    }
    $receipts = Get-IssuedFixturePair $id $second $lostId $pending $last $cancelledId $consoleId ($displayIds[0]) ($displayIds[1]) ($displayIds[2]) $outputId
    Assert-CoordinatorFixture ($foregroundReceipts.Count -eq 11 -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq 11 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $receipts.Names }).Count -eq 0) (
        'Shared foreground receipts lost their exact issuing operators.'
    )
    foreach ($file in $receipts.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
    [IO.File]::Delete($config)
}

function Wait-ForegroundAttachments($Broker, [int]$Count, [int]$Waiting, $Owner = $null) {
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $attached = $Broker.GetType().GetField('attachedClients', $flags)
    $waiter = $Broker.GetType().GetField('foregroundWaiter', $flags)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $actual = $attached.GetValue($Broker)
        $pending = $waiter.GetValue($Broker)
        if ($null -ne $Owner -and $Owner.Process.HasExited) {
            $unavailable = $Owner.Error.Status -eq 'RanToCompletion' -and
                $Owner.Error.Result.Trim() -ceq 'Approval unavailable. Check the original request ID.'
            throw ('The active r7 client exited. Code={0} approvalUnavailable={1} attachments={2} waiter={3}.' -f
                $Owner.Process.ExitCode, $unavailable, $actual, $pending)
        }
        if ($actual -eq $Count -and $pending -eq $Waiting) { break }
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 5000) (
            "Expected attachments=$Count waiter=$Waiting. Observed attachments=$actual waiter=$pending."
        )
        Start-Sleep -Milliseconds 10
    }
    if ($null -ne $Owner) { Write-Host "R7 attachments=$actual waiter=$pending ownerLive=True" }
}

function Test-ForegroundOfferLoss($Broker, $Job, $Roster, [ref]$LostOffer) {
    $Roster.Held = [Threading.ManualResetEventSlim]::new()
    $Roster.Release = [Threading.ManualResetEventSlim]::new()
    $Roster.Drained = [Threading.CountdownEvent]::new(1)
    $Roster.Mode = 'HoldConfirmA'
    try {
        $offered = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -FromCmd -SharedPhase 'lost r7 confirmation'
        $LostOffer.Value = $offered
        $offered.Output = $offered.Process.StandardOutput.ReadToEndAsync()
        Assert-CoordinatorFixture ($offered.First.Result -cmatch '^RecoveryId=([0-9a-f-]{36})$' -and
            $Roster.Held.Wait(5000) -and -not $offered.Process.HasExited) 'No live client at the confirmation barrier.'
        $recovery = [guid]::ParseExact($offered.First.Result.Substring(11), 'D')
        # Kill only this job after the initial echo but before fresh confirmation.
        $total = $offered.Job.Drain($true)
    }
    finally { $Roster.Release.Set() }
    Assert-CoordinatorFixture ($Roster.Drained.Wait(5000) -and -not $Roster.TimedOut -and
        $recovery -ne [guid]::Empty -and $total -ge $offered.MinimumProcesses -and
        $offered.Process.WaitForExit(5000) -and $offered.Output.Wait(2000) -and $offered.Error.Wait(2000) -and
        $offered.Output.Result.Length -eq 0 -and $offered.Error.Result.Length -eq 0) (
        'The original cmd offer lost custody or published a start.'
    )
    Wait-ForegroundAttachments $Broker 0 0
    $Roster.Mode = 'Allow'
    if ($Job.Order.Count -or $Roster.Dispatches.Count -or [IO.File]::Exists($issuedActive) -or
        [IO.Directory]::GetFiles($storagePath, '*.receipt').Length) {
        [Console]::Error.WriteLine(('Unexpected offer state. Reads {0}, dispatches {1}, active {2}, receipts {3}.' -f
            $Job.Order.Count, $Roster.Dispatches.Count, [IO.File]::Exists($issuedActive),
            [IO.Directory]::GetFiles($storagePath, '*.receipt').Length))
    }
    $probe = Start-CoordinatorClient $a ForegroundRecovery $pathA $pathB $Job.Id $recovery ([guid]::NewGuid())
    Wait-ControlSignal $probe checked 60000
    Assert-CoordinatorClientExit $probe
    # Confirm must reach Admit. An approval timeout cannot satisfy this case.
    Assert-RosterReads 'A.Offer|A.Offer|A.DiscloseOffer|A.Confirm|A.Admit|A.Lookup'
    Assert-CoordinatorFixture ($Job.Order.Count -eq 0 -and $Roster.Dispatches.Count -eq 0 -and
        -not [IO.File]::Exists($issuedActive) -and [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) (
        'A client lost before admission left a reservation, a dispatch or an issued receipt.'
    )
    $recovery
}

function Test-SharedWaitLimits($Broker, $Job, $Roster, [guid]$Id, [string]$Charge, $WaitClients, $Owner) {
    $before = $Roster.Calls.Count
    $zero = Start-PreparedForegroundClient $WaitClients.zero
    $zero.Output = [ScanCoordinatorFixtureState]::ReadClientStream($zero.Process.StandardOutput, $false)
    Assert-ForegroundExit $zero 4 'r7 zero' 5000
    Wait-ForegroundAttachments $Broker 1 0 $Owner
    $offers = @($Roster.Calls.ToArray() | Select-Object -Skip $before | Where-Object { $_ -clike 'B.*' })
    Assert-CoordinatorFixture ($zero.First.Result -ceq 'Busy' -and $zero.Output.Result.Length -eq 0 -and
        ($offers -join '|') -ceq 'B.Offer|B.Offer') 'Zero wait polled, confirmed or disclosed an ID.'

    $before = $Roster.Calls.Count
    $bounded = Start-PreparedForegroundClient $WaitClients.bounded
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $bounded.Decision = [ScanCoordinatorFixtureState]::ReadClientStream($bounded.Process.StandardOutput, $true)
    # Keep arbitrary response text (including any issued ID) out of failure logs.
    if ($bounded.First.Result -cne 'Waiting') {
        throw ('Expected Waiting before expiry. Initial Busy={0}, roster calls={1}.' -f
            ($bounded.First.Result -ceq 'Busy'), ($Roster.Calls.Count - $before))
    }
    if (-not $bounded.Decision.Wait(5000)) {
        throw ('No r7 decision after Waiting. Elapsed ms={0}, roster calls={1}.' -f
            $watch.ElapsedMilliseconds, ($Roster.Calls.Count - $before))
    }
    if ($bounded.Decision.Result -cne 'Busy') {
        throw ('Expected Busy after Waiting. End of stream={0}, roster calls={1}.' -f
            ($null -eq $bounded.Decision.Result), ($Roster.Calls.Count - $before))
    }
    $busyMs = $watch.ElapsedMilliseconds
    $bounded.Output = [ScanCoordinatorFixtureState]::ReadClientStream($bounded.Process.StandardOutput, $false)
    $remaining = 5000 - $watch.ElapsedMilliseconds
    Assert-CoordinatorFixture ($remaining -gt 0) 'The r7 Busy response missed its separate exit watchdog.'
    Assert-ForegroundExit $bounded 4 'r7 finite wait' $remaining
    Write-Host ("Shared foreground r7 waitingToBusyMs={0}" -f $busyMs)
    Wait-ForegroundAttachments $Broker 1 0 $Owner
    $offers = @($Roster.Calls.ToArray() | Select-Object -Skip $before | Where-Object { $_ -clike 'B.*' })
    # If the waiting client wakes after expiry there must be no further offer. Observe a
    # real repeat poll separately on the default bounded waiter, before testing contention.
    Assert-CoordinatorFixture ($bounded.Output.Result.Length -eq 0 -and $offers.Count -ge 2 -and
        -not ($offers -cne 'B.Offer')) 'The finite waiter disclosed an ID or entered admission.'

    $before = $Roster.Calls.Count
    $lost = Start-PreparedForegroundClient $WaitClients.lost
    $lost.Output = [ScanCoordinatorFixtureState]::ReadClientStream($lost.Process.StandardOutput, $false)
    Assert-CoordinatorFixture ($lost.First.Result -ceq 'Waiting') 'No default waiter on the occupied slot.'
    Wait-ForegroundAttachments $Broker 2 1 $Owner
    $pollClock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $polls = @($Roster.Calls.ToArray() | Select-Object -Skip $before | Where-Object { $_ -clike 'B.*' })
        if ($polls.Count -ge 3) { break }
        Start-Sleep -Milliseconds 25
    } while ($pollClock.ElapsedMilliseconds -lt 5000)
    Assert-CoordinatorFixture ($polls.Count -gt 2 -and -not ($polls -cne 'B.Offer') -and
        -not $lost.Process.HasExited -and -not $Job.Pages.Release.IsSet) 'No confirmed repeat poll on the held r7 scan.'
    Write-Host ('Shared foreground r7 finiteOffers={0} defaultOffers={1}' -f $offers.Count, $polls.Count)
    $other = Start-PreparedForegroundClient $WaitClients.other
    $other.Output = [ScanCoordinatorFixtureState]::ReadClientStream($other.Process.StandardOutput, $false)
    Assert-ForegroundExit $other 4 'r7 extra waiter' 5000
    Assert-CoordinatorFixture ($other.First.Result -ceq 'Busy' -and $other.Output.Result.Length -eq 0 -and
        -not $lost.Process.HasExited) 'A competing waiter joined the queue or displaced the original.'
    Wait-ForegroundAttachments $Broker 2 1 $Owner
    Assert-CoordinatorFixture ($lost.Job.Drain($true) -ge $lost.MinimumProcesses -and $lost.Process.WaitForExit(5000) -and
        $lost.Output.Wait(2000) -and $lost.Error.Wait(2000) -and $lost.Output.Result.Length -eq 0 -and
        $lost.Error.Result.Length -eq 0) 'The waiting client did not disconnect cleanly.'
    Wait-ForegroundAttachments $Broker 1 0 $Owner
    $view = $Broker.GetCatalogProgress($Id)
    Assert-CoordinatorFixture (-not $view.CancellationRequested -and -not $view.Settled -and
        -not $Job.Pages.Release.IsSet -and -not $Job.Pages.TimedOut -and $Job.Order.Count -eq 3 -and
        -not $Job.Pages.Calls.ToArray()[0].CancellationToken.IsCancellationRequested -and
        $Roster.Dispatches.Count -eq 1 -and -not ($Roster.Calls.ToArray() -cmatch '^B[.]' -cne 'B.Offer') -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $Charge) (
        'A client timeout, abandonment or extra waiter affected the live r7 reservation.'
    )
}

function Test-ProfileEdits {
    $tokens = $errors = $null
    $launcher = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $assets 'bin/Invoke-ADAnalyzerForeground.ps1'), [ref]$tokens, [ref]$errors)
    $parameter = @($launcher.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -ceq 'WaitSeconds' })
    Assert-CoordinatorFixture ($errors.Count -eq 0 -and $parameter.Count -eq 1 -and
        $parameter[0].DefaultValue.Value -ceq '1800') 'Unexpected packaged slot wait default.'
    [ScanCoordinatorFixtureState]::VerifyForegroundWait([ADAnalyzer.Assessment.ScanCoordinator])

    $profileRoot = Join-Path $FixtureRoot ('editions-' + [guid]::NewGuid().ToString('N'))
    New-CoordinatorDirectory $profileRoot @() $null
    $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($profileRoot)
    $sample = New-SharedDetailCase
    $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
    $job.Id = [guid]::NewGuid()
    $reader = 'S-1-5-21-1-2-3-1190'
    $operators = [string[]]@($a.Sid.Value, $b.Sid.Value)
    $r7, $r8, $r9 = [guid]::NewGuid(), [guid]::NewGuid(), [guid]::NewGuid()
    function New-ProfileEdition([guid]$Revision) {
        $source = New-SharedDetailCase
        if ($Revision -eq $r8) {
            $source.Definition.ScopeId = 'edited'
            $source.Definition.Rules[0].parameters.allowNeverExpires = $true
        }
        $source
    }
    $editions = [ADAnalyzer.Assessment.CatalogApproval[]]@(
        foreach ($revision in $r7, $r8, $r9) {
            # Rebuild the approved inputs independently of the listening registration.
            $source = New-ProfileEdition $revision
            [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $job.Id, $revision, $reader,
                $source.Definition, $job.Pages.Callback, $job.Proofs.Callback, $source.Bindings)
        }
    )
    $approved = foreach ($revision in $r7, $r8, $r9) {
        $source = New-ProfileEdition $revision
        [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $job.Id, $revision, $reader,
            $source.Definition, $job.Pages.Callback, $job.Proofs.Callback, $source.Bindings)
    }
    $selection = New-ProfileAuthority $approved
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeProfileEdits($store, $editions[0])
    $next7 = 'profile-' + $r7.ToString('N') + '.next'
    $next8 = 'profile-' + $r8.ToString('N') + '.next'
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    $order = 'proof/User|proof/Computer|page/User/|page/Computer/'
    $job.Pages.HoldAt = 1
    $originalHold = $job.Pages.HoldSeconds
    # The r7 page spans the four independent clients and the original editor race.
    $job.Pages.HoldSeconds += 60 + 10 + 45 + 4 * (60 + 10 + 10 + 2 + 2 + 5)
    $job.Pages.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Pages.Release = [Threading.ManualResetEventSlim]::new()
    $job.Proofs.Entered = [Threading.ManualResetEventSlim]::new()
    $job.Proofs.Release = [Threading.ManualResetEventSlim]::new()
    # Keep population inputs valid through both fixture runs, including cold startups.
    # Independent membership checks still have their one-second production deadline.
    foreach ($proof in $job.Proofs.Inputs.Values) { $proof.Grant.ValidUntil = [DateTimeOffset]::UtcNow.AddMinutes(20) }
    $firstId = $firstCollection = $admitted = $null
    foreach ($revision in $r7, $r9) {
        $initial = $revision -eq $r7
        $recovered = [ADAnalyzer.Assessment.ScanCoordinator]::ReadSelectedProfileRevision($store, $editions)
        Assert-CoordinatorFixture ($recovered -eq $revision) 'The protected profile history selected the wrong revision.'
        if (-not $initial) {
            $incomplete = $false
            try {
                $null = [ADAnalyzer.Assessment.ScanCoordinator]::ReadSelectedProfileRevision($store,
                    [ADAnalyzer.Assessment.CatalogApproval[]]@($editions[0], $editions[2]))
            }
            catch { $incomplete = $_.Exception.GetBaseException() -is [IO.InvalidDataException] }
            Assert-CoordinatorFixture $incomplete 'Reopening accepted an omitted intermediate revision.'
        }
        $roster = New-OperatorRoster $job $job
        $roster.ReaderSid = $reader
        $roster.Revision = $revision
        $roster.EditApprovals = $editions
        $roster.Approval = if ($initial) { $editions[0] } else { $editions[2] }
        $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($revision, $roster.Callback)
        $script:pilotDrained = $false
        $running = $lostOffer = $failure = $null
        $phase = 'protected profile selection'
        try {
            $plan = $broker.RegisterSharedCatalog($job.Id, $operators, $reader, $sample.Definition,
                $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            $roster.IntentA = $broker.GetApprovedIntent($job.Id)
            $roster.IntentB = $roster.IntentA
            $broker.EnableProfileEdits($store, $editions, $selection.Authority)
            Assert-CoordinatorFixture ($broker.SelectedProfileRevision -eq $revision) (
                'The broker failed to recover the selected profile revision.'
            )
            $binding = $broker.EnableSharedForeground($job.Id)
            [IO.File]::WriteAllBytes($config, $binding)
            $broker.StartListening()
            if ($initial) {
                $phase = 'loss between recovery and admission'
                $abandonedId = Test-ForegroundOfferLoss $broker $job $roster ([ref]$lostOffer)
                # Each real shell still starts on demand. Avoid alternate logons during the held scan.
                $phase = 'prepare r7 wait clients'
                $priorCalls = $roster.Calls.Count
                $waitClients = @{
                    zero = Start-ForegroundPilotClient $b $pathB '-Profile synthetic -WaitSeconds 0' -FromCmd -SharedPhase 'r7 zero' -PrepareOnly
                    bounded = Start-ForegroundPilotClient $b $pathB '-Profile synthetic -WaitSeconds 1' -SharedPhase 'r7 finite wait' -PrepareOnly
                    lost = Start-ForegroundPilotClient $b $pathB '-Profile synthetic' -SharedPhase 'r7 default waiter' -PrepareOnly
                    other = Start-ForegroundPilotClient $b $pathB '-Profile synthetic -WaitSeconds 10' -FromCmd -SharedPhase 'r7 extra waiter' -PrepareOnly
                }
                Assert-CoordinatorFixture ($roster.Calls.Count -eq $priorCalls -and $job.Order.Count -eq 0) (
                    'A prepared logon contacted the broker before release.'
                )
                $phase = 'withdrawn edit authority'
                $roster.Mode = 'RemoveAtEditNext'
                $editor = Start-CoordinatorClient $a ProfileEditor $pathA $pathB $job.Id $r7 $r8
                $peer = Start-CoordinatorClient $b ProfileContender $pathB $pathA $job.Id $r7 $r8
                Wait-ControlSignal $editor ready 60000
                Wait-ControlSignal $peer ready 60000
                Assert-RosterReads 'A.EditCurrent|A.EditNext'
                Assert-CoordinatorFixture ($broker.SelectedProfileRevision -eq $r7 -and
                    -not [IO.File]::Exists((Join-Path $profileRoot $next7)) -and
                    $job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) (
                    'Interrupted or withdrawn edit changed protected selection or started a scan.'
                )
                $roster.Mode = 'Allow'
                $phase = 'stale confirmation on a connected client'
                Send-ControlSignal $peer challenge
                Wait-ControlSignal $peer refused
                Wait-ForegroundAttachments $broker 0 0
                Assert-RosterReads 'B.Offer|B.Offer|B.DiscloseOffer|B.Confirm|B.Admit|B.Lookup'
                Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0 -and
                    -not [IO.File]::Exists($issuedActive) -and [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) (
                    'A stale response reserved a scan or allowed a read.'
                )
                $phase = 'frozen r7 scan'
                $running = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -Detail' -SharedPhase $phase
                $id = Read-SharedStart $running $phase
                Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000)) 'The r7 worker did not hold the first page.'
                $charge = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
                $phase = 'r7 wait limits'
                Assert-CoordinatorFixture ($id -ne $abandonedId) 'The active scan reused the lost offer.'
                Test-SharedWaitLimits $broker $job $roster $id $charge $waitClients $running
                $phase = 'r7 waiter'
                $waiter = Start-ForegroundPilotClient $b $pathB '-Profile synthetic' -FromCmd -SharedPhase $phase
                Assert-CoordinatorFixture ($waiter.First.Result -ceq 'Waiting') 'The command did not wait on r7.'
                $waiter.Output = $waiter.Process.StandardOutput.ReadToEndAsync()

                $phase = 'competing r8 edits'
                Send-ControlSignal $editor race
                Send-ControlSignal $peer race
                Wait-ControlSignal $editor done
                Wait-ControlSignal $peer done
                $results = @(foreach ($child in $editor, $peer) { [IO.File]::ReadAllText($child.PhaseFile + '.outcome') })
                Assert-CoordinatorFixture (@($results -ceq 'Selected').Count -eq 1 -and
                    @($results -ceq 'Refused').Count -eq 1 -and $broker.SelectedProfileRevision -eq $r8 -and
                    [IO.File]::Exists((Join-Path $profileRoot $next7)) -and
                    -not [IO.File]::Exists((Join-Path $profileRoot $next8))) 'The r7 transition had no single winner.'

                $phase = 'r9 reply loss'
                [IO.File]::WriteAllText($editor.PhaseFile + '.revision', $r9.ToString('D'))
                Send-ControlSignal $editor restore
                $clock = [Diagnostics.Stopwatch]::StartNew()
                while ($broker.SelectedProfileRevision -ne $r9) {
                    Assert-CoordinatorFixture ($clock.ElapsedMilliseconds -lt 5000) 'The broker did not publish r9.'
                    Start-Sleep -Milliseconds 10
                }
                Send-ControlSignal $editor published
                Assert-CoordinatorClientExit $editor
                Assert-CoordinatorClientExit $peer
                $view = $broker.GetCatalogProgress($id)
                Assert-CoordinatorFixture (-not $view.CancellationRequested -and -not $view.Settled -and
                    -not $running.Process.HasExited -and $job.Order.Count -eq 3 -and $roster.Dispatches.Count -eq 1 -and
                    [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $charge) (
                    'An edit changed the active operation or its reservation.'
                )
                $job.Pages.Release.Set()
                Assert-ForegroundExit $waiter 1 'stale r7 waiter' 10000
                Assert-CoordinatorFixture ($waiter.Output.Result.Length -eq 0 -and
                    $waiter.Error.Result.Trim() -ceq 'Profile or approval unavailable. Check the selection and run again.') (
                    'A stale waiting command received an offer or the wrong refusal.'
                )
            }
            else {
                $phase = 'settled r7 status through r9'
                $receipt = @($foregroundReceipts | Where-Object { $_.EndsWith('-' + $firstId.ToString('N') + '.receipt', [StringComparison]::Ordinal) })
                Assert-CoordinatorFixture ($receipt.Count -eq 1) 'Missing original r7 receipt.'
                $digest = Get-IndexedReceiptDigest $receipt[0]
                $roster.ReceiptApproval = $editions[0]
                $clientB = Start-CoordinatorClient $b PriorReceipt $pathB $pathA $job.Id $firstId ([guid]::NewGuid())
                Wait-ControlSignal $clientB ready 60000
                $lookup = 'B.Lookup|B.Status|B.ReceiptStatus'
                $complete = $lookup + '|B.Disclose|B.ReceiptDisclose'
                Assert-RosterReads ($complete + '|' + $complete + '|B.Lookup|B.Lookup|B.Summary')
                $cases = [ordered]@{
                    WrongEdition = $lookup
                    Status = 'B.Lookup|B.Status'
                    ReceiptStatus = $lookup
                    Disclose = $lookup + '|B.Disclose'
                    ReceiptDisclose = $complete
                    Removed = 'B.Lookup|B.Lookup'
                }
                foreach ($stage in $cases.Keys) {
                    # r9 restored the r7 content but cannot approve disclosure of an r7 receipt.
                    $roster.ReceiptApproval = if ($stage -ceq 'WrongEdition') { $editions[2] } else { $editions[0] }
                    $roster.Mode = switch ($stage) {
                        'WrongEdition' { 'Allow' }
                        'Removed' { 'Removed' }
                        default { 'RemoveAt' + $stage }
                    }
                    Send-ControlSignal $clientB $stage
                    Wait-ControlSignal $clientB ('done' + $stage)
                    Assert-RosterReads $cases[$stage]
                }
                $phase = 'delayed original disclosure under restored r9'
                $roster.Held = [Threading.ManualResetEventSlim]::new()
                $roster.Release = [Threading.ManualResetEventSlim]::new()
                $roster.Drained = [Threading.CountdownEvent]::new(1)
                $roster.ReceiptApproval = $editions[0]
                try {
                    $roster.Mode = 'LateReceipt'
                    Send-ControlSignal $clientB LateReceipt
                    Assert-CoordinatorFixture ($roster.Held.Wait(4500)) 'The original disclosure grant never bound.'
                    Wait-ControlSignal $clientB doneLateReceipt 4500
                    Assert-RosterReads $complete
                    Wait-ApprovalCharge $broker 1

                    # A different control must reach the final check while the expired read is still charged.
                    $roster.Mode = 'RestoredReceipt'
                    Send-ControlSignal $clientB RestoredReceipt
                    Wait-ControlSignal $clientB doneRestoredReceipt 4500
                    Assert-RosterReads $complete
                    Wait-ApprovalCharge $broker 1
                    Assert-CoordinatorFixture ($roster.Refusals -eq 1 -and -not $roster.Drained.IsSet -and
                        -not $roster.Release.IsSet -and $broker.SelectedProfileRevision -eq $r9) (
                        'Restored r9 authorized original disclosure or the late reader escaped its charge.'
                    )
                }
                finally { $roster.Release.Set() }
                Assert-CoordinatorFixture ($roster.Drained.Wait(4500) -and -not $roster.TimedOut) 'Late r7 grant did not drain.'
                Wait-ApprovalCharge $broker 0
                $roster.Mode = 'ReplayReceipt'
                Send-ControlSignal $clientB ReplayReceipt
                Wait-ControlSignal $clientB doneReplayReceipt 4500
                Assert-RosterReads $complete
                $roster.Mode = 'Allow'
                Send-ControlSignal $clientB FreshReceipt
                Assert-CoordinatorClientExit $clientB
                Assert-RosterReads $complete
                Assert-CoordinatorFixture ($roster.ReplayedDisclosures -eq 1 -and
                    (Get-IndexedReceiptDigest $receipt[0]) -ceq $digest -and
                    $roster.Dispatches.Count -eq 0 -and $null -eq $broker.GetCatalogResult($firstId)) (
                    'A control missed the late grant, changed the r7 receipt, started work or revived a volatile result.'
                )
                $phase = 'fresh r9 command after broker restart'
                Assert-CoordinatorFixture (($job.Order.ToArray() -join '|') -ceq $order -and
                    $roster.IntentB -cne $originalIntent) 'Restored content reused r7 or reopening dispatched work.'
                $job.Pages.Entered.Reset()
                $job.Pages.Release.Reset()
                $job.Proofs.Release.Reset()
                $job.Pages.HoldAt = 3
                $job.Pages.HoldSeconds = $originalHold + 60 + 10
                # Keep r9's first result available while the newly admitted waiter reaches its own first proof.
                $job.Proofs.HoldAt = 5
                $running = Start-ForegroundPilotClient $b $pathB '-Profile synthetic -Detail' -FromCmd -SharedPhase $phase
                $id = Read-SharedStart $running $phase
                Assert-CoordinatorFixture ($job.Pages.Entered.Wait(5000) -and $id -ne $abandonedId -and
                    $job.Order.Count -eq 7) 'The restarted broker did not hold the expected r9 page.'
                $admitted = Start-ForegroundPilotClient $a $pathA '-Profile synthetic -WaitSeconds 5 -Detail' -SharedPhase 'r9 bounded'
                Assert-CoordinatorFixture ($admitted.First.Result -ceq 'Waiting' -and $roster.Dispatches.Count -eq 1 -and
                    -not $job.Pages.TimedOut -and -not $job.Proofs.Entered.IsSet) 'Missing r9 slot contention.'
                $released = [Diagnostics.Stopwatch]::StartNew()
                $job.Pages.Release.Set()
                $admitted.First = $admitted.Process.StandardOutput.ReadLineAsync()
                Assert-CoordinatorFixture ($admitted.First.Wait(10000)) 'The released slot did not supply an offer.'
                Write-Host ("Shared foreground r9 releaseToOfferMs={0}" -f $released.ElapsedMilliseconds)
                $admittedId = Read-SharedStart $admitted 'r9 bounded'
                Assert-CoordinatorFixture ($job.Proofs.Entered.Wait(5000) -and $admittedId -notin $id,$firstId,$abandonedId -and
                    $broker.GetCatalogProgress($id).Settled -and $job.Order.Count -eq 9) (
                    'A second r9 request arrived before settlement or used an earlier ID.'
                )
            }
            Assert-ForegroundExit $running 0 $phase 10000
            if ($initial) { Wait-SharedCatalogDrain $broker }
            $result = $broker.GetCatalogResult($id)
            $context = 'Profile=synthetic Scope=approved Revision={0} Collection={1}' -f $revision, $result.Evidence.CollectionId
            $issuer = if ($initial) { 'A.Dispatch' } else { 'B.Dispatch|A.Dispatch' }
            Assert-CoordinatorFixture ([object]::ReferenceEquals($result.Plan, $plan) -and
                @($running.Output.Result -split '\r?\n' -ceq $context).Count -eq 1 -and
                $running.Output.Result.Contains('Coverage=Complete Evaluation=Complete') -and
                $result.Decisions.Count -eq 2 -and $result.Decisions[0].Outcome -ceq 'Finding' -and
                $result.Decisions[1].Outcome -ceq 'ScopedNonfinding' -and
                ($roster.Dispatches.ToArray() -join '|') -ceq $issuer -and
                $roster.Calls.ToArray() -cnotcontains 'Unexpected' -and -not $job.Pages.TimedOut) (
                'An edit changed an issued result, the frozen revision or its issuer.'
            )
            if ($initial) {
                $firstId = $id
                $firstCollection = $result.Evidence.CollectionId
                $originalIntent = $roster.IntentA
            }
            else {
                Assert-CoordinatorFixture ($id -ne $firstId -and $result.Evidence.CollectionId -ne $firstCollection -and
                    ($job.Order.ToArray() -join '|') -ceq ($order + '|' + $order + '|proof/User')) (
                    'The fresh r9 command replayed an earlier request or changed provider calls.'
                )
                # Cross the entire admission budget after confirmation with the next proof held.
                $budget = [Diagnostics.Stopwatch]::StartNew()
                $premature = $job.Proofs.Release.Wait(5100)
                $inflight = $broker.GetCatalogProgress($admittedId)
                Assert-CoordinatorFixture (-not $premature -and $budget.ElapsedMilliseconds -ge 5000 -and
                    -not $admitted.Process.HasExited -and -not $inflight.CancellationRequested -and
                    -not $inflight.Settled -and $inflight.CatalogPopulationAttempts -eq 1 -and
                    -not $job.Proofs.Calls.ToArray()[-1].CancellationToken.IsCancellationRequested -and
                    $job.Order.Count -eq 9) 'The admission wait budget ended an already confirmed scan.'
                $job.Proofs.Release.Set()
                Assert-ForegroundExit $admitted 0 'r9 bounded' 10000
                Wait-SharedCatalogDrain $broker
                $nextResult = $broker.GetCatalogResult($admittedId)
                $nextContext = 'Profile=synthetic Scope=approved Revision={0} Collection={1}' -f $r9, $nextResult.Evidence.CollectionId
                $view = $broker.GetCatalogProgress($admittedId)
                Assert-CoordinatorFixture ($view.Settled -and $view.Admissions -eq 1 -and $view.Phase -ceq 'Completed' -and
                    $view.CleanupState -ceq 'Complete' -and $nextResult.Evidence.CollectionId -notin $firstCollection,$result.Evidence.CollectionId -and
                    @($admitted.Output.Result -split '\r?\n' -ceq $nextContext).Count -eq 1 -and
                    $admitted.Output.Result -cnotmatch 'RecoveryId=|ScanId=|Waiting|Busy' -and
                    $admitted.Output.Result.Contains('Coverage=Complete Evaluation=Complete') -and
                    ($job.Order.ToArray() -join '|') -ceq ($order + '|' + $order + '|' + $order) -and
                    ($roster.Dispatches.ToArray() -join '|') -ceq 'B.Dispatch|A.Dispatch' -and
                    $roster.Calls.ToArray() -cnotcontains 'Unexpected' -and -not $job.Proofs.TimedOut) (
                    'Released r9 waiter did not complete one distinct, fully assessed scan.'
                )
                # Lose host confirmation after startup while membership still qualifies.
                $flags = [Reflection.BindingFlags]'NonPublic,Instance'
                $route = $broker.GetType().GetField('sharedRoute', $flags).GetValue($broker)
                $check = $broker.GetType().GetMethod('Approved', $flags)
                foreach ($purpose in 'Offer', 'Admit', 'Dispatch') {
                    $arguments = [object[]]@($route, $a.Sid.Value, $purpose, $null, [Threading.CancellationToken]::None, $false)
                    $before = $selection.Witness.Reads
                    $selection.Witness.Mode = 'Missing'
                    $unsafe = $check.Invoke($broker, $arguments)
                    $selection.Witness.Mode = 'Allow'
                    Assert-CoordinatorFixture (-not $unsafe -and $check.Invoke($broker, $arguments) -and
                        $selection.Witness.Reads -eq $before + 2) 'A scan permission reused stale confirmation.'
                }
            }
            Assert-SyntheticTrace ''
        }
        catch {
            $failure = $_
            [Console]::Error.WriteLine(('Profile edits phase {0}, line {1}, {2}.' -f $phase,
                $_.InvocationInfo.ScriptLineNumber, $_.Exception.GetType().Name))
            throw
        }
        finally {
            $job.Pages.Release.Set()
            $job.Proofs.Release.Set()
            try {
                Close-ForegroundClients
                Wait-SharedCatalogDrain $broker
                $sid = if ($initial) { $a.Sid.Value } else { $b.Sid.Value }
                $script:foregroundReceipts += @(Get-ForegroundReceiptNames $broker $job.Id $sid $roster.IntentA @($running, $lostOffer) -Shared)
                if ($null -ne $admitted) {
                    $script:foregroundReceipts += @(Get-ForegroundReceiptNames $broker $job.Id $a.Sid.Value $roster.IntentA @($admitted) -Shared)
                }
            }
            catch {
                if ($null -eq $failure) { throw }
                [Console]::Error.WriteLine('Could not reconcile the profile command receipts.')
            }
            finally {
                try {
                    $broker.Dispose()
                    $script:pilotDrained = $true
                    foreach ($barrier in $roster.Held,$roster.Release,$roster.Drained) {
                        if ($null -ne $barrier) { $barrier.Dispose() }
                    }
                }
                catch {
                    if ($null -eq $failure) { throw }
                    [Console]::Error.WriteLine('Profile broker did not settle.')
                }
            }
        }
        [IO.File]::Delete($config)
    }
    $job.Pages.Entered.Dispose()
    $job.Pages.Release.Dispose()
    $job.Proofs.Entered.Dispose()
    $job.Proofs.Release.Dispose()
    $receipts = Get-IssuedFixturePair $firstId $id $admittedId
    Assert-CoordinatorFixture ($foregroundReceipts.Count -eq 3 -and
        @($foregroundReceipts | Sort-Object -Unique).Count -eq 3 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $receipts.Names }).Count -eq 0) (
        'Missing exact r7 or r9 receipt.'
    )
    Assert-OrdinaryDirectory $profileRoot
    $entries = @(Get-ChildItem -LiteralPath $profileRoot -Force)
    Assert-CoordinatorFixture ($entries.Count -eq 3 -and @($entries | Where-Object {
        $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $_.Name -cnotin @('profile.origin', $next7, $next8)
    }).Count -eq 0) 'Unexpected profile edition store contents.'

    # Local registration and independent current selection must both agree.
    function Assert-ProfilePin([guid]$Pin, $Approval, [switch]$Refuse, [switch]$RefuseHost, [switch]$ConfirmHost) {
        $registration = New-ProfileEdition $Pin
        $authority = New-OperatorRoster $job $job
        $authority.ReaderSid = $reader
        $authority.Revision = $Pin
        $authority.Approval = $Approval
        $authority.EditApprovals = $editions
        $pinned = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($Pin, $authority.Callback)
        try {
            Assert-OperatorRefusal { $pinned.EnableProfileEdits($store, $editions, $selection.Authority) } (
                'Configure the shared profile before listening.'
            )
            $null = $pinned.RegisterSharedCatalog($job.Id, $operators, $reader, $registration.Definition,
                $job.Pages.Callback, $job.Proofs.Callback, $registration.Bindings)
            $unconfigured = 'The coordinator requires approved routes and a fresh listener.'
            Assert-OperatorRefusal { $pinned.StartListening() } $unconfigured
            $missing = $false
            try { $pinned.EnableProfileEdits($store, $editions) }
            catch {
                $cause = $_.Exception.GetBaseException()
                $missing = $cause -is [ArgumentNullException] -and $cause.ParamName -ceq 'authority'
            }
            Assert-CoordinatorFixture $missing 'Local-only setup accepted an unconfirmed profile.'
            Assert-OperatorRefusal { $pinned.StartListening() } $unconfigured
            if ($Refuse) {
                Assert-PublicationRefusal { $pinned.EnableProfileEdits($store, $editions, $selection.Authority) } (
                    [IO.InvalidDataException]) 'Register the exact selected profile and revision.'
                Assert-OperatorRefusal { $pinned.StartListening() } $unconfigured
            }
            else {
                $pinned.EnableProfileEdits($store, $editions, $selection.Authority)
                Assert-CoordinatorFixture ($pinned.SelectedProfileRevision -eq $Pin) 'Profile pin changed.'
                if ($RefuseHost) {
                    $before = $selection.Witness.Reads
                    Assert-OperatorRefusal { $pinned.StartListening() } (
                        'Cannot confirm the current approved profile. Reconcile the selection before starting.'
                    )
                    Assert-CoordinatorFixture ($selection.Witness.Reads -eq $before + 1) 'Missing independent startup check.'
                }
                if ($ConfirmHost) {
                    $before = $selection.Witness.Reads
                    $pinned.StartListening()
                    Assert-CoordinatorFixture ($selection.Witness.Reads -eq $before + 1) 'Restart reused a cached approval.'
                }
            }
        }
        finally { $pinned.Dispose() }
        Assert-CoordinatorFixture ($authority.Calls.Count -eq 0 -and $authority.Dispatches.Count -eq 0) (
            'Checking the profile pin requested operator approval or dispatched a scan.'
        )
    }

    $reads = $job.Order.Count
    $earlier = Join-Path $profileRoot $next7
    $latest = Join-Path $profileRoot $next8
    $stage = Join-Path $profileRoot ([guid]::NewGuid().ToString('N') + '.stage')
    # A surviving r8-to-r9 record contradicts r7 even if the caller omits r8.
    [IO.File]::Move($earlier, $stage)
    try {
        $originalOnly = [ADAnalyzer.Assessment.CatalogApproval[]]@($editions[0])
        $skipped = [ADAnalyzer.Assessment.CatalogApproval[]]@($editions[0], $editions[2])
        foreach ($supplied in $originalOnly, $skipped, $editions) {
            Assert-PublicationRefusal {
                [ADAnalyzer.Assessment.ScanCoordinator]::ReadSelectedProfileRevision($store, $supplied)
            } ([IO.InvalidDataException]) 'The profile change history is incomplete or inconsistent.'
        }
    }
    finally { [IO.File]::Move($stage, $earlier) }

    # The same committed prefix exists before r9 publication and after loss of its final record.
    # Only an independently pinned r9 host can distinguish its expectation from this r8 prefix.
    [IO.File]::Move($latest, $stage)
    try {
        $prefix = [ADAnalyzer.Assessment.ScanCoordinator]::ReadSelectedProfileRevision($store, $editions)
        Assert-CoordinatorFixture ($prefix -eq $r8) 'An unpublished stage affected the committed selection.'
        Assert-ProfilePin $r9 $editions[2] -Refuse
        # Even the broker registration and member reader now agree with the rolled-back local copy.
        Assert-ProfilePin $r8 $editions[1] -RefuseHost
    }
    finally { [IO.File]::Move($stage, $latest) }
    $restored = [ADAnalyzer.Assessment.ScanCoordinator]::ReadSelectedProfileRevision($store, $editions)
    Assert-ProfilePin $r8 $editions[1] -Refuse
    $changed = New-ProfileEdition $r9
    $changed.Definition.Rules[0].parameters.allowNeverExpires = $true
    $selection.Witness.Substitute = [ADAnalyzer.Assessment.CatalogApproval]::Prepare(
        $ownerSid.Value, $job.Id, $r9, $reader, $changed.Definition,
        $job.Pages.Callback, $job.Proofs.Callback, $changed.Bindings)
    foreach ($mode in 'Missing', 'Error', 'Substitute') {
        $selection.Witness.Mode = $mode
        Assert-ProfilePin $r9 $editions[2] -RefuseHost
    }
    $selection.Witness.Mode = 'Allow'
    Assert-ProfilePin $r9 $editions[2]
    Assert-CoordinatorFixture ($selection.Witness.Advances -eq 2 -and $selection.Witness.Index -eq 2 -and
        $restored -eq $r9 -and $job.Order.Count -eq $reads) (
        'Profile history recovery changed the selected revision or caused a provider read.'
    )
    foreach ($file in $entries) { [IO.File]::Delete($file.FullName) }
    # The local edit survives all three interruptions. Only the host can confirm which one it accepted.
    foreach ($fault in 'Refused', 'LostReply', 'MissingReadback') {
        $selection = New-ProfileAuthority $approved
        $selection.Witness.Mode = $fault
        [ADAnalyzer.Assessment.ScanCoordinator]::InitializeProfileEdits($store, $editions[0])
        $roster = New-OperatorRoster $job $job
        $roster.Revision = $r7
        $roster.ReaderSid = $reader
        $roster.EditApprovals = $editions
        $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($r7, $roster.Callback)
        try {
            $null = $broker.RegisterSharedCatalog($job.Id, $operators, $reader, $sample.Definition,
                $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            $broker.EnableProfileEdits($store, $editions, $selection.Authority)
            $broker.StartListening()
            $edit = $broker.GetType().GetMethod('SelectRevision', [Reflection.BindingFlags]'NonPublic,Instance')
            $reply = $edit.Invoke($broker, [object[]]@($a.Sid.Value, $job.Id, $r7, $r8))
            $retry = $edit.Invoke($broker, [object[]]@($a.Sid.Value, $job.Id, $r7, $r8))
            $expectedIndex = if ($fault -ceq 'Refused') { 0 } else { 1 }
            $expectedReads = if ($fault -ceq 'MissingReadback') { 3 } else { 2 }
            Assert-CoordinatorFixture ($reply -eq 2 -and $retry -eq 0 -and $broker.SelectedProfileRevision -eq [guid]::Empty -and
                $selection.Witness.Index -eq $expectedIndex -and $selection.Witness.Advances -eq 1 -and
                $selection.Witness.Reads -eq $expectedReads -and $job.Order.Count -eq $reads) (
                "The broker settled or retried an unconfirmed edit under $fault."
            )
        }
        finally { $broker.Dispose() }
        Assert-CoordinatorFixture ([ADAnalyzer.Assessment.ScanCoordinator]::ReadSelectedProfileRevision(
            $store, $editions) -eq $r8) 'Lost the committed local transition.'
        if ($fault -cne 'LostReply') { Assert-ProfilePin $r8 $editions[1] -RefuseHost }
        if ($fault -cne 'Refused') {
            $selection.Witness.Mode = 'Allow'
            Assert-ProfilePin $r8 $editions[1] -ConfirmHost
        }
        Assert-CoordinatorFixture ($job.Order.Count -eq $reads -and $selection.Witness.Advances -eq 1) (
            'Recovery performed a provider read or replayed the edit.'
        )
        [IO.File]::Delete((Join-Path $profileRoot $next7))
        [IO.File]::Delete((Join-Path $profileRoot 'profile.origin'))
    }
    [IO.Directory]::Delete($profileRoot)
    foreach ($file in $receipts.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
}

function Test-SharedRosterRefresh {
    $first = [guid]::Empty
    # Reuse the route and revision token across two profiles. Neither identifies the approved content alone.
    $routeId = [guid]::NewGuid()
    $revisionId = [guid]::NewGuid()
    $config = Join-Path $assets 'ADAnalyzer.foreground'
    foreach ($profileName in 'synthetic', 'approved-second') {
        $initial = $first -eq [guid]::Empty
        $sample = New-SharedDetailCase
        $sample.Definition.ProfileId = $profileName
        $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
        $job.Id = $routeId
        $roster = New-OperatorRoster $job $job
        $roster.Revision = $revisionId
        $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
        $roster.DirectMembers = [string[]]@($a.Sid.Value)
        if (-not $initial) {
            # Make the real second client the last entry. A truncated registration cannot serve it.
            $members = @(1..63 | ForEach-Object { 'S-1-5-21-1-2-3-' + (2000 + $_) })
            $roster.DirectMembers = [string[]]@($members + $b.Sid.Value)
        }
        $approval = New-SharedDetailCase
        $approval.Definition.ProfileId = $profileName
        $roster.Approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $job.Id,
            $roster.Revision, $roster.ReaderSid, $approval.Definition, $job.Pages.Callback,
            $job.Proofs.Callback, $approval.Bindings)
        $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
        $script:pilotDrained = $false
        $failure = $null
        try {
            if (-not $initial) {
                $limit = $false
                try {
                    $null = $broker.RegisterSharedCatalog($job.Id, [string[]]@($roster.DirectMembers + $a.Sid.Value),
                        $roster.ReaderSid, $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
                }
                catch {
                    $errorCause = $_.Exception.GetBaseException()
                    $limit = $errorCause -is [ArgumentException] -and
                        $errorCause.Message -ceq 'Select a shared route and a bounded set of operator accounts.'
                }
                Assert-CoordinatorFixture ($limit -and $roster.DirectMembers.Length -eq 64) 'Expected 65 distinct operators to be refused.'
            }
            $plan = $broker.RegisterSharedCatalog($job.Id, $roster.DirectMembers, $roster.ReaderSid,
                $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            $roster.IntentA = $broker.GetApprovedIntent($job.Id)
            $roster.IntentB = $roster.IntentA
            if ($initial) { [IO.File]::WriteAllBytes($config, $broker.EnableSharedForeground($job.Id)) }
            $broker.StartListening()
            Assert-OperatorRefusal {
                $null = $broker.RegisterSharedCatalog([guid]::NewGuid(), [string[]]@($b.Sid.Value), $roster.ReaderSid,
                    $sample.Definition, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
            } 'Configure a distinct approved route before starting the coordinator.'
            Assert-CoordinatorFixture ($job.Order.Count -eq 0 -and $roster.Dispatches.Count -eq 0) 'Registration triggered a read.'
            if ($initial) {
                $clientA = Start-ForegroundPilotClient $a $pathA '-Profile synthetic' -SharedPhase 'initial member'
                $first = Read-SharedStart $clientA 'initial member'
                Assert-ForegroundExit $clientA 0 'initial member' 10000
                $id = $first
                $issuer = $a.Sid.Value
                $dispatch = 'A.Dispatch'
            }
            else {
                $clientB = Start-CoordinatorClient $b RefreshedMember $pathB $pathA $job.Id $first ([guid]::NewGuid())
                Wait-ControlSignal $clientB issued 60000
                Assert-CoordinatorClientExit $clientB
                $id = [guid]::ParseExact([IO.File]::ReadAllText($clientB.PhaseFile + '.issued'), 'D')
                $issuer = $b.Sid.Value
                $dispatch = 'B.Dispatch'
            }
            Wait-SharedCatalogDrain $broker
            $result = $broker.GetCatalogResult($id)
            Assert-CoordinatorFixture ([object]::ReferenceEquals($result.Plan, $plan) -and
                $plan.ProfileId -ceq $profileName -and $result.Decisions.Count -eq 2 -and
                ($job.Order.ToArray() -join '|') -ceq 'proof/User|proof/Computer|page/User/|page/Computer/' -and
                ($roster.Dispatches.ToArray() -join '|') -ceq $dispatch -and
                $roster.Calls.ToArray() -cnotcontains 'Unexpected') 'The refreshed listener changed profile or issuer.'
            $name = Get-IssuedReceiptName $broker $job.Id $issuer $roster.IntentA $id
            Assert-CoordinatorFixture ($null -ne $name) 'The authorized receipt was missing.'
            $script:foregroundReceipts += $name
            Assert-SyntheticTrace ''
        }
        catch { $failure = $_; throw }
        finally {
            try { Close-ForegroundClients }
            finally {
                try { $broker.Dispose(); $script:pilotDrained = $true }
                catch {
                    if ($null -eq $failure) { throw }
                    [Console]::Error.WriteLine('The registration did not drain during cleanup.')
                }
            }
        }
        if ($initial) { [IO.File]::Delete($config) }
    }
    $pair = Get-IssuedFixturePair $first $id
    Assert-CoordinatorFixture (@($foregroundReceipts | Sort-Object -Unique).Count -eq 2 -and
        @($foregroundReceipts | Where-Object { $_ -cnotin $pair.Names }).Count -eq 0) 'Lost a receipt during turnover.'
    foreach ($file in $pair.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
}

function Test-RestrictedOperators {
    $left = New-CoordinatorDomainRoute ([guid]::NewGuid()) 2
    $right = New-CoordinatorDomainRoute ([guid]::NewGuid()) 3
    Assert-OperatorMode $left $right $true
    $roster = New-OperatorRoster $left $right
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
    $first = $second = $failure = $null
    $script:pilotDrained = $false
    $phase = 'register'
    try {
        $roster.Held = [Threading.ManualResetEventSlim]::new()
        $roster.Release = [Threading.ManualResetEventSlim]::new()
        $roster.Drained = [Threading.CountdownEvent]::new(1)
        $broker.RegisterScan($left.Id, $a.Sid.Value, $left.Assessment, $left.Plan, $left.Credential)
        $broker.RegisterScan($right.Id, $b.Sid.Value, $right.Assessment, $right.Plan, $right.Credential)
        $roster.IntentA = $broker.GetApprovedIntent($left.Id)
        $roster.IntentB = $broker.GetApprovedIntent($right.Id)
        Assert-CoordinatorFixture ($roster.IntentA -and $roster.IntentB -and $roster.IntentA -cne $roster.IntentB) (
            'Independent operator approvals need distinct scopes.'
        )
        $privateRoute = New-CoordinatorFixtureRoute A ([DateTimeOffset]::UtcNow)
        $privateStore = [ADAnalyzer.Assessment.CheckpointProfile]::new($checkpointA)
        foreach ($resume in $false, $true) {
            Assert-OperatorRefusal {
                $broker.RegisterCheckpoint($privateRoute.Id, $a.Sid.Value, $privateRoute.Assessment, $privateRoute.Plan,
                    $privateRoute.CheckpointRequest, $privateStore, $resume, $privateRoute.Credential)
            } 'Private checkpoints require an owner-only coordinator.'
        }
        Assert-EmptyCheckpointStore $checkpointA
        $broker.StartListening()
        $first = Start-CoordinatorClient $a RestrictedOwner $pathA $pathB $left.Id ([guid]::NewGuid()) $right.Id
        Wait-ControlSignal $first ready
        Assert-RosterReads ''
        $steps = [Collections.Generic.List[string]]::new()
        foreach ($stage in 'Offer', 'DiscloseOffer', 'Confirm', 'Admit') {
            $steps.Add('A.' + $stage)
            $roster.Mode = if ($stage -ceq 'Confirm') { 'Allow' } else { 'RemoveAt' + $stage }
            Send-ControlSignal $first $stage
            if ($stage -ceq 'Confirm') {
                Wait-ControlSignal $first recording
                $roster.Mode = 'Removed'
                Send-ControlSignal $first withdrawn
            }
            Wait-ControlSignal $first ($stage + 'Done')
            Assert-RosterReads ($steps -join '|')
            Assert-SyntheticTrace ''
            Assert-CoordinatorFixture (-not [IO.File]::Exists($issuedActive) -and
                [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) 'Refused authority charged a request.'
        }

        $phase = 'denied dispatch'
        $roster.Mode = 'RemoveAtDispatch'
        Send-ControlSignal $first rejectDispatch
        Wait-ControlSignal $first failedDispatch
        $failedId = [guid]::ParseExact([IO.File]::ReadAllText($first.PhaseFile + '.failed'), 'D')
        $trace = $roster.Calls.ToArray() -join '|'
        Assert-CoordinatorFixture ($trace -cmatch ('^A[.]Offer[|]A[.]DiscloseOffer[|]A[.]Confirm[|]A[.]Admit[|]A[.]Disclose[|]' +
            '(A[.]Status[|](A[.]Disclose[|])?)*A[.]Status[|]A[.]Disclose$') -and
            ($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch' -and
            $null -eq $broker.GetScanResult($failedId) -and -not [IO.File]::Exists($issuedActive) -and
            [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 1) 'The denied dispatch lost its receipt.'
        Assert-RosterReads $trace
        Assert-SyntheticTrace ''

        $phase = 'held operator page'
        [ScanCoordinatorFixtureState]::HoldNextDomainPage()
        try {
            $roster.Mode = 'Allow'
            Send-ControlSignal $first start
            Wait-ControlSignal $first started
            $leftId = [guid]::ParseExact([IO.File]::ReadAllText($first.PhaseFile + '.issued'), 'D')
            Assert-RosterReads 'A.Offer|A.DiscloseOffer|A.Confirm|A.Admit|A.Disclose'
            Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) 'Missing operator page.'
            Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
            $reserved = [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive))
            # Both clients are on the synthetic direct roster. The route still belongs to A.
            $phase = 'restricted peer refusal during held page'
            $peer = Start-CoordinatorClient $b RestrictedPeer $pathB $pathA $left.Id $leftId $right.Id
            Assert-CoordinatorClientExit $peer
            Assert-RosterReads ''
            Assert-IsolatedClientStreams @($first, $peer)
            $phase = 'owner control during held page'
            Send-ControlSignal $first held
            Wait-ControlSignal $first qualified
            Assert-RosterReads 'A.Status|A.Disclose'

            foreach ($mode in 'Replay','OtherGroup','OtherRoute','OtherRevision','OtherIntent','Stale','Future',
                'Indirect','Partial','Malformed','Missing','Unavailable','RemoveAtDisclose') {
                $roster.Mode = $mode
                Send-ControlSignal $first $mode
                Wait-ControlSignal $first ($mode + 'Done')
                if ($mode -ceq 'RemoveAtDisclose') { Assert-RosterReads 'A.Status|A.Disclose' }
                else { Assert-RosterReads 'A.Status' }
            }
            $roster.Mode = 'Removed'
            Send-ControlSignal $first revoked
            Wait-ControlSignal $first refused
            Assert-RosterReads 'A.Status|A.Cancel'
            $phase = 'held private cancellation approval'
            $flags = [Reflection.BindingFlags]'NonPublic,Instance'
            $pool = $broker.GetType().GetField('approvals', $flags).GetValue($broker)
            Assert-CoordinatorFixture ($pool.GetType().GetField('budget', $flags).GetValue($pool) -eq 5000) (
                'Private cancellation must retain its own five-second authorization deadline.'
            )
            $roster.Mode = 'HoldCancelA'
            $roster.Drained.Reset(2)
            Send-ControlSignal $first lateCancel
            Assert-CoordinatorFixture ($roster.Held.Wait(4500)) 'Private Cancel missed the held authority.'
            Wait-ControlSignal $first lateDenied 12000
            Assert-RosterReads 'A.Cancel|A.Status|A.Disclose'
            Wait-ApprovalCharge $broker 1
            $phase = 'public cancellation with a held reader'
            $roster.Held.Reset()
            Send-ControlSignal $first publicHeld
            Assert-CoordinatorFixture ($roster.Held.Wait(4500)) 'Private client did not reach the held reader.'
            Wait-ControlSignal $first publicReconciled 12000
            Assert-RosterReads 'A.Cancel|A.Status|A.Disclose'
            Wait-ApprovalCharge $broker 2
            Assert-CoordinatorFixture (-not $roster.Release.IsSet -and -not $roster.Drained.IsSet -and
                -not $roster.TimedOut -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $reserved -and
                [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 1) (
                'Private Cancel changed the held reservation or relinquished its late reader.'
            )
            Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
            $roster.Release.Set()
            Assert-CoordinatorFixture ($roster.Drained.Wait(4500) -and -not $roster.TimedOut) 'Late private grant did not drain.'
            Wait-ApprovalCharge $broker 0

            # The original owner checks Status after the late positive grant. Keep the
            # next valid private Cancel pending beyond the shorter shared grant limit.
            $phase = 'timely private cancellation approval'
            $roster.Held.Reset()
            $roster.Release.Reset()
            $roster.Drained.Reset(1)
            Send-ControlSignal $first restored
            Assert-CoordinatorFixture ($roster.Held.Wait(4500)) 'Missing the new private cancellation request.'
            $delay = [Diagnostics.Stopwatch]::StartNew()
            while ($delay.ElapsedMilliseconds -lt 1250) { [Threading.Thread]::Sleep(10) }
            $roster.Release.Set()
            Wait-ControlSignal $first cancelled
            Assert-CoordinatorFixture ($roster.Drained.IsSet -and -not $roster.TimedOut) 'The timely reader did not drain.'
            Wait-ApprovalCharge $broker 0
            $roster.Mode = 'Allow'
            Assert-RosterReads 'A.Status|A.Disclose|A.Cancel|A.Disclose'
            # Denying the reply to an explicit repeat cannot undo a cancellation.
            $roster.Mode = 'RemoveAtDisclose'
            Send-ControlSignal $first withholdDisclosure
            Wait-ControlSignal $first withheld
            Assert-RosterReads 'A.Cancel|A.Disclose'
            $roster.Mode = 'Allow'
            Send-ControlSignal $first reconfirm
            Wait-ControlSignal $first confirmedCancel
            Assert-RosterReads 'A.Status|A.Disclose'
            Wait-ApprovalCharge $broker 0
            Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
            Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($issuedActive)) -ceq $reserved -and
                [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 1) 'The held operation lost its reservation.'
        }
        finally {
            $roster.Release.Set()
            [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
        }

        $phase = 'cancelled operator settlement'
        Send-ControlSignal $first settled
        Wait-ControlSignal $first verified
        $trace = $roster.Calls.ToArray() -join '|'
        Assert-CoordinatorFixture ($trace -cmatch '^(A[.]Status[|](A[.]Disclose[|])?)*A[.]Status[|]A[.]Disclose$') (
            'The settled owner receipt was not reauthorized.'
        )
        Assert-RosterReads $trace
        $roster.Mode = 'Removed'
        Send-ControlSignal $first retired
        Assert-CoordinatorClientExit $first
        Assert-RosterReads 'A.Status'
        Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'

        $roster.Mode = 'Allow'
        $phase = 'independent operator completion'
        $second = Start-CoordinatorClient $b IssuedAccepted $pathB $pathA $right.Id ([guid]::NewGuid()) $leftId
        Assert-CoordinatorClientExit $second
        $rightId = [guid]::ParseExact([IO.File]::ReadAllText($second.PhaseFile + '.issued'), 'D')
        $trace = $roster.Calls.ToArray() -join '|'
        Assert-CoordinatorFixture ($trace -cmatch ('^B[.]Offer[|]B[.]DiscloseOffer[|]B[.]Confirm[|]B[.]Admit[|]B[.]Disclose[|]' +
            '(B[.]Status[|](B[.]Disclose[|])?)*B[.]Status[|]B[.]Disclose$') -and
            $leftId -ne $rightId -and $null -ne $broker.GetScanResult($rightId)) (
            'Second direct operator did not complete on the independently approved route.'
        )
        Assert-RosterReads $trace
        Assert-SyntheticTrace ('Domain.Identity|Domain.Page1|' + $issuedTrace)
    }
    catch {
        $failure = $_
        [Console]::Error.WriteLine(('Restricted operators failed in {0} at line {1}. Dispatch count {2}.' -f
            $phase, $_.InvocationInfo.ScriptLineNumber, $roster.Dispatches.Count))
        throw
    }
    finally {
        if ($null -ne $failure) {
            # The held page was released above. Preserve the primary error while the journal settles.
            try {
                Wait-SharedCatalogDrain $broker
                $script:foregroundReceipts = @(foreach ($entry in $first, $second) {
                    if ($null -eq $entry) { continue }
                    $source = if ($entry -eq $first) { $left } else { $right }
                    $intent = if ($entry -eq $first) { $roster.IntentA } else { $roster.IntentB }
                    foreach ($suffix in '.failed', '.issued') {
                        $file = [IO.FileInfo]::new($entry.PhaseFile + $suffix)
                        if (-not $file.Exists -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                            $file.Length -ne 36) { continue }
                        $issued = [guid]::ParseExact([IO.File]::ReadAllText($file.FullName), 'D')
                        Get-IssuedReceiptName $broker $source.Id $entry.Sid $intent $issued
                    }
                })
            }
            catch { [Console]::Error.WriteLine('Restricted operator receipts remain unverified.') }
        }
        try { $broker.Dispose(); $script:pilotDrained = $true }
        catch {
            if ($null -eq $failure) { throw }
            [Console]::Error.WriteLine('Restricted operator shutdown did not settle.')
        }
        if ($script:pilotDrained) {
            foreach ($barrier in $roster.Held, $roster.Release, $roster.Drained) {
                if ($null -ne $barrier) { $barrier.Dispose() }
            }
        }
    }

    $originalIntent = $roster.IntentB
    foreach ($mode in 'RestrictedCurrent', 'RestrictedPrevious') {
        if ($mode -ceq 'RestrictedPrevious') { $roster.Revision = [guid]::NewGuid() }
        $reopened = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($roster.Revision, $roster.Callback)
        try {
            $reopened.RegisterScan($right.Id, $b.Sid.Value, $right.Assessment, $right.Plan, $right.Credential)
            $roster.IntentB = $reopened.GetApprovedIntent($right.Id)
            Assert-CoordinatorFixture (($roster.IntentB -ceq $originalIntent) -eq ($mode -ceq 'RestrictedCurrent')) (
                'The operator approval revision did not bind the retained route.'
            )
            $reopened.StartListening()
            Assert-CoordinatorClientExit (Start-CoordinatorClient $b $mode $pathB $pathA $right.Id $rightId $leftId)
            if ($mode -ceq 'RestrictedCurrent') { Assert-RosterReads 'B.Status|B.Disclose' }
            else { Assert-RosterReads '' }
            Assert-SyntheticTrace ('Domain.Identity|Domain.Page1|' + $issuedTrace)
        }
        finally { $reopened.Dispose() }
    }

    Assert-CoordinatorFixture (($roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch|A.Dispatch|B.Dispatch') (
        'A worker missed or repeated its independent dispatch check.'
    )
    $pair = Get-IssuedFixturePair $leftId $rightId $failedId
    foreach ($file in $pair.Files) { [IO.File]::Delete($file.FullName) }
    [IO.Directory]::Delete($storagePath)
}

function Add-IssuedHistory([guid]$Batch, [guid]$Existing, $Names, [int]$ExpectedTotal) {
    # Seed only intervening history. Real packaged clients take both boundary slots and the next request.
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $assembly = [ADAnalyzer.Assessment.ScanCoordinator].Assembly
    $journalType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorJournal', $true)
    $requestType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorRequest', $true)
    $recordType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorRecord', $true)
    $storeType = $assembly.GetType('ADAnalyzer.Assessment.CheckpointStore', $true)
    $construct = $requestType.GetConstructor($instance, $null, [type[]]@([guid], [guid], [string], [byte[]]), $null)
    $record = $recordType.GetConstructors($instance)[0]
    $encode = $journalType.GetMethod('Encode', $instance)
    $protect = $storeType.GetMethod('EnsureProtected', $static)
    $profile = [ADAnalyzer.Assessment.CheckpointProfile]::new($storagePath)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $constructor = $journalType.GetConstructor($instance, $null, [type[]]@([ADAnalyzer.Assessment.CheckpointProfile]), $null)
    $journal = $constructor.Invoke([object[]]@($profile))
    try {
        $directory = $journalType.GetField('directory', $instance).GetValue($journal)
        Assert-CoordinatorFixture ($journalType.GetField('current', $instance).GetValue($journal) -eq $Batch -and
            $journalType.GetField('receipts', $instance).GetValue($journal) -eq $ExpectedTotal) (
            'Refused to seed an unexpected issued history.'
        )
        $source = $journalType.GetMethod('FindCompleted', $instance).Invoke($journal, [object[]]@($Existing))
        $original = $recordType.GetField('Request', $instance).GetValue($source)
        $intent = $requestType.GetField('Intent', $instance).GetValue($original)
        $progress = $recordType.GetField('Progress', $instance).GetValue($source)
        Assert-CoordinatorFixture ($progress.Phase -ceq 'Completed' -and
            $requestType.GetField('Route', $instance).GetValue($original) -eq $issuedRoute.Id -and
            $requestType.GetField('OperatorSid', $instance).GetValue($original) -ceq $b.Sid.Value) (
            'The receipt seed did not use the actual confirmed route and identity.'
        )
        while ($Names.Count -lt 8191) {
            $id = [guid]::NewGuid()
            $name = 'complete-' + $Batch.ToString('N') + '-' + $id.ToString('N') + '.receipt'
            if (-not $knownIds.Add($id) -or -not $Names.Add($name)) { throw 'Repeated fixture receipt.' }
            $request = $construct.Invoke([object[]]@($id, $issuedRoute.Id, $b.Sid.Value, $intent))
            $terminal = $record.Invoke([object[]]@($request, $progress, $null, $false, $null))
            $bytes = $encode.Invoke($journal, [object[]]@($terminal))
            $protect.Invoke($null, [object[]]@($directory, $name, $bytes, 512))
        }
    }
    finally { $journal.Dispose() }
    Write-Host ('Issued protected history to {0} lease incl open ms {1}' -f ($ExpectedTotal - ($ExpectedTotal % 8192) + 8191), $watch.ElapsedMilliseconds)
}

function Start-IssuedFixtureBroker {
    $broker = [ADAnalyzer.Assessment.ScanCoordinator]::new()
    try {
        $broker.RegisterScan($issuedRoute.Id, $b.Sid.Value, $issuedRoute.Assessment, $issuedRoute.Plan, $issuedRoute.Credential)
        $broker.StartListening()
        $broker
    }
    catch {
        $broker.Dispose()
        throw
    }
}

function Invoke-IssuedScan($Broker, [guid]$Batch, $Names) {
    $client = Start-CoordinatorClient $b IssuedAccepted $pathB $pathA $issuedRoute.Id ([guid]::NewGuid()) $lostId
    Assert-CoordinatorClientExit $client
    $id = [guid]::ParseExact([IO.File]::ReadAllText($client.PhaseFile + '.issued'), 'D')
    $name = 'complete-' + $Batch.ToString('N') + '-' + $id.ToString('N') + '.receipt'
    Assert-CoordinatorFixture ($knownIds.Add($id) -and $Names.Add($name) -and $null -ne $Broker.GetScanResult($id) -and
        [IO.File]::Exists([IO.Path]::Combine($storagePath, $name)) -and
        -not [IO.File]::Exists($issuedActive)) 'A confirmed request was repeated or settled outside its batch.'
    $id
}

function Invoke-IssuedTurnover($Broker, [guid]$Probe, [int]$Total) {
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $journal = $Broker.GetType().GetField('journal', $instance).GetValue($Broker)
    $directory = $journal.GetType().GetField('directory', $instance).GetValue($journal)
    $storage = $directory.GetType().GetField('gate', $instance).GetValue($directory)
    $taskField = $Broker.GetType().GetField('turnover', $instance)
    Assert-CoordinatorFixture ($journal.GetType().GetField('receipts', $instance).GetValue($journal) -eq $Total -and
        [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq $Total -and
        -not [IO.File]::Exists($issuedActive)) 'The physical batch boundary was not reached.'
    $barrier = @{
        Ready = [Threading.ManualResetEventSlim]::new()
        Resume = [Threading.ManualResetEventSlim]::new()
        Delay = $null
    }
    try {
        $barrier.Delay = [ScanCoordinatorFixtureState]::HoldJournal($storage, $barrier.Ready, $barrier.Resume)
        Assert-CoordinatorFixture ($barrier.Ready.Wait(6000)) 'The batch barrier did not arm.'
        $fullClient = Start-CoordinatorClient $b IssuedFull $pathB $pathA $issuedRoute.Id $Probe $abandoned
        Wait-ControlSignal $fullClient busy
        $task = $taskField.GetValue($Broker)
        Send-ControlSignal $fullClient go
        Assert-CoordinatorClientExit $fullClient
        $ticks = [IO.File]::ReadAllText($fullClient.PhaseFile + '.ticks')
        Assert-CoordinatorFixture ($ticks -cmatch '^[0-9]+[|][0-9]+$' -and
            $null -ne $task -and [object]::ReferenceEquals($task, $taskField.GetValue($Broker)) -and
            -not $task.IsCompleted -and -not $barrier.Delay.IsCompleted -and
            -not [IO.File]::Exists($issuedActive)) 'Busy was not bound to a retained turnover owner.'
        Assert-SyntheticTrace $expectedIssuedTrace
    }
    finally { Close-HistoryBarrier $barrier }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Assert-CoordinatorFixture ([Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($task), 600000) -eq 0 -and
        [object]::ReferenceEquals($task, $taskField.GetValue($Broker)) -and -not [IO.File]::Exists($issuedActive)) (
        'A batch turnover did not drain once or started work without a new confirmation.'
    )
    Write-Host ('Issued turnover count {0} drain ms {1} private bytes {2} Busy/Status ticks {3}' -f
        $Total, $watch.ElapsedMilliseconds, (Get-BrokerPrivateBytes), $ticks)
    Assert-SyntheticTrace $expectedIssuedTrace
    $read = $journal.GetType().GetMethod('ReadBatchIds', [Reflection.BindingFlags]'NonPublic,Static')
    $head = $read.Invoke($null, [object[]]@($directory, 'coordinator.batches'))
    $move = $read.Invoke($null, [object[]]@($directory, 'coordinator.turnover'))
    if ($Total -eq 8192) {
        $null = $task.GetAwaiter().GetResult()
        Assert-CoordinatorFixture ($null -eq $move -and $head[0] -eq $batch -and
            $head[1] -ne $batch -and $head[1] -ne [guid]::Empty) 'The first protected batch was lost.'
    }
    else {
        Assert-CoordinatorFixture $task.IsFaulted 'A locked retirement unexpectedly succeeded.'
        Assert-CoordinatorFixture ($task.Exception.InnerExceptions.Count -eq 1) 'Multiple retirement faults.'
        $cause = $task.Exception.InnerException.GetBaseException()
        Assert-CoordinatorFixture ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 32 -and
            $null -ne $move -and $move[0] -eq $batch -and $move[1] -eq $secondBatch -and
            $head[0] -eq $secondBatch -and $head[1] -eq $move[2] -and [IO.File]::Exists($heldReceipt)) (
            'The retirement failure did not preserve the locked receipt and its authenticated turnover witness.'
        )
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedFault $pathB $pathA $issuedRoute.Id $Probe $abandoned)
        Assert-CoordinatorFixture ([object]::ReferenceEquals($task, $taskField.GetValue($Broker))) 'A failed retirement was retried.'
    }
    $head[1]
}

function Invoke-IndependentHistoryFill([string]$ProgramData, [scriptblock]$CheckSave) {
    # Seed only the legacy journal here. It has no listener, provider or shared scan slot.
    # A private runspace owns the legacy journal, a different ACL root and its cleanup.
    $shell = [PowerShell]::Create()
    try {
        $null = $shell.AddScript('param($ProgramData, $ownerSid)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = "Stop"').AddArgument($ProgramData).AddArgument($ownerSid)
        foreach ($name in 'Assert-CoordinatorFixture','Assert-OrdinaryDirectory','New-CoordinatorDirectory','Assert-PhysicalReceiptCapacity') {
            $body = (Get-Item -LiteralPath ('Function:\' + $name)).Definition
            $null = $shell.AddStatement().AddScript("function $name {`n$body`n}")
        }
        $null = $shell.AddStatement().AddScript('Assert-PhysicalReceiptCapacity $ProgramData')
        $running = $shell.BeginInvoke()
        $failure = $null
        try { & $CheckSave }
        catch { $failure = $_ }
        try {
            $receipt = $shell.EndInvoke($running)
            Assert-CoordinatorFixture (-not $shell.HadErrors -and $receipt.Count -eq 1 -and
                $receipt[0] -cmatch '^Protected receipt boundary issueMs=[0-9]+ reopenMs=[0-9]+ cleanupMs=[0-9]+$') (
                'Unexpected boundary receipt. Outputs={0}, errors={1}.' -f $receipt.Count, $shell.Streams.Error.Count
            )
            $receipt[0]
        }
        catch {
            if ($null -eq $failure) { throw }
            throw [AggregateException]::new('Both the Save checks and the legacy history check failed.', [Exception[]]@($failure.Exception, $_.Exception))
        }
        if ($null -ne $failure) { throw $failure }
    }
    finally { $shell.Dispose() }
}

function Assert-PhysicalReceiptCapacity([string]$ProgramData) {
    # The owning fixture has already verified the disposable Windows host and runner identity.
    $limit = 16384
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($ProgramData))
    # Leave one extra protected-record size per receipt for allocation and staging.
    Assert-CoordinatorFixture ($volume.AvailableFreeSpace -ge (2 * $limit * 8KB)) (
        'Insufficient disposable space to qualify the protected receipt ceiling.'
    )
    $root = Join-Path $ProgramData ('ADAnalyzer.ScanCoordinator.Fixture-' + [guid]::NewGuid().ToString('N'))
    $owned = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $null = $owned.Add('coordinator.ready')
    $null = $owned.Add('scan.lease')
    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $assembly = [ADAnalyzer.Assessment.ScanCoordinator].Assembly
    $journalType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorJournal', $true)
    $requestType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorRequest', $true)
    $phaseType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorPhase', $true)
    $recordType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorRecord', $true)
    $constructRequest = $requestType.GetConstructor(
        $instance, $null, [type[]]@([guid], [guid], [string], [byte[]]), $null
    )
    $constructRecord = $recordType.GetConstructors($instance)[0]
    $completed = [ADAnalyzer.Assessment.CoordinatorProgress].GetConstructors($instance)[0].Invoke(
        [object[]]@([Enum]::Parse($phaseType, 'Completed'), 3, $false, $false)
    )
    $constructor = $journalType.GetConstructor(
        $instance, $null, [type[]]@([ADAnalyzer.Assessment.CheckpointProfile]), $null
    )
    $reserve = $journalType.GetMethod('Reserve', $instance)
    $issue = $journalType.GetMethod('WriteTerminal', $instance)
    $find = $journalType.GetMethod('FindCompleted', $instance)
    $capacity = $journalType.GetProperty('HasReceiptCapacity', $instance)
    $count = $journalType.GetField('receipts', $instance)
    $route = [guid]::NewGuid()
    $intent = [byte[]]::new(32)
    $journal = $null
    $scenarioError = $null
    New-CoordinatorDirectory $root @() $null
    try {
        $profile = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
        # Reflection returns a null object for each void call. Only emit the boundary receipt.
        $null = $journalType.GetMethod('Initialize', $static).Invoke($null, [object[]]@($profile))
        $journal = $constructor.Invoke([object[]]@($profile))
        # Use the real protected terminal writer to seed the old history without provider calls.
        $timer = [Diagnostics.Stopwatch]::StartNew()
        for ($n = 1; $n -le $limit; $n++) {
            $id = [guid]::NewGuid()
            if ($n -eq 1) { $first = $id }
            $request = $constructRequest.Invoke([object[]]@($id, $route, $ownerSid.Value, $intent))
            Assert-CoordinatorFixture ($owned.Add('complete-' + $id.ToString('N') + '.receipt')) (
                'The fixture selected a duplicate synthetic receipt.'
            )
            if ($n -eq $limit) {
                Assert-CoordinatorFixture ($count.GetValue($journal) -eq ($limit - 1) -and
                    $capacity.GetValue($journal, $null)) 'The last receipt slot was lost.'
                $null = $reserve.Invoke($journal, [object[]]@($request, $null))
                $null = $journalType.GetMethod('Complete', $instance).Invoke($journal, [object[]]@($completed))
            }
            else {
                $record = $constructRecord.Invoke([object[]]@($request, $completed, $null, $false, $null))
                $null = $issue.Invoke($journal, [object[]]@($record))
            }
        }
        $issueMs = $timer.ElapsedMilliseconds
        $nextId = [guid]::NewGuid()
        Assert-CoordinatorFixture (-not $owned.Contains('complete-' + $nextId.ToString('N') + '.receipt')) (
            'The refusal request must be distinct from all previous receipts.'
        )
        $next = $constructRequest.Invoke([object[]]@($nextId, $route, $ownerSid.Value, $intent))
        foreach ($reopen in $false, $true) {
            if ($reopen) {
                $journal.Dispose()
                $timer.Restart()
                $journal = $constructor.Invoke([object[]]@($profile))
                $reopenMs = $timer.ElapsedMilliseconds
            }
            $full = $false
            try { $null = $reserve.Invoke($journal, [object[]]@($next, $null)) }
            catch {
                $cause = $_.Exception.GetBaseException()
                $full = $cause -is [InvalidOperationException] -and
                    $cause.Message -ceq 'The coordinator cannot admit another operation.'
            }
            Assert-CoordinatorFixture ($full -and $count.GetValue($journal) -eq $limit -and
                -not $capacity.GetValue($journal, $null) -and -not [IO.File]::Exists((Join-Path $root 'coordinator.active'))) (
                'A full protected receipt history did not refuse admission.'
            )
            foreach ($prior in $first, $id) {
                $terminal = $find.Invoke($journal, [object[]]@($prior))
                $progress = $recordType.GetField('Progress', $instance).GetValue($terminal)
                Assert-CoordinatorFixture ($progress.Phase -ceq 'Completed' -and $progress.DirectoryReadAttempts -eq 3) (
                    'A full protected history lost a terminal receipt.'
                )
            }
        }
    }
    catch {
        $scenarioError = $_.Exception
        throw
    }
    finally {
        try {
            $drain = [Diagnostics.Stopwatch]::StartNew()
            if ($null -ne $journal) { $journal.Dispose() }
            Assert-OrdinaryDirectory $root
            $entries = [IO.Directory]::GetFileSystemEntries($root)
            foreach ($entry in $entries) {
                Assert-CoordinatorFixture ($owned.Contains([IO.Path]::GetFileName($entry)) -and
                    -not ([IO.File]::GetAttributes($entry) -band
                        ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory))) (
                    'Unexpected child in the controlled receipt store. Preserve it for recovery.'
                )
            }
            foreach ($entry in $entries) { [IO.File]::Delete($entry) }
            [IO.Directory]::Delete($root)
            $drain.Stop()
        }
        catch {
            if ($null -ne $scenarioError) {
                throw [AggregateException]::new('Receipt boundary and cleanup failed.', [Exception[]]@($scenarioError, $_.Exception))
            }
            throw
        }
    }
    'Protected receipt boundary issueMs={0} reopenMs={1} cleanupMs={2}' -f $issueMs, $reopenMs, $drain.ElapsedMilliseconds
}

function Assert-ScheduledStorageCutover([string]$ProgramData, [bool]$RetireLegacySeal) {
    $root = Join-Path $ProgramData ('ADAnalyzer.ScanCoordinator.Fixture-' + [guid]::NewGuid().ToString('N'))
    $requestId = [guid]::NewGuid()
    $receiptName = 'complete-' + $requestId.ToString('N') + '.receipt'
    New-CoordinatorDirectory $root @() $null
    $cutoverStores.Add(@{ Root = $root; Receipt = $receiptName })

    $static = [Reflection.BindingFlags]'NonPublic,Static'
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $assembly = [ADAnalyzer.Assessment.ScanCoordinator].Assembly
    $journalType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorJournal', $true)
    $storeType = $assembly.GetType('ADAnalyzer.Assessment.CheckpointStore', $true)
    $requestType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorRequest', $true)
    $phaseType = $assembly.GetType('ADAnalyzer.Assessment.CoordinatorPhase', $true)
    $profile = [ADAnalyzer.Assessment.CheckpointProfile]::new($root)
    $constructor = $journalType.GetConstructor($instance, $null, [type[]]@($profile.GetType()), $null)
    $initialize = $journalType.GetMethod('Initialize', $static)
    $initialize.Invoke($null, [object[]]@($profile))

    $request = $requestType.GetConstructor(
        $instance, $null, [type[]]@([guid], [guid], [string], [byte[]]), $null
    ).Invoke(
        [object[]]@($requestId, [guid]::NewGuid(), $ownerSid.Value, [byte[]]::new(32))
    )
    $completed = [ADAnalyzer.Assessment.CoordinatorProgress].GetConstructors($instance)[0].Invoke(
        [object[]]@([Enum]::Parse($phaseType, 'Completed'), 3, $false, $false)
    )
    $journal = $constructor.Invoke([object[]]@($profile))
    try {
        $journalType.GetMethod('Reserve', $instance).Invoke($journal, [object[]]@($request, $null))
        $complete = $journalType.GetMethod('Complete', $instance)
        if (-not $RetireLegacySeal) {
            $complete.Invoke($journal, [object[]]@($completed))
        }
        else {
            # The terminal write succeeds, then the reservation retirement loses a real sharing race.
            $activePath = Join-Path $root 'coordinator.active'
            $receiptPath = Join-Path $root $receiptName
            $activeBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath))
            Assert-CoordinatorFixture (-not [IO.File]::Exists($receiptPath)) 'The reservation was already receipted.'
            $held = [IO.File]::Open($activePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $retirementBlocked = $false
                try { $complete.Invoke($journal, [object[]]@($completed)) }
                catch {
                    $cause = $_.Exception.GetBaseException()
                    $retirementBlocked = $cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 32
                }
                $outstanding = $journalType.GetProperty('Outstanding', $instance)
                $counter = $journalType.GetField('receipts', $instance)
                Assert-CoordinatorFixture ($retirementBlocked -and $null -ne $outstanding.GetValue($journal, $null) -and
                    $counter.GetValue($journal) -eq 1 -and [IO.File]::Exists($receiptPath) -and
                    [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath)) -ceq $activeBytes) (
                    'The failed reservation retirement was hidden or dropped the active claim.'
                )
                $beforeReopen = [Convert]::ToBase64String([IO.File]::ReadAllBytes($receiptPath))
                $secondOwnerDenied = $false
                try {
                    $unexpected = $constructor.Invoke([object[]]@($profile))
                    $unexpected.Dispose()
                }
                catch {
                    $secondOwnerDenied = $_.Exception.GetBaseException().Message -ceq
                        'This machine already has a coordinator storage owner.'
                }
                Assert-CoordinatorFixture $secondOwnerDenied 'A second journal opened during uncertain retirement.'
            }
            finally { $held.Dispose() }
            $previousOwner = $journal
            $journal.Dispose()
            $journal = $constructor.Invoke([object[]]@($profile))
            $staleRefused = $false
            try { $complete.Invoke($previousOwner, [object[]]@($completed)) }
            catch { $staleRefused = $_.Exception.GetBaseException() -is [ObjectDisposedException] }
            Assert-CoordinatorFixture ($staleRefused -and $null -eq $outstanding.GetValue($journal, $null) -and
                -not [IO.File]::Exists($activePath) -and $counter.GetValue($journal) -eq 1 -and
                [Convert]::ToBase64String([IO.File]::ReadAllBytes($receiptPath)) -ceq $beforeReopen) (
                'Recovery lost or rewrote the terminal receipt or left a matching reservation active.'
            )

            # Inject only the capacity counter. No retention, expiry or generation authority is implied.
            $capacity = $journalType.GetProperty('HasReceiptCapacity', $instance)
            $other = $requestType.GetConstructor(
                $instance, $null, [type[]]@([guid], [guid], [string], [byte[]]), $null
            ).Invoke(
                [object[]]@([guid]::NewGuid(), [guid]::NewGuid(), $ownerSid.Value, [byte[]]::new(32))
            )
            $originalCount = $counter.GetValue($journal)
            try {
                $counter.SetValue($journal, 16383)
                Assert-CoordinatorFixture ($capacity.GetValue($journal, $null)) 'The final receipt slot was not available.'
                $counter.SetValue($journal, 16384)
                $full = $false
                try { $journalType.GetMethod('Reserve', $instance).Invoke($journal, [object[]]@($other, $null)) }
                catch {
                    $full = $_.Exception.GetBaseException().Message -ceq 'The coordinator cannot admit another operation.'
                }
                $terminal = $journalType.GetMethod('FindCompleted', $instance).Invoke($journal, [object[]]@($requestId))
                Assert-CoordinatorFixture ($full -and -not $capacity.GetValue($journal, $null) -and $null -ne $terminal -and
                    $null -eq $outstanding.GetValue($journal, $null) -and -not [IO.File]::Exists($activePath) -and
                    [Convert]::ToBase64String([IO.File]::ReadAllBytes($receiptPath)) -ceq $beforeReopen) (
                    'Exhaustion admitted a new operation or made an existing receipt unavailable.'
                )
            }
            finally { $counter.SetValue($journal, $originalCount) }
        }
    }
    finally {
        $journal.Dispose()
    }

    $receiptPath = Join-Path $root $receiptName
    $legacyReceipt = [Convert]::ToBase64String([IO.File]::ReadAllBytes($receiptPath))
    $directory = $profile.GetType().GetMethod('OpenCoordinatorRoot', $instance).Invoke($profile, $null)
    try {
        $directoryType = $directory.GetType()
        $lease = $directoryType.GetMethod('TryAcquireScanLease', $instance).Invoke($directory, [object[]]@($true))
        Assert-CoordinatorFixture ($null -ne $lease) 'The cutover fixture could not own the exact storage lease.'
        try {
            # Leave the same authenticated files that a process interruption would leave at this cut.
            $storeId = $directoryType.GetProperty('StoreId', $instance).GetValue($directory, $null)
            $witness = [Text.Encoding]::UTF8.GetBytes("ADAnalyzer.ScanCoordinator.v1-to-v2|$($ownerSid.Value)|$storeId")
            $storeType.GetMethod('EnsureProtected', $static).Invoke(
                $null, [object[]]@($directory, 'coordinator.schedule-v2', $witness, 512)
            )
            if ($RetireLegacySeal) {
                $readProtected = $storeType.GetMethod(
                    'ReadProtected', $static, $null, [type[]]@([IO.FileStream], [int], [bool]), $null
                )
                $expectedSeal = "ADAnalyzer.ScanCoordinator.v1|$($ownerSid.Value)|$storeId"
                $checkSeal = {
                    param([IO.FileStream]$Stream)
                    $clear = $readProtected.Invoke($null, [object[]]@($Stream, 512, $true))
                    if ([Text.Encoding]::UTF8.GetString($clear) -cne $expectedSeal) {
                        throw 'The fixture cannot retire a different coordinator storage seal.'
                    }
                }.GetNewClosure()
                $retired = $directoryType.GetMethod('DiscardAuthenticatedChild', $instance).Invoke(
                    $directory, [object[]]@('coordinator.ready', [Action[IO.FileStream]]$checkSeal)
                )
                Assert-CoordinatorFixture $retired 'The fixture did not retire the exact legacy seal.'
            }
        }
        finally {
            $lease.Dispose()
        }
    }
    finally {
        $directory.Dispose()
    }

    Assert-CoordinatorFixture ([IO.File]::Exists((Join-Path $root 'coordinator.ready')) -ne $RetireLegacySeal -and
        [IO.File]::Exists((Join-Path $root 'coordinator.schedule-v2'))) (
        'The fixture did not reach the intended interrupted storage state.'
    )
    $startupRefused = $false
    try {
        $unexpected = $constructor.Invoke([object[]]@($profile))
        $unexpected.Dispose()
    }
    catch {
        $startupRefused = $_.Exception.GetBaseException().Message -ceq
            'The approved coordinator storage seal is incomplete.'
    }
    $initializationRefused = $false
    try { $initialize.Invoke($null, [object[]]@($profile)) }
    catch {
        $initializationRefused = $_.Exception.GetBaseException().Message -ceq
            'Finish the approved coordinator storage transition.'
    }
    Assert-CoordinatorFixture ($startupRefused -and $initializationRefused) (
        'An interrupted storage generation allowed ordinary startup or fresh initialization.'
    )

    $journalType.GetMethod('EnableScheduling', $static).Invoke($null, [object[]]@($profile))
    $journal = $constructor.Invoke([object[]]@($profile))
    try {
        $receipt = $journalType.GetMethod('FindCompleted', $instance).Invoke($journal, [object[]]@($requestId))
        Assert-CoordinatorFixture ($null -ne $receipt) 'Explicit cutover recovery lost the legacy receipt.'
        $progress = $receipt.GetType().GetField('Progress', $instance).GetValue($receipt)
        Assert-CoordinatorFixture ($journalType.GetProperty('SchedulingEnabled', $instance).GetValue($journal, $null) -and
            $null -eq $journalType.GetProperty('Outstanding', $instance).GetValue($journal, $null) -and
            $null -eq $journalType.GetProperty('ScheduledPending', $instance).GetValue($journal, $null) -and
            $progress.Phase -ceq 'Completed' -and $progress.DirectoryReadAttempts -eq 3 -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($receiptPath)) -ceq $legacyReceipt) (
            'Explicit cutover recovery lost the legacy receipt, created work, or failed to enable scheduling.'
        )
    }
    finally {
        $journal.Dispose()
    }
}

function New-CoordinatorClientIdentity {
    $password = [Security.SecureString]::new()
    $random = [byte[]]::new(28)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($random)
        foreach ($c in 'T', 'a', '7', '!') {
            $password.AppendChar([char]$c)
        }
        $digits = '0123456789abcdef'
        foreach ($octet in $random) {
            $password.AppendChar($digits[$octet -shr 4])
            $password.AppendChar($digits[$octet -band 15])
        }
        $password.MakeReadOnly()
    }
    finally {
        $rng.Dispose()
        [Array]::Clear($random, 0, $random.Length)
    }

    $name = 'adac' + [guid]::NewGuid().ToString('N').Substring(0, 15)
    $existing = Microsoft.PowerShell.LocalAccounts\Get-LocalUser -Name $name -ErrorAction SilentlyContinue
    Assert-CoordinatorFixture ($null -eq $existing) 'A test account name is already present.'
    try {
        $account = Microsoft.PowerShell.LocalAccounts\New-LocalUser -Name $name -Password $password -Description $runMarker
        $record = [pscustomobject]@{ Name = $name; Sid = $account.SID; Password = $password }
        $accounts.Add($record)
        $users = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null)
        $members = @(Microsoft.PowerShell.LocalAccounts\Get-LocalGroupMember -SID $users)
        if (@($members | Where-Object { $_.SID -eq $record.Sid }).Count -eq 0) {
            Microsoft.PowerShell.LocalAccounts\Add-LocalGroupMember -SID $users -Member $account
        }
        return $record
    }
    catch {
        # Reconcile a failed provision only by the exact new name and independent marker.
        $observed = Microsoft.PowerShell.LocalAccounts\Get-LocalUser -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $observed -and $observed.Description -ceq $runMarker -and
            @($accounts | Where-Object { $_.Sid -eq $observed.Sid }).Count -eq 0) {
            $accounts.Add([pscustomobject]@{ Name = $name; Sid = $observed.Sid; Password = $password })
        }
        if (@($accounts | Where-Object Name -CEQ $name).Count -eq 0) {
            $password.Dispose()
        }
        throw
    }
}

function Start-CoordinatorClient($Account, [string]$ClientRole, [string]$Root, [string]$PeerRoot,
    [guid]$Route, [guid]$Request, [guid]$ForeignRequest, [switch]$FreshCache) {
    $entry = Join-Path $assets 'PackagedScanCoordinatorClientFixture.ps1'
    $arguments = ('-Role "{0}" -PrivateRoot "{1}" -OtherRoot "{2}" -ExpectedSid "{3}" -CoordinatorSid "{4}" ' +
        '-Route "{5:D}" -Request "{6:D}" -ForeignRequest "{7:D}"') -f
        $ClientRole, $Root, $PeerRoot, $Account.Sid.Value, $ownerSid.Value, $Route, $Request, $ForeignRequest
    $executable = $desktopClient
    if ($null -eq $executable) {
        $executable = $engine
        $arguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" {1}' -f $entry, $arguments)
    }
    $startup = [Diagnostics.ProcessStartInfo]::new($executable, $arguments)
    $startup.UserName = $Account.Name
    $startup.Domain = [Environment]::MachineName
    $startup.Password = $Account.Password
    # Windows must resolve Documents for the disposable fixture user before PowerShell runs.
    # -NoProfile skips PowerShell profile scripts and the hosted VM owns Windows profile teardown.
    $startup.LoadUserProfile = $true
    $startup.UseShellExecute = $false
    $startup.CreateNoWindow = $true
    $startup.WorkingDirectory = $assets
    $startup.RedirectStandardInput = $true
    $startup.RedirectStandardOutput = $true
    $startup.RedirectStandardError = $true
    $startup.EnvironmentVariables.Clear()
    foreach ($name in 'WINDIR', 'SYSTEMROOT', 'SYSTEMDRIVE', 'COMSPEC') {
        $startup.EnvironmentVariables[$name] = [Environment]::GetEnvironmentVariable($name)
    }
    $startup.EnvironmentVariables['PATH'] = $PSHOME + ';' + (Join-Path $env:WINDIR 'System32')
    $startup.EnvironmentVariables['PSModulePath'] = Join-Path $PSHOME 'Modules'
    $childTemp = $Root
    if ($compilerDirectories.ContainsKey($Account.Sid.Value)) {
        $childTemp = $compilerDirectories[$Account.Sid.Value]
    }
    foreach ($name in 'TEMP', 'TMP') {
        $startup.EnvironmentVariables[$name] = $childTemp
    }
    $cache = 'analysis-' + $ClientRole
    if ($FreshCache -or $ClientRole -ceq 'ForegroundPeer') { $cache += '-' + $Request.ToString('N') }
    $startup.EnvironmentVariables['PSModuleAnalysisCachePath'] = Join-Path $Root $cache
    $process = [Diagnostics.Process]::Start($startup)
    if ($ClientRole -cnotin 'SharedStarter','IndexedContender') { $process.StandardInput.Close() }
    # Even a short-lived peer can depend on the broker pool while both streams are open.
    $entryRecord = [pscustomobject]@{
        Process = $process
        Role = $ClientRole
        Sid = $Account.Sid.Value
        PhaseFile = Join-Path $Root ('phase-' + $ClientRole + '-' + $Request.ToString('N'))
        Out = [ScanCoordinatorFixtureState]::ReadClientStream($process.StandardOutput, ($ClientRole -ceq 'IndexedContender'))
        Error = [ScanCoordinatorFixtureState]::ReadClientStream($process.StandardError, $false)
    }
    $children.Add($entryRecord)
    $entryRecord
}

function Assert-IsolatedClientStreams($Clients) {
    foreach ($client in $Clients) {
        foreach ($stream in $client.Out,$client.Error) {
            Assert-CoordinatorFixture (($stream.CreationOptions -band [Threading.Tasks.TaskCreationOptions]::LongRunning) -ne 0) (
                'A held coordinator stream used a broker worker.'
            )
        }
    }
}

function Assert-CoordinatorClientExit($Entry) {
    $process = $Entry.Process
    if (-not $process.WaitForExit(18000)) {
        $phase = 'starting the shell or verifying native identity'
        if ([IO.File]::Exists($Entry.PhaseFile)) {
            $phase = [IO.File]::ReadAllText($Entry.PhaseFile)
        }
        throw ('The fixture-owned client did not exit within its watchdog for {0} while {1}.' -f $Entry.Role, $phase)
    }
    Assert-CoordinatorFixture ($Entry.Out.Wait(2000) -and $Entry.Error.Wait(2000)) (
        'The exited fixture-owned client streams did not close for ' + $Entry.Role + '.'
    )
    $engineMvid = [Management.Automation.PowerShell].Assembly.ManifestModule.ModuleVersionId
    $expected = '{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}' -f $Entry.Role, $Entry.Sid, $process.Id,
        $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, [Environment]::Is64BitProcess,
        [Environment]::Version, $engineMvid
    $diagnostic = $Entry.Error.Result.Trim()
    if ($diagnostic.Length -gt 2048) {
        $diagnostic = $diagnostic.Substring(0, 2048)
    }
    Assert-CoordinatorFixture ($process.ExitCode -eq 0 -and $Entry.Out.Result.Trim() -ceq $expected -and
        $diagnostic.Length -eq 0) ('The exact coordinator client did not prove ' + $Entry.Role + '. ' + $diagnostic)
}

function Assert-SyntheticTrace([string]$Trace) {
    Assert-CoordinatorFixture (([ScanCoordinatorFixtureState]::Trace.ToArray() -join '|') -ceq $Trace) (
        'The approved coordinator operations performed unexpected raw provider attempts.'
    )
}

function Assert-EmptyCheckpointStore([string]$Root) {
    Assert-CoordinatorFixture (@([IO.Directory]::EnumerateFileSystemEntries($Root)).Count -eq 0) (
        'Refused work created state in the other approved checkpoint store.'
    )
}

function New-CoordinatorFixtureRoute([string]$Label, [DateTimeOffset]$ApprovedAt) {
    $profile = @{
        ProfileId = 'coordinator-fixture-' + $Label
        CheckId = 'coordinator-account-fixture'
        RuleId = 'ACCOUNT.DISABLED_STATE'
        DirectoryAuthority = 'coordinator.fixture.invalid'
        NamingContext = 'DC=coordinator,DC=fixture,DC=invalid'
        SourceId = 'coordinator-source-' + $Label
        Server = 'dc-' + $Label.ToLowerInvariant() + '.coordinator.fixture.invalid'
        ReaderViewId = 'coordinator-view-' + $Label
        ReaderIdentity = $Label.ToLowerInvariant() + '@coordinator.fixture.invalid'
        ScopeId = 'coordinator-OU-' + $Label
        SearchBase = 'OU=' + $Label + ',DC=coordinator,DC=fixture,DC=invalid'
        SubjectGuid = $firstSubject
    }
    $second = $profile.Clone()
    $second.SubjectGuid = $secondSubject
    $approval = @{
        Profile = $profile
        ValidFrom = $ApprovedAt.AddMinutes(-1)
        ValidThrough = $ApprovedAt.AddMinutes(5)
        MaximumDuration = [TimeSpan]::FromSeconds(30)
    }
    $assessment = (New-ADAnalyzer -WorkerProfile $profile -UseScanWorker).Assessment
    $firstApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($approval)
    $approval.Profile = $second
    $secondApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($approval)
    $credential = [pscredential]::new($profile.ReaderIdentity, [Security.SecureString]::new())
    $credentials.Add($credential)
    @{
        Assessment = $assessment
        Plan = $assessment.PlanCheckpoint($firstApproval, $second, $secondApproval)
        Credential = $credential
        Id = [guid]::NewGuid()
        CheckpointRequest = [guid]::NewGuid()
    }
}

function New-CoordinatorDomainRoute([guid]$Route, [int]$MaximumPages, [string[]]$Families) {
    $profile = @{
        ProfileId = 'coordinator-domain-fixture'
        Scope = 'Domain'
        DirectoryAuthority = 'coordinator.fixture.invalid'
        NamingContext = 'DC=coordinator,DC=fixture,DC=invalid'
        SourceId = 'coordinator-source-domain'
        Server = 'dc-domain.coordinator.fixture.invalid'
        ReaderViewId = 'coordinator-view-domain'
        ReaderIdentity = 'domain@coordinator.fixture.invalid'
        ScopeId = 'coordinator-domain-scope'
        SearchBase = 'DC=coordinator,DC=fixture,DC=invalid'
        PageSize = 1
        MaximumPages = $MaximumPages
        Checks = @(
            @{ CheckId = 'expiry'; RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES' }
            @{ CheckId = 'required'; RuleId = 'ACCOUNT.PASSWORD_NOT_REQUIRED' }
        )
    }
    if ($null -ne $Families) {
        $profile.ScopeId = 'coordinator-family-scope'
        $profile.ObjectFamilies = $Families
        $profile.Checks = @(
            @{ CheckId = 'expiry'; RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES' }
            @{ CheckId = 'computer-disabled'; RuleId = 'COMPUTER.DISABLED_STATE' }
        )
    }
    $assessment = (New-ADAnalyzer -WorkerProfile $profile -UseScanWorker).Assessment
    $credential = [pscredential]::new($profile.ReaderIdentity, [Security.SecureString]::new())
    $credentials.Add($credential)
    @{
        Assessment = $assessment
        Plan = $assessment.Plan()
        Credential = $credential
        Id = $Route
    }
}

function New-CoordinatorInventoryRoute([guid]$Route, [string]$Mode) {
    $profile = @{
        ProfileId = 'coordinator-' + $Mode + '-inventory'
        Scope = 'Domain'
        DirectoryAuthority = 'coordinator.fixture.invalid'
        NamingContext = 'DC=coordinator,DC=fixture,DC=invalid'
        SourceId = 'coordinator-source-domain'
        Server = 'dc-domain.coordinator.fixture.invalid'
        ReaderViewId = 'coordinator-view-domain'
        ReaderIdentity = 'domain@coordinator.fixture.invalid'
        ScopeId = 'coordinator-' + $Mode + '-scope'
        SearchBase = 'DC=coordinator,DC=fixture,DC=invalid'
        PageSize = 1
        MaximumPages = 2
    }
    switch -CaseSensitive ($Mode) {
        'interactive' {
            $profile.ObjectFamilies = @('Users', 'Groups')
            $profile.Checks = @(@{ CheckId = 'expiry'; RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES' })
        }
        'scheduled' {
            $profile.ObjectFamilies = @('Computers', 'GPOs')
            $profile.Checks = @(@{ CheckId = 'computer-disabled'; RuleId = 'COMPUTER.DISABLED_STATE' })
        }
        default { throw 'Select one of the two approved synthetic inventory profiles.' }
    }
    $assessment = (New-ADAnalyzer -WorkerProfile $profile -UseScanWorker).Assessment
    @{
        Assessment = $assessment
        Plan = $assessment.Plan()
        Id = $Route
    }
}

function Assert-CoordinatorFamilyResult($Result) {
    $evaluation = $Result.GetDomainEvaluation()
    $collection = $evaluation.Collection
    $families = $collection.GetFamilyEvidence()
    $account = $evaluation.Checks[0]
    $computer = $evaluation.Checks[1]
    Assert-CoordinatorFixture (
        $Result.Status -ceq 'Complete' -and $collection.ProviderPageCalls -eq 2 -and
        ($families.ObjectFamily -join '|') -ceq 'Users|Computers' -and
        ($families.ObservedRowCount -join '|') -ceq '1|1' -and
        @($families | Where-Object {
            $_.Coverage -cne 'Complete' -or -not $_.ReaderViewVerified -or -not $_.TerminalPage
        }).Count -eq 0 -and
        $account.CheckId -ceq 'expiry' -and $account.Results.Count -eq 1 -and
        $account.Results[0].ObjectGuid -eq [guid]'e5c6ac47-b82b-4da3-8609-ad76ce1b9597' -and
        $account.Results[0].Outcome -ceq 'Finding' -and
        $computer.CheckId -ceq 'computer-disabled' -and $computer.Results.Count -eq 1 -and
        $computer.Results[0].ObjectGuid -eq [guid]'c88926fd-6b91-44d3-a74d-adecb519b496' -and
        $computer.Results[0].Outcome -ceq 'Finding' -and
        $computer.Results[0].Reason -ceq 'ComputerDisabledSet'
    ) 'The coordinated family scan lost approved batch coverage or individual assessment results.'
    $collection.CollectionId
}

function Assert-CoordinatorInventoryResult($Scan, [string]$Mode) {
    $report = [ADAnalyzer.Assessment.Reports]::ForDomainScan($Scan)
    $evaluation = $report.Evaluation
    $families = $evaluation.Collection.GetFamilyEvidence()
    $groups = $report.GetGroups()
    $gpos = $report.GetGpos()
    Assert-CoordinatorFixture (
        $report.ScopeId -ceq ('coordinator-' + $Mode + '-scope') -and
        $report.NamingContext -ceq 'DC=coordinator,DC=fixture,DC=invalid' -and
        $evaluation.Status -ceq 'Complete' -and $evaluation.Collection.ProviderPageCalls -eq 2 -and
        $evaluation.Collection.AcceptedBatchCount -eq 2 -and ($families.ObservedRowCount -join '|') -ceq '1|1' -and
        @($families | Where-Object {
            $_.Coverage -cne 'Complete' -or -not $_.ReaderViewVerified -or -not $_.TerminalPage
        }).Count -eq 0 -and
        $evaluation.Checks.Count -eq 1 -and $evaluation.Checks[0].Results.Count -eq 1 -and
        $evaluation.Checks[0].Results[0].Outcome -ceq 'Finding'
    ) 'The managed inventory result lost its selected scope, assessment, or independently covered batches.'
    if ($Mode -ceq 'interactive') {
        Assert-CoordinatorFixture (
            ($families.ObjectFamily -join '|') -ceq 'Users|Groups' -and
            $evaluation.Checks[0].CheckId -ceq 'expiry' -and
            $evaluation.Checks[0].Results[0].ObjectGuid -eq [guid]'e5c6ac47-b82b-4da3-8609-ad76ce1b9597' -and
            $groups.Count -eq 1 -and $groups[0].ObjectGuid -eq [guid]'66893fac-994a-42d4-80be-f515f1499480' -and
            $groups[0].DistinguishedName -ceq 'CN=Managed Group,DC=coordinator,DC=fixture,DC=invalid' -and
            $gpos.Count -eq 0
        ) 'Interactive inventory combined eligible data with another scope or lost the exact group identity.'
    }
    else {
        Assert-CoordinatorFixture (
            ($families.ObjectFamily -join '|') -ceq 'Computers|GPOs' -and
            $evaluation.Checks[0].CheckId -ceq 'computer-disabled' -and
            $evaluation.Checks[0].Results[0].ObjectGuid -eq [guid]'c88926fd-6b91-44d3-a74d-adecb519b496' -and
            $groups.Count -eq 0 -and $gpos.Count -eq 1 -and
            $gpos[0].ObjectGuid -eq [guid]'f1e5ed6c-8945-4117-a4d7-3f40b6b5d53d' -and
            $gpos[0].PolicyGuid -eq [guid]'12b54d82-4f21-474f-b12a-4fff94aca021' -and
            $gpos[0].DistinguishedName -ceq 'CN={12B54D82-4F21-474F-B12A-4FFF94ACA021},CN=Policies,CN=System,DC=coordinator,DC=fixture,DC=invalid'
        ) 'Scheduled inventory mixed scopes or conflated the directory object and policy identities.'
    }
    $evaluation.Collection
}

function Start-CoordinatorCrashChild([string]$Arguments, [switch]$RedirectInput, [switch]$ReportDialogue,
    [string]$JournalFrame) {
    $startup = [Diagnostics.ProcessStartInfo]::new($engine, $Arguments)
    $startup.UseShellExecute = $false
    if ($RedirectInput -or $JournalFrame) {
        $startup.RedirectStandardInput = $RedirectInput.IsPresent
        $parent = if ($PSVersionTable.PSEdition -eq 'Desktop') { $compilerRoot } else { $FixtureRoot }
        $scratch = Join-Path $parent ('read-' + [guid]::NewGuid().ToString('N'))
        New-CoordinatorDirectory $scratch @() $null
        $startup.EnvironmentVariables['PSModuleAnalysisCachePath'] = Join-Path $scratch 'analysis'
        $startup.EnvironmentVariables['TEMP'] = $scratch
        $startup.EnvironmentVariables['TMP'] = $scratch
        # Publish the bounded test identities before launch so the parent never waits on a cold stdin pipe.
        if ($JournalFrame) { Send-ReportSignal $scratch 'journal-input' $JournalFrame }
    }
    $startup.CreateNoWindow = $true
    $startup.RedirectStandardOutput = $true
    $startup.RedirectStandardError = $true
    if ($ReportDialogue) { $startup.StandardOutputEncoding = [Text.Encoding]::ASCII }
    $process = [Diagnostics.Process]::Start($startup)
    $child = [pscustomobject]@{
        Process = $process
        Out = $process.StandardOutput.ReadToEndAsync()
        Dialogue = if ($ReportDialogue) { $scratch } else { $null }
        Error = $process.StandardError.ReadToEndAsync()
    }
    $children.Add($child)
    $child
}

function Get-CoordinatorFixtureReceiptIds {
    foreach ($controlId in $controlRequests) { $controlId }
    $requestA, $requestB, $requestBResume, $requestDomain,
    $requestScheduled, $requestExpiredSchedule, $requestCancelledSchedule, $requestExpiredWaiter,
    $requestAfterScheduledCancellation, $requestFamilies, $requestScheduledFamilies, $requestInteractiveInventory,
    $requestScheduledInventory
}

function Remove-CoordinatorFixtureStorage([guid[]]$ReceiptIds, [switch]$ObservedOrphan) {
    Assert-OrdinaryDirectory $storagePath
    $storageFiles = @(Get-ChildItem -LiteralPath $storagePath -Force)
    $ownedNames = @('coordinator.ready', 'coordinator.schedule-v2', 'scan.lease')
    if ($foregroundStorage) {
        # Keep unexpected receipts and any unsettled reservation for diagnosis.
        $ownedNames = @('coordinator.ready', 'coordinator.batches', 'scan.lease') + $foregroundReceipts
    }
    else {
        foreach ($receiptId in $ReceiptIds) {
            $ownedNames += 'complete-' + $receiptId.ToString('N') + '.receipt'
        }
        if ($ObservedOrphan) {
            $ownedNames += 'coordinator.active'
        }
    }
    Assert-CoordinatorFixture (@($storageFiles | Where-Object {
                $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    $_.Name -cnotin $ownedNames
            }).Count -eq 0) 'The owned fixture store contains an unexpected child.'
    foreach ($file in $storageFiles) {
        [IO.File]::Delete($file.FullName)
    }
    [IO.Directory]::Delete($storagePath)
}

function Add-CoordinatorFixturePhase([string]$Root, [string]$Phase) {
    $marker = [IO.Path]::Combine($Root, 'broker-phase-' + $Phase)
    $stream = [IO.File]::Open($marker, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $stream.Dispose()
}

function Wait-CoordinatorFixtureSignal([string]$Path, [string]$MissingMessage, [int]$TimeoutMilliseconds = 25000) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path)) {
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt $TimeoutMilliseconds) $MissingMessage
        Start-Sleep -Milliseconds 25
    }
}

function Send-ControlSignal($Child, [string]$Name) {
    [IO.File]::Open($Child.PhaseFile + '.' + $Name, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write).Dispose()
}

function Wait-ControlSignal($Child, [string]$Name, [int]$Limit = 18000) {
    $path = $Child.PhaseFile + '.' + $Name
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($path)) {
        if ($Child.Process.HasExited) {
            Assert-CoordinatorClientExit $Child
            Assert-CoordinatorFixture ([IO.File]::Exists($path)) ('Missing signal from ' + $Child.Role + '.')
            break
        }
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt $Limit) (
            'No ' + $Name + ' signal from ' + $Child.Role + ' before the control deadline.'
        )
        Start-Sleep -Milliseconds 10
    }
}

function Get-BrokerPrivateBytes {
    $brokerProcess = [Diagnostics.Process]::GetCurrentProcess()
    try { $brokerProcess.PrivateMemorySize64 }
    finally { $brokerProcess.Dispose() }
}

function Close-HistoryBarrier($Barrier) {
    $Barrier.Resume.Set()
    try {
        if ($null -ne $Barrier.Delay) {
            Assert-CoordinatorFixture ($Barrier.Delay.Wait(6000)) 'The historical read barrier did not release.'
        }
    }
    finally {
        if ($null -eq $Barrier.Delay -or $Barrier.Delay.IsCompleted) {
            $Barrier.Ready.Dispose()
            $Barrier.Resume.Dispose()
            if ($null -ne $Barrier.Delay) { $Barrier.Delay.Dispose() }
        }
    }
}

function Open-HistoryBarrier($Broker, $Reader) {
    # The scheduled case reopens the broker, so bind both locks to this exact instance.
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $gate = $Broker.GetType().GetField('gate', $flags).GetValue($Broker)
    $journal = $Broker.GetType().GetField('journal', $flags).GetValue($Broker)
    $directory = $journal.GetType().GetField('directory', $flags).GetValue($journal)
    $storage = $directory.GetType().GetField('gate', $flags).GetValue($directory)
    $barrier = @{
        Ready = [Threading.ManualResetEventSlim]::new()
        Resume = [Threading.ManualResetEventSlim]::new()
        Delay = $null
        Window = [Diagnostics.Stopwatch]::new()
    }
    try {
        $barrier.Delay = [ScanCoordinatorFixtureState]::HoldJournal($storage, $barrier.Ready, $barrier.Resume)
        Assert-CoordinatorFixture ($barrier.Ready.Wait(6000)) 'The historical read barrier did not arm.'
        # No other client can issue a command until this read holds the broker gate.
        $barrier.Window.Start()
        Send-ControlSignal $Reader go
        while ([Threading.Monitor]::TryEnter($gate)) {
            [Threading.Monitor]::Exit($gate)
            Assert-CoordinatorFixture ($barrier.Window.ElapsedMilliseconds -lt 4500) 'History read did not enter.'
            Start-Sleep -Milliseconds 10
        }
        $barrier
    }
    catch {
        Close-HistoryBarrier $barrier
        throw
    }
}

function Assert-HistoryHeld($Barrier, $Reader) {
    Assert-CoordinatorFixture (-not $Reader.Process.HasExited -and -not $Barrier.Delay.IsCompleted -and
        $Barrier.Window.ElapsedMilliseconds -lt 5000) 'The historical read escaped its barrier or control deadline.'
}

function Test-CoordinatorStall([string]$Mode, [string]$ExpectedTrace) {
    $id = [guid]::NewGuid()
    $controlRequests.Add($id)
    $receipt = Join-Path $storagePath ('complete-' + $id.ToString('N') + '.receipt')
    $before = $receipts.GetValue($journal)
    $history = $null
    $peer = $null
    # Warm the real packaged clients before the five-second pipe deadline starts.
    if ($Mode -cin 'History', 'Combined') {
        $readRole = if ($Mode -ceq 'History') { 'HistoryRead' } else { 'CombinedHistory' }
        $history = Start-CoordinatorClient $a $readRole $pathA $pathB $routes.A.Id $requestA $id
        Wait-ControlSignal $history ready
    }
    if ($Mode -ceq 'Combined') {
        $statusClient = Start-CoordinatorClient $b CombinedStatus $pathB $pathA $domain.Id $id ([guid]::NewGuid())
        Wait-ControlSignal $statusClient ready
        $cancelClient = Start-CoordinatorClient $b CombinedCancel $pathB $pathA $domain.Id $id ([guid]::NewGuid())
        Wait-ControlSignal $cancelClient ready
    }
    elseif ($Mode -cne 'Idle') {
        $peer = Start-CoordinatorClient $a ($Mode + 'Peer') $pathA $pathB $domain.Id $id ([guid]::NewGuid())
        Wait-ControlSignal $peer ready
    }
    $barrier = $null
    $primaryStall = $null
    [ScanCoordinatorFixtureState]::HoldNextDomainPage()
    try {
        $owner = Start-CoordinatorClient $b ($Mode + 'Owner') $pathB $pathA $domain.Id $id ([guid]::NewGuid())
        Wait-ControlSignal $owner ready
        Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) 'Missing held control page.'
        Assert-SyntheticTrace $ExpectedTrace
        $reservation = [Convert]::ToBase64String([IO.File]::ReadAllBytes($domainActive))

        $memoryBefore = Get-BrokerPrivateBytes
        if ($null -ne $history) { $barrier = Open-HistoryBarrier $coordinator $history }
        if ($Mode -cin 'Frame', 'Combined') {
            Send-ControlSignal $owner go
            Wait-ControlSignal $owner frame 5000
        }
        if ($null -ne $peer) {
            Send-ControlSignal $peer go
            Wait-ControlSignal $peer checked 5000
        }
        if ($Mode -ceq 'Combined') {
            # Both controls use fresh connections. Keep the two other clients outstanding
            # until both responses arrive, irrespective of which control wins.
            Send-ControlSignal $owner race
            Wait-ControlSignal $statusClient checked 5000
            Wait-ControlSignal $cancelClient checked 5000
            Assert-HistoryHeld $barrier $history
        }
        if ($Mode -cin 'Frame', 'Combined') { Send-ControlSignal $owner control }
        else { Send-ControlSignal $owner go }
        Wait-ControlSignal $owner checked 5000
        $memoryHeld = Get-BrokerPrivateBytes
        if ($Mode -ceq 'History') {
            Assert-CoordinatorFixture ([object]::ReferenceEquals($resumed, $coordinator.GetCheckpointProgress($requestBResume))) (
                'The historical lookup blocked retrieval of the retained checkpoint.'
            )
        }
        Assert-CoordinatorFixture ($receipts.GetValue($journal) -eq $before -and -not [IO.File]::Exists($receipt) -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($domainActive)) -ceq $reservation) (
            'The charged reservation was released or replaced before the provider settled.'
        )
        Assert-SyntheticTrace $ExpectedTrace
        if ($null -ne $history) { Assert-HistoryHeld $barrier $history }
    }
    catch {
        $primaryStall = $_
        throw
    }
    finally {
        try {
            if ($null -ne $barrier) { Close-HistoryBarrier $barrier }
        }
        catch {
            if ($null -eq $primaryStall) { throw }
            [Console]::Error.WriteLine('History barrier cleanup also failed.')
        }
        finally {
            $drain = [Diagnostics.Stopwatch]::StartNew()
            [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
        }
    }
    Send-ControlSignal $owner settle
    Wait-ControlSignal $owner settled
    $drain.Stop()
    $memoryDrained = Get-BrokerPrivateBytes
    Assert-CoordinatorClientExit $owner
    if ($null -ne $history) { Assert-CoordinatorClientExit $history }
    if ($null -ne $peer) { Assert-CoordinatorClientExit $peer }
    Assert-CoordinatorFixture ($receipts.GetValue($journal) -eq ($before + 1) -and
        [IO.File]::Exists($receipt) -and -not [IO.File]::Exists($domainActive)) (
        'The held control did not retire one reservation with exactly one receipt.'
    )
    Assert-SyntheticTrace $ExpectedTrace
    if ($Mode -ceq 'Combined') {
        Assert-CoordinatorClientExit $statusClient
        Assert-CoordinatorClientExit $cancelClient
        Assert-IsolatedClientStreams @($history, $owner, $statusClient, $cancelClient)
        Write-Host 'Combined coordinator streams isolated=8 exited=4'
        $times = [IO.File]::ReadAllText($statusClient.PhaseFile + '.ticks') + '|' +
            [IO.File]::ReadAllText($cancelClient.PhaseFile + '.ticks')
    }
    else { $times = [IO.File]::ReadAllText($owner.PhaseFile + '.ticks') }
    Assert-CoordinatorFixture ($times -cmatch '^[0-9]+[|][0-9]+$') 'Missing owner control timings.'
    Write-Host ('Coordinator {0} Status/Cancel (100 ns ticks) {1} drain ticks {2} broker private bytes before/held/drained {3}|{4}|{5}' -f
        $Mode, $times, $drain.Elapsed.Ticks, $memoryBefore, $memoryHeld, $memoryDrained)
}

function Wait-CoordinatorWitness($Child, [string]$Path, [string]$Barrier, [int]$TimeoutMilliseconds = 30000,
    $RequiredClient = $null) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path) -and -not $Child.Process.HasExited -and
        $watch.ElapsedMilliseconds -lt $TimeoutMilliseconds) {
        if ($null -ne $RequiredClient -and $RequiredClient.Process.HasExited -and $RequiredClient.Process.ExitCode -ne 0) {
            Assert-CoordinatorClientExit $RequiredClient
        }
        Start-Sleep -Milliseconds 25
    }
    $observed = [IO.File]::Exists($Path)
    $exited = $Child.Process.HasExited
    $root = [IO.Path]::GetDirectoryName($Path)
    $phase = 'before-owned-root'
    foreach ($name in @(
            'ordinary-root', 'ordinary-manifest', 'ordinary-listening',
            'scheduled-root', 'scheduled-manifest', 'scheduled-listening', 'scheduled-trigger', 'scheduled-admitted', 'scheduled-page',
            'signed-root', 'signed-staging', 'signed-publishing', 'signed-published', 'signed-metadata',
            'signed-listening', 'signed-negative-receipt'
        )) {
        if ([IO.File]::Exists([IO.Path]::Combine($root, 'broker-phase-' + $name))) {
            $phase = $name
        }
    }
    $summary = '{0}, phase={1}, elapsedMs={2}' -f $Barrier, $phase, $watch.ElapsedMilliseconds
    if ($exited) {
        throw ('The owned broker exited before observing {0}, exitCode={1}.' -f $summary, $Child.Process.ExitCode)
    }
    Assert-CoordinatorFixture $observed ('The owned broker did not reach {0}, deadlineMs={1}.' -f $summary, $TimeoutMilliseconds)
    Write-Host ('COORDINATOR_FIXTURE_WITNESS ' + $summary)
}

function Send-CoordinatorFaultSignal($Root, $Phase, $Challenge) {
    $path = Join-Path $Root ('fault-' + $Phase)
    [IO.File]::WriteAllText(($path + '.writing'), ($Challenge + '|' + $Phase))
    [IO.File]::Move(($path + '.writing'), $path)
}

function Wait-CoordinatorFaultSignal($Root, $Phase, $Challenge, $Broker = $null) {
    $path = Join-Path $Root ('fault-' + $Phase)
    if ($null -eq $Broker) {
        # Before release the parent observes two sequential clients, each with an 18 second watchdog.
        $limit = if ($Phase -ceq 'release') { 45000 } else { 25000 }
        Wait-CoordinatorFixtureSignal $path ('Missing fault signal ' + $Phase) $limit
    }
    else {
        $limit = if ($Phase -ceq 'ready') { 60000 } else { 30000 }
        Wait-CoordinatorWitness $Broker $path ('fault-' + $Phase) -TimeoutMilliseconds $limit
    }
    Assert-CoordinatorFixture ([IO.File]::ReadAllText($path) -ceq ($Challenge + '|' + $Phase)) (
        'Mismatched broker, request or phase in fault signal ' + $Phase
    )
}

function Wait-CoordinatorScheduledSettlement($Coordinator, $Approval) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $status = $Coordinator.GetScheduledScanStatus($Approval)
        if ($null -ne $status.Operation -and $status.Operation.Settled) {
            return $status
        }
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 12000) 'The fixture scheduled scan did not settle.'
        Start-Sleep -Milliseconds 25
    } while ($true)
}

$firstSubject = [guid]'01234567-89ab-4def-8080-28292a5cff00'
$secondSubject = [guid]'fedcba98-7654-4321-9090-001122334455'

Assert-CoordinatorFixture (-not $JournalClaim -or $JournalFault) 'The claimant requires a journal trial.'
if ($JournalFault) {
    $stage = 'Input'
    $ProgressPreference = 'SilentlyContinue'
    try {
        $dialogue = [Environment]::GetEnvironmentVariable('TEMP')
        $leaf = 'journal-' + $JournalFault
        if ($JournalClaim) {
            Assert-CoordinatorFixture ((Split-Path -Leaf $fixtureParent) -ceq ('sibling-' + $JournalFault)) 'Wrong barrier.'
            $leaf += '-' + $JournalClaim
        }
        Assert-CoordinatorFixture ((Split-Path -Leaf $FixtureRoot) -ceq $leaf -and
            -not $SignedBroker -and -not $CrashBroker -and -not $RecoverSaved -and
            $PackageRoot.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase) -and
            $dialogue.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase) -and
            [IO.Path]::GetFileName($dialogue) -cmatch '^read-[0-9a-f]{32}$') 'Unexpected journal control.'
        Assert-OrdinaryDirectory $dialogue
        $fields = (Receive-ReportSignal $dialogue 'journal-input' 10000).Split([char]'|')
        [IO.File]::Delete([IO.Path]::Combine($dialogue, 'journal-input'))
        Assert-CoordinatorFixture ($fields.Length -eq 4) 'Invalid journal input.'
        $route = [guid]::ParseExact($fields[0], 'D')
        $revision = [guid]::ParseExact($fields[1], 'D')
        $a = @{ Sid = [Security.Principal.SecurityIdentifier]::new($fields[2]) }
        $b = @{ Sid = [Security.Principal.SecurityIdentifier]::new($fields[3]) }
        $stage = 'Load'
        $env:ADPS_LoadDefaultDrive = '0'
        . (Join-Path $PackageRoot 'bin/AssessmentHost.ps1')
        Initialize-ADAnalyzerAssessmentTypes
        . (Join-Path $PSScriptRoot 'CatalogWorkerFixture.ps1')
        $actor = New-JournalOwner $route $revision
        if ($JournalClaim) {
            $stage = 'Claim' + $JournalClaim
            Invoke-JournalClaim $actor $dialogue $fixtureParent $route $JournalClaim $JournalFault
            return
        }
        $broker = $actor.Broker
        $pages = $actor.Job.Pages
        $pages.HoldAt = 1
        $pages.Entered = [Threading.ManualResetEventSlim]::new()
        $pages.Release = [Threading.ManualResetEventSlim]::new()
        $stage = 'Admission'
        $broker.StartListening()
        Send-ReportSignal $dialogue 'ready' $JournalFault
        $id = [guid]::ParseExact((Receive-ReportSignal $dialogue 'request' 120000), 'D')
        Assert-CoordinatorFixture ($pages.Entered.Wait(5000) -and
            -not $broker.GetCatalogProgress($id).Settled -and $null -eq $broker.GetCatalogResult($id)) 'No held scan.'
        $stage = 'Journal'
        $active = Join-Path ([ADAnalyzer.Assessment.ScanCoordinator]::StoragePath) 'coordinator.active'
        # Pre-write validation needs read access. Retirement additionally requires delete access.
        $share = if ($JournalFault -ceq 'Receipt') { [IO.FileShare]::Read } else { [IO.FileShare]::None }
        $hold = [IO.File]::Open($active, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        try {
            $faulted = $broker.GetType().GetField('faulted', [Reflection.BindingFlags]'NonPublic,Instance')
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $pages.Release.Set()
            while (-not $faulted.GetValue($broker)) {
                Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 10000) 'Missing journal fault.'
                [Threading.Thread]::Sleep(10)
            }
        }
        finally { $hold.Dispose() }
        $stage = 'Result'
        $result = $broker.GetCatalogResult($id)
        $progress = $broker.GetCatalogProgress($id)
        # The worker snapshot keeps its outstanding-read bit internal. The peer checks the public wire view.
        $read = $progress.GetType().GetProperty('ReadOutstanding', [Reflection.BindingFlags]'NonPublic,Instance')
        Assert-CoordinatorFixture ($progress.Phase -ceq 'Completed' -and $progress.Settled -and
            $progress.CleanupState -ceq 'Complete' -and $read.GetValue($progress, $null) -eq $false -and
            -not $progress.CancellationRequested -and $progress.Admissions -eq 1 -and
            $progress.CatalogPageAttempts -eq 1 -and $progress.CatalogPopulationAttempts -eq 1 -and
            $progress.DirectoryReadAttempts -eq 0 -and $result.Decisions.Count -eq 1 -and
            $result.Decisions[0].Outcome -ceq 'Finding' -and $result.Decisions[0].EvidenceId -ceq 'e1') (
            'The successful worker did not retain the issued answer.'
        )
        Assert-OperatorRefusal { $broker.Dispose() } 'The coordinator still owns unsettled work.'
        Send-ReportSignal $dialogue 'fault' $id.ToString('D')
        $stage = 'PeerCheck'
        Assert-CoordinatorFixture ((Receive-ReportSignal $dialogue 'checked' 40000) -ceq $id.ToString('D')) 'Wrong peer.'
        $stage = 'Retention'
        Assert-CoordinatorFixture ([object]::ReferenceEquals($result, $broker.GetCatalogResult($id)) -and
            -not $pages.TimedOut) 'Lost the issued result or timed out.'
        $stage = 'Replay'
        Assert-CoordinatorFixture (($actor.Job.Order.ToArray() -join '|') -ceq 'proof/User|page/User/' -and
            ($actor.Roster.Dispatches.ToArray() -join '|') -ceq 'A.Dispatch') 'Invalid journal replay.'
        Assert-SyntheticTrace ''
        $stage = 'Acknowledge'
        Send-ReportSignal $dialogue 'retained' ($id.ToString('D') + '|' + $PID)
        # Exit without deciding the unsettled journal or releasing the lease in application code.
        [Console]::Out.WriteLine('Retained')
        [Console]::Out.Flush()
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        [Console]::Error.WriteLine(('Journal/{0}/{1}/{2}H{3:X8}' -f $stage, $_.InvocationInfo.ScriptLineNumber,
            $cause.GetType().Name, $cause.HResult))
        exit 1
    }
    return
}

if ($RecoverSaved) {
    $recoveryPhase = 'Input'
    $ProgressPreference = 'SilentlyContinue'
    try {
        $detachedReport = (Split-Path -Leaf $fixtureParent) -ceq 'background'
        $indexedReport = (Split-Path -Leaf $fixtureParent) -ceq 'limited-indexed'
        Assert-CoordinatorFixture ((Split-Path -Leaf $FixtureRoot) -ceq 'recovery-child' -and
            ((Split-Path -Leaf $fixtureParent) -ceq 'saved' -or (($detachedReport -or $indexedReport) -and -not $ObserveReport)) -and
            -not $SignedBroker -and -not $CrashBroker -and
            $PackageRoot.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase)) 'Unexpected recovery input.'
        $env:ADPS_LoadDefaultDrive = '0'
        $reportInput = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.UTF8Encoding]::new($false,$true), $true)
        $reportOutput = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.Encoding]::ASCII)
        $reportOutput.AutoFlush = $true
        try {
            $custody = $reportInput.ReadLine()
            $partition = [guid]::ParseExact($reportInput.ReadLine(), 'D')
            $route = [guid]::ParseExact($reportInput.ReadLine(), 'D')
            $revision = [guid]::ParseExact($reportInput.ReadLine(), 'D')
            $request = [guid]::ParseExact($reportInput.ReadLine(), 'D')
            $a = @{ Sid = [Security.Principal.SecurityIdentifier]::new($reportInput.ReadLine()) }
            $b = @{ Sid = [Security.Principal.SecurityIdentifier]::new($reportInput.ReadLine()) }
            $target = [guid]::ParseExact($reportInput.ReadLine(), 'D')
            if ($indexedReport) {
                $until = [DateTimeOffset]::ParseExact($reportInput.ReadLine(), 'o', [Globalization.CultureInfo]::InvariantCulture)
                Assert-CoordinatorFixture ($request -eq $target -and $request -ne [guid]::Empty -and
                    $a.Sid.Value -cne $b.Sid.Value -and $until -gt [DateTimeOffset]::UtcNow -and
                    $until -le [DateTimeOffset]::UtcNow.AddDays(1)) 'Unexpected indexed recovery selection.'
                # Exactly one header, two families, forty checks, forty decisions and one linked exception.
                $rows = 1 + 2 + 40 + 40 + 1
                $cutoff = 0
            }
            else {
                $rows = [int]$reportInput.ReadLine()
                $cutoff = [int]$reportInput.ReadLine()
                Assert-CoordinatorFixture (($detachedReport -eq ($target -eq $request)) -and $target -ne [guid]::Empty -and
                    $cutoff -gt 0 -and $cutoff -lt $rows -and $rows -le 64) 'Unexpected report selection.'
            }
            $eof = $reportInput.ReadLineAsync()
            Assert-CoordinatorFixture ($eof.Wait(10000) -and $null -eq $eof.Result) 'Missing recovery input terminator.'
            $dialogue = [Environment]::GetEnvironmentVariable('TEMP')
            Assert-CoordinatorFixture ($dialogue.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase) -and
                [IO.Path]::GetFileName($dialogue) -cmatch '^read-[0-9a-f]{32}$') 'Wrong recovery signal directory.'
            Assert-OrdinaryDirectory $dialogue
            $recoveryPhase = 'Load'
            $source = $PackageRoot
            $phases = @('denied','withdrawn','interrupted','complete')
            if ($detachedReport) { $phases = @('complete') }
            if ($indexedReport) { $phases = @('indexed') }
            if ($ObserveReport) {
                $source = Join-Path ([IO.Path]::GetDirectoryName($fixtureParent)) 'recorded-observer'
                Assert-OrdinaryDirectory $source
                $phases = @('complete')
            }
            . (Join-Path $source 'bin/AssessmentHost.ps1')
            Initialize-ADAnalyzerAssessmentTypes
            $observer = [ADAnalyzer.Assessment.ScanCoordinator].Assembly.GetType('ADAnalyzer.Assessment.RecordedReadProbe')
            if ($ObserveReport) {
                $observer::Calibrate()
                Assert-CoordinatorFixture ($observer::Drain() -ceq 'Pages|Rows|Evaluate|Directory|Reader|Domain|Resolve|Save|Produce') (
                    'Broker observer missed a caught attempt.'
                )
            }
            elseif ($null -ne $observer) { throw 'Observer reached production.' }
            . (Join-Path $PSScriptRoot 'CatalogWorkerFixture.ps1')
            $recoveryPhase = 'Register'
            if ($indexedReport) {
                $sample = New-LimitedReportCase $until -Oversized
                $approved = New-LimitedReportCase $until -Oversized
                $profile = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($sample.Definition, $sample.Inventory)
                $approvedProfile = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($approved.Definition, $approved.Inventory)
                $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster @{} $sample.Inventory
                $job.Proofs.Inputs.Clear()
                $quota = 32MB
            }
            else {
                $sample = New-SharedDetailCase
                $approved = New-SharedDetailCase
                $profile = $sample.Definition
                $approvedProfile = $approved.Definition
                $job = New-CatalogWorkerCase $sample.Definition $sample.Bindings $sample.Roster $sample.Data
                $quota = 1MB
            }
            $job.Id = $route
            $roster = New-OperatorRoster $job $job
            $roster.Mode = 'Removed'
            $roster.Revision = $revision
            $roster.ReaderSid = 'S-1-5-21-1-2-3-1190'
            $approval = [ADAnalyzer.Assessment.CatalogApproval]::Prepare($ownerSid.Value, $route, $revision,
                $roster.ReaderSid, $approvedProfile, $job.Pages.Callback, $job.Proofs.Callback, $approved.Bindings)
            $broker = [ADAnalyzer.Assessment.ScanCoordinator]::CreateRestricted($revision, $roster.Callback)
            try {
                $store = [ADAnalyzer.Assessment.CheckpointProfile]::new($fixtureParent)
                $null = $broker.RegisterSharedCatalog($route, [string[]]@($a.Sid.Value, $b.Sid.Value), $roster.ReaderSid,
                    $profile, $job.Pages.Callback, $job.Proofs.Callback, $sample.Bindings)
                $roster.IntentA = $roster.IntentB = $broker.GetApprovedIntent($route)
                $roster.Approval = $approval
                $broker.EnableReportStore($store, $custody, $partition, $approval, $quota, $quota)
                $binding = $broker.EnableSharedForeground($route)
                $broker.StartListening()
                $recoveryPhase = 'Reconcile'
                if ($indexedReport) {
                    # No explicit reconciliation or warm read before the peer's first protected open.
                    $roster.Held = [Threading.ManualResetEventSlim]::new()
                    $roster.Release = [Threading.ManualResetEventSlim]::new()
                    $roster.Drained = [Threading.CountdownEvent]::new(1)
                }
                else {
                    foreach ($read in 1,2) {
                        Assert-CoordinatorFixture ($broker.ReconcileReport($request) -ceq 'Published/OriginalBytes' -and
                            $job.Order.Count -eq 0 -and $roster.Calls.Count -eq 0 -and
                            $null -eq $broker.GetCatalogResult($request)) 'Recovery lost identity or replayed work.'
                    }
                }
                Assert-SyntheticTrace ''
                $slot = $broker.GetType().GetField('readingReport', [Reflection.BindingFlags]'NonPublic,Instance')
                Send-ReportSignal $dialogue 'registration' ([Convert]::ToBase64String($binding))
                $step = 0
                $calls = @()
                foreach ($phase in $phases) {
                    # Only the new reader has permission for a successful read. The issuer cannot lend theirs.
                    $roster.DirectMembers = [string[]]@($b.Sid.Value)
                    $roster.Disclosures = 0
                    $roster.DisclosureLimit = $cutoff
                    $roster.Mode = 'Allow'
                    $calls += 'B.ReportLookup'
                    if ($phase -ceq 'denied') {
                        $roster.DirectMembers = [string[]]@($a.Sid.Value)
                    }
                    else {
                        $calls += 'B.ReportRead','B.ReportRead'
                        $count = $rows + 1
                        if ($indexedReport) { $roster.Mode = 'HoldLookupB' }
                        if ($phase -ceq 'withdrawn') { $roster.Mode = 'RemoveAtReportDisclose'; $count = 1 }
                        if ($phase -ceq 'interrupted') { $roster.Mode = 'InterruptReport'; $count = $cutoff + 1 }
                        $calls += @('B.ReportDisclose') * $count
                    }
                    $recoveryPhase = 'Peer'
                    Send-ReportSignal $dialogue "phase-$step" $phase
                    $peerWait = [Diagnostics.Stopwatch]::StartNew()
                    if ($indexedReport) {
                        $recoveryPhase = 'Lookup'
                        Assert-CoordinatorFixture ($roster.Held.Wait(60000) -and $slot.GetValue($broker) -eq 1 -and
                            ($roster.Calls.ToArray() -join '|') -ceq 'B.ReportLookup') 'Wrong initial lookup.'
                        # The production grant budget is one second including queue time.
                        # Reserve headroom for the grant itself and fail closed on a missed handshake.
                        $recoveryPhase = 'LookupRelease'
                        $releaseWatch = [Diagnostics.Stopwatch]::StartNew()
                        Send-ReportSignal $dialogue 'lookup' 'held'
                        $released = Receive-ReportSignal $dialogue 'lookup-release' 600
                        Assert-CoordinatorFixture ($released -ceq 'release' -and $slot.GetValue($broker) -eq 1 -and
                            ($roster.Calls.ToArray() -join '|') -ceq 'B.ReportLookup' -and $job.Order.Count -eq 0 -and
                            $roster.Dispatches.Count -eq 0) 'Work or disclosure preceded approval.'
                        Assert-CoordinatorFixture ($releaseWatch.ElapsedMilliseconds -lt 700) 'Indexed lookup handshake exceeded its fixture budget.'
                        $roster.Mode = 'Allow'
                        $roster.Release.Set()
                        Assert-CoordinatorFixture ($roster.Drained.Wait(3000) -and -not $roster.TimedOut) 'Lookup failed to drain.'
                        $recoveryPhase = 'Peer'
                    }
                    $ack = Receive-ReportSignal $dialogue "ack-$step" (120000 - $peerWait.ElapsedMilliseconds)
                    Assert-CoordinatorFixture ($ack -ceq $phase) "Reader did not finish $phase."
                    $step++
                    $recoveryPhase = 'Drain'
                    $watch = [Diagnostics.Stopwatch]::StartNew()
                    while ($slot.GetValue($broker) -ne 0 -and $watch.ElapsedMilliseconds -lt 5000) {
                        [Threading.Thread]::Sleep(10)
                    }
                    Assert-CoordinatorFixture ($slot.GetValue($broker) -eq 0) 'A saved read retained the slot.'
                    $recoveryPhase = 'Authority'
                    $actual = $roster.Calls.ToArray()
                    Assert-CoordinatorFixture (($actual -join '|') -ceq ($calls -join '|')) 'Wrong report approval sequence.'
                    $recoveryPhase = 'Effects'
                    Assert-CoordinatorFixture ($roster.Dispatches.Count -eq 0 -and
                        $job.Order.Count -eq 0 -and $job.Pages.Calls.Count -eq 0 -and $job.Proofs.Calls.Count -eq 0 -and
                        $null -eq $broker.GetCatalogResult($target) -and
                        $null -eq $broker.GetCatalogCapture($route,$revision,$target)) (
                        "Report read triggered work during $phase."
                    )
                    Assert-SyntheticTrace ''
                }
                if ($ObserveReport -and $observer::Drain() -cne 'Transfer') { throw 'Unexpected cold work.' }
                $recoveryPhase = 'Shutdown'
            }
            finally {
                if ($indexedReport -and $null -ne $roster.Release -and -not $roster.Release.IsSet) {
                    # The callback captured Mode before waiting. It reads membership after release.
                    $roster.DirectMembers = [string[]]@()
                    $roster.Mode = 'Removed'
                    $roster.Release.Set()
                }
                $broker.Dispose()
                if ($indexedReport) {
                    foreach ($signal in $roster.Held,$roster.Release,$roster.Drained) {
                        if ($null -ne $signal) { $signal.Dispose() }
                    }
                }
            }
            $reportOutput.WriteLine('RecoveredOnce')
        }
        finally { $reportInput.Dispose(); $reportOutput.Dispose() }
    }
    catch {
        [Console]::Error.WriteLine(('Recovery/{0}/{1}/{2}' -f $recoveryPhase, $_.InvocationInfo.ScriptLineNumber,
            $_.Exception.GetBaseException().GetType().Name))
        exit 1
    }
    return
}

try {
    . (Join-Path $PSScriptRoot 'installer/SignedCoordinatorFixture.ps1')
    if ($SignedBroker) {
        $approvedInputs = [IO.Path]::Combine($fixtureParent, 'signed inputs', $SignedBroker + '.json')
        Assert-CoordinatorFixture ($InstallerInputs -ceq $approvedInputs -and
            [IO.Path]::GetFileName($FixtureRoot) -ceq $SignedBroker) (
            'The signed broker requires its exact owned fixture approval.'
        )
        Assert-OrdinaryDirectory ([IO.Path]::GetDirectoryName($approvedInputs))
        Invoke-SignedCoordinatorBroker $FixtureRoot $approvedInputs $SignedBroker
        return
    }
    if ($CrashBroker) {
        Assert-CoordinatorFixture ($CrashRoute -ne [guid]::Empty -and
            $PackageRoot.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase)) (
            'The broker termination branch requires the owned fixture package and approved route.'
        )
        if ($CrashOccurrence -eq [guid]::Empty) {
            Assert-CoordinatorFixture ($CrashCheckpoint -ne [guid]::Empty -and
                $CrashStore.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase)) (
                'The checkpoint termination branch requires the owned fixture checkpoint store.'
            )
            Assert-OrdinaryDirectory $CrashStore
        }
        Assert-OrdinaryDirectory $PackageRoot
        New-CoordinatorDirectory $FixtureRoot @() $null
        $rootOwned = $true
        $kind = if ($CrashOccurrence -eq [guid]::Empty) { 'ordinary' } else { 'scheduled' }
        Add-CoordinatorFixturePhase $FixtureRoot ($kind + '-root')
        $env:ADPS_LoadDefaultDrive = '0'
        $env:PSModulePath = Join-Path $PSHOME 'Modules'
        $env:PSModuleAnalysisCachePath = Join-Path $FixtureRoot 'broker analysis'
        $module = Import-Module -Name (Join-Path $PackageRoot 'ADEnvironment.psd1') -PassThru -DisableNameChecking
        [ScanCoordinatorFixtureState]::Foreground = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
        Add-CoordinatorFixturePhase $FixtureRoot ($kind + '-manifest')
        if ($CrashOccurrence -ne [guid]::Empty) {
            # The manifest loads these types when the inert assessment is constructed.
            $selected = New-CoordinatorDomainRoute $CrashRoute 2
            $selectedStore = [ADAnalyzer.Assessment.ScanCoordinator]::StoragePath
            Assert-OrdinaryDirectory $selectedStore
            $selectedSeal = Join-Path $selectedStore 'coordinator.ready'
            Assert-CoordinatorFixture ($CrashWaiter -ne [guid]::Empty -and $CrashWaiter -ne $CrashOccurrence -and
                $CrashStorageSha256 -cmatch '^[0-9A-F]{64}$' -and
                (Get-FileHash -LiteralPath $selectedSeal -Algorithm SHA256).Hash -ceq $CrashStorageSha256) (
                'The scheduled child requires the exact disposable journal initialized by its fixture parent.'
            )
            $culture = [Globalization.CultureInfo]::InvariantCulture
            $dueUtc = [DateTimeOffset]::ParseExact($CrashDueTime, 'o', $culture)
            $admittedUtc = $dueUtc.AddMinutes(30)
            [ScanCoordinatorFixtureState]::SetScheduleClock($admittedUtc)
            [ScanCoordinatorFixtureState]::HoldNextDomainPage()
            $clockConstructor = [ADAnalyzer.Assessment.ScanCoordinator].GetConstructor(
                [Reflection.BindingFlags]'NonPublic,Instance', $null, [type[]]@([Func[DateTimeOffset]]), $null
            )
            $coordinator = $clockConstructor.Invoke([object[]]@([ScanCoordinatorFixtureState]::ScheduleClock))
            $coordinator.RegisterScan($CrashRoute, $CrashOperator, $selected.Assessment, $selected.Plan, $selected.Credential)
            if ($FaultPeer) {
                # The existing second account may connect but does not own the selected route.
                $coordinator.RegisterScan([guid]::NewGuid(), $FaultPeer, $selected.Assessment, $selected.Plan, $selected.Credential)
            }
            $coordinator.StartListening()
            Add-CoordinatorFixturePhase $FixtureRoot 'scheduled-listening'
            Assert-SyntheticTrace ''
            if ($FaultPeer) {
                $challenge = '{0}|{1:D}' -f $PID, $CrashOccurrence
                Send-CoordinatorFaultSignal $FixtureRoot 'ready' $challenge
                Wait-CoordinatorFaultSignal $FixtureRoot 'started' $challenge
                # An ordinary pipe client owns the active scan. Fail retirement of a separate
                # expired waiter after the broker creates its authentic terminal receipt.
                Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) 'Missing first page.'
                $waiter = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($CrashRoute, $CrashWaiter, $dueUtc)
                Assert-CoordinatorFixture ($coordinator.QueueScheduledScan($waiter).Phase -ceq 'Pending') 'Missing waiter.'
                $pending = Join-Path $selectedStore 'coordinator.pending'
                $pin = [IO.File]::Open($pending, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
                try {
                    [ScanCoordinatorFixtureState]::SetScheduleClock($waiter.DeadlineUtc)
                    $failed = $coordinator.AdvanceScheduledScan($waiter)
                }
                finally { $pin.Dispose() }
                Assert-CoordinatorFixture ($failed.Phase -ceq 'Unresolved' -and [IO.File]::Exists($pending) -and
                    $coordinator.GetScheduledScanStatus($waiter).Phase -ceq 'Skipped') 'Wrong retirement fault.'
                Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
                Send-CoordinatorFaultSignal $FixtureRoot 'held' $challenge
                Wait-CoordinatorFaultSignal $FixtureRoot 'release' $challenge

                # Observe the already owned worker only. All control requests travel over the real pipe.
                $flags = [Reflection.BindingFlags]'NonPublic,Instance'
                $work = $coordinator.GetType().GetField('activeWork', $flags).GetValue($coordinator)
                $operation = $work.GetType().GetField('Operation', $flags).GetValue($work)
                $completion = $operation.GetType().GetProperty('Completion', $flags).GetValue($operation, $null)
                $live = $selected.Assessment.Status($operation)
                Assert-CoordinatorFixture ($live.CancellationRequested -and -not $live.Settled -and
                    $live.DirectoryReadAttempts -eq 2) 'Cancellation did not reach the held operation.'
                [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
                Assert-CoordinatorFixture ($completion.Wait(12000)) 'Cancelled local worker did not finish.'
                $local = $selected.Assessment.Status($operation)
                Assert-CoordinatorFixture ($local.Phase -ceq 'Cancelled' -and $local.CancellationRequested -and
                    $local.DirectoryReadAttempts -eq 2 -and $local.Settled -and $local.CleanupState -ceq 'Complete' -and
                    -not $local.ResultAvailable) 'Local cancellation did not settle without a second page.'
                Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
                Send-CoordinatorFaultSignal $FixtureRoot 'settled' $challenge
                Wait-CoordinatorFaultSignal $FixtureRoot 'replayed' $challenge
                Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
                Send-CoordinatorFaultSignal $FixtureRoot 'verified' $challenge
                # The still-faulted coordinator cannot be disposed or reused. The parent contains this child.
                Start-Sleep -Seconds 65
                throw 'The fixture did not terminate the faulted broker process.'
            }

            $ready = Join-Path $FixtureRoot 'scheduled-ready'
            $temporaryReady = Join-Path $FixtureRoot 'scheduled-ready-writing'
            [IO.File]::WriteAllText($temporaryReady, [string]$PID)
            [IO.File]::Move($temporaryReady, $ready)

            # Cold startup finishes before the parent starts the provider-hold check.
            $trigger = Join-Path $FixtureRoot 'scheduled-trigger'
            Wait-CoordinatorFixtureSignal $trigger 'The scheduled fixture did not receive its exact dispatch trigger.'
            Assert-CoordinatorFixture ([IO.File]::ReadAllText($trigger) -ceq $CrashOccurrence.ToString('D')) (
                'The scheduled fixture received a trigger for another occurrence.'
            )
            Add-CoordinatorFixturePhase $FixtureRoot 'scheduled-trigger'
            $occurrence = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($CrashRoute, $CrashOccurrence, $dueUtc)
            $queued = $coordinator.QueueScheduledScan($occurrence)
            Assert-CoordinatorFixture ($queued.Phase -ceq 'Pending' -and $queued.DeadlineUtc -eq $dueUtc.AddHours(4)) (
                'The broker termination fixture did not queue the approved occurrence.'
            )
            $promotion = $coordinator.AdvanceScheduledScan($occurrence)
            Add-CoordinatorFixturePhase $FixtureRoot 'scheduled-admitted'
            Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) (
                'The scheduled broker did not reach the held first page.'
            )
            Add-CoordinatorFixturePhase $FixtureRoot 'scheduled-page'
            $held = $coordinator.GetScheduledScanStatus($occurrence)
            Assert-CoordinatorFixture ($promotion.AdmittedUtc -eq $admittedUtc -and $held.AdmittedUtc -eq $admittedUtc -and
                $held.DeadlineUtc -eq $queued.DeadlineUtc -and $held.Phase -ceq 'Collecting' -and
                -not $held.Operation.Settled -and -not $held.Operation.ResultAvailable -and
                $held.Operation.DirectoryReadAttempts -eq 2) (
                'The held provider attempt was not charged to the approved scheduled occurrence.'
            )
            $waiterDueUtc = $dueUtc.AddMinutes(15)
            $waiter = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($CrashRoute, $CrashWaiter, $waiterDueUtc)
            $queuedWaiter = $coordinator.QueueScheduledScan($waiter)
            Assert-CoordinatorFixture ($queuedWaiter.Phase -ceq 'Pending' -and $queuedWaiter.OccurrenceId -eq $CrashWaiter -and
                $queuedWaiter.DueUtc -eq $waiterDueUtc -and $queuedWaiter.DeadlineUtc -eq $waiterDueUtc.AddHours(4) -and
                $null -eq $queuedWaiter.AdmittedUtc -and $null -eq $queuedWaiter.Operation) (
                'The held broker did not persist the distinct waiter with its original deadline.'
            )
            Assert-SyntheticTrace 'Domain.Identity|Domain.Page1'
            $witness = '{0}|{1:D}|{2:D}|{3}|{4}|{5}|{6:D}|{7}|{8}|Domain.Identity|Domain.Page1' -f
                $PID, $CrashRoute, $CrashOccurrence, $dueUtc.ToString('o', $culture),
                $held.DeadlineUtc.ToString('o', $culture), $held.AdmittedUtc.ToString('o', $culture),
                $CrashWaiter, $queuedWaiter.DueUtc.ToString('o', $culture), $queuedWaiter.DeadlineUtc.ToString('o', $culture)
            $temporaryWitness = Join-Path $FixtureRoot 'scheduled.writing'
            [IO.File]::WriteAllText($temporaryWitness, $witness)
            [IO.File]::Move($temporaryWitness, (Join-Path $FixtureRoot 'scheduled-outstanding'))
            Start-Sleep -Seconds 65
            throw 'The fixture did not terminate the scheduled broker process.'
        }
        $approvedAt = [DateTimeOffset]::ParseExact($CrashApprovalTime, 'o', [Globalization.CultureInfo]::InvariantCulture)
        $selected = New-CoordinatorFixtureRoute A $approvedAt
        $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
        $coordinator.RegisterCheckpoint($CrashRoute, $CrashOperator, $selected.Assessment, $selected.Plan, $CrashCheckpoint,
            [ADAnalyzer.Assessment.CheckpointProfile]::new($CrashStore), $false, $selected.Credential)
        $coordinator.StartListening()
        Add-CoordinatorFixturePhase $FixtureRoot 'ordinary-listening'
        [IO.File]::WriteAllText((Join-Path $FixtureRoot 'listening'), [string]$PID)
        Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForFirstProvider()) (
            'The broker process never made the approved synthetic provider attempt.'
        )
        Assert-SyntheticTrace 'A.Identity'
        [IO.File]::WriteAllText((Join-Path $FixtureRoot 'outstanding'), 'A.Identity|' + $PID)
        Start-Sleep -Seconds 65
        throw 'The fixture did not terminate the exact broker process.'
    }

    $a = New-CoordinatorClientIdentity
    $b = New-CoordinatorClientIdentity
    Assert-CoordinatorFixture ($a.Sid -ne $b.Sid -and $a.Sid -ne $ownerSid -and $b.Sid -ne $ownerSid) (
        'The hosted fixture did not obtain two distinct client account SIDs.'
    )

    New-CoordinatorDirectory $FixtureRoot @($a.Sid, $b.Sid) $null -ShallowRead
    $rootOwned = $true
    $assets = Join-Path $FixtureRoot 'client assets'
    $pathA = Join-Path $FixtureRoot 'client A'
    $pathB = Join-Path $FixtureRoot 'client B'
    $checkpointA = Join-Path $FixtureRoot 'checkpoint A'
    $checkpointB = Join-Path $FixtureRoot 'checkpoint B'
    $serverRoot = Join-Path $FixtureRoot 'broker package'
    New-CoordinatorDirectory $assets @($a.Sid, $b.Sid) $null
    New-CoordinatorDirectory $pathA @() $a.Sid
    New-CoordinatorDirectory $pathB @() $b.Sid
    New-CoordinatorDirectory $checkpointA @() $null
    New-CoordinatorDirectory $checkpointB @() $null
    New-CoordinatorDirectory $serverRoot @() $null
    [IO.File]::WriteAllText((Join-Path $pathA 'scope.txt'), $a.Sid.Value)
    [IO.File]::WriteAllText((Join-Path $pathB 'scope.txt'), $b.Sid.Value)
    foreach ($name in 'ADEnvironment.psd1', 'bin', 'profiles', 'lib') {
        Copy-Item -LiteralPath (Join-Path $PackageRoot $name) -Destination $serverRoot -Recurse
    }
    Copy-Item -LiteralPath (Join-Path $PackageRoot 'bin') -Destination $assets -Recurse
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'PackagedScanCoordinatorClientFixture.ps1') -Destination $assets
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        # Keep the actual manifest broker in powershell.exe. A runspace host gives the
        # restricted client identities the same Desktop engine without console startup.
        $desktopClient = Join-Path $assets 'ScanCoordinatorDesktopClient.exe'
        Add-Type -Path (Join-Path $PSScriptRoot 'ScanCoordinatorDesktopClient.cs') `
            -OutputAssembly $desktopClient -OutputType ConsoleApplication

        # Desktop CodeDOM needs an ASCII scratch path. The package stays in the Unicode fixture tree.
        $compilerRoot = Join-Path $temporary ('coordinator-compiler-' + [guid]::NewGuid().ToString('N'))
        Assert-CoordinatorFixture ($compilerRoot -cmatch '^[\x20-\x7e]+$') 'Desktop fixture compiler scratch must be ASCII.'
        New-CoordinatorDirectory $compilerRoot @($a.Sid, $b.Sid) $null -ShallowRead
        $compilerRootOwned = $true
        foreach ($account in $accounts) {
            $directory = Join-Path $compilerRoot $account.Name
            New-CoordinatorDirectory $directory @() $account.Sid
            $compilerDirectories[$account.Sid.Value] = $directory
        }

        # Build only the API fixture clients' common types. Do not prime the broker, CLI or either SID's cold control.
        $desktopClientTypesPath = Join-Path $assets 'CoordinatorTests.dll'
        $build = {
            param($Root)
            $ErrorActionPreference = 'Stop'
            $env:PSModulePath = Join-Path $PSHOME 'Modules'
            $env:PSModuleAnalysisCachePath = Join-Path $env:TEMP 'build-analysis'
            $env:ADPS_LoadDefaultDrive = '0'
            . (Join-Path $Root 'bin/AssessmentHost.ps1')
            $PSDefaultParameterValues = @{ 'Add-Type:OutputAssembly' = Join-Path $Root 'CoordinatorTests.dll' }
            Initialize-ADAnalyzerAssessmentTypes
        }
        $output = @(& $engine -NoLogo -NoProfile -NonInteractive -Command $build -Args $assets)
        Assert-CoordinatorFixture ($LASTEXITCODE -eq 0 -and $output.Count -eq 0 -and
            [IO.File]::Exists($desktopClientTypesPath)) 'The Desktop client fixture build failed.'
        $desktopClientTypesHash = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $desktopClientTypesPath -Algorithm SHA256).Hash
    }

    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:PSModuleAnalysisCachePath = Join-Path $FixtureRoot 'broker analysis'
    [ScanCoordinatorFixtureState]::Foreground = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    $hostSource = Join-Path $serverRoot 'bin/AssessmentHost.ps1'
    $overlay = @'

function Get-ADAnalyzerDirectoryCommand([string]$Name, [switch]$AuthorizedReader) {
    if (-not $AuthorizedReader) {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedDefaultReader')
        throw 'The synthetic coordinator fixture requires the owned checkpoint reader.'
    }
    switch -CaseSensitive ($Name) {
        'Get-ADRootDSE' { return Get-Command Invoke-CoordinatorIdentityReply -CommandType Function }
        'Get-ADUser' { return Get-Command Invoke-CoordinatorUserReply -CommandType Function }
    }
    [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedSelector')
    throw 'The synthetic coordinator refused an unrelated raw selector.'
}

function Refuse-CoordinatorLegacyPolicy([string]$Route) {
    [ScanCoordinatorFixtureState]::Trace.Enqueue('ForbiddenPolicy:' + $Route)
    throw 'The synthetic coordinator refused a legacy policy or SYSVOL route.'
}

function Get-ADAnalyzerGpo {
    Refuse-CoordinatorLegacyPolicy 'Catalogue'
}

function Read-ADAnalyzerGpo {
    Refuse-CoordinatorLegacyPolicy 'Read'
}

function Get-ADAnalyzerPolicyApplicability {
    Refuse-CoordinatorLegacyPolicy 'Links'
}

function Read-AnalyzerPolicyXml {
    Refuse-CoordinatorLegacyPolicy 'SysvolXml'
}

function Assert-CoordinatorDomainEnvelope($Request, [pscredential]$Credential) {
    if ($Request.DirectoryAuthority -cne 'coordinator.fixture.invalid' -or
        $Request.Server -cne 'dc-domain.coordinator.fixture.invalid' -or
        $Request.SourceId -cne 'coordinator-source-domain' -or
        $Request.ReaderViewId -cne 'coordinator-view-domain' -or
        $Request.ReaderIdentity -cne 'domain@coordinator.fixture.invalid' -or
        $Credential.UserName -cne 'domain@coordinator.fixture.invalid') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedDomainAuthority')
        throw 'The synthetic Domain provider received an unapproved endpoint or reader.'
    }
}

function Read-ADAnalyzerDirectoryIdentity {
    param($Request, [pscredential]$Credential)

    Assert-CoordinatorDomainEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainDirectoryIdentity' -or
        $null -ne $Request.ContinuationToken -or
        ($Request.Properties -join '|') -cne 'dnsHostName|defaultNamingContext') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedDomainIdentity')
        throw 'The synthetic Domain identity request changed.'
    }
    [ScanCoordinatorFixtureState]::Observe('Domain.Identity',
        [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId)
    [ADAnalyzer.Assessment.DirectoryIdentity]::new(
        'dc-domain.coordinator.fixture.invalid', 'DC=coordinator,DC=fixture,DC=invalid', $true
    )
}

function Read-ADAnalyzerUserPage {
    param($Request, [pscredential]$Credential)

    Assert-CoordinatorDomainEnvelope $Request $Credential
    if ($Request.ScopeId -ceq 'coordinator-family-scope') {
        return Read-CoordinatorFamilyPage $Request
    }
    if ($Request.ScopeId -cin @('coordinator-interactive-scope', 'coordinator-scheduled-scope')) {
        if (($Request.ScopeId -ceq 'coordinator-interactive-scope' -and $Request.Operation -cne 'ReadDomainUserPage') -or
            ($Request.ScopeId -ceq 'coordinator-scheduled-scope' -and $Request.Operation -cne 'ReadDomainComputerPage')) {
            [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedInventoryAccount')
            throw 'The selected inventory scope received a request for another account family.'
        }
        return Read-CoordinatorFamilyPage $Request
    }
    if ($Request.Operation -cne 'ReadDomainUserPage' -or $Request.PageSize -ne 1 -or
        $Request.ScopeId -cne 'coordinator-domain-scope' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.SearchBase -cne 'DC=coordinator,DC=fixture,DC=invalid' -or
        $Request.PopulationFilter -cne '(&(objectClass=user)(objectCategory=person))' -or
        ($Request.Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedDomainPage')
        throw 'The synthetic Domain page request changed.'
    }
    $classes = [string[]]@('top', 'person', 'organizationalPerson', 'user')
    $observedAt = [datetimeoffset]'2030-01-02T10:00:00+00:00'
    $workerRunspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    if ($null -eq $Request.ContinuationToken) {
        [ScanCoordinatorFixtureState]::Observe('Domain.Page1', $workerRunspace)
        $first = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'01234567-89ab-4def-8080-28292a5cff00', 'CN=First,DC=coordinator,DC=fixture,DC=invalid',
            $classes, 'person', 0x10000
        )
        return $Request.CaptureDomainPage(@($first), $false, $true, $observedAt, 'fixture-domain-page-two')
    }
    if ($Request.ContinuationToken -ceq 'fixture-domain-page-two') {
        [ScanCoordinatorFixtureState]::Observe('Domain.Page2', $workerRunspace)
        $second = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'fedcba98-7654-4321-9090-001122334455', 'CN=Second,DC=coordinator,DC=fixture,DC=invalid',
            $classes, 'person', 0x20
        )
        return $Request.CaptureDomainPage(@($second), $true, $true, $observedAt, $null)
    }
    [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedDomainContinuation')
    throw 'The synthetic Domain continuation did not identify an approved page.'
}

function Read-CoordinatorFamilyPage($Request) {
    $filter = '(&(objectClass=user)(objectCategory=person))'
    if ($Request.Operation -ceq 'ReadDomainComputerPage') {
        $filter = '(&(objectClass=computer)(objectCategory=computer))'
    }

    if ($Request.Operation -cnotin @('ReadDomainUserPage', 'ReadDomainComputerPage') -or
        $Request.PageSize -ne 1 -or $Request.SearchScope -cne 'Subtree' -or
        $Request.SearchBase -cne 'DC=coordinator,DC=fixture,DC=invalid' -or
        $null -ne $Request.ContinuationToken -or $Request.PopulationFilter -cne $filter -or
        ($Request.Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedFamilyRequest')
        throw 'The synthetic coordinator received an unapproved family request.'
    }

    $workerRunspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
    if ($Request.Operation -ceq 'ReadDomainComputerPage') {
        [ScanCoordinatorFixtureState]::Observe('Family.Computers', $workerRunspace)
        $row = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'c88926fd-6b91-44d3-a74d-adecb519b496', 'CN=Computer,DC=coordinator,DC=fixture,DC=invalid',
            [string[]]@('top', 'person', 'organizationalPerson', 'user', 'computer'), 'Computer', 0x1002
        )
    }
    else {
        [ScanCoordinatorFixtureState]::Observe('Family.Users', $workerRunspace)
        $row = [ADAnalyzer.Assessment.UserRecord]::new(
            [guid]'e5c6ac47-b82b-4da3-8609-ad76ce1b9597', 'CN=User,DC=coordinator,DC=fixture,DC=invalid',
            [string[]]@('top', 'person', 'organizationalPerson', 'user'), 'Person', 0x10200
        )
    }

    $observedAt = [datetimeoffset]'2030-01-02T10:00:00+00:00'
    $Request.CaptureDomainPage(@($row), $true, $true, $observedAt, $null)
}

function Read-ADAnalyzerGroupPage {
    param($Request, [pscredential]$Credential)

    Assert-CoordinatorDomainEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainGroupPage' -or $Request.ScopeId -cne 'coordinator-interactive-scope' -or
        $Request.SearchBase -cne 'DC=coordinator,DC=fixture,DC=invalid' -or $Request.SearchScope -cne 'Subtree' -or
        $Request.PopulationFilter -cne '(&(objectClass=group)(objectCategory=group))' -or
        $Request.PageSize -ne 1 -or $null -ne $Request.ContinuationToken -or
        ($Request.Properties -join '|') -cne 'objectGUID|objectClass|objectCategory|distinguishedName') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedInventoryGroup')
        throw 'The synthetic Group reader received a request outside its exact approved scope.'
    }
    [ScanCoordinatorFixtureState]::Observe('Inventory.Groups',
        [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId)
    $row = [ADAnalyzer.Assessment.GroupRecord]::new(
        [guid]'66893fac-994a-42d4-80be-f515f1499480', 'CN=Managed Group,DC=coordinator,DC=fixture,DC=invalid',
        [string[]]@('top', 'group'), 'Group'
    )
    $Request.CaptureGroupPage(@($row), $true, $true, [datetimeoffset]'2030-01-02T10:00:01Z', $null)
}

function Read-ADAnalyzerGpoPage {
    param($Request, [pscredential]$Credential)

    Assert-CoordinatorDomainEnvelope $Request $Credential
    if ($Request.Operation -cne 'ReadDomainGpoPage' -or $Request.ScopeId -cne 'coordinator-scheduled-scope' -or
        $Request.SearchBase -cne 'CN=Policies,CN=System,DC=coordinator,DC=fixture,DC=invalid' -or
        $Request.SearchScope -cne 'OneLevel' -or $Request.PopulationFilter -cne '(objectClass=groupPolicyContainer)' -or
        $Request.PageSize -ne 1 -or $null -ne $Request.ContinuationToken -or
        ($Request.Properties -join '|') -cne 'objectGUID|name|objectClass|distinguishedName') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedInventoryGpo')
        throw 'The synthetic GPO reader received an unapproved metadata request.'
    }
    [ScanCoordinatorFixtureState]::Observe('Inventory.GPOs',
        [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId)
    $row = [ADAnalyzer.Assessment.GpoRecord]::new(
        [guid]'f1e5ed6c-8945-4117-a4d7-3f40b6b5d53d', '{12b54d82-4f21-474f-b12a-4fff94aca021}',
        'CN={12B54D82-4F21-474F-B12A-4FFF94ACA021},CN=Policies,CN=System,DC=coordinator,DC=fixture,DC=invalid',
        [string[]]@('top', 'container', 'groupPolicyContainer')
    )
    $Request.CaptureGpoPage(@($row), $true, $true, [datetimeoffset]'2030-01-02T10:00:02Z', $null)
}

function Get-CoordinatorReplyLabel([string]$Server, [pscredential]$Credential) {
    if ($Server -ceq 'dc-a.coordinator.fixture.invalid' -and $Credential.UserName -ceq 'a@coordinator.fixture.invalid') { return 'A' }
    if ($Server -ceq 'dc-b.coordinator.fixture.invalid' -and $Credential.UserName -ceq 'b@coordinator.fixture.invalid') { return 'B' }
    [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedAuthority')
    throw 'The synthetic coordinator did not bind the selected endpoint and reader.'
}

function Invoke-CoordinatorIdentityReply {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [string[]]$Properties)
    if (($Properties -join '|') -cne 'dnsHostName|defaultNamingContext' -or $PSBoundParameters.ErrorAction -ne 'Stop') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedIdentityArgs')
        throw 'The bound identity request changed.'
    }
    $label = Get-CoordinatorReplyLabel $Server $Credential
    [ScanCoordinatorFixtureState]::Observe(($label + '.Identity'), [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId)
    [pscustomobject]@{ DnsHostName = $Server; DefaultNamingContext = 'DC=coordinator,DC=fixture,DC=invalid' }
}

function Invoke-CoordinatorUserReply {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [string]$SearchBase, [string]$SearchScope,
        [string]$LDAPFilter, [string[]]$Properties, [int]$ResultPageSize, [int]$ResultSetSize)
    $label = Get-CoordinatorReplyLabel $Server $Credential
    $firstFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'
    $secondFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\98\BA\DC\FE\54\76\21\43\90\90\00\11\22\33\44\55))'
    $subject = switch -CaseSensitive ($LDAPFilter) {
        $firstFilter { [guid]'01234567-89ab-4def-8080-28292a5cff00' }
        $secondFilter { [guid]'fedcba98-7654-4321-9090-001122334455' }
    }
    if ($SearchBase -cne ('OU=' + $label + ',DC=coordinator,DC=fixture,DC=invalid') -or $SearchScope -cne 'OneLevel' -or
        $null -eq $subject -or $ResultPageSize -ne 1 -or $ResultSetSize -ne 1 -or
        ($Properties -join '|') -cne 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName' -or
        $PSBoundParameters.ErrorAction -ne 'Stop') {
        [ScanCoordinatorFixtureState]::Trace.Enqueue('UnexpectedUserArgs')
        throw 'The bounded account request changed.'
    }
    [ScanCoordinatorFixtureState]::Observe(($label + '.User'), [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId)
    [pscustomobject]@{
        ObjectGUID = $subject
        DistinguishedName = 'CN=Synthetic,' + $SearchBase
        ObjectClass = @('top', 'person', 'organizationalPerson', 'user')
        ObjectCategory = 'person'
        UserAccountControl = 66048
    }
}
'@
    [IO.File]::AppendAllText($hostSource, $overlay, [Text.UTF8Encoding]::new($false))
    $module = Import-Module -Name (Join-Path $serverRoot 'ADEnvironment.psd1') -PassThru -DisableNameChecking
    foreach ($legacyPolicy in 'Get-ADAnalyzerGpo', 'Read-ADAnalyzerGpo', 'Get-ADAnalyzerPolicyApplicability', 'Read-AnalyzerPolicyXml') {
        $blocked = $false
        try { & $module { param($CommandName) & $CommandName } $legacyPolicy }
        catch { $blocked = $_.Exception.Message -ceq 'The synthetic coordinator refused a legacy policy or SYSVOL route.' }
        Assert-CoordinatorFixture $blocked 'The packaged fixture did not block a forbidden policy boundary.'
    }
    Assert-SyntheticTrace 'ForbiddenPolicy:Catalogue|ForbiddenPolicy:Read|ForbiddenPolicy:Links|ForbiddenPolicy:SysvolXml'
    [string]$controlAttempt = ''
    while ([ScanCoordinatorFixtureState]::Trace.TryDequeue([ref]$controlAttempt)) {
        # Drain the calibrated controls before measuring any acquisition.
    }
    # The packaged factory loads the coordinator types on first use.
    $issuedRoute = New-CoordinatorDomainRoute ([guid]::NewGuid()) 2
    $peerRoute = New-CoordinatorDomainRoute ([guid]::NewGuid()) 2
    Assert-SyntheticTrace ''

    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData,
        [Environment+SpecialFolderOption]::DoNotVerify)
    Assert-OrdinaryDirectory $programData
    $storagePath = [ADAnalyzer.Assessment.ScanCoordinator]::StoragePath
    Assert-CoordinatorFixture ($storagePath -ceq (Join-Path $programData 'ADAnalyzer.ScanCoordinator')) (
        'The coordinator storage path differs from the app-owned fixed test scope.'
    )
    # Fresh manual journal only. Run before creating the ordinary and scheduled fixture stores.
    $issuedTrace = 'Domain.Identity|Domain.Page1|Domain.Page2'
    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeIssuedStorage()
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeIssuedStorage()
    Assert-OperatorMode $peerRoute $issuedRoute $false
    $refusedSchedule = $false
    try { [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage() }
    catch {
        $refusedSchedule = $_.Exception.GetBaseException().Message -ceq
            'Issued coordinator storage cannot accept scheduled occurrences.'
    }
    Assert-CoordinatorFixture $refusedSchedule 'The manual journal unexpectedly accepted scheduled work.'
    $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
    $coordinator.RegisterScan($issuedRoute.Id, $b.Sid.Value, $issuedRoute.Assessment, $issuedRoute.Plan, $issuedRoute.Credential)
    $coordinator.RegisterScan($peerRoute.Id, $a.Sid.Value, $peerRoute.Assessment, $peerRoute.Plan, $peerRoute.Credential)
    $coordinator.StartListening()
    $reject = Start-CoordinatorClient $b IssuedReject $pathB $pathA $issuedRoute.Id ([guid]::NewGuid()) $peerRoute.Id
    Assert-CoordinatorClientExit $reject
    $abandoned = [guid]::ParseExact([IO.File]::ReadAllText($reject.PhaseFile + '.abandoned'), 'D')
    Assert-SyntheticTrace ''
    Assert-CoordinatorFixture (-not [IO.File]::Exists((Join-Path $storagePath 'coordinator.active')) -and
        [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 0) 'An offer alone charged the journal.'

    $lost = Start-CoordinatorClient $b IssuedLost $pathB $pathA $issuedRoute.Id ([guid]::NewGuid()) $peerRoute.Id
    Assert-CoordinatorClientExit $lost
    $lostId = [guid]::ParseExact([IO.File]::ReadAllText($lost.PhaseFile + '.issued'), 'D')
    Assert-SyntheticTrace $issuedTrace
    Assert-CoordinatorFixture ($lostId -ne $abandoned -and $null -ne $coordinator.GetScanResult($lostId) -and
        $null -eq $coordinator.GetScanResult($abandoned)) 'Lost reply lost the exact result or rebound a refused ID.'
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a IssuedPeer $pathA $pathB $issuedRoute.Id $lostId $abandoned)
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        'PASS Desktop coordinator retained two cold client identities and loaded the common build in a fresh API process'
    }
    Assert-SyntheticTrace $issuedTrace
    $coordinator.Dispose()
    $coordinator = $null

    $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
    $coordinator.RegisterScan($issuedRoute.Id, $b.Sid.Value, $issuedRoute.Assessment, $issuedRoute.Plan, $issuedRoute.Credential)
    $coordinator.RegisterScan($peerRoute.Id, $a.Sid.Value, $peerRoute.Assessment, $peerRoute.Plan, $peerRoute.Credential)
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedReopen $pathB $pathA $issuedRoute.Id $lostId $abandoned)
    Assert-SyntheticTrace $issuedTrace
    $fresh = Start-CoordinatorClient $b IssuedAccepted $pathB $pathA $issuedRoute.Id ([guid]::NewGuid()) $lostId
    Assert-CoordinatorClientExit $fresh
    $freshId = [guid]::ParseExact([IO.File]::ReadAllText($fresh.PhaseFile + '.issued'), 'D')
    Assert-CoordinatorFixture ($freshId -notin $lostId, $abandoned -and $null -ne $coordinator.GetScanResult($freshId) -and
        $null -eq $coordinator.GetScanResult($lostId)) 'Fresh confirmation repeated a prior logical operation.'
    Assert-SyntheticTrace ($issuedTrace + '|' + $issuedTrace)
    $coordinator.Dispose()
    $coordinator = $null

    $pair = Get-IssuedFixturePair $lostId $freshId
    $issuedActive = Join-Path $storagePath 'coordinator.active'
    if ($DevelopmentChecks) {
        # The two real protected receipts and the exact store inventory were verified above.
        $childrenOnDisk = @($pair.Files.FullName)
    }
    else {
        $batch = $pair.Batch
        $firstFile = $pair.First
        $expectedFiles = $pair.Names
        # A v3 receipt is protected for this exact store and generation. Legacy records cannot be transplanted.
        $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($storagePath))
        Assert-CoordinatorFixture ($volume.AvailableFreeSpace -ge (2 * 16384 * 8KB)) 'Insufficient space for issued receipts.'
        $beforeBytes = $volume.AvailableFreeSpace
        $heldReceipt = $firstFile[0].FullName
        $knownIds = [Collections.Generic.HashSet[guid]]::new([guid[]]@($lostId, $freshId, $abandoned))
        $oldNames = [Collections.Generic.HashSet[string]]::new([string[]]($expectedFiles[3..4]), [StringComparer]::Ordinal)
        $newNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $expectedIssuedTrace = $issuedTrace + '|' + $issuedTrace
        Add-IssuedHistory $batch $lostId $oldNames 2
        $coordinator = Start-IssuedFixtureBroker
        $lastOld = Invoke-IssuedScan $coordinator $batch $oldNames
        $expectedIssuedTrace += '|' + $issuedTrace
        $secondBatch = Invoke-IssuedTurnover $coordinator $lastOld 8192
        $firstNew = Invoke-IssuedScan $coordinator $secondBatch $newNames
        $expectedIssuedTrace += '|' + $issuedTrace
        Assert-SyntheticTrace $expectedIssuedTrace
        $coordinator.Dispose()
        $coordinator = $null

        Add-IssuedHistory $secondBatch $firstNew $newNames 8193
        $coordinator = Start-IssuedFixtureBroker
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedReopen $pathB $pathA $issuedRoute.Id $lostId $abandoned)
        $lastNew = Invoke-IssuedScan $coordinator $secondBatch $newNames
        $expectedIssuedTrace += '|' + $issuedTrace
        Assert-CoordinatorFixture ($oldNames.Count -eq 8192 -and $newNames.Count -eq 8192) 'Unexpected batch populations.'
        $kept = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            foreach ($name in $newNames) {
                $bytes = [IO.File]::ReadAllBytes([IO.Path]::Combine($storagePath, $name))
                $kept.Add($name, [Convert]::ToBase64String($hash.ComputeHash($bytes)))
            }
        }
        finally { $hash.Dispose() }

        # Permit authentication, then refuse the exclusive retirement of the real lost-reply receipt.
        $held = [IO.File]::Open($heldReceipt, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            $nextBatch = Invoke-IssuedTurnover $coordinator $lastNew 16384
            $reported = $false
            try { $coordinator.Dispose() }
            catch {
                $cause = $_.Exception
                while ($null -ne $cause -and $cause -isnot [IO.IOException]) { $cause = $cause.InnerException }
                $reported = $null -ne $cause -and $cause.Message -ceq 'The coordinator could not retire its completed request batch.'
            }
            Assert-CoordinatorFixture $reported 'Shutdown hid the interrupted retirement.'
            $coordinator = $null
            Assert-SyntheticTrace $expectedIssuedTrace
        }
        finally { $held.Dispose() }

        $recovery = [Diagnostics.Stopwatch]::StartNew()
        $coordinator = Start-IssuedFixtureBroker
        $recovery.Stop()
        Assert-CoordinatorFixture (-not [IO.File]::Exists((Join-Path $storagePath 'coordinator.turnover')) -and
            -not [IO.File]::Exists($issuedActive) -and
            [IO.Directory]::GetFiles($storagePath, '*.receipt').Length -eq 8192) 'Reopen did not recover one complete batch.'
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedRetired $pathB $pathA $issuedRoute.Id $lostId $lastOld)
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedReopen $pathB $pathA $issuedRoute.Id $firstNew $lostId)
        Assert-SyntheticTrace $expectedIssuedTrace
        Assert-CoordinatorFixture (-not [IO.File]::Exists($issuedActive)) 'A retired replay opened a reservation.'
        $resumedId = Invoke-IssuedScan $coordinator $nextBatch $newNames
        $expectedIssuedTrace += '|' + $issuedTrace
        Assert-SyntheticTrace $expectedIssuedTrace
        $coordinator.Dispose()
        $coordinator = $null
        $coordinator = Start-IssuedFixtureBroker
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedReopen $pathB $pathA $issuedRoute.Id $resumedId $lostId)
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b IssuedRetired $pathB $pathA $issuedRoute.Id $freshId $lastOld)
        $coordinator.Dispose()
        $coordinator = $null
        Assert-SyntheticTrace $expectedIssuedTrace

        Assert-OrdinaryDirectory $storagePath
        $childrenOnDisk = [IO.Directory]::GetFileSystemEntries($storagePath)
        $expectedNames = [Collections.Generic.HashSet[string]]::new($newNames, [StringComparer]::Ordinal)
        $expectedNames.UnionWith([string[]]@('scan.lease', 'coordinator.ready', 'coordinator.batches'))
        Assert-CoordinatorFixture ($newNames.Count -eq 8193 -and $childrenOnDisk.Length -eq $expectedNames.Count) (
            'Unexpected physical population after the first post-retirement admission.'
        )
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            foreach ($file in $childrenOnDisk) {
                $name = [IO.Path]::GetFileName($file)
                Assert-CoordinatorFixture ($expectedNames.Remove($name) -and -not $oldNames.Contains($name) -and
                    -not ([IO.File]::GetAttributes($file) -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory))) (
                    'Unexpected child in the disposable issued store. Preserve it for recovery.'
                )
                if ($kept.ContainsKey($name)) {
                    Assert-CoordinatorFixture ($kept[$name] -ceq [Convert]::ToBase64String($hash.ComputeHash([IO.File]::ReadAllBytes($file)))) (
                        'Turnover changed a retained protected receipt.'
                    )
                }
            }
        }
        finally { $hash.Dispose() }
        Assert-CoordinatorFixture ($expectedNames.Count -eq 0) 'Reopen lost a retained receipt or control file.'
    }
    foreach ($file in $childrenOnDisk) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($storagePath)
    $storageOwned = $false
    if (-not $DevelopmentChecks) {
        Write-Host ('Issued rollover recovery incl listener ms {0} free bytes before/after {1}|{2}' -f
            $recovery.ElapsedMilliseconds, $beforeBytes, $volume.AvailableFreeSpace)
    }
    [string]$verifiedIssued = ''
    while ([ScanCoordinatorFixtureState]::Trace.TryDequeue([ref]$verifiedIssued)) {
        # Only the already-verified issued Domain executions precede the ordinary storage scenario.
    }

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-RestrictedOperators
    $foregroundStorage = $false
    $storageOwned = $false
    while ([ScanCoordinatorFixtureState]::Trace.TryDequeue([ref]$verifiedIssued)) {
        # Drain the two asserted operator-bound executions before the ordinary scenarios.
    }
    'PASS packaged Windows coordinator bound two authenticated pipe clients to direct synthetic operator approvals'
    'Restricted coordinator streams isolated=4 exited=2'
    'PASS packaged Windows coordinator refused withdrawn offers, stale authority, and unapproved receipt disclosure'
    'PASS packaged Windows coordinator rechecked operator approval after admission and denied worker dispatch before any reads'
    'PASS packaged private Cancel refused a held grant without losing its charge and accepted a timely fresh grant'
    'PASS packaged Windows coordinator kept raw storage and checkpoint Resume private across operator mode and revision changes'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    . (Join-Path $PSScriptRoot 'CatalogWorkerFixture.ps1')
    Test-RestrictedCatalog
    $storageOwned = $false
    Assert-RecordedOwner $script:limitedRecording
    Test-DetachedCatalogRead $script:limitedRecording $script:pairedRecording
    $script:limitedRecording = $script:pairedRecording = $null
    'PASS packaged Windows catalog rejected late authorization withdrawal before roster and page reads with one failed receipt'
    'PASS packaged Windows catalog held one restricted request through cancelled page and failed notification'
    'PASS packaged Windows catalog retained only the exact approved receipt after restart'
    'PASS packaged Windows catalog client retrieved exact owner summaries across slot replacement with no reread'

    Test-RecoverySignalLock
    'PASS packaged recovery signal retried a held request within its original deadline and refused a persistent lock'

    foreach ($journalMode in 'Missing', 'Receipt') {
        New-CoordinatorDirectory $storagePath @() $null
        $storageOwned = $true
        [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
        $foregroundStorage = $true
        $foregroundReceipts = @()
        Test-JournalRecovery $journalMode
        $storageOwned = $false
        $foregroundStorage = $false
    }
    'PASS packaged restricted journal retained a successful result without a terminal receipt and refused replay after owner loss'
    'PASS packaged restricted journal recovered one committed receipt across failed retirement and two racing claimants'
    foreach ($journalMode in 'Missing', 'Receipt') {
        New-CoordinatorDirectory $storagePath @() $null
        $storageOwned = $true
        [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
        $foregroundStorage = $true
        $foregroundReceipts = @()
        Test-JournalRecovery $journalMode -Siblings
        $storageOwned = $false
        $foregroundStorage = $false
    }
    'PASS packaged restricted journal race between sibling processes retained one unresolved reservation without replay'
    'PASS packaged restricted journal race between sibling processes recovered the original terminal receipt without replay'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    Test-SharedCatalog
    $storageOwned = $false
    $foregroundStorage = $false
    $foregroundReceipts = @()
    'PASS packaged shared catalog revoked the connected initiator and allowed the authenticated peer to cancel'
    'PASS packaged shared catalog retained stalled authorization charges and preserved both operation issuers'
    'PASS packaged profile pressure retained three late confirmations, denied six starts, preserved peer Status and Cancel and admitted fresh work only after settlement'
    'PASS packaged shared catalog rechecked peer summary disclosure without additional reads'

    $source = Join-Path $PSScriptRoot 'ForegroundClientFixture.cs'
    $foregroundHost = Join-Path $assets 'ForegroundClientFixture.exe'
    Add-Type -LiteralPath $source -ErrorAction Stop
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /target:exe "/out:$foregroundHost" $source
    Assert-CoordinatorFixture ($LASTEXITCODE -eq 0 -and [IO.File]::Exists($foregroundHost)) (
        'Could not build the disposable Windows foreground client host.'
    )
    'PASS packaged broker bound the issued report to its admission and replaced it without retaining cancelled work'
    'PASS packaged capture held its charge, isolated overflow, and preserved Unknown, NotApplicable and withheld positions'
    'PASS packaged fresh recorded reader preserved Limited and Complete detail and rejected a substituted configured position'
    'PASS packaged recorded one missing audit position and preserved the exact approved exception link'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    if ($WaitForPackageChecks -and -not $DevelopmentChecks) {
        # Keep disk-heavy history fills serial. Use the separate cold Save launches for overlap.
        Assert-CoordinatorFixture ($volume.AvailableFreeSpace -ge (4 * 16384 * 8KB)) 'Insufficient space for protected fixtures.'
        Invoke-IndependentHistoryFill $programData { Test-SharedSave }
    }
    else { Test-SharedSave }
    if ($WaitForPackageChecks) {
        Assert-SyntheticTrace ''
        if (-not $DevelopmentChecks) {
            'PASS Desktop legacy receipt and independent Save checks settled before the next broker'
        }
    }
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged shared Save preserved the issued answer and charge through create-only publication'
    'PASS packaged shared Save recovered the exact original by request on two fresh listeners without dispatch'
    'PASS packaged shared Save retained complete results and the original bytes through one-byte and full-profile quota refusals'
    'PASS packaged quota refusal survived repeated broker lookup while another Save awaited settlement or release'
    'PASS packaged background preserved a complete scan and earlier reports when its profile quota refused Save'
    'PASS packaged peer read the completed background summary and received no report after a profile quota refusal'
    'PASS packaged shared Save retained one charged result and receipt after client loss between report commit and journal settlement'
    'PASS packaged report retirement preserved a published result while its terminal journal was held'
    'PASS packaged report expiry enforced seven and thirty days across revision changes and refused further disclosure while pinned'
    'PASS packaged broker startup removed only the due settled report in its approved partition and preserved quota refusals'
    'PASS packaged retirement preserved the due report and all receipts when only the settlement attempt contradicted the saved choice'
    'PASS packaged retirement preserved a contradictory Done digest while clearing a due publication and a valid final claim'
    'PASS packaged same-label report partition retained its exact report and quota refusal through original expiry'
    'PASS packaged dormant report stayed charged through two host quota refusals and the next Save succeeded after authorized retirement'
    'PASS fresh packaged broker reconciled the lost reply twice by exact request without restarting work'
    'PASS packaged report reopened the first exact publication for a different approved peer after broker restart'
    'PASS packaged two-user issue matched independent positions and rejected swapped verdicts and a changed check'
    'PASS packaged approved peer reopened those positions after restart and rejected swapped verdicts and a changed check'
    'PASS packaged report denied an excluded peer and enforced revocation before and during disclosure without dispatch'
    'PASS packaged report required the current and original approvals across edition turnover and refused an unrelated profile'
    'PASS observed broker transfer reopened one report without managed collection, reevaluation, path resolution or publication'
    'PASS packaged Save refused all eleven authority cuts and recovered without republishing after a discarded reply'
    'PASS packaged Save distinguished byte-identical competition, changed custody, lease contention and host quota'

    # The exact README background command covers Limited Save and whole-report reopening.
    foreach ($reportCase in @{}, @{ Readme = $true }, @{ Background = $true; Readme = $true }) {
        New-CoordinatorDirectory $storagePath @() $null
        $storageOwned = $true
        [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
        $foregroundStorage = $true
        $foregroundReceipts = @()
        if ($reportCase.ContainsKey('Background')) {
            $retained = @{}
            Test-LimitedSavedReport @reportCase -Retained $retained
            Test-LimitedSavedReport -Oversized -Retained $retained
            'PASS packaged mixed scan retained indexed history during a held row and preserved the independent background receipt through cleanup'
        }
        else { Test-LimitedSavedReport @reportCase }
        $storageOwned = $false
        $foregroundStorage = $false
    }
    'PASS packaged peer reopened a Limited report without losing the exception link, underlying finding or missing subject count'
    'PASS packaged CLI selected exact object rows and links from small and oversized indexed reports'
    'PASS packaged indexed report refused raw access for both operators and refused both reads after peer revocation'
    'PASS packaged background published a Limited report with exact peer readback of the exception and coverage gap'
    'PASS packaged README shared CLI without Verbose saved Limited detail, detached and reopened by confirmed ID'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-IndexedDomainReports
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged indexed reports isolated the same local user across two domain registrations without dispatch on reopen'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-SharedBackground
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged background refused missing Save, stale consent and unavailable grants without replay'
    'PASS packaged detached Save exited during the first page, kept its charge through the journal and reopened the exact report'
    'PASS packaged detached scan refused foreground and direct starts through held page and journal while retaining peer control'
    'PASS packaged background lost its accepted start reply, queried the same ID once and retained peer cancellation'
    'PASS packaged background withheld dispatch on pipe loss before Detach and reopened the exact accepted report on a fresh broker'
    'PASS packaged background recovered a lost launch reply and released only the matching committed Save before authorized restart readback'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-SharedLateConflict
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged shared foreground withheld cancelled prefixes before a missing continuation and a late duplicate'
    'PASS packaged shared foreground retained the issued conflict through peer cancellation and durable settlement'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    $displayFixture = @(
        '[CmdletBinding()]'
        'param([string]$OutputCase, [switch]$Shared, [string]$ProfileId, [switch]$Detail, [string]$FailOn)'
        '$ErrorActionPreference = "Stop"'
    )
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        # These three cases exercise display and console behavior. The real direct and cmd clients still start cold.
        $displayFixture += @(
            '$clock = [Diagnostics.Stopwatch]::StartNew()'
            ('$expectedClientHash = "{0}"' -f $desktopClientTypesHash)
            '$clientPath = [IO.Path]::Combine($PSScriptRoot, "CoordinatorTests.dll")'
            '$file = [IO.File]::OpenRead($clientPath)'
            'try {'
            '    $sha = [Security.Cryptography.SHA256]::Create()'
            '    try { $clientHash = [BitConverter]::ToString($sha.ComputeHash($file)).Replace("-", "") }'
            '    finally { $sha.Dispose() }'
            '    if ($clientHash -cne $expectedClientHash) { throw "Unexpected Desktop display client assembly hash." }'
            '    $hashMs = $clock.ElapsedMilliseconds'
            '    $clientTypes = [Reflection.Assembly]::LoadFrom($clientPath)'
            '    $loadedMs = $clock.ElapsedMilliseconds'
            '    $analyzer = "ADAnalyzer.Assessment.Analyzer" -as [type]'
            '    $pilot = "ADAnalyzer.Assessment.ForegroundPilot" -as [type]'
            '    if ($clientTypes.Location -ine $clientPath -or $null -eq $analyzer -or $null -eq $pilot -or'
            '        $clientTypes -ne $analyzer.Assembly -or $clientTypes -ne $pilot.Assembly) {'
            '        throw "The Desktop display client did not bind to the owned fixture assembly."'
            '    }'
            '}'
            'finally { $file.Dispose() }'
            '$boundMs = $clock.ElapsedMilliseconds'
        )
    }
    $displayFixture += @(
        '[void][Reflection.Assembly]::LoadFrom(([IO.Path]::Combine($PSScriptRoot, "ForegroundClientFixture.exe")))'
        '[ForegroundDisplayGate]::Attach($OutputCase)'
    )
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $displayFixture += @(
            '$attachedMs = $clock.ElapsedMilliseconds'
            # The nested launcher skips the direct client's qualified Add-Type. Resolve
            # its built-in Write-Verbose provider explicitly inside the timed cold process.
            'Microsoft.PowerShell.Core\Import-Module Microsoft.PowerShell.Utility -Verbose:$false -ErrorAction Stop'
            '$PSModuleAutoLoadingPreference = "ModuleQualified"'
            '[Console]::Out.WriteLine(("DisplaySetup hashMs={0} loadMs={1} bindMs={2} attachMs={3} utilityMs={4}" -f'
            '    $hashMs, ($loadedMs - $hashMs), ($boundMs - $loadedMs), ($attachedMs - $boundMs),'
            '    ($clock.ElapsedMilliseconds - $attachedMs)))'
            '[Console]::Out.Flush()'
        )
    }
    $displayFixture += @(
        '[void]$PSBoundParameters.Remove("OutputCase")'
        '& ([IO.Path]::Combine($PSScriptRoot, "bin", "Invoke-ADAnalyzerForeground.ps1")) @PSBoundParameters'
        'exit $LASTEXITCODE'
    )
    [IO.File]::WriteAllLines((Join-Path $assets 'ForegroundDisplayFixture.ps1'), [string[]]$displayFixture)
    Test-SharedForeground
    Test-InventoryDetail
    [ScanCoordinatorFixtureState]::VerifyForegroundWithdrawal([ADAnalyzer.Assessment.ScanCoordinator])
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged shared foreground checked ten independent approval mismatches before admission'
    'PASS packaged shared foreground distinguished a withdrawn recovery ID from a confirmed PowerShell scan'
    'PASS packaged shared foreground refused a waiting cmd approval revision change before a second dispatch'
    'PASS packaged shared foreground revoked the attachment, allowed peer cancellation and settled cmd detail under the original issuers'
    'PASS packaged shared foreground charged a lost terminal through cancellation and settled without replay'
    'PASS packaged shared foreground reconciled an undisclosed start once without publishing a scan ID'
    'PASS packaged shared foreground joined a withdrawal during dispatch approval'
    'PASS packaged shared detail tied clean and inventory-only observations to the issued collection'
    'PASS packaged shared detail withheld disputed inventory and preserved unrelated qualified observations'
    'PASS packaged shared detail distinguished same-evidence positions and stopped at mid-report revocation'
    'PASS packaged shared foreground peer cancellation withheld both provisional families through settlement'
    'PASS packaged shared foreground refused a restored profile at slot release without a delayed start'
    'PASS packaged shared foreground Ctrl+C withdrew a waiting peer before confirmation without disturbing the holder'
    'PASS packaged shared foreground Ctrl+C cancelled one held page and exited after settlement'
    'PASS packaged shared detail stopped on one and two Ctrl+C signals and preserved the issued result'
    'PASS packaged shared detail preserved the authorized prefix and issuer on a closed pipe sink'
    'PASS packaged shared foreground kept peer status and cancellation live through held client output'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-ProfileEdits
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged shared profile edits serialized two operators, refused a stale waiter and reopened the restored revision'
    'PASS packaged editable profile required independent confirmation after rollback and before dispatch and suspended an uncertain edit'
    'PASS packaged profile restart blocked a split selection and required fresh confirmation after an interrupted edit'
    'PASS packaged profile history refused an orphan transition with stale, skipped and complete approvals'
    'PASS packaged profile registration refused r9 with the final transition missing and stale r8 after restoration without dispatch'
    'PASS packaged shared status required both current and original approval for an earlier terminal receipt'
    'PASS packaged restored r9 refused late, substituted and replayed r7 disclosure before a fresh authorized status'
    'PASS packaged shared foreground checked the 1800 default and exact session expiry boundaries'
    'PASS packaged shared foreground lost the confirming cmd tree and checked its recovery ID without a reservation'
    'PASS packaged shared foreground refused a stale confirmation on a connected client before reservation'
    'PASS packaged shared foreground kept one r7 waiter through contention and refused delayed starts after Busy and terminal loss'
    'PASS packaged shared foreground released the restored r9 slot to one bounded PowerShell waiter'

    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-SharedRosterRefresh
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged shared registration after drain served operator 64 on a second profile and refused 65'

    # Keep all three cold client launches in the held-page control clear of other package work.
    if ($WaitForPackageChecks) {
        Assert-CoordinatorFixture ([Console]::ReadLine() -ceq 'package-checks-finished') 'Package checks did not settle.'
        'PASS isolated the owner pilot after the other packaged workers drained'
    }
    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeRestrictedStorage()
    $foregroundStorage = $true
    $foregroundReceipts = @()
    Test-ForegroundPilot
    $storageOwned = $false
    $foregroundStorage = $false
    'PASS packaged foreground contained real shell descendants and drained all client jobs and streams'
    'PASS packaged foreground PowerShell and cmd clients preserved default, severity, detail and Limited exits'
    'PASS packaged foreground refused wrong owner, profile and busy waits without delayed admission'
    'PASS packaged foreground isolated owner and profile refusals with startup, authorization and shutdown timings'
    'PASS packaged foreground terminal loss cancelled one held read and retained capacity until settlement'

    # Start the ordinary approval window after the durable history trials.
    $routes = @{}
    $approvalNow = [DateTimeOffset]::UtcNow
    foreach ($label in 'A', 'B') {
        $routes[$label] = New-CoordinatorFixtureRoute $label $approvalNow
    }
    $domain = New-CoordinatorDomainRoute ([guid]::NewGuid()) 2
    Assert-SyntheticTrace ''
    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeStorage()
    $priorSeal = [IO.Path]::Combine($storagePath, 'coordinator.ready')
    $sealBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($priorSeal))
    $refusedUpgrade = $false
    try { [ADAnalyzer.Assessment.ScanCoordinator]::InitializeIssuedStorage() }
    catch { $refusedUpgrade = $_.Exception.GetBaseException().Message -ceq 'Issued requests require fresh coordinator storage.' }
    Assert-CoordinatorFixture ($refusedUpgrade -and
        $sealBytes -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($priorSeal)) -and
        -not [IO.File]::Exists([IO.Path]::Combine($storagePath, 'coordinator.batches'))) (
        'The approved ordinary store was converted or rewritten.'
    )
    $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
    $coordinatorConstructor = $coordinator.GetType().GetConstructor([type[]]@())
    $storeA = [ADAnalyzer.Assessment.CheckpointProfile]::new($checkpointA)
    $storeB = [ADAnalyzer.Assessment.CheckpointProfile]::new($checkpointB)
    $crashStorePath = Join-Path $FixtureRoot 'checkpoint after broker loss'
    $recoveryStorage = [ADAnalyzer.Assessment.CheckpointProfile]::new($crashStorePath)
    $resumeRoute = [guid]::NewGuid()
    $expired = New-CoordinatorFixtureRoute A ($approvalNow.AddHours(-1))
    $coordinator.RegisterCheckpoint($expired.Id, $a.Sid.Value, $expired.Assessment, $expired.Plan,
        $expired.CheckpointRequest, $storeA, $false, $expired.Credential)
    $coordinator.RegisterCheckpoint($routes.A.Id, $a.Sid.Value, $routes.A.Assessment, $routes.A.Plan,
        $routes.A.CheckpointRequest, $storeA, $false, $routes.A.Credential)
    $coordinator.RegisterCheckpoint($routes.B.Id, $b.Sid.Value, $routes.B.Assessment, $routes.B.Plan,
        $routes.B.CheckpointRequest, $storeB, $false, $routes.B.Credential)
    $coordinator.RegisterCheckpoint($resumeRoute, $b.Sid.Value, $routes.B.Assessment, $routes.B.Plan,
        $routes.B.CheckpointRequest, $storeB, $true, $routes.B.Credential)
    $coordinator.RegisterScan($domain.Id, $b.Sid.Value, $domain.Assessment, $domain.Plan, $domain.Credential)
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a Expired $pathA $pathB $expired.Id ([guid]::NewGuid()) ([guid]::NewGuid()))
    Assert-SyntheticTrace ''
    Assert-EmptyCheckpointStore $checkpointA
    Assert-EmptyCheckpointStore $checkpointB

    $requestA = [guid]::NewGuid()
    $requestB = [guid]::NewGuid()
    $requestDomain = [guid]::NewGuid()
    $held = Start-CoordinatorClient $a Hold $pathA $pathB $routes.A.Id $requestA $requestB
    $ready = Join-Path $pathA 'admitted'
    Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForFirstProvider()) 'The exact accepted provider was never held.'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($ready) -and -not $held.Process.HasExited -and $watch.ElapsedMilliseconds -lt 5000) {
        Start-Sleep -Milliseconds 25
    }
    $expected = '{0}|{1}|{2}' -f $held.Process.Id, $a.Sid.Value, $requestA.ToString('D')
    Assert-CoordinatorFixture (-not $held.Process.HasExited -and [IO.File]::Exists($ready) -and
        [IO.File]::ReadAllText($ready) -ceq $expected) 'The admitted client process did not remain held through provider dispatch.'
    Assert-SyntheticTrace 'A.Identity'

    Assert-CoordinatorClientExit (Start-CoordinatorClient $b Blocked $pathB $pathA $routes.B.Id $requestB $requestA)
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b Blocked $pathB $pathA $domain.Id $requestDomain $requestA)
    Assert-SyntheticTrace 'A.Identity'
    Assert-EmptyCheckpointStore $checkpointB
    $held.Process.Kill()
    Assert-CoordinatorFixture ($held.Process.WaitForExit(5000)) 'The exact fixture-owned operator process did not exit.'
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a CancelOwner $pathA $pathB $routes.A.Id $requestA $requestB)
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b BlockedAfterCancel $pathB $pathA $routes.B.Id $requestB $requestA)
    Assert-SyntheticTrace 'A.Identity'
    Assert-EmptyCheckpointStore $checkpointB
    [ScanCoordinatorFixtureState]::ReleaseFirstProvider()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a SettledOwner $pathA $pathB $routes.A.Id $requestA $requestB)
    $cancelled = $routes.A.Assessment.ReadCheckpoint($routes.A.Plan, $routes.A.CheckpointRequest, $storeA)
    Assert-CoordinatorFixture ($cancelled.RunId -ne [guid]::Empty -and $null -eq $cancelled.FinishedAt -and
        $cancelled.Completed.Count -eq 1 -and $cancelled.Completed[0].SubjectGuid -eq $firstSubject -and
        $cancelled.Completed[0].Result.Outcome -ceq 'Unknown' -and
        $cancelled.Completed[0].Result.Reason -ceq 'DirectoryReadCancelled') (
        'The cancelled attempt did not preserve its settled incomplete checkpoint evidence.'
    )
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b Complete $pathB $pathA $routes.B.Id $requestB $requestA)
    Assert-SyntheticTrace 'A.Identity|B.Identity|B.User'
    $result = $coordinator.GetCheckpointProgress($requestB)
    $readback = $routes.B.Assessment.ReadCheckpoint($routes.B.Plan, $routes.B.CheckpointRequest, $storeB)
    Assert-CoordinatorFixture ($null -ne $result -and $result.RequestId -eq $routes.B.CheckpointRequest -and
        $result.RunId -eq $readback.RunId -and $result.RunId -ne $cancelled.RunId -and $null -eq $result.FinishedAt -and
        $result.Completed.Count -eq 1 -and $result.Completed[0].SubjectGuid -eq $firstSubject -and
        $result.Completed[0].EvaluationId -eq $readback.Completed[0].EvaluationId -and
        $result.Completed[0].Coverage -ceq 'Limited' -and $result.Completed[0].Result.Outcome -ceq 'Unknown' -and
        $result.Completed[0].Result.Reason -ceq 'ReaderViewUnverified') (
        'The separately retained checkpoint did not preserve the exact selected evidence and parked continuation.'
    )
    $requestBResume = [guid]::NewGuid()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b Complete $pathB $pathA $resumeRoute $requestBResume $requestA)
    Assert-SyntheticTrace 'A.Identity|B.Identity|B.User|B.Identity|B.User'
    $resumed = $coordinator.GetCheckpointProgress($requestBResume)
    Assert-CoordinatorFixture ($null -ne $resumed -and $resumed.RunId -eq $result.RunId -and
        $resumed.RequestId -eq $routes.B.CheckpointRequest -and $null -ne $resumed.FinishedAt -and
        $resumed.Completed.Count -eq 2 -and $resumed.Completed[0].EvaluationId -eq $result.Completed[0].EvaluationId -and
        $resumed.Completed[1].SubjectGuid -eq $secondSubject -and $resumed.Completed[1].Coverage -ceq 'Limited') (
        'Explicit coordinator Resume did not retain the exact already accepted work and settle only its pending subject.'
    )
    $domainTrace = 'A.Identity|B.Identity|B.User|B.Identity|B.User'
    $instance = [Reflection.BindingFlags]'NonPublic,Instance'
    $journal = $coordinator.GetType().GetField('journal', $instance).GetValue($coordinator)
    $directory = $journal.GetType().GetField('directory', $instance).GetValue($journal)
    $journalGate = $directory.GetType().GetField('gate', $instance).GetValue($directory)
    $receipts = $journal.GetType().GetField('receipts', $instance)
    $domainActive = Join-Path $storagePath 'coordinator.active'
    foreach ($mode in 'History', 'Frame', 'Idle', 'Combined') {
        $domainTrace += '|Domain.Identity|Domain.Page1'
        $stallPending = $true
        Test-CoordinatorStall $mode $domainTrace
        $stallPending = $false
    }

    # Readmit after the control cases, then hold the real journal while the issued result awaits its receipt.
    $domainTrace += '|Domain.Identity|Domain.Page1|Domain.Page2'
    $beforeDomain = $receipts.GetValue($journal)
    $domainReceipt = Join-Path $storagePath ('complete-' + $requestDomain.ToString('N') + '.receipt')
    $journalReady = [Threading.ManualResetEventSlim]::new()
    $journalResume = [Threading.ManualResetEventSlim]::new()
    $journalDelay = $null
    $pageReleased = $false
    [ScanCoordinatorFixtureState]::HoldNextDomainPage()
    try {
        Assert-CoordinatorClientExit (Start-CoordinatorClient $b DomainStart $pathB $pathA $domain.Id $requestDomain $requestA)
        Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) 'Missing first Domain page.'
        $reservation = [Convert]::ToBase64String([IO.File]::ReadAllBytes($domainActive))
        $work = $coordinator.GetType().GetField('activeWork', $instance).GetValue($coordinator)
        $operation = $work.GetType().GetField('Operation', $instance).GetValue($work)
        $journalDelay = [ScanCoordinatorFixtureState]::HoldJournal($journalGate, $journalReady, $journalResume)
        Assert-CoordinatorFixture ($journalReady.Wait(6000)) 'The journal barrier did not arm.'
        [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
        $pageReleased = $true
        Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForSettlementOwner($coordinator, $requestDomain)) (
            'The coordinator did not retain this request through its pending terminal write.'
        )
        $local = $domain.Assessment.Status($operation)
        Assert-CoordinatorFixture ($local.Phase -ceq 'Completed' -and $local.Settled -and $local.ResultAvailable -and
            $local.DirectoryReadAttempts -eq 3 -and -not $local.CancellationRequested -and
            $local.CleanupState -ceq 'Complete') 'The exact worker did not issue its result and settle locally.'
        Assert-SyntheticTrace $domainTrace
        Assert-CoordinatorClientExit (
            Start-CoordinatorClient $a DomainSettlingPeer $pathA $pathB $routes.A.Id $requestDomain $domain.Id
        )
        Assert-CoordinatorClientExit (
            Start-CoordinatorClient $b DomainSettling $pathB $pathA $domain.Id $requestDomain ([guid]::NewGuid())
        )
        $issued = $coordinator.GetScanResult($requestDomain)
        Assert-CoordinatorFixture ($null -ne $issued -and
            [object]::ReferenceEquals($issued, $domain.Assessment.GetAvailableResult($operation)) -and
            -not $journalDelay.IsCompleted -and
            $receipts.GetValue($journal) -eq $beforeDomain -and -not [IO.File]::Exists($domainReceipt) -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($domainActive)) -ceq $reservation) (
            'A pending write released or replaced the reservation, hid the issued result, or published early.'
        )
        Assert-SyntheticTrace $domainTrace
    }
    finally {
        if (-not $pageReleased) { [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage() }
        $journalResume.Set()
        try {
            if ($null -ne $journalDelay) {
                Assert-CoordinatorFixture ($journalDelay.Wait(6000)) 'The journal barrier did not release.'
            }
        }
        finally {
            if ($null -eq $journalDelay -or $journalDelay.IsCompleted) {
                $journalReady.Dispose()
                $journalResume.Dispose()
                if ($null -ne $journalDelay) { $journalDelay.Dispose() }
            }
        }
    }
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b DomainComplete $pathB $pathA $domain.Id $requestDomain $requestA)
    Assert-SyntheticTrace $domainTrace
    $scan = $coordinator.GetScanResult($requestDomain)
    Assert-CoordinatorFixture ([object]::ReferenceEquals($scan, $issued) -and
        $receipts.GetValue($journal) -eq ($beforeDomain + 1) -and [IO.File]::Exists($domainReceipt) -and
        -not [IO.File]::Exists($domainActive)) 'Replay lost the issued result or did not settle exactly once.'
    $evaluation = $scan.GetDomainEvaluation()
    $collection = $evaluation.Collection
    Assert-CoordinatorFixture ([object]::ReferenceEquals($scan.Plan, $domain.Plan) -and
        $scan.Status -ceq 'Complete' -and $collection.Coverage -ceq 'Complete' -and
        $collection.ProviderPageCalls -eq 2 -and $collection.AcceptedBatchCount -eq 2 -and
        $collection.ObservedRowCount -eq 2 -and
        ($collection.Batches.Ordinal -join '|') -ceq '1|2' -and
        ($collection.Batches.FirstRowIndex -join '|') -ceq '0|1' -and
        ($collection.Batches.RowCount -join '|') -ceq '1|1' -and
        ($collection.Batches.ReaderViewVerified -join '|') -ceq 'True|True' -and
        ($evaluation.Checks.CheckId -join '|') -ceq 'expiry|required' -and
        ($evaluation.Checks[0].Results.ObjectGuid -join '|') -ceq "$firstSubject|$secondSubject" -and
        ($evaluation.Checks[1].Results.ObjectGuid -join '|') -ceq "$firstSubject|$secondSubject" -and
        ($evaluation.Checks[0].Results.Outcome -join '|') -ceq 'Finding|ScopedNonfinding' -and
        ($evaluation.Checks[1].Results.Outcome -join '|') -ceq 'ScopedNonfinding|Finding') (
        'The coordinated Domain scan lost approved paging, subject order or shared check outcomes.'
    )

    $requestScheduled = [guid]::NewGuid()
    $requestExpiredSchedule = [guid]::NewGuid()
    $time = [DateTimeOffset]::UtcNow
    $scheduled = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($domain.Id, $requestScheduled, $time.AddMinutes(-1))
    $blockedSchedule = $false
    try { $null = $coordinator.QueueScheduledScan($scheduled) }
    catch {
        $blockedSchedule = $_.Exception.GetBaseException().Message -ceq
            'Enable scheduling on the approved coordinator storage first.'
    }
    $liveCutoverRejected = $false
    try { [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage() }
    catch {
        $liveCutoverRejected = $_.Exception.GetBaseException().Message -ceq
            'This machine already has a coordinator storage owner.'
    }
    Assert-CoordinatorFixture ($blockedSchedule -and $liveCutoverRejected) (
        'Ordinary storage accepted scheduling or allowed its live owner to be bypassed.'
    )
    Assert-SyntheticTrace $domainTrace
    $brokerGate = $coordinator.GetType().GetField('gate', $instance).GetValue($coordinator)
    $leaseHandle = $journal.GetType().GetField('lease', $instance).GetValue($journal)
    $draining = $coordinator.GetType().GetField('shutdown', $instance)
    foreach ($barrier in $brokerGate, $journalGate) {
        $ready = [Threading.ManualResetEventSlim]::new()
        $resume = [Threading.ManualResetEventSlim]::new()
        $delay = [ScanCoordinatorFixtureState]::HoldJournal($barrier, $ready, $resume)
        try {
            Assert-CoordinatorFixture ($ready.Wait(6000)) 'The shutdown barrier did not arm.'
            $timedOut = $false
            $elapsed = [Diagnostics.Stopwatch]::StartNew()
            try { $coordinator.Dispose() }
            catch {
                $timedOut = $_.Exception.GetBaseException().Message -ceq
                    'The coordinator listener did not stop within its shutdown budget.'
            }
            $elapsed.Stop()
            $waiter = $draining.GetValue($coordinator)
            $ownsDrain = if ([object]::ReferenceEquals($barrier, $brokerGate)) {
                $null -eq $waiter
            }
            else {
                $null -ne $waiter -and -not $waiter.IsCompleted
            }
            Assert-CoordinatorFixture ($timedOut -and $elapsed.ElapsedMilliseconds -ge 5000 -and
                $elapsed.ElapsedMilliseconds -lt 8000 -and $ownsDrain -and -not $leaseHandle.IsClosed -and
                -not $delay.IsCompleted -and [IO.File]::Exists($domainReceipt)) (
                'A bounded shutdown wait lost custody, consumed the watchdog or reported false completion.'
            )
        }
        finally {
            $resume.Set()
            try {
                Assert-CoordinatorFixture ($delay.Wait(6000)) 'The shutdown barrier did not release.'
            }
            finally {
                if ($delay.IsCompleted) {
                    $ready.Dispose()
                    $resume.Dispose()
                    $delay.Dispose()
                }
            }
        }
        Assert-CoordinatorFixture ([object]::ReferenceEquals($scan, $coordinator.GetScanResult($requestDomain))) (
            'Shutdown erased the issued scan.'
        )
    }
    $coordinator.Dispose()
    $coordinator.Dispose()
    Assert-CoordinatorFixture ($leaseHandle.IsClosed -and $waiter.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion -and
        [object]::ReferenceEquals($waiter, $draining.GetValue($coordinator))) (
        'Repeated disposal did not rejoin the same shutdown or retained the lease after confirmed drain.'
    )
    Assert-SyntheticTrace $domainTrace
    $coordinator = $null
    Assert-ScheduledStorageCutover $programData $false
    Assert-ScheduledStorageCutover $programData $true
    Assert-SyntheticTrace $domainTrace
    [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage()
    [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage()
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterScan($domain.Id, $b.Sid.Value, $domain.Assessment, $domain.Plan, $domain.Credential)
    $coordinator.StartListening()
    $expiredSchedule = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $domain.Id, $requestExpiredSchedule, $time.AddHours(-5)
    )
    $future = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($domain.Id, [guid]::NewGuid(), $time.AddHours(1))
    Assert-CoordinatorFixture ($coordinator.QueueScheduledScan($expiredSchedule).Phase -ceq 'Skipped' -and
        $coordinator.QueueScheduledScan($future).Phase -ceq 'NotDue' -and
        $coordinator.GetScheduledScanStatus($future).Phase -ceq 'Unknown' -and
        $coordinator.AdvanceScheduledScan($scheduled).Phase -ceq 'Unknown') (
        'The scheduled route accepted work outside its approved or persisted admission boundary.'
    )
    $queued = $coordinator.QueueScheduledScan($scheduled)
    $duplicate = $coordinator.QueueScheduledScan($scheduled)
    $secondOccurrence = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($domain.Id, [guid]::NewGuid(), $scheduled.DueUtc)
    $changedDue = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $domain.Id, $requestScheduled, $scheduled.DueUtc.AddSeconds(1)
    )
    Assert-CoordinatorFixture ($queued.Phase -ceq 'Pending' -and $duplicate.Phase -ceq 'Pending' -and
        $queued.DeadlineUtc -eq $scheduled.DueUtc.AddHours(4) -and $duplicate.DeadlineUtc -eq $queued.DeadlineUtc -and
        $coordinator.QueueScheduledScan($changedDue).Phase -ceq 'Conflict' -and
        $coordinator.QueueScheduledScan($secondOccurrence).Phase -ceq 'Busy') (
        'A second occurrence replaced the fixed admission or redelivery changed the original deadline.'
    )
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b ScheduledCollision $pathB $pathA $domain.Id $requestScheduled $requestA
    )
    Assert-SyntheticTrace $domainTrace

    $coordinator.Dispose()
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterScan($domain.Id, $b.Sid.Value, $domain.Assessment, $domain.Plan, $domain.Credential)
    $coordinator.StartListening()
    $recoveredPending = $coordinator.GetScheduledScanStatus($scheduled)
    Assert-CoordinatorFixture ($recoveredPending.Phase -ceq 'Pending' -and
        $recoveredPending.DeadlineUtc -eq $queued.DeadlineUtc -and
        $coordinator.QueueScheduledScan($expiredSchedule).Phase -ceq 'Skipped') (
        'Reopening the protected journal lost the pending deadline or the expired occurrence receipt.'
    )
    Assert-SyntheticTrace $domainTrace
    $promotion = $coordinator.AdvanceScheduledScan($scheduled)
    Assert-CoordinatorFixture ($promotion.Phase -cnotin @('Unknown', 'Busy', 'Conflict', 'Unavailable', 'Skipped')) (
        'Eligible scheduled promotion did not enter the real coordinator worker.'
    )
    $completedSchedule = Wait-CoordinatorScheduledSettlement $coordinator $scheduled
    $scheduledScan = $coordinator.GetScanResult($requestScheduled)
    $scheduledEvaluation = $scheduledScan.GetDomainEvaluation()
    $replayedSchedule = $coordinator.AdvanceScheduledScan($scheduled)
    Assert-CoordinatorFixture ($completedSchedule.Phase -ceq 'Completed' -and
        $completedSchedule.Operation.DirectoryReadAttempts -eq 3 -and
        $completedSchedule.DeadlineUtc -eq $queued.DeadlineUtc -and $replayedSchedule.Phase -ceq 'Completed' -and
        $null -ne $completedSchedule.AdmittedUtc -and $completedSchedule.AdmittedUtc -ge $scheduled.DueUtc -and
        $completedSchedule.AdmittedUtc -lt $scheduled.DeadlineUtc -and
        $completedSchedule.AdmittedUtc -eq $replayedSchedule.AdmittedUtc -and
        $scheduledEvaluation.Collection.RunId -ne $collection.RunId -and
        $scheduledEvaluation.Collection.CollectionId -ne $collection.CollectionId -and
        $scheduledEvaluation.EvaluationId -ne $evaluation.EvaluationId -and
        $scheduledEvaluation.Collection.ProviderPageCalls -eq 2) (
        'Scheduled settlement reused the earlier assessment or changed the admitted occurrence on replay.'
    )
    $domainTrace += '|Domain.Identity|Domain.Page1|Domain.Page2'
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $completedCancellation = $coordinator.CancelScheduledScan($scheduled)
    Assert-CoordinatorFixture ($completedCancellation.Phase -ceq 'Completed' -and
        $completedCancellation.Operation.Settled -and -not $completedCancellation.Operation.CancellationRequested) (
        'Cancellation changed an already settled scheduled receipt.'
    )
    $coordinator.Dispose()
    $coordinator = $null

    $controlledTime = $time.AddMinutes(2)
    [ScanCoordinatorFixtureState]::SetScheduleClock($controlledTime)
    $clockConstructor = [ADAnalyzer.Assessment.ScanCoordinator].GetConstructor(
        [Reflection.BindingFlags]'NonPublic,Instance', $null, [type[]]@([Func[DateTimeOffset]]), $null
    )
    $coordinator = $clockConstructor.Invoke([object[]]@([ScanCoordinatorFixtureState]::ScheduleClock))
    $coordinator.RegisterScan($domain.Id, $b.Sid.Value, $domain.Assessment, $domain.Plan, $domain.Credential)
    $coordinator.StartListening()
    $requestCancelledSchedule = [guid]::NewGuid()
    $requestExpiredWaiter = [guid]::NewGuid()
    $cancellationTarget = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $domain.Id, $requestCancelledSchedule, $controlledTime.AddMinutes(-1)
    )
    $wrongDue = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $domain.Id, $requestCancelledSchedule, $cancellationTarget.DueUtc.AddTicks(1)
    )
    $waiter = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($domain.Id, $requestExpiredWaiter, $controlledTime)
    $pendingCancellation = $coordinator.QueueScheduledScan($cancellationTarget)
    $unadmitted = $coordinator.CancelScheduledScan($cancellationTarget)
    Assert-CoordinatorFixture ($pendingCancellation.Phase -ceq 'Pending' -and $unadmitted.Phase -ceq 'Pending' -and
        $unadmitted.DeadlineUtc -eq $pendingCancellation.DeadlineUtc -and $null -eq $unadmitted.Operation -and
        $null -eq $unadmitted.AdmittedUtc) 'Cancellation changed an unadmitted scheduled occurrence.'
    Assert-SyntheticTrace $domainTrace

    $scheduledHistory = Start-CoordinatorClient $b ScheduledHistory $pathB $pathA $domain.Id $requestDomain $requestCancelledSchedule
    Wait-ControlSignal $scheduledHistory ready
    $scheduledProbe = Start-CoordinatorClient $b ScheduledProbe $pathB $pathA $domain.Id $requestCancelledSchedule $requestDomain
    Wait-ControlSignal $scheduledProbe ready
    $settlementObserved = $false
    [ScanCoordinatorFixtureState]::HoldNextDomainPage()
    try {
        $admitted = $coordinator.AdvanceScheduledScan($cancellationTarget)
        Assert-CoordinatorFixture ($admitted.AdmittedUtc -eq $controlledTime -and
            [ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) 'The scheduled scan did not acquire and hold its first page.'
        $domainTrace += '|Domain.Identity|Domain.Page1'
        Assert-SyntheticTrace $domainTrace

        $queuedWaiter = $coordinator.QueueScheduledScan($waiter)
        Assert-CoordinatorFixture ($queuedWaiter.Phase -ceq 'Pending' -and
            $queuedWaiter.DeadlineUtc -eq $controlledTime.AddHours(4)) 'The held slot did not retain one bounded waiter.'

        # Hold only earlier terminal receipts. Neither the active reservation nor its waiter is contended.
        $ordinaryReceipt = Join-Path $storagePath ('complete-' + $requestDomain.ToString('N') + '.receipt')
        $scheduledReceipt = Join-Path $storagePath ('complete-' + $requestScheduled.ToString('N') + '.receipt')
        $protectedRecords = @{}
        foreach ($path in $ordinaryReceipt, $scheduledReceipt, (Join-Path $storagePath 'coordinator.active'),
            (Join-Path $storagePath 'coordinator.pending')) {
            $protectedRecords[$path] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
        }

        # Same registered account, different authority. The ordinary pipe cannot
        # identify or cancel the occurrence even while a prior receipt is blocked.
        $scheduledBarrier = Open-HistoryBarrier $coordinator $scheduledHistory
        try {
            Send-ControlSignal $scheduledProbe go
            Wait-ControlSignal $scheduledProbe checked 5000
            $brokerView = $coordinator.GetScheduledScanStatus($cancellationTarget)
            Assert-CoordinatorFixture ($brokerView.OccurrenceId -eq $requestCancelledSchedule -and
                $brokerView.AdmittedUtc -eq $controlledTime -and $brokerView.Phase -ceq 'Collecting' -and
                $brokerView.Operation.DirectoryReadAttempts -eq 2 -and -not $brokerView.Operation.CancellationRequested -and
                -not $brokerView.Operation.Settled -and -not $brokerView.Operation.ResultAvailable) (
                'The stalled receipt hid scheduled progress or allowed ordinary pipe cancellation.'
            )
            Assert-SyntheticTrace $domainTrace
            Assert-HistoryHeld $scheduledBarrier $scheduledHistory
        }
        finally { Close-HistoryBarrier $scheduledBarrier }
        Assert-CoordinatorClientExit $scheduledHistory
        Assert-CoordinatorClientExit $scheduledProbe
        $heldReceipt = [IO.File]::Open($ordinaryReceipt, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            Assert-CoordinatorClientExit (
                Start-CoordinatorClient $b ReceiptUnavailable $pathB $pathA $domain.Id $requestDomain $requestCancelledSchedule
            )
        }
        finally {
            $heldReceipt.Dispose()
        }
        $heldReceipt = [IO.File]::Open($scheduledReceipt, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            $unreadable = @(
                $coordinator.QueueScheduledScan($scheduled)
                $coordinator.AdvanceScheduledScan($scheduled)
            )
            Assert-CoordinatorFixture ($unreadable.Count -eq 2) 'The contended scheduled receipt lost a response.'
            foreach ($snapshot in $unreadable) {
                Assert-CoordinatorFixture ($snapshot.Phase -ceq 'Unresolved' -and
                    $snapshot.OccurrenceId -eq $requestScheduled -and $null -eq $snapshot.Operation -and
                    $null -eq $snapshot.AdmittedUtc) 'An unreadable scheduled receipt was treated as clear for admission.'
            }
        }
        finally {
            $heldReceipt.Dispose()
        }
        foreach ($path in $protectedRecords.Keys) {
            Assert-CoordinatorFixture ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq $protectedRecords[$path]) (
                'Receipt contention changed an earlier receipt, the active reservation or the pending waiter.'
            )
        }
        $recoveredReceipt = $coordinator.AdvanceScheduledScan($scheduled)
        $heldStatus = $coordinator.GetScheduledScanStatus($cancellationTarget)
        Assert-CoordinatorFixture ($recoveredReceipt.Phase -ceq 'Completed' -and $recoveredReceipt.Operation.Settled -and
            $recoveredReceipt.AdmittedUtc -eq $completedSchedule.AdmittedUtc -and
            $heldStatus.Phase -ceq 'Collecting' -and $heldStatus.Operation.DirectoryReadAttempts -eq 2 -and
            -not $heldStatus.Operation.Settled -and -not $heldStatus.Operation.CancellationRequested -and
            $coordinator.GetScheduledScanStatus($waiter).Phase -ceq 'Pending') (
            'An unrelated receipt lookup disrupted the held scan or its pending waiter.'
        )
        Assert-SyntheticTrace $domainTrace

        [ScanCoordinatorFixtureState]::SetScheduleClock($waiter.DeadlineUtc.AddTicks(-1))
        Assert-CoordinatorFixture ($coordinator.AdvanceScheduledScan($waiter).Phase -ceq 'Pending') (
            'The waiter expired before the exact cutoff or displaced the held scan.'
        )
        [ScanCoordinatorFixtureState]::SetScheduleClock($waiter.DeadlineUtc)
        $observedWaiter = $coordinator.GetScheduledScanStatus($waiter)
        $expiredWaiter = $coordinator.AdvanceScheduledScan($waiter)
        Assert-CoordinatorFixture ($observedWaiter.Phase -ceq 'Pending' -and $expiredWaiter.Phase -ceq 'Skipped' -and
            $expiredWaiter.DeadlineUtc -eq $queuedWaiter.DeadlineUtc -and $null -eq $expiredWaiter.AdmittedUtc -and
            $null -eq $expiredWaiter.Operation) 'The waiter did not expire without admission at the exact held-slot cutoff.'

        $conflict = $coordinator.CancelScheduledScan($wrongDue)
        $stillHeld = $coordinator.GetScheduledScanStatus($cancellationTarget)
        Assert-CoordinatorFixture ($conflict.Phase -ceq 'Conflict' -and -not $stillHeld.Operation.CancellationRequested -and
            -not $stillHeld.Operation.Settled -and $stillHeld.Operation.DirectoryReadAttempts -eq 2) (
            'Waiter expiry or cancellation with a different due time changed the held request.'
        )
        $requested = $coordinator.CancelScheduledScan($cancellationTarget)
        $duplicateCancellation = $coordinator.CancelScheduledScan($cancellationTarget)
        foreach ($snapshot in $requested, $duplicateCancellation) {
            Assert-CoordinatorFixture ($snapshot.Phase -ceq 'Cancelling' -and $snapshot.Operation.CancellationRequested -and
                -not $snapshot.Operation.Settled -and $snapshot.Operation.DirectoryReadAttempts -eq 2 -and
                $snapshot.AdmittedUtc -eq $controlledTime) 'Cancellation returned a settled or different held operation.'
        }
        Assert-CoordinatorClientExit (
            Start-CoordinatorClient $b BlockedAfterCancel $pathB $pathA $domain.Id ([guid]::NewGuid()) $requestCancelledSchedule
        )
        Assert-SyntheticTrace $domainTrace
    }
    finally {
        [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
    }
    $cancelledSchedule = Wait-CoordinatorScheduledSettlement $coordinator $cancellationTarget
    Assert-CoordinatorFixture ($cancelledSchedule.Phase -ceq 'Cancelled' -and
        $cancelledSchedule.Operation.CancellationRequested -and $cancelledSchedule.Operation.DirectoryReadAttempts -eq 2 -and
        -not $cancelledSchedule.Operation.ResultAvailable -and $cancelledSchedule.AdmittedUtc -eq $controlledTime) (
        'The held scan did not settle once without sending another page.'
    )
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $coordinator.Dispose()
    $coordinator = $null
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterScan($domain.Id, $b.Sid.Value, $domain.Assessment, $domain.Plan, $domain.Credential)
    $coordinator.StartListening()
    $replayedCancellation = $coordinator.CancelScheduledScan($cancellationTarget)
    $replayedCancelledStart = $coordinator.AdvanceScheduledScan($cancellationTarget)
    $replayedExpiry = $coordinator.AdvanceScheduledScan($waiter)
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainReopened $pathB $pathA $domain.Id $requestDomain $requestA
    )
    Assert-CoordinatorFixture ($replayedCancellation.Phase -ceq 'Cancelled' -and
        $replayedCancellation.Operation.Settled -and $replayedCancellation.Operation.CancellationRequested -and
        $replayedCancellation.Operation.DirectoryReadAttempts -eq 2 -and
        $replayedCancellation.AdmittedUtc -eq $cancelledSchedule.AdmittedUtc -and
        $replayedCancelledStart.Phase -ceq 'Cancelled' -and $replayedExpiry.Phase -ceq 'Skipped' -and
        $null -eq $replayedExpiry.AdmittedUtc -and $replayedExpiry.DeadlineUtc -eq $queuedWaiter.DeadlineUtc) (
        'Broker restart lost cancellation, expiry, or the exclusion of replay.'
    )
    Assert-SyntheticTrace $domainTrace
    $requestAfterScheduledCancellation = [guid]::NewGuid()
    $settlementObserved = $false
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainComplete $pathB $pathA $domain.Id $requestAfterScheduledCancellation $requestA
    )
    $domainTrace += '|Domain.Identity|Domain.Page1|Domain.Page2'
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $coordinator.Dispose()
    $coordinator = $null

    $familyRouteId = [guid]::NewGuid()
    $families = New-CoordinatorDomainRoute $familyRouteId 2 @('Users', 'Computers')
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterScan($familyRouteId, $b.Sid.Value, $families.Assessment, $families.Plan, $families.Credential)
    $coordinator.StartListening()
    $requestFamilies = [guid]::NewGuid()
    $requestScheduledFamilies = [guid]::NewGuid()
    $familySchedule = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $familyRouteId, $requestScheduledFamilies, [DateTimeOffset]::UtcNow.AddMinutes(-1)
    )
    Assert-SyntheticTrace $domainTrace

    $familyTrace = '|Domain.Identity|Family.Users|Family.Computers'
    $settlementObserved = $false
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainComplete $pathB $pathA $familyRouteId $requestFamilies $requestA
    )
    $ordinaryFamilyCollection = Assert-CoordinatorFamilyResult ($coordinator.GetScanResult($requestFamilies))
    $domainTrace += $familyTrace
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $pendingFamily = $coordinator.QueueScheduledScan($familySchedule)
    Assert-CoordinatorFixture ($pendingFamily.Phase -ceq 'Pending' -and $null -eq $pendingFamily.AdmittedUtc) (
        'The approved family occurrence did not remain pending before explicit promotion.'
    )
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $false
    $familyPromotion = $coordinator.AdvanceScheduledScan($familySchedule)
    Assert-CoordinatorFixture ($familyPromotion.Phase -cnotin @('Unknown', 'Busy', 'Conflict', 'Unavailable', 'Skipped')) (
        'The approved family occurrence did not enter the worker.'
    )
    $completedFamily = Wait-CoordinatorScheduledSettlement $coordinator $familySchedule
    $scheduledFamilyCollection = Assert-CoordinatorFamilyResult ($coordinator.GetScanResult($requestScheduledFamilies))
    Assert-CoordinatorFixture (
        $completedFamily.Phase -ceq 'Completed' -and $completedFamily.Operation.DirectoryReadAttempts -eq 3 -and
        $completedFamily.Operation.ResultAvailable -and $completedFamily.DeadlineUtc -eq $pendingFamily.DeadlineUtc -and
        $null -ne $completedFamily.AdmittedUtc -and $completedFamily.AdmittedUtc -ge $familySchedule.DueUtc -and
        $completedFamily.AdmittedUtc -lt $familySchedule.DeadlineUtc -and
        $ordinaryFamilyCollection -ne $scheduledFamilyCollection
    ) 'The scheduled family occurrence failed to settle independently with its approved deadline.'
    $domainTrace += $familyTrace
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $familyReceipts = [ordered]@{}
    foreach ($requestId in $requestFamilies, $requestScheduledFamilies) {
        $path = Join-Path $storagePath ('complete-' + $requestId.ToString('N') + '.receipt')
        $familyReceipts[$path] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
    }
    $coordinator.Dispose()
    $coordinator = $null

    $sameFamilies = New-CoordinatorDomainRoute $familyRouteId 2 @('Users', 'Computers')
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterScan($familyRouteId, $b.Sid.Value, $sameFamilies.Assessment, $sameFamilies.Plan,
        $sameFamilies.Credential)
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainReopened $pathB $pathA $familyRouteId $requestFamilies $requestA
    )
    $replayedFamily = $coordinator.AdvanceScheduledScan($familySchedule)
    Assert-CoordinatorFixture (
        $replayedFamily.Phase -ceq 'Completed' -and $replayedFamily.Operation.Settled -and
        $replayedFamily.Operation.DirectoryReadAttempts -eq 3 -and -not $replayedFamily.Operation.ResultAvailable -and
        $replayedFamily.AdmittedUtc -eq $completedFamily.AdmittedUtc -and
        $replayedFamily.DeadlineUtc -eq $completedFamily.DeadlineUtc
    ) 'Exact scheduled family replay changed the original durable receipt.'
    Assert-SyntheticTrace $domainTrace
    $coordinator.Dispose()
    $coordinator = $null

    $changedFamilies = New-CoordinatorDomainRoute $familyRouteId 2 @('Computers', 'Users')
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterScan($familyRouteId, $b.Sid.Value, $changedFamilies.Assessment, $changedFamilies.Plan,
        $changedFamilies.Credential)
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainChanged $pathB $pathA $familyRouteId $requestFamilies $requestA
    )
    $changedFamilySchedule = $coordinator.AdvanceScheduledScan($familySchedule)
    Assert-CoordinatorFixture ($changedFamilySchedule.Phase -ceq 'Conflict' -and
        $null -eq $changedFamilySchedule.Operation -and $null -eq $changedFamilySchedule.AdmittedUtc) (
        'Changed family order reused an already settled scheduled occurrence.'
    )
    foreach ($path in $familyReceipts.Keys) {
        Assert-CoordinatorFixture (
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq $familyReceipts[$path]
        ) 'Family replay or refusal rewrote an existing durable receipt.'
    }
    Assert-SyntheticTrace $domainTrace
    $coordinator.Dispose()
    $coordinator = $null

    $interactiveInventory = New-CoordinatorInventoryRoute ([guid]::NewGuid()) interactive
    $scheduledInventory = New-CoordinatorInventoryRoute ([guid]::NewGuid()) scheduled
    $requestInteractiveInventory = [guid]::NewGuid()
    $requestScheduledInventory = [guid]::NewGuid()
    $inventorySchedule = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $scheduledInventory.Id, $requestScheduledInventory, [DateTimeOffset]::UtcNow.AddMinutes(-1)
    )
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    foreach ($inventory in $interactiveInventory, $scheduledInventory) {
        $coordinator.RegisterScan($inventory.Id, $b.Sid.Value, $inventory.Assessment, $inventory.Plan, $domain.Credential)
    }
    $coordinator.StartListening()
    Assert-SyntheticTrace $domainTrace

    $settlementObserved = $false
    [ScanCoordinatorFixtureState]::HoldNextDomainPage()
    try {
        $interactiveClient = Start-CoordinatorClient $b DomainComplete $pathB $pathA $interactiveInventory.Id `
            $requestInteractiveInventory $requestScheduledInventory
        Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) (
            'The actual named-pipe client did not hold the interactive Group observation.'
        )
        $domainTrace += '|Domain.Identity|Family.Users|Inventory.Groups'
        Assert-SyntheticTrace $domainTrace

        $queuedInventory = $coordinator.QueueScheduledScan($inventorySchedule)
        $waitingInventory = $coordinator.AdvanceScheduledScan($inventorySchedule)
        Assert-CoordinatorFixture ($queuedInventory.Phase -ceq 'Pending' -and $waitingInventory.Phase -ceq 'Pending' -and
            $queuedInventory.DeadlineUtc -eq $inventorySchedule.DueUtc.AddHours(4) -and
            $waitingInventory.DeadlineUtc -eq $queuedInventory.DeadlineUtc -and
            $null -eq $waitingInventory.Operation -and $null -eq $waitingInventory.AdmittedUtc) (
            'Scheduled inventory took a second slot or lost its deadline while interactive I/O was outstanding.'
        )
        Assert-SyntheticTrace $domainTrace
    }
    finally {
        [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
    }
    Assert-CoordinatorClientExit $interactiveClient
    $interactiveResult = Assert-CoordinatorInventoryResult ($coordinator.GetScanResult($requestInteractiveInventory)) interactive
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $settlementObserved = $false
    $promotion = $coordinator.AdvanceScheduledScan($inventorySchedule)
    Assert-CoordinatorFixture ($promotion.Phase -cnotin @('Unknown', 'Busy', 'Conflict', 'Unavailable', 'Skipped')) (
        'The due inventory occurrence failed to promote after the shared slot settled.'
    )
    $scheduledTerminal = Wait-CoordinatorScheduledSettlement $coordinator $inventorySchedule
    $scheduledResult = Assert-CoordinatorInventoryResult ($coordinator.GetScanResult($requestScheduledInventory)) scheduled
    Assert-CoordinatorFixture ($scheduledTerminal.Phase -ceq 'Completed' -and
        $scheduledTerminal.Operation.DirectoryReadAttempts -eq 3 -and $scheduledTerminal.Operation.ResultAvailable -and
        $scheduledTerminal.AdmittedUtc -ge $inventorySchedule.DueUtc -and
        $scheduledTerminal.AdmittedUtc -lt $inventorySchedule.DeadlineUtc -and
        $scheduledTerminal.DeadlineUtc -eq $queuedInventory.DeadlineUtc -and
        $interactiveResult.RunId -ne $scheduledResult.RunId -and
        $interactiveResult.CollectionId -ne $scheduledResult.CollectionId) (
        'One separately approved scheduled collection did not settle with its own admitted evidence.'
    )
    $domainTrace += '|Domain.Identity|Family.Computers|Inventory.GPOs'
    Assert-SyntheticTrace $domainTrace
    $settlementObserved = $true

    $inventoryReceiptBytes = [ordered]@{}
    foreach ($inventoryRequest in $requestInteractiveInventory, $requestScheduledInventory) {
        $receipt = Join-Path $storagePath ('complete-' + $inventoryRequest.ToString('N') + '.receipt')
        $inventoryReceiptBytes[$receipt] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($receipt))
    }
    $coordinator.Dispose()
    $coordinator = $null
    $interactiveInventory = New-CoordinatorInventoryRoute $interactiveInventory.Id interactive
    $scheduledInventory = New-CoordinatorInventoryRoute $scheduledInventory.Id scheduled
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    foreach ($inventory in $interactiveInventory, $scheduledInventory) {
        $coordinator.RegisterScan($inventory.Id, $b.Sid.Value, $inventory.Assessment, $inventory.Plan, $domain.Credential)
    }
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainReopened $pathB $pathA $interactiveInventory.Id `
            $requestInteractiveInventory $requestScheduledInventory
    )
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $b DomainChanged $pathB $pathA $scheduledInventory.Id `
            $requestInteractiveInventory $requestScheduledInventory
    )
    $replayedInventory = $coordinator.AdvanceScheduledScan($inventorySchedule)
    $wrongInventorySchedule = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $interactiveInventory.Id, $requestScheduledInventory, $inventorySchedule.DueUtc
    )
    $refusedInventory = $coordinator.AdvanceScheduledScan($wrongInventorySchedule)
    Assert-CoordinatorFixture ($replayedInventory.Phase -ceq 'Completed' -and $replayedInventory.Operation.Settled -and
        $replayedInventory.Operation.DirectoryReadAttempts -eq 3 -and -not $replayedInventory.Operation.ResultAvailable -and
        $replayedInventory.AdmittedUtc -eq $scheduledTerminal.AdmittedUtc -and
        $replayedInventory.DeadlineUtc -eq $scheduledTerminal.DeadlineUtc -and
        $refusedInventory.Phase -ceq 'Conflict' -and $null -eq $refusedInventory.Operation) (
        'Replaying a managed occurrence altered its receipt or admitted another approved route under that ID.'
    )
    Assert-SyntheticTrace $domainTrace
    foreach ($receipt in $inventoryReceiptBytes.Keys) {
        Assert-CoordinatorFixture (
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($receipt)) -ceq $inventoryReceiptBytes[$receipt]
        ) 'Exact inventory replay or cross-profile refusal changed an existing durable receipt.'
    }
    $coordinator.Dispose()
    $coordinator = $null

    $approvedInstallerInputs = Join-Path $fixtureParent 'installer inputs.json'
    Assert-CoordinatorFixture ($InstallerInputs -ceq $approvedInstallerInputs) (
        'The signed composition requires the independently verified installer inputs.'
    )
    $installer = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($approvedInstallerInputs))
    $signedInputRoot = Join-Path $FixtureRoot 'signed inputs'
    New-CoordinatorDirectory $signedInputRoot @() $null
    $canonical = New-CoordinatorSignedPayload $installer $signedInputRoot $overlay
    $signed = & (Join-Path $PSScriptRoot 'installer/New-FixtureInventorySignature.ps1') -CanonicalInventory $canonical
    [IO.File]::WriteAllBytes((Join-Path $signedInputRoot 'inventory.p7m'), $signed.Envelope)
    # Share only the signed payload. Each layout needs a fresh provider host and its own approvals and receipts.
    $signedMarkers = [ordered]@{
        CurrentUser = 'PASS signed remapped coordinator held the approved package through actual worker settlement'
        AllUsers = 'PASS signed remapped AllUsers coordinator held the approved package through actual worker settlement'
    }
    foreach ($signedLayout in $signedMarkers.Keys) {
        $signedRoute = [guid]::NewGuid()
        $requestSignedNegative = [guid]::NewGuid()
        $requestSigned = [guid]::NewGuid()
        $controlRequests.Add($requestSignedNegative)
        $controlRequests.Add($requestSigned)
        $signedInputs = Join-Path $signedInputRoot ($signedLayout + '.json')
        $approval = @{
            Layout = $signedLayout
            Bootstrap = $installer.Bootstrap
            BootstrapSha256 = $installer.BootstrapSha256
            ProviderSha256 = $installer.ProviderSha256
            SignerSha256 = $signed.Signer
            InventorySha256 = $signed.Inventory
            Generation = [guid]::NewGuid().ToString('D')
            Route = $signedRoute.ToString('D')
            Operator = $b.Sid.Value
            Negative = $requestSignedNegative.ToString('D')
            Request = $requestSigned.ToString('D')
        }
        [IO.File]::WriteAllText($signedInputs, ($approval | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
        $signedBrokerRoot = Join-Path $FixtureRoot $signedLayout
        $signedArguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -SignedBroker {4} ' +
            '-PackageRoot "{1}" -FixtureRoot "{2}" -InstallerInputs "{3}"') -f
            $PSCommandPath, $PackageRoot, $signedBrokerRoot, $signedInputs, $signedLayout
        $settlementObserved = $false
        $signedChild = Start-CoordinatorCrashChild $signedArguments
        Wait-CoordinatorWitness $signedChild (Join-Path $signedBrokerRoot 'listening') ('signed-listening-' + $signedLayout) -TimeoutMilliseconds 60000
        Assert-CoordinatorClientExit (
            Start-CoordinatorClient $b DomainAttestationRejected $pathB $pathA $signedRoute $requestSignedNegative $requestSigned
        )
        Wait-CoordinatorWitness $signedChild (Join-Path $signedBrokerRoot 'positive-ready') 'signed-positive-ready'
        try {
            Assert-CoordinatorClientExit (
                Start-CoordinatorClient $b DomainComplete $pathB $pathA $signedRoute $requestSigned $requestSignedNegative
            )
        }
        catch {
            throw [InvalidOperationException]::new('The signed coordinator client failed before observing replay.', $_.Exception)
        }
        $acknowledgement = Join-Path $signedBrokerRoot 'positive-client-observed'
        $temporaryAcknowledgement = Join-Path $signedBrokerRoot 'positive-client-writing'
        [IO.File]::WriteAllText($temporaryAcknowledgement, $requestSigned.ToString('D'))
        [IO.File]::Move($temporaryAcknowledgement, $acknowledgement)
        Assert-CoordinatorFixture ($signedChild.Process.WaitForExit(18000) -and $signedChild.Out.Wait(2000) -and
            $signedChild.Error.Wait(2000)) 'The signed broker fixture did not settle and exit.'
        Assert-CoordinatorFixture ($signedChild.Process.ExitCode -eq 0 -and $signedChild.Error.Result.Trim().Length -eq 0 -and
            $signedChild.Out.Result.Trim() -ceq $signedMarkers[$signedLayout]) (
            $signedLayout + ' signed broker did not prove startup through settlement. ' + $signedChild.Error.Result.Trim()
        )
        $settlementObserved = $true
    }

    New-CoordinatorDirectory $crashStorePath @() $null
    $crashRoot = Join-Path $FixtureRoot 'owned broker process'
    $crashRouteId = [guid]::NewGuid()
    $crashCheckpointId = [guid]::NewGuid()
    $crashRequestId = [guid]::NewGuid()
    $afterCrashRequestId = [guid]::NewGuid()
    $approvedInstant = $approvalNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $arguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -CrashBroker ' +
        '-PackageRoot "{1}" -FixtureRoot "{2}" -CrashOperator "{3}" -CrashStore "{4}" ' +
        '-CrashRoute "{5:D}" -CrashCheckpoint "{6:D}" -CrashApprovalTime "{7}"') -f
        $PSCommandPath, $serverRoot, $crashRoot, $a.Sid.Value, $crashStorePath, $crashRouteId,
        $crashCheckpointId, $approvedInstant
    $brokerChild = Start-CoordinatorCrashChild $arguments
    $brokerProcess = $brokerChild.Process
    $crashAttempted = $true
    # Allow cold manifest and listener startup before starting the provider-hold check.
    Wait-CoordinatorWitness $brokerChild (Join-Path $crashRoot 'listening') 'checkpoint-listening' -TimeoutMilliseconds 60000
    $interrupted = Start-CoordinatorClient $a Hold $pathA $pathB $crashRouteId $crashRequestId $afterCrashRequestId
    $admittedPath = Join-Path $pathA 'admitted'
    Wait-CoordinatorWitness $brokerChild (Join-Path $crashRoot 'outstanding') 'checkpoint-provider-held' -RequiredClient $interrupted
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $expectedAdmission = '{0}|{1}|{2}' -f $interrupted.Process.Id, $a.Sid.Value, $crashRequestId.ToString('D')
    while ($watch.ElapsedMilliseconds -lt 6000 -and
        [IO.File]::ReadAllText($admittedPath) -cne $expectedAdmission -and -not $interrupted.Process.HasExited) {
        Start-Sleep -Milliseconds 25
    }
    Assert-CoordinatorFixture ([IO.File]::ReadAllText($admittedPath) -ceq $expectedAdmission -and
        [IO.File]::ReadAllText((Join-Path $crashRoot 'outstanding')) -ceq ('A.Identity|' + $brokerProcess.Id)) (
        'The broker process loss fixture did not bind client admission and the provider attempt to the same request.'
    )
    $brokerProcess.Kill()
    Assert-CoordinatorFixture ($brokerProcess.WaitForExit(8000)) 'The exact broker fixture process did not stop.'
    $interrupted.Process.Kill()
    Assert-CoordinatorFixture ($interrupted.Process.WaitForExit(5000)) 'The owner fixture client did not stop.'

    $inflight = $routes.A.Assessment.ReadCheckpoint($routes.A.Plan, $crashCheckpointId, $recoveryStorage)
    Assert-CoordinatorFixture ($inflight.UnresolvedDispatch -and $inflight.Completed.Count -eq 0) (
        'The stopped broker did not retain the unresolved provider dispatch in the real checkpoint journal.'
    )
    $coordinator = $coordinatorConstructor.Invoke([object[]]@())
    $coordinator.RegisterCheckpoint($crashRouteId, $a.Sid.Value, $routes.A.Assessment, $routes.A.Plan,
        $crashCheckpointId, $recoveryStorage, $false, $routes.A.Credential)
    $coordinator.RegisterCheckpoint($routes.B.Id, $b.Sid.Value, $routes.B.Assessment, $routes.B.Plan,
        $routes.B.CheckpointRequest, $storeB, $true, $routes.B.Credential)
    $changedDomain = New-CoordinatorDomainRoute $domain.Id 3
    $coordinator.RegisterScan($changedDomain.Id, $b.Sid.Value, $changedDomain.Assessment, $changedDomain.Plan,
        $changedDomain.Credential)
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a OrphanedOwner $pathA $pathB $crashRouteId $crashRequestId $afterCrashRequestId)
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b Blocked $pathB $pathA $routes.B.Id $afterCrashRequestId $crashRequestId)
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b DomainChanged $pathB $pathA $domain.Id $requestDomain $requestA)
    Assert-SyntheticTrace $domainTrace
    $afterRestart = $routes.A.Assessment.ReadCheckpoint($routes.A.Plan, $crashCheckpointId, $recoveryStorage)
    Assert-CoordinatorFixture ($afterRestart.UnresolvedDispatch -and $afterRestart.RunId -eq $inflight.RunId -and
        $afterRestart.Completed.Count -eq 0) 'Coordinator startup redispatched work or cleared an unresolved claim.'
    $orphanObserved = $true

    $coordinator.Dispose()
    $coordinator = $null
    # Retire only the completed fixture boundary. An unresolved occurrence from
    # the preceding case must not be reused as the scheduled test's starting state.
    Remove-CoordinatorFixtureStorage -ReceiptIds @(Get-CoordinatorFixtureReceiptIds) -ObservedOrphan
    $storageOwned = $false
    $scheduledCrashStorage = $true
    $crashAttempted = $false
    $orphanObserved = $false
    $settlementObserved = $false
    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeStorage()
    [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage()

    $scheduledCrashRoot = Join-Path $FixtureRoot 'owned scheduled broker process'
    $scheduledCrashRoute = [guid]::NewGuid()
    $scheduledCrashId = [guid]::NewGuid()
    $scheduledCrashWaiterId = [guid]::NewGuid()
    $crashDueUtc = [DateTimeOffset]'2030-01-02T10:00:00+00:00'
    $crashAdmittedUtc = $crashDueUtc.AddMinutes(30)
    $crashDeadlineUtc = $crashDueUtc.AddHours(4)
    $waiterDueUtc = [DateTimeOffset]'2030-01-02T10:15:00+00:00'
    $waiterDeadlineUtc = [DateTimeOffset]'2030-01-02T14:15:00+00:00'
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $selectedSchedule = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($scheduledCrashRoute, $scheduledCrashId, $crashDueUtc)
    $selectedWaiter = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $scheduledCrashRoute, $scheduledCrashWaiterId, $waiterDueUtc
    )
    $scheduledSeal = Join-Path $storagePath 'coordinator.ready'
    $scheduledStorageDigest = (Get-FileHash -LiteralPath $scheduledSeal -Algorithm SHA256).Hash
    $scheduledCrashArguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -CrashBroker ' +
        '-PackageRoot "{1}" -FixtureRoot "{2}" -CrashOperator "{3}" ' +
        '-CrashRoute "{4:D}" -CrashOccurrence "{5:D}" -CrashDueTime "{6}" -CrashStorageSha256 "{7}" -CrashWaiter "{8:D}"') -f
        $PSCommandPath, $serverRoot, $scheduledCrashRoot, $b.Sid.Value, $scheduledCrashRoute, $scheduledCrashId,
        $crashDueUtc.ToString('o', $culture), $scheduledStorageDigest, $scheduledCrashWaiterId
    $crashAttempted = $true
    $scheduledBroker = Start-CoordinatorCrashChild $scheduledCrashArguments
    $ready = Join-Path $scheduledCrashRoot 'scheduled-ready'
    Wait-CoordinatorWitness $scheduledBroker $ready 'scheduled-listening' -TimeoutMilliseconds 60000
    Assert-CoordinatorFixture ([IO.File]::ReadAllText($ready) -ceq [string]$scheduledBroker.Process.Id -and
        -not [IO.File]::Exists((Join-Path $storagePath 'coordinator.active')) -and
        -not [IO.File]::Exists((Join-Path $storagePath 'coordinator.pending'))) (
        'The scheduled child admitted work before receiving its exact dispatch trigger.'
    )
    $trigger = Join-Path $scheduledCrashRoot 'scheduled-trigger'
    $temporaryTrigger = Join-Path $scheduledCrashRoot 'scheduled-trigger-writing'
    [IO.File]::WriteAllText($temporaryTrigger, $scheduledCrashId.ToString('D'))
    [IO.File]::Move($temporaryTrigger, $trigger)

    $scheduledWitness = Join-Path $scheduledCrashRoot 'scheduled-outstanding'
    Wait-CoordinatorWitness $scheduledBroker $scheduledWitness 'scheduled-provider-held'
    $expectedWitness = '{0}|{1:D}|{2:D}|{3}|{4}|{5}|{6:D}|{7}|{8}|Domain.Identity|Domain.Page1' -f
        $scheduledBroker.Process.Id, $scheduledCrashRoute, $scheduledCrashId, $crashDueUtc.ToString('o', $culture),
        $crashDeadlineUtc.ToString('o', $culture), $crashAdmittedUtc.ToString('o', $culture),
        $scheduledCrashWaiterId, $waiterDueUtc.ToString('o', $culture), $waiterDeadlineUtc.ToString('o', $culture)
    Assert-CoordinatorFixture ([IO.File]::ReadAllText($scheduledWitness) -ceq $expectedWitness) (
        'The child did not bind its process, held first page and waiter to the original approved occurrences.'
    )
    $activePath = Join-Path $storagePath 'coordinator.active'
    $pendingPath = Join-Path $storagePath 'coordinator.pending'
    $receiptPath = Join-Path $storagePath ('complete-' + $scheduledCrashId.ToString('N') + '.receipt')
    $waiterReceiptPath = Join-Path $storagePath ('complete-' + $scheduledCrashWaiterId.ToString('N') + '.receipt')
    Assert-CoordinatorFixture ([IO.File]::Exists($activePath) -and [IO.File]::Exists($pendingPath) -and
        -not [IO.File]::Exists($receiptPath) -and -not [IO.File]::Exists($waiterReceiptPath)) (
        'The scheduled child did not leave an active reservation and a pending waiter before termination.'
    )
    $activeBeforeTermination = [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath))
    $waiterBeforeTermination = [Convert]::ToBase64String([IO.File]::ReadAllBytes($pendingPath))
    $scheduledBroker.Process.Kill()
    Assert-CoordinatorFixture ($scheduledBroker.Process.WaitForExit(8000)) 'The exact scheduled broker did not stop.'

    [ScanCoordinatorFixtureState]::SetScheduleClock($crashDeadlineUtc.AddTicks(1))
    $coordinator = $clockConstructor.Invoke([object[]]@([ScanCoordinatorFixtureState]::ScheduleClock))
    $reopenedRoute = New-CoordinatorDomainRoute $scheduledCrashRoute 2
    $otherRoute = New-CoordinatorDomainRoute ([guid]::NewGuid()) 2
    $coordinator.RegisterScan($reopenedRoute.Id, $b.Sid.Value, $reopenedRoute.Assessment, $reopenedRoute.Plan, $reopenedRoute.Credential)
    $coordinator.RegisterScan($otherRoute.Id, $a.Sid.Value, $otherRoute.Assessment, $otherRoute.Plan, $otherRoute.Credential)
    $coordinator.StartListening()
    $reopened = $coordinator.GetScheduledScanStatus($selectedSchedule)
    $requeued = $coordinator.QueueScheduledScan($selectedSchedule)
    $redelivered = $coordinator.AdvanceScheduledScan($selectedSchedule)
    $cancelledAfterLoss = $coordinator.CancelScheduledScan($selectedSchedule)
    foreach ($status in $reopened, $requeued, $redelivered, $cancelledAfterLoss) {
        Assert-CoordinatorFixture ($status.Phase -ceq 'Unresolved' -and $status.OccurrenceId -eq $scheduledCrashId -and
            $status.DueUtc -eq $crashDueUtc -and $status.DeadlineUtc -eq $crashDeadlineUtc -and
            $status.AdmittedUtc -eq $crashAdmittedUtc -and -not $status.Operation.Settled -and
            -not $status.Operation.ResultAvailable -and $null -eq $status.Operation.DirectoryReadAttempts) (
            'Broker restart, replay or cancellation changed the unresolved occurrence or its original deadline.'
        )
    }
    $differentDue = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($scheduledCrashRoute, $scheduledCrashId,
        $crashDueUtc.AddTicks(1))
    Assert-CoordinatorFixture ($coordinator.AdvanceScheduledScan($differentDue).Phase -ceq 'Conflict') (
        'The scheduled broker accepted an altered nominal due time for the same occurrence.'
    )

    $recoveredWaiter = $coordinator.GetScheduledScanStatus($selectedWaiter)
    $differentWaiterDue = [ADAnalyzer.Assessment.ScheduledScanApproval]::new(
        $scheduledCrashRoute, $scheduledCrashWaiterId, $waiterDueUtc.AddTicks(1)
    )
    Assert-CoordinatorFixture ($recoveredWaiter.Phase -ceq 'Pending' -and
        $recoveredWaiter.OccurrenceId -eq $scheduledCrashWaiterId -and $recoveredWaiter.DueUtc -eq $waiterDueUtc -and
        $recoveredWaiter.DeadlineUtc -eq $waiterDeadlineUtc -and $null -eq $recoveredWaiter.AdmittedUtc -and
        $null -eq $recoveredWaiter.Operation -and
        $coordinator.AdvanceScheduledScan($differentWaiterDue).Phase -ceq 'Conflict' -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($pendingPath)) -ceq $waiterBeforeTermination -and
        -not [IO.File]::Exists($waiterReceiptPath)) (
        'Restart or changed selection altered the original pending waiter.'
    )
    [ScanCoordinatorFixtureState]::SetScheduleClock($waiterDeadlineUtc.AddTicks(-1))
    Assert-CoordinatorFixture ($coordinator.AdvanceScheduledScan($selectedWaiter).Phase -ceq 'Pending') (
        'The recovered waiter expired before its original deadline.'
    )
    [ScanCoordinatorFixtureState]::SetScheduleClock($waiterDeadlineUtc)
    $expiredWaiter = $coordinator.AdvanceScheduledScan($selectedWaiter)
    Assert-CoordinatorFixture ($expiredWaiter.Phase -ceq 'Skipped' -and [IO.File]::Exists($waiterReceiptPath)) (
        'The recovered waiter did not record expiry at its original deadline.'
    )
    $expiryReceipt = [Convert]::ToBase64String([IO.File]::ReadAllBytes($waiterReceiptPath))
    foreach ($status in $expiredWaiter, $coordinator.GetScheduledScanStatus($selectedWaiter),
        $coordinator.QueueScheduledScan($selectedWaiter)) {
        Assert-CoordinatorFixture ($status.Phase -ceq 'Skipped' -and $status.OccurrenceId -eq $scheduledCrashWaiterId -and
            $status.DueUtc -eq $waiterDueUtc -and $status.DeadlineUtc -eq $waiterDeadlineUtc -and
            $null -eq $status.AdmittedUtc -and $null -eq $status.Operation) (
            'The recovered waiter did not retain the same terminal unadmitted expiry.'
        )
    }
    Assert-CoordinatorClientExit (
        Start-CoordinatorClient $a Blocked $pathA $pathB $otherRoute.Id ([guid]::NewGuid()) $scheduledCrashId
    )
    Assert-SyntheticTrace $domainTrace
    Assert-CoordinatorFixture ($null -eq $coordinator.GetScanResult($scheduledCrashId) -and
        $null -eq $coordinator.GetScanResult($scheduledCrashWaiterId) -and
        $coordinator.GetScheduledScanStatus($selectedSchedule).Phase -ceq 'Unresolved' -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath)) -ceq $activeBeforeTermination -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($waiterReceiptPath)) -ceq $expiryReceipt -and
        -not [IO.File]::Exists($pendingPath) -and -not [IO.File]::Exists($receiptPath)) (
        'Restart, waiter expiry or replay altered the orphan claim or the confirmed expiry receipt.'
    )
    $orphanObserved = $true
    $coordinator.Dispose()
    $coordinator = $null

    # Keep the preceding broker-loss case intact. Start a fresh journal owned by this fixture.
    Remove-CoordinatorFixtureStorage -ReceiptIds @($scheduledCrashWaiterId) -ObservedOrphan
    $storageOwned = $false
    $crashAttempted = $false
    $orphanObserved = $false
    $settlementObserved = $false
    $scheduledCrashWaiterId = [guid]::NewGuid()
    $faultRequest = [guid]::NewGuid()
    $faultRoot = Join-Path $FixtureRoot 'owned fault broker'
    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeStorage()
    [ADAnalyzer.Assessment.ScanCoordinator]::EnableScheduledStorage()
    $seal = (Get-FileHash -LiteralPath $scheduledSeal -Algorithm SHA256).Hash
    $faultArguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -HostedIdentityFixture -CrashBroker ' +
        '-PackageRoot "{1}" -FixtureRoot "{2}" -CrashOperator "{3}" -FaultPeer "{4}" -CrashRoute "{5:D}" ' +
        '-CrashOccurrence "{6:D}" -CrashDueTime "{7}" -CrashStorageSha256 "{8}" -CrashWaiter "{9:D}"') -f
        $PSCommandPath, $serverRoot, $faultRoot, $b.Sid.Value, $a.Sid.Value, $scheduledCrashRoute, $faultRequest,
        $crashDueUtc.ToString('o', $culture), $seal, $scheduledCrashWaiterId
    $crashAttempted = $true
    $faultChild = Start-CoordinatorCrashChild $faultArguments
    $challenge = '{0}|{1:D}' -f $faultChild.Process.Id, $faultRequest
    Wait-CoordinatorFaultSignal $faultRoot 'ready' $challenge $faultChild
    Assert-CoordinatorFixture (-not [IO.File]::Exists($activePath) -and
        -not [IO.File]::Exists($pendingPath)) 'Unexpected fault broker state.'
    $probe = [guid]::NewGuid()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b FaultStart $pathB $pathA $scheduledCrashRoute $faultRequest $probe)
    $activeBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath))
    Assert-CoordinatorFixture ($activeBytes.Length -gt 0 -and -not [IO.File]::Exists($pendingPath)) 'Missing original reservation.'
    Send-CoordinatorFaultSignal $faultRoot 'started' $challenge
    Wait-CoordinatorFaultSignal $faultRoot 'held' $challenge $faultChild
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a FaultPeer $pathA $pathB $scheduledCrashRoute $faultRequest ([guid]::NewGuid()))
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b FaultCancel $pathB $pathA $scheduledCrashRoute $faultRequest $probe)
    Send-CoordinatorFaultSignal $faultRoot 'release' $challenge
    Wait-CoordinatorFaultSignal $faultRoot 'settled' $challenge $faultChild
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b FaultHeld $pathB $pathA $scheduledCrashRoute $faultRequest ([guid]::NewGuid()))
    Send-CoordinatorFaultSignal $faultRoot 'replayed' $challenge
    Wait-CoordinatorFaultSignal $faultRoot 'verified' $challenge $faultChild
    $faultReceipt = Join-Path $storagePath ('complete-' + $faultRequest.ToString('N') + '.receipt')
    Assert-CoordinatorFixture (-not [IO.File]::Exists($faultReceipt) -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath)) -ceq $activeBytes) (
        'Fault, cancellation or replay changed the original reservation.'
    )
    $faultChild.Process.Kill()
    Assert-CoordinatorFixture ($faultChild.Process.WaitForExit(8000) -and $faultChild.Out.Wait(2000) -and
        $faultChild.Error.Wait(2000) -and $faultChild.Error.Result.Trim().Length -eq 0 -and
        $faultChild.Out.Result.Trim().Length -eq 0) 'The exact fault broker did not stop cleanly.'

    $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
    $coordinator.RegisterScan($scheduledCrashRoute, $b.Sid.Value, $reopenedRoute.Assessment, $reopenedRoute.Plan,
        $reopenedRoute.Credential)
    $coordinator.RegisterScan($otherRoute.Id, $a.Sid.Value, $otherRoute.Assessment, $otherRoute.Plan, $otherRoute.Credential)
    $coordinator.StartListening()
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b OrphanedOwner $pathB $pathA $scheduledCrashRoute $faultRequest $probe)
    Assert-CoordinatorClientExit (Start-CoordinatorClient $a Blocked $pathA $pathB $otherRoute.Id $probe $faultRequest)
    $waiter = [ADAnalyzer.Assessment.ScheduledScanApproval]::new($scheduledCrashRoute, $scheduledCrashWaiterId, $crashDueUtc)
    Assert-CoordinatorFixture ($coordinator.GetScheduledScanStatus($waiter).Phase -ceq 'Skipped' -and
        -not [IO.File]::Exists($pendingPath) -and
        -not [IO.File]::Exists($faultReceipt) -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($activePath)) -ceq $activeBytes) (
        'Restart retired or replaced a live charge, or lost the waiter receipt.'
    )
    Assert-SyntheticTrace $domainTrace
    $orphanObserved = $true
    $coordinator.Dispose()
    $coordinator = $null
    if (-not $WaitForPackageChecks -and -not $DevelopmentChecks) { Assert-PhysicalReceiptCapacity $programData }
    Assert-SyntheticTrace $domainTrace
}
catch {
    $primaryFailure = $_.Exception
    throw
}
finally {
    [ScanCoordinatorFixtureState]::ReleaseFirstProvider()
    $cleanup = [Collections.Generic.List[string]]::new()
    $clientsExited = $foregroundClients.Count -eq 0
    if (-not $clientsExited) { $cleanup.Add('unsettled foreground clients') }
    $drains = [Collections.Generic.List[Threading.Tasks.Task]]::new()
    foreach ($entry in $children) {
        try {
            if (-not $entry.Process.HasExited) {
                $entry.Process.Kill()
                Assert-CoordinatorFixture ($entry.Process.WaitForExit(5000)) 'A fixture-owned child remains active.'
            }
            if ($null -ne $primaryFailure) {
                # A failed assertion may have bypassed the normal exit and stream join.
                $drains.Add($entry.Out)
                $drains.Add($entry.Error)
            }
        }
        catch {
            $clientsExited = $false
            $cleanup.Add('client process cleanup')
        }
        finally { $entry.Process.Dispose() }
    }
    if ($drains.Count) {
        try {
            if (-not [Threading.Tasks.Task]::WaitAll($drains.ToArray(), 2000)) { $cleanup.Add('client stream drain') }
        }
        catch { $cleanup.Add('client stream failure') }
    }
    if ($null -ne $coordinator) {
        if ($stallPending) {
            # A lost Start reply may still own a reservation. Join it after releasing both barriers.
            try { Wait-SharedCatalogDrain $coordinator }
            catch { $cleanup.Add('stall reservation drain') }
        }
        try { $coordinator.Dispose() }
        catch {
            $cleanup.Add('coordinator cleanup')
            $settlementObserved = $false
        }
    }
    if ($null -ne $module) {
        try { Remove-Module -ModuleInfo $module }
        catch { $cleanup.Add('module cleanup') }
    }
    foreach ($secret in $credentials) { $secret.Password.Dispose() }
    if ($compilerRootOwned -and $clientsExited) {
        try {
            Assert-OwnedFixtureTree $compilerRoot
            Remove-Item -LiteralPath $compilerRoot -Recurse -Force
        }
        catch { $cleanup.Add('owned fixture compiler scratch cleanup') }
    }
    foreach ($account in $accounts) {
        try {
            if (-not $clientsExited) {
                throw 'A fixture operator process is still outstanding.'
            }
            $observed = Microsoft.PowerShell.LocalAccounts\Get-LocalUser -SID $account.Sid -ErrorAction SilentlyContinue
            if ($null -eq $observed -or $observed.Name -cne $account.Name -or $observed.Description -cne $runMarker) {
                throw 'Fixture account identity no longer matches the owner receipt.'
            }
            Microsoft.PowerShell.LocalAccounts\Remove-LocalUser -SID $account.Sid -Confirm:$false
        }
        catch { $cleanup.Add('owned account cleanup') }
        finally { $account.Password.Dispose() }
    }
    if ($storageOwned -and $clientsExited -and $pilotDrained -and ($settlementObserved -or $null -eq $coordinator) -and
        (-not $crashAttempted -or $orphanObserved)) {
        try {
            $receiptIds = if ($scheduledCrashStorage) {
                if ($orphanObserved) { $scheduledCrashWaiterId }
            }
            else {
                Get-CoordinatorFixtureReceiptIds
            }
            Remove-CoordinatorFixtureStorage -ReceiptIds $receiptIds -ObservedOrphan:$orphanObserved
        }
        catch { $cleanup.Add('fixed storage cleanup') }
    }
    foreach ($store in $cutoverStores) {
        try {
            Assert-OrdinaryDirectory $store.Root
            $files = @(Get-ChildItem -LiteralPath $store.Root -Force)
            $ownedNames = @('coordinator.ready', 'coordinator.schedule-v2', 'scan.lease', $store.Receipt)
            Assert-CoordinatorFixture (@($files | Where-Object {
                        $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                            $_.Name -cnotin $ownedNames
                    }).Count -eq 0) 'The owned cutover store contains an unexpected child.'
            foreach ($file in $files) {
                [IO.File]::Delete($file.FullName)
            }
            [IO.Directory]::Delete($store.Root)
        }
        catch { $cleanup.Add('interrupted cutover storage cleanup') }
    }
    if ($rootOwned -and $clientsExited) {
        # The parent suite owns the temporary tree and removes it after this engine
        # exits. Desktop keeps the copied provider assembly file pinned until then.
        try { Assert-OwnedFixtureTree $FixtureRoot }
        catch { $cleanup.Add('disposable root ownership') }
    }
    $env:PSModulePath = $originalModulePath
    $env:PSModuleAnalysisCachePath = $originalCachePath
    $env:ADPS_LoadDefaultDrive = $originalDrive
    if ($cleanup.Count -ne 0) {
        $failure = [InvalidOperationException]::new('Coordinator fixture cleanup was incomplete for ' + ($cleanup -join ', ') + '.')
        if ($null -ne $primaryFailure) {
            # Windows PowerShell displays only the aggregate message. Keep the original ErrorRecord.
            [Console]::Error.WriteLine($failure.Message)
        }
        else { throw $failure }
    }
}

'PASS packaged Windows coordinator rejected detached offers and recovered an issued request after reply loss'
if ($DevelopmentChecks) {
    'COORDINATOR_DEPTH=Development'
}
else {
    'PASS packaged Windows issued manual batches crossed 8192 and 16384, recovered interrupted retirement and refused retired replays'
}
'PASS packaged Windows coordinator held one scan across two native identities and a terminated client'
'PASS packaged Windows coordinator retained an outstanding provider claim after broker process loss'
'PASS packaged Windows coordinator shared its slot with a two-page Domain scan and protected its replay receipt'
'PASS packaged Windows coordinator kept active controls responsive during a blocked historical read'
'PASS packaged Windows coordinator kept active controls responsive during an incomplete client frame'
'PASS packaged Windows coordinator served concurrent owner controls through held history and a split frame'
'PASS packaged Windows coordinator concealed a scheduled occurrence during a blocked historical read'
'PASS packaged Windows coordinator preserved an issued result and its slot during a delayed terminal write'
'PASS packaged Windows coordinator reported live worker cleanup separately from terminal persistence to its owner'
'PASS packaged Windows coordinator bounded shutdown waits at broker admission and at directory drain'
'PASS packaged Windows journal recovered one terminal receipt after authenticated retirement was blocked'
'PASS packaged Windows journal refused admission at the injected 16384 receipt counter boundary'
if (-not $DevelopmentChecks) {
    'PASS packaged Windows journal refused admission before and after reopen with 16384 protected terminal receipts'
}
'PASS packaged Windows coordinator preserved a bounded scheduled occurrence through journal reopen and settled it once'
'PASS packaged Windows coordinator enabled scheduled storage after exclusive owner handoff'
'PASS packaged Windows coordinator recovered both interrupted storage transitions without dispatch'
'PASS packaged Windows coordinator cancelled the exact held scan and expired its waiter without dispatch'
'PASS packaged Windows coordinator settled the held scan despite unrelated receipt sharing violations'
'PASS packaged Windows coordinator kept owner cancellation and the active charge after waiter retirement failed'
'PASS packaged Windows coordinator replayed exact family scans and refused reordered intent'
'PASS packaged Windows coordinator isolated interactive Users and Groups from scheduled Computers and GPOs'
'PASS packaged Windows coordinator retained scheduled admission across abrupt broker loss without redispatch'
'PASS packaged Windows coordinator expired the recovered waiter while retaining the orphaned scan charge'
$signedMarkers.Values
