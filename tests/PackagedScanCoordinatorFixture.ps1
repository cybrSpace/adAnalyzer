[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [Parameter(Mandatory)][switch]$HostedIdentityFixture,
    [switch]$CrashBroker,
    [string]$CrashOperator,
    [string]$CrashStore,
    [guid]$CrashRoute = [guid]::Empty,
    [guid]$CrashCheckpoint = [guid]::Empty,
    [string]$CrashApprovalTime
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
$crashAttempted = $false
$orphanObserved = $false
$primaryFailure = $null
$requestA = [guid]::Empty
$requestB = [guid]::Empty
$requestBResume = [guid]::Empty
$requestDomain = [guid]::Empty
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
    [guid]$Route, [guid]$Request, [guid]$ForeignRequest) {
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
    $startup.EnvironmentVariables['PSModuleAnalysisCachePath'] = Join-Path $Root ('analysis-' + $ClientRole)
    $process = [Diagnostics.Process]::Start($startup)
    $process.StandardInput.Close()
    $entryRecord = [pscustomobject]@{
        Process = $process
        Role = $ClientRole
        Sid = $Account.Sid.Value
        PhaseFile = Join-Path $Root ('phase-' + $ClientRole + '-' + $Request.ToString('N'))
        Out = $process.StandardOutput.ReadToEndAsync()
        Error = $process.StandardError.ReadToEndAsync()
    }
    $children.Add($entryRecord)
    $entryRecord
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

function New-CoordinatorDomainRoute([guid]$Route, [int]$MaximumPages) {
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

function Wait-CoordinatorWitness($Child, [string]$Path) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path) -and -not $Child.Process.HasExited -and $watch.ElapsedMilliseconds -lt 30000) {
        Start-Sleep -Milliseconds 25
    }
    if ($Child.Process.HasExited -and $Child.Error.Wait(2000)) {
        throw ('The owned broker process exited before producing its witness. ' + $Child.Error.Result)
    }
    Assert-CoordinatorFixture ([IO.File]::Exists($Path) -and -not $Child.Process.HasExited) (
        'The owned broker process did not reach its controlled barrier.'
    )
}

$firstSubject = [guid]'01234567-89ab-4def-8080-28292a5cff00'
$secondSubject = [guid]'fedcba98-7654-4321-9090-001122334455'

try {
    if ($CrashBroker) {
        Assert-CoordinatorFixture ($CrashRoute -ne [guid]::Empty -and $CrashCheckpoint -ne [guid]::Empty -and
            $CrashStore.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase) -and
            $PackageRoot.StartsWith($temporary, [StringComparison]::OrdinalIgnoreCase)) (
            'The broker termination branch requires the owned fixture package and checkpoint store.'
        )
        Assert-OrdinaryDirectory $CrashStore
        Assert-OrdinaryDirectory $PackageRoot
        New-CoordinatorDirectory $FixtureRoot @() $null
        $rootOwned = $true
        $env:ADPS_LoadDefaultDrive = '0'
        $env:PSModulePath = Join-Path $PSHOME 'Modules'
        $env:PSModuleAnalysisCachePath = Join-Path $FixtureRoot 'broker analysis'
        $module = Import-Module -Name (Join-Path $PackageRoot 'ADEnvironment.psd1') -PassThru -DisableNameChecking
        [ScanCoordinatorFixtureState]::Foreground = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
        $approvedAt = [DateTimeOffset]::ParseExact($CrashApprovalTime, 'o', [Globalization.CultureInfo]::InvariantCulture)
        $selected = New-CoordinatorFixtureRoute A $approvedAt
        $coordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
        $coordinator.RegisterCheckpoint($CrashRoute, $CrashOperator, $selected.Assessment, $selected.Plan, $CrashCheckpoint,
            [ADAnalyzer.Assessment.CheckpointProfile]::new($CrashStore), $false, $selected.Credential)
        $coordinator.StartListening()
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
    $routes = @{}
    $approvalNow = [DateTimeOffset]::UtcNow
    foreach ($label in 'A', 'B') {
        $routes[$label] = New-CoordinatorFixtureRoute $label $approvalNow
    }
    $domain = New-CoordinatorDomainRoute ([guid]::NewGuid()) 2
    Assert-SyntheticTrace ''

    $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData,
        [Environment+SpecialFolderOption]::DoNotVerify)
    Assert-OrdinaryDirectory $programData
    $storagePath = [ADAnalyzer.Assessment.ScanCoordinator]::StoragePath
    Assert-CoordinatorFixture ($storagePath -ceq (Join-Path $programData 'ADAnalyzer.ScanCoordinator')) (
        'The coordinator storage path differs from the app-owned fixed test scope.'
    )
    New-CoordinatorDirectory $storagePath @() $null
    $storageOwned = $true
    [ADAnalyzer.Assessment.ScanCoordinator]::InitializeStorage()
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
    Assert-CoordinatorClientExit (Start-CoordinatorClient $b DomainComplete $pathB $pathA $domain.Id $requestDomain $requestA)
    $domainTrace = 'A.Identity|B.Identity|B.User|B.Identity|B.User|Domain.Identity|Domain.Page1|Domain.Page2'
    Assert-SyntheticTrace $domainTrace
    $scan = $coordinator.GetScanResult($requestDomain)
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
    $settlementObserved = $true

    $coordinator.Dispose()
    $coordinator = $null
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
    $startup = [Diagnostics.ProcessStartInfo]::new($engine, $arguments)
    $startup.UseShellExecute = $false
    $startup.CreateNoWindow = $true
    $startup.RedirectStandardOutput = $true
    $startup.RedirectStandardError = $true
    $brokerProcess = [Diagnostics.Process]::Start($startup)
    $brokerChild = [pscustomobject]@{
        Process = $brokerProcess
        Out = $brokerProcess.StandardOutput.ReadToEndAsync()
        Error = $brokerProcess.StandardError.ReadToEndAsync()
    }
    $children.Add($brokerChild)
    $crashAttempted = $true
    Wait-CoordinatorWitness $brokerChild (Join-Path $crashRoot 'listening')
    $interrupted = Start-CoordinatorClient $a Hold $pathA $pathB $crashRouteId $crashRequestId $afterCrashRequestId
    $admittedPath = Join-Path $pathA 'admitted'
    Wait-CoordinatorWitness $brokerChild (Join-Path $crashRoot 'outstanding')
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
}
catch {
    $primaryFailure = $_.Exception
    throw
}
finally {
    [ScanCoordinatorFixtureState]::ReleaseFirstProvider()
    $cleanup = [Collections.Generic.List[string]]::new()
    $clientsExited = $true
    foreach ($entry in $children) {
        try {
            if (-not $entry.Process.HasExited) {
                $entry.Process.Kill()
                Assert-CoordinatorFixture ($entry.Process.WaitForExit(5000)) 'A fixture-owned child remains active.'
            }
        }
        catch {
            $clientsExited = $false
            $cleanup.Add('client process cleanup')
        }
        finally { $entry.Process.Dispose() }
    }
    if ($null -ne $coordinator) {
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
    if ($storageOwned -and ($settlementObserved -or $null -eq $coordinator) -and
        (-not $crashAttempted -or $orphanObserved)) {
        try {
            Assert-OrdinaryDirectory $storagePath
            $storageFiles = @(Get-ChildItem -LiteralPath $storagePath -Force)
            $ownedNames = @('coordinator.ready', 'scan.lease', ('complete-' + $requestA.ToString('N') + '.receipt'),
                ('complete-' + $requestB.ToString('N') + '.receipt'), ('complete-' + $requestBResume.ToString('N') + '.receipt'),
                ('complete-' + $requestDomain.ToString('N') + '.receipt'))
            if ($orphanObserved) {
                $ownedNames += 'coordinator.active'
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
        catch { $cleanup.Add('fixed storage cleanup') }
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
            throw [AggregateException]::new('Coordinator scenario and cleanup failed.', [Exception[]]@($primaryFailure, $failure))
        }
        throw $failure
    }
}

'PASS packaged Windows coordinator held one scan across two native identities and a terminated client'
'PASS packaged Windows coordinator retained an outstanding provider claim after broker process loss'
'PASS packaged Windows coordinator shared its slot with a two-page Domain scan and protected its replay receipt'
