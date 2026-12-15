[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [ValidateSet('Parent', 'Save', 'Receive')][string]$Role = 'Parent',
    [switch]$Portable,
    [string]$ApprovedDigest,
    [string]$ApprovedEvaluation
)

$ErrorActionPreference = 'Stop'
$store = Join-Path $FixtureRoot 'private'
$artifactId = 'selected-save-handoff'
$version = 'v1'
$subject = [guid]'b6c4d7e2-5e0a-4810-9d08-de6488ab322f'
$destination = Join-Path $store 'approved.json'
$issued = Join-Path $FixtureRoot 'synthetic-issued-bytes'
$recorded = 'PASS actual protected Save bytes opened and reported in a fresh Class process'
$control = 'PASS portable handoff preparation and fresh Class receiver control'

function Assert-Handoff([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Get-WindowsSid {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $identity.User
    }
    finally {
        $identity.Dispose()
    }
}

function Get-HandoffWitness {
    foreach ($entry in Get-ChildItem -LiteralPath $store -Force | Sort-Object -Property Name) {
        Assert-Handoff (-not $entry.PSIsContainer) 'An unexpected child directory appeared in the handoff store.'
        '{0}|{1}|{2}|{3}' -f $entry.Name, $entry.Length, $entry.LastWriteTimeUtc.Ticks,
            (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash
    }
}

$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
Assert-Handoff ($windows -ne [bool]$Portable) 'Run the protected Save on Windows NTFS or request the separate portable control.'

if ($Role -ceq 'Save') {
    . (Join-Path $PackageRoot 'bin/ADAnalyzer.ps1')
    Initialize-ADAnalyzerAssessmentTypes
    $observed = [datetimeoffset]::new(2026, 1, 2, 3, 4, 5, [TimeSpan]::Zero)
    $profile = [ADAnalyzer.Assessment.Profile]::new(@{
            ProfileId = 'handoff-profile'
            CheckId = 'handoff-account-check'
            DirectoryAuthority = 'handoff.fixture.invalid'
            NamingContext = 'DC=handoff,DC=fixture,DC=invalid'
            SourceId = 'handoff-source'
            Server = 'dc.handoff.fixture.invalid'
            ReaderViewId = 'handoff-view'
            ReaderIdentity = 'reader@handoff.fixture.invalid'
            ScopeId = 'handoff-scope'
            SearchBase = 'OU=Approved,DC=handoff,DC=fixture,DC=invalid'
        })
    $reads = [Collections.Generic.List[string]]::new()
    $reader = [Func[object, string]]{
        param($credential)
        [string]$credential
    }
    $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]]{
        param($request, $credential)
        Assert-Handoff ($request.Server -ceq 'dc.handoff.fixture.invalid' -and
            $credential -ceq 'reader@handoff.fixture.invalid') 'Unexpected synthetic identity request.'
        $reads.Add('Identity')
        [ADAnalyzer.Assessment.DirectoryIdentity]::new('dc.handoff.fixture.invalid', 'DC=handoff,DC=fixture,DC=invalid', $true)
    }
    $users = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]]{
        param($request, $credential)
        Assert-Handoff ($request.Server -ceq 'dc.handoff.fixture.invalid' -and
            $credential -ceq 'reader@handoff.fixture.invalid' -and
            $request.SearchBase -ceq 'OU=Approved,DC=handoff,DC=fixture,DC=invalid') 'Unexpected synthetic account request.'
        $reads.Add('Users')
        $row = [ADAnalyzer.Assessment.UserRecord]::new(
            $subject, 'CN=Selected,OU=Approved,DC=handoff,DC=fixture,DC=invalid',
            [string[]]@('top', 'person', 'organizationalPerson', 'user'), 'person', 66048
        )
        [ADAnalyzer.Assessment.UserPage]::new([ADAnalyzer.Assessment.UserRecord[]]@($row), $true, $true, $true, $observed)
    }
    $operations = [ADAnalyzer.Assessment.Analyzer]::new($profile, $reader, $identity, $users).Assessment
    $plan = $operations.Plan()
    Assert-Handoff ($reads.Count -eq 0) 'Plan acquired evidence.'
    $scan = $operations.Scan($plan, 'reader@handoff.fixture.invalid')
    Assert-Handoff (($reads -join '|') -ceq 'Identity|Users' -and $scan.Results.Count -eq 1 -and
        $scan.Results[0].ObjectGuid -eq $subject -and $scan.Results[0].Reason -ceq 'PasswordNeverExpiresSet') (
        'Synthetic collection did not establish the expected scoped finding.'
    )
    $artifact = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $subject, $artifactId, $version)
    $approvalBytes = $artifact.GetBytes()
    $approvalSource = [IO.File]::Open($issued, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $approvalSource.Write($approvalBytes, 0, $approvalBytes.Length)
    }
    finally {
        $approvalSource.Dispose()
    }
    Assert-Handoff (-not [IO.File]::Exists($destination)) 'The Save destination already exists.'
    if ($Portable) {
        [IO.File]::WriteAllBytes($destination, $approvalBytes)
    }
    else {
        $request = [guid]::NewGuid()
        $approval = [ADAnalyzer.Assessment.ArtifactSaveApproval]::new(
            $request, $artifactId, $version, $artifact.Sha256, $destination,
            (Get-WindowsSid).Value, [datetimeoffset]::UtcNow.AddMinutes(5)
        )
        $receipt = [ADAnalyzer.Assessment.Documents]::Save($artifact, $approval)
        Assert-Handoff ($receipt.RequestId -eq $request -and $receipt.AttemptId -ne [guid]::Empty -and
            $null -ne $receipt.AttemptId -and $receipt.PublicationAttributed -and
            $receipt.Outcome -ceq 'Published' -and $receipt.DestinationState -ceq 'ApprovedBytes') (
            'The actual protected Save did not acknowledge publication.'
        )
    }
    return
}

if ($Role -ceq 'Receive') {
    Assert-Handoff (-not [IO.File]::Exists($issued) -and -not ('ADAnalyzer.Assessment.Documents' -as [type])) (
        'The receiver did not start cold with only the approved published artifact.'
    )
    $script:attempts = [Collections.Generic.List[string]]::new()
    function Stop-HandoffAttempt {
        $script:attempts.Add($MyInvocation.InvocationName)
        throw 'A forbidden handoff operation was observed.'
    }
    foreach ($command in 'Get-ADRootDSE', 'Get-ADUser', 'Get-ADAnalyzerDirectoryCommand', 'New-ADAnalyzer',
        'Read-ADAnalyzerDirectoryIdentity', 'Read-ADAnalyzerUserPage', 'Import-Module', 'Resolve-Path',
        'Invoke-WebRequest', 'Invoke-RestMethod') {
        Set-Alias -Name $command -Value Stop-HandoffAttempt -Scope Script
        Assert-Handoff ((Get-Command -Name $command).Definition -ceq 'Stop-HandoffAttempt') 'Unable to install an acquisition guard.'
    }
    try { Get-ADAnalyzerDirectoryCommand Get-ADUser } catch {}
    try { Resolve-Path 'handoff-fixture:canary' } catch {}
    Assert-Handoff (($script:attempts -join '|') -ceq 'Get-ADAnalyzerDirectoryCommand|Resolve-Path') (
        'Caught acquisition and resolution attempts did not reach the guards.'
    )
    $script:attempts.Clear()

    . (Join-Path $PackageRoot 'bin/ADAnalyzer.ps1')
    $open = Get-Command -Name Open-ADAnalyzerAccountEvidence
    Assert-Handoff ($open.ScriptBlock.File -ceq (Join-Path $PackageRoot 'bin/AssessmentHost.ps1') -and
        -not ('ADAnalyzer.Assessment.Documents' -as [type])) 'The expected cold Class loader did not own the entry point.'
    $borrowed = [IO.File]::Open($destination, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $approved = @{
            InputStream = $borrowed
            SourcePath = $destination
            Sha256 = $ApprovedDigest
            ArtifactId = $artifactId
            ArtifactVersion = $version
        }
        $opened = & $open @approved
        Assert-Handoff ($borrowed.CanRead -and $borrowed.Position -eq $borrowed.Length -and
            $null -eq $opened.Evaluation -and $opened.Evidence.Recorded.Reason -ceq 'PasswordNeverExpiresSet') (
            'Recorded Open did not consume the borrowed handle or unexpectedly reevaluated the decision.'
        )
    }
    finally {
        $borrowed.Dispose()
    }
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
    Assert-Handoff ($report.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountEvidenceReport' -and
        $report.ArtifactId -ceq $artifactId -and $report.ArtifactVersion -ceq $version -and
        $report.EvidenceSha256 -ceq $ApprovedDigest -and $report.EvaluationId -ceq $ApprovedEvaluation -and
        $report.Execution -ceq 'Recorded' -and $report.Outcome -ceq 'Finding' -and
        $report.Coverage -ceq 'Complete' -and $report.Reason -ceq 'RecordedDecision' -and
        $report.ScopeId -ceq 'handoff-scope' -and $report.ObjectGuid -eq $subject -and
        $true -eq $report.PasswordNeverExpires -and
        $report.Uncertainty -ceq 'This is the decision preserved in the saved account evidence.') (
        'The report did not retain the independently approved artifact and recorded conclusion.'
    )
    Assert-Handoff ($script:attempts.Count -eq 0 -and @(
            [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }
        ).Count -eq 0) 'The recorded-only route attempted forbidden work or loaded a directory provider.'
    if ($Portable) { $control } else { $recorded }
    return
}

Assert-Handoff (-not [IO.Directory]::Exists($FixtureRoot)) 'Select a fresh disposable fixture directory.'
$null = [IO.Directory]::CreateDirectory($store)
try {
    if (-not $Portable) {
        $sid = Get-WindowsSid
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid)
        $acl.SetAccessRuleProtection($true, $false)
        $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [Security.AccessControl.InheritanceFlags]::ObjectInherit
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, [Security.AccessControl.FileSystemRights]::FullControl, $inheritance,
                [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow
            ))
        Set-Acl -LiteralPath $store -AclObject $acl
    }
    $engine = (Get-Process -Id $PID).Path
    $childArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $MyInvocation.MyCommand.Path,
        '-PackageRoot', $PackageRoot, '-FixtureRoot', $FixtureRoot
    )
    if ($Portable) {
        $childArguments += '-Portable'
    }
    $writer = @(& $engine @childArguments -Role Save 2>&1)
    Assert-Handoff ($LASTEXITCODE -eq 0 -and $writer.Count -eq 0 -and [IO.File]::Exists($destination)) (
        'The isolated Save producer did not exit cleanly with an actual destination. ' + ($writer -join '|')
    )
    $digest = (Get-FileHash -LiteralPath $issued -Algorithm SHA256).Hash.ToLowerInvariant()
    $selection = [IO.File]::ReadAllText($issued) | ConvertFrom-Json
    Assert-Handoff ($selection.artifactId -ceq $artifactId -and $selection.artifactVersion -ceq $version -and
        [guid]$selection.recordedEvaluationId -ne [guid]::Empty -and [guid]$selection.subjectGuid -eq $subject -and
        $selection.recordedOutcome -ceq 'Finding' -and $selection.recordedCoverage -ceq 'Complete' -and
        (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $digest) (
        'The published destination did not match the independently selected issued content.'
    )
    [IO.File]::Delete($issued)
    $initial = @(Get-HandoffWitness) -join '|'
    $receiverArguments = @('-Role', 'Receive', '-ApprovedDigest', $digest, '-ApprovedEvaluation', $selection.recordedEvaluationId)
    $received = @(& $engine @childArguments @receiverArguments 2>&1)
    $marker = if ($Portable) { $control } else { $recorded }
    Assert-Handoff ($LASTEXITCODE -eq 0 -and $received.Count -eq 1 -and $received[0] -ceq $marker -and
        (@(Get-HandoffWitness) -join '|') -ceq $initial -and
        @(Get-ChildItem -LiteralPath $FixtureRoot -Force).Count -eq 1) (
        'The receiver did not report exactly once or modified the disposable store. ' + ($received -join '|')
    )
    $marker
}
finally {
    Remove-Item -LiteralPath $FixtureRoot -Recurse -Force
}
