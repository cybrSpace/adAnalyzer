[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$ApprovedDigests
)

$ErrorActionPreference = 'Stop'
$script:Attempts = [Collections.Generic.List[string]]::new()
function Stop-NextLogonColdEffect {
    $script:Attempts.Add($MyInvocation.InvocationName)
    throw 'The cold next-logon fixture observed a forbidden attempt.'
}

function Assert-NextLogonCold([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

foreach ($name in 'New-ADAnalyzer', 'Get-ADAnalyzerDirectoryCommand', 'Read-ADAnalyzerDirectoryIdentity',
    'Read-ADAnalyzerUserPage', 'Get-ADRootDSE', 'Get-ADUser', 'Get-ADAnalyzerAssessment', 'Import-Module',
    'Resolve-Path', 'Get-Content', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Export-ADAnalyzerAssessment') {
    Set-Alias -Name $name -Value Stop-NextLogonColdEffect -Scope Script -Force
}
try {
    Resolve-Path 'next-logon-canary:local'
}
catch {
    # Caught attempts still count.
}
try {
    Get-ADUser
}
catch {
    # Caught attempts still count.
}
Assert-NextLogonCold (($script:Attempts -join ',') -ceq 'Resolve-Path,Get-ADUser') 'The cold attempt observer did not calibrate.'
$script:Attempts.Clear()

. (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
$open = Get-Command -Name Open-ADAnalyzerAccountEvidence -ErrorAction Stop
Assert-NextLogonCold ($open.ScriptBlock.File -ceq (Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1') -and
    -not ('ADAnalyzer.Assessment.Documents' -as [type])) 'The borrowed consumer did not start cold through the Class loader.'

function Open-NextLogonFixture($Selection) {
    $expected = [Convert]::ToBase64String([IO.File]::ReadAllBytes($Selection.SourcePath))
    $stream = [IO.File]::OpenRead($Selection.SourcePath)
    try {
        $opened = & $open -InputStream $stream @Selection
        Assert-NextLogonCold ($stream.CanRead -and $stream.Position -eq $stream.Length -and
            [Convert]::ToBase64String($opened.Evidence.GetOriginalBytes()) -ceq $expected -and
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($Selection.SourcePath)) -ceq $expected
        ) 'The package changed the approved bytes or assumed ownership of the borrowed input.'
        $opened
    }
    finally {
        $stream.Dispose()
    }
}

$rule = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
$subject = [guid]'01234567-89ab-4def-8080-28292a5cff00'
$observed = [datetimeoffset]'2030-04-01T12:00:00+00:00'
$cases = [ordered]@{
    Zero = @('Finding', 'PasswordChangePendingAtNextLogon', 'Complete', $true)
    Dated = @('ScopedNonfinding', 'PasswordLastSetDated', 'Complete', $true)
    NoExpiry = @('ScopedNonfinding', 'PasswordNeverExpiresOverridesNextLogonChange', 'Complete', $true)
    Disabled = @('NotApplicable', 'AccountDisabled', 'Complete', $false)
    PartialZero = @('Unknown', 'PageIncomplete', 'Limited', $true)
    UnverifiedZero = @('Unknown', 'ReaderViewUnverified', 'Limited', $true)
    Missing = @('Unknown', 'PasswordLastSetMissing', 'Limited', $true)
    NumericText = @('Unknown', 'PasswordLastSetInvalid', 'Limited', $true)
}
$digests = $ApprovedDigests.Split(',')
Assert-NextLogonCold ($digests.Count -eq $cases.Count + 1) 'The cold fixture lacks the exact approved selections.'
$index = 0
foreach ($name in $cases.Keys) {
    $outcome, $reason, $coverage, $enabled = $cases[$name]
    $selection = @{
        SourcePath = Join-Path $Directory ($name + '.json')
        ArtifactId = 'next-logon-' + $name
        ArtifactVersion = 'evidence-v1'
        Sha256 = $digests[$index]
    }
    $opened = Open-NextLogonFixture $selection
    $evidence = $opened.Evidence
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
    Assert-NextLogonCold ($null -eq $opened.Evaluation -and $evidence.RuleId -ceq $rule -and
        $evidence.RuleVersion -ceq 'next-logon-recorded-v1' -and $evidence.Recorded.Reason -ceq $reason -and
        $report.RuleId -ceq $rule -and $report.ObjectGuid -eq $subject -and $report.ObservedAt.EqualsExact($observed) -and
        $report.Execution -ceq 'Recorded' -and $report.Outcome -ceq $outcome -and $report.Coverage -ceq $coverage -and
        $report.Reason -ceq 'RecordedDecision' -and $report.EvaluationId -ceq $evidence.Recorded.EvaluationId -and
        [object]::Equals($report.Enabled, $enabled) -and $null -eq $report.PasswordNeverExpires -and
        $report.ArtifactId -ceq $selection.ArtifactId -and $report.ArtifactVersion -ceq $selection.ArtifactVersion -and
        $report.EvidenceSha256 -ceq $selection.Sha256 -and $report.ScopeId -ceq 'scope-fixture-users' -and
        $report.NextSafeObservation -ceq 'If current state is needed, explicitly request a comparable next-logon observation.'
    ) "The cold reported decision or approved identity was not preserved for $name."
    if ($outcome -ceq 'Unknown') {
        Assert-NextLogonCold ($report.Uncertainty -ceq 'The saved decision did not establish next-logon password-change status in the checked scope.') (
            "The report lost the evidence limit for $name."
        )
    }
    if ($name -ceq 'Zero') {
        $first = $opened
        $firstSelection = $selection
    }
    $index++
}

$profile = [ADAnalyzer.Assessment.Profile]::new(@{
        RuleId = $rule
        SubjectGuid = $subject
        ProfileId = 'profile-fixture-a/v1'
        CheckId = 'check-account-fixture'
        DirectoryAuthority = 'directory-fixture-a'
        NamingContext = 'DC=fixture,DC=invalid'
        SourceId = 'source-fixture-a'
        Server = 'dc1.fixture.invalid'
        ReaderViewId = 'reader-fixture-a'
        ReaderIdentity = 'reader-fixture-a@fixture.invalid'
        ScopeId = 'scope-fixture-users'
        SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
    })
$version = $first.Evidence.RuleVersion
$stream = [IO.File]::OpenRead($firstSelection.SourcePath)
try {
    $explicit = [ADAnalyzer.Assessment.Documents]::Open(
        $stream, $firstSelection.SourcePath, $firstSelection.Sha256, $firstSelection.ArtifactId,
        $firstSelection.ArtifactVersion, $profile, $version, $subject, $observed, $true, $true
    )
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($explicit)
    Assert-NextLogonCold ($stream.CanRead -and $explicit.Evidence.Recorded.Outcome -ceq 'Finding' -and
        $report.Execution -ceq 'UnsupportedImplementation' -and $report.Outcome -ceq 'Unknown' -and
        $report.Reason -ceq 'CompatibleAccountRuleUnavailable' -and $null -eq $report.Enabled
    ) 'Explicit reevaluation was enabled for recorded-only next-logon evidence or rewrote the stored decision.'
}
finally {
    $stream.Dispose()
}

$conflict = $firstSelection.Clone()
$conflict.SourcePath = Join-Path $Directory 'ConflictingVersion.json'
$conflict.Sha256 = $digests[$cases.Count]
$foreign = Open-NextLogonFixture $conflict
$comparison = $first.Evidence.Compare($foreign.Evidence, $profile, $version, $subject, $observed, $observed, $true, $true)
$self = $first.Evidence.Compare($first.Evidence, $profile, $version, $subject, $observed, $observed, $true, $true)
Assert-NextLogonCold ($comparison.Status -ceq 'Incomparable' -and $comparison.Reason -ceq 'ArtifactVersionConflict' -and
    $self.Status -ceq 'Incomparable' -and $self.Reason -ceq 'AccountRuleNotComparable'
) 'Stored conflict precedence or the existing comparison boundary changed.'

foreach ($field in 'ArtifactId', 'ArtifactVersion', 'Sha256') {
    $wrong = $firstSelection.Clone()
    $wrong[$field] = if ($field -ceq 'Sha256') { '0' * 64 } else { 'unapproved-selection' }
    $refusal = $null
    try {
        $null = Open-NextLogonFixture $wrong
    }
    catch {
        $refusal = $_.Exception.GetBaseException()
    }
    Assert-NextLogonCold ($refusal -is [IO.InvalidDataException]) "The cold route accepted unapproved $field."
}

if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $launcher = Join-Path $RepositoryRoot 'bin/Start-ADAnalyzer.ps1'
    $parameters = @{
        Operation = 'recorded-report'
        ArtifactPath = $firstSelection.SourcePath
        ArtifactId = $firstSelection.ArtifactId
        ArtifactVersion = $firstSelection.ArtifactVersion
        ArtifactSha256 = $firstSelection.Sha256
        PassThru = $true
    }
    $cli = & $launcher @parameters
    Assert-NextLogonCold ($LASTEXITCODE -eq 0 -and $cli.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountEvidenceReport' -and
        $cli.Execution -ceq 'Recorded' -and $cli.RuleId -ceq $rule -and $cli.Outcome -ceq 'Finding' -and
        $cli.EvidenceSha256 -ceq $firstSelection.Sha256
    ) 'The Windows packaged launcher did not render the approved issued record.'
    'PASS Windows recorded-report launcher for issued next-logon evidence'
}
Assert-NextLogonCold ($script:Attempts.Count -eq 0 -and @(
        [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
            $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
        }
    ).Count -eq 0) 'The recorded-only consumer attempted acquisition, resolution, publication or provider load.'
'PASS cold recorded next-logon admission and reporting ' + $cases.Count
