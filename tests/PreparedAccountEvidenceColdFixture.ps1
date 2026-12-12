[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [Parameter(Mandatory)][string]$SourcePath,
    [Parameter(Mandatory)][string]$ExpectedDigest,
    [Parameter(Mandatory)][ValidateSet('Clear', 'Mixed', 'Unavailable', 'Partial', 'Unverified')][string]$Case
)

$ErrorActionPreference = 'Stop'
$script:attempts = [Collections.Generic.List[string]]::new()
function Stop-PreparedFixtureEffect {
    $script:attempts.Add($MyInvocation.InvocationName)
    throw 'The cold prepared-evidence fixture observed a forbidden attempt.'
}

$guards = @(
    'New-ADAnalyzer', 'Get-ADAnalyzerDirectoryCommand', 'Read-ADAnalyzerDirectoryIdentity',
    'Read-ADAnalyzerUserPage', 'Get-ADRootDSE', 'Get-ADUser', 'Import-Module', 'Resolve-Path',
    'Get-Content', 'Test-Path', 'Invoke-WebRequest', 'Invoke-RestMethod'
)
$tamperedPath = $SourcePath + '.tampered'
try {
    foreach ($guard in $guards) {
        Set-Alias -Name $guard -Value Stop-PreparedFixtureEffect -Scope Script -Force
        if ((Get-Command -Name $guard).Definition -cne 'Stop-PreparedFixtureEffect') {
            throw 'A cold effect guard could not be installed.'
        }
    }
    try {
        Resolve-Path 'fixture-selection-canary:local'
    }
    catch {
        # A caught resolution attempt must still be observed.
    }
    try {
        Get-ADAnalyzerDirectoryCommand Get-ADUser
    }
    catch {
        # Calibrate the independently guarded acquisition route.
    }
    if ($script:attempts.Count -ne 2 -or $script:attempts[0] -cne 'Resolve-Path' -or
        $script:attempts[1] -cne 'Get-ADAnalyzerDirectoryCommand') {
        throw 'The cold evidence guard missed a negative control.'
    }
    $script:attempts.Clear()

    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
    $entry = Get-Command -Name Read-ADAnalyzerAccountEvidence -ErrorAction Stop
    if ($entry.ScriptBlock.File -cne (Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1') -or
        ('ADAnalyzer.Assessment.SavedAccountEvidence' -as [type])) {
        throw 'The prepared evidence consumer did not start cold through the package Class loader.'
    }

    $selection = @{
        Sha256          = $ExpectedDigest
        ArtifactId      = 'prepared-account'
        ArtifactVersion = 'v1'
    }
    $stream = [IO.File]::OpenRead($SourcePath)
    try {
        $admitted = & $entry -InputStream $stream -SourcePath $SourcePath @selection
        if (-not $stream.CanRead -or $stream.Position -ne $stream.Length) {
            throw 'Admission did not borrow and consume exactly the selected handle.'
        }
    }
    finally {
        $stream.Dispose()
    }

    $profile = [ADAnalyzer.Assessment.Profile]::new(@{
        ProfileId          = 'profile-fixture-a/v1'
        CheckId            = 'check-account-fixture'
        DirectoryAuthority = 'directory-fixture-a'
        NamingContext      = 'DC=fixture,DC=invalid'
        SourceId           = 'source-fixture-a'
        Server             = 'dc1.fixture.invalid'
        ReaderViewId       = 'reader-fixture-a'
        ReaderIdentity     = 'reader-fixture-a@fixture.invalid'
        ScopeId            = 'scope-fixture-users'
        SearchBase         = 'OU=Fixture Users,DC=fixture,DC=invalid'
    })
    $subject = [guid]'11111111-1111-4111-8111-111111111111'
    $observed = [datetimeoffset]::ParseExact(
        '2030-01-02T10:00:04.0000000+00:00', 'o', [Globalization.CultureInfo]::InvariantCulture
    )
    $evaluate = $admitted.Evaluate($profile, '1', $subject, $observed, $true, $true)
    $report = [ADAnalyzer.Assessment.Reports]::Generate($admitted, $admitted.Recorded)
    $expected = @{
        Clear = @('ScopedNonfinding', 'Complete', 'PasswordNeverExpiresClear', 'PasswordNeverExpiresClear')
        Mixed = @('ScopedNonfinding', 'Limited', 'PasswordNeverExpiresClear', 'PasswordNeverExpiresClear')
        Unavailable = @('Unknown', 'Limited', 'UserAccountControlMissing', 'DecisiveAccountFactUnavailable')
        Partial = @('Unknown', 'Limited', 'PageIncomplete', 'PageIncomplete')
        Unverified = @('Unknown', 'Limited', 'ReaderViewUnverified', 'IndependentDecisionProvenanceUnavailable')
    }
    $outcome, $coverage, $recordedReason, $reevaluatedReason = $expected[$Case]
    $reevaluatedCoverage = if ($Case -ceq 'Mixed') { 'Complete' } else { $coverage }
    if ($admitted.ObjectGuid -ne $subject -or -not $admitted.ObservedAt.EqualsExact($observed) -or
        $admitted.SourceId -cne 'source-fixture-a' -or $admitted.ReaderViewId -cne 'reader-fixture-a' -or
        $admitted.Sha256 -cne $ExpectedDigest -or $admitted.Recorded.Outcome -cne $outcome -or
        $admitted.Recorded.Reason -cne $recordedReason -or $admitted.Recorded.Coverage -cne $coverage -or
        $evaluate.Outcome -cne $outcome -or $evaluate.Coverage -cne $reevaluatedCoverage -or
        $evaluate.Reason -cne $reevaluatedReason -or $evaluate.EvaluationId -ceq $admitted.Recorded.EvaluationId -or
        $report.Execution -cne 'Recorded' -or $report.Coverage -cne $coverage -or
        $report.EvaluationId -cne $admitted.Recorded.EvaluationId) {
        throw 'Cold admission, selected reporting, or offline evaluation changed the bound observation or decision.'
    }

    $expectedExplanation = switch ($Case) {
        'Unavailable' { 'The saved evidence has no usable account-control fact for the selected account.' }
        'Partial' { 'The saved capture did not establish complete coverage of the selected scope.' }
        'Unverified' { 'The saved observation lacks a verified reader view.' }
        default { 'This is the decision preserved in the saved account evidence.' }
    }
    if ($report.Uncertainty -cne $expectedExplanation -or $report.Reason -cne 'RecordedDecision' -or
        $report.Outcome -cne $outcome -or $report.FactStatus -cne 'Retained') {
        throw 'The recorded password-expiry report did not explain the issued evidence limit without changing the decision.'
    }

    $tampered = $admitted.GetOriginalBytes()
    $tampered[0] = 0
    [IO.File]::WriteAllBytes($tamperedPath, $tampered)
    $stream = [IO.File]::OpenRead($tamperedPath)
    try {
        $failure = $null
        try {
            $null = & $entry -InputStream $stream -SourcePath $tamperedPath @selection
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        if (-not $stream.CanRead -or $failure.Message -cnotlike '*approved bytes*') {
            throw 'Tampered content was admitted or the refused read closed the borrowed handle.'
        }
    }
    finally {
        $stream.Dispose()
    }
    if ($script:attempts.Count -ne 0 -or @(
            [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }
        ).Count -ne 0) {
        throw 'The prepared evidence cold route attempted acquisition or loaded the native AD provider.'
    }
    'PASS detached prepared account evidence cold route ' + $Case
}
finally {
    [IO.File]::Delete($tamperedPath)
    foreach ($guard in $guards) {
        Remove-Item -LiteralPath ('Alias:' + $guard) -ErrorAction SilentlyContinue
    }
}
