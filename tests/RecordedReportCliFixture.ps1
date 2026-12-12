[CmdletBinding()]
param([Parameter(Mandatory)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
$script:Attempts = [Collections.Generic.List[string]]::new()
function Stop-RecordedFixtureEffect {
    $script:Attempts.Add($MyInvocation.InvocationName)
    throw 'The recorded-only fixture observed a forbidden attempt.'
}

function Assert-RecordedFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Assert-ReleasedFile([string]$Path) {
    $exclusive = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    $exclusive.Dispose()
}

$entry = Join-Path $RepositoryRoot 'bin/Start-ADAnalyzer.ps1'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    $selection = @{
        Operation = 'recorded-report'
        ArtifactPath = Join-Path $RepositoryRoot 'fixture-only-missing.json'
        ArtifactId = 'fixture-opaque-archive'
        ArtifactVersion = 'archive-v1'
        ArtifactSha256 = ('0' * 64)
    }
    $refusal = @(& $entry @selection -PassThru 2>&1)
    Assert-RecordedFixture ($LASTEXITCODE -eq 1 -and $refusal.Count -eq 1 -and
        $refusal[0] -is [Management.Automation.ErrorRecord] -and
        $refusal[0].ToString() -like '*recorded-report launcher requires Windows*' -and
        -not ('ADAnalyzer.Assessment.Documents' -as [type])) 'The portable launcher reached artifact admission.'
    'PASS unpacked recorded-only account evidence launcher refuses unsupported platform'
    return
}

$temporary = [IO.Directory]::CreateDirectory(
    (Join-Path ([IO.Path]::GetTempPath()) ('recorded-cli-' + [guid]::NewGuid().ToString('D')))
).FullName
$link = Join-Path $temporary 'junction'
try {
    $source = Join-Path $temporary 'source'
    $null = [IO.Directory]::CreateDirectory($source)
    $leaf = 'approved evidence.json'
    $definition = [ordered]@{
        schemaVersion = 1
        artifactId = 'fixture-opaque-archive'
        artifactVersion = 'archive-v1'
        ruleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        ruleVersion = '1'
        profileId = 'fixture-profile'
        checkId = 'fixture-password-expiry'
        directoryAuthority = 'fixture.example.invalid'
        sourceId = 'fixture-source'
        server = 'dc.fixture.example.invalid'
        namingContext = 'DC=fixture,DC=example,DC=invalid'
        readerViewId = 'fixture-reader'
        scopeId = 'fixture-scope'
        searchBase = 'OU=Fixture,DC=fixture,DC=example,DC=invalid'
        allowPasswordNeverExpires = $false
        subjectGuid = '11111111-1111-4111-8111-111111111111'
        observedAt = '2030-01-02T10:00:04.0000000+00:00'
        eligible = $true
        enabled = $true
        flagSet = $false
        readerViewVerified = $true
        terminalCoverageVerified = $true
        recordedEvaluationId = 'fixture-recorded-evaluation'
        recordedOutcome = 'Finding'
        recordedCoverage = 'Limited'
        recordedReason = 'fixture-recorded-reason'
    }
    # A recorded decision intentionally differs from what the current default rule would compute.
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $hash.Dispose()
    }
    $path = Join-Path $source $leaf
    [IO.File]::WriteAllBytes($path, $bytes)
    $null = New-Item -ItemType Junction -Path $link -Target $source

    foreach ($name in 'Get-ADAnalyzerAssessment', 'Import-Module', 'New-ADAnalyzer', 'Get-ADUser', 'Get-ADRootDSE',
        'Read-ADAnalyzerDirectoryIdentity', 'Read-ADAnalyzerUserPage', 'Export-ADAnalyzerAssessment',
        'Resolve-Path', 'Get-Content', 'Invoke-WebRequest', 'Invoke-RestMethod') {
        Set-Alias -Name $name -Value Stop-RecordedFixtureEffect -Scope Script -Force
    }
    try {
        Import-Module 'fixture-recorded-cli-canary'
    }
    catch {
        # A caught manifest import must remain visible.
    }
    try {
        Get-ADAnalyzerAssessment
    }
    catch {
        # A caught assessment acquisition must remain visible.
    }
    Assert-RecordedFixture (($script:Attempts -join ',') -ceq 'Import-Module,Get-ADAnalyzerAssessment') (
        'The recorded CLI observer did not capture forbidden calls.'
    )
    $script:Attempts.Clear()
    $selection = @{
        Operation = 'recorded-report'
        ArtifactPath = $path
        ArtifactId = 'fixture-opaque-archive'
        ArtifactVersion = 'archive-v1'
        ArtifactSha256 = $digest
    }
    Assert-RecordedFixture (-not ('ADAnalyzer.Assessment.Documents' -as [type])) 'The CLI runner did not start cold.'
    $unapproved = $selection.Clone()
    $unapproved.ArtifactSha256 = 'not-a-digest'
    $refusal = @(& $entry @unapproved -PassThru 2>&1)
    Assert-RecordedFixture ($LASTEXITCODE -eq 1 -and $refusal.Count -eq 1 -and
        $refusal[0] -is [Management.Automation.ErrorRecord] -and
        $refusal[0].ToString() -like '*approved ArtifactSha256*' -and
        -not ('ADAnalyzer.Assessment.Documents' -as [type])) 'Invalid selection reached the typed assessment loader.'

    $report = & $entry @selection -PassThru
    Assert-RecordedFixture ($LASTEXITCODE -eq 0 -and $report.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountEvidenceReport' -and
        $report.Execution -ceq 'Recorded' -and $report.Outcome -ceq 'Finding' -and $report.Coverage -ceq 'Limited' -and
        $report.EvaluationId -ceq 'fixture-recorded-evaluation' -and $report.Reason -ceq 'RecordedDecision' -and
        $report.ArtifactId -ceq $selection.ArtifactId -and $report.ArtifactVersion -ceq $selection.ArtifactVersion -and
        $report.EvidenceSha256 -ceq $digest -and $report.ScopeId -ceq 'fixture-scope') (
        'The native launcher did not report the exact preserved decision.'
    )
    Assert-ReleasedFile $path

    $failures = @(
        @{ Field = 'ArtifactSha256'; Value = ('0' * 64); Message = '*approved bytes*' }
        @{ Field = 'ArtifactId'; Value = 'foreign-id'; Message = '*approved artifact version*' }
        @{ Field = 'ArtifactVersion'; Value = 'foreign-version'; Message = '*approved artifact version*' }
        @{ Field = 'ArtifactPath'; Value = $leaf; Message = '*exact absolute path*' }
        @{ Field = 'ArtifactPath'; Value = (Join-Path $link $leaf); Message = '*reparse point*' }
        @{ Field = 'OutputPath'; Value = (Join-Path $temporary 'never-published.json'); Message = '*only the artifact selection*' }
        @{ Field = 'Operation'; Value = 'report'; Message = '*require the recorded-report operation*' }
    )
    foreach ($failure in $failures) {
        $changed = $selection.Clone()
        $changed[$failure.Field] = $failure.Value
        $output = @(& $entry @changed -PassThru 2>&1)
        Assert-RecordedFixture ($LASTEXITCODE -eq 1 -and $output.Count -eq 1 -and
            $output[0] -is [Management.Automation.ErrorRecord] -and $output[0].ToString() -like $failure.Message) (
            "Recorded launcher did not refuse $($failure.Field) with the expected failure."
        )
        Assert-ReleasedFile $path
    }
    Assert-RecordedFixture ($script:Attempts.Count -eq 0 -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq [Convert]::ToBase64String($bytes) -and
        @([IO.Directory]::EnumerateFiles($temporary)).Count -eq 0 -and
        @([IO.Directory]::EnumerateFiles($source)).Count -eq 1 -and
        @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }).Count -eq 0) 'Recorded report changed the selected artifact, wrote a result, or attempted acquisition.'

    $engine = (Get-Process -Id $PID).Path
    $arguments = @(
        '-NoLogo'
        '-NoProfile'
        '-NonInteractive'
        '-File'
        $entry
        '-Operation'
        'recorded-report'
        '-ArtifactPath'
        $path
        '-ArtifactId'
        $selection.ArtifactId
        '-ArtifactVersion'
        $selection.ArtifactVersion
        '-ArtifactSha256'
        $digest
    )
    $formatted = & $engine @arguments | Out-String
    Assert-RecordedFixture ($LASTEXITCODE -eq 0 -and $formatted -match 'Execution\s*:\s*Recorded' -and
        $formatted -match 'Outcome\s*:\s*Finding' -and $formatted -match 'Coverage\s*:\s*Limited') (
        'The fresh script did not display the recorded result or return success.'
    )
    $arguments[-1] = 'not-a-digest'
    $failed = & {
        # Windows PowerShell writes native stderr as error records.
        $ErrorActionPreference = 'Continue'
        $streamOutput = @(& $engine @arguments 2>&1)
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Text = $streamOutput | Out-String
        }
    }
    Assert-RecordedFixture ($failed.ExitCode -eq 1 -and $failed.Text -like '*approved ArtifactSha256*') (
        'The fresh script did not preserve the admission failure diagnostic and exit code.'
    )
    'PASS unpacked recorded-only account evidence launcher'
}
finally {
    if ([IO.Directory]::Exists($link)) {
        [IO.Directory]::Delete($link)
    }
    [IO.Directory]::Delete($temporary, $true)
}
