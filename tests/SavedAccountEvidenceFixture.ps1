[CmdletBinding()]
param([Parameter(Mandatory)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($RepositoryRoot)
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('ad-evidence-fixture-' + [guid]::NewGuid().ToString('D'))
$null = [IO.Directory]::CreateDirectory($temporary)

function Assert-ColdEvidence([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Get-FixtureDigest([byte[]]$Bytes) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($algorithm.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $algorithm.Dispose()
    }
}

$script:ForbiddenColdAttempts = [Collections.Generic.List[string]]::new()
function Stop-ColdEffect {
    $script:ForbiddenColdAttempts.Add($MyInvocation.InvocationName)
    throw 'The cold fixture observed a forbidden provider or path-resolution attempt.'
}

$guards = @(
    'Get-ADAnalyzerDirectoryCommand',
    'Read-ADAnalyzerDirectoryIdentity',
    'Read-ADAnalyzerUserPage',
    'Get-ADRootDSE',
    'Get-ADUser',
    'Get-ADObject',
    'New-PSDrive',
    'Get-CimInstance',
    'Invoke-WebRequest',
    'Invoke-RestMethod',
    'Import-Module',
    'Get-Content',
    'Test-Path',
    'Resolve-Path',
    'Resolve-ADAnalyzerFilePath',
    'Read-ADAnalyzerOperationDocument',
    'Read-ADAnalyzerSavedComparisonReference'
)

try {
    foreach ($guard in $guards) {
        Set-Alias -Name $guard -Value Stop-ColdEffect -Scope Script -Force
        $actual = Get-Command -Name $guard -ErrorAction Stop
        Assert-ColdEvidence ($actual.CommandType -eq 'Alias' -and $actual.Definition -eq 'Stop-ColdEffect') (
            'The forbidden cold effect could not be guarded: ' + $guard
        )
    }

    # Use actual adapter/resolver names, record before refusing, and keep caught attempts observable.
    $providerRefused = $false
    try {
        Get-ADAnalyzerDirectoryCommand 'Get-ADUser'
    }
    catch {
        $providerRefused = $true
    }
    try {
        Resolve-ADAnalyzerFilePath 'fixture-resolution-canary:required-evidence'
    }
    catch {
        # The observer must retain the attempt when the caller handles the error.
    }
    Assert-ColdEvidence ($providerRefused -and $script:ForbiddenColdAttempts.Count -eq 2 -and
        $script:ForbiddenColdAttempts[0] -ceq 'Get-ADAnalyzerDirectoryCommand' -and
        $script:ForbiddenColdAttempts[1] -ceq 'Resolve-ADAnalyzerFilePath') (
        'The independent refusal controls did not detect both cold effect attempts.'
    )
    $script:ForbiddenColdAttempts.Clear()

    . (Join-Path $root 'bin/ADAnalyzer.ps1')
    $command = Get-Command -Name Read-ADAnalyzerAccountEvidence -ErrorAction Stop
    Assert-ColdEvidence ($command.CommandType -eq 'Function' -and
        $command.ScriptBlock.File -ceq (Join-Path $root 'bin/AssessmentHost.ps1') -and
        -not ('ADAnalyzer.Assessment.SavedAccountEvidence' -as [type])) (
        'The cold entry point is not a first use of the packaged Class loader.'
    )

    $subject = [guid]'11111111-1111-4111-8111-111111111111'
    $observed = [datetimeoffset]::ParseExact(
        '2030-01-02T10:00:04.0000000+00:00', 'o', [Globalization.CultureInfo]::InvariantCulture
    )
    $definition = [ordered]@{
        schemaVersion = 1
        artifactId = 'selected-opaque-artifact'
        artifactVersion = 'version-one'
        ruleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        ruleVersion = '1'
        profileId = 'fixture-profile-one'
        checkId = 'fixture-password-expiry'
        directoryAuthority = 'fixture.example.invalid'
        sourceId = 'fixture-source-one'
        server = 'dc.fixture.example.invalid'
        namingContext = 'DC=fixture,DC=example,DC=invalid'
        readerViewId = 'fixture-reader-view'
        scopeId = 'fixture-user-scope'
        searchBase = 'OU=Fixture,DC=fixture,DC=example,DC=invalid'
        allowPasswordNeverExpires = $false
        subjectGuid = $subject.ToString('D')
        observedAt = $observed.ToString('o')
        eligible = $true
        enabled = $true
        flagSet = $true
        readerViewVerified = $true
        terminalCoverageVerified = $true
        recordedEvaluationId = 'original-evaluation'
        recordedOutcome = 'Finding'
        recordedCoverage = 'Limited'
        recordedReason = 'PasswordNeverExpiresSet'
        provenanceIdentifier = 'fixture-resolution-canary:required-evidence'
    }
    $encoding = [Text.UTF8Encoding]::new($false, $true)
    $bytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $hash = Get-FixtureDigest $bytes
    $file = Join-Path $temporary 'exact-original.json'

    function Read-EvidenceFixture {
        param(
            [byte[]]$Bytes,
            [string]$ExpectedHash,
            [string]$ExpectedVersion = 'version-one',
            [string]$ExpectedPath = $file,
            [long]$StartPosition = 0,
            [switch]$ExpectRead
        )

        # Fixture custody selects the exact file and approved digest outside the production route.
        [IO.File]::WriteAllBytes($file, $Bytes)
        $stream = [IO.File]::OpenRead($file)
        try {
            $stream.Position = $StartPosition
            $result = & $command -InputStream $stream -SourcePath $ExpectedPath -Sha256 $ExpectedHash -ArtifactId 'selected-opaque-artifact' -ArtifactVersion $ExpectedVersion
            Assert-ColdEvidence ($stream.CanRead -and $stream.Position -eq $Bytes.Length) (
                'The packaged read did not consume the one selected handle or took ownership of it.'
            )
            return $result
        }
        finally {
            if (-not $ExpectRead) {
                Assert-ColdEvidence $stream.CanRead 'A refused read closed the caller-owned handle.'
            }
            $stream.Dispose()
        }
    }

    function Assert-EvidenceRefusal {
        param([scriptblock]$Action, [string]$ExpectedMessage)

        $reason = $null
        try {
            $null = & $Action
        }
        catch {
            $reason = $_.Exception.GetBaseException().Message
        }
        Assert-ColdEvidence ($null -ne $reason -and $reason -like $ExpectedMessage) (
            'The malformed or unauthorized source did not fail at the expected boundary: ' + $ExpectedMessage
        )
    }

    $record = Read-EvidenceFixture -Bytes $bytes -ExpectedHash $hash -ExpectRead
    Assert-ColdEvidence ($record.GetType().FullName -ceq 'ADAnalyzer.Assessment.SavedAccountEvidence' -and
        $record.ArtifactId -ceq 'selected-opaque-artifact' -and $record.ArtifactVersion -ceq 'version-one' -and
        $record.Recorded.EvaluationId -ceq 'original-evaluation' -and $record.Recorded.Execution -ceq 'Recorded' -and
        $record.Recorded.Outcome -ceq 'Finding' -and $record.Recorded.Coverage -ceq 'Limited' -and
        $record.Recorded.Reason -ceq 'PasswordNeverExpiresSet' -and
        $record.ObjectGuid -eq $subject -and $record.ObservedAt.EqualsExact($observed) -and
        $record.ProvenanceIdentifier -ceq 'fixture-resolution-canary:required-evidence') (
        'The exact cold read did not preserve independent recorded facts.'
    )
    $copy = $record.GetOriginalBytes()
    $copy[0] = 0
    Assert-ColdEvidence ((Get-FixtureDigest $record.GetOriginalBytes()) -ceq $hash -and
        (Get-FixtureDigest ([IO.File]::ReadAllBytes($file))) -ceq $hash) (
        'A returned byte copy modified the admitted or source bytes.'
    )

    $preamble = [Text.UTF8Encoding]::new($true, $true).GetPreamble()
    $bomBytes = [byte[]]($preamble + $bytes)
    $bomHash = Get-FixtureDigest $bomBytes
    $bomRecord = Read-EvidenceFixture -Bytes $bomBytes -ExpectedHash $bomHash -ExpectRead
    Assert-ColdEvidence ($bomRecord.Recorded.EvaluationId -ceq 'original-evaluation' -and
        $bomRecord.Recorded.Outcome -ceq 'Finding' -and $bomRecord.Sha256 -ceq $bomHash -and
        $bomRecord.Sha256 -cne $hash -and (Get-FixtureDigest $bomRecord.GetOriginalBytes()) -ceq $bomHash) (
        'The optional UTF-8 BOM changed the approved bytes or the recorded decision.'
    )
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $bomBytes -ExpectedHash $hash } '*approved bytes*'

    # This fixture profile is independently specified. No live Analyzer or directory factory is used.
    $profileData = @{
        ProfileId = 'fixture-profile-one'
        CheckId = 'fixture-password-expiry'
        DirectoryAuthority = 'fixture.example.invalid'
        SourceId = 'fixture-source-one'
        Server = 'dc.fixture.example.invalid'
        NamingContext = 'DC=fixture,DC=example,DC=invalid'
        ReaderViewId = 'fixture-reader-view'
        ReaderIdentity = 'fixture-operator'
        ScopeId = 'fixture-user-scope'
        SearchBase = 'OU=Fixture,DC=fixture,DC=example,DC=invalid'
    }
    $approval = [ADAnalyzer.Assessment.Profile]::new($profileData)
    [IO.File]::Delete($file)
    $evaluated = $record.Evaluate($approval, '1', $subject, $observed, $true, $true)
    Assert-ColdEvidence ($evaluated.Outcome -ceq 'Finding' -and $evaluated.Coverage -ceq 'Complete' -and
        $evaluated.Execution -ceq 'Reevaluated' -and $evaluated.EvaluationId -ne $record.Recorded.EvaluationId -and
        $evaluated.EvaluationId -and $record.Recorded.EvaluationId -ceq 'original-evaluation' -and
        (Get-FixtureDigest $record.GetOriginalBytes()) -ceq $hash -and -not [IO.File]::Exists($file)) (
        'The explicit offline evaluation lost the saved decision or reopened the selected source.'
    )

    $unavailable = $record.Evaluate($approval, 'unavailable', $subject, $observed, $true, $true)
    Assert-ColdEvidence ($unavailable.Execution -ceq 'UnsupportedImplementation' -and
        $null -eq $unavailable.EvaluationId -and $unavailable.Outcome -ceq 'Unknown') (
        'Unavailable rules must return an explicit limitation without a new evaluation.'
    )

    $unqualified = $record.Evaluate($approval, '1', $subject, $observed, $false, $false)
    $wrongSubject = $record.Evaluate($approval, '1', [guid]::Empty, $observed, $true, $true)
    Assert-ColdEvidence ($unqualified.Outcome -ceq 'Unknown' -and $wrongSubject.Outcome -ceq 'Unknown' -and
        $record.Recorded.Outcome -ceq 'Finding') (
        'A file claim or a different subject produced a qualified decision.'
    )

    $definition.flagSet = $false
    $clearBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $clear = Read-EvidenceFixture -Bytes $clearBytes -ExpectedHash (Get-FixtureDigest $clearBytes) -ExpectRead
    $complete = $clear.Evaluate($approval, '1', $subject, $observed, $true, $true)
    $incomplete = $clear.Evaluate($approval, '1', $subject, $observed, $true, $false)
    Assert-ColdEvidence ($complete.Outcome -ceq 'ScopedNonfinding' -and
        $incomplete.Outcome -ceq 'Unknown' -and $incomplete.Coverage -ceq 'Limited' -and
        $clear.Recorded.Outcome -ceq 'Finding') (
        'Only independent terminal scope can qualify a clear bit, without changing the recorded decision.'
    )

    $definition.flagSet = $null
    $gapBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $gap = Read-EvidenceFixture -Bytes $gapBytes -ExpectedHash (Get-FixtureDigest $gapBytes) -ExpectRead
    $gapEvaluation = $gap.Evaluate($approval, '1', $subject, $observed, $true, $true)
    Assert-ColdEvidence ($gapEvaluation.Outcome -ceq 'Unknown' -and $gapEvaluation.Coverage -ceq 'Limited' -and
        $gapEvaluation.Reason -ceq 'DecisiveAccountFactUnavailable') (
        'Missing decisive evidence generated a qualified result.'
    )

    $definition.ruleVersion = 'future'
    $futureBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $future = Read-EvidenceFixture -Bytes $futureBytes -ExpectedHash (Get-FixtureDigest $futureBytes) -ExpectRead
    Assert-ColdEvidence ($future.Recorded.EvaluationId -ceq 'original-evaluation' -and
        $future.Evaluate($approval, '1', $subject, $observed, $true, $true).Execution -ceq 'UnsupportedImplementation') (
        'An unknown recorded rule version blocked Read or ran an incompatible evaluator.'
    )
    $definition.ruleVersion = '1'
    $definition.enabled = $false
    $definition.flagSet = $true
    $disabledBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $disabledRecord = Read-EvidenceFixture -Bytes $disabledBytes -ExpectedHash (Get-FixtureDigest $disabledBytes) -ExpectRead
    $disabledEvaluation = $disabledRecord.Evaluate($approval, '1', $subject, $observed, $true, $false)
    $definition.enabled = $true
    $definition.flagSet = $null

    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $clearBytes -ExpectedHash $hash } '*approved bytes*'
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $bytes -ExpectedHash $hash -ExpectedVersion 'substituted-version' } '*approved artifact version*'
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $bytes -ExpectedHash $hash -ExpectedPath 'fixture-resolution-canary:required-evidence' } '*exact absolute local path*'
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $bytes -ExpectedHash $hash -StartPosition 1 } '*at position zero*'
    $invalid = $encoding.GetBytes('{"schemaVersion":')
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $invalid -ExpectedHash (Get-FixtureDigest $invalid) } '*invalid or unsupported format*'
    $json = $encoding.GetString($bytes)
    $malformedEnvelope = @(
        ($json.Substring(0, $json.Length - 1) + ',}')
        ($json + '{}')
        ($json + [char]0)
    )
    foreach ($inputText in $malformedEnvelope) {
        $invalidEnvelope = $encoding.GetBytes($inputText)
        Assert-EvidenceRefusal {
            Read-EvidenceFixture -Bytes $invalidEnvelope -ExpectedHash (Get-FixtureDigest $invalidEnvelope)
        } '*invalid or unsupported format*'
        $invalidBomEnvelope = [byte[]]($preamble + $invalidEnvelope)
        Assert-EvidenceRefusal {
            Read-EvidenceFixture -Bytes $invalidBomEnvelope -ExpectedHash (Get-FixtureDigest $invalidBomEnvelope)
        } '*invalid or unsupported format*'
    }
    $duplicate = $encoding.GetBytes('{"schemaVersion":1,' + $encoding.GetString($bytes).Substring(1))
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $duplicate -ExpectedHash (Get-FixtureDigest $duplicate) } '*invalid or unsupported format*'
    $oversize = [byte[]]::new(65537)
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $oversize -ExpectedHash (Get-FixtureDigest $oversize) } '*unsupported byte length*'
    $definition.flagSet = 'false'
    $wrongType = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $wrongType -ExpectedHash (Get-FixtureDigest $wrongType) } '*invalid or unsupported format*'
    $definition.flagSet = $null
    $definition.requiredExternalReference = 'fixture-resolution-canary:required-evidence'
    $external = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    Assert-EvidenceRefusal { Read-EvidenceFixture -Bytes $external -ExpectedHash (Get-FixtureDigest $external) } '*external resolution*'

    $sourceHashBeforeReport = Get-FixtureDigest ([IO.File]::ReadAllBytes($file))
    $recordedReport = [ADAnalyzer.Assessment.Reports]::Generate($record, $record.Recorded)
    $findingReport = [ADAnalyzer.Assessment.Reports]::Generate($record, $evaluated)
    $clearReport = [ADAnalyzer.Assessment.Reports]::Generate($clear, $complete)
    $unknownReport = [ADAnalyzer.Assessment.Reports]::Generate($gap, $gapEvaluation)
    $unsupportedReport = [ADAnalyzer.Assessment.Reports]::Generate($record, $unavailable)
    $disabledReport = [ADAnalyzer.Assessment.Reports]::Generate($disabledRecord, $disabledEvaluation)

    Assert-ColdEvidence ($recordedReport.Execution -ceq 'Recorded' -and $recordedReport.FactStatus -ceq 'Retained' -and
        $recordedReport.Coverage -ceq 'Limited' -and $recordedReport.EvaluationId -ceq 'original-evaluation' -and
        $findingReport.Execution -ceq 'Reevaluated' -and $findingReport.Outcome -ceq 'Finding' -and
        $findingReport.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountEvidenceReport' -and
        $findingReport.EvaluationId -ceq $evaluated.EvaluationId -and
        $findingReport.Coverage -ceq 'Complete' -and $findingReport.PasswordNeverExpires -eq $true -and
        $findingReport.Enabled -eq $true -and $findingReport.FactStatus -ceq 'QualifiedWithinScope' -and
        $findingReport.ScopeId -ceq 'fixture-user-scope' -and $findingReport.ReaderViewId -ceq 'fixture-reader-view' -and
        $findingReport.SearchBase -ceq 'OU=Fixture,DC=fixture,DC=example,DC=invalid' -and
        $findingReport.ObjectGuid -eq $subject -and $findingReport.ObservedAt.EqualsExact($observed)) (
        'The selected recorded and reevaluated reports lost their decision, scope, or decisive observation.'
    )
    Assert-ColdEvidence ($clearReport.Outcome -ceq 'ScopedNonfinding' -and $clearReport.PasswordNeverExpires -eq $false -and
        $unknownReport.Outcome -ceq 'Unknown' -and $unknownReport.Coverage -ceq 'Limited' -and
        $unknownReport.FactStatus -ceq 'Incomplete' -and $null -eq $unknownReport.PasswordNeverExpires -and
        $unknownReport.Uncertainty -and $unknownReport.NextSafeObservation -and
        $unsupportedReport.Execution -ceq 'UnsupportedImplementation' -and $null -eq $unsupportedReport.EvaluationId) (
        'The report lost the difference between qualified absence, missing facts, and an unavailable rule.'
    )
    Assert-ColdEvidence ($disabledReport.Outcome -ceq 'NotApplicable' -and
        $disabledReport.Coverage -ceq 'Limited' -and $disabledReport.Reason -ceq 'AccountDisabled' -and
        $disabledReport.Enabled -eq $false -and
        $disabledReport.Uncertainty -ceq 'This decision applies to the observed account. Broader coverage is unverified.') (
        'The report mislabeled a limited disabled-account decision as a finding.'
    )
    Assert-EvidenceRefusal {
        [ADAnalyzer.Assessment.Reports]::Generate($record, $complete)
    } '*bound to the admitted account evidence*'
    $displayed = ConvertTo-Json -InputObject $findingReport -Compress
    Assert-ColdEvidence ($displayed -notmatch 'fixture-resolution-canary|fixture-operator|originalBytes|credential' -and
        (Get-FixtureDigest ([IO.File]::ReadAllBytes($file))) -ceq $sourceHashBeforeReport -and
        $record.Recorded.EvaluationId -ceq 'original-evaluation' -and
        (Get-FixtureDigest $record.GetOriginalBytes()) -ceq $hash) (
        'Generating a report leaked non-report data or changed a selected result or fixture file.'
    )

    Assert-ColdEvidence ($script:ForbiddenColdAttempts.Count -eq 0 -and @(
            [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }
        ).Count -eq 0) 'The packaged cold route attempted a guarded effect or loaded the native AD provider.'
    Write-Host 'PASS unpacked fixture-backed account evidence admission and explicit offline evaluation via Class'
    Write-Host 'PASS unpacked fixture-backed account evidence reporting without acquisition via Class'
}
finally {
    foreach ($guard in $guards) {
        Remove-Item -LiteralPath ('Alias:' + $guard) -ErrorAction SilentlyContinue
    }
    [IO.Directory]::Delete($temporary, $true)
}
