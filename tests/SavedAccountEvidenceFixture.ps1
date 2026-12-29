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
    'New-ADAnalyzer',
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
    $openCommand = Get-Command -Name Open-ADAnalyzerAccountEvidence -ErrorAction Stop
    $expectedSource = Join-Path $root 'bin/AssessmentHost.ps1'
    Assert-ColdEvidence ($command.CommandType -eq 'Function' -and $openCommand.CommandType -eq 'Function' -and
        $command.ScriptBlock.File -ceq $expectedSource -and $openCommand.ScriptBlock.File -ceq $expectedSource -and
        -not ('ADAnalyzer.Assessment.SavedAccountEvidence' -as [type])) (
        'The cold entry points are not a first use of the packaged Class loader.'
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

    # This fixture approval is independent of the document read and its recorded decision.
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

    function Open-EvidenceFixture {
        param(
            [byte[]]$Bytes,
            [string]$ExpectedHash,
            [string]$ExpectedPath = $file,
            [string]$ExpectedVersion = 'version-one',
            [guid]$ApprovedSubject = $subject,
            [datetimeoffset]$ApprovedTime = $observed,
            [string]$ApprovedRuleVersion = '1',
            [bool]$HasApprovedView = $true,
            [bool]$HasTerminalCoverage = $true,
            [switch]$RecordedOnly,
            [switch]$Direct
        )

        [IO.File]::WriteAllBytes($file, $Bytes)
        $stream = [IO.File]::OpenRead($file)
        try {
            $selection = @{
                InputStream              = $stream
                SourcePath               = $ExpectedPath
                Sha256                   = $ExpectedHash
                ArtifactId               = 'selected-opaque-artifact'
                ArtifactVersion          = $ExpectedVersion
            }
            $result = if ($RecordedOnly -and $Direct) {
                [ADAnalyzer.Assessment.Documents]::Open(
                    $stream, $ExpectedPath, $ExpectedHash, $selection.ArtifactId, $ExpectedVersion
                )
            }
            elseif ($RecordedOnly) {
                & $openCommand @selection
            }
            elseif ($Direct) {
                $typedApproval = [ADAnalyzer.Assessment.Profile]::new($profileData)
                [ADAnalyzer.Assessment.Documents]::Open(
                    $stream, $ExpectedPath, $ExpectedHash, $selection.ArtifactId, $ExpectedVersion,
                    $typedApproval, $ApprovedRuleVersion, $ApprovedSubject, $ApprovedTime,
                    $HasApprovedView, $HasTerminalCoverage
                )
            }
            else {
                $selection.ApprovedProfile = $profileData
                $selection.ApprovedRuleVersion = $ApprovedRuleVersion
                $selection.ApprovedSubject = $ApprovedSubject
                $selection.ApprovedObservation = $ApprovedTime
                $selection.ApprovedReaderView = $HasApprovedView
                $selection.ApprovedTerminalCoverage = $HasTerminalCoverage
                & $openCommand @selection
            }
            Assert-ColdEvidence ($stream.Position -eq $Bytes.Length) 'Open did not consume exactly the selected handle.'
            return $result
        }
        finally {
            Assert-ColdEvidence $stream.CanRead 'Open closed the caller-owned handle.'
            $stream.Dispose()
        }
    }

    # First use composes the cold workflow for legacy bytes without readerIdentity.
    $definition.flagSet = $false
    $openBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $openHash = Get-FixtureDigest $openBytes
    $definition.flagSet = $true
    $opened = Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash
    Assert-ColdEvidence ($opened.GetType().FullName -ceq 'ADAnalyzer.Assessment.OpenedAccountEvidence' -and
        $opened.Evidence.Recorded.EvaluationId -ceq 'original-evaluation' -and
        $opened.Evidence.Recorded.Outcome -ceq 'Finding' -and
        $opened.Evaluation.Execution -ceq 'Reevaluated' -and $opened.Evaluation.EvaluationId -and
        $opened.Evaluation.EvaluationId -cne $opened.Evidence.Recorded.EvaluationId -and
        $opened.Evaluation.EvidenceSha256 -ceq $openHash -and
        $opened.Evaluation.Outcome -ceq 'ScopedNonfinding' -and $opened.Evaluation.Coverage -ceq 'Complete') (
        'The composed Class route did not keep the recorded and separately reevaluated decisions bound to the same bytes.'
    )
    $openCopy = $opened.Evidence.GetOriginalBytes()
    $openCopy[0] = 0
    Assert-ColdEvidence ((Get-FixtureDigest $opened.Evidence.GetOriginalBytes()) -ceq $openHash -and
        (Get-FixtureDigest ([IO.File]::ReadAllBytes($file))) -ceq $openHash) (
        'Open altered the admitted or source bytes.'
    )
    [IO.File]::Delete($file)
    $openReport = [ADAnalyzer.Assessment.Reports]::Generate($opened.Evidence, $opened.Evaluation)
    Assert-ColdEvidence ($openReport.EvaluationId -ceq $opened.Evaluation.EvaluationId -and
        $openReport.Outcome -ceq 'ScopedNonfinding' -and $openReport.ObservedAt.EqualsExact($observed) -and
        -not [IO.File]::Exists($file)) 'The opened evaluation was unusable after the handle and file were released.'

    $composedReport = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
    $secondReport = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
    Assert-ColdEvidence (
        $composedReport.EvaluationId -ceq $openReport.EvaluationId -and
        $secondReport.EvaluationId -ceq $openReport.EvaluationId -and
        $composedReport.Execution -ceq 'Reevaluated' -and
        $composedReport.EvidenceSha256 -ceq $openHash -and
        $composedReport.Outcome -ceq 'ScopedNonfinding' -and
        -not [IO.File]::Exists($file)
    ) 'The Open-to-Report handoff did not preserve the issued reevaluation after source removal.'

    foreach ($directRoute in $false, $true) {
        $admitted = Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -RecordedOnly -Direct:$directRoute
        Assert-ColdEvidence (
            $admitted.GetType().FullName -ceq 'ADAnalyzer.Assessment.OpenedAccountEvidence' -and
            $null -eq $admitted.Evaluation -and $admitted.Evidence.Recorded.Execution -ceq 'Recorded' -and
            (Get-FixtureDigest $admitted.Evidence.GetOriginalBytes()) -ceq $openHash -and
            (Get-FixtureDigest ([IO.File]::ReadAllBytes($file))) -ceq $openHash
        ) 'Recorded-only Open did not preserve exact bytes and the original decision.'
        [IO.File]::Delete($file)
        $preview = [ADAnalyzer.Assessment.Reports]::ForOpened($admitted)
        Assert-ColdEvidence (
            $preview.Execution -ceq 'Recorded' -and $preview.EvaluationId -ceq 'original-evaluation' -and
            $preview.Outcome -ceq 'Finding' -and $preview.Coverage -ceq 'Limited' -and
            $preview.EvidenceSha256 -ceq $openHash -and $preview.ObservedAt.EqualsExact($observed) -and
            -not [IO.File]::Exists($file)
        ) 'Recorded-only reporting changed the issued finding or reopened the selected file.'
    }

    $directOpened = Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -Direct
    $directReport = [ADAnalyzer.Assessment.Reports]::ForOpened($directOpened)
    Assert-ColdEvidence (
        $directReport.Execution -ceq 'Reevaluated' -and $directReport.Outcome -ceq 'ScopedNonfinding' -and
        $directReport.EvaluationId -ceq $directOpened.Evaluation.EvaluationId -and
        $directOpened.Evidence.Recorded.EvaluationId -ceq 'original-evaluation'
    ) 'The direct typed owner did not preserve distinct recorded and reevaluated outcomes.'

    $refusedStream = [IO.File]::OpenRead($file)
    try {
        $recordedSelection = @{
            InputStream     = $refusedStream
            SourcePath      = $file
            Sha256          = $openHash
            ArtifactId      = 'selected-opaque-artifact'
            ArtifactVersion = 'version-one'
        }
        # Bypass the fixture helper's Boolean parameters so the real binder sees each untrusted value.
        $typed = [ADAnalyzer.Assessment.Profile]::new($profileData)
        $reevaluation = @{
            ApprovedProfile = $profileData; ApprovedRuleVersion = '1'
            ApprovedSubject = $subject; ApprovedObservation = $observed
        }
        foreach ($bad in 'false', 'true', 0, 1, -1, $null, ([psobject]::AsPSObject('false'))) {
            foreach ($slot in 'reader', 'terminal', 'both') {
                $reader = $terminal = $true
                if ($slot -ne 'terminal') { $reader = $bad }
                if ($slot -ne 'reader') { $terminal = $bad }
                foreach ($route in 'Evaluate', 'DirectOpen', 'CommandOpen') {
                    $refused = $false
                    try {
                        $null = switch ($route) {
                            'Evaluate' { $directOpened.Evidence.Evaluate($typed, '1', $subject, $observed, $reader, $terminal) }
                            'DirectOpen' {
                                [ADAnalyzer.Assessment.Documents]::Open(
                                    $refusedStream, $file, $openHash, 'selected-opaque-artifact', 'version-one',
                                    $typed, '1', $subject, $observed, $reader, $terminal)
                            }
                            'CommandOpen' {
                                & $openCommand @recordedSelection @reevaluation -ApprovedReaderView $reader -ApprovedTerminalCoverage $terminal
                            }
                        }
                    }
                    catch {
                        $cause = $_.Exception.GetBaseException()
                        $bound = $route -eq 'CommandOpen' -and $_.FullyQualifiedErrorId -like 'ParameterArgument*,Open-ADAnalyzerAccountEvidence'
                        if (-not $bound -and ($cause -isnot [ArgumentException] -or
                            $cause.Message -cne 'Supply Boolean reader and coverage approvals.')) { throw }
                        $refused = $true
                    }
                    Assert-ColdEvidence ($refused -and $refusedStream.CanRead -and $refusedStream.Position -eq 0) (
                        "$route accepted a non-Boolean $slot approval or touched the borrowed handle."
                    )
                }
            }
        }
        $bindingId = $null
        try {
            $null = & $openCommand @recordedSelection -ApprovedSubject $subject
        }
        catch {
            $bindingId = $_.FullyQualifiedErrorId
        }
        Assert-ColdEvidence ($bindingId -like 'MissingMandatoryParameter*' -and $refusedStream.Position -eq 0) (
            'Partial explicit approval did not fail binding before touching the selected bytes.'
        )
        $wrongPath = Join-Path $temporary 'different-selected-file.json'
        $recordedSelection.SourcePath = $wrongPath
        Assert-EvidenceRefusal {
            & $openCommand @recordedSelection
        } '*exact absolute local path*'
        Assert-EvidenceRefusal {
            [ADAnalyzer.Assessment.Documents]::Open(
                $refusedStream, $wrongPath, $openHash, 'selected-opaque-artifact', 'version-one'
            )
        } '*exact absolute local path*'
        Assert-ColdEvidence ($refusedStream.CanRead -and $refusedStream.Position -eq 0) (
            'Refused recorded selection consumed or disposed the borrowed handle.'
        )
    }
    finally {
        $refusedStream.Dispose()
    }

    $pipelineYes = [psobject]::AsPSObject($true) | Write-Output
    $pipelineNo = [psobject]::AsPSObject($false) | Write-Output
    $recordedSelection.SourcePath = $file
    $recordedSelection.InputStream = [IO.File]::OpenRead($file)
    try {
        $pipelineOpen = & $openCommand @recordedSelection @reevaluation -ApprovedReaderView $pipelineYes -ApprovedTerminalCoverage $pipelineNo
        $pipelineDecision = $pipelineOpen.Evidence.Evaluate($typed, '1', $subject, $observed, $pipelineNo, $pipelineYes)
        Assert-ColdEvidence ($pipelineOpen.Evaluation.Reason -ceq 'PageIncomplete' -and
            $pipelineDecision.Reason -ceq 'IndependentDecisionProvenanceUnavailable' -and
            $recordedSelection.InputStream.CanRead) 'Pipelined Boolean approvals changed the decision or stream ownership.'
    }
    finally {
        $recordedSelection.InputStream.Dispose()
    }

    $wrongContext = @(
        (Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -ApprovedTime ($observed.AddSeconds(1)))
        (Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -ApprovedSubject ([guid]::Empty))
    )
    foreach ($mismatch in $wrongContext) {
        $refusedReport = [ADAnalyzer.Assessment.Reports]::ForOpened($mismatch)
        Assert-ColdEvidence ($mismatch.Evidence.Recorded.Outcome -ceq 'Finding' -and
            $mismatch.Evaluation.Outcome -ceq 'Unknown' -and $mismatch.Evaluation.Coverage -ceq 'Limited' -and
            $mismatch.Evaluation.Reason -ceq 'IndependentDecisionProvenanceUnavailable' -and
            $refusedReport.Outcome -ceq 'Unknown' -and $refusedReport.Coverage -ceq 'Limited' -and
            $refusedReport.Reason -ceq 'IndependentDecisionProvenanceUnavailable' -and
            $refusedReport.EvaluationId -ceq $mismatch.Evaluation.EvaluationId) (
            'Open used document fields to fill mismatched independent decision approval.'
        )
    }
    $unverifiedReader = Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -HasApprovedView $false
    $incompleteScope = Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -HasTerminalCoverage $false
    Assert-ColdEvidence ($unverifiedReader.Evaluation.Outcome -ceq 'Unknown' -and
        $unverifiedReader.Evaluation.Reason -ceq 'IndependentDecisionProvenanceUnavailable' -and
        $incompleteScope.Evaluation.Outcome -ceq 'Unknown' -and
        $incompleteScope.Evaluation.Reason -ceq 'PageIncomplete') (
        'Open interchanged or ignored the independently supplied reader view and terminal coverage approvals.'
    )
    $openUnavailable = Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -ApprovedRuleVersion 'unavailable'
    Assert-ColdEvidence ($openUnavailable.Evidence.Recorded.EvaluationId -ceq 'original-evaluation' -and
        $openUnavailable.Evaluation.Execution -ceq 'UnsupportedImplementation' -and
        $openUnavailable.Evaluation.Outcome -ceq 'Unknown' -and $null -eq $openUnavailable.Evaluation.EvaluationId) (
        'Open ran an incompatible evaluator or lost the recorded decision.'
    )
    $definition.flagSet = $null
    $openGapBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    $openGap = Open-EvidenceFixture -Bytes $openGapBytes -ExpectedHash (Get-FixtureDigest $openGapBytes)
    Assert-ColdEvidence ($openGap.Evaluation.Outcome -ceq 'Unknown' -and $openGap.Evaluation.Coverage -ceq 'Limited' -and
        $openGap.Evaluation.Reason -ceq 'DecisiveAccountFactUnavailable') 'Open qualified unavailable decisive facts.'
    $definition.flagSet = $true

    $unsupportedOpenReport = [ADAnalyzer.Assessment.Reports]::ForOpened($openUnavailable)
    $gapOpenReport = [ADAnalyzer.Assessment.Reports]::ForOpened($openGap)
    Assert-ColdEvidence (
        $unsupportedOpenReport.Execution -ceq 'UnsupportedImplementation' -and
        $unsupportedOpenReport.Outcome -ceq 'Unknown' -and $null -eq $unsupportedOpenReport.EvaluationId -and
        $gapOpenReport.Outcome -ceq 'Unknown' -and
        $gapOpenReport.Reason -ceq 'DecisiveAccountFactUnavailable' -and
        $gapOpenReport.EvaluationId -ceq $openGap.Evaluation.EvaluationId
    ) 'Open-to-Report used the recorded finding in place of an issued unsupported or incomplete result.'

    Assert-EvidenceRefusal { Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $hash } '*approved bytes*'
    Assert-EvidenceRefusal {
        Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -ExpectedVersion 'substituted-version'
    } '*approved artifact version*'
    Assert-EvidenceRefusal {
        Open-EvidenceFixture -Bytes $openBytes -ExpectedHash $openHash -ExpectedPath 'fixture-resolution-canary:required-evidence'
    } '*exact absolute local path*'
    $definition.readerIdentity = $null
    $malformedReader = $encoding.GetBytes((ConvertTo-Json -InputObject $definition -Compress))
    Assert-EvidenceRefusal {
        Open-EvidenceFixture -Bytes $malformedReader -ExpectedHash (Get-FixtureDigest $malformedReader)
    } '*invalid or unsupported format*'
    $definition.Remove('readerIdentity')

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

    $recordedUnknown = $encoding.GetString($bytes) | ConvertFrom-Json
    $recordedUnknown.observedAt = $observed.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $recordedUnknown.recordedOutcome = 'Unknown'
    $recordedUnknown.recordedCoverage = 'Limited'
    $foreignReason = 'fixture-recorded-reason-must-not-be-displayed'
    foreach ($case in @(
            @('future-fixture-rule-version', $foreignReason,
                'A compatible local rule version is unavailable for this saved decision.',
                'Select a compatible trusted local rule before considering explicit reevaluation.'),
            @('1', $foreignReason, 'This is the decision preserved in the saved account evidence.',
                'Explicitly reevaluate only with qualified retained facts and a trusted local rule.'),
            @('1', 'PageIncomplete', 'This is the decision preserved in the saved account evidence.',
                'Explicitly reevaluate only with qualified retained facts and a trusted local rule.')
        )) {
        $recordedUnknown.ruleVersion, $recordedUnknown.recordedReason, $expectedUncertainty, $expectedNext = $case
        $recordedBytes = $encoding.GetBytes((ConvertTo-Json -InputObject $recordedUnknown -Compress))
        $recordedDigest = Get-FixtureDigest $recordedBytes
        foreach ($directRoute in $false, $true) {
            $admitted = Open-EvidenceFixture -Bytes $recordedBytes -ExpectedHash $recordedDigest -RecordedOnly -Direct:$directRoute
            [IO.File]::Delete($file)
            $preview = [ADAnalyzer.Assessment.Reports]::ForOpened($admitted)
            Assert-ColdEvidence ($null -eq $admitted.Evaluation -and $preview.Execution -ceq 'Recorded' -and
                $preview.EvaluationId -ceq 'original-evaluation' -and $preview.Reason -ceq 'RecordedDecision' -and
                $preview.Outcome -ceq 'Unknown' -and $preview.Coverage -ceq 'Limited' -and
                $preview.Uncertainty -ceq $expectedUncertainty -and $preview.NextSafeObservation -ceq $expectedNext -and
                (ConvertTo-Json -InputObject $preview -Compress) -cnotlike "*$foreignReason*" -and
                (Get-FixtureDigest $admitted.Evidence.GetOriginalBytes()) -ceq $recordedDigest -and
                -not [IO.File]::Exists($file)) (
                'The cold explanation changed the recorded decision, disclosed unsupported text, or reopened the source.'
            )
        }
    }
    $recordedUnknown.schemaVersion = 2
    $unsupportedSchema = $encoding.GetBytes((ConvertTo-Json -InputObject $recordedUnknown -Compress))
    Assert-EvidenceRefusal {
        Open-EvidenceFixture -Bytes $unsupportedSchema -ExpectedHash (Get-FixtureDigest $unsupportedSchema) -RecordedOnly
    } '*invalid or unsupported format*'

    Assert-ColdEvidence ($script:ForbiddenColdAttempts.Count -eq 0 -and @(
            [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -ceq 'Microsoft.ActiveDirectory.Management'
            }
        ).Count -eq 0) 'The packaged cold route attempted a guarded effect or loaded the native AD provider.'
    Write-Host 'PASS unpacked fixture-backed account evidence admission and explicit offline evaluation via Class'
    Write-Host 'PASS unpacked fixture-backed account evidence reporting without acquisition via Class'
    Write-Host 'PASS unpacked fixture-backed account evidence Open and offline evaluation via Class'
    Write-Host 'PASS unpacked fixture-backed account evidence Open-to-Report handoff via Class'
}
finally {
    foreach ($guard in $guards) {
        Remove-Item -LiteralPath ('Alias:' + $guard) -ErrorAction SilentlyContinue
    }
    [IO.Directory]::Delete($temporary, $true)
}
