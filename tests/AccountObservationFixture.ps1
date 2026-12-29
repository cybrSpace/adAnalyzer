function Invoke-CollectedAccountEvidenceFixture {
    param([hashtable]$Fixture)

    $configuration = New-AccountFixtureProfile
    $assessment = (New-ADAnalyzer -DirectoryProfile $configuration).Assessment
    Invoke-AssessmentFixtureCalibration
    $plan = $assessment.Plan()
    $observedAt = [datetimeoffset]'2020-03-04T09:15:00Z'
    $Fixture.ObservedAt = $observedAt
    $Fixture.Response = 'Clear'
    $retained = $assessment.Collect($plan, $Fixture.Credential)
    Assert-AccountFixture (
        $retained -is [ADAnalyzer.Assessment.DirectoryEvidence] -and
        $retained.ObservedAt -eq $observedAt -and $retained.ReaderViewVerified -and $retained.TerminalPage -and
        (($retained.PSObject.Properties.Name | Sort-Object) -join '|') -ceq 'ObservedAt|ReaderViewVerified|TerminalPage'
    ) 'Collect changed the observation time, coverage, or public evidence shape.'
    Assert-AccountFixture (
        $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0
    ) 'Collect did not make the two independently approved requests.'

    $Fixture.Response = 'Set'
    $Fixture.ObservedAt = $observedAt.AddDays(1)
    foreach ($operation in @($assessment, (New-ADAnalyzer -DirectoryProfile $configuration).Assessment)) {
        $selectedPlan = $operation.Plan()
        $evaluated = $operation.Evaluate($selectedPlan, $retained)
        Assert-AccountFixture (
            $evaluated.Status -ceq 'Complete' -and
            $evaluated.ObservedAt -eq $observedAt -and
            $evaluated.Results.Count -eq 1 -and
            $evaluated.Results[0].ObjectGuid -eq $Fixture.UserId -and
            $evaluated.Results[0].Outcome -ceq 'ScopedNonfinding' -and
            $evaluated.Results[0].Reason -ceq 'PasswordNeverExpiresClear' -and
            [object]::ReferenceEquals($evaluated.Plan, $selectedPlan)
        ) 'Repeat or detached evaluation changed the original observation or used a new provider reply.'
    }

    $alternate = $configuration.Clone()
    $alternate.ReaderIdentity = 'other-reader@fixture.invalid'
    $other = (New-ADAnalyzer -DirectoryProfile $alternate).Assessment
    $alternateCheck = $configuration.Clone()
    $alternateCheck.CheckId = 'other-configured-check'
    $otherCheck = (New-ADAnalyzer -DirectoryProfile $alternateCheck).Assessment
    $checks = @(
        @{ Operation = $other; Plan = $other.Plan(); Evidence = $retained; Parameter = 'evidence' }
        @{ Operation = $otherCheck; Plan = $otherCheck.Plan(); Evidence = $retained; Parameter = 'evidence' }
        @{ Operation = $other; Plan = $plan; Evidence = $retained; Parameter = 'plan' }
        @{ Operation = $assessment; Plan = $plan; Evidence = $null; Parameter = 'evidence' }
    )
    foreach ($check in $checks) {
        $failure = $null
        try {
            $null = $check.Operation.Evaluate($check.Plan, $check.Evidence)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture (
            $failure -is [ArgumentException] -and $failure.ParamName -ceq $check.Parameter
        ) "Evaluate accepted an ineligible $($check.Parameter) argument."
    }
    Assert-AccountFixture (
        $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0
    ) 'Evidence evaluation attempted acquisition.'

    $clear = [ADAnalyzer.Assessment.UserRecord]::new(
        $Fixture.UserId, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 512
    )
    $unavailable = [ordered]@{
        DifferentDirectory = @('DirectoryIdentityMismatch', 1)
        Denied = @('DirectoryReadDenied', 2)
        Unavailable = @('UserAccountControlMissing', 2)
        Empty = @('NoSubjectsObserved', 2)
        Partial = @('PageIncomplete', 2)
        Oversized = @('PageLimitExceeded', 2)
    }
    foreach ($kind in $unavailable.Keys) {
        Reset-AssessmentFixtureObserver
        $Fixture.Response = $kind
        if ($kind -in 'Partial', 'Oversized') {
            $rows = if ($kind -ceq 'Partial') { @($clear) } else { @($clear, $clear, $clear, $clear, $clear) }
            $Fixture.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
                [ADAnalyzer.Assessment.UserRecord[]]$rows, $true, ($kind -ceq 'Oversized'), $true, $observedAt
            )
            $Fixture.Response = 'SelectedFixture'
        }
        $incomplete = $assessment.Collect($plan, $Fixture.Credential)
        $expectedCalls = $unavailable[$kind][1]
        Assert-AccountFixture ($Fixture.Trace.Count -eq $expectedCalls) "Collect changed the request scope for $kind."
        $result = $assessment.Evaluate($plan, $incomplete)
        Assert-AccountFixture (
            $result.Status -ceq 'Limited' -and $result.Results.Count -eq 1 -and
            $result.Results[0].Outcome -ceq 'Unknown' -and $result.Results[0].Reason -ceq $unavailable[$kind][0] -and
            $Fixture.Trace.Count -eq $expectedCalls -and $Fixture.AmbientAttempts.Count -eq 0
        ) "Evaluate misrepresented the incomplete $kind observation or performed another read."
        if ($kind -ceq 'Oversized') {
            Assert-AccountFixture (-not $incomplete.ReaderViewVerified -and -not $incomplete.TerminalPage) (
                'An oversized reply advertised verified page coverage.'
            )
        }
    }

    $reader = [Func[object, string]] { param([pscredential]$Credential) $Credential.UserName }
    $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
        param($Request, $Credential)
        Read-AssessmentFixtureResponse 'ReadBoundDirectoryIdentity' $Request $Credential $script:AssessmentFixtureState
    }
    $observeUsers = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
        param($Request, $Credential)
        Read-AssessmentFixtureResponse 'ReadScopedUserPage' $Request $Credential $script:AssessmentFixtureState
    }
    $direct = [ADAnalyzer.Assessment.Analyzer]::new(
        [ADAnalyzer.Assessment.Profile]::new($configuration), $reader, $identity, $observeUsers
    ).Assessment
    $directPlan = $direct.Plan()
    Reset-AssessmentFixtureObserver
    $originalRows = [ADAnalyzer.Assessment.UserRecord[]]@($clear)
    $Fixture.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new($originalRows, $true, $true, $true, $observedAt)
    $Fixture.Response = 'SelectedFixture'
    $owned = $direct.Collect($directPlan, $Fixture.Credential)
    $originalRows[0] = $null
    $Fixture.SelectedPage = $null
    $directResult = $direct.Evaluate($directPlan, $owned)
    Assert-AccountFixture (
        $directResult.Results[0].Reason -ceq 'PasswordNeverExpiresClear' -and
        $directResult.ObservedAt -eq $observedAt -and $Fixture.Trace.Count -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0
    ) 'The direct C# API aliased mutable provider inputs or reentered acquisition.'

    'PASS unpacked package bounded account evidence collection and reuse'
}

function Assert-OriginalPreparationRefused {
    param($Scan, $Artifact, [string]$Parameter)

    $caught = $null
    try {
        $null = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($Scan, $Artifact)
    }
    catch {
        $caught = $_.Exception.GetBaseException()
    }
    Assert-AccountFixture ($caught -is [ArgumentException] -and $caught.ParamName -ceq $Parameter) (
        "Origin preparation did not refuse $Parameter."
    )
}

function Invoke-OriginalAccountEvidenceFixture {
    param($CommandScope, [hashtable]$Fixture, $OriginalIdentity, $OriginalUserPage, [string[]]$ForbiddenNames)

    $configuration = New-AccountFixtureProfile
    $operations = (New-ADAnalyzer -DirectoryProfile $configuration).Assessment
    Invoke-AssessmentFixtureCalibration
    $plan = $operations.PlanForOriginal($Fixture.UserId)
    $planRequest = $plan.UserRequest
    Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and
        $planRequest.PopulationFilter -ceq '(&(objectClass=user)(objectCategory=person))') (
        'Original planning changed population scope or attempted an acquisition.'
    )

    $Fixture.OtherSubject = [guid]'22222222-2222-4222-8222-222222222222'
    $Fixture.OriginId = [guid]'33333333-3333-4333-8333-333333333333'
    $Fixture.ReadRecheck = {
        param($Request, $State)

        $observedAt = if ($State.FixedTime) { $State.FixedTime } else { [datetimeoffset]::UtcNow }
        if ($State.OriginCase -ceq 'OutsideWindow') {
            $observedAt = $observedAt.AddSeconds(-1)
        }
        $control = if ($State.OriginCase -cne 'SubjectUnknown') { 66048 }
        $selected = [ADAnalyzer.Assessment.UserRecord]::new(
            $State.UserId, $State.UserDn, $State.ObjectClasses, 'person', $control
        )
        $sibling = [ADAnalyzer.Assessment.UserRecord]::new(
            $State.OtherSubject, ('CN=Sibling,' + $State.SearchBase), $State.ObjectClasses, 'person', $null
        )
        if ($State.OriginCase -ceq 'Duplicate') {
            $sibling = $selected
        }
        $receiptSubject = if ($State.OriginCase -ceq 'WrongSubject') { $State.OtherSubject } else { $State.UserId }
        $receiptView = if ($State.OriginCase -ceq 'WrongView') { 'other-reader-view' } else { 'reader-fixture-a' }
        $window = [ADAnalyzer.Assessment.ObservationWindow]::new($observedAt, $observedAt)
        $receipt = if ($State.OriginCase -ceq 'Replay') {
            $State.FirstReceipt
        }
        elseif ($State.OriginCase -cne 'MissingReceipt') {
            [ADAnalyzer.Assessment.DecisiveAccountObservation]::new(
                $Request, $State.OriginId, $receiptView, $window, $receiptSubject
            )
        }
        if ($State.OriginCase -ceq 'Valid') {
            $State.FirstReceipt = $receipt
        }
        $terminal = $State.OriginCase -cne 'PageIncomplete'
        $visible = $State.OriginCase -cne 'UnverifiedReader'
        [ADAnalyzer.Assessment.UserPage]::new(
            [ADAnalyzer.Assessment.UserRecord[]]@($selected, $sibling), $true, $terminal, $visible, $observedAt, $null, $receipt
        )
    }

    $Fixture.Response = 'RecheckObservation'
    $Fixture.OriginCase = 'Valid'
    $scan = $operations.Scan($plan, $Fixture.Credential)
    $firstRequest = $Fixture.Trace[1].Request
    $artifact = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $Fixture.UserId, 'synthetic-original', 'v1')
    $issued = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($scan, $artifact)
    $recordBytes = $issued.GetBytes()
    $origin = [Text.Encoding]::UTF8.GetString($recordBytes) | ConvertFrom-Json
    $prepared = [Text.Encoding]::UTF8.GetString($artifact.GetBytes()) | ConvertFrom-Json
    Assert-AccountFixture (
        [object]::ReferenceEquals($scan.Plan, $plan) -and [object]::ReferenceEquals($plan.UserRequest, $planRequest) -and
        -not [object]::ReferenceEquals($firstRequest, $planRequest) -and
        $scan.Status -ceq 'Limited' -and $scan.Results[0].Outcome -ceq 'Finding' -and
        $scan.Results[1].Outcome -ceq 'Unknown' -and $Fixture.Trace.Count -eq 2 -and
        $origin.originSchemaVersion -eq 1 -and $origin.ruleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
        $origin.ruleVersion -ceq '1' -and $origin.subjectGuid -ceq $Fixture.UserId.ToString('D') -and
        $origin.observationId -ceq $Fixture.OriginId.ToString('D') -and
        [guid]$origin.findingId -ne [guid]::Empty -and $origin.evaluationId -ceq $prepared.recordedEvaluationId -and
        $origin.artifactId -ceq $artifact.ArtifactId -and $origin.artifactVersion -ceq $artifact.ArtifactVersion -and
        $origin.artifactSha256 -ceq $artifact.Sha256 -and $origin.selectedCoverageVerified -and
        $origin.directoryAuthority -ceq 'directory-fixture-a' -and $origin.sourceId -ceq 'source-fixture-a' -and
        $origin.scopeId -ceq 'scope-fixture-users' -and $origin.readerViewId -ceq 'reader-fixture-a' -and
        [datetimeoffset]$origin.observationEarliest -eq $scan.ObservedAt -and
        [datetimeoffset]$origin.observationLatest -eq $scan.ObservedAt -and
        $prepared.recordedCoverage -ceq 'Limited'
    ) 'The packaged capture did not issue the selected finding without upgrading aggregate coverage.'

    $recordBytes[0] = 0
    $wire = [Text.Encoding]::UTF8.GetString($issued.GetBytes())
    Assert-AccountFixture ($wire.StartsWith('{') -and
        -not $wire.Contains($Fixture.Credential.UserName) -and -not $wire.Contains($Fixture.UserDn) -and
        -not $wire.Contains($Fixture.SearchBase) -and
        ($null -eq $prepared.PSObject.Properties['recordedFindingId']) -and
        ($null -eq $prepared.PSObject.Properties['collectionObservationId'])) (
        'The origin exposed unapproved identity or altered the ordinary prepared payload.'
    )
    Assert-OriginalPreparationRefused $scan (
        [ADAnalyzer.Assessment.Documents]::Prepare($scan, $Fixture.OtherSubject, 'synthetic-original', 'v1')
    ) 'artifact'

    foreach ($kind in 'Replay', 'WrongSubject', 'WrongView', 'OutsideWindow', 'MissingReceipt',
        'Duplicate', 'SubjectUnknown', 'PageIncomplete', 'UnverifiedReader') {
        Reset-AssessmentFixtureObserver
        $Fixture.OriginCase = $kind
        $attempt = $operations.Scan($plan, $Fixture.Credential)
        Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and
            [object]::ReferenceEquals($attempt.Plan, $plan) -and
            -not [object]::ReferenceEquals($Fixture.Trace[1].Request, $firstRequest)) (
            "Original attempt $kind changed scope or reused an earlier dispatch."
        )
        if ($kind -ceq 'Replay') {
            Assert-AccountFixture ($attempt.Results[0].Outcome -ceq 'Finding') (
                'Rejecting a replayed origin receipt changed ordinary evaluation.'
            )
            $replayed = [ADAnalyzer.Assessment.Documents]::Prepare($attempt, $Fixture.UserId, 'synthetic-original', 'v1')
            Assert-OriginalPreparationRefused $scan $replayed 'artifact'
        }
        Assert-OriginalPreparationRefused $attempt $artifact 'scan'
    }

    # The injected clock is fixed so a prior receipt can pass the interval test and still fail dispatch binding.
    $Fixture.FixedTime = [datetimeoffset]'2030-06-01T12:00:00Z'
    $reader = [Func[object, string]] { param([pscredential]$Credential) $Credential.UserName }
    $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
        param($Request, $Credential)
        Read-AssessmentFixtureResponse 'ReadBoundDirectoryIdentity' $Request $Credential $script:AssessmentFixtureState
    }
    $users = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
        param($Request, $Credential)
        Read-AssessmentFixtureResponse 'ReadScopedUserPage' $Request $Credential $script:AssessmentFixtureState
    }
    $clock = [Func[datetimeoffset]] { $script:AssessmentFixtureState.FixedTime }
    $direct = [ADAnalyzer.Assessment.Analyzer]::new(
        [ADAnalyzer.Assessment.Profile]::new($configuration), $reader, $identity, $users, $clock
    ).Assessment
    $directPlan = $direct.PlanForOriginal($Fixture.UserId)
    Reset-AssessmentFixtureObserver
    $Fixture.OriginCase = 'Valid'
    $evidence = $direct.Collect($directPlan, $Fixture.Credential)
    $equivalent = $direct.PlanForOriginal($Fixture.UserId)
    $evaluated = $direct.Evaluate($equivalent, $evidence)
    $evaluatedArtifact = [ADAnalyzer.Assessment.Documents]::Prepare($evaluated, $Fixture.UserId, 'evaluated', 'v1')
    $evaluatedOrigin = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($evaluated, $evaluatedArtifact)
    Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and [object]::ReferenceEquals($evaluated.Plan, $equivalent) -and
        $evaluated.ObservedAt -eq $Fixture.FixedTime -and $evaluatedOrigin.Sha256.Length -eq 64) (
        'Equivalent-plan Evaluate failed to reuse the immutable dispatch-bound original without another read.'
    )
    Reset-AssessmentFixtureObserver
    $Fixture.OriginCase = 'Replay'
    $later = $direct.Scan($directPlan, $Fixture.Credential)
    Assert-OriginalPreparationRefused $later $evaluatedArtifact 'scan'
    Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $later.ObservedAt -eq $evaluated.ObservedAt) (
        'Same-clock replay was not exercised in a separate dispatch.'
    )
    Reset-AssessmentFixtureObserver
    $ordinaryPlan = $direct.Plan()
    $ordinary = $direct.Scan($ordinaryPlan, $Fixture.Credential)
    Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0 -and
        [object]::ReferenceEquals($Fixture.Trace[0].Request, $ordinaryPlan.IdentityRequest) -and
        [object]::ReferenceEquals($Fixture.Trace[1].Request, $ordinaryPlan.UserRequest) -and
        [object]::ReferenceEquals($ordinary.Plan, $ordinaryPlan)) 'The legacy Scan changed provider or result request identity.'

    $restore = {
        param($Identity, $Users)
        Set-Item -LiteralPath 'Function:script:Read-ADAnalyzerDirectoryIdentity' -Value $Identity
        Set-Item -LiteralPath 'Function:script:Read-ADAnalyzerUserPage' -Value $Users
    }
    if ($null -ne $CommandScope) {
        & $CommandScope $restore $OriginalIdentity $OriginalUserPage
    }
    else {
        & $restore $OriginalIdentity $OriginalUserPage
    }
    . (Join-Path $PSScriptRoot 'RawAccountAssessmentFixture.ps1')
    Invoke-RawAccountAssessmentFixture $CommandScope $Fixture $ForbiddenNames -Original @{ Operations = $operations }

    'PASS unpacked package exact-dispatch original account preparation'
}

function Invoke-FreshAccountRecheckFixture {
    param(
        $CommandScope,
        [hashtable]$Fixture,
        [scriptblock]$OriginalIdentity,
        [scriptblock]$OriginalUsers,
        [string[]]$ForbiddenNames
    )

    # The observers and retained selection below are independent of the product plan.
    # D38-source-independent-fixtures.json SHA-256 b8145e7b2c49d7224a8a6b6d391710f99449c619dba370f1ea2368906d488a68
    $configuration = New-AccountFixtureProfile
    $configuration.CheckId = 'check-d38-fixture'
    $analyzer = New-ADAnalyzer -DirectoryProfile $configuration
    Invoke-AssessmentFixtureCalibration
    $operations = $analyzer.Assessment
    $ordinaryPlan = $operations.Plan()
    Assert-AccountFixture (
        $ordinaryPlan.UserRequest.PopulationFilter -ceq '(&(objectClass=user)(objectCategory=person))' -and
        $Fixture.Trace.Count -eq 0
    ) 'Ordinary planning unexpectedly gained a named restriction or accessed the provider.'

    $subject = [guid]'11111111-1111-4111-8111-111111111111'
    $when = [datetimeoffset]'2030-01-02T10:00:04Z'
    $reference = [datetimeoffset]'2030-01-02T10:08:00Z'
    $maximumAge = [timespan]::FromSeconds(1200)
    $fields = [ordered]@{
        schemaVersion = 1
        artifactId = 'package-original'
        artifactVersion = 'v1'
        ruleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        ruleVersion = '1'
        profileId = 'profile-fixture-a/v1'
        checkId = 'check-d38-fixture'
        directoryAuthority = 'directory-fixture-a'
        sourceId = 'source-fixture-a'
        server = 'dc1.fixture.invalid'
        namingContext = 'DC=fixture,DC=invalid'
        readerViewId = 'reader-fixture-a'
        readerIdentity = 'READER-FIXTURE-A@fixture.invalid'
        scopeId = 'scope-fixture-users'
        searchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
        allowPasswordNeverExpires = $false
        subjectGuid = '11111111-1111-4111-8111-111111111111'
        observedAt = $when.ToString('o')
        eligible = $true
        enabled = $true
        flagSet = $true
        readerViewVerified = $true
        terminalCoverageVerified = $true
        recordedEvaluationId = 'evaluation-original'
        recordedFindingId = 'finding-original'
        collectionObservationId = 'run-original/collection-original/v1'
        recordedOutcome = 'Finding'
        recordedCoverage = 'Complete'
        recordedReason = 'PasswordNeverExpiresSet'
    }

    $path = Join-Path ([IO.Path]::GetTempPath()) ('approved recheck ' + [guid]::NewGuid().ToString('D') + '.json')
    $originalBytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $fields -Compress))
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($hash.ComputeHash($originalBytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $hash.Dispose()
    }
    [IO.File]::WriteAllBytes($path, $originalBytes)
    try {
        $stream = [IO.File]::OpenRead($path)
        try {
            if ($null -eq $CommandScope) {
                $original = Read-ADAnalyzerAccountEvidence -InputStream $stream -SourcePath $path `
                    -Sha256 $digest -ArtifactId package-original -ArtifactVersion v1
            }
            else {
                # The manifest exports the factory. The typed document reader is reached directly after factory use.
                $original = [ADAnalyzer.Assessment.Documents]::Read($stream, $path, $digest, 'package-original', 'v1')
            }
            Assert-AccountFixture ($stream.CanRead -and $stream.Position -eq $originalBytes.Length) (
                'Admission did not borrow and consume precisely the approved handle.'
            )
        }
        finally {
            $stream.Dispose()
        }
        [IO.File]::WriteAllText($path, 'replacement outside the admitted original')

        $window = [ADAnalyzer.Assessment.ObservationWindow]::new(
            [datetimeoffset]'2030-01-02T10:00:00Z', [datetimeoffset]'2030-01-02T10:00:08Z'
        )
        $validThrough = [datetimeoffset]'2030-01-02T10:12:00Z'
        $selection = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
            'package-original', 'v1', $digest, 'evaluation-original', 'finding-original',
            'run-original/collection-original/v1', '1', $subject, $when, $window, $validThrough
        )
        $selectionMismatches = [ordered]@{
            ArtifactVersion = @('v2', $digest, 'evaluation-original', 'finding-original', 'run-original/collection-original/v1')
            Bytes = @('v1', ('0' * 64), 'evaluation-original', 'finding-original', 'run-original/collection-original/v1')
            Evaluation = @('v1', $digest, 'other-evaluation', 'finding-original', 'run-original/collection-original/v1')
            Finding = @('v1', $digest, 'evaluation-original', 'other-finding', 'run-original/collection-original/v1')
            Observation = @('v1', $digest, 'evaluation-original', 'finding-original', 'run-other/collection-other/v1')
        }
        foreach ($mismatch in $selectionMismatches.Keys) {
            $values = $selectionMismatches[$mismatch]
            $badSelection = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
                'package-original', $values[0], $values[1], $values[2], $values[3], $values[4], '1',
                $subject, $when, $window, $validThrough
            )
            $caught = $null
            try { $null = $operations.PlanRecheck($original, $badSelection) } catch { $caught = $_ }
            Assert-AccountFixture ($null -ne $caught -and $Fixture.Trace.Count -eq 0) (
                "A mismatched original $mismatch must be refused before acquisition."
            )
        }

        $otherReaderProfile = $configuration.Clone()
        $otherReaderProfile.ReaderIdentity = 'other-reader@fixture.invalid'
        $otherReader = (New-ADAnalyzer -DirectoryProfile $otherReaderProfile).Assessment
        $caught = $null
        try { $null = $otherReader.PlanRecheck($original, $selection) } catch { $caught = $_.Exception.GetBaseException() }
        Assert-AccountFixture (
            $caught -is [ArgumentException] -and $caught.ParamName -ceq 'selection' -and $Fixture.Trace.Count -eq 0
        ) 'An analyzer with a different principal and the same reader view accepted the original finding.'

        $admitVariant = {
            [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $fields -Compress), [Text.UTF8Encoding]::new($false))
            $variantDigest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            $handle = [IO.File]::OpenRead($path)
            try {
                [ADAnalyzer.Assessment.Documents]::Read($handle, $path, $variantDigest, 'package-original', 'v1')
            }
            finally {
                $handle.Dispose()
            }
        }
        $fields.readerIdentity = $null
        $caught = $null
        try { $null = & $admitVariant } catch { $caught = $_.Exception.GetBaseException() }
        Assert-AccountFixture ($caught -is [IO.InvalidDataException] -and $Fixture.Trace.Count -eq 0) (
            'An explicitly null original reader was admitted.'
        )
        $fields.Remove('readerIdentity')
        $legacy = & $admitVariant
        $legacySelection = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
            'package-original', 'v1', $legacy.Sha256, 'evaluation-original', 'finding-original',
            'run-original/collection-original/v1', '1', $subject, $when, $window, $validThrough
        )
        $caught = $null
        try { $null = $operations.PlanRecheck($legacy, $legacySelection) } catch { $caught = $_.Exception.GetBaseException() }
        Assert-AccountFixture (
            $legacy.Recorded.Outcome -ceq 'Finding' -and
            $legacy.Evaluate($ordinaryPlan.Profile, '1', $subject, $when, $true, $true).Outcome -ceq 'Finding' -and
            $caught -is [ArgumentException] -and $caught.ParamName -ceq 'selection' -and
            $Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0
        ) 'A legacy record changed offline behavior or qualified a fresh recheck without its original principal.'

        $plan = $operations.PlanRecheck($original, $selection)
        $filter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\11\11\11\11\11\11\11\41\81\11\11\11\11\11\11\11))'
        Assert-AccountFixture (
            $plan.UserRequest.PopulationFilter -ceq $filter -and $Fixture.Trace.Count -eq 0 -and
            $Fixture.AmbientAttempts.Count -eq 0 -and $plan.Selection.Sha256 -ceq $digest
        ) 'Admission and planning must stay inert while displaying the exact approved subject and source.'
        $Fixture.Allowed[1].PopulationFilter = $filter
        $foreign = (New-ADAnalyzer -DirectoryProfile $configuration).Assessment
        $wrongCredential = [pscredential]::new('unapproved@fixture.invalid', [Security.SecureString]::new())
        foreach ($rejection in 'ForeignPlan', 'WrongReader', 'ExpiredSelection') {
            $caught = $null
            try {
                switch -CaseSensitive ($rejection) {
                    'ForeignPlan' { $null = $foreign.ScanRecheck($plan, $Fixture.Credential, $reference, $maximumAge) }
                    'WrongReader' { $null = $operations.ScanRecheck($plan, $wrongCredential, $reference, $maximumAge) }
                    'ExpiredSelection' {
                        $null = $operations.ScanRecheck($plan, $Fixture.Credential, $validThrough.AddTicks(1), $maximumAge)
                    }
                }
            }
            catch { $caught = $_ }
            Assert-AccountFixture ($null -ne $caught -and $Fixture.Trace.Count -eq 0) (
                "$rejection must be refused before directory acquisition."
            )
        }

        $Fixture.ReadRecheck = {
            param($Request, [hashtable]$State)

            $kind = $State.RecheckCase
            $domainRow = switch -CaseSensitive ($kind) {
                'Persists' { 66048 }
                'WrongSubjectSet' { 66048 }
                'MissingFact' { $null }
                'MalformedFact' { '512' }
                'Disabled' { 514 }
                default { 512 }
            }
            $id = if ($kind -ceq 'Recreated') { [guid]'22222222-2222-4222-8222-222222222222' } else { $State.UserId }
            $row = [ADAnalyzer.Assessment.UserRecord]::new($id, $State.UserDn, $State.ObjectClasses, 'person', $domainRow)
            $rows = if ($kind -ceq 'Empty') {
                [ADAnalyzer.Assessment.UserRecord[]]@()
            }
            elseif ($kind -ceq 'Conflicting') {
                [ADAnalyzer.Assessment.UserRecord[]]@($row, $row)
            }
            else {
                [ADAnalyzer.Assessment.UserRecord[]]@($row)
            }

            $earliest = switch -CaseSensitive ($kind) {
                'Earlier' { [datetimeoffset]'2030-01-02T09:55:00Z' }
                'Overlap' { [datetimeoffset]'2030-01-02T10:00:08Z' }
                'Future' { [datetimeoffset]'2030-01-02T10:09:00Z' }
                'CurrentClock' { [datetimeoffset]::UtcNow }
                default { [datetimeoffset]'2030-01-02T10:05:00Z' }
            }
            $halfWindow = if ($kind -ceq 'CurrentClock') { 0 } else { 4 }
            $when = $earliest.AddSeconds($halfWindow)
            $window = [ADAnalyzer.Assessment.ObservationWindow]::new($earliest, $earliest.AddSeconds(2 * $halfWindow))
            $binding = if ($kind -ceq 'BorrowedReceipt') { $State.PriorRequest } else { $Request }
            $readerView = if ($kind -ceq 'OtherView') { 'another-view' } else { 'reader-fixture-a' }
            $observationId = if ($kind -ceq 'RepeatedObservation') {
                'run-original/collection-original/v1'
            }
            else {
                'fresh-' + $kind
            }
            $receipt = if ($kind -in 'SameSubject', 'WrongSubjectClear', 'WrongSubjectSet') {
                $receiptSubject = if ($kind -ceq 'SameSubject') {
                    $State.UserId
                }
                else {
                    [guid]'22222222-2222-4222-8222-222222222222'
                }
                [ADAnalyzer.Assessment.DecisiveAccountObservation]::new(
                    $binding, [guid]'33333333-3333-4333-8333-333333333333', $readerView, $window, $receiptSubject
                )
            }
            elseif ($kind -cne 'NoReceipt' -and $kind -cne 'NativeVisibility') {
                [ADAnalyzer.Assessment.DecisiveAccountObservation]::new($binding, $observationId, $readerView, $window)
            }
            if ($kind -ceq 'Clear') {
                $State.PriorRequest = $Request
            }
            $reason = if ($kind -ceq 'Denied') { 'DirectoryReadDenied' }
            [ADAnalyzer.Assessment.UserPage]::new(
                [ADAnalyzer.Assessment.UserRecord[]]$rows, ($kind -cne 'Denied'), ($kind -cne 'Partial'),
                ($kind -cne 'NativeVisibility'), $when, $reason, $receipt
            )
        }

        $checks = [ordered]@{
            Persists = 'Persists|PasswordNeverExpiresSet|Finding'
            Clear = 'VerifiedAbsentWithinCheckedScope|PasswordNeverExpiresClear|ScopedNonfinding'
            Earlier = 'Incomplete|FreshObservationNotComparable|ScopedNonfinding'
            Overlap = 'Incomplete|FreshObservationNotComparable|ScopedNonfinding'
            Future = 'Incomplete|FreshObservationNotComparable|ScopedNonfinding'
            Stale = 'Incomplete|FreshObservationNotComparable|ScopedNonfinding'
            BorrowedReceipt = 'Incomplete|FreshObservationUnverified|ScopedNonfinding'
            RepeatedObservation = 'Incomplete|FreshObservationUnverified|ScopedNonfinding'
            OtherView = 'Incomplete|FreshObservationUnverified|ScopedNonfinding'
            NoReceipt = 'Incomplete|FreshObservationUnverified|ScopedNonfinding'
            NativeVisibility = 'Incomplete|ReaderViewUnverified|Unknown'
            MissingFact = 'Incomplete|UserAccountControlMissing|Unknown'
            MalformedFact = 'Incomplete|UserAccountControlInvalid|Unknown'
            Recreated = 'Incomplete|SubjectIdentityMismatch|Unknown'
            Conflicting = 'Incomplete|SubjectIdentityAmbiguous|Unknown'
            Empty = 'Incomplete|NoSubjectsObserved|Unknown'
            Denied = 'Incomplete|DirectoryReadDenied|Unknown'
            Disabled = 'Incomplete|AccountDisabled|NotApplicable'
            Partial = 'Incomplete|PageIncomplete|Unknown'
            WrongSource = 'Incomplete|DirectoryIdentityMismatch|Unknown'
        }
        $reportSelections = [ordered]@{}
        foreach ($kind in $checks.Keys) {
            Reset-AssessmentFixtureObserver
            $Fixture.Response = if ($kind -ceq 'WrongSource') { 'DifferentDirectory' } else { 'RecheckObservation' }
            $Fixture.RecheckCase = $kind
            $age = if ($kind -ceq 'Stale') { [timespan]::FromSeconds(60) } else { $maximumAge }
            $rechecked = $operations.ScanRecheck($plan, $Fixture.Credential, $reference, $age)
            $decision = @($rechecked.Outcome; $rechecked.Reason; $rechecked.ObservedAccount.Outcome) -join '|'
            $expectedCount = if ($kind -ceq 'WrongSource') { 1 } else { 2 }
            Assert-AccountFixture (
                $decision -ceq $checks[$kind] -and $Fixture.Trace.Count -eq $expectedCount -and
                $Fixture.ResponseCount -eq $expectedCount -and $Fixture.AmbientAttempts.Count -eq 0 -and
                $rechecked.Selection.FindingId -ceq 'finding-original'
            ) "Fresh observation $kind returned $decision or made an unapproved provider attempt."
            if ($kind -in 'Persists', 'Clear') {
                Assert-AccountFixture (
                    $rechecked.FreshObservationId -ceq "fresh-$kind" -and
                    $rechecked.FreshWindow.Latest -eq [datetimeoffset]'2030-01-02T10:05:08Z'
                ) 'The linked verdict did not retain the independently observed identity and decisive window.'
            }
            if ($kind -in 'Persists', 'Clear', 'Earlier', 'Denied', 'WrongSource', 'NativeVisibility') {
                $reportSelections[$kind] = $rechecked
            }
        }

        $currentOriginalTime = ([datetimeoffset]::UtcNow).AddMinutes(-5)
        $fields.readerIdentity = $configuration.ReaderIdentity
        $fields.observedAt = $currentOriginalTime.ToString('o')
        $currentOriginal = & $admitVariant
        $currentOriginalWindow = [ADAnalyzer.Assessment.ObservationWindow]::new($currentOriginalTime, $currentOriginalTime)
        $currentSelection = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
            'package-original', 'v1', $currentOriginal.Sha256, 'evaluation-original', 'finding-original',
            'run-original/collection-original/v1', '1', $subject, $currentOriginalTime,
            $currentOriginalWindow, $currentOriginalTime.AddMinutes(15)
        )
        Reset-AssessmentFixtureObserver
        $currentPlan = $operations.PlanRecheck($currentOriginal, $currentSelection)
        Assert-AccountFixture ($Fixture.Trace.Count -eq 0) 'The current-time plan acquired provider evidence.'
        $Fixture.Response = 'RecheckObservation'
        $Fixture.RecheckCase = 'CurrentClock'
        $current = $operations.ScanRecheck($currentPlan, $Fixture.Credential, $maximumAge)
        Assert-AccountFixture (
            $current.Outcome -ceq 'VerifiedAbsentWithinCheckedScope' -and
            $current.FreshObservationId -ceq 'fresh-CurrentClock' -and
            $Fixture.Trace.Count -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0
        ) 'The packaged current-time recheck did not qualify the synthetic observation made during collection.'

        $directProfile = [ADAnalyzer.Assessment.Profile]::new($configuration)
        $directReader = [Func[object, string]] { param([pscredential]$Credential) $Credential.UserName }
        $directIdentity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
            param($Request, $Credential)

            Read-AssessmentFixtureResponse 'ReadBoundDirectoryIdentity' $Request $Credential $script:AssessmentFixtureState
        }
        $directUsers = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
            param($Request, $Credential)

            Read-AssessmentFixtureResponse 'ReadScopedUserPage' $Request $Credential $script:AssessmentFixtureState
        }
        $direct = [ADAnalyzer.Assessment.Analyzer]::new(
            $directProfile, $directReader, $directIdentity, $directUsers
        ).Assessment
        Reset-AssessmentFixtureObserver
        $directPlan = $direct.PlanRecheck($original, $selection)
        Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $directPlan.UserRequest.PopulationFilter -ceq $filter) (
            'The direct C# entry changed the exact selection or acquired evidence during planning.'
        )
        $Fixture.Response = 'RecheckObservation'
        $Fixture.RecheckCase = 'Clear'
        $directResult = $direct.ScanRecheck($directPlan, $Fixture.Credential, $reference, $maximumAge)
        Assert-AccountFixture (
            $directResult.Outcome -ceq 'VerifiedAbsentWithinCheckedScope' -and
            $Fixture.Trace.Count -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0
        ) 'The independent direct C# entry failed to compose the exact-original recheck.'

        foreach ($route in @($operations, $direct)) {
            $selectedPlan = if ([object]::ReferenceEquals($route, $direct)) { $directPlan } else { $plan }
            foreach ($kind in 'SameSubject', 'WrongSubjectClear', 'WrongSubjectSet') {
                Reset-AssessmentFixtureObserver
                $Fixture.RecheckCase = $kind
                $result = $route.ScanRecheck($selectedPlan, $Fixture.Credential, $reference, $maximumAge)
                $report = [ADAnalyzer.Assessment.Reports]::Generate($result)
                Assert-AccountFixture (
                    $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and
                    $Fixture.AmbientAttempts.Count -eq 0 -and $report.SubjectGuid -eq $subject -and
                    $result.ObservedAccount.ObjectGuid -eq $subject -and
                    $result.ObservedAccount.PasswordNeverExpires -eq ($kind -ceq 'WrongSubjectSet')
                ) "Unexpected acquisition or observation in $kind."
                if ($kind -ceq 'SameSubject') {
                    Assert-AccountFixture (
                        $result.Outcome -ceq 'VerifiedAbsentWithinCheckedScope' -and
                        $report.Coverage -ceq 'Complete' -and
                        $report.FreshObservationId -ceq '33333333-3333-4333-8333-333333333333'
                    ) 'A matching explicit subject did not qualify.'
                }
                else {
                    Assert-AccountFixture (
                        $result.Outcome -ceq 'Incomplete' -and $result.Reason -ceq 'FreshObservationUnverified' -and
                        $null -eq $result.FreshObservationId -and $null -eq $result.FreshWindow -and
                        $report.Coverage -ceq 'Limited' -and $report.ScopeStatus -ceq 'Unconfirmed' -and
                        $null -eq $report.FreshObservationId -and $null -eq $report.PasswordNeverExpires
                    ) "A conflicting receipt in $kind produced $($result.Outcome) / $($result.Reason)."
                }
            }
        }
        $Fixture.RecheckCase = 'Clear'
        $loaderName = if ($null -eq $CommandScope) { 'Class' } else { 'Command' }
        Write-Host ('PASS explicit recheck subject binding via ' + $loaderName + ' and direct API')

        $clockTimes = [Collections.Generic.Queue[datetimeoffset]]::new()
        $clockCallTrace = [Collections.Generic.List[int]]::new()
        $clock = [Func[datetimeoffset]]({
            $clockCallTrace.Add($Fixture.Trace.Count)
            $clockTimes.Dequeue()
        }.GetNewClosure())
        $timed = [ADAnalyzer.Assessment.Analyzer]::new(
            $directProfile, $directReader, $directIdentity, $directUsers, $clock
        ).Assessment
        $timedPlan = $timed.PlanRecheck($original, $selection)
        Assert-AccountFixture ($clockCallTrace.Count -eq 0) 'Constructing or planning a timed recheck read its clock.'

        $start = [datetimeoffset]'2030-01-02T10:04:59Z'
        $complete = [datetimeoffset]'2030-01-02T10:05:09Z'
        $timings = @(
            @{
                Case = 'During collection'
                Start = $start
                Complete = $complete
                Age = 9
                Result = 'VerifiedAbsentWithinCheckedScope|PasswordNeverExpiresClear'
            }
            @{
                Case = 'Beyond completion'
                Start = $start
                Complete = $complete.AddSeconds(-2)
                Age = 9
                Result = 'Incomplete|FreshObservationNotComparable'
            }
            @{
                Case = 'Too old at completion'
                Start = $start
                Complete = $complete
                Age = 8
                Result = 'Incomplete|FreshObservationNotComparable'
            }
            @{
                Case = 'Clock reversal'
                Start = $complete.AddSeconds(1)
                Complete = $complete
                Age = 9
                Result = 'Incomplete|RecheckClockMovedBackward'
            }
            @{
                Case = 'Expiry during collection'
                Start = $start
                Complete = $validThrough.AddTicks(1)
                Age = 1200
                Result = 'Incomplete|RecheckApprovalExpiredDuringCollection'
            }
        )
        foreach ($timing in $timings) {
            Reset-AssessmentFixtureObserver
            $clockCallTrace.Clear()
            $clockTimes.Enqueue($timing.Start)
            $clockTimes.Enqueue($timing.Complete)
            $result = $timed.ScanRecheck($timedPlan, $Fixture.Credential, [timespan]::FromSeconds($timing.Age))
            Assert-AccountFixture (
                ($clockCallTrace -join '|') -ceq '0|2' -and $clockTimes.Count -eq 0 -and
                $Fixture.ResponseCount -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0 -and
                ($result.Outcome + '|' + $result.Reason) -ceq $timing.Result -and
                $result.ObservedAt -eq [datetimeoffset]'2030-01-02T10:05:04Z'
            ) "The timed recheck returned an unexpected result or sampled the clock out of order for $($timing.Case)."
            if ($timing.Case -in 'Clock reversal', 'Expiry during collection') {
                $reportSelections[$timing.Case] = $result
            }
        }
        Reset-AssessmentFixtureObserver
        $clockCallTrace.Clear()
        $clockTimes.Enqueue($validThrough.AddTicks(1))
        $caught = $null
        try { $null = $timed.ScanRecheck($timedPlan, $Fixture.Credential, $maximumAge) }
        catch { $caught = $_.Exception.GetBaseException() }
        Assert-AccountFixture (
            $caught -is [ArgumentException] -and $caught.ParamName -ceq 'comparisonTime' -and
            ($clockCallTrace -join '|') -ceq '0' -and $clockTimes.Count -eq 0 -and $Fixture.Trace.Count -eq 0
        ) 'An expired original approval reached the provider or read the clock after refusal.'
        Write-Host 'PASS original reader binding and post-collection recheck freshness'

        # Exhaust the fixture before reporting. Calibrate the recorder even for a caught attempt.
        $Fixture.ResponseCount = $Fixture.Allowed.Count
        $caught = $null
        try { $null = $operations.ScanRecheck($plan, $Fixture.Credential, $reference, $maximumAge) }
        catch { $caught = $_.Exception.GetBaseException() }
        Assert-AccountFixture (
            $null -ne $caught -and $caught.Message -like '*no more responses are allowed*' -and
            $Fixture.Trace.Count -eq 1 -and $Fixture.Trace[0].Disposition -ceq 'Refused'
        ) 'The report fixture did not detect an attempted acquisition.'
        $Fixture.Trace.Clear()
        $clockCallTrace.Clear()

        $reportDecisions = [ordered]@{
            Persists = 'Persists|PasswordNeverExpiresSet'
            Clear = 'VerifiedAbsentWithinCheckedScope|PasswordNeverExpiresClear'
            Earlier = 'Incomplete|FreshObservationNotComparable'
            NativeVisibility = 'Incomplete|ReaderViewUnverified'
            Denied = 'Incomplete|DirectoryReadDenied'
            WrongSource = 'Incomplete|DirectoryIdentityMismatch'
            'Clock reversal' = 'Incomplete|RecheckClockMovedBackward'
            'Expiry during collection' = 'Incomplete|RecheckApprovalExpiredDuringCollection'
        }
        Assert-AccountFixture (
            $reportSelections.Count -eq $reportDecisions.Count -and
            (@($reportSelections.Keys) -join '|') -ceq (@($reportDecisions.Keys) -join '|')
        ) 'The linked report fixture lost an expected scenario.'
        foreach ($case in $reportDecisions.Keys) {
            $report = [ADAnalyzer.Assessment.Reports]::Generate($reportSelections[$case])
            Assert-AccountFixture (
                $report.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountRecheckReport' -and
                ($report.Outcome + '|' + $report.Reason) -ceq $reportDecisions[$case] -and
                $report.ArtifactId -ceq 'package-original' -and $report.ArtifactVersion -ceq 'v1' -and
                $report.OriginalEvidenceSha256 -ceq $digest -and
                $report.OriginalEvaluationId -ceq 'evaluation-original' -and
                $report.OriginalFindingId -ceq 'finding-original' -and
                $report.OriginalObservationId -ceq 'run-original/collection-original/v1' -and
                $report.OriginalObservedAt.EqualsExact($when) -and
                $report.OriginalWindow.Earliest -eq [datetimeoffset]'2030-01-02T10:00:00Z' -and
                $report.OriginalWindow.Latest -eq [datetimeoffset]'2030-01-02T10:00:08Z' -and
                $report.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and $report.RuleVersion -ceq '1' -and
                $report.SubjectGuid -eq $subject -and
                $report.RequestedDirectoryAuthority -ceq 'directory-fixture-a' -and
                $report.RequestedSourceId -ceq 'source-fixture-a' -and
                $report.RequestedScopeId -ceq 'scope-fixture-users' -and
                $report.RequestedSearchBase -ceq 'OU=Fixture Users,DC=fixture,DC=invalid' -and
                $report.RequestedSearchScope -ceq 'OneLevel' -and
                $report.Uncertainty -and $report.NextSafeObservation
            ) "Linked report $case lost exact selection, scope, reason or operator guidance."

            if ($case -in 'Persists', 'Clear') {
                Assert-AccountFixture (
                    $report.Coverage -ceq 'Complete' -and $report.ScopeStatus -ceq 'Confirmed' -and
                    $report.Enabled -eq $true -and
                    $report.PasswordNeverExpires -eq ($case -ceq 'Persists')
                ) "Linked report $case lost the qualified facts."
            }
            else {
                Assert-AccountFixture (
                    $report.Coverage -ceq 'Limited' -and $report.ScopeStatus -ceq 'Unconfirmed' -and
                    $null -eq $report.Enabled -and $null -eq $report.PasswordNeverExpires
                ) "Linked report $case presented incomplete evidence as qualified."
            }
            if ($case -ceq 'Clock reversal') {
                Assert-AccountFixture ($report.NextSafeObservation -ceq
                    'Establish trustworthy observation timing before explicitly rechecking.') (
                    'The clock reversal report omitted the timing prerequisite.'
                )
            }
            if ($case -ceq 'Expiry during collection') {
                Assert-AccountFixture ($report.NextSafeObservation -ceq
                    'Obtain current approval for the original finding before explicitly rechecking.') (
                    'The expired report omitted the approval prerequisite.'
                )
            }

            $expectedTime = switch -CaseSensitive ($case) {
                'Earlier' { [datetimeoffset]'2030-01-02T09:55:04Z' }
                'WrongSource' { $null }
                default { [datetimeoffset]'2030-01-02T10:05:04Z' }
            }
            Assert-AccountFixture ($report.FreshObservedAt -eq $expectedTime) (
                "Linked report $case changed the fresh observation time."
            )
            if ($case -in 'Persists', 'Clear', 'Earlier') {
                Assert-AccountFixture (
                    $report.FreshObservationId -ceq "fresh-$case" -and
                    $report.FreshWindow.Earliest -eq $expectedTime.AddSeconds(-4) -and
                    $report.FreshWindow.Latest -eq $expectedTime.AddSeconds(4)
                ) "Linked report $case lost the issued fresh observation reference."
            }
            else {
                Assert-AccountFixture ($null -eq $report.FreshObservationId -and $null -eq $report.FreshWindow) (
                    "Linked report $case invented an unissued fresh observation reference."
                )
            }

            $json = ConvertTo-Json -InputObject $report -Depth 4 -Compress
            Assert-AccountFixture (
                $json.IndexOf($configuration.ReaderIdentity, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and
                $json -cnotmatch '"(?:ReaderIdentity|Credential|Selection|ObservedAccount|Plan|UserRequest)"\s*:'
            ) "Linked report $case serialized an unapproved reader or raw result."
        }
        Assert-AccountFixture (
            $Fixture.Trace.Count -eq 0 -and $Fixture.ResponseCount -eq $Fixture.Allowed.Count -and
            $Fixture.AmbientAttempts.Count -eq 0 -and $clockCallTrace.Count -eq 0
        ) 'Linked report rendering performed acquisition or consulted the recheck clock.'
        $reportLoader = if ($null -eq $CommandScope) { 'Class' } else { 'Command' }
        Write-Host ('PASS unpacked linked account recheck report from the issued result via ' + $reportLoader)

        $restoreLeaves = {
            param([scriptblock]$Identity, [scriptblock]$Users)

            Set-Item -LiteralPath Function:script:Read-ADAnalyzerDirectoryIdentity -Value $Identity
            Set-Item -LiteralPath Function:script:Read-ADAnalyzerUserPage -Value $Users
        }
        if ($null -ne $CommandScope) {
            & $CommandScope $restoreLeaves $OriginalIdentity $OriginalUsers
        }
        else {
            & $restoreLeaves $OriginalIdentity $OriginalUsers
        }
        . (Join-Path $PSScriptRoot 'RawAccountAssessmentFixture.ps1')
        $rawRecheck = @{
            Operations = $operations
            Plan = $plan
            ComparisonTime = $reference
            MaximumAge = $maximumAge
            ExpectedFilter = $filter
        }
        Invoke-RawAccountAssessmentFixture $CommandScope $Fixture $ForbiddenNames -Recheck $rawRecheck

        Assert-AccountFixture (
            [Convert]::ToBase64String($original.GetOriginalBytes()) -ceq [Convert]::ToBase64String($originalBytes) -and
            $original.Recorded.EvaluationId -ceq 'evaluation-original' -and $original.Recorded.Outcome -ceq 'Finding'
        ) 'Recheck changed the approved bytes or the recorded original decision.'
    }
    finally {
        [IO.File]::Delete($path)
    }
    'PASS unpacked package exact-original fresh account recheck'
}
