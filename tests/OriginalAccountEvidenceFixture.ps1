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
