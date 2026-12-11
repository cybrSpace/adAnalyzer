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
