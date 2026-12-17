# A82-source-independent-playbook-fixture-spec.json case a82-hygiene-disabled-user.
function Assert-NamedAccountDecision($Result, $Identity, [string]$Outcome, [string]$Reason, $Enabled, $NeverExpires) {
    Assert-AccountOutcome $Result $Outcome
    Assert-AccountFixture ($Result.GetType().Assembly -eq [ADAnalyzer.Assessment.AccountSettingEvaluator].Assembly -and
        $Result.Reason -ceq $Reason -and $Identity -eq $Result.ObjectGuid) (
        "The owning evaluator changed subject identity or outcome detail for $Reason."
    )
    Assert-AccountFixture ($Enabled -eq $Result.Enabled -and ($null -eq $Enabled -or $Result.Enabled -is [bool]) -and
        $NeverExpires -eq $Result.PasswordNeverExpires -and
        ($null -eq $NeverExpires -or $Result.PasswordNeverExpires -is [bool])) (
        "The owning evaluator changed the typed evidence boundary for $Reason."
    )
}

function Invoke-NamedAccountFixtureScan($Analyzer, $Plan, [object[]]$Rows, [datetimeoffset]$ObservedAt,
    [string]$Status, [bool]$ReaderVerified, [bool]$Terminal) {
    Reset-AssessmentFixtureObserver
    $script:AssessmentFixtureState.Response = 'SelectedFixture'
    $script:AssessmentFixtureState.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
        [ADAnalyzer.Assessment.UserRecord[]]$Rows, $true, $Terminal, $ReaderVerified, $ObservedAt
    )
    $scan = $Analyzer.Assessment.Scan($Plan, $script:AssessmentFixtureState.Credential)
    Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 2 -and $script:AssessmentFixtureState.ResponseCount -eq 2 -and
        $script:AssessmentFixtureState.Trace[0].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.Trace[1].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'A named Scan must use the existing independently checked identity and bounded user requests exactly once.'
    )
    Assert-AccountFixture ([object]::ReferenceEquals($scan.Plan, $Plan) -and $scan.ObservedAt -eq $ObservedAt -and
        $scan.Results.Count -eq 1 -and $scan.Status -ceq $Status) (
        'A named Scan must preserve the owned plan, observation time, singular verdict and coverage.'
    )
    $scan.Results[0]
}

function Invoke-NamedAccountFixtureCalibration([string]$DefaultFilter) {
    Invoke-AssessmentFixtureCalibration
    $null = Read-AssessmentFixtureResponse 'ReadBoundDirectoryIdentity' $script:AssessmentFixtureState.Allowed[0] (
        $script:AssessmentFixtureState.Credential
    ) $script:AssessmentFixtureState
    $fields = [ordered]@{}
    foreach ($property in $script:AssessmentFixtureState.Allowed[1].PSObject.Properties) {
        $fields[$property.Name] = $property.Value
    }
    $fields.PopulationFilter = $DefaultFilter
    $wrongRequest = [pscustomobject]$fields
    $caught = $null
    try {
        $null = Read-AssessmentFixtureResponse 'ReadScopedUserPage' $wrongRequest $script:AssessmentFixtureState.Credential $script:AssessmentFixtureState
    }
    catch {
        $caught = $_.Exception
    }
    Assert-AccountFixture ($null -ne $caught -and
        $caught.Message -ceq 'Assessment fixture refused provider attempt: PopulationFilter.' -and
        $script:AssessmentFixtureState.Trace.Count -eq 2 -and $script:AssessmentFixtureState.ResponseCount -eq 1 -and
        $script:AssessmentFixtureState.Trace[1].Disposition -ceq 'Refused') (
        'The named observer must reject the original population query before returning an observation.'
    )
    Reset-AssessmentFixtureObserver
}

function Invoke-NamedDisabledUserFixture([string]$Case) {
    Assert-AccountFixture ($null -eq ('ADAnalyzer.Assessment.AccountSettingEvaluator' -as [type])) (
        'The named profile must trigger fresh packaged first use of the C# evaluator.'
    )
    $namedRule = 'ACCOUNT.DISABLED_STATE'
    $opaqueCheck = 'check-named-disabled-user-fixture'
    $subjectText = '01234567-89ab-4def-8080-28292a5cff00'
    $identity = [guid]$subjectText
    $foreignIdentity = [guid]'12345678-90ab-4cde-8790-123456789abc'
    $subjectDn = 'CN=Fixture Named User,OU=Fixture Users,DC=fixture,DC=invalid'
    $filter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'
    $defaultFilter = $script:AssessmentFixtureState.Allowed[1].PopulationFilter
    $script:AssessmentFixtureState.Allowed[1].PopulationFilter = $filter
    $profile = New-AccountFixtureProfile
    $profile.Remove('AllowPasswordNeverExpires')
    $profile.RuleId = $namedRule
    $profile.CheckId = $opaqueCheck
    $profile.SubjectGuid = $subjectText
    $analyzer = New-ADAnalyzer -DirectoryProfile $profile
    $profile.SubjectGuid = $foreignIdentity
    $plan = $analyzer.Assessment.Plan()
    Assert-AccountFixture ($null -ne $plan -and $plan.Profile.RuleId -ceq $namedRule -and $plan.Profile.CheckId -ceq $opaqueCheck -and
        $plan.Profile.ScopeId -ceq 'scope-fixture-users' -and $null -eq $plan.Profile.GetType().GetProperty('SubjectGuid') -and
        $plan.EvidenceBoundary.Contains($subjectText) -and -not $plan.EvidenceBoundary.Contains($foreignIdentity.ToString('D')) -and
        $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and
        $plan.UserRequest.PopulationFilter -ceq $filter -and $plan.UserRequest.SearchScope -ceq 'OneLevel' -and
        $plan.UserRequest.SearchBase -ceq 'OU=Fixture Users,DC=fixture,DC=invalid' -and $plan.UserRequest.PageSize -eq 4 -and
        $null -eq $plan.UserRequest.ContinuationToken -and
        $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'Named Plan must pin the selected GUID, validate the same bounded request, and do no provider I/O.'
    )
    $profile.SubjectGuid = $identity
    $typed = (New-ADAnalyzer -DirectoryProfile $profile).Assessment.Plan()
    Assert-AccountFixture ($typed.UserRequest.PopulationFilter -ceq $filter -and
        $typed.EvidenceBoundary -ceq $plan.EvidenceBoundary -and $script:AssessmentFixtureState.Trace.Count -eq 0) (
        'Typed and canonical string subject GUIDs must produce the same request without provider I/O.'
    )
    if ($Case -ceq 'NamedDisabledUserPackaged') {
        Invoke-NamedAccountFixtureCalibration $defaultFilter
    }

    $rowsByName = @{
        Enabled = New-AccountFixtureUser $identity $subjectDn 512
        Disabled = New-AccountFixtureUser $identity $subjectDn 514
        Missing = New-AccountFixtureUser $identity $subjectDn $null
        Foreign = New-AccountFixtureUser $foreignIdentity $subjectDn 512
        Computer = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('top', 'person', 'organizationalPerson', 'user', 'computer'), 'computer', 512
        )
        LeafUser = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('UsEr'), 'CN=Person,CN=Schema,CN=Configuration,DC=fixture,DC=invalid', 512
        )
        Contact = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('top', 'person', 'contact'), 'Person', 512
        )
        WrongComputerCategory = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('computer'), 'group', 512
        )
        WrongContactCategory = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('contact'), 'Computer', 512
        )
        GroupUser = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('user', 'GROUP'), 'Person', 512
        )
        PolicyUser = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('groupPolicyContainer', 'user'), 'Person', 514
        )
        EmptyClass = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('', 'user'), 'Person', 514
        )
        BlankClass = [ADAnalyzer.Assessment.UserRecord]::new(
            $identity, $subjectDn, [string[]]@('  ', 'user'), 'Person', 514
        )
    }
    $cases = @(
        @{ Row = 'Enabled'; Outcome = 'ScopedNonfinding'; Reason = 'AccountDisabledClear'; Enabled = $true; Status = 'Complete' }
        @{ Row = 'Disabled'; Outcome = 'Finding'; Reason = 'AccountDisabledSet'; Enabled = $false; Status = 'Complete' }
        @{ Row = 'Missing'; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing'; Status = 'Limited' }
        @{ Row = 'Foreign'; Outcome = 'Unknown'; Reason = 'SubjectIdentityMismatch'; Status = 'Limited' }
        @{ Row = 'Enabled'; Outcome = 'Unknown'; Reason = 'PageIncomplete'; Enabled = $true; Status = 'Limited'; Nonterminal = $true }
        @{ Row = 'Computer'; Outcome = 'NotApplicable'; Reason = 'SubjectIsNotUser'; Status = 'Complete' }
        @{ Row = 'LeafUser'; Outcome = 'ScopedNonfinding'; Reason = 'AccountDisabledClear'; Enabled = $true; Status = 'Complete' }
        @{ Row = 'Contact'; Outcome = 'NotApplicable'; Reason = 'SubjectIsNotUser'; Status = 'Complete' }
        @{ Row = 'Computer'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited'; UnverifiedReader = $true }
        @{ Row = 'Contact'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited'; Nonterminal = $true }
        @{ Row = 'WrongComputerCategory'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited' }
        @{ Row = 'WrongContactCategory'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited' }
        @{ Row = 'GroupUser'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited' }
        @{ Row = 'PolicyUser'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited' }
        @{ Row = 'EmptyClass'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited' }
        @{ Row = 'BlankClass'; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified'; Status = 'Limited' }
        @{ Row = 'Enabled'; Outcome = 'Unknown'; Reason = 'ReaderViewUnverified'; Enabled = $true; Status = 'Limited'; UnverifiedReader = $true }
    )
    $evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
    $observedAt = [datetimeoffset]'2030-04-01T12:00:00Z'
    $count = 0
    foreach ($probe in $cases) {
        $row = $rowsByName[$probe.Row]
        if ($Case -ceq 'NamedDisabledUserDirect') {
            $result = $evaluator.Evaluate($plan, $row, (-not $probe.UnverifiedReader), (-not $probe.Nonterminal))
        }
        else {
            $result = Invoke-NamedAccountFixtureScan $analyzer $plan @($row) $observedAt $probe.Status (
                -not $probe.UnverifiedReader
            ) (-not $probe.Nonterminal)
        }
        $expectedIdentity = if ($probe.Row -ceq 'Foreign') { $null } else { $identity }
        Assert-NamedAccountDecision $result $expectedIdentity $probe.Outcome $probe.Reason $probe.Enabled $null
        $count++
    }

    if ($Case -ceq 'NamedDisabledUserDirect') {
        Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
            $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
            'Direct named evaluation must use only the supplied observations.'
        )
    }
    else {
        $inconclusive = @(
            @{ Rows = @(); Reason = 'NoSubjectsObserved' }
            @{ Rows = @($rowsByName.Enabled, $rowsByName.Disabled); Reason = 'SubjectIdentityAmbiguous' }
            @{ Rows = @($rowsByName.Disabled, $rowsByName.Foreign); Reason = 'SubjectIdentityAmbiguous' }
            @{ Rows = @(
                    $rowsByName.Enabled
                    $rowsByName.Disabled
                    $rowsByName.Missing
                    $rowsByName.Foreign
                    $rowsByName.Computer
                ); Reason = 'PageLimitExceeded' }
        )
        foreach ($probe in $inconclusive) {
            $result = Invoke-NamedAccountFixtureScan $analyzer $plan $probe.Rows $observedAt 'Limited' $true $true
            Assert-NamedAccountDecision $result $null 'Unknown' $probe.Reason $null $null
            $count++
        }
    }

    Reset-AssessmentFixtureObserver
    foreach ($variant in 'WrongRule', 'Missing', 'Zero', 'Malformed') {
        $unapproved = New-AccountFixtureProfile
        if ($variant -cne 'WrongRule') {
            $unapproved.Remove('AllowPasswordNeverExpires')
            $unapproved.RuleId = $namedRule
        }
        switch ($variant) {
            'WrongRule' { $unapproved.SubjectGuid = $identity }
            'Zero' { $unapproved.SubjectGuid = [guid]::Empty }
            'Malformed' { $unapproved.SubjectGuid = '{01234567-89ab-4def-8080-28292a5cff00}' }
        }
        $failure = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $unapproved
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($failure -is [System.ArgumentException] -and $failure.ParamName -ceq 'SubjectGuid' -and
            $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
            $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
            'A malformed, missing or inapplicable selector must fail before any provider access.'
        )
    }

    $script:AssessmentFixtureState.Allowed[1].PopulationFilter = $defaultFilter
    foreach ($rule in 'ACCOUNT.PASSWORD_NEVER_EXPIRES', 'ACCOUNT.PASSWORD_NOT_REQUIRED') {
        $legacy = New-AccountFixtureSelection $rule
        Assert-AccountFixture ($legacy.Plan.UserRequest.PopulationFilter -ceq $defaultFilter -and
            -not $legacy.Plan.EvidenceBoundary.Contains($subjectText)) (
            'The named candidate changed the retained population route.'
        )
        if ($Case -ceq 'NamedDisabledUserDirect') {
            $result = $evaluator.Evaluate($legacy.Plan, $rowsByName.Disabled, $true, $true)
            Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
                'Direct named and population cases must use only supplied observations.'
            )
        }
        else {
            $result = Invoke-NamedAccountFixtureScan $legacy.Analyzer $legacy.Plan @($rowsByName.Disabled) $observedAt 'Complete' $true $true
        }
        $neverExpires = if ($rule -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES') { $false } else { $null }
        Assert-NamedAccountDecision $result $identity 'NotApplicable' 'AccountDisabled' $false $neverExpires
        $count++
    }
    if ($Case -ceq 'NamedDisabledUserDirect') {
        Write-Host ('PASS unpacked package named disabled-user direct C# evaluator ' + $count)
    }
    else {
        Write-Host ('PASS unpacked package named disabled-user Plan and Scan ' + $count)
    }
}
