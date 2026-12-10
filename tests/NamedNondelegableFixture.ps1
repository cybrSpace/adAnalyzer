# A82-source-independent-playbook-fixture-spec.json case A82-BACKUP-NONDELEGABLE, line 22.
# The configured rule selects a named account for a flag check. The fixture supplies no workload evidence.
function Assert-NamedNondelegableDenial($Analyzer, $Plan, [datetimeoffset]$ObservedAt) {
    Reset-AssessmentFixtureObserver
    $script:AssessmentFixtureState.Response = 'Denied'
    $script:AssessmentFixtureState.ObservedAt = $ObservedAt
    $scan = $Analyzer.Assessment.Scan($Plan, $script:AssessmentFixtureState.Credential)
    Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 2 -and $script:AssessmentFixtureState.ResponseCount -eq 2 -and
        $script:AssessmentFixtureState.Trace[0].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.Trace[1].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0 -and
        [object]::ReferenceEquals($scan.Plan, $Plan) -and $scan.ObservedAt -eq $ObservedAt -and
        $scan.Status -ceq 'Limited' -and $scan.Results.Count -eq 1) (
        'A denied named read must preserve the owned scope and use only its two bounded requests.'
    )
    Assert-NamedAccountDecision $scan.Results[0] $null 'Unknown' 'DirectoryReadDenied' $null $null
}

function Invoke-NamedNondelegableFixture([string]$Case) {
    Assert-AccountFixture ($null -eq ('ADAnalyzer.Assessment.AccountSettingEvaluator' -as [type])) (
        'The configured profile must trigger fresh packaged first use of the C# evaluator.'
    )
    $rule = 'ACCOUNT.NONDELEGABLE_REQUIRED'
    $check = 'check-fixture-nondelegable'
    $subjectGuidText = '20406080-a0c0-4e70-9011-223344556677'
    $identity = [guid]$subjectGuidText
    $foreignIdentity = [guid]'12345678-90ab-4cde-8790-123456789abc'
    $subjectDn = 'CN=Selected Fixture User,OU=Fixture Users,DC=fixture,DC=invalid'
    $filter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\80\60\40\20\C0\A0\70\4E\90\11\22\33\44\55\66\77))'
    $identityFields = 'dnsHostName|defaultNamingContext'
    $userFields = 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
    $defaultFilter = $script:AssessmentFixtureState.Allowed[1].PopulationFilter
    $script:AssessmentFixtureState.Allowed[1].PopulationFilter = $filter

    $definition = New-AccountFixtureProfile
    $definition.Remove('AllowPasswordNeverExpires')
    $definition.RuleId = $rule
    $definition.CheckId = $check
    $definition.SubjectGuid = $identity
    $analyzer = New-ADAnalyzer -DirectoryProfile $definition
    $definition.SubjectGuid = $foreignIdentity
    $plan = $analyzer.Assessment.Plan()
    Assert-AccountFixture ($plan.Profile.RuleId -ceq $rule -and $plan.Profile.CheckId -ceq $check -and
        $plan.Profile.ScopeId -ceq 'scope-fixture-users' -and
        $plan.EvidenceBoundary.Contains($subjectGuidText) -and
        -not $plan.EvidenceBoundary.Contains($foreignIdentity.ToString('D')) -and
        $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
        ($plan.IdentityRequest.Properties -join '|') -ceq $identityFields -and
        $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and
        $plan.UserRequest.PopulationFilter -ceq $filter -and
        ($plan.UserRequest.Properties -join '|') -ceq $userFields -and
        $plan.UserRequest.SearchScope -ceq 'OneLevel' -and
        $plan.UserRequest.SearchBase -ceq 'OU=Fixture Users,DC=fixture,DC=invalid' -and
        $plan.UserRequest.PageSize -eq 4 -and $null -eq $plan.UserRequest.ContinuationToken -and
        $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'The selected rule must freeze the exact subject and existing bound requests without provider I/O.'
    )

    $definition.Remove('SubjectGuid')
    $failure = $null
    try {
        $null = New-ADAnalyzer -DirectoryProfile $definition
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-AccountFixture ($failure -is [System.ArgumentException] -and $failure.ParamName -ceq 'SubjectGuid' -and
        $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'A nondelegable profile without an explicit subject must fail before any provider I/O.'
    )

    $direct = $Case -ceq 'NamedNondelegableDirect'
    if (-not $direct) {
        Invoke-NamedAccountFixtureCalibration $defaultFilter
    }

    # Decimal observations are independent of the implementation's masks and rule table.
    $rows = @{
        Clear = New-AccountFixtureUser $identity $subjectDn 512
        Set = New-AccountFixtureUser $identity $subjectDn 1049088
        Missing = New-AccountFixtureUser $identity $subjectDn $null
        Invalid = New-AccountFixtureUser $identity $subjectDn 'not-a-directory-integer'
        Foreign = New-AccountFixtureUser $foreignIdentity $subjectDn 1049088
        DisabledClear = New-AccountFixtureUser $identity $subjectDn 514
        DisabledSet = New-AccountFixtureUser $identity $subjectDn 1049090
    }
    $cases = @(
        @{
            Row = 'Clear'
            Outcome = 'Finding'
            Reason = 'NondelegableFlagClear'
            Enabled = $true
            Status = 'Complete'
        }
        @{
            Row = 'Set'
            Outcome = 'ScopedNonfinding'
            Reason = 'NondelegableFlagSet'
            Enabled = $true
            Status = 'Complete'
        }
        @{
            Row = 'Set'
            Outcome = 'Unknown'
            Reason = 'PageIncomplete'
            Enabled = $true
            Status = 'Limited'
            Nonterminal = $true
        }
        @{
            Row = 'Clear'
            Outcome = 'Finding'
            Reason = 'NondelegableFlagClear'
            Enabled = $true
            Status = 'Limited'
            Nonterminal = $true
        }
        @{
            Row = 'Missing'
            Outcome = 'Unknown'
            Reason = 'UserAccountControlMissing'
            Status = 'Limited'
        }
        @{
            Row = 'Invalid'
            Outcome = 'Unknown'
            Reason = 'UserAccountControlInvalid'
            Status = 'Limited'
        }
        @{
            Row = 'Foreign'
            Outcome = 'Unknown'
            Reason = 'SubjectIdentityMismatch'
            Status = 'Limited'
        }
        @{
            Row = 'Set'
            Outcome = 'Unknown'
            Reason = 'ReaderViewUnverified'
            Enabled = $true
            Status = 'Limited'
            UnverifiedReader = $true
        }
        @{
            Row = 'DisabledClear'
            Outcome = 'Finding'
            Reason = 'NondelegableFlagClear'
            Enabled = $false
            Status = 'Complete'
        }
        @{
            Row = 'DisabledSet'
            Outcome = 'ScopedNonfinding'
            Reason = 'NondelegableFlagSet'
            Enabled = $false
            Status = 'Complete'
        }
    )
    $evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
    $observedAt = [datetimeoffset]'2030-04-01T12:00:00Z'
    $count = 0
    foreach ($probe in $cases) {
        $row = $rows[$probe.Row]
        $readerVerified = -not $probe.UnverifiedReader
        $terminal = -not $probe.Nonterminal
        $result = if ($direct) {
            $evaluator.Evaluate($plan, $row, $readerVerified, $terminal)
        }
        else {
            Invoke-NamedAccountFixtureScan $analyzer $plan @($row) $observedAt $probe.Status $readerVerified $terminal
        }
        $observedIdentity = if ($probe.Row -ceq 'Foreign') { $null } else { $identity }
        Assert-NamedAccountDecision $result $observedIdentity $probe.Outcome $probe.Reason $probe.Enabled $null
        $count++
    }

    if ($direct) {
        Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
            $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
            'Direct decision cases must use only their supplied account and scope observations.'
        )
        Write-Host ('PASS unpacked package named nondelegable direct C# evaluator ' + $count)
    }
    else {
        Assert-NamedNondelegableDenial $analyzer $plan $observedAt
        $count++
        Write-Host ('PASS unpacked package named nondelegable Plan and Scan ' + $count)
    }
}
