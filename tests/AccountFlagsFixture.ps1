# Loaded explicitly by the account assessment fixture after installing its existing provider-only observer.
function New-AccountFixtureSelection([string]$RuleId) {
    Reset-AssessmentFixtureObserver
    $definition = New-AccountFixtureProfile
    if ($RuleId -cne 'ACCOUNT.PASSWORD_NEVER_EXPIRES') {
        $definition.RuleId = $RuleId
        $definition.Remove('AllowPasswordNeverExpires')
    }
    $analyzer = New-ADAnalyzer -DirectoryProfile $definition
    $plan = $analyzer.Assessment.Plan()
    Assert-AccountFixture ($null -ne $plan -and $plan.Profile.RuleId -ceq $RuleId -and
        $plan.Profile.CheckId -ceq 'check-account-fixture' -and $plan.Profile.ScopeId -ceq $script:AssessmentFixtureState.Scope -and
        $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
        $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and $plan.UserRequest.PageSize -eq 4 -and
        $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        "The selected Plan must keep the opaque check instance, exact scope, and zero provider attempts for $RuleId."
    )
    [pscustomobject]@{ Analyzer = $analyzer; Plan = $plan }
}

function New-AccountFixtureUser([guid]$Identity, [string]$DistinguishedName, $Control) {
    [ADAnalyzer.Assessment.UserRecord]::new(
        $Identity, $DistinguishedName, $script:AssessmentFixtureState.ObjectClasses, 'person', $Control
    )
}

function Invoke-AccountFlagsFixtureScan($Selection, [object[]]$Rows, [datetimeoffset]$ObservedAt, [string]$Status) {
    Reset-AssessmentFixtureObserver
    $script:AssessmentFixtureState.Response = 'SelectedFixture'
    $script:AssessmentFixtureState.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
        [ADAnalyzer.Assessment.UserRecord[]]$Rows, $true, $true, $true, $ObservedAt
    )
    $scan = $Selection.Analyzer.Assessment.Scan($Selection.Plan, $script:AssessmentFixtureState.Credential)
    Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 2 -and $script:AssessmentFixtureState.ResponseCount -eq 2 -and
        $script:AssessmentFixtureState.Trace[0].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.Trace[1].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'A selected account flag must use the existing independently checked directory requests exactly once.'
    )
    Assert-AccountFixture ([object]::ReferenceEquals($scan.Plan, $Selection.Plan) -and
        $scan.ObservedAt -eq $ObservedAt -and $scan.Results.Count -eq $Rows.Count -and
        $scan.Status -ceq $Status) (
        'The selected Scan must preserve the approved plan, observation time, subject count and coverage.'
    )
    $scan
}

function Assert-AccountFlagsFixtureDecision($Result, [guid]$Identity, [string]$Outcome, [string]$Reason) {
    Assert-AccountOutcome $Result $Outcome
    Assert-AccountFixture ($Result.GetType().Assembly -eq [ADAnalyzer.Assessment.AccountSettingEvaluator].Assembly -and
        $Result.ObjectGuid -eq $Identity -and $Result.Reason -ceq $Reason -and
        $null -eq $Result.PasswordNeverExpires) (
        'The owning C# result must retain the exact subject and reason without projecting another flag as PasswordNeverExpires.'
    )
    if ($Outcome -in 'Finding', 'ScopedNonfinding') {
        Assert-AccountFixture ($Result.Enabled -eq $true) 'The selected observation must describe the explicitly eligible enabled subject.'
    }
}

function Invoke-AccountFlagsFixture([string]$Case) {
    Assert-AccountFixture ($null -eq ('ADAnalyzer.Assessment.AccountSettingEvaluator' -as [type])) (
        'The selected account flag profile must trigger fresh packaged first use of the C# evaluator.'
    )
    # A82-selected-account-oracle.json uses independently recorded synthetic flag cases.
    # The explicit decimal observations and outcomes below do not use the candidate's mask table.
    $rules = @(
        @{
            Id = 'ACCOUNT.PASSWORD_NOT_REQUIRED'
            SetControl = 544
            SetReason = 'PasswordNotRequiredSet'
            ClearReason = 'PasswordNotRequiredClear'
        }
        @{
            Id = 'ACCOUNT.REVERSIBLE_STORAGE_FLAG'
            SetControl = 640
            SetReason = 'ReversibleStorageAccountFlagSet'
            ClearReason = 'ReversibleStorageAccountFlagClear'
        }
        @{
            Id = 'KERBEROS.DES_ONLY'
            SetControl = 2097664
            SetReason = 'DesOnlySet'
            ClearReason = 'DesOnlyClear'
        }
        @{
            Id = 'KERBEROS.PREAUTH_NOT_REQUIRED'
            SetControl = 4194816
            SetReason = 'PreauthenticationNotRequiredSet'
            ClearReason = 'PreauthenticationNotRequiredClear'
        }
    )
    $identity = $script:AssessmentFixtureState.UserId
    $userDn = $script:AssessmentFixtureState.UserDn
    $siblingDn = 'CN=Other User,OU=Sibling,DC=fixture,DC=invalid'
    $observedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    $count = 0
    foreach ($rule in $rules) {
        $selection = New-AccountFixtureSelection $rule.Id
        if ($Case -ceq 'AccountFlagsPackaged' -and $count -eq 0) {
            Invoke-AssessmentFixtureCalibration
        }
        $cases = @(
            @{ Control = $rule.SetControl; Outcome = 'Finding'; Reason = $rule.SetReason; Status = 'Complete' }
            @{ Control = 66048; Outcome = 'ScopedNonfinding'; Reason = $rule.ClearReason; Status = 'Complete' }
            @{ Control = $null; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing'; Status = 'Limited' }
        )
        if ($Case -ceq 'AccountFlagsDirect') {
            $evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
            $cases += @(
                @{ Control = 'fixture-invalid'; Outcome = 'Unknown'; Reason = 'UserAccountControlInvalid' }
                @{ Control = $rule.SetControl; Outcome = 'Unknown'; Reason = 'SubjectOutOfScope'; Dn = $siblingDn }
                @{ Control = 66048; Outcome = 'Unknown'; Reason = 'PageIncomplete'; Nonterminal = $true }
            )
        }

        $priorScan = $null
        foreach ($probe in $cases) {
            $dn = if ($probe.ContainsKey('Dn')) { $probe.Dn } else { $userDn }
            $row = New-AccountFixtureUser $identity $dn $probe.Control
            if ($Case -ceq 'AccountFlagsDirect') {
                $result = $evaluator.Evaluate($selection.Plan, $row, $true, (-not $probe.Nonterminal))
            }
            else {
                $scan = Invoke-AccountFlagsFixtureScan $selection @($row) $observedAt $probe.Status
                $result = $scan.Results[0]
                if ($probe.Outcome -ceq 'ScopedNonfinding') {
                    Assert-AccountFixture ($scan.ObservedAt -gt $priorScan.ObservedAt -and
                        $result.ObjectGuid -eq $priorScan.Results[0].ObjectGuid) (
                        'A later explicit clear must refer to the same scoped synthetic subject.'
                    )
                }
                $priorScan = $scan
            }
            Assert-AccountFlagsFixtureDecision $result $identity $probe.Outcome $probe.Reason
            $observedAt = $observedAt.AddMinutes(1)
            $count++
        }
        if ($Case -ceq 'AccountFlagsDirect') {
            Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
                'The selected direct C# outcomes must use the supplied rows only.'
            )
        }
    }

    Reset-AssessmentFixtureObserver
    $unsupported = New-AccountFixtureProfile
    $unsupported.RuleId = 'ACCOUNT.UNREGISTERED'
    $unsupported.Remove('AllowPasswordNeverExpires')
    $failure = $null
    try {
        $null = New-ADAnalyzer -DirectoryProfile $unsupported
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-AccountFixture ($failure -is [System.ArgumentException] -and $failure.ParamName -ceq 'RuleId' -and
        $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.ResponseCount -eq 0 -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'An unregistered predicate must fail at profile admission while retaining an independent configured CheckId.'
    )

    $default = New-AccountFixtureSelection 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
    # All four selected flags are set and the password expiry flag is clear. The default still evaluates password expiry alone.
    $defaultRow = New-AccountFixtureUser $identity $userDn 6292128
    if ($Case -ceq 'AccountFlagsDirect') {
        $defaultResult = $evaluator.Evaluate($default.Plan, $defaultRow, $true, $true)
        Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
            'The default direct check acquired extra evidence.'
        )
    }
    else {
        $defaultResult = (Invoke-AccountFlagsFixtureScan $default @($defaultRow) $observedAt 'Complete').Results[0]
    }
    Assert-AccountOutcome $defaultResult 'ScopedNonfinding'
    Assert-AccountFixture ($defaultResult.ObjectGuid -eq $identity -and $defaultResult.Reason -ceq 'PasswordNeverExpiresClear' -and
        $defaultResult.PasswordNeverExpires -eq $false) (
        'An omitted RuleId changed password expiry or interpreted an unselected flag.'
    )
    $count++

    if ($Case -ceq 'AccountFlagsPackaged') {
        # One configured rule yields three independently identified decisions within the bounded page.
        $rule = $rules[0]
        $mixedSelection = New-AccountFixtureSelection $rule.Id
        $clearId = [guid]'22222222-2222-4222-8222-222222222222'
        $missingId = [guid]'33333333-3333-4333-8333-333333333333'
        $rows = @(
            (New-AccountFixtureUser $identity $userDn $rule.SetControl)
            (New-AccountFixtureUser $clearId ('CN=Clear Fixture User,' + $script:AssessmentFixtureState.SearchBase) 66048)
            (New-AccountFixtureUser $missingId ('CN=Missing Fixture User,' + $script:AssessmentFixtureState.SearchBase) $null)
        )
        $mixed = Invoke-AccountFlagsFixtureScan $mixedSelection $rows ($observedAt.AddMinutes(1)) 'Limited'
        Assert-AccountFixture ($mixed.Plan.Profile.RuleId -ceq $rule.Id -and
            $mixed.Plan.Profile.CheckId -ceq 'check-account-fixture' -and $mixed.Results.Count -eq 3) (
            'One configured instance must retain the three distinct eligible subject observations.'
        )
        Assert-AccountFlagsFixtureDecision $mixed.Results[0] $identity 'Finding' $rule.SetReason
        Assert-AccountFlagsFixtureDecision $mixed.Results[1] $clearId 'ScopedNonfinding' $rule.ClearReason
        Assert-AccountFlagsFixtureDecision $mixed.Results[2] $missingId 'Unknown' 'UserAccountControlMissing'
        $count++
        Write-Host ('PASS unpacked package account flags Plan and Scan {0}' -f $count)
    }
    else {
        Write-Host ('PASS unpacked package account flags direct C# evaluator {0}' -f $count)
    }
}
