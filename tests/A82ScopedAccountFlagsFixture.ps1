# Loaded explicitly by the D38 fixture after installing its existing provider-only observer.
function New-A82FixtureSelection([string]$RuleId) {
    Reset-D38Observer
    $definition = New-D38Profile
    if ($RuleId -cne 'ACCOUNT.PASSWORD_NEVER_EXPIRES') {
        $definition.RuleId = $RuleId
        $definition.Remove('AllowPasswordNeverExpires')
    }
    $analyzer = New-ADAnalyzer -DirectoryProfile $definition
    $plan = $analyzer.Assessment.Plan()
    Assert-D38 ($null -ne $plan -and $plan.Profile.RuleId -ceq $RuleId -and
        $plan.Profile.CheckId -ceq 'check-d38-fixture' -and $plan.Profile.ScopeId -ceq $script:D38State.Scope -and
        $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
        $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and $plan.UserRequest.PageSize -eq 4 -and
        $script:D38State.Trace.Count -eq 0 -and $script:D38State.ResponseCount -eq 0 -and
        $script:D38State.AmbientAttempts.Count -eq 0) (
        "The selected Plan must keep the opaque check instance, exact scope, and zero provider attempts for $RuleId."
    )
    [pscustomobject]@{ Analyzer = $analyzer; Plan = $plan }
}

function New-A82FixtureAccount([guid]$Identity, [string]$DistinguishedName, $Control) {
    [ADAnalyzer.Assessment.ScopedUserRecord]::new(
        $Identity, $DistinguishedName, $script:D38State.ObjectClasses, 'person', $Control
    )
}

function Invoke-A82FixtureScan($Selection, [object[]]$Rows, [datetimeoffset]$ObservedAt, [string]$Status) {
    Reset-D38Observer
    $script:D38State.Response = 'A82Fixture'
    $script:D38State.A82Page = [ADAnalyzer.Assessment.ScopedUserPage]::new(
        [ADAnalyzer.Assessment.ScopedUserRecord[]]$Rows, $true, $true, $true, $ObservedAt
    )
    $scan = $Selection.Analyzer.Assessment.Scan($Selection.Plan, $script:D38State.Credential)
    Assert-D38 ($script:D38State.Trace.Count -eq 2 -and $script:D38State.ResponseCount -eq 2 -and
        $script:D38State.Trace[0].Disposition -ceq 'Allowed' -and
        $script:D38State.Trace[1].Disposition -ceq 'Allowed' -and
        $script:D38State.AmbientAttempts.Count -eq 0) (
        'A selected account flag must use the existing independently checked directory requests exactly once.'
    )
    Assert-D38 ([object]::ReferenceEquals($scan.Plan, $Selection.Plan) -and
        $scan.ObservedAt -eq $ObservedAt -and $scan.Results.Count -eq $Rows.Count -and
        $scan.Status -ceq $Status) (
        'The selected Scan must preserve the approved plan, observation time, subject count and coverage.'
    )
    $scan
}

function Assert-A82FixtureDecision($Result, [guid]$Identity, [string]$Outcome, [string]$Reason) {
    Assert-D38Outcome $Result $Outcome
    Assert-D38 ($Result.GetType().Assembly -eq [ADAnalyzer.Assessment.AccountSettingEvaluator].Assembly -and
        $Result.ObjectGuid -eq $Identity -and $Result.Reason -ceq $Reason -and
        $null -eq $Result.PasswordNeverExpires) (
        'The owning C# result must retain the exact subject and reason without projecting another flag as PasswordNeverExpires.'
    )
    if ($Outcome -in 'Finding', 'ScopedNonfinding') {
        Assert-D38 ($Result.Enabled -eq $true) 'The selected observation must describe the explicitly eligible enabled subject.'
    }
}

function Invoke-A82ScopedAccountFlagsFixture([string]$Case) {
    Assert-D38 ($null -eq ('ADAnalyzer.Assessment.AccountSettingEvaluator' -as [type])) (
        'The selected A82 profile must trigger fresh packaged first use of the C# evaluator.'
    )
    # A82-selected-account-oracle.json uses independently recorded synthetic flag cases.
    # The explicit decimal observations and outcomes below do not use the candidate's mask table.
    $rules = @(
        @{
            Id = 'A82.ACCOUNT.PASSWORD_NOT_REQUIRED'
            SetControl = 544
            SetReason = 'PasswordNotRequiredSet'
            ClearReason = 'PasswordNotRequiredClear'
        }
        @{
            Id = 'A82.ACCOUNT.REVERSIBLE_STORAGE_FLAG'
            SetControl = 640
            SetReason = 'ReversibleStorageAccountFlagSet'
            ClearReason = 'ReversibleStorageAccountFlagClear'
        }
        @{
            Id = 'A82.KERBEROS.DES_ONLY'
            SetControl = 2097664
            SetReason = 'DesOnlySet'
            ClearReason = 'DesOnlyClear'
        }
        @{
            Id = 'A82.KERBEROS.PREAUTH_NOT_REQUIRED'
            SetControl = 4194816
            SetReason = 'PreauthenticationNotRequiredSet'
            ClearReason = 'PreauthenticationNotRequiredClear'
        }
    )
    $identity = $script:D38State.UserId
    $userDn = $script:D38State.UserDn
    $siblingDn = 'CN=Other User,OU=Sibling,DC=fixture,DC=invalid'
    $observedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    $count = 0
    foreach ($rule in $rules) {
        $selection = New-A82FixtureSelection $rule.Id
        if ($Case -ceq 'A82Packaged' -and $count -eq 0) {
            Invoke-D38Calibration
        }
        $cases = @(
            @{ Control = $rule.SetControl; Outcome = 'Finding'; Reason = $rule.SetReason; Status = 'Complete' }
            @{ Control = 66048; Outcome = 'ScopedNonfinding'; Reason = $rule.ClearReason; Status = 'Complete' }
            @{ Control = $null; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing'; Status = 'Limited' }
        )
        if ($Case -ceq 'A82Direct') {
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
            $row = New-A82FixtureAccount $identity $dn $probe.Control
            if ($Case -ceq 'A82Direct') {
                $result = $evaluator.Evaluate($selection.Plan, $row, $true, (-not $probe.Nonterminal))
            }
            else {
                $scan = Invoke-A82FixtureScan $selection @($row) $observedAt $probe.Status
                $result = $scan.Results[0]
                if ($probe.Outcome -ceq 'ScopedNonfinding') {
                    Assert-D38 ($scan.ObservedAt -gt $priorScan.ObservedAt -and
                        $result.ObjectGuid -eq $priorScan.Results[0].ObjectGuid) (
                        'A later explicit clear must refer to the same scoped synthetic subject.'
                    )
                }
                $priorScan = $scan
            }
            Assert-A82FixtureDecision $result $identity $probe.Outcome $probe.Reason
            $observedAt = $observedAt.AddMinutes(1)
            $count++
        }
        if ($Case -ceq 'A82Direct') {
            Assert-D38 ($script:D38State.Trace.Count -eq 0 -and $script:D38State.AmbientAttempts.Count -eq 0) (
                'The selected direct C# outcomes must use the supplied rows only.'
            )
        }
    }

    Reset-D38Observer
    $unsupported = New-D38Profile
    $unsupported.RuleId = 'A82.UNREGISTERED'
    $unsupported.Remove('AllowPasswordNeverExpires')
    $failure = $null
    try {
        $null = New-ADAnalyzer -DirectoryProfile $unsupported
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-D38 ($failure -is [System.ArgumentException] -and $failure.ParamName -ceq 'RuleId' -and
        $script:D38State.Trace.Count -eq 0 -and $script:D38State.ResponseCount -eq 0 -and
        $script:D38State.AmbientAttempts.Count -eq 0) (
        'An unregistered predicate must fail at profile admission while retaining an independent configured CheckId.'
    )

    $default = New-A82FixtureSelection 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
    # All four A82 flags are set and the D38 flag is clear. The default still delivers only D38.
    $defaultRow = New-A82FixtureAccount $identity $userDn 6292128
    if ($Case -ceq 'A82Direct') {
        $defaultResult = $evaluator.Evaluate($default.Plan, $defaultRow, $true, $true)
        Assert-D38 ($script:D38State.Trace.Count -eq 0 -and $script:D38State.AmbientAttempts.Count -eq 0) (
            'The default direct check acquired extra evidence.'
        )
    }
    else {
        $defaultResult = (Invoke-A82FixtureScan $default @($defaultRow) $observedAt 'Complete').Results[0]
    }
    Assert-D38Outcome $defaultResult 'ScopedNonfinding'
    Assert-D38 ($defaultResult.ObjectGuid -eq $identity -and $defaultResult.Reason -ceq 'PasswordNeverExpiresClear' -and
        $defaultResult.PasswordNeverExpires -eq $false) (
        'An omitted RuleId changed D38 or interpreted an unselected A82 flag.'
    )
    $count++

    if ($Case -ceq 'A82Packaged') {
        # One configured rule yields three independently identified decisions within the bounded page.
        $rule = $rules[0]
        $mixedSelection = New-A82FixtureSelection $rule.Id
        $clearId = [guid]'22222222-2222-4222-8222-222222222222'
        $missingId = [guid]'33333333-3333-4333-8333-333333333333'
        $rows = @(
            (New-A82FixtureAccount $identity $userDn $rule.SetControl)
            (New-A82FixtureAccount $clearId ('CN=Clear Fixture User,' + $script:D38State.SearchBase) 66048)
            (New-A82FixtureAccount $missingId ('CN=Missing Fixture User,' + $script:D38State.SearchBase) $null)
        )
        $mixed = Invoke-A82FixtureScan $mixedSelection $rows ($observedAt.AddMinutes(1)) 'Limited'
        Assert-D38 ($mixed.Plan.Profile.RuleId -ceq $rule.Id -and
            $mixed.Plan.Profile.CheckId -ceq 'check-d38-fixture' -and $mixed.Results.Count -eq 3) (
            'One configured instance must retain the three distinct eligible subject observations.'
        )
        Assert-A82FixtureDecision $mixed.Results[0] $identity 'Finding' $rule.SetReason
        Assert-A82FixtureDecision $mixed.Results[1] $clearId 'ScopedNonfinding' $rule.ClearReason
        Assert-A82FixtureDecision $mixed.Results[2] $missingId 'Unknown' 'UserAccountControlMissing'
        $count++
        Write-Host ('PASS unpacked package A82 selected Plan and Scan {0}' -f $count)
    }
    else {
        Write-Host ('PASS unpacked package A82 direct C# evaluator {0}' -f $count)
    }
}
