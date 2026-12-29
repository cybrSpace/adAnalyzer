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
    Assert-AccountFixtureEvaluatorLoad 'The selected account flag profile started with an unexpected evaluator.'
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
    Assert-AccountFixtureEvaluatorLoad 'The named profile started with an unexpected evaluator.'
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
    Assert-AccountFixtureEvaluatorLoad 'The configured profile started with an unexpected evaluator.'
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
