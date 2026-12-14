function Invoke-NextLogonPasswordChangeFixture([hashtable]$Fixture, [string]$RepositoryRoot) {
    $rule = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
    $subject = [guid]'01234567-89ab-4def-8080-28292a5cff00'
    $other = [guid]'12345678-90ab-4cde-8790-123456789abc'
    $observed = [datetimeoffset]'2030-04-01T12:00:00+00:00'
    $standardProperties = 'objectGUID', 'userAccountControl', 'objectClass', 'objectCategory', 'distinguishedName'
    $expectedProperties = $standardProperties + 'pwdLastSet'
    $expectedFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'

    $profile = New-AccountFixtureProfile
    $defaultPlan = (New-ADAnalyzer -DirectoryProfile $profile).Assessment.Plan()
    Assert-AccountFixture (($defaultPlan.UserRequest.Properties -join '|') -ceq ($standardProperties -join '|')) (
        'The default Password never expires request acquired an additional field.'
    )
    $profile.Remove('AllowPasswordNeverExpires')
    $profile.RuleId = $rule
    foreach ($invalidSubject in $null, [guid]::Empty) {
        $profile.SubjectGuid = $invalidSubject
        $failure = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $profile
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'SubjectGuid') (
            'The next-logon rule accepted an unbound subject.'
        )
    }
    $profile.SubjectGuid = $subject
    $operations = (New-ADAnalyzer -DirectoryProfile $profile).Assessment
    $plan = $operations.Plan()
    Assert-AccountFixture ($plan.Profile.RuleId -ceq $rule -and $Fixture.Trace.Count -eq 0 -and
        $Fixture.AmbientAttempts.Count -eq 0 -and $plan.UserRequest.PopulationFilter -ceq $expectedFilter -and
        ($plan.UserRequest.Properties -join '|') -ceq ($expectedProperties -join '|')) (
        'The adopted next-logon Plan failed to retain the explicit subject, request, or no-read boundary.'
    )
    $Fixture.Allowed[1].PopulationFilter = $expectedFilter
    $Fixture.Allowed[1].Properties = $expectedProperties
    Invoke-AssessmentFixtureCalibration

    $cases = [ordered]@{
        Zero = @{ Value = [long]0; Outcome = 'Finding'; Reason = 'PasswordChangePendingAtNextLogon' }
        Dated = @{ Value = [long]133485408000000000; Outcome = 'ScopedNonfinding'; Reason = 'PasswordLastSetDated' }
        NoExpiry = @{ Value = [long]0; Control = 66048; Outcome = 'ScopedNonfinding'; Reason = 'PasswordNeverExpiresOverridesNextLogonChange' }
        Disabled = @{ Value = [long]0; Control = 514; Outcome = 'NotApplicable'; Reason = 'AccountDisabled' }
        PartialZero = @{ Value = [long]0; Partial = $true; Outcome = 'Unknown'; Reason = 'PageIncomplete' }
        UnverifiedZero = @{ Value = [long]0; Unverified = $true; Outcome = 'Unknown'; Reason = 'ReaderViewUnverified' }
        Missing = @{ LegacyConstructor = $true; Outcome = 'Unknown'; Reason = 'PasswordLastSetMissing' }
        MissingControl = @{ Value = [long]0; Control = $null; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing' }
        NumericText = @{ Value = '0'; Outcome = 'Unknown'; Reason = 'PasswordLastSetInvalid' }
        Fractional = @{ Value = 0.5; Outcome = 'Unknown'; Reason = 'PasswordLastSetInvalid' }
        Boolean = @{ Value = $false; Outcome = 'Unknown'; Reason = 'PasswordLastSetInvalid' }
        Negative = @{ Value = [long]-1; Outcome = 'Unknown'; Reason = 'PasswordLastSetInvalid' }
        OutOfRange = @{ Value = [long]::MaxValue; Outcome = 'Unknown'; Reason = 'PasswordLastSetInvalid' }
        Array = @{ Value = [long[]]@(0); Outcome = 'Unknown'; Reason = 'PasswordLastSetInvalid' }
        WrongSubject = @{ Value = [long]0; WrongSubject = $true; Outcome = 'Unknown'; Reason = 'SubjectIdentityMismatch' }
    }
    $evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
    $recorded = [ordered]@{
        Zero = $null
        Dated = $null
        NoExpiry = $null
        Disabled = $null
        PartialZero = $null
        UnverifiedZero = $null
        Missing = $null
        NumericText = $null
    }
    foreach ($name in $cases.Keys) {
        Reset-AssessmentFixtureObserver
        $expected = $cases[$name]
        $guid = if ($expected.WrongSubject) { $other } else { $subject }
        $control = if ($expected.ContainsKey('Control')) { $expected.Control } else { 512 }
        $row = if ($expected.LegacyConstructor) {
            [ADAnalyzer.Assessment.UserRecord]::new($guid, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', $control)
        }
        else {
            [ADAnalyzer.Assessment.UserRecord]::new(
                $guid, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', $control, $expected.Value
            )
        }
        $reader = -not $expected.Unverified
        $terminal = -not $expected.Partial
        $direct = $evaluator.Evaluate($plan, $row, $reader, $terminal)
        Assert-AccountFixture ($Fixture.Trace.Count -eq 0) 'Direct next-logon evaluation attempted a provider read.'
        $Fixture.Response = 'SelectedFixture'
        $Fixture.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
            [ADAnalyzer.Assessment.UserRecord[]]@($row), $true, $terminal, $reader, $observed
        )
        $scan = $operations.Scan($plan, $Fixture.Credential)
        $coverage = if ($expected.Outcome -ceq 'Unknown') { 'Limited' } else { 'Complete' }
        $expectedGuid = if (-not $expected.WrongSubject) { $subject }
        Assert-AccountFixture ($scan.Status -ceq $coverage -and $scan.ObservedAt.EqualsExact($observed) -and
            [object]::ReferenceEquals($scan.Plan, $plan) -and $scan.Results.Count -eq 1 -and
            $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0) (
            "Next-logon Scan exceeded or missed the exact evidence boundary for $name."
        )
        foreach ($result in $direct, $scan.Results[0]) {
            Assert-AccountFixture ($result.Outcome -ceq $expected.Outcome -and $result.Reason -ceq $expected.Reason -and
                $result.ObjectGuid -eq $expectedGuid -and $null -eq $result.PasswordNeverExpires) (
                "The qualified next-logon outcome or reason differed for $name."
            )
        }
        if ($recorded.Contains($name)) {
            $recorded[$name] = $scan
        }
    }

    $row = [ADAnalyzer.Assessment.UserRecord]::new(
        $subject, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 512, [long]0
    )
    $Fixture.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
        [ADAnalyzer.Assessment.UserRecord[]]@($row, $row), $true, $true, $true, $observed
    )
    $checks = @(
        @{ Provider = 'SelectedFixture'; Reads = 2; Reason = 'SubjectIdentityAmbiguous' }
        @{ Provider = 'Denied'; Reads = 2; Reason = 'DirectoryReadDenied' }
        @{ Provider = 'DifferentDirectory'; Reads = 1; Reason = 'DirectoryIdentityMismatch' }
    )
    foreach ($check in $checks) {
        Reset-AssessmentFixtureObserver
        $Fixture.Response = $check.Provider
        $scan = $operations.Scan($plan, $Fixture.Credential)
        Assert-AccountFixture ($scan.Status -ceq 'Limited' -and $scan.Results.Count -eq 1 -and
            $scan.Results[0].Outcome -ceq 'Unknown' -and $scan.Results[0].Reason -ceq $check.Reason -and
            $Fixture.Trace.Count -eq $check.Reads -and $Fixture.ResponseCount -eq $check.Reads -and
            $Fixture.AmbientAttempts.Count -eq 0) (
            "The next-logon Scan accepted or exceeded incomplete evidence from $($check.Provider)."
        )
        $failure = $null
        try {
            $null = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $subject, 'unobserved-subject', 'evidence-v1')
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($failure -is [ArgumentException] -and
            $Fixture.Trace.Count -eq $check.Reads -and $Fixture.AmbientAttempts.Count -eq 0
        ) "Next-logon preparation admitted missing subject evidence or retried $($check.Provider)."
    }
    'PASS unpacked package named next-logon change Scan and direct evaluator ' + ($cases.Count + $checks.Count)

    Test-PreparedNextLogonEvidence $RepositoryRoot $Fixture $recorded $other
}

function Test-PreparedNextLogonEvidence {
    param($RepositoryRoot, $Fixture, $Scans, [guid]$WrongSubject)

    $root = Join-Path ([IO.Path]::GetTempPath()) ('next-logon-evidence-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($root)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        Reset-AssessmentFixtureObserver
        $digests = [Collections.Generic.List[string]]::new()
        foreach ($name in $Scans.Keys) {
            $scan = $Scans[$name]
            $account = $scan.Results[0]
            $document = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $account.ObjectGuid, 'next-logon-' + $name, 'evidence-v1')
            $repeated = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $account.ObjectGuid, 'next-logon-' + $name, 'evidence-v1')
            $bytes = $document.GetBytes()
            $json = [Text.Encoding]::UTF8.GetString($bytes)
            $fields = ConvertFrom-Json $json
            $digest = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
            Assert-AccountFixture ($document.Sha256 -ceq $digest -and $repeated.Sha256 -ceq $digest -and
                $fields.ruleId -ceq 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING' -and
                $fields.ruleVersion -ceq 'next-logon-recorded-v1' -and
                $fields.subjectGuid -ceq $account.ObjectGuid.ToString('D') -and
                [guid]$fields.recordedEvaluationId -ne [guid]::Empty -and
                $fields.recordedOutcome -ceq $account.Outcome -and $fields.recordedReason -ceq $account.Reason -and
                $fields.recordedCoverage -ceq $scan.Status -and [object]::Equals($fields.enabled, $account.Enabled) -and
                $null -eq $fields.flagSet -and $json -cnotmatch '(?i)"(?:pwdLastSet|passwordLastSet|userAccountControl|readerIdentity)"\s*:' -and
                $json -cnotmatch '133485408000000000|reader-fixture-a@'
            ) "The recorded bytes did not preserve the issued decision or excluded facts for $name."
            [IO.File]::WriteAllBytes((Join-Path $root ($name + '.json')), $bytes)
            $digests.Add($digest)
            if ($name -ceq 'Zero') {
                $changed = $json.Replace('"ruleVersion":"next-logon-recorded-v1"', '"ruleVersion":"foreign-recorded-v1"')
                Assert-AccountFixture ($changed -cne $json) 'The conflict control did not replace the record version.'
                $conflict = [Text.Encoding]::UTF8.GetBytes($changed)
                [IO.File]::WriteAllBytes((Join-Path $root 'ConflictingVersion.json'), $conflict)
                $conflictDigest = [BitConverter]::ToString($hash.ComputeHash($conflict)).Replace('-', '').ToLowerInvariant()
            }
        }
        $failure = $null
        try {
            $null = [ADAnalyzer.Assessment.Documents]::Prepare($Scans.Zero, $WrongSubject, 'foreign-subject', 'evidence-v1')
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'subject' -and
            $Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0) (
            'Recorded preparation accepted an unissued subject or attempted additional collection.'
        )
        $digests.Add($conflictDigest)

        $cold = Join-Path $PSScriptRoot 'PreparedNextLogonEvidenceColdFixture.ps1'
        $engine = (Get-Process -Id $PID).Path
        $arguments = @(
            '-NoLogo'
            '-NoProfile'
            '-NonInteractive'
            '-File'
            $cold
            '-RepositoryRoot'
            $RepositoryRoot
            '-Directory'
            $root
            '-ApprovedDigests'
            ($digests -join ',')
        )
        $output = @(& $engine @arguments)
        Assert-AccountFixture ($LASTEXITCODE -eq 0 -and
            @($output | Where-Object { $_ -ceq 'PASS cold recorded next-logon admission and reporting 8' }).Count -eq 1
        ) 'Fresh package evidence did not prove recorded-only next-logon reporting.'
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            Assert-AccountFixture (@($output | Where-Object {
                        $_ -ceq 'PASS Windows recorded-report launcher for issued next-logon evidence'
                    }).Count -eq 1) 'The supported Windows recorded-report launcher did not read the next-logon artifact.'
        }
        $output
    }
    finally {
        $hash.Dispose()
        [IO.Directory]::Delete($root, $true)
    }
}
