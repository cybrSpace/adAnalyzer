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
                default { [datetimeoffset]'2030-01-02T10:05:00Z' }
            }
            $when = $earliest.AddSeconds(4)
            $window = [ADAnalyzer.Assessment.ObservationWindow]::new($earliest, $earliest.AddSeconds(8))
            $binding = if ($kind -ceq 'BorrowedReceipt') { $State.PriorRequest } else { $Request }
            $readerView = if ($kind -ceq 'OtherView') { 'another-view' } else { 'reader-fixture-a' }
            $observationId = if ($kind -ceq 'RepeatedObservation') {
                'run-original/collection-original/v1'
            }
            else {
                'fresh-' + $kind
            }
            $receipt = if ($kind -cne 'NoReceipt' -and $kind -cne 'NativeVisibility') {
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
        }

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
