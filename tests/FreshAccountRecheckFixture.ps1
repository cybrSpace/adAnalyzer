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
