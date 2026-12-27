function Invoke-PreparedAccountEvidenceFixture {
    param(
        [string]$RepositoryRoot,
        [hashtable]$Fixture,
        [string]$Loader
    )

    $profileData = New-AccountFixtureProfile
    $operations = (New-ADAnalyzer -DirectoryProfile $profileData).Assessment
    $plan = $operations.Plan()
    Invoke-AssessmentFixtureCalibration
    $observed = [datetimeoffset]::ParseExact(
        '2030-01-02T10:00:04.0000000+00:00', 'o', [Globalization.CultureInfo]::InvariantCulture
    )
    $selected = [guid]'11111111-1111-4111-8111-111111111111'
    $artifactId = 'prepared-account'
    $version = 'v1'
    $fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('prepared-account-' + [guid]::NewGuid().ToString('D'))
    $null = [IO.Directory]::CreateDirectory($fixtureRoot)

    function Get-PreparedFixtureDigest([byte[]]$Bytes) {
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
        }
        finally {
            $hash.Dispose()
        }
    }

    try {
        $expected = [ordered]@{
            Clear = @('Complete', 'ScopedNonfinding', 'PasswordNeverExpiresClear', $true, $true, $false)
            Mixed = @('Limited', 'ScopedNonfinding', 'PasswordNeverExpiresClear', $true, $true, $false)
            Unavailable = @('Limited', 'Unknown', 'UserAccountControlMissing', $true, $true, $null)
            Partial = @('Limited', 'Unknown', 'PageIncomplete', $true, $false, $false)
            Unverified = @('Limited', 'Unknown', 'ReaderViewUnverified', $false, $false, $false)
        }
        foreach ($mode in $expected.Keys) {
            Reset-AssessmentFixtureObserver
            $Fixture.ObservedAt = $observed
            $Fixture.Response = $mode
            if ($mode -in 'Mixed', 'Partial', 'Unverified') {
                $rows = [Collections.Generic.List[ADAnalyzer.Assessment.UserRecord]]::new()
                $rows.Add([ADAnalyzer.Assessment.UserRecord]::new(
                    $selected, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 512
                ))
                if ($mode -ceq 'Mixed') {
                    $rows.Add([ADAnalyzer.Assessment.UserRecord]::new(
                        [guid]'22222222-2222-4222-8222-222222222222', ('CN=Other Fixture User,' + $Fixture.SearchBase),
                        $Fixture.ObjectClasses, 'person', $null
                    ))
                }
                $Fixture.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
                    $rows.ToArray(), $true, ($mode -ceq 'Mixed'), ($mode -cne 'Unverified'), $observed
                )
                $Fixture.Response = 'SelectedFixture'
            }

            $evidence = $operations.Collect($plan, $Fixture.Credential)
            $scan = $operations.Evaluate($plan, $evidence)
            if ($mode -ceq 'Clear') {
                $clearScan = $scan
            }
            if ($mode -ceq 'Mixed') {
                Assert-AccountFixture ($scan.Status -ceq 'Limited' -and $scan.Results.Count -eq 2 -and
                    $scan.Results[0].ObjectGuid -eq $selected -and $scan.Results[0].Outcome -ceq 'ScopedNonfinding' -and
                    $scan.Results[1].ObjectGuid -eq [guid]'22222222-2222-4222-8222-222222222222' -and
                    $scan.Results[1].Outcome -ceq 'Unknown' -and $scan.Results[1].Reason -ceq 'UserAccountControlMissing') (
                    'The mixed page did not contain one clear and one inconclusive in-scope account.'
                )
            }
            $content = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $selected, $artifactId, $version)
            $bytes = $content.GetBytes()
            $digest = Get-PreparedFixtureDigest $bytes
            $decoded = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes))
            $coverage, $outcome, $reason, $verified, $terminal, $flag = $expected[$mode]
            Assert-AccountFixture ($content.ArtifactId -ceq $artifactId -and $content.ArtifactVersion -ceq $version -and
                $content.Sha256 -ceq $digest -and $bytes.Length -le (64 * 1024) -and
                $decoded.recordedOutcome -ceq $outcome -and $decoded.recordedCoverage -ceq $coverage -and
                $decoded.recordedReason -ceq $reason -and $decoded.readerViewVerified -eq $verified -and
                $decoded.terminalCoverageVerified -eq $terminal -and $decoded.flagSet -eq $flag) (
                'The projection lost the issued decision or changed qualified facts.'
            )
            $properties = @($decoded.PSObject.Properties.Name)
            $restricted = @('readerIdentity', 'recordedFindingId', 'collectionObservationId', 'credential', 'userAccountControl')
            Assert-AccountFixture ($decoded.provenanceIdentifier -match '^capture:[0-9a-f-]{36}$' -and
                [guid]$decoded.recordedEvaluationId -ne [guid]::Empty -and
                @($restricted | Where-Object { $_ -in $properties }).Count -eq 0) (
                'The cold content exposed recheck-only provenance, credentials, or raw account-control values.'
            )

            if ($mode -ceq 'Clear') { $pairClear = $content }
            if ($mode -ceq 'Unavailable') { $pairGap = $content }
            $displayCopy = $content.GetBytes()
            $displayCopy[0] = 0
            $again = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $selected, $artifactId, $version)
            $secondEvaluation = $operations.Evaluate($plan, $evidence)
            $distinct = [ADAnalyzer.Assessment.Documents]::Prepare($secondEvaluation, $selected, $artifactId, $version)
            $distinctView = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($distinct.GetBytes()))
            Assert-AccountFixture ((Get-PreparedFixtureDigest ($content.GetBytes())) -ceq $digest -and
                $again.Sha256 -ceq $digest -and $distinctView.provenanceIdentifier -ceq $decoded.provenanceIdentifier -and
                $distinctView.recordedEvaluationId -cne $decoded.recordedEvaluationId) (
                'A mutable result or repeated projection altered the original capture or issued evaluation identity.'
            )

            $sourcePath = Join-Path $fixtureRoot ($mode + '.json')
            [IO.File]::WriteAllBytes($sourcePath, $bytes)
            $engine = (Get-Process -Id $PID).Path
            $child = Join-Path $PSScriptRoot 'PreparedAccountEvidenceColdFixture.ps1'
            $arguments = @(
                '-NoLogo'
                '-NoProfile'
                '-NonInteractive'
                '-File'
                $child
                '-RepositoryRoot'
                $RepositoryRoot
                '-SourcePath'
                $sourcePath
                '-ExpectedDigest'
                $digest
                '-Case'
                $mode
            )
            $childOutput = @(& $engine @arguments)
            $childExit = $LASTEXITCODE
            $marker = 'PASS detached prepared account evidence cold route ' + $mode
            Assert-AccountFixture ($childExit -eq 0 -and @($childOutput | Where-Object { $_ -ceq $marker }).Count -eq 1 -and
                (Get-PreparedFixtureDigest ([IO.File]::ReadAllBytes($sourcePath))) -ceq $digest -and
                $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0) (
                'The prepared evidence did not pass the cold route, was modified, or triggered extra provider reads.'
            )
        }

        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            # Earlier production original, then two independent later observations kept from the loop above.
            Reset-AssessmentFixtureObserver
            $Fixture.ObservedAt = $observed.AddMinutes(-1)
            $Fixture.Response = 'Set'
            $setScan = $operations.Evaluate($plan, $operations.Collect($plan, $Fixture.Credential))
            $set = [ADAnalyzer.Assessment.Documents]::Prepare($setScan, $selected, $artifactId, 'v0')
            $setBytes = $set.GetBytes()
            $setDigest = Get-PreparedFixtureDigest $setBytes
            Assert-AccountFixture ($setScan.Results.Count -eq 1 -and $setScan.Results[0].Reason -ceq 'PasswordNeverExpiresSet' -and
                $setScan.Results[0].Outcome -ceq 'Finding' -and $set.Sha256 -ceq $setDigest -and
                $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0) (
                'The original finding was not issued by the approved two-read producer.'
            )
            [IO.File]::WriteAllBytes((Join-Path $fixtureRoot 'Set.json'), $setBytes)
            $pairScript = Join-Path $PSScriptRoot 'CompareAccountEvidenceFixture.ps1'
            $pairArguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $pairScript,
                '-RepositoryRoot', $RepositoryRoot, '-PairRoot', $fixtureRoot,
                '-SetDigest', $setDigest, '-SetLength', $setBytes.Length,
                '-ClearDigest', $pairClear.Sha256, '-ClearLength', $pairClear.GetBytes().Length,
                '-GapDigest', $pairGap.Sha256, '-GapLength', $pairGap.GetBytes().Length)
            foreach ($kind in 'Class','Observer') {
                $pairOutput = @(& $engine @pairArguments -PairMode $kind)
                $marker = "PASS paired original admission via $kind"
                Assert-AccountFixture ($LASTEXITCODE -eq 0 -and @($pairOutput | Where-Object { $_ -ceq $marker }).Count -eq 1) (
                    'The fresh comparison did not verify both admitted originals and refusals.'
                )
            }
            $Fixture.ObservedAt = $observed
            'PASS unpacked ' + $Loader + ' prepared originals compared cold via Class with separate attempt observer'
        }

        Reset-AssessmentFixtureObserver
        $escapedPrefix = 'quote" slash\/ object{,} array[] ' + [char]0x00e9 + [char]0x03a9 + [char]::ConvertFromUtf32(0x1f642)
        $boundedArtifactId = $escapedPrefix + ('a' * (1024 - $escapedPrefix.Length))
        $overlongArtifactId = $boundedArtifactId + 'a'
        $bounded = [ADAnalyzer.Assessment.Documents]::Prepare($clearScan, $selected, $boundedArtifactId, $version)
        $boundedBytes = $bounded.GetBytes()
        $boundedDigest = Get-PreparedFixtureDigest $boundedBytes
        $boundedText = [Text.Encoding]::UTF8.GetString($boundedBytes)
        $boundedFields = ConvertFrom-Json $boundedText
        $boundedPath = Join-Path $fixtureRoot 'bounded.json'
        [IO.File]::WriteAllBytes($boundedPath, $boundedBytes)
        $stream = [IO.File]::OpenRead($boundedPath)
        try {
            $failure = $null
            try {
                $null = [ADAnalyzer.Assessment.Documents]::Read(
                    $stream, $boundedPath, $boundedDigest, $overlongArtifactId, $version
                )
            }
            catch {
                $failure = $_.Exception.GetBaseException()
            }
            Assert-AccountFixture ($failure -is [ArgumentException] -and $stream.CanRead -and $stream.Position -eq 0) (
                'The reader accepted an overlong approved artifact ID or touched the handle before refusing it.'
            )

            $admitted = [ADAnalyzer.Assessment.Documents]::Read(
                $stream, $boundedPath, $boundedDigest, $boundedArtifactId, $version
            )
            Assert-AccountFixture ($boundedArtifactId.Length -eq 1024 -and $overlongArtifactId.Length -eq 1025 -and
                [string]::Equals($bounded.ArtifactId, $boundedArtifactId, [StringComparison]::Ordinal) -and
                [string]::Equals($boundedFields.artifactId, $boundedArtifactId, [StringComparison]::Ordinal) -and
                [string]::Equals($admitted.ArtifactId, $boundedArtifactId, [StringComparison]::Ordinal) -and
                $bounded.Sha256 -ceq $boundedDigest -and $admitted.Sha256 -ceq $boundedDigest -and
                $admitted.ArtifactVersion -ceq $version -and $admitted.ObjectGuid -eq $selected -and
                $admitted.Recorded.Outcome -ceq 'ScopedNonfinding' -and $admitted.Recorded.Coverage -ceq 'Complete' -and
                $admitted.Recorded.Reason -ceq 'PasswordNeverExpiresClear' -and
                $stream.CanRead -and $stream.Position -eq $stream.Length) (
                'The borrowed read changed escaped Unicode, the selected result, or the approved bytes at the length bound.'
            )
        }
        finally {
            $stream.Dispose()
        }

        $failure = $null
        try {
            $null = [ADAnalyzer.Assessment.Documents]::Prepare($clearScan, $selected, $overlongArtifactId, $version)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($failure -is [ArgumentException] -and $Fixture.Trace.Count -eq 0 -and
            $Fixture.ResponseCount -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0) (
            'The producer accepted an overlong artifact ID or the boundary checks attempted provider access.'
        )

        $longFieldText = $boundedText.Replace('"reader-fixture-a"', ('"' + ('b' * 1025) + '"'))
        $longFieldBytes = [Text.Encoding]::UTF8.GetBytes($longFieldText)
        $longFieldPath = Join-Path $fixtureRoot 'overlong-field.json'
        [IO.File]::WriteAllBytes($longFieldPath, $longFieldBytes)
        $stream = [IO.File]::OpenRead($longFieldPath)
        try {
            $failure = $null
            try {
                $null = [ADAnalyzer.Assessment.Documents]::Read(
                    $stream, $longFieldPath, (Get-PreparedFixtureDigest $longFieldBytes), $boundedArtifactId, $version
                )
            }
            catch {
                $failure = $_.Exception.GetBaseException()
            }
            Assert-AccountFixture ($failure -is [IO.InvalidDataException] -and
                $failure.Message -ceq 'The selected account evidence has an invalid or unsupported format.' -and
                $stream.CanRead -and $stream.Position -eq $stream.Length) (
                'The reader accepted an overlong saved field or failed outside the borrowed document format check.'
            )
        }
        finally {
            $stream.Dispose()
        }

        Reset-AssessmentFixtureObserver
        $Fixture.Response = 'Conflicting'
        $ambiguous = $operations.Scan($plan, $Fixture.Credential)
        $failure = $null
        try {
            $null = [ADAnalyzer.Assessment.Documents]::Prepare($ambiguous, $selected, $artifactId, $version)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'subject' -and
            $Fixture.Trace.Count -eq 2 -and $Fixture.AmbientAttempts.Count -eq 0) (
            'The producer accepted an ambiguous selected account or made an extra provider request.'
        )
    }
    finally {
        [IO.Directory]::Delete($fixtureRoot, $true)
    }
    'PASS unpacked package prepared account evidence and borrowed cold admission'
}
