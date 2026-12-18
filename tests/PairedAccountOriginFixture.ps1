function Get-PairedFixtureHash {
    param([byte[]]$Bytes)

    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($algorithm.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $algorithm.Dispose()
    }
}

function Invoke-PairedAccountOriginFixture {
    param($CommandScope, [hashtable]$Fixture, $OriginalIdentity, $OriginalUserPage, [string[]]$ForbiddenNames)

    $configuration = New-AccountFixtureProfile
    $operations = (New-ADAnalyzer -DirectoryProfile $configuration).Assessment
    Invoke-AssessmentFixtureCalibration
    $capture = $operations.PlanForOriginal($Fixture.UserId)
    $key = [byte[]](1..32)
    $Fixture.PairCase = 'Original'
    $Fixture.ReadRecheck = {
        param($Request, $State)

        $observedAt = [datetimeoffset]::UtcNow
        if ($State.PairCase -ceq 'Earlier') {
            $observedAt = $State.OriginalTime.AddTicks(-1)
        }
        if ($State.ReplacementPath) {
            [IO.File]::Move($State.ReplacementPath, $State.ReplacementPath + '.prior')
            [IO.File]::WriteAllText($State.ReplacementPath, 'independent post-pin replacement')
        }
        $control = switch -CaseSensitive ($State.PairCase) {
            Original { 66048 }
            Set { 66048 }
            Disabled { 66050 }
            MissingFact { $null }
            default { 512 }
        }
        $rows = @(
            [ADAnalyzer.Assessment.UserRecord]::new(
                $State.UserId, $State.UserDn, $State.ObjectClasses, 'person', $control
            )
        )
        if ($State.PairCase -ceq 'Original') {
            $rows += [ADAnalyzer.Assessment.UserRecord]::new(
                [guid]'22222222-2222-4222-8222-222222222222', ('CN=Unknown,' + $State.SearchBase),
                $State.ObjectClasses, 'person', $null
            )
        }
        $receipt = if ($State.PairCase -notin 'MissingFact', 'Denied') {
            $window = [ADAnalyzer.Assessment.ObservationWindow]::new($observedAt, $observedAt)
            [ADAnalyzer.Assessment.DecisiveAccountObservation]::new(
                $Request, [guid]::NewGuid(), 'reader-fixture-a', $window, $State.UserId
            )
        }
        $available = $State.PairCase -cne 'Denied'
        $reason = if (-not $available) { 'DirectoryReadDenied' }
        [ADAnalyzer.Assessment.UserPage]::new(
            [ADAnalyzer.Assessment.UserRecord[]]$rows, $available, $true, $true, $observedAt, $reason, $receipt
        )
    }
    $Fixture.Response = 'RecheckObservation'
    $first = $operations.Scan($capture, $Fixture.Credential)
    $Fixture.OriginalTime = $first.ObservedAt
    $artifact = [ADAnalyzer.Assessment.Documents]::Prepare($first, $Fixture.UserId, 'paired-fixture', 'v1')
    $origin = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($first, $artifact, $key)
    $originBytes = $origin.GetBytes()
    $originText = [Text.Encoding]::UTF8.GetString($originBytes)
    $evidence = $originText | ConvertFrom-Json
    Assert-AccountFixture ($first.Status -ceq 'Limited' -and $first.Results[0].Outcome -ceq 'Finding' -and
        $first.Results[1].Outcome -ceq 'Unknown' -and $Fixture.Trace.Count -eq 2 -and
        $origin.Sha256 -ceq (Get-PairedFixtureHash $originBytes) -and
        $evidence.readerBinding -cmatch '\A[0-9a-f]{64}\z' -and
        -not $originText.Contains($Fixture.Credential.UserName) -and
        -not $originText.Contains($Fixture.UserDn)) 'Paired production preparation did not retain only the approved scope.'

    $temp = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('adAnalyzer origin ' + [guid]::NewGuid().ToString('N')))
    $artifactPath = [IO.Path]::Combine($temp, 'artifact.json')
    $originPath = [IO.Path]::Combine($temp, 'origin.json')
    $window = [ADAnalyzer.Assessment.ObservationWindow]::new($first.ObservedAt, $first.ObservedAt)
    $finding = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
        'paired-fixture', 'v1', (Get-PairedFixtureHash ($artifact.GetBytes())),
        $evidence.evaluationId, $evidence.findingId, $evidence.observationId, '1', $Fixture.UserId,
        $first.ObservedAt, $window, $window.Latest.AddMinutes(5)
    )
    $approval = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
        $finding, $artifactPath, $originPath, (Get-PairedFixtureHash $originBytes)
    )
    Reset-AssessmentFixtureObserver
    $recheck = $operations.PlanOriginRecheck($approval)
    $filter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\11\11\11\11\11\11\11\41\81\11\11\11\11\11\11\11))'
    $planJson = $recheck | ConvertTo-Json -Depth 6 -Compress
    Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $recheck.PopulationFilter -ceq $filter -and
        $recheck.SubjectGuid -eq $Fixture.UserId -and $recheck.SearchBase -ceq $Fixture.SearchBase -and
        $recheck.DirectoryAuthority -ceq $configuration.DirectoryAuthority -and
        $recheck.SearchScope -ceq 'OneLevel' -and $recheck.PageSize -eq 4 -and
        $null -eq $recheck.PSObject.Properties['Selection'] -and
        $null -eq $recheck.PSObject.Properties['IdentityRequest'] -and
        $null -eq $recheck.PSObject.Properties['UserRequest'] -and
        -not $planJson.Contains($Fixture.Credential.UserName) -and -not $planJson.Contains('ReaderIdentity') -and
        -not $planJson.Contains('ArtifactPath') -and -not $planJson.Contains('OriginPath') -and
        -not $planJson.Contains('artifact.json') -and -not $planJson.Contains('origin.json')) (
        'The paired plan widened scope, attempted a read, or exposed authority-bearing inputs.'
    )
    $Fixture.Allowed[1].PopulationFilter = $filter
    $age = [timespan]::FromSeconds(60)

    $invalidProfile = New-AccountFixtureProfile
    $invalidProfile.ReaderIdentity = 'fixture-reader-' + [char]0xD800
    $invalidReader = [Func[object, string]] {
        param($Credential)
        'fixture-reader-' + [char]0xD800
    }
    $refuseIdentity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
        throw 'Malformed reader identity reached the provider.'
    }
    $refusePage = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
        throw 'Malformed reader identity reached the provider.'
    }
    $invalidOperations = [ADAnalyzer.Assessment.Analyzer]::new(
        [ADAnalyzer.Assessment.Profile]::new($invalidProfile), $invalidReader, $refuseIdentity, $refusePage
    ).Assessment
    $invalidPlan = $invalidOperations.PlanOriginRecheck($approval)
    $caught = $null
    try {
        $null = $invalidOperations.ScanOriginRecheck($invalidPlan, $approval, $key, $Fixture.Credential, $age)
    }
    catch {
        $caught = $_.Exception.GetBaseException()
    }
    Assert-AccountFixture ($caught -is [ArgumentException] -and
        $caught.Message -ceq 'The selected reader identity is not valid Unicode.') (
        'Malformed reader text did not receive the redacted binding refusal before I/O.'
    )

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $caught = $null
        try { $null = $operations.ScanOriginRecheck($recheck, $approval, $key, $Fixture.Credential, $age, $true) }
        catch { $caught = $_.Exception.GetBaseException() }
        Assert-AccountFixture ($caught -is [PlatformNotSupportedException] -and $Fixture.Trace.Count -eq 0) (
            'Unsupported protected local source admission reached the provider.'
        )
        'PASS unpacked package paired original recheck refuses unsupported platform'
        return
    }

    $null = [IO.Directory]::CreateDirectory($temp)
    try {
        # One disposable OS-protected directory, restricted to the current caller.
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $temp
        $acl.SetAccessRuleProtection($true, $false)
        $allow = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
        )
        $acl.SetAccessRule($allow)
        Microsoft.PowerShell.Security\Set-Acl -LiteralPath $temp -AclObject $acl
        [IO.File]::WriteAllBytes($artifactPath, $artifact.GetBytes())
        [IO.File]::WriteAllBytes($originPath, $originBytes)

        Invoke-PairedWindowsProof
        $restore = {
            param($Identity, $Users)
            Set-Item -LiteralPath 'Function:script:Read-ADAnalyzerDirectoryIdentity' -Value $Identity
            Set-Item -LiteralPath 'Function:script:Read-ADAnalyzerUserPage' -Value $Users
        }
        if ($null -ne $CommandScope) {
            & $CommandScope $restore $OriginalIdentity $OriginalUserPage
        }
        else {
            & $restore $OriginalIdentity $OriginalUserPage
        }
        . (Join-Path $PSScriptRoot 'RawAccountAssessmentFixture.ps1')
        Invoke-RawAccountAssessmentFixture $CommandScope $Fixture $ForbiddenNames -Paired @{
            Operations = $operations
            Plan = $recheck
            Approval = $approval
            Key = $key
            MaximumAge = $age
            ExpectedFilter = $filter
        }
        'PASS unpacked package paired approved origin and targeted recheck'
    }
    finally {
        [IO.Directory]::Delete($temp, $true)
    }
}

function Read-PairedOriginal {
    param($Selected)

    $stream = [IO.File]::OpenRead($artifactPath)
    try {
        [ADAnalyzer.Assessment.Documents]::Read(
            $stream, $artifactPath, $Selected.Sha256, $Selected.ArtifactId, $Selected.ArtifactVersion
        )
    }
    finally {
        $stream.Dispose()
    }
}

function Test-DirectOriginSelection {
    Reset-AssessmentFixtureObserver
    $original = Read-PairedOriginal $finding
    $direct = $operations.PlanRecheck($original, $finding, $approval)
    Assert-AccountFixture ($direct -is [ADAnalyzer.Assessment.AccountOriginPlan] -and
        $direct.SubjectGuid -eq $Fixture.UserId -and $direct.PopulationFilter -ceq $filter -and
        $original.Recorded.Coverage -ceq 'Limited' -and $original.Recorded.Outcome -ceq 'Finding' -and
        $Fixture.Trace.Count -eq 0) 'The direct selector widened scope or required population completeness.'

    $wrongSource = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
        $finding, (Join-Path $temp 'other.json'), $originPath, $approval.OriginSha256
    )
    $wrongFinding = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
        $finding.ArtifactId, $finding.ArtifactVersion, $finding.Sha256, $finding.EvaluationId,
        'different-finding', $finding.ObservationId, $finding.RuleVersion, $finding.SubjectGuid,
        $finding.ObservedAt, $finding.OriginalWindow, $finding.ValidThrough
    )
    foreach ($attempt in 'Unpaired', 'WrongSource', 'WrongFinding', 'ChangedApproval') {
        $caught = $null
        try {
            switch ($attempt) {
                'Unpaired' {
                    $null = $operations.PlanRecheck($original, $finding)
                }
                'WrongSource' {
                    $null = $operations.PlanRecheck($original, $finding, $wrongSource)
                }
                'WrongFinding' {
                    $null = $operations.PlanRecheck($original, $wrongFinding, $approval)
                }
                'ChangedApproval' {
                    $null = $operations.ScanOriginRecheck($direct, $wrongSource, $key, $Fixture.Credential, $age)
                }
            }
        }
        catch {
            $caught = $_.Exception.GetBaseException()
        }
        $expected = if ($attempt -ceq 'ChangedApproval') { 'currentApproval' } else { 'selection' }
        Assert-AccountFixture ($caught -is [ArgumentException] -and $caught.ParamName -ceq $expected -and
            $Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0) (
            "Direct selector did not refuse $attempt before dispatch."
        )
    }

    [IO.File]::Move($originPath, $originPath + '.held')
    try {
        $incomplete = $operations.ScanOriginRecheck($direct, $approval, $key, $Fixture.Credential, $age, $true)
        Assert-AccountFixture ($incomplete.Outcome -ceq 'Incomplete' -and
            $incomplete.Reason -ceq 'OriginalOriginUnavailable' -and
            $incomplete.Original.Coverage -ceq 'Limited' -and $incomplete.Original.Outcome -ceq 'Finding' -and
            $null -eq $incomplete.GetStandaloneObservation() -and $null -eq $incomplete.FreshRunId -and
            $Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0) (
            'Missing direct provenance changed the recorded decision or triggered a read.'
        )
    }
    finally {
        [IO.File]::Move($originPath + '.held', $originPath)
    }

    $unconfirmed = $originText.Replace('"selectedCoverageVerified":true', '"selectedCoverageVerified":false')
    Assert-AccountFixture ($unconfirmed -cne $originText) 'The selected-coverage control was ineffective.'
    $uncertainBytes = [Text.Encoding]::UTF8.GetBytes($unconfirmed)
    $uncertainApproval = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
        $finding, $artifactPath, $originPath, (Get-PairedFixtureHash $uncertainBytes)
    )
    $uncertainPlan = $operations.PlanRecheck($original, $finding, $uncertainApproval)
    try {
        [IO.File]::WriteAllBytes($originPath, $uncertainBytes)
        $unverified = $operations.ScanOriginRecheck(
            $uncertainPlan, $uncertainApproval, $key, $Fixture.Credential, $age, $true
        )
        Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0 -and
            $unverified.Original.Coverage -ceq 'Limited' -and $unverified.Original.Outcome -ceq 'Finding' -and
            $unverified.Outcome -ceq 'Incomplete' -and $unverified.Reason -ceq 'OriginalSelectedCoverageUnverified' -and
            $null -eq $unverified.Linked -and $null -eq $unverified.GetStandaloneObservation()) (
            'An exact finding without selected coverage qualified using aggregate or peer evidence.'
        )
    }
    finally {
        [IO.File]::WriteAllBytes($originPath, $originBytes)
    }

    foreach ($scenario in 'Clear', 'Disabled') {
        Reset-AssessmentFixtureObserver
        $Fixture.PairCase = $scenario
        $result = $operations.ScanOriginRecheck($direct, $approval, $key, $Fixture.Credential, $age, $true)
        $report = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($result)
        Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and
            $Fixture.AmbientAttempts.Count -eq 0 -and $report.Original.Coverage -ceq 'Limited' -and
            $report.Original.EvaluationId -ceq $finding.EvaluationId -and
            $report.OriginalOriginSha256 -ceq $approval.OriginSha256 -and
            $report.Linked.FreshObservedAt -gt $finding.OriginalWindow.Latest -and
            (Get-PairedFixtureHash ($original.GetOriginalBytes())) -ceq $finding.Sha256) (
            'Direct linkage lost the recorded decision, timing or exact original.'
        )
        if ($scenario -ceq 'Clear') {
            Assert-AccountFixture ($report.Outcome -ceq 'VerifiedAbsentWithinCheckedScope' -and
                $report.Linked.PasswordNeverExpires -eq $false -and $report.Linked.FreshObservationId) (
                'The qualified selected observation did not establish its own scoped result.'
            )
        }
        else {
            $standalone = $report.GetStandaloneObservation()
            Assert-AccountFixture ($report.Outcome -ceq 'Incomplete' -and $report.Reason -ceq 'AccountDisabled' -and
                $standalone.SubjectGuid -eq $finding.SubjectGuid -and $standalone.Outcome -ceq 'NotApplicable' -and
                $standalone.Enabled -eq $false -and $standalone.RunId -eq $report.FreshRunId) (
                'An independently qualified disabled-account observation became a clearance claim.'
            )
        }
    }
}

function Invoke-PairedWindowsProof {
    Test-DirectOriginSelection
    $Fixture.PairCase = 'Clear'
    $runs = [Collections.Generic.HashSet[guid]]::new()
    $collections = [Collections.Generic.HashSet[guid]]::new()
    $evaluations = [Collections.Generic.HashSet[guid]]::new()
    foreach ($replacement in $null, $artifactPath, $originPath) {
        Reset-AssessmentFixtureObserver
        $Fixture.ReplacementPath = $replacement
        $current = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
            $finding, $artifactPath, $originPath, $approval.OriginSha256
        )
        $result = $operations.ScanOriginRecheck($recheck, $current, $key, $Fixture.Credential, $age)
        $report = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($result)
        $reportJson = $report | ConvertTo-Json -Depth 12 -Compress
        Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and
            $result.Outcome -ceq 'VerifiedAbsentWithinCheckedScope' -and $report.Original.Coverage -ceq 'Limited' -and
            $report.Original.Outcome -ceq 'Finding' -and $report.Original.EvaluationId -ceq $finding.EvaluationId -and
            $report.OriginalOriginSha256 -ceq $approval.OriginSha256 -and
            $null -ne $report.FreshRunId -and $runs.Add($report.FreshRunId) -and
            $null -ne $report.FreshCollectionId -and $collections.Add($report.FreshCollectionId) -and
            $report.FreshCollectionVersion -eq 1 -and $null -ne $report.FreshEvaluationId -and
            $evaluations.Add($report.FreshEvaluationId) -and
            $report.Linked.FreshObservationId -and $report.Linked.PasswordNeverExpires -eq $false -and
            -not $reportJson.Contains('readerBinding') -and -not $reportJson.Contains($Fixture.Credential.UserName) -and
            -not $reportJson.Contains('ArtifactPath')) 'Paired recheck lost exact bounded provenance or exposed authority input.'
        if ($replacement) {
            Assert-AccountFixture ([IO.File]::ReadAllText($replacement) -ceq 'independent post-pin replacement') (
                'The independent actor did not replace the selected backing file after pinning.'
            )
            [IO.File]::Delete($replacement)
            [IO.File]::Move($replacement + '.prior', $replacement)
        }
    }
    $Fixture.ReplacementPath = $null

    Reset-AssessmentFixtureObserver
    $Fixture.PairCase = 'Set'
    $persists = $operations.ScanOriginRecheck($recheck, $approval, $key, $Fixture.Credential, $age)
    $persistReport = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($persists)
    Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $persistReport.Outcome -ceq 'Persists' -and
        $persistReport.Linked.PasswordNeverExpires -eq $true -and $persistReport.Linked.FreshObservationId -and
        $null -eq $persistReport.GetStandaloneObservation() -and $null -eq $persists.GetStandaloneObservation()) (
        'A comparable set reply did not preserve the linked finding.'
    )

    Reset-AssessmentFixtureObserver
    $Fixture.PairCase = 'Disabled'
    $disabled = $operations.ScanOriginRecheck($recheck, $approval, $key, $Fixture.Credential, $age, $true)
    $disabledReport = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($disabled)
    $standalone = $disabledReport.GetStandaloneObservation()
    $standaloneJson = $standalone | ConvertTo-Json -Depth 6 -Compress
    Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and
        $Fixture.AmbientAttempts.Count -eq 0 -and
        $disabledReport.Outcome -ceq 'Incomplete' -and $disabledReport.Reason -ceq 'AccountDisabled' -and
        $disabledReport.Original.Outcome -ceq 'Finding' -and
        $disabledReport.Original.EvaluationId -ceq $finding.EvaluationId -and
        $disabledReport.Linked.ScopeStatus -ceq 'Unconfirmed' -and
        $null -eq $disabledReport.Linked.Enabled -and $null -eq $disabledReport.Linked.PasswordNeverExpires -and
        $null -eq $disabledReport.Linked.FreshObservationId -and
        [object]::ReferenceEquals($standalone, $disabled.GetStandaloneObservation()) -and
        $standalone.SubjectGuid -eq $Fixture.UserId -and $standalone.ScopeId -ceq $recheck.ScopeId -and
        $standalone.Enabled -eq $false -and $standalone.PasswordNeverExpires -eq $true -and
        $standalone.Outcome -ceq 'NotApplicable' -and $standalone.Reason -ceq 'AccountDisabled' -and
        $standalone.ObservationId -and
        $standalone.RunId -eq $disabledReport.FreshRunId -and
        $standalone.CollectionId -eq $disabledReport.FreshCollectionId -and
        $standalone.CollectionVersion -eq $disabledReport.FreshCollectionVersion -and
        $standalone.EvaluationId -eq $disabledReport.FreshEvaluationId -and
        $standalone.ObservedAt.EqualsExact($disabledReport.Linked.FreshObservedAt) -and
        -not $standaloneJson.Contains($Fixture.Credential.UserName) -and
        -not $standaloneJson.Contains('readerBinding') -and -not $standaloneJson.Contains('ArtifactPath')) (
        'Explicit independently usable fresh facts lost their standalone status or changed the linked claim.'
    )

    foreach ($freshCase in 'Earlier', 'MissingFact', 'Denied') {
        Reset-AssessmentFixtureObserver
        $Fixture.PairCase = $freshCase
        $result = $operations.ScanOriginRecheck($recheck, $approval, $key, $Fixture.Credential, $age, $true)
        $report = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($result)
        $expectedReason = switch -CaseSensitive ($freshCase) {
            Earlier { 'FreshObservationNotComparable' }
            MissingFact { 'UserAccountControlMissing' }
            Denied { 'DirectoryReadDenied' }
        }
        $hasReference = $null -ne $report.Linked.FreshObservationId
        Assert-AccountFixture ($Fixture.Trace.Count -eq 2 -and $report.Outcome -ceq 'Incomplete' -and
            $report.Reason -ceq $expectedReason -and $null -ne $report.FreshRunId -and
            $null -ne $report.FreshCollectionId -and $null -ne $report.FreshEvaluationId -and
            $hasReference -eq ($freshCase -ceq 'Earlier') -and
            $null -eq $report.Linked.PasswordNeverExpires -and $null -eq $report.GetStandaloneObservation()) (
            'The incomplete recheck lost actual execution or reported unqualified standalone evidence.'
        )
    }

    Reset-AssessmentFixtureObserver
    $configOtherReader = $configuration.Clone()
    $configOtherReader.ReaderIdentity = 'other-reader@fixture.invalid'
    $otherReader = (New-ADAnalyzer -DirectoryProfile $configOtherReader).Assessment
    $otherCredential = [pscredential]::new($configOtherReader.ReaderIdentity, [Security.SecureString]::new())
    $otherPlan = $otherReader.PlanOriginRecheck($approval)
    $result = $otherReader.ScanOriginRecheck($otherPlan, $approval, $key, $otherCredential, $age, $true)
    Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $result.Outcome -ceq 'Incomplete' -and
        $result.Reason -ceq 'OriginalReaderBindingUnverified' -and $result.Original.Outcome -ceq 'Finding' -and
        $null -eq $result.FreshRunId -and $null -eq $result.Linked -and $null -eq $result.GetStandaloneObservation()) (
        'An exact recorded original with incompatible effective reader claimed linked evidence or fell back to acquisition.'
    )
    $unbound = $operations.ScanOriginRecheck($recheck, $approval, $null, $Fixture.Credential, $age)
    Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $unbound.Reason -ceq 'OriginalReaderBindingUnverified' -and
        $unbound.Original.Outcome -ceq 'Finding' -and $null -eq $unbound.FreshRunId) (
        'A missing independent reader key did not preserve recorded evidence without acquisition.'
    )

    $foreignFinding = $originText.Replace($evidence.findingId, '55555555-5555-4555-8555-555555555555')
    Assert-AccountFixture ($foreignFinding -cne $originText) 'The fixture did not isolate the origin finding difference.'
    $wrongOriginBytes = [Text.Encoding]::UTF8.GetBytes($foreignFinding)
    [IO.File]::WriteAllBytes($originPath, $wrongOriginBytes)
    $wrongOrigin = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
        $finding, $artifactPath, $originPath, (Get-PairedFixtureHash $wrongOriginBytes)
    )
    $wrongPlan = $operations.PlanOriginRecheck($wrongOrigin)
    $caught = $null
    try { $null = $operations.ScanOriginRecheck($wrongPlan, $wrongOrigin, $key, $Fixture.Credential, $age) }
    catch { $caught = $_.Exception.GetBaseException() }
    Assert-AccountFixture ($caught -is [IO.InvalidDataException] -and $Fixture.Trace.Count -eq 0 -and
        (Get-PairedFixtureHash ([IO.File]::ReadAllBytes($artifactPath))) -ceq $artifact.Sha256) (
        'Independent origin access alone linked a wrong finding on unchanged original bytes.'
    )
    [IO.File]::WriteAllBytes($originPath, $originBytes)

    Test-PairedExactSelection
    Test-PairedTimestamps
    Test-PairedExpiryBeforeTargetedRead
    Test-PairedLocalAccess
    'PASS direct approved Limited original selection and scoped linkage'
    'PASS paired admission selection, standalone observation and targeted read expiry'
}

function Test-PairedExactSelection {
    $artifactText = [Text.Encoding]::UTF8.GetString($artifact.GetBytes())
    $limitedText = $artifactText.Replace('"eligible":true', '"eligible":false')
    Assert-AccountFixture ($limitedText -cne $artifactText) 'The fixture did not remove selected decision evidence.'
    $limitedBytes = [Text.Encoding]::UTF8.GetBytes($limitedText)
    $limitedDigest = Get-PairedFixtureHash $limitedBytes
    $limitedOrigin = $originText.Replace($artifact.Sha256, $limitedDigest)
    Assert-AccountFixture ($limitedOrigin -cne $originText) 'The fixture did not bind the alternate exact original digest.'

    try {
        [IO.File]::WriteAllBytes($artifactPath, $limitedBytes)
        $cases = @(
            'ExactButInsufficient'
            'WrongEvaluation'
            'WrongSubject'
            'WrongObservedTime'
            'WrongOrigin'
            'LegacyWrongFinding'
            'LegacyWrongObservation'
        )
        foreach ($name in $cases) {
            Reset-AssessmentFixtureObserver
            $evaluationId = $finding.EvaluationId
            $subject = $finding.SubjectGuid
            $observationTime = $finding.ObservedAt
            $selectionWindow = $finding.OriginalWindow
            $sidecarText = $limitedOrigin
            $artifactDigest = $limitedDigest
            switch ($name) {
                WrongEvaluation { $evaluationId = 'independently-approved-other-evaluation' }
                WrongSubject { $subject = [guid]'55555555-5555-4555-8555-555555555555' }
                WrongObservedTime {
                    $observationTime = $observationTime.AddTicks(-1)
                    $selectionWindow = [ADAnalyzer.Assessment.ObservationWindow]::new($observationTime, $observationTime)
                }
                WrongOrigin {
                    $sidecarText = $sidecarText.Replace($finding.FindingId, '55555555-5555-4555-8555-555555555555')
                    Assert-AccountFixture ($sidecarText -cne $limitedOrigin) 'The fixture did not change the origin identity.'
                }
            }

            $sidecarBytes = [Text.Encoding]::UTF8.GetBytes($sidecarText)
            if ($name -in 'LegacyWrongFinding', 'LegacyWrongObservation') {
                $field = if ($name -ceq 'LegacyWrongFinding') { 'recordedFindingId' } else { 'collectionObservationId' }
                $recorded = $limitedText.TrimEnd()
                $recorded = $recorded.Substring(0, $recorded.Length - 1) +
                    (',"'+ $field + '":"independently-recorded-other"}')
                $bytes = [Text.Encoding]::UTF8.GetBytes($recorded)
                $artifactDigest = Get-PairedFixtureHash $bytes
                [IO.File]::WriteAllBytes($artifactPath, $bytes)
                [IO.File]::Delete($originPath)
            }
            else {
                [IO.File]::WriteAllBytes($originPath, $sidecarBytes)
            }

            $currentFinding = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
                $finding.ArtifactId, $finding.ArtifactVersion, $artifactDigest, $evaluationId,
                $finding.FindingId, $finding.ObservationId, $finding.RuleVersion, $subject,
                $observationTime, $selectionWindow, $finding.ValidThrough
            )
            $current = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
                $currentFinding, $artifactPath, $originPath, (Get-PairedFixtureHash $sidecarBytes)
            )
            $plan = $operations.PlanOriginRecheck($current)
            $returned = $null
            $caught = $null
            try {
                $returned = $operations.ScanOriginRecheck($plan, $current, $key, $Fixture.Credential, $age, $true)
            }
            catch {
                $caught = $_.Exception.GetBaseException()
            }
            Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $Fixture.ResponseCount -eq 0 -and
                $Fixture.AmbientAttempts.Count -eq 0) "Exact selection probe made a fresh provider attempt for $name."
            if ($name -ceq 'ExactButInsufficient') {
                Assert-AccountFixture ($null -eq $caught -and $returned.Outcome -ceq 'Incomplete' -and
                    $returned.Reason -ceq 'OriginalFindingEvidenceUnverified' -and $null -eq $returned.Linked -and
                    $returned.Original.EvaluationId -ceq $finding.EvaluationId -and
                    $returned.Original.Outcome -ceq 'Finding' -and $null -eq $returned.GetStandaloneObservation()) (
                    'The exact separately approved record lost its historical decision when proof was insufficient.'
                )
                $directOriginal = Read-PairedOriginal $currentFinding
                $directPlan = $operations.PlanRecheck($directOriginal, $currentFinding, $current)
                $directResult = $operations.ScanOriginRecheck(
                    $directPlan, $current, $key, $Fixture.Credential, $age, $true
                )
                Assert-AccountFixture ($Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0 -and
                    $directResult.Original.Coverage -ceq 'Limited' -and $directResult.Original.Outcome -ceq 'Finding' -and
                    $directResult.Outcome -ceq 'Incomplete' -and $directResult.Reason -ceq 'OriginalFindingEvidenceUnverified' -and
                    $null -eq $directResult.Linked -and $null -eq $directResult.GetStandaloneObservation()) (
                    'Direct selection lost the recorded decision or dispatched despite a decisive gap.'
                )
            }
            else {
                Assert-AccountFixture ($null -eq $returned -and $caught -is [IO.InvalidDataException]) (
                    "Exact selection mismatch $name exposed a recorded decision or was misclassified as insufficiency."
                )
            }
        }
    }
    finally {
        [IO.File]::WriteAllBytes($artifactPath, $artifact.GetBytes())
        [IO.File]::WriteAllBytes($originPath, $originBytes)
    }
}

function Test-PairedTimestamps {
    $originalTime = $Fixture.OriginalTime
    $expires = $finding.ValidThrough
    $cases = [ordered]@{
        BeforeScopedRead = @{
            Clock = @(
                $originalTime.AddSeconds(10), $originalTime.AddSeconds(11), $originalTime.AddSeconds(13),
                $originalTime.AddSeconds(15), $originalTime.AddSeconds(16)
            )
            ObservedAt = $originalTime.AddSeconds(12)
            Expected = 'FreshObservationOutsideDispatch'
        }
        AfterScopedRead = @{
            Clock = @(
                $originalTime.AddSeconds(10), $originalTime.AddSeconds(11), $originalTime.AddSeconds(13),
                $originalTime.AddSeconds(15), $originalTime.AddSeconds(17)
            )
            ObservedAt = $originalTime.AddSeconds(16)
            Expected = 'FreshObservationOutsideDispatch'
        }
        ClockMovedBackward = @{
            Clock = @(
                $originalTime.AddSeconds(10), $originalTime.AddSeconds(11), $originalTime.AddSeconds(13),
                $originalTime.AddSeconds(16), $originalTime.AddSeconds(15)
            )
            ObservedAt = $originalTime.AddSeconds(14)
            Expected = 'RecheckClockMovedBackward'
        }
        ApprovalExpired = @{
            Clock = @(
                $expires.AddSeconds(-10), $expires.AddSeconds(-9), $expires.AddSeconds(-8),
                $expires.AddSeconds(-5), $expires.AddSeconds(1)
            )
            ObservedAt = $expires.AddSeconds(-6)
            Expected = 'RecheckApprovalExpiredDuringCollection'
        }
    }

    foreach ($entry in $cases.GetEnumerator()) {
        $case = $entry.Value
        $times = [Collections.Generic.Queue[datetimeoffset]]::new()
        foreach ($time in $case.Clock) {
            $times.Enqueue($time)
        }
        $trace = [Collections.Generic.List[object]]::new()
        $observationId = [guid]::NewGuid()
        $subject = $Fixture.UserId
        $user = [ADAnalyzer.Assessment.UserRecord]::new(
            $subject, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 512
        )
        $profile = [ADAnalyzer.Assessment.Profile]::new($configuration)
        $clock = [Func[datetimeoffset]]({ $times.Dequeue() }.GetNewClosure())
        $reader = [Func[object, string]] { param($Credential) $Credential.UserName }
        $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]]({
                param($Request, $Credential)

                $trace.Add(@{ Request = $Request; Credential = $Credential })
                [ADAnalyzer.Assessment.DirectoryIdentity]::new($profile.Server, $profile.NamingContext, $true)
            }.GetNewClosure())
        $readUsers = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]]({
                param($Request, $Credential)

                $trace.Add(@{ Request = $Request; Credential = $Credential })
                $window = [ADAnalyzer.Assessment.ObservationWindow]::new($case.ObservedAt, $case.ObservedAt)
                $receipt = [ADAnalyzer.Assessment.DecisiveAccountObservation]::new(
                    $Request, $observationId, $profile.ReaderViewId, $window, $subject
                )
                [ADAnalyzer.Assessment.UserPage]::new(
                    [ADAnalyzer.Assessment.UserRecord[]]@($user), $true, $true, $true, $case.ObservedAt, $null, $receipt
                )
            }.GetNewClosure())
        $clockOperations = [ADAnalyzer.Assessment.Analyzer]::new($profile, $reader, $identity, $readUsers, $clock).Assessment
        $clockPlan = $clockOperations.PlanOriginRecheck($approval)
        $result = $clockOperations.ScanOriginRecheck($clockPlan, $approval, $key, $Fixture.Credential, $age, $true)
        $report = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($result)
        $hidden = [Reflection.BindingFlags]::Instance -bor [Reflection.BindingFlags]::NonPublic
        $linkedType = $result.Linked.GetType()
        $collection = $linkedType.GetProperty('Collection', $hidden).GetValue($result.Linked)
        $evaluationId = $linkedType.GetProperty('EvaluationId', $hidden).GetValue($result.Linked)
        $collectionType = $collection.GetType()
        $issuedRunId = $collectionType.GetProperty('RunId', $hidden).GetValue($collection)
        $issuedCollectionId = $collectionType.GetProperty('Id', $hidden).GetValue($collection)
        $userStartedAt = $collectionType.GetProperty('UserReadStartedAt', $hidden).GetValue($collection)
        $userCompletedAt = $collectionType.GetProperty('UserReadCompletedAt', $hidden).GetValue($collection)
        Assert-AccountFixture ($times.Count -eq 0 -and $trace.Count -eq 2 -and
            $trace[0].Request.Operation -ceq 'ReadBoundDirectoryIdentity' -and
            $trace[1].Request.PopulationFilter -ceq $filter -and
            [object]::ReferenceEquals($trace[0].Credential, $Fixture.Credential) -and
            [object]::ReferenceEquals($trace[1].Credential, $Fixture.Credential) -and
            $report.Outcome -ceq 'Incomplete' -and $report.Reason -ceq $case.Expected -and
            $report.Linked.FreshObservationId -ceq $observationId.ToString('D') -and
            $report.Linked.FreshWindow.Earliest.EqualsExact($case.ObservedAt) -and
            $report.Linked.FreshWindow.Latest.EqualsExact($case.ObservedAt) -and
            $null -eq $report.Linked.PasswordNeverExpires -and $report.Linked.ScopeStatus -ceq 'Unconfirmed' -and
            $null -eq $report.GetStandaloneObservation() -and
            $issuedRunId -ne [guid]::Empty -and $report.FreshRunId -eq $issuedRunId -and
            $issuedCollectionId -ne [guid]::Empty -and $report.FreshCollectionId -eq $issuedCollectionId -and
            $userStartedAt.EqualsExact($case.Clock[2]) -and $userCompletedAt.EqualsExact($case.Clock[3]) -and
            $report.FreshCollectionVersion -eq 1 -and $evaluationId -ne [guid]::Empty -and
            $report.FreshEvaluationId -eq $evaluationId) (
            'The ' + $entry.Key + ' case lost the real fresh evidence or treated an unqualified interval as clearance.'
        )
    }
}

function Test-PairedExpiryBeforeTargetedRead {
    $expires = $finding.ValidThrough
    $times = [Collections.Generic.Queue[datetimeoffset]]::new()
    foreach ($time in $expires.AddSeconds(-10), $expires.AddSeconds(-9), $expires.AddSeconds(1), $expires.AddSeconds(2)) {
        $times.Enqueue($time)
    }
    $trace = [Collections.Generic.List[string]]::new()
    $profile = [ADAnalyzer.Assessment.Profile]::new($configuration)
    $clock = [Func[datetimeoffset]]({ $times.Dequeue() }.GetNewClosure())
    $reader = [Func[object, string]] { param($Credential) $Credential.UserName }
    $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]]({
            param($Request, $Credential)
            $trace.Add($Request.Operation)
            [ADAnalyzer.Assessment.DirectoryIdentity]::new($profile.Server, $profile.NamingContext, $true)
        }.GetNewClosure())
    $readUsers = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]]({
            $trace.Add('ForbiddenTargetedRead')
            throw 'Original approval expired before the targeted read.'
        }.GetNewClosure())
    $clockOperations = [ADAnalyzer.Assessment.Analyzer]::new($profile, $reader, $identity, $readUsers, $clock).Assessment
    $plan = $clockOperations.PlanOriginRecheck($approval)
    $result = $clockOperations.ScanOriginRecheck($plan, $approval, $key, $Fixture.Credential, $age, $true)
    $report = [ADAnalyzer.Assessment.Reports]::ForOriginRecheck($result)
    Assert-AccountFixture ($times.Count -eq 0 -and $trace.Count -eq 1 -and $trace[0] -ceq 'ReadBoundDirectoryIdentity' -and
        $report.Outcome -ceq 'Incomplete' -and $report.Reason -ceq 'OriginalApprovalUnavailableBeforeTargetedRead' -and
        $report.Original.EvaluationId -ceq $finding.EvaluationId -and $report.Linked.ScopeStatus -ceq 'Unconfirmed' -and
        $null -ne $report.FreshRunId -and $null -ne $report.FreshCollectionId -and $null -ne $report.FreshEvaluationId -and
        $null -eq $report.Linked.FreshObservationId -and $null -eq $report.GetStandaloneObservation()) (
        'Expired approval after the directory identity read reached targeted acquisition or produced a fresh fact.'
    )
}

function Test-PairedLocalAccess {
    foreach ($path in $artifactPath, $originPath) {
        $originalAcl = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $path
        $denied = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $path
        $denied.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'ReadData', 'Deny'))
        Microsoft.PowerShell.Security\Set-Acl -LiteralPath $path -AclObject $denied
        try {
            $caught = $null
            $result = $null
            try { $result = $operations.ScanOriginRecheck($recheck, $approval, $key, $Fixture.Credential, $age) }
            catch { $caught = $_.Exception.GetBaseException() }
            if ($path -ceq $artifactPath) {
                Assert-AccountFixture ($caught -is [UnauthorizedAccessException] -and $Fixture.Trace.Count -eq 0 -and
                    -not $caught.Message.Contains($artifactPath)) 'Real OS access denial was bypassed or exposed an approved path.'
            }
            else {
                Assert-AccountFixture ($null -eq $caught -and $Fixture.Trace.Count -eq 0 -and
                    $result.Outcome -ceq 'Incomplete' -and $result.Reason -ceq 'OriginalOriginUnavailable' -and
                    $result.Original.Outcome -ceq 'Finding' -and $null -eq $result.FreshRunId) (
                    'Real OS origin denial erased the recorded original or acquired provider evidence.'
                )
            }
        }
        finally {
            Microsoft.PowerShell.Security\Set-Acl -LiteralPath $path -AclObject $originalAcl
        }
    }
    [IO.File]::WriteAllText($artifactPath, 'wrong approved source bytes')
    $caught = $null
    try { $null = $operations.ScanOriginRecheck($recheck, $approval, $key, $Fixture.Credential, $age) }
    catch { $caught = $_.Exception.GetBaseException() }
    Assert-AccountFixture ($caught -is [IO.InvalidDataException] -and $Fixture.Trace.Count -eq 0) (
        'A pre-admission artifact replacement reached the provider.'
    )
    [IO.File]::WriteAllBytes($artifactPath, $artifact.GetBytes())

    $caught = $null
    try { $null = $operations.ScanOriginRecheck($recheck, $null, $key, $Fixture.Credential, $age) }
    catch { $caught = $_.Exception.GetBaseException() }
    Assert-AccountFixture ($caught -is [ArgumentException] -and $caught.ParamName -ceq 'currentApproval' -and
        $Fixture.Trace.Count -eq 0 -and $Fixture.AmbientAttempts.Count -eq 0) (
        'Unavailable current approval did not refuse immediately or an unrelated attempt occurred.'
    )
}
