# Executed only in the disposable, protocol-enabled Command package.
function Assert-Linked([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Get-LinkedHash([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Test-LinkedPopulation {
    $subject = [guid]'12345678-4321-4321-9012-123456789abc'
    $peer = [guid]'22345678-4321-4321-9012-123456789abc'
    $age = [TimeSpan]::FromMinutes(5)
    $key = [byte[]](1..32)
    $temp = [IO.Directory]::CreateDirectory((Join-Path $root 'pair')).FullName
    $artifactPath = Join-Path $temp 'original.json'
    $originPath = Join-Path $temp 'proof.json'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $acl = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $temp
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity.User, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
        ))
        Microsoft.PowerShell.Security\Set-Acl -LiteralPath $temp -AclObject $acl
    }
    finally {
        $identity.Dispose()
    }

    [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('SetDenied')
    $population.Checks[0].AllowPasswordNeverExpires = $false
    $reader = (New-ADAnalyzer -WorkerProfile $population -UseScanWorker).Assessment
    $ordinary = $reader.Plan()
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulationPlan($ordinary)
    $original = $reader.Scan($ordinary, $credential)
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulation($ordinary, $original, $true)
    $issued = $original.GetDomainEvaluation()
    $selected = $issued.Checks[0].Results[0]
    $window = $selected.GetObservationWindow()
    $artifact = [ADAnalyzer.Assessment.Documents]::PreparePopulation(
        $original, 'expiry', $subject, 'population-fixture', 'v1'
    )
    $origin = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($original, $artifact, $key)
    $artifactBytes = $artifact.GetBytes()
    $originBytes = $origin.GetBytes()
    $artifactText = [Text.Encoding]::UTF8.GetString($artifactBytes)
    $originText = [Text.Encoding]::UTF8.GetString($originBytes)
    Assert-Linked ($artifact.Sha256 -eq (Get-LinkedHash $artifactBytes) -and
        $origin.Sha256 -eq (Get-LinkedHash $originBytes) -and
        $artifactText.Contains($issued.Collection.CollectionId.ToString('D')) -and
        $originText.Contains($selected.GetFindingId().ToString('D')) -and
        $originText.Contains($selected.GetObservationId().ToString('D')) -and
        -not $originText.Contains($credential.UserName) -and
        -not $artifactText.Contains($credential.UserName)) 'Prepared identities or reader redaction changed.'
    [IO.File]::WriteAllBytes($artifactPath, $artifactBytes)
    [IO.File]::WriteAllBytes($originPath, $originBytes)

    # Independent selection uses the issued identities, approved paths and exact fixture digests.
    $finding = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
        'population-fixture', 'v1', (Get-LinkedHash $artifactBytes), $issued.EvaluationId.ToString('D'),
        $selected.GetFindingId().ToString('D'), $selected.GetObservationId().ToString('D'), '1',
        $subject, $issued.Collection.Batches[0].ObservedAt, $window, $window.Latest.AddMinutes(5)
    )
    $selection = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
        $finding, $artifactPath, $originPath, (Get-LinkedHash $originBytes)
    )
    $approval = [ADAnalyzer.Assessment.PopulationApproval]::new($selection, 'expiry', $true)

    & {
        $originText = [Text.Encoding]::UTF8.GetString($originBytes)
        $otherId = '55555555-5555-4555-8555-555555555555'
        Assert-Linked (
            $finding.SubjectGuid -eq $subject -and
            $finding.Sha256 -ceq (Get-LinkedHash $artifactBytes) -and
            $selection.OriginSha256 -ceq (Get-LinkedHash $originBytes) -and
            $finding.SubjectGuid -ne [guid]$otherId -and
            $finding.EvaluationId -cne $otherId -and
            $finding.FindingId -cne $otherId -and
            $finding.ObservationId -cne $otherId
        ) 'The linked refusal fixtures need a distinct subject and exact approved inputs.'

        $cases = @(
            'WrongEvaluation'
            'WrongSubject'
            'WrongFinding'
            'WrongObservation'
            'WrongDigest'
            'ForeignOrigin'
            'ReplacedArtifact'
            'MissingOrigin'
            'UnqualifiedOrigin'
            'IncompatibleKey'
            'Revoked'
            'UnauthorizedStandalone'
            'Expired'
        )
        foreach ($caseName in $cases) {
            $evaluationId = $finding.EvaluationId
            $subjectId = $subject
            $findingId = $finding.FindingId
            $observationId = $finding.ObservationId
            $digest = $finding.Sha256
            $through = $finding.ValidThrough
            $proof = $originText
            $originDigest = $selection.OriginSha256
            $bindingKey = $key
            $expectedReason = $null
            $requestStandalone = $caseName -ceq 'UnauthorizedStandalone'
            $movedOrigin = $null
            $restoreArtifact = $false
            $restoreOrigin = $false
            try {
                switch -CaseSensitive ($caseName) {
                    WrongEvaluation { $evaluationId = $otherId }
                    WrongSubject { $subjectId = [guid]$otherId }
                    WrongFinding { $findingId = $otherId }
                    WrongObservation { $observationId = $otherId }
                    Expired {
                        # Keep the exact issued pair and observation. Vary only approval validity.
                        $through = $finding.OriginalWindow.Latest.AddTicks(1)
                        Assert-Linked ([DateTimeOffset]::UtcNow -gt $through) 'The original approval has not expired.'
                    }
                    WrongDigest {
                        $digest = '0' * 64
                        Assert-Linked ($digest -cne $finding.Sha256) 'The wrong digest control matched the original.'
                    }
                    ForeignOrigin {
                        # Approve the altered proof independently while keeping the original bytes unchanged.
                        $proof = $originText.Replace(
                            ('"findingId":"' + $finding.FindingId + '"'), ('"findingId":"' + $otherId + '"')
                        )
                    }
                    ReplacedArtifact {
                        $restoreArtifact = $true
                        [IO.File]::WriteAllBytes($artifactPath, $originBytes)
                    }
                    MissingOrigin {
                        $backup = $originPath + '.' + [guid]::NewGuid().ToString('N')
                        [IO.File]::Move($originPath, $backup)
                        $movedOrigin = $backup
                        $expectedReason = 'OriginalOriginUnavailable'
                    }
                    UnqualifiedOrigin {
                        $proof = $originText.Replace('"selectedCoverageVerified":true', '"selectedCoverageVerified":false')
                        $expectedReason = 'OriginalSelectedCoverageUnverified'
                    }
                    IncompatibleKey {
                        $bindingKey = $key.Clone()
                        $bindingKey[0] = $bindingKey[0] -bxor 1
                        $expectedReason = 'OriginalReaderBindingUnverified'
                    }
                }
                if ($caseName -cin 'ForeignOrigin', 'UnqualifiedOrigin') {
                    Assert-Linked ($proof -cne $originText) "The $caseName fixture did not alter the intended field."
                    $bytes = [Text.Encoding]::UTF8.GetBytes($proof)
                    $originDigest = Get-LinkedHash $bytes
                    $restoreOrigin = $true
                    [IO.File]::WriteAllBytes($originPath, $bytes)
                }
                $selected = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
                    $finding.ArtifactId, $finding.ArtifactVersion, $digest, $evaluationId,
                    $findingId, $observationId, $finding.RuleVersion, $subjectId,
                    $finding.ObservedAt, $finding.OriginalWindow, $through
                )
                $pair = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
                    $selected, $artifactPath, $originPath, $originDigest
                )
                $grant = [ADAnalyzer.Assessment.PopulationApproval]::new($pair, 'expiry', (-not $requestStandalone))
                [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('LinkedClear')
                try {
                    $plan = $reader.PlanPopulationRecheck($grant)
                    [ADAnalyzer.Assessment.DomainPagingCases]::AssertPopulationIdle()
                    if ($caseName -ceq 'Revoked') {
                        [void]$grant.Revoke()
                    }

                    $result = $null
                    $failure = $null
                    try {
                        $result = $reader.ScanPopulationRecheck(
                            $plan, $grant, $bindingKey, $credential, $age, $requestStandalone
                        )
                    }
                    catch {
                        $failure = $_.Exception.GetBaseException()
                    }
                    if ($null -eq $expectedReason) {
                        if ($caseName -ceq 'Expired') {
                            Assert-Linked ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'currentApproval') (
                                'An expired original was not refused at the approval boundary.'
                            )
                        }
                        Assert-Linked (
                            $null -eq $result -and
                            ($failure -is [ArgumentException] -or $failure -is [IO.InvalidDataException]) -and
                            -not $failure.Message.Contains($artifactPath) -and
                            -not $failure.Message.Contains($originPath)
                        ) "The $caseName selection did not fail before acquisition with a redacted refusal."
                    }
                    else {
                        Assert-Linked ($null -eq $failure -and $null -ne $result) (
                            "The $caseName selection discarded the admitted original."
                        )
                        $report = [ADAnalyzer.Assessment.Reports]::ForPopulationRecheck($result)
                        Assert-Linked (
                            $report.Outcome -ceq 'Incomplete' -and $report.Reason -ceq $expectedReason -and
                            $report.Original.Outcome -ceq 'Finding' -and $report.Original.Coverage -ceq 'Limited' -and
                            $report.Original.EvaluationId -ceq $finding.EvaluationId -and
                            $report.Original.EvidenceSha256 -ceq $finding.Sha256 -and
                            $report.Original.ArtifactId -ceq $finding.ArtifactId -and
                            $report.Original.ArtifactVersion -ceq $finding.ArtifactVersion -and
                            $null -eq $report.FreshRunId -and $null -eq $report.FreshObservationId -and
                            $null -eq $report.GetStandaloneObservation()
                        ) "The $caseName selection changed the original or supplied unapproved fresh evidence."
                    }
                }
                finally {
                    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyNoPopulationReads()
                }
            }
            finally {
                if ($null -ne $movedOrigin) {
                    [IO.File]::Move($movedOrigin, $originPath)
                }
                if ($restoreOrigin) {
                    [IO.File]::WriteAllBytes($originPath, $originBytes)
                }
                if ($restoreArtifact) {
                    [IO.File]::WriteAllBytes($artifactPath, $artifactBytes)
                }
            }
            Assert-Linked (
                (Get-LinkedHash ([IO.File]::ReadAllBytes($artifactPath))) -ceq $finding.Sha256 -and
                (Get-LinkedHash ([IO.File]::ReadAllBytes($originPath))) -ceq $selection.OriginSha256
            ) "The $caseName refusal did not leave the exact artifact and origin available."
        }
        'PASS population exact selection and pre-dispatch refusals'
        'PASS population expired original approval refused before fresh I/O'
    }

    foreach ($field in 'SourceId', 'ProfileId') {
        $wrongProfile = $population.Clone()
        $wrongProfile[$field] = if ($field -ceq 'SourceId') { 'different-directory' } else { 'different-profile' }
        [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('LinkedClear')
        $wrongReader = (New-ADAnalyzer -WorkerProfile $wrongProfile -UseScanWorker).Assessment
        $wrongPlan = $wrongReader.PlanPopulationRecheck($approval)
        [ADAnalyzer.Assessment.DomainPagingCases]::AssertPopulationIdle()
        $failure = $null
        try {
            $null = $wrongReader.ScanPopulationRecheck($wrongPlan, $approval, $key, $credential, $age, $false)
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        [ADAnalyzer.Assessment.DomainPagingCases]::VerifyNoPopulationReads()
        Assert-Linked ($failure -is [IO.InvalidDataException] -and
            $failure.Message -ceq 'The approved selection does not identify the admitted original.') (
            "The changed $field did not fail at original admission."
        )
    }
    'PASS population wrong source refused before fresh I/O'
    'PASS population changed profile refused before fresh I/O'

    $revocable = [ADAnalyzer.Assessment.PopulationApproval]::new($selection, 'expiry', $false)
    [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('LinkedClear')
    [ADAnalyzer.Assessment.DomainPagingCases]::ConfigureOriginal($selection, $revocable)
    $revocablePlan = $reader.PlanPopulationRecheck($revocable)
    [ADAnalyzer.Assessment.DomainPagingCases]::AssertPopulationIdle()
    $failure = $null
    try {
        $null = $reader.ScanPopulationRecheck($revocablePlan, $revocable, $key, $credential, $age, $false)
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyRevokedWorker()
    Assert-Linked ($null -ne $failure) 'Revocation after worker admission allowed a fresh send.'
    'PASS population invalidation at worker dispatch'

    $late = [ADAnalyzer.Assessment.PopulationApproval]::new($selection, 'expiry', $true)
    [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('LinkedRevokeLate')
    [ADAnalyzer.Assessment.DomainPagingCases]::ConfigureOriginal($selection, $late)
    $latePlan = $reader.PlanPopulationRecheck($late)
    [ADAnalyzer.Assessment.DomainPagingCases]::AssertPopulationIdle()
    $failure = $null
    try {
        $null = $reader.ScanPopulationRecheck($latePlan, $late, $key, $credential, $age, $true)
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulationReads($true)
    Assert-Linked ($failure -is [InvalidOperationException]) 'Revocation during the final send released a result.'

    # Match the original raw pages but withhold the selected observation's comparable view proof.
    [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('SelectedGap')
    $gapPlan = $reader.Plan()
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulationPlan($gapPlan)
    $gap = $reader.Scan($gapPlan, $credential)
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulation($gapPlan, $gap, $true)
    $gapEvidence = $gap.GetDomainEvaluation()
    $gapRow = $gapEvidence.Checks[0].Results[0]
    $gapBody = [ADAnalyzer.Assessment.Documents]::PreparePopulation(
        $gap, 'expiry', $subject, 'population-gap', 'v1'
    )
    $gapProof = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($gap, $gapBody, $key)
    Assert-Linked ($gapEvidence.Status -ceq 'Limited' -and $gapRow.Outcome -ceq 'Finding' -and
        [Text.Encoding]::UTF8.GetString($gapProof.GetBytes()).Contains('"selectedCoverageVerified":false')) (
        'An observation without a comparable view was admitted as verified.'
    )
    $gapSelection = [ADAnalyzer.Assessment.AccountRecheckSelection]::new(
        'population-gap', 'v1', (Get-LinkedHash $gapBody.GetBytes()), $gapEvidence.EvaluationId.ToString('D'),
        $gapRow.GetFindingId().ToString('D'), $gapRow.GetObservationId().ToString('D'), '1',
        $subject, $gapRow.GetObservationWindow().Latest, $gapRow.GetObservationWindow(),
        $gapRow.GetObservationWindow().Latest.AddMinutes(5)
    )
    $gapOrigin = [ADAnalyzer.Assessment.AccountOriginSelection]::new(
        $gapSelection, $artifactPath, $originPath, (Get-LinkedHash $gapProof.GetBytes())
    )
    $gapApproval = [ADAnalyzer.Assessment.PopulationApproval]::new($gapOrigin, 'expiry', $false)
    try {
        [IO.File]::WriteAllBytes($artifactPath, $gapBody.GetBytes())
        [IO.File]::WriteAllBytes($originPath, $gapProof.GetBytes())
        [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation('LinkedClear')
        $gapRequest = $reader.PlanPopulationRecheck($gapApproval)
        [ADAnalyzer.Assessment.DomainPagingCases]::AssertPopulationIdle()
        $gapResult = $reader.ScanPopulationRecheck($gapRequest, $gapApproval, $key, $credential, $age, $false)
        $gapReport = [ADAnalyzer.Assessment.Reports]::ForPopulationRecheck($gapResult)
        [ADAnalyzer.Assessment.DomainPagingCases]::VerifyNoPopulationReads()
        Assert-Linked ($gapReport.Original.Coverage -ceq 'Limited' -and
            $gapReport.Original.Outcome -ceq 'Finding' -and
            $gapReport.Original.EvaluationId -ceq $gapSelection.EvaluationId -and
            $gapReport.Outcome -ceq 'Incomplete' -and $gapReport.Reason -ceq 'OriginalSelectedCoverageUnverified' -and
            $null -eq $gapReport.FreshRunId -and $null -eq $gapReport.GetStandaloneObservation()) (
            'The matched selected coverage gap did not stay recorded and incomplete.'
        )
    }
    finally {
        [IO.File]::WriteAllBytes($artifactPath, $artifactBytes)
        [IO.File]::WriteAllBytes($originPath, $originBytes)
    }
    'PASS population issued Limited original with selected gap'


    foreach ($scenario in 'LinkedClear', 'LinkedSet', 'ClearDenied', 'SetDenied', 'LinkedDenied',
        'LinkedEmpty', 'LinkedOmitted', 'LinkedHidden', 'LinkedMissing', 'LinkedDisabled',
        'LinkedEarlier', 'LinkedOverlap', 'LinkedOtherView', 'LinkedStandalone', 'LinkedIncompletePeer', 'LinkedReplace') {
        [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation($scenario)
        [ADAnalyzer.Assessment.DomainPagingCases]::ConfigureOriginal($selection)
        $plan = $reader.PlanPopulationRecheck($approval)
        [ADAnalyzer.Assessment.DomainPagingCases]::AssertPopulationIdle()
        $separate = $scenario -ceq 'LinkedStandalone'
        $result = $reader.ScanPopulationRecheck($plan, $approval, $key, $credential, $age, $separate)
        $report = [ADAnalyzer.Assessment.Reports]::ForPopulationRecheck($result)
        [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulationReads($true)

        Assert-Linked ($report.OriginalRunId -eq $issued.Collection.RunId -and
            $report.OriginalCollectionId -eq $issued.Collection.CollectionId -and
            $report.OriginalCollectionVersion -eq 1 -and $report.SubjectGuid -eq $subject -and
            $report.CheckId -ceq 'expiry' -and $report.Original.Coverage -ceq 'Limited' -and
            $report.Original.Outcome -ceq 'Finding' -and $report.Original.ArtifactVersion -ceq 'v1' -and
            $report.Original.ArtifactId -ceq 'population-fixture' -and
            $report.Original.EvidenceSha256 -eq $artifact.Sha256 -and
            $report.Original.EvaluationId -ceq $finding.EvaluationId -and
            $report.OriginalWindow.Earliest.EqualsExact($window.Earliest) -and
            $report.OriginalWindow.Latest.EqualsExact($window.Latest) -and
            $report.OriginalFindingId -ceq $finding.FindingId -and
            $report.OriginalObservationId -ceq $finding.ObservationId -and
            $report.OriginalOriginSha256 -eq $origin.Sha256) "Original selection lost in $scenario."
        $fresh = $report.Fresh.Evaluation
        $rows = $fresh.Checks[0].Results
        Assert-Linked ($report.FreshRunId -eq $fresh.Collection.RunId -and
            $report.FreshRunId -ne $issued.Collection.RunId -and
            $report.FreshCollectionId -eq $fresh.Collection.CollectionId -and
            $report.FreshCollectionId -ne $issued.Collection.CollectionId -and
            $report.FreshCollectionVersion -eq 1 -and
            $report.FreshEvaluationId -eq $fresh.EvaluationId -and
            $report.FreshEvaluationId -ne $issued.EvaluationId -and
            $fresh.Checks[0].CheckId -ceq 'expiry' -and
            $fresh.Collection.GetBudgetUsage().ProviderAttempts -eq 3) "Lost fresh identities in $scenario."
        $denied = $scenario -in 'ClearDenied', 'SetDenied', 'LinkedDenied'
        $missing = $scenario -in 'LinkedEmpty', 'LinkedOmitted', 'LinkedDenied'
        if ($denied) {
            Assert-Linked ($fresh.Status -ceq 'Limited' -and
                $fresh.Collection.Reason -ceq 'DirectoryReadDenied') "Lost page failure in $scenario."
        }
        if ($scenario -ceq 'LinkedIncompletePeer') {
            # Both identities arrived and the roster closed. Only the second decision lacks a fact.
            $family = $fresh.Collection.GetFamilyEvidence()[0]
            Assert-Linked ($fresh.Status -ceq 'Limited' -and $fresh.Collection.Coverage -ceq 'Complete' -and
                $family.TerminalPage -and $family.Coverage -ceq 'Complete' -and $family.AcceptedBatchCount -eq 2 -and
                $family.ObservedRowCount -eq 2 -and $rows.Count -eq 2 -and $rows[0].Outcome -ceq 'Finding' -and
                $rows[0].Reason -ceq 'PasswordNeverExpiresSet' -and $null -ne $rows[0].GetFindingId() -and
                $rows[1].ObjectGuid -eq $peer -and $rows[1].Outcome -ceq 'Unknown' -and
                $rows[1].Reason -ceq 'UserAccountControlMissing' -and $null -eq $rows[1].GetObservationId() -and
                $null -eq $fresh.Collection.Batches[1].GetObservationId($peer)) (
                'The linked report lost the independent peer gap or confused it with population closure.'
            )
        }
        elseif ($scenario -notin 'SetDenied', 'ClearDenied') {
            $expectedPeer = if ($scenario -ceq 'LinkedClear') { 'Finding' } else { 'ScopedNonfinding' }
            Assert-Linked ($rows[0].ObjectGuid -eq $peer -and $rows[0].Outcome -ceq $expectedPeer -and
                $null -ne $rows[0].GetObservationId()) "Lost qualified peer in $scenario."
        }
        if ($missing) {
            $expectedReason = if ($denied) { 'DirectoryReadDenied' } else { 'SubjectNotObserved' }
            Assert-Linked ($rows.Count -eq 1 -and $report.Outcome -ceq 'Incomplete' -and
                $report.Reason -ceq $expectedReason -and $null -eq $report.FreshObservationId -and
                $null -eq $report.GetStandaloneObservation()) "A peer substituted for an omitted user in $scenario."
        }
        else {
            $index = if ($denied -or $scenario -ceq 'LinkedIncompletePeer') { 0 } else { 1 }
            $expectedRows = if ($denied) { 1 } else { 2 }
            $row = $rows[$index]
            Assert-Linked ($row.ObjectGuid -eq $subject -and $rows.Count -eq $expectedRows -and
                $report.FreshObservationId -eq $row.GetObservationId()) "Selected observation lost in $scenario."
            $expected = switch ($scenario) {
                'LinkedClear' { 'VerifiedAbsentWithinCheckedScope' }
                'LinkedReplace' { 'VerifiedAbsentWithinCheckedScope' }
                'LinkedSet' { 'Persists' }
                'LinkedIncompletePeer' { 'Persists' }
                'ClearDenied' { 'VerifiedAbsentWithinCheckedScope' }
                'SetDenied' { 'Persists' }
                default { 'Incomplete' }
            }
            Assert-Linked ($report.Outcome -ceq $expected) "Incorrect linked outcome in $scenario."
            if ($expected -cne 'Incomplete') {
                Assert-Linked ($null -ne $report.FreshObservationId -and
                    $report.FreshWindow.Earliest -gt $window.Latest -and
                    $report.FreshWindow.Latest.EqualsExact($row.GetObservationWindow().Latest) -and
                    $report.FreshObservationId -eq $fresh.Collection.Batches[$index].GetObservationId($subject) -and
                    $row.Enabled -eq $true -and $row.PasswordNeverExpires -eq ($expected -ceq 'Persists')) (
                    "A linked verdict lacked comparable decisive evidence in $scenario."
                )
            }
            elseif ($scenario -in 'LinkedHidden', 'LinkedMissing', 'LinkedDisabled') {
                $expectedReason = switch ($scenario) {
                    'LinkedHidden' { 'ReaderViewUnverified' }
                    'LinkedMissing' { 'UserAccountControlMissing' }
                    'LinkedDisabled' { 'AccountDisabled' }
                }
                Assert-Linked ($report.Reason -ceq $expectedReason -and
                    ($scenario -ceq 'LinkedDisabled' -or $null -eq $report.FreshObservationId)) (
                    "Incomplete linkage lost its decisive limitation in $scenario."
                )
            }
            elseif ($scenario -in 'LinkedEarlier', 'LinkedOverlap', 'LinkedStandalone', 'LinkedOtherView') {
                Assert-Linked ($report.Reason -ceq 'FreshObservationNotComparable' -and
                    $null -ne $report.FreshObservationId -and $row.Outcome -ceq 'ScopedNonfinding') (
                    "Comparison failure erased a fresh decision in $scenario."
                )
            }
        }
        if ($scenario -eq 'LinkedEarlier') {
            Assert-Linked ($report.FreshWindow.Latest -lt $window.Earliest) 'The earlier observation was lost.'
        }
        if ($scenario -eq 'LinkedOverlap') {
            Assert-Linked ($report.FreshWindow.Earliest -le $window.Latest -and
                $report.FreshWindow.Latest -ge $window.Earliest) 'The overlapping interval was lost.'
        }
        if ($scenario -eq 'LinkedEmpty') {
            Assert-Linked ($fresh.Collection.Reason -ceq 'PopulationRosterMismatch' -and
                $fresh.Collection.GetFamilyEvidence()[0].TerminalPage) 'Terminal omission was treated as a denial.'
        }
        $fact = $report.GetStandaloneObservation()
        if ($separate) {
            Assert-Linked ($fact.ObjectGuid -eq $subject -and $fact.Reason -ceq 'PasswordNeverExpiresClear' -and
                $fact.GetObservationId() -eq $report.FreshObservationId) 'Missing separately approved fact.'
        }
        else {
            Assert-Linked ($null -eq $fact) "Implicit standalone report in $scenario."
        }
        if ($scenario -ceq 'LinkedReplace') {
            Assert-Linked ([IO.File]::ReadAllText($artifactPath) -ceq 'replaced' -and
                [IO.File]::ReadAllText($originPath) -ceq 'replaced') 'Replacement control did not execute.'
            [IO.File]::WriteAllBytes($artifactPath, $artifactBytes)
            [IO.File]::WriteAllBytes($originPath, $originBytes)
        }
        'PASS packaged population recheck ' + $scenario
    }

    $approval.Revoke()
    $failure = $null
    try {
        $null = [ADAnalyzer.Assessment.Reports]::ForPopulationRecheck($result)
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-Linked ($failure -is [InvalidOperationException]) 'Revocation allowed a new report to be disclosed.'
    'PASS population authority checked at settlement and report'
}
Test-LinkedPopulation
