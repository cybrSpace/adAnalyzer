function Invoke-PreparedDisabledEvidenceFixture([string]$RepositoryRoot, [hashtable]$Fixture) {
    $subject = [guid]'01234567-89ab-4def-8080-28292a5cff00'
    $other = [guid]'12345678-90ab-4cde-8790-123456789abc'
    $observed = [datetimeoffset]'2030-04-01T12:00:00+00:00'
    $Fixture.Allowed[1].PopulationFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'
    $profile = New-AccountFixtureProfile
    $profile.Remove('AllowPasswordNeverExpires')
    $profile.RuleId = 'ACCOUNT.DISABLED_STATE'
    $profile.SubjectGuid = $subject
    $operations = (New-ADAnalyzer -DirectoryProfile $profile).Assessment
    $plan = $operations.Plan()
    Assert-AccountFixture ($Fixture.Trace.Count -eq 0) 'Named evidence Plan performed a provider read.'
    Invoke-AssessmentFixtureCalibration

    $cases = [ordered]@{
        Disabled = @{ Control = 514; Enabled = $false; Terminal = $true; Reader = $true; Coverage = 'Complete'; Outcome = 'Finding'; Reason = 'AccountDisabledSet' }
        Enabled = @{ Control = 512; Enabled = $true; Terminal = $true; Reader = $true; Coverage = 'Complete'; Outcome = 'ScopedNonfinding'; Reason = 'AccountDisabledClear' }
        Missing = @{ Control = $null; Enabled = $null; Terminal = $true; Reader = $true; Coverage = 'Limited'; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing' }
        PartialPresent = @{ Control = 514; Enabled = $false; Terminal = $false; Reader = $true; Coverage = 'Limited'; Outcome = 'Finding'; Reason = 'AccountDisabledSet' }
        PartialClear = @{ Control = 512; Enabled = $true; Terminal = $false; Reader = $true; Coverage = 'Limited'; Outcome = 'Unknown'; Reason = 'PageIncomplete' }
        Unverified = @{ Control = 514; Enabled = $false; Terminal = $true; Reader = $false; Coverage = 'Limited'; Outcome = 'Unknown'; Reason = 'ReaderViewUnverified' }
    }
    $directory = Join-Path ([IO.Path]::GetTempPath()) ('prepared-disabled-' + [guid]::NewGuid().ToString('D'))
    $null = [IO.Directory]::CreateDirectory($directory)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $approvedDigests = [Collections.Generic.List[string]]::new()
        foreach ($name in $cases.Keys) {
            $expected = $cases[$name]
            Reset-AssessmentFixtureObserver
            $Fixture.Response = 'SelectedFixture'
            $row = [ADAnalyzer.Assessment.UserRecord]::new(
                $subject, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', $expected.Control
            )
            $caseObservation = if ($name -ceq 'Enabled') { $observed.AddMinutes(1) } else { $observed }
            $Fixture.SelectedPage = [ADAnalyzer.Assessment.UserPage]::new(
                [ADAnalyzer.Assessment.UserRecord[]]@($row), $true, $expected.Terminal, $expected.Reader, $caseObservation
            )
            $scan = $operations.Scan($plan, $Fixture.Credential)
            $result = $scan.Results[0]
            Assert-AccountFixture ($scan.Results.Count -eq 1 -and $scan.Status -ceq $expected.Coverage -and
                $result.ObjectGuid -eq $subject -and $result.Outcome -ceq $expected.Outcome -and
                $result.Reason -ceq $expected.Reason -and
                [object]::Equals($result.Enabled, $expected.Enabled)) "The issued named rule decision differed for $name."

            $content = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $subject, 'disabled-' + $name, 'evidence-v1')
            $bytes = $content.GetBytes()
            $digest = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
            $decoded = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes))
            Assert-AccountFixture ($content.Sha256 -ceq $digest -and $decoded.ruleId -ceq 'ACCOUNT.DISABLED_STATE' -and
                $decoded.ruleVersion -ceq 'disabled-state-v1' -and
                [object]::Equals($decoded.enabled, $expected.Enabled) -and
                $null -eq $decoded.flagSet -and $decoded.recordedOutcome -ceq $expected.Outcome -and
                $decoded.recordedReason -ceq $expected.Reason -and $decoded.recordedCoverage -ceq $expected.Coverage -and
                $null -eq $decoded.PSObject.Properties['readerIdentity'] -and
                $null -eq $decoded.PSObject.Properties['userAccountControl']) "Projection changed issued disabled-state facts for $name."
            $approvedDigests.Add($digest)
            [IO.File]::WriteAllBytes((Join-Path $directory ($name + '.json')), $bytes)
            if ($name -ceq 'Disabled') {
                $json = [Text.Encoding]::UTF8.GetString($bytes)
                $unqualified = [ordered]@{
                    WrongVersion = $json.Replace('"ruleVersion":"disabled-state-v1"', '"ruleVersion":"1"')
                    ForeignFlag = $json.Replace('"flagSet":null', '"flagSet":false')
                }
                $alternateDigests = [Collections.Generic.List[string]]::new()
                foreach ($variant in $unqualified.Keys) {
                    Assert-AccountFixture ($unqualified[$variant] -cne $json) 'An unqualified artifact fixture did not change.'
                    $alternateBytes = [Text.Encoding]::UTF8.GetBytes($unqualified[$variant])
                    [IO.File]::WriteAllBytes((Join-Path $directory ($variant + '.json')), $alternateBytes)
                    $alternateDigests.Add(
                        [BitConverter]::ToString($hash.ComputeHash($alternateBytes)).Replace('-', '').ToLowerInvariant()
                    )
                }
            }

            $failure = $null
            try {
                $null = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $other, 'wrong-subject', 'evidence-v1')
            }
            catch {
                $failure = $_.Exception.GetBaseException()
            }
            Assert-AccountFixture ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'subject' -and
                $Fixture.Trace.Count -eq 2 -and $Fixture.ResponseCount -eq 2 -and
                $Fixture.AmbientAttempts.Count -eq 0) 'Preparation widened the selected subject or triggered extra acquisition.'
        }

        $child = Join-Path $PSScriptRoot 'PreparedDisabledEvidenceColdFixture.ps1'
        $engine = (Get-Process -Id $PID).Path
        $arguments = @(
            '-NoLogo'
            '-NoProfile'
            '-NonInteractive'
            '-File'
            $child
            '-RepositoryRoot'
            $RepositoryRoot
            '-Directory'
            $directory
            '-ApprovedDigests'
            (($approvedDigests.ToArray() + $alternateDigests.ToArray()) -join ',')
        )
        $output = @(& $engine @arguments)
        Assert-AccountFixture ($LASTEXITCODE -eq 0 -and
            @($output | Where-Object { $_ -ceq 'PASS cold disabled-state borrowed Open and Report' }).Count -eq 1) (
            'A fresh Class consumer did not prove the named cold evidence contract.'
        )
        'PASS unpacked package prepared disabled-state evidence and borrowed Open-to-Report'
    }
    finally {
        $hash.Dispose()
        [IO.Directory]::Delete($directory, $true)
    }
}
