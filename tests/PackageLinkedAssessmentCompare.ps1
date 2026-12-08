# This stage runs in a fresh process with only saved reports from the writer.
$rule = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
$reports = [ordered]@{}
$pathComparer = if ($comparison -eq [StringComparison]::OrdinalIgnoreCase) {
    [StringComparer]::OrdinalIgnoreCase
}
else {
    [StringComparer]::Ordinal
}
$reportPaths = [Collections.Generic.HashSet[string]]::new($pathComparer)
if ([IO.Directory]::GetFileSystemEntries($output).Length -ne $linkedReports.Count) {
    throw 'The linked assessment comparison requires exactly the selected saved reports.'
}

foreach ($name in $linkedReports.Keys) {
    $path = [string]$linkedReports[$name]
    if ([string]::IsNullOrWhiteSpace($path)) {
        throw ('The writer did not select a saved report for ' + $name)
    }
    if (-not [IO.Path]::IsPathRooted($path)) {
        $path = Join-Path $output $path
    }
    $path = [IO.Path]::GetFullPath($path)
    if (-not $output.Equals([IO.Path]::GetDirectoryName($path), $comparison) -or
        -not [IO.File]::Exists($path) -or -not $reportPaths.Add($path) -or
        ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) {
        throw ('The selected report must be a distinct ordinary file in the output directory: ' + $name)
    }
    $reports[$name] = @{
        Path = $path
        Hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    }
}

$source = [IO.Path]::GetFullPath((Join-Path $package 'bin/ADAssessmentComparison.ps1'))
$compareCommand = Get-Command -Name Compare-ADAnalyzerAssessment -ErrorAction Stop
if ($compareCommand -isnot [Management.Automation.FunctionInfo] -or
    -not $source.Equals($compareCommand.ScriptBlock.File, $comparison)) {
    throw 'The comparison entry point was not loaded from the unpacked package.'
}
if ($Case -ceq 'Class') {
    Set-Alias -Name Compare-ADAnalyzerAssessment -Value Stop-PackageFixtureEffect -Scope Script -Force
    $guard = Get-Command -Name Compare-ADAnalyzerAssessment -ErrorAction Stop
    if ($guard.CommandType -ne 'Alias' -or $guard.Definition -cne 'Stop-PackageFixtureEffect') {
        throw 'The direct comparison could not guard against calling the compatibility command.'
    }
    $comparer = [ADAnalyzerAssessmentComparer]::new()
}

$expectedReasons = [ordered]@{
    Earlier = 'DirectoryObservationNotNewer'
    After = $null
    Incomparable = 'DirectoryEvidenceInsufficient'
    Missing = 'NotObservedInDifference'
    Unreadable = 'NotObservedInDifference'
}

# Verify that the actual comparisons accept just file paths, without a warm product reader.
$results = @{}
foreach ($name in $expectedReasons.Keys) {
    $arguments = @{
        Reference = $reports.Before.Path
        Difference = $reports[$name].Path
    }
    $results[$name] = if ($Case -ceq 'Command') {
        & $compareCommand @arguments
    }
    else {
        $comparer.Compare($arguments.Reference, $arguments.Difference)
    }
}

$runIds = [Collections.Generic.HashSet[guid]]::new()
foreach ($name in $reports.Keys) {
    $report = $reports[$name]
    if ((Get-FileHash -LiteralPath $report.Path -Algorithm SHA256).Hash -cne $report.Hash) {
        throw ('Comparison modified the saved report: ' + $name)
    }

    # Read the reported evidence independently of the product comparer.
    $document = [IO.File]::ReadAllText($report.Path) | ConvertFrom-Json
    $runId = [guid]::Empty
    if (-not [guid]::TryParse([string]$document.RunId, [ref]$runId) -or
        $runId -eq [guid]::Empty -or -not $runIds.Add($runId)) {
        throw ('Expected a distinct saved assessment run: ' + $name)
    }
    $rows = @($document.Checks | Where-Object RuleId -CEQ $rule)
    $directory = $document.Data.Directory
    $observation = $directory.UsersObservation
    $denied = $name -ceq 'Unreadable'
    $hasAccount = $name -cnotin 'Missing', 'Unreadable'
    $coverage = if ($denied) { 'Unreadable' } else { 'Collected' }
    $observationStatus = if ($denied) { 'Unreadable' } else { 'Completed' }
    $connectionStatus = if ($observation.Mode -ceq 'PSDrive') { 'Connected' } else { 'Direct' }
    $observedAt = $observation.ObservedAt
    if ($observedAt -is [string]) {
        $observedAt = [datetime]::ParseExact(
            $observedAt, 'o', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind
        )
    }
    if ($observation.Version -ne 1 -or $observation.Status -cne $observationStatus -or
        $directory.Coverage.Users -cne $coverage -or
        $observation.Mode -cnotin 'PSDrive', 'Direct' -or $directory.DirectoryConnection.Mode -cne $observation.Mode -or
        $directory.DirectoryConnection.Status -cne $connectionStatus -or
        [string]::IsNullOrWhiteSpace($observation.SearchBase) -or
        $observation.RequestedSearchBase -cne $observation.SearchBase -or
        [string]::IsNullOrWhiteSpace($observation.Server) -or $observation.Server -ine $directory.Server -or
        $observation.Server -ine $directory.DirectoryConnection.Server -or
        [string]::IsNullOrWhiteSpace($directory.Domain.SID)) {
        throw ('The saved report lost scoped Users evidence: ' + $name)
    }
    if ($denied) {
        $userErrors = @($directory.Errors | Where-Object Collector -CEQ 'Users')
        $coverageRows = @($document.Checks | Where-Object RuleId -CEQ 'COLLECTION.USERS')
        if ($null -ne $observedAt -or $userErrors.Count -ne 1 -or
            $coverageRows.Count -ne 1 -or $coverageRows[0].Status -cne 'Unreadable') {
            throw 'The saved report did not retain the denied observation as unreadable.'
        }
    }
    elseif ($observedAt -isnot [datetime] -or $observedAt.Kind -ne [DateTimeKind]::Utc) {
        throw ('The saved report lost the completed observation time: ' + $name)
    }
    $report.RunId = $document.RunId
    $report.DomainSid = $directory.Domain.SID
    $report.Observation = $observation
    $report.ObservedAt = $observedAt
    $report.HasAccount = $hasAccount
    if (-not $hasAccount) {
        if ($rows.Count -ne 0 -or @($directory.Users).Count -ne 0) {
            throw ('Missing account evidence produced an account verdict: ' + $name)
        }
        continue
    }

    $flag = $name -ceq 'Before'
    $status = if ($flag) { 'Fail' } else { 'Pass' }
    $control = if ($flag) { 66048 } else { 512 }
    if ($rows.Count -ne 1 -or $rows[0].Status -cne $status -or
        $rows[0].Observed -isnot [bool] -or $rows[0].Observed -ne $flag -or
        $rows[0].Expected -isnot [bool] -or $rows[0].Expected) {
        throw ('The saved report lost the expected typed account verdict: ' + $name)
    }
    $row = $rows[0]
    $subjectGuid = [guid]::Empty
    $users = @($directory.Users | Where-Object ObjectGuid -EQ $row.ObjectGuid)
    if (-not [guid]::TryParse([string]$row.ObjectGuid, [ref]$subjectGuid) -or
        $subjectGuid -eq [guid]::Empty -or $users.Count -ne 1 -or
        $users[0].DistinguishedName -cne $row.Target -or
        $users[0].Enabled -isnot [bool] -or -not $users[0].Enabled -or
        $users[0].PasswordNeverExpires -isnot [bool] -or $users[0].PasswordNeverExpires -ne $flag -or
        ($users[0].UserAccountControl -isnot [int] -and $users[0].UserAccountControl -isnot [long]) -or
        $users[0].UserAccountControl -ne $control) {
        throw ('The saved assessment does not corroborate its account identity and flag: ' + $name)
    }
    $report.Row = $row
    $report.SubjectGuid = $subjectGuid
}

$before = $reports.Before
foreach ($name in $expectedReasons.Keys) {
    $difference = $reports[$name]
    $sameController = $difference.Observation.Server -ieq $before.Observation.Server
    if ($difference.DomainSid -cne $before.DomainSid -or $difference.Observation.Mode -cne $before.Observation.Mode -or
        $difference.Observation.SearchBase -cne $before.Observation.SearchBase -or
        $sameController -ne ($name -cne 'Incomparable') -or
        ($difference.HasAccount -and ($difference.SubjectGuid -ne $before.SubjectGuid -or
                $difference.Row.Target -cne $before.Row.Target))) {
        throw ('The saved follow-up lost its intended comparability boundary: ' + $name)
    }
    if ($name -ceq 'Earlier') {
        if ($difference.ObservedAt -ge $before.ObservedAt) {
            throw 'The earlier clear observation does not precede the original finding.'
        }
    }
    elseif ($name -cne 'Unreadable' -and $difference.ObservedAt -le $before.ObservedAt) {
        throw ('The follow-up observation did not occur after the original finding: ' + $name)
    }

    $result = $results[$name]
    $changes = @($result.Changes | Where-Object RuleId -CEQ $rule)
    if ($result.ComparisonType -cne 'ADAnalyzerAssessmentComparison' -or
        $result.ReferenceRunId -cne $before.RunId -or $result.DifferenceRunId -cne $difference.RunId -or
        $changes.Count -ne 1 -or $changes[0].Target -cne $before.Row.Target) {
        throw ('Comparison lost the saved run or recorded subject identity: ' + $name)
    }
    $change = $changes[0]
    if (@($change.Reference).Count -ne 1 -or
        $change.Reference[0].ObjectGuid -cne $before.Row.ObjectGuid -or
        $change.Reference[0].Status -cne 'Fail') {
        throw ('Comparison lost the original finding: ' + $name)
    }
    if ($difference.HasAccount) {
        if (@($change.Difference).Count -ne 1 -or $change.Difference[0].ObjectGuid -cne $difference.Row.ObjectGuid -or
            $change.Difference[0].Status -cne 'Pass') {
            throw ('Comparison lost the independently recorded follow-up verdict: ' + $name)
        }
    }
    elseif (@($change.Difference).Count -ne 0) {
        throw ('Comparison invented a verdict for an unobserved account: ' + $name)
    }
    $expectedChange = if ($name -ceq 'After') { 'Resolved' } else { 'Changed' }
    if ($change.Change -cne $expectedChange -or $change.Reason -cne $expectedReasons[$name]) {
        throw ('Comparison returned the wrong clearance outcome: ' + $name)
    }
}

if ([IO.Directory]::GetFileSystemEntries($output).Length -ne $reports.Count) {
    throw 'Comparison created unexpected files.'
}
