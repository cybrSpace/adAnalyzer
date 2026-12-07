class ADAnalyzerAssessmentReport {
    ADAnalyzerAssessmentReport() {
    }

    [string] Render([object]$Assessment, [string]$Format) {
        $outputs = $this.RenderReports($Assessment, $Format, '', $false)
        return $outputs[0]
    }

    [string[]] Write([object]$Assessment, [string]$Path, [string]$Format) {
        return $this.Write($Assessment, $Path, $Format, $false)
    }

    [string[]] Write([object]$Assessment, [string]$Path, [string]$Format, [bool]$DryRun) {
        if ([string]::IsNullOrEmpty($Path)) {
            throw [ArgumentException]::new('An assessment report output path is required.', 'Path')
        }
        return $this.RenderReports($Assessment, $Format, $Path, $DryRun)
    }

    [string[]] WriteNew([object]$Assessment, [string]$Path) {
        return $this.WriteNew($Assessment, $Path, $false)
    }

    [string[]] WriteNew([object]$Assessment, [string]$Path, [bool]$DryRun) {
        if ([string]::IsNullOrEmpty($Path)) {
            throw [ArgumentException]::new('An assessment report output path is required.', 'Path')
        }
        return $this.RenderReports($Assessment, 'Json', $Path, $DryRun, $true)
    }

    hidden [hashtable] Prepare([object]$Assessment) {
        $document = [ADAnalyzerOperationDocumentReader]::new().Read($Assessment)
        $safe = [ADAnalyzerEvidenceProjector]::new().Project($document)
        $findings = @(Get-ADAnalyzerOperationValue $safe ($this.FindingNames()) @())
        return @{
            Safe = $safe
            Findings = $findings
        }
    }

    hidden [string[]] GetFormats([string]$Format, [bool]$AllowAll) {
        if ($Format -in 'Json', 'Html', 'Csv') {
            return @($Format)
        }
        if ($AllowAll -and $Format -eq 'All') {
            return @('Json', 'Html', 'Csv')
        }
        if ($AllowAll) {
            throw [ArgumentException]::new('Use Json, Html, Csv, or All.', 'Format')
        }
        throw [ArgumentException]::new('Use Json, Html, or Csv.', 'Format')
    }

    hidden [string] GetOutputPath([string]$Path, [string]$Format, [string]$Item) {
        if ($Format -eq 'All') {
            return $Path.TrimEnd('.') + '.' + $Item.ToLowerInvariant()
        }
        return $Path
    }

    hidden [string] GetReportFileSystemPath([string]$Path) {
        $provider = $null
        $fullPath = ''
        $context = Get-Variable -Name ExecutionContext -ValueOnly -ErrorAction Stop
        $drive = $null
        try {
            $fullPath = $context.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
                $Path,
                [ref]$provider,
                [ref]$drive
            )
        }
        catch [Management.Automation.DriveNotFoundException],
            [Management.Automation.ProviderNotFoundException],
            [Management.Automation.ProviderInvocationException],
            [ArgumentException],
            [InvalidOperationException],
            [NotSupportedException] {
            # Keep normal destination diagnostics with the writer.
            return ''
        }
        if ($null -eq $provider -or $provider.Name -ne 'FileSystem') {
            return ''
        }
        return $fullPath
    }

    hidden [bool] HasSavedSourceDestination(
        [string]$SourcePath,
        [string]$Path,
        [string]$Format,
        [string[]]$Items,
        [bool]$CheckFileIdentity
    ) {
        if ([string]::IsNullOrEmpty($SourcePath)) {
            return $false
        }

        $comparison = [StringComparison]::Ordinal
        if ([IO.Path]::DirectorySeparatorChar -eq [char]92) {
            $comparison = [StringComparison]::OrdinalIgnoreCase
        }
        foreach ($item in $Items) {
            $destination = $this.GetReportFileSystemPath($this.GetOutputPath($Path, $Format, $item))
            if ($SourcePath.Equals($destination, $comparison)) {
                return $true
            }
            if ($CheckFileIdentity -and $SourcePath.Equals($destination, [StringComparison]::OrdinalIgnoreCase) -and
                (Test-ADAnalyzerMacFileAlias -Source $SourcePath -Destination $destination)) {
                return $true
            }
            if ($CheckFileIdentity -and $destination -and
                (Test-ADAnalyzerSavedReportParentAlias -Source $SourcePath -Destination $destination)) {
                return $true
            }
        }
        return $false
    }

    hidden [string[]] FindingNames() {
        return @('Findings', 'Checks')
    }

    hidden [string[]] StatusNames() {
        return @('Pass', 'Fail', 'Unknown', 'Unreadable', 'Invalid', 'NotConfigured', 'NotApplicable')
    }

    hidden [string] GetReviewState([int]$CheckCount, [int]$ErrorCount, [hashtable]$Counts) {
        if (-not $CheckCount) {
            return 'No checks collected'
        }
        if ($ErrorCount -or $Counts.Unknown -or $Counts.Unreadable -or $Counts.Invalid) {
            return 'Incomplete evidence: review unknowns and collection errors'
        }
        if ($Counts.Fail) {
            return 'Failed checks require review'
        }
        return 'No failed checks recorded'
    }

    hidden [Text.StringBuilder] BeginHtml([hashtable]$Fields, [hashtable]$Counts, [string]$State) {
        $builder = [Text.StringBuilder]::new()
        $null = $builder.Append('<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AD Analyzer assessment</title><style>body{font:15px system-ui,sans-serif;color:#1e293b;background:#f8fafc;max-width:1450px;margin:2rem auto;padding:0 1.2rem}h1{font-size:2rem;margin-bottom:.3rem}h2{margin-top:2rem}p{line-height:1.5}.meta{color:#475569}.state{border-left:4px solid #2563eb;padding:.8rem 1rem;background:white}.cards{display:flex;flex-wrap:wrap;gap:.6rem;margin:1.2rem 0}.card{background:white;border:1px solid #cbd5e1;border-radius:.4rem;padding:.6rem 1rem}.card b{font-size:1.4rem;display:block}.table{overflow-x:auto}table{width:100%;border-collapse:collapse;background:white;font-size:.9rem}th,td{border:1px solid #cbd5e1;text-align:left;vertical-align:top;padding:.6rem;overflow-wrap:anywhere}th{background:#e2e8f0}.fail{color:#9f1239;font-weight:700}.pass{color:#166534}.unknown{color:#92400e}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f5f9;padding:1rem}details{margin:.4rem 0}summary{cursor:pointer;color:#1d4ed8}.muted{color:#64748b}</style></head><body>')
        $null = $builder.Append(
            '<h1>Active Directory assessment</h1><p class="meta">Target: <strong>' +
            $Fields.Target + '</strong><br>Profile: ' + $Fields.ProfileName + ' ' + $Fields.ProfileVersion +
            '<br>State: ' + $Fields.RecordedState + '<br>Run: ' + $Fields.RunId +
            '<br>Collected: ' + $Fields.Timestamp + '</p>'
        )
        $null = $builder.Append(
            '<p class="state">' + [Net.WebUtility]::HtmlEncode($State) +
            '. Findings are evidence for review, not authorization to change directory objects.</p><div class="cards">'
        )
        foreach ($status in $this.StatusNames()) {
            $null = $builder.Append(
                '<div class="card"><b>' + [string]$Counts[$status] + '</b>' +
                [Net.WebUtility]::HtmlEncode($status) + '</div>'
            )
        }
        $null = $builder.Append(
            '</div><h2>Collection coverage</h2><div class="table"><table><thead><tr>' +
            '<th>Source or capability</th><th>Collection state / evidence</th></tr></thead><tbody>'
        )
        return $builder
    }

    hidden [object[]] GetCoverageNames([object]$Coverage) {
        $names = @(
            if ($Coverage -is [Collections.IDictionary]) {
                ([Collections.IDictionary].GetProperty('Keys')).GetValue($Coverage, $null)
            }
            elseif ($Coverage) {
                foreach ($property in $Coverage.PSObject.Properties) {
                    $property.Name
                }
            }
        )
        return $names
    }

    hidden [void] AddCoverageRow([Text.StringBuilder]$Builder, [string]$Name, [object]$Value) {
        $null = $Builder.Append('<tr><td>' + $Name + '</td><td>' + $Value + '</td></tr>')
    }

    hidden [void] BeginChecks([Text.StringBuilder]$Builder, [int]$CoverageCount) {
        if (-not $CoverageCount) {
            $null = $Builder.Append('<tr><td colspan="2" class="muted">Coverage was not recorded.</td></tr>')
        }
        $null = $Builder.Append(
            '</tbody></table></div><h2>Checks and findings</h2><div class="table"><table><thead><tr>' +
            '<th>Rule</th><th>Target</th><th>Status</th><th>Severity</th><th>Expected</th>' +
            '<th>Observed</th><th>Evidence</th></tr></thead><tbody>'
        )
    }

    hidden [void] AddCheckRow([Text.StringBuilder]$Builder, [hashtable]$Fields) {
        $statusClass = if ($Fields.Status -eq 'Fail') {
            'fail'
        }
        elseif ($Fields.Status -eq 'Pass') {
            'pass'
        }
        else {
            'unknown'
        }
        $statusLabel = $Fields.Status
        if ($Fields.Suppressed) {
            $statusLabel += ' (suppressed)'
        }

        $null = $Builder.Append(
            '<tr><td>' + $Fields.Rule + '</td><td>' + $Fields.Target + '</td><td class="' +
            $statusClass + '">' + [Net.WebUtility]::HtmlEncode($statusLabel) + '</td><td>' +
            $Fields.Severity + '</td><td>' + $Fields.Expected + '</td><td>' + $Fields.Observed +
            '</td><td>' + $Fields.Message + '<details><summary>View evidence</summary><pre>' +
            $Fields.Evidence + '</pre></details></td></tr>'
        )
    }

    hidden [void] EndChecks([Text.StringBuilder]$Builder, [int]$CheckCount) {
        if (-not $CheckCount) {
            $null = $Builder.Append('<tr><td colspan="7" class="muted">No check results are present in this snapshot.</td></tr>')
        }
        $null = $Builder.Append('</tbody></table></div>')
    }

    hidden [void] AddCollectionErrors([Text.StringBuilder]$Builder, [object]$EncodedErrors) {
        $null = $Builder.Append('<h2>Collection errors</h2><pre>' + $EncodedErrors + '</pre>')
    }

    hidden [void] AddComparison([Text.StringBuilder]$Builder, [object]$Assessment) {
        $projector = [ADAnalyzerEvidenceProjector]::new()
        $comparison = $projector.GetValue($Assessment, @('Comparison'))
        $kind = $projector.GetValue($comparison, @('ComparisonType'))
        $version = $projector.GetValue($comparison, @('SchemaVersion'))
        if ($kind -isnot [string] -or $kind -cne 'ADAnalyzerAssessmentComparison' -or
            ($version -isnot [int] -and $version -isnot [long]) -or $version -ne 1) {
            return
        }

        $reference = $projector.GetValue($comparison, @('ReferenceRunId'))
        $difference = $projector.GetValue($comparison, @('DifferenceRunId'))
        $null = $Builder.Append(
            '<section aria-labelledby="assessment-comparison"><h2 id="assessment-comparison">' +
            'Assessment comparison</h2><dl><dt>Reference run</dt><dd>' +
            $this.ComparisonText($reference, 'Unavailable') + '</dd><dt>Difference run</dt><dd>' +
            $this.ComparisonText($difference, 'Unavailable') + '</dd></dl><dl>'
        )

        $summary = $projector.GetValue($comparison, @('Summary'))
        foreach ($change in @('New', 'Resolved', 'Changed', 'Unchanged')) {
            $count = $projector.GetValue($summary, @($change))
            $display = 'Unavailable'
            if (($count -is [int] -or $count -is [long]) -and $count -ge 0) {
                $display = $count.ToString([Globalization.CultureInfo]::InvariantCulture)
            }
            $null = $Builder.Append('<dt>' + $change + '</dt><dd>' + $display + '</dd>')
        }
        $null = $Builder.Append('</dl>')

        $changes = $projector.GetValue($comparison, @('Changes'))
        if ($changes -is [array]) {
            $this.AddComparisonRows($Builder, $changes, $projector)
        }
        else {
            $null = $Builder.Append('<p>Recorded comparison rows are unavailable.</p>')
        }
        $null = $Builder.Append('</section>')
    }

    hidden [void] AddComparisonRows(
        [Text.StringBuilder]$Builder,
        [object[]]$Changes,
        [ADAnalyzerEvidenceProjector]$Projector
    ) {
        $null = $Builder.Append(
            '<div class="table"><table><thead><tr><th>Rule</th><th>Target</th>' +
            '<th>Change</th><th>Reason</th></tr></thead><tbody>'
        )
        $hasRows = $false
        foreach ($row in $Changes) {
            $change = $Projector.GetValue($row, @('Change'))
            if ($change -isnot [string] -or $change -cnotin 'New', 'Resolved', 'Changed') {
                continue
            }

            $rule = $Projector.GetValue($row, @('RuleId'))
            $target = $Projector.GetValue($row, @('Target'))
            $reason = $Projector.GetValue($row, @('Reason'))
            $explanation = ''
            if ($reason -is [string]) {
                switch -CaseSensitive ($reason) {
                    'NotObservedInDifference' {
                        $explanation = ' Check coverage and collect fresh evidence for this rule and target.'
                    }
                    'RulePredicateChanged' {
                        $explanation = ' Review the recorded rule requirements before interpreting the status change.'
                    }
                    'DirectoryEvidenceInsufficient' {
                        $explanation = ' Collect comparable account evidence from the selected directory scope.'
                    }
                    'DirectoryObservationNotNewer' {
                        $explanation = ' Collect a newer observation for this account and scope.'
                    }
                    'PolicyVersionMismatch' {
                        $explanation = ' Check the recorded directory and SYSVOL versions for this policy side.'
                    }
                }
            }
            $null = $Builder.Append(
                '<tr><td>' + $this.ComparisonText($rule, 'Unavailable') +
                '</td><td>' + $this.ComparisonText($target, 'Unavailable') +
                '</td><td>' + $change +
                '</td><td>' + $this.ComparisonText($reason, '') + $explanation + '</td></tr>'
            )
            $hasRows = $true
        }
        if (-not $hasRows) {
            $null = $Builder.Append('<tr><td colspan="4" class="muted">No changed rows available.</td></tr>')
        }
        $null = $Builder.Append('</tbody></table></div>')
    }

    hidden [string] ComparisonText([object]$Value, [string]$Fallback) {
        if (($Value -is [string] -and $Value.Length -gt 0) -or $Value -is [guid]) {
            return [Net.WebUtility]::HtmlEncode([string]$Value)
        }
        return $Fallback
    }

    hidden [string] FinishHtml([Text.StringBuilder]$Builder, [object]$EncodedSnapshot) {
        $null = $Builder.Append(
            '<details><summary>Full assessment snapshot (secret presence only)</summary><pre>' +
            $EncodedSnapshot + '</pre></details><p class="muted">' +
            'Standalone report. No external scripts, fonts, or resources are loaded.</p></body></html>'
        )
        return $Builder.ToString()
    }

    hidden [object] BuildCsvRow([hashtable]$Fields) {
        return [pscustomobject][ordered]@{
            RuleId = $Fields.RuleId
            Target = $Fields.Target
            Status = $Fields.Status
            Severity = $Fields.Severity
            Evidence = $Fields.Evidence
        }
    }

    hidden [string] EmptyCsv() {
        return '"RuleId","Target","Status","Severity","Evidence"'
    }

    hidden [string[]] RenderReports([object]$Assessment, [string]$Format, [string]$Path, [bool]$DryRun) {
        return $this.RenderReports($Assessment, $Format, $Path, $DryRun, $false)
    }

    hidden [string[]] RenderReports(
        [object]$Assessment,
        [string]$Format,
        [string]$Path,
        [bool]$DryRun,
        [bool]$CreateOnly
    ) {
        $ErrorActionPreference = 'Stop'
        $writeFiles = -not [string]::IsNullOrEmpty($Path)
        if ($CreateOnly -and (-not $writeFiles -or $Format -ne 'Json')) {
            throw [ArgumentException]::new('CreateOnly requires a Json report destination.')
        }
        $formats = $this.GetFormats($Format, $writeFiles)
        if (-not $writeFiles -and $Assessment -is [string]) {
            throw [ArgumentException]::new('Render requires an in-memory assessment.', 'Assessment')
        }

        $report = $this.Prepare($Assessment)
        if ($DryRun) {
            return [string[]]@()
        }
        if ($Assessment -is [string]) {
            $sourcePath = $this.GetReportFileSystemPath($Assessment)
            try {
                if ($this.HasSavedSourceDestination($sourcePath, $Path, $Format, $formats, -not $CreateOnly)) {
                    throw 'A report destination matches the saved assessment source.'
                }
            }
            catch {
                throw
            }
        }

        $outputs = @(
            foreach ($item in $formats) {
                $content = switch ($item) {
                    'Json' {
                        ConvertTo-Json -InputObject $report.Safe -Depth 100
                    }
                    'Html' {
                        $checks = @(Get-ADAnalyzerOperationValue $report.Safe @('Checks', 'Findings') @() | Where-Object { $null -ne $_ })
                        $errors = @(Get-ADAnalyzerOperationValue $report.Safe @('Errors') @() | Where-Object { $null -ne $_ })
                        $counts = @{}
                        foreach ($status in $this.StatusNames()) {
                            $counts[$status] = @($checks | Where-Object Status -eq $status).Count
                        }
                        $state = $this.GetReviewState($checks.Count, $errors.Count, $counts)
                        $target = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $report.Safe @('Target'))
                        $profile = Get-ADAnalyzerOperationValue $report.Safe @('Profile')
                        $fields = @{
                            Target = $target
                            ProfileName = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $profile @('Name') 'Unspecified')
                            ProfileVersion = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $profile @('Version') '')
                            RunId = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $report.Safe @('RunId'))
                            Timestamp = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $report.Safe @('Timestamp'))
                            RecordedState = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $report.Safe @('State') 'Unspecified')
                        }
                        $html = $this.BeginHtml($fields, $counts, $state)

                        $data = Get-ADAnalyzerOperationValue $report.Safe @('Data')
                        $directory = Get-ADAnalyzerOperationValue $data @('Directory')
                        $coverage = Get-ADAnalyzerOperationValue $directory @('Coverage') (Get-ADAnalyzerOperationValue $report.Safe @('Coverage'))
                        $names = $this.GetCoverageNames($coverage)
                        foreach ($name in @($names | Sort-Object)) {
                            $label = [Net.WebUtility]::HtmlEncode([string]$name)
                            $value = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $coverage @([string]$name))
                            $this.AddCoverageRow($html, $label, $value)
                        }

                        $this.BeginChecks($html, $names.Count)
                        foreach ($check in $checks) {
                            $status = [string](Get-ADAnalyzerOperationValue $check @('Status'))
                            $suppressed = [bool](Get-ADAnalyzerOperationValue $check @('Suppressed') $false)
                            $evidence = Get-ADAnalyzerOperationValue $check @('Evidence')
                            $encodedEvidence = [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject $evidence -Depth 100))
                            $fields = @{
                                Status = $status
                                Suppressed = $suppressed
                                Evidence = $encodedEvidence
                                Message = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Message'))
                                Rule = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('RuleId', 'Finding'))
                                Target = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Target', 'DistinguishedName', 'SID'))
                                Severity = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Severity'))
                                Expected = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Expected'))
                                Observed = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Observed', 'Actual'))
                            }
                            $this.AddCheckRow($html, $fields)
                        }
                        $this.EndChecks($html, $checks.Count)

                        if ($errors.Count) {
                            $encodedErrors = [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject $errors -Depth 100))
                            $this.AddCollectionErrors($html, $encodedErrors)
                        }
                        $this.AddComparison($html, $report.Safe)
                        $encodedSnapshot = [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject $report.Safe -Depth 100))
                        $this.FinishHtml($html, $encodedSnapshot)
                    }
                    'Csv' {
                        $rows = @(
                            foreach ($finding in $Report.Findings) {
                                $fields = @{
                                    RuleId = Get-ADAnalyzerOperationValue $finding @('RuleId', 'Finding')
                                    Target = Get-ADAnalyzerOperationValue $finding @('Target', 'DistinguishedName', 'SID')
                                    Status = Get-ADAnalyzerOperationValue $finding @('Status')
                                    Severity = Get-ADAnalyzerOperationValue $finding @('Severity')
                                    Evidence = ConvertTo-Json -InputObject (Get-ADAnalyzerOperationValue $finding @('Evidence', 'Observed')) -Depth 100 -Compress
                                }
                                $this.BuildCsvRow($fields)
                            }
                        )
                        if ($rows.Count) {
                            ($rows | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
                        }
                        else {
                            $this.EmptyCsv()
                        }
                    }
                }
                if ($writeFiles) {
                    $outputPath = $this.GetOutputPath($Path, $Format, $item)
                    if ($CreateOnly) {
                        Write-ADAnalyzerOperationFile -Path $outputPath -Content $content -CreateOnly
                    }
                    else {
                        Write-ADAnalyzerOperationFile -Path $outputPath -Content $content
                    }
                }
                else {
                    $content
                }
            }
        )
        return $outputs
    }
}

function ConvertTo-ADAnalyzerOperationHtmlValue {
    param([AllowNull()]$Value)
    if ($null -eq $Value) {
        return ''
    }
    if ($Value -is [string] -or $Value -is [ValueType]) {
        return [Net.WebUtility]::HtmlEncode([string]$Value)
    }
    return [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject $Value -Depth 100 -Compress))
}

function ConvertTo-ADAnalyzerAssessmentHtml {
    param([Parameter(Mandatory)]$Assessment)

    # Observe and serialize in the original native scope for native stream and error capture.
    $report = [ADAnalyzerAssessmentReport]::new()
    $checks = @(Get-ADAnalyzerOperationValue $Assessment @('Checks', 'Findings') @() | Where-Object { $null -ne $_ })
    $errors = @(Get-ADAnalyzerOperationValue $Assessment @('Errors') @() | Where-Object { $null -ne $_ })
    $counts = @{}
    foreach ($status in $report.StatusNames()) {
        $counts[$status] = @($checks | Where-Object Status -eq $status).Count
    }
    $state = $report.GetReviewState($checks.Count, $errors.Count, $counts)

    $target = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $Assessment @('Target'))
    $profile = Get-ADAnalyzerOperationValue $Assessment @('Profile')
    $fields = @{
        Target = $target
        ProfileName = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $profile @('Name') 'Unspecified')
        ProfileVersion = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $profile @('Version') '')
        RunId = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $Assessment @('RunId'))
        Timestamp = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $Assessment @('Timestamp'))
        RecordedState = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $Assessment @('State') 'Unspecified')
    }
    $html = $report.BeginHtml($fields, $counts, $state)

    $data = Get-ADAnalyzerOperationValue $Assessment @('Data')
    $directory = Get-ADAnalyzerOperationValue $data @('Directory')
    $coverage = Get-ADAnalyzerOperationValue $directory @('Coverage') (Get-ADAnalyzerOperationValue $Assessment @('Coverage'))
    $names = $report.GetCoverageNames($coverage)
    foreach ($name in @($names | Sort-Object)) {
        $label = [Net.WebUtility]::HtmlEncode([string]$name)
        $value = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $coverage @([string]$name))
        $report.AddCoverageRow($html, $label, $value)
    }

    $report.BeginChecks($html, $names.Count)
    foreach ($check in $checks) {
        $status = [string](Get-ADAnalyzerOperationValue $check @('Status'))
        $suppressed = [bool](Get-ADAnalyzerOperationValue $check @('Suppressed') $false)
        $evidence = [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject (Get-ADAnalyzerOperationValue $check @('Evidence')) -Depth 100))
        $fields = @{
            Status = $status
            Suppressed = $suppressed
            Evidence = $evidence
            Message = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Message'))
            Rule = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('RuleId', 'Finding'))
            Target = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Target', 'DistinguishedName', 'SID'))
            Severity = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Severity'))
            Expected = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Expected'))
            Observed = ConvertTo-ADAnalyzerOperationHtmlValue (Get-ADAnalyzerOperationValue $check @('Observed', 'Actual'))
        }
        $report.AddCheckRow($html, $fields)
    }
    $report.EndChecks($html, $checks.Count)

    if ($errors.Count) {
        $encodedErrors = [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject $errors -Depth 100))
        $report.AddCollectionErrors($html, $encodedErrors)
    }
    $report.AddComparison($html, $Assessment)
    $encodedSnapshot = [Net.WebUtility]::HtmlEncode((ConvertTo-Json -InputObject $Assessment -Depth 100))
    return $report.FinishHtml($html, $encodedSnapshot)
}

function Export-ADAnalyzerAssessment {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)]$Assessment,
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('Json', 'Html', 'Csv', 'All')][string]$Format = 'Json',
        [switch]$CreateOnly,
        [Parameter(DontShow = $true)][string]$ComparisonReferencePath

    )

    if ($CreateOnly -and $Format -ne 'Json') {
        throw [ArgumentException]::new('CreateOnly requires Json format.', 'Format')
    }
    $document = Read-ADAnalyzerOperationDocument $Assessment
    $safe = ConvertTo-ADAnalyzerSafeData -InputObject $document
    $report = [ADAnalyzerAssessmentReport]::new()
    $findings = @(Get-ADAnalyzerOperationValue $safe ($report.FindingNames()) @())
    $formats = $report.GetFormats($Format, $true)
    $sourcePath = ''
    if ($Assessment -is [string] -and -not $WhatIfPreference) {
        $sourcePath = $report.GetReportFileSystemPath($Assessment)
    }
    $referencePath = ''
    if ($ComparisonReferencePath -and -not $WhatIfPreference) {
        $referencePath = $report.GetReportFileSystemPath($ComparisonReferencePath)
    }
    $checkedOutputs = $false
    foreach ($item in $formats) {
        $outputPath = $report.GetOutputPath($Path, $Format, $item)
        if (-not $PSCmdlet.ShouldProcess($outputPath, 'Export assessment projection')) {
            continue
        }
        if ($sourcePath -or $referencePath) {
            # Guard the whole export before publishing its first file. Later approvals may change path resolution.
            $itemsToCheck = if ($checkedOutputs) {
                @($item)
            }
            else {
                $formats
            }
            # A metadata error must end the export even in a caller using Continue.
            try {
                if ($sourcePath -and $report.HasSavedSourceDestination(
                        $sourcePath, $Path, $Format, $itemsToCheck, -not $CreateOnly
                    )) {
                    throw 'A report destination matches the saved assessment source.'
                }
                if ($referencePath -and $report.HasSavedSourceDestination(
                        $referencePath, $Path, $Format, $itemsToCheck, -not $CreateOnly
                    )) {
                    throw 'A report destination matches the saved comparison reference.'
                }
            }
            catch {
                throw
            }
            $checkedOutputs = $true
        }

        switch ($item) {
            'Json' {
                $content = ConvertTo-Json -InputObject $safe -Depth 100
            }
            'Html' {
                $content = ConvertTo-ADAnalyzerAssessmentHtml $safe
            }
            'Csv' {
                $rows = @(
                    foreach ($finding in $findings) {
                        $fields = @{
                            RuleId = Get-ADAnalyzerOperationValue $finding @('RuleId', 'Finding')
                            Target = Get-ADAnalyzerOperationValue $finding @('Target', 'DistinguishedName', 'SID')
                            Status = Get-ADAnalyzerOperationValue $finding @('Status')
                            Severity = Get-ADAnalyzerOperationValue $finding @('Severity')
                            Evidence = ConvertTo-Json -InputObject (Get-ADAnalyzerOperationValue $finding @('Evidence', 'Observed')) -Depth 100 -Compress
                        }
                        $report.BuildCsvRow($fields)
                    }
                )
                $content = if ($rows.Count) {
                    ($rows | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine
                }
                else {
                    $report.EmptyCsv()
                }
            }
        }
        if ($CreateOnly) {
            Write-ADAnalyzerOperationFile -Path $outputPath -Content $content -CreateOnly
            continue
        }
        Write-ADAnalyzerOperationFile -Path $outputPath -Content $content
    }
}
