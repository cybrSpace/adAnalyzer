[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][ValidateSet('Class', 'Command')][string]$Loader
)
$ErrorActionPreference = 'Stop'
$env:ADPS_LoadDefaultDrive = '0'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
if ($Loader -ceq 'Command') {
    $module = Import-Module -Name (Join-Path $PackageRoot 'ADEnvironment.psd1') -PassThru -DisableNameChecking
    if (-not $module.ExportedFunctions.ContainsKey('New-ADAnalyzer')) {
        throw 'The packaged factory is missing.'
    }
}
else {
    . (Join-Path $PackageRoot 'bin/ADAnalyzer.ps1')
}

$templates = @(
    foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PackageRoot 'profiles') -Filter 'Catalog-*.psd1' | Sort-Object Name)) {
        $part = Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $file.FullName
        if ($part.FormatVersion -ne 1) { throw 'Unexpected catalog format.' }
        $part.Rules
    }
)
$lookup = @{}
foreach ($template in $templates) {
    $lookup.Add($template.id, $template)
}
if ($lookup.Count -ne 268) { throw 'Incomplete rule inventory.' }
$example = @{
    ProfileId = 'example'
    ScopeId = 'example.invalid'
    ReaderViewId = 'reviewed'
    Families = @('User')
    Rules = @($lookup['account.expiry.flag'])
}
$entry = (New-ADAnalyzer -CatalogProfile $example).Assessment
$issued = $entry.Plan()
$row = @{
    Family = 'User'
    SubjectId = 'account-one'
    EvidenceId = 'observation-one'
    ScopeId = 'example.invalid'
    ReaderViewId = 'reviewed'
    Qualified = $true
    Facts = @{ enabled = $true; passwordNeverExpires = $true }
}
$result = $entry.Scan($issued, @($row))
$report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
if (-not [object]::ReferenceEquals($report.Evaluation, $result) -or $report.Totals['Finding'] -ne 1 -or
    $report.Evaluation.PopulationCoverage -cne 'Limited') {
    throw 'The packaged factory lost the original result or overstated population coverage.'
}

$index = @{}
$exampleById = @{}
$errorsFound = 0
$count = 0
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'catalog') -Filter '*.psd1' | Sort-Object Name)) {
    $cases = (Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $file.FullName).Cases
    foreach ($case in $cases) {
        $rule = $lookup[$case.id].Clone()
        if ($rule.held) { throw 'Held check was selected.' }
        if (-not $rule.enabled) {
            if ($file.Name -cne 'ExplicitOptIn.psd1') { throw 'Unexpected opt-in.' }
            $rule.enabled = $true
        }
        foreach ($table in @($case.Facts, $case.Parameters, $case.Bindings)) {
            foreach ($name in @($table.Keys)) {
                if ($name.EndsWith('Utc', [StringComparison]::Ordinal)) {
                    $table[$name] = [DateTimeOffset]::FromUnixTimeSeconds([long]$table[$name])
                }
            }
        }
        if (-not $exampleById.ContainsKey($case.id)) { $exampleById.Add($case.id, $case) }
        $rule.parameters = $rule.parameters.Clone()
        foreach ($name in $case.Parameters.Keys) {
            $rule.parameters[$name] = $case.Parameters[$name]
        }
        $rule.bindings = $case.Bindings
        $row = @{
            Family = $rule.family
            SubjectId = 'subject'
            EvidenceId = 'evidence'
            ScopeId = 'approved'
            ReaderViewId = 'reader'
            Qualified = $true
            Facts = $case.Facts
        }
        $row.Dimensions = @{}
        foreach ($key in $rule.each) {
            $row.Dimensions[$key] = 'synthetic-position-1'
            if ($rule.parameters[$key] -is [array] -and $rule.parameters[$key].Count -gt 0) {
                $row.Dimensions[$key] = $rule.parameters[$key][0]
            }
            if ($rule.parameters[$key] -is [string]) { $row.Dimensions[$key] = $rule.parameters[$key] }
            if ($key -ceq 'dialect' -and $case.Facts.applicableDialect) { $row.Dimensions[$key] = $case.Facts.applicableDialect }
            if ($case.Facts[$key] -is [string]) { $row.Dimensions[$key] = $case.Facts[$key] }
            if ($case.Bindings[$key] -is [string]) { $row.Dimensions[$key] = $case.Bindings[$key] }
            if ($key -ceq 'forbiddenRolesByTier') { $row.Dimensions[$key] = 'T0/Workstation' }
            if ($key -ceq 'uacControl') { $row.Dimensions[$key] = 'ConsentPromptBehaviorAdmin' }
            if ($key -ceq 'disallowedVariants' -and $case.Facts.selectedVariant) {
                $row.Dimensions[$key] = $case.Facts.selectedVariant
            }
            if ($key -ceq 'protocol' -and $case.Facts.protocol) {
                $row.Dimensions[$key] = $case.Facts.protocol
            }
        }
        if ($case.ContainsKey('Right')) {
            if ($null -eq $case.Right) { $row.Dimensions.Remove('right') }
            else { $row.Dimensions.right = $case.Right }
        }
        $expectedOutcome = $case.Outcome
        if ($rule.kind -cne 'decision') {
            if ($case.Outcome -ceq 'ScopedNonfinding') { $expectedOutcome = 'NotObserved' }
            if ($case.Outcome -ceq 'Finding') {
                $expectedOutcome = switch ($rule.kind) {
                    'collectionDiagnostic' { 'Diagnostic' }
                    'validationDiagnostic' { 'Diagnostic' }
                    'evidenceGap' { 'Unknown' }
                    'review' { 'Review' }
                    'operatorReviewReadiness' { 'Review' }
                    default { 'Observed' }
                }
            }
        }
        $count++
        try {
            $selection = @{
                ProfileId = 'synthetic'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                Families = @($rule.family)
                Rules = @($rule)
            }
            $catalog = (New-ADAnalyzer -CatalogProfile $selection).Assessment
            $plan = $catalog.Plan()
            $actual = $catalog.Scan($plan, @($row))
            if ($actual.Decisions.Count -ne 1 -or $actual.Decisions[0].Outcome -cne $expectedOutcome -or
                $actual.Decisions[0].RuleId -cne $case.id -or $actual.Decisions[0].CheckId -cne $rule.configuredCheckId) {
                throw ('Unexpected outcome ' + $actual.Decisions[0].Outcome)
            }
            $index.Add(($case.id + '/' + $case.Outcome), $true)
        }
        catch {
            $errorsFound++
            Write-Host "FAIL $($case.id) expected $($case.Outcome) $($_.Exception.Message)"
        }
    }
}
if ($count -ne 909 -or $errorsFound) { throw "Failed $errorsFound of $count cases." }
foreach ($rule in $templates) {
    if ($rule.held) { continue }
    foreach ($expected in 'Finding', 'ScopedNonfinding', 'Unknown') {
        if (-not $index.ContainsKey(($rule.id + '/' + $expected))) { throw 'Missing rule outcome.' }
    }
}
# Observations cannot replace the selected right's frozen policy or its derived SID checks.
& {
    $rule = $lookup['gpo.right.member.unapproved'].Clone()
    $approved = @{ SeBackupPrivilege = @('S-1-5-32-544'); SeRestorePrivilege = 's-1-5-32-545' }
    $rule.parameters = @{ 'Policy.AllowedUserRightSids' = $approved }
    $owner = [ADAnalyzer.Assessment.CatalogProfile]::new('rights', 'approved', 'reader', @($rule.family), @($rule))
    $plan = $owner.Plan()
    $needed = $plan.RequiredFacts($rule.family)
    if ($needed -cnotcontains 'property.setting.sid' -or
        @($needed | Where-Object { $_ -like 'rightAllowlist.*' -or $_ -ceq 'memberSid.valid' }).Count) {
        throw 'Requested derived user-right facts.'
    }
    $approved.SeBackupPrivilege[0] = 'S-1-5-32-545'
    $approved.Remove('SeRestorePrivilege')
    $facts = $exampleById[$rule.id].Facts.Clone()
    $facts['property.setting.sid'] = ' S-1-5-32-545 '
    $facts['rightAllowlist.configured'] = $false
    $facts['rightAllowlist.valid'] = $false
    $facts['memberSid.valid'] = $false
    $facts['rightAllowlist.sids'] = @('S-1-5-32-545')
    $row = @{
        Family = $rule.family; SubjectId = 'setting'; EvidenceId = 'setting-1'
        ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true; Facts = $facts
        Dimensions = @{ policyIdentity = 'policy'; configuration = 'computer'; settingPosition = '1'
            right = 'sebackupprivilege'; assignmentPosition = '1' }
    }
    if ($owner.Scan($plan, @($row)).Decisions[0].Outcome -cne 'Finding') { throw 'Bypassed right policy.' }
    $row.Dimensions.right = 'SeRestorePrivilege'
    if ($owner.Scan($plan, @($row)).Decisions[0].Outcome -cne 'ScopedNonfinding') { throw 'Lost approved right.' }
}
"PASS packaged catalog 909 decisions via $Loader"
# The fixture supplies normalized observations only. No assignment or paging proof is implied.
& {
    param([object[]]$Templates, [string]$Loader)
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version 3.0
    if ($Loader -cnotin 'Class', 'Command' -or $Templates.Count -ne 268) {
        throw 'Expected one packaged loader and all 268 reviewed templates.'
    }

    # Keep aliases local to this block. Calibrate both provider and path interception.
    $attempts = [Collections.Generic.List[string]]::new()
    function Stop-CatalogFixtureEffect {
        $attempts.Add($MyInvocation.InvocationName)
        throw 'The catalog proof attempted an ambient operation.'
    }
    foreach ($guard in @(
        'Get-ADAnalyzerDirectoryCommand', 'Read-ADAnalyzerDirectoryIdentity', 'Read-ADAnalyzerUserPage',
        'Read-ADAnalyzerGroupPage', 'Read-ADAnalyzerGpoPage', 'Open-ADAnalyzerPopulationSession',
        'Invoke-ADAnalyzerAuthorizedDirectoryRead', 'Get-ADRootDSE', 'Get-ADObject', 'Get-ADUser',
        'Get-ADComputer', 'Get-ADGroup', 'Get-ADGroupMember', 'Get-ADDefaultDomainPasswordPolicy',
        'Get-ADFineGrainedPasswordPolicy', 'Get-ADUserResultantPasswordPolicy', 'Get-GPO',
        'New-PSDrive', 'Get-CimInstance', 'Invoke-WebRequest', 'Invoke-RestMethod',
        'Import-Module', 'Get-Content', 'Resolve-Path', 'Test-Path', 'Start-Process'
    )) {
        Set-Alias -Name $guard -Value Stop-CatalogFixtureEffect -Scope Local -Force
        if ((Get-Command -Name $guard -CommandType Alias).Definition -cne 'Stop-CatalogFixtureEffect') {
            throw "Could not guard $guard."
        }
    }
    $PSModuleAutoLoadingPreference = 'None'
    try { Get-ADAnalyzerDirectoryCommand 'fixture-no-read' } catch { }
    try { Resolve-Path 'fixture-no-read:canary' } catch { }
    if (($attempts -join '|') -cne 'Get-ADAnalyzerDirectoryCommand|Resolve-Path') {
        throw 'A caught provider or path attempt escaped observation.'
    }
    $attempts.Clear()

    function Assert-CatalogDecisions($Actual, [hashtable]$Expected, [string]$Case) {
        $status = if ($Expected.Values -ccontains 'Unknown') { 'Limited' } else { 'Complete' }
        if ($Actual.Status -cne $status -or $Actual.Decisions.Count -ne $Expected.Count) {
            throw "$Case expected $status and $($Expected.Count) distinct decisions."
        }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($decision in $Actual.Decisions) {
            $key = $decision.SubjectId + '/' + $decision.CheckId
            if (-not $seen.Add($key) -or $Expected.Keys -cnotcontains $key -or
                $decision.Outcome -cne $Expected[$key]) {
                throw "$Case unexpected or duplicate $key with outcome $($decision.Outcome)."
            }
            $hasId = -not [string]::IsNullOrEmpty($decision.EvidenceId)
            if (($hasId -and $decision.EvidenceId -cne ('evidence-' + $decision.SubjectId)) -or
                (-not $hasId -and $decision.Outcome -cin 'Finding', 'ScopedNonfinding')) {
                throw "$Case missing or misbound evidence for $key."
            }
        }
    }

    function Assert-CatalogRoutes($Catalog, $Plan, [object[]]$Rows, [hashtable]$Expected, [string]$Case) {
        $scan = $Catalog.Scan($Plan, $Rows)
        Assert-CatalogDecisions $scan $Expected "$Case Scan"
        $evidence = $Catalog.Collect($Plan, $Rows)
        # Remove every fact from the first user after Collect. Evaluation must own its copy.
        $first = $Rows[0]
        $saved = $first.Facts.Clone()
        try {
            $first.Facts.Clear()
            $again = $Catalog.Evaluate($Plan, $evidence)
            Assert-CatalogDecisions $again $Expected "$Case Evaluate"
            Assert-CatalogDecisions $scan $Expected "$Case retained Scan"
        }
        finally {
            $first.Facts = $saved
        }
        if ($attempts.Count -ne 0) { throw "$Case attempted an ambient operation." }
    }

    $index = @{}
    foreach ($template in $Templates) {
        if ($template.catalog -ceq 'ResultantPolicy') {
            $index.Add($template.configuredCheckId, $template)
        }
    }
    if ($index.Count -ne 11 -or $index['resultant.lockout.attempts'].parameters.maximumAttempts -ne 6) {
        throw 'The reviewed resultant template set changed.'
    }

    # Independent configured IDs and expected object pairs, never derived from Scan or its Plan.
    $five = @('account.expiry.flag', 'resultant.lockout.attempts', 'resultant.lockout.duration',
        'resultant.lockout.reset', 'computer.disabled.flag')
    $rules = [object[]]::new(5)
    for ($i = 0; $i -lt $five.Count; $i++) {
        $rule = $index[$five[$i]].Clone()
        $rule.parameters = $rule.parameters.Clone()
        $rules[$i] = $rule
    }
    $rules[1].parameters.maximumAttempts = 5
    $families = [string[]]@('User', 'Computer')
    $catalog = [ADAnalyzer.Assessment.CatalogProfile]::new('test-v1', 'test-domain', 'reader-view', $families, $rules)
    $plan = $catalog.Plan()
    $a = @{
        Family = 'User'
        SubjectId = 'a'
        ScopeId = 'test-domain'
        ReaderViewId = 'reader-view'
        Qualified = $true
        EvidenceId = 'evidence-a'
        Facts = @{
            enabled = $true
            passwordNeverExpires = $false
            'resultant.lockoutThreshold' = 2
            'resultant.unlockMode' = 'Timed'
            'resultant.durationMinutes' = 30
            'resultant.resetWindowMinutes' = 30
        }
    }
    $b = $a.Clone()
    $b.SubjectId = 'b'
    $b.EvidenceId = 'evidence-b'
    $b.Facts = $a.Facts.Clone()
    $b.Facts.passwordNeverExpires = $true
    $b.Facts['resultant.lockoutThreshold'] = 4
    $b.Facts.Remove('resultant.resetWindowMinutes')
    $c = $a.Clone()
    $c.SubjectId = 'c'
    $c.EvidenceId = 'evidence-c'
    $c.Family = 'Computer'
    $c.Facts = @{ enabled = $false }
    $d = $a.Clone()
    $d.SubjectId = 'd'
    $d.EvidenceId = 'evidence-d'
    $d.Role = 'Excluded'
    $d.Facts = $a.Facts.Clone()
    $e = $a.Clone()
    $e.SubjectId = 'e'
    $e.EvidenceId = 'evidence-e'
    $e.Family = 'Group'
    $e.Role = 'Dependency'
    $e.Facts = @{ enabled = $true }
    $rows = [object[]]@($a, $b, $c, $d, $e)
    $expected = @{
        'a/account.expiry.flag' = 'ScopedNonfinding'
        'a/resultant.lockout.attempts' = 'ScopedNonfinding'
        'a/resultant.lockout.duration' = 'ScopedNonfinding'
        'a/resultant.lockout.reset' = 'ScopedNonfinding'
        'b/account.expiry.flag' = 'Finding'
        'b/resultant.lockout.attempts' = 'ScopedNonfinding'
        'b/resultant.lockout.duration' = 'ScopedNonfinding'
        'b/resultant.lockout.reset' = 'Unknown'
        'c/computer.disabled.flag' = 'Observed'
    }
    Assert-CatalogRoutes $catalog $plan $rows $expected '8 decisive and one missing reset'
    Assert-CatalogRoutes $catalog $plan @($b, $d, $c, $e, $a) $expected 'reordered observations'
    $b.Facts['resultant.resetWindowMinutes'] = 30
    $expected['b/resultant.lockout.reset'] = 'ScopedNonfinding'
    Assert-CatalogRoutes $catalog $plan $rows $expected '9 decisive after restoring reset'

    $rules[1].parameters.maximumAttempts = 3
    $stricter = [ADAnalyzer.Assessment.CatalogProfile]::new('test-v1', 'test-domain', 'reader-view', $families, $rules)
    $strictPlan = $stricter.Plan()
    $changed = $expected.Clone()
    $changed['b/resultant.lockout.attempts'] = 'Finding'
    Assert-CatalogRoutes $stricter $strictPlan $rows $changed 'only b exceeds three'
    Assert-CatalogRoutes $catalog $plan $rows $expected 'original maximum remains five'
    $f = $a.Clone()
    $f.SubjectId = 'f'
    $f.EvidenceId = 'evidence-f'
    $f.Facts = $a.Facts.Clone()
    $extra = $expected.Clone()
    foreach ($id in $five[0..3]) { $extra.Add("f/$id", 'ScopedNonfinding') }
    Assert-CatalogRoutes $catalog $plan ($rows + @($f)) $extra 'four new decisions'
    Assert-CatalogRoutes $catalog $plan $rows $expected 'removed subject disappears'

    # Exercise the original eleven definitions. Each omission has an independently declared impact.
    $all = [ADAnalyzer.Assessment.CatalogProfile]::new(
        'test-v1', 'test-domain', 'reader-view', $families, [object[]]@($index.Values)
    )
    $fullPlan = $all.Plan()
    $a.Facts += @{
        'resultant.minimumLengthCharacters' = 12
        'resultant.complexityRequired' = $true
        'resultant.historyCount' = 10
        'resultant.minimumAgeDays' = 1
        'resultant.maximumAgeDays' = 90
        'resultant.reversibleStorageAllowed' = $false
    }
    $a.Facts['resultant.lockoutThreshold'] = 6
    $c.Facts.enabled = $true
    $clean = @{
        'a/account.expiry.flag' = 'ScopedNonfinding'
        'a/resultant.length' = 'ScopedNonfinding'
        'a/resultant.complexity' = 'ScopedNonfinding'
        'a/resultant.history' = 'ScopedNonfinding'
        'a/resultant.age.minimum' = 'ScopedNonfinding'
        'a/resultant.age.maximum' = 'ScopedNonfinding'
        'a/resultant.reversible' = 'ScopedNonfinding'
        'a/resultant.lockout.attempts' = 'ScopedNonfinding'
        'a/resultant.lockout.duration' = 'ScopedNonfinding'
        'a/resultant.lockout.reset' = 'ScopedNonfinding'
        'c/computer.disabled.flag' = 'NotObserved'
    }
    Assert-CatalogRoutes $all $fullPlan @($a, $c) $clean 'inclusive boundaries'
    $gaps = @{
        'enabled' = @('account.expiry.flag')
        'passwordNeverExpires' = @('account.expiry.flag')
        'resultant.minimumLengthCharacters' = @('resultant.length')
        'resultant.complexityRequired' = @('resultant.complexity')
        'resultant.historyCount' = @('resultant.history')
        'resultant.minimumAgeDays' = @('resultant.age.minimum')
        'resultant.maximumAgeDays' = @('resultant.age.maximum')
        'resultant.reversibleStorageAllowed' = @('resultant.reversible')
        'resultant.lockoutThreshold' = @('resultant.lockout.attempts', 'resultant.lockout.duration', 'resultant.lockout.reset')
        'resultant.unlockMode' = @('resultant.lockout.duration')
        'resultant.durationMinutes' = @('resultant.lockout.duration')
        'resultant.resetWindowMinutes' = @('resultant.lockout.reset')
    }
    foreach ($field in $gaps.Keys) {
        $gap = $a.Clone()
        $gap.Facts = $a.Facts.Clone()
        $gap.Facts.Remove($field)
        $partial = $clean.Clone()
        foreach ($id in $gaps[$field]) { $partial["a/$id"] = 'Unknown' }
        Assert-CatalogRoutes $all $fullPlan @($gap, $c) $partial "missing $field"
    }
    $missingComputer = $c.Clone()
    $missingComputer.Facts = @{}
    $partial = $clean.Clone()
    $partial['c/computer.disabled.flag'] = 'Unknown'
    Assert-CatalogRoutes $all $fullPlan @($a, $missingComputer) $partial 'computer state unavailable'

    $weak = $a.Clone()
    $weak.Facts = @{
        enabled = $true
        passwordNeverExpires = $true
        'resultant.minimumLengthCharacters' = 11
        'resultant.complexityRequired' = $false
        'resultant.historyCount' = 9
        'resultant.minimumAgeDays' = 0
        'resultant.maximumAgeDays' = 91
        'resultant.reversibleStorageAllowed' = $true
        'resultant.lockoutThreshold' = 7
        'resultant.unlockMode' = 'Timed'
        'resultant.durationMinutes' = 29
        'resultant.resetWindowMinutes' = 0
    }
    $c.Facts.enabled = $false
    $findings = @{}
    foreach ($key in $clean.Keys) { $findings.Add($key, 'Finding') }
    $findings['c/computer.disabled.flag'] = 'Observed'
    Assert-CatalogRoutes $all $fullPlan @($weak, $c) $findings 'mismatches and explicit zero reset'
    $weak.Facts['resultant.maximumAgeDays'] = 0
    $weak.Facts.enabled = $false
    $findings['a/account.expiry.flag'] = 'NotApplicable'
    Assert-CatalogRoutes $all $fullPlan @($weak, $c) $findings 'never expires and disabled user'
    $weak.Facts['resultant.unlockMode'] = 'AdministratorOnly'
    $weak.Facts['resultant.durationMinutes'] = 0
    $findings['a/resultant.lockout.duration'] = 'ScopedNonfinding'
    Assert-CatalogRoutes $all $fullPlan @($weak, $c) $findings 'administrator unlock allowed'
    $weak.Facts['resultant.lockoutThreshold'] = 0
    $findings['a/resultant.lockout.duration'] = 'NotApplicable'
    $findings['a/resultant.lockout.reset'] = 'NotApplicable'
    Assert-CatalogRoutes $all $fullPlan @($weak, $c) $findings 'lockout disabled'
    if ($attempts.Count -ne 0) { throw 'Ambient catalog operations were observed.' }
    Write-Host "PASS CatalogResultantProof $Loader 11 definitions, 9 example decisions, 13 isolated omissions"
} $templates $Loader
# Reuse the first independently bound example per ID. Only synthetic data enters the passive owner.
& {
    param([object[]]$Templates, [hashtable]$ExampleById, [string]$Loader)
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    Set-StrictMode -Version 3.0

    function Assert-CatalogRefusal([scriptblock]$Action, [string]$Case, [type]$Type = [ArgumentException]) {
        try { $null = & $Action }
        catch {
            if ($Type.IsInstanceOfType($_.Exception.GetBaseException())) { return }
            throw
        }
        throw "Catalog accepted $Case."
    }

    $held = @('playbook.forest.recycle.bin', 'playbook.dc.spooler.disabled.startup', 'playbook.dc.spooler.stopped.runtime')
    $inactive = $held + @('playbook.backup.identity.bound.role')
    $source = @{}
    $dimensions = @{}
    $declarations = foreach ($template in $Templates) {
        $source.Add($template.id, $template)
        $rule = $template.Clone()
        if (-not $dimensions.ContainsKey($rule.family)) { $dimensions.Add($rule.family, @{}) }
        if ($inactive -ccontains $rule.id) {
            if ($rule.enabled -or [bool]$rule['held'] -ne ($held -ccontains $rule.id)) {
                throw "Unexpected activation or hold for $($rule.id)."
            }
        }
        else {
            if (-not $rule.enabled -or -not $ExampleById.ContainsKey($rule.id)) {
                throw "Missing active rule or approved synthetic example for $($rule.id)."
            }
            $sample = $ExampleById[$rule.id]
            $rule.parameters = $rule.parameters.Clone()
            foreach ($key in $sample.Parameters.Keys) { $rule.parameters[$key] = $sample.Parameters[$key] }
            $rule.bindings = $sample.Bindings.Clone()
            foreach ($key in $rule['each']) { $dimensions[$rule.family][$key] = "position-$key" }
        }
        $rule
    }
    $dimensions['GroupPolicySetting']['right'] = 'SeBackupPrivilege'
    if ($source.Count -ne 268 -or $dimensions.Count -ne 52) { throw 'Unexpected template or family set.' }

    foreach ($id in $held) {
        $bad = $source[$id].Clone()
        $bad.enabled = $true
        Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @($bad.family), @($bad)) } $id
        $bad.Remove('held')
        Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @($bad.family), @($bad)) } "removed hold $id"
    }
    foreach ($id in 'playbook.dns.dynamic.update.mode', 'playbook.backup.identity.rights') {
        $bad = $source[$id]
        Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @($bad.family), @($bad)) } "unbound $id"
    }
    foreach ($limit in 0, -1, 65536, $true, '5', 1.5) {
        $bad = $source['resultant.lockout.attempts'].Clone()
        $bad.parameters = @{ maximumAttempts = $limit }
        Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($bad)) } "invalid limit $limit"
    }

    foreach ($id in 'resultant.lockout.duration', 'resultant.lockout.reset') {
        $bad = $source[$id].Clone()
        $bad.parameters = $bad.parameters.Clone()
        $bad.parameters.minimumMinutes = 0
        Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($bad)) } "zero $id"
    }
    $short = $source['resultant.lockout.duration'].Clone()
    $short.parameters = $short.parameters.Clone()
    $short.parameters.minimumMinutes = 15
    $reset = $source['resultant.lockout.reset']
    Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($reset, $short)) } 'reset beyond duration'
    $age = $source['resultant.age.minimum'].Clone()
    $age.parameters = @{ minimumDays = 91 }
    $ceiling = $source['resultant.age.maximum']
    Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($age, $ceiling)) } 'minimum beyond maximum age'
    $age.enabled = $false
    $null = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($ceiling, $age))

    $counts = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('Group'),
        @($source['group.empty'], $source['group.nested']))
    $group = @{
        ScopeId = 'approved'; ReaderViewId = 'reader'; Family = 'Group'; SubjectId = 'g'; EvidenceId = 'group-counts'
        Qualified = $true; Facts = @{ 'orgUnit.L0' = 'Accounts'; 'members.count' = -1; 'memberOf.count' = 1 }
    }
    $checked = $counts.Scan($counts.Plan(), @($group))
    if ($checked.Status -cne 'Limited' -or $checked.Decisions[0].Outcome -cne 'Unknown' -or
        $null -ne $checked.Decisions[0].EvidenceId -or $checked.Decisions[1].Outcome -cne 'Finding') {
        throw 'An invalid count became decisive or invalidated a sibling.'
    }

    $start = [DateTimeOffset]::FromUnixTimeSeconds(1700000000)
    $end = $start.AddDays(1)
    foreach ($id in 'playbook.backup.proof.freshness', 'playbook.dsrm.rotation') {
        $bounded = $source[$id].Clone()
        $bounded.bindings = @{ approvedWindowStartUtc = $end; approvedWindowEndUtc = $start }
        Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @($bounded.family), @($bounded)) } "reversed window $id"
        $bounded.bindings = @{ approvedWindowStartUtc = $start; approvedWindowEndUtc = $end }
        $window = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @($bounded.family), @($bounded))
        $eventField = if ($id -ceq 'playbook.backup.proof.freshness') { 'newestSuccessAtWindowEndUtc' } else { 'lastRotationAtWindowEndUtc' }
        $record = @{
            ScopeId = 'approved'; ReaderViewId = 'reader'; Family = $bounded.family; SubjectId = 'event'; EvidenceId = 'window'
            Qualified = $true; Dimensions = @{ approvedWindow = 'period' }; Facts = @{}
        }
        if ($id -ceq 'playbook.backup.proof.freshness') {
            $record.Dimensions.sourceController = 'source'
            $record.Dimensions.destination = 'destination'
        }
        $record.Facts[$eventField] = $end
        if ($window.Scan($window.Plan(), @($record)).Decisions[0].Outcome -cne 'ScopedNonfinding') {
            throw "Inclusive window end was rejected for $id."
        }
        $record.Facts[$eventField] = $end.AddTicks(1)
        $late = $window.Scan($window.Plan(), @($record))
        if ($late.Status -cne 'Limited' -or $late.Decisions[0].Outcome -cne 'Unknown' -or $null -ne $late.Decisions[0].EvidenceId) {
            throw "Post-window evidence was credited for $id."
        }
    }

    # A disabled rule contributes neither a required field nor a decision.
    $disabled = $source['resultant.length'].Clone()
    $disabled.enabled = $false
    $membership = $source['playbook.hygiene.membership.threshold']
    $catalog = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($membership, $disabled))
    $plan = $catalog.Plan()
    if (($plan.ActiveChecks -join '|') -cne $membership.id -or ($plan.DisabledChecks -join '|') -cne $disabled.id -or
        ($plan.RequiredFacts('User') -join '|') -cne 'distinctQualifyingGroupLowerBound|membershipComplete') {
        throw 'The active fact projection changed or requested a disabled field.'
    }
    $row = @{
        Family = 'User'; SubjectId = 'peer'; EvidenceId = 'membership'; ScopeId = 'approved'
        ReaderViewId = 'reader'; Qualified = $true; Facts = @{distinctQualifyingGroupLowerBound = 1000}
    }
    function Assert-MembershipCase([object[]]$Rows, [string]$Outcome, [int]$Duplicates = 0) {
        $result = $catalog.Scan($plan, $Rows)
        $status = if ($Outcome -ceq 'Unknown') { 'Limited' } else { 'Complete' }
        if ($result.Evidence.Observed -ne 1 -or $result.Evidence.DuplicateObservations -ne $Duplicates -or
            $result.Status -cne $status -or $result.PopulationCoverage -cne 'Limited' -or
            $result.Decisions.Count -ne 1 -or $result.Decisions[0].CheckId -cne $membership.id -or
            $result.Decisions[0].SubjectId -cne 'peer' -or $result.Decisions[0].Outcome -cne $Outcome -or
            ($Outcome -ceq 'Unknown' -and $null -ne $result.Decisions[0].EvidenceId) -or
            ($Outcome -cne 'Unknown' -and $result.Decisions[0].EvidenceId -cne 'membership')) {
            throw "Invalid membership decision or coverage, expected $Outcome."
        }
    }
    Assert-MembershipCase @($row) 'Unknown'
    $row.Facts.membershipComplete = $false
    Assert-MembershipCase @($row) 'Unknown'
    $row.Facts.membershipComplete = $true
    Assert-MembershipCase @($row, $row.Clone()) 'ScopedNonfinding' 1
    $conflict = $row.Clone()
    $conflict.Facts = @{distinctQualifyingGroupLowerBound = 1001; membershipComplete = $false}
    Assert-MembershipCase @($conflict) 'Finding'
    Assert-MembershipCase @($row, $conflict) 'Unknown' 1
    Assert-MembershipCase @($conflict, $row) 'Unknown' 1
    $conflict.Qualified = $false
    Assert-MembershipCase @($conflict) 'Unknown'

    $other = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($membership, $disabled))
    $evidence = $catalog.Collect($plan, @($row))
    Assert-CatalogRefusal { $other.Scan($plan, @($row)) } 'another owner plan'
    Assert-CatalogRefusal { $other.Evaluate($other.Plan(), $evidence) } 'another owner evidence'
    foreach ($field in 'ReaderViewId', 'ScopeId', 'Family') {
        $wrong = $row.Clone()
        $wrong[$field] = 'outside'
        Assert-CatalogRefusal { $catalog.Collect($plan, @($row, $wrong)) } "unapproved $field"
    }
    $cancel = [Threading.CancellationTokenSource]::new()
    try {
        $cancel.Cancel()
        Assert-CatalogRefusal { $catalog.Scan($plan, @($row), $cancel.Token) } 'cancelled Scan' ([OperationCanceledException])
        Assert-CatalogRefusal { $catalog.Collect($plan, @($row), $cancel.Token) } 'cancelled Collect' ([OperationCanceledException])
        Assert-CatalogRefusal { $catalog.Evaluate($plan, $evidence, $cancel.Token) } 'cancelled Evaluate' ([OperationCanceledException])
    }
    finally { $cancel.Dispose() }

    # Mutate the two arrays to different values. A retained alias on either side alters the verdict.
    $rights = $source['playbook.backup.identity.rights'].Clone()
    $rights.bindings = @{requiredWorkloadRights = @('Backup')}
    $owner = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('BackupIdentity'), @($rights))
    $intent = $owner.Plan()
    $backup = $row.Clone()
    $backup.Family = 'BackupIdentity'
    $backup.Dimensions = @{controller = 'sample'; workload = 'one'}
    $backup.Facts = @{effectiveRights = @('Backup')}
    $captured = $owner.Collect($intent, @($backup))
    $rights.bindings.requiredWorkloadRights[0] = 'Other'
    $backup.Facts.effectiveRights[0] = 'Changed'
    $backup.Dimensions.workload = 'two'
    $retained = $owner.Evaluate($intent, $captured)
    if ($retained.Decisions.Count -ne 1 -or $retained.Decisions[0].Outcome -cne 'ScopedNonfinding' -or
        $retained.Decisions[0].Dimensions['workload'] -cne 'one') {
        throw 'A caller mutation changed approved bindings, observed facts or scope.'
    }

    # No runtime discovery is implied. Empty facts leave every active predicate unresolved.
    $wide = [ADAnalyzer.Assessment.CatalogProfile]::new('combined', 'approved', 'reader', [string[]]@($dimensions.Keys), $declarations)
    $combined = $wide.Plan()
    if ($combined.ActiveChecks.Count -ne 264 -or $combined.DisabledChecks.Count -ne 4 -or
        $combined.RequiredFacts('Forest').Count -ne 0 -or $combined.RequiredFacts('HostService').Count -ne 0) {
        throw 'Combined selection changed the active, disabled or held profile.'
    }
    function Assert-Combined([string[]]$Families, [int]$Count) {
        $rows = foreach ($family in $Families) {
            @{
                Family = $family; SubjectId = "sample-$family"; EvidenceId = "input-$family"
                ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
                Dimensions = $dimensions[$family]; Facts = @{}
            }
        }
        $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($template in $Templates) {
            if ($inactive -cnotcontains $template.id -and $Families -ccontains $template.family) {
                if (-not $expected.Add($template.family + '/' + $template.configuredCheckId)) {
                    throw 'Duplicate check in the independent expected set.'
                }
            }
        }
        $result = $wide.Scan($combined, [object[]]$rows)
        if ($expected.Count -ne $Count -or $result.Decisions.Count -ne $Count -or
            $result.Status -cne 'Limited' -or $result.PopulationCoverage -cne 'Limited' -or
            $result.Evidence.Observed -ne $Families.Count -or $result.Evidence.DuplicateObservations -ne 0) {
            throw "Invalid combined coverage for $Count expected decisions."
        }
        foreach ($decision in $result.Decisions) {
            $key = $decision.Family + '/' + $decision.CheckId
            if (-not $expected.Remove($key) -or $decision.SubjectId -cne ('sample-' + $decision.Family) -or
                $decision.RuleId -cne $source[$decision.CheckId].id -or $decision.Outcome -cne 'Unknown' -or
                $decision.Reason -ceq 'MissingDimension' -or $null -ne $decision.EvidenceId) {
                throw "Unexpected combined identity, result or evidence for $key."
            }
            foreach ($key in $source[$decision.RuleId]['each']) {
                if ($decision.Dimensions[$key] -cne $dimensions[$decision.Family][$key]) { throw "Lost dimension $key." }
            }
        }
        if ($expected.Count) { throw 'An expected object and check pair was omitted.' }
    }
    Assert-Combined @('User', 'Computer') 63
    Assert-Combined ([string[]]@($dimensions.Keys)) 264
    Write-Host "PASS CatalogControls $Loader 268 templates, 264 active decisions across 52 supplied families, 4 disabled"
} $templates $exampleById $Loader
& {
    param($Lookup, $Loader)
    function Get-SyntheticAssessment($Rule) {
        $profile = @{
            ProfileId = 'dimension-proof'
            ScopeId = 'example.invalid'
            ReaderViewId = 'reviewed'
            Families = @($Rule.family)
            Rules = @($Rule)
        }
        (New-ADAnalyzer -CatalogProfile $profile).Assessment
    }

    function New-SyntheticRow($Rule, $Dimensions, $Facts) {
        @{
            Family = $Rule.family
            SubjectId = 'subject'
            EvidenceId = 'evidence'
            ScopeId = 'example.invalid'
            ReaderViewId = 'reviewed'
            Qualified = $true
            Dimensions = $Dimensions
            Facts = $Facts
        }
    }

    $audit = $Lookup['playbook.dc.audit.effective.subcategory']
    $owner = Get-SyntheticAssessment $audit
    $plan = $owner.Plan()
    $observations = foreach ($name in 'Logon', 'CredentialValidation') {
        foreach ($flag in 'Failure', 'Success') {
            $axes = @{auditSubcategory = $name; requiredAuditFlag = $flag}
            New-SyntheticRow $audit $axes @{effectiveRequiredFlagEnabled = ($flag -ceq 'Success')}
        }
    }
    $result = $owner.Scan($plan, $observations)
    if ($result.Decisions.Count -ne 4 -or
        ($result.Decisions.Outcome -join ',') -cne 'Finding,ScopedNonfinding,Finding,ScopedNonfinding') {
        throw 'Audit dimensions were collapsed or reordered.'
    }
    $observations[0].Dimensions.auditSubcategory = 'unapproved'
    if ($owner.Scan($plan, $observations).Decisions[0].Reason -cne 'UnapprovedDimension') {
        throw 'Unknown subcategory accepted.'
    }

    $rule = $Lookup['account.expiry.flag']
    $owner = Get-SyntheticAssessment $rule
    $plan = $owner.Plan()
    $first = New-SyntheticRow $rule @{resource = 'one'} @{enabled = $true; passwordNeverExpires = $false}
    $other = New-SyntheticRow $rule @{resource = 'two'} @{enabled = $true; passwordNeverExpires = $false}
    $joined = $owner.Scan($plan, @($first, $other))
    if ($joined.Decisions.Count -ne 1 -or $joined.Decisions[0].Dimensions.Count -ne 0 -or
        $joined.Decisions[0].Outcome -cne 'ScopedNonfinding') { throw 'Duplicated a subject rule.' }
    $other.EvidenceId = 'different'
    foreach ($order in 'forward', 'reverse') {
        $pair = if ($order -ceq 'forward') { @($first, $other) } else { @($other, $first) }
        $disputed = $owner.Scan($plan, $pair)
        if ($disputed.Decisions.Count -ne 1 -or $disputed.Decisions[0].Reason -cne 'ConflictingEvidence' -or
            $disputed.Decisions[0].EvidenceId) { throw 'Selected the first receipt without an unambiguous binding.' }
    }
    $other.EvidenceId = $first.EvidenceId
    $other.Facts.passwordNeverExpires = $true
    $conflict = $owner.Scan($plan, @($other, $first))
    if ($conflict.Decisions.Count -ne 1 -or $conflict.Decisions[0].Reason -cne 'ConflictingEvidence' -or
        $conflict.Status -cne 'Limited') { throw 'A contradictory projection was accepted.' }

    $published = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($joined)
    $dimensions = $result.Decisions[0].Dimensions
    foreach ($map in @($published.Totals, $joined.Decisions[0].Dimensions, $dimensions)) {
        foreach ($collection in @($map, $map.PSBase.Keys, $map.PSBase.Values)) {
            $sync = [Collections.ICollection].GetProperty('SyncRoot').GetValue($collection)
            if ($sync -is [Collections.IDictionary] -and -not $sync.PSBase.IsReadOnly) {
                throw 'A synchronization handle exposed an editable catalog map.'
            }
        }
    }
    if ($published.Totals['ScopedNonfinding'] -ne 1 -or $dimensions.Count -ne 2) {
        throw 'Observation scope or outcome totals changed.'
    }
    "PASS sealed catalog dimensions, totals and provenance via $Loader"

    $tier = $Lookup['playbook.tier.boundary'].Clone()
    $tier.parameters = $tier.parameters.Clone()
    $tier.parameters.channels = @('Network')
    $owner = Get-SyntheticAssessment $tier
    $plan = $owner.Plan()
    $row = New-SyntheticRow $tier @{channels = 'Network'; forbiddenRolesByTier = 'T0/DomainController'} @{effectiveSignInAllowed = $true}
    if ($owner.Scan($plan, @($row)).Decisions[0].Reason -cne 'UnapprovedDimension') {
        throw 'Accepted an unauthorized tier pair.'
    }

    $uac = $Lookup['playbook.gpo.uac.settings'].Clone()
    $uac.bindings = @{requiredUacValue = 1}
    $owner = Get-SyntheticAssessment $uac
    $plan = $owner.Plan()
    $row = New-SyntheticRow $uac @{uacControl = 'ConsentPromptBehaviorAdmin'} @{configuredValue = 1}
    if ($owner.Scan($plan, @($row)).Decisions[0].Reason -cne 'ControllingModeUnverified') {
        throw 'Unobserved controlling mode produced a decision.'
    }
    $row.Facts.controllingModeForDependentSetting = $false
    if ($owner.Scan($plan, @($row)).Decisions[0].Reason -cne 'ControllingModeDisabled') {
        throw 'Disabled mode was treated as active.'
    }
    $row.Facts.controllingModeForDependentSetting = $true
    if ($owner.Scan($plan, @($row)).Decisions[0].Outcome -cne 'ScopedNonfinding') {
        throw 'A qualified dependent setting was lost.'
    }
    "PASS catalog dimension and policy isolation via $Loader"
} $lookup $Loader

& {
    param($Lookup, $Loader)

    $changes = $Lookup['playbook.attributes.repl.changes'].Clone()
    $all = $Lookup['playbook.attributes.repl.changes.all'].Clone()
    foreach ($rule in @($changes, $all)) {
        $rule.parameters = $rule.parameters.Clone()
        $rule.parameters.authorizedSids = @('S-1-5-21-101-102-103-1101')
    }
    $definition = @{
        ProfileId = 'selector-review'
        ScopeId = 'test.invalid'
        ReaderViewId = 'reviewed'
        Families = @('NamingContextAuthorization', 'DomainController', 'ServiceEndpoint')
        Rules = @(
            $changes
            $all
            $Lookup['playbook.dc.ntlm.refuse.lm.and.ntlmv1']
            $Lookup['playbook.legacy.tls10.11']
        )
    }
    $assessment = (New-ADAnalyzer -CatalogProfile $definition).Assessment
    $plan = $assessment.Plan()
    $principal = 'S-1-5-21-101-102-103-1102'
    $rows = @(
        foreach ($right in 'Replicating Directory Changes', 'Replicating Directory Changes All') {
            @{
                Family = 'NamingContextAuthorization'
                SubjectId = 'scope-one'
                EvidenceId = $right
                ScopeId = 'test.invalid'
                ReaderViewId = 'reviewed'
                Qualified = $true
                Dimensions = @{
                    right = $right
                    principal = $principal
                    namingContext = 'scope-one'
                }
                Facts = @{
                    principalSid = $principal
                    effectiveRightGranted = ($right -ceq 'Replicating Directory Changes')
                }
            }
        }
        @{
            Family = 'DomainController'
            SubjectId = 'controller'
            EvidenceId = 'controller-proof'
            ScopeId = 'test.invalid'
            ReaderViewId = 'reviewed'
            Qualified = $true
            Dimensions = @{ protocol = 'LM' }
            Facts = @{
                protocol = 'LM'
                effectiveServerAcceptedProtocols = @('LM')
            }
        }
        @{
            Family = 'ServiceEndpoint'
            SubjectId = 'service'
            EvidenceId = 'service-proof'
            ScopeId = 'test.invalid'
            ReaderViewId = 'reviewed'
            Qualified = $true
            Dimensions = @{
                disallowedVariants = 'TLS1.0'
                role = 'server'
                observationWindow = 'sample-window'
            }
            Facts = @{
                selectedVariant = 'TLS1.0'
                observedProtocols = @('TLS1.1')
            }
        }
    )

    $aligned = $assessment.Scan($plan, $rows).Decisions
    $sequence = 'Finding,NotApplicable,NotApplicable,ScopedNonfinding,Finding,ScopedNonfinding'
    if ($aligned.Count -ne 6 -or ($aligned.Outcome -join ',') -cne $sequence -or
        $aligned[0].CheckId -cne 'playbook.attributes.repl.changes' -or
        $aligned[0].Dimensions['right'] -cne 'Replicating Directory Changes' -or
        $aligned[3].CheckId -cne 'playbook.attributes.repl.changes.all' -or
        $aligned[3].Dimensions['right'] -cne 'Replicating Directory Changes All' -or
        $aligned[4].EvidenceId -cne 'controller-proof' -or $aligned[5].EvidenceId -cne 'service-proof') {
        throw 'The assessment crossed right assignments or lost a matched protocol selector.'
    }

    # Both values are approved, but each disagrees with its reported position.
    $rows[2].Facts.protocol = 'NTLMv1'
    $rows[3].Facts.selectedVariant = 'TLS1.1'
    $mismatch = $assessment.Scan($plan, $rows)
    $expected = 'Finding,NotApplicable,NotApplicable,ScopedNonfinding,Unknown,Unknown'
    if ($mismatch.Status -cne 'Limited' -or ($mismatch.Decisions.Outcome -join ',') -cne $expected -or
        $null -ne $mismatch.Decisions[4].EvidenceId -or $null -ne $mismatch.Decisions[5].EvidenceId -or
        $mismatch.Decisions[4].Dimensions['protocol'] -cne 'LM' -or
        $mismatch.Decisions[5].Dimensions['disallowedVariants'] -cne 'TLS1.0') {
        throw 'A contradictory selector qualified a decision at a different position.'
    }
    Write-Host "PASS catalog right and protocol selectors via $Loader"
} $lookup $Loader

& {
    param($Lookup, $Loader)
    Set-StrictMode -Version 3.0
    $PSModuleAutoLoadingPreference = 'None'

    # Both frozen profiles see the very same rows, including stale provider countdowns.
    function New-AgeObservation($Subject, $Class, $Elapsed) {
        $facts = @{
            enabled = $true
            acctType = $Class
            personalRemainingDays = 1
            serviceRemainingDays = 30
        }
        if ($null -ne $Elapsed) { $facts['days.pwdLastSet'] = $Elapsed }
        @{
            ScopeId = 'example.invalid'
            ReaderViewId = 'reviewed'
            Family = 'User'
            SubjectId = $Subject
            EvidenceId = "age-$Subject"
            Qualified = $true
            Facts = $facts
        }
    }
    $rows = @(
        New-AgeObservation 'personal' 'personal' 89
        New-AgeObservation 'service' 'non-personal' 335
        New-AgeObservation 'no-class' 'unknown' 89
        New-AgeObservation 'no-time' 'personal' $null
    )
    $ids = @(
        'user.personal.expiration.remaining.1'
        'user.personal.expiration.remaining.2'
        'user.personal.expiration.remaining.7'
        'user.personal.expiration.remaining.21'
        'user.service.expiration.remaining.1.30'
        'user.service.expiration.remaining.31.60'
        'user.service.expiration.remaining.61.90'
    )
    $rules = foreach ($id in $ids) {
        $copy = $Lookup[$id].Clone()
        $copy.parameters = $copy.parameters.Clone()
        $copy
    }
    $profile = @{
        ProfileId = 'expiry'
        ScopeId = 'example.invalid'
        ReaderViewId = 'reviewed'
        Families = @('User')
        Rules = $rules
    }
    foreach ($route in 'Direct', 'Factory') {
        foreach ($change in 0, 1) {
            foreach ($rule in $rules) {
                if ($rule.id.StartsWith('user.personal.')) {
                    $rule.parameters['Policy.UserPasswordAgeDays'] = 90 + $change
                }
                else {
                    $rule.parameters['Policy.ServicePasswordAgeDays'] = 365 + $change
                }
            }
            $owner = if ($route -ceq 'Direct') {
                [ADAnalyzer.Assessment.CatalogProfile]::new('expiry', 'example.invalid', 'reviewed', @('User'), $rules)
            }
            else {
                (New-ADAnalyzer -CatalogProfile $profile).Assessment
            }
            $plan = $owner.Plan()
            $fields = $plan.RequiredFacts('User')
            if ($fields -cnotcontains 'days.pwdLastSet' -or $fields -ccontains 'personalRemainingDays' -or
                $fields -ccontains 'serviceRemainingDays') { throw 'Countdown must be derived, never requested.' }
            $result = $owner.Scan($plan, $rows)
            $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
            $expected = @{}
            foreach ($id in $ids) {
                $personal = $id.StartsWith('user.personal.')
                $expected["personal/$id"] = if ($personal) { 'ScopedNonfinding' } else { 'NotApplicable' }
                $expected["service/$id"] = if ($personal) { 'NotApplicable' } else { 'ScopedNonfinding' }
                $expected["no-class/$id"] = 'Unknown'
                $expected["no-time/$id"] = if ($personal) { 'Unknown' } else { 'NotApplicable' }
            }
            # 89 elapsed leaves 1 or 2 days. 335 elapsed leaves 30 or 31 days.
            $expected['personal/' + $ids[$change]] = 'Finding'
            $expected['service/' + $ids[4 + $change]] = 'Finding'
            foreach ($decision in $report.Evaluation.Decisions) {
                $key = $decision.SubjectId + '/' + $decision.CheckId
                if (-not $expected.ContainsKey($key) -or $decision.Outcome -cne $expected[$key] -or
                    ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId)) {
                    throw "Unexpected expiry result on $route for $key with change $change."
                }
                $expected.Remove($key)
            }
            if ($expected.Count -or $report.Totals['Finding'] -ne 2 -or $report.Totals['Unknown'] -ne 11) {
                throw "Missing expiry coverage on $route."
            }
        }
    }
    "PASS profile-derived expiration and unclassified accounts via $Loader"
} $lookup $Loader

& {
    param($Lookup, $Loader)
    $profile = @{
        ProfileId = 'membership'
        ScopeId = 'example.invalid'
        ReaderViewId = 'reviewed'
        Families = @('User')
        Rules = @($Lookup['user.personal.privileged.membership'], $Lookup['user.service.privileged.membership'])
    }
    $owner = (New-ADAnalyzer -CatalogProfile $profile).Assessment
    $plan = $owner.Plan()
    $rows = foreach ($kind in 'personal', 'non-personal') {
        foreach ($sample in 'missing', 'partial', 'found', 'closed') {
            $facts = @{
                enabled = $true
                acctType = $kind
                'privilegedGroup.count' = [int]($sample -eq 'found')
            }
            if ($sample -ne 'missing') {
                $facts.privilegeResolution = if ($sample -eq 'closed') { 'Complete' } else { 'Incomplete' }
            }
            @{
                Family = 'User'
                SubjectId = "$kind-$sample"
                EvidenceId = "observed-$kind-$sample"
                ScopeId = 'example.invalid'
                ReaderViewId = 'reviewed'
                Qualified = $true
                Facts = $facts
            }
        }
    }
    $decisions = $owner.Scan($plan, $rows).Decisions
    if ($decisions.Count -ne 16) { throw 'Missing membership results.' }
    foreach ($decision in $decisions) {
        $personal = $decision.SubjectId.StartsWith('personal-')
        $correct = if ($personal -ne $decision.CheckId.StartsWith('user.personal.')) { 'NotApplicable' }
            elseif ($decision.SubjectId.EndsWith('-found')) { if ($personal) { 'Finding' } else { 'Review' } }
            elseif ($decision.SubjectId.EndsWith('-closed')) { if ($personal) { 'ScopedNonfinding' } else { 'NotObserved' } }
            else { 'Unknown' }
        if ($decision.Outcome -cne $correct) { throw "Membership evidence mismatch for $($decision.SubjectId)." }
    }
    $spoof = $Lookup['group.empty'].Clone()
    $spoof.profileBindings = @('members.count')
    $spoof.bindings = @{ 'members.count' = 1 }
    $profile.Families = @('Group')
    $profile.Rules = @($spoof)
    $rejected = $false
    try { $null = (New-ADAnalyzer -CatalogProfile $profile).Assessment.Plan() }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'The profile replaced an observation with policy.' }
    Write-Host "PASS catalog membership closure and protected observations via $Loader"
} $lookup $Loader
