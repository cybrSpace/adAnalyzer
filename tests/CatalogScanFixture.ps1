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

& (Join-Path $PSScriptRoot 'InventoryApprovalFixture.ps1') -PackageRoot $PackageRoot -Loader $Loader
& (Join-Path $PSScriptRoot 'DaclVerdictFixture.ps1') -PackageRoot $PackageRoot -Loader $Loader
. (Join-Path $PSScriptRoot 'CatalogWorkerFixture.ps1')

# Compare the exact issued instances in original order, including all positions of one check.
function Assert-IssuedDetail($Report, $Family, $Subject, [int]$Count, [int]$Exceptions = 0, [int]$Gaps = 0) {
    $view = $Report.InspectObject($Family, $Subject)
    $result = $Report.Evaluation
    $population = if ($result.Evidence.Population.ContainsKey($Family)) { $result.Evidence.Population[$Family] }
    if ($null -eq $view -or $view.Family -cne $Family -or $view.SubjectId -cne $Subject -or
        $view.InventoryOnly -ne ($Count -eq 0) -or
        -not [object]::ReferenceEquals($view.FamilyPopulation, $population)) {
        throw "Wrong detail identity or family coverage for $Family/$Subject."
    }
    $sizes = @{ Decisions = $Count; ActiveExceptions = $Exceptions; DimensionGaps = $Gaps }
    foreach ($name in $sizes.Keys) {
        $actual = @($view.$name)
        $index = 0
        foreach ($item in $result.$name) {
            $key = if ($name -ceq 'ActiveExceptions') { $item.Finding } else { $item }
            if ($key.Family -cne $Family -or $key.SubjectId -cne $Subject) { continue }
            if ($index -ge $actual.Count -or -not [object]::ReferenceEquals($actual[$index], $item)) {
                throw "Replaced or reordered $name for $Family/$Subject."
            }
            $index++
        }
        if ($index -ne $actual.Count -or $index -ne $sizes[$name]) { throw "Wrong $name for $Family/$Subject." }
    }
    $repeat = @($view.Decisions)
    if ($repeat.Count -ne $Count) { throw "Changed decision count on second enumeration for $Family/$Subject." }
    $index = 0
    foreach ($decision in $view.Decisions) {
        if (-not [object]::ReferenceEquals($decision, $repeat[$index++])) {
            throw "Changed decision identity while streaming $Family/$Subject."
        }
    }
    if ($index -ne $Count) { throw "Incomplete decision enumeration for $Family/$Subject." }
}

$templates = @(
    [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates((Join-Path $PackageRoot 'profiles/Catalog-ADEnvironment.json'))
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

function Assert-ScopedCatalogEvidence($Rules) {
    # Two configured checks require the same missing flag. The personal check also
    # needs classification. A display path is not a decision dimension for any of them.
    $first = $Rules['account.expiry.flag'].Clone()
    $first.configuredCheckId = 'expiry-primary'
    $second = $Rules['account.expiry.flag'].Clone()
    $second.configuredCheckId = 'expiry-secondary'
    $profile = @{
        ProfileId = 'scoped-evidence'; ScopeId = 'approved'; ReaderViewId = 'reader'; Families = @('User')
        Rules = @($first, $second, $Rules['user.personal.password.expiration.flag'])
    }
    function New-ScopedRow($Subject, $Facts) {
        @{ Family = 'User'; SubjectId = $Subject; EvidenceId = "observation-$Subject"
           Qualified = $true; ScopeId = 'approved'; ReaderViewId = 'reader'; Facts = $Facts }
    }
    $gap = New-ScopedRow 'gap' @{ enabled = $true }
    $gap.Dimensions = @{ displayPath = 'left' }
    $alternate = $gap.Clone()
    $alternate.Dimensions = @{ displayPath = 'right' }
    $flag = New-ScopedRow 'flag' @{ enabled = $true; acctType = 'personal'; passwordNeverExpires = $true }
    $clear = New-ScopedRow 'clear' @{ enabled = $true; acctType = 'personal'; passwordNeverExpires = $false }
    $hidden = New-ScopedRow 'hidden' @{ enabled = $true }
    $hidden.Role = 'Excluded'
    $pages = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'source'
        Rows = [hashtable[]]@($gap, $flag, $hidden, $alternate, $clear) } }
    $binding = @{ User = @{ SourceId = 'source'; AuthorityId = 'roster' } }
    $work = New-CatalogWorkerCase $profile $binding @{ User = [string[]]@('clear','flag','gap') } $pages
    $report = Invoke-CatalogWorkerCase $work @('User/')
    $result = $report.Evaluation
    $evidence = $result.Evidence
    $population = $evidence.Population['User']
    $issued = @($result.Decisions)
    $collection = $evidence.CollectionId
    if (($work.Plan.ActiveChecks -join '|') -cne 'expiry-primary|expiry-secondary|user.personal.password.expiration.flag' -or
        ($work.Pages.Calls.ToArray()[0].RequiredFacts -join '|') -cne 'acctType|enabled|passwordNeverExpires' -or
        $result.Status -cne 'Limited' -or $result.PopulationCoverage -cne 'Complete' -or
        $result.BlockedChecks.Count -or $result.DimensionGaps.Count -or $result.ActiveExceptions.Count -or
        $evidence.FamilyStatus['User'] -cne 'Terminal' -or $evidence.Observed -ne 4 -or $evidence.Excluded -ne 1 -or
        $evidence.Dependencies -or $evidence.DuplicateObservations -or $population.AdmittedRows -ne 4 -or
        $population.Reason -cne 'Complete' -or $population.Expected -ne 3 -or $population.Matched -ne 3 -or
        $population.Observed -ne 3 -or $population.RepeatedRows -or $population.UnqualifiedPositions -or
        $population.IdentityConflicts) { throw 'Wrong scoped catalog projection or population.' }

    # Expect the configured checks in order for each subject, independently of the emitted positions.
    $checks = 'expiry-primary','expiry-secondary','user.personal.password.expiration.flag'
    $definitions = 'account.expiry.flag','account.expiry.flag','user.personal.password.expiration.flag'
    $expected = @(
        @('gap',   'Unknown',          'InsufficientEvidence',    $null),
        @('gap',   'Unknown',          'InsufficientEvidence',    $null),
        @('gap',   'Unknown',          'ApplicabilityUnverified', $null),
        @('flag',  'Finding',          'ConditionMet',            'observation-flag'),
        @('flag',  'Finding',          'ConditionMet',            'observation-flag'),
        @('flag',  'Finding',          'ConditionMet',            'observation-flag'),
        @('clear', 'ScopedNonfinding', 'ConditionNotMet',         'observation-clear'),
        @('clear', 'ScopedNonfinding', 'ConditionNotMet',         'observation-clear'),
        @('clear', 'ScopedNonfinding', 'ConditionNotMet',         'observation-clear')
    )
    if ($issued.Count -ne $expected.Count -or
        -not [Collections.IList].GetProperty('IsReadOnly').GetValue($result.Decisions) -or
        [Collections.ICollection].GetProperty('SyncRoot').GetValue($result.Decisions) -is [Collections.IList]) {
        throw 'Wrong issued position count or mutable decision list.'
    }
    # Change the synthetic inputs after settlement. Neither report may consult them.
    $work.Pages.Inputs['User/'].Reply = 'Throw'
    $work.Proofs.Inputs.User.Reply = 'Throw'
    $gap.Facts.passwordNeverExpires = $true
    $gap.Facts.acctType = 'personal'
    $flag.Facts.passwordNeverExpires = $false
    $first.configuredCheckId = 'replacement'
    $again = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
    foreach ($view in $report, $again) {
        if (-not [object]::ReferenceEquals($view.Evaluation, $result) -or
            -not [object]::ReferenceEquals($view.Evaluation.Evidence, $evidence) -or
            $view.Evaluation.Evidence.CollectionId -ne $collection -or
            $view.Totals.Count -ne 3 -or $view.Totals['Unknown'] -ne 3 -or $view.Totals['Finding'] -ne 3 -or
            $view.Totals['ScopedNonfinding'] -ne 3 -or $view.FindingsByObject.Count -ne 1 -or
            $view.FindingsByObject[0].SubjectId -cne 'flag' -or $view.FindingsByObject[0].Findings.Count -ne 3 -or
            $null -ne $view.InspectObject('User','hidden')) { throw 'Changed scoped coverage or exposed excluded peer.' }
        foreach ($subject in 'gap','flag','clear') { Assert-IssuedDetail $view User $subject 3 }
        for ($i = 0; $i -lt $expected.Count; $i++) {
            $decision = $view.Evaluation.Decisions[$i]
            $position = $expected[$i]
            $check = $i % 3
            if (-not [object]::ReferenceEquals($issued[$i], $decision) -or
                $decision.Family -cne 'User' -or $decision.SubjectId -cne $position[0] -or
                $decision.CheckId -cne $checks[$check] -or $decision.RuleId -cne $definitions[$check] -or
                $decision.DefinitionVersion -ne 1 -or $decision.Kind -cne 'decision' -or $decision.Dimensions.Count -or
                $decision.Outcome -cne $position[1] -or $decision.Reason -cne $position[2] -or
                $decision.EvidenceId -cne $position[3] -or $null -ne $decision.Policy -or
                ($position[1] -ceq 'Finding' -and
                    -not [object]::ReferenceEquals($view.FindingsByObject[0].Findings[$check], $decision))) {
                throw "Changed scoped catalog decision at position $i."
            }
        }
    }
    if ($work.Pages.Calls.Count -ne 1 -or $work.Proofs.Calls.Count -ne 1 -or
        ($work.Order.ToArray() -join '|') -cne 'proof/User|page/User/') { throw 'Supplementary catalog read.' }
}
Assert-ScopedCatalogEvidence $lookup
Write-Host "PASS scoped catalog evidence via $Loader, 9 decisions, 3 Unknown, no supplementary reads"

& {
    # Pin the reviewed example as data, never as executable Markdown.
    $example = @'
{
  "catalog": "ADEnvironment",
  "version": 1,
  "families": [{
    "family": "User",
    "guidance": "Confirm the observation with the account owner.",
    "checks": [{
      "id": "example.account.review",
      "requires": ["enabled", "lastLogonDate", "assessmentTime"],
      "applies": {"field": "enabled", "op": "eq", "value": true},
      "when": {"field": "days.lastlogon", "op": "gte", "value": {"parameter": "Policy.UserInactivityDays"}},
      "options": {"Policy.UserInactivityDays": 45}
    }]
  }]
}
'@
    $run = {
        $definition = New-ADAnalyzerDomainProfile -ProfileId 'review' -ScopeId 'example.invalid' -ReaderViewId 'audit' -CatalogPath $catalogPath
        $review = (New-ADAnalyzer -CatalogProfile $definition).Assessment
        $plan = $review.Plan()
        $row = @{
            Family = 'User'
            SubjectId = 'sample'
            EvidenceId = 'observed'
            ScopeId = 'example.invalid'
            ReaderViewId = 'audit'
            Qualified = $true
            Facts = @{ enabled = $true; 'days.lastlogon' = 45 }
        }
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($review.Scan($plan, @($row)))
        $report.InspectObject('User', 'sample').Decisions | Select-Object CheckId, Outcome
    }
    $doc = [IO.File]::ReadAllText((Join-Path $PackageRoot 'README.md')).Replace([string][char]13, '')
    $reviewed = $run.ToString().Trim().Replace([string][char]13, '') -replace '(?m)^        ', ''
    if (!$doc.Contains($example.Replace([string][char]13, '')) -or !$doc.Contains($reviewed)) {
        throw 'Review the one-file README example.'
    }
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $catalogPath = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('catalog-' + [guid]::NewGuid().ToString('N') + '.json'))
    $attempts = [Collections.Generic.List[string]]::new()
    function Refuse-CatalogProvider { $attempts.Add('unexpected'); throw 'Unexpected acquisition.' }
    foreach ($name in 'Get-ADObject','Get-ADUser','Get-ADRootDSE','Get-ADDomain','New-PSDrive',
        'Get-CimInstance','Resolve-DnsName','Invoke-WebRequest','Invoke-RestMethod','Invoke-Command') {
        Set-Alias -Scope Local -Name $name -Value Refuse-CatalogProvider
    }
    try {
        [IO.File]::WriteAllText($catalogPath, $example, $utf8)
        $answer = . $run
        if ($answer.CheckId -cne 'example.account.review' -or $answer.Outcome -cne 'Finding' -or
            $report.Evaluation.Decisions.Count -ne 1 -or $definition.Rules[0].parameters.'Policy.UserInactivityDays' -ne 45) {
            throw 'Wrong threshold or result in the one-file README example.'
        }
        $roster = @{ User = [string[]]@('sample') }
        $sources = @{ User = @{ SourceId = 'directory'; AuthorityId = 'independent' } }
        $pages = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'directory'; Rows = [hashtable[]]@($row) } }
        $job = New-CatalogWorkerCase $definition $sources $roster $pages -Scope 'example.invalid' -View 'audit'
        $definition.Rules[0].parameters.'Policy.UserInactivityDays' = 91
        [IO.File]::WriteAllText($catalogPath, $example.Replace(': 45', ': 46'), $utf8)
        $later = [ADAnalyzer.Assessment.DomainProfile]::FromCatalog('review', 'example.invalid', 'audit', $catalogPath)
        $worker = Invoke-CatalogWorkerCase $job @('User/')
        $new = (New-ADAnalyzer -CatalogProfile $later).Assessment
        if ($worker.Evaluation.Decisions.Count -ne 1 -or $worker.Evaluation.Decisions[0].Outcome -cne 'Finding' -or
            $worker.Evaluation.Decisions[0].CheckId -cne 'example.account.review' -or
            $new.Scan($new.Plan(), @($row)).Decisions[0].Outcome -cne 'ScopedNonfinding') {
            throw 'The worker lost the admitted option or the next profile reused stale policy.'
        }
        $observation = @{
            Family = 'User'
            SubjectId = 'employee-1'
            EvidenceId = 'sample-1'
            ScopeId = 'contoso.invalid'
            ReaderViewId = 'audit'
            Qualified = $true
        }
        $roles = {
            $templates = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates((Join-Path $PackageRoot 'profiles/Catalog-ADEnvironment.json'))
            $definition = New-ADAnalyzerDomainProfile -ProfileId 'roles' -ScopeId 'contoso.invalid' -ReaderViewId 'audit' -Templates @(
                $templates | Where-Object id -CEQ 'user.inactivity.logon'
            )
            $definition.DomainPolicy.Roles = @(
                @{
                    Id = 'Support'
                    Family = 'User'
                    Selector = @{ NamePrefix = 'SUP-' }
                    Overrides = @(
                        @{ CheckId = 'user.inactivity.logon'; Parameter = 'Policy.UserInactivityDays'; Value = 45 }
                    )
                }
            )
            $account = $observation.Clone()
            $account.Facts = @{
                enabled = $true
                wellKnownSid = $false
                acctType = 'personal'
                'role.name' = 'SUP-example'
                'days.whenCreated' = 180
                'days.lastlogon' = 45
                'range.lastlogon' = 'known'
            }
            $service = (New-ADAnalyzer -CatalogProfile $definition).Assessment
            $service.Scan($service.Plan(), @($account)).Decisions
        }
        $services = {
            $computerCatalog = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates((Join-Path $PackageRoot 'profiles/Catalog-ADEnvironment.json'))
            $managed = New-ADAnalyzerDomainProfile -ProfileId 'services' -ScopeId 'contoso.invalid' -ReaderViewId 'audit' -ManagedRotationDays 30 -Templates @(
                $computerCatalog | Where-Object id -CEQ 'computer.os.lifecycle'
            )
            $managed.DomainPolicy.InventorySourceId = 'domain-approvals'
            $managed.DomainPolicy.InventoryVersion = 1
            $inventory = @{
                Approved = $true
                ApprovalId = 'fixture-approval'
                SourceId = 'domain-approvals'
                DomainId = 'contoso.invalid'
                ScopeId = 'contoso.invalid'
                Version = 1
                ExpiresUtc = [DateTimeOffset]::UtcNow.AddDays(1)
                ManagedAccounts = @{ 'svc-1' = @('S-1-5-32-544') }
            }
            $api = (New-ADAnalyzer -CatalogProfile $managed -ApprovedInventory $inventory).Assessment
            $sample = @{
                Family = 'User'
                ScopeId = 'contoso.invalid'
                ReaderViewId = 'audit'
                SubjectId = 'svc-1'
                EvidenceId = 'fixture-1'
                Qualified = $true
                Facts = @{
                    managedServiceIdentity = $true
                    managedRotationDays = 30
                    managedReaderSids = @('S-1-5-32-544')
                    managedReadersComplete = $true
                }
            }
            $api.Scan($api.Plan(), @($sample)).Decisions
        }
        foreach ($block in $roles, $services) {
            $reviewed = $block.ToString().Trim().Replace([string][char]13, '') -replace '(?m)^            ', ''
            if (!$doc.Contains($reviewed)) { throw 'Review the template selection in the README.' }
        }
        $role = @(& $roles)
        $managed = @(& $services)
        if ($role.Count -ne 1 -or $role[0].Outcome -cne 'Finding' -or
            ($managed.Outcome -join ',') -cne 'ScopedNonfinding,ScopedNonfinding') {
            throw 'Wrong results for the two packaged template selection examples.'
        }
        $selected = $example.Replace('example.account.review', 'user.inactivity.logon')
        foreach ($source in 'parameters', 'options') {
            [IO.File]::WriteAllText($catalogPath, $selected.Replace('"options"', '"' + $source + '"'), $utf8)
            $effective = [ADAnalyzer.Assessment.DomainProfile]::FromCatalog('review', 'example.invalid', 'audit', $catalogPath)
            $assessment = (New-ADAnalyzer -CatalogProfile $effective).Assessment
            $decision = $assessment.Scan($assessment.Plan(), @($row)).Decisions
            $days = if ($source -ceq 'options') { 45 } else { 90 }
            $expected = if ($source -ceq 'options') { 'Finding' } else { 'ScopedNonfinding' }
            if ($effective.Rules[0].parameters.'Policy.UserInactivityDays' -ne $days -or
                $decision.Count -ne 1 -or $decision[0].CheckId -cne 'user.inactivity.logon' -or
                $decision[0].Outcome -cne $expected) { throw "Wrong effective inactivity target for $source." }
        }
        $off = $example.Replace('"applies":', '"enabled": false, "applies":')
        [IO.File]::WriteAllText($catalogPath, $off, $utf8)
        $inactive = New-ADAnalyzerDomainProfile -ProfileId 'review' -ScopeId 'example.invalid' -ReaderViewId 'audit' -CatalogPath $catalogPath
        if ($inactive.Rules.Count -ne 1 -or $inactive.Rules[0].enabled -isnot [bool] -or $inactive.Rules[0].enabled) {
            throw 'Explicitly disabled selection was changed.'
        }
        $check = $example.Substring($example.IndexOf('"checks": [') + 11)
        $check = $check.Substring(0, $check.IndexOf('}]') + 1)
        # One local list option changes only its own decision. Keep the threshold and row fixed.
        $opaque = 'run/' + [char]0x03b2 + '|' + [char]0x6771 + [char]0x4eac + ':;,='
        $channel = $check.Replace('example.account.review', 'example.channel.review').Replace('days.lastlogon', 'channel')
        $channel = $channel.Replace('"lastLogonDate", "assessmentTime"', '"channel"').Replace('"gte"', '"in"')
        $channel = $channel.Replace('Policy.UserInactivityDays', 'channels').Replace(': 45', ': ["run/\u03b2|\u6771\u4eac:;,="]')
        $pair = $example.Replace($check, $check + ',' + $channel)
        $sample = $row.Clone()
        $sample.Facts = $row.Facts.Clone()
        $sample.Facts.channel = $opaque
        $typedPages = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'directory'; Rows = [hashtable[]]@($sample) } }
        foreach ($match in $true, $false) {
            $json = if ($match) { $pair } else { $pair.Replace('run/', 'other/') }
            $option = if ($match) { $opaque } else { $opaque.Replace('run/', 'other/') }
            $outcome = if ($match) { 'Finding' } else { 'ScopedNonfinding' }
            $reason = if ($match) { 'ConditionMet' } else { 'ConditionNotMet' }
            [IO.File]::WriteAllText($catalogPath, $json, $utf8)
            $typed = New-ADAnalyzerDomainProfile -ProfileId 'review' -ScopeId 'example.invalid' -ReaderViewId 'audit' -CatalogPath $catalogPath
            $list = $typed.Rules[1].parameters.channels
            if ($list -isnot [string[]] -or $list.Length -ne 1 -or ![string]::Equals($list[0], $option, [StringComparison]::Ordinal)) {
                throw 'The authorized list option lost its type or its exact value.'
            }
            $typedJob = New-CatalogWorkerCase $typed $sources $roster $typedPages -Scope 'example.invalid' -View 'audit'
            if (($typedJob.Plan.RequiredFacts('User') -join '|') -cne 'channel|days.lastlogon|enabled') {
                throw 'The list option changed the evidence projection.'
            }
            # A changed profile must fail fresh admission without changing the already admitted plan.
            if ($match) { $typed.Rules[0].when.op = 'in' } else { $typed.Rules[1].when.op = 'gte' }
            $failure = $null
            try {
                $invalid = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
                    $typed, $typedJob.Pages.Callback, $typedJob.Proofs.Callback, $sources)
                $null = $invalid.Assessment.Plan()
            }
            catch { $failure = $_.Exception.GetBaseException() }
            if ($failure -isnot [ArgumentException] -or $failure.ParamName -cne 'expression' -or
                $typedJob.Order.Count -or $typedJob.Pages.Calls.Count -or $typedJob.Proofs.Calls.Count) {
                throw 'A mismatched parameter reached managed work or failed for the wrong reason.'
            }
            $list[0] = if ($match) { 'changed' } else { $opaque }
            $issued = (Invoke-CatalogWorkerCase $typedJob @('User/')).Evaluation.Decisions
            if ($issued.Count -ne 2 -or $issued[0].CheckId -cne 'example.account.review' -or
                $issued[0].Outcome -cne 'Finding' -or $issued[0].Reason -cne 'ConditionMet' -or $issued[0].EvidenceId -cne 'observed' -or
                $issued[1].CheckId -cne 'example.channel.review' -or $issued[1].Outcome -cne $outcome -or
                $issued[1].Reason -cne $reason -or $issued[1].EvidenceId -cne 'observed') {
                throw 'A typed option changed the wrong decision or lost its admitted value.'
            }
        }
        $ignored = $example.Replace('example.account.review', 'user.service.password.expiration.flag')
        $ignored = $ignored.Replace('days.lastlogon', 'passwordNeverExpires').Replace('"gte"', '"eq"')
        $ignored = $ignored.Replace('Policy.UserInactivityDays', 'allowNeverExpires').Replace(': 45', ': false')
        $bad = [ordered]@{
            NumberAsList = $example.Replace('"gte"', '"in"')
            ListAsNumber = $pair.Replace('"in"', '"gte"')
            BooleanAsNumber = $example.Replace('Policy.UserInactivityDays', 'allowNeverExpires').Replace(': 45', ': false')
            DisabledNumberAsList = $off.Replace('"gte"', '"in"')
            MaskedApplies = $example.Replace('{"field": "enabled", "op": "eq", "value": true}', '{"all":[false,{"field":"enabled","op":"in","value":{"parameter":"Policy.UserInactivityDays"}}]}')
            MaskedPolicy = $example.Replace('"applies":', '"disabledWhen": {"any":[true,{"field":"Policy.UserInactivityDays","op":"in","value":["45"]}]}, "applies":')
            MaskedEquality = $example.Replace('"applies":', '"disabledWhen": {"any":[true,{"field":"Policy.UserInactivityDays","op":"eq","value":true}]}, "applies":')
            TextInequality = $example.Replace('"applies":', '"disabledWhen": {"any":[true,{"field":"Policy.UserInactivityDays","op":"ne","value":"45"}]}, "applies":')
            MaskedInequality = $example.Replace('{"field": "enabled", "op": "eq", "value": true}', '{"all":[false,{"field":"parameters.allowNeverExpires","op":"ne","value":{"parameter":"Policy.UserInactivityDays"}}]}').Replace(': 45}', ': 45, "allowNeverExpires": false}')
            NumericUtc = $example.Replace('{"field": "enabled", "op": "eq", "value": true}', '{"all":[false,{"field":"observedUtc","op":"lt","value":45}]}')
            IdentityAlias = $example.Replace('example.account.review', 'adminsdholder.IDENTITY')
            WrongCatalog = $example.Replace('"ADEnvironment"', '"HardeningPlaybook"')
            UnusedAfterDefaults = $ignored
            MissingAfterDefaults = $example.Replace('example.account.review', 'policy.lockout.duration').Replace('"options":', '"parameters":')
            DuplicateCheck = $example.Replace($check, $check + ',' + $check)
            DuplicateKey = $example.Replace('"version":', '"version": 1, "version":')
            NestedAlias = $example.Replace('"field": "enabled"', '"field": "enabled", "Field": "different"')
            Unrecognized = $example.Replace('"version":', '"grant": true, "version":')
            UnknownCheckField = $example.Replace('"requires":', '"bindings": {}, "requires":')
            WrongType = $example.Replace(': 45', ': "45"')
            MissingBinding = $example.Replace('"options":', '"parameters":').Replace('"Policy.UserInactivityDays": 45', '')
            Oversize = $example + (' ' * 1048576)
            Malformed = $example.Substring(0, $example.Length - 1)
            TrailingComma = $example.Replace(': 45}', ': 45,}')
            AnotherObject = $example + '{}'
            Overflow = $example.Replace(': 45', ': 2147483648')
            NullSelection = $example.Replace('"applies":', '"enabled": null, "applies":')
            UnknownParameter = $example.Replace('"options"', '"parameters"').Replace(': 45}', ': 45, "typo": 1}')
            DisabledType = $example.Replace('"applies":', '"enabled": false, "applies":').Replace('"options"', '"parameters"').Replace(': 45}', ': "45"}')
            InvalidText = $example.Replace('account owner.', 'account owner.\ud800')
            UnsupportedVersion = $example.Replace('"version": 1', '"version": 2')
        }
        foreach ($case in $bad.Keys) {
            if ($example -ceq $bad[$case]) { throw "Unchanged $case control." }
            [IO.File]::WriteAllText($catalogPath, $bad[$case], $utf8)
            $failure = $null
            try {
                $null = New-ADAnalyzerDomainProfile -ProfileId 'review' -ScopeId 'example.invalid' -ReaderViewId 'audit' -CatalogPath $catalogPath
            }
            catch { $failure = $_.Exception.GetBaseException() }
            if ($case -cin 'NumberAsList','ListAsNumber','BooleanAsNumber','DisabledNumberAsList','MaskedApplies','MaskedPolicy',
                'MaskedEquality','TextInequality','MaskedInequality','NumericUtc' -and
                ($failure -isnot [ArgumentException] -or $failure.ParamName -cne 'expression')) {
                throw "The predicate type mismatch was not rejected at file admission for $case."
            }
            if (($case -ceq 'WrongCatalog' -and $failure.Message -cnotmatch 'expected ADEnvironment version 1 and families') -or
                ($case -ceq 'Oversize' -and $failure.Message -cnotmatch 'expected 1 to 1048576 bytes')) {
                throw "Wrong catalog declaration or size refusal for $case."
            }
            if ($case -ceq 'UnusedAfterDefaults' -and $failure.Message -notmatch 'unused after domain defaults') {
                throw 'An explicit option was silently ignored after starter expansion.'
            }
            if ($case -ceq 'MissingAfterDefaults' -and $failure.Message -notmatch 'missing catalog input after domain defaults') {
                throw 'Starter expansion accepted a predicate with missing inputs.'
            }
            if ($case -cin 'DuplicateKey', 'NestedAlias' -and $failure.Message -notmatch 'duplicate or excessive properties') {
                throw "Did not detect duplicate keys in $case."
            }
            if (($failure -isnot [ArgumentException] -and $failure -isnot [IO.InvalidDataException]) -or
                $failure.Message -notmatch 'catalog|predicate') { throw "Unverified refusal for $case. $failure" }
        }
        [IO.File]::WriteAllText($catalogPath, $example, $utf8)
        foreach ($path in [IO.Path]::GetFileName($catalogPath), ($catalogPath + '.JSON'), ($catalogPath + '.missing.json')) {
            $failure = $null
            try { $null = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates($path) }
            catch { $failure = $_.Exception.GetBaseException() }
            if ($path.EndsWith('.missing.json')) {
                if ($failure -isnot [IO.FileNotFoundException]) { throw 'Missing local catalog did not fail closed.' }
            }
            elseif ($failure.Message -notmatch 'absolute local') { throw 'Expected exact local JSON path rejection.' }
        }
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $alias = [IO.Path]::Combine([IO.Path]::GetDirectoryName($catalogPath),
                ([IO.Path]::GetFileNameWithoutExtension($catalogPath).ToUpperInvariant() + '.json'))
            if ($alias -ceq $catalogPath) { throw 'Need a case-variant file name.' }
            $failure = $null
            try { $null = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates($alias) }
            catch { $failure = $_.Exception.GetBaseException() }
            if ($failure -isnot [IO.IOException]) { throw 'A case alias selected an unintended catalog.' }
        }
        if ($attempts.Count -or $job.Pages.Calls.Count -ne 1 -or $job.Proofs.Calls.Count -ne 1) {
            throw 'Unexpected acquisition on local file admission.'
        }
        Write-Host "PASS one-file catalog README, frozen worker options and admission refusals via $Loader"
        Write-Host "PASS typed predicate admission and isolated Unicode list options via $Loader"
    }
    finally {
        [IO.File]::Delete($catalogPath)
    }
}

& {
    param($Loader,$ComputerRule)
    $ambient = [Collections.Generic.List[string]]::new()
    function Refuse-Ambient { $ambient.Add('unexpected'); throw 'Ambient acquisition.' }
    foreach ($name in 'Get-ADObject','Get-ADUser','Get-ADDomain','Get-ADRootDSE','Get-CimInstance',
        'Invoke-RestMethod','Invoke-WebRequest','Resolve-DnsName','Invoke-Command','New-PSDrive') {
        Set-Alias -Scope Local -Name $name -Value Refuse-Ambient
    }
    $operation = 'AdminSDHolder.Identity'
    $selection = @{
        Operation = $operation; DomainId = 'north.example.invalid'; ScopeId = 'north'
        SourceId = 'onboarding'; AuthorityId = 'records'; ReaderId = 'reviewer'
        ReaderViewId = 'read-only'; Version = 3
    }
    $approved = $selection + @{
        Approved = $true; ApprovalId = 'approval-3'; ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(5)
        MaximumDuration = [TimeSpan]::FromSeconds(10); ObjectId = [guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'
    }
    $adapter = ('CatalogApprovalSource`1' -as [type]).MakeGenericType([ADAnalyzer.Assessment.InventoryRequest])
    $issued = [Collections.Generic.HashSet[guid]]::new()
    foreach ($mode in 'approved','disabled','withdrawn','insufficient','replaced','wrong-domain','missing',
        'pending','different-approval','expired-roster') {
        $grant = [Activator]::CreateInstance($adapter)
        $record = [Activator]::CreateInstance($adapter)
        $grant.Reply = $approved.Clone()
        $record.Reply = $selection + @{ ObjectId = $approved.ObjectId; Visible = $true; Complete = $true }
        $frozen = $approved.Clone()
        if ($mode -ceq 'pending') { $frozen.Approved = $false }
        $review = [ADAnalyzer.Assessment.InventoryReview]::new($selection, $frozen, $grant.Callback, $record.Callback)
        $rule = [ADAnalyzer.Assessment.DomainProfile]::IdentityObservation($mode -cne 'disabled')
        $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('demo','north','read-only',@($rule,$ComputerRule))
        $profile.DomainPolicy.DomainId = 'north.example.invalid'
        $domain = if ($mode -ceq 'wrong-domain') { 'other.example.invalid' } else { 'north.example.invalid' }
        $subjects = @{ Domain = [string[]]@($domain); Computer = [string[]]@('peer') }
        $enrollment = @{}
        $pages = @{}
        foreach ($name in 'Domain','Computer') {
            $enrollment[$name] = @{SourceId = 'dc1'; AuthorityId = "roster-$name"}
            $facts = if ($name -ceq 'Computer') { @{ enabled = $false } } else { @{} }
            $pages["$name/"] = @{ Reply='CompleteFrom'; Source='dc1'; Rows=[hashtable[]]@(@{
                Family=$name; SubjectId=$subjects[$name][0]; Qualified=$true; ScopeId='north'; ReaderViewId='read-only'
                Facts=$facts; EvidenceId="input-$name"
            }) }
        }
        $job = New-CatalogWorkerCase $profile $enrollment $subjects $pages -Scope north -View read-only
        if ($mode -cne 'missing') {
            $job.Owner = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
                $profile,$job.Pages.Callback,$job.Proofs.Callback,$enrollment,$review).Assessment
            $job.Plan = $job.Owner.Plan()
        }
        try { $null = $job.Owner.Collect($job.Plan); throw 'Unexpected standalone collection.' }
        catch { if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw } }
        if ($job.Order.Count -or $record.Calls.Count -or $grant.Calls.Count) { throw 'Early approval or page attempt.' }
        $enabled = $mode -cne 'disabled'
        if ($job.Plan.ActiveChecks.Contains($operation) -ne $enabled -or
            $job.Plan.DisabledChecks.Contains($operation) -eq $enabled) { throw 'Lost enabled state.' }
        if ($mode -ceq 'different-approval') { $grant.Reply.DomainId = 'other.example.invalid' }
        if ($mode -ceq 'expired-roster') {
            $grant.HoldUntil = [DateTimeOffset]::UtcNow.AddSeconds(2)
            $job.Proofs.Inputs.Domain.Grant.ValidUntil = $grant.HoldUntil
        }
        if ($mode -ceq 'withdrawn') { $grant.Reply.Approved = $false }
        if ($mode -ceq 'insufficient') { $record.Reply.Visible = $false }
        if ($mode -ceq 'replaced') { $record.Reply.ObjectId = [guid]'1bdc6736-0372-4614-aa73-8bd5f4229842' }
        $report = Invoke-CatalogWorkerCase $job @('Domain/','Computer/') -Overlap
        $confirmed = [int]($mode -cin 'approved','withdrawn','insufficient','replaced','different-approval','expired-roster')
        $read = [int]($mode -cin 'approved','insufficient','replaced')
        if ($ambient.Count -or $grant.Calls.Count -ne $confirmed -or $record.Calls.Count -ne $read -or
            $job.Receipt.CatalogApprovalAttempts -ne $confirmed -or $job.Receipt.CatalogRecordAttempts -ne $read) {
            throw "Wrong approval or target attempts in $mode."
        }
        foreach ($request in @($grant.Calls.ToArray()) + @($record.Calls.ToArray())) {
            if (!$issued.Add($request.RequestId) -or $request.RequestId -eq [guid]::Empty -or
                $request.DomainId -cne 'north.example.invalid' -or $request.ReaderId -cne 'reviewer' -or
                $request.ReaderViewId -cne 'read-only' -or $request.ScopeId -cne 'north' -or
                $request.Operation -cne $operation -or $request.SourceId -cne 'onboarding' -or
                $request.AuthorityId -cne 'records') { throw 'Wrong approval dispatch.' }
        }
        if ($mode -ceq 'disabled' -and ($report.Evaluation.Status -cne 'Complete' -or
            $report.Evaluation.BlockedChecks.ContainsKey($operation))) { throw 'Disabled check affected the peer.' }
        $peer = @($report.InspectObject('Computer','peer').Decisions)
        $result = @($report.InspectObject('Domain',$domain).Decisions)
        $coverage = if ($mode -ceq 'expired-roster') { 'Limited' } else { 'Complete' }
        if ($peer.Count -ne 1 -or $peer[0].Outcome -cne 'Observed' -or $peer[0].EvidenceId -cne 'input-Computer' -or
            $result.Count -ne [int]$enabled -or $report.Evaluation.PopulationCoverage -cne $coverage) {
            throw "Changed independent outcome or roster for $mode."
        }
        if (!$enabled) { continue }
        $item = $result[0]
        $expected = @{
            approved='ApprovedIdentityObserved'; withdrawn='ApprovalNotCurrent'; insufficient='UnqualifiedObservation'
            pending='ApprovalRequired'; 'different-approval'='ApprovalNotCurrent'; 'expired-roster'='DomainUnverified'
            replaced='IdentityChanged'; 'wrong-domain'='DomainUnverified'; missing='ApprovalRequired'
        }
        if ($item.CheckId -cne $operation -or $item.Reason -cne $expected[$mode]) { throw "Wrong identity reason for $mode." }
        if ($mode -ceq 'approved') {
            if ($item.Outcome -cne 'Observed' -or $item.EvidenceId -cne $record.Calls.ToArray()[0].RequestId.ToString('D') -or
                $report.Evaluation.Status -cne 'Complete') { throw 'Missing distinct issued reference.' }
        } elseif ($item.Outcome -cne 'Unknown' -or $null -ne $item.EvidenceId -or $report.Evaluation.Status -cne 'Limited') {
            throw "Unexpected identity verdict for $mode."
        }
    }
    Write-Host "PASS managed profile inventory observation and independent peer via $Loader"
} $Loader $lookup['computer.disabled.flag']

& {
    param($Loader,$ComputerRule)
    $operation = 'AdminSDHolder.DaclInheritance'
    $domain = 'north.example.invalid'
    $guid = [guid]'22506306-9e4b-4056-9994-632984197831'
    $dn = 'CN=AdminSDHolder,CN=System,DC=north,DC=example,DC=invalid'
    $common = @{
        DomainId=$domain; ScopeId='north'; SourceId='onboarding'; AuthorityId='records'
        ReaderId='reviewer'; ReaderViewId='read-only'; Version=3
    }
    $selection = $common + @{Operation=$operation; DomainGuid=$guid; DirectoryHost='dc1.north.example.invalid'}
    $approval = @{
        Approved=$true; ApprovalId='dacl-3'; ExpiresUtc=[DateTimeOffset]::UtcNow.AddMinutes(5)
        MaximumDuration=[TimeSpan]::FromSeconds(10); ObjectId=[guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc'
    }
    $grantType = ('CatalogApprovalSource`1' -as [type]).MakeGenericType([ADAnalyzer.Assessment.InventoryRequest])
    $sourceType = ('CatalogDaclSource`2' -as [type]).MakeGenericType(
        [ADAnalyzer.Assessment.InventoryRequest],[ADAnalyzer.Assessment.DaclSession])
    $issued = [Collections.Generic.HashSet[guid]]::new()
    $read = 'approve open search close'
    foreach ($sample in @(
        @{Name='clear'; Calls=$read; Outcome='Finding'; Reason='InheritanceEnabled'}
        @{Name='protected'; Calls=$read; Outcome='ScopedNonfinding'; Reason='DaclProtected'}
        @{Name='truncated'; Calls=$read; Outcome='Unknown'; Reason='DaclUnreadable'}
        @{Name='wrong-source'; Calls='approve open close'; Outcome='Unknown'; Reason='SourceUnverified'}
        @{Name='withdrawn'; Calls='approve'; Outcome='Unknown'; Reason='ApprovalNotCurrent'}
        @{Name='identity-only'; Calls='approve'; Outcome='Unknown'; Reason='ApprovalNotCurrent'}
        @{Name='missing'; Calls=''; Outcome='Unknown'; Reason='ApprovalRequired'}
        @{Name='disabled'; Calls=''}
    )) {
        $mode = $sample.Name
        $enabled = $mode -cne 'disabled'
        $grant = [Activator]::CreateInstance($grantType)
        $source = [Activator]::CreateInstance($sourceType)
        $grant.ApprovalTrace = $source.Trace
        $grant.Reply = $selection + $approval
        $source.Binding = @{
            Authenticated=$true; DomainGuid=$guid; DirectoryHost='dc1.north.example.invalid'
            NamingContext='DC=north,DC=example,DC=invalid'; SourceId='onboarding'; ReaderId='reviewer'; ReaderViewId='read-only'
        }
        # A present empty ACL is decisive in either state. Keep the protected flag on the truncated input.
        $bytes = [byte[]]@(1,0,4,128, 0,0,0,0, 0,0,0,0, 0,0,0,0, 20,0,0,0, 2,0,8,0,0,0,0,0)
        if ($mode -cin 'protected','truncated') { $bytes[3] = 0x90 }
        if ($mode -ceq 'truncated') { $bytes = [byte[]]$bytes[0..26] }
        $source.Rows.Reply = @{
            Visible=$true; Complete=$true; DistinguishedName=$dn; SecurityDescriptor=$bytes
            ObjectGuid=([guid]'6fad4e1d-5e16-4d6e-8801-b7fa768aeccc').ToByteArray()
        }
        $review = [ADAnalyzer.Assessment.InventoryReview]::new(
            $selection,($selection + $approval),$grant.Callback,$source.Callback)
        $rule = [ADAnalyzer.Assessment.DomainProfile]::DaclInheritance($enabled)
        $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('demo','north','read-only',@($rule,$ComputerRule))
        $profile.DomainPolicy.DomainId = $domain
        $subjects = @{Domain=[string[]]@($domain); Computer=[string[]]@('peer')}
        $enrollment = @{}
        $pages = @{}
        foreach ($family in 'Domain','Computer') {
            $enrollment[$family] = @{SourceId='dc1'; AuthorityId="roster-$family"}
            $facts = if ($family -ceq 'Computer') { @{enabled=$false} } else { @{} }
            $pages["$family/"] = @{ Reply='CompleteFrom'; Source='dc1'; Rows=[hashtable[]]@(@{
                Family=$family; SubjectId=$subjects[$family][0]; Qualified=$true; ScopeId='north'; ReaderViewId='read-only'
                Facts=$facts; EvidenceId="input-$family"
            }) }
        }
        $job = New-CatalogWorkerCase $profile $enrollment $subjects $pages -Scope north -View read-only
        if ($mode -ceq 'clear') {
            # No identity-only approval can authorize descriptor acquisition, or vice versa.
            $identity = [ADAnalyzer.Assessment.DomainProfile]::IdentityObservation($true)
            $legacy = $common + @{Operation='AdminSDHolder.Identity'}
            $legacyReview = [ADAnalyzer.Assessment.InventoryReview]::new(
                $legacy,($legacy + $approval),$grant.Callback,$source.Callback)
            foreach ($bad in @(
                @{Rules=@($rule,$ComputerRule); Review=$legacyReview}
                @{Rules=@($identity,$ComputerRule); Review=$review}
                @{Rules=@($identity,$rule,$ComputerRule); Review=$review}
            )) {
                $mixed = [ADAnalyzer.Assessment.DomainProfile]::Create('demo','north','read-only',$bad.Rules)
                $mixed.DomainPolicy.DomainId = $domain
                $refused = $false
                try {
                    $null = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
                        $mixed,$job.Pages.Callback,$job.Proofs.Callback,$enrollment,$bad.Review)
                } catch { $refused = $_.Exception.GetBaseException() -is [ArgumentException] }
                if (!$refused) { throw 'A review authorized a different or additional operation.' }
            }
        }
        if ($mode -cne 'missing') {
            $job.Owner = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
                $profile,$job.Pages.Callback,$job.Proofs.Callback,$enrollment,$review).Assessment
            $job.Plan = $job.Owner.Plan()
        }
        try { $null = $job.Owner.Collect($job.Plan); throw 'Managed DACL Collect was accepted.' }
        catch { if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw } }
        if ($job.Order.Count -or $grant.Calls.Count -or $source.Trace.Count -or
            $job.Plan.ScopeId -cne 'north' -or $job.Plan.ReaderViewId -cne 'read-only' -or
            $job.Plan.ActiveChecksFor('Domain').Count -ne [int]$enabled -or
            $job.Plan.ActiveChecks.Contains($operation) -ne $enabled -or $job.Plan.DisabledChecks.Contains($operation) -eq $enabled -or
            $job.Plan.RequiredFacts('Domain').Count -or ($job.Plan.RequiredFacts('Computer') -join '|') -cne 'enabled') {
            throw "Plan or refused Collect changed the approved scope for $mode."
        }
        if ($mode -ceq 'withdrawn') { $grant.Reply.Approved = $false }
        if ($mode -ceq 'identity-only') { $grant.Reply.Operation = 'AdminSDHolder.Identity' }
        if ($mode -ceq 'wrong-source') { $source.Binding.SourceId = 'copy' }
        $report = Invoke-CatalogWorkerCase $job @('Domain/','Computer/') -Overlap
        Assert-IssuedDetail $report Domain $domain ([int]$enabled)
        Assert-IssuedDetail $report Computer peer 1
        $peer = @($report.InspectObject('Computer','peer').Decisions)[0]
        $unknown = $sample.Outcome -ceq 'Unknown'
        $finding = $sample.Outcome -ceq 'Finding'
        $status = if ($unknown) { 'Limited' } else { 'Complete' }
        if ($peer.CheckId -cne 'computer.disabled.flag' -or $peer.Outcome -cne 'Observed' -or
            $peer.Reason -cne 'ConditionMet' -or $peer.EvidenceId -cne 'input-Computer' -or
            $report.Evaluation.Status -cne $status -or $report.Evaluation.PopulationCoverage -cne 'Complete' -or
            $report.Evaluation.Decisions.Count -ne (1 + [int]$enabled) -or $report.Totals['Observed'] -ne 1 -or
            $report.Evaluation.BlockedChecks.Count -ne [int]$unknown -or
            $report.FindingsByObject.Count -ne [int]$finding) { throw "Wrong managed coverage or peer for $mode." }
        if ($enabled) {
            $item = @($report.InspectObject('Domain',$domain).Decisions)[0]
            $reference = if (!$unknown) { $source.Opens.ToArray()[0].RequestId.ToString('D') }
            if ($item.RuleId -cne $operation -or $item.CheckId -cne $operation -or $item.Kind -cne 'decision' -or
                $item.SubjectId -cne $domain -or $item.Outcome -cne $sample.Outcome -or $item.Reason -cne $sample.Reason -or
                $item.EvidenceId -cne $reference -or $report.Totals[$sample.Outcome] -ne 1 -or
                ($unknown -and $report.Evaluation.BlockedChecks[$operation] -cne $sample.Reason) -or
                ($finding -and ($report.FindingsByObject[0].Findings.Count -ne 1 -or
                    ![object]::ReferenceEquals($item,$report.FindingsByObject[0].Findings[0])))) {
                throw "Wrong issued DACL verdict or evidence for $mode."
            }
        }
        $approved = [int]($sample.Calls -cmatch 'approve')
        $opened = [int]($sample.Calls -cmatch 'open')
        $searched = [int]($sample.Calls -cmatch 'search')
        if (($source.Trace.ToArray() -join ' ') -cne $sample.Calls -or $source.WrongThread -or
            $grant.WrongThread -or $source.Rows.WrongThread -or $grant.Calls.Count -ne $approved -or
            $job.Receipt.CatalogApprovalAttempts -ne $approved -or $job.Receipt.CatalogRecordAttempts -ne $opened -or
            $source.Opens.Count -ne $opened -or $source.Rows.Calls.Count -ne $searched -or
            ($searched -and ![object]::ReferenceEquals($source.Opens.ToArray()[0],$source.Rows.Calls.ToArray()[0]))) {
            throw "Managed callback order, origin or attempts changed for $mode."
        }
        foreach ($r in @($grant.Calls.ToArray()) + @($source.Opens.ToArray())) {
            if (!$issued.Add($r.RequestId) -or $r.RequestId -eq [guid]::Empty -or $r.Operation -cne $operation -or
                $r.DomainId -cne $domain -or $r.SourceId -cne 'onboarding' -or $r.AuthorityId -cne 'records' -or
                $r.ReaderId -cne 'reviewer' -or $r.ReaderViewId -cne 'read-only' -or $r.ScopeId -cne 'north' -or
                $r.Target.DomainGuid -ne $guid -or $r.Target.DirectoryHost -cne 'dc1.north.example.invalid' -or
                $r.Target.DistinguishedName -cne $dn -or $r.Target.SearchScope -cne 'Base' -or $r.Target.FollowReferrals -or
                $r.Target.DescriptorSections -cne 'Dacl' -or $r.PSObject.Properties['ObjectId'] -or
                ($r.Target.Fields -join '|') -cne 'objectGUID|distinguishedName|nTSecurityDescriptor') {
                throw "Wrong approved managed request for $mode."
            }
        }
    }
    Write-Host "PASS managed AdminSDHolder DACL verdict and independent peer via $Loader"
} $Loader $lookup['computer.disabled.flag']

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
    $report.Evaluation.PopulationCoverage -cne 'Limited' -or $result.Evidence.PagesAttempted -ne 0 -or
    $result.Decisions.Count -ne 1 -or $result.Decisions[0].CheckId -cne 'account.expiry.flag' -or
    $result.Decisions[0].SubjectId -cne 'account-one' -or $result.Decisions[0].EvidenceId -cne 'observation-one') {
    throw 'The packaged factory lost the original result or overstated population coverage.'
}

$index = @{}
$exampleById = @{}
$errorsFound = 0
$count = 0
# Replay the independent expectations through ordinary paged Scan as well.
$oracle = @{ Calls = 0 }
$oracleSource = {
    param($request)
    $oracle.Calls++
    if ($null -ne $request.ContinuationToken -or $request.Family -cne $oracle.Row.Family -or
        $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader') {
        throw 'Unexpected fixture request.'
    }
    return $request.Complete(@($oracle.Row))
}.GetNewClosure()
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
        # A failed supplied case must not make all later plans look like early page reads.
        $callsBefore = $oracle.Calls
        try {
            $selection = @{
                ProfileId = 'synthetic'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                Families = @($rule.family)
                Rules = @($rule)
            }
            # The example above exercises the supplied-row factory. Use its C# constructor
            # for each independent case, then replay every case through the paged factory.
            $catalog = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($selection).Assessment
            $plan = $catalog.Plan()
            $actual = $catalog.Scan($plan, @($row))
            if ($actual.Decisions.Count -ne 1 -or $actual.Decisions[0].Outcome -cne $expectedOutcome -or
                $actual.Decisions[0].RuleId -cne $case.id -or $actual.Decisions[0].CheckId -cne $rule.configuredCheckId) {
                throw ('Unexpected outcome ' + $actual.Decisions[0].Outcome)
            }
            $expectedEvidence = if ($expectedOutcome -ceq 'Unknown') { $null } else { $row.EvidenceId }
            if ($actual.Evidence.PagesAttempted -ne 0 -or $actual.PopulationCoverage -cne 'Limited' -or
                $actual.Decisions[0].Family -cne $rule.family -or $actual.Decisions[0].SubjectId -cne $row.SubjectId -or
                $expectedEvidence -cne $actual.Decisions[0].EvidenceId) {
                throw 'Supplied observation changed identity, evidence or population coverage.'
            }
            $oracle.Row = $row
            $paged = (New-ADAnalyzer -CatalogProfile $selection -PageSource $oracleSource).Assessment
            $intent = $paged.Plan()
            if ($oracle.Calls -ne $callsBefore) { throw 'Plan performed a page read.' }
            $issued = $paged.Scan($intent)
            $summary = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($issued)
            if ($oracle.Calls -ne ($callsBefore + 1) -or $issued.Evidence.PagesAttempted -ne 1 -or
                $issued.Evidence.FamilyStatus[$rule.family] -cne 'Terminal' -or
                $summary.Totals[$expectedOutcome] -ne 1 -or $issued.Decisions.Count -ne 1 -or
                $issued.PopulationCoverage -cne 'Limited' -or $issued.Decisions[0].Family -cne $rule.family -or
                $issued.Decisions[0].SubjectId -cne $row.SubjectId -or
                $issued.Decisions[0].RuleId -cne $case.id -or
                $issued.Decisions[0].CheckId -cne $rule.configuredCheckId -or
                $issued.Decisions[0].Outcome -cne $expectedOutcome -or
                $issued.Decisions[0].EvidenceId -cne $actual.Decisions[0].EvidenceId -or
                $issued.Decisions[0].Reason -cne $actual.Decisions[0].Reason) {
                throw 'Paged result does not match the expected case.'
            }
            $index.Add(($case.id + '/' + $case.Outcome), $true)
        }
        catch {
            $errorsFound++
            Write-Host "FAIL $($case.id) expected $($case.Outcome) in $($file.Name) case $count via $Loader. $($_.Exception.Message)"
        }
    }
}
if ($count -ne 909 -or $errorsFound) { throw "Failed $errorsFound of $count cases." }
if ($oracle.Calls -ne 909) { throw 'Incomplete page replay.' }
Write-Host "PASS catalog paged oracle via $Loader 909 decisions, 909 page reads"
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

    # A collector that has not yet seen a source event cannot prove timely delivery.
    $deliveries = [Collections.Generic.List[string]]::new()
    function Assert-AuditDelivery([hashtable]$Facts, [string]$Outcome) {
        $row = @{
            Family = 'AuditEvent'; SubjectId = 'E-10'; EvidenceId = 'evidence-E-10'
            ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
            Dimensions = @{ sourceEvent = 'E-10'; collector = 'approved-collector' }
            Facts = $Facts
        }
        $expected = @{ 'E-10/playbook.dc.audit.delivery' = $Outcome }
        $reason = switch ($Outcome) {
            'Finding' { 'ConditionMet' }
            'ScopedNonfinding' { 'ConditionNotMet' }
            'Unknown' { 'InsufficientEvidence' }
        }
        $scan = $audit.Scan($intent, @($row))
        $sealed = $audit.Collect($intent, @($row))
        $row.Facts.Clear()
        $split = $audit.Evaluate($intent, $sealed)
        foreach ($issued in $scan, $split) {
            Assert-CatalogDecisions $issued $expected "audit delivery line $($MyInvocation.ScriptLineNumber)"
            $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($issued)
            Assert-IssuedDetail $report 'AuditEvent' 'E-10' 1
            $decision = $issued.Decisions[0]
            if ($issued.PopulationCoverage -cne 'Limited' -or $report.Totals[$Outcome] -ne 1 -or
                $report.FindingsByObject.Count -ne [int]($Outcome -ceq 'Finding') -or
                $decision.Reason -cne $reason -or $decision.Dimensions['sourceEvent'] -cne 'E-10' -or
                $decision.Dimensions['collector'] -cne 'approved-collector' -or
                ($Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId)) {
                throw "Audit delivery evidence mismatch at line $($MyInvocation.ScriptLineNumber)."
            }
        }
        $deliveries.Add($Outcome)
    }

    $delivery = $lookup['playbook.dc.audit.delivery'].Clone()
    $delivery.parameters = $delivery.parameters.Clone()
    if ($delivery.parameters.deliveryDeadlineSeconds -ne 300) { throw 'Unexpected audit delivery default.' }
    $audit = [ADAnalyzer.Assessment.CatalogProfile]::new('audit', 'approved', 'reader', @('AuditEvent'), @($delivery))
    $intent = $audit.Plan()
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = 0 } ScopedNonfinding
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = 300L } ScopedNonfinding
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = [decimal]300.5 } Finding
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; completeCollectorSecondsSinceSource = 1200 } Finding
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; completeCollectorSecondsSinceSource = 299 } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; completeCollectorSecondsSinceSource = 300 } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; deliveryDelaySeconds = 300 } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; completeCollectorSecondsSinceSource = 1200 } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = -1 } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; completeCollectorSecondsSinceSource = -1 } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; completeCollectorSecondsSinceSource = '1200' } Unknown
    Assert-AuditDelivery @{ collectorMatch = 'Pending'; deliveryDelaySeconds = 301; completeCollectorSecondsSinceSource = 1200 } Unknown
    Assert-AuditDelivery @{ deliveryDelaySeconds = 0; completeCollectorSecondsSinceSource = 60 } Unknown
    Assert-AuditDelivery @{ collectorMatch = $false; deliveryDelaySeconds = 0; completeCollectorSecondsSinceSource = 60 } Unknown
    Assert-AuditDelivery @{ collectorMatch = $null; deliveryDelaySeconds = 0; completeCollectorSecondsSinceSource = 60 } Unknown

    $delivery.parameters.deliveryDeadlineSeconds = 60
    $audit = [ADAnalyzer.Assessment.CatalogProfile]::new('audit', 'approved', 'reader', @('AuditEvent'), @($delivery))
    $intent = $audit.Plan()
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = 60 } ScopedNonfinding
    Assert-AuditDelivery @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = 61 } Finding
    Assert-AuditDelivery @{ collectorMatch = 'NoMatch'; completeCollectorSecondsSinceSource = 61 } Finding
    if ($attempts.Count -ne 0) { throw 'Audit delivery attempted an ambient operation.' }
    Write-Host "PASS catalog audit delivery via $Loader $($deliveries.Count) cases, Scan and split evaluation"

    # A position is the full ordinal tuple. Map insertion order cannot create an extra observation.
    & {
        $sample = @{
            Family = 'AuditEvent'; SubjectId = 's' * 256; EvidenceId = 'e' * 128
            ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
            Facts = @{ collectorMatch = 'Delivered'; deliveryDelaySeconds = 60 }
        }
        $empty = $sample.Clone()
        $empty.Dimensions = @{}
        $flat = $audit.Scan($intent, @($sample, $empty))
        if ($flat.Evidence.Observed -ne 1 -or $flat.Evidence.DuplicateObservations -ne 1 -or
            $flat.Decisions.Count -ne 1 -or $flat.Decisions[0].Reason -cne 'MissingDimension') {
            throw 'Absent and empty dimensions must identify one incomplete observation.'
        }
        foreach ($axis in 'sourceEvent', 'collector') {
            $partial = $sample.Clone()
            $partial.Qualified = $false
            $partial.Dimensions = @{ $axis = 'only' }
            $incomplete = $audit.Scan($intent, @($partial))
            $item = $incomplete.Decisions[0]
            if ($incomplete.Decisions.Count -ne 1 -or $item.Outcome -cne 'Unknown' -or
                $item.Reason -cne 'MissingDimension' -or $null -ne $item.EvidenceId -or
                $item.Dimensions.Count -ne 1 -or $item.Dimensions[$axis] -cne 'only') {
                throw "Wrong partial position for $axis."
            }
        }
        Write-Host "PASS missing dimension before qualification on either axis via $Loader"
        $first = $sample.Clone()
        $first.Dimensions = [ordered]@{ sourceEvent = 'A'; collector = 'x y' }
        $replay = $sample.Clone()
        $replay.Dimensions = [ordered]@{ collector = 'x y'; sourceEvent = 'A' }
        $second = $sample.Clone()
        $second.Dimensions = @{ sourceEvent = 'a'; collector = 'x y' }
        $issued = $audit.Scan($intent, @($first, $replay, $second))
        if ($issued.Evidence.Observed -ne 2 -or $issued.Evidence.DuplicateObservations -ne 1 -or
            $issued.Decisions.Count -ne 2 -or $issued.Decisions[0].Dimensions['sourceEvent'] -cne 'A' -or
            $issued.Decisions[1].Dimensions['sourceEvent'] -cne 'a' -or
            ($issued.Decisions.Outcome -join ',') -cne 'ScopedNonfinding,ScopedNonfinding') {
            throw 'Reordered or case-distinct positions lost their identities.'
        }

        function Assert-InvalidField($Field, $Value, $Label) {
            $bad = $sample.Clone()
            $bad[$Field] = $Value
            try { $null = $audit.Collect($intent, @($bad)) }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -is [ArgumentException] -and $cause.Message -ceq 'Invalid, unsupported or unbound catalog input.') { return }
                throw
            }
            throw "Catalog accepted $Field with $Label."
        }
        Assert-InvalidField Dimensions $null 'explicit null'
        Assert-InvalidField Dimensions @() 'empty array instead of a map'
        Assert-InvalidField Dimensions @{ axis = $null } 'null value'
        Assert-InvalidField SubjectId ('s' * 257) 'oversize subject'
        foreach ($code in 0, 9, 31, 127, 128, 159) {
            Assert-InvalidField SubjectId ('a' + [char]$code + 'b') "embedded control $code"
        }
        foreach ($invalid in '', ' leading', 'trailing ', ([char]0x2003 + 'leading'), ('k' * 129)) {
            Assert-InvalidField Dimensions @{ $invalid = 'v' } 'invalid key'
            Assert-InvalidField Dimensions @{ axis = $invalid } 'invalid value'
        }
        $collision = [hashtable]::new([StringComparer]::Ordinal)
        $collision.Add('axis', 'one')
        $collision.Add('AXIS', 'two')
        Assert-InvalidField Dimensions $collision 'case-variant keys'
        Assert-InvalidField Facts $collision 'case-variant unused facts'
        $bounded = $sample.Clone()
        $bounded.Dimensions = @{}
        $bounded.Facts = $sample.Facts.Clone()
        for ($i = 0; $i -lt 64; $i++) { $bounded.Dimensions["axis$i"] = 'v' }
        for ($i = 2; $i -lt 512; $i++) { $bounded.Facts["field$i"] = 0 }
        $null = $audit.Collect($intent, @($bounded))
        $bounded.Dimensions.extra = 'v'
        $bounded.Facts.extra = 0
        Assert-InvalidField Dimensions $bounded.Dimensions '65 axes'
        Assert-InvalidField Facts $bounded.Facts '513 facts'
        if ($attempts.Count) { throw 'Catalog input validation attempted ambient access.' }
        Write-Host "PASS catalog input names, maps and position identity via $Loader"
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

    # One unchanged profile discovers the next page. Approved policy values remain
    # separate from independently supplied normalized observations for each user.
    $pageProfile = @{
        ProfileId = 'test-v1'
        ScopeId = 'test-domain'
        ReaderViewId = 'reader-view'
        Families = @('User', 'Computer', 'Group')
        Rules = $rules
    }
    $pageState = @{
        Reads = [Collections.Generic.List[string]]::new()
        Reversed = $false
        NewPage = $false
    }
    $pageProvider = {
        param($request)
        $key = $request.Family + '/' + $request.ContinuationToken
        $pageState.Reads.Add($key)
        switch -CaseSensitive ($key) {
            'User/' {
                if ($pageState.Reversed) { return $request.ContinueWith(@($b, $d), '2') }
                return $request.ContinueWith(@($a, $d), '2')
            }
            'User/2' {
                if ($pageState.Reversed) { return $request.Complete(@($a)) }
                if ($pageState.NewPage) { return $request.ContinueWith(@($b), '3') }
                return $request.Complete(@($b))
            }
            'User/3' { return $request.Complete(@($f)) }
            'Computer/' { return $request.Complete(@($c)) }
            'Group/' { return $request.Complete(@($e)) }
            default { throw 'Unexpected dispatch.' }
        }
    }.GetNewClosure()

    function Assert-PagedExample($Owner, $Intent, [hashtable]$Outcomes, [string]$Label) {
        if ($pageState.Reads.Count) { throw 'Dispatched before Scan.' }
        $answer = $Owner.Scan($Intent)
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($answer)
        Assert-CatalogDecisions $report.Evaluation $Outcomes $Label
        $trace = if ($pageState.NewPage) { 'User/|User/2|User/3|Computer/|Group/' }
                 else { 'User/|User/2|Computer/|Group/' }
        if (($pageState.Reads -join '|') -cne $trace -or $answer.Evidence.Dependencies -ne 1 -or
            $answer.Evidence.Excluded -ne 1 -or $answer.PopulationCoverage -cne 'Limited') {
            throw "$Label changed scope or claimed population closure."
        }
        $pageState.Reads.Clear()
    }
    $rules[1].parameters.maximumAttempts = 5
    $automatic = (New-ADAnalyzer -CatalogProfile $pageProfile -PageSource $pageProvider).Assessment
    $issued = $automatic.Plan()
    $b.Facts.Remove('resultant.resetWindowMinutes')
    $missing = $expected.Clone()
    $missing['b/resultant.lockout.reset'] = 'Unknown'
    Assert-PagedExample $automatic $issued $missing 'paged reset missing'
    $b.Facts['resultant.resetWindowMinutes'] = 30
    Assert-PagedExample $automatic $issued $expected 'paged reset restored'
    $pageState.Reversed = $true
    Assert-PagedExample $automatic $issued $expected 'paged regrouping'
    $pageState.Reversed = $false
    $rules[1].parameters.maximumAttempts = 3
    $tighter = (New-ADAnalyzer -CatalogProfile $pageProfile -PageSource $pageProvider).Assessment
    Assert-PagedExample $tighter $tighter.Plan() $changed 'paged updated threshold'
    $pageState.NewPage = $true
    Assert-PagedExample $automatic $issued $extra 'paged addition with frozen maximum'
    $pageState.NewPage = $false
    Assert-PagedExample $automatic $issued $expected 'paged removal'
    Write-Host "PASS catalog paged profile $Loader 8 then 9 conclusive, 13 after discovery"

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

    $overlapCases = [Collections.Generic.List[string]]::new()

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

    # A caller predicate cannot stand in for either independent inventory operation.
    foreach ($name in 'adminsdholder.IDENTITY','adminsdholder.DACLINHERITANCE') {
        foreach ($key in 'id','configuredCheckId') {
            $alias = $source['account.expiry.flag'].Clone()
            $alias[$key] = $name
            Assert-CatalogRefusal { [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($alias)) } "$key alias for $name"
        }
    }
    $legal = $source['account.expiry.flag'].Clone()
    $legal.parameters = $legal.parameters.Clone()
    $legal.parameters.startUtc = [DateTimeOffset]::FromUnixTimeSeconds(1700000000)
    $legal.parameters.endUtc = $legal.parameters.startUtc.AddHours(1)
    $legal['disabledWhen'] = @{any=@(
        @{field='parameters.allowNeverExpires'; op='eq'; value=$null}
        @{field='parameters.allowNeverExpires'; op='ne'; value=@{parameter='allowNeverExpires'}}
        @{field='parameters.endUtc'; op='lt'; value=@{parameter='startUtc'}}
    )}
    $valid = [ADAnalyzer.Assessment.CatalogProfile]::new('test', 'approved', 'reader', @('User'), @($legal))
    $plan = $valid.Plan()
    if (($plan.ActiveChecks -join '|') -cne $legal.id) { throw 'A valid typed policy disabled the selected check.' }
    $untyped = @{
        Family='User'; SubjectId='sample'; EvidenceId='wrong-type'; ScopeId='approved'; ReaderViewId='reader'
        Qualified=$true; Facts=@{enabled=$true; passwordNeverExpires=1}
    }
    $uncertain = $valid.Scan($plan, @($untyped)).Decisions
    if ($uncertain.Count -ne 1 -or $uncertain[0].Outcome -cne 'Unknown' -or
        $uncertain[0].Reason -cne 'InsufficientEvidence' -or $null -ne $uncertain[0].EvidenceId) {
        throw 'An incompatible observed value must remain a row-level uncertainty.'
    }
    Write-Host "PASS catalog scalar comparisons, typed UTC ordering and reserved inventory names via $Loader"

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
    # The same 52 enrolled families must be requested, including inventory-only families.
    $pageFamilies = [string[]]@($dimensions.Keys)
    [array]::Sort($pageFamilies, [StringComparer]::Ordinal)
    $pageDefinition = @{
        ProfileId = 'paged'
        ScopeId = 'approved'
        ReaderViewId = 'reader'
        Families = $pageFamilies
        Rules = $declarations
    }
    $pageTrace = [Collections.Generic.List[object]]::new()
    $pageInputs = @{}
    foreach ($family in $pageFamilies) {
        $pageInputs[$family] = @{
            Family = $family; SubjectId = "sample-$family"; EvidenceId = "input-$family"
            ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
            Dimensions = $dimensions[$family]; Facts = @{}
        }
    }
    $everyFamily = {
        param($request)
        $pageTrace.Add($request)
        return $request.Complete(@($pageInputs[$request.Family]))
    }.GetNewClosure()
    $paged = (New-ADAnalyzer -CatalogProfile $pageDefinition -PageSource $everyFamily).Assessment
    $intent = $paged.Plan()
    if ($intent.PageSize -ne 256 -or -not $intent.UsesAutomaticPaging() -or $intent.MaximumPageAttempts -ne 0) {
        throw 'Page size or maximum attempts changed.'
    }
    Assert-CatalogRefusal { $paged.Scan($combined) } 'another page owner'
    Assert-CatalogRefusal { $paged.Collect($combined) } 'another page collection owner'
    if ($pageTrace.Count) { throw 'Planning or rejected plans dispatched a page request.' }
    $referenceRows = foreach ($family in $pageFamilies) { $pageInputs[$family] }
    $reference = $paged.Scan($intent, [object[]]$referenceRows)
    if ($pageTrace.Count) { throw 'A supplied array unexpectedly invoked the page source.' }
    $allPages = $paged.Scan($intent)
    if ($pageTrace.Count -ne 52 -or $allPages.Evidence.PagesAttempted -ne 52 -or
        $allPages.Evidence.Observed -ne 52 -or $allPages.Decisions.Count -ne 264 -or
        $reference.Decisions.Count -ne 264 -or $allPages.Status -cne 'Limited' -or
        $allPages.PopulationCoverage -cne 'Limited') {
        throw 'The enrolled families and enabled checks were not all covered by supplied pages.'
    }
    for ($i = 0; $i -lt $pageFamilies.Count; $i++) {
        $family = $pageFamilies[$i]
        $request = $pageTrace[$i]
        if ($request.Family -cne $family -or $request.ScopeId -cne 'approved' -or
            $request.ReaderViewId -cne 'reader' -or $request.PageSize -ne 256 -or
            $null -ne $request.ContinuationToken -or $allPages.Evidence.FamilyStatus[$family] -cne 'Terminal' -or
            ($request.RequiredFacts -join ',') -cne ($intent.RequiredFacts($family) -join ',')) {
            throw "Incorrect page request or terminal status for $family."
        }
    }
    for ($i = 0; $i -lt 264; $i++) {
        $actual = $allPages.Decisions[$i]
        $expected = $reference.Decisions[$i]
        foreach ($field in 'RuleId', 'CheckId', 'Family', 'SubjectId', 'EvidenceId', 'Outcome', 'Reason') {
            if ($actual.$field -cne $expected.$field) { throw "Paged decision $i changed $field." }
        }
        if ($actual.Dimensions.Count -ne $expected.Dimensions.Count) { throw 'Paged decision lost dimensions.' }
        foreach ($key in $expected.Dimensions.Keys) {
            if ($actual.Dimensions[$key] -cne $expected.Dimensions[$key]) { throw 'Paged dimension changed.' }
        }
    }

    # Independent of the reader, the returned rows and the evaluator's rule index.
    $enrolled = @(
        'AdministratorAccount AuditCollector AuditEvent AuthenticationEvent BackupArtifact BackupDirection'
        'BackupIdentity BackupJob BuiltinGroup Computer DirectoryPrincipal DnsRecord DnsResolver DnsServer DnsZone'
        'Domain DomainAdministrator DomainController DomainRole DomainTrust EndpointCertificate ForeignPrincipal Forest'
        'Group GroupAuthorization GroupPair GroupPolicy GroupPolicySetting Host HostBuild HostService HostUpdate'
        'HostWorkload LocalAdministrator NamingContextAuthorization PatchPolicy PreferenceArtifact PrincipalAuthorization'
        'PrivilegedGroup PrivilegedPrincipal PrivilegedUser ResourceAuthorization ScheduledTask ServiceEndpoint'
        'ServiceIdentity ServiceRegistration StoredAccountPolicySetting TargetRole TierContainer TimeSample TimeSource User'
    ) -join ' '
    if (($pageFamilies -join ' ') -cne $enrolled) { throw 'The independently approved family set changed.' }
    $enrollment = @{}
    $rosters = @{}
    foreach ($name in $enrolled.Split(' ')) {
        $origin = if ($name -ceq 'Forest') { 'forest-source' } else { 'domain-source' }
        $enrollment[$name] = @{ AuthorityId = "authority-$name"; SourceId = $origin }
        $rosters[$name] = [string[]]@("sample-$name")
    }
    $familyCalls = [Collections.Generic.List[string]]::new()
    $control = @{ Case = ''; Collection = $null }
    $familyProof = {
        param($request)
        $name = $request.Family
        $familyCalls.Add("proof/$name")
        if ($null -eq $control.Collection) { $control.Collection = $request.CollectionId }
        if ($name -ceq 'Forest' -and $control.Case -ceq 'noForestProof') { return $null }
        $ids = $rosters[$name]
        if ($name -ceq 'Group' -and $control.Case -ceq 'emptyGroup') { $ids = [string[]]@() }
        $now = [datetimeoffset]::UtcNow
        return $request.Seal(@{
            ProfileId = 'paged'; ScopeId = 'approved'; ReaderViewId = 'reader'; Family = $name
            CollectionId = $control.Collection; SubjectIds = $ids; CohortId = 'sample'
            SourceId = $enrollment[$name].SourceId; AuthorityId = $enrollment[$name].AuthorityId
            ValidFrom = $now.AddMinutes(-1); ValidUntil = $now.AddMinutes(5)
        })
    }.GetNewClosure()
    # Stored scalars cannot replace the two authorities on a managed scan.
    $blocked = @{}
    foreach ($id in 'playbook.hygiene.membership.threshold','user.personal.privileged.membership',
        'user.service.privileged.membership','user.admincount.without.privileged.membership') {
        $blocked.Add($id, 'MembershipAuthorityMissing')
    }
    foreach ($id in 'resultant.length','resultant.complexity','resultant.history','resultant.age.minimum',
        'resultant.age.maximum','resultant.reversible','resultant.lockout.attempts','resultant.lockout.duration',
        'resultant.lockout.reset','playbook.password.policy.length','playbook.password.policy.history',
        'playbook.password.policy.complexity','playbook.hygiene.lockout.threshold','playbook.hygiene.lockout.auto.unlock',
        'playbook.attributes.reversible.storage.policy','playbook.service.credential.complexity.policy',
        'playbook.service.credential.minimum.length','playbook.service.fine.grained.password.policy',
        'playbook.tier.fgpp.identity','playbook.tier.fgpp.exact.property') {
        $blocked.Add($id, 'PolicyAuthorityMissing')
    }
    $familyInputs = @{}
    $familyPages = {
        param($request)
        $name = $request.Family
        $familyCalls.Add("page/$name")
        if ($request.CollectionId -ne $control.Collection -or $null -ne $request.ContinuationToken -or
            $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader') { throw 'Unexpected family request.' }
        $origin = if ($name -ceq 'Forest') { 'forest-source' } else { 'domain-source' }
        $direct = $pageInputs[$name].Clone()
        if ($name -ceq 'Domain') { $direct.Facts = @{machineAccountQuota = 1} }
        if ($name -ceq 'Group') { $direct.Facts = @{'orgUnit.L0' = 'Accounts'; 'members.count' = 0} }
        if ($name -ceq 'Group' -and $control.Case -ceq 'deniedGroup') {
            $familyInputs["$name/"] = @{ Reply = 'Denied' }
            return $request.Denied()
        }
        $rows = @($direct)
        if (($name -ceq 'HostService' -and $control.Case -ceq 'omitInventory') -or
            ($name -ceq 'Group' -and $control.Case -ceq 'emptyGroup')) { $rows = @() }
        if ($name -ceq 'Group' -and $control.Case -cin 'markersOnly', 'directAndMarkers') {
            $marker = $direct.Clone()
            $marker.Qualified = $false
            $marker.Role = 'Excluded'
            $dependency = $marker.Clone()
            $dependency.Role = 'Dependency'
            if ($control.Case -ceq 'markersOnly') { $rows = @() }
            $rows += @($marker, $marker.Clone(), $dependency)
        }
        $familyInputs["$name/"] = @{ Reply = 'CompleteFrom'; Source = $origin; Rows = [hashtable[]]$rows }
        return $request.CompleteFrom($rows, $origin, 'sample')
    }.GetNewClosure()
    $fullInputs = @{
        CatalogProfile = $pageDefinition; PopulationBindings = $enrollment
        PopulationSource = $familyProof; PageSource = $familyPages
    }
    $familyOwner = (New-ADAnalyzer @fullInputs).Assessment
    $familyPlan = $familyOwner.Plan()
    if ($familyCalls.Count -or ($familyPlan.Families -join ' ') -cne $enrolled -or
        $familyPlan.ActiveChecks.Count -ne 264 -or $familyPlan.DisabledChecks.Count -ne 4 -or
        $familyPlan.RequiredFacts('HostService').Count -or $familyPlan.RequiredFacts('Forest').Count -or
        $familyPlan.ActiveChecks -cnotcontains 'group.empty') { throw 'Family planning changed admission or read data.' }
    $groupChecks = $familyPlan.ActiveChecksFor('Group')
    if ($familyPlan.ActiveChecksFor('HostService').Count -or $familyPlan.ActiveChecksFor('Forest').Count -or
        $groupChecks.Count -ne 6 -or $groupChecks -cnotcontains 'group.empty') {
        throw 'A family with enabled checks was confused with inventory.'
    }
    $original = $groupChecks[0]
    $denied = $false
    try { $groupChecks[0] = 'replacement' } catch { $denied = $true }
    if (-not $denied -or $familyPlan.ActiveChecksFor('Group')[0] -cne $original) {
        throw 'The family selection changed after planning.'
    }
    foreach ($badFamily in 'group', 'Other', $null) {
        $denied = $false
        try { $null = $familyPlan.ActiveChecksFor($badFamily) }
        catch { $denied = $_.Exception.GetBaseException() -is [ArgumentException] }
        if (-not $denied -or $familyCalls.Count) { throw 'A non-selected family was admitted.' }
    }
    $runs = [Collections.Generic.HashSet[guid]]::new()
    foreach ($mode in 'all', 'omitInventory', 'noForestProof', 'emptyGroup', 'markersOnly', 'deniedGroup', 'directAndMarkers') {
        $control.Case = $mode
        $control.Collection = $null
        $familyInputs.Clear()
        $familyCalls.Clear()
        $report = $familyOwner.ScanReport()
        $evaluation = $report.Evaluation
        $evidence = $evaluation.Evidence
        $gap = switch ($mode) {
            'omitInventory' { 'HostService' }
            'noForestProof' { 'Forest' }
            'markersOnly' { 'Group' }
            'deniedGroup' { 'Group' }
            default { '' }
        }
        $coverage = if ($gap) { 'Limited' } else { 'Complete' }
        $hasGroup = $mode -cnotin 'emptyGroup', 'markersOnly', 'deniedGroup'
        # These are raw marker counts. Neither supplies authority to exclude or cover a subject.
        $markers = [int]($mode -cin 'markersOnly', 'directAndMarkers')
        $count = if ($hasGroup) { 264 } else { 258 }
        $observations = if ($hasGroup -and $mode -cne 'omitInventory') { 52 } else { 51 }
        $found = 'Domain/sample-Domain/playbook.attributes.machine.account.quota/input-Domain'
        if ($hasGroup) { $found += '|Group/sample-Group/group.empty/input-Group' }
        $issued = foreach ($item in $report.FindingsByObject) {
            foreach ($finding in $item.Findings) {
                @($item.Family, $item.SubjectId, $finding.CheckId, $finding.EvidenceId) -join '/'
            }
        }
        if ($familyCalls.Count -ne 104 -or $evidence.PagesAttempted -ne 52 -or $evidence.Population.Count -ne 52 -or
            $evidence.CollectionId -ne $control.Collection -or -not $runs.Add($evidence.CollectionId) -or
            $evidence.Observed -ne $observations -or
            $evidence.Dependencies -ne $markers -or $evidence.Excluded -ne (2 * $markers) -or
            $evaluation.PopulationCoverage -cne $coverage -or $evaluation.Status -cne 'Limited' -or
            $evaluation.Decisions.Count -ne $count -or $report.FindingsByObject.Count -ne (1 + [int]$hasGroup) -or
            $report.Totals['Finding'] -ne (1 + [int]$hasGroup) -or
            ($issued -join '|') -cne $found) {
            throw "Unexpected population, reads or scoped findings in $mode."
        }
        for ($i = 0; $i -lt 52; $i++) {
            $name = $pageFamilies[$i]
            $receipt = $evidence.Population[$name]
            $ids = $evaluation.Plan.ActiveChecksFor($name)
            if (($name -ceq 'Group' -and $ids.Count -ne 6) -or
                ($name -cin 'HostService', 'Forest' -and $ids.Count -ne 0)) {
                throw 'Reporting changed active family selection when evidence was limited.'
            }
            $expected = 1
            $matched = 1
            $observed = 1
            $reason = 'Complete'
            $end = 'Terminal'
            if ($name -ceq 'Group' -and $mode -ceq 'emptyGroup') { $expected = $matched = $observed = 0 }
            if ($name -ceq $gap) {
                if ($name -ceq 'Forest') { $expected = $matched = $null; $reason = 'PopulationCoverageUnverified' }
                elseif ($mode -ceq 'deniedGroup') { $observed = $matched = 0; $reason = $end = 'Denied' }
                else { $observed = $matched = 0; $reason = 'PopulationRosterMismatch' }
            }
            if ($familyCalls[$i] -cne "proof/$name" -or $familyCalls[52 + $i] -cne "page/$name" -or
                $evidence.FamilyStatus[$name] -cne $end -or $receipt.Reason -cne $reason -or
                $receipt.Expected -ne $expected -or $receipt.Observed -ne $observed -or $receipt.Matched -ne $matched) {
                throw "Wrong family authority, denominator or coverage for $name in $mode."
            }
        }
        $authorized = $rosters.Clone()
        if ($mode -ceq 'emptyGroup') { $authorized.Group = [string[]]@() }
        $work = New-CatalogWorkerCase $pageDefinition $enrollment $authorized $familyInputs
        if ($mode -ceq 'all') {
            $foreign = @{ ServiceIdentity = @{ SourceId = 'other'; AuthorityId = 'authority-ServiceIdentity' } }
            $withPolicy = @{ ProfileId = 'foreign-policy'; ScopeId = 'approved'; ReaderViewId = 'reader'
                Families = @('ServiceIdentity'); Rules = @($source['playbook.service.credential.complexity.policy'])
                PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'domain-source' } }
            $valid = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker($withPolicy, $work.Pages.Callback,
                $work.Proofs.Callback, @{ ServiceIdentity = $enrollment.ServiceIdentity })
            if ($valid.Assessment.Plan().ActiveChecks.Count -ne 1) { throw 'No eligible service policy control.' }
            Assert-CatalogRefusal {
                [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker($withPolicy, $work.Pages.Callback,
                    $work.Proofs.Callback, $foreign)
            } 'crossed service policy source'
            if ($work.Order.Count) { throw 'Read before service policy admission.' }
        }
        if ($mode -ceq 'noForestProof') { $work.Proofs.Inputs.Forest.Reply = 'Missing' }
        $managed = Invoke-CatalogWorkerCase $work @($pageFamilies | ForEach-Object { "$_/" })
        Assert-CatalogWorkerParity $managed.Evaluation $evaluation $blocked
        foreach ($issuedReport in $report, $managed) {
            if ($mode -ceq 'omitInventory') {
                if ($null -ne $issuedReport.InspectObject('HostService', 'sample-HostService')) {
                    throw 'The roster alone confirmed an omitted inventory subject.'
                }
            } else {
                Assert-IssuedDetail $issuedReport HostService sample-HostService 0
            }
            if ($hasGroup) { Assert-IssuedDetail $issuedReport Group sample-Group 6 }
            elseif ($null -ne $issuedReport.InspectObject('Group', 'sample-Group')) {
                throw 'A denied, absent or marker-only Group gained detail.'
            }
            $counts = $issuedReport.CountFindingsBySeverity()
            if ($counts.Count -ne (1 + [int]$hasGroup) -or $counts['Review'] -ne 1 -or
                ($hasGroup -and $counts['Warning'] -ne 1)) { throw "Wrong family severity totals in $mode." }
        }
        if ($work.Order.Count -ne 104) { throw 'Object inspection repeated a managed read.' }
        $captured = $managed.Evaluation.Evidence
        if ($mode -ceq 'all') {
            # One mixed window. Charge the exact additional allowance, then force serial fallback.
            foreach ($short in 0, 1) {
                $candidate = $pageDefinition.Clone()
                $candidate.MaximumRetainedBytes = [int]($captured.EstimatedResultBytes + 2MB - $short)
                $pairJob = New-CatalogWorkerCase $candidate $enrollment $authorized $familyInputs
                $overlapCases.Add("mixed-$short")
                $pairReport = Invoke-CatalogWorkerCase $pairJob @($pageFamilies | ForEach-Object { "$_/" }) -Overlap
                $paired = $pairReport.Evaluation
                Assert-CatalogWorkerParity $paired $managed.Evaluation $blocked
                if ($paired.Evidence.RetainedByteLimit -ne $candidate.MaximumRetainedBytes -or
                    $paired.Evidence.EstimatedResultBytes -ne $captured.EstimatedResultBytes -or
                    $paired.Evidence.EstimatedCollectionPeakBytes -ne $captured.EstimatedCollectionPeakBytes -or
                    $paired.EvaluationScratchBytes -ne (2MB * (1 - $short)) -or $paired.WithinFamilyOverlaps -or
                    $paired.CrossFamilyOverlaps -gt 1 -or $paired.PopulationCoverage -cne 'Complete' -or
                    $pairReport.FindingsByObject.Count -ne 2 -or -not $runs.Add($paired.Evidence.CollectionId)) {
                    throw "Mixed evaluation changed at the reserve boundary $short."
                }
                foreach ($key in $managed.Totals.Keys) {
                    if ($pairReport.Totals[$key] -ne $managed.Totals[$key]) { throw "Different mixed $key count." }
                }
            }
        }
        if ($managed.Evaluation.PopulationCoverage -cne $coverage -or $captured.Dependencies -ne $markers -or
            $captured.Excluded -ne (2 * $markers) -or $managed.FindingsByObject.Count -ne $report.FindingsByObject.Count -or
            $managed.Totals['Finding'] -ne (1 + [int]$hasGroup) -or $familyCalls.Count -ne 104 -or
            -not $runs.Add($captured.CollectionId)) { throw "Unexpected managed coverage in $mode." }
        foreach ($name in $pageFamilies) {
            if ($captured.FamilyStatus[$name] -cne $evidence.FamilyStatus[$name]) { throw "Wrong terminal $name in $mode." }
            foreach ($field in 'Observed','Expected','Matched','Reason','RepeatedRows','UnqualifiedPositions') {
                if ($captured.Population[$name].$field -cne $evidence.Population[$name].$field) {
                    throw "Unexpected $field for $name in $mode."
                }
            }
        }
    }
    Write-Host "PASS catalog 52 independent family rosters and inventory gaps via $Loader"
    Write-Host "PASS CatalogWorkerFamilies $Loader 7 arms, 52 independent rosters and 52 pages per arm"

    & {
        # The expected roster and check pairs are independent of the pages and of Plan.
        # These are synthetic host grants, not native directory or feed acquisition.
        $backupId = 'playbook.backup.identity.bound.role'
        $rotation = 'account.managed.rotation'
        $readers = 'account.managed.readers'
        $sid = 'S-1-5-21-909-808-707-6051'
        $approval = @{
            SourceId = 'fixtures'; DomainId = 'approved'; ScopeId = 'approved'; Version = 1
            ApprovalId = 'synthetic'; Approved = $true; ExpiresUtc = [datetimeoffset]::UtcNow.AddHours(1)
            Checks = @{ $backupId = @{ Parameters = @{ requiredRoleSid = $sid } } }
            ManagedAccounts = @{ 'sample-User' = @($sid) }
        }
        $directory = @{}
        $pages = @{}
        foreach ($name in $enrolled.Split(' ')) {
            $directory[$name] = @{ ObjectId = "sample-$name"; Visible = $true }
            $row = $pageInputs[$name].Clone()
            if ($name -ceq 'AuditCollector') { $row.Facts = @{ verifiedRetainedSecondsInWindow = 86400 } }
            $pages["$name/"] = @{ Reply = 'CompleteFrom'; Source = $enrollment[$name].SourceId; Rows = [hashtable[]]@($row) }
        }
        foreach ($total in 264,267) {
            $configured = $total -eq 267
            $rules = @($Templates)
            $expected = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
            foreach ($template in $Templates) {
                if ($template.enabled) { $expected.Add($template.configuredCheckId, $template.family) }
            }
            if ($configured) {
                $rules += [ADAnalyzer.Assessment.DomainProfile]::ManagedAccountChecks(30)
                $expected.Add($rotation, 'User')
                $expected.Add($readers, 'User')
                $expected.Add($backupId, 'BackupIdentity')
                $pages['User/'].Rows[0].Facts = @{
                    acctType = 'non-personal'; manualServiceIdentity = $false; managedServiceIdentity = $true
                    managedRotationDays = 31; managedReaderSids = @($sid); managedReadersComplete = $true
                }
                $pages['BackupIdentity/'].Rows[0].Facts = @{ qualifiedMembershipSids = @($sid) }
                $approval.Exceptions = @(@{
                    DomainId = 'approved'; ScopeId = 'approved'; Family = 'User'; SubjectId = 'sample-User'
                    RuleId = $rotation; CheckId = $rotation; DefinitionVersion = 1; Approved = $true
                    ApprovalId = 'temporary'; Owner = 'fixture'; Reason = 'rotation'; ExpiresUtc = $approval.ExpiresUtc
                })
            }
            $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('family-proof', 'approved', 'reader', $rules)
            $profile.Families = $pageFamilies
            $profile.DomainPolicy.InventorySourceId = 'fixtures'
            $profile.DomainPolicy.InventoryVersion = 1
            if ($configured) {
                $optIn = $profile.Rules | Where-Object id -ceq $backupId
                $optIn.enabled = $true
                $optIn.parameters.roleRequirementApplies = $true
            }
            foreach ($case in 'approved-feed','directory','expired-feed','hidden-directory') {
                $feed = $case.EndsWith('-feed')
                $limited = $case -cin 'expired-feed','hidden-directory'
                $authority = if ($feed) { 'approved-feed' } else { 'independent-directory' }
                $bindings = @{}
                $reference = @{}
                foreach ($name in $enrolled.Split(' ')) {
                    $bindings[$name] = @{ SourceId = $enrollment[$name].SourceId; AuthorityId = $authority }
                    if ($feed) { $reference[$name] = $rosters[$name].Clone() }
                    else { $reference[$name] = [string[]]@($directory[$name].ObjectId) }
                }
                $work = New-CatalogWorkerCase $profile $bindings $reference $pages $approval
                if ($case -ceq 'expired-feed') {
                    $work.Proofs.Inputs.Group.Grant.ValidFrom = [datetimeoffset]::UtcNow.AddHours(-1)
                    $work.Proofs.Inputs.Group.Grant.ValidUntil = [datetimeoffset]::UtcNow.AddMinutes(-2)
                }
                if (-not $feed) {
                    $directory.Group.Visible = $case -cne 'hidden-directory'
                    if (-not $directory.Group.Visible) { $work.Proofs.Inputs.Group.Reply = 'Missing' }
                }
                $plan = $work.Plan
                if ($plan.ActiveChecks.Count -ne $total -or $expected.Count -ne $total -or
                    $plan.DisabledChecks.Count -ne (268 + 2 * [int]$configured - $total) -or
                    $plan.ActiveChecksFor('User').Count -ne (56 + 2 * [int]$configured) -or
                    $plan.ActiveChecksFor('Group').Count -ne 6 -or $plan.ActiveChecksFor('Computer').Count -ne 7) {
                    throw "Unexpected family selection in $case/$total."
                }
                $report = Invoke-CatalogWorkerCase $work @($pageFamilies | ForEach-Object { "$_/" })
                $result = $report.Evaluation
                $coverage = if ($limited) { 'Limited' } else { 'Complete' }
                if ($result.PopulationCoverage -cne $coverage -or $result.Status -cne 'Limited' -or
                    $result.Evidence.Observed -ne 52 -or $result.Evidence.Population.Count -ne 52 -or
                    $result.Decisions.Count -ne $total -or $result.ActiveExceptions.Count -ne [int]$configured -or
                    $result.BlockedChecks['resultant.length'] -cne 'PolicyAuthorityMissing' -or
                    -not $runs.Add($result.Evidence.CollectionId)) { throw "Wrong scope in $case/$total." }
                foreach ($name in $pageFamilies) {
                    $bound = $result.Evidence.Population[$name]
                    if ($name -ceq 'Group' -and $limited) {
                        if ($bound.Reason -cne 'PopulationCoverageUnverified' -or $bound.Observed -ne 1 -or
                            $null -ne $bound.Expected -or $null -ne $bound.Matched) { throw "False closure in $case." }
                    } elseif ($bound.Reason -cne 'Complete' -or $bound.Observed -ne 1 -or
                        $bound.Expected -ne 1 -or $bound.Matched -ne 1) { throw "Unmatched $name in $case." }
                }
                $issued = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
                foreach ($d in $result.Decisions) {
                    if (-not $expected.ContainsKey($d.CheckId) -or $expected[$d.CheckId] -cne $d.Family -or $d.SubjectId -cne ('sample-' + $d.Family) -or
                        $d.RuleId -cne $d.CheckId -or $d.DefinitionVersion -ne 1 -or
                        ($d.Outcome -cne 'Unknown' -and $d.EvidenceId -cne ('input-' + $d.Family)) -or
                        (($d.Outcome -ceq 'Unknown') -ne ($null -eq $d.EvidenceId))) { throw "Wrong pair in $case." }
                    $issued.Add($d.CheckId, $d)
                }
                $pairs = 0
                $outcomes = @{}
                foreach ($d in $issued.Values) { $outcomes[$d.Outcome] = 1 + [int]$outcomes[$d.Outcome] }
                if ($report.Totals.Count -ne $outcomes.Count) { throw "Unexpected outcome bucket in $case." }
                foreach ($outcome in $outcomes.Keys) {
                    if ($report.Totals[$outcome] -ne $outcomes[$outcome]) { throw "Wrong $outcome total in $case." }
                    $pairs += $outcomes[$outcome]
                }
                if ($pairs -ne $total -or $issued['playbook.dc.audit.retention.window'].Outcome -cne 'ScopedNonfinding' -or
                    $issued['resultant.length'].Outcome -cne 'Unknown') { throw 'Clean or blocked check changed.' }
                if ($configured -and ($issued[$rotation].Outcome -cne 'Finding' -or
                    $issued[$readers].Outcome -cne 'ScopedNonfinding' -or $issued[$backupId].Outcome -cne 'ScopedNonfinding' -or
                    -not [object]::ReferenceEquals($result.ActiveExceptions[0].Finding, $issued[$rotation]))) {
                    throw 'Configured checks or exception evidence changed.'
                }
                Assert-IssuedDetail $report AuditCollector sample-AuditCollector 1
                Assert-IssuedDetail $report HostService sample-HostService 0
                Assert-IssuedDetail $report User sample-User (56 + 2 * [int]$configured) -Exceptions ([int]$configured)
                if ($work.Order.Count -ne 104) { throw 'Unexpected inventory or inspection read.' }
            }
        }
        Write-Host "PASS CatalogWorkerPairs $Loader 52 families, 264 default and 267 configured pairs, two synthetic roster authorities"

        # Keep this separate from both published workloads. The observed setting stays the same.
        $setting = 'policy.lockout.threshold'
        $base = $source[$setting]
        $variants = @($Templates)
        foreach ($limit in 5,0) {
            $variant = $base.Clone()
            $variant.configuredCheckId = "threshold-$limit"
            $variant.parameters = @{ 'Policy.LockoutThreshold' = $limit }
            $variants += $variant
        }
        $variantProfile = [ADAnalyzer.Assessment.DomainProfile]::Create('threshold-pairs', 'approved', 'reader', $variants)
        $variantProfile.Families = $pageFamilies
        foreach ($family in 'User', 'BackupIdentity') {
            $pages["$family/"].Rows[0] = $pageInputs[$family].Clone()
        }
        $pages['StoredAccountPolicySetting/'].Rows[0].Facts = @{
            'ext.property.name' = 'Account'; 'property.setting.name' = 'LockoutBadCount'
            'property.setting.value' = 6; 'property.setting.valid' = $true; 'property.setting.secretPresent' = $null
        }
        $work = New-CatalogWorkerCase $variantProfile $enrollment $rosters $pages
        $report = Invoke-CatalogWorkerCase $work @($pageFamilies | ForEach-Object { "$_/" })
        $result = $report.Evaluation
        $decisions = @($result.Decisions | Where-Object RuleId -ceq $setting)
        if ($result.PopulationCoverage -cne 'Complete' -or $result.Status -cne 'Limited' -or
            $work.Plan.ActiveChecks.Count -ne 265 -or $work.Plan.DisabledChecks.Count -ne 5 -or
            $work.Plan.DisabledChecks -cnotcontains 'threshold-0' -or $result.Decisions.Count -ne 265 -or
            $decisions.Count -ne 2 -or ($decisions.CheckId -join ',') -cne 'policy.lockout.threshold,threshold-5' -or
            ($decisions.Outcome -join ',') -cne 'ScopedNonfinding,Finding' -or $work.Order.Count -ne 104) {
            throw 'Suppression changed a sibling, hid a coverage gap or dispatched an extra read.'
        }
        foreach ($decision in $decisions) {
            if ($decision.Family -cne 'StoredAccountPolicySetting' -or $decision.SubjectId -cne 'sample-StoredAccountPolicySetting' -or
                $decision.EvidenceId -cne 'input-StoredAccountPolicySetting' -or $decision.DefinitionVersion -ne 1) {
                throw 'Configured stored checks did not use the same single observation.'
            }
        }
        Write-Host "PASS CatalogWorkerThresholds $Loader one observed setting, two configured outcomes, zero target suppressed"
    }


    & {
        # Rotate three independent faults and a healthy peer through each family,
        # including inventory-only families which have no rule outcome to count.
        foreach ($round in 0..3) {
            $responses = @{}
            $expectedSubjects = @{}
            $expectedKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            for ($i = 0; $i -lt $pageFamilies.Count; $i++) {
                $name = $pageFamilies[$i]
                $fault = ($i + $round) % 4
                $reply = @{ Reply = 'CompleteFrom'; Source = $enrollment[$name].SourceId; Rows = [hashtable[]]@() }
                if ($fault -eq 3) { $reply.Reply = 'Denied' }
                elseif ($fault -ne 1) {
                    $copy = $pageInputs[$name].Clone()
                    if ($fault -eq 2) { $copy.SubjectId = "replacement-$name"; $copy.EvidenceId = "other-$name" }
                    $reply.Rows = [hashtable[]]@($copy)
                    $expectedSubjects[$name] = $copy.SubjectId
                }
                $responses["$name/"] = $reply
            }
            foreach ($rule in $Templates) {
                if ($rule.enabled -and $expectedSubjects.ContainsKey($rule.family)) {
                    $null = $expectedKeys.Add($rule.family + '/' + $expectedSubjects[$rule.family] + '/' + $rule.configuredCheckId)
                }
            }
            $work = New-CatalogWorkerCase $pageDefinition $enrollment $rosters $responses
            $answer = (Invoke-CatalogWorkerCase $work @($pageFamilies | ForEach-Object { "$_/" })).Evaluation
            if (-not $runs.Add($answer.Evidence.CollectionId) -or $answer.Status -cne 'Limited' -or
                $answer.PopulationCoverage -cne 'Limited' -or $answer.Evidence.Observed -ne 26 -or
                $answer.Evidence.Population.Count -ne 52) { throw "Worker family closure changed in rotation $round." }
            for ($i = 0; $i -lt 52; $i++) {
                $name = $pageFamilies[$i]
                $fault = ($i + $round) % 4
                $end = if ($fault -eq 3) { 'Denied' } else { 'Terminal' }
                $reason = @('Complete','PopulationRosterMismatch','PopulationRosterMismatch','Denied')[$fault]
                $coverage = $answer.Evidence.Population[$name]
                if ($answer.Evidence.FamilyStatus[$name] -cne $end -or $coverage.Reason -cne $reason -or
                    $coverage.Expected -ne 1 -or $coverage.Observed -ne [int]($fault -in 0,2) -or
                    $coverage.Matched -ne [int]($fault -eq 0) -or $coverage.Unexpected -ne [int]($fault -eq 2)) {
                    throw "Incorrect $name coverage in rotation $round."
                }
            }
            foreach ($decision in $answer.Decisions) {
                if (-not $expectedKeys.Remove($decision.Family + '/' + $decision.SubjectId + '/' + $decision.CheckId) -or
                    $decision.Outcome -cne 'Unknown' -or $null -ne $decision.EvidenceId) {
                    throw "Unexpected or repeated position for $($decision.CheckId) in rotation $round."
                }
            }
            if ($expectedKeys.Count) { throw "Missing issued checks in rotation $round." }
        }
        Write-Host "PASS CatalogWorkerRoster $Loader 52 families, omission, substitution, denial and matched peer"

        # A visible endpoint is not proof of every variant for every check. The
        # selector belongs to the profile, while complementary axes need a grant.
        $configured = 'playbook.legacy.configured.availability'
        $tls = 'playbook.legacy.tls10.11'
        $variants = 'SSL3','TLS1.0','TLS1.1','NTLMv1','SMBv1','LM','Digest','DES','3DES','RC4'
        $selectors = [ordered]@{
            'playbook.legacy.ssl' = @('SSL3')
            'playbook.legacy.configured.availability' = @('SSL3')
            'playbook.legacy.tls10.11' = @('TLS1.0','TLS1.1')
            'playbook.legacy.ntlmv1' = @('NTLMv1')
            'playbook.legacy.smbv1' = @('SMBv1')
            'playbook.legacy.lm' = @('LM')
            'playbook.legacy.digest' = @('Digest')
            'playbook.weak.cipher.des' = @('DES')
            'playbook.weak.cipher.configured.availability' = @('DES','3DES','RC4')
            'playbook.weak.cipher.3des' = @('3DES')
            'playbook.weak.cipher.rc4' = @('RC4')
        }
        $ids = [string[]]@($selectors.Keys)
        $endpoints = @($Templates | Where-Object family -ceq ServiceEndpoint)
        if (($endpoints.id -join '|') -cne ($ids -join '|')) { throw 'Unexpected endpoint inventory.' }
        $bindings = @{ ServiceEndpoint = @{ SourceId = 'test'; AuthorityId = 'issuer'; PositionChecks = $ids } }
        $proof = @(foreach ($id in $ids) {
            $context = @{ role = 'position-role' }
            if ($id -cnotlike '*.configured.availability') { $context.observationWindow = 'position-observationWindow' }
            if ($id -clike '*.weak.cipher.*') { $context.protocol = 'position-protocol' }
            @{ SubjectId = 'ServiceEndpoint-0'; CheckId = $id; DefinitionVersion = 1; Context = $context }
        })
        $scope = 'example.invalid'
        $view = 'qualification'
        $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('endpoints', $scope, $view, $endpoints)
        $profile.DomainPolicy.InventorySourceId = 'fixture'
        $profile.DomainPolicy.InventoryVersion = 1
        $fields = 'configuredCiphers|configuredProtocols|observedCiphers|observedProtocols|selectedVariant'
        $limitedFields = 'configuredCiphers|observedCiphers|observedProtocols|selectedVariant'
        # Independent field oracle, in the eleven check positions above. Vary one grant or fact at a time.
        $byCheck = 'observedProtocols','configuredProtocols','observedProtocols','observedProtocols',
            'observedProtocols','observedProtocols','observedProtocols','observedCiphers','configuredCiphers',
            'observedCiphers','observedCiphers'
        $positions = [ordered]@{ observedProtocols = 7; configuredProtocols = 1; observedCiphers = 3; configuredCiphers = 3 }
        $external = 'playbook.legacy.ssl',$configured,'playbook.legacy.lm','playbook.legacy.digest'
        $arms = @(
            foreach ($name in 'base','base/overlap','extraContext','selector','configured','missing','expired','between','between/overlap') {
                @{ Mode = $name.Split('/')[0]; Overlap = $name.EndsWith('/overlap') }
            }
            foreach ($key in 'role','observationWindow','protocol') { @{ Mode = 'alternate'; Axis = $key } }
            foreach ($entry in $proof) {
                @{ Mode = 'omit'; Target = $entry.CheckId }
                foreach ($key in 'role','observationWindow','protocol') {
                    if ($entry.Context.ContainsKey($key)) { @{ Mode = 'replace'; Target = $entry.CheckId; Axis = $key } }
                }
            }
            @{ Mode = 'noPositionProof' }
            foreach ($key in $external) { @{ Mode = 'unapproved'; Target = $key } }
            @{ Mode = 'present' }
            foreach ($key in $positions.Keys) {
                @{ Mode = 'absent'; Field = $key }
                @{ Mode = 'empty'; Field = $key }
            }
        )
        if ($arms.Count -ne 61) { throw 'Endpoint control set changed.' }
        foreach ($arm in $arms) {
            $mode = $arm.Mode
            $target = $arm['Target']
            $axis = $arm['Axis']
            $field = $arm['Field']
            $overlap = [bool]$arm['Overlap']
            $allPresent = $mode -cin 'present','absent','empty'
            $blockedField = $mode -ceq 'unapproved' -and $target -ceq $configured
            $expanded = $mode -cin 'selector','configured','missing'
            $expired = $mode -cin 'expired','between'
            $inventory = @{
                SourceId = 'fixture'; DomainId = $scope; ScopeId = $scope; Version = 1; Approved = $true
                ApprovalId = 'synthetic'; ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(5); Checks = @{}
            }
            foreach ($id in $external) {
                if ($mode -ceq 'unapproved' -and $id -ceq $target) { continue }
                $inventory.Checks[$id] = @{ Parameters = @{ disallowedVariants = $selectors[$id].Clone() } }
            }
            if ($expanded) { $inventory.Checks[$configured].Parameters.disallowedVariants += 'TLS1.0' }
            $rows = @(foreach ($variant in $variants) {
                @{
                    ReaderViewId = $view; ScopeId = $scope; Family = 'ServiceEndpoint'; SubjectId = 'ServiceEndpoint-0'
                    Qualified = $true; EvidenceId = 'obs-ServiceEndpoint-0'
                    Dimensions = @{ role = 'position-role'; observationWindow = 'position-observationWindow'
                        protocol = 'position-protocol'; disallowedVariants = $variant }
                    Facts = @{ selectedVariant = $variant; observedProtocols = @('SSL3')
                        observedCiphers = @('DES'); configuredCiphers = @('DES') }
                }
            })
            foreach ($row in $rows) {
                if ($mode -ceq 'alternate') { $row.Dimensions[$axis] = "alternate-$axis" }
                if ($allPresent) {
                    $row.Facts.observedProtocols = [string[]]$variants[0..6]
                    $row.Facts.observedCiphers = [string[]]$variants[7..9]
                    $row.Facts.configuredCiphers = [string[]]$variants[7..9]
                    if ($mode -ceq 'absent') { $row.Facts.Remove($field) }
                    if ($mode -ceq 'empty' -and $field -cne 'configuredProtocols') { $row.Facts[$field] = [string[]]@() }
                }
            }
            # Matched replies deliberately span the approval boundary.
            $replies = @{
                'ServiceEndpoint/' = @{ Reply = 'ContinueFrom'; Source = 'test'; Rows = [hashtable[]]$rows[0..4]
                    Next = 'more'; Projection = $fields }
                'ServiceEndpoint/more' = @{ Reply = 'CompleteFrom'; Source = 'test'; Rows = [hashtable[]]$rows[5..9]
                    Projection = $fields }
            }
            foreach ($page in $replies.Values) {
                $page.Configured = [string[]]@('SSL3')
                if ($mode -ceq 'configured') { $page.Configured += 'TLS1.0' }
                if ($mode -ceq 'missing' -or ($mode -ceq 'absent' -and $field -ceq 'configuredProtocols')) {
                    $page.Remove('Configured')
                }
                if ($mode -ceq 'empty' -and $field -ceq 'configuredProtocols') { $page.Configured = [string[]]@() }
                if ($blockedField) { $page.Projection = $limitedFields }
            }
            if ($mode -ceq 'expired') { $replies['ServiceEndpoint/'].Projection = $limitedFields }
            if ($expired) { $replies['ServiceEndpoint/more'].Projection = $limitedFields }
            $job = New-CatalogWorkerCase $profile $bindings @{ServiceEndpoint = @('ServiceEndpoint-0')} $replies $inventory $scope $view
            $grant = $job.Proofs.Inputs.ServiceEndpoint.Grant
            if ($mode -cne 'noPositionProof') {
                $grant.PositionContexts = @(foreach ($entry in $proof) {
                    if ($mode -ceq 'omit' -and $entry.CheckId -ceq $target) { continue }
                    $copy = $entry.Clone()
                    $copy.Context = $entry.Context.Clone()
                    if (($mode -ceq 'alternate' -and $copy.Context.ContainsKey($axis)) -or
                        ($mode -ceq 'replace' -and $entry.CheckId -ceq $target)) { $copy.Context[$axis] = "alternate-$axis" }
                    $copy
                })
            }
            if ($mode -ceq 'extraContext') {
                $grant.PositionContexts += @{ SubjectId = 'ServiceEndpoint-0'; CheckId = $tls; DefinitionVersion = 1
                    Context = @{ role = 'second-role'; observationWindow = 'position-observationWindow' } }
            }
            if ($expired) {
                $flags = [Reflection.BindingFlags]'NonPublic, Instance'
                $domain = $job.Plan.GetType().GetField('Domain', $flags).GetValue($job.Plan)
                $pin = $domain.GetType().GetField('Inventory', $flags).GetValue($domain)
                $setter = $pin.GetType().GetProperty('ExpiresUtc', $flags).GetSetMethod($true)
                if ($mode -ceq 'expired') { $null = $setter.Invoke($pin, [object[]]@([DateTimeOffset]::MinValue)) }
                else {
                    $replies['ServiceEndpoint/'].Expire = $setter
                    $replies['ServiceEndpoint/'].Inventory = $pin
                }
            }
            $report = Invoke-CatalogWorkerCase $job @('ServiceEndpoint/','ServiceEndpoint/more') -Overlap:$overlap
            $result = $report.Evaluation
            if ($overlap) {
                $gaps = @{}
                if ($expired) {
                    foreach ($id in $inventory.Checks.Keys) { $gaps.Add($id, 'InventoryExpired') }
                }
                $overlapCases.Add("endpoint-$mode")
                Assert-CatalogWorkerParity $result $serial $gaps
                if ($result.EvaluationScratchBytes -ne 2MB -or $result.CrossFamilyOverlaps -or
                    $result.WithinFamilyOverlaps -gt 1) { throw "Wrong endpoint evaluation window in $mode." }
            } else { $serial = $result }
            $hits = if ($expired) { 2 } elseif ($mode -ceq 'configured') { 5 }
                elseif ($mode -ceq 'missing') { 3 } else { 4 }
            $clears = if ($expired) { 8 } elseif ($mode -ceq 'selector') { 11 } else { 10 }
            if ($allPresent) {
                $affected = if ($mode -ceq 'present') { 0 } else { $positions[$field] }
                $hits = 14 - $affected
                $clears = if ($mode -ceq 'empty') { $affected } else { 0 }
            }
            if ($mode -ceq 'unapproved') {
                if ($target -cin 'playbook.legacy.ssl',$configured) { $hits-- } else { $clears-- }
                if ($result.BlockedChecks[$target] -cne 'InventoryCheckMissing') { throw "Wrong block for $target." }
            }
            $gapCount = [int]($mode -cin 'extraContext','replace')
            $expectedReads = if ($mode -ceq 'expired' -or $blockedField) { 0 } elseif ($mode -ceq 'between') { 5 } else { 10 }
            if ($job.Pages.ConfiguredReads -ne $expectedReads -or $result.Status -cne 'Limited' -or
                $result.PopulationCoverage -cne 'Complete' -or $result.Evidence.Population['ServiceEndpoint'].Matched -ne 1 -or
                $result.Decisions.Count -ne 110 -or $result.PositionCoverage.Count -ne 11 -or
                $result.BlockedChecks.Count -ne (4 * [int]$expired + [int]($mode -ceq 'unapproved')) -or
                $result.DimensionGaps.Count -ne $gapCount -or
                $report.FindingsByObject.Count -ne 1 -or $report.FindingsByObject[0].Findings.Count -ne $hits -or
                $report.Totals.Finding -ne $hits -or [int]$report.Totals['ScopedNonfinding'] -ne $clears -or
                $report.Totals.Unknown -ne (110 - $hits - $clears) -or -not $runs.Add($result.Evidence.CollectionId)) {
                throw "Unexpected endpoint report $mode/$target/$axis/$field ($($result.Status), $($report.Totals.Finding), $($report.Totals['ScopedNonfinding']))."
            }
            Assert-IssuedDetail $report ServiceEndpoint ServiceEndpoint-0 110 -Gaps $gapCount
            if ($job.Order.Count -ne 3) { throw 'Endpoint detail acquired new evidence.' }
            if ($expired -or $blockedField) {
                $flags = [Reflection.BindingFlags]'NonPublic, Instance'
                # Inspect the sealed columns before restoring only the fixture's approval date.
                $sealed = $result.Evidence.GetType().GetField('Rows', $flags).GetValue($result.Evidence)
                for ($i = 0; $i -lt 10; $i++) {
                    $retained = $sealed[$i].GetType().GetMethod('TryRead', $flags).Invoke($sealed[$i], [object[]]@('configuredProtocols',$null))
                    if ($retained -ne ($i -lt $expectedReads)) { throw "Unexpected retention $mode/$i." }
                }
            }
            if ($expired) {
                $null = $setter.Invoke($pin, [object[]]@($inventory.ExpiresUtc))
                $replay = $job.Owner.Evaluate($job.Plan, $result.Evidence)
                if (-not [object]::ReferenceEquals($replay.Evidence, $result.Evidence) -or $replay.BlockedChecks.Count -ne 4 -or
                    $replay.Decisions.Count -ne 110 -or $job.Order.Count -ne 3) { throw 'Replay changed the admitted capture.' }
                for ($i = 0; $i -lt 110; $i++) {
                    foreach ($key in 'CheckId','Outcome','Reason','EvidenceId') {
                        if ($replay.Decisions[$i].$key -cne $result.Decisions[$i].$key) { throw "Approval revived on replay $i." }
                    }
                }
            }
            for ($j = 0; $j -lt 11; $j++) {
                $id = $ids[$j]
                $allowed = $selectors[$id].Clone()
                if ($expanded -and $id -ceq $configured) { $allowed += 'TLS1.0' }
                $block = if ($expired -and $inventory.Checks.ContainsKey($id)) { 'InventoryExpired' }
                    elseif ($mode -ceq 'unapproved' -and $target -ceq $id) { 'InventoryCheckMissing' }
                $coverage = $result.PositionCoverage[$id]
                $missing = if ($mode -ceq 'extraContext' -and $id -ceq $tls) { 2 } else { 0 }
                $matched = $allowed.Count
                if ($id -ceq $target -and $mode -cin 'omit','replace') { $matched = 0 }
                if ($id -ceq $target -and $mode -ceq 'replace') {
                    $missing = $allowed.Count
                    $gap = $result.DimensionGaps[0]
                    if ($gap.CheckId -cne $id -or $gap.RuleId -cne $id -or $gap.SubjectId -cne 'ServiceEndpoint-0' -or
                        $gap.Family -cne 'ServiceEndpoint' -or $gap.ExpectedPositions -ne $missing -or $gap.ObservedPositions -ne 0 -or
                        $gap.MissingPositions -ne $missing -or $gap.Context.Count -ne $proof[$j].Context.Count) {
                        throw "Wrong substituted gap $id/$axis."
                    }
                    foreach ($key in $proof[$j].Context.Keys) {
                        $value = if ($key -ceq $axis) { "alternate-$axis" } else { $proof[$j].Context[$key] }
                        if ($gap.Context[$key] -cne $value) { throw "Wrong gap axis $id/$axis/$key." }
                    }
                }
                if ($coverage.Observed -ne 10 -or $coverage.Replayed) { throw "Lost or repeated variant $mode/$id." }
                if ($block -or $mode -ceq 'noPositionProof') {
                    $failure = if ($block) { $block } else { 'PositionCoverageUnverified' }
                    if ($coverage.Reason -cne $failure -or $null -ne $coverage.Expected -or $null -ne $coverage.Matched -or
                        $null -ne $coverage.Missing -or $null -ne $coverage.Unexpected) { throw "False coverage $mode/$id." }
                } elseif ($coverage.Reason -cne 'PositionMismatch' -or $coverage.Expected -ne ($matched + $missing) -or
                    $coverage.Matched -ne $matched -or $coverage.Missing -ne $missing -or $coverage.Unexpected -ne (10 - $matched)) {
                    throw "Wrong endpoint coverage $mode/$id/$axis."
                }
                for ($i = 0; $i -lt 10; $i++) {
                    $decision = $result.Decisions[11 * $i + $j]
                    $variant = $variants[$i]
                    $expected = 'Unknown'
                    if ($block) { $reason = $block }
                    elseif ($allowed -cnotcontains $variant) { $reason = 'UnapprovedDimension' }
                    elseif (($mode -ceq 'missing' -and $id -ceq $configured) -or
                        ($mode -ceq 'absent' -and $field -ceq $byCheck[$j])) { $reason = 'InsufficientEvidence' }
                    elseif ($mode -ceq 'empty' -and $field -ceq $byCheck[$j]) {
                        $expected = 'ScopedNonfinding'; $reason = 'ConditionNotMet'
                    }
                    elseif ($allPresent -or $variant -cin 'SSL3','DES' -or ($mode -ceq 'configured' -and $id -ceq $configured)) {
                        $expected = 'Finding'; $reason = 'ConditionMet'
                    } else { $expected = 'ScopedNonfinding'; $reason = 'ConditionNotMet' }
                    $ref = if ($expected -cne 'Unknown') { 'obs-ServiceEndpoint-0' }
                    $axes = $proof[$j].Context
                    if ($decision.SubjectId -cne 'ServiceEndpoint-0' -or $decision.Family -cne 'ServiceEndpoint' -or
                        $decision.CheckId -cne $id -or $decision.RuleId -cne $id -or $decision.DefinitionVersion -ne 1 -or
                        $decision.Dimensions['disallowedVariants'] -cne $variant -or $decision.Dimensions.Count -ne (1 + $axes.Count) -or
                        $decision.Outcome -cne $expected -or $decision.Reason -cne $reason -or $decision.EvidenceId -cne $ref) {
                        throw "Wrong endpoint outcome $mode/$id/$variant ($($decision.Outcome)/$($decision.Reason))."
                    }
                    foreach ($key in $axes.Keys) {
                        $value = if ($mode -ceq 'alternate' -and $key -ceq $axis) { "alternate-$axis" } else { $axes[$key] }
                        if ($decision.Dimensions[$key] -cne $value) { throw "Changed $key for $mode/$id/$variant." }
                    }
                }
            }
        }
        Write-Host "PASS CatalogWorkerEndpoints $Loader 11 checks, 96 unapproved variants, changed grant, selectors, facts and expiry"
        Write-Host "PASS CatalogWorkerEndpointPairs $Loader 3 alternate contexts, 11 omissions, 24 substitutions, missing grant, 4 inventory removals and 9 fact controls"
    }

    # A short page and an empty page both have successors. A duplicate crosses pages.
    $disabledPageCheck = $source['playbook.attributes.password.not.required'].Clone()
    $disabledPageCheck.enabled = $false
    $pair = @{
        ProfileId = 'pair'; ScopeId = 'approved'; ReaderViewId = 'reader'; Families = @('User', 'Computer')
        Rules = @($source['account.expiry.flag'], $disabledPageCheck, $source['computer.disabled.flag'])
    }
    $firstUser = @{
        Family = 'User'; SubjectId = 'first'; EvidenceId = 'first-input'
        ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
        Facts = @{enabled = $true; passwordNeverExpires = $true}
    }
    $lastUser = $firstUser.Clone()
    $lastUser.SubjectId = 'last'
    $lastUser.EvidenceId = 'last-input'
    $lastUser.Qualified = $false
    $machine = $firstUser.Clone()
    $machine.Family = 'Computer'
    $machine.SubjectId = 'machine'
    $machine.EvidenceId = 'machine-input'
    $machine.Facts = @{enabled = $false}
    # Duplicate detection belongs to one map. These unused fact names also occur
    # in the enclosing row and in the next row, with different casing.
    $flatReplay = $firstUser.Clone()
    $flatReplay.Dimensions = [ordered]@{}
    $flatReplay.Facts = $firstUser.Facts.Clone()
    $flatReplay.Facts['family'] = 'ignored'
    $flatReplay.Facts['FACTS'] = 'ignored'
    $trace = [Collections.Generic.List[string]]::new()
    $severalPages = {
        param($request)
        $key = $request.Family + '/' + $request.ContinuationToken
        $trace.Add($key + '/' + ($request.RequiredFacts -join ','))
        if ($key -ceq 'User/') { return $request.ContinueWith(@($firstUser), 'a') }
        if ($key -ceq 'User/a') { return $request.ContinueWith(@(), 'b') }
        if ($key -ceq 'User/b') {
            return $request.Complete(@(
                $flatReplay
                $lastUser
                @{Family = 'User'; ScopeId = 'approved'; ReaderViewId = 'reader'; Role = 'Dependency'}
                @{Family = 'User'; ScopeId = 'approved'; ReaderViewId = 'reader'; Role = 'Excluded'}
            ))
        }
        if ($key -ceq 'Computer/') { return $request.Complete(@($machine)) }
        throw 'Unexpected request.'
    }.GetNewClosure()
    $owner = (New-ADAnalyzer -CatalogProfile $pair -PageSource $severalPages).Assessment
    $issuedPair = $owner.Plan()
    if ($trace.Count) { throw 'Pair planning performed a read.' }
    $expectedTrace = 'User//enabled,passwordNeverExpires|User/a/enabled,passwordNeverExpires|User/b/enabled,passwordNeverExpires|Computer//enabled'
    $direct = $owner.Scan($issuedPair)
    if (($trace -join '|') -cne $expectedTrace) { throw 'The direct route changed the cursor or fact projection.' }
    $trace.Clear()
    $sealedPages = $owner.Collect($issuedPair)
    $firstUser.Facts.passwordNeverExpires = $false
    $split = $owner.Evaluate($issuedPair, $sealedPages)
    $firstUser.Facts.passwordNeverExpires = $true
    foreach ($result in $direct, $split) {
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
        if (-not [object]::ReferenceEquals($report.Evaluation, $result) -or
            $result.Evidence.PagesAttempted -ne 4 -or $result.Evidence.Observed -ne 3 -or
            $result.Evidence.Dependencies -ne 1 -or $result.Evidence.Excluded -ne 1 -or
            $result.Evidence.DuplicateObservations -ne 1 -or $result.Evidence.FamilyStatus['User'] -cne 'Terminal' -or
            $result.Evidence.FamilyStatus['Computer'] -cne 'Terminal' -or
            ($result.Decisions.SubjectId -join ',') -cne 'first,last,machine' -or
            ($result.Decisions.Outcome -join ',') -cne 'Finding,Unknown,Observed' -or
            $result.Decisions[0].Dimensions.Count -ne 0 -or $result.Decisions[0].EvidenceId -cne 'first-input' -or
            $result.Decisions[1].Reason -cne 'UnqualifiedEvidence' -or $null -ne $result.Decisions[1].EvidenceId -or
            $result.Status -cne 'Limited' -or $result.PopulationCoverage -cne 'Limited') {
            throw 'The page split changed evidence, decisions, visibility or report identity.'
        }
    }
    if (($trace -join '|') -cne $expectedTrace) { throw 'Split collection, evaluation or reporting made unexpected reads.' }

    # The first page is sufficient for a finding. Never complete the run using just that prefix.
    $single = $pair.Clone()
    $single.Families = @('User')
    $single.Rules = @($source['account.expiry.flag'])
    $laterUser = $firstUser.Clone()
    $laterUser.SubjectId = 'later'
    $laterUser.EvidenceId = 'later-input'
    # The independent roster is an oracle only. A supplied terminal page is
    # never proof that the selected reader saw the complete population.
    $expectedRoster = @('first', 'later')
    $swapUser = $laterUser.Clone()
    $swapUser.SubjectId = 'substitute'
    $swapUser.EvidenceId = 'substitute-input'
    $clearUser = $firstUser.Clone()
    $clearUser.Facts = @{ enabled = $true; passwordNeverExpires = $false }
    & {
        # A second plan prepends acctType. Replaying the first must still use its own columns.
        $wide = $single.Clone()
        $wide.Rules = @($source['account.expiry.flag'], $source['user.personal.password.expiration.flag'])
        $narrow = (New-ADAnalyzer -CatalogProfile $single).Assessment
        $plan = $narrow.Plan()
        $rows = @($firstUser, $clearUser.Clone())
        $rows[1].SubjectId = 'clear'
        $rows[1].EvidenceId = 'clear-input'
        $capture = $narrow.Collect($plan, $rows)
        $other = (New-ADAnalyzer -CatalogProfile $wide).Assessment
        $expanded = $other.Plan()
        $mixed = $other.Scan($expanded, $rows)
        $replay = $narrow.Evaluate($plan, $capture)
        if (($plan.RequiredFacts('User') -join '|') -cne 'enabled|passwordNeverExpires' -or
            ($expanded.RequiredFacts('User') -join '|') -cne 'acctType|enabled|passwordNeverExpires' -or
            ($mixed.Decisions.Outcome -join '|') -cne 'Finding|Unknown|ScopedNonfinding|Unknown' -or
            ($replay.Decisions.Outcome -join '|') -cne 'Finding|ScopedNonfinding' -or
            ($replay.Decisions.EvidenceId -join '|') -cne 'first-input|clear-input') {
            throw 'A field position escaped its own configured projection.'
        }
    }
    & {
        # Compare two independent managed plans with one authorized union over the same synthetic rows.
        # A page belongs to its own collection. Nothing is reused across plans or attempts.
        $requests = [Collections.Generic.HashSet[guid]]::new()
        $collections = [Collections.Generic.HashSet[guid]]::new()
        $checks = 'account.expiry.flag','user.personal.password.expiration.flag'
        $binding = @{ User = @{ SourceId = 'source'; AuthorityId = 'issuer' } }
        $roster = @{ User = [string[]]@('first','later') }
        $attempts = [Collections.Generic.List[string]]::new()
        function Stop-UnplannedRead { $attempts.Add($MyInvocation.InvocationName); throw 'Unplanned acquisition.' }
        foreach ($name in 'Get-ADUser','Read-ADAnalyzerUserPage','Get-ADUserResultantPasswordPolicy') {
            Set-Alias -Scope Local -Name $name -Value Stop-UnplannedRead -Force
            if ((Get-Command -Name $name -CommandType Alias).Definition -cne 'Stop-UnplannedRead') {
                throw "Could not guard $name."
            }
        }
        try { Get-ADUser } catch { }
        try { Read-ADAnalyzerUserPage } catch { }
        try { Get-ADUserResultantPasswordPolicy } catch { }
        if (($attempts -join '|') -cne 'Get-ADUser|Read-ADAnalyzerUserPage|Get-ADUserResultantPasswordPolicy') {
            throw 'A caught acquisition escaped the shared-read guard.'
        }
        $attempts.Clear()
        foreach ($mode in 'expiry','personal','combined','source','cohort','reader','denied','repeat','cap') {
            $selected = @(switch ($mode) {
                'expiry'   { $checks[0] }
                'personal' { $checks[1] }
                default    { $checks }
            })
            $definition = $single.Clone()
            $definition.Rules = @(foreach ($check in $selected) { $source[$check] }) + @($disabledPageCheck)
            $definition.MaximumPageAttempts = if ($mode -ceq 'cap') { 1 } else { 2 }
            $fields = 'enabled|passwordNeverExpires'
            $left = $firstUser.Clone()
            $right = $laterUser.Clone()
            $left.Facts = @{ enabled = $true; passwordNeverExpires = $true }
            $right.Facts = @{ enabled = $true; passwordNeverExpires = $false }
            if ($mode -cne 'expiry') {
                $fields = 'acctType|' + $fields
                $left.Facts.acctType = $right.Facts.acctType = 'personal'
            }
            $tail = @{ Reply = 'CompleteFrom'; Source = 'source'; MeasureFacts = $fields; Rows = [hashtable[]]@($right) }
            switch ($mode) {
                'source' { $tail.Source = 'other' }
                'cohort' { $tail.Cohort = 'other' }
                'reader' { $right.ReaderViewId = 'other' }
                'denied' { $tail = @{ Reply = 'Denied' } }
                'repeat' { $tail.Reply = 'ContinueFrom'; $tail.Next = 'next' }
            }
            $pages = @{
                'User/' = @{ Reply = 'ContinueFrom'; Next = 'next'; Source = 'source'
                    MeasureFacts = $fields; Rows = [hashtable[]]@($left) }
                'User/next' = $tail
            }
            $work = New-CatalogWorkerCase $definition $binding $roster $pages
            if ($mode -ceq 'expiry') { $otherPlan = $work.Plan }
            if ($mode -ceq 'combined') {
                Assert-CatalogRefusal {
                    $unexpected = $work.Owner.Start($otherPlan)
                    $unexpected.Dispose()
                } 'another worker plan for shared acquisition'
            }
            if ($work.Order.Count -or ($work.Plan.RequiredFacts('User') -join '|') -cne $fields -or
                ($work.Plan.ActiveChecks -join '|') -cne ($selected -join '|') -or
                ($work.Plan.DisabledChecks -join '|') -cne 'playbook.attributes.password.not.required') {
                throw "Wrong shared acquisition plan or early read in $mode."
            }
            $expectedPages = @('User/')
            if ($mode -cne 'cap') { $expectedPages += 'User/next' }
            $work.Timing = [Diagnostics.Stopwatch]::StartNew()
            $report = Invoke-CatalogWorkerCase $work $expectedPages
            $work.Timing.Stop()
            $result = $report.Evaluation
            $evidence = $result.Evidence
            $population = $evidence.Population['User']
            $end = switch ($mode) {
                'reader' { 'InvalidPage' }
                'denied' { 'Denied' }
                'repeat' { 'RepeatedContinuation' }
                'cap'    { 'PageAttemptLimitExceeded' }
                default  { 'Terminal' }
            }
            $unbound = $mode -cin 'source','cohort'
            # A foreign source or cohort cannot prove population closure. These two checks use
            # only qualified row facts, with no cross-record joins or authority fallback.
            $reason = if ($unbound) { 'PopulationCoverageUnverified' } elseif ($end -ceq 'Terminal') { 'Complete' } else { $end }
            $status = if ($end -ceq 'Terminal') { 'Complete' } else { 'Limited' }
            $coverage = if ($reason -ceq 'Complete') { 'Complete' } else { 'Limited' }
            $admitted = if ($end -ceq 'Terminal') { 2 } else { 1 }
            $supplied = if ($mode -cin 'denied','cap') { 1 } else { 2 }
            $facts = if ($mode -ceq 'expiry') { 4 } else { 3 * $supplied }
            $bytes = if ($mode -ceq 'expiry') { 79 } elseif ($supplied -eq 1) { 57 } else { 115 }
            if (-not $collections.Add($evidence.CollectionId) -or $work.Pages.SuppliedRows -ne $supplied -or
                $work.Pages.SuppliedFacts -ne $facts -or $work.Pages.FactTextBytes -ne $bytes -or
                $evidence.Observed -ne $admitted -or $population.AdmittedRows -ne $admitted -or
                $population.Observed -ne $admitted -or $population.Reason -cne $reason -or
                $evidence.FamilyStatus['User'] -cne $end -or $evidence.DuplicateObservations -or
                $result.Status -cne $status -or $result.PopulationCoverage -cne $coverage -or
                ($unbound -and ($null -ne $population.Expected -or $null -ne $population.Matched)) -or
                (-not $unbound -and ($population.Expected -ne 2 -or $population.Matched -ne $admitted)) -or
                $evidence.EstimatedBytes -gt $evidence.RetainedByteLimit -or $result.Decisions.Count -ne $admitted * $selected.Count) {
                throw "Shared read cost or population changed in $mode."
            }
            foreach ($page in $work.Pages.Calls) {
                if (($page.RequiredFacts -join '|') -cne $fields -or -not $requests.Add($page.RequestId)) {
                    throw "Unexpected projection or repeated request in $mode."
                }
            }
            $index = 0
            foreach ($row in $left,$right) {
                if ($index -eq $result.Decisions.Count) {
                    if ($null -ne $report.InspectObject('User','later')) { throw 'An unadmitted row acquired a result.' }
                    break
                }
                $finding = $index -eq 0
                $outcome = if ($finding) { 'Finding' } else { 'ScopedNonfinding' }
                $why = if ($finding) { 'ConditionMet' } else { 'ConditionNotMet' }
                Assert-IssuedDetail $report User $row.SubjectId $selected.Count
                foreach ($check in $selected) {
                    $decision = $result.Decisions[$index++]
                    if ($decision.CheckId -cne $check -or $decision.RuleId -cne $check -or
                        $decision.SubjectId -cne $row.SubjectId -or $decision.EvidenceId -cne $row.EvidenceId -or
                        $decision.Outcome -cne $outcome -or $decision.Reason -cne $why) {
                        throw "Shared read changed an issued position in $mode."
                    }
                }
            }
            if ($attempts.Count -or $work.Pages.Calls.Count -ne $expectedPages.Count -or $work.Proofs.Calls.Count -ne 1) {
                throw "Report triggered extra acquisition in $mode."
            }
            $format = 'Managed read {0} {1} proof=1 pages={2} supplied={3} facts={4} factTextBytes={5} ' +
                'admitted={6} peakEstimateBytes={7} throughReportMs={8:F2} throughChecksAndDisposeMs={9:F2}'
            Write-Host ($format -f
                $Loader,$mode,$work.Pages.Calls.Count,$work.Pages.SuppliedRows,$work.Pages.SuppliedFacts,
                $work.Pages.FactTextBytes,$population.AdmittedRows,$evidence.EstimatedCollectionPeakBytes,
                $work.ReportMs,$work.Timing.Elapsed.TotalMilliseconds)
        }
        Write-Host "PASS shared projection and independent late-page controls via $Loader"
    }
    & {
        # A severity label is independent of the issued outcome. Include a case-only distinction.
        $profile = $single.Clone()
        $labels = 'Review','review','Unknown'
        $profile.Rules = @(foreach ($i in 0..2) {
            $rule = $single.Rules[0].Clone()
            $rule.configuredCheckId = "expiry-$i"
            $rule.severity = $labels[$i]
            $rule
        })
        $inputs = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'source'
            Rows = [hashtable[]]@($clearUser, $laterUser, $lastUser) } }
        $binding = @{User = @{SourceId = 'source'; AuthorityId = 'issuer'}}
        $work = New-CatalogWorkerCase $profile $binding @{User = @('first','later','last')} $inputs
        $managed = Invoke-CatalogWorkerCase $work @('User/')
        foreach ($subject in 'first','later','last') { Assert-IssuedDetail $managed User $subject 3 }
        if (($managed.Evaluation.Decisions.Outcome -join ',') -cne (
            'ScopedNonfinding,ScopedNonfinding,ScopedNonfinding,Finding,Finding,Finding,Unknown,Unknown,Unknown'
        ) -or $null -ne $managed.Evaluation.Decisions[6].EvidenceId) { throw 'Wrong issued detail inputs.' }
        $counts = $managed.CountFindingsBySeverity()
        if ($counts.Count -ne 3 -or $counts['Review'] -ne 1 -or
            $counts['review'] -ne 1 -or $counts['Unknown'] -ne 1 -or $counts.ContainsKey('REVIEW') -or
            -not [Collections.IDictionary].GetProperty('IsReadOnly').GetValue($counts)) {
            throw 'Changed case-sensitive finding severity counts or counted Unknown decisions.'
        }
        foreach ($map in @($counts, $counts.PSBase.Keys, $counts.PSBase.Values)) {
            $sync = [Collections.ICollection].GetProperty('SyncRoot').GetValue($map)
            if ($sync -is [Collections.IDictionary] -and -not $sync.PSBase.IsReadOnly) { throw 'Mutable severity totals.' }
        }
        Assert-CatalogRefusal { $managed.InspectObject('', 'first') } 'empty detail family'
        Assert-CatalogRefusal { $managed.InspectObject('User', ' first') } 'malformed subject'
        if ($null -ne $managed.InspectObject('user','first') -or $null -ne $managed.InspectObject('User','First') -or
            $null -ne $managed.InspectObject('Computer','first') -or $work.Order.Count -ne 2) {
            throw 'Object lookup changed scope, folded an identity or made an additional request.'
        }
    }
    $exercise = @{ Mode = 'both'; Attempts = 0 }
    $population = {
        param($request)
        $exercise.Attempts++
        if ($request.Family -cne 'User' -or $request.ScopeId -cne 'approved' -or
            $request.ReaderViewId -cne 'reader' -or ($request.RequiredFacts -join ',') -cne 'enabled,passwordNeverExpires') {
            throw 'Changed population scope, view or field selection.'
        }
        if ($null -eq $request.ContinuationToken) { return $request.ContinueWith(@($clearUser), 'continue') }
        if ($request.ContinuationToken -cne 'continue') { throw 'Unexpected continuation.' }
        switch ($exercise.Mode) {
            'both' { return $request.Complete(@($laterUser)) }
            'omit' { return $request.Complete(@()) }
            'substitute' { return $request.Complete(@($swapUser)) }
            'deny' { return $request.Denied() }
            default { throw 'Unexpected case.' }
        }
    }.GetNewClosure()
    $rosterOwner = (New-ADAnalyzer -CatalogProfile $single -PageSource $population).Assessment
    $fixedPlan = $rosterOwner.Plan()
    if ($exercise.Attempts) { throw 'Population planning acquired evidence.' }
    foreach ($mode in 'both', 'omit', 'substitute', 'deny', 'both') {
        $exercise.Mode = $mode
        $exercise.Attempts = 0
        $issued = $rosterOwner.Scan($fixedPlan)
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($issued)
        $observed = $report.Evaluation.Decisions
        $expectedSubjects = switch ($mode) {
            'both' { $expectedRoster -join ',' }
            'substitute' { 'first,substitute' }
            default { 'first' }
        }
        $expectedStatus = if ($mode -ceq 'deny') { 'Denied' } else { 'Terminal' }
        if ($exercise.Attempts -ne 2 -or $issued.Evidence.PagesAttempted -ne 2 -or
            $issued.Evidence.FamilyStatus['User'] -cne $expectedStatus -or $issued.PopulationCoverage -cne 'Limited' -or
            ($observed.SubjectId -join ',') -cne $expectedSubjects -or
            $observed[0].Outcome -cne 'ScopedNonfinding' -or $observed[0].EvidenceId -cne 'first-input' -or
            ($observed.Count -eq 2 -and ($observed[1].Outcome -cne 'Finding' -or
                $observed[1].EvidenceId -cne ($observed[1].SubjectId + '-input')))) {
            throw "Unqualified population closure or invented catalog data in $mode."
        }
    }
    Write-Host "PASS catalog observed identities, omission and substitution via $Loader"


    # Keep the independent expectation fixed. Only the returned pages change.
    $proofTrace = [Collections.Generic.List[string]]::new()
    $proofCase = @{ Mode = 'complete'; Previous = $null; Collection = $null }
    $issuer = {
        param($request)
        $proofTrace.Add('issue')
        $proofCase.Collection = $request.CollectionId
        if ($proofCase.Mode -ceq 'replay') { return $proofCase.Previous }
        $ids = [string[]]@('first', 'later')
        $now = [datetimeoffset]::UtcNow
        if ($proofCase.Mode -ceq 'unavailable') { return $null }
        $referenceData = @{
            CollectionId = $request.CollectionId
            ProfileId = 'pair'
            Family = 'User'
            ScopeId = 'approved'
            ReaderViewId = 'reader'
            AuthorityId = 'issuer'
            SourceId = 'source'
            CohortId = 'cohort'
            ValidFrom = $now.AddMinutes(-2)
            ValidUntil = $now.AddMinutes(5)
            SubjectIds = $ids
        }
        switch ($proofCase.Mode) {
            'wrongReader' { $referenceData.ReaderViewId = 'other' }
            'bothWrong' { $referenceData.SourceId = 'other' }
            'wrongIssuer' { $referenceData.AuthorityId = 'reader' }
            'expired' { $referenceData.ValidUntil = $now.AddMinutes(-1) }
        }
        $reference = $request.Seal($referenceData)
        $ids[1] = 'substitute'
        $proofCase.Previous = $reference
        return $reference
    }.GetNewClosure()
    $proofPages = {
        param($request)
        $proofTrace.Add($request.Family + '/' + $request.ContinuationToken)
        if ($request.CollectionId -ne $proofCase.Collection -or $request.ScopeId -cne 'approved' -or
            $request.ReaderViewId -cne 'reader' -or ($request.RequiredFacts -join ',') -cne 'enabled,passwordNeverExpires') {
            throw 'Changed request while reconciling the population.'
        }
        $pageSourceId = if ($proofCase.Mode -ceq 'bothWrong') { 'other' } else { 'source' }
        if ($null -eq $request.ContinuationToken) {
            $rows = @($clearUser)
            if ($proofCase.Mode -ceq 'deny') { $rows += $laterUser }
            return $request.ContinueFrom($rows, 'next', $pageSourceId, 'cohort')
        }
        if ($request.ContinuationToken -cne 'next') { throw 'Unexpected population continuation.' }
        switch ($proofCase.Mode) {
            'omit' { return $request.CompleteFrom(@(), 'source', 'cohort') }
            'substitute' { return $request.CompleteFrom(@($swapUser), 'source', 'cohort') }
            'deny' { return $request.Denied() }
            'source' { return $request.CompleteFrom(@($laterUser), 'other', 'cohort') }
            'cohort' { return $request.CompleteFrom(@($laterUser), 'source', 'other') }
            'unbound' { return $request.Complete(@($laterUser)) }
            default { return $request.CompleteFrom(@($laterUser), $pageSourceId, 'cohort') }
        }
    }.GetNewClosure()
    $proofInputs = @{
        CatalogProfile = $single
        PageSource = $proofPages
        PopulationSource = $issuer
        PopulationBindings = @{User = @{SourceId = 'source'; AuthorityId = 'issuer'}}
    }
    $proofOwner = (New-ADAnalyzer @proofInputs).Assessment
    $proofInputs.PopulationBindings.User.SourceId = 'other'
    $proofPlan = $proofOwner.Plan()
    $bare = $proofOwner.Scan($proofPlan, @($clearUser, $laterUser))
    if ($proofTrace.Count -ne 0 -or $bare.PopulationCoverage -cne 'Limited') {
        throw 'Plan or bare observations acquired or certified a population.'
    }
    $collections = [Collections.Generic.HashSet[guid]]::new()
    foreach ($mode in 'complete', 'replay', 'omit', 'substitute', 'deny', 'source', 'cohort',
        'unbound', 'expired', 'wrongReader', 'wrongIssuer', 'bothWrong', 'unavailable', 'split') {
        $proofCase.Mode = $mode
        $proofTrace.Clear()
        if ($mode -ceq 'split') {
            $capture = $proofOwner.Collect($proofPlan)
            $evaluated = $proofOwner.Evaluate($proofPlan, $capture)
            $proofReport = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($evaluated)
        }
        else {
            $proofReport = $proofOwner.ScanReport()
        }
        $evaluation = $proofReport.Evaluation
        $evidence = $evaluation.Evidence
        $counts = $evidence.Population['User']
        $subjects = switch ($mode) {
            'omit' { 'first' }
            'substitute' { 'first,substitute' }
            default { 'first,later' }
        }
        $reason = switch ($mode) {
            'complete' { 'Complete' }
            'split' { 'Complete' }
            'omit' { 'PopulationRosterMismatch' }
            'substitute' { 'PopulationRosterMismatch' }
            'deny' { 'Denied' }
            default { 'PopulationCoverageUnverified' }
        }
        $coverage = if ($reason -ceq 'Complete') { 'Complete' } else { 'Limited' }
        $expectedEnd = if ($mode -ceq 'deny') { 'Denied' } else { 'Terminal' }
        Assert-IssuedDetail $proofReport User first 1
        if ($mode -cin 'omit','substitute' -and $null -ne $proofReport.InspectObject('User','later')) {
            throw 'An absent subject acquired an answer.'
        }
        if (($proofTrace -join '|') -cne 'issue|User/|User/next' -or $evidence.PagesAttempted -ne 2 -or
            $evidence.CollectionId -ne $proofCase.Collection -or -not $collections.Add($evidence.CollectionId) -or
            $evidence.FamilyStatus['User'] -cne $expectedEnd -or $evaluation.PopulationCoverage -cne $coverage -or
            $counts.Reason -cne $reason -or $counts.Observed -ne $subjects.Split(',').Length -or
            ($evaluation.Decisions.SubjectId -join ',') -cne $subjects -or
            $evaluation.Decisions[0].Outcome -cne 'ScopedNonfinding' -or $evaluation.Decisions[0].EvidenceId -cne 'first-input' -or
            $proofReport.FindingsByObject.Count -ne ($evaluation.Decisions.Count - 1)) {
            throw "Population accounting or scoped findings changed in $mode."
        }
        if ($reason -ceq 'PopulationCoverageUnverified') {
            if ($null -ne $counts.Expected -or $null -ne $counts.Matched) { throw "Untrusted denominator in $mode." }
        }
        else {
            $matched = if ($reason -ceq 'PopulationRosterMismatch') { 1 } else { 2 }
            if ($counts.Expected -ne 2 -or $counts.Matched -ne $matched) { throw "Wrong identity reconciliation in $mode." }
        }
    }
    Write-Host "PASS catalog independent population closure via $Loader"

    # Replaying a page, omitting a family and losing a field have different meanings.
    $mix = @{Mode = 'complete'}
    $mixedTrace = [Collections.Generic.List[string]]::new()
    $mixedBinding = @{
        User = @{SourceId = 'source'; AuthorityId = 'issuer'}
        Computer = @{SourceId = 'source'; AuthorityId = 'issuer'}
    }
    $mixedOwner = (New-ADAnalyzer -CatalogProfile $pair -PopulationBindings $mixedBinding -PopulationSource {
        param($request)
        $mixedTrace.Add('authority/' + $request.Family)
        $cohort = 'cohort'
        if ($mix.Mode -ceq 'drift' -and $request.Family -ceq 'Computer') { $cohort = 'changed' }
        $ids = [string[]]@('first')
        if ($mix.Mode -ceq 'empty') { $ids = [string[]]@() }
        $now = [datetimeoffset]::UtcNow
        return $request.Seal(@{
            CollectionId = $request.CollectionId
            ProfileId = 'pair'
            Family = $request.Family
            ScopeId = 'approved'
            ReaderViewId = 'reader'
            AuthorityId = 'issuer'
            SourceId = 'source'
            CohortId = $cohort
            ValidFrom = $now.AddMinutes(-1)
            ValidUntil = $now.AddMinutes(5)
            SubjectIds = $ids
        })
    } -PageSource {
        param($request)
        $mixedTrace.Add('page/' + $request.Family)
        if ($mix.Mode -ceq 'empty') { return $request.CompleteFrom(@(), 'source', 'cohort') }
        if ($request.Family -ceq 'User') { return $request.CompleteFrom(@($clearUser), 'source', 'cohort') }
        $record = $machine.Clone()
        $record.SubjectId = 'first'
        switch ($mix.Mode) {
            'drift' { return $request.CompleteFrom(@($record), 'source', 'changed') }
            'omit' { return $request.CompleteFrom(@(), 'source', 'cohort') }
            'unknown' { $record.Facts = @{} }
            'unqualified' { $record.Qualified = $false }
            'duplicate' { return $request.CompleteFrom(@($record, $record), 'source', 'cohort') }
            'conflict' {
                $second = $record.Clone()
                $second.EvidenceId = 'disputed'
                return $request.CompleteFrom(@($record, $second), 'source', 'cohort')
            }
        }
        return $request.CompleteFrom(@($record), 'source', 'cohort')
    }).Assessment
    $mixedPlan = $mixedOwner.Plan()
    if ($mixedTrace.Count) { throw 'Mixed Plan read the population.' }
    foreach ($testMode in 'complete', 'drift', 'empty', 'unknown', 'unqualified', 'omit', 'duplicate', 'conflict') {
        $mix.Mode = $testMode
        $mixedTrace.Clear()
        $result = $mixedOwner.Scan($mixedPlan)
        $required = if ($testMode -in 'drift', 'unqualified', 'omit', 'conflict') { 'Limited' } else { 'Complete' }
        $rowCount = if ($testMode -ceq 'empty') { 0 } elseif ($testMode -ceq 'omit') { 1 } else { 2 }
        $counts = $result.Evidence.Population['Computer']
        if (($mixedTrace -join '|') -cne 'authority/User|authority/Computer|page/User|page/Computer' -or
            $result.PopulationCoverage -cne $required -or $result.Decisions.Count -ne $rowCount -or
            ($testMode -ceq 'unknown' -and $result.Decisions[1].Outcome -cne 'Unknown') -or
            ($testMode -ceq 'empty' -and ($counts.Expected -ne 0 -or $counts.Observed -ne 0)) -or
            ($testMode -ceq 'duplicate' -and ($counts.Matched -ne 1 -or $result.Evidence.DuplicateObservations -ne 1)) -or
            ($testMode -ceq 'omit' -and $counts.Reason -cne 'PopulationRosterMismatch') -or
            ($testMode -ceq 'drift' -and $null -ne $counts.Expected)) {
            throw "Mixed population proof failed in $testMode."
        }
    }
    Write-Host "PASS catalog population cohorts and qualified identities via $Loader"

    # One independently qualified scope. Dropping a group with no findings must
    # change coverage even when all the grouped findings stay exactly the same.
    & {
        param($firstUser, $machine)
        $definition = @{
            ProfileId = 'mixed-population'
            ScopeId = 'approved'
            ReaderViewId = 'reader'
            Families = @('User', 'Computer', 'Group')
            Rules = @($source['account.expiry.flag'], $source['computer.disabled.flag'], $source['group.empty'])
        }
        $bindings = @{
            User = @{SourceId = 'source'; AuthorityId = 'issuer'}
            Computer = @{SourceId = 'source'; AuthorityId = 'issuer'}
            Group = @{SourceId = 'source'; AuthorityId = 'issuer'}
        }
        $calls = [Collections.Generic.List[string]]::new()
        $run = @{Mode = 'complete'; Collection = $null}
        $issue = {
            param($request)
            $calls.Add('seal/' + $request.Family)
            if ($null -eq $run.Collection) { $run.Collection = $request.CollectionId }
            if ($request.CollectionId -ne $run.Collection) { throw 'Reference collection changed.' }
            $ids = switch ($request.Family) {
                'User'     { 'first' }
                'Computer' { 'machine' }
                'Group'    { 'first'; 'quiet' }
                default    { throw 'Unapproved family.' }
            }
            $snapshot = [string[]]@($ids)
            $now = [datetimeoffset]::UtcNow
            $reference = $request.Seal(@{
                CollectionId = $run.Collection
                ProfileId = 'mixed-population'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                Family = $request.Family
                SourceId = 'source'
                AuthorityId = 'issuer'
                CohortId = 'snapshot'
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddMinutes(5)
                SubjectIds = $snapshot
            })
            if ($request.Family -ceq 'Group') { $snapshot[1] = 'replacement' }
            return $reference
        }.GetNewClosure()
        $read = {
            param($request)
            $calls.Add('read/' + $request.Family + '/' + $request.ContinuationToken)
            if ($request.CollectionId -ne $run.Collection -or $request.ScopeId -cne 'approved' -or
                $request.ReaderViewId -cne 'reader') { throw 'Changed population identity or scope.' }
            switch ($request.Family) {
                'User'     { return $request.CompleteFrom(@($firstUser), 'source', 'snapshot') }
                'Computer' { return $request.CompleteFrom(@($machine), 'source', 'snapshot') }
                'Group'    { break }
                default    { throw 'Unexpected family read.' }
            }
            $team = @{
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                Family = 'Group'
                SubjectId = 'first'
                EvidenceId = 'team-input'
                Qualified = $true
                Facts = @{'orgUnit.L0' = 'Teams'; 'members.count' = 0L}
            }
            $quiet = $team.Clone()
            $quiet.SubjectId = 'quiet'
            $quiet.EvidenceId = 'quiet-input'
            $quiet.Facts = @{'orgUnit.L0' = 'Teams'; 'members.count' = 2}
            if ($null -eq $request.ContinuationToken) {
                $edge = @{Family = 'Group'; ScopeId = 'approved'; ReaderViewId = 'reader'; Role = 'Dependency'; SubjectId = 'indirect'}
                $excluded = $edge.Clone()
                $excluded.Role = 'Excluded'
                $excluded.SubjectId = 'excluded'
                $first = if ($run.Mode -ceq 'reverse') { $quiet } else { $team }
                $page = $request.ContinueFrom(@($first, $edge, $excluded), 'tail', 'source', 'snapshot')
                $first.SubjectId = 'mutated'
                $first.Facts['members.count'] = 7
                return $page
            }
            if ($request.ContinuationToken -cne 'tail') { throw 'Unexpected continuation.' }
            $extra = $quiet.Clone()
            $extra.SubjectId = 'replacement'
            $extra.EvidenceId = 'replacement-input'
            switch ($run.Mode) {
                'omitted'    { return $request.CompleteFrom(@(), 'source', 'snapshot') }
                'denied'     { return $request.Denied() }
                'substitute' { return $request.CompleteFrom(@($extra), 'source', 'snapshot') }
                'unexpected' { return $request.CompleteFrom(@($quiet, $extra), 'source', 'snapshot') }
                'reverse'    { return $request.CompleteFrom(@($team), 'source', 'snapshot') }
                'replay'     { return $request.CompleteFrom(@($team, $quiet), 'source', 'snapshot') }
                'position'   {
                    $team.Dimensions = @{position = 'second'}
                    return $request.CompleteFrom(@($team), 'source', 'snapshot')
                }
                'dependency' {
                    $quiet.Role = 'Dependency'
                    return $request.CompleteFrom(@($quiet), 'source', 'snapshot')
                }
                'excluded' {
                    $quiet.Role = 'Excluded'
                    return $request.CompleteFrom(@($quiet, $quiet), 'source', 'snapshot')
                }
                'unknown' { $quiet.Facts.Remove('members.count') }
            }
            return $request.CompleteFrom(@($quiet), 'source', 'snapshot')
        }.GetNewClosure()
        $options = @{
            CatalogProfile = $definition
            PageSource = $read
            PopulationBindings = $bindings
            PopulationSource = $issue
        }
        $owner = (New-ADAnalyzer @options).Assessment
        $plan = $owner.Plan()
        if ($calls.Count) { throw 'Mixed population planning acquired evidence.' }
        $definition.Families[2] = 'Computer'
        $bindings.Group.AuthorityId = 'changed'
        $expectedCalls = 'seal/User|seal/Computer|seal/Group|read/User/|read/Computer/|read/Group/|read/Group/tail'
        $collections = [Collections.Generic.HashSet[guid]]::new()
        foreach ($mode in 'complete', 'omitted', 'substitute', 'unexpected', 'position', 'dependency',
            'excluded', 'replay', 'unknown', 'denied', 'reverse') {
            foreach ($route in 'Scan', 'Collect') {
                $run.Mode = $mode
                $run.Collection = $null
                $calls.Clear()
                if ($route -ceq 'Scan') {
                    $result = $owner.Scan($plan)
                }
                else {
                    $evidence = $owner.Collect($plan)
                    $run.Mode = 'changed-after-collection'
                    $result = $owner.Evaluate($plan, $evidence)
                }
                $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
                $evidence = $report.Evaluation.Evidence
                $counts = $evidence.Population['Group']
                $end = if ($mode -ceq 'denied') { 'Denied' } else { 'Terminal' }
                $reason = switch ($mode) {
                    'denied' { 'Denied' }
                    { $_ -cin 'complete', 'reverse', 'replay', 'unknown' } { 'Complete' }
                    default { 'PopulationRosterMismatch' }
                }
                $verdict = if ($reason -ceq 'Complete') { 'Complete' } else { 'Limited' }
                $expectedGroups = switch ($mode) {
                    'reverse'    { 'quiet,first' }
                    'substitute' { 'first,replacement' }
                    'unexpected' { 'first,quiet,replacement' }
                    { $_ -cin 'complete', 'replay', 'unknown' } { 'first,quiet' }
                    default { 'first' }
                }
                $matched = if ($expectedGroups.Contains('quiet')) { 2 } else { 1 }
                $observed = $expectedGroups.Split(',').Length
                $dependencies = if ($mode -ceq 'dependency') { 2 } else { 1 }
                $excluded = if ($mode -ceq 'excluded') { 3 } else { 1 }
                $duplicates = if ($mode -ceq 'replay') { 1 } else { 0 }
                if (($calls -join '|') -cne $expectedCalls -or $evidence.PagesAttempted -ne 4 -or
                    $evidence.CollectionId -ne $run.Collection -or -not $collections.Add($evidence.CollectionId) -or
                    $evidence.Dependencies -ne $dependencies -or $evidence.Excluded -ne $excluded -or
                    $evidence.DuplicateObservations -ne $duplicates -or $evidence.FamilyStatus['Group'] -cne $end -or
                    $evidence.Population['User'].Reason -cne 'Complete' -or $evidence.Population['Computer'].Reason -cne 'Complete' -or
                    $counts.Expected -ne 2 -or $counts.Observed -ne $observed -or $counts.Matched -ne $matched -or
                    $counts.Reason -cne $reason -or $result.PopulationCoverage -cne $verdict) {
                    throw "Mixed population mismatch for $mode via $route."
                }
                $decisions = $result.Decisions
                $findings = $report.FindingsByObject
                if ($decisions.Count -ne (2 + $observed) -or ($decisions.SubjectId -join ',') -cne ('first,machine,' + $expectedGroups) -or
                    $decisions[0].Outcome -cne 'Finding' -or $decisions[1].Outcome -cne 'Observed' -or
                    $findings.Count -ne 2 -or ($findings.Family -join ',') -cne 'User,Group' -or
                    ($findings.SubjectId -join ',') -cne 'first,first' -or $report.Totals['Finding'] -ne 2 -or
                    $findings[0].Findings[0].EvidenceId -cne 'first-input' -or $findings[1].Findings[0].EvidenceId -cne 'team-input') {
                    throw "Mixed population lost scoped findings or added a row in $mode via $route."
                }
                for ($i = 2; $i -lt $decisions.Count; $i++) {
                    $decision = $decisions[$i]
                    if ($decision.Family -cne 'Group' -or $decision.CheckId -cne 'group.empty') {
                        throw 'Direct group evaluation was replaced.'
                    }
                    if ($decision.SubjectId -ceq 'first') { continue }
                    if ($mode -ceq 'unknown') {
                        if ($decision.Outcome -cne 'Unknown' -or $null -ne $decision.EvidenceId) {
                            throw 'Unobserved membership evidence became decisive.'
                        }
                    }
                    elseif ($decision.Outcome -cne 'ScopedNonfinding' -or $decision.EvidenceId -cne ($decision.SubjectId + '-input')) {
                        throw 'The no-finding group lost its independent evidence.'
                    }
                }
            }
        }
    } $firstUser $machine
    Write-Host "PASS catalog mixed roster and direct group coverage via $Loader"


    # A disputed key may have been seen. Only an admitted, qualified
    # encounter contributes to the set difference, even across a replay.
    & {
        $faulty = $laterUser.Clone()
        $faulty.EvidenceId = 'conflicting-input'
        $uncertain = $laterUser.Clone()
        $uncertain.Qualified = $false
        $otherUnqualified = $faulty.Clone()
        $otherUnqualified.Qualified = $false
        $noField = $laterUser.Clone()
        $noField.Facts = @{ passwordNeverExpires = $true }
        $position = $laterUser.Clone()
        $position.Dimensions = @{ position = 'another' }
        $run = @{ Pages = 0; Proofs = 0; Collection = $null }
        $issuer = {
            param($request)
            $run.Proofs++
            $run.Collection = $request.CollectionId
            if ($run.Mode -ceq 'no-proof') { return $null }
            $now = [datetimeoffset]::UtcNow
            return $request.Seal(@{
                CollectionId = $request.CollectionId
                Family = 'User'
                ProfileId = 'pair'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                AuthorityId = 'issuer'
                SourceId = 'source'
                CohortId = 'original'
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddMinutes(5)
                SubjectIds = [string[]]@('later', 'first')
            })
        }.GetNewClosure()
        $pages = {
            param($request)
            $run.Pages++
            if ($request.CollectionId -ne $run.Collection -or $request.Family -cne 'User' -or
                $request.ReaderViewId -cne 'reader' -or $request.ScopeId -cne 'approved' -or
                ($request.RequiredFacts -join ',') -cne 'enabled,passwordNeverExpires') {
                throw 'Changed identity or projection.'
            }
            if ($null -eq $request.ContinuationToken) {
                return $request.ContinueFrom($run.First, 'more', 'source', 'original')
            }
            if ($request.ContinuationToken -cne 'more') { throw 'Unexpected identity continuation.' }
            switch ($run.Mode) {
                'denied' { return $request.Denied() }
                'repeated-token' { return $request.ContinueFrom($run.Last, 'more', 'other', 'later') }
                'over-budget' { return $request.CompleteFrom($run.Last, 'other', 'later') }
                'drift' { return $request.CompleteFrom($run.Last, 'source', 'later') }
                default { return $request.CompleteFrom($run.Last, 'source', 'original') }
            }
        }.GetNewClosure()
        $defaults = @{
            First = @($firstUser, $laterUser)
            Last = @()
            End = 'Terminal'
            Reason = 'Complete'
            AdmittedRows = 2
            RepeatedRows = 0
            IdentityConflicts = 0
            UnqualifiedPositions = 0
            Observed = 2
            Expected = 2
            Matched = 2
            Missing = 0
            Unexpected = 0
            Second = 'later'
            Outcome = 'Finding'
        }
        $dispute = 'PopulationIdentityUnverified'
        $unproved = 'PopulationCoverageUnverified'
        $cases = @(
            @{ Mode = 'denied'; End = 'Denied'; Reason = 'Denied' }
            @{ Mode = 'repeated-token'; Last = @($faulty); End = 'RepeatedContinuation'; Reason = 'RepeatedContinuation' }
            @{ Mode = 'over-budget'; Last = @($faulty); End = 'AllocationBudgetExhausted'; Reason = 'AllocationBudgetExhausted' }
            @{ Mode = 'replay'; Last = @($laterUser); AdmittedRows = 3; RepeatedRows = 1 }
            @{ Mode = 'late-conflict'; Last = @($faulty); AdmittedRows = 3; RepeatedRows = 1
                IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown' }
            @{ Mode = 'page-conflict'; First = @($firstUser); Last = @($faulty, $laterUser)
                AdmittedRows = 3; RepeatedRows = 1; IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown' }
            @{ Mode = 'position-conflict'; Last = @($position, $faulty); AdmittedRows = 4; RepeatedRows = 1
                IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown' }
            @{ Mode = 'unqualified-first'; First = @($firstUser, $uncertain); Last = @($laterUser)
                AdmittedRows = 3; RepeatedRows = 1; IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown' }
            @{ Mode = 'unqualified-last'; Last = @($uncertain); AdmittedRows = 3; RepeatedRows = 1
                IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown' }
            @{ Mode = 'nested-dispute'; First = @($firstUser, $uncertain); Last = @($uncertain, $laterUser)
                AdmittedRows = 4; RepeatedRows = 2; IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown' }
            @{ Mode = 'unqualified'; First = @($firstUser, $uncertain); Reason = $dispute; Outcome = 'Unknown'
                UnqualifiedPositions = 1; Observed = 1; Matched = 1; Missing = 1 }
            @{ Mode = 'unqualified-conflict'; First = @($firstUser, $uncertain); Last = @($otherUnqualified)
                AdmittedRows = 3; RepeatedRows = 1; IdentityConflicts = 1; Reason = $dispute; Outcome = 'Unknown'
                UnqualifiedPositions = 1; Observed = 1; Matched = 1; Missing = 1 }
            @{ Mode = 'missing-field'; First = @($firstUser); Last = @($noField); Outcome = 'Unknown' }
            @{ Mode = 'substitute'; First = @($firstUser); Last = @($swapUser); Second = 'substitute'
                Reason = 'PopulationRosterMismatch'; Matched = 1; Missing = 1; Unexpected = 1 }
            @{ Mode = 'no-proof'; Reason = $unproved; Expected = $null; Matched = $null; Missing = $null; Unexpected = $null }
            @{ Mode = 'drift'; First = @($firstUser); Last = @($laterUser); Reason = $unproved
                Expected = $null; Matched = $null; Missing = $null; Unexpected = $null }
        )
        $checked = 0
        foreach ($scenario in $cases) {
            $want = $defaults.Clone()
            foreach ($key in $scenario.Keys) { $want[$key] = $scenario[$key] }
            $run.Mode = $want.Mode
            $run.First = $want.First
            $run.Last = $want.Last
            $definition = $single.Clone()
            # Two admitted rows and the continuation cost 11468. Capture
            # the 2348-byte replay but refuse its last 128-byte index slot.
            if ($want.Mode -ceq 'over-budget') { $definition.MaximumRetainedBytes = 13943 }
            $options = @{
                CatalogProfile = $definition
                PageSource = $pages
                PopulationBindings = @{ User = $mixedBinding.User }
                PopulationSource = $issuer
            }
            $run.Proofs = $run.Pages = 0
            $owner = (New-ADAnalyzer @options).Assessment
            $plan = $owner.Plan()
            if ($run.Proofs -or $run.Pages) { throw 'Identity planning acquired evidence.' }
            foreach ($route in 'Scan', 'Collect') {
                $run.Proofs = $run.Pages = 0
                if ($route -ceq 'Scan') { $view = $owner.Scan($plan) }
                else {
                    $sealed = $owner.Collect($plan)
                    $view = $owner.Evaluate($plan, $sealed)
                }
                $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($view)
                $evidence = $view.Evidence
                $counts = $evidence.Population['User']
                $verdict = if ($want.Reason -ceq 'Complete') { 'Complete' } else { 'Limited' }
                if ($run.Proofs -ne 1 -or $run.Pages -ne 2 -or $evidence.PagesAttempted -ne 2 -or
                    $evidence.CollectionId -ne $run.Collection -or $evidence.FamilyStatus['User'] -cne $want.End -or
                    $evidence.Observed -ne ($want.AdmittedRows - $want.RepeatedRows) -or
                    $evidence.DuplicateObservations -ne $want.RepeatedRows -or $view.PopulationCoverage -cne $verdict -or
                    $counts.Reason -cne $want.Reason -or $evidence.EstimatedBytes -gt $evidence.RetainedByteLimit) {
                    throw "Unexpected admitted pages in $($run.Mode)/$route."
                }
                foreach ($metric in 'AdmittedRows', 'RepeatedRows', 'IdentityConflicts', 'UnqualifiedPositions',
                    'Observed', 'Expected', 'Matched', 'Missing', 'Unexpected') {
                    if (-not [object]::Equals($counts.$metric, $want[$metric])) {
                        throw "Unexpected $metric in $($run.Mode)/$route."
                    }
                }
                $second = $view.Decisions[1]
                $findings = if ($want.Outcome -ceq 'Unknown') { 1 } else { 2 }
                if ($view.Decisions.Count -ne 2 -or $view.Decisions[0].Outcome -cne 'Finding' -or
                    $view.Decisions[0].EvidenceId -cne 'first-input' -or $second.SubjectId -cne $want.Second -or
                    $second.Outcome -cne $want.Outcome -or $report.FindingsByObject.Count -ne $findings -or
                    ($findings -eq 1 -and $null -ne $second.EvidenceId) -or
                    ($findings -eq 2 -and $second.EvidenceId -cne ($want.Second + '-input'))) {
                    throw "Unexpected scoped findings in $($run.Mode)/$route."
                }
                $checked++
            }
        }
        if ($checked -ne 32) { throw 'Incomplete admitted identity controls.' }
    }
    Write-Host "PASS catalog admitted identity counts and rejected pages via $Loader"
    # Two scopes may contain the same local label. Crossing the replies
    # must refuse both whole pages, even if their sizes still match.
    & {
        param($firstUser, $single)
        $receipts = @{}
        $state = @{ Reads = 0; Proofs = 0; Swap = $false }
        $issuer = {
            param($request)
            $state.Proofs++
            $now = [datetimeoffset]::UtcNow
            return $request.Seal(@{
                Family = 'User'
                ScopeId = $request.Plan.ScopeId
                ReaderViewId = 'reader'
                AuthorityId = 'issuer'
                SourceId = 'source-' + $request.Plan.ScopeId
                ProfileId = 'pair'
                CollectionId = $request.CollectionId
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddMinutes(5)
                SubjectIds = [string[]]@('first')
                CohortId = 'visit'
            })
        }.GetNewClosure()
        $reader = {
            param($request)
            $state.Reads++
            $scope = $request.ScopeId
            $row = $firstUser.Clone()
            $row.ScopeId = $scope
            $row.EvidenceId = 'input-' + $scope
            if ($state.Swap) { $row.ScopeId = if ($scope -ceq 'alpha') { 'beta' } else { 'alpha' } }
            return $request.CompleteFrom(@($row), 'source-' + $scope, 'visit')
        }.GetNewClosure()
        foreach ($scope in 'alpha', 'beta') {
            $profile = $single.Clone()
            $profile.ScopeId = $scope
            $options = @{
                CatalogProfile = $profile
                PopulationSource = $issuer
                PageSource = $reader
                PopulationBindings = @{User = @{SourceId = 'source-' + $scope; AuthorityId = 'issuer'}}
            }
            $owner = (New-ADAnalyzer @options).Assessment
            $receipts[$scope] = @{Owner = $owner; Plan = $owner.Plan()}
        }
        if ($state.Reads -or $state.Proofs) { throw 'Planning read a population.' }
        foreach ($swap in $false, $true) {
            $state.Swap = $swap
            foreach ($scope in 'alpha', 'beta') {
                $owner = $receipts[$scope].Owner
                $plan = $receipts[$scope].Plan
                foreach ($route in 'Scan', 'Collect') {
                    $state.Proofs = $state.Reads = 0
                    if ($route -ceq 'Scan') { $result = $owner.Scan($plan) }
                    else { $result = $owner.Evaluate($plan, $owner.Collect($plan)) }
                    $record = $result.Evidence.Population['User']
                    if ($state.Reads -ne 1 -or $state.Proofs -ne 1 -or $record.Expected -ne 1) {
                        throw "Lost an independent approved population in $scope via $route."
                    }
                    if ($swap) {
                        if ($record.Reason -cne 'InvalidPage' -or $record.Missing -ne 1 -or
                            $record.AdmittedRows -ne 0 -or $result.Decisions.Count -ne 0 -or
                            $result.PopulationCoverage -cne 'Limited') {
                            throw 'A matching label and page size hid a scope mismatch.'
                        }
                    }
                    elseif ($record.Reason -cne 'Complete' -or $record.Matched -ne 1 -or
                        $result.Decisions.Count -ne 1 -or $result.Decisions[0].EvidenceId -cne ('input-' + $scope)) {
                        throw 'A same-label observation lost its source.'
                    }
                }
            }
        }
    } $firstUser $single
    Write-Host "PASS catalog same-label scopes and crossed pages via $Loader"

    # Each domain owns its own issued report. The same local key is meaningful
    # only within the approved plan and its independent population reference.
    & {
        $issued = @{}
        $collections = [Collections.Generic.HashSet[guid]]::new()
        foreach ($scenario in 'alpha', 'beta', 'denied', 'wrongView', 'late') {
            $isAlpha = $scenario -ceq 'alpha'
            $scope = if ($isAlpha) { 'alpha' } else { 'beta' }
            $view = "reader-$scope"
            $sourceId = "source-$scope"
            $rule = $single.Rules[0].Clone()
            $rule.configuredCheckId = "expiry-$scope"
            $profile = @{
                ProfileId = 'pair'; ScopeId = $scope; ReaderViewId = $view; Families = @('User'); Rules = @($rule)
                DomainPolicy = @{ Version = 1; DomainId = "$scope.example.invalid" }
            }
            $binding = @{ User = @{ SourceId = $sourceId; AuthorityId = "issuer-$scope" } }
            $row = @{
                Family = 'User'; SubjectId = 'first'; ScopeId = $scope; ReaderViewId = $view
                EvidenceId = "input-$scope"; Qualified = $true
                Facts = @{ enabled = $true; passwordNeverExpires = $isAlpha }
            }
            $pages = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = $sourceId; Rows = [hashtable[]]@($row) } }
            $order = @('User/')
            $reason = 'Complete'
            switch ($scenario) {
                'denied' { $pages['User/'] = @{ Reply = 'Denied' }; $reason = 'Denied' }
                'wrongView' { $row.ReaderViewId = 'reader-alpha'; $reason = 'InvalidPage' }
                'late' {
                    $pages['User/'].Reply = 'ContinueFrom'
                    $pages['User/'].Next = 'tail'
                    $later = $row.Clone()
                    $later.SubjectId = 'later'
                    $later.EvidenceId = 'late-beta'
                    $later.Facts = @{ enabled = $true; passwordNeverExpires = $true }
                    $pages['User/tail'] = @{ Reply = 'CompleteFrom'; Source = $sourceId; Rows = [hashtable[]]@($later) }
                    $order += 'User/tail'
                    $reason = 'PopulationRosterMismatch'
                }
            }
            $work = New-CatalogWorkerCase $profile $binding @{User = @('first')} $pages $null $scope $view
            $report = Invoke-CatalogWorkerCase $work $order
            $answer = $report.Evaluation
            $record = $answer.Evidence.Population['User']
            $missing = [int]($scenario -in 'denied', 'wrongView')
            $extra = [int]($scenario -ceq 'late')
            $coverage = if ($reason -ceq 'Complete') { 'Complete' } else { 'Limited' }
            if (-not $collections.Add($answer.Evidence.CollectionId) -or $answer.Plan.DomainId -cne "$scope.example.invalid" -or
                $answer.Plan.ScopeId -cne $scope -or $answer.Plan.ReaderViewId -cne $view -or
                $answer.Plan.PopulationBindings['User'].SourceId -cne $sourceId -or
                ($answer.Plan.RequiredFacts('User') -join '|') -cne 'enabled|passwordNeverExpires' -or
                ($answer.Plan.ActiveChecks -join '|') -cne "expiry-$scope" -or $answer.PopulationCoverage -cne $coverage -or
                $record.Reason -cne $reason -or $record.Expected -ne 1 -or $record.Matched -ne (1 - $missing) -or
                $record.Missing -ne $missing -or $record.Unexpected -ne $extra -or $answer.Decisions.Count -ne (1 - $missing + $extra)) {
                throw "Wrong scope, issuance or frozen population for $scenario."
            }
            if ($missing) {
                if ($answer.Status -cne 'Limited' -or $null -ne $report.InspectObject('User', 'first')) {
                    throw "An unavailable beta observation borrowed the alpha answer for $scenario."
                }
            }
            else {
                Assert-IssuedDetail $report User first 1
                $expected = if ($isAlpha) { 'Finding' } else { 'ScopedNonfinding' }
                $decision = $answer.Decisions[0]
                if ($decision.SubjectId -cne 'first' -or $decision.RuleId -cne 'account.expiry.flag' -or
                    $decision.CheckId -cne "expiry-$scope" -or $decision.EvidenceId -cne "input-$scope" -or
                    $decision.Outcome -cne $expected) { throw "Misattributed local subject in $scenario." }
            }
            if ($extra) {
                Assert-IssuedDetail $report User later 1
                $tail = $answer.Decisions[1]
                if ($tail.SubjectId -cne 'later' -or $tail.CheckId -cne 'expiry-beta' -or
                    $tail.EvidenceId -cne 'late-beta' -or $tail.Outcome -cne 'Finding') { throw 'Lost late beta position.' }
            }
            if ($work.Order.Count -ne (1 + $order.Count)) { throw 'Inspecting domain detail reacquired evidence.' }
            if ($reason -ceq 'Complete') {
                $issued[$scope] = @{ Report = $report; Work = $work; First = $decision; Outcome = $expected }
            }
        }
        $alpha = $issued.alpha
        $beta = $issued.beta
        Assert-CatalogRefusal { $beta.Work.Owner.Evaluate($beta.Work.Plan, $alpha.Report.Evaluation.Evidence) } 'alpha evidence in beta'
        foreach ($entry in $alpha, $beta) {
            Assert-IssuedDetail $entry.Report User first 1
            if ($null -ne $entry.Report.InspectObject('User', 'later') -or $entry.Work.Order.Count -ne 2 -or
                -not [object]::ReferenceEquals($entry.First, $entry.Report.Evaluation.Decisions[0]) -or
                $entry.First.Outcome -cne $entry.Outcome -or
                $entry.Report.Evaluation.PopulationCoverage -cne 'Complete') { throw 'A later beta scan changed an issued view.' }
        }
    }
    Write-Host "PASS catalog two domain views, same local user, denied peer and late identity via $Loader"

    # The issuer and reader generate independent sequences in opposite orders.
    $boundary = @{ Calls = 0; Proofs = 0; Collection = $null }
    $boundaryIssuer = {
        param($request)
        $boundary.Proofs++
        $boundary.Collection = $request.CollectionId
        $ids = [string[]]::new($boundary.Size)
        for ($i = 0; $i -lt $ids.Length; $i++) {
            $ids[$i] = 'subject-' + ($ids.Length - $i)
        }
        $now = [datetimeoffset]::UtcNow
        return $request.Seal(@{
            CollectionId = $request.CollectionId
            ProfileId = 'pair'
            Family = 'User'
            ScopeId = 'approved'
            ReaderViewId = 'reader'
            AuthorityId = 'issuer'
            SourceId = 'source'
            CohortId = 'stable'
            ValidFrom = $now.AddMinutes(-1)
            ValidUntil = $now.AddMinutes(5)
            SubjectIds = $ids
        })
    }.GetNewClosure()
    $boundaryPages = {
        param($request)
        $boundary.Calls++
        if ($request.Family -cne 'User' -or $request.CollectionId -ne $boundary.Collection -or
            $request.PageSize -ne 256 -or $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader' -or
            ($request.RequiredFacts -join ',') -cne 'enabled,passwordNeverExpires') {
            throw 'Changed boundary request.'
        }
        if ($null -eq $request.ContinuationToken) {
            if ($boundary.Size -le 256) { return $request.CompleteFrom($boundary.First, 'source', 'stable') }
            return $request.ContinueFrom($boundary.First, 'tail', 'source', 'stable')
        }
        if ($request.ContinuationToken -cne 'tail') { throw 'Unexpected boundary continuation.' }
        if ($boundary.Mode -ceq 'deny') { return $request.Denied() }
        return $request.CompleteFrom($boundary.Tail, 'source', 'stable')
    }.GetNewClosure()
    $boundaryInputs = @{
        CatalogProfile = $single
        PageSource = $boundaryPages
        PopulationSource = $boundaryIssuer
        PopulationBindings = @{ User = $mixedBinding.User }
    }
    $boundaryOwner = (New-ADAnalyzer @boundaryInputs).Assessment
    $boundaryPlan = $boundaryOwner.Plan()
    if ($boundary.Calls -or $boundary.Proofs) { throw 'Boundary Plan acquired evidence.' }
    $boundaryCollections = [Collections.Generic.HashSet[guid]]::new()
    foreach ($size in 127, 128, 129, 255, 256, 257) {
        $boundary.Size = $size
        $boundary.First = [object[]]::new([Math]::Min(256, $size))
        for ($i = 1; $i -le $size; $i++) {
            $item = $firstUser.Clone()
            $item.SubjectId = "subject-$i"
            $item.EvidenceId = "evidence-$i"
            if ($i -le 256) { $boundary.First[$i - 1] = $item }
            else { $boundary.Tail = @($item) }
        }
        $modes = @('complete')
        if ($size -eq 257) { $modes += 'deny', 'positions' }
        foreach ($boundaryMode in $modes) {
            $boundary.Mode = $boundaryMode
            if ($boundaryMode -ceq 'positions') {
                $extra = $boundary.First[0].Clone()
                $extra.Dimensions = @{ position = 'additional' }
                $boundary.Tail += $boundary.First[0], $extra
            }
            $wanted = if ($boundaryMode -ceq 'deny') { 256 } else { $size }
            $calls = if ($size -gt 256) { 2 } else { 1 }
            $coverage = if ($boundaryMode -ceq 'deny') { 'Limited' } else { 'Complete' }
            $reason = if ($boundaryMode -ceq 'deny') { 'Denied' } else { 'Complete' }
            $positions = [int]($boundaryMode -ceq 'positions')
            foreach ($route in 'Scan', 'Collect') {
                $boundary.Proofs = 0
                $boundary.Calls = 0
                if ($route -ceq 'Scan') {
                    $view = $boundaryOwner.Scan($boundaryPlan)
                }
                else {
                    $capture = $boundaryOwner.Collect($boundaryPlan)
                    $view = $boundaryOwner.Evaluate($boundaryPlan, $capture)
                }
                $evidence = $view.Evidence
                $counts = $evidence.Population['User']
                $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($view)
                if ($boundary.Proofs -ne 1 -or $boundary.Calls -ne $calls -or $evidence.PagesAttempted -ne $calls -or
                    $evidence.CollectionId -ne $boundary.Collection -or -not $boundaryCollections.Add($evidence.CollectionId) -or
                    $counts.Expected -ne $size -or $counts.Matched -ne $wanted -or $counts.Observed -ne $wanted -or
                    $counts.Reason -cne $reason -or $view.PopulationCoverage -cne $coverage -or
                    $evidence.Observed -ne ($wanted + $positions) -or $evidence.DuplicateObservations -ne $positions -or
                    $evidence.EstimatedBytes -gt $evidence.RetainedByteLimit -or $view.Decisions.Count -ne $wanted -or
                    $report.FindingsByObject.Count -ne $wanted -or $report.Totals['Finding'] -ne $wanted) {
                    throw "Population boundary mismatch at $size in $route / $boundaryMode."
                }
                for ($i = 1; $i -le $wanted; $i++) {
                    $decision = $view.Decisions[$i - 1]
                    if ($decision.SubjectId -cne "subject-$i" -or $decision.EvidenceId -cne "evidence-$i" -or
                        $decision.CheckId -cne 'account.expiry.flag' -or $decision.Outcome -cne 'Finding') {
                        throw "Position or order changed at $size in $route / $boundaryMode."
                    }
                }
            }
        }
    }
    if ($boundaryCollections.Count -ne 16) { throw 'A population boundary case did not run.' }
    Write-Host "PASS catalog population boundaries 127-129 and 255-257 via $Loader"

    # For 'first', two scalar fields and one rule, the row costs 2348 bytes,
    # the decision 128, the independent index 2106 and the request 2048.
    # A continuation reserves another 2304. Charge replays before merging.
    $allocationCases = @(
        @{ Mode = 'terminal'; Limit = 6630; Calls = 1 }
        @{ Mode = 'denied'; Limit = 8934; Calls = 2 }
        @{ Mode = 'repeat'; Limit = 11410; Calls = 2 }
        @{ Mode = 'conflict'; Limit = 11410; Calls = 2 }
        # 32 rows at 2564 + 256 decision bytes plus a 2048-byte summary.
        # Collection alone fits in 91968. The result reserve is decisive.
        @{ Mode = 'results'; Limit = 92288; Calls = 1 }
    )
    $checked = 0
    foreach ($shape in $allocationCases) {
        $selection = $single.Clone()
        $proofState = @{ Mode = $shape.Mode; Rows = @($firstUser); Ids = @('first') }
        if ($shape.Mode -ceq 'results') {
            $selection.Rules = @($source['account.expiry.flag'], $source['playbook.hygiene.membership.threshold'])
            $proofState.Ids = @(1..32 | ForEach-Object { 'u{0:00}' -f $_ })
            $proofState.Rows = @(foreach ($key in $proofState.Ids) {
                $item = $firstUser.Clone()
                $item.SubjectId = $key
                $item.EvidenceId = "ev-$key"
                $item.Facts = $firstUser.Facts.Clone()
                $item.Facts.distinctQualifyingGroupLowerBound = 1001
                $item.Facts.membershipComplete = $false
                $item
            })
        }
        $budgetAuthority = {
            param($request)
            $proofState.Proofs++
            $proofState.Collection = $request.CollectionId
            $now = [datetimeoffset]::UtcNow
            return $request.Seal(@{
                CollectionId = $request.CollectionId
                ProfileId = 'pair'
                Family = 'User'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                AuthorityId = 'issuer'
                SourceId = 'source'
                CohortId = 'stable'
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddMinutes(5)
                SubjectIds = $proofState.Ids
            })
        }.GetNewClosure()
        $readBudget = {
            param($request)
            $proofState.Calls++
            if ($request.CollectionId -ne $proofState.Collection -or $request.Family -cne 'User') {
                throw 'Unexpected request.'
            }
            if ($proofState.Mode -cin 'terminal', 'results') {
                return $request.CompleteFrom($proofState.Rows, 'source', 'stable')
            }
            if ($null -eq $request.ContinuationToken) {
                return $request.ContinueFrom($proofState.Rows, 'more', 'source', 'stable')
            }
            if ($request.ContinuationToken -cne 'more') { throw 'Unexpected continuation.' }
            if ($proofState.Mode -ceq 'denied') { return $request.Denied() }
            if ($proofState.Mode -ceq 'conflict') { return $request.CompleteFrom(@($clearUser), 'source', 'stable') }
            return $request.CompleteFrom($proofState.Rows, 'source', 'stable')
        }.GetNewClosure()
        foreach ($short in 0, 1) {
            $selection.MaximumRetainedBytes = $shape.Limit - $short
            $options = @{
                CatalogProfile = $selection
                PopulationSource = $budgetAuthority
                PopulationBindings = @{ User = $mixedBinding.User }
                PageSource = $readBudget
            }
            if ($shape.Mode -ceq 'terminal') {
                $inputPages = @{ 'User/' = @{ Reply = 'CompleteFrom'; Source = 'source'; Rows = [hashtable[]]@($firstUser) } }
                $job = New-CatalogWorkerCase $selection $options.PopulationBindings @{ User = @('first') } $inputPages
                $overlapCases.Add("first-$short")
                $limited = (Invoke-CatalogWorkerCase $job @('User/') -Overlap).Evaluation
                $reason = if ($short) { 'AllocationBudgetExhausted' } else { 'Complete' }
                if ($limited.EvaluationScratchBytes -or $limited.Decisions.Count -ne (1 - $short) -or
                    $limited.Evidence.RetainedByteLimit -ne (6630 - $short) -or
                    $limited.Evidence.Population['User'].Reason -cne $reason -or
                    ($short -and $limited.PopulationCoverage -cne 'Limited') -or
                    (-not $short -and ($limited.Decisions[0].Outcome -cne 'Finding' -or
                        $limited.Decisions[0].EvidenceId -cne 'first-input'))) { throw "Wrong worker first refusal $short." }
            }
            $boundedScan = (New-ADAnalyzer @options).Assessment
            $boundedIntent = $boundedScan.Plan()
            foreach ($route in 'Scan', 'Collect') {
                $proofState.Calls = 0
                $proofState.Proofs = 0
                if ($route -ceq 'Scan') {
                    $issued = $boundedScan.Scan($boundedIntent)
                }
                else {
                    $admitted = $boundedScan.Collect($boundedIntent)
                    $issued = $boundedScan.Evaluate($boundedIntent, $admitted)
                }
                $capture = $issued.Evidence
                $population = $capture.Population['User']
                $replay = $shape.Mode -cin 'conflict', 'repeat'
                $calls = if ($short -and -not $replay) { 1 } else { $shape.Calls }
                $observed = if ($short -and -not $replay) { 0 } else { $proofState.Ids.Count }
                $reason = if ($short) { 'AllocationBudgetExhausted' }
                    elseif ($shape.Mode -ceq 'denied') { 'Denied' }
                    else { 'Complete' }
                # A sealed page costs its rows even if the index, cursor or result
                # reservation fails. No refused reservation enters the peak.
                $cost = if (-not $short) { $shape.Limit }
                    elseif ($replay) { 8934 + 2348 }
                    elseif ($shape.Mode -ceq 'results') { 5824 + 32 * 2564 }
                    else { 4154 + 2348 }
                if ($capture.RetainedByteLimit -ne $selection.MaximumRetainedBytes -or
                    $capture.EstimatedBytes -ne $cost -or $proofState.Proofs -ne 1 -or
                    $proofState.Calls -ne $calls -or $capture.PagesAttempted -ne $calls -or
                    $capture.DuplicateObservations -ne [int]($replay -and -not $short) -or
                    $population.Reason -cne $reason -or $population.Matched -ne $observed -or
                    $population.Expected -ne $proofState.Ids.Count -or $population.Observed -ne $observed -or
                    $issued.Decisions.Count -ne ($observed * $selection.Rules.Count)) {
                    throw "Budget mismatch $($shape.Mode)/$short/$route $($capture.EstimatedBytes) $($population.Reason)."
                }
                foreach ($decision in $issued.Decisions) {
                    if ($shape.Mode -ceq 'conflict' -and -not $short) {
                        if ($decision.Outcome -cne 'Unknown' -or $null -ne $decision.EvidenceId) {
                            throw 'Accepted conflict was ignored.'
                        }
                    }
                    elseif ($decision.Outcome -cne 'Finding' -or
                        ($shape.Mode -cne 'results' -and $decision.EvidenceId -cne 'first-input')) {
                        throw 'A rejected page changed an admitted finding.'
                    }
                }
                $checked++
            }
        }
    }
    if ($checked -ne 20) { throw 'A phase budget case did not run.' }
    Write-Host "PASS catalog collection and result reserves via $Loader"
    if (($overlapCases -join ',') -cne 'mixed-0,mixed-1,endpoint-base,endpoint-between,first-0,first-1') {
        throw "Missing or repeated evaluation case: $overlapCases"
    }
    Write-Host "PASS CatalogWorkerOverlap $Loader 264 mixed decisions, 110 endpoint positions, expiry, reserve fallback and first refusal"

    # Freeze the limit at construction. Expire a late receipt after the
    # callback has built it, before the collector can admit it.
    # The independent index costs 2164 for 'first' and 'later'. Adding a
    # request (2048), first row (2348), position (128) and token (2304)
    # gives 8992. The next sealed row fits exactly at 11340.
    foreach ($mechanism in 'Attempt', 'LatePage', 'LateProof', 'Discard', 'Stale', 'Throw', 'RepeatToken',
        'NewToken', 'NoSeal', 'ShortCopy') {
        $controlled = $single.Clone()
        if ($mechanism -ceq 'Attempt') { $controlled.MaximumPageAttempts = 1 }
        elseif ($mechanism -cin 'LatePage', 'LateProof') { $controlled.CollectionDeadlineMilliseconds = 500 }
        elseif ($mechanism -ceq 'NewToken') {
            # The copy and index fit. Only the additional continuation exceeds the limit.
            $controlled.MaximumRetainedBytes = 11468
        }
        else { $controlled.MaximumRetainedBytes = 11340 - [int]($mechanism -ceq 'ShortCopy') }
        $receiptState = @{ Mode = $mechanism; Pages = 0; Proofs = 0 }
        $readerControl = {
            param($request)
            $receiptState.Proofs++
            $receiptState.Collection = $request.CollectionId
            $at = [datetimeoffset]::UtcNow
            $answer = $request.Seal(@{
                CollectionId = $request.CollectionId
                ProfileId = 'pair'
                Family = 'User'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                AuthorityId = 'issuer'
                SourceId = 'source'
                CohortId = 'bounded'
                ValidFrom = $at.AddMinutes(-1)
                ValidUntil = $at.AddMinutes(5)
                SubjectIds = @('first', 'later')
            })
            if ($receiptState.Mode -ceq 'LateProof') {
                $wait = $request.RemainingMilliseconds
                if ($null -eq $wait -or $wait -gt 500) { throw 'No proof deadline.' }
                [Threading.Thread]::Sleep([int]$wait + 5)
                $receiptState.Expired = $request.RemainingMilliseconds -eq 0
            }
            return $answer
        }.GetNewClosure()
        $pagesControl = {
            param($request)
            $receiptState.Pages++
            if ($request.Family -cne 'User' -or $request.CollectionId -ne $receiptState.Collection) {
                throw 'Unexpected request.'
            }
            if ($null -eq $request.ContinuationToken) {
                $receiptState.First = $request.ContinueFrom(@($firstUser), 'more', 'source', 'bounded')
                return $receiptState.First
            }
            if ($request.ContinuationToken -cne 'more' -or $receiptState.Pages -ne 2) {
                throw 'Unexpected continuation.'
            }
            if ($receiptState.Mode -ceq 'NoSeal') { throw 'Synthetic failure before sealing.' }
            if ($receiptState.Mode -ceq 'RepeatToken') {
                return $request.ContinueFrom(@($laterUser), 'more', 'source', 'bounded')
            }
            if ($receiptState.Mode -ceq 'NewToken') {
                return $request.ContinueFrom(@($laterUser), 'third', 'source', 'bounded')
            }
            $answer = $request.CompleteFrom(@($laterUser), 'source', 'bounded')
            if ($receiptState.Mode -ceq 'Discard') { return $null }
            if ($receiptState.Mode -ceq 'Stale') { return $receiptState.First }
            if ($receiptState.Mode -ceq 'Throw') { throw 'Synthetic failure after sealing.' }
            if ($receiptState.Mode -ceq 'ShortCopy') { return $answer }
            $wait = $request.RemainingMilliseconds
            if ($null -eq $wait -or $wait -gt 500) { throw 'No page deadline.' }
            [Threading.Thread]::Sleep([int]$wait + 5)
            $receiptState.Expired = $request.RemainingMilliseconds -eq 0
            return $answer
        }.GetNewClosure()
        $settings = @{
            CatalogProfile = $controlled
            PopulationBindings = @{ User = $mixedBinding.User }
            PopulationSource = $readerControl
            PageSource = $pagesControl
        }
        $limitedOwner = (New-ADAnalyzer @settings).Assessment
        $controlled.MaximumPageAttempts = 8192
        $controlled.CollectionDeadlineMilliseconds = [int]::MaxValue
        $issuedIntent = $limitedOwner.Plan()
        if ($receiptState.Pages -or $receiptState.Proofs) { throw 'Plan made a request.' }
        foreach ($route in 'Scan', 'Collect') {
            $receiptState.Pages = 0
            $receiptState.Proofs = 0
            $receiptState.Expired = $false
            if ($route -ceq 'Scan') {
                $issued = $limitedOwner.Scan($issuedIntent)
            }
            else {
                $admitted = $limitedOwner.Collect($issuedIntent)
                $issued = $limitedOwner.Evaluate($issuedIntent, $admitted)
            }
            $cause = switch ($mechanism) {
                'Attempt' { 'PageAttemptLimitExceeded' }
                'LatePage' { 'DeadlineExceeded' }
                'LateProof' { 'DeadlineExceeded' }
                'Discard' { 'InvalidPage' }
                'Stale' { 'InvalidPage' }
                'Throw' { 'SourceFailure' }
                'RepeatToken' { 'RepeatedContinuation' }
                'NewToken' { 'AllocationBudgetExhausted' }
                'NoSeal' { 'SourceFailure' }
                'ShortCopy' { 'AllocationBudgetExhausted' }
            }
            $calls = if ($mechanism -ceq 'LateProof') { 0 } elseif ($mechanism -ceq 'Attempt') { 1 } else { 2 }
            $count = [int]($mechanism -cne 'LateProof')
            $peak = if ($mechanism -cin 'Attempt', 'NoSeal', 'ShortCopy') { 8992 } else { 11340 }
            if ($count -and ($issued.Evidence.EstimatedCollectionPeakBytes -ne $peak -or
                $issued.Evidence.EstimatedBytes -ne $peak -or $issued.Evidence.EstimatedResultBytes -ne 4524 -or
                $peak -gt $issued.Evidence.RetainedByteLimit)) {
                throw "Incorrect sealed page peak for $mechanism/$route. Expected $peak, got $($issued.Evidence.EstimatedCollectionPeakBytes)."
            }
            if ($receiptState.Proofs -ne 1 -or $receiptState.Pages -ne $calls -or
                $receiptState.Expired -ne ($mechanism -cin 'LatePage', 'LateProof') -or
                $issued.Evidence.PagesAttempted -ne $calls -or $issued.Evidence.Observed -ne $count -or
                $issued.Evidence.FamilyStatus['User'] -cne $cause -or $issued.PopulationCoverage -cne 'Limited' -or
                $issued.Evidence.Population['User'].Reason -cne $cause -or $issued.Decisions.Count -ne $count -or
                ($count -and ($issued.Decisions[0].Outcome -cne 'Finding' -or
                    $issued.Decisions[0].EvidenceId -cne 'first-input'))) {
                throw "Incorrect deadline or attempt accounting for $mechanism/$route."
            }
        }
    }
    Write-Host "PASS catalog authority, page and continuation limits via $Loader"
    Write-Host "PASS catalog discarded page peak via $Loader"



    foreach ($fault in 'Denied', 'Family', 'ScopeId', 'ReaderViewId', 'MissingRoleFamily', 'WrongRoleFamily',
        'Replay', 'RepeatedContinuation', 'DuplicateField', 'DuplicateFact') {
        $state = @{Calls = 0; First = $null}
        $badRow = $laterUser.Clone()
        # The second page starts with a valid row. A collision in its replay
        # must reject the entire page before any row or duplicate is counted.
        if ($fault -ceq 'DuplicateField') {
            $badRow = [hashtable]::new([StringComparer]::Ordinal)
            foreach ($key in $laterUser.Keys) { $badRow.Add($key, $laterUser[$key]) }
            $badRow.Add('family', 'User')
        }
        if ($fault -ceq 'DuplicateFact') {
            $badRow.Facts = [hashtable]::new([StringComparer]::Ordinal)
            foreach ($key in $laterUser.Facts.Keys) { $badRow.Facts.Add($key, $laterUser.Facts[$key]) }
            $badRow.Facts.Add('ENABLED', $true)
        }
        if ($fault -ceq 'Family') { $badRow.Family = 'Computer' }
        if ($fault -ceq 'MissingRoleFamily') {
            $badRow = @{ScopeId = 'approved'; ReaderViewId = 'reader'; Role = 'Excluded'}
        }
        if ($fault -ceq 'WrongRoleFamily') {
            $badRow = @{Family = 'Computer'; ScopeId = 'approved'; ReaderViewId = 'reader'; Role = 'Dependency'}
        }
        if ($fault -cin @('ScopeId', 'ReaderViewId')) { $badRow[$fault] = 'outside' }
        $faultReader = {
            param($request)
            $state.Calls++
            if ($state.Calls -eq 1) {
                $state.First = $request.ContinueWith(@($firstUser), 'next')
                return $state.First
            }
            if ($state.Calls -ne 2 -or $request.ContinuationToken -cne 'next') { throw 'Unexpected retry.' }
            if ($fault -ceq 'Denied') { return $request.Denied() }
            if ($fault -ceq 'Replay') { return $state.First }
            if ($fault -ceq 'RepeatedContinuation') { return $request.ContinueWith(@($laterUser), 'next') }
            return $request.Complete(@($laterUser, $badRow))
        }.GetNewClosure()
        $faultOwner = (New-ADAnalyzer -CatalogProfile $single -PageSource $faultReader).Assessment
        $partial = $faultOwner.Scan($faultOwner.Plan())
        $expectedFailure = if ($fault -cin @('Denied', 'RepeatedContinuation')) { $fault } else { 'InvalidPage' }
        if ($state.Calls -ne 2 -or $partial.Evidence.PagesAttempted -ne 2 -or
            $partial.Evidence.FamilyStatus['User'] -cne $expectedFailure -or
            $partial.Evidence.Observed -ne 1 -or $partial.Evidence.DuplicateObservations -ne 0 -or
            $partial.Evidence.Dependencies -ne 0 -or $partial.Evidence.Excluded -ne 0 -or
            $partial.Decisions.Count -ne 1 -or $partial.Decisions[0].SubjectId -cne 'first' -or
            $partial.Decisions[0].Outcome -cne 'Finding' -or $partial.Status -cne 'Limited' -or
            $partial.PopulationCoverage -cne 'Limited') {
            throw "Invalid partial admission, dispatch count or coverage for $fault."
        }
    }
    Write-Host "PASS catalog page keys and per-plan field positions via $Loader"
    $trace.Clear()
    $limitedProfile = $single.Clone()
    foreach ($invalidLimit in 0, -1, ([long]2147483648), '2', $true, 1.5) {
        $limitedProfile.MaximumPageAttempts = $invalidLimit
        Assert-CatalogRefusal {
            New-ADAnalyzer -CatalogProfile $limitedProfile -PageSource $severalPages
        } 'invalid page budget'
    }
    $limitedProfile.MaximumPageAttempts = 1
    $bounded = (New-ADAnalyzer -CatalogProfile $limitedProfile -PageSource $severalPages).Assessment
    $boundedPlan = $bounded.Plan()
    $limitedProfile.MaximumPageAttempts = 8192
    $prefix = $bounded.Scan($boundedPlan)
    if ($boundedPlan.MaximumPageAttempts -ne 1 -or $trace.Count -ne 1 -or $prefix.Evidence.PagesAttempted -ne 1 -or
        $prefix.Evidence.FamilyStatus['User'] -ceq 'Terminal' -or $prefix.Status -cne 'Limited' -or
        $prefix.PopulationCoverage -cne 'Limited' -or $prefix.Decisions.Count -ne 1 -or
        $prefix.Decisions[0].Outcome -cne 'Finding') {
        throw 'Budget rejection or exhaustion changed the admitted prefix or allowed extra dispatch.'
    }
    $inventoryOnly = $single.Clone()
    $inactiveComputer = $source['computer.disabled.flag'].Clone()
    $inactiveComputer.enabled = $false
    $inventoryOnly.Rules = @($disabledPageCheck, $inactiveComputer)
    $pageTrace.Clear()
    $inventory = (New-ADAnalyzer -CatalogProfile $inventoryOnly -PageSource $everyFamily).Assessment
    $inventoryResult = $inventory.Scan($inventory.Plan())
    if ($pageTrace.Count -ne 1 -or $pageTrace[0].Family -cne 'User' -or $pageTrace[0].RequiredFacts.Count -ne 0 -or
        $inventoryResult.Status -cne 'InventoryOnly' -or $inventoryResult.PopulationCoverage -cne 'Limited' -or
        $inventoryResult.Decisions.Count -ne 0 -or $inventoryResult.Evidence.Observed -ne 1 -or
        $inventoryResult.Evidence.FamilyStatus['User'] -cne 'Terminal') {
        throw 'A disabled definition introduced a projection, enrolled an extra family or changed inventory.'
    }
    $disputed = $firstUser.Clone()
    $disputed.EvidenceId = 'different-input'
    foreach ($rows in @($lastUser), @($firstUser, $disputed)) {
        $received = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($inventory.Scan($inventory.Plan(), $rows))
        if ($null -ne $received.InspectObject('User', $rows[0].SubjectId)) { throw 'Unqualified inventory was confirmed.' }
    }
    if ($pageTrace.Count -ne 1) { throw 'Inventory lookup made a new request.' }
    $cancelPages = [Threading.CancellationTokenSource]::new()
    try {
        $trace.Clear()
        $beforeRead = (New-ADAnalyzer -CatalogProfile $pair -PageSource $severalPages -PageCancellationToken $cancelPages.Token).Assessment
        $cancelIntent = $beforeRead.Plan()
        $cancelPages.Cancel()
        Assert-CatalogRefusal { $beforeRead.Scan($cancelIntent) } 'cancelled paged Scan' ([OperationCanceledException])
        Assert-CatalogRefusal { $beforeRead.Collect($cancelIntent) } 'cancelled paged Collect' ([OperationCanceledException])
        if ($trace.Count) { throw 'Cancellation allowed a page dispatch.' }
    }
    finally { $cancelPages.Dispose() }
    $record = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($partial)
    foreach ($map in @($partial.Evidence.FamilyStatus, $partial.Decisions[0].Dimensions, $record.Totals)) {
        foreach ($collection in @($map, $map.PSBase.Keys, $map.PSBase.Values)) {
            $sync = [Collections.ICollection].GetProperty('SyncRoot').GetValue($collection)
            if ($sync -is [Collections.IDictionary] -and -not $sync.PSBase.IsReadOnly) {
                throw 'A public synchronization handle exposed an editable catalog map.'
            }
        }
    }
    if ($faultOwner.Evaluate($faultOwner.Plan(), $partial.Evidence).Status -cne 'Limited') {
        throw 'Split evaluation lost a collection refusal.'
    }
    # The same resource limit must not conceal a replay or a contradictory observation.
    $repeat = $firstUser.Clone()
    $repeat.Facts = $firstUser.Facts.Clone()
    $replayInputs = @{ Next = $repeat }
    $two = {
        param($request)
        if ($null -eq $request.ContinuationToken) { return $request.ContinueWith(@($firstUser), 'last') }
        return $request.Complete(@($replayInputs.Next))
    }.GetNewClosure()
    $samples = (New-ADAnalyzer -CatalogProfile $single).Assessment
    $oneRow = $samples.Collect($samples.Plan(), @($firstUser))
    $small = $single.Clone()
    $small.MaximumRetainedBytes = [int]$oneRow.EstimatedBytes
    $fixed = (New-ADAnalyzer -CatalogProfile $small -PageSource $two).Assessment
    $fixedPlan = $fixed.Plan()
    $repeated = $fixed.Scan($fixedPlan)
    if ($repeated.Evidence.FamilyStatus['User'] -cne 'Terminal' -or
        $repeated.Evidence.EstimatedBytes -ne $small.MaximumRetainedBytes -or
        $repeated.Evidence.DuplicateObservations -ne 1 -or $repeated.Decisions.Count -ne 1) {
        throw 'A replay consumed retained capacity.'
    }
    $repeat.Facts.passwordNeverExpires = $false
    $conflicting = $fixed.Scan($fixedPlan)
    if ($conflicting.Decisions[0].Reason -cne 'ConflictingIdentity' -or
        $conflicting.Decisions[0].Outcome -cne 'Unknown' -or $conflicting.Decisions[0].EvidenceId) {
        throw 'A repeated identity with conflicting facts remained decisive.'
    }
    $replayInputs.Next = $laterUser
    $exhausted = $fixed.Scan($fixedPlan)
    if ($exhausted.Evidence.FamilyStatus['User'] -cne 'AllocationBudgetExhausted' -or
        $exhausted.Decisions.Count -ne 1 -or $exhausted.Status -cne 'Limited') {
        throw 'The admitted prefix changed after allocation refusal.'
    }
    # Use fixed headroom for the arithmetic controls. The production collection
    # below samples the actual runtime and enforces the caller's smaller limit.
    $memory = [ADAnalyzer.Assessment.CatalogPlan].Assembly.GetType('ADAnalyzer.Assessment.CatalogMemory', $true)
    $allowance = $memory.GetMethod('Allowance', [Reflection.BindingFlags]'NonPublic, Static')
    foreach ($sample in @(
        @{ Available = -1L; Expected = 0 }
        @{ Available = 0L; Expected = 0 }
        @{ Available = 1073741824L; Expected = 268435456 }
        @{ Available = 4294967296L; Expected = 1073741824 }
        @{ Available = 17179869184L; Expected = [int]::MaxValue }
    )) {
        $actual = $allowance.Invoke($null, [object[]]@([int]::MaxValue, $sample.Available))
        if ($actual -isnot [int] -or $actual -ne $sample.Expected) {
            throw 'The collection allowance did not follow available memory.'
        }
    }
    if ($fixedPlan.MaximumRetainedBytes -ne $small.MaximumRetainedBytes -or
        $exhausted.Evidence.RetainedByteLimit -ne $small.MaximumRetainedBytes -or
        $exhausted.Evidence.EstimatedBytes -ne $small.MaximumRetainedBytes) {
        throw 'An explicit memory ceiling was exceeded or rounded.'
    }

    # The same subject spans two evaluation batches. An extra position on
    # either occurrence must not prevent a conflicting projection from surfacing.
    $batch = @{
        First = [object[]]::new(256)
        Second = [object[]]::new(3)
        Calls = 0
    }
    for ($i = 1; $i -lt 256; $i++) {
        $item = $firstUser.Clone()
        $item.SubjectId = "batch-$i"
        $item.EvidenceId = "evidence-$i"
        $batch.First[$i] = $item
    }
    $batch.Second[1] = $laterUser.Clone()
    $batch.Second[1].Facts = @{ enabled = $true }
    $batch.Second[2] = $firstUser.Clone()
    $batch.Second[2].SubjectId = 'final'
    $batch.Second[2].EvidenceId = 'final-input'
    $batch.Second[2].Facts = @{ enabled = $true; passwordNeverExpires = $false }
    $batches = {
        param($request)
        $batch.Calls++
        if ($request.Family -cne 'User') { throw 'Unexpected batch family.' }
        if ($null -eq $request.ContinuationToken) {
            $batch.Collection = $request.CollectionId
            return $request.ContinueWith($batch.First, 'tail')
        }
        if ($request.ContinuationToken -cne 'tail' -or $request.CollectionId -ne $batch.Collection) {
            throw 'Batch boundary restarted collection.'
        }
        return $request.Complete($batch.Second)
    }.GetNewClosure()
    $multi = (New-ADAnalyzer -CatalogProfile $single -PageSource $batches).Assessment
    $multiPlan = $multi.Plan()
    if ($batch.Calls -or $multiPlan.MaximumRetainedBytes -ne [int]::MaxValue) {
        throw 'Plan dispatched a request or retained a fixed default for paged reads.'
    }
    foreach ($firstHasPosition in $true, $false) {
        $batch.Calls = 0
        $batch.First[0] = $firstUser.Clone()
        $batch.Second[0] = $clearUser.Clone()
        if ($firstHasPosition) {
            $batch.First[0].Dimensions = @{ position = 'one' }
        }
        else {
            $batch.Second[0].Dimensions = @{ position = 'one' }
        }
        $issued = $multi.Scan($multiPlan)
        $again = $multi.Evaluate($multiPlan, $issued.Evidence)
        foreach ($view in $issued, $again) {
            $summary = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($view)
            $rows = $view.Decisions
            $sync = [Collections.ICollection].GetProperty('SyncRoot').GetValue($rows)
            if ($sync -is [Collections.IList] -or $batch.Calls -ne 2 -or
                $view.Evidence.CollectionId -ne $batch.Collection -or $view.Evidence.Observed -ne 259 -or
                $view.Evidence.EstimatedBytes -gt $view.Evidence.RetainedByteLimit -or
                $view.Evidence.FamilyStatus['User'] -cne 'Terminal' -or $view.Status -cne 'Limited' -or
                $rows.Count -ne 258 -or $rows[0].Reason -cne 'ConflictingEvidence' -or $rows[0].EvidenceId -or
                $rows[255].SubjectId -cne 'batch-255' -or $rows[256].Outcome -cne 'Unknown' -or
                $rows[257].EvidenceId -cne 'final-input' -or $rows[257].Outcome -cne 'ScopedNonfinding' -or
                $rows[257].Guidance -cne $single.Rules[0].guidance -or $rows[257].Severity -cne $single.Rules[0].severity -or
                $summary.FindingsByObject.Count -ne 255 -or $summary.FindingsByObject[0].SubjectId -cne 'batch-1' -or
                $summary.Totals['Finding'] -ne 255 -or $summary.Totals['Unknown'] -ne 2) {
                throw 'A batch changed result order, metadata, conflict handling, scratch isolation or replay.'
            }
        }
    }
    Write-Host "PASS catalog adaptive memory and cross-batch replay via $Loader"

    $independentTrace = [Collections.Generic.List[string]]::new()
    $empty = {
        param($request)
        $independentTrace.Add($request.Family)
        if ($request.Family -ceq 'Computer') { return $request.Complete(@($machine)) }
        return $request.ContinueWith(@(), [string]$independentTrace.Count)
    }.GetNewClosure()
    $separate = (New-ADAnalyzer -CatalogProfile $pair -PageSource $empty).Assessment
    $noProgress = $separate.Scan($separate.Plan())
    if ($independentTrace.Count -ne 33 -or $noProgress.Evidence.FamilyStatus['User'] -cne 'EmptyPageLimitExceeded' -or
        $noProgress.Evidence.FamilyStatus['Computer'] -cne 'Terminal' -or $noProgress.Decisions.Count -ne 1 -or
        $noProgress.Decisions[0].SubjectId -cne 'machine' -or $noProgress.Status -cne 'Limited') {
        throw 'An empty continuation stream starved a later family.'
    }
    $splitBudget = $pair.Clone()
    $splitBudget.MaximumPageAttempts = 2
    $independentTrace.Clear()
    $reserve = (New-ADAnalyzer -CatalogProfile $splitBudget -PageSource $empty).Assessment
    $reserved = $reserve.Scan($reserve.Plan())
    if (($independentTrace -join '/') -cne 'User/Computer' -or
        $reserved.Evidence.FamilyStatus['User'] -cne 'PageAttemptLimitExceeded' -or
        $reserved.Evidence.FamilyStatus['Computer'] -cne 'Terminal') { throw 'Did not reserve family admission.' }
    $abortPages = [Threading.CancellationTokenSource]::new()
    try {
        $abortTrace = [Collections.Generic.List[string]]::new()
        $aborting = {
            param($request)
            $abortTrace.Add($request.Family)
            $page = $request.ContinueWith(@($firstUser), 'second')
            $abortPages.Cancel()
            return $page
        }.GetNewClosure()
        $stopOwner = (New-ADAnalyzer -CatalogProfile $pair -PageSource $aborting -PageCancellationToken $abortPages.Token).Assessment
        Assert-CatalogRefusal { $stopOwner.Scan($stopOwner.Plan()) } 'cancelled during first page' ([OperationCanceledException])
        if (($abortTrace -join ',') -cne 'User') { throw 'A continuation escaped cancellation.' }
    }
    finally { $abortPages.Dispose() }
    # One row per reply forces another productive page past the former
    # default. The independent roster never controls the next request.
    $sourceIds = [object[]]@(1..8193 | ForEach-Object { "entry-$_" })
    foreach ($example in 'Automatic', 'Explicit', 'AbovePreviousLimit', 'Repeated', 'Dependency') {
        $demand = $single.Clone()
        if ($example -ceq 'Explicit') { $demand.MaximumPageAttempts = 8192 }
        if ($example -ceq 'AbovePreviousLimit') { $demand.MaximumPageAttempts = 8193 }
        $cursorOnly = $example -cin 'Repeated', 'Dependency'
        if ($cursorOnly) { $demand.MaximumRetainedBytes = 4608 }
        $flow = @{ Kind = $example; Calls = 0; Proofs = 0; Collection = $null }
        $roster = {
            param($request)
            $flow.Proofs++
            $flow.Collection = $request.CollectionId
            $now = [datetimeoffset]::UtcNow
            return $request.Seal(@{
                CollectionId = $request.CollectionId
                ProfileId = 'pair'
                Family = 'User'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                AuthorityId = 'issuer'
                SourceId = 'source'
                CohortId = 'current'
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddHours(1)
                SubjectIds = $sourceIds
            })
        }.GetNewClosure()
        $supply = {
            param($request)
            $n = ++$flow.Calls
            if ($n -eq 1 -and $null -eq $flow.Collection) { $flow.Collection = $request.CollectionId }
            if ($request.CollectionId -ne $flow.Collection -or $request.Family -cne 'User' -or
                $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader' -or
                ($n -eq 1 -and $null -ne $request.ContinuationToken) -or
                ($n -gt 1 -and $request.ContinuationToken -cne "next-$($n - 1)") -or $n -gt 8193) {
                throw 'Unexpected catalog continuation.'
            }
            if ($flow.Kind -cin 'Repeated', 'Dependency') {
                if ($n -gt 3) { throw 'Unbounded replay.' }
                $item = if ($flow.Kind -ceq 'Repeated') { $firstUser }
                    else { @{ Family = 'User'; ScopeId = 'approved'; ReaderViewId = 'reader'; Role = 'Dependency' } }
                return $request.ContinueWith(@($item), "next-$n")
            }
            $item = $firstUser.Clone()
            $item.SubjectId = "entry-$n"
            $item.EvidenceId = "input-$n"
            if ($flow.Kind -ceq 'AbovePreviousLimit') {
                if ($n -eq 8193) { return $request.Complete(@($item)) }
                return $request.ContinueWith(@($item), "next-$n")
            }
            if ($n -eq 8193) { return $request.CompleteFrom(@($item), 'source', 'current') }
            return $request.ContinueFrom(@($item), "next-$n", 'source', 'current')
        }.GetNewClosure()
        $parameters = @{ CatalogProfile = $demand; PageSource = $supply }
        $hasRoster = $example -cin 'Automatic', 'Explicit'
        if ($hasRoster) {
            $parameters.PopulationSource = $roster
            $parameters.PopulationBindings = @{ User = $mixedBinding.User }
        }
        $scanOwner = (New-ADAnalyzer @parameters).Assessment
        $approvedPlan = $scanOwner.Plan()
        if ($flow.Calls -or $flow.Proofs) { throw 'Plan issued a request.' }
        $demand.MaximumPageAttempts = 1
        if ($example -ceq 'Automatic') {
            $issued = $scanOwner.Scan($approvedPlan)
        }
        else {
            $batch = $scanOwner.Collect($approvedPlan)
            $issued = $scanOwner.Evaluate($approvedPlan, $batch)
        }
        $assessmentReport = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($issued)
        $evidence = $assessmentReport.Evaluation.Evidence
        $expectedCalls = if ($cursorOnly) { 3 } elseif ($example -ceq 'Explicit') { 8192 } else { 8193 }
        $expectedRows = if ($cursorOnly) { [int]($example -ceq 'Repeated') } else { $expectedCalls }
        $reason = if ($cursorOnly) { 'AllocationBudgetExhausted' }
            elseif ($example -ceq 'Explicit') { 'PageAttemptLimitExceeded' } else { 'Terminal' }
        $expectedPopulation = if ($example -ceq 'Automatic') { 'Complete' } else { 'Limited' }
        if ($flow.Calls -ne $expectedCalls -or $flow.Proofs -ne [int]$hasRoster -or
            $evidence.CollectionId -ne $flow.Collection -or $evidence.PagesAttempted -ne $expectedCalls -or
            $evidence.FamilyStatus['User'] -cne $reason -or $issued.PopulationCoverage -cne $expectedPopulation -or
            $evidence.Observed -ne $expectedRows -or $issued.Decisions.Count -ne $expectedRows -or
            $evidence.DuplicateObservations -ne [int]($example -ceq 'Repeated') -or
            $evidence.Dependencies -ne (2 * [int]($example -ceq 'Dependency')) -or
            $evidence.EstimatedBytes -gt $evidence.RetainedByteLimit) {
            throw "Paging mismatch $example calls=$($flow.Calls), status=$($evidence.FamilyStatus['User']), observed=$($evidence.Observed)"
        }
        if ($hasRoster -and ($evidence.Population['User'].Matched -ne $expectedRows -or
            $evidence.Population['User'].Missing -ne (8193 - $expectedRows))) {
            throw 'The final page did not reconcile against the independent roster.'
        }
        if (-not $cursorOnly) {
            for ($k = 0; $k -lt $expectedRows; $k++) {
                $result = $issued.Decisions[$k]
                if ($result.SubjectId -cne $sourceIds[$k] -or $result.EvidenceId -cne "input-$($k + 1)" -or
                    $result.Outcome -cne 'Finding' -or $result.CheckId -cne 'account.expiry.flag') {
                    throw "Incorrect decision on page $($k + 1)."
                }
            }
        }
        if ($example -cin 'Explicit', 'AbovePreviousLimit') {
            if ($approvedPlan.UsesAutomaticPaging() -or
                $approvedPlan.MaximumPageAttempts -ne $expectedCalls) { throw 'Explicit ceiling changed.' }
        }
        elseif (-not $approvedPlan.UsesAutomaticPaging() -or $approvedPlan.MaximumPageAttempts -ne 0) { throw 'Unexpected page limit.' }
    }
    Write-Host "PASS catalog demand-driven paging and explicit limits via $Loader"

    Write-Host "PASS catalog page budgets and cancellation via $Loader"
    Write-Host "PASS CatalogPages $Loader 52 families, 264 active checks, split collection and rejected page controls"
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
    if ($result.Decisions.Count -ne 4 -or $result.Status -cne 'Complete' -or $result.DimensionGaps.Count -ne 0 -or
        ($result.Decisions.Outcome -join ',') -cne 'Finding,ScopedNonfinding,Finding,ScopedNonfinding') {
        throw 'Audit dimensions were collapsed or reordered.'
    }
    function Assert-AuditGap($Scan, [int]$Count, [int]$Missing, [int]$PeerCount = 0) {
        $issued = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($Scan)
        Assert-IssuedDetail $issued DomainController subject ($Count - $PeerCount) -Gaps 1
        if ($PeerCount) {
            Assert-IssuedDetail $issued DomainController peer $PeerCount
        }
        $gap = $issued.Evaluation.DimensionGaps
        if ($issued.Evaluation.Status -cne 'Limited' -or $issued.Evaluation.PopulationCoverage -cne 'Limited' -or
            $issued.Evaluation.Decisions.Count -ne $Count -or $gap.Count -ne 1 -or
            $gap[0].SubjectId -cne 'subject' -or $gap[0].Family -cne 'DomainController' -or
            $gap[0].RuleId -cne 'playbook.dc.audit.effective.subcategory' -or $gap[0].CheckId -cne $gap[0].RuleId -or
            $gap[0].Context.Count -ne 0 -or $gap[0].ExpectedPositions -ne 4 -or
            $gap[0].ObservedPositions -ne (4 - $Missing) -or $gap[0].MissingPositions -ne $Missing) {
            throw 'Missing or misplaced audit coverage.'
        }
    }
    $alone = $owner.Scan($plan, @($observations[1]))
    Assert-AuditGap $alone 1 3
    if ($alone.Decisions[0].Outcome -cne 'ScopedNonfinding' -or $alone.Decisions[0].EvidenceId -cne 'evidence') {
        throw 'The one observed position was lost.'
    }
    $partial = $owner.Scan($plan, $observations[0..2])
    Assert-AuditGap $partial 3 1
    if (($partial.Decisions.Outcome -join ',') -cne 'Finding,ScopedNonfinding,Finding') {
        throw 'An omitted position changed another decision.'
    }
    $wrong = New-SyntheticRow $audit @{auditSubcategory = 'CredentialValidation'; otherFlag = 'Success'} @{
        effectiveRequiredFlagEnabled = $true
    }
    $miskeyed = $owner.Scan($plan, ($observations[0..2] + @($wrong)))
    Assert-AuditGap $miskeyed 4 1
    if ($miskeyed.Decisions[3].Reason -cne 'MissingDimension') { throw 'A wrong subkey filled a gap.' }

    # Only one check is incomplete. Its selected flag set cannot be reduced by
    # another check, a duplicate, another controller or a change after Plan.
    $primary = $audit.Clone()
    $primary.parameters = $primary.parameters.Clone()
    $primary.parameters.requiredAuditFlag = @('Success', 'Failure')
    $single = $audit.Clone()
    $single.configuredCheckId = 'failure-only'
    $single.parameters = $single.parameters.Clone()
    $single.parameters.requiredAuditFlag = @('Failure')
    $selection = @{
        ProfileId = 'audit'; ScopeId = 'example.invalid'; ReaderViewId = 'reviewed'
        Families = @('DomainController'); Rules = @($primary, $single)
    }
    $peer = foreach ($item in $observations) {
        $copy = $item.Clone()
        $copy.SubjectId = 'peer'
        $copy.EvidenceId = 'peer-proof'
        $copy
    }
    $pages = @{ Calls = 0; First = @($observations[0], $observations[1]); Last = @($observations[1], $observations[2]) + $peer }
    $reader = {
        param($request)
        $pages.Calls++
        if ($request.Family -cne 'DomainController' -or
            ($request.RequiredFacts -join ',') -cne 'effectiveRequiredFlagEnabled') { throw 'Unexpected audit read.' }
        if ($null -eq $request.ContinuationToken) { return $request.ContinueWith($pages.First, 'more') }
        if ($request.ContinuationToken -cne 'more') { throw 'Unexpected audit continuation.' }
        return $request.Complete($pages.Last)
    }.GetNewClosure()
    $paged = (New-ADAnalyzer -CatalogProfile $selection -PageSource $reader).Assessment
    $intent = $paged.Plan()
    if ($pages.Calls) { throw 'The audit plan read evidence.' }
    $primary.parameters.requiredAuditFlag[0] = 'Failure'
    $scanned = $paged.Scan($intent)
    $capture = $paged.Collect($intent)
    $pages.Last += $observations[3]
    $replayed = $paged.Evaluate($intent, $capture)
    foreach ($scan in @($scanned, $replayed)) {
        Assert-AuditGap $scan 14 1 -PeerCount 8
        $summary = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($scan)
        if ($scan.Evidence.DuplicateObservations -ne 1 -or $scan.Evidence.Observed -ne 7 -or
            $scan.Evidence.FamilyStatus['DomainController'] -cne 'Terminal' -or $scan.Evidence.PagesAttempted -ne 2 -or
            $summary.Totals['Finding'] -ne 8 -or $summary.Totals['ScopedNonfinding'] -ne 3 -or
            $summary.Totals['Unknown'] -ne 3) { throw 'Sparse coverage changed the observed report.' }
    }
    if ($pages.Calls -ne 4 -or $paged.Scan($intent).DimensionGaps.Count -ne 0 -or $pages.Calls -ne 6) {
        throw 'A later position was lost or evidence was reread.'
    }
    $primary.parameters.requiredAuditFlag[0] = 'Success'
    $selection.MaximumRetainedBytes = [int]$capture.EstimatedBytes
    $pages.Last = @($observations[1], $observations[2]) + $peer
    $exact = (New-ADAnalyzer -CatalogProfile $selection -PageSource $reader).Assessment
    Assert-AuditGap ($exact.Scan($exact.Plan())) 14 1 -PeerCount 8
    $selection.MaximumRetainedBytes--
    $tight = (New-ADAnalyzer -CatalogProfile $selection -PageSource $reader).Assessment
    $prefix = $tight.Scan($tight.Plan())
    if ($prefix.Evidence.FamilyStatus['DomainController'] -cne 'AllocationBudgetExhausted' -or
        $prefix.Evidence.Observed -ne 2 -or $prefix.DimensionGaps.Count -ne 2 -or
        $prefix.DimensionGaps[0].MissingPositions -ne 2 -or $prefix.DimensionGaps[1].MissingPositions -ne 1) {
        throw 'An inadmissible page changed dimension coverage.'
    }
    $observations[0].Dimensions.auditSubcategory = 'unapproved'
    $replaced = $owner.Scan($plan, $observations)
    Assert-AuditGap $replaced 4 1
    if ($replaced.Decisions[0].Reason -cne 'UnapprovedDimension') {
        throw 'Unknown subcategory accepted.'
    }
    Write-Host "PASS catalog configured dimension gaps via $Loader"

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
    if ($published.FindingsByObject.Count -ne 0 -or $published.Totals['ScopedNonfinding'] -ne 1 -or $dimensions.Count -ne 2) {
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

# A synthetic inventory supplies configured protocols. Separate protocol
# observations may have their own approval or a fixed catalog policy.
& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $effects = [Collections.Generic.List[string]]::new()
    function Stop-ApprovalFixtureEffect {
        $effects.Add($MyInvocation.InvocationName)
        throw 'Unexpected ambient operation during position approval checks.'
    }
    foreach ($name in 'Get-ADAnalyzerDirectoryCommand', 'Invoke-ADAnalyzerAuthorizedDirectoryRead',
        'Open-ADAnalyzerPopulationSession', 'Get-ADObject', 'Get-ADUser', 'Get-ADGroup', 'Get-ADComputer',
        'Get-ADRootDSE', 'Get-GPO', 'Get-CimInstance', 'Resolve-DnsName', 'New-PSDrive', 'Invoke-WebRequest',
        'Invoke-RestMethod', 'Start-Process', 'Import-Module', 'Get-Content', 'Resolve-Path',
        'Get-ADPrincipalGroupMembership', 'Get-ADUserResultantPasswordPolicy', 'Get-ADDefaultDomainPasswordPolicy') {
        Set-Alias -Name $name -Value Stop-ApprovalFixtureEffect -Scope Local -Force
    }
    try { Get-ADObject } catch { }
    try { Resolve-Path 'approval-probe:blocked' } catch { }
    if (($effects -join '|') -cne 'Get-ADObject|Resolve-Path') { throw 'Approval guard failed.' }
    $effects.Clear()
    $configured = 'playbook.legacy.configured.availability'
    $ssl = 'playbook.legacy.ssl'
    $tls = 'playbook.legacy.tls10.11'
    $trace = [Collections.Generic.List[string]]::new()
    $collections = [Collections.Generic.HashSet[guid]]::new()
    $verifiedCollections = [Collections.Generic.HashSet[guid]]::new()
    $selectorFailures = [Collections.Generic.List[string]]::new()
    $expiredChecks = 0
    $checked = 0
    $cases = @(
        @{ Mode = 'both-approved'; Peer = $ssl }
        @{ Mode = 'missing-check'; Peer = $ssl; Block = 'InventoryCheckMissing' }
        @{ Mode = 'bad-check'; Peer = $ssl; Block = 'InventoryCheckInvalid' }
        @{ Mode = 'expired-at-plan'; Peer = $tls; Block = 'InventoryExpired' }
        @{ Mode = 'expired-before-seal'; Peer = $tls; Block = 'InventoryExpired' }
        @{ Mode = 'expired-after-seal'; Peer = $tls; Block = 'InventoryExpired' }
        @{ Mode = 'expired-between-pages'; Peer = $tls; Block = 'InventoryExpired' }
        @{ Mode = 'unapproved'; Peer = $tls; Block = 'InventoryUnapproved' }
        @{ Mode = 'wrong-version'; Peer = $tls; Block = 'InventoryVersionMismatch' }
        @{ Mode = 'disabled'; Peer = $tls }
        # All of these use the same blocked check and approved SSL peer.
        foreach ($shape in 'stale-subject', 'stale-version', 'no-payload', 'at-limit', 'over-limit',
            'unbound-id', 'case-id', 'invalid-id', 'missing-id', 'peer-subject', 'peer-version', 'cancel') {
            @{ Mode = $shape; Peer = $ssl; Block = 'InventoryCheckMissing' }
        }
    )
    foreach ($sample in $cases) {
        $trace.Clear()
        $mode = $sample.Mode
        $peer = $sample.Peer
        $definition = New-ADAnalyzerDomainProfile -ProfileId 'position-approval' -ScopeId 'test.invalid' -ReaderViewId 'reader' -Templates @(
            $Lookup[$configured], $Lookup[$peer]
        )
        $definition.DomainPolicy.InventorySourceId = 'fixture-inventory'
        $definition.DomainPolicy.InventoryVersion = 3
        $inventory = @{
            SourceId = 'fixture-inventory'
            DomainId = 'test.invalid'
            ScopeId = 'test.invalid'
            Version = 3
            Approved = $true
            ApprovalId = 'synthetic-fixture-only'
            ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(5)
            Checks = @{}
        }
        if ($peer -ceq $ssl) {
            $variants = @('SSL3')
            $inventory.Checks[$ssl] = @{ Parameters = @{ disallowedVariants = @('SSL3') } }
        }
        else { $variants = @('TLS1.0', 'TLS1.1') }
        $inventory.Checks[$configured] = @{ Parameters = @{ disallowedVariants = $variants.Clone() } }
        if ($sample['Block'] -ceq 'InventoryCheckMissing') { $inventory.Checks.Remove($configured) }
        if ($mode -cin 'at-limit', 'over-limit') {
            # Two check summaries and one subject leave 64 context base charges.
            $definition.MaximumRetainedBytes = 2 * 4096 + 2048 + 48 + 2 * 'endpoint'.Length + 64 * 3072
        }
        switch ($mode) {
            'bad-check' { $inventory.Checks[$configured].Parameters.disallowedVariants = @() }
            'expired-at-plan' { $inventory.ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(-1) }
            'unapproved' { $inventory.Approved = $false }
            'wrong-version' { $inventory.Version = 4 }
            'disabled' { $definition.Rules[0].enabled = $false }
        }
        $lateExpiry = $mode -cin 'expired-before-seal', 'expired-after-seal', 'expired-between-pages'
        $projection = if ($sample['Block'] -and -not $lateExpiry) { 'observedProtocols,selectedVariant' }
            else { 'configuredProtocols,observedProtocols,selectedVariant' }
        $state = @{
            Collection = $null; Fresh = $lateExpiry; Discard = $false
            Authorized = $lateExpiry -or -not $sample['Block']; Reads = 0; Excess = $false; Injected = 0
        }
        $issuer = {
            param($request)
            $trace.Add('proof')
            if ($request.Family -cne 'ServiceEndpoint' -or $trace.Count -ne 1 -or
                -not $collections.Add($request.CollectionId)) { throw 'Position proof reused or acquired late.' }
            $state.Collection = $request.CollectionId
            $now = [datetimeoffset]::UtcNow
            # An approved subject and role alone cannot grant inventory approval.
            $grant = @{
                CollectionId = $request.CollectionId
                ProfileId = 'position-approval'
                Family = 'ServiceEndpoint'
                ScopeId = 'test.invalid'
                ReaderViewId = 'reader'
                SourceId = 'synthetic-pages'
                AuthorityId = 'synthetic-contexts'
                CohortId = 'fixture'
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddMinutes(5)
                SubjectIds = @('endpoint')
                PositionContexts = @(
                    @{ SubjectId = 'endpoint'; CheckId = $configured; DefinitionVersion = 1; Context = @{ role = 'listener' } }
                    @{ SubjectId = 'endpoint'; CheckId = $peer; DefinitionVersion = 1; Context = @{ role = 'listener'; observationWindow = 'fixture' } }
                )
            }
            $first = $grant.PositionContexts[0]
            $second = $grant.PositionContexts[1]
            switch ($mode) {
                'expired-before-seal' {
                    if (-not $state.Fresh) { $first.DefinitionVersion = 2 }
                }
                'stale-subject' { $first.SubjectId = 'outside' }
                'stale-version' { $first.DefinitionVersion = 2; [array]::Reverse($grant.PositionContexts) }
                'no-payload' { $grant.PositionContexts[0] = @{ CheckId = $configured } }
                'unbound-id' { $first.CheckId = $tls; [array]::Reverse($grant.PositionContexts) }
                'case-id' { $first.CheckId = $configured.ToUpperInvariant() }
                'invalid-id' { $first.CheckId = ' ' + $configured }
                'missing-id' { $first.Remove('CheckId') }
                'peer-subject' { $second.SubjectId = 'outside' }
                'peer-version' { $second.DefinitionVersion = 2 }
            }
            if ($mode -cin 'at-limit', 'over-limit') {
                $grant.PositionContexts = @($second) + @($first) * (64 + [int]($mode -ceq 'over-limit'))
            }
            if ($state.Discard) { $second.DefinitionVersion = 2 }
            $receipt = $request.Seal($grant)
            if ($mode -ceq 'expired-after-seal' -and -not $state.Fresh) { & $state.Expire }
            if ($mode -ceq 'cancel') { $state.Stop.Cancel() }
            return $receipt
        }.GetNewClosure()
        $pages = {
            param($request)
            $trace.Add('read/' + $request.ContinuationToken)
            if ($state.Collection -ne $request.CollectionId -or $request.Family -cne 'ServiceEndpoint' -or
                $request.ScopeId -cne 'test.invalid' -or $request.ReaderViewId -cne 'reader') {
                throw 'Unexpected position scope.'
            }
            $slot = [int]($null -ne $request.ContinuationToken)
            # Check the outgoing request before the independent reader guard.
            # The fixed TLS check still needs selectedVariant on both pages.
            $expected = if ($state.Authorized) { $projection } else { 'observedProtocols,selectedVariant' }
            $outgoing = $request.RequiredFacts -join ','
            if ($outgoing -cne $expected) { $selectorFailures.Add("$mode/page$slot/$outgoing") }
            if ($slot -and $request.ContinuationToken -cne 'second') { throw 'Changed cursor.' }
            $variant = $variants[$slot]
            $facts = @{ selectedVariant = $variant; observedProtocols = @($variants[-1]) }
            if ($state.Authorized -and $request.RequiredFacts.Contains('configuredProtocols')) {
                $state.Reads++
                $facts.configuredProtocols = @($variants[0])
            }
            elseif (-not $state.Authorized -and $state.Excess) {
                # An unsolicited synthetic value requires no reader access.
                $state.Injected++
                $facts.configuredProtocols = @($variant)
            }
            $row = @{
                Family = 'ServiceEndpoint'
                ScopeId = 'test.invalid'
                ReaderViewId = 'reader'
                SubjectId = 'endpoint'
                EvidenceId = "observed-$variant"
                Qualified = $true
                Dimensions = @{ role = 'listener'; observationWindow = 'fixture'; disallowedVariants = $variant }
                Facts = $facts
            }
            if ($slot -eq 0 -and $variants.Count -eq 2) {
                $reply = $request.ContinueFrom(@($row), 'second', 'synthetic-pages', 'fixture')
                if ($mode -ceq 'expired-between-pages' -and -not $state.Fresh) { & $state.Expire }
                return $reply
            }
            return $request.CompleteFrom(@($row), 'synthetic-pages', 'fixture')
        }.GetNewClosure()
        $options = @{
            CatalogProfile = $definition
            ApprovedInventory = $inventory
            PopulationBindings = @{ ServiceEndpoint = @{
                SourceId = 'synthetic-pages'; AuthorityId = 'synthetic-contexts'; PositionChecks = @($configured, $peer)
            } }
            PageSource = $pages
            PopulationSource = $issuer
        }
        if ($mode -ceq 'disabled') {
            $rejected = $false
            try { $null = (New-ADAnalyzer @options).Assessment.Plan() }
            catch {
                if ($_.Exception.Message -notmatch 'unbound catalog') { throw }
                $rejected = $true
            }
            if (-not $rejected -or $trace.Count -or $effects.Count) { throw 'Disabled check reached collection.' }
            continue
        }
        if ($mode -ceq 'cancel') {
            $state.Stop = [Threading.CancellationTokenSource]::new()
            try {
                $options.PageCancellationToken = $state.Stop.Token
                $cancelled = $false
                try { $null = (New-ADAnalyzer @options).Assessment.ScanReport() }
                catch {
                    if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
                    $cancelled = $true
                }
                if (-not $cancelled -or ($trace -join '|') -cne 'proof' -or $effects.Count) {
                    throw 'Cancelled approval proof reached collection.'
                }
            }
            finally { $state.Stop.Dispose() }
            continue
        }
        if ($lateExpiry) {
            $expiry = $inventory.ExpiresUtc
            $inventory.Exceptions = @(@{
                ScopeId = 'test.invalid'; DomainId = 'test.invalid'; Family = 'ServiceEndpoint'
                CheckId = $peer; RuleId = $peer; DefinitionVersion = 1; SubjectId = 'endpoint'
                Approved = $true; ApprovalId = 'synthetic-peer'; Owner = 'fixture'; Reason = 'expiry control'
                ExpiresUtc = $expiry
                Dimensions = @{ role = 'listener'; observationWindow = 'fixture'; disallowedVariants = 'TLS1.1' }
            })
        }
        $owner = (New-ADAnalyzer @options).Assessment
        $plan = $owner.Plan()
        if ($trace.Count -or $effects.Count -or ($plan.ActiveChecks -join '|') -cne "$configured|$peer" -or
            ($plan.RequiredFacts('ServiceEndpoint') -join ',') -cne $projection) {
            throw "Blocked fields or approval selection changed during planning in $mode."
        }
        if ($lateExpiry) {
            # Start with a proven matching exception. Change only this disposable
            # plan's expiry to simulate crossing the boundary in both directions.
            $before = $owner.Scan($plan)
            if ($effects.Count -or ($trace -join '|') -cne 'proof|read/|read/second' -or
                $state.Reads -ne 2 -or $before.BlockedChecks.Count -or $before.Status -cne 'Complete' -or
                $before.PositionCoverage[$peer].Matched -ne 2 -or $before.ActiveExceptions.Count -ne 1 -or
                $before.ActiveExceptions[0].ApprovalId -cne 'synthetic-peer' -or
                -not [object]::ReferenceEquals($before.ActiveExceptions[0].Finding, $before.Decisions[3])) {
                throw 'The fresh TLS exception control did not match.'
            }
            $flags = [Reflection.BindingFlags]'NonPublic, Instance'
            $domain = $plan.GetType().GetField('Domain', $flags).GetValue($plan)
            $pin = $domain.GetType().GetField('Inventory', $flags).GetValue($domain)
            $setExpiry = $pin.GetType().GetProperty('ExpiresUtc', $flags).GetSetMethod($true)
            $state.Expire = {
                $null = $setExpiry.Invoke($pin, [object[]]@([DateTimeOffset]::MinValue))
                $state.Authorized = $false
            }.GetNewClosure()
            $state.Fresh = $false
        }
        if ($mode -ceq 'expired-before-seal') {
            # Only this disposable Plan's inventory pin crosses the boundary. Both roster windows stay current.
            $pair = $options.Clone()
            $pair.CatalogProfile = $definition.Clone()
            $pair.CatalogProfile.Families = @('Domain', 'ServiceEndpoint')
            $pair.PopulationBindings = $options.PopulationBindings.Clone()
            $pair.PopulationBindings.Domain = @{ SourceId = 'fixture-domain'; AuthorityId = 'domain-contexts' }
            $clock = @{ Arm = ''; Pin = $null; Sealed = $false }
            $events = [Collections.Generic.List[string]]::new()
            $pair.PopulationSource = {
                param($request)
                $events.Add('proof/' + $request.Family)
                if ($request.Family -ceq 'ServiceEndpoint') { return (& $issuer $request) }
                $now = [datetimeoffset]::UtcNow
                $receipt = $request.Seal(@{
                    CollectionId = $request.CollectionId; ProfileId = 'position-approval'; Family = 'Domain'
                    ScopeId = 'test.invalid'; ReaderViewId = 'reader'; SourceId = 'fixture-domain'
                    AuthorityId = 'domain-contexts'; CohortId = 'fixture'; SubjectIds = [string[]]@()
                    ValidFrom = $now.AddMinutes(-1); ValidUntil = $now.AddMinutes(5)
                })
                $clock.Sealed = $true
                if ($clock.Arm -cne 'forward') { $null = $setExpiry.Invoke($clock.Pin, [object[]]@($expiry)) }
                if ($clock.Arm -ceq 'discarded') { return $null }
                if ($clock.Arm -ceq 'thrown') { throw 'Synthetic failure after sealing.' }
                return $receipt
            }.GetNewClosure()
            $pair.PageSource = {
                param($request)
                $events.Add('page/' + $request.Family)
                if ($request.Family -ceq 'Domain') { return $request.CompleteFrom(@(), 'fixture-domain', 'fixture') }
                return (& $pages $request)
            }.GetNewClosure()
            $paired = (New-ADAnalyzer @pair).Assessment
            $intent = $paired.Plan()
            if ($events.Count) { throw 'Pair planning read a family.' }
            $pairDomain = $intent.GetType().GetField('Domain', $flags).GetValue($intent)
            $clock.Pin = $pairDomain.GetType().GetField('Inventory', $flags).GetValue($pairDomain)
            foreach ($arm in 'forward','rewind','discarded','thrown','fresh') {
                $clock.Arm = $arm
                $clock.Sealed = $false
                $state.Authorized = $state.Fresh = $arm -ceq 'fresh'
                $state.Reads = 0
                $trace.Clear()
                $events.Clear()
                $at = if ($state.Fresh) { $expiry } else { [datetimeoffset]::MinValue }
                $null = $setExpiry.Invoke($clock.Pin, [object[]]@($at))
                $capture = $paired.Collect($intent)
                $null = $setExpiry.Invoke($clock.Pin, [object[]]@($expiry))
                $answer = $paired.Evaluate($intent, $capture)
                if (!$verifiedCollections.Add($capture.CollectionId) -or $capture.CollectionId -eq [guid]::Empty) {
                    throw 'Replay of an earlier collection.'
                }
                $expectedPopulation = if ($arm -cin 'discarded','thrown') { 'Limited' } else { 'Complete' }
                if (!$clock.Sealed -or ($events -join '|') -cne 'proof/Domain|proof/ServiceEndpoint|page/Domain|page/ServiceEndpoint|page/ServiceEndpoint' -or
                    ($trace -join '|') -cne 'proof|read/|read/second' -or $effects.Count -or
                    $answer.PopulationCoverage -cne $expectedPopulation -or $answer.Decisions.Count -ne 4 -or
                    $answer.Decisions[3].Outcome -cne 'Finding' -or $answer.Decisions[3].EvidenceId -cne 'observed-TLS1.1') {
                    throw "Unexpected approval boundary calls or peer result for $arm."
                }
                if ($answer.PositionCoverage[$peer].Reason -cne 'Complete' -or $answer.PositionCoverage[$peer].Matched -ne 2) {
                    $selectorFailures.Add("$arm/independent-context")
                }
                if ($state.Fresh) {
                    if ($answer.Status -cne 'Complete' -or $answer.ActiveExceptions.Count -ne 1 -or $state.Reads -ne 2) {
                        throw 'An earlier collection changed a fresh admission.'
                    }
                }
                elseif ($state.Reads -or $answer.ActiveExceptions.Count -or $answer.Status -cne 'Limited' -or
                    $answer.BlockedChecks[$configured] -cne 'InventoryExpired' -or
                    $answer.PositionCoverage[$configured].Reason -cne 'InventoryExpired' -or
                    $answer.Decisions[0].Reason -cne 'InventoryExpired' -or $answer.Decisions[2].Reason -cne 'InventoryExpired') {
                    $selectorFailures.Add("$arm/approval-revived")
                }
            }
            $state.Fresh = $false
        }
        # Mutating the caller's approval map cannot change the bound plan.
        $inventory.ExpiresUtc = [datetimeoffset]::UtcNow.AddDays(1)
        $inventory.Checks.Clear()
        $inventory.Approved = $true
        $inventory.Version = 3
        $expectedTrace = if ($peer -ceq $ssl) { 'proof|read/' } else { 'proof|read/|read/second' }
        $peerFailure = if ($mode -cin 'unbound-id', 'case-id', 'invalid-id', 'missing-id', 'peer-subject', 'peer-version') {
            'PositionCoverageUnverified'
        } elseif ($mode -ceq 'over-limit') { 'PositionBudgetExhausted' }
        foreach ($route in 'ScanReport', 'Collect', 'Replay') {
            $reason = $sample['Block']
            if ($route -cne 'Replay') { $trace.Clear() }
            if ($lateExpiry -and $route -cne 'Replay') {
                $null = $setExpiry.Invoke($pin, [object[]]@($expiry))
                $state.Authorized = $true
                $state.Reads = 0
                $state.Excess = $route -ceq 'Collect'
                $state.Injected = 0
                if ($mode -ceq 'expired-before-seal') { & $state.Expire }
            }
            if ($route -ceq 'ScanReport') { $report = $owner.ScanReport() }
            else {
                if ($route -ceq 'Collect') { $sealed = $owner.Collect($plan) }
                $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Evaluate($plan, $sealed))
            }
            $result = $report.Evaluation
            $count = $variants.Count
            $blocked = $null -ne $reason
            $status = if ($blocked) { 'Limited' } else { 'Complete' }
            if ($effects.Count -or ($trace -join '|') -cne $expectedTrace -or
                $result.Evidence.CollectionId -ne $state.Collection -or $result.Evidence.PagesAttempted -ne $count -or
                $result.Evidence.Observed -ne $count -or $result.PopulationCoverage -cne 'Complete' -or
                $result.Evidence.FamilyStatus['ServiceEndpoint'] -cne 'Terminal' -or
                $result.Evidence.EstimatedBytes -gt $result.Evidence.RetainedByteLimit -or
                $result.Evidence.Population['ServiceEndpoint'].Matched -ne 1 -or $result.Status -cne $status -or
                $result.Decisions.Count -ne (2 * $count) -or $result.PositionCoverage.Count -ne 2 -or
                $result.BlockedChecks.Count -ne [int]$blocked -or $result.DimensionGaps.Count -or
                $report.FindingsByObject.Count -ne 1 -or $report.FindingsByObject[0].Findings.Count -ne (2 - [int]$blocked)) {
                throw "Approval result or acquisition changed in $mode/$route."
            }
            foreach ($key in $configured, $peer) {
                $proof = $result.PositionCoverage[$key]
                $affected = $blocked -and $key -ceq $configured
                if ($proof.Observed -ne $count -or $proof.Replayed -ne 0) { throw "Wrong positions $mode/$route/$key." }
                if ($affected -or $peerFailure) {
                    $expectedReason = if ($affected) { $reason } else { $peerFailure }
                    if (($affected -and $result.BlockedChecks[$key] -cne $reason) -or $proof.Reason -cne $expectedReason -or
                        $null -ne $proof.Expected -or $null -ne $proof.Matched -or
                        $null -ne $proof.Missing -or $null -ne $proof.Unexpected) {
                        throw "Invalid proof disposition in $mode/$route/$key ($($proof.Reason))."
                    }
                }
                elseif ($proof.Reason -cne 'Complete' -or $proof.Expected -ne $count -or
                    $proof.Matched -ne $count -or $proof.Missing -ne 0 -or $proof.Unexpected -ne 0) {
                    throw "Approved peer lost coverage in $mode/$route ($($proof.Reason))."
                }
                for ($i = 0; $i -lt $count; $i++) {
                    $decision = $result.Decisions[2 * $i + [int]($key -ceq $peer)]
                    $hit = if ($key -ceq $configured) { $i -eq 0 } else { $i -eq $count - 1 }
                    $verdict = if ($affected) { 'Unknown' } elseif ($hit) { 'Finding' } else { 'ScopedNonfinding' }
                    if ($decision.CheckId -cne $key -or $decision.SubjectId -cne 'endpoint' -or
                        $decision.DefinitionVersion -ne 1 -or $decision.Outcome -cne $verdict -or
                        $decision.Dimensions['disallowedVariants'] -cne $variants[$i] -or
                        $decision.Dimensions['role'] -cne 'listener' -or
                        ($affected -and ($decision.Reason -cne $reason -or $null -ne $decision.EvidenceId)) -or
                        (-not $affected -and $decision.EvidenceId -cne ('observed-' + $variants[$i]))) {
                        throw "Wrong approval decision in $mode/$route/$key/$i."
                    }
                }
            }
            if ($mode -ceq 'missing-check') { $single = $result.Evidence.EstimatedResultBytes }
            if ($mode -cin 'stale-subject', 'stale-version', 'no-payload', 'at-limit' -and
                $result.Evidence.EstimatedResultBytes -ne $single) { throw "Blocked context was retained in $mode." }
            if ($peerFailure) {
                $peerBytes = 3072 + 8 * ($peer.Length + 'endpoint'.Length) + 1536 * 3
                if ($result.Evidence.EstimatedResultBytes -ne ($single - $peerBytes)) {
                    throw "Rejected position proof retained a partial context in $mode."
                }
            }
            if ($route -ceq 'Collect') { $fresh = $result }
            if ($route -ceq 'Replay' -and (-not [object]::ReferenceEquals($fresh.Evidence, $result.Evidence) -or
                $fresh.PositionCoverage[$peer].Reason -cne $result.PositionCoverage[$peer].Reason -or
                $fresh.Decisions[1].EvidenceId -cne $result.Decisions[1].EvidenceId)) {
                throw 'Replay replaced the sealed evidence or rewrote the original result.'
            }
            if ($lateExpiry) {
                if ($result.ActiveExceptions.Count) { throw 'An expired inventory annotated the peer finding.' }
                $permitted = [int]($mode -ceq 'expired-between-pages')
                if ($state.Reads -ne $permitted -or $state.Injected -ne ([int]$state.Excess * (2 - $permitted)) -or
                    $state.Authorized -or
                    ($plan.RequiredFacts('ServiceEndpoint') -join ',') -cne $projection) {
                    throw "Reader authority or immutable plan changed in $mode/$route."
                }
                # An Unknown decision does not prove the rejected data stayed out of sealed rows.
                $rows = $result.Evidence.GetType().GetField('Rows', $flags).GetValue($result.Evidence)
                for ($i = 0; $i -lt 2; $i++) {
                    $arguments = [object[]]@('configuredProtocols', $null)
                    $retained = $rows[$i].GetType().GetMethod('TryRead', $flags).Invoke($rows[$i], $arguments)
                    if ($retained -ne ($i -lt $permitted)) { $selectorFailures.Add("$mode/$route/retained-$i") }
                }
                $expiredChecks++
            }
            else { $checked++ }
        }
        if ($lateExpiry) {
            # An invalid active peer version discards position proof only. A
            # subsequent rewind must not let either collection reuse the inventory.
            $state.Discard = $true
            $trace.Clear()
            $discarded = $owner.Scan($plan)
            if ($effects.Count -or ($trace -join '|') -cne 'proof|read/|read/second' -or
                $discarded.PopulationCoverage -cne 'Complete' -or $discarded.ActiveExceptions.Count -or
                $discarded.BlockedChecks[$configured] -cne 'InventoryExpired' -or
                $discarded.PositionCoverage[$peer].Reason -cne 'PositionCoverageUnverified' -or
                $null -ne $discarded.PositionCoverage[$peer].Expected) { throw 'Unverified peer control changed.' }
            $null = $setExpiry.Invoke($pin, [object[]]@($expiry))
            $trace.Clear()
            $failures = [Collections.Generic.List[string]]::new()
            foreach ($original in $fresh, $discarded) {
                $again = $owner.Evaluate($plan, $original.Evidence)
                $proof = $again.PositionCoverage[$peer]
                if ($trace.Count -or $effects.Count -or $before.ActiveExceptions.Count -ne 1 -or
                    -not [object]::ReferenceEquals($original.Evidence, $again.Evidence) -or
                    $again.PopulationCoverage -cne 'Complete' -or $original.ActiveExceptions.Count -or
                    $proof.Reason -cne $original.PositionCoverage[$peer].Reason -or
                    $proof.Expected -ne $original.PositionCoverage[$peer].Expected -or
                    $proof.Matched -ne $original.PositionCoverage[$peer].Matched -or
                    $again.Decisions[3].Outcome -cne 'Finding' -or $again.Decisions[3].EvidenceId -cne 'observed-TLS1.1') {
                    throw 'Rewind changed acquisition, sealed evidence or the independent finding.'
                }
                if ($again.ActiveExceptions.Count) { $failures.Add($proof.Reason + '/Exception') }
                if ($again.BlockedChecks.Count -ne 1 -or $again.BlockedChecks[$configured] -cne 'InventoryExpired' -or
                    $again.PositionCoverage[$configured].Reason -cne 'InventoryExpired' -or
                    $null -ne $again.PositionCoverage[$configured].Expected -or
                    $again.Decisions[0].Outcome -cne 'Unknown' -or $again.Decisions[0].Reason -cne 'InventoryExpired' -or
                    $null -ne $again.Decisions[0].EvidenceId -or $again.Status -cne 'Limited' -or
                    $again.Decisions[2].Outcome -cne 'Unknown' -or $again.Decisions[2].Reason -cne 'InventoryExpired' -or
                    $null -ne $again.Decisions[2].EvidenceId) { $failures.Add($proof.Reason + '/Check') }
            }
            if ($failures.Count) {
                $selectorFailures.Add("$mode/rewind/$($failures -join ',')")
            }
        }
    }
    if ($selectorFailures.Count) { throw "Unsafe catalog projection or replay via $Loader ($($selectorFailures -join '; '))." }
    if ($expiredChecks -ne 9) { throw 'Incomplete expiry control.' }
    if ($verifiedCollections.Count -ne 5) { throw 'Missing expiry boundary collection.' }
    Write-Host "PASS inventory expiry across five collection and receipt controls via $Loader"
    Write-Host "PASS catalog field selection at expiry and continuation via $Loader"
    Write-Host "PASS catalog independent positions after approval expiry via $Loader"
    if ($checked -ne 51 -or $collections.Count -ne (47 + 5) -or $effects.Count) { throw 'Incomplete position approval controls.' }
    Write-Host "PASS catalog position approval isolation, 51 evaluations via $Loader"
} $lookup $Loader

# Compare independently approved service contexts with the sealed scan, including an absent role.
& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $effects = [Collections.Generic.List[string]]::new()
    function Stop-CatalogPositionEffect {
        $effects.Add($MyInvocation.InvocationName)
        throw 'Unexpected ambient operation during position reconciliation.'
    }
    foreach ($name in 'Get-ADAnalyzerDirectoryCommand', 'Invoke-ADAnalyzerAuthorizedDirectoryRead',
        'Open-ADAnalyzerPopulationSession', 'Get-ADObject', 'Get-ADUser', 'Get-ADGroup', 'Get-ADComputer',
        'Get-ADRootDSE', 'Get-GPO', 'Get-CimInstance', 'Resolve-DnsName', 'New-PSDrive', 'Invoke-WebRequest',
        'Invoke-RestMethod', 'Start-Process', 'Import-Module', 'Get-Content', 'Resolve-Path') {
        Set-Alias -Name $name -Value Stop-CatalogPositionEffect -Scope Local -Force
    }
    try { Get-ADObject } catch { }
    try { Resolve-Path 'position-probe:blocked' } catch { }
    if (($effects -join '|') -cne 'Get-ADObject|Resolve-Path') { throw 'Position guard failed.' }
    $effects.Clear()

    $id = 'playbook.weak.cipher.configured.availability'
    $profile = @{
        ProfileId = 'positions'
        ScopeId = 'approved'
        ReaderViewId = 'reader'
        Families = @('ServiceEndpoint')
        Rules = @($Lookup[$id])
    }
    $plain = (New-ADAnalyzer -CatalogProfile $profile).Assessment
    $plainPlan = $plain.Plan()
    $state = @{
        Id = $id
        Projection = $plainPlan.RequiredFacts('ServiceEndpoint') -join ','
        Trace = [Collections.Generic.List[string]]::new()
        Collections = [Collections.Generic.HashSet[guid]]::new()
        Collection = $null
        Mode = 'initial'
    }
    # Both closures capture this block's state explicitly. The issuer never examines the pages.
    $issuer = {
        param($request)
        $state.Trace.Add('proof')
        if ($state.Trace.Count -ne 1 -or $request.Family -cne 'ServiceEndpoint' -or
            -not $state.Collections.Add($request.CollectionId)) { throw 'Late, repeated or wrong position request.' }
        $state.Collection = $request.CollectionId
        $now = [datetimeoffset]::UtcNow
        $grant = @{
            CollectionId = $request.CollectionId
            ProfileId = 'positions'
            Family = 'ServiceEndpoint'
            ScopeId = 'approved'
            ReaderViewId = 'reader'
            SourceId = 'source'
            AuthorityId = 'issuer'
            CohortId = 'snapshot'
            ValidFrom = $now.AddMinutes(-1)
            ValidUntil = $now.AddMinutes(5)
            SubjectIds = @('S')
            PositionContexts = @(
                @{SubjectId = 'S'; CheckId = $state.Id; DefinitionVersion = 1; Context = @{role = 'A'; protocol = 'P'}}
                @{SubjectId = 'S'; CheckId = $state.Id; DefinitionVersion = 1; Context = @{protocol = 'P'; role = 'B'}}
            )
        }
        switch ($state.Mode) {
            'omitted' { $grant.Remove('PositionContexts') }
            'null' { $grant.PositionContexts = $null }
            'duplicate' { $grant.PositionContexts[1].Context.role = 'A' }
            'wrongCheck' { $grant.PositionContexts[1].CheckId = 'not-active' }
            'wrongVersion' { $grant.PositionContexts[1].DefinitionVersion = 2 }
            'wrongSubject' { $grant.PositionContexts[1].SubjectId = 'outside' }
            'extraAxis' { $grant.PositionContexts[1].Context.disallowedVariants = 'DES' }
            'missingAxis' { $grant.PositionContexts[1].Context.Remove('protocol') }
            'expired' { $grant.ValidUntil = $now.AddSeconds(-1) }
            'hidden' { $grant.SubjectIds += 'hidden'; $grant.PositionContexts[1].SubjectId = 'hidden' }
            'emptySet' { $grant.PositionContexts = @() }
            'emptyRoster' { $grant.SubjectIds = @(); $grant.PositionContexts = @() }
            'duplicateRoster' { $grant.SubjectIds = @('S', 'S') }
        }
        $receipt = $request.Seal($grant)
        if ($state.Mode -ceq '20') { $state.OldReceipt = $receipt }
        if ($state.Mode -ceq 'discarded') { return $null }
        if ($state.Mode -ceq 'staleReceipt') { return $state.OldReceipt }
        if ($state.Mode -ceq 'afterSeal') { throw 'Synthetic issuer failure after capture.' }
        if ($null -ne $grant['PositionContexts'] -and $grant['PositionContexts'].Count -gt 1) {
            $grant.PositionContexts[1].Context.role = 'C'
            $grant.PositionContexts[0].SubjectId = 'changed'
            $grant.PositionContexts[1] = $null
        }
        if ($state.Mode -ceq 'cancel') { $state.Stop.Cancel() }
        return $receipt
    }.GetNewClosure()
    $reader = {
        param($request)
        $state.Trace.Add('page/' + $request.ContinuationToken)
        if ($request.CollectionId -ne $state.Collection -or $request.Family -cne 'ServiceEndpoint' -or
            $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader' -or
            ($request.RequiredFacts -join ',') -cne $state.Projection) {
            throw 'Position proof changed the provider request.'
        }
        if ($null -eq $request.ContinuationToken) {
            if ($state.Split) { return $request.ContinueFrom($state.First, 'tail', 'source', 'snapshot') }
            return $request.CompleteFrom($state.First, 'source', 'snapshot')
        }
        if ($request.ContinuationToken -cne 'tail' -or -not $state.Split) { throw 'Unexpected position cursor.' }
        if ($state.Mode -ceq 'deny') { return $request.Denied() }
        if ($state.Mode -ceq 'cohort') { return $request.CompleteFrom($state.Last, 'source', 'changed') }
        return $request.CompleteFrom($state.Last, 'source', 'snapshot')
    }.GetNewClosure()

    $rows = @{}
    foreach ($role in 'A', 'B', 'C') {
        $rows[$role] = @(foreach ($variant in 'DES', '3DES', 'RC4') {
            @{
                Family = 'ServiceEndpoint'
                SubjectId = 'S'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                Qualified = $true
                EvidenceId = "$role/P/$variant"
                Dimensions = @{role = $role; protocol = 'P'; disallowedVariants = $variant}
                Facts = @{configuredCiphers = @('DES'); selectedVariant = $variant}
            }
        })
    }
    $both = $rows.A + $rows.B
    $reverse = $both.Clone()
    [array]::Reverse($reverse)
    $unknown = $both.Clone()
    $unknown[0] = $both[0].Clone()
    $unknown[0].Facts = @{selectedVariant = 'DES'}
    $partial = $both.Clone()
    $partial[5] = $both[5].Clone()
    $partial[5].Dimensions = @{role = 'B'; protocol = 'P'}
    $aliasRow = $both[0].Clone()
    $aliasRow.Dimensions = $both[0].Dimensions.Clone()
    $aliasRow.Dimensions.other = 'same-projected-position'

    $cases = @(
        @{Mode = '20'; Rows = $rows.A; Missing = 3}
        @{Mode = '21'; Rows = $both; Split = 3}
        @{Mode = '22'; Rows = $rows.A; Split = 1; Missing = 3}
        @{Mode = '23'; Rows = $rows.A + $rows.C; Split = 3; Missing = 3; Extra = 3}
        @{Mode = '24'; Rows = $rows.A + $rows.A; Split = 3; Missing = 3; Replay = 3}
        @{Mode = '25'; Rows = $reverse}
        @{Mode = 'local'; Rows = $rows.A + $rows.A; Missing = 3; Replay = 3}
        @{Mode = 'projected'; Rows = $both + @($aliasRow); Split = 6; Replay = 1}
        @{Mode = 'unknown'; Rows = $unknown}
        @{Mode = 'partial'; Rows = $partial; Missing = 1}
        @{Mode = 'hidden'; Rows = $rows.A; Missing = 3}
        @{Mode = 'noRows'; Rows = @(); Missing = 6}
        @{Mode = 'emptySet'; Rows = $rows.A; Extra = 3}
        @{Mode = 'emptyRoster'; Rows = @()}
        @{Mode = 'deny'; Rows = $both; Split = 3; Missing = 3}
        @{Mode = 'exact'; Rows = $both; Split = 3}
        @{Mode = 'short'; Rows = $both; Split = 3; Missing = 3}
        @{Mode = 'proofShort'; Rows = @()}
        foreach ($rejection in 'discarded', 'staleReceipt', 'afterSeal', 'duplicateRoster') {
            # Empty pages isolate the cost of the captured but rejected proof.
            @{Mode = $rejection; Rows = @(); Unverified = $true; Rejected = $true}
        }
        foreach ($invalid in 'omitted', 'null', 'duplicate', 'wrongCheck', 'wrongVersion',
            'wrongSubject', 'extraAxis', 'missingAxis', 'expired', 'cohort') {
            @{Mode = $invalid; Rows = $both; Unverified = $true; Split = 3}
        }
    )
    $contextBytes = 3072 + 8 * ($id.Length + 1) + 1536 * 3
    $ceiling = 0
    $checks = 0
    foreach ($shape in $cases) {
        $mode = $shape.Mode
        $state.Mode = $mode
        $state.Trace.Clear()
        $state.First = $shape.Rows
        $state.Last = @()
        $take = [int]$shape['Split']
        $state.Split = $take -gt 0
        if ($take) {
            $state.First = [object[]]$shape.Rows[0..($take - 1)]
            $state.Last = [object[]]$shape.Rows[$take..($shape.Rows.Count - 1)]
        }
        $settings = @{
            CatalogProfile = $profile.Clone()
            PopulationBindings = @{ServiceEndpoint = @{SourceId = 'source'; AuthorityId = 'issuer'; PositionChecks = @($id)}}
            PopulationSource = $issuer
            PageSource = $reader
        }
        if ($mode -cin 'exact', 'short') {
            if (-not $ceiling) { throw 'Missing position budget control.' }
            $settings.CatalogProfile.MaximumRetainedBytes = [int]($ceiling - [int]($mode -ceq 'short'))
        }
        if ($mode -ceq 'proofShort') {
            # Fixed check, summary and subject S. The second context is one byte too large.
            $settings.CatalogProfile.MaximumRetainedBytes = 4096 + 2048 + 50 + 2 * $contextBytes - 1
        }
        $owner = (New-ADAnalyzer @settings).Assessment
        $plan = $owner.Plan()
        $settings.PopulationBindings.ServiceEndpoint.PositionChecks[0] = 'changed-after-plan'
        if ($state.Trace.Count -or $plan.PopulationBindings['ServiceEndpoint'].PositionChecks[0] -cne $id) {
            throw 'Position planning dispatched or retained the input binding.'
        }
        $end = switch ($mode) {
            'deny' { 'Denied' }
            'short' { 'AllocationBudgetExhausted' }
            default { 'Terminal' }
        }
        $accepted = $shape.Rows
        if ($end -cne 'Terminal') { $accepted = $state.First }
        $control = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($plain.Scan($plainPlan, $accepted))
        if ($mode -cmatch '^2[0-5]$' -and ($control.Evaluation.Status -cne 'Complete' -or
            $control.Evaluation.DimensionGaps.Count -ne 0 -or $control.Evaluation.PopulationCoverage -cne 'Limited')) {
            throw "Unbound control drift in position case $mode."
        }
        $missing = [int]$shape['Missing']
        $extra = [int]$shape['Extra']
        $replay = [int]$shape['Replay']
        $expected = if ($mode -cin 'emptySet', 'emptyRoster') { 0 } else { 6 }
        $observed = $accepted.Count - $replay - [int]($mode -ceq 'partial')
        $duplicates = if ($mode -ceq 'projected') { 0 } else { $replay }
        $trace = if ($take) { 'proof|page/|page/tail' } else { 'proof|page/' }
        $population = if ($shape['Rejected'] -or
            $mode -cin 'expired', 'cohort', 'hidden', 'noRows', 'deny', 'short', 'proofShort') {
            'Limited'
        } else { 'Complete' }
        $reason = if ($shape['Unverified']) { 'PositionCoverageUnverified' }
            elseif ($mode -ceq 'proofShort') { 'PositionBudgetExhausted' }
            elseif ($end -cne 'Terminal') { $end }
            elseif ($missing -or $extra) { 'PositionMismatch' }
            else { 'Complete' }
        $status = if ($mode -cin '21', '25', 'projected', 'exact') { 'Complete' } else { 'Limited' }
        $gaps = [int]($missing -gt 0 -and $mode -cnotin 'hidden', 'noRows')
        foreach ($route in 'ScanReport', 'Collect', 'Reevaluate') {
            if ($route -cne 'Reevaluate') { $state.Trace.Clear() }
            if ($route -ceq 'ScanReport') {
                $report = $owner.ScanReport()
            }
            else {
                if ($route -ceq 'Collect') { $sealed = $owner.Collect($plan) }
                $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Evaluate($plan, $sealed))
            }
            $result = $report.Evaluation
            $evidence = $result.Evidence
            $proof = $result.PositionCoverage[$id]
            if ($effects.Count -or ($state.Trace -join '|') -cne $trace -or
                $evidence.CollectionId -ne $state.Collection -or $evidence.PagesAttempted -ne (1 + [int]$state.Split) -or
                $evidence.FamilyStatus['ServiceEndpoint'] -cne $end -or $result.PopulationCoverage -cne $population -or
                $result.Status -cne $status -or $result.PositionCoverage.Count -ne 1 -or $proof.Reason -cne $reason -or
                $proof.Observed -ne $observed -or $proof.Replayed -ne $replay -or
                $evidence.DuplicateObservations -ne $duplicates -or $evidence.Observed -ne ($accepted.Count - $duplicates) -or
                $evidence.EstimatedBytes -gt $evidence.RetainedByteLimit -or $result.DimensionGaps.Count -ne $gaps) {
                throw "Position coverage changed in $mode/$route ($($proof.Reason), $($result.Status), $($evidence.Observed))."
            }
            if ($shape['Unverified'] -or $mode -ceq 'proofShort') {
                if ($null -ne $proof.Expected -or $null -ne $proof.Matched -or
                    $null -ne $proof.Missing -or $null -ne $proof.Unexpected) {
                    throw "Unverified position denominator in $mode/$route."
                }
                if ($shape['Rejected']) {
                    $peak = 4096 + 2048 + 50 + 2 * $contextBytes
                    if ($mode -ceq 'duplicateRoster') { $peak = 4096 + 2048 + 2 * 50 }
                    if ($null -ne $evidence.Population['ServiceEndpoint'].Expected -or
                        $evidence.EstimatedResultBytes -ne 4096 -or
                        $evidence.EstimatedCollectionPeakBytes -ne $peak -or
                        $evidence.EstimatedBytes -ne $evidence.EstimatedCollectionPeakBytes) {
                        throw "The discarded proof was retained or its peak vanished in $mode/$route."
                    }
                }
            }
            elseif ($proof.Expected -ne $expected -or $proof.Matched -ne ($expected - $missing) -or
                $proof.Missing -ne $missing -or $proof.Unexpected -ne $extra) {
                throw "Wrong position difference in $mode/$route."
            }
            if ($gaps) {
                $gap = $result.DimensionGaps[0]
                if ($gap.Family -cne 'ServiceEndpoint' -or $gap.SubjectId -cne 'S' -or $gap.CheckId -cne $id -or
                    $gap.Context.Count -ne 2 -or $gap.Context['role'] -cne 'B' -or $gap.Context['protocol'] -cne 'P' -or
                    $gap.ExpectedPositions -ne 3 -or $gap.ObservedPositions -ne (3 - $missing) -or
                    $gap.MissingPositions -ne $missing) { throw "Wrong missing context in $mode/$route." }
            }
            if ($control.Evaluation.PositionCoverage.Count -or $result.Decisions.Count -ne ($accepted.Count - $replay) -or
                $result.Decisions.Count -ne $control.Evaluation.Decisions.Count -or $report.Totals.Count -ne $control.Totals.Count -or
                $report.FindingsByObject.Count -ne $control.FindingsByObject.Count) {
                throw "Position accounting changed the observed report in $mode/$route."
            }
            foreach ($key in $control.Totals.Keys) {
                if ($report.Totals[$key] -ne $control.Totals[$key]) { throw "Changed $key count in $mode/$route." }
            }
            for ($i = 0; $i -lt $result.Decisions.Count; $i++) {
                $actual = $result.Decisions[$i]
                $prior = $control.Evaluation.Decisions[$i]
                $sourceRow = $accepted[$i]
                if ($actual.Family -cne 'ServiceEndpoint' -or $actual.SubjectId -cne 'S' -or
                    $actual.CheckId -cne $id -or $actual.DefinitionVersion -ne 1 -or
                    $actual.Outcome -cne $prior.Outcome -or $actual.Reason -cne $prior.Reason -or
                    $actual.EvidenceId -cne $prior.EvidenceId -or $actual.Dimensions.Count -ne $prior.Dimensions.Count -or
                    $actual.Dimensions['role'] -cne $sourceRow.Dimensions.role -or $actual.Dimensions['protocol'] -cne 'P' -or
                    $actual.Dimensions.ContainsKey('disallowedVariants') -ne $sourceRow.Dimensions.ContainsKey('disallowedVariants') -or
                    ($sourceRow.Dimensions.ContainsKey('disallowedVariants') -and
                        $actual.Dimensions['disallowedVariants'] -cne $sourceRow.Dimensions['disallowedVariants'])) {
                    throw "Wrong projected decision in $mode/$route at $i."
                }
            }
            if ($report.FindingsByObject.Count -and
                ($report.FindingsByObject[0].SubjectId -cne 'S' -or
                 ($report.FindingsByObject[0].Findings.EvidenceId -join '|') -cne
                    ($control.FindingsByObject[0].Findings.EvidenceId -join '|'))) {
                throw "Position proof changed grouped findings in $mode/$route."
            }
            if ($mode -ceq 'unknown' -and ($result.Decisions[0].Outcome -cne 'Unknown' -or $proof.Matched -ne 6)) {
                throw 'A missing fact erased its position.'
            }
            if ($mode -ceq '21') { $ceiling = [int]$evidence.EstimatedBytes }
            if ($mode -ceq 'exact' -and $evidence.EstimatedBytes -ne $ceiling) { throw 'Position budget drift.' }
            if ($mode -ceq 'omitted' -and ($ceiling - $evidence.EstimatedBytes) -ne (2 * $contextBytes)) {
                throw 'Sparse position contexts were retained without a reservation.'
            }
            $checks++
        }
    }

    $state.Trace.Clear()
    $bare = $owner.Scan($plan, $both)
    if ($state.Trace.Count -or $bare.Status -cne 'Limited' -or $bare.Decisions.Count -ne 6 -or
        $bare.PositionCoverage[$id].Reason -cne 'PositionCoverageUnverified' -or
        $null -ne $bare.PositionCoverage[$id].Expected) { throw 'Bare input acquired a position claim.' }

    $settings.PopulationBindings.ServiceEndpoint.PositionChecks = @('not-active')
    $rejected = $false
    try { $null = (New-ADAnalyzer @settings).Assessment.Plan() }
    catch {
        if ($_.Exception.Message -notmatch 'unbound catalog') { throw }
        $rejected = $true
    }
    if (-not $rejected -or $state.Trace.Count) { throw 'An inactive position check reached collection.' }
    $settings.PopulationBindings.ServiceEndpoint.PositionChecks = @($id)
    $state.Mode = 'cancel'
    $state.Stop = [Threading.CancellationTokenSource]::new()
    try {
        $settings.PageCancellationToken = $state.Stop.Token
        $aborted = (New-ADAnalyzer @settings).Assessment
        $cancelled = $false
        try { $null = $aborted.ScanReport() }
        catch {
            if ($_.Exception.GetBaseException() -isnot [OperationCanceledException]) { throw }
            $cancelled = $true
        }
        if (-not $cancelled -or ($state.Trace -join '|') -cne 'proof') {
            throw 'Cancellation after sealing the position proof dispatched a page.'
        }
    }
    finally { $state.Stop.Dispose() }
    if ($effects.Count -or $checks -ne 96 -or $state.Collections.Count -ne 65) {
        throw 'Incomplete or effectful position proof.'
    }
    Write-Host "PASS catalog independent position coverage, 96 evaluations via $Loader"

    # One populated variant can imply a legacy gap. An unverified binding cannot
    # establish that denominator, even when the subject roster is independently complete.
    $state.Trace.Clear()
    $settings = @{
        CatalogProfile = $profile.Clone()
        PopulationBindings = @{ServiceEndpoint = @{SourceId = 'source'; AuthorityId = 'issuer'; PositionChecks = @($id)}}
        PopulationSource = $issuer
        PageSource = $reader
    }
    $owner = (New-ADAnalyzer @settings).Assessment
    $plan = $owner.Plan()
    $state.Mode = 'omitted'
    $state.First = @($rows.A[0])
    $state.Split = $false
    $legacy = $plain.Scan($plainPlan, $state.First)
    if ($legacy.PositionCoverage.Count -or $legacy.DimensionGaps.Count -ne 1 -or
        $legacy.DimensionGaps[0].ExpectedPositions -ne 3 -or $legacy.DimensionGaps[0].ObservedPositions -ne 1 -or
        $legacy.DimensionGaps[0].MissingPositions -ne 2) { throw 'Legacy selector gap changed.' }
    $bare = $owner.Scan($plan, $state.First)
    $paged = $owner.ScanReport().Evaluation
    if ($effects.Count -or ($state.Trace -join '|') -cne 'proof|page/' -or $paged.PopulationCoverage -cne 'Complete') {
        throw 'Unexpected position proof dispatch or subject coverage.'
    }
    foreach ($single in $bare, $paged) {
        $proof = $single.PositionCoverage[$id]
        if ($single.Status -cne 'Limited' -or $single.Decisions.Count -ne 1 -or
            $single.Decisions[0].Outcome -cne 'Finding' -or $single.DimensionGaps.Count -or
            $proof.Reason -cne 'PositionCoverageUnverified' -or $proof.Observed -ne 1 -or
            $null -ne $proof.Expected -or $null -ne $proof.Matched -or
            $null -ne $proof.Missing -or $null -ne $proof.Unexpected) {
            throw 'An unverified position proof gained an inferred denominator.'
        }
    }
    Write-Host "PASS catalog unverified selector gap via $Loader"

    # A value outside an allowed list is still unexpected, including its replay.
    $other = $rows.A[0].Clone()
    $other.Dimensions = $other.Dimensions.Clone()
    $other.Dimensions.disallowedVariants = 'unlisted'
    $other.Facts = @{configuredCiphers = @('DES'); selectedVariant = 'unlisted'}
    $state.Mode = 'unlisted'
    $state.Trace.Clear()
    $state.First = $both + @($other, $other)
    $result = $owner.ScanReport().Evaluation
    $proof = $result.PositionCoverage[$id]
    if ($effects.Count -or ($state.Trace -join '|') -cne 'proof|page/' -or $result.PopulationCoverage -cne 'Complete' -or
        $result.Status -cne 'Limited' -or $result.DimensionGaps.Count -or $result.Decisions.Count -ne 7 -or
        $result.Decisions[6].Outcome -cne 'Unknown' -or $result.Decisions[6].Reason -cne 'UnapprovedDimension' -or
        $proof.Reason -cne 'PositionMismatch' -or $proof.Expected -ne 6 -or $proof.Observed -ne 7 -or
        $proof.Matched -ne 6 -or $proof.Missing -ne 0 -or $proof.Unexpected -ne 1 -or $proof.Replayed -ne 1) {
        throw 'A list selector hid an unapproved observed variant.'
    }
    Write-Host "PASS catalog unapproved list selector via $Loader"
} $lookup $Loader

# Synthetic request-bound policy evidence. No directory trust or population closure is implied.
& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $lookups = [Collections.Generic.List[string]]::new()
    function Stop-PolicyLookup {
        $lookups.Add($MyInvocation.InvocationName)
        throw 'Unexpected policy lookup.'
    }
    foreach ($command in 'Get-ADUserResultantPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy',
        'Get-ADDefaultDomainPasswordPolicy', 'Get-ADUser', 'Get-ADObject', 'Get-ADGroupMember',
        'Get-ADAnalyzerDirectoryCommand', 'Invoke-ADAnalyzerAuthorizedDirectoryRead') {
        Set-Alias -Name $command -Value Stop-PolicyLookup -Scope Local -Force
    }
    try { Get-ADUserResultantPasswordPolicy } catch { }
    if (($lookups -join ',') -cne 'Get-ADUserResultantPasswordPolicy') { throw 'Policy lookup guard failed.' }
    $lookups.Clear()
    $ids = @('account.expiry.flag', 'resultant.lockout.attempts', 'resultant.lockout.duration', 'resultant.lockout.reset')
    $attempts = $Lookup[$ids[1]].Clone()
    $attempts.parameters = @{ maximumAttempts = 5 }
    $profile = @{
        ProfileId = 'policy-proof'; ScopeId = 'approved'; ReaderViewId = 'reader'; Families = @('User')
        PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1' }
        Rules = @($Lookup[$ids[0]], $attempts, $Lookup[$ids[2]], $Lookup[$ids[3]])
    }
    function New-PolicyCandidate([string]$Kind, [int]$Number, [int]$Rank, [int]$Threshold) {
        @{
            Kind = $Kind; PolicyId = [guid]('00000000-0000-0000-0000-{0:D12}' -f $Number)
            Version = 1; Precedence = $Rank; Visible = $true
            Values = @{
                'resultant.lockoutThreshold' = $Threshold; 'resultant.unlockMode' = 'Timed'
                'resultant.durationMinutes' = 30; 'resultant.resetWindowMinutes' = 30
            }
        }
    }
    # The expected results are specified per subject, independently of how the resolver chooses a policy.
    $cases = [ordered]@{}
    $expected = @{}
    $pass = 'ScopedNonfinding|ScopedNonfinding|ScopedNonfinding'
    $high = 'Finding|ScopedNonfinding|ScopedNonfinding'
    $unknown = 'Unknown|Unknown|Unknown'
    function Add-PolicyCase([string]$Name, [string]$Outcomes, [object[]]$Candidates,
        [hashtable]$Changes = @{}, [string]$Omit = '') {
        $cases.Add($Name, @{ Candidates = $Candidates; Changes = $Changes; Omit = $Omit })
        $expiry = if ($Name -ceq 'no-policy') { 'Finding' } else { 'ScopedNonfinding' }
        $answers = @($expiry) + $Outcomes.Split('|')
        for ($i = 0; $i -lt $ids.Count; $i++) { $expected.Add("$Name/$($ids[$i])", $answers[$i]) }
    }
    $constructed = New-PolicyCandidate Constructed 1 1 7
    $direct = New-PolicyCandidate Direct 2 10 4
    $other = New-PolicyCandidate Direct 3 20 7
    $group = New-PolicyCandidate Group 4 1 7
    $default = New-PolicyCandidate Default 5 1 5
    $tied = New-PolicyCandidate Direct 6 10 7
    $incomplete = @{ CandidatesComplete = $false; MembershipComplete = $false }
    Add-PolicyCase constructed $high @($constructed) $incomplete
    Add-PolicyCase direct $pass @($group, $other, $direct)
    Add-PolicyCase reordered $pass @($direct, $other, $group)
    Add-PolicyCase group $high @((New-PolicyCandidate Group 7 2 5), $group)
    Add-PolicyCase tied $pass @($tied, $direct) @{ TieWinner = $direct.PolicyId }
    Add-PolicyCase unresolved-tie $unknown @($direct, $tied)
    Add-PolicyCase wrong-tie $unknown @($tied, $direct) @{ TieWinner = $tied.PolicyId }
    Add-PolicyCase default $pass @($default) @{ DefaultProven = $true }
    Add-PolicyCase constructed-default $unknown @($constructed) @{ DefaultProven = $true }
    Add-PolicyCase constructed-default-text $unknown @($constructed) @{ DefaultProven = 'false' }
    Add-PolicyCase constructed-default-missing $unknown @($constructed) @{} 'DefaultProven'
    Add-PolicyCase direct-default $unknown @($direct) @{ DefaultProven = $true }
    Add-PolicyCase direct-default-text $unknown @($direct) @{ DefaultProven = 'false' }
    Add-PolicyCase group-default-number $unknown @($group) @{ DefaultProven = 0 }
    Add-PolicyCase absent-association $unknown @($default)
    Add-PolicyCase partial-inventory $unknown @($direct) @{ CandidatesComplete = $false }
    Add-PolicyCase missing-edge $unknown @($group) @{ MembershipComplete = $false }
    Add-PolicyCase incomplete-default $unknown @($default) @{ DefaultProven = $true; MembershipComplete = $false }
    Add-PolicyCase conflicting-constructed $unknown @($constructed, (New-PolicyCandidate Constructed 8 1 4)) $incomplete
    Add-PolicyCase conflicting-policy $unknown @((New-PolicyCandidate Direct 12 10 4), (New-PolicyCandidate Direct 12 10 7))
    $hidden = $direct.Clone()
    $hidden.Visible = $false
    Add-PolicyCase hidden-winner $unknown @($other, $hidden)
    $missing = New-PolicyCandidate Direct 9 10 4
    $missing['Values'].Remove('resultant.resetWindowMinutes')
    Add-PolicyCase missing-reset 'ScopedNonfinding|ScopedNonfinding|Unknown' @($missing)
    Add-PolicyCase zero 'Finding|NotApplicable|NotApplicable' @((New-PolicyCandidate Direct 10 10 0))
    $admin = New-PolicyCandidate Direct 11 10 6
    $admin['Values']['resultant.unlockMode'] = 'AdministratorOnly'
    $admin['Values']['resultant.durationMinutes'] = 0
    $admin['Values']['resultant.resetWindowMinutes'] = 29
    Add-PolicyCase administrator-only 'Finding|ScopedNonfinding|Finding' @($admin)
    $contradiction = New-PolicyCandidate Direct 13 10 4
    $contradiction['Values']['resultant.unlockMode'] = 'AdministratorOnly'
    foreach ($sample in 'disputed-zero', 'disputed-positive', 'mode-without-minutes', 'mode-invalid-minutes') {
        $id = if ($sample -ceq 'mode-without-minutes') { 16 } elseif ($sample -ceq 'mode-invalid-minutes') { 17 } else { 15 }
        $mode = New-PolicyCandidate Direct $id 10 4
        $mode.Values['resultant.unlockMode'] = 'AdministratorOnly'
        $answer = 'ScopedNonfinding|Unknown|ScopedNonfinding'
        if ($sample -ceq 'disputed-zero') { $mode.Values['resultant.durationMinutes'] = 0 }
        if ($sample -ceq 'mode-invalid-minutes') { $mode.Values['resultant.durationMinutes'] = 'zero' }
        if ($sample -ceq 'mode-without-minutes') {
            $mode.Values.Remove('resultant.durationMinutes')
            $answer = $pass
        }
        Add-PolicyCase $sample $answer @($mode)
    }
    Add-PolicyCase contradictory-unlock 'ScopedNonfinding|Unknown|ScopedNonfinding' @($contradiction)

    # One policy version cannot both disable lockout and allow seven attempts.
    # The disagreement across pages invalidates both users' policy-based decisions.
    Add-PolicyCase conflict-first $unknown @((New-PolicyCandidate Direct 14 10 0))
    Add-PolicyCase conflict-last $unknown @((New-PolicyCandidate Direct 14 10 7))
    $newRevision = New-PolicyCandidate Direct 14 10 4
    $newRevision.Version = 2
    Add-PolicyCase distinct-version $pass @($newRevision)

    foreach ($key in 'Family', 'EvidenceId', 'SubjectId', 'SourceId', 'DomainId', 'ForestId', 'ScopeId', 'ReaderViewId') {
        Add-PolicyCase "wrong-$key" $unknown @($direct) @{ $key = 'another' }
    }
    foreach ($key in 'CollectionId', 'RequestId', 'Family', 'EvidenceId', 'SubjectId', 'SourceId', 'DomainId', 'ForestId',
        'ScopeId', 'ReaderViewId', 'ObservedFrom', 'ObservedThrough', 'Eligible', 'Visible') {
        Add-PolicyCase "missing-$key" $unknown @($direct) @{} $key
    }
    Add-PolicyCase ineligible $unknown @($direct) @{ Eligible = $false }
    Add-PolicyCase invisible $unknown @($direct) @{ Visible = $false }
    foreach ($name in 'prior-run', 'prior-cursor', 'stale', 'future', 'inverted', 'no-policy') {
        Add-PolicyCase $name $unknown @($direct)
    }

    $requests = [Collections.Generic.List[object]]::new()
    $state = @{ Collection = [guid]::Empty; Prior = [guid]::Empty; First = [guid]::Empty }
    $source = {
        param($request)
        $requests.Add($request)
        $cursor = [string]$request.ContinuationToken
        if ($cursor -ceq '') {
            $state.Prior = $state.Collection
            $state.Collection = $request.CollectionId
            $state.First = $request.RequestId
            $names = @('constructed', 'conflict-first')
        }
        elseif ($cursor -ceq 'mixed') {
            $names = @($cases.Keys | Where-Object { $_ -cnotin 'constructed', 'no-policy', 'conflict-first', 'conflict-last', 'disputed-positive' })
        }
        elseif ($cursor -ceq 'raw') { $names = @('no-policy', 'conflict-last', 'disputed-positive') }
        else { throw 'Unexpected policy cursor.' }
        $rows = foreach ($name in $names) {
            $sample = $cases[$name]
            $row = @{
                Family = 'User'; SubjectId = "$name"; EvidenceId = "input-$name"; Qualified = $true
                ScopeId = 'approved'; ReaderViewId = 'reader'
                Facts = @{
                    enabled = $true; passwordNeverExpires = ($name -ceq 'no-policy')
                    'resultant.lockoutThreshold' = 99; 'resultant.unlockMode' = 'Timed'
                    'resultant.durationMinutes' = 1; 'resultant.resetWindowMinutes' = 1
                }
            }
            if ($name -cne 'no-policy') {
                $proof = @{
                    CollectionId = $request.CollectionId; RequestId = $request.RequestId; SubjectId = "$name"
                    Family = 'User'; EvidenceId = "input-$name"
                    ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1'; ScopeId = 'approved'; ReaderViewId = 'reader'
                    ObservedFrom = $request.StartedAt; ObservedThrough = [DateTimeOffset]::UtcNow
                    Eligible = $true; Visible = $true; CandidatesComplete = $true; MembershipComplete = $true
                    DefaultProven = $false; Candidates = $sample.Candidates
                }
                foreach ($key in $sample.Changes.Keys) { $proof[$key] = $sample.Changes[$key] }
                if ($sample.Omit) { $proof.Remove($sample.Omit) }
                switch -CaseSensitive ($name) {
                    'prior-cursor' { $proof.RequestId = $state.First }
                    'prior-run' { $proof.CollectionId = $state.Prior }
                    'stale' { $proof.ObservedFrom = $request.StartedAt.AddDays(-1) }
                    'future' { $proof.ObservedThrough = $request.StartedAt.AddDays(1) }
                    'inverted' { $proof.ObservedThrough = $request.StartedAt.AddTicks(-1) }
                }
                $row.Policy = $proof
            }
            $row
        }
        if ($cursor -ceq '') { return $request.ContinueWith(@($rows), 'mixed') }
        if ($cursor -ceq 'mixed') {
            foreach ($role in 'Dependency', 'Excluded') {
                $extra = $rows[0].Clone()
                $extra.Role = $role
                $extra.SubjectId = $role
                $extra.EvidenceId = "input-$role"
                $extra.Policy = $rows[0].Policy.Clone()
                $extra.Policy.SubjectId = $role
                $extra.Policy.EvidenceId = $extra.EvidenceId
                $rows += $extra
            }
            return $request.ContinueWith($rows, 'raw')
        }
        return $request.Complete(@($rows))
    }.GetNewClosure()

    foreach ($badAuthority in @(
        @{ ForestId = 'forest'; DomainId = 'domain' }
        @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1'; SubjectId = 'direct' }
    )) {
        $invalid = $profile.Clone()
        $invalid.PolicyAuthority = $badAuthority
        try { $null = (New-ADAnalyzer -CatalogProfile $invalid -PageSource $source).Assessment.Plan() }
        catch {
            if ($_.Exception.GetBaseException() -is [ArgumentException]) { continue }
            throw
        }
        throw 'Accepted an incomplete or per-user authority.'
    }
    $owner = (New-ADAnalyzer -CatalogProfile $profile -PageSource $source).Assessment
    $plan = $owner.Plan()
    if ($requests.Count -or $lookups.Count -or ($plan.Families -join ',') -cne 'User' -or
        ($plan.ActiveChecks -join ',') -cne ($ids -join ',')) { throw 'Policy planning changed scope or read data.' }
    $profile.PolicyAuthority.SourceId = 'mutated'
    $attempts.parameters.maximumAttempts = 3
    $directResult = $owner.Scan($plan)
    if ($requests.Count -ne 3) { throw 'Unexpected direct policy read count.' }
    $sealed = $owner.Collect($plan)
    if ($requests.Count -ne 6) { throw 'Unexpected split policy read count.' }
    $constructed['Values']['resultant.lockoutThreshold'] = 1
    $direct.Visible = $false
    $split = $owner.Evaluate($plan, $sealed)
    # Equal verdicts alone cannot establish that the intended policy won.
    $winners = @{
        constructed = @(1, 1, 'Constructed')
        direct = @(2, 1, 'Direct')
        reordered = @(2, 1, 'Direct')
        group = @(4, 1, 'Group')
        tied = @(2, 1, 'Direct')
        default = @(5, 1, 'Default')
        'distinct-version' = @(14, 2, 'Direct')
    }
    foreach ($result in $directResult, $split) {
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
        if (-not [object]::ReferenceEquals($report.Evaluation, $result) -or
            $result.Status -cne 'Limited' -or $result.PopulationCoverage -cne 'Limited' -or
            $result.Evidence.PagesAttempted -ne 3 -or $result.Evidence.FamilyStatus['User'] -cne 'Terminal' -or
            $result.Evidence.Observed -ne $cases.Count -or $result.Evidence.DuplicateObservations -ne 0 -or
            $result.Evidence.Excluded -ne 1 -or $result.Evidence.Dependencies -ne 1 -or
            $result.Decisions.Count -ne $expected.Count) { throw 'Policy resolution changed scope or coverage.' }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($decision in $result.Decisions) {
            $key = $decision.SubjectId + '/' + $decision.CheckId
            if (-not $seen.Add($key) -or $decision.Family -cne 'User' -or $decision.CheckId -cne $decision.RuleId -or
                $decision.Outcome -cne $expected[$key] -or
                ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
                ($decision.Outcome -cne 'Unknown' -and $decision.EvidenceId -cne ('input-' + $decision.SubjectId))) {
                throw "Unexpected policy decision or evidence for $key ($($decision.Outcome))."
            }
            if ($decision.CheckId -ceq 'account.expiry.flag') {
                if ($null -ne $decision.Policy) { throw 'Independent account evidence inherited policy provenance.' }
            }
            elseif ($winners.ContainsKey($decision.SubjectId)) {
                $winner = $winners[$decision.SubjectId]
                $reference = $decision.Policy
                $expectedId = [guid]('00000000-0000-0000-0000-{0:D12}' -f $winner[0])
                if ($null -eq $reference -or $reference.PolicyId -ne $expectedId -or
                    $reference.Version -ne $winner[1] -or $reference.Basis -cne $winner[2] -or
                    $reference.CollectionId -ne $result.Evidence.CollectionId -or
                    $reference.ObservedThrough -lt $reference.ObservedFrom) {
                    throw "Unexpected policy provenance for $key."
                }
            }
        }
    }
    $projection = 'enabled,passwordNeverExpires,resultant.durationMinutes,resultant.lockoutThreshold,resultant.resetWindowMinutes,resultant.unlockMode'
    $used = [Collections.Generic.HashSet[guid]]::new()
    if ($requests.Count -ne 6 -or $lookups.Count -or $requests[0].CollectionId -eq $requests[3].CollectionId) {
        throw 'Policy lookup, run reuse or evaluation read detected.'
    }
    foreach ($offset in 0, 3) {
        for ($index = 0; $index -lt 3; $index++) {
            $request = $requests[$offset + $index]
            if ($request.Family -cne 'User' -or $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader' -or
                [string]$request.ContinuationToken -cne @('', 'mixed', 'raw')[$index] -or
                ($request.RequiredFacts -join ',') -cne $projection -or $request.StartedAt -isnot [DateTimeOffset] -or
                $request.CollectionId -isnot [guid] -or $request.CollectionId -eq [guid]::Empty -or
                $request.CollectionId -ne $requests[$offset].CollectionId -or $request.RequestId -isnot [guid] -or
                $request.RequestId -eq [guid]::Empty -or -not $used.Add($request.RequestId)) {
                throw 'Wrong policy request identity, cursor or projection.'
            }
        }
    }
    if ($cases.Count -ne 62 -or $expected.Count -ne 248) { throw 'Incomplete policy case table.' }
    Write-Host "PASS CatalogPolicy $Loader 62 subjects, 248 decisions, 3 pages, no per-user lookups"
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

    $selected = $assessment.Scan($plan, $rows)
    $aligned = $selected.Decisions
    $gaps = $selected.DimensionGaps
    if ($selected.Status -cne 'Limited' -or $gaps.Count -ne 2 -or
        $gaps[0].CheckId -cne 'playbook.dc.ntlm.refuse.lm.and.ntlmv1' -or $gaps[0].MissingPositions -ne 1 -or
        $gaps[1].CheckId -cne 'playbook.legacy.tls10.11' -or $gaps[1].MissingPositions -ne 1 -or
        $gaps[1].Context.Count -ne 2 -or $gaps[1].Context['role'] -cne 'server' -or
        $gaps[1].Context['observationWindow'] -cne 'sample-window') {
        throw 'Position coverage crossed rights, protocols or the captured service context.'
    }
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

    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $effects = [Collections.Generic.List[string]]::new()
    function Stop-CatalogSelectorEffect {
        $effects.Add($MyInvocation.InvocationName)
        throw 'Unexpected ambient operation during position reconciliation.'
    }
    foreach ($name in 'Get-ADAnalyzerDirectoryCommand', 'Invoke-ADAnalyzerAuthorizedDirectoryRead',
        'Open-ADAnalyzerPopulationSession', 'Get-ADObject', 'Get-ADUser', 'Get-ADGroup', 'Get-ADComputer',
        'Get-ADRootDSE', 'Get-GPO', 'Get-CimInstance', 'Resolve-DnsName', 'New-PSDrive', 'Invoke-WebRequest',
        'Invoke-RestMethod', 'Start-Process', 'Import-Module', 'Get-Content', 'Resolve-Path') {
        Set-Alias -Name $name -Value Stop-CatalogSelectorEffect -Scope Local -Force
    }
    try { Get-ADObject } catch { }
    try { Resolve-Path 'position-probe:blocked' } catch { }
    if (($effects -join '|') -cne 'Get-ADObject|Resolve-Path') { throw 'Position guard failed.' }
    $effects.Clear()

    # Each rule selects a different scalar right for the same principal and naming context.
    $family = 'NamingContextAuthorization'
    $ids = @('playbook.attributes.repl.changes', 'playbook.attributes.repl.changes.all')
    $axis = @{Trace = [Collections.Generic.List[string]]::new(); Collection = $null}
    $authority = {
        param($request)
        $axis.Trace.Add('proof')
        if ($request.Family -cne $family -or $axis.Trace.Count -ne 1) { throw 'Unexpected rights proof.' }
        $axis.Collection = $request.CollectionId
        $now = [DateTimeOffset]::UtcNow
        return $request.Seal(@{
            CollectionId = $request.CollectionId
            ProfileId = 'selector-review'
            Family = $family
            ScopeId = 'test.invalid'
            ReaderViewId = 'reviewed'
            SourceId = 'source'
            AuthorityId = 'issuer'
            CohortId = 'snapshot'
            ValidFrom = $now.AddMinutes(-1)
            ValidUntil = $now.AddMinutes(5)
            SubjectIds = @('scope-one')
            PositionContexts = @(foreach ($check in $ids) {
                @{SubjectId = 'scope-one'; CheckId = $check; DefinitionVersion = 1
                    Context = @{principal = $principal; namingContext = 'scope-one'}}
            })
        })
    }.GetNewClosure()
    $source = {
        param($request)
        $axis.Trace.Add('page/' + $request.ContinuationToken)
        if ($request.CollectionId -ne $axis.Collection -or $request.Family -cne $family -or
            $request.ScopeId -cne 'test.invalid' -or $request.ReaderViewId -cne 'reviewed') {
            throw 'Unexpected rights page.'
        }
        if ($null -eq $request.ContinuationToken) {
            return $request.ContinueFrom($axis.First, 'tail', 'source', 'snapshot')
        }
        if ($request.ContinuationToken -cne 'tail') { throw 'Unexpected rights cursor.' }
        return $request.CompleteFrom($axis.Last, 'source', 'snapshot')
    }.GetNewClosure()
    $scope = $definition.Clone()
    $scope.Families = @($family)
    $scope.Rules = @($changes, $all)
    $binding = @{$family = @{SourceId = 'source'; AuthorityId = 'issuer'; PositionChecks = $ids}}
    $owner = (New-ADAnalyzer -CatalogProfile $scope -PopulationBindings $binding -PopulationSource $authority -PageSource $source).Assessment
    $plan = $owner.Plan()
    if ($axis.Trace.Count) { throw 'Right selection dispatched during planning.' }
    foreach ($index in 0, 1) {
        $one = $rows[$index]
        $projected = $one.Clone()
        $projected.Dimensions = $one.Dimensions.Clone()
        $projected.Dimensions.other = 'extra'
        # Same-page and cross-page raw replays, then a projection-only replay.
        $axis.First = @($one, $one, $rows[1 - $index])
        $axis.Last = @($one, $projected)
        $order = if ($index) { @(2, 3, 0, 1) } else { @(0, 1, 2, 3) }
        foreach ($route in 'ScanReport', 'Collect', 'Reevaluate') {
            if ($route -cne 'Reevaluate') { $axis.Trace.Clear() }
            if ($route -ceq 'ScanReport') { $result = $owner.ScanReport().Evaluation }
            else {
                if ($route -ceq 'Collect') { $sealed = $owner.Collect($plan) }
                $result = $owner.Evaluate($plan, $sealed)
            }
            if ($effects.Count -or ($axis.Trace -join '|') -cne 'proof|page/|page/tail' -or
                $result.PopulationCoverage -cne 'Complete' -or $result.Status -cne 'Complete' -or
                $result.Evidence.Observed -ne 3 -or $result.Evidence.DuplicateObservations -ne 2 -or
                $result.DimensionGaps.Count -or $result.PositionCoverage.Count -ne 2 -or $result.Decisions.Count -ne 4) {
                throw "A peer right contaminated coverage in $index/$route."
            }
            for ($i = 0; $i -lt 4; $i++) {
                $prior = $aligned[$order[$i]]
                $current = $result.Decisions[$i]
                if ($current.CheckId -cne $prior.CheckId -or $current.Outcome -cne $prior.Outcome -or
                    $current.Reason -cne $prior.Reason -or $current.EvidenceId -cne $prior.EvidenceId -or
                    $current.Dimensions['right'] -cne $prior.Dimensions['right']) {
                    throw "A scalar selector changed a decision in $index/$route."
                }
            }
            foreach ($check in $ids) {
                $proof = $result.PositionCoverage[$check]
                $replayed = if ($check -ceq $ids[$index]) { 3 } else { 0 }
                if ($proof.Expected -ne 1 -or $proof.Observed -ne 1 -or $proof.Matched -ne 1 -or
                    $proof.Missing -ne 0 -or $proof.Unexpected -ne 0 -or $proof.Replayed -ne $replayed -or
                    $proof.Reason -cne 'Complete') { throw "Wrong scalar counts in $index/$route for $check." }
            }
        }

        $axis.Trace.Clear()
        $axis.First = @($one, $one)
        $result = $owner.ScanReport().Evaluation
        $missing = $result.PositionCoverage[$ids[1 - $index]]
        if ($effects.Count -or ($axis.Trace -join '|') -cne 'proof|page/|page/tail' -or
            $result.Status -cne 'Limited' -or $result.PopulationCoverage -cne 'Complete' -or
            $result.Decisions.Count -ne 2 -or $result.DimensionGaps.Count -ne 1 -or
            $result.DimensionGaps[0].CheckId -cne $ids[1 - $index] -or $result.DimensionGaps[0].MissingPositions -ne 1 -or
            $missing.Reason -cne 'PositionMismatch' -or $missing.Observed -ne 0 -or $missing.Missing -ne 1 -or
            $missing.Unexpected -ne 0 -or $missing.Replayed -ne 0 -or
            $result.PositionCoverage[$ids[$index]].Reason -cne 'Complete') {
            throw 'A replay of one right obscured a missing peer right.'
        }
    }
    Write-Host "PASS catalog scalar positions, 8 evaluations via $Loader"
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
        New-AgeObservation 'personal' 'personal' ([long]89)
        New-AgeObservation 'personal-long' 'personal' ([long]89)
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
                $expected["personal-long/$id"] = $expected["personal/$id"]
                $expected["service/$id"] = if ($personal) { 'NotApplicable' } else { 'ScopedNonfinding' }
                $expected["no-class/$id"] = 'Unknown'
                $expected["no-time/$id"] = if ($personal) { 'Unknown' } else { 'NotApplicable' }
            }
            # 89 elapsed leaves 1 or 2 days. 335 elapsed leaves 30 or 31 days.
            $expected['personal/' + $ids[$change]] = 'Finding'
            $expected['personal-long/' + $ids[$change]] = 'Finding'
            $expected['service/' + $ids[4 + $change]] = 'Finding'
            foreach ($decision in $report.Evaluation.Decisions) {
                $key = $decision.SubjectId + '/' + $decision.CheckId
                if (-not $expected.ContainsKey($key) -or $decision.Outcome -cne $expected[$key] -or
                    ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId)) {
                    throw "Unexpected expiry result on $route for $key with change $change."
                }
                $expected.Remove($key)
            }
            if ($expected.Count -or $result.Evidence.DuplicateObservations -ne 1 -or
                $report.Totals['Finding'] -ne 3 -or $report.Totals['Unknown'] -ne 11) {
                throw "Missing expiry coverage on $route."
            }
            $replayed = $owner.Evaluate($plan, $owner.Collect($plan, $rows))
            foreach ($view in $report, ([ADAnalyzer.Assessment.Reports]::ForCatalogScan($replayed))) {
                $wide = @($view.FindingsByObject | Where-Object SubjectId -CEQ 'personal-long')
                if ($wide.Count -ne 1 -or $wide[0].Findings.Count -ne 1 -or
                    $wide[0].Findings[0].CheckId -cne $ids[$change] -or
                    $wide[0].Findings[0].EvidenceId -cne 'age-personal-long') {
                    throw "Missing Int64 expiry finding on $route with change $change."
                }
            }
        }
    }
    "PASS profile-derived expiration and unclassified accounts via $Loader"
} $lookup $Loader

& {
    param($Lookup, $Loader)
    # Independent elapsed-day observations. Keep the personal >= 90 and playbook > 90 tests distinct.
    $checks = @{
        User = @('user.personal.password.age','user.service.password.age','playbook.hygiene.password.age',
            'user.personal.expiration.remaining.1','account.expiry.flag')
        Computer = @('computer.inactivity.password','computer.inactivity.logon')
    }
    $templates = foreach ($id in ($checks.User + $checks.Computer)) { $Lookup[$id] }
    $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('whole-days','approved','reader',$templates)
    $hit = 'Finding'
    $clear = 'ScopedNonfinding'
    $gap = 'Unknown'
    $skip = 'NotApplicable'
    $reasons = @{Finding='ConditionMet'; ScopedNonfinding='ConditionNotMet'
        Unknown='InsufficientEvidence'; NotApplicable='OutsideRuleScope'}
    # Subject, days.pwdLastSet, passwordAgeDays and expected outcomes in declared check order.
    $users = @(
        @('below',    [decimal]89.5,  91,             @($gap,   $skip, $hit,   $gap,   $hit)),
        @('above',    [decimal]90.5,  [decimal]90.5,  @($gap,   $skip, $gap,   $gap,   $hit)),
        @('manual',   [decimal]365.5, [decimal]364.5, @($skip,  $gap,  $gap,   $skip,  $hit)),
        @('whole',    [decimal]90,    [decimal]90,    @($hit,   $skip, $clear, $gap,   $hit)),
        @('boundary', 89L,            89,             @($clear, $skip, $clear, $hit,   $hit)),
        @('future',   -1,             91,             @($clear, $skip, $hit,   $clear, $hit)),
        @('never',    $null,          91,             @($hit,   $skip, $hit,   $gap,   $hit)),
        @('disabled', [decimal]90.5,  91,             @($skip,  $skip, $hit,   $skip,  $skip))
    )
    $computers = @(
        @('below', [decimal]89.5, $null, @($gap, $hit)),
        @('above', [decimal]90.5, $null, @($gap, $hit)),
        @('whole', [decimal]90,   $null, @($hit, $hit))
    )
    $samples = @{User=$users; Computer=$computers}
    $binding = @{}
    $roster = @{}
    $pages = @{}
    foreach ($family in 'User','Computer') {
        $binding[$family] = @{ SourceId='source'; AuthorityId="roster-$family" }
        $roster[$family] = [string[]]@(foreach ($sample in $samples[$family]) { $sample[0] })
        $rows = foreach ($sample in $samples[$family]) {
            $name = $sample[0]
            $facts = @{enabled=($name -cne 'disabled'); 'days.whenCreated'=500
                'days.pwdLastSet'=$sample[1]; 'range.pwdLastSet'='known'}
            if ($family -ceq 'User') {
                $facts.acctType = if ($name -ceq 'manual') { 'non-personal' } else { 'personal' }
                $facts.manualServiceIdentity = $name -ceq 'manual'
                $facts.passwordAgeDays = $sample[2]
                $facts.passwordNeverExpires = $true
                if ($name -cin 'never','future') { $facts['range.pwdLastSet'] = $name }
            } else {
                $facts['days.lastlogon'] = 91
                $facts['range.lastlogon'] = 'known'
            }
            @{Family=$family; SubjectId=$name; ScopeId='approved'; ReaderViewId='reader'
                Qualified=$true; EvidenceId="age-$family-$name"; Facts=$facts}
        }
        $pages["$family/"] = @{Reply='CompleteFrom'; Source='source'; Rows=[hashtable[]]$rows}
    }
    $owner = (New-ADAnalyzer -CatalogProfile $profile).Assessment
    $plan = $owner.Plan()
    $inputRows = $pages['User/'].Rows + $pages['Computer/'].Rows
    $sealed = $owner.Collect($plan, $inputRows)
    $worker = New-CatalogWorkerCase $profile $binding $roster $pages
    $managed = Invoke-CatalogWorkerCase $worker @('User/','Computer/')
    foreach ($row in $inputRows) { $row.Facts.Clear() }
    $supplied = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Evaluate($plan,$sealed))
    if ($supplied.Evaluation.PopulationCoverage -cne 'Limited' -or $sealed.PagesAttempted -or
        -not [object]::ReferenceEquals($sealed,$supplied.Evaluation.Evidence) -or
        $managed.Evaluation.PopulationCoverage -cne 'Complete') { throw 'Changed age evidence coverage.' }
    foreach ($report in $supplied,$managed) {
        $result = $report.Evaluation
        $position = 0
        foreach ($family in 'User','Computer') {
            foreach ($sample in $samples[$family]) {
                $name = $sample[0]
                Assert-IssuedDetail $report $family $name $checks[$family].Count
                for ($i=0; $i -lt $checks[$family].Count; $i++) {
                    $item = $result.Decisions[$position++]
                    $want = $sample[3][$i]
                    $reference = if ($want -cne 'Unknown') { "age-$family-$name" }
                    if ($item.Family -cne $family -or $item.SubjectId -cne $name -or
                        $item.CheckId -cne $checks[$family][$i] -or $item.Outcome -cne $want -or
                        $item.Reason -cne $reasons[$want] -or $item.EvidenceId -cne $reference -or $null -ne $item.Policy) {
                        throw "Wrong $family/$name/$($checks[$family][$i]) via $Loader, expected $want, got $($item.Outcome)/$($item.Reason)."
                    }
                }
            }
        }
        if ($position -ne 46 -or $result.Decisions.Count -ne 46 -or $result.Status -cne 'Limited' -or
            $result.Evidence.Observed -ne 11 -or $result.BlockedChecks.Count -or
            $report.Totals['Unknown'] -ne 11 -or $report.Totals['Finding'] -ne 18) { throw 'Changed elapsed day totals.' }
    }
    if ($worker.Pages.Calls.Count -ne 2 -or $worker.Proofs.Calls.Count -ne 2) { throw 'Additional age read.' }
    Write-Host "PASS elapsed password days via $Loader, 46 supplied and 46 worker decisions"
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

# One policy association per observed user supplies all three lockout checks.
& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $ambient = [Collections.Generic.List[string]]::new()
    function Stop-CombinedEffect {
        $ambient.Add($MyInvocation.InvocationName)
        throw 'Unexpected acquisition in the combined policy fixture.'
    }
    foreach ($name in 'Get-ADUser', 'Get-ADComputer', 'Get-ADGroup', 'Get-ADGroupMember',
        'Get-ADUserResultantPasswordPolicy', 'Get-ADDefaultDomainPasswordPolicy',
        'Get-ADFineGrainedPasswordPolicy', 'Get-ADObject', 'Get-ADAnalyzerDirectoryCommand',
        'Invoke-ADAnalyzerAuthorizedDirectoryRead', 'New-PSDrive', 'Resolve-Path', 'Invoke-WebRequest') {
        Set-Alias -Name $name -Value Stop-CombinedEffect -Scope Local -Force
    }
    try { Get-ADUserResultantPasswordPolicy } catch { }
    try { Resolve-Path 'fixture:guard' } catch { }
    if (($ambient -join ',') -cne 'Get-ADUserResultantPasswordPolicy,Resolve-Path') {
        throw 'The policy or path guard did not observe a caught attempt.'
    }
    $ambient.Clear()

    $ids = @('account.expiry.flag', 'resultant.lockout.attempts', 'resultant.lockout.duration',
        'resultant.lockout.reset', 'computer.disabled.flag')
    $attempts = $Lookup[$ids[1]].Clone()
    $attempts.parameters = @{ maximumAttempts = 5 }
    $definition = @{
        ProfileId = 'combined'
        ScopeId = 'selected-domain'
        ReaderViewId = 'approved-reader'
        PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1' }
        Families = @('User', 'Computer', 'Group')
        Rules = @($Lookup[$ids[0]], $attempts, $Lookup[$ids[2]], $Lookup[$ids[3]], $Lookup[$ids[4]])
    }
    $pages = @{
        Reads = [Collections.Generic.List[object]]::new()
        Intervals = @{}
        MissingReset = $true
        Reverse = $false
        Extra = $false
    }
    $source = {
        param($request)
        $pages.Reads.Add($request)
        $key = $request.Family + '/' + $request.ContinuationToken
        $row = @{
            Family = $request.Family
            ScopeId = 'selected-domain'
            ReaderViewId = 'approved-reader'
            Qualified = $true
        }
        switch -CaseSensitive ($key) {
            'Computer/' {
                $row.SubjectId = 'c'
                $row.EvidenceId = 'evidence-c'
                $row.Facts = @{ enabled = $false }
                return $request.Complete(@($row))
            }
            'Group/' {
                $row.SubjectId = 'e'
                $row.EvidenceId = 'evidence-e'
                $row.Facts = @{}
                $row.Role = 'Dependency'
                return $request.Complete(@($row))
            }
            'User/' {
                $subject = 'a'
                if ($pages.Reverse) { $subject = 'b' }
            }
            'User/second' {
                $subject = 'b'
                if ($pages.Reverse) { $subject = 'a' }
            }
            'User/third' {
                if (-not $pages.Extra) { throw 'Unexpected third user page.' }
                $subject = 'f'
            }
            default { throw 'Unexpected page or targeted lookup.' }
        }
        $row.SubjectId = $subject
        $row.EvidenceId = "evidence-$subject"
        $row.Facts = @{ enabled = $true; passwordNeverExpires = ($subject -ceq 'b') }
        $policy = @{
            Kind = 'Direct'
            PolicyId = [guid]'aaaaaaaa-0000-0000-0000-000000000001'
            Version = 2
            Precedence = 10
            Visible = $true
            Values = @{
                'resultant.lockoutThreshold' = 2
                'resultant.unlockMode' = 'Timed'
                'resultant.durationMinutes' = 30
                'resultant.resetWindowMinutes' = 30
            }
        }
        if ($subject -ceq 'b') {
            $policy.Kind = 'Default'
            $policy.PolicyId = [guid]'bbbbbbbb-0000-0000-0000-000000000002'
            $policy.Version = 7
            $policy.Values['resultant.lockoutThreshold'] = 4
            if ($pages.MissingReset) { $policy.Values.Remove('resultant.resetWindowMinutes') }
        }
        $row.Policy = @{
            CollectionId = $request.CollectionId
            RequestId = $request.RequestId
            Family = 'User'
            SubjectId = $subject
            EvidenceId = "evidence-$subject"
            ForestId = 'forest'
            DomainId = 'domain'
            SourceId = 'dc1'
            ScopeId = 'selected-domain'
            ReaderViewId = 'approved-reader'
            ObservedFrom = $request.StartedAt
            ObservedThrough = [DateTimeOffset]::UtcNow
            Eligible = $true
            Visible = $true
            CandidatesComplete = $true
            MembershipComplete = $true
            DefaultProven = ($subject -ceq 'b')
            Candidates = @($policy)
        }
        $pages.Intervals.Add($subject, @($row.Policy.ObservedFrom, $row.Policy.ObservedThrough))
        if ($key -ceq 'User/') {
            $excluded = @{
                Family = 'User'
                SubjectId = 'd'
                EvidenceId = 'evidence-d'
                ScopeId = 'selected-domain'
                ReaderViewId = 'approved-reader'
                Qualified = $true
                Role = 'Excluded'
                Facts = @{ enabled = $true; passwordNeverExpires = $true }
            }
            return $request.ContinueWith(@($row, $excluded), 'second')
        }
        if ($key -ceq 'User/second' -and $pages.Extra) {
            return $request.ContinueWith(@($row), 'third')
        }
        return $request.Complete(@($row))
    }.GetNewClosure()

    $receipts = [Collections.Generic.HashSet[guid]]::new()
    $fields = @{
        User = 'enabled,passwordNeverExpires,resultant.durationMinutes,resultant.lockoutThreshold,resultant.resetWindowMinutes,resultant.unlockMode'
        Computer = 'enabled'
        Group = ''
    }
    function Assert-CombinedPolicy($Owner, $Plan, [hashtable]$Expected, [string]$Label) {
        if (($Plan.ActiveChecks -join ',') -cne ($ids -join ',') -or
            ($Plan.Families -join ',') -cne 'User,Computer,Group') {
            throw "Changed configured checks or scope in $Label."
        }
        $trace = @('User/', 'User/second')
        if ($pages.Extra) { $trace += 'User/third' }
        $trace += @('Computer/', 'Group/')
        foreach ($route in 'Scan', 'Split') {
            if ($pages.Reads.Count -or $ambient.Count) { throw 'Unexpected acquisition before Scan or Collect.' }
            if ($route -ceq 'Scan') {
                $result = $Owner.Scan($Plan)
            }
            else {
                $collection = $Owner.Collect($Plan)
                if ($pages.Reads.Count -ne $trace.Count) { throw "Unexpected Collect count in $Label." }
                $result = $Owner.Evaluate($Plan, $collection)
                if (-not [object]::ReferenceEquals($result.Evidence, $collection)) {
                    throw "Evaluate changed the admitted collection in $Label."
                }
            }
            $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
            $evidence = $result.Evidence
            $status = if ($Expected.Values -ccontains 'Unknown') { 'Limited' } else { 'Complete' }
            if (-not [object]::ReferenceEquals($report.Evaluation, $result) -or
                $result.Decisions.Count -ne $Expected.Count -or $result.Status -cne $status -or
                $result.PopulationCoverage -cne 'Limited' -or $evidence.Excluded -ne 1 -or
                $evidence.Dependencies -ne 1 -or $evidence.DuplicateObservations -ne 0 -or
                $evidence.Observed -ne (3 + [int]$pages.Extra) -or $evidence.PagesAttempted -ne $trace.Count -or
                $pages.Reads.Count -ne $trace.Count -or $ambient.Count -or
                $evidence.CollectionId -eq [guid]::Empty -or -not $receipts.Add($evidence.CollectionId)) {
                throw "Unexpected $route coverage, identity, calls or decision count in $Label."
            }
            for ($i = 0; $i -lt $trace.Count; $i++) {
                $read = $pages.Reads[$i]
                if (($read.Family + '/' + $read.ContinuationToken) -cne $trace[$i] -or
                    $read.RequestId -eq [guid]::Empty -or -not $receipts.Add($read.RequestId) -or
                    $read.CollectionId -ne $evidence.CollectionId -or $evidence.FamilyStatus[$read.Family] -cne 'Terminal' -or
                    $read.ScopeId -cne 'selected-domain' -or $read.ReaderViewId -cne 'approved-reader' -or
                    $read.PolicyAuthority.ForestId -cne 'forest' -or $read.PolicyAuthority.DomainId -cne 'domain' -or
                    $read.PolicyAuthority.SourceId -cne 'dc1' -or
                    ($read.RequiredFacts -join ',') -cne $fields[$read.Family]) {
                    throw "Unexpected $route request $i in $Label."
                }
            }
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($decision in $result.Decisions) {
                $key = $decision.SubjectId + '/' + $decision.CheckId
                $family = if ($decision.SubjectId -ceq 'c') { 'Computer' } else { 'User' }
                if (-not $seen.Add($key) -or $Expected.Keys -cnotcontains $key -or
                    $decision.Outcome -cne $Expected[$key] -or $decision.Family -cne $family -or
                    $decision.RuleId -cne $decision.CheckId -or $decision.DefinitionVersion -ne 1 -or
                    ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
                    ($decision.Outcome -cne 'Unknown' -and $decision.EvidenceId -cne ('evidence-' + $decision.SubjectId))) {
                    throw "Unexpected $route decision for $key in $Label."
                }
                if ($decision.CheckId -cin 'account.expiry.flag', 'computer.disabled.flag') {
                    if ($null -ne $decision.Policy) { throw 'Policy evidence leaked into an account flag.' }
                    continue
                }
                $id = [guid]'aaaaaaaa-0000-0000-0000-000000000001'
                $basis = 'Direct'
                $version = 2
                if ($decision.SubjectId -ceq 'b') {
                    $id = [guid]'bbbbbbbb-0000-0000-0000-000000000002'
                    $basis = 'Default'
                    $version = 7
                }
                $interval = $pages.Intervals[$decision.SubjectId]
                $reference = $decision.Policy
                if ($null -eq $reference -or $reference.PolicyId -ne $id -or
                    $reference.Basis -cne $basis -or $reference.Version -ne $version -or
                    $reference.CollectionId -ne $evidence.CollectionId -or
                    -not $reference.ObservedFrom.EqualsExact($interval[0]) -or
                    -not $reference.ObservedThrough.EqualsExact($interval[1])) {
                    throw "Wrong selected policy or interval for $key in $route, $Label."
                }
            }
            $pages.Reads.Clear()
            $pages.Intervals.Clear()
        }
    }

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
    $owner = (New-ADAnalyzer -CatalogProfile $definition -PageSource $source).Assessment
    $plan = $owner.Plan()
    Assert-CombinedPolicy $owner $plan $expected 'missing reset'
    $pages.MissingReset = $false
    $expected['b/resultant.lockout.reset'] = 'ScopedNonfinding'
    Assert-CombinedPolicy $owner $plan $expected 'restored reset'
    $attempts.parameters.maximumAttempts = 3
    $strict = (New-ADAnalyzer -CatalogProfile $definition -PageSource $source).Assessment
    $changed = $expected.Clone()
    $changed['b/resultant.lockout.attempts'] = 'Finding'
    Assert-CombinedPolicy $strict $strict.Plan() $changed 'stricter profile'
    $pages.Reverse = $true
    Assert-CombinedPolicy $strict $strict.Plan() $changed 'stricter profile reordered'
    Assert-CombinedPolicy $owner $plan $expected 'original profile reordered'
    $pages.Reverse = $false
    $pages.Extra = $true
    $extra = $expected.Clone()
    foreach ($id in $ids[0..3]) { $extra.Add("f/$id", 'ScopedNonfinding') }
    Assert-CombinedPolicy $owner $plan $extra 'new user'
    $pages.Extra = $false
    Assert-CombinedPolicy $owner $plan $expected 'removed user'
    Write-Host "PASS CatalogCombined $Loader direct and default, 8 then 9 then 13 conclusive, Scan and split"
} $lookup $Loader

# Exercise the independent policy oracles through request-bound evidence.
& {
    param([hashtable]$Lookup, [string]$Loader, [string]$FixtureRoot)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $families = @{
        User = @(
            'resultant.length', 'resultant.complexity', 'resultant.history', 'resultant.age.minimum',
            'resultant.age.maximum', 'resultant.reversible', 'resultant.lockout.attempts',
            'resultant.lockout.duration', 'resultant.lockout.reset', 'playbook.password.policy.length',
            'playbook.password.policy.history', 'playbook.password.policy.complexity',
            'playbook.hygiene.lockout.threshold', 'playbook.hygiene.lockout.auto.unlock',
            'playbook.attributes.reversible.storage.policy'
        )
        PrivilegedUser = @('playbook.tier.fgpp.identity', 'playbook.tier.fgpp.exact.property')
        ServiceIdentity = @(
            'playbook.service.credential.complexity.policy', 'playbook.service.credential.minimum.length',
            'playbook.service.fine.grained.password.policy'
        )
    }
    $selected = @{}
    foreach ($family in $families.Keys) {
        foreach ($id in $families[$family]) { $selected.Add($id, $family) }
    }
    $samples = @(
        foreach ($file in Get-ChildItem -LiteralPath $FixtureRoot -Filter 'Oracle-*.psd1') {
            foreach ($sample in (Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $file.FullName).Cases) {
                if ($selected.ContainsKey($sample.id)) { $sample }
            }
        }
    )
    $PSModuleAutoLoadingPreference = 'None'
    $ambient = [Collections.Generic.List[string]]::new()
    function Stop-AuthorityEffect {
        $ambient.Add($MyInvocation.InvocationName)
        throw 'Unexpected policy acquisition.'
    }
    foreach ($command in 'Get-ADUserResultantPasswordPolicy', 'Get-ADDefaultDomainPasswordPolicy', 'Get-ADUser',
        'Get-ADFineGrainedPasswordPolicy', 'Get-ADGroupMember', 'Get-ADObject', 'Get-ADAnalyzerDirectoryCommand',
        'Invoke-ADAnalyzerAuthorizedDirectoryRead', 'New-PSDrive', 'Resolve-Path', 'Invoke-WebRequest') {
        Set-Alias -Name $command -Value Stop-AuthorityEffect -Scope Local -Force
    }
    try { Get-ADUserResultantPasswordPolicy } catch { }
    if (($ambient -join ',') -cne 'Get-ADUserResultantPasswordPolicy') { throw 'Unobserved lookup guard.' }
    $ambient.Clear()

    $trial = @{ Reads = 0 }
    $source = {
        param($request)
        $trial.Reads++
        $row = $trial.Row
        if ($request.Family -cne $row.Family -or $null -ne $request.ContinuationToken -or
            $request.ScopeId -cne 'scope' -or $request.ReaderViewId -cne 'reader' -or
            ($trial.Property -and ($request.RequiredFacts -join ',') -cne 'resultant.minimumLengthCharacters')) {
            throw 'Unexpected policy source projection.'
        }
        if ($null -ne $trial.Candidate) {
            $row.Policy = @{
                CollectionId = $request.CollectionId
                RequestId = $request.RequestId
                Family = $row.Family
                SubjectId = $row.SubjectId
                EvidenceId = $row.EvidenceId
                ForestId = 'forest'
                DomainId = 'domain'
                SourceId = 'dc1'
                ScopeId = 'scope'
                ReaderViewId = 'reader'
                ObservedFrom = $request.StartedAt
                ObservedThrough = [DateTimeOffset]::UtcNow
                Eligible = $true
                Visible = $true
                CandidatesComplete = $true
                MembershipComplete = $true
                DefaultProven = ($trial.Candidate.Kind -ceq 'Default')
                Candidates = @($trial.Candidate)
            }
        }
        if ($trial.ContainsKey('PolicyOverride')) {
            foreach ($key in $trial.PolicyOverride.Keys) { $row.Policy[$key] = $trial.PolicyOverride[$key] }
        }
        return $request.Complete(@($row))
    }.GetNewClosure()

    function Assert-PolicyOracle($Owner, $Plan, [string]$Id, [string]$Expected, [switch]$Split, [string]$Reason) {
        $trial.Reads = 0
        $answer = if ($Split) { $Owner.Evaluate($Plan,$Owner.Collect($Plan)) } else { $Owner.Scan($Plan) }
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($answer)
        if ($trial.Reads -ne 1 -or $ambient.Count -or $answer.Evidence.PagesAttempted -ne 1 -or
            $answer.Evidence.FamilyStatus[$trial.Row.Family] -cne 'Terminal' -or
            $answer.PopulationCoverage -cne 'Limited' -or $report.Evaluation.Decisions.Count -ne 1) {
            throw "Unexpected acquisition or decision count for $Id."
        }
        $decision = $report.Evaluation.Decisions[0]
        if (($Reason -and $decision.Reason -cne $Reason) -or
            $decision.RuleId -cne $Id -or $decision.CheckId -cne $Id -or $decision.Family -cne $trial.Row.Family -or
            $decision.SubjectId -cne 'subject' -or $decision.Outcome -cne $Expected -or
            ($Expected -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
            ($Expected -cne 'Unknown' -and $decision.EvidenceId -cne 'evidence')) {
            throw "Unexpected $Id policy outcome. Expected $Expected and received $($decision.Outcome)."
        }
        if ($Expected -cin 'Finding', 'ScopedNonfinding') {
            if ($null -eq $decision.Policy -or $decision.Policy.Basis -cne $trial.Candidate.Kind -or
                $decision.Policy.PolicyId -ne $trial.Candidate.PolicyId -or
                $decision.Policy.CollectionId -ne $answer.Evidence.CollectionId) {
                throw "Unbound policy outcome for $Id."
            }
        }
        if ($trial.Property -and $decision.Dimensions['exactTierProperty'] -cne 'resultant.minimumLengthCharacters') {
            throw 'Lost the selected policy property.'
        }
    }

    # Give each opaque identity from the oracle one stable GUID, independent of the expected outcome.
    $aliases = @{
        'Policy-X' = 'AAAABBBB-0000-0000-0000-000000000001'
        'Policy-X-Y' = 'AAAABBBB-0000-0000-0000-000000000002'
        'Policy-Y' = 'CCCCDDDD-0000-0000-0000-000000000003'
        'Policy-Y-Y' = 'CCCCDDDD-0000-0000-0000-000000000004'
    }
    $covered = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $defaults = 0
    foreach ($sample in $samples) {
        $id = $sample.id
        $rule = $Lookup[$id].Clone()
        $rule.parameters = $rule.parameters.Clone()
        foreach ($name in $sample.Parameters.Keys) { $rule.parameters[$name] = $sample.Parameters[$name] }
        $rule.bindings = $sample.Bindings.Clone()
        $binding = $null
        foreach ($name in 'requiredTierPolicyId', 'approvedServicePolicyId') {
            if ($rule.bindings.ContainsKey($name)) {
                $binding = $aliases[$rule.bindings[$name]]
                $rule.bindings[$name] = $binding
            }
        }
        $trial.Row = @{
            Family = $selected[$id]
            SubjectId = 'subject'
            EvidenceId = 'evidence'
            ScopeId = 'scope'
            ReaderViewId = 'reader'
            Qualified = $true
            Facts = @{}
        }
        $trial.Property = $id -ceq 'playbook.tier.fgpp.exact.property'
        $values = @{}
        if ($trial.Property) {
            $rule.parameters.exactTierProperty = 'resultant.minimumLengthCharacters'
            $trial.Row.Dimensions = @{ exactTierProperty = 'resultant.minimumLengthCharacters' }
            # Neither a generic scalar nor a matching raw value may replace the approved field.
            $trial.Row.Facts['resultant.propertyValue'] = 14
            $values['resultant.propertyValue'] = 14
        }
        foreach ($key in $sample.Facts.Keys) {
            if ($key -ceq 'resultant.policyId') { continue }
            if ($key -ceq 'resultant.propertyValue') {
                $values['resultant.minimumLengthCharacters'] = $sample.Facts[$key]
            }
            elseif ($key.StartsWith('resultant.', [StringComparison]::Ordinal)) {
                $values[$key] = $sample.Facts[$key]
            }
            else { $trial.Row.Facts[$key] = $sample.Facts[$key] }
        }
        $trial.Candidate = @{
            Kind = 'Constructed'
            PolicyId = [guid]'aaaaaaaa-0000-0000-0000-000000000005'
            Version = 1
            Precedence = 1
            Visible = $true
            Values = $values
        }
        if ($null -ne $binding) {
            if ($sample.Facts.ContainsKey('resultant.policyId')) {
                $trial.Candidate.PolicyId = [guid]$aliases[$sample.Facts['resultant.policyId']]
            }
            else { $trial.Candidate = $null }
        }
        $profile = @{
            ProfileId = 'authority'
            ScopeId = 'scope'
            ReaderViewId = 'reader'
            Families = @($selected[$id])
            Rules = @($rule)
            PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1' }
        }
        $trial.Reads = 0
        $owner = (New-ADAnalyzer -CatalogProfile $profile -PageSource $source).Assessment
        $plan = $owner.Plan()
        if ($trial.Reads -or $ambient.Count) { throw "Unexpected policy reads before $id." }
        Assert-PolicyOracle $owner $plan $id $sample.Outcome
        if (-not $covered.Add("$id/$($sample.Outcome)")) { throw "Repeated policy oracle for $id." }
        if ($null -ne $binding -and $sample.Outcome -ceq 'ScopedNonfinding') {
            # The default alone cannot prove a matching fine-grained policy, even at the same ID.
            $trial.Candidate.Kind = 'Default'
            $trial.Row.Facts['resultant.policyId'] = $binding.ToLowerInvariant()
            Assert-PolicyOracle $owner $plan $id 'Unknown'
            if ($id -ceq 'playbook.tier.fgpp.identity') {
                # The domain default has a different identity from the required assignment.
                $trial.Candidate.PolicyId = [guid]'99999999-1111-3333-0000-000000000002'
                Assert-PolicyOracle $owner $plan $id 'Finding'
            }
            if ($id -ceq 'playbook.service.fine.grained.password.policy') {
                $trial.Candidate.PolicyId = [guid]'99999999-1111-3333-0000-000000000002'
                foreach ($split in $false,$true) {
                    Assert-PolicyOracle $owner $plan $id Finding -Reason RequiredPolicyAbsent -Split:$split
                    foreach ($override in @(
                        @{SubjectId='SUBJECT'}, @{DomainId='elsewhere'}, @{SourceId='dc2'},
                        @{ReaderViewId='other'}, @{MembershipComplete=$false}, @{DefaultProven=$false},
                        @{CandidatesComplete=$false}, @{Visible=$false}, @{Eligible=$false}
                    )) {
                        $trial.PolicyOverride = $override
                        Assert-PolicyOracle $owner $plan $id Unknown -Split:$split
                    }
                    $trial.Remove('PolicyOverride')
                    foreach ($key in 'manualServiceIdentity','manualFineGrainedRequirement') {
                        $trial.Row.Facts[$key] = $false
                        Assert-PolicyOracle $owner $plan $id NotApplicable -Split:$split
                        $trial.Row.Facts.Remove($key)
                        Assert-PolicyOracle $owner $plan $id Unknown -Split:$split
                        $trial.Row.Facts[$key] = $true
                    }
                }
                # A field-like parameter, altered condition or weaker role test cannot stand in for qualified facts.
                foreach ($shape in 'parameter','equal','no-role','no-requirement') {
                    $custom = $rule.Clone()
                    $custom.when = $rule.when.Clone()
                    $custom.parameters = @{}
                    $customProfile = $profile.Clone()
                    $customProfile.Rules = @($custom)
                    if ($shape -ceq 'parameter') {
                        $custom.when.field = 'parameters.resultant.policyId'
                        $custom.parameters['resultant.policyId'] = 1
                    } elseif ($shape -ceq 'equal') {
                        $custom.when.op = 'eq'
                    } else {
                        $custom.applies = $true
                        $absent = if ($shape -ceq 'no-role') { 'manualServiceIdentity' } else { 'manualFineGrainedRequirement' }
                        $trial.Row.Facts.Remove($absent)
                    }
                    $trial.Reads = 0
                    $alternate = (New-ADAnalyzer -CatalogProfile $customProfile -PageSource $source).Assessment
                    $intent = $alternate.Plan()
                    if ($trial.Reads -or $ambient.Count) { throw 'Unexpected custom policy lookup.' }
                    Assert-PolicyOracle $alternate $intent $id Unknown
                    if ($shape.StartsWith('no-')) { $trial.Row.Facts[$absent] = $true }
                }
                Write-Host "PASS service policy default and scoped applicability via $Loader"
            }
            $defaults++
        }
    }
    foreach ($id in $selected.Keys) {
        foreach ($outcome in 'Finding', 'ScopedNonfinding', 'Unknown') {
            if (-not $covered.Contains("$id/$outcome")) { throw "Missing $outcome policy control for $id." }
        }
    }
    if ($selected.Count -ne 20 -or $covered.Count -ne 66 -or $defaults -ne 2) {
        throw 'Incomplete authority-bound policy cases.'
    }
    Write-Host "PASS CatalogAuthority $Loader 20 rules, 66 oracle cases, 2 default controls"
} $lookup $Loader (Join-Path $PSScriptRoot 'catalog')

# Per-row references and distinct policy versions consume separate reservations.
& {
    param($Lookup, $Loader)
    $profile = @{
        ProfileId = 'policy-capacity'
        ScopeId = 'approved'
        ReaderViewId = 'reader'
        PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'source' }
        Families = @('User')
        Rules = @($Lookup['resultant.lockout.attempts'])
    }
    $phase = @{ Versions = @(1, 1); Calls = 0; Bound = $false }
    $pages = {
        param($request)
        $phase.Calls++
        $index = if ($null -eq $request.ContinuationToken) { 0 } else { 1 }
        if ($request.Family -cne 'User' -or $phase.Calls -ne ($index + 1) -or
            ($index -and $request.ContinuationToken -cne 'last')) { throw 'Unexpected reservation request.' }
        $row = @{
            SubjectId = "user-$index"
            EvidenceId = "evidence-$index"
            ScopeId = 'approved'
            Family = 'User'
            ReaderViewId = 'reader'
            Qualified = $true
            Facts = @{}
            Policy = @{
                ForestId = 'forest'
                DomainId = 'domain'
                SourceId = 'source'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                Family = 'User'
                SubjectId = "user-$index"
                EvidenceId = "evidence-$index"
                CollectionId = $request.CollectionId
                RequestId = $request.RequestId
                ObservedFrom = $request.StartedAt
                ObservedThrough = [DateTimeOffset]::UtcNow
                Visible = $true
                Eligible = $true
                DefaultProven = $false
                Candidates = @(
                    @{
                        Kind = 'Constructed'
                        PolicyId = [guid]'16197132-77a3-4976-98df-f7c999ae266b'
                        Version = $phase.Versions[$index]
                        Visible = $true
                        Precedence = 1
                        Values = @{ 'resultant.lockoutThreshold' = 2 }
                    }
                )
            }
        }
        if ($phase.Bound) {
            if ($index -eq 0) { return $request.ContinueFrom(@($row), 'last', 'source', 'stable') }
            return $request.CompleteFrom(@($row), 'source', 'stable')
        }
        if ($index -eq 0) { return $request.ContinueWith(@($row), 'last') }
        return $request.Complete(@($row))
    }.GetNewClosure()
    function Read-PolicyPair {
        $owner = (New-ADAnalyzer -CatalogProfile $profile -PageSource $pages).Assessment
        $phase.Calls = 0
        $plan = $owner.Plan()
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Scan($plan))
        if ($phase.Calls -ne 2 -or $report.Evaluation.Decisions[0].Outcome -cne 'ScopedNonfinding') {
            throw 'Unexpected reservation read or missing first decision.'
        }
        $report.Evaluation
    }
    $common = Read-PolicyPair
    $phase.Versions[1] = 2
    $different = Read-PolicyPair
    if ($common.Decisions.Count -ne 2 -or $different.Decisions.Count -ne 2 -or
        $different.Evidence.EstimatedBytes -le $common.Evidence.EstimatedBytes) {
        throw 'Missing admission charge for an independently versioned policy.'
    }
    $profile.MaximumRetainedBytes = [int]$common.Evidence.EstimatedBytes
    $partial = Read-PolicyPair
    if ($partial.Status -cne 'Limited' -or $partial.Evidence.FamilyStatus['User'] -cne 'AllocationBudgetExhausted' -or
        $partial.Decisions.Count -ne 1 -or $partial.Decisions[0].SubjectId -cne 'user-0' -or
        $partial.Evidence.EstimatedBytes -ge $profile.MaximumRetainedBytes) {
        throw 'An over-budget policy version was admitted or erased the prior page.'
    }
    $phase.Versions[1] = 1
    $exact = Read-PolicyPair
    if ($exact.Decisions.Count -ne 2 -or $exact.Evidence.FamilyStatus['User'] -cne 'Terminal' -or
        $exact.Evidence.EstimatedBytes -ne $profile.MaximumRetainedBytes) {
        throw 'A repeated policy version could not use its reservation.'
    }
    Write-Host "PASS catalog policy version reservations via $Loader"

    # A version shared by two pages needs one retained table entry and a
    # separate 1280-byte scratch entry during the second read.
    # First page peaks at 11704. Drop its scratch and add one row (2496),
    # one page index slot (128) and the new scratch entry for a 14328 peak.
    $phase.Bound = $true
    $qualified = @{
        CatalogProfile = $profile
        PageSource = $pages
        PopulationBindings = @{User = @{SourceId = 'source'; AuthorityId = 'issuer'}}
        PopulationSource = {
            param($request)
            $now = [datetimeoffset]::UtcNow
            return $request.Seal(@{
                CollectionId = $request.CollectionId
                ProfileId = 'policy-capacity'
                Family = 'User'
                ScopeId = 'approved'
                ReaderViewId = 'reader'
                AuthorityId = 'issuer'
                SourceId = 'source'
                CohortId = 'stable'
                ValidFrom = $now.AddMinutes(-1)
                ValidUntil = $now.AddMinutes(5)
                SubjectIds = @('user-0', 'user-1')
            })
        }
    }
    foreach ($short in 0, 1) {
        $profile.MaximumRetainedBytes = 14328 - $short
        $phase.Calls = 0
        $owner = (New-ADAnalyzer @qualified).Assessment
        $bound = $owner.Scan($owner.Plan())
        $reason = if ($short) { 'AllocationBudgetExhausted' } else { 'Complete' }
        if ($phase.Calls -ne 2 -or $bound.Evidence.Population['User'].Reason -cne $reason -or
            # With one byte missing the copy and scratch fit, but the last 128-byte index slot does not.
            $bound.Evidence.EstimatedCollectionPeakBytes -ne (14328 - 128 * $short) -or
            $bound.Evidence.EstimatedResultBytes -ne (8576 - 2624 * $short) -or
            $bound.Decisions.Count -ne (2 - $short) -or $bound.Decisions[0].Outcome -cne 'ScopedNonfinding') {
            throw "Incorrect policy scratch charge $short $($bound.Evidence.EstimatedCollectionPeakBytes) $($bound.Evidence.EstimatedResultBytes)."
        }
    }
    Write-Host "PASS catalog scratch for a repeated policy version via $Loader"
} $lookup $Loader


# Keep duplicate observations, losing candidates and policy versions independent.
& {
    param($Lookup, $Loader)
    Set-StrictMode -Version 3.0
    $tier = $Lookup['playbook.tier.fgpp.exact.property'].Clone()
    $tier.parameters = @{ exactTierProperty = 'resultant.minimumLengthCharacters' }
    $tier.bindings = @{ approvedTierPropertyValue = 14 }
    $definition = @{
        ProfileId = 'policy-disputes'; ScopeId = 'approved'; ReaderViewId = 'reader'
        PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'source' }
        Families = @('User', 'PrivilegedUser')
        Rules = @($Lookup['account.expiry.flag'], $Lookup['resultant.lockout.attempts'], $tier)
    }
    function New-TestAssignment([int]$Number, [int]$Rank, [int]$Threshold, [int]$Version = 1) {
        @{
            Kind = 'Direct'; PolicyId = [guid]('00000000-0000-0000-0000-{0:D12}' -f $Number)
            Version = $Version; Precedence = $Rank; Visible = $true
            Values = @{ 'resultant.lockoutThreshold' = $Threshold }
        }
    }
    $q = New-TestAssignment 4 10 7
    $first = @{
        replay = @(New-TestAssignment 1 20 4)
        selected = @(New-TestAssignment 2 20 4)
        rankA = @((New-TestAssignment 3 5 4), $q)
        later = @(New-TestAssignment 1 20 4 2)
    }
    $second = @{
        replay = @(New-TestAssignment 1 20 7)
        peer = @(New-TestAssignment 1 20 4)
        winner = @($q, (New-TestAssignment 2 20 7))
        rankB = @((New-TestAssignment 3 15 4), $q)
        alone = @($q)
        Dependency = @(New-TestAssignment 1 20 7 2)
        Excluded = @(New-TestAssignment 1 20 7 2)
    }
    $direct = New-TestAssignment 5 1 4
    $direct.Values = @{ 'resultant.minimumLengthCharacters' = 14 }
    $fallback = New-TestAssignment 6 1 4
    $fallback.Values = @{ 'resultant.minimumLengthCharacters' = 14 }
    $fallback.Kind = 'Default'
    $privileged = @{ tierDirect = @($direct); tierDefault = @($fallback) }

    foreach ($reverse in $false, $true) {
        $pages = {
            param($request)
            $isTier = $request.Family -ceq 'PrivilegedUser'
            $last = $null -ne $request.ContinuationToken
            $batch = if ($isTier) { $privileged } elseif ($last -eq $reverse) { $first } else { $second }
            $rows = foreach ($name in $batch.Keys) {
                $row = @{
                    Family = $request.Family; SubjectId = $name; EvidenceId = "input-$name"
                    ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true; Facts = @{}
                    Policy = @{
                        Family = $request.Family; SubjectId = $name; EvidenceId = "input-$name"
                        ScopeId = 'approved'; ReaderViewId = 'reader'
                        ForestId = 'forest'; DomainId = 'domain'; SourceId = 'source'
                        CollectionId = $request.CollectionId; RequestId = $request.RequestId
                        ObservedFrom = $request.StartedAt; ObservedThrough = [DateTimeOffset]::UtcNow
                        Eligible = $true; Visible = $true; CandidatesComplete = $true; MembershipComplete = $true
                        DefaultProven = ($name -ceq 'tierDefault'); Candidates = $batch[$name]
                    }
                }
                if ($isTier) { $row.Dimensions = @{ exactTierProperty = 'resultant.minimumLengthCharacters' } }
                else { $row.Facts = @{ enabled = $true; passwordNeverExpires = $true } }
                if ($name -cin 'Dependency', 'Excluded') { $row.Role = $name }
                $row
            }
            if (!$isTier -and !$last) { return $request.ContinueWith(@($rows), 'last') }
            return $request.Complete(@($rows))
        }.GetNewClosure()
        $owner = (New-ADAnalyzer -CatalogProfile $definition -PageSource $pages).Assessment
        $plan = $owner.Plan()
        $scan = $owner.Scan($plan)
        $result = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($scan).Evaluation
        $evidence = $result.Evidence
        if ($result.Status -cne 'Limited' -or $evidence.PagesAttempted -ne 3 -or $evidence.Observed -ne 10 -or
            $evidence.DuplicateObservations -ne 1 -or $evidence.Dependencies -ne 1 -or $evidence.Excluded -ne 1 -or
            $evidence.FamilyStatus['User'] -cne 'Terminal' -or $evidence.FamilyStatus['PrivilegedUser'] -cne 'Terminal') {
            throw "Unexpected dispute coverage in reverse order $reverse."
        }
        $expected = @{
            'tierDirect/playbook.tier.fgpp.exact.property' = 'ScopedNonfinding'
            'tierDefault/playbook.tier.fgpp.exact.property' = 'Unknown'
        }
        $thresholds = @{
            replay = 'Unknown'; peer = 'Unknown'; selected = 'Unknown'; winner = 'Finding'
            rankA = 'Unknown'; rankB = 'Unknown'; alone = 'Finding'; later = 'ScopedNonfinding'
        }
        foreach ($name in $thresholds.Keys) {
            $expected.Add("$name/account.expiry.flag", 'Finding')
            $expected.Add("$name/resultant.lockout.attempts", $thresholds[$name])
        }
        foreach ($decision in $result.Decisions) {
            $key = $decision.SubjectId + '/' + $decision.CheckId
            if (!$expected.ContainsKey($key) -or $decision.Outcome -cne $expected[$key] -or
                ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
                ($decision.Outcome -cne 'Unknown' -and $decision.EvidenceId -cne ('input-' + $decision.SubjectId)) -or
                ($decision.CheckId -ceq 'account.expiry.flag' -and $null -ne $decision.Policy) -or
                ($key -cin 'winner/resultant.lockout.attempts', 'alone/resultant.lockout.attempts' -and
                    $decision.Policy.PolicyId -ne $q.PolicyId) -or
                ($key -ceq 'later/resultant.lockout.attempts' -and $decision.Policy.Version -ne 2)) {
                throw "Unexpected policy dispute result for $key in reverse order $reverse ($($decision.Outcome))."
            }
            $expected.Remove($key)
        }
        if ($expected.Count) { throw 'Missing policy dispute decisions.' }
    }
    Write-Host "PASS CatalogPolicyDisputes $Loader 2 page orders, 36 decisions, replay, candidate rank and tier default"
} $lookup $Loader

# Only the synthetic page source supplies evidence. The dependencies are outside the assessed catalog.
& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $attempts = [Collections.Generic.List[string]]::new()
    function Stop-MembershipProbe {
        $attempts.Add($MyInvocation.InvocationName)
        throw 'Unexpected membership acquisition.'
    }
    foreach ($command in 'Get-ADUser', 'Get-ADGroup', 'Get-ADObject', 'Get-ADGroupMember',
        'Get-ADPrincipalGroupMembership', 'Get-ADAnalyzerDirectoryCommand', 'Invoke-ADAnalyzerAuthorizedDirectoryRead',
        'Resolve-DnsName', 'New-PSDrive', 'Invoke-WebRequest') {
        Set-Alias -Name $command -Value Stop-MembershipProbe -Scope Local -Force
    }
    try { Get-ADGroupMember } catch { }
    if (($attempts -join ',') -cne 'Get-ADGroupMember') { throw 'Membership guard failed.' }
    $attempts.Clear()

    $checks = @(
        'account.expiry.flag'
        'playbook.hygiene.membership.threshold'
        'user.personal.privileged.membership'
        'user.service.privileged.membership'
        'user.admincount.without.privileged.membership'
        'computer.disabled.flag'
    )
    function New-LinkId([int]$Number) {
        [guid]('00000000-0000-0000-0000-{0:D12}' -f $Number)
    }
    function New-Range([object[]]$Ids, [int]$Start = 0, [bool]$Terminal = $true) {
        @{ Start = $Start; Ids = $Ids; Terminal = $Terminal }
    }
    function New-GroupNode([int]$Number, [object[]]$Parents = @()) {
        @{
            Id = New-LinkId $Number
            Sid = 'S-1-5-21-111-222-333-' + (10000 + $Number)
            Visible = $true
            Ranges = @(New-Range $Parents)
        }
    }
    $target = New-GroupNode 2001
    $ordinary = New-GroupNode 2002
    $other = New-GroupNode 2003
    $hidden = @{ Id = New-LinkId 2004; Visible = $false }
    $missing = New-LinkId 2005
    $middle = New-GroupNode 2006 @($target.Id)
    $shared = New-GroupNode 2007 @($middle.Id, $target.Id)
    $openNode = New-GroupNode 2008
    $openNode.Ranges = @(New-Range @($ordinary.Id) 0 $false)

    function New-LinkProfile([string]$Sid) {
        $definitions = foreach ($id in $checks) {
            $rule = $Lookup[$id].Clone()
            if ($id.EndsWith('privileged.membership')) {
                $rule.parameters = @{ 'Policy.PrivilegedSids' = @($Sid) }
            }
            $rule
        }
        @{
            ProfileId = 'membership'; ScopeId = 'approved'; ReaderViewId = 'reader'
            Families = @('User', 'Computer'); Rules = $definitions
            MembershipAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1' }
        }
    }
    # Independent answers for the threshold, personal or service review, and adminCount.
    $no = 'ScopedNonfinding|ScopedNonfinding|NotApplicable|Finding'
    $yes = 'ScopedNonfinding|Finding|NotApplicable|ScopedNonfinding'
    $gap = 'Unknown|Unknown|NotApplicable|Unknown'
    $known = 'Unknown|Finding|NotApplicable|ScopedNonfinding'
    $cases = [ordered]@{}
    function Add-LinkCase([string]$Name, [string]$Answers, [object[]]$Direct = @(),
        [object[]]$Nodes = @(), [hashtable]$Change = @{}, [string]$Omit = '') {
        $graph = @{ PrimaryComplete = $true; PrimaryId = $null; Ranges = @(New-Range $Direct); Nodes = $Nodes }
        foreach ($field in $Change.Keys) { $graph[$field] = $Change[$field] }
        $cases.Add($Name, @{ Answers = $Answers; Graph = $graph; Omit = $Omit })
    }
    Add-LinkCase primary $yes @() @($target) @{ PrimaryId = $target.Id }
    Add-LinkCase direct $yes @($target.Id) @($target)
    Add-LinkCase service 'ScopedNonfinding|NotApplicable|Review|ScopedNonfinding' @($target.Id) @($target)
    Add-LinkCase nested $yes @($middle.Id) @($target, $middle)
    Add-LinkCase diamond $yes @($shared.Id, $middle.Id) @($shared, $middle, $target)
    Add-LinkCase unreachable $no @($ordinary.Id) @($target, $ordinary, $hidden)
    Add-LinkCase closed $no
    Add-LinkCase visible-and-hidden $known @($target.Id, $hidden.Id) @($target, $hidden)
    Add-LinkCase unresolved $gap @($missing)
    Add-LinkCase denied $gap @($hidden.Id) @($hidden)
    Add-LinkCase unfinished-primary $gap @() @() @{ PrimaryComplete = $false }
    Add-LinkCase nested-gap $gap @($openNode.Id) @($openNode, $ordinary)
    Add-LinkCase missing-range $gap @() @() @{ Ranges = @() }
    Add-LinkCase interrupted $gap @() @($ordinary) @{ Ranges = @(New-Range @($ordinary.Id) 0 $false) }
    foreach ($start in 0, 2) {
        Add-LinkCase "bad-offset-$start" $gap @() @($ordinary, $target) @{
            Ranges = @((New-Range @($ordinary.Id) 0 $false), (New-Range @($target.Id) $start))
        }
    }
    Add-LinkCase after-terminal $gap @() @($target) @{ Ranges = @((New-Range @()), (New-Range @($target.Id))) }
    Add-LinkCase empty-continuation $gap @() @($target) @{
        Ranges = @((New-Range @() 0 $false), (New-Range @($target.Id)))
    }
    $clash = $ordinary.Clone()
    $clash.Id = $target.Id
    Add-LinkCase duplicate-id $gap @($target.Id) @($target, $clash)
    $clash = $ordinary.Clone()
    $clash.Sid = $target.Sid
    Add-LinkCase duplicate-sid $gap @($target.Id) @($clash, $target)

    # Exactly 1,000 distinct groups by construction. The terminal edge closes a cycle.
    # The primary repeats a direct edge and the second range repeats the first ID.
    $ring = @(
        for ($i = 1; $i -le 1000; $i++) {
            New-GroupNode $i @((New-LinkId (1 + ($i % 1000))))
        }
    )
    $roots = @((New-Range @($ring[0].Id, $ring[999].Id) 0 $false), (New-Range @($ring[0].Id) 2))
    Add-LinkCase thousand $no @() $ring @{ PrimaryId = $ring[0].Id; Ranges = $roots }
    Add-LinkCase thousand-partial $gap @($ring[0].Id, $missing) $ring
    Add-LinkCase thousand-one 'Finding|Unknown|NotApplicable|Unknown' @($ring[0].Id, $other.Id, $missing) ($ring + @($other))

    foreach ($field in 'RequestId', 'CollectionId', 'SubjectId', 'EvidenceId', 'ReaderViewId', 'SourceId',
        'ForestId', 'DomainId', 'ScopeId', 'Family', 'ObservedFrom', 'ObservedThrough', 'Visible', 'Eligible') {
        Add-LinkCase "missing-$field" $gap @($target.Id) @($target) @{} $field
    }
    Add-LinkCase missing-primary $gap @() @() @{} 'PrimaryId'
    Add-LinkCase invisible $gap @($target.Id) @($target) @{ Visible = $false }
    Add-LinkCase ineligible $gap @($target.Id) @($target) @{ Eligible = $false }
    foreach ($field in 'SubjectId', 'EvidenceId', 'ReaderViewId', 'SourceId', 'ScopeId', 'ForestId', 'DomainId') {
        Add-LinkCase "wrong-$field" $gap @($target.Id) @($target) @{ $field = 'other' }
    }
    foreach ($name in 'spoofed', 'other-request', 'other-collection', 'stale', 'future', 'reversed') {
        Add-LinkCase $name $gap @($target.Id) @($target)
    }
    $tooMany = @(for ($i = 1; $i -le 4097; $i++) { @{ Id = New-LinkId $i; Visible = $false } })
    Add-LinkCase too-many-nodes $gap @() $tooMany
    $edges = [object[]]::new(16385)
    for ($i = 0; $i -lt $edges.Length; $i++) { $edges[$i] = $ordinary.Id }
    Add-LinkCase too-many-edges $gap $edges @($ordinary)
    $ranges = @(for ($i = 0; $i -lt 8193; $i++) { New-Range @($ordinary.Id) $i ($i -eq 8192) })
    Add-LinkCase too-many-ranges $gap @() @($ordinary) @{ Ranges = $ranges }

    $requests = [Collections.Generic.List[object]]::new()
    $source = {
        param($request)
        $requests.Add($request)
        $cursor = [string]$request.ContinuationToken
        if ($request.Family -ceq 'Computer') {
            if ($null -ne $request.MembershipAuthority -or $cursor) { throw 'Unexpected computer dependency.' }
            return $request.Complete(@(@{
                Family = 'Computer'; SubjectId = 'peer'; EvidenceId = 'input-peer'; Qualified = $true
                ScopeId = 'approved'; ReaderViewId = 'reader'; Facts = @{ enabled = $false }
            }))
        }
        if ($request.Family -cne 'User' -or $request.MembershipAuthority.SourceId -cne 'dc1') {
            throw 'Unexpected dependency source.'
        }
        if ($cursor -ceq '') { $names = @('primary', 'direct', 'nested') }
        elseif ($cursor -ceq 'remaining') { $names = @($cases.Keys | Where-Object { $_ -cnotin 'primary', 'direct', 'nested' }) }
        else { throw 'Unexpected continuation.' }
        $rows = foreach ($name in $names) {
            $item = $cases[$name]
            $class = if ($name -ceq 'service') { 'non-personal' } else { 'personal' }
            $row = @{
                Family = 'User'; SubjectId = "$name"; EvidenceId = "input-$name"; Qualified = $true
                ScopeId = 'approved'; ReaderViewId = 'reader'
                Facts = @{
                    enabled = $true; acctType = $class; passwordNeverExpires = ($name -ceq 'spoofed')
                    wellKnownSid = $false; adminCount = 1
                    'privilegedGroup.count' = 99; privilegeResolution = 'Complete'
                    distinctQualifyingGroupLowerBound = 9999; membershipComplete = $true
                }
            }
            if ($name -cne 'spoofed') {
                $graph = @{
                    CollectionId = $request.CollectionId; RequestId = $request.RequestId; Family = 'User'
                    SubjectId = "$name"; EvidenceId = "input-$name"; SourceId = 'dc1'; DomainId = 'domain'
                    ForestId = 'forest'; ScopeId = 'approved'; ReaderViewId = 'reader'
                    ObservedFrom = $request.StartedAt; ObservedThrough = [DateTimeOffset]::UtcNow
                    Visible = $true; Eligible = $true
                }
                foreach ($key in $item.Graph.Keys) { $graph[$key] = $item.Graph[$key] }
                if ($item.Omit) { $graph.Remove($item.Omit) }
                switch -CaseSensitive ($name) {
                    'other-request' { $graph.RequestId = $requests[$requests.Count - 2].RequestId }
                    'other-collection' { $graph.CollectionId = [guid]::Empty }
                    'stale' { $graph.ObservedFrom = $request.StartedAt.AddDays(-1) }
                    'future' { $graph.ObservedThrough = $request.StartedAt.AddDays(1) }
                    'reversed' { $graph.ObservedThrough = $request.StartedAt.AddTicks(-1) }
                }
                $row.Membership = $graph
            }
            $row
        }
        if ($cursor -ceq '') { return $request.ContinueWith($rows, 'remaining') }
        return $request.Complete($rows)
    }.GetNewClosure()

    if ($cases.Count -ne 56) { throw 'Incomplete membership matrix.' }
    foreach ($case in 'empty', 'mismatch', 'invalid', 'different-authority') {
        $invalid = New-LinkProfile $target.Sid
        switch ($case) {
            'empty' { $invalid.Rules[2].parameters['Policy.PrivilegedSids'] = @() }
            'mismatch' { $invalid.Rules[2].parameters['Policy.PrivilegedSids'] = @($ordinary.Sid) }
            'invalid' { $invalid.Rules[2].parameters['Policy.PrivilegedSids'] = @('invalid') }
            'different-authority' { $invalid.PolicyAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc2' } }
        }
        try { $null = (New-ADAnalyzer -CatalogProfile $invalid -PageSource $source).Assessment.Plan() }
        catch {
            if ($_.Exception.GetBaseException() -is [ArgumentException]) { continue }
            throw
        }
        throw "Unexpected approval for $case."
    }

    function Assert-LinkResult($Result, [hashtable]$Changes) {
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($Result)
        $evidence = $report.Evaluation.Evidence
        if (-not [object]::ReferenceEquals($report.Evaluation, $Result) -or $Result.Status -cne 'Limited' -or
            $Result.PopulationCoverage -cne 'Limited' -or $evidence.FamilyStatus.Count -ne 2 -or
            $evidence.FamilyStatus['User'] -cne 'Terminal' -or $evidence.FamilyStatus['Computer'] -cne 'Terminal' -or
            $evidence.PagesAttempted -ne 3 -or $evidence.Observed -ne 57 -or $evidence.DuplicateObservations -or
            $Result.Decisions.Count -ne 281) { throw 'Membership changed acquired population, coverage or calls.' }
        $expected = @{ 'peer/computer.disabled.flag' = 'Observed' }
        foreach ($name in $cases.Keys) {
            $answers = if ($Changes.ContainsKey($name)) { $Changes[$name] } else { $cases[$name].Answers }
            $expiry = if ($name -ceq 'spoofed') { 'Finding' } else { 'ScopedNonfinding' }
            $outcomes = @($expiry) + $answers.Split('|')
            for ($i = 0; $i -lt 5; $i++) { $expected.Add("$name/$($checks[$i])", $outcomes[$i]) }
        }
        foreach ($decision in $report.Evaluation.Decisions) {
            $key = $decision.SubjectId + '/' + $decision.CheckId
            if (-not $expected.ContainsKey($key) -or $decision.Outcome -cne $expected[$key] -or
                $decision.RuleId -cne $decision.CheckId -or $decision.Family -cnotin 'User', 'Computer' -or
                ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
                ($decision.Outcome -cne 'Unknown' -and $decision.EvidenceId -cne ('input-' + $decision.SubjectId))) {
                throw "Unexpected membership decision for $key ($($decision.Outcome), expected $($expected[$key]))."
            }
            $expected.Remove($key)
        }
        if ($expected.Count) { throw 'A subject or outcome was lost.' }
        $text = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $report -Depth 10 -Compress
        if ($text -match 'S-1-5-21-|00000000-0000-0000-0000-00000000|PrimaryId|privilegedGroup.count":') {
            throw 'Leaked membership dependency evidence.'
        }
    }

    $profile = New-LinkProfile $target.Sid
    $owner = (New-ADAnalyzer -CatalogProfile $profile -PageSource $source).Assessment
    $plan = $owner.Plan()
    if ($requests.Count -or $attempts.Count -or ($plan.Families -join ',') -cne 'User,Computer' -or
        ($plan.ActiveChecks -join ',') -cne ($checks -join ',')) { throw 'Membership planning changed scope or called a provider.' }
    foreach ($index in 2, 3, 4) { $profile.Rules[$index].parameters['Policy.PrivilegedSids'][0] = $ordinary.Sid }
    $profile.MembershipAuthority.SourceId = 'dc2'
    try {
        $null = $owner.Scan($plan, [object[]]@())
        throw 'Membership required a request-bound page.'
    }
    catch {
        if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw }
    }
    $first = $owner.Scan($plan)
    Assert-LinkResult $first @{}
    $sealed = $owner.Collect($plan)
    if ($requests.Count -ne 6) { throw 'Unexpected scan or collection requests.' }
    # Removing the parent edge affects only nested. The other path still reaches the target.
    $middle.Ranges = @(New-Range @())
    Assert-LinkResult ($owner.Evaluate($plan, $sealed)) @{}
    Assert-LinkResult $first @{}
    if ($requests.Count -ne 6) { throw 'A passive report or evaluation reread membership.' }
    Assert-LinkResult ($owner.Scan($plan)) @{ nested = $no }

    $alternate = New-LinkProfile $ordinary.Sid
    $next = (New-ADAnalyzer -CatalogProfile $alternate -PageSource $source).Assessment
    $changed = @{
        primary = $no; direct = $no; nested = $no; diamond = $no; unreachable = $yes
        service = 'ScopedNonfinding|NotApplicable|NotObserved|Finding'
        'visible-and-hidden' = $gap
        'nested-gap' = $known
        interrupted = $known
        'bad-offset-0' = $known
        'bad-offset-2' = $known
    }
    Assert-LinkResult ($next.Scan($next.Plan())) $changed
    if ($requests.Count -ne 12 -or $attempts.Count) { throw 'Unexpected membership provider, dependency or fallback call.' }
    $operations = [Collections.Generic.HashSet[guid]]::new()
    $pages = [Collections.Generic.HashSet[guid]]::new()
    foreach ($start in 0, 3, 6, 9) {
        $operation = $requests[$start].CollectionId
        if ($operation -eq [guid]::Empty -or -not $operations.Add($operation)) { throw 'Reused membership operation.' }
        for ($i = 0; $i -lt 3; $i++) {
            $request = $requests[$start + $i]
            if ($request.Family -cne @('User', 'User', 'Computer')[$i] -or
                [string]$request.ContinuationToken -cne @('', 'remaining', '')[$i] -or
                $request.ScopeId -cne 'approved' -or $request.ReaderViewId -cne 'reader' -or
                $request.CollectionId -ne $operation -or $request.RequestId -eq [guid]::Empty -or
                -not $pages.Add($request.RequestId)) { throw 'Wrong mixed family or replayed request.' }
        }
    }
    Write-Host "PASS CatalogMembership $Loader 56 users and one computer, 281 decisions, dependency isolation"

    # The two checks share adminCount but ask different questions. Keep their
    # answers independent of the catalog order and of the report's totals.
    & {
        $legacyId = 'user.admincount.without.privileged.membership'
        $playbookId = 'playbook.attributes.stale.admincount'
        $legacy = $Lookup[$legacyId].Clone()
        $legacy.configuredCheckId = 'legacy-admin'
        $legacy.parameters = @{ 'Policy.PrivilegedSids' = @($target.Sid) }
        $playbook = $Lookup[$playbookId].Clone()
        $playbook.configuredCheckId = 'playbook-admin'
        $selection = @{
            ProfileId = 'admin-count'; ScopeId = 'approved'; ReaderViewId = 'reader'
            Families = @('User'); Rules = @($legacy, $playbook)
        }
        $roster = [string[]]@('legacy32','legacy64','playbook32','playbook64','zero32','zero64',
            'negative','text','fraction','wide','missing','forward','reverse','disputed')
        $initial = [ordered]@{
            legacy32 = 1; legacy64 = 1L; playbook32 = 1; playbook64 = 1L; zero32 = 0; zero64 = 0L
            negative = -1L; text = '1'; fraction = [decimal]1.5; wide = 4294967297L; missing = $null
            forward = 1; reverse = 1L; disputed = 1
        }
        $replays = [ordered]@{ forward = 1L; reverse = 1; disputed = 0L }
        function New-AdminRows($Values, [switch]$Managed) {
            foreach ($name in $Values.Keys) {
                $member = $name -cin 'playbook32','playbook64','reverse'
                $facts = @{
                    enabled = $true; wellKnownSid = $false; 'days.whenChanged' = 30
                    currentlyProtected = $name -cin 'legacy32','legacy64','forward'
                }
                if ($null -ne $Values[$name]) { $facts.adminCount = $Values[$name] }
                $row = @{
                    Family = 'User'; SubjectId = $name; EvidenceId = "input-$name"
                    ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true; Facts = $facts
                }
                if ($Managed) {
                    $row.Membership = @{
                        Family = 'User'; SubjectId = $name; EvidenceId = "input-$name"
                        ScopeId = 'approved'; ReaderViewId = 'reader'; Eligible = $true; Visible = $true
                        ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1'
                        PrimaryComplete = $true; PrimaryId = $null; Nodes = @(); Ranges = @(New-Range @())
                    }
                    if ($member) {
                        $row.Membership.PrimaryId = $target.Id
                        $row.Membership.Nodes = @($target)
                    }
                } else {
                    $facts.privilegeResolution = 'Complete'
                    $facts['privilegedGroup.count'] = [int]$member
                }
                $row
            }
        }
        function Assert-AdminReport($Report, [string]$Route) {
            $issued = $Report.Evaluation
            if ($issued.Status -cne 'Limited' -or $issued.BlockedChecks.Count -or
                $issued.Evidence.Observed -ne 14 -or $issued.Evidence.DuplicateObservations -ne 3 -or
                $issued.Decisions.Count -ne 28 -or ($issued.Plan.ActiveChecks -join '|') -cne 'legacy-admin|playbook-admin') {
                throw "Changed adminCount selection or positions via $Route."
            }
            # Independently pinned by Oracle-003 and Oracle-015. Every positive pair
            # has the same totals, so swapping checks must fail at the individual key.
            $expected = @{
                legacy32 = 'Finding|ScopedNonfinding'; legacy64 = 'Finding|ScopedNonfinding'
                playbook32 = 'ScopedNonfinding|Finding'; playbook64 = 'ScopedNonfinding|Finding'
                zero32 = 'NotApplicable|ScopedNonfinding'; zero64 = 'NotApplicable|ScopedNonfinding'
                negative = 'Unknown|Unknown'; text = 'Unknown|Unknown'; fraction = 'Unknown|Unknown'
                wide = 'Unknown|Unknown'; missing = 'Unknown|Unknown'; disputed = 'Unknown|Unknown'
                forward = 'Finding|ScopedNonfinding'; reverse = 'ScopedNonfinding|Finding'
            }
            foreach ($name in $roster) {
                Assert-IssuedDetail $Report User $name 2
                $actual = @($Report.InspectObject('User', $name).Decisions)
                $outcomes = $expected[$name].Split('|')
                foreach ($i in 0,1) {
                    $check = @('legacy-admin','playbook-admin')[$i]
                    $answer = $actual[$i]
                    $reason = switch ($outcomes[$i]) {
                        'Finding' { 'ConditionMet' }
                        'ScopedNonfinding' { 'ConditionNotMet' }
                        'NotApplicable' { 'OutsideRuleScope' }
                        'Unknown' {
                            if ($name -ceq 'disputed') { 'ConflictingIdentity' }
                            elseif ($i -eq 0) { 'ApplicabilityUnverified' }
                            else { 'InsufficientEvidence' }
                        }
                    }
                    $evidence = if ($outcomes[$i] -cne 'Unknown') { "input-$name" }
                    if ($answer.CheckId -cne $check -or $answer.RuleId -cne @($legacyId,$playbookId)[$i] -or
                        $answer.DefinitionVersion -ne 1 -or $answer.Outcome -cne $outcomes[$i] -or
                        $answer.Reason -cne $reason -or $answer.EvidenceId -cne $evidence) {
                        throw "adminCount $Route $name/$check expected $($outcomes[$i])/$reason, got $($answer.Outcome)/$($answer.Reason)."
                    }
                }
            }
            if ($Report.Totals['Finding'] -ne 6 -or $Report.Totals['ScopedNonfinding'] -ne 8 -or
                $Report.Totals['NotApplicable'] -ne 2 -or $Report.Totals['Unknown'] -ne 12) {
                throw "Changed adminCount report totals via $Route."
            }
        }
        $owner = (New-ADAnalyzer -CatalogProfile $selection).Assessment
        $inputRows = @(New-AdminRows $initial) + @(New-AdminRows $replays)
        $direct = $owner.Scan($owner.Plan(), $inputRows)
        Assert-AdminReport ([ADAnalyzer.Assessment.Reports]::ForCatalogScan($direct)) 'supplied'
        if ($direct.PopulationCoverage -cne 'Limited' -or $direct.Evidence.PagesAttempted) {
            throw 'Supplied adminCount evidence acquired a roster or made a read.'
        }
        $selection.MembershipAuthority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1' }
        $binding = @{ User = @{ SourceId = 'dc1'; AuthorityId = 'user-inventory' } }
        $inputs = @{
            'User/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Rows = [hashtable[]]@(New-AdminRows $initial -Managed); Next = 'again' }
            'User/again' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]@(New-AdminRows $replays -Managed) }
        }
        $job = New-CatalogWorkerCase $selection $binding @{ User = $roster } $inputs
        $fields = 'adminCount|currentlyProtected|days.whenChanged|enabled|privilegeResolution|privilegedGroup.count|wellKnownSid'
        if (($job.Plan.RequiredFacts('User') -join '|') -cne $fields) { throw 'Unexpected adminCount field selection.' }
        $report = Invoke-CatalogWorkerCase $job @('User/', 'User/again')
        Assert-AdminReport $report 'worker'
        $coverage = $report.Evaluation.Evidence.Population['User']
        if ($report.Evaluation.PopulationCoverage -cne 'Complete' -or $coverage.Expected -ne 14 -or
            $coverage.Matched -ne 14 -or $coverage.Observed -ne 14 -or $coverage.RepeatedRows -ne 3 -or
            $job.Order.Count -ne 3 -or $attempts.Count) { throw 'Wrong adminCount roster or extra dispatch.' }
        Write-Host "PASS CatalogAdminCount $Loader 14 users, 3 replays, 56 supplied and worker decisions"

        # A custom Int64 literal must still match its Int64 input after canonicalizing duplicate rows.
        $custom = $playbook.Clone()
        $custom.when = @{ all = @(
            @{ field = 'adminCount'; op = 'eq'; value = 1L }
            @{ field = 'currentlyProtected'; op = 'eq'; value = $false }
        ) }
        $selection.Rules = @($custom)
        $selection.Remove('MembershipAuthority')
        $owner = (New-ADAnalyzer -CatalogProfile $selection).Assessment
        $typed = $owner.Scan($owner.Plan(), @(New-AdminRows ([ordered]@{ playbook64 = 1L; playbook32 = 1 })))
        if ($typed.Decisions.Count -ne 2 -or $typed.Evidence.PagesAttempted -or
            ($typed.Decisions.Outcome -join '|') -cne 'Finding|Finding' -or
            ($typed.Decisions.Reason -join '|') -cne 'ConditionMet|ConditionMet') {
            throw 'Lost a configured Int64 adminCount comparison.'
        }
        Write-Host "PASS configured adminCount width via $Loader"
    }

    # Reuse the guarded synthetic reader contract with both authorities active.
    foreach ($command in 'Get-ADUserResultantPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy',
        'Get-ADDefaultDomainPasswordPolicy') {
        Set-Alias -Name $command -Value Stop-MembershipProbe -Scope Local -Force
    }
    $threshold = $Lookup['playbook.hygiene.membership.threshold'].Clone()
    $threshold.parameters = @{ maximumGroups = 1 }
    $lockout = $Lookup['resultant.lockout.attempts'].Clone()
    $lockout.parameters = @{ maximumAttempts = 5 }
    $authority = @{ ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1' }
    $jointProfile = @{
        ProfileId = 'membership-policy'; ScopeId = 'approved'; ReaderViewId = 'reader'; Families = @('User')
        Rules = @($threshold, $lockout); MembershipAuthority = $authority; PolicyAuthority = $authority
    }
    $joint = [ordered]@{}
    function Add-JointCase([string]$Name, [string]$Kind, $Graph, [string]$CountOutcome,
        [string]$PolicyOutcome, [bool]$Attested = $true) {
        $joint.Add($Name, @{
            Kind = $Kind; Graph = $Graph; Attested = $Attested; PolicyId = New-LinkId (3000 + $joint.Count)
            CountOutcome = $CountOutcome; PolicyOutcome = $PolicyOutcome
        })
    }
    $closed = @{ PrimaryComplete = $true; PrimaryId = $ordinary.Id; Nodes = @($ordinary); Ranges = @(New-Range @()) }
    $atLimit = $closed.Clone()
    $atLimit.Ranges = @(New-Range (@($ordinary.Id) * 16383))
    $overLimit = $closed.Clone()
    $overLimit.Ranges = @(New-Range (@($ordinary.Id) * 16384))
    $unresolved = $closed.Clone()
    $unresolved.Ranges = @(New-Range @($missing))
    Add-JointCase at-limit Group $atLimit ScopedNonfinding Finding
    Add-JointCase over-limit Default $overLimit Unknown Unknown
    Add-JointCase closed-default Default $closed ScopedNonfinding Finding
    Add-JointCase unattested Group $closed ScopedNonfinding Unknown $false
    Add-JointCase unresolved-group Group $unresolved Unknown Unknown
    Add-JointCase unresolved-default Default $unresolved Unknown Unknown
    Add-JointCase unresolved-direct Direct $unresolved Unknown Finding
    Add-JointCase unresolved-constructed Constructed $unresolved Unknown Finding
    Add-JointCase missing-group Group $null Unknown Unknown
    Add-JointCase missing-default Default $null Unknown Unknown

    $reads = [Collections.Generic.List[guid]]::new()
    $jointInputs = @{}
    $jointSource = {
        param($request)
        $reads.Add($request.CollectionId)
        if ($request.Family -cne 'User' -or $request.ContinuationToken -or
            $request.MembershipAuthority.SourceId -cne 'dc1' -or $request.PolicyAuthority.SourceId -cne 'dc1') {
            throw 'Unexpected membership and policy request.'
        }
        $rows = foreach ($name in $joint.Keys) {
            $item = $joint[$name]
            $binding = @{
                CollectionId = $request.CollectionId; RequestId = $request.RequestId; Family = 'User'
                SubjectId = $name; EvidenceId = "input-$name"; ScopeId = 'approved'; ReaderViewId = 'reader'
                ForestId = 'forest'; DomainId = 'domain'; SourceId = 'dc1'; Eligible = $true; Visible = $true
                ObservedFrom = $request.StartedAt; ObservedThrough = [DateTimeOffset]::UtcNow
            }
            $candidate = @{
                Kind = $item.Kind; PolicyId = $item.PolicyId; Version = 1; Precedence = 1; Visible = $true
                Values = @{ 'resultant.lockoutThreshold' = 7 }
            }
            $row = @{
                Family = 'User'; SubjectId = $name; EvidenceId = "input-$name"; Qualified = $true
                ScopeId = 'approved'; ReaderViewId = 'reader'
                Facts = @{ 'resultant.lockoutThreshold' = 4; membershipComplete = $true; distinctQualifyingGroupLowerBound = 0 }
                Policy = $binding + @{
                    Candidates = @($candidate); CandidatesComplete = $true; MembershipComplete = $item.Attested
                    DefaultProven = ($item.Kind -ceq 'Default')
                }
            }
            if ($null -ne $item.Graph) { $row.Membership = $binding + $item.Graph }
            $row
        }
        $jointInputs['User/'] = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]$rows }
        return $request.Complete($rows)
    }.GetNewClosure()

    function Assert-JointDecisions($Result) {
        $seen = @{}
        if ($Result.Evidence.PagesAttempted -ne 1 -or $Result.Evidence.FamilyStatus['User'] -cne 'Terminal' -or
            $Result.Evidence.Observed -ne 10 -or $Result.Decisions.Count -ne 20) { throw 'Unexpected joint coverage.' }
        foreach ($decision in $Result.Decisions) {
            $name = $decision.SubjectId
            $case = $joint[$name]
            $seen.Add("$name/$($decision.CheckId)", $true)
            if ($decision.CheckId -ceq $threshold.id) { $expected = $case.CountOutcome }
            elseif ($decision.CheckId -ceq $lockout.id) { $expected = $case.PolicyOutcome }
            else { throw 'Unexpected joint check.' }
            if ($decision.Outcome -cne $expected -or
                ($expected -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
                ($expected -cne 'Unknown' -and $decision.EvidenceId -cne "input-$name")) {
                throw "Incorrect joint decision for $name/$($decision.CheckId)."
            }
            if ($expected -ceq 'Finding') {
                if ($decision.Policy.Basis -cne $case.Kind -or $decision.Policy.PolicyId -ne $case.PolicyId) {
                    throw "Wrong policy for $name."
                }
            }
            elseif ($null -ne $decision.Policy) { throw "Unexpected policy for $name." }
        }
    }
    $jointOwner = (New-ADAnalyzer -CatalogProfile $jointProfile -PageSource $jointSource).Assessment
    $jointPlan = $jointOwner.Plan()
    if ($reads.Count -or $attempts.Count) { throw 'Unexpected joint planning read.' }
    Assert-JointDecisions ($jointOwner.Scan($jointPlan))
    $jointEvidence = $jointOwner.Collect($jointPlan)
    $jointSerial = $jointOwner.Evaluate($jointPlan, $jointEvidence)
    Assert-JointDecisions $jointSerial
    if ($reads.Count -ne 2 -or $reads[0] -eq $reads[1] -or $attempts.Count) { throw 'Unexpected joint reader call.' }
    Write-Host "PASS CatalogMembershipPolicy $Loader 10 users, 20 decisions, primary edge limit and policy closure"

    # Membership dependencies and assessed Group subjects share a run, not a roster.
    & {
        $mixed = New-LinkProfile $target.Sid
        $mixed.Families = @('User', 'Group')
        $mixed.Rules = @($threshold, $mixed.Rules[2], $Lookup['user.sid.history'],
            $Lookup['group.empty'], $Lookup['group.nested'])
        $enrollment = @{
            User = @{ SourceId = 'dc1'; AuthorityId = 'user-inventory' }
            Group = @{ SourceId = 'dc1'; AuthorityId = 'group-inventory' }
        }
        $rosters = @{
            User = [string[]]@('primary','direct','nested','repeated','visible-and-hidden',
                'closed','unresolved','duplicate-id','interrupted')
            Group = [string[]]@('empty','nested-group')
        }
        $users = foreach ($name in $rosters.User) {
            $graph = if ($name -ceq 'repeated') {
                @{ PrimaryComplete = $true; PrimaryId = $target.Id; Nodes = @($target)
                    Ranges = @((New-Range @($target.Id) 0 $false), (New-Range @($target.Id) 1)) }
            } else { $cases[$name].Graph.Clone() }
            # The earlier immutable-capture test deliberately removed this link.
            if ($name -ceq 'nested') { $graph.Nodes = @($target, (New-GroupNode 2006 @($target.Id))) }
            $proof = @{
                Family = 'User'; SubjectId = $name; EvidenceId = "input-$name"
                ScopeId = 'approved'; SourceId = 'dc1'; DomainId = 'domain'
                ForestId = 'forest'; ReaderViewId = 'reader'; Eligible = $true; Visible = $true
            }
            $facts = @{ enabled = $true; acctType = 'personal' }
            # History presence is independent of effective group membership.
            if ($name -cne 'unresolved') { $facts['sidHistory.count'] = [int]($name -ceq 'closed') }
            @{
                Family = 'User'; SubjectId = $name; EvidenceId = "input-$name"; Qualified = $true
                ScopeId = 'approved'; ReaderViewId = 'reader'; Facts = $facts; Membership = $proof + $graph
            }
        }
        $groups = foreach ($name in $rosters.Group) {
            $count = [int]($name -ceq 'nested-group')
            @{
                Family = 'Group'; SubjectId = $name; EvidenceId = "input-$name"; Qualified = $true
                ScopeId = 'approved'; ReaderViewId = 'reader'
                Facts = @{ 'orgUnit.L0' = 'Accounts'; 'members.count' = $count; 'memberOf.count' = $count }
            }
        }
        $dependency = @{ Family = 'Group'; ScopeId = 'approved'; ReaderViewId = 'reader'
            Role = 'Dependency'; SubjectId = $target.Id.ToString('D') }
        $inputs = @{
            'User/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Rows = [hashtable[]]($users[0..3]); Next = 'more' }
            'User/more' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]($users[4..8]) }
            'Group/' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]($groups + $dependency) }
        }
        $work = New-CatalogWorkerCase $mixed $enrollment $rosters $inputs
        $collections = [Collections.Generic.HashSet[guid]]::new()
        foreach ($terminal in $false, $true) {
            # Change only the last range's terminal bit on the same frozen Plan.
            $users[8].Membership.Ranges = @(New-Range @($ordinary.Id) 0 $terminal)
            $report = Invoke-CatalogWorkerCase $work @('User/','User/more','Group/')
            $result = $report.Evaluation
            $proof = $result.Evidence
            if (-not $collections.Add($proof.CollectionId) -or $result.PopulationCoverage -cne 'Complete' -or
                $result.Status -cne 'Limited' -or $result.Decisions.Count -ne 31 -or $result.BlockedChecks.Count -or
                $proof.Population.Count -ne 2 -or $proof.Observed -ne 11 -or $proof.Dependencies -ne 1 -or
                $attempts.Count -or $reads.Count -ne 2) { throw 'Mixed membership scope or read count changed.' }
            foreach ($id in $target.Id, $middle.Id, $hidden.Id, $ordinary.Id, $missing) {
                if ($null -ne $report.InspectObject('Group', $id.ToString('D'))) {
                    throw 'Dependency-only group became an assessed object.'
                }
            }
            $ledger = @{}
            foreach ($item in $result.Decisions) { $ledger.Add("$($item.SubjectId)/$($item.CheckId)", $item) }
            foreach ($family in 'User','Group') {
                $population = $proof.Population[$family]
                $size = $rosters[$family].Count
                if ($population.Expected -ne $size -or $population.Observed -ne $size -or
                    $population.Matched -ne $size -or $population.Reason -cne 'Complete') {
                    throw "Incorrect mixed roster for $family."
                }
                foreach ($name in $rosters[$family]) {
                    $expected = if ($family -ceq 'Group') {
                        @{
                            'group.empty' = if ($name -ceq 'empty') { 'Finding' } else { 'ScopedNonfinding' }
                            'group.nested' = if ($name -ceq 'nested-group') { 'Finding' } else { 'ScopedNonfinding' }
                        }
                    } else {
                        $gap = $name -cin 'unresolved','duplicate-id' -or ($name -ceq 'interrupted' -and !$terminal)
                        @{
                            'playbook.hygiene.membership.threshold' = if ($name -ceq 'nested') { 'Finding' }
                                elseif ($gap -or $name -ceq 'visible-and-hidden') { 'Unknown' } else { 'ScopedNonfinding' }
                            'user.personal.privileged.membership' = if ($gap) { 'Unknown' }
                                elseif ($name -cin 'closed','interrupted') { 'ScopedNonfinding' } else { 'Finding' }
                            'user.sid.history' = if ($name -ceq 'closed') { 'Finding' }
                                elseif ($name -ceq 'unresolved') { 'Unknown' } else { 'ScopedNonfinding' }
                        }
                    }
                    Assert-IssuedDetail $report $family $name $expected.Count
                    foreach ($check in $expected.Keys) {
                        $item = $ledger["$name/$check"]
                        $reference = if ($expected[$check] -cne 'Unknown') { "input-$name" }
                        if ($item.Family -cne $family -or $item.Outcome -cne $expected[$check] -or
                            $item.EvidenceId -cne $reference) { throw "Incorrect mixed result for $name/$check." }
                    }
                }
            }
            # Reset only the fixture's verified call logs after settlement.
            $entry = $null
            while ($work.Order.TryDequeue([ref]$entry)) {}
            while ($work.Pages.Calls.TryDequeue([ref]$entry)) {}
            while ($work.Proofs.Calls.TryDequeue([ref]$entry)) {}
        }
        Write-Host "PASS CatalogWorkerGroups $Loader 9 users, 2 assessed groups, one range change and 62 decisions"

        # A supplied but unconfirmed primary consumes one edge without proving a match.
        $edges = [ordered]@{ 'primary-only' = 0; 'at-limit' = 16383; 'over-limit' = 16384; 'no-primary' = 16384 }
        $bounded = foreach ($name in $edges.Keys) {
            $row = $users[0].Clone() # Primary only, with a known target and no direct ranges.
            $row.Membership = $row.Membership.Clone()
            $row.SubjectId = $row.Membership.SubjectId = $name
            $row.EvidenceId = $row.Membership.EvidenceId = "input-$name"
            $row.Membership.PrimaryComplete = $false
            if ($name -ceq 'no-primary') { $row.Membership.PrimaryId = $null }
            $row.Membership.Ranges = @(New-Range (@($target.Id) * $edges[$name]))
            $row
        }
        $boundRoster = @{ User = [string[]]@($edges.Keys); Group = $rosters.Group }
        $batch = @{
            'User/' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]$bounded }
            'Group/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Rows = [hashtable[]]@($groups[0], $dependency); Next = 'tail' }
            'Group/tail' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]@($groups[1]) }
        }
        $job = New-CatalogWorkerCase $mixed $enrollment $boundRoster $batch
        foreach ($denied in $false, $true) {
            if ($denied) { $batch['Group/tail'] = @{ Reply = 'Denied' } }
            $view = Invoke-CatalogWorkerCase $job @('User/','Group/','Group/tail')
            $result = $view.Evaluation
            $proof = $result.Evidence
            $admitted = 2 - [int]$denied
            $coverage = if ($denied) { 'Limited' } else { 'Complete' }
            $reason = if ($denied) { 'Denied' } else { 'Complete' }
            $group = $proof.Population['Group']
            if (-not $collections.Add($proof.CollectionId) -or $result.PopulationCoverage -cne $coverage -or
                $proof.Population['User'].Reason -cne 'Complete' -or $proof.Population['User'].Matched -ne 4 -or
                $group.Expected -ne 2 -or $group.Matched -ne $admitted -or $group.Reason -cne $reason -or
                $proof.Dependencies -ne 1 -or $result.Status -cne 'Limited' -or $result.BlockedChecks.Count -or
                $null -ne $view.InspectObject('Group', $target.Id.ToString('D')) -or
                ($denied -and $null -ne $view.InspectObject('Group', 'nested-group')) -or
                $attempts.Count -or $reads.Count -ne 2) { throw 'Wrong bounded membership coverage.' }

            $expected = @{ 'empty/group.empty' = 'Finding'; 'empty/group.nested' = 'ScopedNonfinding' }
            if (!$denied) {
                $expected['nested-group/group.empty'] = 'ScopedNonfinding'
                $expected['nested-group/group.nested'] = 'Finding'
            }
            foreach ($name in $edges.Keys) {
                Assert-IssuedDetail $view 'User' $name 3
                $expected["$name/playbook.hygiene.membership.threshold"] = 'Unknown'
                $expected["$name/user.personal.privileged.membership"] = if ($name -cin 'at-limit','no-primary') { 'Finding' } else { 'Unknown' }
                $expected["$name/user.sid.history"] = 'ScopedNonfinding'
            }
            foreach ($item in $result.Decisions) {
                $key = "$($item.SubjectId)/$($item.CheckId)"
                $reference = if ($expected[$key] -cne 'Unknown') { "input-$($item.SubjectId)" }
                if (!$expected.ContainsKey($key) -or $item.Outcome -cne $expected[$key] -or
                    $item.EvidenceId -cne $reference) { throw "Incorrect bounded membership result for $key ($($item.Outcome), expected $($expected[$key]))." }
                $expected.Remove($key)
            }
            if ($expected.Count) { throw 'Lost a bounded membership result.' }
            $entry = $null
            while ($job.Order.TryDequeue([ref]$entry)) {}
            while ($job.Pages.Calls.TryDequeue([ref]$entry)) {}
            while ($job.Proofs.Calls.TryDequeue([ref]$entry)) {}
        }
        Write-Host "PASS CatalogWorkerPrimaryBudget $Loader 4 incomplete primary controls, Group tail denial and 30 decisions"

        # The first segment repeats one ordinary identity. Only the final segment can
        # supply the second distinct group. The primary consumes one of 16,384 edges.
        $prefix = New-Range (@($ordinary.Id) * 16382) 0 $false
        $rangeRoster = @{
            User = [string[]]@('last', 'same-count', 'open', 'replay', 'hidden', 'wrong-view', 'over', 'primary-gap',
                'offset-exact', 'offset-over', 'terminal-exact', 'terminal-over', 'trailing-exact', 'trailing-over',
                'parent-exact', 'parent-over')
            Group = [string[]]@('empty', 'nested-group')
        }
        $rangeRows = foreach ($name in $rangeRoster.User) {
            $row = $users[0].Clone()
            $graph = $row.Membership.Clone()
            $row.SubjectId = $graph.SubjectId = $name
            $row.EvidenceId = $graph.EvidenceId = "input-$name"
            $graph.PrimaryId = $ordinary.Id
            $graph.Nodes = @($ordinary, $target)
            $tail = New-Range @($target.Id) 16382
            switch ($name) {
                'same-count' { $tail.Ids = @($ordinary.Id) }
                'open' { $tail.Ids = @($ordinary.Id); $tail.Terminal = $false }
                'replay' { $tail.Start = 0 }
                'hidden' { $graph.Nodes = @($ordinary, $hidden); $tail.Ids = @($hidden.Id) }
                'wrong-view' { $graph.ReaderViewId = 'other-reader' }
                'over' { $tail.Ids = @($target.Id, $target.Id) }
            }
            $graph.Ranges = @($prefix, $tail)
            if ($name -ceq 'primary-gap') {
                # The only visible route is primary. The separate direct edge is unresolved.
                $graph.PrimaryId = $target.Id
                $graph.Ranges = @(New-Range @($missing) 0 $false)
            }
            if ($name -cmatch '^(offset|terminal|trailing)-(exact|over)$') {
                # One independently qualified primary. Malformed ranges supply no
                # second group but their physical links still consume the allowance.
                $graph.PrimaryId = $target.Id
                $count = if ($Matches[2] -ceq 'exact') { 16383 } else { 16384 }
                $invalid = New-Range (@($ordinary.Id) * $count)
                $graph.Ranges = @($invalid)
                switch ($Matches[1]) {
                    'offset' { $invalid.Start = 1 }
                    'terminal' { $invalid.Remove('Terminal') }
                    'trailing' { $graph.Ranges = @((New-Range @()), $invalid) }
                }
            }
            if ($name -cin 'parent-exact', 'parent-over') {
                # Primary and direct repeat one identity but consume two edges. The
                # third reaches the target only through this group's terminal range.
                $graph.Ranges = @(New-Range @($ordinary.Id))
                $parentNode = $ordinary.Clone()
                $repeats = if ($name -ceq 'parent-exact') { 16381 } else { 16382 }
                $parentNode.Ranges = @(
                    New-Range @($target.Id)
                    New-Range (@($ordinary.Id) * $repeats) 1
                )
                $graph.Nodes = @($parentNode, $target)
            }
            $row.Membership = $graph
            $row
        }
        $rangeInputs = @{
            'User/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Rows = [hashtable[]]($rangeRows[0..3]); Next = 'more' }
            'User/more' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]($rangeRows[4..15]) }
            'Group/' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]($groups + $dependency) }
        }
        $rangeWork = New-CatalogWorkerCase $mixed $enrollment $rangeRoster $rangeInputs
        $userFacts = 'acctType|distinctQualifyingGroupLowerBound|enabled|membershipComplete|privilegeResolution|privilegedGroup.count|sidHistory.count'
        if (($rangeWork.Plan.RequiredFacts('User') -join '|') -cne $userFacts -or
            ($rangeWork.Plan.RequiredFacts('Group') -join '|') -cne 'memberOf.count|members.count|orgUnit.L0') {
            throw 'The ranged membership selection changed its field scope.'
        }
        $view = Invoke-CatalogWorkerCase $rangeWork @('User/', 'User/more', 'Group/')
        $result = $view.Evaluation
        $proof = $result.Evidence
        if (-not $collections.Add($proof.CollectionId) -or $result.PopulationCoverage -cne 'Complete' -or
            $result.Status -cne 'Limited' -or $result.Decisions.Count -ne 52 -or $result.BlockedChecks.Count -or
            $proof.Population.Count -ne 2 -or $proof.Observed -ne 18 -or $proof.Dependencies -ne 1 -or
            $proof.DuplicateObservations -or $attempts.Count -or $reads.Count -ne 2) {
            throw 'Ranged links altered the admitted population, decisions or dispatch.'
        }
        foreach ($family in 'User', 'Group') {
            $population = $proof.Population[$family]
            $size = $rangeRoster[$family].Length
            if ($population.Expected -ne $size -or $population.Matched -ne $size -or
                $population.Observed -ne $size -or $population.Reason -cne 'Complete') {
                throw "Ranged links altered $family coverage."
            }
        }
        foreach ($id in $target.Id, $ordinary.Id, $hidden.Id, $missing) {
            if ($null -ne $view.InspectObject('Group', $id.ToString('D'))) {
                throw 'A membership dependency became a report subject.'
            }
        }
        $expected = @{
            'Group/empty/group.empty' = 'Finding'
            'Group/empty/group.nested' = 'ScopedNonfinding'
            'Group/nested-group/group.empty' = 'ScopedNonfinding'
            'Group/nested-group/group.nested' = 'Finding'
        }
        foreach ($name in $rangeRoster.Group) { Assert-IssuedDetail $view Group $name 2 }
        foreach ($name in $rangeRoster.User) {
            Assert-IssuedDetail $view User $name 3
            $expected["User/$name/user.sid.history"] = 'ScopedNonfinding'
            $expected["User/$name/playbook.hygiene.membership.threshold"] = switch ($name) {
                'last' { 'Finding' }
                'parent-exact' { 'Finding' }
                'parent-over' { 'Unknown' }
                'same-count' { 'ScopedNonfinding' }
                default { 'Unknown' }
            }
            $expected["User/$name/user.personal.privileged.membership"] = switch ($name) {
                'parent-exact' { 'Finding' }
                'parent-over' { 'Unknown' }
                { $_ -cin 'last', 'primary-gap', 'offset-exact', 'terminal-exact', 'trailing-exact' } { 'Finding' }
                'same-count' { 'ScopedNonfinding' }
                default { 'Unknown' }
            }
        }
        $reasons = @{ Finding = 'ConditionMet'; ScopedNonfinding = 'ConditionNotMet'; Unknown = 'InsufficientEvidence' }
        foreach ($item in $result.Decisions) {
            $key = "$($item.Family)/$($item.SubjectId)/$($item.CheckId)"
            if (!$expected.ContainsKey($key)) { throw "Extra or repeated ranged decision $key." }
            $outcome = $expected[$key]
            $reference = if ($outcome -cne 'Unknown') { "input-$($item.SubjectId)" }
            if ($item.RuleId -cne $item.CheckId -or $item.DefinitionVersion -ne 1 -or
                $item.Outcome -cne $outcome -or $item.Reason -cne $reasons[$outcome] -or $item.EvidenceId -cne $reference) {
                throw "Wrong ranged decision $key ($($item.Outcome)/$($item.Reason), expected $outcome)."
            }
            $expected.Remove($key)
        }
        if ($expected.Count -or $rangeWork.Order.Count -ne 5) { throw 'Missing ranged decision or extra report read.' }
        if ($view.Totals['Finding'] -ne 10 -or $view.Totals['ScopedNonfinding'] -ne 20 -or $view.Totals['Unknown'] -ne 22) {
            throw 'The report changed ranged membership totals.'
        }
        Write-Host "PASS CatalogWorkerRanges $Loader 16 users, 2 assessed groups, 52 decisions including 4 malformed range pairs across subjects and parents"
    }

    $bindings = @{ User = @{ SourceId = 'dc1'; AuthorityId = 'user-inventory' } }
    $roster = @{ User = [string[]]@('at-limit','over-limit','closed-default','unattested','unresolved-group',
        'unresolved-default','unresolved-direct','unresolved-constructed','missing-group','missing-default') }
    $jointWork = New-CatalogWorkerCase $jointProfile $bindings $roster $jointInputs
    $workerReport = Invoke-CatalogWorkerCase $jointWork @('User/')
    Assert-JointDecisions $workerReport.Evaluation
    Assert-CatalogWorkerParity $workerReport.Evaluation $jointSerial
    if ($workerReport.Evaluation.PopulationCoverage -cne 'Complete' -or
        $workerReport.Evaluation.Evidence.Population['User'].Matched -ne 10 -or $reads.Count -ne 2) {
        throw 'Joint worker failed to reconcile ten independently approved users.'
    }

    # Reconcile visible aliases across admitted pages without letting a disputed
    # branch mask a separately qualified path or a raw account decision.
    $nodeA = New-GroupNode 4001
    $alias = $nodeA.Clone()
    $alias.Sid = 'S-1-5-21-111-222-333-14400'
    $nodeB = New-GroupNode 4002
    $collision = New-GroupNode 4003
    $collision.Sid = $nodeB.Sid
    $incomplete = New-GroupNode 4004
    $incomplete.Ranges[0].Remove('Terminal')
    $bridge = New-GroupNode 4001 @($target.Id)
    $profile = New-LinkProfile $target.Sid
    $profile.Families = @('User')
    $profile.Rules = @($profile.Rules[0], $profile.Rules[2], $lockout)
    $profile.PolicyAuthority = $authority
    $left = [ordered]@{
        a = @($nodeA)
        b = @($nodeB)
        replay = @($nodeA)
        survivor = @($nodeA, $target)
        partial = @($incomplete, $target)
        isolated = @($ordinary)
        inherited = @($bridge)
    }
    $right = [ordered]@{ c = @($alias); d = @($collision); replay = @($alias) }
    foreach ($reverse in $false, $true) {
        $aliasInputs = @{}
        $pageLog = [Collections.Generic.List[guid]]::new()
        $read = {
            param($request)
            $pageLog.Add($request.RequestId)
            $last = $null -ne $request.ContinuationToken
            $batch = if ($last -eq $reverse) { $left } else { $right }
            $rows = foreach ($name in $batch.Keys) {
                $proof = @{
                    Family = 'User'; SubjectId = $name; EvidenceId = "source-$name"
                    CollectionId = $request.CollectionId; RequestId = $request.RequestId
                    ScopeId = 'approved'; SourceId = 'dc1'; DomainId = 'domain'
                    ForestId = 'forest'; ReaderViewId = 'reader'; Eligible = $true; Visible = $true
                    ObservedFrom = $request.StartedAt; ObservedThrough = [DateTimeOffset]::UtcNow
                }
                $links = $proof.Clone()
                $links.PrimaryComplete = $true
                $links.PrimaryId = $null
                $links.Nodes = $batch[$name]
                $links.Ranges = @(@{ Start = 0; Ids = @($links.Nodes | ForEach-Object { $_.Id }); Terminal = $true })
                if ($name -ceq 'inherited') { $links.Nodes += $target }
                $policy = $proof.Clone()
                $policy.DefaultProven = $true
                $policy.CandidatesComplete = $true
                $policy.MembershipComplete = $true
                $policy.Candidates = @(@{
                    Kind = 'Default'; PolicyId = [guid]'00000000-0000-0000-0000-000000009900'
                    Precedence = 1; Version = 1; Visible = $true
                    Values = @{ 'resultant.lockoutThreshold' = 4 }
                })
                @{
                    Family = 'User'; SubjectId = $name; EvidenceId = "source-$name"; Qualified = $true
                    ScopeId = 'approved'; ReaderViewId = 'reader'; Membership = $links; Policy = $policy
                    Facts = @{ enabled = $true; acctType = 'personal'; passwordNeverExpires = $true }
                }
            }
            $aliasInputs['User/' + $request.ContinuationToken] = @{
                Reply = if ($last) { 'CompleteFrom' } else { 'ContinueFrom' }
                Rows = [hashtable[]]$rows; Source = 'dc1'; Next = 'again'
            }
            if (!$last) { return $request.ContinueWith(@($rows), 'again') }
            return $request.Complete(@($rows))
        }.GetNewClosure()
        $assessment = (New-ADAnalyzer -CatalogProfile $profile -PageSource $read).Assessment
        $intent = $assessment.Plan()
        if ($pageLog.Count) { throw 'Membership planning read from a provider.' }
        $observations = $assessment.Collect($intent)
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($assessment.Evaluate($intent, $observations))
        if ($pageLog.Count -ne 2 -or $attempts.Count -or $observations.DuplicateObservations -ne 1 -or
            $observations.FamilyStatus['User'] -cne 'Terminal' -or $report.Evaluation.Decisions.Count -ne 27) {
            throw 'Unexpected cross-page membership coverage.'
        }
        $answers = @{}
        foreach ($user in 'a', 'b', 'replay', 'survivor', 'partial', 'isolated', 'inherited', 'c', 'd') {
            $answers.Add("$user/account.expiry.flag", 'Finding')
            $answers.Add("$user/user.personal.privileged.membership", 'Unknown')
            $answers.Add("$user/resultant.lockout.attempts", 'Unknown')
        }
        $answers['survivor/user.personal.privileged.membership'] = 'Finding'
        $answers['partial/user.personal.privileged.membership'] = 'Finding'
        $answers['isolated/user.personal.privileged.membership'] = 'ScopedNonfinding'
        $answers['isolated/resultant.lockout.attempts'] = 'ScopedNonfinding'
        foreach ($decision in $report.Evaluation.Decisions) {
            $key = $decision.SubjectId + '/' + $decision.CheckId
            if ($decision.Outcome -cne $answers[$key] -or
                ($decision.Outcome -ceq 'Unknown' -and ($null -ne $decision.EvidenceId -or $null -ne $decision.Policy))) {
                throw "Unexpected cross-page result for $key in reverse order $reverse ($($decision.Outcome))."
            }
            $answers.Remove($key)
        }
        if ($answers.Count) { throw 'Missing membership outcomes.' }
        $reference = @{ User = [string[]]@('a','b','replay','survivor','partial','isolated','inherited','c','d') }
        $work = New-CatalogWorkerCase $profile $bindings $reference $aliasInputs
        $worker = Invoke-CatalogWorkerCase $work @('User/','User/again')
        Assert-CatalogWorkerParity $worker.Evaluation $report.Evaluation
        if ($pageLog.Count -ne 2 -or $attempts.Count -or $worker.Evaluation.Evidence.FamilyStatus['User'] -cne 'Terminal') {
            throw 'Joint worker took an alternate path.'
        }
    }
    Write-Host "PASS CatalogGroupIdentity $Loader 2 page orders, 54 decisions, alias and path isolation"
    Write-Host "PASS CatalogWorkerJoint $Loader 74 decisions, independent roster and disputed aliases"
    # Keep the roster fixed. Scalar hints on every row deliberately contradict
    # the graph and policy. Neither the hints nor an attestation replace a read.
    function New-ControlRow([string]$Name, [string]$Basis, [int]$Number) {
        $row = $jointInputs['User/'].Rows[2].Clone()
        $row.SubjectId = $Name
        $row.EvidenceId = "input-$Name"
        $row.Facts = @{ enabled = $true; passwordNeverExpires = $true
            membershipComplete = $true; distinctQualifyingGroupLowerBound = 2; 'resultant.lockoutThreshold' = 4 }
        foreach ($key in 'Membership','Policy') {
            $row[$key] = $row[$key].Clone()
            $row[$key].SubjectId = $Name
            $row[$key].EvidenceId = $row.EvidenceId
        }
        $row.Policy.DefaultProven = ($Basis -ceq 'Default')
        $row.Policy.Candidates = @(@{ Kind = $Basis; PolicyId = New-LinkId $Number; Version = 1
            Precedence = 1; Visible = $true; Values = @{ 'resultant.lockoutThreshold' = 7 } })
        return $row
    }
    $bases = @('Group','Default','Direct','Constructed')
    $targets = @{ User = [string[]]@('case0','case1','case2','case3') }
    foreach ($mode in 'Joint','PolicyOnly','NoPolicy','NoGraph','Neither','PolicyWithGraph','NoGraphEvidence') {
        $policy = $mode -cnotin 'NoPolicy','Neither'
        $graph = $mode -cnotin 'NoGraph','PolicyOnly','Neither'
        $withGraphRule = $mode -cnotin 'PolicyOnly','PolicyWithGraph'
        $useGraph = $graph -and $mode -cne 'NoGraphEvidence'
        $definition = $jointProfile.Clone()
        $definition.Rules = @($Lookup['account.expiry.flag'], $lockout)
        if ($withGraphRule) { $definition.Rules += $threshold }
        if (-not $policy) { $definition.Remove('PolicyAuthority') }
        if (-not $graph) { $definition.Remove('MembershipAuthority') }
        $rows = foreach ($i in 0..3) {
            $row = New-ControlRow "case$i" $bases[$i] (8100 + $i)
            if (-not $policy) { $row.Remove('Policy') }
            if (-not $useGraph) { $row.Remove('Membership') }
            $row
        }
        $inputPages = @{ 'User/' = @{ Reply = 'CompleteFrom'; Rows = [hashtable[]]$rows; Source = 'dc1' } }
        $job = New-CatalogWorkerCase $definition $bindings $targets $inputPages
        $definition.ReaderViewId = 'changed-after-plan'
        $definition.Rules = @()
        $answer = (Invoke-CatalogWorkerCase $job @('User/')).Evaluation
        $fields = $job.Pages.Calls.ToArray()[0].RequiredFacts
        if ($answer.PopulationCoverage -cne 'Complete' -or $answer.Decisions.Count -ne (8 + 4 * [int]$withGraphRule) -or
            ($fields -ccontains 'resultant.lockoutThreshold') -ne $policy -or
            ($fields -ccontains 'distinctQualifyingGroupLowerBound') -ne ($graph -and $withGraphRule)) {
            throw "Worker requested an unapproved field or lost a position for $mode."
        }
        $ledger = @{}
        foreach ($item in $answer.Decisions) { $ledger.Add("$($item.SubjectId)/$($item.CheckId)", $item) }
        foreach ($i in 0..3) {
            $expiry = $ledger["case$i/account.expiry.flag"]
            if ($expiry.Outcome -cne 'Finding' -or $expiry.EvidenceId -cne "input-case$i") {
                throw "Unrelated finding changed for case$i in $mode."
            }
            $effective = $ledger["case$i/resultant.lockout.attempts"]
            if ($policy -and ($useGraph -or $i -ge 2)) {
                if ($effective.Outcome -cne 'Finding' -or $effective.EvidenceId -cne "input-case$i" -or
                    $effective.Policy.Basis -cne $bases[$i] -or $effective.Policy.PolicyId -ne (New-LinkId (8100 + $i)) -or
                    $effective.Policy.CollectionId -ne $answer.Evidence.CollectionId) { throw "Wrong policy for case$i in $mode." }
            } else {
                $expected = if ($policy) { 'PolicyUnverified' } else { 'PolicyAuthorityMissing' }
                if ($effective.Outcome -cne 'Unknown' -or $effective.Reason -cne $expected -or
                    $null -ne $effective.EvidenceId -or $null -ne $effective.Policy) {
                    throw "Unqualified policy for case$i in $mode ($($effective.Outcome)/$($effective.Reason))."
                }
            }
            if (-not $withGraphRule) { continue }
            $links = $ledger["case$i/playbook.hygiene.membership.threshold"]
            if ($useGraph) {
                if ($links.Outcome -cne 'ScopedNonfinding' -or $links.EvidenceId -cne "input-case$i") {
                    throw "Wrong managed graph for case$i in $mode."
                }
            } elseif ($links.Outcome -cne 'Unknown' -or $null -ne $links.EvidenceId -or
                (-not $graph -and $links.Reason -cne 'MembershipAuthorityMissing')) {
                throw "Unqualified membership for case$i in $mode."
            }
        }
    }

    # The later identity contradicts both graph and policy. Only a page from
    # the same authorized acquisition may dispute the first subject.
    foreach ($mode in 'Bound','WrongSource','WrongCohort','WrongView') {
        $first = New-ControlRow lead Group 8200
        $last = New-ControlRow tail Group 8200
        $alias = $ordinary.Clone()
        $alias.Sid = $target.Sid
        $last.Membership.Nodes = @($alias)
        $last.Policy.Candidates[0].Values['resultant.lockoutThreshold'] = 2
        $definition = $jointProfile.Clone()
        $definition.Rules = @($Lookup['account.expiry.flag'], $lockout, $threshold)
        $inputPages = @{
            'User/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Next = 'tail'; Rows = [hashtable[]]@($first) }
            'User/tail' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]@($last) }
        }
        if ($mode -ceq 'WrongSource') { $inputPages['User/tail'].Source = 'dc2' }
        if ($mode -ceq 'WrongCohort') { $inputPages['User/tail'].Cohort = 'different' }
        $job = New-CatalogWorkerCase $definition $bindings @{User = @('lead','tail')} $inputPages
        if ($mode -ceq 'WrongView') { $job.Proofs.Inputs.User.Grant.ReaderViewId = 'different' }
        $view = (Invoke-CatalogWorkerCase $job @('User/','User/tail')).Evaluation
        if ($view.Decisions.Count -ne 6 -or $view.Status -cne 'Limited' -or
            ($view.PopulationCoverage -ceq 'Complete') -ne ($mode -ceq 'Bound')) { throw "Wrong closure for $mode." }
        $ledger = @{}
        foreach ($item in $view.Decisions) { $ledger.Add("$($item.SubjectId)/$($item.CheckId)", $item) }
        foreach ($who in 'lead','tail') {
            $expiry = $ledger["$who/account.expiry.flag"]
            $policy = $ledger["$who/resultant.lockout.attempts"]
            $links = $ledger["$who/playbook.hygiene.membership.threshold"]
            if ($expiry.Outcome -cne 'Finding' -or $expiry.EvidenceId -cne "input-$who") { throw 'Lost independent finding.' }
            if ($who -ceq 'lead' -and $mode -cin 'WrongSource','WrongCohort') {
                if ($policy.Outcome -cne 'Finding' -or $policy.Policy.Basis -cne 'Group' -or
                    $links.Outcome -cne 'ScopedNonfinding') { throw "A foreign page invalidated $who in $mode." }
            } elseif ($policy.Outcome -cne 'Unknown' -or $null -ne $policy.EvidenceId -or $null -ne $policy.Policy -or
                $links.Outcome -cne 'Unknown' -or $null -ne $links.EvidenceId -or
                ($mode -cne 'Bound' -and ($policy.Reason -cne 'PolicyUnverified' -or $links.Reason -cne 'MembershipUnverified'))) {
                throw "An unqualified join survived for $who in $mode ($($policy.Reason)/$($links.Reason))."
            }
        }
    }
    if ($attempts.Count -or $reads.Count -ne 2) { throw 'Unexpected fallback on authority controls.' }
    Write-Host "PASS CatalogWorkerAuthority $Loader 7 authority combinations and 4 disputed-page controls"

    # Use one closed membership graph and request-bound policy evidence for both
    # the unmodified playbook and the editable starter generated from those rules.
    & {
        function New-LockoutRow($Subject, $Number, $Limit, $Minutes, $Reset, $Basis = 'Direct') {
            $row = New-ControlRow $Subject $Basis $Number
            $values = @{
                'resultant.lockoutThreshold' = $Limit
                'resultant.unlockMode' = if ($Minutes -eq 0) { 'AdministratorOnly' } else { 'Timed' }
                'resultant.durationMinutes' = $Minutes
            }
            if ($null -ne $Reset) { $values['resultant.resetWindowMinutes'] = $Reset }
            $row.Policy.Candidates[0]['Values'] = $values
            $row
        }

        # Both versions prove AdministratorOnly. Omission is compatible with zero,
        # but not with positive minutes on another subject in the same version.
        $omitted = New-LockoutRow manual-omitted 8313 6 0 30
        $omitted.Policy.Candidates[0]['Values'].Remove('resultant.durationMinutes')
        $positive = New-LockoutRow manual-positive 8313 6 0 30
        $positive.Policy.Candidates[0]['Values']['resultant.durationMinutes'] = 30
        $laterOmitted = New-LockoutRow newer-omitted 8313 7 0 29
        $laterOmitted.Policy.Candidates[0]['Values'].Remove('resultant.durationMinutes')
        $laterOmitted.Policy.Candidates[0].Version = 2
        $laterZero = New-LockoutRow newer-zero 8313 7 0 29
        $laterZero.Policy.Candidates[0].Version = 2
        $firstPage = [hashtable[]]@(
            New-LockoutRow proven 8300 6 30 30 Default
            New-LockoutRow one 8301 1 30 30
            New-LockoutRow five 8302 5 30 30
            New-LockoutRow six 8303 6 30 30
            New-LockoutRow seven 8304 7 30 30
            New-LockoutRow longer 8305 6 31 31
            New-LockoutRow manual 8306 6 0 30
            New-LockoutRow timed-dispute 8307 6 30 30
            $omitted
            $laterOmitted
        )
        $unproven = New-LockoutRow unproven 8300 6 30 30 Default
        $unproven.Policy.DefaultProven = $false
        $manual = New-LockoutRow manual-dispute 8307 6 0 30
        # Manual unlock can omit minutes. Only the unlock mode disagrees here.
        $manual.Policy.Candidates[0]['Values'].Remove('resultant.durationMinutes')
        $newer = New-LockoutRow newer 8307 6 30 30
        $newer.Policy.Candidates[0].Version = 2
        $winner = New-LockoutRow tied 8311 6 30 30
        $loser = New-LockoutRow losing 8312 7 30 30
        $winner.Policy.Candidates = $loser.Policy.Candidates + $winner.Policy.Candidates
        $winner.Policy.TieWinner = New-LinkId 8311
        $unresolved = New-LockoutRow no-tie-proof 8311 6 30 30
        $unresolved.Policy.Candidates = $winner.Policy.Candidates
        $secondPage = [hashtable[]]@(
            $unproven
            New-LockoutRow short 8308 6 29 29
            New-LockoutRow early-reset 8309 6 30 29
            New-LockoutRow no-reset 8310 6 30 $null
            $manual
            $newer
            $winner
            $unresolved
            $positive
            $laterZero
        )
        $population = @{ User = [string[]]@(
            'proven','one','five','six','seven','longer','manual','timed-dispute',
            'unproven','short','early-reset','no-reset','manual-dispute','newer','tied','no-tie-proof',
            'manual-omitted','manual-positive','newer-omitted','newer-zero'
        ) }
        $selected = @{
            proven = 8300; one = 8301; five = 8302; six = 8303; seven = 8304; longer = 8305; manual = 8306
            'timed-dispute' = 8307; 'manual-dispute' = 8307; newer = 8307; short = 8308
            'early-reset' = 8309; 'no-reset' = 8310; tied = 8311
            'manual-omitted' = 8313; 'manual-positive' = 8313; 'newer-omitted' = 8313; 'newer-zero' = 8313
        }
        $checks = @('playbook.hygiene.membership.threshold', 'resultant.lockout.attempts',
            'resultant.lockout.duration', 'resultant.lockout.reset',
            'playbook.hygiene.lockout.threshold', 'playbook.hygiene.lockout.auto.unlock')
        $rules = @($threshold, $Lookup[$checks[1]], $Lookup[$checks[2]], $Lookup[$checks[3]],
            $Lookup[$checks[4]], $Lookup[$checks[5]])
        $catalog = $jointProfile.Clone()
        $catalog.Rules = $rules
        $starter = [ADAnalyzer.Assessment.DomainProfile]::Create('starter', 'approved', 'reader', $rules)
        $starter.DomainPolicy.DomainId = 'domain'
        $starter.PolicyAuthority = $authority
        $starter.MembershipAuthority = $authority
        $laterUsers = @('newer-omitted','newer-zero')
        foreach ($profile in $catalog, $starter) {
            $findings = @{
                'resultant.lockout.attempts' = @('seven') + $laterUsers
                'resultant.lockout.duration' = @('short')
                'resultant.lockout.reset' = @('short','early-reset') + $laterUsers
                'playbook.hygiene.lockout.threshold' = @('one','five','seven') + $laterUsers
                'playbook.hygiene.lockout.auto.unlock' = @('short','longer','manual') + $laterUsers
            }
            if ($profile.ProfileId -ceq 'starter') {
                $findings['resultant.lockout.duration'] = @('short','manual') + $laterUsers
                $findings['playbook.hygiene.lockout.threshold'] = @('seven') + $laterUsers
                $findings['playbook.hygiene.lockout.auto.unlock'] = @('short','manual') + $laterUsers
            }
            foreach ($reverse in $false, $true) {
                $pages = @{
                    'User/' = @{ Reply = 'ContinueFrom'; Next = 'tail'; Source = 'dc1'; Rows = $firstPage }
                    'User/tail' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = $secondPage }
                }
                if ($reverse) {
                    $pages['User/'].Rows = $secondPage
                    $pages['User/tail'].Rows = $firstPage
                }
                $work = New-CatalogWorkerCase $profile $bindings $population $pages
                $report = Invoke-CatalogWorkerCase $work @('User/','User/tail')
                $result = $report.Evaluation
                if ($result.PopulationCoverage -cne 'Complete' -or $result.Status -cne 'Limited' -or
                    $result.Evidence.Population['User'].Matched -ne 20 -or $result.Decisions.Count -ne 120 -or
                    $result.BlockedChecks.Count -or $attempts.Count -or $reads.Count -ne 2) {
                    throw 'Lockout evaluation changed coverage, blocked checks or attempted another read.'
                }
                $ledger = @{}
                foreach ($item in $result.Decisions) { $ledger.Add("$($item.SubjectId)/$($item.CheckId)", $item) }
                foreach ($name in $population.User) {
                    Assert-IssuedDetail $report User $name 6
                    foreach ($check in $checks) {
                        $item = $ledger["$name/$check"]
                        $policy = $check -cne $checks[0]
                        $unlock = $check -cin $checks[2], $checks[5]
                        $outcome = 'ScopedNonfinding'
                        $reason = 'ConditionNotMet'
                        if ($policy -and $name -cin 'unproven','no-tie-proof') {
                            $outcome = 'Unknown'
                            $reason = 'PolicyUnverified'
                        }
                        elseif (($unlock -and $name -cin 'timed-dispute','manual-dispute','manual-omitted','manual-positive') -or
                            ($check -ceq $checks[3] -and $name -ceq 'no-reset')) {
                            $outcome = 'Unknown'
                            $reason = 'InsufficientEvidence'
                        }
                        elseif ($policy -and $findings[$check] -ccontains $name) {
                            $outcome = 'Finding'
                            $reason = 'ConditionMet'
                        }
                        $evidence = if ($outcome -cne 'Unknown') { "input-$name" }
                        if ($item.RuleId -cne $check -or $item.CheckId -cne $check -or $item.SubjectId -cne $name -or
                            $item.Family -cne 'User' -or $item.Outcome -cne $outcome -or
                            $item.Reason -cne $reason -or $item.EvidenceId -cne $evidence) {
                            throw "Wrong lockout decision $($profile.ProfileId)/$name/$check ($($item.Outcome)/$($item.Reason))."
                        }
                        if (!$policy -or !$selected.ContainsKey($name)) {
                            if ($null -ne $item.Policy) { throw "Unexpected policy for $name/$check." }
                            continue
                        }
                        $basis = if ($name -ceq 'proven') { 'Default' } else { 'Direct' }
                        $version = if ($name -cin 'newer','newer-omitted','newer-zero') { 2 } else { 1 }
                        $reference = $item.Policy
                        if ($null -eq $reference -or $reference.PolicyId -ne (New-LinkId $selected[$name]) -or
                            $reference.Basis -cne $basis -or $reference.Version -ne $version -or
                            $reference.CollectionId -ne $result.Evidence.CollectionId -or
                            $reference.ObservedThrough -lt $reference.ObservedFrom) {
                            throw "Wrong lockout policy reference for $name/$check."
                        }
                    }
                }
            }
        }
        Write-Host "PASS CatalogWorkerLockout $Loader 20 users, 2 page orders, starter bounds and exact playbook, manual duration disputes, 480 decisions"
    }

    # Bind approval by configured check. A missing assignment must not hide a separate complexity decision.
    & {
        $id = 'playbook.service.fine.grained.password.policy'
        $check = 'service.approved-assignment'
        $peer = 'playbook.service.credential.complexity.policy'
        $template = $Lookup[$id].Clone()
        $template.configuredCheckId = $check
        $definition = [ADAnalyzer.Assessment.DomainProfile]::Create('service-policy', 'approved', 'reader',
            @($template, $Lookup[$peer]))
        $definition.DomainPolicy.DomainId = 'domain'
        $definition.DomainPolicy.InventorySourceId = 'fixture'
        $definition.DomainPolicy.InventoryVersion = 1
        $definition.PolicyAuthority = $authority
        $enrollment = @{ ServiceIdentity = @{ SourceId = 'dc1'; AuthorityId = 'services' } }
        $roster = @{ ServiceIdentity = [string[]]@('manual') }
        $row = New-ControlRow manual Default 8511
        $row.Remove('Membership')
        $row.Family = $row.Policy.Family = 'ServiceIdentity'
        $row.Facts = @{ manualServiceIdentity = $true; manualFineGrainedRequirement = $true; approvedSpnInScope = $true }
        $row.Policy.Candidates[0].Values = @{ 'resultant.complexityRequired' = $false }
        $pages = @{ 'ServiceIdentity/' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]@($row) } }
        foreach ($mode in 'approved','missing','invalid','default') {
            # The worker cannot close a ServiceIdentity membership graph. A default must stay unverified there.
            $row.Policy.DefaultProven = $mode -ceq 'default'
            $row.Policy.Candidates[0].Kind = if ($row.Policy.DefaultProven) { 'Default' } else { 'Direct' }
            $inventory = @{
                SourceId = 'fixture'; DomainId = 'domain'; ScopeId = 'approved'; Version = 1; Approved = $true
                ApprovalId = 'synthetic'; ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(5); Checks = @{}
            }
            $assignment = @{ approvedServicePolicyId = (New-LinkId 8512).ToString('D') }
            if ($mode -ceq 'invalid') { $assignment.approvedServicePolicyId = [guid]::Empty.ToString('D') }
            if ($mode -cne 'missing') { $inventory.Checks[$check] = @{ Bindings = $assignment } }
            $job = New-CatalogWorkerCase $definition $enrollment $roster $pages $inventory
            $assignment.approvedServicePolicyId = (New-LinkId 8511).ToString('D')
            $answer = (Invoke-CatalogWorkerCase $job @('ServiceIdentity/')).Evaluation
            $admitted = $mode -cin 'approved','default'
            $fields = $job.Pages.Calls.ToArray()[0].RequiredFacts
            if ($answer.PopulationCoverage -cne 'Complete' -or $answer.Decisions.Count -ne 2 -or
                $answer.BlockedChecks.Count -ne [int](!$admitted) -or
                ($fields -ccontains 'resultant.policyId') -ne $admitted -or
                ($fields -ccontains 'manualFineGrainedRequirement') -ne $admitted -or
                $fields -ccontains 'approvedServicePolicyId' -or $fields -cnotcontains 'resultant.complexityRequired') {
                throw "Unexpected service assignment scope in $mode."
            }
            $outcomes = @{}
            foreach ($item in $answer.Decisions) { $outcomes.Add($item.CheckId, $item) }
            foreach ($key in $check,$peer) {
                $item = $outcomes[$key]
                $ruleId = if ($key -ceq $peer) { $peer } else { $id }
                if ($item.RuleId -cne $ruleId -or $item.Family -cne 'ServiceIdentity' -or $item.SubjectId -cne 'manual') {
                    throw "Unexpected service identity for $key in $mode."
                }
                if ($key -ceq $check -and !$admitted) {
                    $reason = if ($mode -ceq 'missing') { 'InventoryCheckMissing' } else { 'InventoryCheckInvalid' }
                    if ($answer.BlockedChecks[$key] -cne $reason -or $item.Outcome -cne 'Unknown' -or
                        $item.Reason -cne $reason -or $null -ne $item.EvidenceId -or $null -ne $item.Policy) {
                        throw "Unapproved service assignment in $mode."
                    }
                    continue
                }
                if ($mode -ceq 'default') {
                    if ($item.Outcome -cne 'Unknown' -or $item.Reason -cne 'PolicyUnverified' -or
                        $null -ne $item.Policy -or $null -ne $item.EvidenceId) {
                        throw "An attestation alone qualified $key."
                    }
                    continue
                }
                if ($item.Outcome -cne 'Finding' -or $item.Reason -cne 'ConditionMet' -or $item.EvidenceId -cne 'input-manual' -or
                    $item.Policy.Basis -cne 'Direct' -or $item.Policy.PolicyId -ne (New-LinkId 8511) -or
                    $item.Policy.CollectionId -ne $answer.Evidence.CollectionId) {
                    throw "Unexpected service result for $key in $mode ($($item.Outcome)/$($item.Reason))."
                }
            }
        }
        Write-Host "PASS CatalogWorkerServicePolicy $Loader approved, missing, invalid and unverified default, 8 decisions"
    }

    # Equal numeric settings or matching labels never establish an assignment.
    & {
        $effective = 'resultant.length'
        $stored = 'policy.password.minimum.length'
        $definition = [ADAnalyzer.Assessment.DomainProfile]::Create('policy-layers', 'approved', 'reader',
            @($Lookup[$effective], $Lookup[$stored]))
        $definition.DomainPolicy.DomainId = 'domain'
        $definition.PolicyAuthority = $authority
        $definition.MembershipAuthority = $authority
        $bindings = @{
            User = @{ SourceId = 'dc1'; AuthorityId = 'accounts' }
            StoredAccountPolicySetting = @{ SourceId = 'copy'; AuthorityId = 'settings'; PositionChecks = @($stored) }
        }
        $roster = @{
            User = [string[]]@('strong','varied','hidden','proven','unproven')
            StoredAccountPolicySetting = [string[]]@('stored')
        }
        $label = (New-LinkId 8401).ToString('D')
        $runs = [Collections.Generic.HashSet[guid]]::new()
        foreach ($arm in 'baseline','stored-only','effective-only') {
            $users = [hashtable[]]@(foreach ($i in 0..4) {
                $name = $roster.User[$i]
                $basis = if ($i -ge 3) { 'Default' } else { 'Constructed' }
                $row = New-ControlRow $name $basis (8400 + [Math]::Min($i, 3))
                $row.Facts = @{ acctType = 'personal'; 'resultant.minimumLengthCharacters' = 24 }
                $row.Policy.Visible = $name -cne 'hidden'
                $row.Policy.DefaultProven = $name -ceq 'proven'
                $length = if ($name -ceq 'strong' -or ($name -ceq 'varied' -and $arm -ceq 'effective-only')) { 15 } else { 12 }
                $row.Policy.Candidates[0]['Values'] = @{ 'resultant.minimumLengthCharacters' = $length }
                $row
            })
            $setting = @{
                Family = 'StoredAccountPolicySetting'; SubjectId = 'stored'; EvidenceId = 'input-stored'
                ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
                Dimensions = @{ policyIdentity = $label; settingPosition = 'length' }
                Facts = @{
                    'ext.property.name' = 'Account'; 'property.setting.name' = 'MinimumPasswordLength'
                    'property.setting.valid' = $true; 'property.setting.secretPresent' = $null
                    'property.setting.value' = if ($arm -ceq 'stored-only') { 15 } else { 12 }
                }
            }
            $pages = @{
                'User/' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = $users }
                'StoredAccountPolicySetting/' = @{ Reply = 'CompleteFrom'; Source = 'copy'; Rows = [hashtable[]]@($setting) }
            }
            $job = New-CatalogWorkerCase $definition $bindings $roster $pages
            $job.Proofs.Inputs.StoredAccountPolicySetting.Grant.PositionContexts = @(@{
                SubjectId = 'stored'; CheckId = $stored; DefinitionVersion = 1
                Context = @{ policyIdentity = (New-LinkId 8401).ToString('D'); settingPosition = 'length' }
            })
            $report = Invoke-CatalogWorkerCase $job @('User/','StoredAccountPolicySetting/')
            $result = $report.Evaluation
            $positions = $result.PositionCoverage[$stored]
            if (!$runs.Add($result.Evidence.CollectionId) -or $result.PopulationCoverage -cne 'Complete' -or
                $result.Status -cne 'Limited' -or $result.BlockedChecks.Count -or $result.Decisions.Count -ne 6 -or
                $positions.Reason -cne 'Complete' -or $positions.Expected -ne 1 -or $positions.Matched -ne 1) {
                throw "Wrong policy context, roster or decision coverage for $arm."
            }

            $expected = @{
                strong = 'ScopedNonfinding'; varied = 'Finding'; hidden = 'Unknown'
                proven = 'Finding'; unproven = 'Unknown'; stored = 'Finding'
            }
            if ($arm -ceq 'stored-only') { $expected.stored = 'ScopedNonfinding' }
            if ($arm -ceq 'effective-only') { $expected.varied = 'ScopedNonfinding' }
            $policyIds = @{ strong = 8400; varied = 8401; proven = 8403 }
            foreach ($name in $expected.Keys) {
                $family = if ($name -ceq 'stored') { 'StoredAccountPolicySetting' } else { 'User' }
                $check = if ($name -ceq 'stored') { $stored } else { $effective }
                Assert-IssuedDetail $report $family $name 1
                $item = @($report.InspectObject($family, $name).Decisions)[0]
                $reason = if ($expected[$name] -ceq 'Unknown') { 'PolicyUnverified' }
                    elseif ($expected[$name] -ceq 'Finding') { 'ConditionMet' } else { 'ConditionNotMet' }
                $evidence = if ($expected[$name] -cne 'Unknown') { "input-$name" }
                if ($item.CheckId -cne $check -or $item.RuleId -cne $check -or $item.Outcome -cne $expected[$name] -or
                    $item.Reason -cne $reason -or $item.EvidenceId -cne $evidence) {
                    throw "Wrong policy decision for $arm/$name ($($item.Outcome)/$($item.Reason))."
                }
                if ($name -ceq 'stored') {
                    if ($item.Dimensions.Count -ne 2 -or $item.Dimensions['policyIdentity'] -cne $label -or
                        $item.Dimensions['settingPosition'] -cne 'length') { throw 'Lost stored setting context.' }
                } elseif ($item.Dimensions.Count) { throw "Leaked stored setting context into $arm/$name." }
                if (!$policyIds.ContainsKey($name)) {
                    if ($null -ne $item.Policy) { throw "Unexpected assignment for $arm/$name." }
                    continue
                }
                $basis = if ($name -ceq 'proven') { 'Default' } else { 'Constructed' }
                $ref = $item.Policy
                if ($null -eq $ref -or $ref.Basis -cne $basis -or $ref.PolicyId -ne (New-LinkId $policyIds[$name]) -or
                    $ref.Version -ne 1 -or $ref.CollectionId -ne $result.Evidence.CollectionId -or
                    $ref.ObservedFrom -gt $ref.ObservedThrough) { throw "Wrong effective reference for $arm/$name." }
            }
            if ($job.Order.Count -ne 4 -or $attempts.Count -or $reads.Count -ne 2) { throw 'Unexpected policy reread.' }
        }
        Write-Host "PASS CatalogWorkerPolicyLayers $Loader stored and effective changes isolated, 3 scans, 18 decisions"
    }

    # Use a fresh pair of managed readers for each operation. Hold the issuing
    # authority and the continuation separately, after the slot was reserved.
    $twoPages = @{
        'User/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Next = 'tail'
            Rows = [hashtable[]]@($jointInputs['User/'].Rows[2]) }
        'User/tail' = @{ Reply = 'CompleteFrom'; Source = 'dc1'
            Rows = [hashtable[]]@($jointInputs['User/'].Rows | Where-Object { $_.SubjectId -cne 'closed-default' }) }
    }
    function Assert-WorkerRefusal([scriptblock]$Action, [string]$Busy = '') {
        try { $null = & $Action }
        catch {
            $errorRecord = $_.Exception.GetBaseException()
            if ($Busy -and $errorRecord -is [InvalidOperationException] -and $errorRecord.Message -match $Busy) { return }
            if (-not $Busy -and $errorRecord -is [ArgumentException]) { return }
            throw
        }
        throw 'Unexpected successful worker action.'
    }
    $next = New-CatalogWorkerCase $jointProfile $bindings $roster $jointInputs
    $control = New-CatalogWorkerCase $jointProfile $bindings $roster $twoPages
    $readPages = $control.Pages.Callback
    $issueProof = $control.Proofs.Callback
    $wrong = @{ User = @{ SourceId = 'dc2'; AuthorityId = 'user-inventory' } }
    $multicast = [Delegate]::Combine($readPages, $readPages)
    Assert-WorkerRefusal { [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker($jointProfile, $multicast, $issueProof, $bindings) }
    Assert-WorkerRefusal { [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker($jointProfile, $readPages, $issueProof, $wrong) }
    Assert-WorkerRefusal { [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker($jointProfile, $jointSource, $issueProof, $bindings) }
    Assert-WorkerRefusal { [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker($jointProfile, $readPages, $issueProof, @{}) }
    Assert-WorkerRefusal { $control.Owner.Start($next.Plan) }
    Assert-WorkerRefusal { $control.Owner.Collect($control.Plan) }
    Assert-WorkerRefusal { $control.Owner.Evaluate($control.Plan, $jointEvidence) }
    Assert-WorkerRefusal { $jointOwner.Start($jointPlan) }
    if ($control.Order.Count -or $next.Order.Count -or $attempts.Count -or $reads.Count -ne 2) {
        throw 'A rejected worker route dispatched.'
    }

    foreach ($mode in 'Proof','Tail') {
        $job = New-CatalogWorkerCase $jointProfile $bindings $roster $twoPages
        $gate = $job.Proofs
        $sent = 0
        if ($mode -ceq 'Tail') {
            $gate = $job.Pages
            $sent = 2
            $gate.Notifying = [Threading.ManualResetEventSlim]::new()
            $gate.FinishNotification = [Threading.ManualResetEventSlim]::new()
        }
        if ($mode -ceq 'Proof') {
            $gate.TrySelfWait = [Threading.ManualResetEventSlim]::new()
            $gate.CheckedSelfWait = [Threading.ManualResetEventSlim]::new()
        }
        $gate.Entered = [Threading.ManualResetEventSlim]::new()
        $gate.Release = [Threading.ManualResetEventSlim]::new()
        $gate.HoldAt = [Math]::Max(1, $sent)
        $op = $job.Owner.Start($job.Plan)
        try {
            if (-not $gate.Entered.Wait(20000)) { throw "Worker did not reach $mode." }
            if ($mode -ceq 'Proof') {
                $gate.Owner = $job.Owner
                $gate.Operation = $op
                $gate.TrySelfWait.Set()
                if (-not $gate.CheckedSelfWait.Wait(15000) -or -not $gate.RejectedSelfWait) {
                    throw 'A child task was allowed to wait for its own worker.'
                }
            }
            $status = $job.Owner.Status($op)
            if ($status.Phase -cne 'Collecting' -or $status.Settled -or $status.ResultAvailable -or
                $status.CatalogPopulationAttempts -ne 1 -or $status.CatalogPageAttempts -ne $sent -or
                $status.DirectoryReadAttempts -or $status.Admissions -ne 1) { throw "Incorrect held progress at $mode." }
            Assert-WorkerRefusal { $next.Owner.Status($op) }
            Assert-WorkerRefusal { $next.Owner.Cancel($op) }
            Assert-WorkerRefusal { $next.Owner.GetResult($op) }
            Assert-WorkerRefusal { $next.Owner.Start($next.Plan) } 'at capacity'
            if (-not $job.Owner.Cancel($op) -or $job.Owner.Cancel($op)) { throw 'Expected a single cancellation.' }
            $active = $job.Owner.Shutdown($op, [timespan]::Zero)
            if ($active.Settled -or $active.ResultAvailable -or -not $active.CancellationRequested -or
                $active.Phase -cne 'Cancelling' -or $gate.TimedOut -or $gate.Release.IsSet) {
                throw "Worker released $mode before its response."
            }
            Assert-WorkerRefusal { $next.Owner.Start($next.Plan) } 'at capacity'
            $expectedCleanup = 'Complete'
            if ($mode -ceq 'Tail') {
                if (-not $gate.Notifying.Wait(20000)) { throw 'No cancellation notification.' }
                $gate.Release.Set()
                $wait = [Diagnostics.Stopwatch]::StartNew()
                while ($job.Owner.Status($op).CleanupState -ne 'Running' -and $wait.ElapsedMilliseconds -lt 20000) {
                    [Threading.Thread]::Sleep(10)
                }
                $pending = $job.Owner.Status($op)
                if ($pending.Settled -or $pending.CleanupState -cne 'Running' -or $gate.TimedOut) {
                    throw 'The worker did not retain cleanup ownership.'
                }
                Assert-WorkerRefusal { $next.Owner.Start($next.Plan) } 'at capacity'
                $gate.FinishNotification.Set()
                $expectedCleanup = 'NotificationFailed'
            }
            else { $gate.Release.Set() }
            try {
                $null = $job.Owner.GetResult($op)
                throw 'Unexpected success after cancellation.'
            } catch {
                if ($_.Exception.GetBaseException() -isnot [OperationCanceledException] -or
                    $_.Exception.ToString() -match 'Synthetic observer fault') { throw }
            }
            $final = $job.Owner.Status($op)
            if (-not $final.Settled -or $final.ResultAvailable -or $final.Phase -cne 'Cancelled' -or
                $final.CleanupState -cne $expectedCleanup -or $final.CatalogPageAttempts -ne $sent -or
                $final.CatalogPopulationAttempts -ne 1 -or $gate.TimedOut -or $gate.WrongThread -or
                $gate.Notifications -ne [int]($mode -ceq 'Tail') -or $job.Pages.Calls.Count -ne $sent -or
                $job.Proofs.Calls.Count -ne 1 -or $next.Order.Count) { throw "Unsettled or repeated $mode." }
        } finally {
            $gate.Release.Set()
            if ($null -ne $gate.TrySelfWait) { $gate.TrySelfWait.Set() }
            if ($null -ne $gate.FinishNotification) { $gate.FinishNotification.Set() }
            if (-not $job.Owner.Status($op).Settled) { $null = $job.Owner.Shutdown($op, [timespan]::FromSeconds(20)) }
            $op.Dispose()
            foreach ($signal in $gate.Release,$gate.Entered,$gate.Notifying,$gate.FinishNotification,$gate.TrySelfWait,$gate.CheckedSelfWait) {
                if ($null -ne $signal) { $signal.Dispose() }
            }
        }
    }
    $fresh = Invoke-CatalogWorkerCase $next @('User/')
    Assert-JointDecisions $fresh.Evaluation

    foreach ($reason in 'Denied','SourceFailure','PageAttemptLimitExceeded') {
        $definition = $jointProfile.Clone()
        $partial = $twoPages.Clone()
        $expectedPages = @('User/','User/tail')
        if ($reason -ceq 'PageAttemptLimitExceeded') {
            $definition.MaximumPageAttempts = 1
            $expectedPages = @('User/')
        } else {
            $partial['User/tail'] = @{ Reply = if ($reason -ceq 'Denied') { 'Denied' } else { 'Failure' } }
        }
        $job = New-CatalogWorkerCase $definition $bindings $roster $partial
        $view = (Invoke-CatalogWorkerCase $job $expectedPages).Evaluation
        if ($view.PopulationCoverage -cne 'Limited' -or $view.Status -cne 'Limited' -or
            $view.Evidence.Population['User'].Reason -cne $reason -or $view.Evidence.FamilyStatus['User'] -cne $reason -or
            $view.Evidence.Population['User'].Matched -ne 1 -or $view.Decisions.Count -ne 2 -or
            ($view.Decisions.SubjectId -join '|') -cne 'closed-default|closed-default' -or
            ($view.Decisions.Outcome -join '|') -cne 'ScopedNonfinding|Finding' -or
            $view.Decisions[1].Policy.Basis -cne 'Default') { throw "Wrong scoped answers after $reason." }
    }
    $control.Proofs.Inputs.User.Grant.ReaderViewId = 'different'
    $limited = (Invoke-CatalogWorkerCase $control @('User/','User/tail')).Evaluation
    if ($limited.PopulationCoverage -cne 'Limited' -or $limited.Evidence.Population.User.Reason -cne 'PopulationCoverageUnverified' -or
        $null -ne $limited.Evidence.Population.User.Expected -or $limited.Decisions.Count -ne 20 -or
        $attempts.Count -or $reads.Count -ne 2) { throw 'Unapproved roster closed worker coverage or triggered fallback.' }
    foreach ($exception in [OperationCanceledException]::new('private-token'),
        [Management.Automation.PipelineStoppedException]::new('private-token')) {
        $job = New-CatalogWorkerCase $jointProfile $bindings $roster @{ 'User/' = @{ Reply = 'Throw' } }
        $job.Pages.ProviderFailure = $exception
        $op = $job.Owner.Start($job.Plan)
        try {
            try { $null = $job.Owner.GetResult($op); throw 'A stopped provider issued a result.' }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -isnot [InvalidOperationException] -or $cause.Message -cne 'The packaged catalog worker failed.' -or
                    $_.Exception.ToString() -match 'private-token') { throw }
            }
            $failed = $job.Owner.Status($op)
            if (-not $failed.Settled -or $failed.Phase -cne 'Failed' -or $failed.CleanupState -cne 'Complete' -or
                $failed.ResultAvailable -or $failed.CancellationRequested -or $failed.CatalogPopulationAttempts -ne 1 -or
                $failed.CatalogPageAttempts -ne 1 -or ($job.Order.ToArray() -join '|') -cne 'proof/User|page/User/') {
                throw 'Provider cancellation was confused with owner cancellation.'
            }
        } finally { $op.Dispose() }
    }
    Write-Host "PASS CatalogWorkerControls $Loader admission, denial, held proof and continuation, cancellation and recovery"
} $lookup $Loader

# Exact quota targets belong to separate profiles. A single domain cannot satisfy both.
& {
    param($Lookup, $Loader)
    Set-StrictMode -Version 3.0
    $id = 'playbook.attributes.machine.account.quota'
    $other = $Lookup[$id].Clone()
    $other.configuredCheckId = 'quota.exact.one'
    $other.parameters = @{ expectedQuota = 1 }
    $checks = @($id, 'quota.exact.one')
    $rules = @($Lookup[$id], $other)
    $profiles = @(foreach ($target in 0,1) {
        [ADAnalyzer.Assessment.DomainProfile]::Create("domain-$target", 'approved', 'reader', @($rules[$target]))
    })
    $bindings = @{ Domain = @{ SourceId = 'domain-source'; AuthorityId = 'independent' } }
    $roster = @{ Domain = [string[]]@('approved') }
    $probe = New-CatalogWorkerCase $profiles[0] $bindings $roster @{}
    $conflict = [ADAnalyzer.Assessment.DomainProfile]::Create('contradiction', 'approved', 'reader', $rules)
    $refused = $false
    try {
        $owner = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
            $conflict, $probe.Pages.Callback, $probe.Proofs.Callback, $bindings).Assessment
        $null = $owner.Plan()
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        $refused = $cause -is [ArgumentException] -and $cause.Message.Contains('Potentially overlapping roles') -and
            $cause.Message.Contains($id) -and $cause.Message.Contains($checks[1]) -and $cause.Message.Contains('machineAccountQuota')
    }
    if (-not $refused -or $probe.Order.Count) { throw 'Contradictory quota settings must fail before acquisition.' }
    $failures = [Collections.Generic.List[string]]::new()
    $scans = 0
    $reads = 0
    $samples = [ordered]@{
        zero = @(0); wideZero = @(0L); one = @(1); wideOne = @(1L); limit = @([long][int]::MaxValue)
        missing = @($null); explicitNull = @($null); negative = @(-1L); overflow = @([long]2147483648)
        fraction = @([decimal]0.5); text = @('0'); boolean = @($false)
        lateReplay = @(1, 1L); lateDispute = @(0, 1L, 0)
        replay = @(0, 0L); reverse = @(1L, 1); conflict = @(0, 1L); disputed = @(1L, 0, 1L)
    }
    foreach ($name in $samples.Keys) {
        $rows = @(foreach ($value in $samples[$name]) {
            $facts = @{}
            if ($name -cne 'missing') { $facts.machineAccountQuota = $value }
            @{
                Family = 'Domain'; SubjectId = 'approved'; EvidenceId = 'domain-observation'
                ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true; Facts = $facts
            }
        })
        $pages = @{ 'Domain/' = @{
            Reply = 'CompleteFrom'; Source = 'domain-source'; Projection = 'machineAccountQuota'; Rows = [hashtable[]]$rows
        } }
        $trace = @('Domain/')
        if ($name -cin 'lateReplay','lateDispute') {
            # A continuation must reconcile its observations against the earlier page.
            $pages['Domain/tail'] = $pages['Domain/'].Clone()
            $pages['Domain/tail'].Rows = [hashtable[]]$rows[1..($rows.Count - 1)]
            $pages['Domain/'].Reply = 'ContinueFrom'
            $pages['Domain/'].Next = 'tail'
            $pages['Domain/'].Rows = [hashtable[]]@($rows[0])
            $trace += 'Domain/tail'
        }
        $quota = if ($name -cin 'zero','wideZero','replay') { 0 }
            elseif ($name -cin 'one','wideOne','reverse','lateReplay') { 1 }
            elseif ($name -ceq 'limit') { [int]::MaxValue }
            else { $null }
        foreach ($target in 0,1) {
            $worker = New-CatalogWorkerCase $profiles[$target] $bindings $roster $pages
            $report = Invoke-CatalogWorkerCase $worker $trace
            $result = $report.Evaluation
            $scans++
            $reads += $worker.Pages.Calls.Count
            $wanted = if ($null -eq $quota) { 'Unknown' }
                elseif ($quota -eq $target) { 'ScopedNonfinding' } else { 'Finding' }
            $status = if ($wanted -ceq 'Unknown') { 'Limited' } else { 'Complete' }
            $reason = if ($wanted -ceq 'Finding') { 'ConditionMet' }
                elseif ($wanted -ceq 'ScopedNonfinding') { 'ConditionNotMet' }
                elseif ($name -cin 'conflict','disputed','lateDispute') { 'ConflictingIdentity' }
                else { 'InsufficientEvidence' }
            if ($result.Evidence.Observed -ne 1 -or $result.Evidence.FamilyStatus['Domain'] -cne 'Terminal' -or
                $result.Decisions.Count -ne 1 -or $result.Evidence.DuplicateObservations -ne ($rows.Count - 1)) {
                throw "Unexpected domain quota observation count or coverage for $name target $target."
            }
            Assert-IssuedDetail $report Domain approved 1
            $decision = $result.Decisions[0]
            if ($result.Status -cne $status -or $decision.Outcome -cne $wanted -or $decision.Reason -cne $reason -or
                $decision.RuleId -cne $id -or $decision.CheckId -cne $checks[$target] -or
                $decision.SubjectId -cne 'approved' -or $decision.Family -cne 'Domain' -or $null -ne $decision.Policy -or
                ($wanted -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
                ($wanted -cne 'Unknown' -and $decision.EvidenceId -cne 'domain-observation')) {
                $failures.Add("$name target $target expected $wanted/$reason got $($decision.Outcome)/$($decision.Reason)")
            }
        }
    }
    if ($scans -ne 36 -or $reads -ne 40) { throw 'Incomplete quota controls.' }
    if ($failures.Count) { throw ('Domain quota mismatches. ' + ($failures -join ', ')) }
    Write-Host "PASS CatalogDomainQuota $Loader 18 cases per target, 36 scans, 40 pages, conflict refused before reads"
} $lookup $Loader

# One approved catalog of Domain objects. Each result belongs to this scope and reader.
& {
    param($Lookup, $Loader)
    Set-StrictMode -Version 3.0
    $id = 'playbook.attributes.machine.account.quota'
    $profile = @{
        ProfileId = 'domain-inventory'; ScopeId = 'approved'; ReaderViewId = 'reader'
        Families = @('Domain'); Rules = @($Lookup[$id])
    }
    $bindings = @{ Domain = @{ SourceId = 'domain-source'; AuthorityId = 'domain-register' } }
    $roster = @{ Domain = [string[]]@('alpha.invalid', 'beta.invalid') }
    $first = @{
        Family = 'Domain'; SubjectId = 'alpha.invalid'; EvidenceId = 'alpha-quota'
        ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true; Facts = @{ machineAccountQuota = 1 }
    }
    $dependency = @{
        Family = 'Domain'; SubjectId = 'beta.invalid'; Role = 'Dependency'
        ScopeId = 'approved'; ReaderViewId = 'reader'
    }
    foreach ($mode in 'both', 'denied', 'dependencyOnly', 'outside') {
        $second = @{
            Family = 'Domain'; SubjectId = 'beta.invalid'; EvidenceId = 'beta-quota'
            ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true; Facts = @{ machineAccountQuota = 0 }
        }
        $pages = @{
            'Domain/' = @{ Reply = 'ContinueFrom'; Source = 'domain-source'; Next = 'tail'
                Rows = [hashtable[]]@($first, $dependency) }
            'Domain/tail' = @{ Reply = 'CompleteFrom'; Source = 'domain-source'; Rows = [hashtable[]]@($second) }
        }
        $end = 'Terminal'
        switch ($mode) {
            'both' { $reason = 'Complete' }
            'denied' { $pages['Domain/tail'] = @{ Reply = 'Denied' }; $end = $reason = 'Denied' }
            'dependencyOnly' { $pages['Domain/tail'].Rows = [hashtable[]]@(); $reason = 'PopulationRosterMismatch' }
            'outside' { $second.ScopeId = 'other'; $end = $reason = 'InvalidPage' }
        }
        $worker = New-CatalogWorkerCase $profile $bindings $roster $pages
        if ($mode -ceq 'both') {
            $refused = $false
            try {
                $null = [ADAnalyzer.Assessment.CatalogAnalyzer]::CreateManagedWorker(
                    $profile, $worker.Pages.Callback, $worker.Proofs.Callback, @{ Forest = $bindings.Domain })
            }
            catch { $refused = $_.Exception.GetBaseException() -is [ArgumentException] }
            if (-not $refused -or $worker.Order.Count) { throw 'An unselected family binding reached collection.' }
        }
        $report = Invoke-CatalogWorkerCase $worker @('Domain/', 'Domain/tail')
        $result = $report.Evaluation
        $proof = $result.Evidence.Population['Domain']
        $both = $mode -ceq 'both'
        $observed = 1 + [int]$both
        $coverage = if ($both) { 'Complete' } else { 'Limited' }
        $status = if ($end -ceq 'Terminal') { 'Complete' } else { 'Limited' }
        if (($worker.Plan.RequiredFacts('Domain') -join '|') -cne 'machineAccountQuota' -or
            $result.PopulationCoverage -cne $coverage -or $result.Status -cne $status -or
            $result.Evidence.FamilyStatus['Domain'] -cne $end -or
            $result.Evidence.Dependencies -ne 1 -or $result.Evidence.Excluded -or $result.Evidence.Observed -ne $observed -or
            $proof.Reason -cne $reason -or $proof.Expected -ne 2 -or $proof.Observed -ne $observed -or
            $proof.Matched -ne $observed -or $proof.Missing -ne (2 - $observed) -or $proof.Unexpected -ne 0 -or
            $result.Decisions.Count -ne $observed -or $report.FindingsByObject.Count -ne 1) {
            throw "Wrong Domain object coverage in $mode."
        }
        Assert-IssuedDetail $report Domain alpha.invalid 1
        $finding = $report.FindingsByObject[0]
        if ($finding.Family -cne 'Domain' -or $finding.SubjectId -cne 'alpha.invalid' -or
            $finding.Findings.Count -ne 1 -or -not [object]::ReferenceEquals($finding.Findings[0], $result.Decisions[0]) -or
            $result.Decisions[0].CheckId -cne $id -or $result.Decisions[0].Outcome -cne 'Finding' -or
            $result.Decisions[0].EvidenceId -cne 'alpha-quota') { throw "Lost the scoped quota finding in $mode." }
        if ($both) {
            Assert-IssuedDetail $report Domain beta.invalid 1
            if ($result.Decisions[1].Outcome -cne 'ScopedNonfinding' -or $result.Decisions[1].EvidenceId -cne 'beta-quota') {
                throw 'The direct peer observation did not retain its own quota result.'
            }
        }
        elseif ($null -ne $report.InspectObject('Domain', 'beta.invalid')) { throw "Invented Domain detail in $mode." }
        if ($worker.Order.Count -ne 3) { throw 'Reporting reacquired Domain observations.' }
    }
    Write-Host "PASS CatalogDomainObjects $Loader scoped quota finding, denial, dependency-only and crossed scope"
} $lookup $Loader

# A signed duration sentinel must never validate a stored attempt count.
& {
    param($Lookup, $Loader)
    Set-StrictMode -Version 3.0
    $samples = [ordered]@{
        negative = -1; negativeLong = -1L; fraction = [decimal]7.5; text = '7'; boolean = $true
        missing = $null; nullValue = $null; overflow = 65537; large = [long]::MaxValue
        zero = 0; zeroLong = 0L; limit = 6; limitLong = 6L; high = 7; highLong = 7L; upper = 65536
        invalid = -1; protected = -1; uncertain = -1; duration = -1
    }
    $expected = @{}
    $batches = @{}
    $definition = @{
        ProfileId = 'stored-lockout'; ScopeId = 'approved'; ReaderViewId = 'reader'
        Families = @('StoredAccountPolicySetting', 'GroupPolicySetting')
        Rules = @($Lookup['policy.lockout.threshold'], $Lookup['policy.lockout.duration'],
            $Lookup['gpo.account.lockout.threshold'], $Lookup['gpo.account.lockout.duration'])
    }
    foreach ($family in $definition.Families) {
        $prefix = if ($family -ceq 'GroupPolicySetting') { 'gpo.account' } else { 'policy' }
        $batches[$family] = @(
            foreach ($name in $samples.Keys) {
                $dimensions = @{ policyIdentity = "policy-$family"; settingPosition = $name }
                if ($family -ceq 'GroupPolicySetting') { $dimensions.configuration = 'Computer' }
                $facts = @{
                    'ext.property.name' = 'Account'; 'property.setting.name' = 'LockoutBadCount'
                    'property.setting.value' = $samples[$name]; 'property.setting.valid' = $true
                    'property.setting.secretPresent' = $null
                }
                if ($name -ceq 'duration') { $facts['property.setting.name'] = 'LockoutDuration' }
                if ($name -ceq 'invalid') { $facts['property.setting.valid'] = $false }
                if ($name -ceq 'protected') { $facts['property.setting.secretPresent'] = $true }
                if ($name -ceq 'uncertain') { $facts.Remove('property.setting.secretPresent') }
                if ($name -ceq 'missing') { $facts.Remove('property.setting.value') }
                $threshold = if ($name -cin 'zero', 'zeroLong', 'high', 'highLong', 'upper') { 'Finding' }
                    elseif ($name -cin 'limit', 'limitLong') { 'ScopedNonfinding' }
                    elseif ($name -cin 'duration', 'invalid', 'protected') { 'NotApplicable' }
                    else { 'Unknown' }
                $duration = if ($name -ceq 'duration') { 'ScopedNonfinding' } else { 'NotApplicable' }
                $expected.Add("$prefix.lockout.threshold/$name", $threshold)
                $expected.Add("$prefix.lockout.duration/$name", $duration)
                @{
                    Family = $family; SubjectId = "policy-$family"; EvidenceId = "$family-$name"
                    ScopeId = 'approved'; ReaderViewId = 'reader'; Qualified = $true
                    Dimensions = $dimensions; Facts = $facts
                }
            }
        )
    }
    $source = {
        param($request)
        return $request.Complete($batches[$request.Family])
    }.GetNewClosure()
    $owner = (New-ADAnalyzer -CatalogProfile $definition -PageSource $source).Assessment
    $plan = $owner.Plan()
    $result = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Scan($plan)).Evaluation
    if ($result.Status -cne 'Limited' -or $result.Evidence.PagesAttempted -ne 2 -or
        $result.Evidence.Observed -ne 40 -or $result.Decisions.Count -ne 80) {
        throw 'Unexpected stored lockout coverage.'
    }
    foreach ($decision in $result.Decisions) {
        $name = $decision.Dimensions['settingPosition']
        $key = $decision.CheckId + '/' + $name
        if (!$expected.ContainsKey($key) -or $decision.Outcome -cne $expected[$key] -or
            ($decision.Outcome -ceq 'Unknown' -and $null -ne $decision.EvidenceId) -or
            ($decision.Outcome -cne 'Unknown' -and $decision.EvidenceId -cne ($decision.Family + '-' + $name))) {
            throw "Unexpected stored lockout result for $key ($($decision.Outcome))."
        }
        $expected.Remove($key)
    }
    if ($expected.Count) { throw 'Missing stored lockout results.' }
    # An explicit zero target suppresses the threshold comparison, not the duration rule.
    $definition.Rules = @(
        foreach ($row in $definition.Rules) {
            $copy = $row.Clone()
            if ($copy.id.EndsWith('.threshold')) {
                $copy.parameters = @{ 'Policy.LockoutThreshold' = 0 }
            }
            $copy
        }
    )
    $off = (New-ADAnalyzer -CatalogProfile $definition -PageSource $source).Assessment
    $suppressed = $off.Scan($off.Plan())
    if ($suppressed.Plan.DisabledChecks.Count -ne 2 -or $suppressed.Decisions.Count -ne 40 -or
        $suppressed.Evidence.PagesAttempted -ne 2 -or
        ($suppressed.Plan.ActiveChecks -join ',') -cne 'policy.lockout.duration,gpo.account.lockout.duration') {
        throw 'A zero target must suppress only the stored threshold rules.'
    }
    Write-Host "PASS CatalogStoredLockout $Loader 2 families, 40 settings, 80 decisions"
} $lookup $Loader

& {
    param($Lookup, $Loader)

    $calls = [Collections.Generic.List[string]]::new()
    function Stop-DomainDefaultRead {
        $calls.Add($MyInvocation.InvocationName)
        throw 'Unexpected domain starter read.'
    }
    foreach ($command in 'Get-ADUser', 'Get-ADComputer', 'Get-ADObject', 'Get-ADRootDSE',
        'Get-ADUserResultantPasswordPolicy', 'Get-ADDefaultDomainPasswordPolicy',
        'Get-GPO', 'Resolve-DnsName', 'Invoke-ADAnalyzerAuthorizedDirectoryRead') {
        Set-Alias -Name $command -Value Stop-DomainDefaultRead -Scope Local -Force
    }

    function Assert-StarterDecision([string[]]$Ids, [hashtable]$Facts, [string]$Expected) {
        foreach ($id in $Ids) {
            $template = $Lookup[$id]
            $profile = [ADAnalyzer.Assessment.DomainProfile]::Create(
                'test', 'example.invalid', 'reader', [object[]]@($template))
            $observation = @{
                Family = $template.family
                SubjectId = 'subject'
                EvidenceId = 'evidence'
                ScopeId = 'example.invalid'
                ReaderViewId = 'reader'
                Qualified = $true
                Facts = $Facts
            }
            if ($template.each) {
                $observation.Dimensions = @{}
                foreach ($position in $template.each) {
                    $observation.Dimensions[$position] = 'one'
                }
            }
            $profile.PolicyAuthority = @{
                ForestId = 'forest'
                DomainId = 'example.invalid'
                SourceId = 'fixture'
            }
            $state = @{ Reads = 0 }
            $provider = {
                param($request)
                $state.Reads++
                if ($request.Family -cne $observation.Family -or $null -ne $request.ContinuationToken -or
                    $request.RequiredFacts -ccontains 'domainCredentialClass') {
                    throw 'Unexpected starter request.'
                }
                $issued = $observation.Clone()
                $issued.Policy = @{
                    ForestId = 'forest'
                    DomainId = 'example.invalid'
                    SourceId = 'fixture'
                    ScopeId = $request.ScopeId
                    ReaderViewId = $request.ReaderViewId
                    CollectionId = $request.CollectionId
                    RequestId = $request.RequestId
                    Family = $request.Family
                    SubjectId = $issued.SubjectId
                    EvidenceId = $issued.EvidenceId
                    Eligible = $true
                    Visible = $true
                    ObservedFrom = $request.StartedAt
                    ObservedThrough = [DateTimeOffset]::UtcNow
                    DefaultProven = $false
                    Candidates = @(
                        @{
                            Kind = 'Constructed'
                            PolicyId = [guid]'00000000-0000-0000-0000-000000000015'
                            Version = 1
                            Visible = $true
                            Precedence = 1
                            Values = $issued.Facts
                        }
                    )
                }
                return $request.Complete(@($issued))
            }.GetNewClosure()
            $factory = (New-ADAnalyzer -CatalogProfile $profile -PageSource $provider).Assessment
            $plan = $factory.Plan()
            if ($state.Reads -ne 0) { throw 'Starter planning performed acquisition.' }
            $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($factory.Scan($plan))
            $direct = [ADAnalyzer.Assessment.CatalogAnalyzer]::new(
                $profile, $provider, [Threading.CancellationToken]::None).Assessment
            $intent = $direct.Plan()
            $capture = $direct.Collect($intent)
            $replay = $direct.Evaluate($intent, $capture)
            if ($state.Reads -ne 2 -or $calls.Count -or $report.Totals[$Expected] -ne 1) {
                throw "Starter $id expected $Expected issued $($report.Evaluation.Decisions[0].Outcome) reason $($report.Evaluation.Decisions[0].Reason) for $($Facts['property.setting.value'])."
            }
            foreach ($actual in $report.Evaluation, $replay) {
                $decision = $actual.Decisions[0]
                if ($actual.Decisions.Count -ne 1 -or $decision.CheckId -cne $id -or
                    $decision.SubjectId -cne 'subject' -or $decision.Outcome -cne $Expected -or
                    ($Expected -ceq 'Unknown' -and ($null -ne $decision.EvidenceId -or $actual.Status -cne 'Limited')) -or
                    ($Expected -cne 'Unknown' -and $decision.EvidenceId -cne 'evidence')) {
                    throw "Domain starter $id returned $($decision.Outcome) instead of $Expected."
                }
            }
        }
    }

    function Assert-StoredTarget($Setting, $Value, $Rule, $Outcome) {
        $facts = @{
            'ext.property.name' = 'Account'
            'property.setting.name' = $Setting
            'property.setting.value' = $Value
            'property.setting.valid' = $true
            'property.setting.secretPresent' = $null
        }
        Assert-StarterDecision @("policy.$Rule", "gpo.account.$Rule") $facts $Outcome
    }
    foreach ($n in 0, 1, 6, 7) {
        $expected = if ($n -in 1, 6) { 'ScopedNonfinding' } else { 'Finding' }
        Assert-StoredTarget 'LockoutBadCount' $n 'lockout.threshold' $expected
        Assert-StarterDecision @('resultant.lockout.attempts', 'playbook.hygiene.lockout.threshold') @{
            'resultant.lockoutThreshold' = $n
        } $expected
    }
    $durationIds = @('resultant.lockout.duration', 'playbook.hygiene.lockout.auto.unlock')
    foreach ($n in 29, 30, 31) {
        $expected = if ($n -eq 29) { 'Finding' } else { 'ScopedNonfinding' }
        Assert-StoredTarget 'LockoutDuration' $n 'lockout.duration' $expected
        Assert-StoredTarget 'ResetLockoutCount' $n 'lockout.reset' $expected
        Assert-StarterDecision $durationIds @{
            'resultant.lockoutThreshold' = 6
            'resultant.unlockMode' = 'Timed'
            'resultant.durationMinutes' = $n
        } $expected
        Assert-StarterDecision 'resultant.lockout.reset' @{
            'resultant.lockoutThreshold' = 6
            'resultant.resetWindowMinutes' = $n
        } $expected
    }
    Assert-StoredTarget 'LockoutDuration' ([int]-1) 'lockout.duration' 'Finding'
    Assert-StarterDecision $durationIds @{
        'resultant.lockoutThreshold' = 6
        'resultant.unlockMode' = 'AdministratorOnly'
    } 'Finding'
    Assert-StarterDecision $durationIds @{
        'resultant.lockoutThreshold' = 6
        'resultant.unlockMode' = 'Timed'
    } 'Unknown'

    foreach ($n in 89, 90, 91) {
        $expected = if ($n -eq 89) { 'ScopedNonfinding' } else { 'Finding' }
        $activity = @{
            enabled = $true
            wellKnownSid = $false
            'days.whenCreated' = 120
            'days.lastlogon' = $n
            'range.lastlogon' = 'known'
            'days.pwdLastSet' = $n
            'range.pwdLastSet' = 'known'
            confirmedInactivityLowerBoundDays = $n
            confirmedInactivityUpperBoundDays = $n
        }
        $inactivity = @('user.inactivity.logon', 'computer.inactivity.logon', 'computer.inactivity.password',
            'playbook.hygiene.dormant.user', 'playbook.hygiene.dormant.computer')
        Assert-StarterDecision $inactivity $activity $expected
        $activity.enabled = $false
        Assert-StarterDecision $inactivity $activity 'NotApplicable'
    }
    Assert-StarterDecision @('playbook.hygiene.dormant.user', 'playbook.hygiene.dormant.computer') @{
        enabled = $true
        confirmedInactivityLowerBoundDays = 89
        confirmedInactivityUpperBoundDays = 90
    } 'Unknown'

    $lengthIds = @('resultant.length', 'playbook.password.policy.length')
    foreach ($n in 14, 15) {
        $expected = if ($n -eq 14) { 'Finding' } else { 'ScopedNonfinding' }
        Assert-StoredTarget 'MinimumPasswordLength' $n 'password.minimum.length' $expected
        Assert-StarterDecision $lengthIds @{
            acctType = 'personal'
            'resultant.minimumLengthCharacters' = $n
        } $expected
    }
    foreach ($n in 23, 24) {
        $expected = if ($n -eq 23) { 'Finding' } else { 'ScopedNonfinding' }
        Assert-StoredTarget 'PasswordHistorySize' $n 'password.history' $expected
        Assert-StarterDecision @('resultant.history', 'playbook.password.policy.history') @{
            'resultant.historyCount' = $n
        } $expected
    }
    $credentialIds = $lengthIds + @('resultant.age.maximum', 'playbook.hygiene.password.age')
    $facts = @{
        acctType = 'non-personal'
        manualServiceIdentity = $true
        'resultant.minimumLengthCharacters' = 25
        'resultant.maximumAgeDays' = 365
        passwordAgeDays = 365
    }
    Assert-StarterDecision $credentialIds $facts 'ScopedNonfinding'
    $facts['resultant.minimumLengthCharacters'] = 24
    $facts['resultant.maximumAgeDays'] = 366
    $facts.passwordAgeDays = 366
    Assert-StarterDecision $credentialIds $facts 'Finding'
    $facts.managedServiceIdentity = $true
    Assert-StarterDecision $credentialIds $facts 'Unknown'
    $facts.Remove('manualServiceIdentity')
    Assert-StarterDecision $credentialIds $facts 'NotApplicable'
    $facts.Remove('managedServiceIdentity')
    $facts.domainCredentialClass = 'Manual'
    Assert-StarterDecision $credentialIds $facts 'Unknown'
    Assert-StarterDecision @('account.expiry.flag', 'user.service.password.expiration.flag') @{
        enabled = $true
        manualServiceIdentity = $true
        passwordNeverExpires = $true
    } 'Finding'
    # An invalid service flag must not settle a human or manual classification.
    # The same observation still proves the unrelated inactivity finding.
    $checks = @('account.expiry.flag', 'playbook.hygiene.password.age', 'user.inactivity.logon')
    $templates = foreach ($id in $checks) { $Lookup[$id] }
    $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('flags', 'example.invalid', 'reader', $templates)
    $owner = (New-ADAnalyzer -CatalogProfile $profile).Assessment
    $plan = $owner.Plan()
    foreach ($flag in 'managedServiceIdentity', 'manualServiceIdentity') {
        $row = @{
            Family = 'User'; SubjectId = 'sample'; EvidenceId = 'source'
            ScopeId = 'example.invalid'; ReaderViewId = 'reader'; Qualified = $true
            Facts = @{
                enabled = $true; acctType = 'personal'; passwordNeverExpires = $true; passwordAgeDays = 90
                wellKnownSid = $false; 'days.whenCreated' = 180; 'days.lastlogon' = 100; 'range.lastlogon' = 'known'
            }
        }
        if ($flag -ceq 'managedServiceIdentity') {
            $row.Facts.acctType = 'non-personal'
            $row.Facts.manualServiceIdentity = $true
            $row.Facts.passwordAgeDays = 365
        }
        $baseline = $owner.Scan($plan, @($row))
        if (($baseline.Decisions.Outcome -join ',') -cne 'Finding,ScopedNonfinding,Finding') {
            throw "An omitted $flag changed qualified evidence."
        }
        foreach ($invalid in 1, ([byte]1), @{ invalid = $true }) {
            $row.Facts[$flag] = $invalid
            $scan = $owner.Scan($plan, @($row))
            $split = $owner.Evaluate($plan, $owner.Collect($plan, @($row)))
            foreach ($view in $scan, $split) {
                $summary = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($view)
                if ($view.Status -cne 'Limited' -or ($view.Decisions.Outcome -join ',') -cne 'Unknown,Unknown,Finding' -or
                    $null -ne $view.Decisions[0].EvidenceId -or $null -ne $view.Decisions[1].EvidenceId -or
                    $summary.FindingsByObject.Count -ne 1 -or $summary.FindingsByObject[0].Findings.Count -ne 1 -or
                    $summary.FindingsByObject[0].Findings[0].CheckId -cne 'user.inactivity.logon' -or
                    $summary.FindingsByObject[0].Findings[0].EvidenceId -cne 'source') {
                    throw "Invalid $flag ($($invalid.GetType().Name)) yielded $($view.Decisions.Outcome -join ',')."
                }
            }
        }
    }
    if ($Lookup['resultant.length'].parameters.minimumCharacters -ne 12 -or
        $Lookup['playbook.hygiene.lockout.threshold'].when.op -cne 'ne') {
        throw 'A new domain profile changed a supplied template.'
    }
    Write-Host "PASS user expiry and invalid service flags via $Loader"
    Write-Host "PASS domain starter policy boundaries via $Loader"
} $lookup $Loader

# The same synthetic controller supports two independent checks. A rejected list
# must never supply an answer or invalidate the controller's other evidence.
& {
    $pipeId = 'playbook.dc.anonymous.pipe.allowlist'
    $rightId = 'playbook.dc.right.network.access'
    $definition = New-ADAnalyzerDomainProfile -ProfileId 'inventory-check' -ScopeId 'example.invalid' `
        -ReaderViewId 'reader' -Templates @($lookup[$pipeId], $lookup[$rightId])
    $definition.DomainPolicy.InventorySourceId = 'approved-inventory'
    $definition.DomainPolicy.InventoryVersion = 3
    $sid = 'S-1-5-32-544'
    $controller = @{
        Family = 'DomainController'
        SubjectId = 'synthetic-dc'
        EvidenceId = 'dc-evidence'
        ScopeId = 'example.invalid'
        ReaderViewId = 'reader'
        Qualified = $true
        Facts = @{
            configuredAnonymousPipeNames = @('SYNTHETIC')
            configuredNetworkAccessSids = @($sid)
        }
    }
    $profileInventory = @{
        Approved = $true
        ApprovalId = 'approval-1'
        SourceId = 'approved-inventory'
        Version = 3
        DomainId = 'example.invalid'
        ScopeId = 'example.invalid'
        ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1)
        Checks = @{
            $pipeId = @{ Parameters = @{ approvedPipeNames = @('SYNTHETIC') } }
            $rightId = @{ Parameters = @{ approvedSids = @($sid) } }
        }
    }
    $reads = @{ Calls = 0 }
    $source = {
        param($request)
        $reads.Calls++
        if ($request.Family -cne 'DomainController' -or $request.ContinuationToken) {
            throw 'Unsupported inventory fixture request.'
        }
        $request.Complete(@($controller))
    }.GetNewClosure()
    $owner = (New-ADAnalyzer -CatalogProfile $definition -ApprovedInventory $profileInventory -PageSource $source).Assessment
    $intent = $owner.Plan()
    if ($reads.Calls) { throw 'Inventory planning read the provider.' }
    $profileInventory.Checks[$pipeId].Parameters.approvedPipeNames[0] = 'CHANGED'
    $first = $owner.Scan($intent)
    if ($reads.Calls -ne 1 -or $first.Status -cne 'Complete' -or $first.Decisions.Count -ne 2 -or
        $first.Decisions[0].Outcome -cne 'ScopedNonfinding' -or $first.Decisions[1].Outcome -cne 'ScopedNonfinding') {
        throw 'The approved inventory was not frozen for the assessed domain.'
    }
    $direct = [ADAnalyzer.Assessment.CatalogAnalyzer]::new(
        [ADAnalyzer.Assessment.DomainProfile]::WithInventory($definition, $profileInventory)).Assessment
    $second = $direct.Scan($direct.Plan(), @($controller))
    if ($second.Decisions[0].Outcome -cne 'Finding' -or $second.Decisions[1].Outcome -cne 'ScopedNonfinding') {
        throw 'A separate direct owner failed to admit its own inventory.'
    }

    $profileInventory.Checks[$pipeId].Parameters.approvedPipeNames = @('SYNTHETIC')
    # A supplied example and a stripped needsBinding field do not grant approval.
    $definition.Rules[1].needsBinding = @()
    $definition.Rules[1].parameters.approvedSids = @($sid)
    $cases = @(
        @{ Reason = 'InventoryMissing' }
        @{ Reason = 'InventoryExpired'; Key = 'ExpiresUtc'; Value = [DateTimeOffset]::UtcNow.AddMinutes(-1) }
        @{ Reason = 'InventoryUnapproved'; Key = 'Approved'; Value = $false }
        @{ Reason = 'InventoryScopeMismatch'; Key = 'ScopeId'; Value = 'other-scope' }
        @{ Reason = 'InventoryDomainMismatch'; Key = 'DomainId'; Value = 'other.invalid' }
        @{ Reason = 'InventorySourceMismatch'; Key = 'SourceId'; Value = 'other-source' }
        @{ Reason = 'InventoryVersionMismatch'; Key = 'Version'; Value = 4 }
        @{ Reason = 'InventoryInvalid'; Key = 'Version'; Value = '3' }
        @{ Reason = 'InventoryCheckMissing'; Local = $true }
        @{ Reason = 'InventoryCheckInvalid'; Local = $true; Parameters = @{ approvedSids = @('invalid-sid') } }
        @{ Reason = 'InventoryCheckInvalid'; Local = $true; Parameters = @{ approvedSids = $sid } }
        @{ Reason = 'InventoryCheckInvalid'; Local = $true; Parameters = @{ approvedSids = @($sid); unexpected = 1 } }
    )
    foreach ($case in $cases) {
        $inputParameters = @{ CatalogProfile = $definition }
        if ($case.Local) {
            $inv = $profileInventory.Clone()
            $inv.Checks = @{ $pipeId = $profileInventory.Checks[$pipeId] }
            if ($case.Parameters) {
                $inv.Checks[$rightId] = @{ Parameters = $case.Parameters }
            }
            $inputParameters.ApprovedInventory = $inv
        }
        elseif ($case.Key) {
            $inv = $profileInventory.Clone()
            $inv[$case.Key] = $case.Value
            $inputParameters.ApprovedInventory = $inv
        }
        $owner = (New-ADAnalyzer @inputParameters).Assessment
        $scan = $owner.Scan($owner.Plan(), @($controller))
        $summary = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($scan)
        if ($summary.Evaluation.Status -cne 'Limited' -or $scan.Decisions.Count -ne 2 -or
            $scan.Decisions[1].Reason -cne $case.Reason -or $scan.Decisions[1].Outcome -cne 'Unknown' -or
            $null -ne $scan.Decisions[1].EvidenceId -or $scan.BlockedChecks[$rightId] -cne $case.Reason -or
            ($case.Local -and $scan.Decisions[0].Outcome -cne 'ScopedNonfinding') -or
            (-not $case.Local -and $scan.Decisions[0].Outcome -cne 'Unknown')) {
            throw "Inventory isolation failed for $($case.Reason)."
        }
    }
}
Write-Host "PASS domain inventory admission and check isolation via $Loader"

& {
    param($Templates, $Lookup, $Loader)

    $first = New-ADAnalyzerDomainProfile -ProfileId 'one' -ScopeId 'one.invalid' -ReaderViewId 'reader' -Templates $Templates
    $second = New-ADAnalyzerDomainProfile -ProfileId 'two' -ScopeId 'two.invalid' -ReaderViewId 'reader' -Templates $Templates
    $owner = (New-ADAnalyzer -CatalogProfile $first).Assessment
    $plan = $owner.Plan()
    if ($plan.DomainId -cne 'one.invalid' -or $plan.ActiveChecks.Count -ne 264 -or
        $plan.DisabledChecks.Count -ne 4 -or $plan.Families.Count -ne 52) {
        throw 'Domain starter changed template eligibility.'
    }
    $target = $first.Rules | Where-Object id -CEQ 'resultant.length'
    $other = $second.Rules | Where-Object id -CEQ 'resultant.length'
    $target.parameters.minimumCharacters = 99
    $target.when.any[0].all[1].op = 'gt'
    if ($other.parameters.minimumCharacters -ne 15 -or $other.when.any[0].all[1].op -cne 'lt' -or
        $Lookup['resultant.length'].parameters.minimumCharacters -ne 12) {
        throw 'Mutable profile contents escaped the domain.'
    }

    $domain = New-ADAnalyzerDomainProfile -ProfileId 'policies' -ScopeId 'one.invalid' -ReaderViewId 'reader' -Templates @(
        $Lookup['resultant.length']
        $Lookup['policy.password.minimum.length']
    )
    $user = @{
        Family = 'User'
        SubjectId = 'standard'
        EvidenceId = 'user-read'
        ScopeId = 'one.invalid'
        ReaderViewId = 'reader'
        Qualified = $true
        Facts = @{ acctType = 'personal'; 'resultant.minimumLengthCharacters' = 24 }
    }
    $plain = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($domain).Assessment
    $flat = $plain.Scan($plain.Plan(), @($user))
    if ($flat.Decisions[0].Reason -cne 'PolicyAuthorityMissing' -or $flat.Status -cne 'Limited') {
        throw 'An unbound policy scalar was credited.'
    }
    $domain.PolicyAuthority = @{ DomainId = 'one.invalid'; ForestId = 'forest'; SourceId = 'source' }
    $trace = [Collections.Generic.List[string]]::new()
    $reader = {
        param($request)
        $trace.Add($request.Family)
        if ($request.Family -ceq 'StoredAccountPolicySetting') {
            $setting = $user.Clone()
            $setting.Family = $request.Family
            $setting.SubjectId = 'stored'
            $setting.EvidenceId = 'setting-read'
            $setting.Dimensions = @{ policyIdentity = 'policy'; settingPosition = 'length' }
            $setting.Facts = @{
                'ext.property.name' = 'Account'
                'property.setting.valid' = $true
                'property.setting.secretPresent' = $null
                'property.setting.name' = 'MinimumPasswordLength'
                'property.setting.value' = 12
            }
            return $request.Complete(@($setting))
        }
        if ($request.Family -cne 'User') { throw 'Unexpected family.' }
        $items = foreach ($n in 1, 2, 3) {
            $row = $user.Clone()
            $row.SubjectId = "account-$n"
            $row.EvidenceId = "read-$n"
            $row.Policy = @{
                Family = 'User'
                SubjectId = $row.SubjectId
                EvidenceId = $row.EvidenceId
                CollectionId = $request.CollectionId
                RequestId = $request.RequestId
                ScopeId = $request.ScopeId
                ReaderViewId = $request.ReaderViewId
                ForestId = 'forest'
                DomainId = 'one.invalid'
                SourceId = 'source'
                ObservedFrom = $request.StartedAt
                ObservedThrough = [DateTimeOffset]::UtcNow
                DefaultProven = $false
                Visible = $n -ne 3
                Eligible = $true
                Candidates = @(
                    @{
                        Kind = 'Constructed'
                        PolicyId = [guid]("00000000-0000-0000-0000-00000000000$n")
                        Version = 1
                        Precedence = 1
                        Visible = $true
                        Values = @{ 'resultant.minimumLengthCharacters' = 18 - (3 * $n) }
                    }
                )
            }
            $row
        }
        return $request.Complete($items)
    }.GetNewClosure()
    $owner = (New-ADAnalyzer -CatalogProfile $domain -PageSource $reader).Assessment
    $plan = $owner.Plan()
    if ($trace.Count) { throw 'Domain Plan performed a read.' }
    $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Scan($plan))
    $decisions = $report.Evaluation.Decisions
    if (($trace -join ',') -cne 'User,StoredAccountPolicySetting' -or
        ($decisions.Outcome -join ',') -cne 'ScopedNonfinding,Finding,Unknown,Finding' -or
        $decisions[1].SubjectId -cne 'account-2' -or $decisions[1].Policy.CollectionId -ne $report.Evaluation.Evidence.CollectionId -or
        $decisions[2].Reason -cne 'PolicyUnverified' -or $null -ne $decisions[2].EvidenceId -or
        $decisions[3].SubjectId -cne 'stored' -or $null -ne $decisions[3].Policy) {
        throw 'Stored, effective and unqualified assignment evidence were conflated.'
    }

    $domain.DomainPolicy.DomainId = 'other.invalid'
    $refused = $false
    try { $null = New-ADAnalyzer -CatalogProfile $domain -PageSource $reader }
    catch { $refused = $_.Exception.Message -match 'unbound catalog' }
    if (!$refused -or $trace.Count -ne 2) { throw 'Domain mismatch was admitted.' }
    Write-Host "PASS separate domain profiles and effective assignments via $Loader"
} $templates $lookup $Loader

& {
    $groupCheck = 'group.privileged.foreign.member'
    $userCheck = 'user.personal.privileged.membership'
    $p = New-ADAnalyzerDomainProfile -ProfileId 'sid' -ScopeId 'example.invalid' -ReaderViewId 'reader' -Templates @(
        $lookup[$groupCheck]
        $lookup[$userCheck]
    )
    $p.DomainPolicy.InventorySourceId = 'source'
    $p.DomainPolicy.InventoryVersion = 1
    $inventory = @{
        Approved = $true
        ApprovalId = 'privilege'
        SourceId = 'source'
        DomainId = 'example.invalid'
        ScopeId = 'example.invalid'
        Version = 1
        ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1)
        Checks = @{
            $groupCheck = @{ Parameters = @{ 'Policy.PrivilegedSids' = @('S-1-5-32-544') } }
            $userCheck = @{ Parameters = @{ 'Policy.PrivilegedSids' = @('S-1-5-32-544') } }
        }
    }
    $api = (New-ADAnalyzer -CatalogProfile $p -ApprovedInventory $inventory).Assessment
    $rows = foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-545', 'invalid', '') {
        $facts = @{ privilegedGroup = $sid -ne 'S-1-5-32-544'; 'foreignSecurityPrincipalMembers.count' = 1 }
        if ($sid) { $facts.groupSid = $sid }
        @{
            Family = 'Group'
            SubjectId = "group-$sid"
            EvidenceId = "sid-$sid"
            ScopeId = 'example.invalid'
            ReaderViewId = 'reader'
            Qualified = $true
            Facts = $facts
        }
    }
    $rows += @{
        Family = 'User'
        SubjectId = 'personal'
        EvidenceId = 'membership'
        ScopeId = 'example.invalid'
        ReaderViewId = 'reader'
        Qualified = $true
        Facts = @{ enabled = $true; acctType = 'personal'; 'privilegedGroup.count' = 20; privilegeResolution = 'Complete' }
    }
    $result = $api.Scan($api.Plan(), $rows)
    if (($result.Decisions.Outcome -join ',') -cne 'Finding,NotApplicable,Unknown,Unknown,Unknown' -or
        $result.BlockedChecks[$userCheck] -cne 'MembershipAuthorityMissing') {
        throw 'Unbound privilege claims were credited.'
    }

    $p = New-ADAnalyzerDomainProfile -ProfileId 'age' -ScopeId 'example.invalid' -ReaderViewId 'reader' -Templates @(
        $lookup['resultant.age.minimum']
        $lookup['resultant.age.maximum']
    )
    $p.Rules[0].parameters.minimumDays = 91
    $rejected = $false
    try { $null = (New-ADAnalyzer -CatalogProfile $p).Assessment.Plan() }
    catch {
        $message = $_.Exception.ToString()
        $rejected = $message.Contains('class default (resultant.age.minimum)') -and
            $message.Contains('class default (resultant.age.maximum)') -and
            $message.Contains('contradict each other on resultant.passwordAgeDays')
    }
    if (!$rejected) { throw 'Missing authority hid conflicting age bounds.' }
    Write-Host "PASS domain privilege authority and conflicting age bounds via $Loader"
}

& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $attempts = [Collections.Generic.List[string]]::new()
    function Stop-RoleProbe {
        $attempts.Add($MyInvocation.InvocationName)
        throw 'Unexpected acquisition during domain role selection.'
    }
    foreach ($command in 'Get-ADUser', 'Get-ADComputer', 'Get-ADGroup', 'Get-ADGroupMember',
        'Get-ADObject', 'Get-ADPrincipalGroupMembership', 'Get-ADUserResultantPasswordPolicy',
        'Resolve-DnsName', 'New-PSDrive', 'Invoke-WebRequest', 'Invoke-ADAnalyzerAuthorizedDirectoryRead') {
        Set-Alias -Name $command -Value Stop-RoleProbe -Scope Local -Force
    }
    try { Get-ADGroupMember } catch { }
    if ($attempts.Count -ne 1) { throw 'Role guard did not intercept acquisition.' }
    $attempts.Clear()

    function New-RoleDefinition($Id, $Selector, $Check, $Parameter, $Value) {
        @{
            Id = $Id
            Family = 'User'
            Selector = $Selector
            Overrides = @(@{ CheckId = $Check; Parameter = $Parameter; Value = $Value })
        }
    }
    function New-MemberRequirement($Id, $Selector, $Check, $Mode, $Target) {
        @{
            Id = $Id
            Family = 'User'
            Selector = $Selector
            Overrides = @(@{ CheckId = $Check; Membership = $Mode; Target = $Target })
        }
    }
    function New-RoleObservation($Id, $Age) {
        @{
            Family = 'User'
            SubjectId = $Id
            EvidenceId = "evidence-$Id"
            ScopeId = 'example.invalid'
            ReaderViewId = 'reader'
            Qualified = $true
            Facts = @{
                enabled = $true
                wellKnownSid = $false
                acctType = 'personal'
                'days.whenCreated' = 200
                'days.lastlogon' = $Age
                'range.lastlogon' = 'known'
                passwordNeverExpires = $false
            }
        }
    }

    $age = 'user.inactivity.logon'
    $key = 'Policy.UserInactivityDays'
    $profile = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'roles', 'example.invalid', 'reader', @($Lookup[$age], $Lookup['account.expiry.flag']))
    $profile.DomainPolicy.Roles = @(
        New-RoleDefinition 'Operator' @{ Attribute = 'department'; Equals = 'Ops' } $age $key 45
        New-RoleDefinition 'Admin' @{ NamePrefix = 'WK-' } $age $key 30
    )
    $all = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'all', 'example.invalid', 'reader', @($Lookup.Values))
    $all.DomainPolicy.Roles = $profile.DomainPolicy.Roles
    $allPlan = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($all).Assessment.Plan()
    if ($allPlan.ActiveChecks.Count -ne 264 -or $allPlan.Families.Count -ne 52) {
        throw 'Role projection changed template eligibility.'
    }
    $rows = @(
        New-RoleObservation 'both' 35
        New-RoleObservation 'one' 45
        New-RoleObservation 'ordinary' 89
        New-RoleObservation 'missing' 35
        New-RoleObservation 'unverified' 35
    )
    $rows[0].Facts['role.name'] = 'wk-one'
    $rows[1].Facts['role.name'] = 'account-two'
    $rows[2].Facts['role.name'] = 'SVC-three'
    $rows[4].Facts['role.name'] = 'account-five'
    foreach ($i in 0, 1, 3) { $rows[$i].Facts['role.attribute.department'] = 'Ops' }
    $rows[2].Facts['role.attribute.department'] = 'Finance'
    $reads = [Collections.Generic.List[guid]]::new()
    $source = {
        param($request)
        $reads.Add($request.CollectionId)
        if ($request.Family -cne 'User' -or $request.ContinuationToken -or
            $request.RequiredFacts -cnotcontains 'role.name' -or
            $request.RequiredFacts -cnotcontains 'role.attribute.department' -or
            $request.RequiredFacts -ccontains 'domainCredentialClass') {
            throw 'Incorrect role request.'
        }
        return $request.Complete($rows)
    }.GetNewClosure()
    # Vary one boundary at a time. The extra check keeps every over-limit ID otherwise valid.
    & {
        $templates = foreach ($n in 1..129) {
            $copy = $Lookup[$age].Clone()
            $copy.configuredCheckId = "inactivity-$n"
            $copy
        }
        $candidate = [ADAnalyzer.Assessment.DomainProfile]::Create(
            'override-limits', 'example.invalid', 'reader', $templates)
        $candidate.PolicyAuthority = @{ DomainId = 'example.invalid'; ForestId = 'forest'; SourceId = 'page' }
        function Assert-RolePlan([string]$Case, [object[]]$Roles, [bool]$Allowed) {
            $candidate.DomainPolicy.Roles = $Roles
            $admitted = $null
            $refused = $false
            try { $admitted = (New-ADAnalyzer -CatalogProfile $candidate -PageSource $source).Assessment.Plan() }
            catch {
                $problem = $_.Exception.GetBaseException()
                if ($Allowed -or $problem -isnot [ArgumentException] -or
                    $problem.Message -cne 'Invalid, unsupported or unbound catalog input.') { throw }
                $refused = $true
            }
            if ($reads.Count -or $attempts.Count -or ($refused -eq $Allowed) -or
                ($Allowed -and ($null -eq $admitted -or $admitted.ActiveChecks.Count -ne 129 -or
                    $admitted.RequiredFacts('User') -cnotcontains 'role.name'))) {
                throw "Unexpected role admission or provider attempt for $Case."
            }
        }
        $single = New-RoleDefinition 'One' @{ NamePrefix = 'R-' } 'inactivity-1' $key 30
        Assert-RolePlan 'integer' @($single) $true
        foreach ($limit in 'MaximumPageAttempts','MaximumRetainedBytes','CollectionDeadlineMilliseconds') {
            foreach ($bad in '4096', ([long]4096), 1.5, $false, 0, -1) {
                $candidate[$limit] = $bad
                Assert-RolePlan "invalid $limit $($bad.GetType().Name) $bad" @($single) $false
            }
            $candidate.Remove($limit)
        }
        $candidate.MaximumPageAttempts = 3
        $candidate.MaximumRetainedBytes = 16777216
        $candidate.CollectionDeadlineMilliseconds = 10000
        $frozen = (New-ADAnalyzer -CatalogProfile $candidate -PageSource $source).Assessment.Plan()
        $candidate.ScopeId = 'wider.invalid'
        $candidate.MaximumPageAttempts = 4
        $candidate.MaximumRetainedBytes = 33554432
        if ($reads.Count -or $attempts.Count -or $frozen.ScopeId -cne 'example.invalid' -or
            $frozen.DomainId -cne 'example.invalid' -or $frozen.UsesAutomaticPaging() -or
            $frozen.MaximumPageAttempts -ne 3 -or $frozen.MaximumRetainedBytes -ne 16777216) {
            throw 'The selected scope or explicit limits changed after admission.'
        }
        $candidate.ScopeId = 'example.invalid'
        $candidate.Remove('MaximumPageAttempts')
        $candidate.Remove('MaximumRetainedBytes')
        $candidate.Remove('CollectionDeadlineMilliseconds')
        foreach ($value in '30', ([long]30), -1) {
            $single.Overrides[0].Value = $value
            Assert-RolePlan "invalid $($value.GetType().Name) $value" @($single) $false
        }
        $single.Overrides[0].Value = 30
        $single.Family = 'Computer'
        Assert-RolePlan 'wrong family' @($single) $false
        $single.Family = 'User'
        $single.Overrides[0].CheckId = 'unknown'
        Assert-RolePlan 'unknown check' @($single) $false
        $single.Overrides[0].CheckId = 'inactivity-1'
        $candidate.PolicyAuthority.DomainId = 'other.invalid'
        Assert-RolePlan 'wrong authority domain' @($single) $false
        $candidate.PolicyAuthority.DomainId = 'example.invalid'
        $roles = foreach ($n in 1..129) {
            New-RoleDefinition "Role-$n" @{ NamePrefix = "R-$n-" } 'inactivity-1' $key 30
        }
        Assert-RolePlan '128 roles' $roles[0..127] $true
        Assert-RolePlan '129 roles' $roles $false
        $roles[1].Id = 'ROLE-1'
        Assert-RolePlan 'duplicate role' $roles[0..1] $false
        $roles[1].Id = 'Role-2'
        $changes = foreach ($n in 1..129) {
            @{ CheckId = "inactivity-$n"; Parameter = $key; Value = 30 }
        }
        $roles[0].Overrides = $changes
        Assert-RolePlan '129 changes in one role' @($roles[0]) $false
        foreach ($n in 0..3) { $roles[$n].Overrides = $changes[0..127] }
        Assert-RolePlan '4 roles with 128 changes each' $roles[0..3] $true
        Assert-RolePlan '513 changes across 5 roles' $roles[0..4] $false
        Write-Host "PASS domain typed overrides and role limits before acquisition via $Loader"
    }

    $factory = (New-ADAnalyzer -CatalogProfile $profile -PageSource $source).Assessment
    $direct = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($profile).Assessment
    [array]::Reverse($profile.DomainPolicy.Roles)
    $reversed = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($profile).Assessment
    [array]::Reverse($profile.DomainPolicy.Roles)
    $plan = $factory.Plan()
    $intent = $direct.Plan()
    if ($reads.Count -ne 0) { throw 'Planning read a subject.' }
    $profile.DomainPolicy.Roles[1].Overrides[0].Value = 99
    $profile.DomainPolicy.Roles[0].Selector['Equals'] = 'Finance'
    $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($factory.Scan($plan))
    $capture = $direct.Collect($intent, $rows)
    $opposite = $reversed.Scan($reversed.Plan(), $rows)
    $rows[0].Facts['role.name'] = 'changed'
    $expected = @('Finding', 'Finding', 'ScopedNonfinding', 'Unknown', 'Unknown')
    foreach ($result in $report.Evaluation, $opposite, $direct.Evaluate($intent, $capture)) {
        if ($result.Decisions.Count -ne 10 -or $result.Status -cne 'Limited') {
            throw 'Role evaluation lost outcomes or uncertainty.'
        }
        for ($i = 0; $i -lt $rows.Count; $i++) {
            $d = $result.Decisions[2 * $i]
            if ($d.SubjectId -cne $rows[$i].SubjectId -or $d.CheckId -cne $age -or
                $d.Outcome -cne $expected[$i] -or $result.Decisions[2 * $i + 1].Outcome -cne 'ScopedNonfinding') {
                throw "Role selection changed outcome for row $i."
            }
            if ($i -ge 3 -and ($d.Reason -cnotlike 'RoleUnverified/*' -or $null -ne $d.EvidenceId)) {
                throw 'Missing role evidence was treated as absence.'
            }
        }
    }

    $computer = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'hosts', 'example.invalid', 'reader', @($Lookup['computer.inactivity.logon']))
    $server = New-RoleDefinition 'Server' @{ NamePrefix = 'SVR' } 'computer.inactivity.logon' 'Policy.ComputerInactivityDays' 180
    $server.Family = 'Computer'
    $computer.DomainPolicy.Roles = @($server)
    $hosts = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($computer).Assessment
    $machines = foreach ($name in 'svr-test', 'service', 'unknown') {
        $hostRow = New-RoleObservation $name 100
        $hostRow.Family = 'Computer'
        if ($name -cne 'unknown') { $hostRow.Facts['role.name'] = $name }
        $hostRow
    }
    $status = $hosts.Scan($hosts.Plan(), $machines)
    if (($status.Decisions.Outcome -join ',') -cne 'ScopedNonfinding,Finding,Unknown') {
        throw 'A computer role failed to replace the class default only on a qualified selector.'
    }

    $authority = @{ SourceId = 'page'; ForestId = 'forest'; DomainId = 'example.invalid' }
    $policy = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'credential', 'example.invalid', 'reader', @($Lookup['resultant.length']))
    $policy.PolicyAuthority = $authority
    $policy.DomainPolicy.Roles = @(
        New-RoleDefinition 'Staff' @{ NamePrefix = 'OPS' } 'resultant.length' minimumCharacters 12
        New-RoleDefinition 'Manager' @{ Attribute = 'isManager'; Equals = $true } 'resultant.length' minimumCharacters 14
        New-RoleDefinition 'Worker' @{ NamePrefix = 'OPS' } 'resultant.length' manualMinimumCharacters 28
    )
    $page = {
        param($request)
        $reads.Add($request.CollectionId)
        $batch = foreach ($i in 0, 1, 2, 3) {
            $facts = @{
                'role.name' = 'OPS-user'
                'role.attribute.isManager' = ($i -eq 0)
                'resultant.minimumLengthCharacters' = 80
                domainCredentialClass = 'Human'
            }
            if ($i -lt 2) { $facts.acctType = 'personal' }
            if ($i -eq 2) { $facts.manualServiceIdentity = $true }
            $length = if ($i -eq 2) { 26 } else { 13 }
            $selected = @{
                Kind = 'Constructed'
                PolicyId = [guid]'00000000-0000-0000-0000-000000000701'
                Version = 1 + $i
                Precedence = 1
                Visible = $true
                Values = @{ 'resultant.minimumLengthCharacters' = $length }
            }
            $row = @{
                Family = 'User'
                SubjectId = "person-$i"
                EvidenceId = "obs-$i"
                ScopeId = 'example.invalid'
                ReaderViewId = 'reader'
            }
            $row.Policy = $row.Clone() + $authority + @{
                ObservedFrom = $request.StartedAt
                ObservedThrough = [DateTimeOffset]::UtcNow
                CollectionId = $request.CollectionId
                RequestId = $request.RequestId
                Eligible = $true
                Visible = $true
                DefaultProven = $false
                Candidates = @($selected)
            }
            $row.Qualified = $true
            $row.Facts = $facts
            $row
        }
        return $request.Complete($batch)
    }.GetNewClosure()
    $owner = (New-ADAnalyzer -CatalogProfile $policy -PageSource $page).Assessment
    $actual = $owner.Scan($owner.Plan())
    if (($actual.Decisions.Outcome -join ',') -cne 'Finding,ScopedNonfinding,Finding,Unknown' -or
        $actual.Decisions[0].Policy.Version -ne 1 -or $actual.Decisions[2].Policy.Version -ne 3) {
        throw 'The role target changed the policy source, credential partition or compatible constraints.'
    }

    $group = '00000000-0000-0000-0000-000000000702'
    $ou = '00000000-0000-0000-0000-000000000703'
    $inventory = @{
        DomainId = 'example.invalid'
        ScopeId = 'example.invalid'
        SourceId = 'approvals'
        Version = 1
        Approved = $true
        ApprovalId = 'review'
        ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1)
        Roles = @{
            Office = @{ Ou = $ou }
            Operator = @{ Group = $group }
            Equivalent = @{ Group = $group }
        }
    }
    $profile.DomainPolicy.InventorySourceId = 'approvals'
    $profile.DomainPolicy.InventoryVersion = 1
    $profile.DomainPolicy.Roles = @(
        New-RoleDefinition 'Operator' @{ Group = $true } $age $key 10
        New-MemberRequirement 'Office' @{ Ou = $true } 'office.member' 'Require' 'Operator'
    )
    $bound = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($profile, $inventory)
    $item = New-RoleObservation 'bound' 25
    $item.Facts['role.ouId'] = $ou
    $item.Facts['role.groupIds'] = @()
    $item.Facts['role.groupsComplete'] = $true
    # Without MembershipAuthority, these rows exercise qualified normalized inputs only.
    $direct = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($bound).Assessment
    $expected = @('ScopedNonfinding,ScopedNonfinding,Finding', 'Unknown,ScopedNonfinding,Unknown',
        'Finding,ScopedNonfinding,ScopedNonfinding')
    for ($i = 0; $i -lt 3; $i++) {
        if ($i -eq 1) { $item.Facts['role.groupsComplete'] = $false }
        if ($i -eq 2) { $item.Facts['role.groupIds'] = @($group) }
        $result = $direct.Scan($direct.Plan(), @($item))
        if (($result.Decisions.Outcome -join ',') -cne $expected[$i]) {
            throw "Group evidence closure failed in case $i."
        }
    }

    # A bound graph owns membership and overrides any conflicting scalar input.
    $profile.MembershipAuthority = $authority
    $graphSource = {
        param($request)
        $reads.Add($request.CollectionId)
        $node = @{
            Id = [guid]$group
            Sid = 'S-1-5-21-111-222-333-10702'
            Visible = $true
            Ranges = @(@{ Start = 0; Ids = @(); Terminal = $true })
        }
        $batch = foreach ($name in 'positive', 'absent', 'unverified') {
            $row = @{
                Family = 'User'
                SubjectId = $name
                EvidenceId = "graph-$name"
                ScopeId = 'example.invalid'
                ReaderViewId = 'reader'
            }
            if ($name -cne 'unverified') {
                $row.Membership = $row.Clone() + $authority + @{
                    ObservedFrom = $request.StartedAt
                    ObservedThrough = [DateTimeOffset]::UtcNow
                    CollectionId = $request.CollectionId
                    RequestId = $request.RequestId
                    Eligible = $true
                    Visible = $true
                    PrimaryComplete = $true
                    PrimaryId = $null
                    Ranges = @(@{ Start = 0; Ids = @(); Terminal = $true })
                    Nodes = @($node)
                }
                if ($name -ceq 'positive') { $row.Membership.PrimaryId = [guid]$group }
            }
            $row.Qualified = $true
            $row.Facts = $item.Facts.Clone()
            $row.Facts['role.groupsComplete'] = $true
            $row
        }
        return $request.Complete($batch)
    }.GetNewClosure()
    $owner = (New-ADAnalyzer -CatalogProfile $bound -PageSource $graphSource).Assessment
    $gate = $owner.Plan()
    $inventory.Roles.Operator.Group = $ou
    $actual = $owner.Scan($gate)
    if (($actual.Decisions.Outcome -join ',') -cne
        'Finding,ScopedNonfinding,ScopedNonfinding,ScopedNonfinding,ScopedNonfinding,Finding,Unknown,ScopedNonfinding,Unknown') {
        throw 'An unbound group fact bypassed the selected graph or a frozen mapping changed.'
    }
    $inventory.Roles.Operator.Group = $group
    $profile.Remove('MembershipAuthority')
    $missing = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($profile).Assessment
    $blocked = $missing.Scan($missing.Plan(), @($item))
    if ($blocked.Plan.ActiveChecksFor('User').Count -ne 3 -or
        $blocked.BlockedChecks.Count -ne 2 -or $blocked.Status -cne 'Limited' -or
        ($blocked.Decisions.Outcome -join ',') -cne 'Unknown,ScopedNonfinding,Unknown') {
        throw 'Missing approved mappings were not isolated to their dependent checks.'
    }

    function Assert-RoleConflict($Profile, $Setting) {
        $refused = $false
        try {
            $ref = (New-ADAnalyzer -CatalogProfile $Profile -PageSource $source).Assessment
            $null = $ref.Plan()
        }
        catch {
            $message = $_.Exception.ToString()
            $refused = $message.Contains('Potentially overlapping roles') -and $message.Contains($Setting) -and
                $message.Contains('First') -and $message.Contains('Second')
        }
        if (!$refused -or $reads.Count -ne 3) { throw "Domain plan failed to refuse overlapping $Setting." }
    }
    $profile.DomainPolicy.Roles = @(
        New-MemberRequirement 'First' @{ NamePrefix = 'OP-' } 'member.first' 'Require' 'Operator'
        New-MemberRequirement 'Second' @{ NamePrefix = 'op-a' } 'member.second' 'Prohibit' 'Equivalent'
    )
    Assert-RoleConflict $bound 'domain.group.membership'
    $profile.DomainPolicy.Roles[1].Selector.NamePrefix = 'QA-'
    $disjoint = [ADAnalyzer.Assessment.CatalogAnalyzer]::new($bound).Assessment
    $item.Facts['role.name'] = 'QA-test'
    $actual = $disjoint.Scan($disjoint.Plan(), @($item))
    if (($actual.Decisions.Outcome -join ',') -cne 'ScopedNonfinding,ScopedNonfinding,NotApplicable,Finding') {
        throw 'Disjoint role constraints did not yield independent outcomes.'
    }

    $conflict = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'collision', 'example.invalid', 'reader',
        @($Lookup['resultant.complexity'], $Lookup['playbook.password.policy.complexity']))
    $conflict.DomainPolicy.Roles = @(
        New-RoleDefinition 'First' @{ Attribute = 'team'; Equals = 'Ops' } 'resultant.complexity' required $true
        New-RoleDefinition 'Second' @{ NamePrefix = 'OP-' } 'playbook.password.policy.complexity' requireComplexity $false
    )
    $conflict.PolicyAuthority = $authority
    Assert-RoleConflict $conflict 'resultant.complexityRequired'
    $agePolicy = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'collision', 'example.invalid', 'reader',
        @($Lookup['resultant.age.minimum'], $Lookup['resultant.age.maximum']))
    $agePolicy.DomainPolicy.Roles = @(
        New-RoleDefinition 'First' @{ NamePrefix = 'A-' } 'resultant.age.minimum' minimumDays 40
        New-RoleDefinition 'Second' @{ Attribute = 'department'; Equals = 'QA' } 'resultant.age.maximum' maximumDays 30
    )
    # A missing policy authority cannot hide a contradictory definition.
    Assert-RoleConflict $agePolicy 'resultant.passwordAgeDays'
    $agePolicy.DomainPolicy.Roles[1].Overrides[0].Value = 40
    $agePolicy.PolicyAuthority = $authority
    $owner = (New-ADAnalyzer -CatalogProfile $agePolicy -PageSource $source).Assessment
    $null = $owner.Plan()
    # Defaults remain authoritative where no roles apply. Missing policy
    # observations cannot make intrinsically impossible targets valid.
    function Assert-InvalidDomain($InputProfile) {
        $failed = $false
        try { $null = (New-ADAnalyzer -CatalogProfile $InputProfile -PageSource $source).Assessment.Plan() }
        catch { $failed = $_.Exception.Message -match 'overlapping roles|unbound catalog|impossible target' }
        if (!$failed -or $reads.Count -ne 3) { throw 'Invalid domain target was admitted.' }
    }
    $conflict.DomainPolicy.Remove('Roles')
    $conflict.Rules[1].parameters.requireComplexity = $false
    Assert-InvalidDomain $conflict
    $agePolicy.DomainPolicy.Remove('Roles')
    $agePolicy.Rules[0].parameters.minimumDays = 5
    $agePolicy.Rules[1].parameters.manualMaximumDays = 2
    Assert-InvalidDomain $agePolicy
    $agePolicy.Rules[1].parameters.allowNeverExpires = $true
    $agePolicy.Rules[1].parameters.manualMaximumDays = 0
    $agePolicy.Rules[1].parameters.maximumDays = 0
    $null = (New-ADAnalyzer -CatalogProfile $agePolicy -PageSource $source).Assessment.Plan()
    $agePolicy.Rules[1].parameters.allowNeverExpires = $false
    Assert-InvalidDomain $agePolicy
    $lockout = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'lockout', 'example.invalid', 'reader', @($Lookup['playbook.hygiene.lockout.threshold']))
    $lockout.DomainPolicy.Roles = @(
        New-RoleDefinition 'First' @{ NamePrefix = 'A-' } 'playbook.hygiene.lockout.threshold' expectedAttempts 0
    )
    Assert-InvalidDomain $lockout
    $server.Id = 'Operator'
    $server.Selector = @{ Group = $true }
    $computer.MembershipAuthority = $authority
    $computer.DomainPolicy.InventorySourceId = 'approvals'
    $computer.DomainPolicy.InventoryVersion = 1
    $machines[0].Facts['role.groupIds'] = @($group)
    $machines[0].Facts['role.groupsComplete'] = $true
    $unsupported = {
        param($request)
        return $request.Complete(@($machines[0]))
    }.GetNewClosure()
    $catalog = (New-ADAnalyzer -CatalogProfile $computer -ApprovedInventory $inventory -PageSource $unsupported).Assessment
    $status = $catalog.Scan($catalog.Plan())
    if ($status.Decisions.Count -ne 1 -or $status.Decisions[0].Outcome -cne 'Unknown' -or
        $status.Decisions[0].Reason -cne 'MembershipGraphUnavailable') {
        throw 'A scalar replaced a required membership graph on an unsupported family.'
    }
    $cap = 'playbook.hygiene.membership.threshold'
    $countProfile = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'counts', 'example.invalid', 'reader', @($Lookup[$cap]))
    $countProfile.MembershipAuthority = $authority
    $countProfile.DomainPolicy.InventorySourceId = 'approvals'
    $countProfile.DomainPolicy.InventoryVersion = 1
    $countInventory = $inventory.Clone()
    $countInventory.Roles = $inventory.Roles.Clone()
    $countInventory.Roles.Other = @{ Group = '00000000-0000-0000-0000-000000000704' }
    $countInput = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($countProfile, $countInventory)
    $countProfile.DomainPolicy.Roles = @(
        New-RoleDefinition 'First' @{ NamePrefix = 'OP-' } $cap maximumGroups 0
        New-MemberRequirement 'Second' @{ NamePrefix = 'op-a' } 'second.group' 'Require' 'Operator'
    )
    Assert-RoleConflict $countInput 'maximumGroups'
    # The broader override replaces the zero class default throughout the required scope.
    $countProfile.Rules[0].parameters.maximumGroups = 0
    $countProfile.DomainPolicy.Roles[0].Overrides[0].Value = 1
    $null = (New-ADAnalyzer -CatalogProfile $countInput -PageSource $source).Assessment.Plan()
    $countProfile.DomainPolicy.Roles[0].Selector.NamePrefix = 'OP-AB'
    Assert-InvalidDomain $countInput

    $countProfile.Rules[0].parameters.maximumGroups = 1
    $countProfile.DomainPolicy.Roles = @(
        New-MemberRequirement 'First' @{ NamePrefix = 'OP-' } 'first.group' 'Require' 'Equivalent'
        New-MemberRequirement 'Second' @{ NamePrefix = 'op-a' } 'second.group' 'Require' 'Operator'
    )
    # Two aliases of one GUID fit. Two distinct GUIDs fit only on disjoint selectors.
    $null = (New-ADAnalyzer -CatalogProfile $countInput -PageSource $source).Assessment.Plan()
    $countProfile.DomainPolicy.Roles[1].Overrides[0].Target = 'Other'
    Assert-RoleConflict $countInput 'maximumGroups'
    $countProfile.DomainPolicy.Roles[0].Selector.NamePrefix = 'QA-'
    $null = (New-ADAnalyzer -CatalogProfile $countInput -PageSource $source).Assessment.Plan()
    $countProfile.DomainPolicy.Roles += @(
        New-MemberRequirement 'FirstAlias' @{ NamePrefix = 'OP-' } 'alias.group' 'Require' 'Operator'
    )
    Assert-RoleConflict $countInput 'maximumGroups'
    if ($reads.Count -ne 3 -or $attempts.Count -ne 0) { throw 'Unexpected role acquisition.' }
    Write-Host "PASS domain role selection and pre-read conflict detection via $Loader"
} $lookup $Loader

# A conflicting dependency cannot erase another route to a known role.
& {
    param([hashtable]$Lookup, [string]$Loader)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $PSModuleAutoLoadingPreference = 'None'
    $attempts = [Collections.Generic.List[string]]::new()
    function Stop-RolePathProbe {
        $attempts.Add($MyInvocation.InvocationName)
        throw 'Unexpected role path acquisition.'
    }
    foreach ($name in 'Get-ADUser', 'Get-ADGroup', 'Get-ADGroupMember', 'Get-ADPrincipalGroupMembership',
        'Get-ADObject', 'Get-ADRootDSE', 'Get-ADUserResultantPasswordPolicy', 'Get-ADAnalyzerDirectoryCommand',
        'Invoke-ADAnalyzerAuthorizedDirectoryRead', 'Get-CimInstance', 'New-PSDrive', 'Resolve-DnsName',
        'Invoke-WebRequest', 'Invoke-RestMethod') {
        Set-Alias -Name $name -Value Stop-RolePathProbe -Scope Local -Force
        if ((Get-Command -Name $name -CommandType Alias).Definition -cne 'Stop-RolePathProbe') {
            throw "No guard for $name."
        }
    }

    $age = 'user.inactivity.logon'
    $lockout = 'resultant.lockout.attempts'
    $selected = @($Lookup[$age], $Lookup[$lockout])
    $profile = New-ADAnalyzerDomainProfile -ProfileId 'role-paths' -ScopeId 'example.invalid' -ReaderViewId 'reader' -Templates $selected
    $authority = @{DomainId = 'example.invalid'; ForestId = 'forest'; SourceId = 'source'}
    $profile.MembershipAuthority = $authority
    $profile.PolicyAuthority = $authority
    $profile.DomainPolicy.InventorySourceId = 'approvals'
    $profile.DomainPolicy.InventoryVersion = 1
    $profile.DomainPolicy.Roles = @(
        @{Id = 'Operator'; Family = 'User'; Selector = @{Group = $true}
            Overrides = @(@{CheckId = $age; Parameter = 'Policy.UserInactivityDays'; Value = 10})}
        @{Id = 'Staff'; Family = 'User'; Selector = @{NamePrefix = 'USR-'}
            Overrides = @(@{CheckId = 'staff.member'; Membership = 'Require'; Target = 'Operator'})}
    )
    function New-RolePathNode([int]$Number, [object[]]$Parents = @()) {
        @{
            Id = [guid]('00000000-0000-0000-0000-{0:D12}' -f $Number)
            Sid = "S-1-5-21-111-222-333-$Number"
            Visible = $true
            Ranges = @(@{Start = 0; Ids = $Parents; Terminal = $true})
        }
    }
    $target = New-RolePathNode 7010
    $bridge = New-RolePathNode 7011 @($target.Id)
    $other = New-RolePathNode 7012 @($target.Id)
    $inventory = @{
        DomainId = 'example.invalid'; ScopeId = 'example.invalid'; SourceId = 'approvals'; Version = 1
        Approved = $true; ApprovalId = 'review'; ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1)
        Roles = @{Operator = @{Group = $target.Id.ToString('D')}}
    }
    $state = @{Trace = [Collections.Generic.List[string]]::new(); Reverse = $false}
    $issuer = {
        param($request)
        $state.Trace.Add('proof')
        $state.Collection = $request.CollectionId
        $at = [DateTimeOffset]::UtcNow
        return $request.Seal(@{
            CollectionId = $request.CollectionId; ProfileId = 'role-paths'; Family = 'User'; ScopeId = 'example.invalid'
            ReaderViewId = 'reader'; AuthorityId = 'issuer'; SourceId = 'source'; CohortId = 'stable'
            ValidFrom = $at.AddMinutes(-1); ValidUntil = $at.AddMinutes(5)
            SubjectIds = @('direct', 'alternate', 'inherited', 'assigned', 'clean', 'alias')
        })
    }.GetNewClosure()
    $pages = {
        param($request)
        $state.Trace.Add('page/' + $request.ContinuationToken)
        $last = $null -ne $request.ContinuationToken
        if ($request.Family -cne 'User' -or $request.CollectionId -ne $state.Collection -or
            $request.MembershipAuthority.SourceId -cne 'source' -or $request.PolicyAuthority.SourceId -cne 'source' -or
            ($last -and $request.ContinuationToken -cne 'tail')) { throw 'Unexpected role request.' }
        $names = if ($last -eq $state.Reverse) { 'direct', 'alternate', 'inherited', 'assigned', 'clean' } else { 'alias' }
        $batch = @(foreach ($subject in $names) {
            $header = @{
                Family = 'User'; SubjectId = $subject; EvidenceId = "row-$subject"
                ScopeId = 'example.invalid'; ReaderViewId = 'reader'
            }
            $proof = $header + $authority + @{
                RequestId = $request.RequestId; CollectionId = $request.CollectionId
                ObservedFrom = $request.StartedAt; ObservedThrough = [DateTimeOffset]::UtcNow
                Eligible = $true; Visible = $true
            }
            $roots = @($bridge.Id)
            $nodes = @($bridge, $target)
            $kind = 'Default'
            switch ($subject) {
                'direct' { $roots += $target.Id; $kind = 'Group' }
                'alternate' { $roots += $other.Id; $nodes += $other }
                'assigned' { $kind = 'Direct' }
                'clean' { $roots = @(); $nodes = @() }
                'alias' { $roots = @($state.Alias.Id); $nodes = @($state.Alias) }
            }
            $header.Qualified = $true
            $header.Facts = @{
                enabled = $true; wellKnownSid = $false; acctType = 'personal'
                'days.whenCreated' = 200; 'days.lastlogon' = 25; 'range.lastlogon' = 'known'
                'role.name' = "USR-$subject"; 'role.groupIds' = @($target.Id.ToString('D')); 'role.groupsComplete' = $true
            }
            $header.Membership = $proof + @{
                PrimaryComplete = $true; PrimaryId = $null; Nodes = $nodes
                Ranges = @(@{Start = 0; Ids = $roots; Terminal = $true})
            }
            $policyId = switch ($kind) {
                'Group' { [guid]'00000000-0000-0000-0000-000000009901' }
                'Direct' { [guid]'00000000-0000-0000-0000-000000009902' }
                default { [guid]'00000000-0000-0000-0000-000000009900' }
            }
            $header.Policy = $proof + @{
                CandidatesComplete = $true; MembershipComplete = $true; DefaultProven = ($kind -ceq 'Default')
                Candidates = @(@{
                    Kind = $kind; PolicyId = $policyId
                    Version = 1; Precedence = 1; Visible = $true; Values = @{'resultant.lockoutThreshold' = 4}
                })
            }
            $header
        })
        if ($last) { return $request.CompleteFrom($batch, 'source', 'stable') }
        return $request.ContinueFrom($batch, 'tail', 'source', 'stable')
    }.GetNewClosure()
    $mismatches = [Collections.Generic.List[string]]::new()
    $checked = 0
    foreach ($scenario in 'guid-first', 'guid-last', 'sid-first', 'sid-last') {
        $reverse = $scenario.EndsWith('first', [StringComparison]::Ordinal)
        if ($scenario.StartsWith('guid', [StringComparison]::Ordinal)) {
            $state.Alias = New-RolePathNode 7011
            $state.Alias.Sid = 'S-1-5-21-111-222-333-7111'
        }
        else {
            $state.Alias = New-RolePathNode 7013
            $state.Alias.Sid = $bridge.Sid
        }
        $state.Reverse = $reverse
        foreach ($limit in 'measure', 'exact', 'short') {
            $state.Trace.Clear()
            $selection = $profile.Clone()
            if ($limit -cne 'measure') { $selection.MaximumRetainedBytes = [int]($bytes - [int]($limit -ceq 'short')) }
            $settings = @{
                CatalogProfile = $selection; ApprovedInventory = $inventory; PageSource = $pages
                PopulationBindings = @{User = @{SourceId = 'source'; AuthorityId = 'issuer'}}; PopulationSource = $issuer
            }
            $owner = (New-ADAnalyzer @settings).Assessment
            $plan = $owner.Plan()
            if ($state.Trace.Count) { throw 'Role plan acquired evidence.' }
            foreach ($route in 'ScanReport', 'Collect') {
                $state.Trace.Clear()
                if ($route -ceq 'ScanReport') { $report = $owner.ScanReport() }
                else {
                    $capture = $owner.Collect($plan)
                    $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Evaluate($plan, $capture))
                }
                $result = $report.Evaluation
                $evidence = $result.Evidence
                $short = $limit -ceq 'short'
                $subjects = @('direct', 'alternate', 'inherited', 'assigned', 'clean', 'alias')
                if ($short -and $reverse) { $subjects = @('alias') }
                elseif ($short) { $subjects = $subjects[0..4] }
                $end = if ($short) { 'AllocationBudgetExhausted' } else { 'Terminal' }
                $coverage = if ($short) { 'Limited' } else { 'Complete' }
                if ($attempts.Count -or ($state.Trace -join '|') -cne 'proof|page/|page/tail' -or
                    $result.PopulationCoverage -cne $coverage -or $result.Status -cne 'Limited' -or
                    $evidence.FamilyStatus['User'] -cne $end -or $evidence.Observed -ne $subjects.Count -or
                    $result.Decisions.Count -ne (3 * $subjects.Count) -or $evidence.EstimatedBytes -gt $evidence.RetainedByteLimit) {
                    throw "Role path admission failed at $scenario/$limit/$route ($($evidence.FamilyStatus['User']), $($result.Status), $($evidence.Observed))."
                }
                if ($limit -ceq 'measure') { $bytes = $evidence.EstimatedBytes }
                if ($limit -ceq 'exact' -and $evidence.EstimatedBytes -ne $bytes) { throw 'Role reservation changed.' }
                $findingCount = if ($short) { $subjects.Count } else { 3 }
                if ($report.Totals['Finding'] -ne $findingCount -or $report.FindingsByObject.Count -ne $findingCount) {
                    $mismatches.Add("$scenario/$limit/$route/findings=$($report.FindingsByObject.Count)")
                }
                foreach ($subject in $subjects) {
                    $items = @($result.Decisions | Where-Object SubjectId -CEQ $subject)
                    $ageResult = 'Unknown'
                    $memberResult = 'Unknown'
                    $policyResult = 'Unknown'
                    if ($subject -cin 'direct', 'alternate' -or ($short -and $subject -cin 'inherited', 'assigned')) {
                        $ageResult = 'Finding'
                        $memberResult = 'ScopedNonfinding'
                    }
                    if ($subject -ceq 'clean' -or ($short -and $subject -ceq 'alias')) {
                        $ageResult = 'ScopedNonfinding'
                        $memberResult = 'Finding'
                    }
                    if ($short -or $subject -cin 'clean', 'assigned') { $policyResult = 'ScopedNonfinding' }
                    if (($items.CheckId -join '|') -cne "$age|$lockout|staff.member" -or
                        ($items.Outcome -join '|') -cne "$ageResult|$policyResult|$memberResult" -or
                        ($policyResult -ceq 'Unknown' -and $null -ne $items[1].Policy) -or
                        ($policyResult -cne 'Unknown' -and $null -eq $items[1].Policy)) {
                        $mismatches.Add("$scenario/$limit/$route/$subject=$($items.Outcome -join '|')")
                    }
                    foreach ($item in $items) {
                        if (($item.Outcome -ceq 'Unknown' -and $null -ne $item.EvidenceId) -or
                            ($item.Outcome -cne 'Unknown' -and $item.EvidenceId -cne "row-$subject")) {
                            throw "Role evidence drift for $subject."
                        }
                    }
                }
                $checked++
            }
        }
    }
    if ($mismatches.Count) { throw "Lost independent role evidence. $($mismatches -join ', ')" }
    if ($checked -ne 24) { throw 'Missing role path evaluation.' }
    Write-Host "PASS catalog role paths via $Loader, GUID and SID disputes, 2 page orders, 24 evaluations, exact and rejected page limits"
} $lookup $Loader

& {
    param($Lookup, $Loader)

    $ambient = [Collections.Generic.List[string]]::new()
    function Stop-DomainEvidenceRead {
        $ambient.Add($MyInvocation.InvocationName)
        throw 'Unexpected domain inventory acquisition.'
    }
    foreach ($name in 'Invoke-ADAnalyzerAuthorizedDirectoryRead', 'Get-ADUser', 'Get-ADComputer',
        'Get-ADObject', 'Get-ADRootDSE', 'Get-ADServiceAccount', 'Get-ADPrincipalGroupMembership',
        'Get-CimInstance', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Resolve-DnsName') {
        Set-Alias -Name $name -Value Stop-DomainEvidenceRead -Scope Local -Force
    }
    $selection = @{
        ProfileId = 'domain-evidence'
        ScopeId = 'test.invalid'
        ReaderViewId = 'reader'
        Templates = @($Lookup['computer.os.lifecycle'])
    }
    $definition = New-ADAnalyzerDomainProfile @selection -ManagedRotationDays 30
    if ($definition.Rules.Count -ne 3 -or $Lookup['computer.os.lifecycle'].kind -cne 'evidenceGap') {
        throw 'Starter changed the legacy inventory or omitted the managed checks.'
    }
    $definition.DomainPolicy.InventorySourceId = 'independent'
    $definition.DomainPolicy.InventoryVersion = 3
    foreach ($value in 0, '30') {
        $rejected = $false
        try {
            $null = New-ADAnalyzerDomainProfile @selection -ManagedRotationDays $value
        }
        catch {
            $rejected = $true
        }
        if (!$rejected) { throw 'Invalid rotation policy was accepted.' }
    }

    $now = [DateTimeOffset]::UtcNow
    $approved = 'S-1-5-32-544'
    $other = 'S-1-5-32-545'
    $release = @{
        EntryId = 'current'
        ProductId = 'synthetic'
        Edition = 'workstation'
        Build = '200'
        StartUtc = $now.AddYears(-2)
        EndUtc = $now.AddYears(1)
    }
    $old = $release.Clone()
    $old.EntryId = 'old'
    $old.Build = '100'
    $old.EndUtc = $now.AddYears(-1)
    $extension = @{
        DomainId = 'test.invalid'
        ScopeId = 'test.invalid'
        CatalogVersion = 1
        EntryId = 'old'
        CheckId = 'computer.os.lifecycle'
        SubjectId = 'extended'
        Owner = 'platform-owner'
        Reason = 'migration'
        ApprovalId = 'review-1'
        Approved = $true
        ExpiresUtc = $now.AddDays(1)
    }
    $expired = $extension.Clone()
    $expired.SubjectId = 'expired'
    $expired.ExpiresUtc = $now.AddDays(-1)
    $inventory = @{
        SourceId = 'independent'
        ApprovalId = 'inventory-1'
        Approved = $true
        DomainId = 'test.invalid'
        ScopeId = 'test.invalid'
        Version = 3
        ExpiresUtc = $now.AddDays(7)
        Lifecycle = @{
            CatalogVersion = 1
            Entries = @($release, $old)
            Extensions = @($extension, $expired)
        }
        ManagedAccounts = @{
            allowed = @($approved)
            denied = @($approved)
            partial = @($approved)
            malformed = @($approved)
            invalidApproval = 'not-a-list'
        }
    }
    $samples = @{
        Computer = @(
            foreach ($id in 'ok', 'extended', 'expired', 'unlisted', 'different-edition', 'missing', 'disabled') {
                $facts = @{
                    enabled = $true
                    'operatingSystem.empty' = $false
                    'operatingSystem.productId' = 'synthetic'
                    'operatingSystem.edition' = 'workstation'
                    'operatingSystem.build' = '200'
                    domainLifecycleSupported = $true
                }
                if ($id -in 'extended', 'expired') { $facts['operatingSystem.build'] = '100' }
                if ($id -eq 'unlisted') { $facts['operatingSystem.build'] = '199' }
                if ($id -eq 'different-edition') { $facts['operatingSystem.edition'] = 'server' }
                if ($id -eq 'missing') { $facts.Remove('operatingSystem.productId') }
                if ($id -eq 'disabled') { $facts.enabled = $false }
                @{
                    Family = 'Computer'
                    ScopeId = 'test.invalid'
                    ReaderViewId = 'reader'
                    Qualified = $true
                    SubjectId = $id
                    EvidenceId = 'os-' + $id
                    Facts = $facts
                }
            }
        )
        User = @(
            foreach ($id in 'allowed', 'denied', 'partial', 'malformed', 'unapproved', 'invalidApproval', 'human', 'conflict') {
                $facts = @{
                    acctType = 'non-personal'
                    managedServiceIdentity = $true
                    manualServiceIdentity = $false
                    managedRotationDays = 30
                    managedReaderSids = @($approved)
                    managedReadersComplete = $true
                    domainReadersApproved = $true
                }
                if ($id -eq 'denied') {
                    $facts.managedRotationDays = 31
                    $facts.managedReaderSids = @($approved, $other)
                }
                if ($id -eq 'partial') { $facts.managedReadersComplete = $false }
                if ($id -eq 'malformed') {
                    $facts.managedReaderSids = @('not-a-sid')
                    $facts.managedRotationDays = '30'
                }
                if ($id -eq 'human') {
                    $facts.acctType = 'personal'
                    $facts.managedServiceIdentity = $false
                }
                if ($id -eq 'conflict') { $facts.manualServiceIdentity = $true }
                @{
                    Family = 'User'
                    ScopeId = 'test.invalid'
                    ReaderViewId = 'reader'
                    Qualified = $true
                    SubjectId = $id
                    EvidenceId = 'identity-' + $id
                    Facts = $facts
                }
            }
        )
    }

    # The starter retains six legacy decisions alongside managed rotation and reader checks.
    & {
        $legacy = @(
            'user.service.password.age', 'user.service.expiration.remaining.1.30',
            'user.service.expiration.remaining.31.60', 'user.service.expiration.remaining.61.90',
            'user.service.password.expiration.flag', 'account.expiry.flag'
        )
        $checks = $legacy + @('account.managed.rotation', 'account.managed.readers')
        $service = $selection.Clone()
        $service.Templates = @(foreach ($id in $legacy) { $Lookup[$id] })
        $starter = New-ADAnalyzerDomainProfile @service -ManagedRotationDays 30
        $starter.DomainPolicy.InventorySourceId = 'independent'
        $starter.DomainPolicy.InventoryVersion = 3
        $owner = (New-ADAnalyzer -CatalogProfile $starter -ApprovedInventory $inventory).Assessment
        $intent = $owner.Plan()
        $reasons = @{
            Finding = 'ConditionMet'; ScopedNonfinding = 'ConditionNotMet'
            NotApplicable = 'OutsideRuleScope'; Unknown = 'ApplicabilityUnverified'
        }

        function Assert-ServiceReview($Role, [int]$Days, [bool]$Never, [string[]]$Expected) {
            $row = $samples.User[0].Clone()
            $row.EvidenceId = "age-$Role-$Days"
            $row.Facts = $row.Facts.Clone()
            $row.Facts.enabled = $Role -cne 'disabled'
            $row.Facts.managedServiceIdentity = $Role -cnotin 'human', 'manual'
            $row.Facts.manualServiceIdentity = $Role -cin 'manual', 'conflict'
            if ($Role -ceq 'human') { $row.Facts.acctType = 'personal' }
            if ($Role -ceq 'invalid') { $row.Facts.managedServiceIdentity = 1 }
            $row.Facts.passwordNeverExpires = $Never
            $row.Facts['days.whenCreated'] = 500
            $row.Facts['days.pwdLastSet'] = $Days
            $row.Facts['range.pwdLastSet'] = 'known'
            $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($owner.Scan($intent, @($row)))
            Assert-IssuedDetail $report User allowed 8
            $issued = $report.Evaluation.Decisions
            if ($issued.Count -ne 8 -or $ambient.Count) { throw 'Wrong service review scope.' }
            for ($i = 0; $i -lt $checks.Count; $i++) {
                $outcome = $Expected[$i]
                $reference = if ($outcome -cne 'Unknown') { "age-$Role-$Days" }
                $decision = $issued[$i]
                if ($decision.CheckId -cne $checks[$i] -or $decision.Outcome -cne $outcome -or
                    $decision.Reason -cne $reasons[$outcome] -or $reference -cne $decision.EvidenceId) {
                    throw "Wrong $Role service decision at age $Days for $($checks[$i]) via $Loader."
                }
            }
        }

        $ok = 'ScopedNonfinding'
        $hit = 'Finding'
        $skip = 'NotApplicable'
        # Days left under the 365-day horizon are 350, 61, 31, 30, 1 and 0.
        Assert-ServiceReview managed 15 $true @($ok, $ok, $ok, $ok, $hit, $hit, $ok, $ok)
        Assert-ServiceReview managed 304 $false @($ok, $ok, $ok, $hit, $ok, $ok, $ok, $ok)
        Assert-ServiceReview managed 334 $false @($ok, $ok, $hit, $ok, $ok, $ok, $ok, $ok)
        Assert-ServiceReview managed 335 $false @($ok, $hit, $ok, $ok, $ok, $ok, $ok, $ok)
        Assert-ServiceReview managed 364 $false @($ok, $hit, $ok, $ok, $ok, $ok, $ok, $ok)
        Assert-ServiceReview managed 365 $false @($hit, $ok, $ok, $ok, $ok, $ok, $ok, $ok)
        Assert-ServiceReview manual 365 $true @($hit, $ok, $ok, $ok, $hit, $hit, $skip, $skip)
        Assert-ServiceReview human 365 $true @($skip, $skip, $skip, $skip, $skip, $hit, $skip, $skip)
        Assert-ServiceReview disabled 365 $true @($skip, $skip, $skip, $skip, $skip, $skip, $ok, $ok)
        Assert-ServiceReview conflict 365 $true (@('Unknown') * 8)
        Assert-ServiceReview invalid 365 $true (@('Unknown') * 8)
        Write-Host "PASS domain service age and expiry alongside managed checks via $Loader"
    }

    # Compare reader metadata only against this subject's independent approval.
    # The interval is a separate observed setting, even when the join is unverified.
    & {
        $rules = [ADAnalyzer.Assessment.DomainProfile]::ManagedAccountChecks(30)
        $profile = [ADAnalyzer.Assessment.DomainProfile]::Create('reader-proof', 'test.invalid', 'reader', $rules)
        $profile.DomainPolicy.InventorySourceId = 'independent'
        $profile.DomainPolicy.InventoryVersion = 3
        $binding = @{ User = @{ SourceId = 'dc1'; AuthorityId = 'roster' } }
        $roster = @{ User = [string[]]@('allowed','selected') }
        $fields = 'acctType|managedReaderSids|managedReadersComplete|managedRotationDays|managedServiceIdentity|manualServiceIdentity'
        $total = 0
        foreach ($arm in 'Approved','Unexpected','Partial','Hidden','OtherAccount','Denied','WrongSource','WrongCohort','WrongView') {
            $grant = $inventory.Clone()
            $grant.ManagedAccounts = @{ allowed = @($approved); selected = @($approved) }
            $tail = $samples.User[1].Clone()
            $tail.SubjectId = 'selected'
            $tail.EvidenceId = 'identity-selected'
            $tail.Facts = $tail.Facts.Clone()
            $pages = @{
                'User/' = @{ Reply = 'ContinueFrom'; Source = 'dc1'; Next = 'tail'; Rows = [hashtable[]]@($samples.User[0]) }
                'User/tail' = @{ Reply = 'CompleteFrom'; Source = 'dc1'; Rows = [hashtable[]]@($tail) }
            }
            if ($arm -cin 'Approved','WrongSource') { $tail.Facts.managedReaderSids = @($approved) }
            switch ($arm) {
                'Partial' { $tail.Facts.managedReadersComplete = $false }
                'Hidden' { $tail.Facts.Remove('managedReaderSids') }
                'OtherAccount' {
                    $grant.ManagedAccounts.Remove('selected')
                    $grant.ManagedAccounts.another = @($approved, $other)
                }
                'Denied' { $pages['User/tail'] = @{ Reply = 'Denied' } }
                'WrongSource' { $pages['User/tail'].Source = 'dc2' }
                'WrongCohort' { $pages['User/tail'].Cohort = 'other' }
            }
            $job = New-CatalogWorkerCase $profile $binding $roster $pages $grant 'test.invalid' 'reader'
            if ($arm -ceq 'WrongView') { $job.Proofs.Inputs.User.Grant.ReaderViewId = 'different' }
            if (($job.Plan.RequiredFacts('User') -join '|') -cne $fields) { throw "Unexpected reader fields in $arm." }
            $report = Invoke-CatalogWorkerCase $job @('User/','User/tail')
            $answer = $report.Evaluation
            $coverage = $answer.Evidence.Population['User']
            $reason = if ($arm -ceq 'Denied') { 'Denied' }
                elseif ($arm -cin 'WrongSource','WrongCohort','WrongView') { 'PopulationCoverageUnverified' }
                else { 'Complete' }
            $population = if ($reason -ceq 'Complete') { 'Complete' } else { 'Limited' }
            $end = if ($arm -ceq 'Denied') { 'Denied' } else { 'Terminal' }
            if ($coverage.Reason -cne $reason -or $answer.PopulationCoverage -cne $population -or
                $answer.Evidence.FamilyStatus['User'] -cne $end -or $answer.BlockedChecks.Count -or $ambient.Count -or
                ($reason -ceq 'PopulationCoverageUnverified' -and ($null -ne $coverage.Expected -or $null -ne $coverage.Matched)) -or
                ($reason -ceq 'Complete' -and ($coverage.Expected -ne 2 -or $coverage.Matched -ne 2))) {
                throw "Wrong reader coverage in $arm."
            }
            $expected = @{
                'allowed/account.managed.rotation' = 'ConditionNotMet'
                'allowed/account.managed.readers' = if ($arm -ceq 'WrongView') { 'ReaderCoverageUnverified' } else { 'ConditionNotMet' }
            }
            Assert-IssuedDetail $report User allowed 2
            if ($arm -ceq 'Denied') {
                if ($coverage.Expected -ne 2 -or $coverage.Matched -ne 1 -or $null -ne $report.InspectObject('User','selected')) {
                    throw 'A denied page supplied a managed account.'
                }
            } else {
                Assert-IssuedDetail $report User selected 2
                $expected['selected/account.managed.rotation'] = 'ConditionMet'
                $expected['selected/account.managed.readers'] = switch ($arm) {
                    'Approved' { 'ConditionNotMet' }
                    'Unexpected' { 'ConditionMet' }
                    'OtherAccount' { 'ReaderApprovalUnverified' }
                    default { 'ReaderCoverageUnverified' }
                }
            }
            foreach ($item in $answer.Decisions) {
                $key = "$($item.SubjectId)/$($item.CheckId)"
                $outcome = switch ($expected[$key]) {
                    'ConditionMet' { 'Finding' }
                    'ConditionNotMet' { 'ScopedNonfinding' }
                    default { 'Unknown' }
                }
                $evidence = if ($outcome -cne 'Unknown') { "identity-$($item.SubjectId)" }
                if ($expected.Keys -cnotcontains $key -or $item.Family -cne 'User' -or $item.RuleId -cne $item.CheckId -or
                    $item.DefinitionVersion -ne 1 -or $item.Outcome -cne $outcome -or
                    $item.Reason -cne $expected[$key] -or $item.EvidenceId -cne $evidence) {
                    throw "Wrong reader decision in $arm/$key ($($item.Outcome)/$($item.Reason))."
                }
                $expected.Remove($key)
                $total++
            }
            if ($expected.Count -or $job.Order.Count -ne 3) { throw "Missing decision or extra reader call in $arm." }
        }
        if ($total -ne 34) { throw 'Incomplete reader controls.' }
        Write-Host "PASS CatalogWorkerManagedReaders $Loader 9 metadata controls, 34 decisions, isolated reader approval and rotation"
    }

    $calls = [Collections.Generic.List[string]]::new()
    $source = {
        param($request)
        $calls.Add($request.Family)
        if ($request.ContinuationToken -or $request.Family -cnotin 'Computer', 'User' -or
            $request.RequiredFacts -ccontains 'domainReadersApproved' -or
            $request.RequiredFacts -ccontains 'domainLifecycleSupported' -or
            $request.RequiredFacts -ccontains 'domainCredentialClass') {
            throw 'The inventory route requested a synthetic decision from its provider.'
        }
        $request.Complete($samples[$request.Family])
    }.GetNewClosure()
    $analyzer = (New-ADAnalyzer -CatalogProfile $definition -ApprovedInventory $inventory -PageSource $source).Assessment
    $plan = $analyzer.Plan()
    if ($calls.Count -or $ambient.Count) { throw 'Inventory planning performed a read.' }

    $inventory.ManagedAccounts.allowed[0] = $other
    $release.EndUtc = $now.AddYears(-1)
    $extension.Owner = 'changed'
    $definition.Rules[1].parameters.requiredRotationDays = 32
    $result = $analyzer.Scan($plan)
    $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
    $replay = $analyzer.Evaluate($plan, $result.Evidence)
    $expected = @(
        'ScopedNonfinding', 'Finding', 'Finding', 'Unknown', 'Unknown', 'Unknown', 'NotApplicable',
        'ScopedNonfinding', 'ScopedNonfinding',
        'Finding', 'Finding',
        'ScopedNonfinding', 'Unknown',
        'Unknown', 'Unknown',
        'ScopedNonfinding', 'Unknown',
        'ScopedNonfinding', 'Unknown',
        'NotApplicable', 'NotApplicable',
        'Unknown', 'Unknown'
    )
    if (($calls -join ',') -cne 'Computer,User' -or $ambient.Count -or
        $report.Totals['Finding'] -ne 4 -or $result.Status -cne 'Limited' -or
        ($result.Decisions.Outcome -join ',') -cne ($expected -join ',') -or
        ($replay.Decisions.Outcome -join ',') -cne ($expected -join ',') -or
        ($result.Decisions.Reason -join ',') -cne ($replay.Decisions.Reason -join ',')) {
        throw 'Wrong lifecycle, managed rotation, reader coverage or replay result.'
    }
    foreach ($decision in $report.Evaluation.Decisions) {
        if (($decision.Outcome -ceq 'Unknown') -ne ($null -eq $decision.EvidenceId)) {
            throw 'Decisive evidence was fabricated or lost.'
        }
    }

    foreach ($evaluation in $result, $replay) {
        $items = $evaluation.ActiveExceptions
        if ($evaluation.Plan.LifecycleVersion -ne 1 -or $evaluation.Plan.InventorySourceId -cne 'independent' -or
            $evaluation.Plan.InventoryVersion -ne 3 -or $items.Count -ne 1 -or
            $items[0].LifecycleEntryId -cne 'old' -or $items[0].ApprovalId -cne 'review-1' -or
            $items[0].Owner -cne 'platform-owner' -or $items[0].Reason -cne 'migration' -or
            $items[0].ExpiresUtc -ne $extension.ExpiresUtc -or
            ![object]::ReferenceEquals($items[0].Finding, $evaluation.Decisions[1])) {
            throw 'Lifecycle exception was lost, changed or applied beyond its scope.'
        }
    }

    $longSubject = 'a' * 129
    $approvalList = $inventory.Clone()
    $approvalList.ManagedAccounts = @{ $longSubject = @($approved) }
    $longRow = $samples.User[0].Clone()
    $longRow.SubjectId = $longSubject
    $longRow.Facts = $longRow.Facts.Clone()
    $longRow.Facts['role.name'] = 'DB-synthetic'
    $definition.DomainPolicy.Roles = @(
        @{
            Id = 'database'
            Family = 'User'
            Selector = @{ NamePrefix = 'DB-' }
            Overrides = @(@{ CheckId = 'account.managed.rotation'; Parameter = 'requiredRotationDays'; Value = 30 })
        }
    )
    $direct = (New-ADAnalyzer -CatalogProfile $definition -ApprovedInventory $approvalList).Assessment
    $actual = $direct.Scan($direct.Plan(), @($longRow))
    if (($actual.Decisions.Outcome -join ',') -cne 'ScopedNonfinding,ScopedNonfinding') {
        throw 'Managed role or long approved subject was lost.'
    }

    # Expire this disposable plan's approved OU mapping between Scan and replay.
    # Leave the sealed account evidence and independent password check unchanged.
    $ou = '00000000-0000-0000-0000-000000000703'
    $definition.DomainPolicy.Roles[0].Selector = @{ Ou = $true }
    $approvalList.Roles = @{ database = @{ Ou = $ou } }
    $longRow.Facts['role.ouId'] = $ou
    $longRow.Facts.passwordNotRequired = $true
    $roleProfile = $definition.Clone()
    $roleProfile.Rules = @($definition.Rules[1], $Lookup['playbook.attributes.password.not.required'])
    $direct = (New-ADAnalyzer -CatalogProfile $roleProfile -ApprovedInventory $approvalList).Assessment
    $intent = $direct.Plan()
    $fresh = $direct.Scan($intent, @($longRow))
    if ($fresh.BlockedChecks.Count -or ($fresh.Decisions.Outcome -join ',') -cne 'ScopedNonfinding,Finding') {
        throw 'The approved OU did not select the managed rotation target.'
    }
    $flags = [Reflection.BindingFlags]'NonPublic, Instance'
    $domain = $intent.GetType().GetField('Domain', $flags).GetValue($intent)
    $pin = $domain.GetType().GetField('Inventory', $flags).GetValue($domain)
    $setExpiry = $pin.GetType().GetProperty('ExpiresUtc', $flags).GetSetMethod($true)
    $null = $setExpiry.Invoke($pin, [object[]]@([DateTimeOffset]::MinValue))
    $stale = $direct.Evaluate($intent, $fresh.Evidence)
    if ($stale.BlockedChecks['account.managed.rotation'] -cne 'InventoryExpired' -or
        ($stale.Decisions.Outcome -join ',') -cne 'Unknown,Finding' -or
        $stale.Decisions[0].Reason -cne 'InventoryExpired' -or $null -ne $stale.Decisions[0].EvidenceId -or
        $stale.Decisions[1].EvidenceId -cne $longRow.EvidenceId) {
        throw 'Expired role approval settled rotation or damaged the independent check.'
    }
    $approvalList.Remove('Roles')
    $definition.DomainPolicy.Remove('Roles')
    $impostor = $definition.Clone()
    $impostor.Rules = @($definition.Rules[0])
    $impostor.Remove('DomainPolicy')
    $refused = $false
    try { $null = (New-ADAnalyzer -CatalogProfile $impostor).Assessment.Plan() }
    catch { $refused = $_.Exception.Message -match 'unbound catalog' }
    if (!$refused) { throw 'The mapped lifecycle rule bypassed the domain evidence boundary.' }

    $impostor = $definition.Clone()
    $impostor.Rules = @($definition.Rules[2].Clone())
    $impostor.Rules[0].when = $false
    $refused = $false
    try { $null = (New-ADAnalyzer -CatalogProfile $impostor -ApprovedInventory $approvalList).Assessment.Plan() }
    catch { $refused = $_.Exception.Message -match 'unbound catalog' }
    if (!$refused) { throw 'A constant replaced the managed reader decision.' }

    # Two projected positions disagree on the unsupported build. The support
    # extension qualifies only one, so neither order may annotate the result.
    $otherOld = $old.Clone()
    $otherOld.Build = '101'
    $otherOld.EntryId = 'other'
    $approvalList.Lifecycle = $inventory.Lifecycle.Clone()
    $approvalList.Lifecycle.Entries = @($old, $otherOld)
    $a = $samples.Computer[1].Clone()
    $b = $a.Clone()
    $a.Dimensions = @{ position = 'one' }
    $b.Dimensions = @{ position = 'two' }
    $b.Facts = $b.Facts.Clone()
    $b.Facts['operatingSystem.build'] = '101'
    $direct = (New-ADAnalyzer -CatalogProfile $definition -ApprovedInventory $approvalList).Assessment
    $pair = @($a, $b)
    foreach ($order in 1, 2) {
        $conflict = $direct.Scan($direct.Plan(), $pair)
        if ($conflict.ActiveExceptions.Count -or $conflict.Decisions.Count -ne 1 -or
            $conflict.Decisions[0].Outcome -cne 'Finding') {
            throw 'An extension survived conflicting build identity.'
        }
        [array]::Reverse($pair)
    }

    # Both builds have valid but different approvals. Only matching entries can
    # annotate the one finding shared by the two projected positions.
    $otherApproval = $extension.Clone()
    $otherApproval.EntryId = 'other'
    $otherApproval.ApprovalId = 'review-2'
    $approvalList.Lifecycle.Extensions = @($extension, $otherApproval)
    $direct = (New-ADAnalyzer -CatalogProfile $definition -ApprovedInventory $approvalList).Assessment
    $same = $a.Clone()
    $same.Dimensions = $b.Dimensions
    $agreed = $direct.Scan($direct.Plan(), @($a, $same))
    if ($agreed.ActiveExceptions.Count -ne 1 -or $agreed.ActiveExceptions[0].ApprovalId -cne 'review-1') {
        throw 'Matching projected builds lost their shared extension.'
    }
    foreach ($order in 1, 2) {
        $conflict = $direct.Scan($direct.Plan(), $pair)
        if ($conflict.ActiveExceptions.Count -or $conflict.Decisions.Count -ne 1 -or
            $conflict.Decisions[0].Outcome -cne 'Finding') {
            throw 'Different approved builds must retain the finding without choosing either extension.'
        }
        [array]::Reverse($pair)
    }

    Write-Host "PASS current inventory and unambiguous approvals via $Loader"

    $directRules = @($Lookup['computer.os.lifecycle']) +
        [ADAnalyzer.Assessment.DomainProfile]::ManagedAccountChecks(30)
    $copy = [ADAnalyzer.Assessment.DomainProfile]::Create(
        'direct', 'test.invalid', 'reader', [object[]]$directRules)
    $copy.DomainPolicy.InventorySourceId = 'independent'
    $copy.DomainPolicy.InventoryVersion = 3
    $inventory.Lifecycle.CatalogVersion = 2
    $inventory.ManagedAccounts = @{}
    $direct = [ADAnalyzer.Assessment.CatalogAnalyzer]::new(
        [ADAnalyzer.Assessment.DomainProfile]::WithInventory($copy, $inventory)).Assessment
    $outcome = $direct.Scan($direct.Plan(), @($samples.Computer[0], $samples.User[0]))
    if ($outcome.BlockedChecks['computer.os.lifecycle'] -cne 'LifecycleVersionMismatch' -or
        ($outcome.Decisions.Outcome -join ',') -cne 'Unknown,ScopedNonfinding,Unknown' -or
        $outcome.Decisions[2].Reason -cne 'ReaderApprovalUnverified' -or $ambient.Count) {
        throw 'Mismatched lifecycle and missing reader approvals must remain isolated.'
    }
    $inventory.Lifecycle.CatalogVersion = 1
    $inventory.Lifecycle.Entries = @($release, $release)
    $invalid = (New-ADAnalyzer -CatalogProfile $copy -ApprovedInventory $inventory).Assessment
    $outcome = $invalid.Scan($invalid.Plan(), @($samples.Computer[0], $samples.User[0]))
    if ($outcome.BlockedChecks['computer.os.lifecycle'] -cne 'LifecycleCatalogInvalid' -or $ambient.Count) {
        throw 'Ambiguous lifecycle mapping must never establish support.'
    }
    Write-Host "PASS domain lifecycle and managed identity evidence via $Loader"
} $lookup $Loader

& {
    $check = 'account.expiry.flag'
    $p = New-ADAnalyzerDomainProfile -ProfileId 'exceptions' -ReaderViewId 'test' -ScopeId 'domain.invalid' -Templates @(
        $lookup[$check]
    )
    $p.DomainPolicy.InventorySourceId = 'approved'
    $p.DomainPolicy.InventoryVersion = 12
    $expiry = [DateTimeOffset]::UtcNow.AddDays(1)
    $entry = @{
        ScopeId = 'domain.invalid'
        DomainId = 'domain.invalid'
        Family = 'User'
        CheckId = $check
        RuleId = $check
        DefinitionVersion = 1
        SubjectId = 'subject'
        Approved = $true
        ApprovalId = 'approval'
        Owner = 'platform'
        Reason = 'Temporary rotation window'
        ExpiresUtc = $expiry
    }
    $approved = @{
        SourceId = 'approved'
        ScopeId = $entry.ScopeId
        DomainId = $entry.DomainId
        Version = 12
        ApprovalId = 'list'
        Approved = $true
        ExpiresUtc = $expiry.AddDays(1)
    }
    $observations = foreach ($key in 'subject', 'peer') {
        @{
            ScopeId = 'domain.invalid'
            ReaderViewId = 'test'
            Family = 'User'
            SubjectId = $key
            EvidenceId = "read-$key"
            Qualified = $true
            Facts = @{ enabled = $true; acctType = 'personal'; passwordNeverExpires = $true }
        }
    }
    foreach ($case in 'exact', 'expired', 'unapproved', 'other-domain', 'other-rule', 'other-scope',
        'no-owner', 'no-reason', 'no-expiry', 'no-approval', 'positions', 'duplicate', 'rebound-rule', 'stale-definition') {
        $copy = $entry.Clone()
        $approved.Exceptions = @($copy)
        switch ($case) {
            'expired' { $copy.ExpiresUtc = $expiry.AddDays(-2) }
            'unapproved' { $copy.Approved = $false }
            'other-domain' { $copy.DomainId = 'elsewhere.invalid' }
            'other-rule' { $copy.CheckId = 'account.disabled' }
            'other-scope' { $copy.ScopeId = 'elsewhere.invalid' }
            'no-owner' { $copy.Remove('Owner') }
            'no-reason' { $copy.Reason = ' ' }
            'no-expiry' { $copy.Remove('ExpiresUtc') }
            'no-approval' { $copy.Remove('ApprovalId') }
            'positions' { $copy.Dimensions = @{ setting = 'unrelated' } }
            'duplicate' { $approved.Exceptions += $entry }
            'rebound-rule' { $copy.RuleId = 'account.disabled' }
            'stale-definition' { $copy.DefinitionVersion = 2 }
        }
        $assessment = (New-ADAnalyzer -CatalogProfile $p -ApprovedInventory $approved).Assessment
        $plan = $assessment.Plan()
        $copy.Owner = 'changed'
        $result = $assessment.Scan($plan, $observations)
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
        $items = $report.Evaluation.ActiveExceptions
        Assert-IssuedDetail $report User subject 1 -Exceptions ([int]($case -ceq 'exact'))
        Assert-IssuedDetail $report User peer 1
        if ($report.CountFindingsBySeverity()['Review'] -ne 2) { throw 'Exception removed an underlying finding.' }
        if ($report.Totals['Finding'] -ne 2 -or $items.Count -ne [int]($case -ceq 'exact')) {
            throw "An exception changed a finding or exceeded its scope in $case."
        }
        if ($items.Count -and ($items[0].ApprovalId -cne 'approval' -or $items[0].Owner -cne 'platform' -or
            $items[0].ExpiresUtc -ne $expiry -or $items[0].Reason -cne $entry.Reason -or
            ![object]::ReferenceEquals($items[0].Finding, $report.FindingsByObject[0].Findings[0]) -or
            ![object]::ReferenceEquals($items[0].Finding, $result.Decisions[0]))) {
            throw 'Lost exact approval or evidence identity.'
        }
    }
    Write-Host "PASS domain exception scope and retained findings via $Loader"
}

& {
    # Two families deliberately use the same subject label.
    $profile = New-ADAnalyzerDomainProfile -ProfileId 'all' -ScopeId 'example.invalid' -ReaderViewId 'unit'
    # Check the unmodified default returned by New-ADAnalyzerDomainProfile before Plan or Scan.
    # The ordered checks below were frozen independently from the seven original ADEnvironment parts.
    # They include the starter defaults, external inventory placeholders and every returned field.
    & {
        param($BuiltIn)
        function ConvertTo-DefinitionText($Value) {
            # Keep absence, null, empty collections, scalar types and sequence order distinct.
            # Sort dictionary keys ordinally. String lengths count UTF-16 code units.
            if ($null -eq $Value) { return 'N' }
            if ($Value -is [bool]) {
                if ($Value) { return 'T' }
                return 'F'
            }
            if ($Value -is [int]) { return 'I' + $Value.ToString([Globalization.CultureInfo]::InvariantCulture) + ';' }
            if ($Value -is [string]) { return 'S' + $Value.Length.ToString([Globalization.CultureInfo]::InvariantCulture) + ':' + $Value }
            if ($Value -is [array]) {
                $items = foreach ($item in $Value) { ConvertTo-DefinitionText $item }
                return '[' + ($items -join '') + ']'
            }
            if ($Value -is [Collections.IDictionary]) {
                [string[]]$keys = @($Value.Keys)
                [Array]::Sort($keys, [StringComparer]::Ordinal)
                $fields = foreach ($key in $keys) {
                    ConvertTo-DefinitionText $key
                    ConvertTo-DefinitionText $Value[$key]
                }
                return '{' + ($fields -join '') + '}'
            }
            throw 'Unexpected value type in the default catalog.'
        }

        function Get-DefinitionDigest([string]$Text) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) }
            finally { $sha.Dispose() }
        }

        $expected = @'
policy.setting.invalid 1FX/BSYzlmGWKd8i+yNI2F3fDQRLjpg3J0fDjJfggTc=
policy.setting.secret z8khH1MKIibgr1kOfHE96HQU30Ghp/B+rKADkZk72nE=
policy.lockout.threshold wnQ4iM+jYh92VtnQgF8krjIhRpfc03gjCTaB2RH/GXI=
policy.lockout.duration WB9ZyLHrngzjMgxqSUkienCx0sNTSxK7mmFwUPQvXLA=
policy.lockout.reset ODlbgQCKAmxWFLnWCwKGOGBGDyncgd6p+TUP6c9CGzw=
policy.password.reversible CCLk9cmPcSmUEXZgYIurZQRVX2pQTj5glshO2LM+MEM=
policy.password.maximum.age /t0+pVxWpumMlkd4t6rMN90bSsmhpl3coJkY+NFgZr0=
policy.password.minimum.age EDROsIXeu5M1+D5JzWPQzjMg8gNihvH4tCZCdZhG4uI=
policy.password.minimum.length hG5dcYs/4o/LPHigGKJIqaTGB4eVE75+3vBiSJKSXJI=
policy.password.history 9jD4T8FOmwqZi6EZz1hunlli3pNg5jfohkQ97rUCYGc=
policy.password.complexity 4uG6IWtTZ26zgcEq+tdX/8IOA130WISatgd0KqluZUI=
user.disabled.stale KVG2KQdbIQBT1Vg2cZ0uvm99qMLFoGLbHiqdY3F0xhs=
user.personal.expiration.remaining.1 fBucwW3TTqrUAZRwXu6o5gG1egU0g0L+qU5PYfzNo20=
user.personal.expiration.remaining.2 mHvqWIUjIKYZHN6BhG1IjqEryQlJ62yski/gPa+/Tgo=
user.personal.expiration.remaining.7 ro7xx2/Yh8c51fvlCFWXP/4BfTNlnmw2uXbFvCS7ybA=
user.personal.expiration.remaining.21 WcgwytMXkeb69G6Yxu6582r2shuEgjUKHx9CnhiApCk=
user.service.expiration.remaining.1.30 q4pLh03P6pW1xh8h1HVC/cnj4LmpdBMhxwp646FhGqQ=
user.service.expiration.remaining.31.60 hHT4p846zkx7O2Cf5BDpBUZA2W2tozvaRl833jhbEiA=
user.service.expiration.remaining.61.90 phplsiSxA4dK9M4CablfABYi3M71NkvLHp82sua+nUA=
user.personal.password.age 3FtHYjp5uch4M5JxvVCUFcXQU37HQ6Bk8zL6zDhdfso=
user.service.password.age PHyLH+dYhd+iJpJXxv9umNQXXTX2B1sTe4MZxa1LQZU=
user.inactivity.logon ZsnHZGP16EmXgLnNC0AwbiYbJOoaL0RBL8X2s/YfhZE=
user.personal.password.expiration.flag XW3Y925PmZVbOHVtojSyebTrtBfSy6lf1p+7ZsYX+B8=
user.service.password.expiration.flag Tpe1868Xmb8o7VDvhq6r66D+Kcw3Yk8m9o6xGqIVECg=
user.password.reversible Ooe0HxqJarxy3YpGEtU3v6k4XofFq4dGM4b0uWWb//0=
user.encryption.des OCf134YyS431gvbOY2Zc1WHHXpYl/xlSYQwe6c85X6I=
user.password.optional X3T9K0dxp8lAajVt2/B6dJxELjxaRIX1YzieTLbrdvw=
user.kerberos.preauth.optional 19yeGNnOeWNlxN+zs+tsveXGpPPo5/T7TSHGOegbNuQ=
user.delegation.protocol.transition Vn15QU/HjWY6S/+nUpPZiJedREFuRiiIXDwxovar1UA=
user.delegation.unconstrained rPbR6zNfokK2pyfZ6Xw+mfrhI4WwvrMGDespiIe4G8o=
user.personal.privileged.membership QntWzFmYb0Gxbmb4bhv6tzANOjXhdRFqncaOIYdxhXQ=
user.service.privileged.membership LFNrZ++PDRZKyX9TOgBhcTG6XzeoHRge2As/+Gxro0I=
user.admincount.without.privileged.membership Uil3nOgk+vEbPa+0Ly0xF0C6P2PxzLlTE30c4En82BY=
user.password.change.denied Sd+pQHPdr2FBrCCGi+nqis2g8O6RVEsb/d878U/xrLk=
user.personal.spn.present /f6gpAXdDAJadl5zSzuhrBsOTZqYFdhwz3TaJsPVcnU=
user.service.spn.present dDXzWSaqROuKwZqO57wDDPZhTf/j9dm0xqz5b4nmbik=
user.password.change.next.logon 7x+ZwgzKqmHBzY0CXJ+BhuQjG/nbgKUivJkaBzzDViM=
user.sid.history sl6wRlUjkYU1+QjyLd+j85FG72DOTvtkbrztbshvwaA=
user.deletion.protected oqsfVrD6QBGi1af1wQLzwqhD+kISIg0WUtILWBYpZR0=
group.owner.missing w4AQsfMRCqCc7z1E1l732c+p2urgrjafTgJm/VZilX8=
group.privileged.foreign.member XHP/xI8D5q3PX32s/MpgJ1oVmJbJfuNOy9aC/fNZNk0=
group.builtin.operators.members Lmyu0w4HAPyfbEX7wIro816eLcXnX9iV96KKDfmqAYQ=
group.nested 79kceXrHsl9GQN9r/HUpuA/XFZwvPPTIIRVZ+iQC5c0=
group.empty Si0jnK1DehMDQ/66SgtQjBPV1kpsF5eGxe83OSlpiZc=
computer.disabled.stale +Ab9KK7DvTTNuxxosLJP611JD9F+XTcaj3vOofTp/k4=
computer.inactivity.logon /yE/zMSHBBtEByc8DLJ+cOZJA+lOqDZds4YyaGW6LfU=
computer.inactivity.password eHI7ug7lD4d625c1/FRQ6a456+TlUTqQTDxVtxHYuwo=
computer.os.lifecycle OFbmXMbtCGJb2ujIvvjqGoXge2jxRmRHQ+AyhNlSATw=
gpo.report.unreadable fPa2xE9ANhplfT1kxf26AzDhdj0aTQyyyDx7cipuQ+4=
gpo.setting.invalid uir62HEYrdrAWji1n//iyGM21bFQjFQaYMIbhxa00nk=
gpo.setting.secret Gpty1LYkWNw0755zWpLwutInAaSMbcsXcux1Rp0ZaOE=
gpo.account.password.maximum.age UOyD4pgFgsJCoIs02pKRelq5L7gpak6OvK74VRBu/es=
gpo.account.password.minimum.age RijJvIdF6XNcAKn/zeo95NKmGl4qNJRitHKnzgWej7M=
gpo.account.password.minimum.length r1apprYzcXxHecKbdnwY0dHxCyEbz77Nx1IXRyLdbG0=
gpo.account.password.complexity P4Lic6+SRJbYWDmZCse9xelrlwThoKRCGxkiXSC3Jms=
gpo.account.password.history 4e/pEeWHD3Jo1DrjOMu0BHC0qxiUB8fXhY81HOSyR3Q=
gpo.account.password.reversible 2vYqecq8cdzsPhmvCo56F4Tl5TK8piA90BcFQEifTUc=
gpo.account.lockout.threshold lOfDAkSKn5p0eunFYhK/mzKYt7do7w9NQfXxl2FtkEw=
gpo.account.lockout.duration q6vSKvHulj/i+tpb2P4foT5IpfbCLQ5LuGQl6sWJUjM=
gpo.account.lockout.reset f8eGM8THrMk4Z0Rer07xhk7uHHQGpD831SfWP4H33Iw=
gpo.lm.compatibility BUtugc7V9q3upCI67BhGrGXbW/NvhpB0e8gDsbtB7LA=
gpo.smb.server.sign.negotiated tVVz3UZkMtvRl78EUcVfqBR41rI6yktuONSPD1sHtzY=
gpo.smb.server.sign.always gRkataw9v9hw+suc1/ZdH/yYDv9AkQ9I7KwAFWEzbzA=
gpo.smb.client.unencrypted 30Cny/tisc080FVMeDPQuLPMmEtuFSHkq+TpLeqq84Y=
gpo.anonymous.sid.translation AsDdKTdQAEwuU/NbaSreaGxDsrACU3kKCoJJLlgx9y8=
gpo.anonymous.everyone 2AlKwJKqiWlY6FvtbB+qySMY8iyOiHmTPEV82Pwx2mI=
gpo.anonymous.pipe LNn5712LekoZiv6M29w9AuGoDwBO2ib8enBrVkXmLzU=
gpo.anonymous.share 8OezPG+UryoA9cdKJfK2kLHA7VBPKYPZkeXkh6BIVZg=
gpo.anonymous.restriction yUPF3qcVdZtIyNtqmFw/nnyEoFcqdrJX7z7b1LT1NcU=
gpo.anonymous.sam YDPqQKD7DjkUVxtjr5X4IZ4W58RjlUnM7zxiIyPn+Tg=
gpo.anonymous.sam.shares I7m/2FsrCEOsX/y6IJ6a24zPMSAIrTlXJqjcwuJrwhM=
gpo.smb.client.sign.negotiated N4idsbM+qJnF7Y4EBXi7Azk/ZoX4KvJ0O1MTJZcfDuU=
gpo.smb.client.sign.always Dtrg0Z8Xfs0gEepbFIVOI6di9yjiEDNSPHWB0wV6tJ0=
gpo.channel.sign.or.encrypt KpVC+iZjCWwoxfdFGYEXo8JYl63bzIE0zl+YwlijCsI=
gpo.channel.encrypt.possible 5j/Wu1d/xSXL+hzDWBI9nFoIHGeabBUoVVwDip6x8Hk=
gpo.ldap.server.sign Rq+zbGQT1DN1+O+htb1v7g6xyID7qVf4EZZyCAkh7FI=
gpo.ldap.client.sign SItAUFGQg38ASkbon/ovqmyxwuBS0fFkxUcX2QYMLTw=
gpo.uac.builtin.approval KNa6g64q4+exQg/kMcZMzRDok0+Qbf3oI0suOXc6xKA=
gpo.uac.uiaccess 7pYG7pduXetFDGWrMxPx7a+3nXuZ6KpzRhI5tt5O2kk=
gpo.uac.elevation.prompt aqaesbAKm9yWS1HKoZM927xG2+I0wJtAIarIy8AYcIY=
gpo.uac.installer.detection ayhEwREm1Pn1spDRT2qFYqe6S3jBbo2yOYXmwc6KV4o=
gpo.uac.administrators.approval sRBKnnVt9/uXMuMgyzZFENxARWPfaLlZFgwnqwQf5xs=
gpo.right.unconfigured tsT2knujkAavRPJgav8AsOeoLtLAwiH/xj08HV0tjF4=
gpo.right.invalid J2y868/VvpvUE2iTEvtZmUlrYeP4OMVKzhGZ0v89qr0=
gpo.right.sid.required yJ59dX724Xxd8XUfpXzYe6EA6CMwRcvt6tUBQQ68FKA=
gpo.right.member.unapproved ZjvUwBiPLt3xE3k+DPVPJHqfYMcC7ZXVbDA0LJpEtJY=
'@
        $expected = $expected -split '\r?\n'
        $catalog = Join-Path $PackageRoot 'profiles/Catalog-ADEnvironment.json'
        $single = New-ADAnalyzerDomainProfile -ProfileId 'one' -ScopeId 'example.invalid' -ReaderViewId 'audit' -CatalogPath $catalog
        $one = (New-ADAnalyzer -CatalogProfile $single -PageSource { throw 'Unexpected catalog read during Plan.' }).Assessment
        if ($BuiltIn.Rules.Count -ne 268 -or $BuiltIn.Families.Count -ne 52 -or $expected.Count -ne 86 -or
            $single.Rules.Count -ne 86 -or $one.Plan().ActiveChecks.Count -ne 86) {
            throw 'Unexpected built-in check or family count.'
        }
        for ($index = 0; $index -lt $expected.Count; $index++) {
            $id, $digest = $expected[$index].Split([char]' ')
            $rule = $BuiltIn.Rules[$index]
            if ($rule.configuredCheckId -cne $id -or $rule.id -cne $id -or
                (Get-DefinitionDigest (ConvertTo-DefinitionText $single.Rules[$index])) -cne $digest -or
                (Get-DefinitionDigest (ConvertTo-DefinitionText $rule)) -cne $digest) {
                throw "Default ADEnvironment definition changed at position $($index + 1) for $id."
            }
        }
        # Freeze the family order and all 86 + 171 + 11 template identities, including opt-in and held states.
        $membership = foreach ($rule in $BuiltIn.Rules) {
            ConvertTo-DefinitionText @($rule.catalog, $rule.id, $rule.configuredCheckId, $rule.family,
                $rule.enabled, $rule.ContainsKey('held'), $rule['held'])
        }
        $summary = (ConvertTo-DefinitionText $BuiltIn.Families) + ($membership -join '')
        if ((Get-DefinitionDigest $summary) -cne 'ZuXovd5G5AL9+bxxWi2OjqNYLixeKQm4UG6EiSnvs+Y=') {
            throw 'The ordered built-in families, check IDs, catalog membership or activation flags changed.'
        }
        Write-Host "PASS 86 normalized ADEnvironment definitions and 268 ordered templates via $Loader"
    } $profile
    $trace = [Collections.Generic.List[string]]::new()
    $read = {
        param($request)
        $trace.Add($request.Family)
        if ($request.ScopeId -cne 'example.invalid' -or $request.ReaderViewId -cne 'unit' -or
            $null -ne $request.ContinuationToken) {
            throw 'Unexpected scope or page.'
        }
        if ($request.Family -cnotin 'User', 'Computer') {
            return $request.Complete(@())
        }
        $facts = @{
            enabled = $true
            'days.whenCreated' = 180
            'days.lastlogon' = 100
            'range.lastlogon' = 'known'
        }
        if ($request.Family -ceq 'User') {
            $facts.wellKnownSid = $false
            $facts.acctType = 'personal'
            $facts.passwordNeverExpires = $true
        }
        $row = @{
            Family = $request.Family
            SubjectId = 'common'
            EvidenceId = 'observed-' + $request.Family
            Qualified = $true
            ScopeId = 'example.invalid'
            ReaderViewId = 'unit'
            Facts = $facts
        }
        return $request.Complete(@($row))
    }.GetNewClosure()
    $api = (New-ADAnalyzer -CatalogProfile $profile -PageSource $read).Assessment
    $plan = $api.Plan()
    if ($trace.Count -or $plan.Families.Count -ne 52 -or $plan.ActiveChecks.Count -ne 264 -or
        $plan.DisabledChecks.Count -ne 4 -or ($profile.Rules.id -join ',') -cne ($templates.id -join ',')) {
        throw 'Packaged defaults changed catalog membership, order or admission.'
    }
    $report = $api.ScanReport()
    foreach ($family in 'User','Computer') {
        Assert-IssuedDetail $report $family common ($plan.ActiveChecksFor($family).Count)
    }
    $objects = $report.FindingsByObject
    if (($trace -join ',') -cne ($plan.Families -join ',') -or $report.Evaluation.Status -cne 'Limited' -or
        $report.Evaluation.Decisions.Count -ne 63 -or $report.Totals['Finding'] -ne 4 -or
        $report.Totals['Unknown'] -ne 48 -or $objects.Count -ne 2 -or
        $objects[0].Family -cne 'User' -or $objects[1].Family -cne 'Computer' -or
        ($objects[0].Findings.CheckId -join ',') -cne 'user.inactivity.logon,user.personal.password.expiration.flag,account.expiry.flag' -or
        $objects[1].Findings.Count -ne 1 -or $objects[1].Findings[0].CheckId -cne 'computer.inactivity.logon') {
        throw 'The full scan lost or combined object findings, or hid an evidence gap.'
    }
    $issued = @($report.Evaluation.Decisions | Where-Object Outcome -CEQ 'Finding')
    $index = 0
    foreach ($group in $objects) {
        foreach ($finding in $group.Findings) {
            if ($group.SubjectId -cne 'common' -or $finding.EvidenceId -cne ('observed-' + $group.Family) -or
                -not [object]::ReferenceEquals($finding, $issued[$index])) {
                throw 'The report replaced an issued finding or its evidence.'
            }
            $index++
        }
    }
    foreach ($list in @($objects, $objects[0].Findings)) {
        if (-not [Collections.IList].GetProperty('IsReadOnly').GetValue($list) -or
            [Collections.ICollection].GetProperty('SyncRoot').GetValue($list) -is [Collections.IList]) {
            throw 'The report exposed a mutable finding list.'
        }
    }
    Write-Host "PASS default catalog scan and findings by object via $Loader"
}

& {
    $profile = New-ADAnalyzerDomainProfile -ProfileId 'groups' -ScopeId 'example.invalid' -ReaderViewId 'audit'
    $profile.DomainPolicy.InventorySourceId = 'approved'
    $profile.DomainPolicy.InventoryVersion = 1
    $inventory = @{
        Approved = $true
        ApprovalId = 'synthetic'
        DomainId = 'example.invalid'
        ScopeId = 'example.invalid'
        SourceId = 'approved'
        Version = 1
        ExpiresUtc = [DateTimeOffset]::UtcNow.AddHours(1)
        Checks = @{
            'group.privileged.foreign.member' = @{ Parameters = @{ 'Policy.PrivilegedSids' = @('S-1-5-32-548') } }
            'playbook.hygiene.recorded.group.owner' = @{ Parameters = @{ approvedOwnerIds = @('owner') } }
        }
    }
    function New-GroupSample([string]$Id) {
        @{
            Family = 'Group'
            ScopeId = 'example.invalid'
            ReaderViewId = 'audit'
            SubjectId = $Id
            EvidenceId = "group-$Id"
            Qualified = $true
            Facts = @{
                'managedBy.empty' = $false
                managerAssigned = $true
                managerId = 'owner'
                'orgUnit.L0' = 'Teams'
                'members.count' = 1
                'memberOf.count' = 0
                'foreignSecurityPrincipalMembers.count' = 0
            }
        }
    }
    $team = New-GroupSample 'same'
    $team.Facts['members.count'] = 0L
    $team.Facts['memberOf.count'] = 1
    $team.Facts['managedBy.empty'] = $true
    $team.Facts.managerAssigned = $false
    $team.Facts.Remove('managerId')
    $operator = New-GroupSample 'operators'
    $operator.Facts.sid = 's-1-5-32-548'
    $operator.Facts.groupSid = 'S-1-5-32-548'
    $operator.Facts['orgUnit.L0'] = 'BUILTIN'
    $operator.Facts['foreignSecurityPrincipalMembers.count'] = 1
    $repeated = $operator.Clone()
    $repeated.Facts = $operator.Facts.Clone()
    $repeated.Facts.sid = 'S-1-5-32-548'
    $repeated.Facts.groupSid = 's-1-5-32-548'
    $hidden = New-GroupSample 'unknown'
    $hidden.Facts.Remove('members.count')
    $hidden.Facts.managerId = 'other'
    $clash = New-GroupSample 'conflict'
    $clash.Facts.sid = 'S-1-5-32-548'
    $clash.Facts.groupSid = 'S-1-5-32-545'
    $clash.Facts['orgUnit.L0'] = ''
    $clash.Facts['members.count'] = 0
    $invalid = New-GroupSample 'invalid'
    $invalid.Facts.sid = 'unverified'
    $invalid.Facts['members.count'] = 1L
    $contradiction = New-GroupSample 'contradiction'
    $contradiction.Facts['members.count'] = 0
    $contradiction.Facts['foreignSecurityPrincipalMembers.count'] = 1
    $account = @{
        Family = 'User'
        ScopeId = 'example.invalid'
        ReaderViewId = 'audit'
        SubjectId = 'same'
        EvidenceId = 'user-same'
        Qualified = $true
        Facts = @{ enabled = $true; acctType = 'personal'; passwordNeverExpires = $true }
    }
    $trace = [Collections.Generic.List[string]]::new()
    $read = {
        param($request)
        $trace.Add($request.Family)
        if ($request.Family -ceq 'User') { return $request.Complete(@($account)) }
        if ($request.Family -cne 'Group') { return $request.Complete(@()) }
        if ($null -eq $request.ContinuationToken) { return $request.ContinueWith(@($team, $operator), 'next') }
        if ($request.ContinuationToken -cne 'next') { throw 'Unexpected group continuation.' }
        return $request.Complete(@($team, $repeated, $hidden, $clash, $invalid, $contradiction))
    }.GetNewClosure()
    $api = (New-ADAnalyzer -CatalogProfile $profile -ApprovedInventory $inventory -PageSource $read).Assessment
    $plan = $api.Plan()
    if ($trace.Count) { throw 'Plan read group evidence.' }
    $report = $api.ScanReport()
    $scanned = $report.Evaluation
    $replay = $api.Evaluate($plan, $scanned.Evidence)
    $split = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($replay)
    if ($trace.Count -ne 53 -or $scanned.Evidence.DuplicateObservations -ne 2 -or
        $scanned.Evidence.FamilyStatus['Group'] -cne 'Terminal' -or $scanned.Status -cne 'Limited') {
        throw 'Unexpected group acquisition, replay or coverage.'
    }
    foreach ($view in $report, $split) {
        $groups = @($view.FindingsByObject | Where-Object Family -CEQ 'Group')
        $decisions = @($view.Evaluation.Decisions | Where-Object Family -CEQ 'Group')
        if ($decisions.Count -ne 36 -or ($groups.SubjectId -join ',') -cne 'same,operators,unknown' -or
            ($groups[0].Findings.CheckId -join ',') -cne 'group.owner.missing,group.nested,group.empty,playbook.hygiene.recorded.group.owner' -or
            ($groups[1].Findings.CheckId -join ',') -cne 'group.privileged.foreign.member,group.builtin.operators.members' -or
            ($groups[2].Findings.CheckId -join ',') -cne 'playbook.hygiene.recorded.group.owner' -or
            $groups[0].Findings[2].EvidenceId -cne 'group-same' -or
            $view.FindingsByObject.Count -ne 4 -or $view.Totals['Finding'] -ne 9) {
            throw 'Lost, combined or invented a group finding.'
        }
        if ($decisions[9].Outcome -cne 'NotApplicable' -or $decisions[10].Outcome -cne 'NotApplicable' -or
            $decisions[28].Outcome -cne 'ScopedNonfinding') {
            throw 'Incorrect built-in exclusion or wide member count.'
        }
        foreach ($index in 16, 19, 20, 21, 22, 26, 34) {
            if ($decisions[$index].Outcome -cne 'Unknown' -or $null -ne $decisions[$index].EvidenceId) {
                throw "Unverified group evidence became decisive at $index."
            }
        }
    }
    $narrow = [ADAnalyzer.Assessment.CatalogProfile]::new('groups', 'example.invalid', 'audit',
        @('Group'), @($lookup['group.empty'], $lookup['group.nested']))
    $negative = New-GroupSample 'blocked'
    $negative.Qualified = $false
    $negative.Facts['members.count'] = 0
    $copy = $team.Clone()
    $copy.Facts = $team.Facts.Clone()
    $copy.Facts['members.count'] = 0
    $plain = $narrow.Scan($narrow.Plan(), @($team, $copy, $operator, $negative))
    if (($plain.Decisions.Outcome -join ',') -cne 'Finding,Finding,NotApplicable,NotApplicable,Unknown,Unknown' -or
        $plain.Evidence.DuplicateObservations -ne 1 -or $team.Facts['members.count'] -isnot [long] -or
        $operator.Facts.sid -cne 's-1-5-32-548' -or $operator.Facts['orgUnit.L0'] -cne 'BUILTIN') {
        throw 'Group input mutation, replay, exclusion or evidence loss.'
    }
    # The foreign-member check can be the only consumer of group identity.
    $profile.Rules = @($profile.Rules | Where-Object id -CEQ 'group.privileged.foreign.member')
    $single = (New-ADAnalyzer -CatalogProfile $profile -ApprovedInventory $inventory).Assessment
    $intent = $single.Plan()
    $same = $single.Scan($intent, @($repeated, $operator))
    $replaced = $repeated.Clone()
    $replaced.Facts = $repeated.Facts.Clone()
    $replaced.Facts.groupSid = 'S-1-5-32-545'
    $different = $single.Scan($intent, @($operator, $replaced))
    if ($intent.RequiredFacts('Group') -ccontains 'sid' -or $repeated.Facts.groupSid -cne 's-1-5-32-548' -or
        $same.Decisions.Count -ne 1 -or $same.Decisions[0].Outcome -cne 'Finding' -or
        $same.Decisions[0].EvidenceId -cne 'group-operators' -or $different.Decisions.Count -ne 1 -or
        $different.Decisions[0].Outcome -cne 'Unknown' -or $different.Decisions[0].Reason -cne 'ConflictingIdentity' -or
        $null -ne $different.Decisions[0].EvidenceId) {
        throw 'Group SID replay lost a finding or accepted a different identity.'
    }
    Write-Host "PASS group SID replay via $Loader"
    Write-Host "PASS group findings and membership evidence via $Loader"
}

# Exercise the supplied-observation example with no directory or policy evidence.
& {
    $profile = @{
        ProfileId = 'example-v1'
        ScopeId = 'example.invalid'
        ReaderViewId = 'reviewed'
        Families = @('User', 'Computer')
        Rules = (Import-PowerShellDataFile -LiteralPath (Join-Path $PackageRoot 'profiles/Catalog-ResultantPolicy-01.psd1')).Rules
    }
    $observation = @{
        Family = 'User'
        SubjectId = 'example-user'
        EvidenceId = 'example-observation'
        ScopeId = 'example.invalid'
        ReaderViewId = 'reviewed'
        Qualified = $true
        Facts = @{ enabled = $true; passwordNeverExpires = $true }
    }
    $assessment = (New-ADAnalyzer -CatalogProfile $profile).Assessment
    $result = $assessment.Scan($assessment.Plan(), @($observation))
    $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
    $detail = $report.InspectObject('User', 'example-user')
    $rendered = $detail.Decisions | Format-Table CheckId, Outcome, Reason, EvidenceId -Wrap | Out-String -Width 180
    if ($report.Evaluation.PopulationCoverage -cne 'Limited' -or $report.CountFindingsBySeverity()['Review'] -ne 1 -or
        $rendered -cnotmatch 'account[.]expiry[.]flag\s+Finding\s+ConditionMet\s+example-observation' -or
        [regex]::Matches($rendered, 'resultant[.][a-z.]+\s+Unknown\s+').Count -ne 9) {
        throw 'The packaged example omitted the finding, its evidence or an unanswered rule.'
    }
}

Write-Host "PASS CatalogWorkerDetail $Loader exact objects, gaps, annotations and severity without new reads"
