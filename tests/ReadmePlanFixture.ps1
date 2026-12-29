function Enable-ReadmePlanProviderGuard([hashtable]$Fixture, [string[]]$ForbiddenNames) {
    $global:ReadmePlanProviderAttempts = $Fixture.AmbientAttempts
    function global:Stop-ReadmePlanProvider {
        $global:ReadmePlanProviderAttempts.Add([string]$MyInvocation.InvocationName)
        throw 'The README Plan fixture refused a provider attempt.'
    }

    foreach ($name in $ForbiddenNames) {
        if ($name -cne 'Import-Module') {
            Set-Alias -Scope Global -Name $name -Value Stop-ReadmePlanProvider -Force
        }
    }
    $guard = Get-Alias -Name Get-ADRootDSE -ErrorAction Stop
    Assert-AccountFixture ($guard.Definition -ceq 'Stop-ReadmePlanProvider') 'The synthetic provider guard was not installed.'
    try {
        Get-ADRootDSE
    }
    catch {
        # A caught attempt must remain visible before either package loader runs.
    }
    Assert-AccountFixture (($Fixture.AmbientAttempts -join '|') -ceq 'Get-ADRootDSE') (
        'The pre-load synthetic directory observer did not record its control.'
    )
    $Fixture.AmbientAttempts.Clear()
}

function Assert-ReadmePlanLoad($CommandScope, [hashtable]$Fixture) {
    Assert-AccountFixture ($Fixture.AmbientAttempts.Count -eq 0) (
        'The packaged loader attempted directory acquisition before profile validation.'
    )
    if ($null -ne $CommandScope) {
        & $CommandScope {
            $guard = Get-Alias -Name Get-ADRootDSE -ErrorAction Stop
            if ($guard.Definition -cne 'Stop-ReadmePlanProvider') {
                throw 'The packaged command scope did not preserve the synthetic provider guard.'
            }
            try {
                Get-ADRootDSE
            }
            catch {
                # The synthetic guard is selected before testing the native route.
            }
        }
        Assert-AccountFixture (($Fixture.AmbientAttempts -join '|') -ceq 'Get-ADRootDSE') (
            'The packaged command scope did not record its synthetic provider control.'
        )
        $Fixture.AmbientAttempts.Clear()
    }
}

function Write-ReadmePlanProfile([hashtable]$Definition, [string]$Path) {
    $fields = foreach ($name in $Definition.Keys) {
        $value = $Definition[$name]
        if ($null -eq $value) {
            $literal = '$null'
        }
        elseif ($value -is [string]) {
            $literal = "'" + $value.Replace("'", "''") + "'"
        }
        else {
            throw 'The README Plan fixture accepts only inert text and null.'
        }
        '    {0} = {1}' -f $name, $literal
    }
    [IO.File]::WriteAllLines($Path, [string[]](@('@{') + @($fields) + @('}')), [Text.UTF8Encoding]::new($false))
}

function Test-ReadmeWorkerPlan([string]$ProfilePath, $Plan, [hashtable]$Fixture, [bool]$WorkerRoute) {
    $workerProfile = Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath ('FileSystem::' + $ProfilePath)
    if ($WorkerRoute) {
        $worker = (New-ADAnalyzer -UseScanWorker -WorkerProfile $workerProfile).Assessment
        $issued = $worker.Plan()
        Assert-AccountFixture ($issued.Profile.RuleId -ceq $Plan.Profile.RuleId -and
            $issued.IdentityRequest.Operation -ceq $Plan.IdentityRequest.Operation -and
            $issued.UserRequest.Server -ceq $Plan.UserRequest.Server -and
            $issued.UserRequest.SearchBase -ceq $Plan.UserRequest.SearchBase -and
            $issued.UserRequest.PopulationFilter -ceq $Plan.UserRequest.PopulationFilter -and
            $issued.UserRequest.PageSize -eq $Plan.UserRequest.PageSize) (
            'The documented worker opt-in changed the selected Plan or its request.'
        )
    }
    else {
        $failure = $null
        try {
            $null = New-ADAnalyzer -UseScanWorker -WorkerProfile $workerProfile
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($null -ne $failure -and
            $failure.Message -ceq 'UseScanWorker requires the owning ADEnvironment package manifest.') (
            'The portable Class route did not preserve its explicit worker opt-in refusal.'
        )
    }
    Assert-AccountFixture ($Fixture.AmbientAttempts.Count -eq 0 -and $Fixture.Trace.Count -eq 0) (
        'The worker Plan or refused opt-in attempted directory acquisition.'
    )
}

function Test-ReadmeAuthorizedReaderPlan([hashtable]$SelectedProfile, [string]$ExpectedFilter, [hashtable]$Fixture) {
    $approvalTime = [datetimeoffset]'2026-01-01T00:00:00Z'
    $directoryReadApproval = @{
        Profile = $SelectedProfile.Clone()
        ValidFrom = $approvalTime
        ValidThrough = $approvalTime.AddMinutes(1)
        MaximumDuration = [timespan]::FromSeconds(10)
    }
    $reader = (New-ADAnalyzer -DirectoryProfile $SelectedProfile -DirectoryReadApproval $directoryReadApproval).Assessment
    $plan = $reader.Plan()
    Assert-AccountFixture ($plan.Profile.RuleId -ceq 'ACCOUNT.DISABLED_STATE' -and
        $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
        $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and
        $plan.UserRequest.PopulationFilter -ceq $ExpectedFilter -and
        $plan.UserRequest.PageSize -eq 1) 'The documented authorized reader Plan did not bind the exact subject.'

    $bindingFailure = $null
    try {
        $null = New-ADAnalyzer -WorkerProfile $SelectedProfile -UseScanWorker -DirectoryReadApproval $directoryReadApproval
    }
    catch {
        $bindingFailure = $_
    }
    Assert-AccountFixture ($null -ne $bindingFailure -and
        $bindingFailure.FullyQualifiedErrorId -like 'AmbiguousParameterSet,*') (
        'A factory call combined the foreground approval and worker.'
    )

    $wrongSubject = $directoryReadApproval.Profile.Clone()
    $wrongSubject.SubjectGuid = '01234567-89ab-4def-8080-28292a5cff01'
    $wrongScope = $directoryReadApproval.Profile.Clone()
    $wrongScope.SearchBase = 'OU=Other Users,DC=example,DC=invalid'
    foreach ($invalidProfile in $wrongSubject, $wrongScope) {
        $invalidApproval = $directoryReadApproval.Clone()
        $invalidApproval.Profile = $invalidProfile
        $selectionFailure = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $SelectedProfile -DirectoryReadApproval $invalidApproval
        }
        catch {
            $selectionFailure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($selectionFailure -is [ArgumentException] -and
            $selectionFailure.ParamName -ceq 'approval') (
            'The authorized reader admitted a mismatched subject or scope.'
        )
    }

    $nonNativeNested = $directoryReadApproval.Clone()
    $nonNativeNested.Profile = [pscustomobject]$directoryReadApproval.Profile
    foreach ($invalidMap in ([pscustomobject]$directoryReadApproval), $nonNativeNested) {
        $admissionFailure = $null
        try {
            $null = New-ADAnalyzer -DirectoryProfile $SelectedProfile -DirectoryReadApproval $invalidMap
        }
        catch {
            $admissionFailure = $_.Exception.GetBaseException()
        }
        Assert-AccountFixture ($admissionFailure -is [ArgumentException] -and
            $admissionFailure.ParamName -ceq 'definition' -and
            $admissionFailure.Message.Contains('native Hashtable or OrderedDictionary')) (
            'The authorized reader admitted a non-native approval or nested profile.'
        )
    }
    Assert-AccountFixture ($Fixture.AmbientAttempts.Count -eq 0 -and $Fixture.Trace.Count -eq 0) (
        'The authorized reader Plan or refusal attempted directory acquisition.'
    )
}

function Test-ReadmeOfflineExample([string]$Root, [string]$Readme, [hashtable]$Fixture) {
    # Compare the published example to reviewed code. Never execute Markdown.
    $example = {
        . ./bin/ADAnalyzer.ps1
        $part = Import-PowerShellDataFile -LiteralPath './profiles/Catalog-ResultantPolicy-01.psd1'
        $catalogProfile = @{
            ProfileId = 'example'
            ScopeId = 'example.invalid'
            ReaderViewId = 'reviewed'
            Families = @('User')
            Rules = @($part.Rules | Where-Object id -CEQ 'account.expiry.flag')
        }
        $assessment = (New-ADAnalyzer -CatalogProfile $catalogProfile).Assessment
        $plan = $assessment.Plan()
        $examples = foreach ($name in 'demo-one', 'demo-two', 'demo-three') {
            $facts = @{ enabled = $true }
            if ($name -cne 'demo-three') {
                $facts.passwordNeverExpires = ($name -ceq 'demo-one')
            }
            @{
                Family = 'User'
                SubjectId = $name
                EvidenceId = "evidence-$name"
                ScopeId = 'example.invalid'
                ReaderViewId = 'reviewed'
                Qualified = $true
                Facts = $facts
            }
        }
        $result = $assessment.Scan($plan, [object[]]$examples)
        $report = [ADAnalyzer.Assessment.Reports]::ForCatalogScan($result)
        $report.Evaluation | Format-List Status, PopulationCoverage
        $report.FindingsByObject
        $report.Evaluation.Decisions | Format-Table SubjectId, CheckId, Outcome, Reason, EvidenceId -Wrap
        $report.InspectObject('User', 'demo-two').Decisions
    }
    $first = [regex]::Match($Readme, '(?ms)^```powershell\r?\n(.*?)\r?\n```\r?$')
    $reviewed = ($example.ToString() -replace '(?m)^        ', '').Trim()
    Assert-AccountFixture ($first.Success -and
        $first.Groups[1].Value.Replace("`r", '') -ceq $reviewed.Replace("`r", '')) (
        'The first packaged example changed. Review the example and its expected results.'
    )
    Push-Location -LiteralPath $Root
    try { $null = . $example }
    finally { Pop-Location }

    $evaluation = $report.Evaluation
    $checks = @($evaluation.Decisions)
    Assert-AccountFixture ($Fixture.AmbientAttempts.Count -eq 0 -and $Fixture.Trace.Count -eq 0 -and
        $evaluation.Status -ceq 'Limited' -and $evaluation.PopulationCoverage -ceq 'Limited' -and
        $report.FindingsByObject.Count -eq 1 -and $report.FindingsByObject[0].SubjectId -ceq 'demo-one' -and
        $checks.Count -eq 3 -and ($checks.SubjectId -join '/') -ceq 'demo-one/demo-two/demo-three' -and
        ($checks.Outcome -join '/') -ceq 'Finding/ScopedNonfinding/Unknown' -and
        ($checks.Reason -join '/') -ceq 'ConditionMet/ConditionNotMet/InsufficientEvidence' -and
        $checks[0].EvidenceId -ceq 'evidence-demo-one' -and $checks[1].EvidenceId -ceq 'evidence-demo-two' -and
        $null -eq $checks[2].EvidenceId -and
        [object]::ReferenceEquals(@($report.InspectObject('User', 'demo-two').Decisions)[0], $checks[1])) (
        'The offline example changed the issued results or attempted acquisition.'
    )
    Write-Host 'PASS unpacked README offline example with finding, explicit clear and missing evidence'
}

function Invoke-ReadmePlanFixture([string]$RepositoryRoot, [string]$Scratch, [hashtable]$Fixture, [switch]$WorkerRoute) {
    $readme = [IO.File]::ReadAllText((Join-Path $RepositoryRoot 'README.md'))
    Assert-AccountFixture ($readme.Contains('New-ADAnalyzer -UseScanWorker -WorkerProfile $workerProfile') -and
        $readme.Contains('New-ADAnalyzer -DirectoryProfile $selectedProfile -DirectoryReadApproval $directoryReadApproval')) (
        'The README factory examples do not match the verified parameter sets.'
    )
    $section = [regex]::Match(
        $readme, '(?ms)^## Plan a bounded account assessment\r?\n(?<body>.*?)(?=^## )'
    )
    $examples = [regex]::Matches(
        $section.Groups['body'].Value, '(?m)^```powershell\r?\n(?<data>@\{(?:\r?\n[^\r\n]*)*?\r?\n\})\r?\n```\r?$'
    )
    Assert-AccountFixture ($examples.Count -eq 3) 'The packaged README lacked the three restricted profile examples.'
    $settings = foreach ($example in $examples) {
        $examplePath = Join-Path $Scratch ('readme-' + [guid]::NewGuid().ToString('N') + '.psd1')
        [IO.File]::WriteAllText($examplePath, $example.Groups['data'].Value, [Text.UTF8Encoding]::new($false))
        Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $examplePath -ErrorAction Stop
    }
    $subject = '01234567-89ab-4def-8080-28292a5cff00'
    Assert-AccountFixture (-not $settings[0].ContainsKey('RuleId') -and
        -not $settings[0].ContainsKey('SubjectGuid') -and
        $settings[1].Count -eq 1 -and $settings[1].RuleId -ceq 'ACCOUNT.PASSWORD_NOT_REQUIRED' -and
        $settings[2].Count -eq 2 -and $settings[2].RuleId -ceq 'ACCOUNT.DISABLED_STATE' -and
        $settings[2].SubjectGuid -ceq $subject) 'The packaged examples changed the documented selection modes.'

    $population = '(&(objectClass=user)(objectCategory=person))'
    $exact = '(&(objectClass=user)(objectCategory=person)(objectGUID=\67\45\23\01\AB\89\EF\4D\80\80\28\29\2A\5C\FF\00))'
    $rules = @(
        @{ Rule = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'; OmitRule = $true }
        @{ Rule = 'ACCOUNT.PASSWORD_NEVER_EXPIRES' }
        @{ Rule = 'ACCOUNT.PASSWORD_NOT_REQUIRED' }
        @{ Rule = 'ACCOUNT.REVERSIBLE_STORAGE_FLAG' }
        @{ Rule = 'KERBEROS.DES_ONLY' }
        @{ Rule = 'KERBEROS.PREAUTH_NOT_REQUIRED' }
        @{ Rule = 'ACCOUNT.DISABLED_STATE'; Exact = $true }
        @{ Rule = 'ACCOUNT.NONDELEGABLE_REQUIRED'; Exact = $true }
        @{ Rule = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'; Exact = $true }
    )
    $profilePath = Join-Path $Scratch 'readme-selector.psd1'
    $accepted = 0
    $refused = 0
    $workerControls = 0
    $readerControls = 0
    foreach ($case in $rules) {
        $profile = $settings[0].Clone()
        if (-not $case.OmitRule) {
            $profile.RuleId = $case.Rule
        }
        if ($case.Exact) {
            $profile.SubjectGuid = $subject
        }
        Write-ReadmePlanProfile $profile $profilePath
        $plan = (New-ADAnalyzer -ProfilePath $profilePath).Assessment.Plan()
        $filter = if ($case.Exact) { $exact } else { $population }
        $readsLastSet = $case.Rule -ceq 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
        Assert-AccountFixture ($plan.Profile.RuleId -ceq $case.Rule -and
            $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
            $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and
            $plan.UserRequest.SearchScope -ceq 'OneLevel' -and $plan.UserRequest.PageSize -eq 4 -and
            $plan.UserRequest.Server -ceq 'dc1.example.invalid' -and
            $plan.UserRequest.SearchBase -ceq 'OU=Reviewed Users,DC=example,DC=invalid' -and
            (($plan.UserRequest.Properties -ccontains 'pwdLastSet') -eq $readsLastSet) -and
            $plan.UserRequest.PopulationFilter -ceq $filter -and
            $Fixture.AmbientAttempts.Count -eq 0 -and $Fixture.Trace.Count -eq 0) (
            "The packaged Plan for $($case.Rule) did not preserve its documented scope or stay inert."
        )
        $accepted++
        if ($case.OmitRule -or $case.Rule -ceq 'ACCOUNT.DISABLED_STATE') {
            Test-ReadmeWorkerPlan $profilePath $plan $Fixture ([bool]$WorkerRoute)
            $workerControls++
        }
        if ($WorkerRoute -and $case.Rule -ceq 'ACCOUNT.DISABLED_STATE') {
            Test-ReadmeAuthorizedReaderPlan $profile $filter $Fixture
            $readerControls++
        }

        $controls = if ($case.Exact) {
            @(
                @{ Label = 'omitted'; Omit = $true }
                @{ Label = 'null'; Value = $null }
                @{ Label = 'empty'; Value = '' }
                @{ Label = 'zero'; Value = '00000000-0000-0000-0000-000000000000' }
                @{ Label = 'malformed'; Value = 'invalid-guid' }
                @{ Label = 'braces'; Value = ('{' + $subject + '}') }
            )
        }
        else {
            @(
                @{ Label = 'supplied'; Value = $subject }
                @{ Label = 'supplied null'; Value = $null }
            )
        }
        foreach ($control in $controls) {
            $invalid = $profile.Clone()
            if ($control.Omit) {
                $invalid.Remove('SubjectGuid')
            }
            else {
                $invalid.SubjectGuid = $control.Value
            }
            Write-ReadmePlanProfile $invalid $profilePath
            $failure = $null
            $phase = 'Profile'
            try {
                $analyzer = New-ADAnalyzer -ProfilePath $profilePath
                $phase = 'Plan'
                $null = $analyzer.Assessment.Plan()
            }
            catch {
                $failure = $_.Exception.GetBaseException()
            }
            Assert-AccountFixture ($phase -ceq 'Profile' -and $failure -is [ArgumentException] -and
                $failure.ParamName -ceq 'SubjectGuid' -and $Fixture.AmbientAttempts.Count -eq 0 -and
                $Fixture.Trace.Count -eq 0) (
                "The packaged profile for $($case.Rule) did not refuse $($control.Label) SubjectGuid before planning."
            )
            $refused++
        }
    }

    Assert-AccountFixture ($accepted -eq 9 -and $refused -eq 30 -and $workerControls -eq 2 -and
        $readerControls -eq [int][bool]$WorkerRoute) 'The README selector matrix was incomplete.'
    Write-Host 'PASS unpacked README Plan profiles 9 and SubjectGuid refusals 30 without acquisition'
    if ($WorkerRoute) {
        Write-Host 'PASS unpacked README worker opt-in Plans 2 without acquisition'
        Write-Host 'PASS unpacked README authorized reader Plan and admission controls 6 without acquisition'
    }
    else {
        Write-Host 'PASS unpacked README Class worker opt-in refusals 2 without acquisition'
        Test-ReadmeOfflineExample $RepositoryRoot $readme $Fixture
    }
}
