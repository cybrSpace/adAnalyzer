[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [switch]$ExplainOnly,
    [switch]$ContinueChild,
    [switch]$StructuralFailure,
    [string]$FixtureJournalPath
)

$ErrorActionPreference = 'Stop'
$script:server = 'dc.fixture.invalid'
$script:getterReads = 0
$script:pathChecks = 0
$script:effectCalls = [Collections.Generic.List[string]]::new()
$script:allowPath = $false

function Install-FixtureEffectGuards {
    foreach ($name in @(
            'Get-ADAnalyzerRemediationAuthorityDirectory', 'Enter-ADAnalyzerJournalLease',
            'Get-ADAnalyzerOperationJournal', 'Get-ADAnalyzerOperationCurrentObject',
            'Write-ADAnalyzerOperationFile', 'Import-Module', 'Get-ADObject', 'Get-ADGroup', 'Disable-ADAccount'
        )) {
        Set-Item -LiteralPath ('Function:script:' + $name) -Value {
            $script:effectCalls.Add($MyInvocation.MyCommand.Name)
            throw 'UNEXPECTED_PASSIVE_PLAN_EFFECT'
        }
    }
}
if ($ExplainOnly) {
    Install-FixtureEffectGuards
    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
    if ($script:effectCalls.Count -ne 0) {
        throw 'The packaged Class loader attempted a preview effect during startup.'
    }
}
else {
    . (Join-Path $RepositoryRoot 'bin/ADProfile.ps1')
    . (Join-Path $RepositoryRoot 'bin/ADOperations.ps1')
}
$script:resolveFixturePath = (Get-Command Resolve-ADAnalyzerOperationFilePath -CommandType Function).ScriptBlock
Install-FixtureEffectGuards

function Resolve-ADAnalyzerOperationFilePath {
    param([string]$Path)

    $script:pathChecks++
    if (-not $script:allowPath) {
        Write-Host 'UNEXPECTED_PASSIVE_PLAN_PATH'
        throw 'The passive-plan fixture reached journal path resolution.'
    }
    & $script:resolveFixturePath $Path
}

function New-FixtureReviewedPlan {
    param([object]$Identity = [guid]'10000000-0000-4000-8000-000000000001', [switch]$ExcludeSecond)

    $accounts = @(foreach ($index in 1..2) {
            [pscustomobject][ordered]@{
                ObjectGuid = '20000000-0000-4000-8000-00000000000' + $index
                SID = 'S-1-5-21-10-20-30-' + (2100 + $index)
                DistinguishedName = "CN=Fixture$index,OU=People,DC=fixture,DC=invalid"
                ObjectClass = 'User'
                AccountType = 'User'
                Enabled = $true
                UserAccountControl = 512
                WhenChanged = [datetime]'2025-01-01T00:00:00Z'
                AdminCount = 0
                PrimaryGroupID = 513
                ProtectedFromAccidentalDeletion = $false
                Privileged = $false
                PrivilegeResolutionStatus = 'Complete'
                IsCriticalSystemObject = $false
                IsDomainController = $false
                SafetyMetadataStatus = 'Collected'
                SIDHistory = @()
            }
        })
    $findings = @(foreach ($account in $accounts) {
            [pscustomobject]@{
                RuleId = 'ACCOUNT.INACTIVE'
                Status = 'Fail'
                Target = $account.DistinguishedName
                ObjectGuid = $account.ObjectGuid
                SID = $account.SID
            }
        })
    $profile = Get-ADAnalyzerDefaultProfile
    $profile.Remediation.AllowDisable = $true
    $profile.Remediation.MaximumActions = 2
    $profile.Remediation.ApprovedObjectGuids = @($accounts | ForEach-Object ObjectGuid)
    if ($ExcludeSecond) { $profile.Remediation.ExcludedObjectGuids = @($accounts[1].ObjectGuid) }
    $assessment = @{
        SchemaVersion = 1
        RunId = $Identity
        Target = $Identity
        Context = @{ Server = $script:server }
        Objects = $accounts
        Findings = $findings
    }
    $plan = New-ADAnalyzerRemediationPlan -Assessment $assessment -Profile $profile
    if ($plan.Actions.Count -ne (2 - [int]$ExcludeSecond.IsPresent)) {
        throw 'The fixture planner produced an unexpected number of reviewed actions.'
    }
    for ($index = 0; $index -lt $plan.Actions.Count; $index++) {
        $plan.Actions[$index].ActionId = '30000000-0000-4000-8000-00000000000' + ($index + 1)
    }
    return $plan
}

function Set-FixtureComputedMember([object]$Record, [string]$Name) {
    $script:fixtureValue = $Record.PSObject.Properties[$Name].Value
    $Record.PSObject.Properties.Remove($Name)
    Add-Member -InputObject $Record -MemberType ScriptProperty -Name $Name -Value {
        $script:getterReads++
        if ($ContinueChild) {
            Write-Host 'UNEXPECTED_PASSIVE_PLAN_GETTER'
        }
        return $script:fixtureValue
    }
}

if ($ContinueChild) {
    $plan = New-FixtureReviewedPlan
    if ($StructuralFailure) {
        $plan.Remediation.MaximumActions = 1
    }
    else {
        Set-FixtureComputedMember $plan 'SchemaVersion'
    }

    # A caller's try can propagate statement errors and mask continued execution.
    $ErrorView = 'NormalView'
    $ErrorActionPreference = 'Continue'
    $parameters = @{
        Plan = $plan
        Server = $script:server
        JournalPath = $FixtureJournalPath
        Confirm = $false
        ErrorAction = 'Continue'
    }
    Write-Output 'PASSIVE_PLAN_CONTINUE_STARTED'
    Invoke-ADAnalyzerRemediationPlan @parameters
    Write-Output 'UNEXPECTED_PASSIVE_PLAN_CONTINUATION'
    exit 2
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('ad-passive-plan-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($root)
$journal = Join-Path $root 'journal.json'
$executor = [ADAnalyzerRemediationExecutor]::new()
$passiveError = 'Reviewed remediation plans must contain only passive data.'
$consentError = 'Remediation target distinguished name is missing or differs from the verified identity.'
$failures = [Collections.Generic.List[string]]::new()

function Invoke-FixtureRoute([string]$Route, [object]$Plan, [object[]]$ActionIds) {
    $parameters = @{
        Plan = $Plan
        Server = $script:server
        JournalPath = $journal
    }
    switch ($Route) {
        'NativeWhatIf' {
            Invoke-ADAnalyzerRemediationPlan @parameters -WhatIf
        }
        'NativeApply' {
            Invoke-ADAnalyzerRemediationPlan @parameters -Confirm:$false
        }
        'DirectPreview' {
            $executor.Preview($Plan, $script:server, $journal)
        }
        'DirectApply' {
            $executor.Apply($Plan, $script:server, $journal, $ActionIds)
        }
    }
}

function Assert-FixtureSkippedRows(
    [object[]]$Rows,
    [string[]]$Ids,
    [string[]]$Guids,
    [string]$Label
) {
    if ($Rows.Count -ne $Ids.Count) {
        throw "$Label returned $($Rows.Count) rows instead of $($Ids.Count)."
    }
    for ($index = 0; $index -lt $Rows.Count; $index++) {
        $row = $Rows[$index]
        if ($row -isnot [pscustomobject] -or $row.ActionId -isnot [string] -or
            $row.ObjectGuid -isnot [string] -or $row.ActionId -cne $Ids[$index] -or
            $row.ObjectGuid -cne $Guids[$index] -or $row.Status -cne 'Skipped' -or
            $null -ne $row.JournalPath) {
            throw "$Label changed the ordered skipped row at index $index."
        }
    }
}

function Assert-FixtureExplainPreview {
    $script:allowPath = $true
    $script:effectCalls.Clear()
    $plan = New-FixtureReviewedPlan
    $plan.Actions[1].Preconditions.Enabled = $null
    $before = ConvertTo-Json -InputObject $plan -Depth 30 -Compress
    $expected = @($plan.Actions)
    $rows = @($executor.ExplainPreview($plan, $script:server, $journal))
    $fieldNames = @('ActionId', 'ObjectGuid', 'DistinguishedName', 'Server', 'Action', 'ReviewedEnabled',
        'ProposedEnabled', 'CurrentStateVerified', 'PostconditionVerified', 'NextVerification')
    if ($rows.Count -ne 2 -or
        (($rows[0].PSObject.Properties.Name | Sort-Object) -join ',') -cne (($fieldNames | Sort-Object) -join ',')) {
        throw 'The explanation must contain exactly two detached, bounded rows.'
    }
    for ($index = 0; $index -lt $rows.Count; $index++) {
        $row = $rows[$index]
        $action = $expected[$index]
        $enabled = $action.Preconditions.Enabled
        $number = $index + 1
        if ($row.GetType().FullName -cne 'ADAnalyzer.Remediation.PreviewAction' -or
            $row.ActionId -ne [guid]("30000000-0000-4000-8000-00000000000$number") -or
            $row.ObjectGuid -ne [guid]("20000000-0000-4000-8000-00000000000$number") -or
            $row.DistinguishedName -cne "CN=Fixture$number,OU=People,DC=fixture,DC=invalid" -or
            $row.ActionId -isnot [guid] -or $row.ActionId -ne [guid]$action.ActionId -or
            $row.ObjectGuid -isnot [guid] -or $row.ObjectGuid -ne [guid]$action.ObjectGuid -or
            $row.DistinguishedName -cne $action.DistinguishedName -or $row.Server -cne $script:server -or
            $row.Action -cne 'DisableAccount' -or [string]::IsNullOrWhiteSpace($row.NextVerification) -or
            -not [object]::Equals($row.ReviewedEnabled, $enabled) -or
            $row.ProposedEnabled -ne $false -or $row.CurrentStateVerified -ne $false -or
            $row.PostconditionVerified -ne $false) {
            throw "The explanation differs from the reviewed action at index $index."
        }
    }
    $legacy = @($executor.Preview($plan, $script:server, $journal))
    Assert-FixtureSkippedRows $legacy @($plan.Actions.ActionId) @($plan.Actions.ObjectGuid) 'Retained direct Preview'
    if ((ConvertTo-Json -InputObject $plan -Depth 30 -Compress) -cne $before) {
        throw 'The explanation changed the caller''s reviewed plan.'
    }
    $plan.Actions[0].DistinguishedName = 'CN=Unrelated,DC=fixture,DC=invalid'
    if ($rows[0].DistinguishedName -cne 'CN=Fixture1,OU=People,DC=fixture,DC=invalid') {
        throw 'The returned explanation aliases the plan.'
    }

    # Exercise the planner's explicit block with both GUIDs still on the approval list.
    $one = New-FixtureReviewedPlan -ExcludeSecond
    $single = @($executor.ExplainPreview($one, $script:server, $journal))
    if ($one.Excluded.Count -ne 1 -or $one.Excluded[0].Reason -cne 'ExplicitObjectExclusion' -or
        $one.Excluded[0].ObjectGuid -cne '20000000-0000-4000-8000-000000000002' -or
        $single.Count -ne 1 -or $single[0].ActionId -ne [guid]'30000000-0000-4000-8000-000000000001' -or
        $single[0].ObjectGuid -ne [guid]'20000000-0000-4000-8000-000000000001' -or
        $single[0].DistinguishedName -cne 'CN=Fixture1,OU=People,DC=fixture,DC=invalid' -or
        $single[0].Server -cne $script:server -or $single[0].Action -cne 'DisableAccount' -or
        $single[0].ReviewedEnabled -ne $true -or $single[0].ProposedEnabled -ne $false -or
        $single[0].CurrentStateVerified -ne $false -or $single[0].PostconditionVerified -ne $false) {
        throw 'The individual proposal changed or included an explicitly blocked account.'
    }
    $one.Actions[0].Preconditions.Enabled = $false
    if ($single[0].ReviewedEnabled -ne $true) { throw 'The individual proposal retained mutable facts.' }
    $one.Actions[0].Preconditions.Enabled = $true
    $one.Remediation.ApprovedObjectGuids = @('20000000-0000-4000-8000-000000000002')

    # Each action still matches its own recorded name. Only the cross-object collision is new.
    $overlap = New-FixtureReviewedPlan
    $overlap.Actions[1].DistinguishedName = $overlap.Actions[0].DistinguishedName.ToUpperInvariant()
    $overlap.Actions[1].Preconditions.DistinguishedName = $overlap.Actions[1].DistinguishedName
    # The reviewed scope may narrow while the approved ID list remains unchanged.
    $withdrawn = New-FixtureReviewedPlan
    $withdrawn.Remediation.ExcludedObjectGuids = @(([guid]$withdrawn.Actions[1].ObjectGuid).ToString('B'))
    $moved = New-FixtureReviewedPlan
    $moved.Actions[1].DistinguishedName = 'CN=Fixture2,OU=Child,OU=Restricted,DC=fixture,DC=invalid'
    $moved.Actions[1].Preconditions.DistinguishedName = $moved.Actions[1].DistinguishedName
    $moved.Remediation.ExcludedOUs = @('ou=restricted,dc=fixture,dc=invalid')
    $unrelated = New-FixtureReviewedPlan
    $unrelated.Remediation.ExcludedOUs = @('OU=Other,DC=fixture,DC=invalid')
    $unrelated.Remediation.ExcludedObjectGuids = @('20000000-0000-4000-8000-000000000003')
    if (@($executor.ExplainPreview($unrelated, $script:server, $journal)).Count -ne 2) {
        throw 'An unrelated exclusion changed the reviewed preview.'
    }
    $sidOverlap = New-FixtureReviewedPlan
    $sidOverlap.Actions[1].SID = $sidOverlap.Actions[0].SID.ToLowerInvariant()
    $sidOverlap.Actions[1].Preconditions.SID = $sidOverlap.Actions[1].SID
    $changedSid = New-FixtureReviewedPlan
    $changedSid.Actions[1].Preconditions.SID = 'S-1-5-21-10-20-30-2199'
    $missingSid = New-FixtureReviewedPlan
    $missingSid.Actions[1].SID = $null
    $alias = New-FixtureReviewedPlan
    $alias.Actions[1].ObjectGuid = ([guid]$alias.Actions[0].ObjectGuid).ToString('B')
    $alias.Actions[1].Preconditions.ObjectGuid = $alias.Actions[0].ObjectGuid
    $external = New-FixtureReviewedPlan
    $external.Actions[1].Action = 'ExternalReview'
    $empty = New-FixtureReviewedPlan
    $empty.Actions = @()
    if (@($executor.ExplainPreview($empty, $script:server, $journal)).Count -ne 0) {
        throw 'An empty plan must produce no explanations.'
    }
    $withoutServer = New-FixtureReviewedPlan
    $withoutServer.Context.Server = $null
    $computed = New-FixtureReviewedPlan
    Set-FixtureComputedMember $computed.Actions[1].Preconditions 'DistinguishedName'
    $script:getterReads = 0
    $cases = @(
        @{ Plan = $overlap; Server = $script:server; Message = 'Different reviewed objects share a preview target name.' }
        @{ Plan = $withdrawn; Server = $script:server; Message = 'The reviewed plan excludes a preview target.' }
        @{ Plan = $moved; Server = $script:server; Message = 'The reviewed plan excludes a preview target.' }
        @{ Plan = $sidOverlap; Server = $script:server; Message = 'The reviewed preview target SID is missing, inconsistent or shared.' }
        @{ Plan = $changedSid; Server = $script:server; Message = 'The reviewed preview target SID is missing, inconsistent or shared.' }
        @{ Plan = $missingSid; Server = $script:server; Message = 'The reviewed preview target SID is missing, inconsistent or shared.' }
        @{ Plan = $alias; Server = $script:server; Message = 'Plan contains duplicate object actions' }
        @{ Plan = $one; Server = $script:server; Message = 'Plan includes an unsupported, unapproved, or unbound action' }
        @{ Plan = $external; Server = $script:server; Message = 'Plan includes an unsupported, unapproved, or unbound action' }
        @{ Plan = $plan; Server = $script:server; Message = $consentError }
        @{ Plan = $withoutServer; Server = $script:server; Message = 'An exact server recorded in the reviewed assessment is required to explain the preview.' }
        @{ Plan = $computed; Server = $script:server; Message = $consentError }
        @{ Plan = $journal; Server = $script:server; Message = 'The preview explanation requires a reviewed in-memory plan.' }
        @{ Plan = (New-FixtureReviewedPlan); Server = 'other.fixture.invalid'; Message = 'Server differs from the DC recorded in the reviewed assessment' }
    )
    foreach ($case in $cases) {
        $observed = $null
        $emitted = [Collections.Generic.List[object]]::new()
        try {
            $executor.ExplainPreview($case.Plan, $case.Server, $journal) | ForEach-Object { $emitted.Add($_) }
        }
        catch {
            $observed = $_.Exception.GetBaseException().Message
        }
        if ($emitted.Count -ne 0 -or $observed -cne $case.Message) {
            throw "Expected '$($case.Message)' with no proposals. Observed '$observed' and $($emitted.Count) proposals."
        }
    }
    if ($script:getterReads -ne 0 -or $script:effectCalls.Count -ne 0 -or
        ([IO.Directory]::GetFileSystemEntries($root)).Count -ne 0) {
        throw 'A preview explanation opened an integration or changed protected scratch state.'
    }
    [IO.File]::WriteAllText($journal, 'fixture sentinel')
    try {
        $handle = [IO.File]::Open($journal, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            $null = $executor.ExplainPreview((New-FixtureReviewedPlan), $script:server, $journal)
        }
        finally {
            $handle.Dispose()
        }
        if ([IO.File]::ReadAllText($journal) -cne 'fixture sentinel' -or $script:effectCalls.Count -ne 0) {
            throw 'The preview explanation touched an existing journal.'
        }
    }
    finally {
        [IO.File]::Delete($journal)
    }
    Write-Output 'PASS inert preview explanations'
    Write-Output 'PASS inert preview separated disjoint targets and refused overlaps and withdrawn approvals'
    Write-Output 'PASS inert preview rechecked exclusions and conflicting SIDs without partial proposals or effects'
}

if ($ExplainOnly) {
    try {
        Assert-FixtureExplainPreview
    }
    finally {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
    return
}

try {
    Assert-FixtureExplainPreview
    $script:allowPath = $false
    $negativeCount = 0
    foreach ($case in 'SchemaVersion', 'MaximumActions', 'LaterThreshold', 'LaterConsentDn') {
        $plan = New-FixtureReviewedPlan
        $ids = @($plan.Actions.ActionId)
        $diagnostic = $passiveError
        switch ($case) {
            'SchemaVersion' {
                Set-FixtureComputedMember $plan 'SchemaVersion'
            }
            'MaximumActions' {
                Set-FixtureComputedMember $plan.Remediation 'MaximumActions'
            }
            'LaterThreshold' {
                Set-FixtureComputedMember $plan.Actions[1] 'InactivityDays'
            }
            'LaterConsentDn' {
                Set-FixtureComputedMember $plan.Actions[1].Preconditions 'DistinguishedName'
                $diagnostic = $consentError
            }
        }

        foreach ($route in 'NativeWhatIf', 'NativeApply', 'DirectPreview', 'DirectApply') {
            $script:getterReads = 0
            $script:pathChecks = 0
            $script:effectCalls.Clear()
            $rows = [Collections.Generic.List[object]]::new()
            $actual = $null
            try {
                Invoke-FixtureRoute $route $plan $ids | ForEach-Object { $rows.Add($_) }
            }
            catch {
                $actual = $_.Exception.GetBaseException().Message
            }
            if ($actual -cne $diagnostic -or $rows.Count -ne 0 -or
                $script:getterReads -ne 0 -or $script:pathChecks -ne 0 -or $script:effectCalls.Count -ne 0) {
                $failures.Add(
                    "$case/$route emitted $($rows.Count) rows, read $script:getterReads computed fields, " +
                    "checked $script:pathChecks paths and attempted $($script:effectCalls.Count) effects. Error: $actual"
                )
            }
            $negativeCount++
        }
    }

    $script:allowPath = $true
    $script:effectCalls.Clear()
    $plan = New-FixtureReviewedPlan
    $ids = @($plan.Actions.ActionId)
    $guids = @($plan.Actions.ObjectGuid)
    $hash = @{}
    $ordered = [ordered]@{}
    foreach ($property in $plan.PSObject.Properties) {
        $hash[$property.Name] = $property.Value
        $ordered[$property.Name] = $property.Value
    }
    $jsonPath = Join-Path $root 'reviewed [plan].json'
    $json = ConvertTo-Json -InputObject $plan -Compress -Depth 30
    [IO.File]::WriteAllText($jsonPath, $json)
    $jsonBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($jsonPath))
    $inputs = @{
        Planner = $plan
        Hashtable = $hash
        Ordered = $ordered
        Singleton = [object[]]@($plan)
        LiteralJson = $jsonPath
    }
    $caseSensitiveMaps = @{
        DefaultHashtable = [Collections.Hashtable]::new()
        DefaultOrdered = [Collections.Specialized.OrderedDictionary]::new()
        DefaultDictionary = [Collections.Generic.Dictionary[string, object]]::new()
    }
    foreach ($name in $caseSensitiveMaps.Keys) {
        $map = $caseSensitiveMaps[$name]
        foreach ($property in $plan.PSObject.Properties) {
            if ($property.Name -cne 'SchemaVersion') {
                $map.Add($property.Name, $property.Value)
            }
        }
        # The native reader treats this optional, differently-cased key as absent.
        $map.Add('schemaVersion', 2)
        if (([Collections.IDictionary]$map).Contains('SchemaVersion')) {
            throw "$name does not have the expected case-sensitive comparer."
        }
        $inputs.Add($name, $map)
    }
    $positiveCount = 0
    $dryRunRoutes = @('NativeWhatIf', 'DirectPreview', 'DirectApply')
    foreach ($kind in $inputs.Keys) {
        foreach ($route in $dryRunRoutes) {
            $rows = @(Invoke-FixtureRoute $route $inputs[$kind] @())
            Assert-FixtureSkippedRows $rows $ids $guids "$kind/$route"
            $positiveCount++
        }
    }

    if (-not ('System.Numerics.BigInteger' -as [type])) {
        Add-Type -AssemblyName System.Numerics -ErrorAction Stop
    }
    $numericNames = @('System.Numerics.BigInteger')
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $numericNames += @('System.Half', 'System.Int128', 'System.UInt128')
    }
    $numericCount = 0
    foreach ($name in $numericNames) {
        $type = $name -as [type]
        if ($null -eq $type) {
            throw "The required numeric fixture type is unavailable: $name"
        }
        $identity = $type::Parse('123', [Globalization.CultureInfo]::InvariantCulture)
        $numericPlan = New-FixtureReviewedPlan -Identity $identity
        if ($numericPlan.AssessmentRunId.GetType() -ne $type -or $numericPlan.AssessmentRunId -ne $identity -or
            $numericPlan.Target.GetType() -ne $type -or $numericPlan.Target -ne $identity) {
            throw "The planner did not preserve the fixture identity of type $name."
        }
        foreach ($route in $dryRunRoutes) {
            $rows = @(Invoke-FixtureRoute $route $numericPlan @())
            Assert-FixtureSkippedRows $rows $ids $guids "$name/$route"
            $numericCount++
        }
    }
    if ($script:effectCalls.Count -ne 0 -or ([IO.Directory]::GetFileSystemEntries($root)).Count -ne 1 -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($jsonPath)) -cne $jsonBytes) {
        throw 'A passive dry run touched an integration or changed the disposable file state.'
    }
    Write-Output "PASS passive plan controls $positiveCount"
    Write-Output "PASS passive plan numeric controls $numericCount"

    $engine = (Get-Process -Id $PID).Path
    $continueFailures = @(
        @{
            Name = 'capture'
            ChildArgument = ''
            Message = $passiveError
            ErrorId = 'ArgumentException'
        }
        @{
            Name = 'structure'
            ChildArgument = ' -StructuralFailure'
            Message = 'Invalid remediation action limit'
            ErrorId = 'Invalid remediation action limit'
        }
    )
    $expectedFileCount = 1
    foreach ($case in $continueFailures) {
        $stdout = Join-Path $root ($case.Name + '-continue-stdout.txt')
        $stderr = Join-Path $root ($case.Name + '-continue-stderr.txt')
        $arguments = ('-NoLogo -NoProfile -NonInteractive -File "{0}" -RepositoryRoot "{1}" ' +
            '-ContinueChild -FixtureJournalPath "{2}"{3}') -f $PSCommandPath, $RepositoryRoot, $journal, $case.ChildArgument
        $launch = @{
            FilePath = $engine
            ArgumentList = $arguments
            PassThru = $true
            RedirectStandardOutput = $stdout
            RedirectStandardError = $stderr
        }

        # Direct file redirection keeps Windows PowerShell from wrapping the child's error.
        $child = Start-Process @launch
        try {
            # Windows PowerShell needs the process handle cached before exit to retain ExitCode.
            $null = $child.Handle
            if (-not $child.WaitForExit(60000)) {
                throw ('The passive-plan Continue child timed out during ' + $case.Name + '.')
            }
            $child.WaitForExit()
            $childExit = $child.ExitCode
        }
        finally {
            if (-not $child.HasExited) {
                $child.Kill()
                $child.WaitForExit()
            }
            $child.Dispose()
        }

        $childOutput = [IO.File]::ReadAllLines($stdout)
        $childErrors = [IO.File]::ReadAllText($stderr)
        $observedErrors = $childErrors -replace '\x1b\[[0-9;]*m', ''
        $messagePattern = ($case.Message.Split(' ') | ForEach-Object { [regex]::Escape($_) }) -join '\s+'
        $idPattern = '(?m)^[ \t]*\+[ \t]+FullyQualifiedErrorId[ \t]*:[ \t]*' +
            [regex]::Escape($case.ErrorId) + '[ \t]*\r?$'
        $expectedFileCount += 2
        if ($childExit -ne 1 -or $childOutput.Count -ne 1 -or
            $childOutput[0] -cne 'PASSIVE_PLAN_CONTINUE_STARTED' -or
            $observedErrors -cnotmatch $messagePattern -or
            [regex]::Matches($observedErrors, 'FullyQualifiedErrorId\s*:').Count -ne 1 -or
            $observedErrors -cnotmatch $idPattern -or
            $observedErrors -match 'UNEXPECTED_PASSIVE_PLAN|passive-plan fixture reached journal path resolution' -or
            ([IO.Directory]::GetFileSystemEntries($root)).Count -ne $expectedFileCount) {
            $failures.Add(
                "Unhandled Continue for $($case.Name) exited $childExit. " +
                "Output: $($childOutput -join ' ') Errors: $childErrors"
            )
        }
        else {
            Write-Output ('PASS passive plan uncaught Continue at ' + $case.Name)
        }
    }

    if ($failures.Count -gt 0) {
        throw ($failures -join [Environment]::NewLine)
    }
    Write-Output "PASS passive plan rejections $negativeCount and fresh Continue"
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
