[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [switch]$ContinueChild,
    [switch]$StructuralFailure,
    [string]$FixtureJournalPath
)

$ErrorActionPreference = 'Stop'
. (Join-Path $RepositoryRoot 'bin/ADProfile.ps1')
. (Join-Path $RepositoryRoot 'bin/ADOperations.ps1')

$script:server = 'dc.fixture.invalid'
$script:getterReads = 0
$script:pathChecks = 0
$script:effectCalls = [Collections.Generic.List[string]]::new()
$script:allowPath = $false
$script:resolveFixturePath = (Get-Command Resolve-ADAnalyzerOperationFilePath -CommandType Function).ScriptBlock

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
    param([object]$Identity = [guid]'10000000-0000-4000-8000-000000000001')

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
    $assessment = @{
        SchemaVersion = 1
        RunId = $Identity
        Target = $Identity
        Context = @{ Server = $script:server }
        Objects = $accounts
        Findings = $findings
    }
    $plan = New-ADAnalyzerRemediationPlan -Assessment $assessment -Profile $profile
    if ($plan.Actions.Count -ne 2) {
        throw 'The fixture planner did not produce two reviewed actions.'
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

try {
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
