[CmdletBinding()]
param([Parameter(Mandatory)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
if (-not $windows -and ($PSVersionTable.PSEdition -ne 'Core' -or -not $IsMacOS)) {
    throw 'The directory-alias fixture requires Windows or macOS PowerShell.'
}
$linkKind = if ($windows) { 'Junction' } else { 'SymbolicLink' }

. (Join-Path $RepositoryRoot 'bin/ADProfile.ps1')
. (Join-Path $RepositoryRoot 'bin/ADOperations.ps1')
. (Join-Path $RepositoryRoot 'bin/Start-ADAnalyzer.ps1')

$script:Forbidden = [Collections.Generic.List[string]]::new()
$script:WriterCalls = [Collections.Generic.List[string]]::new()
$script:CollectorCalls = 0
$script:WriteMode = 'Blocked'
$script:AllowedPaths = [string[]]@()
$script:OriginalWriter = (Get-Command Write-ADAnalyzerOperationFile -CommandType Function).ScriptBlock
foreach ($name in @(
        'Import-Module', 'Get-ADObject', 'Get-ADGroup', 'Get-ADRootDSE', 'Get-ADDomain',
        'Get-GPO', 'Invoke-Command', 'New-PSDrive', 'New-CimSession', 'Get-CimInstance',
        'Invoke-CimMethod', 'Disable-ADAccount', 'Enable-ADAccount'
    )) {
    Set-Item -LiteralPath ('Function:script:' + $name) -Value {
        $script:Forbidden.Add($MyInvocation.MyCommand.Name)
        throw 'The saved report fixture reached an unexpected integration.'
    }
}

function script:Write-ADAnalyzerOperationFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content,
        [switch]$RequireExisting,
        [switch]$CreateOnly
    )

    $script:WriterCalls.Add($Path)
    if ($script:WriteMode -eq 'Blocked') {
        throw 'The saved report fixture stopped an unexpected write before publication.'
    }
    if ($Path -cnotin $script:AllowedPaths -or $RequireExisting -or
        [bool]$CreateOnly -ne ($script:WriteMode -eq 'CreateOnly')) {
        throw 'The saved report fixture denied a path or mode outside the current control.'
    }
    & $script:OriginalWriter @PSBoundParameters
}

function Get-ADAnalyzerAssessment {
    [CmdletBinding()]
    param(
        [pscredential]$Credential,
        $Profile,
        [switch]$IncludeAcl,
        [switch]$IncludeHostChecks,
        [switch]$SkipGpo
    )

    if ($IncludeAcl -or $IncludeHostChecks -or -not $SkipGpo -or
        ($Credential -and $Credential -ne [pscredential]::Empty)) {
        throw 'The synthetic assessment received unexpected collection options.'
    }
    $script:CollectorCalls++
    [pscustomobject][ordered]@{
        SchemaVersion = 1
        Target = 'report-alias.fixture.invalid'
        RunId = 'synthetic-difference'
        Checks = @()
        Findings = @()
    }
}

function Assert-Fixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Get-FixtureBytes([string]$Path) {
    if ([IO.File]::Exists($Path)) {
        return [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path))
    }
    return $null
}

function Invoke-FixtureReport(
    [string]$Route,
    [string]$Source,
    [string]$Path,
    [string]$Format,
    [bool]$Preview,
    [bool]$CreateOnly = $false
) {
    switch ($Route) {
        'Native' {
            $arguments = @{
                Assessment = $Source
                Path = $Path
                Format = $Format
                WhatIf = $Preview
                Confirm = $false
                CreateOnly = $CreateOnly
                ErrorAction = 'Stop'
            }
            Export-ADAnalyzerAssessment @arguments 6>$null
        }
        'Class' {
            $report = [ADAnalyzerAssessmentReport]::new()
            if ($CreateOnly) {
                return $report.WriteNew($Source, $Path, $Preview)
            }
            return $report.Write($Source, $Path, $Format, $Preview)
        }
        'CLI' {
            Start-ADAnalyzer -Operation report -ReferencePath $Source -OutputPath $Path -SkipGpo -WhatIf:$Preview -ErrorAction Stop 6>$null
        }
    }
}

function Get-FixtureReportOutcome(
    [string]$Route,
    [string]$Source,
    [string]$Path,
    [string]$Format,
    [bool]$Preview,
    [bool]$CreateOnly = $false
) {
    $script:WriterCalls.Clear()
    $rows = [Collections.Generic.List[object]]::new()
    $failure = $null
    try {
        Invoke-FixtureReport $Route $Source $Path $Format $Preview $CreateOnly | ForEach-Object {
            $rows.Add($_)
        }
    }
    catch {
        $failure = $_.Exception.GetBaseException().Message
    }
    return @{
        Rows = $rows.ToArray()
        Error = $failure
        Writes = $script:WriterCalls.ToArray()
    }
}

function Test-FixturePreservation {
    param([hashtable]$Before)

    foreach ($file in $Before.Keys) {
        if ((Get-FixtureBytes $file) -cne $Before[$file]) {
            return $false
        }
    }
    return $true
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('ad-report-dir-alias-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($root)
$sourceBytes = [Text.Encoding]::UTF8.GetBytes(
    '{"SchemaVersion":1,"Target":"report-alias.fixture.invalid","RunId":"selected-source","Checks":[],"Findings":[]}'
)
$olderBytes = [byte[]]@(13, 0, 71, 255)
$failed = [Collections.Generic.List[string]]::new()
$links = [Collections.Generic.List[string]]::new()
$protectionCount = 0
$controlCount = 0
$mixedProtectionCount = 0
$mixedDistinctCount = 0
$expectedCollection = 0

try {
    foreach ($route in 'Native', 'Class', 'CLI') {
        $formats = if ($route -eq 'CLI') { @('All') } else { @('Json', 'All') }
        foreach ($format in $formats) {
            $label = $route + '-' + $format
            $directory = Join-Path $root $label
            $physical = Join-Path $directory 'real'
            $alias = Join-Path $directory 'alias'
            $null = [IO.Directory]::CreateDirectory($physical)
            $null = New-Item -ItemType $linkKind -Path $alias -Target $physical
            $links.Add($alias)
            Assert-Fixture (
                ((Get-Item -LiteralPath $alias).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
            ) ($label + ' did not create the expected directory alias.')

            $stem = 'saved [literal]'
            $suffix = if ($format -eq 'All') { '.html' } else { '.json' }
            $source = Join-Path $physical ($stem + $suffix)
            $prefix = Join-Path $alias $stem
            $destination = $prefix + $suffix
            $path = if ($format -eq 'All') { $prefix } else { $destination }
            $expectedError = if ($route -eq 'CLI') {
                'A report destination matches the saved comparison reference.'
            }
            else {
                'A report destination matches the saved assessment source.'
            }

            [IO.File]::WriteAllBytes($source, $sourceBytes)
            $before = @{}
            $before[$source] = Get-FixtureBytes $source
            $before[$destination] = Get-FixtureBytes $destination
            Assert-Fixture (
                $null -ne $before[$destination] -and $before[$source] -ceq $before[$destination]
            ) ($label + ' alias did not address the real fixture entry.')
            if ($format -eq 'All') {
                $sibling = Join-Path $physical ($stem + '.json')
                [IO.File]::WriteAllBytes($sibling, $olderBytes)
                $before[$sibling] = Get-FixtureBytes $sibling
                $before[(Join-Path $physical ($stem + '.csv'))] = $null
            }

            $script:WriteMode = 'Blocked'
            $preview = Get-FixtureReportOutcome $route $source $path $format $true
            if ($route -eq 'CLI') {
                Assert-Fixture (
                    $preview.Rows.Count -eq 1 -and $preview.Rows[0].Comparison.ReferenceRunId -ceq 'selected-source'
                ) ($label + ' preview did not consume the saved comparison reference.')
                $expectedCollection++
            }
            else {
                Assert-Fixture ($preview.Rows.Count -eq 0) ($label + ' preview returned published paths.')
            }
            Assert-Fixture (
                $null -eq $preview.Error -and $preview.Writes.Count -eq 0 -and (Test-FixturePreservation $before)
            ) ($label + ' preview changed a fixture file.')
            $controlCount++

            if ($format -eq 'Json') {
                $script:WriteMode = 'CreateOnly'
                $script:AllowedPaths = @($destination)
                $collision = Get-FixtureReportOutcome $route $source $path $format $false $true
                Assert-Fixture (
                    $collision.Error -ceq 'The report destination already exists.' -and
                    $collision.Rows.Count -eq 0 -and $collision.Writes.Count -eq 1 -and
                    (Test-FixturePreservation $before)
                ) ($label + ' changed the existing create-only collision contract.')
                $controlCount++
            }

            $script:WriteMode = 'Blocked'
            $outcome = Get-FixtureReportOutcome $route $source $path $format $false
            if ($route -eq 'CLI') {
                $expectedCollection++
            }
            Assert-Fixture (Test-FixturePreservation $before) ($label + ' changed fixture bytes.')
            if ($outcome.Error -cne $expectedError -or $outcome.Writes.Count -ne 0 -or $outcome.Rows.Count -ne 0) {
                $failed.Add(('{0}: {1} writer call(s), {2} row(s). Diagnostic: {3}' -f
                    $label, $outcome.Writes.Count, $outcome.Rows.Count, $outcome.Error))
            }
            $protectionCount++

            # Combine two path differences. The aliased parent is unrelated in spelling,
            # and the selected leaf differs in case from the publisher's generated leaf.
            $source = Join-Path $physical ('MIXED' + $suffix)
            $prefix = Join-Path $alias 'mixed'
            $destination = $prefix + $suffix
            $path = if ($format -eq 'All') { $prefix } else { $destination }
            [IO.File]::WriteAllBytes($source, $sourceBytes)
            $before = @{}
            $before[$source] = Get-FixtureBytes $source
            $before[$destination] = Get-FixtureBytes $destination
            if ($format -eq 'All') {
                $sibling = $prefix + '.json'
                [IO.File]::WriteAllBytes($sibling, $olderBytes)
                $before[$sibling] = Get-FixtureBytes $sibling
                $before[$prefix + '.csv'] = $null
            }
            if ($windows -or $null -ne $before[$destination]) {
                if ($null -ne $before[$destination]) {
                    Assert-Fixture ($before[$source] -ceq $before[$destination]) (
                        $label + ' mixed-case alias did not select the source bytes.')
                }
                $script:WriteMode = 'Blocked'
                $mixed = Get-FixtureReportOutcome $route $source $path $format $false
                Assert-Fixture (
                    $mixed.Error -ceq $expectedError -and $mixed.Writes.Count -eq 0 -and
                    $mixed.Rows.Count -eq 0 -and (Test-FixturePreservation $before)
                ) ($label + ' mixed-case directory alias reached publication. ' + $mixed.Error)
                $mixedProtectionCount++
            }
            else {
                # On a case-sensitive Mac, the different leaf is a separate directory entry.
                # Exercise both independent files and a separate hard link to the saved file.
                if ($format -eq 'Json') {
                    $null = New-Item -ItemType HardLink -Path $destination -Target $source
                }
                else {
                    [IO.File]::WriteAllBytes($destination, $olderBytes)
                }
                $original = Get-FixtureBytes $destination
                $script:WriteMode = 'Overwrite'
                $script:AllowedPaths = if ($format -eq 'All') {
                    @(
                        $prefix + '.json'
                        $prefix + '.html'
                        $prefix + '.csv'
                    )
                }
                else {
                    @($destination)
                }
                $mixed = Get-FixtureReportOutcome $route $source $path $format $false
                Assert-Fixture (
                    $null -eq $mixed.Error -and $mixed.Rows.Count -eq 1 -and
                    $mixed.Writes.Count -eq $script:AllowedPaths.Count -and
                    (Get-FixtureBytes $source) -ceq $before[$source] -and
                    (Get-FixtureBytes $destination) -cne $original
                ) ($label + ' blocked a distinct mixed-case directory entry. ' + $mixed.Error)
                $mixedDistinctCount++
            }
            if ($route -eq 'CLI') {
                $expectedCollection++
            }
        }
    }

    foreach ($variant in 'Distinct', 'HardLink') {
        $routes = if ($variant -eq 'Distinct') { @('Native', 'Class', 'CLI') } else { @('Native', 'Class') }
        foreach ($route in $routes) {
            $label = $variant + '-' + $route
            $left = Join-Path $root ($label + '-source')
            $right = if ($variant -eq 'Distinct') { Join-Path $root ($label + '-destination') } else { $left }
            $null = [IO.Directory]::CreateDirectory($left)
            $null = [IO.Directory]::CreateDirectory($right)
            $format = if ($route -eq 'CLI') { 'All' } else { 'Json' }
            $suffix = if ($format -eq 'All') { '.html' } else { '.json' }
            $source = Join-Path $left ('saved' + $suffix)
            $stem = if ($variant -eq 'Distinct') { 'saved' } else { 'hard-link' }
            $prefix = Join-Path $right $stem
            $destination = $prefix + $suffix
            $path = if ($format -eq 'All') { $prefix } else { $destination }
            [IO.File]::WriteAllBytes($source, $sourceBytes)
            if ($variant -eq 'HardLink') {
                $null = New-Item -ItemType HardLink -Path $destination -Target $source
                Assert-Fixture (
                    (Get-FixtureBytes $destination) -ceq (Get-FixtureBytes $source)
                ) ($label + ' did not create the expected hard link.')
            }
            else {
                [IO.File]::WriteAllBytes($destination, $olderBytes)
            }
            $before = Get-FixtureBytes $source
            $destinationBefore = Get-FixtureBytes $destination
            $script:WriteMode = 'Overwrite'
            $script:AllowedPaths = if ($format -eq 'All') {
                @(
                    $prefix + '.json'
                    $prefix + '.html'
                    $prefix + '.csv'
                )
            }
            else {
                @($destination)
            }
            $published = Get-FixtureReportOutcome $route $source $path $format $false
            Assert-Fixture (
                $null -eq $published.Error -and $published.Rows.Count -eq 1 -and
                $published.Writes.Count -eq $script:AllowedPaths.Count -and
                (Get-FixtureBytes $source) -ceq $before -and
                (Get-FixtureBytes $destination) -cne $destinationBefore
            ) ($label + ' failed to publish to its separate directory entry. ' + $published.Error)
            if ($route -eq 'CLI') {
                $expectedCollection++
                $saved = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($prefix + '.json'))
                Assert-Fixture (
                    $published.Rows[0].Comparison.ReferenceRunId -ceq 'selected-source' -and
                    $saved.Comparison.ReferenceRunId -ceq 'selected-source'
                ) ($label + ' lost the saved comparison reference.')
            }
            else {
                $saved = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($destination))
                Assert-Fixture (
                    $published.Rows[0] -ceq $destination -and $saved.RunId -ceq 'selected-source'
                ) ($label + ' did not publish the selected saved assessment.')
            }
            $controlCount++
        }
    }

    Assert-Fixture (
        $script:CollectorCalls -eq $expectedCollection -and $script:Forbidden.Count -eq 0 -and
        @(Get-ChildItem -LiteralPath $root -Recurse -Filter '.ad-analyzer-*.tmp' -Force).Count -eq 0
    ) 'The fixture reached an unexpected collection route or left staging files.'
    Assert-Fixture ($protectionCount -eq 5 -and $controlCount -eq 12) 'The fixture did not execute every protection and control case.'
    Assert-Fixture (
        $mixedProtectionCount -eq 5 -or ($mixedDistinctCount -eq 5 -and -not $windows)
    ) 'The fixture did not establish one consistent mixed-case policy across all five routes.'
    Write-Output ('PASS saved report directory alias controls ' + $controlCount)
    if ($failed.Count -gt 0) {
        throw ('Saved directory alias refusals missing: ' + ($failed -join '; '))
    }
    Write-Output ('PASS saved report mixed-case parent aliases protected {0} distinct {1}' -f
        $mixedProtectionCount, $mixedDistinctCount)
    Write-Output ('PASS saved report directory alias protection ' + $protectionCount)
}
finally {
    foreach ($link in $links) {
        [IO.Directory]::Delete($link, $false)
    }
    [IO.Directory]::Delete($root, $true)
}
