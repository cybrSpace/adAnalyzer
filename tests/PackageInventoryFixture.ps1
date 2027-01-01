[CmdletBinding()]
param(
    [Parameter(Mandatory)][scriptblock]$Inventory,
    [Parameter(Mandatory)][string]$OwnedRoot,
    [Parameter(Mandatory)][string[]]$ShippedPaths,
    [Parameter(Mandatory)][string]$Distribution,
    [Parameter(Mandatory)][string]$SourceTree
)

$ErrorActionPreference = 'Stop'

# Compare the selected Git tree with an independent manifest before testing hash batching.
$shipment = @(
    'ADEnvironment.psd1', 'README.md', 'lib/Microsoft.ActiveDirectory.Management.dll'
    foreach ($name in @(
        'ADAccountControl.ps1', 'ADAdmxResolver.ps1', 'ADAnalyzer.ps1', 'ADAssessment.ps1'
        'ADAssessmentComparison.ps1', 'ADAssessmentReport.ps1', 'ADDirectoryAnalysis.ps1'
        'ADDirectoryPolicyEvaluation.ps1', 'ADEnvironment.psm1', 'ADFile.ps1', 'ADGpo.ps1'
        'ADHostAnalysis.ps1', 'ADHostCollection.ps1', 'ADLocalGroupReader.ps1'
        'ADOperations.ps1', 'ADPolicyAnalysis.ps1', 'ADPolicyValueSemantics.ps1', 'ADPrerequisites.ps1'
        'ADProfile.ps1', 'ADSecret.ps1', 'AssessmentEngine.cs'
        'AssessmentCatalog.cs', 'AssessmentRules.cs', 'DomainAssessment.cs', 'AssessmentEvidence.cs'
        'AssessmentDocuments.cs', 'AssessmentProgress.cs', 'AssessmentCoordinator.cs'
        'AssessmentHost.ps1', 'CheckpointProfile.cs', 'ForegroundClient.cs', 'Invoke-ADAnalyzerForeground.ps1'
        'LocalFileAdmission.cs', 'RuntimeSupport.cs', 'Start-ADAnalyzer.ps1'
    )) { 'bin/' + $name }
    'profiles/default.psd1', 'profiles/example.psd1', 'profiles/Catalog-ResultantPolicy-01.psd1'
    'profiles/Catalog-ADEnvironment.json'
    foreach ($part in 1..9) { "profiles/Catalog-HardeningPlaybook-0$part.psd1" }
)

function Assert-Paths([string[]]$Expected, [string[]]$Actual) {
    $remaining = [Collections.Generic.HashSet[string]]::new($Actual, [StringComparer]::Ordinal)
    foreach ($path in $Expected) {
        if (-not $remaining.Remove($path)) { throw "Missing inventory path $path" }
    }
    if ($remaining.Count -or $Actual.Count -ne $Expected.Count) { throw 'Unexpected or duplicate inventory path.' }
}

function Assert-Refused([scriptblock]$Check, [string]$Reason) {
    try { & $Check }
    catch {
        if ($_.Exception.Message -cne $Reason) { throw }
        return
    }
    throw "Inventory failed to detect $Reason"
}

Assert-Paths $shipment $ShippedPaths

# Original bin/ blobs in Git tree order, independent of checkout EOL.
# Both active contracts now live in bin/ADLocalGroupReader.ps1.
$archive = [ordered]@{
    'tmp/retired-bin/ADHostScanState.ps1' = 'cb1adddd3021aa40c085dfd4e179897b3a45601a' # c997e438
    'tmp/retired-bin/ADPrincipalGroupReader.ps1' = '12bab79f05f675c387b4b4ec0a67876e22bd8b9f' # d1aa03ca
}
function Assert-HelperArchive([string[]]$Rows) {
    if ($Rows.Count -ne $archive.Count) { throw 'Missing or duplicate retired helper.' }
    $index = 0
    foreach ($name in $archive.Keys) {
        $fields = $Rows[$index].Split([char]9)
        if ($fields.Length -ne 2 -or $fields[1] -cne $name) { throw 'Substituted retired helper path.' }
        if ($fields[0] -cne ('100644 blob ' + $archive[$name])) { throw 'Changed retired helper source.' }
        $index++
    }
}

# Include nested and quoted script paths. Retired C# sources are independent.
$retired = @(Invoke-PackageGit @('ls-tree', '-r', '--full-tree', $SourceTree, '--', 'tmp/retired-bin/'))
$scriptSuffix = '\.ps1"?\z'
$archiveRows = @($retired -imatch $scriptSuffix)
Assert-HelperArchive $archiveRows
$archivePaths = @($archive.Keys)
$extra = $archiveRows[0].Replace($archivePaths[0], 'tmp/retired-bin/other/Copy.PS1')
Assert-Refused { Assert-HelperArchive @(($retired + $extra) -imatch $scriptSuffix) } 'Missing or duplicate retired helper.'
foreach ($i in 0, 1) {
    Assert-Refused { Assert-HelperArchive @($archiveRows[1 - $i]) } 'Missing or duplicate retired helper.'
    $bad = $archiveRows.Clone()
    $bad[$i] = $archiveRows[1 - $i]
    Assert-Refused { Assert-HelperArchive $bad } 'Substituted retired helper path.'
    $bad[$i] = $archiveRows[$i].Replace($archive[$archivePaths[$i]], ('0' * 40))
    Assert-Refused { Assert-HelperArchive $bad } 'Changed retired helper source.'
}
$sentinel = 'tmp/ordinary-reader-sentinel.ps1'
$ignored = @(Invoke-PackageGit (@('check-ignore', '--no-index', '--') + $archivePaths + $sentinel))
if ($ignored.Count -ne 1 -or $ignored[0] -cne $sentinel) { throw 'Unexpected retirement archive ignore rules.' }

# Removing a source from the loader and package together must still fail.
$copy = Join-Path $OwnedRoot 'source inventory'
Copy-Item -LiteralPath $Distribution -Destination $copy -Recurse
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$hostPath = Join-Path $copy 'bin/AssessmentHost.ps1'
$hostText = [IO.File]::ReadAllText($hostPath, $utf8)
$line = "            [IO.Path]::Combine(`$PSScriptRoot, 'DomainAssessment.cs')`n"
if (!$hostText.Contains($line)) { throw 'Missing DomainAssessment loader control.' }
[IO.File]::WriteAllText($hostPath, $hostText.Replace($line, ''), $utf8)
$source = Join-Path $copy 'bin/DomainAssessment.cs'
[IO.File]::Delete($source)
$remaining = @(foreach ($file in Get-ChildItem -LiteralPath $copy -File -Force -Recurse) {
    $file.FullName.Substring($copy.Length + 1).Replace('\', '/')
})
Assert-Refused { Assert-Paths $shipment $remaining } 'Missing inventory path bin/DomainAssessment.cs'

Copy-Item -LiteralPath (Join-Path $Distribution 'bin/AssessmentHost.ps1') -Destination $hostPath -Force
Copy-Item -LiteralPath (Join-Path $Distribution 'bin/DomainAssessment.cs') -Destination $source
$other = Join-Path $copy 'bin/Other.cs'
[IO.File]::Move($source, $other)
Assert-Refused { & $Inventory -PackageRoot $copy } 'Missing package file: bin/DomainAssessment.cs'
[IO.File]::Move($other, $source)
[IO.File]::AppendAllText($source, "// Different source revision`n", $utf8)
Assert-Refused { & $Inventory -PackageRoot $copy } 'Package bytes differ from Git: bin/DomainAssessment.cs'
[IO.Directory]::Delete($copy, $true)
Write-Host 'PASS independent direct-source inventory, coordinated omission, equal-count substitution and changed bytes'

$package = Join-Path $OwnedRoot ('hash control ' + [char]0x4E2D)
$null = [IO.Directory]::CreateDirectory($package)
$expectedPaths = @('a.txt', 'b.txt', 'repeat.txt')
$expectedBlobs = @{}
$contents = @{
    'a.txt' = 'alpha'
    'b.txt' = 'beta'
    'repeat.txt' = 'beta'
}
$encoding = [Text.UTF8Encoding]::new($false)
$sha1 = [Security.Cryptography.SHA1]::Create()
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $expectedRows = foreach ($name in $expectedPaths) {
        $payload = $encoding.GetBytes($contents[$name])
        [IO.File]::WriteAllBytes((Join-Path $package $name), $payload)
        $header = $encoding.GetBytes(('blob ' + $payload.Length) + [char]0)
        $blob = $sha1.ComputeHash([byte[]]($header + $payload))
        $expectedBlobs[$name] = [BitConverter]::ToString($blob).Replace('-', '').ToLowerInvariant()
        $name + [char]9 + [BitConverter]::ToString($sha256.ComputeHash($payload)).Replace('-', '')
    }
}
finally {
    $sha256.Dispose()
    $sha1.Dispose()
}
if ($expectedBlobs['a.txt'] -ceq $expectedBlobs['b.txt'] -or $expectedBlobs['b.txt'] -cne $expectedBlobs['repeat.txt']) {
    throw 'The package hash fixture did not construct its distinct and repeated ID controls.'
}
$expectedInventory = $expectedRows -join [char]10
$nativeGit = ${function:Invoke-PackageGit}
$script:hashCalls = [Collections.Generic.List[int]]::new()
$script:hashVectors = [Collections.Generic.List[string[]]]::new()
$script:firstHashInputs = $null
$script:response = 'Native'

function Invoke-PackageGit {
    param([string[]]$Arguments)

    if ($Arguments.Count -lt 4 -or ($Arguments[0..2] -join '|') -cne 'hash-object|--no-filters|--') {
        throw 'The inventory changed the native Git hash arguments.'
    }
    $paths = $Arguments[3..($Arguments.Count - 1)]
    $script:hashCalls.Add($paths.Count)
    $script:hashVectors.Add([string[]]$paths)
    if ($script:hashCalls.Count -eq 1) {
        $script:firstHashInputs = $paths
    }
    if ($script:response -ceq 'Native') {
        & $nativeGit $Arguments
        return
    }
    if ($script:response -ceq 'GitFailure') {
        $missing = Join-Path $package 'missing-git-input.txt'
        $stderr = Join-Path $OwnedRoot 'fixture-git-hash-stderr.txt'
        $ErrorActionPreference = 'Continue'
        $PSNativeCommandUseErrorActionPreference = $false
        & $nativeGit @('hash-object', '--no-filters', '--', $missing) 2> $stderr
        throw 'The Git failure control did not reach its expected failure.'
    }
    $ids = @($paths | ForEach-Object { $expectedBlobs[[IO.Path]::GetFileName($_)] })
    switch -Exact ($script:response) {
        'MissingLine' {
            if ($ids.Count -gt 1) {
                $ids[0..($ids.Count - 2)]
            }
        }
        'ExtraLine' {
            $ids
            $ids[-1]
        }
        'Malformed' {
            'not-a-blob-id'
            if ($ids.Count -gt 1) {
                $ids[1..($ids.Count - 1)]
            }
        }
        'Reordered' {
            $ids[1]
            $ids[0]
            $ids[2]
        }
        'Wrapper' { $ids }
        'Oversized' { $ids }
        'OversizedLaterMissing' {
            if ($script:hashCalls.Count -ne 2) {
                $ids
            }
            elseif ($ids.Count -gt 1) {
                $ids[0..($ids.Count - 2)]
            }
        }
        default { throw 'Unexpected package hash fixture response mode.' }
    }
}

function Assert-HashFailure {
    param([string]$Message, [int]$BatchArgumentLimit = 16000, [int]$ExpectedCalls = 1, [switch]$BeforeGit)

    $script:hashCalls.Clear()
    $failure = $null
    try {
        $null = & $Inventory -PackageRoot $package -BatchArgumentLimit $BatchArgumentLimit
    }
    catch {
        $failure = $_
    }
    if ($BeforeGit) {
        $ExpectedCalls = 0
    }
    if ($null -eq $failure -or $failure.Exception.Message -notlike $Message -or $script:hashCalls.Count -ne $expectedCalls) {
        throw ('Expected one qualifying package hash failure for ' + $Message)
    }
}

$nativeInventory = & $Inventory -PackageRoot $package
$expectedNativeCalls = '3'
$firstNativePaths = $expectedPaths
if ([IO.Path]::GetExtension($git) -in '.cmd', '.bat') {
    $expectedNativeCalls = '1|1|1'
    $firstNativePaths = @($expectedPaths[0])
}
$expectedFirstPaths = @($firstNativePaths | ForEach-Object { Join-Path $package $_ })
if ($nativeInventory -cne $expectedInventory -or ($script:hashCalls -join '|') -cne $expectedNativeCalls -or
    ($script:firstHashInputs -join '|') -cne ($expectedFirstPaths -join '|')) {
    throw 'Git did not bind ordinary Unicode extractor paths and return ordered raw hashes.'
}
$script:hashCalls.Clear()
$fallback = & $Inventory -PackageRoot $package -BatchArgumentLimit 1
if ($fallback -cne $nativeInventory -or ($script:hashCalls -join '|') -cne '1|1|1') {
    throw 'Per-file Git did not preserve ordered IDs and SHA-256 when over the test argument budget.'
}

[IO.File]::WriteAllText((Join-Path $package 'a.txt'), 'changed', $encoding)
Assert-HashFailure '*Package bytes differ from Git: a.txt'
[IO.File]::Delete((Join-Path $package 'a.txt'))
Assert-HashFailure '*package file count differs*' -BeforeGit
[IO.File]::WriteAllText((Join-Path $package 'unexpected.txt'), 'alpha', $encoding)
Assert-HashFailure '*Missing package file: a.txt' -BeforeGit
[IO.File]::WriteAllText((Join-Path $package 'a.txt'), 'alpha', $encoding)
Assert-HashFailure '*package file count differs*' -BeforeGit
[IO.File]::Delete((Join-Path $package 'unexpected.txt'))

$script:response = 'GitFailure'
Assert-HashFailure '*Git command failed (hash-object), exit code*'

# Inject exact protocol replies without depending on the actual Git launcher extension.
$git = 'fixture.exe'
$script:response = 'MissingLine'
Assert-HashFailure '*unexpected number of package blob IDs*'
Assert-HashFailure '*unexpected number of package blob IDs*' -BatchArgumentLimit 1
$script:response = 'ExtraLine'
Assert-HashFailure '*unexpected number of package blob IDs*'
Assert-HashFailure '*unexpected number of package blob IDs*' -BatchArgumentLimit 1
$script:response = 'Malformed'
Assert-HashFailure '*invalid package blob ID*'
Assert-HashFailure '*invalid package blob ID*' -BatchArgumentLimit 1
$script:response = 'Reordered'
Assert-HashFailure '*Package bytes differ from Git: a.txt'

& {
    $git = 'fixture.cmd'
    $script:response = 'Wrapper'
    $script:hashCalls.Clear()
    $wrapper = & $Inventory -PackageRoot $package
    if ($wrapper -cne $expectedInventory -or ($script:hashCalls -join '|') -cne '1|1|1') {
        throw 'A shell wrapper bypassed the per-file argument limit.'
    }
}

& {
    # Force multiple bounded native vectors without writing or hashing another package.
    $expectedPaths = @(0..127 | ForEach-Object { 'synthetic-package-argument-' + $_.ToString('D3') + '.txt' })
    $expectedBlobs = @{}
    $synthesizedFiles = foreach ($name in $expectedPaths) {
        $expectedBlobs[$name] = '0123456789012345678901234567890123456789'
        [pscustomobject]@{ FullName = Join-Path $package $name }
    }
    $pathCharacters = ($synthesizedFiles | ForEach-Object { 2 * $_.FullName.Length + 3 } | Measure-Object -Sum).Sum
    if ($pathCharacters -lt 16000) {
        throw 'The oversized package fixture did not reach the native argument budget.'
    }
    function Get-ChildItem {
        param([string]$LiteralPath, [switch]$File, [switch]$Recurse, [switch]$Force)
        $synthesizedFiles
    }
    function Get-FileHash {
        param([string]$LiteralPath, [string]$Algorithm)
        [pscustomobject]@{ Hash = 'A' * 64 }
    }
    $script:response = 'Oversized'
    $script:hashCalls.Clear()
    $script:hashVectors.Clear()
    $over = & $Inventory -PackageRoot $package
    $sourcePaths = @($synthesizedFiles | ForEach-Object FullName)
    $checkedPaths = @(foreach ($vector in $script:hashVectors) {
        $characters = 1
        foreach ($argument in @($git, '-c', 'core.autocrlf=false', '-C', $RepositoryRoot,
                'hash-object', '--no-filters', '--') + $vector) {
            $characters += 2 * $argument.Length + 3
        }
        if ($characters -ge 16000) {
            throw 'An inventory batch exceeded the native argument budget.'
        }
        $vector
    })
    $expectedRows = foreach ($name in $expectedPaths) {
        $name + [char]9 + ('A' * 64)
    }
    if ($script:hashCalls.Count -le 1 -or $script:hashCalls.Count -ge $expectedPaths.Count -or
        ($checkedPaths -join [char]10) -cne ($sourcePaths -join [char]10) -or
        $over -cne ($expectedRows -join [char]10)) {
        throw 'An oversized package did not preserve every ordered hash across bounded calls.'
    }
    $script:response = 'OversizedLaterMissing'
    Assert-HashFailure '*unexpected number of package blob IDs*' -ExpectedCalls 2
}

Write-Host 'PASS package Git batch, fallback and failure controls'
