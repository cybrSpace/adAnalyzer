[CmdletBinding()]
param(
    [string]$RepositoryRoot,
    [ValidatePattern('^[0-9a-f]{40}$')][string]$SourceTree,
    [switch]$FastSmoke,
    [ValidateSet('Catalog', 'Domain', 'Worker', 'Recovery', 'Account', 'Assessment', 'Coordinator', 'Combined')][string]$AffectedPackage
)

$ErrorActionPreference = 'Stop'
if ($AffectedPackage -in 'Coordinator', 'Combined' -and
    ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $env:GITHUB_ACTIONS -cne 'true')) {
    throw 'The affected coordinator checks require the hosted Windows identity fixture.'
}
if ($FastSmoke -and $AffectedPackage) { throw 'Select either FastSmoke or AffectedPackage.' }
# Affected test-only packages keep real loader checks. Unscoped runs include every stage.
$full = -not $FastSmoke -and -not $AffectedPackage
$assessment = $full -or $AffectedPackage -in 'Assessment', 'Combined'
$shortAssessment = -not ($assessment -or $AffectedPackage -eq 'Account')
$includeDomain = $assessment -or $AffectedPackage -eq 'Domain'
$includeCatalog = $includeDomain -or $AffectedPackage -eq 'Catalog'
$includeRecovery = $assessment -or $AffectedPackage -eq 'Recovery'
$coordinatorOnly = $AffectedPackage -eq 'Coordinator'
$developmentChecks = $AffectedPackage -in 'Coordinator', 'Combined'
$includeCoordinator = $full -or $developmentChecks
if (-not $RepositoryRoot) {
    $RepositoryRoot = Split-Path -Parent $PSScriptRoot
}
$RepositoryRoot = (Resolve-Path -LiteralPath $RepositoryRoot).ProviderPath
$git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$engine = (Get-Process -Id $PID).Path
$fixture = Join-Path $PSScriptRoot 'PackageSmokeFixture.ps1'
$assessmentFixture = Join-Path $PSScriptRoot 'AccountAssessmentFixture.ps1'
$packageRoots = @('ADEnvironment.psd1', 'README.md', 'bin', 'lib', 'profiles')

function Invoke-PackageGit {
    param([string[]]$Arguments)

    # Package bytes must be independent of the host checkout line-ending setting.
    $result = & $git -c core.autocrlf=false -C $RepositoryRoot @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw ('Package Git command failed (' + $Arguments[0] + '), exit code ' + $LASTEXITCODE)
    }
    $result
}

if (-not $SourceTree) {
    $SourceTree = Invoke-PackageGit @('rev-parse', 'HEAD^{tree}')
}
$expectedBlobs = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($line in (Invoke-PackageGit (@('ls-tree', '-r', '--full-tree', $SourceTree, '--') + $packageRoots))) {
    if ($line -cnotmatch '^100(?:644|755) blob ([0-9a-f]{40})\t([^"\\\t]+)$') {
        throw 'The package must contain ordinary, unambiguous tracked file paths.'
    }
    $expectedBlobs.Add($Matches[2], $Matches[1])
}
[string[]]$expectedPaths = @($expectedBlobs.Keys)
[Array]::Sort($expectedPaths, [StringComparer]::Ordinal)
$shippedBinFiles = @($expectedPaths.Where({ $_.StartsWith('bin/', [StringComparison]::Ordinal) }))
if ($shippedBinFiles.Count -ne 35 -or $expectedPaths.Count -ne 51) {
    throw 'The direct-source package must contain 35 files in bin/ and 51 shipped files in total.'
}

function Get-VerifiedPackageInventory {
    param(
        [string]$PackageRoot,
        [ValidateRange(1, 16000)][int]$BatchArgumentLimit = 16000,
        [string]$Phase
    )

    $hashCalls = 0
    if ($Phase) {
        $timer = [Diagnostics.Stopwatch]::StartNew()
    }
    $files = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($file in (Get-ChildItem -LiteralPath $PackageRoot -File -Recurse -Force)) {
        $relativePath = $file.FullName.Substring($PackageRoot.Length + 1).Replace('\', '/')
        $files.Add($relativePath, $file.FullName)
    }
    if ($files.Count -ne $expectedPaths.Count) {
        throw 'The package file count differs from the selected Git tree.'
    }

    [string[]]$orderedFiles = @(
        foreach ($path in $expectedPaths) {
            if (-not $files.ContainsKey($path)) {
                throw ('Missing package file: ' + $path)
            }
            $files[$path]
        }
    )
    $hashArguments = @('hash-object', '--no-filters', '--')
    # Bound UTF-16 command-line length, including executable, quoting and terminator.
    $prefixCharacters = 1
    $nativeArguments = @($git, '-c', 'core.autocrlf=false', '-C', $RepositoryRoot) + $hashArguments
    foreach ($argument in $nativeArguments) {
        $prefixCharacters += 2 * $argument.Length + 3
    }
    $wrapper = [IO.Path]::GetExtension($git) -in '.cmd', '.bat'
    $batch = [Collections.Generic.List[string]]::new()
    $batches = [Collections.Generic.List[string[]]]::new()
    $batchCharacters = $prefixCharacters
    $argumentCharacters = $prefixCharacters
    foreach ($file in $orderedFiles) {
        $pathCharacters = 2 * $file.Length + 3
        $argumentCharacters += $pathCharacters
        if ($batch.Count -and ($wrapper -or $batchCharacters + $pathCharacters -ge $BatchArgumentLimit)) {
            $batches.Add($batch.ToArray())
            $batch.Clear()
            $batchCharacters = $prefixCharacters
        }
        $batch.Add($file)
        $batchCharacters += $pathCharacters
    }
    if ($batch.Count) {
        $batches.Add($batch.ToArray())
    }
    $checked = 0
    $usedBatch = $false
    foreach ($batchPaths in $batches) {
        $hashCalls++
        $usedBatch = $usedBatch -or ($batchPaths.Count -gt 1)
        $blobIds = @(Invoke-PackageGit ($hashArguments + $batchPaths))
        if ($blobIds.Count -ne $batchPaths.Count) {
            throw 'Git returned an unexpected number of package blob IDs.'
        }
        foreach ($blob in $blobIds) {
            $path = $expectedPaths[$checked]
            if ($blob -isnot [string] -or $blob -cnotmatch '\A[0-9a-f]{40}\z') {
                throw 'Git returned an invalid package blob ID.'
            }
            if ($blob -cne $expectedBlobs[$path]) {
                throw ('Package bytes differ from Git: ' + $path)
            }
            $checked++
        }
    }

    $records = foreach ($path in $expectedPaths) {
        $digest = (Get-FileHash -LiteralPath $files[$path] -Algorithm SHA256).Hash
        $path + [char]9 + $digest
    }
    $inventoryText = $records -join [char]10
    if ($Phase) {
        $timer.Stop()
        $work = [ordered]@{
            Phase = $Phase
            Batch = $usedBatch
            Files = $orderedFiles.Count
            HashObjectCalls = $hashCalls
            BatchUtf16Bound = $argumentCharacters
            ElapsedMs = $timer.ElapsedMilliseconds
        }
        Write-Host ('PACKAGE_INVENTORY_WORK=' + (ConvertTo-Json -InputObject $work -Compress))
    }
    $inventoryText
}

function Assert-UnchangedDistribution([string]$PackageRoot, [string]$Loader, [string]$Initial) {
    $rechecked = Get-VerifiedPackageInventory -PackageRoot $PackageRoot -Phase ($Loader + '-Recheck')
    if ($rechecked -cne $Initial) {
        throw ('The unpacked ' + $Loader + ' test changed package bytes.')
    }
}

function Test-ManagedInstallerPackage {
    param(
        [string]$OwnedRoot,
        [string]$PackageRoot,
        [string]$PackageArchive,
        [string]$VerifiedInventory,
        [string]$ProviderSha256,
        $OrdinaryLoader
    )

    $installerSource = Join-Path $OwnedRoot 'installer source'
    $installerArchive = Join-Path $OwnedRoot 'installer source.zip'
    $null = Invoke-PackageGit @(
        'archive', '--format=zip', ('--output=' + $installerArchive), $SourceTree, '--', 'installer',
        'bin/CheckpointProfile.cs'
    )
    Expand-Archive -LiteralPath $installerArchive -DestinationPath $installerSource
    $builder = Join-Path $installerSource 'installer/New-InstallerBootstrap.ps1'
    $library = Join-Path $OwnedRoot 'InstallerFixture.dll'
    $built = & $builder -OutputLibrary $library
    if ($built.Edition -cne $PSVersionTable.PSEdition -or
        $built.Engine -cne $PSVersionTable.PSVersion.ToString() -or
        $built.Architecture -cne '64-bit' -or $built.Sha256 -cnotmatch '^[A-F0-9]{64}\z') {
        throw 'The installer bootstrap did not build in the selected runtime.'
    }

    $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PackageRoot 'ADEnvironment.psd1')
    $release = ([version]$manifest.ModuleVersion).ToString()
    $readmeHash = $null
    $records = @(
        'ADANALYZER-PACKAGE/1'
        'release=' + $release
        foreach ($row in $VerifiedInventory.Split([char]10)) {
            $path, $digest = $row.Split([char]9)
            $file = [IO.FileInfo]::new((Join-Path $PackageRoot $path))
            $digest + [char]9 + $file.Length.ToString([Globalization.CultureInfo]::InvariantCulture) + [char]9 + $path
            if ($path -ceq 'README.md') {
                $readmeHash = $digest
            }
        }
    )
    if (-not $readmeHash) {
        throw 'The Git-verified package is missing the installer fixture README.'
    }
    $signedInput = Join-Path $OwnedRoot 'installer fixture.inventory'
    [IO.File]::WriteAllText($signedInput, ($records -join [char]10) + [char]10, [Text.UTF8Encoding]::new($false))
    $fixture = Join-Path $PSScriptRoot 'installer/Invoke-RemappedInstallerFixture.ps1'
    $childArguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $fixture,
        '-OwnedRoot', $OwnedRoot, '-FixtureArchive', $PackageArchive,
        '-IndependentInventory', $signedInput, '-BootstrapLibrary', $library, '-BootstrapSha256', $built.Sha256
    )
    foreach ($scope in 'CurrentUser', 'AllUsers') {
        $results = @(& $engine @childArguments -Scope $scope -Mode Metadata)
        $code = $LASTEXITCODE
        $results | Write-Host
        $discarded = "PASS remapped $scope discarded only the owned unsubmitted stage and kept the primary staging failure"
        $wrongPin = "PASS remapped $scope wrong configured provider digest refused before any provider load"
        $altered = "PASS remapped $scope refused altered provider bytes before package load"
        $selected = "PASS remapped $scope selected signed staged provider Cmdlet metadata with no provider calls"
        $wrongWitness = "PASS remapped $scope refused wrong or copied published witnesses before provider load"
        $witnessedProvider = "PASS remapped $scope attested provider metadata under the exact held published witness"
        $selection = "PASS remapped $scope explicitly selected each generation and reopened the first with independent custody"
        $resolved = "PASS remapped $scope pinned caller and fresh resolver refused wrong implementations and released custody"
        $receipts = @($results | Where-Object { $_ -clike 'BUNDLED_AD_INSTALLER_RECEIPT=*' })
        if ($code -ne 0 -or $receipts.Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $discarded }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $wrongPin }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $altered }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $selected }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $wrongWitness }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $selection }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $resolved }).Count -ne 1 -or
            @($results | Where-Object { $_ -ceq $witnessedProvider }).Count -ne 1) {
            throw "The remapped $scope installer metadata fixture did not execute all required checks."
        }
        $receipt = ConvertFrom-Json -InputObject $receipts[0].Substring('BUNDLED_AD_INSTALLER_RECEIPT='.Length)
        if ($receipt.Scope -cne $scope -or $receipt.Route -cne 'RemappedWindowsFixture' -or
            $receipt.Sha256 -cne $ProviderSha256 -or $receipt.FullName -cne $OrdinaryLoader.FullName -or
            $receipt.Mvid -cne $OrdinaryLoader.Mvid -or $receipt.Edition -cne $built.Edition -or
            $receipt.PowerShellVersion -cne $built.Engine) {
            throw "The remapped $scope installer loaded a different assembly or runtime."
        }
        $preloaded = @(& $engine @childArguments -Scope $scope -Mode Preloaded)
        $code = $LASTEXITCODE
        $preloaded | Write-Host
        $marker = "PASS remapped $scope refused an inert preloaded provider before package load"
        if ($code -ne 0 -or @($preloaded | Where-Object { $_ -ceq $marker }).Count -ne 1 -or
            @($preloaded | Where-Object { $_ -clike 'BUNDLED_AD_INSTALLER_RECEIPT=*' }).Count -ne 0) {
            throw "The remapped $scope installer did not safely refuse the preloaded assembly."
        }
    }

    $results = @(& $engine @childArguments -Scope AllUsers -Mode Publication -ExpectedReadmeSha256 $readmeHash)
    $code = $LASTEXITCODE
    $results | Write-Host
    foreach ($marker in @(
            'PASS remapped admin staged signed AllUsers package and independently reopened its physical generation'
            'PASS native no-replace collision preserved the accepted directory and ignored identical bytes at another identity'
            'PASS actual restricted Windows reader token read signed package data and was denied mutation rights'
        )) {
        if ($code -ne 0 -or @($results | Where-Object { $_ -ceq $marker }).Count -ne 1) {
            throw "The remapped AllUsers publication fixture did not execute: $marker"
        }
    }
    Write-Host 'PASS remapped signed Windows installer publication and loaded provider identity'
    [pscustomobject]@{
        Bootstrap = $library
        BootstrapSha256 = $built.Sha256
        BaseInventory = $signedInput
        Archive = $PackageArchive
        ProviderSha256 = $ProviderSha256
    }
}

# A fresh Desktop shell under each disposable identity is expensive. Keep the
# coordinator's clients ordered, but let independent package cases run while it owns the broker.
function Start-PackagedCoordinator {
    param([string]$Executable, [string]$ScriptPath, [string]$Distribution, [string]$Root, [string]$Inputs, [string]$Cache)

    $work = Join-Path $Root 'PackagedScanCoordinatorFixture'
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -PackageRoot "{1}" -FixtureRoot "{2}" -HostedIdentityFixture -InstallerInputs "{3}" -WaitForPackageChecks' -f
        $ScriptPath, $Distribution, $work, $Inputs
    if ($developmentChecks) { $arguments += ' -DevelopmentChecks' }
    $start = [Diagnostics.ProcessStartInfo]::new($Executable, $arguments)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $cache
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($name in 'TEMP','TMP','TMPDIR') { $start.EnvironmentVariables[$name] = $cache }
    $start.EnvironmentVariables['PSModuleAnalysisCachePath'] = Join-Path $cache 'analysis'
    $child = [Diagnostics.Process]::Start($start)
    try {
        [pscustomobject]@{
            Process = $child
            Lines = $child.StandardOutput.ReadToEndAsync()
            Errors = $child.StandardError.ReadToEndAsync()
        }
    }
    catch {
        $child.StandardInput.Close()
        $child.WaitForExit()
        $child.Dispose()
        throw
    }
}

function Receive-PackagedCoordinator($Child) {
    # Only this suite can release its isolated owner-pilot phase. Failure sends EOF.
    try { $Child.Process.StandardInput.WriteLine('package-checks-finished') }
    catch [IO.IOException] { } # A failed child can already have closed its input. Preserve its own error.
    finally { $Child.Process.StandardInput.Close() }
    $Child.Process.WaitForExit()
    $lines = $Child.Lines.GetAwaiter().GetResult()
    $errors = $Child.Errors.GetAwaiter().GetResult()
    if ($errors.Length) { [Console]::Error.Write($errors) }
    if ($Child.Process.ExitCode -ne 0 -or $errors.Length) {
        Write-Host $lines
        throw ('The packaged coordinator failed. Exit ' + $Child.Process.ExitCode)
    }
    $lines -split '\r?\n' | Where-Object { $_.Length }
}

$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('ad package ' + [char]0x4E2D + ' ' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temporaryRoot)
$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
if ($FastSmoke) { Write-Host 'PACKAGE_CHECK_SCOPE=FastSmoke' }
elseif ($AffectedPackage) { Write-Host ('PACKAGE_CHECK_SCOPE=' + $AffectedPackage) }
else { Write-Host 'PACKAGE_CHECK_SCOPE=Full' }
$smokeLoaders = @()
$affectedLoaders = @()
$cases = @('Class')
if ($windows) {
    $cases += 'Command'
}
$encoding = [Text.UTF8Encoding]::new($false)
$packageFailure = $null
# One clock distinguishes the overlapped Desktop broker from the time spent waiting for it.
$packageClock = [Diagnostics.Stopwatch]::StartNew()
function Write-PackageTime([string]$Stage) {
    Write-Host ('PackageTime {0} elapsedMs={1}' -f $Stage, $packageClock.ElapsedMilliseconds)
}
$coordinatorChild = $null
$brokerScratch = $null
$receivedCoordinator = $false
$packages = @{}
try {
    # Each loader needs an independent extraction and inventory of the same source tree.
    $zip = Join-Path $temporaryRoot 'distribution.zip'
    $null = Invoke-PackageGit (@('archive', '--format=zip', ('--output=' + $zip), $SourceTree, '--') + $packageRoots)
    $inventoryHashes = foreach ($case in @('Class', 'Command')) {
        $package = Join-Path $temporaryRoot ($case + ' distribution')
        $inventoryFile = Join-Path $temporaryRoot ($case + '.sha256')
        Expand-Archive -LiteralPath $zip -DestinationPath $package

        if ($case -ceq 'Class') {
            & (Join-Path $PSScriptRoot 'PackageInventoryFixture.ps1') -Inventory ${function:Get-VerifiedPackageInventory} `
                -OwnedRoot $temporaryRoot -ShippedPaths $expectedPaths -Distribution $package -SourceTree $SourceTree
        }
        $inventory = Get-VerifiedPackageInventory -PackageRoot $package -Phase ($case + '-Initial')
        [IO.File]::WriteAllText($inventoryFile, $inventory + [char]10, $encoding)
        (Get-FileHash -LiteralPath $inventoryFile -Algorithm SHA256).Hash
        $packages[$case] = @{ Path = $package; Inventory = $inventory }

        if ($case -ceq 'Command' -and $windows) {
            $bundle = @($inventory.Split([char]10) | Where-Object { $_ -clike "lib/Microsoft.ActiveDirectory.Management.dll`t*" })
            if ($bundle.Count -ne 1) {
                throw 'The archive inventory must have one bundled directory assembly.'
            }
            $expectedSha256 = $bundle[0].Split([char]9)[1]
            $installerInputsPath = Join-Path $temporaryRoot 'installer inputs.json'
            # The signed broker reads installer inputs only after package-checks-finished.
            # Earlier cases own a separate verified copy, working directory and cache.
            if ($includeCoordinator -and $env:GITHUB_ACTIONS -ceq 'true' -and $PSVersionTable.PSEdition -eq 'Desktop') {
                $brokerPackage = Join-Path $temporaryRoot 'Broker distribution'
                Expand-Archive -LiteralPath $zip -DestinationPath $brokerPackage
                if ((Get-VerifiedPackageInventory -PackageRoot $brokerPackage) -cne $inventory) {
                    throw 'The isolated coordinator package differs from the verified distribution.'
                }
                # Keep Desktop CodeDOM scratch ASCII. The package and owned fixture stay under the Unicode root.
                $scratch = Join-Path ([IO.Path]::GetTempPath()) ('broker-' + [guid]::NewGuid().ToString('N'))
                $brokerScratch = (New-Item -ItemType Directory -Path $scratch -ErrorAction Stop).FullName
                Write-PackageTime 'broker-background'
                $coordinatorChild = Start-PackagedCoordinator $engine (Join-Path $PSScriptRoot 'PackagedScanCoordinatorFixture.ps1') $brokerPackage $temporaryRoot $installerInputsPath $brokerScratch
                Write-Host 'PASS Desktop coordinator started from its verified package before independent loader and installer checks'
            }
            $loaderFixture = Join-Path $PSScriptRoot 'PackageBundledLoaderFixture.ps1'
            $loaderReceipts = @{}
            foreach ($mode in 'Manifest', 'Binary') {
                $previousCachePath = [Environment]::GetEnvironmentVariable('PSModuleAnalysisCachePath')
                $previousModulePath = [Environment]::GetEnvironmentVariable('PSModulePath')
                Push-Location -LiteralPath $temporaryRoot
                try {
                    $env:PSModuleAnalysisCachePath = Join-Path $temporaryRoot ('loader-' + $mode + '.cache')
                    $env:PSModulePath = Join-Path $temporaryRoot 'loader-bootstrap-modules'
                    $childArguments = @(
                        '-NoLogo'
                        '-NoProfile'
                        '-NonInteractive'
                        '-File'
                        $loaderFixture
                        '-PackageRoot'
                        $package
                        '-ExpectedSha256'
                        $expectedSha256
                        '-Mode'
                        $mode
                    )
                    $loaderOutput = @(& $engine @childArguments)
                    $loaderExit = $LASTEXITCODE
                }
                finally {
                    [Environment]::SetEnvironmentVariable('PSModuleAnalysisCachePath', $previousCachePath)
                    [Environment]::SetEnvironmentVariable('PSModulePath', $previousModulePath)
                    Pop-Location
                }
                $loaderOutput | Write-Host
                $marker = 'BUNDLED_AD_LOADER_RECEIPT='
                $lines = @($loaderOutput | Where-Object { $_ -clike ($marker + '*') })
                if ($loaderExit -ne 0 -or $lines.Count -ne 1) {
                    throw ('The fresh bundled loader did not produce one receipt via ' + $mode)
                }
                $receipt = ConvertFrom-Json -InputObject ($lines[0].Substring($marker.Length))
                if ($receipt.Mode -cne $mode -or $receipt.Sha256 -cne $expectedSha256 -or
                    $receipt.PowerShellVersion -cne $PSVersionTable.PSVersion.ToString() -or
                    $receipt.Edition -cne $PSVersionTable.PSEdition) {
                    throw ('The bundled loader receipt differed from its package or runtime via ' + $mode)
                }
                $loaderReceipts[$mode] = $receipt
            }
            if ($loaderReceipts.Manifest.Mvid -cne $loaderReceipts.Binary.Mvid -or
                $loaderReceipts.Manifest.FullName -cne $loaderReceipts.Binary.FullName) {
                throw 'The manifest and direct binary selected different directory implementations.'
            }
            Write-Host 'PASS unpacked Windows bundled assembly identity via Manifest and Binary'
            if ($includeCoordinator) {
                Write-PackageTime 'installer-start'
                $installerInputs = Test-ManagedInstallerPackage -OwnedRoot $temporaryRoot -PackageRoot $package -PackageArchive $zip `
                    -VerifiedInventory $inventory -ProviderSha256 $expectedSha256 -OrdinaryLoader $loaderReceipts.Manifest
                Write-PackageTime 'installer-end'
                [IO.File]::WriteAllText($installerInputsPath, ($installerInputs | ConvertTo-Json -Compress), $encoding)
            }
        }
    }

    # A fresh -File client must load without the broker, even when the shell switch uses mixed case.
    $clientRoot = Join-Path $temporaryRoot 'standalone foreground'
    $clientBin = [IO.Directory]::CreateDirectory((Join-Path $clientRoot 'bin')).FullName
    foreach ($part in 'Invoke-ADAnalyzerForeground.ps1', 'ForegroundClient.cs') {
        [IO.File]::Copy((Join-Path $packages.Class.Path "bin/$part"), (Join-Path $clientBin $part))
    }
    [IO.File]::WriteAllText((Join-Path $clientRoot 'ADAnalyzer.foreground'), 'invalid')
    $entry = Join-Path $clientBin 'Invoke-ADAnalyzerForeground.ps1'
    # Reject the wait value before any connection. A loader failure alone also returns 1.
    $start = [Diagnostics.ProcessStartInfo]::new($engine,
        ('-NoLogo -NoProfile -NonInteractive -fIlE "{0}" -Shared -Verbose -Profile synthetic -WaitSeconds invalid' -f $entry))
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $child = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        $child.WaitForExit()
        if ($child.ExitCode -ne 1 -or $stdout.Result.Trim() -cnotlike '*Foreground client loaded*' -or
            $stderr.Result.Trim() -cne 'Shared scan unavailable. Check the approved profile, access and options.') {
            throw 'The standalone foreground client did not reach the expected validation refusal.'
        }
    }
    finally { $child.Dispose() }
    Write-Host 'COLD_CLIENT=StandaloneMixedCaseFile'

    foreach ($case in @('Class', 'Command')) {
        Write-PackageTime "$case-start"
        $package = $packages[$case].Path
        $inventory = $packages[$case].Inventory
        if ($case -in $cases) {
            foreach ($first in 'Original', 'Changed') {
                if ($shortAssessment) { break }
                $generation = Join-Path $PSScriptRoot 'PackageGenerationFixture.ps1'
                $root = Join-Path $temporaryRoot ("generation-$case-$first")
                $receipt = @(& $engine -NoLogo -NoProfile -NonInteractive -File $generation `
                    -Archive $zip -Root $root -Loader $case -First $first)
                $receipt | Write-Host
                $expected = "PASS packaged engine generation $first first via $case with identical reuse, changed root and in-place refusal"
                if ($LASTEXITCODE -ne 0 -or @($receipt | Where-Object { $_ -ceq $expected }).Count -ne 1) {
                    throw "Missing package generation receipt via $case ($first first)."
                }
            }
            $output = Join-Path $temporaryRoot ($case + ' output')
            $linkedOutput = Join-Path $temporaryRoot ($case + ' linked output')
            $gpoOutput = Join-Path $temporaryRoot ($case + ' GPO output')
            [void][IO.Directory]::CreateDirectory($output)
            [void][IO.Directory]::CreateDirectory($linkedOutput)
            [void][IO.Directory]::CreateDirectory($gpoOutput)
            $stages = [ordered]@{
                Smoke = @(
                    ('PASS unpacked package deferred host coverage via ' + $case)
                    ('PASS unpacked package offline report and plan via ' + $case)
                    'PASS unpacked checkpoint finish clock before journal publication'
                )
                CollectLinked = @(
                    ('PASS unpacked package linked assessment collection via ' + $case)
                    ('PASS unpacked package configured machine-account quota via ' + $case)
                )
                CompareLinked = @(
                    ('PASS unpacked package linked assessment comparison via ' + $case)
                    ('PASS unpacked package linked assessment evidence boundaries via ' + $case)
                )
                GpoVersion = @(
                    ('PASS unpacked package scoped GPO version evidence with unavailable directory version via ' + $case)
                )
            }
            Push-Location -LiteralPath $temporaryRoot
            try {
                # Comparison starts in a fresh process with only the saved reports.
                $stageNames = $stages.Keys
                if ($shortAssessment) { $stageNames = @('Smoke') }
                foreach ($stage in $stageNames) {
                    if (-not $stages[$stage]) { throw ('Missing package stage: ' + $stage) }
                    $stageOutput = switch ($stage) {
                        'Smoke' { $output }
                        'GpoVersion' { $gpoOutput }
                        default { $linkedOutput }
                    }
                    $childArguments = @(
                        '-NoLogo'
                        '-NoProfile'
                        '-NonInteractive'
                        '-File'
                        $fixture
                        '-PackageRoot'
                        $package
                        '-OutputRoot'
                        $stageOutput
                        '-Case'
                        $case
                        '-Stage'
                        $stage
                    )
                    $childOutput = @(& $engine @childArguments)
                    $childExit = $LASTEXITCODE
                    $childOutput | Write-Host
                    if ($childExit -ne 0) {
                        throw ('The unpacked {0} {1} process failed.' -f $case, $stage)
                    }
                    foreach ($marker in $stages[$stage]) {
                        if (@($childOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                            throw ('The unpacked {0} {1} process did not report {2}' -f $case, $stage, $marker)
                        }
                    }
                }
            }
            finally {
                Pop-Location
            }

            if (-not $shortAssessment -and $case -ceq 'Class') {
                $coldFixture = Join-Path $PSScriptRoot 'SavedAccountEvidenceFixture.ps1'
                $coldOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $coldFixture -RepositoryRoot $package)
                $coldExit = $LASTEXITCODE
                $coldOutput | Write-Host
                $markers = @(
                    'PASS unpacked fixture-backed account evidence admission and explicit offline evaluation via Class'
                    'PASS unpacked fixture-backed account evidence reporting without acquisition via Class'
                    'PASS unpacked fixture-backed account evidence Open and offline evaluation via Class'
                    'PASS unpacked fixture-backed account evidence Open-to-Report handoff via Class'
                )
                if ($coldExit -ne 0) {
                    throw 'The unpacked saved account evidence test did not execute successfully.'
                }
                foreach ($marker in $markers) {
                    if (@($coldOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                        throw ('The unpacked saved account evidence test did not report ' + $marker)
                    }
                }

                $recordedCliFixture = Join-Path $PSScriptRoot 'RecordedReportCliFixture.ps1'
                $cliOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $recordedCliFixture -RepositoryRoot $package)
                $cliExit = $LASTEXITCODE
                $cliOutput | Write-Host
                $cliMarker = 'PASS unpacked recorded-only account evidence launcher'
                if (-not $windows) {
                    $cliMarker += ' refuses unsupported platform'
                }
                if ($cliExit -ne 0 -or @($cliOutput | Where-Object { $_ -ceq $cliMarker }).Count -ne 1) {
                    throw 'The unpacked recorded-only report launcher test did not execute successfully.'
                }

                $previewFixture = Join-Path $PSScriptRoot 'RemediationPassivePlanFixture.ps1'
                $previewOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $previewFixture -RepositoryRoot $package -ExplainOnly)
                $previewExit = $LASTEXITCODE
                $previewOutput | Write-Host
                if ($previewExit -ne 0 -or @($previewOutput | Where-Object { $_ -ceq 'PASS inert preview explanations' }).Count -ne 1 -or
                    @($previewOutput -ceq 'PASS inert preview separated disjoint targets and refused overlaps and withdrawn approvals').Count -ne 1 -or
                    @($previewOutput -ceq 'PASS inert preview rechecked exclusions and conflicting SIDs without partial proposals or effects').Count -ne 1) {
                    throw 'The unpacked inert preview explanation did not execute successfully.'
                }
                Write-Host 'PASS unpacked package inert preview explanations via Class'
            }

            if (-not $shortAssessment) {
                $pairFixture = Join-Path $PSScriptRoot 'PackagedAccountReadPairFixture.ps1'
                $pairArguments = @(
                    '-NoLogo', '-NoProfile', '-NonInteractive', '-File', $pairFixture,
                    '-Root', $package, '-Route', $case, '-FixtureRoot', (Join-Path $temporaryRoot ('pair-' + $case))
                )
                $pairOutput = @(& $engine @pairArguments)
                $pairExit = $LASTEXITCODE
                $pairOutput | Write-Host
                $pairMarkers = @(
                    'PASS cold approved pair artifact displayed ACCOUNT.DISABLED_STATE'
                    'PASS cold approved pair artifact displayed ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
                    ("PASS synthetic $case pair, 14 raw outcomes, cancellation, pre-admission and legacy selection, and six independent typed controls")
                )
                if ($windows -and $case -ceq 'Command') {
                    $pairMarkers += 'PASS Windows recorded-report launcher displayed paired next-logon uncertainty'
                }
                if ($pairExit -ne 0) {
                    throw 'The unpacked approved account pair fixture failed.'
                }
                foreach ($marker in $pairMarkers) {
                    if (@($pairOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                        throw ('The unpacked approved account pair did not report ' + $marker)
                    }
                }
            }

            $assessmentCases = [ordered]@{
                PasswordExpiryPackaged = 'PASS unpacked package password expiry Plan and Scan 5'
                PasswordExpiryDirect = 'PASS unpacked package password expiry direct C# evaluator 11'
                AccountFlagsPackaged = 'PASS unpacked package account flags Plan and Scan 14'
                AccountFlagsDirect = 'PASS unpacked package account flags direct C# evaluator 25'
                NamedDisabledUserPackaged = 'PASS unpacked package named disabled-user Plan and Scan 23'
                NamedDisabledUserDirect = 'PASS unpacked package named disabled-user direct C# evaluator 19'
                NamedNondelegablePackaged = 'PASS unpacked package named nondelegable Plan and Scan 11'
                NamedNondelegableDirect = 'PASS unpacked package named nondelegable direct C# evaluator 10'
                NextLogonPasswordChange = 'PASS unpacked package named next-logon change Scan and direct evaluator 18'
                RawDirectoryPackaged = 'PASS unpacked package raw directory replies through Scan 12'
                ProfileFilePackaged = 'PASS unpacked package scoped profile file planning'
                FreshRecheckPackaged = 'PASS unpacked package exact-original fresh account recheck'
                CollectedEvidencePackaged = 'PASS unpacked package bounded account evidence collection and reuse'
                OriginalEvidencePackaged = 'PASS unpacked package exact-dispatch original account preparation'
                PairedOriginPackaged = 'PASS unpacked package paired original recheck refuses unsupported platform'
                PreparedEvidencePackaged = 'PASS unpacked package prepared account evidence and borrowed cold admission'
                PreparedDisabledEvidencePackaged = 'PASS unpacked package prepared disabled-state evidence and borrowed Open-to-Report'
            }
            if ($windows) {
                $assessmentCases.PairedOriginPackaged = 'PASS unpacked package paired approved origin and targeted recheck'
            }
            $pairedDirectCases = @{
                AccountFlagsPackaged = 'AccountFlagsDirect'
                NamedDisabledUserPackaged = 'NamedDisabledUserDirect'
                NamedNondelegablePackaged = 'NamedNondelegableDirect'
            }
            $accountNames = $assessmentCases.Keys
            if ($shortAssessment) { $accountNames = @('RawDirectoryPackaged', 'ProfileFilePackaged') }
            foreach ($scopeCase in $accountNames) {
                if ($scopeCase -cin $pairedDirectCases.Values) { continue }
                $childArguments = @(
                    '-NoLogo'
                    '-NoProfile'
                    '-NonInteractive'
                    '-File'
                    $assessmentFixture
                    '-RepositoryRoot'
                    $package
                    '-Loader'
                    $case
                    '-Case'
                    $scopeCase
                )
                $directCase = $pairedDirectCases[$scopeCase]
                if ($directCase) {
                    $childArguments += '-IncludeDirect'
                }
                $childOutput = @(& $engine @childArguments)
                $childExit = $LASTEXITCODE
                if ($directCase) {
                    $directMarker = $assessmentCases[$directCase]
                    if ($childExit -ne 0 -or @($childOutput -ceq $directMarker).Count -ne 1) {
                        throw ('The unpacked account assessment {0} test via {1} did not execute successfully.' -f $directCase, $case)
                    }
                    $childOutput = @($childOutput -cne $directMarker)
                }
                $childOutput | Write-Host
                $matched = @($childOutput | Where-Object { $_ -ceq $assessmentCases[$scopeCase] })
                if ($childExit -ne 0 -or $matched.Count -ne 1) {
                    throw ('The unpacked account assessment {0} test via {1} did not execute successfully.' -f $scopeCase, $case)
                }
                if ($scopeCase -ceq 'PreparedEvidencePackaged') {
                    if (@($childOutput -ceq "PASS prepared schema type and byte boundaries via $case").Count -ne 1) {
                        throw "Missing prepared reader boundaries via $case"
                    }
                    if ($windows -and @($childOutput -ceq "PASS cold comparison, second-input refusal and sealed replay after $case").Count -ne 1) {
                        throw "Missing cold pair replay via $case"
                    }
                    if ($windows -and @($childOutput -ceq "PASS cold exact gap and two late refusals before result allocation after $case").Count -ne 1) {
                        throw "Missing cold answerability controls via $case"
                    }
                }
                if ($scopeCase -ceq 'PreparedDisabledEvidencePackaged' -and @($childOutput | Where-Object {
                            $_ -ceq 'PASS cold disabled-state explicit Evaluate and Open, six single selections and version refusal'
                        }).Count -ne 1) {
                    throw ('The disabled-state Class reevaluation control after ' + $case + ' did not execute.')
                }
                if ($scopeCase -ceq 'PreparedDisabledEvidencePackaged' -and @($childOutput | Where-Object {
                            $_ -ceq 'PASS cold separate originals, two checks for one subject and one check for two subjects'
                        }).Count -ne 1) {
                    throw ('The distinct cold positions after ' + $case + ' did not execute.')
                }
                if ($windows -and $scopeCase -ceq 'PreparedEvidencePackaged' -and @($childOutput | Where-Object {
                            $_ -ceq ('PASS cold batch preflight after ' + $case + ' via Class with separate rule and ID observer')
                        }).Count -ne 1) {
                    throw ('Missing cold batch preflight after ' + $case)
                }
                if ($scopeCase -ceq 'PreparedDisabledEvidencePackaged') {
                    if (@($childOutput -ceq ('PASS cold batch two checks and two subjects with independent recorded identities after ' + $case)).Count -ne 1) {
                        throw ('Missing cold batch positions after ' + $case)
                    }
                    Write-Host "PASS cold positions after $case with separately approved originals"
                }
                if ($scopeCase -ceq 'PasswordExpiryPackaged' -and
                    @($childOutput -ceq "PASS account-only plan and scan exclude AdminSDHolder via $case").Count -ne 1) {
                    throw ('Missing or duplicate account-only isolation receipt via ' + $case)
                }
                if ($scopeCase -ceq 'PasswordExpiryPackaged' -and @($childOutput | Where-Object {
                            $_ -ceq ('PASS unpacked package retained issued account result via ' + $case)
                        }).Count -ne 1) {
                    throw ('The issued account immutability check via ' + $case + ' did not execute.')
                }
                if ($windows -and $scopeCase -ceq 'PairedOriginPackaged' -and @($childOutput | Where-Object {
                            $_ -ceq 'PASS direct approved Limited original selection and scoped linkage'
                        }).Count -ne 1) {
                    throw ('The direct approved original selection via ' + $case + ' did not execute.')
                }
                if ($windows -and $scopeCase -ceq 'PreparedEvidencePackaged' -and @($childOutput | Where-Object {
                            $_ -ceq ('PASS unpacked ' + $case + ' prepared originals compared cold via Class with separate attempt observer')
                        }).Count -ne 1) {
                    throw ('The cold paired comparison via ' + $case + ' did not execute.')
                }
                if ($scopeCase -ceq 'PasswordExpiryDirect') {
                    $diagnostics = @($childOutput | Where-Object {
                            $_ -ceq 'PASS unpacked package account provider diagnostic categories 2'
                        })
                    if ($diagnostics.Count -ne 1) {
                        throw ('The unpacked account provider diagnostic test via ' + $case + ' did not execute.')
                    }
                }
                if ($scopeCase -ceq 'RawDirectoryPackaged' -and @($childOutput | Where-Object {
                            $_ -ceq 'PASS unpacked package next-logon and legacy raw directory controls 5'
                        }).Count -ne 1) {
                    throw ('The unpacked next-logon and legacy raw directory controls via ' + $case + ' did not execute.')
                }
                if ($scopeCase -ceq 'RawDirectoryPackaged' -and @($childOutput | Where-Object {
                            $_ -ceq 'PASS unpacked package bounded raw directory replies 12'
                        }).Count -ne 1) {
                    throw ('The unpacked bounded raw directory controls via ' + $case + ' did not execute.')
                }
                if ($scopeCase -ceq 'NextLogonPasswordChange' -and @($childOutput | Where-Object {
                            $_ -ceq 'PASS cold recorded next-logon admission and reporting 8'
                        }).Count -ne 1) {
                    throw ('The fresh next-logon recorded evidence controls via ' + $case + ' did not execute.')
                }
                if ($scopeCase -ceq 'ProfileFilePackaged') {
                    $readmeMarkers = @('PASS unpacked README Plan profiles 9 and SubjectGuid refusals 30 without acquisition')
                    if ($case -ceq 'Command') {
                        $readmeMarkers += 'PASS unpacked README worker opt-in Plans 2 without acquisition'
                        $readmeMarkers += 'PASS unpacked README authorized reader Plan and admission controls 6 without acquisition'
                    }
                    else {
                        $readmeMarkers += 'PASS unpacked README Class worker opt-in refusals 2 without acquisition'
                        $readmeMarkers += 'PASS unpacked README offline example with finding, explicit clear and missing evidence'
                    }
                    foreach ($marker in $readmeMarkers) {
                        if (@($childOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                            throw ('The unpacked README Plan controls via ' + $case + ' did not execute: ' + $marker)
                        }
                    }
                }
                Write-Host ('PASS unpacked account assessment {0} via {1}' -f $scopeCase, $case)
                if ($directCase) {
                    Write-Host $directMarker
                    Write-Host ('PASS unpacked account assessment {0} via {1}' -f $directCase, $case)
                }
            }

            if ($FastSmoke) {
                Assert-UnchangedDistribution $package $case $inventory
                $smokeLoaders += $case
                continue
            }
        }
        else { continue }

        if ($includeCatalog) {
            Write-PackageTime "$case-paging"
            $pagingArguments = @(
                '-NoLogo'
                '-NoProfile'
                '-NonInteractive'
                '-File'
                (Join-Path $PSScriptRoot 'PackagedDomainPagingFixture.ps1')
                '-PackageRoot'
                $package
                '-FixtureRoot'
                (Join-Path $temporaryRoot ('protocol-' + $case))
                '-Loader'
                $case
            )
            $pagingOutput = @(& $engine @pagingArguments)
            $pagingExit = $LASTEXITCODE
            if ($case -ceq 'Command' -and @($pagingOutput | Where-Object {
                        $_ -ceq 'PASS wrapped population session retained original owner and disposed once'
                    }).Count -ne 1) {
                throw 'The wrapped population worker did not confirm ownership and cleanup.'
            }
            $pagingOutput | Write-Host
            $pagingMarker = 'PASS packaged internal Domain paging adapter via ' + $case
            $protocolReceipt = '^PAGING_PROTOCOL=System[.]DirectoryServices[.]Protocols, .+ MVID=[a-f0-9-]{36} SHA256=[A-F0-9]{64}$'
            if ($pagingExit -ne 0 -or
                @($pagingOutput | Where-Object { $_ -ceq $pagingMarker }).Count -ne 1 -or
                @($pagingOutput | Where-Object { $_ -cmatch $protocolReceipt }).Count -ne 1) {
                throw ('The internal Domain paging adapter did not qualify via ' + $case)
            }
            foreach ($scenario in 'ClearDenied', 'SetDenied', 'AllowedDenied', 'Complete', 'Omitted', 'Substituted',
                'UnverifiedPopulation', 'RosterDrift', 'CohortDrift', 'MissingRoster', 'MissingField',
                'Blind', 'Conflict', 'WrongSource', 'WrongSubject', 'HiddenField', 'WrongRequest', 'WrongReader') {
                $marker = 'PASS packaged raw population ' + $scenario + ' via ' + $case
                if (@($pagingOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                    throw ('Missing or duplicate raw population receipt: ' + $marker)
                }
            }

            if ($case -ceq 'Command') {
                $linkedMarkers = @(
                    'PASS population exact selection and pre-dispatch refusals'
                    'PASS population expired original approval refused before fresh I/O'
                    'PASS population wrong source refused before fresh I/O'
                    'PASS population changed profile refused before fresh I/O'
                    'PASS population invalidation at worker dispatch'
                    'PASS population authority checked at settlement and report'
                    'PASS population issued Limited original with selected gap'
                    foreach ($scenario in 'LinkedClear', 'LinkedSet', 'ClearDenied', 'SetDenied', 'LinkedDenied',
                        'LinkedEmpty', 'LinkedOmitted', 'LinkedHidden', 'LinkedMissing', 'LinkedDisabled',
                        'LinkedEarlier', 'LinkedOverlap', 'LinkedOtherView', 'LinkedStandalone', 'LinkedIncompletePeer', 'LinkedReplace') {
                        'PASS packaged population recheck ' + $scenario
                    }
                )
                foreach ($marker in $linkedMarkers) {
                    if (@($pagingOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                        throw ('Missing or duplicate population recheck receipt: ' + $marker)
                    }
                }
            }

            Write-PackageTime "$case-catalog"
            $catalogFixture = Join-Path $PSScriptRoot 'CatalogScanFixture.ps1'
            $catalogOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $catalogFixture -PackageRoot $package -Loader $case)
            $catalogExit = $LASTEXITCODE
            $catalogOutput | Write-Host
            if ($catalogExit -ne 0) {
                throw ('The packaged catalog assessment failed via ' + $case)
            }
            foreach ($marker in @(
                "PASS managed profile inventory observation and independent peer via $case"
                "PASS managed AdminSDHolder DACL verdict and independent peer via $case"
                "PASS current host approval at inventory dispatch via $case"
                "PASS packaged DACL example and withdrawal via $case"
                "PASS AdminSDHolder DACL approval and scoped verdicts via $case"
                "PASS packaged catalog 909 decisions via $case"
                "PASS catalog dimension and policy isolation via $case"
                "PASS catalog configured dimension gaps via $case"
                "PASS catalog adaptive memory and cross-batch replay via $case"
                "PASS domain starter policy boundaries via $case"
                "PASS user expiry and invalid service flags via $case"
                "PASS domain inventory admission and check isolation via $case"
                "PASS separate domain profiles and effective assignments via $case"
                "PASS domain typed overrides and role limits before acquisition via $case"
                "PASS domain role selection and pre-read conflict detection via $case"
                "PASS catalog role paths via $case, GUID and SID disputes, 2 page orders, 24 evaluations, exact and rejected page limits"
                "PASS domain lifecycle and managed identity evidence via $case"
                "PASS domain service age and expiry alongside managed checks via $case"
                "PASS CatalogWorkerManagedReaders $case 9 metadata controls, 34 decisions, isolated reader approval and rotation"
                "PASS current inventory and unambiguous approvals via $case"
                "PASS domain exception scope and retained findings via $case"
                "PASS default catalog scan and findings by object via $case"
                "PASS group SID replay via $case"
                "PASS group findings and membership evidence via $case"
                "PASS domain privilege authority and conflicting age bounds via $case"
                "PASS CatalogPolicy $case 62 subjects, 248 decisions, 3 pages, no per-user lookups"
                "PASS catalog policy version reservations via $case"
                "PASS catalog scratch for a repeated policy version via $case"
                "PASS CatalogDomainQuota $case 18 cases per target, 36 scans, 40 pages, conflict refused before reads"
                "PASS CatalogDomainObjects $case scoped quota finding, denial, dependency-only and crossed scope"
                "PASS CatalogStoredLockout $case 2 families, 40 settings, 80 decisions"
                "PASS CatalogPolicyDisputes $case 2 page orders, 36 decisions, replay, candidate rank and tier default"
                "PASS CatalogAuthority $case 20 rules, 66 oracle cases, 2 default controls"
                "PASS service policy default and scoped applicability via $case"
                "PASS CatalogWorkerServicePolicy $case approved, missing, invalid and unverified default, 8 decisions"
                "PASS CatalogGroupIdentity $case 2 page orders, 54 decisions, alias and path isolation"
                "PASS CatalogWorkerGroups $case 9 users, 2 assessed groups, one range change and 62 decisions"
                "PASS CatalogWorkerPrimaryBudget $case 4 incomplete primary controls, Group tail denial and 30 decisions"
                "PASS CatalogWorkerRanges $case 16 users, 2 assessed groups, 52 decisions including 4 malformed range pairs across subjects and parents"
                "PASS CatalogWorkerJoint $case 74 decisions, independent roster and disputed aliases"
                "PASS CatalogWorkerFamilies $case 7 arms, 52 independent rosters and 52 pages per arm"
                "PASS CatalogWorkerPairs $case 52 families, 264 default and 267 configured pairs, two synthetic roster authorities"
                "PASS CatalogWorkerThresholds $case one observed setting, two configured outcomes, zero target suppressed"
                "PASS CatalogWorkerDetail $case exact objects, gaps, annotations and severity without new reads"
                "PASS shared projection and independent late-page controls via $case"
                "PASS scoped catalog evidence via $case, 9 decisions, 3 Unknown, no supplementary reads"
                "PASS CatalogWorkerRoster $case 52 families, omission, substitution, denial and matched peer"
                "PASS CatalogWorkerEndpoints $case 11 checks, 96 unapproved variants, changed grant, selectors, facts and expiry"
                "PASS CatalogWorkerEndpointPairs $case 3 alternate contexts, 11 omissions, 24 substitutions, missing grant, 4 inventory removals and 9 fact controls"
                "PASS CatalogWorkerControls $case admission, denial, held proof and continuation, cancellation and recovery"
                "PASS CatalogWorkerAuthority $case 7 authority combinations and 4 disputed-page controls"
                "PASS CatalogWorkerPolicyLayers $case stored and effective changes isolated, 3 scans, 18 decisions"
                "PASS CatalogWorkerLockout $case 20 users, 2 page orders, starter bounds and exact playbook, manual duration disputes, 480 decisions"
                "PASS CatalogMembership $case 56 users and one computer, 281 decisions, dependency isolation"
                "PASS CatalogAdminCount $case 14 users, 3 replays, 56 supplied and worker decisions"
                "PASS configured adminCount width via $case"
                "PASS CatalogMembershipPolicy $case 10 users, 20 decisions, primary edge limit and policy closure"
                "PASS CatalogCombined $case direct and default, 8 then 9 then 13 conclusive, Scan and split"
                "PASS sealed catalog dimensions, totals and provenance via $case"
                "PASS catalog right and protocol selectors via $case"
                "PASS profile-derived expiration and unclassified accounts via $case"
                "PASS elapsed password days via $case, 46 supplied and 46 worker decisions"
                "PASS catalog membership closure and protected observations via $case"
                "PASS catalog observed identities, omission and substitution via $case"
                "PASS catalog independent population closure via $case"
                "PASS catalog population cohorts and qualified identities via $case"
                "PASS catalog mixed roster and direct group coverage via $case"
                "PASS inventory expiry across five collection and receipt controls via $case"
                "PASS catalog position approval isolation, 51 evaluations via $case"
                "PASS catalog independent positions after approval expiry via $case"
                "PASS catalog field selection at expiry and continuation via $case"
                "PASS catalog unverified selector gap via $case"
                "PASS catalog unapproved list selector via $case"
                "PASS catalog scalar positions, 8 evaluations via $case"
                "PASS catalog independent position coverage, 96 evaluations via $case"
                "PASS catalog 52 independent family rosters and inventory gaps via $case"
                "PASS catalog admitted identity counts and rejected pages via $case"
                "PASS catalog same-label scopes and crossed pages via $case"
                "PASS catalog two domain views, same local user, denied peer and late identity via $case"
                "PASS catalog population boundaries 127-129 and 255-257 via $case"
                "PASS catalog collection and result reserves via $case"
                "PASS CatalogWorkerOverlap $case 264 mixed decisions, 110 endpoint positions, expiry, reserve fallback and first refusal"
                "PASS catalog authority, page and continuation limits via $case"
                "PASS catalog discarded page peak via $case"
                "PASS catalog paged oracle via $case 909 decisions, 909 page reads"
                "PASS catalog demand-driven paging and explicit limits via $case"
                "PASS catalog page keys and per-plan field positions via $case"
                "PASS catalog page budgets and cancellation via $case"
                "PASS catalog paged profile $case 8 then 9 conclusive, 13 after discovery"
                "PASS CatalogPages $case 52 families, 264 active checks, split collection and rejected page controls"
                "PASS catalog audit delivery via $case 18 cases, Scan and split evaluation"
                "PASS catalog input names, maps and position identity via $case"
                "PASS missing dimension before qualification on either axis via $case"
                "PASS CatalogResultantProof $case 11 definitions, 9 example decisions, 13 isolated omissions"
                "PASS 86 normalized ADEnvironment definitions and 268 ordered templates via $case"
                "PASS one-file catalog README, frozen worker options and admission refusals via $case"
                "PASS typed predicate admission and isolated Unicode list options via $case"
                "PASS catalog scalar comparisons, typed UTC ordering and reserved inventory names via $case"
                "PASS CatalogControls $case 268 templates, 264 active decisions across 52 supplied families, 4 disabled"
            )) {
                if (@($catalogOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                    throw ('Missing or duplicate catalog receipt: ' + $marker)
                }
            }

        }
        if ($includeDomain) {
            Write-PackageTime "$case-domain"
            $domainArguments = @(
                '-NoLogo'
                '-NoProfile'
                '-NonInteractive'
                '-File'
                (Join-Path $PSScriptRoot 'PackagedDomainAssessmentFixture.ps1')
                '-PackageRoot'
                $package
                '-FixtureRoot'
                (Join-Path $temporaryRoot ('domain-' + $case))
                '-Loader'
                $case
            )
            $domainOutput = @(& $engine @domainArguments)
            $domainExit = $LASTEXITCODE
            $domainOutput | Write-Host
            $domainMarkers = @(
                "PASS packaged Domain shared decisions and structured report via $case"
                "PASS packaged Domain declared policy and disabled checks via $case"
                "PASS packaged Domain catalog definitions via $case"
                "PASS packaged Domain catalog family coverage via $case"
                "PASS packaged Domain direct cohort and family window admission via $case"
                "PASS packaged Domain catalog findings without individual receipts refused as controlled originals via $case direct"
                "PASS packaged Domain typed sufficiency via $case direct (23 scenarios, 630 scalar positions, 69 proofs)"
                "PASS packaged Domain supplemental sufficiency via $case direct (13 controls and invalid account control)"
                "PASS packaged Domain assessed Groups via $case direct (6 matched arms, 18 positions, duplicate trap, replay and denial)"
                "PASS packaged Domain nested Groups and two owner policies via $case direct (20 expected, 20/20/13/13 issued, 20/13/13/13 matched)"
                "PASS packaged Domain Group-only via $case direct (6 checks, SID conflicts, independent policy and incomplete facts)"
                "PASS packaged Domain Group owner, SID and parent reconciliation, approval isolation and page expiry via $case direct"
                "PASS packaged Domain Group approval expired between collection and evaluation via $case direct"
                "PASS packaged Domain phase reservations before evaluation via $case"
                "PASS packaged Domain mixed direct collection and owner isolation via $case"
                "PASS packaged Domain captured page resisted input and synchronization root changes via $case"
                "PASS packaged Domain detached mixed object report and README via $case"
                "PASS packaged Domain README ranked and unrated visible Unknown advice with bounded rows via $case direct"
                "PASS packaged Domain incremental object streams via $case"
                "PASS packaged Domain four catalog checks and sealed evaluation via $case"
                "PASS packaged Domain configured settings and dependent facts via $case"
                "PASS packaged Domain standalone Collect and Evaluate via $case"
                "PASS packaged Domain distinguished name boundaries and retained peer evidence via $case"
                "PASS packaged Domain retained accepted reader and terminal metadata via $case"
                "PASS packaged Domain bounded partial and refused acquisition via $case"
                "PASS packaged Domain request-bound admission and selector coverage via $case"
                "PASS packaged Domain issued scope and row guidance via $case"
                "PASS packaged Domain selected object family evaluation via $case"
                "PASS packaged Domain distinguishes terminal and ambiguous family evidence via $case"
                "PASS packaged Domain object class and category qualification via $case"
                "PASS packaged Domain Group inventory qualification, coverage and shared limits via $case"
                "PASS packaged Domain GPO metadata acquisition, identity and coverage via $case"
                "PASS packaged Domain explicit shared capacity admission via $case"
                "PASS packaged Domain automatic paging, partial replies and pressure limits via $case"
                "PASS packaged Domain independent deadline, attempt and allocation limits via $case"
                "PASS packaged Domain primary, direct, nested and unverified membership via $case"
            )
            if ($case -ceq 'Command') {
                $domainMarkers += 'PASS packaged Domain detached worker intent and refused changed rebind'
                $domainMarkers += 'PASS packaged Domain configured worker frozen settings and refused rebind'
                $domainMarkers += 'PASS packaged Domain worker isolated dependent field ConfiguredMissing'
                $domainMarkers += 'PASS packaged Domain worker isolated dependent field ConfiguredInvalid'
                $domainMarkers += 'PASS packaged Domain declared worker and coordinator intent'
                $domainMarkers += 'PASS packaged Domain catalog worker rebind'
                $domainMarkers += 'PASS packaged Domain worker four catalog checks over two pages and exact rebind'
                $domainMarkers += 'PASS packaged Domain worker cohort and family window admission'
                $domainMarkers += 'PASS packaged Domain worker exact allocation and one-byte refusal'
                $domainMarkers += 'PASS packaged Domain worker mixed population and decisions'
                $domainMarkers += 'PASS packaged Domain catalog findings without individual receipts refused as controlled originals via Command worker'
                $domainMarkers += 'PASS packaged Domain typed sufficiency via Command worker (23 scenarios, 630 scalar positions, 69 proofs)'
                $domainMarkers += 'PASS packaged Domain supplemental sufficiency via Command worker (13 controls and invalid account control)'
                $domainMarkers += 'PASS packaged Domain assessed Groups via Command worker (6 matched arms, 18 positions, duplicate trap, replay and denial)'
                $domainMarkers += 'PASS packaged Domain nested Groups and two owner policies via Command worker (20 expected, 20/20/13/13 issued, 20/13/13/13 matched)'
                $domainMarkers += 'PASS packaged Domain Group-only via Command worker (6 checks, SID conflicts, independent policy and incomplete facts)'
                $domainMarkers += 'PASS packaged Domain Group owner, SID and parent reconciliation, approval isolation and page expiry via Command worker'
                $domainMarkers += 'PASS packaged Domain worker retained captured row decisions after mutation'
                $domainMarkers += 'PASS packaged Domain worker detached mixed object report and README'
                $domainMarkers += 'PASS packaged Domain README ranked and unrated visible Unknown advice with bounded rows via Command worker'
                if ($windows) {
                    $domainMarkers += 'PASS packaged Domain worker fresh Resume preserved Users and read only pending Computers'
                    $domainMarkers += 'PASS packaged Domain worker checkpoint retained Users after Computer denial'
                    $domainMarkers += 'PASS packaged Domain worker checkpoint refused crossed approval intent reader and replay'
                    $domainMarkers += 'PASS packaged Domain worker checkpoint released settled rejection and preserved original approval bounds'
                    $domainMarkers += 'PASS packaged Domain worker resumed two Computer pages with uninterrupted decisions'
                    $domainMarkers += 'PASS packaged Domain worker rebound pending approval and refused a prior Computer reply and a repeated cursor'
                    $domainMarkers += 'PASS packaged Domain worker preserved admitted Users and Computers after later denial'
                    $domainMarkers += 'PASS packaged Domain worker refused a continuation after approval expired'
                    $domainMarkers += 'PASS packaged Domain worker pinned interrupted Users and refused replay'
                    $domainMarkers += 'PASS packaged Domain worker pinned interrupted Computers and refused replay'
                    $domainMarkers += 'PASS packaged Domain worker retained an unresolved Computer continuation with zero replay'
                    $domainMarkers += 'PASS packaged Domain worker preserved four User decisions across Computer restarts and refused whole-scan limits before reads'
                    $domainMarkers += 'PASS packaged Domain worker replaced only paused Computers, rejected stale cursors and refused an interrupted restart'
                }
                $domainMarkers += 'PASS packaged Domain worker incremental object streams'
                $domainMarkers += 'PASS packaged Domain worker distinguished name boundaries and retained peer evidence'
                $domainMarkers += 'PASS packaged Domain worker catalog allocation before dispatch'
                $domainMarkers += 'PASS packaged Domain worker stopped at its admitted attempt budget'
                $domainMarkers += 'PASS packaged Domain worker budget parity across six Scan and Collect comparisons'
                $domainMarkers += 'PASS packaged Domain cancellation retained the last admitted send'
                $domainMarkers += 'PASS packaged Domain worker preserves the approved membership target'
                $domainMarkers += 'PASS packaged Domain automatic worker cancellation and readmission'
                $domainMarkers += 'PASS packaged Domain detached object families and held coordination'
                $domainMarkers += 'PASS packaged Domain worker rejected same-profile request drift before provider I/O'
                $domainMarkers += 'PASS packaged Domain worker rejected explicit family request drift before provider I/O'
                $domainMarkers += 'PASS packaged Domain Group inventory worker retained admitted intent'
                $domainMarkers += 'PASS packaged Domain inventory refused changed coordinator requests'
                $domainMarkers += 'PASS packaged Domain GPO metadata worker retained admitted intent'
            }
            if ($domainExit -ne 0) {
                throw ('The packaged Domain assessment failed via ' + $case)
            }
            foreach ($marker in $domainMarkers) {
                if (@($domainOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                    throw ('Missing or repeated packaged Domain proof: ' + $marker)
                }
            }

            $observerArguments = $domainArguments.Clone()
            $observerArguments[$observerArguments.IndexOf('-FixtureRoot') + 1] = Join-Path $temporaryRoot ('observe-' + $case)
            $observed = @(& $engine @observerArguments -ObserveInputs)
            $observerExit = $LASTEXITCODE
            $marker = 'PASS actual Domain evaluator inputs via ' + $case
            if ($observerExit -ne 0 -or @($observed | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                throw ('The evaluator input proof did not qualify via ' + $case)
            }
            Write-Host $marker

            $membershipMarker = 'PASS actual Domain membership evaluator invocations via ' + $case
            if (@($observed | Where-Object { $_ -ceq $membershipMarker }).Count -ne 1) {
                throw ('Missing or repeated membership evaluator proof via ' + $case)
            }
            Write-Host $membershipMarker

            $catalogMarker = 'PASS actual Domain four-check catalog evaluator inputs via ' + $case
            if (@($observed | Where-Object { $_ -ceq $catalogMarker }).Count -ne 1) {
                throw ('Missing or repeated catalog evaluator proof via ' + $case)
            }
            Write-Host $catalogMarker

            if ($case -ceq 'Command') {
                foreach ($scenario in 'Configured', 'ConfiguredMissing', 'ConfiguredInvalid') {
                    $marker = 'PASS actual Domain worker evaluator inputs ' + $scenario
                    if (@($observed | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                        throw ('Missing or repeated configured worker input proof: ' + $marker)
                    }
                    Write-Host $marker
                }
            }
        }

        if ($windows -and $AffectedPackage -ne 'Account') {
            Write-PackageTime "$case-domain-end"
            if (-not $coordinatorOnly) {
                $copiedFileArguments = @(
                    '-NoLogo'
                    '-NoProfile'
                    '-NonInteractive'
                    '-File'
                    (Join-Path $PSScriptRoot 'PackagedCopiedPreferenceFixture.ps1')
                    '-PackageRoot'
                    $package
                    '-FixtureRoot'
                    $temporaryRoot
                    '-Mode'
                    $case
                )
                $copiedFileOutput = @(& $engine @copiedFileArguments)
                $copiedFileExit = $LASTEXITCODE
                $copiedFileOutput | Write-Host
                $copiedFileMarkers = @(
                    'COPIED-PREFERENCE-OWNED-READ'
                    'COPIED-PREFERENCE-FRESH-APPROVAL'
                    'COPIED-PREFERENCE-RECORDED-MARKER'
                    'COPIED-PREFERENCE-MISSING-AND-REPLACED'
                    'COPIED-PREFERENCE-BOUND-VERSIONS'
                    'COPIED-PREFERENCE-REFUSALS'
                )
                if ($copiedFileExit -ne 0) {
                    throw ('The copied preference fixture failed via ' + $case)
                }
                foreach ($marker in $copiedFileMarkers) {
                    if (@($copiedFileOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                        throw ('Missing or repeated copied preference proof via {0}: {1}' -f $case, $marker)
                    }
                }
                Write-Host "PASS copied local input versions and scope via $case"
                Write-Host "PASS missing and substituted copied policy identity with original restored via $case"
            }

            if ($case -ceq 'Command') {
                $workerWitnesses = [ordered]@{
                    'PackagedArtifactSaveRecoveryFixture.ps1' = @(
                        'PASS protected Save acknowledged and freshly recovered exact publication'
                        'PASS protected Save freshly recovered publication after caller ignored result'
                        'PASS protected Save process loss preserved ambiguous publication without retry'
                        'PASS protected Save preserved identical bytes from a distinct competing actor'
                        'PASS protected Save recovered terminal ownership without rewriting the artifact'
                        'PASS protected Save held its selected directory through atomic publication'
                    )
                    'ProtectedSaveColdHandoffFixture.ps1' = @(
                        'PASS actual protected Save bytes opened and reported in a fresh Class process'
                    )
                    'PackagedCheckpointFixture.ps1' = @(
                        'PASS packaged checkpoint protected profile and idempotent admission'
                        'PASS packaged checkpoint same-host admission readback after process loss'
                    )
                    'PackagedCheckpointResumeFixture.ps1' = @(
                        'PASS packaged checkpoint retained the exact ticket set across wrap, interruption and a retired anchor'
                        'PASS packaged checkpoint sparse retention across Start and Resume'
                        'PASS packaged fixed expiry recovered committed set and evaluated it before one approved clear read'
                        'PASS packaged fixed expiry resumed only pending work after lost reply and refused precommit and stale replay'
                        'PASS packaged fixed expiry refused foreign visibility and retained first findings after missing or denied evidence'
                        'PASS packaged checkpoint acknowledged exact subject work'
                        'PASS packaged checkpoint independent first subject readback'
                        'PASS packaged checkpoint same-host Resume dispatched pending subject only'
                        'PASS packaged checkpoint prepared the exact settled subject without acquisition'
                        'PASS packaged checkpoint enforced the exact 30 UTC day access boundary'
                        'PASS packaged checkpoint preserved provisional recovery access without publication'
                        'PASS packaged checkpoint saved the independently approved resumed subject'
                        'PASS packaged checkpoint fresh Class report retained resumed Unknown and Limited'
                        'PASS packaged checkpoint competing owner refused while provider held'
                        'PASS packaged checkpoint unresolved provider attempt retained after process loss'
                        'PASS packaged checkpoint refused expired readback with an unbound active claim'
                        'PASS packaged checkpoint original caller left completed work unacknowledged'
                        'PASS packaged checkpoint independently read unacknowledged work and resumed'
                        'PASS packaged checkpoint first publication failure preserved unresolved evidence'
                        'PASS packaged checkpoint authenticated retirement resumed in a new process'
                        'PASS packaged checkpoint retention cursor resumed after interrupted replacement'
                        'PASS packaged checkpoint retention bounded wraparound and unsafe clock refusal'
                    )
                    'PackagedScanWorkerFixture.ps1' = @(
                        'PASS packaged worker bounded admission and detached intent'
                        'PASS packaged pair refused while the scan worker owns capacity'
                        'PASS packaged worker self-dependent wait and disposal refusal'
                        'PASS packaged worker refused a changed engine generation before acquisition and settled without retry'
                        'PASS packaged worker usable result while cleanup owns capacity'
                        'PASS packaged worker settled while its foreground observer reentered Status and waited for the issued result'
                        'PASS packaged worker independent scoped decisions and known population gaps'
                        'PASS unpacked packaged scan worker lifetime and synthetic raw request parity'
                    )
                    'CoordinatorFamilyIntentFixture.ps1' = @(
                        'PASS five fixed legacy coordinator route intent digests'
                        'PASS explicit-family canonical digest, same-intent replay key and 22 independent mismatch controls'
                        'PASS automatic Domain paging preserves distinct scheduled intent'
                        'PASS zero provider attempts'
                    )
                    'PackagedScanWorkerStopFixture.ps1' = @(
                        'PASS packaged worker foreground values, diagnostics and downstream cutoff'
                        'PASS packaged worker ordered typed information and Ignore'
                        'PASS packaged worker Write-Host replay isolation'
                        'PASS unpacked package scan worker foreground Stop and provider settlement'
                    )
                }
                if ($includeCoordinator -and $env:GITHUB_ACTIONS -ceq 'true') {
                    $workerWitnesses['PackagedScanCoordinatorFixture.ps1'] = @(
                        if ($developmentChecks) { 'COORDINATOR_DEPTH=Development' }
                        'PASS packaged Windows coordinator rejected detached offers and recovered an issued request after reply loss'
                        'PASS packaged Windows coordinator bound two authenticated pipe clients to direct synthetic operator approvals'
                        'Restricted coordinator streams isolated=4 exited=2'
                        'PASS packaged Windows coordinator refused withdrawn offers, stale authority, and unapproved receipt disclosure'
                        'PASS packaged Windows coordinator rechecked operator approval after admission and denied worker dispatch before any reads'
                        'PASS packaged private Cancel refused a held grant without losing its charge and accepted a timely fresh grant'
                        'PASS packaged Windows catalog rejected late authorization withdrawal before roster and page reads with one failed receipt'
                        'PASS packaged Windows catalog held one restricted request through cancelled page and failed notification'
                        'PASS packaged Windows catalog retained only the exact approved receipt after restart'
                        'PASS packaged Windows catalog client retrieved exact owner summaries across slot replacement with no reread'
                        'PASS packaged recovery signal retried a held request within its original deadline and refused a persistent lock'
                        'PASS packaged restricted journal retained a successful result without a terminal receipt and refused replay after owner loss'
                        'PASS packaged restricted journal recovered one committed receipt across failed retirement and two racing claimants'
                        'PASS packaged restricted journal race between sibling processes retained one unresolved reservation without replay'
                        'PASS packaged restricted journal race between sibling processes recovered the original terminal receipt without replay'
                        'PASS packaged shared catalog revoked the connected initiator and allowed the authenticated peer to cancel'
                        'PASS packaged shared catalog retained stalled authorization charges and preserved both operation issuers'
                        'PASS packaged profile pressure retained three late confirmations, denied six starts, preserved peer Status and Cancel and admitted fresh work only after settlement'
                        'PASS packaged shared catalog rechecked peer summary disclosure without additional reads'
                        'PASS packaged Windows coordinator kept raw storage and checkpoint Resume private across operator mode and revision changes'
                        'PASS packaged foreground contained real shell descendants and drained all client jobs and streams'
                        'PASS packaged foreground PowerShell and cmd clients preserved default, severity, detail and Limited exits'
                        'PASS packaged foreground refused wrong owner, profile and busy waits without delayed admission'
                        'PASS packaged foreground isolated owner and profile refusals with startup, authorization and shutdown timings'
                        'PASS packaged foreground terminal loss cancelled one held read and retained capacity until settlement'
                        'PASS packaged broker bound the issued report to its admission and replaced it without retaining cancelled work'
                        'PASS packaged capture held its charge, isolated overflow, and preserved Unknown, NotApplicable and withheld positions'
                        'PASS packaged fresh recorded reader preserved Limited and Complete detail and rejected a substituted configured position'
                        'PASS supplemental cold catalog probes observed each accepted and refused read without managed reacquisition or evaluation'
                        'PASS packaged recorded one missing audit position and preserved the exact approved exception link'
                        'PASS packaged shared Save preserved the issued answer and charge through create-only publication'
                        'PASS packaged shared Save recovered the exact original by request on two fresh listeners without dispatch'
                        'PASS packaged shared Save retained complete results and the original bytes through one-byte and full-profile quota refusals'
                        'PASS packaged quota refusal survived repeated broker lookup while another Save awaited settlement or release'
                        'PASS packaged background preserved a complete scan and earlier reports when its profile quota refused Save'
                        'PASS packaged peer read the completed background summary and received no report after a profile quota refusal'
                        'PASS packaged shared Save retained one charged result and receipt after client loss between report commit and journal settlement'
                        'PASS packaged report retirement preserved a published result while its terminal journal was held'
                        'PASS packaged report expiry enforced seven and thirty days across revision changes and refused further disclosure while pinned'
                        'PASS packaged broker startup removed only the due settled report in its approved partition and preserved quota refusals'
                        'PASS packaged retirement preserved the due report and all receipts when only the settlement attempt contradicted the saved choice'
                        'PASS packaged retirement preserved a contradictory Done digest while clearing a due publication and a valid final claim'
                        'PASS packaged same-label report partition retained its exact report and quota refusal through original expiry'
                        'PASS packaged dormant report stayed charged through two host quota refusals and the next Save succeeded after authorized retirement'
                        'PASS fresh packaged broker reconciled the lost reply twice by exact request without restarting work'
                        'PASS packaged report reopened the first exact publication for a different approved peer after broker restart'
                        'PASS packaged two-user issue matched independent positions and rejected swapped verdicts and a changed check'
                        'PASS packaged approved peer reopened those positions after restart and rejected swapped verdicts and a changed check'
                        'PASS packaged report denied an excluded peer and enforced revocation before and during disclosure without dispatch'
                        'PASS packaged report required the current and original approvals across edition turnover and refused an unrelated profile'
                        'PASS observed broker transfer reopened one report without managed collection, reevaluation, path resolution or publication'
                        'PASS packaged Save refused all eleven authority cuts and recovered without republishing after a discarded reply'
                        'PASS packaged Save distinguished byte-identical competition, changed custody, lease contention and host quota'
                        'PASS packaged peer reopened a Limited report without losing the exception link, underlying finding or missing subject count'
                        'PASS packaged CLI selected exact object rows and links from small and oversized indexed reports'
                        'PASS packaged indexed report refused raw access for both operators and refused both reads after peer revocation'
                        'PASS packaged indexed report bounded the second reader during validation and row ACK while controls stayed responsive'
                        'PASS packaged mixed scan retained indexed history during a held row and preserved the independent background receipt through cleanup'
                        'PASS packaged cold indexed peer reopened 40 exact decisions after a held lookup with no dispatch'
                        'PASS packaged background published a Limited report with exact peer readback of the exception and coverage gap'
                        'PASS packaged README shared CLI without Verbose saved Limited detail, detached and reopened by confirmed ID'
                        'PASS packaged indexed reports isolated the same local user across two domain registrations without dispatch on reopen'
                        'PASS packaged background refused missing Save, stale consent and unavailable grants without replay'
                        'PASS packaged detached Save exited during the first page, kept its charge through the journal and reopened the exact report'
                        'PASS packaged detached scan refused foreground and direct starts through held page and journal while retaining peer control'
                        'PASS packaged background lost its accepted start reply, queried the same ID once and retained peer cancellation'
                        'PASS packaged background withheld dispatch on pipe loss before Detach and reopened the exact accepted report on a fresh broker'
                        'PASS packaged background recovered a lost launch reply and released only the matching committed Save before authorized restart readback'
                        'PASS packaged shared foreground withheld cancelled prefixes before a missing continuation and a late duplicate'
                        'PASS packaged shared foreground retained the issued conflict through peer cancellation and durable settlement'
                        'PASS packaged shared foreground checked ten independent approval mismatches before admission'
                        'PASS packaged shared foreground distinguished a withdrawn recovery ID from a confirmed PowerShell scan'
                        'PASS packaged shared foreground refused a waiting cmd approval revision change before a second dispatch'
                        'PASS packaged shared foreground revoked the attachment, allowed peer cancellation and settled cmd detail under the original issuers'
                        'PASS packaged shared foreground charged a lost terminal through cancellation and settled without replay'
                        'PASS packaged shared foreground reconciled an undisclosed start once without publishing a scan ID'
                        'PASS packaged shared foreground joined a withdrawal during dispatch approval'
                        'PASS packaged shared detail tied clean and inventory-only observations to the issued collection'
                        'PASS packaged shared detail withheld disputed inventory and preserved unrelated qualified observations'
                        'PASS packaged shared detail distinguished same-evidence positions and stopped at mid-report revocation'
                        'PASS packaged shared foreground peer cancellation withheld both provisional families through settlement'
                        'PASS packaged shared foreground refused a restored profile at slot release without a delayed start'
                        'PASS packaged shared foreground Ctrl+C withdrew a waiting peer before confirmation without disturbing the holder'
                        'PASS packaged shared foreground Ctrl+C cancelled one held page and exited after settlement'
                        'PASS packaged shared detail stopped on one and two Ctrl+C signals and preserved the issued result'
                        'PASS packaged shared detail preserved the authorized prefix and issuer on a closed pipe sink'
                        'PASS packaged shared foreground kept peer status and cancellation live through held client output'
                        'PASS packaged shared profile edits serialized two operators, refused a stale waiter and reopened the restored revision'
                        'PASS packaged editable profile required independent confirmation after rollback and before dispatch and suspended an uncertain edit'
                        'PASS packaged profile restart blocked a split selection and required fresh confirmation after an interrupted edit'
                        'PASS packaged profile history refused an orphan transition with stale, skipped and complete approvals'
                        'PASS packaged profile registration refused r9 with the final transition missing and stale r8 after restoration without dispatch'
                        'PASS packaged shared status required both current and original approval for an earlier terminal receipt'
                        'PASS packaged restored r9 refused late, substituted and replayed r7 disclosure before a fresh authorized status'
                        'PASS packaged shared foreground checked the 1800 default and exact session expiry boundaries'
                        'PASS packaged shared foreground lost the confirming cmd tree and checked its recovery ID without a reservation'
                        'PASS packaged shared foreground refused a stale confirmation on a connected client before reservation'
                        'PASS packaged shared foreground kept one r7 waiter through contention and refused delayed starts after Busy and terminal loss'
                        'PASS packaged shared foreground released the restored r9 slot to one bounded PowerShell waiter'
                        'PASS packaged shared registration after drain served operator 64 on a second profile and refused 65'
                        if (-not $developmentChecks) {
                            'PASS packaged Windows issued manual batches crossed 8192 and 16384, recovered interrupted retirement and refused retired replays'
                        }
                        'PASS packaged Windows coordinator held one scan across two native identities and a terminated client'
                        'PASS packaged Windows coordinator retained an outstanding provider claim after broker process loss'
                        'PASS packaged Windows coordinator shared its slot with a two-page Domain scan and protected its replay receipt'
                        'PASS packaged Windows coordinator preserved an issued result and its slot during a delayed terminal write'
                        'PASS packaged Windows coordinator reported live worker cleanup separately from terminal persistence to its owner'
                        'PASS packaged Windows coordinator bounded shutdown waits at broker admission and at directory drain'
                        'PASS packaged Windows journal recovered one terminal receipt after authenticated retirement was blocked'
                        'PASS packaged Windows journal refused admission at the injected 16384 receipt counter boundary'
                        if (-not $developmentChecks) {
                            'PASS packaged Windows journal refused admission before and after reopen with 16384 protected terminal receipts'
                        }
                        'PASS packaged Windows coordinator kept active controls responsive during a blocked historical read'
                        'PASS packaged Windows coordinator kept active controls responsive during an incomplete client frame'
                        'PASS packaged Windows coordinator served concurrent owner controls through held history and a split frame'
                        'PASS packaged Windows coordinator concealed a scheduled occurrence during a blocked historical read'
                        'PASS packaged Windows coordinator preserved a bounded scheduled occurrence through journal reopen and settled it once'
                        'PASS packaged Windows coordinator enabled scheduled storage after exclusive owner handoff'
                        'PASS packaged Windows coordinator recovered both interrupted storage transitions without dispatch'
                        'PASS packaged Windows coordinator cancelled the exact held scan and expired its waiter without dispatch'
                        'PASS packaged Windows coordinator settled the held scan despite unrelated receipt sharing violations'
                        'PASS packaged Windows coordinator kept owner cancellation and the active charge after waiter retirement failed'
                        'PASS packaged Windows coordinator replayed exact family scans and refused reordered intent'
                        'PASS packaged Windows coordinator isolated interactive Users and Groups from scheduled Computers and GPOs'
                        'PASS packaged Windows coordinator retained scheduled admission across abrupt broker loss without redispatch'
                        'PASS packaged Windows coordinator expired the recovered waiter while retaining the orphaned scan charge'
                        'PASS signed remapped coordinator held the approved package through actual worker settlement'
                        'PASS signed remapped AllUsers coordinator held the approved package through actual worker settlement'
                    )
                }
                foreach ($fixtureName in $workerWitnesses.Keys) {
                    if ($coordinatorOnly -and $fixtureName -notin 'CoordinatorFamilyIntentFixture.ps1', 'PackagedScanCoordinatorFixture.ps1') {
                        continue
                    }
                    if (-not $includeRecovery -and $fixtureName -in 'PackagedArtifactSaveRecoveryFixture.ps1',
                        'ProtectedSaveColdHandoffFixture.ps1', 'PackagedCheckpointFixture.ps1', 'PackagedCheckpointResumeFixture.ps1') {
                        continue
                    }
                    Write-PackageTime "$fixtureName-start"
                    $workerFixture = Join-Path $PSScriptRoot $fixtureName
                    # The child can keep a Windows DLL mapped until process exit.
                    $fixtureRoot = Join-Path $temporaryRoot ([IO.Path]::GetFileNameWithoutExtension($fixtureName))
                    $workerArguments = @(
                        '-NoLogo'
                        '-NoProfile'
                        '-NonInteractive'
                        '-File'
                        $workerFixture
                        '-PackageRoot'
                        $package
                        '-FixtureRoot'
                        $fixtureRoot
                    )
                    if ($fixtureName -ceq 'PackagedScanCoordinatorFixture.ps1' -and $null -ne $coordinatorChild) {
                        $workerOutput = @(Receive-PackagedCoordinator $coordinatorChild)
                        $receivedCoordinator = $true
                        $workerExit = $coordinatorChild.Process.ExitCode
                        if (@($workerOutput -ceq 'PASS isolated the owner pilot after the other packaged workers drained').Count -ne 1) {
                            throw 'Missing or repeated owner pilot isolation receipt.'
                        }
                        if ((Get-VerifiedPackageInventory -PackageRoot $brokerPackage) -cne $inventory) {
                            throw 'The coordinator changed the isolated package.'
                        }
                    }
                    else {
                        if ($fixtureName -ceq 'PackagedScanCoordinatorFixture.ps1') {
                            $workerArguments += @('-HostedIdentityFixture', '-InstallerInputs', $installerInputsPath)
                            if ($developmentChecks) { $workerArguments += '-DevelopmentChecks' }
                        }
                        $workerOutput = @(& $engine @workerArguments)
                        $workerExit = $LASTEXITCODE
                    }
                    Write-PackageTime "$fixtureName-end"
                    $workerOutput | Write-Host
                    if ($workerExit -ne 0) {
                        throw ('The unpacked scan worker fixture did not execute successfully: ' + $fixtureName)
                    }
                    foreach ($marker in $workerWitnesses[$fixtureName]) {
                        if (@($workerOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                            throw ('Missing or repeated scan worker proof in {0}: {1}' -f $fixtureName, $marker)
                        }
                    }
                }

                $cleanupArguments = @(
                    '-NoLogo'
                    '-NoProfile'
                    '-NonInteractive'
                    '-File'
                    (Join-Path $PSScriptRoot 'PackagedScanWorkerFixture.ps1')
                    '-PackageRoot'
                    $package
                    '-FixtureRoot'
                    (Join-Path $temporaryRoot 'PackagedScanWorkerCleanupFailure')
                    '-CleanupFailure'
                )
                $cleanupOutput = @(& $engine @cleanupArguments)
                $cleanupExit = $LASTEXITCODE
                $cleanupOutput | Write-Host
                $cleanupStateMarker = 'PASS packaged cleanup-pending worker status round-tripped through the detailed coordinator codec'
                if (@($cleanupOutput | Where-Object { $_ -ceq $cleanupStateMarker }).Count -ne 1) {
                    throw 'The worker cleanup-pending codec fixture did not execute exactly once.'
                }
                $marker = 'PASS packaged worker cleanup fault retires the credential and retains capacity'
                if ($cleanupExit -ne 0 -or @($cleanupOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                    throw 'The unpacked scan worker cleanup fault fixture did not execute successfully.'
                }
            }
        }

        if (-not $shortAssessment) {
            if ($case -ceq 'Class') {
                $comparisonFixture = Join-Path $PSScriptRoot 'CompareAccountEvidenceFixture.ps1'
                $comparisonOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $comparisonFixture -RepositoryRoot $package)
                $comparisonExit = $LASTEXITCODE
                $comparisonOutput | Write-Host
                $marker = 'PASS unpacked fixture-backed account evidence-only comparison via Class'
                if ($comparisonExit -ne 0 -or @($comparisonOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                    throw 'The unpacked account evidence-only comparison did not execute successfully.'
                }
            }
            else {
                $readerFixture = Join-Path $PSScriptRoot 'AuthorizedDirectoryReaderFixture.ps1'
                $readerOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $readerFixture -RepositoryRoot $package)
                $readerExit = $LASTEXITCODE
                $readerOutput | Write-Host
                $marker = 'PASS unpacked manifest bounded authorized directory reader'
                if ($readerExit -ne 0 -or @($readerOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                    throw 'The unpacked manifest authorized directory reader did not execute successfully.'
                }
            }

            $computerFixture = Join-Path $PSScriptRoot 'SelectedDisabledComputerFixture.ps1'
            $computerOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $computerFixture -RepositoryRoot $package -Loader $case)
            $computerExit = $LASTEXITCODE
            $computerOutput | Write-Host
            $marker = "PASS unpacked selected disabled computer via $case"
            if ($computerExit -ne 0 -or @($computerOutput | Where-Object { $_ -ceq $marker }).Count -ne 1) {
                throw ('The unpacked selected disabled computer fixture did not execute via ' + $case + '.')
            }
        }
        Assert-UnchangedDistribution $package $case $inventory
        if ($AffectedPackage) { $affectedLoaders += $case }
    }

    if ($null -ne $coordinatorChild -and -not $receivedCoordinator) {
        throw 'Missing coordinator fixture receipt.'
    }
    if ($inventoryHashes.Count -ne 2 -or $inventoryHashes[0] -cne $inventoryHashes[1]) {
        throw 'Independent archives did not produce identical file inventories.'
    }
    if ($FastSmoke) {
        $requiredLoaders = if ($windows) { 'Class,Command' } else { 'Class' }
        if (($smokeLoaders -join ',') -cne $requiredLoaders) { throw 'Missing packaged smoke route.' }
        Write-Host ('PACKAGE_SMOKE_LOADERS=' + $requiredLoaders)
    }
    elseif ($AffectedPackage) {
        $actualLoaders = $affectedLoaders -join ','
        $requiredLoaders = if ($windows) { 'Class,Command' } else { 'Class' }
        if ($actualLoaders -cne $requiredLoaders) { throw 'Missing affected package route.' }
        Write-Host ('PACKAGE_AFFECTED_LOADERS=' + $actualLoaders)
    }
    Write-PackageTime 'verified'
    Write-Host ('PACKAGE_TREE=' + $SourceTree)
    Write-Host ('PACKAGE_FILES=' + $expectedPaths.Count)
    Write-Host ('PACKAGE_INVENTORY_SHA256=' + $inventoryHashes[0])
    Write-Host 'PASS unpacked package inventory matches tracked Git bytes'
    if (-not $windows) {
        Write-Host 'The native manifest smoke case requires Windows.'
    }
}
catch {
    $packageFailure = $_
    throw
}
finally {
    try {
        if ($null -ne $coordinatorChild) {
            # Drain even if a sibling failed. Only the enclosing Windows job owns the suite deadline.
            try {
                if (-not $receivedCoordinator) {
                    $coordinatorChild.Process.StandardInput.Close()
                    $coordinatorChild.Process.WaitForExit()
                    $null = $coordinatorChild.Lines.GetAwaiter().GetResult()
                    $null = $coordinatorChild.Errors.GetAwaiter().GetResult()
                }
            }
            finally { $coordinatorChild.Process.Dispose() }
        }
        if ($brokerScratch) {
            Remove-Item -LiteralPath $brokerScratch -Recurse -Force -ErrorAction Stop
        }
        # Only the coordinator fixture can validate individual Save files before removal.
        $coordinatorRoot = Join-Path $temporaryRoot 'PackagedScanCoordinatorFixture'
        if ([IO.Directory]::Exists($coordinatorRoot)) {
            foreach ($storeName in 'saved', 'limited', 'limitedB', 'background') {
                if ([IO.Directory]::GetFileSystemEntries($coordinatorRoot, $storeName).Length) {
                    throw 'Preserving the unverified report fixture store.'
                }
            }
        }
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction Stop
    }
    catch {
        if ($null -eq $packageFailure) { throw }
        [Console]::Error.WriteLine('Package cleanup also failed: ' + $_.Exception.GetType().Name)
    }
}
