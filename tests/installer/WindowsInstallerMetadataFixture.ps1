[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('CurrentUser', 'AllUsers')][string]$Scope,
    [Parameter(Mandatory)][string]$ApprovedFixtureRoot,
    [Parameter(Mandatory)][string]$FixtureArchive,
    [Parameter(Mandatory)][string]$IndependentInventory,
    [Parameter(Mandatory)][string]$BootstrapLibrary,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{64}\z')][string]$BootstrapSha256,
    [switch]$TestPreloadedProvider
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'The remapped installer metadata fixture requires 64-bit Windows.'
}
if ($env:ADPS_LoadDefaultDrive -cne '0') {
    throw 'Start the isolated fixture process with ADPS_LoadDefaultDrive set to 0.'
}

$root = [IO.Path]::GetFullPath($ApprovedFixtureRoot)
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
if (-not $root.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($root) -cnotmatch '^ADAnalyzer-managed-fixture-[0-9a-f]{32}$' -or
    [IO.Directory]::EnumerateFileSystemEntries($root).GetEnumerator().MoveNext()) {
    throw 'Select a dedicated empty remapped Windows fixture root with the appropriate approved ACL.'
}

function Assert-NoProvider {
    $matches = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
        $_.GetName().Name -ieq 'Microsoft.ActiveDirectory.Management'
    })
    if ($matches.Count -ne 0) {
        throw 'The fixture allowed a provider load before metadata verification.'
    }
}

Assert-NoProvider
$libraryBytes = [IO.File]::ReadAllBytes($BootstrapLibrary)
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $libraryDigest = [BitConverter]::ToString($sha256.ComputeHash($libraryBytes)).Replace('-', '')
}
finally {
    $sha256.Dispose()
}
if ($libraryDigest -cne $BootstrapSha256) {
    throw 'The managed installer fixture library differs from its approved build.'
}

$library = [Reflection.Assembly]::Load($libraryBytes)
$inventoryType = $library.GetType('ADAnalyzer.Packaging.PackageInventory', $true)
$installer = $library.GetType(('ADAnalyzer.Packaging.' + $Scope + 'Installer'), $true)
$packageType = $library.GetType('ADAnalyzer.Packaging.PinnedPackage', $true)
$scopeType = $library.GetType('ADAnalyzer.Packaging.InstallationScope', $true)
$witnessType = $library.GetType('ADAnalyzer.Packaging.InstallWitness', $true)
$selectedScope = [Enum]::Parse($scopeType, $Scope)
$metadataType = $library.GetType('ADAnalyzer.Packaging.ProviderMetadata', $true)
$inventoryBytes = [IO.File]::ReadAllBytes($IndependentInventory)
$signed = & (Join-Path $PSScriptRoot 'New-FixtureInventorySignature.ps1') -CanonicalInventory $inventoryBytes
$inventory = $inventoryType.GetMethod('VerifySigned').Invoke(
    $null, [object[]]@($signed.Envelope, $signed.Signer, $signed.Inventory)
)
$inspect = $metadataType.GetMethod('Inspect', [type[]]@($packageType, [string]))
$internals = [Reflection.BindingFlags]'Static,NonPublic'
$stageMethod = $installer.GetMethod('StageInApprovedRoot', $internals)
$generation = [guid]::NewGuid()
$expectedPin = $inventory.ProviderSha256
$installRoot = if ($Scope -ceq 'AllUsers') { [IO.Path]::Combine($root, 'ADAnalyzer') } else { $root }

function Get-NewOwnedStagePath([string[]]$Existing) {
    $added = @([IO.Directory]::EnumerateFileSystemEntries($installRoot) | Where-Object { $_ -cnotin $Existing })
    if ($added.Count -ne 1 -or [IO.Path]::GetFileName($added[0]) -cnotmatch '^stage-[a-f0-9]{32}$' -or
        -not [IO.Directory]::Exists($added[0])) {
        throw 'The test did not find its one newly created staging directory.'
    }
    $added[0]
}

function Assert-InstallRootEntries([string[]]$Expected) {
    $actual = @([IO.Directory]::EnumerateFileSystemEntries($installRoot))
    if ($actual.Count -ne $Expected.Count -or @($actual | Where-Object { $_ -cnotin $Expected }).Count) {
        throw 'Unsubmitted stage cleanup changed unexpected entries.'
    }
}

$archive = [IO.File]::Open($FixtureArchive, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    $stage = $stageMethod.Invoke($null, [object[]]@($installRoot, $inventory, $archive, $generation, $expectedPin))
    try {
        $witness = $stage.Witness
        $receipt = $stage.Publish()
    }
    finally {
        $stage.Dispose()
    }
}
finally {
    $archive.Dispose()
}
if ($receipt.Generation -ne $generation -or $receipt.InventorySha256 -cne $signed.Inventory) {
    throw 'The metadata fixture did not install exactly the independently approved package.'
}
Assert-NoProvider

function Open-RemappedVerificationLease {
    param([string]$Pin)

    if ($Scope -ceq 'AllUsers') {
        $open = $packageType.GetMethod('OpenApprovedAllUsersRoot', $internals)
        return $open.Invoke($null, [object[]]@(
            $installRoot, $inventory, $generation, $Pin, $true, $witness.RootIdentity, $witness.DirectoryIdentity
        ))
    }

    $packageRoot = [IO.Path]::Combine($installRoot, $generation.ToString('N'))
    $open = $packageType.GetMethod('OpenApprovedRoot', $internals)
    return $open.Invoke($null, [object[]]@($packageRoot, $inventory, $Pin, $true, $witness.DirectoryIdentity))
}

function Open-WitnessedVerificationLease([object]$PublishedWitness, [string]$Pin) {
    $packageType.GetMethod('OpenPublishedRoot', $internals).Invoke(
        $null, [object[]]@($selectedScope, $installRoot, $inventory, $PublishedWitness.PSObject.BaseObject, $Pin)
    )
}

function New-VerificationWitness([guid]$Selected, [string]$RootIdentity, [string]$DirectoryIdentity, [string]$Digest) {
    $constructor = $witnessType.GetConstructor([type[]]@([guid], [string], [string], [string]))
    $constructor.Invoke([object[]]@($Selected, $RootIdentity, $DirectoryIdentity, $Digest))
}

function Assert-VerificationRefusal {
    param(
        [string]$Pin,
        [type]$ErrorType,
        [string]$Message,
        [object]$PublishedWitness
    )

    try {
        $unexpected = if ($null -eq $PublishedWitness) {
            Open-RemappedVerificationLease -Pin $Pin
        }
        else {
            Open-WitnessedVerificationLease $PublishedWitness $Pin
        }
        if ($null -ne $unexpected) {
            $unexpected.Dispose()
        }
    }
    catch {
        $failure = $_.Exception.GetBaseException()
        if ($ErrorType.IsInstanceOfType($failure) -and $failure.Message -ceq $Message) {
            return
        }
        throw
    }
    throw "The verification unexpectedly admitted an input that should fail with: $Message"
}

if ($TestPreloadedProvider) {
    $identity = [Reflection.AssemblyName]::new('Microsoft.ActiveDirectory.Management')
    $access = [Reflection.Emit.AssemblyBuilderAccess]::Run
    $placeholder = if ($PSVersionTable.PSEdition -ceq 'Desktop') {
        [AppDomain]::CurrentDomain.DefineDynamicAssembly($identity, $access)
    }
    else {
        [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($identity, $access)
    }
    $null = $placeholder.DefineDynamicModule('InertFixtureIdentity')
    $reason = 'Use a fresh host without a previously loaded directory provider.'
    Assert-VerificationRefusal $expectedPin ([InvalidOperationException]) $reason
    Assert-VerificationRefusal $expectedPin ([InvalidOperationException]) $reason $witness
    $providers = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
        $_.GetName().Name -ieq $identity.Name
    })
    if ($providers.Count -ne 1 -or -not $providers[0].IsDynamic -or $providers[0].FullName -cne $placeholder.FullName) {
        throw 'The preloaded-provider control selected more than its inert metadata.'
    }
    Write-Output "PASS remapped $Scope refused an inert preloaded provider before package load"
    return
}

$installedRoot = [IO.Path]::Combine($installRoot, $generation.ToString('N'))
$lookalike = [IO.Path]::Combine($installRoot, 'stage-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($lookalike)
$sentinel = [IO.Path]::Combine($lookalike, 'foreign.txt')
[IO.File]::WriteAllText($sentinel, 'unrelated fixture data')
$existing = @([IO.Directory]::EnumerateFileSystemEntries($installRoot))
$archive = [IO.File]::Open($FixtureArchive, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    $discardedGeneration = [guid]::NewGuid()
    $discarded = $stageMethod.Invoke($null, [object[]]@($installRoot, $inventory, $archive, $discardedGeneration, $expectedPin))
    try {
        $discardedPath = Get-NewOwnedStagePath $existing
        $originalReadme = [IO.Path]::Combine($discardedPath, 'README.md')
        $movedReadme = [IO.Path]::Combine($discardedPath, 'moved_README.md')
        $stillOwned = $false
        try {
            [IO.File]::Move($originalReadme, $movedReadme)
        }
        catch {
            $stillOwned = $_.Exception.GetBaseException() -is [IO.IOException]
        }
        if (-not $stillOwned -or -not [IO.File]::Exists($originalReadme) -or [IO.File]::Exists($movedReadme)) {
            throw 'An owned staged file could leave its exact name before disposal.'
        }
        if ([IO.Directory]::Exists([IO.Path]::Combine($installRoot, $discardedGeneration.ToString('N')))) {
            throw 'Disposal evidence included a published generation.'
        }
    }
    finally {
        $discarded.Dispose()
    }
    $discarded.Dispose()
    if ($null -ne $discarded.CleanupFailure -or [IO.Directory]::Exists($discardedPath) -or
        -not [IO.Directory]::Exists($installedRoot) -or
        [IO.File]::ReadAllText($sentinel) -cne 'unrelated fixture data') {
        throw 'Disposal lost the accepted package or the foreign sibling, or retained its own unsubmitted directory.'
    }
    Assert-InstallRootEntries $existing

    $archive.Position = 0
    $changed = $stageMethod.Invoke($null, [object[]]@($installRoot, $inventory, $archive, [guid]::NewGuid(), $expectedPin))
    $retained = $null
    $expectedPrimary = [IO.InvalidDataException]::new('Fixture caller operation failed.')
    $primary = $null
    try {
        try {
            $retained = Get-NewOwnedStagePath $existing
            $extra = [IO.Path]::Combine($retained, 'foreign.txt')
            [IO.File]::WriteAllText($extra, 'foreign content in unsubmitted stage')
            throw $expectedPrimary
        }
        finally {
            $changed.Dispose()
        }
    }
    catch {
        $primary = $_.Exception.GetBaseException()
    }
    $refusal = $changed.CleanupFailure
    $changed.Dispose()
    if (-not [object]::ReferenceEquals($primary, $expectedPrimary) -or
        -not [object]::ReferenceEquals($refusal, $changed.CleanupFailure) -or
        $refusal -isnot [UnauthorizedAccessException] -or
        $refusal.Message -cne 'The unsubmitted package stage contains an unowned object.' -or
        [IO.File]::ReadAllText($extra) -cne 'foreign content in unsubmitted stage') {
        throw 'Stage cleanup did not preserve the separate unowned object.'
    }
    foreach ($path in $inventory.Paths()) {
        if (-not [IO.File]::Exists([IO.Path]::Combine($retained, $path))) {
            throw 'The unowned-object refusal deleted an original staged file.'
        }
    }
    Assert-InstallRootEntries ($existing + $retained)

    $archive.Position = 0
    $tampered = [IO.MemoryStream]::new()
    try {
        $archive.CopyTo($tampered)
        $tampered.Position = 0
        $zip = [IO.Compression.ZipArchive]::new($tampered, [IO.Compression.ZipArchiveMode]::Update, $true)
        try {
            $entry = $zip.GetEntry('README.md').Open()
            try {
                $first = $entry.ReadByte()
                if ($first -lt 0) {
                    throw 'The package README fixture cannot be empty.'
                }
                $entry.Position = 0
                $entry.WriteByte($first -bxor 1)
            }
            finally {
                $entry.Dispose()
            }
        }
        finally {
            $zip.Dispose()
        }

        $tampered.Position = 0
        $failure = $null
        try {
            $unexpected = $stageMethod.Invoke($null, [object[]]@($installRoot, $inventory, $tampered, [guid]::NewGuid(), $expectedPin))
            $unexpected.Dispose()
        }
        catch {
            $failure = $_.Exception.GetBaseException()
        }
        if ($failure -isnot [IO.InvalidDataException] -or
            $failure.Message -cne 'A package file differs from the signed inventory.') {
            throw 'An archive-content failure lost its original staging diagnostic.'
        }
        Assert-InstallRootEntries ($existing + $retained)
    }
    finally {
        $tampered.Dispose()
    }
}
finally {
    $archive.Dispose()
}
Assert-NoProvider
Write-Output "PASS remapped $Scope discarded only the owned unsubmitted stage and kept the primary staging failure"

$replacement = if ($expectedPin[0] -ceq '0') { '1' } else { '0' }
$wrongPin = $replacement + $expectedPin.Substring(1)
$reason = 'The configured provider pin differs from the approved release.'
Assert-VerificationRefusal $wrongPin ([UnauthorizedAccessException]) $reason
Assert-NoProvider
Write-Output "PASS remapped $Scope wrong configured provider digest refused before any provider load"

$providerFile = [IO.Path]::Combine($installRoot, $generation.ToString('N'), 'lib', 'Microsoft.ActiveDirectory.Management.dll')
$approvedBytes = [IO.File]::ReadAllBytes($providerFile)
$substitute = [byte[]]$approvedBytes.Clone()
$substitute[0] = $substitute[0] -bxor 1
try {
    [IO.File]::WriteAllBytes($providerFile, $substitute)
    $reason = 'A package file differs from the signed inventory.'
    Assert-VerificationRefusal $expectedPin ([IO.InvalidDataException]) $reason
    Assert-NoProvider
}
finally {
    [IO.File]::WriteAllBytes($providerFile, $approvedBytes)
}
Write-Output "PASS remapped $Scope refused altered provider bytes before package load"

# Both generations come from the identical independently signed inventory and archive.
$copyGeneration = [guid]::NewGuid()
$copyArchive = [IO.File]::OpenRead($FixtureArchive)
try {
    $copyStage = $stageMethod.Invoke($null, [object[]]@($installRoot, $inventory, $copyArchive, $copyGeneration, $expectedPin))
    try {
        $copyWitness = $copyStage.Witness
        $copyReceipt = $copyStage.Publish()
    }
    finally {
        $copyStage.Dispose()
    }
}
finally {
    $copyArchive.Dispose()
}
if ($copyReceipt.Generation -ne $copyGeneration -or $copyReceipt.InventorySha256 -cne $receipt.InventorySha256 -or
    $copyWitness.RootIdentity -cne $witness.RootIdentity -or $copyWitness.DirectoryIdentity -ceq $witness.DirectoryIdentity) {
    throw 'The copied-generation control did not preserve the release at a different physical identity.'
}

# The same inventory can exist twice. Verify which tree is actually held without
# treating either explicit selection as an active-generation decision.
function Assert-ReadmePin([guid]$Selected, [bool]$Held) {
    $path = [IO.Path]::Combine($installRoot, $Selected.ToString('N'), 'README.md')
    try {
        $handle = [IO.File]::Open($path, 'Open', 'Read', 'None')
        $handle.Dispose()
    }
    catch [IO.IOException] {
        if ($Held -and ($_.Exception.GetBaseException().HResult -band 0xffff) -eq 32) { return }
        throw
    }
    if ($Held) { throw 'The selected generation lost its inventory lock.' }
}
function Assert-SelectedGeneration($Selected) {
    $other = if ($selected.Generation -eq $generation) { $copyGeneration } else { $generation }
    $pinned = Open-WitnessedVerificationLease $selected $expectedPin
    try {
        if ($pinned.ManifestPath -cne [IO.Path]::Combine($installRoot, $selected.Generation.ToString('N'), 'ADEnvironment.psd1')) {
            throw 'The installed selection did not keep its witnessed generation.'
        }
        Assert-ReadmePin $selected.Generation $true
        Assert-ReadmePin $other $false
    }
    finally { $pinned.Dispose() }
    Assert-ReadmePin $selected.Generation $false
    Assert-NoProvider
}
Assert-SelectedGeneration $witness
Assert-SelectedGeneration $copyWitness

# A damaged successor must fail its own selection and leave the earlier package independently usable.
$copyFile = [IO.Path]::Combine($installRoot, $copyGeneration.ToString('N'), 'README.md')
$originalCopy = [IO.File]::ReadAllBytes($copyFile)
$changedCopy = $originalCopy.Clone()
$changedCopy[0] = $changedCopy[0] -bxor 1
try {
    [IO.File]::WriteAllBytes($copyFile, $changedCopy)
    Assert-VerificationRefusal $expectedPin ([IO.InvalidDataException]) (
        'A package file differs from the signed inventory.'
    ) $copyWitness
    Assert-ReadmePin $copyGeneration $false
    Assert-SelectedGeneration $witness
}
finally {
    [IO.File]::WriteAllBytes($copyFile, $originalCopy)
}
Assert-SelectedGeneration $copyWitness
Assert-SelectedGeneration $witness
Write-Output "PASS remapped $Scope explicitly selected each generation and reopened the first with independent custody"

$wrongRoot = New-VerificationWitness $generation $copyWitness.DirectoryIdentity $witness.DirectoryIdentity $signed.Inventory
$copiedDirectory = New-VerificationWitness $copyGeneration $witness.RootIdentity $witness.DirectoryIdentity $signed.Inventory
$releasePrefix = if ($signed.Inventory[0] -ceq '0') { '1' } else { '0' }
$unapprovedInventory = $releasePrefix + $signed.Inventory.Substring(1)
$wrongRelease = New-VerificationWitness $generation $witness.RootIdentity $witness.DirectoryIdentity $unapprovedInventory
Assert-VerificationRefusal $expectedPin ([UnauthorizedAccessException]) (
    'The staged release differs from the independently approved inventory.'
) $wrongRelease
Assert-VerificationRefusal $wrongPin ([UnauthorizedAccessException]) (
    'The configured provider pin differs from the approved release.'
) $wrongRoot
Assert-VerificationRefusal $expectedPin ([UnauthorizedAccessException]) (
    'The selected installation root differs from the staged root.'
) $wrongRoot
Assert-VerificationRefusal $expectedPin ([UnauthorizedAccessException]) (
    'The installed directory differs from the staged object.'
) $copiedDirectory
Assert-NoProvider

$launcher = Join-Path ([IO.Path]::GetDirectoryName($BootstrapLibrary)) 'installer source/installer/Install-ADAnalyzer.ps1'
$missing = Join-Path $root 'preflight-must-not-open'
$cliInputs = @{
    Scope = $Scope
    BootstrapLibrary = $missing
    BootstrapLibrarySha256 = $BootstrapSha256
    SignedInventory = $missing
    InventorySignerSha256 = $signed.Signer
    InventorySha256 = $signed.Inventory
    Generation = $generation
    ConfiguredProviderSha256 = $expectedPin
}
$cliCases = @(
    @{ Arguments = @{ RootIdentity = $witness.RootIdentity }; Message =
        'Select both physical installation identities for witnessed provider verification.' }
    @{ Arguments = @{ DirectoryIdentity = $witness.DirectoryIdentity }; Message =
        'Select both physical installation identities for witnessed provider verification.' }
    @{ Arguments = @{ RootIdentity = 'invalid'; DirectoryIdentity = $witness.DirectoryIdentity }; Message =
        'Select exact Windows directory identities for witnessed provider verification.' }
)
foreach ($case in $cliCases) {
    $arguments = $case.Arguments
    $failure = $null
    try {
        $null = & $launcher @cliInputs @arguments -VerifyProvider
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    if ($failure -isnot [ArgumentException] -or $failure.Message -cne $case.Message -or [IO.File]::Exists($missing)) {
        throw 'The installer CLI did not reject an incomplete or invalid witness before opening input.'
    }
    Assert-NoProvider
}

# Existing published verification and the unwitnessed lease remain separate from metadata inspection.
$verify = $installer.GetMethod('VerifyPublishedInRoot', $internals)
if ($Scope -ceq 'AllUsers') {
    $existingReceipt = $verify.Invoke($null, [object[]]@($installRoot, $inventory, $witness, $expectedPin))
}
else {
    $profileType = $library.GetType('ADAnalyzer.Packaging.Windows.CheckpointProfile', $true)
    $profile = $profileType.GetConstructor([type[]]@([string])).Invoke([object[]]@($installRoot))
    $openRoot = $profileType.GetMethod('Open', [Reflection.BindingFlags]'NonPublic,Instance')
    $opened = $openRoot.Invoke($profile, @())
    try {
        $existingReceipt = $verify.Invoke($null, [object[]]@($opened, $inventory, $witness, $expectedPin))
    }
    finally {
        $opened.Dispose()
    }
}
if ($existingReceipt.Generation -ne $generation -or $existingReceipt.InventorySha256 -cne $signed.Inventory) {
    throw 'The existing published-witness verification changed while adding provider attestation.'
}
Assert-NoProvider
$ordinaryLease = Open-RemappedVerificationLease -Pin $expectedPin
try {
    Assert-NoProvider
}
finally {
    $ordinaryLease.Dispose()
}
Write-Output "PASS remapped $Scope refused wrong or copied published witnesses before provider load"

# Resolve through the package itself without invoking a provider. This exercises the
# loader and pin in two runspaces. The managed worker has a separate fixture.
$resolve = {
    param([string]$Manifest)
    $ErrorActionPreference = 'Stop'
    if ($env:ADPS_LoadDefaultDrive -cne '0') { throw 'Unexpected drive policy.' }
    $module = Microsoft.PowerShell.Core\Import-Module -Name $Manifest -Scope Local -PassThru -DisableNameChecking
    try {
        foreach ($drive in Microsoft.PowerShell.Management\Get-PSDrive) {
            if ($drive.Name -ieq 'AD') { throw 'A local metadata check may not create an AD drive.' }
        }
        & $module {
            foreach ($name in 'Get-ADRootDSE', 'Get-ADUser') {
                $selected = @(Get-ADAnalyzerDirectoryCommand -Name $name)
                if ($selected.Count -ne 1 -or $selected[0].Name -cne $name) {
                    throw 'The package did not resolve exactly the selected command.'
                }
                $selected[0]
            }
        }
    }
    finally { Microsoft.PowerShell.Core\Remove-Module -ModuleInfo $module }
}

function Assert-ComponentRefusal($Package, [Reflection.Assembly]$Assembly, [string]$ModulePath, [type]$Cause) {
    try { $Package.AttestImplementation($Assembly, $ModulePath) }
    catch {
        if ($_.Exception.GetBaseException().GetType() -eq $Cause) { return }
        throw
    }
    throw 'The package accepted a mismatched or released implementation.'
}

$lease = Open-WitnessedVerificationLease $witness $expectedPin
try {
    $provider = $inspect.Invoke($null, [object[]]@($lease, $PSHOME))
    if ($provider.ModuleVersionId -eq [guid]::Empty -or
        -not $provider.AssemblyIdentity.StartsWith('Microsoft.ActiveDirectory.Management,', [StringComparison]::Ordinal)) {
        throw 'The authenticated package did not expose genuine bundled provider metadata.'
    }
    $caller = @(& $resolve $lease.ManifestPath)
    $runspace = $metadataType.GetMethod('CreateInspectionRunspace', $internals).Invoke($null, [object[]]@($PSHOME))
    try {
        $runspace.Open()
        $shell = [Management.Automation.PowerShell]::Create()
        try {
            $shell.Runspace = $runspace
            $null = $shell.AddScript($resolve.ToString()).AddArgument($lease.ManifestPath)
            $fresh = @($shell.Invoke())
            if ($shell.HadErrors -or $caller.Count -ne 2 -or $fresh.Count -ne 2) {
                throw 'The remapped resolver did not return both commands in each runspace.'
            }
            $implementation = $caller[0].ImplementingType.Assembly
            foreach ($command in ($caller + $fresh)) {
                if ($command -isnot [Management.Automation.CmdletInfo] -or
                    -not [object]::ReferenceEquals($implementation, $command.ImplementingType.Assembly) -or
                    $command.Module.Path -ine $providerFile -or $implementation.Location -ine $providerFile -or
                    $implementation.ManifestModule.ModuleVersionId -ne $provider.ModuleVersionId) {
                    throw 'A remapped resolver lost its approved implementation.'
                }
            }
            # A matching library alone cannot make a duplicate selection valid.
            try {
                $lease.AttestCommands($fresh[0], $fresh[0])
                throw 'The package accepted the same command twice.'
            }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause.GetType() -ne [InvalidOperationException] -or
                    $cause.Message -cne 'The package returned unexpected directory metadata.') { throw }
            }
            $lease.AttestCommands($caller[0], $caller[1])
            $lease.AttestCommands($fresh[0], $fresh[1])
        }
        finally { $shell.Dispose() }
    }
    finally { $runspace.Dispose() }
    $sibling = [IO.Path]::Combine($installRoot, $copyGeneration.ToString('N'), 'lib', 'Microsoft.ActiveDirectory.Management.dll')
    Assert-ComponentRefusal $lease $implementation $sibling ([InvalidOperationException])
    Assert-ComponentRefusal $lease ([Management.Automation.PowerShell].Assembly) $providerFile ([InvalidOperationException])
    $lease.AttestImplementation($implementation, $providerFile)
    $loadedReceipt = [ordered]@{
        Scope = $Scope
        Route = 'RemappedWindowsFixture'
        Generation = $generation
        Sha256 = $expectedPin
        Mvid = $provider.ModuleVersionId.ToString()
        FullName = $provider.AssemblyIdentity
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        Edition = $PSVersionTable.PSEdition
    }
    Write-Output ('BUNDLED_AD_INSTALLER_RECEIPT=' + (ConvertTo-Json -InputObject $loadedReceipt -Compress))
}
finally {
    $lease.Dispose()
}
Assert-ComponentRefusal $lease $implementation $providerFile ([ObjectDisposedException])
Write-Output "PASS remapped $Scope pinned caller and fresh resolver refused wrong implementations and released custody"
Write-Output "PASS remapped $Scope selected signed staged provider Cmdlet metadata with no provider calls"
Write-Output "PASS remapped $Scope attested provider metadata under the exact held published witness"
