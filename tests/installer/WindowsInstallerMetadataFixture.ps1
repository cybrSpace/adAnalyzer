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

function Assert-VerificationRefusal {
    param(
        [string]$Pin,
        [type]$ErrorType,
        [string]$Message
    )

    try {
        $unexpected = Open-RemappedVerificationLease -Pin $Pin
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

$lease = Open-RemappedVerificationLease -Pin $expectedPin
try {
    $provider = $inspect.Invoke($null, [object[]]@($lease, $PSHOME))
    if ($provider.ModuleVersionId -eq [guid]::Empty -or
        -not $provider.AssemblyIdentity.StartsWith('Microsoft.ActiveDirectory.Management,', [StringComparison]::Ordinal)) {
        throw 'The authenticated package did not expose genuine bundled provider metadata.'
    }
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
Write-Output "PASS remapped $Scope selected signed staged provider Cmdlet metadata with no provider calls"
