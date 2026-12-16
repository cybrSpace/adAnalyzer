[CmdletBinding(DefaultParameterSetName = 'Install', SupportsShouldProcess = $true, PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string]$BootstrapLibrary,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}\z')][string]$BootstrapLibrarySha256,
    [Parameter(Mandatory)][string]$SignedInventory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}\z')][string]$InventorySignerSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}\z')][string]$InventorySha256,
    [Parameter(Mandatory)][guid]$Generation,
    [ValidateSet('CurrentUser', 'AllUsers')][string]$Scope = 'CurrentUser',
    [Parameter(ParameterSetName = 'Install')]
    [Parameter(ParameterSetName = 'Verify')]
    [Parameter(Mandatory, ParameterSetName = 'Provider')]
    [ValidatePattern('^[0-9a-fA-F]{64}\z')][string]$ConfiguredProviderSha256,
    [Parameter(Mandatory, ParameterSetName = 'Provider')][switch]$VerifyProvider,

    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$PackageArchive,
    [Parameter(Mandatory, ParameterSetName = 'Verify')][switch]$VerifyPublished,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(ParameterSetName = 'Provider')]
    [string]$RootIdentity,
    [Parameter(Mandatory, ParameterSetName = 'Verify')]
    [Parameter(ParameterSetName = 'Provider')]
    [string]$DirectoryIdentity
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw [PlatformNotSupportedException]::new('Managed package installation and provider verification require Windows.')
}
if ($Generation -eq [guid]::Empty) {
    throw [ArgumentException]::new('Select a nonempty package generation.', 'Generation')
}

$Scope = if ($Scope -eq 'AllUsers') { 'AllUsers' } else { 'CurrentUser' }
if (($PSCmdlet.ParameterSetName -ceq 'Verify' -and -not $VerifyPublished) -or
    ($PSCmdlet.ParameterSetName -ceq 'Provider' -and -not $VerifyProvider)) {
    throw [ArgumentException]::new('Select the explicit package verification operation.')
}
$hasRootIdentity = $PSBoundParameters.ContainsKey('RootIdentity')
$hasDirectoryIdentity = $PSBoundParameters.ContainsKey('DirectoryIdentity')
$hasPhysicalWitness = $hasRootIdentity -and $hasDirectoryIdentity
if ($PSCmdlet.ParameterSetName -ceq 'Provider') {
    if ($hasRootIdentity -ne $hasDirectoryIdentity) {
        throw [ArgumentException]::new('Select both physical installation identities for witnessed provider verification.')
    }
    if ($hasPhysicalWitness -and ($RootIdentity -cnotmatch '^[0-9A-F]{8}/[0-9A-F]{16}\z' -or
            $DirectoryIdentity -cnotmatch '^[0-9A-F]{8}/[0-9A-F]{16}\z')) {
        throw [ArgumentException]::new('Select exact Windows directory identities for witnessed provider verification.')
    }
    if ($env:ADPS_LoadDefaultDrive -cne '0') {
        throw [InvalidOperationException]::new('Start the verification process with ADPS_LoadDefaultDrive set to 0.')
    }
}

function Open-BootstrapInput {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][long]$MaximumBytes
    )

    if ($Path -cnotmatch '^[A-Za-z]:\\[^:]+\z') {
        throw 'Select an exact absolute local Windows input file.'
    }

    $driveRoot = $Path.Substring(0, 3)
    if ([IO.DriveInfo]::new($driveRoot).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Select a bootstrap input on a fixed local drive.'
    }
    if (-not [string]::Equals([IO.Path]::GetFullPath($Path), $Path, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Select an exact absolute local Windows input file.'
    }

    $component = $driveRoot
    foreach ($name in $Path.Substring($driveRoot.Length).Split('\')) {
        if ([string]::IsNullOrEmpty($name) -or $name.EndsWith('.') -or $name.EndsWith(' ')) {
            throw 'Select an ordinary, unambiguous bootstrap input path.'
        }
        $component = [IO.Path]::Combine($component, $name)
        $attributes = [IO.File]::GetAttributes($component)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($attributes -band [IO.FileAttributes]::Device)) {
            throw 'Bootstrap input paths cannot select reparse points or devices.'
        }
    }
    if ($attributes -band [IO.FileAttributes]::Directory) {
        throw 'Select an ordinary bootstrap input file.'
    }

    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt $MaximumBytes) {
            throw 'The selected bootstrap input has an unsupported size.'
        }
        return $stream
    }
    catch {
        $stream.Dispose()
        throw
    }
}

function Read-BootstrapInput {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][int]$MaximumBytes
    )

    $stream = Open-BootstrapInput -Path $Path -MaximumBytes $MaximumBytes
    try {
        $bytes = [byte[]]::new([int]$stream.Length)
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $count = $stream.Read($bytes, $offset, $bytes.Length - $offset)
            if ($count -eq 0) {
                throw 'The selected bootstrap input ended unexpectedly.'
            }
            $offset += $count
        }
        if ($stream.ReadByte() -ne -1) {
            throw 'The selected bootstrap input length changed.'
        }
        return ,$bytes
    }
    finally {
        $stream.Dispose()
    }
}

if ($PSCmdlet.ParameterSetName -ceq 'Install' -and
    -not $PSCmdlet.ShouldProcess(($Scope + ' generation ' + $Generation.ToString('N')), 'Stage and publish ADAnalyzer')) {
    return
}

[byte[]]$libraryBytes = Read-BootstrapInput -Path $BootstrapLibrary -MaximumBytes (4 * 1024 * 1024)
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $libraryDigest = [BitConverter]::ToString($sha256.ComputeHash($libraryBytes)).Replace('-', '')
}
finally {
    $sha256.Dispose()
}
if (-not [string]::Equals($libraryDigest, $BootstrapLibrarySha256, [StringComparison]::OrdinalIgnoreCase)) {
    throw [UnauthorizedAccessException]::new('The selected bootstrap library differs from its independent approval.')
}

# Load the authenticated captured bytes without resolving the supplied path a second time.
$library = [Reflection.Assembly]::Load($libraryBytes)
$inventoryType = $library.GetType('ADAnalyzer.Packaging.PackageInventory', $true, $false)
$installerType = $library.GetType(('ADAnalyzer.Packaging.' + $Scope + 'Installer'), $true, $false)
$witnessType = $library.GetType('ADAnalyzer.Packaging.InstallWitness', $true, $false)
[byte[]]$inventoryBytes = Read-BootstrapInput -Path $SignedInventory -MaximumBytes (256 * 1024)
$verifyMethod = $inventoryType.GetMethod('VerifySigned', [type[]]@([byte[]], [string], [string]))
$inventory = $verifyMethod.Invoke($null, [object[]]@($inventoryBytes, $InventorySignerSha256, $InventorySha256))
$hasProviderPin = $PSBoundParameters.ContainsKey('ConfiguredProviderSha256')

if ($hasPhysicalWitness) {
    $constructor = $witnessType.GetConstructor([type[]]@([guid], [string], [string], [string]))
    $witness = $constructor.Invoke([object[]]@(
        $Generation, $RootIdentity, $DirectoryIdentity, $InventorySha256.ToUpperInvariant()
    ))
}

if ($PSCmdlet.ParameterSetName -ceq 'Provider') {
    $packageType = $library.GetType('ADAnalyzer.Packaging.PinnedPackage', $true, $false)
    if ($hasPhysicalWitness) {
        $scopeType = $library.GetType('ADAnalyzer.Packaging.InstallationScope', $true, $false)
        $lookupTypes = [type[]]@($scopeType, $inventoryType, $witnessType, [string])
        $lease = $packageType.GetMethod('OpenPublished', $lookupTypes).Invoke(
            $null, [object[]]@([Enum]::Parse($scopeType, $Scope), $inventory, $witness, $ConfiguredProviderSha256)
        )
    }
    else {
        $lookupTypes = [type[]]@($inventoryType, [guid], [string])
        $lease = $packageType.GetMethod(('Open' + $Scope), $lookupTypes).Invoke(
            $null, [object[]]@($inventory, $Generation, $ConfiguredProviderSha256)
        )
    }
    try {
        $metadataType = $library.GetType('ADAnalyzer.Packaging.ProviderMetadata', $true, $false)
        $inspect = $metadataType.GetMethod('Inspect', [type[]]@($packageType, [string]))
        $receipt = $inspect.Invoke($null, [object[]]@($lease, $PSHOME))
        [pscustomobject]@{
            Phase = 'ProviderVerified'
            Scope = $Scope
            Generation = $Generation
            ProviderSha256 = $inventory.ProviderSha256
            AssemblyIdentity = $receipt.AssemblyIdentity
            ModuleVersionId = $receipt.ModuleVersionId
        }
    }
    finally {
        $lease.Dispose()
    }
    return
}

if ($PSCmdlet.ParameterSetName -ceq 'Verify') {
    $types = @($inventoryType, $witnessType)
    $arguments = @($inventory, $witness)
    if ($hasProviderPin) {
        $types += [string]
        $arguments += $ConfiguredProviderSha256
    }
    $receipt = $installerType.GetMethod('VerifyPublished', [type[]]$types).Invoke($null, [object[]]$arguments)
    [pscustomobject]@{ Phase = 'Verified'; Scope = $Scope; Receipt = $receipt }
    return
}

$archive = Open-BootstrapInput -Path $PackageArchive -MaximumBytes (64 * 1024 * 1024)
try {
    $types = @($inventoryType, [IO.Stream], [guid])
    $arguments = @($inventory, $archive, $Generation)
    if ($hasProviderPin) {
        $types += [string]
        $arguments += $ConfiguredProviderSha256
    }
    $stage = $installerType.GetMethod('Stage', [type[]]$types).Invoke($null, [object[]]$arguments)
    try {
        [pscustomobject]@{ Phase = 'Staged'; Scope = $Scope; Witness = $stage.Witness }
        $receipt = $stage.Publish()
        [pscustomobject]@{ Phase = 'Published'; Scope = $Scope; Receipt = $receipt }
    }
    finally {
        $stage.Dispose()
    }
}
finally {
    $archive.Dispose()
}
