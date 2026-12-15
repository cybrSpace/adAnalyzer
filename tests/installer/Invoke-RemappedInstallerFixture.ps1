[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('CurrentUser', 'AllUsers')][string]$Scope,
    [Parameter(Mandatory)][ValidateSet('Metadata', 'Preloaded', 'Publication')][string]$Mode,
    [Parameter(Mandatory)][string]$OwnedRoot,
    [Parameter(Mandatory)][string]$FixtureArchive,
    [Parameter(Mandatory)][string]$IndependentInventory,
    [Parameter(Mandatory)][string]$BootstrapLibrary,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{64}\z')][string]$BootstrapSha256,
    [ValidatePattern('^[0-9A-F]{64}\z')][string]$ExpectedReadmeSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'The installer fixture requires a 64-bit Windows process.'
}
if ($Mode -ceq 'Publication' -and ($Scope -cne 'AllUsers' -or -not $ExpectedReadmeSha256)) {
    throw 'The restricted publication fixture requires AllUsers and the independently verified README digest.'
}
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$owned = [IO.Path]::GetFullPath($OwnedRoot)
if (-not $owned.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase) -or
    -not [IO.Directory]::Exists($owned) -or
    ([IO.File]::GetAttributes($owned) -band [IO.FileAttributes]::ReparsePoint) -or
    [IO.Path]::GetFileName($owned) -cnotmatch '^ad package . [0-9a-f]{32}$') {
    throw 'Select the disposable packaged-suite directory.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    if ($Scope -ceq 'AllUsers') {
        if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'The remapped AllUsers fixture requires an already elevated disposable runner process.'
        }
        $admins = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $system = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $users = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null)
        $readerRights = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
            [Security.AccessControl.FileSystemRights]::Synchronize
        $acl.SetOwner($admins)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($admins, $full, $allow))
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($system, $full, $allow))
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, $readerRights, $allow))
    }
    else {
        $acl.SetOwner($identity.User)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity.User, $full, $allow))
    }
}
finally {
    $identity.Dispose()
}

$prefix = if ($Mode -ceq 'Publication') { 'ADAnalyzer-allusers-acl-fixture-' } else { 'ADAnalyzer-managed-fixture-' }
$root = [IO.Path]::Combine($owned, $prefix + [guid]::NewGuid().ToString('N'))
if ($PSVersionTable.PSEdition -ceq 'Desktop') {
    $null = [IO.Directory]::CreateDirectory($root, $acl)
}
else {
    $null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $root)
}
$env:ADPS_LoadDefaultDrive = '0'
$env:PSModuleAnalysisCachePath = [IO.Path]::Combine($owned, [IO.Path]::GetFileName($root) + '.cache')

if ($Mode -cne 'Publication') {
    $arguments = @{
        Scope = $Scope
        ApprovedFixtureRoot = $root
        FixtureArchive = $FixtureArchive
        IndependentInventory = $IndependentInventory
        BootstrapLibrary = $BootstrapLibrary
        BootstrapSha256 = $BootstrapSha256
        TestPreloadedProvider = ($Mode -ceq 'Preloaded')
    }
    & (Join-Path $PSScriptRoot 'WindowsInstallerMetadataFixture.ps1') @arguments
    return
}

$libraryBytes = [IO.File]::ReadAllBytes($BootstrapLibrary)
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $digest = [BitConverter]::ToString($sha256.ComputeHash($libraryBytes)).Replace('-', '')
}
finally {
    $sha256.Dispose()
}
if ($digest -cne $BootstrapSha256) {
    throw 'The publication fixture library differs from its approved build.'
}
$library = [Reflection.Assembly]::Load($libraryBytes)
$payload = [IO.File]::ReadAllBytes($IndependentInventory)
$signed = & (Join-Path $PSScriptRoot 'New-FixtureInventorySignature.ps1') -CanonicalInventory $payload
$inventoryType = $library.GetType('ADAnalyzer.Packaging.PackageInventory', $true)
$inventory = $inventoryType.GetMethod('VerifySigned').Invoke(
    $null, [object[]]@($signed.Envelope, $signed.Signer, $signed.Inventory)
)
$arguments = @{
    ApprovedFixtureParent = $root
    ExactFixtureArchive = $FixtureArchive
    VerifiedInventory = $inventory
    ExpectedReadmeSha256 = $ExpectedReadmeSha256
}
& (Join-Path $PSScriptRoot 'WindowsAllUsersPublicationFixture.ps1') @arguments
