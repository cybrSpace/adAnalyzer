[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][ValidateSet('Manifest', 'Binary')][string]$Mode
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Bundled assembly load evidence requires Windows.'
}
$root = [IO.Path]::GetFullPath($PackageRoot)
$rootDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
if ($rootDrive.DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Bundled assembly load evidence requires an unpacked package on a fixed local drive.'
}

$env:ADPS_LoadDefaultDrive = '0'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
if (Get-Module -ListAvailable -Name ActiveDirectory, GroupPolicy) {
    throw 'System RSAT modules invalidate the bundled assembly test.'
}
$relativePath = 'lib/Microsoft.ActiveDirectory.Management.dll'
$bundle = [IO.FileInfo]::new((Join-Path $root $relativePath))
if (-not $bundle.Exists -or ($bundle.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device))) {
    throw 'The expected bundle is not an ordinary package file.'
}
for ($folder = $bundle.Directory; $null -ne $folder; $folder = $folder.Parent) {
    if (-not $folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The package path must not pass through a reparse point.'
    }
}

$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    # Keep the verified package file open across metadata attribution without sharing writes or deletion.
    $stream = [IO.File]::Open($bundle.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $before = [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '')
        if ($before -ine $ExpectedSha256) {
            throw 'The opened bundle differs from the archive inventory.'
        }
        $name = [Reflection.AssemblyName]::GetAssemblyName($bundle.FullName)
        $assemblies = [AppDomain]::CurrentDomain.GetAssemblies()
        if (@($assemblies | Where-Object { $_.GetName().Name -ieq $name.Name }).Count) {
            throw 'The child already has an assembly with the bundled provider name loaded.'
        }
        if ($Mode -ceq 'Manifest') {
            $manifest = Join-Path $root 'ADEnvironment.psd1'
            $module = Import-Module -Name $manifest -Scope Local -PassThru -WarningAction SilentlyContinue
            $rootCommand = & $module {
                Get-Command -Name Get-ADRootDSE -CommandType Cmdlet -ListImported -ErrorAction Stop
            }
        }
        else {
            $module = Import-Module -Name $bundle.FullName -Scope Local -PassThru -WarningAction SilentlyContinue
            $rootCommand = $module.ExportedCmdlets['Get-ADRootDSE']
        }
        $loaded = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -ieq $name.Name })
        if ($rootCommand -isnot [Management.Automation.CmdletInfo] -or $loaded.Count -ne 1) {
            throw 'The package did not expose one bundled directory command implementation.'
        }
        $implementation = $rootCommand.ImplementingType.Assembly
        $mvid = $implementation.ManifestModule.ModuleVersionId
        if (-not [object]::ReferenceEquals($implementation, $loaded[0]) -or
            $implementation.GetName().FullName -cne $name.FullName -or
            -not $bundle.FullName.Equals([IO.Path]::GetFullPath($implementation.Location), [StringComparison]::OrdinalIgnoreCase) -or
            -not $bundle.FullName.Equals([IO.Path]::GetFullPath($rootCommand.Module.Path), [StringComparison]::OrdinalIgnoreCase) -or
            $mvid -eq [guid]::Empty) {
            throw 'The resolved cmdlet implementation does not identify the verified bundled assembly.'
        }
        if (Get-PSDrive -Name AD -ErrorAction SilentlyContinue) {
            throw 'The loader created a default AD drive despite the inert fixture setting.'
        }
        $stream.Position = 0
        $after = [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '')
        if ($after -cne $before -or (Get-FileHash -LiteralPath $bundle.FullName -Algorithm SHA256).Hash -cne $before) {
            throw 'The package path or opened bundle no longer matches the verified file.'
        }
        $receipt = [ordered]@{
            Mode = $Mode
            Sha256 = $after
            FullName = $implementation.GetName().FullName
            Mvid = $mvid.ToString()
            PowerShellVersion = $PSVersionTable.PSVersion.ToString()
            Edition = $PSVersionTable.PSEdition
        }
        Write-Output ('BUNDLED_AD_LOADER_RECEIPT=' + (ConvertTo-Json -InputObject $receipt -Compress))
    }
    finally {
        $stream.Dispose()
    }
}
finally {
    $sha256.Dispose()
}
