[CmdletBinding()]
param(
    [string]$SourceDirectory = $PSScriptRoot,
    [Parameter(Mandatory)][string]$OutputLibrary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$SourceDirectory = [IO.Path]::GetFullPath($SourceDirectory)
$OutputLibrary = [IO.Path]::GetFullPath($OutputLibrary)
if ([IO.File]::Exists($OutputLibrary) -or [IO.Directory]::Exists($OutputLibrary)) {
    throw 'Select a new output path in the owned build directory.'
}

$sourcePaths = @(
    'PackageInventory.cs'
    'PackageTarget.cs'
    'PackageStagingDirectory.cs'
    'CurrentUserInstaller.cs'
    'AllUsersInstaller.cs'
    'AllUsersPackageDirectory.cs'
    'ProviderMetadata.cs'
) | ForEach-Object { [IO.Path]::Combine($SourceDirectory, $_) }
$sourcePaths += [IO.Path]::Combine([IO.Path]::GetDirectoryName($SourceDirectory), 'bin', 'CheckpointProfile.cs')
$automation = [Management.Automation.PowerShell].Assembly.Location

if ($PSVersionTable.PSEdition -ceq 'Desktop') {
    $parameters = [CodeDom.Compiler.CompilerParameters]::new()
    $parameters.CompilerOptions = '/define:ADANALYZER_INSTALLER /langversion:5'
    $parameters.OutputAssembly = $OutputLibrary
    $parameters.GenerateExecutable = $false
    $parameters.GenerateInMemory = $false
    $parameters.TreatWarningsAsErrors = $true
    foreach ($reference in 'System.dll', 'System.Core.dll', 'System.Security.dll', 'System.IO.Compression.dll', $automation) {
        [void]$parameters.ReferencedAssemblies.Add($reference)
    }
    $provider = [Microsoft.CSharp.CSharpCodeProvider]::new()
    try {
        $build = $provider.CompileAssemblyFromFile($parameters, [string[]]$sourcePaths)
        if ($build.Errors.HasErrors) {
            throw (($build.Errors | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine)
        }
    }
    finally {
        $provider.Dispose()
    }
}
else {
    $references = @([IO.Directory]::EnumerateFiles([IO.Path]::Combine($PSHOME, 'ref'), '*.dll'))
    $references += @([IO.Path]::Combine($PSHOME, 'System.Security.Cryptography.Pkcs.dll'), $automation)
    Microsoft.PowerShell.Utility\Add-Type -LiteralPath $sourcePaths -OutputAssembly $OutputLibrary `
        -ReferencedAssemblies $references -CompilerOptions @('/define:ADANALYZER_INSTALLER', '/langversion:5')
}

$stream = [IO.File]::OpenRead($OutputLibrary)
$hash = [Security.Cryptography.SHA256]::Create()
try {
    [pscustomobject]@{
        File = $OutputLibrary
        Sha256 = [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-', '')
        Edition = $PSVersionTable.PSEdition
        Engine = $PSVersionTable.PSVersion.ToString()
        Architecture = if ([Environment]::Is64BitProcess) { '64-bit' } else { '32-bit' }
    }
}
finally {
    $hash.Dispose()
    $stream.Dispose()
}
