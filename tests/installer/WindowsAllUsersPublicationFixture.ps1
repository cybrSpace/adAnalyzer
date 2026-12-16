[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ApprovedFixtureParent,
    [Parameter(Mandatory)][string]$ExactFixtureArchive,
    [Parameter(Mandatory)][object]$VerifiedInventory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-F]{64}\z')][string]$ExpectedReadmeSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'The remapped ACL and publication fixture requires 64-bit Windows.'
}

$parent = [IO.Path]::GetFullPath($ApprovedFixtureParent)
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$name = [IO.Path]::GetFileName($parent)
if (-not $parent.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase) -or
    $name -cnotmatch '^ADAnalyzer-allusers-acl-fixture-[0-9a-f]{32}$' -or
    [IO.Directory]::EnumerateFileSystemEntries($parent).GetEnumerator().MoveNext()) {
    throw 'Select an approved empty app-only temp directory with the required parent ACL.'
}

function Assert-NativeRefusal {
    param(
        [scriptblock]$Action,
        [type]$ErrorType,
        [string]$Failure
    )

    try {
        $null = & $Action
    }
    catch {
        $current = $_.Exception
        while ($null -ne $current) {
            if ($ErrorType.IsInstanceOfType($current)) {
                return
            }
            $current = $current.InnerException
        }
        throw
    }
    throw $Failure
}

function Assert-NoProvider {
    $instances = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
        $_.GetName().Name -ieq 'Microsoft.ActiveDirectory.Management'
    })
    if ($instances.Count -ne 0) {
        throw 'The remapped signed publication fixture must not load a directory provider.'
    }
}

Assert-NoProvider
$installer = [ADAnalyzer.Packaging.AllUsersInstaller]
$internal = [Reflection.BindingFlags]'Static,NonPublic'
$stageMethod = $installer.GetMethod('StageInApprovedRoot', $internal)
$verifyMethod = $installer.GetMethod('VerifyPublishedInRoot', $internal)
$path = [IO.Path]::Combine($parent, 'ADAnalyzer')
$generation = [guid]::NewGuid()
$providerPin = $VerifiedInventory.ProviderSha256
$archive = [IO.File]::Open($ExactFixtureArchive, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    $stage = $stageMethod.Invoke($null, [object[]]@($path, $VerifiedInventory, $archive, $generation, $providerPin))
    try {
        $witness = $stage.Witness
        $publishedPath = [IO.Path]::Combine($path, $generation.ToString('N'))
        if ([IO.Directory]::Exists($publishedPath)) {
            throw 'The signed generation became visible before the native commit.'
        }
        $installed = $stage.Publish()
    }
    finally {
        $stage.Dispose()
    }

    if ($installed.Generation -ne $generation -or $installed.InventorySha256 -cne $VerifiedInventory.Sha256) {
        throw 'The native publication receipt differs from the independently approved complete release.'
    }
    $null = $verifyMethod.Invoke($null, [object[]]@($path, $VerifiedInventory, $witness, $providerPin))
    Write-Output 'PASS remapped admin staged signed AllUsers package and independently reopened its physical generation'

    $archive.Position = 0
    $other = $stageMethod.Invoke($null, [object[]]@($path, $VerifiedInventory, $archive, $generation, $providerPin))
    try {
        if ($other.Witness.DirectoryIdentity -ceq $witness.DirectoryIdentity) {
            throw 'Distinct same-release stages unexpectedly share a Windows directory identity.'
        }
        $collisionStage = @([IO.Directory]::EnumerateFileSystemEntries($path) | Where-Object {
            [IO.Path]::GetFileName($_) -cmatch '^stage-[a-f0-9]{32}$'
        })
        if ($collisionStage.Count -ne 1 -or -not [IO.Directory]::Exists($collisionStage[0])) {
            throw 'The remapped collision fixture did not find its unique staging path.'
        }
        Assert-NativeRefusal {
            $null = $other.Publish()
        } ([IO.IOException]) 'A same-generation collision replaced an authenticated installation.'
        if (-not [IO.File]::Exists([IO.Path]::Combine($collisionStage[0], 'README.md'))) {
            throw 'The disposal of a submitted stage removed its separate collision evidence.'
        }

        Assert-NativeRefusal {
            $null = $verifyMethod.Invoke($null, [object[]]@($path, $VerifiedInventory, $other.Witness, $providerPin))
        } ([UnauthorizedAccessException]) 'Matching signed bytes authenticated a different stage directory.'
    }
    finally {
        $other.Dispose()
    }
    $null = $verifyMethod.Invoke($null, [object[]]@($path, $VerifiedInventory, $witness, $providerPin))
    Write-Output 'PASS native no-replace collision preserved the accepted directory and ignored identical bytes at another identity'

    Add-Type -Path (Join-Path $PSScriptRoot 'RestrictedReaderProbe.cs') -ErrorAction Stop
    [ADAnalyzer.Packaging.Fixtures.RestrictedReaderProbe]::Verify(
        $publishedPath, [IO.Path]::Combine($publishedPath, 'README.md'), $ExpectedReadmeSha256
    )
    Write-Output 'PASS actual restricted Windows reader token read signed package data and was denied mutation rights'
    Assert-NoProvider
}
finally {
    $archive.Dispose()
}
