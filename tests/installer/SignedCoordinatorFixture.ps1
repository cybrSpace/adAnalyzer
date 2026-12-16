function Get-CoordinatorPackageHash([byte[]]$Bytes) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-', '')
    }
    finally {
        $hash.Dispose()
    }
}

function New-CoordinatorSignedPayload($Inputs, [string]$Directory, [string]$ProviderOverlay) {
    Add-Type -AssemblyName System.IO.Compression
    $path = 'bin/AssessmentHost.ps1'
    $rows = [IO.File]::ReadAllText($Inputs.BaseInventory).Split([char]10)
    $old = @($rows | Where-Object { $_.EndsWith(([char]9 + $path), [StringComparison]::Ordinal) })
    Assert-CoordinatorFixture ($old.Count -eq 1) 'The approved inventory must have one typed worker host.'
    $archivePath = Join-Path $Directory 'payload.zip'
    [IO.File]::Copy($Inputs.Archive, $archivePath)
    $archive = [IO.File]::Open($archivePath, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $zip = [IO.Compression.ZipArchive]::new($archive, [IO.Compression.ZipArchiveMode]::Update, $true)
        try {
            $entry = $zip.GetEntry($path)
            $stream = $entry.Open()
            try {
                $memory = [IO.MemoryStream]::new()
                try {
                    $stream.CopyTo($memory)
                    $original = $memory.ToArray()
                }
                finally {
                    $memory.Dispose()
                }
                $digest = Get-CoordinatorPackageHash $original
                $size = $original.Length.ToString([Globalization.CultureInfo]::InvariantCulture)
                Assert-CoordinatorFixture ($old[0] -ceq ($digest + [char]9 + $size + [char]9 + $path)) (
                    'The worker host bytes differ from the independently approved base inventory.'
                )
                $overlay = $ProviderOverlay + @'

$script:SignedFixtureFactory = (Microsoft.PowerShell.Core\Get-Command New-ADAnalyzerAssessmentInstance -CommandType Function).ScriptBlock
function New-ADAnalyzerAssessmentInstance {
    param($Configuration, [switch]$UseScanWorker, $ReadApproval)

    if ([Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId -ne [ScanCoordinatorFixtureState]::Foreground) {
        foreach ($name in 'Get-ADRootDSE', 'Get-ADUser') {
            $selected = @(Microsoft.PowerShell.Core\Get-Command -Name $name -CommandType Cmdlet -ListImported -All)
            if ($selected.Count -ne 1 -or
                -not [object]::ReferenceEquals($selected[0].ImplementingType.Assembly, [ScanCoordinatorFixtureState]::ExpectedAssembly) -or
                $selected[0].Module.Path -ine [ScanCoordinatorFixtureState]::ExpectedModulePath -or
                $selected[0].ImplementingType.Assembly.Location -ine [ScanCoordinatorFixtureState]::ExpectedModulePath) {
                [ScanCoordinatorFixtureState]::Trace.Enqueue('Installed.AttestationRefused')
                throw 'The signed fixture refused an unapproved worker provider before dispatch.'
            }
        }
        [ScanCoordinatorFixtureState]::Trace.Enqueue('Installed.Attested')
    }

    & $script:SignedFixtureFactory @PSBoundParameters
}
'@
                $extra = [Text.UTF8Encoding]::new($false).GetBytes(("`n" + $overlay))
                $bytes = $original + $extra
                $hash = Get-CoordinatorPackageHash $bytes
                $size = $bytes.Length.ToString([Globalization.CultureInfo]::InvariantCulture)
                $replacement = $hash + [char]9 + $size + [char]9 + $path
                $stream.SetLength(0)
                $stream.Position = 0
                $stream.Write($bytes, 0, $bytes.Length)
            }
            finally {
                $stream.Dispose()
            }
        }
        finally {
            $zip.Dispose()
        }
    }
    finally {
        $archive.Dispose()
    }
    $canonical = ($rows | ForEach-Object { if ($_ -ceq $old[0]) { $replacement } else { $_ } }) -join [char]10
    return , ([Text.UTF8Encoding]::new($false).GetBytes($canonical))
}

function Assert-CoordinatorPackageReadLock([string]$Readme, [bool]$Pinned) {
    $closed = $false
    try {
        $exclusive = [IO.File]::Open($Readme, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        $exclusive.Dispose()
        $closed = $true
    }
    catch [IO.IOException] {
        if (-not $Pinned -or ($_.Exception.GetBaseException().HResult -band 0xffff) -ne 32) { throw }
    }
    Assert-CoordinatorFixture ($closed -eq (-not $Pinned)) 'The signed package custody boundary lost or retained its README lock.'
}

function Wait-SignedCoordinatorSignal([string]$Path, [string]$MissingMessage) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not [IO.File]::Exists($Path)) {
        Assert-CoordinatorFixture ($watch.ElapsedMilliseconds -lt 25000) $MissingMessage
        Start-Sleep -Milliseconds 25
    }
}

function Invoke-SignedCoordinatorBroker([string]$Root, [string]$InputsPath) {
    $inputs = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($InputsPath))
    $inputRoot = [IO.Path]::GetDirectoryName($InputsPath)
    Assert-OwnedFixtureTree $inputRoot
    $suiteRoot = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($inputRoot))
    Assert-CoordinatorFixture ($inputs.Bootstrap -ceq (Join-Path $suiteRoot 'InstallerFixture.dll') -and
        ([IO.File]::GetAttributes($inputs.Bootstrap) -band [IO.FileAttributes]::ReparsePoint) -eq 0) (
        'The signed coordinator fixture requires the owned preflight bootstrap.'
    )
    $dir = [IO.Path]::Combine($Root, 'approved')
    New-CoordinatorDirectory $Root @() $null
    Add-CoordinatorFixturePhase $Root 'signed-root'
    New-CoordinatorDirectory $dir @() $null
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:PSModuleAnalysisCachePath = Join-Path $Root 'analysis'

    $bootstrap = [IO.File]::ReadAllBytes($inputs.Bootstrap)
    Assert-CoordinatorFixture ((Get-CoordinatorPackageHash $bootstrap) -ceq $inputs.BootstrapSha256) (
        'The signed coordinator fixture bootstrap differs from the independently approved build.'
    )
    $library = [Reflection.Assembly]::Load($bootstrap)
    $static = [Reflection.BindingFlags]'Static,NonPublic'
    $inventoryType = $library.GetType('ADAnalyzer.Packaging.PackageInventory', $true)
    $packageType = $library.GetType('ADAnalyzer.Packaging.PinnedPackage', $true)
    $installerType = $library.GetType('ADAnalyzer.Packaging.CurrentUserInstaller', $true)
    $envelope = [IO.File]::ReadAllBytes((Join-Path $inputRoot 'inventory.p7m'))
    $inventory = $inventoryType.GetMethod('VerifySigned').Invoke(
        $null, [object[]]@($envelope, $inputs.SignerSha256, $inputs.InventorySha256)
    )

    $generation = [guid]$inputs.Generation
    $archive = [IO.File]::OpenRead((Join-Path $inputRoot 'payload.zip'))
    try {
        $stage = $installerType.GetMethod('StageInApprovedRoot', $static).Invoke(
            $null, [object[]]@($dir, $inventory, $archive, $generation, $inputs.ProviderSha256)
        )
        try {
            $witness = $stage.Witness
            $installed = $stage.Publish()
        }
        finally {
            $stage.Dispose()
        }
        Assert-CoordinatorFixture ($null -eq $stage.CleanupFailure -and $installed.Generation -eq $generation -and
            $installed.InventorySha256 -ceq $inputs.InventorySha256) (
            'The coordinator fixture did not publish the independently selected generation.'
        )
    }
    finally {
        $archive.Dispose()
    }

    Add-CoordinatorFixturePhase $Root 'signed-published'
    $installedPath = [IO.Path]::Combine($dir, $generation.ToString('N'))
    $readme = Join-Path $installedPath 'README.md'
    Assert-CoordinatorPackageReadLock $readme $false
    $lease = $packageType.GetMethod('OpenApprovedRoot', $static).Invoke(
        $null, [object[]]@($installedPath, $inventory, $inputs.ProviderSha256, $true, $witness.DirectoryIdentity)
    )
    $installedCoordinator = $null
    $installedModule = $null
    try {
        $metadata = $library.GetType('ADAnalyzer.Packaging.ProviderMetadata', $true).GetMethod('Inspect').Invoke(
            $null, [object[]]@($lease, $PSHOME)
        )
        $provider = $packageType.GetField('acceptedAssembly', [Reflection.BindingFlags]'NonPublic,Instance').GetValue($lease)
        $expectedModulePath = Join-Path $installedPath 'lib/Microsoft.ActiveDirectory.Management.dll'
        Assert-CoordinatorFixture ($null -ne $provider -and $provider.Location -ieq $expectedModulePath -and
            $metadata.ModuleVersionId -eq $provider.ManifestModule.ModuleVersionId) (
            'No exact inspected implementing assembly was retained by the signed package.'
        )
        Add-CoordinatorFixturePhase $Root 'signed-metadata'
        [ScanCoordinatorFixtureState]::Foreground = [Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId
        [ScanCoordinatorFixtureState]::ExpectedModulePath = $expectedModulePath
        [ScanCoordinatorFixtureState]::ExpectedAssembly = [Management.Automation.PowerShell].Assembly
        $installedModule = Import-Module -Name $lease.ManifestPath -PassThru -DisableNameChecking
        $route = New-CoordinatorDomainRoute ([guid]$inputs.Route) 2
        Assert-SyntheticTrace ''
        $installedCoordinator = [ADAnalyzer.Assessment.ScanCoordinator]::new()
        $installedCoordinator.RegisterScan($route.Id, $inputs.Operator, $route.Assessment, $route.Plan, $route.Credential)
        $installedCoordinator.StartListening()
        Add-CoordinatorFixturePhase $Root 'signed-listening'
        $store = [ADAnalyzer.Assessment.ScanCoordinator]::StoragePath
        [IO.File]::WriteAllText((Join-Path $Root 'listening'), 'negative')

        $negativeReceipt = Join-Path $store ('complete-' + ([guid]$inputs.Negative).ToString('N') + '.receipt')
        Wait-SignedCoordinatorSignal $negativeReceipt 'The signed broker did not publish its refusal receipt.'
        Add-CoordinatorFixturePhase $Root 'signed-negative-receipt'
        Assert-SyntheticTrace 'Installed.AttestationRefused'
        Assert-CoordinatorFixture ($null -eq $installedCoordinator.GetScanResult([guid]$inputs.Negative)) (
            'Wrong provider identity returned a result before directory I/O.'
        )
        [ScanCoordinatorFixtureState]::ExpectedAssembly = $provider
        [ScanCoordinatorFixtureState]::HoldNextDomainPage()
        [IO.File]::WriteAllText((Join-Path $Root 'positive-ready'), 'positive')
        try {
            Assert-CoordinatorFixture ([ScanCoordinatorFixtureState]::WaitForHeldDomainPage()) (
                'The signed worker did not reach the held approved provider page.'
            )
            Assert-SyntheticTrace 'Installed.AttestationRefused|Installed.Attested|Domain.Identity|Domain.Page1'
            Assert-CoordinatorPackageReadLock $readme $true
        }
        finally {
            [ScanCoordinatorFixtureState]::ReleaseHeldDomainPage()
        }
        $request = [guid]$inputs.Request
        $receiptPath = Join-Path $store ('complete-' + $request.ToString('N') + '.receipt')
        Wait-SignedCoordinatorSignal $receiptPath 'The signed broker did not publish its exact durable receipt.'
        $scan = $installedCoordinator.GetScanResult($request)
        Assert-CoordinatorFixture ($null -ne $scan -and $scan.Status -ceq 'Complete' -and
            $scan.GetDomainEvaluation().Collection.ProviderPageCalls -eq 2) (
            'The admitted installed worker did not settle its complete two-page result.'
        )
        Assert-SyntheticTrace 'Installed.AttestationRefused|Installed.Attested|Domain.Identity|Domain.Page1|Domain.Page2'
        # Keep serving status and replay while the independent client observes the settled result.
        $acknowledgement = Join-Path $Root 'positive-client-observed'
        Wait-SignedCoordinatorSignal $acknowledgement 'The signed broker did not receive its client observation.'
        Assert-CoordinatorFixture ([IO.File]::ReadAllText($acknowledgement) -ceq $request.ToString('D')) (
            'The signed broker received an observation for a different request.'
        )
        Assert-CoordinatorPackageReadLock $readme $true
        $installedCoordinator.Dispose()
        $installedCoordinator = $null
    }
    finally {
        if ($null -ne $installedCoordinator) {
            # A failed close leaves the package held until the process terminates.
            $installedCoordinator.Dispose()
        }
        try {
            if ($null -ne $installedModule) { Remove-Module -ModuleInfo $installedModule }
        }
        finally {
            $lease.Dispose()
        }
    }
    Assert-CoordinatorPackageReadLock $readme $false
    'PASS signed remapped coordinator held the approved package through actual worker settlement'
}
