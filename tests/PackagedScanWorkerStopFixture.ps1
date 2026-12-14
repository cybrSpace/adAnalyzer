[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot
)

$ErrorActionPreference = 'Stop'
$env:ADPS_LoadDefaultDrive = '0'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
Add-Type -TypeDefinition @'
using System.Threading;
public static class PackagedScanStopProbe
{
    public static readonly ManualResetEventSlim ProviderEntered = new ManualResetEventSlim();
    public static readonly ManualResetEventSlim ReleaseProvider = new ManualResetEventSlim();
    public static readonly ManualResetEventSlim Cleanup = new ManualResetEventSlim();
    public static int IdentityReads;
    public static int UserReads;
    public static int UnexpectedReads;
}
'@

if (Test-Path -LiteralPath $FixtureRoot) {
    throw 'The foreground Stop fixture requires a fresh parent-owned directory.'
}
$root = [IO.Directory]::CreateDirectory($FixtureRoot).FullName
$outer = $null
try {
    foreach ($entry in Get-ChildItem -LiteralPath $PackageRoot -Force) {
        Copy-Item -LiteralPath $entry.FullName -Destination $root -Recurse
    }

    $adapter = Join-Path $root 'bin/AssessmentHost.ps1'
    $fixture = @'

function Get-ADAnalyzerDirectoryCommand {
    param([string]$Name)

    switch -CaseSensitive ($Name) {
        'Get-ADRootDSE' { Get-Command Invoke-ScanStopRootReply -CommandType Function }
        'Get-ADUser' { Get-Command Invoke-ScanStopUserReply -CommandType Function }
        default { Stop-ScanStopAmbientRead }
    }
}

function Stop-ScanStopAmbientRead {
    [PackagedScanStopProbe]::UnexpectedReads++
    throw 'The foreground Stop fixture refused an unrelated directory call.'
}

Set-Alias Get-ADRootDSE Stop-ScanStopAmbientRead -Scope Script
Set-Alias Get-ADUser Stop-ScanStopAmbientRead -Scope Script
Set-Alias Get-ADGroup Stop-ScanStopAmbientRead -Scope Script

function Invoke-ScanStopRootReply {
    [CmdletBinding()]
    param($Server, $Credential, $Properties)

    if ($Server -cne 'dc.fixture.invalid' -or
        $Credential.UserName -cne 'reader@fixture.invalid' -or
        ($Properties -join '|') -cne 'dnsHostName|defaultNamingContext' -or
        $PSBoundParameters.Count -ne 4) {
        Stop-ScanStopAmbientRead
    }
    [PackagedScanStopProbe]::IdentityReads++
    [PackagedScanStopProbe]::ProviderEntered.Set()
    if (-not [PackagedScanStopProbe]::ReleaseProvider.Wait(30000)) {
        throw 'The synthetic identity barrier expired.'
    }
    [pscustomobject]@{
        DnsHostName = 'dc.fixture.invalid'
        DefaultNamingContext = 'DC=fixture,DC=invalid'
    }
}

function Invoke-ScanStopUserReply {
    [CmdletBinding()]
    param($Server, $Credential, $SearchBase, $SearchScope, $LDAPFilter, $Properties, $ResultPageSize, $ResultSetSize)

    [PackagedScanStopProbe]::UserReads++
}

$ExecutionContext.SessionState.Module.OnRemove = { [PackagedScanStopProbe]::Cleanup.Set() }
'@
    [IO.File]::AppendAllText($adapter, $fixture, [Text.UTF8Encoding]::new($false))
    $manifest = Join-Path $root 'ADEnvironment.psd1'
    $outer = [powershell]::Create()
    $null = $outer.AddScript({
        param($Manifest)
        $ErrorActionPreference = 'Stop'
        Import-Module $Manifest -DisableNameChecking
        $profile = @{
            ProfileId = 'worker-stop'
            CheckId = 'worker-stop'
            DirectoryAuthority = 'directory-fixture'
            NamingContext = 'DC=fixture,DC=invalid'
            SourceId = 'source-fixture'
            Server = 'dc.fixture.invalid'
            ReaderViewId = 'reader-fixture'
            ReaderIdentity = 'reader@fixture.invalid'
            ScopeId = 'scope-users'
            SearchBase = 'OU=Users,DC=fixture,DC=invalid'
        }
        $analyzer = New-ADAnalyzer -DirectoryProfile $profile -UseScanWorker
        $credential = [pscredential]::new('reader@fixture.invalid', [Security.SecureString]::new())
        $analyzer.Assessment.Scan($analyzer.Assessment.Plan(), $credential)
    }).AddArgument($manifest)
    $execution = $outer.BeginInvoke()
    if (-not [PackagedScanStopProbe]::ProviderEntered.Wait(25000)) {
        throw ('The foreground worker never reached the synthetic provider. ' + ($outer.Streams.Error -join ' '))
    }

    $stop = $outer.BeginStop($null, $null)
    $prompt = $stop.AsyncWaitHandle.WaitOne(5000)
    $settledEarly = [PackagedScanStopProbe]::Cleanup.IsSet
    [PackagedScanStopProbe]::ReleaseProvider.Set()
    $outer.EndStop($stop)
    $stopped = $false
    try {
        $null = $outer.EndInvoke($execution)
    }
    catch [Management.Automation.PipelineStoppedException] {
        $stopped = $true
    }
    $released = [PackagedScanStopProbe]::Cleanup.Wait(15000)
    if (-not $prompt -or -not $stopped -or $settledEarly -or -not $released -or
        [PackagedScanStopProbe]::IdentityReads -ne 1 -or [PackagedScanStopProbe]::UserReads -ne 0 -or
        [PackagedScanStopProbe]::UnexpectedReads -ne 0) {
        throw 'Foreground Stop, cancellation handoff, or provider cleanup did not preserve the supported boundary.'
    }
    'PASS unpacked package scan worker foreground Stop and provider settlement'
}
finally {
    [PackagedScanStopProbe]::ReleaseProvider.Set()
    if ($null -ne $outer) {
        $outer.Dispose()
    }
}
