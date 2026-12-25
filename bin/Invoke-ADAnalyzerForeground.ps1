# Run as a fresh -File process. The trusted synthetic host selects the binding and providers.
[CmdletBinding(PositionalBinding = $false)]
param(
    [Alias('Profile')][string]$ProfileId,
    [string]$WaitSeconds = '1800',
    [switch]$Detail,
    [string]$FailOn,
    [Alias('S')][switch]$Shared,
    [switch]$Save
)

$ErrorActionPreference = 'Stop'
if ($Save -and -not $Shared) {
    [Console]::Error.WriteLine('Save requires -Shared.')
    exit 1
}
$loaded = $false
try {
    $binding = if ($Shared) { 'ADAnalyzer.foreground' } else { 'ADAnalyzer.pilot' }
    $registration = [IO.Path]::Combine([IO.Path]::GetDirectoryName($PSScriptRoot), $binding)
    if (-not $ProfileId -or -not [IO.File]::Exists($registration)) {
        throw 'Missing foreground registration.'
    }
    # Only a fresh, single-use shell can load the client without the rest of the broker.
    $arguments = [Environment]::GetCommandLineArgs()
    $file = [Array]::IndexOf($arguments, '-File')
    if ($file -gt 0 -and $file + 1 -lt $arguments.Length -and
        $arguments -contains '-NoProfile' -and $arguments -notcontains '-NoExit' -and
        [IO.Path]::GetFullPath($arguments[$file + 1]) -eq $PSCommandPath) {
        $client = @{
            LiteralPath = @(
                Join-Path $PSScriptRoot 'CoordinatorPipe.cs'
                Join-Path $PSScriptRoot 'ForegroundClient.cs'
            )
            ErrorAction = 'Stop'
        }
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $client.ReferencedAssemblies = @('System.dll', 'System.Core.dll')
        }
        Microsoft.PowerShell.Utility\Add-Type @client
    }
    else {
        . (Join-Path $PSScriptRoot 'AssessmentHost.ps1')
        Initialize-ADAnalyzerAssessmentTypes
    }
    $loaded = $true
    Write-Verbose 'Foreground client loaded'
    if ($Save) {
        $code = [ADAnalyzer.Assessment.ForegroundPilot]::RunShared(
            $registration, $ProfileId, $WaitSeconds, $Detail.IsPresent, $FailOn, $true
        )
    }
    elseif ($Shared) {
        $code = [ADAnalyzer.Assessment.ForegroundPilot]::RunShared(
            $registration, $ProfileId, $WaitSeconds, $Detail.IsPresent, $FailOn
        )
    }
    else {
        $code = [ADAnalyzer.Assessment.ForegroundPilot]::Run(
            $registration, $ProfileId, $WaitSeconds, $Detail.IsPresent, $FailOn
        )
    }
}
catch {
    # Report only the phase and error category, never the registration or exception text.
    if ($loaded) {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [UnauthorizedAccessException]) {
            Write-Verbose 'Foreground access denied'
        }
        elseif ($cause -is [IO.InvalidDataException]) {
            Write-Verbose 'Foreground invalid data'
        }
    }
    if ($Shared) {
        [Console]::Error.WriteLine('Shared scan unavailable. Check the approved profile, access and options.')
    }
    else {
        [Console]::Error.WriteLine('Foreground pilot unavailable. Verify the registered synthetic profile, owner and options.')
    }
    exit 1
}
exit $code
