# Run as a fresh -File process. The trusted synthetic host selects the binding and providers.
[CmdletBinding(PositionalBinding = $false)]
param(
    [Alias('Profile')][string]$ProfileId,
    [string]$WaitSeconds = '1800',
    [switch]$Detail,
    [string]$FailOn
)

$ErrorActionPreference = 'Stop'
$loaded = $false
try {
    $registration = [IO.Path]::Combine([IO.Path]::GetDirectoryName($PSScriptRoot), 'ADAnalyzer.pilot')
    if (-not $ProfileId -or -not [IO.File]::Exists($registration)) {
        throw 'Missing pilot registration.'
    }
    . (Join-Path $PSScriptRoot 'AssessmentHost.ps1')
    Initialize-ADAnalyzerAssessmentTypes
    $loaded = $true
    Write-Verbose 'Foreground client loaded'
    $code = [ADAnalyzer.Assessment.ForegroundPilot]::Run(
        $registration, $ProfileId, $WaitSeconds, $Detail.IsPresent, $FailOn
    )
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
    [Console]::Error.WriteLine('Foreground pilot unavailable. Verify the registered synthetic profile, owner and options.')
    exit 1
}
exit $code
