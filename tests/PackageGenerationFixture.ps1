[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][ValidateSet('Class', 'Command')][string]$Loader,
    [Parameter(Mandatory)][ValidateSet('Original', 'Changed')][string]$First
)

$ErrorActionPreference = 'Stop'
$env:ADPS_LoadDefaultDrive = '0'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$script:attempts = 0
if (('ADAnalyzer.Assessment.Analyzer' -as [type]) -or (Test-Path -LiteralPath $Root)) {
    throw 'The generation test requires a fresh process and unused scratch path.'
}

function Invoke-SelectedPlan([string]$Path) {
    $module = $null
    try {
        if ($Loader -ceq 'Command') {
            $module = Import-Module -Name (Join-Path $Path 'ADEnvironment.psd1') -PassThru -DisableNameChecking
            $factory = $module.ExportedFunctions['New-ADAnalyzer']
        }
        else {
            . (Join-Path $Path 'bin/ADAnalyzer.ps1')
            $factory = Get-Command New-ADAnalyzer -CommandType Function
        }
        if ($factory.ScriptBlock.File -ine (Join-Path $Path 'bin/AssessmentHost.ps1') -or
            (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
            throw 'The selected package was not loaded in isolation.'
        }
        $definition = New-ADAnalyzerDomainProfile -ProfileId 'generation' -ScopeId 'example.invalid' -ReaderViewId 'test'
        $page = { $script:attempts++; throw 'Plan attempted acquisition.' }
        $instance = & $factory -CatalogProfile $definition -PageSource $page
        $instance.Assessment.Plan()
    }
    finally {
        if ($module) { Remove-Module -ModuleInfo $module -ErrorAction Stop }
    }
}

function Assert-Refusal([string]$Path) {
    try { $null = Invoke-SelectedPlan $Path }
    catch {
        if ($_.Exception.GetBaseException().Message -cne 'The loaded ADAnalyzer engine does not match this package. Start a fresh PowerShell process.') { throw }
        return
    }
    throw 'A changed package returned a plan from a previous generation.'
}

# The runner removes these independent extractions after this process releases the provider.
$original = Join-Path $Root 'original'
$changed = Join-Path $Root 'changed'
$equal = Join-Path $Root 'equal'
foreach ($path in $original, $changed) { Expand-Archive -LiteralPath $Archive -DestinationPath $path }
$marker = 'namespace ADAnalyzer.Assessment { internal static class FixtureGenerationOnly {} }'
[IO.File]::AppendAllText((Join-Path $changed 'bin/AssessmentEngine.cs'), "`n$marker`n", [Text.UTF8Encoding]::new($false))
$selected, $other = if ($First -ceq 'Changed') { $changed, $original } else { $original, $changed }
Copy-Item -LiteralPath $selected -Destination $equal -Recurse
$plan = Invoke-SelectedPlan $selected
$assembly = $plan.GetType().Assembly
if ($plan.ProfileId -cne 'generation' -or $plan.Families.Count -ne 52 -or
    [bool]$assembly.GetType('ADAnalyzer.Assessment.FixtureGenerationOnly') -ne ($First -ceq 'Changed') -or
    (Invoke-SelectedPlan $equal).GetType().Assembly -ne $assembly) {
    throw 'The packaged plan did not use the selected generation.'
}
Assert-Refusal $other
foreach ($name in @(
    'AssessmentEngine.cs', 'AssessmentCatalog.cs', 'AssessmentRules.cs', 'DomainAssessment.cs'
    'AssessmentEvidence.cs', 'AssessmentDocuments.cs', 'AssessmentProgress.cs', 'AssessmentCoordinator.cs'
    'CheckpointProfile.cs', 'LocalFileAdmission.cs', 'ForegroundClient.cs'
)) {
    $inputPath = Join-Path $selected ('bin/' + $name)
    $bytes = [IO.File]::ReadAllBytes($inputPath)
    try {
        [IO.File]::AppendAllText($inputPath, "`n// changed in place`n", [Text.UTF8Encoding]::new($false))
        Assert-Refusal $selected
    }
    finally { [IO.File]::WriteAllBytes($inputPath, $bytes) }
}
if ((Invoke-SelectedPlan $selected).GetType().Assembly -ne $assembly -or $script:attempts -ne 0) {
    throw 'Generation refusal changed the original binding or dispatched a read.'
}
"PASS packaged engine generation $First first via $Loader with identical reuse, changed root and in-place refusal"
