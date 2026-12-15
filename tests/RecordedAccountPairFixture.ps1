param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$ArtifactId,
    [Parameter(Mandatory)][string]$Digest,
    [Parameter(Mandatory)][string]$Rule,
    [Parameter(Mandatory)][guid]$Subject,
    [Parameter(Mandatory)][guid]$EvaluationId,
    [Parameter(Mandatory)][string]$RecordedReason,
    [ValidateSet('Class', 'Launcher')][string]$Route = 'Class'
)
$ErrorActionPreference = 'Stop'
if ('ADAnalyzer.Assessment.Documents' -as [type]) {
    throw 'Recorded pair report did not start cold.'
}
if ($Route -eq 'Class') {
    . (Join-Path $Root 'bin/ADAnalyzer.ps1')
}
else {
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:ADPS_LoadDefaultDrive = '0'
}
$script:Calls = [Collections.Generic.List[string]]::new()
function Stop-PairCold {
    $script:Calls.Add($MyInvocation.InvocationName)
    throw 'The cold pair report attempted unsupported resolution or acquisition.'
}
foreach ($name in 'Import-Module', 'Get-ADUser', 'Get-ADRootDSE', 'Invoke-WebRequest', 'Resolve-Path', 'New-ADAnalyzerAccountReadPair') {
    Set-Alias $name Stop-PairCold -Scope Script -Force
}
try {
    Get-ADUser
}
catch { }
try {
    Resolve-Path 'fixture-only:unapproved'
}
catch { }
if (($script:Calls -join ',') -cne 'Get-ADUser,Resolve-Path') {
    throw 'The cold pair observer missed its caught negative control.'
}
$script:Calls.Clear()
$expectedEvaluation = $EvaluationId.ToString('D')
if ($EvaluationId -eq [guid]::Empty) {
    throw 'The cold pair fixture requires the original issued evaluation identity.'
}
if ($Route -eq 'Launcher') {
    $selection = @{
        Operation = 'recorded-report'
        ArtifactPath = $Path
        ArtifactId = $ArtifactId
        ArtifactVersion = 'evidence-v1'
        ArtifactSha256 = $Digest
        PassThru = $true
    }
    $output = @(& (Join-Path $Root 'bin/Start-ADAnalyzer.ps1') @selection *>&1)
    if ($LASTEXITCODE -ne 0 -or $output.Count -ne 1 -or $script:Calls.Count) {
        throw 'The cold recorded-report launcher failed or attempted forbidden resolution.'
    }
    $report = $output[0]
    if ($report.RuleId -cne $Rule -or $report.ObjectGuid -ne $Subject -or $report.Execution -cne 'Recorded' -or
        $report.Outcome -cne 'Unknown' -or $report.Coverage -cne 'Limited' -or
        $report.EvidenceSha256 -cne $Digest -or $report.ArtifactId -cne $ArtifactId -or $report.ArtifactVersion -cne 'evidence-v1' -or
        $report.EvaluationId -cne $expectedEvaluation -or $report.Reason -cne 'RecordedDecision' -or
        $report.Uncertainty -cne 'The saved decision did not establish next-logon password-change status in the checked scope.') {
        throw 'The cold Windows launcher did not preserve the exact paired next-logon result and uncertainty.'
    }
    $released = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    $released.Dispose()
    'PASS Windows recorded-report launcher displayed paired next-logon uncertainty'
    return
}
$stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
try {
    $selection = @{
        InputStream = $stream
        SourcePath = $Path
        Sha256 = $Digest
        ArtifactId = $ArtifactId
        ArtifactVersion = 'evidence-v1'
    }
    $opened = Open-ADAnalyzerAccountEvidence @selection
    $report = [ADAnalyzer.Assessment.Reports]::ForOpened($opened)
    if ($report.RuleId -cne $Rule -or $report.ObjectGuid -ne $Subject -or $report.Execution -cne 'Recorded' -or
        $report.Outcome -cne 'Unknown' -or $report.Coverage -cne 'Limited' -or
        $report.EvidenceSha256 -cne $Digest -or $report.ArtifactId -cne $ArtifactId -or $report.ArtifactVersion -cne 'evidence-v1' -or
        $report.EvaluationId -cne $expectedEvaluation -or $report.Reason -cne 'RecordedDecision' -or
        $opened.Evidence.Recorded.Reason -cne $RecordedReason -or
        $stream.SafeFileHandle.IsClosed -or $script:Calls.Count) {
        throw 'The cold pair result changed its exact recorded evidence or borrowed ownership.'
    }
    if ($Rule -ceq 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING' -and
        $report.Uncertainty -cne 'The saved decision did not establish next-logon password-change status in the checked scope.') {
        throw 'The shared-read next-logon outcome lost its specific uncertainty.'
    }
}
finally {
    $stream.Dispose()
}
"PASS cold approved pair artifact displayed $Rule"
