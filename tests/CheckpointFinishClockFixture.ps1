[CmdletBinding()]
param([Parameter(Mandatory)][Reflection.Assembly]$Assembly)

$ErrorActionPreference = 'Stop'
$instance = [Reflection.BindingFlags]'NonPublic,Instance'
$sessionType = $Assembly.GetType('ADAnalyzer.Assessment.CheckpointSession', $true)
$progressType = $Assembly.GetType('ADAnalyzer.Assessment.CheckpointProgressRecord', $true)
$admissionType = $Assembly.GetType('ADAnalyzer.Assessment.CheckpointReceipt', $true)
$receiptType = $Assembly.GetType('ADAnalyzer.Assessment.CheckpointWorkReceipt', $true)
$resultType = $Assembly.GetType('ADAnalyzer.Assessment.AccountResult', $true)
$sessionConstructor = $sessionType.GetConstructors($instance)[0]
$progressConstructor = $progressType.GetConstructor($instance, $null, [type[]]@([guid]), $null)
$admissionConstructor = $admissionType.GetConstructors($instance)[0]
$receiptConstructor = $receiptType.GetConstructors($instance)[0]
$resultConstructor = $resultType.GetConstructors($instance)[0]
$before = $progressType.GetMethod('BeforeDispatch', $instance)
$after = $progressType.GetMethod('AfterDispatch', $instance)
$finish = $sessionType.GetMethod('Finish', $instance)

function New-ClockReceipt([int]$Index, [guid]$AttemptId, $ObservedAt) {
    $subject = [guid]::NewGuid()
    $result = $resultConstructor.Invoke([object[]]@('Unknown', 'ReaderViewUnverified', $subject, $null, $null, $true))
    $receiptConstructor.Invoke([object[]]@(
            $Index, $AttemptId, $subject, $ObservedAt, 'Limited', $false, $false,
            [guid]::NewGuid(), [guid]::NewGuid(), $result
        ))
}

$start = [DateTimeOffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
$preAdmissionOrObservation = 'The checkpoint finish precedes its admission or a settled observation.'
$previousFinishRefusal = 'The checkpoint does not have two settled subjects and a valid finish time.'
$commitBoundary = 'The checkpoint attempt no longer owns its approved store.'
$cases = @(
    @('BeforeAdmission', $start.AddMinutes(3), $start, $start.AddMinutes(1), $start.AddMinutes(2), $preAdmissionOrObservation),
    @('BeforeFirstReceipt', $start, $start.AddMinutes(3), $start.AddMinutes(1), $start.AddMinutes(2), $preAdmissionOrObservation),
    @('BeforeSecondReceipt', $start, $start, $start.AddMinutes(3), $start.AddMinutes(2), $previousFinishRefusal),
    @('AtLatestReceipt', $start, $start.AddMinutes(2), $start.AddMinutes(1),
        $start.AddMinutes(2).ToOffset([TimeSpan]::FromHours(1)), $commitBoundary),
    @('AtAdmissionWithNoObservations', $start, $null, $null, $start, $commitBoundary),
    @('AfterBothReceipts', $start, $start.AddMinutes(1), $start.AddMinutes(2), $start.AddMinutes(3), $commitBoundary)
)

# The closed, non-owning handle detects entry to Advance before any directory or journal can be accessed.
$lease = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]::Zero, $false)
$lease.Dispose()
$failures = [Collections.Generic.List[string]]::new()
foreach ($scenario in $cases) {
    $runId = [guid]::NewGuid()
    $admission = $admissionConstructor.Invoke([object[]]@([guid]::NewGuid(), $runId, $scenario[1]))
    $progress = $progressConstructor.Invoke([object[]]@($runId))
    for ($index = 0; $index -lt 2; $index++) {
        $attemptId = [guid]::NewGuid()
        $receipt = New-ClockReceipt $index $attemptId $scenario[$index + 2]
        $progress = $before.Invoke($progress, [object[]]@($attemptId))
        $progress = $after.Invoke($progress, [object[]]@($receipt))
    }

    $session = $sessionConstructor.Invoke([object[]]@(
            $null, $lease, $null, [byte[]]::new(0), [byte[]]::new(0), $admission, $progress
        ))
    $failure = $null
    try {
        $finish.Invoke($session, [object[]]@($scenario[4]))
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    if ($failure -isnot [InvalidOperationException] -or $failure.Message -cne $scenario[5]) {
        $failures.Add(('{0} reached an unexpected boundary: {1}' -f $scenario[0], $failure.Message))
    }
    $retained = $sessionType.GetProperty('Progress', $instance).GetValue($session)
    if (-not [object]::ReferenceEquals($retained, $progress) -or
        $progressType.GetProperty('Revision', $instance).GetValue($retained) -ne 4 -or
        $null -ne $progressType.GetProperty('FinishedAt', $instance).GetValue($retained)) {
        throw ($scenario[0] + ' changed the unsettled progress record.')
    }
}
if ($failures.Count) {
    throw ($failures -join [Environment]::NewLine)
}
'PASS unpacked checkpoint finish clock before journal publication'
