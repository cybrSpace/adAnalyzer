[CmdletBinding()]
param([Parameter(Mandatory)][Reflection.Assembly]$Assembly)

$ErrorActionPreference = 'Stop'
$type = $assembly.GetType('ADAnalyzer.Assessment.CheckpointRetentionCursor', $true)
$static = [Reflection.BindingFlags]'NonPublic,Static'
$instance = [Reflection.BindingFlags]'NonPublic,Instance'
$current = $type.GetMethod('Current', $static)
$select = $type.GetMethod('Select', $instance)
$decode = $type.GetMethod('Decode', $static)
$encode = $type.GetMethod('Encode', $instance)
$advance = $type.GetMethod('Advance', $instance)
$versionProperty = $type.GetProperty('Version', $instance)
$anchorProperty = $type.GetProperty('Anchor', $instance)
$slotProperty = $type.GetProperty('Slot', $instance)

function Assert-Cursor([bool]$Condition, [string]$Failure) {
    if (-not $Condition) {
        throw $Failure
    }
}

function Resolve-Cursor($First, $Second) {
    $objects = [object[]]::new(2)
    if ($null -ne $First) {
        $objects[0] = $First.PSObject.BaseObject
    }
    if ($null -ne $Second) {
        $objects[1] = $Second.PSObject.BaseObject
    }
    $current.Invoke($null, $objects)
}

function Advance-Cursor($Position, [guid]$Anchor) {
    $advance.Invoke($Position.PSObject.BaseObject, [object[]]@($Anchor))
}

function Assert-Position($Cursor, [long]$Version, [guid]$Anchor, [int]$Slot) {
    Assert-Cursor ($versionProperty.GetValue($Cursor.PSObject.BaseObject) -eq $Version -and
        $anchorProperty.GetValue($Cursor.PSObject.BaseObject) -eq $Anchor -and
        $slotProperty.GetValue($Cursor.PSObject.BaseObject) -eq $Slot) 'The cursor recovered a different generation or anchor.'
}

function Select-CursorBatch($Position, [string[]]$Paths, [guid]$Selected, [guid]$Active, [Func[bool]]$Continue) {
    $args = [object[]]::new(5)
    $args[0] = $Paths
    $args[1] = $Selected
    $args[2] = $Active
    $args[3] = [int]64
    $args[4] = $Continue
    $select.Invoke($Position.PSObject.BaseObject, $args)
}

function Encode-Cursor($Position, [byte[]]$Binding) {
    $args = [object[]]::new(1)
    $args[0] = $Binding
    ,($encode.Invoke($Position.PSObject.BaseObject, $args))
}

function Decode-Cursor([byte[]]$Payload, [byte[]]$Binding, [int]$Slot) {
    $args = [object[]]::new(3)
    $args[0] = $Payload
    $args[1] = $Binding
    $args[2] = $Slot
    $decode.Invoke($null, $args)
}

function Assert-InvalidCursor([scriptblock]$Probe) {
    try {
        $null = & $Probe
        throw 'A malformed or incoherent cursor was accepted.'
    }
    catch {
        if ($_.Exception.GetBaseException() -isnot [IO.InvalidDataException]) {
            throw
        }
    }
}

[string[]]$paths = @(
    foreach ($number in 96..1) {
        $number.ToString('x32', [Globalization.CultureInfo]::InvariantCulture) + '.retention'
    }
    'invalid.retention'
    '00000000000000000000000000000010.retention'
    '0000000000000000000000000000001A.retention'
    '00000000000000000000000000000000.retention'
)
[guid[]]$all = @(
    foreach ($number in 1..96) {
        [guid]::ParseExact($number.ToString('x32', [Globalization.CultureInfo]::InvariantCulture), 'N')
    }
)
$selected = $all[2]
$active = $all[51]
$eligible = @($all | Where-Object { $_ -ne $selected -and $_ -ne $active })
$initial = Resolve-Cursor $null $null
Assert-Position $initial 0 ([guid]::Empty) 0
$stable = [Func[bool]]{ $true }
$page = @(Select-CursorBatch $initial $paths $selected $active $stable)
Assert-Cursor ($page.Count -eq 64 -and ($page -join ',') -ceq ($eligible[0..63] -join ',')) (
    'The arbitrary directory order, duplicate, or protected run changed the exact first page.'
)

$cursor = $initial
$visited = [Collections.Generic.List[guid]]::new()
$expected = @($eligible + $eligible[0..5])
while ($visited.Count -lt $expected.Count) {
    $page = @(Select-CursorBatch $cursor $paths $selected $active $stable)
    Assert-Cursor ($page.Count -eq 64) 'The fixed-size selection did not wrap through the eligible corpus.'
    # Model the production four-attempt cap while all earlier busy tickets stay present in the input.
    foreach ($candidate in $page[0..3]) {
        $visited.Add($candidate)
    }
    $cursor = Advance-Cursor $cursor $page[3]
}
Assert-Cursor (($visited -join ',') -ceq ($expected -join ',')) (
    'The persisted examined position skipped, repeated, or starved a ticket beyond the first 64 under the attempt cap.'
)

$state = @{ Visits = 0 }
$interrupted = [Func[bool]]({
    $state.Visits++
    $state.Visits -le 10
}.GetNewClosure())
Assert-Cursor (@(Select-CursorBatch $initial $paths $selected $active $interrupted).Count -eq 0) (
    'An interrupted metadata pass returned a partially ordered page.'
)

[byte[]]$binding = 1..32
[byte[]]$otherStore = 2..33
$one = Advance-Cursor $initial $all[1]
$two = Advance-Cursor $one $all[2]
$three = Advance-Cursor $two $all[3]
$four = Advance-Cursor $three $all[4]
$oneBytes = Encode-Cursor $one $binding
$twoBytes = Encode-Cursor $two $binding
$threeBytes = Encode-Cursor $three $binding
$fourBytes = Encode-Cursor $four $binding
$slotOne = Decode-Cursor $oneBytes $binding 1
$slotZero = Decode-Cursor $twoBytes $binding 0
Assert-Position (Resolve-Cursor $slotZero $slotOne) 2 $all[2] 0
Assert-Position (Resolve-Cursor $slotZero $null) 2 $all[2] 0
Assert-Position (Resolve-Cursor $slotZero (Decode-Cursor $threeBytes $binding 1)) 3 $all[3] 1
Assert-InvalidCursor { Decode-Cursor $oneBytes $binding 0 }
Assert-InvalidCursor { Decode-Cursor $twoBytes $otherStore 0 }
Assert-InvalidCursor { Decode-Cursor ([byte[]]($threeBytes + 0)) $binding 1 }
Assert-InvalidCursor { Resolve-Cursor (Decode-Cursor $fourBytes $binding 0) $slotOne }

$clockType = $Assembly.GetType('ADAnalyzer.Assessment.CheckpointRetention+SweepClock', $true)
$clockConstructor = $clockType.GetConstructor($instance, $null, [type[]]@([Func[DateTimeOffset]]), $null)
$isCurrent = $clockType.GetMethod('IsCurrent', $instance)
$clockState = @{
    Base = [DateTimeOffset]::new(2026, 12, 15, 0, 0, 0, [TimeSpan]::Zero)
    Offset = [TimeSpan]::Zero
    Elapsed = [Diagnostics.Stopwatch]::StartNew()
}
$readClock = [Func[DateTimeOffset]]({
    $clockState.Base + $clockState.Elapsed.Elapsed + $clockState.Offset
}.GetNewClosure())
$clock = $clockConstructor.Invoke([object[]]@($readClock))
Assert-Cursor ($isCurrent.Invoke($clock.PSObject.BaseObject, $null)) 'The retention clock refused a consistent UTC sample.'
$clockState.Offset = [TimeSpan]::FromSeconds(-5)
Assert-Cursor (-not $isCurrent.Invoke($clock.PSObject.BaseObject, $null)) 'The retention clock accepted a backward jump.'
$clockState.Offset = [TimeSpan]::Zero
Assert-Cursor (-not $isCurrent.Invoke($clock.PSObject.BaseObject, $null)) 'An unsafe clock observation allowed maintenance to resume.'
$clock = $clockConstructor.Invoke([object[]]@($readClock))
$clockState.Offset = [TimeSpan]::FromSeconds(5)
Assert-Cursor (-not $isCurrent.Invoke($clock.PSObject.BaseObject, $null)) 'The retention clock accepted a forward jump.'

'PASS packaged checkpoint retention bounded wraparound and unsafe clock refusal'
