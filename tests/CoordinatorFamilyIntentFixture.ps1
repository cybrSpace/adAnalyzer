[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$package = (Resolve-Path -LiteralPath $PackageRoot).Path
# This fixture exercises pure intent compilation. The protected broker fixture owns Windows custody.
. (Join-Path $package 'bin/ADAnalyzer.ps1')
Initialize-ADAnalyzerAssessmentTypes

function Assert-Intent([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function New-DomainDefinition {
    @{
        ProfileId = 'domain-coordinator-fixture-v1'
        Scope = 'Domain'
        ScopeId = 'fixture-scope'
        DirectoryAuthority = 'fixture-authority'
        NamingContext = 'DC=fixture,DC=invalid'
        SourceId = 'fixture-source'
        Server = 'dc.fixture.invalid'
        ReaderViewId = 'fixture-view'
        ReaderIdentity = 'reader@fixture.invalid'
        SearchBase = 'DC=fixture,DC=invalid'
        PageSize = 1
        MaximumPages = 2
        Checks = @(
            @{ CheckId = 'expiry'; RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'; AllowPasswordNeverExpires = $false }
            @{ CheckId = 'required'; RuleId = 'ACCOUNT.PASSWORD_NOT_REQUIRED' }
        )
    }
}

$script:ProviderAttempts = 0
$reader = [Func[object, string]] {
    $script:ProviderAttempts++
    throw 'An inert Plan invoked the reader selector.'
}
$identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
    $script:ProviderAttempts++
    throw 'The inert coordinator digest fixture reached identity acquisition.'
}
$users = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
    $script:ProviderAttempts++
    throw 'The inert coordinator digest fixture reached page acquisition.'
}
function New-WorkerOps([Collections.IDictionary]$Definition) {
    $profile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($Definition)
    [ADAnalyzer.Assessment.Analyzer]::CreatePackagedWorker(
        $profile, $reader, $identity, $users, (Join-Path $package 'ADEnvironment.psd1'), $null, $null
    ).Assessment
}

$private = [Reflection.BindingFlags]'NonPublic, Instance'
$coordinatorType = [ADAnalyzer.Assessment.ScanCoordinator]
$routeType = $coordinatorType.GetNestedType('Route', [Reflection.BindingFlags]::NonPublic)
$method = $routeType.GetMethod('Fingerprint', $private)
$requestType = $coordinatorType.Assembly.GetType('ADAnalyzer.Assessment.CoordinatorRequest', $true)
$requestMatch = $requestType.GetMethod('Matches', $private)
function Get-RouteDigest([hashtable]$Fields) {
    # Bypass native SID and custody only. Invoke the exact pure method the real constructor calls.
    $route = [Runtime.Serialization.FormatterServices]::GetUninitializedObject($routeType)
    foreach ($fieldName in $Fields.Keys) {
        $routeType.GetField($fieldName, $private).SetValue($route, $Fields[$fieldName])
    }
    ([BitConverter]::ToString([byte[]]$method.Invoke($route, @()))).Replace('-', '')
}

$legacy = New-DomainDefinition
foreach ($name in 'Scope', 'Checks', 'PageSize', 'MaximumPages') { $legacy.Remove($name) }
$legacy.SearchBase = 'OU=Fixture,DC=fixture,DC=invalid'
$legacy.CheckId = 'expiry'
$legacyOps = New-WorkerOps $legacy
$ordinary = Get-RouteDigest @{ plan = $legacyOps.Plan() }
$origin = Get-RouteDigest @{
    plan = $legacyOps.PlanForOriginal([guid]'4d4b091f-4587-4259-b03d-a3392c086a1c')
}
Assert-Intent ($ordinary.Length -eq 64 -and $ordinary -cne $origin) 'Legacy fixture control failed.'

$first = $legacy.Clone()
$first.CheckId = 'checkpoint-disabled-first'
$first.RuleId = 'ACCOUNT.DISABLED_STATE'
$first.SubjectGuid = [guid]'3ca7d4f8-309e-45a4-ac0b-14be3f2b46c1'
$second = $first.Clone()
$second.CheckId = 'checkpoint-disabled-second'
$second.SubjectGuid = [guid]'f8762cf3-26af-4745-b417-7c27188952e7'
$window = @{
    ValidFrom = [datetimeoffset]'2030-01-02T10:00:00+00:00'
    ValidThrough = [datetimeoffset]'2030-01-02T11:00:00+00:00'
    MaximumDuration = [timespan]::FromSeconds(10)
}
$firstApproval = $window + @{ Profile = $first }
$secondApproval = $window + @{ Profile = $second }
$checkpoint = (New-WorkerOps $first).PlanCheckpoint(
    [ADAnalyzer.Assessment.DirectoryReadApproval]::new($firstApproval),
    $second,
    [ADAnalyzer.Assessment.DirectoryReadApproval]::new($secondApproval)
)
$checkpointRoute = @{
    checkpoint = $checkpoint
    checkpointRequestId = [guid]'7e50a699-0f1a-4a9c-b0a2-9a3dce800fe8'
    resume = $false
    storeId = 'synthetic-store-identity'
}
$checkpointStart = Get-RouteDigest $checkpointRoute
$checkpointRoute.resume = $true
$checkpointResume = Get-RouteDigest $checkpointRoute
Assert-Intent ($checkpointStart.Length -eq 64 -and $checkpointStart -cne $checkpointResume) (
    'Checkpoint fixture control failed.'
)

$domain = (New-WorkerOps (New-DomainDefinition)).Plan()

$legacyExpected = [ordered]@{
    Ordinary = '599550D12B7911F60590F2552F9707926323212629DDB855AB8A331BE9758EA0'
    Original = '0BF329BA7C0515ABCFE29302BFD6F1B06CB8DB77062E9F0B0A1C165AAB4C5BE4'
    CheckpointStart = '3F8DF432E7B440DC806F307852A9A7A0029AAC5383D68AC3221A7BC6DD17CD07'
    CheckpointResume = '027EF25760FCFC526CBD06E6786FA2BC6AF6F7F064D120FC398C31144BCF8959'
    Domain = 'BA65DDFF6B4733B248C59EB2C4972F884F7400E21FA78C0EE669BE8CDAEEC789'
}
$legacyActual = @{
    Ordinary = $ordinary
    Original = $origin
    CheckpointStart = $checkpointStart
    CheckpointResume = $checkpointResume
    Domain = Get-RouteDigest @{ plan = $domain }
}
foreach ($name in $legacyExpected.Keys) {
    Assert-Intent ($legacyActual[$name] -ceq $legacyExpected[$name]) "Changed fixed $name route intent digest."
}
'PASS five fixed legacy coordinator route intent digests'

function New-FamilyDefinition([string[]]$Families) {
    $profile = New-DomainDefinition
    $profile.ObjectFamilies = $Families.Clone()
    if ('Computers' -in $Families) {
        if ('Users' -notin $Families) {
            $profile.Checks = @()
        }
        $profile.Checks += @{ CheckId = 'computer-disabled'; RuleId = 'COMPUTER.DISABLED_STATE' }
    }
    return $profile
}

function Get-FamilyDigest($Plan) {
    Get-RouteDigest @{ plan = $Plan }
}

function Set-PrivateProperty([object]$Instance, [string]$Property, [object]$Value) {
    $flags = [Reflection.BindingFlags]'Public,NonPublic,Instance'
    $setter = $Instance.GetType().GetProperty($Property, $flags).GetSetMethod($true)
    $argument = [object[]]::new(1)
    $argument[0] = $Value
    $null = $setter.Invoke($Instance, $argument)
}

function Copy-PlanWithSecondRequestChange([string]$Property, [object]$Value) {
    $method = $mixed.GetType().GetMethod('DetachDomainIntent', $private)
    $copy = $method.Invoke($mixed, @())
    $copyRequests = $copy.GetDomainRequests()
    Assert-Intent (-not [object]::ReferenceEquals($copyRequests[1], $requests[1])) 'The derivative must own its second request.'
    if ($Property -ceq 'ContinuationToken') {
        $copyRequests[1].GetType().GetField('continuationToken', $private).SetValue($copyRequests[1], $Value)
    }
    else {
        Set-PrivateProperty $copyRequests[1] $Property $Value
    }

    Assert-Intent ([object]::ReferenceEquals($copy.UserRequest, $copyRequests[0])) 'The change altered the legacy first-request alias.'
    foreach ($name in @(
            'Operation', 'DirectoryAuthority', 'SourceId', 'Server', 'ReaderViewId', 'ReaderIdentity', 'ScopeId',
            'SearchBase', 'SearchScope', 'PopulationFilter', 'PageSize', 'ContinuationToken'
        )) {
        Assert-Intent ($copyRequests[0].$name -ceq $requests[0].$name) 'The change altered the legacy first request.'
    }
    Assert-Intent (
        [object]::ReferenceEquals($copyRequests[0].Properties, $requests[0].Properties)
    ) 'The change altered the first request property order.'
    return $copy
}

function New-ScheduledRecordKey([byte[]]$Digest) {
    $types = [type[]]@([guid], [guid], [string], [byte[]], [Nullable[DateTimeOffset]])
    $constructor = $requestType.GetConstructor($private, $null, $types, $null)
    $constructor.Invoke([object[]]@(
        [guid]'2f1b7790-8511-4f86-9eda-2ba980ff9087',
        [guid]'a8f1575a-6833-4a9d-9e16-aede9b3cd184',
        'S-1-5-21-1-2-3-1001',
        $Digest,
        [datetimeoffset]'2030-01-02T10:00:00Z'
    ))
}

function ConvertFrom-Hex([string]$Hex) {
    $bytes = [byte[]]::new($Hex.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($Hex.Substring($index * 2, 2), 16)
    }
    return , $bytes
}

$profile = New-FamilyDefinition @('Users', 'Computers')
$worker = New-WorkerOps $profile
$mixed = $worker.Plan()
$requests = $mixed.GetDomainRequests()
Assert-Intent (
    ($mixed.GetDomainSettings().GetObjectFamilies() -join '|') -ceq 'Users|Computers' -and
    ($requests.Operation -join '|') -ceq 'ReadDomainUserPage|ReadDomainComputerPage' -and
    [object]::ReferenceEquals($mixed.UserRequest, $requests[0])
) 'The fixture did not establish the two-family structural baseline.'

$digest = Get-FamilyDigest $mixed
$descriptorChange = Copy-PlanWithSecondRequestChange 'SearchBase' 'DC=other,DC=invalid'
[string[]]$propertyOrder = $requests[1].Properties
[array]::Reverse($propertyOrder)
$orderedProperties = [Collections.ObjectModel.ReadOnlyCollection[string]]::new($propertyOrder)
$propertyChange = Copy-PlanWithSecondRequestChange 'Properties' $orderedProperties
Assert-Intent (($propertyChange.GetDomainRequests()[1].Properties -join '|') -cne (
        $requests[1].Properties -join '|'
    )) 'The second request property-order control failed to change its intended values.'

$expected = '817DF5E8BE0CAB165C4250EBB6780410E3C97D16174F2B60965668C700C729C4'
Assert-Intent ($digest -ceq $expected) 'The explicit-family canonical byte contract changed.'
$independent = Get-FamilyDigest ((New-WorkerOps (New-FamilyDefinition @('Users', 'Computers'))).Plan())
$admitted = New-ScheduledRecordKey (ConvertFrom-Hex $digest)
$equivalent = New-ScheduledRecordKey (ConvertFrom-Hex $independent)
Assert-Intent ($digest -ceq $independent -and
    [bool]$requestMatch.Invoke($admitted, [object[]]@($equivalent))) 'Equivalent reconstructed family plans did not bind to the same occurrence intent.'

$profile.ObjectFamilies[0] = 'Computers'
$profile.Checks[2].CheckId = 'changed-after-issue'
Assert-Intent ((Get-FamilyDigest $mixed) -ceq $digest) 'Caller array mutation changed the issued family intent.'

$pageBudgetProfile = New-FamilyDefinition @('Users', 'Computers')
$pageBudgetProfile.MaximumPages = 3
$rowBudgetProfile = New-FamilyDefinition @('Users', 'Computers')
$rowBudgetProfile.MaximumRows = 1
$checkedOrderProfile = New-FamilyDefinition @('Users', 'Computers')
[array]::Reverse($checkedOrderProfile.Checks)
$checkedIdProfile = New-FamilyDefinition @('Users', 'Computers')
$checkedIdProfile.Checks[2].CheckId = 'other-computer-check'
$ruleOptionProfile = New-FamilyDefinition @('Users', 'Computers')
$ruleOptionProfile.Checks[0].AllowPasswordNeverExpires = $true

$controls = [ordered]@{
    SecondSearchBase = $descriptorChange
    SecondPropertyOrder = $propertyChange
    SecondOperation = Copy-PlanWithSecondRequestChange 'Operation' 'ReadDomainUserPage'
    SecondAuthority = Copy-PlanWithSecondRequestChange 'DirectoryAuthority' 'other-authority'
    SecondSource = Copy-PlanWithSecondRequestChange 'SourceId' 'other-source'
    SecondServer = Copy-PlanWithSecondRequestChange 'Server' 'other.fixture.invalid'
    SecondReaderView = Copy-PlanWithSecondRequestChange 'ReaderViewId' 'other-view'
    SecondReaderIdentity = Copy-PlanWithSecondRequestChange 'ReaderIdentity' 'other@fixture.invalid'
    SecondScopeId = Copy-PlanWithSecondRequestChange 'ScopeId' 'other-scope'
    SecondSearchScope = Copy-PlanWithSecondRequestChange 'SearchScope' 'OneLevel'
    SecondPopulationFilter = Copy-PlanWithSecondRequestChange 'PopulationFilter' '(objectClass=user)'
    SecondPageSize = Copy-PlanWithSecondRequestChange 'PageSize' 2
    SecondContinuation = Copy-PlanWithSecondRequestChange 'ContinuationToken' 'distinct-test-marker'
    FamilyOrder = (New-WorkerOps (New-FamilyDefinition @('Computers', 'Users'))).Plan()
    OnlyUsers = (New-WorkerOps (New-FamilyDefinition @('Users'))).Plan()
    OnlyComputers = (New-WorkerOps (New-FamilyDefinition @('Computers'))).Plan()
    LegacyImplicitUsers = $domain
    PageBudget = (New-WorkerOps $pageBudgetProfile).Plan()
    RowBudget = (New-WorkerOps $rowBudgetProfile).Plan()
    CheckOrder = (New-WorkerOps $checkedOrderProfile).Plan()
    CheckId = (New-WorkerOps $checkedIdProfile).Plan()
    CheckOption = (New-WorkerOps $ruleOptionProfile).Plan()
}
foreach ($name in $controls.Keys) {
    $changed = Get-FamilyDigest $controls[$name]
    $alternative = New-ScheduledRecordKey (ConvertFrom-Hex $changed)
    Assert-Intent ($changed -cne $digest -and
        -not [bool]$requestMatch.Invoke($admitted, [object[]]@($alternative))) "Changed $name matched the admitted occurrence."
}
Assert-Intent ((Get-FamilyDigest $controls.OnlyUsers) -cne $legacyExpected.Domain) 'Explicit and implicit Users reused one digest.'
Assert-Intent ($controls.Count -eq 22) 'Required mismatch controls are incomplete.'
'PASS explicit-family canonical digest, same-intent replay key and 22 independent mismatch controls'
$automaticProfile = New-FamilyDefinition @('Users', 'Computers')
$automaticProfile.Remove('MaximumPages')
$autoDigest = Get-FamilyDigest ((New-WorkerOps $automaticProfile).Plan())
$autoEntry = New-ScheduledRecordKey (ConvertFrom-Hex $autoDigest)
$autoCopy = Get-FamilyDigest ((New-WorkerOps $automaticProfile.Clone()).Plan())
$automaticProfile.PageSize = 2
$resized = Get-FamilyDigest ((New-WorkerOps $automaticProfile).Plan())
Assert-Intent ($autoDigest -ceq $autoCopy -and $autoDigest -cne $resized -and
    $autoDigest -cne $digest -and -not [bool]$requestMatch.Invoke($admitted, [object[]]@($autoEntry))) (
    'Automatic and explicitly limited schedules must be distinct and reproducible.'
)
'PASS automatic Domain paging preserves distinct scheduled intent'
Assert-Intent ($script:ProviderAttempts -eq 0) 'An inert candidate control touched a provider.'
'PASS zero provider attempts'
