param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [ValidateSet('Class', 'Command')][string]$Route = 'Class'
)

$ErrorActionPreference = 'Stop'
if ($Route -eq 'Command') {
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $module = Import-Module -Name (Join-Path $Root 'ADEnvironment.psd1') -PassThru -DisableNameChecking
    if (-not $module.ExportedFunctions.ContainsKey('New-ADAnalyzerAccountReadPair')) {
        throw 'The manifest did not expose the approved pair factory.'
    }
}
else {
    . (Join-Path $Root 'bin/ADAnalyzer.ps1')
}

function Assert-Pair([bool]$Condition, [string]$Case) {
    if (-not $Condition) {
        throw $Case
    }
}

function Assert-PairRefused([ScriptBlock]$Action, [string]$Case) {
    $before = $script:Calls.Count
    $beforeAttempts = $script:LookupAttempts.Count
    $refused = $false
    try {
        $null = & $Action
    }
    catch {
        if ($_.Exception.GetBaseException() -isnot [ArgumentException]) {
            throw
        }
        $refused = $true
    }
    Assert-Pair ($refused -and $script:Calls.Count -eq $before -and $script:LookupAttempts.Count -eq $beforeAttempts) $Case
}

$script:Calls = [Collections.Generic.List[string]]::new()
$script:LookupAttempts = [Collections.Generic.List[string]]::new()
$script:Reads = [Collections.Generic.List[string]]::new()
$script:Mode = 'Normal'
$script:OptionalCancellation = $null
$script:Subject = [guid]'00112233-4455-4677-8899-aabbccddeeff'
$script:Server = 'dc.fixture.example.invalid'
$script:Context = 'DC=fixture,DC=example,DC=invalid'
$script:Scope = 'OU=Fixture,' + $script:Context
$script:Dn = 'CN=Fixture,' + $script:Scope

$now = [DateTimeOffset]::UtcNow
$disabled = @{
    RuleId = 'ACCOUNT.DISABLED_STATE'
    SubjectGuid = $script:Subject
    ProfileId = 'disabled-profile'
    CheckId = 'disabled-check'
    DirectoryAuthority = 'fixture.example.invalid'
    SourceId = 'fixture-source'
    Server = $script:Server
    NamingContext = $script:Context
    ReaderViewId = 'fixture-view'
    ReaderIdentity = 'FIXTURE\Reader'
    ScopeId = 'fixture-scope'
    SearchBase = $script:Scope
}
$next = $disabled.Clone()
$next.RuleId = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
$next.CheckId = 'next-logon-check'
$next.ProfileId = 'next-logon-profile'
$approval = @{
    DisabledProfile = $disabled.Clone()
    NextLogonProfile = $next.Clone()
    ValidFrom = $now.AddMinutes(-2)
    ValidThrough = $now.AddMinutes(2)
    MaximumDuration = [TimeSpan]::FromSeconds(20)
}
$credential = [pscredential]::new('FIXTURE\Reader', (ConvertTo-SecureString 'fixture-only-secret' -AsPlainText -Force))
$wrongCredential = [pscredential]::new('FIXTURE\Other', (ConvertTo-SecureString 'fixture-only-secret' -AsPlainText -Force))

function Get-ADAnalyzerDirectoryCommand {
    param([string]$Name, [switch]$AuthorizedReader)

    $script:LookupAttempts.Add(('{0}:{1}' -f $Name, $AuthorizedReader.IsPresent))
    Assert-Pair $AuthorizedReader.IsPresent 'The command reached the unapproved acquisition route.'
    Assert-Pair ($Name -cin 'Get-ADRootDSE', 'Get-ADUser') 'The command looked up an unrelated provider.'
    $script:Calls.Add('lookup:' + $Name)
    if ($Name -ceq 'Get-ADRootDSE') {
        Get-Command Get-PairRootDse -CommandType Function
    }
    else {
        Get-Command Get-PairUser -CommandType Function
    }
}

function Get-PairRootDse {
    [CmdletBinding()]
    param([string]$Server, [pscredential]$Credential, [string[]]$Properties)

    $script:Calls.Add('dispatch:identity')
    Assert-Pair ($PSBoundParameters.Count -eq 4 -and $PSBoundParameters['ErrorAction'] -eq 'Stop' -and
        $Server -ceq $script:Server -and $Credential.UserName -ceq 'FIXTURE\Reader' -and
        ($Properties -join ',') -ceq 'dnsHostName,defaultNamingContext') 'The approved identity request changed.'
    $hostName = if ($script:Mode -eq 'WrongSource') {'wrong.fixture.example.invalid'} else {$script:Server}
    [pscustomobject]@{ DnsHostName = $hostName; DefaultNamingContext = $script:Context }
}

function Get-PairUser {
    [CmdletBinding()]
    param(
        [string]$Server, [pscredential]$Credential, [string[]]$Properties,
        [string]$SearchBase, [string]$SearchScope, [string]$LDAPFilter,
        [int]$ResultPageSize, [int]$ResultSetSize
    )

    $script:Calls.Add('dispatch:account')
    $expected = 'objectGUID,userAccountControl,objectClass,objectCategory,distinguishedName'
    if ($script:Mode -ne 'Legacy') {
        $expected += ',pwdLastSet'
    }
    Assert-Pair ($PSBoundParameters.Count -eq 9 -and $PSBoundParameters['ErrorAction'] -eq 'Stop' -and
        $Server -ceq $script:Server -and $Credential.UserName -ceq 'FIXTURE\Reader' -and
        ($Properties -join ',') -ceq $expected -and $SearchBase -ceq $script:Scope -and
        $SearchScope -ceq 'OneLevel' -and $ResultPageSize -eq 1 -and $ResultSetSize -eq 1 -and
        $LDAPFilter -ceq '(&(objectClass=user)(objectCategory=person)(objectGUID=\33\22\11\00\55\44\77\46\88\99\AA\BB\CC\DD\EE\FF))') (
        'The provider received an unapproved account read.'
    )
    if ($script:Mode -eq 'Denied') {
        Write-Error -ErrorId PairFixtureDenied -Category PermissionDenied -Message 'Fixture response denied.'
    }
    if ($script:Mode -eq 'NoReply') {
        return
    }

    $observed = [ordered]@{
        ObjectGUID = $script:Subject
        DistinguishedName = $script:Dn
        ObjectClass = 'user'
        ObjectCategory = 'person'
        UserAccountControl = 512
        pwdLastSet = [long]0
    }
    switch ($script:Mode) {
        WrongSubject { $observed.ObjectGUID = [guid]'11111111-1111-4111-8111-111111111111' }
        WrongScope { $observed.DistinguishedName = 'CN=Fixture,OU=Other,' + $script:Context }
        InvalidValue { $observed.pwdLastSet = '0' }
        MissingValue { $observed.Remove('pwdLastSet') }
        OversizedValue { $observed.pwdLastSet = 'x' * 3000 }
    }
    if ($script:Mode -ceq 'DictionaryValue') {
        $observed
        return
    }
    $row = [pscustomobject]@{ Observed = $observed; Trace = $script:Reads }
    if ($script:Mode -ceq 'CancelOptional') {
        $row | Add-Member -MemberType NoteProperty -Name FixtureCancellation -Value $script:OptionalCancellation
    }
    foreach ($field in $observed.Keys) {
        $name = $field
        $getter = if ($script:Mode -ceq 'ThrowingValue' -and $name -ceq 'pwdLastSet') {
            {
                $this.Trace.Add('pwdLastSet')
                throw [InvalidOperationException]::new('The synthetic optional value could not be read.')
            }
        }
        elseif ($script:Mode -ceq 'EmptyValue' -and $name -ceq 'pwdLastSet') {
            {
                $this.Trace.Add('pwdLastSet')
                return
            }
        }
        elseif ($script:Mode -ceq 'CancelOptional' -and $name -ceq 'pwdLastSet') {
            {
                $this.Trace.Add('pwdLastSet')
                $this.FixtureCancellation.Cancel()
                throw [OperationCanceledException]::new('The optional read was cancelled.', $this.FixtureCancellation.Token)
            }
        }
        else {
            {
                $this.Trace.Add($name)
                $this.Observed[$name]
            }.GetNewClosure()
        }
        $row | Add-Member -MemberType ScriptProperty -Name $name -Value $getter
    }
    $row
    if ($script:Mode -eq 'Duplicate') {
        $row
    }
    if ($script:Mode -eq 'LateFailure') {
        Write-Error -ErrorId PairFixtureLateFailure -Category ReadError -Message 'Fixture failed after first row.'
    }
}

if ($Route -eq 'Command') {
    & $module {
        param([scriptblock]$Resolver)

        Set-Item -Path 'Function:script:Get-ADAnalyzerDirectoryCommand' -Value $Resolver
        try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADRootDSE }
        catch { }
        try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADGroup -AuthorizedReader }
        catch { }
    } ${function:Get-ADAnalyzerDirectoryCommand}
}
else {
    try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADRootDSE }
    catch { }
    try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADGroup -AuthorizedReader }
    catch { }
}
Assert-Pair (($script:LookupAttempts -join ',') -ceq 'Get-ADRootDSE:False,Get-ADGroup:True' -and
    $script:Calls.Count -eq 0 -and $script:Reads.Count -eq 0) 'The fixture did not observe both caught, refused lookup attempts.'
$script:LookupAttempts.Clear()

$reader = New-ADAnalyzerAccountReadPair -DisabledProfile $disabled -NextLogonProfile $next -DirectoryReadApproval $approval
$plan = $reader.Plan()
Assert-Pair ($script:LookupAttempts.Count -eq 0 -and $script:Calls.Count -eq 0 -and $script:Reads.Count -eq 0 -and
    $plan.UserRequest.Properties.Count -eq 6 -and $plan.UserRequest.PageSize -eq 1 -and
    $null -eq $plan.UserRequest.ContinuationToken) 'The pair Plan was not inert or bounded.'

$otherReader = New-ADAnalyzerAccountReadPair -DisabledProfile $disabled -NextLogonProfile $next -DirectoryReadApproval $approval
Assert-PairRefused { $reader.Scan($otherReader.Plan(), $credential) } 'A foreign pair plan was accepted.'
Assert-PairRefused { $reader.Scan($plan, $wrongCredential) } 'An unapproved credential was accepted.'
foreach ($field in 'SubjectGuid', 'ReaderViewId', 'SourceId', 'Server', 'SearchBase', 'CheckId') {
    $altered = $next.Clone()
    $altered[$field] = switch ($field) {
        SubjectGuid { [guid]'11111111-1111-4111-8111-111111111111' }
        Server { 'other.fixture.example.invalid' }
        SearchBase { 'OU=Other,' + $script:Context }
        default { 'wrong-' + $field }
    }
    Assert-PairRefused {
        New-ADAnalyzerAccountReadPair -DisabledProfile $disabled -NextLogonProfile $altered -DirectoryReadApproval $approval
    } ('Mismatched approved next-logon selector ' + $field + ' was accepted.')
}

$approval.NextLogonProfile.SubjectGuid = [guid]::NewGuid()
$next.ReaderViewId = 'caller-mutation'
$normal = $null
foreach ($case in @(
    @{ Mode = 'Normal'; Disabled = 'ReaderViewUnverified'; Next = 'ReaderViewUnverified'; Reads = 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl,pwdLastSet' }
    @{ Mode = 'MissingValue'; Disabled = 'ReaderViewUnverified'; Next = 'PasswordLastSetMissing'; Reads = 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl' }
    @{ Mode = 'EmptyValue'; Disabled = 'ReaderViewUnverified'; Next = 'PasswordLastSetMissing'; Reads = 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl,pwdLastSet' }
    @{ Mode = 'DictionaryValue'; Disabled = 'ReaderViewUnverified'; Next = 'ReaderViewUnverified'; Reads = '' }
    @{ Mode = 'InvalidValue'; Disabled = 'ReaderViewUnverified'; Next = 'PasswordLastSetInvalid'; Reads = 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl,pwdLastSet' }
    @{ Mode = 'ThrowingValue'; Disabled = 'ReaderViewUnverified'; Next = 'PasswordLastSetUnavailable'; Reads = 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl,pwdLastSet' }
    @{ Mode = 'OversizedValue'; Disabled = 'DirectoryReadResponseLimitExceeded'; Next = 'DirectoryReadResponseLimitExceeded'; Reads = 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl,pwdLastSet' }
    @{ Mode = 'WrongSubject'; Disabled = 'SubjectIdentityMismatch'; Next = 'SubjectIdentityMismatch'; Reads = 'ObjectGUID' }
    @{ Mode = 'WrongScope'; Disabled = 'SubjectOutOfScope'; Next = 'SubjectOutOfScope'; Reads = 'ObjectGUID,DistinguishedName' }
    @{ Mode = 'WrongSource'; Disabled = 'DirectoryIdentityMismatch'; Next = 'DirectoryIdentityMismatch'; Reads = '' }
    @{ Mode = 'NoReply'; Disabled = 'NoSubjectsObserved'; Next = 'NoSubjectsObserved'; Reads = '' }
    @{ Mode = 'Denied'; Disabled = 'DirectoryReadDenied'; Next = 'DirectoryReadDenied'; Reads = '' }
    @{ Mode = 'Duplicate'; Disabled = 'DirectoryReadResponseLimitExceeded'; Next = 'DirectoryReadResponseLimitExceeded'; Reads = '' }
    @{ Mode = 'LateFailure'; Disabled = 'DirectoryReadUnavailable'; Next = 'DirectoryReadUnavailable'; Reads = '' }
)) {
    $script:Mode = $case.Mode
    $script:Calls.Clear()
    $script:LookupAttempts.Clear()
    $script:Reads.Clear()
    $pair = $reader.Scan($plan, $credential)
    $trace = 'lookup:Get-ADRootDSE,dispatch:identity'
    $lookups = 'Get-ADRootDSE:True'
    if ($case.Mode -cne 'WrongSource') {
        $trace += ',lookup:Get-ADUser,dispatch:account'
        $lookups += ',Get-ADUser:True'
    }
    Assert-Pair (($script:LookupAttempts -join ',') -ceq $lookups -and ($script:Calls -join ',') -ceq $trace -and
        ($script:Reads -join ',') -ceq $case.Reads) (
        'The pair changed approved dispatch, cardinality or field reads in ' + $case.Mode)
    Assert-Pair ($pair.Disabled.Status -ceq 'Limited' -and $pair.NextLogon.Status -ceq 'Limited' -and
        $pair.Disabled.Results.Count -eq 1 -and $pair.NextLogon.Results.Count -eq 1 -and
        $pair.Disabled.Results[0].Outcome -ceq 'Unknown' -and $pair.NextLogon.Results[0].Outcome -ceq 'Unknown' -and
        $pair.Disabled.Results[0].Reason -ceq $case.Disabled -and $pair.NextLogon.Results[0].Reason -ceq $case.Next) (
        'The two rules lost the admitted evidence distinction in {0} ({1}, {2}).' -f
            $case.Mode, $pair.Disabled.Results[0].Reason, $pair.NextLogon.Results[0].Reason)
    if ($case.Mode -cin 'MissingValue', 'EmptyValue', 'ThrowingValue', 'InvalidValue', 'DictionaryValue') {
        Assert-Pair ($pair.Disabled.Results[0].ObjectGuid -eq $script:Subject -and
            $pair.Disabled.Results[0].Enabled -eq $true -and
            $pair.NextLogon.Results[0].ObjectGuid -eq $script:Subject -and
            $pair.NextLogon.Results[0].Enabled -eq $true) (
            'The optional observation lost core facts in {0}: Disabled=({1},{2}); Next=({3},{4}).' -f
            $case.Mode, $pair.Disabled.Results[0].ObjectGuid, $pair.Disabled.Results[0].Enabled,
            $pair.NextLogon.Results[0].ObjectGuid, $pair.NextLogon.Results[0].Enabled)
    }
    if ($case.Mode -ceq 'OversizedValue') {
        Assert-Pair ($null -eq $pair.Disabled.Results[0].ObjectGuid -and $null -eq $pair.Disabled.Results[0].Enabled -and
            $null -eq $pair.NextLogon.Results[0].ObjectGuid -and $null -eq $pair.NextLogon.Results[0].Enabled) (
            'A whole-response size violation retained unadmitted observations.')
    }
    if ($case.Mode -ceq 'Normal') {
        $normal = $pair
    }
}
Assert-Pair ($normal.Disabled.ObservedAt -eq $normal.NextLogon.ObservedAt -and
    $null -ne $normal.Disabled.ObservedAt -and
    [object]::ReferenceEquals($normal.Disabled.Plan.UserRequest, $normal.NextLogon.Plan.UserRequest)) 'The pair used different capture request or times.'

$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$capture = $normal.Disabled.GetType().GetProperty('CaptureId', $flags)
$evaluation = $normal.Disabled.GetType().GetProperty('EvaluationId', $flags)
Assert-Pair ($capture.GetValue($normal.Disabled) -eq $capture.GetValue($normal.NextLogon) -and
    $capture.GetValue($normal.Disabled) -ne [guid]::Empty -and
    $evaluation.GetValue($normal.Disabled) -ne $evaluation.GetValue($normal.NextLogon)) 'The capture or evaluation identity was merged incorrectly.'

$cts = [Threading.CancellationTokenSource]::new()
try {
    $script:Calls.Clear()
    $script:LookupAttempts.Clear()
    $cts.Cancel()
    $cancelled = $reader.Scan($plan, $credential, $cts.Token)
    Assert-Pair ($script:LookupAttempts.Count -eq 0 -and $script:Calls.Count -eq 0 -and
        $cancelled.Disabled.Results[0].Reason -ceq 'DirectoryReadCancelled' -and
        $cancelled.NextLogon.Results[0].Reason -ceq 'DirectoryReadCancelled') 'Pre-dispatch cancellation touched the provider or lost its reason.'
}
finally {
    $cts.Dispose()
}

$cts = [Threading.CancellationTokenSource]::new()
try {
    $script:Mode = 'CancelOptional'
    $script:OptionalCancellation = $cts
    $script:LookupAttempts.Clear()
    $script:Calls.Clear()
    $script:Reads.Clear()
    $cancelled = $reader.Scan($plan, $credential, $cts.Token)
    Assert-Pair (($script:LookupAttempts -join ',') -ceq 'Get-ADRootDSE:True,Get-ADUser:True' -and
        ($script:Calls -join ',') -ceq 'lookup:Get-ADRootDSE,dispatch:identity,lookup:Get-ADUser,dispatch:account' -and
        ($script:Reads -join ',') -ceq 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl,pwdLastSet' -and
        $cancelled.Disabled.Results[0].Reason -ceq 'DirectoryReadCancelled' -and
        $cancelled.NextLogon.Results[0].Reason -ceq 'DirectoryReadCancelled' -and
        $null -eq $cancelled.Disabled.Results[0].Enabled -and $null -eq $cancelled.NextLogon.Results[0].Enabled) (
        'Cancellation inside the optional getter was treated as an isolated field failure or allowed a partial result.')
}
finally {
    $script:OptionalCancellation = $null
    $cts.Dispose()
}

$evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
foreach ($case in @(
    @{ Uac = [int]514; Last = [long]0; Terminal = $true; Disabled = 'Finding'; Next = 'NotApplicable' }
    @{ Uac = [int]512; Last = [long]0; Terminal = $true; Disabled = 'ScopedNonfinding'; Next = 'Finding' }
    @{ Uac = [int]512; Last = [long]133485408000000000; Terminal = $true; Disabled = 'ScopedNonfinding'; Next = 'ScopedNonfinding' }
    @{ Uac = [int]514; Last = [long]0; Terminal = $false; Disabled = 'Finding'; Next = 'Unknown' }
    @{ Uac = [int]66048; Last = [long]0; Terminal = $true; Disabled = 'ScopedNonfinding'; Next = 'ScopedNonfinding' }
    @{ Uac = [int]514; Last = $null; Terminal = $true; Disabled = 'Finding'; Next = 'Unknown' }
)) {
    $row = [ADAnalyzer.Assessment.UserRecord]::new(
        $script:Subject, $script:Dn, [string[]]@('user'), 'person', $case.Uac, $case.Last
    )
    $off = $evaluator.Evaluate($normal.Disabled.Plan, $row, $true, $case.Terminal)
    $pwd = $evaluator.Evaluate($normal.NextLogon.Plan, $row, $true, $case.Terminal)
    Assert-Pair ($off.Outcome -ceq $case.Disabled -and $pwd.Outcome -ceq $case.Next) (
        'The authoritative direct evaluator did not preserve independent qualified outcomes.')
}

$script:Mode = 'Legacy'
$script:Calls.Clear()
$script:LookupAttempts.Clear()
$script:Reads.Clear()
$legacyApproval = @{
    Profile = $disabled
    ValidFrom = $now.AddMinutes(-2)
    ValidThrough = $now.AddMinutes(2)
    MaximumDuration = [TimeSpan]::FromSeconds(20)
}
$legacyReader = (New-ADAnalyzer -DirectoryProfile $disabled -DirectoryReadApproval $legacyApproval).Assessment
$legacyResult = $legacyReader.Scan($legacyReader.Plan(), $credential)
Assert-Pair (($script:LookupAttempts -join ',') -ceq 'Get-ADRootDSE:True,Get-ADUser:True' -and
    ($script:Reads -join ',') -ceq 'ObjectGUID,DistinguishedName,ObjectClass,ObjectCategory,UserAccountControl' -and
    $legacyResult.Results[0].Reason -ceq 'ReaderViewUnverified') 'The existing authorized single-rule mapper changed.'
Assert-PairRefused { $legacyReader.Scan($normal.Disabled.Plan, $credential) } 'A released paired child plan enabled a separate dispatch.'


$approvedNext = $next.Clone()
$approvedNext.ReaderViewId = 'fixture-view'
$approval.NextLogonProfile = $approvedNext.Clone()
$script:Calls.Clear()
$directRead = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]] {
    param($request, $credential, $response)
    Assert-Pair ($credential -ceq 'direct-fixture' -and $response.TryAcceptRow()) 'The direct approved callback was not bound.'
    $script:Calls.Add($request.Operation)
    if ($request.Operation -ceq 'ReadBoundDirectoryIdentity') {
        $response.ObserveIdentity($script:Server, $script:Context)
    }
    else {
        Assert-Pair ($request.Operation -ceq 'ReadScopedUserPage' -and $request.PageSize -eq 1 -and
            $request.Properties[5] -ceq 'pwdLastSet' -and $response.TryObserveAccountIdentity($script:Subject) -and
            $response.TryObserveAccountScope($script:Dn)) 'The direct account callback exceeded its approved request.'
        $response.ObserveAccountWithPasswordLastSet('user', 'person', [int]514, [long]0)
    }
}
$directIdentity = [Func[object, string]] { param($token) if ($token -ceq 'direct-fixture') {'FIXTURE\Reader'} }
$direct = [ADAnalyzer.Assessment.AccountReadPair]::new(
    [ADAnalyzer.Assessment.Profile]::new($disabled),
    [ADAnalyzer.Assessment.Profile]::new($approvedNext),
    $directIdentity,
    [ADAnalyzer.Assessment.AccountReadPairApproval]::new($approval),
    $directRead
)
$directPlan = $direct.Plan()
Assert-Pair ($script:Calls.Count -eq 0) 'The direct constructor or Plan attempted dispatch.'
$directResult = $direct.Scan($directPlan, 'direct-fixture')
Assert-Pair (($script:Calls -join ',') -ceq 'ReadBoundDirectoryIdentity,ReadScopedUserPage' -and
    $directResult.Disabled.Results[0].Reason -ceq 'ReaderViewUnverified' -and
    $directResult.NextLogon.Results[0].Reason -ceq 'ReaderViewUnverified') 'The direct pair upgraded inadequate evidence or dispatched twice.'

if ([IO.Directory]::Exists($FixtureRoot) -or [IO.File]::Exists($FixtureRoot)) {
    throw 'The pair fixture requires a fresh temporary root.'
}
$recordRoot = [IO.Directory]::CreateDirectory($FixtureRoot).FullName
try {
    $engine = (Get-Process -Id $PID).Path
    foreach ($slot in 'Disabled', 'NextLogon') {
        $id = 'fixture-pair-' + $slot
        $result = $normal.$slot
        $prepared = [ADAnalyzer.Assessment.Documents]::Prepare($result, $script:Subject, $id, 'evidence-v1')
        $path = Join-Path $recordRoot ($slot + '.json')
        $bytes = $prepared.GetBytes()
        $text = [Text.Encoding]::UTF8.GetString($bytes)
        $issuedEvaluation = ([guid]$evaluation.GetValue($result)).ToString('D')
        $issuedReason = $result.Results[0].Reason
        $saved = $text | ConvertFrom-Json
        Assert-Pair ($text -notmatch 'pwdLastSet|fixture-only-secret|ReaderIdentity' -and
            $saved.recordedEvaluationId -ceq $issuedEvaluation -and $saved.recordedReason -ceq $issuedReason) (
            'The recorded pair artifact lost its evidence reason or disclosed a non-approved field.')
        [IO.File]::WriteAllBytes($path, $bytes)
        $rule = $result.Plan.Profile.RuleId
        $arguments = @(
            '-NoLogo', '-NoProfile', '-NonInteractive', '-File', (Join-Path $PSScriptRoot 'RecordedAccountPairFixture.ps1'),
            '-Root', $Root, '-Path', $path, '-ArtifactId', $id, '-Digest', $prepared.Sha256, '-Rule', $rule,
            '-Subject', $script:Subject, '-EvaluationId', $issuedEvaluation, '-RecordedReason', $issuedReason
        )
        $cold = @(& $engine @arguments *>&1)
        Assert-Pair ($LASTEXITCODE -eq 0 -and $cold.Count -eq 1 -and
            $cold[0] -ceq ('PASS cold approved pair artifact displayed ' + $rule)) (
            'A new cold process refused the exact synthetic pair artifact: ' + ($cold -join [Environment]::NewLine))
        $cold[0]
        if ($Route -eq 'Command' -and $slot -eq 'NextLogon' -and
            [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $launcher = @(& $engine @arguments -Route Launcher *>&1)
            Assert-Pair ($LASTEXITCODE -eq 0 -and $launcher.Count -eq 1 -and
                $launcher[0] -ceq 'PASS Windows recorded-report launcher displayed paired next-logon uncertainty') (
                'The Windows launcher did not preserve issued paired next-logon evidence: ' + ($launcher -join [Environment]::NewLine)
            )
            $launcher[0]
        }
    }
}
finally {
    [IO.Directory]::Delete($recordRoot, $true)
}

"PASS synthetic $Route pair, 14 raw outcomes, cancellation, pre-admission and legacy selection, and six independent typed controls"
