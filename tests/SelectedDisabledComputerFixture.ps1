[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [ValidateSet('Command', 'Class')][string]$Loader = 'Command'
)

$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$env:ADPS_LoadDefaultDrive = '0'

function Assert-Computer([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

$subject = [guid]'00112233-4455-4677-8899-aabbccddeeff'
$other = [guid]'11111111-1111-4111-8111-111111111111'
$credential = [pscredential]::new('computer-reader@fixture.invalid', [Security.SecureString]::new())
$profile = @{
    ProfileId = 'named-computer-fixture/v1'
    CheckId = 'named-disabled-computer'
    RuleId = 'COMPUTER.DISABLED_STATE'
    DirectoryAuthority = 'fixture-directory'
    SourceId = 'fixture-source'
    Server = 'dc1.fixture.invalid'
    NamingContext = 'DC=fixture,DC=invalid'
    ReaderViewId = 'fixture-computer-view'
    ReaderIdentity = 'computer-reader@fixture.invalid'
    ScopeId = 'fixture-computers'
    SearchBase = 'OU=Fixture Computers,DC=fixture,DC=invalid'
    SubjectGuid = $subject
}
$now = [datetimeoffset]::UtcNow
$approval = @{
    Profile = $profile.Clone()
    ValidFrom = $now.AddMinutes(-1)
    ValidThrough = $now.AddMinutes(10)
    MaximumDuration = [timespan]::FromSeconds(10)
}
$state = @{
    Calls = [Collections.Generic.List[string]]::new()
    Lookups = [Collections.Generic.List[string]]::new()
    Ambient = [Collections.Generic.List[string]]::new()
    Rejected = [Collections.Generic.List[string]]::new()
    Credential = $credential
    IdentityReplies = @()
    ComputerReplies = @()
    DenyIdentity = $false
    DenyComputer = $false
    ComputerSettled = $false
}
$forbidden = @(
    'Get-ADRootDSE', 'Get-ADComputer', 'Get-ADUser', 'Get-ADObject', 'Get-ADGroup', 'Get-ADDomain',
    'Get-ADForest', 'Get-CimInstance', 'New-PSDrive', 'Set-ADComputer', 'Set-ADObject',
    'Disable-ADAccount', 'Enable-ADAccount', 'Remove-ADComputer'
)

function script:Stop-ComputerFixtureAmbientAttempt {
    $state.Ambient.Add([string]$MyInvocation.InvocationName)
    throw 'The fixture refused an ambient directory operation.'
}
foreach ($name in $forbidden) {
    Set-Alias -Name $name -Value Stop-ComputerFixtureAmbientAttempt -Scope Script
}

if ($Loader -ceq 'Command') {
    $module = Import-Module -Name (Join-Path $RepositoryRoot 'ADEnvironment.psd1') -PassThru
    Assert-Computer ($module.ExportedFunctions.ContainsKey('New-ADAnalyzer')) 'The manifest did not export the factory.'
}
else {
    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
}
$factory = Get-Command -Name New-ADAnalyzer -CommandType Function
$expectedSource = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1'))
Assert-Computer ([string]::Equals($expectedSource, $factory.ScriptBlock.File, [StringComparison]::OrdinalIgnoreCase) -and
    $null -eq (Get-PSDrive -Name AD -ErrorAction SilentlyContinue) -and $state.Ambient.Count -eq 0) (
        'The factory did not load from the package without an ambient drive.'
    )

$operations = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $approval).Assessment
$plan = $operations.Plan()
$filter = '(&(objectClass=computer)(objectCategory=computer)(objectGUID=\33\22\11\00\55\44\77\46\88\99\AA\BB\CC\DD\EE\FF))'
Assert-Computer ($plan.UserRequest.PopulationFilter -ceq $filter -and
    $plan.UserRequest.Operation -ceq 'ReadScopedComputerPage' -and $plan.UserRequest.PageSize -eq 1 -and
    $null -eq $plan.UserRequest.ContinuationToken -and $plan.UserRequest.SearchScope -ceq 'OneLevel' -and
    $plan.UserRequest.SearchBase -ceq $profile.SearchBase -and
    $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
    $plan.IdentityRequest.DirectoryAuthority -ceq 'fixture-directory' -and
    $plan.IdentityRequest.ReaderViewId -ceq 'fixture-computer-view') 'Incorrect planned exact computer request.'
$held = $operations.Scan($plan, $credential)
Assert-Computer ($held.Status -ceq 'Limited' -and $held.Results[0].Reason -ceq 'DirectoryReadTransportUnqualified' -and
    $state.Ambient.Count -eq 0) 'The native route did not hold before I/O.'

$install = {
    param($Fixture, [string[]]$Forbidden)

    $script:ComputerFixture = $Fixture
    function script:Stop-ComputerFixtureProvider {
        $script:ComputerFixture.Ambient.Add([string]$MyInvocation.InvocationName)
        throw 'The fixture refused an ambient provider operation.'
    }
    foreach ($name in $Forbidden) {
        Set-Alias -Name $name -Value Stop-ComputerFixtureProvider -Scope Script -Force
    }
    function script:Get-ADAnalyzerDirectoryCommand {
        param([string]$Name, [switch]$AuthorizedReader)

        if (-not $AuthorizedReader) {
            $script:ComputerFixture.Rejected.Add('Legacy:' + $Name)
            throw 'The selected computer may not use the legacy resolver.'
        }
        if ($Name -cin 'Get-ADRootDSE', 'Get-ADComputer') {
            $script:ComputerFixture.Lookups.Add($Name)
        }
        switch -CaseSensitive ($Name) {
            'Get-ADRootDSE' { Get-Command Invoke-ComputerFixtureIdentity -CommandType Function }
            'Get-ADComputer' { Get-Command Invoke-ComputerFixtureSubject -CommandType Function }
            default {
                $script:ComputerFixture.Rejected.Add($Name)
                throw 'The fixture refused an unrelated provider command.'
            }
        }
    }
    function script:Assert-ComputerFixtureArguments([string]$Name, [Collections.IDictionary]$Arguments) {
        $fixture = $script:ComputerFixture
        $fixture.Calls.Add($Name)
        $valid = $Arguments.Server -ceq 'dc1.fixture.invalid' -and
            [object]::ReferenceEquals($fixture.Credential, $Arguments.Credential) -and
            [string]$Arguments.ErrorAction -ceq 'Stop'
        if ($Name -ceq 'Get-ADRootDSE') {
            $valid = $valid -and $Arguments.Count -eq 4 -and
                ($Arguments.Properties -join '|') -ceq 'dnsHostName|defaultNamingContext'
        }
        else {
            $expectedFilter = '(&(objectClass=computer)(objectCategory=computer)(objectGUID=\33\22\11\00\55\44\77\46\88\99\AA\BB\CC\DD\EE\FF))'
            $valid = $valid -and $Arguments.Count -eq 9 -and $Arguments.LDAPFilter -ceq $expectedFilter -and
                $Arguments.SearchBase -ceq 'OU=Fixture Computers,DC=fixture,DC=invalid' -and
                $Arguments.SearchScope -ceq 'OneLevel' -and
                ($Arguments.Properties -join '|') -ceq 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName' -and
                $Arguments.ResultPageSize -eq 1 -and $Arguments.ResultSetSize -eq 1
        }
        if (-not $valid) {
            $fixture.Rejected.Add($Name)
            throw 'Incorrect raw computer request.'
        }
    }
    function script:Invoke-ComputerFixtureIdentity {
        [CmdletBinding()]
        param([string]$Server, [pscredential]$Credential, [string[]]$Properties)

        Assert-ComputerFixtureArguments Get-ADRootDSE $PSBoundParameters
        foreach ($reply in $script:ComputerFixture.IdentityReplies) {
            $reply
        }
        if ($script:ComputerFixture.DenyIdentity) {
            Write-Error -Message 'Fixture denied the selected source identity read.' -Category PermissionDenied
        }
    }
    function script:Invoke-ComputerFixtureSubject {
        [CmdletBinding()]
        param([string]$Server, [pscredential]$Credential, [string]$SearchBase, [string]$SearchScope,
            [string]$LDAPFilter, [string[]]$Properties, [int]$ResultPageSize, [int]$ResultSetSize)

        Assert-ComputerFixtureArguments Get-ADComputer $PSBoundParameters
        try {
            foreach ($reply in $script:ComputerFixture.ComputerReplies) {
                $reply
            }
            if ($script:ComputerFixture.DenyComputer) {
                Write-Error -Message 'Fixture denied the selected computer read.' -Category PermissionDenied
            }
        }
        finally {
            $script:ComputerFixture.ComputerSettled = $true
        }
    }
}
if ($Loader -ceq 'Command') {
    & $module $install $state $forbidden
}
else {
    . $install $state $forbidden
}

$calibrate = {
    try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADUser -AuthorizedReader } catch { }
    try { $null = Set-ADComputer } catch { }
}
if ($Loader -ceq 'Command') {
    & $module $calibrate
}
else {
    & $calibrate
}
Assert-Computer (($state.Rejected -join '|') -ceq 'Get-ADUser' -and ($state.Ambient -join '|') -ceq 'Set-ADComputer' -and
    $state.Calls.Count -eq 0) 'The observer did not detect refused unrelated and write attempts.'
$state.Rejected.Clear()
$state.Ambient.Clear()

function Assert-Trace([string]$Expected) {
    Assert-Computer (($state.Calls -join '|') -ceq $Expected -and ($state.Lookups -join '|') -ceq $Expected -and
        $state.Ambient.Count -eq 0 -and $state.Rejected.Count -eq 0) "Unexpected trace for '$Expected'."
    $state.Calls.Clear()
    $state.Lookups.Clear()
    $state.ComputerSettled = $false
}
function Assert-Refusal([scriptblock]$Action, [string]$Text) {
    $failure = $null
    try { $null = & $Action } catch { $failure = $_.Exception }
    Assert-Computer ($null -ne $failure -and $failure.Message.Contains($Text)) "Expected refusal for '$Text'."
    Assert-Trace ''
}
function Assert-ComputerApprovalRefusal([scriptblock]$Action) {
    $failure = $null
    try {
        $null = & $Action
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-Computer ($failure -is [ArgumentException] -and $failure.ParamName -ceq 'profile' -and
        $failure.Message.Contains('The selected computer requires a foreground authorized directory reader.')) (
        'The computer profile did not require the authorized reader at direct construction.'
    )
    Assert-Trace ''
}
function Assert-Result($Result, [string]$Reason, $Guid, $Enabled) {
    Assert-Computer ($Result.Status -ceq 'Limited' -and [object]::ReferenceEquals($Result.Plan, $plan) -and
        $Result.Results.Count -eq 1 -and $Result.Results[0].Outcome -ceq 'Unknown' -and
        $Result.Results[0].Reason -ceq $Reason -and $Guid -eq $Result.Results[0].ObjectGuid -and
        $Enabled -eq $Result.Results[0].Enabled) "Unexpected scoped result for '$Reason'."
}

$wrongCredential = [pscredential]::new('other@fixture.invalid', [Security.SecureString]::new())
Assert-Refusal { $operations.Scan($plan, $wrongCredential) } 'credential'
$disposedPassword = [Security.SecureString]::new()
$disposedCredential = [pscredential]::new($profile.ReaderIdentity, $disposedPassword)
$disposedPassword.Dispose()
Assert-Refusal { $operations.Scan($plan, $disposedCredential) } 'usable explicit credential'
$otherPlan = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $approval).Assessment.Plan()
Assert-Refusal { $operations.Scan($otherPlan, $credential) } 'issued by this assessment'
Assert-Refusal { $operations.Collect($plan, $credential) } 'exact Scan'
Assert-Refusal { $operations.Start($plan, $credential) } 'configured for the packaged scan worker'
Assert-Refusal { New-ADAnalyzer -DirectoryProfile $profile } 'foreground authorized directory reader'
if ($Loader -ceq 'Command') {
    Assert-Refusal { New-ADAnalyzer -UseScanWorker -WorkerProfile $profile } 'foreground authorized directory reader'
}
$wrongApproval = $approval.Clone()
$wrongApproval.Profile = $profile.Clone()
$wrongApproval.Profile.SubjectGuid = $other
Assert-Refusal { New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $wrongApproval } 'exact named disabled-state profile'
$approvalTrace = [Collections.Generic.List[string]]::new()
$computedApproval = [pscustomobject]@{ Trace = $approvalTrace }
$computedApproval | Add-Member -MemberType ScriptProperty -Name Profile -Value {
    $this.Trace.Add('Profile')
    throw 'Unsupported approval evaluated a getter.'
}
Assert-Refusal { New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $computedApproval } 'native Hashtable or OrderedDictionary'
Assert-Computer ($approvalTrace.Count -eq 0) 'Computed computer approval invoked a getter.'

$cancelled = [Threading.CancellationTokenSource]::new()
try {
    $cancelled.Cancel()
    Assert-Result ($operations.Scan($plan, $credential, $cancelled.Token)) 'DirectoryReadCancelled' $null $null
    Assert-Trace ''
}
finally {
    $cancelled.Dispose()
}

foreach ($variant in 'Missing', 'Empty', 'Malformed') {
    $bad = $profile.Clone()
    if ($variant -ceq 'Missing') {
        $bad.Remove('SubjectGuid')
    }
    elseif ($variant -ceq 'Empty') {
        $bad.SubjectGuid = [guid]::Empty
    }
    else {
        $bad.SubjectGuid = 'malformed'
    }
    Assert-Refusal { New-ADAnalyzer -DirectoryProfile $bad -DirectoryReadApproval $approval } 'SubjectGuid'
}

$identity = [pscustomobject]@{ DnsHostName = 'DC1.FIXTURE.INVALID'; DefaultNamingContext = 'dc=fixture,dc=invalid' }
$wrongHost = [pscustomobject]@{ DnsHostName = 'other.fixture.invalid'; DefaultNamingContext = $identity.DefaultNamingContext }
$wrongContext = [pscustomobject]@{ DnsHostName = $identity.DnsHostName; DefaultNamingContext = 'DC=other,DC=invalid' }
foreach ($probe in @(
    @{ Rows = @(); Reason = 'DirectoryIdentityUnavailable' },
    @{ Rows = @($wrongHost); Reason = 'DirectoryIdentityMismatch' },
    @{ Rows = @($wrongContext); Reason = 'DirectoryIdentityMismatch' },
    @{ Rows = @($identity, $identity); Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Rows = @($identity); Denied = $true; Reason = 'DirectoryReadDenied' }
)) {
    $state.IdentityReplies = $probe.Rows
    $state.DenyIdentity = [bool]$probe.Denied
    Assert-Result ($operations.Scan($plan, $credential)) $probe.Reason $null $null
    Assert-Trace 'Get-ADRootDSE'
}

$state.IdentityReplies = @($identity)
$state.DenyIdentity = $false
$disabled = [pscustomobject]@{
    ObjectGUID = $subject
    DistinguishedName = 'CN=Selected,OU=Fixture Computers,DC=fixture,DC=invalid'
    ObjectClass = @('top', 'person', 'organizationalPerson', 'user', 'computer')
    ObjectCategory = 'CN=Computer,CN=Schema,CN=Configuration,DC=fixture,DC=invalid'
    UserAccountControl = 4098
    Enabled = $true
}
$enabled = $disabled.PSObject.Copy()
$enabled.UserAccountControl = 4096
$enabled.Enabled = $false
$missing = $disabled.PSObject.Copy()
$missing.UserAccountControl = $null
$invalid = $disabled.PSObject.Copy()
$invalid.UserAccountControl = '4098'
$wrongComputer = $disabled.PSObject.Copy()
$wrongComputer.ObjectGUID = $other
$wrongClass = $disabled.PSObject.Copy()
$wrongClass.ObjectClass = @('top', 'person', 'user')
$wrongCategory = $disabled.PSObject.Copy()
$wrongCategory.ObjectCategory = 'CN=Person,CN=Schema,CN=Configuration,DC=fixture,DC=invalid'
$wrongOu = $disabled.PSObject.Copy()
$wrongOu.DistinguishedName = 'CN=Selected,OU=Child,OU=Fixture Computers,DC=fixture,DC=invalid'
$oversizedClasses = $disabled.PSObject.Copy()
$oversizedClasses.ObjectClass = @(1..17 | ForEach-Object { 'computer' })
$extraRow = [pscustomobject]@{ Trace = [Collections.Generic.List[string]]::new() }
$extraRow | Add-Member -MemberType ScriptProperty -Name ObjectGUID -Value {
    $this.Trace.Add('ObjectGUID')
    return [guid]::Empty
}
$discarded = $disabled.PSObject.Copy()
$discarded | Add-Member -NotePropertyName GetterTrace -NotePropertyValue ([Collections.Generic.List[string]]::new())
$discarded | Add-Member -MemberType ScriptProperty -Name ObjectGUID -Force -Value {
    $this.GetterTrace.Add('ObjectGUID')
    return [guid]'00112233-4455-4677-8899-aabbccddeeff'
}

foreach ($probe in @(
    @{ Rows = @($disabled); Reason = 'ReaderViewUnverified'; Guid = $subject; Enabled = $false },
    @{ Rows = @($enabled); Reason = 'ReaderViewUnverified'; Guid = $subject; Enabled = $true },
    @{ Rows = @(); Reason = 'NoSubjectsObserved' },
    @{ Rows = @($missing); Reason = 'UserAccountControlMissing'; Guid = $subject },
    @{ Rows = @($invalid); Reason = 'UserAccountControlInvalid'; Guid = $subject },
    @{ Rows = @($wrongComputer); Reason = 'SubjectIdentityMismatch' },
    @{ Rows = @($wrongClass); Reason = 'SubjectKindUnverified'; Guid = $subject },
    @{ Rows = @($wrongCategory); Reason = 'SubjectKindUnverified'; Guid = $subject },
    @{ Rows = @($wrongOu); Reason = 'SubjectOutOfScope' },
    @{ Rows = @($oversizedClasses); Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Rows = @($discarded, $extraRow); Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Rows = @($discarded); Denied = $true; Reason = 'DirectoryReadDenied' }
)) {
    $state.ComputerReplies = $probe.Rows
    $state.DenyComputer = [bool]$probe.Denied
    Assert-Result ($operations.Scan($plan, $credential)) $probe.Reason $probe.Guid $probe.Enabled
    Assert-Trace 'Get-ADRootDSE|Get-ADComputer'
}
Assert-Computer ($extraRow.Trace.Count -eq 0 -and $discarded.GetterTrace.Count -eq 0) (
    'The reader projected a row from a duplicate or failed response.'
)

$observed = [pscustomobject]@{
    Fields = $disabled
    Fixture = $state
    ReadProperties = [Collections.Generic.List[string]]::new()
}
foreach ($name in $disabled.PSObject.Properties.Name) {
    $getter = {
        if (-not $this.Fixture.ComputerSettled) {
            $this.ReadProperties.Add('BeforeSettlement')
        }
        $this.ReadProperties.Add($name)
        $value = $this.Fields.$name
        if ($value -is [array]) {
            return ,$value
        }
        return $value
    }.GetNewClosure()
    $observed | Add-Member -MemberType ScriptProperty -Name $name -Value $getter
}
$state.DenyComputer = $false
$state.ComputerReplies = @($observed)
foreach ($probe in @(
    @{ Row = $wrongComputer; Reason = 'SubjectIdentityMismatch'; Reads = 'ObjectGUID' },
    @{ Row = $wrongOu; Reason = 'SubjectOutOfScope'; Reads = 'ObjectGUID|DistinguishedName' },
    @{ Row = $disabled; Reason = 'ReaderViewUnverified'; Guid = $subject; Enabled = $false;
        Reads = 'ObjectGUID|DistinguishedName|ObjectClass|ObjectCategory|UserAccountControl' }
)) {
    $observed.Fields = $probe.Row
    Assert-Result ($operations.Scan($plan, $credential)) $probe.Reason $probe.Guid $probe.Enabled
    Assert-Trace 'Get-ADRootDSE|Get-ADComputer'
    Assert-Computer (($observed.ReadProperties -join '|') -ceq $probe.Reads) (
        'The computer projection read fields before settlement or beyond the admitted identity and scope.'
    )
    $observed.ReadProperties.Clear()
}

$evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
$typedDisabled = [ADAnalyzer.Assessment.UserRecord]::new(
    $subject, $disabled.DistinguishedName, [string[]]$disabled.ObjectClass, $disabled.ObjectCategory, 4098
)
$typedEnabled = [ADAnalyzer.Assessment.UserRecord]::new(
    $subject, $enabled.DistinguishedName, [string[]]@('computer'), 'Computer', 4096
)
$qualifiedSet = $evaluator.Evaluate($plan, $typedDisabled, $true, $true)
$qualifiedClear = $evaluator.Evaluate($plan, $typedEnabled, $true, $true)
$nonterminalSet = $evaluator.Evaluate($plan, $typedDisabled, $true, $false)
$outsidePopulation = [ADAnalyzer.Assessment.UserRecord]::new(
    $subject, $disabled.DistinguishedName, [string[]]@('user'), 'person', 514
)
$qualifiedExclusion = $evaluator.Evaluate($plan, $outsidePopulation, $true, $true)
$unqualifiedExclusion = $evaluator.Evaluate($plan, $outsidePopulation, $false, $true)
Assert-Computer ($qualifiedSet.Outcome -ceq 'Finding' -and $qualifiedSet.Reason -ceq 'ComputerDisabledSet' -and
    $qualifiedClear.Outcome -ceq 'ScopedNonfinding' -and $qualifiedClear.Reason -ceq 'ComputerDisabledClear' -and
    $nonterminalSet.Outcome -ceq 'Unknown' -and $nonterminalSet.Reason -ceq 'PageIncomplete' -and
    $qualifiedExclusion.Outcome -ceq 'NotApplicable' -and $qualifiedExclusion.Reason -ceq 'SubjectIsNotComputer' -and
    $unqualifiedExclusion.Outcome -ceq 'Unknown' -and $unqualifiedExclusion.Reason -ceq 'SubjectKindUnverified') (
        'The typed decision changed the configured flag or accepted incomplete coverage.'
    )
Assert-Trace ''

$typedCalls = [Collections.Generic.List[string]]::new()
$resolveReader = [Func[object, string]]{
    param($selectedCredential)

    return $selectedCredential.UserName
}
$unapprovedReader = [Func[object, string]]{
    param($selectedCredential)

    $typedCalls.Add('Reader')
    return $selectedCredential.UserName
}
$typedIdentity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]]{
    param($request, $selectedCredential)

    $typedCalls.Add('Identity')
    return [ADAnalyzer.Assessment.DirectoryIdentity]::new('dc1.fixture.invalid', 'DC=fixture,DC=invalid', $true)
}
$typedComputer = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]]{
    param($request, $selectedCredential)

    $typedCalls.Add('Computer')
    return [ADAnalyzer.Assessment.UserPage]::new(@($typedDisabled), $true, $true, $true, [datetimeoffset]::UtcNow)
}
$typedClock = [Func[datetimeoffset]]{
    $typedCalls.Add('Clock')
    return [datetimeoffset]::UtcNow
}
$typedProfile = [ADAnalyzer.Assessment.Profile]::new($profile)
Assert-ComputerApprovalRefusal {
    [ADAnalyzer.Assessment.Analyzer]::new($typedProfile, $unapprovedReader, $typedIdentity, $typedComputer)
}
Assert-ComputerApprovalRefusal {
    [ADAnalyzer.Assessment.Analyzer]::new($typedProfile, $unapprovedReader, $typedIdentity, $typedComputer, $typedClock)
}
$typedWorkerProfile = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($profile)
$manifestPath = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'ADEnvironment.psd1'))
Assert-ComputerApprovalRefusal {
    [ADAnalyzer.Assessment.Analyzer]::CreatePackagedWorker(
        $typedWorkerProfile, $unapprovedReader, $typedIdentity, $typedComputer, $manifestPath, $null, $null
    )
}
Assert-Computer ($typedCalls.Count -eq 0) 'Refused direct routes invoked a credential, provider or clock callback.'

$authorizedCalls = [Collections.Generic.List[string]]::new()
$directProbe = @{
    Case = ''
    Cancellation = $null
}
$authorizedDispatch = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]]{
    param($request, $selectedCredential, $response)

    Assert-Computer ([object]::ReferenceEquals($selectedCredential, $credential)) (
        'The named reader factory changed direct credential selection.'
    )
    $authorizedCalls.Add($request.Operation)
    switch -CaseSensitive ($request.Operation) {
        'ReadBoundDirectoryIdentity' {
            Assert-Computer ($response.TryAcceptRow()) 'The direct approved identity reply was not admitted.'
            $response.ObserveIdentity($profile.Server, $profile.NamingContext)
        }
        'ReadScopedComputerPage' {
            Assert-Computer ($request.PageSize -eq 1 -and $request.PopulationFilter -ceq $filter) (
                'Wrong direct approved computer request.'
            )
            if ($directProbe.Case -ceq 'Empty') {
                return
            }
            Assert-Computer ($response.TryAcceptRow()) 'The direct approved computer reply was not admitted.'
            if ($directProbe.Case -ceq 'AdmittedOnly') {
                return
            }

            Assert-Computer ($response.TryObserveAccountIdentity($subject) -and
                $response.TryObserveAccountScope($disabled.DistinguishedName)) 'Wrong direct approved computer row.'
            switch ($directProbe.Case) {
                'Denied' { $response.MarkUnavailable($true) }
                'Cancelled' { $directProbe.Cancellation.Cancel() }
                'Mapped' { $response.ObserveAccount([string[]]@('computer'), 'Computer', 4098) }
            }
        }
        default {
            throw 'Unexpected operation in the direct authorized computer reader.'
        }
    }
}
$typedApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($approval)
$authorizedAssessment = [ADAnalyzer.Assessment.Analyzer]::CreateAuthorizedReader(
    $typedProfile, $resolveReader, $typedApproval, $authorizedDispatch
).Assessment
$authorizedPlan = $authorizedAssessment.Plan()
Assert-Computer ($authorizedCalls.Count -eq 0) 'Direct approved Plan performed acquisition.'

foreach ($probe in @(
    @{ Case = 'Empty'; Reason = 'NoSubjectsObserved' }
    @{ Case = 'AdmittedOnly'; Reason = 'DirectoryReadResponseMalformed' }
    @{ Case = 'IdentityAndScope'; Reason = 'DirectoryReadResponseMalformed' }
    @{ Case = 'Denied'; Reason = 'DirectoryReadDenied' }
    @{ Case = 'Cancelled'; Reason = 'DirectoryReadCancelled' }
    @{ Case = 'Mapped'; Reason = 'ReaderViewUnverified'; Guid = $subject; Enabled = $false }
)) {
    $directProbe.Case = $probe.Case
    $authorizedCalls.Clear()
    $cancellation = [Threading.CancellationTokenSource]::new()
    try {
        $directProbe.Cancellation = $cancellation
        $authorizedScan = $authorizedAssessment.Scan($authorizedPlan, $credential, $cancellation.Token)
        Assert-Computer (($authorizedCalls -join '|') -ceq 'ReadBoundDirectoryIdentity|ReadScopedComputerPage' -and
            [object]::ReferenceEquals($authorizedScan.Plan, $authorizedPlan) -and
            $authorizedScan.Status -ceq 'Limited' -and $authorizedScan.Results.Count -eq 1 -and
            $authorizedScan.Results[0].Outcome -ceq 'Unknown' -and
            $authorizedScan.Results[0].Reason -ceq $probe.Reason -and
            $probe.Guid -eq $authorizedScan.Results[0].ObjectGuid -and
            $probe.Enabled -eq $authorizedScan.Results[0].Enabled) (
                "Unexpected direct approved Scan result for '$($probe.Case)'."
            )
    }
    finally {
        $directProbe.Cancellation = $null
        $cancellation.Dispose()
    }
}
Assert-Trace ''

"PASS direct authorized account response settlement 6 via $Loader"
"PASS unpacked selected disabled computer via $Loader"
