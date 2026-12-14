[CmdletBinding()]
param([Parameter(Mandatory)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$env:ADPS_LoadDefaultDrive = '0'

function Assert-ReaderFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

$subject = [guid]'00112233-4455-4677-8899-aabbccddeeff'
$other = [guid]'90a846fb-516f-4413-9849-8a52b6d968f1'
$profile = @{
    ProfileId = 'authorized-reader-fixture/v1'
    CheckId = 'named-disabled-reader'
    RuleId = 'ACCOUNT.DISABLED_STATE'
    DirectoryAuthority = 'directory-fixture'
    SourceId = 'source-fixture'
    Server = 'dc1.fixture.invalid'
    NamingContext = 'DC=fixture,DC=invalid'
    ReaderViewId = 'view-fixture'
    ReaderIdentity = 'reader@fixture.invalid'
    ScopeId = 'scope-fixture'
    SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
    SubjectGuid = $subject
}
$now = [datetimeoffset]::UtcNow
$approval = @{
    Profile = $profile.Clone()
    ValidFrom = $now.AddMinutes(-1)
    ValidThrough = $now.AddMinutes(10)
    MaximumDuration = [timespan]::FromSeconds(10)
}
$credential = [pscredential]::new('reader@fixture.invalid', [Security.SecureString]::new())
$state = @{
    Lookups = [Collections.Generic.List[string]]::new()
    Calls = [Collections.Generic.List[string]]::new()
    Ambient = [Collections.Generic.List[string]]::new()
    InvalidArguments = [Collections.Generic.List[string]]::new()
    Settled = [Collections.Generic.List[string]]::new()
    Credential = $credential
    Legacy = $false
    LegacyNamed = $false
    RootReplies = @()
    UserReplies = @()
    DelayMilliseconds = 0
    Failure = $null
    Cancellation = $null
    CancelAfterIdentity = $false
    CancelAfterUser = $false
}
$forbidden = @(
    'Get-ADRootDSE', 'Get-ADUser', 'Get-ADDomain', 'Get-ADForest', 'Get-ADGroup', 'Get-ADGroupMember',
    'Get-ADObject', 'Get-ADComputer', 'Get-ADUserResultantPasswordPolicy', 'Get-ADDomainController',
    'Get-ADTrust', 'Get-CimInstance', 'New-PSDrive', 'Set-ADObject', 'Set-ADUser', 'Disable-ADAccount',
    'Enable-ADAccount', 'New-ADUser', 'Remove-ADUser', 'Set-ADAccountPassword'
)

function script:Stop-ReaderFixtureAmbientAttempt {
    $state.Ambient.Add([string]$MyInvocation.InvocationName)
    throw 'The fixture stopped an ambient directory operation.'
}

foreach ($name in $forbidden) {
    Set-Alias -Name $name -Value Stop-ReaderFixtureAmbientAttempt -Scope Script
}
$scope = Import-Module -Name (Join-Path $RepositoryRoot 'ADEnvironment.psd1') -PassThru
$factory = Get-Command -Name New-ADAnalyzer -CommandType Function
$expectedSource = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1'))
Assert-ReaderFixture ($scope.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
    [string]::Equals($expectedSource, $factory.ScriptBlock.File, [StringComparison]::OrdinalIgnoreCase) -and
    $null -eq (Get-PSDrive -Name AD -ErrorAction SilentlyContinue) -and $state.Ambient.Count -eq 0) (
        'The fixture must reach the factory from the real manifest without an ambient drive.'
    )

$operations = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $approval).Assessment
$plan = $operations.Plan()
$nativeHeld = $operations.Scan($plan, $credential)
Assert-ReaderFixture ($nativeHeld.Status -ceq 'Limited' -and
    $nativeHeld.Results[0].Reason -ceq 'DirectoryReadTransportUnqualified' -and $state.Ambient.Count -eq 0) (
        'The held native reader must return Limited before attempting directory I/O.'
    )

& $scope {
    param($State, $Forbidden)

    $script:AuthorizedReaderFixtureState = $State
    function script:Stop-ReaderFixtureModuleAmbientAttempt {
        $script:AuthorizedReaderFixtureState.Ambient.Add([string]$MyInvocation.InvocationName)
        throw 'The fixture stopped an ambient directory operation inside the module.'
    }
    foreach ($name in $Forbidden) {
        Set-Alias -Name $name -Value Stop-ReaderFixtureModuleAmbientAttempt -Scope Script
    }
    function script:Get-ADAnalyzerDirectoryCommand {
        param([string]$Name, [switch]$AuthorizedReader)

        $state = $script:AuthorizedReaderFixtureState
        $state.Lookups.Add($Name)
        if ($AuthorizedReader.IsPresent -eq $state.Legacy) {
            $state.InvalidArguments.Add('ReaderSelection')
            throw 'The raw observer received the wrong reader selection.'
        }
        switch -CaseSensitive ($Name) {
            'Get-ADRootDSE' { Get-Command Invoke-ReaderFixtureIdentity -CommandType Function }
            'Get-ADUser' { Get-Command Invoke-ReaderFixtureAccount -CommandType Function }
            default {
                $state.InvalidArguments.Add($Name)
                throw 'The raw observer refused an unrelated command.'
            }
        }
    }
    function script:Assert-ReaderFixtureArgument {
        param([string]$Command, [System.Collections.IDictionary]$Arguments)

        $state = $script:AuthorizedReaderFixtureState
        $state.Calls.Add($Command)
        $valid = $Arguments.Server -ceq 'dc1.fixture.invalid' -and
            [object]::ReferenceEquals($state.Credential, $Arguments.Credential) -and
            [string]$Arguments.ErrorAction -ceq 'Stop'
        if ($Command -ceq 'Get-ADRootDSE') {
            $valid = $valid -and $Arguments.Count -eq 4 -and
                ($Arguments.Properties -join '|') -ceq 'dnsHostName|defaultNamingContext'
        }
        else {
            $expectedFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\33\22\11\00\55\44\77\46\88\99\AA\BB\CC\DD\EE\FF))'
            $expectedRows = 1
            if ($state.Legacy) {
                $expectedRows = 4
                if (-not $state.LegacyNamed) {
                    $expectedFilter = '(&(objectClass=user)(objectCategory=person))'
                }
            }
            $valid = $valid -and $Arguments.Count -eq 9 -and
                $Arguments.SearchBase -ceq 'OU=Fixture Users,DC=fixture,DC=invalid' -and
                $Arguments.SearchScope -ceq 'OneLevel' -and $Arguments.LDAPFilter -ceq $expectedFilter -and
                ($Arguments.Properties -join '|') -ceq 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName' -and
                $Arguments.ResultPageSize -eq $expectedRows -and $Arguments.ResultSetSize -eq $expectedRows
        }
        if (-not $valid) {
            $state.InvalidArguments.Add($Command)
            throw 'The raw observer refused incorrect directory arguments.'
        }
    }
    function script:Invoke-ReaderFixtureIdentity {
        [CmdletBinding()]
        param([string]$Server, [pscredential]$Credential, [string[]]$Properties)

        Assert-ReaderFixtureArgument Get-ADRootDSE $PSBoundParameters
        $state = $script:AuthorizedReaderFixtureState
        foreach ($reply in $state.RootReplies) {
            $reply
        }
        if ($state.CancelAfterIdentity) {
            $state.Cancellation.Cancel()
        }
        if ($state.DelayMilliseconds -gt 0) {
            Start-Sleep -Milliseconds $state.DelayMilliseconds
        }
        $state.Settled.Add('Get-ADRootDSE')
    }
    function script:Invoke-ReaderFixtureAccount {
        [CmdletBinding()]
        param([string]$Server, [pscredential]$Credential, [string]$SearchBase, [string]$SearchScope,
            [string]$LDAPFilter, [string[]]$Properties, [int]$ResultPageSize, [int]$ResultSetSize)

        Assert-ReaderFixtureArgument Get-ADUser $PSBoundParameters
        $state = $script:AuthorizedReaderFixtureState
        try {
            foreach ($reply in $state.UserReplies) {
                $reply
            }
            if ($state.CancelAfterUser) {
                $state.Cancellation.Cancel()
            }
            if ($null -ne $state.Failure) {
                Write-Error -Message 'Synthetic raw failure with discarded diagnostic.' -Category $state.Failure
            }
        }
        finally {
            $state.Settled.Add('Get-ADUser')
        }
    }
} $state $forbidden

& $scope {
    try { $null = Get-ADAnalyzerDirectoryCommand -Name Get-ADGroup -AuthorizedReader } catch { }
    try { $null = Set-ADUser } catch { }
}
Assert-ReaderFixture (($state.Lookups -join '|') -ceq 'Get-ADGroup' -and
    ($state.InvalidArguments -join '|') -ceq 'Get-ADGroup' -and ($state.Ambient -join '|') -ceq 'Set-ADUser' -and
    $state.Calls.Count -eq 0) 'The observer did not record refused discovery and write attempts.'
$state.Lookups.Clear()
$state.InvalidArguments.Clear()
$state.Ambient.Clear()

function Assert-ReaderTrace([string]$Expected) {
    Assert-ReaderFixture (($state.Lookups -join '|') -ceq $Expected -and ($state.Calls -join '|') -ceq $Expected -and
        ($state.Settled -join '|') -ceq $Expected -and $state.InvalidArguments.Count -eq 0 -and $state.Ambient.Count -eq 0) (
            "Unexpected lookup, I/O, settlement or ambient attempt for '$Expected'."
        )
    $state.Lookups.Clear()
    $state.Calls.Clear()
    $state.Settled.Clear()
}

function Assert-ReaderResult($Result, $ExpectedPlan, [string]$Reason, $ObjectGuid, $Enabled) {
    Assert-ReaderFixture ([object]::ReferenceEquals($Result.Plan, $ExpectedPlan) -and $Result.Status -ceq 'Limited' -and
        $Result.Results.Count -eq 1 -and $Result.Results[0].Outcome -ceq 'Unknown' -and
        $Result.Results[0].Reason -ceq $Reason -and $ObjectGuid -eq $Result.Results[0].ObjectGuid -and
        $Enabled -eq $Result.Results[0].Enabled) (
            "Unexpected directory result for '$Reason'."
        )
}

function Assert-ReaderRefusal([scriptblock]$Action, [string]$Message) {
    $failure = $null
    try { $null = & $Action } catch { $failure = $_.Exception }
    Assert-ReaderFixture ($null -ne $failure -and $failure.Message.Contains($Message)) 'The precondition did not refuse.'
    Assert-ReaderTrace ''
}

function Assert-ReaderBindingRefusal([scriptblock]$Action) {
    $failure = $null
    try {
        $null = & $Action
    }
    catch {
        $failure = $_
    }
    Assert-ReaderFixture ($failure.Exception -is [Management.Automation.ParameterBindingException] -and
        ($failure.FullyQualifiedErrorId -split ',')[0] -ceq 'AmbiguousParameterSet') (
        'Worker plus foreground approval must fail at parameter binding.'
    )
    Assert-ReaderTrace ''
}

Add-Type -TypeDefinition @'
using System;
using System.Collections;

public sealed class AuthorizedReaderFixtureApprovalMap : Hashtable
{
    public static int Reads;

    public AuthorizedReaderFixtureApprovalMap(IDictionary source) : base(source) {}

    public override int Count
    {
        get { Reads++; return base.Count; }
    }

    public override object this[object key]
    {
        get { Reads++; return base[key]; }
        set { base[key] = value; }
    }

    public override IDictionaryEnumerator GetEnumerator()
    {
        Reads++;
        return base.GetEnumerator();
    }
}

public sealed class AuthorizedReaderFixtureApprovalComparer : IEqualityComparer
{
    public static int Reads;

    bool IEqualityComparer.Equals(object left, object right)
    {
        Reads++;
        return StringComparer.OrdinalIgnoreCase.Equals((string)left, (string)right);
    }

    int IEqualityComparer.GetHashCode(object value)
    {
        Reads++;
        return StringComparer.OrdinalIgnoreCase.GetHashCode((string)value);
    }
}
'@

$customOuter = [AuthorizedReaderFixtureApprovalMap]::new($approval)
[AuthorizedReaderFixtureApprovalMap]::Reads = 0
Assert-ReaderRefusal {
    New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $customOuter
} 'directory read approval must be a native'
$customNested = $approval.Clone()
$customNested.Profile = [AuthorizedReaderFixtureApprovalMap]::new($profile)
Assert-ReaderRefusal {
    New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $customNested
} 'approved directory profile must be a native'
$executableApproval = [pscustomobject]@{}
$executableApproval | Add-Member -MemberType ScriptProperty -Name Profile -Value {
    [AuthorizedReaderFixtureApprovalMap]::Reads++
    throw 'The approval ran an executable getter.'
}
Assert-ReaderRefusal {
    New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $executableApproval
} 'directory read approval must be a native'
Assert-ReaderFixture ([AuthorizedReaderFixtureApprovalMap]::Reads -eq 0) 'The approval inspected executable input.'

$extraApproval = $approval.Clone()
$extraApproval.Unapproved = $true
Assert-ReaderRefusal {
    New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $extraApproval
} 'directory read approval has too many fields'
$oversizedProfile = $approval.Clone()
$oversizedProfile.Profile = $profile.Clone()
$oversizedProfile.Profile.SearchBase = 'x' * 4097
Assert-ReaderRefusal {
    New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $oversizedProfile
} 'approved directory profile contains text beyond the allowed length'
$cyclicProfile = $approval.Clone()
$cyclicProfile.Profile = $profile.Clone()
$cyclicProfile.Profile.SearchBase = $cyclicProfile.Profile
Assert-ReaderRefusal {
    New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $cyclicProfile
} 'approved directory profile contains an unsupported field value'

$comparer = [AuthorizedReaderFixtureApprovalComparer]::new()
$outerWithComparer = [hashtable]::new($approval, $comparer)
$outerWithComparer.Profile = [hashtable]::new($profile, $comparer)
[AuthorizedReaderFixtureApprovalComparer]::Reads = 0
$checked = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $outerWithComparer).Assessment
Assert-ReaderFixture ($checked.Plan().UserRequest.PageSize -eq 1 -and
    [AuthorizedReaderFixtureApprovalComparer]::Reads -eq 0) 'The approval ran a caller-owned comparer.'
Assert-ReaderTrace ''

$typedProfile = [ADAnalyzer.Assessment.Profile]::new($profile)
$typedReader = [Func[object, string]] { 'unused-reader' }
$directRefusal = $null
try {
    $null = [ADAnalyzer.Assessment.Analyzer]::new($typedProfile, $typedReader, $null, $null)
}
catch {
    $directRefusal = $_.Exception.GetBaseException()
}
Assert-ReaderFixture ($directRefusal -is [ArgumentNullException] -and $directRefusal.ParamName -ceq 'readIdentity') (
    'The authorized reader changed the legacy direct constructor binding.'
)

$directCredential = [object]::new()
$directReader = [Func[object, string]] ({
    param($Presented)
    if ([object]::ReferenceEquals($Presented, $directCredential)) {
        $profile.ReaderIdentity
    }
}.GetNewClosure())
$directCalls = [Collections.Generic.List[string]]::new()
$directDispatch = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]] ({
    param($Request, $Presented, $Response)
    if (-not [object]::ReferenceEquals($Presented, $directCredential) -or -not $Response.TryAcceptRow()) {
        throw 'The direct reader changed its credential or first admitted row.'
    }
    $directCalls.Add($Request.Operation)
    switch -CaseSensitive ($Request.Operation) {
        'ReadBoundDirectoryIdentity' {
            $Response.ObserveIdentity($profile.Server, $profile.NamingContext)
        }
        'ReadScopedUserPage' {
            if (-not $Response.TryObserveAccountIdentity($subject) -or
                -not $Response.TryObserveAccountScope('CN=Direct Fixture,OU=Fixture Users,DC=fixture,DC=invalid')) {
                throw 'The direct reader refused the selected subject.'
            }
            $Response.ObserveAccount([string[]]@('user'), 'person', 514)
        }
        default {
            throw 'The direct reader widened its requested operations.'
        }
    }
}.GetNewClosure())
$directApproval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($approval)
$direct = [ADAnalyzer.Assessment.Analyzer]::CreateAuthorizedReader(
    $typedProfile, $directReader, $directApproval, $directDispatch
).Assessment
$directPlan = $direct.Plan()
Assert-ReaderResult ($direct.Scan($directPlan, $directCredential)) $directPlan 'ReaderViewUnverified' $subject $false
Assert-ReaderFixture (($directCalls -join '|') -ceq 'ReadBoundDirectoryIdentity|ReadScopedUserPage') (
    'The named reader factory changed direct synthetic dispatch.'
)
Assert-ReaderTrace ''

Assert-ReaderBindingRefusal {
    New-ADAnalyzer -WorkerProfile $profile -UseScanWorker -DirectoryReadApproval $approval
}
Assert-ReaderBindingRefusal {
    New-ADAnalyzer -ProfilePath 'not-an-approved-profile-file.psd1' -DirectoryReadApproval $approval -UseScanWorker
}
Assert-ReaderRefusal { $operations.Start($plan, $credential) } 'requires an assessment configured for the packaged scan worker'
$worker = (New-ADAnalyzer -WorkerProfile $profile -UseScanWorker).Assessment
$workerPlan = $worker.Plan()
Assert-ReaderRefusal {
    $worker.Scan($workerPlan, $credential, [Threading.CancellationToken]::None)
} 'requires a foreground authorized reader'

foreach ($field in 'Server', 'DirectoryAuthority', 'SourceId', 'ReaderViewId', 'ReaderIdentity', 'ScopeId',
    'SearchBase', 'NamingContext', 'SubjectGuid', 'RuleId') {
    $changed = $profile.Clone()
    $changed[$field] = switch ($field) {
        'Server' { 'other.fixture.invalid' }
        'SearchBase' { 'OU=Other,DC=fixture,DC=invalid' }
        'NamingContext' { 'DC=other,DC=invalid' }
        'SubjectGuid' { $other }
        'RuleId' { 'ACCOUNT.NONDELEGABLE_REQUIRED' }
        default { 'unapproved' }
    }
    if ($field -eq 'NamingContext') {
        $changed.SearchBase = 'OU=Fixture Users,DC=other,DC=invalid'
    }
    Assert-ReaderRefusal { New-ADAnalyzer -DirectoryProfile $changed -DirectoryReadApproval $approval } 'approval'
}

$wrong = [pscredential]::new('other@fixture.invalid', [Security.SecureString]::new())
Assert-ReaderRefusal { $operations.Scan($plan, $wrong) } 'credential'
Assert-ReaderRefusal { $operations.Scan($plan, $null) } 'credential'
$disposedPassword = [Security.SecureString]::new()
$disposedCredential = [pscredential]::new($profile.ReaderIdentity, $disposedPassword)
$disposedPassword.Dispose()
try {
    $state.Credential = $disposedCredential
    Assert-ReaderRefusal { $operations.Scan($plan, $disposedCredential) } 'usable explicit credential'
}
finally {
    $state.Credential = $credential
}
Assert-ReaderRefusal { $operations.Collect($plan, $credential) } 'exact Scan'
Assert-ReaderRefusal { $operations.PlanRecheck($null, $null) } 'exact Scan'
$invalidDuration = $approval.Clone()
$invalidDuration.MaximumDuration = [timespan]::Zero
Assert-ReaderRefusal { New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $invalidDuration } 'duration'
$foreignPlan = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $approval).Assessment.Plan()
Assert-ReaderRefusal { $operations.Scan($foreignPlan, $credential) } 'issued by this assessment'

$expired = $approval.Clone()
$expired.ValidFrom = $now.AddMinutes(-10)
$expired.ValidThrough = $now.AddMinutes(-5)
$expiredOperations = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $expired).Assessment
$expiredPlan = $expiredOperations.Plan()
Assert-ReaderResult ($expiredOperations.Scan($expiredPlan, $credential)) $expiredPlan 'DirectoryReadApprovalUnavailable' $null $null
Assert-ReaderTrace ''

$cancel = [Threading.CancellationTokenSource]::new()
try {
    $cancel.Cancel()
    Assert-ReaderResult ($operations.Scan($plan, $credential, $cancel.Token)) $plan 'DirectoryReadCancelled' $null $null
    Assert-ReaderTrace ''
}
finally {
    $cancel.Dispose()
}

$identity = [pscustomobject]@{
    DnsHostName = 'DC1.FIXTURE.INVALID'
    DefaultNamingContext = 'dc=fixture,dc=invalid'
}
$user = [pscustomobject]@{
    ObjectGUID = $subject
    DistinguishedName = 'CN=Selected Fixture,OU=Fixture Users,DC=fixture,DC=invalid'
    ObjectClass = [string[]]@('top', 'person', 'organizationalPerson', 'user')
    ObjectCategory = 'CN=Person,CN=Schema,CN=Configuration,DC=fixture,DC=invalid'
    UserAccountControl = 514
    UnapprovedField = 'unrequested field'
}
$root = 'Get-ADRootDSE'
$both = 'Get-ADRootDSE|Get-ADUser'
$state.RootReplies = @($identity)
$readProperties = [Collections.Generic.List[string]]::new()
$observedRow = [pscustomobject]@{ Fields = $user; ReadProperties = $readProperties; Settled = $state.Settled }
foreach ($name in $user.PSObject.Properties.Name) {
    $getter = {
        if (-not $this.Settled.Contains('Get-ADUser')) {
            $this.ReadProperties.Add('BeforeSettlement')
        }
        $this.ReadProperties.Add($name)
        $value = $this.Fields.$name
        if ($value -is [array]) {
            return ,$value
        }
        return $value
    }.GetNewClosure()
    $observedRow | Add-Member -MemberType ScriptProperty -Name $name -Value $getter
}
$state.UserReplies = @($observedRow)
$approval.Profile.SubjectGuid = $other
$result = $operations.Scan($plan, $credential)
Assert-ReaderResult $result $plan 'ReaderViewUnverified' $subject $false
Assert-ReaderFixture ($result.ObservedAt -gt $now -and $plan.UserRequest.PageSize -eq 1 -and
    $null -eq $plan.UserRequest.ContinuationToken -and
    ($readProperties -join '|') -ceq 'ObjectGUID|DistinguishedName|ObjectClass|ObjectCategory|UserAccountControl' -and
    (ConvertTo-Json -InputObject $result -Depth 8) -notmatch 'Selected Fixture|UnapprovedField|SecureString') (
        'The observed result retained raw attributes, exceeded the bound or lost its observation time.'
    )
Assert-ReaderTrace $both
$readProperties.Clear()

foreach ($probe in @(
    @{ Replies = @(); Reason = 'DirectoryIdentityUnavailable' },
    @{ Replies = @([pscustomobject]@{ DnsHostName = 'other.fixture.invalid'; DefaultNamingContext = $identity.DefaultNamingContext });
        Reason = 'DirectoryIdentityMismatch' },
    @{ Replies = @([pscustomobject]@{ DnsHostName = $identity.DnsHostName; DefaultNamingContext = 'DC=other,DC=invalid' });
        Reason = 'DirectoryIdentityMismatch' },
    @{ Replies = @([pscustomobject]@{ DnsHostName = ('x' * 4097); DefaultNamingContext = $identity.DefaultNamingContext });
        Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Replies = @($identity, $identity); Reason = 'DirectoryReadResponseLimitExceeded' }
)) {
    $state.RootReplies = $probe.Replies
    Assert-ReaderResult ($operations.Scan($plan, $credential)) $plan $probe.Reason $null $null
    Assert-ReaderTrace $root
}

$state.RootReplies = @($identity)
$outside = $user | Select-Object *
$outside.DistinguishedName = 'CN=Out Of Scope,OU=Other,DC=fixture,DC=invalid'
$foreign = $user | Select-Object *
$foreign.ObjectGUID = $other
$observedRow.Fields = $foreign
$state.UserReplies = @($observedRow)
Assert-ReaderResult ($operations.Scan($plan, $credential)) $plan 'SubjectIdentityMismatch' $null $null
Assert-ReaderTrace $both
Assert-ReaderFixture (($readProperties -join '|') -ceq 'ObjectGUID') 'A wrong subject exposed fields beyond its identity.'
$readProperties.Clear()
$observedRow.Fields = $outside
Assert-ReaderResult ($operations.Scan($plan, $credential)) $plan 'SubjectOutOfScope' $null $null
Assert-ReaderTrace $both
Assert-ReaderFixture (($readProperties -join '|') -ceq 'ObjectGUID|DistinguishedName') (
    'An out-of-scope subject exposed fields beyond its identity and scope.'
)
$readProperties.Clear()
$observedRow.Fields = $user
$missing = $user | Select-Object *
$missing.UserAccountControl = $null
$malformed = $user | Select-Object *
$malformed.UserAccountControl = '514'
$oversized = $user | Select-Object *
$oversized.ObjectClass = [string[]]@(1..17 | ForEach-Object { 'user' })
$oversizedName = $user | Select-Object *
$oversizedName.DistinguishedName = 'CN=' + ('x' * 4097) + ',OU=Fixture Users,DC=fixture,DC=invalid'
$getterTrace = [Collections.Generic.List[string]]::new()
$excess = [pscustomobject]@{ GetterTrace = $getterTrace }
$excess | Add-Member -MemberType ScriptProperty -Name ObjectGUID -Value {
    $this.GetterTrace.Add('ObjectGUID')
    return [guid]::Empty
}
foreach ($probe in @(
    @{ Rows = @(); Reason = 'NoSubjectsObserved' },
    @{ Rows = @($outside); Reason = 'SubjectOutOfScope' },
    @{ Rows = @($foreign); Reason = 'SubjectIdentityMismatch' },
    @{ Rows = @($missing); Reason = 'UserAccountControlMissing'; Guid = $subject },
    @{ Rows = @($malformed); Reason = 'UserAccountControlInvalid'; Guid = $subject },
    @{ Rows = @($oversized); Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Rows = @($oversizedName); Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Rows = @($observedRow, $excess); Reason = 'DirectoryReadResponseLimitExceeded' },
    @{ Rows = @($observedRow); Failure = 'PermissionDenied'; Reason = 'DirectoryReadDenied' }
)) {
    $state.UserReplies = $probe.Rows
    $state.Failure = $probe.Failure
    Assert-ReaderResult ($operations.Scan($plan, $credential)) $plan $probe.Reason $probe.Guid $null
    Assert-ReaderTrace $both
}
Assert-ReaderFixture ($getterTrace.Count -eq 0 -and $readProperties.Count -eq 0) (
    'The reader projected an overflow or late-denied reply.'
)
$state.Failure = $null

foreach ($phase in 'Identity', 'User') {
    $cancel = [Threading.CancellationTokenSource]::new()
    try {
        $state.Cancellation = $cancel
        $state.CancelAfterIdentity = $phase -ceq 'Identity'
        $state.CancelAfterUser = $phase -ceq 'User'
        Assert-ReaderResult ($operations.Scan($plan, $credential, $cancel.Token)) $plan 'DirectoryReadCancelled' $null $null
        $expected = if ($phase -ceq 'Identity') { $root } else { $both }
        Assert-ReaderTrace $expected
    }
    finally {
        $state.Cancellation = $null
        $state.CancelAfterIdentity = $false
        $state.CancelAfterUser = $false
        $cancel.Dispose()
    }
}

$bounded = $approval.Clone()
$bounded.Profile = $profile.Clone()
$bounded.MaximumDuration = [timespan]::FromMilliseconds(1000)
$short = (New-ADAnalyzer -DirectoryProfile $profile -DirectoryReadApproval $bounded).Assessment
$shortPlan = $short.Plan()
$state.DelayMilliseconds = 1250
Assert-ReaderResult ($short.Scan($shortPlan, $credential)) $shortPlan 'DirectoryReadTimeLimitExceeded' $null $null
Assert-ReaderTrace $root
$state.DelayMilliseconds = 0

$state.Legacy = $true
$state.LegacyNamed = $true
$legacyNamed = (New-ADAnalyzer -DirectoryProfile $profile).Assessment
$legacyNamedPlan = $legacyNamed.Plan()
$legacyEvidence = $legacyNamed.Collect($legacyNamedPlan, $credential)
Assert-ReaderTrace $both
Assert-ReaderRefusal { $operations.Evaluate($plan, $legacyEvidence) } 'does not match'
$legacyEvaluation = $legacyNamed.Evaluate($legacyNamedPlan, $legacyEvidence)
Assert-ReaderResult $legacyEvaluation $legacyNamedPlan 'ReaderViewUnverified' $subject $false
Assert-ReaderTrace ''

$state.LegacyNamed = $false
$default = $profile.Clone()
$default.Remove('RuleId')
$default.Remove('SubjectGuid')
$legacy = (New-ADAnalyzer -DirectoryProfile $default).Assessment
$legacyPlan = $legacy.Plan()
$legacyResult = $legacy.Scan($legacyPlan, $credential)
Assert-ReaderFixture ($legacyPlan.UserRequest.PageSize -eq 4 -and $legacyResult.Status -ceq 'Limited') (
    'The opt-in reader changed the default legacy Scan.'
)
Assert-ReaderTrace $both

'PASS unpacked manifest bounded authorized directory reader'
