[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RepositoryRoot,

    [ValidateSet('Packaged', 'Direct', 'A82Packaged', 'A82Direct')]
    [string]$Case = 'Packaged',

    [ValidateSet('Class', 'Command')]
    [string]$Loader = 'Class'
)

$ErrorActionPreference = 'Stop'

function Assert-D38([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

$script:D38State = @{
    Authority = 'directory-fixture-a'
    NamingContext = 'DC=fixture,DC=invalid'
    Server = 'dc1.fixture.invalid'
    Scope = 'scope-fixture-users'
    SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
    UserDn = 'CN=D38 Fixture User,OU=Fixture Users,DC=fixture,DC=invalid'
    UserId = [guid]'11111111-1111-4111-8111-111111111111'
    ObjectClasses = @('top', 'person', 'organizationalPerson', 'user')
    Credential = [pscredential]::new('reader-fixture-a@fixture.invalid', [Security.SecureString]::new())
    AmbientAttempts = [Collections.Generic.List[string]]::new()
    Trace = [Collections.Generic.List[object]]::new()
    ResponseCount = 0
}

function Stop-D38AmbientProvider {
    $script:D38State.AmbientAttempts.Add([string]$MyInvocation.InvocationName)
    throw 'The scoped fixture attempted a provider operation outside the substituted leaf.'
}

$forbidden = @(
    'Import-Module', 'Get-ADRootDSE', 'Get-ADDomain', 'Get-ADComputer', 'Get-ADUser',
    'Get-ADGroup', 'Get-ADGroupMember', 'Get-ADObject', 'Get-ADForest', 'Get-ADTrust',
    'Get-ADDomainController', 'Get-ADUserResultantPasswordPolicy', 'Get-ADServiceAccount',
    'Get-ADAnalyzerDirectoryData', 'Get-ADAnalyzerGpo', 'Get-ADAnalyzerGpoReport', 'Get-ADAnalyzerHostData',
    'Get-GPO', 'Get-GPOReport', 'Get-GPInheritance', 'Get-CimInstance', 'Invoke-Command',
    'Get-Acl', 'New-PSDrive', 'Set-ADObject', 'Set-ADUser', 'Disable-ADAccount'
)
$commandScope = $null
if ($Loader -ceq 'Command') {
    Assert-D38 ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) 'The real package manifest test requires Windows.'
    Assert-D38 (@(Get-Module -ListAvailable -Name ActiveDirectory, GroupPolicy).Count -eq 0) (
        'An installed RSAT module invalidates the package fixture.'
    )
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:ADPS_LoadDefaultDrive = '0'
    $manifest = Join-Path $RepositoryRoot 'ADEnvironment.psd1'
    $commandScope = Import-Module -Name $manifest -PassThru -ErrorAction Stop -WarningAction SilentlyContinue
    $factory = Get-Command -Name New-ADAnalyzer -CommandType Function -ErrorAction Stop
    $source = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'bin/ADScopedAssessment.ps1'))
    Assert-D38 ($commandScope.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
        [string]::Equals($source, $factory.ScriptBlock.File, [StringComparison]::OrdinalIgnoreCase) -and
        $null -eq (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) (
        'The exported factory did not resolve to the real package or an ambient AD drive was created.'
    )
}
else {
    foreach ($name in $forbidden) {
        Set-Alias -Name $name -Value Stop-D38AmbientProvider -Scope Script -Force
    }
    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
}

# D38-source-independent-fixtures.json, SHA-256 b8145e7b2c49d7224a8a6b6d391710f99449c619dba370f1ea2368906d488a68.
# The controlled-d38-scoped-provider-io observer owns these expectations, independently of the plan and dispatch.
$script:D38State.Allowed = @(
    [pscustomobject][ordered]@{
        Operation = 'ReadBoundDirectoryIdentity'
        DirectoryAuthority = 'directory-fixture-a'
        SourceId = 'source-fixture-a'
        Server = 'dc1.fixture.invalid'
        ReaderViewId = 'reader-fixture-a'
        ReaderIdentity = 'reader-fixture-a@fixture.invalid'
    }
    [pscustomobject][ordered]@{
        Operation = 'ReadScopedUserPage'
        DirectoryAuthority = 'directory-fixture-a'
        SourceId = 'source-fixture-a'
        Server = 'dc1.fixture.invalid'
        ReaderViewId = 'reader-fixture-a'
        ReaderIdentity = 'reader-fixture-a@fixture.invalid'
        ScopeId = 'scope-fixture-users'
        SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
        SearchScope = 'OneLevel'
        PopulationFilter = '(&(objectClass=user)(objectCategory=person))'
        Properties = @('objectGUID', 'userAccountControl', 'objectClass', 'objectCategory', 'distinguishedName')
        PageSize = 4
        ContinuationToken = $null
    }
)

function New-D38Profile {
    @{
        ProfileId = 'profile-fixture-a/v1'
        CheckId = 'check-d38-fixture'
        DirectoryAuthority = 'directory-fixture-a'
        NamingContext = 'DC=fixture,DC=invalid'
        SourceId = 'source-fixture-a'
        Server = 'dc1.fixture.invalid'
        ReaderViewId = 'reader-fixture-a'
        ReaderIdentity = 'reader-fixture-a@fixture.invalid'
        ScopeId = 'scope-fixture-users'
        SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
        AllowPasswordNeverExpires = $false
    }
}

function Reset-D38Observer {
    $script:D38State.Trace.Clear()
    $script:D38State.ResponseCount = 0
}

function Read-D38FixtureResponse([string]$Dispatched, $Request, [pscredential]$Credential, [hashtable]$Fixture) {
    $attempt = [pscustomobject][ordered]@{
        Dispatched = $Dispatched
        Request = $Request
        Credential = $Credential
        Disposition = 'Refused'
    }
    $Fixture.Trace.Add($attempt)

    if ($Fixture.ResponseCount -ge $Fixture.Allowed.Count) {
        throw 'D38 fixture refused provider attempt: no more responses are allowed.'
    }
    $expected = $Fixture.Allowed[$Fixture.ResponseCount]
    if ($Dispatched -cne $expected.Operation -or
        -not [object]::ReferenceEquals($Credential, $Fixture.Credential)) {
        throw 'D38 fixture refused provider attempt: operation order or credential.'
    }
    foreach ($field in $expected.PSObject.Properties.Name) {
        $actualValue = $Request.$field
        $expectedValue = $expected.$field
        if ($field -ceq 'Properties') {
            if ($null -eq $actualValue -or
                (@($actualValue) -join '|') -cne ($expectedValue -join '|')) {
                throw 'D38 fixture refused provider attempt: Properties.'
            }
        }
        elseif ($null -eq $expectedValue) {
            if ($null -ne $actualValue) {
                throw "D38 fixture refused provider attempt: $field must be absent."
            }
        }
        elseif ($null -eq $actualValue -or $actualValue -cne $expectedValue) {
            throw "D38 fixture refused provider attempt: $field."
        }
    }

    $attempt.Disposition = 'Allowed'
    $Fixture.ResponseCount++

    if ($Dispatched -ceq 'ReadBoundDirectoryIdentity') {
        $observedServer = $Fixture.Server
        if ($Fixture.Response -ceq 'DifferentDirectory') {
            $observedServer = 'other-source.fixture.invalid'
        }
        return [ADAnalyzer.Assessment.ScopedDirectoryIdentity]::new(
            $observedServer, $Fixture.NamingContext, $true
        )
    }

    if ($Fixture.Response -ceq 'A82Fixture') {
        return $Fixture.A82Page
    }

    $rows = [ADAnalyzer.Assessment.ScopedUserRecord[]]@()
    if ($Fixture.Response -ceq 'Denied') {
        return [ADAnalyzer.Assessment.ScopedUserPage]::new(
            $rows, $false, $false, $false, $Fixture.ObservedAt, 'DirectoryReadDenied'
        )
    }
    if ($Fixture.Response -ceq 'Conflicting') {
        $rows = [ADAnalyzer.Assessment.ScopedUserRecord[]]@(
            [ADAnalyzer.Assessment.ScopedUserRecord]::new(
                $Fixture.UserId, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 66048
            )
            [ADAnalyzer.Assessment.ScopedUserRecord]::new(
                $Fixture.UserId, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 512
            )
        )
    }
    elseif ($Fixture.Response -cne 'Empty') {
        $accountControl = switch ($Fixture.Response) {
            'Set' { 66048 }
            'Clear' { 512 }
            'Unavailable' { $null }
            default { throw 'The fixture response name is unknown.' }
        }
        $rows = [ADAnalyzer.Assessment.ScopedUserRecord[]]@(
            [ADAnalyzer.Assessment.ScopedUserRecord]::new(
                $Fixture.UserId,
                $Fixture.UserDn,
                $Fixture.ObjectClasses,
                'person',
                $accountControl
            )
        )
    }
    return [ADAnalyzer.Assessment.ScopedUserPage]::new(
        $rows, $true, $true, $true, $Fixture.ObservedAt
    )
}

$installFixture = {
    param(
        [hashtable]$Fixture,
        [scriptblock]$Observer,
        [scriptblock]$Reject,
        [string[]]$ForbiddenNames
    )

    $script:D38State = $Fixture
    $script:D38LeafObserver = $Observer
    Set-Item -LiteralPath 'Function:script:Stop-D38AmbientProvider' -Value $Reject
    foreach ($name in $ForbiddenNames) {
        Set-Alias -Name $name -Value Stop-D38AmbientProvider -Scope Script -Force
    }
    function script:Read-ADAnalyzerScopedDirectoryIdentity {
        [CmdletBinding()]
        param($Request, [pscredential]$Credential)
        & $script:D38LeafObserver 'ReadBoundDirectoryIdentity' $Request $Credential $script:D38State
    }
    function script:Read-ADAnalyzerScopedDirectoryUserPage {
        [CmdletBinding()]
        param($Request, [pscredential]$Credential)
        & $script:D38LeafObserver 'ReadScopedUserPage' $Request $Credential $script:D38State
    }
}

$observer = (Get-Command -Name Read-D38FixtureResponse -CommandType Function).ScriptBlock
$reject = {
    $script:D38State.AmbientAttempts.Add([string]$MyInvocation.InvocationName)
    throw 'The scoped fixture attempted a provider operation outside the substituted leaf.'
}
$originalUserPage = $null
if ($Case -ceq 'Direct') {
    if ($null -ne $commandScope) {
        $originalUserPage = & $commandScope {
            (Get-Command -Name Read-ADAnalyzerScopedDirectoryUserPage -CommandType Function -ErrorAction Stop).ScriptBlock
        }
    }
    else {
        $originalUserPage = (Get-Command -Name Read-ADAnalyzerScopedDirectoryUserPage -CommandType Function -ErrorAction Stop).ScriptBlock
    }
}

if ($null -ne $commandScope) {
    & $commandScope $installFixture $script:D38State $observer $reject $forbidden
}
else {
    . $installFixture $script:D38State $observer $reject $forbidden
}

function Assert-D38Outcome($Result, [string]$Expected) {
    Assert-D38 ($null -ne $Result -and [string]$Result.Outcome -ceq $Expected) (
        "The scoped account-setting result should be $Expected."
    )
}

function Invoke-D38Calibration {
    $script:D38State.Response = 'Set'
    $script:D38State.ObservedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    foreach ($variant in 'UnrelatedOperation', 'WrongSource', 'WrongScope', 'WrongReader') {
        Reset-D38Observer
        if ($variant -ceq 'UnrelatedOperation') {
            $expected = $script:D38State.Allowed[0]
            $field = 'Operation'
            $value = 'ReadGroupMembership'
            $dispatch = 'ReadGroupMembership'
        }
        else {
            $bootstrap = Read-D38FixtureResponse 'ReadBoundDirectoryIdentity' $script:D38State.Allowed[0] (
                $script:D38State.Credential
            ) $script:D38State
            Assert-D38 ($null -ne $bootstrap -and $script:D38State.ResponseCount -eq 1) (
                'The observer could not consume the independent bootstrap prefix.'
            )
            $expected = $script:D38State.Allowed[1]
            $dispatch = 'ReadScopedUserPage'
            $field, $value = switch ($variant) {
                'WrongSource' { 'SourceId', 'source-fixture-unapproved' }
                'WrongScope' { 'SearchBase', 'OU=Unapproved,DC=fixture,DC=invalid' }
                'WrongReader' { 'ReaderViewId', 'reader-fixture-unapproved' }
            }
        }

        $fields = [ordered]@{}
        foreach ($property in $expected.PSObject.Properties) {
            $fields[$property.Name] = $property.Value
        }
        $fields[$field] = $value
        $request = [pscustomobject]$fields
        $priorAttempts = $script:D38State.Trace.Count
        $priorResponses = $script:D38State.ResponseCount
        $caught = $null
        try {
            $null = Read-D38FixtureResponse $dispatch $request $script:D38State.Credential $script:D38State
        }
        catch {
            $caught = $_
        }

        Assert-D38 ($null -ne $caught -and $caught.Exception.Message -like 'D38 fixture refused provider attempt:*') (
            "Calibrated forbidden request was accepted for $variant."
        )
        Assert-D38 ($script:D38State.Trace.Count -eq ($priorAttempts + 1) -and
            $script:D38State.ResponseCount -eq $priorResponses -and
            $script:D38State.Trace[$priorAttempts].Disposition -ceq 'Refused' -and
            [object]::ReferenceEquals($script:D38State.Trace[$priorAttempts].Request, $request)) (
            "The observer lost the exact blocked request or consumed a response for $variant."
        )
    }
    Reset-D38Observer
}

if ($Case -in 'A82Packaged', 'A82Direct') {
    . (Join-Path $PSScriptRoot 'A82ScopedAccountFlagsFixture.ps1')
    Invoke-A82ScopedAccountFlagsFixture $Case
    return
}

$profile = New-D38Profile
$analyzer = New-ADAnalyzer -DirectoryProfile $profile
$plan = $analyzer.Assessment.Plan()
Assert-D38 ($null -ne $plan -and $script:D38State.Trace.Count -eq 0 -and $script:D38State.AmbientAttempts.Count -eq 0) (
    'Construction and Plan must complete without any provider attempt.'
)
Assert-D38 ($plan.Profile.ProfileId -ceq 'profile-fixture-a/v1' -and
    $plan.Profile.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
    $plan.Profile.CheckId -ceq 'check-d38-fixture' -and
    $plan.Profile.ScopeId -ceq $script:D38State.Scope -and
    $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
    $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and
    $plan.UserRequest.SearchBase -ceq $script:D38State.SearchBase -and
    -not [string]::IsNullOrWhiteSpace([string]$plan.EvidenceBoundary)) (
    'Plan did not retain the intended scope, check, required reads and evidence boundary.'
)

$invalidProfile = New-D38Profile
$invalidProfile.SearchBase = ''
$invalidPlan = $null
$planFailure = $null
try {
    $invalidAnalyzer = New-ADAnalyzer -DirectoryProfile $invalidProfile
    $invalidPlan = $invalidAnalyzer.Assessment.Plan()
}
catch {
    $planFailure = $_
}
Assert-D38 ($null -eq $invalidPlan -and $null -ne $planFailure -and $script:D38State.Trace.Count -eq 0 -and
    $script:D38State.AmbientAttempts.Count -eq 0) 'Missing subject scope must be refused before provider attempts.'

if ($Case -ceq 'Direct') {
    $probeCategories = {
        param([scriptblock]$ReadUserPage, $Request, [pscredential]$Credential)

        $originalSelector = (Get-Command -Name Get-ADAnalyzerScopedDirectoryCommand -CommandType Function -ErrorAction Stop).ScriptBlock
        function script:Get-ADAnalyzerScopedDirectoryCommand([string]$Name) {
            if ($Name -cne 'Get-ADUser') {
                throw 'Unexpected provider command in the diagnostic fixture.'
            }
            Get-Command -Name Invoke-D38SyntheticUserFailure -CommandType Function -ErrorAction Stop
        }
        function script:Invoke-D38SyntheticUserFailure {
            [CmdletBinding()]
            param(
                [string]$Server,
                [pscredential]$Credential,
                [string]$SearchBase,
                [string]$SearchScope,
                [string]$LDAPFilter,
                [string[]]$Properties,
                [int]$ResultPageSize,
                [int]$ResultSetSize
            )

            $script:D38RawDiagnostic.Attempts++
            Write-Error -Message 'The synthetic scoped user command could not return a page.' -Category $script:D38RawDiagnostic.Category
        }

        try {
            foreach ($category in 'PermissionDenied', 'SecurityError') {
                $script:D38RawDiagnostic = @{ Category = $category; Attempts = 0 }
                $page = & $ReadUserPage -Request $Request -Credential $Credential
                if ($script:D38RawDiagnostic.Attempts -ne 1 -or $null -eq $page -or
                    $page.Available -or $page.Terminal -or $page.ReaderViewVerified -or
                    $page.Denied -ne ($category -ceq 'PermissionDenied')) {
                    throw "The raw provider leaf misclassified $category."
                }
            }
        }
        finally {
            Set-Item -LiteralPath 'Function:script:Get-ADAnalyzerScopedDirectoryCommand' -Value $originalSelector
            Remove-Item -LiteralPath 'Function:script:Invoke-D38SyntheticUserFailure'
            Remove-Variable -Name D38RawDiagnostic -Scope Script -ErrorAction SilentlyContinue
        }
    }

    $evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
    Assert-D38 ($evaluator.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountSettingEvaluator') (
        'The supported package did not load the named C# evaluator.'
    )
    $cases = @(
        @{ Control = 66048; Verified = $true; Terminal = $true; Outcome = 'Finding'; Reason = 'PasswordNeverExpiresSet' }
        @{ Control = 512; Verified = $true; Terminal = $true; Outcome = 'ScopedNonfinding'; Reason = 'PasswordNeverExpiresClear' }
        @{ Control = $null; Verified = $true; Terminal = $true; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing' }
        @{ Control = 'fixture-invalid'; Verified = $true; Terminal = $true; Outcome = 'Unknown'; Reason = 'UserAccountControlInvalid' }
        @{ Control = 66050; Verified = $true; Terminal = $true; Outcome = 'NotApplicable' }
        @{ Control = 512; Verified = $false; Terminal = $true; Outcome = 'Unknown'; Reason = 'ReaderViewUnverified' }
        @{ Control = 512; Verified = $true; Terminal = $false; Outcome = 'Unknown'; Reason = 'PageIncomplete' }
        @{ Classes = @($null, ''); Category = 'person'; Control = 512; Verified = $true; Terminal = $true; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified' }
        @{ Classes = @('top', 'person'); Category = 'person'; Control = 512; Verified = $true; Terminal = $true; Outcome = 'Unknown'; Reason = 'SubjectKindUnverified' }
        @{ Classes = @('top', 'person', 'organizationalPerson', 'user', 'computer'); Category = 'computer'; Control = 66048; Verified = $true; Terminal = $true; Outcome = 'NotApplicable'; Reason = 'SubjectIsNotUser' }
        @{ Classes = @('top', 'person', 'organizationalPerson', 'contact'); Category = 'person'; Control = 66048; Verified = $true; Terminal = $true; Outcome = 'NotApplicable'; Reason = 'SubjectIsNotUser' }
    )
    foreach ($rowCase in $cases) {
        $classes = $script:D38State.ObjectClasses
        $category = 'person'
        if ($rowCase.ContainsKey('Classes')) {
            $classes = $rowCase.Classes
            $category = $rowCase.Category
        }
        $row = [ADAnalyzer.Assessment.ScopedUserRecord]::new(
            $script:D38State.UserId,
            $script:D38State.UserDn,
            $classes,
            $category,
            $rowCase.Control
        )
        $result = $evaluator.Evaluate($plan, $row, $rowCase.Verified, $rowCase.Terminal)
        Assert-D38Outcome $result $rowCase.Outcome
        if ($rowCase.ContainsKey('Reason')) {
            Assert-D38 ($result.Reason -ceq $rowCase.Reason) 'Direct evaluation changed the evidence disposition.'
        }
        Assert-D38 ($result.ObjectGuid -eq $script:D38State.UserId) 'The C# evaluator changed the stable subject.'
        if ($rowCase.Outcome -in 'Finding', 'ScopedNonfinding') {
            Assert-D38 ($result.Enabled -eq $true -and
                $result.PasswordNeverExpires -eq ($rowCase.Outcome -ceq 'Finding')) (
                'Enablement and the password flag do not match the same UAC value.'
            )
        }
    }
    Assert-D38 ($script:D38State.Trace.Count -eq 0 -and $script:D38State.AmbientAttempts.Count -eq 0) (
        'C# evaluation must use supplied observations only.'
    )
    if ($null -ne $commandScope) {
        & $commandScope $probeCategories $originalUserPage $plan.UserRequest $script:D38State.Credential
    }
    else {
        & $probeCategories $originalUserPage $plan.UserRequest $script:D38State.Credential
    }
    Assert-D38 ($script:D38State.AmbientAttempts.Count -eq 0) 'The raw provider diagnostic probe attempted ambient access.'
    Write-Host ('PASS unpacked package D38 direct C# evaluator {0}' -f $cases.Count)
    Write-Host 'PASS unpacked package D38 provider diagnostic categories 2'
    return
}

Invoke-D38Calibration

$otherAnalyzer = New-ADAnalyzer -DirectoryProfile (New-D38Profile)
$wrongReader = [pscredential]::new('reader-unapproved@fixture.invalid', [Security.SecureString]::new())
foreach ($inputCase in @(
        @{ Plan = $otherAnalyzer.Assessment.Plan(); Credential = $script:D38State.Credential }
        @{ Plan = $plan; Credential = $wrongReader }
    )) {
    $scan = $null
    $scanFailure = $null
    try {
        $scan = $analyzer.Assessment.Scan($inputCase.Plan, $inputCase.Credential)
    }
    catch {
        $scanFailure = $_
    }
    Assert-D38 ($null -eq $scan -and $null -ne $scanFailure -and $script:D38State.Trace.Count -eq 0 -and
        $script:D38State.AmbientAttempts.Count -eq 0) 'Foreign plans and unapproved readers must stop before provider attempts.'
}

$script:D38State.Response = 'DifferentDirectory'
$script:D38State.ObservedAt = [datetimeoffset]'2030-01-02T09:59:58Z'
$wrongDirectory = $analyzer.Assessment.Scan($plan, $script:D38State.Credential)
Assert-D38 ($script:D38State.Trace.Count -eq 1 -and $script:D38State.ResponseCount -eq 1 -and
    $script:D38State.AmbientAttempts.Count -eq 0 -and $wrongDirectory.Status -ceq 'Limited' -and
    $wrongDirectory.Results.Count -eq 1 -and $wrongDirectory.Results[0].Reason -ceq 'DirectoryIdentityMismatch') (
    'A mismatching directory bootstrap must stop the user read and preserve the reason.'
)
Assert-D38Outcome $wrongDirectory.Results[0] 'Unknown'

# Changing the original caller-owned hashtable must not expand the approved plan used by Scan.
$profile.SearchBase = 'OU=Unapproved,DC=fixture,DC=invalid'
$profile.Server = 'should-not-be-used.fixture.invalid'
$profile.AllowPasswordNeverExpires = $true

$script:D38State.ObservedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
$probes = @(
    @{ Name = 'Set'; Outcome = 'Finding'; Reason = 'PasswordNeverExpiresSet'; Status = 'Complete' }
    @{ Name = 'Clear'; Outcome = 'ScopedNonfinding'; Reason = 'PasswordNeverExpiresClear'; Status = 'Complete' }
    @{ Name = 'Unavailable'; Outcome = 'Unknown'; Reason = 'UserAccountControlMissing'; Status = 'Limited' }
    @{ Name = 'Empty'; Outcome = 'Unknown'; Reason = 'NoSubjectsObserved'; Status = 'Limited' }
    @{ Name = 'Denied'; Outcome = 'Unknown'; Reason = 'DirectoryReadDenied'; Status = 'Limited' }
)
$priorResult = $null
$priorScan = $null
foreach ($probe in $probes) {
    Reset-D38Observer
    $script:D38State.Response = $probe.Name
    $scan = $analyzer.Assessment.Scan($plan, $script:D38State.Credential)
    Assert-D38 ($script:D38State.Trace.Count -eq 2 -and $script:D38State.ResponseCount -eq 2 -and
        $script:D38State.Trace[0].Disposition -ceq 'Allowed' -and $script:D38State.Trace[1].Disposition -ceq 'Allowed' -and
        $script:D38State.AmbientAttempts.Count -eq 0) (
        "The supported packaged Scan changed the bounded provider attempts for $($probe.Name)."
    )
    $results = $scan.Results
    Assert-D38 ($results.Count -eq 1 -and $scan.ObservedAt -eq $script:D38State.ObservedAt -and
        [object]::ReferenceEquals($scan.Plan, $plan)) (
        'The scoped result must retain the approved plan, exact observation time and single decision or visible gap.'
    )
    $result = $results[0]
    Assert-D38Outcome $result $probe.Outcome
    Assert-D38 ($result.Reason -ceq $probe.Reason -and [string]$scan.Status -ceq $probe.Status) (
        "The packaged result changed the independently expected reason or status for $($probe.Name)."
    )
    Assert-D38 ($result.GetType().Assembly -eq [ADAnalyzer.Assessment.AccountSettingEvaluator].Assembly) (
        'The packaged operation did not return the owning C# evaluator result type.'
    )
    switch ($probe.Name) {
        'Set' {
            Assert-D38 ($result.ObjectGuid -eq $script:D38State.UserId -and
                $result.Enabled -eq $true -and $result.PasswordNeverExpires -eq $true) (
                'Scoped set evidence must describe the selected enabled user.'
            )
            $priorResult = $result
            $priorScan = $scan
        }
        'Clear' {
            Assert-D38 ($result.ObjectGuid -eq $script:D38State.UserId -and
                $result.ObjectGuid -eq $priorResult.ObjectGuid -and
                $result.Enabled -eq $true -and $result.PasswordNeverExpires -eq $false -and
                $scan.ObservedAt -gt $priorScan.ObservedAt) (
                'Scoped clear requires a later explicit flag on the same eligible subject.'
            )
        }
    }
    $script:D38State.ObservedAt = $script:D38State.ObservedAt.AddMinutes(5)
}

Reset-D38Observer
$script:D38State.Response = 'Conflicting'
$conflict = $analyzer.Assessment.Scan($plan, $script:D38State.Credential)
Assert-D38 ($script:D38State.Trace.Count -eq 2 -and $script:D38State.ResponseCount -eq 2 -and
    $script:D38State.AmbientAttempts.Count -eq 0 -and $conflict.Status -ceq 'Limited' -and
    $conflict.Results.Count -eq 2) 'The conflicting observations must stay explicit within the bounded scan.'
foreach ($result in $conflict.Results) {
    Assert-D38Outcome $result 'Unknown'
    Assert-D38 ($result.ObjectGuid -eq $script:D38State.UserId -and $result.Reason -ceq 'SubjectIdentityAmbiguous') (
        'A duplicate subject must not be used to clear the earlier setting.'
    )
}

Write-Host ('PASS unpacked package D38 scoped Plan and Scan {0}' -f $probes.Count)
