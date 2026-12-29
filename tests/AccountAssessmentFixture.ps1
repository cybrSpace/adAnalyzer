[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$RepositoryRoot,

    [ValidateSet(
        'PasswordExpiryPackaged',
        'PasswordExpiryDirect',
        'AccountFlagsPackaged',
        'AccountFlagsDirect',
        'NamedDisabledUserPackaged',
        'NamedDisabledUserDirect',
        'NamedNondelegablePackaged',
        'NamedNondelegableDirect',
        'NextLogonPasswordChange',
        'RawDirectoryPackaged',
        'ProfileFilePackaged',
        'FreshRecheckPackaged',
        'CollectedEvidencePackaged',
        'OriginalEvidencePackaged',
        'PairedOriginPackaged',
        'PreparedEvidencePackaged',
        'PreparedDisabledEvidencePackaged'
    )]
    [string]$Case = 'PasswordExpiryPackaged',

    [ValidateSet('Class', 'Command')]
    [string]$Loader = 'Class',

    [switch]$IncludeDirect
)

$ErrorActionPreference = 'Stop'

function Assert-AccountFixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

if ($IncludeDirect -and $Case -cnotin 'AccountFlagsPackaged', 'NamedDisabledUserPackaged', 'NamedNondelegablePackaged') {
    throw 'Only a supported packaged scenario can include its direct checks.'
}

function New-AssessmentFixtureState {
    @{
        Authority = 'directory-fixture-a'
        NamingContext = 'DC=fixture,DC=invalid'
        Server = 'dc1.fixture.invalid'
        Scope = 'scope-fixture-users'
        SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
        UserDn = 'CN=Password Expiry Fixture User,OU=Fixture Users,DC=fixture,DC=invalid'
        UserId = [guid]'11111111-1111-4111-8111-111111111111'
        ObjectClasses = @('top', 'person', 'organizationalPerson', 'user')
        Credential = [pscredential]::new('reader-fixture-a@fixture.invalid', [Security.SecureString]::new())
        AmbientAttempts = [Collections.Generic.List[string]]::new()
        Trace = [Collections.Generic.List[object]]::new()
        ResponseCount = 0
        # D38-source-independent-fixtures.json, SHA-256 b8145e7b2c49d7224a8a6b6d391710f99449c619dba370f1ea2368906d488a68.
        # The observer owns these expectations, independently of the plan and dispatch.
        Allowed = @(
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
    }
}

$script:AssessmentFixtureState = New-AssessmentFixtureState
$script:qualifiedAccountEvaluator = $null

function Assert-AccountFixtureEvaluatorLoad([string]$Message) {
    $loaded = 'ADAnalyzer.Assessment.AccountSettingEvaluator' -as [type]
    Assert-AccountFixture ([object]::ReferenceEquals($loaded, $script:qualifiedAccountEvaluator)) $Message
}

function Stop-AssessmentFixtureAmbientProvider {
    $script:AssessmentFixtureState.AmbientAttempts.Add([string]$MyInvocation.InvocationName)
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
if ($Case -ceq 'ProfileFilePackaged') {
    . (Join-Path $PSScriptRoot 'ReadmePlanFixture.ps1')
    Enable-ReadmePlanProviderGuard $script:AssessmentFixtureState $forbidden
}
if ($Loader -ceq 'Command') {
    Assert-AccountFixture ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) 'The real package manifest test requires Windows.'
    Assert-AccountFixture (@(Get-Module -ListAvailable -Name ActiveDirectory, GroupPolicy).Count -eq 0) (
        'An installed RSAT module invalidates the package fixture.'
    )
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    $env:ADPS_LoadDefaultDrive = '0'
    $manifest = Join-Path $RepositoryRoot 'ADEnvironment.psd1'
    $commandScope = Import-Module -Name $manifest -PassThru -ErrorAction Stop -WarningAction SilentlyContinue
    $factory = Get-Command -Name New-ADAnalyzer -CommandType Function -ErrorAction Stop
    $source = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'bin/AssessmentHost.ps1'))
    Assert-AccountFixture ($commandScope.ExportedFunctions.ContainsKey('New-ADAnalyzer') -and
        [string]::Equals($source, $factory.ScriptBlock.File, [StringComparison]::OrdinalIgnoreCase) -and
        $null -eq (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) (
        'The exported factory did not resolve to the real package or an ambient AD drive was created.'
    )
}
else {
    foreach ($name in $forbidden) {
        Set-Alias -Name $name -Value Stop-AssessmentFixtureAmbientProvider -Scope Script -Force
    }
    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
}

function New-AccountFixtureProfile {
    @{
        ProfileId = 'profile-fixture-a/v1'
        CheckId = 'check-account-fixture'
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

if ($Case -ceq 'RawDirectoryPackaged') {
    . (Join-Path $PSScriptRoot 'RawAccountAssessmentFixture.ps1')
    Invoke-RawAccountAssessmentFixture $commandScope $script:AssessmentFixtureState $forbidden
    return
}

if ($Case -ceq 'ProfileFilePackaged') {
    Assert-ReadmePlanLoad $commandScope $script:AssessmentFixtureState
    . (Join-Path $PSScriptRoot 'AccountProfileFileFixture.ps1')
    Invoke-AccountProfileFileFixture $commandScope $script:AssessmentFixtureState $forbidden $RepositoryRoot
    return
}

function Reset-AssessmentFixtureObserver {
    $script:AssessmentFixtureState.Trace.Clear()
    $script:AssessmentFixtureState.ResponseCount = 0
}

function Read-AssessmentFixtureResponse([string]$Dispatched, $Request, [pscredential]$Credential, [hashtable]$Fixture) {
    $attempt = [pscustomobject][ordered]@{
        Dispatched = $Dispatched
        Request = $Request
        Credential = $Credential
        Disposition = 'Refused'
    }
    $Fixture.Trace.Add($attempt)

    if ($Fixture.ResponseCount -ge $Fixture.Allowed.Count) {
        throw 'Assessment fixture refused provider attempt: no more responses are allowed.'
    }
    $expected = $Fixture.Allowed[$Fixture.ResponseCount]
    if ($Dispatched -cne $expected.Operation -or
        -not [object]::ReferenceEquals($Credential, $Fixture.Credential)) {
        throw 'Assessment fixture refused provider attempt: operation order or credential.'
    }
    foreach ($field in $expected.PSObject.Properties.Name) {
        $actualValue = $Request.$field
        $expectedValue = $expected.$field
        if ($field -ceq 'Properties') {
            if ($null -eq $actualValue -or
                (@($actualValue) -join '|') -cne ($expectedValue -join '|')) {
                throw 'Assessment fixture refused provider attempt: Properties.'
            }
        }
        elseif ($null -eq $expectedValue) {
            if ($null -ne $actualValue) {
                throw "Assessment fixture refused provider attempt: $field must be absent."
            }
        }
        elseif ($null -eq $actualValue -or $actualValue -cne $expectedValue) {
            throw "Assessment fixture refused provider attempt: $field."
        }
    }

    $attempt.Disposition = 'Allowed'
    $Fixture.ResponseCount++

    if ($Dispatched -ceq 'ReadBoundDirectoryIdentity') {
        $observedServer = $Fixture.Server
        if ($Fixture.Response -ceq 'DifferentDirectory') {
            $observedServer = 'other-source.fixture.invalid'
        }
        return [ADAnalyzer.Assessment.DirectoryIdentity]::new(
            $observedServer, $Fixture.NamingContext, $true
        )
    }

    if ($Fixture.Response -ceq 'RecheckObservation') {
        return & $Fixture.ReadRecheck $Request $Fixture
    }

    if ($Fixture.Response -ceq 'SelectedFixture') {
        return $Fixture.SelectedPage
    }

    $rows = [ADAnalyzer.Assessment.UserRecord[]]@()
    if ($Fixture.Response -ceq 'Denied') {
        return [ADAnalyzer.Assessment.UserPage]::new(
            $rows, $false, $false, $false, $Fixture.ObservedAt, 'DirectoryReadDenied'
        )
    }
    if ($Fixture.Response -ceq 'Conflicting') {
        $rows = [ADAnalyzer.Assessment.UserRecord[]]@(
            [ADAnalyzer.Assessment.UserRecord]::new(
                $Fixture.UserId, $Fixture.UserDn, $Fixture.ObjectClasses, 'person', 66048
            )
            [ADAnalyzer.Assessment.UserRecord]::new(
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
        $rows = [ADAnalyzer.Assessment.UserRecord[]]@(
            [ADAnalyzer.Assessment.UserRecord]::new(
                $Fixture.UserId,
                $Fixture.UserDn,
                $Fixture.ObjectClasses,
                'person',
                $accountControl
            )
        )
    }
    return [ADAnalyzer.Assessment.UserPage]::new(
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

    $script:AssessmentFixtureState = $Fixture
    $script:AssessmentFixtureLeafObserver = $Observer
    Set-Item -LiteralPath 'Function:script:Stop-AssessmentFixtureAmbientProvider' -Value $Reject
    foreach ($name in $ForbiddenNames) {
        Set-Alias -Name $name -Value Stop-AssessmentFixtureAmbientProvider -Scope Script -Force
    }
    function script:Read-ADAnalyzerDirectoryIdentity {
        [CmdletBinding()]
        param($Request, [pscredential]$Credential)
        & $script:AssessmentFixtureLeafObserver 'ReadBoundDirectoryIdentity' $Request $Credential $script:AssessmentFixtureState
    }
    function script:Read-ADAnalyzerUserPage {
        [CmdletBinding()]
        param($Request, [pscredential]$Credential)
        & $script:AssessmentFixtureLeafObserver 'ReadScopedUserPage' $Request $Credential $script:AssessmentFixtureState
    }
}

$observer = (Get-Command -Name Read-AssessmentFixtureResponse -CommandType Function).ScriptBlock
$reject = {
    $script:AssessmentFixtureState.AmbientAttempts.Add([string]$MyInvocation.InvocationName)
    throw 'The scoped fixture attempted a provider operation outside the substituted leaf.'
}
$originalUserPage = $null
$originalIdentity = $null
if ($Case -in 'PasswordExpiryDirect', 'FreshRecheckPackaged', 'OriginalEvidencePackaged', 'PairedOriginPackaged') {
    if ($null -ne $commandScope) {
        $originalIdentity = & $commandScope {
            (Get-Command -Name Read-ADAnalyzerDirectoryIdentity -CommandType Function -ErrorAction Stop).ScriptBlock
        }
        $originalUserPage = & $commandScope {
            (Get-Command -Name Read-ADAnalyzerUserPage -CommandType Function -ErrorAction Stop).ScriptBlock
        }
    }
    else {
        $originalIdentity = (Get-Command -Name Read-ADAnalyzerDirectoryIdentity -CommandType Function -ErrorAction Stop).ScriptBlock
        $originalUserPage = (Get-Command -Name Read-ADAnalyzerUserPage -CommandType Function -ErrorAction Stop).ScriptBlock
    }
}

if ($null -ne $commandScope) {
    & $commandScope $installFixture $script:AssessmentFixtureState $observer $reject $forbidden
}
else {
    . $installFixture $script:AssessmentFixtureState $observer $reject $forbidden
}

function Assert-AccountOutcome($Result, [string]$Expected) {
    Assert-AccountFixture ($null -ne $Result -and [string]$Result.Outcome -ceq $Expected) (
        "The scoped account-setting result should be $Expected."
    )
}

function Invoke-AssessmentFixtureCalibration {
    $script:AssessmentFixtureState.Response = 'Set'
    $script:AssessmentFixtureState.ObservedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
    $variants = @('UnrelatedOperation', 'WrongSource', 'WrongScope', 'WrongReader')
    if ($Case -ceq 'PasswordExpiryPackaged') { $variants += 'AdminSDHolder.DaclInheritance' }
    foreach ($variant in $variants) {
        Reset-AssessmentFixtureObserver
        if ($variant -cin 'UnrelatedOperation', 'AdminSDHolder.DaclInheritance') {
            $expected = $script:AssessmentFixtureState.Allowed[0]
            $field = 'Operation'
            $value = if ($variant -ceq 'UnrelatedOperation') { 'ReadGroupMembership' } else { $variant }
            $dispatch = $value
        }
        else {
            $bootstrap = Read-AssessmentFixtureResponse 'ReadBoundDirectoryIdentity' $script:AssessmentFixtureState.Allowed[0] (
                $script:AssessmentFixtureState.Credential
            ) $script:AssessmentFixtureState
            Assert-AccountFixture ($null -ne $bootstrap -and $script:AssessmentFixtureState.ResponseCount -eq 1) (
                'The observer could not consume the independent bootstrap prefix.'
            )
            $expected = $script:AssessmentFixtureState.Allowed[1]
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
        $priorAttempts = $script:AssessmentFixtureState.Trace.Count
        $priorResponses = $script:AssessmentFixtureState.ResponseCount
        $caught = $null
        try {
            $null = Read-AssessmentFixtureResponse $dispatch $request $script:AssessmentFixtureState.Credential $script:AssessmentFixtureState
        }
        catch {
            $caught = $_
        }

        Assert-AccountFixture ($null -ne $caught -and $caught.Exception.Message -like 'Assessment fixture refused provider attempt:*') (
            "Calibrated forbidden request was accepted for $variant."
        )
        Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq ($priorAttempts + 1) -and
            $script:AssessmentFixtureState.ResponseCount -eq $priorResponses -and
            $script:AssessmentFixtureState.Trace[$priorAttempts].Dispatched -ceq $dispatch -and
            $script:AssessmentFixtureState.Trace[$priorAttempts].Disposition -ceq 'Refused' -and
            [object]::ReferenceEquals($script:AssessmentFixtureState.Trace[$priorAttempts].Request, $request)) (
            "The observer lost the exact blocked request or consumed a response for $variant."
        )
    }
    Reset-AssessmentFixtureObserver
}

if ($Case -ceq 'FreshRecheckPackaged') {
    . (Join-Path $PSScriptRoot 'AccountObservationFixture.ps1')
    Invoke-FreshAccountRecheckFixture $commandScope $script:AssessmentFixtureState $originalIdentity $originalUserPage $forbidden
    return
}

if ($Case -ceq 'CollectedEvidencePackaged') {
    . (Join-Path $PSScriptRoot 'AccountObservationFixture.ps1')
    Invoke-CollectedAccountEvidenceFixture $script:AssessmentFixtureState
    return
}

if ($Case -ceq 'OriginalEvidencePackaged') {
    . (Join-Path $PSScriptRoot 'AccountObservationFixture.ps1')
    Invoke-OriginalAccountEvidenceFixture $commandScope $script:AssessmentFixtureState $originalIdentity $originalUserPage $forbidden
    return
}

if ($Case -ceq 'PairedOriginPackaged') {
    . (Join-Path $PSScriptRoot 'PairedAccountOriginFixture.ps1')
    Invoke-PairedAccountOriginFixture $commandScope $script:AssessmentFixtureState $originalIdentity $originalUserPage $forbidden
    return
}

if ($Case -ceq 'PreparedEvidencePackaged') {
    . (Join-Path $PSScriptRoot 'PreparedAccountEvidenceFixture.ps1')
    Invoke-PreparedAccountEvidenceFixture -RepositoryRoot $RepositoryRoot -Fixture $script:AssessmentFixtureState -Loader $Loader
    return
}

if ($Case -ceq 'PreparedDisabledEvidencePackaged') {
    . (Join-Path $PSScriptRoot 'PreparedAccountEvidenceFixture.ps1')
    Invoke-PreparedDisabledEvidenceFixture $RepositoryRoot $script:AssessmentFixtureState $Loader
    return
}

if ($Case -ceq 'NextLogonPasswordChange') {
    . (Join-Path $PSScriptRoot 'NextLogonPasswordChangeFixture.ps1')
    Invoke-NextLogonPasswordChangeFixture $script:AssessmentFixtureState $RepositoryRoot
    return
}

function Invoke-AccountFixtureChecks([scriptblock]$RunCase, [string]$DirectCase) {
    & $RunCase $Case
    if ($IncludeDirect) {
        # The packaged arm already proved first use for this loader and rule family.
        # Reuse its evaluator and give the distinct direct arm a new observer and inputs.
        $script:qualifiedAccountEvaluator = 'ADAnalyzer.Assessment.AccountSettingEvaluator' -as [type]
        Assert-AccountFixture ($null -ne $script:qualifiedAccountEvaluator) 'The packaged arm did not initialize its evaluator.'
        $script:AssessmentFixtureState = New-AssessmentFixtureState
        if ($null -ne $commandScope) {
            & $commandScope $installFixture $script:AssessmentFixtureState $observer $reject $forbidden
        }
        else {
            . $installFixture $script:AssessmentFixtureState $observer $reject $forbidden
        }
        & $RunCase $DirectCase
    }
}

if ($Case -in 'NamedNondelegablePackaged', 'NamedNondelegableDirect') {
    . (Join-Path $PSScriptRoot 'AccountControlChecksFixture.ps1')
    Invoke-AccountFixtureChecks ${function:Invoke-NamedNondelegableFixture} 'NamedNondelegableDirect'
    return
}

if ($Case -in 'NamedDisabledUserPackaged', 'NamedDisabledUserDirect') {
    . (Join-Path $PSScriptRoot 'AccountControlChecksFixture.ps1')
    Invoke-AccountFixtureChecks ${function:Invoke-NamedDisabledUserFixture} 'NamedDisabledUserDirect'
    return
}

if ($Case -in 'AccountFlagsPackaged', 'AccountFlagsDirect') {
    . (Join-Path $PSScriptRoot 'AccountControlChecksFixture.ps1')
    Invoke-AccountFixtureChecks ${function:Invoke-AccountFlagsFixture} 'AccountFlagsDirect'
    return
}

# Check both the frozen requests and the projection exposed to the caller.
function Assert-AccountOnlyScope($Intent, $Scan, [int]$Reads) {
    $fixture = $script:AssessmentFixtureState
    $requests = @($Intent.IdentityRequest, $Intent.UserRequest)
    Assert-AccountFixture ($null -eq $Intent.GetDomainSettings() -and $null -eq $Intent.GetDomainRequests() -and
        ($requests[0].Properties -join '|') -ceq 'dnsHostName|defaultNamingContext' -and
        ($requests[1].Properties -join '|') -ceq ($fixture.Allowed[1].Properties -join '|')) (
        'Account-only planning expanded the directory scope or required fields.'
    )
    $issued = $Intent
    if ($null -ne $Scan) {
        Assert-AccountFixture ([object]::ReferenceEquals($Scan.Plan, $Intent) -and $null -eq $Scan.GetDomainEvaluation()) (
            'Account-only Scan substituted its plan or evaluated a domain.'
        )
        $issued = $Scan
    }
    $projection = Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $issued -Depth 6 -Compress
    Assert-AccountFixture ($projection -cmatch 'ReadBoundDirectoryIdentity' -and $projection -cmatch 'ReadScopedUserPage' -and
        $projection -notmatch 'AdminSDHolder|DACL|SecurityDescriptor' -and $fixture.AmbientAttempts.Count -eq 0 -and
        $fixture.Trace.Count -eq $Reads -and $fixture.ResponseCount -eq $Reads) (
        'Account-only planning or scanning exposed an unrelated requirement or attempted an extra read.'
    )
    for ($i = 0; $i -lt $Reads; $i++) {
        $attempt = $fixture.Trace[$i]
        Assert-AccountFixture ($attempt.Disposition -ceq 'Allowed' -and $attempt.Dispatched -ceq $fixture.Allowed[$i].Operation -and
            [object]::ReferenceEquals($attempt.Request, $requests[$i])) 'Scan left the approved account request sequence.'
    }
}

$profile = New-AccountFixtureProfile
$analyzer = New-ADAnalyzer -DirectoryProfile $profile
$plan = $analyzer.Assessment.Plan()
if ($Case -ceq 'PasswordExpiryPackaged') { Assert-AccountOnlyScope $plan $null 0 }
Assert-AccountFixture ($null -ne $plan -and $script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
    'Construction and Plan must complete without any provider attempt.'
)
Assert-AccountFixture ($plan.Profile.ProfileId -ceq 'profile-fixture-a/v1' -and
    $plan.Profile.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
    $plan.Profile.CheckId -ceq 'check-account-fixture' -and
    $plan.Profile.ScopeId -ceq $script:AssessmentFixtureState.Scope -and
    $plan.IdentityRequest.Operation -ceq 'ReadBoundDirectoryIdentity' -and
    $plan.UserRequest.Operation -ceq 'ReadScopedUserPage' -and
    $plan.UserRequest.SearchBase -ceq $script:AssessmentFixtureState.SearchBase -and
    -not [string]::IsNullOrWhiteSpace([string]$plan.EvidenceBoundary)) (
    'Plan did not retain the intended scope, check, required reads and evidence boundary.'
)

$invalidProfile = New-AccountFixtureProfile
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
Assert-AccountFixture ($null -eq $invalidPlan -and $null -ne $planFailure -and $script:AssessmentFixtureState.Trace.Count -eq 0 -and
    $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) 'Missing subject scope must be refused before provider attempts.'

if ($Case -ceq 'PasswordExpiryDirect') {
    $probeCategories = {
        param([scriptblock]$ReadUserPage, $Request, [pscredential]$Credential)

        $originalSelector = (Get-Command -Name Get-ADAnalyzerDirectoryCommand -CommandType Function -ErrorAction Stop).ScriptBlock
        function script:Get-ADAnalyzerDirectoryCommand([string]$Name) {
            if ($Name -cne 'Get-ADUser') {
                throw 'Unexpected provider command in the diagnostic fixture.'
            }
            Get-Command -Name Invoke-AssessmentFixtureUserFailure -CommandType Function -ErrorAction Stop
        }
        function script:Invoke-AssessmentFixtureUserFailure {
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

            $script:AssessmentFixtureRawDiagnostic.Attempts++
            Write-Error -Message 'The synthetic scoped user command could not return a page.' -Category $script:AssessmentFixtureRawDiagnostic.Category
        }

        try {
            foreach ($category in 'PermissionDenied', 'SecurityError') {
                $script:AssessmentFixtureRawDiagnostic = @{ Category = $category; Attempts = 0 }
                $page = & $ReadUserPage -Request $Request -Credential $Credential
                if ($script:AssessmentFixtureRawDiagnostic.Attempts -ne 1 -or $null -eq $page -or
                    $page.Available -or $page.Terminal -or $page.ReaderViewVerified -or
                    $page.Denied -ne ($category -ceq 'PermissionDenied')) {
                    throw "The raw provider leaf misclassified $category."
                }
            }
        }
        finally {
            Set-Item -LiteralPath 'Function:script:Get-ADAnalyzerDirectoryCommand' -Value $originalSelector
            Remove-Item -LiteralPath 'Function:script:Invoke-AssessmentFixtureUserFailure'
            Remove-Variable -Name AssessmentFixtureRawDiagnostic -Scope Script -ErrorAction SilentlyContinue
        }
    }

    $evaluator = [ADAnalyzer.Assessment.AccountSettingEvaluator]::new()
    Assert-AccountFixture ($evaluator.GetType().FullName -ceq 'ADAnalyzer.Assessment.AccountSettingEvaluator') (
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
        $classes = $script:AssessmentFixtureState.ObjectClasses
        $category = 'person'
        if ($rowCase.ContainsKey('Classes')) {
            $classes = $rowCase.Classes
            $category = $rowCase.Category
        }
        $row = [ADAnalyzer.Assessment.UserRecord]::new(
            $script:AssessmentFixtureState.UserId,
            $script:AssessmentFixtureState.UserDn,
            $classes,
            $category,
            $rowCase.Control
        )
        $result = $evaluator.Evaluate($plan, $row, $rowCase.Verified, $rowCase.Terminal)
        Assert-AccountOutcome $result $rowCase.Outcome
        if ($rowCase.ContainsKey('Reason')) {
            Assert-AccountFixture ($result.Reason -ceq $rowCase.Reason) 'Direct evaluation changed the evidence disposition.'
        }
        Assert-AccountFixture ($result.ObjectGuid -eq $script:AssessmentFixtureState.UserId) 'The C# evaluator changed the stable subject.'
        if ($rowCase.Outcome -in 'Finding', 'ScopedNonfinding') {
            Assert-AccountFixture ($result.Enabled -eq $true -and
                $result.PasswordNeverExpires -eq ($rowCase.Outcome -ceq 'Finding')) (
                'Enablement and the password flag do not match the same UAC value.'
            )
        }
    }
    Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 0 -and $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        'C# evaluation must use supplied observations only.'
    )
    if ($null -ne $commandScope) {
        & $commandScope $probeCategories $originalUserPage $plan.UserRequest $script:AssessmentFixtureState.Credential
    }
    else {
        & $probeCategories $originalUserPage $plan.UserRequest $script:AssessmentFixtureState.Credential
    }
    Assert-AccountFixture ($script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) 'The raw provider diagnostic probe attempted ambient access.'
    Write-Host ('PASS unpacked package password expiry direct C# evaluator {0}' -f $cases.Count)
    Write-Host 'PASS unpacked package account provider diagnostic categories 2'
    return
}

Invoke-AssessmentFixtureCalibration

$otherAnalyzer = New-ADAnalyzer -DirectoryProfile (New-AccountFixtureProfile)
$wrongReader = [pscredential]::new('reader-unapproved@fixture.invalid', [Security.SecureString]::new())
foreach ($inputCase in @(
        @{ Plan = $otherAnalyzer.Assessment.Plan(); Credential = $script:AssessmentFixtureState.Credential }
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
    Assert-AccountFixture ($null -eq $scan -and $null -ne $scanFailure -and $script:AssessmentFixtureState.Trace.Count -eq 0 -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) 'Foreign plans and unapproved readers must stop before provider attempts.'
}

$script:AssessmentFixtureState.Response = 'DifferentDirectory'
$script:AssessmentFixtureState.ObservedAt = [datetimeoffset]'2030-01-02T09:59:58Z'
$wrongDirectory = $analyzer.Assessment.Scan($plan, $script:AssessmentFixtureState.Credential)
Assert-AccountOnlyScope $plan $wrongDirectory 1
Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 1 -and $script:AssessmentFixtureState.ResponseCount -eq 1 -and
    $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0 -and $wrongDirectory.Status -ceq 'Limited' -and
    $wrongDirectory.Results.Count -eq 1 -and $wrongDirectory.Results[0].Reason -ceq 'DirectoryIdentityMismatch') (
    'A mismatching directory bootstrap must stop the user read and preserve the reason.'
)
Assert-AccountOutcome $wrongDirectory.Results[0] 'Unknown'

# Changing the original caller-owned hashtable must not expand the approved plan used by Scan.
$profile.SearchBase = 'OU=Unapproved,DC=fixture,DC=invalid'
$profile.Server = 'should-not-be-used.fixture.invalid'
$profile.AllowPasswordNeverExpires = $true

$script:AssessmentFixtureState.ObservedAt = [datetimeoffset]'2030-01-02T10:00:04Z'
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
    Reset-AssessmentFixtureObserver
    $script:AssessmentFixtureState.Response = $probe.Name
    $scan = $analyzer.Assessment.Scan($plan, $script:AssessmentFixtureState.Credential)
    Assert-AccountOnlyScope $plan $scan 2
    Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 2 -and $script:AssessmentFixtureState.ResponseCount -eq 2 -and
        $script:AssessmentFixtureState.Trace[0].Disposition -ceq 'Allowed' -and $script:AssessmentFixtureState.Trace[1].Disposition -ceq 'Allowed' -and
        $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0) (
        "The supported packaged Scan changed the bounded provider attempts for $($probe.Name)."
    )
    $results = $scan.Results
    Assert-AccountFixture ($results.Count -eq 1 -and $scan.ObservedAt -eq $script:AssessmentFixtureState.ObservedAt -and
        [object]::ReferenceEquals($scan.Plan, $plan)) (
        'The scoped result must retain the approved plan, exact observation time and single decision or visible gap.'
    )
    $result = $results[0]
    Assert-AccountOutcome $result $probe.Outcome
    Assert-AccountFixture ($result.Reason -ceq $probe.Reason -and [string]$scan.Status -ceq $probe.Status) (
        "The packaged result changed the independently expected reason or status for $($probe.Name)."
    )
    Assert-AccountFixture ($result.GetType().Assembly -eq [ADAnalyzer.Assessment.AccountSettingEvaluator].Assembly) (
        'The packaged operation did not return the owning C# evaluator result type.'
    )
    switch ($probe.Name) {
        'Set' {
            Assert-AccountFixture ($result.ObjectGuid -eq $script:AssessmentFixtureState.UserId -and
                $result.Enabled -eq $true -and $result.PasswordNeverExpires -eq $true) (
                'Scoped set evidence must describe the selected enabled user.'
            )
            $priorResult = $result
            $priorScan = $scan
        }
        'Clear' {
            Assert-AccountFixture ($result.ObjectGuid -eq $script:AssessmentFixtureState.UserId -and
                $result.ObjectGuid -eq $priorResult.ObjectGuid -and
                $result.Enabled -eq $true -and $result.PasswordNeverExpires -eq $false -and
                $scan.ObservedAt -gt $priorScan.ObservedAt) (
                'Scoped clear requires a later explicit flag on the same eligible subject.'
            )
            # A later decision for the same subject cannot replace the earlier issued result.
            $root = [Collections.ICollection].GetProperty('SyncRoot').GetValue($priorScan.Results)
            if ($root -is [Collections.IList] -and -not $root.IsReadOnly) {
                $root[0] = $result
            }
            Assert-AccountFixture ([object]::ReferenceEquals($priorScan.Results[0], $priorResult) -and
                $priorScan.Results[0].PasswordNeverExpires -eq $true -and
                $scan.Results[0].PasswordNeverExpires -eq $false) (
                'An earlier issued account result changed through its synchronization root.'
            )
            Write-Host ('PASS unpacked package retained issued account result via ' + $Loader)
        }
    }
    $script:AssessmentFixtureState.ObservedAt = $script:AssessmentFixtureState.ObservedAt.AddMinutes(5)
}

Reset-AssessmentFixtureObserver
$script:AssessmentFixtureState.Response = 'Conflicting'
$conflict = $analyzer.Assessment.Scan($plan, $script:AssessmentFixtureState.Credential)
Assert-AccountOnlyScope $plan $conflict 2
Assert-AccountFixture ($script:AssessmentFixtureState.Trace.Count -eq 2 -and $script:AssessmentFixtureState.ResponseCount -eq 2 -and
    $script:AssessmentFixtureState.AmbientAttempts.Count -eq 0 -and $conflict.Status -ceq 'Limited' -and
    $conflict.Results.Count -eq 2) 'The conflicting observations must stay explicit within the bounded scan.'
foreach ($result in $conflict.Results) {
    Assert-AccountOutcome $result 'Unknown'
    Assert-AccountFixture ($result.ObjectGuid -eq $script:AssessmentFixtureState.UserId -and $result.Reason -ceq 'SubjectIdentityAmbiguous') (
        'A duplicate subject must not be used to clear the earlier setting.'
    )
}

if ($Case -ceq 'PasswordExpiryPackaged') {
    Write-Host "PASS account-only plan and scan exclude AdminSDHolder via $Loader"
}
Write-Host ('PASS unpacked package password expiry Plan and Scan {0}' -f $probes.Count)
