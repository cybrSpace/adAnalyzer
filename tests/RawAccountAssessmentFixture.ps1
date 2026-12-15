function New-RawAccountFixtureRow {
    param(
        $Guid,
        [string]$Name,
        $AccountControl
    )

    [ordered]@{
        ObjectGUID = $Guid
        DistinguishedName = "CN=$Name,OU=Fixture Users,DC=fixture,DC=invalid"
        ObjectClass = @('top', 'person', 'organizationalPerson', 'user')
        ObjectCategory = 'CN=Person,CN=Schema,CN=Configuration,DC=fixture,DC=invalid'
        UserAccountControl = $AccountControl
    }
}

function New-RawAccountFixtureResult {
    param(
        [string]$Reason,
        $Guid,
        $Enabled,
        $NeverExpires
    )

    @{
        Reason = $Reason
        Guid = $Guid
        Enabled = $Enabled
        NeverExpires = $NeverExpires
    }
}

function New-ObservedRawAccountFixtureRow(
    $Fields,
    [Collections.Generic.List[string]]$ObservedFields,
    [string]$Prefix = ''
) {
    $row = [pscustomobject]@{
        Fields = $Fields
        ObservedFields = $ObservedFields
        Prefix = $Prefix
    }
    foreach ($name in $Fields.Keys) {
        $getter = {
            $this.ObservedFields.Add($this.Prefix + $name)
            $value = $this.Fields[$name]
            if ($value -is [array]) {
                return ,$value
            }
            return $value
        }.GetNewClosure()
        $row | Add-Member -MemberType ScriptProperty -Name $name -Value $getter
    }
    $row
}

function Invoke-RawAccountAssessmentFixture {
    param(
        $CommandScope,
        [hashtable]$Fixture,
        [string[]]$ForbiddenNames,
        [hashtable]$Recheck,
        [hashtable]$Original,
        [hashtable]$Paired
    )

    $state = @{
        Credential = $Fixture.Credential
        Lookups = [Collections.Generic.List[string]]::new()
        Calls = [Collections.Generic.List[string]]::new()
        Refused = [Collections.Generic.List[string]]::new()
        AmbientAttempts = $Fixture.AmbientAttempts
        ExpectedProperties = 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
    }
    $install = {
        param($State, [string[]]$ForbiddenNames)

        $script:RawAccountFixture = $State

        function script:Stop-RawAccountAmbientProvider {
            $script:RawAccountFixture.AmbientAttempts.Add([string]$MyInvocation.InvocationName)
            throw 'The raw account fixture refused an ambient provider attempt.'
        }

        foreach ($name in $ForbiddenNames) {
            Set-Alias -Name $name -Value Stop-RawAccountAmbientProvider -Scope Script -Force
        }

        function script:Get-ADAnalyzerDirectoryCommand([string]$Name) {
            $script:RawAccountFixture.Lookups.Add($Name)
            switch -CaseSensitive ($Name) {
                'Get-ADRootDSE' { Get-Command Invoke-RawAccountRootReply -CommandType Function -ErrorAction Stop }
                'Get-ADUser' { Get-Command Invoke-RawAccountUserReply -CommandType Function -ErrorAction Stop }
                default {
                    $script:RawAccountFixture.Refused.Add($Name)
                    throw 'The raw account fixture refused an unrelated directory command.'
                }
            }
        }

        function script:Assert-RawAccountArguments {
            param(
                [string]$Name,
                [System.Collections.IDictionary]$Arguments
            )

            $state = $script:RawAccountFixture
            $index = $state.Calls.Count
            $state.Calls.Add($Name)
            $valid = $index -lt $state.ExpectedCalls.Count -and $state.ExpectedCalls[$index] -ceq $Name -and
                $Arguments.Server -ceq 'dc1.fixture.invalid' -and
                [object]::ReferenceEquals($Arguments.Credential, $state.Credential) -and
                [string]$Arguments.ErrorAction -ceq 'Stop'

            if ($Name -ceq 'Get-ADRootDSE') {
                $valid = $valid -and $Arguments.Count -eq 4 -and
                    ($Arguments.Properties -join '|') -ceq 'dnsHostName|defaultNamingContext'
            }
            else {
                $valid = $valid -and $Arguments.Count -eq 9 -and
                    $Arguments.SearchBase -ceq 'OU=Fixture Users,DC=fixture,DC=invalid' -and
                    $Arguments.SearchScope -ceq 'OneLevel' -and $Arguments.LDAPFilter -ceq $state.ExpectedFilter -and
                    ($Arguments.Properties -join '|') -ceq $state.ExpectedProperties -and
                    $Arguments.ResultPageSize -eq 4 -and $Arguments.ResultSetSize -eq 4
            }

            if (-not $valid) {
                $state.Refused.Add($Name)
                throw 'The raw account fixture refused incorrect provider binding.'
            }
        }

        function script:Invoke-RawAccountRootReply {
            [CmdletBinding()]
            param([string]$Server, [pscredential]$Credential, [string[]]$Properties)

            Assert-RawAccountArguments Get-ADRootDSE $PSBoundParameters
            $probe = $script:RawAccountFixture.Probe
            if (-not $probe.ContainsKey('IdentityRows')) {
                [pscustomobject]$probe.Identity
                return
            }
            $resource = [IO.MemoryStream]::new()
            try {
                for ($i = 0; $i -lt $probe.IdentityRows.Count; $i++) {
                    $probe.Trace.Add("Root.Produced.$i")
                    $probe.IdentityRows[$i]
                }
                if ($probe.IdentityFailure) {
                    Write-Error -Message 'Synthetic directory identity failure.' -Category $probe.IdentityFailure
                }
            }
            finally {
                $resource.Dispose()
                $probe.Trace.Add("Root.Disposed.$(-not $resource.CanRead)")
            }
        }

        function script:Invoke-RawAccountUserReply {
            [CmdletBinding()]
            param(
                [string]$Server, [pscredential]$Credential, [string]$SearchBase, [string]$SearchScope,
                [string]$LDAPFilter, [string[]]$Properties, [int]$ResultPageSize, [int]$ResultSetSize
            )

            Assert-RawAccountArguments Get-ADUser $PSBoundParameters
            $probe = $script:RawAccountFixture.Probe
            $resource = $null
            if ($null -ne $probe.Trace) {
                $resource = [IO.MemoryStream]::new()
            }
            try {
                for ($i = 0; $i -lt $probe.Rows.Count; $i++) {
                    if ($null -ne $probe.Trace) {
                        $probe.Trace.Add("User.Produced.$i")
                    }
                    [pscustomobject]$probe.Rows[$i]
                }
                if ($probe.Failure) {
                    Write-Error -Message 'Synthetic directory read failure.' -Category $probe.Failure
                }
            }
            finally {
                if ($null -ne $resource) {
                    $resource.Dispose()
                    $probe.Trace.Add("User.Disposed.$(-not $resource.CanRead)")
                }
            }
        }
    }
    if ($null -ne $CommandScope) {
        & $CommandScope $install $state $ForbiddenNames
    }
    else {
        . $install $state $ForbiddenNames
    }

    # Prove the observer records out-of-scope attempts even when the caller catches them.
    $calibrate = {
        try { $null = Get-ADAnalyzerDirectoryCommand 'Get-ADGroup' } catch { }
        try { $null = Get-ADGroup } catch { }
    }
    if ($null -ne $CommandScope) {
        & $CommandScope $calibrate
    }
    else {
        & $calibrate
    }
    Assert-AccountFixture (($state.Refused -join '|') -ceq 'Get-ADGroup' -and
        ($state.AmbientAttempts -join '|') -ceq 'Get-ADGroup' -and $state.Calls.Count -eq 0) (
        'The raw fixture failed to record a caught unrelated provider attempt.'
    )
    $state.Lookups.Clear()
    $state.Refused.Clear()
    $state.AmbientAttempts.Clear()

    $identity = @{ DnsHostName = 'DC1.FIXTURE.INVALID'; DefaultNamingContext = 'dc=fixture,dc=invalid' }
    $subject = [guid]'11111111-1111-4111-8111-111111111111'
    $named = [guid]'00112233-4455-4677-8899-aabbccddeeff'
    $set = New-RawAccountFixtureRow $subject 'Mapped flag' 66048
    $clear = New-RawAccountFixtureRow ([string]$subject) 'Mapped flag' ([uint32]512)
    if ($null -ne $Paired) {
        $state.Probe = @{ Identity = $identity; Rows = @($clear) }
        $state.ExpectedCalls = @('Get-ADRootDSE', 'Get-ADUser')
        $state.ExpectedFilter = $Paired.ExpectedFilter
        $operations = $Paired.Operations
        $fresh = $operations.ScanOriginRecheck(
            $Paired.Plan, $Paired.Approval, $Paired.Key, $state.Credential, $Paired.MaximumAge
        )
        $calls = $state.ExpectedCalls -join '|'
        Assert-AccountFixture (($state.Lookups -join '|') -ceq $calls -and ($state.Calls -join '|') -ceq $calls -and
            $state.Refused.Count -eq 0 -and $state.AmbientAttempts.Count -eq 0 -and
            $fresh.Outcome -ceq 'Incomplete' -and $fresh.Reason -ceq 'ReaderViewUnverified' -and
            $null -ne $fresh.FreshRunId -and $null -ne $fresh.FreshCollectionId -and
            $null -ne $fresh.FreshEvaluationId -and $null -eq $fresh.Linked.FreshObservationId -and
            $fresh.Linked.ObservedAccount.PasswordNeverExpires -eq $false) (
            'The actual raw mapper asserted linked absence for a clear flag without reader visibility or coverage.'
        )
        return
    }

    if ($null -ne $Original) {
        $state.Probe = @{ Identity = $identity; Rows = @($clear) }
        $state.ExpectedCalls = @('Get-ADRootDSE', 'Get-ADUser')
        $state.ExpectedFilter = '(&(objectClass=user)(objectCategory=person))'
        $operations = $Original.Operations
        $plan = $operations.PlanForOriginal($subject)
        $scan = $operations.Scan($plan, $state.Credential)
        $artifact = [ADAnalyzer.Assessment.Documents]::Prepare($scan, $subject, 'raw-original', 'v1')
        $refusal = $null
        try {
            $null = [ADAnalyzer.Assessment.Documents]::PrepareOrigin($scan, $artifact)
        }
        catch {
            $refusal = $_.Exception.GetBaseException()
        }
        $calls = $state.ExpectedCalls -join '|'
        Assert-AccountFixture (($state.Lookups -join '|') -ceq $calls -and ($state.Calls -join '|') -ceq $calls -and
            $state.Refused.Count -eq 0 -and $state.AmbientAttempts.Count -eq 0 -and
            $scan.Status -ceq 'Limited' -and $scan.Results[0].Reason -ceq 'ReaderViewUnverified' -and
            $scan.Results[0].PasswordNeverExpires -eq $false -and
            $refusal -is [ArgumentException] -and $refusal.ParamName -ceq 'scan') (
            'A clear raw reply without reader or terminal coverage supplied an origin.'
        )
        return
    }

    if ($null -ne $Recheck) {
        $state.Probe = @{ Identity = $identity; Rows = @($clear) }
        $state.ExpectedCalls = @('Get-ADRootDSE', 'Get-ADUser')
        $state.ExpectedFilter = $Recheck.ExpectedFilter
        $operations = $Recheck.Operations
        $fresh = $operations.ScanRecheck(
            $Recheck.Plan, $state.Credential, $Recheck.ComparisonTime, $Recheck.MaximumAge
        )
        $calls = $state.ExpectedCalls -join '|'
        Assert-AccountFixture (
            ($state.Lookups -join '|') -ceq $calls -and ($state.Calls -join '|') -ceq $calls -and
            $state.Refused.Count -eq 0 -and $state.AmbientAttempts.Count -eq 0 -and
            $fresh.Outcome -ceq 'Incomplete' -and $fresh.ObservedAccount.Outcome -ceq 'Unknown' -and
            $fresh.Reason -ceq 'ReaderViewUnverified' -and $fresh.ObservedAccount.PasswordNeverExpires -eq $false -and
            $null -eq $fresh.FreshWindow
        ) 'The native mapper must keep an explicitly clear raw reply limited in the named recheck.'
        return
    }
    $missingControl = New-RawAccountFixtureRow $subject 'Missing value' $null
    $missingControl.Remove('UserAccountControl')
    $malformedControl = New-RawAccountFixtureRow $subject 'Malformed value' '66048'
    $malformedSubject = New-RawAccountFixtureRow 'not-a-guid' 'Malformed subject' 66048
    $partialSubject = [guid]'22222222-2222-4222-8222-222222222222'
    $partial = New-RawAccountFixtureRow $partialSubject 'Partial subject' 66048
    $partial.Remove('ObjectClass')
    $cases = [ordered]@{
        MappedSet = @{
            Rows = @($set)
            Expected = @(New-RawAccountFixtureResult 'ReaderViewUnverified' $subject $true $true)
        }
        MappedClear = @{
            Rows = @($clear)
            Expected = @(New-RawAccountFixtureResult 'ReaderViewUnverified' $subject $true $false)
        }
        MissingAccountControl = @{
            Rows = @($missingControl)
            Expected = @(New-RawAccountFixtureResult 'UserAccountControlMissing' $subject)
        }
        MalformedAccountControl = @{
            Rows = @($malformedControl)
            Expected = @(New-RawAccountFixtureResult 'UserAccountControlInvalid' $subject)
        }
        MalformedSubject = @{
            Rows = @($malformedSubject)
            Expected = @(New-RawAccountFixtureResult 'SubjectIdentityUnverified')
        }
        MissingDirectoryContext = @{
            Identity = @{ DnsHostName = 'dc1.fixture.invalid' }
            IdentityOnly = $true
            Expected = @(New-RawAccountFixtureResult 'DirectoryIdentityMismatch')
        }
        WrongSource = @{
            Identity = @{ DnsHostName = 'dc2.fixture.invalid'; DefaultNamingContext = 'DC=fixture,DC=invalid' }
            IdentityOnly = $true
            Expected = @(New-RawAccountFixtureResult 'DirectoryIdentityMismatch')
        }
        Denied = @{
            Failure = 'PermissionDenied'
            Expected = @(New-RawAccountFixtureResult 'DirectoryReadDenied')
        }
        PartialPage = @{
            Rows = @($set, $partial)
            Expected = @(
                New-RawAccountFixtureResult 'ReaderViewUnverified' $subject $true $true
                New-RawAccountFixtureResult 'SubjectKindUnverified' $partialSubject
            )
        }
        PartialReadFailure = @{
            Rows = @($set)
            Failure = 'InvalidOperation'
            Expected = @(New-RawAccountFixtureResult 'DirectoryReadUnavailable')
        }
        EmptyPage = @{
            Expected = @(New-RawAccountFixtureResult 'NoSubjectsObserved')
        }
        NamedSubject = @{
            Rows = @(New-RawAccountFixtureRow $named 'Designated account' 514)
            Expected = @(New-RawAccountFixtureResult 'ReaderViewUnverified' $named $false $null)
        }
    }
    foreach ($caseName in $cases.Keys) {
        $probe = $cases[$caseName]
        if (-not $probe.Identity) {
            $probe.Identity = $identity
        }
        $state.Probe = $probe
        $state.Lookups.Clear()
        $state.Calls.Clear()
        $state.ExpectedCalls = @('Get-ADRootDSE')
        if (-not $probe.IdentityOnly) {
            $state.ExpectedCalls += 'Get-ADUser'
        }
        $profile = New-AccountFixtureProfile
        $state.ExpectedFilter = '(&(objectClass=user)(objectCategory=person))'
        if ($caseName -ceq 'NamedSubject') {
            $profile.RuleId = 'ACCOUNT.DISABLED_STATE'
            $profile.SubjectGuid = $named
            $profile.Remove('AllowPasswordNeverExpires')
            $state.ExpectedFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\33\22\11\00\55\44\77\46\88\99\AA\BB\CC\DD\EE\FF))'
        }

        $analyzer = New-ADAnalyzer -DirectoryProfile $profile
        $plan = $analyzer.Assessment.Plan()
        Assert-AccountFixture ($state.Lookups.Count -eq 0 -and $state.Calls.Count -eq 0 -and
            $state.Refused.Count -eq 0 -and $state.AmbientAttempts.Count -eq 0) (
            "Raw provider case $caseName performed acquisition before Scan."
        )
        $before = [datetimeoffset]::UtcNow
        $scan = $analyzer.Assessment.Scan($plan, $state.Credential)
        $after = [datetimeoffset]::UtcNow
        $expectedCalls = $state.ExpectedCalls -join '|'
        Assert-AccountFixture (($state.Lookups -join '|') -ceq $expectedCalls -and
            ($state.Calls -join '|') -ceq $expectedCalls -and $state.Refused.Count -eq 0 -and
            $state.AmbientAttempts.Count -eq 0) (
            "Raw provider case $caseName exceeded or missed its selected provider operations."
        )
        Assert-AccountFixture ([object]::ReferenceEquals($scan.Plan, $plan) -and $scan.Status -ceq 'Limited' -and
            $scan.Results.Count -eq $probe.Expected.Count) (
            "Raw provider case $caseName did not preserve the limited scan and exact result count."
        )
        if ($probe.IdentityOnly) {
            Assert-AccountFixture ($null -eq $scan.ObservedAt) "Raw provider case $caseName reported an unobserved page."
        }
        else {
            Assert-AccountFixture ($null -ne $scan.ObservedAt -and $scan.ObservedAt -ge $before -and
                $scan.ObservedAt -le $after) "Raw provider case $caseName lost its observation time."
        }
        for ($i = 0; $i -lt $probe.Expected.Count; $i++) {
            $expected = $probe.Expected[$i]
            $actual = $scan.Results[$i]
            Assert-AccountFixture ($actual -is [ADAnalyzer.Assessment.AccountResult] -and
                $actual.Outcome -ceq 'Unknown' -and $actual.Reason -ceq $expected.Reason -and
                $actual.ObjectGuid -eq $expected.Guid -and $actual.Enabled -eq $expected.Enabled -and
                $actual.PasswordNeverExpires -eq $expected.NeverExpires) (
                "Raw provider case $caseName did not preserve independently expected mapped evidence at result $i."
            )
        }
    }

    # The adapter catches the refused invocation, so inspect the recorder as well as the result.
    $state.Probe = $cases.MappedSet
    $state.Lookups.Clear()
    $state.Calls.Clear()
    $state.ExpectedCalls = @('Get-ADRootDSE', 'Get-ADUser')
    $state.ExpectedFilter = '(objectClass=fixture-rejected)'
    $analyzer = New-ADAnalyzer -DirectoryProfile (New-AccountFixtureProfile)
    $scan = $analyzer.Assessment.Scan($analyzer.Assessment.Plan(), $state.Credential)
    Assert-AccountFixture (($state.Refused -join '|') -ceq 'Get-ADUser' -and
        ($state.Calls -join '|') -ceq 'Get-ADRootDSE|Get-ADUser' -and $state.AmbientAttempts.Count -eq 0 -and
        $scan.Status -ceq 'Limited' -and $scan.Results.Count -eq 1 -and
        $scan.Results[0].Outcome -ceq 'Unknown' -and $scan.Results[0].Reason -ceq 'DirectoryReadUnavailable') (
        'The raw fixture failed to identify an incorrect binding caught by the adapter.'
    )
    Write-Host ('PASS unpacked package raw directory replies through Scan ' + $cases.Count)

    $cases = [ordered]@{
        Legacy = @{ Value = [long]0; Reason = 'ReaderViewUnverified' }
        NextLogonZero = @{ Value = [long]0; Reason = 'ReaderViewUnverified' }
        NextLogonDated = @{ Value = [long]133485408000000000; Reason = 'ReaderViewUnverified' }
        NextLogonArray = @{ Value = [long[]]@(0); Reason = 'PasswordLastSetInvalid' }
        NextLogonMissing = @{ Missing = $true; Reason = 'PasswordLastSetMissing' }
    }
    foreach ($caseName in $cases.Keys) {
        $expected = $cases[$caseName]
        $state.Lookups.Clear()
        $state.Calls.Clear()
        $state.Refused.Clear()
        $profile = New-AccountFixtureProfile
        $state.ExpectedFilter = '(&(objectClass=user)(objectCategory=person))'
        $state.ExpectedProperties = 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
        $expectedReadOrder = 'ObjectGUID|DistinguishedName|ObjectClass|ObjectCategory|UserAccountControl'
        if ($caseName -cne 'Legacy') {
            $profile.Remove('AllowPasswordNeverExpires')
            $profile.RuleId = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
            $profile.SubjectGuid = $named
            $state.ExpectedFilter = '(&(objectClass=user)(objectCategory=person)(objectGUID=\33\22\11\00\55\44\77\46\88\99\AA\BB\CC\DD\EE\FF))'
            $state.ExpectedProperties += '|pwdLastSet'
            if (-not $expected.Missing) {
                $expectedReadOrder += '|pwdLastSet'
            }
        }
        $fields = New-RawAccountFixtureRow $named 'Observed field order' 512
        if (-not $expected.Missing) {
            $fields.pwdLastSet = $expected.Value
        }
        $fieldReads = [Collections.Generic.List[string]]::new()
        $row = New-ObservedRawAccountFixtureRow $fields $fieldReads
        $state.Probe = @{ Identity = $identity; Rows = @($row) }
        $state.ExpectedCalls = @('Get-ADRootDSE', 'Get-ADUser')
        $analyzer = New-ADAnalyzer -DirectoryProfile $profile
        $plan = $analyzer.Assessment.Plan()
        Assert-AccountFixture ($state.Lookups.Count -eq 0 -and $state.Calls.Count -eq 0 -and $fieldReads.Count -eq 0) (
            "Raw next-logon control $caseName read before Scan."
        )
        $scan = $analyzer.Assessment.Scan($plan, $state.Credential)
        $result = $scan.Results[0]
        Assert-AccountFixture (($state.Lookups -join '|') -ceq 'Get-ADRootDSE|Get-ADUser' -and
            ($state.Calls -join '|') -ceq 'Get-ADRootDSE|Get-ADUser' -and $state.Refused.Count -eq 0 -and
            $state.AmbientAttempts.Count -eq 0 -and ($fieldReads -join '|') -ceq $expectedReadOrder -and
            $scan.Status -ceq 'Limited' -and $scan.Results.Count -eq 1 -and $result.ObjectGuid -eq $named -and
            $result.Outcome -ceq 'Unknown' -and $result.Reason -ceq $expected.Reason) (
            "Raw next-logon control $caseName altered field observation order, widened acquisition, or qualified insufficient evidence."
        )
    }
    Write-Host ('PASS unpacked package next-logon and legacy raw directory controls ' + $cases.Count)
    Test-BoundedRawAccountReplies -State $state
}

function Test-BoundedRawAccountReplies {
    param([hashtable]$State)

    Add-Type -TypeDefinition @'
public sealed class RawAccountUnconvertibleClass
{
    public override string ToString()
    {
        throw new System.InvalidOperationException("Synthetic malformed directory field.");
    }
}
'@
    $State.ExpectedProperties = 'objectGUID|userAccountControl|objectClass|objectCategory|distinguishedName'
    $State.ExpectedFilter = '(&(objectClass=user)(objectCategory=person))'
    $cases = [ordered]@{
        MissingIdentity = @{ RootCount = 0; Expected = 'DirectoryIdentityUnavailable' }
        ExcessIdentities = @{ RootCount = 2; Expected = 'DirectoryIdentityUnavailable' }
        PartialIdentityFailure = @{ RootCount = 1; RootError = 'InvalidOperation'; Expected = 'DirectoryIdentityUnavailable' }
        EmptyPage = @{ Rows = 0; Mapped = 0; Expected = 'NoSubjectsObserved' }
        NullRow = @{ Rows = 1; NullRow = $true; Mapped = 0; Expected = 'SubjectIdentityUnverified' }
        MaximumPage = @{ Rows = 4; Mapped = 4; Expected = 'ReaderViewUnverified'; ExpectedFacts = $true }
        OneExcessRow = @{ Rows = 5; Mapped = 4; Expected = 'PageLimitExceeded' }
        ManyExcessRows = @{ Rows = 64; Mapped = 4; Expected = 'PageLimitExceeded' }
        MalformedAuthorizedRow = @{ Rows = 5; Mapped = 2; Malformed = 1; Expected = 'DirectoryReadUnavailable' }
        MalformedExcessRow = @{ Rows = 5; Mapped = 4; Malformed = 4; Expected = 'PageLimitExceeded' }
        PartialPageFailure = @{ Rows = 2; Mapped = 0; PageError = 'InvalidOperation'; Expected = 'DirectoryReadUnavailable' }
        OverflowThenDenial = @{ Rows = 64; Mapped = 0; PageError = 'PermissionDenied'; Expected = 'DirectoryReadDenied' }
    }
    $fieldOrder = @('ObjectGUID', 'DistinguishedName', 'ObjectClass', 'ObjectCategory', 'UserAccountControl')
    foreach ($caseName in $cases.Keys) {
        $case = $cases[$caseName]
        $expectedTrace = [Collections.Generic.List[string]]::new()
        $trace = [Collections.Generic.List[string]]::new()
        $rootFields = @{ DnsHostName = 'DC1.FIXTURE.INVALID'; DefaultNamingContext = 'dc=fixture,dc=invalid' }
        $root = New-ObservedRawAccountFixtureRow $rootFields $trace 'Root.Read.'
        $rootCount = if ($case.ContainsKey('RootCount')) { $case.RootCount } else { 1 }
        $roots = @(
            for ($i = 0; $i -lt $rootCount; $i++) {
                $expectedTrace.Add("Root.Produced.$i")
                $root
            }
        )
        $expectedTrace.Add('Root.Disposed.True')
        $identityAvailable = $rootCount -eq 1 -and -not $case.RootError
        $State.ExpectedCalls = @('Get-ADRootDSE')
        if ($identityAvailable) {
            $State.ExpectedCalls += 'Get-ADUser'
            $expectedTrace.Add('Root.Read.DnsHostName')
            $expectedTrace.Add('Root.Read.DefaultNamingContext')
        }
        $guids = [Collections.Generic.List[guid]]::new()
        $rows = @(
            for ($i = 0; $i -lt $case.Rows; $i++) {
                $expectedTrace.Add("User.Produced.$i")
                if ($case.NullRow) {
                    $null
                    continue
                }
                $guid = [guid]('00000000-0000-4000-8000-{0:d12}' -f ($i + 1))
                $guids.Add($guid)
                $fields = New-RawAccountFixtureRow $guid "Observed row $i" (512 + (65536 * ($i % 2)))
                if ($case.ContainsKey('Malformed') -and $i -eq $case.Malformed) {
                    $fields.ObjectClass = [RawAccountUnconvertibleClass]::new()
                }
                New-ObservedRawAccountFixtureRow $fields $trace "User.$i.Read."
            }
        )
        if ($identityAvailable) {
            $expectedTrace.Add('User.Disposed.True')
        }
        for ($i = 0; $i -lt $case.Mapped; $i++) {
            foreach ($field in $fieldOrder) {
                $expectedTrace.Add("User.$i.Read.$field")
                if ($case.ContainsKey('Malformed') -and $i -eq $case.Malformed -and $field -ceq 'ObjectClass') {
                    break
                }
            }
        }

        $State.Probe = @{
            Trace = $trace
            IdentityRows = $roots
            IdentityFailure = $case.RootError
            Rows = $rows
            Failure = $case.PageError
        }
        $State.Calls.Clear()
        $State.Lookups.Clear()
        $State.Refused.Clear()
        $analyzer = New-ADAnalyzer -DirectoryProfile (New-AccountFixtureProfile)
        $plan = $analyzer.Assessment.Plan()
        Assert-AccountFixture ($trace.Count -eq 0 -and $State.Calls.Count -eq 0 -and $State.Lookups.Count -eq 0) (
            "Bounded raw directory case $caseName performed acquisition before Scan."
        )
        $scan = $analyzer.Assessment.Scan($plan, $State.Credential)
        $expectedCalls = $State.ExpectedCalls -join '|'
        Assert-AccountFixture (
            ($State.Lookups -join '|') -ceq $expectedCalls -and
            ($State.Calls -join '|') -ceq $expectedCalls -and
            $State.Refused.Count -eq 0 -and $State.AmbientAttempts.Count -eq 0
        ) "Bounded raw directory case $caseName widened or missed the selected provider operations."
        Assert-AccountFixture (($trace -join '|') -ceq ($expectedTrace -join '|')) (
            "Bounded raw directory case $caseName changed the producer, cleanup or field-read sequence. " +
            'Expected ' + ($expectedTrace -join '|') + '. Observed ' + ($trace -join '|') + '.'
        )
        $resultCount = if ($case.ExpectedFacts) { 4 } else { 1 }
        Assert-AccountFixture ([object]::ReferenceEquals($scan.Plan, $plan) -and $scan.Status -ceq 'Limited' -and
            $scan.Results.Count -eq $resultCount -and ($null -ne $scan.ObservedAt) -eq $identityAvailable) (
            "Bounded raw directory case $caseName changed result or observation scope."
        )
        for ($i = 0; $i -lt $resultCount; $i++) {
            $result = $scan.Results[$i]
            Assert-AccountFixture ($result.Outcome -ceq 'Unknown' -and $result.Reason -ceq $case.Expected) (
                "Bounded raw directory case $caseName issued a different evidence verdict."
            )
            if ($case.ExpectedFacts) {
                Assert-AccountFixture ($result.ObjectGuid -eq $guids[$i] -and $result.Enabled -eq $true -and
                    $result.PasswordNeverExpires -eq ($i % 2 -eq 1)) (
                    "Bounded raw directory case $caseName changed the count, identity, order or flags of authorized rows."
                )
            }
            else {
                Assert-AccountFixture ($null -eq $result.ObjectGuid -and $null -eq $result.Enabled -and
                    $null -eq $result.PasswordNeverExpires) (
                    "Bounded raw directory case $caseName exposed unqualified evidence."
                )
            }
        }
    }
    Write-Host ('PASS unpacked package bounded raw directory replies ' + $cases.Count)
}
