[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Native', 'Construction', 'Direct', 'Isolation', 'Composition', 'HostRegistryCoverage', 'HostRegistryReturnCodes', 'HostRegistryBatch', 'GpoVersionCoverage')]
    [string]$Case,
    [Parameter(Mandatory)][string]$RepositoryRoot,
    [ValidateSet('Both', 'Class', 'ManifestCommand')][string]$GpoVersionRoute = 'Both'
)

$ErrorActionPreference = 'Stop'

function Import-Module {
    throw 'Unexpected module acquisition.'
}

function Invoke-Command {
    throw 'Unexpected remoting.'
}

function New-PSSessionOption {
    throw 'Unexpected remoting.'
}

function New-CimSession {
    throw 'Unexpected CIM acquisition.'
}

if ($GpoVersionRoute -eq 'ManifestCommand') {
    $collectorCommand = Get-Command Get-ADAnalyzerAssessment -CommandType Function -ErrorAction Stop
    $collectorSource = Join-Path $RepositoryRoot 'bin/ADAssessment.ps1'
    if ($Case -ne 'GpoVersionCoverage' -or $collectorCommand.ModuleName -cne 'ADEnvironment' -or
        -not [StringComparer]::OrdinalIgnoreCase.Equals($collectorCommand.ScriptBlock.File, $collectorSource)) {
        throw 'The GPO version fixture must exercise the unpacked manifest command from its owning module.'
    }
}
else {
    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')
}

$script:passed = 0
$script:credential = [pscredential]::new('assessment-fixture-only', [Security.SecureString]::new())

function Assert-Fixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Test-Fixture([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:passed++
    }
    catch {
        Write-Host ('FAIL assessment collector ' + $Name)
        throw
    }
}

function New-FixtureProfileDirectory {
    $path = Join-Path ([IO.Path]::GetTempPath()) ('assessment-profile-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($path)
    return $path
}

function New-FixtureProfileFile([string]$Directory, [string]$Format) {
    $name = 'profile-from-file-fixture'
    $path = Join-Path $Directory ('profile-fixture.' + $Format)
    if ($Format -eq 'psd1') {
        $content = @'
@{
    Name = 'profile-from-file-fixture'
    Targets = @{
        Domain = 'file-profile.invalid'
        Server = 'file-profile.dc.invalid'
        SearchBase = 'OU=FileProfile,DC=file-profile,DC=invalid'
    }
    Analysis = @{
        IncludeGpo = $false
    }
}
'@
    }
    else {
        $profile = @{
            Name = $name
            Targets = @{
                Domain = 'file-profile.invalid'
                Server = 'file-profile.dc.invalid'
                SearchBase = 'OU=FileProfile,DC=file-profile,DC=invalid'
            }
            Analysis = @{
                IncludeGpo = $false
            }
        }
        $content = ConvertTo-Json -InputObject $profile -Depth 10
    }
    [IO.File]::WriteAllText($path, $content)
    return $path
}

function New-NativeDirectoryFixture([string]$Domain = 'example.invalid') {
    $dn = 'DC=' + ($Domain.Replace('.', ',DC='))
    $coverage = @{}
    foreach ($key in @('Domain',
            'Users',
            'Groups',
            'Computers',
            'Trusts',
            'DefaultPasswordPolicy',
            'FineGrainedPasswordPolicies',
            'ResultantPasswordPolicies',
            'ServiceAccounts',
            'OptionalFeatures')) {
        $coverage[$key] = 'Collected'
    }
    $coverage.Acl = 'NotConfigured'
    $coverage.Hosts = 'NotConfigured'
    [pscustomobject]@{
        Domain = [pscustomobject]@{
            DNSRoot = $Domain
            DistinguishedName = $dn
            SID = 'S-1-5-21-1-2-3'
            MachineAccountQuota = 0
            OptionalFeatures = @([pscustomobject]@{
                    FeatureGUID = '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a'
                    EnabledScopes = @($dn)
                })
        }
        Server = ('dc.' + $Domain)
        Users = @()
        Groups = @()
        Computers = @()
        ServiceAccounts = @()
        Objects = @()
        Trusts = @()
        DomainControllers = @()
        PasswordPolicies = [pscustomobject]@{
            Default = $null
            FineGrained = @()
            Resultant = @()
        }
        Acl = [pscustomobject]@{
            Entries = @()
        }
        Hosts = @()
        Errors = @()
        Coverage = $coverage
    }
}

function New-NativePolicyFixture {
    [pscustomobject]@{
        Path = 'fixture'
        SysvolVersion = 1
        SecuritySettings = @()
        RegistrySettings = @()
        XmlFiles = @()
        IniSettings = @()
        Files = @()
        UnparsedFiles = @()
    }
}


if ($Case -eq 'Native') {
    # Exact command body from accepted 9ae81a8. Keep its name and scope for native parity.
    # Body SHA-256: c39f6a8c4f6822e6da4c8c67e7395a00810b19accfd5d915fbb263dfe6f6c47e
    $script:AcceptedNativeAssessment = @'
    [CmdletBinding()]
    param(
        [string]$Domain,
        [string]$Server,
        [pscredential]$Credential = [pscredential]::Empty,
        [string]$SearchBase,
        [string]$ProfilePath,
        $Profile,
        [switch]$IncludeAcl,
        [switch]$IncludeHostChecks,
        [switch]$SkipGpo

    )
    if ($ProfilePath -and $null -ne $Profile) {
        throw 'Specify ProfilePath or Profile, not both'
    }
    $configuration = if ($ProfilePath) {
        Import-ADAnalyzerProfile -Path $ProfilePath
    }
    else {
        Import-ADAnalyzerProfile -Profile $Profile
    }
    if (-not $Domain) {
        $Domain = $configuration.Targets.Domain
    }
    if (-not $Server) {
        $Server = $configuration.Targets.Server
    }
    if (-not $Domain) {
        $Domain = $env:USERDNSDOMAIN
    }
    if (-not $Server) {
        $Server = $Domain
    }
    if ($Server -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        throw 'Specify Domain or Server (or configure Targets)'
    }
    $connection = @{
        Server = $Server
        ErrorAction = 'Stop'
    }
    if ($Credential -and $Credential -ne [pscredential]::Empty) {
        $connection.Credential = $Credential
    }
    $root = Get-ADRootDSE @connection
    if ($root.DnsHostName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        throw 'Directory returned an invalid DC host name'
    }
    $connection.Server = [string]$root.DnsHostName
    if (-not $Domain) {
        $domainInfo = Get-ADDomain @connection
        $Domain = [string]$domainInfo.DNSRoot
    }
    if ($Domain -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        throw 'Invalid domain DNS name'
    }
    if (-not $SearchBase) {
        $SearchBase = $configuration.Targets.SearchBase
    }
    $context = [pscustomobject]@{
        Server = $connection.Server
        Domain = $Domain
        Credential = $Credential
        SearchBase = $SearchBase
        IncludeAcl = ($IncludeAcl -or $configuration.Analysis.IncludeAcl)
        IncludeHostChecks = ($IncludeHostChecks -or $configuration.Analysis.IncludeHostChecks)
    }
    $directory = Get-ADAnalyzerDirectoryData -Context $context -Profile $configuration
    $resolvedDomain = if ($directory.Domain.DNSRoot -match '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        [string]$directory.Domain.DNSRoot
    }
    else {
        $Domain
    }
    if ($context.IncludeHostChecks) {
        $hostChecks = @(Test-ADAnalyzerHostPolicy -Hosts @($directory.Hosts) -Credential $Credential -Profile $configuration)
        $directory | Add-Member -NotePropertyName HostChecks -NotePropertyValue $hostChecks -Force
    }
    $policies = [Collections.ArrayList]::new()
    if (-not $SkipGpo -and $configuration.Analysis.IncludeGpo) {
        try {
            $gpos = @(Get-ADAnalyzerGpo -All -Domain $resolvedDomain -Server $context.Server -Credential $Credential)
            foreach ($gpo in $gpos) {
                try {
                    $report = Get-ADAnalyzerGpoReport -Gpo $gpo -Credential $Credential -AsObject
                    $null = $policies.Add([pscustomobject]@{
                            Gpo = $gpo
                            Policy = $report.Policy
                            Error = $null
                        })
                }
                catch {
                    $null = $policies.Add([pscustomobject]@{
                            Gpo = $gpo
                            Policy = $null
                            Error = $_.Exception.Message
                        })
                }
            }
        }
        catch {
            $null = $policies.Add([pscustomobject]@{
                    Gpo = [pscustomobject]@{
                        Id = $Domain
                    }
                    Policy = $null
                    Error = $_.Exception.Message
                })
        }
    }
    $result = Invoke-ADAnalyzerAssessment `
        -DirectoryData $directory `
        -GpoData $policies.ToArray() `
        -Profile $configuration `
        -Target $resolvedDomain
    $result | Add-Member -NotePropertyName Context -NotePropertyValue ([pscustomobject]@{
            Domain = $resolvedDomain
            RequestedDomain = $Domain
            Server = $context.Server
            SearchBase = $SearchBase
            IncludeAcl = $context.IncludeAcl
            IncludeHostChecks = $context.IncludeHostChecks
        })
    $result
'@
    $script:IgnoreDispositions = [Collections.Generic.List[string]]::new()
    $script:NativeAssessmentEngine = ${function:Invoke-ADAnalyzerAssessment}
    $script:PolicyIds = @(
        [guid]'11111111-1111-1111-1111-111111111111'
        [guid]'22222222-2222-2222-2222-222222222222'
        [guid]'33333333-3333-3333-3333-333333333333'
    )

    function script:Get-FixtureCredentialKind([bool]$Bound, $Credential) {
        if (-not $Bound) {
            return 'Omitted'
        }
        if ([object]::ReferenceEquals($Credential, $script:credential)) {
            return 'Exact'
        }
        if ([object]::ReferenceEquals($Credential, [pscredential]::Empty)) {
            return 'Empty'
        }
        if ($null -eq $Credential) {
            return 'Null'
        }
        return 'Other'
    }

    function script:Add-Observation([string]$Stage, [object]$Values) {
        $item = [ordered]@{
            Stage = $Stage
            Values = $Values
        }
        $script:Trace.Add($item)
    }

    function script:Get-ADRootDSE {
        [CmdletBinding()]
        param($Server, $Credential)

        Add-Observation Root ([ordered]@{
            Server = $Server
            Credential = Get-FixtureCredentialKind $PSBoundParameters.ContainsKey('Credential') $Credential
            ErrorAction = [string]$PSBoundParameters.ErrorAction
        })
        if ($script:ScenarioName -eq 'RootThrow') {
            throw [InvalidOperationException]::new('Root fixture failed')
        }
        if ($script:ScenarioName -eq 'RootWriteError') {
            Write-Error -Message 'Root fixture emitted an error' -ErrorId 'Fixture.Root'
        }
        if ($script:ScenarioName -eq 'InvalidSelected') {
            [pscustomobject]@{ DnsHostName = 'invalid selected host' }
            return
        }
        if ($script:ScenarioName -eq 'SelectedGetter') {
            $value = [pscustomobject]@{}
            $script:SelectedReads = 0
            $value | Add-Member ScriptProperty DnsHostName {
                $script:SelectedReads++
                Add-Observation SelectedGetter $script:SelectedReads
                if ($script:SelectedReads -eq 1) {
                    'first.dc.invalid'
                }
                else {
                    'second.dc.invalid'
                }
            }
            $value
            return
        }
        [pscustomobject]@{ DnsHostName = 'selected.dc.invalid' }
    }

    function script:Get-ADDomain {
        [CmdletBinding()]
        param($Server, $Credential, $Identity)

        Add-Observation Domain ([ordered]@{
            Server = $Server
            IdentityBound = $PSBoundParameters.ContainsKey('Identity')
            Credential = Get-FixtureCredentialKind $PSBoundParameters.ContainsKey('Credential') $Credential
            ErrorAction = [string]$PSBoundParameters.ErrorAction
        })
        if ($script:ScenarioName -eq 'DomainThrow') {
            throw [InvalidOperationException]::new('Domain fixture failed')
        }
        if ($script:ScenarioName -eq 'InvalidDomain') {
            [pscustomobject]@{ DNSRoot = 'invalid domain name' }
            return
        }
        [pscustomobject]@{ DNSRoot = 'inferred.invalid' }
    }

    function script:Get-ADAnalyzerDirectoryData {
        [CmdletBinding()]
        param($Context, $Profile)

        Add-Observation Directory ([ordered]@{
            Target = $Context.Domain
            Server = $Context.Server
            SearchBase = $Context.SearchBase
            Credential = Get-FixtureCredentialKind $true $Context.Credential
            IncludeAcl = $Context.IncludeAcl
            IncludeHostChecks = $Context.IncludeHostChecks
            DirectoryConnection = $Profile.Analysis.DirectoryConnection
            Profile = $Profile.Name
        })
        if ($script:ScenarioName -eq 'DirectoryThrow') {
            throw [InvalidOperationException]::new('Directory fixture failed')
        }
        if ($script:ScenarioName -eq 'DirectoryWriteError') {
            Write-Warning 'directory warning'
            Write-Error -Message 'Directory fixture emitted an error' -ErrorId 'Fixture.Directory'
            Write-Information 'directory information' -Tags 'Fixture'
        }
        $script:Directory = New-NativeDirectoryFixture $Context.Domain
        $script:Directory.Domain.DNSRoot = $script:ResolvedDomain
        $script:Directory | Add-Member -NotePropertyName HostChecks -NotePropertyValue @('existing')
        if ($script:RealEvaluation) {
            $script:Directory.HostChecks = @()
        }
        if ($script:ScenarioName -eq 'InvalidResolved') {
            $script:Directory.Domain.DNSRoot = 'invalid resolved name'
        }
        if ($script:ScenarioName -eq 'ResolvedGetter') {
            $script:ResolvedReads = 0
            $script:Directory.Domain.PSObject.Properties.Remove('DNSRoot')
            $script:Directory.Domain | Add-Member ScriptProperty DNSRoot {
                $script:ResolvedReads++
                Add-Observation ResolvedGetter $script:ResolvedReads
                if ($script:ResolvedReads -eq 1) {
                    'first.observed.invalid'
                }
                else {
                    'second.observed.invalid'
                }
            }
        }
        $script:Directory
    }

    function script:Test-ADAnalyzerHostPolicy {
        [CmdletBinding()]
        param($Hosts, $Credential, $Profile)

        Add-Observation Host ([ordered]@{
            HostsType = $Hosts.GetType().FullName
            Count = $Hosts.Count
            Credential = Get-FixtureCredentialKind $PSBoundParameters.ContainsKey('Credential') $Credential
            Profile = $Profile.Name
        })
        if ($script:ScenarioName -eq 'HostThrow') {
            throw [InvalidOperationException]::new('Host fixture failed')
        }
        if ($script:ScenarioName -eq 'HostWriteError') {
            Write-Warning 'host warning'
            Write-Error -Message 'Host fixture emitted an error' -ErrorId 'Fixture.Host'
        }
        'new-host-check'
    }

    function script:Get-ADAnalyzerGpo {
        [CmdletBinding()]
        param([switch]$All, $Domain, $Server, $Credential)

        Add-Observation Catalog ([ordered]@{
            All = [bool]$All
            Domain = $Domain
            Server = $Server
            Credential = Get-FixtureCredentialKind $PSBoundParameters.ContainsKey('Credential') $Credential
            ExplicitErrorAction = $PSBoundParameters.ContainsKey('ErrorAction')
        })
        if ($script:ScenarioName -eq 'CatalogEmpty') {
            return
        }
        if ($script:ScenarioName -in @('CatalogThrow', 'CatalogWriteError')) {
            [pscustomobject]@{
                Id = $script:PolicyIds[0]
                Flags = 0
                Version = 1
                Links = @()
            }
            if ($script:ScenarioName -eq 'CatalogThrow') {
                throw [InvalidOperationException]::new('Catalog fixture failed after an item')
            }
            Write-Error -Message 'Catalog fixture emitted an error after an item' -ErrorId 'Fixture.Catalog'
        }
        foreach ($id in $script:PolicyIds[1..2]) {
            [pscustomobject]@{
                Id = $id
                Flags = 0
                Version = 1
                Links = @()
            }
        }
    }

    function script:Get-ADAnalyzerGpoReport {
        [CmdletBinding()]
        param($Gpo, $Credential, [switch]$AsObject)

        Add-Observation Report ([ordered]@{
            Id = [string]$Gpo.Id
            Credential = Get-FixtureCredentialKind $PSBoundParameters.ContainsKey('Credential') $Credential
            AsObject = [bool]$AsObject
            ExplicitErrorAction = $PSBoundParameters.ContainsKey('ErrorAction')
        })
        if ($Gpo.Id -eq $script:PolicyIds[1]) {
            if ($script:ScenarioName -eq 'MixedRows') {
                throw [UnauthorizedAccessException]::new('Report fixture denied SYNTHETIC_GPO_PROVIDER_DETAIL')
            }
            if ($script:ScenarioName -eq 'ReportWriteError') {
                Write-Warning 'report warning'
                Write-Error -Message 'Report fixture emitted an error' -ErrorId 'Fixture.Report'
                Write-Information 'report information' -Tags 'Fixture'
            }
            if ($script:ScenarioName -eq 'ReportWarning') {
                Write-Warning 'report version warning'
            }
        }
        [pscustomobject]@{ Policy = New-NativePolicyFixture }
    }

    function script:Invoke-ADAnalyzerAssessment {
        [CmdletBinding()]
        param($DirectoryData, [array]$GpoData, $Profile, $Target)

        if ($script:RealEvaluation) {
            & $script:NativeAssessmentEngine @PSBoundParameters
            return
        }
        $hostChecks = $null
        if ($null -ne $DirectoryData) {
            $hostChecks = $DirectoryData.HostChecks
        }
        Add-Observation Evaluation ([ordered]@{
            DirectoryReference = [object]::ReferenceEquals($script:Directory, $DirectoryData)
            Target = $Target
            Profile = $Profile.Name
            HostChecks = $hostChecks
            Rows = @(
                foreach ($row in $GpoData) {
                    [ordered]@{
                        Id = [string]$row.Gpo.Id
                        Readable = $null -ne $row.Policy
                        Error = $row.Error
                    }
                }
            )
        })
        if ($script:ScenarioName -eq 'EvaluatorThrow') {
            throw [InvalidOperationException]::new('Evaluator fixture failed')
        }
        if ($script:ScenarioName -eq 'EvaluatorWriteError') {
            Write-Error -Message 'Evaluator fixture emitted an error' -ErrorId 'Fixture.Evaluator'
        }
        [pscustomobject]@{
            Target = $Target
            State = 'EvaluationFixture'
        }
    }
}

function Get-NativeAssessmentArguments([string]$Scenario, [string]$Action, [string]$ProfilePath) {
    $env:USERDNSDOMAIN = $null
    $arguments = @{
        Domain = 'requested.invalid'
        ErrorAction = $Action
        InformationAction = 'Continue'
    }
    if ($Scenario -in 'Explicit', 'MixedRows') {
        $arguments.Credential = $script:credential
    }
    switch ($Scenario) {
        'Explicit' {
            $arguments.Server = 'requested.dc.invalid'
            $arguments.SearchBase = 'OU=Requested,DC=requested,DC=invalid'
            $arguments.IncludeAcl = $true
            $arguments.IncludeHostChecks = $true
            $arguments.SkipGpo = $true
            $arguments.Profile = @{
                Name = 'explicit-overrides-fixture'
                Targets = @{
                    Domain = 'profile.invalid'
                    Server = 'profile.dc.invalid'
                    SearchBase = 'OU=Profile,DC=profile,DC=invalid'
                }
            }
            $env:USERDNSDOMAIN = 'ambient.invalid'
        }
        'ProfileDefaults' {
            $null = $arguments.Remove('Domain')
            $arguments.Profile = @{
                Name = 'profile-defaults-fixture'
                Targets = @{
                    Domain = 'profile.invalid'
                    Server = 'profile.dc.invalid'
                    SearchBase = 'OU=Profile,DC=profile,DC=invalid'
                }
                Analysis = @{
                    IncludeAcl = $true
                    IncludeHostChecks = $true
                    IncludeGpo = $false
                    DirectoryConnection = 'Direct'
                }
            }
            $arguments.IncludeAcl = $false
            $arguments.IncludeHostChecks = $false
            $env:USERDNSDOMAIN = 'ambient.invalid'
        }
        { $_ -in @('Ambient', 'AmbientExplicitServer', 'ServerOnly', 'DomainThrow', 'InvalidDomain', 'NoTarget') } {
            $null = $arguments.Remove('Domain')
            if ($_ -in @('Ambient', 'AmbientExplicitServer')) {
                $env:USERDNSDOMAIN = 'ambient.invalid'
            }
            if ($_ -in @('AmbientExplicitServer', 'ServerOnly', 'DomainThrow', 'InvalidDomain')) {
                $arguments.Server = 'requested.dc.invalid'
            }
        }
        { $_ -in @('HostThrow', 'HostWriteError') } {
            $arguments.IncludeHostChecks = $true
        }
        'ReportWarning' {
            $arguments.WarningAction = 'Stop'
        }
        'ProfileFile' {
            $arguments.ProfilePath = $ProfilePath
            $null = $arguments.Remove('Domain')
        }
        'MissingProfileFile' {
            $arguments.ProfilePath = Join-Path (Split-Path -Parent $ProfilePath) 'absent-profile-fixture.psd1'
        }
        'Conflict' {
            $arguments.Profile = @{}
            $arguments.ProfilePath = 'unused.invalid.psd1'
        }
        'InvalidProfile' {
            $arguments.Profile = @{ Analysis = @{ IncludeAcl = 'invalid' } }
        }
        'ExplicitNullCredential' {
            $arguments.Credential = $null
        }
        'SkipExplicitFalse' {
            $arguments.SkipGpo = $false
        }
    }
    return $arguments
}

function Get-FixtureErrorIds([object]$Entry) {
    if ($Entry -is [Management.Automation.ErrorRecord]) {
        $Entry.FullyQualifiedErrorId
    }
    elseif ($Entry -is [Collections.IList]) {
        foreach ($item in $Entry) {
            Get-FixtureErrorIds -Entry $item
        }
    }
}

function ConvertTo-FixtureNativeDiagnostic([object]$Entry) {
    if ($null -eq $Entry) {
        return $null
    }
    if ($Entry -is [Collections.IList]) {
        return [ordered]@{
            Type = $Entry.GetType().FullName
            Entries = @(
                foreach ($item in $Entry) {
                    ConvertTo-FixtureNativeDiagnostic $item
                }
            )
        }
    }
    $record = $Entry
    if ($Entry -isnot [Management.Automation.ErrorRecord] -and
        $Entry -is [Management.Automation.IContainsErrorRecord]) {
        $record = $Entry.ErrorRecord
    }

    $diagnostic = [ordered]@{
        Type = $Entry.GetType().FullName
        Id = $null
        Category = $null
        Command = $null
        Cause = $null
        Message = $null
    }
    if ($record -is [Management.Automation.ErrorRecord]) {
        $diagnostic.Id = $record.FullyQualifiedErrorId
        $diagnostic.Category = [string]$record.CategoryInfo.Category
        if ($null -ne $record.InvocationInfo -and $null -ne $record.InvocationInfo.MyCommand) {
            $diagnostic.Command = $record.InvocationInfo.MyCommand.Name
        }
        if ($null -ne $record.Exception) {
            $cause = $record.Exception.GetBaseException()
            $diagnostic.Cause = $cause.GetType().FullName
            $diagnostic.Message = $cause.Message
        }
    }
    elseif ($Entry -is [Exception]) {
        $cause = $Entry.GetBaseException()
        $diagnostic.Cause = $cause.GetType().FullName
        $diagnostic.Message = $cause.Message
    }
    return $diagnostic
}

function ConvertTo-FixtureNativeOutcome($Rows, $Caught, $Captured, $History, $Trace, [bool]$Continued) {
    $outcome = [ordered]@{
        Stages = $Trace
        Continued = $Continued
        Caught = ConvertTo-FixtureNativeDiagnostic $Caught
        ErrorVariable = ConvertTo-FixtureNativeDiagnostic $Captured
        History = ConvertTo-FixtureNativeDiagnostic $History
        Stream = @(
            foreach ($item in $Rows) {
                if ($null -eq $item) {
                    [ordered]@{
                        Type = 'Null'
                        Value = $null
                    }
                }
                elseif ($item -is [Management.Automation.ErrorRecord]) {
                    [ordered]@{
                        Type = 'Error'
                        Value = ConvertTo-FixtureNativeDiagnostic $item
                    }
                }
                elseif ($item -is [Management.Automation.InformationalRecord]) {
                    [ordered]@{
                        Type = $item.GetType().FullName
                        Value = $item.Message
                    }
                }
                elseif ($item -is [Management.Automation.InformationRecord]) {
                    [ordered]@{
                        Type = $item.GetType().FullName
                        Value = $item.MessageData
                    }
                }
                else {
                    [ordered]@{
                        Type = $item.GetType().FullName
                        Value = $item
                    }
                }
            }
        )
    }
    return (ConvertTo-Json -InputObject $outcome -Depth 32 -Compress)
}

function Assert-NativeAssessment(
    [string]$Scenario,
    [string]$Action,
    [string]$ProfilePath,
    [string]$Stages,
    [string]$TerminalId,
    [bool]$Strict = $false,
    [switch]$Observe,
    [switch]$ExpectedBoundedReport
) {
    $script:ScenarioName = $Scenario
    $script:Trace = [Collections.Generic.List[object]]::new()
    $script:Directory = $null
    $script:ResolvedDomain = 'observed.invalid'
    $script:RealEvaluation = $Scenario -in 'MixedRows', 'CatalogThrow', 'CatalogEmpty'
    $savedDomain = $env:USERDNSDOMAIN
    $arguments = Get-NativeAssessmentArguments $Scenario $Action $ProfilePath
    if ($Strict) {
        Set-StrictMode -Version Latest
    }

    $seen = [Collections.ArrayList]::new()
    $output = @()
    $caught = $null
    $continued = $false
    $Error.Clear()
    try {
        $output = @(Get-ADAnalyzerAssessment @arguments -ErrorVariable +seen *>&1)
        $continued = $true
    }
    catch {
        $caught = $_
    }
    finally {
        $env:USERDNSDOMAIN = $savedDomain
    }
    $trace = $script:Trace.ToArray()
    if ($Observe) {
        # Compare preexisting output with the frozen implementation. Successful
        # native scenarios assert the new Boolean separately.
        foreach ($item in $output) {
            if ($null -ne $item) {
                $contextProperty = $item.PSObject.Properties['Context']
                if ($null -ne $contextProperty -and $null -ne $contextProperty.Value) {
                    $contextProperty.Value.PSObject.Properties.Remove('IncludeGpo')
                }
            }
        }
        if ($ExpectedBoundedReport) {
            # Only the failed report's data diagnostic changed. Compare native diagnostics as captured.
            foreach ($stage in $trace) {
                if ($stage.Stage -ceq 'Evaluation') {
                    foreach ($row in $stage.Values.Rows) {
                        if ($row.Id -ceq [string]$script:PolicyIds[1] -and -not $row.Readable -and $null -ne $row.Error) {
                            $row.Error = 'The GPO report could not be read. Verify the report source and read access.'
                        }
                    }
                }
            }
        }
        return (ConvertTo-FixtureNativeOutcome $output $caught $seen @($Error) $trace $continued)
    }
    if ($null -ne $caught) {
        $caught = $caught.FullyQualifiedErrorId
    }
    $capturedIds = @(Get-FixtureErrorIds -Entry $seen)
    $historyIds = @(Get-FixtureErrorIds -Entry $Error)
    Assert-Fixture (($trace.Stage -join ',') -ceq $Stages) ('Unexpected native stages: ' + ($trace.Stage -join ','))
    if ($TerminalId) {
        Assert-Fixture (
            $output.Count -eq 0 -and $caught -like ($TerminalId + '*') -and
            @($capturedIds | Where-Object { $_ -like ($TerminalId + '*') }).Count -gt 0
        ) ('Terminal error or ErrorVariable changed: ' + $caught)
        return
    }

    Assert-Fixture ($null -eq $caught -and $output.Count -gt 0) ('Assessment did not return: ' + $caught)
    $result = $output[-1]
    $context = $result.Context
    $includeGpo = $context.PSObject.Properties['IncludeGpo']
    $catalogCalled = 'Catalog' -cin $trace.Stage
    Assert-Fixture (
        $null -ne $includeGpo -and $includeGpo.Value -is [bool] -and $includeGpo.Value -eq $catalogCalled
    ) 'The native result did not record the effective GPO collection selection.'
    Assert-Fixture (
        ($context.PSObject.Properties.Name -join ',') -ceq
        'Domain,RequestedDomain,Server,SearchBase,IncludeAcl,IncludeHostChecks,IncludeGpo'
    ) 'The public context changed.'
    Assert-Fixture ($result.Target -ceq $context.Domain) 'The published target differs from the resolved context.'
    $bootstrap = $trace[0].Values
    Assert-Fixture ($bootstrap.ErrorAction -ceq 'Stop') 'RootDSE did not explicitly require terminating failures.'
    $directory = @($trace | Where-Object Stage -CEQ Directory)[0].Values
    Assert-Fixture ($context.Server -ceq $directory.Server -and $context.RequestedDomain -ceq $directory.Target) 'Directory context differs from the published context.'
    $evaluation = @($trace | Where-Object Stage -CEQ Evaluation)
    if ($evaluation.Count) {
        Assert-Fixture (
            $evaluation[0].Values.DirectoryReference -and $evaluation[0].Values.Target -ceq $result.Target
        ) 'The native evaluator did not receive the original directory object and resolved target.'
    }

    switch ($Scenario) {
        'Explicit' {
            $hostObservation = @($trace | Where-Object Stage -CEQ Host)[0].Values
            Assert-Fixture (
                $bootstrap.Server -ceq 'requested.dc.invalid' -and $bootstrap.Credential -ceq 'Exact' -and
                $directory.Credential -ceq 'Exact' -and $hostObservation.Credential -ceq 'Exact' -and
                $evaluation[0].Values.HostChecks -ceq 'new-host-check' -and
                $context.RequestedDomain -ceq 'requested.invalid' -and $context.Domain -ceq 'observed.invalid' -and
                $context.SearchBase -ceq 'OU=Requested,DC=requested,DC=invalid' -and
                $context.IncludeAcl -and $context.IncludeHostChecks -and $directory.DirectoryConnection -ceq 'PSDrive'
            ) 'Explicit targets, credential, host attachment, or options changed.'
        }
        'ProfileDefaults' {
            Assert-Fixture (
                $bootstrap.Server -ceq 'profile.dc.invalid' -and $context.RequestedDomain -ceq 'profile.invalid' -and
                $context.SearchBase -ceq 'OU=Profile,DC=profile,DC=invalid' -and $context.IncludeAcl -and
                $context.IncludeHostChecks -and $directory.DirectoryConnection -ceq 'Direct'
            ) 'Profile precedence or true profile flags changed.'
        }
        'ProfileFile' {
            Assert-Fixture (
                $bootstrap.Server -ceq 'file-profile.dc.invalid' -and $context.RequestedDomain -ceq 'file-profile.invalid' -and
                $context.SearchBase -ceq 'OU=FileProfile,DC=file-profile,DC=invalid'
            ) 'The legacy profile-file configuration was not applied.'
        }
        'Ambient' {
            Assert-Fixture ($bootstrap.Server -ceq 'ambient.invalid' -and $context.RequestedDomain -ceq 'ambient.invalid') 'Ambient target fallback changed.'
        }
        'AmbientExplicitServer' {
            Assert-Fixture ($bootstrap.Server -ceq 'requested.dc.invalid' -and $context.RequestedDomain -ceq 'ambient.invalid') 'A supplied Server replaced the ambient domain.'
        }
        'ServerOnly' {
            $domain = $trace[1].Values
            Assert-Fixture (
                $domain.Server -ceq 'selected.dc.invalid' -and -not $domain.IdentityBound -and
                $domain.Credential -ceq 'Omitted' -and $context.RequestedDomain -ceq 'inferred.invalid'
            ) 'Server-only bootstrap changed the domain inference request.'
        }
        'InvalidResolved' {
            Assert-Fixture ($context.Domain -ceq 'requested.invalid') 'Invalid collected DNS did not fall back to the requested domain.'
        }
        'SelectedGetter' {
            Assert-Fixture ($context.Server -ceq 'second.dc.invalid') 'Selected DC getter was not reread.'
        }
        'ResolvedGetter' {
            Assert-Fixture ($context.Domain -ceq 'second.observed.invalid') 'Collected DNS getter was not reread.'
        }
        'ExplicitNullCredential' {
            $catalog = @($trace | Where-Object Stage -CEQ Catalog)[0].Values
            Assert-Fixture (
                $bootstrap.Credential -ceq 'Omitted' -and $directory.Credential -ceq 'Null' -and $catalog.Credential -ceq 'Null'
            ) 'Explicit null credential was bound to bootstrap or changed downstream.'
        }
        'MixedRows' {
            $reason = 'The GPO report could not be read. Verify the report source and read access.'
            $rows = $result.Data.Policies
            $checks = @($result.Checks | Where-Object RuleId -CEQ 'GPO.READ')
            $errors = @($result.Errors | Where-Object Collection -CEQ 'GroupPolicy')
            $published = ConvertTo-Json -InputObject $output -Depth 40 -Compress
            Assert-Fixture (
                $result.State -ceq 'Partial' -and $rows.Count -eq 2 -and $rows[0].Gpo.Id -ceq [string]$script:PolicyIds[1] -and
                $rows[0].ReadError -ceq $reason -and $rows[1].Gpo.Id -ceq [string]$script:PolicyIds[2] -and
                $null -eq $rows[1].ReadError -and $checks.Count -eq 1 -and $checks[0].Status -ceq 'Unreadable' -and
                $checks[0].Message -ceq $reason -and $errors.Count -eq 1 -and $errors[0].Message -ceq $reason -and
                -not $published.Contains('SYNTHETIC_GPO_PROVIDER_DETAIL')
            ) 'A report failure changed its identity, safe diagnostics, sibling survival, or assessment state.'
            foreach ($entry in @($trace | Where-Object Stage -CEQ Report)) {
                Assert-Fixture (
                    $entry.Values.AsObject -and -not $entry.Values.ExplicitErrorAction -and $entry.Values.Credential -ceq 'Exact'
                ) 'The native report integration changed its binding.'
            }
        }
        'CatalogThrow' {
            $rows = $result.Data.Policies
            Assert-Fixture (
                $result.State -ceq 'Partial' -and $rows.Count -eq 1 -and $rows[0].Gpo.Id -ceq 'requested.invalid' -and
                $rows[0].ReadError -ceq 'Catalog fixture failed after an item'
            ) 'The catalog failure did not discard its partial row and preserve requested target identity.'
        }
        'CatalogEmpty' {
            Assert-Fixture (
                @($result.Data.Policies).Count -eq 0 -and @($result.Errors | Where-Object Collection -CEQ GroupPolicy).Count -eq 0
            ) 'An empty catalog produced a failed policy row.'
        }
    }

    if ($Scenario -like '*WriteError') {
        $stageName = $Scenario.Replace('WriteError', '')
        $fixtureId = 'Fixture.' + $stageName
        $visible = @($output | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
        $recorded = @($capturedIds | Where-Object { $_ -like ($fixtureId + ',*') })
        $history = @($historyIds | Where-Object { $_ -like ($fixtureId + ',*') })
        Assert-Fixture (
            ($visible.Count -gt 0) -eq ($Action -eq 'Continue') -and
            ($recorded.Count -gt 0) -eq ($Action -ne 'Ignore') -and
            ($history.Count -gt 0) -eq ($Action -ne 'Ignore')
        ) 'Native stream, ErrorVariable, or error history no longer matches ErrorAction.'
    }
    if ($Scenario -in 'CatalogWriteError', 'ReportWriteError', 'ReportWarning') {
        $rows = $evaluation[0].Values.Rows
        if ($Scenario -eq 'CatalogWriteError') {
            if ($Action -eq 'Stop') {
                Assert-Fixture ($rows.Count -eq 1 -and $rows[0].Id -ceq 'requested.invalid' -and -not $rows[0].Readable) 'Effective Stop did not convert the whole catalog failure.'
            }
            else {
                Assert-Fixture ($rows.Count -eq 3 -and @($rows | Where-Object { -not $_.Readable }).Count -eq 0) 'Catalog output was discarded under a continuing preference.'
            }
        }
        else {
            $shouldFail = $Action -eq 'Stop' -or $Scenario -eq 'ReportWarning'
            Assert-Fixture (
                $rows.Count -eq 2 -and $rows[0].Readable -eq (-not $shouldFail) -and $rows[1].Readable -and
                @($output | Where-Object { $_ -is [Management.Automation.WarningRecord] }).Count -eq 1
            ) 'Report warning or error changed row-specific recovery or warning visibility.'
        }
    }
}

function Assert-FixtureNativeIgnore([string]$Scenario, [string]$ProfilePath) {
    $functionPath = 'Function:script:Get-ADAnalyzerAssessment'
    $current = (Get-Command Get-ADAnalyzerAssessment -CommandType Function).ScriptBlock
    $accepted = [scriptblock]::Create($script:AcceptedNativeAssessment)
    try {
        Set-Item -LiteralPath $functionPath -Value $accepted
        $installed = (Get-Command Get-ADAnalyzerAssessment -CommandType Function).ScriptBlock
        Assert-Fixture ($installed.ToString() -ceq $accepted.ToString()) 'The accepted native command was not installed.'
        $boundedReport = $Scenario -ceq 'ReportWriteError'
        $expected = Assert-NativeAssessment $Scenario 'Ignore' $ProfilePath '' '' -Observe -ExpectedBoundedReport:$boundedReport
    }
    finally {
        Set-Item -LiteralPath $functionPath -Value $current
    }
    $restored = (Get-Command Get-ADAnalyzerAssessment -CommandType Function).ScriptBlock
    Assert-Fixture ($restored.ToString() -ceq $current.ToString()) 'The current native command was not restored.'
    $actual = Assert-NativeAssessment $Scenario 'Ignore' $ProfilePath '' '' -Observe
    Assert-Fixture ($actual -ceq $expected) (
        'Native Ignore changed from the accepted command on this runtime.' +
        [Environment]::NewLine + 'Accepted: ' + $expected +
        [Environment]::NewLine + 'Current: ' + $actual
    )
    $observation = ConvertFrom-Json -InputObject $actual -ErrorAction Stop
    if ($observation.Continued) {
        $script:IgnoreDispositions.Add($Scenario + '=Continued')
    }
    else {
        $script:IgnoreDispositions.Add($Scenario + '=Terminal/' + $observation.Caught.Id)
    }
}

if ($Case -eq 'Native') {
    $nativeProfileDirectory = New-FixtureProfileDirectory
    try {
        $nativeProfilePath = New-FixtureProfileFile $nativeProfileDirectory 'psd1'
        $baseStages = 'Root,Directory,Catalog,Report,Report,Evaluation'
        $successStages = [ordered]@{
            Explicit = 'Root,Directory,Host,Evaluation'
            ProfileDefaults = 'Root,Directory,Host,Evaluation'
            ProfileFile = 'Root,Directory,Evaluation'
            Ambient = $baseStages
            AmbientExplicitServer = $baseStages
            ServerOnly = 'Root,Domain,Directory,Catalog,Report,Report,Evaluation'
            InvalidResolved = $baseStages
            SelectedGetter = 'Root,SelectedGetter,SelectedGetter,Directory,Catalog,Report,Report,Evaluation'
            ResolvedGetter = 'Root,Directory,ResolvedGetter,ResolvedGetter,Catalog,Report,Report,Evaluation'
            ExplicitNullCredential = $baseStages
            SkipExplicitFalse = $baseStages
            MixedRows = 'Root,Directory,Catalog,Report,Report'
            CatalogThrow = 'Root,Directory,Catalog'
            CatalogEmpty = 'Root,Directory,Catalog'
            ReportWarning = $baseStages
        }
        foreach ($scenario in $successStages.Keys) {
            Test-Fixture $scenario {
                Assert-NativeAssessment $scenario 'Continue' $nativeProfilePath $successStages[$scenario] ''
            }
        }

        $terminalCases = [ordered]@{
            MissingProfileFile = @('', 'PathNotFound')
            NoTarget = @('', 'Specify Domain or Server')
            Conflict = @('', 'Specify ProfilePath or Profile')
            InvalidProfile = @('', 'Analysis.IncludeAcl must be a boolean')
            InvalidSelected = @('Root', 'Directory returned an invalid DC host name')
            InvalidDomain = @('Root,Domain', 'Invalid domain DNS name')
            RootThrow = @('Root', 'Root fixture failed')
            RootWriteError = @('Root', 'Fixture.Root')
            DomainThrow = @('Root,Domain', 'Domain fixture failed')
            DirectoryThrow = @('Root,Directory', 'Directory fixture failed')
            HostThrow = @('Root,Directory,Host', 'Host fixture failed')
            EvaluatorThrow = @($baseStages, 'Evaluator fixture failed')
        }
        foreach ($scenario in $terminalCases.Keys) {
            Test-Fixture $scenario {
                Assert-NativeAssessment $scenario 'Continue' $nativeProfilePath $terminalCases[$scenario][0] $terminalCases[$scenario][1]
            }
        }

        foreach ($scenario in @('DirectoryWriteError', 'HostWriteError', 'CatalogWriteError', 'ReportWriteError', 'EvaluatorWriteError')) {
            foreach ($action in @('Continue', 'Stop', 'SilentlyContinue', 'Ignore')) {
                Test-Fixture ($scenario + ' ' + $action) {
                    if ($action -eq 'Ignore') {
                        Assert-FixtureNativeIgnore $scenario $nativeProfilePath
                        return
                    }
                    $stages = $baseStages
                    $terminal = ''
                    switch ($scenario) {
                        'DirectoryWriteError' {
                            if ($action -eq 'Stop') {
                                $stages = 'Root,Directory'
                                $terminal = 'Fixture.Directory'
                            }
                        }
                        'HostWriteError' {
                            $stages = 'Root,Directory,Host,Catalog,Report,Report,Evaluation'
                            if ($action -eq 'Stop') {
                                $stages = 'Root,Directory,Host'
                                $terminal = 'Fixture.Host'
                            }
                        }
                        'CatalogWriteError' {
                            $stages = 'Root,Directory,Catalog,Report,Report,Report,Evaluation'
                            if ($action -eq 'Stop') {
                                $stages = 'Root,Directory,Catalog,Evaluation'
                            }
                        }
                        'EvaluatorWriteError' {
                            if ($action -eq 'Stop') {
                                $terminal = 'Fixture.Evaluator'
                            }
                        }
                    }
                    Assert-NativeAssessment $scenario $action $nativeProfilePath $stages $terminal
                }
            }
        }
        foreach ($scenario in 'Explicit', 'SelectedGetter', 'ResolvedGetter', 'ReportWriteError', 'EvaluatorThrow') {
            Test-Fixture ($scenario + ' under Strict Latest') {
                $stages = $baseStages
                $terminal = ''
                if ($successStages.Contains($scenario)) {
                    $stages = $successStages[$scenario]
                }
                elseif ($terminalCases.Contains($scenario)) {
                    $terminal = $terminalCases[$scenario][1]
                }
                Assert-NativeAssessment $scenario 'Continue' $nativeProfilePath $stages $terminal $true
            }
        }
    }
    finally {
        [IO.Directory]::Delete($nativeProfileDirectory, $true)
    }
    Assert-Fixture ($script:IgnoreDispositions.Count -eq 5) 'Expected five same-engine Ignore comparisons.'
    'PASS assessment Ignore parity ' + ($script:IgnoreDispositions -join ', ')
}

if ($Case -eq 'Construction') {
    Test-Fixture 'literal construction after the documented loader' {
        $collector = [ADAnalyzerAssessmentCollector]::new()
        Assert-Fixture ($collector.GetType().Name -ceq 'ADAnalyzerAssessmentCollector') 'Literal constructor returned the wrong public type.'
    }
    Test-Fixture 'literal overload signatures' {
        $type = [ADAnalyzerAssessmentCollector]
        $default = $type.GetMethod('Collect', [type[]]@([hashtable]))
        $explicit = $type.GetMethod('Collect', [type[]]@([hashtable], [pscredential]))
        Assert-Fixture ($null -ne $default -and $null -ne $explicit) 'The published Collect overloads are missing.'
    }
}

if ($Case -in 'Direct', 'Isolation') {
    $script:bundledPath = Join-Path $RepositoryRoot 'lib/Microsoft.ActiveDirectory.Management.dll'
    $script:bootstrapTrace = [Collections.Generic.List[object]]::new()
    $script:bootstrapMode = 'Root'
    $script:exports = @{}

    function script:Import-Module {
        [CmdletBinding()]
        param([string]$Name, [string]$Scope, [switch]$PassThru)

        Assert-Fixture (
            [IO.Path]::GetFullPath($Name) -ceq [IO.Path]::GetFullPath($script:bundledPath) -and
            $Scope -ceq 'Local' -and $PassThru -and $PSBoundParameters.ErrorAction -eq 'Stop'
        ) 'Assessment bootstrap did not request the operation-local exact bundled provider.'
        $script:bootstrapTrace.Add([pscustomobject]@{
                Stage = 'Import'
            })
        [pscustomobject]@{
            ExportedCmdlets = $script:exports
        }
    }

    function script:Invoke-FixtureBootstrapRoot {
        [CmdletBinding()]
        param([string]$Server, [pscredential]$Credential)

        $script:bootstrapTrace.Add([pscustomobject]@{
                Stage = 'Root'
                Server = $Server
                Credential = $Credential
                CredentialBound = $PSBoundParameters.ContainsKey('Credential')
                ErrorAction = $PSBoundParameters.ErrorAction
            })
        if ($script:bootstrapMode -eq 'Infer') {
            return [pscustomobject]@{
                DnsHostName = 'selected.fixture.invalid'
            }
        }
        throw 'Stopped at the fixture root boundary.'
    }

    function script:Invoke-FixtureBootstrapDomain {
        [CmdletBinding()]
        param([string]$Server, [pscredential]$Credential, [string]$Identity)

        $script:bootstrapTrace.Add([pscustomobject]@{
                Stage = 'Domain'
                Server = $Server
                Credential = $Credential
                CredentialBound = $PSBoundParameters.ContainsKey('Credential')
                IdentityBound = $PSBoundParameters.ContainsKey('Identity')
                ErrorAction = $PSBoundParameters.ErrorAction
            })
        throw 'Stopped at the fixture domain inference boundary.'
    }

    function script:Get-ADRootDSE { throw 'Unexpected legacy RootDSE lookup.' }
    function script:Get-ADDomain { throw 'Unexpected legacy domain lookup.' }
    function script:Get-ADAnalyzerAssessment { throw 'Unexpected legacy collector.' }
    function script:Get-ADAnalyzerDirectoryData { throw 'Unexpected legacy directory collector.' }
    function script:Test-ADAnalyzerHostPolicy { throw 'Unexpected legacy host evaluator.' }
    function script:Get-ADAnalyzerGpo { throw 'Unexpected legacy catalog.' }
    function script:Get-ADAnalyzerGpoReport { throw 'Unexpected legacy report reader.' }
    function script:Invoke-ADAnalyzerAssessment { throw 'Unexpected legacy assessment evaluator.' }

    $script:exports['Get-ADRootDSE'] = Get-Command Invoke-FixtureBootstrapRoot
    $script:exports['Get-ADDomain'] = Get-Command Invoke-FixtureBootstrapDomain
}

function Invoke-FixtureExpectedFailure(
    [scriptblock]$Operation,
    [string]$Message,
    [string]$Stages
) {
    $script:bootstrapTrace.Clear()
    $caught = $null
    try {
        $null = & $Operation
    }
    catch {
        $caught = $_
    }
    Assert-Fixture (
        $null -ne $caught -and $caught.Exception.Message -like ('*' + $Message + '*')
    ) ('Missing expected failure. Received: ' + $caught)
    Assert-Fixture (
        ($script:bootstrapTrace.Stage -join ',') -ceq $Stages
    ) ('Unexpected acquisition stages: ' + ($script:bootstrapTrace.Stage -join ','))
}

if ($Case -eq 'Direct') {
    $savedDomain = $env:USERDNSDOMAIN
    $env:USERDNSDOMAIN = $null
    $directProfileDirectory = New-FixtureProfileDirectory
    try {
        $collector = [ADAnalyzerAssessmentCollector]::new()

        Test-Fixture 'invalid and conflicting configuration fails before acquisition' {
            Invoke-FixtureExpectedFailure { $collector.Collect(@{ Unsupported = $true }) } 'Unsupported assessment option' ''
            Invoke-FixtureExpectedFailure { $collector.Collect(@{ Keys = @() }) } 'Unsupported assessment option: Keys' ''
            Invoke-FixtureExpectedFailure {
                $collector.Collect(@{
                        Domain = 'fixture.invalid'
                        Profile = @{}
                        ProfilePath = 'invalid-path.psd1'
                    })
            } 'Specify ProfilePath or Profile' ''
            Invoke-FixtureExpectedFailure {
                $collector.Collect(@{
                        Domain = 'fixture.invalid'
                        Profile = @{
                            Analysis = @{
                                IncludeAcl = 'not a Boolean'
                            }
                        }
                    })
            } 'Analysis.IncludeAcl must be a boolean' ''
        }

        Test-Fixture 'absence and invalid server fail before acquisition' {
            Invoke-FixtureExpectedFailure { $collector.Collect($null) } 'Specify Domain or Server' ''
            Invoke-FixtureExpectedFailure {
                $collector.Collect(@{
                        Domain = 'fixture.invalid'
                        Server = 'bad server'
                    })
            } 'Specify Domain or Server' ''
        }

        Test-Fixture 'object route uses exact bundled bootstrap and explicit credential' {
            $options = @{
                Domain = 'explicit.fixture.invalid'
                Server = 'server.fixture.invalid'
                Profile = @{
                    Targets = @{
                        Domain = 'profile.fixture.invalid'
                        Server = 'profile-server.fixture.invalid'
                    }
                }
            }
            $before = ConvertTo-Json -InputObject $options -Depth 10 -Compress
            Invoke-FixtureExpectedFailure {
                $collector.Collect($options, $script:credential)
            } 'Stopped at the fixture root boundary.' 'Import,Root'
            $call = $script:bootstrapTrace[1]
            Assert-Fixture (
                $call.Server -ceq 'server.fixture.invalid' -and $call.CredentialBound -and
                [object]::ReferenceEquals($call.Credential, $script:credential) -and $call.ErrorAction -eq 'Stop' -and
                (ConvertTo-Json -InputObject $options -Depth 10 -Compress) -ceq $before
            ) 'Explicit values changed, escaped, or were lost at the exact RootDSE capability.'
        }

        Test-Fixture 'server-only inference uses the repinned host without Identity' {
            $script:bootstrapMode = 'Infer'
            try {
                Invoke-FixtureExpectedFailure {
                    $collector.Collect(@{ Server = 'inference.fixture.invalid' }, $script:credential)
                } 'Stopped at the fixture domain inference boundary.' 'Import,Root,Domain'
                $call = $script:bootstrapTrace[2]
                Assert-Fixture (
                    $script:bootstrapTrace[1].Server -ceq 'inference.fixture.invalid' -and $call.Server -ceq 'selected.fixture.invalid' -and
                    $call.CredentialBound -and [object]::ReferenceEquals($call.Credential, $script:credential) -and
                    -not $call.IdentityBound -and $call.ErrorAction -eq 'Stop'
                ) 'Domain inference changed the selected host, credential, or command shape.'
            }
            finally {
                $script:bootstrapMode = 'Root'
            }
        }

        Test-Fixture 'one-argument overload uses ambient domain as its default server' {
            try {
                $env:USERDNSDOMAIN = 'ambient.fixture.invalid'
                Invoke-FixtureExpectedFailure {
                    $collector.Collect(@{})
                } 'Stopped at the fixture root boundary.' 'Import,Root'
                $call = $script:bootstrapTrace[1]
                Assert-Fixture (
                    $call.Server -ceq 'ambient.fixture.invalid' -and -not $call.CredentialBound
                ) 'Missing options did not use the ambient domain or omitted credential.'
            }
            finally {
                $env:USERDNSDOMAIN = $null
            }
        }

        Test-Fixture 'explicit null credential is omitted from provider parameters' {
            Invoke-FixtureExpectedFailure {
                $collector.Collect(@{ Domain = 'fixture.invalid' }, $null)
            } 'Stopped at the fixture root boundary.' 'Import,Root'
            $call = $script:bootstrapTrace[1]
            Assert-Fixture (
                $call.Server -ceq 'fixture.invalid' -and -not $call.CredentialBound
            ) 'Explicit null unexpectedly became a provider credential.'
        }

        foreach ($format in 'psd1', 'json') {
            Test-Fixture ('direct ' + $format + ' profile configuration') {
                $path = New-FixtureProfileFile $directProfileDirectory $format
                Invoke-FixtureExpectedFailure {
                    $collector.Collect(@{ ProfilePath = $path })
                } 'Stopped at the fixture root boundary.' 'Import,Root'
                Assert-Fixture (
                    $script:bootstrapTrace[1].Server -ceq 'file-profile.dc.invalid'
                ) 'A supported profile file did not establish the bootstrap target.'
            }
        }

        Test-Fixture 'empty and BOM-only JSON profiles preserve bootstrap defaults and overrides' {
            $expectedDomain = 'empty-profile.fixture.invalid'
            $explicitServer = 'selected.empty-profile.fixture.invalid'
            $profileBytes = [ordered]@{
                Empty = [byte[]]@()
                BomOnly = [Text.UTF8Encoding]::new($true).GetPreamble()
            }
            $priorDomain = $env:USERDNSDOMAIN
            try {
                $env:USERDNSDOMAIN = $expectedDomain
                foreach ($label in $profileBytes.Keys) {
                    $path = Join-Path $directProfileDirectory ($label + '-profile.json')
                    $bytes = $profileBytes[$label]
                    [IO.File]::WriteAllBytes($path, $bytes)
                    Invoke-FixtureExpectedFailure {
                        $collector.Collect(@{ ProfilePath = $path })
                    } 'Stopped at the fixture root boundary.' 'Import,Root'
                    $ambientCall = $script:bootstrapTrace[1]

                    $options = @{
                        ProfilePath = $path
                        Server = $explicitServer
                    }
                    Invoke-FixtureExpectedFailure {
                        $collector.Collect($options)
                    } 'Stopped at the fixture root boundary.' 'Import,Root'
                    $explicitCall = $script:bootstrapTrace[1]
                    Assert-Fixture (
                        $ambientCall.Server -ceq $expectedDomain -and $explicitCall.Server -ceq $explicitServer -and
                        -not $ambientCall.CredentialBound -and -not $explicitCall.CredentialBound -and
                        $ambientCall.ErrorAction -eq 'Stop' -and $explicitCall.ErrorAction -eq 'Stop' -and
                        [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -ceq [Convert]::ToBase64String($bytes)
                    ) ("The {0} profile changed the bootstrap target, options, or bytes." -f $label)
                }
            }
            finally {
                $env:USERDNSDOMAIN = $priorDomain
            }
        }

        Test-Fixture 'profile read and format errors precede provider import' {
            $unsupported = Join-Path $directProfileDirectory 'fixture.ini'
            $malformed = Join-Path $directProfileDirectory 'malformed.json'
            [IO.File]::WriteAllText($malformed, '{"Name":]')
            Invoke-FixtureExpectedFailure {
                $collector.Collect(@{ ProfilePath = $unsupported })
            } 'Profiles must be .json or restricted .psd1 data files' ''
            $caught = $null
            $script:bootstrapTrace.Clear()
            try {
                $null = $collector.Collect(@{ ProfilePath = $malformed })
            }
            catch {
                $caught = $_
            }
            Assert-Fixture (
                $null -ne $caught -and
                $caught.FullyQualifiedErrorId -match 'ConvertFromJson|Json' -and
                $script:bootstrapTrace.Count -eq 0
            ) ('Malformed JSON did not fail during local parsing: ' + $caught)
        }

        Test-Fixture 'missing exact bootstrap capability is terminal' {
            $savedExport = $script:exports['Get-ADRootDSE']
            $script:exports.Remove('Get-ADRootDSE')
            try {
                Invoke-FixtureExpectedFailure {
                    $collector.Collect(@{ Domain = 'fixture.invalid' })
                } 'The bundled Active Directory provider did not export Get-ADRootDSE' 'Import'
            }
            finally {
                $script:exports['Get-ADRootDSE'] = $savedExport
            }
        }
    }
    finally {
        $env:USERDNSDOMAIN = $savedDomain
        [IO.Directory]::Delete($directProfileDirectory, $true)
    }
}

if ($Case -eq 'Isolation') {
    Test-Fixture 'separate and reused collectors keep arguments operation-local' {
        $first = [ADAnalyzerAssessmentCollector]::new()
        $second = [ADAnalyzerAssessmentCollector]::new()
        $options = @{
            Domain = 'first.fixture.invalid'
        }
        Invoke-FixtureExpectedFailure {
            $first.Collect($options, $script:credential)
        } 'Stopped at the fixture root boundary.' 'Import,Root'
        Assert-Fixture ($script:bootstrapTrace[1].Server -ceq 'first.fixture.invalid') 'The original target was lost.'

        Invoke-FixtureExpectedFailure {
            $second.Collect(@{ Domain = 'second.fixture.invalid' })
        } 'Stopped at the fixture root boundary.' 'Import,Root'
        Assert-Fixture (
            $script:bootstrapTrace[1].Server -ceq 'second.fixture.invalid' -and -not $script:bootstrapTrace[1].CredentialBound
        ) 'A separate collector retained the target or credential from an earlier operation.'

        $options.Domain = 'reused.fixture.invalid'
        Invoke-FixtureExpectedFailure {
            $first.Collect($options)
        } 'Stopped at the fixture root boundary.' 'Import,Root'
        Assert-Fixture (
            $script:bootstrapTrace[1].Server -ceq 'reused.fixture.invalid' -and -not $script:bootstrapTrace[1].CredentialBound -and
            (ConvertTo-Json -InputObject $first -Depth 6 -Compress) -notmatch 'fixture-only|fixture\.invalid'
        ) 'A reused collector retained or serialized operation-local state.'
    }

    Test-Fixture 'secondary runspace disposal preserves the original file-backed collector' {
        $main = [ADAnalyzerAssessmentCollector]::new()
        $directory = New-FixtureProfileDirectory
        try {
            $profilePath = New-FixtureProfileFile $directory 'psd1'
            Invoke-FixtureExpectedFailure {
                $main.Collect(@{ ProfilePath = $profilePath })
            } 'Stopped at the fixture root boundary.' 'Import,Root'

            $worker = [powershell]::Create()
            try {
                $child = @'
param($Fixture, $Root)
$ErrorActionPreference = 'Stop'
& $Fixture -Case Direct -RepositoryRoot $Root
'@
                $output = @($worker.AddScript($child).AddArgument($PSCommandPath).AddArgument($RepositoryRoot).Invoke())
                Assert-Fixture (
                    $output.Count -eq 1 -and [string]$output[0] -ceq 'PASS assessment collector Direct 11' -and
                    $worker.Streams.Error.Count -eq 0
                ) ('Secondary assessment process failed: ' + ($worker.Streams.Error -join [Environment]::NewLine))
            }
            finally {
                $worker.Dispose()
            }

            foreach ($format in 'psd1', 'json') {
                $profilePath = New-FixtureProfileFile $directory $format
                Invoke-FixtureExpectedFailure {
                    $main.Collect(@{ ProfilePath = $profilePath })
                } 'Stopped at the fixture root boundary.' 'Import,Root'
                Assert-Fixture (
                    $script:bootstrapTrace[1].Server -ceq 'file-profile.dc.invalid'
                ) 'Disposing a second runspace changed the original profile-file route.'
            }
        }
        finally {
            [IO.Directory]::Delete($directory, $true)
        }
    }
}

function Add-CompositionEvent([string]$Step, [string]$Detail = '') {
    $script:CompositionTrace.Add($Step + '|' + $Detail)
}

function Install-AssessmentCompositionMocks([string]$RepositoryRoot) {
    $script:CompositionDomain = 'assessment.fixture.invalid'
    $script:CompositionDomainDn = 'DC=assessment,DC=fixture,DC=invalid'
    $script:CompositionRequestedServer = 'alias.' + $script:CompositionDomain
    $script:CompositionPinnedServer = 'dc.' + $script:CompositionDomain
    $script:CompositionHealthyHost = 'healthy.' + $script:CompositionDomain
    $script:CompositionSearchBase = 'OU=People,' + $script:CompositionDomainDn
    $script:CompositionCredential = [pscredential]::new('fixture\composition', [Security.SecureString]::new())
    $script:CompositionGpoIds = @(
        [guid]'11111111-1111-1111-1111-111111111111'
        [guid]'22222222-2222-2222-2222-222222222222'
    )
    $script:CompositionAuditId = [guid]'33333333-3333-3333-3333-333333333333'
    $script:CompositionTrace = [Collections.Generic.List[string]]::new()
    $script:CompositionOwned = @{}
    $script:CompositionImports = 0
    $script:CompositionExports = @{}
    $script:CompositionForeignCalls = 0
    $script:CompositionSysvolRoot = '\\{0}\SYSVOL' -f $script:CompositionPinnedServer
    $script:CompositionDll = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot 'lib/Microsoft.ActiveDirectory.Management.dll'))

    function script:Import-Module {
        [CmdletBinding()]
        param([string]$Name, [string]$Scope, [switch]$PassThru)

        Assert-Fixture ($Name -ceq $script:CompositionDll -and $Scope -ceq 'Local' -and
            $PassThru -and $PSBoundParameters['ErrorAction'] -eq 'Stop') 'Composition did not import the exact bundled provider locally.'
        $script:CompositionImports++
        Add-CompositionEvent Import ([string]$script:CompositionImports)
        [pscustomobject]@{
            Path = $Name
            ExportedCmdlets = $script:CompositionExports
        }
    }

    $names = @(
        'Get-ADRootDSE', 'Get-ADDomain', 'Get-ADForest',
        'Get-ADObject', 'Get-ADUser', 'Get-ADComputer', 'Get-ADGroup',
        'Get-ADTrust', 'Get-ADDomainController', 'Get-ADServiceAccount',
        'Get-ADDefaultDomainPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy',
        'Get-ADOptionalFeature', 'Get-ADUserResultantPasswordPolicy', 'Get-ADOrganizationalUnit'
    )
    $body = @'
[CmdletBinding()]
param($Server, $Credential, $Identity, $Filter, $SearchBase, $LDAPFilter, $Properties)

Invoke-CompositionProvider 'COMPOSITION_COMMAND' $PSBoundParameters
'@
    foreach ($name in $names) {
        $providerName = 'Invoke-Composition' + $name
        Set-Item -LiteralPath ('Function:script:' + $providerName) -Value (
            [scriptblock]::Create($body.Replace('COMPOSITION_COMMAND', $name))
        )
        $script:CompositionExports[$name] = Get-Command $providerName -CommandType Function
        Set-Item -LiteralPath ('Function:script:' + $name) -Value {
            $script:CompositionForeignCalls++
            throw 'Unexpected ambient AD query in composed assessment.'
        }
    }

    function script:New-PSDrive {
        [CmdletBinding()]
        param([string]$Name, [string]$PSProvider, [string]$Root, [string]$Server,
            [pscredential]$Credential, [string]$Scope, [switch]$WhatIf, [switch]$Confirm)

        Assert-Fixture ($Scope -ceq 'Local' -and $PSBoundParameters['ErrorAction'] -eq 'Stop' -and
            -not $WhatIf -and -not $Confirm -and
            [object]::ReferenceEquals($Credential, $script:CompositionCredential) -and
            $script:CompositionOwned.Count -eq 0) 'Unexpected drive owner, credential, flags or overlap.'
        if ($PSProvider -ceq 'ActiveDirectory') {
            Assert-Fixture ($Name -cmatch '^ADAnalyzerData[0-9a-f]{32}$' -and
                $Root -ceq $script:CompositionDomainDn -and $Server -ceq $script:CompositionPinnedServer) 'Directory drive lost its selected root or server.'
            $kind = 'Directory'
        }
        else {
            Assert-Fixture ($PSProvider -ceq 'FileSystem' -and $Name -cmatch '^ADGpo[0-9a-f]{32}$' -and
                $Root -ceq $script:CompositionSysvolRoot -and -not $PSBoundParameters.ContainsKey('Server')) 'Report did not use the selected local SYSVOL surrogate.'
            $kind = 'Sysvol'
        }
        $mount = @{
            Name = $Name
            Root = $script:CompositionTemp
            PSProvider = 'FileSystem'
            Scope = '1'
            ErrorAction = 'Stop'
            WhatIf = $false
            Confirm = $false
        }
        $drive = Microsoft.PowerShell.Management\New-PSDrive @mount
        $script:CompositionOwned[$Name] = $kind
        Add-CompositionEvent ($kind + 'Mount')
        if ($kind -eq 'Directory') {
            return [pscustomobject]@{
                Name = $Name
                Provider = [pscustomobject]@{ Name = 'ActiveDirectory' }
            }
        }
        $drive
    }

    function script:Set-Location {
        [CmdletBinding()]
        param([string]$LiteralPath)

        $enter = $script:CompositionOwned[[string]$LiteralPath.TrimEnd(':')] -eq 'Directory'
        Assert-Fixture (($enter -or $LiteralPath -ceq $script:CompositionCallerPath) -and
            $PSBoundParameters['ErrorAction'] -eq 'Stop') 'Unexpected location for the owned directory drive.'
        Microsoft.PowerShell.Management\Set-Location @PSBoundParameters
        if ($enter) {
            Add-CompositionEvent DirectoryEnter
        }
        else {
            Add-CompositionEvent DirectoryRestore
        }
    }

    function script:Remove-PSDrive {
        [CmdletBinding()]
        param([string]$Name, [switch]$Force, [switch]$WhatIf, [switch]$Confirm)

        $owned = Microsoft.PowerShell.Management\Get-PSDrive -Name $Name -Scope '1' -ErrorAction Stop
        Assert-Fixture ($script:CompositionOwned.ContainsKey($Name) -and
            $owned.Root -ceq $script:CompositionTemp -and $Force -and -not $WhatIf -and -not $Confirm -and
            $PSBoundParameters['ErrorAction'] -eq 'Stop') 'A drive was removed outside its owning scope.'
        Microsoft.PowerShell.Management\Remove-PSDrive -Scope '1' @PSBoundParameters
        Add-CompositionEvent ($script:CompositionOwned[$Name] + 'Remove')
        $script:CompositionOwned.Remove($Name)
    }

    function script:Get-Item {
        [CmdletBinding()]
        param([string]$LiteralPath, [switch]$Force)

        Assert-Fixture (-not $LiteralPath.StartsWith('\\', [StringComparison]::Ordinal)) 'Unexpected UNC file access in composed assessment.'
        foreach ($driveName in $script:CompositionOwned.Keys) {
            if ($LiteralPath.StartsWith($driveName + ':', [StringComparison]::OrdinalIgnoreCase)) {
                Assert-Fixture ($script:CompositionOwned[$driveName] -ceq 'Sysvol') 'The report attempted a directory-drive file read.'
                $policyId = $LiteralPath.Substring($LiteralPath.LastIndexOf('{'))
                Add-CompositionEvent SysvolRead $policyId
                if ($script:CompositionUnreadableGpo -and $policyId -ceq $script:CompositionGpoIds[0].ToString('B')) {
                    throw [UnauthorizedAccessException]::new('Unable to read synthetic policy SYNTHETIC_GPO_PROVIDER_DETAIL')
                }
            }
        }
        Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
    }

    function script:New-CimSession {
        [CmdletBinding()]
        param([string]$ComputerName, [pscredential]$Credential, [uint32]$OperationTimeoutSec)

        $isExpectedHost = $ComputerName -ceq $script:CompositionPinnedServer -or
            ($script:CompositionPairedHosts -and $ComputerName -ceq $script:CompositionHealthyHost)
        Assert-Fixture ($isExpectedHost -and
            $OperationTimeoutSec -eq 17 -and $PSBoundParameters['ErrorAction'] -eq 'Stop' -and
            [object]::ReferenceEquals($Credential, $script:CompositionCredential) -and $null -eq $script:CompositionSession) 'Host collection changed credential, target, timeout or session ownership.'
        if ($script:CompositionPairedHosts) {
            Add-CompositionEvent CimOpen $ComputerName
        }
        else {
            Add-CompositionEvent CimOpen
        }
        $script:CompositionSession = [pscustomobject]@{ ComputerName = $ComputerName }
        $script:CompositionSession
    }

    function script:Get-CimInstance {
        [CmdletBinding()]
        param($CimSession, [string]$ClassName, [string]$Namespace, [string]$Filter, [uint32]$OperationTimeoutSec)

        Assert-Fixture ([object]::ReferenceEquals($CimSession, $script:CompositionSession) -and
            $OperationTimeoutSec -eq 17 -and $PSBoundParameters['ErrorAction'] -eq 'Stop') 'CIM class query escaped its owned session.'
        Add-CompositionEvent CimClass $ClassName
        if ($ClassName -ceq 'Win32_Service') {
            Assert-Fixture ($Filter -ceq "Name='Spooler' OR Name='W32Time'") 'Configured host service filter changed.'
            return $script:CompositionService
        }
    }

    function script:Invoke-CimMethod {
        [CmdletBinding()]
        param($CimSession, [string]$ClassName, [string]$Namespace, [string]$MethodName,
            [hashtable]$Arguments, [uint32]$OperationTimeoutSec)

        Assert-Fixture ([object]::ReferenceEquals($CimSession, $script:CompositionSession) -and
            $ClassName -ceq 'StdRegProv' -and $Namespace -ceq 'root/default' -and $OperationTimeoutSec -eq 17 -and
            $Arguments.hDefKey -eq [uint32]2147483650 -and
            $PSBoundParameters['ErrorAction'] -eq 'Stop') 'Registry observation changed its bound session or request.'
        Add-CompositionEvent CimRegistry $MethodName
        if ($script:CompositionNumericRegistryRules.Count -and
            $Arguments.sSubKeyName -ceq 'SYSTEM\NumericFixture') {
            $type = $script:CompositionNumericRegistryRules[0].Type
            if ($MethodName -ceq 'EnumValues') {
                return [pscustomobject]@{
                    ReturnValue = [uint32]0
                    sNames = [string[]]@('Selected', 'Later')
                    Types = [uint32[]]@($type, 4)
                }
            }
            if ($Arguments.sValueName -ceq 'Later') {
                Assert-Fixture ($MethodName -ceq 'GetDWORDValue') 'Numeric control reached the wrong getter.'
                Add-CompositionEvent CimRegistryReachedNumericControl $CimSession.ComputerName
                return [pscustomobject]@{
                    ReturnValue = [uint32]0
                    uValue = [uint32]0
                }
            }
            $getter = if ($type -eq 4) {
                'GetDWORDValue'
            }
            else {
                'GetQWORDValue'
            }
            Assert-Fixture (
                $Arguments.sValueName -ceq 'Selected' -and $MethodName -ceq $getter
            ) 'Incomplete numeric result reached the wrong getter or value.'
            $response = [ordered]@{
                ReturnValue = [uint32]0
            }
            if ($CimSession.ComputerName -ceq $script:CompositionPinnedServer) {
                Add-CompositionEvent CimRegistryResponse $script:CompositionRegistryReturnCase
                if ($type -eq 11) {
                    $response['uValue'] = $null
                }
            }
            else {
                $response['uValue'] = if ($type -eq 4) {
                    [uint32]0
                }
                else {
                    [uint64]4294967296
                }
            }
            return [pscustomobject]$response
        }
        if ($script:CompositionRegistryReturnCase -and -not $script:CompositionNumericRegistryRules.Count -and
            $Arguments.sSubKeyName -ceq 'SYSTEM\CurrentControlSet\Services\W32Time\Parameters') {
            Assert-Fixture ($MethodName -ceq 'GetStringValue') 'Synthetic returned registry results require the intended getter.'
            if ($Arguments.sValueName -ceq 'NtpServer' -and $CimSession.ComputerName -ceq $script:CompositionPinnedServer) {
                Add-CompositionEvent CimRegistryResponse $script:CompositionRegistryReturnCase
                return New-CompositionRegistryResponse $script:CompositionRegistryReturnCase
            }
            if ($Arguments.sValueName -ceq 'Type') {
                Add-CompositionEvent CimRegistryReachedType $CimSession.ComputerName
                return [pscustomobject]@{
                    ReturnValue = [uint32]0
                    sValue = 'NTP'
                }
            }
        }
        if ($script:CompositionRegistryDenied -and
            $Arguments.sSubKeyName -ceq 'SYSTEM\CurrentControlSet\Services\W32Time\Parameters') {
            if ($Arguments.sValueName -ceq 'NtpServer' -and $CimSession.ComputerName -ceq $script:CompositionPinnedServer) {
                Assert-Fixture ($MethodName -ceq 'GetStringValue') 'The denial did not bind to the planned registry method.'
                Add-CompositionEvent CimRegistryDenied $Arguments.sValueName
                throw [UnauthorizedAccessException]::new('Fixture composed registry read denied.')
            }
            if ($Arguments.sValueName -ceq 'Type') {
                return [pscustomobject]@{
                    ReturnValue = 0
                    sValue = 'NTP'
                }
            }
        }
        if ($script:CompositionRegistryTimeout -and $Arguments.sSubKeyName -ceq 'SYSTEM\CurrentControlSet\Services\W32Time\Parameters') {
            if ($Arguments.sValueName -ceq 'NtpServer') {
                Assert-Fixture ($MethodName -ceq 'GetStringValue') 'The timeout substitute did not bind to the expected registry method.'
                Add-CompositionEvent CimRegistryTimeout $Arguments.sValueName
                throw [TimeoutException]::new('Fixture composed CIM operation timeout.')
            }
            if ($Arguments.sValueName -ceq 'Type') {
                Add-CompositionEvent CimRegistryContinued $Arguments.sValueName
                return [pscustomobject]@{
                    ReturnValue = 0
                    sValue = 'NTP'
                }
            }
        }
        [pscustomobject]@{ ReturnValue = 2 }
    }

    function script:Remove-CimSession {
        [CmdletBinding()]
        param($CimSession)

        Assert-Fixture ([object]::ReferenceEquals($CimSession, $script:CompositionSession) -and
            $PSBoundParameters['ErrorAction'] -eq 'SilentlyContinue') 'CIM cleanup used the wrong session or preference.'
        if ($script:CompositionPairedHosts) {
            Add-CompositionEvent CimClose $CimSession.ComputerName
        }
        else {
            Add-CompositionEvent CimClose
        }
        $script:CompositionSession = $null
        if ($script:CompositionCimCleanupError) {
            Write-Error -Message 'Fixture composed CIM cleanup diagnostic.' -ErrorId 'Fixture.AssessmentHostCleanup'
        }
    }

    function script:Get-ADAnalyzerAuditPolicy {
        [CmdletBinding()]
        param([string]$ComputerName, [pscredential]$Credential, [int]$TimeoutSeconds)

        Assert-Fixture ($ComputerName -ceq $script:CompositionPinnedServer -and
            $TimeoutSeconds -eq 17 -and [object]::ReferenceEquals($Credential, $script:CompositionCredential) -and
            $script:CompositionOwned.Count -eq 0 -and $null -eq $script:CompositionSession) 'Host policy began before directory and CIM cleanup.'
        Add-CompositionEvent Audit
        [pscustomobject]@{
            SubcategoryGuid = $script:CompositionAuditId.ToString()
            Flags = [uint32]3
        }
    }

    function script:Invoke-Command {
        $script:CompositionForeignCalls++
        throw 'Unexpected remoting in composed assessment.'
    }

    function script:Get-ADAnalyzerTlsCertificate {
        $script:CompositionForeignCalls++
        throw 'Unexpected TLS acquisition in composed assessment.'
    }
}

function Invoke-CompositionProvider([string]$Command, [Collections.IDictionary]$Bound) {
    $server = $script:CompositionPinnedServer
    if ($Command -eq 'Get-ADRootDSE' -and ($script:CompositionImports -eq 1 -or
        ($script:CompositionNativeGpoEvidence -and $script:CompositionTrace.Count -eq 0))) {
        $server = $script:CompositionRequestedServer
    }
    $location = (Microsoft.PowerShell.Management\Get-Location).Drive.Name
    $owned = $script:CompositionOwned[[string]$location] -eq 'Directory'
    Assert-Fixture ($Bound['Server'] -ceq $server -and $Bound['ErrorAction'] -eq 'Stop' -and
        ($owned -or [object]::ReferenceEquals($Bound['Credential'], $script:CompositionCredential)) -and
        (-not $owned -or -not $Bound.ContainsKey('Credential'))) 'A provider request used ambient credentials, scope or the wrong selected DC.'
    Add-CompositionEvent ('AD' + $script:CompositionImports + '/' + $Command) (
        @($Bound['Server'], $Bound['Identity'], $Bound['SearchBase'], $Bound['LDAPFilter'], $owned) -join '/'
    )
    switch ($Command) {
        'Get-ADRootDSE' {
            [pscustomobject]@{
                DnsHostName = $script:CompositionPinnedServer
                DefaultNamingContext = $script:CompositionDomainDn
                ConfigurationNamingContext = 'CN=Configuration,' + $script:CompositionDomainDn
                SchemaNamingContext = 'CN=Schema,CN=Configuration,' + $script:CompositionDomainDn
            }
        }
        'Get-ADDomain' {
            [pscustomobject]@{
                DNSRoot = $script:CompositionDomain
                DistinguishedName = $script:CompositionDomainDn
                DomainSID = 'S-1-5-21-1-2-3'
                DomainMode = 'FixtureDomain'
            }
        }
        'Get-ADForest' {
            [pscustomobject]@{
                RootDomain = $script:CompositionDomain
                ForestMode = 'FixtureForest'
            }
        }
        'Get-ADDomainController' {
            [pscustomobject]@{ HostName = $script:CompositionPinnedServer }
            if ($script:CompositionPairedHosts) {
                [pscustomobject]@{ HostName = $script:CompositionHealthyHost }
            }
        }
        'Get-ADObject' {
            if ($Bound['LDAPFilter'] -ceq '(objectClass=groupPolicyContainer)') {
                foreach ($id in $script:CompositionGpoIds) {
                    $version = if ($script:CompositionMissingDirectoryVersion -and $id -eq $script:CompositionGpoIds[1]) {
                        $null
                    }
                    else {
                        64
                    }
                    [pscustomobject]@{
                        Name = $id.ToString('B')
                        displayName = 'Composition policy ' + $id
                        DistinguishedName = 'CN={0},CN=Policies,CN=System,{1}' -f $id.ToString('B'), $script:CompositionDomainDn
                        gPCFileSysPath = $script:CompositionSysvolRoot + '\' + $script:CompositionDomain + '\Policies\' + $id.ToString('B')
                        flags = 0
                        whenCreated = [datetime]'2021-01-01'
                        whenChanged = [datetime]'2021-02-01'
                        versionNumber = $version
                        gPCWQLFilter = $null
                        gPCMachineExtensionNames = $null
                        gPCUserExtensionNames = $null
                    }
                }
            }
            elseif ('ms-DS-MachineAccountQuota' -in $Bound['Properties']) {
                [pscustomobject]@{
                    DistinguishedName = $Bound['Identity']
                    'ms-DS-MachineAccountQuota' = 0
                }
            }
        }
    }
}

function Assert-CompositionRegistryTimeout([object]$Assessment) {
    $directory = $Assessment.Data.Directory
    $hostRow = $directory.Hosts[0]
    $observations = @($Assessment.Checks | Where-Object RuleId -CEQ 'HOST.OBSERVATIONS')
    $service = @($Assessment.Checks | Where-Object RuleId -CEQ 'HOST.SERVICE')
    $timedRegistry = @($hostRow.Registry | Where-Object Name -CEQ 'NtpServer')
    $laterRegistry = @($hostRow.Registry | Where-Object Name -CEQ 'Type')
    Assert-Fixture (
        $observations.Count -eq 1 -and $observations[0].Target -ceq $script:CompositionPinnedServer -and
        $observations[0].Status -ceq 'Unknown' -and $service.Count -eq 1 -and $service[0].Status -ceq 'Pass' -and
        $timedRegistry.Count -eq 1 -and $timedRegistry[0].Status -ceq 'Unknown' -and $null -eq $timedRegistry[0].Value -and
        $timedRegistry[0].Message -ceq 'Fixture composed CIM operation timeout.' -and
        $laterRegistry.Count -eq 1 -and $laterRegistry[0].Status -ceq 'Observed' -and $laterRegistry[0].Value -ceq 'NTP'
    ) 'Assessment lost valid service or registry evidence after the registry timeout.'
    $trace = $script:CompositionTrace.ToArray()
    $timeoutStep = [array]::IndexOf($trace, 'CimRegistryTimeout|NtpServer')
    $continuationStep = [array]::IndexOf($trace, 'CimRegistryContinued|Type')
    $cleanupStep = [array]::IndexOf($trace, 'CimClose|')
    $finalStages = @($trace | Select-Object -Last 4)
    Assert-Fixture (
        $timeoutStep -gt 0 -and $trace[$timeoutStep - 1] -ceq 'CimRegistry|GetStringValue' -and
        $continuationStep -gt $timeoutStep -and $cleanupStep -gt $continuationStep -and
        ($finalStages -join ',') -ceq 'CimClose|,DirectoryRestore|,DirectoryRemove|,Audit|' -and
        @($trace | Where-Object { $_ -clike 'CimRegistryTimeout|*' }).Count -eq 1 -and
        $script:CompositionImports -eq 2 -and $script:CompositionForeignCalls -eq 0 -and
        $script:CompositionOwned.Count -eq 0 -and $null -eq $script:CompositionSession -and
        (Microsoft.PowerShell.Management\Get-Location).Path -ceq $script:CompositionCallerPath
    ) 'The timed registry attempt, later observation, cleanup or assessment order changed.'

    Assert-Fixture (
        $directory.Coverage.Hosts -ceq 'Partial' -and $hostRow.Status -ceq 'Partial'
    ) 'The recognized registry timeout did not mark composed host coverage Partial.'
    $hostTiming = $hostRow.CollectionTiming
    $checkTiming = $observations[0].Observed.CollectionTiming
    Assert-Fixture (
        $hostTiming.OperationTimeoutSeconds -eq 17 -and $hostTiming.LocalCleanup -ceq 'Completed' -and
        $hostTiming.RemoteSettlement -ceq 'Unknown' -and $hostTiming.TimedOutOperations -is [array] -and
        $hostTiming.TimedOutOperations.Count -eq 1 -and $hostTiming.TimedOutOperations[0].Phase -ceq 'Registry' -and
        $hostTiming.TimedOutOperations[0].Operation -ceq 'GetStringValue' -and
        $hostTiming.TimedOutOperations[0].Elapsed -is [long] -and
        $hostTiming.TimedOutOperations[0].Elapsed -ge 0 -and
        -not [object]::ReferenceEquals($hostTiming, $checkTiming)
    ) 'The composed timing or its local/remote outcomes are missing or aliased.'

    $report = [ADAnalyzerAssessmentReport]::new().Render($Assessment, 'Json') | ConvertFrom-Json
    $reportObservation = @($report.Checks | Where-Object RuleId -CEQ 'HOST.OBSERVATIONS')[0].Observed
    $reportTiming = $report.Data.Directory.Hosts[0].CollectionTiming
    $expected = ConvertTo-Json -InputObject $hostTiming -Depth 10 -Compress
    Assert-Fixture (
        $report.Data.Directory.Coverage.Hosts -ceq 'Partial' -and
        (ConvertTo-Json -InputObject $checkTiming -Depth 10 -Compress) -ceq $expected -and
        (ConvertTo-Json -InputObject $reportTiming -Depth 10 -Compress) -ceq $expected -and
        (ConvertTo-Json -InputObject $reportObservation.CollectionTiming -Depth 10 -Compress) -ceq $expected
    ) 'The assessment observations or rendered JSON lost the composed coverage and timing.'
}

function Assert-CompositionFailedRegistryCoverage([object]$Assessment, [object]$Report) {
    $directory = $Assessment.Data.Directory
    $failedHost, $healthyHost = $directory.Hosts
    Assert-Fixture (
        $failedHost.ComputerName -ceq $script:CompositionPinnedServer -and
        $healthyHost.ComputerName -ceq $script:CompositionHealthyHost -and
        $failedHost.Status -ceq 'Observed' -and $healthyHost.Status -ceq 'Observed' -and
        $null -eq $failedHost.PSObject.Properties['CollectionTiming'] -and
        $null -eq $healthyHost.PSObject.Properties['CollectionTiming']
    ) 'Registry failure changed the established host records or was misclassified as timeout.'

    $failed = @($failedHost.Registry | Where-Object Name -CEQ 'NtpServer')
    $knownAbsence = @($healthyHost.Registry | Where-Object Name -CEQ 'NtpServer')
    $available = @(
        foreach ($hostRow in $directory.Hosts) {
            $hostRow.Registry | Where-Object Name -CEQ 'Type'
        }
    )
    Assert-Fixture (
        $failed.Count -eq 1 -and $failed[0].Status -ceq 'Unknown' -and
        $null -eq $failed[0].Value -and $failed[0].Message -ceq 'Fixture composed registry read denied.' -and
        $knownAbsence.Count -eq 1 -and $knownAbsence[0].Status -ceq 'Unknown' -and
        $knownAbsence[0].ReturnValue -eq 2 -and $null -eq $knownAbsence[0].PSObject.Properties['Message'] -and
        $available.Count -eq 2 -and ($available.Status -join ',') -ceq 'Observed,Observed' -and
        ($available.Value -join ',') -ceq 'NTP,NTP'
    ) 'Composition lost the denied row, ordinary missing override, or valid sibling values.'

    $services = @($Assessment.Checks | Where-Object RuleId -CEQ 'HOST.SERVICE')
    $diagnostics = @($Assessment.Errors | Where-Object {
            $collector = $_.PSObject.Properties['Collector']
            $null -ne $collector -and $collector.Value -clike 'Host*'
        })
    Assert-Fixture (
        $services.Count -eq 2 -and ($services.Status -join ',') -ceq 'Pass,Pass' -and
        $services[0].Target -ceq ($script:CompositionPinnedServer + '/Service/W32Time') -and
        $services[1].Target -ceq ($script:CompositionHealthyHost + '/Service/W32Time') -and
        $diagnostics.Count -eq 0
    ) 'Registry failure changed healthy service results or escaped its existing diagnostic boundary.'

    $trace = $script:CompositionTrace.ToArray()
    $fault = [array]::IndexOf($trace, 'CimRegistryDenied|NtpServer')
    $close = [array]::IndexOf($trace, ('CimClose|' + $script:CompositionPinnedServer))
    $healthy = [array]::IndexOf($trace, ('CimOpen|' + $script:CompositionHealthyHost))
    Assert-Fixture (
        $fault -gt 0 -and $trace[$fault - 1] -ceq 'CimRegistry|GetStringValue' -and
        $close -gt $fault -and $healthy -gt $close -and
        @($trace | Where-Object { $_ -ceq 'CimRegistryDenied|NtpServer' }).Count -eq 1 -and
        @($trace | Where-Object { $_ -clike 'CimOpen|*' }).Count -eq 2 -and
        @($trace | Where-Object { $_ -clike 'CimClose|*' }).Count -eq 2 -and
        @($trace | Where-Object { $_ -match '^(AD3/|Sysvol|Audit)' }).Count -eq 0 -and
        $script:CompositionImports -eq 2 -and $script:CompositionForeignCalls -eq 0 -and
        $script:CompositionOwned.Count -eq 0 -and $null -eq $script:CompositionSession -and
        (Microsoft.PowerShell.Management\Get-Location).Path -ceq $script:CompositionCallerPath
    ) 'Failure handling repeated work, missed a healthy host, changed cleanup, or escaped the fixture.'

    foreach ($result in $Assessment, $Report) {
        $coverage = $result.Data.Directory.Coverage.Hosts
        $checks = @($result.Checks | Where-Object RuleId -CEQ 'COLLECTION.HOSTS')
        Assert-Fixture ($coverage -ceq 'Partial' -and $checks.Count -eq 1) (
            'Expected aggregate Hosts=Partial and one COLLECTION.HOSTS check. Observed Hosts={0} and {1} check(s).' -f
                $coverage, $checks.Count
        )
        Assert-Fixture (
            $checks[0].Status -ceq 'Unknown' -and $checks[0].Observed -ceq 'Partial' -and
            $checks[0].Expected -ceq 'Collected'
        ) 'Coverage check did not retain the explicit partial observation.'
    }
}

function New-CompositionRegistryResponse([string]$Scenario) {
    $result = [ordered]@{
        sValue = 'fixture provider value'
    }
    switch ($Scenario) {
        'Success' {
            $result.ReturnValue = [uint32]0
        }
        'MissingStringValue' {
            $result.ReturnValue = [uint32]0
            $result.Remove('sValue')
        }
        'NullStringValue' {
            $result.ReturnValue = [uint32]0
            $result.sValue = $null
        }
        'EmptyStringValue' {
            $result.ReturnValue = [uint32]0
            $result.sValue = ''
        }
        'Absent' {
            $result.ReturnValue = [uint32]2
        }
        'AccessDenied' {
            $result.ReturnValue = [uint32]5
        }
        'UnexpectedFailure' {
            $result.ReturnValue = [uint32]87
        }
        'NullCode' {
            $result.ReturnValue = $null
        }
        'TextZero' {
            $result.ReturnValue = '0'
        }
        'SingletonZero' {
            $result.ReturnValue = [uint32[]]@(0)
        }
    }
    return [pscustomobject]$result
}

function Assert-CompositionNumericRegistryRows([object[]]$Hosts, [string]$Label, [bool]$FromJson) {
    $type = $script:CompositionNumericRegistryRules[0].Type
    $primary = @($Hosts[0].Registry | Where-Object Path -CEQ 'SYSTEM\NumericFixture')
    $healthy = @($Hosts[1].Registry | Where-Object Path -CEQ 'SYSTEM\NumericFixture')
    Assert-Fixture (
        ($primary.Name -join ',') -ceq 'Selected,Later' -and ($healthy.Name -join ',') -ceq 'Selected,Later'
    ) "$Label lost or reordered an expected numeric registry row."
    Assert-Fixture (
        $primary[0].Type -eq $type -and
        ($FromJson -or $primary[0].ReturnValue -is [uint32]) -and $primary[0].ReturnValue -eq 0
    ) "$Label changed the type or successful return code of an incomplete numeric response."
    Assert-Fixture ($primary[0].Status -ceq 'Unknown' -and $null -eq $primary[0].Value) (
        '{0} expected incomplete numeric registry status Unknown, got {1}.' -f $Label, $primary[0].Status
    )
    $healthyValue = if ($type -eq 4) {
        [uint32]0
    }
    else {
        [uint64]4294967296
    }
    Assert-Fixture (
        $healthy[0].Status -ceq 'Observed' -and $healthy[0].Type -eq $type -and
        ($FromJson -or $healthy[0].Value.GetType() -eq $healthyValue.GetType()) -and
        $healthy[0].Value -eq $healthyValue
    ) "$Label lost the other host's observed numeric value."
    foreach ($control in $primary[1], $healthy[1]) {
        Assert-Fixture (
            $control.Status -ceq 'Observed' -and $control.Type -eq 4 -and
            ($FromJson -or $control.Value -is [uint32]) -and $control.Value -eq 0
        ) "$Label lost a later typed zero."
    }
}

function Assert-CompositionRegistryReturnRows(
    [object[]]$Hosts,
    [string]$Scenario,
    [string]$Label,
    [switch]$FromJson
) {
    Assert-Fixture (
        $Hosts.Count -eq 2 -and
        $Hosts[0].ComputerName -ceq $script:CompositionPinnedServer -and
        $Hosts[1].ComputerName -ceq $script:CompositionHealthyHost -and
        $Hosts[0].Status -ceq 'Observed' -and $Hosts[1].Status -ceq 'Observed' -and
        $null -eq $Hosts[0].PSObject.Properties['CollectionTiming'] -and
        $null -eq $Hosts[1].PSObject.Properties['CollectionTiming']
    ) "$Label changed the host records or classified a returned registry result as a timeout."

    if ($script:CompositionNumericRegistryRules.Count) {
        Assert-CompositionNumericRegistryRows $Hosts $Label $FromJson.IsPresent
        return
    }

    $primary = @($Hosts[0].Registry | Where-Object Name -CEQ 'NtpServer')
    $absent = @($Hosts[1].Registry | Where-Object Name -CEQ 'NtpServer')
    $later = @(
        foreach ($hostRow in $Hosts) {
            $hostRow.Registry | Where-Object Name -CEQ 'Type'
        }
    )
    Assert-Fixture ($primary.Count -eq 1 -and $absent.Count -eq 1 -and $later.Count -eq 2) "$Label lost a planned read."
    Assert-Fixture (
        $absent[0].Status -ceq 'Unknown' -and $absent[0].ReturnValue -eq 2 -and
        $null -eq $absent[0].Value -and $null -eq $absent[0].PSObject.Properties['Message'] -and
        ($later.Status -join ',') -ceq 'Observed,Observed' -and ($later.Value -join ',') -ceq 'NTP,NTP'
    ) "$Label changed known absence or a later registry result."

    $expected = if ($Scenario -cin 'Success', 'EmptyStringValue') {
        'Observed'
    }
    else {
        'Unknown'
    }
    Assert-Fixture ($primary[0].Status -ceq $expected) (
        '{0} expected registry status {1}, got {2}.' -f $Label, $expected, $primary[0].Status
    )
    $expectedValue = if ($Scenario -ceq 'Success') {
        'fixture provider value'
    }
    elseif ($Scenario -ceq 'EmptyStringValue') {
        ''
    }
    Assert-Fixture (
        $primary[0].Value -ceq $expectedValue -and
        ($null -ne $expectedValue -or $null -eq $primary[0].Value)
    ) "$Label accepted a value from an unsuccessful or malformed response."

    $typedCases = @{
        Success = 0
        MissingStringValue = 0
        NullStringValue = 0
        EmptyStringValue = 0
        Absent = 2
        AccessDenied = 5
        UnexpectedFailure = 87
    }
    if ($typedCases.ContainsKey($Scenario)) {
        Assert-Fixture (
            ($FromJson -or $primary[0].ReturnValue -is [uint32]) -and
            $primary[0].ReturnValue -eq $typedCases[$Scenario]
        ) "$Label changed the well-formed provider return code."
    }
}

function Assert-CompositionRegistryReturnTrace([string]$Scenario, [string]$Label) {
    $trace = $script:CompositionTrace.ToArray()
    $selected = [array]::IndexOf($trace, ('CimRegistryResponse|' + $Scenario))
    $getterEvent = 'CimRegistry|GetStringValue'
    $controlEvent = 'CimRegistryReachedType'
    if ($script:CompositionNumericRegistryRules.Count) {
        $getterEvent = if ($script:CompositionNumericRegistryRules[0].Type -eq 4) {
            'CimRegistry|GetDWORDValue'
        }
        else {
            'CimRegistry|GetQWORDValue'
        }
        $controlEvent = 'CimRegistryReachedNumericControl'
    }
    $later = [array]::IndexOf($trace, ($controlEvent + '|' + $script:CompositionPinnedServer))
    $close = [array]::IndexOf($trace, ('CimClose|' + $script:CompositionPinnedServer))
    $healthy = [array]::IndexOf($trace, ('CimOpen|' + $script:CompositionHealthyHost))
    $healthyClose = [array]::IndexOf($trace, ('CimClose|' + $script:CompositionHealthyHost))
    Assert-Fixture (
        $selected -gt 0 -and $trace[$selected - 1] -ceq $getterEvent -and
        $later -gt $selected -and $close -gt $later -and $healthy -gt $close -and $healthyClose -gt $healthy -and
        @($trace | Where-Object { $_ -clike 'CimRegistryResponse|*' }).Count -eq 1 -and
        @($trace | Where-Object { $_ -clike 'CimOpen|*' }).Count -eq 2 -and
        @($trace | Where-Object { $_ -clike 'CimClose|*' }).Count -eq 2 -and
        @($trace | Where-Object { $_ -match '^(AD3/|Sysvol|Audit)' }).Count -eq 0 -and
        $null -eq $script:CompositionSession -and $script:CompositionOwned.Count -eq 0 -and
        $script:CompositionForeignCalls -eq 0 -and
        (Microsoft.PowerShell.Management\Get-Location).Path -ceq $script:CompositionCallerPath
    ) "$Label did not continue registry reads, close owned sessions, or stay within the synthetic fixture."
}

function Assert-CompositionRegistryReturnCoverage([object]$Assessment, [object]$Report, [string]$Scenario) {
    Assert-CompositionRegistryReturnTrace $Scenario 'Composed route'
    Assert-Fixture ($script:CompositionImports -eq 2) 'The composed registry case loaded an unexpected provider.'
    $services = @($Assessment.Checks | Where-Object RuleId -CEQ 'HOST.SERVICE')
    Assert-Fixture (
        $services.Count -eq 2 -and ($services.Status -join ',') -ceq 'Pass,Pass' -and
        $services[0].Target -ceq ($script:CompositionPinnedServer + '/Service/W32Time') -and
        $services[1].Target -ceq ($script:CompositionHealthyHost + '/Service/W32Time')
    ) 'A returned registry result changed the healthy service checks.'

    $computers = @($script:CompositionPinnedServer, $script:CompositionHealthyHost)
    $profile = @{
        Host = @{
            Services = @(
                @{
                    Name = 'W32Time'
                    State = 'Running'
                }
            )
        }
    }
    if ($script:CompositionNumericRegistryRules.Count) {
        $profile.Host.RegistryRules = $script:CompositionNumericRegistryRules
    }
    $script:CompositionTrace.Clear()
    $nativeArguments = @{
        ComputerNames = $computers
        Errors = [Collections.Generic.List[object]]::new()
        Credential = $script:CompositionCredential
        TimeoutSeconds = 17
        Profile = $profile
    }
    $native = @(Get-ADAnalyzerHostData @nativeArguments)
    Assert-CompositionRegistryReturnTrace $Scenario 'Host command'
    $script:CompositionTrace.Clear()
    $direct = [ADAnalyzerHostCollector]::new().Collect($computers, $script:CompositionCredential, 17, $profile)
    Assert-CompositionRegistryReturnTrace $Scenario 'Host class'
    Assert-Fixture (
        $nativeArguments.Errors.Count -eq 0 -and $direct.Errors.Count -eq 0
    ) 'A returned registry result escaped its per-value diagnostic boundary.'
    Assert-CompositionRegistryReturnRows $native $Scenario 'Host command'
    Assert-CompositionRegistryReturnRows $direct.Hosts $Scenario 'Host class'
    Assert-CompositionRegistryReturnRows $Assessment.Data.Directory.Hosts $Scenario 'Composed route'
    Assert-CompositionRegistryReturnRows $Report.Data.Directory.Hosts $Scenario 'Saved JSON' -FromJson

    $expectedCoverage = if ($Scenario -cin 'Success', 'EmptyStringValue', 'Absent') {
        'Collected'
    }
    else {
        'Partial'
    }
    $expectedCount = [int]($expectedCoverage -ceq 'Partial')
    foreach ($result in $Assessment, $Report) {
        $actual = $result.Data.Directory.Coverage.Hosts
        $checks = @($result.Checks | Where-Object RuleId -CEQ 'COLLECTION.HOSTS')
        Assert-Fixture ($actual -ceq $expectedCoverage -and $checks.Count -eq $expectedCount) (
            'Expected aggregate Hosts={0} and {1} COLLECTION.HOSTS check(s), observed Hosts={2} and {3} check(s).' -f
                $expectedCoverage, $expectedCount, $actual, $checks.Count
        )
        if ($expectedCount) {
            Assert-Fixture (
                $checks[0].Status -ceq 'Unknown' -and
                $checks[0].Observed -ceq 'Partial' -and
                $checks[0].Expected -ceq 'Collected'
            ) 'Coverage check lost the explicit partial observation.'
        }
        if ($script:CompositionNumericRegistryRules.Count) {
            $selected = @($result.Checks | Where-Object {
                    $_.RuleId -ceq 'HOST.REGISTRY' -and $_.Target -clike '*/Registry/SYSTEM\NumericFixture/Selected'
                })
            Assert-Fixture (
                $selected.Count -eq 2 -and
                $selected[0].Target -ceq ($script:CompositionPinnedServer + '/Registry/SYSTEM\NumericFixture/Selected') -and
                $selected[1].Target -ceq ($script:CompositionHealthyHost + '/Registry/SYSTEM\NumericFixture/Selected') -and
                ($selected.Status -join ',') -ceq 'Unknown,Pass' -and $null -eq $selected[0].Observed
            ) 'Expected an incomplete deny-list check to be Unknown and the other host to pass.'
        }
    }
}

function Invoke-AssessmentCompositionFixture {
    param(
        [string]$Transport,
        [object]$Collector,
        [switch]$FailEvaluation,
        [switch]$CimCleanupError,
        [switch]$CimRegistryTimeout,
        [switch]$CimRegistryDenied,
        [string]$CimRegistryReturnCase,
        [switch]$UnreadableGpo,
        [switch]$SkipGpo,
        [switch]$DisableGpoInProfile,
        [ValidateSet('Matching', 'Mismatch', 'UnavailableVersion', 'PresenceMismatch', 'Unreadable',
            'Trimmed', 'Duplicate', 'ConflictingDuplicate', 'CaseDuplicate', 'Coalesced', 'DuplicateMismatch',
            'PresenceAmbiguous', 'MissingField', 'MalformedUnconvertible', 'InjectedSamePath',
            'NoDirectoryVersionValid', 'NoDirectoryVersionUnobserved', 'NoDirectoryVersionDuplicate',
            'NoDirectoryVersionMalformed', 'NoDirectoryVersionPresence', 'NoDirectoryVersionReplay')]
        [string]$PolicyEvidence,
        [switch]$NativeGpoEvidence
    )

    $script:CompositionImports = 0
    $script:CompositionTrace.Clear()
    $script:CompositionForeignCalls = 0
    $script:CompositionCallerPath = (Microsoft.PowerShell.Management\Get-Location).Path
    $script:CompositionSession = $null
    $script:CompositionNativeGpoEvidence = [bool]$NativeGpoEvidence
    $script:CompositionUnreadableGpo = [bool]$UnreadableGpo
    $script:CompositionMissingDirectoryVersion = $PolicyEvidence -clike 'NoDirectoryVersion*'
    $script:CompositionCimCleanupError = [bool]$CimCleanupError
    $script:CompositionRegistryTimeout = [bool]$CimRegistryTimeout
    $script:CompositionRegistryDenied = [bool]$CimRegistryDenied
    $script:CompositionRegistryReturnCase = $CimRegistryReturnCase
    $script:CompositionNumericRegistryRules = @()
    if ($CimRegistryReturnCase -cin 'MissingDwordValue', 'NullQwordValue') {
        $type = if ($CimRegistryReturnCase -ceq 'MissingDwordValue') {
            4
        }
        else {
            11
        }
        $script:CompositionNumericRegistryRules = @(
            @{
                Key = 'SYSTEM\NumericFixture'
                ValueName = 'Selected'
                Type = $type
                Operator = 'NotIn'
                Expected = @([uint64]17)
            }
            @{
                Key = 'SYSTEM\NumericFixture'
                ValueName = 'Later'
                Type = 4
                Expected = [uint32]0
            }
        )
    }
    $script:CompositionPairedHosts = $CimRegistryDenied -or $CimRegistryReturnCase
    $script:CompositionTemp = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('assessment-composition-' + [guid]::NewGuid().ToString('N')))
    $nativeService = $null
    $restoreIni = $null
    try {
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $nativeService = [Microsoft.Management.Infrastructure.CimInstance]::new('Win32_Service')
            $propertyType = [Microsoft.Management.Infrastructure.CimType]::String
            $flags = [Microsoft.Management.Infrastructure.CimFlags]::None
            $properties = [ordered]@{
                Name = 'W32Time'
                State = 'Running'
                StartMode = 'Auto'
            }
            foreach ($property in $properties.Keys) {
                $cimProperty = [Microsoft.Management.Infrastructure.CimProperty]::Create(
                    $property,
                    $properties[$property],
                    $propertyType,
                    $flags
                )
                $null = $nativeService.CimInstanceProperties.Add($cimProperty)
            }
            $metadata = @{
                InputObject = $nativeService
                MemberType = 'NoteProperty'
                Name = 'FixtureCimOrigin'
                Value = 'assessment-cim.fixture.invalid'
                PassThru = $true
            }
            $script:CompositionService = Add-Member @metadata
        }
        else {
            $script:CompositionService = [pscustomobject]@{
                Name = 'W32Time'
                State = 'Running'
                StartMode = 'Auto'
                FixtureCimOrigin = 'assessment-cim.fixture.invalid'
            }
        }
        foreach ($id in $script:CompositionGpoIds) {
            $relative = '{0}/Policies/{1}' -f $script:CompositionDomain, $id.ToString('B')
            $path = Join-Path $script:CompositionTemp $relative
            $machine = Join-Path $path 'Machine'
            $null = [IO.Directory]::CreateDirectory($machine)
            $evidencePolicy = $PolicyEvidence -and $id -eq $script:CompositionGpoIds[1]
            $version = if ($evidencePolicy -and $PolicyEvidence -in 'Mismatch', 'PresenceMismatch') {
                65
            }
            else {
                64
            }
            if (-not $evidencePolicy -or $PolicyEvidence -notin 'UnavailableVersion', 'NoDirectoryVersionUnobserved') {
                $versionEntries = if ($evidencePolicy) {
                    switch ($PolicyEvidence) {
                        'Trimmed' { "`t Version = 0064  " }
                        { $_ -in 'Duplicate', 'PresenceAmbiguous', 'InjectedSamePath',
                            'NoDirectoryVersionDuplicate', 'NoDirectoryVersionPresence', 'NoDirectoryVersionReplay' } {
                            "Version=64`nVersion=64"
                        }
                        'ConflictingDuplicate' { "Version=65`nVersion=64" }
                        'CaseDuplicate' { "Version=65`n[gEnErAl]`nvErSiOn=64" }
                        { $_ -in 'Coalesced', 'NoDirectoryVersionMalformed' } { 'Version=64.1' }
                        'DuplicateMismatch' { "Version=64`nVersion=65" }
                        'MissingField' { 'Other=64' }
                        'MalformedUnconvertible' { 'Version=not-a-version' }
                        default { "Version=$version" }
                    }
                }
                else {
                    "Version=$version"
                }
                $metadataPath = Join-Path $path 'GPT.INI'
                [IO.File]::WriteAllText($metadataPath, "[General]`n$versionEntries")
                if ($evidencePolicy -and $PolicyEvidence -in 'InjectedSamePath', 'NoDirectoryVersionReplay') {
                    $restoreIni = (Get-Command Read-AnalyzerPolicyIni -CommandType Function).ScriptBlock
                    $script:CompositionDefaultIni = $restoreIni
                    $script:CompositionReplayedPath = [IO.Path]::GetFullPath($metadataPath)
                    $script:CompositionReplayedIni = & $restoreIni $script:CompositionReplayedPath
                    function script:Read-AnalyzerPolicyIni {
                        param([string]$Path)

                        Assert-Fixture ($args.Count -eq 0 -and $PSBoundParameters.Count -eq 1) 'The INI callback received extra arguments.'
                        if ([StringComparer]::Ordinal.Equals($Path, $script:CompositionReplayedPath)) {
                            Add-CompositionEvent IniReplay $Path
                            return $script:CompositionReplayedIni
                        }
                        return & $script:CompositionDefaultIni $Path
                    }
                }
            }
            if ($evidencePolicy) {
                $preference = Join-Path $machine 'Preferences/Groups'
                $null = [IO.Directory]::CreateDirectory($preference)
                $xml = switch ($PolicyEvidence) {
                    { $_ -in 'PresenceMismatch', 'PresenceAmbiguous', 'NoDirectoryVersionPresence' } {
                        '<Groups><User cpasswordPresent="true" /></Groups>'
                    }
                    'Unreadable' { '<Groups' }
                    default { '<Groups><User cpasswordPresent="false" /></Groups>' }
                }
                [IO.File]::WriteAllText((Join-Path $preference 'Groups.xml'), $xml)
            }
            if ($id -eq $script:CompositionGpoIds[0]) {
                [IO.File]::WriteAllBytes((Join-Path $machine 'Registry.pol'), [byte[]]@(1, 2, 3))
            }
            else {
                $security = Join-Path $machine 'Microsoft/Windows NT/SecEdit'
                $null = [IO.Directory]::CreateDirectory($security)
                [IO.File]::WriteAllText(
                    (Join-Path $security 'GptTmpl.inf'),
                    "[Unicode]`nUnicode=yes`n[System Access]`nMinimumPasswordLength=16",
                    [Text.Encoding]::Unicode
                )
            }
        }

        $options = @{
            Domain = $script:CompositionDomain
            Server = $script:CompositionRequestedServer
            SearchBase = $script:CompositionSearchBase
            IncludeHostChecks = $true
            Profile = @{
                Analysis = @{
                    DirectoryConnection = $Transport
                    HostTimeoutSeconds = 17
                }
                Host = @{
                    Services = @(
                        @{
                            Name = 'W32Time'
                            State = 'Running'
                        }
                    )
                    AuditRules = @(
                        @{
                            SubcategoryGuid = $script:CompositionAuditId.ToString()
                            Flags = 3
                        }
                    )
                }
            }
        }
        if ($FailEvaluation -or $SkipGpo -or $script:CompositionPairedHosts) {
            $options.SkipGpo = $true
        }
        if ($script:CompositionPairedHosts) {
            $options.Profile.Host.AuditRules = @()
        }
        if ($script:CompositionNumericRegistryRules.Count) {
            $options.Profile.Host.RegistryRules = $script:CompositionNumericRegistryRules
        }
        if ($DisableGpoInProfile) {
            $options.Profile.Analysis.IncludeGpo = $false
        }
        if ($FailEvaluation) {
            $caught = $null
            try {
                $null = $Collector.Collect($options, $script:CompositionCredential)
            }
            catch {
                $caught = $_
            }
            Assert-Fixture (
                $null -ne $caught -and $caught.Exception.Message -like '*Fixture final evaluation failed*' -and
                $script:CompositionTrace[-2] -ceq 'Audit|' -and
                $script:CompositionTrace[-1] -ceq 'FinalEvaluation|' -and
                $script:CompositionImports -eq 2 -and $script:CompositionOwned.Count -eq 0 -and
                $null -eq $script:CompositionSession
            ) 'SkipGpo or terminal assessment failure changed after a successful host stage.'
            Assert-Fixture ($script:CompositionService.State -ceq 'Running') 'A terminal assessment disposed the borrowed service observation.'
            return
        }
        if ($PolicyEvidence) {
            $records = @(& {
                if ($NativeGpoEvidence) {
                    Get-ADAnalyzerAssessment @options -Credential $script:CompositionCredential
                }
                else {
                    $Collector.Collect($options, $script:CompositionCredential)
                }
            } 3>&1)
            Assert-CollectedGpoCredential $records $PolicyEvidence
            return
        }

        $result = $Collector.Collect($options, $script:CompositionCredential)
        $expectedIncludeGpo = -not ($SkipGpo -or $DisableGpoInProfile -or $script:CompositionPairedHosts)
        $includeGpo = $result.Context.PSObject.Properties['IncludeGpo']
        Assert-Fixture (
            $null -ne $includeGpo -and $includeGpo.Value -is [bool] -and $includeGpo.Value -eq $expectedIncludeGpo
        ) 'The direct result did not record the effective GPO collection selection.'
        $json = [ADAnalyzerAssessmentReport]::new().Render($result, 'JSON')
        $report = ConvertFrom-Json -InputObject $json
        $reported = $report.Context.IncludeGpo
        Assert-Fixture (
            $reported -is [bool] -and $reported -eq $expectedIncludeGpo
        ) 'The JSON report did not preserve the GPO collection selection as a Boolean.'
        Assert-Fixture (
            $result.Context.Server -ceq $script:CompositionPinnedServer -and
            $result.Context.Domain -ceq $script:CompositionDomain -and
            $result.Context.RequestedDomain -ceq $script:CompositionDomain -and
            $result.Context.SearchBase -ceq $script:CompositionSearchBase -and
            $result.Context.IncludeHostChecks -and -not $result.Context.IncludeAcl
        ) 'Assessment lost the pinned server, domain, scope or switches.'
        $directory = $result.Data.Directory
        $status = if ($Transport -eq 'PSDrive') {
            'Connected'
        }
        else {
            'Direct'
        }
        $expectedHostCount = if ($script:CompositionPairedHosts) {
            2
        }
        else {
            1
        }
        Assert-Fixture (
            $directory.DirectoryConnection.Mode -ceq $Transport -and
            $directory.DirectoryConnection.Status -ceq $status -and
            $directory.Domain.MachineAccountQuota -eq 0 -and
            @($directory.Hosts).Count -eq $expectedHostCount
        ) 'Composed directory, host, or transport data changed.'
        if ($CimRegistryReturnCase) {
            Assert-CompositionRegistryReturnCoverage $result $report $CimRegistryReturnCase
            return
        }
        if ($CimRegistryDenied) {
            Assert-CompositionFailedRegistryCoverage $result $report
            return
        }
        if ($CimRegistryTimeout) {
            Assert-CompositionRegistryTimeout $result
            Assert-Fixture (
                @($result.Data.Policies).Count -eq 0 -and
                @($script:CompositionTrace | Where-Object { $_ -match '^(AD3/|Sysvol)' }).Count -eq 0
            ) 'The host timeout scenario acquired policies despite SkipGpo.'
            return
        }
        Assert-Fixture (
            $directory.Coverage.Hosts -ceq 'Collected' -and
            $null -eq $directory.Hosts[0].PSObject.Properties['CollectionTiming']
        ) 'Healthy CIM coverage or the host field contract changed.'
        $isCleanupError = {
            $collectorField = $_.PSObject.Properties['Collector']
            $null -ne $collectorField -and $collectorField.Value -ceq 'Host.Cleanup'
        }
        $directoryCleanupErrors = @($directory.Errors | Where-Object $isCleanupError)
        $assessmentCleanupErrors = @($result.Errors | Where-Object $isCleanupError)
        $expectedCleanupCount = [int]$CimCleanupError.IsPresent
        Assert-Fixture (
            $directoryCleanupErrors.Count -eq $expectedCleanupCount -and
            $assessmentCleanupErrors.Count -eq $expectedCleanupCount
        ) 'CIM cleanup observations were omitted, duplicated, or retained from a prior assessment.'
        foreach ($cleanup in ($directoryCleanupErrors + $assessmentCleanupErrors)) {
            Assert-Fixture (
                $cleanup.Target -ceq $script:CompositionPinnedServer -and
                $cleanup.Status -ceq 'Unknown' -and
                $cleanup.Message -ceq 'Fixture composed CIM cleanup diagnostic.'
            ) 'Assessment composition changed the CIM cleanup diagnostic.'
        }
        $services = @($result.Checks | Where-Object RuleId -CEQ 'HOST.SERVICE')
        $audit = @($result.Checks | Where-Object RuleId -CEQ 'HOST.AUDIT_POLICY')
        Assert-Fixture (
            $services.Count -eq 1 -and $services[0].Status -ceq 'Pass' -and
            $services[0].Observed[0].Name -ceq 'W32Time' -and
            $audit.Count -eq 1 -and $audit[0].Status -ceq 'Pass'
        ) 'Actual host policy outcomes were missing from the assessment.'
        $checkService = $services[0].Observed[0]
        $directoryService = $directory.Hosts[0].Services[0]
        Assert-Fixture (
            $checkService -is [pscustomobject] -and $directoryService -is [pscustomobject] -and
            $checkService.FixtureCimOrigin -ceq 'assessment-cim.fixture.invalid' -and
            $directoryService.FixtureCimOrigin -ceq 'assessment-cim.fixture.invalid'
        ) 'Assessment projection lost detached service evidence or its fixture metadata.'
        $checkService.State = 'Fixture changed'
        Assert-Fixture (
            $directoryService.State -ceq 'Running' -and $script:CompositionService.State -ceq 'Running'
        ) 'A projected check reused another result or disposed the original service observation.'
        $policies = @($result.Data.Policies)
        if (-not $expectedIncludeGpo) {
            Assert-Fixture (
                $policies.Count -eq 0 -and $script:CompositionImports -eq 2 -and
                @($script:CompositionTrace | Where-Object { $_ -match '^(AD3/|Sysvol)' }).Count -eq 0 -and
                $script:CompositionOwned.Count -eq 0 -and $script:CompositionForeignCalls -eq 0 -and
                $null -eq $script:CompositionSession -and
                (Microsoft.PowerShell.Management\Get-Location).Path -ceq $script:CompositionCallerPath
            ) 'Omitting GPO collection performed policy work or left owned resources.'
            return
        }
        $readFailure = @($result.Checks | Where-Object RuleId -CEQ 'GPO.READ')
        $version = @($result.Checks | Where-Object RuleId -CEQ 'GPO.VERSION_CONSISTENCY')
        $collectionErrors = @($result.Errors | Where-Object Collection -CEQ 'GroupPolicy')
        $reason = if ($UnreadableGpo) {
            'The GPO report could not be read. Verify the report source and read access.'
        }
        else {
            'Invalid Registry.pol header/version'
        }
        Assert-Fixture (
            $policies.Count -eq 2 -and [string]$policies[0].Gpo.Id -ceq $script:CompositionGpoIds[0].ToString() -and
            $policies[0].ReadError -ceq $reason -and
            [string]$policies[1].Gpo.Id -ceq $script:CompositionGpoIds[1].ToString() -and
            $null -eq $policies[1].ReadError -and 'GPT.INI' -in $policies[1].Files.Path -and
            'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf' -in $policies[1].Files.Path -and
            $readFailure.Count -eq 1 -and $readFailure[0].Status -ceq 'Unreadable' -and $readFailure[0].Message -ceq $reason -and
            $version.Count -eq 1 -and $version[0].Status -ceq 'Pass' -and
            $collectionErrors.Count -eq 1 -and $collectionErrors[0].Target -ceq $script:CompositionGpoIds[0].ToString() -and
            $collectionErrors[0].Message -ceq $reason -and $result.State -ceq 'Partial' -and
            -not $json.Contains('SYNTHETIC_GPO_PROVIDER_DETAIL')
        ) 'A failed GPO read changed its safe cause, policy order or successful sibling.'
        Assert-Fixture (
            (ConvertTo-Json -InputObject $result -Depth 40 -Compress) -notmatch 'PSCredential|SecureString|fixture.?.?composition'
        ) 'The assessment serialized its integration credential.'

        $summary = @($script:CompositionTrace | ForEach-Object { $_.Split('|')[0] })
        $expected = @(
            'Import', 'AD1/Get-ADRootDSE', 'Import', 'AD2/Get-ADRootDSE', 'AD2/Get-ADDomain'
            if ($Transport -eq 'PSDrive') {
                'DirectoryMount', 'DirectoryEnter'
            }
            'AD2/Get-ADForest', 'AD2/Get-ADObject', 'AD2/Get-ADUser', 'AD2/Get-ADComputer',
            'AD2/Get-ADGroup', 'AD2/Get-ADTrust', 'AD2/Get-ADDomainController', 'AD2/Get-ADServiceAccount',
            'AD2/Get-ADObject', 'AD2/Get-ADDefaultDomainPasswordPolicy',
            'AD2/Get-ADFineGrainedPasswordPolicy', 'AD2/Get-ADOptionalFeature'
            'CimOpen'
            for ($index = 0; $index -lt 5; $index++) {
                'CimClass'
            }
            for ($index = 0; $index -lt 11; $index++) {
                'CimRegistry'
            }
            'CimClose'
            if ($Transport -eq 'PSDrive') {
                'DirectoryRestore', 'DirectoryRemove'
            }
            'Audit', 'Import', 'AD3/Get-ADRootDSE', 'AD3/Get-ADDomain', 'AD3/Get-ADObject',
            'AD3/Get-ADObject', 'AD3/Get-ADObject'
            'SysvolMount', 'SysvolRead', 'SysvolRemove', 'SysvolMount', 'SysvolRead', 'SysvolRemove'
        )
        Assert-Fixture (($expected -join ',') -ceq ($summary -join ',')) (
            'Assessment stage or cleanup order changed: ' + ($script:CompositionTrace -join '; ')
        )
        $mounted = $Transport -eq 'PSDrive'
        $expectedUser = 'AD2/Get-ADUser|{0}//{1}//{2}' -f $script:CompositionPinnedServer, $script:CompositionSearchBase, $mounted
        $expectedGroup = 'AD2/Get-ADGroup|{0}//{1}//{2}' -f $script:CompositionPinnedServer, $script:CompositionDomainDn, $mounted
        Assert-Fixture (
            $expectedUser -cin $script:CompositionTrace -and $expectedGroup -cin $script:CompositionTrace -and
            ('SysvolRead|' + $script:CompositionGpoIds[0].ToString('B')) -cin $script:CompositionTrace -and
            ('SysvolRead|' + $script:CompositionGpoIds[1].ToString('B')) -cin $script:CompositionTrace -and
            $script:CompositionImports -eq 3 -and $script:CompositionOwned.Count -eq 0 -and
            $script:CompositionForeignCalls -eq 0 -and $null -eq $script:CompositionSession -and
            (Microsoft.PowerShell.Management\Get-Location).Path -ceq $script:CompositionCallerPath
        ) 'Collection left its owned drive, escaped a fixture collaborator, or changed scoped requests.'
    }
    finally {
        if ($null -ne $restoreIni) {
            Set-Item -LiteralPath 'Function:script:Read-AnalyzerPolicyIni' -Value $restoreIni
            $script:CompositionReplayedIni = $null
        }
        if ((Microsoft.PowerShell.Management\Get-Location).Path -cne $script:CompositionCallerPath) {
            Microsoft.PowerShell.Management\Set-Location -LiteralPath $script:CompositionCallerPath
        }
        foreach ($driveName in @($script:CompositionOwned.Keys)) {
            Microsoft.PowerShell.Management\Remove-PSDrive -Name $driveName -Force -ErrorAction SilentlyContinue
            $script:CompositionOwned.Remove($driveName)
        }
        if ([IO.Directory]::Exists($script:CompositionTemp)) {
            [IO.Directory]::Delete($script:CompositionTemp, $true)
        }
        if ($null -ne $nativeService) {
            $nativeService.Dispose()
        }
    }
}

function Assert-CollectedGpoCredential([object[]]$Records, [string]$Scenario) {
    $expectedWarnings = [int]($Scenario -in 'Mismatch', 'PresenceMismatch', 'DuplicateMismatch')
    $warnings = @($Records | Where-Object { $_ -is [Management.Automation.WarningRecord] })
    Assert-Fixture ($Records.Count -eq ($expectedWarnings + 1) -and $warnings.Count -eq $expectedWarnings) (
        'The assessment changed the number of warnings or results.'
    )
    if ($expectedWarnings) {
        $id = $script:CompositionGpoIds[1]
        Assert-Fixture ($Records[0].Message -ceq
            "GPO $id directory and SYSVOL versions differ; the policy may be updating or replicating") (
            'The original version warning changed or was reordered.'
        )
    }
    $result = $Records[-1]
    $version = @($result.Checks | Where-Object RuleId -CEQ 'GPO.VERSION_CONSISTENCY')
    $credential = @($result.Checks | Where-Object RuleId -CEQ 'GPO.Preferences.CPassword')
    $unreadable = @($result.Checks | Where-Object RuleId -CEQ 'GPO.READ')
    if ($Scenario -in 'Unreadable', 'MalformedUnconvertible') {
        Assert-Fixture ($unreadable.Count -eq 2 -and $version.Count -eq 0 -and $credential.Count -eq 0) (
            'An inaccessible artifact emitted a credential or version conclusion.'
        )
    }
    else {
        Assert-Fixture ($unreadable.Count -eq 1 -and $version.Count -eq 1 -and $credential.Count -eq 1) (
            'A policy result or its unreadable sibling was omitted.'
        )
        $expected = switch ($Scenario) {
            { $_ -in 'Matching', 'Trimmed', 'InjectedSamePath' } { @{ Version = 'Pass'; Credential = 'Pass'; Presence = $false } }
            { $_ -in 'Mismatch', 'DuplicateMismatch' } { @{ Version = 'Fail'; Credential = 'Unknown'; Presence = $null } }
            { $_ -in 'UnavailableVersion', 'MissingField', 'NoDirectoryVersionValid',
                'NoDirectoryVersionUnobserved', 'NoDirectoryVersionReplay' } {
                @{
                    Version = 'Unknown'
                    Credential = 'Pass'
                    Presence = $false
                }
            }
            { $_ -in 'Duplicate', 'ConflictingDuplicate', 'CaseDuplicate', 'Coalesced',
                'NoDirectoryVersionDuplicate', 'NoDirectoryVersionMalformed' } {
                @{
                    Version = 'Unknown'
                    Credential = 'Unknown'
                    Presence = $null
                }
            }
            'PresenceMismatch' { @{ Version = 'Fail'; Credential = 'Fail'; Presence = $true } }
            { $_ -in 'PresenceAmbiguous', 'NoDirectoryVersionPresence' } {
                @{
                    Version = 'Unknown'
                    Credential = 'Fail'
                    Presence = $true
                }
            }
        }
        Assert-Fixture ($version[0].Status -ceq $expected.Version -and
            $credential[0].Status -ceq $expected.Credential -and
            [object]::Equals($expected.Presence, $credential[0].Observed) -and
            [object]::Equals($expected.Presence, $credential[0].Evidence.SecretPresent) -and
            $credential[0].Applicability -ceq 'Configured') (
            'Expected directory/SYSVOL status {0}, credential status {1} and presence [{2}]. Observed {3}, {4}, [{5}].' -f
                $expected.Version, $expected.Credential, $expected.Presence,
                $version[0].Status, $credential[0].Status, $credential[0].Evidence.SecretPresent
        )
        Assert-Fixture ([array]::IndexOf($result.Checks, $unreadable[0]) -lt
            [array]::IndexOf($result.Checks, $version[0]) -and [array]::IndexOf($result.Checks, $version[0]) -lt
            [array]::IndexOf($result.Checks, $credential[0])) 'Policy checks were reordered.'
        if ($Scenario -clike 'NoDirectoryVersion*') {
            Assert-Fixture ($null -eq $version[0].Expected) 'The selected directory version was unexpectedly available.'
        }
        if ($Scenario -in 'Duplicate', 'ConflictingDuplicate', 'CaseDuplicate', 'Coalesced', 'PresenceAmbiguous',
            'NoDirectoryVersionDuplicate', 'NoDirectoryVersionMalformed', 'NoDirectoryVersionPresence') {
            Assert-Fixture ($version[0].Observed -is [uint32] -and $version[0].Observed -eq 64 -and
                $version[0].Message -ceq 'The collected SYSVOL version contains malformed or repeated metadata and cannot establish agreement.' -and
                ($credential[0].Status -eq 'Fail' -or $credential[0].Message -ceq
                    'Credential absence could not be established because the collected SYSVOL version is ambiguous.')) (
                'An observed ambiguous version lost its coverage diagnostic or changed the normalized public value.'
            )
        }
        if ($Scenario -in 'NoDirectoryVersionValid', 'NoDirectoryVersionUnobserved', 'NoDirectoryVersionReplay') {
            $correctObserved = if ($Scenario -eq 'NoDirectoryVersionUnobserved') {
                $null -eq $version[0].Observed
            }
            else {
                $version[0].Observed -is [uint32] -and $version[0].Observed -eq 64
            }
            Assert-Fixture ($correctObserved -and $version[0].Message -ceq
                'Directory and SYSVOL versions should agree; missing versions or replication differences limit interpretation') (
                'A missing directory version changed the existing unqualified-version result.'
            )
        }
    }
    Assert-Fixture (
        $result.Data.Policies.Count -eq 2 -and
        ($result.Data.Policies.Gpo.Id -join ',') -ceq ($script:CompositionGpoIds -join ',') -and
        ($result.Data.Policies[1].PSObject.Properties.Name -join ',') -ceq 'Gpo,Files,UnparsedFiles,ReadError' -and
        @($script:CompositionTrace | Where-Object { $_ -match '^SysvolRead\|' }).Count -eq 2 -and
        @($script:CompositionTrace | Where-Object { $_ -match '^SysvolRemove\|' }).Count -eq 2 -and
        $script:CompositionOwned.Count -eq 0 -and $script:CompositionForeignCalls -eq 0 -and
        $null -eq $script:CompositionSession
    ) 'Credentials, source selection or owned I/O escaped the existing collection scope.'
    if ($Scenario -in 'InjectedSamePath', 'NoDirectoryVersionReplay') {
        $replays = @($script:CompositionTrace | Where-Object { $_ -clike 'IniReplay|*' })
        Assert-Fixture ($replays.Count -eq 1 -and $replays[0] -ceq ('IniReplay|' + $script:CompositionReplayedPath) -and
            $script:CompositionReplayedIni['General']['Version'] -ceq '64' -and
            $script:CompositionReplayedIni.Count -eq 1) 'A same-path substituted callback was widened, replayed, or mutated.'
    }
}

if ($Case -eq 'GpoVersionCoverage') {
    Install-AssessmentCompositionMocks $RepositoryRoot
    $collector = $null
    if ($GpoVersionRoute -ne 'ManifestCommand') {
        $collector = [ADAnalyzerAssessmentCollector]::new()
    }
    $failures = [Collections.Generic.List[string]]::new()
    $routes = switch ($GpoVersionRoute) {
        'ManifestCommand' { 'Command' }
        'Class' { 'Class' }
        default { 'Class', 'Command' }
    }
    foreach ($route in $routes) {
        if ($route -eq 'Command') {
            foreach ($name in $script:CompositionExports.Keys) {
                $fixtureProvider = $script:CompositionExports[$name].ScriptBlock
                Set-Item -LiteralPath ('Function:script:' + $name) -Value $fixtureProvider
                $resolved = Get-Command -Name $name -ErrorAction Stop
                Assert-Fixture ($resolved -is [Management.Automation.FunctionInfo] -and
                    $resolved.ScriptBlock.ToString() -ceq $fixtureProvider.ToString()) (
                    'The native evidence fixture could not isolate ' + $name
                )
            }
        }
        $scenarios = @(
            'Matching', 'Mismatch', 'Duplicate', 'ConflictingDuplicate', 'CaseDuplicate', 'Coalesced',
            'DuplicateMismatch', 'PresenceMismatch', 'PresenceAmbiguous', 'UnavailableVersion', 'MissingField',
            'Unreadable', 'MalformedUnconvertible', 'Trimmed', 'NoDirectoryVersionValid', 'NoDirectoryVersionUnobserved',
            'NoDirectoryVersionDuplicate', 'NoDirectoryVersionMalformed', 'NoDirectoryVersionPresence'
        )
        if ($route -eq 'Command') {
            $scenarios += 'InjectedSamePath', 'NoDirectoryVersionReplay'
        }
        foreach ($scenario in $scenarios) {
            try {
                Test-Fixture ($route + ' ' + $scenario) {
                    Invoke-AssessmentCompositionFixture Direct $collector -PolicyEvidence $scenario -NativeGpoEvidence:($route -eq 'Command')
                }
            }
            catch {
                $failures.Add(('{0} {1}: {2}' -f $route, $scenario, $_.Exception.Message))
            }
        }
        try {
            Test-Fixture ($route + ' supplied offline artifact') {
                $directory = New-NativeDirectoryFixture
                $policy = New-NativePolicyFixture
                $policy.SysvolVersion = 65
                $inputPolicy = [pscustomobject]@{
                    Gpo = [pscustomobject]@{
                        Id = [guid]'33333333-3333-3333-3333-333333333333'
                        Flags = 0
                        Links = @()
                        Version = 64
                    }
                    Policy = $policy
                    Error = $null
                }
                $script:CompositionTrace.Clear()
                $result = if ($route -eq 'Command') {
                    Invoke-ADAnalyzerAssessment -DirectoryData $directory -GpoData @($inputPolicy)
                }
                else {
                    ([ADAnalyzerAssessmentEngine]::new()).Evaluate($directory, @($inputPolicy))
                }
                $version = @($result.Checks | Where-Object RuleId -CEQ 'GPO.VERSION_CONSISTENCY')
                $credential = @($result.Checks | Where-Object RuleId -CEQ 'GPO.Preferences.CPassword')
                Assert-Fixture ($version.Count -eq 1 -and $version[0].Status -ceq 'Fail' -and
                    $credential.Count -eq 1 -and $credential[0].Status -ceq 'Pass' -and
                    [object]::Equals($false, $credential[0].Observed) -and
                    [object]::Equals($false, $credential[0].Evidence.SecretPresent) -and
                    $script:CompositionTrace.Count -eq 0) 'Supplied offline evidence changed scope or attempted acquisition.'
                $policy.SysvolVersion = [uint32]64
                $inputPolicy | Add-Member -NotePropertyName VersionAmbiguous -NotePropertyValue $true
                $result = if ($route -eq 'Command') {
                    Invoke-ADAnalyzerAssessment -DirectoryData $directory -GpoData @($inputPolicy)
                }
                else {
                    ([ADAnalyzerAssessmentEngine]::new()).Evaluate($directory, @($inputPolicy))
                }
                $version = @($result.Checks | Where-Object RuleId -CEQ 'GPO.VERSION_CONSISTENCY')
                $credential = @($result.Checks | Where-Object RuleId -CEQ 'GPO.Preferences.CPassword')
                Assert-Fixture ($version.Count -eq 1 -and $version[0].Status -ceq 'Pass' -and
                    $credential.Count -eq 1 -and $credential[0].Status -ceq 'Pass' -and
                    [object]::Equals($false, $credential[0].Observed) -and
                    [object]::Equals($false, $credential[0].Evidence.SecretPresent) -and
                    $script:CompositionTrace.Count -eq 0) ('A lookalike property on a supplied offline record ' +
                    'changed the version verdict or attempted acquisition.')
            }
        }
        catch {
            $failures.Add(('{0} supplied offline artifact: {1}' -f $route, $_.Exception.Message))
        }
    }
    if ($failures.Count) {
        throw ('GPO version coverage cases passed: {0}. Failures:{1}{2}' -f
            $script:passed, [Environment]::NewLine, ($failures -join [Environment]::NewLine))
    }
}

if ($Case -in 'Composition', 'HostRegistryCoverage', 'HostRegistryReturnCodes', 'HostRegistryBatch') {
    Install-AssessmentCompositionMocks $RepositoryRoot
    foreach ($name in @(
            'Get-ADAnalyzerAssessment',
            'Get-ADAnalyzerDirectoryData',
            'Test-ADAnalyzerHostPolicy',
            'Get-ADAnalyzerGpo',
            'Get-ADAnalyzerGpoReport',
            'Invoke-ADAnalyzerAssessment'
        )) {
        Set-Item -LiteralPath ('Function:script:' + $name) -Value {
            throw 'Unexpected legacy command in direct assessment composition.'
        }
    }
    $compositionCollector = [ADAnalyzerAssessmentCollector]::new()
}

if ($Case -in 'HostRegistryCoverage', 'HostRegistryBatch') {
    Test-Fixture 'a failed planned non-timeout registry read makes host coverage partial' {
        Invoke-AssessmentCompositionFixture PSDrive $compositionCollector -CimRegistryDenied
    }
}

if ($Case -eq 'HostRegistryBatch') {
    'PASS assessment collector HostRegistryCoverage ' + $script:passed
    # Keep the loaded classes but give the return-code cases fresh mocks, traces and collector.
    $script:passed = 0
    Install-AssessmentCompositionMocks $RepositoryRoot
    $compositionCollector = [ADAnalyzerAssessmentCollector]::new()
    $Case = 'HostRegistryReturnCodes'
}

if ($Case -eq 'HostRegistryReturnCodes') {
    $failures = [Collections.Generic.List[string]]::new()
    foreach ($scenario in @(
            'Success', 'Absent', 'AccessDenied', 'UnexpectedFailure', 'NullCode', 'MissingCode',
            'TextZero', 'SingletonZero', 'MissingDwordValue', 'NullQwordValue',
            'MissingStringValue', 'NullStringValue', 'EmptyStringValue'
        )) {
        try {
            Test-Fixture ('returned registry response ' + $scenario) {
                Invoke-AssessmentCompositionFixture Direct $compositionCollector -CimRegistryReturnCase $scenario
            }
        }
        catch {
            $failures.Add(('{0}: {1}' -f $scenario, $_.Exception.Message))
        }
    }
    if ($failures.Count) {
        throw ('Returned registry cases passed: {0}. Failures:{1}{2}' -f
            $script:passed, [Environment]::NewLine, ($failures -join [Environment]::NewLine))
    }
}

if ($Case -eq 'Composition') {
    foreach ($transport in 'PSDrive', 'Direct') {
        Test-Fixture ('actual composition with ' + $transport) {
            Invoke-AssessmentCompositionFixture $transport $compositionCollector
        }
    }
    Test-Fixture 'actual composition publishes safe diagnostics after an unreadable GPO provider response' {
        Invoke-AssessmentCompositionFixture Direct $compositionCollector -UnreadableGpo
    }
    Test-Fixture 'actual composition retains recoverable CIM cleanup evidence' {
        Invoke-AssessmentCompositionFixture Direct $compositionCollector -CimCleanupError
    }
    Test-Fixture 'composed assessment and JSON retain incomplete CIM timing' {
        Invoke-AssessmentCompositionFixture PSDrive $compositionCollector -CimRegistryTimeout -SkipGpo
    }
    Test-Fixture 'actual strict composition retains unreadable and healthy GPOs' {
        Set-StrictMode -Version Latest
        Invoke-AssessmentCompositionFixture Direct $compositionCollector
    }
    Test-Fixture 'explicit SkipGpo omits policy acquisition and records that decision' {
        Invoke-AssessmentCompositionFixture PSDrive $compositionCollector -SkipGpo
    }
    Test-Fixture 'a profile can disable GPO acquisition and record that decision' {
        Invoke-AssessmentCompositionFixture Direct $compositionCollector -DisableGpoInProfile
    }
    Test-Fixture 'SkipGpo and terminal evaluation preserve the borrowed host observation' {
        function script:Test-ADAnalyzerDirectoryPolicy {
            [CmdletBinding()]
            param($Data, $Profile)

            Add-CompositionEvent FinalEvaluation
            throw 'Fixture final evaluation failed.'
        }

        Invoke-AssessmentCompositionFixture Direct $compositionCollector -FailEvaluation
    }
}

'PASS assessment collector ' + $Case + ' ' + $script:passed
