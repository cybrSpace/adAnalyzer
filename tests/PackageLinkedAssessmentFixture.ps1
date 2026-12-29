param(
    [Parameter(Mandatory)]
    [ValidateSet('CollectLinked', 'CompareLinked')]
    [string]$LinkedStage
)

# PackageSmokeFixture invokes each stage in its own process.
if ($LinkedStage -ceq 'CollectLinked') {
    $collectLinkedAssessment = {
        param($Route, $PackageRoot, $OutputRoot, $Reports, $PathComparison)

        $state = @{
            Domain = 'linked-assessment.fixture.invalid'
            DomainDn = 'DC=linked-assessment,DC=fixture,DC=invalid'
            DomainSid = 'S-1-5-21-1-2-3'
            SubjectGuid = [guid]'c9ec975a-e047-450a-bae5-98f393e63f7e'
            ProviderPath = [IO.Path]::GetFullPath((Join-Path $PackageRoot 'lib/Microsoft.ActiveDirectory.Management.dll'))
            Calls = [Collections.Generic.List[string]]::new()
            Capabilities = @{}
            Imports = 0
            Collecting = $false
            QuotaCase = $null
            DeniedMessage = 'Fixture Users query access denied.'
        }
        $state.Scope = 'OU=Selected,' + $state.DomainDn
        $state.SubjectDn = 'CN=Linked User,' + $state.Scope
        $state.SubjectSid = $state.DomainSid + '-3201'
        $script:PackageLinkedState = $state

        function script:Stop-PackageLinkedProviderCall([string]$Operation) {
            $script:PackageEffectAttempts.Add($Operation)
            throw ('Unexpected call in the linked assessment fixture: ' + $Operation)
        }

        function script:Invoke-PackageLinkedDirectoryQuery([string]$Name, [Collections.IDictionary]$Bound) {
            $state = $script:PackageLinkedState
            if (-not $state.Collecting -or $Bound['Server'] -cne $state.Controller -or
                $Bound.ContainsKey('Credential') -or [string]$Bound['ErrorAction'] -cne 'Stop') {
                Stop-PackageLinkedProviderCall $Name
            }
            $state.Calls.Add($Name)
            switch ($Name) {
                'Get-ADRootDSE' {
                    [pscustomobject]@{
                        DnsHostName = $state.Controller
                        DefaultNamingContext = $state.DomainDn
                    }
                }
                'Get-ADDomain' {
                    if ($Bound['Identity'] -cne $state.Domain) {
                        Stop-PackageLinkedProviderCall $Name
                    }
                    [pscustomobject]@{
                        DistinguishedName = $state.DomainDn
                        DNSRoot = $state.Domain
                        DomainSID = $state.DomainSid
                    }
                }
                'Get-ADForest' {
                    [pscustomobject]@{ RootDomain = $state.Domain }
                }
                'Get-ADUser' {
                    if ($Bound['SearchBase'] -cne $state.Scope -or $Bound['Filter'] -cne '*' -or
                        'ObjectGuid' -notin $Bound['Properties'] -or 'Enabled' -notin $Bound['Properties'] -or
                        'UserAccountControl' -notin $Bound['Properties'] -or
                        'PasswordNeverExpires' -notin $Bound['Properties']) {
                        Stop-PackageLinkedProviderCall ($Name + ' scope or attributes')
                    }
                    $state.UsersQueryStarted = [datetime]::UtcNow
                    if ($state.Scenario -ceq 'Missing') {
                        return
                    }
                    if ($state.Scenario -ceq 'Unreadable') {
                        throw [UnauthorizedAccessException]::new($state.DeniedMessage)
                    }
                    [pscustomobject]@{
                        Name = 'Linked User'
                        SamAccountName = 'linked-user'
                        ObjectClass = 'user'
                        DistinguishedName = $state.SubjectDn
                        ObjectGuid = $state.SubjectGuid
                        SID = $state.SubjectSid
                        Enabled = $true
                        PasswordNeverExpires = $state.Flag
                        UserAccountControl = $state.Uac
                    }
                }
                'Get-ADDomainController' {
                    [pscustomobject]@{ HostName = $state.Controller }
                }
                'Get-ADObject' {
                    if ($Bound['Identity'] -cne $state.DomainDn -or
                        ($Bound['Properties'] -join '|') -cne 'ms-DS-MachineAccountQuota|msDS-Behavior-Version') {
                        Stop-PackageLinkedProviderCall $Name
                    }

                    $rootReply = [ordered]@{
                        DistinguishedName = $state.DomainDn
                        'ms-DS-MachineAccountQuota' = [int]0
                    }
                    switch -CaseSensitive ($state.QuotaCase) {
                        'Nonzero' { $rootReply['ms-DS-MachineAccountQuota'] = [int]10 }
                        'AtAllowance' { $rootReply['ms-DS-MachineAccountQuota'] = [uint32]10 }
                        'MissingValue' { $rootReply.Remove('ms-DS-MachineAccountQuota') }
                        'WrongRoot' { $rootReply.DistinguishedName = 'DC=other,DC=fixture,DC=invalid' }
                        'MissingRoot' { $rootReply.Remove('DistinguishedName') }
                        'Malformed' { $rootReply['ms-DS-MachineAccountQuota'] = $false }
                        'Denied' { throw [UnauthorizedAccessException]::new('Fixture domain settings access denied.') }
                        'Duplicate' {
                            [pscustomobject]@{
                                DistinguishedName = $state.DomainDn
                                'ms-DS-MachineAccountQuota' = [int]10
                            }
                        }
                    }
                    [pscustomobject]$rootReply
                }
                'Get-ADUserResultantPasswordPolicy' {
                    if ($Bound['Identity'] -cne $state.SubjectDn) {
                        Stop-PackageLinkedProviderCall $Name
                    }
                    return
                }
                { $_ -cin 'Get-ADComputer', 'Get-ADGroup', 'Get-ADTrust', 'Get-ADServiceAccount',
                        'Get-ADDefaultDomainPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy', 'Get-ADOptionalFeature' } {
                    return
                }
                default {
                    Stop-PackageLinkedProviderCall $Name
                }
            }
        }

        $providerNames = @(
            'Get-ADRootDSE', 'Get-ADDomain', 'Get-ADForest', 'Get-ADObject', 'Get-ADUser', 'Get-ADComputer',
            'Get-ADGroup', 'Get-ADTrust', 'Get-ADDomainController', 'Get-ADServiceAccount',
            'Get-ADDefaultDomainPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy', 'Get-ADOptionalFeature',
            'Get-ADUserResultantPasswordPolicy', 'Get-ADOrganizationalUnit'
        )
        $queryScript = @'
[CmdletBinding()]
param($Server, $Credential, $Identity, $SearchBase, $Filter, $LDAPFilter, $Properties)

Invoke-PackageLinkedDirectoryQuery 'LINKED_FIXTURE_QUERY' $PSBoundParameters
'@
        foreach ($name in $providerNames) {
            $fixtureName = 'Invoke-PackageLinked' + $name
            Set-Item -LiteralPath ('Function:script:' + $fixtureName) -Value (
                [scriptblock]::Create($queryScript.Replace('LINKED_FIXTURE_QUERY', $name))
            )
            $state.Capabilities[$name] = Get-Command -Name $fixtureName -CommandType Function -ErrorAction Stop
            $target = if ($Route -ceq 'Command') {
                $fixtureName
            }
            else {
                'Stop-PackageFixtureEffect'
            }
            Set-Alias -Name $name -Value $target -Scope Script -Force
            $resolved = Get-Command -Name $name -ErrorAction Stop
            if ($resolved -isnot [Management.Automation.AliasInfo] -or $resolved.Definition -cne $target) {
                throw ('The linked assessment fixture could not isolate ' + $name)
            }
        }

        foreach ($name in 'Invoke-CimMethod', 'Remove-CimSession', 'Remove-PSDrive', 'New-PSSession',
            'New-PSSessionOption', 'Get-Acl', 'Set-ADUser', 'New-ADUser', 'Remove-ADUser') {
            Set-Alias -Name $name -Value 'Stop-PackageFixtureEffect' -Scope Script -Force
            $resolved = Get-Command -Name $name -ErrorAction Stop
            if ($resolved -isnot [Management.Automation.AliasInfo] -or $resolved.Definition -cne 'Stop-PackageFixtureEffect') {
                throw ('The linked assessment fixture could not guard ' + $name)
            }
        }

        if ($Route -ceq 'Class') {
            function script:Import-PackageLinkedProvider {
                [CmdletBinding()]
                param([string]$Name, [string]$Scope, [switch]$PassThru)

                $state = $script:PackageLinkedState
                if (-not $state.Collecting -or $Name -cne $state.ProviderPath -or
                    $Scope -cne 'Local' -or -not $PassThru -or [string]$PSBoundParameters['ErrorAction'] -cne 'Stop') {
                    Stop-PackageLinkedProviderCall 'Import-Module'
                }
                $state.Imports++
                [pscustomobject]@{
                    Path = $state.ProviderPath
                    ExportedCmdlets = $state.Capabilities
                }
            }
            Set-Alias -Name Import-Module -Value 'Import-PackageLinkedProvider' -Scope Script -Force
            $provider = Get-Command -Name Import-Module -ErrorAction Stop
            if ($provider -isnot [Management.Automation.AliasInfo] -or $provider.Definition -cne 'Import-PackageLinkedProvider') {
                throw 'The linked assessment fixture could not isolate bundled provider loading.'
            }
            $collector = [ADAnalyzerAssessmentCollector]::new()
            $writer = [ADAnalyzerAssessmentReport]::new()
        }
        else {
            $assessmentCommand = Get-Command -Name Get-ADAnalyzerAssessment -CommandType Function -ErrorAction Stop
            $expectedSource = [IO.Path]::GetFullPath((Join-Path $PackageRoot 'bin/ADAssessment.ps1'))
            if (-not $expectedSource.Equals($assessmentCommand.ScriptBlock.File, $PathComparison)) {
                throw 'The linked assessment command did not come from the unpacked package.'
            }
        }

        function Assert-PackageLinkedReport($Assessment, $State, [string]$Status, [string]$Scenario) {
            $directory = $Assessment.Data.Directory
            $observation = $directory.UsersObservation
            $rows = @($Assessment.Checks | Where-Object RuleId -CEQ 'ACCOUNT.PASSWORD_NEVER_EXPIRES')
            $containsUser = $Scenario -cnotin 'Missing', 'Unreadable'
            $userCount = [int]$containsUser
            $coverage = 'Collected'
            $observationStatus = 'Completed'
            $errorCount = 0
            if ($Scenario -ceq 'Unreadable') {
                $coverage = 'Unreadable'
                $observationStatus = 'Unreadable'
                $errorCount = 1
            }
            if ($Assessment.Target -cne $State.Domain -or $Assessment.Context.SearchBase -cne $State.Scope -or
                $Assessment.Context.Server -cne $State.Controller -or $directory.Server -cne $State.Controller -or
                $directory.Domain.SID -cne $State.DomainSid -or $directory.Coverage.Users -cne $coverage -or
                $directory.Errors.Count -ne $errorCount -or $directory.DirectoryConnection.Server -cne $State.Controller -or
                $directory.DirectoryConnection.Mode -cne 'Direct' -or $directory.DirectoryConnection.Status -cne 'Direct' -or
                $observation.Version -ne 1 -or $observation.Status -cne $observationStatus -or $observation.Mode -cne 'Direct' -or
                $observation.Server -cne $State.Controller -or $observation.SearchBase -cne $State.Scope -or
                $observation.RequestedSearchBase -cne $State.Scope -or $directory.Users.Count -ne $userCount -or
                $rows.Count -ne $userCount -or $State.UsersQueryStarted -isnot [datetime]) {
                throw ('Missing scoped collection evidence in the linked ' + $Scenario + ' assessment.')
            }
            if ($containsUser) {
                $user = $directory.Users[0]
                $row = $rows[0]
                if ($user.ObjectClass -cne 'User' -or [guid]$user.ObjectGuid -ne $State.SubjectGuid -or
                    $user.DistinguishedName -cne $State.SubjectDn -or $user.SID -cne $State.SubjectSid -or
                    $user.Enabled -isnot [bool] -or -not $user.Enabled -or
                    $user.PasswordNeverExpires -isnot [bool] -or $user.PasswordNeverExpires -ne $State.Flag -or
                    ($user.UserAccountControl -isnot [int] -and $user.UserAccountControl -isnot [long]) -or
                    $user.UserAccountControl -ne $State.Uac -or $row.Status -cne $Status -or
                    [guid]$row.ObjectGuid -ne $State.SubjectGuid -or $row.Target -cne $State.SubjectDn -or
                    $row.Observed -isnot [bool] -or $row.Observed -ne $State.Flag -or
                    $row.Expected -isnot [bool] -or $row.Expected) {
                    throw ('The linked ' + $Scenario + ' assessment lost the observed account identity or flag.')
                }
            }
            elseif (@($Assessment.Checks | Where-Object RuleId -CLike 'ACCOUNT.*').Count -ne 0) {
                throw ('The linked ' + $Scenario + ' assessment emitted an account check without a collected user.')
            }
            if ($Scenario -ceq 'Unreadable') {
                $failure = $directory.Errors[0]
                if ($null -eq $observation.PSObject.Properties['ObservedAt'] -or $null -ne $observation.ObservedAt -or
                    $failure.Collector -cne 'Users' -or $failure.Status -cne 'Unreadable' -or
                    $failure.Target -cne $State.Controller -or $failure.Message -cne $State.DeniedMessage -or
                    $failure.ExceptionType -cne 'System.UnauthorizedAccessException') {
                    throw 'The linked Unreadable assessment lost the recorded Users denial or supplied an observation time.'
                }
                return
            }

            $time = $observation.ObservedAt
            if ($time -isnot [datetime]) {
                $time = [datetime]::MinValue
                if ($observation.ObservedAt -isnot [string] -or -not [datetime]::TryParseExact(
                        $observation.ObservedAt, 'o', [Globalization.CultureInfo]::InvariantCulture,
                        [Globalization.DateTimeStyles]::RoundtripKind, [ref]$time
                    )) {
                    throw ('Invalid Users observation time in the linked ' + $Scenario + ' assessment.')
                }
            }
            if ($time.Kind -ne [DateTimeKind]::Utc -or $time -lt $State.UsersQueryStarted -or $time -gt $State.CollectionEnded) {
                throw ('The linked ' + $Scenario + ' assessment did not retain its actual UTC collection time.')
            }
            return $time
        }

        $previousTime = [datetime]::MinValue
        $runIds = [Collections.Generic.HashSet[guid]]::new()
        $expectedImports = 0
        if ($Route -ceq 'Class') {
            $expectedImports = 2
        }
        foreach ($scenario in 'Earlier', 'Before', 'After', 'Incomparable', 'Missing', 'Unreadable') {
            $state.Scenario = $scenario
            $state.Controller = 'dc1.' + $state.Domain
            if ($scenario -ceq 'Incomparable') {
                $state.Controller = 'dc2.' + $state.Domain
            }
            $state.Flag = $scenario -ceq 'Before'
            $status = 'Pass'
            $state.Uac = [int]512
            if ($state.Flag) {
                $status = 'Fail'
                $state.Uac = [int]66048
            }
            $options = @{
                Domain = $state.Domain
                Server = $state.Controller
                SearchBase = $state.Scope
                SkipGpo = $true
                Profile = @{
                    Analysis = @{ DirectoryConnection = 'Direct' }
                    Policy = @{ AllowPasswordNeverExpires = $false }
                }
            }
            $state.Calls.Clear()
            $state.Imports = 0
            $state.UsersQueryStarted = $null
            $state.Collecting = $true
            try {
                if ($Route -ceq 'Class') {
                    $rows = @($collector.Collect($options))
                }
                else {
                    $rows = @(Get-ADAnalyzerAssessment @options)
                }
            }
            finally {
                $state.CollectionEnded = [datetime]::UtcNow
                $state.Collecting = $false
            }
            if ($rows.Count -ne 1 -or $state.Imports -ne $expectedImports -or
                @($state.Calls | Where-Object { $_ -ceq 'Get-ADRootDSE' }).Count -ne 2 -or
                @($state.Calls | Where-Object { $_ -ceq 'Get-ADUser' }).Count -ne 1 -or
                $script:PackageEffectAttempts.Count -ne 0) {
                throw ('Unexpected linked {0} collection. Rows: {1}. Imports: {2}. Queries: {3}. Guarded calls: {4}.' -f
                    $scenario, $rows.Count, $state.Imports, ($state.Calls -join ', '), ($script:PackageEffectAttempts -join ', '))
            }
            $runId = [guid]$rows[0].RunId
            if ($runId -eq [guid]::Empty -or -not $runIds.Add($runId)) {
                throw ('The linked ' + $scenario + ' assessment did not have a distinct run ID.')
            }
            $time = Assert-PackageLinkedReport $rows[0] $state $status $scenario
            if ($null -ne $time) {
                if ($time -le $previousTime) {
                    throw 'Linked assessments did not record strictly increasing Users observation times.'
                }
                $previousTime = $time
            }

            $path = Join-Path $OutputRoot $Reports[$scenario]
            if ($Route -ceq 'Class') {
                $receipt = @($writer.WriteNew($rows[0], $path))
            }
            else {
                $receipt = @(Export-ADAnalyzerAssessment -Assessment $rows[0] -Path $path -Format Json -CreateOnly -Confirm:$false)
            }
            if ($receipt.Count -ne 1 -or -not $path.Equals($receipt[0], $PathComparison) -or -not [IO.File]::Exists($path)) {
                throw ('The linked ' + $scenario + ' export did not produce its one expected report and receipt.')
            }
            $saved = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path))
            $savedTime = Assert-PackageLinkedReport $saved $state $status $scenario
            if ($saved.RunId -cne $rows[0].RunId -or $time -ne $savedTime) {
                throw ('The linked ' + $scenario + ' export changed the assessment identity or observation time.')
            }
        }
        if ([IO.Directory]::GetFileSystemEntries($OutputRoot).Length -ne 6 -or $script:PackageEffectAttempts.Count -ne 0) {
            throw 'The linked assessment producer left unexpected files or attempted a forbidden operation.'
        }

        # Keep the quota probes independent of the saved linked assessment reports.
        $state.Scenario = 'After'
        $quotaCases = [ordered]@{
            Zero = @{ Status = 'Pass'; Observed = [int]0 }
            Nonzero = @{ Status = 'Fail'; Observed = [int]10 }
            AtAllowance = @{ Status = 'Pass'; Observed = [uint32]10; Maximum = [long]10 }
            MissingValue = @{ Status = 'Unknown'; Observed = $null }
            WrongRoot = @{ Status = 'Unknown'; Observed = $null }
            MissingRoot = @{ Status = 'Unknown'; Observed = $null }
            Malformed = @{ Status = 'Unknown'; Observed = $null }
            Denied = @{ Status = 'Unknown'; Observed = $null }
            Duplicate = @{ Status = 'Unknown'; Observed = $null }
        }
        $failures = [Collections.Generic.List[string]]::new()
        foreach ($quotaCase in $quotaCases.Keys) {
            $expected = $quotaCases[$quotaCase]
            $maximum = if ($expected.ContainsKey('Maximum')) { $expected.Maximum } else { 0 }
            $options.Profile.Policy.MachineAccountQuota = $maximum
            $state.QuotaCase = $quotaCase
            $state.Calls.Clear()
            $state.Imports = 0
            $state.Collecting = $true
            try {
                $assessments = if ($Route -ceq 'Class') {
                    @($collector.Collect($options))
                }
                else {
                    @(Get-ADAnalyzerAssessment @options)
                }
            }
            finally {
                $state.Collecting = $false
            }

            if (@($assessments).Count -ne 1 -or $state.Imports -ne $expectedImports -or
                @($state.Calls | Where-Object { $_ -ceq 'Get-ADObject' }).Count -ne 1 -or
                $script:PackageEffectAttempts.Count -ne 0) {
                throw ('Unexpected provider attempts in the quota case ' + $quotaCase)
            }
            $directory = $assessments[0].Data.Directory
            $checks = @($assessments[0].Checks | Where-Object RuleId -CEQ 'DOMAIN.MACHINE_ACCOUNT_QUOTA')
            if ($checks.Count -ne 1 -or $checks[0].Target -cne $state.DomainDn -or
                $checks[0].Applicability -cne 'Configured' -or $checks[0].Expected -ne $maximum -or
                $checks[0].Message -cne 'Configured quota; join rights may also be delegated through directory ACLs.') {
                throw ('The configured quota decision lost its existing root, expectation or rights boundary: ' + $quotaCase)
            }
            $quota = $checks[0]
            $observedMatches = if ($null -eq $expected.Observed) {
                $null -eq $quota.Observed -and $null -eq $directory.Domain.MachineAccountQuota
            }
            else {
                $quota.Observed -eq $expected.Observed -and $quota.Observed.GetType() -eq $expected.Observed.GetType() -and
                $directory.Domain.MachineAccountQuota.GetType() -eq $expected.Observed.GetType() -and
                $directory.Domain.MachineAccountQuota -eq $expected.Observed
            }
            if ($quota.Status -cne $expected.Status -or -not $observedMatches) {
                $failures.Add(('{0} observed {1}, expected {2}' -f $quotaCase, $quota.Status, $expected.Status))
            }
            if ($quotaCase -ceq 'Denied' -and -not @($directory.Errors | Where-Object {
                        $_.Collector -ceq 'DomainSettings' -and $_.Status -ceq 'Unreadable' -and
                        $_.Message -ceq 'Fixture domain settings access denied.'
                    }).Count) {
                throw 'Quota denial lost its existing collection diagnostic.'
            }
        }
        if ($failures.Count) {
            throw ('Unexpected configured quota decisions: ' + ($failures -join '; '))
        }
        if ([IO.Directory]::GetFileSystemEntries($OutputRoot).Length -ne 6) {
            throw 'Configured quota qualification wrote an unexpected report.'
        }
        Write-Host ('PASS unpacked package configured machine-account quota via ' + $Route)
    }

    if ($null -ne $commandScope) {
        & $commandScope $collectLinkedAssessment $Case $package $output $linkedReports $comparison
    }
    else {
        & $collectLinkedAssessment $Case $package $output $linkedReports $comparison
    }
}
else {
    # This stage runs in a fresh process with only saved reports from the writer.
    $rule = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
    $reports = [ordered]@{}
    $pathComparer = if ($comparison -eq [StringComparison]::OrdinalIgnoreCase) {
        [StringComparer]::OrdinalIgnoreCase
    }
    else {
        [StringComparer]::Ordinal
    }
    $reportPaths = [Collections.Generic.HashSet[string]]::new($pathComparer)
    if ([IO.Directory]::GetFileSystemEntries($output).Length -ne $linkedReports.Count) {
        throw 'The linked assessment comparison requires exactly the selected saved reports.'
    }

    foreach ($name in $linkedReports.Keys) {
        $path = [string]$linkedReports[$name]
        if ([string]::IsNullOrWhiteSpace($path)) {
            throw ('The writer did not select a saved report for ' + $name)
        }
        if (-not [IO.Path]::IsPathRooted($path)) {
            $path = Join-Path $output $path
        }
        $path = [IO.Path]::GetFullPath($path)
        if (-not $output.Equals([IO.Path]::GetDirectoryName($path), $comparison) -or
            -not [IO.File]::Exists($path) -or -not $reportPaths.Add($path) -or
            ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) {
            throw ('The selected report must be a distinct ordinary file in the output directory: ' + $name)
        }
        $reports[$name] = @{
            Path = $path
            Hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
    }

    $source = [IO.Path]::GetFullPath((Join-Path $package 'bin/ADAssessmentComparison.ps1'))
    $compareCommand = Get-Command -Name Compare-ADAnalyzerAssessment -ErrorAction Stop
    if ($compareCommand -isnot [Management.Automation.FunctionInfo] -or
        -not $source.Equals($compareCommand.ScriptBlock.File, $comparison)) {
        throw 'The comparison entry point was not loaded from the unpacked package.'
    }
    if ($Case -ceq 'Class') {
        Set-Alias -Name Compare-ADAnalyzerAssessment -Value Stop-PackageFixtureEffect -Scope Script -Force
        $guard = Get-Command -Name Compare-ADAnalyzerAssessment -ErrorAction Stop
        if ($guard.CommandType -ne 'Alias' -or $guard.Definition -cne 'Stop-PackageFixtureEffect') {
            throw 'The direct comparison could not guard against calling the compatibility command.'
        }
        $comparer = [ADAnalyzerAssessmentComparer]::new()
    }

    $expectedReasons = [ordered]@{
        Earlier = 'DirectoryObservationNotNewer'
        After = $null
        Incomparable = 'DirectoryEvidenceInsufficient'
        Missing = 'NotObservedInDifference'
        Unreadable = 'NotObservedInDifference'
    }

    # Verify that the actual comparisons accept just file paths, without a warm product reader.
    $results = @{}
    foreach ($name in $expectedReasons.Keys) {
        $arguments = @{
            Reference = $reports.Before.Path
            Difference = $reports[$name].Path
        }
        $results[$name] = if ($Case -ceq 'Command') {
            & $compareCommand @arguments
        }
        else {
            $comparer.Compare($arguments.Reference, $arguments.Difference)
        }
    }

    $runIds = [Collections.Generic.HashSet[guid]]::new()
    foreach ($name in $reports.Keys) {
        $report = $reports[$name]
        if ((Get-FileHash -LiteralPath $report.Path -Algorithm SHA256).Hash -cne $report.Hash) {
            throw ('Comparison modified the saved report: ' + $name)
        }

        # Read the reported evidence independently of the product comparer.
        $document = [IO.File]::ReadAllText($report.Path) | ConvertFrom-Json
        $runId = [guid]::Empty
        if (-not [guid]::TryParse([string]$document.RunId, [ref]$runId) -or
            $runId -eq [guid]::Empty -or -not $runIds.Add($runId)) {
            throw ('Expected a distinct saved assessment run: ' + $name)
        }
        $rows = @($document.Checks | Where-Object RuleId -CEQ $rule)
        $directory = $document.Data.Directory
        $observation = $directory.UsersObservation
        $denied = $name -ceq 'Unreadable'
        $hasAccount = $name -cnotin 'Missing', 'Unreadable'
        $coverage = if ($denied) { 'Unreadable' } else { 'Collected' }
        $observationStatus = if ($denied) { 'Unreadable' } else { 'Completed' }
        $connectionStatus = if ($observation.Mode -ceq 'PSDrive') { 'Connected' } else { 'Direct' }
        $observedAt = $observation.ObservedAt
        if ($observedAt -is [string]) {
            $observedAt = [datetime]::ParseExact(
                $observedAt, 'o', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind
            )
        }
        if ($observation.Version -ne 1 -or $observation.Status -cne $observationStatus -or
            $directory.Coverage.Users -cne $coverage -or
            $observation.Mode -cnotin 'PSDrive', 'Direct' -or $directory.DirectoryConnection.Mode -cne $observation.Mode -or
            $directory.DirectoryConnection.Status -cne $connectionStatus -or
            [string]::IsNullOrWhiteSpace($observation.SearchBase) -or
            $observation.RequestedSearchBase -cne $observation.SearchBase -or
            [string]::IsNullOrWhiteSpace($observation.Server) -or $observation.Server -ine $directory.Server -or
            $observation.Server -ine $directory.DirectoryConnection.Server -or
            [string]::IsNullOrWhiteSpace($directory.Domain.SID)) {
            throw ('The saved report lost scoped Users evidence: ' + $name)
        }
        if ($denied) {
            $userErrors = @($directory.Errors | Where-Object Collector -CEQ 'Users')
            $coverageRows = @($document.Checks | Where-Object RuleId -CEQ 'COLLECTION.USERS')
            if ($null -ne $observedAt -or $userErrors.Count -ne 1 -or
                $coverageRows.Count -ne 1 -or $coverageRows[0].Status -cne 'Unreadable') {
                throw 'The saved report did not retain the denied observation as unreadable.'
            }
        }
        elseif ($observedAt -isnot [datetime] -or $observedAt.Kind -ne [DateTimeKind]::Utc) {
            throw ('The saved report lost the completed observation time: ' + $name)
        }
        $report.RunId = $document.RunId
        $report.DomainSid = $directory.Domain.SID
        $report.Observation = $observation
        $report.ObservedAt = $observedAt
        $report.HasAccount = $hasAccount
        if (-not $hasAccount) {
            if ($rows.Count -ne 0 -or @($directory.Users).Count -ne 0) {
                throw ('Missing account evidence produced an account verdict: ' + $name)
            }
            continue
        }

        $flag = $name -ceq 'Before'
        $status = if ($flag) { 'Fail' } else { 'Pass' }
        $control = if ($flag) { 66048 } else { 512 }
        if ($rows.Count -ne 1 -or $rows[0].Status -cne $status -or
            $rows[0].Observed -isnot [bool] -or $rows[0].Observed -ne $flag -or
            $rows[0].Expected -isnot [bool] -or $rows[0].Expected) {
            throw ('The saved report lost the expected typed account verdict: ' + $name)
        }
        $row = $rows[0]
        $subjectGuid = [guid]::Empty
        $users = @($directory.Users | Where-Object ObjectGuid -EQ $row.ObjectGuid)
        if (-not [guid]::TryParse([string]$row.ObjectGuid, [ref]$subjectGuid) -or
            $subjectGuid -eq [guid]::Empty -or $users.Count -ne 1 -or
            $users[0].DistinguishedName -cne $row.Target -or
            $users[0].Enabled -isnot [bool] -or -not $users[0].Enabled -or
            $users[0].PasswordNeverExpires -isnot [bool] -or $users[0].PasswordNeverExpires -ne $flag -or
            ($users[0].UserAccountControl -isnot [int] -and $users[0].UserAccountControl -isnot [long]) -or
            $users[0].UserAccountControl -ne $control) {
            throw ('The saved assessment does not corroborate its account identity and flag: ' + $name)
        }
        $report.Row = $row
        $report.SubjectGuid = $subjectGuid
    }

    $before = $reports.Before
    foreach ($name in $expectedReasons.Keys) {
        $difference = $reports[$name]
        $sameController = $difference.Observation.Server -ieq $before.Observation.Server
        if ($difference.DomainSid -cne $before.DomainSid -or $difference.Observation.Mode -cne $before.Observation.Mode -or
            $difference.Observation.SearchBase -cne $before.Observation.SearchBase -or
            $sameController -ne ($name -cne 'Incomparable') -or
            ($difference.HasAccount -and ($difference.SubjectGuid -ne $before.SubjectGuid -or
                    $difference.Row.Target -cne $before.Row.Target))) {
            throw ('The saved follow-up lost its intended comparability boundary: ' + $name)
        }
        if ($name -ceq 'Earlier') {
            if ($difference.ObservedAt -ge $before.ObservedAt) {
                throw 'The earlier clear observation does not precede the original finding.'
            }
        }
        elseif ($name -cne 'Unreadable' -and $difference.ObservedAt -le $before.ObservedAt) {
            throw ('The follow-up observation did not occur after the original finding: ' + $name)
        }

        $result = $results[$name]
        $changes = @($result.Changes | Where-Object RuleId -CEQ $rule)
        if ($result.ComparisonType -cne 'ADAnalyzerAssessmentComparison' -or
            $result.ReferenceRunId -cne $before.RunId -or $result.DifferenceRunId -cne $difference.RunId -or
            $changes.Count -ne 1 -or $changes[0].Target -cne $before.Row.Target) {
            throw ('Comparison lost the saved run or recorded subject identity: ' + $name)
        }
        $change = $changes[0]
        if (@($change.Reference).Count -ne 1 -or
            $change.Reference[0].ObjectGuid -cne $before.Row.ObjectGuid -or
            $change.Reference[0].Status -cne 'Fail') {
            throw ('Comparison lost the original finding: ' + $name)
        }
        if ($difference.HasAccount) {
            if (@($change.Difference).Count -ne 1 -or $change.Difference[0].ObjectGuid -cne $difference.Row.ObjectGuid -or
                $change.Difference[0].Status -cne 'Pass') {
                throw ('Comparison lost the independently recorded follow-up verdict: ' + $name)
            }
        }
        elseif (@($change.Difference).Count -ne 0) {
            throw ('Comparison invented a verdict for an unobserved account: ' + $name)
        }
        $expectedChange = if ($name -ceq 'After') { 'Resolved' } else { 'Changed' }
        if ($change.Change -cne $expectedChange -or $change.Reason -cne $expectedReasons[$name]) {
            throw ('Comparison returned the wrong clearance outcome: ' + $name)
        }
    }

    if ([IO.Directory]::GetFileSystemEntries($output).Length -ne $reports.Count) {
        throw 'Comparison created unexpected files.'
    }
}
