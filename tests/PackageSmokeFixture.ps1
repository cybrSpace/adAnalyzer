[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$PackageRoot,
    [Parameter(Mandatory)]
    [string]$OutputRoot,
    [Parameter(Mandatory)]
    [ValidateSet('Command', 'Class')]
    [string]$Case,
    [ValidateSet('Smoke', 'CollectLinked', 'CompareLinked', 'GpoVersion')]
    [string]$Stage = 'Smoke'
)

$ErrorActionPreference = 'Stop'
$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$comparison = if ($windows) {
    [StringComparison]::OrdinalIgnoreCase
}
else {
    [StringComparison]::Ordinal
}
$package = (Resolve-Path -LiteralPath $PackageRoot).ProviderPath
$output = (Resolve-Path -LiteralPath $OutputRoot).ProviderPath
$prefix = $package.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if ($output.Equals($package, $comparison) -or $output.StartsWith($prefix, $comparison)) {
    throw 'The output directory must be outside the unpacked package.'
}
if ($Stage -cne 'CompareLinked' -and [IO.Directory]::GetFileSystemEntries($output).Length) {
    throw 'The output directory must be empty before writing reports.'
}
foreach ($directory in '.git', '.github', 'tests', 'tools', 'tmp') {
    if (Test-Path -LiteralPath (Join-Path $package $directory)) {
        throw ('Development files escaped into the package: ' + $directory)
    }
}
if ($windows -and (Get-Module -ListAvailable -Name ActiveDirectory, GroupPolicy)) {
    throw 'Installed RSAT modules invalidate the unpacked package test.'
}

# These are fresh-process settings. Never configure them at machine or user scope.
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$env:ADPS_LoadDefaultDrive = '0'
$commandScope = $null
$bundledDll = [IO.Path]::GetFullPath((Join-Path $package 'lib/Microsoft.ActiveDirectory.Management.dll'))
if ($Case -ceq 'Command') {
    if (-not $windows) {
        throw 'The native manifest smoke test requires Windows.'
    }
    $manifest = Join-Path $package 'ADEnvironment.psd1'
    $commandScope = Import-Module -Name $manifest -PassThru -ErrorAction Stop -WarningAction SilentlyContinue
    $export = $commandScope.ExportedFunctions['Invoke-ADAnalyzerAssessment']
    $source = [IO.Path]::GetFullPath((Join-Path $package 'bin/ADAssessment.ps1'))
    if ($export -isnot [Management.Automation.FunctionInfo] -or
        -not $source.Equals($export.ScriptBlock.File, $comparison)) {
        throw 'The public assessment command was not loaded from the package.'
    }
    $resolvedDll = & $commandScope {
        (Get-Command -Name Get-ADRootDSE -CommandType Cmdlet -ListImported -ErrorAction Stop).Module.Path
    }
    if (-not $bundledDll.Equals([IO.Path]::GetFullPath($resolvedDll), $comparison) -or
        -not (Get-PSProvider -PSProvider ActiveDirectory -ErrorAction Stop)) {
        throw 'The imported package did not resolve its bundled AD binary and provider.'
    }
    if (Get-PSDrive -Name AD -ErrorAction SilentlyContinue) {
        throw 'Manifest import created a default AD drive.'
    }
}

if ($Stage -ceq 'GpoVersion') {
    $fixture = Join-Path $PSScriptRoot 'AssessmentCollectorClassFixture.ps1'
    if ($null -ne $commandScope) {
        $fixtureOutput = @(& $commandScope {
                param($FixturePath, $RepositoryRoot)

                . $FixturePath -Case GpoVersionCoverage -RepositoryRoot $RepositoryRoot -GpoVersionRoute ManifestCommand
            } $fixture $package)
        $expected = 'PASS assessment collector GpoVersionCoverage 22'
    }
    else {
        $fixtureOutput = @(& $fixture -Case GpoVersionCoverage -RepositoryRoot $package -GpoVersionRoute Class)
        $expected = 'PASS assessment collector GpoVersionCoverage 20'
    }
    if (@($fixtureOutput | Where-Object { $_ -ceq $expected }).Count -ne 1) {
        throw 'The unpacked GPO version fixture did not report its exact scenario count.'
    }
    'PASS unpacked package scoped GPO version evidence with unavailable directory version via ' + $Case
    return
}

$forbidden = @(
    'Import-Module'
    'Get-ADRootDSE'
    'Get-ADDomain'
    'Get-ADObject'
    'Get-ADUser'
    'Get-ADAnalyzerDirectoryData'
    'Get-ADAnalyzerHostData'
    'Get-ADAnalyzerGpo'
    'Get-ADAnalyzerGpoReport'
    'Get-ADAnalyzerAuditPolicy'
    'Get-ADAnalyzerTlsCertificate'
    'New-CimSession'
    'Get-CimInstance'
    'Invoke-Command'
    'New-PSDrive'
    'Enable-ADAccount'
    'Disable-ADAccount'
    'Enter-ADAnalyzerJournalLease'
    'Get-ADAnalyzerRemediationAuthorityDirectory'
)
if ($Stage -ceq 'CollectLinked') {
    $forbidden = @($forbidden | Where-Object { $_ -cne 'Get-ADAnalyzerDirectoryData' })
}
elseif ($Stage -ceq 'CompareLinked') {
    $forbidden += 'Get-ADAnalyzerAssessment', 'Invoke-ADAnalyzerAssessment', 'Export-ADAnalyzerAssessment'
}
$installGuards = {
    param([string[]]$Names)

    $script:PackageEffectAttempts = [Collections.Generic.List[string]]::new()
    $stopEffect = {
        $script:PackageEffectAttempts.Add($MyInvocation.InvocationName)
        throw 'Unexpected provider, module, or mutation access in unpacked package test.'
    }
    Set-Item -LiteralPath 'Function:script:Stop-PackageFixtureEffect' -Value $stopEffect
    foreach ($name in $Names) {
        Set-Alias -Name $name -Value 'Stop-PackageFixtureEffect' -Scope Script -Force
        $resolved = Get-Command -Name $name -ErrorAction Stop
        if ($resolved.CommandType -ne 'Alias' -or $resolved.Definition -cne 'Stop-PackageFixtureEffect') {
            throw ('The effect guard could not be installed for ' + $name)
        }
    }

    # Calibrate with a fixture-only name that cannot dispatch a native operation.
    Set-Alias -Name Invoke-ADAnalyzerPackageGuardProbe -Value 'Stop-PackageFixtureEffect' -Scope Script
    try {
        Invoke-ADAnalyzerPackageGuardProbe
    }
    catch {
        if ($script:PackageEffectAttempts.Count -ne 1) {
            throw
        }
    }
    if ($script:PackageEffectAttempts.Count -ne 1) {
        throw 'The package effect observer did not detect its control call.'
    }
    Remove-Item -LiteralPath 'Alias:Invoke-ADAnalyzerPackageGuardProbe'
    $script:PackageEffectAttempts.Clear()
}
if ($null -ne $commandScope) {
    & $commandScope $installGuards $forbidden
}
else {
    . $installGuards $forbidden
    . (Join-Path $package 'bin/ADAnalyzer.ps1')
}

if ($Stage -cne 'Smoke') {
    $linkedReports = [ordered]@{
        Earlier = 'earlier [observed].json'
        Before = 'original [observed].json'
        After = 'follow-up [observed].json'
        Incomparable = 'follow-up [different controller].json'
        Missing = 'follow-up [no visible account].json'
        Unreadable = 'follow-up [denied].json'
    }
    . (Join-Path $PSScriptRoot 'PackageLinkedAssessmentFixture.ps1') -LinkedStage $Stage
    $phase = if ($Stage -ceq 'CollectLinked') { 'collection' } else { 'comparison' }
    $effects = if ($null -ne $commandScope) {
        & $commandScope { $script:PackageEffectAttempts.Count }
    }
    else {
        $script:PackageEffectAttempts.Count
    }
    if ($effects -ne 0) {
        throw 'A linked assessment phase attempted a guarded effect.'
    }
    if ($Case -ceq 'Class' -and @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
                $_.GetName().Name -eq 'Microsoft.ActiveDirectory.Management'
            }).Count) {
        throw 'The portable linked assessment loaded the AD provider assembly.'
    }
    Write-Host ('PASS unpacked package linked assessment {0} via {1}' -f $phase, $Case)
    if ($Stage -ceq 'CompareLinked') {
        Write-Host ('PASS unpacked package linked assessment evidence boundaries via ' + $Case)
    }
    return
}

# A nonempty host observation exercises the collector lookup after the loader runs.
$hostFirstUse = {
    $hostRecord = [pscustomobject]@{
        Status = 'Observed'
        Registry = @(
            [pscustomobject]@{
                Status = 'Unknown'
                ReturnValue = [uint32]2
            }
        )
    }
    $directory = [ADAnalyzerDirectoryCollector]::new()
    $coverage = [ordered]@{}
    $directory.CompleteHostCoverage($coverage, @($hostRecord), $true)
    if ($coverage.Hosts -cne 'Collected') {
        throw 'First host coverage did not recognize the typed missing-value return code.'
    }

    $hostRecord.Registry[0].ReturnValue = '2'
    $directory.CompleteHostCoverage($coverage, @($hostRecord), $true)
    if ($coverage.Hosts -cne 'Partial') {
        throw 'Host coverage accepted a string as the typed missing-value return code.'
    }
}
if ($null -ne $commandScope) {
    & $commandScope $hostFirstUse
}
else {
    & $hostFirstUse
}
Write-Host ('PASS unpacked package deferred host coverage via ' + $Case)

$domain = 'package-smoke.example.invalid'
$inputDirectory = [pscustomobject]@{
    Domain = [pscustomobject]@{
        DNSRoot = $domain
        DistinguishedName = 'DC=package-smoke,DC=example,DC=invalid'
        SID = 'S-1-5-21-1-2-3'
        MachineAccountQuota = 0
    }
    Server = 'dc.' + $domain
    Users = @()
    Groups = @()
    Computers = @()
    ServiceAccounts = @()
    Objects = @()
    Trusts = @()
    Hosts = @()
    Errors = @()
    Coverage = @{
        Domain = 'Collected'
        Acl = 'NotConfigured'
        Hosts = 'NotConfigured'
    }
}
$profileFile = Join-Path $package 'profiles/default.psd1'
$reportFile = Join-Path $output 'assessment.json'

function New-PackageRegistryRecord([string]$Name, [uint32]$Value) {
    [pscustomobject]@{
        Scope = 'Computer'
        Hive = 'HKLM'
        Key = 'software\packagefixture\policy'
        ValueName = $Name
        Type = 4
        Value = $Value
        RawData = [BitConverter]::GetBytes($Value)
        Source = 'Machine/Registry.pol'
        KeyOnly = $false
    }
}

$registryRows = @(
    New-PackageRegistryRecord 'Flag1' 0
    foreach ($index in 1..8) {
        New-PackageRegistryRecord ('Flag' + $index) 1
    }
    New-PackageRegistryRecord 'Choice1' 1
    New-PackageRegistryRecord 'Choice2' 1
    New-PackageRegistryRecord 'Unmatched' 1
)
$gpoData = @([pscustomobject]@{
        Gpo = [pscustomobject]@{
            Id = [guid]'11111111-2222-4333-8444-555555555555'
            Version = 1
            Flags = 0
            Links = @()
        }
        Policy = [pscustomobject]@{
            SysvolVersion = 1
            RegistrySettings = $registryRows
            SecuritySettings = @()
            IniSettings = @()
            XmlFiles = @()
            Files = @()
            UnparsedFiles = @()
        }
        Error = $null
    })

$readReplayOrder = {
    param([object[]]$Rows, [string]$ResolverPath, [StringComparison]$PathComparison)

    $resolver = Get-Command -Name Resolve-ADAnalyzerRegistryPolicy -CommandType Function -ErrorAction Stop
    if (-not $ResolverPath.Equals($resolver.ScriptBlock.File, $PathComparison)) {
        throw 'The ADMX resolver was not loaded from the unpacked package.'
    }
    # Replay uses a hashtable, so its order is observed within this process.
    Get-ADAnalyzerEffectiveRegistryRecords $Rows | ForEach-Object { $_.ValueName }
}
$resolverPath = [IO.Path]::GetFullPath((Join-Path $package 'bin/ADAdmxResolver.ps1'))
$replayOrder = @(if ($null -ne $commandScope) {
        & $commandScope $readReplayOrder $registryRows $resolverPath $comparison
    }
    else {
        & $readReplayOrder $registryRows $resolverPath $comparison
    })

$templateRoot = Join-Path $output ('admx templates ' + [guid]::NewGuid().ToString('N'))
try {
    $resourceRoot = Join-Path $templateRoot 'en-US'
    $null = [IO.Directory]::CreateDirectory($resourceRoot)
    $definitions = @(
        foreach ($index in 1..128) {
            '<policy name="Unused{0}" class="Machine" key="Software\Unused\{0}" valueName="Flag" />' -f $index
        }
        foreach ($index in 1..8) {
            ('<policy name="Flag{0}" class="Both" key="Software\PackageFixture\Policy" valueName="Flag{0}" ' +
                'displayName="$(string.PackageTitle)"><enabledValue><decimal value="1" /></enabledValue></policy>') -f $index
        }
        '<policy name="ExactChoice" class="Machine" key="Software\PackageFixture\Policy" valueName="Choice1" />'
        ('<policy name="ListChoices" class="Machine" key="Software\PackageFixture\Policy" ' +
            'displayName="$(string.PackageTitle)"><elements><list id="Choices" valuePrefix="Choice" /></elements></policy>')
    )
    $template = '<policyDefinitions><policies>' + ($definitions -join '') + '</policies></policyDefinitions>'
    $resources = '<policyDefinitionResources><resources><stringTable><string id="PackageTitle">Package ADMX title</string></stringTable></resources></policyDefinitionResources>'
    [IO.File]::WriteAllText((Join-Path $templateRoot 'fixture.admx'), $template)
    [IO.File]::WriteAllText((Join-Path $resourceRoot 'fixture.adml'), $resources)

    if ($Case -ceq 'Command') {
        $profile = Import-ADAnalyzerProfile -Path $profileFile
        $profile.Analysis.TemplatePath = $templateRoot
        $assessment = Invoke-ADAnalyzerAssessment -DirectoryData $inputDirectory -GpoData $gpoData -Target $domain -Profile $profile
        $receipt = @(Export-ADAnalyzerAssessment -Assessment $assessment -Path $reportFile -Format Json -CreateOnly)
    }
    else {
        $profile = [ADAnalyzerProfile]::Load($profileFile).ToHashtable()
        $profile.Analysis.TemplatePath = $templateRoot
        $assessment = [ADAnalyzerAssessmentEngine]::new($profile).Evaluate($inputDirectory, $gpoData, $domain)
        $receipt = @([ADAnalyzerAssessmentReport]::new().WriteNew($assessment, $reportFile))
    }
}
finally {
    if ([IO.Directory]::Exists($templateRoot)) {
        [IO.Directory]::Delete($templateRoot, $true)
    }
}
$loaded = Get-Content -LiteralPath $reportFile -Raw | ConvertFrom-Json
$quota = @($loaded.Checks | Where-Object RuleId -CEQ 'DOMAIN.MACHINE_ACCOUNT_QUOTA')
if ($receipt.Count -ne 1 -or -not $reportFile.Equals($receipt[0], $comparison) -or
    $quota.Count -ne 1 -or $quota[0].Status -cne 'Pass' -or
    $loaded.Target -cne $domain -or $loaded.RunId -cne $assessment.RunId) {
    throw 'The unpacked package did not generate the expected synthetic report and receipt.'
}
$metadata = @($loaded.Checks | Where-Object RuleId -CEQ 'GPO.TEMPLATE_METADATA')
$metadataOrder = @($metadata | ForEach-Object { $_.Observed.ValueName })
if ($metadata.Count -ne 11 -or ($metadataOrder -join ',') -cne ($replayOrder -join ',')) {
    throw 'The unpacked assessment did not retain each effective record in replay order.'
}
$metadataByName = @{}
foreach ($check in $metadata) {
    $metadataByName.Add($check.Observed.ValueName, $check)
}
foreach ($index in 1..8) {
    $name = 'Flag' + $index
    $check = $metadataByName[$name]
    if ($check.Status -cne 'Pass' -or $check.Observed.MetadataStatus -cne 'Resolved' -or
        $check.Observed.State -cne 'Enabled' -or $check.Observed.PolicyId -cne $name -or
        $check.Observed.DisplayName -cne 'Package ADMX title' -or $check.Observed.Value -ne 1) {
        throw ('The unpacked assessment did not select the localized effective policy for ' + $name)
    }
}
$ambiguous = $metadataByName['Choice1']
$listOnly = $metadataByName['Choice2']
$unmatched = $metadataByName['Unmatched']
if ($ambiguous.Status -cne 'Unknown' -or $ambiguous.Observed.MetadataStatus -cne 'Ambiguous' -or
    $null -ne $ambiguous.Observed.PolicyId -or $listOnly.Status -cne 'Pass' -or
    $listOnly.Observed.MetadataStatus -cne 'Resolved' -or $listOnly.Observed.State -cne 'Configured' -or
    $listOnly.Observed.PolicyId -cne 'ListChoices' -or $listOnly.Observed.DisplayName -cne 'Package ADMX title' -or
    $unmatched.Status -cne 'Unknown' -or $unmatched.Observed.MetadataStatus -cne 'NoMatch') {
    throw 'The unpacked assessment changed exact and list-prefix metadata selection.'
}
$snapshotHash = (Get-FileHash -LiteralPath $reportFile -Algorithm SHA256).Hash
if ($Case -ceq 'Command') {
    $plan = New-ADAnalyzerRemediationPlan -Assessment $reportFile -Profile $profile
}
else {
    $plan = [ADAnalyzerRemediationPlanner]::new().CreatePlan($reportFile, $profile)
}

$loadCheckpointTypes = {
    Initialize-ADAnalyzerAssessmentTypes
    [ADAnalyzer.Assessment.CheckpointReceipt].Assembly
}
$checkpointAssembly = if ($null -ne $commandScope) {
    & $commandScope $loadCheckpointTypes
}
else {
    & $loadCheckpointTypes
}
& (Join-Path $PSScriptRoot 'CheckpointFinishClockFixture.ps1') -Assembly $checkpointAssembly

# Verify standalone first use against the unpacked owner without touching a host.
if (('ADAnalyzerLocalGroupReader' -as [type]) -or ('ADAnalyzerPrincipalGroupReader' -as [type]) -or
    ('ADAnalyzerHostScanState' -as [type])) {
    throw 'The package loader eagerly installed an auxiliary host class.'
}
if ($null -ne $commandScope) {
    & $commandScope {
        if (('ADAnalyzerLocalGroupReader' -as [type]) -or ('ADAnalyzerPrincipalGroupReader' -as [type]) -or
            ('ADAnalyzerHostScanState' -as [type])) {
            throw 'The manifest eagerly loaded an auxiliary host class into its private module scope.'
        }
    }
}
$startup = @(. (Join-Path $package 'bin/ADLocalGroupReader.ps1'))
$localReader = [ADAnalyzerLocalGroupReader]::new()
$principalReader = [ADAnalyzerPrincipalGroupReader]::new()
$formatter = [ADAnalyzerHostScanState]::new()
$attempts = [hashtable]::Synchronized(@{ attempt = 0 })
$rules = @{ locked = @{ value = @('fixture-error'); msg = 'fixture result' } }
if ($startup.Count -ne 0 -or -not $localReader.IsBlankComputer(' ') -or
    -not $principalReader.MissingTarget('fixture-host', '') -or
    $formatter.Format('fixture-error', $rules, 2, $attempts) -cne 'server_exception(fixture result)' -or
    $attempts['attempt'] -ne 1) {
    throw 'Standalone host loading lost a reader or formatter contract.'
}

if ($null -ne $commandScope) {
    $effects = & $commandScope { $script:PackageEffectAttempts.Count }
}
else {
    $effects = $script:PackageEffectAttempts.Count
    $binary = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.ActiveDirectory.Management' })
    if ($binary.Count) {
        throw 'The offline constructor route loaded the AD provider assembly.'
    }
}
if ($effects -ne 0 -or $plan.PlanType -cne 'ADAnalyzerRemediationPlan' -or
    $plan.Target -cne $domain -or $plan.AssessmentRunId -cne $loaded.RunId -or
    $plan.Remediation.AllowDisable -ne $false -or $plan.Actions.Count -ne 0 -or
    [IO.Directory]::GetFileSystemEntries($output).Length -ne 1 -or
    (Get-FileHash -LiteralPath $reportFile -Algorithm SHA256).Hash -cne $snapshotHash) {
    throw 'Plan generation lost evidence identity, touched persisted output, or attempted an external effect.'
}
Write-Host ('PASS unpacked package offline report and plan via ' + $Case)
