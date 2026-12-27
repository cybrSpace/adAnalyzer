[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [Parameter(Mandatory)][ValidateSet('Class', 'Command')][string]$Loader
)

$ErrorActionPreference = 'Stop'

function Get-PagingProtocolAssembly {
    $name = 'System.DirectoryServices.Protocols'
    $token = 'b03f5f7f11d50a3a'
    if ($PSVersionTable.PSEdition -ceq 'Desktop') {
        $identity = "$name, Version=4.0.0.0, Culture=neutral, PublicKeyToken=$token"
        $assembly = [Reflection.Assembly]::Load($identity)
        if (-not $assembly.GlobalAssemblyCache -or $assembly.FullName -cne $identity) {
            throw 'The Desktop protocol reference must be the expected Windows-serviced assembly.'
        }
        return $assembly
    }

    $path = [IO.Path]::Combine($PSHOME, "$name.dll")
    if (-not [IO.File]::Exists($path) -or
        ([IO.File]::GetAttributes($path) -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device))) {
        throw 'The selected PowerShell runtime has no ordinary protocol reference.'
    }
    $reference = [Reflection.AssemblyName]::GetAssemblyName($path)
    $identity = "$name, Version=$($reference.Version), Culture=neutral, PublicKeyToken=$token"
    if ($reference.FullName -cne $identity) {
        throw 'The selected runtime protocol reference has an unexpected identity.'
    }
    $assembly = [Reflection.Assembly]::LoadFrom($path)
    if ($assembly.FullName -cne $identity -or
        -not [StringComparer]::OrdinalIgnoreCase.Equals($assembly.Location, $path)) {
        throw 'The protocol assembly was resolved outside the selected PowerShell runtime.'
    }
    return $assembly
}

function New-PagingProfile {
    @{
        ProfileId = 'paging-fixture'
        Scope = 'Domain'
        ScopeId = 'domain'
        DirectoryAuthority = 'approved-domain'
        NamingContext = 'DC=domain,DC=fixture,DC=invalid'
        SourceId = 'directory'
        Server = 'dc.domain.fixture.invalid'
        ReaderViewId = 'inventory'
        ReaderIdentity = 'reader@domain.fixture.invalid'
        SearchBase = 'DC=domain,DC=fixture,DC=invalid'
        ObjectFamilies = @('Users', 'Groups', 'Computers', 'GPOs')
        Checks = @(
            @{
                CheckId = 'expiry'
                RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
            }
            @{
                CheckId = 'disabled'
                RuleId = 'COMPUTER.DISABLED_STATE'
            }
        )
    }
}

if ((Test-Path -LiteralPath $FixtureRoot) -or ('ADAnalyzer.Assessment.Analyzer' -as [type]) -or
    ('ADAnalyzer.Assessment.DomainPagingCases' -as [type])) {
    throw 'Use a fresh process and an unused paging fixture directory.'
}
$root = [IO.Directory]::CreateDirectory($FixtureRoot).FullName
$copy = [IO.Directory]::CreateDirectory((Join-Path $root 'package')).FullName
$module = $null
$previousDrive = $env:ADPS_LoadDefaultDrive
$previousModulePath = $env:PSModulePath
try {
    $env:ADPS_LoadDefaultDrive = '0'
    $env:PSModulePath = Join-Path $PSHOME 'Modules'
    foreach ($path in 'ADEnvironment.psd1', 'README.md', 'bin', 'profiles', 'lib') {
        Copy-Item -LiteralPath (Join-Path $PackageRoot $path) -Destination $copy -Recurse
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'DomainPagingCases.cs') -Destination $root
    $assembly = Get-PagingProtocolAssembly
    $hash = (Get-FileHash -LiteralPath $assembly.Location -Algorithm SHA256).Hash

    # Compile the internal adapter and its checks in the same assembly only on this disposable copy.
    $encoding = [Text.UTF8Encoding]::new($false)
    # Guard both the transport imports and the adapter in this disposable copy.
    $evidenceSource = Join-Path $copy 'bin/AssessmentEvidence.cs'
    $evidenceText = [IO.File]::ReadAllText($evidenceSource)
    if ([regex]::Matches($evidenceText, '(?m)^[ \t]*#if[ \t]+ADANALYZER_PAGING_FIXTURE[ \t]*\r?$').Count -ne 2) {
        throw 'Rebind the paging fixture to the guarded adapter source.'
    }
    [IO.File]::WriteAllText($evidenceSource, ("#define ADANALYZER_PAGING_FIXTURE`n" + $evidenceText), $encoding)
    $source = Join-Path $copy 'bin/AssessmentHost.ps1'
    $hostText = [IO.File]::ReadAllText($source)
    $marker = '    Microsoft.PowerShell.Utility\Add-Type @compile'
    if ([regex]::Matches($hostText, [regex]::Escape($marker)).Count -ne 1) {
        throw 'The assessment compiler changed. Rebind the internal paging fixture.'
    }
    $instrumented = @'
    $fixture = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($PSScriptRoot))
    $protocol = [IO.File]::ReadAllText((Join-Path $fixture 'protocol.txt'))
    if (-not [IO.File]::Exists($protocol)) {
        throw [IO.FileNotFoundException]::new('The paging fixture requires its selected protocol reference.', $protocol)
    }
    $compile.LiteralPath += Join-Path $fixture 'DomainPagingCases.cs'
    if ($PSVersionTable.PSEdition -ceq 'Core') {
        $compile.ReferencedAssemblies = @([IO.Directory]::EnumerateFiles((Join-Path $PSHOME 'ref'), '*.dll'))
        $compile.ReferencedAssemblies += [Management.Automation.PowerShell].Assembly.Location
    }
    $compile.ReferencedAssemblies += $protocol
    Microsoft.PowerShell.Utility\Add-Type @compile
'@
    $rawProvider = @'

function Open-ADAnalyzerPopulationSession {
    param([pscredential]$Credential)

    [ADAnalyzer.Assessment.DomainPagingCases]::OpenPopulation($Credential.UserName)
}

function Get-ADAnalyzerDirectoryCommand {
    param([string]$Name, [switch]$AuthorizedReader)

    [ADAnalyzer.Assessment.DomainPagingCases]::RefuseAlternate()
}
'@
    [IO.File]::WriteAllText($source, $hostText.Replace($marker, $instrumented) + $rawProvider, $encoding)
    $reference = Join-Path $root 'protocol.txt'
    $missing = Join-Path $root 'missing.dll'
    [IO.File]::WriteAllText($reference, $missing, $encoding)

    if ($Loader -ceq 'Command') {
        $module = Import-Module -Name (Join-Path $copy 'ADEnvironment.psd1') -PassThru -DisableNameChecking
        if (-not $module.ExportedFunctions.ContainsKey('New-ADAnalyzer')) {
            throw 'The manifest did not expose the packaged assessment factory.'
        }
    }
    else {
        . (Join-Path $copy 'bin/ADAnalyzer.ps1')
    }
    $factory = Get-Command New-ADAnalyzer -CommandType Function -ListImported
    if ($factory.ScriptBlock.File -ine $source -or (Get-PSDrive -Name AD -ErrorAction SilentlyContinue)) {
        throw 'The selected loader resolved an unexpected assessment factory or created an ambient AD drive.'
    }

    # A preloaded runtime assembly must not mask a missing explicit compiler reference.
    $failure = $null
    try {
        $null = New-ADAnalyzer -DirectoryProfile (New-PagingProfile)
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    if ($failure -isnot [IO.FileNotFoundException] -or $failure.FileName -cne $missing -or
        ('ADAnalyzer.Assessment.Analyzer' -as [type])) {
        throw 'A missing protocol reference did not stop the isolated compile before fallback.'
    }

    [IO.File]::WriteAllText($reference, $assembly.Location, $encoding)
    $assessment = (New-ADAnalyzer -DirectoryProfile (New-PagingProfile)).Assessment
    $approvedProfile = [ADAnalyzer.Assessment.Profile]::new((New-PagingProfile))
    $bound = [ADAnalyzer.Assessment.DomainPagingCases]::Protocols()
    if ($assessment -isnot [ADAnalyzer.Assessment.Operations] -or
        -not [object]::ReferenceEquals($assessment.GetType().Assembly, [ADAnalyzer.Assessment.DomainPagingCases].Assembly) -or
        -not [object]::ReferenceEquals($bound, $assembly) -or $bound.ManifestModule.ModuleVersionId -eq [guid]::Empty) {
        throw 'The packaged assessment did not bind the selected paging implementation.'
    }
    $otherView = New-PagingProfile
    $otherView.ReaderViewId = 'unapproved'
    [ADAnalyzer.Assessment.DomainPagingCases]::Verify(
        $assessment,
        $approvedProfile,
        [ADAnalyzer.Assessment.Profile]::new($otherView)
    )
    $selected = New-PagingProfile
    $selected.ObjectFamilies = @('Users', 'Computers')
    $selected.Checks += @{
        CheckId = 'next-logon'
        RuleId = 'ACCOUNT.NEXT_LOGON_PASSWORD_CHANGE_PENDING'
    }
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyLastSet(
        (New-ADAnalyzer -DirectoryProfile $selected).Assessment,
        [ADAnalyzer.Assessment.Profile]::new($selected)
    )
    $membership = New-PagingProfile
    $membership.Checks += @{
        CheckId = 'membership'
        RuleId = 'ACCOUNT.PROHIBITED_GROUP_MEMBERSHIP'
        GroupGuid = '00000000-0000-0000-0000-000000000512'
    }
    [ADAnalyzer.Assessment.DomainPagingCases]::VerifyUnsupportedMembership(
        (New-ADAnalyzer -DirectoryProfile $membership).Assessment,
        [ADAnalyzer.Assessment.Profile]::new($membership)
    )

    $useWorker = $Loader -ceq 'Command'
    try {
        if ($useWorker) {
            & $module { Get-ADAnalyzerDirectoryCommand 'FixtureNegativeControl' }
        }
        else {
            Get-ADAnalyzerDirectoryCommand 'FixtureNegativeControl'
        }
    }
    catch {
        if ($_.Exception.GetBaseException().Message -cne 'The population fixture refused an alternate provider.') {
            throw
        }
    }
    [ADAnalyzer.Assessment.DomainPagingCases]::ConfirmAlternateGuard()

    $population = New-PagingProfile
    $population.ObjectFamilies = @('Users')
    $population.SearchScope = 'OneLevel'
    $population.SearchBase = 'OU=Reviewed,DC=domain,DC=fixture,DC=invalid'
    $population.PageSize = 1
    $population.Limits = @{ MaximumProviderAttempts = 3 }
    $population.Checks = @(
        @{
            CheckId = 'expiry'
            RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
        }
    )
    foreach ($invalid in 'Outside', 'Selector', 'NonUser') {
        $bad = $population.Clone()
        switch ($invalid) {
            'Outside' { $bad.SearchBase = 'OU=Reviewed,DC=other,DC=invalid' }
            'Selector' { $bad.SubjectGuid = [guid]::NewGuid() }
            'NonUser' { $bad.ObjectFamilies = @('Users', 'Groups') }
        }
        $failure = $null
        try { $null = [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($bad) }
        catch { $failure = $_.Exception.GetBaseException() }
        if ($failure -isnot [ArgumentException]) {
            throw "The population profile admitted an unapproved selection ($invalid)."
        }
    }
    if ($useWorker) {
        # Exercise the README planning block independently of the configured scan.
        $readme = [IO.File]::ReadAllText((Join-Path $copy 'README.md'))
        $examplePlan = {
            $population = $domainProfile.Clone()
            $population.SearchScope = 'OneLevel'
            $population.SearchBase = 'OU=Reviewed Users,' + $population.NamingContext
            $population.ObjectFamilies = @('Users')
            $population.Checks = @(
                @{
                    CheckId = 'expiry'
                    RuleId = 'ACCOUNT.PASSWORD_NEVER_EXPIRES'
                }
            )
            $assessment = (New-ADAnalyzer -WorkerProfile $population -UseScanWorker).Assessment
            $populationPlan = $assessment.Plan()
            $populationPlan
        }
        $lines = $examplePlan.ToString().TrimEnd() -split '\r?\n'
        $expected = ($lines[0..($lines.Length - 2)] -replace '^ {12}', '') -join "`n"
        if (-not ($readme.Replace("`r`n", "`n")).Contains($expected.Trim())) {
            throw 'The controlled population planning example changed.'
        }
        $domainProfile = New-PagingProfile
        $example = & $examplePlan
        if ($example.UserRequest.SearchScope -cne 'OneLevel' -or
            $example.UserRequest.SearchBase -cne ('OU=Reviewed Users,' + $domainProfile.NamingContext) -or
            $example.UserRequest.PopulationFilter -cne '(&(objectClass=user)(objectCategory=person))') {
            throw 'The controlled population example changed the authorized search.'
        }
        'PASS packaged bounded population README plan via Command'
    }
    $password = [Security.SecureString]::new()
    try {
        $credential = [pscredential]::new('reader@domain.fixture.invalid', $password)
        foreach ($scenario in 'ClearDenied', 'SetDenied', 'AllowedDenied', 'Complete', 'Omitted', 'Substituted',
            'UnverifiedPopulation', 'RosterDrift', 'CohortDrift', 'MissingRoster', 'MissingField',
            'Blind', 'Conflict', 'WrongSource', 'WrongSubject', 'HiddenField', 'WrongRequest', 'WrongReader') {
            $population.Checks[0].AllowPasswordNeverExpires = $scenario -ceq 'AllowedDenied'
            [ADAnalyzer.Assessment.DomainPagingCases]::PreparePopulation($scenario)
            if ($useWorker) {
                $reader = (New-ADAnalyzer -WorkerProfile $population -UseScanWorker).Assessment
            }
            else {
                $reader = (New-ADAnalyzer -DirectoryProfile $population).Assessment
            }
            $plan = $reader.Plan()
            [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulationPlan($plan)
            if ($useWorker) {
                try {
                    $scan = $reader.Scan($plan, $credential)
                }
                catch {
                    $cause = $_.Exception.GetBaseException()
                    $category = $cause.GetType().FullName
                    if ($cause.Message -ceq 'The approved bounded population provider is unavailable.') {
                        $category = 'UnboundPopulationSession'
                    }
                    throw "The population worker failed in $scenario ($category)."
                }
            }
            else {
                $approval = [ADAnalyzer.Assessment.Profile]::new($population)
                $scan = [ADAnalyzer.Assessment.DomainPagingCases]::EvaluatePopulation($reader, $plan, $approval)
            }
            [ADAnalyzer.Assessment.DomainPagingCases]::VerifyPopulation($plan, $scan, $useWorker)
            if ($useWorker -and $scenario -ceq 'AllowedDenied') {
                'PASS wrapped population session retained original owner and disposed once'
            }
            'PASS packaged raw population ' + $scenario + ' via ' + $Loader
        }
        if ($useWorker) {
            . (Join-Path $PSScriptRoot 'PopulationRecheckFixture.ps1')
        }
    }
    finally {
        $password.Dispose()
    }

    if ((Get-FileHash -LiteralPath $assembly.Location -Algorithm SHA256).Hash -cne $hash) {
        throw 'The selected protocol assembly changed during verification.'
    }

    'PAGING_PROTOCOL=' + $bound.FullName + ' MVID=' + $bound.ManifestModule.ModuleVersionId + ' SHA256=' + $hash
    'PASS packaged internal Domain paging adapter via ' + $Loader
}
finally {
    $env:PSModulePath = $previousModulePath
    $env:ADPS_LoadDefaultDrive = $previousDrive
    if ($module) {
        Remove-Module -ModuleInfo $module
    }
}
