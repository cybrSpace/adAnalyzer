# This host adapter keeps credentials and command lookup outside the typed assessment engine.
function Initialize-ADAnalyzerAssessmentTypes {
    $ErrorActionPreference = 'Stop'
    # These are fixed local files. Keep provider discovery out of a fresh display process.
    $compile = @{
        LiteralPath = @(
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentEngine.cs')
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentCatalog.cs')
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentRules.cs')
            [IO.Path]::Combine($PSScriptRoot, 'DomainAssessment.cs')
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentEvidence.cs')
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentDocuments.cs')
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentProgress.cs')
            [IO.Path]::Combine($PSScriptRoot, 'AssessmentCoordinator.cs')
            [IO.Path]::Combine($PSScriptRoot, 'LocalFileAdmission.cs')
            [IO.Path]::Combine($PSScriptRoot, 'CheckpointProfile.cs')
            [IO.Path]::Combine($PSScriptRoot, 'ForegroundClient.cs')
        )
        ErrorAction = 'Stop'
    }

    # The same assembly can be visible to several runspaces, or precompiled on Desktop.
    # Identify it by ordered source bytes, independent of the extraction directory.
    $gate = [string]::Intern('ADAnalyzer.Assessment.Compile')
    $leases = [Collections.Generic.List[IO.FileStream]]::new()
    $stamp = $null
    $hash = [Security.Cryptography.SHA256]::Create()
    [Threading.Monitor]::Enter($gate)
    try {
        $parts = foreach ($path in $compile.LiteralPath) {
            $source = [IO.File]::OpenRead($path)
            $leases.Add($source)
            [BitConverter]::ToString($hash.ComputeHash($source))
        }
        $digest = $hash.ComputeHash([Text.Encoding]::ASCII.GetBytes(($parts -join '|')))
        $name = 'Generation_' + [BitConverter]::ToString($digest).Replace('-', '')
        $type = 'ADAnalyzer.Assessment.Analyzer' -as [type]
        if (-not $type) {
            # Include the stamp in the assembly itself. Keep the package read-only.
            $path = [IO.Path]::Combine([IO.Path]::GetTempPath(), ([guid]::NewGuid().ToString('N') + '.cs'))
            $text = "namespace ADAnalyzer.Assessment { internal static class $name {} }"
            $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $stamp = $path
            try {
                $bytes = [Text.Encoding]::ASCII.GetBytes($text)
                $file.Write($bytes, 0, $bytes.Length)
            }
            finally {
                $file.Dispose()
            }
            $leases.Add([IO.File]::OpenRead($stamp))
            if ([IO.File]::ReadAllText($stamp) -cne $text) {
                throw 'The assessment compiler input changed.'
            }
            $compile.LiteralPath += $stamp
            if ($PSVersionTable.PSEdition -eq 'Desktop') {
                $compile.ReferencedAssemblies = @(
                    'System.dll'
                    'System.Core.dll'
                    'System.Xml.dll'
                    'System.Runtime.Serialization.dll'
                    [Management.Automation.PowerShell].Assembly.Location
                )
            }
            Microsoft.PowerShell.Utility\Add-Type @compile
            $type = 'ADAnalyzer.Assessment.Analyzer' -as [type]
            if (-not $type -and $PSDefaultParameterValues['Add-Type:OutputAssembly']) {
                return
            }
        }
        if (-not $type -or -not $type.Assembly.GetType("ADAnalyzer.Assessment.$name", $false)) {
            throw 'The loaded ADAnalyzer engine does not match this package. Start a fresh PowerShell process.'
        }
    }
    finally {
        [Threading.Monitor]::Exit($gate)
        $hash.Dispose()
        foreach ($lease in $leases) { $lease.Dispose() }
        if ($stamp) { [IO.File]::Delete($stamp) }
    }
}

function Read-ADAnalyzerAccountEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IO.FileStream]$InputStream,
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$Sha256,
        [Parameter(Mandatory)][string]$ArtifactId,
        [Parameter(Mandatory)][string]$ArtifactVersion
    )

    Initialize-ADAnalyzerAssessmentTypes
    [ADAnalyzer.Assessment.Documents]::Read($InputStream, $SourcePath, $Sha256, $ArtifactId, $ArtifactVersion)
}

function Open-ADAnalyzerAccountEvidence {
    [CmdletBinding(DefaultParameterSetName = 'Recorded', PositionalBinding = $false)]
    param(
        [Parameter(Mandatory)][IO.FileStream]$InputStream,
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$Sha256,
        [Parameter(Mandatory)][string]$ArtifactId,
        [Parameter(Mandatory)][string]$ArtifactVersion,
        [Parameter(Mandatory, ParameterSetName = 'Reevaluate')]
        [System.Collections.IDictionary]$ApprovedProfile,
        [Parameter(Mandatory, ParameterSetName = 'Reevaluate')]
        [string]$ApprovedRuleVersion,
        [Parameter(Mandatory, ParameterSetName = 'Reevaluate')]
        [guid]$ApprovedSubject,
        [Parameter(Mandatory, ParameterSetName = 'Reevaluate')]
        [datetimeoffset]$ApprovedObservation,
        [Parameter(Mandatory, ParameterSetName = 'Reevaluate')]
        [object]$ApprovedReaderView,
        [Parameter(Mandatory, ParameterSetName = 'Reevaluate')]
        [object]$ApprovedTerminalCoverage
    )

    Initialize-ADAnalyzerAssessmentTypes
    if ($PSCmdlet.ParameterSetName -eq 'Recorded') {
        return [ADAnalyzer.Assessment.Documents]::Open(
            $InputStream, $SourcePath, $Sha256, $ArtifactId, $ArtifactVersion
        )
    }

    $typedProfile = [ADAnalyzer.Assessment.Profile]::new($ApprovedProfile)
    [ADAnalyzer.Assessment.Documents]::Open(
        $InputStream, $SourcePath, $Sha256, $ArtifactId, $ArtifactVersion,
        $typedProfile, $ApprovedRuleVersion, $ApprovedSubject, $ApprovedObservation,
        $ApprovedReaderView, $ApprovedTerminalCoverage
    )
}

function Read-ADAnalyzerAssessmentProfileFile {
    param([Parameter(Mandatory)][string]$Path)

    $windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $nativeRooted = if ($windows) {
        $Path -match '^[a-zA-Z]:[\\/][^:]+$'
    }
    else {
        $Path -match '^/(?!/)[^:]+$'
    }
    if (-not $nativeRooted) {
        throw 'ProfilePath must be an absolute local filesystem path.'
    }
    if ([IO.Path]::GetExtension($Path) -ine '.psd1') {
        throw 'ProfilePath must select a restricted .psd1 data file.'
    }

    $fullPath = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($fullPath)
    if ($windows -and [IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'ProfilePath must select a file on a local fixed drive.'
    }
    $component = $root
    foreach ($name in $fullPath.Substring($root.Length).Split([IO.Path]::DirectorySeparatorChar)) {
        $component = [IO.Path]::Combine($component, $name)
        $attributes = [IO.File]::GetAttributes($component)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'ProfilePath cannot traverse a symbolic link or reparse point.'
        }
    }
    if ($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::Device)) {
        throw 'ProfilePath must select an ordinary file.'
    }
    if ([IO.FileInfo]::new($fullPath).Length -eq 0) {
        throw 'ProfilePath must select a nonempty data file.'
    }

    # Pin the native FileSystem provider and preserve the platform's restricted data parser.
    Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath ('FileSystem::' + $fullPath) -ErrorAction Stop
}

function New-ADAnalyzerDomainProfile {
    [CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'Templates')]
    param(
        [Parameter(Mandatory)][string]$ProfileId,
        [Parameter(Mandatory)][string]$ScopeId,
        [Parameter(Mandatory)][string]$ReaderViewId,
        [Parameter(ParameterSetName = 'Templates')]
        [ValidateNotNullOrEmpty()][object[]]$Templates,
        [Parameter(ParameterSetName = 'Templates')]
        [object]$ManagedRotationDays,
        [Parameter(Mandatory, ParameterSetName = 'Catalog')]
        [ValidateNotNullOrEmpty()][string]$CatalogPath
    )

    Initialize-ADAnalyzerAssessmentTypes
    if ($PSBoundParameters.ContainsKey('CatalogPath')) {
        return [ADAnalyzer.Assessment.DomainProfile]::FromCatalog($ProfileId, $ScopeId, $ReaderViewId, $CatalogPath)
    }
    if (-not $PSBoundParameters.ContainsKey('Templates')) {
        # Use only the packaged parts. A missing part must not silently narrow the scan.
        $root = [IO.Path]::Combine([IO.Path]::GetDirectoryName($PSScriptRoot), 'profiles')
        $catalogs = [ordered]@{ HardeningPlaybook = 9; ResultantPolicy = 1 }
        $Templates = @(
            $legacy = [ADAnalyzer.Assessment.DomainProfile]::ReadTemplates(
                [IO.Path]::Combine($root, 'Catalog-ADEnvironment.json'))
            if ($legacy.Count -ne 86) { throw 'Incomplete packaged ADEnvironment catalog.' }
            $legacy
            foreach ($name in $catalogs.Keys) {
                for ($index = 1; $index -le $catalogs[$name]; $index++) {
                    $file = 'Catalog-{0}-{1:00}.psd1' -f $name, $index
                    $part = Read-ADAnalyzerAssessmentProfileFile -Path ([IO.Path]::Combine($root, $file))
                    if ($part.FormatVersion -ne 1 -or -not $part.Rules) {
                        throw "Invalid packaged catalog part: $file"
                    }
                    $part.Rules
                }
            }
        )
        if ($Templates.Count -ne 268) {
            throw 'Incomplete packaged rule catalog.'
        }
    }
    if ($PSBoundParameters.ContainsKey('ManagedRotationDays')) {
        if ($ManagedRotationDays -isnot [int] -or $ManagedRotationDays -le 0) {
            throw 'ManagedRotationDays requires a positive integer.'
        }
        $Templates = $Templates + [ADAnalyzer.Assessment.DomainProfile]::ManagedAccountChecks($ManagedRotationDays)
    }
    [ADAnalyzer.Assessment.DomainProfile]::Create($ProfileId, $ScopeId, $ReaderViewId, $Templates)
}

function New-ADAnalyzer {
    [CmdletBinding(DefaultParameterSetName = 'Dictionary', PositionalBinding = $false)]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Catalog')]
        [object]$CatalogProfile,

        [Parameter(Mandatory, ParameterSetName = 'Inventory')]
        [object]$InventorySelection,

        [Parameter(Mandatory, ParameterSetName = 'Inventory')]
        [scriptblock]$CurrentApproval,

        [Parameter(Mandatory, ParameterSetName = 'Inventory')]
        [scriptblock]$RecordSource,

        [Parameter(ParameterSetName = 'Inventory')]
        [Parameter(ParameterSetName = 'Worker')]
        [Parameter(ParameterSetName = 'Catalog')]
        [ValidateNotNull()]
        [object]$ApprovedInventory,

        [Parameter(ParameterSetName = 'Catalog')]
        [ValidateNotNull()]
        [scriptblock]$PageSource,

        [Parameter(ParameterSetName = 'Catalog')]
        [ValidateNotNull()]
        [scriptblock]$PopulationSource,

        [Parameter(ParameterSetName = 'Catalog')]
        [ValidateNotNull()]
        [object]$PopulationBindings,

        [Parameter(ParameterSetName = 'Catalog')]
        [Threading.CancellationToken]$PageCancellationToken = [Threading.CancellationToken]::None,

        [Parameter(Mandatory, ParameterSetName = 'Dictionary', Position = 0)]
        [System.Collections.IDictionary]$DirectoryProfile,

        [Parameter(Mandatory, ParameterSetName = 'File')]
        [string]$ProfilePath,

        [Parameter(ParameterSetName = 'Worker')]
        [object]$WorkerProfile,

        [Parameter(ParameterSetName = 'Worker')]
        [switch]$UseScanWorker,

        [Parameter(ParameterSetName = 'Dictionary')]
        [Parameter(ParameterSetName = 'File')]
        [ValidateNotNull()]
        [object]$DirectoryReadApproval
    )

    if ($PSCmdlet.ParameterSetName -eq 'Inventory') {
        if ([object]::ReferenceEquals($CurrentApproval, $RecordSource)) {
            throw 'Supply the current approval independently of the inventory observation.'
        }
        Initialize-ADAnalyzerAssessmentTypes
        return [ADAnalyzer.Assessment.InventoryReview]::new(
            $InventorySelection, $ApprovedInventory,
            [Func[ADAnalyzer.Assessment.InventoryRequest, object]]$CurrentApproval,
            [Func[ADAnalyzer.Assessment.InventoryRequest, object]]$RecordSource)
    }
    if ($PSCmdlet.ParameterSetName -eq 'Catalog') {
        Initialize-ADAnalyzerAssessmentTypes
        if ($PSBoundParameters.ContainsKey('ApprovedInventory')) {
            $CatalogProfile = [ADAnalyzer.Assessment.DomainProfile]::WithInventory($CatalogProfile, $ApprovedInventory)
        }
        if ($PSBoundParameters.ContainsKey('PopulationSource') -ne $PSBoundParameters.ContainsKey('PopulationBindings')) {
            throw 'Supply PopulationSource and PopulationBindings together.'
        }
        if ($PSBoundParameters.ContainsKey('PageSource')) {
            $read = [Func[ADAnalyzer.Assessment.CatalogPageRequest, ADAnalyzer.Assessment.CatalogPage]]$PageSource
            if ($PSBoundParameters.ContainsKey('PopulationSource')) {
                if ([object]::ReferenceEquals($PageSource, $PopulationSource)) {
                    throw 'The independent population source must be separate from the page reader.'
                }
                $issue = [Func[ADAnalyzer.Assessment.CatalogPopulationRequest, ADAnalyzer.Assessment.CatalogPopulation]]$PopulationSource
                return [ADAnalyzer.Assessment.CatalogAnalyzer]::new($CatalogProfile, $read, $PageCancellationToken, $issue, $PopulationBindings)
            }
            return [ADAnalyzer.Assessment.CatalogAnalyzer]::new($CatalogProfile, $read, $PageCancellationToken)
        }
        if ($PSBoundParameters.ContainsKey('PopulationSource')) {
            throw 'PopulationSource requires an explicit PageSource.'
        }
        if ($PSBoundParameters.ContainsKey('PageCancellationToken')) {
            throw 'PageCancellationToken requires an explicit PageSource.'
        }
        return [ADAnalyzer.Assessment.CatalogAnalyzer]::new($CatalogProfile)
    }
    if ($PSCmdlet.ParameterSetName -eq 'Worker') {
        if (-not $UseScanWorker -or -not $PSBoundParameters.ContainsKey('WorkerProfile')) {
            throw 'The packaged scan worker requires -UseScanWorker and -WorkerProfile.'
        }
        $owner = $ExecutionContext.SessionState.Module
        $modulePath = Join-Path $PSScriptRoot 'ADEnvironment.psm1'
        if ($null -eq $owner -or -not [string]::Equals($owner.Path, $modulePath, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'UseScanWorker requires the owning ADEnvironment package manifest.'
        }
        if ($env:ADPS_LoadDefaultDrive -cne '0') {
            throw 'Set ADPS_LoadDefaultDrive to 0 before using the packaged scan worker.'
        }
        Initialize-ADAnalyzerAssessmentTypes
        $configuration = if ($PSBoundParameters.ContainsKey('ApprovedInventory')) {
            [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($WorkerProfile, $ApprovedInventory)
        }
        else {
            [ADAnalyzer.Assessment.Profile]::FromWorkerProfile($WorkerProfile)
        }
        return New-ADAnalyzerAssessmentInstance -Configuration $configuration -UseScanWorker
    }
    if ($PSCmdlet.ParameterSetName -eq 'File') {
        $DirectoryProfile = Read-ADAnalyzerAssessmentProfileFile $ProfilePath
    }
    Initialize-ADAnalyzerAssessmentTypes

    $approval = $null
    if ($PSBoundParameters.ContainsKey('DirectoryReadApproval')) {
        $approval = [ADAnalyzer.Assessment.DirectoryReadApproval]::new($DirectoryReadApproval)
    }

    $configuration = [ADAnalyzer.Assessment.Profile]::new($DirectoryProfile)
    if ($null -ne $approval) {
        return New-ADAnalyzerAssessmentInstance -Configuration $configuration -ReadApproval $approval
    }
    New-ADAnalyzerAssessmentInstance -Configuration $configuration
}

function New-ADAnalyzerAccountReadPair {
    [CmdletBinding(PositionalBinding = $false)]
    param(
        [Parameter(Mandatory)][object]$DisabledProfile,
        [Parameter(Mandatory)][object]$NextLogonProfile,
        [Parameter(Mandatory)][object]$DirectoryReadApproval
    )

    Initialize-ADAnalyzerAssessmentTypes
    $approval = [ADAnalyzer.Assessment.AccountReadPairApproval]::new($DirectoryReadApproval)
    $reader = [Func[object, string]] {
        param($InputObject)
        if ($InputObject -is [pscredential]) {
            $InputObject.UserName
        }
    }
    $dispatch = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]] {
        param($Request, [pscredential]$Credential, $Response)
        Invoke-ADAnalyzerAuthorizedDirectoryRead -Request $Request -Credential $Credential -Response $Response
    }

    [ADAnalyzer.Assessment.AccountReadPair]::FromProfiles(
        $DisabledProfile, $NextLogonProfile, $reader, $approval, $dispatch
    )
}

function Write-ADAnalyzerWorkerInformation {
    [CmdletBinding()]
    param([Management.Automation.InformationRecord]$Record)

    $PSCmdlet.WriteInformation($Record)
}

function New-ADAnalyzerAssessmentInstance {
    [CmdletBinding(DefaultParameterSetName = 'Standard')]
    param(
        $Configuration,
        [Parameter(ParameterSetName = 'Standard')][switch]$UseScanWorker,
        [Parameter(Mandatory, ParameterSetName = 'Authorized')]$ReadApproval
    )

    $reader = [Func[object, string]] {
        param($InputObject)

        if ($InputObject -is [pscredential]) {
            $InputObject.UserName
        }
    }
    if ($null -ne $ReadApproval) {
        $dispatch = [Action[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryReadResponse]] {
            param($Request, [pscredential]$Credential, $Response)

            Invoke-ADAnalyzerAuthorizedDirectoryRead -Request $Request -Credential $Credential -Response $Response
        }
        return [ADAnalyzer.Assessment.Analyzer]::CreateAuthorizedReader($Configuration, $reader, $ReadApproval, $dispatch)
    }
    $identity = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.DirectoryIdentity]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerDirectoryIdentity -Request $Request -Credential $Credential
    }
    $users = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.UserPage]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerUserPage -Request $Request -Credential $Credential
    }
    $groups = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.GroupPage]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerGroupPage -Request $Request -Credential $Credential
    }
    $gpos = [Func[ADAnalyzer.Assessment.DirectoryRequest, object, ADAnalyzer.Assessment.GpoPage]] {
        param($Request, [pscredential]$Credential)

        Read-ADAnalyzerGpoPage -Request $Request -Credential $Credential
    }
    if ($UseScanWorker) {
        $manifest = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../ADEnvironment.psd1'))
        $observeCaller = [Action] { $null = $ExecutionContext.SessionState }
        $emit = [Action[string, string]] {
            param([string]$Stream, [string]$Message)

            switch ($Stream) {
                'Verbose' { Write-Verbose $Message }
                'Warning' { Write-Warning $Message }
                'Debug' { Write-Debug $Message }
            }
        }
        $emitInformation = [Action[Management.Automation.InformationRecord]] {
            param($Record)

            Write-ADAnalyzerWorkerInformation $Record
        }
        return [ADAnalyzer.Assessment.Analyzer]::CreatePackagedWorker(
            $Configuration, $reader, $identity, $users, $groups, $gpos, $manifest, $observeCaller, $emit, $emitInformation
        )
    }
    $population = [Func[ADAnalyzer.Assessment.CatalogPopulationRequest, ADAnalyzer.Assessment.CatalogPopulation]] {
        param($Request)

        Read-ADAnalyzerDomainPopulation -Request $Request
    }
    [ADAnalyzer.Assessment.Analyzer]::CreateWithInventoryReaders(
        $Configuration, $reader, $identity, $users, $groups, $gpos, $population
    )
}

function Read-ADAnalyzerDomainPopulation {
    param($Request)

    # The default directory adapter has no independent inventory authority.
    # A successful directory read must never certify its own population.
    return $null
}

function Get-ADAnalyzerDirectoryCommand {
    param([string]$Name, [switch]$AuthorizedReader)

    if ($AuthorizedReader) {
        # Native dispatch needs a separately qualified reader and operating profile.
        return
    }

    # The manifest loads the bundle. Looking up an imported cmdlet cannot auto-load RSAT or bind a default drive.
    $assembly = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../lib/Microsoft.ActiveDirectory.Management.dll'))
    $commands = @(
        Get-Command -Name $Name -CommandType Cmdlet -ListImported -All -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Module -and $_.Module.Path -and
                [string]::Equals([IO.Path]::GetFullPath($_.Module.Path), $assembly, [StringComparison]::OrdinalIgnoreCase)
            }
    )
    if ($commands.Count -eq 1) {
        $commands[0]
    }
}

function Invoke-ADAnalyzerAuthorizedDirectoryRead {
    param(
        [ADAnalyzer.Assessment.DirectoryRequest]$Request,
        [pscredential]$Credential,
        [ADAnalyzer.Assessment.DirectoryReadResponse]$Response
    )

    $identity = $Request.Operation -ceq 'ReadBoundDirectoryIdentity'
    $commandName = switch -CaseSensitive ($Request.Operation) {
        'ReadBoundDirectoryIdentity' { 'Get-ADRootDSE' }
        'ReadScopedUserPage' { 'Get-ADUser' }
        'ReadScopedComputerPage' { 'Get-ADComputer' }
        default { $null }
    }
    if ($null -eq $commandName) {
        $Response.MarkUnqualifiedTransport()
        return
    }
    $command = Get-ADAnalyzerDirectoryCommand -Name $commandName -AuthorizedReader
    if ($null -eq $command) {
        $Response.MarkUnqualifiedTransport()
        return
    }

    $arguments = @{
        Server = $Request.Server
        Credential = $Credential
        Properties = [string[]]@($Request.Properties)
        ErrorAction = 'Stop'
    }
    if (-not $identity) {
        $arguments.SearchBase = $Request.SearchBase
        $arguments.SearchScope = $Request.SearchScope
        $arguments.LDAPFilter = $Request.PopulationFilter
        $arguments.ResultPageSize = $Request.PageSize
        $arguments.ResultSetSize = $Request.PageSize
    }

    try {
        $reply = [Collections.Generic.List[object]]::new(1)
        if ($Response.CanDispatch()) {
            & $command @arguments | ForEach-Object {
                if ($Response.TryAcceptRow()) {
                    $reply.Add($_)
                }
            }
        }
        if ($reply.Count -eq 1 -and $Response.CanDispatch()) {
            # Read raw fields after the provider settles so a late failure discards the held row.
            $entry = $reply[0]
            if ($identity) {
                $Response.ObserveIdentity($entry.DnsHostName, $entry.DefaultNamingContext)
            }
            elseif ($Response.TryObserveAccountIdentity($entry.ObjectGUID) -and
                $Response.TryObserveAccountScope($entry.DistinguishedName)) {
                if ($Request.Properties.Contains('pwdLastSet')) {
                    $Response.ObserveAccountWithPasswordLastSetMember(
                        $entry.ObjectClass, $entry.ObjectCategory, $entry.UserAccountControl, $entry
                    )
                }
                else {
                    $Response.ObserveAccount($entry.ObjectClass, $entry.ObjectCategory, $entry.UserAccountControl)
                }
            }
        }
    }
    catch {
        $Response.MarkUnavailable($_.CategoryInfo.Category -eq 'PermissionDenied')
    }
}

function Open-ADAnalyzerPopulationSession {
    param([pscredential]$Credential)

    # No ambient transport qualifies the required paging and visibility contract.
    return $null
}

function Read-ADAnalyzerDirectoryIdentity {
    param($Request, [pscredential]$Credential)

    if ($Request.Operation -ceq 'ReadDomainDirectoryIdentity') {
        # Require a page-bearing provider before starting the Domain request.
        return [ADAnalyzer.Assessment.DirectoryIdentity]::new($null, $null, $false)
    }

    $command = Get-ADAnalyzerDirectoryCommand 'Get-ADRootDSE'
    if ($null -eq $command) {
        return [ADAnalyzer.Assessment.DirectoryIdentity]::new($null, $null, $false)
    }

    $arguments = @{
        Server = $Request.Server
        Credential = $Credential
        Properties = [string[]]@($Request.Properties)
        ErrorAction = 'Stop'
    }
    try {
        $response = [Collections.Generic.List[object]]::new(1)
        $multipleResponses = $false
        # Drain the command so a later failure still takes precedence over cardinality.
        & $command @arguments | ForEach-Object {
            if ($response.Count -eq 0) {
                $response.Add($_)
            }
            else {
                $multipleResponses = $true
            }
        }
        if ($response.Count -eq 1 -and -not $multipleResponses) {
            return [ADAnalyzer.Assessment.DirectoryIdentity]::new(
                $response[0].DnsHostName, $response[0].DefaultNamingContext, $true
            )
        }
    }
    catch {
        # The typed result records an unavailable identity without exposing diagnostic values.
        Write-Verbose 'The selected directory identity could not be read.'
    }
    [ADAnalyzer.Assessment.DirectoryIdentity]::new($null, $null, $false)
}

function Read-ADAnalyzerUserPage {
    param($Request, [pscredential]$Credential)

    if ($Request.Operation -cin 'ReadDomainUserPage', 'ReadDomainComputerPage') {
        # The native commands cannot supply bounded continuation or reader-view evidence.
        return $Request.RefuseDomainPage($false)
    }

    $command = Get-ADAnalyzerDirectoryCommand 'Get-ADUser'
    if ($null -eq $command) {
        return [ADAnalyzer.Assessment.UserPage]::new($null, $false, $false, $false, [datetimeoffset]::UtcNow)
    }

    $arguments = @{
        Server = $Request.Server
        Credential = $Credential
        SearchBase = $Request.SearchBase
        SearchScope = $Request.SearchScope
        LDAPFilter = $Request.PopulationFilter
        Properties = [string[]]@($Request.Properties)
        ResultPageSize = $Request.PageSize
        ResultSetSize = $Request.PageSize
        ErrorAction = 'Stop'
    }
    try {
        $readPasswordLastSet = $arguments.Properties -ccontains 'pwdLastSet'
        $response = [Collections.Generic.List[object]]::new($Request.PageSize)
        $pageLimitExceeded = $false
        # Keep only the authorized prefix. Let the provider finish before reading any fields.
        & $command @arguments | ForEach-Object {
            if ($response.Count -lt $Request.PageSize) {
                $response.Add($_)
            }
            else {
                $pageLimitExceeded = $true
            }
        }
        $rows = @(
            foreach ($entry in $response) {
                $guid = $entry.ObjectGUID
                $dn = $entry.DistinguishedName
                $classes = [string[]]@($entry.ObjectClass)
                $category = $entry.ObjectCategory
                $control = $entry.UserAccountControl
                $passwordLastSet = $null
                if ($readPasswordLastSet) {
                    $attribute = $entry.PSObject.Properties['pwdLastSet']
                    if ($null -ne $attribute) {
                        $passwordLastSet = $attribute.Value
                    }
                }
                [ADAnalyzer.Assessment.UserRecord]::new($guid, $dn, $classes, $category, $control, $passwordLastSet)
            }
            if ($pageLimitExceeded) {
                # The typed collector checks cardinality before evaluation and discards the page.
                $null
            }
        )
        # The cmdlet exposes neither verified reader visibility nor terminal-page evidence.
        return [ADAnalyzer.Assessment.UserPage]::new(
            $rows, $true, $false, $false, [datetimeoffset]::UtcNow
        )
    }
    catch {
        $reason = if ($_.CategoryInfo.Category -eq 'PermissionDenied') {
            'DirectoryReadDenied'
        }
        else {
            'DirectoryReadUnavailable'
        }
        [ADAnalyzer.Assessment.UserPage]::new($null, $false, $false, $false, [datetimeoffset]::UtcNow, $reason)
    }
}


function Read-ADAnalyzerGroupPage {
    param($Request, [pscredential]$Credential)

    # A native Group inventory needs a provider that binds continuation and reader visibility.
    return $Request.RefuseGroupPage($false)
}

function Read-ADAnalyzerGpoPage {
    param($Request, [pscredential]$Credential)

    # The legacy catalogue has different link and source scope and cannot attest these pages.
    return $Request.RefuseGpoPage($false)
}
