# Private package file I/O. Callers serialize and approve writes before invoking it.
function Test-ADAnalyzerMacFileAlias {
    param(
        [string]$Source,
        [string]$Destination
    )

    if ($PSVersionTable.PSEdition -ne 'Core' -or -not $IsMacOS) {
        return $false
    }

    if (-not ('ADAnalyzer.MacFileIdentity' -as [type])) {
        $null = Microsoft.PowerShell.Utility\Add-Type -TypeDefinition (
            "#define ADANALYZER_FILE_IDENTITY`n" + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RuntimeSupport.cs'))
        ) -ErrorAction Stop
    }
    return [ADAnalyzer.MacFileIdentity]::IsSameEntry($Source, $Destination)
}

function Test-ADAnalyzerSavedReportParentAlias {
    param(
        [string]$Source,
        [string]$Destination
    )

    $windows = [IO.Path]::DirectorySeparatorChar -eq [char]92
    if (-not $windows -and -not $IsMacOS) {
        return $false
    }

    try {
        $name = [IO.Path]::GetFileName($Source)
        $destinationName = [IO.Path]::GetFileName($Destination)
        if (-not $name -or -not $name.Equals($destinationName, [StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
        $sourceParent = [IO.Path]::GetDirectoryName($Source)
        $destinationParent = [IO.Path]::GetDirectoryName($Destination)
    }
    catch [ArgumentException], [NotSupportedException], [IO.PathTooLongException] {
        # The normal writer owns invalid destination diagnostics.
        return $false
    }
    if (-not $sourceParent -or -not $destinationParent -or
        $sourceParent.Equals($destinationParent, [StringComparison]::Ordinal)) {
        return $false
    }

    # Windows uses the same case comparison here as for the full destination path.
    if (-not ('ADAnalyzer.WindowsDirectoryIdentity' -as [type])) {
        $null = Microsoft.PowerShell.Utility\Add-Type -TypeDefinition (
            "#define ADANALYZER_FILE_IDENTITY`n" + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RuntimeSupport.cs'))
        ) -ErrorAction Stop
    }
    if ($windows) {
        return [ADAnalyzer.WindowsDirectoryIdentity]::IsSameDirectory($sourceParent, $destinationParent)
    }
    if (-not [ADAnalyzer.MacFileIdentity]::IsSameDirectory($sourceParent, $destinationParent)) {
        return $false
    }
    if ($name.Equals($destinationName, [StringComparison]::Ordinal)) {
        return $true
    }
    if (-not [ADAnalyzer.MacFileIdentity]::IsSameEntry($Source, $Destination)) {
        return $false
    }

    # Two case-distinct hard links can share an inode on a case-sensitive Mac volume.
    # Only allow replacement if both literal names exist in the shared directory.
    $foundSource = $false
    $foundDestination = $false
    foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($sourceParent)) {
        $leaf = [IO.Path]::GetFileName($entry)
        $foundSource = $foundSource -or $leaf.Equals($name, [StringComparison]::Ordinal)
        $foundDestination = $foundDestination -or $leaf.Equals($destinationName, [StringComparison]::Ordinal)
        if ($foundSource -and $foundDestination) {
            return $false
        }
    }
    return $true
}

function Get-ADAnalyzerJsonReadParameters {
    param([string]$Path)

    $parameters = @{
        LiteralPath = $Path
        Raw = $true
        ErrorAction = 'Stop'
    }
    if ($PSVersionTable.PSVersion.Major -le 5) {
        $parameters.Encoding = 'Byte'
    }
    else {
        $parameters.AsByteStream = $true
    }
    return $parameters
}

function Get-ADAnalyzerJsonReadDefaults {
    $defaults = $PSDefaultParameterValues
    if ($PSVersionTable.PSVersion.Major -le 5 -or $null -eq $defaults) {
        return $defaults
    }

    # The previous explicit UTF-8 parameter overrode ambient encoding defaults.
    # Keep Core's byte reader independent of them while preserving other defaults.
    $readDefaults = $null
    foreach ($key in $defaults.Keys) {
        $parts = $key -split ':', 2
        if ($parts.Count -eq 2 -and 'Encoding' -like $parts[1].Trim()) {
            if ($null -eq $readDefaults) {
                $readDefaults = [Management.Automation.DefaultParameterDictionary]::new($defaults)
            }
            $readDefaults.Remove($key)
        }
    }
    if ($null -ne $readDefaults) {
        return $readDefaults
    }
    return $defaults
}

function ConvertTo-ADAnalyzerJsonText {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)][byte[]]$Bytes)

    process {
        if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
            return
        }
        # A CLR decoder remains valid when another Windows PowerShell runspace
        # dot-sources these file helpers and is later disposed.
        if (-not ('ADAnalyzer.JsonTextDecoder' -as [type])) {
            $null = Microsoft.PowerShell.Utility\Add-Type -TypeDefinition (
                "#define ADANALYZER_JSON_TEXT`n" + [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'RuntimeSupport.cs'))
            ) -ErrorAction Stop
        }
        $text = [ADAnalyzer.JsonTextDecoder]::Decode($Bytes)
        if ($text.Length -gt 0) {
            return $text
        }
    }
}

class ADAnalyzerDocumentAdmission {
    [hashtable] GetJsonParserParameters([int]$RuntimeMajor) {
        $parameters = @{
            ErrorAction = 'Stop'
        }

        # Windows PowerShell already passes a decoded array as one object.
        if ($RuntimeMajor -ge 7) {
            $parameters.NoEnumerate = $true
        }

        return $parameters
    }

    [bool] PrepareRecord([hashtable]$Document) {
        $value = $Document.Value
        if ($value -is [array] -and $value.Rank -eq 1 -and $value.Length -eq 1) {
            $value = $value.GetValue($value.GetLowerBound(0))
            $Document.Value = $value
        }

        return -not (
            $null -eq $value -or
            $value -is [ValueType] -or
            $value -is [string] -or
            ($value -is [Collections.IEnumerable] -and $value -isnot [Collections.IDictionary])
        )
    }

    [bool] IsSupportedVersion([string]$Version) {
        return ($Version -match '^1(?:\.|$)')
    }
}

function New-ADAnalyzerDocumentAdmission {
    # Resolve the type here so classes in separately parsed scripts can use it.
    return [ADAnalyzerDocumentAdmission]::new()
}

function Test-ADAnalyzerDocumentRecord {
    param([hashtable]$Document)

    return (New-ADAnalyzerDocumentAdmission).PrepareRecord($Document)
}

function Get-ADAnalyzerDocumentSchemaVersion {
    param([object]$Document)

    if ($Document -is [Collections.IDictionary]) {
        if (([Collections.IDictionary]$Document).Contains('SchemaVersion')) {
            return $Document['SchemaVersion']
        }
        return $null
    }
    $property = $Document.PSObject.Properties['SchemaVersion']
    if ($null -ne $property) {
        return $property.Value
    }
    return $null
}

function Test-ADAnalyzerDocumentSchemaVersion {
    param([string]$Version)

    return (New-ADAnalyzerDocumentAdmission).IsSupportedVersion($Version)
}

function Read-ADAnalyzerSavedComparisonReference {
    param([Parameter(Mandatory)][string]$Path)

    $fullPath = Resolve-ADAnalyzerFilePath $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw 'Assessment file does not exist'
    }
    $admission = New-ADAnalyzerDocumentAdmission
    $jsonParameters = $admission.GetJsonParserParameters($PSVersionTable.PSVersion.Major)
    $readParameters = Get-ADAnalyzerJsonReadParameters $fullPath
    $PSDefaultParameterValues = Get-ADAnalyzerJsonReadDefaults
    $value = Microsoft.PowerShell.Management\Get-Content @readParameters |
        ConvertTo-ADAnalyzerJsonText |
        ConvertFrom-Json @jsonParameters

    $document = @{
        Value = $value
    }
    if (-not $admission.PrepareRecord($document)) {
        throw 'Assessment must be a structured object or JSON file'
    }

    $version = Get-ADAnalyzerDocumentSchemaVersion $document.Value
    if ($null -ne $version -and -not $admission.IsSupportedVersion([string]$version)) {
        throw 'Unsupported Assessment SchemaVersion'
    }
    return [pscustomobject]@{
        Path = $fullPath
        Assessment = $document.Value
    }
}

function Resolve-ADAnalyzerFilePath {
    param([Parameter(Mandatory)][string]$Path)
    $provider = $null
    $drive = $null
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') {
        throw 'Report paths must use the FileSystem provider'
    }
    return $full
}

function Write-ADAnalyzerFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content,
        [switch]$RequireExisting,
        [switch]$CreateOnly

    )
    if ($RequireExisting -and $CreateOnly) {
        throw [ArgumentException]::new('CreateOnly requires a new destination.')
    }
    $full = Resolve-ADAnalyzerFilePath $Path
    if ($CreateOnly -and [IO.File]::Exists($full)) {
        throw [IO.IOException]::new('The report destination already exists.')
    }
    $directory = [IO.Path]::GetDirectoryName($full)
    if (-not [IO.Directory]::Exists($directory)) {
        if ($RequireExisting) {
            throw 'Journal file does not exist'
        }
        $null = [IO.Directory]::CreateDirectory($directory)
    }
    $temporary = Join-Path $directory ('.ad-analyzer-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $stream = $null
    $writer = $null
    $ownsTemporary = $false
    $failed = $false
    try {
        $stream = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $ownsTemporary = $true
        # A BOM keeps non-ASCII snapshots readable with Windows PowerShell 5.1 defaults.
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($true))
        $writer.Write($Content)
        $writer.Flush()
        $stream.Flush($true)
        $writer.Dispose()
        $writer = $null
        $stream.Dispose()
        $stream = $null
        if ($CreateOnly) {
            try {
                [IO.File]::Move($temporary, $full)
            }
            catch [IO.IOException] {
                $cause = $_.Exception.GetBaseException()
                # Windows reports file-exists HRESULTs. Unix .NET can expose EEXIST directly.
                $exists = $cause.HResult -in 0x80070050, 0x800700B7 -or
                    ([IO.Path]::DirectorySeparatorChar -eq '/' -and $cause.HResult -eq 17)
                if ($exists) {
                    throw [IO.IOException]::new('The report destination already exists.', $cause)
                }
                throw
            }
        }
        elseif ($RequireExisting -or [IO.File]::Exists($full)) {
            # NullString passes an actual null backup path through PowerShell's method binder.
            [IO.File]::Replace($temporary, $full, [Management.Automation.Language.NullString]::Value)
        }
        else {
            [IO.File]::Move($temporary, $full)
        }
        $ownsTemporary = $false
    }
    catch {
        $failed = $true
        throw
    }
    finally {
        foreach ($resource in @($writer, $stream)) {
            if ($null -ne $resource) {
                try {
                    $resource.Dispose()
                }
                catch {
                    if (-not $failed) {
                        throw
                    }
                }
            }
        }
        if ($ownsTemporary -and [IO.File]::Exists($temporary)) {
            try {
                [IO.File]::Delete($temporary)
            }
            catch {
                if (-not $failed) {
                    throw
                }
                Write-Warning 'Unable to remove a staged report file after a failed write.' -WarningAction Continue
            }
        }
    }
    return $full
}
