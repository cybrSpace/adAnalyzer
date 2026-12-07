[CmdletBinding()]
param([Parameter(Mandatory)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $RepositoryRoot 'bin/ADFile.ps1')

$fixtureDirectory = Join-Path ([IO.Path]::GetTempPath()) ('adanalyzer-reference-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($fixtureDirectory)
$null = [IO.Directory]::CreateDirectory((Join-Path $fixtureDirectory 'nested'))

$fixturePath = [IO.Path]::Combine($fixtureDirectory, 'literal [snapshot].json')
$relativePath = @('.', 'nested', '..', 'literal [snapshot].json') -join [IO.Path]::DirectorySeparatorChar
$encoding = [Text.UTF8Encoding]::new($false)
$shapeError = 'Assessment must be a structured object or JSON file'
$versionError = 'Unsupported Assessment SchemaVersion'
$script:passed = 0

function Assert-Reference([bool]$Condition, [string]$Name, [string]$Message) {
    if (-not $Condition) {
        throw "Saved reference case '$Name': $Message"
    }
}

function Test-SavedReference {
    param(
        [string]$Name,
        [string]$Json,
        [string]$ExpectedLabel,
        [string]$ExpectedError,
        [switch]$SchemaArray
    )

    $original = [Convert]::ToBase64String($encoding.GetBytes($Json))
    [IO.File]::WriteAllText($fixturePath, $Json, $encoding)
    if ($SchemaArray) {
        # Evaluate native array output on this runtime without invoking the source reader.
        $nativeRecord = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $Json
        $observedVersion = $nativeRecord.SchemaVersion | ForEach-Object { $_ }
        if ($null -ne $observedVersion) {
            $versionText = [string]$observedVersion
            if ($versionText -cne '1' -and -not $versionText.StartsWith('1.', [StringComparison]::Ordinal)) {
                $ExpectedError = $versionError
            }
        }
    }

    $failure = $null
    $results = [Collections.Generic.List[object]]::new()
    try {
        Read-ADAnalyzerSavedComparisonReference -Path $relativePath | ForEach-Object {
            $results.Add($_)
        }
    }
    catch {
        $failure = $_
    }

    if ($ExpectedError) {
        Assert-Reference ($null -ne $failure -and $results.Count -eq 0) $Name 'Expected termination without a result.'
        Assert-Reference ($failure.Exception.GetBaseException().Message -ceq $ExpectedError) $Name 'Admission error changed.'
    }
    else {
        Assert-Reference ($null -eq $failure -and $results.Count -eq 1) $Name 'Expected one admitted reference.'
        $result = $results[0]
        $members = @($result.PSObject.Properties | ForEach-Object { $_.Name })
        Assert-Reference (($members -join ',') -ceq 'Path,Assessment') $Name 'Reference envelope changed.'
        Assert-Reference ($result.Path -is [string] -and $result.Path -ceq $fixturePath) $Name 'Expected the normalized literal path.'
        Assert-Reference ($result.Assessment -is [pscustomobject] -and $result.Assessment.Label -ceq $ExpectedLabel) $Name 'Expected the typed record and label.'
        if ($SchemaArray) {
            $returnedVersion = $result.Assessment.SchemaVersion
            $nativeVersion = $nativeRecord.SchemaVersion
            Assert-Reference (
                $returnedVersion -is [array] -and
                $nativeVersion -is [array] -and
                $returnedVersion.GetType() -eq $nativeVersion.GetType() -and
                $returnedVersion.Count -eq $nativeVersion.Count -and
                ($returnedVersion -join '|') -ceq ($nativeVersion -join '|')
            ) $Name 'The admitted schema observation changed type, shape, or values.'
        }
    }

    $after = [Convert]::ToBase64String([IO.File]::ReadAllBytes($fixturePath))
    Assert-Reference ($original -ceq $after) $Name 'Read changed the selected file bytes.'
    $script:passed++
}

Push-Location -LiteralPath $fixtureDirectory
try {
    Test-SavedReference 'schema optional' '{"Label":"legacy"}' 'legacy'
    Test-SavedReference 'schema explicitly null' '{"SchemaVersion":null,"Label":"null version"}' 'null version'
    Test-SavedReference 'supported numeric schema' '{"SchemaVersion":1,"Label":"numeric"}' 'numeric'
    Test-SavedReference 'singleton root, supported dotted schema' '[{"SchemaVersion":"1.2","Label":"singleton"}]' 'singleton'
    Test-SavedReference 'unsupported version' '{"SchemaVersion":2,"Label":"fixture"}' -ExpectedError $versionError

    Test-SavedReference 'empty schema array' '{"SchemaVersion":[],"Label":"array"}' 'array' -SchemaArray
    Test-SavedReference 'bare singleton schema array' '{"SchemaVersion":[1],"Label":"array"}' 'array' -SchemaArray
    Test-SavedReference 'bare schema array with tail' '{"SchemaVersion":[1,2],"Label":"array"}' 'array' -SchemaArray
    Test-SavedReference 'dotted schema array with tail' '{"SchemaVersion":["1.2",2],"Label":"array"}' 'array' -SchemaArray

    Test-SavedReference 'scalar root' '42' -ExpectedError $shapeError
    Test-SavedReference 'null root' 'null' -ExpectedError $shapeError
    Test-SavedReference 'empty root array' '[]' -ExpectedError $shapeError
    Test-SavedReference 'multiple root records' '[{"Label":"first"},{"Label":"second"}]' -ExpectedError $shapeError

    $missing = [IO.Path]::Combine($fixtureDirectory, 'missing [snapshot].json')
    $failure = $null
    try {
        $null = Read-ADAnalyzerSavedComparisonReference -Path $missing
    }
    catch {
        $failure = $_
    }
    Assert-Reference (
        $null -ne $failure -and
        $failure.Exception.GetBaseException().Message -ceq 'Assessment file does not exist'
    ) 'missing file' 'Missing-file diagnostic changed.'
    Assert-Reference (-not [IO.File]::Exists($missing)) 'missing file' 'Read created the selected file.'
    $script:passed++
}
finally {
    Pop-Location
    [IO.Directory]::Delete($fixtureDirectory, $true)
}

'PASS early saved reference ' + $script:passed
