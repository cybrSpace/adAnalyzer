[CmdletBinding()]
param(
    [string]$RepositoryRoot,
    [ValidateSet('NullSuccess', 'Missing', 'Denied', 'Unexpected', 'Native', 'MockedBatch')]
    [string]$Mode = 'NullSuccess',
    [ValidateSet('NullSuccess', 'Missing', 'Denied', 'Unexpected')]
    [string[]]$MockedOrder = @('NullSuccess', 'Missing', 'Denied', 'Unexpected')
)

$ErrorActionPreference = 'Stop'
if (-not $RepositoryRoot) {
    $RepositoryRoot = Split-Path -Parent $PSScriptRoot
}
. (Join-Path $RepositoryRoot 'bin/ADGpo.ps1')
function Assert-Equal($Expected, $Actual) {
    if ($Expected -cne $Actual) {
        throw "Expected [$Expected], got [$Actual]"
    }
}

function New-PathPolicy([string]$Root, [string]$Side) {
    $path = Join-Path $Root ($Side + '/Microsoft/Windows NT/SecEdit/GptTmpl.inf')
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    [IO.File]::WriteAllText($path, "[System Access]`nMinimumPasswordLength=12", [Text.Encoding]::Unicode)
}

if ($Mode -ne 'Native') {
    function Get-Item {
        [CmdletBinding()]
        param([string]$LiteralPath, [switch]$Force)
        if ($LiteralPath -eq $script:ReaderPathProbe.MissingPath) {
            $script:ReaderPathProbe.MissingLookups++
            Assert-Equal 'Stop' ([string]$PSBoundParameters.ErrorAction)
            switch ($script:ReaderPathProbe.Mode) {
                'NullSuccess' {
                    return
                }
                'Missing' {
                    throw [Management.Automation.ItemNotFoundException]::new('Fixture missing side')
                }
                'Denied' {
                    throw [UnauthorizedAccessException]::new('Fixture denied side')
                }
                'Unexpected' {
                    throw [IO.IOException]::new('Fixture unexpected lookup failure')
                }
            }
        }
        & $script:ReaderPathProbe.GetItem @PSBoundParameters
    }

    function Get-ChildItem {
        [CmdletBinding()]
        param([string]$LiteralPath, [switch]$Recurse, [switch]$File, [switch]$Force)
        if ($LiteralPath -eq $script:ReaderPathProbe.MissingPath) {
            $script:ReaderPathProbe.MissingEnumerations++
            throw 'The reader enumerated an absent policy side.'
        }
        & $script:ReaderPathProbe.GetChildItem @PSBoundParameters
    }
}

function Invoke-ReaderPathCase([string]$CaseMode) {
    $temporary = Join-Path ([IO.Path]::GetTempPath()) ('ad-reader-path-' + [guid]::NewGuid().ToString('N'))
    $script:ReaderPathProbe = @{
        Mode = $CaseMode
        MissingPath = ''
        MissingLookups = 0
        MissingEnumerations = 0
        GetItem = Get-Command Microsoft.PowerShell.Management\Get-Item
        GetChildItem = Get-Command Microsoft.PowerShell.Management\Get-ChildItem
    }

    try {
        $root = Join-Path $temporary ('policy [literal] ' + [char]0x00E9)
        New-PathPolicy $root 'Machine'
        $script:ReaderPathProbe.MissingPath = Join-Path $root 'User'
        foreach ($preference in @('Continue', 'Stop')) {
            $ErrorActionPreference = $preference
            $rows = [Collections.Generic.List[object]]::new()
            $caught = $null
            try {
                Read-ADAnalyzerGpo -Path $root | ForEach-Object { $rows.Add($_) }
            }
            catch {
                $caught = $_
            }
            if ($CaseMode -in 'Denied', 'Unexpected') {
                Assert-Equal 0 $rows.Count
                Assert-Equal $false ($null -eq $caught)
                $expectedType = if ($CaseMode -eq 'Denied') {
                    'System.UnauthorizedAccessException'
                }
                else {
                    'System.IO.IOException'
                }
                Assert-Equal $expectedType $caught.Exception.GetBaseException().GetType().FullName
            }
            else {
                if ($null -ne $caught) {
                    throw $caught
                }
                Assert-Equal 1 $rows.Count
                Assert-Equal 1 $rows[0].SecuritySettings.Count
                Assert-Equal 12 $rows[0].SecuritySettings[0].Value
                Assert-Equal 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf' $rows[0].SecuritySettings[0].Source
            }
        }
        Assert-Equal 0 $script:ReaderPathProbe.MissingEnumerations
        if ($CaseMode -eq 'Native') {
            $userRoot = Join-Path $temporary ('user [literal] ' + [char]0x00E9)
            New-PathPolicy $userRoot 'User'
            $result = Read-ADAnalyzerGpo -Path $userRoot
            Assert-Equal 1 $result.SecuritySettings.Count
            Assert-Equal 'User' $result.SecuritySettings[0].Scope
            Assert-Equal 'User/Microsoft/Windows NT/SecEdit/GptTmpl.inf' $result.SecuritySettings[0].Source
        }
        else {
            Assert-Equal 2 $script:ReaderPathProbe.MissingLookups
        }
    }
    finally {
        Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Variable -Name ReaderPathProbe -Scope Script
    }
    Write-Output ('PASS reader side path ' + $CaseMode)
}

if ($Mode -eq 'MockedBatch') {
    $requiredModes = @('NullSuccess', 'Missing', 'Denied', 'Unexpected')
    foreach ($requiredMode in $requiredModes) {
        if ($MockedOrder.Count -ne $requiredModes.Count -or $MockedOrder -notcontains $requiredMode) {
            throw 'The mocked reader batch requires every case exactly once.'
        }
    }
    foreach ($mockedMode in $MockedOrder) {
        Invoke-ReaderPathCase $mockedMode
    }
}
else {
    Invoke-ReaderPathCase $Mode
}
