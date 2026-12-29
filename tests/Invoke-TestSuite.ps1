<#
.EXAMPLE
    pwsh -NoProfile -NonInteractive -File tests/Invoke-TestSuite.ps1 -Mode PrePush
    Run locally with PowerShell 7.7 before pushing. This synthetic check does
    not produce suite evidence or replace the final full Windows matrix.
#>
[CmdletBinding()]
param(
    [string]$RepositoryRoot,
    [string]$ExpectedVersion,
    [ValidateSet('Regression', 'Quality', 'All', 'PrePush')][string]$Mode = 'Regression',
    [ValidateSet('All', 'OpsGpoAuxiliary', 'Remaining',
        'OpsGpoAuxiliaryWithAssessment', 'RemainingWithoutAssessment',
        'RegressionOnly', 'DistributionAndQuality', 'UnitRegression', 'SmokeAndQuality',
        'CatalogAndQuality', 'DomainAndQuality', 'WorkerAndQuality', 'RecoveryAndQuality', 'AccountAndQuality',
        'AssessmentAndQuality', 'CoordinatorAndQuality', 'CombinedAndQuality')][string]$SuiteGroup = 'All',
    [string]$SelectedSuites,
    [switch]$ReportSuiteEvidence
)
$ErrorActionPreference = 'Stop'
if ($Mode -ne 'All' -and $SuiteGroup -ne 'All') {
    throw 'Suite grouping requires Mode All.'
}
if ($Mode -in 'Regression', 'PrePush' -and $ReportSuiteEvidence) {
    throw 'Suite evidence requires Mode All or Quality.'
}
if (($SuiteGroup -eq 'UnitRegression') -ne [bool]$SelectedSuites) {
    throw 'Only a draft unit regression accepts a nonempty affected suite list.'
}
if (-not $RepositoryRoot) {
    $RepositoryRoot = Split-Path -Parent $PSScriptRoot
}
$engine = (Get-Process -Id $PID).Path
Write-Host ('Test executable: ' + $engine)
$PSVersionTable | Format-List | Out-String | Write-Host
Write-Host ('64-bit process: ' + [Environment]::Is64BitProcess)
$runtime = if ('System.Runtime.InteropServices.RuntimeInformation' -as [type]) {
    [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
}
else {
    'CLR ' + [Environment]::Version
}
Write-Host ('Runtime: ' + $runtime)
if ($ReportSuiteEvidence) {
    Write-Host ('PILOT_CULTURE=' + [Globalization.CultureInfo]::CurrentCulture.Name)
    Write-Host ('PILOT_UI_CULTURE=' + [Globalization.CultureInfo]::CurrentUICulture.Name)
}
if ($ExpectedVersion) {
    if ($ExpectedVersion -eq '5.1') {
        if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or $PSVersionTable.PSEdition -ne 'Desktop') {
            throw 'Expected Windows PowerShell 5.1 Desktop'
        }
    }
    elseif ($PSVersionTable.PSVersion.ToString() -ne $ExpectedVersion -or $PSVersionTable.PSEdition -ne 'Core') {
        throw ('Expected PowerShell Core ' + $ExpectedVersion)
    }
    if (-not [Environment]::Is64BitProcess) {
        throw 'Expected a 64-bit test process'
    }
}

if ($Mode -eq 'PrePush') {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $runner = Join-Path $PSScriptRoot 'Invoke-OperationsTests.ps1'
    $lines = @(& $engine -NoLogo -NoProfile -NonInteractive -File $runner -RepositoryRoot $RepositoryRoot -PrePush)
    $result = $LASTEXITCODE
    $lines | Write-Host
    Write-Host ("PrePush elapsed {0} ms" -f $timer.ElapsedMilliseconds)
    if ($result -ne 0) { exit $result }
    if ($lines[-1] -cne 'PrePush operations passed=6 failed=0') {
        throw 'Missing successful completion of the six PrePush cases.'
    }
    return
}

$firstWindowsGroup = $SuiteGroup -in 'OpsGpoAuxiliary', 'OpsGpoAuxiliaryWithAssessment', 'RegressionOnly', 'UnitRegression'
if ($Mode -in 'Regression', 'All') {
    # Class/static state must not leak between independent suites.
    $suites = @(
        'Invoke-RegressionTests.ps1'
        'Invoke-ClassContractTests.ps1'
        'Invoke-NativeClassTests.ps1'
        'Invoke-SelfContainedTests.ps1'
        'Invoke-GpoReaderTests.ps1'
        'Invoke-PolicyAnalysisTests.ps1'
        'Invoke-DirectoryAnalysisTests.ps1'
        'Invoke-OperationsTests.ps1'
        'Invoke-AssessmentTests.ps1'
        'Invoke-HostAnalysisTests.ps1'
        'Invoke-AuxiliaryTests.ps1'
    )
    if ($SuiteGroup -eq 'UnitRegression') {
        # Select only built-in names in their original order. No paths from the event.
        $requested = $SelectedSuites.Split(',')
        $suites = $suites[0..3] + @($suites[4..($suites.Count - 1)] | Where-Object { $_ -cin $requested })
        if (($suites -join ',') -cne $SelectedSuites) { throw 'Invalid affected unit suites.' }
    }
    elseif ($Mode -eq 'All' -and $SuiteGroup -ne 'RegressionOnly') {
        # Keep the longest suite alongside Quality, which runs in its own child below.
        $suites = @('Invoke-PackagedDistributionTests.ps1') + $suites
        if ($SuiteGroup -like '*AndQuality') {
            $suites = @($suites[0])
        }
        elseif ($SuiteGroup -ne 'All') {
            $opsGpoAuxiliary = @(
                'Invoke-GpoReaderTests.ps1'
                'Invoke-OperationsTests.ps1'
                'Invoke-AuxiliaryTests.ps1'
            )
            if ($firstWindowsGroup) {
                $suites = @($suites | Where-Object { $_ -in $opsGpoAuxiliary })
                if ($SuiteGroup -eq 'OpsGpoAuxiliaryWithAssessment') {
                    $suites += 'Invoke-AssessmentTests.ps1'
                }
            }
            else {
                if ($SuiteGroup -eq 'RemainingWithoutAssessment') {
                    $opsGpoAuxiliary += 'Invoke-AssessmentTests.ps1'
                }
                $suites = @($suites | Where-Object { $_ -notin $opsGpoAuxiliary })
            }
        }
    }
    foreach ($suite in $suites) {
        Write-Host ('Running ' + $suite)
        if ($ReportSuiteEvidence) {
            Write-Host ('PILOT_SUITE_BEGIN ' + $suite)
            $suiteTimer = [Diagnostics.Stopwatch]::StartNew()
        }
        $options = @()
        if ($SuiteGroup -eq 'SmokeAndQuality') { $options += '-FastSmoke' }
        elseif ($SuiteGroup -like '*AndQuality' -and $SuiteGroup -ne 'DistributionAndQuality') {
            $options += @('-AffectedPackage', ($SuiteGroup -replace 'AndQuality$', ''))
        }
        & $engine -NoLogo -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot $suite) -RepositoryRoot $RepositoryRoot @options
        $suiteExit = $LASTEXITCODE
        if ($ReportSuiteEvidence) {
            $suiteTimer.Stop()
            Write-Host ('PILOT_SUITE_END {0} {1}' -f $suite, $suiteExit)
            if ($suiteExit -eq 0) {
                $elapsedMilliseconds = $suiteTimer.ElapsedMilliseconds.ToString(
                    [Globalization.CultureInfo]::InvariantCulture
                )
                Write-Host ('WINDOWS_SUITE_ELAPSED_MS {0} {1}' -f $suite, $elapsedMilliseconds)
            }
        }
        if ($suiteExit -ne 0) {
            exit $suiteExit
        }
    }
}
if ($Mode -eq 'All' -and -not $firstWindowsGroup) {
    # Pester and the module import also start with a fresh process.
    $arguments = @('-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-File',
        $PSCommandPath,
        '-RepositoryRoot',
        $RepositoryRoot,
        '-Mode',
        'Quality')
    # Windows PowerShell's native argument binding drops empty strings.
    if ($ExpectedVersion) {
        $arguments += @('-ExpectedVersion', $ExpectedVersion)
    }
    if ($ReportSuiteEvidence) {
        $arguments += '-ReportSuiteEvidence'
        Write-Host 'PILOT_SUITE_BEGIN Quality'
        $suiteTimer = [Diagnostics.Stopwatch]::StartNew()
    }
    & $engine @arguments
    $suiteExit = $LASTEXITCODE
    if ($ReportSuiteEvidence) {
        $suiteTimer.Stop()
        Write-Host ('PILOT_SUITE_END Quality {0}' -f $suiteExit)
        if ($suiteExit -eq 0) {
            $elapsedMilliseconds = $suiteTimer.ElapsedMilliseconds.ToString(
                [Globalization.CultureInfo]::InvariantCulture
            )
            Write-Host ('WINDOWS_SUITE_ELAPSED_MS Quality ' + $elapsedMilliseconds)
        }
    }
    exit $suiteExit
}
if ($Mode -eq 'Quality') {
    $dependencies = Import-PowerShellDataFile -LiteralPath (Join-Path $RepositoryRoot 'etc/DevelopmentDependencies.psd1')
    foreach ($name in @('Pester', 'PSScriptAnalyzer')) {
        $manifest = Join-Path $RepositoryRoot ('tools/modules/{0}/{1}/{0}.psd1' -f $name, $dependencies[$name])
        Import-Module $manifest -Force -ErrorAction Stop
    }
    Import-Module (Join-Path $RepositoryRoot 'ADEnvironment.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $result = Invoke-Pester -Path (Join-Path $PSScriptRoot 'Quality.Tests.ps1') -PassThru
    if ($result.FailedCount -or $result.FailedBlocksCount -or $result.PassedCount -lt 1) {
        exit 1
    }
    if ($ReportSuiteEvidence) {
        $tests = $result.Tests
        if ($result.FailedContainersCount -or $null -eq $tests -or -not $tests.Count -or
            $tests.Count -ne $result.TotalCount -or $tests.Count -ne $result.PassedCount) {
            throw 'The pilot requires every discovered Pester case to pass.'
        }

        $testNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($test in $tests) {
            $name = $test.Name
            if ($test.Result -cne 'Passed' -or $name -isnot [string] -or
                [string]::IsNullOrWhiteSpace($name) -or $name -match '[\r\n]' -or -not $testNames.Add($name)) {
                throw 'The pilot requires a unique nonempty name for each passing Pester case.'
            }
            Write-Host ('PILOT_PESTER_CASE ' + $name)
        }
    }

    # Resolve dependencies between project classes in the analyzer's scope.
    . (Join-Path $RepositoryRoot 'bin/ADAnalyzer.ps1')

    $rules = @('PSAvoidUsingInvokeExpression',
        'PSAvoidUsingPlainTextForPassword',
        'PSUsePSCredentialType',
        'PSAvoidUsingConvertToSecureStringWithPlainText')
    $diagnostics = @(Invoke-ScriptAnalyzer -Path (Join-Path $RepositoryRoot 'bin') -Recurse -IncludeRule $rules)
    $diagnostics | Format-Table -AutoSize
    Write-Host ('Static security diagnostics: ' + $diagnostics.Count)
    if ($diagnostics.Count) {
        exit 1
    }
}
