# Run the independent -File checks during the in-process cases on Desktop.
# Each suite owns its batch. Never share its caches or run a second suite.
function Start-ColdFixtureBatch([string]$Script, [string]$Root) {
    if ($PSVersionTable.PSEdition -ne 'Desktop') { return }
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    $null = New-Item -ItemType Directory -Path $scratch -ErrorAction Stop
    $child = $null
    try {
        $arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -RepositoryRoot "{1}" -ColdFixturesOnly' -f (
            $Script, ([IO.Path]::GetFullPath($Root) -replace '(\\+)$', '$1$1')
        )
        $start = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path, $arguments)
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.WorkingDirectory = (Get-Location).ProviderPath
        foreach ($key in 'TEMP','TMP','TMPDIR') { $start.EnvironmentVariables[$key] = $scratch }
        $start.EnvironmentVariables['PSModuleAnalysisCachePath'] = Join-Path $scratch 'analysis'
        $child = [Diagnostics.Process]::Start($start)
        [pscustomobject]@{
            Process = $child
            Output = $child.StandardOutput.ReadToEndAsync()
            Error = $child.StandardError.ReadToEndAsync()
            Scratch = $scratch
        }
    }
    catch {
        if ($child) {
            try {
                if (-not $child.HasExited) { $child.Kill() }
                $child.WaitForExit()
            }
            finally { $child.Dispose() }
        }
        [IO.Directory]::Delete($scratch, $true)
        throw
    }
}

function Join-ColdFixtureBatch($Batch, [int]$Expected) {
    $failures = [Collections.Generic.List[Exception]]::new()
    $settled = $false
    try {
        $Batch.Process.WaitForExit()
        $settled = $Batch.Process.HasExited
        $stdout = $Batch.Output.GetAwaiter().GetResult()
        $stderr = $Batch.Error.GetAwaiter().GetResult()
        if ($stderr) { [Console]::Error.Write($stderr) }
        $lines = @($stdout -split '\r?\n' | Where-Object { $_.Length })
        foreach ($line in $lines) {
            if ($line -cnotlike 'COLD_FIXTURES_FINISHED=*') { Write-Host $line }
        }
        # The collector emits one extra diagnostic in addition to the case verdict.
        $labels = @($lines | Where-Object { $_ -clike 'PASS *' -and $_ -cnotlike 'PASS assessment Ignore parity *' })
        if ($Batch.Process.ExitCode -ne 0 -or $stderr -or
            $labels.Count -ne $Expected -or @($labels | Sort-Object -Unique).Count -ne $Expected -or
            $lines[-1] -cne ('COLD_FIXTURES_FINISHED=' + $labels.Count) -or
            @($lines -clike 'COLD_FIXTURES_FINISHED=*').Count -ne 1 -or
            @($lines -clike 'FAIL *').Count) {
            throw "Cold fixture batch incomplete (expected $Expected, exit $($Batch.Process.ExitCode))."
        }
        $script:Passed += $labels.Count
    }
    catch { $failures.Add($_.Exception) }
    finally {
        try { $Batch.Process.Dispose() } catch { $failures.Add($_.Exception) }
        if ($settled) {
            try { [IO.Directory]::Delete($Batch.Scratch, $true) } catch { $failures.Add($_.Exception) }
        }
    }
    if ($failures.Count) {
        throw [AggregateException]::new('Cold fixture batch failed.', $failures.ToArray())
    }
}
