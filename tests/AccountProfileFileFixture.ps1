function Invoke-AccountProfileFileFixture {
    param(
        $CommandScope,
        [hashtable]$Fixture,
        [string[]]$ForbiddenNames,
        [string]$RepositoryRoot
    )

    $install = {
        param($Fixture, [string[]]$ForbiddenNames)

        $script:AssessmentFixtureState = $Fixture
        function script:Stop-ProfileFixtureProvider {
            $script:AssessmentFixtureState.AmbientAttempts.Add([string]$MyInvocation.InvocationName)
            throw 'The profile fixture refused a provider attempt.'
        }
        function script:Get-ADAnalyzerDirectoryCommand([string]$Name) {
            $script:AssessmentFixtureState.AmbientAttempts.Add($Name)
            throw 'The profile fixture refused a directory command lookup.'
        }
        foreach ($name in $ForbiddenNames) {
            Set-Alias -Name $name -Value Stop-ProfileFixtureProvider -Scope Script -Force
        }
        try { $null = Get-ADAnalyzerDirectoryCommand 'FixtureCalibration' } catch { }
    }
    if ($null -ne $CommandScope) {
        & $CommandScope $install $Fixture $ForbiddenNames
    }
    else {
        . $install $Fixture $ForbiddenNames
    }
    Assert-AccountFixture (($Fixture.AmbientAttempts -join '|') -ceq 'FixtureCalibration') (
        'The profile fixture did not record a caught lookup in the active host.'
    )
    $Fixture.AmbientAttempts.Clear()
    Assert-AccountFixture ($null -eq ('ADAnalyzer.Assessment.Analyzer' -as [type])) (
        'The file entry must start before the typed assessment is loaded.'
    )

    $windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $roots = @([IO.Path]::GetTempPath())
    if ($windows) {
        $roots += $env:RUNNER_TEMP, $env:LOCALAPPDATA
    }

    $parent = $null
    :selectRoot foreach ($candidate in $roots) {
        if (-not $candidate -or ($windows -and $candidate -notmatch '^[A-Z]:[\\/]')) {
            continue
        }

        $temp = [IO.Path]::GetFullPath($candidate)
        $rootPath = [IO.Path]::GetPathRoot($temp)
        if ($windows -and [IO.DriveInfo]::new($rootPath).DriveType -ne [IO.DriveType]::Fixed) {
            continue
        }

        foreach ($part in $temp.Substring($rootPath.Length).Split([IO.Path]::DirectorySeparatorChar)) {
            if (-not $part) {
                continue
            }

            $directory = [IO.DirectoryInfo]::new([IO.Path]::Combine($rootPath, $part))
            if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                if ($windows) {
                    continue selectRoot
                }
                # macOS temporary directories can have linked ancestors.
                $directory = $directory.ResolveLinkTarget($true)
            }
            if (-not $directory.Exists) {
                continue selectRoot
            }
            $rootPath = $directory.FullName
        }

        $parent = $rootPath
        break
    }
    if (-not $parent) {
        throw 'The profile fixture requires a local temporary directory with a physical path.'
    }

    $root = [IO.Path]::Combine($parent, 'account-profile-fixture-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($root)
    $encoding = [Text.UTF8Encoding]::new($false)
    $definition = @'
@{
    ProfileId = 'profile-fixture-a/v1'
    CheckId = 'check-account-fixture'
    DirectoryAuthority = 'directory-fixture-a'
    NamingContext = 'DC=fixture,DC=invalid'
    SourceId = 'source-fixture-a'
    Server = 'dc1.fixture.invalid'
    ReaderViewId = 'reader-fixture-a'
    ReaderIdentity = 'reader-fixture-a@fixture.invalid'
    ScopeId = 'scope-fixture-users'
    SearchBase = 'OU=Fixture Users,DC=fixture,DC=invalid'
}
'@
    $link = Join-Path $root 'alias'
    try {
        $ordinary = Join-Path $root 'ordinary'
        [void][IO.Directory]::CreateDirectory($ordinary)
        [void][IO.Directory]::CreateDirectory((Join-Path $root 'directory.psd1'))
        $path = Join-Path $ordinary 'profile [literal].psd1'
        [IO.File]::WriteAllText($path, $definition, $encoding)
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $empty = Join-Path $root 'empty.psd1'
        $incomplete = Join-Path $root 'incomplete.psd1'
        $executable = Join-Path $root 'executable.psd1'
        [IO.File]::WriteAllText($empty, '', $encoding)
        [IO.File]::WriteAllText($incomplete, '@{', $encoding)
        [IO.File]::WriteAllText($executable, '@{ CheckId = (Get-ADUser -Identity ''fixture-invalid'') }', $encoding)
        $linkKind = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { 'Junction' } else { 'SymbolicLink' }
        $null = New-Item -ItemType $linkKind -Path $link -Target $ordinary -ErrorAction Stop

        $invalidFiles = @(
            @{ Path = 'relative.psd1'; Reason = 'absolute local filesystem path' }
            @{ Path = 'Env:PROFILE'; Reason = 'absolute local filesystem path' }
            @{ Path = '\\localhost\profile-fixture-unused\scope.psd1'; Reason = 'absolute local filesystem path' }
            @{ Path = (Join-Path $root 'other.json'); Reason = 'restricted .psd1 data file' }
            @{ Path = (Join-Path $root 'directory.psd1'); Reason = 'ordinary file' }
            @{ Path = (Join-Path $link 'profile [literal].psd1'); Reason = 'symbolic link or reparse point' }
            @{ Path = $empty; Reason = 'nonempty data file' }
            @{ Path = $incomplete }
            @{ Path = $executable }
        )
        foreach ($invalid in $invalidFiles) {
            $failure = $null
            try { $null = New-ADAnalyzer -ProfilePath $invalid.Path }
            catch { $failure = $_.Exception.GetBaseException() }
            Assert-AccountFixture ($null -ne $failure -and
                (-not $invalid.Reason -or $failure.Message.Contains($invalid.Reason)) -and
                $Fixture.AmbientAttempts.Count -eq 0) 'An invalid profile file was admitted or reached acquisition.'
        }
        Assert-AccountFixture ($null -eq ('ADAnalyzer.Assessment.Analyzer' -as [type])) (
            'Rejected file admission initialized the typed assessment engine.'
        )

        $fileAnalyzer = New-ADAnalyzer -ProfilePath $path
        $plan = $fileAnalyzer.Assessment.Plan()
        $dictionary = New-AccountFixtureProfile
        foreach ($analyzer in @((New-ADAnalyzer $dictionary), (New-ADAnalyzer -DirectoryProfile $dictionary))) {
            $expected = $analyzer.Assessment.Plan()
            foreach ($name in 'ProfileId', 'CheckId', 'RuleId', 'DirectoryAuthority', 'NamingContext',
                'SourceId', 'Server', 'ReaderViewId', 'ReaderIdentity', 'ScopeId', 'SearchBase',
                'AllowPasswordNeverExpires') {
                Assert-AccountFixture ($plan.Profile.$name -ceq $expected.Profile.$name) (
                    "The file route changed the typed plan field $name."
                )
            }
            Assert-AccountFixture ($plan.UserRequest.PopulationFilter -ceq $expected.UserRequest.PopulationFilter -and
                $plan.UserRequest.PageSize -eq $expected.UserRequest.PageSize -and
                $plan.EvidenceBoundary -ceq $expected.EvidenceBoundary) 'The file route changed the planned request.'
        }
        Assert-AccountFixture ($plan.Profile -is [ADAnalyzer.Assessment.Profile] -and
            $plan.Profile.RuleId -ceq 'ACCOUNT.PASSWORD_NEVER_EXPIRES' -and
            -not $plan.Profile.AllowPasswordNeverExpires -and $Fixture.AmbientAttempts.Count -eq 0 -and
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ceq $hash) (
            'The packaged profile load failed to use the typed defaults, modified its input, or contacted a provider.'
        )

        $changed = $definition.Replace("    ScopeId = 'scope-fixture-users'",
            "    ScopeId = 'scope-fixture-users-next'" + [Environment]::NewLine + '    AllowPasswordNeverExpires = $true')
        [IO.File]::WriteAllText($path, $changed, $encoding)
        $updated = (New-ADAnalyzer -ProfilePath $path).Assessment.Plan()
        Assert-AccountFixture ($updated.Profile.AllowPasswordNeverExpires -and
            $updated.Profile.ScopeId -ceq 'scope-fixture-users-next' -and
            $fileAnalyzer.Assessment.Plan().Profile.ScopeId -ceq 'scope-fixture-users' -and
            -not $fileAnalyzer.Assessment.Plan().Profile.AllowPasswordNeverExpires) (
            'An explicit file setting was ignored or a prior typed profile observed a later edit.'
        )

        $badScope = 'OU=Other,DC=other,DC=invalid'
        [IO.File]::WriteAllText($path, $definition.Replace($dictionary.SearchBase, $badScope), $encoding)
        $dictionary.SearchBase = $badScope
        foreach ($arguments in @(@{ ProfilePath = $path }, @{ DirectoryProfile = $dictionary })) {
            $failure = $null
            try { $null = New-ADAnalyzer @arguments }
            catch { $failure = $_.Exception.GetBaseException().Message }
            Assert-AccountFixture ($failure -ceq 'SearchBase must be a bounded OU in the named directory context.') (
                'A profile bypassed the shared typed scope validation or changed its diagnostic.'
            )
        }

        $bindingFailure = $null
        try { $null = New-ADAnalyzer -ProfilePath $path -DirectoryProfile $dictionary }
        catch { $bindingFailure = $_ }
        Assert-AccountFixture ($null -ne $bindingFailure -and
            $bindingFailure.Exception -is [Management.Automation.ParameterBindingException] -and
            $Fixture.AmbientAttempts.Count -eq 0) (
            'Two input sources bound at once or profile planning attempted provider access.'
        )
        Write-Host 'PASS unpacked package scoped profile file planning'
        Invoke-ReadmePlanFixture $RepositoryRoot $root $Fixture -WorkerRoute:($null -ne $CommandScope)
    }
    finally {
        if (Test-Path -LiteralPath $link) {
            [IO.Directory]::Delete($link, $false)
        }
        [IO.Directory]::Delete($root, $true)
    }
}
