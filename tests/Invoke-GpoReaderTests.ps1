[CmdletBinding()]
param([string]$RepositoryRoot)
$ErrorActionPreference = 'Stop'
if (-not $RepositoryRoot) {
    $RepositoryRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
}
. (Join-Path $RepositoryRoot 'bin/ADGpo.ps1')
$script:Passed = 0
$script:Failed = 0

function Assert-Equal($Expected, $Actual) {
    if ($Expected -ne $Actual) {
        throw "Expected [$Expected], got [$Actual]"
    }
}

function Assert-True($Actual, [string]$Message) {
    if (-not $Actual) {
        throw $Message
    }
}

function Assert-Throws([scriptblock]$Body) {
    $threw = $false
    try {
        & $Body > $null
    }
    catch {
        $threw = $true
    }
    if (-not $threw) {
        throw 'Expected a terminating error'
    }
}

function Test-Gpo([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:Passed++
        Write-Host "PASS $Name"
    }
    catch {
        $script:Failed++
        Write-Host "FAIL $Name : $_"
        Write-Host $_.ScriptStackTrace
    }
}

function Write-Text([string]$Path, [string]$Text, [Text.Encoding]$Encoding = [Text.Encoding]::UTF8) {
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    [IO.File]::WriteAllText($Path, $Text, $Encoding)
}

function Write-Pol([string]$Path, [array]$Records) {
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $stream = [IO.File]::Create($Path)
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        $writer.Write([Text.Encoding]::ASCII.GetBytes('PReg'))
        $writer.Write([uint32]1)
        foreach ($row in $Records) {
            $writer.Write([uint16]91)
            $writer.Write([Text.Encoding]::Unicode.GetBytes($row.Key + [char]0))
            $writer.Write([uint16]59)
            $writer.Write([Text.Encoding]::Unicode.GetBytes($row.Name + [char]0))
            $writer.Write([uint16]59)
            $writer.Write([uint32]$row.Type)
            $writer.Write([uint16]59)
            $size = if ($null -ne $row.Size) {
                [uint32]$row.Size
            }
            else {
                [uint32]$row.Bytes.Length
            }
            $writer.Write($size)
            $writer.Write([uint16]59)
            $writer.Write([byte[]]$row.Bytes)
            $writer.Write([uint16]93)
        }
    }
    finally {
        $writer.Dispose()
        $stream.Dispose()
    }
}
$temp = Join-Path ([IO.Path]::GetTempPath()) ('ad-gpo-tests-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temp
$policyRoot = Join-Path $temp 'offline'
$inf = Join-Path $policyRoot 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
$infText = @'
; UTF-16 security policy fixture
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 0
PasswordComplexity = 0
ClearTextPassword = 1
NewAdministratorName = "Renamed, Admin"
LSAAnonymousNameLookup = 1
[Kerberos Policy]
MaxTicketAge = 10
TicketValidateClient = 0
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-21-1-2-3-1100
SeDenyNetworkLogonRight =
[Registry Values]
MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature=4,0
MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA=4,0
MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin=4,0
MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\NullSessionPipes=7,"LSARPC","custom,pipe"
MACHINE\Software\Fixture\Quoted=1,"a,b""c"
[Service General Setting]
ExampleService=2,"D:fixture"
'@
Write-Text $inf $infText ([Text.Encoding]::Unicode)
Write-Text (Join-Path $policyRoot 'GPT.INI') "[General]`r`nVersion=65538"
Write-Text (Join-Path $policyRoot 'root.bin') 'unparsed'
Write-Text (Join-Path $policyRoot 'Machine/Scripts/startup.cmd') '@echo fixture'
Write-Text (Join-Path $policyRoot 'Machine/Preferences/Drives/Drives.xml') '<Drives><Drive name="fixture &amp; drive" /></Drives>'
Write-Text (Join-Path $policyRoot 'User/Other.xml') '<Other><Setting value="0" /></Other>'
Write-Text (Join-Path $policyRoot 'User/Scripts/scripts.ini') "[Logon]`n0CmdLine=fixture.cmd"
$pol = Join-Path $policyRoot 'Machine/Registry.pol'
$records = @(
    @{
        Key = 'Software\Fixture'
        Name = 'String'
        Type = 1
        Bytes = [Text.Encoding]::Unicode.GetBytes("hello`0")
    }
    @{
        Key = 'Software\Fixture'
        Name = 'Expand'
        Type = 2
        Bytes = [Text.Encoding]::Unicode.GetBytes("%TEMP%`0")
    }
    @{
        Key = 'Software\Fixture'
        Name = 'Zero'
        Type = 4
        Bytes = [BitConverter]::GetBytes([uint32]0)
    }
    @{
        Key = 'Software\Fixture'
        Name = 'BigEndian'
        Type = 5
        Bytes = [byte[]]@(0, 0, 1, 0)
    }
    @{
        Key = 'Software\Fixture'
        Name = 'Multi'
        Type = 7
        Bytes = [Text.Encoding]::Unicode.GetBytes("one`0two`0`0")
    }
    @{
        Key = 'Software\Fixture'
        Name = 'Qword'
        Type = 11
        Bytes = [BitConverter]::GetBytes([uint64]4294967296)
    }
    @{
        Key = 'Software\Fixture'
        Name = 'Binary'
        Type = 3
        Bytes = [byte[]]@(0, 255, 93, 0)
    }
    @{
        Key = 'Software\Fixture'
        Name = '**del.Obsolete'
        Type = 0
        Bytes = [byte[]]@()
    }
    @{
        Key = 'Software\Fixture'
        Name = ''
        Type = 0
        Bytes = [byte[]]@()
    }
    @{
        Key = 'Software\Policies\Microsoft\Windows\System'
        Name = 'UserPolicyMode'
        Type = 4
        Bytes = [BitConverter]::GetBytes([uint32]2)
    }
)
Write-Pol $pol $records
try {
    $parsed = Read-ADAnalyzerGpo $policyRoot
    $readerClassArguments = @(
        '-NoLogo'
        '-NoProfile'
        '-NonInteractive'
        '-File'
        (Join-Path $RepositoryRoot 'tests/GpoReaderClassFixture.ps1')
        '-RepositoryRoot'
        $RepositoryRoot
    )
    $readerClassBatches = @{
        ReadAndParsers = @('Read', 'Parsers')
        PathsAndRights = @('Paths', 'Rights')
    }
    $readerClassModes = @(
        'Construction'
        'ReadAndParsers'
        'Errors'
        'Streaming'
        'Compatibility'
        'Isolation'
        'PathsAndRights'
    )
    foreach ($mode in $readerClassModes) {
        $expectedModes = @($mode)
        if ($readerClassBatches.ContainsKey($mode)) {
            $expectedModes = $readerClassBatches[$mode]
        }

        $readerClassFailure = $null
        try {
            $output = @(& (Get-Process -Id $PID).Path @readerClassArguments -Mode $mode)
            Assert-Equal 0 $LASTEXITCODE
            Assert-Equal $expectedModes.Count $output.Count
            for ($index = 0; $index -lt $expectedModes.Count; $index++) {
                if ($output[$index] -cne ('PASS GPO reader class ' + $expectedModes[$index])) {
                    throw 'The GPO reader fixture did not finish every case in order.'
                }
            }
        }
        catch {
            $readerClassFailure = $_
        }

        foreach ($case in $expectedModes) {
            Test-Gpo ('constructor GPO reader: ' + $case) {
                if ($null -ne $readerClassFailure) {
                    throw $readerClassFailure
                }
            }
        }
    }
    $readerPathArguments = @(
        '-NoLogo'
        '-NoProfile'
        '-NonInteractive'
        '-File'
        (Join-Path $RepositoryRoot 'tests/ReaderPathFixture.ps1')
        '-RepositoryRoot'
        $RepositoryRoot
    )
    $mockedModes = @('NullSuccess', 'Missing', 'Denied', 'Unexpected')
    $mockedFailure = $null
    try {
        $readerPathErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $mockedOutput = @(& (Get-Process -Id $PID).Path @readerPathArguments -Mode MockedBatch 2>&1)
            $mockedExitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $readerPathErrorPreference
        }
        Assert-Equal 0 $mockedExitCode
        Assert-Equal $mockedModes.Count $mockedOutput.Count
        for ($index = 0; $index -lt $mockedModes.Count; $index++) {
            if ($mockedOutput[$index] -cne ('PASS reader side path ' + $mockedModes[$index])) {
                throw 'The mocked reader batch did not finish every case in order.'
            }
        }
    }
    catch {
        $mockedFailure = $_
    }

    foreach ($mode in $mockedModes) {
        Test-Gpo ('reader side path contract: ' + $mode) {
            if ($null -ne $mockedFailure) {
                throw $mockedFailure
            }
        }
    }
    Test-Gpo 'reader side path contract: Native' {
        $output = @(& (Get-Process -Id $PID).Path @readerPathArguments -Mode Native)
        Assert-Equal 0 $LASTEXITCODE
        if (($output -join ' ') -notmatch 'PASS reader side path Native') {
            throw 'Reader side-path child did not finish.'
        }
    }
    $constructorCases = [ordered]@{
        Contracts = 10
        Direct = 10
    }
    $gpoFixtures = @(
        [pscustomobject]@{
            Name = 'GPO source normalizer'
            Script = 'GpoSourceNormalizerClassFixture.ps1'
            Cases = $constructorCases
            RequireExactCaseCount = $false
        }
        [pscustomobject]@{
            Name = 'GPO XML writer'
            Script = 'GpoXmlWriterClassFixture.ps1'
            Cases = $constructorCases
            RequireExactCaseCount = $false
        }
        [pscustomobject]@{
            Name = 'GPO catalog row isolation'
            Script = 'GpoCatalogRowIsolationFixture.ps1'
            Cases = [ordered]@{
                Regression = 24
                Controls = 31
            }
            RequireExactCaseCount = $true
        }
        [pscustomobject]@{
            Name = 'GPO catalog class'
            Script = 'GpoCatalogClassFixture.ps1'
            Cases = $constructorCases
            RequireExactCaseCount = $false
        }
        [pscustomobject]@{
            Name = 'GPO report drive failure'
            Script = 'GpoReportDriveFailureFixture.ps1'
            Cases = [ordered]@{
                Regression = 10
                Controls = 27
                Targets = 20
            }
            RequireExactCaseCount = $true
        }
        [pscustomobject]@{
            Name = 'GPO report class'
            Script = 'GpoReportClassFixture.ps1'
            Cases = [ordered]@{
                Contracts = 22
                Direct = 29
            }
            RequireExactCaseCount = $true
        }
    )
    foreach ($fixture in $gpoFixtures) {
        foreach ($case in $fixture.Cases.Keys) {
            Test-Gpo ('{0} API: {1}' -f $fixture.Name, $case) {
                $executable = (Get-Process -Id $PID).Path
                $arguments = @(
                    '-NoLogo'
                    '-NoProfile'
                    '-NonInteractive'
                    '-File'
                    (Join-Path $PSScriptRoot $fixture.Script)
                    '-Case'
                    $case
                    '-RepositoryRoot'
                    $RepositoryRoot
                )

                $fixtureErrorPreference = $ErrorActionPreference
                try {
                    # Capture native stderr before checking the child exit code on 5.1.
                    $ErrorActionPreference = 'Continue'
                    $output = @(& $executable @arguments 2>&1)
                    $fixtureExitCode = $LASTEXITCODE
                }
                finally {
                    $ErrorActionPreference = $fixtureErrorPreference
                }

                if ($fixtureExitCode -ne 0) {
                    throw ("{0} fixture exited with code {1}.{2}{3}" -f
                        $fixture.Name, $fixtureExitCode, [Environment]::NewLine, ($output -join [Environment]::NewLine))
                }

                $prefix = 'PASS ' + $fixture.Name
                $sentinels = @($output | Where-Object {
                        $_ -is [string] -and $_.StartsWith($prefix, [StringComparison]::Ordinal)
                    })
                Assert-Equal 1 $sentinels.Count
                $summaryPattern = '\A{0} {1} ([1-9][0-9]*)\z' -f [regex]::Escape($prefix), $case
                $summary = [regex]::Match($sentinels[0], $summaryPattern)
                $executed = 0
                Assert-True (
                    $summary.Success -and
                    [int]::TryParse($summary.Groups[1].Value, [ref]$executed) -and
                    $executed -ge $fixture.Cases[$case]
                ) ("Fresh process did not report at least {0} {1} {2} cases." -f
                    $fixture.Cases[$case], $fixture.Name, $case)
                if ($fixture.RequireExactCaseCount) {
                    Assert-Equal $fixture.Cases[$case] $executed
                }
            }
        }
    }

    Test-Gpo 'zero-byte numeric records remain key-only inventory rather than effective values' {
        foreach ($name in @('ADProfile', 'ADPolicyAnalysis')) {
            . (Join-Path $RepositoryRoot ('bin/' + $name + '.ps1'))
        }
        foreach ($type in @(4, 5, 11)) {
            $root = Join-Path $temp ('zero-width-' + $type)
            $path = Join-Path $root 'Machine/Registry.pol'
            Write-Pol $path @(@{
                    Key = 'Software\Fixture'
                    Name = 'EmptyNumber'
                    Type = $type
                    Bytes = [byte[]]@()
                })
            $bytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
            $data = Read-ADAnalyzerGpo $root
            $profile = Get-ADAnalyzerDefaultProfile
            $profile.RegistryRules = @(@{
                    Id = 'EmptyNumber'
                    Hive = 'HKLM'
                    Key = 'Software\Fixture'
                    ValueName = 'EmptyNumber'
                    Type = $type
                    Expected = @()
                })
            $check = Test-ADAnalyzerGpoPolicy ([pscustomobject]@{
                    Id = [guid]::Empty
                    Flags = 0
                    Links = @()
                }) $data $profile | Where-Object RuleId -eq GPO.Expected.EmptyNumber
            Assert-True ($data.RegistrySettings.Count -eq 1 -and
                $data.RegistrySettings[0].KeyOnly -and
                $check.Status -eq 'NotConfigured') 'Missing numeric payload became an effective value'
            Assert-Equal $bytes ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path)))
        }
        $path = Join-Path $temp 'numeric-controls.pol'
        Write-Pol $path @(
            @{
                Key = 'Software\Fixture'
                Name = 'Dword'
                Type = 4
                Bytes = [byte[]]@(0, 0, 0, 0)
            },
            @{
                Key = 'Software\Fixture'
                Name = 'BigEndian'
                Type = 5
                Bytes = [byte[]]@(0, 0, 0, 0)
            },
            @{
                Key = 'Software\Fixture'
                Name = 'Qword'
                Type = 11
                Bytes = [byte[]]@(0, 0, 0, 0, 0, 0, 0, 0)
            },
            @{
                Key = 'Software\Fixture'
                Name = ''
                Type = 0
                Bytes = [byte[]]@()
            },
            @{
                Key = 'Software\Other'
                Name = ''
                Type = 4
                Bytes = [byte[]]@()
            },
            @{
                Key = 'Software\Fixture'
                Name = 'Binary'
                Type = 3
                Bytes = [byte[]]@()
            },
            @{
                Key = 'Software\Fixture'
                Name = '**del.Dword'
                Type = 4
                Bytes = [byte[]]@()
            }
        )
        $rows = @(Read-AnalyzerRegistryPolicy $path Computer)
        foreach ($row in $rows[0..2]) {
            Assert-True ($row.Value -eq 0 -and -not $row.KeyOnly -and $row.Value -is [ValueType]) 'Valid numeric zero changed'
        }
        Assert-True ($rows[3].KeyOnly -and
            $rows[4].KeyOnly -and
            -not $rows[5].KeyOnly -and
            $rows[5].Value.Length -eq 0 -and
            $rows[6].DeletionDirective -and
            -not $rows[6].KeyOnly) 'Key-only binary or directive compatibility changed'
        Assert-True ((Get-ADAnalyzerEffectiveRegistryRecords $rows | Where-Object ValueName `
                    -eq Dword).Deleted) 'Zero-byte numeric-declared deletion stopped replaying'
        foreach ($type in @(4, 5, 11)) {
            Write-Pol $path @(@{
                    Key = 'Software\Fixture'
                    Name = 'Bad'
                    Type = $type
                    Bytes = [byte[]]@(1, 2)
                })
            Assert-Throws { Read-AnalyzerRegistryPolicy $path Computer }
        }
    }
    Test-Gpo 'mixed raw and presence XML reaches assessment as one credential location' {
        foreach ($name in @('ADProfile', 'ADPolicyAnalysis', 'ADDirectoryAnalysis', 'ADOperations', 'ADAssessment')) {
            . (Join-Path $RepositoryRoot ('bin/' + $name + '.ps1'))
        }
        $root = Join-Path $temp 'mixed-credential-owner'
        $path = Join-Path $root 'Machine/Preferences/Groups/Groups.xml'
        $xml = '<Groups><User uid="one"><Properties action="U" cpassword="fixture-mixed-secret" cpasswordPresent="false"/></User></Groups>'
        Write-Text $path $xml
        $gpo = [pscustomobject]@{
            Id = [guid]::Empty
            Flags = 0
            Links = @()
        }
        $profile = Get-ADAnalyzerDefaultProfile
        $data = Read-ADAnalyzerGpo $root
        $raw = $data.PSObject.Copy()
        $raw.XmlFiles = @([pscustomobject]@{
                Scope = 'Computer'
                Path = 'Machine/Preferences/Groups/Groups.xml'
                Xml = $xml
            })
        $before = @(Test-ADAnalyzerGpoPolicy $gpo $raw $profile | Where-Object RuleId -eq GPO.Preferences.CPassword)
        $result = Invoke-ADAnalyzerAssessment -DirectoryData ([pscustomobject]@{
                Users = @()
                Computers = @()
                ServiceAccounts = @()
                Errors = @()
            }) -GpoData @([pscustomobject]@{
                Gpo = $gpo
                Policy = $data
            }) -Profile $profile
        $after = @($result.Checks | Where-Object RuleId -eq GPO.Preferences.CPassword)
        Assert-True ($before.Count -eq 1 -and
            $after.Count -eq 1 -and
            $before[0].CheckId -eq $after[0].CheckId -and
            $after[0].Observed) 'Reader changed credential owner identity'
        Assert-True (($result | ConvertTo-Json -Depth 100) -notmatch 'fixture-mixed-secret') 'Assessment exposed credential'
        Assert-Equal $xml (Get-Content -LiteralPath $path -Raw)
    }
    Test-Gpo 'binary registry values with slash-containing names retain distinct policy identities' {
        foreach ($name in @('ADProfile', 'ADPolicyAnalysis')) {
            . (Join-Path $RepositoryRoot ('bin/' + $name + '.ps1'))
        }
        $root = Join-Path $temp 'registry-identities'
        Write-Pol (Join-Path $root 'Machine/Registry.pol') @(
            @{
                Key = 'Software\Fixture'
                Name = 'Child\Setting'
                Type = 4
                Bytes = [BitConverter]::GetBytes([uint32]1)
            },
            @{
                Key = 'Software\Fixture\Child'
                Name = 'Setting'
                Type = 4
                Bytes = [BitConverter]::GetBytes([uint32]2)
            }
        )
        $data = Read-ADAnalyzerGpo $root
        $profile = Get-ADAnalyzerDefaultProfile
        $profile.RegistryRules = @(
            @{
                Id = 'Parent'
                Hive = 'HKLM'
                Key = 'Software\Fixture'
                ValueName = 'Child\Setting'
                Type = 4
                Expected = 1
            },
            @{
                Id = 'Child'
                Hive = 'HKLM'
                Key = 'Software\Fixture\Child'
                ValueName = 'Setting'
                Type = 4
                Expected = 2
            }
        )
        $gpo = [pscustomobject]@{
            Id = [guid]::Empty
            Flags = 0
            Links = @()
        }
        $checks = @(Test-ADAnalyzerGpoPolicy $gpo $data $profile | Where-Object RuleId -like 'GPO.Expected.*')
        Assert-True ($data.RegistrySettings.Count -eq 2 -and
            $checks.Count -eq 2 -and
            @($checks | Where-Object Status `
                    -ne Pass).Count -eq 0) 'Binary reader assessment conflated distinct tuples'
    }
    Test-Gpo 'reader returns only boolean presence for XML registry and INI secrets' {
        $secretRoot = Join-Path $temp 'secret-presence'
        $secretXml = Join-Path $secretRoot 'Machine/Preferences/Groups/Groups.xml'
        Write-Text $secretXml '<Groups><User uid="u"><Properties cpassword="fixture-xml-secret" password=""/></User></Groups>'
        Write-Text (Join-Path $secretRoot 'User/settings.ini') "[Account]`nPassword=fixture-ini-secret"
        Write-Text (Join-Path $secretRoot 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') "[Registry Values]`nMACHINE\Software\Fixture\DefaultPassword=1,`"fixture-inf-secret`""
        Write-Pol (Join-Path $secretRoot 'Machine/Registry.pol') @(@{
                Key = 'Software\Fixture'
                Name = 'DefaultPassword'
                Type = 1
                Bytes = [Text.Encoding]::Unicode.GetBytes("fixture-pol-secret`0")
            })
        $data = Read-ADAnalyzerGpo $secretRoot
        Assert-True ($data.XmlFiles[0].Xml -match 'cpasswordPresent="true"' -and
            $data.XmlFiles[0].Xml -match 'passwordPresent="false"') 'XML presence flags missing'
        Assert-Equal $true $data.RegistrySettings[0].SecretPresent
        Assert-Equal $null $data.RegistrySettings[0].PSObject.Properties['Value']
        Assert-Equal $null $data.RegistrySettings[0].PSObject.Properties['RawData']
        Assert-Equal $true ($data.IniSettings | Where-Object Name -eq Password).SecretPresent
        Assert-True (($data | ConvertTo-Json `
                    -Depth 30) -notmatch 'fixture-(xml|ini|inf|pol)-secret|REDACTED') 'Reader retained a secret value'
        Assert-True ((Get-Content -LiteralPath $secretXml -Raw) -match 'fixture-xml-secret') 'Source policy was modified'
        $metadata = [pscustomobject]@{
            Id = [guid]::NewGuid()
            Flags = 0
            Links = @()
            Version = 0
        }
        $report = ConvertTo-AnalyzerGpoXml -Gpo $metadata -Parsed $data
        Assert-True ($report -match '<SecretPresent>true</SecretPresent>' -and
            $report -notmatch 'fixture-(xml|ini|inf|pol)-secret|REDACTED') 'Compatibility report lost presence or retained values'
    }

    $type3Root = Join-Path $temp 'strict-binary-presence'
    Write-Pol (Join-Path $type3Root 'Machine/Registry.pol') @(
        @{
            Key = 'Software\Fixture'
            Name = 'DefaultPassword'
            Type = 3
            Bytes = [byte[]]@(11, 12)
        }
        @{
            Key = 'Software\Fixture'
            Name = 'Password'
            Type = 3
            Bytes = [byte[]]@()
        }
        @{
            Key = 'Software\Fixture'
            Name = 'FixtureBinary'
            Type = 3
            Bytes = [byte[]]@(19, 42)
        }
    )
    Write-Text (Join-Path $type3Root 'GPT.INI') "[General]`nVersion=1"
    $type3Policy = [ADAnalyzerGpoReader]::new().Read($type3Root)
    $type3Gpo = [pscustomobject]@{
        Id = [guid]::Empty
        Flags = 0
        Version = 1
        Links = @()
    }
    $type3Json = ConvertTo-Json -InputObject $type3Policy -Depth 20 -Compress

    function Get-Type3SourcePolicy([string]$SourceShape) {
        if ($SourceShape -eq 'Json') {
            return (ConvertFrom-Json -InputObject $type3Json)
        }
        return $type3Policy
    }

    foreach ($sourceShape in @('Native', 'Json')) {
        Test-Gpo ('strict provided policy retains Type 3 Boolean presence from ' + $sourceShape) {
            Set-StrictMode -Version Latest
            $inputPolicy = Get-Type3SourcePolicy $sourceShape
            $before = ConvertTo-Json -InputObject $inputPolicy -Depth 20 -Compress
            $output = ConvertTo-ADAnalyzerProvidedGpoPolicy -Policy $inputPolicy
            Assert-Equal 3 $output.RegistrySettings.Count
            foreach ($index in 0, 1) {
                $source = $inputPolicy.RegistrySettings[$index]
                $row = $output.RegistrySettings[$index]
                $expected = $index -eq 0
                Assert-True ($source.Type -eq 3 -and $source.SecretPresent -is [bool] -and
                    $source.SecretPresent -eq $expected -and $null -eq $source.PSObject.Properties['Value']) 'The reader did not provide a real Type 3 presence-only row.'
                Assert-True ($row.Type -eq 3 -and $row.SecretPresent -is [bool] -and
                    $row.SecretPresent -eq $expected -and $row.Hive -ceq $source.Hive -and
                    $row.Key -ceq $source.Key -and $row.ValueName -ceq $source.ValueName) 'Provided policy changed Boolean presence or its identity.'
                foreach ($field in @('Value', 'RawData', 'Data', 'Bytes')) {
                    Assert-True ($null -eq $row.PSObject.Properties[$field]) 'Provided policy retained a secret payload field.'
                }
            }
            Assert-True ($output.RegistrySettings[2].Value -is [byte[]] -and
                ($output.RegistrySettings[2].Value -join ',') -ceq '19,42') 'Provided policy did not restore the ordinary typed bytes.'
            $after = ConvertTo-Json -InputObject $inputPolicy -Depth 20 -Compress
            Assert-True ($after -ceq $before) 'Provided policy modified its caller-owned input.'
        }

        Test-Gpo ('strict canonical XML writes binary Boolean presence from ' + $sourceShape) {
            Set-StrictMode -Version Latest
            $inputPolicy = Get-Type3SourcePolicy $sourceShape
            $report = [xml](ConvertTo-AnalyzerGpoXml -Gpo $type3Gpo -Parsed $inputPolicy)
            $rows = @($report.SelectNodes("/GPO/Computer/ExtensionData[Name='Registry']/Extension/Record"))
            Assert-Equal 3 $rows.Count
            foreach ($index in 0, 1) {
                $row = $rows[$index]
                $settingName = $inputPolicy.RegistrySettings[$index].ValueName
                $expected = ([string]($index -eq 0)).ToLowerInvariant()
                Assert-True ($row.SelectSingleNode('Type').InnerText -ceq '3' -and
                    $row.SelectSingleNode('Name').InnerText -ceq ('HKLM\Software\Fixture\' + $settingName) -and
                    $row.SelectSingleNode('SecretPresent').InnerText -ceq $expected -and
                    $null -eq $row.SelectSingleNode('Value')) 'Canonical XML lost the identity or exposed a presence-only binary value.'
            }
        }

        Test-Gpo ('strict ordinary binary rows distinguish explicit null from missing Value for ' + $sourceShape) {
            Set-StrictMode -Version Latest
            $source = Get-Type3SourcePolicy $sourceShape
            $policy = $source.PSObject.Copy()
            $bytes = $source.RegistrySettings[2].PSObject.Copy()
            $nullValue = $bytes.PSObject.Copy()
            $nullValue.ValueName = 'FixtureNull'
            $nullValue.Value = $null
            $policy.RegistrySettings = @($bytes, $nullValue)
            $normalized = ConvertTo-ADAnalyzerProvidedGpoPolicy -Policy $policy
            Assert-True ($normalized.RegistrySettings[0].Value -is [byte[]] -and
                ($normalized.RegistrySettings[0].Value -join ',') -ceq '19,42' -and
                $null -ne $normalized.RegistrySettings[1].PSObject.Properties['Value'] -and
                $null -eq $normalized.RegistrySettings[1].Value) 'Normalization collapsed an explicit null or lost the typed binary value.'
            $report = [xml](ConvertTo-AnalyzerGpoXml -Gpo $type3Gpo -Parsed $normalized)
            $values = @($report.SelectNodes("/GPO/Computer/ExtensionData[Name='Registry']/Extension/Record/Value"))
            Assert-True ($values.Count -eq 2 -and
                $values[0].InnerText -ceq [Convert]::ToBase64String([byte[]]@(19, 42)) -and
                $values[1].InnerText.Length -eq 0) 'Canonical XML did not preserve a normal Value element and explicit null.'

            $nullValue.PSObject.Properties.Remove('Value')
            foreach ($route in @('Normalize', 'Writer')) {
                $failure = $null
                try {
                    if ($route -eq 'Normalize') {
                        $null = ConvertTo-ADAnalyzerProvidedGpoPolicy -Policy $policy
                    }
                    else {
                        $null = ConvertTo-AnalyzerGpoXml -Gpo $type3Gpo -Parsed $policy
                    }
                }
                catch {
                    $failure = $_
                }
                Assert-True ($null -ne $failure -and $failure.FullyQualifiedErrorId -like 'PropertyNotFoundStrict*' -and
                    $failure.Exception.GetBaseException().Message -match "'Value'") 'An ordinary record missing Value lost its native Strict diagnostic.'
            }
        }
    }

    Test-Gpo 'malformed supplied binary retains the native Continue error and following row' {
        $child = Join-Path $temp 'binary-continue.ps1'
        Write-Text $child @'
param([string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
. (Join-Path $RepositoryRoot 'bin/ADGpo.ps1')
Set-StrictMode -Version Latest
$policy = ConvertFrom-Json -InputObject '{"Path":"fixture","SysvolVersion":1,"Files":[],"UnparsedFiles":[],"SecuritySettings":[],"XmlFiles":[],"IniSettings":[],"RegistrySettings":[{"ValueName":"InvalidBinary","Type":3,"Value":[0,{}]},{"ValueName":"FollowingBinary","Type":3,"Value":[19,42]}]}'
$ErrorActionPreference = 'Continue'
$native = @(& {
    $value = $policy.RegistrySettings[0].Value
    $value = [byte[]]$value
} 2>&1)
$output = @(ConvertTo-ADAnalyzerProvidedGpoPolicy -Policy $policy 2>&1)
$ErrorActionPreference = 'Stop'
if ($native.Count -ne 1 -or $native[0] -isnot [Management.Automation.ErrorRecord] -or
    $output.Count -ne 2 -or $output[0] -isnot [Management.Automation.ErrorRecord] -or
    $output[0].FullyQualifiedErrorId -cne $native[0].FullyQualifiedErrorId) {
    throw 'Native binary conversion diagnostic changed.'
}
$rows = $output[1].RegistrySettings
if ($rows.Count -ne 2 -or $rows[0].ValueName -cne 'InvalidBinary' -or $rows[0].Value -isnot [object[]] -or
    $rows[1].ValueName -cne 'FollowingBinary' -or $rows[1].Value -isnot [byte[]] -or
    ($rows[1].Value -join ',') -cne '19,42' -or $policy.RegistrySettings[1].Value -isnot [object[]]) {
    throw 'Native Continue dropped or changed the registry rows.'
}
Write-Host 'PASS binary cast Continue'
'@
        $executable = (Get-Process -Id $PID).Path
        $output = @(& $executable -NoLogo -NoProfile -NonInteractive -File $child -RepositoryRoot $RepositoryRoot 2>&1)
        Assert-True ($LASTEXITCODE -eq 0 -and $output.Count -eq 1 -and $output[0] -ceq 'PASS binary cast Continue') 'The isolated native Continue comparison failed.'
    }

    $strictPol = Join-Path $temp 'strict-secret-registry/Machine/Registry.pol'
    Write-Pol $strictPol @(
        @{
            Key = 'Software\Fixture'
            Name = 'FixtureNumber'
            Type = 4
            Bytes = [BitConverter]::GetBytes([uint32]42)
        }
        @{
            Key = 'Software\Fixture'
            Name = 'DefaultPassword'
            Type = 1
            Bytes = [Text.Encoding]::Unicode.GetBytes("fixture-marker`0")
        }
        @{
            Key = 'Software\Fixture'
            Name = 'Password'
            Type = 1
            Bytes = [byte[]]@()
        }
    )
    $strictInfRoot = Join-Path $temp 'strict-secret-inf'
    Write-Text (Join-Path $strictInfRoot 'GPT.INI') "[General]`nVersion=1"
    Write-Text (Join-Path $strictInfRoot 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') @'
[System Access]
MinimumPasswordLength=14
PasswordComplexity=0
[Registry Values]
MACHINE\Software\Fixture\DefaultPassword=1,"fixture-marker"
MACHINE\Software\Fixture\Password=1,""
'@ ([Text.Encoding]::Unicode)

    Add-Type -TypeDefinition @'
using System;
using System.Dynamic;

public sealed class ADAnalyzerDynamicPolicyRecordFixture : DynamicObject
{
    public readonly string Value = "fixture-marker";
    public int ObservationCount { get; private set; }

    public override bool TryGetMember(GetMemberBinder binder, out object value)
    {
        ObservationCount++;
        value = null;
        if (String.Equals(binder.Name, "Name", StringComparison.OrdinalIgnoreCase))
        {
            value = "DefaultPassword";
            return true;
        }
        if (String.Equals(binder.Name, "SecretPresent", StringComparison.OrdinalIgnoreCase))
        {
            value = true;
            return true;
        }
        return String.Equals(binder.Name, "ValueName", StringComparison.OrdinalIgnoreCase)
            || String.Equals(binder.Name, "Attribute", StringComparison.OrdinalIgnoreCase)
            || String.Equals(binder.Name, "PropertyName", StringComparison.OrdinalIgnoreCase);
    }
}
'@

    foreach ($route in @('Command', 'Object')) {
        foreach ($strictMode in @('Off', 'Latest')) {
            Test-Gpo ('record projection keeps dynamic members through ' + $route + ' with strict mode ' + $strictMode) {
                if ($strictMode -eq 'Latest') {
                    Set-StrictMode -Version Latest
                }
                else {
                    Set-StrictMode -Off
                }
                $record = [ADAnalyzerDynamicPolicyRecordFixture]::new()
                Assert-True ($null -eq $record.PSObject.Properties['Name']) 'The fixture no longer uses dynamic member lookup.'
                $projected = if ($route -eq 'Command') {
                    ConvertTo-ADAnalyzerSecretRecord -Record $record
                }
                else {
                    [ADAnalyzerSecretIndicator]::new().ProjectRecord($record)
                }
                Assert-True ($record.ObservationCount -gt 0 -and
                    -not [object]::ReferenceEquals($record, $projected) -and
                    $projected.SecretPresent -is [bool] -and
                    $projected.SecretPresent -and
                    $null -eq $projected.PSObject.Properties['Value']) 'Dynamic secret projection lost Boolean presence or retained a payload.'
            }
        }

        Test-Gpo ('strict Registry.pol keeps typed rows and boolean presence through ' + $route) {
            Set-StrictMode -Version Latest
            $rows = @(if ($route -eq 'Command') {
                    Read-AnalyzerRegistryPolicy -Path $strictPol -Scope Computer
                }
                else {
                    [ADAnalyzerGpoReader]::new().ReadRegistryPolicy($strictPol, 'Computer')
                })
            Assert-Equal 3 $rows.Count
            $ordinary = $rows | Where-Object ValueName -CEQ FixtureNumber
            Assert-True ($ordinary.Value -is [uint32] -and $ordinary.Value -eq 42 -and
                $ordinary.RawData -is [byte[]] -and $ordinary.RawData.Length -eq 4 -and
                [BitConverter]::ToUInt32($ordinary.RawData, 0) -eq 42 -and
                $null -eq $ordinary.PSObject.Properties['SecretPresent']) 'The strict reader changed a normal registry value or its bytes.'
            $present = $rows | Where-Object ValueName -CEQ DefaultPassword
            $absent = $rows | Where-Object ValueName -CEQ Password
            Assert-True ($present.SecretPresent -is [bool] -and $present.SecretPresent -and
                $absent.SecretPresent -is [bool] -and -not $absent.SecretPresent) 'The strict reader lost Boolean registry presence.'
            foreach ($row in @($present, $absent)) {
                foreach ($field in @('Value', 'RawData', 'Data', 'Bytes')) {
                    Assert-True ($null -eq $row.PSObject.Properties[$field]) 'A registry presence row retained a payload field.'
                }
            }
        }

        Test-Gpo ('strict INF keeps typed rows and boolean presence through ' + $route) {
            Set-StrictMode -Version Latest
            $parsed = if ($route -eq 'Command') {
                Read-ADAnalyzerGpo -Path $strictInfRoot
            }
            else {
                [ADAnalyzerGpoReader]::new().Read($strictInfRoot)
            }
            $length = $parsed.SecuritySettings | Where-Object Name -CEQ MinimumPasswordLength
            $complex = $parsed.SecuritySettings | Where-Object Name -CEQ PasswordComplexity
            Assert-True ($length.Value -is [long] -and $length.Value -eq 14 -and
                $complex.Value -is [bool] -and -not $complex.Value) 'The strict reader changed ordinary INF value types.'
            foreach ($rows in @($parsed.IniSettings, $parsed.SecuritySettings)) {
                $present = $rows | Where-Object Name -CEQ 'MACHINE\Software\Fixture\DefaultPassword'
                $absent = $rows | Where-Object Name -CEQ 'MACHINE\Software\Fixture\Password'
                Assert-True ($present.SecretPresent -is [bool] -and $present.SecretPresent -and
                    $absent.SecretPresent -is [bool] -and -not $absent.SecretPresent) 'The strict reader lost Boolean INF presence.'
                foreach ($row in @($present, $absent)) {
                    foreach ($field in @('Value', 'RawData', 'Data', 'Bytes')) {
                        Assert-True ($null -eq $row.PSObject.Properties[$field]) 'An INF presence row retained a payload field.'
                    }
                }
            }
        }

        Test-Gpo ('strict record projection preserves ordinary references and all identity aliases through ' + $route) {
            Set-StrictMode -Version Latest
            $indicator = [ADAnalyzerSecretIndicator]::new()
            $ordinary = [pscustomobject]@{
                ValueName = 'FixtureData'
                Value = [byte[]]@(19, 42)
                RawData = [byte[]]@(19, 42)
                Source = 'fixture.pol'
            }
            $projected = if ($route -eq 'Command') {
                ConvertTo-ADAnalyzerSecretRecord -Record $ordinary
            }
            else {
                $indicator.ProjectRecord($ordinary)
            }
            Assert-True ([object]::ReferenceEquals($ordinary, $projected) -and
                [object]::ReferenceEquals($ordinary.Value, $projected.Value) -and
                [object]::ReferenceEquals($ordinary.RawData, $projected.RawData) -and
                $projected.Value -is [byte[]]) 'An ordinary record or its typed data was copied or changed.'

            foreach ($alias in @('Name', 'ValueName', 'Attribute', 'PropertyName')) {
                $record = [pscustomobject]@{
                    Value = [byte[]]@()
                    SecretPresent = ($alias -eq 'PropertyName')
                    Source = 'fixture.pol'
                }
                $record | Add-Member -NotePropertyName $alias -NotePropertyValue 'Password'
                $projected = if ($route -eq 'Command') {
                    ConvertTo-ADAnalyzerSecretRecord -Record $record
                }
                else {
                    $indicator.ProjectRecord($record)
                }
                Assert-True ($projected.SecretPresent -is [bool] -and
                    $projected.SecretPresent -eq $record.SecretPresent -and
                    $projected.Source -ceq 'fixture.pol' -and $projected.$alias -ceq 'Password' -and
                    $null -eq $projected.PSObject.Properties['Value']) 'The projection lost an identity alias, origin, or prior presence.'
            }
        }

        Test-Gpo ('strict record projection derives presence without a prior indicator through ' + $route) {
            Set-StrictMode -Version Latest
            $record = [pscustomobject]@{
                Name = $null
                ValueName = 'DefaultPassword'
                Attribute = $null
                PropertyName = $null
                Value = 'fixture-marker'
                RawData = [byte[]]@(4)
                Data = 'fixture-marker'
                Bytes = [byte[]]@(4)
                Source = 'fixture.pol'
            }
            $projected = if ($route -eq 'Command') {
                ConvertTo-ADAnalyzerSecretRecord -Record $record
            }
            else {
                [ADAnalyzerSecretIndicator]::new().ProjectRecord($record)
            }
            Assert-True ($projected.SecretPresent -is [bool] -and $projected.SecretPresent -and
                $projected.ValueName -ceq 'DefaultPassword' -and $projected.Source -ceq 'fixture.pol') 'The projection did not derive strict Boolean presence.'
            foreach ($field in @('Value', 'RawData', 'Data', 'Bytes')) {
                Assert-True ($null -eq $projected.PSObject.Properties[$field]) 'A strict projection retained a payload field.'
            }
        }
    }

    function New-GpoDictionaryFixture([string]$Kind, [StringComparer]$Comparer) {
        switch ($Kind) {
            'Hashtable' {
                return [hashtable]::new($Comparer)
            }
            'OrderedDictionary' {
                return [Collections.Specialized.OrderedDictionary]::new($Comparer)
            }
            'Dictionary' {
                return [Collections.Generic.Dictionary[string, object]]::new($Comparer)
            }
        }
    }

    function Invoke-GpoDictionaryProjection([Collections.IDictionary]$Record, [string]$Route) {
        if ($Route -eq 'Command') {
            return (ConvertTo-ADAnalyzerSecretRecord -Record $Record)
        }
        return [ADAnalyzerSecretIndicator]::new().ProjectRecord($Record)
    }

    Add-Type @'
using System.Collections;
using System.Collections.Generic;

public sealed class ADAnalyzerDictionaryRecordFixture : Hashtable
{
    public readonly List<string> Observations = new List<string>();

    public override object this[object key]
    {
        get
        {
            Observations.Add((string)key);
            return base[key];
        }
        set { base[key] = value; }
    }
}
'@

    $dictionaryMarker = 'inert-dictionary-presence-fixture'
    foreach ($route in @('Command', 'Object')) {
        foreach ($kind in @('Hashtable', 'OrderedDictionary', 'Dictionary')) {
            Test-Gpo ('strict ' + $kind + ' retains ordinary references and native identity comparison through ' + $route) {
                Set-StrictMode -Version Latest
                $raw = [byte[]]@(19, 42)
                $ordinary = New-GpoDictionaryFixture $kind ([StringComparer]::Ordinal)
                $ordinary['valuename'] = 'DefaultPassword'
                $ordinary['Value'] = $raw
                $result = Invoke-GpoDictionaryProjection $ordinary $route
                Assert-True ([object]::ReferenceEquals($result, $ordinary) -and
                    [object]::ReferenceEquals($result['Value'], $raw) -and
                    $result['Value'] -is [byte[]]) 'An exact-case identity mismatch did not return the ordinary record and original bytes.'

                $recognized = New-GpoDictionaryFixture $kind ([StringComparer]::OrdinalIgnoreCase)
                $recognized['valuename'] = 'DefaultPassword'
                $recognized['value'] = $dictionaryMarker
                $result = Invoke-GpoDictionaryProjection $recognized $route
                Assert-True ($result.SecretPresent -is [bool] -and $result.SecretPresent -and
                    $null -eq $result.PSObject.Properties['Value']) 'Case-insensitive identity did not produce Boolean presence.'
            }

            Test-Gpo ('strict ' + $kind + ' projects presence without copying adapted dictionary fields through ' + $route) {
                Set-StrictMode -Version Latest
                foreach ($sample in @('Present', 'Empty', 'Prior', 'CaseVariants')) {
                    $inputMap = New-GpoDictionaryFixture $kind ([StringComparer]::Ordinal)
                    $metadata = [pscustomobject]@{
                        Public = 'fixture metadata'
                    }
                    $inputMap['ValueName'] = 'DefaultPassword'
                    $inputMap['Source'] = 'fixture.pol'
                    $inputMap['RAWDATA'] = $dictionaryMarker
                    $inputMap['data'] = $dictionaryMarker
                    $inputMap['Bytes'] = $dictionaryMarker
                    switch ($sample) {
                        'Present' {
                            $inputMap['Value'] = $dictionaryMarker
                        }
                        'Empty' {
                            $inputMap['Value'] = ''
                            $inputMap['SecretPresent'] = $false
                        }
                        'Prior' {
                            $inputMap['SecretPresent'] = $true
                        }
                        'CaseVariants' {
                            $inputMap['Value'] = ''
                            $inputMap['value'] = $dictionaryMarker
                            $inputMap['Keys'] = 'fixture key metadata'
                            $inputMap['Values'] = $metadata
                            $inputMap['SyncRoot'] = 'fixture sync metadata'
                        }
                    }
                    $expectedPresent = $sample -ne 'Empty'
                    $result = Invoke-GpoDictionaryProjection $inputMap $route
                    Assert-True (-not [object]::ReferenceEquals($result, $inputMap) -and
                        $result.SecretPresent -is [bool] -and $result.SecretPresent -eq $expectedPresent -and
                        $result.ValueName -ceq 'DefaultPassword' -and $result.Source -ceq 'fixture.pol') 'Dictionary projection lost presence or ordinary metadata.'
                    foreach ($field in @('Value', 'RawData', 'Data', 'Bytes', 'Count', 'Comparer', 'IsReadOnly', 'IsFixedSize', 'IsSynchronized')) {
                        Assert-True ($null -eq $result.PSObject.Properties[$field]) 'Dictionary projection retained a payload or adapted field.'
                    }
                    if ($sample -eq 'CaseVariants') {
                        Assert-True ($result.Keys -ceq 'fixture key metadata' -and
                            [object]::ReferenceEquals($result.Values, $metadata) -and
                            $result.SyncRoot -ceq 'fixture sync metadata') 'Real colliding Keys, Values, or SyncRoot metadata did not survive.'
                    }
                    else {
                        foreach ($field in @('Keys', 'Values', 'SyncRoot')) {
                            Assert-True ($null -eq $result.PSObject.Properties[$field]) 'Projection copied a native dictionary view.'
                        }
                    }
                    Assert-True ($inputMap['RAWDATA'] -ceq $dictionaryMarker -and
                        $inputMap['data'] -ceq $dictionaryMarker -and $inputMap['Bytes'] -ceq $dictionaryMarker) 'Projection changed the source record.'
                }
            }
        }

        Test-Gpo ('strict dictionary projection only reads the value needed for presence through ' + $route) {
            Set-StrictMode -Version Latest
            foreach ($prior in @($false, $true)) {
                $inputMap = [ADAnalyzerDictionaryRecordFixture]::new()
                $inputMap['Name'] = $null
                $inputMap['ValueName'] = 'DefaultPassword'
                $inputMap['Attribute'] = $null
                $inputMap['PropertyName'] = $null
                $inputMap['SecretPresent'] = $prior
                $inputMap['Value'] = $dictionaryMarker
                $inputMap['RawData'] = $dictionaryMarker
                $inputMap['Data'] = $dictionaryMarker
                $inputMap['Bytes'] = $dictionaryMarker
                $result = Invoke-GpoDictionaryProjection $inputMap $route
                $readCount = 1
                if ($prior) {
                    $readCount = 0
                }
                Assert-True (@($inputMap.Observations | Where-Object { $_ -ieq 'Value' }).Count -eq $readCount -and
                    @($inputMap.Observations | Where-Object { $_ -in 'RawData', 'Data', 'Bytes' }).Count -eq 0 -and
                    $result.SecretPresent -is [bool] -and $result.SecretPresent) 'Projection read a discarded field or missed the single necessary presence read.'
            }
        }

        Test-Gpo ('strict dictionary projection keeps PowerShell type metadata independent through ' + $route) {
            Set-StrictMode -Version Latest
            $expectedTypeNames = ([pscustomobject]@{}).PSObject.TypeNames -join '|'
            $fixtureTypeName = 'ADAnalyzer.Fixture.Metadata'
            foreach ($name in @('', 'PSBase', 'PSObject', 'PSAdapted', 'PSExtended', 'PSTypeName', 'PSTypeNames')) {
                $inputMap = @{
                    ValueName = 'DefaultPassword'
                    Value = $dictionaryMarker
                    Source = 'fixture.pol'
                }
                $inputMap[$name] = $fixtureTypeName

                $result = Invoke-GpoDictionaryProjection $inputMap $route
                $copiedMembers = @($result.PSObject.Properties | Where-Object {
                        $_ -is [Management.Automation.PSNoteProperty] -and $_.Name -eq $name
                    })
                Assert-True (
                    $result.SecretPresent -is [bool] -and
                    $result.SecretPresent -and
                    $result.Source -ceq 'fixture.pol' -and
                    ($result.PSObject.TypeNames -join '|') -ceq $expectedTypeNames -and
                    $copiedMembers.Count -eq 0 -and
                    $inputMap[$name] -ceq $fixtureTypeName
                ) 'Dictionary data affected PowerShell type handling or valid metadata.'
            }
        }

        Test-Gpo ('strict dictionary projection retains the natively selected identity through ' + $route) {
            Set-StrictMode -Version Latest
            foreach ($reverse in @($false, $true)) {
                $inputMap = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                if ($reverse) {
                    $inputMap['valuename'] = 'OrdinarySetting'
                    $inputMap['ValueName'] = 'DefaultPassword'
                }
                else {
                    $inputMap['ValueName'] = 'DefaultPassword'
                    $inputMap['valuename'] = 'OrdinarySetting'
                }
                $inputMap['Value'] = $dictionaryMarker

                $result = Invoke-GpoDictionaryProjection $inputMap $route
                Assert-True (
                    $result.SecretPresent -is [bool] -and
                    $result.SecretPresent -and
                    $result.ValueName -ceq 'DefaultPassword' -and
                    $null -eq $result.PSObject.Properties['Value'] -and
                    $inputMap['valuename'] -ceq 'OrdinarySetting'
                ) 'A case-variant dictionary key replaced the identity used for recognition.'
            }
        }
    }

    Test-Gpo 'UTF-16 INF preserves numeric zero and boolean false' {
        Assert-Equal 0 ($parsed.SecuritySettings | Where-Object Name -eq 'MinimumPasswordLength').Value
        $value = ($parsed.SecuritySettings | Where-Object Name -eq 'PasswordComplexity').Value
        Assert-True ($value -is [bool] -and -not $value) 'Expected typed false'
        Assert-Equal $false ($parsed.SecuritySettings | Where-Object Name -eq 'TicketValidateClient').Value
        Assert-Equal 'Renamed, Admin' ($parsed.SecuritySettings | Where-Object Name -eq 'NewAdministratorName').Value
    }
    Test-Gpo 'documented flag domains preserve nonzero values without int32 narrowing' {
        foreach ($case in @(
                @('ForceLogoffWhenHourExpire', '2147483648', $true),
                @('PasswordComplexity', '0', $false), @('PasswordComplexity', '2', $true), @('PasswordComplexity', '65536', $true)
                @('ClearTextPassword', '2', $true), @('ClearTextPassword', '65536', $true)
                @('LSAAnonymousNameLookup', '2', $true), @('LSAAnonymousNameLookup', '9', $true)
                @('TicketValidateClient',
                    '99999',
                    $true),
                @('ForceLogoffWhenHourExpire',
                    '2147483648',
                    $true),
                @('ForceLogoffWhenHourExpire',
                    '9999999999',
                    $true)
            )) {
            $root = Join-Path $temp ([guid]::NewGuid().ToString('N'))
            $section = if ($case[0] -eq 'TicketValidateClient') {
                'Kerberos Policy'
            }
            else {
                'System Access'
            }
            $text = '[' + $section + ']' + [Environment]::NewLine + $case[0] + '=' + $case[1]
            $path = Join-Path $root 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
            Write-Text $path $text ([Text.Encoding]::Unicode)
            $data = Read-ADAnalyzerGpo $root
            $name = if ($case[0] -eq 'LSAAnonymousNameLookup') {
                'Network access: Allow anonymous SID/Name translation'
            }
            else {
                $case[0]
            }
            $row = @($data.SecuritySettings | Where-Object Name -eq $name)[0]
            Assert-True ($row.Value -is [bool]) ('Expected typed flag for ' + $case[0])
            Assert-Equal $case[2] $row.Value
            Assert-Equal $true $row.ValueValid
            Assert-Equal $text (Get-Content -LiteralPath $path -Raw)
        }
    }
    Test-Gpo 'invalid flag tokens remain raw and do not hide valid neighboring settings' {
        foreach ($case in @(
                @('PasswordComplexity',
                    '-1'),
                @('PasswordComplexity',
                    '65537'),
                @('PasswordComplexity',
                    'true'),
                @('PasswordComplexity',
                    'false'),
                @('PasswordComplexity',
                    '')
                @('PasswordComplexity',
                    '-0'),
                @('PasswordComplexity',
                    '+0'),
                @('PasswordComplexity',
                    '0e0'),
                @('PasswordComplexity',
                    '"0"'),
                @('PasswordComplexity',
                    '00000000000')
                @('ClearTextPassword', '999999999999999999999999'), @('LSAAnonymousNameLookup', '10'), @('LSAAnonymousNameLookup', '-1')
                @('TicketValidateClient',
                    '100000'),
                @('TicketValidateClient',
                    'text'),
                @('ForceLogoffWhenHourExpire',
                    '-1'),
                @('ForceLogoffWhenHourExpire',
                    '10000000000')
            )) {
            $root = Join-Path $temp ([guid]::NewGuid().ToString('N'))
            $section = if ($case[0] -eq 'TicketValidateClient') {
                'Kerberos Policy'
            }
            else {
                'System Access'
            }
            $text = "[System Access]`nMinimumPasswordLength=16`n" + '[' + $section + ']' + [Environment]::NewLine + $case[0] + '=' + $case[1]
            Write-Text (Join-Path $root 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') $text ([Text.Encoding]::Unicode)
            $data = Read-ADAnalyzerGpo $root
            $name = if ($case[0] -eq 'LSAAnonymousNameLookup') {
                'Network access: Allow anonymous SID/Name translation'
            }
            else {
                $case[0]
            }
            $row = @($data.SecuritySettings | Where-Object Name -eq $name)[0]
            Assert-True ($row.Value -is [string]) 'Invalid flag lost its raw token'
            Assert-Equal $case[1] $row.Value
            Assert-Equal $false $row.ValueValid
            Assert-Equal 16 ($data.SecuritySettings | Where-Object Name -eq MinimumPasswordLength).Value
        }
        $ignoredRoot = Join-Path $temp 'ignored-flag'
        Write-Text (Join-Path $ignoredRoot 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') "[System Access]`nRequireLogonToChangePassword=opaque" ([Text.Encoding]::Unicode)
        $ignored = (Read-ADAnalyzerGpo $ignoredRoot).SecuritySettings[0]
        Assert-Equal 'opaque' $ignored.Value
        Assert-Equal $null $ignored.PSObject.Properties['ValueValid']
    }
    Test-Gpo 'account and Kerberos keys require their authoritative INF section' {
        $root = Join-Path $temp 'section-pairs'
        $path = Join-Path $root 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
        $system = @('MinimumPasswordAge',
            'MaximumPasswordAge',
            'MinimumPasswordLength',
            'PasswordComplexity',
            'PasswordHistorySize',
            'ClearTextPassword',
            'RequireLogonToChangePassword',
            'LockoutBadCount',
            'ResetLockoutCount',
            'LockoutDuration',
            'ForceLogoffWhenHourExpire',
            'LSAAnonymousNameLookup',
            'EnableAdminAccount',
            'EnableGuestAccount',
            'NewAdministratorName',
            'NewGuestName')
        $kerberos = @('MaxTicketAge', 'MaxRenewAge', 'MaxServiceAge', 'MaxClockSkew', 'TicketValidateClient')
        $text = "[system access]`n" + (($system | ForEach-Object { $_.ToLowerInvariant() + '=1' }) -join "`n") + "`n[KERBEROS POLICY]`n" + (($kerberos | ForEach-Object { $_.ToUpperInvariant() + '=1' }) -join "`n")
        Write-Text $path $text ([Text.Encoding]::Unicode)
        $data = Read-ADAnalyzerGpo $root
        Assert-Equal 21 @($data.SecuritySettings).Count
        Assert-Equal 21 @($data.IniSettings | Where-Object Analyzed).Count
        $swapped = "[System Access]`n" + (($kerberos | ForEach-Object { $_ + '=1' }) -join "`n") + "`n[Kerberos Policy]`n" + (($system | ForEach-Object { $_ + '=1' }) -join "`n")
        Write-Text $path $swapped ([Text.Encoding]::Unicode)
        $data = Read-ADAnalyzerGpo $root
        Assert-Equal 0 @($data.SecuritySettings).Count
        Assert-Equal 21 @($data.IniSettings | Where-Object { -not $_.Analyzed }).Count
        Assert-Equal $swapped (Get-Content -LiteralPath $path -Raw)
        [xml]$xml = ConvertTo-AnalyzerGpoXml -Gpo ([pscustomobject]@{
                Id = [guid]::Empty
                Flags = 0
            }) -Parsed $data
        Assert-Equal 21 @($xml.GPO.Computer.ExtensionData | Where-Object Name -eq Ini | ForEach-Object { $_.Extension.Record }).Count
    }
    Test-Gpo 'unknown INF values stay raw without parsing oversized numbers or incomplete quoting' {
        $root = Join-Path $temp 'unknown-section-values'
        $path = Join-Path $root 'User/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
        $huge = '999999999999999999999999999999999999999'
        $quoted = '"unfinished'
        $text = "[System Access]`nMinimumPasswordLength=16`nUnknownNumber=$huge`nUnknownQuoted=$quoted`nTicketValidateClient=1`nPassword=unit12-secret`n[Kerberos Policy]`nMaxTicketAge=10`nPasswordComplexity=1"
        Write-Text $path $text ([Text.Encoding]::Unicode)
        $data = Read-ADAnalyzerGpo $root
        Assert-Equal 2 @($data.SecuritySettings).Count
        Assert-Equal $huge ($data.IniSettings | Where-Object Name -eq UnknownNumber).Value
        Assert-Equal $quoted ($data.IniSettings | Where-Object Name -eq UnknownQuoted).Value
        Assert-Equal $false ($data.IniSettings | Where-Object Name -eq PasswordComplexity).Analyzed
        Assert-Equal $true ($data.IniSettings | Where-Object Name -eq Password).SecretPresent
        Assert-True (($data | ConvertTo-Json -Depth 30) -notmatch 'unit12-secret|REDACTED') 'Unknown setting retained secret payload'
        Assert-Equal $text (Get-Content -LiteralPath $path -Raw)
    }
    $writerProbe = Join-Path $temp 'raw-writer-isolation.ps1'
    Write-Text $writerProbe @'
param([string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
. (Join-Path $RepositoryRoot 'bin/ADGpo.ps1')
Set-StrictMode -Version Latest

function New-XmlFixture([string]$Kind, [string]$Id) {
    [pscustomobject]@{
        Scope = 'Computer'
        Kind = $Kind
        Path = "Machine/$Id.xml"
        Xml = "<Fixture id='$Id' />"
    }
}

function Test-Neighbor($Node, [string]$Id) {
    $Node.SelectSingleNode('Name').InnerText -ceq "Machine/$Id.xml" -and
        $Node.SelectSingleNode('Value').InnerText -ceq "<Fixture id='$Id' />"
}

function Measure-WriterRecord([string]$Kind, [string]$Missing, [string]$Position) {
    $malformed = New-XmlFixture $Kind 'malformed'
    $malformed.PSObject.Properties.Remove($Missing)
    $rows = @($malformed, (New-XmlFixture $Kind 'tail'))
    if ($Position -eq 'Middle') {
        $rows = @((New-XmlFixture $Kind 'prefix')) + $rows
    }
    $policy = [pscustomobject]@{
        SysvolVersion = 1
        Files = @()
        SecuritySettings = @()
        RegistrySettings = @()
        IniSettings = @()
        XmlFiles = $rows
    }
    if ($Position -eq 'AfterBinary') {
        $policy.RegistrySettings = @([pscustomobject]@{
            Scope = 'Computer'
            Hive = 'HKLM'
            Key = 'Software\Fixture'
            ValueName = 'FixtureBinary'
            Type = 3
            Value = [byte[]]@(19, 42)
        })
    }
    $gpo = [pscustomobject]@{
        Version = 1
        Flags = 0
        Links = @()
    }
    $before = ConvertTo-Json -InputObject $policy -Depth 12 -Compress
    $ErrorActionPreference = 'Continue'
    $stream = @(ConvertTo-AnalyzerGpoXml -Gpo $gpo -Parsed $policy 2>&1)
    $ErrorActionPreference = 'Stop'
    $primaryError = $stream.Count -eq 2 -and $stream[0] -is [Management.Automation.ErrorRecord] -and
        $stream[0].FullyQualifiedErrorId -like 'PropertyNotFoundStrict*' -and
        $stream[0].Exception.GetBaseException().Message -match ("'" + $Missing + "'") -and $stream[1] -is [string]
    $prefixPreserved = $false
    $tailPreserved = $false
    $affectedEmpty = $false
    $otherPreserved = $false
    if ($primaryError) {
        $xml = [xml]$stream[1]
        $items = @($xml.SelectNodes("/GPO/Computer/ExtensionData[Name='$Kind']/Extension/Record"))
        if ($items.Count -eq $rows.Count) {
            $prefixPreserved = $Position -ne 'Middle' -or (Test-Neighbor $items[0] 'prefix')
            $tailPreserved = Test-Neighbor $items[-1] 'tail'
            $affected = $items[-2]
            $name = $affected.SelectSingleNode('Name')
            $value = $affected.SelectSingleNode('Value')
            if ($Missing -eq 'Path') {
                $affectedEmpty = $null -ne $name -and $name.InnerText.Length -eq 0
                $otherPreserved = $value.InnerText -ceq "<Fixture id='malformed' />"
            }
            else {
                $affectedEmpty = $null -ne $value -and $value.InnerText.Length -eq 0
                $otherPreserved = $name.InnerText -ceq 'Machine/malformed.xml'
            }
        }
        if ($Position -eq 'AfterBinary') {
            $binary = $xml.SelectSingleNode("/GPO/Computer/ExtensionData[Name='Registry']/Extension/Record/Value")
            $prefixPreserved = $null -ne $binary -and $binary.InnerText -ceq [Convert]::ToBase64String([byte[]]@(19, 42))
        }
    }
    [pscustomobject]@{
        Scenario = "$Kind/$Missing/$Position"
        PrimaryError = $primaryError
        PrefixPreserved = $prefixPreserved
        TailPreserved = $tailPreserved
        AffectedEmpty = $affectedEmpty
        OtherPreserved = $otherPreserved
        Unchanged = $before -ceq (ConvertTo-Json -InputObject $policy -Depth 12 -Compress)
    }
}

$observations = @(foreach ($kind in @('Xml', 'Preferences')) {
        foreach ($missing in @('Path', 'Xml')) {
            foreach ($position in @('First', 'Middle')) {
                Measure-WriterRecord $kind $missing $position
            }
        }
    }) + @(Measure-WriterRecord Preferences Xml AfterBinary)
ConvertTo-Json -InputObject ([ordered]@{
        Observations = $observations
    }) -Depth 6 -Compress
'@
    $engine = (Get-Process -Id $PID).Path
    $writerOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $writerProbe -RepositoryRoot $RepositoryRoot 2>&1)
    if ($LASTEXITCODE -ne 0 -or $writerOutput.Count -ne 1) {
        throw 'The isolated raw writer fixture did not return its observations.'
    }
    $writerReport = ConvertFrom-Json -InputObject ([string]$writerOutput[0])
    $writerObservations = $writerReport.Observations
    Assert-Equal 9 $writerObservations.Count
    foreach ($observation in $writerObservations) {
        Test-Gpo ('strict raw writer isolates ' + $observation.Scenario) {
            Assert-True ($observation.PrimaryError -and $observation.PrefixPreserved -and
                $observation.TailPreserved -and $observation.OtherPreserved -and $observation.Unchanged) 'The malformed row changed the error, valid rows, or source.'
            Assert-True $observation.AffectedEmpty 'The malformed row borrowed the previous label or value.'
        }
    }

    $securityWriterProbe = Join-Path $temp 'raw-security-node-isolation.ps1'
    Write-Text $securityWriterProbe @'
param([string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
. (Join-Path $RepositoryRoot 'bin/ADGpo.ps1')
Set-StrictMode -Version Latest

function Get-SecurityFragment($Report) {
    ([xml]$Report).SelectSingleNode("/GPO/Computer/ExtensionData[Name='Security']/Extension").OuterXml
}

function Measure-SecurityWriter([string]$Scenario, [string]$Preference) {
    $prefix = [pscustomobject]@{
        Scope = 'Computer'
        Kind = 'Account'
        Name = 'Fixture prefix'
        ValueValid = $true
        Value = $false
    }
    $present = [pscustomobject]@{
        Scope = 'Computer'
        Kind = 'SecurityOptions'
        Name = 'Fixture present'
        SecretPresent = $true
        ValueValid = $true
        Source = 'Machine/fixture.inf'
    }
    $absent = $present.PSObject.Copy()
    $absent.Name = 'Fixture absent'
    $absent.SecretPresent = $false
    $absent.ValueValid = $false
    $malformed = [pscustomobject]@{
        Scope = 'Computer'
        Kind = 'Invalid Kind'
        Name = 'Fixture malformed'
        Value = [long]18
        ValueValid = $false
    }
    if ($Scenario -ne 'InvalidKind') {
        $malformed.PSObject.Properties.Remove('Kind')
    }
    $policy = [pscustomobject]@{
        SysvolVersion = 1
        Files = @()
        SecuritySettings = @($prefix, $present, $absent)
        RegistrySettings = @()
        IniSettings = @()
        XmlFiles = @()
    }
    $gpo = [pscustomobject]@{
        Version = 1
        Flags = 0
        Links = @()
    }
    $expected = Get-SecurityFragment (ConvertTo-AnalyzerGpoXml -Gpo $gpo -Parsed $policy)
    if ($Scenario -eq 'MissingFirst') {
        $policy.SecuritySettings = @($malformed, $prefix, $present, $absent)
    }
    else {
        $policy.SecuritySettings = @($prefix, $malformed, $present, $absent)
    }
    $before = ConvertTo-Json -InputObject $policy -Depth 12 -Compress
    $caught = $null
    $ErrorActionPreference = $Preference
    if ($Preference -eq 'Continue') {
        $stream = @(ConvertTo-AnalyzerGpoXml -Gpo $gpo -Parsed $policy 2>&1)
    }
    else {
        $stream = @()
        try {
            $stream = @(ConvertTo-AnalyzerGpoXml -Gpo $gpo -Parsed $policy 2>&1)
        }
        catch {
            $caught = $_
        }
    }
    $ErrorActionPreference = 'Stop'
    $reports = @($stream | Where-Object { $_ -is [string] })
    $errors = @($stream | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
    if ($null -ne $caught) {
        $errors = @($caught)
    }
    $primary = $errors.Count -gt 0
    $isolatedErrors = $errors.Count -eq 1
    if ($primary) {
        if ($Scenario -eq 'InvalidKind') {
            $primary = $errors[0].Exception.GetBaseException() -is [Xml.XmlException]
            # The element helper itself can report another failure before the writer sees no node.
            if ($Preference -eq 'Continue') {
                $control = [xml]'<Fixture />'
                $ErrorActionPreference = 'Continue'
                $native = @(Add-AnalyzerGpoXmlNode $control $control.DocumentElement 'Invalid Kind' 2>&1)
                $ErrorActionPreference = 'Stop'
                $helperErrors = @($native | Where-Object { $_ -is [Management.Automation.ErrorRecord] })
                $isolatedErrors = (($errors.FullyQualifiedErrorId -join ',') -ceq ($helperErrors.FullyQualifiedErrorId -join ','))
            }
        }
        else {
            $primary = $errors[0].FullyQualifiedErrorId -like 'PropertyNotFoundStrict*' -and
                $errors[0].Exception.GetBaseException().Message -match "'Kind'"
        }
    }
    if ($Preference -eq 'Continue') {
        $primary = $primary -and $stream[0] -is [Management.Automation.ErrorRecord] -and
            $stream[-1] -is [string] -and $stream.Count -eq ($reports.Count + $errors.Count)
    }
    $neighborsMatch = $reports.Count -eq 1 -and (Get-SecurityFragment $reports[0]) -ceq $expected
    [pscustomobject]@{
        Scenario = "$Scenario/$Preference"
        Continue = $Preference -eq 'Continue'
        Primary = $primary
        IsolatedErrors = $isolatedErrors
        NeighborsMatch = $neighborsMatch
        Reports = $reports.Count
        Unchanged = $before -ceq (ConvertTo-Json -InputObject $policy -Depth 12 -Compress)
    }
}

$observations = @(foreach ($scenario in @('MissingFirst', 'MissingMiddle', 'InvalidKind')) {
        Measure-SecurityWriter $scenario Continue
        Measure-SecurityWriter $scenario Stop
    })
ConvertTo-Json -InputObject ([ordered]@{
        Observations = $observations
    }) -Depth 6 -Compress
'@
    $securityWriterOutput = @(& $engine -NoLogo -NoProfile -NonInteractive -File $securityWriterProbe -RepositoryRoot $RepositoryRoot 2>&1)
    if ($LASTEXITCODE -ne 0 -or $securityWriterOutput.Count -ne 1) {
        throw 'The isolated security writer fixture did not return its observations.'
    }
    $securityWriterReport = ConvertFrom-Json -InputObject ([string]$securityWriterOutput[0])
    $securityWriterCases = $securityWriterReport.Observations
    Assert-Equal 6 $securityWriterCases.Count
    foreach ($observation in $securityWriterCases) {
        Test-Gpo ('strict raw security writer isolates ' + $observation.Scenario) {
            Assert-True ($observation.Primary -and $observation.Unchanged) 'The security writer changed the primary error or data source.'
            if ($observation.Continue) {
                Assert-True ($observation.Reports -eq 1 -and $observation.NeighborsMatch) 'A malformed security setting altered neighboring XML.'
            }
            else {
                Assert-Equal 0 $observation.Reports
            }
            Assert-True $observation.IsolatedErrors 'The writer attempted more property writes after failing to create the security node.'
        }
    }

    Test-Gpo 'named registry preference secrets are absent from reader and canonical XML values' {
        $namedRoot = Join-Path $temp 'named-xml-secret'
        $path = Join-Path $namedRoot 'Machine/Preferences/Registry/Registry.xml'
        $xml = '<RegistrySettings><Registry uid="item" name="DefaultPassword"><Properties name="DefaultPassword" key="Software\Fixture" value="unit2-reader-secret"/></Registry></RegistrySettings>'
        Write-Text $path $xml
        $data = Read-ADAnalyzerGpo $namedRoot
        Assert-True ($data.XmlFiles[0].Xml -match 'SecretPresent="true"' -and
            $data.XmlFiles[0].Xml -notmatch 'unit2-reader-secret|REDACTED') 'Named secret retained by reader'
        $metadata = [pscustomobject]@{
            Id = [guid]::NewGuid()
            Flags = 0
            Links = @()
            Version = 0
        }
        $canonical = ConvertTo-AnalyzerGpoXml -Gpo $metadata -Parsed $data
        Assert-True ($canonical -notmatch 'unit2-reader-secret|REDACTED') 'Named secret retained by canonical report'
        Assert-Equal $xml (Get-Content -LiteralPath $path -Raw)
    }
    Test-Gpo 'privilege assignments preserve SID lists and empty assignments' {
        Assert-Equal 2 ($parsed.SecuritySettings | Where-Object Name -eq 'SeNetworkLogonRight').Value.Count
        Assert-Equal 0 @((($parsed.SecuritySettings | Where-Object Name -eq 'SeDenyNetworkLogonRight').Value)).Count
    }
    Test-Gpo 'quoted policy CSV preserves commas and escaped quotes' {
        $parts = Split-AnalyzerPolicyCsv '1,"a,b""c",0'
        Assert-Equal 3 $parts.Count
        Assert-Equal 'a,b"c' $parts[1]
        Assert-Equal '0' $parts[2]
        Assert-Throws { Split-AnalyzerPolicyCsv '1,"unfinished' }
    }
    Test-Gpo 'security options preserve analyzer names and value types' {
        Assert-Equal $false ($parsed.SecuritySettings | Where-Object Name `
                -eq 'Microsoft network server: Digitally sign communications (always)').Value
        Assert-Equal $true ($parsed.SecuritySettings | Where-Object Name -eq 'Network access: Allow anonymous SID/Name translation').Value
        Assert-Equal 'Elevate without prompting' ($parsed.SecuritySettings | Where-Object Name `
                -like '*Behavior of the elevation prompt*').Value
        Assert-Equal 'Send NTLMv2 response only. Refuse LM & NTLM' ($parsed.SecuritySettings | Where-Object Name `
                -eq 'Network security: LAN Manager authentication level').Value
        $pipes = @($parsed.SecuritySettings | Where-Object Name -eq 'Network access: Named Pipes that can be accessed anonymously')
        Assert-Equal 2 $pipes.Count
        Assert-Equal 'custom,pipe' $pipes[1].Value
    }
    Test-Gpo 'Registry.pol decodes supported typed values and zero' {
        $rows = $parsed.RegistrySettings
        Assert-Equal 10 $rows.Count
        Assert-Equal 'hello' ($rows | Where-Object ValueName -eq 'String').Value
        Assert-Equal '%TEMP%' ($rows | Where-Object ValueName -eq 'Expand').Value
        Assert-Equal 0 ($rows | Where-Object ValueName -eq 'Zero').Value
        Assert-Equal 256 ($rows | Where-Object ValueName -eq 'BigEndian').Value
        Assert-Equal 'one|two' (($rows | Where-Object ValueName -eq 'Multi').Value -join '|')
        Assert-Equal 4294967296 ($rows | Where-Object ValueName -eq 'Qword').Value
        Assert-Equal '00FF5D00' ([BitConverter]::ToString(($rows | Where-Object ValueName -eq 'Binary').Value).Replace('-', ''))
    }
    Test-Gpo 'Registry.pol retains deletion directives and key-only entries' {
        $row = $parsed.RegistrySettings | Where-Object ValueName -eq '**del.Obsolete'
        Assert-True $row.DeletionDirective 'Deletion marker lost'
        Assert-Equal 0 $row.RawData.Length
        Assert-True ($parsed.RegistrySettings | Where-Object ValueName -eq '').KeyOnly 'Key-only entry lost'
    }
    Test-Gpo 'outer Registry.pol source identity is relative while low-level paths and bytes are preserved' {
        $fingerprints = @{}
        foreach ($rootName in @('source-a', 'source-b')) {
            foreach ($side in @('Machine', 'User')) {
                $path = Join-Path (Join-Path $temp $rootName) ($side + '/Registry.pol')
                Write-Pol $path @(@{
                        Key = 'Software\Fixture'
                        Name = 'Number'
                        Type = 4
                        Bytes = [BitConverter]::GetBytes([uint32]42)
                    }, @{
                        Key = 'Software\Fixture'
                        Name = 'Bytes'
                        Type = 3
                        Bytes = [byte[]]@(0, 255, 93, 0)
                    })
                $fingerprints[$path] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path))
                $scope = if ($side -eq 'Machine') {
                    'Computer'
                }
                else {
                    'User'
                }
                Assert-Equal $path (@(Read-AnalyzerRegistryPolicy $path $scope)[0].Source)
            }
        }
        foreach ($rootName in @('source-a', 'source-b')) {
            $policy = Read-ADAnalyzerGpo (Join-Path $temp $rootName)
            Assert-Equal 4 $policy.RegistrySettings.Count
            foreach ($scope in @('Computer', 'User')) {
                $rows = @($policy.RegistrySettings | Where-Object Scope -eq $scope)
                $source = if ($scope -eq 'Computer') {
                    'Machine/Registry.pol'
                }
                else {
                    'User/Registry.pol'
                }
                Assert-Equal 0 @($rows | Where-Object Source -ne $source).Count
                $number = $rows | Where-Object ValueName -eq Number
                $bytes = $rows | Where-Object ValueName -eq Bytes
                Assert-Equal 42 $number.Value
                Assert-True ($number.Value -is [uint32]) 'DWORD type changed'
                Assert-Equal '00-FF-5D-00' ([BitConverter]::ToString($bytes.Value))
                Assert-Equal '00-FF-5D-00' ([BitConverter]::ToString($bytes.RawData))
            }
        }
        foreach ($path in $fingerprints.Keys) {
            Assert-Equal $fingerprints[$path] ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path)))
        }
    }
    Test-Gpo 'INI XML preferences and unsupported files remain visible' {
        Assert-Equal 65538 $parsed.SysvolVersion
        Assert-Equal 2 $parsed.XmlFiles.Count
        Assert-Equal 'Preferences' ($parsed.XmlFiles | Where-Object Path -like '*Drives.xml').Kind
        Assert-Equal 'fixture.cmd' ($parsed.IniSettings | Where-Object Name -eq '0CmdLine').Value
        Assert-Equal '2,"D:fixture"' ($parsed.IniSettings | Where-Object Name -eq 'ExampleService').Value
        Assert-Equal 2 $parsed.UnparsedFiles.Count
        Assert-Equal 'Metadata' ($parsed.Files | Where-Object Path -eq 'GPT.INI').Kind
    }
    Test-Gpo 'empty policy sides and empty Registry.pol are valid' {
        $empty = Join-Path $temp 'empty'
        $null = New-Item -ItemType Directory -Path $empty
        Assert-Equal 0 (Read-ADAnalyzerGpo $empty).Files.Count
        $emptyPol = Join-Path $empty 'Machine/Registry.pol'
        Write-Pol $emptyPol @()
        Assert-Equal 0 @(Read-AnalyzerRegistryPolicy $emptyPol Computer).Count
    }
    Test-Gpo 'missing root and file roots fail clearly' {
        Assert-Throws { Read-ADAnalyzerGpo (Join-Path $temp 'missing') }
        Assert-Throws { Read-ADAnalyzerGpo $pol }
    }
    foreach ($case in @(
            @{
                Name = 'signature'
                Bytes = [byte[]]@(0, 0, 0, 0, 1, 0, 0, 0)
            }
            @{
                Name = 'truncated header'
                Bytes = [byte[]]@(80, 82, 101, 103)
            }
            @{
                Name = 'version'
                Bytes = [byte[]]@(80, 82, 101, 103, 2, 0, 0, 0)
            }
            @{
                Name = 'truncated entry'
                Bytes = [byte[]]@(80, 82, 101, 103, 1, 0, 0, 0, 91, 0)
            }
        )) {
        Test-Gpo ('Registry.pol rejects ' + $case.Name) {
            $bad = Join-Path $temp 'bad.pol'
            [IO.File]::WriteAllBytes($bad, $case.Bytes)
            Assert-Throws { Read-AnalyzerRegistryPolicy $bad Computer }
        }
    }
    foreach ($case in @(
            @{
                Name = 'oversized payload'
                Type = 3
                Bytes = [byte[]]@(1)
                Size = [uint32]::MaxValue
            }
            @{
                Name = 'odd UTF-16'
                Type = 1
                Bytes = [byte[]]@(1)
            }
            @{
                Name = 'invalid DWORD length'
                Type = 4
                Bytes = [byte[]]@(1, 2)
            }
            @{
                Name = 'invalid QWORD length'
                Type = 11
                Bytes = [byte[]]@(1, 2)
            }
        )) {
        Test-Gpo ('Registry.pol rejects ' + $case.Name) {
            $bad = Join-Path $temp 'bad.pol'
            Write-Pol $bad @(@{
                    Key = 'Software\Fixture'
                    Name = 'Bad'
                    Type = $case.Type
                    Bytes = $case.Bytes
                    Size = $case.Size
                })
            Assert-Throws { Read-AnalyzerRegistryPolicy $bad Computer }
        }
    }
    Test-Gpo 'XML parsing prohibits DTDs and rejects malformed documents' {
        $bad = Join-Path $temp 'unsafe.xml'
        Write-Text $bad '<!DOCTYPE x [<!ENTITY leak SYSTEM "file:///unread">]><x>&leak;</x>'
        Assert-Throws { Read-AnalyzerPolicyXml $bad }
        Write-Text $bad '<broken>'
        Assert-Throws { Read-AnalyzerPolicyXml $bad }
    }
    $id = [guid]'11111111-1111-1111-1111-111111111111'
    $metadata = [pscustomobject]@{
        Id = $id
        DisplayName = 'Fixture'
        Version = 65538
        Flags = 0
        Domain = 'example.invalid'
        Server = 'dc01.example.invalid'
        Links = @([pscustomobject]@{
                SOMPath = 'DC=example,DC=invalid'
                Enabled = $true
                Enforced = $false
            })
    }
    Test-Gpo 'canonical XML preserves strings booleans SID status and raw records' {
        $xml = [xml](ConvertTo-AnalyzerGpoXml $metadata $parsed)
        Assert-Equal 'Renamed, Admin' ($xml.GPO.Computer.ExtensionData.Extension.Account | Where-Object Name `
                -eq 'NewAdministratorName').SettingString
        Assert-Equal 'false' ($xml.GPO.Computer.ExtensionData.Extension.Account | Where-Object Name -eq 'PasswordComplexity').SettingBoolean
        $members = @(($xml.GPO.Computer.ExtensionData.Extension.UserRightsAssignment | Where-Object Name -eq 'SeNetworkLogonRight').Member)
        Assert-Equal 'Administrators' $members[0].Name
        Assert-Equal 'NotAttempted' $members[1].Resolution
        Assert-True ($xml.GPO.Computer.ExtensionData.Name -contains 'Registry') 'Registry records missing'
        Assert-True ($xml.GPO.Computer.ExtensionData.Name -contains 'Preferences') 'Preferences missing'
        Assert-True ($xml.GPO.Computer.ExtensionData.Name -contains 'Ini') 'Unsupported INI section missing'
        Assert-Equal 'false' $xml.GPO.VersionMismatch
    }
    Test-Gpo 'singleton registry preferences XML and INI extensions survive on both engines' {
        $single = [pscustomobject]@{
            SysvolVersion = 65538
            SecuritySettings = @()
            Files = @()
            RegistrySettings = @([pscustomobject]@{
                    Scope = 'Computer'
                    Hive = 'HKLM'
                    Key = 'Software\Fixture'
                    ValueName = 'One'
                    Type = 4
                    Value = 0
                })
            XmlFiles = @([pscustomobject]@{
                    Scope = 'Computer'
                    Kind = 'Preferences'
                    Path = 'Machine/Preferences/One.xml'
                    Xml = '<One />'
                }, [pscustomobject]@{
                    Scope = 'Computer'
                    Kind = 'Xml'
                    Path = 'Machine/Other.xml'
                    Xml = '<Other />'
                })
            IniSettings = @([pscustomobject]@{
                    Scope = 'Computer'
                    Source = 'Machine/Other.ini'
                    Section = 'Fixture'
                    Name = 'One'
                    Value = '0'
                    Analyzed = $false
                })
        }
        $xml = [xml](ConvertTo-AnalyzerGpoXml $metadata $single)
        Assert-Equal 4 $xml.GPO.Computer.SelectNodes('./ExtensionData').Count
        Assert-Equal 0 $xml.GPO.User.SelectNodes('./ExtensionData').Count
        foreach ($kind in @('Registry', 'Preferences', 'Xml', 'Ini')) {
            Assert-Equal 1 ($xml.GPO.Computer.ExtensionData | Where-Object Name -eq $kind).SelectNodes('./Extension/Record').Count
        }
        Assert-Equal '0' ($xml.GPO.Computer.ExtensionData | Where-Object Name -eq Registry).Extension.Record.Value
    }
    # Directory mocks record every endpoint and credential; no network is used.
    $script:Queries = [Collections.ArrayList]::new()
    $credential = [pscredential]::new('EXAMPLE\reader', (ConvertTo-SecureString 'fixture-only' -AsPlainText -Force))

    function Get-ADRootDSE {
        param(
            $Server,
            $Credential,
            $ErrorAction

        )
        $null = $script:Queries.Add(@{
                Command = 'RootDSE'
                Server = $Server
                Credential = $Credential
            })
        [pscustomobject]@{
            DnsHostName = 'dc01.example.invalid'
            ConfigurationNamingContext = 'CN=Configuration,DC=example,DC=invalid'
        }
    }

    function Get-ADDomain {
        param(
            $Identity,
            $Server,
            $Credential,
            $ErrorAction

        )
        $null = $script:Queries.Add(@{
                Command = 'Domain'
                Identity = $Identity
                Server = $Server
                Credential = $Credential
            })
        [pscustomobject]@{
            DNSRoot = 'example.invalid'
            DistinguishedName = 'DC=example,DC=invalid'
        }
    }
    $script:PolicyObjects = @(0..3 | ForEach-Object {
            $guid = ([guid]::Parse(('11111111-1111-1111-1111-{0:d12}' -f ($_ + 1)))).ToString('B')
            [pscustomobject]@{
                Name = $guid
                DisplayName = 'Duplicate'
                DistinguishedName = "CN=$guid,CN=Policies,CN=System,DC=example,DC=invalid"
                flags = $_
                versionNumber = 65538
                gPCFileSysPath = '\\untrusted.invalid\stolen'
                whenCreated = [datetime]'2020-01-01'
                whenChanged = [datetime]'2020-02-01'
            }
        })
    $script:SidLookupFails = $false

    function Get-ADObject {
        param(
            $LDAPFilter,
            $Filter,
            $SearchBase,
            $Properties,
            $Server,
            $Credential,
            $ErrorAction

        )
        $null = $script:Queries.Add(@{
                Command = 'Object'
                Server = $Server
                Credential = $Credential
                Filter = $Filter
                Base = $SearchBase
            })
        if ($Filter) {
            if ($script:SidLookupFails) {
                throw 'fixture lookup denied'
            }
            return [pscustomobject]@{
                sAMAccountName = 'PolicyReaders'
            }
        }
        if ($LDAPFilter -eq '(objectClass=groupPolicyContainer)') {
            return $script:PolicyObjects
        }
        if ($SearchBase -like 'CN=Sites,*') {
            return [pscustomobject]@{
                DistinguishedName = 'CN=Site,CN=Sites,CN=Configuration,DC=example,DC=invalid'
                gPLink = ('[LDAP://{0};3]' -f $script:PolicyObjects[0].DistinguishedName)
            }
        }
        [pscustomobject]@{
            DistinguishedName = 'OU=People,DC=example,DC=invalid'
            gPLink = ('[LDAP://{0};0]' -f $script:PolicyObjects[0].DistinguishedName)
        }
    }
    Test-Gpo 'metadata pins directory calls to the DC and forwards credentials' {
        $script:Queries.Clear()
        $gpos = @(Get-ADAnalyzerGpo -All -Domain 'example.invalid' -Server 'alias.example.invalid' -Credential $credential)
        Assert-Equal 4 $gpos.Count
        Assert-Equal 'alias.example.invalid' $gpos[0].RequestedServer
        Assert-Equal 'dc01.example.invalid' $gpos[0].Server
        Assert-Equal 'example.invalid' ($script:Queries | Where-Object Command -eq Domain).Identity
        foreach ($query in $script:Queries) {
            Assert-True ([object]::ReferenceEquals($credential, $query.Credential)) 'Credential was dropped'
            if ($query.Command -ne 'RootDSE') {
                Assert-Equal 'dc01.example.invalid' $query.Server
            }
        }
        Assert-Equal ('\\dc01.example.invalid\SYSVOL\example.invalid\Policies\' + $gpos[0].Id.ToString('B')) $gpos[0].PolicyPath
    }
    Test-Gpo 'selectors preserve duplicate names and unique GUID identity' {
        Assert-Equal 4 @(Get-ADAnalyzerGpo -Name Duplicate -Domain example.invalid).Count
        $gpo = @(Get-ADAnalyzerGpo -Guid $script:PolicyObjects[2].Name -Domain example.invalid)
        Assert-Equal 1 $gpo.Count
        Assert-Equal 2 $gpo[0].Flags
    }
    Test-Gpo 'metadata flags and enabled enforced links survive XML conversion' {
        $gpos = @(Get-ADAnalyzerGpo -All -Domain example.invalid)
        Assert-Equal 'AllSettingsEnabled|UserSettingsDisabled|ComputerSettingsDisabled|AllSettingsDisabled' ($gpos.GPOStatus -join '|')
        Assert-Equal 2 $gpos[0].Links.Count
        Assert-Equal $false $gpos[0].Links[1].Enabled
        Assert-Equal $true $gpos[0].Links[1].Enforced
        foreach ($gpo in $gpos) {
            $xml = [xml](ConvertTo-AnalyzerGpoXml $gpo $parsed)
            Assert-Equal ([string](($gpo.Flags -band 2) -eq 0)).ToLowerInvariant() $xml.GPO.Computer.Enabled
            Assert-Equal ([string](($gpo.Flags -band 1) -eq 0)).ToLowerInvariant() $xml.GPO.User.Enabled
        }
    }
    # The drive mock maps the requested UNC to a local fixture. Real local
    # FileSystem drives exercise path resolution and owned-drive cleanup.
    $script:DriveEvents = [Collections.ArrayList]::new()
    $script:SmbRoot = Join-Path $temp 'sysvol'
    $copy = Join-Path $script:SmbRoot ('example.invalid/Policies/' + $id.ToString('B'))
    $null = [IO.Directory]::CreateDirectory($copy)
    Copy-Item -Path (Join-Path $policyRoot '*') -Destination $copy -Recurse

    function New-PSDrive {
        param(
            $Name,
            $PSProvider,
            $Root,
            $Credential,
            $Scope,
            $ErrorAction,
            [switch]$WhatIf,
            [switch]$Confirm

        )
        $null = $script:DriveEvents.Add(@{
                Action = 'New'
                Name = $Name
                Root = $Root
                Credential = $Credential
                Scope = $Scope
            })
        Microsoft.PowerShell.Management\New-PSDrive -Name $Name -PSProvider FileSystem -Root $script:SmbRoot -Scope Script
    }

    function Remove-PSDrive {
        param(
            $Name,
            [switch]$Force,
            $ErrorAction,
            [switch]$WhatIf,
            [switch]$Confirm

        )
        $null = $script:DriveEvents.Add(@{
                Action = 'Remove'
                Name = $Name
            })
        Microsoft.PowerShell.Management\Remove-PSDrive -Name $Name -Force
    }
    Test-Gpo 'credentialed SYSVOL reads use pinned host and remove owned drive' {
        $script:DriveEvents.Clear()
        $report = Get-ADAnalyzerGpoReport -Gpo $metadata -Credential $credential -AsObject
        Assert-Equal 65538 $report.Policy.SysvolVersion
        Assert-Equal $false $report.VersionMismatch
        Assert-Equal 2 $script:DriveEvents.Count
        Assert-Equal '\\dc01.example.invalid\SYSVOL' $script:DriveEvents[0].Root
        Assert-Equal 'Local' $script:DriveEvents[0].Scope
        Assert-True ([object]::ReferenceEquals($credential, $script:DriveEvents[0].Credential)) 'SMB credential missing'
        Assert-Equal $script:DriveEvents[0].Name $script:DriveEvents[1].Name
        Assert-True (-not (Get-PSDrive $script:DriveEvents[0].Name -ErrorAction SilentlyContinue)) 'Drive leaked'
    }
    Test-Gpo 'credentialed reports resolve custom SIDs with the same target and credential' {
        $script:Queries.Clear()
        $xml = [xml](Get-ADAnalyzerGpoReport -Gpo $metadata -Credential $credential)
        $member = ($xml.GPO.Computer.ExtensionData.Extension.UserRightsAssignment | Where-Object Name -eq SeNetworkLogonRight).Member[1]
        Assert-Equal 'PolicyReaders' $member.Name
        Assert-Equal 'Resolved' $member.Resolution
        Assert-Equal 'dc01.example.invalid' $script:Queries[0].Server
        Assert-True ([object]::ReferenceEquals($credential, $script:Queries[0].Credential)) 'SID query credential missing'
        Assert-Equal "objectSid -eq 'S-1-5-21-1-2-3-1100'" $script:Queries[0].Filter
    }
    Test-Gpo 'failed SID lookup preserves the SID with an explicit status' {
        $script:SidLookupFails = $true
        try {
            $xml = [xml](Get-ADAnalyzerGpoReport -Gpo $metadata -Credential $credential -WarningAction SilentlyContinue)
        }
        finally {
            $script:SidLookupFails = $false
        }
        $member = ($xml.GPO.Computer.ExtensionData.Extension.UserRightsAssignment | Where-Object Name -eq SeNetworkLogonRight).Member[1]
        Assert-Equal 'LookupFailed' $member.Resolution
        Assert-Equal 'S-1-5-21-1-2-3-1100' $member.SID
    }
    Test-Gpo 'directory SYSVOL version mismatch is returned and warned' {
        $metadata.Version = 65539
        try {
            $report = Get-ADAnalyzerGpoReport `
                -Gpo $metadata `
                -Credential $credential `
                -AsObject `
                -WarningVariable warning `
                -WarningAction SilentlyContinue
            Assert-True $report.VersionMismatch 'Mismatch was lost'
            Assert-True ($warning.Count -gt 0) 'Mismatch warning missing'
        }
        finally {
            $metadata.Version = 65538
        }
    }
    Test-Gpo 'SYSVOL drives are cleaned after a parser failure' {
        $script:DriveEvents.Clear()
        $bad = Join-Path $copy 'User/unsafe.xml'
        Write-Text $bad '<broken>'
        try {
            Assert-Throws { Get-ADAnalyzerGpoReport -Gpo $metadata -Credential $credential }
        }
        finally {
            Remove-Item -LiteralPath $bad
        }
        Assert-Equal 2 $script:DriveEvents.Count
        Assert-Equal 'Remove' $script:DriveEvents[1].Action
        Assert-True (-not (Get-PSDrive $script:DriveEvents[0].Name -ErrorAction SilentlyContinue)) 'Failed report leaked drive'
    }
    Test-Gpo 'invalid metadata is rejected before creating a credentialed drive' {
        $script:DriveEvents.Clear()
        $metadata.Server = 'bad\host'
        try {
            Assert-Throws { Get-ADAnalyzerGpoReport -Gpo $metadata -Credential $credential }
        }
        finally {
            $metadata.Server = 'dc01.example.invalid'
        }
        Assert-Equal 0 $script:DriveEvents.Count
    }
    Test-Gpo 'empty multi-string remains an empty typed collection' {
        $emptyPol = Join-Path $temp 'empty-multi.pol'
        Write-Pol $emptyPol @(@{
                Key = 'Software\Fixture'
                Name = 'Multi'
                Type = 7
                Bytes = [byte[]]@(0, 0, 0, 0)
            })
        $row = Read-AnalyzerRegistryPolicy $emptyPol User
        Assert-Equal 0 $row.Value.Count
        Assert-True ($row.Value -is [string[]]) 'Expected an empty string array'
        Assert-Equal 'HKCU' $row.Hive
    }
    Test-Gpo 'access denied to a policy side is not treated as an absent side' {

        function script:Get-Item {
            param(
                $LiteralPath,
                [switch]$Force,
                $ErrorAction

            )
            if ($LiteralPath -like '*Machine') {
                throw [UnauthorizedAccessException]::new('fixture access denied')
            }
            Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
        }
        try {
            Assert-Throws { Read-ADAnalyzerGpo $policyRoot }
        }
        finally {
            Remove-Item Function:Get-Item
        }
    }
    Test-Gpo 'auxiliary templates and registry files are not treated as active policy' {
        Write-Text (Join-Path $policyRoot 'Machine/Scripts/GptTmpl.inf') "[System Access]`nMinimumPasswordLength=99"
        Write-Text (Join-Path $policyRoot 'Machine/Scripts/Registry.pol') 'not an active registry policy'
        $result = Read-ADAnalyzerGpo $policyRoot
        Assert-Equal 1 @($result.SecuritySettings | Where-Object Name -eq MinimumPasswordLength).Count
        Assert-Equal 0 ($result.SecuritySettings | Where-Object Name -eq MinimumPasswordLength).Value
        Assert-Equal $false ($result.IniSettings | Where-Object Value -eq 99).Analyzed
        Assert-True (@($result.UnparsedFiles | Where-Object Path `
                    -like '*Scripts*Registry.pol').Count -eq 1) 'Auxiliary binary was not inventoried'
    }
    Test-Gpo 'uncredentialed reports rebuild the trusted path without creating drives' {
        $reader = (Get-Command Read-ADAnalyzerGpo).ScriptBlock

        function script:Read-ADAnalyzerGpo {
            param($Path) $script:ReadPath = $Path
            return $script:ParsedFixture
        }
        $script:ParsedFixture = $parsed
        $script:DriveEvents.Clear()
        try {
            $null = Get-ADAnalyzerGpoReport -Gpo $metadata -AsObject
            Assert-Equal ('\\dc01.example.invalid\SYSVOL\example.invalid\Policies\' + $id.ToString('B')) $script:ReadPath
            Assert-Equal 0 $script:DriveEvents.Count
        }
        finally {
            Set-Item Function:script:Read-ADAnalyzerGpo $reader
        }
    }
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -WhatIf:$false -Confirm:$false
}
Write-Host ("{0} GPO-reader tests passed; {1} failed" -f $script:Passed, $script:Failed)
if ($script:Failed) {
    exit 1
}
