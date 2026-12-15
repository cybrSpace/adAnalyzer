[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$FixtureRoot,
    [Parameter(Mandatory)][ValidateSet('Class', 'Command')][string]$Mode
)

$ErrorActionPreference = 'Stop'
$env:ADPS_LoadDefaultDrive = '0'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This witness requires Windows.'
}
if ($Mode -ceq 'Class') {
    . (Join-Path $PackageRoot 'bin/ADAnalyzer.ps1')
    $evaluator = [ADAnalyzerGpoPolicyEvaluator]::new()
    $evaluate = {
        param($Path, $Digest)
        $evaluator.EvaluateApprovedCopiedFile($Path, $Digest)
    }
}
else {
    Import-Module -Name (Join-Path $PackageRoot 'ADEnvironment.psd1') -ErrorAction Stop
    $evaluate = {
        param($Path, $Digest)
        Test-ADAnalyzerGpoPolicy -CopiedPreferencePath $Path -ApprovedSha256 $Digest -ErrorAction Stop
    }
}

function Assert-Fixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Get-FixtureDigest([byte[]]$Bytes) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha256.ComputeHash($Bytes)).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
}

function Assert-Refused([string]$Path, [string]$Digest, [type]$Cause, [string]$ExpectedMessage) {
    $rows = [Collections.Generic.List[object]]::new()
    $failure = $null
    try {
        & $evaluate $Path $Digest | ForEach-Object { $rows.Add($_) }
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-Fixture ($rows.Count -eq 0 -and $null -ne $failure) 'Refusal produced output or succeeded'
    Assert-Fixture ($Cause.IsInstanceOfType($failure)) 'The refusal had an unexpected failure type'
    Assert-Fixture ($failure.Message -ceq $ExpectedMessage) 'The refusal changed or leaked input details'
}

Add-Type -TypeDefinition @'
using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class FixtureCopiedFileIdentity
{
    public static string[] Observe(string path)
    {
        using (var file = File.OpenRead(path))
        {
            var canonical = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandleW(file.SafeFileHandle, canonical, (uint)canonical.Capacity, 0);
            if (length < 5 || length >= canonical.Capacity)
                throw new IOException("Fixture could not observe the selected name.");
            byte[] value = new byte[52];
            if (!GetFileInformationByHandle(file.SafeFileHandle, value))
                throw new IOException("Fixture could not observe the selected file identity.");
            string id = string.Format(CultureInfo.InvariantCulture, "{0:X8}/{1:X8}{2:X8}/{3:X8}{4:X8}",
                BitConverter.ToUInt32(value, 28), BitConverter.ToUInt32(value, 44), BitConverter.ToUInt32(value, 48),
                BitConverter.ToUInt32(value, 8), BitConverter.ToUInt32(value, 4));
            return new[] { canonical.ToString().Substring(4), id };
        }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder name, uint length, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] byte[] information);
}
'@

$working = Join-Path $FixtureRoot ('copied policy ' + [Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($working)
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $sid = $identity.User
    }
    finally {
        $identity.Dispose()
    }
    $ownerRule = [Security.AccessControl.FileSystemAccessRule]::new(
        $sid, [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow
    )
    $directoryAcl = [Security.AccessControl.DirectorySecurity]::new()
    $directoryAcl.SetOwner($sid)
    $directoryAcl.SetAccessRuleProtection($true, $false)
    $directoryAcl.AddAccessRule($ownerRule)
    Set-Acl -LiteralPath $working -AclObject $directoryAcl

    $file = Join-Path $working 'Groups.xml'
    $sibling = Join-Path $working 'unrelated.xml'
    $utf8 = [Text.UTF8Encoding]::new($false)
    $content = '<Groups><User uid="fixture"><Properties cpassword="A_COPY_ONLY_SECRET" /></User></Groups>'
    $positive = $utf8.GetBytes($content)
    [IO.File]::WriteAllBytes($file, $positive)
    [IO.File]::WriteAllBytes($sibling, $positive)
    $fileAcl = [Security.AccessControl.FileSecurity]::new()
    $fileAcl.SetOwner($sid)
    $fileAcl.SetAccessRuleProtection($true, $false)
    $fileAcl.AddAccessRule($ownerRule)
    foreach ($fixtureFile in $file, $sibling) {
        Set-Acl -LiteralPath $fixtureFile -AclObject $fileAcl
    }
    $opened = [FixtureCopiedFileIdentity]::Observe($file)
    $other = [FixtureCopiedFileIdentity]::Observe($sibling)
    $path = $opened[0]
    $digest = Get-FixtureDigest $positive
    $actual = @(& $evaluate $path $digest)
    Assert-Fixture ($actual.Count -eq 1 -and $actual[0].Scope -ceq 'ApprovedCopiedFile') 'The assessment did not return only file scope'
    Assert-Fixture ($actual[0].Artifact -ceq 'Groups.xml' -and $actual[0].PhysicalFileId -ceq $opened[1] -and
        $actual[0].PhysicalFileId -cne $other[1]) 'The receipt did not identify the selected physical file'
    Assert-Fixture ($actual[0].RuleId -ceq 'GPO.Preferences.CPassword' -and $actual[0].Status -ceq 'Present' -and
        $actual[0].SecretPresent -is [bool] -and $actual[0].SecretPresent) 'The selected stored credential was not observed'
    $rendered = $actual[0] | ConvertTo-Json -Depth 10 -Compress
    Assert-Fixture (-not $rendered.Contains('A_COPY_ONLY_SECRET') -and -not $rendered.Contains($digest) -and
        -not $rendered.Contains($path.Replace('\', '\\'))) 'The result disclosed raw approval or source content'
    Write-Output 'COPIED-PREFERENCE-OWNED-READ'

    $substitute = $utf8.GetBytes($content.Replace('A_COPY_ONLY_SECRET', 'B_COPY_ONLY_SECRET'))
    [IO.File]::WriteAllBytes($file, $substitute)
    Assert-Refused $path $digest ([IO.InvalidDataException]) 'The copied preference file does not match the approved bytes.'

    $utf16 = [Text.UnicodeEncoding]::new($false, $true)
    $empty = [byte[]]($utf16.GetPreamble() + $utf16.GetBytes('<Groups/>'))
    [IO.File]::WriteAllBytes($file, $empty)
    $clear = @(& $evaluate $path (Get-FixtureDigest $empty))
    Assert-Fixture ($clear.Count -eq 1 -and $clear[0].Status -ceq 'AbsentInSelectedFile' -and
        $clear[0].SecretPresent -is [bool] -and -not $clear[0].SecretPresent) 'File-local absence was not scoped correctly'
    Assert-Fixture ($clear[0].PhysicalFileId -ceq $opened[1]) 'The same held-file identity was lost on fresh input'
    Write-Output 'COPIED-PREFERENCE-FRESH-APPROVAL'

    $markerBytes = $utf8.GetBytes('<Groups><User><Properties cpasswordPresent="true" cpassword="" /></User></Groups>')
    [IO.File]::WriteAllBytes($file, $markerBytes)
    $recorded = @(& $evaluate $path (Get-FixtureDigest $markerBytes))
    Assert-Fixture ($recorded.Count -eq 1 -and $recorded[0].Scope -ceq 'ApprovedCopiedFile' -and
        $recorded[0].PhysicalFileId -ceq $opened[1] -and $recorded[0].Status -ceq 'Unknown' -and
        $null -eq $recorded[0].SecretPresent) 'The recorded indicator was treated as a stored value or as absence'
    Assert-Fixture ($recorded[0].Reason -ceq
        'The approved file contains a recorded credential presence indicator but no stored credential value.') 'The uncertainty lost its reason'

    $mixed = $utf8.GetBytes('<Groups><User><Properties cpasswordPresent="true" cpassword="MIXED_COPY_SECRET" /></User></Groups>')
    [IO.File]::WriteAllBytes($file, $mixed)
    $mixedResult = @(& $evaluate $path (Get-FixtureDigest $mixed))
    Assert-Fixture ($mixedResult.Count -eq 1 -and $mixedResult[0].Status -ceq 'Present' -and
        $mixedResult[0].SecretPresent -is [bool] -and $mixedResult[0].SecretPresent -and
        $null -eq $mixedResult[0].Reason) 'A recorded indicator on the same node obscured the raw value'
    Assert-Fixture (-not (($mixedResult[0] | ConvertTo-Json -Depth 10 -Compress).Contains('MIXED_COPY_SECRET'))) 'Mixed input disclosed its raw value'
    Write-Output 'COPIED-PREFERENCE-RECORDED-MARKER'

    $invalid = $utf8.GetBytes('<!DOCTYPE Groups><Groups/>')
    [IO.File]::WriteAllBytes($file, $invalid)
    $xmlError = 'The approved preference XML could not be parsed with external content disabled.'
    Assert-Refused $path (Get-FixtureDigest $invalid) ([IO.InvalidDataException]) $xmlError
    $malformed = $utf8.GetBytes('<Groups')
    [IO.File]::WriteAllBytes($file, $malformed)
    Assert-Refused $path (Get-FixtureDigest $malformed) ([IO.InvalidDataException]) $xmlError
    $deep = $utf8.GetBytes(('<g>' * 65) + ('</g>' * 65))
    [IO.File]::WriteAllBytes($file, $deep)
    Assert-Refused $path (Get-FixtureDigest $deep) ([IO.InvalidDataException]) 'The approved preference XML exceeds the supported nesting depth.'
    [IO.File]::WriteAllBytes($file, [byte[]]::new((1024 * 1024) + 1))
    Assert-Refused $path $digest ([IO.InvalidDataException]) 'The approved preference file has an unsupported length.'
    Assert-Refused 'relative.xml' $digest ([ArgumentException]) 'Select one exact absolute local preference XML file.'
    Assert-Refused $path 'no-digest' ([ArgumentException]) 'An independently approved SHA-256 digest is required.'
    $siblingAcl = Get-Acl -LiteralPath $sibling
    $siblingAcl.SetAccessRuleProtection($false, $false)
    Set-Acl -LiteralPath $sibling -AclObject $siblingAcl
    Assert-Refused $other[0] $digest ([UnauthorizedAccessException]) 'Access to the approved preference file was denied.'
    $locked = [IO.File]::Open($file, 'Open', 'Read', 'None')
    try {
        Assert-Refused $path $digest ([IO.IOException]) 'The approved preference file or its physical identity could not be read.'
    }
    finally {
        $locked.Dispose()
    }
    $directoryAcl.SetAccessRuleProtection($false, $false)
    Set-Acl -LiteralPath $working -AclObject $directoryAcl
    Assert-Refused $path $digest ([UnauthorizedAccessException]) 'Access to the approved preference file was denied.'
    Write-Output 'COPIED-PREFERENCE-REFUSALS'
}
finally {
    [IO.Directory]::Delete($working, $true)
}
