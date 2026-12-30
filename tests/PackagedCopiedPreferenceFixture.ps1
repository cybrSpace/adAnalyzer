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
        param($Path, $Digest, $Approval)
        if ($null -ne $Approval) {
            return $evaluator.EvaluateApprovedCopiedFile($Path, $Digest, $Approval)
        }
        $evaluator.EvaluateApprovedCopiedFile($Path, $Digest)
    }
}
else {
    $copyModule = Import-Module -Name (Join-Path $PackageRoot 'ADEnvironment.psd1') -ErrorAction Stop -PassThru
    $evaluate = {
        param($Path, $Digest, $Approval)
        if ($null -ne $Approval) {
            return Test-ADAnalyzerGpoPolicy -CopiedPreferencePath $Path -ApprovedSha256 $Digest -CopyApproval $Approval -ErrorAction Stop
        }
        Test-ADAnalyzerGpoPolicy -CopiedPreferencePath $Path -ApprovedSha256 $Digest -ErrorAction Stop
    }
}

function Assert-Fixture([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

# Observe caught fallback attempts in the scope that owns the packaged evaluator.
$fallback = @{ Attempts = 0 }
$guard = {
    param($Counter)
    $script:copyFallback = $Counter
    Set-Item -LiteralPath 'Function:script:Stop-CopyFallback' -Value {
        $script:copyFallback.Attempts++
        throw 'Unexpected policy or directory lookup for one approved local copy.'
    }
    foreach ($name in 'Read-ADAnalyzerGpo', 'Get-ADAnalyzerGpo', 'Get-ADAnalyzerGpoReport',
        'Get-ADDomain', 'Get-ADObject', 'Get-ADRootDSE', 'New-PSDrive') {
        Set-Alias -Scope Script -Name $name -Value Stop-CopyFallback -Force
        $resolved = Get-Command -Name $name -ErrorAction Stop
        if ($resolved.CommandType -ne 'Alias' -or $resolved.Definition -cne 'Stop-CopyFallback') {
            throw 'Missing copied policy guard.'
        }
    }
    Set-Alias -Scope Script -Name Invoke-CopyGuardProbe -Value Stop-CopyFallback
    try { Invoke-CopyGuardProbe } catch {}
    Remove-Item -LiteralPath 'Alias:Invoke-CopyGuardProbe'
    if ($Counter.Attempts -ne 1) { throw 'Copied policy guard missed a caught attempt.' }
    $Counter.Attempts = 0
}
if ($Mode -ceq 'Class') { . $guard $fallback }
else { & $copyModule $guard $fallback }

function Get-FixtureDigest([byte[]]$Bytes) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha256.ComputeHash($Bytes)).Replace('-', '')
    }
    finally {
        $sha256.Dispose()
    }
}

function Assert-Refused([string]$Path, [string]$Digest, [type]$Cause, [string]$ExpectedMessage, $Approval = $null) {
    $rows = [Collections.Generic.List[object]]::new()
    $failure = $null
    try {
        & $evaluate $Path $Digest $Approval *>&1 | ForEach-Object { $rows.Add($_) }
    }
    catch {
        $failure = $_.Exception.GetBaseException()
    }
    Assert-Fixture ($rows.Count -eq 0 -and $null -ne $failure) 'Refusal produced output or succeeded'
    Assert-Fixture ($Cause.IsInstanceOfType($failure)) 'The refusal had an unexpected failure type'
    Assert-Fixture ($failure.Message -ceq $ExpectedMessage) 'The refusal changed or leaked input details'
}

function Assert-ScopedCopy($Approval, $Expected, $Agreement, $Gap) {
    $start = [DateTimeOffset]::UtcNow
    $rows = @(& $evaluate $path $Approval.Sha256 $Approval *>&1)
    $finish = [DateTimeOffset]::UtcNow
    $row = $rows[0]
    $proof = $row.Provenance
    Assert-Fixture ($rows.Count -eq 1 -and $row.Scope -ceq 'ApprovedCopiedFile' -and
        $row.RuleId -ceq 'GPO.Preferences.CPassword' -and $row.Artifact -ceq 'Groups.xml' -and
        @($row.PSObject.Properties).Count -eq 8 -and
        $row.PhysicalFileId -ceq $opened[1] -and $row.Status -ceq $Expected -and
        $proof.VersionStatus -ceq $Agreement -and $proof.Reason -ceq $Gap -and
        $proof.FullFileCoverage -eq $Approval.FullFileCoverage -and
        $proof.WithinApprovedInterval -eq ($Gap -cne 'CopyIntervalUnverified') -and
        $proof.ReadStartedAt -ge $start -and $proof.ReadFinishedAt -ge $proof.ReadStartedAt -and
        $proof.ReadFinishedAt -le $finish) 'The scoped copy lost its authority, timing or result.'
    if ($Expected -ceq 'Unknown') {
        Assert-Fixture ($null -eq $row.SecretPresent -and $row.Reason -ceq $Gap) 'An uncertain absence became definite.'
    }
    else {
        Assert-Fixture ($null -eq $row.Reason -and $row.SecretPresent -is [bool] -and
            $row.SecretPresent -eq ($Expected -ceq 'Present')) 'Qualified copied evidence was lost.'
    }
    $json = $row | ConvertTo-Json -Depth 10 -Compress
    foreach ($sentinel in @($Approval.Sha256, $path.Replace('\', '\\'), $sid.Value, 'COPY_ONLY_SECRET', 'INVALID_COPY_TOKEN')) {
        Assert-Fixture (-not $json.Contains($sentinel)) 'The approved copy receipt exposed withheld input.'
    }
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

    Assert-Fixture ($null -eq $actual[0].PSObject.Properties['Provenance']) 'Legacy file-only output changed.'
    $now = [DateTimeOffset]::UtcNow
    $approval = @{
        Path = $path
        Sha256 = $digest
        PhysicalFileId = $opened[1]
        ReaderSid = $sid.Value
        ValidFrom = $now.AddMinutes(-5)
        ValidThrough = $now.AddMinutes(5)
        DirectoryVersion = '65537'
        CopyVersion = '65537'
        FullFileCoverage = $true
    }
    Assert-ScopedCopy $approval Present Match $null
    $mismatch = $approval.Clone()
    $mismatch.CopyVersion = '65538'
    $mismatch.FullFileCoverage = $false
    Assert-ScopedCopy $mismatch Present Mismatch CopyVersionMismatch
    $wrong = $approval.Clone()
    $wrong.PhysicalFileId = $other[1]
    $wrongSource = 'The approved copied policy does not match this file and reader.'
    Assert-Refused $path $digest ([IO.InvalidDataException]) $wrongSource $wrong
    $wrong = $approval.Clone()
    $wrong.ReaderSid = 'S-1-0-0'
    Assert-Refused $path $digest ([IO.InvalidDataException]) $wrongSource $wrong
    Assert-Refused $other[0] $digest ([IO.InvalidDataException]) 'The approved copied policy does not match this selection.' $approval

    # Both files carry the approved bytes. Keep the selected object alive while
    # its name is absent, then put the other object at that exact name.
    $parked = Join-Path $working 'held-original.xml'
    [IO.File]::Move($file, $parked)
    try {
        Assert-Refused $path $digest ([IO.IOException]) 'The approved preference file or its physical identity could not be read.' $approval
        [IO.File]::Move($sibling, $file)
        try {
            $replacement = [FixtureCopiedFileIdentity]::Observe($file)
            Assert-Fixture ($replacement[0] -ceq $path -and $replacement[1] -cne $opened[1] -and
                (Get-FixtureDigest ([IO.File]::ReadAllBytes($file))) -ceq $digest) 'The identical-byte replacement did not isolate file identity.'
            Assert-Refused $path $digest ([IO.InvalidDataException]) $wrongSource $approval
        }
        finally { [IO.File]::Move($file, $sibling) }
    }
    finally { [IO.File]::Move($parked, $file) }
    Assert-ScopedCopy $approval Present Match $null

    # Change only the decisive bytes. The independently recorded versions and physical file stay fixed.
    $absent = $utf8.GetBytes($content.Replace('A_COPY_ONLY_SECRET', ''))
    $approvedEmpty = $approval.Clone()
    $approvedEmpty.Sha256 = Get-FixtureDigest $absent
    [IO.File]::WriteAllBytes($file, $absent)
    Assert-Refused $path $digest ([IO.InvalidDataException]) 'The copied preference file does not match the approved bytes.' $approval
    Assert-Refused $path $approvedEmpty.Sha256 ([IO.InvalidDataException]) 'The approved copied policy does not match this selection.' $approval
    Assert-ScopedCopy $approvedEmpty AbsentInSelectedFile Match $null
    $mismatch.Sha256 = $approvedEmpty.Sha256
    Assert-ScopedCopy $mismatch Unknown Mismatch CopyVersionMismatch
    $unproven = $approvedEmpty.Clone()
    $unproven.FullFileCoverage = $false
    Assert-ScopedCopy $unproven Unknown Match CopyCoverageUnverified
    $stale = $approvedEmpty.Clone()
    $stale.ValidThrough = $now.AddMinutes(-1)
    Assert-ScopedCopy $stale Unknown Match CopyIntervalUnverified
    $future = $approvedEmpty.Clone()
    $future.ValidFrom = $now.AddMinutes(3)
    Assert-ScopedCopy $future Unknown Match CopyIntervalUnverified
    $missingMetadata = $approvedEmpty.Clone()
    $missingMetadata.DirectoryVersion = $null
    Assert-ScopedCopy $missingMetadata Unknown Unverified CopyVersionUnverified
    foreach ($bad in @($null, 'INVALID_COPY_TOKEN', '4294967296', '65537 ', 65537, @('65537','65537'))) {
        $uncertain = $approvedEmpty.Clone()
        $uncertain.CopyVersion = $bad
        Assert-ScopedCopy $uncertain Unknown Unverified CopyVersionUnverified
    }
    $malformedBytes = $utf8.GetBytes('<Groups INVALID_COPY_TOKEN')
    $unsafeXml = $approval.Clone()
    $unsafeXml.Sha256 = Get-FixtureDigest $malformedBytes
    [IO.File]::WriteAllBytes($file, $malformedBytes)
    Assert-Refused $path $unsafeXml.Sha256 ([IO.InvalidDataException]) 'The approved preference XML could not be parsed with external content disabled.' $unsafeXml
    $held = [IO.File]::Open($file, 'Open', 'Read', 'None')
    try {
        Assert-Refused $path $unsafeXml.Sha256 ([IO.IOException]) 'The approved preference file or its physical identity could not be read.' $unsafeXml
    }
    finally { $held.Dispose() }

    $substitute = $utf8.GetBytes($content.Replace('A_COPY_ONLY_SECRET', 'B_COPY_ONLY_SECRET'))
    [IO.File]::WriteAllBytes($file, $substitute)
    Assert-Refused $path $digest ([IO.InvalidDataException]) 'The copied preference file does not match the approved bytes.' $approval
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
    $markerApproval = $approval.Clone()
    $markerApproval.Sha256 = Get-FixtureDigest $markerBytes
    $marker = @(& $evaluate $path $markerApproval.Sha256 $markerApproval *>&1)
    Assert-Fixture ($marker.Count -eq 1 -and $marker[0].Status -ceq 'Unknown' -and
        $marker[0].Reason -ceq $recorded[0].Reason -and $null -eq $marker[0].SecretPresent -and
        $null -eq $marker[0].Provenance.Reason) 'Version agreement overruled recorded-only uncertainty.'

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
    Assert-Refused $path $digest ([UnauthorizedAccessException]) 'Access to the approved preference file was denied.' $approval
    Assert-Fixture ($fallback.Attempts -eq 0) 'A copied-file evaluation attempted a policy or directory fallback.'
    Write-Output 'COPIED-PREFERENCE-MISSING-AND-REPLACED'
    Write-Output 'COPIED-PREFERENCE-BOUND-VERSIONS'
    Write-Output 'COPIED-PREFERENCE-REFUSALS'
}
finally {
    [IO.Directory]::Delete($working, $true)
}
