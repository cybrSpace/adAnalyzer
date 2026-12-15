[CmdletBinding()]
param([Parameter(Mandatory)][byte[]]$CanonicalInventory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-FixtureSha256 {
    param([byte[]]$Bytes)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-', '')
    }
    finally {
        $hash.Dispose()
    }
}

if ($PSVersionTable.PSEdition -ceq 'Desktop') {
    Microsoft.PowerShell.Utility\Add-Type -AssemblyName System.Security
    $rsa = [Security.Cryptography.RSACng]::new(2048)
}
else {
    $rsa = [Security.Cryptography.RSA]::Create()
}
$certificate = $null
try {
    if ($PSVersionTable.PSEdition -ceq 'Desktop' -and -not $rsa.Key.IsEphemeral) {
        throw 'The Desktop installer fixture requires an ephemeral signing key.'
    }
    $rsa.KeySize = 2048
    $issuer = [Security.Cryptography.X509Certificates.X500DistinguishedName]::new('CN=Disposable ADAnalyzer Windows packaging fixture')
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $issuer, $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    $now = [datetimeoffset]::UtcNow
    if ($PSVersionTable.PSEdition -ceq 'Desktop') {
        $certificate = $request.CreateSelfSigned($now.AddMinutes(-1), $now.AddHours(1))
    }
    else {
        $generator = [Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA(
            $rsa, [Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $certificate = $request.Create($issuer, $generator, $now.AddMinutes(-1), $now.AddHours(1), [byte[]](1))
    }

    $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($certificate)
    if ($PSVersionTable.PSEdition -cne 'Desktop') {
        $signer.PrivateKey = $rsa
    }
    $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')

    $content = [Security.Cryptography.Pkcs.ContentInfo]::new($CanonicalInventory)
    $signed = [Security.Cryptography.Pkcs.SignedCms]::new($content)
    $signed.ComputeSignature($signer, $true)
    [pscustomobject]@{
        Envelope = $signed.Encode()
        Signer = Get-FixtureSha256 $certificate.RawData
        Inventory = Get-FixtureSha256 $CanonicalInventory
    }
}
finally {
    if ($null -ne $certificate) {
        $certificate.Dispose()
    }
    $rsa.Dispose()
}
