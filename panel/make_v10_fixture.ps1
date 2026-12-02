param([string]$OutDir = "$PSScriptRoot\testenv")

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $OutDir | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class DpApi {
    [StructLayout(LayoutKind.Sequential)]
    public struct Blob { public int cb; public IntPtr pb; }
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CryptProtectData(ref Blob pIn, string desc, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, int flags, out Blob pOut);
    [DllImport("kernel32.dll")]
    public static extern IntPtr LocalFree(IntPtr h);
}
"@

$key = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Fill($key)

$in = New-Object DpApi+Blob
$in.cb = $key.Length
$in.pb = [Runtime.InteropServices.Marshal]::AllocHGlobal($key.Length)
[Runtime.InteropServices.Marshal]::Copy($key, 0, $in.pb, $key.Length)
$out = New-Object DpApi+Blob
if (-not [DpApi]::CryptProtectData([ref]$in, $null, [IntPtr]::Zero, [IntPtr]::Zero,
                                   [IntPtr]::Zero, 0, [ref]$out)) {
    throw "CryptProtectData failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}
$protected = New-Object byte[] $out.cb
[Runtime.InteropServices.Marshal]::Copy($out.pb, $protected, 0, $out.cb)
[DpApi]::LocalFree($out.pb) | Out-Null
[Runtime.InteropServices.Marshal]::FreeHGlobal($in.pb)

$nonce = New-Object byte[] 12
[System.Security.Cryptography.RandomNumberGenerator]::Fill($nonce)
$plain = [Text.Encoding]::UTF8.GetBytes("v10-secret")
$ct = New-Object byte[] $plain.Length
$tag = New-Object byte[] 16
$aes = [System.Security.Cryptography.AesGcm]::new($key, 16)
$aes.Encrypt($nonce, $plain, $ct, $tag)
$aes.Dispose()

$blob = New-Object System.Collections.Generic.List[byte]
$blob.AddRange([Text.Encoding]::ASCII.GetBytes("v10"))
$blob.AddRange($nonce)
$blob.AddRange($ct)
$blob.AddRange($tag)

[IO.File]::WriteAllText((Join-Path $OutDir "v10_blob.b64"), [Convert]::ToBase64String($blob.ToArray()))
[IO.File]::WriteAllText((Join-Path $OutDir "protected.b64"), [Convert]::ToBase64String($protected))

# Discord token encrypted with the same key: nonce|ct|tag, base64
$token = "MTIzNDU2Nzg5MDEyMzQ1Njc4R0FCQ0RFLmFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OQ"
$tplain = [Text.Encoding]::UTF8.GetBytes($token)
$tnonce = New-Object byte[] 12
[System.Security.Cryptography.RandomNumberGenerator]::Fill($tnonce)
$tct = New-Object byte[] $tplain.Length
$ttag = New-Object byte[] 16
$taes = [System.Security.Cryptography.AesGcm]::new($key, 16)
$taes.Encrypt($tnonce, $tplain, $tct, $ttag)
$taes.Dispose()
$tblob = New-Object System.Collections.Generic.List[byte]
$tblob.AddRange($tnonce)
$tblob.AddRange($tct)
$tblob.AddRange($ttag)
[IO.File]::WriteAllText((Join-Path $OutDir "discord_enc.b64"), [Convert]::ToBase64String($tblob.ToArray()))

Write-Output ("key blob={0} protected={1}" -f $blob.Count, $protected.Length)
