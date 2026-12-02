$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
. (Join-Path $root 'scripts/windows-common.ps1')
if (-not ('Winlin.HttpConfiguration' -as [type])) {
    Add-Type -Path (Join-Path $root 'scripts/windows-http-config.cs')
}

# Decode SDK-layout x64 records without invoking Windows APIs or changing the host.
# The TLS record reproduces the flags/hash reported by the existing-binding failure.
$allocations = [Collections.Generic.List[IntPtr]]::new()
try {
    $buffer = [Runtime.InteropServices.Marshal]::AllocHGlobal(88)
    $allocations.Add($buffer)
    [Runtime.InteropServices.Marshal]::Copy([byte[]]::new(88), 0, $buffer, 88)
    $hashText = '672e3e8547ea52ecee6ee7f79ca721401650bd0b'
    [byte[]]$hashBytes = for ($index = 0; $index -lt $hashText.Length; $index += 2) {
        [Convert]::ToByte($hashText.Substring($index, 2), 16)
    }
    $hash = [Runtime.InteropServices.Marshal]::AllocHGlobal($hashBytes.Length)
    $allocations.Add($hash)
    [Runtime.InteropServices.Marshal]::Copy($hashBytes, 0, $hash, $hashBytes.Length)
    $store = [Runtime.InteropServices.Marshal]::StringToHGlobalUni('MY')
    $allocations.Add($store)

    # Offsets follow HTTP_SERVICE_CONFIG_SSL_SET in the x64 Windows SDK, not a
    # managed struct instantiated by the implementation under test.
    [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 8, $hashBytes.Length)
    [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, 16, $hash)
    $applicationId = [Guid]'49071664-1d0a-4a82-bbb2-72878abc7ca2'
    [Runtime.InteropServices.Marshal]::Copy($applicationId.ToByteArray(), 0,
        [IntPtr]::Add($buffer, 24), 16)
    [Runtime.InteropServices.Marshal]::WriteIntPtr($buffer, 40, $store)
    [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 80, 0x1430)
    $decoder = [Winlin.HttpConfiguration].GetMethod(
        'DecodeSslBinding', [Reflection.BindingFlags]'Static,NonPublic')
    $binding = $decoder.Invoke($null, @($buffer))
    if ($binding['certhash'] -ne $hashText -or $binding['certstorename'] -ne 'MY' -or
        $binding['appid'] -ne "{$applicationId}" -or
        $binding['disablehttp2'] -ne 'enable' -or $binding['disablequic'] -ne 'enable' -or
        $binding['disablelegacytls'] -ne 'enable' -or $binding['disabletls12'] -ne 'enable' -or
        $binding['disabletls13'] -ne 'disable' -or $binding['reject'] -ne 'disable') {
        throw 'Existing native TLS binding was decoded incorrectly.'
    }
    [Runtime.InteropServices.Marshal]::WriteInt32($buffer, 80, 0x147B)
    $binding = $decoder.Invoke($null, @($buffer))
    foreach ($flag in @('disabletls13', 'dsmapperusage', 'clientcertnegotiation', 'reject')) {
        if ($binding[$flag] -ne 'enable') { throw "Conflicting TLS flag $flag was lost." }
    }

    # URL ACLs must be queried independently; netsh dump can omit them as well.
    $reservation = [Runtime.InteropServices.Marshal]::AllocHGlobal(16)
    $allocations.Add($reservation)
    $sddl = 'D:(A;;GX;;;S-1-5-21-1-2-3-1001)'
    $descriptor = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($sddl)
    $allocations.Add($descriptor)
    [Runtime.InteropServices.Marshal]::WriteIntPtr($reservation, 0, [IntPtr]::Zero)
    [Runtime.InteropServices.Marshal]::WriteIntPtr($reservation, 8, $descriptor)
    $decoder = [Winlin.HttpConfiguration].GetMethod(
        'DecodeUrlReservation', [Reflection.BindingFlags]'Static,NonPublic')
    $entry = $decoder.Invoke($null, @($reservation))
    if ($entry['sddl'] -ne $sddl) { throw 'Existing URL reservation SDDL was lost.' }
}
finally {
    foreach ($allocation in $allocations) {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($allocation)
    }
}
Write-Host 'Native HTTP.sys record decoding tests passed (no Windows APIs invoked).'

# Windows resolves domain-relative aliases in its security-descriptor parser. Linux cannot
# execute that parser, so the portable setup fixture separately exercises its normalized result.
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $aliasAcl = [Security.AccessControl.RawSecurityDescriptor]::new('D:(A;;GX;;;LA)')
    $administratorSid = $aliasAcl.DiscretionaryAcl[0].SecurityIdentifier.Value
    $expected = Get-WinlinUrlAccessSignature -Sddl "D:(A;;GX;;;$administratorSid)"
    foreach ($equivalent in @(
        'D:(A;;GX;;;LA)',
        "D:(A;;0x20000000;;;$administratorSid)",
        'O:SYG:SYD:(A;;GX;;;LA)'
    )) {
        if ((Get-WinlinUrlAccessSignature -Sddl $equivalent) -ne $expected) {
            throw 'Equivalent URL ACL SID/rights notation was rejected.'
        }
    }
    foreach ($conflicting in @(
        'D:(A;;GA;;;LA)',
        'D:(A;;GX;;;WD)',
        'D:(D;;GX;;;LA)',
        'D:(A;;GX;;;LA)(A;;GX;;;WD)',
        'D:NO_ACCESS_CONTROL'
    )) {
        if ((Get-WinlinUrlAccessSignature -Sddl $conflicting) -eq $expected) {
            throw 'A conflicting URL ACL was accepted.'
        }
    }
    Write-Host 'Windows URL ACL alias/permission normalization tests passed.'
}
