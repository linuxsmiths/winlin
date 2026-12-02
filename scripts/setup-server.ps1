[CmdletBinding()]
param(
    [string]$BindAddress = '127.0.0.1',
    [ValidateRange(1, 65535)][int]$Port = 38080,
    [ValidateRange(1, 65535)][int]$HttpPort = 38444,
    [ValidateRange(1, 65535)][int]$HttpsPort = 38445,
    [string]$StateDirectory = (Join-Path $PSScriptRoot '..\.winlin-local'),
    [string]$CertificateThumbprint = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-common.ps1')
. (Join-Path $PSScriptRoot 'windows-server-setup.ps1')
Assert-WinlinWindows
$BindAddress = ConvertTo-WinlinServerAddress -Address $BindAddress
if ($Port -eq $HttpPort -or $Port -eq $HttpsPort -or $HttpPort -eq $HttpsPort) {
    throw 'Control, HTTP and HTTPS workload ports must be distinct.'
}
$state = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StateDirectory)
$sddl = "D:(A;;GX;;;$(Get-WinlinUserSid))"
$httpConfiguration = @(Invoke-WinlinNative -File netsh.exe -Arguments @('http', 'dump'))
$url = "http://${BindAddress}:$Port/"
$createdCertificate = $false
$httpUrl = "http://${BindAddress}:$HttpPort/"
$httpsUrl = "https://${BindAddress}:$HttpsPort/"
$createdBindings = @()
$createdUrls = @()
# Track only resources created here, so rollback never removes an existing endpoint or certificate.
try {
    if ($CertificateThumbprint) {
        if ($CertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Expected a SHA-1 store thumbprint (40 hex digits).' }
        $certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$CertificateThumbprint"
        if (-not $certificate.HasPrivateKey) { throw 'Certificate must have a private key in LocalMachine\My.' }
    }
    else {
        # Reuse the repository's deliberately public identity, never a real credential. Loading the
        # public DER first avoids importing/replacing a certificate already used by another binding.
        $fixtures = Join-Path $PSScriptRoot '../certs/benchmark'
        $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
            [IO.Path]::GetFullPath((Join-Path $fixtures 'server.der')))
        try { $fixtureThumbprint = $publicCertificate.Thumbprint }
        finally { $publicCertificate.Dispose() }
        $storePath = "Cert:\LocalMachine\My\$fixtureThumbprint"
        if (Test-Path -LiteralPath $storePath) {
            $certificate = Get-Item -LiteralPath $storePath
            if (-not $certificate.HasPrivateKey) {
                throw 'The benchmark certificate already exists without its private key; resolve the store entry before retrying.'
            }
        }
        else {
            Assert-WinlinAdministrator
            Initialize-WinlinPrivateDirectory -Path $state
            $password = ConvertTo-SecureString 'winlin-public-benchmark' -AsPlainText -Force
            $certificate = Import-PfxCertificate -FilePath (Join-Path $fixtures 'server.pfx') `
                -CertStoreLocation 'Cert:\LocalMachine\My' -Password $password
            $createdCertificate = $true
        }
        Write-Warning 'Using the PUBLIC benchmark certificate/key; this provides no trustworthy server identity.'
    }
    $thumbprint = $certificate.Thumbprint
    $bindingEndpoint = "${BindAddress}:$HttpsPort"
    # Reuse only an identical binding. Never change another application's certificate or TLS policy.
    $binding = Get-WinlinHttpEntry -Configuration $httpConfiguration -Kind sslcert -Key ipport -Value $bindingEndpoint
    $expectedBinding = @{
        certhash = $thumbprint; certstorename = 'MY'; appid = '{49071664-1d0a-4a82-bbb2-72878abc7ca2}'
        disablehttp2 = 'enable'; disablequic = 'enable'; disablelegacytls = 'enable'; disabletls12 = 'enable'
    }
    if ($null -ne $binding) {
        foreach ($key in $expectedBinding.Keys) {
            if ($binding[$key] -ne $expectedBinding[$key]) {
                throw "Existing TLS binding $bindingEndpoint has a different $key; resolve it manually."
            }
        }
        foreach ($key in @('disabletls13', 'clientcertnegotiation', 'dsmapperusage', 'reject')) {
            if ($binding[$key] -eq 'enable') {
                throw "Existing TLS binding $bindingEndpoint enables $key; resolve it manually."
            }
        }
    }
    else {
        Assert-WinlinAdministrator
        Initialize-WinlinPrivateDirectory -Path $state
        Invoke-WinlinNative -File netsh.exe -Arguments @('http', 'add', 'sslcert', "ipport=$bindingEndpoint",
            "certhash=$thumbprint", 'certstorename=MY', 'appid={49071664-1d0a-4a82-bbb2-72878abc7ca2}',
            'disablehttp2=enable', 'disablequic=enable', 'disablelegacytls=enable', 'disabletls12=enable') | Out-Host
        $createdBindings += $bindingEndpoint
    }
    foreach ($reservation in @($url, $httpUrl, $httpsUrl)) {
        $existing = Get-WinlinHttpEntry -Configuration $httpConfiguration -Kind urlacl -Key url -Value $reservation
        if ($null -ne $existing) {
            if ($existing['sddl'] -ne $sddl) {
                throw "URL reservation $reservation does not grant exclusive listen access to this account; resolve it manually."
            }
            continue
        }
        Assert-WinlinAdministrator
        Initialize-WinlinPrivateDirectory -Path $state
        Invoke-WinlinNative -File netsh.exe -Arguments @('http', 'add', 'urlacl', "url=$reservation",
            "sddl=$sddl") | Out-Host
        $createdUrls += $reservation
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $pin = ([BitConverter]::ToString($sha.ComputeHash($certificate.RawData))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    [pscustomobject]@{
        BindAddress = $BindAddress
        Port = $Port
        HttpPort = $HttpPort
        HttpsPort = $HttpsPort
        Url = $url
        HttpUrl = $httpUrl
        HttpsUrl = $httpsUrl
        Urls = $createdUrls
        SslEndpoints = $createdBindings
        CertificateThumbprint = $thumbprint
        CertificateSha256 = $pin
        CreatedCertificate = $createdCertificate
    }
}
catch {
    # Cleanup warnings must not prevent later rollback actions or replace the provisioning error.
    foreach ($reservation in $createdUrls) {
        $null = Invoke-WinlinCleanup -Description 'URL reservation' -Action {
            Invoke-WinlinNative -File netsh.exe -Arguments @('http', 'delete', 'urlacl', "url=$reservation")
        }
    }
    foreach ($bindingEndpoint in $createdBindings) {
        $null = Invoke-WinlinCleanup -Description 'certificate binding' -Action {
            Invoke-WinlinNative -File netsh.exe -Arguments @('http', 'delete', 'sslcert', "ipport=$bindingEndpoint")
        }
    }
    if ($createdCertificate) {
        $null = Invoke-WinlinCleanup -Description 'test certificate' -Action {
            Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($certificate.Thumbprint)"
        }
    }
    throw
}
