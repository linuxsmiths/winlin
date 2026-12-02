$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$engine = (Get-Process -Id $PID).Path
$fixture = Join-Path $root ('.winlin-setup-test-' + [Guid]::NewGuid().ToString())

# Run real setup logic with simulated native resources, never changing the host configuration.
function Invoke-ServerSetupFixture {
    param([hashtable]$Overrides = @{}, [int]$ExpectedStatus = 0)
    $state = @{
        Admin = $true; CertificateExists = $true; BindingExists = $false
        ExistingUrls = @(); BadBinding = $false; BadUrl = $false
        FirewallExists = $false; FirewallGroup = 'Winlin native server'; FirewallClient = '172.16.0.14'
        Marker = $true; Proxies = @{}; FailUrlPort = 0
        Calls = @(); Queries = @(); QueryFailure = $false
        CreatedUrls = @(); CreatedBindings = @(); AllowedClient = ''
        UserSid = 'S-1-5-21-1-2-3-1001'; UseAccountAlias = $false
    }
    foreach ($key in $Overrides.Keys) { $state[$key] = $Overrides[$key] }
    $statePath = Join-Path $fixture 'state.json'
    $state | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $statePath
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $output = @(& $engine -NoProfile -ExecutionPolicy Bypass -File `
        (Join-Path $fixture 'exercise.ps1') 2>&1)
    if ($LASTEXITCODE -ne $ExpectedStatus) {
        $settings = $Overrides | ConvertTo-Json -Compress -Depth 5
        throw "Setup fixture ($settings) exit $LASTEXITCODE, expected ${ExpectedStatus}: $output"
    }
    return [PSCustomObject]@{
        Output = $output -join "`n"
        State = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    }
}

try {
    $scripts = Join-Path $fixture 'scripts'
    $certificates = Join-Path $fixture 'certs/benchmark'
    New-Item -ItemType Directory -Path $scripts, $certificates -Force | Out-Null
    foreach ($name in @('setup-server.ps1', 'windows-server-setup.ps1')) {
        Copy-Item -LiteralPath (Join-Path $root "scripts/$name") -Destination $scripts
    }
    Copy-Item -LiteralPath (Join-Path $root 'scripts/windows-common.ps1') `
        -Destination (Join-Path $scripts 'real-common.ps1')
    Copy-Item -LiteralPath (Join-Path $root 'certs/benchmark/server.der') -Destination $certificates
    Set-Content -LiteralPath (Join-Path $scripts 'windows-common.ps1') -Value @'
. (Join-Path $PSScriptRoot 'real-common.ps1')
$script:statePath = Join-Path $PSScriptRoot '../state.json'
$script:fixtureState = Get-Content -LiteralPath $script:statePath -Raw | ConvertFrom-Json
$script:fixturePublicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../certs/benchmark/server.der')))

# Persist each mutation so failures and rollback remain observable to the parent test.
function Save-FixtureState {
    $script:fixtureState | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $script:statePath
}
# Replace only native platform, identity, and privilege operations.
function Assert-WinlinWindows {}
function Get-WinlinUserSid { return $script:fixtureState.UserSid }
# Model native alias resolution only; actual Windows DACL normalization is tested separately.
function Get-WinlinUrlAccessSignature {
    param($Sddl)
    return $Sddl.Replace(';;;LA)', ';;;S-1-5-21-1-2-3-500)')
}
function Assert-WinlinAdministrator {
    if (-not $script:fixtureState.Admin) {
        $callers = (Get-PSCallStack | ForEach-Object { "$($_.Command):$($_.ScriptLineNumber)" }) -join ' > '
        throw "Run this operation in an elevated PowerShell terminal. Callers: $callers"
    }
}
# Simulate directory provisioning without modifying ACLs on the test host.
function Initialize-WinlinPrivateDirectory {
    param($Path)
    $script:fixtureState.Calls += 'private-directory'
    Save-FixtureState
}
# A store entry retains the fixture bytes but models an accessible private key.
function Get-Item {
    param($LiteralPath)
    if ($LiteralPath -notlike 'Cert:*') { throw "Unexpected store lookup: $LiteralPath" }
    return [PSCustomObject]@{
        HasPrivateKey = $true; Thumbprint = $script:fixturePublicCertificate.Thumbprint
        RawData = $script:fixturePublicCertificate.RawData
    }
}
# Only certificate and proxy registry paths are simulated.
function Test-Path {
    param($LiteralPath)
    if ($LiteralPath -like 'Cert:*') { return $script:fixtureState.CertificateExists }
    if ($LiteralPath -like 'HKLM:*') { return @($script:fixtureState.Proxies.PSObject.Properties).Count -gt 0 }
    return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
# Record certificate creation and provide the same store entry as subsequent lookups.
function Import-PfxCertificate {
    param($FilePath, $CertStoreLocation, $Password)
    $script:fixtureState.CertificateExists = $true
    $script:fixtureState.Calls += 'import-certificate'
    Save-FixtureState
    return Get-Item -LiteralPath 'Cert:\LocalMachine\My\fixture'
}
# Simulate rollback without deleting host files or certificates.
function Remove-Item {
    param($LiteralPath)
    $script:fixtureState.Calls += "remove:$LiteralPath"
    Save-FixtureState
}
# Model exact native records even when netsh dump omits all endpoint configuration.
function Get-WinlinHttpEntry {
    param($Kind, $Value)
    $script:fixtureState.Queries += "$Kind $Value"
    Save-FixtureState
    if ($script:fixtureState.QueryFailure) { throw 'HTTP.sys configuration query failed: Access is denied.' }
    if ($Kind -eq 'sslcert') {
        if (-not $script:fixtureState.BindingExists) { return $null }
        $tls12 = 'enable'
        if ($script:fixtureState.BadBinding) { $tls12 = 'disable' }
        return @{
            certhash = $script:fixturePublicCertificate.Thumbprint
            appid = '{49071664-1d0a-4a82-bbb2-72878abc7ca2}'; certstorename = 'MY'
            disablehttp2 = 'enable'; disablequic = 'enable'; disablelegacytls = 'enable'
            disabletls12 = $tls12; disabletls13 = 'disable'
            dsmapperusage = 'disable'; clientcertnegotiation = 'disable'; reject = 'disable'
        }
    }
    foreach ($port in $script:fixtureState.ExistingUrls) {
        $scheme = 'http'
        if ($port -eq 38445) { $scheme = 'https' }
        if ($Value -ne "$scheme`://172.16.0.15:$port/") { continue }
        $sid = $script:fixtureState.UserSid
        if ($script:fixtureState.UseAccountAlias) { $sid = 'LA' }
        if ($script:fixtureState.BadUrl) { $sid = 'S-1-1-0' }
        return @{ sddl = "D:(A;;GX;;;$sid)" }
    }
    return $null
}
# Retain every netsh write, including cleanup, and reject duplicate resource creation.
function Invoke-WinlinNative {
    param($File, $Arguments)
    if ($File -ne 'netsh.exe') { throw "Unexpected native tool: $File" }
    if (($Arguments -join ' ') -eq 'http dump') { return }
    $script:fixtureState.Calls += $Arguments -join ' '
    Save-FixtureState
    if (($Arguments -join ' ') -like 'http add sslcert*' -and $script:fixtureState.BindingExists) {
        throw 'SSL Certificate add failed, Error: 183'
    }
    if ($Arguments -contains 'add' -and
        $Arguments -contains "url=http://172.16.0.15:$($script:fixtureState.FailUrlPort)/") {
        throw 'simulated URL provisioning failure'
    }
}
# Return only synthetic proxy values.
function Get-ItemProperty {
    param($LiteralPath)
    return $script:fixtureState.Proxies
}
# Model managed firewall identity separately from rule permissions.
function Get-NetFirewallRule {
    param($PolicyStore)
    if ($script:fixtureState.Marker) {
        [PSCustomObject]@{ Name = 'Winlin-WSL-Forwarding-172.16.0.15'; Group = 'Winlin WSL forwarding' }
    }
    if ($script:fixtureState.FirewallExists) {
        [PSCustomObject]@{
            Name = 'Winlin-Native-172.16.0.15'; Group = $script:fixtureState.FirewallGroup
            Enabled = 'True'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'
        }
    }
}
# Supply a fully matching firewall port filter.
function Get-NetFirewallPortFilter {
    param([Parameter(ValueFromPipeline)]$Rule)
    process {
        [PSCustomObject]@{ LocalPort = @('38080', '38444', '38445'); RemotePort = 'Any'; Protocol = 'TCP' }
    }
}
# Permit a deliberately stale client address to test managed-rule repair.
function Get-NetFirewallAddressFilter {
    param([Parameter(ValueFromPipeline)]$Rule)
    process {
        [PSCustomObject]@{ LocalAddress = '172.16.0.15'; RemoteAddress = $script:fixtureState.FirewallClient }
    }
}
# Capture the effective client restriction rather than just counting rule creation.
function New-NetFirewallRule {
    param($Name, $PolicyStore, $Enabled, $Direction, $Action, $Profile, $Protocol,
        $LocalAddress, $LocalPort, $RemoteAddress, $RemotePort, $DisplayName, $Group)
    $script:fixtureState.Calls += 'firewall:new'
    $script:fixtureState.AllowedClient = $RemoteAddress
    Save-FixtureState
}
# Record repairs independently from first-time rule creation.
function Set-NetFirewallRule {
    param($Name, $PolicyStore, $Enabled, $Direction, $Action, $Profile, $Protocol,
        $LocalAddress, $LocalPort, $RemoteAddress, $RemotePort)
    $script:fixtureState.Calls += 'firewall:set'
    $script:fixtureState.AllowedClient = $RemoteAddress
    Save-FixtureState
}
'@
    Set-Content -LiteralPath (Join-Path $fixture 'exercise.ps1') -Value @'
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'scripts/windows-common.ps1')
. (Join-Path $PSScriptRoot 'scripts/windows-server-setup.ps1')
$configuration = & (Join-Path $PSScriptRoot 'scripts/setup-server.ps1') -BindAddress 172.16.0.15
$script:fixtureState = Get-Content -LiteralPath $script:statePath -Raw | ConvertFrom-Json
$script:fixtureState.CreatedUrls = @($configuration.Urls)
$script:fixtureState.CreatedBindings = @($configuration.SslEndpoints)
Save-FixtureState
Initialize-WinlinServerNetwork -BindAddress 172.16.0.15 -Ports @(38080, 38444, 38445) -ClientIP 172.16.0.14
'@

    $proxies = @{
        '172.16.0.15/38080' = '172.28.11.176/38080'
        '172.16.0.15/38444' = '172.28.11.176/38444'
        '172.16.0.15/38445' = '172.28.11.176/38445'
        '172.16.0.15/9999' = '172.28.11.176/9999'
    }
    $result = Invoke-ServerSetupFixture -Overrides @{ CertificateExists = $false; Proxies = $proxies }
    $deletions = @($result.State.Calls | Where-Object { $_ -like 'interface portproxy delete*' })
    if ($result.State.CreatedUrls.Count -ne 3 -or $result.State.CreatedBindings.Count -ne 1 -or
        $deletions.Count -ne 3 -or ($deletions -join ' ') -match 'listenport=9999' -or
        $result.State.AllowedClient -ne '172.16.0.14' -or
        $result.State.Calls -notcontains 'import-certificate') {
        throw "First-time setup did not provision exactly the intended resources: $($result.State.Calls)"
    }

    $ready = @{ BindingExists = $true; ExistingUrls = @(38080, 38444, 38445); FirewallExists = $true }
    $result = Invoke-ServerSetupFixture -Overrides ($ready + @{ Admin = $false })
    if ($result.State.Calls.Count -or $result.State.CreatedUrls.Count -or $result.State.CreatedBindings.Count -or
        $result.State.Queries.Count -ne 4) {
        throw 'Already-configured non-elevated launch modified resources.'
    }
    $result = Invoke-ServerSetupFixture -Overrides ($ready + @{
        Admin = $false; UserSid = 'S-1-5-21-1-2-3-500'; UseAccountAlias = $true
    })
    if ($result.State.Calls.Count -or $result.State.CreatedUrls.Count -or $result.State.CreatedBindings.Count) {
        throw 'Equivalent account-alias ACL was not reused without mutation.'
    }
    $result = Invoke-ServerSetupFixture -Overrides ($ready + @{ FirewallClient = '172.16.0.99' })
    if ($result.State.Calls.Count -ne 1 -or $result.State.Calls[0] -ne 'firewall:set' -or
        $result.State.AllowedClient -ne '172.16.0.14') {
        throw 'Managed firewall repair changed unrelated resources.'
    }

    foreach ($overrides in @(
        @{ Admin = $false },
        ($ready + @{ QueryFailure = $true }),
        ($ready + @{ UseAccountAlias = $true }),
        ($ready + @{ BadBinding = $true }),
        ($ready + @{ BadUrl = $true })
    )) {
        $result = Invoke-ServerSetupFixture -Overrides $overrides -ExpectedStatus 1
        if ($result.State.Calls.Count) { throw 'Conflicting or non-elevated setup modified resources.' }
    }
    foreach ($overrides in @(
        @{ Proxies = $proxies; Marker = $false },
        @{ Proxies = @{ '0.0.0.0/38080' = '172.28.11.176/38080' } },
        @{ Proxies = @{ '172.16.0.15/38080' = '172.28.11.176/9999' } },
        @{ FirewallGroup = 'Unrelated application' }
    )) {
        $result = Invoke-ServerSetupFixture -Overrides ($ready + $overrides) -ExpectedStatus 1
        if ($result.State.Calls.Count) { throw 'Networking conflict modified existing resources.' }
    }

    # A late URL failure rolls back only new URLs/bindings, preserving the preexisting control URL.
    $result = Invoke-ServerSetupFixture -Overrides @{ ExistingUrls = @(38080); FailUrlPort = 38444 } -ExpectedStatus 1
    if (($result.State.Calls -join "`n") -notmatch 'http delete sslcert' -or
        ($result.State.Calls -join "`n") -match 'http delete urlacl url=http://172.16.0.15:38080/') {
        throw 'Rollback removed existing resources or failed to clean up its new TLS binding.'
    }
    Write-Host 'Idempotent Windows server setup fixture tests passed.'
}
finally {
    if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force }
}
