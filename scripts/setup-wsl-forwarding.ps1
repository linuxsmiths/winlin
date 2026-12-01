[CmdletBinding()]
param(
    [string]$ClientIP = '172.16.0.14',
    [string]$Distribution = '',
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
if ($Help) {
    @'
Usage: .\scripts\setup-wsl-forwarding.ps1 [-ClientIP 172.16.0.14]
    [-Distribution Ubuntu-24.04]

Run in Administrator PowerShell on the Windows host, with WSL2 in NAT mode.
Detect the Windows IPv4 address used to reach ClientIP and the WSL IPv4 address.
Use the default WSL distribution unless -Distribution selects another.
Forward TCP 38080, 38444 and 38445, allowing only ClientIP through this firewall rule.
Rerun after WSL restarts to refresh its address, or to change the allowed client.
Existing unrelated port proxies/listeners are rejected, not overwritten.

Inside WSL, start: ./scripts/run-server.sh --bind 0.0.0.0
The script does not build/start Winlin or change Linux/network firewalls.
Portproxy adds TCP proxy overhead; use this for functional tests, not OS comparisons.
'@
    return
}

# Require a numeric unicast IPv4 address, not a subnet, hostname or shorthand.
function ConvertTo-WinlinForwardingAddress {
    param([string]$Address, [string]$Description)
    $parsed = $null
    if ($Address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
        -not [Net.IPAddress]::TryParse($Address, [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $parsed.GetAddressBytes()[0] -in @(0, 127) -or
        $parsed.GetAddressBytes()[0] -ge 224) {
        throw "$Description must be a non-loopback unicast IPv4 address; got '$Address'."
    }
    return $parsed.ToString()
}

$configurationStarted = $false
try {
    . (Join-Path $PSScriptRoot 'windows-common.ps1')
    Assert-WinlinWindows
    Assert-WinlinAdministrator
    $ClientIP = ConvertTo-WinlinForwardingAddress -Address $ClientIP -Description 'ClientIP'

    # Route selection handles hosts with multiple NICs without guessing from adapter order.
    $addresses = @(Find-NetRoute -RemoteIPAddress $ClientIP |
        Where-Object { $_.PSObject.Properties['IPAddress'] })
    if ($addresses.Count -ne 1) {
        throw "Cannot select one Windows source address for client $ClientIP."
    }
    $windowsIP = ConvertTo-WinlinForwardingAddress -Address $addresses[0].IPAddress -Description 'Windows IP'

    $wslArguments = @()
    if ($Distribution) { $wslArguments += @('--distribution', $Distribution) }
    $wslArguments += @('--exec', 'ip', '-j', '-4', 'route', 'get', $ClientIP)
    $wslOutput = (Invoke-WinlinNative -File wsl.exe -Arguments $wslArguments) -join "`n"
    # Windows PowerShell 5.1 does not enumerate JSON arrays in the pipeline. Assign the
    # decoded result first, then normalize it so both engines expose route objects here.
    $wslRoutes = $wslOutput | ConvertFrom-Json
    $wslRoutes = @($wslRoutes)
    if ($wslRoutes.Count -ne 1 -or -not $wslRoutes[0].PSObject.Properties['prefsrc']) {
        throw "Cannot detect one WSL IPv4 source address. Check -Distribution and its network. WSL route JSON: $wslOutput"
    }
    $wslIP = ConvertTo-WinlinForwardingAddress -Address $wslRoutes[0].prefsrc -Description 'WSL IP'
    if ($windowsIP -eq $wslIP) {
        throw 'WSL shares the Windows address. Mirrored networking does not need NAT port forwarding.'
    }

    $ports = @(38080, 38444, 38445)
    $ruleName = "Winlin-WSL-Forwarding-$windowsIP"
    $ruleGroup = 'Winlin WSL forwarding'
    $existingRules = @(Get-NetFirewallRule -PolicyStore PersistentStore |
        Where-Object { $_.Name -eq $ruleName })
    if ($existingRules.Count -gt 1 -or
        ($existingRules.Count -eq 1 -and $existingRules[0].Group -ne $ruleGroup)) {
        throw "Firewall rule name $ruleName is already in use by an unrelated rule."
    }

    # Only refresh proxies bearing our firewall marker. Check all conflicts before modifying anything.
    $proxyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'
    $proxies = $null
    if (Test-Path -LiteralPath $proxyPath) {
        $proxies = Get-ItemProperty -LiteralPath $proxyPath
    }
    $listeners = @(Get-NetTCPConnection -State Listen)
    $existingPorts = @()
    foreach ($port in $ports) {
        $property = $null
        if ($null -ne $proxies) {
            if ($null -ne $proxies.PSObject.Properties["0.0.0.0/$port"]) {
                throw "A wildcard port proxy already owns port $port."
            }
            $property = $proxies.PSObject.Properties["$windowsIP/$port"]
        }
        if ($null -ne $property) {
            if ($existingRules.Count -ne 1 -or $property.Value -notmatch "/$port$") {
                throw "An unrelated port proxy already owns ${windowsIP}:$port."
            }
            $existingPorts += $port
        }
        elseif ($listeners | Where-Object {
            $_.LocalPort -eq $port -and $_.LocalAddress -in @($windowsIP, '0.0.0.0', '::')
        }) {
            throw "A listener already owns port $port on $windowsIP. Stop it before configuring forwarding."
        }
    }

    # IP Helper runs the TCP proxy. Do not silently change a disabled service's startup policy.
    $service = Get-Service -Name iphlpsvc
    $configurationStarted = $true
    if ($service.Status -ne 'Running') {
        Start-Service -Name iphlpsvc
        $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    }

    $firewallArguments = @{
        Name = $ruleName
        PolicyStore = 'PersistentStore'
        Enabled = 'True'
        Direction = 'Inbound'
        Action = 'Allow'
        Profile = 'Any'
        Protocol = 'TCP'
        LocalAddress = $windowsIP
        LocalPort = $ports
        RemoteAddress = $ClientIP
    }
    if ($existingRules.Count -eq 1) {
        Set-NetFirewallRule @firewallArguments | Out-Null
    }
    else {
        New-NetFirewallRule @firewallArguments -DisplayName 'Winlin WSL forwarding' -Group $ruleGroup | Out-Null
    }

    foreach ($port in $ports) {
        $operation = 'add'
        if ($port -in $existingPorts) { $operation = 'set' }
        Invoke-WinlinNative -File netsh.exe -Arguments @(
            'interface', 'portproxy', $operation, 'v4tov4',
            "listenaddress=$windowsIP", "listenport=$port",
            "connectaddress=$wslIP", "connectport=$port", 'protocol=tcp'
        ) | Out-Host
    }

    Write-Host "Forwarding configured: Windows $windowsIP -> WSL $wslIP; allowed client $ClientIP."
    Write-Host 'TCP ports: 38080 (control), 38444 (HTTP), 38445 (HTTPS).'
    Write-Host "On the Linux client: ./scripts/run-client.sh add --host $windowsIP --target wsl-server.json"
    Write-Warning 'TCP proxying adds overhead. Use only a trusted benchmark network; control is unencrypted and unauthenticated.'
    Write-Warning 'Other firewall allow rules can grant additional access; this script does not remove or override them.'
}
catch {
    [Console]::Error.WriteLine("winlin WSL forwarding: FATAL: $($_.Exception.Message)")
    if ($configurationStarted) {
        [Console]::Error.WriteLine('Configuration may be partial. Resolve the error and rerun to refresh the managed rules.')
    }
    else {
        [Console]::Error.WriteLine('No forwarding or firewall changes were made.')
    }
    exit 1
}
