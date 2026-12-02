# Validate endpoint addresses before any certificate, proxy, or firewall changes.
function ConvertTo-WinlinServerAddress {
    param([string]$Address)
    $parsed = $null
    if ($Address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
        -not [Net.IPAddress]::TryParse($Address, [ref]$parsed) -or
        $parsed.GetAddressBytes()[0] -eq 0 -or $parsed.GetAddressBytes()[0] -ge 224) {
        throw "Use a specific unicast IPv4 address, not a wildcard: '$Address'."
    }
    return $parsed.ToString()
}

# Read netsh's executable dump syntax, not localized human-readable field labels.
function Get-WinlinHttpEntry {
    param([string[]]$Configuration, [string]$Kind, [string]$Key, [string]$Value)
    $entry = $null
    foreach ($line in $Configuration) {
        if ($line -notmatch "^\s*add\s+$Kind\s+") { continue }
        $fields = @{}
        foreach ($token in [regex]::Matches($line, '(\w+)=(?:"([^"]*)"|(\S+))')) {
            $fields[$token.Groups[1].Value] = $token.Groups[2].Value + $token.Groups[3].Value
        }
        if ($fields[$Key] -ne $Value) { continue }
        if ($null -ne $entry) { throw "Multiple HTTP.sys entries for $Value; resolve them manually." }
        $entry = $fields
    }
    return $entry
}

# Transfer only marked Winlin proxies and maintain a narrowly scoped native firewall rule.
function Initialize-WinlinServerNetwork {
    param([string]$BindAddress, [int[]]$Ports, [string]$ClientIP)
    if ($ClientIP) {
        $ClientIP = ConvertTo-WinlinServerAddress -Address $ClientIP
    }

    # Validate every conflicting proxy before deleting any. A firewall marker is ownership
    # evidence shared with setup-wsl-forwarding.ps1; unmarked or wildcard proxies are not ours.
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore)
    $marker = @($rules | Where-Object {
        $_.Name -eq "Winlin-WSL-Forwarding-$BindAddress" -and $_.Group -eq 'Winlin WSL forwarding'
    })
    $proxyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'
    $proxies = $null
    if (Test-Path -LiteralPath $proxyPath) { $proxies = Get-ItemProperty -LiteralPath $proxyPath }
    $forwardedPorts = @()
    foreach ($port in $Ports) {
        if ($null -eq $proxies) { continue }
        if ($null -ne $proxies.PSObject.Properties["0.0.0.0/$port"]) {
            throw "An unrelated wildcard proxy owns port $port; resolve it manually."
        }
        $proxy = $proxies.PSObject.Properties["$BindAddress/$port"]
        if ($null -eq $proxy) { continue }
        if ($marker.Count -ne 1 -or $proxy.Value -notmatch '^(\d+\.\d+\.\d+\.\d+)/(\d+)$' -or
            [int]$Matches[2] -ne $port) {
            throw "An unrelated proxy owns ${BindAddress}:$port; resolve it manually."
        }
        $destination = ConvertTo-WinlinServerAddress -Address $Matches[1]
        if ($destination -eq $BindAddress) { throw "Unexpected proxy destination for port $port." }
        $forwardedPorts += $port
    }

    # An explicit client address authorizes creation/updates of our own rule, not other rules.
    if ($ClientIP) {
        $ruleName = "Winlin-Native-$BindAddress"
        $group = 'Winlin native server'
        $existing = @($rules | Where-Object { $_.Name -eq $ruleName })
        if ($existing.Count -gt 1 -or ($existing.Count -eq 1 -and $existing[0].Group -ne $group)) {
            throw "Firewall rule name $ruleName is owned by an unrelated rule."
        }
        $firewallMatches = $false
        if ($existing.Count -eq 1) {
            $rule = $existing[0]
            $portFilter = $rule | Get-NetFirewallPortFilter
            $addressFilter = $rule | Get-NetFirewallAddressFilter
            $expectedPorts = ($Ports | ForEach-Object { "$_" } | Sort-Object) -join ','
            $actualPorts = ($portFilter.LocalPort | Sort-Object) -join ','
            $firewallMatches = $rule.Enabled -eq 'True' -and $rule.Direction -eq 'Inbound' -and
                $rule.Action -eq 'Allow' -and $rule.Profile -eq 'Any' -and
                $portFilter.Protocol -in @('TCP', '6') -and $actualPorts -eq $expectedPorts -and
                @($portFilter.RemotePort).Count -eq 1 -and $portFilter.RemotePort -eq 'Any' -and
                @($addressFilter.LocalAddress).Count -eq 1 -and
                ($addressFilter.LocalAddress -replace '/32$', '') -eq $BindAddress -and
                @($addressFilter.RemoteAddress).Count -eq 1 -and
                ($addressFilter.RemoteAddress -replace '/32$', '') -eq $ClientIP
        }
        if (-not $firewallMatches) {
            Assert-WinlinAdministrator
            $arguments = @{
                Name = $ruleName; PolicyStore = 'PersistentStore'; Enabled = 'True'
                Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'; Protocol = 'TCP'
                LocalAddress = $BindAddress; LocalPort = $Ports; RemoteAddress = $ClientIP
                RemotePort = 'Any'
            }
            if ($existing.Count -eq 1) {
                Set-NetFirewallRule @arguments | Out-Null
            }
            else {
                New-NetFirewallRule @arguments -DisplayName 'Winlin native benchmark server' -Group $group | Out-Null
            }
            Write-Host "Configured native firewall access from $ClientIP to $BindAddress."
            Write-Warning 'Other firewall rules can grant additional access. Azure NSG rules are not changed.'
        }
    }
    elseif (-not [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($BindAddress))) {
        Write-Warning 'No -ClientIP supplied; firewall unchanged. Use -ClientIP with the benchmark client IPv4 address to configure access.'
    }

    # Removal is deliberately last, after all ownership checks and firewall provisioning succeed.
    if ($forwardedPorts.Count) { Assert-WinlinAdministrator }
    foreach ($port in $forwardedPorts) {
        Write-Host "Removing Winlin WSL forwarding on ${BindAddress}:$port."
        Invoke-WinlinNative -File netsh.exe -Arguments @(
            'interface', 'portproxy', 'delete', 'v4tov4',
            "listenaddress=$BindAddress", "listenport=$port", 'protocol=tcp'
        ) | Out-Host
    }
}
