$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$engine = (Get-Process -Id $PID).Path
$fixture = Join-Path $root ('.winlin-wsl-test-' + [Guid]::NewGuid().ToString())

# Run each case in a child so fatal script exits cannot terminate the test runner.
function Invoke-WslForwardingFixture {
    param([hashtable]$Overrides = @{}, [string[]]$Arguments = @(), [int]$ExpectedStatus = 0)
    $state = @{
        WindowsIP = '172.16.0.4'
        WslIP = '172.30.98.229'
        FirewallExists = $false
        Proxies = @{}
        ListenerPort = 0
        FailWsl = $false
        FailPort = 0
        LegacyJsonArray = $false
        RouteJson = $null
        Calls = @()
        WslArguments = @()
        Firewall = $null
    }
    foreach ($key in $Overrides.Keys) { $state[$key] = $Overrides[$key] }
    $statePath = Join-Path $fixture 'state.json'
    $state | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $statePath
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    $output = @(& $engine -NoProfile -ExecutionPolicy Bypass -File `
        (Join-Path $fixture 'setup-wsl-forwarding.ps1') @Arguments 2>&1)
    $status = $LASTEXITCODE
    if ($status -ne $ExpectedStatus) {
        throw "WSL fixture exit $status, expected ${ExpectedStatus}: $output"
    }
    return [PSCustomObject]@{
        Output = $output -join "`n"
        State = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    }
}

try {
    New-Item -ItemType Directory -Path $fixture | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'scripts/setup-wsl-forwarding.ps1') -Destination $fixture
    Copy-Item -LiteralPath (Join-Path $root 'scripts/windows-common.ps1') `
        -Destination (Join-Path $fixture 'real-common.ps1')
    # Replace native Windows operations only. No test creates proxies, firewall rules or services.
    Set-Content -LiteralPath (Join-Path $fixture 'windows-common.ps1') -Value @'
. (Join-Path $PSScriptRoot 'real-common.ps1')
$script:statePath = Join-Path $PSScriptRoot 'state.json'
$script:state = Get-Content -LiteralPath $script:statePath -Raw | ConvertFrom-Json

# Windows PowerShell 5.1 emits a JSON array as one pipeline object, unlike PowerShell 7.
if ($script:state.LegacyJsonArray) {
    function ConvertFrom-Json {
        param([Parameter(ValueFromPipeline)][string]$InputObject)
        process {
            $parsed = Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject
            return ,@($parsed)
        }
    }
}

# Persist calls even when the script fails partway through configuration.
function Save-FixtureState {
    $script:state | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $script:statePath
}

# Bypass only platform and elevation checks in the isolated child.
function Assert-WinlinWindows {}
function Assert-WinlinAdministrator {}

# Include both objects returned by the real cmdlet to catch incorrect source-IP selection.
function Find-NetRoute {
    param($RemoteIPAddress)
    [PSCustomObject]@{ IPAddress = $script:state.WindowsIP }
    [PSCustomObject]@{ DestinationPrefix = '0.0.0.0/0' }
}

# Simulate WSL discovery and record every requested netsh operation.
function Invoke-WinlinNative {
    param($File, $Arguments)
    if ($File -eq 'wsl.exe') {
        $script:state.WslArguments = @($Arguments)
        Save-FixtureState
        if ($script:state.FailWsl) { throw 'wsl.exe failed with exit code 23.' }
        if ($null -ne $script:state.RouteJson) { return $script:state.RouteJson }
        return (ConvertTo-Json -InputObject @(@{ prefsrc = $script:state.WslIP }) -Compress)
    }
    if ($File -ne 'netsh.exe') { throw "Unexpected native tool: $File" }
    $script:state.Calls += ,@($Arguments)
    Save-FixtureState
    if ($Arguments -contains "listenport=$($script:state.FailPort)") {
        throw 'netsh.exe failed with exit code 23.'
    }
}

# Model only the managed firewall marker and the portproxy registry key.
function Get-NetFirewallRule {
    param($PolicyStore)
    if ($script:state.FirewallExists) {
        [PSCustomObject]@{
            Name = "Winlin-WSL-Forwarding-$($script:state.WindowsIP)"
            Group = 'Winlin WSL forwarding'
        }
    }
}
function Test-Path {
    param($LiteralPath)
    return @($script:state.Proxies.PSObject.Properties).Count -gt 0
}
function Get-ItemProperty {
    param($LiteralPath)
    return $script:state.Proxies
}
function Get-NetTCPConnection {
    param($State)
    if ($script:state.ListenerPort) {
        [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = $script:state.ListenerPort }
    }
}
function Get-Service {
    param($Name)
    [PSCustomObject]@{ Status = 'Running' }
}

# Retain the effective filter so tests verify the client restriction, not just command success.
function New-NetFirewallRule {
    param($Name, $PolicyStore, $Enabled, $Direction, $Action, $Profile, $Protocol,
        $LocalAddress, $LocalPort, $RemoteAddress, $DisplayName, $Group)
    $script:state.Firewall = @{
        Mode = 'new'; LocalAddress = $LocalAddress; LocalPort = $LocalPort
        RemoteAddress = $RemoteAddress; Protocol = $Protocol; Action = $Action
    }
    Save-FixtureState
}
function Set-NetFirewallRule {
    param($Name, $PolicyStore, $Enabled, $Direction, $Action, $Profile, $Protocol,
        $LocalAddress, $LocalPort, $RemoteAddress)
    New-NetFirewallRule @PSBoundParameters
    $script:state.Firewall.Mode = 'set'
    Save-FixtureState
}
'@

    $result = Invoke-WslForwardingFixture
    if ($result.State.Firewall.RemoteAddress -ne '172.16.0.14' -or
        $result.State.Firewall.LocalAddress -ne '172.16.0.4' -or
        $result.State.Firewall.Protocol -ne 'TCP' -or $result.State.Firewall.Action -ne 'Allow' -or
        $result.State.Calls.Count -ne 3 -or
        $result.Output -notmatch 'add --host 172.16.0.4 --target wsl-server.json') {
        throw "Default WSL forwarding/filter detection failed: $($result.Output)"
    }
    foreach ($port in @(38080, 38444, 38445)) {
        $calls = @($result.State.Calls | Where-Object { $_ -contains "listenport=$port" })
        if ($calls.Count -ne 1 -or $calls[0] -notcontains "connectport=$port" -or
            $calls[0] -notcontains 'connectaddress=172.30.98.229' -or
            $calls[0] -notcontains 'listenaddress=172.16.0.4' -or
            $calls[0] -notcontains 'add' -or
            $result.State.Firewall.LocalPort -notcontains $port) {
            throw "Incorrect forwarding or firewall configuration for port $port."
        }
    }

    $result = Invoke-WslForwardingFixture -Overrides @{ LegacyJsonArray = $true }
    if ($result.State.Firewall.LocalAddress -ne '172.16.0.4' -or
        $result.State.Calls.Count -ne 3 -or $result.Output -notmatch 'WSL 172.30.98.229') {
        throw "Windows PowerShell JSON-array discovery failed: $($result.Output)"
    }

    $result = Invoke-WslForwardingFixture -Arguments @(
        '-ClientIP', '172.16.0.20', '-Distribution', 'Ubuntu-24.04'
    )
    $expected = @('--distribution', 'Ubuntu-24.04', '--exec', 'ip', '-j', '-4',
        'route', 'get', '172.16.0.20')
    if ($result.State.Firewall.RemoteAddress -ne '172.16.0.20' -or
        (Compare-Object $expected $result.State.WslArguments -SyncWindow 0)) {
        throw 'Client or distribution override was lost.'
    }

    # A WSL restart changes only proxy destinations; reruns must update, not duplicate, resources.
    $proxies = @{
        '172.16.0.4/38080' = '172.30.10.1/38080'
        '172.16.0.4/38444' = '172.30.10.1/38444'
        '172.16.0.4/38445' = '172.30.10.1/38445'
    }
    $result = Invoke-WslForwardingFixture -Overrides @{ FirewallExists = $true; Proxies = $proxies }
    if ($result.State.Firewall.Mode -ne 'set' -or
        @($result.State.Calls | Where-Object { $_ -contains 'set' }).Count -ne 3) {
        throw 'Rerunning did not refresh the existing managed resources.'
    }

    # Discovery, conflicts and invalid input must fail before changing any resources.
    foreach ($overrides in @(
        @{ Proxies = $proxies },
        @{ Proxies = @{ '0.0.0.0/38444' = '172.30.10.1/38444' } },
        @{ ListenerPort = 38444 },
        @{ FailWsl = $true },
        @{ RouteJson = '[]' },
        @{ RouteJson = '[{}]' },
        @{ LegacyJsonArray = $true; RouteJson = '[{"prefsrc":"172.30.98.229"},{"prefsrc":"172.30.98.230"}]' },
        @{ WslIP = '172.16.0.4' },
        @{ WslIP = '' }
    )) {
        $result = Invoke-WslForwardingFixture -Overrides $overrides -ExpectedStatus 1
        if ($result.State.Calls.Count -ne 0 -or $null -ne $result.State.Firewall -or
            $result.Output -notmatch 'FATAL:' -or
            $result.Output -notmatch 'No forwarding or firewall changes were made' -or
            $result.Output -match 'may be partial') {
            throw "Failed preflight modified resources: $($result.Output)"
        }
    }
    foreach ($address in @('localhost', '172.16.0.0/24', '127.0.0.1', '224.0.0.1', '999.1.1.1')) {
        $result = Invoke-WslForwardingFixture -Arguments @('-ClientIP', $address) -ExpectedStatus 1
        if ($result.State.WslArguments.Count -ne 0 -or $null -ne $result.State.Firewall) {
            throw "Invalid client address reached discovery or configuration: $address"
        }
    }

    $result = Invoke-WslForwardingFixture -Overrides @{ FailPort = 38444 } -ExpectedStatus 1
    if ($result.State.Calls.Count -ne 2 -or $result.Output -notmatch 'FATAL:.*23' -or
        $result.Output -notmatch 'may be partial' -or $result.Output -match 'Forwarding configured:') {
        throw "Partial netsh failure was not reported accurately: $($result.Output)"
    }
}
finally {
    if (Test-Path -LiteralPath $fixture) {
        Remove-Item -LiteralPath $fixture -Recurse -Force
    }
}
Write-Host 'WSL forwarding discovery, configuration, refresh, and failure tests passed.'
