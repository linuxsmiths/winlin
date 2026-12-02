# Windows HTTP.sys/Schannel server

The Windows server implements the same permanent HTTP control API and exclusive,
per-run synthetic GET/PUT workloads as Linux. Shared logic lives in
`include/winlin/agent.hpp`; only transport, credential storage, cryptography and
OS telemetry differ. The Linux client does not need a different workload format.

This is an initial implementation, not a tuned performance baseline. Native
Windows runtime tests are configured in CI; a successful cross-build on Linux
alone does not validate HTTP.sys behavior.

## Requirements and build

- Windows Server 2022 or Windows 11, x86_64, with TLS 1.3 enabled.
- Windows PowerShell 5.1 or PowerShell 7, running as a 64-bit process.
- Visual Studio 2022 17.6+ C++ build tools, Windows SDK, and CMake 3.24+.
- Network access on the first CMake configure to fetch pinned nlohmann/json,
  unless already supplied as a CMake package.

In PowerShell:

```powershell
# Elevate only if tools must be installed.
.\scripts\prep.ps1
.\scripts\prep.ps1 -Check

# Builds do not require elevation.
.\scripts\build.ps1 server -Jobs 2
ctest --test-dir build -C Release --output-on-failure
```

Prep discovers Visual Studio with `vswhere` and uses either system CMake or the
Visual Studio-bundled copy. Missing tools are installed using Microsoft's
signed Build Tools installer, including recommended C++/SDK components. No
`winget`, vcpkg, OpenSSL, global PATH changes, or Developer Command Prompt is
required. If an installer requests a reboot, reboot and rerun prep.

`build.ps1 all` builds everything available on Windows: server and tests.
`build.ps1 client` explicitly fails because the client is Linux-only.
`-BuildDirectory PATH` keeps separate build configurations; relative paths are
resolved from the calling directory. Builds use x64 MSVC and Release configuration.

Manual CMake builds are also supported:

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DWINLIN_BUILD_CLIENT=OFF
cmake --build build --config Release --parallel 2
```

Windows uses its native process allocator (`allocator: system` in environment
metadata). **Normal builds include allocation/free-only tcmalloc selection**:

```powershell
.\scripts\build.ps1 server
ctest --test-dir build -C Release --output-on-failure
```

Run `build\Release\winlin-server.exe` using the ordinary server setup.
The Linux client's allocation benchmark can then select `--allocator system`
or `--allocator tcmalloc` per run, including through its menu. See
[per-run allocator selection](local-benchmarks.md#per-run-allocation-allocator)
for complete commands and measurement scope.

The build fetches pinned, hash-verified gperftools source and compiles
its explicit API without CRT patching or process-wide malloc/new replacement.
It requires no additional DLL installation and does not change HTTP.sys/Schannel
or the allocator used by other benchmarks. The actual workload allocator is
reported separately from the process allocator. `WINLIN_USE_TCMALLOC` remains
the Linux-only **process-wide** option, defaulting to OFF on Windows.

## Configure control and workload endpoints

HTTP.sys owns TLS termination, so certificates belong in the Windows certificate
store and are bound to an IP/port. Unlike Linux, the server does not read PEM
certificate or private-key files.

The launcher now checks and provisions its prerequisites automatically. From an
**elevated** PowerShell terminal on the first launch, specify the Windows VM and
Linux benchmark client addresses:

```powershell
.\scripts\run-server.ps1 -BindAddress 172.16.0.15 -ClientIP 172.16.0.14
```

It installs missing HTTP.sys resources, creates a TCP firewall rule restricted to
that client, removes Winlin-owned WSL NAT proxies on the selected address/ports,
and runs the native server in the foreground. Stop the WSL Winlin server first
with Ctrl+C; the launcher never terminates existing processes.
Repeating the same command reuses
matching resources and needs no elevation once everything is configured.
Changes such as a new client address or returning from WSL forwarding require
elevation again; the launcher reports this instead of silently elevating itself.

Only proxies bearing the `setup-wsl-forwarding.ps1` firewall ownership marker are
removed. Wildcard/unmarked proxies, mismatched URL permissions, and conflicting
certificate bindings cause an error rather than being overwritten. Unrelated
proxies and firewall rules are untouched; other allow rules may still grant
additional access. Azure NSG rules are **not** changed: allow the same TCP ports
from the client in your VNet, never from the public internet.

Existing HTTP.sys resources are queried through the native configuration API,
not `netsh http dump`, which can omit bindings and reservations. The small
read-only interop helper is compiled by PowerShell; no additional tools or
server rebuild are needed.
URL permissions are compared after resolving SID aliases such as `LA`, rather
than by SDDL text. Different-account grants, extra access rules, and broader
listen/delegate permissions still cause a conflict.

`-ClientIP` is optional for existing manually managed firewall configurations.
Without it, the launcher leaves firewall rules unchanged and warns on non-loopback
addresses. Use `127.0.0.1` for loopback-only operation.

For provisioning without starting the server, use:

```powershell
$setup = .\scripts\setup-server.ps1 -BindAddress 10.0.0.4 `
    -Port 38080 -HttpPort 38444 -HttpsPort 38445
$setup | Format-List
```

This imports the bundled **deliberately public** RSA test certificate/key into
`LocalMachine\My` (or reuses the same existing entry), then creates an HTTP.sys
SSL binding for the HTTPS workload (**38445**) only, plus HTTP control (default
**38080**), HTTP workload (**38444**) and HTTPS workload URL reservations for the
current user. All three ports must be distinct. The current user owns the state;
run the server as that same account. Service-account provisioning is not automated.

The PFX import password is intentionally public and is supplied automatically.
This fixture provides **no trustworthy server identity**; anyone can impersonate
it. Do not install it as a trusted root or use it for sensitive traffic. The first
launch that needs HTTP.sys changes requires elevation, but no certificate
generation, export, password entry, or client fingerprint copying is needed.

Use `-CertificateThumbprint THUMBPRINT` to select an existing certificate with a
private key in `LocalMachine\My`. This option takes the **40-digit SHA-1 store
identifier**, not the client's SHA-256 certificate pin. `CertificateSha256` in the
script's output is the pin used by the Linux client. The client already recognizes
the bundled fixture; custom certificates require this SHA-256 pin explicitly.

Use `-StateDirectory PATH` for a fresh independent endpoint state. Matching
bindings and current-account URL reservations are reused; conflicting resources
are not silently replaced. The setup result's `Urls`, `SslEndpoints` and
`CreatedCertificate` describe only resources created in that invocation, so
callers can safely clean up their own resources.
State directories used during provisioning must already be private; setup does
not rewrite a shared directory's permissions. On setup failure, resources created by that
invocation are rolled back.

The HTTPS workload binding disables HTTP/2, QUIC, TLS 1.0/1.1 and TLS 1.2 for that endpoint,
without changing machine-wide Schannel policy. Setup does **not** create firewall
rules when invoked directly; the launcher configures its client-scoped rule when
`-ClientIP` is provided. Allow the three selected TCP ports only from authorized
benchmark clients using your host firewall and VNet configuration. Never expose
the agent to the internet.
Plain HTTP data also requires HTTP/1.1; other request versions are rejected even
if machine-wide HTTP.sys HTTP/2 support is enabled. Responses disable kernel caching.
Control commands, telemetry and run IDs use unencrypted HTTP. Restrict access to
trusted benchmark clients; workload TLS does not protect the control channel.

When upgrading an existing TLS-control installation, stop the old server and
replace **only its control** reservation/binding in an elevated PowerShell terminal.
The following example moves the old control endpoint from 38443 to the new default,
38080, without changing the workload endpoints:

```powershell
netsh http delete urlacl url=https://10.0.0.4:38443/
netsh http delete sslcert ipport=10.0.0.4:38443
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
netsh http add urlacl url=http://10.0.0.4:38080/ user="$user" listen=yes delegate=no
```

Use the actual address/port and server account; leave existing workload bindings
unchanged. Fresh installations should use `setup-server.ps1` instead.
If the old control endpoint already used plain HTTP, remove its `http://` URL
reservation instead; there is no control SSL binding to delete. Existing saved
client targets keep the old port, so register a new target for 38080. Alternatively,
keep using the old port explicitly with `-Port`/`--port`.

Start the server (the same user can do this without elevation after setup):

```powershell
.\scripts\run-server.ps1 -BindAddress 10.0.0.4 `
    -Port 38080 -HttpPort 38444 -HttpsPort 38445 -ClientIP 10.0.0.5
```

The launcher defaults to the repository's `build\Release\winlin-server.exe`.
Match `-BindAddress`, `-Port`, `-HttpPort` and `-HttpsPort`
to the provisioned endpoints. Native options are `--bind`, `--port`,
`--http-port` and `--https-port`. The launcher checks setup before starting;
it never builds, elevates itself, or changes machine-wide Schannel policy.
For a custom certificate, pass the same `-CertificateThumbprint` used during
manual setup rather than switching back to the public benchmark identity.

Use `-BuildDirectory PATH`, `-Configuration Debug`, and `-StateDirectory PATH`
for nondefault layouts; supplied relative paths use your current PowerShell
directory. `-ServerExe PATH` selects a binary directly, including single-config
CMake builds. Control always runs one worker; workload workers and cipher come
from each remote start request. Startup `-Workers`/`--workers` is no longer supported.
Use the client's `--server-workers` for workload sizing. `-Help` lists options
without requiring a build or provisioned endpoint. Direct native executable
invocations remain supported.

Only one Winlin server may run per machine, including on different control ports.
Like Linux, the native server reserves `127.0.0.1:8444` for its lifetime; Winsock
`SO_EXCLUSIVEADDRUSE` prevents sharing. This loopback-only guard carries no
communication, needs no HTTP.sys provisioning or firewall rule, and is released
on exit or crash. An occupied guard port prevents startup. Stop any existing
server before running integration tests.

The Linux launchers' 512K file-descriptor limit does not apply to HTTP.sys/Winsock;
there is no corresponding Windows `RLIMIT_NOFILE` setting to raise.

Control uses plain HTTP through `httpsys`. Workload TLS `on` uses `httpsys-schannel`;
TLS `off` uses `httpsys`. Both use the same in-process native HTTP.sys/IOCP engine,
not another executable or child process. Backend selection follows the requested
workload TLS mode; per-run `ktls` requests fail rather than falling back.

The default cipher is `TLS_AES_128_GCM_SHA256`. To use
`TLS_AES_256_GCM_SHA384`, select it in the remote run settings (`--cipher` on the
Linux client). There is no launcher or native control-cipher option. HTTP.sys reports negotiated
protocol/algorithm/key size; mismatches or
missing information cause request rejection. The server does not claim that
the requested workload cipher rewrites Schannel's handshake policy. The Linux client offers only
the selected TLS 1.3 suite.

### Remote run lifecycle

The control endpoint never serves object traffic. `POST /v1/benchmark/start`
accepts a JSON body up to 64 KiB, for example:

```json
{"tls":"off","workers":4,"lease_seconds":300}
```

For HTTPS, use `"tls":"on"` and optionally
`"cipher":"TLS_AES_256_GCM_SHA384"`. Workers, TLS mode, and
cipher can change between runs without restarting control. The response includes
`port`, `transport`, `backend`, effective `settings`, and an ephemeral `run_id`.
The workload is ready before start succeeds. Only one run may exist; conflicting
starts return HTTP 409. Abandoned leases automatically stop and join the workload.
Discovery lists supported choices and a fixed 65,536-connection implementation
ceiling; connection limits are not user settings. Effective settings are reported
in the HTTP start response and the client's `server_run` result.
Host details include total OS-visible RAM and SMBIOS machine information.
Azure SKU detection queries only IMDS `vmSize` with bounded, proxy-free requests;
unavailable metadata is labelled explicitly. POSIX FD limits are not applicable.

Use the returned `run_id` in the **`X-Winlin-Run` workload header**.
Only object GET/PUT are available there; discovery and all other metadata use
plain HTTP control. Sample counters through control with
`GET /v1/benchmark/telemetry?run_id=ID`, then release the run with
`POST /v1/benchmark/stop?run_id=ID`. These calls reject non-owner IDs.
Runtime failures produce errors rather
than apparently successful stale telemetry. Plain HTTP run settings report null
TLS version and cipher. Run IDs are ephemeral;
plain HTTP carries them unencrypted and is suitable only on an isolated network.

Press Ctrl+C to stop gracefully. For local automation, `-StopFile PATH` (native
`--stop-file PATH`) also requests a graceful stop when that file appears. The file
must not already exist at startup, and remains the caller's responsibility to remove.

## Add a server and run from Linux

No file transfer is needed. Verify the certificate
fingerprint through an independent trusted channel if using a custom certificate.
The bundled public certificate needs no fingerprint entry:

```sh
./scripts/run-client.sh add --host 10.0.0.4 --port 38080 \
  --target .winlin-local/windows.json

./scripts/run-client.sh inspect --target .winlin-local/windows.json
./scripts/run-client.sh run --target .winlin-local/windows.json \
  --tls off --server-workers 4 \
  --method mixed --get-percent 50 --get-size 4KiB --put-size 16KiB \
  --connections 256 --duration 30 --repetitions 3
```

The same interactive Linux menu can register Windows targets. See the
[HTTPS guide](https.md) for workload controls, measurement semantics, and JSON
results.

## Telemetry and comparison caveats

Operation counts, bytes, CPU time, CPU cycles, and peak working set use the common result
schema. Context-switch counts and raw accepted/active connection and TLS
handshake counts are not collected on Windows yet; these are explicitly
unavailable and returned as `null`.

**Application-process CPU is not total OS CPU.** HTTP.sys/Schannel can execute
work charged to the System process, outside this server's process counters.
Results record this limitation in JSON notes. Whole-server CPU time is collected
separately using `GetSystemTimes` across every active processor group, subtracting
idle time from kernel plus user time. On multi-group hosts a temporary sampler
thread visits the groups without changing server worker affinities.
Reference CPIO multiplies whole-server busy CPU time by calibrated invariant-TSC
frequency and divides by completed I/Os, using the same clock/calculation as Linux.
It includes work charged to System, but also all unrelated workloads: use an
otherwise idle server. It is estimated reference cycles, not measured core-clock
cycles; detailed kernel/TLS attribution is still unavailable.
`cpu_cycles` comes directly from `QueryProcessCycleTime`, not CPU time multiplied
by nominal frequency. `cpu_cycles_source` identifies that API; an unavailable
sample is null with `cpu_cycles_unavailable_reason`. CPU cycles also exclude
HTTP.sys/Schannel work charged to System and include control-process overhead;
they are not whole-machine hardware-counter measurements and are not used for
reference CPIO.
At startup, TSC calibration runs on a temporary thread pinned to one logical CPU,
preventing Windows scheduling migrations from discarding its sleeping samples.
The thread exits before serving requests; controller and worker affinity remain
unchanged. If pinning fails, a warning explains that calibration proceeds unpinned.
Unsupported or unstable clocks still report reference CPIO as unavailable.
Processor-group count is recorded, but worker affinity and group/NUMA placement
are not tuned automatically. Verify scheduling on hosts with more than 64 logical
processors before interpreting scaling results.

Network telemetry samples `GetIfEntry2` 64-bit interface RX/TX counters for the
interface owning the explicitly bound server IPv4 address. The client reports
their combined average as `Net Gbps`, separately from payload goodput. The report
identifies the interface and preserves both cumulative samples. Traffic from
other processes on that interface is included; unavailable counters remain `N/A`.
See [measurement scope and platform differences](https.md#results-and-limitations).

HTTP.sys performs native request parsing and buffering; malformed requests can
be rejected by the kernel before reaching the shared agent. Every workload
response explicitly disables HTTP.sys response caching. Both servers use
pre-generated payload bytes and fully consume PUT bodies before acknowledging
them. GET defaults to copy mode; `--get-response-data copy` copies
changing objects from a fixed 1 GiB startup-populated pool into private storage
without changing native response submission. The pool is shared by all workers.
Explicit `--get-response-data shared` retains the hot-prefix baseline.

Windows workers also reuse whole request contexts, including their 64 KiB native
receive buffers and 16 KiB body buffers. Each worker retains at most 16 idle
contexts; this is a cache bound, not a connection or active-request limit.
Warm reuse resets metadata without clearing those large buffers. Additional
contexts are allocated on cache misses and freed when the idle cache is full.
Copy-mode GET storage also belongs to these request contexts, not TCP connections.
It retains its source cursor and largest copied size across reuse and adds to
the native/body buffer footprint; the 16-context idle bound is not a byte limit. Shared mode does not
allocate private GET payloads. First use and growth can affect cold-run results.
Small atomic reference counts protect submissions and completions that overlap
across workers; contexts cannot be reused until every reference finishes.
Shutdown drains active operations and releases each worker's cached storage.
Completion workers retrieve up to eight already-ready IOCP entries per call;
they do not wait for a full batch. Native I/O errors and synthetic submission
failures are decoded per entry, and shutdown processes every dequeued reference.
The request queue uses `FILE_SKIP_SET_EVENT_ON_HANDLE` because workers consume
IOCP packets rather than waiting on the queue handle's implicit event. It also uses
`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`: operations that finish immediately are
processed inline by the submitting worker instead of generating native completion
packets. Caller and completion references still protect buffers through nested
callbacks. Inline nesting is limited to eight levels; initial receives outside a
worker, exhausted chains, and immediate submission errors enqueue explicit IOCP
packets. Pending operations retain native completion packets. This changes only
completion delivery, not response caching, payload copies, TLS, or IOCP batch size.
Environment metadata identifies `workload_inline_sync_completions`. Startup fails
explicitly if Windows cannot apply the notification modes.

For dequeued completions, exact native success is recognized from the retained
`OVERLAPPED` status without another `GetOverlappedResult` call. Other native
statuses still use Windows error translation, and explicit submission errors
take precedence. Packet byte counts, buffer lifetimes, and shutdown accounting
are unchanged. Metadata identifies `workload_completion_success_fast_path`.

## Tests

Ordinary Windows tests cover the shared agent, core behavior, native credential
ACL enforcement, process telemetry, mixed synthetic/cancelled completion errors,
and PowerShell helpers. Optional HTTPS tests
need an **elevated** terminal and Python 3:

```powershell
.\scripts\prep.ps1 -IntegrationTests
.\scripts\build.ps1 server -IntegrationTests
ctest --test-dir build -C Release --output-on-failure
```

CTest starts Windows PowerShell with a fresh module search path so its built-in
modules load correctly even when CTest is invoked from PowerShell 7.

These tests provision the public certificate, one SSL binding and three URL
reservations on distinct ephemeral loopback ports. They exercise exclusive run
ownership, bounded/split control JSON, lease expiry, live HTTP/HTTPS and worker
switching, workload isolation, concurrent/persistent GET/PUT, request-context reuse
across zero/nonzero bodies, cache overflow, abandoned PUTs and shutdown with pending body reads,
TLS/cipher rejection, process cycle telemetry, and control discovery across restarts,
then remove their own resources. They do not change global cipher policy.

For intentional manual endpoint removal, stop the server first and delete only
its configured URL reservation and binding:

```powershell
netsh http delete urlacl url=http://10.0.0.4:38080/
netsh http delete urlacl url=http://10.0.0.4:38444/
netsh http delete urlacl url=https://10.0.0.4:38445/
netsh http delete sslcert ipport=10.0.0.4:38445
```

Remove the specific test certificate from `LocalMachine\My` only if you created
it for this endpoint and no other endpoint uses it. State-file removal and
certificate rotation should be deliberate; prep/build never change endpoint identities.
