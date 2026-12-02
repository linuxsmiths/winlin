# winlin

Winlin is a benchmark suite for comparing Linux and Windows performance in
workloads where the operating system and its native software stack make a
difference.

The goal is not just to show which system is faster, but to help explain **why**:
how much work each system completes, the latency it introduces, and the CPU,
memory, networking, and kernel activity behind those results.

## Project status

Winlin has native HTTP/HTTPS workload implementations for Linux (TCP, OpenSSL and
kTLS) and Windows (HTTP.sys/Schannel), with an interactive/noninteractive Linux client,
target registration and discovery, GET/PUT workloads, process telemetry, and JSON results.
Both servers share agent routing, run leases, capabilities, and workload
semantics. The Linux kTLS backend is GET-only: `--tls ktls` requires verified TX
activation and `SSL_sendfile()` from an immutable, startup-populated memory-backed
file. It rejects PUT/mixed and overrides shared/copy payload selections with a
warning; applied settings and reports always identify file mode.
A plain-HTTP controller configures one exclusive run at a time: clients select
workload TLS on/off, kTLS, cipher, and server workers without
restarting the server. Compact terminal tables include reference cycles per I/O,
estimated from whole-server busy CPU time and calibrated invariant-TSC frequency
on x86_64 without perf permissions. This assumes an otherwise idle server.
Detailed telemetry and server CPU utilization percentages stay in the JSON report.

**Paced load, handshake benchmarks, and hardware profiling are not implemented
yet.** The broader architecture and benchmark areas below describe
the intended suite, not a completed feature list. This first implementation is
not yet a validated 100 Gbps or cross-OS performance comparison tool.

The [performance study draft](docs/performance-study.md) explains the
XStore-relevant motivation, benchmark methodology, and results framework.
It is a review draft, not a finalized cross-OS performance report.

## Building and trying it

The Linux targets require a C++23 compiler, CMake 3.24 or newer, and OpenSSL 3
development files. Linux tests also require Python 3 and the
`openssl` command. CMake downloads a pinned, hash-verified nlohmann/json release
if a compatible system package is unavailable.

On **Ubuntu 24.04 or newer**, use the helper scripts:

```sh
./scripts/prep.sh                 # Install missing prerequisites; uses sudo if needed
./scripts/prep.sh --check         # Verify only; makes no system changes
./scripts/build.sh all            # Build client, server, and tests
# Or: ./scripts/build.sh client
# Or: ./scripts/build.sh server
ctest --test-dir build --output-on-failure
```

Both scripts work from any working directory. Builds default to Release, two
parallel jobs, and the repository's `build/` directory. Override these paths and
parallelism with `--build-dir PATH` and `--jobs N`; `CMAKE_BUILD_PARALLEL_LEVEL`
also sets the default job count. Selecting a component reconfigures that build
directory; use separate build directories to retain independent client/server
configurations. HTTPS integration tests are included only when both are enabled.

Prep installs compiler/build tools, kernel-module utilities, gperftools
development/runtime packages, OpenSSL, nlohmann/json, Python, and CA certificates.
It does not configure TLS identities,
firewalls, kernel modules, persistent file descriptor limits, or benchmark tuning;
see the HTTPS guide for runtime setup. It adds no third-party package repositories.

For manual builds on Linux:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

**Normal builds on Linux and Windows support per-run allocator selection** in
the allocation/free benchmark. Use `--allocator system` or `--allocator tcmalloc`,
or select the allocator in the menu; no special build flags are needed.
The first configure fetches pinned, hash-verified gperftools source and compiles
its explicit API without replacing process-wide malloc/new.

The process allocator defaults to `system` on both platforms. This changes
Linux's previous process-wide tcmalloc default, so rerun allocator-sensitive
network and local baselines rather than mixing old and new builds. Build scripts
apply the standard profile even when reusing an older build cache. Environment
metadata records the process allocator; local allocation reports separately
identify the workload allocator and API. External overrides such as `LD_PRELOAD`
are not detected.

See [allocation allocator selection](docs/local-benchmarks.md#per-run-allocation-allocator)
for measurement scope and advanced manual CMake configurations.

See [the HTTPS quickstart](docs/https.md) for certificate setup, registration, workloads,
results, and current limitations. A deliberately public certificate/key is
included for convenience; no manual certificate setup is needed for Linux.
Use the foreground launchers:

```sh
./scripts/run-server.sh           # Linux server; defaults to .winlin-local/ state
./scripts/run-client.sh           # Interactive Linux client (in another terminal)
./scripts/run-client.sh inspect --target .winlin-local/local.json
```

Server-local tests now also cover **same-CPU thread handoffs, minimal native
syscall queries, allocation/free pairs, first-touch page faults, and thread
creation/join lifecycles, shared-mutex contention, and cross-CPU handoffs**. Select them with
`winlin run --target FILE --benchmark context-switch|syscall|allocation|page-fault|thread-create|lock-contention|cross-core-handoff`, or the
server-local menu entry. See [local benchmark definitions and comparison limits](docs/local-benchmarks.md)
for parameters, native operation differences, and cycles/operation accounting.

The Linux HTTP controller listens on `0.0.0.0:38080` by default, accepting remote IPv4
clients. Use `--bind 127.0.0.1` if you want loopback-only operation.
It advertises a separate per-run data endpoint: port 38444 for HTTP or 38445 for
HTTPS/kTLS. Allow these ports from the client through firewall/VNet rules.
Control commands, telemetry and run IDs are unencrypted; restrict control access
to the trusted benchmark network. TLS applies only to the selected workload.
Inspection shows supported workload choices and implementation limits, not the
fixed control connection's settings. The connection ceiling is 65,536 per endpoint;
users choose load concurrency with **Connections**, not a server-limit setting.
Choose server tuning in the client benchmark menu, or for example:

```sh
./scripts/run-client.sh run --target .winlin-local/local.json \
  --tls off --server-workers 32 --workers 16 --connections 1024
```

Both use the repository's `build/` directory; `--build-dir PATH` overrides it.
To sweep HTTPS GET/PUT sizes across both servers, including one-connection
latency baselines before each 1,024-connection comparison:

```sh
./scripts/sweep-https.sh --linux-target linux.json --windows-target windows.json \
  --repetitions 3
```

For each size, GET precedes PUT; each method runs Linux and Windows baselines,
then Linux and Windows load runs. Server workers are 32; client workers are one
for baselines and 32 for load runs. GET uses copy mode. Defaults are 30 seconds
per repetition and three repetitions, plus each invocation's two-second warmup:
80 invocations take roughly two hours before setup/drain overhead. Console
results have labeled headers; failures stop the sweep. Use `--help` for options.

For saved comparison suites with reproducible offline charts and validation, use
the [benchmark automation guide](docs/benchmark-automation.md):

```sh
./scripts/bench.sh --help
./scripts/bench.sh run --suite first-touch \
  --linux-target linux.json --windows-target windows.json --output results/first-touch
```

This shell entry point covers network and six server-local suites. Collection
prints exact plot/validate commands for the saved directory; plotting is optional
and requires Matplotlib.

The server also accepts `--state-dir PATH`. Put launcher options before native
arguments, optionally separated by `--`. Use `--help` for launcher help or
`-- --help` for native help. **Add server** discovers the endpoint and saves the
expected workload certificate pin locally. Launchers never build.

**The bundled TLS identity is public and provides no trustworthy server
authentication.** It is for isolated synthetic benchmarks only. The client
recognizes it automatically; custom certificates/pins remain supported. See
[the fixture documentation](certs/benchmark/README.md).

The native Linux client and server enforce a soft file-descriptor limit of at least
**524,288** at startup, including direct binary launches and client interactive mode.
Linux runtime launchers enforce the same minimum. Higher soft limits are preserved. If the
inherited hard limit is too low, startup fails with instructions to raise it for
the login/service; help remains available. Only the launched process is
affected; no system-wide settings or hard limits are changed.

The Linux server launcher and `ktls-sendfile` CTest check kernel TLS support
before starting. If needed, they try `modprobe tls`, using `sudo -n` for non-root
users; no password prompt or persistent boot configuration is added. Failures
warn with manual setup instructions: HTTP/ordinary HTTPS can still run, and the
native kTLS test still probes activation before deciding whether to skip.
Direct binary launches do not perform this preparation. Module loading requires
host permission and affects the host kernel, not just Winlin.

For a Linux server inside **WSL2's default NAT network**, start it with
`./scripts/run-server.sh --bind 0.0.0.0`. In Administrator PowerShell on the Windows
host, forward its control and workload ports to a remote Linux client:

```powershell
.\scripts\setup-wsl-forwarding.ps1                       # Client: 172.16.0.14
.\scripts\setup-wsl-forwarding.ps1 -ClientIP 172.16.0.20   # Override the allowed client
# Optionally select a distribution instead of the default:
.\scripts\setup-wsl-forwarding.ps1 -Distribution Ubuntu-24.04
```

The helper detects the Windows address used to reach the client and the WSL
address, forwards TCP 38080/38444/38445, and creates a client-scoped Windows
firewall rule. It prints the exact Linux registration command. Rerun after WSL
restarts to refresh its IP; existing unrelated listeners/proxies are rejected.
Other firewall rules and network/Linux firewalls are not changed. WSL mirrored
networking does not need these NAT proxies. TCP proxying adds overhead and can
become the bottleneck: use this for functional testing, not native OS performance
comparisons.

On **Windows Server 2022 or Windows 11, x86_64**, use PowerShell:

```powershell
.\scripts\prep.ps1                # Install missing VS 2022 C++ tools and CMake
.\scripts\prep.ps1 -Check         # Verify only
.\scripts\build.ps1 server        # Native HTTP.sys/Schannel server and unit tests
ctest --test-dir build -C Release --output-on-failure
```

Installation requires elevation; building does not. Windows uses native OS
libraries, not OpenSSL, and the client remains Linux-only. See the
[Windows server guide](docs/windows.md) for certificate bindings, URL ACLs,
Linux-client registration, and optional privileged HTTPS tests.

Start the Windows server in the foreground with
`.\scripts\run-server.ps1 -BindAddress 10.0.0.4 -ClientIP 10.0.0.5`.
On first use, run elevated: the launcher provisions missing HTTP.sys resources,
adds a client-scoped firewall rule, and removes only Winlin-owned WSL forwarding
on its selected endpoints. Matching setup is reused on subsequent non-elevated
launches as the same account. Azure NSG rules remain manual. It defaults to
`build\Release\winlin-server.exe`; use
`-BuildDirectory`, `-Configuration`, `-StateDirectory`, or `-ServerExe` to
override discovery. Run with `-Help` for all supported options.

Only **one server per machine** is supported, even on different HTTPS ports.
Both native servers reserve `127.0.0.1:8444` exclusively until shutdown; this port
is not used for communication. Stop any existing server before starting another
or running server integration tests. Windows does not need the Linux FD-limit setting.

## Goals

- Compare the practical performance of native Linux and Windows stacks, with
  configuration and implementation differences clearly documented.
- Make benchmarks easy to discover, configure, run, and compare from a single
  Linux client.
- Collect both headline performance metrics and detailed server-side telemetry
  to support analysis.
- Keep runs reproducible by saving workload parameters, environment details,
  backend capabilities, and raw results.
- Use a shared cross-platform server codebase while retaining platform-specific
  implementations where needed.

## Architecture

Winlin uses a client/server model:

```text
Linux client
  Interactive console / noninteractive commands
  Benchmark orchestration and load generation
  Result collection and comparison
       |
       +---- Windows server agent ---- Native Windows benchmark backends
       |
       +---- Linux server agent ------ Native Linux benchmark backends
```

### Linux client

The client is the user's entry point. It will discover an already-running Winlin
server agent at a supplied IP address, report its capabilities, and allow the
user to register it as a benchmark target. Onboarding will use a known agent
port and automatic registration. Custom server identities require confirmation.

An interactive, menu-driven console will let users select targets and benchmarks,
configure workloads, run tests, and inspect results or comparisons.
Noninteractive commands will use the same run configuration for automation.

For network-driven benchmarks, the client also generates load. The initial
design uses one Linux client host; coordinated load generation from multiple
hosts is a future extension.

### Windows and Linux servers

The server is the system under test. Its agent will expose supported benchmarks,
execute the server-side workload, collect telemetry and profiling data, and
return results to the client.

The server will build for Windows and Linux from the same source tree, with
native backends for each platform. Shared workload definitions and result formats
will provide consistency without requiring both operating systems to use an
identical implementation.

### Deployment and implementation

The client and servers are intended to run on the same virtual network or a
comparable low-latency network. Both virtual machines and bare-metal systems are
in scope, including high-core-count hosts and high-speed networking.

The implementation uses **C++23 and CMake**. The client will build only on
Linux; the server will build on both Linux and Windows.

## Benchmark scope

The suite is intended to grow across several areas:

| Area | Examples of questions to investigate |
| --- | --- |
| Networking | Packet-processing efficiency, packets per second, throughput, and request latency |
| TLS and HTTPS | Request handling, encryption overhead, handshake performance, and native TLS/offload paths |
| I/O | IOPS, completion latency, and CPU cost per operation |
| Scheduling | Context-switch efficiency and latency under different workloads |
| System calls | Call overhead, latency, and scaling with concurrency |
| Memory and CPU efficiency | Memory bandwidth, cache behavior, and cycles or instructions per unit of work |

These are areas of interest, not a list of implemented benchmarks. Some tests
will use client-generated traffic; others will execute locally on the server
under the client's control.

The first benchmark is HTTPS performance, intended to compare Windows
HTTP.sys/Schannel with Linux userspace OpenSSL and OpenSSL with kTLS. It will use
synthetic GET and PUT workloads without persistent storage I/O. Benchmark-specific
configuration, methodology, and current limitations are documented in the
[HTTPS guide](docs/https.md).

## Results and observability

Each benchmark should report the measurements relevant to its workload:

- **Performance:** completed operations or requests per second, useful data
  throughput, latency distributions and percentiles, errors, and timeouts.
- **Resource use:** CPU utilization, memory use, network activity, and context
  switches.
- **Efficiency and profiling:** cycles and instructions per operation, cache-miss
  rates, memory bandwidth, and execution profiles where supported.
- **Run context:** workload settings, OS and hardware details, selected backend,
  effective configuration, and available profiling or offload capabilities.

Client-side resource measurements are also important: a saturated load generator
must not be mistaken for a server performance limit.

Metric availability depends on the OS, hardware, virtualization environment, and
permissions. Unsupported or unavailable measurements will be identified
explicitly rather than reported as zero or silently omitted. Deeper collection
may require administrator or root privileges.

Initial output will focus on console summaries, side-by-side comparisons, and
saved raw JSON results. Graphs and richer reports can build on that foundation.

## Measurement principles

- **Compare clearly defined configurations.** Native-stack results are not
  automatically isolated measurements of the kernel or a single subsystem.
  Relevant differences must accompany the comparison.
- **Report what actually ran.** Verify effective settings and offload usage;
  never silently substitute an unsupported backend or configuration.
- **Separate workload types.** For example, steady-state request handling and
  connection establishment answer different performance questions.
- **Account for measurement overhead.** Use separate profiling runs where
  practical, and distinguish them from headline performance runs.
- **Make variability visible.** Support warmup, repeated measurements, and
  configurable run limits rather than relying on a single peak result.
- **Preserve enough context to reproduce results.** Hardware, VM placement,
  network limits, and system tuning can materially affect a comparison.

Benchmarks deliberately stress their targets. Run them on authorized test
systems with appropriate network isolation, not against production services.
