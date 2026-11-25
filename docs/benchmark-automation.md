# Running comparison suites and reproducing charts

Run `scripts/bench.sh` **on the Linux load generator**, from a checkout with the
native client built. Both servers must already be running, and both targets must
already be registered; see [the HTTPS quickstart](https.md). No SSH connection,
machine-specific addresses, or Python invocation is required.

```sh
./scripts/bench.sh --help
./scripts/bench.sh run --help
./scripts/bench.sh run --suite first-touch \
  --linux-target linux.json --windows-target windows.json \
  --output results/first-touch
```

Replace the target paths with your saved registration files. Paths are relative
to the caller's working directory; the wrapper also works outside the checkout.
`--build-dir PATH` defaults to this checkout's `build/`.

Collection invokes the existing native client serially. Python does not generate
measured load, change the workload implementation, set up servers, or tune either
machine. Native client startup retains its existing process-local file-descriptor
limit requirement. Use otherwise idle servers.

## Suite defaults

| `--suite` | Matrix per OS | Relevant overrides |
|---|---|---|
| `network` | HTTP and HTTPS GET/PUT, sizes 256B, 4KiB, 64KiB, 256KiB, 1MiB, 4MiB | `--sizes 4KiB,1MiB` |
| `handoff` | Same-CPU blocking ring, 2, 8, 32, 128, 1024 participants | `--counts 2,8,32`, `--linux-cpu N`, `--windows-cpu N` |
| `mutex` | Shared mutex, 1, 2, 8, 32, 64 unpinned workers | `--counts 1,2,8` |
| `thread` | One unpinned creator, one child creation/exit/join at a time | None |
| `kernel-query` | One pinned native minimal-query worker | `--linux-cpu N`, `--windows-cpu N` |
| `first-touch` | One pinned worker, fresh 256, 512, 1024 MiB regions | `--region-sizes 256MiB,512MiB`, `--linux-cpu N`, `--windows-cpu N` |
| `allocation` | One unpinned worker, 16 live blocks, the six network sizes, both `none` and `pages` touching | `--sizes 4KiB,1MiB` |

Defaults are three measured repetitions, 30 seconds each, plus the native
two-second warmup per configuration. Set `--repetitions N` and `--duration SECONDS`
to override them. First touch is **fixed work**: it rejects `--duration` and uses
one untimed fresh-region warmup instead.

Network settings retain the existing charted matrix: 1,024 persistent connections,
32 client workers, 32 server workers, copy-mode GETs, TLS 1.3 AES-128-GCM for HTTPS,
and no kTLS. It does not include the one-connection baselines of
`scripts/sweep-https.sh`; that console-only helper remains unchanged.
Mutex acquisition latency is sampled first and then every 1,024 operations per worker.
Allocation sizes accept `B`, `KiB`, `MiB`, or `GiB`, up to the native 64 MiB limit;
first-touch regions must be whole MiB values, at most 1 GiB.

Pinned suites use the native server's selected CPU if no CPU is supplied, then
reuse it for that OS's remaining configurations. Windows IDs are flattened across
processor groups. Equal CPU IDs **do not imply equivalent topology**.
Cross-CPU handoff is intentionally not an automated suite: selecting comparable
CPU pairs requires verified topology on both machines.

For example:

```sh
./scripts/bench.sh run --suite allocation \
  --linux-target linux.json --windows-target windows.json \
  --sizes 4KiB,1MiB --duration 30 --repetitions 3 \
  --output results/allocation
```

## Offline validation and plotting

Collection saves and validates raw reports but does not require Matplotlib or
automatically plot. On success it prints the **exact, shell-quoted commands**
for its actual output directory:

```sh
./scripts/bench.sh plot --input results/first-touch
./scripts/bench.sh validate --input results/first-touch
```

`--help` includes complete examples. `run` and `validate` use Python 3's standard
library only. For plotting, install the declared dependency in a virtual environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/benchmark/requirements.txt
./scripts/bench.sh plot --input results/first-touch
```

The wrapper uses `python3` from `PATH`, including an activated virtual environment.
Plotting uses a noninteractive backend and needs no display. It revalidates the
entire matrix first, then writes PNG/SVG charts and repetition/summary CSVs under
`charts/`. Network bundles have per-size `charts/` directories, TLS-impact CSVs,
and HTTP/HTTPS overview charts under `overview/`. Validation reads reports without
writing files or contacting servers.

Bars are arithmetic means of run-level measurements; whiskers are observed
minimum/maximum, not confidence intervals. Averaged percentiles are not pooled
percentiles. Axes start at zero. First-touch unavailable CPU costs remain `N/A`,
not zero; the other migrated suites require resolved reference CPU cost to produce
their existing comparison charts. A reference-clock scale difference greater than
1% rejects comparison rather than silently normalizing.

Read [local benchmark definitions](local-benchmarks.md) and
[network measurement limits](https.md) before interpreting the charts.
Allocation results compare allocator/runtime/platform combinations, not OS-only
allocation overhead. First-touch timing excludes setup and release and does not
measure total page allocation/zeroing lifecycle cost.

## Results and failures

Each invocation requires a **new output directory**; existing results are never
overwritten by collection. A versioned `manifest.json` records resolved options,
the planned configurations, progress, warnings, client executable SHA-256, checkout
commit, and tracked dirty status. Server binary provenance is not attested; native
reports retain their reported environment metadata. Raw JSON reports and native
console logs are retained alongside it.

The bundle does not copy saved pairing files. Native reports still contain
environment and endpoint metadata; review reports and logs before publishing.
Reproducibility requires the manifest, raw reports, and a compatible checkout;
generated CSVs alone are not validation evidence. Plotting can overwrite generated
charts/CSVs, but never changes raw reports.

A failed invocation, unexpected warning, interrupted run, mismatched backend or
platform, or invalid operation accounting stops collection with a nonzero exit.
Completed reports remain available; failed/interrupted bundles cannot be plotted
or validated as complete comparisons. Reference-CPU-unavailable warnings on short
first-touch passes are retained as an explicit exception. Cancellation is forwarded
to the native client, which is allowed to release its owned server lease before
the wrapper exits. There is no automatic retry, resume, or partial-comparison mode.

Earlier session-prototype bundles are not this versioned manifest format. Their
raw reports remain usable as migration evidence, but `bench.sh` does not silently
import or declare an incomplete historical sweep complete.

## Tests and implementation

The shell wrapper is the only user-facing automation entry point; Python modules
under `scripts/benchmark/` are private implementation, not separate commands.
The benchmark-tool tests run through the existing CTest workflow:

```sh
ctest --test-dir build -R '^benchmark-tools$' --output-on-failure
```

CLI/orchestration and validator tests need no optional dependencies. Chart
regressions additionally run when Matplotlib is installed; otherwise CTest reports
that those checks were skipped.
