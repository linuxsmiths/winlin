"""Internal implementation of scripts/bench.sh; use the shell wrapper."""

import argparse
import shlex
import subprocess
import sys
from pathlib import Path

from runner import REPOSITORY, collect, render_bundle, validate_bundle, validate_options
from suites import (
    DEFAULT_COUNTS,
    DEFAULT_SIZES,
    PINNED_SUITES,
    SUITES,
    parse_size,
    size_label,
)

WRAPPER = REPOSITORY / "scripts" / "bench.sh"
EXAMPLES = """Examples (run on the Linux load generator, after registering both targets):
  {wrapper} run --suite first-touch --linux-target linux.json --windows-target windows.json --output results/first-touch
  {wrapper} run --suite allocation --linux-target linux.json --windows-target windows.json --sizes 4KiB,1MiB --duration 30 --repetitions 3 --output results/allocation
  {wrapper} run --suite handoff --linux-target linux.json --windows-target windows.json --counts 2,8,32 --linux-cpu 0 --windows-cpu 0 --output results/handoff
  {wrapper} run --suite network --linux-target linux.json --windows-target windows.json --output results/network
  {wrapper} plot --input results/first-touch
  {wrapper} validate --input results/first-touch

Replace linux.json and windows.json with your registered target file paths.
Paths are relative to your working directory. Collection is serial and uses the
existing native client; it never builds, starts servers or changes host settings.
Run saves and validates raw reports; plotting is a separate, offline command.
Never reuse an output directory. Failed/interrupted runs retain completed data,
but cannot be validated or plotted as a complete comparison.
Plotting requires Matplotlib; run and validate need only Python's standard library.

Default matrices (each on Linux and Windows):
  network:      256B,4KiB,64KiB,256KiB,1MiB,4MiB; HTTP/HTTPS GET/PUT;
                1024 connections, 32 client/server workers, copy-mode GET; no kTLS.
  handoff:      2,8,32,128,1024 participants on one logical CPU.
  mutex:        1,2,8,32,64 unpinned workers; sample every 1024 acquisitions.
  thread:       One unpinned creator; one child at a time.
  kernel-query: One pinned native minimal-query worker.
  first-touch:  Fresh 256MiB,512MiB,1GiB regions; one pinned worker.
  allocation:   The six network sizes; 16 live blocks; none/pages touching.
Timed suites default to 3 x 30 seconds plus a 2-second warmup.
First-touch defaults to 3 fixed-work passes plus one warmup region; no duration.
CPU IDs do not imply comparable topology. Cross-CPU handoff is not automated.
""".format(wrapper=shlex.quote(str(WRAPPER)))


# Print executable commands using actual absolute paths, including spaces and shell metacharacters.
def followup_commands(root):
    print("\nPlot charts:")
    print("  " + shlex.join([str(WRAPPER), "plot", "--input", str(root)]))
    print("Validate saved reports:")
    print("  " + shlex.join([str(WRAPPER), "validate", "--input", str(root)]))


# Keep full examples in both top-level and run help so neither requires trial-and-error discovery.
def parser():
    result = argparse.ArgumentParser(
        prog=str(WRAPPER),
        description="Collect, validate and chart reproducible Linux/Windows benchmark suites.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = result.add_subparsers(dest="command", required=True)
    run = commands.add_parser(
        "run",
        help="Collect a suite using already-running servers.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    run.add_argument(
        "--suite",
        choices=SUITES,
        required=True,
        help="network, handoff, mutex, thread, kernel-query, first-touch or allocation",
    )
    run.add_argument("--linux-target", type=Path, required=True)
    run.add_argument("--windows-target", type=Path, required=True)
    run.add_argument(
        "--output",
        type=Path,
        required=True,
        help="New results directory; never overwritten",
    )
    run.add_argument("--build-dir", type=Path, default=REPOSITORY / "build")
    run.add_argument(
        "--repetitions", type=int, default=3, help="Measured repetitions, default: 3"
    )
    run.add_argument(
        "--duration",
        type=float,
        help="Seconds per repetition, default: 30; not first-touch",
    )
    run.add_argument(
        "--sizes", help="Comma-separated network/allocation sizes, e.g. 256B,4KiB,1MiB"
    )
    run.add_argument(
        "--counts", help="Comma-separated handoff participants or mutex workers"
    )
    run.add_argument(
        "--region-sizes", help="First-touch regions, e.g. 256MiB,512MiB,1GiB"
    )
    run.add_argument(
        "--linux-cpu", type=int, help="Logical CPU for handoff/kernel-query/first-touch"
    )
    run.add_argument(
        "--windows-cpu", type=int, help="Flattened Windows logical CPU ID, not topology"
    )
    for name in ("plot", "validate"):
        command = commands.add_parser(
            name,
            help="Render PNG/SVG and CSV artifacts offline."
            if name == "plot"
            else "Check every planned raw report without writing or contacting servers.",
            epilog=EXAMPLES,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        command.add_argument(
            "--input", type=Path, required=True, help="Results directory from run"
        )
    return result


# Resolve defaults once and persist them so future plot commands do not depend on current defaults.
def resolve_options(arguments):
    suite = arguments.suite
    for value, permitted, flag in (
        (arguments.sizes, ("network", "allocation"), "--sizes"),
        (arguments.counts, ("handoff", "mutex"), "--counts"),
        (arguments.region_sizes, ("first-touch",), "--region-sizes"),
    ):
        if value is not None and suite not in permitted:
            raise ValueError(f"{flag} is not supported for {suite}")
    if suite == "first-touch" and arguments.duration is not None:
        raise ValueError("First touch is fixed work; --duration is not supported")
    cpus = {}
    for system in ("linux", "windows"):
        cpu = getattr(arguments, f"{system}_cpu")
        if cpu is not None:
            if suite not in PINNED_SUITES:
                raise ValueError(f"--{system}-cpu is not supported for {suite}")
            cpus[system] = cpu
    options = {
        "suite": suite,
        "repetitions": arguments.repetitions,
        "duration_seconds": None
        if suite == "first-touch"
        else (30 if arguments.duration is None else arguments.duration),
        "cpus": cpus,
    }
    if suite in ("network", "allocation"):
        sizes = (
            [parse_size(value) for value in arguments.sizes.split(",")]
            if arguments.sizes is not None
            else [size for label, size in DEFAULT_SIZES]
        )
        options["sizes"] = [[size_label(size), size] for size in sizes]
    elif suite == "first-touch":
        sizes = (
            [parse_size(value) for value in arguments.region_sizes.split(",")]
            if arguments.region_sizes is not None
            else [256 * 1024**2, 512 * 1024**2, 1024**3]
        )
        if any(size % 1024**2 for size in sizes):
            raise ValueError("First-touch regions must be whole MiB sizes")
        options["region_sizes_mib"] = [size // 1024**2 for size in sizes]
    else:
        options["counts"] = (
            [int(value) for value in arguments.counts.split(",")]
            if arguments.counts is not None
            else DEFAULT_COUNTS.get(suite, [1])
        )
    validate_options(options)
    return options


# Report failures prominently without a misleading success message or an unhandled traceback.
def main():
    arguments = parser().parse_args()
    root = (
        arguments.output if arguments.command == "run" else arguments.input
    ).resolve()
    try:
        if arguments.command == "run":
            options = resolve_options(arguments)
            targets = {
                "linux": arguments.linux_target.resolve(),
                "windows": arguments.windows_target.resolve(),
            }
            collect(root, options, targets, arguments.build_dir.resolve())
            print(f"Completed and validated {options['suite']}: {root}")
            followup_commands(root)
        elif arguments.command == "validate":
            manifest = validate_bundle(root)
            print(f"Validated {len(manifest['configurations'])} configurations: {root}")
        else:
            render_bundle(root)
            print(f"Charts and CSV files written under: {root}")
    except KeyboardInterrupt:
        print(
            f"FATAL: collection interrupted; existing results retained at {root}",
            file=sys.stderr,
        )
        return 130
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        ImportError,
        subprocess.SubprocessError,
    ) as error:
        print(f"FATAL: {error}", file=sys.stderr)
        if isinstance(error, ModuleNotFoundError) and error.name == "matplotlib":
            print(
                "Install plotting dependencies: python3 -m pip install -r "
                + shlex.quote(str(Path(__file__).with_name("requirements.txt"))),
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
