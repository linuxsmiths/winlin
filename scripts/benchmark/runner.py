"""Collect and validate native comparison runs without generating benchmark load in Python."""

import hashlib
import importlib
import json
import math
import os
import signal
import subprocess
import sys
from pathlib import Path

import plot
from suites import PINNED_SUITES, SUITES, configurations, parse_size, size_label

REPOSITORY = Path(__file__).resolve().parents[2]


# Reject malformed persisted options before using them to derive report paths or workloads.
def validate_options(options):
    suite = options["suite"]
    if suite not in SUITES:
        raise ValueError("Unknown suite")
    repetitions = options["repetitions"]
    if type(repetitions) is not int or not 1 <= repetitions <= 1000:
        raise ValueError("Repetitions must be an integer from 1 to 1000")
    duration = options["duration_seconds"]
    if suite == "first-touch":
        if duration is not None:
            raise ValueError("First touch is fixed work; --duration is not supported")
    elif (
        type(duration) not in (int, float)
        or not math.isfinite(duration)
        or not 0.01 <= duration <= 3600
    ):
        raise ValueError("Duration must be between 0.01 and 3600 seconds")
    for system, cpu in options["cpus"].items():
        if system not in plot.SYSTEMS or type(cpu) is not int or not 0 <= cpu <= 65535:
            raise ValueError("CPU IDs must be integers from 0 to 65535")
        if suite not in PINNED_SUITES:
            raise ValueError(
                "CPU selection is supported only for handoff, kernel-query and first-touch"
            )
    if suite in ("network", "allocation"):
        sizes = options["sizes"]
        if not sizes or len({label for label, size in sizes}) != len(sizes):
            raise ValueError("Provide nonempty, distinct sizes")
        for label, size in sizes:
            if type(size) is not int or not 1 <= size <= 64 * 1024**2:
                raise ValueError("Sizes must be between 1B and 64MiB")
            if label != size_label(size) or parse_size(label) != size:
                raise ValueError("Noncanonical size label")
    elif suite == "first-touch":
        regions = options["region_sizes_mib"]
        if (
            not regions
            or len(set(regions)) != len(regions)
            or any(type(size) is not int or not 1 <= size <= 1024 for size in regions)
        ):
            raise ValueError(
                "Region sizes must be distinct integer MiB values from 1 to 1024"
            )
    else:
        counts = options["counts"]
        minimum, maximum = (2, 1024) if suite == "handoff" else (1, 256)
        if (
            not counts
            or len(set(counts)) != len(counts)
            or any(
                type(count) is not int or not minimum <= count <= maximum
                for count in counts
            )
        ):
            raise ValueError(
                f"Counts must be distinct integers from {minimum} to {maximum}"
            )
        if suite in ("thread", "kernel-query") and counts != [1]:
            raise ValueError("Thread and kernel-query suites use one worker")


# Persist each transition atomically, retaining previous progress if writing is interrupted.
def save_manifest(root, manifest):
    temporary = root / "manifest.json.tmp"
    temporary.write_text(json.dumps(manifest, indent=2, allow_nan=False) + "\n")
    temporary.replace(root / "manifest.json")


# Parse JSON strictly rather than accepting JavaScript NaN/Infinity as valid measurements.
def read_json(path):
    def reject_constant(value):
        raise ValueError(f"Nonfinite JSON value: {value}")

    return json.loads(path.read_text(), parse_constant=reject_constant)


# Check requested settings and platform identity before applying benchmark-specific invariants.
def validate_report(root, entry, options, selected_cpus, allocators):
    path = root / (entry["name"] + ".json")
    report = read_json(path)
    suite = options["suite"]
    system = entry["system"]
    settings = entry["settings"]
    repetitions = options["repetitions"]
    duration = options["duration_seconds"]
    config = report["configuration"]
    translations = {
        "server_workers": "workers" if suite != "network" else "server_workers",
        "get_size": "get_size_bytes",
        "put_size": "put_size_bytes",
        "duration": "duration_seconds" if suite == "network" else "duration",
        "requests": "request_limit",
        "timeout": "timeout_seconds",
    }
    for key, expected in settings.items():
        if suite == "network" and key == "benchmark":
            continue
        if config.get(translations.get(key, key)) != expected:
            raise ValueError(f"{path.name}: requested setting was not applied: {key}")
    native = report["server_run"]
    environment = (
        report["server_capabilities"]["environment"]
        if suite == "network"
        else native["environment"]
    )
    if environment["os"].lower() != system:
        raise ValueError(f"{path.name}: target is not {system}")

    module = importlib.import_module(SUITES[suite][1])
    expected_cpu = selected_cpus.get(system, options["cpus"].get(system))
    if suite == "network":
        selection = [
            (settings["method"], "https" if settings["tls"] == "on" else "http", system)
        ]
        plot.load_reports(
            path.parent.parent,
            settings["get_size"],
            repetitions,
            duration,
            selection=selection,
        )
        for result in report["results"]:
            for boundary in ("server_before", "server_after"):
                telemetry = result[boundary]
                if telemetry.get("get_response_contiguous_buffer") is not (
                    system == "linux"
                ):
                    raise ValueError(
                        f"{path.name}: GET submission parity is not verified"
                    )
                if telemetry.get("get_response_contiguous_tls_buffer") is not (
                    system == "linux" and settings["tls"] == "on"
                ):
                    raise ValueError(f"{path.name}: unexpected TLS GET staging")
    elif suite == "handoff":
        selected_cpus[system] = module.validate_report(
            report, settings["threads"], expected_cpu, repetitions, duration
        )
    elif suite == "mutex":
        module.validate_report(
            report, settings["server_workers"], repetitions, duration
        )
    elif suite == "thread":
        module.validate_report(report, 1, repetitions, duration)
    elif suite == "kernel-query":
        cpu = module.validate_report(report, system, repetitions, duration)
        if expected_cpu is not None and cpu != expected_cpu:
            raise ValueError("Selected CPU changed")
        selected_cpus[system] = cpu
    elif suite == "first-touch":
        selected_cpus[system] = module.validate_report(
            report,
            settings["region_size"] // 1024**2,
            system,
            expected_cpu,
            repetitions,
        )
    else:
        allocator = module.validate_report(
            report,
            settings["allocation_size"],
            settings["memory_touch"],
            repetitions,
            duration,
        )
        identity = (allocator, native["native_page_size_bytes"])
        if system in allocators and allocators[system] != identity:
            raise ValueError("Native allocator or page size changed within the sweep")
        allocators[system] = identity

    # Warnings are evidence, not successful measurements to be silently averaged away.
    for result in report["results"]:
        for warning in result.get("warnings", []):
            if suite != "first-touch" or not warning.startswith(
                "Reference cycles/op unavailable:"
            ):
                raise ValueError(f"{path.name}: report warnings require review")
    return report


# Validate the full planned matrix, not just whichever files happen to be present.
def validate_bundle(root):
    manifest = read_json(root / "manifest.json")
    if manifest["schema_version"] != 1:
        raise ValueError("Unsupported benchmark bundle schema")
    options = manifest["options"]
    validate_options(options)
    expected = configurations(options)
    if manifest["configurations"] != expected:
        raise ValueError("Manifest configurations do not match the resolved suite")
    names = [entry["name"] for entry in expected]
    if manifest["status"] != "completed" or manifest["completed"] != names:
        raise ValueError(
            "Bundle is incomplete or failed; no complete-comparison chart can be generated"
        )
    selected_cpus = {}
    allocators = {}
    frequencies = []
    for entry in expected:
        report = validate_report(root, entry, options, selected_cpus, allocators)
        for result in report["results"]:
            frequency = result["server_host"]["reference_clock"]["frequency_hz"]
            if frequency is not None:
                if not math.isfinite(frequency) or frequency <= 0:
                    raise ValueError("Invalid reference clock")
                frequencies.append(frequency)
    if frequencies and max(frequencies) / min(frequencies) > 1.01:
        raise ValueError("Reference clock scales differ by more than 1%")
    return manifest


# Record the executable actually launched; repository HEAD alone is not binary provenance.
def provenance(build_dir):
    executable = build_dir / "winlin"
    digest = hashlib.sha256()
    with executable.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    commit = subprocess.run(
        ["git", "-C", str(REPOSITORY), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    dirty = subprocess.run(
        ["git", "-C", str(REPOSITORY), "status", "--porcelain", "--untracked-files=no"],
        capture_output=True,
        text=True,
        check=True,
    )
    return {
        "client_sha256": digest.hexdigest(),
        "repository_commit": commit.stdout.strip(),
        "tracked_worktree_dirty": bool(dirty.stdout),
        "server_binary_provenance": "not attested; see reported server environment",
    }


# Let the native client release its owned lease before the controller exits on interruption.
def invoke(command, log):
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    previous_term = signal.getsignal(signal.SIGTERM)

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        try:
            return process.wait()
        except KeyboardInterrupt:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            # A second signal must not kill the controller while its client still owns a lease.
            previous_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                process.wait()
            finally:
                signal.signal(signal.SIGINT, previous_int)
            raise
    finally:
        signal.signal(signal.SIGTERM, previous_term)


# Execute serially on the load generator; never read/copy pairing credentials into a bundle.
def collect(root, options, targets, build_dir):
    validate_options(options)
    if sys.platform != "linux":
        raise ValueError("Benchmark collection runs on the Linux load generator")
    for target in targets.values():
        if not target.is_file() or not os.access(target, os.R_OK):
            raise ValueError(f"Target file is not readable: {target}")
    executable = build_dir / "winlin"
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError(
            f"Client executable not found: {executable}; run scripts/build.sh client"
        )
    build = provenance(build_dir)
    root.mkdir(parents=True, exist_ok=False)
    manifest = {
        "schema_version": 1,
        "status": "in_progress",
        "options": options,
        "configurations": configurations(options),
        "completed": [],
        "warnings": [],
        "provenance": build,
        "aggregation": "arithmetic mean of run-level measurements; whiskers are observed min-max",
    }
    selected_cpus = {}
    allocators = {}
    try:
        save_manifest(root, manifest)
        for entry in manifest["configurations"]:
            name = entry["name"]
            manifest["active_configuration"] = name
            save_manifest(root, manifest)
            report_path = root / (name + ".json")
            report_path.parent.mkdir(parents=True, exist_ok=True)
            arguments = [
                "bash",
                str(REPOSITORY / "scripts" / "run-client.sh"),
                "--build-dir",
                str(build_dir),
                "run",
                "--target",
                str(targets[entry["system"]]),
                "--output",
                str(report_path),
            ]
            for key, value in entry["settings"].items():
                arguments.extend(["--" + key.replace("_", "-"), str(value)])
            # Pin later configurations to the first native-selected CPU for this platform.
            if (
                options["suite"] in PINNED_SUITES
                and "server_cpu" not in entry["settings"]
                and entry["system"] in selected_cpus
            ):
                arguments.extend(["--server-cpu", str(selected_cpus[entry["system"]])])
            print(f"START {name}", flush=True)
            log_path = root / (name + ".log")
            with log_path.open("w") as log:
                status = invoke(arguments, log)
            if status != 0:
                raise RuntimeError(
                    f"{name}: native client exited {status}; see {log_path}"
                )
            warnings = [
                line.partition("WARNING:")[2].strip()
                for line in log_path.read_text().splitlines()
                if "WARNING:" in line
            ]
            for warning in warnings:
                if options["suite"] != "first-touch" or not warning.startswith(
                    "Reference cycles/op unavailable:"
                ):
                    raise ValueError(
                        f"{name}: diagnostics require review; see {log_path}"
                    )
                manifest["warnings"].append({"configuration": name, "warning": warning})
                print(f"WARNING: {name}: {warning}", file=sys.stderr)
            validate_report(root, entry, options, selected_cpus, allocators)
            manifest["selected_cpus"] = dict(selected_cpus)
            manifest["completed"].append(name)
            save_manifest(root, manifest)
        manifest.pop("active_configuration", None)
        manifest["status"] = "completed"
        save_manifest(root, manifest)
        validate_bundle(root)
    except BaseException as error:
        manifest["status"] = (
            "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
        )
        # Native logs may contain private diagnostics; don't duplicate them in status/help output.
        manifest["failure"] = type(error).__name__
        save_manifest(root, manifest)
        raise
    return manifest


# Keep rendering offline and optional, revalidating all reports before writing chart artifacts.
def render_bundle(root):
    manifest = validate_bundle(root)
    options = manifest["options"]
    suite = options["suite"]
    if suite == "network":
        module = importlib.import_module("plot_sweep")
        for label, size in options["sizes"]:
            plot.main(
                root / label, size, options["repetitions"], options["duration_seconds"]
            )
        for transport in ("http", "https"):
            module.render(
                module.load_sweep(root, transport), root / "overview", transport, root
            )
    else:
        importlib.import_module(SUITES[suite][1]).render(root)
