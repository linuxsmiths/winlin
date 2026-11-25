"""Validate and chart the bounded shared-mutex contention trial."""

import csv
import json
import math
import statistics

import plot

WORKERS = (1, 2, 8, 32, 64)
METRICS = (
    "operations_per_second",
    "mean_operation_ns",
    "reference_cycles_per_operation",
    "acquisition_mean_ns",
    "acquisition_p50_ns",
    "acquisition_p99_ns",
)


# Reject mismatched workloads, lost counter increments, or incomplete acquisition sampling.
def validate_report(report, workers, repetitions=3, duration=30):
    plot.validate_common(report, repetitions, duration)
    for key, expected in (
        ("benchmark", "lock-contention"),
        ("workers", workers),
        ("latency_sample_every", 1024),
    ):
        if report["configuration"].get(key) != expected:
            raise ValueError(f"Unexpected lock-contention configuration: {key}")
    native = report["server_run"]
    if (
        native["transport"] != "server-local"
        or native["operation_unit"] != "lock/increment/unlock"
    ):
        raise ValueError("Not a native local mutex workload")
    if native["mutex_api"] != "std::mutex" or native["execution_threads"] != workers:
        raise ValueError("Incorrect mutex implementation or worker count")
    if native["server_cpu"] is not None or native["warmup_seconds"] != 2:
        raise ValueError("Unexpected affinity setting or warmup")
    for index, result in enumerate(report["results"], 1):
        if (
            result["repetition"] != index
            or result["errors"]
            or result["operations"] <= 0
        ):
            raise ValueError("Invalid repetition or failed operations")
        counts = result["worker_operations"]
        if len(counts) != workers or any(count < 0 for count in counts):
            raise ValueError("Invalid per-worker progress")
        if (
            sum(counts) != result["operations"]
            or result["protected_counter"] != result["operations"]
        ):
            raise ValueError("Protected counter does not match completed operations")
        if result["worker_operations_min"] != min(counts) or result[
            "worker_operations_max"
        ] != max(counts):
            raise ValueError("Inconsistent per-worker progress summary")
        latency = result["lock_acquisition_latency"]
        expected_samples = sum((count + 1023) // 1024 for count in counts)
        if (
            result["latency_sample_every"] != 1024
            or latency["samples"] != expected_samples
        ):
            raise ValueError("Incomplete acquisition samples")
        for field in ("mean_us", "p50_us", "p99_us"):
            if not math.isfinite(latency[field]) or latency[field] < 0:
                raise ValueError(f"Unavailable acquisition latency: {field}")
        if latency["p50_us"] > latency["p99_us"]:
            raise ValueError("Invalid acquisition percentile order")
        for metric in METRICS[:3]:
            value = result[metric]
            if value is None or not math.isfinite(value) or value <= 0:
                raise ValueError(f"Unavailable or invalid {metric}")
        rate = result["operations"] / result["elapsed_seconds"]
        if not math.isclose(result["operations_per_second"], rate, rel_tol=1e-10):
            raise ValueError("Inconsistent operation rate")
        host = result["server_host"]
        cycles = (
            host["busy_cpu_seconds"]
            * host["reference_clock"]["frequency_hz"]
            / result["operations"]
        )
        if not math.isclose(
            result["reference_cycles_per_operation"], cycles, rel_tol=1e-10
        ):
            raise ValueError("Inconsistent reference cycles per operation")


# Preserve run-level metrics and average each repetition equally, including its percentiles.
def render(root):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root)
    counts = settings.get("counts", settings.get("workers", WORKERS))
    repetitions = settings.get("repetitions", 3)
    duration = settings.get("duration_seconds", 30)
    rows = []
    summary = {}
    frequencies = []
    for workers in counts:
        for system in plot.SYSTEMS:
            report = json.loads(
                (root / "raw" / f"{system}-{workers}-workers.json").read_text()
            )
            validate_report(report, workers, repetitions, duration)
            for result in report["results"]:
                latency = result["lock_acquisition_latency"]
                rows.append(
                    {
                        "system": system,
                        "workers": workers,
                        "repetition": result["repetition"],
                        "operations": result["operations"],
                        "elapsed_seconds": result["elapsed_seconds"],
                        **{metric: result[metric] for metric in METRICS[:3]},
                        "acquisition_mean_ns": latency["mean_us"] * 1000,
                        "acquisition_p50_ns": latency["p50_us"] * 1000,
                        "acquisition_p99_ns": latency["p99_us"] * 1000,
                        "acquisition_samples": latency["samples"],
                        "worker_operations_min": result["worker_operations_min"],
                        "worker_operations_max": result["worker_operations_max"],
                    }
                )
                frequencies.append(
                    result["server_host"]["reference_clock"]["frequency_hz"]
                )
            group = [
                row
                for row in rows
                if row["workers"] == workers and row["system"] == system
            ]
            for metric in METRICS:
                values = [row[metric] for row in group]
                summary[(workers, system, metric)] = (
                    statistics.mean(values),
                    min(values),
                    max(values),
                )
    if max(frequencies) / min(frequencies) > 1.01:
        raise ValueError("Reference clock scales differ by more than 1%")
    output = root / "charts"
    output.mkdir(exist_ok=True)
    with (output / "repetitions.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with (output / "summary.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("workers", "system", "metric", "mean", "minimum", "maximum"))
        for key, values in summary.items():
            writer.writerow((*key, *values))
    figure, axes = plt.subplots(2, 3, figsize=(22, 12))
    figure.subplots_adjust(
        left=0.065, right=0.985, top=0.81, bottom=0.23, wspace=0.3, hspace=0.5
    )
    figure.suptitle(
        "Shared-mutex contention | Linux vs Windows",
        fontsize=22,
        fontweight="bold",
        y=0.97,
    )
    figure.text(
        0.5,
        0.925,
        "One shared std::mutex | Unpinned workers | Critical section: one counter increment",
        ha="center",
        fontsize=12,
    )
    figure.legend(
        handles=[
            Patch(color=plot.COLORS[index], label=system.title())
            for index, system in enumerate(plot.SYSTEMS)
        ],
        loc="upper center",
        bbox_to_anchor=(0.5, 0.905),
        ncol=2,
        frameon=False,
        fontsize=12,
    )
    specifications = (
        (
            "operations_per_second",
            "Throughput (higher is better)",
            "Million operations/s",
            1e6,
        ),
        (
            "mean_operation_ns",
            "Mean operation time (lower is better)",
            "Microseconds / operation",
            1000,
        ),
        (
            "reference_cycles_per_operation",
            "Reference CPO (lower is better)",
            "Thousand reference cycles / operation",
            1000,
        ),
        (
            "acquisition_mean_ns",
            "Sampled acquisition mean (lower is better)",
            "Microseconds",
            1000,
        ),
        (
            "acquisition_p50_ns",
            "Sampled acquisition p50 (lower is better)",
            "Microseconds",
            1000,
        ),
        (
            "acquisition_p99_ns",
            "Sampled acquisition p99 (lower is better)",
            "Microseconds",
            1000,
        ),
    )
    for axis, (metric, title, unit, divisor) in zip(axes.flat, specifications):
        largest = (
            max(
                summary[(count, system, metric)][2] / divisor
                for count in counts
                for system in plot.SYSTEMS
            )
            or 1
        )
        axis.set_title(title, fontsize=12, fontweight="bold", pad=12)
        axis.set_ylabel(unit)
        axis.set_xlabel("Competing workers (1 = uncontended baseline)")
        axis.set_xticks(range(len(counts)), [str(count) for count in counts])
        axis.set_xlim(-0.6, len(counts) - 0.4)
        axis.set_ylim(0, largest * 1.5)
        axis.grid(axis="y", alpha=0.2, zorder=0)
        axis.spines[["top", "right"]].set_visible(False)
        for group, count in enumerate(counts):
            for index, system in enumerate(plot.SYSTEMS):
                mean, low, high = summary[(count, system, metric)]
                position = group + (-0.17 if index == 0 else 0.17)
                axis.bar(
                    position,
                    mean / divisor,
                    width=0.28,
                    color=plot.COLORS[index],
                    yerr=[[(mean - low) / divisor], [(high - mean) / divisor]],
                    capsize=3,
                    zorder=3,
                )
                axis.text(
                    position,
                    high / divisor + largest * 0.025,
                    f"{mean / divisor:.3g}",
                    rotation=90,
                    va="bottom",
                    ha="center",
                    fontsize=9,
                    fontweight="bold",
                )
    notes = (
        plot.repetition_note(root),
        "One operation: lock, increment a shared counter, unlock. Worker setup/join is excluded. No application spin loop, I/O, or artificial critical-section delay.",
        "Mean operation time = summed worker-loop time / completed operations, including waiting and bookkeeping; it is not the reciprocal of aggregate throughput.",
        "Acquisition timing: first acquisition, then every 1,024 operations per worker; before lock to successful acquisition, excluding increment and unlock.",
        "Acquisition timestamps add overhead and extend sampled critical sections. p50/p99 are averages of repetition percentiles, not pooled percentiles.",
        "Reference CPO uses whole-server busy CPU time x calibrated TSC / completed operations, including background/control work; not measured core cycles.",
        "Native C++ mutex behavior, spinning/parking, scheduling and cache coherence are included. Workers inherit CPU restrictions; no explicit pinning is applied.",
        "Acquisition values near 1 ns reach the histogram floor (zero-duration samples are clamped); do not interpret these as resolved 1 ns acquisitions.",
    )
    for index, note in enumerate(notes):
        figure.text(0.065, 0.17 - index * 0.021, note, fontsize=9)
    for extension in ("png", "svg"):
        figure.savefig(output / f"lock-contention-all-workers.{extension}", dpi=200)
    plt.close(figure)
    print(
        f"Validated {len(rows)} repetitions; chart: {output / 'lock-contention-all-workers.png'}"
    )
