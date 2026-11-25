"""Validate and chart the native thread startup and join-visible lifecycle trial."""

import csv
import json
import math
import statistics

import plot

SPECIFICATIONS = (
    (
        "operations_per_second",
        "Completed lifecycles (higher is better)",
        "Thousand lifecycles/s",
        1000,
    ),
    ("startup_mean_us", "Startup mean (lower is better)", "Microseconds", 1),
    ("startup_p50_us", "Startup p50 (lower is better)", "Microseconds", 1),
    ("startup_p99_us", "Startup p99 (lower is better)", "Microseconds", 1),
    (
        "reference_cycles_per_operation",
        "Reference CPO (lower is better)",
        "Thousand reference cycles / lifecycle",
        1000,
    ),
    ("lifecycle_mean_us", "Lifecycle mean (lower is better)", "Microseconds", 1),
    ("lifecycle_p50_us", "Lifecycle p50 (lower is better)", "Microseconds", 1),
    ("lifecycle_p99_us", "Lifecycle p99 (lower is better)", "Microseconds", 1),
)


# Reject mismatched workloads and ensure every completed lifecycle has both latency samples.
def validate_report(report, creators, repetitions=3, duration=30):
    plot.validate_common(report, repetitions, duration)
    if creators != 1:
        raise ValueError("Expected one creator")
    for key, expected in (("benchmark", "thread-create"), ("workers", 1)):
        if report["configuration"].get(key) != expected:
            raise ValueError(f"Unexpected thread-create configuration: {key}")
    native = report["server_run"]
    if (
        native["transport"] != "server-local"
        or native["operation_unit"] != "create/exit/join lifecycle"
    ):
        raise ValueError("Not a native local thread lifecycle workload")
    if native["thread_api"] != "std::thread" or native["child_threads_at_once"] != 1:
        raise ValueError("Unexpected thread API or concurrent children")
    if (
        native["server_cpu"] is not None
        or native["execution_threads"] != 1
        or native["warmup_seconds"] != 2
    ):
        raise ValueError("Unexpected affinity setting, creator count or warmup")
    for index, result in enumerate(report["results"], 1):
        if (
            result["repetition"] != index
            or result["errors"]
            or result["operations"] <= 0
        ):
            raise ValueError("Invalid repetition or failed lifecycles")
        for field in ("thread_startup_latency", "thread_lifecycle_latency"):
            latency = result[field]
            if latency["samples"] != result["operations"]:
                raise ValueError("Incomplete thread latency samples")
            for metric in ("mean_us", "p50_us", "p99_us"):
                if not math.isfinite(latency[metric]) or latency[metric] < 0:
                    raise ValueError(f"Unavailable latency: {field}/{metric}")
            if latency["p50_us"] > latency["p99_us"]:
                raise ValueError("Invalid latency percentile order")
        if (
            result["thread_startup_latency"]["mean_us"]
            > result["thread_lifecycle_latency"]["mean_us"]
        ):
            raise ValueError("Startup mean exceeds full lifecycle mean")
        for metric in (
            "operations_per_second",
            "mean_operation_ns",
            "reference_cycles_per_operation",
        ):
            if (
                result[metric] is None
                or not math.isfinite(result[metric])
                or result[metric] <= 0
            ):
                raise ValueError(f"Unavailable or invalid {metric}")
        if not math.isclose(
            result["operations_per_second"],
            result["operations"] / result["elapsed_seconds"],
            rel_tol=1e-10,
        ):
            raise ValueError("Inconsistent lifecycle rate")
        host = result["server_host"]
        cycles = (
            host["busy_cpu_seconds"]
            * host["reference_clock"]["frequency_hz"]
            / result["operations"]
        )
        if not math.isclose(
            result["reference_cycles_per_operation"], cycles, rel_tol=1e-10
        ):
            raise ValueError("Inconsistent reference cycles per lifecycle")


# Average run-level means and percentiles separately, preserving raw timing scopes in CSV.
def render(root):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root)
    rows = []
    summary = {}
    frequencies = []
    for system in plot.SYSTEMS:
        report = json.loads((root / "raw" / f"{system}-1-creator.json").read_text())
        validate_report(
            report,
            1,
            settings.get("repetitions", 3),
            settings.get("duration_seconds", 30),
        )
        for result in report["results"]:
            row = {
                "system": system,
                "repetition": result["repetition"],
                "operations": result["operations"],
                "elapsed_seconds": result["elapsed_seconds"],
                "operations_per_second": result["operations_per_second"],
                "mean_operation_ns": result["mean_operation_ns"],
                "reference_cycles_per_operation": result[
                    "reference_cycles_per_operation"
                ],
            }
            for prefix, field in (
                ("startup", "thread_startup_latency"),
                ("lifecycle", "thread_lifecycle_latency"),
            ):
                for metric in ("mean_us", "p50_us", "p99_us"):
                    row[f"{prefix}_{metric}"] = result[field][metric]
            rows.append(row)
            frequencies.append(result["server_host"]["reference_clock"]["frequency_hz"])
        for metric, title, unit, divisor in SPECIFICATIONS:
            values = [row[metric] for row in rows if row["system"] == system]
            summary[(system, metric)] = (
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
        writer.writerow(("system", "metric", "mean", "minimum", "maximum"))
        for key, values in summary.items():
            writer.writerow((*key, *values))
    figure, axes = plt.subplots(2, 4, figsize=(24, 12))
    figure.subplots_adjust(
        left=0.06, right=0.985, top=0.81, bottom=0.22, wspace=0.4, hspace=0.45
    )
    figure.suptitle(
        "Thread startup and lifecycle | Linux vs Windows",
        fontsize=22,
        fontweight="bold",
        y=0.97,
    )
    figure.text(
        0.5,
        0.925,
        "One unpinned creator | One child at a time | std::thread construction, child entry/exit, join",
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
    for axis, (metric, title, unit, divisor) in zip(axes.flat, SPECIFICATIONS):
        largest = max(summary[(system, metric)][2] / divisor for system in plot.SYSTEMS)
        axis.set_title(title, fontsize=12, fontweight="bold", pad=12)
        axis.set_ylabel(unit)
        axis.set_xticks((0, 0.7), ("Linux", "Windows"))
        axis.set_xlim(-0.55, 1.25)
        axis.set_ylim(0, largest * 1.3)
        axis.grid(axis="y", alpha=0.2, zorder=0)
        axis.spines[["top", "right"]].set_visible(False)
        for index, system in enumerate(plot.SYSTEMS):
            mean, low, high = summary[(system, metric)]
            position = index * 0.7
            axis.bar(
                position,
                mean / divisor,
                width=0.28,
                color=plot.COLORS[index],
                yerr=[[(mean - low) / divisor], [(high - mean) / divisor]],
                capsize=4,
                zorder=3,
            )
            axis.text(
                position,
                high / divisor + largest * 0.025,
                f"{mean / divisor:.2f}",
                ha="center",
                va="bottom",
                fontsize=10,
                fontweight="bold",
            )
    notes = (
        plot.repetition_note(root),
        "Startup: before std::thread construction to child entry. Lifecycle: same start to return from join, including child exit and join-visible cleanup.",
        "The child's only work is its entry timestamp. Outer creator setup/teardown is excluded; every child's creation, exit and join are measured.",
        "p50/p99 are averages of repetition percentiles, not pooled percentiles. Histogram percentiles are bucket upper bounds within 1.5625%.",
        "Timestamp/histogram overhead is included. Throughput and CPO include creator bookkeeping; lifecycle timing excludes subsequent histogram recording.",
        "Reference CPO = whole-server busy CPU time x calibrated TSC / completed lifecycles; includes background/control work, not measured core cycles.",
        "C++ runtime plus OS lifecycle cost, not a bare kernel thread API. Warm runtime caches remain enabled; inherited CPU restrictions still apply.",
    )
    for index, note in enumerate(notes):
        figure.text(0.06, 0.17 - index * 0.022, note, fontsize=9)
    for extension in ("png", "svg"):
        figure.savefig(output / f"thread-create.{extension}", dpi=200)
    plt.close(figure)
    print(f"Validated {len(rows)} repetitions; chart: {output / 'thread-create.png'}")
