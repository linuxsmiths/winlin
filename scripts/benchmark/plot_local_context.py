"""Validate and chart the bounded same-CPU blocking handoff trial."""

import csv
import json
import math
import statistics

import plot

PARTICIPANTS = (2, 8, 32, 128, 1024)
METRICS = (
    "operations_per_second",
    "mean_operation_ns",
    "reference_cycles_per_operation",
)


# Verify the native operation, selected CPU, complete laps, and reference CPU accounting.
def validate_report(
    report, participants, expected_cpu=None, repetitions=3, duration=30
):
    plot.validate_common(report, repetitions, duration)
    config = report["configuration"]
    for key, expected in (
        ("benchmark", "context-switch"),
        ("threads", participants),
        ("workers", 1),
    ):
        if config.get(key) != expected:
            raise ValueError(f"Unexpected context-switch configuration: {key}")
    native = report["server_run"]
    if (
        native["transport"] != "server-local"
        or native["operation_unit"] != "directed handoff"
    ):
        raise ValueError("Not a native local handoff workload")
    if native["handoff_implementation"] != "blocking-cv-ring-v1":
        raise ValueError("Unexpected handoff implementation")
    cpu = native["server_cpu"]
    if (
        not isinstance(cpu, int)
        or cpu < 0
        or native["execution_threads"] != participants
    ):
        raise ValueError("Invalid native affinity or participant metadata")
    if expected_cpu is not None and cpu != expected_cpu:
        raise ValueError("Selected logical CPU changed within this OS's sweep")
    if native["warmup_seconds"] != 2:
        raise ValueError("Unexpected warmup")
    for index, result in enumerate(report["results"], 1):
        if (
            result["repetition"] != index
            or result["errors"]
            or result["operations"] <= 0
        ):
            raise ValueError("Invalid repetition or failed operations")
        if result["ring_threads"] != participants:
            raise ValueError("Incorrect ring participant count")
        if result["operations"] != result["ring_laps"] * participants:
            raise ValueError("Incomplete laps counted as handoffs")
        for metric in METRICS:
            value = result[metric]
            if value is None or not math.isfinite(value) or value <= 0:
                raise ValueError(f"Unavailable or invalid {metric}")
        rate = result["operations"] / result["elapsed_seconds"]
        if not math.isclose(result["operations_per_second"], rate, rel_tol=1e-10):
            raise ValueError("Inconsistent handoff rate")
        host = result["server_host"]
        frequency = host["reference_clock"]["frequency_hz"]
        cycles = host["busy_cpu_seconds"] * frequency / result["operations"]
        if not math.isclose(
            result["reference_cycles_per_operation"], cycles, rel_tol=1e-10
        ):
            raise ValueError("Inconsistent reference cycles per handoff")
    return cpu


# Recompute equal-weight averages from raw reports and retain run-level CSVs.
def render(root):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root)
    counts = settings.get("counts", settings.get("participants", PARTICIPANTS))
    repetitions = settings.get("repetitions", 3)
    duration = settings.get("duration_seconds", 30)
    rows = []
    summary = {}
    cpus = {}
    frequencies = []
    for participants in counts:
        for system in plot.SYSTEMS:
            path = root / "raw" / f"{system}-{participants}-threads.json"
            report = json.loads(path.read_text())
            cpus[system] = validate_report(
                report, participants, cpus.get(system), repetitions, duration
            )
            for result in report["results"]:
                rows.append(
                    {
                        "system": system,
                        "participants": participants,
                        "server_cpu": cpus[system],
                        "repetition": result["repetition"],
                        "operations": result["operations"],
                        "elapsed_seconds": result["elapsed_seconds"],
                        **{metric: result[metric] for metric in METRICS},
                    }
                )
                frequencies.append(
                    result["server_host"]["reference_clock"]["frequency_hz"]
                )
            for metric in METRICS:
                values = [result[metric] for result in report["results"]]
                summary[(participants, system, metric)] = (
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
        writer.writerow(
            ("participants", "system", "metric", "mean", "minimum", "maximum")
        )
        for key, values in summary.items():
            writer.writerow((*key, *values))
    figure, axes = plt.subplots(1, 3, figsize=(20, 8))
    figure.subplots_adjust(left=0.06, right=0.985, top=0.76, bottom=0.26, wspace=0.28)
    figure.suptitle(
        "Same-CPU blocking handoffs | Linux vs Windows",
        fontsize=22,
        fontweight="bold",
        y=0.96,
    )
    figure.text(
        0.5,
        0.89,
        f"One logical CPU per server | Linux CPU {cpus['linux']} | Windows CPU {cpus['windows']}",
        ha="center",
        fontsize=12,
    )
    figure.legend(
        handles=[
            Patch(color=plot.COLORS[index], label=system.title())
            for index, system in enumerate(plot.SYSTEMS)
        ],
        loc="upper center",
        bbox_to_anchor=(0.5, 0.87),
        ncol=2,
        frameon=False,
        fontsize=12,
    )
    specifications = (
        (
            "operations_per_second",
            "Handoff rate (higher is better)",
            "Million handoffs/s",
            1e6,
        ),
        (
            "mean_operation_ns",
            "Mean handoff time (lower is better)",
            "Microseconds / handoff",
            1000,
        ),
        (
            "reference_cycles_per_operation",
            "Reference CPO (lower is better)",
            "Thousand reference cycles / handoff",
            1000,
        ),
    )
    for axis, (metric, title, unit, divisor) in zip(axes, specifications):
        largest = max(
            summary[(count, system, metric)][2] / divisor
            for count in counts
            for system in plot.SYSTEMS
        )
        axis.set_title(title, fontsize=13, fontweight="bold", pad=12)
        axis.set_ylabel(unit)
        axis.set_xlabel("Ring participants, all pinned to the same logical CPU")
        axis.set_xticks(range(len(counts)), [str(count) for count in counts])
        axis.set_xlim(-0.6, len(counts) - 0.4)
        axis.set_ylim(0, largest * 1.45)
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
                label = f"{mean / divisor:.2f}"
                axis.text(
                    position,
                    high / divisor + largest * 0.025,
                    label,
                    rotation=90,
                    va="bottom",
                    ha="center",
                    fontsize=9,
                    fontweight="bold",
                )
    notes = (
        plot.repetition_note(root),
        "Operation: one directed blocking-CV ring handoff, not a directly counted scheduler context switch. Thread setup/join is excluded.",
        "Mean handoff time is amortized lap time / participants, not a percentile or directly timed one-way latency.",
        "Reference CPO = whole-server busy CPU time x calibrated TSC / completed handoffs; includes background/control work, not measured core cycles.",
        "Same-CPU pinning is enforced by the native server. Native mutex/wait behavior is part of the comparison; the ring is not a fully runnable thread queue.",
    )
    for index, note in enumerate(notes):
        figure.text(0.06, 0.17 - index * 0.027, note, fontsize=9)
    for extension in ("png", "svg"):
        figure.savefig(output / f"context-switch-all-participants.{extension}", dpi=200)
    plt.close(figure)
    print(
        f"Validated {len(rows)} repetitions; chart: {output / 'context-switch-all-participants.png'}"
    )
