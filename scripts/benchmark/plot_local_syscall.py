"""Validate and chart the labeled, platform-specific minimal kernel-query trial."""

import csv
import json
import math
import statistics

import plot

NATIVE_QUERIES = {
    "linux": "syscall(SYS_gettid)",
    "windows": "NtQueryInformationThread(ThreadBasicInformation)",
}
SPECIFICATIONS = (
    (
        "operations_per_second",
        "Native queries (higher is better)",
        "Million queries/s",
        1e6,
    ),
    (
        "mean_operation_ns",
        "Mean query time (lower is better)",
        "Nanoseconds / query",
        1,
    ),
    (
        "reference_cycles_per_operation",
        "Reference CPO (lower is better)",
        "Reference cycles / query",
        1,
    ),
)


# Verify the selected kernel API, native affinity, complete results and CPU-cost denominator.
def validate_report(report, system, repetitions=3, duration=30):
    plot.validate_common(report, repetitions, duration)
    for key, expected in (
        ("benchmark", "syscall"),
        ("operation", "minimal-query"),
        ("workers", 1),
    ):
        if report["configuration"].get(key) != expected:
            raise ValueError(f"Unexpected syscall configuration: {key}")
    native = report["server_run"]
    if (
        native["transport"] != "server-local"
        or native["operation_unit"] != "native kernel query"
    ):
        raise ValueError("Not a native local kernel-query workload")
    if native["native_syscall"] != NATIVE_QUERIES[system]:
        raise ValueError("Unexpected native query implementation")
    cpu = native["server_cpu"]
    if not isinstance(cpu, int) or cpu < 0 or native["execution_threads"] != 1:
        raise ValueError("Invalid native affinity or worker count")
    if native["warmup_seconds"] != 2:
        raise ValueError("Unexpected warmup")
    for index, result in enumerate(report["results"], 1):
        if (
            result["repetition"] != index
            or result["errors"]
            or result["operations"] <= 0
        ):
            raise ValueError("Invalid repetition or failed queries")
        for metric, title, unit, divisor in SPECIFICATIONS:
            value = result[metric]
            if value is None or not math.isfinite(value) or value <= 0:
                raise ValueError(f"Unavailable or invalid {metric}")
        if not math.isclose(
            result["operations_per_second"],
            result["operations"] / result["elapsed_seconds"],
            rel_tol=1e-10,
        ):
            raise ValueError("Inconsistent query rate")
        host = result["server_host"]
        cycles = (
            host["busy_cpu_seconds"]
            * host["reference_clock"]["frequency_hz"]
            / result["operations"]
        )
        if not math.isclose(
            result["reference_cycles_per_operation"], cycles, rel_tol=1e-10
        ):
            raise ValueError("Inconsistent reference cycles per query")
    return cpu


# Average complete run-level measurements and label the different native operations prominently.
def render(root):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root)
    rows = []
    summary = {}
    cpus = {}
    frequencies = []
    for system in plot.SYSTEMS:
        report = json.loads(
            (root / "raw" / f"{system}-1-query-worker.json").read_text()
        )
        cpus[system] = validate_report(
            report,
            system,
            settings.get("repetitions", 3),
            settings.get("duration_seconds", 30),
        )
        for result in report["results"]:
            rows.append(
                {
                    "system": system,
                    "native_query": NATIVE_QUERIES[system],
                    "server_cpu": cpus[system],
                    "repetition": result["repetition"],
                    "operations": result["operations"],
                    "elapsed_seconds": result["elapsed_seconds"],
                    **{
                        metric: result[metric]
                        for metric, title, unit, divisor in SPECIFICATIONS
                    },
                }
            )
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
    figure, axes = plt.subplots(1, 3, figsize=(20, 8))
    figure.subplots_adjust(left=0.065, right=0.985, top=0.74, bottom=0.27, wspace=0.32)
    figure.suptitle(
        "Minimal native kernel queries | Linux vs Windows",
        fontsize=22,
        fontweight="bold",
        y=0.97,
    )
    figure.text(
        0.5,
        0.905,
        "Linux: syscall(SYS_gettid) | Windows: NtQueryInformationThread(ThreadBasicInformation)",
        ha="center",
        fontsize=12,
    )
    figure.text(
        0.5,
        0.865,
        f"One pinned worker per server | Linux CPU {cpus['linux']} | Windows CPU {cpus['windows']}",
        ha="center",
        fontsize=11,
    )
    figure.legend(
        handles=[
            Patch(color=plot.COLORS[index], label=system.title())
            for index, system in enumerate(plot.SYSTEMS)
        ],
        loc="upper center",
        bbox_to_anchor=(0.5, 0.84),
        ncol=2,
        frameon=False,
        fontsize=12,
    )
    for axis, (metric, title, unit, divisor) in zip(axes, SPECIFICATIONS):
        largest = max(summary[(system, metric)][2] / divisor for system in plot.SYSTEMS)
        axis.set_title(title, fontsize=13, fontweight="bold", pad=12)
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
                fontsize=11,
                fontweight="bold",
            )
    notes = (
        "Different native query semantics: Windows returns ThreadBasicInformation, while Linux returns a thread ID. Not pure privilege-transition overhead.",
        plot.repetition_note(root),
        "Both calls enter the kernel; no cached thread-ID or vDSO substitute. Checked API call, native wrapper, loop and shared dispatch overhead are included.",
        "Clock/cancellation checks are batched between groups of 256 queries. Mean query time is amortized, not a directly timed per-call percentile.",
        "Reference CPO = whole-server busy CPU time x calibrated TSC / completed queries; includes background/control work, not measured core cycles.",
        "Native CPU pinning is enforced; worker creation, affinity setup and teardown are excluded. Compare these labeled queries, not an identical kernel operation.",
    )
    for index, note in enumerate(notes):
        figure.text(0.065, 0.185 - index * 0.027, note, fontsize=9)
    for extension in ("png", "svg"):
        figure.savefig(output / f"syscall-minimal-query.{extension}", dpi=200)
    plt.close(figure)
    print(
        f"Validated {len(rows)} repetitions; chart: {output / 'syscall-minimal-query.png'}"
    )
