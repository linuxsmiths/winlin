"""Validate and chart fresh-region first-touch passes without treating page writes as faults."""

import csv
import json
import math
import statistics

import plot

REGION_MIB = (256, 512, 1024)
METRICS = (
    "operations_per_second",
    "mean_operation_ns",
    "reference_cycles_per_operation",
)


# Verify fixed work and native page metadata; observed fault counters need not equal page writes.
def validate_report(report, region_mib, system, expected_cpu=None, repetitions=3):
    plot.validate_common(report, repetitions, fixed=True)
    region_bytes = region_mib * 1024 * 1024
    for key, expected in (
        ("benchmark", "page-fault"),
        ("region_size", region_bytes),
        ("workers", 1),
    ):
        if report["configuration"].get(key) != expected:
            raise ValueError(f"Unexpected first-touch configuration: {key}")
    if "duration" in report["configuration"]:
        raise ValueError("First touch must be fixed work, not a timed loop")
    native = report["server_run"]
    if (
        native["transport"] != "server-local"
        or native["operation_unit"] != "first-touch base page"
    ):
        raise ValueError("Not a native local first-touch workload")
    cpu = native["server_cpu"]
    if not isinstance(cpu, int) or cpu < 0 or native["execution_threads"] != 1:
        raise ValueError("Invalid native affinity or worker count")
    if expected_cpu is not None and cpu != expected_cpu:
        raise ValueError("Selected CPU changed between region sizes")
    if native["warmup_regions"] != 1 or native["warmup_seconds"] is not None:
        raise ValueError("Expected one untimed fresh warmup region")
    page_size = native["native_page_size_bytes"]
    if not isinstance(page_size, int) or page_size <= 0 or region_bytes % page_size:
        raise ValueError("Invalid native base-page size")
    backend = native["memory_backend"]
    if system == "linux" and (
        "mmap" not in backend or "MADV_NOHUGEPAGE" not in backend
    ):
        raise ValueError("Unexpected Linux first-touch backend")
    if system == "windows" and "VirtualAlloc" not in backend:
        raise ValueError("Unexpected Windows first-touch backend")
    for index, result in enumerate(report["results"], 1):
        if result["repetition"] != index or result["errors"]:
            raise ValueError("Invalid repetition or failed page writes")
        if (
            result["region_size_bytes"] != region_bytes
            or result["native_page_size_bytes"] != page_size
        ):
            raise ValueError("Inconsistent measured region or base-page size")
        if result["operations"] != region_bytes // page_size:
            raise ValueError("First-touch page count does not match the region")
        for metric in METRICS[:2]:
            if not math.isfinite(result[metric]) or result[metric] <= 0:
                raise ValueError(f"Invalid first-touch metric: {metric}")
        if not math.isclose(
            result["operations_per_second"],
            result["operations"] / result["elapsed_seconds"],
            rel_tol=1e-10,
        ):
            raise ValueError("Inconsistent first-touch page rate")
        cycles = result["reference_cycles_per_operation"]
        if cycles is not None:
            if not math.isfinite(cycles) or cycles < 0:
                raise ValueError("Invalid reference cycles per page")
            host = result["server_host"]
            recomputed = (
                host["busy_cpu_seconds"]
                * host["reference_clock"]["frequency_hz"]
                / result["operations"]
            )
            if not math.isclose(cycles, recomputed, rel_tol=1e-10):
                raise ValueError("Inconsistent reference cycles per page")
    return cpu


# Average complete sets only; zero/unavailable CPU costs are N/A rather than false zero bars.
def render(root):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root)
    regions = settings.get("region_sizes_mib", REGION_MIB)
    repetitions = settings.get("repetitions", 3)
    rows = []
    summary = {}
    cpus = {}
    page_sizes = {}
    frequencies = []
    for region_mib in regions:
        for system in plot.SYSTEMS:
            report = json.loads(
                (root / "raw" / f"{system}-{region_mib}-MiB-region.json").read_text()
            )
            cpus[system] = validate_report(
                report, region_mib, system, cpus.get(system), repetitions
            )
            page_sizes[system] = report["server_run"]["native_page_size_bytes"]
            for result in report["results"]:
                cycles = result["reference_cycles_per_operation"]
                resolved_cycles = cycles if cycles is not None and cycles > 0 else None
                reason = ""
                if resolved_cycles is None:
                    reason = (
                        result["server_host"].get("reference_cycles_unavailable_reason")
                        or "Zero/unavailable CPU delta; first-touch pass may be below CPU-counter resolution"
                    )
                rows.append(
                    {
                        "system": system,
                        "region_mib": region_mib,
                        "server_cpu": cpus[system],
                        "native_page_size_bytes": page_sizes[system],
                        "repetition": result["repetition"],
                        "operations": result["operations"],
                        "elapsed_seconds": result["elapsed_seconds"],
                        "operations_per_second": result["operations_per_second"],
                        "mean_operation_ns": result["mean_operation_ns"],
                        "reference_cycles_per_operation": resolved_cycles,
                        "reference_cost_unavailable_reason": reason,
                        "observed_faults_total": result["observed_page_faults"][
                            "total"
                        ],
                        "observed_faults_minor": result["observed_page_faults"][
                            "minor"
                        ],
                        "observed_faults_major": result["observed_page_faults"][
                            "major"
                        ],
                    }
                )
                frequency = result["server_host"]["reference_clock"]["frequency_hz"]
                if frequency is not None:
                    frequencies.append(frequency)
            group = [
                row
                for row in rows
                if row["system"] == system and row["region_mib"] == region_mib
            ]
            for metric in METRICS:
                values = [row[metric] for row in group]
                summary[(region_mib, system, metric)] = (
                    (None, None, None)
                    if any(value is None for value in values)
                    else (statistics.mean(values), min(values), max(values))
                )
    if frequencies and max(frequencies) / min(frequencies) > 1.01:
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
            ("region_mib", "system", "metric", "mean", "minimum", "maximum")
        )
        for key, values in summary.items():
            writer.writerow((*key, *values))
    figure, axes = plt.subplots(1, 3, figsize=(22, 9))
    figure.subplots_adjust(left=0.065, right=0.985, top=0.77, bottom=0.29, wspace=0.3)
    figure.suptitle(
        "First-touch base pages | Linux vs Windows",
        fontsize=22,
        fontweight="bold",
        y=0.97,
    )
    figure.text(
        0.5,
        0.91,
        "One pinned worker | One volatile byte written per fresh base page | Setup/release excluded",
        ha="center",
        fontsize=12,
    )
    figure.text(
        0.5,
        0.87,
        f"Linux: CPU {cpus['linux']}, {page_sizes['linux']} B pages | Windows: CPU {cpus['windows']}, {page_sizes['windows']} B pages",
        ha="center",
        fontsize=11,
    )
    figure.legend(
        handles=[
            Patch(color=plot.COLORS[index], label=system.title())
            for index, system in enumerate(plot.SYSTEMS)
        ],
        loc="upper center",
        bbox_to_anchor=(0.5, 0.85),
        ncol=2,
        frameon=False,
        fontsize=12,
    )
    specifications = (
        (
            "operations_per_second",
            "First-touch rate (higher is better)",
            "Million first-touch pages/s",
            1e6,
        ),
        (
            "mean_operation_ns",
            "Mean first-touch time (lower is better)",
            "Microseconds / page",
            1000,
        ),
        (
            "reference_cycles_per_operation",
            "Reference cycles/page (lower is better)",
            "Thousand reference cycles / page",
            1000,
        ),
    )
    for axis, (metric, title, unit, divisor) in zip(axes, specifications):
        available = [
            record[2] / divisor
            for key, record in summary.items()
            if key[2] == metric and record[2] is not None
        ]
        largest = max(available) if available else 1
        axis.set_title(title, fontsize=13, fontweight="bold", pad=12)
        axis.set_ylabel(unit)
        axis.set_xlabel("Fresh region size (MiB)")
        axis.set_xticks(range(len(regions)), [str(size) for size in regions])
        axis.set_xlim(-0.6, len(regions) - 0.4)
        axis.set_ylim(0, largest * 1.35)
        axis.grid(axis="y", alpha=0.2, zorder=0)
        axis.spines[["top", "right"]].set_visible(False)
        for group, region_mib in enumerate(regions):
            for index, system in enumerate(plot.SYSTEMS):
                mean, low, high = summary[(region_mib, system, metric)]
                position = group + (-0.17 if index == 0 else 0.17)
                if mean is None:
                    axis.text(
                        position,
                        0.025,
                        "N/A",
                        transform=axis.get_xaxis_transform(),
                        rotation=90,
                        ha="center",
                        va="bottom",
                        color="0.45",
                    )
                    continue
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
                    f"{mean / divisor:.2f}",
                    ha="center",
                    va="bottom",
                    rotation=90,
                    fontsize=10,
                    fontweight="bold",
                )
    notes = (
        plot.repetition_note(root, fixed=True),
        "Each measured pass uses a fresh region and writes one byte per native base page exactly once. No duration loop, revisits, huge pages or large pages.",
        "Linux: mmap/mprotect + per-region MADV_NOHUGEPAGE. Windows: VirtualAlloc reserve/commit. Setup, release and worker teardown are outside sampling.",
        "First touch includes demand-zero handling, page-table work and a byte store. Mean page time is amortized, not a directly timed fault-latency percentile.",
        "Reference cycles/page uses whole-server busy CPU time x calibrated TSC / pages; includes background/control work and CPU boundary-sampling overhead.",
        "These short passes are sensitive to CPU-counter granularity and background work. N/A means at least one repetition's CPU cost was unresolved, not zero.",
        "Page writes are not observed fault counts. Fault deltas are process-wide; Windows minor/major breakdown is unavailable. Raw counts remain in the reports/CSV.",
    )
    for index, note in enumerate(notes):
        figure.text(0.065, 0.21 - index * 0.026, note, fontsize=9)
    for extension in ("png", "svg"):
        figure.savefig(output / f"first-touch-all-regions.{extension}", dpi=200)
    plt.close(figure)
    unresolved = sum(row["reference_cycles_per_operation"] is None for row in rows)
    print(
        f"Validated {len(rows)} fixed-work passes; unresolved CPU costs: {unresolved}; chart: {output / 'first-touch-all-regions.png'}"
    )
