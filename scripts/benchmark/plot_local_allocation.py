"""Validate and chart allocation/free pairs with and without application page touching."""

import csv
import json
import math
import statistics

import plot
from suites import DEFAULT_SIZES as SIZES

MODES = ("none", "pages")
METRICS = (
    "operations_per_second",
    "mean_operation_ns",
    "reference_cycles_per_operation",
)


# Verify the allocation workload and retain the reported allocator instead of assuming parity.
def validate_report(report, object_bytes, mode, repetitions=3, duration=30):
    plot.validate_common(report, repetitions, duration)
    for key, expected in (
        ("benchmark", "allocation"),
        ("allocation_size", object_bytes),
        ("live_allocations", 16),
        ("memory_touch", mode),
        ("workers", 1),
    ):
        if report["configuration"].get(key) != expected:
            raise ValueError(f"Unexpected allocation configuration: {key}")
    native = report["server_run"]
    if (
        native["transport"] != "server-local"
        or native["operation_unit"] != "allocation/free pair"
    ):
        raise ValueError("Not a native local allocation workload")
    if (
        native["server_cpu"] is not None
        or native["execution_threads"] != 1
        or native["warmup_seconds"] != 2
    ):
        raise ValueError("Unexpected affinity setting, worker count or warmup")
    allocator = native.get("allocation_allocator", native["environment"].get("allocator"))
    if not isinstance(allocator, str) or not allocator:
        raise ValueError("Reported workload allocator is unavailable")
    requested = report["configuration"].get("allocator", "default")
    if requested not in ("default", "system", "tcmalloc"):
        raise ValueError("Unknown requested allocation allocator")
    if requested != "default":
        expected = "tcmalloc_minimal" if requested == "tcmalloc" else "system"
        if allocator != expected:
            raise ValueError("Requested allocation allocator was not applied")
    if (
        not isinstance(native["native_page_size_bytes"], int)
        or native["native_page_size_bytes"] <= 0
    ):
        raise ValueError("Native page size is unavailable")
    for index, result in enumerate(report["results"], 1):
        if (
            result["repetition"] != index
            or result["errors"]
            or result["operations"] <= 0
        ):
            raise ValueError("Invalid repetition or failed allocation/free pairs")
        if result["operations"] % 16:
            raise ValueError("Incomplete live-allocation batch")
        for metric in METRICS:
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
            raise ValueError("Inconsistent allocation/free pair rate")
        host = result["server_host"]
        cycles = (
            host["busy_cpu_seconds"]
            * host["reference_clock"]["frequency_hz"]
            / result["operations"]
        )
        if not math.isclose(
            result["reference_cycles_per_operation"], cycles, rel_tol=1e-10
        ):
            raise ValueError("Inconsistent reference cycles per allocation/free pair")
    return allocator


# Make small nonzero values legible even when larger sizes dominate a panel's common scale.
def value_label(value, metric):
    if metric == "mean_operation_ns":
        return f"{value:.0f} ns" if value < 1000 else f"{value / 1000:.2f} us"
    suffix = " ops/s" if metric == "operations_per_second" else " cycles"
    if value >= 1e6:
        return f"{value / 1e6:.2f} M{suffix}"
    if value >= 1000:
        return f"{value / 1000:.2f} K{suffix}"
    return f"{value:.0f}{suffix}"


# Recompute every displayed mean from raw reports and reject mixed workload allocators per OS.
def render(root):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root)
    sizes = settings.get("sizes", SIZES)
    repetitions = settings.get("repetitions", 3)
    duration = settings.get("duration_seconds", 30)
    rows = []
    summary = {}
    allocators = {}
    page_sizes = {}
    frequencies = []
    for mode in MODES:
        for label, object_bytes in sizes:
            for system in plot.SYSTEMS:
                report = json.loads(
                    (root / "raw" / f"{system}-{mode}-{label}.json").read_text()
                )
                allocator = validate_report(
                    report, object_bytes, mode, repetitions, duration
                )
                page_size = report["server_run"]["native_page_size_bytes"]
                if system in allocators and (
                    allocators[system] != allocator or page_sizes[system] != page_size
                ):
                    raise ValueError(
                        "Native allocator or page size changed within the sweep"
                    )
                allocators[system] = allocator
                page_sizes[system] = page_size
                for result in report["results"]:
                    rows.append(
                        {
                            "system": system,
                            "memory_touch": mode,
                            "object_bytes": object_bytes,
                            "live_allocations": 16,
                            "workers": 1,
                            "allocator": allocator,
                            "native_page_size_bytes": page_size,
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
                    summary[(mode, object_bytes, system, metric)] = (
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
            (
                "memory_touch",
                "object_bytes",
                "system",
                "metric",
                "mean",
                "minimum",
                "maximum",
            )
        )
        for key, values in summary.items():
            writer.writerow((*key, *values))
    figure, axes = plt.subplots(2, 3, figsize=(24, 12))
    figure.subplots_adjust(
        left=0.07, right=0.985, top=0.8, bottom=0.23, wspace=0.3, hspace=0.5
    )
    figure.suptitle(
        "Allocation/free pairs | Linux vs Windows",
        fontsize=22,
        fontweight="bold",
        y=0.975,
    )
    figure.text(
        0.5,
        0.93,
        "One unpinned worker | 16 live blocks per batch | Selected allocation sizes",
        ha="center",
        fontsize=12,
    )
    figure.text(
        0.5,
        0.89,
        f"Reported allocator: Linux {allocators['linux']} | Windows {allocators['windows']} (native runtimes differ)",
        ha="center",
        fontsize=11,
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
            "Allocation/free rate (higher is better)",
            "Million pairs/s",
            1e6,
        ),
        (
            "mean_operation_ns",
            "Mean pair time (lower is better)",
            "Microseconds / pair",
            1000,
        ),
        (
            "reference_cycles_per_operation",
            "Reference CPO (lower is better)",
            "Thousand reference cycles / pair",
            1000,
        ),
    )
    for row_index, mode in enumerate(MODES):
        figure.text(
            0.012,
            0.66 if row_index == 0 else 0.32,
            "No application touching" if mode == "none" else "Page touching",
            rotation=90,
            fontsize=15,
            fontweight="bold",
            va="center",
        )
        for axis, (metric, title, unit, divisor) in zip(
            axes[row_index], specifications
        ):
            largest = max(
                summary[(mode, size, system, metric)][2] / divisor
                for label, size in sizes
                for system in plot.SYSTEMS
            )
            axis.set_title(title, fontsize=13, fontweight="bold", pad=12)
            axis.set_ylabel(unit)
            axis.set_xlabel("Allocation size per block")
            axis.set_xticks(range(len(sizes)), [label for label, size in sizes])
            axis.set_xlim(-0.6, len(sizes) - 0.4)
            axis.set_ylim(0, largest * 1.65)
            axis.grid(axis="y", alpha=0.2, zorder=0)
            axis.spines[["top", "right"]].set_visible(False)
            for group, (label, size) in enumerate(sizes):
                for index, system in enumerate(plot.SYSTEMS):
                    mean, low, high = summary[(mode, size, system, metric)]
                    position = group + (-0.17 if index == 0 else 0.17)
                    axis.bar(
                        position,
                        mean / divisor,
                        width=0.28,
                        color=plot.COLORS[index],
                        yerr=[[(mean - low) / divisor], [(high - mean) / divisor]],
                        capsize=2,
                        zorder=3,
                    )
                    axis.text(
                        position,
                        high / divisor + largest * 0.025,
                        value_label(mean, metric),
                        rotation=90,
                        ha="center",
                        va="bottom",
                        fontsize=8,
                        fontweight="bold",
                    )
    notes = (
        plot.repetition_note(root),
        "One operation: one completed allocation/free pair. Each batch allocates 16 blocks before freeing all 16; the worker is not explicitly pinned.",
        f"None: no application writes to block contents. Pages: one write at native-page intervals plus the final byte; Linux pages {page_sizes['linux']} B, Windows {page_sizes['windows']} B.",
        "Pages mode is sparse touching, not full-buffer filling or a bulk memory-bandwidth benchmark. Blocks may reuse resident memory; this is not fresh-region first touch.",
        "Measured loops include allocation/free, optional writes, batching and clock/check overhead. Workers are recreated outside sampling; allocator caches remain enabled.",
        "Reference CPO = whole-server busy CPU time x calibrated TSC / completed pairs; includes background/control work, not measured core cycles.",
        "Allocator plus runtime/platform comparison, not OS-only overhead. K/M are decimal scales; KiB/MiB are binary sizes. Each panel uses a zero-based linear scale.",
    )
    for index, note in enumerate(notes):
        figure.text(0.07, 0.17 - index * 0.022, note, fontsize=9)
    for extension in ("png", "svg"):
        figure.savefig(output / f"allocation-all-sizes.{extension}", dpi=200)
    plt.close(figure)
    print(
        f"Validated {len(rows)} repetitions; allocators: {allocators}; chart: {output / 'allocation-all-sizes.png'}"
    )
