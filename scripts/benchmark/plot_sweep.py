"""Render one transport's overview without altering the original per-size charts."""

import json

import plot
from suites import DEFAULT_SIZES as SIZES

SPECIFICATIONS = (
    ("requests_per_second", "Throughput (higher is better)", "Million requests/s", 1e6),
    (
        "reference_cpio",
        "Reference CPIO (lower is better)",
        "Million reference cycles / I/O",
        1e6,
    ),
    ("p50_us", "p50 latency (lower is better)", "Milliseconds", 1000),
    ("p99_us", "p99 latency (lower is better)", "Milliseconds", 1000),
)


# Revalidate original reports and recompute averages rather than mixing earlier preview datasets.
def load_sweep(root, transport="https"):
    settings = plot.options(root)
    if "suite" in settings:
        completed = [label for label, size in settings["sizes"]]
    else:
        manifest = json.loads((root / "sweep-manifest.json").read_text())
        completed = manifest["completed_sizes"]
    lookup = {}
    for label, object_bytes in settings.get("sizes", SIZES):
        if label not in completed:
            continue
        rows = plot.load_reports(
            root / label,
            object_bytes,
            settings.get("repetitions", 3),
            settings.get("duration_seconds", 30),
        )
        if any(row["warnings"] for row in rows):
            raise ValueError(f"{label}: warnings require review before charting")
        summary, _ = plot.summarize(rows)
        for record in summary:
            if record["transport"] == transport:
                key = (label, record["method"], record["system"], record["metric"])
                lookup[key] = record
    if not lookup:
        raise ValueError("No completed sweep sizes are available")
    return lookup


# Keep labels compact enough for narrow bars while retaining decimal scales and latency units.
def measurement_label(value, metric):
    if metric == "reference_cpio" and value >= 1e6:
        return f"{value / 1e6:.2f} M"
    return plot.value_label(value, metric)


# Use one zero-based linear scale per panel and omit sizes with no measurements.
def draw_panel(axis, method, specification, lookup, selected_sizes=SIZES):
    metric, title, unit, divisor = specification
    sizes = [
        (label, size)
        for label, size in selected_sizes
        if any((label, method, system, metric) in lookup for system in plot.SYSTEMS)
    ]
    available = [
        record["maximum"] / divisor
        for (size, record_method, system, record_metric), record in lookup.items()
        if record_method == method and record_metric == metric
    ]
    largest = max(available)
    axis.set_title(title, fontsize=13, fontweight="bold", pad=12)
    axis.set_ylabel(unit, fontsize=10)
    axis.set_xlim(-0.6, len(sizes) - 0.4)
    axis.set_ylim(0, largest * 1.55)
    axis.set_xticks(range(len(sizes)), [label for label, size in sizes], fontsize=10)
    axis.grid(axis="y", alpha=0.2, zorder=0)
    axis.spines[["top", "right"]].set_visible(False)
    for size_index, (size, object_bytes) in enumerate(sizes):
        for system_index, system in enumerate(plot.SYSTEMS):
            position = size_index + (-0.17 if system_index == 0 else 0.17)
            record = lookup.get((size, method, system, metric))
            if record is None:
                axis.text(
                    position,
                    0.025,
                    "N/A",
                    rotation=90,
                    ha="center",
                    va="bottom",
                    transform=axis.get_xaxis_transform(),
                    fontsize=8,
                    color="0.45",
                )
                continue
            mean = record["mean"]
            low, high = record["minimum"], record["maximum"]
            axis.bar(
                position,
                mean / divisor,
                width=0.28,
                color=plot.COLORS[system_index],
                yerr=[[max(0, mean - low) / divisor], [max(0, high - mean) / divisor]],
                capsize=2,
                error_kw={"linewidth": 0.9},
                zorder=3,
            )
            label = measurement_label(mean, metric)
            # Vertical labels keep adjacent OS values readable without widening the bars.
            axis.text(
                position,
                high / divisor + largest * 0.025,
                label,
                rotation=90,
                ha="center",
                va="bottom",
                fontsize=8,
                fontweight="bold",
            )


# Separate GET and PUT by row so their bars cannot be mistaken for additional OS series.
def render(lookup, output, transport="https", root=None):
    plt = plot.plotting()
    from matplotlib.patches import Patch

    settings = plot.options(root) if root is not None else {}
    figure, axes = plt.subplots(2, 4, figsize=(24, 12))
    figure.subplots_adjust(
        left=0.055, right=0.985, top=0.82, bottom=0.18, wspace=0.3, hspace=0.42
    )
    figure.suptitle(
        f"{transport.upper()} | Measured I/O sizes | Linux vs Windows",
        fontsize=23,
        fontweight="bold",
        y=0.975,
    )
    transport_label = (
        "TLS 1.3 AES-128-GCM" if transport == "https" else "Plain HTTP; no TLS"
    )
    figure.text(
        0.5,
        0.925,
        f"1,024 persistent connections | 32 server workers | 32 client workers | {transport_label}",
        ha="center",
        fontsize=13,
    )
    linux_label = (
        "Linux: userspace OpenSSL" if transport == "https" else "Linux: native TCP"
    )
    windows_label = (
        "Windows: HTTP.sys + Schannel" if transport == "https" else "Windows: HTTP.sys"
    )
    figure.legend(
        handles=[
            Patch(color=plot.COLORS[0], label=linux_label),
            Patch(color=plot.COLORS[1], label=windows_label),
        ],
        loc="upper center",
        bbox_to_anchor=(0.5, 0.905),
        ncol=2,
        frameon=False,
        fontsize=12,
    )
    for row, method in enumerate(("get", "put")):
        for column, specification in enumerate(SPECIFICATIONS):
            draw_panel(
                axes[row, column],
                method,
                specification,
                lookup,
                settings.get("sizes", SIZES),
            )
        figure.text(
            0.009,
            0.65 if row == 0 else 0.30,
            method.upper(),
            rotation=90,
            fontsize=18,
            fontweight="bold",
            va="center",
        )
    notes = (
        "GET payload mode: copy. No kTLS. Platform allocators and native stacks differ; these measurements alone do not establish causes.",
        plot.repetition_note(root)
        if root is not None
        else "Bars: arithmetic means; whiskers: observed min-max. Each panel has one zero-based linear scale.",
        "Reference CPIO uses whole-server busy CPU time x TSC / completions, not measured core cycles.",
        "p50/p99 are averages of repetition percentiles, not pooled percentiles. Latency is measured at achieved closed-loop load.",
        "K/M are decimal thousands/millions; KiB/MiB are binary object sizes. Small bars remain labelled even when large sizes dominate the scale.",
    )
    for index, note in enumerate(notes):
        figure.text(0.055, 0.135 - index * 0.021, note, fontsize=10)
    output.mkdir(exist_ok=True)
    for extension in ("png", "svg"):
        figure.savefig(output / f"{transport}-all-sizes.{extension}", dpi=200)
    plt.close(figure)
