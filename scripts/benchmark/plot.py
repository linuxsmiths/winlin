"""Validate native reports, export CSV, and chart one matched object size."""

import csv
import json
import math
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SYSTEMS = ("linux", "windows")
METHODS = ("get", "put")
OBJECT_BYTES = 256
OBJECT_LABEL = "256 B"
COLORS = ("#0072B2", "#D55E00")
METRICS = (
    "requests_per_second",
    "p50_us",
    "p99_us",
    "reference_cpio",
    "busy_cpu_us_per_io",
    "payload_gbps",
    "client_cpu_percent",
    "server_cpu_percent",
    "tsc_hz",
)


# Load Matplotlib only for rendering, so collection and validation stay standard-library-only.
def plotting():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    return plt


# Read resolved suite options, retaining compatibility with the original saved trial bundles.
def options(root):
    manifest_path = root / "manifest.json"
    if not manifest_path.exists():
        return {}
    manifest = json.loads(manifest_path.read_text())
    return manifest.get("options", manifest)


# Describe the actual repetition count instead of hard-coding the original preview settings.
def repetition_note(root, fixed=False):
    settings = options(root)
    repetitions = settings.get("repetitions", 3)
    if fixed:
        scope = f"{repetitions} fixed-work passes"
        warmup = "One untimed warmup region per configuration."
    else:
        duration = settings.get("duration_seconds", 30)
        scope = f"{repetitions} x {duration:g} s repetitions"
        warmup = "Two-second warmup per configuration."
    return (
        f"Bars: arithmetic means of {scope}; whiskers: observed min-max, "
        f"not confidence intervals. {warmup}"
    )


# Validate shared run metadata without importing the optional charting dependency.
def validate_common(report, repetitions=3, duration=30, fixed=False):
    if report["status"] != "completed" or len(report["results"]) != repetitions:
        raise ValueError(f"Expected {repetitions} completed repetitions")
    if report["configuration"]["repetitions"] != repetitions:
        raise ValueError("Unexpected repetitions")
    if not fixed and report["configuration"]["duration"] != duration:
        raise ValueError("Unexpected duration")
    for result in report["results"]:
        elapsed = result["elapsed_seconds"]
        if not math.isfinite(elapsed) or elapsed <= 0:
            raise ValueError("Invalid elapsed time")


# Export explicit columns without serializing target credentials or run identifiers.
def write_csv(path, rows):
    with path.open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


# Reject incomplete or mismatched reports rather than quietly charting partial results.
def load_reports(
    root=None, object_bytes=None, repetitions=3, duration=30, selection=None
):
    root = ROOT if root is None else root
    object_bytes = OBJECT_BYTES if object_bytes is None else object_bytes
    rows = []
    for method in METHODS:
        for transport in ("http", "https"):
            for system in SYSTEMS:
                if (
                    selection is not None
                    and (method, transport, system) not in selection
                ):
                    continue
                report_path = root / "raw" / f"{system}-{method}-{transport}.json"
                report = json.loads(report_path.read_text())
                expected = {
                    "method": method,
                    "tls": "on" if transport == "https" else "off",
                    "connections": 1024,
                    "workers": 32,
                    "server_workers": 32,
                    "get_size_bytes": object_bytes,
                    "put_size_bytes": object_bytes,
                    "get_response_data": "copy",
                    "repetitions": repetitions,
                    "duration_seconds": duration,
                    "request_limit": 0,
                }
                for key, value in expected.items():
                    if report["configuration"].get(key) != value:
                        raise ValueError(f"{report_path.name}: unexpected {key}")
                expected_cipher = (
                    "TLS_AES_128_GCM_SHA256" if transport == "https" else None
                )
                if report["configuration"]["cipher"] != expected_cipher:
                    raise ValueError(f"{report_path.name}: unexpected cipher")
                if (
                    report["status"] != "completed"
                    or len(report["results"]) != repetitions
                ):
                    raise ValueError(f"{report_path.name}: incomplete report")
                expected_backend = {
                    ("linux", "http"): "http",
                    ("linux", "https"): "openssl",
                    ("windows", "http"): "httpsys",
                    ("windows", "https"): "httpsys-schannel",
                }[(system, transport)]
                if report["server_run"]["backend"] != expected_backend:
                    raise ValueError(f"{report_path.name}: unexpected backend")
                for index, result in enumerate(report["results"], 1):
                    if result["repetition"] != index:
                        raise ValueError(
                            f"{report_path.name}: invalid repetition sequence"
                        )
                    if result["errors"] or result["completed"] <= 0:
                        raise ValueError(f"{report_path.name}: failed requests")
                    elapsed = result["elapsed_seconds"]
                    if not math.isfinite(elapsed) or elapsed <= 0:
                        raise ValueError(f"{report_path.name}: invalid elapsed time")
                    if not math.isclose(
                        result["requests_per_second"],
                        result["completed"] / elapsed,
                        rel_tol=1e-10,
                    ):
                        raise ValueError(
                            f"{report_path.name}: inconsistent request rate"
                        )
                    if result["latency"]["samples"] != result["completed"]:
                        raise ValueError(
                            f"{report_path.name}: incomplete latency samples"
                        )
                    host = result["server_host"]
                    cpio = result["server_reference_cycles_per_io"]
                    frequency = host["reference_clock"]["frequency_hz"]
                    if cpio is None or frequency is None:
                        raise ValueError(
                            f"{report_path.name}: reference CPIO unavailable"
                        )
                    if frequency <= 0 or cpio <= 0 or host["busy_cpu_seconds"] <= 0:
                        raise ValueError(
                            f"{report_path.name}: unresolved reference CPU cost"
                        )
                    if (
                        not 0
                        <= result["latency"]["p50_us"]
                        <= result["latency"]["p99_us"]
                    ):
                        raise ValueError(
                            f"{report_path.name}: invalid latency percentiles"
                        )
                    recomputed = (
                        host["busy_cpu_seconds"] * frequency / result["completed"]
                    )
                    if not math.isclose(cpio, recomputed, rel_tol=1e-10):
                        raise ValueError(
                            f"{report_path.name}: inconsistent reference CPIO"
                        )
                    row = {
                        "system": system,
                        "method": method,
                        "transport": transport,
                        "object_bytes": object_bytes,
                        "connections": 1024,
                        "client_workers": 32,
                        "server_workers": 32,
                        "repetition": result["repetition"],
                        "elapsed_seconds": result["elapsed_seconds"],
                        "completed": result["completed"],
                        "errors": result["errors"],
                        "requests_per_second": result["requests_per_second"],
                        "p50_us": result["latency"]["p50_us"],
                        "p99_us": result["latency"]["p99_us"],
                        "reference_cpio": cpio,
                        "busy_cpu_us_per_io": host["busy_cpu_seconds"]
                        * 1e6
                        / result["completed"],
                        "payload_gbps": result["object_goodput_bytes_per_second"]
                        * 8
                        / 1e9,
                        "client_cpu_percent": result["client_process"][
                            "cpu_utilization_percent"
                        ],
                        "server_cpu_percent": host["cpu_utilization_percent"],
                        "tsc_hz": frequency,
                        "contiguous_get_buffer": result["server_before"].get(
                            "get_response_contiguous_buffer"
                        ),
                        "warnings": " | ".join(result["warnings"]),
                        "source_report": report_path.name,
                    }
                    for metric in METRICS:
                        if row[metric] is None or not math.isfinite(row[metric]):
                            raise ValueError(
                                f"{report_path.name}: unavailable {metric}"
                            )
                    rows.append(row)
    expected_configurations = (
        len(selection) if selection is not None else 4 * len(METHODS)
    )
    if len(rows) != repetitions * expected_configurations:
        raise ValueError("Incomplete network comparison")
    if max(row["tsc_hz"] for row in rows) / min(row["tsc_hz"] for row in rows) > 1.01:
        raise ValueError("TSC scales differ; raw reference CPIO needs normalization")
    return rows


# Average each run-level metric with equal repetition weights, without pooling percentiles.
def summarize(rows):
    summary = []
    lookup = {}
    for method in METHODS:
        for transport in ("http", "https"):
            for system in SYSTEMS:
                group = [
                    row
                    for row in rows
                    if row["method"] == method
                    and row["transport"] == transport
                    and row["system"] == system
                ]
                for metric in METRICS:
                    values = [row[metric] for row in group]
                    record = {
                        "method": method,
                        "transport": transport,
                        "system": system,
                        "metric": metric,
                        "mean": statistics.mean(values),
                        "minimum": min(values),
                        "maximum": max(values),
                        "repetitions": len(values),
                    }
                    summary.append(record)
                    lookup[(method, transport, system, metric)] = record
    return summary, lookup


# Compute TLS impact relative to each OS's HTTP baseline, preserving negative values.
def tls_impact(method, system, metric, lookup):
    http = lookup[(method, "http", system, metric)]
    https = lookup[(method, "https", system, metric)]
    if metric == "requests_per_second":
        center = 100 * (1 - https["mean"] / http["mean"])
        low = 100 * (1 - https["maximum"] / http["minimum"])
        high = 100 * (1 - https["minimum"] / http["maximum"])
    else:
        center = 100 * (https["mean"] / http["mean"] - 1)
        low = 100 * (https["minimum"] / http["maximum"] - 1)
        high = 100 * (https["maximum"] / http["minimum"] - 1)
    return center, low, high


# Label raw measurements with explicit decimal scales, independently of axis scaling.
def value_label(value, metric):
    if metric == "requests_per_second":
        if value >= 1e6:
            return f"{value / 1e6:.2f} M req/s"
        if value >= 1e3:
            return f"{value / 1e3:.0f} K req/s"
        return f"{value:.0f} req/s"
    if metric == "reference_cpio":
        return f"{value / 1e3:.2f} K"
    if value >= 1000:
        return f"{value / 1000:.2f} ms"
    return f"{value:.0f} us"


# Draw HTTP and HTTPS on one metric axis, with adjacent Linux and Windows bars in each group.
def draw_panel(axis, title, unit, samples, metric, divisor, cpu_percent=None):
    largest = max(sample[2] / divisor for group in samples.values() for sample in group)
    span = largest or 1
    axis.set_xticks([0.4, 2.8], ["HTTP", "HTTPS"], fontsize=13, fontweight="bold")
    axis.set_xlim(-0.65, 3.85)
    axis.set_ylabel(unit)
    axis.set_title(title, fontsize=14, fontweight="bold", pad=36)
    axis.set_ylim(0, largest + 0.28 * span)
    axis.grid(axis="y", alpha=0.2, zorder=0)
    axis.spines[["top", "right"]].set_visible(False)
    for group_index, transport in enumerate(("http", "https")):
        group = samples[transport]
        centers = [sample[0] / divisor for sample in group]
        errors = [
            [(sample[0] - sample[1]) / divisor for sample in group],
            [(sample[2] - sample[0]) / divisor for sample in group],
        ]
        positions = [group_index * 2.4, group_index * 2.4 + 0.8]
        axis.bar(
            positions,
            centers,
            width=0.6,
            color=COLORS,
            yerr=errors,
            capsize=5,
            error_kw={"linewidth": 1.2},
            zorder=3,
        )
        for system_index, (center, low, high) in enumerate(group):
            position = positions[system_index]
            label = value_label(center, metric)
            if metric == "reference_cpio" and cpu_percent is not None:
                label += f"\nCPU {cpu_percent[transport][system_index]:,.0f}%"
            axis.text(
                position,
                high / divisor + 0.04 * span,
                label,
                ha="center",
                va="bottom",
                fontsize=11,
                fontweight="bold",
            )

        # Compare OS means within a transport, not HTTP against HTTPS. The larger value
        # stays on the left without implying that larger latency or CPU cost is better.
        linux, windows = (sample[0] for sample in group)
        if min(linux, windows) > 0:
            if linux == windows:
                comparison = "Linux = Windows"
            elif linux > windows:
                comparison = f"Linux = {linux / windows:.2f} x Windows"
            else:
                comparison = f"Windows = {windows / linux:.2f} x Linux"
            axis.text(
                sum(positions) / 2,
                1.025,
                comparison,
                transform=axis.get_xaxis_transform(),
                ha="center",
                fontsize=10,
            )


# Keep both transports and all four metrics for one method and object size in a single image.
def chart(
    method,
    lookup,
    output,
    http_parity_verified,
    object_label=OBJECT_LABEL,
    repetitions=3,
    duration=30,
):
    plt = plotting()
    from matplotlib.patches import Patch

    figure, axes = plt.subplots(2, 2, figsize=(14, 10))
    figure.subplots_adjust(
        left=0.08, right=0.98, top=0.81, bottom=0.21, wspace=0.24, hspace=0.62
    )
    figure.suptitle(
        f"{object_label} {method.upper()} | Linux vs Windows",
        fontsize=21,
        fontweight="bold",
        y=0.98,
    )
    figure.text(
        0.5,
        0.935,
        "1,024 persistent connections | 32 server workers | 32 client workers",
        ha="center",
        fontsize=12,
    )
    figure.legend(
        handles=[
            Patch(color=COLORS[0], label="Linux (HTTPS: OpenSSL)"),
            Patch(color=COLORS[1], label="Windows (HTTP.sys; HTTPS: Schannel)"),
        ],
        loc="upper center",
        bbox_to_anchor=(0.5, 0.918),
        ncol=2,
        frameon=False,
        fontsize=12,
    )
    specifications = [
        (
            "requests_per_second",
            "Throughput (higher is better)",
            "Million requests/s",
            1e6,
        ),
        (
            "reference_cpio",
            "Reference CPIO (lower is better)",
            "Thousand reference cycles / I/O",
            1e3,
        ),
        ("p50_us", "p50 latency (lower is better)", "Microseconds", 1),
        ("p99_us", "p99 latency (lower is better)", "Microseconds", 1),
    ]
    for axis, (metric, title, unit, divisor) in zip(axes.flat, specifications):
        samples = {}
        for transport in ("http", "https"):
            samples[transport] = []
            for system in SYSTEMS:
                record = lookup[(method, transport, system, metric)]
                samples[transport].append(
                    tuple(record[key] for key in ("mean", "minimum", "maximum"))
                )
        if metric in ("p50_us", "p99_us"):
            largest = max(sample[2] for group in samples.values() for sample in group)
            if largest >= 1000:
                unit, divisor = "Milliseconds", 1000
        cpu_percent = None
        if metric == "reference_cpio":
            cpu_percent = {
                transport: [
                    lookup[(method, transport, system, "server_cpu_percent")]["mean"]
                    for system in SYSTEMS
                ]
                for transport in ("http", "https")
            }
        draw_panel(axis, title, unit, samples, metric, divisor, cpu_percent)

    frequencies = [
        lookup[(method, "https", system, "tsc_hz")]["mean"] / 1e9 for system in SYSTEMS
    ]
    notes = [
        (
            "POST-FIX MEASUREMENTS: Linux HTTP copy-mode GET coalescing verified in run telemetry."
            if http_parity_verified
            else "PRE-FIX MEASUREMENTS: collected before the HTTP submission-parity correction; chart-layout preview only."
        ),
        "HTTPS: TLS 1.3, AES-128-GCM; GET payload mode: copy. No kTLS. HTTP/HTTPS share the scale within each panel.",
        f"Bars: arithmetic average of {repetitions} x {duration:g} s repetitions; whiskers: observed min-max (not confidence intervals).",
        "p50/p99: averages of repetition percentiles, not pooled percentiles. Latency is at achieved closed-loop load.",
        "CPU labels: average whole-server utilization; 100% = one logical CPU. K/M are decimal scales; axes start at zero.",
        (
            f"Reference CPIO is whole-server busy CPU time x TSC / completions, not measured core cycles. "
            f"TSC: Linux {frequencies[0]:.6f}, Windows {frequencies[1]:.6f} GHz."
        ),
        "TLS impact includes stack/submission-path effects, not isolated encryption cost. Platform allocators differ.",
    ]
    for index, note in enumerate(notes):
        figure.text(0.05, 0.145 - index * 0.022, note, fontsize=9, ha="left")
    for extension in ("png", "svg"):
        figure.savefig(
            output / f"{object_label.replace(' ', '')}-{method}.{extension}", dpi=220
        )
    plt.close(figure)


# Regenerate every exported artifact solely from the validated original reports.
def main(root=None, object_bytes=None, repetitions=3, duration=30):
    root = ROOT if root is None else root
    object_label = OBJECT_LABEL
    if object_bytes is not None:
        from suites import size_label

        object_label = size_label(object_bytes)
    rows = load_reports(root, object_bytes, repetitions, duration)
    summary, lookup = summarize(rows)
    output = root / "charts"
    output.mkdir(exist_ok=True)
    write_csv(output / "repetitions.csv", rows)
    write_csv(output / "summary.csv", summary)
    http_parity_verified = all(
        row["contiguous_get_buffer"] is True
        for row in rows
        if row["system"] == "linux" and row["transport"] == "http"
    )
    overhead = []
    for method in METHODS:
        for system in SYSTEMS:
            for metric in ("requests_per_second", "reference_cpio"):
                mean, low, high = tls_impact(method, system, metric, lookup)
                overhead.append(
                    {
                        "method": method,
                        "system": system,
                        "metric": "throughput_loss_percent"
                        if metric == "requests_per_second"
                        else "reference_cpio_increase_percent",
                        "ratio_of_means_percent": mean,
                        "all_combinations_minimum_percent": low,
                        "all_combinations_maximum_percent": high,
                    }
                )
        chart(
            method,
            lookup,
            output,
            http_parity_verified,
            object_label,
            repetitions,
            duration,
        )
    write_csv(output / "tls-overhead.csv", overhead)
    for row in overhead:
        print(row)
    warnings = [
        (row["source_report"], row["repetition"], row["warnings"])
        for row in rows
        if row["warnings"]
    ]
    print(f"Validated {len(rows)} repetitions; warnings: {warnings}")
    print(f"Chart files: {output}")
