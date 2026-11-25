"""Focused checks for chart arithmetic and honest handling of TLS improvements."""

import tempfile
import unittest
from pathlib import Path

import matplotlib.pyplot as plt
from plot import METRICS, draw_panel, summarize, tls_impact, value_label


# Exercise overhead arithmetic and displayed ranges without running another benchmark.
class ChartTests(unittest.TestCase):
    # Build distinct HTTP and HTTPS summaries with known repetition ranges.
    def lookup(self, metric, http, https):
        return {
            ("get", transport, "linux", metric): dict(
                zip(("mean", "minimum", "maximum"), values)
            )
            for transport, values in (("http", http), ("https", https))
        }

    # Throughput loss uses HTTP as the denominator, including the extreme-ratio range.
    def test_throughput_loss(self):
        lookup = self.lookup("requests_per_second", (100, 80, 120), (75, 60, 90))
        center, low, high = tls_impact("get", "linux", "requests_per_second", lookup)
        self.assertAlmostEqual(center, 25)
        self.assertAlmostEqual(low, -12.5)
        self.assertAlmostEqual(high, 50)

    # CPU overhead is an increase relative to HTTP, not a fraction of HTTPS cost.
    def test_cpio_increase(self):
        lookup = self.lookup("reference_cpio", (100, 80, 120), (150, 140, 180))
        center, low, high = tls_impact("get", "linux", "reference_cpio", lookup)
        self.assertAlmostEqual(center, 50)
        self.assertAlmostEqual(low, 100 * (140 / 120 - 1))
        self.assertAlmostEqual(high, 125)

    # Uneven measurements distinguish an arithmetic average from the previous median.
    def test_summary_uses_arithmetic_mean(self):
        rows = []
        for method in ("get", "put"):
            for transport in ("http", "https"):
                for system in ("linux", "windows"):
                    for value in (100, 102, 140):
                        row = {
                            "method": method,
                            "transport": transport,
                            "system": system,
                        }
                        row.update({metric: value for metric in METRICS})
                        rows.append(row)
        _, lookup = summarize(rows)
        for metric in ("requests_per_second", "reference_cpio", "p50_us", "p99_us"):
            record = lookup[("get", "https", "linux", metric)]
            self.assertEqual(record["mean"], 114)
            self.assertEqual(record["minimum"], 100)
            self.assertEqual(record["maximum"], 140)
            self.assertEqual(record["repetitions"], 3)
            self.assertNotIn("median", record)

    # Comparisons must divide the larger mean by the smaller, independent of OS or metric.
    def test_comparison_ratio_direction(self):
        cases = [
            (8, 2, "Linux = 4.00 x Windows"),
            (2, 8, "Windows = 4.00 x Linux"),
            (2, 2, "Linux = Windows"),
        ]
        for linux, windows, expected in cases:
            with self.subTest(linux=linux, windows=windows):
                figure, axis = plt.subplots()
                try:
                    samples = {
                        "http": [(linux, linux, linux), (windows, windows, windows)],
                        "https": [(windows, windows, windows), (linux, linux, linux)],
                    }
                    draw_panel(
                        axis, "Metric", "Requests/s", samples, "requests_per_second", 1
                    )
                    labels = [text.get_text() for text in axis.texts]
                    self.assertIn(expected, labels)
                    self.assertEqual(
                        len([label for label in labels if "=" in label]), 2
                    )
                    self.assertEqual(
                        [bar.get_height() for bar in axis.patches],
                        [linux, windows, windows, linux],
                    )
                    self.assertEqual(
                        [tick.get_text() for tick in axis.get_xticklabels()],
                        ["HTTP", "HTTPS"],
                    )
                    self.assertEqual(axis.get_ylim()[0], 0)
                finally:
                    plt.close(figure)

    # Signed improvements are retained in the supporting CSV despite removing overhead panels.
    def test_negative_overhead_is_retained(self):
        lookup = self.lookup("requests_per_second", (100, 100, 100), (120, 120, 120))
        sample = tls_impact("get", "linux", "requests_per_second", lookup)
        self.assertAlmostEqual(sample[0], -20)

    # Absolute labels carry their own scale so a small bar cannot be mistaken for millions.
    def test_value_labels(self):
        cases = [
            (1550382.92, "requests_per_second", "1.55 M req/s"),
            (290086.51, "requests_per_second", "290 K req/s"),
            (33230, "reference_cpio", "33.23 K"),
            (230350, "reference_cpio", "230.35 K"),
            (663.552, "p50_us", "664 us"),
            (29884.416, "p99_us", "29.88 ms"),
        ]
        for value, metric, expected in cases:
            with self.subTest(value=value, metric=metric):
                self.assertEqual(value_label(value, metric), expected)

    # CPU percentages annotate their matching CPIO bar without normalizing by CPU count or
    # changing bar heights, which continue to represent reference cycles per I/O alone.
    def test_cpio_cpu_labels(self):
        figure, axis = plt.subplots()
        try:
            samples = {
                "http": [(33230, 33000, 34000), (230350, 230000, 231000)],
                "https": [(40000, 39000, 41000), (250000, 249000, 251000)],
            }
            cpu = {"http": [443, 823], "https": [633, 943]}
            draw_panel(
                axis,
                "Reference CPIO",
                "Thousand reference cycles / I/O",
                samples,
                "reference_cpio",
                1000,
                cpu,
            )
            labels = [text.get_text() for text in axis.texts]
            for label in (
                "33.23 K\nCPU 443%",
                "230.35 K\nCPU 823%",
                "40.00 K\nCPU 633%",
                "250.00 K\nCPU 943%",
            ):
                self.assertIn(label, labels)
            self.assertEqual(
                [bar.get_height() for bar in axis.patches], [33.23, 230.35, 40, 250]
            )
        finally:
            plt.close(figure)

    # Different label units do not change the common axis scale or the underlying measurements.
    def test_latency_group_scaling(self):
        figure, axis = plt.subplots()
        try:
            samples = {
                "http": [(500, 450, 550), (2000, 1800, 2200)],
                "https": [(750, 700, 800), (30000, 29000, 31000)],
            }
            draw_panel(axis, "p99 latency", "Milliseconds", samples, "p99_us", 1000)
            self.assertEqual(
                [bar.get_height() for bar in axis.patches], [0.5, 2, 0.75, 30]
            )
            labels = [text.get_text() for text in axis.texts]
            self.assertIn("500 us", labels)
            self.assertIn("30.00 ms", labels)
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "grouped.png"
                figure.savefig(output)
                self.assertGreater(output.stat().st_size, 1000)
        finally:
            plt.close(figure)


if __name__ == "__main__":
    unittest.main()
