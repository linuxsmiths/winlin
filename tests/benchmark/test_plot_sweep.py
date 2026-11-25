"""Check consolidated bar mapping, omitted sizes, and uncluttered CPIO labels."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import matplotlib.pyplot as plt
from plot_sweep import SPECIFICATIONS, draw_panel, load_sweep


# Distinct values catch accidental mixing of methods, operating systems, and object sizes.
class SweepChartTests(unittest.TestCase):
    # HTTP and HTTPS summaries must not be mixed when reusing the same overview layout.
    def test_transport_selection(self):
        records = [
            {
                "transport": transport,
                "method": "get",
                "system": "linux",
                "metric": "requests_per_second",
                "mean": value,
            }
            for transport, value in (("http", 100), ("https", 75))
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sweep-manifest.json").write_text(
                json.dumps({"completed_sizes": ["256B"]})
            )
            with (
                patch("plot_sweep.plot.load_reports", return_value=[]),
                patch("plot_sweep.plot.summarize", return_value=(records, {})),
            ):
                for transport, expected in (("http", 100), ("https", 75)):
                    with self.subTest(transport=transport):
                        lookup = load_sweep(root, transport)
                        self.assertEqual(len(lookup), 1)
                        self.assertEqual(
                            lookup[("256B", "get", "linux", "requests_per_second")][
                                "mean"
                            ],
                            expected,
                        )

    # Missing 4 MiB data must not occupy an axis group or create zero-height bars.
    def test_size_mapping_and_unavailable_bars(self):
        lookup = {}
        for size_index, size in enumerate(("256B", "4KiB", "64KiB", "256KiB", "1MiB")):
            for system_index, system in enumerate(("linux", "windows")):
                value = 1e6 * (size_index + 1) + system_index * 1e5
                lookup[(size, "get", system, "requests_per_second")] = {
                    "mean": value,
                    "minimum": value - 100,
                    "maximum": value + 100,
                }
                lookup[(size, "put", system, "requests_per_second")] = {
                    "mean": 99e6,
                    "minimum": 99e6,
                    "maximum": 99e6,
                }
        figure, axis = plt.subplots()
        try:
            draw_panel(axis, "get", SPECIFICATIONS[0], lookup)
            self.assertEqual(len(axis.patches), 10)
            expected = [size + offset for size in range(1, 6) for offset in (0, 0.1)]
            for bar, height in zip(axis.patches, expected):
                self.assertAlmostEqual(bar.get_height(), height)
            self.assertEqual(
                [tick.get_text() for tick in axis.get_xticklabels()],
                ["256B", "4KiB", "64KiB", "256KiB", "1MiB"],
            )
            self.assertFalse(any(text.get_text() == "N/A" for text in axis.texts))
            self.assertEqual(axis.get_ylim()[0], 0)
        finally:
            plt.close(figure)

    # CPU telemetry remains available but is not included in the consolidated CPIO labels.
    def test_cpio_labels_omit_cpu_percentages(self):
        lookup = {}
        for system, cycles, cpu in (("linux", 40000, 443), ("windows", 3000000, 1234)):
            lookup[("256B", "put", system, "reference_cpio")] = {
                "mean": cycles,
                "minimum": cycles,
                "maximum": cycles,
            }
            lookup[("256B", "put", system, "server_cpu_percent")] = {"mean": cpu}
        figure, axis = plt.subplots()
        try:
            draw_panel(axis, "put", SPECIFICATIONS[1], lookup)
            labels = [text.get_text() for text in axis.texts]
            self.assertIn("40.00 K", labels)
            self.assertIn("3.00 M", labels)
            self.assertFalse(any("CPU" in label or "%" in label for label in labels))
            self.assertEqual([bar.get_height() for bar in axis.patches], [0.04, 3])
        finally:
            plt.close(figure)


if __name__ == "__main__":
    unittest.main()
