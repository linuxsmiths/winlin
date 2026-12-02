"""Check allocation workload matching, native allocator identity and per-pair accounting."""

import unittest

from plot_local_allocation import validate_report, value_label


# Touching modes and native allocators are part of the workload, not interchangeable labels.
class AllocationTrialTests(unittest.TestCase):
    # Build three complete single-worker, 16-live-block repetitions.
    def report(self):
        return {
            "status": "completed",
            "configuration": {
                "benchmark": "allocation",
                "allocation_size": 4096,
                "live_allocations": 16,
                "memory_touch": "none",
                "workers": 1,
                "duration": 30,
                "repetitions": 3,
            },
            "server_run": {
                "transport": "server-local",
                "operation_unit": "allocation/free pair",
                "server_cpu": None,
                "execution_threads": 1,
                "warmup_seconds": 2,
                "native_page_size_bytes": 4096,
                "environment": {"allocator": "system"},
            },
            "results": [
                {
                    "repetition": index,
                    "errors": 0,
                    "operations": 1600,
                    "elapsed_seconds": 30,
                    "operations_per_second": 1600 / 30,
                    "mean_operation_ns": 30e9 / 1600,
                    "reference_cycles_per_operation": 2.3e9 / 1600,
                    "server_host": {
                        "busy_cpu_seconds": 1,
                        "reference_clock": {"frequency_hz": 2.3e9},
                    },
                }
                for index in range(1, 4)
            ],
        }

    # The chart must display the reported build allocator, not a presumed default.
    def test_allocator_identity_retained(self):
        self.assertEqual(validate_report(self.report(), 4096, "none"), "system")

    # A per-run explicit allocator must not be mislabeled as the surrounding process allocator.
    def test_selected_allocator_identity(self):
        report = self.report()
        report["configuration"]["allocator"] = "tcmalloc"
        report["server_run"]["allocation_allocator"] = "tcmalloc_minimal"
        self.assertEqual(validate_report(report, 4096, "none"), "tcmalloc_minimal")
        report["server_run"]["allocation_allocator"] = "system"
        with self.assertRaisesRegex(ValueError, "was not applied"):
            validate_report(report, 4096, "none")

    # Touching and non-touching reports cannot be mixed when constructing chart rows.
    def test_wrong_touch_mode_rejected(self):
        with self.assertRaisesRegex(ValueError, "memory_touch"):
            validate_report(self.report(), 4096, "pages")

    # A complete invocation cannot end in a partially freed batch.
    def test_incomplete_batch_rejected(self):
        report = self.report()
        report["results"][0]["operations"] -= 1
        with self.assertRaisesRegex(ValueError, "Incomplete live-allocation batch"):
            validate_report(report, 4096, "none")

    # Slow large allocations must not become labels that misleadingly round to zero M pairs/s.
    def test_small_nonzero_rate_label(self):
        self.assertEqual(value_label(800, "operations_per_second"), "800 ops/s")


if __name__ == "__main__":
    unittest.main()
