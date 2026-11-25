"""Check first-touch fixed-work accounting independently of process fault counters."""

import unittest

from plot_local_page import validate_report


# The number of page writes is fixed by the region and native page size, not observed faults.
class PageTrialTests(unittest.TestCase):
    # Build three complete 256 MiB passes with deliberately different process fault counts.
    def report(self):
        pages = 256 * 1024 * 1024 // 4096
        return {
            "status": "completed",
            "configuration": {
                "benchmark": "page-fault",
                "workers": 1,
                "region_size": 256 * 1024 * 1024,
                "repetitions": 3,
            },
            "server_run": {
                "transport": "server-local",
                "operation_unit": "first-touch base page",
                "server_cpu": 2,
                "execution_threads": 1,
                "warmup_regions": 1,
                "warmup_seconds": None,
                "native_page_size_bytes": 4096,
                "memory_backend": "mmap anonymous private / mprotect; MADV_NOHUGEPAGE per region",
            },
            "results": [
                {
                    "repetition": index,
                    "errors": 0,
                    "operations": pages,
                    "elapsed_seconds": 0.1,
                    "region_size_bytes": 256 * 1024 * 1024,
                    "native_page_size_bytes": 4096,
                    "operations_per_second": pages / 0.1,
                    "mean_operation_ns": 0.1e9 / pages,
                    "reference_cycles_per_operation": 0.1 * 2.3e9 / pages,
                    "observed_page_faults": {
                        "total": pages + 17,
                        "minor": pages + 17,
                        "major": 0,
                    },
                    "server_host": {
                        "busy_cpu_seconds": 0.1,
                        "reference_clock": {"frequency_hz": 2.3e9},
                    },
                }
                for index in range(1, 4)
            ],
        }

    # Unrelated process faults must not invalidate an otherwise complete page-write pass.
    def test_fault_counts_do_not_replace_page_writes(self):
        self.assertEqual(validate_report(self.report(), 256, "linux"), 2)

    # No partial-region pass may be presented as complete.
    def test_missing_page_rejected(self):
        report = self.report()
        report["results"][0]["operations"] -= 1
        with self.assertRaisesRegex(ValueError, "page count"):
            validate_report(report, 256, "linux")

    # Unavailable CPU metrics must not discard valid wall-time page measurements.
    def test_unavailable_cpu_cost_preserved(self):
        report = self.report()
        report["results"][0]["reference_cycles_per_operation"] = None
        validate_report(report, 256, "linux")

    # Fixed work must not accidentally pick up the duration-based collector's default.
    def test_duration_rejected(self):
        report = self.report()
        report["configuration"]["duration"] = 30
        with self.assertRaisesRegex(ValueError, "fixed work"):
            validate_report(report, 256, "linux")


if __name__ == "__main__":
    unittest.main()
