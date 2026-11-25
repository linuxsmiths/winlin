"""Check syscall benchmark native API labeling and reference-cost accounting."""

import unittest

from plot_local_syscall import NATIVE_QUERIES, validate_report


# Different platform APIs must remain explicit rather than appearing interchangeable.
class SyscallTrialTests(unittest.TestCase):
    # Construct one pinned worker's consistent native query report.
    def report(self):
        return {
            "status": "completed",
            "configuration": {
                "benchmark": "syscall",
                "operation": "minimal-query",
                "workers": 1,
                "duration": 30,
                "repetitions": 3,
            },
            "server_run": {
                "transport": "server-local",
                "operation_unit": "native kernel query",
                "native_syscall": NATIVE_QUERIES["linux"],
                "server_cpu": 2,
                "execution_threads": 1,
                "warmup_seconds": 2,
            },
            "results": [
                {
                    "repetition": index,
                    "errors": 0,
                    "operations": 1000,
                    "elapsed_seconds": 30,
                    "operations_per_second": 1000 / 30,
                    "mean_operation_ns": 30e6,
                    "reference_cycles_per_operation": 2.3e6,
                    "server_host": {
                        "busy_cpu_seconds": 1,
                        "reference_clock": {"frequency_hz": 2.3e9},
                    },
                }
                for index in range(1, 4)
            ],
        }

    # Record actual native affinity rather than presuming CPU zero is allowed everywhere.
    def test_selected_cpu_is_retained(self):
        self.assertEqual(validate_report(self.report(), "linux"), 2)

    # A platform's cached or unrelated API must not be presented as the expected kernel query.
    def test_native_api_mismatch_rejected(self):
        report = self.report()
        report["server_run"]["native_syscall"] = "cached-thread-id"
        with self.assertRaisesRegex(ValueError, "native query implementation"):
            validate_report(report, "linux")

    # Whole-server reference cycles must be divided by successful native queries.
    def test_invalid_reference_cost_rejected(self):
        report = self.report()
        report["results"][0]["reference_cycles_per_operation"] *= 2
        with self.assertRaisesRegex(ValueError, "reference cycles"):
            validate_report(report, "linux")


if __name__ == "__main__":
    unittest.main()
