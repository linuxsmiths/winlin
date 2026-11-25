"""Check local trial validation before relying on collected benchmark results."""

import unittest

from plot_local_context import validate_report


# Exercise failed-operation accounting and affinity consistency with explicit native metadata.
class LocalTrialTests(unittest.TestCase):
    # Build a complete two-participant report whose rates and reference cycles agree.
    def report(self):
        return {
            "status": "completed",
            "configuration": {
                "benchmark": "context-switch",
                "threads": 2,
                "duration": 30,
                "repetitions": 3,
                "workers": 1,
            },
            "server_run": {
                "transport": "server-local",
                "operation_unit": "directed handoff",
                "handoff_implementation": "blocking-cv-ring-v1",
                "server_cpu": 2,
                "execution_threads": 2,
                "warmup_seconds": 2,
            },
            "results": [
                {
                    "repetition": index,
                    "errors": 0,
                    "operations": 2000,
                    "elapsed_seconds": 30,
                    "ring_threads": 2,
                    "ring_laps": 1000,
                    "operations_per_second": 2000 / 30,
                    "mean_operation_ns": 15e6,
                    "reference_cycles_per_operation": 1150000,
                    "server_host": {
                        "busy_cpu_seconds": 1,
                        "reference_clock": {"frequency_hz": 2.3e9},
                    },
                }
                for index in range(1, 4)
            ],
        }

    # Native selected CPU must remain fixed across the parameter sweep.
    def test_cpu_consistency(self):
        self.assertEqual(validate_report(self.report(), 2), 2)
        with self.assertRaisesRegex(ValueError, "logical CPU changed"):
            validate_report(self.report(), 2, 3)

    # A partial ring lap cannot be included in the operation count.
    def test_partial_lap_rejected(self):
        report = self.report()
        report["results"][0]["operations"] += 1
        with self.assertRaisesRegex(ValueError, "Incomplete laps"):
            validate_report(report, 2)

    # CPO must use completed native handoffs as its denominator.
    def test_reference_accounting(self):
        report = self.report()
        report["results"][0]["reference_cycles_per_operation"] *= 2
        with self.assertRaisesRegex(ValueError, "reference cycles"):
            validate_report(report, 2)


if __name__ == "__main__":
    unittest.main()
