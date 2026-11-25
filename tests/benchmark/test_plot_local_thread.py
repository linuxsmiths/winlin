"""Check thread lifecycle report completeness and timing-scope accounting."""

import unittest

from plot_local_thread import validate_report


# Every joined child must contribute exactly one startup sample and one lifecycle sample.
class ThreadTrialTests(unittest.TestCase):
    # Construct consistent startup, lifecycle and creator-loop timings with distinct means.
    def report(self):
        return {
            "status": "completed",
            "configuration": {
                "benchmark": "thread-create",
                "workers": 1,
                "duration": 30,
                "repetitions": 3,
            },
            "server_run": {
                "transport": "server-local",
                "operation_unit": "create/exit/join lifecycle",
                "thread_api": "std::thread",
                "child_threads_at_once": 1,
                "server_cpu": None,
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
                    "thread_startup_latency": {
                        "samples": 1000,
                        "mean_us": 10,
                        "p50_us": 9,
                        "p99_us": 15,
                    },
                    "thread_lifecycle_latency": {
                        "samples": 1000,
                        "mean_us": 20,
                        "p50_us": 18,
                        "p99_us": 30,
                    },
                    "server_host": {
                        "busy_cpu_seconds": 1,
                        "reference_clock": {"frequency_hz": 2.3e9},
                    },
                }
                for index in range(1, 4)
            ],
        }

    # Lifecycle mean need not equal creator-loop mean, which also includes bookkeeping.
    def test_distinct_creator_loop_timing_is_valid(self):
        validate_report(self.report(), 1)

    # Neither startup nor lifecycle samples may be silently dropped.
    def test_missing_lifecycle_sample_rejected(self):
        report = self.report()
        report["results"][0]["thread_lifecycle_latency"]["samples"] -= 1
        with self.assertRaisesRegex(ValueError, "Incomplete thread latency"):
            validate_report(report, 1)

    # Startup is a prefix of each lifecycle, so its mean cannot exceed lifecycle's.
    def test_impossible_startup_mean_rejected(self):
        report = self.report()
        report["results"][0]["thread_startup_latency"]["mean_us"] = 100
        with self.assertRaisesRegex(ValueError, "Startup mean exceeds"):
            validate_report(report, 1)


if __name__ == "__main__":
    unittest.main()
