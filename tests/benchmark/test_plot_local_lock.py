"""Exercise validation of native lock progress, sampling and CPU cost accounting."""

import unittest

from plot_local_lock import validate_report


# Zero progress is allowed for one worker; failed accounting must never be treated as valid.
class LockTrialTests(unittest.TestCase):
    # Make a complete two-worker report with three samples from one progressing worker.
    def report(self):
        return {
            "status": "completed",
            "configuration": {
                "benchmark": "lock-contention",
                "workers": 2,
                "duration": 30,
                "repetitions": 3,
                "latency_sample_every": 1024,
            },
            "server_run": {
                "transport": "server-local",
                "operation_unit": "lock/increment/unlock",
                "mutex_api": "std::mutex",
                "execution_threads": 2,
                "server_cpu": None,
                "warmup_seconds": 2,
            },
            "results": [
                {
                    "repetition": index,
                    "errors": 0,
                    "operations": 2050,
                    "protected_counter": 2050,
                    "worker_operations": [2050, 0],
                    "worker_operations_min": 0,
                    "worker_operations_max": 2050,
                    "latency_sample_every": 1024,
                    "lock_acquisition_latency": {
                        "samples": 3,
                        "mean_us": 1,
                        "p50_us": 1,
                        "p99_us": 2,
                    },
                    "elapsed_seconds": 30,
                    "operations_per_second": 2050 / 30,
                    "mean_operation_ns": 60e9 / 2050,
                    "reference_cycles_per_operation": 2.3e9 / 2050,
                    "server_host": {
                        "busy_cpu_seconds": 1,
                        "reference_clock": {"frequency_hz": 2.3e9},
                    },
                }
                for index in range(1, 4)
            ],
        }

    # A worker that acquired no locks is reported honestly, not rejected or invented.
    def test_zero_progress_worker_is_valid(self):
        validate_report(self.report(), 2)

    # The protected increment count independently checks the worker operation totals.
    def test_lost_increment_rejected(self):
        report = self.report()
        report["results"][0]["protected_counter"] -= 1
        with self.assertRaisesRegex(ValueError, "Protected counter"):
            validate_report(report, 2)

    # Validate sampling per worker, including the first acquisition.
    def test_missing_sample_rejected(self):
        report = self.report()
        report["results"][0]["lock_acquisition_latency"]["samples"] -= 1
        with self.assertRaisesRegex(ValueError, "Incomplete acquisition"):
            validate_report(report, 2)

    # CPO must use completed native operations, not samples or the number of workers.
    def test_invalid_reference_cost_rejected(self):
        report = self.report()
        report["results"][0]["reference_cycles_per_operation"] *= 2
        with self.assertRaisesRegex(ValueError, "reference cycles"):
            validate_report(report, 2)


if __name__ == "__main__":
    unittest.main()
