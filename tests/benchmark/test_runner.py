"""Exercise the public shell CLI and suite orchestration without contacting benchmark servers."""

import contextlib
import csv
import importlib.util
import io
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cli
import plot
import runner
import test_plot_local as handoff_tests
import test_plot_local_allocation as allocation_tests
import test_plot_local_lock as mutex_tests
import test_plot_local_page as page_tests
import test_plot_local_syscall as syscall_tests
import test_plot_local_thread as thread_tests
from suites import SUITES, configurations


# Reuse the migrated native report fixtures, adding only resolved matrix and platform metadata.
def make_report(entry, options):
    suite = options["suite"]
    fixtures = {
        "handoff": handoff_tests.LocalTrialTests,
        "mutex": mutex_tests.LockTrialTests,
        "thread": thread_tests.ThreadTrialTests,
        "kernel-query": syscall_tests.SyscallTrialTests,
        "first-touch": page_tests.PageTrialTests,
        "allocation": allocation_tests.AllocationTrialTests,
    }
    if suite == "network":
        report = network_report(entry)
    else:
        report = fixtures[suite]().report()
        report["server_run"]["environment"] = {
            "os": entry["system"].title(),
            "allocator": "system",
        }
    report["configuration"]["repetitions"] = options["repetitions"]
    if suite != "first-touch":
        key = "duration_seconds" if suite == "network" else "duration"
        report["configuration"][key] = options["duration_seconds"]
    report["results"] = report["results"][: options["repetitions"]]
    if suite in ("handoff", "kernel-query", "first-touch"):
        report["server_run"]["server_cpu"] = options["cpus"].get(entry["system"], 2)
    if suite == "kernel-query" and entry["system"] == "windows":
        report["server_run"]["native_syscall"] = (
            "NtQueryInformationThread(ThreadBasicInformation)"
        )
    if suite == "first-touch" and entry["system"] == "windows":
        report["server_run"]["memory_backend"] = "VirtualAlloc reserve/commit"
    if suite == "allocation":
        report["configuration"]["memory_touch"] = entry["settings"]["memory_touch"]
    return report


# Provide a small arithmetically consistent network report rather than checking in real run data.
def network_report(entry):
    settings = entry["settings"]
    transport = settings["tls"]
    system = entry["system"]
    config = {
        "tls": transport,
        "cipher": settings.get("cipher"),
        "server_workers": 32,
        "method": settings["method"],
        "get_response_data": "copy",
        "get_size_bytes": settings["get_size"],
        "put_size_bytes": settings["put_size"],
        "connections": 1024,
        "workers": 32,
        "duration_seconds": 30,
        "repetitions": 3,
        "request_limit": 0,
        "timeout_seconds": 10,
    }
    backends = {
        ("linux", "off"): "http",
        ("linux", "on"): "openssl",
        ("windows", "off"): "httpsys",
        ("windows", "on"): "httpsys-schannel",
    }
    return {
        "status": "completed",
        "configuration": config,
        "server_run": {"backend": backends[(system, transport)]},
        "server_capabilities": {"environment": {"os": system.title()}},
        "results": [
            {
                "repetition": index,
                "errors": 0,
                "completed": 1000,
                "elapsed_seconds": 30,
                "requests_per_second": 1000 / 30,
                "server_reference_cycles_per_io": 2.3e6,
                "latency": {"samples": 1000, "p50_us": 10, "p99_us": 20},
                "object_goodput_bytes_per_second": 1000 * settings["get_size"] / 30,
                "server_host": {
                    "busy_cpu_seconds": 1,
                    "cpu_utilization_percent": 100 / 30,
                    "reference_clock": {"frequency_hz": 2.3e9},
                },
                "client_process": {"cpu_utilization_percent": 1},
                "server_before": {
                    "get_response_contiguous_buffer": system == "linux",
                    "get_response_contiguous_tls_buffer": system == "linux"
                    and transport == "on",
                },
                "server_after": {
                    "get_response_contiguous_buffer": system == "linux",
                    "get_response_contiguous_tls_buffer": system == "linux"
                    and transport == "on",
                },
                "warnings": [],
            }
            for index in range(1, 4)
        ],
    }


# Cover shell quoting, configurable matrices, partial runs and dependency-free validation.
class RunnerTests(unittest.TestCase):
    # Keep all generated reports, fake binaries and targets in a per-test temporary directory.
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="winlin-bench-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    # Resolve public arguments through the real parser so tests exercise supported defaults.
    def options(self, suite, *extra):
        arguments = cli.parser().parse_args(
            [
                "run",
                "--suite",
                suite,
                "--linux-target",
                "linux.json",
                "--windows-target",
                "windows.json",
                "--output",
                "results",
                *extra,
            ]
        )
        return cli.resolve_options(arguments)

    # Write a complete comparison bundle using the same plan the collector persists.
    def bundle(self, suite, *extra):
        options = self.options(suite, *extra)
        # Keep test fixtures focused on one axis point and two repetitions.
        options["repetitions"] = 2
        if suite in ("network", "allocation"):
            options["sizes"] = [["4KiB", 4096]]
        elif suite == "first-touch":
            options["region_sizes_mib"] = [256]
        elif suite in ("handoff", "mutex"):
            options["counts"] = [2]
        root = self.directory / suite
        root.mkdir()
        entries = configurations(options)
        manifest = {
            "schema_version": 1,
            "status": "completed",
            "options": options,
            "configurations": entries,
            "completed": [entry["name"] for entry in entries],
        }
        runner.save_manifest(root, manifest)
        for entry in entries:
            path = root / (entry["name"] + ".json")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(make_report(entry, options)))
        return root, manifest

    # Standard-library-only users can access help and validate without importing Matplotlib.
    def test_shell_help_and_validation_without_site_packages(self):
        root, _ = self.bundle("first-touch")
        code = (
            "import runpy,sys; "
            f"sys.path.insert(0,{str(cli.WRAPPER.parent / 'benchmark')!r}); "
            "sys.argv=['bench.sh','validate','--input',sys.argv[1]]; "
            f"runpy.run_path({str(cli.WRAPPER.parent / 'benchmark' / 'cli.py')!r},run_name='__main__')"
        )
        result = subprocess.run(
            [sys.executable, "-S", "-c", code, str(root)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(
            [str(cli.WRAPPER), "--help"],
            check=False,
            cwd=self.directory,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("bench.sh run --suite first-touch", result.stdout)
        self.assertIn("bench.sh plot --input", result.stdout)
        self.assertIn("bench.sh validate --input", result.stdout)
        self.assertNotIn("cli.py", result.stdout)

    # Every migrated suite accepts resolved repetition counts rather than assuming three.
    def test_all_suites_validate_configurable_repetitions(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                root, _ = self.bundle(suite)
                self.assertEqual(
                    runner.validate_bundle(root)["options"]["repetitions"], 2
                )

    # Render every migrated layout from a non-default matrix and check actual CSV arithmetic.
    @unittest.skipUnless(
        importlib.util.find_spec("matplotlib"), "Matplotlib is optional"
    )
    def test_all_suite_charts_and_csvs(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                extra = () if suite == "first-touch" else ("--duration", "5")
                root, manifest = self.bundle(suite, *extra)
                if suite == "first-touch":
                    path = root / (manifest["configurations"][0]["name"] + ".json")
                    report = json.loads(path.read_text())
                    report["results"][0]["reference_cycles_per_operation"] = None
                    path.write_text(json.dumps(report))
                with contextlib.redirect_stdout(io.StringIO()):
                    runner.render_bundle(root)
                pngs = list(root.rglob("*.png"))
                self.assertTrue(pngs)
                for path in pngs:
                    self.assertTrue(path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
                    self.assertTrue(path.with_suffix(".svg").is_file())
                summary_path = next(root.rglob("summary.csv"))
                with summary_path.open() as stream:
                    rows = list(csv.DictReader(stream))
                self.assertTrue(rows)
                if suite == "first-touch":
                    unavailable = [
                        row
                        for row in rows
                        if row["system"] == "linux"
                        and row["metric"] == "reference_cycles_per_operation"
                    ]
                    self.assertEqual(unavailable[0]["mean"], "")
                else:
                    metric = (
                        "requests_per_second"
                        if suite == "network"
                        else "operations_per_second"
                    )
                    entry = manifest["configurations"][0]
                    report = json.loads((root / (entry["name"] + ".json")).read_text())
                    expected = sum(result[metric] for result in report["results"]) / 2
                    summary = next(
                        row
                        for row in rows
                        if row["system"] == entry["system"] and row["metric"] == metric
                    )
                    self.assertAlmostEqual(float(summary["mean"]), expected)

    # Exercise run/validate as real shell commands, including native argument and path boundaries.
    def test_shell_collection_and_printed_validation_command(self):
        options = self.options(
            "first-touch", "--region-sizes", "256MiB", "--repetitions", "2"
        )
        reports = {
            Path(entry["name"]).name + ".json": make_report(entry, options)
            for entry in configurations(options)
        }
        fixtures = self.directory / "fixture reports.json"
        fixtures.write_text(json.dumps(reports))
        build = self.directory / "build with spaces"
        build.mkdir()
        executable = build / "winlin"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import json,os,sys\n"
            "from pathlib import Path\n"
            "args=sys.argv[1:]\n"
            "assert args[0]=='run'\n"
            "assert '--duration' not in args and '--server-workers' not in args\n"
            "output=Path(args[args.index('--output')+1])\n"
            "reports=json.loads(Path(os.environ['WINLIN_FIXTURES']).read_text())\n"
            "output.write_text(json.dumps(reports[output.name]))\n"
        )
        executable.chmod(0o755)
        target = self.directory / "target 'quoted'.json"
        target.write_text('{"private": "do not copy this"}')
        root = self.directory / "results with 'quotes' and $variables"
        result = subprocess.run(
            [
                str(cli.WRAPPER),
                "run",
                "--suite",
                "first-touch",
                "--region-sizes",
                "256MiB",
                "--repetitions",
                "2",
                "--linux-target",
                str(target),
                "--windows-target",
                str(target),
                "--build-dir",
                str(build),
                "--output",
                str(root),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
            cwd=self.directory,
            env=dict(os.environ, WINLIN_FIXTURES=str(fixtures)),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Completed and validated first-touch", result.stdout)
        commands = [
            shlex.split(line.strip())
            for line in result.stdout.splitlines()
            if line.startswith("  ")
        ]
        self.assertEqual(commands[0], [str(cli.WRAPPER), "plot", "--input", str(root)])
        validation = subprocess.run(
            commands[1],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            cwd=self.directory,
        )
        self.assertEqual(validation.returncode, 0, validation.stderr)
        self.assertIn("Validated 2 configurations", validation.stdout)
        self.assertNotIn("do not copy", (root / "manifest.json").read_text())

    # Reject option combinations before creating output or executing any native command.
    def test_invalid_options(self):
        cases = [
            ("first-touch", "--duration", "30"),
            ("thread", "--sizes", "4KiB"),
            ("allocation", "--linux-cpu", "0"),
            ("handoff", "--counts", "1"),
            ("mutex", "--counts", "1,1"),
            ("network", "--sizes", "4096B,4KiB"),
            ("first-touch", "--region-sizes", "4KiB"),
            ("network", "--duration", "nan"),
            ("network", "--repetitions", "0"),
        ]
        for suite, *extra in cases:
            with self.subTest(suite=suite, extra=extra), self.assertRaises(ValueError):
                self.options(suite, *extra)

    # Report warnings and pre-parity network staging must not silently enter comparison charts.
    def test_network_warnings_and_submission_parity(self):
        root, manifest = self.bundle("network")
        entry = manifest["configurations"][0]
        path = root / (entry["name"] + ".json")
        report = json.loads(path.read_text())
        report["results"][0]["warnings"] = ["measurement warning"]
        path.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "warnings require review"):
            runner.validate_bundle(root)
        report["results"][0]["warnings"] = []
        report["results"][0]["server_after"]["get_response_contiguous_buffer"] = False
        path.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "submission parity"):
            runner.validate_bundle(root)

    # Completion commands must round-trip through a shell even for deliberately awkward paths.
    def test_followup_commands_quote_actual_paths(self):
        root = self.directory / "result with 'quotes' and $variables"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            cli.followup_commands(root)
        commands = [
            shlex.split(line.strip())
            for line in output.getvalue().splitlines()
            if line.startswith("  ")
        ]
        self.assertEqual(
            commands,
            [
                [str(cli.WRAPPER), command, "--input", str(root)]
                for command in ("plot", "validate")
            ],
        )

    # Missing reports, wrong platforms, and mismatched plans must never become complete charts.
    def test_incomplete_or_mismatched_bundle_rejected(self):
        root, manifest = self.bundle("first-touch")
        path = root / (manifest["configurations"][0]["name"] + ".json")
        report = json.loads(path.read_text())
        report["server_run"]["environment"]["os"] = "Windows"
        path.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "target is not linux"):
            runner.validate_bundle(root)
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            runner.validate_bundle(root)
        manifest["completed"].pop()
        runner.save_manifest(root, manifest)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            runner.validate_bundle(root)
        manifest["completed"].append("raw/../../outside")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            runner.validate_bundle(root)

    # A nullable short-pass CPU cost remains unavailable, never a zero value invented by the CLI.
    def test_unavailable_first_touch_cpu_cost_and_faults(self):
        root, manifest = self.bundle("first-touch")
        for entry in manifest["configurations"]:
            path = root / (entry["name"] + ".json")
            report = json.loads(path.read_text())
            report["results"][0]["reference_cycles_per_operation"] = None
            report["results"][0]["observed_page_faults"]["total"] = 123456
            path.write_text(json.dumps(report))
        runner.validate_bundle(root)

    # Save the first result before failing the second invocation, and forbid plotting the remainder.
    def test_collection_preserves_partial_failure_and_interrupt(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                options = self.options(
                    "first-touch", "--region-sizes", "256MiB", "--repetitions", "2"
                )
                entries = configurations(options)
                root = self.directory / str(interrupted)
                build = self.directory / f"build-{interrupted}"
                build.mkdir()
                executable = build / "winlin"
                executable.write_text("test-only executable")
                executable.chmod(0o755)
                targets = {}
                for system in plot.SYSTEMS:
                    target = self.directory / f"{system}.json"
                    target.write_text('{"private": "do not copy pairing credentials"}')
                    targets[system] = target
                calls = []

                # Bind each subtest's state because the callback closes over loop variables.
                def invoke(
                    command,
                    log,
                    calls=calls,
                    interrupted=interrupted,
                    entries=entries,
                    options=options,
                ):
                    calls.append(command)
                    if len(calls) == 2:
                        if interrupted:
                            raise KeyboardInterrupt
                        return 7
                    path = Path(command[command.index("--output") + 1])
                    path.write_text(json.dumps(make_report(entries[0], options)))
                    return 0

                error = KeyboardInterrupt if interrupted else RuntimeError
                with (
                    patch("runner.invoke", side_effect=invoke),
                    contextlib.redirect_stdout(io.StringIO()),
                    self.assertRaises(error),
                ):
                    runner.collect(root, options, targets, build)
                manifest = json.loads((root / "manifest.json").read_text())
                self.assertEqual(
                    manifest["status"], "interrupted" if interrupted else "failed"
                )
                self.assertEqual(manifest["completed"], [entries[0]["name"]])
                self.assertTrue((root / (entries[0]["name"] + ".json")).is_file())
                self.assertNotIn("do not copy", (root / "manifest.json").read_text())
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    runner.render_bundle(root)
                with self.assertRaises(FileExistsError):
                    runner.collect(root, options, targets, build)

    # Termination is forwarded to the owned client, and cleanup is awaited before returning.
    def test_termination_waits_for_client(self):
        process = unittest.mock.Mock()
        process.wait.side_effect = [KeyboardInterrupt, 0]
        process.poll.return_value = None
        with (
            patch("runner.subprocess.Popen", return_value=process),
            self.assertRaises(KeyboardInterrupt),
        ):
            runner.invoke(["test-client"], io.StringIO())
        process.send_signal.assert_called_once_with(signal.SIGINT)
        self.assertEqual(process.wait.call_count, 2)

    # Persisted invocation settings cannot silently diverge from the declared matrix.
    def test_manifest_plan_tampering_rejected(self):
        root, manifest = self.bundle("allocation")
        manifest["configurations"][0]["settings"]["memory_touch"] = "pages"
        runner.save_manifest(root, manifest)
        with self.assertRaisesRegex(ValueError, "do not match"):
            runner.validate_bundle(root)


if __name__ == "__main__":
    unittest.main()
