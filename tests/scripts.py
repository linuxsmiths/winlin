"""Verify script behavior without installing packages or changing the host."""

import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
MOCK = r"""
import json
import os
from pathlib import Path
import resource
import sys

name = Path(sys.argv[0]).name
arguments = sys.argv[1:]
with open(os.environ["WINLIN_TEST_LOG"], "a") as log:
    log.write(json.dumps([name, *arguments]) + "\n")
if name == "sudo":
    if arguments[:2] == ["-n", "--"]:
        status = int(os.environ.get("WINLIN_TEST_SUDO_EXIT", "0"))
        if status:
            print("simulated sudo permission failure", file=sys.stderr)
            sys.exit(status)
        arguments = arguments[2:]
    os.execvp(arguments[0], arguments)
if name == "cmake":
    if arguments == ["--version"]:
        print("cmake version 3.28.3")
    else:
        sys.exit(int(os.environ.get("WINLIN_TEST_CMAKE_EXIT", "0")))
elif name == "dpkg-query":
    if arguments[-2] == "-f=${Version}":
        print("3.11.3")
    elif os.environ.get("WINLIN_TEST_QUERY_EXIT"):
        print("simulated package database failure", file=sys.stderr)
        sys.exit(int(os.environ["WINLIN_TEST_QUERY_EXIT"]))
    elif (arguments[-1] == os.environ.get("WINLIN_TEST_MISSING")
          and not Path(os.environ["WINLIN_TEST_INSTALLED"]).exists()):
        sys.exit(1)
    else:
        print("installed")
elif name == "apt-get":
    code = int(os.environ.get("WINLIN_TEST_APT_EXIT", "0"))
    if code:
        sys.exit(code)
    if arguments[0] == "install":
        Path(os.environ["WINLIN_TEST_INSTALLED"]).touch()
elif name == "modprobe":
    print("simulated module loader output")
    status = int(os.environ.get("WINLIN_TEST_MODPROBE_EXIT", "0"))
    if status:
        print("simulated module load failure", file=sys.stderr)
        sys.exit(status)
    if not os.environ.get("WINLIN_TEST_TLS_UNAVAILABLE"):
        Path(os.environ["WINLIN_TEST_TLS_READY"]).touch()
elif name in ("winlin", "winlin-server", "winlin-ktls-tests"):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    print(json.dumps({
        "arguments": arguments, "cwd": str(Path.cwd()), "pid": os.getpid(),
        "soft_fd_limit": soft, "hard_fd_limit": hard,
    }))
    sys.exit(int(os.environ.get("WINLIN_TEST_NATIVE_EXIT", "0")))
"""


class Scripts(unittest.TestCase):
    """Intercept package/build tools so script failure paths never mutate the shared host."""

    def setUp(self):
        # Retain actual OS/compiler probes while mocking commands that install packages or build code.
        self.temporary = tempfile.TemporaryDirectory(prefix="winlin-scripts-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.log = self.directory / "calls.jsonl"
        for name in ("cmake", "dpkg-query", "apt-get", "sudo", "modprobe"):
            path = self.bin / name
            path.write_text(f"#!{sys.executable}\n" + MOCK)
            path.chmod(0o755)
        self.env = dict(
            os.environ,
            PATH=f"{self.bin}:{os.environ['PATH']}",
            WINLIN_TEST_LOG=str(self.log),
            WINLIN_TEST_INSTALLED=str(self.directory / "installed"),
            WINLIN_TEST_TLS_READY=str(self.directory / "tls-ready"),
            CMAKE_BUILD_PARALLEL_LEVEL="2",
        )
        # A separate checkout exercises repository-relative defaults without starting real binaries.
        self.checkout = self.directory / "checkout with spaces"
        (self.checkout / "scripts").mkdir(parents=True)
        (self.checkout / "build").mkdir()
        (self.checkout / ".winlin-local").mkdir()
        for script in ("run-client.sh", "run-server.sh", "sweep-https.sh", "ktls-common.sh"):
            shutil.copy2(ROOT / "scripts" / script, self.checkout / "scripts" / script)
        # Probe a fixture-owned marker instead of host kernel state, including on TLS-capable CI.
        with (self.checkout / "scripts/ktls-common.sh").open("a") as helper:
            helper.write('\nwinlin_ktls_available() { [[ -r "$WINLIN_TEST_TLS_READY" ]]; }\n')
        (self.checkout / "tests").mkdir()
        shutil.copy2(ROOT / "tests/ktls.sh", self.checkout / "tests/ktls.sh")
        shutil.copytree(ROOT / "certs", self.checkout / "certs")
        for name in ("winlin", "winlin-server", "winlin-ktls-tests"):
            executable = self.checkout / "build" / name
            executable.write_text(f"#!{sys.executable}\n" + MOCK)
            executable.chmod(0o755)
        for name in ("server.pem", "server.key"):
            (self.checkout / ".winlin-local" / name).write_text("launcher fixture")

    def run_script(self, script, *arguments, expected=0, fd_limits=None, **environment):
        """Run from outside the repository to catch accidental working-directory assumptions."""
        root = self.checkout if script in ("run-client.sh", "run-server.sh", "sweep-https.sh") else ROOT
        path = self.checkout / "tests/ktls.sh" if script == "ktls.sh" else root / "scripts" / script
        result = subprocess.run(
            ["bash", str(path), *arguments],
            cwd=self.directory,
            env=dict(self.env, **environment),
            text=True,
            capture_output=True,
            timeout=10,
            # Limit only this single-threaded test's child, never the test runner or shared host.
            preexec_fn=(lambda: resource.setrlimit(resource.RLIMIT_NOFILE, fd_limits))
            if fd_limits else None,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def calls(self, program):
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        calls = []
        for line in lines:
            call = json.loads(line)
            if call[0] == program:
                calls.append(call[1:])
        return calls

    def test_components_and_paths(self):
        for component, client, server in (("client", "ON", "OFF"), ("server", "OFF", "ON"),
                                          ("all", "ON", "ON")):
            with self.subTest(component=component):
                result = self.run_script(
                    "build.sh", component, "--jobs", "3", "--build-dir", "build with spaces",
                )
                configure, build = self.calls("cmake")[-2:]
                self.assertIn(str(ROOT), configure)
                self.assertIn("build with spaces", configure)
                self.assertIn(f"-DWINLIN_BUILD_CLIENT={client}", configure)
                self.assertIn(f"-DWINLIN_BUILD_SERVER={server}", configure)
                self.assertEqual(build, ["--build", "build with spaces", "--parallel", "3"])
                self.assertEqual("Client:" in result.stdout, client == "ON")
                self.assertEqual("Server:" in result.stdout, server == "ON")

    def test_build_defaults_and_invalid_arguments(self):
        self.run_script("build.sh")
        self.assertIn(str(ROOT / "build"), self.calls("cmake")[0])
        before = len(self.calls("cmake"))
        for arguments in (("other",), ("client", "--jobs", "0"), ("--build-dir",),
                          ("--jobs", "-2"), ("--unexpected",), ("--jobs", "abc")):
            with self.subTest(arguments=arguments):
                self.run_script("build.sh", *arguments, expected=2)
        self.assertEqual(len(self.calls("cmake")), before)

    def test_default_build_supports_allocator_selection(self):
        """Ordinary builds must reset legacy cache choices that prevent allocator selection."""
        self.run_script("build.sh", "server")
        configure = self.calls("cmake")[0]
        self.assertIn("-DWINLIN_ALLOCATION_TCMALLOC=ON", configure)
        self.assertIn("-DWINLIN_USE_TCMALLOC=OFF", configure)

    def test_configure_failure_stops_build(self):
        result = self.run_script("build.sh", "server", expected=23, WINLIN_TEST_CMAKE_EXIT="23")
        self.assertIn("FATAL:", result.stderr)
        self.assertEqual(len(self.calls("cmake")), 1)

    def test_prep_check_never_installs(self):
        self.run_script("prep.sh", "--check")
        result = self.run_script(
            "prep.sh", "--check", expected=1, WINLIN_TEST_MISSING="nlohmann-json3-dev",
        )
        self.assertIn("nlohmann-json3-dev", result.stderr)
        self.assertFalse(self.calls("apt-get"))
        self.assertFalse(self.calls("sudo"))

    def test_prep_does_not_require_process_tcmalloc(self):
        """The build fetches its own isolated allocator rather than a process replacement."""
        self.run_script("prep.sh", "--check", WINLIN_TEST_MISSING="libgoogle-perftools-dev")
        self.assertFalse(self.calls("apt-get"))

    def test_prep_installs_only_missing_packages_and_is_idempotent(self):
        environment = {"WINLIN_TEST_MISSING": "nlohmann-json3-dev"}
        self.run_script("prep.sh", **environment)
        self.assertEqual(self.calls("apt-get"), [
            ["update"], ["install", "-y", "--no-install-recommends", "nlohmann-json3-dev"],
        ])
        self.run_script("prep.sh", **environment)
        self.assertEqual(len(self.calls("apt-get")), 2)

    def test_prep_failure_propagates(self):
        result = self.run_script(
            "prep.sh", expected=42, WINLIN_TEST_MISSING="nlohmann-json3-dev",
            WINLIN_TEST_APT_EXIT="42",
        )
        self.assertIn("FATAL:", result.stderr)
        self.assertEqual(self.calls("apt-get"), [["update"]])

    def test_prep_query_failure_does_not_install(self):
        result = self.run_script("prep.sh", expected=42, WINLIN_TEST_QUERY_EXIT="42")
        self.assertIn("FATAL:", result.stderr)
        self.assertIn("simulated package database failure", result.stderr)
        self.assertFalse(self.calls("apt-get"))

    def test_client_launcher_defaults_and_argument_boundaries(self):
        """Forward menu startup and opaque client arguments without changing the caller's directory."""
        interactive = self.run_script("run-client.sh")
        self.assertEqual(json.loads(interactive.stdout)["arguments"], [])
        result = self.run_script(
            "run-client.sh", "--", "run", "--target", "target with spaces.json", "--output", "",
        )
        invocation = json.loads(result.stdout)
        self.assertEqual(
            invocation["arguments"],
            ["run", "--target", "target with spaces.json", "--output", ""],
        )
        self.assertEqual(invocation["cwd"], str(self.directory))

    def test_server_launcher_defaults_and_overrides(self):
        """Reuse state files and allow individual overrides without duplicating native options."""
        result = self.run_script("run-server.sh", "--bind", "10.0.0.4")
        arguments = json.loads(result.stdout)["arguments"]
        state = self.checkout / ".winlin-local"
        self.assertEqual(arguments, [
            "--cert", str(state / "server.pem"), "--key", str(state / "server.key"),
            "--bind", "10.0.0.4",
        ])
        custom = self.directory / "private state"
        shutil.copytree(state, custom)
        result = self.run_script(
            "run-server.sh", "--state-dir", "private state", "--cert", str(custom / "server.pem"),
        )
        self.assertEqual(json.loads(result.stdout)["arguments"], [
            "--key", "private state/server.key",
            "--cert", str(custom / "server.pem"),
        ])
        result = self.run_script(
            "run-server.sh", "--state-dir", "private state", "--",
            "--cert", str(custom / "server.pem"), "--key", str(custom / "server.key"),
            "--http-port", "39000",
        )
        arguments = json.loads(result.stdout)["arguments"]
        for option in ("--cert", "--key"):
            self.assertEqual(arguments.count(option), 1)
        self.assertEqual(arguments[-2:], ["--http-port", "39000"])

    def test_launcher_custom_build_paths_and_native_exit_codes(self):
        """Locate caller-relative builds with spaces and preserve application failure statuses."""
        custom = self.directory / "custom build"
        shutil.copytree(self.checkout / "build", custom)
        for script in ("run-client.sh", "run-server.sh"):
            with self.subTest(script=script):
                result = self.run_script(
                    script, "--build-dir", "custom build",
                    expected=23, WINLIN_TEST_NATIVE_EXIT="23",
                )
                self.assertIn("arguments", json.loads(result.stdout))

    def test_launcher_preflight_errors_and_help(self):
        """Reject incomplete launch settings before execution while keeping help available."""
        before = len(self.calls("winlin-server"))
        for script in ("run-client.sh", "run-server.sh"):
            with self.subTest(script=script):
                self.run_script(script, "--build-dir", expected=2)
                self.run_script(script, "--build-dir", "missing build", expected=1)
                self.assertIn("Usage:", self.run_script(script, "--help").stdout)
        self.run_script(
            "run-server.sh", "--state-dir", "missing state", "--cert", "missing.pem", expected=1,
        )
        self.run_script("run-server.sh", "--workers", expected=2)
        self.assertEqual(len(self.calls("winlin-server")), before)
        # Native help must not require certificate files.
        result = self.run_script("run-server.sh", "--state-dir", "missing state", "--", "--help")
        self.assertEqual(json.loads(result.stdout)["arguments"], ["--help"])
        self.assertFalse(self.calls("modprobe"))

    def test_server_prepares_kernel_tls_before_launch(self):
        """Load the module once, keep diagnostics off JSON stdout, and avoid sudo prompts."""
        result = self.run_script("run-server.sh")
        self.assertEqual(self.calls("modprobe"), [["tls"]])
        self.assertIn("simulated module loader output", result.stderr)
        self.assertIn("arguments", json.loads(result.stdout))
        if os.geteuid() != 0:
            self.assertEqual(self.calls("sudo"), [["-n", "--", "modprobe", "tls"]])
        programs = [json.loads(line)[0] for line in self.log.read_text().splitlines()]
        self.assertLess(programs.index("modprobe"), programs.index("winlin-server"))
        self.run_script("run-server.sh")
        self.assertEqual(self.calls("modprobe"), [["tls"]])

    def test_server_continues_with_warning_when_module_load_fails(self):
        """Unavailable kTLS must not prevent starting the independent HTTP/OpenSSL controller."""
        for environment, diagnostic in (
            ({"WINLIN_TEST_MODPROBE_EXIT": "1"}, "simulated module load failure"),
            ({"WINLIN_TEST_TLS_UNAVAILABLE": "1"}, "kernel TLS counters remain unavailable"),
        ):
            with self.subTest(environment=environment):
                result = self.run_script("run-server.sh", **environment)
                self.assertIn(diagnostic, result.stderr)
                self.assertIn("continuing with HTTP/ordinary HTTPS", result.stderr)
                self.assertIn("arguments", json.loads(result.stdout))

    @unittest.skipIf(os.geteuid() == 0, "root does not use sudo to load the module")
    def test_module_preparation_does_not_prompt_for_sudo(self):
        """A denied noninteractive elevation must warn rather than hang or hide the failure."""
        result = self.run_script("run-server.sh", WINLIN_TEST_SUDO_EXIT="1")
        self.assertIn("simulated sudo permission failure", result.stderr)
        self.assertIn("run sudo modprobe tls", result.stderr)
        self.assertIn("continuing with HTTP/ordinary HTTPS", result.stderr)
        self.assertFalse(self.calls("modprobe"))
        self.assertIn("arguments", json.loads(result.stdout))

    def test_ktls_wrapper_prepares_module_and_preserves_native_status(self):
        """Exercise the CTest entry point, including unavailable and genuine failure statuses."""
        binary = self.checkout / "build/winlin-ktls-tests"
        result = self.run_script("ktls.sh", str(binary))
        self.assertEqual(self.calls("modprobe"), [["tls"]])
        self.assertIn("arguments", json.loads(result.stdout))
        Path(self.env["WINLIN_TEST_TLS_READY"]).unlink()
        result = self.run_script(
            "ktls.sh", str(binary), expected=77,
            WINLIN_TEST_MODPROBE_EXIT="1", WINLIN_TEST_NATIVE_EXIT="77",
        )
        self.assertIn("module preparation failed", result.stderr)
        self.assertIn("simulated module load failure", result.stderr)
        self.run_script("ktls.sh", str(binary), expected=1, WINLIN_TEST_NATIVE_EXIT="1")
        self.run_script("ktls.sh", expected=2)

    def test_launchers_replace_shell_process(self):
        """Keep the caller-visible PID so signals reach the real foreground application."""
        for script in ("run-client.sh", "run-server.sh"):
            with self.subTest(script=script):
                process = subprocess.Popen(
                    ["bash", str(self.checkout / "scripts" / script)],
                    cwd=self.directory, env=self.env, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True,
                )
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertEqual(json.loads(stdout)["pid"], process.pid)

    def test_launchers_raise_soft_fd_limit_without_lowering_hard_limit(self):
        """Verify the actual limits inherited by each application, not just a shell command string."""
        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        for script in ("run-client.sh", "run-server.sh"):
            with self.subTest(script=script):
                result = self.run_script(script, fd_limits=(1024, hard))
                invocation = json.loads(result.stdout)
                self.assertEqual(invocation["soft_fd_limit"], 524288)
                self.assertEqual(invocation["hard_fd_limit"], hard)
                if hard == resource.RLIM_INFINITY or hard > 524288:
                    result = self.run_script(script, fd_limits=(524289, hard))
                    self.assertEqual(json.loads(result.stdout)["soft_fd_limit"], 524289)

    def test_server_launcher_public_identity(self):
        """A fresh checkout needs no manual TLS setup or server state files."""
        state = self.directory / "fresh state"
        result = self.run_script("run-server.sh", "--state-dir", str(state))
        arguments = json.loads(result.stdout)["arguments"]
        self.assertEqual(arguments[:4], [
            "--cert", str(self.checkout / "certs/benchmark/server.pem"),
            "--key", str(self.checkout / "certs/benchmark/server.key"),
        ])
        self.assertIn("PUBLIC benchmark certificate", result.stderr)
        self.assertFalse(state.exists())

    def test_server_launcher_does_not_replace_partial_custom_identity(self):
        """A missing custom key must fail instead of switching an existing endpoint to public TLS."""
        key = self.checkout / ".winlin-local/server.key"
        key.unlink()
        result = self.run_script("run-server.sh", expected=1)
        self.assertIn(str(key), result.stderr)
        self.assertFalse(self.calls("winlin-server"))

    def test_launchers_reject_insufficient_hard_fd_limit(self):
        """Fail before execution when the process cannot reach 512K; help remains accessible."""
        for script, binary in (("run-client.sh", "winlin"), ("run-server.sh", "winlin-server")):
            with self.subTest(script=script):
                before = len(self.calls(binary))
                result = self.run_script(script, fd_limits=(1024, 4096), expected=1)
                self.assertIn("FATAL:", result.stderr)
                self.assertIn("524288", result.stderr)
                self.assertIn("hard=4096", result.stderr)
                self.assertIn("Raise the hard nofile limit", result.stderr)
                self.assertEqual(len(self.calls(binary)), before)
                self.run_script(script, "--", "--help", fd_limits=(1024, 4096))

    def test_https_sweep_matrix(self):
        """Verify all workload combinations, baseline/load order, defaults and quoted paths."""
        linux = self.directory / "linux target.json"
        windows = self.directory / "windows target.json"
        linux.write_text("{}")
        windows.write_text("{}")
        result = self.run_script(
            "sweep-https.sh", "--linux-target", str(linux), "--windows-target", str(windows),
        )
        calls = self.calls("winlin")
        self.assertEqual(len(calls), 80)
        index = 0
        for size in ("256B", "512B", "1KiB", "4KiB", "8KiB", "16KiB", "64KiB",
                     "256KiB", "1MiB", "4MiB"):
            for method in ("get", "put"):
                for phase, connections, workers, target in (
                    ("baseline", "1", "1", linux), ("baseline", "1", "1", windows),
                    ("load", "1024", "32", linux), ("load", "1024", "32", windows),
                ):
                    arguments = calls[index]
                    index += 1
                    self.assertEqual(arguments[0], "run")
                    options = dict(zip(arguments[1::2], arguments[2::2]))
                    self.assertEqual(options, {
                        "--target": str(target), "--tls": "on",
                        "--cipher": "TLS_AES_128_GCM_SHA256", "--server-workers": "32",
                        "--workers": workers, "--connections": connections, "--method": method,
                        "--get-response-data": "copy", "--get-size": size, "--put-size": size,
                        "--duration": "30", "--requests": "0", "--repetitions": "3",
                        "--timeout": "10",
                    })
                    os_name = "Linux" if target == linux else "Windows"
                    self.assertIn(
                        f"{os_name} | {method.upper()} | size={size} | {phase} | "
                        f"connections={connections} | client workers={workers}", result.stdout,
                    )

    def test_https_sweep_errors_and_overrides(self):
        """Stop on native failure, propagate its status, and reject invalid options before I/O."""
        target = self.directory / "target.json"
        target.write_text("{}")
        result = self.run_script(
            "sweep-https.sh", "--linux-target", str(target), "--windows-target", str(target),
            "--repetitions", "5", "--duration", "1",
            "--build-dir", str(self.checkout / "build"),
            expected=23, WINLIN_TEST_NATIVE_EXIT="23",
        )
        self.assertEqual(len(self.calls("winlin")), 1)
        self.assertIn("sweep incomplete", result.stderr)
        arguments = self.calls("winlin")[0]
        self.assertEqual(arguments[arguments.index("--repetitions") + 1], "5")
        self.assertEqual(arguments[arguments.index("--duration") + 1], "1")
        for arguments in ((), ("--repetitions", "0"), ("--duration", "abc"),
                          ("--linux-target",), ("--unexpected",)):
            self.run_script("sweep-https.sh", *arguments, expected=2)
        self.assertEqual(len(self.calls("winlin")), 1)
        self.assertIn("Usage:", self.run_script("sweep-https.sh", "--help").stdout)


if __name__ == "__main__":
    unittest.main()
