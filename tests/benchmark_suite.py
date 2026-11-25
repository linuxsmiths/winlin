"""CTest entry point for standard-library orchestration tests and optional chart regressions."""

import importlib.util
import os
import sys
import unittest
from pathlib import Path


# Discover private module tests without making Python scripts a separate user-facing interface.
def main():
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts" / "benchmark"))
    sys.path.insert(0, str(root / "tests" / "benchmark"))
    os.environ.setdefault("MPLBACKEND", "Agg")
    tests = unittest.TestSuite()
    loader = unittest.TestLoader()
    patterns = ["test_runner.py", "test_plot_local*.py"]
    if importlib.util.find_spec("matplotlib") is not None:
        patterns.extend(["test_plot.py", "test_plot_sweep.py"])
    else:
        print(
            "Matplotlib unavailable: chart-rendering tests skipped; CLI and validators still tested.",
            file=sys.stderr,
        )
    for pattern in patterns:
        tests.addTests(
            loader.discover(str(root / "tests" / "benchmark"), pattern=pattern)
        )
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
