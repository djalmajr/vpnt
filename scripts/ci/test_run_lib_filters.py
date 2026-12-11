#!/usr/bin/env python3
"""Exercise the shared library filter runner with a fake cargo."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("run_lib_filters.py")

# A fake cargo: it appends its argv to a log file and answers from a JSON
# config. `--list <filter>` prints the configured listing; a run of a filter
# in `fail_filters` exits with `fail_exit`.
FAKE_CARGO = '''\
#!/usr/bin/env python3
import json, os, sys

config = json.load(open(os.environ["FAKE_CARGO_CONFIG"], encoding="utf-8"))
argv = sys.argv[1:]
with open(config["log"], "a", encoding="utf-8") as log:
    log.write(" ".join(argv) + "\\n")
if "--list" in argv:
    wanted = argv[argv.index("--list") + 1]
    for name in config.get("listings", {}).get(wanted, []):
        print(name + ": test")
    sys.exit(config.get("list_exit", 0))
if any(failing in argv for failing in config.get("fail_filters", [])):
    sys.exit(config.get("fail_exit", 1))
sys.exit(0)
'''


class RunLibFiltersTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.cargo = self.dir / "fake-cargo"
        self.cargo.write_text(FAKE_CARGO, encoding="utf-8")
        self.cargo.chmod(0o755)
        self.config = self.dir / "fake-cargo.json"
        self.log = self.dir / "calls.log"
        self.configure()

    def configure(self, **values):
        values.setdefault("log", str(self.log))
        self.config.write_text(json.dumps(values), encoding="utf-8")

    def run_runner(self, *args):
        env = dict(os.environ, VPNT_CI_CARGO=str(self.cargo),
                   FAKE_CARGO_CONFIG=str(self.config))
        return subprocess.run(
            [sys.executable, str(SCRIPT)] + list(args),
            capture_output=True, text=True, env=env,
        )

    def calls(self):
        if not self.log.exists():
            return []
        return [line.split(" ") for line in
                self.log.read_text(encoding="utf-8").splitlines()]

    def runs(self, calls):
        return [call for call in calls if "--list" not in call]

    def test_matched_filters_run_individually(self):
        self.configure(listings={"alpha": ["alpha::a"],
                                  "beta::gamma": ["beta::gamma::b"]})
        result = self.run_runner("--features", "all", "alpha", "beta::gamma")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            ["+1.99.0", "test", "--locked", "--all-features", "--lib",
             "--", "--list", "alpha"],
            ["+1.99.0", "test", "--locked", "--all-features", "--lib", "alpha"],
            ["+1.99.0", "test", "--locked", "--all-features", "--lib",
             "--", "--list", "beta::gamma"],
            ["+1.99.0", "test", "--locked", "--all-features", "--lib",
             "beta::gamma"],
        ])
        self.assertIn(
            "+ " + str(self.cargo) + " +1.99.0 test --locked --all-features"
            " --lib -- --list alpha", result.stdout)

    def test_unmatched_filter_triggers_one_whole_lib_run(self):
        self.configure(listings={"alpha": ["alpha::a"]})
        result = self.run_runner("--features", "all", "alpha", "missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.runs(self.calls()), [
            ["+1.99.0", "test", "--locked", "--all-features", "--lib", "alpha"],
            ["+1.99.0", "test", "--locked", "--all-features", "--lib"],
        ])
        self.assertEqual(result.stdout.count("filter matched no tests:"), 1)
        self.assertIn("filter matched no tests: missing", result.stdout)

    def test_full_runs_only_the_whole_lib(self):
        self.configure()
        result = self.run_runner("--features", "all", "--full", "alpha")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            ["+1.99.0", "test", "--locked", "--all-features", "--lib"],
        ])

    def test_no_filters_runs_only_the_whole_lib(self):
        self.configure()
        result = self.run_runner("--features", "all")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            ["+1.99.0", "test", "--locked", "--all-features", "--lib"],
        ])

    def test_invalid_filter_exits_2_without_calling_cargo(self):
        result = self.run_runner("--features", "all", "good", "Bad", "bad::")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Bad", result.stderr)
        self.assertIn("bad::", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_failing_cargo_stops_with_its_exit_code(self):
        self.configure(listings={"alpha": ["alpha::a"], "beta": ["beta::b"]},
                       fail_filters=["alpha"], fail_exit=7)
        result = self.run_runner("--features", "all", "alpha", "beta")
        self.assertEqual(result.returncode, 7)
        calls = self.calls()
        self.assertEqual(calls[-1], ["+1.99.0", "test", "--locked",
                                     "--all-features", "--lib", "alpha"])
        self.assertFalse(any("beta" in " ".join(call) for call in calls))

    def test_failing_listing_stops_with_its_exit_code(self):
        self.configure(listings={"alpha": ["alpha::a"]}, list_exit=5)
        result = self.run_runner("--features", "all", "alpha", "beta")
        self.assertEqual(result.returncode, 5)
        self.assertEqual(self.calls(), [
            ["+1.99.0", "test", "--locked", "--all-features", "--lib",
             "--", "--list", "alpha"],
        ])

    def test_features_none_uses_no_default_features(self):
        self.configure(listings={"alpha": ["alpha::a"]})
        result = self.run_runner("--features", "none", "alpha")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("--no-default-features", call)
            self.assertNotIn("--all-features", call)


if __name__ == "__main__":
    unittest.main()
