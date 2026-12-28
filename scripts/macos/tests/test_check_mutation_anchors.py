#!/usr/bin/env python3
"""Tests for check_mutation_anchors.py with small fixture campaigns.

Each fixture is a small git repository with one or two check-*.py
campaigns. The script under test is run as a subprocess against the
fixture root, exactly as it runs against the real repository.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "check_mutation_anchors.py"


def campaign_source(mutations, extra=""):
    body = "\n".join(mutations)
    return f'''#!/usr/bin/env python3
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "output/fixtures/test"


def replace(source, before, after):
    if source.count(before) != 1:
        raise RuntimeError(f"Changed mutation anchor: {{before!r}}")
    return source.replace(before, after)


def run(copy, label, expected=None):
    subprocess.run(["cargo", "test"], cwd=copy, capture_output=True)
    return {{}}


def main():
    if sys.platform != "darwin":
        raise SystemExit("macOS only")
    REPORTS.mkdir(parents=True, exist_ok=True)
    mutations = [
{body}
    ]
    with tempfile.TemporaryDirectory(dir=REPORTS) as temporary:
        copy = Path(temporary)
        shutil.copytree(ROOT / "src", copy / "src")
{extra}
        for label, file, mutate, expected in mutations:
            path = copy / file
            original = path.read_text()
            try:
                path.write_text(mutate(original))
                run(copy, label, expected)
            finally:
                path.write_text(original)
'''


def mutation(label, before, after):
    return (
        f'        ("{label}", "src/app.rs", '
        f'lambda s: replace(s, {before!r}, {after!r}), "some-test"),'
    )


class AnchorTests(unittest.TestCase):
    def make_fixture(self, campaigns, source="alpha = 1;\nbeta = 2;\n"):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "repo"
        (root / "scripts" / "macos").mkdir(parents=True)
        (root / "src").mkdir(parents=True)
        (root / "src" / "app.rs").write_text(source)
        for name, text in campaigns.items():
            (root / "scripts" / "macos" / name).write_text(text)
        env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(root),
        }
        def git(*args):
            subprocess.run(
                ["git", "-C", str(root), *args],
                check=True, capture_output=True, text=True, env=env,
            )
        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Test")
        git("add", "-A")
        git("commit", "-qm", "fixture")
        return root

    def run_script(self, root):
        parent = root.parent / "temp"
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(root), str(parent)],
            capture_output=True, text=True, timeout=60,
        )
        return result

    def test_all_apply(self):
        text = campaign_source([
            mutation("alpha-off", "alpha = 1;", "alpha = 2;"),
            mutation("beta-off", "beta = 2;", "beta = 3;"),
        ])
        root = self.make_fixture({"check-ok.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("check-ok.py: checked (2 defects)", result.stdout)
        self.assertIn("checked 1 campaigns, 2 defects", result.stdout)

    def test_one_piece_changed(self):
        text = campaign_source([
            mutation("alpha-off", "alpha = 1;", "alpha = 2;"),
            mutation("gamma-off", "gamma = 3;", "gamma = 4;"),
        ])
        root = self.make_fixture({"check-bad.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-bad.py", result.stdout)
        self.assertIn("gamma = 3;", result.stdout)
        self.assertIn("check-bad.py: checked (1 defects)", result.stdout)

    def test_program_executed_is_a_failure(self):
        text = campaign_source(
            [mutation("alpha-off", "alpha = 1;", "alpha = 2;")],
            extra='        subprocess.run(["echo", "hello"])',
        )
        root = self.make_fixture({"check-real.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-real.py", result.stdout)
        self.assertIn("program executed", result.stdout)

    def test_campaign_not_named_is_a_failure(self):
        text = campaign_source([]).replace(
            '    REPORTS.mkdir(parents=True, exist_ok=True)',
            '    raise SystemExit("needs a pinned archive")',
        )
        root = self.make_fixture({"check-unnamed.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-unnamed.py", result.stdout)
        self.assertNotIn("check-unnamed.py: not checked", result.stdout)

    def test_zero_defects_is_a_failure(self):
        root = self.make_fixture({"check-empty.py": campaign_source([])})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-empty.py: no defects applied", result.stdout)

    def test_two_problems_in_two_campaigns_are_both_reported(self):
        first = campaign_source([mutation("alpha-off", "missing-one = 1;", "x")])
        second = campaign_source([mutation("beta-off", "missing-two = 2;", "y")])
        root = self.make_fixture({"check-first.py": first, "check-second.py": second})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("missing-one = 1;", result.stdout)
        self.assertIn("missing-two = 2;", result.stdout)
        self.assertIn("check-first.py", result.stdout)
        self.assertIn("check-second.py", result.stdout)


if __name__ == "__main__":
    unittest.main()
