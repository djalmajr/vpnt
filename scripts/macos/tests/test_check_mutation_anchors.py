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
            path = root / "scripts" / "macos" / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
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

    def test_a_program_started_without_subprocess_is_a_failure(self):
        text = campaign_source(
            [mutation("alpha-off", "alpha = 1;", "alpha = 2;")],
            extra='        import os; os.system("touch " + str(ROOT / "marker"))',
        )
        root = self.make_fixture({"check-real.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-real.py: anchor changed: \"program executed", result.stdout)

    def test_a_defect_that_changes_nothing_is_a_failure(self):
        text = campaign_source([
            mutation("alpha-off", "alpha = 1;", "alpha = 2;"),
            '        ("gamma-off", "src/app.rs", lambda s: s.replace("gamma = 3;", "x"), "some-test"),',
        ])
        root = self.make_fixture({"check-same.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-same.py: gamma-off: the defect changes nothing", result.stdout)
        self.assertIn("check-same.py: checked (1 defects)", result.stdout)

    def test_a_campaign_goes_on_after_a_defect_that_changes_nothing(self):
        """Also when the campaign itself would stop there."""
        text = campaign_source([
            mutation("alpha-off", "alpha = 1;", "alpha = 1;"),
            mutation("beta-off", "missing = 2;", "x"),
            mutation("beta-on", "beta = 2;", "beta = 3;"),
        ]).replace(
            "                path.write_text(mutate(original))\n",
            "                mutated = mutate(original)\n"
            "                if mutated == original:\n"
            "                    raise RuntimeError('unchanged mutation')\n"
            "                path.write_text(mutated)\n",
        )
        root = self.make_fixture({"check-guard.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-guard.py: alpha-off: the defect changes nothing: ('alpha = 1;', 'alpha = 1;')", result.stdout)
        self.assertIn("check-guard.py: beta-off: anchor changed: 'missing = 2;'", result.stdout)
        self.assertIn("check-guard.py: checked (1 defects)", result.stdout)
        self.assertNotIn("stopped at", result.stdout)

    def test_a_campaign_that_stops_says_so(self):
        text = campaign_source([
            mutation("alpha-off", "alpha = 1;", "x"),
            '        ("odd", "src/app.rs", lambda s: 1 / 0, "some-test"),',
            mutation("beta-off", "beta = 2;", "x"),
        ])
        root = self.make_fixture({"check-stop.py": text})
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-stop.py: checked (1 defects)", result.stdout)
        self.assertIn("check-stop.py: stopped at its last problem", result.stdout)

    def test_two_campaigns_do_not_share_a_module(self):
        shared = (
            "import subprocess\n"
            "def replace(source, before, after):\n"
            "    if source.count(before) != 1:\n"
            "        raise RuntimeError(f\"Changed mutation anchor: {before!r}\")\n"
            "    return source.replace(before, after)\n"
            "def run(copy, label, expected=None):\n"
            "    subprocess.run([\"cargo\", \"test\"], cwd=copy)\n"
            "    return {}\n"
        )
        def campaign(*mutations):
            text = campaign_source(list(mutations)).replace(
                "ROOT = ", "sys.path.insert(0, str(Path(__file__).parent))\nimport shared\nROOT = ", 1)
            return text.replace(": replace(s", ": shared.replace(s").replace("                run(copy", "                shared.run(copy")
        root = self.make_fixture({
            "shared.py": shared,
            "check-first.py": campaign(
                mutation("alpha-off", "alpha = 1;", "x"), mutation("beta-off", "beta = 2;", "y")),
            "check-second.py": campaign(mutation("alpha-off", "alpha = 1;", "x")),
        })
        result = self.run_script(root)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("check-first.py: checked (2 defects)", result.stdout)
        self.assertIn("check-second.py: checked (1 defects)", result.stdout)

    def module_fixture(self, *labels):
        """The utun campaign, with a patch that has only `alpha = 1;`."""
        defects = "".join(
            f"    ({label!r}, 't', [({before!r}, {after!r})], 'x'),\n" for label, before, after in labels)
        root = self.make_fixture({
            "check-utun-handoff.py": "",
            "utun_handoff_mutations.py": f"MUTATIONS = [\n{defects}]\n",
            "patches/strongswan-retain-utun.patch": "+alpha = 1;\n",
        })
        return self.run_script(root)

    IN_ARCHIVE = [
        (label, "only in the archive", "x")
        for label in ("send-before-up", "mtu-up-failure-ignored-up", "mtu-up-failure-ignored-mtu")
    ]

    def test_a_defect_of_the_archive_is_named_and_not_counted(self):
        result = self.module_fixture(("alpha-off", "alpha = 1;", "alpha = 2;"), *self.IN_ARCHIVE)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("check-utun-handoff.py: checked (1 defects)", result.stdout)
        self.assertIn("their text is in the archive: send-before-up", result.stdout)

    def test_a_module_defect_that_does_not_apply_or_changes_nothing_is_a_failure(self):
        for before, after, problem in (
            ("gamma = 3;", "x", "alpha-off: anchor changed: 'gamma = 3;'"),
            ("alpha = 1;", "alpha = 1;", "alpha-off: the defect changes nothing"),
        ):
            with self.subTest(problem):
                result = self.module_fixture(("alpha-off", before, after), *self.IN_ARCHIVE)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(problem, result.stdout)

    def test_an_old_name_in_the_list_of_the_archive_is_a_failure(self):
        result = self.module_fixture(("alpha-off", "alpha = 1;", "x"), *self.IN_ARCHIVE[1:])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("send-before-up: named as a defect of the archive", result.stdout)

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

    def table_fixture(self, module_text, campaign_text,
                      campaign="check-ppp-supervisor-mutations.py",
                      module="ppp_supervisor_mutations.py",
                      source="alpha = 1;\nbeta = 2;\n"):
        return self.make_fixture({
            campaign: campaign_text,
            module: module_text,
        }, source=source)

    TABLE_LOAD = 'TABLE = "ppp_supervisor_mutations.py"\nMUTATIONS = table.MUTATIONS\n'

    TABLE_MODULE = '''def replace(source, before, after):
    if source.count(before) != 1:
        raise RuntimeError(f"Changed mutation anchor: {before!r}")
    return source.replace(before, after)


MUTATIONS = [
    ("alpha-off", "src/app.rs", lambda s: replace(s, "alpha = 1;", "alpha = 2;")),
    ("beta-off", "src/app.rs", lambda s: replace(s, "beta = 2;", "beta = 3;")),
]
'''

    def test_a_table_campaign_is_checked_without_running_it(self):
        root = self.table_fixture(self.TABLE_MODULE, self.TABLE_LOAD)
        result = self.run_script(root)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("check-ppp-supervisor-mutations.py: checked (2 defects)", result.stdout)
        self.assertIn("checked 1 campaigns, 2 defects", result.stdout)

    def test_a_table_defect_whose_anchor_moved_is_a_failure(self):
        module = self.TABLE_MODULE.replace('"alpha = 1;"', '"gamma = 1;"')
        root = self.table_fixture(module, self.TABLE_LOAD)
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("alpha-off: anchor changed: \"Changed mutation anchor: 'gamma = 1;'\"", result.stdout)
        self.assertIn("check-ppp-supervisor-mutations.py: checked (1 defects)", result.stdout)

    def test_a_table_defect_that_changes_nothing_is_a_failure(self):
        module = self.TABLE_MODULE.replace('"alpha = 2;"', '"alpha = 1;"')
        root = self.table_fixture(module, self.TABLE_LOAD)
        result = self.run_script(root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("check-ppp-supervisor-mutations.py: alpha-off: the defect changes nothing", result.stdout)

    def test_a_table_campaign_with_two_groups_counts_both(self):
        module = '''def replace(source, before, after):
    if source.count(before) != 1:
        raise RuntimeError(f"Changed mutation anchor: {before!r}")
    return source.replace(before, after)


def mutations():
    cases = [("alpha-off", "src/app.rs", lambda s: replace(s, "alpha = 1;", "alpha = 2;"), "t")]
    native = [("beta-off", "src/app.rs", lambda s: replace(s, "beta = 2;", "beta = 3;"))]
    return cases, native
'''
        root = self.table_fixture(module, 'TABLE = "pfkey_mutations.py"\n',
                                  campaign="check-pfkey.py", module="pfkey_mutations.py")
        result = self.run_script(root)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("check-pfkey.py: checked (2 defects)", result.stdout)

    def test_a_campaign_that_does_not_load_its_table_is_a_failure(self):
        for label, campaign in {
            "never named": "# no table import\n",
            "named in a comment": "# ppp_supervisor_mutations.py\n",
            "loaded, with a list of its own": self.TABLE_LOAD + "def main():\n    mutations = []\n",
            "loaded, with a function of its own": self.TABLE_LOAD + "def mutations():\n    return [], []\n",
        }.items():
            with self.subTest(label):
                result = self.run_script(self.table_fixture(self.TABLE_MODULE, campaign))
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("the campaign does not load ppp_supervisor_mutations.py", result.stdout)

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
