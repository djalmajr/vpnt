#!/usr/bin/env python3
"""Tests for scripts/ci/oracle_pass.py against real temporary git repos.

The full path runs through the command line: ``run`` -> ``record`` ->
``lookup`` with GITHUB_OUTPUT and GITHUB_STEP_SUMMARY in files. Only the
age boundary at exactly 14 days uses the module function directly, so a
one-second race cannot hide it.
"""
import datetime
import importlib.util
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
ORACLE_PASS = Path(__file__).with_name("oracle_pass.py")
WORKFLOW = ROOT / ".github" / "workflows" / "check-ready-oracles.yml"

spec = importlib.util.spec_from_file_location("oracle_pass", ORACLE_PASS)
oracle_pass = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle_pass)

BASE_ENV = {
    "ImageOS": "macos-15",
    "ImageVersion": "15.6",
    "RUNNER_ARCH": "arm64",
    "GITHUB_REPOSITORY": "djalmajr/vpnt",
    "GITHUB_RUN_ATTEMPT": "1",
}

FAKE_ORACLE = "#!/usr/bin/env python3\nprint('fake oracle ok')\n"
BROKER_ORACLE = """#!/usr/bin/env python3
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / 'output/fixtures/broker-oracles'
print('fake oracle ok')
path = Path('output/fixtures/broker-oracles')
path.mkdir(parents=True, exist_ok=True)
(path / 'receipt.json').write_text(json.dumps({
    'sourceSha256': {'src/a.txt': 'deadbeef'},
    'baseline-broker': {'exit': 0, 'command': ['cargo']},
    'mutant-x': {'exit': 101, 'command': ['cargo']},
}) + '\\n')
"""


def setUpModule():
    (ROOT / ".tmp").mkdir(exist_ok=True)


def git(repo, *args, env=None):
    result = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True,
        env=env if env is not None else os.environ.copy())
    if result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {result.stderr}")
    return result.stdout.strip()


def write(repo, relative, content):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def make_repo():
    tmp = tempfile.TemporaryDirectory(dir=ROOT / ".tmp")
    repo = Path(tmp.name) / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "Test")
    write(repo, "src/a.txt", "hello\n")
    write(repo, "docs/guide.md", "# Guide\n")
    write(repo, "docs2/keep.txt", "docs2\n")
    write(repo, "src/docs/nested.txt", "nested\n")
    for command in sum(oracle_pass.EXPECTED_COMMANDS.values(), []):
        script = command.rsplit(" ", 1)[1]
        write(repo, script,
              BROKER_ORACLE if script.endswith("check-broker.py")
              else FAKE_ORACLE)
    write(repo, "fake-signal.py",
          "import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "initial")
    return tmp, repo


def env_for(repo, output, summary, **overrides):
    env = dict(os.environ)
    env.update(BASE_ENV)
    env["GITHUB_OUTPUT"] = str(output)
    env["GITHUB_STEP_SUMMARY"] = str(summary)
    env["ORACLE_PR_SHA"] = git(repo, "rev-parse", "HEAD")
    env["ORACLE_RUN_URL"] = (
        "https://github.com/djalmajr/vpnt/actions/runs/12345")
    env.pop("ORACLE_CI_FULL", None)
    env.pop("ORACLE_JOURNAL", None)
    for name, value in overrides.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    return env


def run_cli(repo, env, *args):
    return subprocess.run(
        [sys.executable, str(ORACLE_PASS), *args], cwd=repo,
        capture_output=True, text=True, env=env)


def key_for(repo, env):
    result = run_cli(repo, env, "key", "--group", "installation")
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def run_oracles(repo, env, group, journal):
    env = dict(env)
    env["ORACLE_JOURNAL"] = str(journal)
    for command in oracle_pass.EXPECTED_COMMANDS[group]:
        result = run_cli(repo, env, "run", "--group", group, "--",
                         *command.split())
        assert result.returncode == 0, (command, result.stdout, result.stderr)
        assert "fake oracle ok" in result.stdout, command
    return env


def make_record(repo, env, group="installation", scratch=None):
    # Journal and record live outside the repo: a later commit in the
    # fixture must not stage them into the tree under test.
    scratch = scratch or Path(repo).parent
    journal = scratch / "journal.jsonl"
    run_oracles(repo, env, group, journal)
    record = scratch / "cache" / "record.json"
    result = run_cli(repo, env, "record", "--group", group,
                     "--journal", str(journal), "--record-out", str(record))
    assert result.returncode == 0, (result.stdout, result.stderr)
    return record


def lookup(repo, env, group, record):
    return run_cli(repo, env, "lookup", "--group", group,
                   "--record", str(record))


class OraclePassTests(unittest.TestCase):
    def setUp(self):
        self.tmp, self.repo = make_repo()
        # Outside the repo: commit_change stages everything in the repo,
        # and GITHUB_OUTPUT must not become part of the tree under test.
        self.output = Path(self.tmp.name) / "github-output.txt"
        self.summary = Path(self.tmp.name) / "summary.txt"
        self.env = env_for(self.repo, self.output, self.summary)

    def tearDown(self):
        self.tmp.cleanup()

    def commit_change(self, relative, content, message="change"):
        write(self.repo, relative, content)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", message)

    def test_key_is_stable_across_docs_only_changes(self):
        before = key_for(self.repo, self.env)
        self.commit_change("docs/guide.md", "# Guide, revised\n")
        write(self.repo, "docs/new-page.md", "new\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "docs only")
        self.assertEqual(key_for(self.repo, self.env), before)

    def test_key_changes_for_each_content_change_outside_docs(self):
        before = key_for(self.repo, self.env)
        cases = [
            ("one byte in src", lambda: self.commit_change(
                "src/a.txt", "hellp\n")),
            ("new file outside docs", lambda: self.commit_change(
                "fresh.txt", "new\n")),
            ("docs2 directory", lambda: self.commit_change(
                "docs2/keep.txt", "changed\n")),
            ("src/docs directory", lambda: self.commit_change(
                "src/docs/nested.txt", "changed\n")),
        ]
        for name, change in cases:
            with self.subTest(name=name):
                change()
                self.assertNotEqual(key_for(self.repo, self.env), before)
                before = key_for(self.repo, self.env)

    def test_key_changes_when_docs_is_a_file(self):
        tmp, repo = make_repo()
        self.addCleanup(tmp.cleanup)
        # The docs/ directory from make_repo must go for "docs" to be a file.
        import shutil
        shutil.rmtree(repo / "docs")
        write(repo, "docs", "a file, not a directory\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "docs as file")
        env = env_for(repo, Path(tmp.name) / "out.txt",
                      Path(tmp.name) / "sum.txt")
        before = key_for(repo, env)
        self.commit_change_docs_file(repo)
        self.assertNotEqual(key_for(repo, env), before)

    def commit_change_docs_file(self, repo):
        write(repo, "docs", "a different file\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "change docs file")

    def test_key_changes_with_the_record_format(self):
        with mock.patch.dict(os.environ, self.env, clear=True), \
                contextlib.chdir(self.repo):
            first = oracle_pass.compute_key("installation")
            with mock.patch.object(oracle_pass, "FORMAT", "oracle-pass-v2"):
                self.assertNotEqual(first,
                                    oracle_pass.compute_key("installation"))
        self.assertIsNotNone(first)

    def test_key_changes_with_image_arch_and_group(self):
        self.assertNotEqual(
            key_for(self.repo, env_for(self.repo, self.output, self.summary,
                                       ImageVersion="15.7")),
            key_for(self.repo, self.env))
        self.assertNotEqual(
            key_for(self.repo, env_for(self.repo, self.output, self.summary,
                                       RUNNER_ARCH="x86_64")),
            key_for(self.repo, self.env))
        other = run_cli(self.repo, self.env, "key", "--group", "control")
        self.assertEqual(other.returncode, 0)
        self.assertNotEqual(other.stdout.strip(), key_for(self.repo, self.env))

    def test_missing_variable_and_non_repo_give_no_key(self):
        for name in ("ImageOS", "ImageVersion", "RUNNER_ARCH"):
            with self.subTest(missing=name):
                result = run_cli(self.repo,
                                 env_for(self.repo, self.output, self.summary,
                                         **{name: None}),
                                 "key", "--group", "installation")
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("hash=", self.output.read_text()
                                 if self.output.exists() else "")
        outside = Path(tempfile.mkdtemp(dir=ROOT / ".tmp"))
        self.addCleanup(lambda: outside.rmdir())
        # The temp tree lives inside this worktree, so stop git from
        # discovering the outer repository.
        env = {**os.environ, **BASE_ENV,
               "GIT_CEILING_DIRECTORIES": str(outside.parent)}
        result = subprocess.run(
            [sys.executable, str(ORACLE_PASS), "key", "--group",
             "installation"], cwd=outside, capture_output=True, text=True,
            env=env)
        self.assertNotEqual(result.returncode, 0)

    def test_run_journals_only_on_success_and_passes_output_through(self):
        journal = self.repo / "journal.jsonl"
        env = dict(self.env)
        env["ORACLE_JOURNAL"] = str(journal)
        ok = run_cli(self.repo, env, "run", "--group", "installation", "--",
                     "python3", "scripts/macos/check-installation.py")
        self.assertEqual(ok.returncode, 0)
        self.assertIn("fake oracle ok", ok.stdout)
        entries = [json.loads(line) for line in
                   journal.read_text().splitlines()]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["command"],
                         "python3 scripts/macos/check-installation.py")
        self.assertGreaterEqual(entries[0]["duration_seconds"], 0)
        failing = run_cli(self.repo, env, "run", "--group", "installation",
                          "--", "python3", "-c", "raise SystemExit(3)")
        self.assertEqual(failing.returncode, 3)
        self.assertEqual(len(journal.read_text().splitlines()), 1)

    def test_a_journal_that_cannot_be_written_does_not_fail_the_oracle(self):
        for journal in (str(self.repo / "no-such-directory" / "j"), None):
            with self.subTest(journal=journal):
                env = dict(self.env)
                if journal:
                    env["ORACLE_JOURNAL"] = journal
                result = run_cli(
                    self.repo, env, "run", "--group", "installation", "--",
                    "python3", "scripts/macos/check-installation.py")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("journal", result.stderr)

    def test_run_passes_a_signal_through_as_128_plus_signum(self):
        journal = self.repo / "journal.jsonl"
        env = dict(self.env)
        env["ORACLE_JOURNAL"] = str(journal)
        result = run_cli(self.repo, env, "run", "--group", "installation",
                         "--", "python3", "fake-signal.py")
        self.assertEqual(result.returncode, 128 + 15)
        self.assertFalse(journal.exists())

    def test_round_trip_run_record_lookup_reuses(self):
        record = make_record(self.repo, self.env)
        result = lookup(self.repo, self.env, "installation", record)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reused=true", result.stdout)
        self.assertIn("reused=true", self.output.read_text())
        self.assertIn("actions/runs/12345", self.summary.read_text())
        data = json.loads(record.read_text())
        self.assertEqual(data["group"], "installation")
        self.assertEqual(data["attempt"], 1)
        self.assertEqual(len(data["commands"]), 4)
        self.assertEqual(data["receipt_counts"],
                         {})  # installation oracles write no exit-counted
        # receipts in this fixture; broker (control) is covered below.

    def test_lookup_still_reuses_after_a_docs_only_push(self):
        record = make_record(self.repo, self.env)
        # New head, new PR sha, new tree: only the key (which excludes
        # docs/) is a reuse criterion, so the record still approves.
        self.commit_change("docs/guide.md", "# Guide, revised\n")
        result = lookup(self.repo, self.env, "installation", record)
        self.assertEqual(result.returncode, 0)
        self.assertIn("reused=true", result.stdout)

    def test_lookup_refuses_each_reason(self):
        record = make_record(self.repo, self.env)
        original = json.loads(record.read_text())

        counter = 0

        def tampered(**changes):
            nonlocal counter
            counter += 1
            data = json.loads(json.dumps(original))
            for name, value in changes.items():
                if value is _DELETE:
                    data.pop(name, None)
                else:
                    data[name] = value
            target = self.repo / f"tampered-{counter}.json"
            target.write_text(json.dumps(data) + "\n", encoding="utf-8")
            return target

        cases = {
            "missing file": self.repo / "no-such-record.json",
            "malformed json": None,  # written below
            "missing field": tampered(key=_DELETE),
            "wrong key": tampered(key="0" * 64),
            "wrong group": tampered(group="control"),
            "wrong repository": tampered(
                repository="other/vpnt",
                run_url="https://github.com/other/vpnt/actions/runs/12345"),
            "bad link": tampered(
                run_url="https://example.invalid/x/actions/runs/12345"),
            "link of another repository": tampered(
                run_url="https://github.com/other/vpnt/actions/runs/12345"),
            "expired": tampered(recorded_at=_days_ago(15)),
            "from the future": tampered(recorded_at=_days_ago(-1)),
            "attempt zero": tampered(attempt=0),
            "negative receipt count": tampered(receipt_counts={"x": -1}),
            "duration not a number": tampered(commands=[
                {**original["commands"][0], "duration_seconds": float("nan")},
                *original["commands"][1:]]),
            "duration infinite": tampered(commands=[
                {**original["commands"][0], "duration_seconds": float("inf")},
                *original["commands"][1:]]),
            "duration beyond a float": tampered(commands=[
                {**original["commands"][0], "duration_seconds": 10 ** 400},
                *original["commands"][1:]]),
            "commands out of order": tampered(
                commands=list(reversed(original["commands"]))),
        }
        bad = self.repo / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        cases["malformed json"] = bad
        nested = self.repo / "nested.json"
        nested.write_text("[" * 60000, encoding="utf-8")
        cases["json nested too deep"] = nested
        integer = self.repo / "integer.json"
        integer.write_text('{"attempt": ' + "9" * 20000 + "}",
                           encoding="utf-8")
        cases["integer too long"] = integer
        symlink = self.repo / "link.json"
        symlink.symlink_to(record)
        cases["symlink"] = symlink
        oversized = self.repo / "big.json"
        oversized.write_text(json.dumps(original) + " " * 70000,
                             encoding="utf-8")
        cases["oversized"] = oversized
        for name, path in cases.items():
            with self.subTest(name=name):
                self.output.write_text("", encoding="utf-8")
                result = lookup(self.repo, self.env, "installation", path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("reused=false", result.stdout, result.stdout)
                self.assertIn("reused=false", self.output.read_text())
        with self.subTest(name="ci-full label"):
            self.output.write_text("", encoding="utf-8")
            env = dict(self.env)
            # What GitHub writes for the `contains(...)` of the workflow.
            env["ORACLE_CI_FULL"] = "true"
            result = lookup(self.repo, env, "installation", record)
            self.assertIn("reused=false", result.stdout)
            self.assertIn("label-ci-full", result.stdout)
            env["ORACLE_CI_FULL"] = "false"
            result = lookup(self.repo, env, "installation", record)
            self.assertIn("reused=true", result.stdout)

    def test_record_refuses_incomplete_duplicate_and_out_of_order(self):
        scratch = Path(self.tmp.name)
        journal = scratch / "journal.jsonl"
        record = scratch / "cache" / "record.json"
        run_oracles(self.repo, self.env, "installation", journal)
        lines = journal.read_text().splitlines()
        for name, kept in {
            "incomplete": lines[:3],
            "duplicate": lines + [lines[0]],
            "out of order": [lines[1], lines[0], *lines[2:]],
        }.items():
            with self.subTest(name=name):
                journal.write_text("\n".join(kept) + "\n", encoding="utf-8")
                if record.exists():
                    record.unlink()
                result = run_cli(self.repo, self.env, "record",
                                 "--group", "installation",
                                 "--journal", str(journal),
                                 "--record-out", str(record))
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(record.exists())

    def test_record_copies_receipt_counts_from_oracle_receipts(self):
        record = make_record(self.repo, self.env, group="control")
        data = json.loads(record.read_text())
        # The broker fixture receipt has two entries with an exit code
        # (plus sourceSha256 metadata, which is not a case).
        self.assertEqual(data["receipt_counts"],
                         {"scripts/macos/check-broker.py": 2})

    def test_age_exactly_fourteen_days_reuses_and_one_second_more_not(self):
        recorded = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
        data = {
            "format": "oracle-pass-v1", "key": "k", "group": "installation",
            "repository": "djalmajr/vpnt", "pull_request_sha": "a" * 40,
            "tree": "b" * 40,
            "commands": [{"command": c, "duration_seconds": 1.0} for c in
                         oracle_pass.EXPECTED_COMMANDS["installation"]],
            "run_url": "https://github.com/djalmajr/vpnt/actions/runs/1",
            "attempt": 1, "recorded_at": recorded.strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "receipt_counts": {},
        }
        kwargs = dict(group="installation", key="k",
                      repository="djalmajr/vpnt")
        self.assertEqual(oracle_pass.validate_record(
            data, now=recorded + datetime.timedelta(days=14), **kwargs),
            (True, ""))
        self.assertEqual(oracle_pass.validate_record(
            data, now=recorded + datetime.timedelta(days=14, seconds=1),
            **kwargs)[0], False)
        self.assertEqual(oracle_pass.validate_record(
            data, now=recorded - datetime.timedelta(seconds=1),
            **kwargs)[0], False)

    def test_expected_commands_match_the_workflow_steps(self):
        groups = {}
        current = None
        for line in WORKFLOW.read_text(encoding="utf-8").splitlines():
            group_match = re.search(r"matrix\.group == '(\w+)'", line)
            if group_match and "if:" in line:
                current = group_match.group(1)
            oracle_match = re.search(
                r"oracle_pass\.py run --group .*?-- (python3 scripts/macos/\S+)",
                line)
            if oracle_match:
                self.assertIsNotNone(current, line)
                groups.setdefault(current, []).append(oracle_match.group(1))
        self.assertEqual(groups, oracle_pass.EXPECTED_COMMANDS)


_DELETE = object()


def _days_ago(days):
    moment = datetime.datetime.now(datetime.timezone.utc) \
        - datetime.timedelta(days=days)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


if __name__ == "__main__":
    unittest.main()
