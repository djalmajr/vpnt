#!/usr/bin/env python3
"""Test confirm_merge.py against real git repositories.

Stdlib only. Each scenario builds a bare local remote and a shallow
clone of depth 2, as the workflow checkout does, then runs the script
as a subprocess in that clone. No network is used.
"""
import itertools
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/confirm_merge.py"

LINE_RE = re.compile(
    r"^confirm_merge: (accept|reject) tree=([0-9a-f]{40}|unknown) "
    r"first_parent=([0-9a-f]{40}|unknown) "
    r"second_parent=([0-9a-f]{40}|unknown) reason=([a-z-]+)$"
)
_counter = itertools.count(1)
_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _env():
    stamp = (_EPOCH + timedelta(seconds=next(_counter))).isoformat()
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Confirm Merge Tests",
        "GIT_AUTHOR_EMAIL": "confirm-merge@example.invalid",
        "GIT_COMMITTER_NAME": "Confirm Merge Tests",
        "GIT_COMMITTER_EMAIL": "confirm-merge@example.invalid",
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_DATE": stamp,
    }


def run_git(args, cwd, check=True):
    result = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, env=_env()
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed in {cwd}:\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result


def rev_parse(repo, spec):
    return run_git(["rev-parse", spec], repo).stdout.strip()


def commit_file(repo, name, content, message):
    (repo / name).write_text(content, encoding="utf-8")
    run_git(["add", name], repo)
    run_git(["commit", "-m", message], repo)
    return rev_parse(repo, "HEAD")


class ConfirmMergeTests(unittest.TestCase):
    def setUp(self):
        (ROOT / ".tmp").mkdir(parents=True, exist_ok=True)
        self.tmpdir = tempfile.TemporaryDirectory(dir=str(ROOT / ".tmp"))
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def build_scenario(self, kind, base_branch="main"):
        """Build a remote and a depth-2 clone checked out at a merge.

        Returns the clone path, the event base and head shas, and the
        first and second parents of the merge (or None for a plain head).
        """
        work = self.root / kind.replace("/", "_")
        work.mkdir(parents=True)
        remote = work / "origin.git"
        run_git(["init", "--bare", "-q", "-b", base_branch, str(remote)], work)
        seed = work / "seed"
        run_git(["init", "-q", "-b", base_branch, str(seed)], work)
        run_git(["config", "user.email", "confirm-merge@example.invalid"], seed)
        run_git(["config", "user.name", "Confirm Merge Tests"], seed)
        run_git(["remote", "add", "origin", remote.as_uri()], seed)

        base0 = commit_file(seed, "base.txt", "base0\n", "base0")
        run_git(["checkout", "-q", "-b", "feature"], seed)
        head1 = commit_file(seed, "head.txt", "head1\n", "head1")
        run_git(["checkout", "-q", base_branch], seed)

        first_parent = base0
        second_parent = head1
        extra_branches = []
        force_push = False
        if kind == "advanced" or kind == "second-parent-mismatch":
            first_parent = commit_file(seed, "base1.txt", "base1\n", "base1")
        elif kind == "rewritten":
            run_git(["checkout", "-q", "--orphan", "alt"], seed)
            run_git(["rm", "-q", "-rf", "."], seed, check=False)
            alt = commit_file(seed, "alt.txt", "alt\n", "alt")
            run_git(["update-ref", f"refs/heads/{base_branch}", alt], seed)
            run_git(["checkout", "-q", base_branch], seed)
            first_parent = alt
            force_push = True
        elif kind == "off-base-branch":
            run_git(["checkout", "-q", "-b", "side", base0], seed)
            first_parent = commit_file(seed, "side.txt", "side1\n", "side1")
            extra_branches.append("side")
            run_git(["checkout", "-q", base_branch], seed)
        elif kind == "second-parent-mismatch":
            pass

        if kind == "second-parent-mismatch":
            run_git(["checkout", "-q", "-b", "other", base0], seed)
            second_parent = commit_file(seed, "other.txt", "other\n", "other")
            extra_branches.append("other")
            run_git(["checkout", "-q", base_branch], seed)

        push_refs = [f"{base_branch}:{base_branch}", "feature:feature"]
        for branch in extra_branches:
            push_refs.append(f"{branch}:{branch}")
        push_args = ["push", "origin", *push_refs]
        if force_push:
            push_args.insert(1, "-f")
        run_git(push_args, seed)

        builder = work / "builder"
        run_git(["clone", "-q", remote.as_uri(), str(builder)], work)
        run_git(["config", "user.email", "confirm-merge@example.invalid"], builder)
        run_git(["config", "user.name", "Confirm Merge Tests"], builder)
        run_git(["checkout", "-q", first_parent], builder)
        merge_args = ["merge", "-q", "--no-ff", "-m", "merge", second_parent]
        if kind == "rewritten":
            merge_args.append("--allow-unrelated-histories")
        run_git(merge_args, builder)
        merge_sha = rev_parse(builder, "HEAD")
        run_git(["push", "-q", "origin", f"{merge_sha}:refs/pull/1/merge"],
                builder)

        clone = work / "clone"
        run_git(["clone", "-q", "--depth", "2", "--no-checkout",
                 remote.as_uri(), str(clone)], work)
        run_git(["fetch", "-q", "--depth", "2", "origin",
                 "refs/pull/1/merge"], clone)
        run_git(["checkout", "-q", "--detach", "FETCH_HEAD"], clone)
        if kind == "single-parent":
            run_git(["checkout", "-q", "--detach", head1], clone)
            return {
                "clone": clone, "base_sha": base0, "head_sha": head1,
                "first_parent": None, "second_parent": None,
            }
        return {
            "clone": clone, "base_sha": base0, "head_sha": head1,
            "first_parent": first_parent, "second_parent": second_parent,
        }

    def run_confirm(self, clone, base_sha, head_sha, base_ref="main",
                    omit=(), **overrides):
        env = dict(os.environ)
        for name in ("BASE_SHA", "HEAD_SHA", "BASE_REF"):
            env.pop(name, None)
        values = {"BASE_SHA": base_sha, "HEAD_SHA": head_sha,
                  "BASE_REF": base_ref}
        values.update(overrides)
        for name, value in values.items():
            if name not in omit:
                env[name] = value
        return subprocess.run(
            [sys.executable, str(SCRIPT)], cwd=clone,
            capture_output=True, text=True, env=env,
        )

    def assert_one_line(self, result):
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1, result.stdout)
        match = LINE_RE.match(lines[0])
        self.assertIsNotNone(match, lines[0])
        return match.groups()  # status, tree, first, second, reason

    def assert_accept(self, result, scenario, reason):
        status, tree, first, second, got_reason = self.assert_one_line(result)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(status, "accept")
        self.assertEqual(got_reason, reason)
        self.assertEqual(tree, rev_parse(scenario["clone"], "HEAD^{tree}"))
        self.assertEqual(first, scenario["first_parent"])
        self.assertEqual(second, scenario["second_parent"])

    def assert_reject(self, result, reason):
        status, _tree, _first, _second, got_reason = self.assert_one_line(result)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(status, "reject")
        self.assertEqual(got_reason, reason)

    def test_accepts_merge_with_the_event_base(self):
        scenario = self.build_scenario("unchanged")
        self.assertEqual(
            run_git(["rev-parse", "--is-shallow-repository"],
                    scenario["clone"]).stdout.strip(), "true")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_accept(result, scenario, "base-unchanged")

    def test_accepts_merge_when_the_base_advanced(self):
        scenario = self.build_scenario("advanced")
        self.assertEqual(
            run_git(["rev-parse", "--is-shallow-repository"],
                    scenario["clone"]).stdout.strip(), "true")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_accept(result, scenario, "base-advanced")

    def test_accepts_advanced_base_with_a_slash_in_the_branch_name(self):
        scenario = self.build_scenario("advanced", base_branch="release/1.2.3")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"],
                                  base_ref="release/1.2.3")
        self.assert_accept(result, scenario, "base-advanced")

    def test_accepts_event_base_without_fetching(self):
        # The base has not moved, so the script must not need the remote.
        scenario = self.build_scenario("unchanged")
        run_git(["remote", "set-url", "origin",
                 "file:///nonexistent-vpnt-remote.git"], scenario["clone"])
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_accept(result, scenario, "base-unchanged")

    def test_rejects_a_different_second_parent(self):
        scenario = self.build_scenario("second-parent-mismatch")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_reject(result, "second-parent-mismatch")

    def test_rejects_a_rewritten_base(self):
        scenario = self.build_scenario("rewritten")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_reject(result, "first-parent-does-not-contain-event-base")

    def test_rejects_a_first_parent_off_the_base_branch(self):
        scenario = self.build_scenario("off-base-branch")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_reject(result, "first-parent-not-on-base-branch")

    def test_rejects_a_single_parent_head(self):
        scenario = self.build_scenario("single-parent")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        status, _tree, first, second, reason = self.assert_one_line(result)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(status, "reject")
        self.assertEqual(reason, "not-a-merge")
        # Depth 2 fetched only the merge and its parents, so the plain
        # head's own parent is not in this clone either.
        self.assertEqual(first, "unknown")
        self.assertEqual(second, "unknown")

    def test_rejects_missing_or_malformed_inputs(self):
        scenario = self.build_scenario("unchanged")
        cases = [
            {"omit": ("BASE_SHA",)},
            {"omit": ("HEAD_SHA",)},
            {"omit": ("BASE_REF",)},
            {"overrides": {"BASE_SHA": ""}},
            {"overrides": {"HEAD_SHA": "z" * 40}},
            {"overrides": {"BASE_SHA": "abc"}},
            {"overrides": {"BASE_REF": ""}},
        ]
        for case in cases:
            with self.subTest(case=case):
                result = self.run_confirm(
                    scenario["clone"], scenario["base_sha"],
                    scenario["head_sha"],
                    omit=case.get("omit", ()),
                    **case.get("overrides", {}),
                )
                self.assert_reject(result, "invalid-input")

    def test_rejects_when_the_fetch_fails_and_never_prints_the_branch(self):
        scenario = self.build_scenario("advanced")
        for base_ref in ("no-such-branch", "-leading-dash", "..", "a b", 'a"b'):
            with self.subTest(base_ref=base_ref):
                result = self.run_confirm(scenario["clone"],
                                          scenario["base_sha"],
                                          scenario["head_sha"],
                                          base_ref=base_ref)
                self.assert_reject(result, "fetch-failed")
                self.assertNotIn(base_ref, result.stdout)


    def test_the_fetch_keeps_a_complete_clone(self):
        # A filtered fetch aborts against GitHub; a local remote only shows
        # it by turning the clone into a partial one.
        scenario = self.build_scenario("advanced")
        result = self.run_confirm(scenario["clone"], scenario["base_sha"],
                                  scenario["head_sha"])
        self.assert_accept(result, scenario, "base-advanced")
        config = run_git(["config", "--local", "--get-regexp",
                          "promisor|partialclonefilter"],
                         scenario["clone"], check=False)
        self.assertEqual(config.stdout, "")

    def test_rejects_when_the_fetch_takes_too_long(self):
        scenario = self.build_scenario("advanced")
        run_git(["remote", "set-url", "origin", "ssh://example.invalid/x.git"],
                scenario["clone"])
        # The same main(), with a shorter limit and a remote that never answers.
        code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "import confirm_merge as c; "
                "assert c.FETCH_TIMEOUT_SECONDS == 60; "
                "c.FETCH_TIMEOUT_SECONDS = 1; sys.exit(c.main())")
        started = time.monotonic()
        result = subprocess.run(
            [sys.executable, "-B", "-c", code, str(SCRIPT.parent)],
            cwd=scenario["clone"], capture_output=True, text=True, timeout=30,
            env={**_env(), "GIT_SSH_COMMAND": "sleep 20 #",
                 "BASE_SHA": scenario["base_sha"],
                 "HEAD_SHA": scenario["head_sha"], "BASE_REF": "main"},
        )
        self.assert_reject(result, "fetch-timeout")
        self.assertLess(time.monotonic() - started, 15)


if __name__ == "__main__":
    unittest.main()
