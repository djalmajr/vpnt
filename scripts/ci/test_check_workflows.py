#!/usr/bin/env python3
"""Check the Checks workflows using the workflow subset they use.

Stdlib only, in the pattern of scripts/macos/tests/test_release_workflow.py:
a line-structural parse of the two workflow files, no YAML dependency.
VPNT_CHECK_WORKFLOW / VPNT_READY_ORACLES_WORKFLOW may point at copies (the
mutation runs use them); by default the repository files are read.
"""
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = Path(os.environ.get(
    "VPNT_CHECK_WORKFLOW", ROOT / ".github/workflows/check.yml"))
READY = Path(os.environ.get(
    "VPNT_READY_ORACLES_WORKFLOW",
    ROOT / ".github/workflows/check-ready-oracles.yml"))

# Jobs that execute repository scripts or code and must therefore test the
# merged tree (merge ref) with a fallback to the head sha.
MERGE_JOBS_CHECK = [
    "release-scope", "light-checks", "light-macos", "linux-desktop",
    "linux-openfortivpn", "macos", "runtime-handoff", "core",
]
MERGE_REF = "refs/pull/${{ github.event.pull_request.number }}/merge"
HEAD_REF = "${{ github.event.pull_request.head.sha || github.sha }}"
FALLBACK_IF = ("steps.co-merge.outcome != 'success' || "
               "steps.co-ok.outcome != 'success'")


def job_names(source):
    names = []
    in_jobs = False
    for line in source.splitlines():
        if line == "jobs:":
            in_jobs = True
            continue
        if in_jobs:
            match = re.fullmatch(r"  ([\w-]+):", line)
            if match:
                names.append(match.group(1))
    return names


def job_block(source, job):
    lines = source.splitlines(keepends=True)
    start = next(i for i, l in enumerate(lines) if l == f"  {job}:\n")
    end = next(
        (i for i in range(start + 1, len(lines))
         if re.fullmatch(r"  [\w-]+:\n?", lines[i])),
        len(lines))
    return "".join(lines[start:end])


def trigger_types(source):
    for line in source.splitlines():
        match = re.fullmatch(r"    types: \[(.+)\]", line)
        if match:
            return [t.strip() for t in match.group(1).split(",")]
    raise AssertionError("pull_request types not found")


def concurrency(source):
    group = re.search(r"(?m)^  group: (.+)$", source)
    cancel = re.search(r"(?m)^  cancel-in-progress: (.+)$", source)
    assert group and cancel, "workflow concurrency block not found"
    return group.group(1), cancel.group(1)


def normalized(text):
    return " ".join(text.split())


class CheckWorkflowsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = CHECK.read_text(encoding="utf-8")
        cls.ready = READY.read_text(encoding="utf-8")

    def test_ready_event_only_in_the_oracles_workflow(self):
        self.assertEqual(trigger_types(self.check),
                         ["opened", "synchronize", "reopened"])
        self.assertNotIn("ready_for_review", trigger_types(self.check))
        self.assertNotIn("converted_to_draft", trigger_types(self.check))
        self.assertEqual(trigger_types(self.ready),
                         ["opened", "synchronize", "ready_for_review",
                          "reopened"])

    def test_oracles_job_moved_out_of_check(self):
        self.assertNotIn("macos-oracles", job_names(self.check))
        self.assertEqual(job_names(self.ready), ["macos-oracles"])
        self.assertNotIn("needs:", job_block(self.ready, "macos-oracles"))

    def test_oracles_condition_requires_non_draft_own_repo_release_paths(self):
        block = normalized(job_block(self.ready, "macos-oracles"))
        self.assertIn("github.event.pull_request.draft == false", block)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            block)
        self.assertIn("startsWith(github.base_ref, 'release/')", block)
        self.assertIn(
            "(github.base_ref == 'main' && startsWith(github.head_ref, 'release/'))",
            block)
        self.assertIn("group: [installation, control, network]", block)

    def test_concurrency_groups_are_distinct_per_workflow(self):
        check_group, check_cancel = concurrency(self.check)
        ready_group, ready_cancel = concurrency(self.ready)
        self.assertEqual(
            check_group,
            "checks-${{ github.event.pull_request.number || github.ref }}")
        self.assertEqual(
            ready_group,
            "checks-ready-${{ github.event.pull_request.number || github.ref }}")
        self.assertNotEqual(check_group, ready_group)
        self.assertEqual((check_cancel, ready_cancel), ("true", "true"))

    def assert_merge_checkout(self, source, job):
        block = job_block(source, job)
        with self.subTest(job=job):
            self.assertIn(MERGE_REF, block)
            self.assertIn("id: co-merge", block)
            self.assertIn("id: co-ok", block)
            self.assertIn("continue-on-error: true", block)
            self.assertIn("git rev-parse 'HEAD^2'", block)
            self.assertIn('test "$(git rev-parse \'HEAD^2\')" = "$HEAD_SHA"',
                          block)
            self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
                          block)
            self.assertIn(f"if: {FALLBACK_IF}", block)
            self.assertIn(f"ref: {HEAD_REF}", block)
            # Exactly the merge checkout plus its head fallback.
            self.assertEqual(block.count("actions/checkout@"), 2)

    def test_every_script_job_checks_out_the_merge_ref_with_fallback(self):
        for job in MERGE_JOBS_CHECK:
            self.assertIn(job, job_names(self.check))
            self.assert_merge_checkout(self.check, job)
        self.assert_merge_checkout(self.ready, "macos-oracles")

    def test_release_scope_keeps_full_fetch_and_explicit_sha_diff(self):
        block = job_block(self.check, "release-scope")
        self.assertEqual(block.count("fetch-depth: 0"), 2)
        self.assertIn(
            'git diff --name-only --no-renames -z "$BASE_SHA...$HEAD_SHA"',
            block)
        self.assertIn("BASE_SHA: ${{ github.event.pull_request.base.sha }}",
                      block)
        self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
                      block)

    def test_all_actions_are_sha_pinned(self):
        for source in (self.check, self.ready):
            for line in source.splitlines():
                match = re.search(r"uses: (\S+)", line)
                if match:
                    self.assertRegex(
                        match.group(1), r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$",
                        line)


if __name__ == "__main__":
    unittest.main()
