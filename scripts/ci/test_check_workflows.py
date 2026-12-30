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
REPO = "djalmajr/vpnt"
HEAVY_JOBS = ["linux-desktop", "linux-openfortivpn", "macos",
              "runtime-handoff", "core"]
# Only the release PR runs these: a slice PR runs what its change affects.
RELEASE_ONLY_JOBS = ["macos", "runtime-handoff"]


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


def job_if(source, job):
    lines = job_block(source, job).splitlines()
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("if:"):
            first = stripped[3:].strip()
            if first in (">-", ">", "|-", "|"):
                parts = []
                for nxt in lines[i + 1:]:
                    if nxt.startswith("      ") and nxt.strip():
                        parts.append(nxt.strip())
                    elif nxt.strip():
                        break
                return " ".join(parts)
            return first
    raise AssertionError(f"no if found for job {job}")


def eval_gha(expr, context):
    """Evaluate the subset of GHA expressions the workflows use."""
    from types import SimpleNamespace

    expr = expr.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    expr = re.sub(r"\bformat\(", "gha_format(", expr)
    expr = re.sub(r"\bstartsWith\(", "gha_startsWith(", expr)
    expr = re.sub(r"\bfromJSON\(", "gha_fromJSON(", expr)
    expr = expr.replace("cancelled()", "False")
    expr = re.sub(r"[A-Za-z_][\w-]*(?:\.[\w-]+)+",
                  lambda m: f"ctx({m.group(0)!r})", expr)
    expr = expr.replace("&&", " and ").replace("||", " or ")
    expr = re.sub(r"!(?!=)", " not ", expr)
    expr = re.sub(r"\btrue\b", "True", expr)
    expr = re.sub(r"\bfalse\b", "False", expr)

    def ctx(path):
        return context[path]

    def gha_format(fmt, *args):
        return fmt.format(*args)

    def gha_starts_with(value, prefix):
        return str(value).startswith(str(prefix))

    def gha_from_json(value):
        return SimpleNamespace(**value) if isinstance(value, dict) else value

    return eval(expr, {"__builtins__": {}}, {
        "ctx": ctx, "gha_format": gha_format,
        "gha_startsWith": gha_starts_with, "gha_fromJSON": gha_from_json,
    })


def scenario(action, base_ref, head_ref, draft):
    # github.event_name is 'pull_request' for every PR activity; the
    # activity itself (opened, ready_for_review, ...) is github.event.action.
    return {
        "github.event_name": "pull_request",
        "github.event.action": action,
        "github.base_ref": base_ref,
        "github.head_ref": head_ref,
        "github.event.pull_request.draft": draft,
        "github.event.pull_request.number": 42,
        "github.event.pull_request.head.repo.full_name": REPO,
        "github.repository": REPO,
        "github.ref": "refs/heads/x",
        "needs.release-scope.outputs.selection": {"macos": True},
    }


class CheckWorkflowsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = CHECK.read_text(encoding="utf-8")
        cls.ready = READY.read_text(encoding="utf-8")

    def test_ready_event_is_listened_to_by_both_workflows(self):
        # F1: ready_for_review is back in check.yml (the release PR opened
        # as a draft only runs the heavy jobs on this event); the slice
        # ready noop is kept out of the jobs by their conditions below.
        self.assertEqual(trigger_types(self.check),
                         ["opened", "synchronize", "ready_for_review",
                          "reopened"])
        self.assertNotIn("converted_to_draft", trigger_types(self.check))
        self.assertNotIn("converted_to_draft", trigger_types(self.ready))
        self.assertEqual(trigger_types(self.ready),
                         ["opened", "synchronize", "ready_for_review",
                          "reopened"])

    def check_jobs_run(self, ctx):
        ctx = dict(ctx)
        ctx["needs.release-scope.result"] = "success"
        runs = {"release-scope": bool(
            eval_gha(job_if(self.check, "release-scope"), ctx))}
        ctx["needs.release-scope.result"] = (
            "success" if runs["release-scope"] else "skipped")
        for job in job_names(self.check):
            if job == "release-scope":
                continue
            runs[job] = bool(eval_gha(job_if(self.check, job), ctx))
        return runs

    def test_slice_ready_runs_no_check_job(self):
        # Slice PR (base release/*) marked ready: the draft run already
        # tested this head, so no check.yml job may run.
        ctx = scenario("ready_for_review", "release/1.2.3", "feat-x", False)
        runs = self.check_jobs_run(ctx)
        self.assertEqual([j for j, ran in runs.items() if ran], [])
        # ... and the noop run sits in its own concurrency group, apart
        # from the group of the draft run in progress.
        group, _ = concurrency(self.check)
        ready_group = eval_gha(group, ctx)
        draft_group = eval_gha(
            group, scenario("opened", "release/1.2.3", "feat-x", True))
        self.assertEqual(ready_group, "checks-42-ready-noop")
        self.assertEqual(draft_group, "checks-42")
        self.assertNotEqual(ready_group, draft_group)

    def test_slice_runs_every_job_but_the_heavy_macos_ones(self):
        # A push to a slice PR, draft or ready, runs release-scope, the light
        # jobs and the Linux jobs. The heavy macOS jobs wait for the release.
        for action in ("opened", "synchronize", "reopened"):
            for draft in (True, False):
                with self.subTest(action=action, draft=draft):
                    runs = self.check_jobs_run(
                        scenario(action, "release/1.2.3", "feat-x", draft))
                    self.assertEqual(
                        [j for j, ran in runs.items() if not ran],
                        RELEASE_ONLY_JOBS)

    def test_release_ready_runs_every_check_job(self):
        # Release PR (release/* to main) that is ready: every job runs, heavy
        # ones included, also on a push after ready.
        group, _ = concurrency(self.check)
        for action in trigger_types(self.check):
            with self.subTest(action=action):
                ctx = scenario(action, "main", "release/1.2.3", False)
                runs = self.check_jobs_run(ctx)
                self.assertEqual([j for j, ran in runs.items() if not ran], [])
                for job in HEAVY_JOBS:
                    self.assertTrue(runs[job], job)
                self.assertEqual(eval_gha(group, ctx), "checks-42")

    def test_no_heavy_job_runs_for_another_repository(self):
        for action in trigger_types(self.check):
            for base, head in (("main", "release/1.2.3"), ("release/1.2.3", "x")):
                ctx = dict(scenario(action, base, head, False))
                ctx["github.event.pull_request.head.repo.full_name"] = "other/vpnt"
                runs = self.check_jobs_run(ctx)
                for job in HEAVY_JOBS:
                    with self.subTest(action=action, base=base, job=job):
                        self.assertFalse(runs[job])

    def test_light_macos_runs_only_when_the_diff_selects_it(self):
        ctx = dict(scenario("opened", "release/1.2.3", "feat-x", True))
        self.assertTrue(self.check_jobs_run(ctx)["light-macos"])
        ctx["needs.release-scope.outputs.selection"] = {"macos": False}
        self.assertFalse(self.check_jobs_run(ctx)["light-macos"])

    def test_a_slice_runs_the_portable_checks_of_the_macos_job(self):
        # The macos job waits for the release. What it has that also runs on
        # Linux runs in every slice; only the named scripts need macOS.
        light = job_block(self.check, "light-checks")
        step = light.split("- name: Test the scripts of the macOS package that also run on Linux\n")[1].split("      - name:")[0]
        self.assertNotIn("if:", step)
        self.assertIn("for test in scripts/macos/tests/test_*.py; do\n", step)
        self.assertTrue(step.endswith(
            '            esac\n            echo "$test"\n'
            '            python3 "$test"\n          done\n'), step)
        skipped = set(re.findall(r"test_\w+\.py", step))
        self.assertEqual(skipped, {
            "test_check_mutation_anchors.py", "test_openvpn_runtime_oracle.py",
            "test_payload_signing.py", "test_runtime_configure_recovery.py",
            "test_signed_package.py"})
        for name in skipped:
            self.assertTrue((ROOT / "scripts/macos/tests" / name).is_file(), name)
        design = light.split("- name: Check design tokens and classes\n")[1].split("      - name:")[0]
        commands = ("bun scripts/design/check-tokens.ts",
                    "bun scripts/design/check-classes.ts")
        for command in commands:
            self.assertIn(command, design)
        condition = design.split("if: >-\n")[1].split("        run:")[0]
        for selected in ("ui", "shared_fallback"):
            from_diff = {"ui": False, "shared_fallback": False, selected: True}
            self.assertTrue(eval_gha(" ".join(condition.split()), {
                "needs.release-scope.outputs.selection": from_diff}), selected)

    def test_release_draft_opened_skips_only_the_heavy_jobs(self):
        # Control for the release-ready case: opened as a draft, the
        # release PR runs release-scope and the light jobs, not the heavy.
        runs = self.check_jobs_run(
            scenario("opened", "main", "release/1.2.3", True))
        self.assertTrue(runs["release-scope"])
        self.assertTrue(runs["light-checks"])
        for job in HEAVY_JOBS:
            self.assertFalse(runs[job], job)

    def test_oracles_job_moved_out_of_check(self):
        self.assertNotIn("macos-oracles", job_names(self.check))
        self.assertEqual(job_names(self.ready), ["macos-oracles"])
        self.assertNotIn("needs:", job_block(self.ready, "macos-oracles"))

    def test_only_a_ready_release_runs_the_oracles(self):
        condition = job_if(self.ready, "macos-oracles")
        own = [(action, base, head, draft)
               for action in trigger_types(self.ready)
               for base, head in (("release/1.2.3", "feat-x"),
                                  ("release/1.2.3", "release/1.2.4"),
                                  ("main", "feat-x"),
                                  ("main", "release/1.2.3"))
               for draft in (True, False)]
        ran = [case for case in own if eval_gha(condition, scenario(*case))]
        self.assertEqual(ran, [
            (action, "main", "release/1.2.3", False)
            for action in trigger_types(self.ready)])
        fork = dict(scenario("opened", "main", "release/1.2.3", False))
        fork["github.event.pull_request.head.repo.full_name"] = "other/vpnt"
        self.assertFalse(eval_gha(condition, fork))

    def test_oracles_condition_requires_non_draft_own_repo_release_paths(self):
        block = normalized(job_block(self.ready, "macos-oracles"))
        self.assertIn("github.event.pull_request.draft == false", block)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            block)
        self.assertNotIn("startsWith(github.base_ref", block)
        self.assertIn(
            "github.base_ref == 'main' && startsWith(github.head_ref, 'release/')",
            block)
        self.assertIn("group: [installation, control, network]", block)

    def test_concurrency_groups_are_distinct_per_workflow(self):
        check_group, check_cancel = concurrency(self.check)
        ready_group, ready_cancel = concurrency(self.ready)
        # check.yml's group carries the ready-noop arm for slice PRs (see
        # test_slice_ready_runs_no_check_job for its evaluated value).
        self.assertIn("format('checks-{0}-ready-noop'", check_group)
        self.assertIn("format('checks-{0}'", check_group)
        self.assertIn("ready_for_review", check_group)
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
            # The confirm step delegates to the script, which accepts
            # HEAD^2 == head sha with HEAD^1 either the event base sha or
            # a descendant of it on the base branch; a failure falls back
            # to the head sha below. The script gets all three inputs.
            self.assertEqual(
                block.count("- name: Confirm merge ref contains the head sha"),
                1)
            self.assertIn("run: python3 scripts/ci/confirm_merge.py", block)
            self.assertIn("BASE_SHA: ${{ github.event.pull_request.base.sha }}",
                          block)
            self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
                          block)
            self.assertIn("BASE_REF: ${{ github.base_ref }}", block)
            self.assertNotIn("test \"$(git rev-parse 'HEAD^1')\"", block)
            self.assertNotIn("test \"$(git rev-parse 'HEAD^2')\"", block)
            self.assertIn(f"if: {FALLBACK_IF}", block)
            self.assertIn(f"ref: {HEAD_REF}", block)
            # Exactly the merge checkout plus its head fallback.
            self.assertEqual(block.count("actions/checkout@"), 2)
            # After the fallback checkout, a short step logs the tree of
            # the head commit actually tested in that path.
            self.assertEqual(
                block.count("- name: Show the tested tree of the pull request head"),
                1)
            tree_step = block.split(
                "- name: Show the tested tree of the pull request head\n"
            )[1].split("\n      - ")[0]
            self.assertIn(f"if: {FALLBACK_IF}", tree_step)
            self.assertIn(
                "HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}",
                tree_step)
            self.assertIn(
                'echo "tested tree (pull request head): '
                '$(git rev-parse "$HEAD_SHA^{tree}")"',
                tree_step)
            self.assertLess(block.index(f"ref: {HEAD_REF}"),
                            block.index("- name: Show the tested tree"))

    def test_every_script_job_checks_out_the_merge_ref_with_fallback(self):
        for job in MERGE_JOBS_CHECK:
            self.assertIn(job, job_names(self.check))
            self.assert_merge_checkout(self.check, job)
        self.assert_merge_checkout(self.ready, "macos-oracles")

    def test_the_component_guard_compares_a_release_with_main(self):
        block = job_block(self.check, "macos")
        step = block.split("- name: Refuse a changed component that kept its version\n")[1].split("      - name:")[0]
        self.assertIn("if: github.base_ref == 'main'\n", step)
        self.assertIn("BASE_SHA: ${{ github.event.pull_request.base.sha }}\n", step)
        # The guard calls plain cargo: the toolchain is the one of the release.
        toolchain = re.search(r"rustup toolchain install (\S+)", block).group(1)
        self.assertIn(f"RUSTUP_TOOLCHAIN: {toolchain}\n", step)
        # A shallow checkout may lack the base commit.
        fetch = step.index('git fetch --no-tags --depth=1 origin "$BASE_SHA"')
        self.assertLess(fetch, step.index('component_guard.py --base "$BASE_SHA"'))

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

    def test_release_scope_runs_ci_script_tests_when_their_inputs_change(self):
        # The scripts/ci tests read src/lib.rs (Linux-only module list),
        # tests/ (include! literals) and both workflow files; a change to
        # any of them must run the tests, not only a change to scripts/ci/.
        block = job_block(self.check, "release-scope")
        match = re.search(
            r'if ! git diff --quiet "\$BASE_SHA\.\.\.\$HEAD_SHA" -- '
            r'((?:[^;\n]|\\\n)+);\s*then\n\s*for test in scripts/ci/test_\*\.py',
            block)
        self.assertIsNotNone(match, "the scripts/ci test gate is missing")
        paths = set(match.group(1).replace("\\\n", " ").split())
        self.assertEqual(paths, {
            "scripts/ci/", "src/lib.rs", "tests/",
            ".github/workflows/check.yml",
            ".github/workflows/check-ready-oracles.yml",
        })

    def test_release_scope_exports_manifest_versions_for_classification(self):
        block = job_block(self.check, "release-scope")
        self.assertIn("mktemp -d", block)
        self.assertIn("VPNT_CI_MANIFESTS_DIR", block)
        self.assertIn('export VPNT_CI_MANIFESTS_DIR="$manifests_dir"', block)
        for manifest in ("Cargo.toml", "Cargo.lock", "build.rs",
                         "ui/package.json", "ui/bun.lock"):
            self.assertIn(manifest, block)
        self.assertIn('git show "$BASE_SHA:$manifest"', block)
        self.assertIn('git show "$HEAD_SHA:$manifest"', block)
        self.assertIn('"$manifests_dir/base/$manifest"', block)
        self.assertIn('"$manifests_dir/head/$manifest"', block)
        # The heavy jobs never consume the classification.
        for job in HEAVY_JOBS:
            self.assertNotIn("VPNT_CI_MANIFESTS_DIR", job_block(self.check, job))
            self.assertNotIn("needs.release-scope", job_block(self.check, job))

    def test_oracles_run_through_oracle_pass_with_reuse_conditions(self):
        block = job_block(self.ready, "macos-oracles")
        steps = re.split(r"(?m)^      - ", block)
        oracle_steps = [s for s in steps if "oracle_pass.py run" in s]
        self.assertEqual(len(oracle_steps), 16)
        for step in oracle_steps:
            self.assertIn("steps.oracle-lookup.outputs.reused != 'true'",
                          step)
            self.assertRegex(step, r"if: matrix\.group == '\w+' &&")
        # No oracle is called directly from a step.
        for line in block.splitlines():
            if re.search(r"run: .*python3 scripts/macos/check-\w+\.py", line):
                self.assertIn("oracle_pass.py run", line)
        # Preparation (toolchain, dependencies, UI) skips on reuse too.
        for name in ("Install Rust toolchain",
                     "Fetch locked Rust dependencies for offline oracles",
                     "Build UI for control and network oracles"):
            step = block.split(f"- name: {name}\n")[1].split("      - name:")[0]
            self.assertIn("steps.oracle-lookup.outputs.reused != 'true'",
                          step)
        # docs/ is removed from the checkout before the oracles, reused or
        # not.
        step = block.split("- name: Remove docs from the checkout and name the journal\n")[1] \
            .split("      - name:")[0]
        self.assertIn("          rm -rf docs\n", step)
        self.assertIn("steps.oracle-lookup.outputs.reused != 'true'", step)

    def test_oracle_cache_and_record_steps(self):
        block = job_block(self.ready, "macos-oracles")
        self.assertEqual(block.count("actions/cache/restore@"), 1)
        self.assertEqual(block.count("actions/cache/save@"), 1)
        for action in ("actions/cache/restore@", "actions/cache/save@"):
            match = re.search(re.escape(action) + r"(\S+)", block)
            self.assertEqual(
                match.group(1),
                "55cc8345863c7cc4c66a329aec7e433d2d1c52a9", action)
        self.assertNotIn("restore-keys", block)
        self.assertEqual(
            block.count(
                "key: oracle-pass-v1-${{ matrix.group }}-"
                "${{ steps.oracle-key.outputs.hash }}"), 2)
        self.assertEqual(block.count("path: ${{ runner.temp }}/oracle-pass-"
                                     "${{ matrix.group }}"), 2)
        record = block.split("- name: Record the oracle pass for reuse\n")[1] \
            .split("      - name:")[0]
        self.assertIn("if: success() && steps.oracle-lookup.outputs.reused "
                      "!= 'true'", record)
        self.assertIn("oracle_pass.py record", record)
        # Every ORACLE_ variable `record` reads is given to its own step.
        script = (ROOT / "scripts/ci/oracle_pass.py").read_text("utf-8")
        body = script.split("def do_record(")[1].split("\ndef ")[0]
        needed = set(re.findall(r'_env\("(ORACLE_\w+)"\)', body))
        given = dict(re.findall(r"(?m)^          (ORACLE_\w+): (.+)$", record))
        self.assertEqual(set(given), needed)
        self.assertEqual(given, {
            "ORACLE_PR_SHA": "${{ github.event.pull_request.head.sha }}",
            "ORACLE_RUN_URL": "${{ github.server_url }}/"
                              "${{ github.repository }}/actions/runs/"
                              "${{ github.run_id }}"})
        restore = block.split("actions/cache/restore@")[1] \
            .split("      - ")[0]
        self.assertIn("continue-on-error: true", restore)
        # Losing the reuse never fails a group whose oracles passed.
        for step in ("Compute the oracle pass key",
                     "Decide whether the oracle group can be reused",
                     "Record the oracle pass for reuse"):
            body = block.split(f"- name: {step}\n")[1].split("      - ")[0]
            self.assertIn("continue-on-error: true", body, step)
        self.assertIn('echo "ORACLE_JOURNAL=$RUNNER_TEMP/oracle-journal-'
                      '$GROUP.jsonl" >> "$GITHUB_ENV"', block)
        save = block.split("actions/cache/save@")[1]
        self.assertIn("if: steps.oracle-record.outcome == 'success'", save)
        self.assertIn("continue-on-error: true", save)

    def test_job_env_does_not_use_the_runner_context(self):
        # GitHub refuses the whole workflow: `runner` only exists in steps.
        for source in (self.check, self.ready):
            for job in job_names(source):
                head = job_block(source, job).split("    steps:\n")[0]
                self.assertNotIn("runner.", head.replace("runs-on", ""), job)

    def test_all_actions_are_sha_pinned(self):
        for source in (self.check, self.ready):
            for line in source.splitlines():
                match = re.search(r"uses: (\S+)", line)
                if match:
                    self.assertRegex(
                        match.group(1),
                        r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$",
                        line)


if __name__ == "__main__":
    unittest.main()
