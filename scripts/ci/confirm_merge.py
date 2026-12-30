#!/usr/bin/env python3
"""Confirm that the checked-out merge ref is the pull request merge.

The workflow checks out ``refs/pull/<n>/merge`` shallowly (depth 2) and
falls back to the head sha when this script exits non-zero. The merge is
accepted when ``HEAD^2`` is the head sha of the event and ``HEAD^1`` is
the base sha of the event, or -- when the base branch moved after the
event -- ``HEAD^1`` contains the event base sha and ``HEAD^1`` lies on
the base branch. Any doubt, including a failed or timed-out fetch of the
base branch, rejects: the job then tests the head commit instead.

Input comes only from ``BASE_SHA``, ``HEAD_SHA`` and ``BASE_REF`` in the
environment; the repository is the current directory. The output is
exactly one line naming the tested tree, both parents and a fixed
reason token. The branch name is never printed and is only ever passed
to git as a separate list argument, behind ``--``.
"""
import os
import re
import subprocess
import sys

SHA_RE = re.compile(r"[0-9a-fA-F]{40}")
FETCH_TIMEOUT_SECONDS = 60
UNKNOWN = "unknown"


def _run_git(args, timeout=None):
    try:
        return subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _rev_parse(spec):
    result = _run_git(["rev-parse", "--verify", "--quiet", spec])
    if result is None or result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value if SHA_RE.fullmatch(value) else None


def _is_ancestor(ancestor, descendant):
    """True if ancestor is an ancestor of descendant, False if not, None on error."""
    result = _run_git(["merge-base", "--is-ancestor", ancestor, descendant])
    if result is None:
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _emit(status, tree, first_parent, second_parent, reason):
    print(
        f"confirm_merge: {status} tree={tree or UNKNOWN} "
        f"first_parent={first_parent or UNKNOWN} "
        f"second_parent={second_parent or UNKNOWN} reason={reason}"
    )
    return 0 if status == "accept" else 1


def main():
    base_sha = os.environ.get("BASE_SHA", "")
    head_sha = os.environ.get("HEAD_SHA", "")
    base_ref = os.environ.get("BASE_REF", "")

    if (
        not SHA_RE.fullmatch(base_sha)
        or not SHA_RE.fullmatch(head_sha)
        or not base_ref
    ):
        return _emit(
            "reject",
            _rev_parse("HEAD^{tree}"),
            _rev_parse("HEAD^1"),
            _rev_parse("HEAD^2"),
            "invalid-input",
        )

    tree = _rev_parse("HEAD^{tree}")
    first_parent = _rev_parse("HEAD^1")
    second_parent = _rev_parse("HEAD^2")
    if not tree:
        return _emit("reject", tree, first_parent, second_parent,
                     "missing-commit")
    if not second_parent:
        return _emit("reject", tree, first_parent, second_parent,
                     "not-a-merge")
    if not first_parent:
        return _emit("reject", tree, first_parent, second_parent,
                     "missing-commit")
    if second_parent.lower() != head_sha.lower():
        return _emit("reject", tree, first_parent, second_parent,
                     "second-parent-mismatch")
    if first_parent.lower() == base_sha.lower():
        return _emit("accept", tree, first_parent, second_parent,
                     "base-unchanged")

    # The base moved after the event: fetch its history so the ancestry
    # checks below see commits the shallow checkout does not have.
    # No --filter: with GitHub, a filtered --unshallow of this clone aborts
    # inside git index-pack, and the full history takes a few seconds.
    shallow_result = _run_git(["rev-parse", "--is-shallow-repository"])
    if shallow_result is None or shallow_result.returncode != 0:
        return _emit("reject", tree, first_parent, second_parent, "git-error")
    fetch_args = ["fetch"]
    if shallow_result.stdout.strip() == "true":
        fetch_args.append("--unshallow")
    fetch_args += [
        "--no-tags",
        "origin",
        "--",
        f"refs/heads/{base_ref}",
    ]
    try:
        fetched = subprocess.run(
            ["git", *fetch_args],
            capture_output=True,
            text=True,
            timeout=FETCH_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return _emit("reject", tree, first_parent, second_parent,
                     "fetch-timeout")
    except OSError:
        return _emit("reject", tree, first_parent, second_parent, "git-error")
    if fetched.returncode != 0:
        return _emit("reject", tree, first_parent, second_parent,
                     "fetch-failed")

    contains = _is_ancestor(base_sha.lower(), first_parent.lower())
    if contains is None:
        return _emit("reject", tree, first_parent, second_parent, "git-error")
    if not contains:
        return _emit(
            "reject", tree, first_parent, second_parent,
            "first-parent-does-not-contain-event-base",
        )
    tip = _rev_parse("FETCH_HEAD")
    if not tip:
        return _emit("reject", tree, first_parent, second_parent, "git-error")
    on_base_branch = _is_ancestor(first_parent.lower(), tip.lower())
    if on_base_branch is None:
        return _emit("reject", tree, first_parent, second_parent, "git-error")
    if not on_base_branch:
        return _emit(
            "reject", tree, first_parent, second_parent,
            "first-parent-not-on-base-branch",
        )
    return _emit("accept", tree, first_parent, second_parent, "base-advanced")


if __name__ == "__main__":
    sys.exit(main())
