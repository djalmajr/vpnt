#!/usr/bin/env python3
"""Reuse a passed macos-oracles group when nothing it reads changed.

The release-PR workflow runs three oracle groups (installation, control,
network) on macos-15. A push that only touches ``docs/`` used to repeat all
of them. This script lets a group reuse a previous pass when the tree it
reads, the runner image and the architecture are identical, and refuses
on any doubt: no key, no approval, the group runs again.

Subcommands:

- ``key --group G`` prints the SHA-256 of the format version, the group,
  ``ImageOS``, ``ImageVersion``, ``RUNNER_ARCH`` and the
  ``git ls-tree -r -z HEAD`` entries (mode, type, object, path), minus
  the paths under ``docs/``. A missing or empty variable, or a git error,
  is no key.
- ``lookup --group G --record PATH`` approves only a regular file of at
  most 64 KiB, valid JSON with every field, the same recalculated key,
  group and repository, the expected commands in order, a valid run
  link, and an age between 0 and 14 days. It writes ``reused=true`` or
  ``reused=false`` to ``GITHUB_OUTPUT`` and one line to the log and to
  ``GITHUB_STEP_SUMMARY``. It always exits 0: refusal means "run".
- ``run --group G -- <command>`` runs an oracle, passing its output and
  exit code through (a signal becomes 128 + signum), and appends the
  command and its duration to the journal only when it exits 0.
- ``record --group G --journal PATH --record-out PATH`` writes a record
  only when the journal holds exactly the group's expected commands, in
  order, once each. There is no manual path to record: the workflow runs
  it with ``success()`` after every oracle passed.

The expected commands are one constant here and one set of workflow
steps; ``test_oracle_pass.py`` proves they are equal.
"""
import argparse
import datetime
import hashlib
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import time
from pathlib import Path

FORMAT = "oracle-pass-v1"
MAX_RECORD_BYTES = 64 * 1024
MAX_AGE_SECONDS = 14 * 24 * 60 * 60
DOCS_PREFIX = "docs/"

# The single exclusion: only paths under docs/ stay out of the key. A file
# named "docs", a "docs2/" directory and a "src/docs/" directory are all
# part of the tree the oracles may read, so they stay in.
def _excluded(path):
    return path.startswith(DOCS_PREFIX)


EXPECTED_COMMANDS = {
    "installation": [
        "python3 scripts/macos/check-installation.py",
        "python3 scripts/macos/check-installation-engine.py",
        "python3 scripts/macos/check-installation-package.py",
        "python3 scripts/macos/check-app-component.py",
    ],
    "control": [
        "python3 scripts/macos/check-broker.py",
        "python3 scripts/macos/check-admin-client.py",
        "python3 scripts/macos/check-component-client.py",
        "python3 scripts/macos/check-helper-channel.py",
        "python3 scripts/macos/check-profile-administration.py",
        "python3 scripts/macos/check-ipsec.py",
        "python3 scripts/macos/check-vici-deadlines.py",
        "python3 scripts/macos/check-ipsec-control.py",
    ],
    "network": [
        "python3 scripts/macos/check-route-policy.py",
        "python3 scripts/macos/check-ipsec-producer.py",
        "python3 scripts/macos/check-pfkey.py",
        "python3 scripts/macos/check-pfkey-reader.py",
    ],
}

SHA_RE = re.compile(r"[0-9a-fA-F]{40}")
REPOSITORY_RE = re.compile(r"[^\s/]+/[^\s/]+")
RUN_URL_RE = re.compile(r"https://github\.com/([^/\s]+)/([^/\s]+)/actions/runs/(\d+)")
TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _fail(message):
    print(f"oracle_pass: {message}", file=sys.stderr)
    return 1


def _run_git(args):
    try:
        return subprocess.run(["git", *args], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _env(name):
    value = os.environ.get(name, "")
    return value if value.strip() else None


def compute_key(group):
    """The reuse key, or None on any doubt (missing variable, git error)."""
    if group not in EXPECTED_COMMANDS:
        return None
    fields = []
    for label, value in (("format", FORMAT), ("group", group),
                         ("ImageOS", _env("ImageOS")),
                         ("ImageVersion", _env("ImageVersion")),
                         ("RUNNER_ARCH", _env("RUNNER_ARCH"))):
        if value is None:
            return None
        fields.append(f"{label}={value}")
    result = _run_git(["ls-tree", "-r", "-z", "HEAD"])
    if result is None or result.returncode != 0:
        return None
    digest = hashlib.sha256()
    for field in fields:
        digest.update(field.encode("utf-8") + b"\n")
    for entry in result.stdout.split(b"\0"):
        if not entry:
            continue
        # Entry: "<mode> <type> <object>\t<path>"; the path may contain
        # bytes the entry split must not corrupt, so split on the tab only.
        if b"\t" not in entry:
            return None
        path = entry.split(b"\t", 1)[1].decode("utf-8", "surrogateescape")
        if _excluded(path):
            continue
        digest.update(entry + b"\0")
    return digest.hexdigest()


def _head_tree():
    result = _run_git(["rev-parse", "--verify", "--quiet", "HEAD^{tree}"])
    if result is None or result.returncode != 0:
        return None
    value = result.stdout.decode("ascii", "replace").strip()
    return value if SHA_RE.fullmatch(value) else None


def _write_output(name, value):
    """Append one fixed ``name=value`` line to GITHUB_OUTPUT, if set."""
    path = _env("GITHUB_OUTPUT")
    if path is None:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{name}={value}\n")
    except OSError:
        print(f"oracle_pass: cannot write GITHUB_OUTPUT ({name})",
              file=sys.stderr)


def _write_summary(text):
    path = _env("GITHUB_STEP_SUMMARY")
    if path is None:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError:
        print("oracle_pass: cannot write GITHUB_STEP_SUMMARY",
              file=sys.stderr)


def _format_timestamp(moment):
    return moment.astimezone(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _parse_timestamp(value):
    if not isinstance(value, str) or not TIMESTAMP_RE.fullmatch(value):
        return None
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def _valid_run_url(value, repository):
    if not isinstance(value, str):
        return False
    match = RUN_URL_RE.fullmatch(value)
    if not match:
        return False
    return f"{match.group(1)}/{match.group(2)}" == repository


def _is_number(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:  # an integer too large for a float
        return False


def validate_record(data, *, group, key, repository, now):
    """Return (True, "") when the record may be reused, else (False, reason).

    The recorded pull-request sha and tested tree are provenance of the
    original run, not reuse criteria: a docs-only push changes both while
    the key (which excludes docs/) stays the same. Only their shape is
    checked here.
    """
    if not isinstance(data, dict):
        return False, "record-not-json-object"
    required = {"format", "key", "group", "repository", "pull_request_sha",
                "tree", "commands", "run_url", "attempt", "recorded_at",
                "receipt_counts"}
    if set(data) != required:
        return False, "record-missing-fields"
    if data["format"] != FORMAT:
        return False, "record-wrong-format"
    if data["group"] != group:
        return False, "record-wrong-group"
    if key is None:
        return False, "no-key"
    if data["key"] != key:
        return False, "key-mismatch"
    if not isinstance(data["repository"], str) or not REPOSITORY_RE.fullmatch(
            data["repository"]):
        return False, "record-invalid-repository"
    if data["repository"] != repository:
        return False, "record-repository-mismatch"
    if not isinstance(data["pull_request_sha"], str) or not SHA_RE.fullmatch(
            data["pull_request_sha"]):
        return False, "record-invalid-pull-request-sha"
    if not isinstance(data["tree"], str) or not SHA_RE.fullmatch(data["tree"]):
        return False, "record-invalid-tree"
    commands = data["commands"]
    if not isinstance(commands, list):
        return False, "record-invalid-commands"
    seen = []
    for entry in commands:
        if not isinstance(entry, dict) or set(entry) != {
                "command", "duration_seconds"}:
            return False, "record-invalid-commands"
        if not isinstance(entry["command"], str):
            return False, "record-invalid-commands"
        if not _is_number(entry["duration_seconds"]) \
                or entry["duration_seconds"] < 0:
            return False, "record-invalid-commands"
        seen.append(entry["command"])
    if seen != EXPECTED_COMMANDS[group]:
        return False, "record-commands-mismatch"
    if not _valid_run_url(data["run_url"], data["repository"]):
        return False, "record-invalid-run-url"
    if not isinstance(data["attempt"], int) or isinstance(
            data["attempt"], bool) or data["attempt"] < 1:
        return False, "record-invalid-attempt"
    recorded_at = _parse_timestamp(data["recorded_at"])
    if recorded_at is None:
        return False, "record-invalid-timestamp"
    age = (now - recorded_at).total_seconds()
    if age < 0:
        return False, "record-from-the-future"
    if age > MAX_AGE_SECONDS:
        return False, "record-expired"
    counts = data["receipt_counts"]
    if not isinstance(counts, dict) or any(
            not isinstance(k, str) or not isinstance(v, int)
            or isinstance(v, bool) or v < 0 for k, v in counts.items()):
        return False, "record-invalid-receipt-counts"
    return True, ""


def do_lookup(args):
    group = args.group
    if group not in EXPECTED_COMMANDS:
        return _fail(f"unknown group: {group}")
    if _env("ORACLE_CI_FULL") in ("1", "true"):
        return _decide(group, False, "label-ci-full")
    repository = _env("GITHUB_REPOSITORY")
    if repository is None or not REPOSITORY_RE.fullmatch(repository):
        return _decide(group, False, "no-repository")
    try:
        info = os.lstat(args.record)
    except OSError:
        return _decide(group, False, "record-missing")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return _decide(group, False, "record-not-a-regular-file")
    if info.st_size > MAX_RECORD_BYTES:
        return _decide(group, False, "record-too-large")
    try:
        raw = Path(args.record).read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        # ValueError covers bad UTF-8, bad JSON and an oversized integer.
        return _decide(group, False, "record-invalid-json")
    ok, reason = validate_record(
        data, group=group, key=compute_key(group), repository=repository,
        now=datetime.datetime.now(datetime.timezone.utc))
    if not ok:
        return _decide(group, False, reason)
    return _decide(group, True, "", data["run_url"])


def _decide(group, reused, reason, run_url=""):
    _write_output("reused", "true" if reused else "false")
    if reused:
        print(f"oracle_pass: reused=true group={group} run_url={run_url}")
        _write_summary(f"reused group={group} run_url={run_url}")
    else:
        print(f"oracle_pass: reused=false group={group} reason={reason}")
        _write_summary(f"run group={group} reason={reason}")
    return 0


def do_run(args):
    if args.group not in EXPECTED_COMMANDS:
        return _fail(f"unknown group: {args.group}")
    if not args.run_command:
        return _fail("run needs a command after --")
    started = time.monotonic()
    try:
        result = subprocess.run(args.run_command)
    except OSError as error:
        print(f"oracle_pass: cannot start {args.run_command[0]}: {error}",
              file=sys.stderr)
        return 1
    duration = time.monotonic() - started
    if result.returncode != 0:
        if result.returncode < 0:
            # Killed by a signal: surface the shell convention 128 + signum.
            return 128 + (-result.returncode)
        return result.returncode
    journal = _env("ORACLE_JOURNAL")
    if journal is None:
        print("oracle_pass: ORACLE_JOURNAL is not set; not journaling",
              file=sys.stderr)
        return 0
    try:
        with open(journal, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({
                "command": " ".join(args.run_command),
                "duration_seconds": round(duration, 3),
            }) + "\n")
    except OSError as error:
        # The oracle passed: only the reuse is lost, `record` refuses.
        print(f"oracle_pass: cannot append to journal: {error}",
              file=sys.stderr)
    return 0


def _receipt_counts(group):
    """Case counts from the receipts the group's oracles already write.

    Each ``check-*.py`` writes ``output/fixtures/<name>/receipt.json`` with
    one entry per baseline, mutation and restoration. Those entries are
    per-case results (``exit``, ``command``), not aggregate counts, so this
    copies only how many case entries the receipt holds, and omits the
    script when it has no readable receipt.
    """
    counts = {}
    for command in EXPECTED_COMMANDS[group]:
        parts = shlex.split(command)
        if len(parts) != 2 or parts[0] != "python3":
            continue
        script = Path(parts[1])
        try:
            text = script.read_text(encoding="utf-8")
        except OSError:
            continue
        match = re.search(r"REPORTS\s*=\s*ROOT\s*/\s*['\"]([^'\"]+)['\"]",
                          text)
        if not match:
            continue
        try:
            receipt = json.loads((Path(match.group(1)) / "receipt.json"
                                  ).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(receipt, dict):
            # Case entries carry an exit code; metadata such as
            # sourceSha256 does not.
            counts[script.as_posix()] = sum(
                1 for value in receipt.values()
                if isinstance(value, dict)
                and isinstance(value.get("exit"), int)
                and not isinstance(value.get("exit"), bool))
    return counts


def do_record(args):
    if args.group not in EXPECTED_COMMANDS:
        return _fail(f"unknown group: {args.group}")
    repository = _env("GITHUB_REPOSITORY")
    pr_sha = _env("ORACLE_PR_SHA")
    run_url = _env("ORACLE_RUN_URL")
    attempt_raw = _env("GITHUB_RUN_ATTEMPT")
    try:
        attempt = int(attempt_raw) if attempt_raw else None
    except ValueError:
        attempt = None
    if repository is None or not REPOSITORY_RE.fullmatch(repository):
        return _fail("no repository")
    if pr_sha is None or not SHA_RE.fullmatch(pr_sha):
        return _fail("no pull request sha")
    if not _valid_run_url(run_url, repository):
        return _fail("invalid run url")
    if not attempt or attempt < 1:
        return _fail("no run attempt")
    key = compute_key(args.group)
    if key is None:
        return _fail("no key")
    tree = _head_tree()
    if tree is None:
        return _fail("no tree")
    try:
        lines = Path(args.journal).read_text(encoding="utf-8").splitlines()
    except OSError:
        return _fail("journal missing")
    journal = []
    for line in lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return _fail("journal has a malformed line")
        if not isinstance(entry, dict) or set(entry) != {
                "command", "duration_seconds"} \
                or not isinstance(entry["command"], str) \
                or not _is_number(entry["duration_seconds"]) \
                or entry["duration_seconds"] < 0:
            return _fail("journal has a malformed entry")
        journal.append(entry)
    if [entry["command"] for entry in journal] != EXPECTED_COMMANDS[args.group]:
        return _fail("journal does not hold the expected commands in order")
    record = {
        "format": FORMAT,
        "key": key,
        "group": args.group,
        "repository": repository,
        "pull_request_sha": pr_sha,
        "tree": tree,
        "commands": journal,
        "run_url": run_url,
        "attempt": attempt,
        "recorded_at": _format_timestamp(
            datetime.datetime.now(datetime.timezone.utc)),
        "receipt_counts": _receipt_counts(args.group),
    }
    destination = Path(args.record_out)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + ".tmp")
        temporary.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        os.replace(temporary, destination)
    except OSError as error:
        return _fail(f"cannot write record: {error}")
    print(f"oracle_pass: recorded group={args.group} run_url={run_url}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="oracle_pass.py")
    sub = parser.add_subparsers(dest="command", required=True)
    key_parser = sub.add_parser("key")
    key_parser.add_argument("--group", required=True)
    key_parser.set_defaults(func=_do_key)
    lookup_parser = sub.add_parser("lookup")
    lookup_parser.add_argument("--group", required=True)
    lookup_parser.add_argument("--record", required=True)
    lookup_parser.set_defaults(func=do_lookup)
    run_parser = sub.add_parser("run")
    run_parser.add_argument("--group", required=True)
    run_parser.add_argument("run_command", nargs=argparse.REMAINDER)
    run_parser.set_defaults(func=do_run)
    record_parser = sub.add_parser("record")
    record_parser.add_argument("--group", required=True)
    record_parser.add_argument("--journal", required=True)
    record_parser.add_argument("--record-out", required=True)
    record_parser.set_defaults(func=do_record)
    args = parser.parse_args(argv)
    if args.command == "run" and args.run_command[:1] == ["--"]:
        args.run_command = args.run_command[1:]
    return args.func(args)


def _do_key(args):
    key = compute_key(args.group)
    if key is None:
        return _fail("no key")
    _write_output("hash", key)
    print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
