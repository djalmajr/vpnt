#!/usr/bin/env python3
"""Run library test filters, listing each one first.

Usage: run_lib_filters.py --features <all|none> [--full] [FILTER...]

Each FILTER is listed with `-- --list FILTER` before it runs: a filter that
matches no test exits 0 with "0 passed", so counting the listing's
`<name>: test` lines is the only way to tell a real run from a silent no-op.
A filter with no match is reported and replaced by one whole-library run.
`--full`, or no filter at all, runs the whole library suite and nothing else.

`--features all` runs with --all-features, `--features none` with
--no-default-features. Filters must match `^[a-z0-9_]+(::[a-z0-9_]+)*$`; the
selection lists come from a workflow env var, so they are validated again here
before they reach cargo.

The cargo program is `cargo`; the environment variable VPNT_CI_CARGO overrides
it (only so the unit tests can point at a fake cargo script).
"""

import argparse
import os
import re
import subprocess
import sys


FILTER_RE = re.compile(r"[a-z0-9_]+(::[a-z0-9_]+)*")

FEATURES = {
    "all": "--all-features",
    "none": "--no-default-features",
}


def cargo_command(features):
    cargo = os.environ.get("VPNT_CI_CARGO") or "cargo"
    return [cargo, "+1.99.0", "test", "--locked", FEATURES[features], "--lib"]


def print_command(command):
    print("+ " + " ".join(command), flush=True)


def run(command):
    print_command(command)
    return subprocess.run(command).returncode


def list_tests(command, test_filter):
    """Run `--list` for one filter and return (exit code, matched tests)."""
    list_command = command + ["--", "--list", test_filter]
    print_command(list_command)
    result = subprocess.run(list_command, stdout=subprocess.PIPE, text=True)
    if result.returncode != 0:
        return result.returncode, 0
    matched = sum(1 for line in result.stdout.splitlines()
                  if line.endswith(": test"))
    return 0, matched


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Run library test filters after listing each one.")
    parser.add_argument("--features", required=True, choices=sorted(FEATURES))
    parser.add_argument("--full", action="store_true",
                        help="run the whole library suite")
    parser.add_argument("filters", nargs="*", metavar="FILTER")
    args = parser.parse_args(argv)

    rejected = [f for f in args.filters if not FILTER_RE.fullmatch(f)]
    if rejected:
        print("lib test filters rejected by validation: %r" % (rejected,),
              file=sys.stderr)
        return 2

    base = cargo_command(args.features)
    if args.full or not args.filters:
        return run(base)

    unmatched = []
    for test_filter in args.filters:
        code, matched = list_tests(base, test_filter)
        if code != 0:
            return code
        if matched == 0:
            unmatched.append(test_filter)
            continue
        code = run(base + [test_filter])
        if code != 0:
            return code

    if unmatched:
        for test_filter in unmatched:
            print("filter matched no tests: %s" % test_filter, flush=True)
        return run(base)
    return 0


if __name__ == "__main__":
    sys.exit(main())
