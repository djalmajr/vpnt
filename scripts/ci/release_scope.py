#!/usr/bin/env python3
"""Select checks from a diff produced by git diff --name-only --no-renames -z."""

import json
import sys


IPSEC_INSTANCE_PATHS = {
    b"src/tunneld/ipsec_instance.rs",
    b"src/tunneld/ipsec_instance_tests.rs",
}
OPENFORTIVPN_PREFIXES = (b"scripts/linux/", b"tests/fixtures/openfortivpn/")


def changed_paths(data):
    if not data:
        return []
    paths = data.split(b"\0")
    if paths.pop():
        raise ValueError("changed paths must end with a NUL delimiter")
    if b"" in paths:
        raise ValueError("empty path entry in the diff")
    return paths


def select_checks(paths):
    selected = set()
    for path in paths:
        if path in IPSEC_INSTANCE_PATHS:
            selected.add("ipsec_instance")
        elif path == b"ui/index.html" or path.startswith(b"ui/src/"):
            selected.add("ui")
        elif path.startswith(OPENFORTIVPN_PREFIXES):
            selected.add("openfortivpn")
        else:
            # Shared inputs and paths outside the map require the full matrix.
            selected.clear()
            break
    return {
        "full": not selected,
        "ipsec_instance": "ipsec_instance" in selected,
        "ui": "ui" in selected,
        "openfortivpn": "openfortivpn" in selected,
    }


def main():
    try:
        paths = changed_paths(sys.stdin.buffer.read())
    except ValueError as error:
        print(f"release_scope: {error}", file=sys.stderr)
        return 2
    print(json.dumps(select_checks(paths)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
