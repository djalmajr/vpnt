#!/usr/bin/env python3
"""Select light checks from a diff produced by git diff --name-only --no-renames -z.

The selector only feeds the light gate; it never selects a heavy job. Every
path it cannot map to a known family, and an empty diff, surface as the
explicit `shared_fallback` light check instead of a silent pass or a full
matrix. Rust slices get their own fixed, host-portable test filters; Rust
changes outside the map and the build manifests only get `rust_check`, which
runs cargo check without the full suite.
"""

import json
import sys


IPSEC_INSTANCE_PATHS = {
    b"src/tunneld/ipsec_instance.rs",
    b"src/tunneld/ipsec_instance_tests.rs",
}
OPENFORTIVPN_PREFIXES = (b"scripts/linux/", b"tests/fixtures/openfortivpn/")

# UI build and dependency configs enter the UI family, whose light checks run
# lint, typecheck and the unit suite.
UI_CONFIG_PATHS = {
    b"ui/index.html",
    b"ui/package.json",
    b"ui/bun.lock",
    b"ui/tsconfig.json",
    b"ui/vite.config.ts",
}

# Fixed prefix allowlist for Rust slices with their own portable test filter.
# The ipsec_instance family keeps its exact-path set above; all other Rust
# slices are prefix-matched (with a path/file boundary).
RUST_SLICE_PREFIXES = {
    "network": b"src/tunneld/network",
    "backend": b"src/tunneld/backend",
    "fortinet_network": b"src/tunneld/fortinet_network",
    "server": b"src/tunneld/server",
    "cleanup": b"src/tunneld/cleanup",
    "connection": b"src/connection",
    "broker": b"src/broker",
}

# Manifests, the lock and the build script change Rust typing: the same
# cargo check as Rust-outside-the-map changes.
MANIFEST_PATHS = {b"Cargo.toml", b"Cargo.lock", b"build.rs"}

# Rust outside the map: at least one portable check, never the full suite.
RUST_PREFIXES = (b"src/", b"examples/")


def changed_paths(data):
    if not data:
        return []
    paths = data.split(b"\0")
    if paths.pop():
        raise ValueError("changed paths must end with a NUL delimiter")
    if b"" in paths:
        raise ValueError("empty path entry in the diff")
    return paths


def matches_prefix(path, prefix):
    return (
        path == prefix
        or path.startswith(prefix + b"/")
        or path.startswith(prefix + b".")
        or path.startswith(prefix + b"_")
    )


def select_checks(paths):
    flags = {
        "ui": False,
        "ipsec_instance": False,
        "network": False,
        "backend": False,
        "fortinet_network": False,
        "server": False,
        "cleanup": False,
        "connection": False,
        "broker": False,
        "openfortivpn": False,
        "rust_check": False,
        "shared_fallback": not paths,
    }
    for path in paths:
        if path in IPSEC_INSTANCE_PATHS:
            flags["ipsec_instance"] = True
        elif path in UI_CONFIG_PATHS or path.startswith(b"ui/src/"):
            flags["ui"] = True
        elif path.startswith(OPENFORTIVPN_PREFIXES):
            flags["openfortivpn"] = True
        elif any(matches_prefix(path, prefix) for prefix in RUST_SLICE_PREFIXES.values()):
            for slice_name, prefix in RUST_SLICE_PREFIXES.items():
                if matches_prefix(path, prefix):
                    flags[slice_name] = True
        elif path in MANIFEST_PATHS:
            flags["rust_check"] = True
        elif path.startswith(RUST_PREFIXES) or (
            path.startswith(b"tests/") and path.endswith(b".rs")
        ):
            flags["rust_check"] = True
        else:
            # Shared inputs and paths outside the map never silently pass.
            flags["shared_fallback"] = True
    return flags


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
