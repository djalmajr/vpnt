#!/usr/bin/env python3
"""Select light checks from a diff produced by git diff --name-only --no-renames -z.

The selector only feeds the light gate; it never selects a heavy job. Every
path it cannot map to a known family, and an empty diff, surface as the
explicit `shared_fallback` light check instead of a silent pass or a full
matrix. Rust slices get their own fixed, host-portable test filters. Test
modules included by their parent (`src/<path>/<mod>_tests.rs` and files under
`src/<path>/<mod>/tests/`) select the parent module's filter; a file under
`tests/` selects the integration test it belongs to, and shared test support
selects every integration test. Rust changes outside the map and the build
manifests get `rust_check`, which runs the portable library suite instead of a
bare cargo check.

The same diff also feeds the light macOS job: `macos_lib_filters` lists the
library filters whose modules compile on macOS (a filter under a Linux-only
module is left out), `macos_full_lib` requests the whole library suite for
manifest changes and for Rust changes outside the map that are not under a
Linux-only module, and `macos` is true when either applies.
"""

import json
import os
import re
import sys
from pathlib import Path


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
# slices are prefix-matched (with a path/file boundary). A parent module in
# this map also owns the test modules it includes (for example
# `src/tunneld/backend_tests.rs` and `src/tunneld/backend/tests/x.rs` keep
# the existing `backend` filter).
RUST_SLICE_PREFIXES = {
    "network": b"src/tunneld/network",
    "backend": b"src/tunneld/backend",
    "fortinet_network": b"src/tunneld/fortinet_network",
    "server": b"src/tunneld/server",
    "cleanup": b"src/tunneld/cleanup",
    "connection": b"src/connection",
    "broker": b"src/broker",
}

# Slices whose modules also compile on macOS, so their filter joins the macOS
# selection. The other slices live under `tunneld`, which is Linux-only.
MACOS_LIB_SLICES = {"connection", "broker"}

# Top-level modules of src/lib.rs that are declared only for Linux (see
# `#[cfg(target_os = "linux")]` and `#[cfg(all(test, target_os = "linux"))]`).
# The macOS light job cannot compile or run them; test_release_scope.py keeps
# this set in sync with src/lib.rs.
LINUX_ONLY_MODULES = {
    "tunneld",
    "netd",
    "netlease",
    "secret_service",
    "tunnel_policy",
    "test_support",
}

# Manifests, the lock and the build script change Rust typing: the same
# portable library suite as Rust-outside-the-map changes.
MANIFEST_PATHS = {b"Cargo.toml", b"Cargo.lock", b"build.rs"}

# Rust outside the map: at least the portable library suite, never a silent
# pass. `src/` files take a derived parent filter when they are test modules.
RUST_PREFIXES = (b"src/", b"examples/")

# Repo root resolved from this script so the integration-target checks do not
# depend on the caller's working directory.
REPO_ROOT = Path(__file__).resolve().parents[2]

# Shell-safe names accepted in the selection lists. The selector only emits
# these, and the workflow steps validate again before running cargo.
INTEGRATION_NAME_RE = re.compile(rb"^[a-z0-9_]+$")
LIB_FILTER_RE = re.compile(rb"^[a-z0-9_]+(::[a-z0-9_]+)*$")

# Shared support under tests/ always runs the whole integration suite; other
# directories select `tests/<dir>.rs` when that target exists.
TESTS_SUPPORT_DIRS = {b"common", b"browser", b"fixtures"}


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


def integration_target_exists(name):
    """True when Cargo builds `tests/<name>.rs` at the checked-out head."""
    if not INTEGRATION_NAME_RE.fullmatch(name):
        return False
    tests_dir = os.fsencode(REPO_ROOT / "tests")
    return os.path.isfile(tests_dir + b"/" + name + b".rs")


def derive_lib_filter(path):
    """Parent-module filter for a parent-included test module, else None.

    `src/<path>/<mod>_tests.rs` and any `.rs` file under
    `src/<path>/<mod>/tests/` compile into the module that includes them, so
    they select that module's portable filter. A derived name that would not
    survive the workflow's shell validation returns None, so the caller
    requests the full portable library suite instead of the filtered run.
    """
    rel = path[len(b"src/"):]
    if path.endswith(b"_tests.rs"):
        module = rel[: -len(b"_tests.rs")].replace(b"/", b"::")
    elif path.endswith(b".rs") and b"/tests/" in path:
        parts = rel.split(b"/")
        module = b"::".join(parts[: parts.index(b"tests")])
    else:
        return None
    if not LIB_FILTER_RE.fullmatch(module):
        return None
    return module.decode("utf-8")


def is_linux_only(path):
    """True when a Rust path belongs to a Linux-only top-level module.

    Only `src/` paths can be Linux-only: their first component, minus a `.rs`
    suffix (`src/netd/x.rs`, `src/netd.rs`), names the module. `examples/`
    paths are portable.
    """
    if not path.startswith(b"src/"):
        return False
    first = path[len(b"src/"):].split(b"/", 1)[0]
    if first.endswith(b".rs"):
        first = first[: -len(b".rs")]
    return first.decode("utf-8", "replace") in LINUX_ONLY_MODULES


def integration_selection(path):
    """Integration pick for a path under tests/: ("test", name), "all" or
    "shared".

    `tests/<name>.rs` selects its own target; a file under `tests/<dir>/`
    selects `tests/<dir>.rs` when it exists. Shared support (the support
    directories, or a directory whose target is missing or rejected by
    validation) runs every integration test. A non-Rust file at the top of
    tests/ keeps the shared fallback.
    """
    rest = path[len(b"tests/"):]
    if b"/" not in rest:
        if not rest.endswith(b".rs"):
            return ("shared", None)
        name = rest[: -len(b".rs")]
        if integration_target_exists(name):
            return ("test", name.decode("utf-8"))
        # Deleted or validation-rejected target: keep the whole suite green.
        return ("all", None)
    top = rest.split(b"/", 1)[0]
    if top in TESTS_SUPPORT_DIRS:
        return ("all", None)
    if integration_target_exists(top):
        return ("test", top.decode("utf-8"))
    return ("all", None)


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
        "integration_check": False,
        "integration_tests": [],
        "all_integration_tests": False,
        "lib_filter_check": False,
        "lib_filters": [],
        "macos_lib_filters": [],
        "macos_full_lib": False,
        "macos": False,
    }
    integration_tests = set()
    lib_filters = set()
    macos_filters = set()
    macos_full = False
    all_integration = False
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
                    if slice_name in MACOS_LIB_SLICES:
                        macos_filters.add(slice_name)
        elif path in MANIFEST_PATHS:
            flags["rust_check"] = True
            macos_full = True
        elif path.startswith(b"src/"):
            derived = derive_lib_filter(path)
            if derived is None:
                flags["rust_check"] = True
                if not is_linux_only(path):
                    macos_full = True
            else:
                lib_filters.add(derived)
                if derived.split("::", 1)[0] not in LINUX_ONLY_MODULES:
                    macos_filters.add(derived)
        elif path.startswith(b"tests/"):
            kind, name = integration_selection(path)
            if kind == "test":
                integration_tests.add(name)
            elif kind == "all":
                all_integration = True
            else:
                flags["shared_fallback"] = True
        elif path.startswith(RUST_PREFIXES):
            flags["rust_check"] = True
            if not is_linux_only(path):
                macos_full = True
        else:
            # Shared inputs and paths outside the map never silently pass.
            flags["shared_fallback"] = True
    flags["integration_tests"] = sorted(integration_tests)
    flags["all_integration_tests"] = all_integration
    flags["integration_check"] = all_integration or bool(integration_tests)
    flags["lib_filters"] = sorted(lib_filters)
    flags["lib_filter_check"] = bool(lib_filters)
    flags["macos_lib_filters"] = sorted(macos_filters)
    flags["macos_full_lib"] = macos_full
    flags["macos"] = bool(macos_filters) or macos_full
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
