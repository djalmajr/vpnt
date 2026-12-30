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

try:
    import tomllib
except ImportError:  # pragma: no cover - python < 3.11 has no tomllib
    tomllib = None


IPSEC_INSTANCE_PATHS = {
    b"src/tunneld/ipsec_instance.rs",
    b"src/tunneld/ipsec_instance_tests.rs",
}
OPENFORTIVPN_PREFIXES = (b"scripts/linux/", b"tests/fixtures/openfortivpn/")

# UI build, dependency and lint configs, and the e2e suite (which lint and
# typecheck now cover), enter the UI family, whose light checks run
# lint, typecheck and the unit suite.
UI_CONFIG_PATHS = {
    b"ui/index.html",
    b"ui/package.json",
    b"ui/bun.lock",
    b"ui/tsconfig.json",
    b"ui/vite.config.ts",
    b"ui/biome.json",
}
UI_E2E_PREFIX = b"ui/e2e/"

# UI sources and the Tear model tests under ui/tear/, whose gate runs in the
# same light checks.
UI_PREFIXES = (b"ui/src/", b"ui/tear/")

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
    "single_instance",
    "tunnel_policy",
}

# Manifests, the lock and the build script change Rust typing: the same
# portable library suite as Rust-outside-the-map changes.
MANIFEST_PATHS = {b"Cargo.toml", b"Cargo.lock", b"build.rs"}

# Manifests whose base/head contents the release-scope job exports (see
# VPNT_CI_MANIFESTS_DIR below) for field-level classification. A narrow
# manifest does not trigger its family; everything else is broad.
CLASSIFIED_MANIFEST_PATHS = {
    b"Cargo.toml",
    b"Cargo.lock",
    b"build.rs",
    b"ui/package.json",
    b"ui/bun.lock",
}
MANIFESTS_DIR_ENV = "VPNT_CI_MANIFESTS_DIR"

# Scripts invoked by the workflows (bun run lint/typecheck/build in
# check.yml); changing one of their values is always broad.
WORKFLOW_INVOKED_SCRIPTS = {"lint", "typecheck", "build"}

# Lifecycle scripts `bun install` can run, plus `dependencies` (kept here so
# a script named after the top-level field never slips through as narrow).
# Changing one is always broad. Names starting with `pre`/`post` are broad
# too, because they may be hooks of another script (`prebuild`, `postlint`);
# that prefix rule also covers the `pre*`/`post*` entries below, so the set
# is defence in depth, not the only guard for those names.
LIFECYCLE_SCRIPTS = {
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preprepare",
    "postprepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "dependencies",
}


def _script_change_is_broad(name):
    """True when a changed script name can never be a narrow change.

    Narrow only when the name is none of: a workflow-invoked script, a
    lifecycle script, or a `pre*`/`post*` hook of another script. On any
    doubt the change is broad.
    """
    return (
        name in WORKFLOW_INVOKED_SCRIPTS
        or name in LIFECYCLE_SCRIPTS
        or name.startswith("pre")
        or name.startswith("post")
    )


def _reject_json_constant(name):
    raise ValueError(f"invalid JSON constant: {name}")


def _object_without_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _strict_json_loads(data):
    """json.loads that rejects non-standard constants and duplicate keys.

    Python's json accepts `NaN`/`Infinity`/`-Infinity` and last-key-wins
    duplicates, neither of which is valid JSON for the tools that consume
    the manifest. The caller treats ValueError as broad. Bytes are decoded
    explicitly as UTF-8 (a BOM is tolerated): json.loads on bytes would
    sniff UTF-16/UTF-32, which the tools that consume the manifest reject.
    """
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8-sig")
    return json.loads(
        data,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_object_without_duplicates,
    )


_WHITESPACE_BYTES = b" \t\r\n\f\v"
_STRUCTURAL_BYTES = b"{}[],:"


def _strip_whitespace_outside_strings(data):
    """Remove formatting whitespace outside JSON strings only.

    A minimal tokenizer over bytes: inside a string every byte (including
    whitespace and `"`) is kept verbatim; a backslash escapes the next byte,
    so `\\"` does not end the string and `\\\\` does not escape the quote
    after it. Outside strings, a whitespace run is dropped only when it is
    adjacent to a structural character (`{ } [ ] , :`) or to the start or
    end of the file. Whitespace between two non-structural bytes (`tr ue`,
    `1 1`) is kept, so splitting a bare token no longer compares equal to
    the un-split token and classifies broad. A `/` outside a string starts
    a JSONC comment, whose newline matters; the function returns None and
    the change is broad.
    """
    out = bytearray()
    in_string = False
    escaped = False
    prev_significant = None
    index = 0
    while index < len(data):
        byte = data[index]
        index += 1
        if not in_string and byte == 0x2F:  # a JSONC comment: broad
            return None
        if in_string:
            out.append(byte)
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
            if byte not in _WHITESPACE_BYTES:
                prev_significant = byte
        elif byte == 0x22:
            in_string = True
            out.append(byte)
            prev_significant = byte
        elif byte in _WHITESPACE_BYTES:
            next_significant = None
            lookahead = index
            while lookahead < len(data):
                if data[lookahead] not in _WHITESPACE_BYTES:
                    next_significant = data[lookahead]
                    break
                lookahead += 1
            if (
                prev_significant is None
                or next_significant is None
                or prev_significant in _STRUCTURAL_BYTES
                or next_significant in _STRUCTURAL_BYTES
            ):
                continue
            out.append(byte)
        else:
            out.append(byte)
            prev_significant = byte
    return bytes(out)

# package.* fields that carry no build behaviour.
CARGO_NARROW_PACKAGE_FIELDS = {
    "description",
    "homepage",
    "documentation",
    "license",
    "keywords",
    "categories",
}

# Narrow string fields: the head value must be a string (or the workspace
# inheritance form below). The remaining narrow fields must be lists of
# strings. Any other type -- integer, float (including inf/nan), boolean,
# date/time, a bare string where a list belongs, a list with a non-string
# item -- is invalid content for cargo and therefore broad.
CARGO_NARROW_STRING_FIELDS = {
    "description",
    "homepage",
    "documentation",
    "license",
}


def _narrow_cargo_value_ok(field, value):
    """True when a narrow Cargo.toml field's head value has cargo's type."""
    if value is _MISSING:
        return True  # field removed: cargo accepts its absence
    if isinstance(value, dict):
        # The inherited form `{ workspace = true }` is valid only when the
        # workspace root defines the field; this crate has no workspace, and
        # checking another manifest is out of reach here, so it is broad.
        return False
    if field in CARGO_NARROW_STRING_FIELDS:
        return isinstance(value, str)
    return isinstance(value, list) and all(
        isinstance(item, str) for item in value)

_MISSING = object()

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

# Files under src/ that integration tests pull in with a literal include!: a
# change to one also runs the whole integration suite, like the shared support
# under tests/. test_release_scope.py keeps this set in sync with tests/.
SRC_INCLUDED_BY_INTEGRATION = {b"src/test_support/writer.rs"}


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


def _diff_paths(base, head, prefix=()):
    """Yield the key paths whose values differ between parsed TOML values."""
    if base == head:
        return
    if isinstance(base, dict) and isinstance(head, dict):
        for key in set(base) | set(head):
            yield from _diff_paths(
                base.get(key, _MISSING), head.get(key, _MISSING),
                prefix + (key,))
    else:
        yield prefix


def _package_json_narrow(base_bytes, head_bytes):
    try:
        base = _strict_json_loads(base_bytes)
        head = _strict_json_loads(head_bytes)
    except (ValueError, UnicodeDecodeError):
        return False
    if not isinstance(base, dict) or not isinstance(head, dict):
        return False
    changed = {
        key for key in set(base) | set(head)
        if base.get(key, _MISSING) != head.get(key, _MISSING)
    }
    if not changed:
        return True
    if changed != {"scripts"}:
        return False
    base_scripts = base.get("scripts", {})
    head_scripts = head.get("scripts", {})
    if not isinstance(base_scripts, dict) or not isinstance(head_scripts, dict):
        return False
    for name in set(base_scripts) | set(head_scripts):
        if base_scripts.get(name, _MISSING) == head_scripts.get(name, _MISSING):
            continue
        if not name or _script_change_is_broad(name):
            return False
        # A script value must be a string in the head; a non-string value
        # is invalid content for the tool that would run it.
        head_value = head_scripts.get(name, _MISSING)
        if head_value is not _MISSING and not isinstance(head_value, str):
            return False
    return True


def _cargo_toml_narrow(base_bytes, head_bytes):
    if tomllib is None:
        return False
    try:
        base = tomllib.loads(base_bytes.decode("utf-8"))
        head = tomllib.loads(head_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    if base == head:
        return True
    head_package = head.get("package") if isinstance(head, dict) else None
    for path in _diff_paths(base, head):
        if (len(path) != 2 or path[0] != "package"
                or path[1] not in CARGO_NARROW_PACKAGE_FIELDS):
            return False
        if not isinstance(head_package, dict):
            return False
        if not _narrow_cargo_value_ok(
                path[1], head_package.get(path[1], _MISSING)):
            return False
    return True


def _cargo_lock_narrow(base_bytes, head_bytes):
    if base_bytes == head_bytes:
        return True
    base_lines = base_bytes.splitlines()
    head_lines = head_bytes.splitlines()
    if len(base_lines) != len(head_lines):
        return False
    header = None
    for index, line in enumerate(base_lines):
        if line.startswith(b"[[package]]"):
            break
        if header is None and re.match(rb"version\s*=", line):
            header = index
    if header is None:
        return False
    # The head's header line itself must be a lockfile version this cargo
    # reads, spelled canonically: 3 or 4. Anything else (leading zeros,
    # older or future versions, quoted, garbage) is broad.
    if not re.fullmatch(rb"version[ \t]*=[ \t]*[34]", head_lines[header]):
        return False
    changed = [i for i, (a, b) in enumerate(zip(base_lines, head_lines)) if a != b]
    return changed == [header]


def classify_manifest(path, base_bytes, head_bytes):
    """"broad"/"narrow" for one manifest's base/head contents.

    Fail-safe: a missing side, unparsable content, or any change outside
    the narrow rules is broad. `build.rs` is always broad.
    """
    if base_bytes is None or head_bytes is None:
        return "broad"
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    if path == "ui/package.json":
        return "narrow" if _package_json_narrow(base_bytes, head_bytes) else "broad"
    if path == "Cargo.toml":
        return "narrow" if _cargo_toml_narrow(base_bytes, head_bytes) else "broad"
    if path == "Cargo.lock":
        return "narrow" if _cargo_lock_narrow(base_bytes, head_bytes) else "broad"
    if path == "ui/bun.lock":
        base_stripped = _strip_whitespace_outside_strings(base_bytes)
        head_stripped = _strip_whitespace_outside_strings(head_bytes)
        return (
            "narrow"
            if base_stripped is not None and base_stripped == head_stripped
            else "broad"
        )
    return "broad"


def manifest_blobs(path, manifests_dir=None):
    """(base, head) bytes exported under <dir>/base/<path>, <dir>/head/<path>.

    A missing directory, variable, or file yields None for that side, which
    classify_manifest treats as broad.
    """
    if manifests_dir is None:
        manifests_dir = os.environ.get(MANIFESTS_DIR_ENV)
    if not manifests_dir:
        return (None, None)
    rel = path.decode("utf-8", "replace") if isinstance(path, bytes) else path
    root = Path(manifests_dir)

    def read(side):
        try:
            return (root / side / rel).read_bytes()
        except OSError:
            return None

    return (read("base"), read("head"))


def select_checks(paths, manifests_dir=None):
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
        if path in CLASSIFIED_MANIFEST_PATHS:
            base_bytes, head_bytes = manifest_blobs(path, manifests_dir)
            if classify_manifest(path, base_bytes, head_bytes) == "narrow":
                continue
        if path in IPSEC_INSTANCE_PATHS:
            flags["ipsec_instance"] = True
        elif (
            path in UI_CONFIG_PATHS
            or path.startswith(UI_PREFIXES)
            or path.startswith(UI_E2E_PREFIX)
        ):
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
            if path in SRC_INCLUDED_BY_INTEGRATION:
                all_integration = True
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
