#!/usr/bin/env python3
"""Exercise the release selector's command-line contract."""

import json
from pathlib import Path
import re
import subprocess
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_scope  # noqa: E402

SCRIPT = Path(__file__).with_name("release_scope.py")
REPO_ROOT = SCRIPT.resolve().parents[2]
# The two cfg forms that make a src/lib.rs module Linux-only.
LINUX_ONLY_CFG = (
    '#[cfg(target_os = "linux")]',
    '#[cfg(all(test, target_os = "linux"))]',
)
IPSEC = b"src/tunneld/ipsec_instance.rs"
UI = b"ui/src/components/VpnCard.tsx"
CLIENT = b"scripts/linux/check-openfortivpn-pin.sh"


def linux_only_modules_from_lib_rs():
    """Top-level src/lib.rs modules gated on Linux only, read from the source."""
    modules = set()
    pending_cfg = None
    for line in (REPO_ROOT / "src" / "lib.rs").read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("#[cfg("):
            pending_cfg = stripped
        elif stripped.startswith("#["):
            # Another attribute (for example #[path]) keeps the pending cfg.
            continue
        else:
            match = re.fullmatch(r"(?:pub )?mod ([a-z0-9_]+);", stripped)
            if match and pending_cfg in LINUX_ONLY_CFG:
                modules.add(match.group(1))
            if stripped:
                pending_cfg = None
    return modules


class ReleaseScopeTests(unittest.TestCase):
    def run_selector(self, data):
        return subprocess.run(
            [sys.executable, str(SCRIPT)], input=data, capture_output=True,
        )

    def assert_selection(self, paths, *selected, rust_check=False, shared=False,
                         integration=(), integration_all=False, lib_filters=(),
                         macos_lib_filters=(), macos_full_lib=False, macos=None):
        result = self.run_selector(b"".join(path + b"\0" for path in paths))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        if macos is None:
            macos = bool(macos_lib_filters) or macos_full_lib
        expected = {
            "ui": "ui" in selected,
            "ipsec_instance": "ipsec_instance" in selected,
            "network": "network" in selected,
            "backend": "backend" in selected,
            "fortinet_network": "fortinet_network" in selected,
            "server": "server" in selected,
            "cleanup": "cleanup" in selected,
            "connection": "connection" in selected,
            "broker": "broker" in selected,
            "openfortivpn": "openfortivpn" in selected,
            "rust_check": rust_check,
            "shared_fallback": shared,
            "integration_check": integration_all or bool(integration),
            "integration_tests": sorted(integration),
            "all_integration_tests": integration_all,
            "lib_filter_check": bool(lib_filters),
            "lib_filters": sorted(lib_filters),
            "macos_lib_filters": sorted(macos_lib_filters),
            "macos_full_lib": macos_full_lib,
            "macos": macos,
        }
        self.assertEqual(json.loads(result.stdout), expected)
        for path in paths:
            self.assertNotIn(path, result.stdout)

    def test_selects_only_the_affected_families(self):
        for path, family in (
            (IPSEC, "ipsec_instance"),
            (b"src/tunneld/ipsec_instance_tests.rs", "ipsec_instance"),
            (UI, "ui"),
            (b"ui/index.html", "ui"),
            (b"ui/src/foo\nbar.tsx", "ui"),
            (b"ui/package.json", "ui"),
            (b"ui/bun.lock", "ui"),
            (b"ui/tsconfig.json", "ui"),
            (b"ui/vite.config.ts", "ui"),
            (CLIENT, "openfortivpn"),
            (b"tests/fixtures/openfortivpn/local_ipcp_scope.c", "openfortivpn"),
            (b"src/tunneld/network.rs", "network"),
            (b"src/tunneld/backend.rs", "backend"),
            (b"src/tunneld/fortinet_network.rs", "fortinet_network"),
            (b"src/tunneld/server.rs", "server"),
            (b"src/tunneld/server_tests.rs", "server"),
            (b"src/tunneld/cleanup.rs", "cleanup"),
            (b"src/connection/ssl.rs", "connection"),
            (b"src/broker/mod.rs", "broker"),
            (b"src/broker/linux.rs", "broker"),
        ):
            with self.subTest(path=path):
                macos = (family,) if family in ("connection", "broker") else ()
                self.assert_selection([path], family, macos_lib_filters=macos)

    def test_manifests_and_rust_outside_the_map_run_the_portable_suite(self):
        for path in (b"Cargo.toml", b"Cargo.lock", b"build.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True, macos_full_lib=True)
        for path in (b"src/app.rs", b"src/lib.rs", b"src/localization.rs",
                     b"examples/ovpn_probe.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True, macos_full_lib=True)
        # Linux-only modules have no macOS library to run.
        for path in (b"src/tunneld/protocol.rs", IPSEC + b".bak"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True)

    def test_integration_tests_select_their_own_target(self):
        for path, target in (
            (b"tests/vici.rs", "vici"),
            (b"tests/preview.rs", "preview"),
            (b"tests/ovpn_session/fixture.rs", "ovpn_session"),
            (b"tests/ovpn_session/deep/nested/fixture.rs", "ovpn_session"),
            (b"tests/vici_deadlines/peer.rs", "vici_deadlines"),
        ):
            with self.subTest(path=path):
                self.assert_selection([path], integration=(target,))

    def test_shared_test_support_selects_every_integration_test(self):
        for path in (
            b"tests/common/routes.rs",
            b"tests/browser/component.js",
            b"tests/installation/fixture.rs",
            b"tests/installation/forge.py",
            b"tests/fixtures/other/foo.c",
            b"tests/fixtures/charon_config.rs",
        ):
            with self.subTest(path=path):
                self.assert_selection([path], integration_all=True)

    def test_parent_included_test_modules_select_the_parent_filter(self):
        macos_filters = {
            # Only this parent module compiles on macOS.
            b"src/desktop_actor_tests.rs": ("desktop_actor",),
        }
        for path, module in (
            (b"src/tunneld/handshake_tests.rs", "tunneld::handshake"),
            (b"src/tunneld/protocol_tests.rs", "tunneld::protocol"),
            (b"src/tunneld/fortinet_instance_tests.rs", "tunneld::fortinet_instance"),
            (b"src/desktop_actor_tests.rs", "desktop_actor"),
            (b"src/netlease_tests.rs", "netlease"),
            (b"src/tunneld/handshake/tests/io.rs", "tunneld::handshake"),
        ):
            with self.subTest(path=path):
                self.assert_selection([path], lib_filters=(module,),
                                      macos_lib_filters=macos_filters.get(path, ()))

    def test_test_modules_under_a_mapped_parent_use_the_existing_filter(self):
        for path, family in (
            (b"src/connection/ipsec/tests/control/io.rs", "connection"),
            (b"src/connection/ipsec/tests/invalid.rs", "connection"),
            (b"src/broker/tests/recovery.rs", "broker"),
            (b"src/broker/component/tests/lifecycle.rs", "broker"),
            (b"src/tunneld/backend_tests.rs", "backend"),
            (b"src/tunneld/backend/tests/io.rs", "backend"),
            (b"src/tunneld/network_tests.rs", "network"),
        ):
            with self.subTest(path=path):
                macos = (family,) if family in ("connection", "broker") else ()
                self.assert_selection([path], family, macos_lib_filters=macos)

    def test_macos_selection(self):
        # A macOS-capable slice selects its module filter for the macOS job.
        self.assert_selection(
            [b"src/connection/ipsec/producer/config.rs"], "connection",
            macos_lib_filters=("connection",), macos=True)
        self.assert_selection(
            [b"src/broker/component.rs"], "broker",
            macos_lib_filters=("broker",), macos=True)
        # Test modules under a mapped parent keep the parent's macOS filter.
        self.assert_selection([b"src/connection/foo_tests.rs"], "connection",
                              macos_lib_filters=("connection",), macos=True)
        # A slice under tunneld has nothing to run on macOS.
        self.assert_selection([b"src/tunneld/network.rs"], "network", macos=False)
        # Rust outside the map runs the whole macOS library suite...
        self.assert_selection([b"src/keychain.rs"], rust_check=True,
                              macos_full_lib=True, macos=True)
        self.assert_selection([b"Cargo.lock"], rust_check=True,
                              macos_full_lib=True, macos=True)
        # ...unless it belongs to a Linux-only module.
        self.assert_selection([b"src/netd/x.rs"], rust_check=True, macos=False)
        self.assert_selection([b"src/netd.rs"], rust_check=True, macos=False)
        # Parent-included test modules reach macOS through their derived
        # filter, except under a Linux-only parent.
        self.assert_selection([b"src/install/engine/tests/x.rs"],
                              lib_filters=("install::engine",),
                              macos_lib_filters=("install::engine",), macos=True)
        self.assert_selection([b"src/desktop_actor_tests.rs"],
                              lib_filters=("desktop_actor",),
                              macos_lib_filters=("desktop_actor",), macos=True)
        self.assert_selection([b"src/tunneld/handshake_tests.rs"],
                              lib_filters=("tunneld::handshake",), macos=False)
        # The whole-lib request keeps the filters it selected: the job skips
        # them and runs the suite once.
        self.assert_selection([b"src/connection/ssl.rs", b"Cargo.toml"],
                              "connection", rust_check=True,
                              macos_lib_filters=("connection",),
                              macos_full_lib=True, macos=True)
        # UI, shared fallback and an empty diff add nothing for macOS.
        self.assert_selection([UI], "ui", macos=False)
        self.assert_selection([b"native/utun_socket.c"], shared=True, macos=False)
        self.assert_selection([], shared=True, macos=False)

    def test_linux_only_modules_match_src_lib_rs(self):
        self.assertEqual(release_scope.LINUX_ONLY_MODULES,
                         linux_only_modules_from_lib_rs())

    def test_invalid_names_never_reach_the_selection(self):
        # An integration name rejected by validation runs the whole suite
        # instead of interpolating the name into the command line.
        for path in (b"tests/Vici.rs", b"tests/vi-ci.rs", b"tests/preview old.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], integration_all=True)
        # A derived lib filter rejected by validation falls back to the full
        # portable library suite, never to the filtered run.
        for path, macos_full in ((b"src/tunneld/Handshake_tests.rs", False),
                                 (b"src/bin/vpnt-tunneld_tests.rs", True)):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True, macos_full_lib=macos_full)

    def test_combines_scopes(self):
        self.assert_selection([CLIENT, IPSEC, UI], "openfortivpn", "ipsec_instance", "ui")
        self.assert_selection([UI, IPSEC], "ipsec_instance", "ui")
        self.assert_selection([b"src/tunneld/server.rs", b"ui/package.json"], "server", "ui")
        self.assert_selection([b"Cargo.lock", UI], "ui", rust_check=True,
                              macos_full_lib=True)
        self.assert_selection([b"src/tunneld/network.rs", CLIENT], "network", "openfortivpn")
        self.assert_selection(
            [b"tests/vici.rs", b"src/tunneld/handshake_tests.rs"],
            integration=("vici",), lib_filters=("tunneld::handshake",))
        self.assert_selection([b"tests/common/routes.rs", UI], "ui",
                              integration_all=True)
        self.assert_selection([b"tests/vici.rs", b"tests/common/routes.rs"],
                              integration=("vici",), integration_all=True)

    def test_shared_and_unmapped_paths_preserve_families_and_request_the_fallback(self):
        for path in (
            b"native/utun_socket.c", b"ui/biome.json", b"ui/.npmrc",
            b".github/workflows/check.yml", b"docs/release.md", b"AGENTS.md",
            b"packaging/arch/PKGBUILD", b"tests/notes.txt",
        ):
            with self.subTest(path=path):
                self.assert_selection([path], shared=True)
                self.assert_selection([UI, path], "ui", shared=True)
                self.assert_selection([IPSEC, path], "ipsec_instance", shared=True)

    def test_empty_diff_requests_the_explicit_fallback(self):
        self.assert_selection([], shared=True)

    def test_delete_add_rename_paths_are_verifiable(self):
        # A rename shown without renames (delete + add) stays verifiable:
        # the deleted and added paths are each mapped on their own.
        self.assert_selection(
            [b"ui/src/old_card.tsx", b"ui/src/new_card.tsx"], "ui")
        self.assert_selection(
            [IPSEC, b"src/tunneld/helper.rs"], "ipsec_instance", rust_check=True)
        self.assert_selection(
            [b"ui/index.html", b".github/other.yml"], "ui", shared=True)

    def test_invalid_diff_fails_without_emitting_a_selection(self):
        for data, error in (
            (UI + b"\0" + IPSEC, b"NUL delimiter"),
            (b"\0", b"empty path entry"),
            (UI + b"\0\0", b"empty path entry"),
        ):
            with self.subTest(data=data):
                result = self.run_selector(data)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(error, result.stderr)


if __name__ == "__main__":
    unittest.main()
