#!/usr/bin/env python3
"""Exercise the release selector's command-line contract."""

import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).with_name("release_scope.py")
IPSEC = b"src/tunneld/ipsec_instance.rs"
UI = b"ui/src/components/VpnCard.tsx"
CLIENT = b"scripts/linux/check-openfortivpn-pin.sh"


class ReleaseScopeTests(unittest.TestCase):
    def run_selector(self, data):
        return subprocess.run(
            [sys.executable, str(SCRIPT)], input=data, capture_output=True,
        )

    def assert_selection(self, paths, *selected, rust_check=False, shared=False,
                         integration=(), integration_all=False, lib_filters=()):
        result = self.run_selector(b"".join(path + b"\0" for path in paths))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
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
                self.assert_selection([path], family)

    def test_manifests_and_rust_outside_the_map_run_the_portable_suite(self):
        for path in (b"Cargo.toml", b"Cargo.lock", b"build.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True)
        for path in (b"src/app.rs", b"src/lib.rs", b"src/localization.rs",
                     b"src/tunneld/protocol.rs", b"examples/ovpn_probe.rs",
                     IPSEC + b".bak"):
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
        for path, module in (
            (b"src/tunneld/handshake_tests.rs", "tunneld::handshake"),
            (b"src/tunneld/protocol_tests.rs", "tunneld::protocol"),
            (b"src/tunneld/fortinet_instance_tests.rs", "tunneld::fortinet_instance"),
            (b"src/desktop_actor_tests.rs", "desktop_actor"),
            (b"src/netlease_tests.rs", "netlease"),
            (b"src/tunneld/handshake/tests/io.rs", "tunneld::handshake"),
        ):
            with self.subTest(path=path):
                self.assert_selection([path], lib_filters=(module,))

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
                self.assert_selection([path], family)

    def test_invalid_names_never_reach_the_selection(self):
        # An integration name rejected by validation runs the whole suite
        # instead of interpolating the name into the command line.
        for path in (b"tests/Vici.rs", b"tests/vi-ci.rs", b"tests/preview old.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], integration_all=True)
        # A derived lib filter rejected by validation falls back to the full
        # portable library suite, never to the filtered run.
        for path in (b"src/tunneld/Handshake_tests.rs",
                     b"src/bin/vpnt-tunneld_tests.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True)

    def test_combines_scopes(self):
        self.assert_selection([CLIENT, IPSEC, UI], "openfortivpn", "ipsec_instance", "ui")
        self.assert_selection([UI, IPSEC], "ipsec_instance", "ui")
        self.assert_selection([b"src/tunneld/server.rs", b"ui/package.json"], "server", "ui")
        self.assert_selection([b"Cargo.lock", UI], "ui", rust_check=True)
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
