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

    def assert_selection(self, paths, *selected, rust_check=False, shared=False):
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

    def test_manifests_and_rust_outside_the_map_use_the_portable_check(self):
        for path in (b"Cargo.toml", b"Cargo.lock", b"build.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True)
        for path in (b"src/app.rs", b"src/lib.rs", b"tests/vici.rs", b"examples/ovpn_probe.rs", IPSEC + b".bak"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True)

    def test_combines_scopes(self):
        self.assert_selection([CLIENT, IPSEC, UI], "openfortivpn", "ipsec_instance", "ui")
        self.assert_selection([UI, IPSEC], "ipsec_instance", "ui")
        self.assert_selection([b"src/tunneld/server.rs", b"ui/package.json"], "server", "ui")
        self.assert_selection([b"Cargo.lock", UI], "ui", rust_check=True)
        self.assert_selection([b"src/tunneld/network.rs", CLIENT], "network", "openfortivpn")

    def test_shared_and_unmapped_paths_preserve_families_and_request_the_fallback(self):
        for path in (
            b"native/utun_socket.c", b"ui/biome.json", b"ui/.npmrc",
            b".github/workflows/check.yml", b"docs/release.md", b"AGENTS.md",
            b"packaging/arch/PKGBUILD", b"tests/fixtures/other/foo.c",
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
