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

    def assert_selection(self, paths, *selected):
        result = self.run_selector(b"".join(path + b"\0" for path in paths))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertEqual(json.loads(result.stdout), {
            "full": not selected,
            "ipsec_instance": "ipsec_instance" in selected,
            "ui": "ui" in selected,
            "openfortivpn": "openfortivpn" in selected,
        })
        for path in paths:
            self.assertNotIn(path, result.stdout)

    def test_selects_only_the_affected_families(self):
        for path, family in (
            (IPSEC, "ipsec_instance"),
            (b"src/tunneld/ipsec_instance_tests.rs", "ipsec_instance"),
            (UI, "ui"),
            (b"ui/index.html", "ui"),
            (b"ui/src/foo\nbar.tsx", "ui"),
            (CLIENT, "openfortivpn"),
            (b"tests/fixtures/openfortivpn/local_ipcp_scope.c", "openfortivpn"),
        ):
            with self.subTest(path=path):
                self.assert_selection([path], family)

    def test_combines_scopes(self):
        self.assert_selection([CLIENT, IPSEC, UI], "openfortivpn", "ipsec_instance", "ui")
        self.assert_selection([UI, IPSEC], "ipsec_instance", "ui")

    def test_shared_and_unmapped_paths_restore_the_full_matrix(self):
        for path in (
            b"Cargo.toml", b"Cargo.lock", b"build.rs", b"native/utun_socket.c",
            b"ui/package.json", b"ui/bun.lock", b"ui/tsconfig.json",
            b"ui/biome.json", b"ui/vite.config.ts", b"ui/.npmrc",
            b".github/workflows/check.yml", b"src/main.rs", b"docs/release.md",
            b"ui-extra/src/test.ts", b"scripts/linux-extra/foo.sh",
            b"tests/fixtures/openfortivpn-extra/foo.c", IPSEC + b".bak",
        ):
            with self.subTest(path=path):
                self.assert_selection([path])
                self.assert_selection([UI, path])

    def test_empty_diff_uses_the_full_matrix(self):
        self.assert_selection([])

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
