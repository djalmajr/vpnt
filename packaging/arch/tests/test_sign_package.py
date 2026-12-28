#!/usr/bin/env python3
"""Tests for sign_package.py, with a key made here and a small package."""
import base64
import hashlib
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sign_package as signer

NAME = "vpnt-0.7.0-1-x86_64.pkg.tar.zst"
INFO = "# made by a test\npkgname = vpnt\npkgbase = vpnt\npkgver = 0.7.0-1\narch = x86_64\n"


def new_key():
    return subprocess.run([signer.openssl(), "genpkey", "-algorithm", "ed25519"], capture_output=True, check=True).stdout


class SignTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.key = new_key()
        self.known = self.keys_file(new_key(), self.key)

    def keys_file(self, *keys):
        lines = ""
        for key in keys:
            public = signer.with_key(signer.openssl(), ["pkey", "-pubout", "-outform", "DER"], key)[-32:]
            lines += "    [\n        " + ", ".join(f"0x{byte:02x}" for byte in public) + ",\n    ],\n"
        path = self.folder / "manifest.rs"
        path.write_text(f"/// 0xff in a comment\npub const KEYS: [[u8; 32]; {len(keys)}] = [\n{lines}];\n")
        return path

    def package(self, name=NAME, info=INFO):
        (self.folder / ".PKGINFO").write_text(info)
        path = self.folder / name
        # Not compressed: `tar` reads the contents, and the name does not matter to it.
        with tarfile.open(path, "w") as archive:
            archive.add(self.folder / ".PKGINFO", ".PKGINFO")
        return path

    def left(self):
        return sorted(path.name for path in self.folder.iterdir() if path.name not in (".PKGINFO", "manifest.rs"))

    def test_the_text_has_the_seven_lines_of_the_app_and_the_signature_verifies(self):
        package = self.package()
        text, signature = signer.sign(package, self.key, self.known)
        data = package.read_bytes()
        self.assertEqual(text.read_bytes().decode("ascii"), (
            "vpnt-linux-update-v1\n"
            f"file={NAME}\npkgname=vpnt\npkgver=0.7.0-1\narch=x86_64\n"
            f"size={len(data)}\nsha256={hashlib.sha256(data).hexdigest()}\n"
        ))
        self.assertEqual(len(signature.read_bytes()), 64)
        self.assertEqual(self.left(), [NAME, NAME + ".manifest", NAME + ".manifest.sig"])
        public = self.folder / "public"
        public.write_bytes(signer.with_key(signer.openssl(), ["pkey", "-pubout"], self.key))
        for change, ok in ((b"", True), (b"\n", False)):
            text.write_bytes(text.read_bytes() + change)
            done = subprocess.run(
                [signer.openssl(), "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public, "-in", text, "-sigfile", signature],
                capture_output=True)
            self.assertEqual(done.returncode == 0, ok, change)

    def test_a_key_that_the_app_does_not_know_signs_nothing(self):
        package = self.package()
        with self.assertRaisesRegex(signer.Refused, "does not know"):
            signer.sign(package, new_key(), self.known)
        self.assertEqual(self.left(), [NAME])

    def test_a_package_that_says_something_else_is_refused(self):
        for line, other in (
            ("pkgname = vpnt\n", "pkgname = other\n"),
            ("pkgver = 0.7.0-1", "pkgver = 0.6.0-1"),
            ("arch = x86_64", "arch = any"),
            ("pkgver = 0.7.0-1", "pkgver = 0.7.0-1\npkgver = 0.8.0-1"),
        ):
            with self.subTest(other), self.assertRaises(signer.Refused):
                signer.sign(self.package(info=INFO.replace(line, other)), self.key, self.known)
        self.assertEqual(self.left(), [NAME])

    def test_a_name_out_of_the_format_is_refused(self):
        for name in ("vpnt-0.7.0-x86_64.pkg.tar.zst", "vpnt-0.7.0rc1-1-x86_64.pkg.tar.zst", "vpnt-0.07.0-1-x86_64.pkg.tar.zst",
                     "vpnt-0.7.0-0-x86_64.pkg.tar.zst", "vpnt-debug-0.7.0-1-x86_64.pkg.tar.zst", NAME + ".old"):
            with self.subTest(name), self.assertRaisesRegex(signer.Refused, "is not the name"):
                signer.manifest(self.folder / name)

    def test_nothing_is_written_over(self):
        for suffix in (".manifest", ".manifest.sig"):
            package = self.package()
            existing = self.folder / (NAME + suffix)
            existing.write_text("before")
            with self.subTest(suffix), self.assertRaisesRegex(signer.Refused, "already there"):
                signer.sign(package, self.key, self.known)
            self.assertEqual(existing.read_text(), "before")
            existing.unlink()

    def test_the_key_comes_as_pem_or_as_the_base64_inside_it(self):
        body = b"".join(self.key.splitlines()[1:-1])
        for form in (self.key, body, body + b"\n"):
            public = signer.with_key(signer.openssl(), ["pkey", "-pubout", "-outform", "DER"], signer.pem(form))
            self.assertIn(public[-32:], signer.public_keys(self.known))

    def run_script(self, package, key):
        program = Path(signer.__file__)
        return subprocess.run([sys.executable, str(program), str(package)], input=key, capture_output=True)

    def test_a_refusal_never_repeats_the_key(self):
        for secret in (b"not a key: hunter2", base64.b64encode(b"hunter2" * 4), self.key):
            done = self.run_script(self.package(), secret)
            self.assertEqual(done.returncode, 1)
            self.assertIn(b"refused: ", done.stderr)
            for piece in secret.split():
                if len(piece) > 4:
                    self.assertNotIn(piece, done.stdout + done.stderr)
        self.assertEqual(self.left(), [NAME])

    def test_the_key_is_in_no_argument_and_in_no_file(self):
        seen = []
        real = subprocess.run
        body = b"".join(self.key.splitlines()[1:-1])

        def spy(arguments, **options):
            files = [path.read_bytes() for path in self.folder.rglob("*") if path.is_file()]
            seen.append((b" ".join(os.fsencode(str(item)) for item in arguments), b"".join(files)))
            return real(arguments, **options)

        package = self.package()
        signer.subprocess.run = spy
        try:
            signer.sign(package, self.key, self.known)
        finally:
            signer.subprocess.run = real
        self.assertGreater(len(seen), 3)
        for arguments, files in seen:
            self.assertNotIn(body, arguments)
            self.assertNotIn(body, files)

    def test_the_keys_of_the_app_are_read_when_the_app_has_them(self):
        if not signer.KEYS.is_file():
            self.skipTest("src/update/linux is not in this branch yet")
        self.assertEqual(len(signer.public_keys()), 2)


if __name__ == "__main__":
    unittest.main()
