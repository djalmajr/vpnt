#!/usr/bin/env python3
"""Sign a built package, so the app can check and install it (VPT-189).

Usage: sign_package.py <vpnt-X.Y.Z-N-x86_64.pkg.tar.zst> < private-key

The Ed25519 private key comes by the standard input, in PEM or in the base64
of its PKCS#8. It goes to OpenSSL through a pipe: it is never an argument and
never in a file. Writes two files beside the package, `.manifest` and
`.manifest.sig`, and refuses to write over them. `src/update/linux/manifest.rs`
has the format and the public keys; a key that is not there is refused, since
no installed app would accept its signature.
"""
import base64
import binascii
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEYS = ROOT / "src/update/linux/manifest.rs"
# The limits of the app: PACKAGE_LIMIT, PKGINFO_LIMIT and the numbers of a version.
LIMIT = 200 * 1024 * 1024
INFO_LIMIT = 64 * 1024
KEY_LIMIT = 4096
NUMBER = "(0|[1-9][0-9]*)"
NAME = re.compile(rf"vpnt-({NUMBER}\.{NUMBER}\.{NUMBER}-([1-9][0-9]*))-x86_64\.pkg\.tar\.zst")


class Refused(Exception):
    pass


def openssl():
    """One with Ed25519. The LibreSSL of macOS has none."""
    for program in ("/opt/homebrew/bin/openssl", shutil.which("openssl")):
        if program and Path(program).is_file():
            version = subprocess.run([program, "version"], capture_output=True, text=True).stdout
            if version.startswith("OpenSSL 3"):
                return program
    raise Refused("OpenSSL 3 is missing")


def pem(text):
    """The key as PEM. The error never repeats what came in."""
    text = text.strip()
    if len(text) > KEY_LIMIT:
        raise Refused("the standard input is not a private key")
    if not text.startswith(b"-----BEGIN PRIVATE KEY-----"):
        try:
            base64.b64decode(b"".join(text.split()), validate=True)
        except binascii.Error:
            raise Refused("the standard input is not a private key") from None
        text = b"-----BEGIN PRIVATE KEY-----\n" + b"".join(text.split()) + b"\n-----END PRIVATE KEY-----"
    return text + b"\n"


def with_key(program, arguments, key):
    """Run OpenSSL with the key in a pipe that only it reads."""
    reader, writer = os.pipe()
    try:
        os.write(writer, key)
        os.close(writer)
        writer = None
        done = subprocess.run(
            [program, *arguments, "-inkey" if arguments[0] == "pkeyutl" else "-in", f"/dev/fd/{reader}"],
            pass_fds=(reader,), capture_output=True,
        )
    finally:
        os.close(reader)
        if writer is not None:
            os.close(writer)
    if done.returncode != 0:
        raise Refused("OpenSSL refused the key")
    return done.stdout


def public_keys(path=KEYS):
    """The keys of the app: the bytes of `KEYS`, not the comment above them."""
    try:
        source = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise Refused(f"{path} is missing") from None
    block = re.search(r"pub const KEYS: \[\[u8; 32\]; (?P<count>\d+)\] = \[(?P<keys>.*?)\n\];", source, re.S)
    text = re.sub(r"//.*", "", block["keys"]) if block else ""
    data = bytes(int(byte, 16) for byte in re.findall(r"0x([0-9a-f]{2})", text))
    if not data or len(data) != 32 * int(block["count"]):
        raise Refused(f"no public keys in {path}")
    return [data[at:at + 32] for at in range(0, len(data), 32)]


def package_info(package):
    with subprocess.Popen(
        ["tar", "-xOf", str(package), ".PKGINFO"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as done:
        data = done.stdout.read(INFO_LIMIT + 1)
        if len(data) > INFO_LIMIT:
            done.kill()
            raise Refused("the .PKGINFO of the package is too large")
    if done.returncode != 0:
        raise Refused("the package has no .PKGINFO")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("the .PKGINFO of the package is not text") from None
    fields = {}
    for line in text.split("\n"):
        name, separator, value = line.partition(" = ")
        if separator:
            fields.setdefault(name, []).append(value)
    return fields


def manifest(package):
    match = NAME.fullmatch(package.name)
    if not match or int(match[5]) > 65535 or max(int(match[at]) for at in (2, 3, 4)) >= 2**32:
        raise Refused(f"{package.name} is not the name of a package of vpnt")
    size = package.stat().st_size
    if not 0 < size <= LIMIT:
        raise Refused(f"{size} bytes is not a size that the app accepts")
    version = match.group(1)
    fields = package_info(package)
    for name, value in (("pkgname", "vpnt"), ("pkgver", version), ("arch", "x86_64")):
        if fields.get(name) != [value]:
            raise Refused(f"{name} in the package is {fields.get(name)}, and the name of the file says {value}")
    with package.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    return (
        "vpnt-linux-update-v1\n"
        f"file={package.name}\npkgname=vpnt\npkgver={version}\narch=x86_64\n"
        f"size={size}\nsha256={digest}\n"
    ).encode("ascii")


def sign(package, key, keys=KEYS):
    text = manifest(package)
    outputs = [package.with_name(package.name + suffix) for suffix in (".manifest", ".manifest.sig")]
    for path in outputs:
        if path.exists():
            raise Refused(f"{path.name} is already there")
    program = openssl()
    public = with_key(program, ["pkey", "-pubout", "-outform", "DER"], key)
    if public[-32:] not in public_keys(keys):
        raise Refused("the app does not know this key")
    with tempfile.TemporaryDirectory(dir=package.parent) as folder:
        folder = Path(folder)
        (folder / "text").write_bytes(text)
        (folder / "public").write_bytes(public)
        signature = with_key(program, ["pkeyutl", "-sign", "-rawin", "-in", str(folder / "text")], key)
        (folder / "signature").write_bytes(signature)
        checked = subprocess.run(
            [program, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(folder / "public"),
             "-in", str(folder / "text"), "-sigfile", str(folder / "signature")],
            capture_output=True,
        )
        if checked.returncode != 0 or len(signature) != 64:
            raise Refused("the signature does not verify")
        written = []
        try:
            for path, data in zip(outputs, (text, signature)):
                with path.open("xb") as file:
                    written.append(path)
                    file.write(data)
        except OSError as error:
            for path in written:
                path.unlink()
            raise Refused(f"could not write the files: {error.strerror}") from None
    return outputs


def main():
    if len(sys.argv) != 2 or sys.stdin.isatty():
        raise SystemExit(__doc__)
    try:
        for path in sign(Path(sys.argv[1]), pem(sys.stdin.buffer.read())):
            print(path)
    except Refused as error:
        raise SystemExit(f"refused: {error}") from None


if __name__ == "__main__":
    main()
