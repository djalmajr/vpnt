#!/usr/bin/env python3
"""Package an already-built vpnt binary into a macOS app."""
import argparse
import os
from pathlib import Path
import plistlib
import shutil
import tempfile
import tomllib
from identifiers import identifier, require_binary_channel, require_binary_team, text_sections
from app_component import include as include_component, require_signed_config, finalize_signed

root = Path(__file__).resolve().parents[2]
version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]


def require_bundle_binary(binary, signed):
    require_binary_channel(binary)
    if signed:
        require_binary_team(binary, signed["developerTeam"])
    elif text_sections(binary, "__vpnt_team"):
        raise RuntimeError("A distribution host requires the complete signed app configuration")


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--binary", type=Path, default=Path("target/debug/vpnt"))
parser.add_argument("--output", type=Path, default=Path("target/VPN Tray.app"))
parser.add_argument("--replace", action="store_true")
parser.add_argument("--component-payload", type=Path, help="Include the audited local component from this admitted payload")
parser.add_argument("--app-identity", help="Sign the finished bundle with this Developer ID Application identity")
parser.add_argument("--developer-team", help="Apple Team ID expected on the signed bundle and binary marker")
parser.add_argument("--installer-identity", help="Sign the embedded component with this Developer ID Installer identity")
parser.add_argument("--installer-cert-sha256", help="Require this leaf certificate SHA-256 fingerprint on the component")
parser.add_argument("--recipient-uid", type=int, help="Explicit user served by the signed component")
args = parser.parse_args()
signed = {"appIdentity": args.app_identity, "developerTeam": args.developer_team,
          "installerIdentity": args.installer_identity, "installerCertSha256": args.installer_cert_sha256,
          "recipientUid": args.recipient_uid}
if any(value is not None for value in signed.values()):
    if args.component_payload is None:
        parser.error("Signed app mode requires --component-payload.")
    try:
        signed = require_signed_config(signed)
    except RuntimeError as refused:
        parser.error(str(refused))
else:
    signed = None
if not args.binary.is_file():
    parser.error("Build the binary first.")
require_bundle_binary(args.binary, signed)
if args.output.exists():
    info = args.output / "Contents/Info.plist"
    if args.output.is_symlink() or not args.replace or not info.is_file():
        parser.error("Output exists; use --replace only for a previous vpnt build.")
    with info.open("rb") as handle:
        if plistlib.load(handle).get("CFBundleIdentifier") != identifier("app"):
            parser.error("Refusing to replace a different application.")
args.output.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix="vpnt-package-", dir=args.output.parent) as temporary:
    bundle = Path(temporary) / "VPN Tray.app"
    executable = bundle / "Contents/MacOS/vpnt"
    executable.parent.mkdir(parents=True)
    shutil.copy2(args.binary, executable)
    os.chmod(executable, 0o755)
    require_bundle_binary(executable, signed)
    resources = bundle / "Contents/Resources"
    resources.mkdir()
    shutil.copy2(root / "LICENSE", resources / "LICENSE")
    shutil.copy2(root / "assets/macos/AppIcon.icns", resources / "AppIcon.icns")
    notices = root / "LICENSES"
    if notices.is_dir():
        shutil.copytree(notices, resources / "LICENSES")
    minimum = "13.0"
    if args.component_payload:
        minimum = include_component(args.component_payload.resolve(), resources, executable, signed)
    with (bundle / "Contents/Info.plist").open("wb") as handle:
        plistlib.dump({"CFBundleIdentifier": identifier("app"), "CFBundleName": "VPN Tray", "CFBundleDisplayName": "VPN Tray", "CFBundleExecutable": "vpnt", "CFBundleIconFile": "AppIcon", "CFBundlePackageType": "APPL", "CFBundleShortVersionString": version, "CFBundleVersion": "1", "LSMinimumSystemVersion": minimum, "LSUIElement": True, "NSHighResolutionCapable": True}, handle)
    if signed:
        # The bundle signs last and is proved against Team and identifier
        # before anything is published; a failure leaves the output untouched.
        finalize_signed(bundle, signed)
    if args.output.exists():
        shutil.rmtree(args.output)
    shutil.move(str(bundle), str(args.output))
print(args.output)
