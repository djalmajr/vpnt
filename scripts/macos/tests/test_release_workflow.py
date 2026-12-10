#!/usr/bin/env python3
"""Check the release workflow using the YAML subset this file uses."""
import os
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = Path(os.environ.get(
    "VPNT_RELEASE_WORKFLOW", ROOT / ".github/workflows/release-macos.yml"
))
CERTIFICATES = {
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_INSTALLER_CERTIFICATE",
    "APPLE_INSTALLER_CERTIFICATE_PASSWORD",
}
NOTARY = {"APPLE_API_KEY", "APPLE_API_ISSUER"}
KEY_FILE = {"APPLE_API_KEY_P8_BASE64"}
VARIABLES = {"APPLE_TEAM_ID", "APPLE_INSTALLER_CERT_SHA256"}
APPLE_SECRETS = CERTIFICATES | NOTARY | KEY_FILE
TAG = "${{ inputs.tag || github.ref_name }}"
DMG = '"target/VPN-Tray-${RELEASE_TAG}.dmg"'
APP = '"target/VPN Tray.app"'
PREFLIGHT = "Check release inputs"
CLEANUP = "Clean up signing material"
UPLOAD = "Attach the disk image to a draft release"


def scalar(value):
    """Recognize the plain scalars in this workflow, rejecting other forms."""
    value = value.split(" #", 1)[0].rstrip()
    if value == "{}":
        return {}
    if value in {"true", "false"}:
        return value == "true"
    if value.isascii() and value.isdecimal():
        return int(value)
    if re.fullmatch(r'[A-Za-z0-9_.$/()@*+| {}"\-]+', value):
        return value
    raise ValueError(f"Unsupported workflow scalar: {value!r}")


def field(entries, indent):
    line = entries.pop(0)
    match = re.fullmatch(r"([\w-]+):(?: (.+))?", line[indent:])
    if not match:
        raise ValueError(f"Unsupported workflow field: {line!r}")
    key, value = match.groups()
    if value is None:
        return key, block(entries, indent + 2)
    if value == "|":
        lines = []
        while entries and (not entries[0].strip() or entries[0].startswith(" " * (indent + 2))):
            lines.append(entries.pop(0)[indent + 2:])
        return key, "\n".join(lines).rstrip() + "\n"
    return key, scalar(value)


def block(entries, indent):
    mapping = {}
    sequence = []
    while entries:
        line = entries[0]
        if not line.strip() or line.lstrip().startswith("#"):
            entries.pop(0)
            continue
        level = len(line) - len(line.lstrip(" "))
        if level < indent:
            break
        if level != indent:
            raise ValueError(f"Unexpected workflow indentation: {line!r}")
        if line[indent:].startswith("- "):
            if mapping:
                raise ValueError("Cannot mix workflow sequence and mapping")
            item = entries.pop(0)[indent + 2:]
            if re.match(r"[\w-]+:", item):
                entries.insert(0, " " * (indent + 2) + item)
                sequence.append(block(entries, indent + 2))
            else:
                sequence.append(scalar(item))
        else:
            if sequence:
                raise ValueError("Cannot mix workflow mapping and sequence")
            key, value = field(entries, indent)
            if key in mapping:
                raise ValueError(f"Duplicate workflow field: {key}")
            mapping[key] = value
    return sequence or mapping


def variable(name):
    return "${{ vars." + name + " }}"


def command_words(lines):
    return " ".join(lines).split()


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = block(cls.source.splitlines(), 0)
        cls.job = cls.workflow["jobs"]["macos-release"]
        cls.steps = cls.job["steps"]
        cls.steps_by_name = {step["name"]: step for step in cls.steps}

    def run_lines(self, name):
        return self.steps_by_name[name]["run"].replace("\\\n", "").splitlines()

    def test_tag_triggers_and_checkout(self):
        self.assertEqual(self.workflow["on"], {
            "push": {"tags": ["v*"]},
            "workflow_dispatch": {"inputs": {"tag": {
                "description": "Release tag", "required": True, "type": "string",
            }}},
        })
        self.assertEqual(self.steps_by_name["Check out release tag"]["with"], {
            "ref": "refs/tags/" + TAG, "persist-credentials": False,
        })
        self.assertEqual(self.workflow["concurrency"], {
            "group": "release-macos-" + TAG, "cancel-in-progress": False,
        })

    def test_runner_permissions_and_action_pins(self):
        self.assertEqual(set(self.workflow), {"name", "on", "permissions", "concurrency", "jobs"})
        self.assertEqual(set(self.workflow["jobs"]), {"macos-release"})
        self.assertEqual(self.workflow["permissions"], {})
        self.assertEqual(set(self.job), {
            "runs-on", "timeout-minutes", "permissions", "env", "defaults", "steps",
        })
        self.assertEqual(self.job["permissions"], {"contents": "write"})
        self.assertEqual(self.job["runs-on"], "macos-15")
        self.assertEqual(self.job["defaults"], {"run": {"shell": "bash"}})
        self.assertEqual({step["name"]: step["uses"] for step in self.steps if "uses" in step}, {
            "Check out release tag": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "Install Bun": "oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6",
        })
        self.assertEqual(self.steps_by_name["Install Bun"]["with"], {"bun-version": "1.4.4"})

    def test_secret_scoping(self):
        self.assertEqual(self.job["env"], {
            "VPNT_CHANNEL": "prd",
            "VPNT_MACOS_DEVELOPER_ID_TEAM": variable("APPLE_TEAM_ID"),
            "APPLE_TEAM_ID": variable("APPLE_TEAM_ID"),
            "RELEASE_TAG": TAG,
        })
        expected = {
            PREFLIGHT: APPLE_SECRETS,
            "Import signing identities": CERTIFICATES,
            "Prepare the App Store Connect API key": KEY_FILE,
            "Notarize and staple the app": NOTARY,
            "Notarize and staple the disk image": NOTARY,
            UPLOAD: {"GITHUB_TOKEN"},
        }
        for step in self.steps:
            with self.subTest(step=step["name"]):
                names = expected.get(step["name"], set())
                step_env = {name: "${{ secrets." + name + " }}" for name in names}
                if step["name"] in {PREFLIGHT, "Build and sign the app"}:
                    step_env["APPLE_INSTALLER_CERT_SHA256"] = variable("APPLE_INSTALLER_CERT_SHA256")
                self.assertEqual(step.get("env", {}), step_env)
        self.assertEqual(self.source.count("secrets."), sum(map(len, expected.values())))
        self.assertNotRegex(self.source, r"(?m)\bset\s+(?:-[a-zA-Z]*x|-[a-zA-Z]*o\s+xtrace)\b")

    def test_preflight_is_first_and_checks_all_required_inputs(self):
        self.assertEqual(self.steps[0]["name"], PREFLIGHT)
        self.assertNotIn("if", self.steps[0])
        lines = self.run_lines(PREFLIGHT)
        self.assertEqual(lines[:2], ["set -euo pipefail", "missing=0"])
        loop = re.fullmatch(r"for name in (.+); do", lines[2])
        self.assertIsNotNone(loop)
        words = loop.group(1).split()
        self.assertCountEqual(words, APPLE_SECRETS | VARIABLES)
        self.assertEqual(lines[3:9], [
            '  if [[ -z "${!name}" ]]; then',
            r"""    printf 'Missing release input: %s\n' "$name" >&2""",
            "    missing=1",
            "  fi",
            "done",
            "(( missing == 0 ))",
        ])
        tag_check = [line for line in lines[9:] if not line.startswith("#")]
        self.assertEqual(tag_check, [
            r'if [[ ! "$RELEASE_TAG" =~ ^[a-zA-Z0-9._+][a-zA-Z0-9._+-]*$ ]]; then',
            r"""  printf 'Release tag must be a safe file name component.\n' >&2""",
            "  exit 1",
            "fi",
        ])

    def test_build_sign_notarize_validate_and_upload_order(self):
        self.assertEqual([step["name"] for step in self.steps], [
            PREFLIGHT, "Check out release tag", "Test the release workflow", "Install Bun",
            "Install Rust and runtime prerequisites", "Build UI and binaries",
            "Import signing identities", "Build and sign the runtime",
            "Prepare the installation payload", "Build and sign the app",
            "Prepare the App Store Connect API key", "Notarize and staple the app",
            "Build and sign the disk image", "Notarize and staple the disk image",
            "Assess the disk image and validate its staple", CLEANUP, UPLOAD,
        ])
        self.assertNotRegex(self.source, r"(?i)recipient[-_]uid|--dry-run|continue-on-error")
        for step in self.steps:
            with self.subTest(step=step["name"]):
                allowed = {"name", "uses", "with"} if "uses" in step else {"name", "run", "env"}
                if step["name"] == CLEANUP:
                    allowed.add("if")
                self.assertLessEqual(set(step), allowed)

        self.assertEqual(self.run_lines("Install Rust and runtime prerequisites"), [
            "rustup toolchain install 1.99.0 --profile minimal",
            "brew install openssl@4 m4",
        ])
        self.assertEqual(self.run_lines("Build UI and binaries"), [
            "(cd ui && bun install --frozen-lockfile && bun run build)",
            "cargo +1.99.0 build --locked --bins",
        ])
        self.assertEqual(self.run_lines("Build and sign the runtime"), [
            'python3 scripts/macos/build-runtime.py --jobs 2 --app-identity "$APP_IDENTITY"',
        ])
        self.assertEqual(command_words(self.run_lines("Prepare the installation payload")), [
            "python3", "scripts/macos/prepare-installation.py", "--app-identity",
            '"$APP_IDENTITY"', ">", '"$RUNNER_TEMP/vpnt-payload.json"',
        ])
        package = self.run_lines("Build and sign the app")
        self.assertEqual(" ".join(package[0].split()), (
            """payload="$(python3 -c 'import json, sys; print(json.load(sys.stdin)["payload"])' """
            '< "$RUNNER_TEMP/vpnt-payload.json")"'
        ))
        signed_app = package[1].split()
        self.assertEqual(signed_app, [
            "python3", "scripts/macos/package-app.py", "--replace",
            "--component-payload", '"$payload"', "--app-identity", '"$APP_IDENTITY"',
            "--developer-team", '"$APPLE_TEAM_ID"', "--installer-identity", '"$INSTALLER_IDENTITY"',
            "--installer-cert-sha256", '"$APPLE_INSTALLER_CERT_SHA256"',
        ])
        for name, artifact in [("app", APP), ("disk image", DMG)]:
            lines = self.run_lines(f"Notarize and staple the {name}")
            self.assertEqual(lines[0], 'export APPLE_API_KEY_PATH="$RUNNER_TEMP/vpnt-notary.p8"')
            self.assertEqual(lines[1].split(), (
                f"python3 scripts/macos/notarize.py --artifact {artifact} "
                '--team "$APPLE_TEAM_ID" --work-dir "$RUNNER_TEMP/vpnt-notary"'
            ).split())
        self.assertEqual(self.run_lines("Build and sign the disk image")[0].split(), (
            f"python3 scripts/macos/build-dmg.py --app {APP} --output {DMG} "
            '--identity "$APP_IDENTITY" --team "$APPLE_TEAM_ID"'
        ).split())
        self.assertEqual(self.run_lines("Assess the disk image and validate its staple"), [
            f"dmg={DMG}",
            'spctl --assess --type install --verbose=4 "$dmg"',
            'xcrun stapler validate "$dmg"',
        ])

    def test_signing_material_paths_and_removal_after_import(self):
        lines = self.run_lines("Import signing identities")
        self.assertEqual(lines[:5], [
            "set -euo pipefail",
            "umask 077",
            'keychain="$RUNNER_TEMP/vpnt-signing.keychain-db"',
            'app_p12="$RUNNER_TEMP/vpnt-application.p12"',
            'installer_p12="$RUNNER_TEMP/vpnt-installer.p12"',
        ])
        for name, path in [("APPLE_CERTIFICATE", "app_p12"),
                           ("APPLE_INSTALLER_CERTIFICATE", "installer_p12")]:
            with self.subTest(certificate=name):
                decode = f"printf '%s' \"${name}\" | base64 --decode > \"${path}\""
                index = lines.index(decode)
                self.assertTrue(lines[index + 1].startswith(
                    f'security import "${path}" -k "$keychain" -P "${name}_PASSWORD" '
                ))
                self.assertEqual(lines[index + 2], f'rm -f -- "${path}"')
        self.assertIn('identities="$(security find-identity -v "$keychain")"', lines)
        self.assertIn('security list-keychains -d user -s "$keychain"', lines)
        self.assertEqual(self.run_lines("Prepare the App Store Connect API key"), [
            "set -euo pipefail",
            "umask 077",
            "printf '%s' \"$APPLE_API_KEY_P8_BASE64\" | base64 --decode"
            ' > "$RUNNER_TEMP/vpnt-notary.p8"',
        ])

    def test_cleanup_is_unconditional_and_removes_signing_material(self):
        self.assertEqual(self.steps_by_name[CLEANUP].get("if"), "always()")
        cleanup = " ".join(" ".join(self.run_lines(CLEANUP)).split())
        self.assertIn('rm -f -- "$RUNNER_TEMP/vpnt-notary.p8" '
                      '"$RUNNER_TEMP/vpnt-application.p12" "$RUNNER_TEMP/vpnt-installer.p12"', cleanup)
        self.assertIn('keychain="$RUNNER_TEMP/vpnt-signing.keychain-db"', cleanup)
        self.assertIn('security delete-keychain "$keychain"', cleanup)
        self.assertTrue(cleanup.endswith('exit "$cleanup_failed"'))

    def test_draft_only_release(self):
        view = 'draft="$(gh release view "$RELEASE_TAG" --json isDraft --jq .isDraft)"'
        self.assertEqual(self.run_lines(UPLOAD), [
            "set -euo pipefail",
            f"if ! {view}; then",
            '  gh release create "$RELEASE_TAG" --draft --verify-tag',
            f"  {view}",
            "fi",
            'if [[ "$draft" != true ]]; then',
            r"""  printf 'Refusing to upload to a release that is not a draft.\n' >&2""",
            "  exit 1",
            "fi",
            f'gh release upload "$RELEASE_TAG" {DMG}',
        ])
        self.assertEqual(self.source.count("gh release "), 4)

    def test_all_shell_steps_are_valid_bash(self):
        for step in self.steps:
            if "run" in step:
                with self.subTest(step=step["name"]):
                    result = subprocess.run(
                        ["/bin/bash", "-n"], input=step["run"], text=True,
                        capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
