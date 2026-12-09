#!/usr/bin/env python3
"""Focused tests for --app-identity signing order and Developer ID verification.

Loads build-runtime.py and prepare-installation.py by file path (overridable
with VPNT_BUILD_RUNTIME / VPNT_PREPARE_INSTALLATION to run a mutation copy).
All external processes are fakes: no codesign, otool, binaries, network or
keychain are used. The fake codesign mutates the target, so a manifest digest
can only match the bytes that went through signing, and every codesign call is
recorded to prove the order of probe, hardening, verification and publish.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE = Path(__file__).resolve().parent
BUILD = Path(os.environ.get("VPNT_BUILD_RUNTIME", HERE.parent / "build-runtime.py"))
PREPARE = Path(os.environ.get("VPNT_PREPARE_INSTALLATION", HERE.parent / "prepare-installation.py"))
sys.path.insert(0, str(BUILD.parent))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load(BUILD, "build_runtime_under_test")
installer = load(PREPARE, "prepare_installation_under_test")

TEAM = "TEAM123456"
IDENTITY = f"Developer ID Application: Fixture Publisher ({TEAM})"
MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 32
SIGNATURE = b"FAKE-SIGNATURE"


def fake_otool(args):
    args = [str(arg) for arg in args]
    if args[:2] == ["/usr/bin/otool", "-L"]:
        return "/fixture:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)"
    if args[:2] == ["/usr/bin/otool", "-l"]:
        return ""
    raise AssertionError(f"unexpected capture: {args}")


def requirement_token(command):
    """The codesign literal-requirement token; a bare '-R' would be a path."""
    tokens = [token for token in command if token.startswith("-R=")]
    assert len(tokens) == 1 and "-R" not in command, command
    return tokens[0]


class FakeProcess:
    """Records process effects; a signing codesign mutates the target file.

    The events list proves the order of effects, not just the final state.
    fail_requirement accepts True (any requirement check fails, as an ad-hoc
    file would) or a substring selecting which target fails first.
    """

    def __init__(self, events, fail_codesign=False, fail_requirement=False):
        self.events = events
        self.fail_codesign = fail_codesign
        self.fail_requirement = fail_requirement

    def run(self, args, **kwargs):
        args = [str(arg) for arg in args]
        if args[0] == "/usr/bin/codesign":
            verify = "--verify" in args
            kind = "verify-r" if verify and any(token.startswith("-R=") for token in args) else "verify" if verify else "sign"
            self.events.append((kind, tuple(args)))
            if self.fail_codesign and kind == "sign":
                raise subprocess.CalledProcessError(1, args)
            if self.fail_requirement and kind == "verify-r" and (self.fail_requirement is True or self.fail_requirement in args[-1]):
                raise subprocess.CalledProcessError(1, args)
            if kind == "sign":
                # Emulates the probed codesign behavior on a 0o555 Mach-O:
                # content changes, the file mode survives (in-place rewrite
                # or replace, codesign succeeds and keeps 0o555).
                target = Path(args[-1])
                mode = os.stat(target).st_mode & 0o777
                with target.open("rb") as handle:
                    data = handle.read() + SIGNATURE
                temporary = target.with_name(target.name + ".signature")
                temporary.write_bytes(data)
                os.chmod(temporary, mode)
                os.replace(temporary, target)
        elif args[0] == "/usr/sbin/visudo":
            self.events.append(("visudo", tuple(args)))
        else:
            raise AssertionError(f"unexpected process call: {args}")
        return subprocess.CompletedProcess(args, 0, b"", b"")

    def check_output(self, args, **kwargs):
        args = [str(arg) for arg in args]
        assert len(args) >= 2 and args[1] == "policy", args
        self.events.append(("policy", tuple(args)))
        return b"FixturePolicy"


class BuildRuntimeSigningTest(unittest.TestCase):
    def _payload(self, temporary):
        payload = Path(temporary) / "payload"
        (payload / "bin").mkdir(parents=True)
        (payload / "bin" / "charon").write_bytes(MACHO)
        os.chmod(payload / "bin" / "charon", 0o555)
        (Path(temporary) / "target").mkdir()
        return payload

    def _private_libraries(self, payload, events):
        fake = FakeProcess(events)
        with patch.object(builder.subprocess, "run", fake.run), patch.object(builder, "capture", fake_otool):
            builder.private_libraries(payload)
        return [command for kind, command in events if kind == "sign"]

    def _option_value(self, command, option):
        for index, token in enumerate(command):
            if token == option:
                return command[index + 1] if index + 1 < len(command) else None
        return None

    def test_staging_relocation_signs_ad_hoc_without_hardening(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-adhoc-") as temporary:
            payload = self._payload(temporary)
            events = []
            signs = self._private_libraries(payload, events)
            # Relocation always signs ad hoc: the staging --version probe needs
            # DYLD_LIBRARY_PATH, which hardened signatures strip.
            self.assertEqual(len(signs), 1)
            self.assertEqual(self._option_value(signs[0], "--sign"), "-")
            self.assertNotIn("--options", signs[0])
            self.assertNotIn("--timestamp", signs[0])
            self.assertEqual(os.stat(payload / "bin" / "charon").st_mode & 0o777, 0o555)

    def test_manifest_digests_capture_the_signed_bytes(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-manifest-") as temporary:
            payload = self._payload(temporary)
            self._private_libraries(payload, [])
            manifest = builder.runtime_manifest(payload, (12, 0))
            # The fake codesign appended SIGNATURE; a manifest hashed before
            # signing (or a binary re-signed after the manifest) mismatches.
            self.assertEqual(manifest["files"]["bin/charon"], hashlib.sha256(MACHO + SIGNATURE).hexdigest())

    def test_signing_failure_propagates_before_the_manifest_is_written(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-fail-build-") as temporary:
            payload = self._payload(temporary)
            fake = FakeProcess([], fail_codesign=True)
            with patch.object(builder.subprocess, "run", fake.run), patch.object(builder, "capture", fake_otool):
                with self.assertRaises(subprocess.CalledProcessError):
                    builder.private_libraries(payload)
            self.assertFalse((payload / "manifest.json").exists())

    def _publish(self, temporary, identity, fail_final=False):
        payload = self._payload(temporary)
        root = Path(temporary)
        events = []
        fake = FakeProcess(events)
        builder_publish = builder.publish_runtime

        def fake_verify(root_argument, run_probes=True, team=None):
            manifest = json.loads((Path(root_argument) / "manifest.json").read_text())
            events.append(("verify", run_probes, team, manifest["files"]["bin/charon"]))
            if not run_probes and fail_final:
                raise RuntimeError("signature chain rejected")

        def recording_publish(payload_argument):
            events.append(("publish", str(payload_argument)))
            return builder_publish(payload_argument)

        with patch.object(builder, "ROOT", root), patch.object(builder, "verify_runtime", fake_verify), \
                patch.object(builder, "publish_runtime", recording_publish), \
                patch.object(builder.subprocess, "run", fake.run):
            outcome = {}
            try:
                outcome["destination"] = builder.publish_signed_runtime(payload, (12, 0), identity)
            except RuntimeError as error:
                outcome["error"] = error
        return events, outcome

    def test_probe_precedes_hardening_verification_precedes_publish(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-finalize-") as temporary:
            events, outcome = self._publish(temporary, IDENTITY)
            self.assertNotIn("error", outcome)
            kinds = [event[0] for event in events]
            self.assertEqual(kinds, ["verify", "sign", "verify", "publish"])
            # Probe: full verification while the staging signature is ad hoc,
            # with the manifest still holding the pre-hardening digests.
            self.assertEqual(events[0][1:3], (True, None))
            self.assertEqual(events[0][3], hashlib.sha256(MACHO).hexdigest())
            # Hardening: one distribution signature with hardened runtime and
            # secure timestamp, after the probe and before the rewrite.
            sign = next(event[1] for event in events if event[0] == "sign")
            self.assertEqual(self._option_value(sign, "--sign"), IDENTITY)
            self.assertEqual(self._option_value(sign, "--options"), "runtime")
            self.assertIn("--timestamp", sign)
            # Final verification: no probes, same-team Developer ID requirement.
            self.assertEqual(events[2][1:3], (False, TEAM))
            self.assertEqual(events[2][3], hashlib.sha256(MACHO + SIGNATURE).hexdigest())
            # Publish happened only after the final verification passed.
            self.assertLess(kinds.index("publish"), len(kinds))
            self.assertEqual(events[-1][0], "publish")
            manifest = json.loads((outcome["destination"] / "manifest.json").read_text())
            self.assertEqual(manifest["files"]["bin/charon"], hashlib.sha256(MACHO + SIGNATURE).hexdigest())
            self.assertNotIn("manifest.json", manifest["files"])
            self.assertEqual(manifest["minimumMacOS"], "12.0")

    def test_failed_final_verification_blocks_publish(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-finalize-fail-") as temporary:
            staging = Path(temporary) / "payload"
            events, outcome = self._publish(temporary, IDENTITY, fail_final=True)
            self.assertIn("error", outcome)
            self.assertNotIn("publish", [event[0] for event in events])
            # The previous version stays in place and the staged payload is intact.
            self.assertFalse((Path(temporary) / "target/vpnt-runtime").exists())
            self.assertTrue((staging / "manifest.json").is_file())

    def test_development_publish_keeps_the_legacy_flow(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-dev-") as temporary:
            events, outcome = self._publish(temporary, None)
            self.assertNotIn("error", outcome)
            # No signing and no in-staging verification: main keeps the single
            # final verify_runtime(destination) with probes for this flow.
            self.assertEqual([event[0] for event in events], ["publish"])
            manifest = json.loads((outcome["destination"] / "manifest.json").read_text())
            self.assertEqual(manifest["files"]["bin/charon"], hashlib.sha256(MACHO).hexdigest())

    def test_verify_developer_id_passes_the_requirement_as_literal(self):
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-requirement-") as temporary:
            binary = Path(temporary) / "binary"
            binary.write_bytes(MACHO)
            events = []
            fake = FakeProcess(events)
            with patch.object(builder.subprocess, "run", fake.run):
                builder.verify_developer_id(binary, TEAM)
            command = events[0][1]
            self.assertEqual(command[:4], ("/usr/bin/codesign", "--verify", "--strict", "--all-architectures"))
            requirement = requirement_token(command)
            self.assertIn("anchor apple generic", requirement)
            self.assertIn("certificate 1[field.1.2.840.113635.100.6.2.6] exists", requirement)
            self.assertIn("certificate leaf[field.1.2.840.113635.100.6.1.13] exists", requirement)
            self.assertIn(f'certificate leaf[subject.OU] = "{TEAM}"', requirement)

    def _main_argv(self, channel, argv, sentinel):
        stopped = MagicMock(side_effect=sentinel)
        with patch.object(builder, "CHANNEL", channel), patch.object(builder, "capture", stopped), patch.object(sys, "argv", ["build-runtime.py"] + argv):
            builder.main()
        return stopped

    def test_app_identity_is_rejected_outside_prd(self):
        with self.assertRaises(SystemExit):
            self._main_argv("dev", ["--app-identity", IDENTITY], RuntimeError("build started despite bad channel"))

    def test_partial_or_malformed_identity_is_rejected(self):
        for value in ["", "   ", "Dev\0ID", "Dev\nID",
                      "Developer ID Application: Fixture Publisher",
                      "Developer ID Application: Fixture Publisher (team123456)",
                      "Developer ID Application: Fixture Publisher (TEAM12345)",
                      "Developer ID Application: Fixture Publisher (TEAM1234567)",
                      "Apple Development: Fixture Publisher (TEAM123456)"]:
            with self.subTest(value=value), self.assertRaises(SystemExit):
                self._main_argv("prd", ["--app-identity", value], RuntimeError("must not reach the build"))

    def test_valid_identity_passes_validation_and_reaches_the_build(self):
        sentinel = RuntimeError("stopped before the toolchain")
        with self.assertRaises(RuntimeError) as caught:
            self._main_argv("prd", ["--app-identity", IDENTITY], sentinel)
        self.assertIs(caught.exception, sentinel)

    def test_verify_only_with_identity_reverifies_signed_result_without_executing(self):
        verified = MagicMock()
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-verifyonly-") as temporary:
            with patch.object(builder, "CHANNEL", "prd"), patch.object(builder, "ROOT", Path(temporary)), \
                    patch.object(builder, "verify_runtime", verified), \
                    patch.object(sys, "argv", ["build-runtime.py", "--verify-only", "--app-identity", IDENTITY]):
                builder.main()
            verified.assert_called_once_with(Path(temporary) / "target/vpnt-runtime", run_probes=False, team=TEAM)

    def test_verify_only_without_identity_keeps_the_probe_pipeline(self):
        verified = MagicMock()
        with tempfile.TemporaryDirectory(prefix="vpnt-sign-verifydev-") as temporary:
            with patch.object(builder, "ROOT", Path(temporary)), patch.object(builder, "verify_runtime", verified), \
                    patch.object(sys, "argv", ["build-runtime.py", "--verify-only"]):
                builder.main()
            verified.assert_called_once_with(Path(temporary) / "target/vpnt-runtime")


class PrepareInstallationSigningTest(unittest.TestCase):
    def setUp(self):
        self.fixture = tempfile.TemporaryDirectory(prefix="vpnt-sign-prepare-")
        self.addCleanup(self.fixture.cleanup)
        self.root = Path(self.fixture.name)
        self.build = self.root / "build"
        self.build.mkdir()
        self.originals = {}
        for executable in installer.ADAPTERS.values():
            source = self.build / executable
            source.write_bytes(b"adapter:" + executable.encode())
            os.chmod(source, 0o555)
            self.originals[executable] = source.read_bytes()
        runtime = self.root / "target/vpnt-runtime"
        (runtime / "bin").mkdir(parents=True)
        (runtime / "bin" / "charon.txt").write_bytes(b"runtime-file")
        os.chmod(runtime / "bin" / "charon.txt", 0o444)
        (runtime / "bin" / "charon").write_bytes(MACHO)
        os.chmod(runtime / "bin" / "charon", 0o555)
        self.output = self.root / "out"
        self.output.mkdir()
        os.chmod(self.output, 0o700)

    def _prepare(self, identity, channel="prd", fail_codesign=False, fail_requirement=False):
        events = []
        fake = FakeProcess(events, fail_codesign=fail_codesign, fail_requirement=fail_requirement)

        def fake_inspect(binary, directory):
            events.append(("inspect", str(directory)))
            return {"id": "payload-1"}

        with patch.object(installer, "ROOT", self.root), patch.object(installer, "CHANNEL", channel), \
                patch.object(installer, "require_binary_channel", lambda path: None), \
                patch.object(installer, "subprocess", fake), \
                patch.object(installer, "inspect", fake_inspect):
            summary = installer.prepare(501, self.output, self.build, identity)
        return summary, events

    def _manifest(self):
        return json.loads((self.output / "payload-1" / "payload.json").read_text())

    def test_distribution_mode_signs_the_five_private_copies_before_any_digest(self):
        summary, events = self._prepare(IDENTITY)
        self.assertEqual(summary["visudoParsed"], True)
        sign_commands = [command for kind, command in events if kind == "sign"]
        # Only the five private adapter copies are signed, each exactly once;
        # nothing under runtime/ may be re-signed.
        signed_targets = sorted((Path(command[-1]).parent.name, Path(command[-1]).name) for command in sign_commands)
        self.assertEqual(signed_targets, sorted(("adapters", name) for name in installer.ADAPTERS))
        self.assertFalse([command for kind, command in events if kind == "sign" and f"{os.sep}runtime{os.sep}" in command[-1]])
        for command in sign_commands:
            self.assertIn("--force", command)
            self.assertEqual(command[command.index("--sign") + 1], IDENTITY)
            self.assertEqual(command[command.index("--options") + 1], "runtime")
            self.assertIn("--timestamp", command)
        # Every Mach-O (five adapter copies plus the runtime copy) is checked
        # against one identical literal Developer ID requirement of this team.
        requirement_checks = [command for kind, command in events if kind == "verify-r"]
        self.assertEqual(len(requirement_checks), 6)
        requirements = {requirement_token(command) for command in requirement_checks}
        self.assertEqual(len(requirements), 1)
        requirement = requirements.pop()
        self.assertIn("anchor apple generic", requirement)
        self.assertIn("certificate 1[field.1.2.840.113635.100.6.2.6] exists", requirement)
        self.assertIn("certificate leaf[field.1.2.840.113635.100.6.1.13] exists", requirement)
        self.assertIn(f'certificate leaf[subject.OU] = "{TEAM}"', requirement)
        for command in requirement_checks:
            self.assertEqual(command[:4], ("/usr/bin/codesign", "--verify", "--strict", "--all-architectures"))
        checked = sorted((Path(command[-1]).parent.name, Path(command[-1]).name) for command in requirement_checks)
        self.assertEqual(checked, sorted([("adapters", name) for name in installer.ADAPTERS] + [("bin", "charon")]))
        # Every signature and requirement check lands before the policy digests,
        # which precede the manifest, inspect and visudo.
        kinds = [kind for kind, _ in events]
        self.assertLess(max(index for index, kind in enumerate(kinds) if kind in ("sign", "verify-r")), kinds.index("policy"))
        self.assertLess(kinds.index("policy"), kinds.index("inspect"))
        self.assertLess(kinds.index("inspect"), kinds.index("visudo"))
        manifest = self._manifest()
        for name, executable in installer.ADAPTERS.items():
            signed = self.originals[executable] + SIGNATURE
            self.assertEqual(manifest["files"][f"adapters/{name}"], hashlib.sha256(signed).hexdigest())
        policy_command = next(command for kind, command in events if kind == "policy")
        self.assertEqual(policy_command[3], hashlib.sha256(self.originals["vpnt-helper"] + SIGNATURE).hexdigest())
        self.assertEqual(policy_command[4], hashlib.sha256(self.originals["vpnt-install"] + SIGNATURE).hexdigest())
        # Runtime copies travel byte-identical: their signatures came from the
        # runtime builder, before that manifest.
        self.assertEqual(manifest["files"]["runtime/bin/charon.txt"], hashlib.sha256(b"runtime-file").hexdigest())
        self.assertEqual(manifest["files"]["runtime/bin/charon"], hashlib.sha256(MACHO).hexdigest())
        for executable in installer.ADAPTERS.values():
            self.assertEqual((self.build / executable).read_bytes(), self.originals[executable], "build originals stay untouched")
        for name in installer.ADAPTERS:
            self.assertEqual(os.stat(self.output / "payload-1" / "adapters" / name).st_mode & 0o777, 0o555)

    def test_default_mode_signs_nothing_and_hashes_the_plain_copies(self):
        _, events = self._prepare(None)
        self.assertFalse([command for kind, command in events if kind in ("sign", "verify", "verify-r")])
        manifest = self._manifest()
        for name, executable in installer.ADAPTERS.items():
            self.assertEqual(manifest["files"][f"adapters/{name}"], hashlib.sha256(self.originals[executable]).hexdigest())

    def test_ad_hoc_runtime_is_rejected_even_with_intact_manifest(self):
        # The fake fails exactly what an ad-hoc runtime file fails: the
        # designated requirement check. Digests would still match, so only the
        # signature requirement can stop the payload.
        with self.assertRaises(subprocess.CalledProcessError):
            self._prepare(IDENTITY, fail_requirement="runtime/bin/charon")
        self.assertFalse((self.output / "payload-1").exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_adapter_requirement_failure_aborts_before_the_payload(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self._prepare(IDENTITY, fail_requirement="adapters")
        self.assertFalse((self.output / "payload-1").exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_signature_failure_aborts_before_the_manifest_and_the_rename(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self._prepare(IDENTITY, fail_codesign=True)
        self.assertFalse((self.output / "payload-1").exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_identity_is_rejected_outside_prd_without_touching_the_payload(self):
        with self.assertRaises(RuntimeError) as caught:
            self._prepare(IDENTITY, channel="dev")
        self.assertIn("prd", str(caught.exception))
        self.assertFalse((self.output / "payload-1").exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_partial_or_malformed_identity_is_rejected(self):
        for value in ["", "  ", "Dev\0ID", "Dev\nID",
                      "Developer ID Application: Fixture Publisher",
                      "Developer ID Application: Fixture Publisher (team123456)",
                      "Developer ID Application: Fixture Publisher (TEAM12345)",
                      "Developer ID Application: Fixture Publisher (TEAM1234567)",
                      "Apple Development: Fixture Publisher (TEAM123456)"]:
            with self.subTest(value=value), self.assertRaises(RuntimeError) as caught:
                self._prepare(value)
            self.assertIn("team", str(caught.exception).lower())


if __name__ == "__main__":
    unittest.main()
