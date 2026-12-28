"""Reuse-component contract through fixture consumers only; no real signing."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import identifiers

TEAM = 'ABCDE12345'
LEAF = 'ab' * 32
MACHO = b'\xcf\xfa\xed\xfe'
UNSIGNED = b'Package "component.pkg":\n   Status: no signature\n'


def signed(leaf=LEAF, first='Developer ID Installer', team=TEAM):
    octets = [leaf[i:i + 2] for i in range(0, 64, 2)]
    return ('Package "component.pkg":\n'
            '   Status: signed by a developer certificate issued by Apple for distribution\n'
            '   Signed with a trusted timestamp on: 2026-12-02 12:00:00 +0000\n'
            '   Certificate Chain:\n'
            f'    1. {first}: Example Org ({team})\n'
            '       Expires: 2027-02-01 22:12:15 +0000\n'
            '       SHA256 Fingerprint:\n'
            f'           {" ".join(octets[:24])} \n'
            f'           {" ".join(octets[24:])} \n').encode()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reuse = load(SCRIPTS / 'reuse_component.py', 'reuse_component_under_test')
CURRENT = identifiers.component_version()


def macho(team=TEAM):
    return MACHO + (team.encode() if team else b'')


class FakeRun:
    def __init__(self, root, payload_source, **flags):
        self.root = root
        self.payload_source = payload_source
        self.events = []
        self.bundle_rc = flags.get('bundle_rc', 0)
        self.seal_team = flags.get('seal_team', TEAM)
        self.seal_timestamp = flags.get('seal_timestamp', 'Dec 1, 2026 at 12:00:00 PM')
        self.signature = flags.get('signature', signed())
        self.signature_rc = flags.get('signature_rc', 0)
        self.inspect_rc = flags.get('inspect_rc', 0)
        self.inspect_id_override = flags.get('inspect_id_override')
        self.expand_symlink = flags.get('expand_symlink', False)
        self.visudo_rc = flags.get('visudo_rc', 0)
        self.visudo_error = flags.get('visudo_error')
        self.published_inspect_rc = flags.get('published_inspect_rc', 0)
        self.before_expand = flags.get('before_expand', lambda: None)

    def __call__(self, args, **kwargs):
        args = [str(arg) for arg in args]
        self.events.append(tuple(args))
        result = self._dispatch(args)
        if kwargs.get('check') and result.returncode != 0:
            raise subprocess.CalledProcessError(result.returncode, args)
        return result

    def _dispatch(self, args):
        tool = Path(args[0]).name
        if tool == 'otool':
            wanted = f'vpnt-channel:{identifiers.CHANNEL}:{identifiers.BASE}\0'.encode()
            return subprocess.CompletedProcess(
                args, 0,
                'Section\nsectname __vpnt_channel\nsegname __TEXT\n'
                f'offset 0\nsize {len(wanted):x}\n', b'')
        if tool == 'codesign' and '-d' in args:
            seal = (f'Identifier={identifiers.identifier("app")}\n'
                    'Authority=Developer ID Application: Example Org (%s)\n'
                    'TeamIdentifier=%s\nTimestamp=%s\n'
                    % (self.seal_team, self.seal_team, self.seal_timestamp)).encode()
            return subprocess.CompletedProcess(args, 0, b'', seal)
        if tool == 'codesign' and '--verify' in args:
            if any(arg.startswith('-R=') for arg in args) and not args[-1].endswith('.app'):
                requirement = next(arg for arg in args if arg.startswith('-R='))
                want = re.search(r'subject\.OU\] = "([A-Z0-9]{10})"', requirement).group(1)
                data = Path(args[-1]).read_bytes()
                owner = data[4:].decode(errors='replace') if data.startswith(MACHO) else ''
                if owner != want:
                    return subprocess.CompletedProcess(args, 1, b'', b'')
                return subprocess.CompletedProcess(args, 0, b'', b'')
            return subprocess.CompletedProcess(args, self.bundle_rc, b'', b'')
        if tool == 'pkgutil' and '--check-signature' in args:
            return subprocess.CompletedProcess(args, self.signature_rc, self.signature, b'')
        if tool == 'pkgutil' and '--expand-full' in args:
            self.before_expand()
            self._expand(Path(args[-1]))
            return subprocess.CompletedProcess(args, 0, b'', b'')
        if tool == 'visudo' and self.visudo_error:
            raise self.visudo_error
        if tool == 'visudo':
            return subprocess.CompletedProcess(args, self.visudo_rc, b'', b'')
        # vpnt-install inspect
        if len(args) >= 3 and args[1] == 'inspect':
            payload = Path(args[2])
            if self.inspect_rc or (self.published_inspect_rc and payload.name != 'Payload'):
                return subprocess.CompletedProcess(args, 1, b'', b'')
            manifest = json.loads((payload / 'payload.json').read_bytes())
            summary = {'id': self.inspect_id_override or hashlib.sha256(
                (payload / 'payload.json').read_bytes()).hexdigest(),
                'appVersion': manifest['appVersion'], 'minimumMacOS': '13.0',
                'files': len(manifest['files'])}
            return subprocess.CompletedProcess(args, 0, json.dumps(summary).encode(), b'')
        raise AssertionError(f'unexpected process call: {args}')

    def _expand(self, destination):
        destination.mkdir(parents=True)
        (destination / 'Distribution').write_bytes(b'distribution')
        component = destination / 'Component.pkg'
        component.mkdir()
        (component / 'Bom').write_bytes(b'bom')
        (component / 'PackageInfo').write_bytes(b'info')
        (component / 'Scripts').mkdir()
        payload_out = component / 'Payload'
        for path in sorted(self.payload_source.rglob('*')):
            target = payload_out / path.relative_to(self.payload_source)
            if path.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, path.stat().st_mode & 0o777)
            elif self.expand_symlink and path.name == 'helper':
                target.symlink_to(path)
            else:
                target.write_bytes(path.read_bytes())
                os.chmod(target, path.stat().st_mode & 0o777)


class Reuse(unittest.TestCase):
    def setUp(self):
        self.fixture = tempfile.TemporaryDirectory(prefix='vpnt-reuse-')
        self.addCleanup(self.fixture.cleanup)
        self.root = Path(self.fixture.name)
        self.build = self.root / 'build'
        self.build.mkdir()
        (self.build / 'vpnt-install').write_bytes(
            f'vpnt-channel:{identifiers.CHANNEL}:{identifiers.BASE}\0'.encode())
        os.chmod(self.build / 'vpnt-install', 0o555)
        self.payload = self.root / 'source-payload'
        self.make_payload()
        self.app = self.root / 'VPN Tray.app'
        self.make_app()
        self.output = self.root / 'out'

    def make_payload(self, teams=None):
        teams = teams or {}
        if self.payload.exists():
            for path in self.payload.rglob('*'):
                if path.is_file():
                    os.chmod(path, 0o644)
        for name in ['helper', 'installer', 'pinentry', 'pppd', 'askpass']:
            path = self.payload / 'adapters' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                os.chmod(path, 0o644)
            path.write_bytes(macho(teams.get(name, TEAM)))
            os.chmod(path, 0o555)
        runtime = self.payload / 'runtime' / 'bin'
        runtime.mkdir(parents=True, exist_ok=True)
        (runtime / 'charon').write_bytes(macho(TEAM))
        os.chmod(runtime / 'charon', 0o555)
        (runtime / 'manifest.json').write_bytes(b'{}\n')
        os.chmod(runtime / 'manifest.json', 0o444)
        (self.payload / 'policy').mkdir(exist_ok=True)
        (self.payload / 'policy' / 'enroll').write_bytes(b'policy\n')
        os.chmod(self.payload / 'policy' / 'enroll', 0o444)
        if (self.payload / 'payload.json').exists():
            os.chmod(self.payload / 'payload.json', 0o644)
            (self.payload / 'payload.json').unlink()
        files = {p.relative_to(self.payload).as_posix():
                 hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(self.payload.rglob('*')) if p.is_file()}
        manifest = {'format': 1, 'appVersion': CURRENT, 'files': files}
        (self.payload / 'payload.json').write_text(
            json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n')
        os.chmod(self.payload / 'payload.json', 0o444)
        return manifest

    def make_app(self, manifest=None, package_bytes=b'package-bytes', version=CURRENT):
        manifest = manifest if manifest is not None else json.loads(
            (self.payload / 'payload.json').read_text())
        component = self.app / 'Contents' / 'Resources' / 'Component'
        component.mkdir(parents=True, exist_ok=True)
        (component / 'component.pkg').write_bytes(package_bytes)
        metadata = {
            'format': 2, 'appVersion': version,
            'build': hashlib.sha256((self.payload / 'payload.json').read_bytes()).hexdigest(),
            'minimumMacOS': '13.0',
            'packageSha256': hashlib.sha256(package_bytes).hexdigest(),
            'helperSha256': manifest['files']['adapters/helper'],
            'installerSha256': manifest['files']['adapters/installer'],
            'askpassSha256': manifest['files']['adapters/askpass'],
        }
        (component / 'component.json').write_text(
            json.dumps(metadata, sort_keys=True, separators=(',', ':')) + '\n')
        return metadata

    def run_reuse(self, fake, **over):
        argv = ['--app', str(self.app), '--output', str(self.output),
                '--build-dir', str(self.build), '--developer-team', over.pop('team', TEAM),
                '--installer-cert-sha256', over.pop('fingerprint', LEAF)]
        argv += [flag for pair in over.items() for flag in (f'--{flag[0]}', str(flag[1]))]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(subprocess, 'run', fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = reuse.main(argv)
        return code, out.getvalue(), err.getvalue()

    def fake(self, **flags):
        return FakeRun(self.root, self.payload, **flags)

    def test_success_publishes_prepare_modes_and_fields(self):
        code, out, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(set(result), {'id', 'appVersion', 'minimumMacOS', 'files',
                                       'payload', 'visudoParsed',
                                       'installationPerformed', 'activationAvailable'})
        self.assertTrue(result['visudoParsed'])
        self.assertFalse(result['installationPerformed'])
        self.assertTrue(result['activationAvailable'])
        final = Path(result['payload'])
        self.assertEqual(final.parent, self.output)
        self.assertEqual(final.name, result['id'])
        self.assertEqual(os.stat(final).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(final / 'adapters').st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(final / 'adapters' / 'helper').st_mode & 0o777, 0o555)
        self.assertEqual(os.stat(final / 'payload.json').st_mode & 0o777, 0o444)
        self.assertEqual(os.stat(final / 'runtime' / 'bin' / 'manifest.json').st_mode & 0o777, 0o444)

    def test_a_failure_after_the_copy_leaves_nothing(self):
        for flags in ({'published_inspect_rc': 1}, {'visudo_rc': 1},
                      {'visudo_error': subprocess.TimeoutExpired('visudo', 10)}):
            with self.subTest(flags=flags):
                code, out, _ = self.run_reuse(self.fake(**flags))
                self.assertEqual((code, out), (1, ''))
                self.assertEqual(list(self.output.iterdir()), [])

    def test_a_package_changed_after_its_signature_check_is_refused(self):
        def swap():
            self.make_payload(teams={'helper': TEAM + '\n'})
        code, out, err = self.run_reuse(self.fake(before_expand=swap))
        self.assertEqual((code, out), (1, ''))
        self.assertIn('do not match payload.json', err)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_version_mismatch_exits_3_naming_both_and_leaves_output_absent(self):
        self.make_app(version='0.6.0')
        code, _, err = self.run_reuse(self.fake())
        self.assertEqual(code, 3)
        self.assertIn('0.6.0', err)
        self.assertIn(CURRENT, err)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertFalse(self.output.exists())

    def test_version_mismatch_leaves_existing_empty_output_empty(self):
        self.output.mkdir(mode=0o700)
        self.make_app(version='0.6.0')
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 3)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_format_1_or_extra_key_refused(self):
        for mutate in ({'format': 1}, {'extra': True}):
            with self.subTest(mutate=mutate):
                metadata = self.make_app()
                metadata.update(mutate)
                path = self.app / 'Contents' / 'Resources' / 'Component' / 'component.json'
                path.write_text(json.dumps(metadata, sort_keys=True) + '\n')
                code, _, _ = self.run_reuse(self.fake())
                self.assertEqual(code, 1)
                self.assertFalse(self.output.exists())

    def test_one_byte_package_change_refused(self):
        component = self.app / 'Contents' / 'Resources' / 'Component'
        package = component / 'component.pkg'
        package.write_bytes(package.read_bytes() + b'x')
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 1)
        self.assertFalse(self.output.exists())

    def test_wrong_fingerprint_unsigned_and_foreign_leaf_refused(self):
        for fake, label in [(self.fake(), 'wrong-fingerprint'),
                            (self.fake(signature=UNSIGNED, signature_rc=1), 'unsigned'),
                            (self.fake(signature=signed(team='ZZZZZ00000')), 'foreign-leaf')]:
            with self.subTest(label=label):
                fingerprint = 'ff' * 32 if label == 'wrong-fingerprint' else LEAF
                code, _, _ = self.run_reuse(fake, fingerprint=fingerprint)
                self.assertEqual(code, 1)
                self.assertFalse(self.output.exists())

    def test_app_seal_refusals_happen_before_package_check(self):
        for fake in [self.fake(bundle_rc=1), self.fake(seal_team='ZZZZZ00000'),
                     self.fake(seal_timestamp='N/A')]:
            with self.subTest(fake=fake):
                code, _, _ = self.run_reuse(fake)
                self.assertEqual(code, 1)
                self.assertFalse([e for e in fake.events if 'pkgutil' in e[0] and '--check-signature' in e])
                self.assertFalse(self.output.exists())

    def test_output_symlink_and_not_private_refused(self):
        target = self.root / 'target-out'
        target.mkdir(mode=0o700)
        self.output.symlink_to(target)
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 1)
        self.output.unlink()
        self.output.mkdir(mode=0o755)
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 1)

    def test_final_id_already_present_refused(self):
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 0)
        second = self.root / 'out2'
        self.output = second
        code, _, _ = self.run_reuse(self.fake())
        # A fresh output is a success; now repeat into the same output.
        self.assertEqual(code, 0)
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 1)

    def test_inspect_failure_and_id_mismatch_leave_output_empty(self):
        self.output.mkdir(mode=0o700)
        code, _, _ = self.run_reuse(self.fake(inspect_rc=1))
        self.assertEqual(code, 1)
        self.assertEqual(list(self.output.iterdir()), [])
        shutil.rmtree(self.output)
        self.output.mkdir(mode=0o700)
        code, _, _ = self.run_reuse(self.fake(inspect_id_override='0' * 64))
        self.assertEqual(code, 1)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_foreign_or_adhoc_macho_refused(self):
        for teams in [{'helper': 'ZZZZZ00000'}, {'installer': None}]:
            with self.subTest(teams=teams):
                self.make_payload(teams=teams)
                manifest = json.loads((self.payload / 'payload.json').read_text())
                self.make_app(manifest=manifest)
                code, _, _ = self.run_reuse(self.fake())
                self.assertEqual(code, 1)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_one_byte_payload_change_refused(self):
        # A non-Mach-O file: only the manifest digest check can catch it.
        changed = self.payload / 'runtime' / 'bin' / 'manifest.json'
        os.chmod(changed, 0o644)
        changed.write_bytes(changed.read_bytes() + b'x')
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 1)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_component_helper_digest_mismatch_refused(self):
        metadata = self.make_app()
        metadata['helperSha256'] = '0' * 64
        path = self.app / 'Contents' / 'Resources' / 'Component' / 'component.json'
        path.write_text(json.dumps(metadata, sort_keys=True) + '\n')
        code, _, _ = self.run_reuse(self.fake())
        self.assertEqual(code, 1)

    def test_symlink_in_expanded_payload_refused(self):
        code, _, _ = self.run_reuse(self.fake(expand_symlink=True))
        self.assertEqual(code, 1)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_invalid_team_and_fingerprint_exit_1(self):
        for over in [{'team': 'abc'}, {'fingerprint': 'nope'}]:
            with self.subTest(over=over):
                code, _, _ = self.run_reuse(self.fake(), **over)
                self.assertEqual(code, 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
