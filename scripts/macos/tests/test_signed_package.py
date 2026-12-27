"""Signed packaging contract through fixture consumers only; no Installer identity is used."""
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

SCRIPTS = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS.parents[1]
sys.path.insert(0, str(SCRIPTS))
import app_component
import identifiers
import installation_package as contract

TEAM = 'ABCDE12345'
LEAF = 'ab' * 32
UNSIGNED = b'Package "vpnt-component-0.0.0.pkg":\n   Status: no signature\n'
def signed(leaf=LEAF, first='Developer ID Installer', team=TEAM):
    octets = [leaf[i:i + 2] for i in range(0, 64, 2)]
    return ('Package "vpnt-component-0.0.0.pkg":\n'
            '   Status: signed by a developer certificate issued by Apple for distribution\n'
            '   Signed with a trusted timestamp on: 2026-12-02 12:00:00 +0000\n'
            '   Certificate Chain:\n'
            f'    1. {first}: Example Org ({team})\n'
            '       Expires: 2027-02-01 22:12:15 +0000\n'
            '       SHA256 Fingerprint:\n'
            f'           {" ".join(octets[:24])} \n'
            f'           {" ".join(octets[24:])} \n'
            '       ------------------------------------------------------------------------\n'
            '    2. Developer ID Certification Authority\n'
            '       SHA256 Fingerprint:\n'
            '           ' + ' '.join(['ff'] * 24) + ' \n'
            '           ' + ' '.join(['ff'] * 8) + ' \n'
            '       ------------------------------------------------------------------------\n').encode()


class Signature(unittest.TestCase):
    def test_unsigned_output_is_accepted_only_without_expected_fingerprint(self):
        self.assertFalse(contract.signature_verdict(1, UNSIGNED, None))
        for code, output in [(0, UNSIGNED), (1, UNSIGNED.replace(b'no signature', b'signed'))]:
            with self.assertRaises(RuntimeError):
                contract.signature_verdict(code, output, None)

    def test_signed_output_requires_chain_identity_and_exact_fingerprint(self):
        self.assertTrue(contract.signature_verdict(0, signed(), LEAF))
        self.assertTrue(contract.signature_verdict(0, signed(), LEAF.upper()))
        with self.assertRaisesRegex(RuntimeError, 'fingerprint'):
            contract.signature_verdict(0, signed(), 'ff' * 32)  # hostile: the intermediate, not the leaf
        with self.assertRaisesRegex(RuntimeError, 'chain'):
            contract.signature_verdict(1, UNSIGNED, LEAF)  # unsigned package claimed signed
        with self.assertRaisesRegex(RuntimeError, 'Developer ID Installer'):
            contract.signature_verdict(0, signed(first='3rd Party Mac Developer Installer'), LEAF)
        without = signed().replace(b'SHA256 Fingerprint:', b'CSSMTP:', 1)
        with self.assertRaisesRegex(RuntimeError, 'fingerprint'):
            contract.signature_verdict(0, without, LEAF)
        no_time = b'\n'.join(line for line in signed().split(b'\n')
                             if b'trusted timestamp' not in line)
        with self.assertRaisesRegex(RuntimeError, 'timestamp'):
            contract.signature_verdict(0, no_time, LEAF)
        no_chain = signed().replace(b'Certificate Chain:', b'Chain:')
        with self.assertRaisesRegex(RuntimeError, 'chain'):
            contract.signature_verdict(0, no_chain, LEAF)

    def test_unicode_identity_and_multiline_octets_parse_from_block_one_only(self):
        unicode_output = signed().replace(
            b'Example Org (ABCDE12345)',
            'Exemplo Instituição Anhangabaú (ABCDE12345)'.encode('utf-8'), 1)
        self.assertEqual(contract.parse_leaf_fingerprint(unicode_output), LEAF)
        self.assertTrue(contract.signature_verdict(0, unicode_output, LEAF))

    def test_fingerprint_selection_is_strict(self):
        self.assertEqual(contract.canonical_fingerprint(LEAF), LEAF)
        self.assertEqual(contract.canonical_fingerprint(LEAF.upper()), LEAF)
        pairs = ':'.join(LEAF[i:i + 2] for i in range(0, 64, 2))
        self.assertEqual(contract.canonical_fingerprint(pairs), LEAF)
        for refused in ['', '  ', 'no signature', LEAF[:-1], LEAF + 'a', 'zz' * 32,
                        pairs[:-3] + ':zz', 501, None]:
            with self.assertRaises(RuntimeError):
                contract.canonical_fingerprint(refused)

    def test_distribution_identities_are_direct_distribution_only(self):
        contract.require_distribution_identity('installer', f'Developer ID Installer: Example Org ({TEAM})')
        contract.require_distribution_identity('application', f'Developer ID Application: Example Org ({TEAM})')
        for value in [f'3rd Party Mac Developer Installer: Example Org ({TEAM})',
                      'Developer ID Installer: Example Org',
                      f'Developer ID Installer:  ({TEAM})',
                      f'Developer ID Installer: Example Org ({TEAM.lower()})',
                      f'Developer ID Application: Example Org ({TEAM})', '', None]:
            with self.assertRaises(RuntimeError):
                contract.require_distribution_identity('installer', value)


class SignedConfig(unittest.TestCase):
    def config(self, **over):
        config = {'appIdentity': f'Developer ID Application: Example Org ({TEAM})',
                  'developerTeam': TEAM,
                  'installerIdentity': f'Developer ID Installer: Example Org ({TEAM})',
                  'installerCertSha256': LEAF}
        config.update(over)
        return config

    def test_complete_configuration_is_canonicalized(self):
        planned = app_component.require_signed_config(self.config(installerCertSha256=LEAF.upper()))
        self.assertEqual(planned['installerCertSha256'], LEAF)
        self.assertNotIn('recipientUid', planned)

    def test_partial_signed_configuration_fails_closed(self):
        for name in app_component.SIGNED_KEYS:
            missing = {name: None}
            with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                app_component.require_signed_config(self.config(**missing))
        with self.assertRaisesRegex(RuntimeError, 'unknown'):
            app_component.require_signed_config(self.config(extraKey=1))

    def test_ambiguous_team_and_identity_fail_closed(self):
        for team in ['', 'abcde12345', 'A' * 9, 'A' * 11, None]:
            with self.assertRaises(RuntimeError):
                app_component.require_signed_config(self.config(developerTeam=team))

    def test_signed_metadata_is_closed_format_two(self):
        result = {'appVersion': '0.3.0', 'id': 'b' * 64, 'minimumMacOS': '13.0',
                  'packageSha256': 'c' * 64, 'installationPerformed': False, 'signed': True}
        manifest = {'files': {'adapters/helper': 'd' * 64,
                                         'adapters/installer': 'e' * 64, 'adapters/askpass': 'f' * 64}}
        metadata = app_component.signed_metadata(result, manifest, '14.0')
        # Format 2 is format 1 without hostSha256; the Apple seal is the signature
        # and the compiled Team marker, so the closed schema grows no new field.
        self.assertEqual(set(metadata), {'format', 'appVersion', 'build', 'minimumMacOS',
                                         'packageSha256', 'helperSha256', 'installerSha256', 'askpassSha256'})
        self.assertEqual(metadata['format'], 2)
        self.assertNotIn('hostSha256', metadata)
        self.assertEqual(metadata['packageSha256'], 'c' * 64)
        self.assertNotIn('uid', metadata)

    def test_signed_embedding_rejects_unsigned_or_installation_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / 'payload'
            payload.mkdir()
            (payload / 'payload.json').write_text('{"files": {}}')
            resources = root / 'Resources'
            resources.mkdir()
            with patch.object(app_component, 'builder_module') as build:
                build.return_value.ROOT = root
                for signed_build, installed in [(False, False), (True, True)]:
                    with self.subTest(signed=signed_build, installed=installed):
                        build.return_value.build.return_value = {
                            'signed': signed_build, 'installationPerformed': installed,
                        }
                        with self.assertRaisesRegex(RuntimeError, 'signed audited build'):
                            app_component.include_signed(payload, resources, self.config())
                        self.assertFalse((resources / 'Component').exists())

    def test_bundle_seal_requires_expected_team_identifier_and_timestamp(self):
        seal = ('Identifier=dev.djalmajr.vpnt-dev.app\n'
                'Authority=Developer ID Application: Example Org (ABCDE12345)\n'
                'Authority=Developer ID Certification Authority\n'
                'Authority=Apple Root CA\n'
                'TeamIdentifier=ABCDE12345\n'
                'Timestamp=Dec 1, 2026 at 12:00:00 PM\n').encode()
        app_component.require_bundle_seal(seal, TEAM)
        with self.assertRaisesRegex(RuntimeError, 'Team'):
            app_component.require_bundle_seal(seal.replace(b'TeamIdentifier=ABCDE12345',
                                                           b'TeamIdentifier=ZZZZZ00000'), TEAM)
        with self.assertRaisesRegex(RuntimeError, 'identifier'):
            app_component.require_bundle_seal(seal.replace(b'Identifier=dev.djalmajr.vpnt-dev.app',
                                                           b'Identifier=com.example.other'), TEAM)
        with self.assertRaisesRegex(RuntimeError, 'timestamp'):
            app_component.require_bundle_seal(seal.replace(b'Timestamp=Dec', b'Timestamp=N/A\nX=Dec'), TEAM)
        with self.assertRaisesRegex(RuntimeError, 'Application'):
            app_component.require_bundle_seal(seal.replace(b'Application', b'Installer'), TEAM)

    def finalize(self, granted, returncode=0):
        """Run finalize_signed over fakes; return each codesign call and the file it signed with."""
        seal = (b'Identifier=dev.djalmajr.vpnt-dev.app\nAuthority=Developer ID Application: Example Org (ABCDE12345)\n'
                b'TeamIdentifier=ABCDE12345\nTimestamp=Dec 1, 2026 at 12:00:00 PM\n')
        calls = []

        def run(arguments, **options):
            document = None
            if '--sign' in arguments:
                document = plistlib.loads(Path(arguments[arguments.index('--entitlements') + 1]).read_bytes())
            calls.append((arguments, document))
            if '--xml' in arguments:
                return subprocess.CompletedProcess(arguments, returncode, granted, b'')
            return subprocess.CompletedProcess(arguments, 0, b'', seal)

        with patch.object(app_component.subprocess, 'run', side_effect=run):
            app_component.finalize_signed(Path('/tmp/vpnt-fixture.app'), self.config())
        return calls

    def test_the_app_is_signed_with_the_token_module_exception_and_nothing_else(self):
        only = {'com.apple.security.cs.disable-library-validation': True}
        calls = self.finalize(plistlib.dumps(only))
        arguments, document = calls[0]
        self.assertEqual(document, only)
        self.assertEqual(arguments[arguments.index('--options') + 1], 'runtime')
        self.assertIn('--timestamp', arguments)
        self.assertNotIn('--deep', arguments)
        self.assertTrue(all(call[-1] == '/tmp/vpnt-fixture.app' for call, _ in calls))
        self.assertEqual([call for call, signed_with in calls if signed_with is not None], [arguments])

    def test_a_bundle_with_other_entitlements_is_refused(self):
        only = {'com.apple.security.cs.disable-library-validation': True}
        for label, granted in {
            'none': b'',
            'empty': plistlib.dumps({}),
            'denied': plistlib.dumps(dict.fromkeys(only, False)),
            'extra': plistlib.dumps({**only, 'com.apple.security.cs.allow-dyld-environment-variables': True}),
        }.items():
            with self.subTest(label), self.assertRaisesRegex(RuntimeError, 'entitlements'):
                self.finalize(granted)
        with self.assertRaisesRegex(RuntimeError, 'entitlements cannot be displayed'):
            self.finalize(plistlib.dumps(only), returncode=1)

    @unittest.skipUnless(sys.platform == 'darwin', 'needs the macOS loader and codesign')
    def test_the_loader_accepts_a_foreign_module_only_with_the_app_entitlements(self):
        # Ad hoc signatures share no Team, so the hardened runtime treats the
        # library as foreign, as it does with a token vendor's module.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'module.c').write_text('int C_GetFunctionList(void) { return 0; }\n')
            (root / 'host.c').write_text('#include <dlfcn.h>\nint main(int c, char **v) {'
                                         ' return dlopen(v[1], RTLD_NOW) ? 0 : 7; }\n')
            module, host = root / 'module.dylib', root / 'host'
            entitlements = root / 'app.entitlements'
            entitlements.write_bytes(plistlib.dumps(app_component.APP_ENTITLEMENTS))
            subprocess.run(['/usr/bin/clang', '-dynamiclib', '-o', module, root / 'module.c'], check=True)
            subprocess.run(['/usr/bin/clang', '-o', host, root / 'host.c'], check=True)
            sign = ['/usr/bin/codesign', '--force', '--sign', '-']
            subprocess.run([*sign, module], check=True, capture_output=True)
            # Library validation is only expected with System Integrity Protection
            # fully on; hosted CI images may turn it off.
            status = subprocess.run(['/usr/bin/csrutil', 'status'], check=True, capture_output=True, text=True)
            protected = 'Protection status: enabled.' in status.stdout
            for extra, expected in [([], 7), (['--entitlements', entitlements], 0)]:
                with self.subTest(entitlements=bool(extra)):
                    if expected and not protected:
                        self.skipTest('the refusal needs SIP fully enabled: ' + status.stdout.strip())
                    subprocess.run([*sign, '--options', 'runtime', *extra, host], check=True, capture_output=True)
                    self.assertEqual(subprocess.run([host, module]).returncode, expected)

    def test_bundle_requirement_pins_apple_policies_team_and_identifier(self):
        requirement = app_component.bundle_requirement(TEAM)
        self.assertTrue(requirement.startswith('=identifier '))
        for fragment in ['identifier "dev.djalmajr.vpnt-dev.app"', 'anchor apple generic',
                         'certificate 1[field.1.2.840.113635.100.6.2.6]',
                         'certificate leaf[field.1.2.840.113635.100.6.1.13]',
                         f'certificate leaf[subject.OU] = "{TEAM}"']:
            self.assertIn(fragment, requirement)

    def test_literal_requirement_arrives_as_one_equals_option(self):
        # codesign -R reads a file path by default; the literal must arrive as -R=<spec>.
        arguments = app_component.verify_arguments(Path('/tmp/vpnt-fixture.app'), TEAM)
        self.assertIn('-R=' + app_component.bundle_requirement(TEAM).lstrip('='), arguments)
        self.assertNotIn('-R', arguments)
        for flag in ['--verify', '--strict', '--all-architectures']:
            self.assertIn(flag, arguments)


class NativeMarker(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'darwin', 'Mach-O packaging is macOS only')
    def test_team_marker_is_read_without_execution_and_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix='vpnt-team-test-') as temporary:
            directory = Path(temporary)
            source = directory / 'never-run.c'
            source.write_text('int main(void) { return 99; }\n')
            channel = directory / 'channel.marker'
            channel.write_bytes(f'vpnt-channel:{identifiers.CHANNEL}:{identifiers.BASE}\0'.encode())

            def build(name, marker):
                binary = directory / name
                arguments = ['/usr/bin/cc', str(source), f'-Wl,-sectcreate,__TEXT,__vpnt_channel,{channel}']
                if marker is not None:
                    path = directory / (name + '.marker')
                    path.write_bytes(marker)
                    arguments += [f'-Wl,-sectcreate,__TEXT,__vpnt_team,{path}']
                subprocess.run(arguments + ['-o', str(binary)], check=True, capture_output=True)
                return binary

            good = build('good', f'vpnt-team:{TEAM}\0'.encode())
            identifiers.require_binary_team(good, TEAM)
            wrong = build('wrong', b'vpnt-team:ZZZZZ00000\0')
            with self.assertRaises(RuntimeError):
                identifiers.require_binary_team(wrong, TEAM)
            with self.assertRaises(RuntimeError):
                identifiers.require_binary_team(build('missing', None), TEAM)
            unterminated = build('unterminated', f'vpnt-team:{TEAM}'.encode())
            with self.assertRaises(RuntimeError):  # hostile: missing NUL changes the size
                identifiers.require_binary_team(unterminated, TEAM)
            with self.assertRaises(RuntimeError):
                identifiers.require_binary_team(good, '')
            self.assertEqual(subprocess.run([str(good)]).returncode, 99)  # the marker never runs the binary
            output = directory / 'Rejected.app'
            result = subprocess.run(
                [sys.executable, str(SCRIPTS / 'package-app.py'), '--binary', str(good),
                 '--component-payload', str(directory / 'unused-payload'), '--output', str(output)],
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'distribution host requires the complete signed app configuration', result.stderr)
            self.assertFalse(output.exists())


class PackagerLimits(unittest.TestCase):
    def run_packager(self, arguments):
        result = subprocess.run([sys.executable, str(SCRIPTS / 'package-installation.py'), *arguments],
                                capture_output=True)
        return result.returncode, result.stderr

    def test_partial_signed_flags_fail_before_any_output(self):
        identity = f'Developer ID Installer: Example Org ({TEAM})'
        code, error = self.run_packager(['--payload', '/nonexistent-payload',
                                        '--installer-identity', identity])
        self.assertNotEqual(code, 0)
        self.assertIn(b'together', error)

    def test_explicit_empty_signed_selectors_fail_in_build_and_audit(self):
        cases = [
            (['--installer-identity', ''], b'together'),
            (['--installer-cert-sha256', ''], b'64 hexadecimal'),
            (['--installer-identity', '', '--installer-cert-sha256', ''], b'64 hexadecimal'),
            (['--installer-identity', '', '--installer-cert-sha256', LEAF], b'Developer ID Installer identity required'),
            (['--verify', '/nonexistent.pkg', '--installer-identity', ''], b'fingerprint only'),
            (['--verify', '/nonexistent.pkg', '--installer-cert-sha256', ''], b'64 hexadecimal'),
        ]
        for flags, expected in cases:
            with self.subTest(flags=flags):
                code, error = self.run_packager(['--payload', '/nonexistent-payload', *flags])
                self.assertEqual(code, 2)
                self.assertIn(expected, error)

    def test_bad_identity_or_fingerprint_fails_before_any_output(self):
        code, error = self.run_packager(['--payload', '/nonexistent-payload',
                                        '--installer-identity',
                                        f'3rd Party Mac Developer Installer: Example Org ({TEAM})',
                                        '--installer-cert-sha256', LEAF])
        self.assertNotEqual(code, 0)
        self.assertIn(b'Developer ID Installer identity required', error)
        code, error = self.run_packager(['--payload', '/nonexistent-payload',
                                        '--installer-identity',
                                        f'Developer ID Installer: Example Org ({TEAM})',
                                        '--installer-cert-sha256', 'no signature'])
        self.assertNotEqual(code, 0)
        self.assertIn(b'64 hexadecimal', error)

    def test_audit_mode_accepts_only_the_fingerprint(self):
        identity = f'Developer ID Installer: Example Org ({TEAM})'
        code, error = self.run_packager(['--payload', '/nonexistent-payload', '--verify',
                                         '/nonexistent.pkg', '--installer-identity', identity,
                                         '--installer-cert-sha256', LEAF])
        self.assertNotEqual(code, 0)
        self.assertIn(b'fingerprint only', error)
        # The fingerprint alone is accepted as an audit selector: the run fails later,
        # on the missing package file, never on the flag selection.
        code, error = self.run_packager(['--payload', '/nonexistent-payload', '--verify',
                                         '/nonexistent.pkg', '--installer-cert-sha256', LEAF])
        self.assertNotEqual(code, 0)
        self.assertNotIn(b'fingerprint only', error)

    def test_app_signing_flags_must_arrive_complete(self):
        result = subprocess.run([sys.executable, str(SCRIPTS / 'package-app.py'),
                                 '--app-identity', f'Developer ID Application: Example Org ({TEAM})'],
                                capture_output=True, cwd=ROOT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'--component-payload', result.stderr)
        result = subprocess.run([sys.executable, str(SCRIPTS / 'package-app.py'),
                                 '--binary', '/nonexistent', '--component-payload', '/nonexistent',
                                 '--app-identity', f'Developer ID Application: Example Org ({TEAM})',
                                 '--developer-team', 'abc',
                                 '--installer-identity', f'Developer ID Installer: Example Org ({TEAM})',
                                 '--installer-cert-sha256', LEAF],
                                capture_output=True, cwd=ROOT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'ten uppercase', result.stderr)


class TeamParsing(unittest.TestCase):
    def test_leaf_team_reads_only_the_developer_id_installer_leaf(self):
        self.assertEqual(contract.leaf_team(signed()), TEAM)
        self.assertEqual(contract.leaf_team(signed(team='ZZZZZ00000')), 'ZZZZZ00000')
        unicode_output = signed().replace(b'Example Org (ABCDE12345)',
                                          'Exemplo Instituição Anhangabaú (ABCDE12345)'.encode('utf-8'), 1)
        self.assertEqual(contract.leaf_team(unicode_output), TEAM)
        with self.assertRaisesRegex(RuntimeError, 'team'):
            contract.leaf_team(signed(first='3rd Party Mac Developer Installer'))
        with self.assertRaisesRegex(RuntimeError, 'team'):
            contract.leaf_team(signed().replace(b'Example Org (ABCDE12345)', b'Example Org'))
        with self.assertRaisesRegex(RuntimeError, 'team'):
            contract.leaf_team(signed().replace(b'Example Org (ABCDE12345)', b'Example Org (abcde12345)'))

    def test_identity_team_requires_the_ten_character_suffix(self):
        self.assertEqual(contract.identity_team(f'Developer ID Installer: Example Org ({TEAM})'), TEAM)
        self.assertEqual(contract.identity_team(f'Developer ID Application: Example Org ({TEAM})'), TEAM)
        for refused in ['Developer ID Installer: Example Org',
                        f'Developer ID Installer: Example Org ({TEAM.lower()})',
                        f'Developer ID Installer: Example Org ({TEAM}0)', '', None]:
            with self.assertRaises(RuntimeError):
                contract.identity_team(refused)


BUILDER = app_component.builder_module()
MACHO = b'\xcf\xfa\xed\xfe'


class PackagerPayloadAdmission(unittest.TestCase):
    """F1: the signed packager admits only Mach-O already Developer ID Application
    of the release team — before signing (build) and on extracted audits (output
    or cache). codesign/pkgutil/lsbom are scoped fakes; no Installer identity."""

    IDENTITY = f'Developer ID Installer: Example Org ({TEAM})'

    def setUp(self):
        self.fixture = tempfile.TemporaryDirectory(prefix='vpnt-pkg-admit-')
        self.addCleanup(self.fixture.cleanup)
        self.root = Path(self.fixture.name)
        self.payload = self.root / 'payload'
        self.payload.mkdir(mode=0o700)
        self.owners = {}
        self.events = []
        self.signature = UNSIGNED
        self.signature_rc = 1
        self.summary = {'id': 'b' * 64, 'appVersion': '0.0.0', 'minimumMacOS': '13.0'}
        self.package = self.root / 'component.pkg'
        self.package.write_bytes(b'synthetic-package')

    def add(self, name, data, mode, team=False):
        path = self.payload / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)
        if team:
            self.owners[path.name] = data[4:].decode() or None

    def build_payload(self, teams=None):
        teams = teams or {}
        for name, team in [('helper', teams.get('helper', TEAM)), ('installer', teams.get('installer', TEAM))]:
            owner = team.encode() if team else b''
            self.add(f'adapters/{name}', MACHO + owner, 0o555, team=True)
        self.add('adapters/askpass', b'askpass', 0o444)
        self.add('policy/enroll', b'visudo', 0o444)
        self.add('payload.json', b'{}\n', 0o444)

    def make_extraction(self):
        expected = BUILDER.inventory(self.payload)
        self.expected = expected
        self.expanded = self.root / 'expanded'
        component = self.expanded / contract.COMPONENT
        payload_out = component / 'Payload'
        payload_out.mkdir(parents=True)
        os.chmod(payload_out, self.payload.stat().st_mode & 0o777)
        for path in sorted(self.payload.rglob('*')):
            target = payload_out / path.relative_to(self.payload)
            if path.is_dir():
                target.mkdir(exist_ok=True)
            else:
                target.write_bytes(path.read_bytes())
            os.chmod(target, path.stat().st_mode & 0o777)
        # productbuild adds one generated reference plus sizing on the component
        # reference; reproduce exactly those additions on a fresh distribution.
        root = ET.fromstring(contract.distribution(self.summary))
        for ref in root.findall('pkg-ref'):
            ref.text = '#' + contract.COMPONENT
            ref.set('installKBytes', '1')
            ref.set('updateKBytes', '0')
        generated = ET.SubElement(root, 'pkg-ref', id=contract.identifier())
        ET.SubElement(generated, 'bundle-version')
        (self.expanded / 'Distribution').write_bytes(ET.tostring(root))
        info = ET.Element('pkg-info', identifier=contract.identifier(),
                          version=self.summary['appVersion'], **{
                              'install-location': contract.STAGING + '/' + self.summary['id'],
                              'auth': 'root', 'relocatable': 'false', 'overwrite-permissions': 'true',
                              'format-version': '2', 'postinstall-action': 'none',
                              'generator-version': 'Fixture'})
        ET.SubElement(info, 'payload', numberOfFiles='5', installKBytes='1')
        for tag in ['bundle-version', 'upgrade-bundle', 'update-bundle', 'atomic-update-bundle',
                    'strict-identifier', 'relocate']:
            ET.SubElement(info, tag)
        actions = ET.SubElement(info, 'scripts')
        ET.SubElement(actions, 'preinstall', **{'file': './preinstall', 'timeout': '600'})
        ET.SubElement(actions, 'postinstall', **{'file': './postinstall', 'timeout': '600'})
        (component / 'PackageInfo').write_bytes(ET.tostring(info))
        scripts_dir = component / 'Scripts'
        scripts_dir.mkdir()
        for name, content in contract.scripts(self.summary, expected).items():
            path = scripts_dir / name
            path.write_bytes(content)
            os.chmod(path, 0o755)
        (component / 'Bom').write_bytes(b'bom')

    def codesign_pkgutil(self, args, **kwargs):
        args = [str(arg) for arg in args]
        self.events.append(tuple(args))
        tool = Path(args[0]).name
        if tool == 'codesign':
            requirement = next(arg for arg in args if arg.startswith('-R='))
            want = re.search(r'subject\.OU\] = "([A-Z0-9]{10})"', requirement).group(1)
            owner = self.owners.get(Path(args[-1]).name)
            if owner != want:  # ad hoc carries no team; a foreign team names another
                raise subprocess.CalledProcessError(1, args)
        elif tool in ('pkgbuild', 'productbuild'):
            Path(args[-1]).write_bytes(b'synthetic')
        elif tool == 'pkgutil' and '--check-signature' in args:
            return subprocess.CompletedProcess(args, self.signature_rc, self.signature, b'')
        elif tool == 'pkgutil':
            pass  # expand-full: the fixture tree is already in place
        else:
            raise AssertionError(args)
        return subprocess.CompletedProcess(args, 0, b'', b'')

    def check_output(self, args, **kwargs):
        args = [str(arg) for arg in args]
        self.events.append(tuple(args))
        assert Path(args[0]).name == 'lsbom', args
        return ''.join(f"{name}\t{format(mode, 'o')}\t0\t0\n"
                       for name, (mode, _) in sorted(self.expected.items()))

    def patches(self, **extra):
        patches = {'run': patch.object(subprocess, 'run', self.codesign_pkgutil),
                   'check_output': patch.object(subprocess, 'check_output', self.check_output),
                   'inspect': patch.object(BUILDER, 'inspect', lambda path: dict(self.summary))}
        patches.update(extra)
        return patches

    def enter(self, stack, patches):
        return [stack.enter_context(p) for p in patches.values()]

    def codesign_checks(self):
        return [event for event in self.events if Path(event[0]).name == 'codesign']

    # --- signed audit (output and cache reuse run through this same verify) ---

    def audit(self, cert=LEAF, teams=None):
        self.build_payload(teams)
        self.make_extraction()
        self.signature = signed() if cert is not None else UNSIGNED
        self.signature_rc = 0 if cert is not None else 1
        with patch.object(subprocess, 'run', self.codesign_pkgutil), \
                patch.object(subprocess, 'check_output', self.check_output), \
                patch.object(BUILDER, 'inspect', lambda path: dict(self.summary)):
            return BUILDER.verify(self.package, self.payload, self.expanded, cert)

    def test_signed_audit_verifies_every_extracted_macho_with_the_leaf_team(self):
        result = self.audit()
        self.assertTrue(result['signed'])
        self.assertEqual(result['installerCertSha256'], LEAF)
        checks = self.codesign_checks()
        self.assertEqual(sorted(Path(event[-1]).name for event in checks), ['helper', 'installer'])
        for event in checks:
            self.assertEqual(event[1:4], ('--verify', '--strict', '--all-architectures'))
            requirement = next(arg for arg in event if arg.startswith('-R='))
            self.assertIn(f'subject.OU] = "{TEAM}"', requirement)
            self.assertIn(f'{contract.COMPONENT}/Payload/adapters/', event[-1])

    def test_ad_hoc_extracted_macho_blocks_the_signed_audit(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.audit(teams={'helper': None})  # helper is ad hoc: digests intact, no team
        self.assertIn('helper', [Path(event[-1]).name for event in self.codesign_checks()])

    def test_foreign_team_blocks_the_audit_even_when_the_leaf_match_is_forced(self):
        # Payload belongs to TEAM, but the audited leaf belongs to another team:
        # the Mach-O check binds to the leaf, so the payload is refused.
        self.build_payload()
        self.make_extraction()
        self.signature = signed(team='ZZZZZ00000')
        self.signature_rc = 0
        with self.assertRaises(subprocess.CalledProcessError):
            with patch.object(subprocess, 'run', self.codesign_pkgutil), \
                    patch.object(subprocess, 'check_output', self.check_output), \
                    patch.object(BUILDER, 'inspect', lambda path: dict(self.summary)):
                BUILDER.verify(self.package, self.payload, self.expanded, LEAF)

    def test_unsigned_audit_never_requires_developer_id(self):
        result = self.audit(cert=None, teams={'helper': None})  # ad hoc is the normal dev payload
        self.assertFalse(result['signed'])
        self.assertEqual(self.codesign_checks(), [])

    def test_signed_audit_without_the_macho_check_fails_closed(self):
        self.build_payload()
        self.make_extraction()
        self.signature = signed()
        self.signature_rc = 0
        with self.assertRaisesRegex(RuntimeError, 'Mach-O check'):
            with patch.object(subprocess, 'run', self.codesign_pkgutil), \
                    patch.object(subprocess, 'check_output', self.check_output):
                contract.audit(self.package, self.expanded, self.summary, self.expected, LEAF)

    # --- signed build (and the cache branch that reuses the audit above) ---

    def build(self, teams=None, cert=LEAF):
        self.build_payload(teams)
        output = self.root / 'out'
        patches = self.patches(verify=patch.object(BUILDER, 'verify', lambda *rest: {'stubbed': True}))
        with context(patches):
            result = BUILDER.build(self.payload, output, sign=(self.IDENTITY, cert) if cert else None)
        return result, output

    def test_signed_build_refuses_foreign_macho_before_any_signing(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.build(teams={'installer': 'ZZZZZ00000'})
        tools = [Path(event[0]).name for event in self.events]
        self.assertEqual(sorted(Path(event[-1]).name for event in self.codesign_checks()),
                         ['helper', 'installer'])
        self.assertNotIn('pkgbuild', tools)  # refused before Component.pkg is even built
        self.assertFalse((self.root / 'out' / self.summary['id']).exists())

    def test_signed_build_checks_the_frozen_payload_for_the_identity_team(self):
        result, output = self.build()
        self.assertTrue(result['stubbed'])
        self.assertTrue(result['package'].endswith('vpnt-component-0.0.0.pkg'))
        checks = self.codesign_checks()
        self.assertEqual(sorted(Path(event[-1]).name for event in checks), ['helper', 'installer'])
        for event in checks:
            self.assertIn('vpnt-pkg-build-', event[-1])
            requirement = next(arg for arg in event if arg.startswith('-R='))
            self.assertIn(f'subject.OU] = "{TEAM}"', requirement)
        tools = [Path(event[0]).name for event in self.events]
        self.assertIn('pkgbuild', tools)
        self.assertIn('productbuild', tools)

    def test_unsigned_build_signs_nothing(self):
        result, output = self.build(cert=None)
        self.assertTrue(result['stubbed'])
        self.assertEqual(self.codesign_checks(), [])

    def test_cache_reuse_reaudits_the_signed_package_through_the_fingerprint_gate(self):
        self.build_payload()
        output = self.root / 'out'
        output.mkdir(mode=0o700)
        final = output / self.summary['id']
        final.mkdir()
        (final / 'vpnt-component-0.0.0.pkg').write_bytes(b'synthetic-package')
        seen = {}

        def fake_verify(package, payload, directory, cert, expected_team):
            seen['cert'] = cert
            seen['team'] = expected_team
            return {'stubbed': True}

        with patch.object(BUILDER, 'inspect', lambda path: dict(self.summary)), \
                patch.object(BUILDER, 'verify', fake_verify):
            result = BUILDER.build(self.payload, output, sign=(self.IDENTITY, LEAF))
        self.assertEqual(result, {'stubbed': True})
        self.assertEqual(seen, {'cert': LEAF, 'team': TEAM})
        self.assertNotIn('pkgbuild', [Path(event[0]).name for event in self.events])

    def test_cached_package_cannot_substitute_another_installer_team(self):
        other = 'ZZZZZ00000'
        self.build_payload(teams={'helper': other, 'installer': other})
        self.make_extraction()
        self.signature = signed(team=other)
        self.signature_rc = 0

        output = self.root / 'out'
        output.mkdir(mode=0o700)
        final = output / self.summary['id']
        final.mkdir()
        package = final / 'vpnt-component-0.0.0.pkg'
        package.write_bytes(b'previous-cache')

        def audit_extraction(package, directory, summary, expected, cert, check):
            return contract.audit(package, self.expanded, summary, expected, cert, check)

        patches = self.patches(audit=patch.object(BUILDER, 'audit', audit_extraction))
        with context(patches):
            with self.assertRaisesRegex(RuntimeError, 'requested Installer Team'):
                BUILDER.build(self.payload, output, sign=(self.IDENTITY, LEAF))
            self.assertTrue(BUILDER.verify(package, self.payload, self.expanded, LEAF)['signed'])
        self.assertEqual(package.read_bytes(), b'previous-cache')
        self.assertNotIn('pkgbuild', [Path(event[0]).name for event in self.events])


class context:
    def __init__(self, patches):
        self.patches = list(patches.values())

    def __enter__(self):
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()
        return False


class SignedConfigTeam(unittest.TestCase):
    def config(self, **over):
        config = {'appIdentity': f'Developer ID Application: Example Org ({TEAM})',
                  'developerTeam': TEAM,
                  'installerIdentity': f'Developer ID Installer: Example Org ({TEAM})',
                  'installerCertSha256': LEAF}
        config.update(over)
        return config

    def test_compiled_team_and_both_identities_must_coincide(self):
        app_component.require_signed_config(self.config())  # control: one team everywhere
        foreign = 'ZZZZZ00000'
        for over in [{'appIdentity': f'Developer ID Application: Example Org ({foreign})'},
                     {'installerIdentity': f'Developer ID Installer: Example Org ({foreign})'},
                     {'developerTeam': foreign}]:
            with self.subTest(over=over), self.assertRaisesRegex(RuntimeError, 'team'):
                app_component.require_signed_config(self.config(**over))


if __name__ == '__main__':
    unittest.main(verbosity=2)
