#!/usr/bin/env python3
"""Focused tests for build-dmg.py with fake Apple tools; nothing is created or signed.

subprocess.run is replaced, so no hdiutil, codesign, ditto or stapler runs.
Every event is recorded to prove the order of effects, and the fake hdiutil
writes the image so a failure can be shown to remove the partial output.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
BUILD = Path(os.environ.get('VPNT_BUILD_DMG', HERE.parent / 'build-dmg.py'))
sys.path.insert(0, str(BUILD.parent))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build_dmg = load(BUILD, 'build_dmg_under_test')

TEAM = 'ABCDE12345'
IDENTITY = f'Developer ID Application: Fixture Publisher ({TEAM})'


class FakeTools:
    """Records every command; hdiutil writes the image it was asked for."""

    def __init__(self, fail=None, raises=None):
        self.events = []
        self.fail = fail
        self.raises = raises
        self.staged = None
        self.applications = None

    def run(self, arguments, **options):
        arguments = [str(argument) for argument in arguments]
        self.events.append(tuple(arguments))
        if self.raises is not None and self.raises(arguments):
            raise subprocess.TimeoutExpired(arguments, 1)
        tool = Path(arguments[0]).name
        if tool == 'hdiutil':
            source = Path(arguments[arguments.index('-srcfolder') + 1])
            self.staged = sorted(path.name for path in source.iterdir())
            self.applications = os.readlink(source / 'Applications')
            Path(arguments[-1]).write_bytes(b'image')
        elif tool == 'ditto':
            shutil.copytree(arguments[1], arguments[2])
        if self.fail is not None and self.fail(arguments):
            return subprocess.CompletedProcess(arguments, 1, b'', b'failed')
        return subprocess.CompletedProcess(arguments, 0, b'', b'')

    def calls(self, tool):
        return [event for event in self.events if Path(event[0]).name == tool]


class Build(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='vpnt-build-dmg-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.app = self.root / 'VPN Tray.app'
        (self.app / 'Contents').mkdir(parents=True)
        self.output = self.root / 'VPN Tray.dmg'

    def build(self, tools=None, **overrides):
        tools = tools or FakeTools()
        arguments = dict(app=self.app, output=self.output, identity=IDENTITY, team=TEAM)
        arguments.update(overrides)
        with patch.object(build_dmg.subprocess, 'run', tools.run):
            result = build_dmg.build(**arguments)
        return tools, result

    def staging_leftovers(self):
        return [path.name for path in self.root.iterdir() if path.name.startswith('vpnt-dmg-')]

    def test_success_stages_signs_verifies_and_removes_the_staging_folder(self):
        tools, result = self.build()
        self.assertEqual(result, self.output)
        self.assertEqual(tools.staged, ['Applications', 'VPN Tray.app'])
        self.assertEqual(tools.applications, '/Applications')
        self.assertEqual(self.staging_leftovers(), [])
        self.assertTrue(self.output.read_bytes())
        tools_used = [Path(event[0]).name for event in tools.events]
        self.assertEqual(tools_used, ['codesign', 'xcrun', 'ditto', 'hdiutil', 'codesign', 'codesign'])
        ditto = tools.calls('ditto')[0]
        self.assertEqual(ditto[:2], ('/usr/bin/ditto', str(self.app)))
        hdiutil = tools.calls('hdiutil')[0]
        self.assertEqual(hdiutil[1:3], ('create', '-volname'))
        self.assertEqual(hdiutil[3], 'VPN Tray')
        self.assertIn('-format', hdiutil)
        self.assertEqual(hdiutil[hdiutil.index('-format') + 1], 'UDZO')
        self.assertEqual(hdiutil[-1], str(self.output))
        sign = tools.calls('codesign')[1]
        self.assertEqual(sign, ('/usr/bin/codesign', '--sign', IDENTITY, '--timestamp', str(self.output)))
        verify = tools.calls('codesign')[2]
        self.assertIn('--verify', verify)
        self.assertIn('--strict', verify)
        # codesign reads a bare -R<text> as a path; the literal must arrive as -R=<spec>.
        self.assertIn('-R=' + build_dmg.app_component.distribution_requirement(TEAM), verify)
        self.assertEqual([token for token in verify if token.startswith('-R')],
                         ['-R=' + build_dmg.app_component.distribution_requirement(TEAM)])

    def test_volume_name_is_used_and_defaults_to_vpn_tray(self):
        tools, _ = self.build(volume_name='Fixture Volume')
        self.assertEqual(tools.calls('hdiutil')[0][3], 'Fixture Volume')
        self.output = self.root / 'Default.dmg'
        self.assertEqual(self.build()[0].calls('hdiutil')[0][3], 'VPN Tray')

    def test_refusals_create_nothing_and_run_the_right_tools_first(self):
        file_app = self.root / 'File.app'
        file_app.write_text('not a bundle')
        other = self.root / 'Other'
        other.mkdir()
        existing = self.root / 'Existing.dmg'
        existing.write_bytes(b'previous')
        cases = [
            ('app is not a directory', dict(app=file_app)),
            ('app does not end in .app', dict(app=other)),
            ('output does not end in .dmg', dict(output=self.root / 'VPN Tray.zip')),
            ('output already exists', dict(output=existing)),
            ('team is too short', dict(team='ABCDE1234')),
            ('team is lowercase', dict(team='abcde12345')),
            ('team is too long', dict(team='ABCDE123456')),
        ]
        for label, overrides in cases:
            with self.subTest(label):
                with self.assertRaises(RuntimeError):
                    self.build(**overrides)
                self.assertEqual(self.staging_leftovers(), [])

    def test_unsigned_app_is_refused_before_staging(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'codesign')
        with self.assertRaisesRegex(RuntimeError, 'not signed'):
            self.build(tools)
        self.assertEqual([Path(event[0]).name for event in tools.events], ['codesign'])
        self.assertEqual(self.staging_leftovers(), [])

    def test_unstapled_app_is_refused_before_staging(self):
        tools = FakeTools(fail=lambda arguments: 'stapler' in arguments)
        with self.assertRaisesRegex(RuntimeError, 'stapled'):
            self.build(tools)
        self.assertEqual([Path(event[0]).name for event in tools.events], ['codesign', 'xcrun'])
        self.assertEqual(self.staging_leftovers(), [])

    def test_copy_failure_removes_the_staging_folder_and_creates_no_image(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'ditto')
        with self.assertRaisesRegex(RuntimeError, 'Copying the app'):
            self.build(tools)
        self.assertEqual(self.staging_leftovers(), [])
        self.assertFalse(self.output.exists())

    def test_image_failure_removes_the_staging_folder_and_the_partial_image(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'hdiutil')
        with self.assertRaisesRegex(RuntimeError, 'Creating the disk image failed'):
            self.build(tools)
        self.assertEqual(self.staging_leftovers(), [])
        self.assertFalse(self.output.exists())

    def test_signing_failure_removes_the_staging_folder_and_the_partial_image(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'codesign'
                          and '--sign' in arguments)
        with self.assertRaisesRegex(RuntimeError, 'Signing the disk image failed'):
            self.build(tools)
        self.assertEqual(self.staging_leftovers(), [])
        self.assertFalse(self.output.exists())

    def test_verification_failure_removes_the_staging_folder_and_the_partial_image(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'codesign'
                          and '--verify' in arguments and arguments[-1].endswith('.dmg'))
        with self.assertRaisesRegex(RuntimeError, 'strict verification'):
            self.build(tools)
        self.assertEqual(self.staging_leftovers(), [])
        self.assertFalse(self.output.exists())

    def test_tool_timeout_is_a_controlled_error_and_cleans_the_staging_folder(self):
        tools = FakeTools(raises=lambda arguments: Path(arguments[0]).name == 'hdiutil')
        with self.assertRaisesRegex(RuntimeError, 'timed out'):
            self.build(tools)
        self.assertEqual(self.staging_leftovers(), [])
        self.assertFalse(self.output.exists())

    def test_preflight_timeout_is_a_controlled_error_without_staging(self):
        tools = FakeTools(raises=lambda arguments: Path(arguments[0]).name == 'codesign')
        with self.assertRaisesRegex(RuntimeError, 'timed out'):
            self.build(tools)
        self.assertEqual(self.staging_leftovers(), [])


if __name__ == '__main__':
    unittest.main()
