#!/usr/bin/env python3
"""Focused tests for notarize.py with fake Apple tools; nothing is submitted.

subprocess.run is replaced, so no ditto, codesign, notarytool, stapler or spctl
runs and no network is reached. Distinctive fake credential values prove they
never appear in printed output, error messages or dry-run commands.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
NOTARIZE = Path(os.environ.get('VPNT_NOTARIZE', HERE.parent / 'notarize.py'))
sys.path.insert(0, str(NOTARIZE.parent))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


notarize = load(NOTARIZE, 'notarize_under_test')

TEAM = 'ABCDE12345'
KEY_ID = 'KEYID-FIXTURE-123'
ISSUER = 'ISSUER-FIXTURE-456'


class FakeTools:
    """Records every command; notarytool answers JSON and spctl its assessment."""

    def __init__(self, status='Accepted', fail=None, gatekeeper=None):
        self.events = []
        self.status = status
        self.fail = fail
        self.gatekeeper = gatekeeper
        self.logged = None

    def run(self, arguments, **options):
        arguments = [str(argument) for argument in arguments]
        self.events.append(tuple(arguments))
        tool = Path(arguments[0]).name
        if tool == 'ditto':
            Path(arguments[-1]).write_bytes(b'zip')
        elif tool == 'xcrun' and arguments[2] == 'submit':
            return subprocess.CompletedProcess(
                arguments, 0, json.dumps({'id': 'SUBMISSION-1', 'status': self.status}), '')
        elif tool == 'xcrun' and arguments[2] == 'log':
            self.logged = tuple(arguments)
            return subprocess.CompletedProcess(arguments, 0, '{"issues": []}', '')
        elif tool == 'spctl':
            if self.gatekeeper is not None:
                text, code = self.gatekeeper, 0
            elif self.status == 'Accepted':
                text, code = '/fixture: accepted\nsource=Notarized Developer ID\n', 0
            else:
                text, code = '/fixture: rejected\nsource=Unnotarized Developer ID\n', 3
            return subprocess.CompletedProcess(arguments, code, text, '')
        if self.fail is not None and self.fail(arguments):
            return subprocess.CompletedProcess(arguments, 1, b'', b'failed')
        return subprocess.CompletedProcess(arguments, 0, b'', b'')

    def calls(self, tool):
        return [event for event in self.events if Path(event[0]).name == tool]


class Notarization(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='vpnt-notarize-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.app = self.root / 'VPN Tray.app'
        self.app.mkdir()
        self.dmg = self.root / 'VPN Tray.dmg'
        self.dmg.write_bytes(b'image')
        self.work = self.root / 'work'
        self.key = self.root / 'fixture-key.p8'
        self.key.write_bytes(b'never read')
        self.environment = {'APPLE_API_KEY_PATH': str(self.key),
                            'APPLE_API_KEY': KEY_ID, 'APPLE_API_ISSUER': ISSUER}

    def notarize(self, artifact=None, dry_run=False, environment=None, tools=None):
        tools = tools or FakeTools()
        environment = self.environment if environment is None else environment
        with patch.object(notarize.subprocess, 'run', tools.run):
            result = notarize.notarize(artifact or self.app, TEAM, self.work,
                                       dry_run=dry_run, environment=environment)
        return tools, result

    def tools_used(self, tools):
        return [Path(event[0]).name for event in tools.events]

    def test_credentials_are_required_from_the_environment_only(self):
        for name in notarize.CREDENTIALS:
            for value in (None, ''):
                with self.subTest(name=name, value=value):
                    environment = dict(self.environment)
                    if value is None:
                        environment.pop(name)
                    else:
                        environment[name] = value
                    tools = FakeTools()
                    with self.assertRaisesRegex(RuntimeError, 'credentials are missing'):
                        self.notarize(environment=environment, tools=tools)
                    self.assertEqual(tools.events, [])

    def test_key_path_must_name_a_regular_file(self):
        directory = self.root / 'key-directory'
        directory.mkdir()
        for path in (str(self.root / 'absent.p8'), str(directory)):
            with self.subTest(path=path):
                environment = dict(self.environment, APPLE_API_KEY_PATH=path)
                tools = FakeTools()
                with self.assertRaisesRegex(RuntimeError, 'regular file'):
                    self.notarize(environment=environment, tools=tools)
                self.assertEqual(tools.events, [])

    def test_unsigned_or_foreign_artifact_is_refused_before_archiving(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'codesign')
        with self.assertRaisesRegex(RuntimeError, 'not signed'):
            self.notarize(tools=tools)
        self.assertEqual(self.tools_used(tools), ['codesign'])
        self.assertEqual(tools.calls('ditto'), [])

    def test_artifact_must_be_a_dmg_or_an_app(self):
        other = self.root / 'artifact.zip'
        other.write_bytes(b'zip')
        with self.assertRaisesRegex(RuntimeError, '.app or .dmg'):
            self.notarize(artifact=other, tools=FakeTools())

    def test_missing_artifact_and_invalid_team_are_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'does not exist'):
            self.notarize(artifact=self.root / 'absent.dmg', tools=FakeTools())
        with self.assertRaisesRegex(RuntimeError, 'Team identifier'):
            with patch.object(notarize.subprocess, 'run', FakeTools().run):
                notarize.notarize(self.app, 'abcde12345', self.work, environment=self.environment)

    def test_zip_creation_failure_stops_before_submission(self):
        tools = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'ditto')
        with self.assertRaisesRegex(RuntimeError, 'zip failed'):
            self.notarize(tools=tools)
        self.assertEqual(tools.calls('xcrun'), [])

    def test_stapler_failure_is_reported(self):
        tools = FakeTools(fail=lambda arguments: 'stapler' in arguments)
        with self.assertRaisesRegex(RuntimeError, 'Stapler staple failed'):
            self.notarize(tools=tools)

    def test_app_is_zipped_submitted_stapled_and_assessed_for_execution(self):
        tools, submission = self.notarize()
        self.assertEqual(submission, 'SUBMISSION-1')
        self.assertEqual(self.tools_used(tools), ['codesign', 'ditto', 'xcrun', 'xcrun', 'xcrun', 'spctl'])
        ditto = tools.calls('ditto')[0]
        self.assertEqual(ditto[:4], ('/usr/bin/ditto', '-c', '-k', '--keepParent'))
        self.assertEqual(ditto[4], str(self.app))
        self.assertEqual(ditto[5], str(self.work / 'VPN Tray.zip'))
        submit = tools.calls('xcrun')[0]
        self.assertEqual(submit[1:4], ('notarytool', 'submit', str(self.work / 'VPN Tray.zip')))
        for flag in ('--key', '--key-id', '--issuer', '--wait', '--timeout', '--output-format'):
            self.assertIn(flag, submit)
        self.assertEqual(submit[submit.index('--timeout') + 1], '30m')
        self.assertEqual(submit[submit.index('--output-format') + 1], 'json')
        staple, validate = tools.calls('xcrun')[1:3]
        self.assertEqual(staple[1:4], ('stapler', 'staple', '-v'))
        self.assertEqual(validate[1:4], ('stapler', 'validate', '-v'))
        for event in (staple, validate):
            self.assertEqual(event[-1], str(self.app))  # the app, never the zip
        assessment = tools.calls('spctl')[0]
        self.assertEqual(assessment[1:4], ('--assess', '--type', 'execute'))
        self.assertEqual(assessment[-2:], ('--verbose=4', str(self.app)))

    def test_dmg_is_submitted_directly_and_assessed_for_installation(self):
        tools, _ = self.notarize(artifact=self.dmg)
        self.assertEqual(self.tools_used(tools), ['codesign', 'xcrun', 'xcrun', 'xcrun', 'spctl'])
        self.assertEqual(tools.calls('xcrun')[0][3], str(self.dmg))
        self.assertEqual(tools.calls('spctl')[0][1:4], ('--assess', '--type', 'install'))

    def test_rejected_submission_fetches_and_prints_the_log_then_fails(self):
        tools = FakeTools(status='Invalid')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaisesRegex(RuntimeError, 'not accepted: Invalid'):
                self.notarize(tools=tools)
        self.assertIsNotNone(tools.logged)
        self.assertEqual(tools.logged[1:4], ('notarytool', 'log', 'SUBMISSION-1'))
        for flag in ('--key', '--key-id', '--issuer'):
            self.assertIn(flag, tools.logged)
        self.assertIn('"issues"', printed.getvalue())
        self.assertEqual(tools.calls('xcrun')[1][1:3], ('notarytool', 'log'))
        self.assertEqual([event for event in tools.calls('xcrun') if event[1] == 'stapler'], [])

    def test_gatekeeper_must_report_accepted_and_notarized_developer_id(self):
        for gatekeeper in ('/fixture: accepted\nsource=Unnotarized Developer ID\n',
                           '/fixture: rejected\nsource=Notarized Developer ID\n',
                           'source=Notarized Developer ID\n'):
            with self.subTest(gatekeeper=gatekeeper):
                with self.assertRaisesRegex(RuntimeError, 'Gatekeeper'):
                    self.notarize(tools=FakeTools(gatekeeper=gatekeeper))

    def test_dry_run_checks_locally_prints_redacted_commands_and_submits_nothing(self):
        tools = FakeTools()
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            _, result = self.notarize(dry_run=True, tools=tools)
        self.assertIsNone(result)
        self.assertEqual(self.tools_used(tools), ['codesign'])
        output = printed.getvalue()
        for fragment in ('notarytool submit', 'stapler staple', 'stapler validate',
                         'spctl --assess', '--type execute', '[redacted]'):
            self.assertIn(fragment, output)
        self.assertNotIn(KEY_ID, output)
        self.assertNotIn(ISSUER, output)
        self.assertNotIn(str(self.key), output)

    def test_dry_run_of_a_dmg_plans_no_zip(self):
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.notarize(artifact=self.dmg, dry_run=True)
        self.assertNotIn('ditto', printed.getvalue())
        self.assertIn('--type install', printed.getvalue())

    def test_no_secret_appears_in_output_or_errors_of_any_path(self):
        refused_signature = FakeTools(fail=lambda arguments: Path(arguments[0]).name == 'codesign')
        refused_gatekeeper = FakeTools(gatekeeper='accepted\nsource=Unnotarized Developer ID\n')
        refused_submission = FakeTools(status='Invalid')
        scenarios = [('app', dict()), ('dmg', dict(artifact=self.dmg)),
                     ('dry-run', dict(dry_run=True)),
                     ('signature', dict(tools=refused_signature)),
                     ('gatekeeper', dict(tools=refused_gatekeeper)),
                     ('submission', dict(tools=refused_submission))]
        for label, arguments in scenarios:
            with self.subTest(label):
                output, error = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                    try:
                        self.notarize(**arguments)
                    except RuntimeError as refused:
                        error.write(str(refused))
                for secret in (str(self.key), KEY_ID, ISSUER):
                    self.assertNotIn(secret, output.getvalue())
                    self.assertNotIn(secret, error.getvalue())


if __name__ == '__main__':
    unittest.main()
