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
import traceback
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
# Same shapes App Store Connect publishes: a 10-character uppercase
# alphanumeric key id and a UUID issuer.
KEY_ID = 'FIXTUREKEY'
ISSUER = 'd4f3c2b1-a9e8-47f6-85d3-c2b1a9e8f706'


class FakeTools:
    """Records every command; notarytool answers JSON and spctl its assessment."""

    def __init__(self, status='Accepted', fail=None, gatekeeper=None, raises=None,
                 submit_code=0, submit_body=None, log_output='{"issues": []}', log_code=0):
        self.events = []
        self.status = status
        self.fail = fail
        self.gatekeeper = gatekeeper
        self.raises = raises
        self.submit_code = submit_code
        self.submit_body = submit_body
        self.log_output = log_output
        self.log_code = log_code
        self.logged = None

    def run(self, arguments, **options):
        arguments = [str(argument) for argument in arguments]
        self.events.append(tuple(arguments))
        if self.raises is not None and self.raises(arguments):
            raise subprocess.TimeoutExpired(arguments, 1)
        tool = Path(arguments[0]).name
        if tool == 'ditto':
            Path(arguments[-1]).write_bytes(b'zip')
        elif tool == 'xcrun' and arguments[2] == 'submit':
            body = self.submit_body if self.submit_body is not None else json.dumps(
                {'id': 'SUBMISSION-1', 'status': self.status})
            return subprocess.CompletedProcess(arguments, self.submit_code, body, '')
        elif tool == 'xcrun' and arguments[2] == 'log':
            self.logged = tuple(arguments)
            return subprocess.CompletedProcess(arguments, self.log_code, self.log_output, '')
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

    def notarize(self, artifact=None, dry_run=False, environment=None, tools=None, work_dir=None):
        tools = tools or FakeTools()
        environment = self.environment if environment is None else environment
        with patch.object(notarize.subprocess, 'run', tools.run):
            result = notarize.notarize(artifact or self.app, TEAM,
                                       self.work if work_dir is None else work_dir,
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

    def test_dmg_signature_check_passes_the_requirement_as_a_literal(self):
        # codesign reads a bare -R<text> as a file path; the literal must arrive as -R=<spec>.
        tools, _ = self.notarize(artifact=self.dmg)
        verify = tools.calls('codesign')[0]
        expected = '-R=' + notarize.app_component.distribution_requirement(TEAM)
        self.assertEqual([token for token in verify if token.startswith('-R')], [expected])

    @unittest.skipUnless(sys.platform == 'darwin', 'needs the real codesign')
    def test_real_codesign_reads_the_dmg_requirement_as_a_literal(self):
        # An ad-hoc signature never satisfies the Developer ID requirement, but the
        # requirement must be parsed as text, not opened as a missing file.
        artifact = self.root / 'ad-hoc.dmg'
        artifact.write_bytes(b'fixture image')
        signed = subprocess.run(['/usr/bin/codesign', '--sign', '-', str(artifact)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        checked = subprocess.run(notarize.app_component.verify_distribution_arguments(artifact, TEAM),
                                 capture_output=True, text=True, timeout=60)
        self.assertNotEqual(checked.returncode, 0)
        self.assertNotIn('No such file or directory', checked.stderr)
        self.assertNotIn('invalid requirement specification', checked.stderr)
        self.assertIn('failed to satisfy specified code requirement', checked.stderr)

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

    def test_timeout_of_each_external_call_is_a_controlled_redacted_error(self):
        cases = {
            'submit': dict(raises=lambda arguments: tuple(arguments[1:3]) == ('notarytool', 'submit')),
            'log': dict(status='Invalid',
                       raises=lambda arguments: tuple(arguments[1:3]) == ('notarytool', 'log')),
            'staple': dict(raises=lambda arguments: tuple(arguments[1:3]) == ('stapler', 'staple')),
            'validate': dict(raises=lambda arguments: tuple(arguments[1:3]) == ('stapler', 'validate')),
            'spctl': dict(raises=lambda arguments: Path(arguments[0]).name == 'spctl'),
        }
        for label, options in cases.items():
            with self.subTest(label):
                with self.assertRaises(RuntimeError) as raised:
                    self.notarize(tools=FakeTools(**options))
                message = str(raised.exception)
                self.assertIn('timed out', message)
                for secret in (str(self.key), KEY_ID, ISSUER):
                    self.assertNotIn(secret, message)

    def test_main_prints_a_redacted_timeout_without_a_traceback(self):
        def timeout(arguments, **options):
            raise subprocess.TimeoutExpired(arguments, 1)
        error = io.StringIO()
        with patch.dict(os.environ, self.environment), \
                patch.object(notarize.subprocess, 'run', timeout), \
                contextlib.redirect_stderr(error):
            with self.assertRaises(SystemExit) as exited:
                notarize.main(['--artifact', str(self.app), '--team', TEAM,
                               '--work-dir', str(self.work)])
        self.assertNotEqual(exited.exception.code, 0)
        text = error.getvalue()
        self.assertIn('timed out', text)
        self.assertNotIn('Traceback', text)
        for secret in (str(self.key), KEY_ID, ISSUER):
            self.assertNotIn(secret, text)

    def test_failed_submit_with_an_accepted_body_does_not_staple(self):
        tools = FakeTools(submit_code=1)
        with self.assertRaisesRegex(RuntimeError, 'exit status 1'):
            self.notarize(tools=tools)
        self.assertEqual([event for event in tools.calls('xcrun') if event[1] == 'stapler'], [])

    def test_non_object_json_from_notarytool_is_a_controlled_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'JSON object'):
            self.notarize(tools=FakeTools(submit_body='[]'))

    def test_accepted_without_a_string_id_is_a_controlled_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'submission id'):
            self.notarize(tools=FakeTools(submit_body=json.dumps({'status': 'Accepted'})))

    def test_a_status_containing_credentials_is_redacted(self):
        with self.assertRaises(RuntimeError) as raised:
            self.notarize(tools=FakeTools(status=f'{KEY_ID} {ISSUER}'))
        message = str(raised.exception)
        self.assertIn('[redacted]', message)
        for secret in (KEY_ID, ISSUER):
            self.assertNotIn(secret, message)

    def test_a_log_containing_credentials_is_redacted(self):
        tools = FakeTools(status='Invalid',
                          log_output=f'issue {KEY_ID} {ISSUER} {self.key}')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), self.assertRaises(RuntimeError):
            self.notarize(tools=tools)
        text = printed.getvalue()
        self.assertIn('[redacted]', text)
        for secret in (str(self.key), KEY_ID, ISSUER):
            self.assertNotIn(secret, text)

    def test_gatekeeper_output_containing_credentials_is_redacted(self):
        tools = FakeTools(gatekeeper=f'rejected {KEY_ID} {ISSUER} {self.key}\n')
        with self.assertRaises(RuntimeError) as raised:
            self.notarize(tools=tools)
        message = str(raised.exception)
        for secret in (str(self.key), KEY_ID, ISSUER):
            self.assertNotIn(secret, message)

    def test_a_failed_log_fetch_is_reported_without_hiding_the_submission_failure(self):
        tools = FakeTools(status='Invalid', log_code=1, log_output='denied')
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), \
                self.assertRaisesRegex(RuntimeError, 'not accepted'):
            self.notarize(tools=tools)
        self.assertIn('Fetching the notary log', printed.getvalue())

    def test_work_dir_below_the_key_file_is_refused_without_a_traceback(self):
        below = self.key / 'work'  # a directory below a regular file: mkdir fails
        tools = FakeTools()
        error = io.StringIO()
        with patch.dict(os.environ, self.environment), \
                patch.object(notarize.subprocess, 'run', tools.run), \
                contextlib.redirect_stderr(error):
            with self.assertRaises(SystemExit) as exited:
                notarize.main(['--artifact', str(self.app), '--team', TEAM,
                               '--work-dir', str(below)])
        self.assertNotEqual(exited.exception.code, 0)
        text = error.getvalue()
        self.assertIn('Not a directory', text)
        self.assertNotIn('Traceback', text)
        self.assertNotIn('During handling', text)
        self.assertNotIn(str(self.key), text)
        self.assertNotIn(str(below), text)
        self.assertEqual(self.tools_used(tools), ['codesign'])  # refused before any zip tool ran

    def test_local_filesystem_failure_is_a_redacted_runtime_error(self):
        below = self.key / 'work'
        tools = FakeTools()
        with self.assertRaises(RuntimeError) as raised:
            self.notarize(tools=tools, work_dir=below)
        message = str(raised.exception)
        self.assertIn('Not a directory', message)
        self.assertNotIn(str(self.key), message)
        self.assertNotIn(str(below), message)
        self.assertEqual(self.tools_used(tools), ['codesign'])
        # The chain is cut, so a caller that prints the traceback cannot show
        # the original OSError and the key path it carried.
        self.assertTrue(raised.exception.__suppress_context__)
        printed = ''.join(traceback.format_exception(raised.exception))
        self.assertNotIn('During handling', printed)
        self.assertNotIn(str(self.key), printed)

    def test_local_filesystem_failure_names_no_path_outside_the_key(self):
        blocker = self.root / 'blocker'  # a regular file unrelated to any secret
        blocker.write_bytes(b'')
        below = blocker / 'work'
        with self.assertRaises(RuntimeError) as raised:
            self.notarize(work_dir=below)
        self.assertEqual(str(raised.exception), 'Local filesystem failure: Not a directory')

    def test_one_character_credentials_are_refused_without_echoing_the_value(self):
        # A one-character secret used to survive inside the [redacted] marker
        # itself, because redact replaced every occurrence of the value after
        # the marker already contained it. The format check refuses it earlier,
        # with a message that never repeats the value.
        cases = (('APPLE_API_KEY', 'a'), ('APPLE_API_KEY', '@'),
                 ('APPLE_API_KEY', 'abcde12345'),
                 ('APPLE_API_ISSUER', 'a'), ('APPLE_API_ISSUER', '@'),
                 ('APPLE_API_ISSUER', 'ISSUER-FIXTURE-456'))
        for name, value in cases:
            with self.subTest(name=name, value=value):
                environment = dict(self.environment)
                environment[name] = value
                tools = FakeTools()
                with self.assertRaises(RuntimeError) as raised:
                    self.notarize(environment=environment, tools=tools)
                message = str(raised.exception)
                self.assertEqual(tools.events, [])
                self.assertNotIn(value, message)
                self.assertNotIn('[red[', message)
                self.assertNotIn('[redacted]', message)


if __name__ == '__main__':
    unittest.main()
