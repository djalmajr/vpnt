#!/usr/bin/env python3
"""Submit the VPN Tray app or disk image to Apple's notary service.

Release order (run by the release CI job):
1. package-app.py has already signed the app (signed mode);
2. this script notarizes the app (zipped with ditto), staples and validates it;
3. build-dmg.py builds the .dmg from the stapled app and signs it;
4. this script notarizes the .dmg, staples and validates it.

Credentials come only from APPLE_API_KEY_PATH, APPLE_API_KEY and
APPLE_API_ISSUER. The .p8 file is never read, and those three values are
replaced by [redacted] in anything this script prints.
"""
import argparse
import json
import os
import re
from pathlib import Path
import shlex
import subprocess

import app_component
from identifiers import require_developer_team

ENVIRONMENT = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}
TIMEOUT = 600
NOTARY_TIMEOUT = 32 * 60
CREDENTIALS = ('APPLE_API_KEY_PATH', 'APPLE_API_KEY', 'APPLE_API_ISSUER')
REDACTED = '[redacted]'
# App Store Connect publishes key ids as 10 uppercase alphanumerics and the
# issuer as a UUID; credentials() refuses any other shape before it is used.
KEY_ID_FORMAT = re.compile(r'[A-Z0-9]{10}')
ISSUER_FORMAT = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-'
                           r'[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', type=Path, required=True, help='path to a signed .app or .dmg')
    parser.add_argument('--team', required=True, help='10-character Apple team id')
    parser.add_argument('--work-dir', type=Path, required=True, help='directory for the app zip')
    parser.add_argument('--dry-run', action='store_true',
                        help='run the local checks and print the redacted commands only')
    return parser


def credentials(environment=None):
    environment = os.environ if environment is None else environment
    values = {name: environment.get(name, '') for name in CREDENTIALS}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise RuntimeError('Notarization credentials are missing: ' + ', '.join(missing))
    # The format check keeps short values away from redact, where a
    # one-character secret would be replaced inside its own [redacted]
    # marker and survive there literally. The message never repeats a value.
    if not KEY_ID_FORMAT.fullmatch(values['APPLE_API_KEY']):
        raise RuntimeError('APPLE_API_KEY must be 10 letters (A-Z) or digits (0-9)')
    if not ISSUER_FORMAT.fullmatch(values['APPLE_API_ISSUER']):
        raise RuntimeError('APPLE_API_ISSUER must be one UUID')
    key = Path(values['APPLE_API_KEY_PATH'])
    if not key.is_file():
        raise RuntimeError('APPLE_API_KEY_PATH must name a regular file')
    return {'key': key, 'key_id': values['APPLE_API_KEY'], 'issuer': values['APPLE_API_ISSUER']}


def redact(text, secrets):
    """Never echo the key path, the key id or the issuer."""
    text = str(text)
    for value in (str(secrets['key']), secrets['key_id'], secrets['issuer']):
        if value:
            text = text.replace(value, REDACTED)
    return text


def output_text(result):
    """Join stdout and stderr whether the tool returned text or bytes."""
    parts = []
    for stream in (result.stdout, result.stderr):
        if stream is None:
            continue
        parts.append(stream.decode('utf-8', 'replace') if isinstance(stream, bytes) else str(stream))
    return ''.join(parts)


def command_label(command):
    """Name the tool and its subcommands, never its arguments."""
    parts = [Path(command[0]).name]
    for argument in command[1:]:
        if str(argument).startswith('-'):
            break
        parts.append(str(argument))
    return ' '.join(parts)


def run_tool(command, secrets, timeout, text=False):
    """Run one external tool; every failure becomes a redacted RuntimeError."""
    label = command_label(command)
    try:
        return subprocess.run(command, capture_output=True, text=text,
                              timeout=timeout, env=ENVIRONMENT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(redact(f'{label} timed out after {timeout} seconds', secrets)) from None
    except OSError as failure:
        raise RuntimeError(redact(f'{label} could not run: {failure}', secrets)) from None
    except subprocess.SubprocessError as failure:
        raise RuntimeError(redact(f'{label} failed: {failure}', secrets)) from None


def credential_arguments(secrets):
    return ['--key', str(secrets['key']), '--key-id', secrets['key_id'], '--issuer', secrets['issuer']]


def require_signature(artifact, team, secrets):
    require_developer_team(team)
    if artifact.suffix not in ('.app', '.dmg'):
        raise RuntimeError(f'--artifact must be a .app or .dmg: {artifact}')
    if not artifact.exists():
        raise RuntimeError(f'--artifact does not exist: {artifact}')
    verified = run_tool(app_component.verify_distribution_arguments(artifact, team),
                        secrets, TIMEOUT)
    if verified.returncode != 0:
        raise RuntimeError(f'The artifact is not signed by a Developer ID for team {team}')


def archive(artifact, work_dir, secrets):
    work_dir.mkdir(parents=True, exist_ok=True)
    destination = work_dir / artifact.with_suffix('.zip').name
    created = run_tool(['/usr/bin/ditto', '-c', '-k', '--keepParent',
                        str(artifact), str(destination)], secrets, TIMEOUT)
    if created.returncode != 0:
        raise RuntimeError('Creating the app zip failed')
    return destination


def fetch_log(submission, secrets):
    logged = run_tool(['/usr/bin/xcrun', 'notarytool', 'log', str(submission),
                       *credential_arguments(secrets)], secrets, TIMEOUT, text=True)
    output = redact(output_text(logged), secrets)
    if output:
        print(output)
    if logged.returncode != 0:
        print(redact(f'Fetching the notary log for submission {submission} failed', secrets))


def submit(file, secrets):
    command = ['/usr/bin/xcrun', 'notarytool', 'submit', str(file), *credential_arguments(secrets),
               '--wait', '--timeout', '30m', '--output-format', 'json']
    result = run_tool(command, secrets, NOTARY_TIMEOUT, text=True)
    output = redact(output_text(result), secrets)
    try:
        report = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError(f'notarytool did not report JSON: {output}') from None
    if not isinstance(report, dict):
        raise RuntimeError(f'notarytool did not report a JSON object: {output}')
    submission = report.get('id')
    status = report.get('status')
    known_id = isinstance(submission, str) and submission != ''
    if result.returncode != 0:
        if known_id:
            fetch_log(submission, secrets)
        raise RuntimeError(f'notarytool submit failed with exit status {result.returncode}: {output}')
    if not isinstance(status, str) or status != 'Accepted':
        if known_id:
            fetch_log(submission, secrets)
        raise RuntimeError(redact(f'Notarization was not accepted: {status}', secrets))
    if not known_id:
        raise RuntimeError('notarytool did not report a submission id')
    return submission


def staple(artifact, secrets):
    for verb in ('staple', 'validate'):
        result = run_tool(['/usr/bin/xcrun', 'stapler', verb, '-v', str(artifact)],
                          secrets, TIMEOUT, text=True)
        if result.returncode != 0:
            output = output_text(result)
            raise RuntimeError(redact(f'Stapler {verb} failed for the artifact: {output}', secrets))


def assess(artifact, secrets):
    kind = 'execute' if artifact.suffix == '.app' else 'install'
    result = run_tool(['/usr/sbin/spctl', '--assess', '--type', kind,
                       '--verbose=4', str(artifact)], secrets, TIMEOUT, text=True)
    output = output_text(result)
    if result.returncode != 0 or 'accepted' not in output or 'source=Notarized Developer ID' not in output:
        raise RuntimeError('Gatekeeper did not accept the notarized artifact: ' +
                           redact(output.strip(), secrets))


def planned_commands(artifact, work_dir, secrets):
    if artifact.suffix == '.app':
        submitted = work_dir / artifact.with_suffix('.zip').name
        commands = [['/usr/bin/ditto', '-c', '-k', '--keepParent', str(artifact), str(submitted)]]
    else:
        submitted = artifact
        commands = []
    commands.append(['/usr/bin/xcrun', 'notarytool', 'submit', str(submitted),
                     *credential_arguments(secrets), '--wait', '--timeout', '30m',
                     '--output-format', 'json'])
    commands.append(['/usr/bin/xcrun', 'stapler', 'staple', '-v', str(artifact)])
    commands.append(['/usr/bin/xcrun', 'stapler', 'validate', '-v', str(artifact)])
    kind = 'execute' if artifact.suffix == '.app' else 'install'
    commands.append(['/usr/sbin/spctl', '--assess', '--type', kind, '--verbose=4', str(artifact)])
    return commands


def notarize(artifact, team, work_dir, dry_run=False, environment=None):
    secrets = credentials(environment)
    try:
        require_signature(artifact, team, secrets)
        if dry_run:
            for command in planned_commands(artifact, work_dir, secrets):
                print(redact(shlex.join(command), secrets))
            return None
        submitted = archive(artifact, work_dir, secrets) if artifact.suffix == '.app' else artifact
        submission = submit(submitted, secrets)
        staple(artifact, secrets)
        assess(artifact, secrets)
        return submission
    except OSError as failure:
        # A local filesystem failure can name the work dir or a file below
        # the API key; report the failure kind, never the paths it carried,
        # and drop the exception chain so no traceback is printed.
        detail = failure.strerror or type(failure).__name__
        raise RuntimeError(redact(f'Local filesystem failure: {detail}', secrets)) from None


def main(argv=None):
    parser = argument_parser()
    arguments = parser.parse_args(argv)
    try:
        notarize(arguments.artifact, arguments.team, arguments.work_dir, arguments.dry_run)
    except RuntimeError as refused:
        parser.error(str(refused))
    return 0


if __name__ == '__main__':
    main()
