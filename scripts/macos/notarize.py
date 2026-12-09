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
    key = Path(values['APPLE_API_KEY_PATH'])
    if not key.is_file():
        raise RuntimeError('APPLE_API_KEY_PATH must name a regular file')
    return {'key': key, 'key_id': values['APPLE_API_KEY'], 'issuer': values['APPLE_API_ISSUER']}


def redact(text, secrets):
    """Never echo the key path, the key id or the issuer."""
    text = str(text)
    for value in (str(secrets['key']), secrets['key_id'], secrets['issuer']):
        text = text.replace(value, REDACTED)
    return text


def credential_arguments(secrets):
    return ['--key', str(secrets['key']), '--key-id', secrets['key_id'], '--issuer', secrets['issuer']]


def require_signature(artifact, team):
    require_developer_team(team)
    if artifact.suffix not in ('.app', '.dmg'):
        raise RuntimeError(f'--artifact must be a .app or .dmg: {artifact}')
    if not artifact.exists():
        raise RuntimeError(f'--artifact does not exist: {artifact}')
    verified = subprocess.run(app_component.verify_distribution_arguments(artifact, team),
                               capture_output=True, timeout=TIMEOUT, env=ENVIRONMENT)
    if verified.returncode != 0:
        raise RuntimeError(f'The artifact is not signed by a Developer ID for team {team}')


def archive(artifact, work_dir):
    work_dir.mkdir(parents=True, exist_ok=True)
    destination = work_dir / artifact.with_suffix('.zip').name
    created = subprocess.run(['/usr/bin/ditto', '-c', '-k', '--keepParent',
                              str(artifact), str(destination)],
                             capture_output=True, timeout=TIMEOUT, env=ENVIRONMENT)
    if created.returncode != 0:
        raise RuntimeError('Creating the app zip failed')
    return destination


def fetch_log(submission, secrets):
    logged = subprocess.run(['/usr/bin/xcrun', 'notarytool', 'log', str(submission),
                             *credential_arguments(secrets)],
                            capture_output=True, text=True, timeout=TIMEOUT, env=ENVIRONMENT)
    print(redact((logged.stdout or '') + (logged.stderr or ''), secrets))


def submit(file, secrets):
    command = ['/usr/bin/xcrun', 'notarytool', 'submit', str(file), *credential_arguments(secrets),
               '--wait', '--timeout', '30m', '--output-format', 'json']
    result = subprocess.run(command, capture_output=True, text=True,
                            timeout=NOTARY_TIMEOUT, env=ENVIRONMENT)
    try:
        report = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError('notarytool did not report JSON: ' +
                           redact((result.stdout or '') + (result.stderr or ''), secrets))
    submission = report.get('id')
    status = report.get('status')
    if status != 'Accepted':
        if submission:
            fetch_log(submission, secrets)
        raise RuntimeError(f'Notarization was not accepted: {status}')
    return submission


def staple(artifact):
    for verb in ('staple', 'validate'):
        result = subprocess.run(['/usr/bin/xcrun', 'stapler', verb, '-v', str(artifact)],
                                capture_output=True, timeout=TIMEOUT, env=ENVIRONMENT)
        if result.returncode != 0:
            raise RuntimeError(f'Stapler {verb} failed for the artifact')


def assess(artifact, secrets):
    kind = 'execute' if artifact.suffix == '.app' else 'install'
    result = subprocess.run(['/usr/sbin/spctl', '--assess', '--type', kind,
                             '--verbose=4', str(artifact)],
                            capture_output=True, text=True, timeout=TIMEOUT, env=ENVIRONMENT)
    output = (result.stdout or '') + (result.stderr or '')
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
    require_signature(artifact, team)
    if dry_run:
        for command in planned_commands(artifact, work_dir, secrets):
            print(redact(shlex.join(command), secrets))
        return None
    submitted = archive(artifact, work_dir) if artifact.suffix == '.app' else artifact
    submission = submit(submitted, secrets)
    staple(artifact)
    assess(artifact, secrets)
    return submission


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
