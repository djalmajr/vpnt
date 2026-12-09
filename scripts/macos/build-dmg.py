#!/usr/bin/env python3
"""Build and sign the VPN Tray disk image.

Release order (run by the release CI job):
1. package-app.py has already signed the app (signed mode);
2. notarize.py notarizes the app (zipped with ditto), staples and validates it;
3. this script builds the .dmg from the stapled app and signs it;
4. notarize.py notarizes the .dmg, staples and validates it.

Every external tool runs by absolute path with a cleared environment and a
timeout; the tests replace subprocess.run with fakes.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import app_component
from identifiers import require_developer_team

ENVIRONMENT = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}
TIMEOUT = 600


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True, help='path to the signed and stapled VPN Tray.app')
    parser.add_argument('--output', type=Path, required=True, help='path of the .dmg to create')
    parser.add_argument('--identity', required=True, help='Developer ID Application identity')
    parser.add_argument('--team', required=True, help='10-character Apple team id')
    parser.add_argument('--volume-name', default='VPN Tray', help='name of the mounted volume')
    return parser


def run(arguments):
    """Run one external tool; a timeout or OS error becomes a controlled refusal."""
    label = Path(arguments[0]).name
    try:
        return subprocess.run(arguments, capture_output=True, timeout=TIMEOUT, env=ENVIRONMENT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'{label} timed out after {TIMEOUT} seconds') from None
    except OSError as failure:
        raise RuntimeError(f'{label} could not run: {failure}') from None
    except subprocess.SubprocessError as failure:
        raise RuntimeError(f'{label} failed: {failure}') from None


def preflight(app, output, team):
    """Every refusal happens before a staging folder or an image exists."""
    if not app.is_dir() or app.suffix != '.app':
        raise RuntimeError(f'--app must be an existing .app directory: {app}')
    if output.suffix != '.dmg':
        raise RuntimeError(f'--output must end in .dmg: {output}')
    if output.exists():
        raise RuntimeError(f'--output already exists: {output}')
    require_developer_team(team)
    verified = run(app_component.verify_arguments(app, team))
    if verified.returncode != 0:
        raise RuntimeError(f'The app is not signed by a Developer ID for team {team}')
    stapled = run(['/usr/bin/xcrun', 'stapler', 'validate', str(app)])
    if stapled.returncode != 0:
        raise RuntimeError('The app must already be stapled')


def stage(app, output):
    """A fresh folder beside the output (never the system temp directory)."""
    staging = Path(tempfile.mkdtemp(prefix='vpnt-dmg-', dir=output.parent))
    try:
        copied = run(['/usr/bin/ditto', str(app), str(staging / app.name)])
        if copied.returncode != 0:
            raise RuntimeError('Copying the app into the staging folder failed')
        os.symlink('/Applications', staging / 'Applications')
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return staging


def create(output, staging, volume_name):
    created = run(['/usr/bin/hdiutil', 'create', '-volname', volume_name,
                   '-srcfolder', str(staging), '-format', 'UDZO', str(output)])
    if created.returncode != 0:
        raise RuntimeError('Creating the disk image failed')


def sign(output, identity, team):
    signed = run(['/usr/bin/codesign', '--sign', identity, '--timestamp', str(output)])
    if signed.returncode != 0:
        raise RuntimeError('Signing the disk image failed')
    verified = run(['/usr/bin/codesign', '--verify', '--strict',
                    '-R' + app_component.distribution_requirement(team), str(output)])
    if verified.returncode != 0:
        raise RuntimeError('The signed disk image failed strict verification')


def build(app, output, identity, team, volume_name='VPN Tray'):
    preflight(app, output, team)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = None
    try:
        staging = stage(app, output)
        create(output, staging, volume_name)
        sign(output, identity, team)
    except BaseException:
        if staging is not None and output.exists():
            output.unlink()
        raise
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    return output


def main(argv=None):
    parser = argument_parser()
    arguments = parser.parse_args(argv)
    try:
        build(arguments.app, arguments.output, arguments.identity,
              arguments.team, arguments.volume_name)
    except RuntimeError as refused:
        parser.error(str(refused))
    return 0


if __name__ == '__main__':
    main()
