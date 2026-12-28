#!/usr/bin/env python3
"""Reuse the signed component of a former release when its version is unchanged.

Steps, in order, each a refusal of its own:
1. the former app is a Developer ID app of the given team with an intact seal;
2. component.json is format 2 and component.pkg carries its packageSha256;
3. the package signature is trusted and its leaf is the given fingerprint
   of the given team;
4. its component version equals this tree's component_version();
5. the expanded payload passes this tree's vpnt-install inspect, its id
   equals component.json build, and every Mach-O is Developer ID of the team;
6. the payload is published to <output>/<id> with prepare-installation modes.

Any failure exits 1 and leaves nothing in the output, except a version
difference, which exits 3 naming both numbers. Success prints the same
JSON fields as prepare-installation.py.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app_component
from identifiers import component_version, require_developer_team
from installation_package import canonical_fingerprint, leaf_team, signature_verdict

ROOT = Path(__file__).resolve().parents[2]
COMPONENT_KEYS = {'format', 'appVersion', 'build', 'minimumMacOS', 'packageSha256',
                  'helperSha256', 'installerSha256', 'askpassSha256'}
HASH = re.compile(r'[0-9a-f]{64}\Z')
_TEMP_DIRS = []


class VersionMismatch(Exception):
    pass


def builder_module():
    """Load package-installation.py, the same builder app_component loads."""
    scripts = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location('component_builder_reuse', scripts / 'package-installation.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    return builder


def _register(directory):
    _TEMP_DIRS.append(Path(directory))


def _cleanup_temps():
    for directory in list(_TEMP_DIRS):
        shutil.rmtree(directory, ignore_errors=True)
    _TEMP_DIRS.clear()


def _handle_signal(signum, frame):
    _cleanup_temps()
    raise SystemExit(128 + signum)


signal.signal(signal.SIGTERM, _handle_signal)
signal.signal(signal.SIGINT, _handle_signal)


def component_paths(app):
    if app.is_symlink() or not app.is_dir():
        raise RuntimeError('Former app is not a directory')
    component = app / 'Contents' / 'Resources' / 'Component'
    manifest_path = component / 'component.json'
    package = component / 'component.pkg'
    for path in (manifest_path, package):
        if path.is_symlink() or not path.is_file() or path.lstat().st_nlink != 1:
            raise RuntimeError('Component manifest or package is not a regular single-link file')
    return manifest_path, package


def read_metadata(manifest_path, package):
    """Format 2, closed keys, valid hashes, and the package digest matches."""
    try:
        data = json.loads(manifest_path.read_bytes())
    except (OSError, ValueError) as error:
        raise RuntimeError('Component manifest cannot be read') from error
    if not isinstance(data, dict) or set(data) != COMPONENT_KEYS:
        raise RuntimeError('Component manifest is not the closed format 2 shape')
    if data['format'] != 2:
        raise RuntimeError('Component manifest is not format 2')
    if not isinstance(data['appVersion'], str) or not data['appVersion']:
        raise RuntimeError('Component manifest carries no component version')
    for key in ('build', 'packageSha256', 'helperSha256', 'installerSha256', 'askpassSha256'):
        if not isinstance(data[key], str) or HASH.fullmatch(data[key]) is None:
            raise RuntimeError(f'Component manifest carries an invalid {key}')
    builder = builder_module()
    if builder.preparer.digest(package) != data['packageSha256']:
        raise RuntimeError('Component package digest does not match component.json')
    return data


def verify_app_seal(app, team):
    """Step 1, reusing app_component's strict seal consumers."""
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}
    verified = subprocess.run(app_component.verify_arguments(app, team),
                              capture_output=True, timeout=120, env=env)
    if verified.returncode != 0:
        raise RuntimeError('Former app failed strict bundle verification')
    displayed = subprocess.run(['/usr/bin/codesign', '-d', '--verbose=4', str(app)],
                                capture_output=True, timeout=120, env=env)
    if displayed.returncode != 0:
        raise RuntimeError('Former app cannot be displayed')
    app_component.require_bundle_seal(displayed.stderr, team)


def verify_package_signature(package, fingerprint, team):
    """Step 3, reusing installation_package's strict signature verdict."""
    signature = subprocess.run(['/usr/sbin/pkgutil', '--check-signature', str(package)],
                               capture_output=True, timeout=10,
                               env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'})
    signature_verdict(signature.returncode, signature.stdout, fingerprint)
    if leaf_team(signature.stdout) != team:
        raise RuntimeError('Package signing leaf team does not match the requested team')


def _require_no_links(root):
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or not (path.is_dir() or path.is_file()) or (
                path.is_file() and path.lstat().st_nlink != 1):
            raise RuntimeError('Expanded payload contains a link or special file')


def _require_manifest_digests(payload):
    """Every file on disk is declared in payload.json with its digest."""
    manifest = json.loads((payload / 'payload.json').read_bytes())
    if not isinstance(manifest, dict) or manifest.get('format') != 1 \
            or not isinstance(manifest.get('files'), dict):
        raise RuntimeError('Expanded payload manifest is not format 1')
    on_disk = {p.relative_to(payload).as_posix() for p in sorted(payload.rglob('*')) if p.is_file()}
    if on_disk != set(manifest['files']) | {'payload.json'}:
        raise RuntimeError('Expanded payload files do not match payload.json')
    for name, expected in manifest['files'].items():
        if not isinstance(expected, str) or HASH.fullmatch(expected) is None \
                or hashlib.sha256((payload / name).read_bytes()).hexdigest() != expected:
            raise RuntimeError(f'Expanded payload file {name} digest does not match payload.json')
    return manifest


def expand_payload(package, destination):
    subprocess.run(['/usr/sbin/pkgutil', '--expand-full', str(package), str(destination)],
                   check=True, capture_output=True, timeout=45)
    if {p.name for p in destination.iterdir()} != {'Distribution', 'Component.pkg'}:
        raise RuntimeError('Expanded package has unexpected product entries')
    component = destination / 'Component.pkg'
    if {p.name for p in component.iterdir()} != {'Bom', 'Payload', 'Scripts', 'PackageInfo'}:
        raise RuntimeError('Expanded component has unexpected entries')
    _require_no_links(destination)
    return component / 'Payload'


def publish_payload(extracted, final, preparer):
    """Copy with prepare-installation modes: 0o755 dirs, 0o555/0o444 files."""
    final.mkdir(mode=0o700)
    try:
        for path in sorted(extracted.rglob('*')):
            target = final / path.relative_to(extracted)
            if path.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, 0o755)
            else:
                preparer.copy_file(path, target)
    except BaseException:
        shutil.rmtree(final, ignore_errors=True)
        raise


def reuse(app, output, build_dir, team, fingerprint):
    app = Path(app)
    output = Path(output)
    build_dir = Path(build_dir)
    team = require_developer_team(team)
    fingerprint = canonical_fingerprint(fingerprint)
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError('Reuse the component as an ordinary user')
    manifest_path, package = component_paths(app)
    verify_app_seal(app, team)                                   # step 1
    metadata = read_metadata(manifest_path, package)             # step 2
    verify_package_signature(package, fingerprint, team)         # step 3
    current = component_version()                                # step 4
    if metadata['appVersion'] != current:
        raise VersionMismatch(
            f'component version differs: former app {metadata["appVersion"]}, '
            f'this tree {current}; build a new component')
    binary = build_dir / 'vpnt-install'
    if build_dir.is_symlink() or not build_dir.is_dir() \
            or binary.is_symlink() or not binary.is_file():
        raise RuntimeError('Build directory carries no vpnt-install')
    builder = builder_module()
    preparer = builder.preparer
    # Output is created only after the version answer, so a refusal
    # leaves a not-yet-created output absent and an existing one empty.
    output = preparer.require_private_output(output)
    with tempfile.TemporaryDirectory(prefix='vpnt-reuse-', dir=output) as temporary:
        _register(temporary)
        try:
            payload = expand_payload(package, Path(temporary) / 'expanded')  # step 5
            manifest = _require_manifest_digests(payload)
            for manifest_key, metadata_key in (
                    ('adapters/helper', 'helperSha256'),
                    ('adapters/installer', 'installerSha256'),
                    ('adapters/askpass', 'askpassSha256')):
                if manifest['files'].get(manifest_key) != metadata[metadata_key]:
                    raise RuntimeError('Component manifest digests do not match payload.json')
            summary = preparer.inspect(binary, payload)
            if summary.get('id') != metadata['build'] or summary.get('appVersion') != metadata['appVersion']:
                raise RuntimeError('Expanded payload id or version does not match component.json')
            builder.require_developer_id_machos(payload, builder.inventory(payload), team)
            final = output / summary['id']
            if final.exists() or final.is_symlink():
                raise RuntimeError('Output already carries this component id')
            publish_payload(payload, final, preparer)           # step 6
            try:
                if preparer.inspect(binary, final) != summary:
                    raise RuntimeError('Published payload failed native admission')
                validation = subprocess.run(['/usr/sbin/visudo', '-c', '-s', '-f',
                                             str(final / 'policy' / 'enroll')],
                                            capture_output=True, timeout=10)
                if validation.returncode != 0:
                    raise RuntimeError('Published payload policy does not parse')
            except BaseException:
                shutil.rmtree(final, ignore_errors=True)
                raise
            result = {**summary, 'payload': str(final),
                      'visudoParsed': True, 'installationPerformed': False,
                      'activationAvailable': True}
            return result
        finally:
            _TEMP_DIRS.remove(Path(temporary)) if Path(temporary) in _TEMP_DIRS else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--build-dir', required=True, type=Path)
    parser.add_argument('--developer-team', required=True)
    parser.add_argument('--installer-cert-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        result = reuse(args.app, args.output, args.build_dir,
                       args.developer_team, args.installer_cert_sha256)
    except VersionMismatch as mismatch:
        print(str(mismatch), file=sys.stderr)
        return 3
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
