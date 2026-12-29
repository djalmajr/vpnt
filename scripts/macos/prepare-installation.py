#!/usr/bin/env python3
"""Prepare and inspect a closed installation payload. Never install or elevate."""
from identifiers import component_version, require_binary_channel, BUILD_PROFILE, CHANNEL
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# Component version (native/component-version) for payload.json appVersion.
VERSION = component_version()
ADAPTERS = {'helper': 'vpnt-helper', 'installer': 'vpnt-install', 'pinentry': 'vpnt-pinentry', 'pppd': 'vpnt-pppd', 'askpass': 'vpnt-askpass'}
MACH_MAGICS = (b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca')


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def is_macho(path):
    with path.open('rb') as source:
        return source.read(4) in MACH_MAGICS


def copy_file(source, destination):
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as input:
        info = os.fstat(input.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o7022 or info.st_size > 64 * 1024 * 1024:
            raise RuntimeError('Untrusted source file')
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as output:
            data = input.read(64 * 1024 * 1024 + 1)
            if len(data) > 64 * 1024 * 1024:
                raise RuntimeError('Excessive source file')
            output.write(data)
        os.chmod(destination, 0o555 if info.st_mode & stat.S_IXUSR else 0o444)


def sign_copy(binary, identity, team):
    """Sign one private payload copy in place, before any digest or policy sees it.

    Distribution mode: hardened runtime plus secure timestamp, matching the
    runtime builder. codesign rewrites the file in place and preserves the
    0o555 mode set by copy_file (verified locally with an ad-hoc signature on
    a 0o555 Mach-O copy). The same-team Developer ID Application requirement
    is verified immediately after signing, so the payload only carries copies
    already proven to be Developer ID Application of this team."""
    subprocess.run(['/usr/bin/codesign', '--force', '--sign', identity, '--options', 'runtime', '--timestamp', str(binary)], check=True, capture_output=True)
    verify_developer_id(binary, team)


IDENTITY_PATTERN = re.compile(r'^Developer ID Application.*\(([A-Z0-9]{10})\)$')


def team_from_identity(app_identity):
    """Read the team identifier out of a full Developer ID Application selector.

    Partial selectors (no team parentheses, short/lowercase teams, another
    certificate class) are refused; the team goes into the designated
    requirement that must match every Mach-O of the same publisher."""
    match = IDENTITY_PATTERN.match(app_identity or '')
    if not match:
        raise RuntimeError('--app-identity must be a Developer ID Application selector ending with a 10-character uppercase team identifier')
    return match.group(1)


def require_app_identity(app_identity):
    """The optional flag is a public Developer ID selector, valid only in prd."""
    if CHANNEL != 'prd':
        raise RuntimeError('--app-identity is only valid in the prd channel')
    team_from_identity(app_identity)


def verify_developer_id(binary, team):
    """Check one payload Mach-O against the Developer ID Application designated
    requirement of the same team, without re-signing it.

    The strong requirement (Apple generic anchor, Developer ID CA policy
    .2.6 on the issuing CA, leaf policy .1.13 and the team OU) rejects an
    ad-hoc-signed file even when every manifest digest matches, so a
    distribution payload cannot carry development signatures. codesign treats
    a bare -R argument as a path, so the literal requirement is attached
    with '='."""
    requirement = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
                   f'and certificate leaf[subject.OU] = "{team}"')
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '--all-architectures', f'-R={requirement}', str(binary)], check=True, capture_output=True)


def require_private_output(output):
    """Create (if needed) and prove a private output directory owned by this user."""
    if output.is_symlink():
        raise RuntimeError('Output cannot be a symlink')
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = output.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('Output must be private and owned by this user')
    return output


def inspect(binary, directory):
    require_binary_channel(binary)
    result = subprocess.run([str(binary), 'inspect', str(directory)], capture_output=True, check=True)
    return json.loads(result.stdout)


def prepare(output, build_dir=None, app_identity=None):
    if app_identity is not None:
        require_app_identity(app_identity)
    team = team_from_identity(app_identity) if app_identity else None
    build_dir = build_dir or ROOT / 'target' / BUILD_PROFILE
    binary = build_dir / 'vpnt-install'
    for executable in ADAPTERS.values():
        require_binary_channel(build_dir / executable)
    runtime = ROOT / 'target/vpnt-runtime'
    output = output.absolute()
    canonical = output.resolve()
    for source in [runtime, build_dir]:
        source = source.resolve()
        if canonical == source or source in canonical.parents or canonical in source.parents:
            raise RuntimeError('Output overlaps a build input')
    require_private_output(output)
    with tempfile.TemporaryDirectory(prefix='vpnt-install-payload-', dir=output) as temporary:
        payload = Path(temporary)
        for name, executable in ADAPTERS.items():
            copy_file(build_dir / executable, payload / 'adapters' / name)
            require_binary_channel(payload / 'adapters' / name)
            if app_identity:
                # Sign the private copy only, before the helper/installer policy
                # digests and before payload.json captures any file digest.
                sign_copy(payload / 'adapters' / name, app_identity, team)
        # Copy the complete tree, including empty directories: the Rust consumer
        # rejects anything outside the manifest, rather than hiding extra files.
        for directory, folders, files in os.walk(runtime, followlinks=False):
            parent = Path(directory)
            if parent.is_symlink() or not parent.is_dir() or any((parent / name).is_symlink() for name in folders):
                raise RuntimeError('Runtime cannot contain linked directories')
            relative = parent.relative_to(runtime)
            (payload / 'runtime' / relative).mkdir(parents=True, exist_ok=True)
            for name in files:
                destination = payload / 'runtime' / relative / name
                copy_file(parent / name, destination)
                if team and is_macho(destination):
                    # The runtime builder signed these before its own manifest;
                    # verify the same-team Developer ID here, never re-sign, so
                    # an ad-hoc runtime cannot pass an intact-manifest payload.
                    verify_developer_id(destination, team)
        helper = digest(payload / 'adapters/helper')
        policy = subprocess.check_output([str(binary), 'policy-enroll', helper])
        (payload / 'policy').mkdir()
        (payload / 'policy/enroll').write_bytes(policy)
        os.chmod(payload / 'policy/enroll', 0o444)
        files = {p.relative_to(payload).as_posix(): digest(p) for p in sorted(payload.rglob('*')) if p.is_file()}
        manifest = {'format': 1, 'appVersion': VERSION, 'files': files}
        (payload / 'payload.json').write_text(json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n')
        os.chmod(payload / 'payload.json', 0o444)
        summary = inspect(binary, payload)
        # Parse only this fixture. Do not read or modify the machine's sudoers.
        validation = subprocess.run(['/usr/sbin/visudo', '-c', '-s', '-f', str(payload / 'policy/enroll')], capture_output=True, check=True)
        final = output / summary['id']
        if final.exists() or final.is_symlink():
            if final.is_symlink() or inspect(binary, final) != summary:
                raise RuntimeError('Existing payload is not the identical admitted build')
        else:
            os.rename(payload, final)
        summary['payload'] = str(final)
        summary['visudoParsed'] = validation.returncode == 0
        summary['installationPerformed'] = False
        summary['activationAvailable'] = True
        return summary


def main():
    if sys.platform != 'darwin' or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit('Prepare on macOS as an ordinary user; no elevation')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'target/vpnt-installation')
    parser.add_argument('--build-dir', type=Path, help='Directory of the built adapters (for an isolated CARGO_TARGET_DIR); without it, the folder of VPNT_BUILD_PROFILE in target/')
    parser.add_argument('--app-identity', help='Public Developer ID Application selector (never a secret) ending with a 10-character uppercase team; distribution mode requires VPNT_CHANNEL=prd. Each private adapter copy is signed hardened with a timestamp and then verified against the same-team Developer ID requirement; copied runtime Mach-O files are verified with that requirement (passed as -R=<literal>, a bare -R would be read as a path) but never re-signed. Without the flag the development pipeline behavior is unchanged.')
    args = parser.parse_args()
    if args.app_identity and CHANNEL != 'prd':
        parser.error('--app-identity is only valid with VPNT_CHANNEL=prd')
    print(json.dumps(prepare(args.output, args.build_dir, args.app_identity), indent=2))


if __name__ == '__main__':
    main()
