#!/usr/bin/env python3
"""Build/audit a local .pkg: unsigned by default, Developer ID Installer signed on opt-in. Never install or elevate."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from installation_package import COMPONENT, STAGING, audit, canonical_fingerprint, distribution, identifier, identity_team, inventory, require_distribution_identity, scripts

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('payload_preparer', Path(__file__).with_name('prepare-installation.py'))
preparer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preparer)


def inspect(payload):
    return preparer.inspect(ROOT / 'target/debug/vpnt-install', payload)


def require_developer_id_machos(directory, expected, team):
    """Every Mach-O of the closed inventory must be Developer ID Application of `team`.

    The release team comes from the signing leaf (audit) or from the signing
    identity (build); reuses the preparer's designated-requirement check so the
    packager admits exactly what the preparer admitted, and never re-signs a
    published entry. Ad-hoc or foreign-team Mach-Os abort before publication."""
    for name, (_, file_digest) in expected.items():
        if file_digest is None:
            continue
        path = directory / name
        if preparer.is_macho(path):
            preparer.verify_developer_id(path, team)


def verify(package, payload, directory, cert_sha256=None, expected_team=None):
    summary = inspect(payload)
    expected = inventory(payload)

    def check_signed_payload(extracted, leaf_team):
        if expected_team is not None and leaf_team != expected_team:
            raise RuntimeError('Package signing leaf Team does not match the requested Installer Team')
        require_developer_id_machos(extracted, expected, leaf_team)

    result = audit(package, directory, summary, expected, cert_sha256,
                   check_signed_payload if cert_sha256 is not None else None)
    admitted = inspect(Path(result.pop('extracted')))
    if admitted != summary or inspect(payload) != summary:
        raise RuntimeError('Extracted payload failed native admission')
    result = {**summary, **result, 'package': str(package), 'packageSha256': preparer.digest(package),
              'installationPerformed': False, 'signed': cert_sha256 is not None}
    if cert_sha256 is not None:
        result['installerCertSha256'] = cert_sha256
    return result


def build(payload, output, sign=None):
    """sign=(installer identity, canonical certificate fingerprint) enables signed productbuild."""
    cert_sha256 = sign[1] if sign else None
    team = identity_team(sign[0]) if sign else None
    payload = payload.resolve()
    summary = inspect(payload)
    output = output.absolute()
    canonical = output.resolve()
    for source in [payload, ROOT / 'target/debug', ROOT / 'target/vpnt-runtime']:
        if canonical == source or source in canonical.parents or canonical in source.parents:
            raise RuntimeError('Package output overlaps an input')
    if output.is_symlink():
        raise RuntimeError('Package output cannot be linked')
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = output.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('Package output must be private and owned by this user')
    final = output / summary['id']
    package_name = f"vpnt-component-{summary['appVersion']}-{summary['uid']}.pkg"
    if final.exists() or final.is_symlink():
        if final.is_symlink() or not final.is_dir() or {p.name for p in final.iterdir()} != {package_name}:
            raise RuntimeError('Unexpected existing package output')
        with tempfile.TemporaryDirectory(prefix='vpnt-pkg-audit-', dir=output) as temporary:
            return verify(final / package_name, payload, Path(temporary) / 'expanded', cert_sha256, team)
    with tempfile.TemporaryDirectory(prefix='vpnt-pkg-build-', dir=output) as temporary:
        work = Path(temporary)
        frozen = work / 'payload'
        frozen.mkdir(mode=0o700)
        expected = inventory(payload)
        for name, (_, digest) in expected.items():
            if digest is not None:
                preparer.copy_file(payload / name, frozen / name)
        for path in frozen.rglob('*'):
            if path.is_dir():
                path.chmod(0o755)
        if inspect(frozen) != summary or inspect(payload) != summary:
            raise RuntimeError('Package source changed during preparation')
        if team is not None:
            # Before any signing: a frozen payload Mach-O that is not Developer
            # ID Application of the signing identity's team is refused here, so
            # an ad-hoc cache payload never reaches productbuild or publication.
            require_developer_id_machos(frozen, expected, team)
        script_dir = work / 'scripts'
        script_dir.mkdir()
        for name, content in scripts(summary, expected).items():
            path = script_dir / name
            path.write_bytes(content)
            path.chmod(0o755)
        component = work / COMPONENT
        subprocess.run(['/usr/bin/pkgbuild', '--root', str(frozen), '--scripts', str(script_dir), '--ownership', 'recommended', '--install-location', STAGING + '/' + summary['id'], '--identifier', identifier(summary), '--version', summary['appVersion'], str(component)], check=True, capture_output=True, timeout=45)
        dist = work / 'Distribution'
        dist.write_bytes(distribution(summary))
        result_dir = work / 'result'
        result_dir.mkdir(mode=0o700)
        package = result_dir / package_name
        command = ['/usr/bin/productbuild', '--distribution', str(dist), '--package-path', str(work)]
        if sign:
            command += ['--sign', sign[0]]
        subprocess.run(command + [str(package)], check=True, capture_output=True, timeout=45)
        result = verify(package, payload, work / 'expanded', cert_sha256, team)
        os.rename(result_dir, final)
        result['package'] = str(final / package_name)
        return result


def main():
    if sys.platform != 'darwin' or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit('Package on macOS as an ordinary user; never install/elevate')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', required=True, type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path, help='Audit this existing package without rebuilding it')
    parser.add_argument('--installer-identity', help='Sign the build with this Developer ID Installer identity')
    parser.add_argument('--installer-cert-sha256', help='Require this leaf certificate SHA-256 fingerprint')
    args = parser.parse_args()
    cert = None
    if args.installer_cert_sha256 is not None:
        try:
            cert = canonical_fingerprint(args.installer_cert_sha256)
        except RuntimeError as refused:
            parser.error(str(refused))
    if args.verify:
        if args.installer_identity is not None:
            parser.error('Audit mode verifies an existing package against the certificate fingerprint only.')
        with tempfile.TemporaryDirectory(prefix='vpnt-pkg-audit-') as temporary:
            result = verify(args.verify.absolute(), args.payload.resolve(), Path(temporary).resolve() / 'expanded', cert)
    else:
        if (args.installer_identity is None) != (cert is None):
            parser.error('Signed builds require --installer-identity and --installer-cert-sha256 together.')
        sign = None
        if cert is not None:
            try:
                require_distribution_identity('installer', args.installer_identity)
            except RuntimeError as refused:
                parser.error(str(refused))
            sign = (args.installer_identity, cert)
        cache = 'target/vpnt-packages-signed' if sign else 'target/vpnt-packages'
        output = args.output or (ROOT / cache / cert if sign else ROOT / cache)
        result = build(args.payload, output, sign)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
