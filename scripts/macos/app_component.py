"""Include only an admitted component package in a development app bundle."""
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from identifiers import identifier, require_developer_team
from installation_package import canonical_fingerprint, identity_team, require_distribution_identity

SIGNED_KEYS = ('appIdentity', 'developerTeam', 'installerIdentity', 'installerCertSha256')

# The app loads the PKCS#11 module the user picks, signed by the token vendor.
# The hardened runtime refuses a library from another Team without this one
# exception. Only the app carries it: it runs as the user. The component runs
# as root and is signed without any entitlement.
APP_ENTITLEMENTS = {'com.apple.security.cs.disable-library-validation': True}


def builder_module():
    # Load the same native package auditor used by the standalone packager.
    scripts = Path(__file__).resolve().parent
    sys.path.insert(0, str(scripts))
    spec = importlib.util.spec_from_file_location('component_builder', scripts / 'package-installation.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    return builder


def require_signed_config(config):
    """The signed bundle is opt-in as a whole: every selector or nothing."""
    if not isinstance(config, dict):
        raise RuntimeError('Signed app configuration must be a mapping')
    missing = sorted(name for name in SIGNED_KEYS if config.get(name) in (None, ''))
    if missing:
        raise RuntimeError('Signed app mode is incomplete, missing: ' + ', '.join(missing))
    if set(config) - set(SIGNED_KEYS):
        raise RuntimeError('Signed app mode received unknown settings')
    team = require_developer_team(config['developerTeam'])
    installer_identity = require_distribution_identity('installer', config['installerIdentity'])
    app_identity = require_distribution_identity('application', config['appIdentity'])
    # The compiled Team marker, the Developer ID Application identity and the
    # Developer ID Installer identity must name one team, so the payload Mach-O
    # check derived from the signing leaf cannot disagree with the app seal.
    for identity_team_value in (identity_team(app_identity), identity_team(installer_identity)):
        if identity_team_value != team:
            raise RuntimeError('Signed app identities must share the compiled team')
    cert = canonical_fingerprint(config['installerCertSha256'])
    return {'appIdentity': app_identity, 'developerTeam': team, 'installerIdentity': installer_identity,
            'installerCertSha256': cert}


def signed_metadata(result, manifest, floor):
    """Format 2 is the closed format 1 without hostSha256: the Apple seal lives in
    the signed package and the compiled Team marker, not in another manifest field."""
    return {
        'format': 2,
        'appVersion': result['appVersion'],
        'build': result['id'],
        'minimumMacOS': floor,
        'packageSha256': result['packageSha256'],
        'helperSha256': manifest['files']['adapters/helper'],
        'installerSha256': manifest['files']['adapters/installer'],
        'askpassSha256': manifest['files']['adapters/askpass'],
    }


def require_bundle_seal(output, team):
    """Strict consumer of codesign --verify/-d output (LC_ALL=C)."""
    lines = output.decode('ascii', 'replace').splitlines()
    fields = {}
    authorities = []
    for line in lines:
        if '=' not in line:
            continue
        key, value = line.strip().split('=', 1)
        if key == 'Authority':
            authorities.append(value)
        else:
            fields.setdefault(key, value)
    if fields.get('Identifier') != identifier('app'):
        raise RuntimeError('Signed app identifier does not match the channel')
    if fields.get('TeamIdentifier') != team:
        raise RuntimeError('Signed app Team does not match the audited Team')
    if not any(authority.startswith('Developer ID Application:') for authority in authorities):
        raise RuntimeError('Signed app chain lacks a Developer ID Application identity')
    if fields.get('Timestamp') in (None, '', 'N/A'):
        raise RuntimeError('Signed app lacks a secure timestamp')


def distribution_requirement(team):
    """Literal codesign requirement for any Developer ID artifact of the team."""
    return ('anchor apple generic and '
            'certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and '
            'certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and '
            'certificate leaf[subject.OU] = "' + team + '"')


def bundle_requirement(team):
    """Literal codesign requirement for the Apple Developer ID app and team."""
    return '=identifier "' + identifier('app') + '" and ' + distribution_requirement(team)


def verify_arguments(bundle, team):
    """bundle_requirement already carries the literal '='; -R must not receive a path."""
    return ['/usr/bin/codesign', '--verify', '--strict', '--all-architectures',
            '-R' + bundle_requirement(team), str(bundle)]


def verify_distribution_arguments(artifact, team):
    """Verify a signed .app seal or a signed .dmg against the same team requirement.

    codesign reads a bare -R<text> as a file path, so the literal goes as -R=<spec>.
    """
    artifact = Path(artifact)
    if artifact.suffix == '.app':
        return verify_arguments(artifact, team)
    return ['/usr/bin/codesign', '--verify', '--strict',
            '-R=' + distribution_requirement(team), str(artifact)]


def require_app_entitlements(output):
    """Strict consumer of codesign -d --entitlements - --xml output."""
    try:
        entitlements = plistlib.loads(output)
    except Exception as error:
        raise RuntimeError('Signed app entitlements cannot be read') from error
    if entitlements != APP_ENTITLEMENTS:
        raise RuntimeError('Signed app entitlements do not match the approved set')


def finalize_signed(bundle, config):
    """Sign the finished bundle last and prove Team/identifier before publishing."""
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}
    with tempfile.TemporaryDirectory() as directory:
        entitlements = Path(directory) / 'app.entitlements'
        entitlements.write_bytes(plistlib.dumps(APP_ENTITLEMENTS))
        subprocess.run(['/usr/bin/codesign', '--force', '--options', 'runtime', '--timestamp',
                        '--entitlements', str(entitlements),
                        '--identifier', identifier('app'), '--sign', config['appIdentity'], str(bundle)],
                       check=True, capture_output=True, timeout=120, env=env)
    # codesign prints the verification detail and the display fields on stderr.
    verified = subprocess.run(verify_arguments(bundle, config['developerTeam']),
                              capture_output=True, timeout=120, env=env)
    if verified.returncode != 0:
        raise RuntimeError('Signed app bundle failed strict verification')
    displayed = subprocess.run(['/usr/bin/codesign', '-d', '--verbose=4', str(bundle)],
                               capture_output=True, timeout=120, env=env)
    if displayed.returncode != 0:
        raise RuntimeError('Signed app bundle cannot be displayed')
    require_bundle_seal(displayed.stderr, config['developerTeam'])
    granted = subprocess.run(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', str(bundle)],
                             capture_output=True, timeout=120, env=env)
    if granted.returncode != 0:
        raise RuntimeError('Signed app entitlements cannot be displayed')
    require_app_entitlements(granted.stdout)


def include(payload, resources, executable, signed=None):
    if signed is not None:
        return include_signed(payload, resources, signed)
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError('Prepare the app component as an ordinary user')
    builder = builder_module()
    result = builder.build(payload, builder.ROOT / 'target/vpnt-packages')
    if result['installationPerformed'] or result['signed']:
        raise RuntimeError('Component is not the admitted local development build')
    manifest = json.loads((payload / 'payload.json').read_text())
    minimum = max(['13.0', result['minimumMacOS']], key=lambda value: tuple(map(int, value.split('.'))))
    component = resources / 'Component'
    component.mkdir(mode=0o755)
    builder.preparer.copy_file(Path(result['package']), component / 'component.pkg')
    if builder.preparer.digest(component / 'component.pkg') != result['packageSha256']:
        raise RuntimeError('Component package changed during copying')
    metadata = {
        'format': 1,
        'appVersion': result['appVersion'],
        'build': result['id'],
        'minimumMacOS': minimum,
        'hostSha256': builder.preparer.digest(executable),
        'packageSha256': result['packageSha256'],
        'helperSha256': manifest['files']['adapters/helper'],
        'installerSha256': manifest['files']['adapters/installer'],
        'askpassSha256': manifest['files']['adapters/askpass'],
    }
    if builder.inspect(payload)['id'] != metadata['build']:
        raise RuntimeError('Component input changed during app preparation')
    path = component / 'component.json'
    path.write_text(json.dumps(metadata, sort_keys=True, separators=(',', ':')) + '\n')
    path.chmod(0o444)
    return minimum


def include_signed(payload, resources, config):
    """Embed the signed, audited component; the caller
    finalizes and signs the bundle after the plist, never before this returns."""
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise RuntimeError('Prepare the app component as an ordinary user')
    config = require_signed_config(dict(config))
    builder = builder_module()
    result = builder.build(payload, builder.ROOT / 'target/vpnt-packages-signed' / config['installerCertSha256'],
                           sign=(config['installerIdentity'], config['installerCertSha256']))
    manifest = json.loads((payload / 'payload.json').read_text())
    if result['installationPerformed'] or not result['signed']:
        raise RuntimeError('Component is not a signed audited build')
    minimum = max(['13.0', result['minimumMacOS']], key=lambda value: tuple(map(int, value.split('.'))))
    component = resources / 'Component'
    component.mkdir(mode=0o755)
    builder.preparer.copy_file(Path(result['package']), component / 'component.pkg')
    if builder.preparer.digest(component / 'component.pkg') != result['packageSha256']:
        raise RuntimeError('Component package changed during copying')
    metadata = signed_metadata(result, manifest, minimum)
    if builder.inspect(payload)['id'] != metadata['build']:
        raise RuntimeError('Component input changed during app preparation')
    path = component / 'component.json'
    path.write_text(json.dumps(metadata, sort_keys=True, separators=(',', ':')) + '\n')
    path.chmod(0o444)
    return minimum
