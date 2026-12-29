"""Build-time channel selection shared with Cargo; never inspect live state."""
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
BASES = dict(line.split('=', 1) for line in
             (ROOT / 'native/identifier-channels.conf').read_text().splitlines())
CHANNEL = os.environ.get('VPNT_CHANNEL', 'dev')
if CHANNEL not in BASES:
    raise ValueError('VPNT_CHANNEL must be dev or prd')
BASE = BASES[CHANNEL]
# The folder of target/ that the scripts read. A release sets `release`; the
# development builds stay with Cargo's own default.
BUILD_PROFILE = os.environ.get('VPNT_BUILD_PROFILE', 'debug')
if BUILD_PROFILE not in ('debug', 'release'):
    raise ValueError('VPNT_BUILD_PROFILE must be debug or release')


def component_version(path=None):
    """The component's own version from native/component-version.

    The single Python reader of that file, mirroring the refusal rule in
    build.rs: exactly one line of three dot-separated numbers without
    leading zeros. A single final newline is allowed; a missing file, an
    empty line, a second line, a wrong part count, a non-numeric part, a
    leading zero or a suffix is refused with the file named.
    """
    target = Path(path) if path is not None else ROOT / 'native/component-version'
    try:
        # Bytes, not read_text(): that would turn CRLF into LF and accept here
        # what build.rs refuses.
        raw = target.read_bytes().decode('utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise RuntimeError(f'{target}: cannot read the component version file: {error}') from error
    if raw == '':
        raise RuntimeError(f'{target}: the file is empty')
    line = raw[:-1] if raw.endswith('\n') else raw
    if line == '':
        raise RuntimeError(f'{target}: the file has an empty line')
    if '\n' in line or '\r' in line:
        raise RuntimeError(f'{target}: the file must have exactly one line')
    if re.fullmatch(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', line) is None:
        raise RuntimeError(f'{target}: invalid component version: {line!r}')
    return line


def identifier(suffix):
    return f'{BASE}.{suffix}'


def tool(suffix):
    return f'/Library/PrivilegedHelperTools/{identifier(suffix)}'


def text_sections(binary, sectname):
    """Every __TEXT section with this name as (offset, size); reads otool only."""
    result = subprocess.run(['/usr/bin/otool', '-l', str(binary)],
                            check=True, capture_output=True, text=True)
    sections = []
    for section in result.stdout.split('Section\n')[1:]:
        fields = dict(line.strip().split(maxsplit=1) for line in section.split('Load command', 1)[0].splitlines()
                      if len(line.strip().split(maxsplit=1)) == 2)
        if fields.get('sectname') == sectname and fields.get('segname') == '__TEXT':
            sections.append((int(fields['offset']), int(fields['size'], 16)))
    return sections


def read_text_section(binary, section):
    with Path(binary).open('rb') as source:
        source.seek(section[0])
        return source.read(section[1])


def require_binary_channel(binary):
    """Read only the dedicated Mach-O section, without executing the binary."""
    sections = text_sections(binary, '__vpnt_channel')
    wanted = f'vpnt-channel:{CHANNEL}:{BASE}\0'.encode()
    if len(sections) != 1 or sections[0][1] != len(wanted):
        raise RuntimeError(f'Binary build channel does not match VPNT_CHANNEL={CHANNEL}: {binary}')
    if read_text_section(binary, sections[0]) != wanted:
        raise RuntimeError(f'Binary build channel does not match VPNT_CHANNEL={CHANNEL}: {binary}')


def require_developer_team(team):
    """A direct-distribution Apple Team ID is exactly ten uppercase letters/digits."""
    if not isinstance(team, str) or re.fullmatch(r'[A-Z0-9]{10}', team) is None:
        raise RuntimeError('Team identifier must be ten uppercase letters or digits')
    return team


def require_binary_team(binary, team):
    """Validate the exact signed-distribution team marker without executing."""
    require_developer_team(team)
    sections = text_sections(binary, '__vpnt_team')
    wanted = f'vpnt-team:{team}\0'.encode()
    if len(sections) != 1 or sections[0][1] != len(wanted):
        raise RuntimeError(f'Binary team marker does not match Team {team}: {binary}')
    if read_text_section(binary, sections[0]) != wanted:
        raise RuntimeError(f'Binary team marker does not match Team {team}: {binary}')
