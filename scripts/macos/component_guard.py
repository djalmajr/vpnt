#!/usr/bin/env python3
"""Guard the component version against a silent component change.

If native/component-version grew, the release carries a new component
number. If it went down, refuse. If it is unchanged, build the four Rust
component programs and the askpass from the base and from HEAD, in the
same extraction path with one package version for both and the same
placeholder ui/dist, and compare their bytes; the runtime is too slow to
build here, so its sources are compared instead, and so is the script
that puts the payload together. Any difference refuses
with the instruction to raise native/component-version. A build or git
failure is exit 2, never "equal". This script never writes in the
repository tree and never uses its target/.
"""
import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from identifiers import component_version

ROOT = Path(__file__).resolve().parents[2]
BINS = ['vpnt-helper', 'vpnt-install', 'vpnt-pinentry', 'vpnt-pppd']
# prepare-installation.py decides what enters the payload. The package around
# the payload is built again in every release, so its scripts always ship.
SOURCE_FILES = ['scripts/macos/build-runtime.py', 'scripts/macos/runtime_sources.py',
                'scripts/macos/prepare-installation.py', 'native/identifier-channels.conf']
# What people have is the signed prd build. Any valid team does, as long as
# both sides get the same one.
RELEASE_ENVIRONMENT = {'VPNT_CHANNEL': 'prd', 'VPNT_MACOS_DEVELOPER_ID_TEAM': 'A000000000',
                       'VPNT_BUILD_PROFILE': 'release'}
PATCHES_PREFIX = 'scripts/macos/patches/'
PLACEHOLDER = b'placeholder\n'
_CHILDREN = []
_WORK_TREE = [None]


class CannotCompare(Exception):
    pass


def _terminate_children():
    for process in list(_CHILDREN):
        if process.poll() is None:
            process.terminate()
    for process in list(_CHILDREN):
        try:
            process.wait(timeout=10)
        except Exception:
            process.kill()


def _handle_signal(signum, frame):
    _terminate_children()
    if _WORK_TREE[0] is not None:
        shutil.rmtree(_WORK_TREE[0], ignore_errors=True)
    raise SystemExit(128 + signum)


signal.signal(signal.SIGTERM, _handle_signal)
signal.signal(signal.SIGINT, _handle_signal)


def git(args, input_bytes=None):
    """Run git in the repository; any failure is CannotCompare (exit 2)."""
    try:
        if input_bytes is None:
            result = subprocess.run(['git', '-C', str(ROOT), *args],
                                    capture_output=True, timeout=60)
        else:
            result = subprocess.run(['git', '-C', str(ROOT), *args],
                                    input=input_bytes, capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        raise CannotCompare(f'git command failed: {args[0]}') from error
    if result.returncode != 0:
        raise CannotCompare(f'git {args[0]} failed for {args[1] if len(args) > 1 else ""}')
    return result


def require_ref(ref):
    git(['rev-parse', '--verify', f'{ref}^{{commit}}'])


def git_show(ref, path):
    """Bytes of path at ref, or None when the file is absent there."""
    # ls-tree tells an absent file (empty answer) from a git that failed.
    if not git(['ls-tree', '--name-only', ref, '--', path]).stdout:
        return None
    return git(['show', f'{ref}:{path}']).stdout


def version_at(ref, work):
    raw = git_show(ref, 'native/component-version')
    if raw is None:
        return None
    # A fixed name: a ref such as origin/main is not a file name.
    temporary = Path(work) / '.component-version'
    try:
        temporary.write_bytes(raw)
        return component_version(temporary)
    except RuntimeError as error:
        raise CannotCompare(str(error)) from error
    finally:
        temporary.unlink(missing_ok=True)


def version_key(version):
    return tuple(map(int, version.split('.')))


def normalize_package_version(tree, version):
    """Put one package version in Cargo.toml and Cargo.lock. The app version enters
    the crate metadata; any number does, as long as both sides get the same."""
    cargo = Path(tree) / 'Cargo.toml'
    text = cargo.read_text()
    new_text, count = re.subn(r'^version = "[^"]*"$', f'version = "{version}"',
                              text, count=1, flags=re.MULTILINE)
    if count != 1 or tomllib.loads(new_text)['package']['version'] != version:
        raise CannotCompare('Cargo.toml package version cannot be normalized')
    cargo.write_text(new_text)
    lock = Path(tree) / 'Cargo.lock'
    lock_text = lock.read_text()
    pattern = re.compile(r'(name = "vpnt"\nversion = )"[^"]*"')
    new_lock, count = pattern.subn(rf'\g<1>"{version}"', lock_text, count=1)
    if count != 1:
        raise CannotCompare('Cargo.lock vpnt version cannot be normalized')
    lock.write_text(new_lock)


def placeholder_ui(tree):
    dist = Path(tree) / 'ui' / 'dist'
    dist.mkdir(parents=True, exist_ok=True)
    for name in ('index.html', 'app.js', 'app.css'):
        (dist / name).write_bytes(PLACEHOLDER)


def extract_ref(ref, destination):
    """git archive into destination, the same path for base and HEAD."""
    result = git(['archive', '--format=tar', ref])
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    _WORK_TREE[0] = destination
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode='r:') as archive:
        archive.extractall(destination, filter='data')


def _run_with_code(args, timeout=None, **options):
    process = subprocess.Popen(args, **options)
    _CHILDREN.append(process)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return process.returncode, stdout, stderr
    except subprocess.TimeoutExpired as error:
        process.kill()
        raise CannotCompare('command timed out') from error
    finally:
        _CHILDREN.remove(process)


def build_side(tree, target, base_version):
    """Build the four Rust programs and the askpass; return name -> sha256."""
    tree = Path(tree)
    target = Path(target)
    normalize_package_version(tree, base_version)
    placeholder_ui(tree)
    env = {**os.environ, **RELEASE_ENVIRONMENT, 'CARGO_TARGET_DIR': str(target)}
    hashes = {}
    for name in BINS:
        code, _, _ = _run_with_code(['cargo', 'build', '--release', '--locked', '--bin', name],
                                    cwd=tree, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1200)
        if code != 0:
            raise CannotCompare(f'cargo build failed for {name}')
        binary = target / 'release' / name
        if not binary.is_file():
            raise CannotCompare(f'cargo build produced no {name}')
        hashes[name] = hashlib.sha256(binary.read_bytes()).hexdigest()
    # build-askpass.py prints the output relative to its tree, so it only
    # succeeds with a target inside that tree; the Rust builds use the
    # shared work target above.
    askpass_env = dict(env)
    askpass_env['CARGO_TARGET_DIR'] = str(tree / 'target')
    code, _, _ = _run_with_code([sys.executable, str(tree / 'scripts' / 'macos' / 'build-askpass.py')],
                                cwd=tree, env=askpass_env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1200)
    if code != 0:
        raise CannotCompare('askpass build failed')
    # Trees from before VPNT_BUILD_PROFILE always write to debug. The tree is
    # new, so only one of the two exists.
    askpass = tree / 'target' / 'release' / 'vpnt-askpass'
    if not askpass.is_file():
        askpass = tree / 'target' / 'debug' / 'vpnt-askpass'
    if not askpass.is_file():
        raise CannotCompare('askpass build produced no vpnt-askpass')
    hashes['vpnt-askpass'] = hashlib.sha256(askpass.read_bytes()).hexdigest()
    return hashes


def clean_release(tree, target):
    code, _, _ = _run_with_code(['cargo', 'clean', '--release', '-p', 'vpnt'],
                                cwd=tree, env={**os.environ, 'CARGO_TARGET_DIR': str(target)},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1200)
    if code != 0:
        raise CannotCompare('cargo clean failed')


def compared_sources(ref):
    """path -> sha256 for the sources that are not built here, or None for a missing file."""
    result = {}
    for path in SOURCE_FILES:
        raw = git_show(ref, path)
        result[path] = None if raw is None else hashlib.sha256(raw).hexdigest()
    listed = subprocess.run(['git', '-C', str(ROOT), 'ls-tree', '-r', '--name-only',
                             ref, '--', PATCHES_PREFIX],
                            capture_output=True, timeout=60)
    if listed.returncode != 0:
        raise CannotCompare(f'git ls-tree failed for {PATCHES_PREFIX}')
    for path in listed.stdout.decode().splitlines():
        if path.endswith('.patch'):  # not the README of the folder
            raw = git_show(ref, path)
            result[path] = None if raw is None else hashlib.sha256(raw).hexdigest()
    return result


def require_private_work(work):
    work = Path(work)
    if work.is_symlink():
        raise CannotCompare('Work directory cannot be a link')
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = work.stat()
    if not work.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise CannotCompare('Work directory must be a private directory owned by this user')
    # Builds run with cwd inside the extraction tree, so every path derived
    # from the work directory must be absolute.
    return work.resolve()


def guard(base, work):
    work = require_private_work(work)
    require_ref(base)
    require_ref('HEAD')
    current = version_at('HEAD', work)
    if current is None:
        raise CannotCompare('native/component-version missing at HEAD')
    base_version = version_at(base, work)
    if base_version is None:
        print(f'component version not present in {base}: no guard needed')
        return 0
    if version_key(current) > version_key(base_version):
        print(f'component version grew: {base_version} -> {current}')
        return 0
    if version_key(current) < version_key(base_version):
        print(f'component version went down: {base_version} -> {current}; '
              'raise native/component-version')
        return 1
    tree = work / 'tree'
    target = work / 'target'
    if target.exists():
        shutil.rmtree(target)
    try:
        extract_ref(base, tree)
        base_hashes = build_side(tree, target, base_version)
        shutil.rmtree(tree)
        _WORK_TREE[0] = None
        extract_ref('HEAD', tree)
        clean_release(tree, target)
        head_hashes = build_side(tree, target, base_version)
        shutil.rmtree(tree)
        _WORK_TREE[0] = None
    finally:
        if tree.exists():
            shutil.rmtree(tree, ignore_errors=True)
        _WORK_TREE[0] = None
    differences = []
    for name in sorted(set(base_hashes) | set(head_hashes)):
        if base_hashes.get(name) != head_hashes.get(name):
            differences.append(f'{name}: differs')
    base_sources = compared_sources(base)
    head_sources = compared_sources('HEAD')
    for path in sorted(set(base_sources) | set(head_sources)):
        if base_sources.get(path) != head_sources.get(path):
            differences.append(f'{path}: differs')
    if differences:
        for difference in differences:
            print(difference)
        print('raise native/component-version')
        return 1
    print(f'component unchanged at {current}: binaries and sources equal')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', required=True)
    parser.add_argument('--work', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        return guard(args.base, args.work)
    except CannotCompare as error:
        print(str(error), file=sys.stderr)
        return 2
    except Exception as error:
        # Python ends an uncaught error with 1, which here means "changed".
        print(f'cannot compare: {type(error).__name__}: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
