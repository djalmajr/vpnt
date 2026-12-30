#!/usr/bin/env python3
"""Validate Darwin PF_KEY metadata using SDK and pinned original NAT-T sources.

Only owned fictional frames are decoded. No PF_KEY socket, daemon, plugin,
kernel table, privilege, installation or VPN is used.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from source_download import download

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / 'output/fixtures/pfkey-codec-oracles'
spec = importlib.util.spec_from_file_location('runtime_build', Path(__file__).with_name('build-runtime.py'))
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)
spec = importlib.util.spec_from_file_location('broker_oracles', Path(__file__).with_name('check-broker.py'))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.REPORTS = REPORTS
spec = importlib.util.spec_from_file_location('pfkey_mutations', Path(__file__).with_name('pfkey_mutations.py'))
pfkey_mutations = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pfkey_mutations)
mutations = pfkey_mutations.mutations
spec = importlib.util.spec_from_file_location('rust_build_inputs', Path(__file__).with_name('rust_build_inputs.py'))
build_inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_inputs)


def run(label, command, cwd=ROOT, input=None):
    result = subprocess.run(list(map(str, command)), cwd=cwd, input=input, capture_output=True, timeout=240)
    (REPORTS / f'{label}.log').write_bytes(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f'{label}: exit {result.returncode}; see {REPORTS / (label + ".log")}')
    return result


def original_header():
    archive = ROOT / f'target/runtime-sources/strongswan-{runtime.SWAN_VERSION}.tar.bz2'
    archive.parent.mkdir(parents=True, exist_ok=True)
    if not archive.exists():
        data = download(runtime.SWAN_URL, 80_000_001)
        if len(data) > 80_000_000 or hashlib.sha256(data).hexdigest() != runtime.SWAN_SHA:
            raise RuntimeError('StrongSwan archive digest mismatch')
        archive.write_bytes(data)
    if runtime.digest(archive) != runtime.SWAN_SHA:
        raise RuntimeError('StrongSwan archive digest mismatch')
    with tarfile.open(archive) as package:
        source = package.extractfile(f'strongswan-{runtime.SWAN_VERSION}/src/libcharon/plugins/kernel_pfkey/kernel_pfkey_ipsec.c').read().decode()
    start = source.index('#define SADB_X_EXT_NATT 0x002')
    declaration = source[start:source.index('\n#endif', start)]
    assignment = 'sa_2->sadb_sa_natt_port = id->dst->get_port(id->dst);'
    if source.count(assignment) != 1 or declaration.count('struct sadb_sa_2') != 1:
        raise RuntimeError('Original NAT-T declaration/assignment changed')
    # Compile the original consumer statement with a fictional host method.
    # The source's get_port() assignment deliberately has no htons().
    stubs = '''
struct vpnt_fixture_host { uint16_t (*get_port)(struct vpnt_fixture_host*); uint16_t value; };
static uint16_t vpnt_fixture_port(struct vpnt_fixture_host *host) { return host->value; }
static void vpnt_original_natt_port(struct sadb_sa_2 *sa_2, uint16_t value) {
    struct vpnt_fixture_host host={vpnt_fixture_port,value};
    struct { struct vpnt_fixture_host *dst; } binding={&host}, *id=&binding;
    ASSIGNMENT
}
'''.replace('ASSIGNMENT', assignment)
    return declaration + '\n' + stubs


def consumer(copy, directory, label):
    run(label + '-build', ['cargo', 'build', '--locked', '--offline', '--no-default-features', '--lib'], copy)
    zeroize = max((copy / 'target/debug/deps').glob('libzeroize-*.rlib'), key=lambda p: p.stat().st_mtime)
    binary = directory / 'consumer'
    run(label + '-compile', ['rustc', '--edition=2024', copy / 'tests/fixtures/ipsec/pfkey_consumer.rs',
        '--extern', f'vpnt={copy}/target/debug/libvpnt.rlib', '--extern', f'zeroize={zeroize}',
        '-L', f'dependency={copy}/target/debug/deps', '-o', binary])
    return binary


def native_cases(binary, frames, label, failed=False):
    results = {}
    for mode, data in frames.items():
        result = subprocess.run([binary, mode], input=data, capture_output=True, timeout=10)
        log = result.stdout + result.stderr
        (REPORTS / f'{label}-{mode}.log').write_bytes(log)
        if result.returncode != (101 if failed else 0):
            raise RuntimeError(f'{label}/{mode}: unexpected exit {result.returncode}')
        if failed and (b'panicked at' not in log or b'native-endian NAT-T port' not in log or b'assertion' not in log):
            raise RuntimeError(f'{label}/{mode}: expected executed NAT-T assertion')
        results[mode] = {'exit': result.returncode, 'assertion': 'native-endian NAT-T port' if failed else None}
    print(label + ': native assertions verified', flush=True)
    return results


def main():
    if sys.platform != 'darwin' or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit('Run as an ordinary macOS user; fictional frames only, no PF_KEY or VPN')
    REPORTS.mkdir(parents=True, exist_ok=True)
    header = original_header()
    cases, native = mutations()
    for label, file, mutate, *_ in cases + native:
        if mutate((ROOT / file).read_text()) == (ROOT / file).read_text():
            raise RuntimeError(f'{label}: unchanged mutation')
    inputs = [p for folder in ['src', 'tests'] for p in sorted((ROOT / folder).rglob('*')) if p.is_file()]
    inputs += [Path(__file__), Path(pfkey_mutations.__file__), Path(__file__).with_name('check-broker.py'), Path(__file__).with_name('build-runtime.py'), ROOT / 'Cargo.toml', ROOT / 'Cargo.lock']
    inputs += build_inputs.source_files(ROOT)
    unique, seen = [], set()
    for path in sorted(inputs, key=lambda p: str(p.relative_to(ROOT))):
        key = str(path.relative_to(ROOT))
        if key not in seen:
            seen.add(key)
            unique.append(path)
    inputs = unique
    receipt = {'archiveSha256': runtime.SWAN_SHA, 'headerSha256': hashlib.sha256(header.encode()).hexdigest(),
               'originalNattCases': 2, 'pfkeySocketOpened': False, 'vpnStarted': False,
               'sourceSha256': {str(p.relative_to(ROOT)): runtime.digest(p) for p in inputs},
               'limits': 'SDK binary producer plus original pinned NAT-T declaration/assignment with fictional host. Sanitized packet metadata only; no dump, kernel tables, claims, routes, probe, privilege or VPN.'}
    try:
        with tempfile.TemporaryDirectory(prefix='vpnt-copy-', dir=REPORTS) as temporary:
            copy = Path(temporary)
            for name in ['Cargo.toml', 'Cargo.lock']: shutil.copy2(ROOT / name, copy / name)
            for name in ['src', 'tests', 'scripts/macos/patches', 'ui/src/locales']: shutil.copytree(ROOT / name, copy / name)
            build_inputs.copy_into(ROOT, copy)
            directory = copy / 'native-fixture'
            directory.mkdir()
            (directory / 'original-natt.h').write_text(header)
            fixture = directory / 'fixture'
            run('compile-original', ['/usr/bin/xcrun', 'clang', '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-DVPNT_ORIGINAL_NATT', '-I', directory, ROOT / 'tests/fixtures/ipsec/pfkey.c', '-o', fixture])
            frames = {mode: subprocess.run([fixture, mode], capture_output=True, check=True, timeout=10).stdout for mode in ['natt4', 'natt6']}
            receipt['baseline'] = base.run(copy, 'baseline', 'connection::ipsec::pfkey')
            receipt['native-baseline'] = native_cases(consumer(copy, directory, 'native-baseline'), frames, 'native-baseline')
            for label, file, mutate, expected in cases:
                target = copy / file
                original = target.read_text()
                try:
                    target.write_text(mutate(original))
                    receipt[label] = base.run(copy, label, expected, expected)
                finally: target.write_text(original)
            for label, file, mutate in native:
                target = copy / file
                original = target.read_text()
                try:
                    target.write_text(mutate(original))
                    receipt[label] = native_cases(consumer(copy, directory, label), frames, label, True)
                finally: target.write_text(original)
            receipt['restored'] = base.run(copy, 'restored', 'connection::ipsec::pfkey')
            receipt['native-restored'] = native_cases(consumer(copy, directory, 'native-restored'), frames, 'native-restored')
    finally: (REPORTS / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'Killed {len(cases) + len(native)} PF_KEY metadata mutations; SDK/original NAT-T baseline/restoration passed; copy removed; no PF_KEY/VPN')


if __name__ == '__main__':
    main()
