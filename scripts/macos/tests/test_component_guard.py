"""Component-guard contract: fixtures only, no real Rust build."""
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guard = load(SCRIPTS / 'component_guard.py', 'component_guard_under_test')


class FakePopen:
    """cargo build writes a binary naming the bin, the tree marker and the
    package version it saw; build-askpass writes its debug binary."""

    def __init__(self, args, cwd=None, env=None, **kwargs):
        self.args = [str(a) for a in args]
        self.cwd = Path(cwd)
        self.env = env or {}
        self.returncode = 0
        self._fail_bin = getattr(FakePopen, 'fail_bin', None)
        if self.args[:2] == ['cargo', 'build'] and '--locked' not in self.args:
            self.returncode = 101
        elif self.args[:2] != ['cargo', 'clean'] and (
                self.env.get('VPNT_CHANNEL') != 'prd'
                or len(self.env.get('VPNT_MACOS_DEVELOPER_ID_TEAM', '')) != 10):
            self.returncode = 1
        elif self.args[:2] == ['cargo', 'build'] and '--bin' in self.args:
            name = self.args[self.args.index('--bin') + 1]
            if name == self._fail_bin:
                self.returncode = 1
            else:
                marker = (self.cwd / 'marker').read_bytes() if (self.cwd / 'marker').exists() else b''
                version = [line for line in (self.cwd / 'Cargo.toml').read_text().splitlines()
                           if line.startswith('version = ')][0]
                target = Path(self.env['CARGO_TARGET_DIR']) / 'release'
                target.mkdir(parents=True, exist_ok=True)
                (target / name).write_bytes(f'{name}:{marker.decode()}:{version}'.encode())
        elif self.args[:2] == ['cargo', 'clean']:
            if getattr(FakePopen, 'fail_clean', False):
                self.returncode = 1
        elif self.args[-1].endswith('build-askpass.py'):
            target = Path(self.env['CARGO_TARGET_DIR']) / (
                getattr(FakePopen, 'askpass_folder', None) or self.env['VPNT_BUILD_PROFILE'])
            target.mkdir(parents=True, exist_ok=True)
            marker = (self.cwd / 'marker').read_bytes() if (self.cwd / 'marker').exists() else b''
            (target / 'vpnt-askpass').write_bytes(b'askpass:' + marker)

    def communicate(self, timeout=None):
        return b'', b''

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode


def make_tree(root, marker=b'app', version='0.9.9'):
    root.mkdir(parents=True, exist_ok=True)
    (root / 'marker').write_bytes(marker)
    (root / 'Cargo.toml').write_text(
        f'[package]\nname = "vpnt"\nversion = "{version}"\n\n'
        '[dependencies]\nfoo = { version = "1.2.3" }\n')
    (root / 'Cargo.lock').write_text(
        'version = 4\n\n[[package]]\nname = "vpnt"\n'
        f'version = "{version}"\ndependencies = []\n\n'
        '[[package]]\nname = "foo"\nversion = "1.2.3"\n')
    return root


class Normalize(unittest.TestCase):
    def test_normalize_sets_package_version_in_toml_and_lock_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = make_tree(Path(temporary) / 'tree')
            guard.normalize_package_version(tree, '0.6.0')
            text = (tree / 'Cargo.toml').read_text()
            self.assertIn('version = "0.6.0"', text)
            self.assertIn('version = "1.2.3"', text)  # dependency version untouched
            lock = (tree / 'Cargo.lock').read_text()
            self.assertIn('name = "vpnt"\nversion = "0.6.0"', lock)
            self.assertIn('name = "foo"\nversion = "1.2.3"', lock)

    def test_placeholder_ui_is_identical_for_both_sides(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary) / 'tree'
            guard.placeholder_ui(tree)
            for name in ('index.html', 'app.js', 'app.css'):
                self.assertEqual((tree / 'ui' / 'dist' / name).read_bytes(), guard.PLACEHOLDER)

    def test_build_side_normalizes_then_builds_four_bins_and_askpass(self):
        FakePopen.fail_bin = None
        FakePopen.fail_clean = False
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree = make_tree(root / 'tree', marker=b'one', version='9.9.9')
            with patch.object(guard.subprocess, 'Popen', FakePopen):
                hashes = guard.build_side(tree, root / 'target', '0.6.0')
            self.assertEqual(set(hashes), set(guard.BINS) | {'vpnt-askpass'})
            for name in guard.BINS:
                expected = hashlib.sha256(
                    f'{name}:one:version = "0.6.0"'.encode()).hexdigest()
                self.assertEqual(hashes[name], expected)
            self.assertEqual(hashes['vpnt-askpass'],
                             hashlib.sha256(b'askpass:one').hexdigest())

    def test_a_base_that_does_not_know_the_profile_is_compared(self):
        FakePopen.askpass_folder = 'debug'
        try:
            with tempfile.TemporaryDirectory() as temporary, patch.object(guard.subprocess, 'Popen', FakePopen):
                tree = make_tree(Path(temporary) / 'tree', marker=b'old')
                hashes = guard.build_side(tree, Path(temporary) / 'target', '0.6.0')
        finally:
            FakePopen.askpass_folder = None
        self.assertEqual(hashes['vpnt-askpass'], hashlib.sha256(b'askpass:old').hexdigest())

    def test_build_side_failed_build_is_cannot_compare(self):
        FakePopen.fail_bin = 'vpnt-helper'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree = make_tree(root / 'tree')
            with patch.object(guard.subprocess, 'Popen', FakePopen):
                with self.assertRaises(guard.CannotCompare):
                    guard.build_side(tree, root / 'target', '0.6.0')
        FakePopen.fail_bin = None

    def test_clean_release_failure_is_cannot_compare(self):
        FakePopen.fail_clean = True
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(guard.subprocess, 'Popen', FakePopen):
                with self.assertRaises(guard.CannotCompare):
                    guard.clean_release(Path(temporary), Path(temporary) / 'target')
        FakePopen.fail_clean = False


class GitFixture(unittest.TestCase):
    def repo(self, files):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.git(root, 'init', '-q', '-b', 'main')
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        self.commit(root, 'initial')
        return root

    def git(self, root, *args, **kwargs):
        return subprocess.run(['git', '-C', str(root), *args], check=True,
                              capture_output=True, text=True, **kwargs)

    def commit(self, root, message):
        self.git(root, 'add', '-A')
        self.git(root, '-c', 'user.name=Fixture', '-c', 'user.email=f@example',
                 'commit', '-qm', message)

    def test_version_at_missing_grew_and_down(self):
        root = self.repo({'native/identifier-channels.conf': 'dev=x\n'})
        with patch.object(guard, 'ROOT', root):
            self.assertIsNone(guard.version_at('HEAD', root / 'work'))
        root = self.repo({'native/component-version': '1.0.0\n'})
        (root / 'native' / 'component-version').write_text('1.1.0\n')
        self.commit(root, 'grow')
        with patch.object(guard, 'ROOT', root):
            work = root / 'work'
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(guard.guard('HEAD~1', work), 0)
            self.assertIn('grew', out.getvalue())
            self.assertEqual(guard.version_at('HEAD~1', work), '1.0.0')

    def test_a_ref_with_a_slash_is_compared(self):
        root = self.repo({'native/component-version': '1.0.0\n'})
        self.git(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
        with patch.object(guard, 'ROOT', root):
            self.assertEqual(guard.version_at('origin/main', guard.require_private_work(root / 'work')), '1.0.0')

    def test_the_first_release_with_a_version_still_needs_a_valid_one(self):
        root = self.repo({'README': 'no version here\n'})
        (root / 'native').mkdir()
        (root / 'native' / 'component-version').write_text('1.0\n')
        self.commit(root, 'bad')
        with patch.object(guard, 'ROOT', root):
            with self.assertRaises(guard.CannotCompare):
                guard.guard('HEAD~1', root / 'work')
            (root / 'native' / 'component-version').write_text('1.0.0\n')
            self.commit(root, 'good')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(guard.guard('HEAD~2', root / 'work'), 0)
            self.assertIn('no guard needed', out.getvalue())

    def test_a_git_that_fails_is_not_an_absent_file(self):
        root = self.repo({'README': 'no version here\n'})
        with patch.object(guard, 'ROOT', root):
            self.assertIsNone(guard.git_show('HEAD', 'native/component-version'))
        with tempfile.TemporaryDirectory() as empty, patch.object(guard, 'ROOT', Path(empty)), \
                patch.dict(guard.os.environ, {'GIT_CEILING_DIRECTORIES': str(Path(empty).parent)}):
            with self.assertRaises(guard.CannotCompare):
                guard.git_show('HEAD', 'native/component-version')

    def test_version_down_and_malformed(self):
        root = self.repo({'native/component-version': '2.0.0\n'})
        (root / 'native' / 'component-version').write_text('1.0.0\n')
        self.commit(root, 'down')
        with patch.object(guard, 'ROOT', root):
            self.assertEqual(guard.guard('HEAD~1', root / 'work'), 1)
        (root / 'native' / 'component-version').write_text('not-a-version\n')
        self.commit(root, 'bad')
        with patch.object(guard, 'ROOT', root), self.assertRaises(guard.CannotCompare):
            guard.version_at('HEAD', root / 'work')

    def test_compared_sources_follow_refs(self):
        root = self.repo({'scripts/macos/build-runtime.py': 'one',
                          'scripts/macos/runtime_sources.py': 'one',
                          'scripts/macos/prepare-installation.py': 'one',
                          'native/identifier-channels.conf': 'dev=x',
                          'scripts/macos/patches/a.patch': 'patch-a',
                          'scripts/macos/patches/b.patch': 'patch-b',
                          'scripts/macos/patches/README.md': 'notes'})
        (root / 'scripts' / 'macos' / 'patches' / 'a.patch').write_text('patch-a-changed')
        (root / 'scripts' / 'macos' / 'prepare-installation.py').write_text('two')
        self.commit(root, 'change patch')
        with patch.object(guard, 'ROOT', root):
            before = guard.compared_sources('HEAD~1')
            after = guard.compared_sources('HEAD')
        self.assertNotIn('scripts/macos/patches/README.md', after)
        self.assertNotEqual(before['scripts/macos/prepare-installation.py'],
                            after['scripts/macos/prepare-installation.py'])
        self.assertEqual(before['scripts/macos/build-runtime.py'],
                         hashlib.sha256(b'one').hexdigest())
        self.assertNotEqual(before['scripts/macos/patches/a.patch'],
                             after['scripts/macos/patches/a.patch'])
        self.assertEqual(before['scripts/macos/patches/b.patch'],
                         after['scripts/macos/patches/b.patch'])


class GuardFlow(unittest.TestCase):
    def run_guard(self, base_version, current, base_hashes, head_hashes,
                  base_runtime=None, head_runtime=None):
        calls = []
        temporary = tempfile.TemporaryDirectory(prefix='vpnt-guard-flow-')
        self.addCleanup(temporary.cleanup)
        work = Path(temporary.name)

        def extract(ref, destination):
            calls.append(('extract', ref, str(destination)))
            Path(destination).mkdir(parents=True, exist_ok=True)

        def build(tree, target, version):
            calls.append(('build', str(tree), version))
            return base_hashes if len([c for c in calls if c[0] == 'build']) == 1 else head_hashes

        def clean(tree, target):
            calls.append(('clean', str(tree)))

        versions = {('base',): base_version, ('HEAD',): current}
        with patch.object(guard, 'version_at',
                          side_effect=lambda ref, w: base_version if ref == 'base' else current), \
                patch.object(guard, 'require_ref', lambda ref: None), \
                patch.object(guard, 'extract_ref', extract), \
                patch.object(guard, 'build_side', build), \
                patch.object(guard, 'clean_release', clean), \
                patch.object(guard, 'compared_sources',
                             side_effect=lambda ref: base_runtime if ref == 'base' else head_runtime):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = guard.guard('base', work)
        return code, out.getvalue(), calls, work

    def test_equal_builds_and_runtime_exit_0_with_one_clean_between(self):
        hashes = {name: 'a' * 64 for name in guard.BINS}
        hashes['vpnt-askpass'] = 'b' * 64
        code, out, calls, work = self.run_guard('1.0.0', '1.0.0', hashes, dict(hashes),
                                                {'x': '1'}, {'x': '1'})
        self.assertEqual(code, 0)
        self.assertEqual([c[0] for c in calls].count('clean'), 1)
        extracts = [c for c in calls if c[0] == 'extract']
        self.assertEqual(len(extracts), 2)
        self.assertEqual(extracts[0][2], extracts[1][2])  # same extraction path
        self.assertFalse((work / 'tree').exists())

    def test_helper_difference_and_runtime_difference_exit_1(self):
        base = {name: 'a' * 64 for name in guard.BINS}
        head = dict(base)
        head['vpnt-helper'] = 'c' * 64
        code, out, _, _ = self.run_guard('1.0.0', '1.0.0', base, head,
                                         {'scripts/macos/patches/a.patch': '1'},
                                         {'scripts/macos/patches/a.patch': '2'})
        self.assertEqual(code, 1)
        self.assertIn('vpnt-helper: differs', out)
        self.assertIn('scripts/macos/patches/a.patch: differs', out)
        self.assertIn('raise native/component-version', out)

    def test_guard_build_failure_propagates_as_cannot_compare(self):
        with tempfile.TemporaryDirectory(prefix='vpnt-guard-fail-') as work, \
                patch.object(guard, 'version_at', return_value='1.0.0'), \
                patch.object(guard, 'require_ref', lambda ref: None), \
                patch.object(guard, 'extract_ref', lambda ref, dest: Path(dest).mkdir(parents=True)), \
                patch.object(guard, 'build_side', side_effect=guard.CannotCompare('cargo boom')), \
                patch.object(guard, 'compared_sources', return_value={}):
            with self.assertRaises(guard.CannotCompare):
                guard.guard('base', Path(work))

    def test_build_failure_is_exit_2_never_equal(self):
        with patch.object(guard, 'guard', side_effect=guard.CannotCompare('cargo boom')):
            self.assertEqual(guard.main(['--base', 'x', '--work', 'y']), 2)

    def test_an_unexpected_error_is_exit_2_never_changed(self):
        err = io.StringIO()
        with patch.object(guard, 'guard', side_effect=OSError('disk')), contextlib.redirect_stderr(err):
            self.assertEqual(guard.main(['--base', 'x', '--work', 'y']), 2)
        self.assertIn('cannot compare: OSError: disk', err.getvalue())


if __name__ == '__main__':
    unittest.main(verbosity=2)
