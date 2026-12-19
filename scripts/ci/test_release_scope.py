#!/usr/bin/env python3
"""Exercise the release selector's command-line contract."""

import contextlib
import json
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_scope  # noqa: E402

SCRIPT = Path(__file__).with_name("release_scope.py")
REPO_ROOT = SCRIPT.resolve().parents[2]
# The two cfg forms that make a src/lib.rs module Linux-only.
LINUX_ONLY_CFG = (
    '#[cfg(target_os = "linux")]',
    '#[cfg(all(test, target_os = "linux"))]',
)
IPSEC = b"src/tunneld/ipsec_instance.rs"
UI = b"ui/src/components/VpnCard.tsx"
CLIENT = b"scripts/linux/check-openfortivpn-pin.sh"


def linux_only_modules_from_lib_rs():
    """Top-level src/lib.rs modules gated on Linux only, read from the source."""
    modules = set()
    pending_cfg = None
    for line in (REPO_ROOT / "src" / "lib.rs").read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("#[cfg("):
            pending_cfg = stripped
        elif stripped.startswith("#["):
            # Another attribute (for example #[path]) keeps the pending cfg.
            continue
        else:
            match = re.fullmatch(r"(?:pub )?mod ([a-z0-9_]+);", stripped)
            if match and pending_cfg in LINUX_ONLY_CFG:
                modules.add(match.group(1))
            if stripped:
                pending_cfg = None
    return modules


class ReleaseScopeTests(unittest.TestCase):
    def run_selector(self, data, env_extra=None):
        env = dict(os.environ)
        env.pop("VPNT_CI_MANIFESTS_DIR", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, str(SCRIPT)], input=data, capture_output=True,
            env=env,
        )

    def assert_selection(self, paths, *selected, rust_check=False, shared=False,
                         integration=(), integration_all=False, lib_filters=(),
                         macos_lib_filters=(), macos_full_lib=False, macos=None,
                         manifests=None):
        # manifests=(base_map, head_map): {path str: bytes} written under a
        # temp VPNT_CI_MANIFESTS_DIR/base|head/<path>; absent maps = absent
        # files (missing base/head -> broad). Without it the env var is unset.
        tmp = (tempfile.TemporaryDirectory() if manifests is not None
               else contextlib.nullcontext(None))
        with tmp as root:
            env_extra = None
            if manifests is not None:
                for side, contents in zip(("base", "head"), manifests):
                    for rel, data in contents.items():
                        target = Path(root) / side / rel
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                env_extra = {"VPNT_CI_MANIFESTS_DIR": root}
            result = self.run_selector(
                b"".join(path + b"\0" for path in paths), env_extra=env_extra)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        if macos is None:
            macos = bool(macos_lib_filters) or macos_full_lib
        expected = {
            "ui": "ui" in selected,
            "ipsec_instance": "ipsec_instance" in selected,
            "network": "network" in selected,
            "backend": "backend" in selected,
            "fortinet_network": "fortinet_network" in selected,
            "server": "server" in selected,
            "cleanup": "cleanup" in selected,
            "connection": "connection" in selected,
            "broker": "broker" in selected,
            "openfortivpn": "openfortivpn" in selected,
            "rust_check": rust_check,
            "shared_fallback": shared,
            "integration_check": integration_all or bool(integration),
            "integration_tests": sorted(integration),
            "all_integration_tests": integration_all,
            "lib_filter_check": bool(lib_filters),
            "lib_filters": sorted(lib_filters),
            "macos_lib_filters": sorted(macos_lib_filters),
            "macos_full_lib": macos_full_lib,
            "macos": macos,
        }
        self.assertEqual(json.loads(result.stdout), expected)
        for path in paths:
            self.assertNotIn(path, result.stdout)

    def test_selects_only_the_affected_families(self):
        for path, family in (
            (IPSEC, "ipsec_instance"),
            (b"src/tunneld/ipsec_instance_tests.rs", "ipsec_instance"),
            (UI, "ui"),
            (b"ui/index.html", "ui"),
            (b"ui/src/foo\nbar.tsx", "ui"),
            (b"ui/tear/commandFlow.tear.ts", "ui"),
            (b"ui/tear/README.md", "ui"),
            (b"ui/package.json", "ui"),
            (b"ui/bun.lock", "ui"),
            (b"ui/tsconfig.json", "ui"),
            (b"ui/vite.config.ts", "ui"),
            (b"ui/biome.json", "ui"),
            (b"ui/e2e/e2e.config.ts", "ui"),
            (b"ui/e2e/tests/demo-phases.e2e.ts", "ui"),
            (CLIENT, "openfortivpn"),
            (b"tests/fixtures/openfortivpn/local_ipcp_scope.c", "openfortivpn"),
            (b"src/tunneld/network.rs", "network"),
            (b"src/tunneld/backend.rs", "backend"),
            (b"src/tunneld/fortinet_network.rs", "fortinet_network"),
            (b"src/tunneld/server.rs", "server"),
            (b"src/tunneld/server_tests.rs", "server"),
            (b"src/tunneld/cleanup.rs", "cleanup"),
            (b"src/connection/ssl.rs", "connection"),
            (b"src/broker/mod.rs", "broker"),
            (b"src/broker/linux.rs", "broker"),
        ):
            with self.subTest(path=path):
                macos = (family,) if family in ("connection", "broker") else ()
                self.assert_selection([path], family, macos_lib_filters=macos)

    def test_manifests_and_rust_outside_the_map_run_the_portable_suite(self):
        for path in (b"Cargo.toml", b"Cargo.lock", b"build.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True, macos_full_lib=True)
        for path in (b"src/app.rs", b"src/lib.rs", b"src/localization.rs",
                     b"examples/ovpn_probe.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True, macos_full_lib=True)
        # Linux-only modules have no macOS library to run.
        for path in (b"src/tunneld/protocol.rs", IPSEC + b".bak"):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True)

    def test_integration_tests_select_their_own_target(self):
        for path, target in (
            (b"tests/vici.rs", "vici"),
            (b"tests/preview.rs", "preview"),
            (b"tests/ovpn_session/fixture.rs", "ovpn_session"),
            (b"tests/ovpn_session/deep/nested/fixture.rs", "ovpn_session"),
            (b"tests/vici_deadlines/peer.rs", "vici_deadlines"),
        ):
            with self.subTest(path=path):
                self.assert_selection([path], integration=(target,))

    def test_shared_test_support_selects_every_integration_test(self):
        for path in (
            b"tests/common/routes.rs",
            b"tests/browser/component.js",
            b"tests/installation/fixture.rs",
            b"tests/installation/forge.py",
            b"tests/fixtures/other/foo.c",
            b"tests/fixtures/charon_config.rs",
        ):
            with self.subTest(path=path):
                self.assert_selection([path], integration_all=True)

    def test_parent_included_test_modules_select_the_parent_filter(self):
        macos_filters = {
            # Only this parent module compiles on macOS.
            b"src/desktop_actor_tests.rs": ("desktop_actor",),
        }
        for path, module in (
            (b"src/tunneld/handshake_tests.rs", "tunneld::handshake"),
            (b"src/tunneld/protocol_tests.rs", "tunneld::protocol"),
            (b"src/tunneld/fortinet_instance_tests.rs", "tunneld::fortinet_instance"),
            (b"src/desktop_actor_tests.rs", "desktop_actor"),
            (b"src/netlease_tests.rs", "netlease"),
            (b"src/tunneld/handshake/tests/io.rs", "tunneld::handshake"),
        ):
            with self.subTest(path=path):
                self.assert_selection([path], lib_filters=(module,),
                                      macos_lib_filters=macos_filters.get(path, ()))

    def test_test_modules_under_a_mapped_parent_use_the_existing_filter(self):
        for path, family in (
            (b"src/connection/ipsec/tests/control/io.rs", "connection"),
            (b"src/connection/ipsec/tests/invalid.rs", "connection"),
            (b"src/broker/tests/recovery.rs", "broker"),
            (b"src/broker/component/tests/lifecycle.rs", "broker"),
            (b"src/tunneld/backend_tests.rs", "backend"),
            (b"src/tunneld/backend/tests/io.rs", "backend"),
            (b"src/tunneld/network_tests.rs", "network"),
        ):
            with self.subTest(path=path):
                macos = (family,) if family in ("connection", "broker") else ()
                self.assert_selection([path], family, macos_lib_filters=macos)

    def test_macos_selection(self):
        # A macOS-capable slice selects its module filter for the macOS job.
        self.assert_selection(
            [b"src/connection/ipsec/producer/config.rs"], "connection",
            macos_lib_filters=("connection",), macos=True)
        self.assert_selection(
            [b"src/broker/component.rs"], "broker",
            macos_lib_filters=("broker",), macos=True)
        # Test modules under a mapped parent keep the parent's macOS filter.
        self.assert_selection([b"src/connection/foo_tests.rs"], "connection",
                              macos_lib_filters=("connection",), macos=True)
        # A slice under tunneld has nothing to run on macOS.
        self.assert_selection([b"src/tunneld/network.rs"], "network", macos=False)
        # Rust outside the map runs the whole macOS library suite...
        self.assert_selection([b"src/keychain.rs"], rust_check=True,
                              macos_full_lib=True, macos=True)
        self.assert_selection([b"Cargo.lock"], rust_check=True,
                              macos_full_lib=True, macos=True)
        # The fixture writer and its fork oracle compile on macOS too.
        self.assert_selection([b"src/test_support.rs"], rust_check=True,
                              macos_full_lib=True, macos=True)
        # The writer is also included by integration tests: all of them run.
        self.assert_selection([b"src/test_support/writer.rs"], rust_check=True,
                              integration_all=True, macos_full_lib=True,
                              macos=True)
        # ...unless it belongs to a Linux-only module.
        self.assert_selection([b"src/netd/x.rs"], rust_check=True, macos=False)
        self.assert_selection([b"src/netd.rs"], rust_check=True, macos=False)
        # Parent-included test modules reach macOS through their derived
        # filter, except under a Linux-only parent.
        self.assert_selection([b"src/install/engine/tests/x.rs"],
                              lib_filters=("install::engine",),
                              macos_lib_filters=("install::engine",), macos=True)
        self.assert_selection([b"src/desktop_actor_tests.rs"],
                              lib_filters=("desktop_actor",),
                              macos_lib_filters=("desktop_actor",), macos=True)
        self.assert_selection([b"src/tunneld/handshake_tests.rs"],
                              lib_filters=("tunneld::handshake",), macos=False)
        # The whole-lib request keeps the filters it selected: the job skips
        # them and runs the suite once.
        self.assert_selection([b"src/connection/ssl.rs", b"Cargo.toml"],
                              "connection", rust_check=True,
                              macos_lib_filters=("connection",),
                              macos_full_lib=True, macos=True)
        # UI, shared fallback and an empty diff add nothing for macOS.
        self.assert_selection([UI], "ui", macos=False)
        self.assert_selection([b"native/utun_socket.c"], shared=True, macos=False)
        self.assert_selection([], shared=True, macos=False)

    def test_src_files_included_by_integration_tests_match_tests(self):
        included = set()
        for test_file in (REPO_ROOT / "tests").rglob("*.rs"):
            for target in re.findall(r'include!\(\s*"([^"]+)"\s*\)',
                                     test_file.read_text()):
                resolved = (test_file.parent / target).resolve()
                try:
                    relative = resolved.relative_to(REPO_ROOT)
                except ValueError:
                    continue
                if relative.parts[0] == "src":
                    included.add(relative.as_posix().encode())
        self.assertEqual(release_scope.SRC_INCLUDED_BY_INTEGRATION, included)

    def test_linux_only_modules_match_src_lib_rs(self):
        self.assertEqual(release_scope.LINUX_ONLY_MODULES,
                         linux_only_modules_from_lib_rs())

    def test_invalid_names_never_reach_the_selection(self):
        # An integration name rejected by validation runs the whole suite
        # instead of interpolating the name into the command line.
        for path in (b"tests/Vici.rs", b"tests/vi-ci.rs", b"tests/preview old.rs"):
            with self.subTest(path=path):
                self.assert_selection([path], integration_all=True)
        # A derived lib filter rejected by validation falls back to the full
        # portable library suite, never to the filtered run.
        for path, macos_full in ((b"src/tunneld/Handshake_tests.rs", False),
                                 (b"src/bin/vpnt-tunneld_tests.rs", True)):
            with self.subTest(path=path):
                self.assert_selection([path], rust_check=True, macos_full_lib=macos_full)

    def test_combines_scopes(self):
        self.assert_selection([CLIENT, IPSEC, UI], "openfortivpn", "ipsec_instance", "ui")
        self.assert_selection([UI, IPSEC], "ipsec_instance", "ui")
        self.assert_selection([b"src/tunneld/server.rs", b"ui/package.json"], "server", "ui")
        self.assert_selection([b"Cargo.lock", UI], "ui", rust_check=True,
                              macos_full_lib=True)
        self.assert_selection([b"src/tunneld/network.rs", CLIENT], "network", "openfortivpn")
        self.assert_selection(
            [b"tests/vici.rs", b"src/tunneld/handshake_tests.rs"],
            integration=("vici",), lib_filters=("tunneld::handshake",))
        self.assert_selection([b"tests/common/routes.rs", UI], "ui",
                              integration_all=True)
        self.assert_selection([b"tests/vici.rs", b"tests/common/routes.rs"],
                              integration=("vici",), integration_all=True)

    def test_shared_and_unmapped_paths_preserve_families_and_request_the_fallback(self):
        for path in (
            b"native/utun_socket.c", b"ui/.npmrc", b"ui/e2e-cache/foo.ts",
            b".github/workflows/check.yml", b"docs/release.md", b"AGENTS.md",
            b"packaging/arch/PKGBUILD", b"tests/notes.txt",
        ):
            with self.subTest(path=path):
                self.assert_selection([path], shared=True)
                self.assert_selection([UI, path], "ui", shared=True)
                self.assert_selection([IPSEC, path], "ipsec_instance", shared=True)

    def test_empty_diff_requests_the_explicit_fallback(self):
        self.assert_selection([], shared=True)

    def test_delete_add_rename_paths_are_verifiable(self):
        # A rename shown without renames (delete + add) stays verifiable:
        # the deleted and added paths are each mapped on their own.
        self.assert_selection(
            [b"ui/src/old_card.tsx", b"ui/src/new_card.tsx"], "ui")
        self.assert_selection(
            [IPSEC, b"src/tunneld/helper.rs"], "ipsec_instance", rust_check=True)
        self.assert_selection(
            [b"ui/index.html", b".github/other.yml"], "ui", shared=True)

    def test_manifest_field_granularity(self):
        def pkg(**overrides):
            doc = {
                "name": "vpnt-ui",
                "scripts": {"lint": "biome check .", "typecheck": "tsc --noEmit",
                            "build": "vite build", "test": "bun test src"},
                "dependencies": {"react": "19.2.8"},
            }
            doc.update(overrides)
            return json.dumps(doc, indent=2).encode()

        def pkg_scripts(**scripts):
            base_scripts = {"lint": "biome check .", "typecheck": "tsc --noEmit",
                            "build": "vite build", "test": "bun test src"}
            base_scripts.update(scripts)
            return pkg(scripts=base_scripts)

        cargo = (b'[package]\nname = "vpnt"\nversion = "0.3.0"\n'
                 b'description = "a"\nlicense = "MIT"\nkeywords = ["vpn"]\n'
                 b'[features]\ndefault = []\n')
        lock = (b"# generated\nversion = 4\n\n[[package]]\n"
                b'name = "adler2"\nversion = "2.0.1"\n')
        bun = b'{\n  "packages": {"a": "1.0"}\n}\n'
        # (label, paths, base_map, head_map, selected, kwargs)
        cases = [
            ("package.json: new non-invoked script is narrow",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(docs="vitepress dev")}, (), {}),
            ("package.json: changed non-invoked script is narrow",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(test="bun test other")}, (), {}),
            ("package.json: changed scripts.lint is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(lint="biome check --x")},
             ("ui",), {}),
            ("package.json: changed scripts.typecheck is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(typecheck="tsc")}, ("ui",), {}),
            ("package.json: changed scripts.build is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(build="vite build --x")}, ("ui",), {}),
            # F1: lifecycle scripts and pre*/post* hooks are broad, whether
            # added or changed; only plain non-lifecycle names stay narrow.
            ("package.json: added scripts.prepare is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(prepare="bun run build")}, ("ui",), {}),
            ("package.json: added scripts.postinstall is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(postinstall="echo pwnd")}, ("ui",), {}),
            ("package.json: added scripts.preinstall is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(preinstall="echo pwnd")}, ("ui",), {}),
            ("package.json: added scripts.install is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(install="echo pwnd")}, ("ui",), {}),
            ("package.json: added scripts.prebuild is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(prebuild="echo pwnd")}, ("ui",), {}),
            ("package.json: added scripts.postlint is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(postlint="echo pwnd")}, ("ui",), {}),
            ("package.json: added scripts.preanything is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(preanything="echo pwnd")}, ("ui",), {}),
            ("package.json: changed scripts.postinstall is broad",
             [b"ui/package.json"],
             {"ui/package.json": pkg_scripts(postinstall="echo a")},
             {"ui/package.json": pkg_scripts(postinstall="echo b")}, ("ui",), {}),
            ("package.json: changed scripts.dev is narrow",
             [b"ui/package.json"],
             {"ui/package.json": pkg_scripts(dev="vite")},
             {"ui/package.json": pkg_scripts(dev="vite --x")}, (), {}),
            # F2: non-standard JSON constants and duplicate keys are broad.
            ("package.json: NaN constant is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg().replace(
                 b'"test": "bun test src"', b'"docs": NaN')}, ("ui",), {}),
            ("package.json: Infinity constant is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg().replace(
                 b'"test": "bun test src"', b'"docs": Infinity')}, ("ui",), {}),
            ("package.json: -Infinity constant is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg().replace(
                 b'"test": "bun test src"', b'"docs": -Infinity')}, ("ui",), {}),
            ("package.json: duplicate key is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg().replace(
                 b'"lint": "biome check ."',
                 b'"lint": "biome check .", "lint": "biome check .", '
                 b'"docs": "vitepress dev"')}, ("ui",), {}),
            ("package.json: new dependency is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg(dependencies={"react": "19.2.8", "vue": "3"})},
             ("ui",), {}),
            ("package.json: overrides is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg(overrides={"react": "19"})}, ("ui",), {}),
            ("package.json: engines is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg(engines={"node": ">=20"})}, ("ui",), {}),
            ("package.json: packageManager is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg(packageManager="bun@1.4.4")}, ("ui",), {}),
            ("package.json: invalid JSON is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": b"{not json"}, ("ui",), {}),
            ("package.json: missing base is broad",
             [b"ui/package.json"], {},
             {"ui/package.json": pkg_scripts(docs="vitepress dev")}, ("ui",), {}),
            ("package.json: missing head is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()}, {}, ("ui",), {}),
            ("Cargo.toml: description is narrow",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'"a"', b'"b"')}, (), {}),
            ("Cargo.toml: license is narrow",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'"MIT"', b'"Apache-2.0"')}, (), {}),
            ("Cargo.toml: keywords is narrow",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'["vpn"]', b'["vpn", "x"]')}, (), {}),
            ("Cargo.toml: comment-only is narrow",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": b"# hello\n" + cargo}, (), {}),
            ("Cargo.toml: new feature is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b"default = []", b"default = []\nextra = []")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: version is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'"0.3.0"', b'"0.4.0"')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: new dependency is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo + b'[dependencies]\nserde = "1"\n'},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: invalid TOML is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": b"[package\n"},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: missing base is broad",
             [b"Cargo.toml"], {}, {"Cargo.toml": cargo},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header version only is narrow",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = 3")}, (), {}),
            ("Cargo.lock: package version bump is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b'"2.0.1"', b'"2.0.2"')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("bun.lock: whitespace only is narrow",
             [b"ui/bun.lock"], {"ui/bun.lock": bun},
             {"ui/bun.lock": b'{\n    "packages":  {"a": "1.0"}\n}\n'}, (), {}),
            ("bun.lock: content change is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": bun},
             {"ui/bun.lock": bun.replace(b'"1.0"', b'"1.1"')}, ("ui",), {}),
            # F3: whitespace inside a string is content, not formatting,
            # including after an escaped quote; outside whitespace with
            # escaped quotes / escaped backslashes stays narrow.
            ("bun.lock: space inside string is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"a b": "1.0"}\n'},
             {"ui/bun.lock": b'{"ab": "1.0"}\n'}, ("ui",), {}),
            ("bun.lock: space inside string value is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": bun},
             {"ui/bun.lock": bun.replace(b'"1.0"', b'"1 .0"')}, ("ui",), {}),
            ("bun.lock: space after escaped quote is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": "a \\" b"}\n'},
             {"ui/bun.lock": b'{"x": "a \\"b"}\n'}, ("ui",), {}),
            ("bun.lock: outside whitespace with escaped quote is narrow",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": "a \\" b"}\n'},
             {"ui/bun.lock": b'{ "x" : "a \\" b" }\n'}, (), {}),
            ("bun.lock: outside whitespace after escaped backslash is narrow",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": "a\\\\"}\n'},
             {"ui/bun.lock": b'{ "x" : "a\\\\" }\n'}, (), {}),
            # F1 (rev2): narrow fields must carry the type cargo accepts
            # in the head; any other type is invalid content, hence broad.
            ("Cargo.toml: description=123 is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = 123")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description=true is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = true")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description=inf is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = inf")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description=nan is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = nan")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description date is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = 2024-01-01")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description list is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b'description = ["a"]')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description workspace=true is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = { workspace = true }")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description workspace=1 is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = { workspace = 1 }")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description workspace=false is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b"description = { workspace = false }")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: description removed is narrow",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"\n', b"")}, (), {}),
            ("Cargo.toml: license=42 is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'license = "MIT"', b"license = 42")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: homepage=false is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b'description = "a"\nhomepage = false')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: documentation=42 is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b'description = "a"\ndocumentation = 42')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: keywords as string is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'keywords = ["vpn"]', b'keywords = "vpn"')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: keywords=[1] is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'keywords = ["vpn"]', b"keywords = [1]")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: keywords workspace=true is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'keywords = ["vpn"]', b"keywords = { workspace = true }")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: categories=[1] is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b'description = "a"\ncategories = [1]')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: categories as string is broad",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b'description = "a"\ncategories = "vpn"')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.toml: categories list of strings is narrow",
             [b"Cargo.toml"], {"Cargo.toml": cargo},
             {"Cargo.toml": cargo.replace(b'description = "a"', b'description = "a"\ncategories = ["network"]')},
             (), {}),
            # F1 (rev2): the Cargo.lock head header line must be
            # `version = <integer>` with the integer at most 4.
            ("Cargo.lock: header version 5 is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = 5")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header with leading zero is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = 04")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header with a form feed is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version =\x0c4")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header version 2 is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = 2")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("bun.lock: dropping a comment's newline is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b"// note\n" + bun},
             {"ui/bun.lock": b"// note" + bun}, ("ui",), {}),
            ("bun.lock: whitespace change beside a comment is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b"// note\n" + bun},
             {"ui/bun.lock": b"// note\n\n" + bun}, ("ui",), {}),
            ("Cargo.lock: header quoted version is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b'version = "banana"')},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header empty version is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version =")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header fractional version is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = 4.5")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header version 999 is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = 999")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header negative version is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"version = -1")},
             (), {"rust_check": True, "macos_full_lib": True}),
            ("Cargo.lock: header versionx is broad",
             [b"Cargo.lock"], {"Cargo.lock": lock},
             {"Cargo.lock": lock.replace(b"version = 4", b"versionx = 4")},
             (), {"rust_check": True, "macos_full_lib": True}),
            # F1 (rev2): package.json must decode as UTF-8 explicitly;
            # UTF-16/UTF-32 sniffing by json.loads is not accepted.
            ("package.json: UTF-16 head is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(docs="vitepress dev").decode().encode("utf-16")},
             ("ui",), {}),
            ("package.json: UTF-32 head is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(docs="vitepress dev").decode().encode("utf-32")},
             ("ui",), {}),
            ("package.json: invalid UTF-8 head is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": b'{"name": "x' + bytes([255]) + b'y"}'},
             ("ui",), {}),
            ("package.json: UTF-8 BOM with narrow script is narrow",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": bytes([239, 187, 191]) + pkg_scripts(docs="vitepress dev")},
             (), {}),
            ("package.json: numeric script value is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(docs=123)}, ("ui",), {}),
            ("package.json: null script value is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(docs=None)}, ("ui",), {}),
            ("package.json: list script value is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg_scripts(docs=[])}, ("ui",), {}),
            ("package.json: empty script name is broad",
             [b"ui/package.json"], {"ui/package.json": pkg()},
             {"ui/package.json": pkg(scripts={"lint": "biome check .", "typecheck": "tsc --noEmit", "build": "vite build", "": "echo x"})},
             ("ui",), {}),
            # F2 (rev2): whitespace splitting a bare token is content,
            # not formatting; only whitespace next to a structural
            # character (or the file edges) may be dropped.
            ("bun.lock: space inside true is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": true}\n'},
             {"ui/bun.lock": b'{"x": tr ue}\n'}, ("ui",), {}),
            ("bun.lock: space inside false is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": false}\n'},
             {"ui/bun.lock": b'{"x": fa lse}\n'}, ("ui",), {}),
            ("bun.lock: space inside null is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": null}\n'},
             {"ui/bun.lock": b'{"x": nu ll}\n'}, ("ui",), {}),
            ("bun.lock: space inside a number is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": 11}\n'},
             {"ui/bun.lock": b'{"x": 1 1}\n'}, ("ui",), {}),
            ("bun.lock: space before decimal point is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": 1.0}\n'},
             {"ui/bun.lock": b'{"x": 1 .0}\n'}, ("ui",), {}),
            ("bun.lock: space after minus sign is broad",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": -1}\n'},
             {"ui/bun.lock": b'{"x": - 1}\n'}, ("ui",), {}),
            ("bun.lock: tab between structural tokens is narrow",
             [b"ui/bun.lock"], {"ui/bun.lock": b'{"x": "1"}\n'},
             {"ui/bun.lock": b'{\t"x"\t:\t"1"\t}\n'}, (), {}),
            ("build.rs: always broad",
             [b"build.rs"], {"build.rs": b"fn main() {}\n"},
             {"build.rs": b"fn main() { println!(1); }\n"},
             (), {"rust_check": True, "macos_full_lib": True}),
        ]
        for label, paths, base_map, head_map, selected, kwargs in cases:
            with self.subTest(label=label):
                self.assert_selection(paths, *selected,
                                      manifests=(base_map, head_map), **kwargs)

    def test_manifests_without_env_var_are_broad(self):
        # VPNT_CI_MANIFESTS_DIR unset (assert_selection strips it): every
        # classified manifest keeps its current broad family behaviour.
        self.assert_selection([b"ui/package.json"], "ui")
        self.assert_selection([b"ui/bun.lock"], "ui")
        self.assert_selection([b"Cargo.toml"], rust_check=True, macos_full_lib=True)
        self.assert_selection([b"Cargo.lock"], rust_check=True, macos_full_lib=True)
        self.assert_selection([b"build.rs"], rust_check=True, macos_full_lib=True)

    def test_only_narrow_manifests_give_explicit_empty_selection(self):
        # Distinct from the empty diff: shared_fallback stays False and no
        # family is selected.
        cargo = b'[package]\nname = "vpnt"\ndescription = "a"\n'
        base_pkg = json.dumps({"name": "x", "scripts": {"lint": "l"}}).encode()
        head_pkg = json.dumps(
            {"name": "x", "scripts": {"lint": "l", "docs": "d"}}).encode()
        self.assert_selection(
            [b"Cargo.toml", b"ui/package.json"],
            manifests=(
                {"Cargo.toml": cargo, "ui/package.json": base_pkg},
                {"Cargo.toml": cargo.replace(b'"a"', b'"b"'),
                 "ui/package.json": head_pkg}))
        # A narrow manifest does not suppress other paths in the diff.
        self.assert_selection(
            [b"ui/package.json", UI], "ui",
            manifests=({"ui/package.json": base_pkg},
                       {"ui/package.json": head_pkg}))
        self.assert_selection(
            [b"Cargo.toml", b"src/connection/ssl.rs"], "connection",
            macos_lib_filters=("connection",),
            manifests=({"Cargo.toml": cargo},
                       {"Cargo.toml": cargo.replace(b'"a"', b'"b"')}))

    def test_invalid_diff_fails_without_emitting_a_selection(self):
        for data, error in (
            (UI + b"\0" + IPSEC, b"NUL delimiter"),
            (b"\0", b"empty path entry"),
            (UI + b"\0\0", b"empty path entry"),
        ):
            with self.subTest(data=data):
                result = self.run_selector(data)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(error, result.stderr)


if __name__ == "__main__":
    unittest.main()
