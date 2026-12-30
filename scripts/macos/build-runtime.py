#!/usr/bin/env python3
"""Prepare a private VPN runtime in target/, without installing or connecting."""
from identifiers import component_version, tool, CHANNEL
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import ssl
import subprocess
import tarfile
import tempfile
from source_download import download
from runtime_sources import build_fortinet, FORTI_VERSION, FORTI_URL, FORTI_SHA
from runtime_sources import build_openvpn, OVPN_VERSION, OVPN_URL, OVPN_SHA

ROOT = Path(__file__).resolve().parents[2]
# Component version (native/component-version) for the runtime prefix and manifest appVersion.
VERSION = component_version()
PREFIX = Path(tool("runtime")) / VERSION
SWAN_VERSION = "6.1.0"
SWAN_URL = f"https://download.strongswan.org/strongswan-{SWAN_VERSION}.tar.bz2"
SWAN_SHA = "fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4"
PKGCONF_VERSION = "3.0.10"
PKGCONF_SHA = "9371b2f6372da574d4c6dc96fe9b1463037bcf6afcb6671c1555afde7b17e2de"
MACH_MAGICS = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}
SWAN_BACKEND = "kernel-libipsec"
# Exact order matters; the admission and the manifest require this set.
SWAN_PATCHES = [
    ROOT / "scripts/macos/patches/charon-private-pid.patch",
    ROOT / "scripts/macos/patches/strongswan-utun-framing.patch",
    ROOT / "scripts/macos/patches/strongswan-libipsec-no-routes.patch",
    ROOT / "scripts/macos/patches/charon-parent-eof.patch",
    ROOT / "scripts/macos/patches/strongswan-retain-utun.patch",
    ROOT / "scripts/macos/patches/strongswan-protected-udp.patch",
]
FORTI_PATCH = ROOT / "scripts/macos/patches/openfortivpn-no-routes.patch"
TRANSPORT_PATCH = ROOT / "scripts/macos/patches/openfortivpn-bound-transport.patch"
SUPERVISOR_PATCH = ROOT / "scripts/macos/patches/openfortivpn-ppp-supervisor.patch"
SPLIT_PATCH = ROOT / "scripts/macos/patches/openfortivpn-split-routes.patch"
DNS_PATCH = ROOT / "scripts/macos/patches/openfortivpn-split-dns.patch"
LOGIN_PATCH = ROOT / "scripts/macos/patches/openfortivpn-login-failure.patch"


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def capture(args):
    return subprocess.check_output([str(arg) for arg in args], text=True).strip()


def expected_swan_patches():
    return {patch.name: digest(patch) for patch in SWAN_PATCHES}


def verify_backend(binary):
    """Prove the compiled backend from symbols, not from configure or metadata."""
    names = {line.split()[-1] for line in capture(["/usr/bin/nm", "-gU", binary]).splitlines() if line.strip()}
    if not any("_kernel_libipsec_" in name for name in names):
        raise RuntimeError("charon does not contain the kernel-libipsec backend")
    if any("_kernel_pfkey" in name for name in names):
        raise RuntimeError("charon still contains the kernel-pfkey backend")
    if not any("_kernel_pfroute_" in name for name in names):
        raise RuntimeError("charon lost the kernel-pfroute backend")


def run(args, cwd, env, log):
    print("Running", Path(str(args[0])).name, flush=True)
    with log.open("ab") as output:
        result = subprocess.run([str(arg) for arg in args], cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"Build failed; see {log.relative_to(ROOT)}")


def is_macho(path):
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        return handle.read(4) in MACH_MAGICS


def local_pkgconf(cache, jobs):
    prefix = ROOT / "target/build-tools"
    executable = prefix / "bin/pkgconf"
    if executable.is_file() and capture([executable, "--version"]) == PKGCONF_VERSION:
        return executable
    archive = cache / f"pkgconf-{PKGCONF_VERSION}.tar.xz"
    if not archive.exists():
        data = download(f"https://distfiles.ariadne.space/pkgconf/pkgconf-{PKGCONF_VERSION}.tar.xz", 20_000_001)
        if len(data) > 20_000_000 or hashlib.sha256(data).hexdigest() != PKGCONF_SHA:
            raise RuntimeError("pkgconf source digest mismatch")
        archive.write_bytes(data)
    if digest(archive) != PKGCONF_SHA:
        raise RuntimeError("pkgconf source digest mismatch")
    source = cache / f"pkgconf-{PKGCONF_VERSION}"
    if not source.exists():
        with tarfile.open(archive) as package:
            package.extractall(cache, filter="data")
    build = ROOT / "target/runtime-build/pkgconf"
    build.mkdir(parents=True, exist_ok=True)
    log = ROOT / "target/runtime-build/pkgconf.log"
    run([source / "configure", f"--prefix={prefix}", "--disable-shared", "--enable-static"], build, os.environ.copy(), log)
    run(["/usr/bin/make", f"-j{jobs}"], build, os.environ.copy(), log)
    run(["/usr/bin/make", "install"], build, os.environ.copy(), log)
    return executable


def dependencies(path):
    lines = capture(["/usr/bin/otool", "-L", path]).splitlines()[1:]
    result = [line.strip().split(" (compatibility version", 1)[0] for line in lines if line.startswith("\t")]
    if path.suffix == ".dylib":
        own_id = capture(["/usr/bin/otool", "-D", path]).splitlines()[1:]
        result = [name for name in result if name not in own_id]
    return result


def remove_rpaths(path):
    lines = capture(["/usr/bin/otool", "-l", path]).splitlines()
    for index, line in enumerate(lines):
        if line.strip() == "cmd LC_RPATH":
            for detail in lines[index + 1:index + 4]:
                if detail.strip().startswith("path "):
                    value = detail.strip()[5:].split(" (offset ", 1)[0]
                    subprocess.run(["/usr/bin/install_name_tool", "-delete_rpath", value, str(path)], check=True, capture_output=True)
                    break


def minimum_macos(path):
    command = ""
    versions = []
    for line in capture(["/usr/bin/otool", "-l", path]).splitlines():
        line = line.strip()
        if line.startswith("cmd "):
            command = line[4:]
        if (command == "LC_BUILD_VERSION" and line.startswith("minos ")) or (command == "LC_VERSION_MIN_MACOSX" and line.startswith("version ")):
            versions.append(tuple(int(part) for part in line.split()[1].split(".")))
    if not versions:
        raise RuntimeError(f"Missing macOS deployment metadata: {path.name}")
    return max(versions)


IDENTITY_PATTERN = re.compile(r"^Developer ID Application.*\(([A-Z0-9]{10})\)$")


def developer_id_team(identity):
    """Extract the team from a full Developer ID Application selector.

    Partial selectors (no team parentheses, short/lowercase teams, another
    certificate class) are refused: the team goes into the designated
    requirement that must match every Mach-O of the same publisher."""
    match = IDENTITY_PATTERN.match(identity or "")
    if not match:
        raise RuntimeError("--app-identity must be a Developer ID Application selector ending with a 10-character uppercase team identifier")
    return match.group(1)


def verify_developer_id(binary, team):
    """One Mach-O against the Developer ID Application designated requirement.

    codesign treats a bare -R argument as a path, so the literal requirement
    is passed attached with '='."""
    requirement = ("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
                   "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "
                   f'and certificate leaf[subject.OU] = "{team}"')
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", f"-R={requirement}", str(binary)], check=True, capture_output=True)


def sign_runtime_binary(path, identity):
    """Sign one Mach-O in place before any manifest digest sees it.

    Without a distribution identity this keeps the current development ad-hoc
    signature. With one, the public Developer ID Application selector signs the
    binary in distribution mode: hardened runtime plus secure timestamp."""
    command = ["/usr/bin/codesign", "--force", "--sign", identity if identity else "-"]
    if identity:
        command += ["--options", "runtime", "--timestamp"]
    subprocess.run(command + [str(path)], check=True, capture_output=True)


def private_libraries(payload):
    """Relocate every non-system dylib to the final root-owned runtime prefix."""
    queue = [path for path in payload.rglob("*") if is_macho(path)]
    visited = set()
    original_hashes = {}
    while queue:
        path = queue.pop(0)
        if path in visited:
            continue
        visited.add(path)
        for dependency in dependencies(path):
            if ".." in Path(dependency).parts:
                raise RuntimeError("Dependency install name contains traversal")
            if dependency.startswith(("/usr/lib/", "/System/Library/")):
                continue
            if dependency.startswith(str(PREFIX) + "/"):
                target = payload / Path(dependency).relative_to(PREFIX)
                if not target.is_file():
                    raise RuntimeError(f"Missing private dependency: {dependency}")
                continue
            if dependency.startswith("@"):
                raise RuntimeError(f"Unresolved relative install name: {dependency}")
            source = Path(dependency).resolve(strict=True)
            target = payload / "lib" / source.name
            target.parent.mkdir(parents=True, exist_ok=True)
            source_digest = digest(source)
            if target.exists() and original_hashes.get(target, digest(target)) != source_digest:
                raise RuntimeError(f"Dependency filename collision: {source.name}")
            if not target.exists():
                shutil.copy2(source, target)
                original_hashes[target] = source_digest
                queue.append(target)
            destination = str(PREFIX / target.relative_to(payload))
            subprocess.run(["/usr/bin/install_name_tool", "-change", dependency, destination, str(path)], check=True, capture_output=True)
        if path.suffix == ".dylib":
            subprocess.run(["/usr/bin/install_name_tool", "-id", str(PREFIX / path.relative_to(payload)), str(path)], check=True, capture_output=True)
    for path in visited:
        # All dependency install names are now absolute, so no mutable fallback
        # search path is needed by these C executables/libraries.
        remove_rpaths(path)
        # Signatures must be refreshed after rewriting Mach-O load commands
        # on Apple Silicon. Always ad hoc here: the staging --version probe
        # needs DYLD_LIBRARY_PATH, which hardened signatures drop. Distribution
        # mode re-signs hardened later, before the final manifest rewrite.
        sign_runtime_binary(path, None)
        path.chmod(0o555)
        for dependency in dependencies(path):
            if not dependency.startswith(("/usr/lib/", "/System/Library/", str(PREFIX) + "/")):
                raise RuntimeError("Runtime still references a mutable library prefix")


def verify_runtime(root, run_probes=True, team=None):
    """Check inventory, hashes and signatures; execute clients only when probed.

    run_probes=False is the signed-distribution pass: hardened clients drop
    DYLD_LIBRARY_PATH, so their behavioral check already ran in staging while
    signatures were ad hoc. team additionally requires every Mach-O to satisfy
    the Developer ID Application designated requirement."""
    if root.is_symlink():
        raise RuntimeError("Runtime directory must not be a symlink")
    manifest = json.loads((root / "manifest.json").read_text())
    if manifest["format"] != 1 or manifest["appVersion"] != VERSION or manifest["prefix"] != str(PREFIX):
        raise RuntimeError("Runtime manifest does not match the component version")
    if manifest["strongswan"].get("backend") != SWAN_BACKEND:
        raise RuntimeError("Runtime manifest does not declare the kernel-libipsec backend")
    if manifest["strongswan"]["patches"] != expected_swan_patches():
        raise RuntimeError("Runtime does not include the exact strongSwan patch set")
    if manifest["openfortivpn"]["patches"] != {patch.name: digest(patch) for patch in [FORTI_PATCH, TRANSPORT_PATCH, SUPERVISOR_PATCH, SPLIT_PATCH, DNS_PATCH, LOGIN_PATCH]}:
        raise RuntimeError("Runtime does not include the expected Fortinet isolation patches")
    if manifest.get("openvpn") != {"version": OVPN_VERSION, "source": OVPN_URL, "sha256": OVPN_SHA}:
        raise RuntimeError("Runtime does not include the pinned OpenVPN source")
    if any(path.is_symlink() for path in root.rglob("*")):
        raise RuntimeError("Runtime may not contain symlinks")
    actual = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
    if actual != set(manifest["files"]) | {"manifest.json"}:
        raise RuntimeError("Runtime contains missing or unlisted files")
    for name, expected in manifest["files"].items():
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or str(path) != name:
            raise RuntimeError("Non-canonical manifest path")
        if digest(root / name) != expected:
            raise RuntimeError(f"Runtime hash mismatch: {name}")
    if "bin/openvpn" not in manifest["files"]:
        raise RuntimeError("Runtime is missing bin/openvpn")
    machos = [path for path in root.rglob("*") if is_macho(path)]
    # Every client must go through the Mach-O dependency, minimum-version and
    # strict signature checks below before any of them is executed for --version.
    not_macho = [f"bin/{program}" for program in ("charon", "openfortivpn", "openvpn") if root / "bin" / program not in machos]
    if not_macho:
        raise RuntimeError(f"Runtime clients are not Mach-O executables: {', '.join(not_macho)}")
    minimum =".".join(map(str, max(minimum_macos(path) for path in machos)))
    if manifest["minimumMacOS"] != minimum:
        raise RuntimeError("Incorrect minimum macOS metadata")
    for path in machos:
        for dependency in dependencies(path):
            if ".." in Path(dependency).parts or not dependency.startswith(("/usr/lib/", "/System/Library/", str(PREFIX) + "/")):
                raise RuntimeError("Runtime still has an external mutable dependency")
            if dependency.startswith(str(PREFIX) + "/") and str(Path(dependency).relative_to(PREFIX)) not in manifest["files"]:
                raise RuntimeError("Private dependency is not included in the manifest")
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(path)], check=True, capture_output=True)
        if team:
            verify_developer_id(path, team)
    if str(PREFIX / "run/charon.pid").encode() not in (root / "bin/charon").read_bytes():
        raise RuntimeError("charon does not use its private PID directory")
    if b"charon.vpnt_pid_file" not in (root / "bin/charon").read_bytes():
        raise RuntimeError("charon does not support a private PID per profile")
    if b"charon.vpnt_parent_eof" not in (root / "bin/charon").read_bytes():
        raise RuntimeError("charon does not support the private parent EOF capability")
    if b".plugins.socket-default.vpnt_protect_transport" not in (root / "bin/charon").read_bytes():
        raise RuntimeError("charon does not contain the private protected UDP transport setting")
    if b".plugins.kernel-libipsec.vpnt_retain_utun" not in (root / "bin/charon").read_bytes():
        raise RuntimeError("charon does not support private TUN retention")
    verify_backend(root / "bin/charon")
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(root / "certs/ca-bundle.pem")
    if not run_probes:
        # The signed pass re-checked inventory, hashes and the Developer ID
        # chain above; running the hardened clients here would need
        # DYLD_LIBRARY_PATH, which the hardened runtime strips.
        print(f"Verified {len(manifest['files'])} runtime files; minimum macOS {minimum}; Developer ID signatures re-verified without execution", flush=True)
        return
    # Test actual loading in the staging directory. These overrides are for this
    # unprivileged --version check; installed clients use their fixed private paths.
    temporary_parent = ROOT / "target/runtime-build"
    temporary_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vpnt-version-", dir=temporary_parent) as temporary:
        configuration = Path(temporary) / "strongswan.conf"
        configuration.write_text("charon {\n  load_modular = no\n}\n")
        configuration.chmod(0o600)
        env = {key: value for key, value in os.environ.items() if not key.startswith(("DYLD_", "LD_"))}
        env.update(DYLD_LIBRARY_PATH=str(root / "lib"), STRONGSWAN_CONF=str(configuration), OPENSSL_CONF="/dev/null", OPENSSL_MODULES=str(root / "lib/ossl-modules"))
        for program, expected in [("charon", f"strongSwan {SWAN_VERSION}"), ("openfortivpn", FORTI_VERSION), ("openvpn", f"OpenVPN {OVPN_VERSION}")]:
            arguments = [str(root / "bin" / program)]
            if program == "openfortivpn":
                # Parse the driver's fixed options in the real client, then
                # exit via --version before config, credentials or networking.
                arguments += ["--config=/dev/null", "--no-routes", "--no-dns", "--pppd-no-peerdns", "--pppd-accept-remote=0", "--persistent=0", "--username=fixture", f"--pinentry={tool('pinentry')}", f"--ca-file={PREFIX}/certs/ca-bundle.pem", "--ifname=lo0", "--vpnt-ifindex=1", "--vpnt-gateway-ip=127.0.0.1", "--trusted-cert=" + "a1" * 32]
            result = subprocess.run(arguments + ["--version"], env=env, cwd=temporary, capture_output=True, text=True, timeout=10)
            if result.returncode or (not result.stdout.startswith(expected + " ") if program == "openvpn" else result.stdout.strip() != expected):
                raise RuntimeError(f"Private {program} startup/version check failed")
        # Invalid metadata must fail during parsing, before --version can exit
        # successfully. No invocation proceeds to config loading or networking.
        for option, diagnostic, values in [
            ("vpnt-ifindex", "Invalid vpnt interface index", ["", "0", "-1", "+1", " 1", "1x", "4294967296"]),
            ("vpnt-gateway-ip", "Invalid vpnt gateway address", ["", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "fixture.invalid"]),
        ]:
            for value in values:
                result = subprocess.run([str(root / "bin/openfortivpn"), f"--{option}={value}", "--version"], env=env, cwd=temporary, capture_output=True, text=True, timeout=10)
                if result.returncode != 1 or diagnostic not in result.stdout + result.stderr:
                    raise RuntimeError(f"Private openfortivpn did not reject invalid {option} during parsing")
    print(f"Verified {len(manifest['files'])} runtime files; minimum macOS {minimum}; versions OK", flush=True)


def runtime_manifest(payload, minimum):
    """Hash every payload file exactly as it sits after signing and patching.

    This runs after private_libraries has signed each Mach-O, so no binary can
    be signed later without breaking the recorded digest in verify_runtime."""
    files = {str(path.relative_to(payload)): digest(path) for path in sorted(payload.rglob("*")) if path.is_file()}
    return {
        "format": 1,
        "appVersion": VERSION,
        "prefix": str(PREFIX),
        "minimumMacOS": ".".join(map(str, minimum)),
        "strongswan": {
            "version": SWAN_VERSION,
            "source": SWAN_URL,
            "sha256": SWAN_SHA,
            "backend": SWAN_BACKEND,
            "pidDirectory": str(PREFIX / "run"),
            "patches": expected_swan_patches(),
        },
        "openfortivpn": {
            "version": FORTI_VERSION,
            "source": FORTI_URL,
            "sha256": FORTI_SHA,
            "patches": {patch.name: digest(patch) for patch in [FORTI_PATCH, TRANSPORT_PATCH, SUPERVISOR_PATCH, SPLIT_PATCH, DNS_PATCH, LOGIN_PATCH]},
        },
        "openvpn": {"version": OVPN_VERSION, "source": OVPN_URL, "sha256": OVPN_SHA},
        "files": files,
    }


def finalize_signed_runtime(payload, identity):
    """Distribution staging order: probe first, harden second, rehash third.

    The behavioral --version probe needs the ad-hoc staging signature because
    the hardened runtime strips DYLD_LIBRARY_PATH. After the probe every
    Mach-O is signed for distribution with a secure timestamp, the manifest is
    recomputed over the final bytes (never including manifest.json itself) and
    the result is re-verified without executing the hardened clients. The
    caller publishes only after this returns, so a failed signature or digest
    never replaces the previous version."""
    team = developer_id_team(identity)
    verify_runtime(payload, run_probes=True)
    for path in sorted(payload.rglob("*")):
        if is_macho(path):
            sign_runtime_binary(path, identity)
    manifest_path = payload / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["files"] = {str(path.relative_to(payload)): digest(path) for path in sorted(payload.rglob("*")) if path.is_file() and path != manifest_path}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    verify_runtime(payload, run_probes=False, team=team)


def publish_runtime(payload):
    destination = ROOT / "target/vpnt-runtime"
    if destination.exists():
        old = destination / "manifest.json"
        if not old.is_file() or json.loads(old.read_text()).get("format") != 1:
            raise RuntimeError("Refusing to replace an unrecognized runtime directory")
        shutil.rmtree(destination)
    shutil.move(str(payload), destination)
    return destination


def publish_signed_runtime(payload, minimum, identity):
    manifest = runtime_manifest(payload, minimum)
    (payload / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    if identity:
        finalize_signed_runtime(payload, identity)
    return publish_runtime(payload)


CONFIGURE_STARTED = ".vpnt-configure-started.json"


def _configure_started(path):
    """True only for the exact in-progress sentinel shape this script writes."""
    try:
        document = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    return (
        isinstance(document, dict)
        and set(document) == {"format", "signature"}
        and type(document["format"]) is int
        and document["format"] == 1
        and isinstance(document["signature"], str)
    )


def configure_build(build, signature, configure, env, log, run):
    """Reuse a completed configure or safely reconfigure an interrupted one.

    The final marker is written only after configure succeeds; the started
    sentinel is written before it, so a failed or interrupted configure is
    recognized as this script's own tree and retried on the next invocation.
    An unrecognized nonempty directory and a symlinked/non-directory path are
    preserved, never deleted.
    """
    marker = build / ".vpnt-build.json"
    started = build / CONFIGURE_STARTED
    if build.is_symlink() or (build.exists() and not build.is_dir()):
        raise RuntimeError("Refusing to replace a non-directory strongSwan build path")
    stale = marker.read_text() != signature if marker.is_file() else True
    if stale and build.exists():
        # Generated plugin_constructors.c is backend-specific; a build tree from
        # another backend or patch set must never be reused.
        recognized = (
            (build / ".vpnt-configure.json").is_file()
            or marker.is_file()
            or _configure_started(started)
        )
        if not recognized and any(build.iterdir()):
            raise RuntimeError("Refusing to replace unrecognized strongSwan build directory")
        shutil.rmtree(build)
    build.mkdir(parents=True, exist_ok=True)
    if not stale:
        started.unlink(missing_ok=True)
        return
    started.write_text(json.dumps({"format": 1, "signature": signature}, sort_keys=True))
    run(configure, build, env, log)
    marker.write_text(signature)
    started.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--app-identity", help="Public Developer ID Application selector (never a secret) ending with a 10-character uppercase team; distribution mode requires VPNT_CHANNEL=prd. A build signs hardened only after the staging --version probe ran against the ad-hoc runtime, then rehashes the manifest over the signed bytes. With --verify-only the identity only supplies the team: the signed runtime is re-verified by hash, inventory and Developer ID requirement WITHOUT running the hardened clients (they strip DYLD_LIBRARY_PATH); --verify-only without the flag keeps the development pipeline, which runs the ad-hoc staging probes.")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 32:
        parser.error("jobs must be between 1 and 32")
    if os.uname().sysname != "Darwin":
        parser.error("This runtime is built on macOS.")
    if args.app_identity is not None:
        if CHANNEL != "prd":
            parser.error("--app-identity is only valid with VPNT_CHANNEL=prd")
        if not IDENTITY_PATTERN.match(args.app_identity):
            parser.error("--app-identity must be a Developer ID Application selector ending with a 10-character uppercase team identifier")
    if args.verify_only:
        if args.app_identity:
            verify_runtime(ROOT / "target/vpnt-runtime", run_probes=False, team=developer_id_team(args.app_identity))
        else:
            verify_runtime(ROOT / "target/vpnt-runtime")
        return
    openssl = Path(capture(["brew", "--prefix", "openssl@4"]))
    cache = ROOT / "target/runtime-sources"
    cache.mkdir(parents=True, exist_ok=True)
    pkgconf = local_pkgconf(cache, args.jobs)
    forti, forti_source = build_fortinet(ROOT, cache, openssl, pkgconf, args.jobs, run, PREFIX)
    openvpn, openvpn_source, lzo_source, lz4_source = build_openvpn(ROOT, cache, openssl, pkgconf, args.jobs, run, PREFIX)
    archive = cache / f"strongswan-{SWAN_VERSION}.tar.bz2"
    if not archive.exists():
        print("Downloading verified strongSwan source", flush=True)
        data = download(SWAN_URL, 80_000_001)
        if len(data) > 80_000_000 or hashlib.sha256(data).hexdigest() != SWAN_SHA:
            raise RuntimeError("strongSwan source digest mismatch")
        archive.write_bytes(data)
    if digest(archive) != SWAN_SHA:
        raise RuntimeError("strongSwan source digest mismatch")
    source = cache / f"strongswan-{SWAN_VERSION}"
    # Restore all sources from the verified archive on every build; an old
    # extracted cache must not silently supply changed source to the root runtime.
    with tempfile.TemporaryDirectory(prefix="vpnt-swan-", dir=cache) as temporary:
        with tarfile.open(archive) as package:
            package.extractall(temporary, filter="data")
        if source.exists():
            if source.is_symlink() or not (source / "src/charon/charon.c").is_file():
                raise RuntimeError("Refusing to replace unrecognized source directory")
            shutil.rmtree(source)
        shutil.move(str(Path(temporary) / source.name), source)
    build = ROOT / "target/runtime-build/strongswan"
    build.mkdir(parents=True, exist_ok=True)
    log = ROOT / "target/runtime-build/strongswan.log"
    for patch in SWAN_PATCHES:
        run(["/usr/bin/patch", "-t", "-p1", "--fuzz=0", "-i", patch], source, os.environ.copy(), log)
    env = {key: value for key, value in os.environ.items() if not key.startswith(("DYLD_", "LD_"))}
    env.update(CPPFLAGS=f"-I{openssl}/include", LDFLAGS=f"-L{openssl}/lib -Wl,-headerpad_max_install_names", PKG_CONFIG=str(pkgconf), PKG_CONFIG_PATH=str(openssl / "lib/pkgconfig"))
    configure = [
        source / "configure",
        f"--prefix={PREFIX}",
        f"--with-piddir={PREFIX}/run",
        "--disable-defaults",
        "--disable-shared",
        "--enable-static",
        "--enable-monolithic",
        "--enable-charon",
        "--enable-ikev2",
        "--enable-vici",
        "--enable-libipsec",
        "--enable-kernel-libipsec",
        "--disable-kernel-pfkey",
        "--enable-kernel-pfroute",
        "--enable-socket-default",
        "--enable-eap-identity",
        "--enable-eap-mschapv2",
        "--enable-openssl",
        "--enable-nonce",
        "--enable-kdf",
        "--enable-random",
        "--enable-aes",
        "--enable-des",
        "--enable-md4",
        "--enable-sha1",
        "--enable-sha2",
        "--enable-hmac",
    ]
    signature = json.dumps(
        {
            "configure": [str(value) for value in configure],
            "openssl": str(openssl),
            "ldflags": env["LDFLAGS"],
            "backend": SWAN_BACKEND,
            "patches": expected_swan_patches(),
        },
        sort_keys=True,
    )
    configure_build(build, signature, configure, env, log, run)
    run(["/usr/bin/make", f"-j{args.jobs}"], build, env, log)
    staging_parent = ROOT / "target/runtime-build"
    with tempfile.TemporaryDirectory(prefix="vpnt-stage-", dir=staging_parent) as temporary:
        temporary = Path(temporary)
        run(["/usr/bin/make", "install", f"DESTDIR={temporary / 'install'}"], build, env, log)
        installed = temporary / "install" / str(PREFIX).lstrip("/")
        payload = temporary / "payload"
        (payload / "bin").mkdir(parents=True)
        shutil.copy2(installed / "libexec/ipsec/charon", payload / "bin/charon")
        shutil.copy2(forti, payload / "bin/openfortivpn")
        shutil.copy2(openvpn, payload / "bin/openvpn")
        # Only public system roots, never the user's login/custom keychains or
        # a CA path under a user-writable package-manager prefix.
        certificates = payload / "certs/ca-bundle.pem"
        certificates.parent.mkdir()
        public_roots = subprocess.check_output([
            "/usr/bin/security", "find-certificate", "-a", "-p",
            "/System/Library/Keychains/SystemRootCertificates.keychain",
        ])
        if b"-----BEGIN CERTIFICATE-----" not in public_roots:
            raise RuntimeError("No public system roots exported; Security.framework access may be restricted")
        certificates.write_bytes(public_roots)
        certificates.chmod(0o444)
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(certificates)
        providers = openssl / "lib/ossl-modules"
        if providers.is_dir():
            for provider in providers.glob("*.dylib"):
                destination = payload / "lib/ossl-modules" / provider.name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(provider, destination)
        private_libraries(payload)
        minimum = max(minimum_macos(path) for path in payload.rglob("*") if is_macho(path))
        licenses = payload / "licenses"
        licenses.mkdir()
        shutil.copy2(source / "COPYING", licenses / "strongswan.txt")
        shutil.copy2(forti_source / "LICENSE", licenses / "openfortivpn.txt")
        shutil.copy2(forti_source / "LICENSE.OpenSSL", licenses / "openfortivpn-openssl-exception.txt")
        shutil.copy2(openvpn_source / "COPYING", licenses / "openvpn.txt")
        shutil.copy2(openvpn_source / "COPYRIGHT.GPL", licenses / "openvpn-gpl.txt")
        shutil.copy2(lzo_source / "COPYING", licenses / "lzo.txt")
        shutil.copy2(lz4_source / "lib/LICENSE", licenses / "lz4.txt")
        openssl_license = openssl / "LICENSE.txt"
        if not openssl_license.is_file():
            raise RuntimeError("OpenSSL license missing")
        shutil.copy2(openssl_license, licenses / "openssl.txt")
        destination = publish_signed_runtime(payload, minimum, args.app_identity)
    print(f"Prepared {destination.relative_to(ROOT)}; no installation performed", flush=True)
    if not args.app_identity:
        # Development flow keeps the original final verification, including
        # the --version probes; the signed flow probed in staging before
        # hardening and cannot re-run the hardened clients here.
        verify_runtime(destination)


if __name__ == "__main__":
    main()
