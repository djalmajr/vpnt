use super::*;
use crate::helper::{paths, runtime::Runtime};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
/// Darwin's `sun_path` holds 104 bytes, and `render_with` refuses a socket
/// path of that length or more with `Error::Invalid`.
const SUN_PATH: usize = 104;
/// The producer socket sits at `<fixture>/ipsec/<32 hex lease id>/v`.
const SOCKET_TAIL: usize = "/ipsec/".len() + 32 + "/v".len();
fn socket_len(base: &std::path::Path, name: &str) -> usize {
    base.as_os_str().len() + 1 + name.len() + SOCKET_TAIL
}
/// The deepest ancestor of `root`, `root` included, whose fixture socket fits
/// `sun_path`. Only directories owned by this user and not writable by group
/// or others qualify, as `Runtime::inspect` requires of every ancestor. A
/// worktree under `.worktrees/` is often too deep; its main checkout or a
/// parent is not. Without a fitting ancestor, `root` keeps the old behavior.
fn fitting_base(root: &std::path::Path, name: &str) -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: UID query has no memory preconditions.
    let uid = unsafe { libc::geteuid() };
    root.ancestors()
        .take_while(|p| {
            fs::symlink_metadata(p)
                .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o022 == 0)
        })
        .find(|p| socket_len(p, name) < SUN_PATH)
        .unwrap_or(root)
        .to_owned()
}
pub(in crate::connection::ipsec::producer) struct Fixture {
    pub directory: PathBuf,
    pub controller: ControllerLock,
    root: PathBuf,
}
impl Fixture {
    pub fn new() -> Self {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // Copies used by mutation runners stay below the original project.
        let root = manifest
            .ancestors()
            .find(|p| p.join(".git").exists())
            .unwrap_or(&manifest)
            .to_owned();
        let name = format!(
            ".vpnt-{:x} {:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let directory = fitting_base(&root, &name).join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        fs::write(directory.join(".controller.lock"), b"").unwrap();
        fs::set_permissions(
            directory.join(".controller.lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        // SAFETY: UID query has no memory preconditions.
        let uid = unsafe { libc::geteuid() };
        let controller = ControllerLock::fixture(&directory, uid).unwrap();
        let fixture = Self {
            directory,
            controller,
            root: manifest,
        };
        fixture.runtime();
        fixture
    }
    fn runtime(&self) {
        let path = self.directory.join("r");
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("bin")).unwrap();
        fs::create_dir(path.join("certs")).unwrap();
        let result = Command::new("/usr/bin/cc")
            .arg("-mmacosx-version-min=13.0")
            .arg(format!(
                "-DRUNTIME_PREFIX=\"{}\"",
                paths::runtime_directory().display()
            ))
            .arg(self.root.join("tests/fixtures/ipsec_producer.c"))
            .arg("-o")
            .arg(path.join("bin/charon"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "fixture compile: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        fs::copy(path.join("bin/charon"), path.join("bin/openfortivpn")).unwrap();
        fs::copy(path.join("bin/charon"), path.join("bin/openvpn")).unwrap();
        fs::write(path.join("certs/ca-bundle.pem"), b"fictional public CA").unwrap();
        let mut files = serde_json::Map::new();
        for name in [
            "bin/charon",
            "bin/openfortivpn",
            "bin/openvpn",
            "certs/ca-bundle.pem",
        ] {
            fs::set_permissions(path.join(name), fs::Permissions::from_mode(0o555)).unwrap();
            files.insert(
                name.into(),
                format!("{:x}", Sha256::digest(fs::read(path.join(name)).unwrap())).into(),
            );
        }
        let hashes = |names: &[&str]| {
            names
                .iter()
                .map(|name| {
                    (
                        (*name).to_string(),
                        format!(
                            "{:x}",
                            Sha256::digest(
                                fs::read(self.root.join("scripts/macos/patches").join(name))
                                    .unwrap()
                            )
                        ),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let data = serde_json::json!({"format":1,"appVersion":crate::identifiers::COMPONENT_VERSION,"prefix":paths::runtime_directory(),"minimumMacOS":"13.0",
            "strongswan":{"version":"6.1.0","source":"fixture","sha256":"fixture","backend":"kernel-libipsec","pidDirectory":paths::runtime_directory().join("run"),"patches":hashes(&["charon-private-pid.patch","strongswan-utun-framing.patch","strongswan-libipsec-no-routes.patch","charon-parent-eof.patch","strongswan-retain-utun.patch","strongswan-protected-udp.patch"])},
            "openfortivpn":{"version":"1.24.1","source":"fixture","sha256":"c40d33acd97b89c2e943bfd839c19b69e5a7a5997052e2fc9a595602745c0465","patches":hashes(&["openfortivpn-no-routes.patch","openfortivpn-bound-transport.patch","openfortivpn-ppp-supervisor.patch","openfortivpn-split-routes.patch","openfortivpn-split-dns.patch","openfortivpn-login-failure.patch"])},"openvpn":{"version":"2.7.9","source":"https://github.com/OpenVPN/openvpn/releases/download/v2.7.9/openvpn-2.7.9.tar.gz","sha256":"c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1"},"files":files});
        fs::write(
            path.join("manifest.json"),
            serde_json::to_vec(&data).unwrap(),
        )
        .unwrap();
    }
    pub fn context(&self) -> Arc<NativeContext<'_>> {
        // SAFETY: UID query has no memory preconditions.
        NativeContext::using(
            &self.controller,
            Runtime::inspect(self.directory.join("r"), unsafe { libc::geteuid() }).unwrap(),
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
#[test]
fn fixture_socket_path_fits_darwin_sun_path_from_any_checkout() {
    let fixture = Fixture::new();
    let socket = fixture
        .directory
        .join("ipsec")
        .join("0".repeat(32))
        .join("v");
    assert!(
        socket.as_os_str().len() < SUN_PATH,
        "{} has {} bytes",
        socket.display(),
        socket.as_os_str().len()
    );
}
#[test]
fn fitting_base_climbs_only_through_trusted_directories() {
    let name = ".vpnt-ffffffff ff";
    let fixture = Fixture::new();
    // A chain under the fixture whose leaf is too deep for the socket.
    let deep = fixture.directory.join("d".repeat(48)).join("e".repeat(48));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&deep)
        .unwrap();
    assert!(socket_len(&deep, name) >= SUN_PATH);
    let base = fitting_base(&deep, name);
    assert!(deep.starts_with(&base) && base != deep);
    assert!(socket_len(&base, name) < SUN_PATH);
    // The deepest fitting ancestor wins, not the shortest one.
    let child = deep.ancestors().take_while(|p| *p != base).last().unwrap();
    assert!(socket_len(child, name) >= SUN_PATH);
    // A group-writable directory on the way stops the climb, and the
    // original path is kept rather than an untrusted shortcut.
    let middle = fixture.directory.join("d".repeat(48));
    fs::set_permissions(&middle, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(fitting_base(&deep, name), deep);
}
