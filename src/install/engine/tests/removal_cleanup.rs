use super::super::*;
use super::*;
use crate::connection::fence::{self, Fence, Interface, Kind, ProcessIdentity};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::time::{Duration, Instant};

const PROTECTED: &str = "vpnt-ovpn-234-1a-0";
const OTHER_SESSION: &str = "vpnt-ovpn-234-1a-1";
const ORPHAN: &str = "vpnt-ovpn-234-1a-9";

fn current_boot() -> String {
    crate::connection::macos::boot::boot_session().expect("current boot session")
}

fn other_boot(current: &str) -> String {
    let mut value = current.to_owned();
    let last = value.pop().expect("boot session has a last digit");
    value.push(if last == '1' { '2' } else { '1' });
    value
}

fn fence_for(uid: u32, profile: &str, generation: u64, kind: Kind) -> Fence {
    Fence {
        version: 1,
        uid,
        profile: profile.into(),
        generation,
        kind,
        reason: "fixture".into(),
        incomplete: false,
        written_unix_ms: 1,
        boot_session: None,
        service_id: None,
        dns_key: None,
        session_dir: None,
        processes: Vec::new(),
        interface: None,
        sink: None,
        retired: Vec::new(),
        routes: Vec::new(),
    }
}

fn write_fence(f: &Fixture, item: Fence) {
    fence::write(&f.executor.tree.state, f.executor.tree.owner, &item).unwrap();
}

fn fence_path(f: &Fixture, uid: u32, profile: &str, generation: u64) -> PathBuf {
    f.executor
        .tree
        .state
        .join("fences")
        .join(uid.to_string())
        .join(format!("{profile}-{generation}.json"))
}

fn dir700(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn ovpn_base(f: &Fixture) -> PathBuf {
    let base = f.executor.tree.state.join("ovpn");
    if !base.exists() {
        dir700(&base);
    }
    base
}

fn session(f: &Fixture, name: &str) -> PathBuf {
    let directory = ovpn_base(f).join(name);
    dir700(&directory);
    fs::write(directory.join("config"), b"fixture").unwrap();
    directory
}

fn ovpn_fence(
    uid: u32,
    profile: &str,
    name: &str,
    boot: String,
    processes: Vec<ProcessIdentity>,
) -> Fence {
    let mut item = fence_for(uid, profile, 1, Kind::Ovpn);
    item.incomplete = true;
    item.boot_session = Some(boot);
    item.session_dir = Some(
        crate::helper::paths::ovpn_sessions_directory()
            .join(name)
            .to_str()
            .unwrap()
            .into(),
    );
    item.processes = processes;
    item.interface = Some(Interface {
        name: "utun12".into(),
        index: 12,
    });
    item
}

fn recorded_process() -> ProcessIdentity {
    ProcessIdentity {
        pid: 123,
        start_sec: 1,
        start_usec: 2,
        program: "/fixture/runtime/bin/openvpn".into(),
    }
}

#[test]
fn removal_cleans_only_the_removed_uids_proven_fences_and_orphans() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601, 602]);
    let current = current_boot();
    let mut removed_ssl = fence_for(601, "ssl", 1, Kind::Ssl);
    removed_ssl.boot_session = Some(current.clone());
    write_fence(&f, removed_ssl);
    let mut other_ssl = fence_for(602, "ssl", 1, Kind::Ssl);
    other_ssl.boot_session = Some(current.clone());
    write_fence(&f, other_ssl);
    write_fence(
        &f,
        ovpn_fence(
            601,
            "ovpn-fixture",
            PROTECTED,
            other_boot(&current),
            vec![recorded_process()],
        ),
    );
    write_fence(
        &f,
        ovpn_fence(
            602,
            "ovpn-fixture",
            OTHER_SESSION,
            other_boot(&current),
            vec![recorded_process()],
        ),
    );
    let protected = session(&f, PROTECTED);
    let other = session(&f, OTHER_SESSION);
    let orphan = session(&f, ORPHAN);
    // Only the removed uid gets a stale temporary here: a temporary left
    // under another uid makes the global session inventory unreadable, so
    // the orphan sweep stays suspended, as at startup.
    let temp = fence_path(&f, 601, "ssl", 1).with_file_name(".fence-123-0.tmp");
    fs::write(&temp, b"partial").unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
    let removed = f.executor.remove(601).unwrap();
    assert_eq!(removed.users, vec![602]);
    assert_eq!(removed.files, 11);
    assert!(!fence_path(&f, 601, "ssl", 1).exists());
    assert!(!fence_path(&f, 601, "ovpn-fixture", 1).exists());
    assert!(!protected.exists());
    assert!(!orphan.exists());
    assert!(
        !fence_path(&f, 601, "ssl", 1)
            .with_file_name(".fence-123-0.tmp")
            .exists()
    );
    assert!(!f.executor.tree.state.join("fences").join("601").exists());
    assert!(fence_path(&f, 602, "ssl", 1).exists());
    assert!(fence_path(&f, 602, "ovpn-fixture", 1).exists());
    assert!(other.join("config").exists());
    assert!(f.executor.tree.state.join("fences").join("602").is_dir());
    let again = f.executor.remove(601).unwrap();
    assert_eq!(again.users, vec![602]);
    assert!(fence_path(&f, 602, "ssl", 1).exists());
    assert!(!f.executor.tree.state.join("fences").join("601").exists());
}

#[test]
fn removal_keeps_a_current_boot_incomplete_fence_and_a_live_ovpn_fence() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let current = current_boot();
    let mut incomplete = fence_for(601, "ssl", 1, Kind::Ssl);
    incomplete.boot_session = Some(current.clone());
    incomplete.incomplete = true;
    write_fence(&f, incomplete);
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let live = crate::connection::macos::process::Process::read(child.id()).unwrap();
    let recorded = ProcessIdentity {
        pid: child.id(),
        start_sec: live.identity.start.0 as _,
        start_usec: live.identity.start.1 as _,
        program: live.executable.to_str().unwrap().into(),
    };
    write_fence(
        &f,
        ovpn_fence(
            601,
            "ovpn-fixture",
            PROTECTED,
            current.clone(),
            vec![recorded],
        ),
    );
    let directory = session(&f, PROTECTED);
    let removed = f.executor.remove(601).unwrap();
    assert_eq!(removed.users, Vec::<u32>::new());
    assert!(fence_path(&f, 601, "ssl", 1).exists());
    assert!(fence_path(&f, 601, "ovpn-fixture", 1).exists());
    assert!(directory.join("config").exists());
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn failed_removal_cleans_nothing() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let mut item = fence_for(601, "ssl", 1, Kind::Ssl);
    item.boot_session = Some(other_boot(&current_boot()));
    item.incomplete = true;
    write_fence(&f, item);
    f.executor.fault = Some(Fault {
        remaining: 0,
        crash: false,
    });
    assert_eq!(f.executor.remove(601).unwrap_err(), Error::Io);
    assert!(fence_path(&f, 601, "ssl", 1).exists());
    f.executor.fault = None;
}

#[test]
fn removal_succeeds_when_fence_storage_is_untrusted() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let target = f.executor.tree.state.join("elsewhere");
    dir700(&target);
    fs::write(target.join("keep.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink(&target, f.executor.tree.state.join("fences")).unwrap();
    let removed = f.executor.remove(601).unwrap();
    assert_eq!(removed.users, Vec::<u32>::new());
    assert_eq!(fs::read(target.join("keep.txt")).unwrap(), b"keep");
    assert!(
        std::fs::symlink_metadata(f.executor.tree.state.join("fences"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn removal_keeps_foreign_content_inside_the_removed_uids_fence_directory() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    // OVPN recovery does not scan the fence directory, so the prior-boot
    // fence retires even next to foreign content; the anchored `rmdir`
    // then proves the directory non-empty and leaves it standing.
    write_fence(
        &f,
        ovpn_fence(
            601,
            "ovpn-fixture",
            PROTECTED,
            other_boot(&current_boot()),
            vec![recorded_process()],
        ),
    );
    session(&f, PROTECTED);
    let foreign = f
        .executor
        .tree
        .state
        .join("fences")
        .join("601")
        .join("foreign.txt");
    fs::write(&foreign, b"foreign").unwrap();
    f.executor.remove(601).unwrap();
    assert!(!fence_path(&f, 601, "ovpn-fixture", 1).exists());
    assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
    assert!(foreign.parent().unwrap().is_dir());
}

#[test]
fn removal_keeps_a_fence_when_its_directory_has_a_strange_entry() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let mut item = fence_for(601, "ssl", 1, Kind::Ssl);
    item.boot_session = Some(current_boot());
    write_fence(&f, item);
    let strange = f
        .executor
        .tree
        .state
        .join("fences")
        .join("601")
        .join("not-a-fence");
    fs::write(&strange, b"strange").unwrap();
    f.executor.remove(601).unwrap();
    assert!(fence_path(&f, 601, "ssl", 1).exists());
    assert_eq!(fs::read(&strange).unwrap(), b"strange");
}

#[test]
fn removal_removes_only_safe_stale_temporaries() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let directory = f.executor.tree.state.join("fences").join("601");
    // Create the uid directory through a real prior-boot fence so it is
    // validated and the fence recovery retires it.
    let mut item = fence_for(601, "ssl", 1, Kind::Ssl);
    item.boot_session = Some(other_boot(&current_boot()));
    write_fence(&f, item);
    let safe = directory.join(".fence-123-0.tmp");
    fs::write(&safe, b"partial").unwrap();
    fs::set_permissions(&safe, fs::Permissions::from_mode(0o600)).unwrap();
    let wide = directory.join(".fence-123-1.tmp");
    fs::write(&wide, b"partial").unwrap();
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o644)).unwrap();
    f.executor.remove(601).unwrap();
    assert!(!safe.exists());
    assert!(wide.exists());
    // The prior-boot fence was also cleaned by the fence recovery; the
    // directory stays for the temporary it could not prove stale.
    assert!(!fence_path(&f, 601, "ssl", 1).exists());
    assert!(directory.is_dir());
}

#[test]
fn expired_cleanup_deadline_cleans_nothing() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let mut item = fence_for(601, "ssl", 1, Kind::Ssl);
    item.boot_session = Some(current_boot());
    write_fence(&f, item);
    let guard = f.executor.tree.bootstrap().unwrap();
    cleanup_removed_until(&f.executor.tree, &guard, 601, Instant::now());
    assert!(fence_path(&f, 601, "ssl", 1).exists());
    cleanup_removed_until(
        &f.executor.tree,
        &guard,
        601,
        Instant::now() + Duration::from_secs(10),
    );
    assert!(!fence_path(&f, 601, "ssl", 1).exists());
}

#[test]
fn removal_of_the_last_user_cleans_and_repeated_removal_is_idempotent() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let current = current_boot();
    let mut item = fence_for(601, "ssl", 1, Kind::Ssl);
    item.boot_session = Some(other_boot(&current));
    item.incomplete = true;
    write_fence(&f, item);
    write_fence(
        &f,
        ovpn_fence(
            601,
            "ovpn-fixture",
            PROTECTED,
            other_boot(&current),
            vec![recorded_process()],
        ),
    );
    let protected = session(&f, PROTECTED);
    let orphan = session(&f, ORPHAN);
    let first = f.executor.remove(601).unwrap();
    assert_eq!(first.files, 0);
    assert!(!fence_path(&f, 601, "ssl", 1).exists());
    assert!(!fence_path(&f, 601, "ovpn-fixture", 1).exists());
    assert!(!protected.exists());
    assert!(!orphan.exists());
    assert!(!f.executor.tree.state.join("fences").join("601").exists());
    let second = f.executor.remove(601).unwrap();
    assert_eq!(second.files, 0);
    assert!(!f.executor.tree.state.join("fences").join("601").exists());
    assert!(!Journal::pending(&f.executor.tree).unwrap());
}
