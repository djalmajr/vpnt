use super::*;
use crate::install::payload::tests::Fixture as Source;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
struct Fixture {
    source: Source,
    root: PathBuf,
    executor: Executor,
}
impl Fixture {
    fn new() -> Self {
        let source = Source::new();
        let root = source.root.with_extension("engine");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let tree = Tree::fixture(&root);
        drop(tree.bootstrap().unwrap());
        tree.directory(&tree.policies, 0o755).unwrap();
        tree.user(601).unwrap();
        let global = root.join("sudoers");
        fs::write(
            &global,
            format!("@includedir {}\n", tree.policies.display()),
        )
        .unwrap();
        let executor = Executor {
            tree,
            checks: Checks {
                global,
                fixture_parser: false,
            },
            fault: None,
        };
        Self {
            source,
            root,
            executor,
        }
    }
    fn activate(&mut self) -> Result<Outcome, Error> {
        self.executor.activate(&self.source.inspect().unwrap())
    }
    // Model users already registered on disk independently of package activation.
    fn seed_users(&self, users: &[u32]) {
        let tree = &self.executor.tree;
        let mut receipt = Receipt::load(tree).unwrap().unwrap();
        for &uid in users {
            let key = format!("policy/{uid}");
            let bytes = policy::sudoers(
                uid,
                &receipt.files["adapters/helper"].hash,
                &receipt.files["adapters/installer"].hash,
            )
            .unwrap()
            .into_bytes();
            let image = Image::new(bytes, 0o440);
            receipt.users.insert(uid, image.stamp.hash.clone());
            image::set(tree, &key, None, Some(&image)).unwrap();
        }
        let before = image::snapshot(tree, "receipt").unwrap().unwrap().stamp;
        image::set(
            tree,
            "receipt",
            Some(&before),
            Some(&receipt.image().unwrap()),
        )
        .unwrap();
    }
    fn enrollment_policy(&self) -> PathBuf {
        self.executor.tree.resolve("policy/enroll").unwrap()
    }
    fn policy(&self, uid: u32) -> PathBuf {
        self.executor
            .tree
            .resolve(&format!("policy/{uid}"))
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
pub(super) struct Fault {
    remaining: usize,
    crash: bool,
}
impl Fault {
    pub(super) fn step(&mut self, tree: &Tree) -> Result<(), Error> {
        assert!(
            matches!(tree.bootstrap(), Err(Error::Busy)),
            "transaction must retain the controller lock during writes"
        );
        if self.remaining == 0 {
            if self.crash {
                unsafe {
                    libc::_exit(81);
                }
            }
            self.remaining = usize::MAX;
            Err(Error::Io)
        } else {
            self.remaining -= 1;
            Ok(())
        }
    }
}

mod channel;
mod crash;
mod enrollment;
mod invariants;
mod journal;
mod lifecycle;
mod pending;
mod recovery;
#[cfg(target_os = "macos")]
mod removal_cleanup;

#[test]
fn fresh_activation_installs_enrollment_policy_and_no_users() {
    let mut f = Fixture::new();
    let result = f.activate().unwrap();
    assert!(result.users.is_empty());
    assert_eq!(result.files, 11);
    let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
    assert!(receipt.users.is_empty());
    receipt.verify(&f.executor.tree).unwrap();
    assert!(!f.policy(601).exists());
    assert_eq!(
        fs::read(f.enrollment_policy()).unwrap(),
        fs::read(f.source.root.join("policy/enroll")).unwrap()
    );
    assert_eq!(
        fs::metadata(f.enrollment_policy()).unwrap().mode() & 0o777,
        0o440
    );
    assert_eq!(
        access::admit(&f.executor.tree, 601),
        Err(Error::PermissionDenied)
    );

    let result = f.executor.remove(601).unwrap();
    assert!(result.users.is_empty());
    assert_eq!(result.files, 11);
    assert!(f.enrollment_policy().is_file());
}

#[test]
fn install_repeat_and_remove_preserve_profiles_and_the_controller_lock_inode() {
    let mut f = Fixture::new();
    let lock = f.executor.tree.state.join(".controller.lock");
    let inode = fs::metadata(&lock).unwrap().ino();
    let directory = f.executor.tree.state.join("users/601");
    let store = crate::storage::ProfileStore::open(&directory, f.executor.tree.owner).unwrap();
    let record:crate::model::Profile=serde_json::from_value(serde_json::json!({"id":"existing","name":"Existing fixture","kind":"ssl","gateway":"vpn.example.test","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap();
    store.save(record.clone()).unwrap();
    let profile = directory.join("profiles.json");
    let before = fs::read(&profile).unwrap();
    let profile_inode = fs::metadata(&profile).unwrap().ino();
    let reservation = directory.join(".profile-6578697374696e67.lock");
    let reservation_inode = fs::metadata(&reservation).unwrap().ino();
    let result = f
        .activate()
        .expect("a verified payload must be applied by the executor");
    assert!(result.users.is_empty());
    assert_eq!(result.files, 11);
    assert!(!result.cleanup_pending);
    let helper = f.executor.tree.resolve("adapters/helper").unwrap();
    let helper_inode = fs::metadata(&helper).unwrap().ino();
    f.seed_users(&[601]);
    let policy_inode = fs::metadata(f.policy(601)).unwrap().ino();
    assert_eq!(f.activate().unwrap().files, 11);
    assert_eq!(fs::metadata(&helper).unwrap().ino(), helper_inode);
    assert_eq!(fs::metadata(f.policy(601)).unwrap().ino(), policy_inode);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert_eq!(removed.files, 0);
    assert!(!helper.exists());
    assert!(!f.policy(601).exists());
    assert!(!f.enrollment_policy().exists());
    assert_eq!(fs::read(&profile).unwrap(), before);
    assert_eq!(store.load().unwrap(), vec![record]);
    assert_eq!(fs::metadata(&profile).unwrap().ino(), profile_inode);
    assert_eq!(fs::metadata(&reservation).unwrap().ino(), reservation_inode);
    assert_eq!(fs::metadata(&lock).unwrap().ino(), inode);
    assert!(!Journal::pending(&f.executor.tree).unwrap());
}

#[test]
fn removing_the_last_user_removes_empty_runtime_directories_and_keeps_state() {
    let mut f = Fixture::new();
    let lock = f.executor.tree.state.join(".controller.lock");
    let lock_inode = fs::metadata(&lock).unwrap().ino();
    let directory = f.executor.tree.state.join("users/601");
    let store = crate::storage::ProfileStore::open(&directory, f.executor.tree.owner).unwrap();
    let record: crate::model::Profile = serde_json::from_value(serde_json::json!({"id":"existing","name":"Existing fixture","kind":"ssl","gateway":"vpn.example.test","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap();
    store.save(record.clone()).unwrap();
    let profile = directory.join("profiles.json");
    let profile_before = fs::read(&profile).unwrap();
    let profile_inode = fs::metadata(&profile).unwrap().ino();
    let reservation = directory.join(".profile-6578697374696e67.lock");
    let reservation_inode = fs::metadata(&reservation).unwrap().ino();

    let result = f.activate().unwrap();
    assert_eq!(result.files, 11);
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    let version_dir = runtime_root.join(crate::identifiers::COMPONENT_VERSION);
    assert!(version_dir.join("bin/charon").exists());
    assert!(version_dir.join("certs/ca-bundle.pem").exists());

    f.seed_users(&[601]);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert_eq!(removed.files, 0);
    assert!(!removed.cleanup_pending);
    assert!(
        !version_dir.exists(),
        "the empty runtime version dir is removed after the last removal"
    );
    assert!(
        !runtime_root.exists(),
        "the empty runtime channel root is removed after the last removal"
    );
    assert_eq!(
        fs::read_dir(&f.executor.tree.tools).unwrap().count(),
        0,
        "no runtime leftovers in the tools dir"
    );
    assert_eq!(fs::read(&profile).unwrap(), profile_before);
    assert_eq!(fs::metadata(&profile).unwrap().ino(), profile_inode);
    assert_eq!(fs::metadata(&reservation).unwrap().ino(), reservation_inode);
    assert_eq!(fs::metadata(&lock).unwrap().ino(), lock_inode);
    assert!(!Journal::pending(&f.executor.tree).unwrap());
    let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
    assert!(receipt.users.is_empty());
    assert!(receipt.files.is_empty());
}

#[test]
fn removing_one_user_with_another_active_leaves_the_runtime_tree_untouched() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    let version_dir = runtime_root.join(crate::identifiers::COMPONENT_VERSION);
    f.seed_users(&[601, 602]);
    assert_eq!(f.activate().unwrap().users, vec![601, 602]);
    assert!(version_dir.join("bin/charon").exists());

    let removed = f.executor.remove(601).unwrap();
    assert_eq!(removed.users, vec![602]);
    assert_eq!(removed.files, 11);
    assert!(!removed.cleanup_pending);
    assert!(version_dir.join("bin/charon").exists());
    assert!(version_dir.join("bin/openfortivpn").exists());
    assert!(version_dir.join("bin/openvpn").exists());
    assert!(version_dir.join("certs/ca-bundle.pem").exists());
    assert!(version_dir.join("manifest.json").exists());
    assert!(!f.policy(601).exists());
    assert!(f.policy(602).exists());
}

#[test]
fn removing_the_last_user_preserves_foreign_content_and_non_empty_branches() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    let version_dir = runtime_root.join(crate::identifiers::COMPONENT_VERSION);
    let bin = version_dir.join("bin");
    let stray = bin.join("stray.txt");
    fs::write(&stray, b"foreign fixture content").unwrap();

    f.seed_users(&[601]);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert_eq!(removed.files, 0);
    assert!(
        !removed.cleanup_pending,
        "preservation of foreign content is not a pending cleanup error"
    );
    assert!(stray.exists(), "foreign file survives the removal");
    assert_eq!(fs::read(&stray).unwrap(), b"foreign fixture content");
    assert!(
        bin.exists(),
        "the branch holding foreign content is preserved"
    );
    assert!(
        !version_dir.join("certs").exists(),
        "empty branches outside foreign content are still removed"
    );
    assert!(
        version_dir.exists(),
        "the version dir survives while bin remains"
    );
    assert!(
        runtime_root.exists(),
        "the channel root survives while the version dir remains"
    );
    assert!(
        !version_dir.join("bin/charon").exists(),
        "receipt-owned files are still deleted"
    );
}

#[test]
fn removing_again_after_a_clean_last_removal_is_idempotent_and_keeps_state() {
    let mut f = Fixture::new();
    let directory = f.executor.tree.state.join("users/601");
    let store = crate::storage::ProfileStore::open(&directory, f.executor.tree.owner).unwrap();
    let record: crate::model::Profile = serde_json::from_value(serde_json::json!({"id":"existing","name":"Existing fixture","kind":"ssl","gateway":"vpn.example.test","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap();
    store.save(record.clone()).unwrap();

    f.activate().unwrap();
    f.seed_users(&[601]);
    let first = f.executor.remove(601).unwrap();
    assert!(first.users.is_empty());
    assert!(!first.cleanup_pending);
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    assert!(!runtime_root.exists());

    let second = f.executor.remove(601).unwrap();
    assert!(second.users.is_empty());
    assert_eq!(second.files, 0);
    assert!(
        !second.cleanup_pending,
        "a second remove is a no-op and re-runs nothing"
    );
    assert!(!runtime_root.exists(), "no runtime is recreated");
    assert!(!Journal::pending(&f.executor.tree).unwrap());
    let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
    assert!(receipt.users.is_empty());
    assert!(receipt.files.is_empty());
    assert_eq!(store.load().unwrap(), vec![record]);
}

fn staging_root(tree: &Tree) -> PathBuf {
    tree.tools.join(
        Path::new(crate::helper::paths::STAGING)
            .file_name()
            .unwrap(),
    )
}
fn prepare_staging(tree: &Tree) -> PathBuf {
    fs::create_dir_all(&tree.tools).unwrap();
    fs::set_permissions(&tree.tools, fs::Permissions::from_mode(0o755)).unwrap();
    let staging = staging_root(tree);
    fs::create_dir(&staging).unwrap();
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o755)).unwrap();
    staging
}
const STAGED_ADAPTER: &[u8] = b"staged installer fixture";
/// A self-consistent manifest: it declares the one file `stage_payload`
/// actually writes, so the fixture is a complete staged build and only the
/// causal surface can decide its fate.
fn staged_manifest(version: &str) -> Vec<u8> {
    format!(
        "{{\"format\":1,\"appVersion\":\"{version}\",\"files\":{{\"adapters/installer\":\"{}\"}}}}",
        image::hash(STAGED_ADAPTER)
    )
    .into_bytes()
}
/// A complete staged build: the directory is named by the sha256 of its own
/// `payload.json` and holds exactly the declared inventory, as the staging
/// contract requires (private `0o700` root, like the real preparation tool).
fn stage_payload(staging: &Path, bytes: &[u8]) -> PathBuf {
    let directory = staging.join(image::hash(bytes));
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(directory.join("adapters")).unwrap();
    fs::set_permissions(
        directory.join("adapters"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(directory.join("adapters/installer"), STAGED_ADAPTER).unwrap();
    fs::set_permissions(
        directory.join("adapters/installer"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    fs::write(directory.join("payload.json"), bytes).unwrap();
    fs::set_permissions(
        directory.join("payload.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    directory
}
/// A staged copy of the whole payload as a finished staging flow leaves it:
/// every declared file present with its declared bytes, over the declared
/// directory chain, under a private root named by the manifest digest.
fn stage_copy(staging: &Path, payload_root: &Path, manifest: &[u8]) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        fs::set_permissions(
            to,
            fs::Permissions::from_mode(
                fs::symlink_metadata(from).unwrap().permissions().mode() & 0o7777,
            ),
        )
        .unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let source = entry.path();
            if source.is_dir() {
                copy(&source, &to.join(entry.file_name()));
            } else if entry.file_name() != "payload.json" {
                fs::copy(source, to.join(entry.file_name())).unwrap();
            }
        }
    }
    let directory = staging.join(image::hash(manifest));
    copy(payload_root, &directory);
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(directory.join("payload.json"), manifest).unwrap();
    fs::set_permissions(
        directory.join("payload.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    directory
}

#[test]
fn activating_an_update_removes_only_the_empty_stage_retired_by_the_receipt() {
    let mut f = Fixture::new();
    let prior = f.source.inspect().unwrap();
    let retired_build = prior.summary().id.clone();
    f.executor.activate(&prior).unwrap();

    let staging = prepare_staging(&f.executor.tree);
    // PackageKit has already removed the old package's staged inventory.
    let retired = staging.join(retired_build);
    let unrelated = staging.join(image::hash(b"unrelated empty stage"));
    for directory in [&retired, &unrelated] {
        fs::create_dir(directory).unwrap();
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    }

    f.revise();
    let next = f.source.inspect().unwrap();
    let active = stage_copy(
        &staging,
        &f.source.root,
        &fs::read(f.source.root.join("payload.json")).unwrap(),
    );
    let result = f.executor.activate(&next).unwrap();
    assert!(!result.cleanup_pending);
    assert!(
        !retired.exists(),
        "the directory left by PackageKit blocks reinstalling the retired build"
    );
    assert!(
        unrelated.is_dir(),
        "an unknown empty stage may still be in use"
    );
    assert!(active.join("payload.json").is_file());
}

#[test]
fn activating_an_update_preserves_an_empty_retired_stage_with_nonprivate_mode() {
    let mut f = Fixture::new();
    let prior = f.source.inspect().unwrap();
    f.executor.activate(&prior).unwrap();

    let staging = prepare_staging(&f.executor.tree);
    let retired = staging.join(&prior.summary().id);
    fs::create_dir(&retired).unwrap();
    fs::set_permissions(&retired, fs::Permissions::from_mode(0o755)).unwrap();

    f.revise();
    let next = f.source.inspect().unwrap();
    let result = f.executor.activate(&next).unwrap();
    assert!(!result.cleanup_pending);
    assert!(retired.is_dir(), "a nonprivate retired stage is preserved");
}

#[test]
fn activating_an_update_sweeps_retired_staging_and_keeps_the_active_payload() {
    let mut f = Fixture::new();
    let first = f.source.inspect().unwrap();
    let build_a = first.summary().id.clone();
    let json_a = fs::read(f.source.root.join("payload.json")).unwrap();
    assert_eq!(image::hash(&json_a), build_a);
    let staging = prepare_staging(&f.executor.tree);
    let staged_a = stage_copy(&staging, &f.source.root, &json_a);
    assert_eq!(staged_a, staging.join(&build_a));
    let older = stage_payload(&staging, &staged_manifest("0.0.1"));
    // A complete same-version copy that no receipt names may still be a
    // payload a concurrent PackageKit transaction is about to activate.
    let unknown = stage_payload(
        &staging,
        &staged_manifest(crate::identifiers::COMPONENT_VERSION),
    );
    // Another channel keeps a sibling staging root and is never enumerated.
    let foreign_channel = f.executor.tree.tools.join("other.staging");
    fs::create_dir_all(foreign_channel.join(&build_a)).unwrap();
    fs::write(foreign_channel.join("marker"), b"other channel").unwrap();

    let result = f.executor.activate(&first).unwrap();
    assert!(result.users.is_empty());
    assert!(
        !result.cleanup_pending,
        "a clean staging sweep reports no pendência"
    );
    assert!(
        older.exists(),
        "a complete older build that no receipt names is preserved: age alone never retires"
    );
    assert!(
        staged_a.exists(),
        "the payload the active activation runs from survives"
    );
    assert!(
        unknown.exists(),
        "an unnamed same-version payload is preserved"
    );
    assert!(fs::read(staged_a.join("payload.json")).unwrap() == json_a);

    // A→B update at one app version: the prior receipt retires A by build id.
    f.revise();
    let second = f.source.inspect().unwrap();
    let build_b = second.summary().id.clone();
    assert_ne!(build_a, build_b);
    assert_eq!(
        second.summary().app_version,
        first.summary().app_version,
        "release 0.2.0 and 0.3.0 share one app version, so the fixture must too"
    );
    let json_b = fs::read(f.source.root.join("payload.json")).unwrap();
    let staged_b = stage_copy(&staging, &f.source.root, &json_b);
    let result = f.executor.activate(&second).unwrap();
    assert!(
        !result.cleanup_pending,
        "the update sweep completes without a pendência"
    );
    assert!(
        !staged_a.exists(),
        "the complete build the prior receipt named is retired even at an identical app version"
    );
    assert!(
        staged_b.exists(),
        "the payload serving the new activation survives"
    );
    assert!(
        older.exists(),
        "the proven predecessor retires by name; the older unnamed copy still stands"
    );
    assert!(
        unknown.exists(),
        "the unnamed same-version payload still stands"
    );
    assert!(
        foreign_channel.exists()
            && fs::read(foreign_channel.join("marker")).unwrap() == b"other channel",
        "the sweep never reaches another channel's staging root"
    );
}

#[test]
fn removing_the_last_user_sweeps_staging_and_preserves_unknown_and_runtime_content() {
    let mut f = Fixture::new();
    let staging = prepare_staging(&f.executor.tree);
    let lock = f.executor.tree.state.join(".controller.lock");
    let lock_inode = fs::metadata(&lock).unwrap().ino();
    let directory = f.executor.tree.state.join("users/601");
    let store = crate::storage::ProfileStore::open(&directory, f.executor.tree.owner).unwrap();
    let record: crate::model::Profile = serde_json::from_value(serde_json::json!({"id":"existing","name":"Existing fixture","kind":"ssl","gateway":"vpn.example.test","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap();
    store.save(record.clone()).unwrap();
    let profile = directory.join("profiles.json");
    let profile_before = fs::read(&profile).unwrap();
    let profile_inode = fs::metadata(&profile).unwrap().ino();

    f.activate().unwrap();
    let payload_json = fs::read(f.source.root.join("payload.json")).unwrap();
    let receipt_build = Receipt::load(&f.executor.tree).unwrap().unwrap().build;
    assert_eq!(receipt_build, image::hash(&payload_json));
    // The installed build's staged copy is named by the receipt build and is
    // the one complete tree the receipt surface proves retired; an older
    // complete copy and a same-version copy that no receipt names must stand,
    // the first as a possibly still-retirable build, the second as a payload a
    // concurrent PackageKit transaction may still be uploading.
    let staged_build = stage_copy(&staging, &f.source.root, &payload_json);
    let older = stage_payload(&staging, &staged_manifest("0.0.1"));
    let unknown = stage_payload(
        &staging,
        &staged_manifest(crate::identifiers::COMPONENT_VERSION),
    );
    // A non-empty runtime branch must be preserved by the same removal.
    let runtime_bin = f
        .executor
        .tree
        .tools
        .join(crate::identifiers::RUNTIME)
        .join(crate::identifiers::COMPONENT_VERSION)
        .join("bin");
    fs::write(runtime_bin.join("stray.txt"), b"foreign fixture content").unwrap();

    f.seed_users(&[601]);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert!(
        !removed.cleanup_pending,
        "the staging sweep completes without a pendência"
    );
    assert!(
        older.exists(),
        "a complete older copy that no receipt names survives the removal sweep"
    );
    assert!(
        !staged_build.exists(),
        "the last removal retires the receipt build's own proven tree"
    );
    assert!(
        unknown.exists(),
        "an entry the receipt surface does not prove obsolete is preserved"
    );
    assert!(
        staging.exists(),
        "the preserved unknown entry keeps the staging root standing"
    );
    assert!(
        runtime_bin.join("stray.txt").exists(),
        "the non-empty runtime branch is preserved by the staging sweep"
    );
    assert_eq!(fs::read(&profile).unwrap(), profile_before);
    assert_eq!(fs::metadata(&profile).unwrap().ino(), profile_inode);
    assert_eq!(fs::metadata(&lock).unwrap().ino(), lock_inode);
    assert_eq!(store.load().unwrap(), vec![record]);

    // A repeated removal re-runs both sweeps without side effects.
    let second = f.executor.remove(601).unwrap();
    assert!(second.users.is_empty());
    assert!(!second.cleanup_pending);
    assert!(!staged_build.exists());
    assert!(older.exists());
    assert!(unknown.exists());
    assert!(staging.exists());

    // Once the last possible payload leaves the staging root, the following
    // removal retires the emptied root itself; `rmdir` leaves anything else.
    fs::remove_dir_all(&unknown).unwrap();
    fs::remove_dir_all(&older).unwrap();
    let third = f.executor.remove(601).unwrap();
    assert!(third.users.is_empty());
    assert!(!third.cleanup_pending);
    assert!(
        !staging.exists(),
        "the last removal retires an empty staging root"
    );
}

/// One retired candidate per proof mechanism, each named by the receipt the
/// next activation retires: a missing declared file, a manifest whose own
/// bytes do not bind the directory name, a tampered declared digest, and an
/// undeclared foreign file. The manifest hash alone proves none of them.
#[test]
fn unsafe_malformed_and_foreign_staging_entries_are_preserved_without_a_pendencia() {
    let mut f = Fixture::new();
    let first = f.source.inspect().unwrap();
    let build_a = first.summary().id.clone();
    let staging = prepare_staging(&f.executor.tree);
    let older_complete = stage_payload(&staging, &staged_manifest("0.0.1"));
    let no_manifest = staging.join(image::hash(b"manifest digest that never landed"));
    fs::create_dir(&no_manifest).unwrap();
    fs::set_permissions(&no_manifest, fs::Permissions::from_mode(0o755)).unwrap();
    let digest_mismatch = stage_payload(&staging, &staged_manifest("0.0.2"));
    fs::write(digest_mismatch.join("payload.json"), b"torn payload.json").unwrap();
    let same_version = stage_payload(
        &staging,
        &staged_manifest(crate::identifiers::COMPONENT_VERSION),
    );
    let non_hash = staging.join("not-a-build-digest");
    fs::create_dir(&non_hash).unwrap();
    fs::set_permissions(&non_hash, fs::Permissions::from_mode(0o755)).unwrap();
    let file_named = staging.join(image::hash(b"a plain file under staging"));
    fs::write(&file_named, b"plain file").unwrap();
    let link_target = staging.join("link target");
    fs::create_dir(&link_target).unwrap();
    fs::set_permissions(&link_target, fs::Permissions::from_mode(0o755)).unwrap();
    let linked = staging.join(image::hash(b"a staged symlink entry"));
    std::os::unix::fs::symlink(&link_target, &linked).unwrap();
    let unsafe_dir = staging.join(image::hash(&staged_manifest("0.0.3")));
    fs::create_dir(&unsafe_dir).unwrap();
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o770)).unwrap();
    fs::write(unsafe_dir.join("payload.json"), staged_manifest("0.0.3")).unwrap();

    f.activate().unwrap();
    // t890: the retired build's manifest arrived with a valid hash, but one
    // declared file is still missing — the staging of an upload in progress.
    let json_a = fs::read(f.source.root.join("payload.json")).unwrap();
    let partial = stage_copy(&staging, &f.source.root, &json_a);
    assert_eq!(partial, staging.join(&build_a));
    fs::remove_file(partial.join("adapters/pppd")).unwrap();

    // Round B: a stage named for the next retired build by a digest its own
    // payload.json bytes do not produce.
    f.revise();
    let build_b = f.source.inspect().unwrap().summary().id.clone();
    let renamed = staging.join(&build_b);
    fs::create_dir(&renamed).unwrap();
    fs::set_permissions(&renamed, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(renamed.join("adapters")).unwrap();
    fs::set_permissions(renamed.join("adapters"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(renamed.join("adapters/installer"), STAGED_ADAPTER).unwrap();
    fs::set_permissions(
        renamed.join("adapters/installer"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    let foreign_manifest = staged_manifest("0.0.4");
    fs::write(renamed.join("payload.json"), &foreign_manifest).unwrap();
    fs::set_permissions(
        renamed.join("payload.json"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let result = f.activate().unwrap();
    assert!(
        !result.cleanup_pending,
        "preservation of an unprovable stage is not a pending cleanup error"
    );
    assert!(
        partial.exists(),
        "a retired stage still missing a declared file must be preserved"
    );

    // Round C: a complete copy of the next retired build with one declared
    // file's bytes changed; the inventory matches, the digests do not.
    f.revise();
    let build_c = f.source.inspect().unwrap().summary().id.clone();
    let tampered = stage_copy(
        &staging,
        &f.source.root,
        &fs::read(f.source.root.join("payload.json")).unwrap(),
    );
    assert_eq!(tampered, staging.join(&build_c));
    fs::set_permissions(
        tampered.join("adapters/installer"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    fs::write(tampered.join("adapters/installer"), b"tampered fixture").unwrap();
    let result = f.activate().unwrap();
    assert!(!result.cleanup_pending);
    assert!(
        renamed.exists(),
        "a retired stage whose payload.json bytes differ from the directory digest must be preserved"
    );

    // Round D: a complete copy with one undeclared entry — a partial upload's
    // scratch file is not ours to retire.
    f.revise();
    let build_d = f.source.inspect().unwrap().summary().id.clone();
    let foreign = stage_copy(
        &staging,
        &f.source.root,
        &fs::read(f.source.root.join("payload.json")).unwrap(),
    );
    assert_eq!(foreign, staging.join(&build_d));
    fs::write(foreign.join("upload-part.tmp"), b"foreign fixture content").unwrap();
    fs::set_permissions(
        foreign.join("upload-part.tmp"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let result = f.activate().unwrap();
    assert!(!result.cleanup_pending);
    assert!(
        tampered.exists(),
        "a retired stage with a tampered declared file must be preserved"
    );

    f.revise();
    let result = f.activate().unwrap();
    assert!(!result.cleanup_pending);
    assert!(
        foreign.exists(),
        "a retired stage carrying an undeclared entry must be preserved"
    );
    for preserved in [
        &older_complete,
        &no_manifest,
        &digest_mismatch,
        &same_version,
        &non_hash,
        &file_named,
        &linked,
        &link_target,
        &unsafe_dir,
    ] {
        assert!(
            preserved.exists(),
            "{} must be preserved",
            preserved.display()
        );
    }

    let removed = f.executor.remove(601).unwrap();
    assert!(!removed.cleanup_pending);
    for preserved in [
        &older_complete,
        &no_manifest,
        &digest_mismatch,
        &same_version,
        &non_hash,
        &file_named,
        &linked,
        &link_target,
        &unsafe_dir,
        &partial,
        &renamed,
        &tampered,
        &foreign,
    ] {
        assert!(
            preserved.exists(),
            "{} must be preserved",
            preserved.display()
        );
    }
    assert!(staging.exists(), "a non-empty staging root stands");
}

#[test]
fn an_unsettled_activation_leaves_staging_and_the_settled_retry_sweeps_it() {
    let mut f = Fixture::new();
    let first = f.source.inspect().unwrap();
    let build_a = first.summary().id.clone();
    f.activate().unwrap();
    let staging = prepare_staging(&f.executor.tree);
    let retired = stage_copy(
        &staging,
        &f.source.root,
        &fs::read(f.source.root.join("payload.json")).unwrap(),
    );
    assert_eq!(retired, staging.join(&build_a));
    f.revise();
    let second = f.source.inspect().unwrap();

    f.executor.fault = Some(Fault {
        remaining: 0,
        crash: false,
    });
    assert_eq!(f.executor.activate(&second).unwrap_err(), Error::Io);
    assert!(
        retired.exists(),
        "a failed transaction leaves the staging needed for recovery"
    );
    assert!(!Journal::pending(&f.executor.tree).unwrap());
    f.executor.fault = None;

    let result = f.executor.activate(&second).unwrap();
    assert!(!result.cleanup_pending);
    assert!(
        !retired.exists(),
        "the settled retry completes the sweep of the receipt-proven predecessor"
    );
    let repeated = f.executor.activate(&second).unwrap();
    assert!(
        !repeated.cleanup_pending,
        "a repeated activation over an already clean staging is a no-op"
    );
    assert!(staging.exists());
}

#[test]
fn a_failed_retirement_after_the_commit_reports_the_pendencia_once_and_the_copy_stays() {
    let mut f = Fixture::new();
    let first = f.source.inspect().unwrap();
    let build_a = first.summary().id.clone();
    f.activate().unwrap();
    let staging = prepare_staging(&f.executor.tree);
    let json_a = fs::read(f.source.root.join("payload.json")).unwrap();
    let staged_a = stage_copy(&staging, &f.source.root, &json_a);
    assert_eq!(staged_a, staging.join(&build_a));
    let flags = std::ffi::CString::new(staged_a.as_os_str().to_str().unwrap()).unwrap();
    assert_eq!(
        unsafe { libc::chflags(flags.as_ptr(), libc::UF_IMMUTABLE) },
        0
    );
    f.revise();
    let second = f.source.inspect().unwrap();
    let result = f.executor.activate(&second).unwrap();
    assert!(
        result.cleanup_pending,
        "a retirement that fails after the commit reports the pendência on the settled transaction"
    );
    assert!(
        staged_a.exists(),
        "the proven copy stands when its removal fails"
    );
    // The commit already replaced the receipt: a repeated activation of the
    // same build has no predecessor to name, attempts nothing, and reports no
    // new pendência; the copy survives as an unprovable residue.
    let retry = f.executor.activate(&second).unwrap();
    assert!(
        !retry.cleanup_pending,
        "the retry after the commit finds the receipt already settled to the active build"
    );
    assert!(staged_a.exists());
    assert_eq!(unsafe { libc::chflags(flags.as_ptr(), 0) }, 0);
    fs::remove_dir_all(&staged_a).unwrap();
    assert!(staging.exists());
}

#[test]
fn empty_lib_ossl_modules_and_run_branches_are_removed_after_the_last_removal() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let version_dir = f
        .executor
        .tree
        .tools
        .join(crate::identifiers::RUNTIME)
        .join(crate::identifiers::COMPONENT_VERSION);
    fs::create_dir_all(version_dir.join("lib/ossl-modules")).unwrap();
    fs::create_dir(version_dir.join("run")).unwrap();
    assert!(version_dir.join("lib/ossl-modules").exists());

    f.seed_users(&[601]);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert!(
        !removed.cleanup_pending,
        "empty branches are removed without a pendência"
    );
    assert!(
        !version_dir.join("bin/charon").exists(),
        "receipt-owned files are still deleted"
    );
    assert!(
        !version_dir.join("lib").exists(),
        "empty lib and ossl-modules branches are removed"
    );
    assert!(
        !version_dir.join("run").exists(),
        "empty run branch is removed"
    );
    assert!(
        !version_dir.exists(),
        "the version dir is removed once its branches are empty"
    );
}

/// The cross-version shape of the field proof (0.1.0 -> 0.3.0, told without
/// hardcoding the running crate): a prior receipt validly names an older app
/// version, the update replaces every file that lived under it, and only the
/// sweep of the receipt-named version may retire what remains.
#[test]
fn upgrade_and_removal_clear_the_receipt_owned_old_runtime_directories() {
    let mut f = Fixture::new();
    let current = crate::identifiers::COMPONENT_VERSION.to_owned();
    // The 0.6.0 component carried the app version: its receipt and its
    // runtime/0.6.0 branch must stay readable and retire on upgrade.
    let legacy = "0.6.0";
    assert_ne!(
        legacy, current,
        "the fixture needs a version older than the running component"
    );
    f.activate().unwrap();
    f.seed_users(&[601]);

    let tree = &f.executor.tree;
    let runtime = |version: &str| {
        tree.resolve(&format!("runtime/{version}/manifest.json"))
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    };
    let current_runtime = runtime(&current);
    let legacy_runtime = runtime(legacy);
    fs::rename(&current_runtime, &legacy_runtime).unwrap();
    // A version no receipt names: the sweep is driven by the verified
    // receipt, never by an enumeration of the versions it finds.
    let unclaimed = runtime("9.9.9");
    fs::create_dir_all(unclaimed.join("bin")).unwrap();
    fs::write(unclaimed.join("bin/stray"), b"foreign fixture content").unwrap();
    let lock = tree.state.join(".controller.lock");
    let lock_inode = fs::metadata(&lock).unwrap().ino();
    let runtime_root = tree.tools.join(crate::identifiers::RUNTIME);

    let staging = prepare_staging(tree);
    let mut legacy_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(f.source.root.join("payload.json")).unwrap()).unwrap();
    legacy_manifest["appVersion"] = legacy.into();
    let legacy_manifest = serde_json::to_vec(&legacy_manifest).unwrap();
    let legacy_stage = stage_copy(&staging, &f.source.root, &legacy_manifest);
    assert_eq!(
        legacy_stage.file_name().unwrap(),
        image::hash(&legacy_manifest).as_str()
    );

    // The earlier receipt: same users and stamps, files re-based under the
    // legacy version, build named by the legacy staged manifest. Admission is
    // proved before any transaction touches it.
    let mut receipt = Receipt::load(tree).unwrap().unwrap();
    receipt.app_version = legacy.into();
    receipt.build = image::hash(&legacy_manifest);
    let prefix = format!("runtime/{current}/");
    receipt.files = receipt
        .files
        .into_iter()
        .map(|(key, stamp)| {
            let key = key
                .strip_prefix(&prefix)
                .map_or(key.clone(), |name| format!("runtime/{legacy}/{name}"));
            (key, stamp)
        })
        .collect();
    fs::write(
        tree.resolve("receipt").unwrap(),
        receipt.image().unwrap().bytes,
    )
    .unwrap();
    Receipt::load(tree).unwrap().unwrap().verify(tree).unwrap();

    // A failed/rolled-back activation must not sweep the old runtime: the
    // rollback leaves the receipt-owned files installed, so there is nothing
    // of ours to retire and no successful cleanup to report.
    f.executor.fault = Some(Fault {
        remaining: 0,
        crash: false,
    });
    assert_eq!(f.activate().unwrap_err(), Error::Io);
    assert!(
        legacy_runtime.join("bin/charon").exists(),
        "a rolled-back activation leaves the still-installed old runtime alone"
    );
    assert!(
        legacy_stage.exists(),
        "a failed activation retires nothing it would sweep on success"
    );
    f.executor.fault = None;

    // The settled cross-version activation retires the empty legacy branches
    // immediately, keeps the active runtime, and reports no pendência.
    let updated = f.activate().unwrap();
    assert!(
        !updated.cleanup_pending,
        "the cross-version sweep completes without a pendência"
    );
    assert!(
        !legacy_stage.exists(),
        "the staged build the prior receipt named is retired"
    );
    assert!(
        current_runtime.join("bin/charon").is_file(),
        "the active runtime serves the update"
    );
    assert!(
        !legacy_runtime.join("bin/charon").exists(),
        "receipt-owned old files are replaced"
    );
    assert!(
        !legacy_runtime.exists(),
        "the empty old runtime dir is retired right after the update"
    );
    assert!(
        unclaimed.join("bin/stray").exists(),
        "a version no receipt names is never swept"
    );

    // A same-version repeated activation preserves the active runtime: after
    // the commit the receipt names the active version, and the guard refuses
    // to sweep it even though a sweep would find it non-empty.
    let repeated = f.activate().unwrap();
    assert!(!repeated.cleanup_pending);
    assert!(
        current_runtime.join("bin/charon").is_file(),
        "a same-version activation never sweeps the active runtime"
    );

    // The final removal leaves no empty runtime from either transaction; the
    // unclaimed foreign version and the lock inode stand.
    let removed = f.executor.remove(601).unwrap();
    assert!(
        !removed.cleanup_pending,
        "the final sweep completes without a pendência"
    );
    assert!(
        !current_runtime.exists(),
        "the active runtime retires with the last user"
    );
    assert!(
        !legacy_runtime.exists(),
        "retired old runtime directory remains after final removal"
    );
    assert!(
        unclaimed.join("bin/stray").exists(),
        "the foreign version survives the final removal"
    );
    assert!(
        runtime_root.exists(),
        "the channel root stands while the unclaimed version does"
    );
    assert_eq!(
        fs::metadata(&lock).unwrap().ino(),
        lock_inode,
        "the controller lock inode is untouched"
    );
}
