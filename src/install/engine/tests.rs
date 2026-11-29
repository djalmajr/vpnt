use super::*;
use crate::install::payload::tests::Fixture as Source;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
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
            checks: Checks { global },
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
mod invariants;
mod journal;
mod pending;
mod recovery;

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
    assert_eq!(result.users, vec![601]);
    assert_eq!(result.files, 10);
    assert!(!result.cleanup_pending);
    let helper = f.executor.tree.resolve("adapters/helper").unwrap();
    let helper_inode = fs::metadata(&helper).unwrap().ino();
    let policy_inode = fs::metadata(f.policy(601)).unwrap().ino();
    assert_eq!(f.activate().unwrap().files, 10);
    assert_eq!(fs::metadata(&helper).unwrap().ino(), helper_inode);
    assert_eq!(fs::metadata(f.policy(601)).unwrap().ino(), policy_inode);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert_eq!(removed.files, 0);
    assert!(!helper.exists());
    assert!(!f.policy(601).exists());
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
    assert_eq!(result.files, 10);
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    let version_dir = runtime_root.join(env!("CARGO_PKG_VERSION"));
    assert!(version_dir.join("bin/charon").exists());
    assert!(version_dir.join("certs/ca-bundle.pem").exists());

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
    let version_dir = runtime_root.join(env!("CARGO_PKG_VERSION"));
    f.recipient(602);
    assert_eq!(f.activate().unwrap().users, vec![601, 602]);
    assert!(version_dir.join("bin/charon").exists());

    let removed = f.executor.remove(601).unwrap();
    assert_eq!(removed.users, vec![602]);
    assert_eq!(removed.files, 10);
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
    let version_dir = runtime_root.join(env!("CARGO_PKG_VERSION"));
    let bin = version_dir.join("bin");
    let stray = bin.join("stray.txt");
    fs::write(&stray, b"foreign fixture content").unwrap();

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

#[test]
fn empty_lib_ossl_modules_and_run_branches_are_removed_after_the_last_removal() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let version_dir = f
        .executor
        .tree
        .tools
        .join(crate::identifiers::RUNTIME)
        .join(env!("CARGO_PKG_VERSION"));
    fs::create_dir_all(version_dir.join("lib/ossl-modules")).unwrap();
    fs::create_dir(version_dir.join("run")).unwrap();
    assert!(version_dir.join("lib/ossl-modules").exists());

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
