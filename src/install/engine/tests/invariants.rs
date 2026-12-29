use super::*;
use std::collections::BTreeMap;
pub(super) fn files(root: &Path) -> BTreeMap<String, (u32, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, result: &mut BTreeMap<String, (u32, Vec<u8>)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(root, &path, result)
            } else {
                let bytes = if meta.is_symlink() {
                    fs::read_link(&path)
                        .unwrap()
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec()
                } else {
                    fs::read(&path).unwrap()
                };
                result.insert(
                    path.strip_prefix(root).unwrap().to_str().unwrap().into(),
                    (meta.mode() & 0o7777, bytes),
                );
            }
        }
    }
    let mut result = BTreeMap::new();
    walk(root, root, &mut result);
    result
}
impl Fixture {
    pub(super) fn revise(&self) {
        let path = self.source.root.join("adapters/helper");
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(b"revision");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(path, bytes).unwrap();
        let helper = hash(&fs::read(self.source.root.join("adapters/helper")).unwrap());
        fs::write(
            self.source.root.join("policy/enroll"),
            policy::sudoers_enroll(&helper).unwrap(),
        )
        .unwrap();
        self.source.manifest();
    }
}
#[test]
fn update_refreshes_digests_for_registered_users_and_removing_one_preserves_the_other() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let reads = std::cell::Cell::new(0usize);
    let query = |uid| {
        crate::helper::server::gated_diagnostics(
            || access::admitted_details(&f.executor.tree, uid).map(|(_, sole)| sole),
            || {
                reads.set(reads.get() + 1);
                Some(vec![])
            },
        )
        .0
    };
    assert_eq!(
        query(601),
        crate::helper::protocol::DiagnosticsStatus::Ready
    );
    assert_eq!(
        query(602),
        crate::helper::protocol::DiagnosticsStatus::Unavailable
    );
    assert_eq!(reads.get(), 1);
    assert!(access::admitted_details(&f.executor.tree, 601).unwrap().1);
    assert_eq!(
        access::admitted_details(&f.executor.tree, 602),
        Err(Error::PermissionDenied)
    );
    f.seed_users(&[602]);
    assert!(!access::admitted_details(&f.executor.tree, 601).unwrap().1);
    assert!(!access::admitted_details(&f.executor.tree, 602).unwrap().1);
    let (status, _) = crate::helper::server::gated_diagnostics(
        || access::admitted_details(&f.executor.tree, 601).map(|(_, sole)| sole),
        || {
            reads.set(reads.get() + 1);
            Some(vec![])
        },
    );
    assert_eq!(status, crate::helper::protocol::DiagnosticsStatus::Shared);
    assert_eq!(reads.get(), 1);
    // The previous release recorded per-user policies with no enrollment file.
    let tree = &f.executor.tree;
    let mut legacy = Receipt::load(tree).unwrap().unwrap();
    let enrollment = legacy.files.remove("policy/enroll").unwrap();
    image::set(tree, "policy/enroll", Some(&enrollment), None).unwrap();
    let path = tree.resolve("receipt").unwrap();
    fs::write(path, legacy.image().unwrap().bytes).unwrap();
    Receipt::load(tree).unwrap().unwrap().verify(tree).unwrap();
    assert!(!f.enrollment_policy().exists());
    assert!(!tree.state.join("users/602").exists());

    let original = [
        fs::read(f.policy(601)).unwrap(),
        fs::read(f.policy(602)).unwrap(),
    ];
    f.revise();
    assert_eq!(f.activate().unwrap().users, vec![601, 602]);
    assert_ne!(fs::read(f.policy(601)).unwrap(), original[0]);
    assert_ne!(fs::read(f.policy(602)).unwrap(), original[1]);
    assert!(f.enrollment_policy().is_file());
    assert!(f.executor.tree.state.join("users/602").is_dir());
    let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
    receipt.verify(&f.executor.tree).unwrap();
    assert_eq!(
        access::admitted_build(&f.executor.tree, 601).unwrap(),
        receipt.build
    );
    assert_eq!(
        access::admitted_build(&f.executor.tree, 603),
        Err(Error::PermissionDenied)
    );
    access::admit(&f.executor.tree, 601).unwrap();
    access::admit(&f.executor.tree, 602).unwrap();
    assert_eq!(f.executor.remove(601).unwrap().users, vec![602]);
    assert!(!f.policy(601).exists());
    assert!(f.policy(602).exists());
    assert!(f.executor.tree.resolve("adapters/helper").unwrap().exists());
    assert_eq!(
        access::admit(&f.executor.tree, 601),
        Err(Error::PermissionDenied)
    );
    assert!(f.executor.remove(602).unwrap().users.is_empty());
}
#[test]
fn active_controller_unknown_files_and_corrupted_receipts_refuse_mutation() {
    let mut f = Fixture::new();
    let lock = f.executor.tree.bootstrap().unwrap();
    let before = files(&f.root);
    assert!(matches!(f.activate(), Err(Error::PreviousSessionFinishing)));
    assert_eq!(files(&f.root), before);
    drop(lock);
    f.executor
        .tree
        .directory(&f.executor.tree.tools, 0o755)
        .unwrap();
    let helper = f.executor.tree.resolve("adapters/helper").unwrap();
    fs::write(&helper, b"foreign fixture").unwrap();
    let before = files(&f.root);
    assert!(matches!(f.activate(), Err(Error::Conflict)));
    assert_eq!(files(&f.root), before);
    fs::remove_file(helper).unwrap();
    f.activate().unwrap();
    let receipt = f.executor.tree.resolve("receipt").unwrap();
    fs::write(&receipt, b"unknown receipt").unwrap();
    let before = files(&f.root);
    assert!(f.executor.remove(601).is_err());
    assert_eq!(files(&f.root), before);
}
#[test]
fn observed_foreign_changes_and_a_policy_that_is_not_included_are_never_silently_adopted() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    f.seed_users(&[601]);
    let helper = f.executor.tree.resolve("adapters/helper").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&helper, b"foreign after installation").unwrap();
    let before = files(&f.root);
    assert_eq!(access::admit(&f.executor.tree, 601), Err(Error::Conflict));
    assert!(matches!(f.activate(), Err(Error::Conflict)));
    assert_eq!(files(&f.root), before);
    let mut f = Fixture::new();
    fs::write(&f.executor.checks.global, b"# valid syntax, no include\n").unwrap();
    let before = files(&f.root);
    assert!(matches!(f.activate(), Err(Error::PolicyRejected)));
    assert_eq!(files(&f.root), before);
    assert!(!Journal::pending(&f.executor.tree).unwrap());
}
#[test]
fn no_key_in_a_payload_receipt_or_journal_can_address_a_profile_lock_or_arbitrary_path() {
    let f = Fixture::new();
    for key in [
        "../state/users/601/profiles.json",
        "receipt/../users",
        "runtime/../.controller.lock",
        "runtime/0.1.0/../../state/profiles.json",
        "runtime/0.1.0/run/charon.pid",
        "adapters/shell",
        "policy/0",
        "policy/+601",
        "/etc/sudoers",
        "users/601/profiles.json",
    ] {
        assert!(f.executor.tree.resolve(key).is_err(), "{key}");
    }
    let path = f.executor.tree.state.join(".installation-transaction");
    f.executor.tree.directory(&path, 0o700).unwrap();
    let bad = serde_json::json!({"format":1,"entries":[{"key":"users/601/profiles.json","before":null,"after":null}]});
    fs::write(
        path.join("manifest.json"),
        serde_json::to_vec(&bad).unwrap(),
    )
    .unwrap();
    assert_eq!(
        Journal::recover(&f.executor.tree),
        Err(Error::RecoveryRequired)
    );
    assert!(path.exists());
}

#[test]
fn installed_receipts_require_a_complete_canonical_inventory_and_matching_modes() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let path = f.executor.tree.resolve("receipt").unwrap();
    assert!(
        Receipt::load(&f.executor.tree)
            .unwrap()
            .unwrap()
            .users
            .is_empty()
    );
    let original = fs::read(&path).unwrap();
    for case in [
        "missing",
        "mode",
        "duplicate",
        "unknown",
        "profile",
        "whitespace",
    ] {
        let mut receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
        match case {
            "missing" => {
                receipt.files.remove("adapters/helper");
            }
            "mode" => {
                receipt.files.get_mut("adapters/helper").unwrap().mode = 0o755;
            }
            "profile" => {
                receipt.files.insert(
                    "users/601/profiles.json".into(),
                    receipt.files["adapters/helper"].clone(),
                );
            }
            _ => {}
        }
        let mut bytes = serde_json::to_vec(&receipt).unwrap();
        if case == "duplicate" {
            bytes.splice(1..1, b"\"format\":1,".iter().copied());
        } else if case == "unknown" {
            bytes.splice(1..1, b"\"extra\":true,".iter().copied());
        } else if case == "whitespace" {
            bytes.push(b' ');
        }
        fs::write(&path, bytes).unwrap();
        let before = files(&f.root);
        assert!(
            Receipt::load(&f.executor.tree).is_err(),
            "receipt admission/{case}"
        );
        assert!(f.executor.remove(601).is_err(), "{case}");
        assert_eq!(files(&f.root), before, "{case}");
        fs::write(&path, &original).unwrap();
    }
    assert_eq!(
        access::admit(&f.executor.tree, 602),
        Err(Error::PermissionDenied)
    );
}

#[test]
fn destination_links_and_unsafe_permissions_are_rejected_before_mutation() {
    for case in ["hardlink", "symlink", "permissions", "setuid"] {
        let mut f = Fixture::new();
        f.activate().unwrap();
        let helper = f.executor.tree.resolve("adapters/helper").unwrap();
        match case {
            "hardlink" => fs::hard_link(&helper, f.root.join("linked-helper")).unwrap(),
            "symlink" => {
                let target = f.root.join("linked-helper");
                fs::rename(&helper, &target).unwrap();
                std::os::unix::fs::symlink(target, &helper).unwrap();
            }
            "setuid" => fs::set_permissions(&helper, fs::Permissions::from_mode(0o4755)).unwrap(),
            _ => fs::set_permissions(&helper, fs::Permissions::from_mode(0o577)).unwrap(),
        }
        let before = files(&f.root);
        assert_eq!(
            f.executor.remove(601).unwrap_err(),
            Error::UntrustedPath,
            "{case}"
        );
        assert_eq!(files(&f.root), before, "{case}");
    }
}

#[test]
fn a_sticky_public_tools_directory_traverses_install_update_rollback_and_remove_unchanged() {
    let mut f = Fixture::new();
    let tools = f.executor.tree.tools.clone();
    fs::create_dir(&tools).unwrap();
    fs::set_permissions(&tools, fs::Permissions::from_mode(0o1755)).unwrap();
    let mode = || fs::metadata(&tools).unwrap().mode() & 0o7777;
    assert_eq!(mode(), 0o1755);

    // Rollback: a write fault after the first payload image must restore the tree
    // and must not rewrite the existing directory's permissions.
    f.executor.fault = Some(Fault {
        remaining: 1,
        crash: false,
    });
    let before = files(&f.root);
    assert_eq!(f.activate().unwrap_err(), Error::Io);
    assert_eq!(files(&f.root), before);
    assert!(!Journal::pending(&f.executor.tree).unwrap());
    assert_eq!(mode(), 0o1755);
    f.executor.fault = None;

    // Install through the real executor, not a mask check.
    assert_eq!(f.activate().unwrap().files, 11);
    f.seed_users(&[601]);
    assert_eq!(mode(), 0o1755);
    Receipt::load(&f.executor.tree)
        .unwrap()
        .unwrap()
        .verify(&f.executor.tree)
        .unwrap();
    access::admit(&f.executor.tree, 601).unwrap();
    assert!(f.policy(601).exists());
    assert!(f.executor.tree.state.join("users/601").is_dir());

    // Update keeps the receipt, policy and directory mode coherent.
    let policy = fs::read(f.policy(601)).unwrap();
    f.revise();
    assert_eq!(f.activate().unwrap().users, vec![601]);
    assert_ne!(fs::read(f.policy(601)).unwrap(), policy);
    assert_eq!(mode(), 0o1755);
    Receipt::load(&f.executor.tree)
        .unwrap()
        .unwrap()
        .verify(&f.executor.tree)
        .unwrap();
    access::admit(&f.executor.tree, 601).unwrap();

    // Remove releases every declared target and leaves the directory as found.
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert_eq!(removed.files, 0);
    assert!(!f.policy(601).exists());
    assert!(!f.executor.tree.resolve("adapters/helper").unwrap().exists());
    assert_eq!(mode(), 0o1755);
    assert!(tools.is_dir());
}

#[test]
fn installer_waits_for_controller_release_and_distinguishes_timeout() {
    use std::time::{Duration, Instant};
    let mut f = Fixture::new();
    let held = f.executor.tree.bootstrap().unwrap();
    let started = Instant::now();
    assert!(matches!(f.activate(), Err(Error::PreviousSessionFinishing)));
    assert!(started.elapsed() >= Duration::from_millis(250));
    let (send, receive) = std::sync::mpsc::channel();
    tree::LOCK_BUSY_SIGNAL.with(|slot| *slot.borrow_mut() = Some(send));
    std::thread::scope(|scope| {
        scope.spawn(move || {
            receive.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(held);
        });
        assert!(f.activate().is_ok());
    });
}

#[test]
fn links_in_the_runtime_tree_are_preserved_not_removed_by_cleanup() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    let version_dir = runtime_root.join(crate::identifiers::COMPONENT_VERSION);
    let bin = version_dir.join("bin");
    let target = f.root.join("link-target");
    fs::write(&target, b"foreign fixture content").unwrap();
    let link = bin.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    f.seed_users(&[601]);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert!(
        !removed.cleanup_pending,
        "a preserved symlink is not a pending cleanup error"
    );
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(
        target.exists(),
        "the symlink target is preserved outside the runtime tree"
    );
    assert!(bin.exists(), "the branch holding the link is preserved");
    assert!(
        !version_dir.join("certs").exists(),
        "empty branches outside the link are still removed"
    );
    assert!(
        version_dir.exists(),
        "the version dir survives while bin remains"
    );
    assert!(runtime_root.exists(), "the channel root survives");
    assert!(
        !version_dir.join("bin/charon").exists(),
        "receipt-owned files are still deleted"
    );
}

#[test]
fn a_lib_branch_link_is_preserved_empty_siblings_are_collected_and_presence_is_identified() {
    let mut f = Fixture::new();
    f.activate().unwrap();
    let runtime_root = f.executor.tree.tools.join(crate::identifiers::RUNTIME);
    let version_dir = runtime_root.join(crate::identifiers::COMPONENT_VERSION);
    let target = f.root.join("fake-lib-target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("marker.txt"), b"preserved foreign payload").unwrap();
    let link = version_dir.join("lib");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    f.seed_users(&[601]);
    let removed = f.executor.remove(601).unwrap();
    assert!(removed.users.is_empty());
    assert!(
        removed.cleanup_pending,
        "an invalid lib branch records pendência"
    );
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&link).unwrap(), target);
    assert!(
        target.join("marker.txt").exists(),
        "the symlink target is preserved"
    );
    assert!(
        !version_dir.join("bin").exists(),
        "empty bin branch is removed"
    );
    assert!(
        !version_dir.join("certs").exists(),
        "empty certs branch is removed"
    );
    assert!(
        !version_dir.join("bin/charon").exists(),
        "receipt-owned files are still deleted"
    );
    assert!(
        version_dir.exists(),
        "the version dir survives while the link remains"
    );
    assert!(
        runtime_root.exists(),
        "the channel root survives while the version dir remains"
    );
    let receipt = Receipt::load(&f.executor.tree).unwrap().unwrap();
    assert!(receipt.users.is_empty() && receipt.files.is_empty());
}
