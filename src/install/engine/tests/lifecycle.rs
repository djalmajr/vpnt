use super::invariants::files;
use super::*;

fn fixture() -> Fixture {
    let mut f = Fixture::new();
    f.executor.checks.fixture_parser = true;
    f.activate().unwrap();
    f.seed_users(&[601, 602]);
    for uid in [601, 602] {
        f.executor.tree.user(uid).unwrap();
        fs::write(user_dir(&f, uid).join("profiles.json"), uid.to_string()).unwrap();
    }
    f
}

fn user_dir(f: &Fixture, uid: u32) -> PathBuf {
    f.executor.tree.state.join("users").join(uid.to_string())
}

#[test]
fn remove_one_keeps_the_other_users_policy_and_data() {
    let mut f = fixture();
    let previous_policy = fs::read(f.policy(602)).unwrap();
    let inode = fs::metadata(f.policy(602)).unwrap().ino();
    assert_eq!(f.executor.remove(601).unwrap().users, [602]);
    assert!(!f.policy(601).exists());
    assert_eq!(fs::read(f.policy(602)).unwrap(), previous_policy);
    assert_eq!(fs::metadata(f.policy(602)).unwrap().ino(), inode);
    assert_eq!(
        fs::read(user_dir(&f, 602).join("profiles.json")).unwrap(),
        b"602"
    );
    assert!(f.enrollment_policy().is_file());
    assert!(
        f.executor
            .tree
            .resolve("adapters/helper")
            .unwrap()
            .is_file()
    );
}

#[test]
fn update_regenerates_both_users_policies_with_the_new_helper_hash() {
    let mut f = fixture();
    let tree = &f.executor.tree;
    let prior = Receipt::load(tree).unwrap().unwrap();
    f.revise();
    assert_eq!(f.activate().unwrap().users, [601, 602]);
    let tree = &f.executor.tree;
    let current = Receipt::load(tree).unwrap().unwrap();
    current.verify(tree).unwrap();
    let helper = &current.files["adapters/helper"].hash;
    assert_ne!(helper, &prior.files["adapters/helper"].hash);
    for uid in [601, 602] {
        assert_eq!(
            fs::read_to_string(f.policy(uid)).unwrap(),
            policy::sudoers(uid, helper, &current.files["adapters/installer"].hash).unwrap()
        );
        assert_eq!(
            fs::read_to_string(user_dir(&f, uid).join("profiles.json")).unwrap(),
            uid.to_string()
        );
    }
}

#[test]
fn deleted_account_is_refused_by_admission() {
    let mut f = fixture();
    assert!(access::admitted_details(&f.executor.tree, 601).is_ok());
    f.executor.tree.account = deleted;
    assert_eq!(
        access::admitted_details(&f.executor.tree, 601),
        Err(Error::PermissionDenied)
    );
    assert!(access::admitted_details(&f.executor.tree, 602).is_ok());
}

fn deleted(uid: u32) -> Result<bool, Error> {
    Ok(uid != 601)
}

#[derive(Clone, Copy, Debug)]
enum Operation {
    Activate,
    Enroll,
    Remove,
}

impl Operation {
    const ALL: [Self; 3] = [Self::Activate, Self::Enroll, Self::Remove];

    fn run(self, f: &mut Fixture) -> Result<Outcome, Error> {
        match self {
            Self::Activate => f.activate(),
            Self::Enroll => f.executor.enroll(603),
            Self::Remove => f.executor.remove(603),
        }
    }
}

fn assert_pruned(f: &Fixture, users: &[u32]) {
    let tree = &f.executor.tree;
    let receipt = Receipt::load(tree).unwrap().unwrap();
    receipt.verify(tree).unwrap();
    assert_eq!(receipt.users.keys().copied().collect::<Vec<_>>(), users);
    assert!(!f.policy(601).exists());
    assert!(!user_dir(f, 601).exists());
    assert!(f.policy(602).is_file());
    assert_eq!(
        fs::read(user_dir(f, 602).join("profiles.json")).unwrap(),
        b"602"
    );
    assert!(!Journal::pending(tree).unwrap());
}

#[test]
fn lifecycle_operations_prune_deleted_accounts() {
    for operation in Operation::ALL {
        let mut f = fixture();
        f.executor.tree.account = deleted;
        let users: &[u32] = match operation {
            Operation::Enroll => &[602, 603],
            _ => &[602],
        };
        let outcome = operation.run(&mut f).unwrap();
        assert_eq!(outcome.users, users, "{operation:?}");
        assert!(!outcome.cleanup_pending);
        assert_pruned(&f, users);
    }
}

#[test]
fn lifecycle_operations_refuse_unavailable_directory_without_writing() {
    for operation in Operation::ALL {
        let mut f = fixture();
        f.executor.tree.account = |uid| match uid {
            601 => Ok(false),
            602 => Err(Error::AccountLookup),
            _ => Ok(true),
        };
        let before = files(&f.root);
        assert_eq!(
            operation.run(&mut f).unwrap_err(),
            Error::AccountLookup,
            "{operation:?}"
        );
        assert_eq!(files(&f.root), before, "{operation:?}");
        assert!(!Journal::pending(&f.executor.tree).unwrap());
    }
}

#[test]
fn last_pruned_user_uninstalls_the_component() {
    for operation in [Operation::Activate, Operation::Remove] {
        let mut f = fixture();
        f.executor.remove(602).unwrap();
        let staging = prepare_staging(&f.executor.tree);
        let manifest = fs::read(f.source.root.join("payload.json")).unwrap();
        let retired = stage_copy(&staging, &f.source.root, &manifest);
        f.executor.tree.account = deleted;
        let outcome = operation.run(&mut f).unwrap();
        assert!(outcome.users.is_empty());
        assert_eq!(outcome.files, 0);
        assert!(!outcome.cleanup_pending);
        assert!(!f.enrollment_policy().exists());
        assert!(!retired.exists());
        assert!(!staging.exists());
        assert!(!f.policy(601).exists());
        assert!(!user_dir(&f, 601).exists());
        assert!(!f.executor.tree.resolve("adapters/helper").unwrap().exists());
        assert!(
            !f.executor
                .tree
                .tools
                .join(crate::identifiers::RUNTIME)
                .exists()
        );
    }
}

#[test]
fn faults_during_pruning_restore_previous_images_and_data() {
    for operation in Operation::ALL {
        let mut reached_success = false;
        for step in 0..32 {
            let mut f = fixture();
            if matches!(operation, Operation::Activate) {
                f.revise();
            }
            f.executor.tree.account = deleted;
            f.executor.fault = Some(Fault {
                remaining: step,
                crash: false,
            });
            let before = files(&f.root);
            match operation.run(&mut f) {
                Err(Error::Io) => {
                    assert_eq!(files(&f.root), before, "{operation:?} step {step}");
                    assert!(!Journal::pending(&f.executor.tree).unwrap());
                }
                Ok(outcome) => {
                    let minimum_steps = if matches!(operation, Operation::Activate) {
                        6
                    } else {
                        3
                    };
                    assert!(step >= minimum_steps, "{operation:?} step {step}");
                    assert_pruned(&f, &outcome.users);
                    reached_success = true;
                    break;
                }
                Err(error) => panic!("{operation:?} step {step}: {error:?}"),
            }
        }
        assert!(reached_success, "{operation:?}");
    }
}

#[test]
fn explicit_last_removal_uninstalls_but_keeps_that_users_data() {
    let mut f = fixture();
    f.executor.remove(601).unwrap();
    let staging = prepare_staging(&f.executor.tree);
    let manifest = fs::read(f.source.root.join("payload.json")).unwrap();
    let staged = stage_copy(&staging, &f.source.root, &manifest);
    let outcome = f.executor.remove(602).unwrap();
    assert!(outcome.users.is_empty());
    assert_eq!(outcome.files, 0);
    assert!(!outcome.cleanup_pending);
    assert!(!f.enrollment_policy().exists());
    assert!(!staged.exists());
    assert!(!staging.exists());
    assert!(
        !f.executor
            .tree
            .tools
            .join(crate::identifiers::RUNTIME)
            .exists()
    );
    assert_eq!(
        fs::read(user_dir(&f, 602).join("profiles.json")).unwrap(),
        b"602"
    );
}

#[test]
fn directory_error_preserves_an_interrupted_transaction() {
    let mut f = fixture();
    let tree = &f.executor.tree;
    let old = Receipt::load(tree).unwrap().unwrap();
    let plan = plan::Plan::remove(tree, &old, 601, BTreeSet::new()).unwrap();
    let journal = Journal::prepare(tree, &plan.wanted, &plan.before, BTreeSet::new()).unwrap();
    journal.suspend(tree).unwrap();
    image::set(
        tree,
        "receipt",
        plan.before["receipt"].as_ref(),
        plan.wanted["receipt"].as_ref(),
    )
    .unwrap();
    let before = files(&f.root);
    f.executor.tree.account = |uid| {
        if uid == 601 {
            Err(Error::AccountLookup)
        } else {
            Ok(true)
        }
    };
    for operation in Operation::ALL {
        assert_eq!(operation.run(&mut f).unwrap_err(), Error::AccountLookup);
        assert_eq!(files(&f.root), before);
        assert!(Journal::pending(&f.executor.tree).unwrap());
    }
}

#[test]
fn interrupted_prune_preparation_preserves_the_previous_images_and_data() {
    let f = fixture();
    let tree = &f.executor.tree;
    let _guard = tree.bootstrap().unwrap();
    let before = files(&f.root);
    let old = Receipt::load(tree).unwrap().unwrap();
    let plan = plan::Plan::remove(tree, &old, 603, BTreeSet::from([601])).unwrap();
    let journal = Journal::prepare(tree, &plan.wanted, &plan.before, plan.pruned_users).unwrap();
    assert_eq!(journal.entries[0].key, "policy/601");
    fs::remove_file(journal.root.join("backup-000")).unwrap();
    Journal::recover(tree).unwrap();
    assert_eq!(files(&f.root), before);
    assert!(!Journal::pending(tree).unwrap());
}

#[test]
fn recover_rejects_pruning_uid_without_policy_entry() {
    assert_recovery_rejects_pruning_list(InvalidPruning::NoPolicyEntry);
}

#[test]
fn recover_rejects_pruning_uid_with_policy_after_image() {
    assert_recovery_rejects_pruning_list(InvalidPruning::PolicyAfterImage);
}

#[test]
fn recover_rejects_pruning_uid_without_policy_before_image() {
    assert_recovery_rejects_pruning_list(InvalidPruning::NoPolicyBeforeImage);
}

#[derive(Clone, Copy, Debug)]
enum InvalidPruning {
    /// The journal removes another user's policy, never `policy/601`.
    NoPolicyEntry,
    /// `policy/601` is recorded but keeps an after image.
    PolicyAfterImage,
    /// `policy/601` is recorded as removed but had no before image.
    NoPolicyBeforeImage,
}

/// A journal that lists uid 601 for pruning without a matching removal of
/// `policy/601` is refused on recovery, both before and after its commit
/// marker, and leaves every file (user data and journal) untouched.
fn assert_recovery_rejects_pruning_list(case: InvalidPruning) {
    for committed in [true, false] {
        let f = fixture();
        let tree = &f.executor.tree;
        let _guard = tree.bootstrap().unwrap();
        let old = Receipt::load(tree).unwrap().unwrap();
        let receipt = plan::Plan::remove(tree, &old, 601, BTreeSet::new())
            .unwrap()
            .wanted
            .remove("receipt")
            .unwrap();
        let mut wanted = BTreeMap::from([("receipt".to_string(), receipt)]);
        match case {
            InvalidPruning::NoPolicyEntry => {
                wanted.insert("policy/602".into(), None);
            }
            InvalidPruning::PolicyAfterImage => {
                let current = image::snapshot(tree, "policy/601").unwrap();
                assert!(current.is_some());
                wanted.insert("policy/601".into(), current);
            }
            InvalidPruning::NoPolicyBeforeImage => {
                fs::remove_file(f.policy(601)).unwrap();
                wanted.insert("policy/601".into(), None);
            }
        }
        let before: BTreeMap<_, _> = wanted
            .keys()
            .map(|key| {
                let stamp = image::snapshot(tree, key).unwrap().map(|image| image.stamp);
                (key.clone(), stamp)
            })
            .collect();
        let journal = Journal::prepare(tree, &wanted, &before, BTreeSet::from([601])).unwrap();
        if committed {
            for (key, image) in &wanted {
                if !image::same(image.as_ref(), before[key].as_ref()) {
                    image::set(tree, key, before[key].as_ref(), image.as_ref()).unwrap();
                }
            }
            image::atomic(
                tree,
                &journal.root.join("settled"),
                &Image::new(b"after\n".to_vec(), 0o600),
            )
            .unwrap();
        }
        let pending = files(&f.root);
        let result = Journal::recover(tree);
        assert_eq!(
            fs::read(user_dir(&f, 601).join("profiles.json")).ok(),
            Some(b"601".to_vec()),
            "{case:?} committed={committed}: recovery deleted the user's data"
        );
        assert_eq!(
            result,
            Err(Error::RecoveryRequired),
            "{case:?} committed={committed}"
        );
        assert_eq!(
            files(&f.root),
            pending,
            "{case:?} committed={committed}: recovery changed data or journal"
        );
        assert!(Journal::pending(tree).unwrap());
        assert!(journal.root.join("manifest.json").is_file());
    }
}

/// Prepare the valid pruning of uid 601 and apply its after images.
fn committed_pruning(f: &Fixture) -> Journal {
    let tree = &f.executor.tree;
    let old = Receipt::load(tree).unwrap().unwrap();
    let plan = plan::Plan::remove(tree, &old, 603, BTreeSet::from([601])).unwrap();
    let journal = Journal::prepare(tree, &plan.wanted, &plan.before, plan.pruned_users).unwrap();
    journal.suspend(tree).unwrap();
    for (key, image) in &plan.wanted {
        let expected = if key.starts_with("policy/") {
            None
        } else {
            plan.before[key].as_ref()
        };
        image::set(tree, key, expected, image.as_ref()).unwrap();
    }
    image::atomic(
        tree,
        &journal.root.join("settled"),
        &Image::new(b"after\n".to_vec(), 0o600),
    )
    .unwrap();
    journal
}

fn assert_data_kept(f: &Fixture) {
    for uid in [601, 602] {
        assert_eq!(
            fs::read(user_dir(f, uid).join("profiles.json")).ok(),
            Some(uid.to_string().into_bytes()),
            "recovery deleted the data of user {uid}"
        );
    }
}

#[test]
fn committed_collection_keeps_data_while_the_receipt_still_lists_the_uid() {
    let f = fixture();
    let tree = &f.executor.tree;
    let _guard = tree.bootstrap().unwrap();
    let wanted = BTreeMap::from([("policy/601".to_string(), None)]);
    let before = BTreeMap::from([(
        "policy/601".to_string(),
        image::snapshot(tree, "policy/601")
            .unwrap()
            .map(|image| image.stamp),
    )]);
    let journal = Journal::prepare(tree, &wanted, &before, BTreeSet::from([601])).unwrap();
    image::set(tree, "policy/601", before["policy/601"].as_ref(), None).unwrap();
    image::atomic(
        tree,
        &journal.root.join("settled"),
        &Image::new(b"after\n".to_vec(), 0o600),
    )
    .unwrap();
    // The commit is settled, but collection refuses: the receipt keeps 601.
    assert_eq!(Journal::recover(tree), Ok(()));
    assert_data_kept(&f);
    let retired = tree.state.join(".installation-completed");
    assert!(retired.join("manifest.json").is_file());
    let pending = files(&f.root);
    assert_eq!(Journal::recover(tree), Err(Error::RecoveryRequired));
    assert_eq!(files(&f.root), pending);
    assert_data_kept(&f);
}

#[test]
fn committed_collection_rechecks_live_images_before_deleting_data() {
    let f = fixture();
    let tree = &f.executor.tree;
    let _guard = tree.bootstrap().unwrap();
    let policy = image::snapshot(tree, "policy/601").unwrap().unwrap();
    let journal = committed_pruning(&f);
    let retired = tree.state.join(".installation-completed");
    fs::rename(&journal.root, &retired).unwrap();
    // A policy for 601 reappears after the commit was retired.
    image::set(tree, "policy/601", None, Some(&policy)).unwrap();
    let pending = files(&f.root);
    let result = Journal::recover(tree);
    assert_data_kept(&f);
    assert_eq!(result, Err(Error::RecoveryRequired));
    assert_eq!(files(&f.root), pending);
    assert!(retired.join("manifest.json").is_file());
}

#[test]
fn recovery_refuses_a_pruning_journal_directory_that_is_not_private() {
    let f = fixture();
    let tree = &f.executor.tree;
    let _guard = tree.bootstrap().unwrap();
    let journal = committed_pruning(&f);
    fs::set_permissions(&journal.root, fs::Permissions::from_mode(0o750)).unwrap();
    let pending = files(&f.root);
    let result = Journal::recover(tree);
    assert_data_kept(&f);
    assert_eq!(result, Err(Error::RecoveryRequired));
    assert_eq!(files(&f.root), pending);
    assert_eq!(
        fs::metadata(&journal.root).unwrap().permissions().mode() & 0o7777,
        0o750
    );
}

#[test]
fn collection_refuses_a_retired_marker_directory_that_is_not_private() {
    let f = fixture();
    let tree = &f.executor.tree;
    let _guard = tree.bootstrap().unwrap();
    let retired = tree.state.join(".installation-completed");
    tree.directory(&retired, 0o700).unwrap();
    image::atomic(
        tree,
        &retired.join("settled"),
        &Image::new(b"after\n".to_vec(), 0o600),
    )
    .unwrap();
    fs::set_permissions(&retired, fs::Permissions::from_mode(0o750)).unwrap();
    let pending = files(&f.root);
    assert_eq!(Journal::recover(tree), Err(Error::RecoveryRequired));
    assert_eq!(files(&f.root), pending);
    assert!(retired.join("settled").is_file());
}

#[test]
fn recover_finishes_data_cleanup_after_the_prune_commit_marker() {
    let f = fixture();
    let tree = &f.executor.tree;
    f.seed_users(&[603]);
    tree.user(603).unwrap();
    let unlisted_profiles = user_dir(&f, 603).join("profiles.json");
    fs::write(&unlisted_profiles, b"603").unwrap();
    let _guard = tree.bootstrap().unwrap();
    let old = Receipt::load(tree).unwrap().unwrap();
    let plan = plan::Plan::remove(tree, &old, 603, BTreeSet::from([601])).unwrap();
    let journal = Journal::prepare(tree, &plan.wanted, &plan.before, plan.pruned_users).unwrap();
    journal.suspend(tree).unwrap();
    for (key, image) in &plan.wanted {
        let expected = if key.starts_with("policy/") {
            None
        } else {
            plan.before[key].as_ref()
        };
        image::set(tree, key, expected, image.as_ref()).unwrap();
    }
    image::atomic(
        tree,
        &journal.root.join("settled"),
        &Image::new(b"after\n".to_vec(), 0o600),
    )
    .unwrap();
    assert!(user_dir(&f, 601).exists());
    Journal::recover(tree).unwrap();
    assert_pruned(&f, &[602]);
    assert!(!f.policy(603).exists());
    assert_eq!(fs::read(&unlisted_profiles).unwrap(), b"603");
    assert!(!tree.state.join(".installation-completed").exists());
    Journal::recover(tree).unwrap();
    assert_pruned(&f, &[602]);
    assert_eq!(fs::read(unlisted_profiles).unwrap(), b"603");
}

#[test]
fn enrollment_replaces_the_last_deleted_account_in_one_transaction() {
    let mut f = fixture();
    f.executor.remove(602).unwrap();
    f.executor.tree.account = deleted;
    let outcome = f.executor.enroll(603).unwrap();
    assert_eq!(outcome.users, [603]);
    assert!(!outcome.cleanup_pending);
    assert!(!f.policy(601).exists());
    assert!(!user_dir(&f, 601).exists());
    assert!(f.policy(603).is_file());
    assert!(f.enrollment_policy().is_file());
}
