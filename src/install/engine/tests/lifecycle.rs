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
fn recover_finishes_data_cleanup_after_the_prune_commit_marker() {
    let f = fixture();
    let tree = &f.executor.tree;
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
    Journal::recover(tree).unwrap();
    assert_pruned(&f, &[602]);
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
