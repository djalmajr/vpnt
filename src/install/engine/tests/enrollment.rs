use super::invariants::files;
use super::*;

#[test]
fn enrollment_commits_policy_receipt_and_directory_once() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    assert_eq!(fixture.executor.enroll(602).unwrap().users, [602]);
    let tree = &fixture.executor.tree;
    let receipt = Receipt::load(tree).unwrap().unwrap();
    receipt.verify(tree).unwrap();
    assert_eq!(receipt.users.keys().copied().collect::<Vec<_>>(), [602]);
    assert!(fixture.policy(602).is_file());
    assert!(tree.state.join("users/602").is_dir());
    let before = files(&fixture.root);
    let inode = fs::metadata(fixture.policy(602)).unwrap().ino();
    assert!(matches!(
        fixture.executor.enroll(602),
        Err(Error::AlreadyEnrolled)
    ));
    assert_eq!(files(&fixture.root), before);
    assert_eq!(fs::metadata(fixture.policy(602)).unwrap().ino(), inode);
}

#[test]
fn enrollment_refuses_missing_receipt_inactive_component_and_invalid_accounts() {
    let mut fixture = Fixture::new();
    let before = files(&fixture.root);
    assert!(matches!(fixture.executor.enroll(602), Err(Error::Conflict)));
    assert_eq!(files(&fixture.root), before);

    fixture.activate().unwrap();
    let before = files(&fixture.root);
    for uid in [0, 500, 603, u32::MAX] {
        assert!(
            matches!(fixture.executor.enroll(uid), Err(Error::InvalidManifest)),
            "uid {uid}"
        );
        assert_eq!(files(&fixture.root), before);
    }
    fixture.seed_users(&[601]);
    fixture.executor.remove(601).unwrap();
    let before = files(&fixture.root);
    assert!(matches!(fixture.executor.enroll(602), Err(Error::Conflict)));
    assert_eq!(files(&fixture.root), before);
}

#[test]
fn enrollment_preserves_other_users_and_regenerates_their_policies() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    fixture.seed_users(&[601]);
    let prior = fs::read(fixture.policy(601)).unwrap();
    fixture.revise();
    fixture.activate().unwrap();
    assert_ne!(fs::read(fixture.policy(601)).unwrap(), prior);

    // Simulate a previous helper revision whose policy was retained in a
    // matching older receipt entry. Enrollment must generate it afresh.
    let tree = &fixture.executor.tree;
    let mut receipt = Receipt::load(tree).unwrap().unwrap();
    let original = receipt.users[&601].clone();
    let stale = Image::new(prior, 0o440);
    let current = image::snapshot(tree, "policy/601").unwrap().unwrap();
    let receipt_before = receipt.image().unwrap();
    receipt.users.insert(601, stale.stamp.hash.clone());
    image::set(tree, "policy/601", Some(&current.stamp), Some(&stale)).unwrap();
    image::set(
        tree,
        "receipt",
        Some(&receipt_before.stamp),
        Some(&receipt.image().unwrap()),
    )
    .unwrap();
    assert_eq!(fixture.executor.enroll(602).unwrap().users, [601, 602]);
    let tree = &fixture.executor.tree;
    let receipt = Receipt::load(tree).unwrap().unwrap();
    assert_eq!(receipt.users[&601], original);
    receipt.verify(tree).unwrap();
    for uid in [601, 602] {
        let expected = policy::sudoers(
            uid,
            &receipt.files["adapters/helper"].hash,
            &receipt.files["adapters/installer"].hash,
        )
        .unwrap();
        assert_eq!(fs::read(fixture.policy(uid)).unwrap(), expected.as_bytes());
    }
}

#[test]
fn enrollment_refuses_noncanonical_and_missing_approval_rules() {
    for case in ["receipt-matches-tamper", "missing"] {
        let mut fixture = Fixture::new();
        fixture.activate().unwrap();
        let tree = &fixture.executor.tree;
        let current = image::snapshot(tree, "policy/enroll").unwrap().unwrap();
        if case == "missing" {
            image::set(tree, "policy/enroll", Some(&current.stamp), None).unwrap();
        } else {
            let mut bytes = current.bytes;
            bytes.extend_from_slice(b"# unexpected comment\n");
            let changed = Image::new(bytes, 0o440);
            let mut old = Receipt::load(tree).unwrap().unwrap();
            let previous = old.image().unwrap();
            image::set(tree, "policy/enroll", Some(&current.stamp), Some(&changed)).unwrap();
            old.files.insert("policy/enroll".into(), changed.stamp);
            image::set(
                tree,
                "receipt",
                Some(&previous.stamp),
                Some(&old.image().unwrap()),
            )
            .unwrap();
        }
        let before = files(&fixture.root);
        assert!(
            matches!(fixture.executor.enroll(602), Err(Error::PolicyRejected)),
            "{case}"
        );
        assert_eq!(files(&fixture.root), before, "{case}");
    }
}

#[test]
fn enrollment_rolls_back_when_visudo_does_not_report_the_new_policy() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    let global = &fixture.executor.checks.global;
    fs::write(
        global,
        format!("@include {}\n", fixture.enrollment_policy().display()),
    )
    .unwrap();
    let before = files(&fixture.root);
    assert!(matches!(
        fixture.executor.enroll(602),
        Err(Error::PolicyRejected)
    ));
    assert_eq!(files(&fixture.root), before);
    assert!(!fixture.executor.tree.state.join("users/602").exists());
    assert!(!Journal::pending(&fixture.executor.tree).unwrap());
}

#[test]
fn enrollment_restores_previous_images_at_each_injected_write_failure() {
    for step in 0..4 {
        let mut fixture = Fixture::new();
        fixture.activate().unwrap();
        fixture.seed_users(&[601]);
        let before = files(&fixture.root);
        fixture.executor.fault = Some(Fault {
            remaining: step,
            crash: false,
        });
        assert!(
            matches!(fixture.executor.enroll(602), Err(Error::Io)),
            "step {step}"
        );
        assert_eq!(files(&fixture.root), before, "step {step}");
        assert!(!fixture.executor.tree.state.join("users/602").exists());
        assert!(!Journal::pending(&fixture.executor.tree).unwrap());
    }
}

#[test]
fn enrollment_waits_for_the_controller_and_recovers_pending_images() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    let tree = &fixture.executor.tree;
    let before = files(&fixture.root);
    let old = Receipt::load(tree).unwrap().unwrap();
    let interrupted = plan::Plan::enroll(tree, &old, 601, BTreeSet::new()).unwrap();
    let guard = tree.bootstrap().unwrap();
    Journal::prepare(
        tree,
        &interrupted.wanted,
        &interrupted.before,
        BTreeSet::new(),
    )
    .unwrap();
    image::set(
        tree,
        "policy/601",
        None,
        interrupted.wanted["policy/601"].as_ref(),
    )
    .unwrap();
    let interrupted_files = files(&fixture.root);
    assert!(matches!(
        fixture.executor.enroll(602),
        Err(Error::PreviousSessionFinishing)
    ));
    assert_eq!(files(&fixture.root), interrupted_files);
    drop(guard);
    assert_eq!(fixture.executor.enroll(602).unwrap().users, [602]);
    let after = files(&fixture.root);
    for (key, value) in before {
        if !key.ends_with(".installation.json") {
            assert_eq!(after[&key], value);
        }
    }
    assert!(!fixture.policy(601).exists());
    assert!(!Journal::pending(&fixture.executor.tree).unwrap());
}

#[test]
fn enrollment_refuses_without_a_receipt_before_waiting_for_the_controller() {
    let mut fixture = Fixture::new();
    let before = files(&fixture.root);
    let guard = fixture.executor.tree.bootstrap().unwrap();
    let result = fixture.executor.enroll(602);
    assert!(
        matches!(result, Err(Error::Conflict)),
        "{:?}",
        result.as_ref().err()
    );
    drop(guard);
    assert_eq!(files(&fixture.root), before);
}

#[test]
fn enrollment_checks_the_numeric_account_range_before_any_state() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    fixture.executor.tree.account = |_| Ok(true);
    let before = files(&fixture.root);
    let guard = fixture.executor.tree.bootstrap().unwrap();
    for uid in [0, 500, i32::MAX as u32 + 1, u32::MAX] {
        assert!(
            matches!(fixture.executor.enroll(uid), Err(Error::InvalidManifest)),
            "uid {uid}"
        );
    }
    drop(guard);
    assert_eq!(files(&fixture.root), before);
}

#[test]
fn account_lookup_requires_a_passwd_entry_for_the_exact_uid() {
    let uid = 601;
    assert_eq!(access::account_result(uid, 0, Some(uid)), Ok(true));
    assert_eq!(access::account_result(uid, 0, None), Ok(false));
    assert_eq!(
        access::account_result(uid, 0, Some(602)),
        Err(Error::AccountLookup)
    );
    for status in [libc::EIO, libc::ERANGE, libc::EAGAIN, libc::ENOENT] {
        assert_eq!(
            access::account_result(uid, status, None),
            Err(Error::AccountLookup)
        );
    }
}

#[test]
fn enrollment_refuses_before_writing_when_visudo_does_not_report_a_current_policy() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    fixture.seed_users(&[601]);
    fs::write(
        &fixture.executor.checks.global,
        format!("@include {}\n", fixture.enrollment_policy().display()),
    )
    .unwrap();
    let before = files(&fixture.root);
    assert!(matches!(
        fixture.executor.enroll(602),
        Err(Error::PolicyRejected)
    ));
    assert_eq!(files(&fixture.root), before);
    assert!(!fixture.executor.tree.state.join("users/602").exists());
    assert!(!Journal::pending(&fixture.executor.tree).unwrap());
}

#[test]
fn enrollment_checks_the_syntax_of_new_policies_before_writing() {
    let mut fixture = Fixture::new();
    fixture.activate().unwrap();
    fixture.seed_users(&[601]);
    let before = files(&fixture.root);
    let reject: fn(&[u8]) -> bool = |bytes| {
        bytes
            .windows(b"for numeric uid 602.".len())
            .any(|window| window == b"for numeric uid 602.")
    };
    checks::REJECT_SYNTAX.set(Some(reject));
    let result = fixture.executor.enroll(602);
    checks::REJECT_SYNTAX.set(None);
    assert!(
        matches!(result, Err(Error::PolicyRejected)),
        "{:?}",
        result.as_ref().err()
    );
    assert_eq!(files(&fixture.root), before);
    assert!(!fixture.executor.tree.state.join("users/602").exists());
    assert!(!Journal::pending(&fixture.executor.tree).unwrap());
}
