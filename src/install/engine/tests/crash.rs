use super::invariants::files;
use super::*;
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
#[ignore = "child harness executed by abrupt_process_exit_is_recovered_under_the_persistent_lock"]
fn abrupt_exit_child() {
    let root =
        fs::canonicalize(std::env::var_os("VPNT_ENGINE_TEST_ROOT").expect("child fixture root"))
            .unwrap();
    let fixtures =
        fs::canonicalize(std::env::current_dir().unwrap().join("output/fixtures")).unwrap();
    assert!(root.starts_with(fixtures) && root.extension().is_some_and(|e| e == "engine"));
    let tree = Tree::fixture(&root);
    payload::files::directory(&root, tree.owner, true).unwrap();
    let mut executor = Executor {
        tree,
        checks: Checks {
            global: root.join("sudoers"),
        },
        account: |uid| {
            assert_eq!(uid, 602);
            Ok(())
        },
        fault: Some(Fault {
            remaining: std::env::var("VPNT_ENGINE_TEST_STEP")
                .unwrap()
                .parse()
                .unwrap(),
            crash: true,
        }),
    };
    let result = if std::env::var_os("VPNT_ENGINE_TEST_ENROLL").is_some() {
        executor.enroll(602)
    } else {
        let source = Payload::inspect(&root.with_extension(""), unsafe { libc::getuid() }).unwrap();
        executor.activate(&source)
    };
    panic!("child completed without the expected exit: {result:?}");
}

#[test]
fn abrupt_process_exit_is_recovered_under_the_persistent_lock() {
    for step in 0..6 {
        let mut f = Fixture::new();
        f.activate().unwrap();
        f.seed_users(&[601]);
        let before = files(&f.root);
        f.revise();
        let path = f.executor.tree.state.join(".controller.lock");
        let inode = fs::metadata(&path).unwrap().ino();
        crash_child(&f.root, step, false);
        assert_eq!(f.policy(601).exists(), step >= 4, "policy ordering/{step}");
        let helper = f.executor.tree.resolve("adapters/helper").unwrap();
        let revised = fs::read(f.source.root.join("adapters/helper")).unwrap();
        assert_eq!(fs::read(helper).unwrap() == revised, step >= 2);
        assert_eq!(f.enrollment_policy().exists(), step == 0 || step == 5);
        if step == 5 {
            Receipt::load(&f.executor.tree)
                .unwrap()
                .unwrap()
                .verify(&f.executor.tree)
                .expect("policy may return only after matching binaries and receipt");
        }
        assert_eq!(
            access::admit(&f.executor.tree, 601),
            Err(Error::RecoveryRequired)
        );
        let guard = f.executor.tree.bootstrap().unwrap();
        Journal::recover(&f.executor.tree).unwrap();
        drop(guard);
        assert_eq!(files(&f.root), before, "crash prefix {step}");
        assert_eq!(fs::metadata(path).unwrap().ino(), inode);
        access::admit(&f.executor.tree, 601).unwrap();
    }
}

#[test]
fn enrollment_writes_receipt_after_policies_and_recovers_each_crash_prefix() {
    for step in 0..4 {
        let mut fixture = Fixture::new();
        fixture.activate().unwrap();
        fixture.seed_users(&[601]);
        let tree = &fixture.executor.tree;
        let before = files(&fixture.root);
        crash_child(&fixture.root, step, true);
        assert_eq!(fixture.policy(601).exists(), step >= 1, "step {step}");
        assert_eq!(fixture.policy(602).exists(), step >= 2, "step {step}");
        assert!(fixture.enrollment_policy().exists(), "step {step}");
        let receipt = Receipt::load(tree).unwrap().unwrap();
        assert_eq!(receipt.users.contains_key(&602), step == 3, "step {step}");
        assert_eq!(access::admit(tree, 602), Err(Error::RecoveryRequired));
        let _guard = tree.bootstrap().unwrap();
        Journal::recover(tree).unwrap();
        assert_eq!(files(&fixture.root), before, "step {step}");
    }
}

fn crash_child(root: &Path, step: usize, enroll: bool) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            "install::engine::tests::crash::abrupt_exit_child",
            "--nocapture",
        ])
        .env("VPNT_ENGINE_TEST_ROOT", root)
        .env("VPNT_ENGINE_TEST_STEP", step.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if enroll {
        command.env("VPNT_ENGINE_TEST_ENROLL", "1");
    } else {
        command.env_remove("VPNT_ENGINE_TEST_ENROLL");
    }
    let mut child = command.spawn().unwrap();
    let until = Instant::now() + Duration::from_secs(40);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= until {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("owned crash fixture exceeded its deadline");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(
        status.code(),
        Some(81),
        "child must exit after the intended write, step {step}"
    );
}
