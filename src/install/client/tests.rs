use super::*;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn enrollment_peer(root: &Path, outcome: &str, held: bool) -> Command {
    let mut command = Command::new("/usr/bin/python3");
    command
        .args([
            "-c",
            r#"import json,os,pathlib,socket,sys,time
root=pathlib.Path(sys.argv[1])
outcome,version,held=sys.argv[2:]
with socket.socket(fileno=0) as channel:
    def send(reply):
        channel.sendall((json.dumps(reply)+'\n').encode())
    (root/'enrolling').touch()
    if held == 'hold':
        until=time.monotonic()+10
        while not (root/'enroll-release').exists() and time.monotonic()<until:
            time.sleep(0.005)
        assert (root/'enroll-release').exists()
    send(dict(type='ready',format=1,version=version))
    request=json.loads(channel.makefile('rb').read())
    assert set(request)=={'id'}
    if outcome == 'enrolled':
        send(dict(type='enrolled',id=request['id'],uid=os.getuid()))
    else:
        send(dict(type='failed',id=request['id'],error=outcome))
"#,
        ])
        .arg(root)
        .args([
            outcome,
            crate::identifiers::COMPONENT_VERSION,
            if held { "hold" } else { "go" },
        ]);
    command
}
struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::current_dir()
            .unwrap()
            .join("output/fixtures")
            .join(format!(
                "vpnt-component-client-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
    fn command(&self, source: &str) -> Command {
        let path = self.root.join("child.py");
        fs::write(&path, source).unwrap();
        let mut c = Command::new("/usr/bin/python3");
        c.arg(path).arg(&self.root);
        c
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn until(mut check: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < end, "condition timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}
// Fixture-only guard: slow runners must not turn a setup wait into an
// unbounded hang, and a failure must name the step that stalled.
fn until_step(case: &str, label: &str, mut check: impl FnMut() -> bool) {
    let started = Instant::now();
    let end = started + Duration::from_secs(15);
    while !check() {
        assert!(
            Instant::now() < end,
            "condition timed out: {case}/{label} after {:?}",
            started.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
// After the child is reaped, publication has no fixture startup to wait for:
// keep the 15 s limit of the base test so a hidden completion is still caught.
fn until_finished(case: &str, mut check: impl FnMut() -> bool) {
    let started = Instant::now();
    let end = started + Duration::from_secs(15);
    while !check() {
        assert!(
            Instant::now() < end,
            "condition timed out: {case}/finished after {:?}",
            started.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
// The setup guard must explain itself: a stalled fixture is not evidence
// about the product, so include everything the test can still observe.
fn wait_for_marker(case: &str, path: &Path, op: &mut Operation, root: &Path) {
    let started = Instant::now();
    while !path.exists() {
        if started.elapsed() >= Duration::from_secs(15) {
            let result = op.poll();
            let mut files = fs::read_dir(root)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            files.sort();
            let stderr = fs::read_to_string(root.join("child.stderr")).unwrap_or_default();
            panic!(
                "condition timed out: {case}/waiting after {:?}: result={result:?} finished={} prepared={} files={files:?} stderr={stderr:?}",
                started.elapsed(),
                op.finished(),
                op.prepared()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn component_admission_accepts_599_seconds_and_rejects_expired_or_over_600() {
    for kind in [Kind::Install, Kind::Remove] {
        let command = || Command::new("/usr/bin/true");
        let mut admitted = Operation::fixture(
            kind,
            command(),
            "accepted-599".into(),
            Locale::EnUs,
            Instant::now() + Duration::from_secs(599),
        )
        .expect("599 seconds must be admitted");
        until(|| admitted.prepared());
        admitted.close();
        until(|| admitted.finished());
        assert_eq!(admitted.poll(), Some(Err(Error::Canceled)));
        for duration in [Duration::ZERO, Duration::from_secs(601)] {
            let expires = Instant::now() + duration;
            let rejected =
                Operation::fixture(kind, command(), "refused".into(), Locale::EnUs, expires);
            assert!(
                matches!(rejected, Err(Error::Expired)),
                "zero or >600 seconds must be refused"
            );
        }
    }
}

#[test]
fn admitted_component_process_cannot_start_before_the_controller_releases_its_gate() {
    let f = Fixture::new();
    let mut unreleased = Operation::fixture(
        Kind::Install,
        f.command("import pathlib,sys\npathlib.Path(sys.argv[1], 'started').touch()\n"),
        "unreleased-1".into(),
        Locale::EnUs,
        Instant::now() + Duration::from_millis(200),
    )
    .unwrap();
    until(|| unreleased.finished());
    assert_eq!(unreleased.poll(), Some(Err(Error::Expired)));
    assert!(
        !f.root.join("started").exists(),
        "an unreleased gate must never spawn"
    );
    let command =
        f.command("import pathlib,sys\npathlib.Path(sys.argv[1], 'started').write_text('yes')\n");
    let mut op = Operation::fixture(
        Kind::Install,
        command,
        "install-1".into(),
        Locale::EnUs,
        Instant::now() + Duration::from_secs(30),
    )
    .expect("the operation must prepare asynchronously");
    until(|| op.prepared());
    assert!(!f.root.join("started").exists());
    assert!(op.poll().is_none() && !op.finished());
    op.proceed();
    until(|| op.finished());
    assert!(f.root.join("started").exists());
    assert_eq!(
        op.poll(),
        Some(Ok(Receipt::Installed {
            helper_sha256: "a".repeat(64)
        }))
    );
}

#[test]
fn deadline_or_cancel_before_handoff_never_launches_a_component_process() {
    for cancel in [true, false] {
        let f = Fixture::new();
        let mut op = Operation::fixture(
            Kind::Install,
            f.command("import pathlib,sys\npathlib.Path(sys.argv[1], 'started').touch()\n"),
            "pending-1".into(),
            Locale::EnUs,
            Instant::now() + Duration::from_millis(300),
        )
        .unwrap();
        until(|| op.prepared());
        if cancel {
            op.close();
        }
        until(|| op.finished());
        assert_eq!(
            op.poll(),
            Some(Err(if cancel {
                Error::Canceled
            } else {
                Error::Expired
            }))
        );
        op.proceed();
        assert!(!f.root.join("started").exists());
    }
}

#[test]
fn expired_operation_is_reported_but_its_live_child_is_never_killed_or_treated_as_finished() {
    let f = Fixture::new();
    let source = "import pathlib,sys,time\np=pathlib.Path(sys.argv[1])\n(p/'started').touch()\ndeadline=time.monotonic()+5\nwhile not (p/'release').exists() and time.monotonic()<deadline:time.sleep(0.005)\nassert (p/'release').exists()\n(p/'finished').touch()\n";
    let mut op = Operation::fixture(
        Kind::Install,
        f.command(source),
        "held-1".into(),
        Locale::EnUs,
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap();
    until(|| op.prepared());
    op.proceed();
    until(|| f.root.join("started").exists());
    let mut reported = None;
    until(|| {
        reported = op.poll();
        reported.is_some()
    });
    assert_eq!(reported, Some(Err(Error::Expired)));
    assert!(!op.finished() && !f.root.join("finished").exists());
    fs::write(f.root.join("release"), b"").unwrap();
    until(|| op.finished());
    assert!(f.root.join("finished").exists());
    assert!(
        op.poll().is_none(),
        "late exit cannot publish a second receipt"
    );
}

fn removal(f: &Fixture, case: &str, expires: Duration) -> Operation {
    let mut command = f.command(include_str!(
        "../../../tests/fixtures/component-client/peer.py"
    ));
    command
        .arg(crate::identifiers::COMPONENT_VERSION)
        .arg(case)
        .arg(crate::helper::paths::ASKPASS)
        .env("VPNT_TEST_UNTRUSTED", "not inherited");
    let op = Operation::fixture(
        Kind::Remove,
        command,
        "remove-1".into(),
        Locale::PtBr,
        Instant::now() + expires,
    )
    .unwrap();
    until(|| op.prepared());
    op.proceed();
    op
}

#[test]
fn removal_receipt_and_eof_do_not_report_success_before_the_owned_child_has_exited() {
    let held = Fixture::new();
    // Short on purpose: this case must expire while the child is held.
    let mut held_op = removal(&held, "held", Duration::from_secs(2));
    let mut premature = None;
    until(|| {
        premature = held_op.poll();
        premature.is_some()
    });
    assert_eq!(
        premature,
        Some(Err(Error::Expired)),
        "a receipt cannot complete while its child remains alive"
    );
    assert!(!held_op.finished());
    fs::write(held.root.join("release"), b"").unwrap();
    until(|| held_op.finished());
    assert!(
        held_op.poll().is_none(),
        "exit after expiry cannot publish again"
    );
    let f = Fixture::new();
    let mut op = removal(&f, "held", Duration::from_secs(30));
    until(|| f.root.join("receipt").exists());
    assert!(!op.finished() && op.poll().is_none());
    let request: serde_json::Value =
        serde_json::from_slice(&fs::read(f.root.join("request")).unwrap()).unwrap();
    assert_eq!(request, serde_json::json!({"id":"remove-1"}));
    fs::write(f.root.join("release"), b"").unwrap();
    until(|| op.finished());
    assert_eq!(
        op.poll(),
        Some(Ok(Receipt::Removed {
            component_present: true
        }))
    );
}

#[test]
fn incompatible_wrong_extra_or_excessive_removal_replies_never_commit_and_exit_must_succeed() {
    for case in [
        "format",
        "version",
        "id",
        "unknown",
        "extra",
        "oversized",
        "exit",
    ] {
        let f = Fixture::new();
        let mut op = removal(&f, case, Duration::from_secs(30));
        until(|| op.finished());
        let expected = match case {
            "format" | "version" => Error::Incompatible,
            "exit" => Error::Unavailable,
            _ => Error::InvalidReply,
        };
        assert_eq!(op.poll(), Some(Err(expected)), "{case}");
    }
}

#[test]
fn component_launches_have_fixed_programs_arguments_and_no_shell_or_saved_state_reset() {
    let package = std::path::Path::new("/private/fixture/package $(not-a-command).pkg");
    let install = plan::install_command(package);
    assert_eq!(install.get_program(), "/usr/bin/open");
    assert_eq!(
        install.get_args().collect::<Vec<_>>(),
        [
            "-W",
            "-n",
            "-b",
            "com.apple.installer",
            package.to_str().unwrap()
        ]
    );
    let remove = plan::remove_command();
    assert_eq!(remove.get_program(), "/usr/bin/sudo");
    assert_eq!(
        remove.get_args().collect::<Vec<_>>(),
        ["-A", "-k", "--", crate::helper::paths::INSTALLER, "remove"]
    );
    let enroll = plan::enroll_command();
    assert_eq!(enroll.get_program(), "/usr/bin/sudo");
    assert_eq!(
        enroll.get_args().collect::<Vec<_>>(),
        ["-A", "-k", "--", crate::helper::paths::HELPER, "enroll"]
    );
}

#[test]
fn enrollment_accepts_only_the_account_and_validated_already_enrolled_reply() {
    use crate::install::Error as Refusal;
    let source = r#"import json,os,socket,sys
s=socket.socket(fileno=0)
def send(reply):
    s.sendall((json.dumps(reply)+'\n').encode())
assert os.environ['SUDO_ASKPASS'] == sys.argv[4]
assert os.environ['VPNT_AUTH_LOCALE'] == 'pt-BR'
assert int(os.environ['VPNT_AUTH_UNTIL_NS']) > 0
case=sys.argv[2]
send(dict(type='ready',format=1,version=sys.argv[3]))
req=json.loads(s.makefile('rb').read())
assert req == {'id':'enroll-1'}
id = 'other' if case == 'wrong-id' else req['id']
if case in ('success', 'wrong-uid'):
    send(dict(type='enrolled',id=id,uid=os.getuid() + (case == 'wrong-uid')))
elif case == 'wrong-kind':
    send(dict(type='removed',id=id,component_present=True))
else:
    error = 'identity_mismatch' if case == 'identity' else 'already_enrolled'
    send(dict(type='failed',id=id,error=error))
    if case == 'extra':
        send(dict(type='failed',id=id,error=error))
"#;
    for (case, expected) in [
        ("success", Ok(Receipt::Enrolled)),
        ("already", Ok(Receipt::Enrolled)),
        ("identity", Err(Error::Rejected(Refusal::IdentityMismatch))),
        ("wrong-id", Err(Error::InvalidReply)),
        ("wrong-uid", Err(Error::InvalidReply)),
        ("wrong-kind", Err(Error::InvalidReply)),
        ("extra", Err(Error::InvalidReply)),
    ] {
        let fixture = Fixture::new();
        let mut command = fixture.command(source);
        command.args([
            case,
            crate::identifiers::COMPONENT_VERSION,
            crate::helper::paths::ASKPASS,
        ]);
        let mut op = Operation::fixture(
            Kind::Enroll,
            command,
            "enroll-1".into(),
            Locale::PtBr,
            Instant::now() + Duration::from_secs(15),
        )
        .unwrap();
        until(|| op.prepared());
        op.proceed();
        until(|| op.finished());
        assert_eq!(op.poll(), Some(expected), "{case}");
    }
}

#[test]
fn removal_reply_wait_keeps_the_absolute_deadline_and_cancellation() {
    for cancel in [false, true] {
        let case = if cancel { "cancel" } else { "deadline" };
        let f = Fixture::new();
        let mut command = f.command(
            r#"import json,pathlib,socket,sys,time
p=pathlib.Path(sys.argv[1]);s=socket.socket(fileno=0)
sys.stderr=open(p/'child.stderr','w')
s.sendall((json.dumps(dict(type='ready',format=1,version=sys.argv[2]))+'\n').encode())
r=json.loads(s.makefile('rb').read())
(p/'waiting').touch()
# The reply is owned by the fixture, not by the test's result: it is sent
# as soon as the test writes 'done' after observing the result. A worker
# that extends or ignores the deadline therefore still receives it and is
# refused by the assertions below. The cap is only a fixture guard.
deadline=time.monotonic()+60
while not (p/'done').exists() and time.monotonic()<deadline:time.sleep(0.005)
if not (p/'done').exists(): raise SystemExit(0)
try:
 s.sendall((json.dumps(dict(type='removed',id=r['id'],component_present=False))+'\n').encode())
except BrokenPipeError:
 pass
s.close()
"#,
        );
        command.arg(crate::identifiers::COMPONENT_VERSION);
        // Property: Expired must be published at 24 s, before the reply that
        // is released just after the result is observed. 18 s lost a run here
        // (child still starting when the worker closed its socket), so 24 s
        // adds 6 s of setup margin. The 3.5 s ceiling is the shared readiness
        // limit: correct with a supported 3 s pause publishes by 27 s, leaving
        // 0.5 s; a 3 s drift is accepted, while 4 s or more is refused. A
        // worker extended by 10 s or 600 s has no result inside the window;
        // one that reads late publishes a Removed receipt, refused below.
        // The 60 s cap is only a fixture guard.
        let expires = Instant::now() + Duration::from_secs(24);
        let mut op = Operation::fixture(
            Kind::Remove,
            command,
            "bounded-removal".into(),
            Locale::EnUs,
            expires,
        )
        .unwrap();
        until_step(case, "prepared", || op.prepared());
        op.proceed();
        wait_for_marker(case, &f.root.join("waiting"), &mut op, &f.root);
        if cancel {
            op.close();
        }
        let floor = if cancel { Instant::now() } else { expires };
        let ceiling = floor + Duration::from_millis(3500);
        let mut result = None;
        while result.is_none() {
            if let Some(observed) = op.poll() {
                assert!(
                    Instant::now() >= floor,
                    "{case}: deadline violated: {observed:?} published before the floor at {:?} (now {:?})",
                    floor,
                    Instant::now()
                );
                result = Some(observed);
                break;
            }
            assert!(
                Instant::now() < ceiling,
                "{case}: deadline ignored: no result by {:?} (floor {:?})",
                ceiling,
                floor
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            result,
            Some(Err(if cancel {
                Error::Canceled
            } else {
                Error::Expired
            }))
        );
        assert!(
            !op.finished(),
            "a live child must retain exclusion after an error"
        );
        // The child is no longer needed: release its reply and let it exit.
        fs::write(f.root.join("done"), b"").unwrap();
        until_finished(case, || op.finished());
        assert!(op.poll().is_none(), "a late reply cannot publish success");
    }
}

#[test]
fn removal_terminal_eof_can_arrive_after_the_request_write_budget() {
    let f = Fixture::new();
    let mut command = f.command(
        r#"import json,socket,sys,time
s=socket.socket(fileno=0)
s.sendall((json.dumps(dict(type='ready',format=1,version=sys.argv[2]))+'\n').encode())
r=json.loads(s.makefile('rb').read())
s.sendall((json.dumps(dict(type='removed',id=r['id'],component_present=False))+'\n').encode())
time.sleep(5.3)
s.shutdown(socket.SHUT_WR);s.close()
"#,
    );
    command.arg(crate::identifiers::COMPONENT_VERSION);
    let mut op = Operation::fixture(
        Kind::Remove,
        command,
        "delayed-eof".into(),
        Locale::EnUs,
        Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    until(|| op.prepared());
    op.proceed();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !op.finished() {
        assert!(Instant::now() < deadline, "remover did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        op.poll(),
        Some(Ok(Receipt::Removed {
            component_present: false
        }))
    );
}

#[test]
fn removal_client_preserves_previous_session_finishing_from_installer() {
    let fixture = Fixture::new();
    let source = r#"import json,socket
s=socket.socket(fileno=0)
s.sendall((json.dumps({'type':'ready','format':1,'version':'VERSION'})+'\n').encode())
data=b''
while not data.endswith(b'\n'):
    part=s.recv(4096)
    if not part: break
    data+=part
request=json.loads(data)
s.sendall((json.dumps({'type':'failed','id':request['id'],'error':'previous_session_finishing'})+'\n').encode())
s.shutdown(socket.SHUT_WR)
s.close()
"#.replace("VERSION", crate::identifiers::COMPONENT_VERSION);
    let mut operation = Operation::fixture(
        Kind::Remove,
        fixture.command(&source),
        "remove-finishing".into(),
        Locale::EnUs,
        Instant::now() + Duration::from_secs(4),
    )
    .unwrap();
    until(|| operation.prepared());
    operation.proceed();
    until(|| operation.finished());
    assert_eq!(
        operation.poll(),
        Some(Err(Error::Rejected(
            crate::install::Error::PreviousSessionFinishing
        )))
    );
}

#[test]
fn update_command_has_exact_sudo_arguments_and_validates_its_inputs() {
    let hash = "a".repeat(64);
    let command = plan::update_command(&hash, 123, "TESTTEAM01").unwrap();
    assert_eq!(command.get_program(), "/usr/bin/sudo");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            "-A",
            "-k",
            "--",
            "/bin/sh",
            "-c",
            include_str!("update.sh"),
            "vpnt",
            hash.as_str(),
            "123",
            "TESTTEAM01",
        ]
    );
    for (bad_hash, bad_size, bad_team) in [
        ("A".repeat(64), 1u64, "TESTTEAM01"),
        ("a".repeat(63), 1, "TESTTEAM01"),
        (hash.clone(), 0, "TESTTEAM01"),
        (hash.clone(), 300 * 1024 * 1024 + 1, "TESTTEAM01"),
        (hash.clone(), 1, "testteam01"),
        (hash.clone(), 1, "TESTTEAM1"),
        (hash.clone(), 1, "TESTTEAM011"),
    ] {
        assert!(plan::update_command(&bad_hash, bad_size, bad_team).is_none());
    }
    assert!(plan::update_command(&hash, 300 * 1024 * 1024, "TESTTEAM01").is_some());
}

#[test]
fn password_path_needs_signed_askpass_and_admin_together() {
    assert!(plan::password_eligible_for(true, true, true));
    for (signed, askpass, admin) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
        (false, false, false),
    ] {
        assert!(
            !plan::password_eligible_for(signed, askpass, admin),
            "missing a condition must keep the Installer command"
        );
    }
}

#[test]
fn an_account_with_more_groups_than_the_first_guess_keeps_them_all() {
    let output = Command::new("/usr/bin/id").arg("-G").output().unwrap();
    let mut expected = String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(|id| id.parse::<libc::c_int>().unwrap())
        .collect::<Vec<_>>();
    expected.sort_unstable();
    expected.dedup();
    assert!(expected.len() > 1);
    for room in [0, 1, expected.len() - 1, 64] {
        let mut groups = plan::account_groups(unsafe { libc::getuid() }, room).unwrap();
        groups.sort_unstable();
        groups.dedup();
        assert_eq!(groups, expected, "first guess {room}");
    }
    assert_eq!(plan::account_groups(4_000_000_000, 16), None);
}

#[test]
fn helper_matches_only_the_installed_digest() {
    use sha2::{Digest, Sha256};
    let empty = format!("{:x}", Sha256::digest(b""));
    assert!(plan::helper_matches(b"", &empty));
    assert!(!plan::helper_matches(b"other", &empty));
    assert!(!plan::helper_matches(b"", &"0".repeat(64)));
}

fn update_operation(f: &Fixture, source: &str, package: &Path, package_bytes: &[u8]) -> Operation {
    fs::write(package, package_bytes).unwrap();
    let file = fs::File::open(package).unwrap();
    let mut command = f.command(source);
    command.arg(&f.root);
    Operation::fixture_update(
        Kind::Install,
        command,
        file,
        "update-1".into(),
        Locale::PtBr,
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap()
}

#[test]
fn update_fixture_receives_askpass_environment_and_the_package_descriptor() {
    let f = Fixture::new();
    let package = f.root.join("component.pkg");
    let source = r#"import os,pathlib,sys
p=pathlib.Path(sys.argv[1])
assert os.environ['SUDO_ASKPASS'] == '/Library/PrivilegedHelperTools/vpnt-askpass'
assert os.environ['VPNT_AUTH_LOCALE'] == 'pt-BR'
assert int(os.environ['VPNT_AUTH_UNTIL_NS']) > 0
assert os.environ['PATH'] == '/usr/bin:/bin:/usr/sbin:/sbin'
assert os.environ['LANG'] == 'C' and os.environ['LC_ALL'] == 'C'
assert os.getcwd() == '/'
(p/'stdin').write_bytes(sys.stdin.buffer.read())
(p/'calls').write_text('1')
"#;
    // The askpass path in the assertion is paths::ASKPASS; keep it honest.
    let source = source.replace(
        "/Library/PrivilegedHelperTools/vpnt-askpass",
        crate::helper::paths::ASKPASS,
    );
    let mut op = update_operation(&f, &source, &package, b"fixture-package");
    until(|| op.prepared());
    assert!(op.updating());
    op.proceed();
    until(|| op.finished());
    assert_eq!(
        op.poll(),
        Some(Ok(Receipt::Installed {
            helper_sha256: "a".repeat(64)
        }))
    );
    assert_eq!(fs::read(f.root.join("stdin")).unwrap(), b"fixture-package");
    assert_eq!(fs::read_to_string(f.root.join("calls")).unwrap(), "1");
}

#[test]
fn update_descriptor_is_pinned_against_a_replaced_package_path() {
    let f = Fixture::new();
    let package = f.root.join("component.pkg");
    let source = "import pathlib,sys\npathlib.Path(sys.argv[1],'stdin').write_bytes(sys.stdin.buffer.read())\n";
    let mut op = update_operation(&f, source, &package, b"original-package");
    until(|| op.prepared());
    fs::rename(&package, f.root.join("original.pkg")).unwrap();
    fs::write(&package, b"replaced-package").unwrap();
    op.proceed();
    until(|| op.finished());
    assert_eq!(
        op.poll(),
        Some(Ok(Receipt::Installed {
            helper_sha256: "a".repeat(64)
        }))
    );
    assert_eq!(fs::read(f.root.join("stdin")).unwrap(), b"original-package");
}

#[test]
fn update_exit_codes_map_to_canceled_rejected_or_untrusted() {
    for (code, expected) in [
        (1, Error::Canceled),
        (2, Error::Unavailable),
        (71, Error::Rejected(crate::install::Error::Io)),
        (72, Error::Rejected(crate::install::Error::Io)),
        (73, Error::Rejected(crate::install::Error::Io)),
        (74, Error::Rejected(crate::install::Error::Integrity)),
        (75, Error::Untrusted),
        (76, Error::Untrusted),
        (77, Error::Untrusted),
        (78, Error::Rejected(crate::install::Error::Incompatible)),
        (79, Error::Rejected(crate::install::Error::Io)),
    ] {
        let f = Fixture::new();
        let package = f.root.join("component.pkg");
        let source = format!("import sys\nsys.stdin.buffer.read()\nraise SystemExit({code})\n");
        let mut op = update_operation(&f, &source, &package, b"package");
        until(|| op.prepared());
        op.proceed();
        until(|| op.finished());
        assert_eq!(op.poll(), Some(Err(expected)), "exit {code}");
    }
    for code in [71, 72, 73, 74, 75, 76, 77, 78, 79] {
        assert_ne!(
            worker::update_exit_error(code),
            Error::Unavailable,
            "script code {code} must not fall through to Unavailable"
        );
    }
}

#[test]
fn update_script_is_valid_sh() {
    let status = std::process::Command::new("/bin/sh")
        .args(["-n", "src/install/client/update.sh"])
        .status()
        .unwrap();
    assert!(status.success());
}

fn write_fixture_tool(dir: &Path, name: &str, source: &str) {
    let path = dir.join(name);
    fs::write(&path, source).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn update_script_copy(bin: &Path) -> (Fixture, PathBuf) {
    let f = Fixture::new();
    let shipped = fs::read_to_string("src/install/client/update.sh").unwrap();
    let needle = "PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH";
    assert!(shipped.contains(needle));
    let copy = shipped.replace(
        needle,
        &format!(
            "PATH={}:/usr/bin:/bin:/usr/sbin:/sbin; export PATH",
            bin.display()
        ),
    );
    let path = f.root.join("update.sh");
    fs::write(&path, copy).unwrap();
    (f, path)
}

fn work_entries(root: &Path) -> Vec<String> {
    fs::read_dir(root)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn update_script_refuses_each_bad_input_with_its_code_and_leaves_no_folder() {
    use sha2::{Digest, Sha256};
    let package: &[u8] = b"fixture-package";
    let hash = format!("{:x}", Sha256::digest(package));
    let size = package.len();
    let bin = std::env::current_dir()
        .unwrap()
        .join("output/fixtures")
        .join(format!(
            "vpnt-update-tools-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&bin).unwrap();
    write_fixture_tool(
        &bin,
        "stat",
        "#!/usr/bin/python3\nimport os,pathlib,sys\nsize=str(os.path.getsize(sys.argv[3]))\npathlib.Path(os.environ['VPNT_TEST_INSTALLER_MARKER']+'.size').write_text(size)\nprint(size)\n",
    );
    write_fixture_tool(
        &bin,
        "openssl",
        "#!/usr/bin/python3\nimport hashlib,sys\nprint(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()+'  -')\n",
    );
    write_fixture_tool(
        &bin,
        "pkgutil",
        r#"#!/usr/bin/python3
import os,sys
mode=os.environ.get('VPNT_TEST_PKGUTIL','good')
if mode=='fail':
    raise SystemExit(1)
if mode=='bad-status':
    print('   Status: not signed')
    print('    1. Developer ID Installer: Fictional (TESTTEAM01)')
elif mode=='bad-team':
    print('   Status: signed by a developer certificate issued by Apple for distribution')
    print('    1. Developer ID Installer: Fictional (OTHERTEAM2)')
else:
    print('   Status: signed by a developer certificate issued by Apple for distribution')
    print('    1. Developer ID Installer: Fictional (TESTTEAM01)')
"#,
    );
    write_fixture_tool(
        &bin,
        "installer",
        r#"#!/usr/bin/env python3
import os,pathlib,signal
pathlib.Path(os.environ['VPNT_TEST_INSTALLER_MARKER']).write_text('called')
mode=os.environ['VPNT_TEST_PKGUTIL']
if mode=='installer-fail':
    raise SystemExit(1)
if mode=='signal':
    os.kill(os.getppid(), signal.SIGTERM)
"#,
    );
    // mktemp as the ordinary user cannot write /private/var/db; the fixture
    // makes the same kind of directory under a writable fixture root.
    write_fixture_tool(
        &bin,
        "mktemp",
        r#"#!/usr/bin/python3
import os,pathlib,secrets
root=pathlib.Path(os.environ['VPNT_TEST_WORK_ROOT'])
root.mkdir(parents=True, exist_ok=True)
path=root/('vpnt-update.'+secrets.token_hex(5))
path.mkdir()
print(path)
"#,
    );
    let run = |case: &str, hash_arg: &str, size_arg: u64, team: &str, mode: &str| {
        let marker = bin.join(format!("marker-{case}"));
        let _ = fs::remove_file(&marker);
        let (_f, script) = update_script_copy(&bin);
        let pkg = _f.root.join("package");
        let work_root = _f.root.join("work");
        fs::write(&pkg, package).unwrap();
        fs::create_dir_all(&work_root).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg(&script)
            .args([hash_arg, &size_arg.to_string(), team])
            .env("VPNT_TEST_PKGUTIL", mode)
            .env("VPNT_TEST_INSTALLER_MARKER", &marker)
            .env("VPNT_TEST_WORK_ROOT", &work_root)
            .stdin(fs::File::open(&pkg).unwrap())
            .output()
            .unwrap();
        assert!(
            work_entries(&work_root).is_empty(),
            "{case}: work directory left behind"
        );
        (output.status.code(), marker.exists())
    };
    // Good case: installer runs on the checked copy.
    let (code, called) = run("good", &hash, size as u64, "TESTTEAM01", "good");
    assert_eq!((code, called), (Some(0), true), "good case");
    // A failed installation is never a success, not even over the same helper.
    let (code, called) = run("failed", &hash, size as u64, "TESTTEAM01", "installer-fail");
    assert_eq!((code, called), (Some(79), true), "failed installation");
    let (code, called) = run("signal", &hash, size as u64, "TESTTEAM01", "signal");
    assert_eq!((code, called), (Some(72), true), "stopped by a signal");
    // Root copies one byte more than the declared size, never the whole input.
    let (code, called) = run("long", &hash, 3, "TESTTEAM01", "good");
    assert_eq!((code, called), (Some(74), false), "longer input");
    let copied = bin.join("marker-long.size");
    assert_eq!(fs::read_to_string(copied).unwrap(), "4");
    for (case, hash_arg, size_arg, team, mode, expected) in [
        (
            "bad-hash",
            "0".repeat(64),
            size as u64,
            "TESTTEAM01",
            "good",
            75,
        ),
        (
            "bad-size",
            hash.clone(),
            size as u64 + 1,
            "TESTTEAM01",
            "good",
            74,
        ),
        (
            "bad-status",
            hash.clone(),
            size as u64,
            "TESTTEAM01",
            "bad-status",
            77,
        ),
        (
            "bad-team",
            hash.clone(),
            size as u64,
            "OTHERTEAM2",
            "good",
            78,
        ),
        (
            "bad-team-sig",
            hash.clone(),
            size as u64,
            "TESTTEAM01",
            "bad-team",
            78,
        ),
        (
            "pkgutil-fail",
            hash.clone(),
            size as u64,
            "TESTTEAM01",
            "fail",
            76,
        ),
    ] {
        let (code, called) = run(case, &hash_arg, size_arg, team, mode);
        assert_eq!(code, Some(expected), "{case}");
        assert!(!called, "{case}: installer must not run");
    }
    let _ = fs::remove_dir_all(&bin);
}

#[test]
fn update_script_exits_71_when_mktemp_fails() {
    let bin = std::env::current_dir()
        .unwrap()
        .join("output/fixtures")
        .join(format!(
            "vpnt-update-mktemp-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&bin).unwrap();
    write_fixture_tool(&bin, "mktemp", "#!/bin/sh\nexit 1\n");
    let (_f, script) = update_script_copy(&bin);
    let output = std::process::Command::new("/bin/sh")
        .arg(&script)
        .args(["0".repeat(64).as_str(), "1", "TESTTEAM01"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(71));
    let _ = fs::remove_dir_all(&bin);
}

#[test]
fn update_cancel_starts_one_child_and_leaves_the_operation_finished() {
    let f = Fixture::new();
    let package = f.root.join("component.pkg");
    let source = "import pathlib,sys\np=pathlib.Path(sys.argv[1])\n(p/'calls').write_text((p/'calls').read_text() if (p/'calls').exists() else '')\n(p/'calls').write_text(str(int((p/'calls').read_text() or '0')+1))\nsys.stdin.buffer.read()\nraise SystemExit(1)\n";
    let mut op = update_operation(&f, source, &package, b"package");
    until(|| op.prepared());
    op.proceed();
    until(|| op.finished());
    assert_eq!(op.poll(), Some(Err(Error::Canceled)));
    assert_eq!(fs::read_to_string(f.root.join("calls")).unwrap(), "1");
    assert!(op.poll().is_none());
}
