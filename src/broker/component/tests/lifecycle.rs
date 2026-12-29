use super::*;
mod preferences;
use std::sync::Mutex;
struct Harness {
    broker: Broker<Secrets>,
    old: Peer,
    _next: Peer,
    calls: Arc<AtomicUsize>,
    removes: Arc<AtomicUsize>,
    /// Each operation that started, in order.
    started: Arc<Mutex<Vec<Kind>>>,
    root: std::path::PathBuf,
}
impl Harness {
    fn new(next_mode: &str, source: &str) -> Self {
        let mut old = Peer::new("flow");
        let mut next = Peer::new(next_mode);
        let removes = Arc::new(AtomicUsize::new(0));
        let mut broker = Broker::new(Some(old.take()), Secrets(removes.clone()));
        wait(|| broker.snapshot().helper == "installed");
        let calls = Arc::new(AtomicUsize::new(0));
        let attempts = calls.clone();
        let mut client = Some(next.take());
        broker.retry = Some(retry::Retry::fixture(move || {
            attempts.fetch_add(1, Ordering::Relaxed);
            client.take().ok_or(Error::Unavailable)
        }));
        let root = old.root().to_owned();
        let script = root.join("operation.py");
        fs::write(&script, source).unwrap();
        let directory = root.clone();
        let started = Arc::new(Mutex::new(Vec::new()));
        let operations = started.clone();
        broker.component.connect = Box::new(move |kind, id, locale, expires| {
            operations.lock().unwrap().push(kind);
            if kind == Kind::Enroll {
                return Operation::fixture(
                    kind,
                    enrollment_peer(&directory, "enrolled", false),
                    id,
                    locale,
                    expires,
                );
            }
            let mut command = Process::new("/usr/bin/python3");
            command
                .arg(&script)
                .arg(&directory)
                .arg(crate::identifiers::COMPONENT_VERSION);
            Operation::fixture(kind, command, id, locale, expires)
        });
        Self {
            broker,
            old,
            _next: next,
            calls,
            removes,
            started,
            root,
        }
    }
    fn begin(&mut self, command: Command, seconds: u64) -> u64 {
        self.broker
            .begin_component(
                command,
                Locale::EnUs,
                Instant::now() + Duration::from_secs(seconds),
            )
            .unwrap()
    }
    fn result(&mut self) -> (u64, Result<Snapshot, &'static str>) {
        let mut result = None;
        wait(|| {
            self.broker.poll();
            result = self.broker.take_component_result();
            result.is_some()
        });
        result.unwrap()
    }
    fn next_client(&mut self) -> Client {
        let mut next = Peer::new("flow");
        let client = next.take();
        self._next = next;
        client
    }
    fn release(&self) {
        fs::write(self.root.join("release"), b"").unwrap();
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.release();
        self.broker.component.close();
    }
}
/// Hang guard only, in the shape of `wait_stage`: every operation below
/// that uses it terminates by an event (a fixture marker, a phase barrier
/// or a runtime failure), never by this deadline. Sized above the serial
/// Python fixture startups the chain needs under background QoS, where a
/// 1-3 s budget expired in an earlier phase than the one under test.
const GUARD_SECS: u64 = 30;
const HELD: &str = "import pathlib,sys,time\np=pathlib.Path(sys.argv[1])\nassert (p/'peer.cleaned').exists()\n(p/'started').touch()\ndeadline=time.monotonic()+30\nwhile not (p/'release').exists() and time.monotonic()<deadline:time.sleep(0.005)\nassert (p/'release').exists()\n(p/'finished').touch()\n";

#[test]
fn removal_preserves_secrets_and_never_restarts_a_runtime_for_the_unregistered_user() {
    let source = r#"import json,pathlib,socket,sys,time
p=pathlib.Path(sys.argv[1]);assert (p/'peer.cleaned').exists()
s=socket.socket(fileno=0);s.sendall((json.dumps(dict(type='ready',format=1,version=sys.argv[2]))+'\n').encode())
r=json.loads(s.makefile('rb').read());assert set(r)=={'id'}
s.sendall((json.dumps(dict(type='removed',id=r['id'],component_present=True))+'\n').encode());s.shutdown(socket.SHUT_WR);s.close()
(p/'receipt').touch()
deadline=time.monotonic()+30
while not (p/'release').exists() and time.monotonic()<deadline:time.sleep(0.005)
assert (p/'release').exists()
(p/'finished').touch()
"#;
    let mut h = Harness::new("flow", source);
    // Guard only: completion is the `removed` receipt after the release
    // barrier below, not this deadline (see GUARD_SECS).
    let token = h.begin(Command::RemoveHelper {}, GUARD_SECS);
    wait(|| {
        h.broker.poll();
        h.root.join("receipt").exists()
    });
    assert!(h.old.cleaned());
    assert!(h.broker.take_component_result().is_none());
    assert_eq!(h.calls.load(Ordering::Relaxed), 0);
    h.release();
    wait(|| h.root.join("finished").exists());
    let (got, result) = h.result();
    assert_eq!(got, token);
    assert_eq!(result.unwrap().helper, "missing");
    for _ in 0..30 {
        h.broker.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(h.calls.load(Ordering::Relaxed), 0);
    assert_eq!(h.removes.load(Ordering::Relaxed), 0);
    assert!(
        h.broker
            .connections
            .values()
            .all(|c| c.view.state == State::HelperMissing)
    );
}

#[test]
fn timeout_retains_exclusion_while_the_child_lives_and_never_replays_or_sends_late_success() {
    let mut h = Harness::new("flow", HELD);
    // Here the deadline IS the terminator (expiry while the child lives),
    // so it must outlast the time to the `started` barrier under
    // background QoS: at 1 s the worker was canceled before spawning the
    // child and `started` never appeared (module loops under
    // `taskpolicy -b`). The barrier below proves the child is live
    // before the expiry this test asserts can fire.
    let token = h.begin(Command::InstallHelper {}, 10);
    wait(|| {
        h.broker.poll();
        h.root.join("started").exists()
    });
    let (got, result) = h.result();
    assert_eq!(got, token);
    assert_eq!(result.unwrap_err(), "component_expired");
    assert!(h.broker.component_busy());
    assert_eq!(
        serde_json::to_value(h.broker.snapshot()).unwrap()["componentOperation"],
        "settling"
    );
    assert_eq!(h.calls.load(Ordering::Relaxed), 0);
    assert!(!h.root.join("finished").exists());
    assert_eq!(
        h.broker.begin_component(
            Command::RemoveHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(1)
        ),
        Err("component_busy")
    );
    let profile = h
        .broker
        .connections
        .values()
        .next()
        .unwrap()
        .view
        .profile
        .clone();
    assert_eq!(
        h.broker.begin_admin(
            Command::SaveProfile {
                profile,
                ovpn_config: None
            },
            Locale::EnUs,
            Instant::now() + Duration::from_secs(1)
        ),
        Err("component_busy")
    );
    assert!(matches!(
        h.broker.dispatch(
            Command::Probe { id: "one".into() },
            Instant::now() + Duration::from_secs(1)
        ),
        Err("component_busy")
    ));
    assert!(
        h.broker
            .dispatch(
                Command::GetSnapshot {},
                Instant::now() + Duration::from_secs(1)
            )
            .is_ok()
    );
    assert!(
        h.broker
            .dispatch(
                Command::Dismiss {
                    id: "one".into(),
                    state: crate::session::ConnectionState::Dropped,
                    log_len: 1,
                    last_timestamp: Some(1),
                },
                Instant::now() + Duration::from_secs(1)
            )
            .is_ok()
    );
    h.release();
    wait(|| {
        h.broker.poll();
        !h.broker.component_busy()
    });
    wait(|| h.broker.snapshot().helper == "installed");
    assert!(h.broker.take_component_result().is_none());
    assert_eq!(h.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn an_incompatible_new_session_cannot_turn_installer_exit_into_installation_success() {
    let mut h = Harness::new("version", HELD);
    // Guard only (see GUARD_SECS): the terminator is the reconnected
    // session's runtime failure while Verifying, which the phase barrier
    // below proves was reached before any deadline could fire.
    h.begin(Command::InstallHelper {}, GUARD_SECS);
    wait(|| {
        h.broker.poll();
        h.root.join("started").exists()
    });
    h.release();
    wait(|| {
        h.broker.poll();
        h.root.join("finished").exists()
    });
    // The completion escape keeps a mutant that wrongly confirms (or an
    // early runtime failure) from hanging to the guard: `result` below
    // then fails the assertion instead of timing out.
    wait(|| {
        h.broker.poll();
        matches!(
            h.broker.component.current.as_ref().map(|op| op.phase),
            Some(Phase::Verifying)
        ) || h.broker.component.completion.is_some()
    });
    let (_, result) = h.result();
    assert_eq!(result.unwrap_err(), "enroll_unconfirmed");
    // A password would not help here: this account was not refused.
    assert!(!h.root.join("enrolling").exists());
    assert_ne!(h.broker.snapshot().helper, "installed");
    assert!(h.root.join("finished").exists());
}

#[test]
fn an_update_that_kept_the_access_asks_for_no_enrollment() {
    let mut h = Harness::new("flow", HELD);
    let token = h.begin(Command::InstallHelper {}, GUARD_SECS);
    h.release();
    let (got, result) = h.result();
    assert_eq!(got, token);
    let snapshot = result.unwrap();
    assert_eq!(snapshot.helper, "installed");
    assert_eq!(snapshot.enrollment, None);
    assert!(h.root.join("finished").exists());
    assert_eq!(*h.started.lock().unwrap(), [Kind::Install]);
    assert_eq!(h.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn an_installation_that_refuses_the_account_enrolls_it_once() {
    let mut h = Harness::new("flow", HELD);
    let attempts = h.calls.clone();
    let mut clients = [
        crate::helper::client::tests::denied_runtime_probe(),
        h.next_client(),
    ]
    .into_iter();
    h.broker.retry = Some(retry::Retry::fixture(move || {
        attempts.fetch_add(1, Ordering::Relaxed);
        clients.next().ok_or(Error::Unavailable)
    }));
    let token = h.begin(Command::InstallHelper {}, GUARD_SECS);
    h.release();
    let mut asked = false;
    let mut result = None;
    wait(|| {
        h.broker.poll();
        let view = h.broker.snapshot();
        // Never a request to authorize by hand while this operation does it.
        assert_ne!(view.enrollment, Some(Enrollment::Required));
        asked |= view.enrollment == Some(Enrollment::Pending);
        result = h.broker.take_component_result();
        result.is_some()
    });
    let (got, done) = result.unwrap();
    assert_eq!(got, token);
    let snapshot = done.unwrap();
    assert_eq!(snapshot.helper, "installed");
    assert_eq!(snapshot.enrollment, None);
    assert!(asked);
    assert_eq!(*h.started.lock().unwrap(), [Kind::Install, Kind::Enroll]);
    // The refused probe and the runtime after the enrollment.
    assert_eq!(h.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn successful_installer_is_not_confirmed_if_reconnected_build_differs() {
    let mut h = Harness::new("build-different", HELD);
    // Guard only (see GUARD_SECS): the operation is expired on purpose
    // below, only after the barriers prove the differing-build snapshot
    // was processed (helper `outdated`) while Verifying.
    h.begin(Command::InstallHelper {}, GUARD_SECS);
    wait(|| {
        h.broker.poll();
        h.root.join("started").exists()
    });
    h.release();
    wait(|| {
        h.broker.poll();
        h.root.join("finished").exists()
    });
    // Completion escape as in the incompatible-session test above: a
    // mutant that confirms the differing build completes here and fails
    // the `enroll_unconfirmed` assertion instead of hanging to the guard.
    wait(|| {
        h.broker.poll();
        h.broker.snapshot().helper == "outdated"
            && (matches!(
                h.broker.component.current.as_ref().map(|op| op.phase),
                Some(Phase::Verifying)
            ) || h.broker.component.completion.is_some())
    });
    // Expire the operation now that Verifying is proved: the failure in
    // Verifying must keep the `outdated` label (component.rs, `lost` on
    // the Verifying term), which the assertion after the result proves.
    if let Some(op) = h.broker.component.current.as_mut() {
        op.expires = Instant::now();
    }
    let (_, result) = h.result();
    assert_eq!(result.unwrap_err(), "enroll_unconfirmed");
    assert_eq!(h.broker.snapshot().helper, "outdated");
    assert!(!h.root.join("enrolling").exists());
    assert!(h.root.join("finished").exists());
}

#[test]
fn artifact_admission_failure_does_not_disconnect_the_existing_runtime() {
    let mut old = Peer::new("flow");
    let mut broker = Broker::new(Some(old.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait(|| broker.snapshot().helper == "installed");
    broker.component.connect = Box::new(|kind, id, locale, expires| {
        Operation::fixture(
            kind,
            Process::new("relative-untrusted-program"),
            id,
            locale,
            expires,
        )
    });
    broker
        .begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    let mut result = None;
    wait(|| {
        broker.poll();
        result = broker.take_component_result();
        result.is_some()
    });
    assert_eq!(result.unwrap().1.unwrap_err(), "component_incompatible");
    assert_eq!(broker.snapshot().helper, "installed");
    assert!(!old.retiring());
}

#[test]
fn quitting_during_a_component_operation_never_restarts_runtime_or_admits_another_change() {
    let mut h = Harness::new("flow", HELD);
    // Guard only (see GUARD_SECS): termination is the Quit event after
    // the `started` barrier, not this deadline.
    h.begin(Command::InstallHelper {}, GUARD_SECS);
    wait(|| {
        h.broker.poll();
        h.root.join("started").exists()
    });
    h.broker
        .dispatch(Command::Quit {}, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let (_, result) = h.result();
    assert_eq!(result.unwrap_err(), "component_canceled");
    h.release();
    wait(|| {
        h.broker.poll();
        !h.broker.component_busy()
    });
    assert!(
        h.broker.retry.is_none(),
        "quit must keep the runtime launcher disabled"
    );
    for _ in 0..20 {
        h.broker.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        h.calls.load(Ordering::Relaxed),
        0,
        "quit cannot revive the runtime"
    );
    assert_eq!(
        h.broker.begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(1)
        ),
        Err("backend_unavailable")
    );
}

#[test]
fn completed_removal_after_five_second_request_window_reports_missing_without_timeout() {
    // Ordinary socket/process fixture: the executor may spend more than the
    // request-write budget doing removal before it sends its terminal reply.
    let source = r#"import json,pathlib,socket,sys,time
p=pathlib.Path(sys.argv[1]);assert (p/'peer.cleaned').exists()
s=socket.socket(fileno=0)
s.sendall((json.dumps(dict(type='ready',format=1,version=sys.argv[2]))+'\n').encode())
r=json.loads(s.makefile('rb').read())
time.sleep(5.3)
(p/'removal_completed').touch()
s.sendall((json.dumps(dict(type='removed',id=r['id'],component_present=False))+'\n').encode())
s.shutdown(socket.SHUT_WR);s.close()
"#;
    let mut h = Harness::new("flow", source);
    let token = h.begin(Command::RemoveHelper {}, 12);
    let until = Instant::now() + Duration::from_secs(10);
    let (got, result) = loop {
        h.broker.poll();
        if let Some(result) = h.broker.take_component_result() {
            break result;
        }
        assert!(Instant::now() < until, "removal result was not delivered");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(got, token);
    let snapshot = result.expect("completed removal within the operation deadline must succeed");
    assert!(h.root.join("removal_completed").exists());
    assert_eq!(snapshot.helper, "missing");
    assert_eq!(snapshot.component_operation, None);
    assert!(!h.broker.component_busy());
    assert_eq!(h.calls.load(Ordering::Relaxed), 0);
    assert_eq!(h.removes.load(Ordering::Relaxed), 0);
}
