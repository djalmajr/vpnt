use super::*;
use crate::{
    helper::client::tests::Peer,
    secrets::{Credentials, SecretError},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[cfg(feature = "desktop")]
mod arrival_model;
mod automatic_interval;
mod automatic_notifications;
mod automatic_reconnect;
mod automatic_support;
mod failure_note;
mod ipsec_dispatch;
mod manual_intent;
mod pending_model;
#[cfg(any(feature = "desktop", target_os = "macos"))]
mod reconnect_model;
mod recovery;
#[cfg(feature = "desktop")]
mod update_return;
#[derive(Clone)]
struct Secrets {
    loads: Arc<AtomicUsize>,
    delay: Duration,
    /// When set, every `load` fails with this error instead of succeeding.
    fail: Option<SecretError>,
    password: String,
    /// What happens while the keychain asks the person.
    meanwhile: Option<Arc<dyn Fn() + Send + Sync>>,
}
impl Secrets {
    fn new() -> Self {
        Self {
            loads: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
            fail: None,
            password: "fictional-client-secret".into(),
            meanwhile: None,
        }
    }
    fn failing(fail: SecretError) -> Self {
        Self {
            fail: Some(fail),
            ..Self::new()
        }
    }
}
impl SecretStore for Secrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(self.delay);
        if let Some(meanwhile) = &self.meanwhile {
            meanwhile();
        }
        if let Some(fail) = self.fail {
            return Err(fail);
        }
        Ok(Credentials {
            password: self.password.as_str().into(),
            psk: "".into(),
        })
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        Ok(())
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        Ok(())
    }
}
fn states<S: SecretStore>(b: &Broker<S>) -> Vec<(&str, State)> {
    b.connections
        .iter()
        .map(|(id, c)| (id.as_str(), c.view.state))
        .collect()
}
fn generations<S: SecretStore>(b: &Broker<S>) -> Vec<(&str, u64)> {
    b.connections
        .iter()
        .map(|(id, c)| (id.as_str(), c.generation))
        .collect()
}
// Synchronization guard, not a latency requirement: a 3 s pause anywhere in
// the fixture plus scheduling must pass, and a stalled caller still fails with
// its own location and the state it observed.
#[track_caller]
fn wait<S: SecretStore>(b: &mut Broker<S>, mut predicate: impl FnMut(&Snapshot) -> bool) {
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let s = b.snapshot();
        if predicate(&s) {
            return;
        }
        assert!(
            Instant::now() < until,
            "broker condition timed out at {}: helper={}, states={:?}, generations={:?}",
            std::panic::Location::caller(),
            b.helper,
            states(b),
            generations(b),
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
// The broker renders Connecting optimistically at submit, before the peer
// reads the Connect request. The peer checks the stale marker at its loop
// top, before reading queued requests, so a stale frame written on the
// optimistic render can overtake the Connect on the wire and then be
// overwritten by the peer's later Connecting frame. The Accepted receipt
// for this request is the event that proves the peer read the Connect: it
// sends Accepted, then the Connecting changed, before its next stale
// check, so a stale frame sent afterwards cannot be overtaken by them.
// Same bounded guard shape as `wait`.
#[track_caller]
fn wait_connect_accepted<S: SecretStore>(b: &mut Broker<S>, profile: &str, request: &str) {
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        b.snapshot();
        if b.connections[profile]
            .pending
            .as_ref()
            .is_some_and(|p| p.id == request && p.accepted)
        {
            return;
        }
        assert!(
            Instant::now() < until,
            "connect was never accepted at {}: helper={}, states={:?}, generations={:?}",
            std::panic::Location::caller(),
            b.helper,
            states(b),
            generations(b),
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
// `Broker::new` arms its own 5 s startup deadline, so the fixture peer must
// already be inside its read loop before the broker exists. Same guard shape:
// a 3 s pause in the peer start is fine, a stalled peer still fails here.
fn peer_started(peer: &Peer) {
    let started = peer.marker.with_extension("started");
    let until = Instant::now() + Duration::from_secs(15);
    while !started.exists() {
        assert!(
            Instant::now() < until,
            "fixture startup guard timed out: started=false marker={}",
            started.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn broker_with<S: SecretStore>(peer: &mut Peer, secrets: S) -> Broker<S> {
    peer_started(peer);
    Broker::new(Some(peer.take()), secrets)
}
fn write_stale(peer: &Peer, contents: impl AsRef<[u8]>) {
    let temporary = peer.marker.with_extension("stale.tmp");
    std::fs::write(&temporary, contents).unwrap();
    std::fs::rename(temporary, peer.marker.with_extension("stale")).unwrap();
}
fn dispatch(b: &mut Broker<Secrets>, c: Command) -> Snapshot {
    b.dispatch(c, Instant::now() + Duration::from_secs(2))
        .unwrap()
}
#[test]
fn build_identity_marks_old_helpers_outdated_without_disabling_tunnels() {
    for (mode, expected, packaged) in [
        ("flow", "installed", true),
        ("build-different", "outdated", true),
        ("build-missing", "outdated", true),
        ("flow", "outdated", false),
    ] {
        let mut peer = Peer::new(mode);
        let root = peer.root().to_owned();
        let mut broker = broker_with(&mut peer, Secrets::new());
        if !packaged {
            broker.expected_build = None;
        }
        let until = Instant::now() + Duration::from_secs(15);
        while !broker.ready {
            broker.poll();
            assert!(
                Instant::now() < until,
                "{mode} did not produce an initial snapshot: helper={}, states={:?}, generations={:?}",
                broker.helper,
                states(&broker),
                generations(&broker),
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(broker.snapshot().helper, expected, "mode: {mode}");
        dispatch(&mut broker, Command::Connect { id: "one".into() });
        peer.advance();
        wait(&mut broker, |s| s.vpns[0].state == State::Connected);
        assert_eq!(broker.snapshot().helper, expected);
        assert!(!peer.retiring(), "{mode} must keep its helper alive");
        dispatch(&mut broker, Command::Disconnect { id: "one".into() });
        wait(&mut broker, |s| s.vpns[0].state == State::Off);
        assert_eq!(broker.snapshot().helper, expected);
        if expected == "outdated" {
            let commands = std::fs::read_to_string(peer.marker.with_extension("commands")).unwrap();
            assert!(
                !commands.lines().any(|line| line == "diagnostics"),
                "old helper must never receive an unsupported diagnostic command"
            );
        }
        drop(broker);
        drop(peer);
        assert!(!root.exists(), "fixture {mode} did not clean up");
    }
}

#[test]
fn completed_attempts_request_diagnostics_and_publish_the_redacted_reply() {
    for case in ["credentials_rejected", "dropped", "disconnect"] {
        let mut peer = Peer::new("flow");
        let root = peer.root().to_owned();
        let home = root.join("fixture-home");
        std::fs::create_dir(&home).unwrap();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(home.join("Library")).unwrap();
        std::fs::create_dir(home.join("Library/Application Support")).unwrap();
        let saved = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = saved.clone();
        let uid = unsafe { libc::geteuid() };
        let sink_home = home.clone();
        let mut broker = broker_with(&mut peer, Secrets::new());
        broker.diagnostics.with_sink(move |text| {
            diagnostics::save_at(&sink_home, uid, &text).unwrap();
            sink.lock().unwrap().push(text);
        });
        wait(&mut broker, |snapshot| snapshot.helper == "installed");
        dispatch(&mut broker, Command::Connect { id: "one".into() });
        wait(&mut broker, |snapshot| {
            snapshot.vpns[0].state == State::Connecting
        });
        assert!(
            saved.lock().unwrap().is_empty(),
            "no diagnostic before an attempt finishes: {case}"
        );
        if case != "credentials_rejected" {
            peer.advance();
            wait(&mut broker, |snapshot| {
                snapshot.vpns[0].state == State::Connected
            });
        }
        if case == "disconnect" {
            dispatch(&mut broker, Command::Disconnect { id: "one".into() });
        } else {
            let generation = broker.connections["one"].generation;
            write_stale(&peer, serde_json::to_vec(&serde_json::json!({"id":"one", "generation":generation, "state":case, "failures":0})).unwrap());
        }
        let until = Instant::now() + Duration::from_secs(15);
        while saved.lock().unwrap().is_empty() {
            broker.poll();
            assert!(
                Instant::now() < until,
                "diagnostic not saved after {case}: helper={}, states={:?}, generation={:?}",
                broker.helper,
                states(&broker),
                generations(&broker),
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let text = saved.lock().unwrap()[0].clone();
        assert!(text.contains("== openfortivpn.log"));
        assert!(text.contains("== charon.previous.log"));
        assert!(text.contains("ausente"));
        let file = home
            .join("Library/Application Support")
            .join(crate::identifiers::APP)
            .join("diagnostics.txt");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o7777, 0o600);
        let commands = std::fs::read_to_string(peer.marker.with_extension("commands")).unwrap();
        assert_eq!(
            commands
                .lines()
                .filter(|line| *line == "diagnostics")
                .count(),
            1,
            "{case}: {commands}"
        );
        drop(broker);
        drop(peer);
        assert!(!root.exists(), "fixture cleanup: {case}");
    }
}

#[test]
fn helper_acceptance_never_claims_traffic_and_cancel_rejects_late_connected_generations() {
    let mut peer = Peer::new("flow");
    let secrets = Secrets::new();
    let loads = secrets.loads.clone();
    let mut broker = broker_with(&mut peer, secrets);
    wait(&mut broker, |s| s.helper == "installed");
    assert_eq!(loads.load(Ordering::Relaxed), 0);
    let s = dispatch(&mut broker, Command::Toggle { id: "one".into() });
    assert_eq!(s.vpns[0].state, State::Connecting);
    // Observe the real Broker consumer, not elapsed time or a peer send marker.
    // Keep the request identity so another acceptance cannot satisfy the barrier.
    let request = broker.connections["one"]
        .pending
        .as_ref()
        .unwrap()
        .id
        .clone();
    let deadline = Instant::now() + Duration::from_secs(15);
    let waiting = loop {
        let snapshot = broker.snapshot();
        if broker.connections["one"]
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == request && pending.accepted)
        {
            break snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "Broker did not consume the connect Accepted receipt"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    // Changed(Connecting) may overwrite a transient invented Connected state;
    // the retained history must also remain free of fabricated traffic proof.
    assert_eq!(waiting.vpns[0].state, State::Connecting);
    assert!(
        !waiting.vpns[0]
            .log
            .iter()
            .any(|entry| entry.state == State::Connected),
        "acceptance cannot invent a traffic check in the log"
    );
    dispatch(&mut broker, Command::Toggle { id: "one".into() });
    wait(&mut broker, |s| s.vpns[0].state == State::Off);
    peer.advance();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(broker.snapshot().vpns[0].state, State::Off);
    dispatch(&mut broker, Command::Toggle { id: "one".into() });
    wait(&mut broker, |s| s.vpns[0].state == State::Connected);
    dispatch(&mut broker, Command::Probe { id: "one".into() });
    wait(&mut broker, |s| s.vpns[0].state != State::Connected);
    assert_eq!(broker.snapshot().vpns[0].state, State::Unresponsive);
    dispatch(&mut broker, Command::Toggle { id: "two".into() });
    wait(&mut broker, |s| {
        s.vpns
            .iter()
            .all(|v| matches!(v.state, State::Connected | State::Unresponsive))
    });
    dispatch(&mut broker, Command::DisconnectAll {});
    wait(&mut broker, |s| {
        s.vpns.iter().all(|v| v.state != State::Disconnecting)
    });
    assert!(broker.snapshot().vpns.iter().all(|v| v.state == State::Off));
    assert_eq!(loads.load(Ordering::Relaxed), 3);
    assert!(
        !serde_json::to_string(&broker.snapshot())
            .unwrap()
            .contains("fictional-client-secret")
    );
}
#[test]
fn incompatible_helper_or_expired_keychain_load_cannot_receive_credentials_or_start_a_tunnel() {
    for mode in ["version", "old2"] {
        let mut peer = Peer::new(mode);
        let secrets = Secrets::new();
        let loads = secrets.loads.clone();
        let mut broker = broker_with(&mut peer, secrets);
        wait(&mut broker, |s| s.helper == "outdated");
        assert_eq!(
            broker
                .dispatch(
                    Command::Toggle { id: "one".into() },
                    Instant::now() + Duration::from_secs(1)
                )
                .err(),
            Some("not_found")
        );
        assert_eq!(loads.load(Ordering::Relaxed), 0);
    }
    let mut peer = Peer::new("flow");
    let mut secrets = Secrets::new();
    secrets.delay = Duration::from_millis(30);
    let mut broker = broker_with(&mut peer, secrets);
    wait(&mut broker, |s| s.helper == "installed");
    assert!(
        broker
            .dispatch(
                Command::Toggle { id: "one".into() },
                Instant::now() + Duration::from_millis(10)
            )
            .is_err()
    );
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(broker.snapshot().vpns[0].state, State::Off);
}
#[test]
fn helper_loss_removes_connected_indications_without_turning_process_exit_into_off() {
    let mut peer = Peer::new("exit");
    let mut broker = broker_with(&mut peer, Secrets::new());
    wait(&mut broker, |s| s.helper == "installed");
    dispatch(&mut broker, Command::Toggle { id: "one".into() });
    wait(&mut broker, |s| {
        s.helper == "missing" && s.vpns.iter().all(|v| v.state == State::HelperMissing)
    });
    assert!(
        broker
            .dispatch(
                Command::SetDemoState {
                    id: "one".into(),
                    state: State::Connected
                },
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
    );
}

#[test]
fn native_isolated_keychain_supplies_the_child_without_putting_credentials_in_the_snapshot() {
    use core_foundation::base::TCFType;
    use security_framework::os::macos::keychain::{CreateOptions, SecKeychain};
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainDelete(keychain: security_framework_sys::base::SecKeychainRef) -> i32;
    }
    struct Disposable(Option<SecKeychain>);
    impl Disposable {
        fn cleanup(&mut self) -> i32 {
            self.0
                .take()
                .map_or(0, |k| unsafe { SecKeychainDelete(k.as_concrete_TypeRef()) })
        }
    }
    impl Drop for Disposable {
        fn drop(&mut self) {
            self.cleanup();
        }
    }
    let mut peer = Peer::new("flow");
    let default = SecKeychain::default().unwrap();
    let before = std::process::Command::new("/usr/bin/security")
        .args(["list-keychains", "-d", "user"])
        .output()
        .unwrap();
    assert!(before.status.success());
    let _interaction = SecKeychain::disable_user_interaction().unwrap();
    let mut chain = Disposable(Some(
        CreateOptions::new()
            .password("fictional-broker-database")
            .prompt_user(false)
            .create(peer.root().join("broker.keychain"))
            .unwrap(),
    ));
    let store = crate::keychain::MacKeychain::from_keychain(chain.0.as_ref().unwrap().clone());
    let mut broker = broker_with(&mut peer, store);
    wait(&mut broker, |s| s.helper == "installed");
    assert!(broker.snapshot().vpns.iter().all(|v| !v.has_password));
    broker
        .dispatch(
            Command::SaveSecrets {
                id: "one".into(),
                password: "fictional-client-secret".into(),
                psk: "".into(),
            },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    broker
        .dispatch(
            Command::Toggle { id: "one".into() },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    peer.advance();
    wait(&mut broker, |s| s.vpns[0].state == State::Connected);
    let s = broker.snapshot();
    assert!(s.vpns[0].has_password && !s.vpns[1].has_password && !s.demo);
    assert!(
        !serde_json::to_string(&s)
            .unwrap()
            .contains("fictional-client-secret")
    );
    drop(broker);
    assert_eq!(chain.cleanup(), 0);
    drop(chain);
    assert!(default == SecKeychain::default().unwrap());
    let after = std::process::Command::new("/usr/bin/security")
        .args(["list-keychains", "-d", "user"])
        .output()
        .unwrap();
    assert!(after.status.success());
    assert!(before.stdout == after.stdout);
}

#[test]
fn negotiated_v2_note_reaches_the_broker_with_approval_not_received() {
    use crate::helper::protocol::{ErrorCode, Step};
    let mut peer = Peer::new("approval-note");
    let root = peer.root().to_owned();
    let mut broker = broker_with(&mut peer, Secrets::new());
    wait(&mut broker, |s| s.helper == "installed");
    let until = Instant::now() + Duration::from_secs(15);
    // Drain both startup probes before submitting: a late probe snapshot
    // reply applied after the stale frame would overwrite it (see
    // `wait_connect_accepted`).
    while !(broker.failure_capable
        && broker.cleanup_probe.is_none()
        && broker.failure_probe.is_none())
    {
        broker.poll();
        assert!(Instant::now() < until, "v2 probe was never acked");
        std::thread::sleep(Duration::from_millis(5));
    }
    let snapshots = std::fs::read_to_string(peer.marker.with_extension("snapshots")).unwrap();
    assert!(
        snapshots.lines().any(|id| id == "failure-note-v2"),
        "broker must send the v2 probe: {snapshots}"
    );
    dispatch(&mut broker, Command::Toggle { id: "one".into() });
    let request = broker.connections["one"]
        .pending
        .as_ref()
        .unwrap()
        .id
        .clone();
    wait_connect_accepted(&mut broker, "one", &request);
    let generation = broker.connections["one"].generation;
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"credentials_rejected","failures":0,"failure":{"code":"approval_not_received","step":"tunnel"}})
            .to_string(),
    );
    wait(&mut broker, |s| {
        s.vpns[0].state == State::CredentialsRejected
            && s.vpns[0].failure
                == Some(FailureView {
                    code: ErrorCode::ApprovalNotReceived,
                    step: Step::Tunnel,
                    conflict: None,
                })
    });
    drop(broker);
    drop(peer);
    assert!(!root.exists(), "fixture {root:?} did not clean up");
}

#[test]
fn helper_without_v2_ack_falls_back_to_the_v1_backend_failure_note() {
    use crate::helper::protocol::{ErrorCode, Step};
    let mut peer = Peer::new("approval-note-v1");
    let root = peer.root().to_owned();
    let mut broker = broker_with(&mut peer, Secrets::new());
    wait(&mut broker, |s| s.helper == "installed");
    let until = Instant::now() + Duration::from_secs(15);
    // Drain the startup probes before submitting: the fallback snapshots
    // are sent from the echoed probes, so the last reply is the last
    // startup frame that could overwrite a stale note.
    while !(broker.failure_capable
        && broker.cleanup_probe.is_none()
        && broker.failure_probe.is_none())
    {
        broker.poll();
        assert!(Instant::now() < until, "v1 fallback probe was never acked");
        std::thread::sleep(Duration::from_millis(5));
    }
    let snapshots = std::fs::read_to_string(peer.marker.with_extension("snapshots")).unwrap();
    let probes: Vec<&str> = snapshots
        .lines()
        .filter(|id| id.contains("failure-note"))
        .collect();
    assert_eq!(
        probes,
        [
            "failure-note-v4",
            "failure-note-v3",
            "failure-note-v2",
            "failure-note-v1"
        ],
        "v4 first, then the v3, v2 and v1 fallbacks: {snapshots}"
    );
    dispatch(&mut broker, Command::Toggle { id: "one".into() });
    let request = broker.connections["one"]
        .pending
        .as_ref()
        .unwrap()
        .id
        .clone();
    wait_connect_accepted(&mut broker, "one", &request);
    let generation = broker.connections["one"].generation;
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"dropped","failures":0,"failure":{"code":"backend_failure","step":"tunnel"}})
            .to_string(),
    );
    wait(&mut broker, |s| {
        s.vpns[0].failure
            == Some(FailureView {
                code: ErrorCode::BackendFailure,
                step: Step::Tunnel,
                conflict: None,
            })
    });
    drop(broker);
    drop(peer);
    assert!(!root.exists(), "fixture {root:?} did not clean up");
}

#[test]
fn an_initial_connected_snapshot_is_rejected_before_any_credential_load() {
    let mut peer = Peer::new("unearned");
    let secrets = Secrets::new();
    let loads = secrets.loads.clone();
    let mut b = broker_with(&mut peer, secrets);
    let until = Instant::now() + Duration::from_secs(15);
    while b.starting() {
        b.poll();
        assert!(
            Instant::now() < until,
            "the fixture did not produce a snapshot to reject: helper={}, states={:?}",
            b.helper,
            states(&b),
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let s = b.snapshot();
    assert_eq!(s.helper, "missing");
    assert!(s.vpns.is_empty());
    assert_eq!(loads.load(Ordering::Relaxed), 0);
}

#[test]
fn denied_secret_read_fails_connect_with_secret_denied_and_logs_the_profile() {
    use std::io::Write;

    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut peer = Peer::new("flow");
    let root = peer.root().to_owned();
    let secrets = Secrets::failing(SecretError::Denied);
    let loads = secrets.loads.clone();
    let mut broker = broker_with(&mut peer, secrets);
    wait(&mut broker, |s| s.helper == "installed");
    let before = broker.connections["one"].view.state;
    let generation = broker.connections["one"].generation;
    let capture = Capture::default();
    broker.diagnostic_output = Box::new(crate::diagnostic_sink::Memory(capture.clone()));
    assert_eq!(
        broker
            .dispatch(
                Command::Connect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .err(),
        Some("secret_denied"),
        "a refused keychain read must carry its own code"
    );
    let c = &broker.connections["one"];
    assert_eq!(
        c.view.state, before,
        "a denied read must not change the state"
    );
    assert_eq!(
        c.generation, generation,
        "a denied read must not advance the generation"
    );
    assert!(
        c.pending.is_none(),
        "a denied read must not submit a request"
    );
    assert_eq!(loads.load(Ordering::Relaxed), 1);
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.lines().count() == 1
            && log.contains("event=secret_denied")
            && log.contains("id=one")
            && !log.contains("fictional-client-secret"),
        "one diagnostic line with the profile id and no secret value: {log:?}"
    );
    drop(broker);
    drop(peer);
    assert!(!root.exists(), "fixture cleanup");
}

#[test]
fn missing_secret_read_still_routes_connect_to_missing_secret() {
    let mut peer = Peer::new("flow");
    let root = peer.root().to_owned();
    let secrets = Secrets::failing(SecretError::Missing);
    let loads = secrets.loads.clone();
    let mut broker = broker_with(&mut peer, secrets);
    wait(&mut broker, |s| s.helper == "installed");
    let snapshot = broker
        .dispatch(
            Command::Connect { id: "one".into() },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(snapshot.vpns[0].state, State::MissingSecret);
    assert!(!snapshot.vpns[0].has_password);
    assert!(!snapshot.vpns[0].has_psk);
    assert_eq!(loads.load(Ordering::Relaxed), 1);
    drop(broker);
    drop(peer);
    assert!(!root.exists(), "fixture cleanup");
}

#[test]
fn other_secret_errors_still_fail_connect_with_backend_unavailable() {
    for error in [SecretError::Unavailable, SecretError::InvalidData] {
        let mut peer = Peer::new("flow");
        let root = peer.root().to_owned();
        let secrets = Secrets::failing(error);
        let loads = secrets.loads.clone();
        let mut broker = broker_with(&mut peer, secrets);
        wait(&mut broker, |s| s.helper == "installed");
        let before = broker.connections["one"].view.state;
        assert_eq!(
            broker
                .dispatch(
                    Command::Connect { id: "one".into() },
                    Instant::now() + Duration::from_secs(2),
                )
                .err(),
            Some("backend_unavailable"),
            "{error:?}"
        );
        assert_eq!(
            broker.connections["one"].view.state, before,
            "{error:?}: a failed read must not change the state"
        );
        assert_eq!(loads.load(Ordering::Relaxed), 1, "{error:?}");
        drop(broker);
        drop(peer);
        assert!(!root.exists(), "fixture cleanup {error:?}");
    }
}
