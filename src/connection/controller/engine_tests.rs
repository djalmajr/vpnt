use super::*;
use crate::{
    connection::routes::{
        Backend, Coordinator, Error, Key, Lease, Owner, Presence, Route, ppp_networks,
    },
    helper::{
        process::ManagedChild,
        protocol::{parse_request, read_message, write_message},
    },
    preferences::ProbeInterval,
    secrets::Secret,
};
use std::{
    io::BufReader,
    process::Command as ProcessCommand,
    sync::{Mutex, mpsc},
    thread::JoinHandle,
    time::Instant,
};

#[cfg(target_os = "macos")]
mod recovery {
    use super::*;

    struct RecoveryEngine(Arc<crate::connection::macos::fence_recovery::tests::RecoveryFixture>);
    struct RecoveryAttempt;
    impl Attempt for RecoveryAttempt {
        fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
            Ok(())
        }
        fn ready(&mut self) -> Result<bool, Failure> {
            Ok(true)
        }
        fn healthy(&mut self) -> Result<(), Failure> {
            Ok(())
        }
        fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
            Ok(true)
        }
        fn cleanup(&mut self) -> bool {
            true
        }
    }
    impl Factory for RecoveryEngine {
        type Attempt = RecoveryAttempt;
        fn create(
            &self,
            _: Profile,
            _: u32,
            _: u64,
            _: Credentials,
            _: Arc<AtomicBool>,
        ) -> Self::Attempt {
            RecoveryAttempt
        }
        fn idle(&self) -> bool {
            true
        }
        fn cleanup_blocked(&self, profile: &Profile) -> bool {
            self.0.blocked(profile)
        }
        fn verify_cleanup(&self, profile: &Profile) -> bool {
            self.0.verify(profile)
        }
    }

    /// Runs a connect while the output queue is full and reports whether the
    /// attempt was created within `window`, before the queue drained.
    fn created_while_the_output_is_full(
        profile: Profile,
        password: &str,
        window: Duration,
    ) -> bool {
        struct Admission {
            kind: VpnKind,
            snapshots: std::sync::atomic::AtomicUsize,
            read_snapshot: SyncSender<()>,
            created: SyncSender<()>,
        }
        impl Factory for Admission {
            type Attempt = RecoveryAttempt;

            fn supports(&self, kind: VpnKind) -> bool {
                kind == self.kind
            }

            fn profiles(&self) -> Result<Option<Vec<Profile>>, ErrorCode> {
                if self.snapshots.fetch_add(1, Ordering::Relaxed) == 63 {
                    self.read_snapshot.try_send(()).ok();
                }
                Ok(None)
            }

            fn create(
                &self,
                _: Profile,
                _: u32,
                _: u64,
                _: Credentials,
                _: Arc<AtomicBool>,
            ) -> Self::Attempt {
                self.created.try_send(()).ok();
                RecoveryAttempt
            }

            fn idle(&self) -> bool {
                true
            }
        }

        let id = profile.id.clone();
        let (output, wire) = mpsc::sync_channel(1);
        output
            .send(Message::Accepted {
                id: "occupied".into(),
            })
            .unwrap();
        let (read_snapshot, snapshot_read) = mpsc::sync_channel(1);
        let (created, creation) = mpsc::sync_channel(1);
        let factory = Admission {
            kind: profile.kind,
            snapshots: Default::default(),
            read_snapshot,
            created,
        };
        let sign_replies = Arc::new(RemoteSigners::new(output.clone()));
        let bound = Duration::from_secs(2);
        thread::scope(|scope| {
            let (input, requests) = mpsc::sync_channel(65);
            input
                .send(Request {
                    id: "connect".into(),
                    command: Command::Connect {
                        id,
                        generation: 1,
                        interval: ProbeInterval::TEN,
                        credentials: Credentials {
                            password: password.into(),
                            psk: "".into(),
                        },
                    },
                })
                .unwrap();
            // The engine reads at most 64 commands per pass. The final
            // snapshot handshake puts it beyond the first launch site.
            for n in 0..64 {
                input
                    .send(Request {
                        id: format!("snapshot-{n}"),
                        command: Command::Snapshot {},
                    })
                    .unwrap();
            }
            let engine = scope.spawn(move || {
                super::super::run_native(
                    factory,
                    501,
                    vec![profile],
                    requests,
                    output,
                    Timing::default(),
                    sign_replies,
                )
            });
            snapshot_read.recv_timeout(bound).unwrap();
            let early = creation.recv_timeout(window).is_ok();
            assert!(
                matches!(wire.recv_timeout(bound).unwrap(), Message::Accepted { id } if id == "occupied")
            );
            assert!(
                matches!(wire.recv_timeout(bound).unwrap(), Message::Accepted { id } if id == "connect")
            );
            if !early {
                creation.recv_timeout(bound).unwrap();
            }
            drop(input);
            engine.join().unwrap().unwrap();
            early
        })
    }

    #[test]
    fn native_ovpn_waits_for_the_connect_ack_when_the_output_is_full() {
        let profile = serde_json::from_value(serde_json::json!({
            "id": "ovpn", "name": "OVPN", "kind": "ovpn", "gateway": "vpn.example.test",
            "username": "", "networks": [], "port": 1194, "certificate": "",
            "probeHost": "10.0.0.42", "probePort": 443, "probeMethod": "tcp",
            "ovpn": {"module": "/example/libtoken.dylib", "certificateId": "00"}
        }))
        .unwrap();
        assert!(!created_while_the_output_is_full(
            profile,
            "",
            Duration::from_millis(250)
        ));
    }

    #[test]
    fn native_ssl_starts_without_waiting_for_its_ack_when_the_output_is_full() {
        let profile = serde_json::from_value(serde_json::json!({
            "id": "ssl", "name": "SSL", "kind": "ssl", "gateway": "vpn.example.test",
            "username": "fictional", "networks": [], "port": 443, "certificate": "",
            "probeHost": "10.0.0.42", "probePort": 443, "probeMethod": "tcp"
        }))
        .unwrap();
        // Nothing reads the output here, so the queue stays full for the window.
        assert!(created_while_the_output_is_full(
            profile,
            "fictional-password",
            Duration::from_secs(2)
        ));
    }

    struct EngineGuard(Option<JoinHandle<Result<(), ErrorCode>>>);
    impl Drop for EngineGuard {
        fn drop(&mut self) {
            if let Some(worker) = self.0.take() {
                let _ = worker.join();
            }
        }
    }
    struct FixtureSecrets;
    impl crate::secrets::SecretStore for FixtureSecrets {
        fn contains(&self, _: &str, _: VpnKind) -> Result<bool, crate::secrets::SecretError> {
            Ok(true)
        }
        fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, crate::secrets::SecretError> {
            Ok(Credentials {
                password: "fictional".into(),
                psk: "".into(),
            })
        }
        fn save(
            &self,
            _: &str,
            _: VpnKind,
            _: &Credentials,
        ) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
        fn remove(&self, _: &str, _: VpnKind) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
    }

    #[test]
    fn broker_and_engine_negotiate_cleanup_and_legacy_snapshots_stay_off() {
        use crate::{bridge::Command as UiCommand, broker::Broker, helper::client::Client};
        let recovery =
            Arc::new(crate::connection::macos::fence_recovery::tests::RecoveryFixture::new());
        let (input, requests) = mpsc::sync_channel(32);
        let (output, replies) = mpsc::sync_channel(64);
        let state = recovery.clone();
        let guard = EngineGuard(Some(thread::spawn(move || {
            run(
                RecoveryEngine(state),
                unsafe { libc::geteuid() },
                vec![profile("one")],
                requests,
                output,
                Timing::default(),
            )
        })));
        let client = Client::fixture_channels(input, replies);
        let mut broker = Broker::fixture(client, FixtureSecrets);
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = broker.snapshot();
            if snapshot
                .vpns
                .iter()
                .any(|v| v.profile.id == "one" && v.state == ConnectionState::CleanupUnconfirmed)
            {
                break;
            }
            assert!(
                Instant::now() < until,
                "new broker never received negotiated cleanup state"
            );
            thread::sleep(Duration::from_millis(2));
        }
        recovery.remove_observed_route();
        broker
            .dispatch(
                UiCommand::Probe { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        loop {
            let snapshot = broker.snapshot();
            if snapshot
                .vpns
                .iter()
                .any(|v| v.profile.id == "one" && v.state == ConnectionState::Off)
            {
                break;
            }
            assert!(
                Instant::now() < until,
                "VerifyCleanup did not release the profile"
            );
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(recovery.verifies(), 1);
        assert!(!recovery.fence_exists());
        drop(broker);
        drop(guard);

        let recovery =
            Arc::new(crate::connection::macos::fence_recovery::tests::RecoveryFixture::new());
        let (input, requests) = mpsc::sync_channel(32);
        let (output, replies) = mpsc::sync_channel(64);
        let state = recovery.clone();
        let guard = EngineGuard(Some(thread::spawn(move || {
            run(
                RecoveryEngine(state),
                unsafe { libc::geteuid() },
                vec![profile("one")],
                requests,
                output,
                Timing::default(),
            )
        })));
        for id in [
            crate::helper::protocol::WAIT_CAPABILITY_SNAPSHOT_ID,
            "legacy-query",
        ] {
            input
                .send(Request {
                    id: id.into(),
                    command: Command::Snapshot {},
                })
                .unwrap();
            let message = replies.recv_timeout(Duration::from_secs(5)).unwrap();
            let Message::Snapshot { connections, .. } = message else {
                panic!("legacy snapshot expected")
            };
            assert!(
                connections
                    .iter()
                    .all(|status| status.state == ConnectionState::Off)
            );
        }
        assert_eq!(recovery.verifies(), 0);
        assert!(recovery.fence_exists());
        drop(input);
        drop(replies);
        drop(guard);
    }

    /// End to end with the real broker and engine: the broker announces the
    /// note, the attempt fails registering routes, and the card and the log
    /// entry the UI reads carry `{code, step}`.
    #[test]
    fn broker_and_engine_carry_a_routes_failure_to_the_card_and_the_log() {
        use crate::{bridge::Command as UiCommand, broker::Broker, helper::client::Client};
        struct RoutesEngine;
        struct RoutesAttempt;
        impl Attempt for RoutesAttempt {
            fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
                Ok(())
            }
            fn ready(&mut self) -> Result<bool, Failure> {
                Err(Failure::at(Step::Routes))
            }
            fn healthy(&mut self) -> Result<(), Failure> {
                unreachable!()
            }
            fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
                unreachable!()
            }
            fn cleanup(&mut self) -> bool {
                true
            }
        }
        impl Factory for RoutesEngine {
            type Attempt = RoutesAttempt;
            fn create(
                &self,
                _: Profile,
                _: u32,
                _: u64,
                _: Credentials,
                _: Arc<AtomicBool>,
            ) -> Self::Attempt {
                RoutesAttempt
            }
            fn idle(&self) -> bool {
                true
            }
        }
        let (input, requests) = mpsc::sync_channel(32);
        let (output, replies) = mpsc::sync_channel(64);
        let guard = EngineGuard(Some(thread::spawn(move || {
            run(
                RoutesEngine,
                unsafe { libc::geteuid() },
                vec![profile("one")],
                requests,
                output,
                Timing::default(),
            )
        })));
        let mut broker = Broker::fixture(Client::fixture_channels(input, replies), FixtureSecrets);
        let until = Instant::now() + Duration::from_secs(5);
        while broker.snapshot().vpns.is_empty() {
            assert!(Instant::now() < until, "broker never became ready");
            thread::sleep(Duration::from_millis(2));
        }
        broker
            .dispatch(
                UiCommand::Connect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let snapshot = loop {
            let snapshot = broker.snapshot();
            if snapshot.vpns[0].state == ConnectionState::Dropped && !snapshot.vpns[0].cleaning {
                break snapshot;
            }
            assert!(Instant::now() < until, "the failure never reached the card");
            thread::sleep(Duration::from_millis(2));
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        let note = serde_json::json!({"code":"backend_failure","step":"routes"});
        assert_eq!(json["vpns"][0]["failure"], note);
        let log = json["vpns"][0]["log"].as_array().unwrap();
        let dropped: Vec<_> = log.iter().filter(|e| e["state"] == "dropped").collect();
        assert_eq!(dropped.len(), 1, "{log:?}");
        assert_eq!(dropped[0]["failure"], note);
        assert!(
            log.iter()
                .filter(|e| e["state"] != "dropped")
                .all(|e| e.get("failure").is_none()),
            "{log:?}"
        );
        drop(broker);
        drop(guard);
    }

    /// The helper answers the note probe with `Failed` when refreshing the
    /// profiles fails. The broker then keeps the note off, so the helper must
    /// too: the channel stays usable and the next failure reaches the card
    /// without a note.
    #[test]
    fn rejected_failure_note_capability_leaves_the_broker_usable_without_a_note() {
        use crate::{bridge::Command as UiCommand, broker::Broker, helper::client::Client};
        use std::sync::atomic::AtomicUsize;
        struct RejectingEngine(Arc<AtomicUsize>);
        struct RoutesAttempt;
        impl Attempt for RoutesAttempt {
            fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
                Ok(())
            }
            fn ready(&mut self) -> Result<bool, Failure> {
                Err(Failure::at(Step::Routes))
            }
            fn healthy(&mut self) -> Result<(), Failure> {
                unreachable!()
            }
            fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
                unreachable!()
            }
            fn cleanup(&mut self) -> bool {
                true
            }
        }
        impl Factory for RejectingEngine {
            type Attempt = RoutesAttempt;
            fn create(
                &self,
                _: Profile,
                _: u32,
                _: u64,
                _: Credentials,
                _: Arc<AtomicBool>,
            ) -> Self::Attempt {
                RoutesAttempt
            }
            // The broker asks, in order, for the initial snapshot, the
            // cleanup probe and the note probe: only the third one fails.
            fn profiles(&self) -> Result<Option<Vec<Profile>>, ErrorCode> {
                if self.0.fetch_add(1, Ordering::AcqRel) == 2 {
                    Err(ErrorCode::UntrustedConfiguration)
                } else {
                    Ok(None)
                }
            }
            fn idle(&self) -> bool {
                true
            }
        }
        let snapshots = Arc::new(AtomicUsize::new(0));
        let (input, requests) = mpsc::sync_channel(32);
        let (output, replies) = mpsc::sync_channel(64);
        let engine = RejectingEngine(snapshots.clone());
        let guard = EngineGuard(Some(thread::spawn(move || {
            run(
                engine,
                unsafe { libc::geteuid() },
                vec![profile("one")],
                requests,
                output,
                Timing::default(),
            )
        })));
        let mut broker = Broker::fixture(Client::fixture_channels(input, replies), FixtureSecrets);
        let until = Instant::now() + Duration::from_secs(5);
        while broker.snapshot().vpns.is_empty() || snapshots.load(Ordering::Acquire) < 3 {
            assert!(
                Instant::now() < until,
                "broker never became ready or never sent the note probe"
            );
            thread::sleep(Duration::from_millis(2));
        }
        broker
            .dispatch(
                UiCommand::Connect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let snapshot = loop {
            let snapshot = broker.snapshot();
            if snapshot
                .vpns
                .first()
                .is_some_and(|v| v.state == ConnectionState::Dropped && !v.cleaning)
            {
                break snapshot;
            }
            assert!(
                Instant::now() < until,
                "the rejected capability tore down the channel before the failure reached the card"
            );
            thread::sleep(Duration::from_millis(2));
        };
        let json = serde_json::to_value(&snapshot).unwrap();
        assert!(json["vpns"][0].get("failure").is_none(), "{json}");
        let log = json["vpns"][0]["log"].as_array().unwrap();
        let dropped: Vec<_> = log.iter().filter(|e| e["state"] == "dropped").collect();
        assert_eq!(dropped.len(), 1, "{log:?}");
        assert!(log.iter().all(|e| e.get("failure").is_none()), "{log:?}");
        drop(broker);
        drop(guard);
    }
}

#[derive(Default)]
struct Control {
    started: bool,
    ready: bool,
    responsive: bool,
    hold_probe: bool,
    probed: bool,
    probes: usize,
    restart_epoch: u64,
    invalidate_after_probe: bool,
    invalid: bool,
    invalid_code: Option<ErrorCode>,
    /// The refused pair of a VIP refusal failure (VPT-53).
    invalid_conflict: Option<crate::helper::protocol::AddressConflict>,
    cleanup_allowed: bool,
    cleanup_calls: usize,
    cleanup_unconfirmed: bool,
    /// The factory is holding this attempt's creation at the gate (VPT-70).
    create_held: bool,
    abandon_result: Option<Result<(), AbandonError>>,
    stopped: bool,
    finished: bool,
    index: u16,
}
#[derive(Default)]
struct Kernel {
    attempts: BTreeMap<(String, u64), Control>,
    routes: BTreeMap<Key, (Route, u64)>,
    serial: u64,
    retired_pending: bool,
    retirement_observed: bool,
    test_shutdown: bool,
    /// Profiles whose attempt its daemon refuses at `start` with the genuine
    /// conflict of a marker that is still pending (VPT-56). The optional
    /// receiver holds the first refusal until the test drops its sender.
    start_refusals: BTreeMap<String, Option<Receiver<()>>>,
    /// Profiles whose attempt thread is lost inside `start` (VPT-56).
    start_panics: Vec<String>,
    /// Attempts whose factory creation is held until the test drops the
    /// matching sender (VPT-70). Creation runs inside the worker thread
    /// before the connection budget starts, so a held attempt cannot expire
    /// while the test observes the queue; the wait in `create` is bounded.
    hold_creates: BTreeMap<(String, u64), Option<Receiver<()>>>,
}
type Shared = Arc<Mutex<Kernel>>;
struct Table(Shared);
impl Backend for Table {
    type Receipt = (Route, u64);
    fn existing(&mut self, key: Key) -> Result<Option<Route>, Error> {
        Ok(self.0.lock().unwrap().routes.get(&key).map(|entry| entry.0))
    }
    fn create(&mut self, route: Route) -> Result<Self::Receipt, Error> {
        let mut kernel = self.0.lock().unwrap();
        if kernel.routes.contains_key(&route.key) {
            return Err(Error::Conflict);
        }
        kernel.serial += 1;
        let receipt = (route, kernel.serial);
        kernel.routes.insert(route.key, receipt);
        Ok(receipt)
    }
    fn receipt_state(&mut self, receipt: &Self::Receipt) -> Result<Presence, Error> {
        Ok(match self.0.lock().unwrap().routes.get(&receipt.0.key) {
            None => Presence::Absent,
            Some(actual) if actual == receipt => Presence::Owned,
            _ => Presence::Replaced,
        })
    }
    fn remove(&mut self, receipt: &Self::Receipt) -> Result<(), Error> {
        let mut kernel = self.0.lock().unwrap();
        if kernel
            .attempts
            .values()
            .any(|control| control.index == receipt.0.interface && !control.cleanup_allowed)
        {
            return Err(Error::Busy);
        }
        if kernel.routes.get(&receipt.0.key) == Some(receipt) {
            kernel.routes.remove(&receipt.0.key);
        }
        Ok(())
    }
}
struct Fixture {
    uid: u32,
    kernel: Shared,
    routes: Arc<Mutex<Coordinator<Table>>>,
}
impl Factory for Fixture {
    type Attempt = FixtureAttempt;
    fn create(
        &self,
        profile: Profile,
        uid: u32,
        generation: u64,
        credentials: Credentials,
        canceled: Arc<AtomicBool>,
    ) -> Self::Attempt {
        assert_eq!(uid, self.uid);
        assert!(generation > 0);
        let key = (profile.id.clone(), generation);
        let mut kernel = self.kernel.lock().unwrap();
        let index = 3 + kernel.attempts.len() as u16;
        let cleanup_allowed = kernel.test_shutdown;
        assert!(
            kernel
                .attempts
                .insert(
                    key.clone(),
                    Control {
                        index,
                        cleanup_allowed,
                        ..Control::default()
                    }
                )
                .is_none()
        );
        let hold = kernel
            .hold_creates
            .get_mut(&key)
            .and_then(|held| held.take());
        if hold.is_some() {
            kernel.attempts.get_mut(&key).unwrap().create_held = true;
        }
        drop(kernel);
        if let Some(hold) = hold {
            // Bounded gate (VPT-70): the test drops its sender after the
            // assertions, and dropping it also disconnects on unwind, so
            // this never waits forever; a timeout is a loud failure.
            match hold.recv_timeout(Duration::from_secs(60)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("create gate timed out for {key:?}")
                }
            }
        }
        FixtureAttempt {
            kernel: self.kernel.clone(),
            routes: self.routes.clone(),
            owner: Owner {
                uid,
                profile: profile.id.clone(),
                generation,
            },
            profile,
            credentials: Some(credentials),
            canceled,
            child: None,
            lease: None,
        }
    }
    fn idle(&self) -> bool {
        let mut routes = self.routes.lock().unwrap();
        routes.retry_cleanup();
        let mut kernel = self.kernel.lock().unwrap();
        kernel.retirement_observed = true;
        !routes.has_resources() && !kernel.retired_pending
    }
}
struct FixtureAttempt {
    kernel: Shared,
    routes: Arc<Mutex<Coordinator<Table>>>,
    owner: Owner,
    profile: Profile,
    credentials: Option<Credentials>,
    canceled: Arc<AtomicBool>,
    child: Option<ManagedChild>,
    lease: Option<Lease>,
}
impl Drop for FixtureAttempt {
    fn drop(&mut self) {
        // Test unwind still cleans its own process/leases. This deliberately
        // does not set the explicit cleanup evidence used by the assertions.
        drop(self.child.take());
        if let Some(lease) = self.lease.take() {
            let _ = self.routes.lock().unwrap().release(lease);
        }
    }
}
impl FixtureAttempt {
    fn key(&self) -> (String, u64) {
        (self.owner.profile.clone(), self.owner.generation)
    }
}
impl Attempt for FixtureAttempt {
    fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
        if self
            .kernel
            .lock()
            .unwrap()
            .start_panics
            .contains(&self.owner.profile)
        {
            panic!("fixture attempt lost while starting");
        }
        let credentials = self.credentials.take().unwrap();
        assert_eq!(credentials.password.expose(), "fixture-password");
        let refusal = self
            .kernel
            .lock()
            .unwrap()
            .start_refusals
            .get_mut(&self.owner.profile)
            .map(Option::take);
        if let Some(release) = refusal {
            if let Some(release) = release {
                let _ = release.recv();
            }
            // What the privileged daemon answers a sibling admitted over a
            // pending marker: the refusal is the attempt's own, before any
            // effect, and nothing here retries it.
            return Err(Failure {
                state: ConnectionState::Dropped,
                error: ErrorCode::TunnelLeasePresent,
                step: Step::Tunnel,
                conflict: None,
            });
        }
        self.child =
            Some(ManagedChild::spawn(ProcessCommand::new("/bin/sleep").arg("60")).unwrap());
        self.kernel
            .lock()
            .unwrap()
            .attempts
            .get_mut(&self.key())
            .unwrap()
            .started = true;
        Ok(())
    }
    fn ready(&mut self) -> Result<bool, Failure> {
        let (ready, index) = {
            let kernel = self.kernel.lock().unwrap();
            let c = &kernel.attempts[&self.key()];
            (c.ready, c.index)
        };
        if !ready {
            return Ok(false);
        }
        if self.lease.is_none() {
            let plan = ppp_networks(&self.profile.networks, index, true, false, None).unwrap();
            self.lease = Some(
                self.routes
                    .lock()
                    .unwrap()
                    .acquire(self.owner.clone(), &plan)
                    .map_err(|_| Failure::at(Step::Routes))?,
            );
        }
        Ok(true)
    }
    fn healthy(&mut self) -> Result<(), Failure> {
        let (invalid, invalid_code, invalid_conflict) = {
            let kernel = self.kernel.lock().unwrap();
            let control = &kernel.attempts[&self.key()];
            (
                control.invalid,
                control.invalid_code,
                control.invalid_conflict.clone(),
            )
        };
        if invalid {
            return Err(match invalid_code {
                Some(code) => Failure {
                    state: ConnectionState::Dropped,
                    error: code,
                    step: Step::Health,
                    conflict: invalid_conflict,
                },
                None => Failure::at(Step::Health),
            });
        }
        self.routes
            .lock()
            .unwrap()
            .validate(
                self.lease
                    .as_ref()
                    .ok_or_else(|| Failure::at(Step::Health))?,
            )
            .map_err(|_| Failure::at(Step::Health))
    }
    fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
        loop {
            let (held, responsive) = {
                let mut kernel = self.kernel.lock().unwrap();
                let c = kernel.attempts.get_mut(&self.key()).unwrap();
                c.probed = true;
                c.probes += 1;
                if c.invalidate_after_probe {
                    c.invalid = true;
                }
                (c.hold_probe, c.responsive)
            };
            // Deliberately return a late success even after cancellation. The
            // actual controller must reject it; the fake must not hide it.
            if !held {
                return Ok(responsive);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    fn restart_epoch(&self) -> u64 {
        self.kernel.lock().unwrap().attempts[&self.key()].restart_epoch
    }
    fn cleanup(&mut self) -> bool {
        assert!(self.canceled.load(Ordering::Acquire));
        if let Some(mut child) = self.child.take() {
            // The child ends at once; the time is only for a loaded machine.
            child.stop(Duration::from_secs(5)).unwrap();
            assert!(child.poll().unwrap().is_some());
        }
        if let Some(lease) = self.lease.take() {
            self.routes.lock().unwrap().release(lease).unwrap();
        }
        let mut routes = self.routes.lock().unwrap();
        routes.retry_cleanup();
        let resources = routes.has_owner(&self.owner);
        drop(routes);
        let mut kernel = self.kernel.lock().unwrap();
        let c = kernel.attempts.get_mut(&self.key()).unwrap();
        c.cleanup_calls += 1;
        c.stopped = true;
        c.finished = c.cleanup_allowed && !resources;
        c.finished
    }
    fn phase(&self) -> Option<ConnectionState> {
        let kernel = self.kernel.lock().unwrap();
        let control = &kernel.attempts[&self.key()];
        (control.cleanup_calls > 0 && control.cleanup_unconfirmed)
            .then_some(ConnectionState::CleanupUnconfirmed)
    }
    fn abandon(&mut self, _: Reason) -> Result<(), AbandonError> {
        let result = self.kernel.lock().unwrap().attempts[&self.key()]
            .abandon_result
            .unwrap_or(Err(AbandonError::Unsupported));
        // This fixture has no durable inventory writer. A configured success is
        // valid only when it holds no child or route lease.
        if result.is_ok() && (self.child.is_some() || self.lease.is_some()) {
            return Err(AbandonError::Unsupported);
        }
        result
    }
}

#[test]
fn fixture_abandon_is_configurable_but_retains_live_leases() {
    let kernel = Arc::new(Mutex::new(Kernel::default()));
    let routes = Arc::new(Mutex::new(Coordinator::new(Table(kernel.clone())).unwrap()));
    let fixture = Fixture {
        uid: 501,
        kernel: kernel.clone(),
        routes,
    };
    let mut attempt = fixture.create(
        profile("abandon"),
        501,
        1,
        Credentials {
            password: Secret::from("fixture-password"),
            psk: Secret::from(""),
        },
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(
        attempt.abandon(Reason::ObservationFailed),
        Err(AbandonError::Unsupported)
    );
    kernel
        .lock()
        .unwrap()
        .attempts
        .get_mut(&attempt.key())
        .unwrap()
        .abandon_result = Some(Err(AbandonError::Persist));
    assert_eq!(
        attempt.abandon(Reason::ObservationFailed),
        Err(AbandonError::Persist)
    );
    kernel
        .lock()
        .unwrap()
        .attempts
        .get_mut(&attempt.key())
        .unwrap()
        .abandon_result = Some(Ok(()));
    assert_eq!(attempt.abandon(Reason::ObservationFailed), Ok(()));
    kernel
        .lock()
        .unwrap()
        .attempts
        .get_mut(&attempt.key())
        .unwrap()
        .ready = true;
    assert!(matches!(attempt.ready(), Ok(true)));
    assert_eq!(
        attempt.abandon(Reason::ObservationFailed),
        Err(AbandonError::Unsupported)
    );
    assert!(attempt.routes.lock().unwrap().has_owner(&attempt.owner));
}

struct Harness {
    input: Option<SyncSender<Request>>,
    output: Receiver<Message>,
    kernel: Shared,
    worker: Option<JoinHandle<Result<(), ErrorCode>>>,
    seen: Vec<Message>,
    next_request: usize,
}

#[test]
fn cleanup_verification_rejects_only_the_live_profile() {
    let mut harness = Harness::new(vec![profile("one"), profile("two")], 64);
    harness
        .input
        .as_ref()
        .unwrap()
        .send(Request {
            id: crate::helper::protocol::CLEANUP_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    harness.wait(|h| h.seen.iter().any(|message| matches!(message, Message::Snapshot { id, .. } if id == crate::helper::protocol::CLEANUP_ACK_SNAPSHOT_ID)));
    harness.connect("one", 1);
    harness.started("one", 1);
    let busy = harness.command(Command::VerifyCleanup {
        profile: "one".into(),
    });
    harness.wait(|h| h.seen.iter().any(|message| matches!(message, Message::Failed { id, error: ErrorCode::ProfileBusy } if *id == busy)));
    let idle = harness.command(Command::VerifyCleanup {
        profile: "two".into(),
    });
    harness.wait(|h| {
        h.seen
            .iter()
            .any(|message| matches!(message, Message::Snapshot { id, .. } if *id == idle))
    });
}
impl Harness {
    /// The engine admitting one attempt's preflight at a time across profiles,
    /// which is what the Linux helper runs (VPT-56). `connect` is the worker's
    /// own budget, so a test can prove that a stalled preflight releases the
    /// queue when it expires.
    fn queued(profiles: Vec<Profile>, capacity: usize, connect: Duration) -> Self {
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let routes = Arc::new(Mutex::new(Coordinator::new(Table(kernel.clone())).unwrap()));
        let fixture = Fixture {
            uid: 501,
            kernel: kernel.clone(),
            routes,
        };
        let (input, requests) = mpsc::sync_channel(64);
        let (output, receiver) = mpsc::sync_channel(capacity);
        let mut options = RunOptions::new(Timing {
            connect,
            probe: Duration::from_secs(1),
            interval: Duration::from_secs(60),
            health: Duration::from_millis(2),
            poll: Duration::from_millis(2),
        });
        options.queue_launches = true;
        let worker =
            thread::spawn(move || run_with_exit(fixture, 501, profiles, requests, output, options));
        Self {
            input: Some(input),
            output: receiver,
            kernel,
            worker: Some(worker),
            seen: vec![],
            next_request: 0,
        }
    }
    fn new(profiles: Vec<Profile>, capacity: usize) -> Self {
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let routes = Arc::new(Mutex::new(Coordinator::new(Table(kernel.clone())).unwrap()));
        let fixture = Fixture {
            uid: 501,
            kernel: kernel.clone(),
            routes,
        };
        let (input, requests) = mpsc::sync_channel(64);
        let (output, receiver) = mpsc::sync_channel(capacity);
        let timing = Timing {
            connect: Duration::from_secs(5),
            probe: Duration::from_secs(1),
            interval: Duration::from_secs(60),
            health: Duration::from_millis(2),
            poll: Duration::from_millis(2),
        };
        let worker = thread::spawn(move || run(fixture, 501, profiles, requests, output, timing));
        Self {
            input: Some(input),
            output: receiver,
            kernel,
            worker: Some(worker),
            seen: vec![],
            next_request: 0,
        }
    }
    fn command(&mut self, command: Command) -> String {
        self.next_request += 1;
        let id = format!("req-{}", self.next_request);
        let request = Request {
            id: id.clone(),
            command,
        };
        // Use the real parser before handing the message to the engine.
        let bytes = serde_json::to_vec(&request).unwrap();
        self.input
            .as_ref()
            .unwrap()
            .send(parse_request(&bytes).unwrap())
            .unwrap();
        id
    }
    fn connect(&mut self, id: &str, generation: u64) {
        self.command(Command::Connect {
            id: id.into(),
            generation,
            interval: ProbeInterval::TEN,
            credentials: Credentials {
                password: Secret::from("fixture-password"),
                psk: Secret::from(""),
            },
        });
    }
    fn control(&self, id: &str, generation: u64, change: impl FnOnce(&mut Control)) {
        change(
            self.kernel
                .lock()
                .unwrap()
                .attempts
                .get_mut(&(id.into(), generation))
                .unwrap(),
        );
    }
    fn wait(&mut self, predicate: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.drain();
            if predicate(self) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "controller condition timed out; received {} messages",
                self.seen.len()
            );
            thread::sleep(Duration::from_millis(2));
        }
    }
    fn drain(&mut self) {
        for message in self.output.try_iter() {
            let mut wire = vec![];
            write_message(&mut wire, &message).unwrap();
            assert!(!String::from_utf8_lossy(&wire).contains("fixture-password"));
            self.seen.push(
                read_message(&mut BufReader::new(wire.as_slice()))
                    .unwrap()
                    .unwrap(),
            );
        }
    }
    /// Whether that profile was reported in a state that only exists past the
    /// publication step of its own attempt. The engine coalesces a state a
    /// worker left before the queue was drained, so `Verifying` alone is not a
    /// stable observation.
    fn published(&self, id: &str, generation: u64) -> bool {
        [
            ConnectionState::Verifying,
            ConnectionState::Connected,
            ConnectionState::Unresponsive,
        ]
        .iter()
        .any(|state| self.state(id, generation, *state))
    }
    fn state(&self, id: &str, generation: u64, state: ConnectionState) -> bool {
        self.seen.iter().any(|message| matches!(message, Message::Changed { profile_id, generation: g, state: s, .. } if profile_id==id && *g==generation && *s==state))
    }
    fn barrier(&self, mut predicate: impl FnMut(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !predicate(self) {
            assert!(
                Instant::now() < deadline,
                "controller barrier timed out; received {} messages",
                self.seen.len()
            );
            thread::sleep(Duration::from_millis(2));
        }
    }
    fn started(&mut self, id: &str, generation: u64) {
        self.wait(|h| {
            h.kernel
                .lock()
                .unwrap()
                .attempts
                .get(&(id.into(), generation))
                .is_some_and(|c| c.started)
        });
    }
    /// Wait until the factory is holding that attempt's creation at its
    /// gate (VPT-70): the attempt exists but its worker has not started, so
    /// its connection budget has not begun and the queue cannot move.
    fn create_held(&mut self, id: &str, generation: u64) {
        self.wait(|h| {
            h.kernel
                .lock()
                .unwrap()
                .attempts
                .get(&(id.into(), generation))
                .is_some_and(|c| c.create_held)
        });
    }
    /// Whether the engine created that attempt, which is what consumes the
    /// credentials and the token of that click.
    fn created(&self, id: &str, generation: u64) -> bool {
        self.kernel
            .lock()
            .unwrap()
            .attempts
            .contains_key(&(id.into(), generation))
    }
    fn attempt_count(&self) -> usize {
        self.kernel.lock().unwrap().attempts.len()
    }
    fn snapshot_states(&mut self) -> Vec<TunnelStatus> {
        let request = self.command(Command::Snapshot {});
        self.wait(|h| {
            h.seen
                .iter()
                .any(|m| matches!(m, Message::Snapshot { id,.. } if *id==request))
        });
        let message = self
            .seen
            .iter()
            .find(|m| matches!(m,Message::Snapshot { id,.. } if *id==request))
            .unwrap();
        if let Message::Snapshot { connections, .. } = message {
            connections
                .iter()
                .map(|s| TunnelStatus {
                    id: s.id.clone(),
                    generation: s.generation,
                    state: s.state,
                    failures: s.failures,
                    cleaning: s.cleaning,
                    failure: s.failure.clone(),
                })
                .collect()
        } else {
            unreachable!()
        }
    }
    fn finish(&mut self) {
        self.input = None;
        self.wait(|h| h.worker.as_ref().unwrap().is_finished());
        assert!(self.worker.take().unwrap().join().unwrap().is_ok());
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.input = None;
        self.kernel.lock().unwrap().retired_pending = false;
        self.kernel.lock().unwrap().test_shutdown = true;
        for control in self.kernel.lock().unwrap().attempts.values_mut() {
            control.cleanup_allowed = true;
            control.hold_probe = false;
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn profile(id: &str) -> Profile {
    Profile {
        ovpn: None,
        dns_domains: Vec::new(),
        id: id.into(),
        name: id.into(),
        kind: VpnKind::Ssl,
        gateway: "vpn.example.com".into(),
        username: "fixture".into(),
        networks: vec![
            if id == "two" {
                "10.30.0.0/16"
            } else {
                "10.20.0.0/16"
            }
            .into(),
        ],
        port: 443,
        certificate: String::new(),
        probe_host: "10.20.0.8".into(),
        probe_port: 8443,
        probe_method: "tcp".into(),
    }
}

#[test]
fn controller_connects_only_after_leases_and_probe_then_detects_and_recovers_no_traffic() {
    let mut h = Harness::new(vec![profile("one")], 64);
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.hold_probe = true;
    });
    h.wait(|h| {
        h.state("one", 1, ConnectionState::Verifying)
            || h.state("one", 1, ConnectionState::Connected)
    });
    assert!(
        !h.state("one", 1, ConnectionState::Connected),
        "Connected published before any probe completed"
    );
    let expect_probe = |h: &mut Harness, start: usize, expected, label: &str| {
        let progress = |h: &Harness| {
            h.seen[start..].iter().find_map(|m| match m {
                Message::Changed {
                    profile_id,
                    generation: 1,
                    state: state @ (ConnectionState::Connected | ConnectionState::Unresponsive),
                    failures,
                    ..
                } if profile_id == "one" => Some((*state, *failures)),
                _ => None,
            })
        };
        h.wait(|h| progress(h).is_some());
        assert_eq!(progress(h), Some(expected), "{label} Changed");
        let snapshot = h.snapshot_states();
        let status = snapshot.iter().find(|s| s.id == "one").unwrap();
        assert_eq!(status.generation, 1, "{label} Snapshot generation");
        assert_eq!(
            (status.state, status.failures),
            expected,
            "{label} Snapshot"
        );
    };
    use ConnectionState::{Connected, Unresponsive};
    let start = h.seen.len();
    h.control("one", 1, |c| c.hold_probe = false);
    expect_probe(&mut h, start, (Unresponsive, 1), "initial failed probe");
    for (responsive, expected, label) in [
        (true, (Connected, 0), "initial positive proof"),
        (false, (Connected, 0), "first health failure"),
        (false, (Unresponsive, 2), "second health failure"),
        (false, (Unresponsive, 3), "third health failure"),
        (true, (Connected, 0), "recovery"),
    ] {
        h.control("one", 1, |c| {
            c.responsive = responsive;
            c.hold_probe = true;
        });
        let echo_start = h.seen.len();
        let request = h.command(Command::Probe {
            id: "one".into(),
            generation: 1,
        });
        // Probe acknowledges and echoes the current slot before the worker
        // publishes the sample. Keep the sample blocked until the echo arrives.
        h.wait(|h| {
            let mut replies = h.seen[echo_start..].iter();
            replies.any(|m| matches!(m, Message::Accepted { id } if id == &request))
                && replies.any(|m| matches!(m, Message::Changed { profile_id, generation: 1, .. } if profile_id == "one"))
        });
        let start = h.seen.len();
        h.control("one", 1, |c| c.hold_probe = false);
        expect_probe(&mut h, start, expected, label);
    }
    let start = h.seen.len();
    h.control("one", 1, |c| {
        c.responsive = false;
        c.restart_epoch += 1;
    });
    expect_probe(
        &mut h,
        start,
        (Unresponsive, 1),
        "first failure after restart",
    );
    h.command(Command::Disconnect {
        id: "one".into(),
        generation: 2,
    });
    h.wait(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].stopped);
    assert!(!h.state("one", 2, ConnectionState::Off));
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.wait(|h| h.state("one", 2, ConnectionState::Off));
    assert!(h.kernel.lock().unwrap().routes.is_empty());
    h.finish();
}
#[test]
fn reconnect_waits_for_cleanup_and_rejects_a_late_successful_probe() {
    let mut h = Harness::new(vec![profile("one")], 64);
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
        c.hold_probe = true;
    });
    h.wait(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].probed);
    h.connect("one", 2);
    h.wait(|h| h.state("one", 2, ConnectionState::Reconnecting));
    h.control("one", 1, |c| c.hold_probe = false);
    h.wait(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].stopped);
    assert!(
        !h.kernel
            .lock()
            .unwrap()
            .attempts
            .contains_key(&("one".into(), 2))
    );
    assert!(!h.state("one", 1, ConnectionState::Connected));
    // Two request/response barriers ensure the dispatcher has consumed any
    // old cleanup status before observing the current generation again.
    h.snapshot_states();
    let states = h.snapshot_states();
    assert!(
        states.iter().any(|s| s.id == "one"
            && s.generation == 2
            && s.state == ConnectionState::Reconnecting)
    );
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.started("one", 2);
    h.control("one", 2, |c| {
        c.ready = true;
        c.responsive = true;
        c.cleanup_allowed = true;
    });
    h.wait(|h| h.state("one", 2, ConnectionState::Connected));
    h.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn disconnect_reports_unconfirmed_cleanup_without_releasing_the_owner() {
    use crate::helper::protocol::{FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID};

    let mut h = Harness::new(vec![profile("one")], 64);
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_ACK_SNAPSHOT_ID),
        )
    });
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state("one", 1, ConnectionState::Connected));
    let before_disconnect = h.seen.len();
    h.command(Command::Disconnect {
        id: "one".into(),
        generation: 2,
    });
    h.wait(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].stopped);
    h.snapshot_states();
    h.control("one", 1, |c| c.cleanup_unconfirmed = true);
    for generation in [2, 3] {
        if generation == 3 {
            h.command(Command::Disconnect {
                id: "one".into(),
                generation,
            });
        }
        h.wait(|h| h.state("one", generation, ConnectionState::CleanupUnconfirmed));
        assert!(
            h.seen
                .iter()
                .any(|message| matches!(message, Message::Changed {
                    profile_id, generation: g, state: ConnectionState::CleanupUnconfirmed,
                    cleaning: false, failures: 0, failure: None,
                    test: None,
                } if profile_id == "one" && *g == generation))
        );
        let states = h.snapshot_states();
        assert!(states.iter().any(|state| state.id == "one"
            && state.generation == generation
            && state.state == ConnectionState::CleanupUnconfirmed
            && state.failure.is_none()));
        assert!(!h.state("one", generation, ConnectionState::Off));
    }
    h.connect("one", 4);
    h.wait(|h| h.state("one", 4, ConnectionState::Reconnecting));
    let states = h.snapshot_states();
    assert!(states.iter().any(|state| state.id == "one"
        && state.generation == 4
        && state.state == ConnectionState::Reconnecting));
    assert_eq!(h.kernel.lock().unwrap().attempts.len(), 1);
    assert!(!h.seen[before_disconnect..].iter().any(|message| matches!(
        message,
        Message::Changed { profile_id, generation: 1, .. } if profile_id == "one"
    )));
    assert_eq!(h.seen[before_disconnect..].iter().filter(|message| matches!(
        message,
        Message::Changed { profile_id, generation: 2, state: ConnectionState::Disconnecting, .. }
            if profile_id == "one"
    )).count(), 1);
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.started("one", 4);
    h.control("one", 4, |c| c.cleanup_allowed = true);
    h.finish();
}

#[test]
fn cancel_before_discovery_does_not_forget_cleanup_or_launch_a_queued_replacement() {
    let mut h = Harness::new(vec![profile("one")], 64);
    h.connect("one", 1);
    h.started("one", 1);
    h.connect("one", 2);
    h.command(Command::Disconnect {
        id: "one".into(),
        generation: 3,
    });
    h.wait(|h| h.state("one", 3, ConnectionState::Disconnecting));
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].stopped);
    assert_eq!(h.kernel.lock().unwrap().attempts.len(), 1);
    assert!(!h.state("one", 3, ConnectionState::Off));
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.wait(|h| h.state("one", 3, ConnectionState::Off));
    h.finish();
}
#[test]
fn post_probe_link_or_lease_failure_prevents_connected() {
    let mut h = Harness::new(vec![profile("one")], 64);
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
        c.invalidate_after_probe = true;
        c.cleanup_allowed = true;
    });
    h.wait(|h| h.state("one", 1, ConnectionState::Dropped));
    assert!(!h.state("one", 1, ConnectionState::Connected));
    h.finish();
}
#[test]
fn profiles_run_concurrently_and_eof_waits_for_workers_leases_and_retirement() {
    let mut h = Harness::new(vec![profile("one"), profile("two")], 64);
    h.connect("one", 1);
    h.connect("two", 1);
    h.started("one", 1);
    // Driving the first attempt past its publication step releases the second
    // where launches are admitted one preflight at a time, and changes nothing
    // where they are not; both workers are live together either way, which is
    // what this test is about.
    h.control("one", 1, |c| {
        c.ready = true;
        c.hold_probe = true;
    });
    h.wait(|h| h.published("one", 1));
    h.started("two", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.hold_probe = true;
    });
    h.control("two", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state("two", 1, ConnectionState::Connected));
    let snapshot = h.command(Command::Snapshot {});
    h.wait(|h| {
        h.seen
            .iter()
            .any(|m| matches!(m,Message::Snapshot { id,.. } if *id==snapshot))
    });
    h.kernel.lock().unwrap().retired_pending = true;
    h.input = None;
    h.control("one", 1, |c| {
        c.hold_probe = false;
        c.cleanup_allowed = true;
    });
    h.control("two", 1, |c| c.cleanup_allowed = true);
    h.wait(|h| {
        h.kernel
            .lock()
            .unwrap()
            .attempts
            .values()
            .all(|c| c.finished)
    });
    // Wait for a controller observation (or an incorrect return), rather
    // than racing its next instruction with an instantaneous check.
    h.wait(|h| {
        h.kernel.lock().unwrap().retirement_observed || h.worker.as_ref().unwrap().is_finished()
    });
    assert!(!h.worker.as_ref().unwrap().is_finished());
    h.kernel.lock().unwrap().retired_pending = false;
    h.finish();
}

// VPT-56: two genuine clicks on different profiles must not cross the window
// in which the first one keeps the registry marker pending. These run the
// engine with `queue_launches`, which is what `run_linux` runs on Linux.
#[test]
fn a_second_profile_waits_while_a_sibling_holds_the_pending_marker() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    // Declared after the harness so unwinding drops the sender (and thus
    // opens the gate) before Harness::drop joins the worker (VPT-70).
    let (release_one, hold_one) = mpsc::channel();
    {
        let mut kernel = h.kernel.lock().unwrap();
        kernel.test_shutdown = true;
        kernel
            .hold_creates
            .insert(("one".into(), 1), Some(hold_one));
    }
    h.connect("one", 1);
    // Held in factory creation, before its 5 s budget starts: observing the
    // queue below cannot race that budget (VPT-70).
    h.create_held("one", 1);
    h.connect("two", 1);
    // Both clicks were answered in dispatch; the second one now sits in its own
    // slot's queue.
    h.wait(|h| h.state("two", 1, ConnectionState::Connecting));
    let states = h.snapshot_states();
    assert!(
        states
            .iter()
            .any(|s| s.id == "one" && s.generation == 1 && s.state == ConnectionState::Connecting),
        "{states:?}"
    );
    assert!(
        states
            .iter()
            .any(|s| s.id == "two" && s.generation == 1 && s.state == ConnectionState::Connecting),
        "{states:?}"
    );
    assert!(
        !h.created("two", 1),
        "the queued click must not create an attempt: no credential, no token"
    );
    // The first tunnel is negotiated and publishes its claim, which is exactly
    // what `Verifying` proves for both Linux backends.
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    drop(release_one);
    h.wait(|h| h.published("one", 1));
    h.started("two", 1);
    assert_eq!(h.attempt_count(), 2, "neither click was retried");
    h.finish();
}

#[test]
fn three_profiles_connect_in_every_order_with_overlapping_requests() {
    let orders = [
        ["one", "two", "three"],
        ["one", "three", "two"],
        ["two", "one", "three"],
        ["two", "three", "one"],
        ["three", "one", "two"],
        ["three", "two", "one"],
    ];
    for order @ [first, second, third] in orders {
        let mut other = profile("three");
        other.networks = vec!["10.40.0.0/16".into()];
        other.probe_host = "10.40.0.8".into();
        let mut h = Harness::queued(
            vec![profile("one"), profile("two"), other],
            64,
            Duration::from_secs(5),
        );
        // The first two attempts are held in factory creation, before
        // their 5 s budgets start, so the snapshot assertions below cannot
        // race a budget expiry (VPT-70). Senders are declared after the
        // harness so unwinding opens both gates before its Drop joins.
        let (release_first, hold_first) = mpsc::channel();
        let (release_second, hold_second) = mpsc::channel();
        let mut release_first = Some(release_first);
        let mut release_second = Some(release_second);
        {
            let mut kernel = h.kernel.lock().unwrap();
            kernel.test_shutdown = true;
            kernel
                .hold_creates
                .insert((first.into(), 1), Some(hold_first));
            kernel
                .hold_creates
                .insert((second.into(), 1), Some(hold_second));
        }
        h.connect(first, 1);
        h.create_held(first, 1);

        for (active, queued) in [(first, second), (second, third)] {
            h.connect(queued, 1);
            let states = h.snapshot_states();
            assert!(states.iter().any(|status| status.id == queued
                && status.generation == 1
                && status.state == ConnectionState::Connecting));
            assert!(!h.created(queued, 1), "{order:?}: {queued} started early");
            h.control(active, 1, |control| {
                control.ready = true;
                control.responsive = true;
            });
            // Open the active attempt's gate only after the assertions.
            if active == first {
                drop(release_first.take());
            } else {
                drop(release_second.take());
            }
            if queued == second {
                h.create_held(queued, 1);
            } else {
                h.started(queued, 1);
            }
        }
        h.control(third, 1, |control| {
            control.ready = true;
            control.responsive = true;
        });
        h.wait(|h| {
            order
                .iter()
                .all(|id| h.state(id, 1, ConnectionState::Connected))
        });
        let states = h.snapshot_states();
        assert_eq!(states.len(), order.len(), "{order:?}");
        assert!(
            states
                .iter()
                .all(|status| status.state == ConnectionState::Connected)
        );
        assert_eq!(h.attempt_count(), order.len(), "{order:?}");
        h.finish();
        assert!(h.kernel.lock().unwrap().routes.is_empty(), "{order:?}");
    }
}

#[test]
fn a_published_profile_does_not_hold_the_next_launch() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    h.kernel.lock().unwrap().test_shutdown = true;
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state("one", 1, ConnectionState::Connected));
    h.connect("two", 1);
    // The serialization covers the start only: the running profile keeps its
    // session and the next click starts with no further action on it.
    h.started("two", 1);
    let states = h.snapshot_states();
    assert!(
        states
            .iter()
            .any(|s| s.id == "one" && s.generation == 1 && s.state == ConnectionState::Connected),
        "{states:?}"
    );
    assert!(
        states
            .iter()
            .any(|s| s.id == "two" && s.generation == 1 && s.state == ConnectionState::Connecting),
        "{states:?}"
    );
    h.finish();
}
#[test]
fn a_canceled_preflight_releases_the_queued_launch_after_proven_cleanup() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    h.connect("one", 1);
    h.started("one", 1);
    // The queued profile's own attempt may prove its cleanup; the cancelled
    // preflight of the first one must not.
    h.kernel.lock().unwrap().test_shutdown = true;
    h.connect("two", 1);
    h.wait(|h| h.state("two", 1, ConnectionState::Connecting));
    h.command(Command::Disconnect {
        id: "one".into(),
        generation: 2,
    });
    h.wait(|h| h.state("one", 2, ConnectionState::Disconnecting));
    // The worker is inside cleanup without proof: its claim is demoted to the
    // pending marker, so releasing here would only hand the sibling a refusal.
    h.wait(|h| {
        let kernel = h.kernel.lock().unwrap();
        let control = &kernel.attempts[&(String::from("one"), 1)];
        control.cleanup_calls > 0 && !control.finished
    });
    assert!(
        !h.created("two", 1),
        "an unproven cleanup must not release the queue"
    );
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.started("two", 1);
    assert_eq!(h.attempt_count(), 2);
    h.finish();
}
#[test]
fn a_refused_preflight_releases_the_queue_and_keeps_the_daemon_error() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    // Declared after the harness so unwinding also releases the worker
    // before Harness::drop joins it.
    let (release_refusal, hold_refusal) = mpsc::channel();
    {
        let mut kernel = h.kernel.lock().unwrap();
        kernel.test_shutdown = true;
        // A legacy or malformed marker the engine cannot tell apart from an
        // in-flight one: the daemon keeps refusing it, unchanged here.
        kernel
            .start_refusals
            .insert("one".into(), Some(hold_refusal));
    }
    let refused = h.command(Command::Connect {
        id: "one".into(),
        generation: 1,
        interval: ProbeInterval::TEN,
        credentials: Credentials {
            password: Secret::from("fixture-password"),
            psk: Secret::from(""),
        },
    });
    h.connect("two", 1);
    h.wait(|h| h.state("two", 1, ConnectionState::Connecting));
    assert!(
        !h.created("two", 1),
        "the refused attempt holds the queue while it runs"
    );
    drop(release_refusal);
    let conflicts = |h: &Harness| {
        h.seen.iter().filter(|message| matches!(message, Message::Failed { id, error: ErrorCode::TunnelLeasePresent } if *id == refused)).count()
    };
    let failures = |h: &Harness| {
        h.seen
            .iter()
            .filter(|message| matches!(message, Message::Failed { id, .. } if *id == refused))
            .count()
    };
    h.wait(|h| conflicts(h) == 1);
    h.wait(|h| h.state("one", 1, ConnectionState::Dropped));
    // The queued profile follows with no further command, and the refusal
    // reaches the card as the attempt's own single error.
    h.started("two", 1);
    assert_eq!(conflicts(&h), 1);
    assert_eq!(failures(&h), 1, "the engine must not retry the attempt");
    assert_eq!(h.attempt_count(), 2);
    h.finish();
}
#[test]
fn an_exhausted_budget_releases_the_queued_launch() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_millis(300),
    );
    // Declared after the harness so unwinding opens the gate before
    // Harness::drop joins the worker (VPT-70).
    let (release_one, hold_one) = mpsc::channel();
    {
        let mut kernel = h.kernel.lock().unwrap();
        kernel.test_shutdown = true;
        kernel
            .hold_creates
            .insert(("one".into(), 1), Some(hold_one));
    }
    h.connect("one", 1);
    // Held before its 300 ms budget starts: the assertion below cannot race
    // that budget expiring and releasing the queue (VPT-70).
    h.create_held("one", 1);
    h.connect("two", 1);
    h.wait(|h| h.state("two", 1, ConnectionState::Connecting));
    assert!(!h.created("two", 1));
    drop(release_one);
    // The first attempt never becomes ready. Its own connection budget is the
    // only timer in play, and expiring it releases the queue on its own.
    h.wait(|h| h.state("one", 1, ConnectionState::GatewayTimeout));
    h.started("two", 1);
    assert!(!h.state("one", 1, ConnectionState::Verifying));
    h.finish();
}
#[test]
fn a_cancelled_queued_click_never_starts() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    h.kernel.lock().unwrap().test_shutdown = true;
    h.connect("one", 1);
    h.started("one", 1);
    h.connect("two", 1);
    h.wait(|h| h.state("two", 1, ConnectionState::Connecting));
    h.command(Command::Disconnect {
        id: "two".into(),
        generation: 2,
    });
    h.wait(|h| h.state("two", 2, ConnectionState::Off));
    // Once the first profile publishes, nothing is left to start: the queued
    // credentials were dropped, never launched.
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.published("one", 1));
    let states = h.snapshot_states();
    assert!(
        !h.created("two", 1),
        "a cancelled queued click must never start"
    );
    assert!(
        states
            .iter()
            .any(|s| s.id == "two" && s.generation == 2 && s.state == ConnectionState::Off),
        "{states:?}"
    );
    assert_eq!(h.attempt_count(), 1);
    h.finish();
}
#[test]
fn a_replaced_attempt_holds_the_queue_of_its_sibling() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    h.kernel.lock().unwrap().test_shutdown = true;
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state("one", 1, ConnectionState::Connected));
    // The same profile is clicked again while connected: the live worker is
    // replaced, and the new attempt reopens the preflight window.
    // Held in factory creation, before the replacement's 5 s budget
    // starts, so the assertion below cannot race that budget (VPT-70).
    // Declared after the harness so unwinding opens the gate first.
    let (release_replacement, hold_replacement) = mpsc::channel();
    h.kernel
        .lock()
        .unwrap()
        .hold_creates
        .insert(("one".into(), 2), Some(hold_replacement));
    h.connect("one", 2);
    h.wait(|h| h.state("one", 2, ConnectionState::Reconnecting));
    h.wait(|h| h.created("one", 2));
    h.create_held("one", 2);
    h.connect("two", 1);
    h.wait(|h| h.state("two", 1, ConnectionState::Connecting));
    assert!(
        !h.created("two", 1),
        "the replacement preflight holds the queue"
    );
    h.control("one", 2, |c| c.ready = true);
    drop(release_replacement);
    h.wait(|h| h.published("one", 2));
    h.started("two", 1);
    assert_eq!(h.attempt_count(), 3);
    h.finish();
}
#[test]
fn a_lost_worker_never_starts_the_queued_click() {
    let mut h = Harness::queued(
        vec![profile("one"), profile("two")],
        64,
        Duration::from_secs(5),
    );
    h.kernel.lock().unwrap().start_panics.push("one".into());
    h.connect("one", 1);
    h.connect("two", 1);
    // The lost worker takes the engine loop down with it, and the queued
    // profile is dropped with its credentials rather than launched behind a
    // worker whose marker nobody can prove was released.
    let engine = h.worker.take().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !engine.is_finished() {
        assert!(
            Instant::now() < until,
            "the engine kept running after its worker was lost"
        );
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        engine.join().map_or(true, |outcome| outcome.is_err()),
        "a lost worker must end the engine with an error, not with a clean shutdown"
    );
    assert!(
        !h.created("two", 1),
        "a lost worker must not launch the queue"
    );
    assert!(
        h.kernel
            .lock()
            .unwrap()
            .attempts
            .keys()
            .all(|(id, _)| id == "one")
    );
}
#[test]
fn the_helper_entry_serializes_launches_and_the_native_entry_does_not() {
    // `engine::run` is the Linux helper's entry (`run_linux`); the macOS entry
    // (`run_native`) builds the same options and keeps its own initialization.
    assert_eq!(
        RunOptions::new(Timing::default()).queue_launches,
        cfg!(not(target_os = "macos"))
    );
}
#[test]
fn stale_operations_and_invalid_secrets_cannot_cancel_or_replace_current_worker() {
    let mut h = Harness::new(vec![profile("one")], 64);
    h.connect("one", 5);
    h.started("one", 5);
    h.control("one", 5, |c| {
        c.ready = true;
        c.responsive = true;
        c.cleanup_allowed = true;
    });
    h.wait(|h| h.state("one", 5, ConnectionState::Connected));
    let stale = h.command(Command::Disconnect {
        id: "one".into(),
        generation: 4,
    });
    let oldprobe = h.command(Command::Probe {
        id: "one".into(),
        generation: 4,
    });
    let bad = h.command(Command::Connect {
        id: "one".into(),
        generation: 6,
        interval: ProbeInterval::TEN,
        credentials: Credentials {
            password: Secret::from("x".repeat(257)),
            psk: Secret::from(""),
        },
    });
    h.wait(|h| {
        [&stale, &oldprobe].iter().all(|id| {
            h.seen.iter().any(
                |m| matches!(m,Message::Failed { id:r,error:ErrorCode::InvalidRequest } if r==*id),
            )
        }) && h
            .seen
            .iter()
            .any(|m| matches!(m,Message::Failed { id,error:ErrorCode::InvalidSecret } if *id==bad))
    });
    assert!(!h.kernel.lock().unwrap().attempts[&("one".into(), 5)].stopped);
    assert_eq!(h.kernel.lock().unwrap().attempts.len(), 1);
    h.finish();
}
#[test]
fn unread_output_does_not_block_cancel_and_bounded_overflow_shuts_down_safely() {
    let mut h = Harness::new(vec![profile("one")], 1);
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| c.cleanup_allowed = true);
    // Do not read the output while filling its bounded queue. Snapshot flood
    // must initiate shutdown, rather than block the dispatcher before cancel.
    for n in 0..300 {
        if h.input
            .as_ref()
            .unwrap()
            .send(Request {
                id: format!("flood-{n}"),
                command: Command::Snapshot {},
            })
            .is_err()
        {
            break;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !h.worker.as_ref().unwrap().is_finished() {
        assert!(
            Instant::now() < deadline,
            "output backpressure must not hold a worker alive"
        );
        thread::sleep(Duration::from_millis(2));
    }
    assert!(h.kernel.lock().unwrap().attempts[&("one".into(), 1)].stopped);
    assert!(h.worker.take().unwrap().join().unwrap().is_ok());
}

#[test]
fn coalesced_changes_keep_the_third_failure_and_a_responsive_probe_resets_it() {
    // Capacity one: the engine cannot hand every intermediate status to the
    // reader, so only the coalesced progress in the slot can carry failure 3.
    let mut h = Harness::new(vec![profile("one")], 1);
    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| c.ready = true);
    // The first traffic probe is immediately due and fails; wait for the
    // engine to publish that settled status before driving manual probes.
    h.wait(|h| h.state("one", 1, ConnectionState::Unresponsive));
    h.barrier(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].probes >= 1);
    // Two more command probes while the bounded output is not drained.
    for target in [2, 3] {
        h.command(Command::Probe {
            id: "one".into(),
            generation: 1,
        });
        h.barrier(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].probes >= target);
    }
    // Snapshots are engine round-trips; repeat until the coalesced third
    // failure is visible instead of assuming the progress was applied in the
    // same loop iteration that answered the first snapshot.
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = loop {
        let states = h.snapshot_states();
        if states.iter().any(|s| {
            s.id == "one"
                && s.generation == 1
                && s.state == ConnectionState::Unresponsive
                && s.failures == 3
        }) {
            break states;
        }
        assert!(
            Instant::now() < deadline,
            "coalesced third failure never reached the snapshot"
        );
        thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(
        states
            .iter()
            .find(|s| s.id == "one")
            .map(|s| (s.generation, s.failures)),
        Some((1, 3)),
        "the snapshot must echo the coalesced counter for the current generation"
    );
    assert!(h.seen.iter().any(|m| matches!(
        m,
        Message::Changed {
            profile_id,
            generation: 1,
            state: ConnectionState::Unresponsive,
            failures: 3,
            cleaning: false,
            failure: None,
            test: None,
        } if profile_id == "one"
    )));
    h.control("one", 1, |c| c.responsive = true);
    h.command(Command::Probe {
        id: "one".into(),
        generation: 1,
    });
    h.wait(|h| h.kernel.lock().unwrap().attempts[&("one".into(), 1)].probes >= 4);
    h.wait(|h| {
        h.seen.iter().any(|m| {
            matches!(
                m,
                Message::Changed {
                    profile_id,
                    generation: 1,
                    state: ConnectionState::Connected,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                    test: None,
                } if profile_id == "one"
            )
        })
    });
    let states = h.snapshot_states();
    assert!(
        states
            .iter()
            .any(|s| s.id == "one" && s.failures == 0 && s.state == ConnectionState::Connected)
    );
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.finish();
}

#[cfg(target_os = "macos")]
#[test]
fn inherited_helper_channel_drives_controller_and_retains_cleanup_after_socket_eof() {
    use std::{net::Shutdown, os::unix::net::UnixStream};
    let (client, server) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let kernel = Arc::new(Mutex::new(Kernel::default()));
    let routes = Arc::new(Mutex::new(Coordinator::new(Table(kernel.clone())).unwrap()));
    let uid = unsafe { libc::geteuid() };
    let fixture = Fixture {
        uid,
        kernel: kernel.clone(),
        routes,
    };
    let worker = thread::spawn(move || {
        crate::helper::server::runtime_fixture(server, |actual, requests, output| {
            assert_eq!(actual, uid);
            run(
                fixture,
                actual,
                vec![profile("one")],
                requests,
                output,
                Timing {
                    connect: Duration::from_secs(5),
                    probe: Duration::from_secs(1),
                    interval: Duration::from_secs(60),
                    health: Duration::from_millis(2),
                    poll: Duration::from_millis(2),
                },
            )
        })
    });
    let (_, output) = mpsc::sync_channel(1);
    let mut h = Harness {
        input: None,
        output,
        kernel,
        worker: Some(worker),
        seen: vec![],
        next_request: 0,
    };
    // Declared after the guard: on assertion failure the socket closes before
    // Harness releases its simulated cleanup barriers and joins the controller.
    let mut client = BufReader::new(client);
    crate::helper::protocol::write_request(
        client.get_mut(),
        &Request {
            id: "socket-connect".into(),
            command: Command::Connect {
                id: "one".into(),
                generation: 1,
                interval: ProbeInterval::TEN,
                credentials: Credentials {
                    password: "fixture-password".into(),
                    psk: "".into(),
                },
            },
        },
    )
    .unwrap();
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    loop {
        let message = read_message(&mut client).unwrap().unwrap();
        if matches!(
            message,
            Message::Changed {
                state: ConnectionState::Connected,
                ..
            }
        ) {
            break;
        }
    }
    h.kernel.lock().unwrap().retired_pending = true;
    client.get_mut().shutdown(Shutdown::Write).unwrap();
    h.control("one", 1, |c| c.cleanup_allowed = true);
    h.wait(|h| {
        h.kernel
            .lock()
            .unwrap()
            .attempts
            .values()
            .all(|c| c.finished)
    });
    h.wait(|h| {
        h.kernel.lock().unwrap().retirement_observed || h.worker.as_ref().unwrap().is_finished()
    });
    assert!(
        !h.worker.as_ref().unwrap().is_finished(),
        "socket EOF cannot release pending retirement"
    );
    h.kernel.lock().unwrap().retired_pending = false;
    h.finish();
    assert!(read_message(&mut client).unwrap().is_none());
}

struct StartupFactory(Arc<crate::diagnostic_sink::StderrSink>);

impl Factory for StartupFactory {
    type Attempt = FixtureAttempt;

    fn create(
        &self,
        _: Profile,
        _: u32,
        _: u64,
        _: Credentials,
        _: Arc<AtomicBool>,
    ) -> Self::Attempt {
        panic!("the startup fixture cannot connect");
    }

    fn idle(&self) -> bool {
        assert!(
            self.0.is_prepared(),
            "engine must prepare diagnostics at startup"
        );
        true
    }
}

#[test]
fn engine_prepares_the_diagnostic_sink_at_startup() {
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    let (input, requests) = mpsc::sync_channel(1);
    let (output, _replies) = mpsc::sync_channel(1);
    drop(input);

    let mut options = RunOptions::new(Timing::default());
    options.sink = Some(Arc::clone(&sink));
    let result = run_with_exit(
        StartupFactory(sink),
        501,
        Vec::new(),
        requests,
        output,
        options,
    );
    assert_eq!(result, Ok(()));
}

#[cfg(target_os = "macos")]
struct HelperLogFixture {
    root: std::path::PathBuf,
    owner: u32,
}

#[cfg(target_os = "macos")]
impl HelperLogFixture {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "vpnt-helper-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            // SAFETY: UID queries have no memory preconditions.
            owner: unsafe { libc::geteuid() },
        }
    }
    fn log(&self) -> std::path::PathBuf {
        crate::helper::paths::helper_log(&self.root)
    }
    fn previous(&self) -> std::path::PathBuf {
        self.root.join("logs").join("helper.previous.log")
    }
}

#[cfg(target_os = "macos")]
impl Drop for HelperLogFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(target_os = "macos")]
fn run_engine_with_helper_log(
    sink: &Arc<crate::diagnostic_sink::StderrSink>,
    fixture: &HelperLogFixture,
) {
    let (input, requests) = mpsc::sync_channel(1);
    let (output, _replies) = mpsc::sync_channel(1);
    drop(input);
    let mut options = RunOptions::new(Timing::default());
    options.sink = Some(Arc::clone(sink));
    options.helper_log = Some((fixture.root.clone(), fixture.owner));
    let result = run_with_exit(
        StartupFactory(Arc::clone(sink)),
        501,
        Vec::new(),
        requests,
        output,
        options,
    );
    assert_eq!(result, Ok(()));
}

#[cfg(target_os = "macos")]
fn record_engine_line(sink: &Arc<crate::diagnostic_sink::StderrSink>, line: &str) {
    let mut reference: &crate::diagnostic_sink::StderrSink = sink;
    crate::diagnostic_sink::Sink::record(&mut reference, line.to_owned());
}

#[cfg(target_os = "macos")]
fn poll_log_contains(path: &std::path::Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) || Instant::now() >= deadline {
            return text;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn helper_log_receives_engine_lines_with_timestamp_and_redaction() {
    let fixture = HelperLogFixture::new();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    record_engine_line(&sink, "engine plain line");
    record_engine_line(&sink, "token=abcdef");
    let _ = poll_log_contains(&fixture.log(), "engine plain line");
    let text = poll_log_contains(&fixture.log(), "[linha redigida]");
    assert!(text.contains("engine plain line"), "{text}");
    assert!(!text.contains("abcdef"), "{text}");
    let first = text.lines().next().unwrap();
    let bytes = first.as_bytes();
    assert!(
        bytes.len() > 9 && bytes[2] == b':' && bytes[5] == b':' && bytes[8] == b' ',
        "{first}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn helper_log_rotates_on_the_second_engine_start() {
    let fixture = HelperLogFixture::new();
    let first_sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&first_sink, &fixture);
    record_engine_line(&first_sink, "first engine run");
    let text = poll_log_contains(&fixture.log(), "first engine run");
    assert!(text.contains("first engine run"), "{text}");
    drop(first_sink);
    let second_sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&second_sink, &fixture);
    let previous = poll_log_contains(&fixture.previous(), "first engine run");
    assert!(previous.contains("first engine run"), "{previous}");
    record_engine_line(&second_sink, "second engine run");
    let current = poll_log_contains(&fixture.log(), "second engine run");
    assert!(current.contains("second engine run"), "{current}");
    assert!(!current.contains("first engine run"), "{current}");
    let previous = std::fs::read_to_string(fixture.previous()).unwrap();
    assert!(!previous.contains("second engine run"), "{previous}");
}

#[cfg(target_os = "macos")]
#[test]
fn helper_log_second_start_on_the_same_sink_does_not_rotate() {
    let fixture = HelperLogFixture::new();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    record_engine_line(&sink, "first engine run");
    let text = poll_log_contains(&fixture.log(), "first engine run");
    assert!(text.contains("first engine run"), "{text}");
    // A second engine start on the same (already prepared) sink must not
    // rotate: the live drain still owns helper.log.
    run_engine_with_helper_log(&sink, &fixture);
    assert!(
        !fixture.previous().exists(),
        "second start on the same sink must not create helper.previous.log"
    );
    let text = std::fs::read_to_string(fixture.log()).unwrap();
    assert!(
        text.contains("first engine run"),
        "first run content must stay in helper.log: {text}"
    );
    record_engine_line(&sink, "second engine run");
    let text = poll_log_contains(&fixture.log(), "second engine run");
    assert!(text.contains("first engine run"), "{text}");
    assert!(text.contains("second engine run"), "{text}");
    assert!(
        !fixture.previous().exists(),
        "later lines must still land in helper.log, not the rotated file"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn helper_log_symlink_falls_back_to_stderr_and_leaves_the_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let fixture = HelperLogFixture::new();
    let logs = fixture.root.join("logs");
    std::fs::create_dir(&logs).unwrap();
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = fixture.root.join("sentinel");
    std::fs::write(&sentinel, b"unchanged").unwrap();
    symlink(&sentinel, logs.join("helper.log")).unwrap();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    assert!(
        sink.is_prepared(),
        "fallback sink must be prepared on stderr"
    );
    record_engine_line(&sink, "still received without error");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
    assert!(
        std::fs::symlink_metadata(logs.join("helper.log"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[path = "engine/capabilities_tests.rs"]
mod capabilities_tests;

#[cfg(target_os = "linux")]
#[path = "engine/ovpn_route_evidence_tests.rs"]
mod ovpn_route_evidence_tests;

#[cfg(target_os = "macos")]
#[test]
fn idle_helper_process_fixture() {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    let Some(root) = std::env::var_os("VPNT_IDLE_HELPER_FIXTURE") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let uid = unsafe { libc::geteuid() };
    let _signals = crate::helper::ppp_supervisor::signals::Guard::install().unwrap();
    let _lock = crate::helper::controller_lock::ControllerLock::fixture(&root, uid).unwrap();
    // The parent gives this process exclusive ownership of the fixture channel on fd 0.
    let server = UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) });
    let kernel = Arc::new(Mutex::new(Kernel::default()));
    let routes = Arc::new(Mutex::new(Coordinator::new(Table(kernel.clone())).unwrap()));
    let fixture = Fixture {
        uid,
        kernel,
        routes,
    };
    let result = crate::helper::server::runtime_fixture(server, |actual, requests, output| {
        run(
            fixture,
            actual,
            vec![],
            requests,
            output,
            Timing {
                connect: Duration::from_secs(5),
                probe: Duration::from_secs(1),
                interval: Duration::from_secs(60),
                health: Duration::from_millis(2),
                poll: Duration::from_millis(2),
            },
        )
    });
    assert!(result.is_ok(), "idle server fixture failed: {result:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn idle_helper_releases_lock_after_eof_and_sigterm() {
    use std::{
        net::Shutdown,
        os::{
            fd::OwnedFd,
            unix::{
                fs::{OpenOptionsExt, PermissionsExt},
                net::UnixStream,
            },
        },
        process::{Child, Stdio},
    };
    fn identity(pid: u32) -> Option<Vec<u8>> {
        let output = ProcessCommand::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "lstart=,comm="])
            .output()
            .ok()?;
        (output.status.success() && !output.stdout.is_empty()).then_some(output.stdout)
    }
    struct FixtureProcess {
        child: Child,
        client: UnixStream,
        identity: Vec<u8>,
        root: std::path::PathBuf,
    }
    impl FixtureProcess {
        fn terminate(&self) {
            if identity(self.child.id()).as_ref() == Some(&self.identity) {
                // Only the child spawned by this fixture, after checking start time and command.
                unsafe {
                    libc::kill(self.child.id() as i32, libc::SIGTERM);
                }
            }
        }
        fn exited(&mut self, budget: Duration) -> bool {
            let deadline = Instant::now() + budget;
            loop {
                if self.child.try_wait().unwrap().is_some() {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    impl Drop for FixtureProcess {
        fn drop(&mut self) {
            let _ = self.client.shutdown(Shutdown::Write);
            if !self.exited(Duration::from_millis(200)) {
                self.terminate();
            }
            if self.exited(Duration::from_secs(3)) {
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }
    }
    for signal in [false, true] {
        let root = std::env::current_dir()
            .unwrap()
            .join("output/fixtures")
            .join(format!("idle-helper-{}-{signal}", std::process::id()));
        std::fs::create_dir_all(root.parent().unwrap()).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(".controller.lock"))
            .unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut command = ProcessCommand::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "connection::controller::engine::tests::idle_helper_process_fixture",
                "--nocapture",
            ])
            .env("VPNT_IDLE_HELPER_FIXTURE", &root)
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command.spawn().unwrap();
        let recorded = identity(child.id()).expect("ps must capture this fixture child identity");
        let mut fixture = FixtureProcess {
            child,
            client,
            identity: recorded,
            root,
        };
        crate::helper::protocol::write_request(
            &mut fixture.client,
            &Request {
                id: "idle-test".into(),
                command: Command::Snapshot {},
            },
        )
        .unwrap();
        let mut reader = BufReader::new(fixture.client.try_clone().unwrap());
        assert!(matches!(
            read_message(&mut reader),
            Ok(Some(Message::Snapshot { .. }))
        ));
        let uid = unsafe { libc::geteuid() };
        assert!(matches!(
            crate::helper::controller_lock::ControllerLock::fixture(&fixture.root, uid),
            Err(crate::helper::controller_lock::LockError::Busy)
        ));
        let start = Instant::now();
        if signal {
            fixture.terminate();
        } else {
            fixture.client.shutdown(Shutdown::Write).unwrap();
        }
        assert!(
            fixture.exited(Duration::from_secs(2)),
            "idle fixture must exit on {} within 2s",
            if signal { "SIGTERM" } else { "EOF" }
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            crate::helper::controller_lock::ControllerLock::fixture(&fixture.root, uid).is_ok()
        );
    }
}

/// A cleanup call that stays in flight until the test opens it, so the worker
/// can neither finish nor reach its own budget check.
#[derive(Default)]
struct InFlight {
    open: Mutex<bool>,
    wake: std::sync::Condvar,
    entered: AtomicBool,
    active: AtomicBool,
}
impl InFlight {
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.wake.notify_all();
    }
    fn entered(&self) {
        let until = Instant::now() + Duration::from_secs(3);
        while !self.entered.load(Ordering::Acquire) {
            assert!(Instant::now() < until, "cleanup never started");
            thread::sleep(Duration::from_millis(2));
        }
    }
}
struct InFlightFactory(Arc<InFlight>);
struct InFlightAttempt(Arc<InFlight>);
impl Attempt for InFlightAttempt {
    fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
        Ok(())
    }
    fn ready(&mut self) -> Result<bool, Failure> {
        Ok(false)
    }
    fn healthy(&mut self) -> Result<(), Failure> {
        Ok(())
    }
    fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
        Ok(false)
    }
    fn cleanup(&mut self) -> bool {
        self.0.entered.store(true, Ordering::Release);
        // Bounded so a broken watchdog fails the test instead of hanging it.
        let until = Instant::now() + Duration::from_secs(10);
        let mut open = self.0.open.lock().unwrap();
        while !*open && Instant::now() < until {
            open = self
                .0
                .wake
                .wait_timeout(open, Duration::from_millis(50))
                .unwrap()
                .0;
        }
        self.0.active.store(false, Ordering::Release);
        true
    }
}
impl Factory for InFlightFactory {
    type Attempt = InFlightAttempt;
    fn create(
        &self,
        _: Profile,
        _: u32,
        _: u64,
        _: Credentials,
        _: Arc<AtomicBool>,
    ) -> InFlightAttempt {
        self.0.active.store(true, Ordering::Release);
        InFlightAttempt(self.0.clone())
    }
    fn idle(&self) -> bool {
        !self.0.active.load(Ordering::Acquire)
    }
    fn unjournaled(&self) -> bool {
        true
    }
}
/// Runs the engine with an injected deadline whose action records when it
/// fired, then puts one generation in cleanup and waits for the call to start.
struct InFlightEngine {
    hold: Arc<InFlight>,
    input: mpsc::SyncSender<Request>,
    fires: mpsc::Receiver<(Instant, bool)>,
    engine: JoinHandle<Result<(), ErrorCode>>,
}
fn in_flight_engine(budget: Duration, margin: Duration) -> InFlightEngine {
    let hold = Arc::new(InFlight::default());
    let (fired, fires) = mpsc::channel();
    let deadline = Deadline::new(
        Arc::new(ExitRequested::new(budget)),
        margin,
        move |unjournaled| {
            let _ = fired.send((Instant::now(), unjournaled));
        },
    );
    let (input, requests) = mpsc::sync_channel(8);
    let (output, replies) = mpsc::sync_channel(64);
    let factory = InFlightFactory(hold.clone());
    let engine = thread::spawn(move || {
        // Replies are drained so a full pipe never closes the engine early.
        let drain = thread::spawn(move || while replies.recv().is_ok() {});
        let result = run_with_exit(
            factory,
            unsafe { libc::geteuid() }.max(1),
            vec![profile("one")],
            requests,
            output,
            RunOptions {
                timing: Timing {
                    connect: Duration::from_secs(5),
                    probe: Duration::from_secs(1),
                    interval: Duration::from_secs(60),
                    health: Duration::from_millis(2),
                    poll: Duration::from_millis(2),
                },
                deadline,
                queue_launches: false,
                #[cfg(target_os = "macos")]
                sign_replies: None,
                sink: None,
                helper_log: None,
            },
        );
        let _ = drain.join();
        result
    });
    input
        .send(Request {
            id: "connect".into(),
            command: Command::Connect {
                id: "one".into(),
                generation: 1,
                interval: ProbeInterval::TEN,
                credentials: Credentials {
                    password: Secret::from("fixture-password"),
                    psk: Secret::from(""),
                },
            },
        })
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while !hold.active.load(Ordering::Acquire) {
        assert!(Instant::now() < until, "attempt never created");
        thread::sleep(Duration::from_millis(2));
    }
    input
        .send(Request {
            id: "disconnect".into(),
            command: Command::Disconnect {
                id: "one".into(),
                generation: 2,
            },
        })
        .unwrap();
    hold.entered();
    InFlightEngine {
        hold,
        input,
        fires,
        engine,
    }
}

#[test]
fn exit_watchdog_fires_at_its_deadline_only_after_an_exit_request() {
    let (budget, margin) = (Duration::from_millis(150), Duration::from_millis(150));
    let InFlightEngine {
        hold,
        input,
        fires,
        engine,
    } = in_flight_engine(budget, margin);
    struct Open(Arc<InFlight>);
    impl Drop for Open {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let _open = Open(hold.clone());
    // No exit request: a cleanup in flight past budget + margin never fires.
    assert!(
        fires
            .recv_timeout(budget + margin + Duration::from_millis(300))
            .is_err(),
        "the watchdog fired without an exit request"
    );
    assert!(!engine.is_finished());
    // EOF is the exit request; the cleanup call is still in flight.
    let requested = Instant::now();
    drop(input);
    let (fired, unjournaled) = fires
        .recv_timeout(Duration::from_secs(3))
        .expect("the watchdog never fired with the cleanup in flight");
    let elapsed = fired.duration_since(requested);
    eprintln!("deadline_elapsed={elapsed:?}");
    assert!(elapsed >= budget + margin, "fired early: {elapsed:?}");
    assert!(
        elapsed < budget + margin + Duration::from_millis(500),
        "fired late: {elapsed:?}"
    );
    assert!(unjournaled, "the action receives Factory::unjournaled");
    assert!(!engine.is_finished(), "the engine had not returned");
    hold.release();
    assert_eq!(engine.join().unwrap(), Ok(()));
    assert!(fires.try_recv().is_err(), "the watchdog fires at most once");
}

#[test]
fn exit_watchdog_stops_when_the_engine_returns_first() {
    let (budget, margin) = (Duration::from_millis(100), Duration::from_millis(900));
    let InFlightEngine {
        hold,
        input,
        fires,
        engine,
    } = in_flight_engine(budget, margin);
    let requested = Instant::now();
    drop(input);
    thread::sleep(Duration::from_millis(20));
    hold.release();
    assert_eq!(engine.join().unwrap(), Ok(()));
    // The scope joined the watchdog long before its deadline.
    assert!(requested.elapsed() < budget + margin);
    assert!(
        fires
            .recv_timeout(budget + margin + Duration::from_millis(300))
            .is_err(),
        "the watchdog fired after the engine returned"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn stuck_helper_process_fixture() {
    use std::os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::UnixStream,
    };
    let Some(root) = std::env::var_os("VPNT_STUCK_HELPER_FIXTURE") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    struct StuckFactory {
        root: std::path::PathBuf,
        active: Arc<AtomicBool>,
        persist_fails: bool,
    }
    struct StuckAttempt {
        root: std::path::PathBuf,
        active: Arc<AtomicBool>,
        persist_fails: bool,
    }
    impl Attempt for StuckAttempt {
        fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
            std::fs::write(self.root.join("started"), b"1").unwrap();
            Ok(())
        }
        fn ready(&mut self) -> Result<bool, Failure> {
            Ok(false)
        }
        fn healthy(&mut self) -> Result<(), Failure> {
            Ok(())
        }
        fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
            Ok(false)
        }
        fn cleanup(&mut self) -> bool {
            crate::helper::runtime::cleanup::begin();
            if !self.persist_fails {
                crate::helper::runtime::cleanup::mark(Reason::RouteOwner);
            }
            std::fs::write(self.root.join("cleaning"), b"1").unwrap();
            if self.root.join("allow-cleanup").exists() {
                self.active.store(false, Ordering::Release);
                true
            } else {
                false
            }
        }
        fn abandon(&mut self, reason: Reason) -> Result<(), AbandonError> {
            std::fs::write(self.root.join("abandoned"), format!("{reason:?}")).unwrap();
            // Held until the parent observed the attempt (or the fixture's
            // Drop released cleanup): while held, the worker cannot finish
            // cleanup or exit, so the parent's lock/aliveness checks below
            // race no deadline. The `allow-cleanup` exit keeps a panicking
            // parent from stranding this thread.
            while !self.root.join("abandon-seen").exists()
                && !self.root.join("allow-cleanup").exists()
            {
                thread::sleep(Duration::from_millis(2));
            }
            if self.persist_fails {
                return Err(AbandonError::Persist);
            }
            self.active.store(false, Ordering::Release);
            Ok(())
        }
    }
    impl Factory for StuckFactory {
        type Attempt = StuckAttempt;
        fn create(
            &self,
            _: Profile,
            _: u32,
            _: u64,
            _: Credentials,
            _: Arc<AtomicBool>,
        ) -> Self::Attempt {
            self.active.store(true, Ordering::Release);
            StuckAttempt {
                root: self.root.clone(),
                active: self.active.clone(),
                persist_fails: self.persist_fails,
            }
        }
        fn idle(&self) -> bool {
            !self.active.load(Ordering::Acquire)
        }
    }
    let uid = unsafe { libc::geteuid() };
    let _signals = crate::helper::ppp_supervisor::signals::Guard::install().unwrap();
    let _lock = crate::helper::controller_lock::ControllerLock::fixture(&root, uid).unwrap();
    let server = UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) });
    let fixture = StuckFactory {
        root: root.clone(),
        active: Arc::new(AtomicBool::new(false)),
        persist_fails: std::env::var_os("VPNT_STUCK_PERSIST").is_some(),
    };
    let exit = Arc::new(ExitRequested::new(Duration::from_millis(300)));
    // The real `_exit(DEADLINE_EXIT)`, with its line in the fixture's log.
    let deadline = match std::env::var("VPNT_STUCK_DEADLINE_MS") {
        Ok(margin) => {
            let (root, margin) = (root.clone(), margin.parse().unwrap());
            Deadline::new(exit, Duration::from_millis(margin), move |unjournaled| {
                crate::helper::runtime::cleanup::deadline_at(&root, uid, unjournaled).unwrap();
                crate::helper::fd_guard::deadline_exit()
            })
        }
        Err(_) => Deadline::process(exit),
    };
    let result = crate::helper::server::runtime_fixture(server, |actual, requests, output| {
        run_with_exit(
            fixture,
            actual,
            vec![profile("one")],
            requests,
            output,
            RunOptions {
                timing: Timing {
                    connect: Duration::from_secs(5),
                    probe: Duration::from_secs(1),
                    interval: Duration::from_secs(60),
                    health: Duration::from_millis(2),
                    poll: Duration::from_millis(2),
                },
                deadline,
                queue_launches: false,
                sign_replies: None,
                sink: None,
                helper_log: None,
            },
        )
    });
    assert!(result.is_ok(), "stuck helper fixture failed: {result:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn stuck_helper_exit_budget_preserves_lock_on_write_failure() {
    use std::{
        net::Shutdown,
        os::{
            fd::OwnedFd,
            unix::{
                fs::{OpenOptionsExt, PermissionsExt},
                net::UnixStream,
            },
        },
        process::{Child, Stdio},
    };
    fn identity(pid: u32) -> Option<Vec<u8>> {
        let output = ProcessCommand::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "lstart=,comm="])
            .output()
            .ok()?;
        (output.status.success() && !output.stdout.is_empty()).then_some(output.stdout)
    }
    struct ProcessFixture {
        child: Child,
        identity: Vec<u8>,
        client: UnixStream,
        root: std::path::PathBuf,
    }
    impl ProcessFixture {
        fn signal(&self) {
            if identity(self.child.id()).as_ref() == Some(&self.identity) {
                unsafe {
                    libc::kill(self.child.id() as i32, libc::SIGTERM);
                }
            } else {
                panic!("fixture child identity changed before SIGTERM");
            }
        }
        fn exited(&mut self, timeout: Duration) -> bool {
            let until = Instant::now() + timeout;
            loop {
                if self.child.try_wait().unwrap().is_some() {
                    return true;
                }
                if Instant::now() >= until {
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        /// Markers are written by create-and-truncate, then write; an empty
        /// read is not the marker yet. Returns the content it saw.
        fn wait_marker(&self, name: &str, timeout: Duration) -> String {
            let until = Instant::now() + timeout;
            loop {
                if let Ok(text) = std::fs::read_to_string(self.root.join(name))
                    && !text.is_empty()
                {
                    return text;
                }
                assert!(Instant::now() < until, "fixture marker {name} timed out");
                thread::sleep(Duration::from_millis(5));
            }
        }
        fn lock_busy(&self) -> bool {
            let uid = unsafe { libc::geteuid() };
            matches!(
                crate::helper::controller_lock::ControllerLock::fixture(&self.root, uid),
                Err(crate::helper::controller_lock::LockError::Busy)
            )
        }
    }
    impl Drop for ProcessFixture {
        fn drop(&mut self) {
            let _ = std::fs::write(self.root.join("allow-cleanup"), b"1");
            let _ = self.client.shutdown(Shutdown::Write);
            if !self.exited(Duration::from_secs(3))
                && identity(self.child.id()).as_ref() == Some(&self.identity)
            {
                unsafe {
                    libc::kill(self.child.id() as i32, libc::SIGTERM);
                }
            }
            if self.exited(Duration::from_secs(3)) {
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }
    }
    for (signal, persist_fails, stuck) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let root = std::env::current_dir()
            .unwrap()
            .join("output/fixtures")
            .join(format!(
                "stuck-helper-{}-{signal}-{persist_fails}-{stuck}",
                std::process::id()
            ));
        std::fs::create_dir_all(root.parent().unwrap()).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(".controller.lock"))
            .unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        let mut command = ProcessCommand::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "connection::controller::engine::tests::stuck_helper_process_fixture",
                "--nocapture",
            ])
            .env("VPNT_STUCK_HELPER_FIXTURE", &root)
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if persist_fails {
            command.env("VPNT_STUCK_PERSIST", "1");
        }
        if stuck {
            // The production margin (engine.rs DEADLINE_MARGIN): the
            // watchdog may fire only after the budget, by enough that the
            // parent's marker observation and checks (held by the
            // fixture's abandon) cannot cross its kill under load.
            command.env("VPNT_STUCK_DEADLINE_MS", "5000");
        }
        let child = command.spawn().unwrap();
        let recorded = identity(child.id()).expect("ps must capture the fixture child identity");
        let mut f = ProcessFixture {
            child,
            identity: recorded,
            client,
            root,
        };
        crate::helper::protocol::write_request(
            &mut f.client,
            &Request {
                id: "connect".into(),
                command: Command::Connect {
                    id: "one".into(),
                    generation: 1,
                    interval: ProbeInterval::TEN,
                    credentials: Credentials {
                        password: Secret::from("fixture-password"),
                        psk: Secret::from(""),
                    },
                },
            },
        )
        .unwrap();
        f.wait_marker("started", Duration::from_secs(3));
        crate::helper::protocol::write_request(
            &mut f.client,
            &Request {
                id: "disconnect".into(),
                command: Command::Disconnect {
                    id: "one".into(),
                    generation: 2,
                },
            },
        )
        .unwrap();
        f.wait_marker("cleaning", Duration::from_secs(3));
        assert!(f.lock_busy());
        thread::sleep(Duration::from_millis(450));
        assert!(
            !f.root.join("abandoned").exists(),
            "cleanup without an exit request must not abandon"
        );
        let start = Instant::now();
        if signal {
            f.signal();
        } else {
            f.client.shutdown(Shutdown::Write).unwrap();
        }
        // Guard only: the watchdog kills the child at request + budget + 5 s.
        let abandoned = f.wait_marker("abandoned", Duration::from_secs(10));
        assert_eq!(
            abandoned,
            if persist_fails {
                "UncertainCleanup"
            } else {
                "RouteOwner"
            }
        );
        assert!(
            start.elapsed() >= Duration::from_millis(300),
            "abandoned before budget"
        );
        if persist_fails {
            assert!(
                !f.exited(Duration::from_millis(150)),
                "write failure released the helper"
            );
            assert!(f.lock_busy(), "write failure released the lock");
        }
        // Release the held abandon only after the checks above observed
        // it; until this write the worker cannot finish or exit.
        std::fs::write(f.root.join("abandon-seen"), b"1").unwrap();
        if stuck {
            // The cleanup never finishes: only the watchdog ends the helper,
            // at request + 300 ms budget + 5000 ms margin (the production
            // DEADLINE_MARGIN). The 10 s bound below is a guard on the exit
            // event, not a window the assertions race.
            let until = Instant::now() + Duration::from_secs(10);
            let status = loop {
                if let Some(status) = f.child.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    Instant::now() < until,
                    "the watchdog never ended the helper"
                );
                thread::sleep(Duration::from_millis(5));
            };
            let elapsed = start.elapsed();
            eprintln!("stuck_exit={:?} elapsed={elapsed:?}", status.code());
            assert_eq!(status.code(), Some(crate::helper::fd_guard::DEADLINE_EXIT));
            assert!(elapsed >= Duration::from_millis(5300), "{elapsed:?}");
            let log = std::fs::read_to_string(crate::helper::paths::cleanup_log(&f.root)).unwrap();
            assert!(log.ends_with(" exit=deadline unjournaled=no\n"), "{log}");
        } else if persist_fails {
            std::fs::write(f.root.join("allow-cleanup"), b"1").unwrap();
        }
        assert!(
            f.exited(Duration::from_secs(3)),
            "helper did not exit after {}",
            if signal { "SIGTERM" } else { "EOF" }
        );
        assert!(start.elapsed() < Duration::from_secs(10));
        let uid = unsafe { libc::geteuid() };
        assert!(crate::helper::controller_lock::ControllerLock::fixture(&f.root, uid).is_ok());
    }
}

/// Real engine and parser: only a peer that sent `FAILURE_NOTE_PROBE_SNAPSHOT_ID`
/// receives the note, on the transition, after cleanup and in the snapshot; a
/// new attempt clears it.
#[test]
fn a_failure_note_reaches_only_an_announced_peer_and_a_new_attempt_clears_it() {
    use crate::helper::protocol::{
        FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID, FailureNote,
    };
    let note = FailureNote {
        code: ErrorCode::BackendFailure,
        step: Step::Health,
        conflict: None,
    };
    for announced in [false, true] {
        let mut h = Harness::new(vec![profile("one")], 64);
        if announced {
            h.input
                .as_ref()
                .unwrap()
                .send(Request {
                    id: FAILURE_NOTE_PROBE_SNAPSHOT_ID.into(),
                    command: Command::Snapshot {},
                })
                .unwrap();
            h.wait(|h| h.seen.iter().any(|m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_ACK_SNAPSHOT_ID)));
        }
        h.connect("one", 1);
        h.started("one", 1);
        h.control("one", 1, |c| {
            c.ready = true;
            c.responsive = true;
        });
        h.wait(|h| h.state("one", 1, ConnectionState::Connected));
        // The connected attempt loses its lease: `healthy` fails at `Health`.
        h.control("one", 1, |c| c.invalid = true);
        h.wait(|h| h.state("one", 1, ConnectionState::Dropped));
        h.control("one", 1, |c| c.cleanup_allowed = true);
        h.wait(|h| {
            h.seen.iter().any(|m| {
                matches!(
                    m,
                    Message::Changed {
                        generation: 1,
                        state: ConnectionState::Dropped,
                        cleaning: false,
                        ..
                    }
                )
            })
        });
        let expected = announced.then_some(note.clone());
        let dropped: Vec<_> = h
            .seen
            .iter()
            .filter_map(|m| match m {
                Message::Changed {
                    generation: 1,
                    state: ConnectionState::Dropped,
                    cleaning,
                    failure,
                    ..
                } => Some((*cleaning, failure.clone())),
                _ => None,
            })
            .collect();
        assert!(dropped.iter().any(|(cleaning, _)| !cleaning), "{dropped:?}");
        assert!(
            dropped.iter().all(|(_, failure)| *failure == expected),
            "announced {announced}: {dropped:?}"
        );
        // Earlier states of the same attempt never carry a note.
        assert!(h.seen.iter().all(|m| !matches!(m, Message::Changed { state, failure: Some(_), .. } if *state != ConnectionState::Dropped)));
        let mut wire = vec![];
        let last = h
            .seen
            .iter()
            .rfind(|m| matches!(m, Message::Changed { generation: 1, .. }))
            .unwrap();
        write_message(&mut wire, last).unwrap();
        assert_eq!(
            String::from_utf8(wire).unwrap().contains("\"failure\""),
            announced
        );
        let states = h.snapshot_states();
        assert_eq!(states[0].state, ConnectionState::Dropped);
        assert_eq!(states[0].failure, expected);

        h.connect("one", 2);
        h.wait(|h| h.state("one", 2, ConnectionState::Connecting));
        assert!(h.seen.iter().all(|m| !matches!(
            m,
            Message::Changed {
                generation: 2,
                failure: Some(_),
                test: None,
                ..
            }
        )));
        let states = h.snapshot_states();
        assert_eq!(states[0].generation, 2);
        assert_eq!(states[0].failure, None);
    }
}

#[test]
fn sign_reply_is_refused_with_invalid_request_and_the_engine_keeps_serving() {
    let mut harness = Harness::new(vec![profile("one")], 64);
    for (n, result) in [
        serde_json::json!({"certificate":"MAA="}),
        serde_json::json!({"signature":"MAA="}),
        serde_json::json!({"error":"canceled"}),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("sign-reply-{n}");
        let body = serde_json::json!({
            "id": id,
            "command": {
                "type": "sign_reply",
                "id": 7,
                "profile": "one",
                "generation": 1,
                "epoch": 9,
                "result": result
            }
        });
        harness
            .input
            .as_ref()
            .unwrap()
            .send(parse_request(body.to_string().as_bytes()).unwrap())
            .unwrap();
        harness.wait(|h| {
            h.seen.iter().any(|m| {
                matches!(m, Message::Failed { id: actual, error: ErrorCode::InvalidRequest } if actual == &id)
            })
        });
    }
    let snapshot = harness.command(Command::Snapshot {});
    harness.wait(|h| {
        h.seen
            .iter()
            .any(|m| matches!(m, Message::Snapshot { id, .. } if id == &snapshot))
    });
    assert!(harness.kernel.lock().unwrap().attempts.is_empty());
    harness.finish();
}
/// Run a connect until the worker reports Connected, fail it with the given
/// code and wait for the engine to emit the new `Failed` frame for it.
/// Returns the count of `Failed` frames already seen before the attempt.
fn failed_attempt(h: &mut Harness, id: &str, generation: u64, code: ErrorCode) -> usize {
    let failed_before = h
        .seen
        .iter()
        .filter(|m| matches!(m, Message::Failed { .. }))
        .count();
    h.connect(id, generation);
    h.started(id, generation);
    h.control(id, generation, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state(id, generation, ConnectionState::Connected));
    h.control(id, generation, |c| {
        c.invalid = true;
        c.invalid_code = Some(code);
    });
    h.wait(|h| h.state(id, generation, ConnectionState::Dropped));
    h.control(id, generation, |c| c.cleanup_allowed = true);
    h.wait(|h| {
        h.seen
            .iter()
            .filter(|m| matches!(m, Message::Failed { .. }))
            .count()
            > failed_before
    });
    failed_before
}

/// Like [`failed_attempt`], but the attempt fails with the address-refusal
/// pair (VPT-53): the worker note carries the conflict from the start.
fn failed_attempt_with_conflict(
    h: &mut Harness,
    id: &str,
    generation: u64,
    conflict: crate::helper::protocol::AddressConflict,
) {
    let failed_before = h
        .seen
        .iter()
        .filter(|m| matches!(m, Message::Failed { .. }))
        .count();
    h.connect(id, generation);
    h.started(id, generation);
    h.control(id, generation, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state(id, generation, ConnectionState::Connected));
    h.control(id, generation, |c| {
        c.invalid = true;
        c.invalid_code = Some(ErrorCode::BackendFailure);
        c.invalid_conflict = Some(conflict);
    });
    h.wait(|h| h.state(id, generation, ConnectionState::Dropped));
    h.control(id, generation, |c| c.cleanup_allowed = true);
    h.wait(|h| {
        h.seen
            .iter()
            .filter(|m| matches!(m, Message::Failed { .. }))
            .count()
            > failed_before
    });
}

#[test]
fn verify_cleanup_and_capability_ack_project_the_retained_note() {
    use crate::helper::protocol::{
        CLEANUP_ACK_SNAPSHOT_ID, CLEANUP_PROBE_SNAPSHOT_ID, FAILURE_NOTE_ACK_SNAPSHOT_ID,
        FAILURE_NOTE_PROBE_SNAPSHOT_ID, FAILURE_NOTE_V2_ACK_SNAPSHOT_ID,
        FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID, FailureNote,
    };

    let mut h = Harness::new(vec![profile("one")], 64);
    failed_attempt(&mut h, "one", 1, ErrorCode::ApprovalNotReceived);
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: CLEANUP_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen
            .iter()
            .any(|m| matches!(m, Message::Snapshot { id, .. } if id == CLEANUP_ACK_SNAPSHOT_ID))
    });

    for (probe, ack, expected_code) in [
        (
            FAILURE_NOTE_PROBE_SNAPSHOT_ID,
            FAILURE_NOTE_ACK_SNAPSHOT_ID,
            ErrorCode::BackendFailure,
        ),
        (
            FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
            FAILURE_NOTE_V2_ACK_SNAPSHOT_ID,
            ErrorCode::ApprovalNotReceived,
        ),
    ] {
        let note = Some(FailureNote {
            code: expected_code,
            step: Step::Health,
            conflict: None,
        });
        let assert_snapshot = |h: &mut Harness, expected_id: &str| {
            h.wait(|h| {
                h.seen
                    .iter()
                    .any(|m| matches!(m, Message::Snapshot { id, .. } if id == expected_id))
            });
            let statuses = h
                .seen
                .iter()
                .find_map(|m| match m {
                    Message::Snapshot {
                        id, connections, ..
                    } if id == expected_id => Some(connections.as_slice()),
                    _ => None,
                })
                .unwrap();
            assert_eq!(statuses.len(), 1);
            assert_eq!(statuses[0].failure, note, "note on {expected_id}");
        };
        h.input
            .as_ref()
            .unwrap()
            .send(Request {
                id: probe.into(),
                command: Command::Snapshot {},
            })
            .unwrap();
        assert_snapshot(&mut h, ack);
        let verification = h.command(Command::VerifyCleanup {
            profile: "one".into(),
        });
        assert_snapshot(&mut h, &verification);
    }
}

/// The synthetic `ApprovalNotReceived` note: omitted without the capability,
/// projected to the old contract at V1 and delivered whole at V2 — in Changed,
/// in Snapshot and in Failed.
#[test]
fn approval_note_is_projected_for_all_capability_levels() {
    use crate::helper::protocol::{
        FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V2_ACK_SNAPSHOT_ID, FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID, FailureNote,
    };
    let note = FailureNote {
        code: ErrorCode::ApprovalNotReceived,
        step: Step::Health,
        conflict: None,
    };
    let projected_old = FailureNote {
        code: ErrorCode::BackendFailure,
        step: Step::Health,
        conflict: None,
    };
    let mut h = Harness::new(vec![profile("one")], 64);

    // Level None: no capability — no note in any Changed or Snapshot, and the
    // Failed frame carries the known code.
    failed_attempt(&mut h, "one", 1, ErrorCode::ApprovalNotReceived);
    assert!(
        !h.seen.iter().any(|m| matches!(
            m,
            Message::Changed {
                generation: 1,
                failure: Some(_),
                test: None,
                ..
            }
        )),
        "no Changed frame may carry a note without the capability"
    );
    let states = h.snapshot_states();
    assert_eq!(states[0].failure, None);
    let last_failed = h.seen.iter().rev().find_map(|message| match message {
        Message::Failed { error, .. } => Some(*error),
        _ => None,
    });
    assert_eq!(
        last_failed,
        Some(ErrorCode::BackendFailure),
        "a peer without note capability gets its known error code"
    );

    // V1: the retained note is delivered at V1 in Changed, Snapshot and Failed.
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_ACK_SNAPSHOT_ID),
        )
    });
    failed_attempt(&mut h, "one", 2, ErrorCode::ApprovalNotReceived);
    let dropped = h
        .seen
        .iter()
        .filter_map(|m| match m {
            Message::Changed {
                generation: 2,
                state: ConnectionState::Dropped,
                cleaning,
                failure,
                ..
            } => Some((*cleaning, failure.clone())),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(!dropped.is_empty());
    assert!(
        dropped
            .iter()
            .all(|(_, failure)| *failure == Some(projected_old.clone())),
        "V1 must project the new category to the old contract: {dropped:?}"
    );
    let states = h.snapshot_states();
    assert_eq!(states[0].failure, Some(projected_old));
    let last_failed = h
        .seen
        .iter()
        .rev()
        .find_map(|m| match m {
            Message::Failed { error, .. } => Some(*error),
            _ => None,
        })
        .unwrap();
    assert_eq!(last_failed, ErrorCode::BackendFailure);

    // V2: the retained note is delivered whole at V2 — Changed, Snapshot and
    // Failed — including the new category.
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_V2_ACK_SNAPSHOT_ID),
        )
    });
    failed_attempt(&mut h, "one", 3, ErrorCode::ApprovalNotReceived);
    let dropped = h
        .seen
        .iter()
        .filter_map(|m| match m {
            Message::Changed {
                generation: 3,
                state: ConnectionState::Dropped,
                cleaning,
                failure,
                ..
            } => Some((*cleaning, failure.clone())),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(!dropped.is_empty());
    assert!(
        dropped
            .iter()
            .all(|(_, failure)| *failure == Some(note.clone())),
        "V2 must deliver the new category whole: {dropped:?}"
    );
    let states = h.snapshot_states();
    assert_eq!(states[0].failure, Some(note));
    let last_failed = h
        .seen
        .iter()
        .rev()
        .find_map(|m| match m {
            Message::Failed { error, .. } => Some(*error),
            _ => None,
        })
        .unwrap();
    assert_eq!(last_failed, ErrorCode::ApprovalNotReceived);
}

/// VPT-53 [E3]: the conflict rides the note only at V3. A v1/v2 peer sees
/// the note without the key; a v3 peer sees the whole value. The note itself
/// is born from the worker with the pair, exactly as the refusal predicate
/// produced it.
#[test]
fn conflict_note_is_projected_for_all_capability_levels() {
    use crate::helper::protocol::{
        AddressConflict, FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V2_ACK_SNAPSHOT_ID, FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V3_ACK_SNAPSHOT_ID, FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID, FailureNote,
    };
    let conflict = AddressConflict {
        address: "192.0.2.10".to_owned(),
        interface: "en0".to_owned(),
    };
    let mut h = Harness::new(vec![profile("one")], 64);
    failed_attempt_with_conflict(&mut h, "one", 1, conflict.clone());

    // Level None: no note in any frame, with or without the capability.
    assert!(
        !h.seen.iter().any(|m| matches!(
            m,
            Message::Changed {
                generation: 1,
                failure: Some(_),
                test: None,
                ..
            }
        )),
        "no Changed frame may carry a note without the capability"
    );
    assert_eq!(h.snapshot_states()[0].failure, None);

    // V1 and V2: the note, stripped of the conflict.
    for (probe, ack) in [
        (FAILURE_NOTE_PROBE_SNAPSHOT_ID, FAILURE_NOTE_ACK_SNAPSHOT_ID),
        (
            FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
            FAILURE_NOTE_V2_ACK_SNAPSHOT_ID,
        ),
    ] {
        h.input
            .as_ref()
            .unwrap()
            .send(Request {
                id: probe.into(),
                command: Command::Snapshot {},
            })
            .unwrap();
        h.wait(|h| {
            h.seen
                .iter()
                .any(|m| matches!(m, Message::Snapshot { id, .. } if id == ack))
        });
        let states = h.snapshot_states();
        assert_eq!(
            states[0].failure,
            Some(FailureNote {
                code: ErrorCode::BackendFailure,
                step: Step::Health,
                conflict: None,
            }),
            "{probe} must strip the conflict"
        );
    }

    // V3: the whole note, conflict included.
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_V3_ACK_SNAPSHOT_ID),
        )
    });
    let states = h.snapshot_states();
    assert_eq!(
        states[0].failure,
        Some(FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Health,
            conflict: Some(conflict),
        })
    );
}

/// The ack snapshot confirming v2 already carries the retained note, so the
/// first frame a v2 peer sees is the whole value, including the new category.
#[test]
fn v2_ack_projects_the_original_retained_note() {
    use crate::helper::protocol::{
        FAILURE_NOTE_V2_ACK_SNAPSHOT_ID, FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID, FailureNote,
    };
    let mut h = Harness::new(vec![profile("one")], 64);
    failed_attempt(&mut h, "one", 1, ErrorCode::ApprovalNotReceived);
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_V2_ACK_SNAPSHOT_ID),
        )
    });
    let ack = h
        .seen
        .iter()
        .find(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_V2_ACK_SNAPSHOT_ID),
        )
        .unwrap();
    let Message::Snapshot { connections, .. } = ack else {
        panic!("the v2 ack is a snapshot")
    };
    assert_eq!(connections.len(), 1);
    assert_eq!(
        connections[0].failure,
        Some(FailureNote {
            code: ErrorCode::ApprovalNotReceived,
            step: Step::Health,
            conflict: None,
        })
    );
}

/// A v3 peer never sees the token-module codes: the retained note is
/// projected to `BackendFailure` at v3 and only reaches the whole value
/// at v4, where the app asked for it first.
#[test]
fn token_module_note_degrades_at_v3_and_arrives_whole_at_v4() {
    use crate::helper::protocol::{
        FAILURE_NOTE_V3_ACK_SNAPSHOT_ID, FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V4_ACK_SNAPSHOT_ID, FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID, FailureNote,
    };
    let mut h = Harness::new(vec![profile("one")], 64);
    failed_attempt(&mut h, "one", 1, ErrorCode::TokenModuleRefused);
    for (probe, ack, code) in [
        (
            FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
            FAILURE_NOTE_V3_ACK_SNAPSHOT_ID,
            ErrorCode::BackendFailure,
        ),
        (
            FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID,
            FAILURE_NOTE_V4_ACK_SNAPSHOT_ID,
            ErrorCode::TokenModuleRefused,
        ),
    ] {
        h.input
            .as_ref()
            .unwrap()
            .send(Request {
                id: probe.into(),
                command: Command::Snapshot {},
            })
            .unwrap();
        h.wait(|h| {
            h.seen
                .iter()
                .any(|m| matches!(m, Message::Snapshot { id, .. } if id == ack))
        });
        let ack_frame = h
            .seen
            .iter()
            .rev()
            .find(|m| matches!(m, Message::Snapshot { id, .. } if id == ack))
            .unwrap();
        let Message::Snapshot { connections, .. } = ack_frame else {
            panic!("the {ack} frame is a snapshot")
        };
        assert_eq!(connections.len(), 1);
        assert_eq!(
            connections[0].failure,
            Some(FailureNote {
                code,
                step: Step::Health,
                conflict: None,
            }),
            "{probe} must project the token-module code as {code:?}"
        );
    }
}

/// A fixture whose first `profiles()` call fails, so a v2 probe's prep can
/// fail while later requests succeed.
struct FailingPrepFactory {
    fixture: Fixture,
    calls: std::sync::atomic::AtomicUsize,
}
impl Factory for FailingPrepFactory {
    type Attempt = FixtureAttempt;
    fn create(
        &self,
        profile: Profile,
        uid: u32,
        generation: u64,
        credentials: Credentials,
        canceled: Arc<AtomicBool>,
    ) -> Self::Attempt {
        self.fixture
            .create(profile, uid, generation, credentials, canceled)
    }
    fn profiles(&self) -> Result<Option<Vec<Profile>>, ErrorCode> {
        if self.calls.fetch_add(1, Ordering::AcqRel) == 0 {
            Err(ErrorCode::UntrustedConfiguration)
        } else {
            Ok(None)
        }
    }
    fn idle(&self) -> bool {
        self.fixture.idle()
    }
}

/// The level is enabled only after a successful prep and is monotonic: a v2
/// probe whose prep fails raises nothing, and a v1 probe after a v2 ack does
/// not downgrade.
#[test]
fn v2_is_monotonic_and_only_enabled_after_successful_snapshot() {
    use crate::helper::protocol::{
        FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V2_ACK_SNAPSHOT_ID, FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID, FailureNote,
    };
    let kernel = Arc::new(Mutex::new(Kernel::default()));
    let routes = Arc::new(Mutex::new(Coordinator::new(Table(kernel.clone())).unwrap()));
    let factory = FailingPrepFactory {
        fixture: Fixture {
            uid: 501,
            kernel: kernel.clone(),
            routes,
        },
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let (input, requests) = mpsc::sync_channel(64);
    let (output, receiver) = mpsc::sync_channel(64);
    let timing = Timing {
        connect: Duration::from_secs(5),
        probe: Duration::from_secs(1),
        interval: Duration::from_secs(60),
        health: Duration::from_millis(2),
        poll: Duration::from_millis(2),
    };
    let worker =
        thread::spawn(move || run(factory, 501, vec![profile("one")], requests, output, timing));
    let mut h = Harness {
        input: Some(input),
        output: receiver,
        kernel,
        worker: Some(worker),
        seen: vec![],
        next_request: 0,
    };

    h.connect("one", 1);
    h.started("one", 1);
    h.control("one", 1, |c| {
        c.ready = true;
        c.responsive = true;
    });
    h.wait(|h| h.state("one", 1, ConnectionState::Connected));
    h.control("one", 1, |c| {
        c.invalid = true;
        c.invalid_code = Some(ErrorCode::ApprovalNotReceived);
    });
    h.wait(|h| h.state("one", 1, ConnectionState::Dropped));

    // A failed v2 prep raises nothing: no ack, a Failed correlated to the ack id.
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Failed { id, error: ErrorCode::UntrustedConfiguration } if id == FAILURE_NOTE_V2_ACK_SNAPSHOT_ID),
        )
    });

    // Level still None: a fresh snapshot carries no note.
    let states = h.snapshot_states();
    assert_eq!(states[0].failure, None);

    // A successful v1 probe raises the level to V1.
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_ACK_SNAPSHOT_ID),
        )
    });
    let states = h.snapshot_states();
    assert_eq!(
        states[0].failure,
        Some(FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Health,
            conflict: None,
        })
    );

    // A successful v2 probe raises the level to V2.
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen.iter().any(
            |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_V2_ACK_SNAPSHOT_ID),
        )
    });
    let states = h.snapshot_states();
    assert_eq!(
        states[0].failure,
        Some(FailureNote {
            code: ErrorCode::ApprovalNotReceived,
            step: Step::Health,
            conflict: None,
        })
    );

    // A later v1 probe does not downgrade.
    let v1_acks_before = h
        .seen
        .iter()
        .filter(|m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_ACK_SNAPSHOT_ID))
        .count();
    h.input
        .as_ref()
        .unwrap()
        .send(Request {
            id: FAILURE_NOTE_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    h.wait(|h| {
        h.seen
            .iter()
            .filter(
                |m| matches!(m, Message::Snapshot { id, .. } if id == FAILURE_NOTE_ACK_SNAPSHOT_ID),
            )
            .count()
            > v1_acks_before
    });
    let states = h.snapshot_states();
    assert_eq!(
        states[0].failure,
        Some(FailureNote {
            code: ErrorCode::ApprovalNotReceived,
            step: Step::Health,
            conflict: None,
        })
    );
}
