//! VPT-138: the `attempt` of the snapshot, read where the bridge reads it
//! (the serialized snapshot), through the real dispatch, the real helper
//! messages and the real automatic queue.

use super::*;
use crate::{model::Profile, preferences::ProbeInterval, secrets::SecretError};
use std::sync::mpsc::{self, Receiver, SyncSender};

use super::pending_model::PendingSecrets;

struct Fixture<S: SecretStore = PendingSecrets> {
    broker: Broker<S>,
    requests: Receiver<Request>,
    /// Kept open: the client fails when its helper end is dropped.
    messages: SyncSender<Message>,
}

fn profile(id: &str) -> Profile {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": id, "kind": "ssl", "gateway": "vpn.example.test",
        "username": "fixture", "networks": [], "port": 443, "certificate": "",
        "probeHost": "192.0.2.1", "probePort": 8443, "probeMethod": "tcp",
    }))
    .unwrap()
}

/// A store with nothing to load. `listed` is what it answers for the first
/// helper snapshot: `true` is a secret that was there and is gone now.
struct NoSecret {
    listed: bool,
}

impl SecretStore for NoSecret {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(self.listed)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        Err(SecretError::Missing)
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        unreachable!("these tests save no secret")
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        unreachable!("these tests remove no secret")
    }
}

impl Fixture {
    fn new() -> Self {
        Self::with(PendingSecrets)
    }
}

impl<S: SecretStore> Fixture<S> {
    /// Two profiles, `one` and `two`, as the first helper snapshot lists them.
    fn with(secrets: S) -> Self {
        let (requests, received) = mpsc::sync_channel(32);
        let (messages, output) = mpsc::sync_channel(32);
        let mut fixture = Self {
            broker: Broker::new(Some(Client::fixture_channels(requests, output)), secrets),
            requests: received,
            messages,
        };
        fixture.helper(Message::Snapshot {
            id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
            protocol_version: protocol::VERSION,
            version: crate::identifiers::COMPONENT_VERSION.into(),
            build: None,
            profiles: vec![profile("one"), profile("two")],
            connections: ["one", "two"]
                .map(|id| protocol::TunnelStatus {
                    id: id.into(),
                    generation: 0,
                    state: State::Off,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                })
                .into(),
        });
        fixture
    }

    fn helper(&mut self, message: Message) {
        self.messages.send(message).unwrap();
        self.broker.poll();
    }

    fn dispatch(&mut self, command: Command) -> Snapshot {
        self.broker
            .dispatch(command, Instant::now() + Duration::from_secs(30))
            .unwrap()
    }

    /// The id and the generation of the last connect the helper received.
    fn sent_connect(&self) -> (String, u64) {
        self.requests
            .try_iter()
            .filter_map(|request| match request.command {
                protocol::Command::Connect { generation, .. } => Some((request.id, generation)),
                _ => None,
            })
            .last()
            .expect("the helper must receive a connect")
    }

    /// The helper reports `state` for the attempt it was asked for.
    fn changed(&mut self, generation: u64, state: State, failures: u32) {
        self.helper(Message::Changed {
            profile_id: "one".into(),
            generation,
            state,
            failures,
            cleaning: false,
            failure: None,
            test: None,
        });
    }

    fn view(&mut self, id: &str) -> (u64, String) {
        let snapshot = self.broker.snapshot();
        attempt(&snapshot, id)
    }
}

/// `attempt` and `state` of one profile as the wire carries them.
fn attempt(snapshot: &Snapshot, id: &str) -> (u64, String) {
    let wire = serde_json::to_value(snapshot).unwrap();
    let vpn = wire["vpns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vpn| vpn["profile"]["id"] == id)
        .unwrap();
    (
        vpn["attempt"].as_u64().unwrap(),
        vpn["state"].as_str().unwrap().to_owned(),
    )
}

fn connect() -> Command {
    Command::Connect { id: "one".into() }
}

fn reconnect() -> Command {
    Command::Reconnect { id: "one".into() }
}

/// A fixture with `one` connected, and its attempt number.
fn connected() -> (Fixture, u64) {
    let mut fixture = Fixture::new();
    fixture.dispatch(connect());
    let (_, generation) = fixture.sent_connect();
    fixture.changed(generation, State::Verifying, 0);
    fixture.changed(generation, State::Connected, 0);
    let (number, state) = fixture.view("one");
    assert_eq!(state, "connected");
    (fixture, number)
}

#[test]
fn a_connect_changes_the_attempt_in_the_reply_and_keeps_it_across_states() {
    let mut fixture = Fixture::new();
    let (before, _) = fixture.view("one");
    let other = fixture.view("two");
    let (number, state) = attempt(&fixture.dispatch(connect()), "one");
    assert_eq!(state, "connecting");
    assert_ne!(number, before);
    let (_, generation) = fixture.sent_connect();
    for state in [
        State::AwaitingApproval,
        State::Connecting,
        State::Verifying,
        State::Connected,
        State::Unresponsive,
        State::Connected,
        State::Dropped,
    ] {
        fixture.changed(generation, state, 0);
        assert_eq!(fixture.view("one").0, number, "{state:?}");
    }
    assert_eq!(fixture.view("two"), other, "the number is per profile");
}

#[test]
fn a_connect_on_an_active_profile_keeps_the_attempt() {
    let (mut fixture, number) = connected();
    assert_eq!(
        attempt(&fixture.dispatch(connect()), "one"),
        (number, "connected".to_owned())
    );
}

#[test]
fn a_reconnect_changes_the_attempt_even_over_another_reconnect() {
    let (mut fixture, number) = connected();
    let (second, state) = attempt(&fixture.dispatch(reconnect()), "one");
    assert_eq!(state, "reconnecting");
    assert_ne!(second, number);
    // The state is the same, so only the number tells the two apart.
    let (third, state) = attempt(&fixture.dispatch(reconnect()), "one");
    assert_eq!(state, "reconnecting");
    assert_ne!(third, second);
    assert_ne!(third, number);
}

#[test]
fn an_automatic_reconnect_changes_the_attempt() {
    let (mut fixture, number) = connected();
    fixture.dispatch(Command::SetPreferences {
        preferences: Preferences {
            interval: ProbeInterval::TEN,
            notify: false,
            reconnect: true,
            startup: false,
        },
    });
    let generation = fixture.broker.connections["one"].generation;
    for failures in 1..=3 {
        fixture.changed(generation, State::Unresponsive, failures);
    }
    assert_eq!(fixture.view("one").0, number, "still the same attempt");
    fixture.broker.perform_automatic(|| true);
    let (next, state) = fixture.view("one");
    assert_eq!(state, "reconnecting");
    assert_ne!(next, number);
}

#[test]
fn a_refused_reconnect_puts_the_previous_attempt_back() {
    let (mut fixture, number) = connected();
    let (refused, _) = attempt(&fixture.dispatch(reconnect()), "one");
    assert_ne!(refused, number);
    let (id, _) = fixture.sent_connect();
    fixture.helper(Message::Failed {
        id,
        error: protocol::ErrorCode::ProfileBusy,
    });
    assert_eq!(fixture.view("one"), (number, "connected".to_owned()));
}

#[test]
fn a_disconnect_changes_the_attempt() {
    let (mut fixture, number) = connected();
    let (next, state) = attempt(
        &fixture.dispatch(Command::Disconnect { id: "one".into() }),
        "one",
    );
    assert_eq!(state, "disconnecting");
    assert_ne!(next, number);
}

#[test]
fn a_missing_secret_keeps_the_attempt() {
    for command in [connect, reconnect] {
        for (listed, start) in [(true, "off"), (false, "missing_secret")] {
            let mut fixture = Fixture::with(NoSecret { listed });
            let (number, state) = fixture.view("one");
            assert_eq!(state, start);
            let expected = (number, "missing_secret".to_owned());
            assert_eq!(attempt(&fixture.dispatch(command()), "one"), expected);
            assert_eq!(fixture.view("one"), expected);
            assert!(
                !fixture
                    .requests
                    .try_iter()
                    .any(|request| matches!(request.command, protocol::Command::Connect { .. })),
                "without the secret the helper gets no connect"
            );
        }
    }
}
