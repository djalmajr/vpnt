//! A tunnel test the person asked for, from the wire `Changed` to the card
//! and the log. V4-only: a result without the V4 ack is a protocol error.

use super::*;
use crate::{
    helper::protocol::{TestResult, TunnelStatus},
    secrets::{Credentials, SecretError},
};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

struct Secrets;

impl SecretStore for Secrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        Ok(Credentials {
            password: "fictional".into(),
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

fn profile() -> crate::model::Profile {
    serde_json::from_value(serde_json::json!({"id":"one","name":"Example","kind":"ssl","gateway":"vpn.example.com","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap()
}

fn reply(id: &str) -> Message {
    Message::Snapshot {
        id: id.into(),
        protocol_version: protocol::VERSION,
        version: crate::identifiers::COMPONENT_VERSION.into(),
        build: None,
        profiles: vec![profile()],
        connections: vec![TunnelStatus {
            id: "one".into(),
            generation: 0,
            state: State::Off,
            failures: 0,
            cleaning: false,
            failure: None,
        }],
    }
}

fn changed(generation: u64, state: State, failures: u32, test: Option<TestResult>) -> Message {
    Message::Changed {
        profile_id: "one".into(),
        generation,
        state,
        failures,
        cleaning: false,
        failure: None,
        test,
    }
}

struct Wire {
    broker: Broker<Secrets>,
    requests: Receiver<Request>,
    replies: SyncSender<Message>,
}

impl Wire {
    /// `v4`: whether the helper answers the V4 probe with its ack. Without
    /// it the broker falls back to the V3 ack and never confirms V4.
    fn new(v4: bool) -> Self {
        let (send_request, requests) = sync_channel(32);
        let (replies, receive) = sync_channel(64);
        let mut broker = Broker::new(
            Some(crate::helper::client::Client::fixture_channels(
                send_request,
                receive,
            )),
            Secrets,
        );
        let initial = requests.recv().unwrap();
        replies.send(reply(&initial.id)).unwrap();
        broker.poll();
        let cleanup = requests.recv().unwrap();
        assert_eq!(cleanup.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let probe = requests.recv().unwrap();
        assert_eq!(probe.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        #[cfg(target_os = "linux")]
        let route_probe = requests.recv().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(
            route_probe.id,
            protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID
        );
        replies.send(reply(&cleanup.id)).unwrap();
        replies
            .send(reply(if v4 {
                protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
            } else {
                protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID
            }))
            .unwrap();
        #[cfg(target_os = "linux")]
        replies.send(reply(&route_probe.id)).unwrap();
        broker.poll();
        if !v4 {
            let fallback = requests.recv().unwrap();
            assert_eq!(fallback.id, protocol::FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID);
            replies
                .send(reply(protocol::FAILURE_NOTE_V3_ACK_SNAPSHOT_ID))
                .unwrap();
            broker.poll();
        }
        assert!(broker.ready);
        Self {
            broker,
            requests,
            replies,
        }
    }

    fn connect(&mut self) -> u64 {
        self.broker
            .dispatch(
                Command::Connect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let request = self.requests.recv().unwrap();
        let protocol::Command::Connect { generation, .. } = request.command else {
            panic!("connect expected");
        };
        self.replies
            .send(Message::Accepted { id: request.id })
            .unwrap();
        self.replies
            .send(changed(generation, State::Connecting, 0, None))
            .unwrap();
        self.broker.poll();
        generation
    }

    fn set_state(&mut self, generation: u64, state: State, failures: u32) {
        self.send(changed(generation, state, failures, None));
    }

    fn send(&mut self, message: Message) {
        self.replies.send(message).unwrap();
        self.broker.poll();
    }

    fn probe_request(&mut self) -> Request {
        self.broker
            .dispatch(
                Command::Probe { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        self.requests.recv().unwrap()
    }

    fn view(&mut self) -> crate::model::VpnView {
        self.broker.snapshot().vpns.into_iter().next().unwrap()
    }
}

#[test]
fn probe_shows_running_then_the_result_and_one_log_line() {
    let mut wire = Wire::new(true);
    assert!(wire.broker.test_capable);
    let generation = wire.connect();
    wire.set_state(generation, State::Connected, 0);
    let before = wire.view();
    assert_eq!(before.test, None);
    assert!(before.log.iter().all(|entry| entry.test.is_none()));
    let log_len = before.log.len();
    wire.probe_request();
    assert_eq!(
        wire.view().test,
        Some(crate::model::TunnelTest::Running),
        "a sent Probe shows the test in progress"
    );
    wire.send(changed(
        generation,
        State::Connected,
        0,
        Some(TestResult::Passed),
    ));
    let view = wire.view();
    assert_eq!(view.test, Some(crate::model::TunnelTest::Passed));
    assert_eq!(view.log.len(), log_len + 1, "one log line for the result");
    assert_eq!(
        view.log.last().unwrap().test,
        Some(crate::model::TunnelTest::Passed)
    );
    assert_eq!(view.log.last().unwrap().state, State::Connected);
    // The result goes away in the next portrait ten seconds later.
    wire.broker.test_now = Some(Instant::now() + Duration::from_secs(11));
    assert_eq!(wire.view().test, None);
}

#[test]
fn a_running_test_goes_away_after_thirty_seconds_without_an_answer() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.set_state(generation, State::Connected, 0);
    wire.probe_request();
    assert_eq!(wire.view().test, Some(crate::model::TunnelTest::Running));
    wire.broker.test_now = Some(Instant::now() + Duration::from_secs(31));
    assert_eq!(wire.view().test, None);
}

#[test]
fn a_result_logs_after_the_state_change_and_does_not_count_a_transition() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.set_state(generation, State::Unresponsive, 3);
    let transitions_before = wire.broker.connections["one"].transitions;
    let log_len_before = wire.broker.connections["one"].view.log.len();
    wire.probe_request();
    wire.send(changed(
        generation,
        State::Connected,
        0,
        Some(TestResult::NoResponse),
    ));
    let view = wire.view();
    assert_eq!(view.test, Some(crate::model::TunnelTest::NoResponse));
    assert_eq!(
        wire.broker.connections["one"].transitions,
        transitions_before + 1,
        "the state change counts once; the test entry does not"
    );
    assert_eq!(
        view.log.len(),
        log_len_before + 2,
        "state entry, then test entry"
    );
    assert_eq!(view.log[view.log.len() - 2].state, State::Connected);
    assert_eq!(view.log[view.log.len() - 2].test, None);
    assert_eq!(view.log.last().unwrap().state, State::Connected);
    assert_eq!(
        view.log.last().unwrap().test,
        Some(crate::model::TunnelTest::NoResponse)
    );
}

#[test]
fn a_refused_probe_clears_running() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.set_state(generation, State::Connected, 0);
    let request = wire.probe_request();
    assert_eq!(wire.view().test, Some(crate::model::TunnelTest::Running));
    wire.send(Message::Failed {
        id: request.id,
        error: protocol::ErrorCode::ProfileBusy,
    });
    assert_eq!(wire.view().test, None);
}

#[test]
fn a_refused_probe_keeps_the_result_of_the_one_before() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.set_state(generation, State::Connected, 0);
    wire.probe_request();
    let second = wire.probe_request();
    let passed = Some(TestResult::Passed);
    wire.send(changed(generation, State::Connected, 0, passed));
    wire.send(Message::Failed {
        id: second.id,
        error: protocol::ErrorCode::ProfileBusy,
    });
    assert_eq!(wire.view().test, Some(crate::model::TunnelTest::Passed));
}

#[test]
fn without_v4_the_probe_shows_nothing_and_a_result_is_a_protocol_error() {
    let mut wire = Wire::new(false);
    assert!(wire.broker.failure_capable, "the V3 ack enables notes");
    assert!(!wire.broker.test_capable);
    let generation = wire.connect();
    wire.set_state(generation, State::Connected, 0);
    wire.probe_request();
    assert_eq!(
        wire.view().test,
        None,
        "without V4 the card does not change"
    );
    assert!(
        wire.broker
            .receive(changed(
                generation,
                State::Connected,
                0,
                Some(TestResult::Passed)
            ))
            .is_err(),
        "a test result without the V4 ack is a protocol error"
    );
}

#[test]
fn losing_the_helper_forgets_v4() {
    let mut wire = Wire::new(true);
    let _generation = wire.connect();
    wire.broker.lost(false);
    assert!(!wire.broker.test_capable);
}

#[test]
fn leaving_the_testable_states_ends_the_test_at_once() {
    use crate::model::TunnelTest;
    for (answer, shown) in [
        (None, TunnelTest::Running),
        (Some(TestResult::Passed), TunnelTest::Passed),
        (Some(TestResult::NoResponse), TunnelTest::NoResponse),
    ] {
        for state in [State::Reconnecting, State::Dropped, State::Off] {
            let mut wire = Wire::new(true);
            let generation = wire.connect();
            wire.set_state(generation, State::Connected, 0);
            wire.probe_request();
            if answer.is_some() {
                wire.send(changed(generation, State::Connected, 0, answer));
            }
            assert_eq!(wire.view().test, Some(shown), "precondition");
            wire.set_state(generation, state, 0);
            assert_eq!(wire.view().test, None, "{shown:?} after {state:?}");
        }
    }
}

#[test]
fn the_log_keeps_sixty_lines_with_test_results() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.set_state(generation, State::Connected, 0);
    for _ in 0..61 {
        wire.send(changed(
            generation,
            State::Connected,
            0,
            Some(TestResult::Passed),
        ));
    }
    let log = wire.view().log;
    assert_eq!(log.len(), 60);
    let history: Vec<_> = log
        .iter()
        .filter(|entry| entry.test.is_none())
        .map(|entry| entry.state)
        .collect();
    assert_eq!(
        history,
        [State::Connecting, State::Connected],
        "repeated tests leave the history of the connection"
    );
}
