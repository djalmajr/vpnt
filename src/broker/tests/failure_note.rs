//! The helper's failure note, from the negotiated wire messages to the card and
//! the log entry the UI reads (`ui/src/model.ts`, `FailureView`).
use super::*;
use crate::helper::protocol::{
    AddressConflict, ErrorCode, FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID,
    FAILURE_NOTE_V2_ACK_SNAPSHOT_ID, FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
    FAILURE_NOTE_V3_ACK_SNAPSHOT_ID, FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
    FAILURE_NOTE_V4_ACK_SNAPSHOT_ID, FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID, FailureNote, Step,
    TunnelStatus,
};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

#[path = "signer.rs"]
mod signer;

fn profile() -> crate::model::Profile {
    serde_json::from_value(serde_json::json!({"id":"one","name":"Example","kind":"ssl","gateway":"vpn.example.com","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap()
}
fn reply(id: &str, generation: u64, state: State, failure: Option<FailureNote>) -> Message {
    Message::Snapshot {
        id: id.into(),
        protocol_version: protocol::VERSION,
        version: crate::identifiers::COMPONENT_VERSION.into(),
        build: None,
        profiles: vec![profile()],
        connections: vec![TunnelStatus {
            id: "one".into(),
            generation,
            state,
            failures: 0,
            cleaning: false,
            failure,
        }],
    }
}
fn changed(generation: u64, state: State, cleaning: bool, failure: Option<FailureNote>) -> Message {
    Message::Changed {
        profile_id: "one".into(),
        generation,
        state,
        failures: 0,
        cleaning,
        failure,
        test: None,
    }
}
fn note(step: Step) -> FailureNote {
    FailureNote {
        code: ErrorCode::BackendFailure,
        step,
        conflict: None,
    }
}

struct Wire {
    broker: Broker<Secrets>,
    requests: Receiver<Request>,
    replies: SyncSender<Message>,
}
impl Wire {
    /// Startup handshake; `v4` is whether the helper knows the newest note
    /// probe. The broker probes v4 first and falls back v4 -> v3 -> v2 ->
    /// v1 on echo, so an older helper still reaches its own ack or stays off.
    fn new(v4: bool) -> Self {
        Self::handshake(v4, false, false)
    }
    /// A helper that knows v3 but not v4: it echoes the v4 probe once.
    fn v3_only() -> Self {
        Self::handshake(false, true, false)
    }
    /// A helper that knows v2 but not v3 or v4.
    fn v2_only() -> Self {
        Self::handshake(false, false, true)
    }
    fn handshake(v4: bool, v3: bool, v2: bool) -> Self {
        let (send_request, requests) = sync_channel(32);
        let (replies, receive) = sync_channel(64);
        let mut broker = Broker::new(
            Some(crate::helper::client::Client::fixture_channels(
                send_request,
                receive,
            )),
            Secrets::new(),
        );
        let initial = requests.recv().unwrap();
        replies
            .send(reply(&initial.id, 0, State::Off, None))
            .unwrap();
        broker.poll();
        let cleanup = requests.recv().unwrap();
        assert_eq!(cleanup.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        // The v4 probe goes first, at the point the v3 probe used to.
        let probe = requests.recv().unwrap();
        assert_eq!(probe.id, FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        assert!(matches!(probe.command, protocol::Command::Snapshot {}));
        replies
            .send(reply(&cleanup.id, 0, State::Off, None))
            .unwrap();
        let mut capable = false;
        let mut generation = 4;
        loop {
            // The helper answers the newest probe it knows; one that
            // predates it echoes the probe ID and the broker asks the
            // previous generation.
            let answer = match (generation, v4, v3, v2) {
                (4, true, _, _) => {
                    capable = true;
                    FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
                }
                (3, _, true, _) => {
                    capable = true;
                    FAILURE_NOTE_V3_ACK_SNAPSHOT_ID
                }
                (2, _, _, true) => {
                    capable = true;
                    FAILURE_NOTE_V2_ACK_SNAPSHOT_ID
                }
                _ => match generation {
                    4 => FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID,
                    3 => FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
                    2 => FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
                    _ => FAILURE_NOTE_PROBE_SNAPSHOT_ID,
                },
            };
            replies.send(reply(answer, 0, State::Off, None)).unwrap();
            broker.poll();
            if capable || generation == 1 {
                break;
            }
            // The echo made the broker fall back once, to the previous probe.
            generation -= 1;
            let fallback = requests.recv().unwrap();
            assert_eq!(
                fallback.id,
                match generation {
                    3 => FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
                    2 => FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
                    _ => FAILURE_NOTE_PROBE_SNAPSHOT_ID,
                }
            );
        }
        assert!(broker.ready);
        assert!(broker.failure_probe.is_none());
        assert_eq!(broker.failure_capable, capable);
        Self {
            broker,
            requests,
            replies,
        }
    }
    /// Connect through the UI command and let the helper accept it.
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
            .send(changed(generation, State::Connecting, false, None))
            .unwrap();
        self.broker.poll();
        generation
    }
    fn send(&mut self, message: Message) {
        self.replies.send(message).unwrap();
        self.broker.poll();
    }
}

#[test]
fn a_negotiated_note_reaches_the_card_and_the_failure_log_entry_as_the_ui_reads_it() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.send(changed(
        generation,
        State::Dropped,
        true,
        Some(note(Step::Routes)),
    ));
    wire.send(changed(
        generation,
        State::Dropped,
        false,
        Some(note(Step::Routes)),
    ));
    assert!(!wire.broker.dead, "a negotiated note is a valid message");
    let snapshot = wire.broker.snapshot();
    let view = &snapshot.vpns[0];
    let expected = Some(FailureView {
        code: ErrorCode::BackendFailure,
        step: Step::Routes,
        conflict: None,
    });
    assert_eq!(view.state, State::Dropped);
    assert_eq!(view.failure, expected);
    // One entry for the transition; the cleanup end does not add another.
    let dropped: Vec<_> = view
        .log
        .iter()
        .filter(|entry| entry.state == State::Dropped)
        .collect();
    assert_eq!(dropped.len(), 1);
    assert_eq!(dropped[0].failure, expected);
    assert!(
        view.log
            .iter()
            .filter(|entry| entry.state != State::Dropped)
            .all(|entry| entry.failure.is_none())
    );
    let json = serde_json::to_value(&snapshot).unwrap();
    let ui = serde_json::json!({"code":"backend_failure","step":"routes"});
    assert_eq!(json["vpns"][0]["failure"], ui);
    let log = json["vpns"][0]["log"].as_array().unwrap();
    assert_eq!(log.last().unwrap()["failure"], ui);
    assert_eq!(log.last().unwrap()["state"], "dropped");
    assert!(
        log[..log.len() - 1]
            .iter()
            .all(|e| e.get("failure").is_none())
    );

    // A fresh probe snapshot carries the note in `TunnelStatus` too.
    wire.broker.request_failure_snapshot();
    let probe = wire.requests.recv().unwrap();
    assert_eq!(probe.id, FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
    wire.send(reply(
        FAILURE_NOTE_V4_ACK_SNAPSHOT_ID,
        generation,
        State::Dropped,
        Some(note(Step::Dns)),
    ));
    assert_eq!(
        wire.broker.snapshot().vpns[0]
            .failure
            .clone()
            .map(|f| f.step),
        Some(Step::Dns)
    );

    // A new attempt clears the note at once, before the helper answers.
    let next = wire.connect();
    assert!(next > generation);
    let snapshot = wire.broker.snapshot();
    assert_eq!(snapshot.vpns[0].state, State::Connecting);
    assert_eq!(snapshot.vpns[0].failure, None);
    assert_eq!(snapshot.vpns[0].log.last().unwrap().failure, None);
    let json = serde_json::to_value(&snapshot).unwrap();
    assert!(json["vpns"][0].get("failure").is_none());
}

#[test]
fn a_v3_only_helper_is_reached_by_descending_from_v4() {
    // The broker asks for v4 first; a v3 helper echoes it, the broker asks
    // for v3, and the v3 ack enables notes. The link stays up throughout.
    let mut wire = Wire::v3_only();
    assert!(wire.broker.failure_capable);
    assert!(wire.broker.failure_probe.is_none());
    assert!(!wire.broker.dead);
    let generation = wire.connect();
    wire.send(changed(
        generation,
        State::Dropped,
        false,
        Some(FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: None,
        }),
    ));
    assert_eq!(
        wire.broker.snapshot().vpns[0]
            .failure
            .as_ref()
            .unwrap()
            .code,
        ErrorCode::BackendFailure
    );
}

#[test]
fn a_note_from_a_helper_that_did_not_acknowledge_the_probe_is_refused() {
    // An older helper never sends the field; its messages stay valid.
    let mut wire = Wire::new(false);
    let generation = wire.connect();
    wire.send(changed(generation, State::Dropped, false, None));
    assert!(!wire.broker.dead);
    assert_eq!(wire.broker.snapshot().vpns[0].state, State::Dropped);
    assert_eq!(wire.broker.snapshot().vpns[0].failure, None);
    // A note that was never negotiated is a contract violation.
    assert!(
        wire.broker
            .receive(changed(
                generation,
                State::Dropped,
                false,
                Some(note(Step::Routes))
            ))
            .is_err()
    );
    wire.broker.request_failure_snapshot();
    let probe = wire.requests.recv().unwrap();
    assert!(
        wire.broker
            .receive(reply(
                &probe.id,
                generation,
                State::Dropped,
                Some(note(Step::Routes))
            ))
            .is_err()
    );
    // Nor before the probe at all: the startup snapshot may not carry one.
    for (failure, accepted) in [(Some(note(Step::Profile)), false), (None, true)] {
        let mut broker = Broker::new(None, Secrets::new());
        let result = broker.receive(reply(
            protocol::WAIT_CAPABILITY_SNAPSHOT_ID,
            0,
            State::Off,
            failure,
        ));
        assert_eq!(result.is_ok(), accepted);
    }
}

#[test]
fn a_rejected_attempt_restores_the_previous_note() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.send(changed(
        generation,
        State::Dropped,
        false,
        Some(note(Step::Egress)),
    ));
    wire.broker
        .dispatch(
            Command::Connect { id: "one".into() },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(wire.broker.snapshot().vpns[0].failure, None);
    let request = wire.requests.recv().unwrap();
    wire.send(Message::Failed {
        id: request.id,
        error: ErrorCode::InvalidSecret,
    });
    let view = &wire.broker.snapshot().vpns[0];
    assert_eq!(view.state, State::Dropped);
    assert_eq!(view.failure.clone().map(|f| f.step), Some(Step::Egress));
}

#[test]
fn losing_the_helper_forgets_the_capability_and_the_note() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    wire.send(changed(
        generation,
        State::Dropped,
        false,
        Some(note(Step::Tunnel)),
    ));
    wire.broker.lost(false);
    assert!(!wire.broker.failure_capable);
    assert!(wire.broker.failure_probe.is_none());
    let view = &wire.broker.connections["one"].view;
    assert_eq!(view.state, State::HelperMissing);
    assert_eq!(view.failure, None);
}

#[test]
fn a_failed_v2_probe_answer_clears_the_outstanding_probe() {
    // The helper answers a failed probe snapshot with `Failed` carrying the
    // ack ID it rewrote the probe to (or the probe ID itself): either v2
    // frame must clear the outstanding probe and drop the capability, or
    // `request_failure_snapshot` stays a no-op for the rest of the
    // connection.
    for failed_id in [
        FAILURE_NOTE_V4_ACK_SNAPSHOT_ID,
        FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V3_ACK_SNAPSHOT_ID,
        FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V2_ACK_SNAPSHOT_ID,
        FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_ACK_SNAPSHOT_ID,
        FAILURE_NOTE_PROBE_SNAPSHOT_ID,
    ] {
        let mut wire = Wire::new(true);
        assert!(wire.broker.failure_capable);
        wire.broker.request_failure_snapshot();
        let probe = wire.requests.recv().unwrap();
        assert_eq!(probe.id, FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        assert!(wire.broker.failure_probe.is_some());
        wire.broker
            .receive(Message::Failed {
                id: failed_id.into(),
                error: ErrorCode::Unavailable,
            })
            .unwrap();
        assert!(
            wire.broker.failure_probe.is_none(),
            "Failed({failed_id}) must clear the outstanding probe"
        );
        assert!(!wire.broker.failure_capable);
    }
}

#[test]
fn unrequested_sign_request_gets_unavailable_without_losing_the_helper() {
    let mut wire = Wire::new(false);
    let frame = b"{\"type\":\"sign_request\",\"id\":1,\"profile\":\"one\",\"generation\":1,\"epoch\":9,\"op\":{\"op\":\"certificate\"}}\n";
    wire.send(protocol::read_message(&mut &frame[..]).unwrap().unwrap());
    assert!(
        wire.broker.ready,
        "a refused signing request leaves the helper ready"
    );
    assert_eq!(wire.broker.secrets.loads.load(Ordering::Relaxed), 0);
    assert!(matches!(
        wire.requests.try_recv().unwrap().command,
        protocol::Command::SignReply {
            id: 1,
            generation: 1,
            epoch: 9,
            profile,
            result: protocol::SignReplyResult::Error(protocol::ErrorReply {
                error: protocol::SignReplyError::Unavailable,
            }),
        } if profile == "one"
    ));
}

/// VPT-53 [E1]/[E2] at the app: a v3-negotiated note carries the refused
/// `{address, interface}` pair to the card and the log entry, serialized
/// camelCase as `vpn.failure.conflict.address` / `.interface`. [E3]: a note
/// without a conflict keeps the exact JSON the older contract pins, and a
/// v2-only peer never receives the key.
#[test]
fn a_v3_negotiated_conflict_reaches_the_card_and_the_log_camel_case() {
    let mut wire = Wire::new(true);
    let generation = wire.connect();
    let conflict = AddressConflict {
        address: "192.0.2.2".to_owned(),
        interface: "en0".to_owned(),
    };
    wire.send(changed(
        generation,
        State::Dropped,
        false,
        Some(FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(conflict.clone()),
        }),
    ));
    assert!(
        !wire.broker.dead,
        "a negotiated conflict is a valid message"
    );
    let snapshot = wire.broker.snapshot();
    let view = &snapshot.vpns[0];
    assert_eq!(
        view.failure,
        Some(FailureView {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(crate::model::AddressConflictView {
                address: "192.0.2.2".to_owned(),
                interface: "en0".to_owned(),
            }),
        })
    );
    let json = serde_json::to_value(&snapshot).unwrap();
    let ui = serde_json::json!({
        "code": "backend_failure",
        "step": "tunnel",
        "conflict": {"address": "192.0.2.2", "interface": "en0"}
    });
    assert_eq!(json["vpns"][0]["failure"], ui);
    let log = json["vpns"][0]["log"].as_array().unwrap();
    assert_eq!(log.last().unwrap()["failure"], ui);

    // [E3]: a v2-only helper never sees the key; its notes stay the exact
    // JSON the older contract pins.
    let mut wire = Wire::v2_only();
    let generation = wire.connect();
    wire.send(changed(
        generation,
        State::Dropped,
        false,
        Some(note(Step::Routes)),
    ));
    assert!(!wire.broker.dead);
    let json = serde_json::to_value(wire.broker.snapshot()).unwrap();
    assert_eq!(
        json["vpns"][0]["failure"],
        serde_json::json!({"code":"backend_failure","step":"routes"})
    );
}
