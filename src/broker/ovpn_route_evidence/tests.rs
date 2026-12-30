//! The broker side of the Linux OpenVPN route evidence: probe negotiation,
//! request correlation, invalidation and the snapshot the Log form reads.
use super::*;
use crate::{
    bridge::Command,
    helper::protocol::{self, ErrorCode, Message, RouteConfiguration, RouteCoverage, TunnelStatus},
    model::Profile,
    secrets::{Credentials, SecretError},
    session::ConnectionState as State,
};
use serde_json::json;
use std::{
    net::Ipv4Addr,
    sync::mpsc::{Receiver, SyncSender, sync_channel},
};

struct Secrets;
impl SecretStore for Secrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        Ok(Credentials {
            password: "fictional-client-secret".into(),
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

fn ovpn(id: &str) -> Profile {
    serde_json::from_value(json!({
        "id": id, "name": id, "kind": "ovpn", "gateway": "vpn.example.test",
        "username": "", "networks": [], "port": 1194, "certificate": "",
        "probeHost": "192.0.2.1", "probePort": 8443, "probeMethod": "tcp",
        "ovpn": {"module": "/fixture/token.so", "certificateId": "01ab", "tls": "pkcs1_only"}
    }))
    .unwrap()
}

fn ssl(id: &str) -> Profile {
    serde_json::from_value(json!({
        "id": id, "name": id, "kind": "ssl", "gateway": "vpn.example.test",
        "username": "fictional", "networks": [], "port": 443, "certificate": "",
        "probeHost": "192.0.2.1", "probePort": 8443, "probeMethod": "tcp"
    }))
    .unwrap()
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

fn reply(id: &str, profiles: &[Profile], statuses: &[(u64, State)]) -> Message {
    Message::Snapshot {
        id: id.into(),
        protocol_version: protocol::VERSION,
        version: crate::identifiers::COMPONENT_VERSION.into(),
        build: None,
        profiles: profiles.to_vec(),
        connections: profiles
            .iter()
            .zip(statuses)
            .map(|(profile, (generation, state))| TunnelStatus {
                id: profile.id.clone(),
                generation: *generation,
                state: *state,
                failures: 0,
                cleaning: false,
                failure: None,
            })
            .collect(),
    }
}

fn changed(id: &str, generation: u64, state: State) -> Message {
    Message::Changed {
        profile_id: id.into(),
        generation,
        state,
        failures: 0,
        cleaning: false,
        failure: None,
        test: None,
    }
}

/// What the fixture answers to the optional third probe.
#[derive(Clone, Copy)]
enum RouteAnswer {
    Ack,
    Echo,
    Failed,
}

struct Wire {
    broker: Broker<Secrets>,
    requests: Receiver<Request>,
    replies: SyncSender<Message>,
}

impl Wire {
    fn new(profiles: Vec<Profile>, answer: RouteAnswer) -> Self {
        let (send_request, requests) = sync_channel(64);
        let (replies, receive) = sync_channel(64);
        let mut broker = Broker::new(
            Some(Client::fixture_channels(send_request, receive)),
            Secrets,
        );
        let initial = requests.try_recv().unwrap();
        assert_eq!(initial.id, protocol::WAIT_CAPABILITY_SNAPSHOT_ID);
        let idle: Vec<_> = profiles.iter().map(|_| (0, State::Off)).collect();
        replies.send(reply(&initial.id, &profiles, &idle)).unwrap();
        broker.poll();
        // The three probes keep their order: cleanup, failure note, and the
        // optional route evidence last.
        let cleanup = requests.try_recv().unwrap();
        assert_eq!(cleanup.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let notes = requests.try_recv().unwrap();
        assert_eq!(notes.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        let route = requests.try_recv().unwrap();
        assert_eq!(route.id, protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID);
        assert!(matches!(route.command, protocol::Command::Snapshot {}));
        replies
            .send(reply(protocol::CLEANUP_ACK_SNAPSHOT_ID, &profiles, &idle))
            .unwrap();
        // The failure-note v4 probe is acked like a current helper: echoing
        // it would queue the broker's v2 fallback ahead of later requests.
        replies
            .send(reply(
                protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID,
                &profiles,
                &idle,
            ))
            .unwrap();
        match answer {
            RouteAnswer::Ack => replies
                .send(reply(
                    protocol::OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID,
                    &profiles,
                    &idle,
                ))
                .unwrap(),
            RouteAnswer::Echo => replies
                .send(reply(
                    protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID,
                    &profiles,
                    &idle,
                ))
                .unwrap(),
            RouteAnswer::Failed => replies
                .send(Message::Failed {
                    id: route.id,
                    error: ErrorCode::Unavailable,
                })
                .unwrap(),
        }
        broker.poll();
        assert!(broker.ready);
        assert!(broker.route_evidence_probe.is_none());
        Self {
            broker,
            requests,
            replies,
        }
    }

    fn current_reply(&self, id: &str) -> Message {
        let profiles: Vec<_> = self
            .broker
            .connections
            .values()
            .map(|c| c.view.profile.clone())
            .collect();
        let statuses: Vec<_> = self
            .broker
            .connections
            .values()
            .map(|c| (c.generation, c.view.state))
            .collect();
        reply(id, &profiles, &statuses)
    }

    /// Connect through the typed command and accept the attempt.
    fn connect(&mut self, id: &str) -> u64 {
        self.broker
            .dispatch(
                Command::Connect { id: id.into() },
                Instant::now() + Duration::from_secs(10),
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
            .send(changed(id, generation, State::Connecting))
            .unwrap();
        self.broker.poll();
        self.replies
            .send(changed(id, generation, State::Connected))
            .unwrap();
        self.broker.poll();
        generation
    }

    fn inspect(&mut self, id: &str, destination: &str) -> Result<Snapshot, &'static str> {
        self.broker.dispatch(
            Command::InspectOvpnRoute {
                id: id.into(),
                destination: destination.into(),
            },
            deadline(),
        )
    }

    /// The evidence request the broker sent: id, profile, generation, IPv4.
    fn sent(&mut self) -> (String, String, u64, Ipv4Addr) {
        let request = self.requests.recv().unwrap();
        assert!(
            request.id.starts_with(REQUEST_PREFIX),
            "unexpected request id {}",
            request.id
        );
        let protocol::Command::OvpnRouteEvidence {
            profile,
            generation,
            destination,
        } = request.command
        else {
            panic!("route evidence expected");
        };
        (request.id, profile, generation, destination)
    }

    #[allow(clippy::too_many_arguments)]
    fn answer(
        &mut self,
        id: &str,
        profile: &str,
        generation: u64,
        destination: &str,
        interface: Option<&str>,
        coverage: RouteCoverage,
        configuration: RouteConfiguration,
    ) {
        self.replies
            .send(Message::OvpnRouteEvidence {
                id: id.into(),
                profile: profile.into(),
                generation,
                destination: destination.parse().unwrap(),
                interface: interface.map(str::to_owned),
                coverage,
                configuration,
            })
            .unwrap();
        self.broker.poll();
    }

    fn snapshot(&mut self) -> serde_json::Value {
        serde_json::to_value(self.broker.snapshot()).unwrap()
    }

    fn diagnostic(&mut self) -> serde_json::Value {
        self.snapshot()["ovpnRouteDiagnostic"].clone()
    }
}

/// The default fixture: a capable helper and OpenVPN/SSL profiles, all Off.
fn capable() -> Wire {
    Wire::new(vec![ovpn("one"), ovpn("two"), ssl("ssl")], RouteAnswer::Ack)
}

/// Connect the first profile to give it a nonzero generation.
fn connected() -> Wire {
    let mut wire = capable();
    wire.connect("one");
    wire
}

#[test]
fn the_route_probe_follows_the_existing_two_and_only_an_ack_announces_it() {
    // `Wire::new` asserts the order cleanup, failure note, route evidence.
    let mut wire = capable();
    assert!(wire.broker.route_evidence_capable);
    assert_eq!(wire.snapshot()["ovpnRouteDiagnosticsAvailable"], true);
    // The ack alone enables the capability, with the OpenVPN profile still
    // Off at generation zero...
    let reply = wire.inspect("one", "192.0.2.50").unwrap();
    let json = serde_json::to_value(&reply).unwrap();
    assert_eq!(json["ovpnRouteDiagnostic"]["status"], "unavailable");
    // ...and no query reaches the pipe for it.
    assert!(wire.requests.try_recv().is_err());

    // A legacy helper echoes the probe id: no capability.
    let mut legacy = Wire::new(vec![ovpn("one")], RouteAnswer::Echo);
    assert!(!legacy.broker.route_evidence_capable);
    assert!(
        legacy
            .snapshot()
            .get("ovpnRouteDiagnosticsAvailable")
            .is_none()
    );

    // A failure is not an ack either, and a late ack announces nothing.
    let mut failed = Wire::new(vec![ovpn("one")], RouteAnswer::Failed);
    assert!(!failed.broker.route_evidence_capable);
    failed
        .replies
        .send(failed.current_reply(protocol::OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID))
        .unwrap();
    failed.broker.poll();
    assert!(!failed.broker.route_evidence_capable);
    assert!(failed.broker.ready);
    assert!(!failed.broker.dead);
    assert!(
        failed
            .snapshot()
            .get("ovpnRouteDiagnosticsAvailable")
            .is_none()
    );
}

#[test]
fn a_full_pipe_refuses_the_optional_probe_without_ending_the_channel() {
    let profiles = vec![ovpn("one")];
    // Three slots hold the initial snapshot plus cleanup and failure note:
    // the optional route probe is the one that does not fit.
    let (send_request, requests) = sync_channel(3);
    let (replies, receive) = sync_channel(8);
    let mut broker = Broker::new(
        Some(Client::fixture_channels(send_request, receive)),
        Secrets,
    );
    // The initial request stays queued, occupying the first slot.
    replies
        .send(reply(
            protocol::WAIT_CAPABILITY_SNAPSHOT_ID,
            &profiles,
            &[(0, State::Off)],
        ))
        .unwrap();
    broker.poll();
    let initial = requests.try_recv().unwrap();
    assert_eq!(initial.id, protocol::WAIT_CAPABILITY_SNAPSHOT_ID);
    let cleanup = requests.try_recv().unwrap();
    assert_eq!(cleanup.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
    let notes = requests.try_recv().unwrap();
    assert_eq!(notes.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
    // The pipe was full for the optional probe: no request, no error.
    assert!(requests.try_recv().is_err());
    assert!(broker.route_evidence_probe.is_none());
    assert!(broker.ready);
    assert!(!broker.dead);
    // The existing probes are still answered on the same channel and the
    // session survives.
    replies
        .send(reply(
            protocol::CLEANUP_ACK_SNAPSHOT_ID,
            &profiles,
            &[(0, State::Off)],
        ))
        .unwrap();
    replies
        .send(reply(
            protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID,
            &profiles,
            &[(0, State::Off)],
        ))
        .unwrap();
    broker.poll();
    assert!(broker.ready);
    assert!(!broker.dead);
    assert_eq!(broker.snapshot().vpns.len(), 1);
}

#[test]
fn losing_the_pipe_concludes_pending_evidence_and_forgets_the_capability() {
    let mut wire = connected();
    wire.inspect("one", "192.0.2.50").unwrap();
    wire.sent();
    wire.broker.lost(false);
    assert!(!wire.broker.route_evidence_capable);
    assert!(wire.broker.route_evidence_probe.is_none());
    let snapshot = wire.snapshot();
    assert_eq!(snapshot["ovpnRouteDiagnostic"]["status"], "unavailable");
    assert!(snapshot.get("ovpnRouteDiagnosticsAvailable").is_none());
}

#[test]
fn a_correlated_answer_serializes_the_ui_contract() {
    let mut wire = connected();
    let generation = wire.broker.connections["one"].generation;
    let reply = wire.inspect("one", "192.0.2.50").unwrap();
    let pending = serde_json::to_value(&reply).unwrap();
    assert_eq!(pending["ovpnRouteDiagnostic"]["status"], "pending");
    assert!(pending["ovpnRouteDiagnostic"].get("coverage").is_none());
    let (id, profile, sent_generation, destination) = wire.sent();
    assert_eq!(profile, "one");
    assert_eq!(sent_generation, generation);
    assert_eq!(destination, "192.0.2.50".parse::<Ipv4Addr>().unwrap());

    wire.answer(
        &id,
        "one",
        sent_generation,
        "192.0.2.50",
        Some("vpnt3"),
        RouteCoverage::NotCovered,
        RouteConfiguration::Applied,
    );
    assert_eq!(
        wire.diagnostic(),
        json!({
            "profileId": "one",
            "destination": "192.0.2.50",
            "status": "ready",
            "interface": "vpnt3",
            "coverage": "not_covered",
            "configuration": "applied",
        })
    );

    // A missing or non-protocol interface is dropped, never echoed.
    for interface in [None, Some("../../private/token")] {
        wire.inspect("one", "192.0.2.50").unwrap();
        let (id, _, sent_generation, _) = wire.sent();
        wire.answer(
            &id,
            "one",
            sent_generation,
            "192.0.2.50",
            interface,
            RouteCoverage::Unknown,
            RouteConfiguration::Unknown,
        );
        let ready = wire.diagnostic();
        assert_eq!(ready["status"], "ready");
        assert!(ready.get("interface").is_none(), "{interface:?}");
    }
}

#[test]
fn answers_of_another_id_profile_generation_or_destination_are_ignored() {
    let mut wire = connected();
    let generation = wire.broker.connections["one"].generation;
    wire.inspect("one", "192.0.2.50").unwrap();
    let (id, _, _, _) = wire.sent();
    let cases = [
        ("ovpn-route-evidence-999", "one", generation, "192.0.2.50"),
        (id.as_str(), "two", 0, "192.0.2.50"),
        (id.as_str(), "one", generation + 1, "192.0.2.50"),
        (id.as_str(), "one", generation, "198.51.100.7"),
    ];
    for (case_id, profile, case_generation, destination) in cases {
        wire.answer(
            case_id,
            profile,
            case_generation,
            destination,
            Some("vpnt3"),
            RouteCoverage::Covered,
            RouteConfiguration::Applied,
        );
        assert_eq!(
            wire.diagnostic()["status"],
            "pending",
            "{case_id} {profile} {case_generation} {destination}"
        );
        assert!(wire.broker.ready);
        assert!(!wire.broker.dead);
    }
    wire.answer(
        &id,
        "one",
        generation,
        "192.0.2.50",
        Some("vpnt3"),
        RouteCoverage::Covered,
        RouteConfiguration::Applied,
    );
    assert_eq!(wire.diagnostic()["status"], "ready");
}

#[test]
fn a_second_query_to_the_same_destination_replaces_the_ready_slot() {
    let mut wire = connected();
    let generation = wire.broker.connections["one"].generation;
    wire.inspect("one", "192.0.2.50").unwrap();
    let (first, _, _, _) = wire.sent();
    wire.answer(
        &first,
        "one",
        generation,
        "192.0.2.50",
        Some("vpnt3"),
        RouteCoverage::Covered,
        RouteConfiguration::Applied,
    );
    assert_eq!(wire.diagnostic()["status"], "ready");

    // The successful reply of the second query to the same IPv4 already
    // carries the new slot: the first ready answer is never presented while
    // the second answer is held.
    let reply = wire.inspect("one", "192.0.2.50").unwrap();
    let json = serde_json::to_value(&reply).unwrap();
    assert_eq!(json["ovpnRouteDiagnostic"]["status"], "pending");
    assert!(json["ovpnRouteDiagnostic"].get("coverage").is_none());
    let (second, _, _, _) = wire.sent();
    assert_ne!(first, second);
    // The held answer of the superseded query changes nothing.
    wire.answer(
        &first,
        "one",
        generation,
        "192.0.2.50",
        Some("vpnt3"),
        RouteCoverage::NotCovered,
        RouteConfiguration::Withdrawn,
    );
    assert_eq!(wire.diagnostic()["status"], "pending");
    wire.answer(
        &second,
        "one",
        generation,
        "192.0.2.50",
        Some("vpnt4"),
        RouteCoverage::Covered,
        RouteConfiguration::Applied,
    );
    assert_eq!(wire.diagnostic()["status"], "ready");
    assert_eq!(wire.diagnostic()["interface"], "vpnt4");
}

#[test]
fn invalid_destinations_are_bounded_and_never_reach_the_pipe() {
    let mut wire = connected();
    for bad in [
        "not-an-ip",
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "",
    ] {
        let reply = wire.inspect("one", bad).unwrap();
        let json = serde_json::to_value(&reply).unwrap();
        let diagnostic = &json["ovpnRouteDiagnostic"];
        assert_eq!(diagnostic["status"], "unavailable", "{bad}");
        assert_eq!(diagnostic["destination"], bad.trim(), "{bad}");
        for key in ["interface", "coverage", "configuration"] {
            assert!(diagnostic.get(key).is_none(), "{bad}: {key}");
        }
    }
    assert!(wire.requests.try_recv().is_err());

    // Longer than the longest IPv4 literal: refused, never echoed.
    let long = "1".repeat(2000);
    assert_eq!(wire.inspect("one", &long).err(), Some("invalid_request"));
    assert!(!wire.snapshot().to_string().contains(&long));
    assert!(wire.requests.try_recv().is_err());
}

#[test]
fn a_disconnected_profile_concludes_without_a_pipe_query() {
    // The capability is negotiated with every profile Off at generation zero.
    let mut wire = capable();
    assert_eq!(wire.broker.connections["one"].generation, 0);
    let reply = wire.inspect("one", "192.0.2.50").unwrap();
    let json = serde_json::to_value(&reply).unwrap();
    assert_eq!(json["ovpnRouteDiagnostic"]["status"], "unavailable");
    assert!(wire.requests.try_recv().is_err());
}

#[test]
fn uncapable_wrong_kind_and_unknown_profile_are_refused() {
    let mut wire = Wire::new(vec![ovpn("one"), ssl("ssl")], RouteAnswer::Echo);
    assert_eq!(wire.inspect("one", "192.0.2.50").err(), Some("unavailable"));
    let mut wire = capable();
    assert_eq!(wire.inspect("ssl", "192.0.2.50").err(), Some("unsupported"));
    assert_eq!(
        wire.inspect("absent", "192.0.2.50").err(),
        Some("not_found")
    );
}

#[test]
fn a_correlated_failure_concludes_without_data() {
    let mut wire = connected();
    wire.inspect("one", "192.0.2.50").unwrap();
    let (id, ..) = wire.sent();
    wire.replies
        .send(Message::Failed {
            id: id.clone(),
            error: ErrorCode::Unavailable,
        })
        .unwrap();
    wire.broker.poll();
    let diagnostic = wire.diagnostic();
    assert_eq!(diagnostic["status"], "unavailable");
    assert!(diagnostic.get("coverage").is_none());

    // An unrelated failure is not ours: the next query stays pending.
    wire.inspect("one", "192.0.2.50").unwrap();
    wire.sent();
    wire.replies
        .send(Message::Failed {
            id: "operation-1".into(),
            error: ErrorCode::ProfileBusy,
        })
        .unwrap();
    wire.broker.poll();
    assert_eq!(wire.diagnostic()["status"], "pending");
    assert!(wire.broker.ready);
}

#[test]
fn an_expired_query_concludes_without_data_and_its_late_answer_is_ignored() {
    let mut wire = connected();
    let generation = wire.broker.connections["one"].generation;
    wire.inspect("one", "192.0.2.50").unwrap();
    let (id, _, _, _) = wire.sent();
    // A controlled instant: no sleep, just a `now` past the 2 s budget.
    wire.broker
        .reconcile_route_evidence(Instant::now() + Duration::from_secs(3));
    let diagnostic = wire.diagnostic();
    assert_eq!(diagnostic["status"], "unavailable");
    assert!(diagnostic.get("coverage").is_none());
    wire.answer(
        &id,
        "one",
        generation,
        "192.0.2.50",
        Some("vpnt3"),
        RouteCoverage::Covered,
        RouteConfiguration::Applied,
    );
    let diagnostic = wire.diagnostic();
    assert_eq!(diagnostic["status"], "unavailable");
    assert!(diagnostic.get("interface").is_none());
}

#[test]
fn a_state_transition_a_new_generation_or_a_new_pipe_invalidates_the_answer() {
    let mut wire = connected();
    let generation = wire.broker.connections["one"].generation;
    let ready = |wire: &mut Wire| {
        wire.inspect("one", "192.0.2.50").unwrap();
        let (id, _, sent_generation, _) = wire.sent();
        wire.answer(
            &id,
            "one",
            sent_generation,
            "192.0.2.50",
            Some("vpnt3"),
            RouteCoverage::Covered,
            RouteConfiguration::Applied,
        );
        assert_eq!(wire.diagnostic()["status"], "ready");
    };

    // A reconnect at the same generation is still a relevant transition.
    ready(&mut wire);
    wire.replies
        .send(changed("one", generation, State::Reconnecting))
        .unwrap();
    wire.broker.poll();
    assert_eq!(wire.diagnostic()["status"], "unavailable");

    // A new generation from the typed reconnect command.
    ready(&mut wire);
    wire.broker
        .dispatch(Command::Reconnect { id: "one".into() }, deadline())
        .unwrap();
    assert_eq!(wire.diagnostic()["status"], "unavailable");
    let reconnect = wire.requests.recv().unwrap();
    assert!(matches!(
        reconnect.command,
        protocol::Command::Connect { .. }
    ));

    // A new pipe epoch.
    ready(&mut wire);
    wire.broker.epoch += 1;
    wire.broker.reconcile_route_evidence(Instant::now());
    assert_eq!(wire.diagnostic()["status"], "unavailable");

    // A removed profile.
    ready(&mut wire);
    wire.broker.connections.remove("one");
    wire.broker.reconcile_route_evidence(Instant::now());
    assert_eq!(wire.diagnostic()["status"], "unavailable");
}
