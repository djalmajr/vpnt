//! The VPNs that an update turned off come back through the broker: what it
//! waits for, and what it says about one that stays off.
use super::*;
use crate::{
    helper::{admin_client::Admin, protocol::Step},
    install::client::Operation,
    localization::Locale,
    model::Profile,
    notifications::{Notice, Notifier},
};
use protocol::ErrorCode;
use std::{
    process::Command as Process,
    sync::{
        Mutex,
        mpsc::{self, Receiver, SyncSender},
    },
};

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);
impl Sink for Lines {
    fn record(&mut self, line: String) {
        self.0.lock().unwrap().push(line);
    }
}

#[derive(Clone, Default)]
struct Notices(Arc<Mutex<Vec<Notice>>>);
impl Notifier for Notices {
    fn send(&mut self, notice: Notice) {
        self.0.lock().unwrap().push(notice);
    }
}

fn profile(id: &str) -> Profile {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": format!("Name of {id}"), "kind": "ssl",
        "gateway": "vpn.example.test", "username": "fixture", "networks": [],
        "port": 443, "certificate": "", "probeHost": "192.0.2.1", "probePort": 8443,
        "probeMethod": "tcp"
    }))
    .unwrap()
}

/// A broker whose helper knows `site`, always off.
struct Desk {
    broker: Broker<Secrets>,
    requests: Receiver<protocol::Request>,
    helper: SyncSender<Message>,
    lines: Lines,
    notices: Notices,
}

impl Desk {
    fn new(secrets: Secrets, build: impl FnOnce(Client, Secrets) -> Broker<Secrets>) -> Self {
        let (request, requests) = mpsc::sync_channel(64);
        let (helper, messages) = mpsc::sync_channel(64);
        let mut broker = build(Client::fixture_channels(request, messages), secrets);
        let (lines, notices) = (Lines::default(), Notices::default());
        broker.diagnostic_output = Box::new(lines.clone());
        let mut desk = Self {
            broker: broker.with_notifier(Box::new(notices.clone())),
            requests,
            helper,
            lines,
            notices,
        };
        // Only the first question is answered: the two that follow it wait.
        let first = desk.requests.recv().unwrap();
        desk.describe(first.id);
        desk.broker.poll();
        assert!(desk.broker.ready);
        desk
    }

    fn plain(secrets: Secrets) -> Self {
        Self::new(secrets, |client, secrets| {
            Broker::new(Some(client), secrets)
        })
    }

    fn describe(&self, id: String) {
        let site = protocol::TunnelStatus {
            id: "site".into(),
            generation: 0,
            state: State::Off,
            failures: 0,
            cleaning: false,
            failure: None,
        };
        let message = Message::Snapshot {
            id,
            protocol_version: protocol::VERSION,
            version: env!("CARGO_PKG_VERSION").into(),
            build: None,
            profiles: vec![profile("site")],
            connections: vec![site],
        };
        self.helper.send(message).unwrap();
    }

    /// Answers every question about the profiles; gives the connects.
    fn pump(&mut self) -> usize {
        let mut connects = 0;
        while let Ok(request) = self.requests.try_recv() {
            match request.command {
                protocol::Command::Snapshot {} => self.describe(match request.id.as_str() {
                    protocol::CLEANUP_PROBE_SNAPSHOT_ID => protocol::CLEANUP_ACK_SNAPSHOT_ID.into(),
                    protocol::FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID => {
                        protocol::FAILURE_NOTE_V3_ACK_SNAPSHOT_ID.into()
                    }
                    id => id.to_owned(),
                }),
                protocol::Command::Connect { .. } => connects += 1,
                _ => {}
            }
        }
        self.broker.poll();
        connects
    }

    /// One turn of the actor without a request.
    fn turn(&mut self) {
        self.broker.poll();
        self.broker.connect_returning();
        self.broker.perform_automatic(|| true);
    }

    fn owes_site(&self) -> bool {
        self.broker.returning.contains("site")
    }
}

fn sleeping() -> Process {
    let mut command = Process::new("/bin/sleep");
    command.arg("60");
    command
}

fn site() -> Vec<String> {
    vec!["site".into()]
}

#[test]
fn a_vpn_that_the_app_cannot_turn_on_again_is_announced_once() {
    let denied = (State::Dropped, Some(ErrorCode::PermissionDenied));
    let unavailable = (State::Dropped, Some(ErrorCode::Unavailable));
    let missing = (State::MissingSecret, None);
    for (refusal, (state, code), error) in [
        (SecretError::Denied, denied, "secret_denied"),
        (SecretError::Unavailable, unavailable, "backend_unavailable"),
        (SecretError::InvalidData, unavailable, "backend_unavailable"),
        (SecretError::Missing, missing, "missing_secret"),
    ] {
        for notify in [true, false] {
            let mut desk = Desk::plain(Secrets::failing(refusal));
            desk.broker.preferences.notify = notify;
            desk.broker.come_back(site());
            for _ in 0..5 {
                desk.turn();
            }
            // The questions of the start are answered only now, with `off`.
            assert_eq!(desk.pump(), 0);
            // It is not tried again, not even when the keychain answers.
            desk.broker.secrets.fail = None;
            for _ in 0..5 {
                desk.turn();
            }
            assert_eq!(desk.pump(), 0, "{refusal:?}");

            let view = &desk.broker.connections["site"].view;
            assert_eq!(view.state, state, "{refusal:?}");
            let failure = view.failure.clone().map(|note| (note.code, note.step));
            assert_eq!(failure, code.map(|code| (code, Step::Profile)));
            let line =
                format!("vpnt: broker: command=connect event=not_returned id=site error={error}");
            let lines = desk.lines.0.lock().unwrap();
            assert_eq!(lines.iter().filter(|found| **found == line).count(), 1);
            assert!(!lines.concat().contains("Name of"), "{lines:?}");
            let notices = desk.notices.0.lock().unwrap();
            let sent: Vec<_> = notices.iter().map(|notice| notice.id.as_str()).collect();
            let expected: &[&str] = if notify {
                &["site-0-drop-gave-up"]
            } else {
                &[]
            };
            assert_eq!(sent, expected);
            assert!(notices.iter().all(|n| n.body.contains("Name of site")));
        }
    }
}

#[test]
fn a_vpn_that_comes_back_is_not_announced() {
    let mut desk = Desk::plain(Secrets::new());
    desk.broker.come_back(site());
    for _ in 0..5 {
        desk.turn();
    }
    assert_eq!(desk.pump(), 1);
    assert_eq!(
        desk.broker.connections["site"].view.state,
        State::Connecting
    );
    assert!(desk.notices.0.lock().unwrap().is_empty());
    let lines = desk.lines.0.lock().unwrap();
    assert!(!lines.concat().contains("not_returned"), "{lines:?}");
}

#[test]
fn a_loss_right_before_the_connect_keeps_the_vpn_in_the_list() {
    let mut desk = Desk::plain(Secrets::new());
    desk.broker.come_back(site());
    // The broker reads it only when it is about to connect.
    let error = ErrorCode::Unavailable;
    desk.helper.send(Message::Fatal { error }).unwrap();
    desk.broker.connect_returning();
    assert!(!desk.broker.ready);
    assert!(desk.owes_site());
    let lines = desk.lines.0.lock().unwrap();
    assert!(!lines.concat().contains("not_returned"), "{lines:?}");
}

#[test]
fn a_vpn_waits_for_the_enrollment_of_the_component() {
    let mut desk = Desk::new(Secrets::new(), |client, secrets| {
        Broker::component_fixture(
            client,
            secrets,
            |kind, id, locale, expires| Operation::fixture(kind, sleeping(), id, locale, expires),
            || Err(Error::Missing),
        )
    });
    desk.broker.component.probe_refused();
    let expires = Instant::now() + Duration::from_secs(50);
    let enroll = Command::EnrollHelper {};
    desk.broker
        .begin_component(enroll, Locale::EnUs, expires)
        .unwrap();
    desk.broker.come_back(site());
    // Its turn comes before the operation takes the helper away. No poll in
    // between: the operation goes on by itself.
    desk.broker.connect_returning();
    assert!(desk.broker.ready && desk.broker.component.busy());
    assert!(desk.owes_site());
    assert_eq!(desk.broker.connections["site"].view.state, State::Off);

    // The enrollment is over.
    desk.broker.component = component::Flow::new();
    for _ in 0..5 {
        desk.turn();
    }
    assert_eq!(desk.pump(), 1);
    assert!(!desk.owes_site());
}

#[test]
fn a_vpn_waits_until_its_profile_is_saved() {
    let mut desk = Desk::new(Secrets::new(), |client, secrets| {
        Broker::administrative_fixture(client, secrets, |request, locale, expires| {
            Admin::fixture(sleeping(), request, locale, expires)
        })
    });
    desk.broker.come_back(site());
    let save = Command::SaveProfile {
        profile: profile("site"),
        ovpn_config: None,
    };
    let expires = Instant::now() + Duration::from_secs(50);
    desk.broker.interrupt_automatic(&save);
    desk.broker
        .begin_admin(save, Locale::EnUs, expires)
        .unwrap();
    for _ in 0..5 {
        desk.turn();
    }
    assert!(desk.broker.editing("site"));
    assert_eq!(desk.pump(), 0);
    assert!(desk.owes_site());
    assert_eq!(desk.broker.connections["site"].view.state, State::Off);

    // The administrator ended.
    desk.broker.administration = admin::Flow::new();
    for _ in 0..5 {
        desk.turn();
    }
    assert_eq!(desk.pump(), 1);
    assert!(!desk.owes_site());
}
