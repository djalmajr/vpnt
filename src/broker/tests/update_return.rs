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
    /// What the helper knows about it.
    generation: u64,
    state: State,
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
            generation: 0,
            state: State::Off,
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
            generation: self.generation,
            state: self.state,
            failures: 0,
            cleaning: false,
            failure: None,
        };
        let message = Message::Snapshot {
            id,
            protocol_version: protocol::VERSION,
            version: crate::identifiers::COMPONENT_VERSION.into(),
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
                    protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID => {
                        protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID.into()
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

    /// The helper refuses the connect that waits for its answer.
    fn refuse(&mut self, error: ErrorCode) {
        let id = loop {
            let request = self.requests.try_recv().expect("a connect");
            if let protocol::Command::Connect { .. } = request.command {
                break request.id;
            }
        };
        self.helper.send(Message::Failed { id, error }).unwrap();
        self.broker.poll();
    }

    /// The helper says again what it knows about every profile.
    fn ask_again(&mut self) {
        self.broker.cleanup_probe = None;
        self.broker.request_cleanup_snapshot(true);
        assert_eq!(self.pump(), 0);
    }

    fn note(&self) -> (State, Option<(ErrorCode, Step)>) {
        let view = &self.broker.connections["site"].view;
        let failure = view.failure.as_ref().map(|note| (note.code, note.step));
        (view.state, failure)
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

/// The helper answers `Failed` before it accepts the connect, so its own state
/// stays as it was: off.
#[test]
fn a_vpn_that_the_helper_refuses_says_why() {
    for error in [ErrorCode::ProfileBusy, ErrorCode::PermissionDenied] {
        let mut desk = Desk::plain(Secrets::new());
        desk.broker.preferences.notify = true;
        desk.broker.come_back(site());
        desk.turn();
        desk.refuse(error);
        for _ in 0..5 {
            desk.turn();
            assert_eq!(desk.pump(), 0, "it was tried again after {error:?}");
        }
        let expected = (State::Dropped, Some((error, Step::Runtime)));
        assert_eq!(desk.note(), expected);
        let line =
            format!("vpnt: broker: command=connect event=not_returned id=site error={error:?}");
        let lines = desk.lines.0.lock().unwrap();
        assert_eq!(lines.iter().filter(|found| **found == line).count(), 1);
        assert_eq!(desk.notices.0.lock().unwrap().len(), 1);
    }
}

/// The helper refuses with `profile_busy` while a cleanup of the VPN is not
/// confirmed. The broker asks for the state then, and the answer has to be
/// seen: without it the VPN would count as proved off.
#[test]
fn a_cleanup_that_the_helper_still_has_is_shown_after_its_refusal() {
    let busy = (ErrorCode::ProfileBusy, Step::Runtime);
    for (state, note) in [(State::CleanupUnconfirmed, None), (State::Off, Some(busy))] {
        let mut desk = Desk::plain(Secrets::new());
        // The questions of the start tell what this helper can answer.
        desk.pump();
        assert!(desk.broker.cleanup_capable);
        desk.broker.come_back(site());
        desk.turn();
        desk.state = state;
        desk.refuse(ErrorCode::ProfileBusy);
        assert_eq!(desk.note(), (State::Dropped, Some(busy)));
        assert_eq!(desk.pump(), 0);
        let shown = if note.is_some() {
            State::Dropped
        } else {
            state
        };
        assert_eq!(desk.note(), (shown, note));
        let pending = desk.broker.pending_teardowns();
        assert_eq!(pending.is_empty(), state == State::Off);
    }
}

/// A stored password that the VPN client would cut has a code of its own.
#[test]
fn a_saved_secret_that_is_not_valid_says_so() {
    let mut desk = Desk::plain(Secrets {
        password: "x".repeat(300),
        ..Secrets::new()
    });
    desk.broker.come_back(site());
    desk.turn();
    assert_eq!(desk.pump(), 0);
    let expected = Some((ErrorCode::InvalidSecret, Step::Profile));
    assert_eq!(desk.note(), (State::Dropped, expected));
}

/// What the helper says while the keychain asks is newer than the refusal.
#[test]
fn a_refusal_is_not_written_over_what_the_helper_just_said() {
    for (state, cleaning) in [
        (State::Connected, false),
        (State::Disconnecting, false),
        (State::CleanupUnconfirmed, false),
        (State::Dropped, true),
    ] {
        let mut desk = Desk::plain(Secrets::failing(SecretError::Denied));
        desk.broker.preferences.notify = true;
        let helper = desk.helper.clone();
        desk.broker.secrets.meanwhile = Some(Arc::new(move || {
            let news = Message::Changed {
                profile_id: "site".into(),
                generation: 0,
                state,
                failures: 0,
                cleaning,
                failure: None,
                test: None,
            };
            helper.send(news).unwrap();
        }));
        desk.broker.come_back(site());
        for _ in 0..5 {
            desk.turn();
        }
        assert_eq!(desk.note(), (state, None), "{state:?}");
        let view = &desk.broker.connections["site"].view;
        assert_eq!(view.cleaning, cleaning, "{state:?}");
        assert!(desk.notices.0.lock().unwrap().is_empty(), "{state:?}");
    }
}

#[test]
fn the_notice_is_not_sent_after_the_notices_were_turned_off() {
    for notify in [true, false] {
        let mut desk = Desk::plain(Secrets::failing(SecretError::Denied));
        desk.broker.preferences.notify = true;
        desk.broker.come_back(site());
        desk.broker.connect_returning();
        desk.broker.preferences.notify = notify;
        desk.broker.perform_automatic(|| true);
        let sent = desk.notices.0.lock().unwrap().len();
        assert_eq!(sent, usize::from(notify));
    }
}

/// Each refusal is an entry of its own in the log, also when the card already
/// said that the VPN had dropped.
#[test]
fn a_vpn_that_had_dropped_gets_a_new_entry_in_its_log() {
    let mut desk = Desk::plain(Secrets::failing(SecretError::Denied));
    for _ in 0..2 {
        desk.broker.come_back(site());
        desk.turn();
    }
    let log = &desk.broker.connections["site"].view.log;
    let states: Vec<_> = log.iter().map(|entry| entry.state).collect();
    assert_eq!(states, [State::Dropped, State::Off, State::Dropped]);
}

/// The control: the person sees the answer of a connect of their own, and the
/// card goes back to what it was.
#[test]
fn a_connect_of_the_person_that_the_helper_refuses_leaves_no_note() {
    let mut desk = Desk::plain(Secrets::new());
    desk.broker.preferences.notify = true;
    let connect = Command::Connect { id: "site".into() };
    let expires = Instant::now() + Duration::from_secs(119);
    desk.broker.dispatch(connect, expires).unwrap();
    desk.refuse(ErrorCode::PermissionDenied);
    desk.turn();
    assert_eq!(desk.note(), (State::Off, None));
    assert!(desk.notices.0.lock().unwrap().is_empty());
}

#[test]
fn the_reason_stays_until_the_helper_or_the_person_brings_news() {
    let kept_off = |refusal| {
        let mut desk = Desk::plain(Secrets::failing(refusal));
        desk.broker.come_back(site());
        desk.turn();
        assert_eq!(desk.pump(), 0);
        desk
    };
    let note = (
        State::Dropped,
        Some((ErrorCode::PermissionDenied, Step::Profile)),
    );
    // `off` for the same generation is no news, however often it is said.
    let mut desk = kept_off(SecretError::Denied);
    for _ in 0..3 {
        desk.ask_again();
        assert_eq!(desk.note(), note);
    }
    // A new generation is.
    desk.generation = 1;
    desk.ask_again();
    assert_eq!(desk.note(), (State::Off, None));

    // So is another state of the same generation, and the `off` after it.
    let mut desk = kept_off(SecretError::Denied);
    let news = Message::Changed {
        profile_id: "site".into(),
        generation: 0,
        state: State::CleanupUnconfirmed,
        failures: 0,
        cleaning: false,
        failure: None,
        test: None,
    };
    desk.helper.send(news).unwrap();
    desk.broker.poll();
    assert_eq!(desk.note(), (State::CleanupUnconfirmed, None));
    desk.ask_again();
    assert_eq!(desk.note(), (State::Off, None));

    // So is a connect of the person, which turns the note off.
    let mut desk = kept_off(SecretError::Denied);
    desk.broker.secrets.fail = None;
    let connect = Command::Connect { id: "site".into() };
    let expires = Instant::now() + Duration::from_secs(119);
    desk.broker.dispatch(connect, expires).unwrap();
    assert_eq!(desk.note(), (State::Connecting, None));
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

/// The new app keeps it in its own list.
#[test]
fn a_loss_right_before_the_connect_keeps_the_vpn_in_the_list_of_the_new_app() {
    let mut desk = Desk::plain(Secrets::new());
    desk.broker = desk.broker.arriving(Some(crate::update::Swap {
        from: crate::update::Version::parse("0.0.1").unwrap(),
        to: crate::update::Version::current(),
        process: 0,
        at: 0,
        again: site(),
        component: false,
    }));
    desk.broker.helper = "installed";
    let error = ErrorCode::Unavailable;
    desk.helper.send(Message::Fatal { error }).unwrap();
    desk.broker.continue_arrival();
    assert!(!desk.broker.ready);
    assert!(desk.broker.is_arriving("site"));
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

/// The automatic mode may act only when nothing is on, pending or owed:
/// `idle_for_update` is the broker's half of that decision.
mod idle_for_update {
    use super::*;

    fn expires() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn idle_with_no_vpn_at_all() {
        let mut desk = Desk::plain(Secrets::new());
        assert!(desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_with_an_expired_deadline() {
        let mut desk = Desk::plain(Secrets::new());
        assert!(
            !desk
                .broker
                .idle_for_update(Instant::now() - Duration::from_secs(1))
        );
    }

    #[test]
    fn not_idle_with_a_vpn_up() {
        let mut desk = Desk::plain(Secrets::new());
        desk.state = State::Connected;
        desk.helper
            .send(Message::Changed {
                profile_id: "site".into(),
                generation: 0,
                state: State::Connected,
                failures: 0,
                cleaning: false,
                failure: None,
                test: None,
            })
            .unwrap();
        desk.broker.poll();
        assert_eq!(desk.broker.connections["site"].view.state, State::Connected);
        assert!(!desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_with_a_vpn_waiting_to_come_back() {
        let mut desk = Desk::plain(Secrets::new());
        desk.broker.returning.insert("site".to_owned());
        assert!(!desk.broker.idle_for_update(expires()));
        desk.broker.returning.remove("site");
        assert!(desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_with_a_vpn_arriving_from_a_former_app() {
        let swap = crate::update::Swap {
            from: crate::update::Version::parse("0.5.0").unwrap(),
            to: crate::update::Version::current(),
            process: 1,
            at: 1,
            again: vec!["site".into()],
            component: false,
        };
        let mut desk = Desk::new(Secrets::new(), |client, secrets| {
            Broker::new(Some(client), secrets).arriving(Some(swap))
        });
        assert!(desk.broker.is_arriving("site"));
        assert!(!desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_with_a_vpn_waiting_to_redial() {
        let mut desk = Desk::plain(Secrets::new());
        let prefs = Preferences {
            notify: true,
            reconnect: true,
            ..Preferences::default()
        };
        let observe = |desk: &mut Desk, state: State| {
            let connection = desk.broker.connections.get_mut("site").unwrap();
            connection.view.state = state;
            let view = connection.view.clone();
            connection
                .policy
                .redial
                .observe(1, &view, prefs, Instant::now());
        };
        observe(&mut desk, State::Connected);
        assert!(
            desk.broker.connections["site"]
                .policy
                .redial
                .due()
                .is_none()
        );
        observe(&mut desk, State::Dropped);
        assert!(
            desk.broker.connections["site"]
                .policy
                .redial
                .due()
                .is_some()
        );
        assert!(!desk.broker.idle_for_update(expires()));
        observe(&mut desk, State::Off);
        assert!(
            desk.broker.connections["site"]
                .policy
                .redial
                .due()
                .is_none()
        );
        assert!(desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_with_a_cleanup_still_running() {
        let mut desk = Desk::plain(Secrets::new());
        let connection = desk.broker.connections.get_mut("site").unwrap();
        connection.view.state = State::Off;
        connection.view.cleaning = true;
        assert!(!desk.broker.pending_teardowns().is_empty());
        assert!(!desk.broker.idle_for_update(expires()));
        desk.broker
            .connections
            .get_mut("site")
            .unwrap()
            .view
            .cleaning = false;
        assert!(desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_with_a_secret_waiting_on_a_request() {
        let mut desk = Desk::plain(Secrets::new());
        let connection = desk.broker.connections.get_mut("site").unwrap();
        connection.view.state = State::MissingSecret;
        connection.pending = Some(Pending {
            id: "connect-1".into(),
            diagnostic_command: None,
            previous: (0, State::Off, None),
            accepted: true,
            superseded: Vec::new(),
            #[cfg(feature = "desktop")]
            is_return: false,
        });
        assert!(!desk.broker.idle_for_update(expires()));
        desk.broker.connections.get_mut("site").unwrap().pending = None;
        assert!(desk.broker.idle_for_update(expires()));
    }

    #[test]
    fn not_idle_while_an_operation_is_in_progress() {
        let mut desk = Desk::new(Secrets::new(), |client, secrets| {
            Broker::administrative_fixture(client, secrets, |request, locale, expires| {
                Admin::fixture(sleeping(), request, locale, expires)
            })
        });
        let save = Command::SaveProfile {
            profile: profile("site"),
            ovpn_config: None,
        };
        desk.broker
            .begin_admin(save, Locale::EnUs, Instant::now() + Duration::from_secs(50))
            .unwrap();
        assert!(desk.broker.operation_in_progress());
        assert!(!desk.broker.idle_for_update(expires()));
        desk.broker.administration = admin::Flow::new();
        assert!(desk.broker.idle_for_update(expires()));
    }
}
