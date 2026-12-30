//! Approval notices: tracker units plus the broker over the fake helper
//! wire peer. The peer is the same in-process fixture the broker suite
//! uses (`approval-note` mode acks the v2 failure-note probe); a `stale`
//! frame injects one authoritative `Changed` message.

use super::{ApprovalKind, ApprovalNotices};
use crate::{
    bridge::Command,
    helper::{
        client::tests::Peer,
        protocol::{ErrorCode, Step},
    },
    localization::Locale,
    model::FailureView,
    notifications::{Notice, Notifier},
    preferences::{Preferences, ProbeInterval},
    secrets::{Credentials, SecretError, SecretStore},
    session::ConnectionState as State,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

fn failure(code: ErrorCode) -> FailureView {
    FailureView {
        code,
        step: Step::Tunnel,
        conflict: None,
    }
}

#[test]
fn approval_start_notifies_once_per_generation() {
    let mut notices = ApprovalNotices::default();
    let (kind, token) = notices
        .observe(7, State::AwaitingApproval, None, true)
        .expect("first observation of the wait queues the start notice");
    assert_eq!(kind, ApprovalKind::Start);
    assert!(token.load(Ordering::Acquire));
    // The same wait, observed again, queues nothing (one per attempt).
    assert!(
        notices
            .observe(7, State::AwaitingApproval, None, true)
            .is_none()
    );
    // Leaving the wait revokes the live token but not the sent flag:
    // returning to the same generation's wait still queues nothing.
    assert!(notices.observe(7, State::Connected, None, true).is_none());
    assert!(!token.load(Ordering::Acquire));
    assert!(
        notices
            .observe(7, State::AwaitingApproval, None, true)
            .is_none()
    );
    // A new attempt (generation) notifies again.
    let (kind, token) = notices
        .observe(8, State::AwaitingApproval, None, true)
        .expect("a new attempt queues its own start notice");
    assert_eq!(kind, ApprovalKind::Start);
    assert!(token.load(Ordering::Acquire));
}

#[test]
fn approval_terminal_requires_the_approval_not_received_failure() {
    let mut notices = ApprovalNotices::default();
    // The producer's real pair is `CredentialsRejected` +
    // `ApprovalNotReceived` (native/ovpn.rs `approval_not_received`).
    // A credential refusal in that same end state is not an approval
    // outcome, and neither is any other failure there.
    for code in [ErrorCode::InvalidSecret, ErrorCode::BackendFailure] {
        assert!(
            notices
                .observe(3, State::CredentialsRejected, Some(failure(code)), true)
                .is_none(),
            "{code:?} on credentials_rejected must not queue the terminal notice"
        );
    }
    // The approval failure on any other state (dropped, connecting) is
    // not the terminal pair the producer emits.
    for state in [State::Dropped, State::Connecting] {
        assert!(
            notices
                .observe(
                    3,
                    state,
                    Some(failure(ErrorCode::ApprovalNotReceived)),
                    true
                )
                .is_none(),
            "approval_not_received on {state:?} must not queue the terminal notice"
        );
    }
    let (kind, token) = notices
        .observe(
            3,
            State::CredentialsRejected,
            Some(failure(ErrorCode::ApprovalNotReceived)),
            true,
        )
        .expect("the approval failure queues the terminal notice");
    assert_eq!(kind, ApprovalKind::Terminal);
    assert!(token.load(Ordering::Acquire));
    assert!(
        notices
            .observe(
                3,
                State::CredentialsRejected,
                Some(failure(ErrorCode::ApprovalNotReceived)),
                true
            )
            .is_none(),
        "the terminal notice is also once per attempt"
    );
}

#[test]
fn approval_observe_with_notify_off_queues_nothing_and_revokes() {
    let mut notices = ApprovalNotices::default();
    assert!(
        notices
            .observe(5, State::AwaitingApproval, None, false)
            .is_none()
    );
    let (_, token) = notices
        .observe(5, State::AwaitingApproval, None, true)
        .expect("turning the preference on during the wait queues it");
    assert!(token.load(Ordering::Acquire));
    assert!(
        notices
            .observe(5, State::AwaitingApproval, None, false)
            .is_none()
    );
    assert!(
        !token.load(Ordering::Acquire),
        "turning the preference off revokes the live token"
    );
    // A fresh attempt with the preference off stays silent, and generation
    // zero never queues (mirrors the Unresponsive policy guard).
    assert!(
        notices
            .observe(6, State::AwaitingApproval, None, false)
            .is_none()
    );
    assert!(
        ApprovalNotices::default()
            .observe(0, State::AwaitingApproval, None, true)
            .is_none()
    );
}

#[test]
fn approval_clear_keeps_sent_flags_for_the_same_generation() {
    let mut notices = ApprovalNotices::default();
    let (_, start_token) = notices
        .observe(7, State::AwaitingApproval, None, true)
        .expect("the wait queues the start notice");
    // Channel loss: live tokens die, but the sent flags survive, so a
    // rebuilt snapshot of the same generation and state requeues neither
    // kind.
    notices.clear();
    assert!(
        !start_token.load(Ordering::Acquire),
        "clear revokes the live start token"
    );
    assert!(
        notices
            .observe(7, State::AwaitingApproval, None, true)
            .is_none(),
        "same generation rebuilt after loss does not requeue the start notice"
    );
    let (_, terminal_token) = notices
        .observe(
            7,
            State::CredentialsRejected,
            Some(failure(ErrorCode::ApprovalNotReceived)),
            true,
        )
        .expect("the approval failure queues the terminal notice");
    notices.clear();
    assert!(
        !terminal_token.load(Ordering::Acquire),
        "clear revokes the live terminal token"
    );
    assert!(
        notices
            .observe(
                7,
                State::CredentialsRejected,
                Some(failure(ErrorCode::ApprovalNotReceived)),
                true
            )
            .is_none(),
        "same generation rebuilt after loss does not requeue the terminal notice"
    );
}

#[test]
fn approval_restarted_helper_generation_zero_resets_flags_before_new_attempt() {
    let mut notices = ApprovalNotices::default();
    notices
        .observe(1, State::AwaitingApproval, None, true)
        .expect("the old attempt queues its start notice");
    notices.clear();
    // A restarted helper reports generation 0 in its initial snapshot;
    // observing it is the generation change that resets the flags.
    assert!(
        notices.observe(0, State::Off, None, true).is_none(),
        "the generation-0 initial snapshot queues nothing"
    );
    let (kind, token) = notices
        .observe(1, State::AwaitingApproval, None, true)
        .expect("the new attempt at generation 1 queues its start notice");
    assert_eq!(kind, ApprovalKind::Start);
    assert!(token.load(Ordering::Acquire));
}

// --- Broker over the wire peer -------------------------------------------

struct FixtureSecrets;
impl SecretStore for FixtureSecrets {
    fn contains(&self, _: &str, _: crate::model::VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: crate::model::VpnKind) -> Result<Credentials, SecretError> {
        Ok(Credentials {
            password: "fictional-client-secret".into(),
            psk: "fictional-psk".into(),
        })
    }
    fn save(&self, _: &str, _: crate::model::VpnKind, _: &Credentials) -> Result<(), SecretError> {
        Ok(())
    }
    fn remove(&self, _: &str, _: crate::model::VpnKind) -> Result<(), SecretError> {
        Ok(())
    }
}

type SentNotice = (String, String, String, Arc<AtomicBool>);

#[derive(Clone, Default)]
struct RecordingNotifier(Arc<Mutex<Vec<SentNotice>>>);
impl RecordingNotifier {
    fn sent(&self) -> Vec<SentNotice> {
        self.0.lock().unwrap().clone()
    }
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}
impl Notifier for RecordingNotifier {
    fn send(&mut self, notice: Notice) {
        self.0
            .lock()
            .unwrap()
            .push((notice.id, notice.title, notice.body, notice.current));
    }
}

fn peer_started(peer: &Peer) {
    let started = peer.marker.with_extension("started");
    let until = Instant::now() + Duration::from_secs(15);
    while !started.exists() {
        assert!(Instant::now() < until, "fixture peer never started");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What `poll` can change: a change means the broker (or the peer it is
/// waiting on) is still moving. A wait fails on a stall, not on the total
/// time, so a loaded machine may take as long as it needs per step, as in
/// `idle_turns_never_ask_the_broker_without_something_to_decide`.
fn progress<S: SecretStore>(broker: &super::super::Broker<S>) -> String {
    let mut text = format!(
        "helper={} ready={} next={} failure_capable={} cleanup_capable={} \
         cleanup_probe={:?} failure_probe={:?} automatic={}",
        broker.helper,
        broker.ready,
        broker.next,
        broker.failure_capable,
        broker.cleanup_capable,
        broker.cleanup_probe.as_ref().map(|probe| probe.len()),
        broker.failure_probe.as_ref().map(|probe| probe.len()),
        broker.automatic.len(),
    );
    for (id, connection) in &broker.connections {
        text.push_str(&format!(
            ";{id}:gen={} state={:?} attempt={} failures={} transitions={} \
             pending={:?} failure={:?}",
            connection.generation,
            connection.view.state,
            connection.view.attempt,
            connection.failures,
            connection.transitions,
            connection
                .pending
                .as_ref()
                .map(|pending| (pending.id.clone(), pending.accepted)),
            connection.view.failure,
        ));
    }
    text
}

fn wait_until<S: SecretStore>(
    broker: &mut super::super::Broker<S>,
    what: &str,
    mut predicate: impl FnMut(&super::super::Broker<S>) -> bool,
) {
    let mut seen = progress(broker);
    let mut moved = Instant::now();
    loop {
        broker.poll();
        if predicate(broker) {
            return;
        }
        let now = progress(broker);
        if now != seen {
            seen = now;
            moved = Instant::now();
        }
        assert!(
            moved.elapsed() < Duration::from_secs(10),
            "broker condition stalled: {what}; helper={}",
            broker.helper
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn set_notify<S: SecretStore>(broker: &mut super::super::Broker<S>, notify: bool) {
    broker
        .dispatch(
            Command::SetPreferences {
                preferences: Preferences {
                    interval: ProbeInterval::TEN,
                    notify,
                    reconnect: false,
                    startup: false,
                },
            },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
}

fn write_stale(peer: &Peer, value: serde_json::Value) {
    let temporary = peer.marker.with_extension("stale.tmp");
    std::fs::write(&temporary, value.to_string()).unwrap();
    std::fs::rename(temporary, peer.marker.with_extension("stale")).unwrap();
}

/// Submit the Toggle for profile "one" once the startup probes are drained,
/// then wait for this connect's `Accepted` receipt. The broker renders
/// `Connecting` optimistically on submit, so that state does not prove the
/// peer read the Connect; a stale frame written before then is sent first
/// and overwritten by the Connect's own `Changed` (see VPT-107 and
/// `broker::tests::wait_connect_accepted`).
fn toggle_accepted<S: SecretStore>(broker: &mut super::super::Broker<S>) {
    wait_until(broker, "startup probes drained", |b| {
        b.failure_capable && b.cleanup_probe.is_none() && b.failure_probe.is_none()
    });
    broker
        .dispatch(
            Command::Toggle { id: "one".into() },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
    let request = broker.connections["one"]
        .pending
        .as_ref()
        .expect("the Toggle submitted a connect")
        .id
        .clone();
    wait_until(broker, "connect accepted", |b| {
        b.connections["one"]
            .pending
            .as_ref()
            .is_some_and(|p| p.id == request && p.accepted)
    });
}

/// Drive profile "one" into `Connecting` at a known generation and wait
/// for the v2 failure-note acknowledgement, so failure notes are accepted.
fn connecting_broker<S: SecretStore>(broker: &mut super::super::Broker<S>) -> u64 {
    set_notify(broker, true);
    toggle_accepted(broker);
    let mut generation = 0;
    wait_until(broker, "connecting with v2 capability", |b| {
        generation = b.connections["one"].generation;
        b.failure_capable && b.connections["one"].view.state == State::Connecting
    });
    generation
}

#[test]
fn approval_notifications_fire_once_per_attempt_and_terminal_only_for_approval_not_received() {
    let mut peer = Peer::new("approval-note");
    peer_started(&peer);
    let fake = RecordingNotifier::default();
    let mut broker = super::super::Broker::new(Some(peer.take()), FixtureSecrets)
        .with_notifier(Box::new(fake.clone()));
    wait_until(&mut broker, "installed", |b| b.helper == "installed");
    let generation = connecting_broker(&mut broker);

    // Entering AwaitingApproval queues exactly one start notice, with the
    // native catalog text and the profile name substituted.
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"awaiting_approval","failures":0}),
    );
    wait_until(&mut broker, "awaiting approval", |b| {
        b.connections["one"].view.state == State::AwaitingApproval
    });
    broker.perform_automatic(|| true);
    let english = Locale::EnUs.native();
    let sent = fake.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, format!("one-{generation}-approval-start"));
    assert_eq!(sent[0].1, english.approval_start_title);
    assert_eq!(
        sent[0].2,
        english.approval_start_body.replace("{profile}", "one")
    );
    assert!(sent[0].3.load(Ordering::Acquire));

    // Leaving and re-entering the same generation's wait queues nothing
    // more: the state round trip is the barrier that proves the second
    // awaiting frame was consumed (a nonzero failures count would not
    // be coherent outside Unresponsive and the wire would reject it).
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"connecting","failures":0}),
    );
    wait_until(&mut broker, "back to connecting", |b| {
        b.connections["one"].view.state == State::Connecting
    });
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"awaiting_approval","failures":0}),
    );
    wait_until(&mut broker, "awaiting again", |b| {
        b.connections["one"].view.state == State::AwaitingApproval
    });
    broker.perform_automatic(|| true);
    broker.perform_automatic(|| true);
    assert_eq!(fake.count(), 1, "one start notice per attempt");

    // Ending the attempt with another failure sends no approval terminal.
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"dropped","failures":0,"failure":{"code":"backend_failure","step":"tunnel"}}),
    );
    wait_until(&mut broker, "backend failure noted", |b| {
        b.connections["one"].view.failure == Some(failure(ErrorCode::BackendFailure))
    });
    broker.perform_automatic(|| true);
    assert_eq!(fake.count(), 1, "no approval notice for another failure");
    assert!(
        !sent[0].3.load(Ordering::Acquire),
        "leaving the wait revokes the start token"
    );

    // A credential refusal (`credentials_rejected` + `invalid_secret`,
    // the producer's `rejected()` pair) sends no approval terminal.
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"credentials_rejected","failures":0,"failure":{"code":"invalid_secret","step":"tunnel"}}),
    );
    wait_until(&mut broker, "invalid secret noted", |b| {
        b.connections["one"].view.failure == Some(failure(ErrorCode::InvalidSecret))
    });
    broker.perform_automatic(|| true);
    assert_eq!(
        fake.count(),
        1,
        "no approval notice for a credential refusal"
    );

    // The approval failure for the same attempt queues the terminal
    // notice once, with the terminal catalog text. The producer emits
    // it as `credentials_rejected` + `approval_not_received`.
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"credentials_rejected","failures":0,"failure":{"code":"approval_not_received","step":"tunnel"}}),
    );
    wait_until(&mut broker, "approval failure noted", |b| {
        b.connections["one"].view.failure == Some(failure(ErrorCode::ApprovalNotReceived))
    });
    broker.perform_automatic(|| true);
    let sent = fake.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0, format!("one-{generation}-approval-terminal"));
    assert_eq!(sent[1].1, english.approval_terminal_title);
    assert_eq!(
        sent[1].2,
        english.approval_terminal_body.replace("{profile}", "one")
    );
    assert!(sent[1].3.load(Ordering::Acquire));

    // Still once per attempt after the terminal state repeats in the
    // same generation (through Off as the consumption barrier).
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"off","failures":0}),
    );
    wait_until(&mut broker, "off after terminal", |b| {
        b.connections["one"].view.state == State::Off
    });
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"credentials_rejected","failures":0,"failure":{"code":"approval_not_received","step":"tunnel"}}),
    );
    wait_until(&mut broker, "terminal state repeats", |b| {
        b.connections["one"].view.failure == Some(failure(ErrorCode::ApprovalNotReceived))
    });
    broker.perform_automatic(|| true);
    assert_eq!(fake.count(), 2);
}

#[test]
fn approval_notifications_respect_the_notify_preference() {
    let mut peer = Peer::new("approval-note");
    peer_started(&peer);
    let fake = RecordingNotifier::default();
    let mut broker = super::super::Broker::new(Some(peer.take()), FixtureSecrets)
        .with_notifier(Box::new(fake.clone()));
    wait_until(&mut broker, "installed", |b| b.helper == "installed");
    set_notify(&mut broker, false);
    toggle_accepted(&mut broker);
    let mut generation = 0;
    wait_until(&mut broker, "connecting with v2 capability", |b| {
        generation = b.connections["one"].generation;
        b.failure_capable && b.connections["one"].view.state == State::Connecting
    });
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"awaiting_approval","failures":0}),
    );
    wait_until(&mut broker, "awaiting approval", |b| {
        b.connections["one"].view.state == State::AwaitingApproval
    });
    broker.perform_automatic(|| true);
    assert_eq!(fake.count(), 0, "no start notice with the preference off");
    write_stale(
        &peer,
        serde_json::json!({"id":"one","generation":generation,"state":"credentials_rejected","failures":0,"failure":{"code":"approval_not_received","step":"tunnel"}}),
    );
    wait_until(&mut broker, "approval failure noted", |b| {
        b.connections["one"].view.failure == Some(failure(ErrorCode::ApprovalNotReceived))
    });
    broker.perform_automatic(|| true);
    assert_eq!(
        fake.count(),
        0,
        "no terminal notice with the preference off"
    );
}
