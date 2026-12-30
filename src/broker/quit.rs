//! Quit confirmation and in-progress disconnect tracking.
//!
//! The actor owns the confirmation UI and the finalization; this module
//! recalculates the active selection after each poll, sends one disconnect per
//! active session on exact confirmation, and waits for every expected
//! generation to reach `Off` with cleaning finished. Pending quits are not
//! concluded by `Accepted` messages, the deadline, helper loss, generation
//! changes, `CleanupUnconfirmed` states or while the helper still has to say
//! which cleanups are pending.

use super::*;

/// A session the quit would disconnect, identified by the same broker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuitTarget {
    pub id: String,
    pub name: String,
}

/// The outcome of a quit attempt, recomputed after each poll.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuitProgress {
    /// No active session, pending teardown or open question about one: the
    /// consumer may finalize.
    Ready,
    /// The current selection must be confirmed before anything is sent.
    NeedsConfirmation(Vec<QuitTarget>),
    /// Disconnects were sent (or teardown is already in progress); poll it.
    Waiting(PendingQuit),
}

/// Private representation of a pending quit: the actor only holds this value
/// between calls and must not be able to build one from outside the module.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingQuit {
    stops: Vec<Stop>,
    epoch: u64,
}

/// One session the pending quit is waiting for: the id recorded after send
/// and the generation it was expected to reach.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Stop {
    id: String,
    generation: u64,
}

/// The selection the proof gate recomputed: the active targets and the
/// pending teardowns.
pub(super) struct QuitSelection {
    pub(super) targets: Vec<QuitTarget>,
    pub(super) teardown: Vec<(String, u64)>,
}

impl<S: SecretStore> Broker<S> {
    /// Begins a quit attempt. The selection is recomputed after each poll:
    /// without exact confirmation of that selection this only recalculates it
    /// and returns no work to do; with exact confirmation one disconnect is
    /// sent per active session. An empty selection with a pending teardown, or
    /// with the helper still to say whether there is one, is awaited, never
    /// confirmed; an expired deadline always errors, even on
    /// the no-VPN path. A missing `quit_needs_snapshot` proof (helper lost
    /// with a session, teardown or a previous session finishing) errors even
    /// when no actives appear, until a complete, compatible, accepted initial
    /// snapshot is served again.
    pub fn begin_quit(
        &mut self,
        confirmed: Option<&[String]>,
        expires: Instant,
    ) -> Result<QuitProgress, &'static str> {
        let Some(selection) = self.quit_gate(expires)? else {
            return Ok(QuitProgress::Ready);
        };
        if selection.targets.is_empty() {
            // A pending teardown, or the answer that would show one, is
            // awaited without confirmation. Neither the
            // initial unconfirmed request nor a stale confirmation of a
            // selection that vanished sends anything and never returns an
            // empty confirmation list.
            return Ok(self.await_teardown(selection.teardown));
        }
        let targets = selection.targets;
        let Some(ids) = confirmed else {
            return Ok(QuitProgress::NeedsConfirmation(targets));
        };
        let exact = ids.len() == targets.len()
            && targets
                .iter()
                .all(|target| ids.iter().any(|id| id == &target.id));
        if !exact {
            return Ok(QuitProgress::NeedsConfirmation(targets));
        }
        self.disconnect_selection(targets, selection.teardown, expires)
    }

    /// Begins the external quit (the macOS `applicationShouldTerminate:`
    /// entry): the same proof gate, deadline, generations and
    /// `poll_quit`/`finalize_quit` as the typed path, but the current live
    /// selection is taken as the confirmation. It never returns
    /// `NeedsConfirmation` — the external entry proceeds as if exactly
    /// confirmed, and a stale or fabricated id list is never consulted.
    pub fn begin_external_quit(&mut self, expires: Instant) -> Result<QuitProgress, &'static str> {
        let Some(selection) = self.quit_gate(expires)? else {
            return Ok(QuitProgress::Ready);
        };
        if selection.targets.is_empty() {
            // A pending teardown with no active session is awaited as-is.
            return Ok(self.await_teardown(selection.teardown));
        }
        self.disconnect_selection(selection.targets, selection.teardown, expires)
    }

    /// The shared proof gate behind both quit entries: the deadline, the
    /// snapshot proof and the current selection. `None` is the direct no-VPN
    /// path: a valid deadline, no helper required, nothing to confirm or
    /// await. A selection with nothing in it means that the helper still has to
    /// say which cleanups are pending.
    pub(super) fn quit_gate(
        &mut self,
        expires: Instant,
    ) -> Result<Option<QuitSelection>, &'static str> {
        self.poll();
        if Instant::now() >= expires {
            return Err("backend_unavailable");
        }
        // An open channel still waiting for its first snapshot has not proved
        // there are no tunnels. Loss of a previously observed active session
        // or teardown also requires a new accepted snapshot.
        if self.quit_needs_snapshot || (self.client.is_some() && !self.dead && !self.ready) {
            return Err("backend_unavailable");
        }
        let targets = self.quit_targets();
        let teardown = self.pending_teardowns();
        if targets.is_empty() && teardown.is_empty() && !self.cleanup_unanswered() {
            return Ok(None);
        }
        self.quit_guard(self.epoch, expires)?;
        Ok(Some(QuitSelection { targets, teardown }))
    }

    /// A pending teardown with no active selection, awaited as-is: the
    /// recorded generations, never re-sent and never confirmed.
    pub(super) fn await_teardown(&mut self, teardown: Vec<(String, u64)>) -> QuitProgress {
        self.interrupt_automatic(&Command::Quit {});
        let stops = teardown
            .into_iter()
            .map(|(id, generation)| Stop { id, generation })
            .collect();
        QuitProgress::Waiting(PendingQuit {
            stops,
            epoch: self.epoch,
        })
    }

    /// One disconnect per active session, each recorded with the generation
    /// it must reach, plus the pending teardowns awaited as-is. Shared by
    /// the exact confirmation of the typed path and the external entry's
    /// automatic confirmation.
    pub(super) fn disconnect_selection(
        &mut self,
        targets: Vec<QuitTarget>,
        teardown: Vec<(String, u64)>,
        expires: Instant,
    ) -> Result<QuitProgress, &'static str> {
        // The quit is decided: no VPN may come back by itself, even if the
        // quit fails or expires and the app stays open.
        self.interrupt_automatic(&Command::Quit {});
        let mut stops: Vec<Stop> = Vec::with_capacity(targets.len() + teardown.len());
        for target in &targets {
            if Instant::now() >= expires {
                return Err("backend_unavailable");
            }
            self.disconnect(&target.id)?;
            let generation = self
                .connections
                .get(&target.id)
                .map(|connection| connection.generation)
                .ok_or("backend_unavailable")?;
            stops.push(Stop {
                id: target.id.clone(),
                generation,
            });
        }
        for (id, generation) in teardown {
            stops.push(Stop { id, generation });
        }
        Ok(QuitProgress::Waiting(PendingQuit {
            stops,
            epoch: self.epoch,
        }))
    }

    /// Reports whether the pending quit has concluded. Pending stops keep the
    /// quit alive; a new active session, a new teardown or an open question
    /// about one during the wait keeps the app open instead of concluding.
    pub fn poll_quit(
        &mut self,
        pending: &PendingQuit,
        expires: Instant,
    ) -> Result<bool, &'static str> {
        self.poll();
        self.quit_guard(pending.epoch, expires)?;
        for stop in &pending.stops {
            let Some(connection) = self.connections.get(&stop.id) else {
                return Ok(false);
            };
            if connection.generation != stop.generation {
                return Ok(false);
            }
            if connection.view.state != State::Off || connection.view.cleaning {
                return Ok(false);
            }
        }
        if self.connections.values().any(|c| c.view.state.active()) {
            return Ok(false);
        }
        if self.cleanup_unanswered() || !self.pending_teardowns().is_empty() {
            return Ok(false);
        }
        Ok(true)
    }

    /// The active selection: ids and names from the same broker, stable order.
    fn quit_targets(&self) -> Vec<QuitTarget> {
        self.connections
            .iter()
            .filter(|(_, connection)| connection.view.state.active())
            .map(|(id, connection)| QuitTarget {
                id: id.clone(),
                name: connection.view.profile.name.clone(),
            })
            .collect()
    }

    /// In-progress disconnects and cleanups, without the active selection:
    /// these generations are awaited, never re-sent. Reused by `Broker::lost`
    /// to decide whether the quit proof is missing after the loss.
    pub(super) fn pending_teardowns(&self) -> Vec<(String, u64)> {
        self.connections
            .iter()
            .filter(|(_, connection)| {
                !connection.view.state.active()
                    && (connection.view.state == State::Disconnecting
                        || connection.view.state == State::CleanupUnconfirmed
                        || connection.view.cleaning)
            })
            .map(|(id, connection)| (id.clone(), connection.generation))
            .collect()
    }

    /// The helper refused to connect a VPN because a cleanup has not ended, and
    /// still has to say which. Until then that VPN reads as off. The question
    /// asked when the channel opens is not one of these: the initial snapshot is
    /// already the proof.
    pub(super) fn cleanup_unanswered(&self) -> bool {
        self.cleanup_refused && self.cleanup_probe.is_some()
    }

    /// The shared deadline and epoch check behind both quit paths.
    fn quit_guard(&self, epoch: u64, expires: Instant) -> Result<(), &'static str> {
        if self.epoch != epoch {
            return Err("backend_unavailable");
        }
        if self.dead || self.client.is_none() {
            return Err("backend_unavailable");
        }
        if Instant::now() >= expires {
            return Err("backend_unavailable");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bridge::Command,
        broker::automatic,
        helper::{
            client::Client,
            protocol::{self, Message, Request},
        },
        model::{Profile, VpnKind},
        secrets::{Credentials, SecretError, SecretStore},
        session::ConnectionState as State,
    };
    use std::sync::mpsc::{self, Receiver, SyncSender};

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

    fn profile(id: &str, name: &str) -> Profile {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "name": name,
            "kind": "ssl",
            "gateway": "vpn.example.test",
            "username": "fixture",
            "networks": [],
            "port": 443,
            "certificate": "",
            "probeHost": "192.0.2.1",
            "probePort": 8443,
            "probeMethod": "tcp"
        }))
        .unwrap()
    }

    struct Fixture {
        broker: Broker<Secrets>,
        requests: Receiver<Request>,
        send_request: SyncSender<Request>,
        replies: SyncSender<Message>,
    }

    impl Fixture {
        fn send_changed(&mut self, id: &str, generation: u64, state: State, cleaning: bool) {
            self.replies
                .send(Message::Changed {
                    profile_id: id.into(),
                    generation,
                    state,
                    failures: 0,
                    cleaning,
                    failure: None,
                    test: None,
                })
                .unwrap();
            self.broker.poll();
        }

        fn send_accepted(&mut self, request_id: &str) {
            self.replies
                .send(Message::Accepted {
                    id: request_id.into(),
                })
                .unwrap();
            self.broker.poll();
        }

        fn send_failed(&mut self, request_id: &str, error: protocol::ErrorCode) {
            self.replies
                .send(Message::Failed {
                    id: request_id.into(),
                    error,
                })
                .unwrap();
            self.broker.poll();
        }

        /// The requests the broker sent after the initial probes were answered.
        fn disconnect_requests(&self) -> Vec<Request> {
            let mut out = Vec::new();
            while let Ok(request) = self.requests.try_recv() {
                out.push(request);
            }
            out
        }
    }

    fn fixture(profiles: Vec<(&str, &str)>) -> Fixture {
        let profiles: Vec<_> = profiles
            .iter()
            .map(|(id, name)| profile(id, name))
            .collect();
        let (send_request, requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        let client = Client::fixture_channels(send_request.clone(), replies);
        let mut broker = Broker::new(Some(client), Secrets);
        let initial = requests.recv().unwrap();
        send_reply
            .send(Message::Snapshot {
                id: initial.id,
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
                build: None,
                profiles: profiles.clone(),
                connections: profiles
                    .iter()
                    .map(|p| protocol::TunnelStatus {
                        id: p.id.clone(),
                        generation: 0,
                        state: State::Off,
                        failures: 0,
                        cleaning: false,
                        failure: None,
                    })
                    .collect(),
            })
            .unwrap();
        broker.poll();
        let cleanup_probe = requests.recv().unwrap();
        assert_eq!(cleanup_probe.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let notes_probe = requests.recv().unwrap();
        assert_eq!(notes_probe.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        // The optional route-evidence probe follows the two existing probes;
        // this fixture consumes it explicitly and echoes it (no capability).
        #[cfg(target_os = "linux")]
        let route_probe = requests.recv().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(
            route_probe.id,
            protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID
        );
        let snapshot = |id: String| Message::Snapshot {
            id,
            protocol_version: protocol::VERSION,
            version: crate::identifiers::COMPONENT_VERSION.into(),
            build: None,
            profiles: profiles.clone(),
            connections: profiles
                .iter()
                .map(|p| protocol::TunnelStatus {
                    id: p.id.clone(),
                    generation: 0,
                    state: State::Off,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                })
                .collect(),
        };
        send_reply
            .send(snapshot(protocol::CLEANUP_ACK_SNAPSHOT_ID.into()))
            .unwrap();
        // Ack the v4 probe like a current helper: echoing it would queue
        // the broker's v2 fallback ahead of the requests these tests read.
        send_reply
            .send(snapshot(protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID.into()))
            .unwrap();
        #[cfg(target_os = "linux")]
        send_reply.send(snapshot(route_probe.id)).unwrap();
        broker.poll();
        Fixture {
            broker,
            requests,
            send_request,
            replies: send_reply,
        }
    }

    fn target(id: &str, name: &str) -> QuitTarget {
        QuitTarget {
            id: id.into(),
            name: name.into(),
        }
    }

    #[test]
    fn quit_is_ready_when_nothing_is_pending() {
        let mut f = fixture(vec![("one", "One")]);
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap(),
            QuitProgress::Ready
        );
        assert_eq!(
            f.broker.begin_quit(Some(&[]), expires).unwrap(),
            QuitProgress::Ready
        );
    }

    #[test]
    fn quit_expires_with_an_expired_deadline_only_when_it_is_past_the_deadline() {
        let mut f = fixture(vec![("one", "One")]);
        // Valid deadline: the direct no-VPN path is preserved.
        assert_eq!(
            f.broker
                .begin_quit(None, Instant::now() + Duration::from_secs(2))
                .unwrap(),
            QuitProgress::Ready
        );
        let expired = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            f.broker.begin_quit(None, expired).unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            f.broker.begin_quit(Some(&[]), expired).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_ready_with_no_helper_and_a_valid_deadline() {
        let mut broker = Broker::new(None, Secrets);
        assert_eq!(
            broker
                .begin_quit(None, Instant::now() + Duration::from_secs(2))
                .unwrap(),
            QuitProgress::Ready
        );
        let expired = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            broker.begin_quit(None, expired).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_waits_for_a_pending_teardown_without_confirmation_or_stale_confirmation() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        // "one" is already disconnecting before the quit was requested.
        f.broker
            .dispatch(
                Command::Disconnect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let already = f.requests.recv().unwrap();
        assert!(matches!(
            already.command,
            protocol::Command::Disconnect { .. }
        ));
        // No active selection remains; the pending teardown is awaited itself.
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(None, expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting for the teardown, got {progress:?}");
        };
        assert!(
            f.requests.try_recv().is_err(),
            "the quit must not send new commands"
        );
        // A stale confirmation of the selection that just vanished is also
        // awaited, never confirmed, never re-sent.
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending_stale) = progress else {
            panic!("expected Waiting for the teardown, got {progress:?}");
        };
        assert!(f.requests.try_recv().is_err());
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        assert!(
            !f.broker
                .poll_quit(&pending_stale, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("one", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        assert!(
            f.broker
                .poll_quit(&pending_stale, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // The teardown was awaited as-is; the broker never sent a second quit.
        assert!(f.requests.try_recv().is_err());
    }

    #[test]
    fn quit_requires_exact_confirmation_and_waits_for_off_without_cleaning() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        f.send_changed("two", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        // Query path: recalculates the current selection, sends nothing.
        let progress = f.broker.begin_quit(None, expires).unwrap();
        assert_eq!(
            progress,
            QuitProgress::NeedsConfirmation(vec![target("one", "One"), target("two", "Two")]),
        );
        assert!(
            f.requests.try_recv().is_err(),
            "query path must send nothing"
        );
        // A partial confirmation is a different selection: refuse, send nothing.
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        assert_eq!(
            progress,
            QuitProgress::NeedsConfirmation(vec![target("one", "One"), target("two", "Two")]),
        );
        assert!(f.requests.try_recv().is_err());
        // Exact confirmation: one disconnect per active session.
        let progress = f
            .broker
            .begin_quit(Some(&["one".into(), "two".into()]), expires)
            .unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let sent = f.disconnect_requests();
        assert_eq!(sent.len(), 2);
        for request in &sent {
            assert!(matches!(
                request.command,
                protocol::Command::Disconnect { .. }
            ));
        }
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // An Accepted is not a conclusion.
        f.send_accepted("operation-2");
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("one", 1, State::Off, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("two", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    #[test]
    fn quit_refuses_a_selection_that_changed_between_confirmation_and_execution() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        f.send_changed("two", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let selection = match f.broker.begin_quit(None, expires).unwrap() {
            QuitProgress::NeedsConfirmation(targets) => targets
                .iter()
                .map(|target| target.id.clone())
                .collect::<Vec<_>>(),
            other => panic!("expected NeedsConfirmation, got {other:?}"),
        };
        // "two" finishes between the query and the confirmation.
        f.send_changed("two", 0, State::Off, false);
        let progress = f.broker.begin_quit(Some(&selection), expires).unwrap();
        assert_eq!(
            progress,
            QuitProgress::NeedsConfirmation(vec![target("one", "One")]),
        );
        assert!(f.requests.try_recv().is_err());
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting for the remaining selection, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        assert!(f.requests.try_recv().is_err());
        f.send_changed("one", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    #[test]
    fn quit_waits_for_a_session_that_is_already_disconnecting_without_resending() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        f.send_changed("two", 0, State::Connected, false);
        // "one" was already disconnecting before the quit was requested.
        f.broker
            .dispatch(
                Command::Disconnect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let already = f.requests.recv().unwrap();
        assert!(matches!(
            already.command,
            protocol::Command::Disconnect { .. }
        ));
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(None, expires).unwrap();
        assert_eq!(
            progress,
            QuitProgress::NeedsConfirmation(vec![target("two", "Two")]),
        );
        let progress = f.broker.begin_quit(Some(&["two".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        // Only "two" is reconnected; "one" is awaited with its existing generation.
        let sent = f.requests.recv().unwrap();
        assert!(matches!(sent.command, protocol::Command::Disconnect { .. }));
        assert!(f.requests.try_recv().is_err());
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("one", 1, State::Off, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("two", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    #[test]
    fn quit_waits_for_cleaning_before_concluding() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let progress = f
            .broker
            .begin_quit(
                Some(&["one".into()]),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        f.send_changed("one", 1, State::Off, true);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("one", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    #[test]
    fn quit_does_not_conclude_without_off_and_errors_after_the_deadline() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_millis(20);
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // The helper reports the disconnect but reports no completion.
        f.send_changed("one", 1, State::Disconnecting, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // After the deadline the quit errors instead of concluding.
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(
            f.broker.poll_quit(&pending, expires).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_errors_on_epoch_change_and_helper_loss() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let progress = f
            .broker
            .begin_quit(
                Some(&["one".into()]),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        f.broker.epoch = 2;
        assert_eq!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap_err(),
            "backend_unavailable"
        );

        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let progress = f
            .broker
            .begin_quit(
                Some(&["one".into()]),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        f.broker.lost(false);
        assert_eq!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_refuses_unknown_and_duplicate_confirmations() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        for ids in [
            vec!["one".to_string(), "one".to_string()],
            vec!["unknown".to_string()],
            vec!["one".to_string(), "unknown".to_string()],
        ] {
            let progress = f.broker.begin_quit(Some(&ids), expires).unwrap();
            assert_eq!(
                progress,
                QuitProgress::NeedsConfirmation(vec![target("one", "One")])
            );
        }
        assert!(f.requests.try_recv().is_err());
    }

    #[test]
    fn quit_keeps_waiting_when_a_session_becomes_active_during_the_wait() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let progress = f
            .broker
            .begin_quit(
                Some(&["one".into()]),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        f.send_changed("one", 1, State::Disconnecting, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // A new active session during the quit keeps the app open instead of
        // concluding (guard-level fixture; the real arrival path is the actor
        // integration, out of scope for this slice).
        f.broker.connections.get_mut("one").unwrap().view.state = State::Connected;
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    #[test]
    fn quit_query_and_refusal_paths_leave_another_profiles_automatic_work_alone() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        f.send_changed("two", 0, State::Connected, false);
        f.broker.automatic.push_back(automatic::Action::Reconnect {
            id: "two".into(),
            #[cfg(any(test, feature = "desktop"))]
            generation: 1,
        });
        let before = f.broker.automatic.len();
        let progress = f
            .broker
            .begin_quit(None, Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(matches!(progress, QuitProgress::NeedsConfirmation(_)));
        assert_eq!(f.broker.automatic.len(), before);
        let progress = f
            .broker
            .begin_quit(
                Some(&["one".into()]),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        assert!(matches!(progress, QuitProgress::NeedsConfirmation(_)));
        assert_eq!(f.broker.automatic.len(), before);
    }

    #[test]
    fn quit_keeps_effects_observable_when_a_later_disconnect_fails_to_send() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        f.send_changed("two", 0, State::Connected, false);
        // Keep the requests channel full with junk: the first disconnect fits
        // into the last slot, the second is refused.
        for index in 0..31 {
            let id = format!("junk-{index}");
            f.send_request
                .send(Request {
                    id,
                    command: protocol::Command::Snapshot {},
                })
                .unwrap();
        }
        let result = f.broker.begin_quit(
            Some(&["one".into(), "two".into()]),
            Instant::now() + Duration::from_secs(2),
        );
        assert_eq!(result.unwrap_err(), "backend_unavailable");
        // The accepted first disconnect stays observable; nothing is deleted.
        assert_eq!(f.broker.connections["one"].view.state, State::Disconnecting);
        assert_eq!(f.broker.connections["one"].generation, 1);
        assert_eq!(f.broker.connections["two"].view.state, State::Connected);
        assert_eq!(f.broker.connections["two"].generation, 0);
    }

    #[test]
    fn quit_waits_for_a_cleanup_unconfirmed_profile_without_active_session() {
        let mut f = fixture(vec![("one", "One")]);
        // The helper reports CleanupUnconfirmed with cleaning == false: the
        // profile is not active, so the selection is empty.
        f.send_changed("one", 0, State::CleanupUnconfirmed, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(None, expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting for the cleanup-unconfirmed profile, got {progress:?}");
        };
        assert!(
            f.requests.try_recv().is_err(),
            "the quit must not send new commands"
        );
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // The teardown reaches Off without cleaning: the quit may conclude.
        f.send_changed("one", 0, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // An expired deadline errors instead of concluding.
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            f.broker.poll_quit(&pending, past).unwrap_err(),
            "backend_unavailable"
        );
    }

    /// The helper refuses to connect "one" because its cleanup has not ended:
    /// the card is back to `Off`, and the question about it is still open.
    fn busy_refusal() -> Fixture {
        let mut f = fixture(vec![("one", "One")]);
        let expires = Instant::now() + Duration::from_secs(2);
        f.broker
            .dispatch(Command::Connect { id: "one".into() }, expires)
            .unwrap();
        let connect = f.requests.recv().unwrap();
        assert!(matches!(connect.command, protocol::Command::Connect { .. }));
        f.send_failed(&connect.id, protocol::ErrorCode::ProfileBusy);
        assert_eq!(f.broker.connections["one"].view.state, State::Off);
        assert!(!f.broker.connections["one"].view.cleaning);
        let question = f.requests.recv().unwrap();
        assert_eq!(question.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        f
    }

    /// The answer to that question: whether the cleanup of "one" still runs.
    fn answer(f: &mut Fixture, cleaning: bool) {
        f.replies
            .send(Message::Snapshot {
                id: protocol::CLEANUP_ACK_SNAPSHOT_ID.into(),
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
                build: None,
                profiles: vec![profile("one", "One")],
                connections: vec![protocol::TunnelStatus {
                    id: "one".into(),
                    generation: 0,
                    state: State::Off,
                    failures: 0,
                    cleaning,
                    failure: None,
                }],
            })
            .unwrap();
        f.broker.poll();
    }

    #[test]
    fn quit_waits_for_the_answer_about_a_cleanup_after_a_busy_refusal() {
        for external in [false, true] {
            for cleaning in [false, true] {
                let case = format!("external {external}, cleaning {cleaning}");
                let mut f = busy_refusal();
                let expires = Instant::now() + Duration::from_secs(20);
                let progress = if external {
                    f.broker.begin_external_quit(expires)
                } else {
                    f.broker.begin_quit(None, expires)
                };
                let QuitProgress::Waiting(pending) = progress.unwrap() else {
                    panic!("{case}: the quit did not wait for the answer");
                };
                assert!(!f.broker.poll_quit(&pending, expires).unwrap(), "{case}");
                answer(&mut f, cleaning);
                if cleaning {
                    assert!(!f.broker.poll_quit(&pending, expires).unwrap(), "{case}");
                    f.send_changed("one", 0, State::Off, false);
                }
                assert!(f.broker.poll_quit(&pending, expires).unwrap(), "{case}");
                assert!(f.requests.try_recv().is_err(), "{case}: a command was sent");
            }
        }
    }

    #[test]
    fn a_pending_quit_waits_for_a_question_that_opens_after_it() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(20);
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        f.send_changed("one", 1, State::Off, false);
        f.broker.request_cleanup_snapshot(true);
        assert!(!f.broker.poll_quit(&pending, expires).unwrap());
        // A helper that cannot answer closes the question.
        f.send_failed(
            protocol::CLEANUP_PROBE_SNAPSHOT_ID,
            protocol::ErrorCode::Unavailable,
        );
        assert!(f.broker.poll_quit(&pending, expires).unwrap());
    }

    #[test]
    fn quit_without_the_answer_about_a_cleanup_ends_at_the_deadline() {
        let mut f = busy_refusal();
        let expires = Instant::now() + Duration::from_secs(20);
        let progress = f.broker.begin_quit(None, expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            f.broker.poll_quit(&pending, past).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn a_helper_lost_before_the_answer_about_a_cleanup_leaves_the_quit_without_proof() {
        // Without a refusal nothing was running, and the quit is free.
        for refused in [false, true] {
            let mut f = if refused {
                busy_refusal()
            } else {
                fixture(vec![("one", "One")])
            };
            f.broker.lost(false);
            let expires = Instant::now() + Duration::from_secs(20);
            let progress = f.broker.begin_quit(None, expires);
            if refused {
                assert_eq!(progress.unwrap_err(), "backend_unavailable");
            } else {
                assert_eq!(progress.unwrap(), QuitProgress::Ready);
            }
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn an_update_waits_for_the_answer_about_a_cleanup_after_a_busy_refusal() {
        use crate::broker::update::UpdateStop;
        for cleaning in [false, true] {
            let mut f = busy_refusal();
            let expires = Instant::now() + Duration::from_secs(20);
            let UpdateStop::Waiting { pending, .. } = f.broker.begin_update(&[], expires).unwrap()
            else {
                panic!("cleaning {cleaning}: the update did not wait");
            };
            let proved = |f: &mut Fixture| f.broker.poll_update(pending.as_ref(), expires);
            assert!(!proved(&mut f).unwrap(), "cleaning {cleaning}");
            answer(&mut f, cleaning);
            if cleaning {
                assert!(!proved(&mut f).unwrap());
                f.send_changed("one", 0, State::Off, false);
            }
            assert!(proved(&mut f).unwrap(), "cleaning {cleaning}");
        }
    }

    #[test]
    fn quit_waits_for_a_dropped_profile_with_cleaning() {
        let mut f = fixture(vec![("one", "One")]);
        // Dropped with cleaning == true is the helper's cleaning-state shape:
        // not active either, so the selection is empty.
        f.send_changed("one", 0, State::Dropped, true);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(None, expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting for the cleaning profile, got {progress:?}");
        };
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // The teardown reaches Off without cleaning: the quit may conclude.
        f.send_changed("one", 0, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // An expired deadline errors instead of concluding.
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            f.broker.poll_quit(&pending, past).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_final_guard_waits_for_a_teardown_outside_the_stops() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // The registered stop reaches Off.
        f.send_changed("one", 1, State::Off, false);
        // A second profile has a teardown that the pending quit never registered.
        f.send_changed("two", 0, State::Disconnecting, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // Once the second teardown finishes, the quit may conclude.
        f.send_changed("two", 0, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    #[test]
    fn quit_refuses_a_disconnection_failure_without_concluding() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // The helper refuses the disconnect; the broker restores the session
        // and the quit must not conclude. ErrorCode::Unavailable avoids the
        // cleanup probe a ProfileBusy refusal would enqueue.
        f.send_failed(&request.id, protocol::ErrorCode::Unavailable);
        assert_eq!(f.broker.connections["one"].view.state, State::Connected);
        assert_eq!(f.broker.connections["one"].generation, 0);
        assert!(
            f.requests.try_recv().is_err(),
            "the refusal must not enqueue a cleanup probe"
        );
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // The restored session is active again: a fresh quit asks for
        // confirmation of the current selection instead of concluding.
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap(),
            QuitProgress::NeedsConfirmation(vec![target("one", "One")]),
        );
        // An expired deadline errors instead of concluding.
        let past = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            f.broker.poll_quit(&pending, past).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_generation_change_keeps_the_wait_alive_and_never_concludes() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // A stale generation behind the connection's: silently ignored, never
        // an update. The quit keeps waiting.
        f.send_changed("one", 0, State::Off, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // A wrong generation ahead of the connection's: the broker rejects the
        // message before it can become an update and closes the channel, the
        // same terminal outcome as helper loss (see
        // quit_errors_on_epoch_change_and_helper_loss). The guard rejects the
        // conclusion; the quit never reports success.
        f.send_changed("one", 99, State::Off, false);
        assert_eq!(
            f.broker.poll_quit(&pending, expires).unwrap_err(),
            "backend_unavailable"
        );
        // After the known loss, a fresh attempt is refused: the helper was lost
        // with an active/teardown session, so the VPN/cleanup proof is missing.
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_refuses_a_new_attempt_after_a_loss_with_an_active_vpn() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        // The helper dies while the VPN is connected. The states are rewritten
        // to HelperMissing, so no apparent actives remain.
        f.broker.lost(false);
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            f.broker
                .begin_quit(Some(&["one".into()]), expires)
                .unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            f.broker.begin_quit(Some(&[]), expires).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_refuses_a_new_attempt_after_a_loss_during_a_pending_quit() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_quit(Some(&["one".into()]), expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // The channel dies mid-wait; the pending teardown was never proven.
        f.broker.lost(false);
        assert_eq!(
            f.broker.poll_quit(&pending, expires).unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
    }

    #[test]
    fn quit_refuses_after_startup_loses_a_previous_session_finishing() {
        let (send_request, _requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        let mut broker = Broker::new(
            Some(Client::fixture_channels(send_request, replies)),
            Secrets,
        );
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        send_reply
            .send(Message::PreviousSessionFinishing {
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
            })
            .unwrap();
        broker.poll();
        assert!(broker.waiting_previous);
        assert_eq!(
            broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );

        // The helper times out before giving us a snapshot about its previous
        // session, so an empty local profile list is not proof of teardown.
        broker.startup = Instant::now();
        broker.poll();
        for _ in 0..2 {
            assert_eq!(
                broker.begin_quit(None, expires).unwrap_err(),
                "backend_unavailable"
            );
        }
    }

    /// Installs a fresh client, alive and not ready, the way the recovery
    /// test does: the normal poll path will then serve the initial snapshot.
    fn fresh_client(
        broker: &mut Broker<Secrets>,
    ) -> (mpsc::Receiver<Request>, mpsc::SyncSender<Message>) {
        let (send_request, requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        broker.client = Some(Client::fixture_channels(send_request, replies));
        broker.dead = false;
        broker.ready = false;
        broker.startup = Instant::now() + Duration::from_secs(5);
        (requests, send_reply)
    }

    /// Serves the complete, compatible initial snapshot the recovery path uses.
    fn send_initial_snapshot(replies: mpsc::SyncSender<Message>) {
        replies
            .send(Message::Snapshot {
                id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
                build: None,
                profiles: vec![profile("one", "One")],
                connections: vec![protocol::TunnelStatus {
                    id: "one".into(),
                    generation: 0,
                    state: State::Off,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                }],
            })
            .unwrap();
    }

    /// A previous session the helper reported as finishing, then the channel
    /// dies with `Fatal`. The terminal transition must keep the previous-session
    /// evidence before erasing the transitory state.
    #[test]
    fn quit_refuses_after_previous_session_finishing_then_fatal() {
        let (send_request, _requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        let mut broker = Broker::new(
            Some(Client::fixture_channels(send_request, replies)),
            Secrets,
        );
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        send_reply
            .send(Message::PreviousSessionFinishing {
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
            })
            .unwrap();
        broker.poll();
        assert!(broker.waiting_previous);
        // The terminal transition must keep the proof before clearing state:
        // the helper is still labeled for the previous session.
        send_reply
            .send(Message::Fatal {
                error: protocol::ErrorCode::Unavailable,
            })
            .unwrap();
        broker.poll();
        assert!(!broker.waiting_previous);
        assert!(broker.dead);
        assert_eq!(broker.helper, "previous_session_finishing");
        assert!(
            broker.quit_needs_snapshot,
            "the terminal transition must keep the proof"
        );
        assert_eq!(
            broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            broker.begin_quit(Some(&[]), expires).unwrap_err(),
            "backend_unavailable"
        );
        // A complete, compatible initial snapshot is the fresh proof.
        let (requests, fresh_replies) = fresh_client(&mut broker);
        send_initial_snapshot(fresh_replies);
        broker.poll();
        let request = requests.recv().unwrap();
        assert_eq!(request.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let request = requests.recv().unwrap();
        assert_eq!(request.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        #[cfg(target_os = "linux")]
        let request = requests.recv().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(request.id, protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID);
        assert!(!broker.quit_needs_snapshot);
        assert_eq!(
            broker.begin_quit(None, expires).unwrap(),
            QuitProgress::Ready
        );
        assert_eq!(
            broker.begin_quit(Some(&[]), expires).unwrap(),
            QuitProgress::Ready
        );
    }

    /// The divergent-protocol notice: the quit proof stays missing even though
    /// the helper keeps its incompatibility handling (the message is rejected,
    /// the helper is not labeled outdated).
    #[test]
    fn quit_refuses_after_a_divergent_protocol_previous_session_notice() {
        let (send_request, requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        let mut broker = Broker::new(
            Some(Client::fixture_channels(send_request, replies)),
            Secrets,
        );
        let initial = requests.try_recv().unwrap();
        assert_eq!(initial.id, protocol::WAIT_CAPABILITY_SNAPSHOT_ID);
        let expires = Instant::now() + Duration::from_secs(2);
        send_reply
            .send(Message::PreviousSessionFinishing {
                protocol_version: protocol::VERSION + 1,
                version: crate::identifiers::COMPONENT_VERSION.into(),
            })
            .unwrap();
        broker.poll();
        assert!(broker.dead);
        assert!(!broker.ready);
        assert_eq!(broker.helper, "missing");
        assert!(
            broker.quit_needs_snapshot,
            "the divergent notice must arm the refusal"
        );
        assert_eq!(
            broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            broker.begin_quit(Some(&[]), expires).unwrap_err(),
            "backend_unavailable"
        );
        assert!(
            requests.try_recv().is_err(),
            "the divergent notice must not send anything"
        );
        // A complete, compatible initial snapshot is the fresh proof.
        let (fresh_requests, fresh_replies) = fresh_client(&mut broker);
        send_initial_snapshot(fresh_replies);
        broker.poll();
        let request = fresh_requests.recv().unwrap();
        assert_eq!(request.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let request = fresh_requests.recv().unwrap();
        assert_eq!(request.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        #[cfg(target_os = "linux")]
        let request = fresh_requests.recv().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(request.id, protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID);
        assert!(!broker.quit_needs_snapshot);
        assert_eq!(
            broker.begin_quit(None, expires).unwrap(),
            QuitProgress::Ready
        );
    }

    /// The divergent-version notice: the quit proof stays missing, and the
    /// outdated-helper handling (the helper label and `lost(true)`) is kept.
    #[test]
    fn quit_refuses_after_an_outdated_version_previous_session_notice() {
        let (send_request, requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        let mut broker = Broker::new(
            Some(Client::fixture_channels(send_request, replies)),
            Secrets,
        );
        let initial = requests.try_recv().unwrap();
        assert_eq!(initial.id, protocol::WAIT_CAPABILITY_SNAPSHOT_ID);
        let expires = Instant::now() + Duration::from_secs(2);
        send_reply
            .send(Message::PreviousSessionFinishing {
                protocol_version: protocol::VERSION,
                version: "000.0.0-fictional-version".into(),
            })
            .unwrap();
        broker.poll();
        assert!(broker.dead);
        assert!(!broker.ready);
        assert_eq!(broker.helper, "outdated");
        assert!(
            broker.quit_needs_snapshot,
            "the outdated notice must arm the refusal"
        );
        assert_eq!(
            broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        assert_eq!(
            broker.begin_quit(Some(&[]), expires).unwrap_err(),
            "backend_unavailable"
        );
        assert!(
            requests.try_recv().is_err(),
            "the outdated notice must not send anything"
        );
        // A complete, compatible initial snapshot is the fresh proof.
        let (fresh_requests, fresh_replies) = fresh_client(&mut broker);
        send_initial_snapshot(fresh_replies);
        broker.poll();
        let request = fresh_requests.recv().unwrap();
        assert_eq!(request.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let request = fresh_requests.recv().unwrap();
        assert_eq!(request.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        #[cfg(target_os = "linux")]
        let request = fresh_requests.recv().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(request.id, protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID);
        assert!(!broker.quit_needs_snapshot);
        assert_eq!(
            broker.begin_quit(None, expires).unwrap(),
            QuitProgress::Ready
        );
    }

    #[test]
    fn quit_ready_when_a_channel_dies_after_the_connections_are_proven_off() {
        let mut f = fixture(vec![("one", "One")]);
        // No session was ever connected; the channel dies after the connections
        // were proven Off.
        f.broker.lost(false);
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap(),
            QuitProgress::Ready
        );
        assert_eq!(
            f.broker.begin_quit(Some(&[]), expires).unwrap(),
            QuitProgress::Ready
        );
    }

    #[test]
    fn quit_recovers_after_a_complete_initial_snapshot_is_accepted() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        f.broker.lost(false);
        // The fresh attempt is refused before the new snapshot is accepted.
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap_err(),
            "backend_unavailable"
        );
        // The helper comes back: a fresh client is installed and a complete,
        // compatible initial snapshot is served through the normal poll path.
        let (send_request, requests) = mpsc::sync_channel(32);
        let (send_reply, replies) = mpsc::sync_channel(64);
        f.broker.client = Some(Client::fixture_channels(send_request, replies));
        f.broker.dead = false;
        f.broker.ready = false;
        f.broker.startup = Instant::now() + Duration::from_secs(5);
        send_reply
            .send(Message::Snapshot {
                id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
                build: None,
                profiles: vec![profile("one", "One")],
                connections: vec![protocol::TunnelStatus {
                    id: "one".into(),
                    generation: 0,
                    state: State::Off,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                }],
            })
            .unwrap();
        f.broker.poll();
        // The accepted initial snapshot cleared the marker: the normal no-VPN
        // path is back, and the cleanup/failure probes were sent.
        let request = requests.recv().unwrap();
        assert_eq!(request.id, protocol::CLEANUP_PROBE_SNAPSHOT_ID);
        let request = requests.recv().unwrap();
        assert_eq!(request.id, protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID);
        #[cfg(target_os = "linux")]
        let request = requests.recv().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(request.id, protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID);
        assert_eq!(
            f.broker.begin_quit(None, expires).unwrap(),
            QuitProgress::Ready
        );
        assert_eq!(
            f.broker.begin_quit(Some(&[]), expires).unwrap(),
            QuitProgress::Ready
        );
    }

    // ── External quit entry (macOS applicationShouldTerminate: hook) ─────

    /// [E1] The external entry takes the live selection as the confirmation:
    /// one disconnect per active session, never a `NeedsConfirmation`, and
    /// the same proof gate concludes the wait.
    #[test]
    fn external_quit_disconnects_every_active_session_without_confirmation() {
        let mut f = fixture(vec![("one", "One"), ("two", "Two")]);
        f.send_changed("one", 0, State::Connected, false);
        f.send_changed("two", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_external_quit(expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("the external entry must never return NeedsConfirmation, got {progress:?}");
        };
        let sent = f.disconnect_requests();
        assert_eq!(sent.len(), 2);
        for request in &sent {
            assert!(matches!(
                request.command,
                protocol::Command::Disconnect { .. }
            ));
        }
        // The same generations the typed path records: nothing concludes
        // before every stop reaches Off without cleaning.
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("one", 1, State::Off, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("two", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    /// [E2] With no VPN the external entry exits at once: the direct no-VPN
    /// path, valid deadline, no helper required; an expired deadline still
    /// errors even there.
    #[test]
    fn external_quit_is_ready_when_nothing_is_pending_and_errors_when_expired() {
        let mut f = fixture(vec![("one", "One")]);
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            f.broker.begin_external_quit(expires).unwrap(),
            QuitProgress::Ready
        );
        let expired = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            f.broker.begin_external_quit(expired).unwrap_err(),
            "backend_unavailable"
        );
        assert!(
            f.requests.try_recv().is_err(),
            "the no-VPN path must send nothing"
        );
    }

    /// [E3] The proof gate applies unchanged: a helper lost with an active
    /// session, or a snapshot proof still missing at startup, errors the
    /// external entry even with no apparent actives.
    #[test]
    fn external_quit_refuses_when_the_proof_is_missing_or_the_helper_is_lost() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        // The helper dies while the VPN is connected; the states are
        // rewritten to HelperMissing, so no apparent actives remain.
        f.broker.lost(false);
        let expires = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            f.broker.begin_external_quit(expires).unwrap_err(),
            "backend_unavailable"
        );

        // A fresh broker whose channel never served the initial snapshot has
        // not proved there are no tunnels.
        let (send_request, _requests) = mpsc::sync_channel(32);
        let (_send_reply, replies) = mpsc::sync_channel(64);
        let mut broker = Broker::new(
            Some(Client::fixture_channels(send_request, replies)),
            Secrets,
        );
        assert_eq!(
            broker.begin_external_quit(expires).unwrap_err(),
            "backend_unavailable"
        );
    }

    /// A pending teardown with no active session is awaited as-is: the
    /// external entry never re-sends a disconnect and never confirms.
    #[test]
    fn external_quit_awaits_a_pending_teardown_without_resending() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        // "one" is already disconnecting before the external quit arrived.
        f.broker
            .dispatch(
                Command::Disconnect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let already = f.requests.recv().unwrap();
        assert!(matches!(
            already.command,
            protocol::Command::Disconnect { .. }
        ));
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_external_quit(expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting for the teardown, got {progress:?}");
        };
        assert!(
            f.requests.try_recv().is_err(),
            "the external entry must not send new commands"
        );
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        f.send_changed("one", 1, State::Off, false);
        assert!(
            f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
    }

    /// [E4] Without proof the external entry errors after its deadline even
    /// mid-teardown: the same shared guard the typed path uses.
    #[test]
    fn external_quit_errors_after_the_deadline_during_the_teardown() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_millis(20);
        let progress = f.broker.begin_external_quit(expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // The helper reports the disconnect but reports no completion.
        f.send_changed("one", 1, State::Disconnecting, false);
        assert!(
            !f.broker
                .poll_quit(&pending, Instant::now() + Duration::from_secs(2))
                .unwrap()
        );
        // After the deadline the quit errors instead of concluding.
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(
            f.broker.poll_quit(&pending, expires).unwrap_err(),
            "backend_unavailable"
        );
    }

    /// A helper lost mid-wait tears the external quit down with an error,
    /// exactly as it does the typed pending quit.
    #[test]
    fn external_quit_refuses_a_loss_during_a_pending_quit() {
        let mut f = fixture(vec![("one", "One")]);
        f.send_changed("one", 0, State::Connected, false);
        let expires = Instant::now() + Duration::from_secs(2);
        let progress = f.broker.begin_external_quit(expires).unwrap();
        let QuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        let request = f.requests.recv().unwrap();
        assert!(matches!(
            request.command,
            protocol::Command::Disconnect { .. }
        ));
        // The channel dies mid-wait; the pending teardown was never proven.
        f.broker.lost(false);
        assert_eq!(
            f.broker.poll_quit(&pending, expires).unwrap_err(),
            "backend_unavailable"
        );
        // A fresh attempt is refused too: the proof is missing.
        assert_eq!(
            f.broker.begin_external_quit(expires).unwrap_err(),
            "backend_unavailable"
        );
    }
}
