//! The VPNs around an update of the app: off before the swap, with the proof of
//! the quit, and on again when the app stays.
use super::{automatic::Action, behavior::DropNotice, *};
use protocol::{ErrorCode, Step};
use std::sync::{Arc, atomic::AtomicBool};

/// How long a connect made for the person may take to start, as one they ask.
const CONNECT_LIMIT: Duration = Duration::from_secs(119);

/// What the confirmation of an update did.
#[derive(Debug)]
pub enum UpdateStop<P> {
    /// The confirmed VPNs are not the present ones: nothing was sent.
    Changed,
    /// Every active VPN was told to stop. `None` when none was active: there is
    /// still a proof to make.
    Waiting {
        again: Vec<String>,
        pending: Option<P>,
    },
    /// Some VPNs may have been told to stop, and one could not be.
    Broken { again: Vec<String> },
}

/// What became of the connect of a VPN that an update turned off.
#[derive(Eq, PartialEq)]
pub(super) enum Return {
    Sent,
    /// It stays off, and the person was told why.
    Refused,
    /// The helper was lost and nothing was sent: it still has to come back.
    Lost,
}

impl<S: SecretStore> Broker<S> {
    /// Whether macOS or the helper is changing a profile or the component.
    pub(crate) fn operation_in_progress(&self) -> bool {
        self.administration.busy() || self.component.busy()
    }

    /// Whether this VPN comes back by itself: an update turned it off and it
    /// is still owed, it is arriving from a former app, a redial is marked,
    /// or it is up and the app may turn it on again. The one filter both
    /// `begin_update` (for the list it owes) and `idle_for_update` use;
    /// `begin_update` alone keeps OpenVPN out of that list.
    fn comes_back_alone(&self, id: &str, connection: &super::Connection) -> bool {
        self.returning.contains(id)
            || self.is_arriving(id)
            || connection.policy.redial.due().is_some()
            || (connection.view.state.active() && crate::update::returns(&connection.view))
    }

    /// Whether the automatic mode may act: nothing active, pending or
    /// unanswered about a teardown (`quit_gate` says `None`), no VPN that
    /// comes back by itself — OpenVPN waiting to redial included — no
    /// operation in progress, and no VPN waiting on a secret with a
    /// request still in course. A `quit_gate` error is not idle.
    pub(crate) fn idle_for_update(&mut self, expires: Instant) -> bool {
        if !matches!(self.quit_gate(expires), Ok(None)) {
            return false;
        }
        if self.operation_in_progress() {
            return false;
        }
        if self.connections.values().any(|connection| {
            connection.view.state == State::MissingSecret && connection.pending.is_some()
        }) {
            return false;
        }
        !self
            .connections
            .iter()
            .any(|(id, connection)| self.comes_back_alone(id, connection))
    }

    /// Turns every active VPN off, when `confirmed` is the present selection.
    pub(crate) fn begin_update(
        &mut self,
        confirmed: &[String],
        expires: Instant,
    ) -> Result<UpdateStop<PendingQuit>, &'static str> {
        let (targets, teardown) = match self.quit_gate(expires)? {
            Some(selection) => (selection.targets, selection.teardown),
            None => (Vec::new(), Vec::new()),
        };
        let present: BTreeSet<_> = targets.iter().map(|target| &target.id).collect();
        if present != confirmed.iter().collect() {
            return Ok(UpdateStop::Changed);
        }
        // Read before the disconnects, which end the waits after a drop.
        let again: Vec<String> = self
            .connections
            .iter()
            .filter(|(id, connection)| {
                connection.view.profile.kind != VpnKind::Ovpn
                    && self.comes_back_alone(id, connection)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if targets.is_empty() && teardown.is_empty() {
            self.interrupt_automatic(&Command::Quit {});
            let pending = None;
            return Ok(UpdateStop::Waiting { again, pending });
        }
        let progress = if targets.is_empty() {
            Ok(self.await_teardown(teardown))
        } else {
            self.disconnect_selection(targets, teardown, expires)
        };
        Ok(match progress {
            Ok(QuitProgress::Waiting(pending)) => UpdateStop::Waiting {
                again,
                pending: Some(pending),
            },
            _ => UpdateStop::Broken { again },
        })
    }

    /// Whether every VPN is off now.
    pub(crate) fn poll_update(
        &mut self,
        pending: Option<&PendingQuit>,
        expires: Instant,
    ) -> Result<bool, &'static str> {
        match pending {
            Some(pending) => self.poll_quit(pending, expires),
            None => self.quit_gate(expires).map(|active| active.is_none()),
        }
    }

    /// The app stays: these VPNs come back as soon as each of them is off.
    pub(crate) fn come_back(&mut self, ids: Vec<String>) {
        #[cfg(all(test, target_os = "macos"))]
        self.let_go_of_a_lost_fixture();
        self.returning.extend(ids);
    }

    /// Connects one VPN that has to come back, by the command of the person.
    /// It leaves the list before that, so it is connected at most once.
    pub(crate) fn connect_returning(&mut self) {
        if self.returning.is_empty() || !self.ready || self.component.busy() {
            return;
        }
        let connections = &self.connections;
        self.returning.retain(|id| {
            connections.get(id).is_some_and(|connection| {
                connection.view.profile.kind != VpnKind::Ovpn && !connection.view.state.active()
            })
        });
        let teardowns = self.pending_teardowns();
        let next = self
            .returning
            .iter()
            .find(|id| !self.editing(id) && teardowns.iter().all(|(other, _)| other != *id))
            .cloned();
        let Some(id) = next else {
            return;
        };
        self.returning.remove(&id);
        if self.turn_on_again(&id) == Return::Lost {
            self.returning.insert(id);
        }
    }

    /// Connects, by the command of the person, one VPN that an update turned
    /// off. The app does this before the swap when it stays, and the new app
    /// after it.
    pub(super) fn turn_on_again(&mut self, id: &str) -> Return {
        let connect = Command::Connect { id: id.into() };
        if let Err(error) = self.dispatch(connect, Instant::now() + CONNECT_LIMIT) {
            self.poll();
            if !self.ready {
                return Return::Lost;
            }
            let code = match error {
                "secret_denied" => ErrorCode::PermissionDenied,
                "invalid_secret" => ErrorCode::InvalidSecret,
                _ => ErrorCode::Unavailable,
            };
            self.did_not_return(id, error, Some((code, Step::Profile)));
            return Return::Refused;
        }
        let Some(connection) = self.connections.get_mut(id) else {
            return Return::Refused;
        };
        if let Some(pending) = &mut connection.pending {
            pending.is_return = true;
        }
        // It has a state of its own, already on the card.
        if connection.view.state == State::MissingSecret {
            self.did_not_return(id, "missing_secret", None);
            return Return::Refused;
        }
        Return::Sent
    }

    /// Nobody waits for the answer of this connect, so a refusal goes to the
    /// card, to the log and to the notice of a redial that gave up. The app
    /// does not try again. The step tells who refused: `Profile` for the app,
    /// `Runtime` for the helper.
    pub(super) fn did_not_return(
        &mut self,
        id: &str,
        error: &str,
        reason: Option<(ErrorCode, Step)>,
    ) {
        self.diagnostic_output.record(format!(
            "vpnt: broker: command=connect event=not_returned id={id} error={error}"
        ));
        // What the helper said meanwhile is newer than the refusal: the VPN is
        // on, or a cleanup of it still has to end.
        let is_settling = self
            .pending_teardowns()
            .iter()
            .any(|(other, _)| other == id);
        let Some(connection) = self.connections.get_mut(id) else {
            return;
        };
        if is_settling || connection.view.state.active() {
            return;
        }
        if let Some((code, step)) = reason {
            let failure = FailureView {
                code,
                step,
                conflict: None,
            };
            // One that had dropped gets a new entry in its log too.
            set_state(connection, State::Off);
            transition(connection, State::Dropped, Some(failure));
            connection.is_note_local = true;
        }
        if self.preferences.notify {
            self.automatic.push_back(Action::Dropped {
                id: id.to_owned(),
                kind: DropNotice::GaveUp,
                generation: connection.generation,
                current: Arc::new(AtomicBool::new(true)),
            });
        }
        self.refresh_actions();
    }

    /// A closed client is replaced once its program ended. A fixture made of
    /// channels has no program that could end.
    #[cfg(all(test, target_os = "macos"))]
    fn let_go_of_a_lost_fixture(&mut self) {
        let is_fixture = |client: &Client| client.fixture_build().is_none();
        if self.dead && self.retry.is_some() && self.client.as_ref().is_some_and(is_fixture) {
            self.client = None;
        }
    }
}
