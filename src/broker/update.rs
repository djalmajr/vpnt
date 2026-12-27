//! The VPNs around an update of the app: off before the swap, with the proof of
//! the quit, and on again when the app stays.
use super::*;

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

impl<S: SecretStore> Broker<S> {
    /// Whether macOS or the helper is changing a profile or the component.
    pub(crate) fn operation_in_progress(&self) -> bool {
        self.administration.busy() || self.component.busy()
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
                let view = &connection.view;
                view.profile.kind != VpnKind::Ovpn
                    && (self.returning.contains(*id)
                        || self.is_arriving(id)
                        || connection.policy.redial.due().is_some()
                        || (view.state.active() && crate::update::returns(view)))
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

    #[cfg(not(target_os = "macos"))]
    fn is_arriving(&self, _: &str) -> bool {
        false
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
        if let Some(id) = next {
            self.returning.remove(&id);
            // A refusal shows on the card, as after a click.
            let _ = self.dispatch(Command::Connect { id }, Instant::now() + CONNECT_LIMIT);
        }
    }
}
