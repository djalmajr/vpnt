//! Deferred host work runs only while the desktop actor has no user request.
use super::*;
#[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
use crate::{localization::Locale, notifications::Notice};
use crate::{notifications::Notifier, preferences::ProbeInterval};
use std::collections::VecDeque;
#[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
use std::sync::atomic::Ordering;
#[cfg(any(test, feature = "desktop"))]
use std::sync::{Arc, atomic::AtomicBool};

#[cfg_attr(
    all(target_os = "linux", not(feature = "desktop")),
    allow(
        dead_code,
        reason = "generation/current are written by refresh_actions and read only by perform_automatic (desktop builds and macOS tests); on Linux without desktop perform_automatic is gated out, so the fields exist in tests but are never read"
    )
)]
pub(super) enum Action {
    Notify {
        id: String,
        #[cfg(any(test, feature = "desktop"))]
        generation: u64,
        #[cfg(any(test, feature = "desktop"))]
        current: Arc<AtomicBool>,
    },
    Approval {
        id: String,
        kind: super::approval_notice::ApprovalKind,
        #[cfg(any(test, feature = "desktop"))]
        generation: u64,
        #[cfg(any(test, feature = "desktop"))]
        current: Arc<AtomicBool>,
    },
    Reconnect {
        id: String,
        #[cfg(any(test, feature = "desktop"))]
        generation: u64,
    },
}
impl Action {
    fn key(&self) -> (&str, u8) {
        match self {
            Self::Notify { id, .. } => (id, 0),
            Self::Approval {
                id,
                kind: super::approval_notice::ApprovalKind::Start,
                ..
            } => (id, 1),
            Self::Approval {
                id,
                kind: super::approval_notice::ApprovalKind::Terminal,
                ..
            } => (id, 2),
            Self::Reconnect { id, .. } => (id, 3),
        }
    }
}
impl<S: SecretStore> Broker<S> {
    pub fn with_notifier(mut self, notifier: Box<dyn Notifier>) -> Self {
        self.notifier = notifier;
        self
    }
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub(crate) fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
    }
    /// A superseding user action abandons pending background reconnects even
    /// when the action itself is later refused or expires. Other profiles keep
    /// their work when the action addresses only one profile.
    pub(crate) fn interrupt_automatic(&mut self, command: &Command) {
        let target = match command {
            Command::Connect { id }
            | Command::Disconnect { id }
            | Command::Toggle { id }
            | Command::Reconnect { id }
            | Command::RemoveProfile { id }
            | Command::SaveSecrets { id, .. } => Some(id.as_str()),
            Command::SaveProfile { profile, .. } => Some(profile.id.as_str()),
            Command::DisconnectAll {}
            | Command::Quit {}
            | Command::InstallHelper {}
            | Command::RemoveHelper {} => None,
            Command::SetPreferences { preferences } if !preferences.reconnect => None,
            // The closed-dialog report never interrupts automatic work:
            // unlike Quit it addresses no profile and abandons nothing.
            Command::QuitDialogClosed {} => return,
            _ => return,
        };
        for (id, connection) in &mut self.connections {
            if target.is_none_or(|target| target == id)
                && connection.view.state == State::Unresponsive
            {
                connection.policy.tried(connection.generation);
            }
        }
        self.automatic.retain(|action| match action {
            Action::Reconnect { id, .. } => target.is_some_and(|target| target != id),
            Action::Notify { .. } | Action::Approval { .. } => true,
        });
    }
    pub(super) fn refresh_actions(&mut self) {
        // A removed profile takes its tracker (and its live tokens, via
        // `Drop`) with it; the broker map must not outlive the connection.
        let gone: Vec<String> = self
            .approval_notices
            .keys()
            .filter(|id| !self.connections.contains_key(id.as_str()))
            .cloned()
            .collect();
        for id in gone {
            self.approval_notices.remove(&id);
        }
        let mut pending = Vec::new();
        for (id, c) in &mut self.connections {
            let effects =
                c.policy
                    .observe(c.generation, c.view.state, c.failures, self.preferences);
            if let Some(current) = effects.notice {
                pending.push(Action::Notify {
                    id: id.clone(),
                    #[cfg(any(test, feature = "desktop"))]
                    generation: c.generation,
                    #[cfg(any(test, feature = "desktop"))]
                    current,
                });
                // Only `perform_automatic` reads the token; without it the
                // queued key alone keeps refresh and interruption unchanged.
                #[cfg(not(any(test, feature = "desktop")))]
                drop(current);
            }
            if let Some((kind, current)) = self
                .approval_notices
                .entry(id.clone())
                .or_default()
                .observe(
                    c.generation,
                    c.view.state,
                    c.view.failure,
                    self.preferences.notify,
                )
            {
                pending.push(Action::Approval {
                    id: id.clone(),
                    kind,
                    #[cfg(any(test, feature = "desktop"))]
                    generation: c.generation,
                    #[cfg(any(test, feature = "desktop"))]
                    current,
                });
                #[cfg(not(any(test, feature = "desktop")))]
                drop(current);
            }
            if effects.reconnect {
                pending.push(Action::Reconnect {
                    id: id.clone(),
                    #[cfg(any(test, feature = "desktop"))]
                    generation: c.generation,
                });
            }
        }
        for action in pending {
            self.automatic.retain(|old| {
                self.connections.contains_key(old.key().0) && old.key() != action.key()
            });
            self.automatic.push_back(action);
        }
    }
    pub(super) fn reconcile_interval(&mut self) {
        if !self.ready
            || self.component.busy()
            || self.sent_interval == Some(self.preferences.interval)
        {
            return;
        }
        // A fresh protocol-3 helper's production default is already ten seconds.
        if self.sent_interval.is_none() && self.preferences.interval == ProbeInterval::TEN {
            self.sent_interval = Some(ProbeInterval::TEN);
            return;
        }
        let Some(next) = self.next.checked_add(1) else {
            self.lost(false);
            return;
        };
        let request = Request {
            id: format!("preferences-{next}"),
            command: protocol::Command::SetProbeInterval {
                interval: self.preferences.interval,
            },
        };
        if self
            .client
            .as_ref()
            .is_none_or(|client| client.send(request).is_err())
        {
            self.lost(false);
            return;
        }
        self.next = next;
        self.sent_interval = Some(self.preferences.interval);
    }
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub(crate) fn perform_automatic(&mut self, current: impl Fn() -> bool) {
        self.poll();
        if !current() || !self.ready || self.component.busy() {
            return;
        }
        while let Some(action) = self.automatic.pop_front() {
            match action {
                Action::Notify {
                    id,
                    generation,
                    current: token,
                } => {
                    let Some(c) = self.connections.get(&id) else {
                        continue;
                    };
                    if !self.preferences.notify
                        || c.generation != generation
                        || c.view.state != State::Unresponsive
                        || !token.load(Ordering::Acquire)
                    {
                        continue;
                    }
                    let messages = self.locale.native();
                    self.notifier.send(Notice {
                        id: format!("{id}-{generation}"),
                        title: messages.unresponsive_title,
                        body: messages
                            .unresponsive_body
                            .replace("{profile}", &c.view.profile.name),
                        current: token,
                    });
                    return;
                }
                Action::Approval {
                    id,
                    kind,
                    generation,
                    current: token,
                } => {
                    let Some(c) = self.connections.get(&id) else {
                        continue;
                    };
                    // The token is the preference gate: `observe` revokes
                    // it when the preference is off (the SetPreferences
                    // dispatch refreshes actions before returning), and the
                    // kernel rechecks it before delivery.
                    let episode_current = match kind {
                        super::approval_notice::ApprovalKind::Start => {
                            c.view.state == State::AwaitingApproval
                        }
                        super::approval_notice::ApprovalKind::Terminal => {
                            c.view.state == State::CredentialsRejected
                                && c.view.failure.is_some_and(|failure| {
                                    failure.code == protocol::ErrorCode::ApprovalNotReceived
                                })
                        }
                    };
                    if c.generation != generation
                        || !episode_current
                        || !token.load(Ordering::Acquire)
                    {
                        continue;
                    }
                    let messages = self.locale.native();
                    let (title, body) = match kind {
                        super::approval_notice::ApprovalKind::Start => {
                            (messages.approval_start_title, messages.approval_start_body)
                        }
                        super::approval_notice::ApprovalKind::Terminal => (
                            messages.approval_terminal_title,
                            messages.approval_terminal_body,
                        ),
                    };
                    self.notifier.send(Notice {
                        id: format!("{id}-{generation}-{}", kind.suffix()),
                        title,
                        body: body.replace("{profile}", &c.view.profile.name),
                        current: token,
                    });
                    return;
                }
                Action::Reconnect { id, generation } => {
                    let Some(c) = self.connections.get_mut(&id) else {
                        continue;
                    };
                    if c.generation != generation {
                        continue;
                    }
                    if !self.preferences.reconnect
                        || c.view.state != State::Unresponsive
                        || c.failures != 3
                        || !c.view.has_password
                        || (c.view.profile.kind == VpnKind::Ipsec && !c.view.has_psk)
                    {
                        c.policy.unqueue();
                        continue;
                    }
                    if self.editing(&id) {
                        self.automatic
                            .push_back(Action::Reconnect { id, generation });
                        return;
                    }
                    self.connections
                        .get_mut(&id)
                        .unwrap()
                        .policy
                        .tried(generation);
                    let result = self.connect_guarded(
                        &id,
                        true,
                        Instant::now() + Duration::from_secs(9),
                        &current,
                    );
                    if result == Err("operation_canceled") {
                        if let Some(c) = self.connections.get_mut(&id)
                            && c.generation == generation
                        {
                            c.policy.defer(generation);
                        }
                        self.automatic
                            .push_front(Action::Reconnect { id, generation });
                    }
                    return;
                }
            }
        }
    }
}

pub(super) fn queue() -> VecDeque<Action> {
    VecDeque::new()
}
