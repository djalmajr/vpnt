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
    Dropped {
        id: String,
        kind: super::behavior::DropNotice,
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
            Self::Dropped {
                id,
                kind: super::behavior::DropNotice::NeedsApproval,
                ..
            } => (id, 4),
            Self::Dropped {
                id,
                kind: super::behavior::DropNotice::GaveUp,
                ..
            } => (id, 5),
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
        #[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
        self.observe_arrival_language();
    }
    /// A superseding user action abandons pending background reconnects even
    /// when the action itself is later refused or expires. Other profiles keep
    /// their work when the action addresses only one profile. On Linux the
    /// install/remove helper commands are the exception: they end in
    /// `unsupported` without doing any work, so they abandon nothing.
    pub(crate) fn interrupt_automatic(&mut self, command: &Command) {
        // Linux: install/remove end in `unsupported` before doing any work —
        // the same command set the Linux guards in `Broker::dispatch` and the
        // desktop actor's `begin_change` refuse — so they address no profile
        // and must not abandon a pending automatic reconnect either.
        // `EnrollHelper` needs no arm: it falls through to `_ => return`
        // below. On macOS the component operation is real work and keeps
        // interrupting through the `None` arm.
        #[cfg(target_os = "linux")]
        if matches!(
            command,
            Command::InstallHelper {} | Command::RemoveHelper {}
        ) {
            return;
        }
        #[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
        self.observe_arrival_command(command);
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
            if target.is_some_and(|target| target != id) {
                continue;
            }
            if connection.view.state == State::Unresponsive {
                connection.policy.tried(connection.generation);
            }
            // The wait after a drop ends with the action too, in any state.
            // Saving does not ask for the tunnel to stop and connecting asks
            // for it to be up, so one that is up keeps its right to come back.
            if matches!(
                command,
                Command::SetPreferences { .. }
                    | Command::Connect { .. }
                    | Command::SaveProfile { .. }
                    | Command::SaveSecrets { .. }
            ) {
                connection.policy.redial.cancel_wait();
            } else {
                connection.policy.redial.forget();
            }
        }
        // The person decided about a VPN that an update would turn on again.
        // Saving something is not such a decision.
        if !matches!(
            command,
            Command::SetPreferences { .. }
                | Command::SaveProfile { .. }
                | Command::SaveSecrets { .. }
        ) {
            self.returning
                .retain(|id| target.is_some_and(|target| target != id));
        }
        self.automatic.retain(|action| match action {
            Action::Reconnect { id, .. } => target.is_some_and(|target| target != id),
            Action::Notify { .. } | Action::Approval { .. } | Action::Dropped { .. } => true,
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
        let now = self.now();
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
                    c.view.failure.clone(),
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
            if let Some((kind, current)) =
                c.policy
                    .redial
                    .observe(c.generation, &c.view, self.preferences, now)
            {
                pending.push(Action::Dropped {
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
        if !current() || self.component.busy() {
            return;
        }
        // A lost helper ends the wait after a drop; that notice needs no helper.
        if !self.ready && !matches!(self.automatic.front(), Some(Action::Dropped { .. })) {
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
                                && c.view.failure.as_ref().is_some_and(|failure| {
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
                Action::Dropped {
                    id,
                    kind,
                    generation,
                    current: token,
                } => {
                    let Some(c) = self.connections.get(&id) else {
                        continue;
                    };
                    // `observe` revokes the token when the VPN comes back, the
                    // generation moves on or the preference goes off. Nobody
                    // holds the token of a VPN that an update turned off, so
                    // the preference is read here too.
                    if !self.preferences.notify
                        || c.generation != generation
                        || !token.load(Ordering::Acquire)
                    {
                        continue;
                    }
                    let messages = self.locale.native();
                    let (title, body) = match kind {
                        super::behavior::DropNotice::NeedsApproval => {
                            (messages.drop_approval_title, messages.drop_approval_body)
                        }
                        super::behavior::DropNotice::GaveUp => {
                            (messages.drop_gave_up_title, messages.drop_gave_up_body)
                        }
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
                    self.mark_sent(&id, generation);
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
        self.redial(&current);
    }
    /// The connect moved the profile past `before`: the attempt is in flight.
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    fn mark_sent(&mut self, id: &str, before: u64) {
        if let Some(c) = self.connections.get_mut(id)
            && c.generation != before
        {
            c.policy.redial.sent(c.generation);
        }
    }
    /// Send the connect whose wait after a drop ended first, at most one per
    /// pass. A wait that is over holds while the network is still being
    /// cleaned or the profile is being edited.
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    fn redial(&mut self, current: &dyn Fn() -> bool) {
        // A profile saved in the middle of its wait may now ask for approval
        // on the phone: that wait ends here with the notice, never a connect.
        let mut ended = false;
        for c in self.connections.values_mut() {
            if c.view.profile.kind == VpnKind::Ovpn && c.policy.redial.due().is_some() {
                c.policy.redial.needs_approval();
                ended = true;
            }
        }
        if ended {
            self.refresh_actions();
        }
        let now = self.now();
        let due = self
            .connections
            .iter()
            .filter(|(id, c)| !c.view.cleaning && !self.editing(id))
            .filter_map(|(id, c)| Some((c.policy.redial.due()?, id, c.generation)))
            .filter(|(due, ..)| *due <= now)
            .min_by_key(|(due, ..)| *due)
            .map(|(_, id, generation)| (id.clone(), generation));
        let Some((id, generation)) = due else {
            return;
        };
        let expires = Instant::now() + Duration::from_secs(9);
        let result = self.connect_guarded(&id, true, expires, current);
        self.mark_sent(&id, generation);
        if let Err(error) = result
            && let Some(c) = self.connections.get_mut(&id)
        {
            c.policy.redial.unsent(error, now);
        }
        self.refresh_actions();
    }
}

pub(super) fn queue() -> VecDeque<Action> {
    VecDeque::new()
}

// VPT-84: the Linux interrupt guard and its control. The macOS reconnect
// suite (src/broker/tests/automatic_reconnect.rs) builds through the helper
// Peer, which is a macOS test module only; on Linux the broker has no helper
// client, so the fixture constructs the connections the snapshot path would
// carry (src/broker/snapshot.rs) and queues the action `refresh_actions`
// would queue from the `observe` effect (automatic.rs below).
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::{
        Broker, Command, Connection, Credentials, Preferences, SecretStore, State, VpnKind,
        VpnView, behavior,
    };
    use super::*;
    use crate::{model::Profile, preferences::ProbeInterval, secrets::SecretError};

    /// The fixture never connects, so no credential may be touched.
    struct NoSecrets;
    impl SecretStore for NoSecrets {
        fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
            Ok(true)
        }
        fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
            panic!("this fixture never connects")
        }
        fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
            panic!("this fixture never saves")
        }
        fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
            panic!("this fixture never removes")
        }
    }

    fn profile(id: &str) -> Profile {
        Profile {
            id: id.to_string(),
            name: id.to_string(),
            kind: VpnKind::Ssl,
            gateway: "vpn.example.test".to_string(),
            username: "user".to_string(),
            networks: vec![],
            dns_domains: vec![],
            port: 443,
            certificate: String::new(),
            probe_host: "198.51.100.1".to_string(),
            probe_port: 443,
            probe_method: "ping_tcp".to_string(),
            ovpn: None,
        }
    }

    fn reconnect_preferences() -> Preferences {
        Preferences {
            interval: ProbeInterval::TEN,
            notify: false,
            reconnect: true,
            startup: false,
        }
    }

    /// Two Unresponsive connections at failures 3 with the reconnect
    /// preference on: the state in which `refresh_actions` queues one
    /// automatic attempt per profile. Two profiles because the `None` target
    /// of the interrupting commands addresses every profile at once.
    fn pending_reconnect_pair() -> Broker<NoSecrets> {
        let mut broker = Broker::new(None, NoSecrets);
        // The production trigger, proven on a throwaway policy so the tested
        // connections keep a clean policy: the probe in the tests can tell
        // `tried` (which blocks a re-queue) from untouched.
        let mut trigger = behavior::Policy::default();
        assert!(
            trigger
                .observe(1, State::Unresponsive, 3, reconnect_preferences())
                .reconnect,
            "the fixture precondition: failures 3 on an Unresponsive connection must queue an automatic attempt"
        );
        for id in ["one", "two"] {
            broker.connections.insert(
                id.to_string(),
                Connection {
                    view: VpnView {
                        cleaning: false,
                        cleanup_verifying: false,
                        profile: profile(id),
                        attempt: 0,
                        state: State::Unresponsive,
                        failure: None,
                        notice_dismissed: false,
                        retry_at: None,
                        test: None,
                        has_password: true,
                        has_psk: false,
                        log: vec![],
                    },
                    generation: 1,
                    token_module: None,
                    pending: None,
                    failures: 3,
                    policy: behavior::Policy::default(),
                    transitions: 0,
                    is_note_local: false,
                    test_since: None,
                },
            );
            broker.automatic.push_back(Action::Reconnect {
                id: id.to_string(),
                generation: 1,
            });
        }
        broker
    }

    fn reconnect_queued(broker: &Broker<NoSecrets>, id: &str) -> bool {
        broker
            .automatic
            .iter()
            .any(|action| matches!(action, Action::Reconnect { id: queued, .. } if queued == id))
    }

    /// The helper commands that end in `unsupported` on Linux leave a pending
    /// automatic reconnect pending: neither the queued actions nor the
    /// policies of the Unresponsive connections change.
    #[test]
    fn linux_helper_commands_leave_a_pending_reconnect_pending() {
        let mut broker = pending_reconnect_pair();
        assert!(reconnect_queued(&broker, "one"), "fixture precondition");
        assert!(reconnect_queued(&broker, "two"), "fixture precondition");
        broker.interrupt_automatic(&Command::InstallHelper {});
        assert!(
            reconnect_queued(&broker, "one") && reconnect_queued(&broker, "two"),
            "InstallHelper abandoned the pending automatic reconnect"
        );
        broker.interrupt_automatic(&Command::RemoveHelper {});
        assert!(
            reconnect_queued(&broker, "one") && reconnect_queued(&broker, "two"),
            "RemoveHelper abandoned the pending automatic reconnect"
        );
        // The policies were not marked tried either: with a clean policy the
        // next observe still queues the attempt for both profiles.
        for id in ["one", "two"] {
            let effects = broker
                .connections
                .get_mut(id)
                .expect("the fixture inserts both profiles")
                .policy
                .observe(1, State::Unresponsive, 3, reconnect_preferences());
            assert!(
                effects.reconnect,
                "InstallHelper/RemoveHelper marked {id}'s policy as tried"
            );
        }
    }

    /// Control: a command that really supersedes the background work still
    /// interrupts, so the test above does not pass vacuously.
    #[test]
    fn linux_disconnect_all_still_interrupts_the_pending_reconnect() {
        let mut broker = pending_reconnect_pair();
        broker.interrupt_automatic(&Command::DisconnectAll {});
        assert!(
            !reconnect_queued(&broker, "one") && !reconnect_queued(&broker, "two"),
            "DisconnectAll must still abandon the pending automatic reconnect"
        );
        for id in ["one", "two"] {
            let effects = broker
                .connections
                .get_mut(id)
                .expect("the fixture inserts both profiles")
                .policy
                .observe(1, State::Unresponsive, 3, reconnect_preferences());
            assert!(
                !effects.reconnect,
                "DisconnectAll did not mark {id}'s policy as tried"
            );
        }
    }
}
