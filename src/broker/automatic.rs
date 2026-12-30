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
    /// A new request starts: who an earlier one found waiting is not its
    /// business, also when that one was refused before it ran.
    #[cfg(feature = "desktop")]
    pub(crate) fn begin_request(&mut self) {
        self.disconnect_all_waiting.clear();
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
        // `DisconnectAll` also disconnects the VPNs waiting for an automatic
        // attempt, but the loop below forgets those waits: keep who was
        // waiting before that. The second interruption of the same request
        // (the actor, then `dispatch`) adds nothing twice.
        if matches!(command, Command::DisconnectAll {}) {
            for (id, connection) in &self.connections {
                if connection.policy.redial.due().is_some()
                    && !self.disconnect_all_waiting.contains(id)
                {
                    self.disconnect_all_waiting.push(id.clone());
                }
            }
        }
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

    // VPT-178: `retry_at` in the portrait and `DisconnectAll` over a wait.
    // The fixture drives the real dispatch, the real helper messages and the
    // real `Redial` wait; only the wait clock is frozen.
    struct RetrySecrets;
    impl SecretStore for RetrySecrets {
        fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
            Ok(true)
        }
        fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
            Ok(Credentials {
                password: "fixture-secret".into(),
                psk: "fixture-psk".into(),
            })
        }
        fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
            Ok(())
        }
        fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
            Ok(())
        }
    }

    fn retry_profile(id: &str, kind: &str) -> Profile {
        serde_json::from_value(serde_json::json!({
            "id": id, "name": id, "kind": kind, "gateway": "vpn.example.test",
            "username": "fixture", "networks": [], "port": 443, "certificate": "",
            "probeHost": "192.0.2.1", "probePort": 8443, "probeMethod": "tcp",
        }))
        .unwrap()
    }

    struct RetryFixture {
        broker: Broker<RetrySecrets>,
        requests: std::sync::mpsc::Receiver<Request>,
        messages: std::sync::mpsc::SyncSender<Message>,
    }

    impl RetryFixture {
        fn new(profiles: &[(&str, &str)]) -> Self {
            let (requests, received) = std::sync::mpsc::sync_channel(32);
            let (messages, output) = std::sync::mpsc::sync_channel(32);
            let mut fixture = Self {
                broker: Broker::new(
                    Some(Client::fixture_channels(requests, output)),
                    RetrySecrets,
                ),
                requests: received,
                messages,
            };
            fixture.helper(Message::Snapshot {
                id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
                protocol_version: protocol::VERSION,
                version: crate::identifiers::COMPONENT_VERSION.into(),
                build: None,
                profiles: profiles
                    .iter()
                    .map(|(id, kind)| retry_profile(id, kind))
                    .collect(),
                connections: profiles
                    .iter()
                    .map(|(id, _)| protocol::TunnelStatus {
                        id: (*id).into(),
                        generation: 0,
                        state: State::Off,
                        failures: 0,
                        cleaning: false,
                        failure: None,
                    })
                    .collect(),
            });
            fixture
        }

        fn helper(&mut self, message: Message) {
            self.messages.send(message).unwrap();
            self.broker.poll();
        }

        fn dispatch(&mut self, command: Command) -> Snapshot {
            self.broker
                .dispatch(command, Instant::now() + Duration::from_secs(30))
                .unwrap()
        }

        fn changed(&mut self, id: &str, generation: u64, state: State) {
            self.helper(Message::Changed {
                profile_id: id.into(),
                generation,
                state,
                failures: 0,
                cleaning: false,
                failure: None,
                test: None,
            });
        }

        /// Drain the helper requests once, keeping the last connect
        /// generation per profile.
        fn connect_generations(&mut self) -> std::collections::BTreeMap<String, u64> {
            let mut generations = std::collections::BTreeMap::new();
            for request in self.requests.try_iter() {
                if let protocol::Command::Connect { id, generation, .. } = request.command {
                    generations.insert(id, generation);
                }
            }
            generations
        }

        /// Bring `id` up, freeze the wait clock, then drop it: the first
        /// wait after a drop is 15 seconds.
        fn drop_waiting(&mut self, id: &str, generation: u64) {
            self.changed(id, generation, State::Verifying);
            self.changed(id, generation, State::Connected);
            self.broker.test_now = Some(Instant::now());
            self.changed(id, generation, State::Dropped);
        }

        fn retry_at(&mut self, id: &str) -> Option<u64> {
            self.broker
                .snapshot()
                .vpns
                .into_iter()
                .find(|vpn| vpn.profile.id == id)
                .and_then(|vpn| vpn.retry_at)
        }
    }

    fn set_reconnect(fixture: &mut RetryFixture, reconnect: bool) {
        fixture.dispatch(Command::SetPreferences {
            preferences: Preferences {
                interval: ProbeInterval::TEN,
                notify: false,
                reconnect,
                startup: false,
            },
        });
    }

    #[test]
    fn retry_at_is_the_next_try_15_seconds_ahead_and_stable() {
        let mut fixture = RetryFixture::new(&[("one", "ssl"), ("two", "ssl")]);
        set_reconnect(&mut fixture, true);
        fixture.dispatch(Command::Connect { id: "one".into() });
        let generation = *fixture
            .connect_generations()
            .get("one")
            .expect("connect sent");
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        fixture.drop_waiting("one", generation);
        let first = fixture.retry_at("one").expect("waiting VPN has retry_at");
        let after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            first >= before + 15 && first <= after + 15,
            "retry_at {first} is not 15 seconds ahead of the wall clock [{before}, {after}]"
        );
        for _ in 0..5 {
            assert_eq!(
                fixture.retry_at("one"),
                Some(first),
                "five portraits in the same frozen second keep the same retry_at"
            );
        }
        // Stability threshold, deterministically: a last-sent value one
        // second away is repeated; two seconds away is replaced.
        fixture
            .broker
            .connections
            .get_mut("one")
            .unwrap()
            .view
            .retry_at = Some(first - 1);
        assert_eq!(
            fixture.retry_at("one"),
            Some(first - 1),
            "within one second of the last sent value, repeat it"
        );
        fixture
            .broker
            .connections
            .get_mut("one")
            .unwrap()
            .view
            .retry_at = Some(first + 5);
        assert_ne!(
            fixture.retry_at("one"),
            Some(first + 5),
            "well away from the last sent value, the portrait recomputes"
        );
        assert_eq!(fixture.retry_at("two"), None, "an off VPN has no retry_at");
    }

    #[test]
    fn retry_at_absent_when_reconnect_off_or_openvpn() {
        let mut fixture = RetryFixture::new(&[("one", "ssl"), ("two", "ovpn")]);
        set_reconnect(&mut fixture, true);
        fixture.dispatch(Command::Connect { id: "one".into() });
        fixture.dispatch(Command::Connect { id: "two".into() });
        let generations = fixture.connect_generations();
        fixture.drop_waiting("one", *generations.get("one").unwrap());
        assert!(fixture.retry_at("one").is_some(), "control: ssl waits");
        // The portrait gate itself: with the preference off, no `retry_at`,
        // even while the wait is still scheduled.
        fixture.broker.preferences.reconnect = false;
        assert_eq!(fixture.retry_at("one"), None);
        fixture.broker.preferences.reconnect = true;
        // `two` is OpenVPN: it never waits for an automatic attempt.
        fixture.drop_waiting("two", *generations.get("two").unwrap());
        assert_eq!(fixture.retry_at("two"), None);
        // Preference off: the wait never starts.
        let mut fresh = RetryFixture::new(&[("one", "ssl")]);
        set_reconnect(&mut fresh, false);
        fresh.dispatch(Command::Connect { id: "one".into() });
        let generation = *fresh
            .connect_generations()
            .get("one")
            .expect("connect sent");
        fresh.drop_waiting("one", generation);
        assert_eq!(fresh.retry_at("one"), None);
    }

    #[test]
    fn disconnect_all_disconnects_only_the_waiting_vpn() {
        let mut fixture = RetryFixture::new(&[("one", "ssl"), ("two", "ssl")]);
        set_reconnect(&mut fixture, true);
        fixture.dispatch(Command::Connect { id: "one".into() });
        let generation = *fixture
            .connect_generations()
            .get("one")
            .expect("connect sent");
        fixture.drop_waiting("one", generation);
        assert!(
            fixture.retry_at("one").is_some(),
            "fixture precondition: waiting"
        );
        let snapshot = fixture.dispatch(Command::DisconnectAll {});
        let disconnects: Vec<(String, u64)> = fixture
            .requests
            .try_iter()
            .filter_map(|request| match request.command {
                protocol::Command::Disconnect { id, generation } => Some((id, generation)),
                _ => None,
            })
            .collect();
        assert_eq!(
            disconnects.len(),
            1,
            "only the waiting VPN gets a disconnect: {disconnects:?}"
        );
        assert_eq!(disconnects[0].0, "one");
        let one = snapshot
            .vpns
            .iter()
            .find(|vpn| vpn.profile.id == "one")
            .unwrap();
        let two = snapshot
            .vpns
            .iter()
            .find(|vpn| vpn.profile.id == "two")
            .unwrap();
        assert_eq!(one.state, State::Disconnecting);
        assert_eq!(one.retry_at, None);
        assert_eq!(two.state, State::Off);
        assert_eq!(two.attempt, 0, "an off VPN gets no new generation");
    }

    /// The path of the app: the actor interrupts the waits before `dispatch`
    /// runs, and the VPN that was waiting is still disconnected, after the
    /// ones that are up.
    #[cfg(feature = "desktop")]
    #[test]
    fn disconnect_all_through_the_actor_disconnects_the_waiting_vpn() {
        let mut fixture = RetryFixture::new(&[("one", "ssl"), ("two", "ssl")]);
        set_reconnect(&mut fixture, true);
        fixture.dispatch(Command::Connect { id: "one".into() });
        fixture.dispatch(Command::Connect { id: "two".into() });
        let generations = fixture.connect_generations();
        fixture.changed("two", generations["two"], State::Connected);
        fixture.drop_waiting("one", generations["one"]);
        assert!(fixture.retry_at("one").is_some(), "precondition: waiting");
        crate::desktop_actor::observe_request_for_test(
            &mut fixture.broker,
            &crate::bridge::Request {
                id: "all".into(),
                command: Command::DisconnectAll {},
                locale: None,
            },
        );
        fixture.dispatch(Command::DisconnectAll {});
        let disconnects: Vec<String> = fixture
            .requests
            .try_iter()
            .filter_map(|request| match request.command {
                protocol::Command::Disconnect { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(disconnects, ["two".to_owned(), "one".to_owned()]);
    }

    /// A refused "disconnect all" leaves nothing behind for the next one,
    /// refused by the actor before `dispatch` or by `dispatch` itself.
    #[cfg(feature = "desktop")]
    #[test]
    fn a_refused_disconnect_all_leaves_no_vpn_for_the_next_one() {
        for refused_by_dispatch in [false, true] {
            let mut fixture = RetryFixture::new(&[("one", "ssl"), ("two", "ssl")]);
            set_reconnect(&mut fixture, true);
            fixture.dispatch(Command::Connect { id: "one".into() });
            fixture.dispatch(Command::Connect { id: "two".into() });
            let generations = fixture.connect_generations();
            fixture.changed("two", generations["two"], State::Connected);
            fixture.drop_waiting("one", generations["one"]);
            assert!(fixture.retry_at("one").is_some(), "precondition: waiting");
            let observe = |fixture: &mut RetryFixture| {
                crate::desktop_actor::observe_request_for_test(
                    &mut fixture.broker,
                    &crate::bridge::Request {
                        id: "all".into(),
                        command: Command::DisconnectAll {},
                        locale: None,
                    },
                );
            };
            observe(&mut fixture);
            if refused_by_dispatch {
                let late = Instant::now() - Duration::from_secs(1);
                assert!(
                    fixture
                        .broker
                        .dispatch(Command::DisconnectAll {}, late)
                        .is_err()
                );
            }
            observe(&mut fixture);
            fixture.dispatch(Command::DisconnectAll {});
            let disconnects: Vec<String> = fixture
                .requests
                .try_iter()
                .filter_map(|request| match request.command {
                    protocol::Command::Disconnect { id, .. } => Some(id),
                    _ => None,
                })
                .collect();
            assert_eq!(disconnects, ["two".to_owned()], "{refused_by_dispatch}");
        }
    }

    #[test]
    fn disconnect_ends_the_wait() {
        let mut fixture = RetryFixture::new(&[("one", "ssl")]);
        set_reconnect(&mut fixture, true);
        fixture.dispatch(Command::Connect { id: "one".into() });
        let generation = *fixture
            .connect_generations()
            .get("one")
            .expect("connect sent");
        fixture.drop_waiting("one", generation);
        assert!(
            fixture.retry_at("one").is_some(),
            "fixture precondition: waiting"
        );
        fixture.broker.disconnect("one").unwrap();
        assert_eq!(fixture.retry_at("one"), None, "disconnect ends the wait");
        assert_eq!(
            fixture.broker.connections["one"].policy.redial.due(),
            None,
            "no automatic attempt remains scheduled"
        );
    }

    #[test]
    fn disconnect_all_leaves_a_dropped_vpn_without_a_wait_alone() {
        let mut fixture = RetryFixture::new(&[("one", "ssl"), ("two", "ssl")]);
        // Drop `two` with the preference off first: it is dropped, not waiting.
        set_reconnect(&mut fixture, false);
        fixture.dispatch(Command::Connect { id: "two".into() });
        let generation = *fixture
            .connect_generations()
            .get("two")
            .expect("connect sent");
        fixture.drop_waiting("two", generation);
        set_reconnect(&mut fixture, true);
        fixture.dispatch(Command::Connect { id: "one".into() });
        let generation = *fixture
            .connect_generations()
            .get("one")
            .expect("connect sent");
        fixture.drop_waiting("one", generation);
        assert!(fixture.retry_at("one").is_some(), "one still waits");
        assert_eq!(fixture.retry_at("two"), None, "two is dropped, not waiting");
        fixture.dispatch(Command::DisconnectAll {});
        let disconnects: Vec<String> = fixture
            .requests
            .try_iter()
            .filter_map(|request| match request.command {
                protocol::Command::Disconnect { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(disconnects, ["one".to_owned()]);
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
