//! Episode policy over the helper's current, validated generation/counter.
use super::*;
use protocol::{ErrorCode, Step};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Wait before each automatic attempt after a drop. The last one repeats.
const REDIAL_WAITS: [Duration; 5] = [
    Duration::from_secs(15),
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(2 * 60),
    Duration::from_secs(5 * 60),
];
/// Attempts in a row without reaching `Connected` before giving up.
const REDIAL_LIMIT: u32 = 10;
/// Attempts since the last `Connected` that may have had the password refused.
/// The password worked before the drop, so a short network failure is the
/// likely cause and may repeat; the low limit protects the account.
const POSSIBLE_REFUSAL_LIMIT: u32 = 3;

fn redial_wait(tries: u32) -> Duration {
    REDIAL_WAITS[(tries as usize).min(REDIAL_WAITS.len() - 1)]
}

#[derive(Default)]
pub(super) struct Policy {
    generation: u64,
    notified: bool,
    queued: bool,
    attempted: Option<u64>,
    notice: Option<Arc<AtomicBool>>,
    pub redial: Redial,
}
pub(super) struct Effects {
    pub notice: Option<Arc<AtomicBool>>,
    pub reconnect: bool,
}
impl Policy {
    pub fn state(&mut self, generation: u64, state: State) {
        if self.generation != generation || state != State::Unresponsive {
            self.revoke();
            self.notified = false;
            self.queued = false;
        }
        self.generation = generation;
        if state == State::Connected {
            self.attempted = None;
        }
    }
    pub fn observe(
        &mut self,
        generation: u64,
        state: State,
        failures: u32,
        prefs: Preferences,
    ) -> Effects {
        self.state(generation, state);
        if !prefs.notify {
            self.revoke();
        }
        if !prefs.reconnect {
            self.queued = false;
        }
        let mut effects = Effects {
            notice: None,
            reconnect: false,
        };
        if state != State::Unresponsive || generation == 0 {
            return effects;
        }
        if prefs.notify && !self.notified {
            let current = Arc::new(AtomicBool::new(true));
            self.notice = Some(current.clone());
            self.notified = true;
            effects.notice = Some(current);
        }
        if prefs.reconnect && failures == 3 && self.attempted != Some(generation) && !self.queued {
            self.queued = true;
            effects.reconnect = true;
        }
        effects
    }
    pub fn tried(&mut self, generation: u64) {
        self.attempted = Some(generation);
        self.queued = false;
    }
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub fn defer(&mut self, generation: u64) {
        if self.attempted == Some(generation) {
            self.attempted = None;
        }
        self.queued = true;
    }
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub fn unqueue(&mut self) {
        self.queued = false;
    }
    /// Test view of the episode: `(generation, notified, queued, attempted,
    /// notice held)`.
    #[cfg(test)]
    pub(super) fn snapshot(&self) -> (u64, bool, bool, Option<u64>, bool) {
        (
            self.generation,
            self.notified,
            self.queued,
            self.attempted,
            self.notice.is_some(),
        )
    }
    fn revoke(&mut self) {
        if let Some(token) = self.notice.take() {
            token.store(false, Ordering::Release);
        }
    }
}
impl Drop for Policy {
    fn drop(&mut self) {
        self.revoke();
    }
}

/// What the end of a session or of an attempt allows next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    /// A passing failure: spends the attempt and waits again.
    Repeat,
    /// The previous session is still being released: waits, spends nothing.
    Busy,
    /// Repeating cannot fix it, or could lock the account.
    Stop,
}

/// Closed on purpose: a new code must be classified before it can repeat.
fn code_verdict(code: ErrorCode) -> Verdict {
    match code {
        ErrorCode::Unavailable
        | ErrorCode::BackendFailure
        | ErrorCode::TokenModuleMissing
        | ErrorCode::TokenModuleRefused
        | ErrorCode::FortinetLoginInterrupted => Verdict::Repeat,
        ErrorCode::ProfileBusy => Verdict::Busy,
        ErrorCode::InvalidRequest
        | ErrorCode::UntrustedConfiguration
        | ErrorCode::ProfileNotFound
        | ErrorCode::InvalidSecret
        | ErrorCode::ApprovalNotReceived
        | ErrorCode::MissingProgram
        | ErrorCode::PermissionDenied
        | ErrorCode::PolicyReapprovalRequired
        | ErrorCode::FortinetLocalAddressDenied
        | ErrorCode::TunnelLeasePresent
        | ErrorCode::FortinetRouteConflict
        | ErrorCode::VpnPathConflict => Verdict::Stop,
    }
}

/// `None` while the state is not a failed end. A `Dropped` without a note is
/// an ordinary drop; the helper's `Failed` still brings the code (`failed`).
fn end_verdict(view: &VpnView) -> Option<Verdict> {
    match view.state {
        State::Dropped => Some(
            view.failure
                .as_ref()
                .map_or(Verdict::Repeat, |failure| code_verdict(failure.code)),
        ),
        State::GatewayTimeout | State::Offline => Some(Verdict::Repeat),
        State::CredentialsRejected
        | State::MissingSecret
        | State::MissingProgram
        | State::HelperMissing
        | State::CleanupUnconfirmed => Some(Verdict::Stop),
        State::Off
        | State::Connecting
        | State::AwaitingApproval
        | State::Verifying
        | State::Connected
        | State::Unresponsive
        | State::Reconnecting
        | State::Disconnecting => None,
    }
}

/// The IPsec backends report a refused password as a plain backend failure
/// while the tunnel comes up, with no code of its own. A short network failure
/// looks the same, so such an attempt repeats up to `POSSIBLE_REFUSAL_LIMIT`.
fn may_be_refused_password(view: &VpnView) -> bool {
    view.profile.kind == VpnKind::Ipsec
        && view.state == State::Dropped
        && view.failure.as_ref().is_none_or(|failure| {
            failure.code == ErrorCode::BackendFailure && failure.step == Step::Tunnel
        })
}

/// The Fortinet login ended interrupted: the server may already have counted
/// the password as wrong, so the attempt spends from the same low limit as a
/// possible refusal. A common tunnel drop carries no such code and spends
/// nothing.
fn fortinet_login_interrupted(view: &VpnView) -> bool {
    view.profile.kind == VpnKind::Ssl
        && view.state == State::Dropped
        && view
            .failure
            .as_ref()
            .is_some_and(|failure| failure.code == ErrorCode::FortinetLoginInterrupted)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DropNotice {
    /// A certificate VPN dropped; only the person can approve its return.
    NeedsApproval,
    /// The app stopped trying to bring the VPN back.
    GaveUp,
}
impl DropNotice {
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub(super) fn suffix(self) -> &'static str {
        match self {
            Self::NeedsApproval => "drop-approval",
            Self::GaveUp => "drop-gave-up",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(
    not(any(feature = "desktop", all(test, target_os = "macos"))),
    allow(
        dead_code,
        reason = "only `perform_automatic` sends attempts and reads the due time"
    )
)]
enum Phase {
    /// No right to redial: never connected, or the user acted since.
    #[default]
    Idle,
    /// Reached `Connected` in this generation.
    Up { generation: u64 },
    /// Dropped; `tries` attempts were spent and the next is sent at `due`.
    Waiting {
        generation: u64,
        tries: u32,
        due: Instant,
    },
    /// An automatic attempt is in flight; `tries` already counts it. Zero is
    /// the one that replaced an `Unresponsive` tunnel, outside the sequence.
    Trying { generation: u64, tries: u32 },
}

/// Redials a VPN that was working and dropped without the user asking.
#[derive(Default)]
pub(super) struct Redial {
    phase: Phase,
    /// Attempts since the last `Connected` that may have had the password
    /// refused (`may_be_refused_password`) or whose Fortinet login was
    /// interrupted (`fortinet_login_interrupted`).
    refusals: u32,
    /// Last observed view: only a new `Connected` gives the right back.
    seen: Option<(u64, State)>,
    announce: Option<DropNotice>,
    notice: Option<(u64, Arc<AtomicBool>)>,
}
impl Redial {
    /// Follow one authoritative view. Returns the notice to queue, if any.
    pub fn observe(
        &mut self,
        generation: u64,
        view: &VpnView,
        prefs: Preferences,
        now: Instant,
    ) -> Option<(DropNotice, Arc<AtomicBool>)> {
        let current = Some((generation, view.state));
        let fresh = self.seen != current;
        self.seen = current;
        let end = end_verdict(view);
        if end.is_none()
            || !prefs.notify
            || self
                .notice
                .as_ref()
                .is_some_and(|(at, _)| *at != generation)
        {
            self.revoke();
        }
        match end {
            Some(end) => self.ended(generation, view, end, prefs, now),
            None => self.running(generation, view.state, fresh),
        }
        let kind = self.announce.take()?;
        if !prefs.notify {
            return None;
        }
        self.revoke();
        let token = Arc::new(AtomicBool::new(true));
        self.notice = Some((generation, token.clone()));
        Some((kind, token))
    }
    fn running(&mut self, generation: u64, state: State, fresh: bool) {
        if state == State::Connected {
            if fresh && generation != 0 {
                self.phase = Phase::Up { generation };
                self.refusals = 0;
            }
            return;
        }
        let kept = match self.phase {
            Phase::Up { generation: at } | Phase::Trying { generation: at, .. } => {
                at == generation && state != State::Off
            }
            Phase::Idle | Phase::Waiting { .. } => false,
        };
        if !kept {
            self.phase = Phase::Idle;
        }
    }
    fn ended(
        &mut self,
        generation: u64,
        view: &VpnView,
        end: Verdict,
        prefs: Preferences,
        now: Instant,
    ) {
        let (at, tries) = match self.phase {
            Phase::Idle => return,
            Phase::Up { generation } => (generation, None),
            Phase::Trying { generation, tries } => (generation, Some(tries)),
            Phase::Waiting { generation, .. } => (generation, None),
        };
        if at != generation || !prefs.reconnect {
            self.phase = Phase::Idle;
            return;
        }
        if matches!(self.phase, Phase::Waiting { .. }) {
            // The same end, seen again: only a worse one changes the wait.
            if end == Verdict::Stop {
                self.give_up();
            }
            return;
        }
        // Local states of the app, not the end of a session.
        if tries.is_none() && matches!(view.state, State::HelperMissing | State::MissingSecret) {
            self.phase = Phase::Idle;
            return;
        }
        if view.profile.kind == VpnKind::Ovpn {
            self.phase = Phase::Idle;
            // The missed approval already has its own notice.
            if view
                .failure
                .as_ref()
                .is_none_or(|failure| failure.code != ErrorCode::ApprovalNotReceived)
            {
                self.announce = Some(DropNotice::NeedsApproval);
            }
            return;
        }
        let mut end = end;
        if tries.is_some() && (may_be_refused_password(view) || fortinet_login_interrupted(view)) {
            self.refusals += 1;
            if self.refusals >= POSSIBLE_REFUSAL_LIMIT {
                end = Verdict::Stop;
            }
        }
        self.settle(generation, tries.unwrap_or(0), end, now);
    }
    /// `tries` attempts were spent, the last of them ending in `end`.
    fn settle(&mut self, generation: u64, tries: u32, end: Verdict, now: Instant) {
        let tries = match end {
            Verdict::Busy => tries.saturating_sub(1),
            Verdict::Repeat if tries < REDIAL_LIMIT => tries,
            Verdict::Repeat | Verdict::Stop => return self.give_up(),
        };
        self.phase = Phase::Waiting {
            generation,
            tries,
            due: now + redial_wait(tries),
        };
    }
    fn give_up(&mut self) {
        self.phase = Phase::Idle;
        self.announce = Some(DropNotice::GaveUp);
    }
    /// The waiting profile now needs the person to approve its return.
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub fn needs_approval(&mut self) {
        self.phase = Phase::Idle;
        self.announce = Some(DropNotice::NeedsApproval);
    }
    /// A user action on the profile: only a new `Connected` allows redialing.
    pub fn forget(&mut self) {
        self.phase = Phase::Idle;
        self.announce = None;
    }
    /// The preference went off, the profile or its password was saved, or a
    /// connect was asked: a tunnel that is still up keeps its right.
    pub fn cancel_wait(&mut self) {
        if !matches!(self.phase, Phase::Up { .. }) {
            self.forget();
        }
    }
    /// The helper refused an operation before accepting it, so the broker put
    /// the previous view back. `connect` carries the error of a connect.
    pub fn restored(
        &mut self,
        generation: u64,
        state: State,
        connect: Option<ErrorCode>,
        now: Instant,
    ) {
        self.seen = Some((generation, state));
        if let (Phase::Trying { tries, .. }, Some(error)) = (self.phase, connect) {
            if tries == 0 {
                self.phase = Phase::Up { generation };
            } else if state.active() {
                self.phase = Phase::Trying { generation, tries };
            } else {
                self.settle(generation, tries, code_verdict(error), now);
            }
        }
    }
    /// The code of an accepted connect that ended. It repeats what the note
    /// said, and is the only code when the helper sends no notes.
    pub fn failed(&mut self, generation: u64, error: ErrorCode) {
        if matches!(self.phase, Phase::Waiting { generation: at, .. } if at == generation)
            && code_verdict(error) == Verdict::Stop
        {
            self.give_up();
        }
    }
    pub fn announcing(&self) -> bool {
        self.announce.is_some()
    }
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub fn due(&self) -> Option<Instant> {
        match self.phase {
            Phase::Waiting { due, .. } => Some(due),
            Phase::Idle | Phase::Up { .. } | Phase::Trying { .. } => None,
        }
    }
    /// An automatic connect was sent and now owns `generation`.
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub fn sent(&mut self, generation: u64) {
        let tries = match self.phase {
            Phase::Idle => return,
            Phase::Waiting { tries, .. } => tries + 1,
            Phase::Up { .. } => 0,
            // An attempt that came up `Unresponsive` was replaced: it never
            // reached `Connected`, so the count goes on.
            Phase::Trying { tries, .. } => tries,
        };
        self.phase = Phase::Trying { generation, tries };
    }
    /// An automatic connect ended inside the app, before any request.
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub fn unsent(&mut self, error: &str, now: Instant) {
        let Phase::Waiting {
            generation, tries, ..
        } = self.phase
        else {
            return;
        };
        match error {
            // Nothing was tried: the wait stays due.
            "operation_canceled" | "admin_busy" | "component_busy" => {}
            "backend_unavailable" => self.settle(generation, tries + 1, Verdict::Repeat, now),
            _ => self.give_up(),
        }
    }
    fn revoke(&mut self) {
        if let Some((_, token)) = self.notice.take() {
            token.store(false, Ordering::Release);
        }
    }
}
impl Drop for Redial {
    fn drop(&mut self) {
        self.revoke();
    }
}
