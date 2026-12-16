//! One approval notification per attempt, decided from the broker's
//! authoritative view of a connection.
//!
//! The tracker is deliberately narrower than the Unresponsive episode in
//! `behavior::Policy`: it only answers "did this generation already queue
//! the approval-start (or approval-terminal) notice, and is its liveness
//! token still current?". The desktop kernel deduplicates callbacks inside
//! one send but keeps no registry across sends, so the once-per-attempt
//! guarantee lives here, keyed by generation (and by one tracker instance
//! per profile, held by the broker).

use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ApprovalKind {
    /// The attempt entered `AwaitingApproval`.
    Start,
    /// The attempt ended `CredentialsRejected` with
    /// `approval_not_received` (the pair the producer emits).
    Terminal,
}
impl ApprovalKind {
    #[cfg(any(feature = "desktop", all(test, target_os = "macos")))]
    pub(super) fn suffix(self) -> &'static str {
        match self {
            Self::Start => "approval-start",
            Self::Terminal => "approval-terminal",
        }
    }
}

#[derive(Default)]
pub(super) struct ApprovalNotices {
    generation: u64,
    start_token: Option<Arc<AtomicBool>>,
    start_sent: bool,
    terminal_token: Option<Arc<AtomicBool>>,
    terminal_sent: bool,
}
impl ApprovalNotices {
    /// Observe one authoritative view. Returns the notice to queue exactly
    /// once per kind per generation, when the episode is current and the
    /// notify preference is on. Leaving the episode (or turning the
    /// preference off) revokes the live token so an authorization round
    /// trip that resolves late cannot deliver a stale approval notice;
    /// the sent flag survives revocation until the generation changes, so
    /// returning to the same episode never queues a second notice.
    pub(super) fn observe(
        &mut self,
        generation: u64,
        state: State,
        failure: Option<FailureView>,
        notify: bool,
    ) -> Option<(ApprovalKind, Arc<AtomicBool>)> {
        if self.generation != generation {
            self.revoke_tokens();
            self.generation = generation;
            self.start_sent = false;
            self.terminal_sent = false;
        }
        let start_current = state == State::AwaitingApproval;
        let terminal_current = state == State::CredentialsRejected
            && failure
                .is_some_and(|failure| failure.code == protocol::ErrorCode::ApprovalNotReceived);
        if !start_current {
            Self::revoke(&mut self.start_token);
        }
        if !terminal_current {
            Self::revoke(&mut self.terminal_token);
        }
        if !notify {
            self.revoke_tokens();
            return None;
        }
        if generation == 0 {
            return None;
        }
        if start_current && !self.start_sent {
            let current = Arc::new(AtomicBool::new(true));
            self.start_token = Some(current.clone());
            self.start_sent = true;
            return Some((ApprovalKind::Start, current));
        }
        if terminal_current && !self.terminal_sent {
            let current = Arc::new(AtomicBool::new(true));
            self.terminal_token = Some(current.clone());
            self.terminal_sent = true;
            return Some((ApprovalKind::Terminal, current));
        }
        None
    }

    /// Forget live sends (helper loss, channel loss): tokens revoked so
    /// a queued notice cannot deliver after the loss, but generation and
    /// sent flags survive, so a rebuilt snapshot of the same generation
    /// never requeues either kind. A restarted helper reports generation
    /// 0 in its initial snapshot, whose `observe` (run by
    /// `refresh_actions` before the broker is ready again) resets the
    /// flags on the generation change, so a new attempt at generation 1
    /// still notifies.
    pub(super) fn clear(&mut self) {
        self.revoke_tokens();
    }

    fn revoke_tokens(&mut self) {
        Self::revoke(&mut self.start_token);
        Self::revoke(&mut self.terminal_token);
    }

    fn revoke(token: &mut Option<Arc<AtomicBool>>) {
        if let Some(token) = token.take() {
            token.store(false, Ordering::Release);
        }
    }
}
impl Drop for ApprovalNotices {
    fn drop(&mut self) {
        self.revoke_tokens();
    }
}

// The tracker tests drive the broker over the macOS helper peer, like the
// rest of the broker suite.
#[cfg(all(test, target_os = "macos"))]
mod tests;
