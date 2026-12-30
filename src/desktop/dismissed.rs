//! Dismissed notices and the tray treatment for them.
//!
//! The webview closes the notice for an eligible state ("dismiss"); the app
//! keeps the identity of that close — the state, the last log entry's
//! timestamp (or none) and the log length. While the identity still matches the
//! profile's view, the profile is treated as off for the tray: it is not
//! attention and it proves no tunnel. Anything else — a new log entry, another
//! state, or a profile that vanishes — invalidates the close.

use crate::model::{Snapshot, VpnView};
use crate::session::ConnectionState;
use std::collections::HashMap;

/// The states whose notice the card may dismiss: the same four the card uses.
pub(crate) fn is_dismissible(state: ConnectionState) -> bool {
    matches!(
        state,
        ConnectionState::Dropped
            | ConnectionState::CredentialsRejected
            | ConnectionState::GatewayTimeout
            | ConnectionState::MissingProgram
    )
}

/// One closed notice: the identity of a single profile at close time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Dismissed {
    pub(crate) state: ConnectionState,
    pub(crate) log_len: u32,
    pub(crate) last_timestamp: Option<u64>,
}

impl Dismissed {
    /// The identity of `view`: what the card dismisses.
    pub(crate) fn identity(view: &VpnView) -> Self {
        Self {
            state: view.state,
            log_len: view.log.len() as u32,
            last_timestamp: view.log.last().map(|entry| entry.timestamp),
        }
    }

    /// Whether this entry still names the notice `view` currently shows.
    pub(crate) fn matches(&self, view: &VpnView) -> bool {
        *self == Self::identity(view)
    }
}

/// Records one close, only for a state the card may dismiss. Returns whether
/// the entry was recorded.
pub(crate) fn record(
    entries: &mut HashMap<String, Dismissed>,
    id: &str,
    state: ConnectionState,
    log_len: u32,
    last_timestamp: Option<u64>,
) -> bool {
    if !is_dismissible(state) {
        return false;
    }
    entries.insert(
        id.to_owned(),
        Dismissed {
            state,
            log_len,
            last_timestamp,
        },
    );
    true
}

/// Whether `view` still has a matching closed notice.
pub(crate) fn closed(entries: &HashMap<String, Dismissed>, view: &VpnView) -> bool {
    entries
        .get(&view.profile.id)
        .is_some_and(|entry| entry.matches(view))
}

/// Writes the host's dismissal verdict into every view of `snapshot`:
/// `notice_dismissed` becomes `closed(entries, view)` unconditionally, so a
/// value arriving true from elsewhere is overwritten and a stale entry never
/// stamps true. Call strictly after `prune` against the same snapshot.
pub(crate) fn stamp(snapshot: &mut Snapshot, entries: &HashMap<String, Dismissed>) {
    for view in &mut snapshot.vpns {
        let dismissed = closed(entries, view);
        view.notice_dismissed = dismissed;
    }
}

/// Drops every entry whose identity no longer matches its profile (or whose
/// profile has vanished).
pub(crate) fn prune(entries: &mut HashMap<String, Dismissed>, snapshot: &Snapshot) {
    entries.retain(|id, entry| {
        snapshot
            .vpns
            .iter()
            .find(|view| &view.profile.id == id)
            .is_some_and(|view| entry.matches(view))
    });
}

// The macOS selector fixtures; the contract itself is shared with Linux,
// which exercises it through its own reading (desktop_linux::tests).
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::desktop::icon::{Icon, icon_for};
    use crate::model::{Profile, Snapshot, VpnKind, VpnView};
    use crate::preferences::Preferences;

    fn profile(id: &str) -> Profile {
        Profile {
            ovpn: None,
            dns_domains: Vec::new(),
            id: id.into(),
            name: id.into(),
            kind: VpnKind::Ipsec,
            gateway: "vpn.example.com".into(),
            username: "user.name".into(),
            networks: Vec::new(),
            port: 443,
            certificate: String::new(),
            probe_host: "10.20.0.15".into(),
            probe_port: 8443,
            probe_method: "ping_tcp".into(),
        }
    }

    fn view(id: &str, state: ConnectionState, log: Vec<(u64, ConnectionState)>) -> VpnView {
        VpnView {
            cleaning: false,
            cleanup_verifying: false,
            profile: profile(id),
            attempt: 0,
            state,
            failure: None,
            notice_dismissed: false,
            retry_at: None,
            test: None,
            has_password: true,
            has_psk: true,
            log: log
                .into_iter()
                .map(|(timestamp, state)| crate::model::LogEntry {
                    timestamp,
                    state,
                    failure: None,
                    restored: false,
                    test: None,
                })
                .collect(),
        }
    }

    fn snapshot(vpns: Vec<VpnView>) -> Snapshot {
        Snapshot {
            version: "0.1.0",
            component_version: crate::identifiers::COMPONENT_VERSION,
            demo: false,
            helper: "installed",
            component_operation: None,
            enrollment: None,
            preferences: Preferences::default(),
            vpns,
            ovpn_route_diagnostics_available: None,
            ovpn_route_diagnostic: None,
            update: None,
        }
    }

    #[test]
    fn a_dismissible_close_is_recorded_and_masks_the_triangle() {
        let mut entries = HashMap::new();
        assert!(record(&mut entries, "a", ConnectionState::Dropped, 0, None));
        let snapshot = snapshot(vec![view("a", ConnectionState::Dropped, vec![])]);
        assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Open);
    }

    #[test]
    fn an_undismissible_close_is_not_recorded_and_the_triangle_stays() {
        let mut entries = HashMap::new();
        // "unresponsive" is not a dismissible state: the close must be
        // refused, and the triangle follows.
        assert!(!record(
            &mut entries,
            "a",
            ConnectionState::Unresponsive,
            1,
            Some(1)
        ));
        assert!(entries.is_empty());
        let snapshot = snapshot(vec![view(
            "a",
            ConnectionState::Unresponsive,
            vec![(1, ConnectionState::Unresponsive)],
        )]);
        assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Warning);
    }

    #[test]
    fn a_new_log_entry_drops_the_close_and_the_triangle_returns() {
        let closed = view(
            "a",
            ConnectionState::Dropped,
            vec![(1, ConnectionState::Dropped)],
        );
        let mut entries = HashMap::new();
        assert!(record(
            &mut entries,
            "a",
            ConnectionState::Dropped,
            1,
            Some(1)
        ));
        let before = snapshot(vec![closed.clone()]);
        assert_eq!(icon_for(Some(&before), false, &entries), Icon::Open);

        // The profile's log grows: the identity no longer matches.
        let grew = view(
            "a",
            ConnectionState::Dropped,
            vec![(1, ConnectionState::Dropped), (2, ConnectionState::Dropped)],
        );
        let after = snapshot(vec![grew]);
        prune(&mut entries, &after);
        assert!(entries.is_empty());
        assert_eq!(icon_for(Some(&after), false, &entries), Icon::Warning);
    }

    #[test]
    fn a_vanished_profile_drops_the_close() {
        let mut entries = HashMap::new();
        assert!(record(
            &mut entries,
            "gone",
            ConnectionState::Dropped,
            1,
            Some(1)
        ));
        let after = snapshot(vec![]);
        prune(&mut entries, &after);
        assert!(entries.is_empty());
    }

    #[test]
    fn a_stale_close_does_not_match_a_newer_state_even_in_the_same_second() {
        let mut entries = HashMap::new();
        assert!(record(
            &mut entries,
            "a",
            ConnectionState::Dropped,
            1,
            Some(1)
        ));
        let view = view(
            "a",
            ConnectionState::CredentialsRejected,
            vec![(1, ConnectionState::Dropped)],
        );
        let snapshot = snapshot(vec![view]);
        // The entry names a dropped notice, not this credentials_rejected view.
        assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Warning);
    }
}
