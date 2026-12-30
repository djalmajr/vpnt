//! Focused tests for the menu-bar selector. They consume the same
//! [`super::icon_for`] the UI adapter calls, so no selection rule is duplicated
//! here. The AppKit test loads the SVGs creation preloads; it creates no
//! status item, launches no app and captures no screen.

use super::dismissed::{Dismissed, is_dismissible};
use super::{Icon, icon_for};
use crate::model::{Profile, Snapshot, VpnKind, VpnView};
use crate::preferences::Preferences;
use crate::session::ConnectionState;
use objc2_foundation::NSSize;
use std::collections::HashMap;

fn icon_without_dismissals(snapshot: Option<&Snapshot>, error: bool) -> Icon {
    icon_for(snapshot, error, &HashMap::new())
}

const INSTALLED: &str = "installed";

fn profile(id: &str, kind: VpnKind) -> Profile {
    Profile {
        ovpn: None,
        dns_domains: Vec::new(),
        id: id.into(),
        name: id.into(),
        kind,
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

fn view(id: &str, kind: VpnKind, state: ConnectionState) -> VpnView {
    view_with_log(id, kind, state, Vec::new())
}

fn view_with_log(
    id: &str,
    kind: VpnKind,
    state: ConnectionState,
    log: Vec<(u64, ConnectionState)>,
) -> VpnView {
    VpnView {
        cleaning: false,
        cleanup_verifying: false,
        profile: profile(id, kind),
        attempt: 0,
        state,
        failure: None,
        notice_dismissed: false,
        retry_at: None,
        test: None,
        has_password: true,
        has_psk: kind == VpnKind::Ipsec,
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

fn snapshot(demo: bool, helper: &'static str, vpns: Vec<VpnView>) -> Snapshot {
    Snapshot {
        version: "0.1.0",
        component_version: crate::identifiers::COMPONENT_VERSION,
        demo,
        helper,
        component_operation: None,
        enrollment: None,
        preferences: Preferences::default(),
        vpns,
        ovpn_route_diagnostics_available: None,
        ovpn_route_diagnostic: None,
        update: None,
    }
}

/// A real helper with the given profiles, none of them in an operation.
fn ready(vpns: Vec<VpnView>) -> Snapshot {
    snapshot(false, INSTALLED, vpns)
}

const IPSEC: VpnKind = VpnKind::Ipsec;
const SSL: VpnKind = VpnKind::Ssl;

#[test]
fn no_snapshot_yet_is_the_open_lock() {
    assert_eq!(icon_without_dismissals(None, false), Icon::Open);
}

#[test]
fn a_failed_reply_never_keeps_a_closed_lock() {
    // A reply that carries an error must show attention even if it also carries
    // a snapshot that says "connected": a failed request proves nothing.
    let connected = ready(vec![view("a", IPSEC, ConnectionState::Connected)]);
    assert_eq!(
        icon_without_dismissals(Some(&connected), true),
        Icon::Warning
    );
    assert_eq!(icon_without_dismissals(None, true), Icon::Warning);
}

#[test]
fn every_connection_state_has_one_expected_icon() {
    // Listed exhaustively on purpose: a new ConnectionState must decide its
    // tray reading here instead of falling through to a closed lock.
    let table = [
        (ConnectionState::Off, Icon::Open),
        (ConnectionState::Connecting, Icon::Open),
        (ConnectionState::Verifying, Icon::Open),
        (ConnectionState::Connected, Icon::Connected),
        (ConnectionState::Unresponsive, Icon::Warning),
        (ConnectionState::Reconnecting, Icon::Open),
        (ConnectionState::Disconnecting, Icon::Open),
        (ConnectionState::Dropped, Icon::Warning),
        (ConnectionState::CredentialsRejected, Icon::Warning),
        (ConnectionState::GatewayTimeout, Icon::Warning),
        (ConnectionState::MissingSecret, Icon::Warning),
        (ConnectionState::MissingProgram, Icon::Warning),
        (ConnectionState::Offline, Icon::Warning),
        (ConnectionState::HelperMissing, Icon::Warning),
    ];
    for (state, expected) in table {
        let snapshot = ready(vec![view("a", IPSEC, state)]);
        assert_eq!(
            icon_without_dismissals(Some(&snapshot), false),
            expected,
            "state {state:?} must read as {expected:?}"
        );
    }
}

#[test]
fn each_kind_alone_is_the_closed_lock() {
    let ipsec = ready(vec![view("a", IPSEC, ConnectionState::Connected)]);
    assert_eq!(
        icon_without_dismissals(Some(&ipsec), false),
        Icon::Connected
    );
    let ssl = ready(vec![view("b", SSL, ConnectionState::Connected)]);
    assert_eq!(icon_without_dismissals(Some(&ssl), false), Icon::Connected);
}

#[test]
fn several_profiles_of_one_kind_are_the_closed_lock() {
    let ipsec = ready(vec![
        view("a", IPSEC, ConnectionState::Connected),
        view("b", IPSEC, ConnectionState::Connected),
    ]);
    assert_eq!(
        icon_without_dismissals(Some(&ipsec), false),
        Icon::Connected
    );
    let ssl = ready(vec![
        view("a", SSL, ConnectionState::Connected),
        view("b", SSL, ConnectionState::Connected),
    ]);
    assert_eq!(icon_without_dismissals(Some(&ssl), false), Icon::Connected);
}

#[test]
fn a_connected_openvpn_is_a_verified_tls_tunnel() {
    use ConnectionState::{Connected, Off};
    let alone = ready(vec![view("ovpn", VpnKind::Ovpn, Connected)]);
    assert_eq!(
        icon_without_dismissals(Some(&alone), false),
        Icon::Connected
    );
    let with_ssl = ready(vec![
        view("ovpn", VpnKind::Ovpn, Connected),
        view("ssl", VpnKind::Ssl, Connected),
    ]);
    assert_eq!(
        icon_without_dismissals(Some(&with_ssl), false),
        Icon::Connected
    );
    let with_ipsec = ready(vec![
        view("ovpn", VpnKind::Ovpn, Connected),
        view("ipsec", VpnKind::Ipsec, Connected),
    ]);
    assert_eq!(
        icon_without_dismissals(Some(&with_ipsec), false),
        Icon::Connected
    );
    let off = ready(vec![view("ovpn", VpnKind::Ovpn, Off)]);
    assert_eq!(icon_without_dismissals(Some(&off), false), Icon::Open);
}

#[test]
fn all_profiles_off_is_the_open_lock() {
    let snapshot = ready(vec![
        view("a", IPSEC, ConnectionState::Off),
        view("b", SSL, ConnectionState::Off),
    ]);
    assert_eq!(icon_without_dismissals(Some(&snapshot), false), Icon::Open);
    assert_eq!(
        icon_without_dismissals(Some(&ready(Vec::new())), false),
        Icon::Open
    );
}

#[test]
fn both_kinds_connected_are_the_closed_lock() {
    let snapshot = ready(vec![
        view("a", IPSEC, ConnectionState::Connected),
        view("b", SSL, ConnectionState::Connected),
    ]);
    assert_eq!(
        icon_without_dismissals(Some(&snapshot), false),
        Icon::Connected
    );
}

#[test]
fn attention_outranks_a_connected_profile() {
    let mixed = ready(vec![
        view("a", IPSEC, ConnectionState::Connected),
        view("b", SSL, ConnectionState::Unresponsive),
    ]);
    assert_eq!(icon_without_dismissals(Some(&mixed), false), Icon::Warning);
    // Even the kind that is still up does not get a closed lock.
    let connected_first = ready(vec![
        view("a", SSL, ConnectionState::Connected),
        view("b", IPSEC, ConnectionState::Dropped),
    ]);
    assert_eq!(
        icon_without_dismissals(Some(&connected_first), false),
        Icon::Warning
    );
    // Work in progress on another profile is not attention: the verified
    // tunnel keeps its closed lock and the one still connecting adds nothing.
    let in_progress = ready(vec![
        view("a", SSL, ConnectionState::Connected),
        view("b", IPSEC, ConnectionState::Connecting),
    ]);
    assert_eq!(
        icon_without_dismissals(Some(&in_progress), false),
        Icon::Connected
    );
}

#[test]
fn only_the_installed_helper_marker_closes_the_lock() {
    for marker in ["missing", "outdated", "ready", ""] {
        let snapshot = snapshot(
            false,
            marker,
            vec![view("a", IPSEC, ConnectionState::Connected)],
        );
        assert_eq!(
            icon_without_dismissals(Some(&snapshot), false),
            Icon::Warning,
            "helper marker {marker:?} is not proof of an installed helper"
        );
    }
    let installed = ready(vec![view("a", IPSEC, ConnectionState::Connected)]);
    assert_eq!(
        icon_without_dismissals(Some(&installed), false),
        Icon::Connected
    );
}

#[test]
fn a_component_operation_requires_attention() {
    let mut snapshot = ready(vec![view("a", IPSEC, ConnectionState::Connected)]);
    snapshot.component_operation = Some("install");
    assert_eq!(
        icon_without_dismissals(Some(&snapshot), false),
        Icon::Warning
    );
}

#[test]
fn a_demonstration_always_shows_the_open_lock() {
    for state in [
        ConnectionState::Connected,
        ConnectionState::Unresponsive,
        ConnectionState::Off,
    ] {
        let snapshot = snapshot(
            true,
            INSTALLED,
            vec![
                view("a", IPSEC, state),
                view("b", SSL, ConnectionState::Connected),
            ],
        );
        assert_eq!(
            icon_without_dismissals(Some(&snapshot), false),
            Icon::Open,
            "demo state {state:?} must never look like a real tunnel"
        );
    }
    // Even a demo whose helper marker is wrong stays an open lock: the demo is
    // masked before any helper or state rule runs.
    let demo = snapshot(
        true,
        "missing",
        vec![view("a", IPSEC, ConnectionState::Connected)],
    );
    assert_eq!(icon_without_dismissals(Some(&demo), false), Icon::Open);
}

#[test]
fn fitting_keeps_the_icon_aspect_ratio() {
    let square = super::fitted(NSSize::new(20.0, 20.0));
    assert_eq!((square.width, square.height), (18.0, 18.0));
    // A wider icon keeps its ratio instead of being squashed to 18 x 18.
    let wide = super::fitted(NSSize::new(30.0, 20.0));
    assert!((wide.width - 27.0).abs() < 0.001);
    assert!((wide.height - 18.0).abs() < 0.001);
    assert!((wide.width / wide.height - 1.5).abs() < 0.001);
    // An icon that reports no height is never divided by zero.
    let empty = super::fitted(NSSize::new(0.0, 0.0));
    assert_eq!((empty.width, empty.height), (0.0, 0.0));
}

#[test]
fn every_icon_carries_its_own_packaged_svg() {
    // The three readings embed the same three files the Linux side ships.
    assert_eq!(
        Icon::Open.svg(),
        include_bytes!("../../../packaging/linux/vpnt.svg")
    );
    assert_eq!(
        Icon::Connected.svg(),
        include_bytes!("../../../packaging/linux/vpnt-one.svg")
    );
    assert_eq!(
        Icon::Warning.svg(),
        include_bytes!("../../../packaging/linux/vpnt-warn.svg")
    );
    let mut art: Vec<&[u8]> = Icon::ALL.iter().map(|icon| icon.svg()).collect();
    assert_eq!(art.len(), 3);
    art.sort_unstable();
    art.dedup();
    assert_eq!(art.len(), 3, "two icons share one SVG");
}

fn dismissed_entry(state: ConnectionState, log_len: u32, last_timestamp: Option<u64>) -> Dismissed {
    Dismissed {
        state,
        log_len,
        last_timestamp,
    }
}

#[test]
fn a_matching_close_masks_the_dropped_profile() {
    // A closed dropped notice reads as Off: no triangle, no tunnel.
    let snapshot = ready(vec![view("a", IPSEC, ConnectionState::Dropped)]);
    let mut entries = HashMap::new();
    entries.insert(
        "a".to_owned(),
        dismissed_entry(ConnectionState::Dropped, 0, None),
    );
    assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Open);
}

#[test]
fn a_close_with_a_stale_identity_is_ignored() {
    // The stored close names a shorter log: it does not match this view.
    let snapshot = ready(vec![view_with_log(
        "a",
        IPSEC,
        ConnectionState::Dropped,
        vec![(1, ConnectionState::Dropped), (2, ConnectionState::Dropped)],
    )]);
    let mut entries = HashMap::new();
    entries.insert(
        "a".to_owned(),
        dismissed_entry(ConnectionState::Dropped, 1, Some(1)),
    );
    assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Warning);

    // The matching entry masks it instead.
    entries.insert(
        "a".to_owned(),
        dismissed_entry(ConnectionState::Dropped, 2, Some(2)),
    );
    assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Open);
}

#[test]
fn a_dismissed_profile_does_not_count_as_a_tunnel() {
    // A connected IPsec profile and a closed SSL notice: only the connected
    // one may close the lock.
    let snapshot = ready(vec![
        view("a", IPSEC, ConnectionState::Connected),
        view("b", SSL, ConnectionState::Dropped),
    ]);
    let mut entries = HashMap::new();
    entries.insert(
        "b".to_owned(),
        dismissed_entry(ConnectionState::Dropped, 0, None),
    );
    assert_eq!(icon_for(Some(&snapshot), false, &entries), Icon::Connected);
}

#[test]
fn only_dismissible_states_are_closed_by_a_notice() {
    // The same set the card may dismiss: dropped, credentials_rejected,
    // gateway_timeout and missing_program, no other state.
    for state in [
        ConnectionState::Dropped,
        ConnectionState::CredentialsRejected,
        ConnectionState::GatewayTimeout,
        ConnectionState::MissingProgram,
    ] {
        assert!(is_dismissible(state), "{state:?} is dismissible");
    }
    for state in [
        ConnectionState::Unresponsive,
        ConnectionState::CleanupUnconfirmed,
        ConnectionState::Off,
        ConnectionState::Connected,
    ] {
        assert!(!is_dismissible(state), "{state:?} is not dismissible");
    }
}

/// Resolves every reading the selector can produce through the production
/// [`super::load`], i.e. the real AppKit image-from-data load and the real
/// menu-bar fitting. It creates no status item, no window and no screen
/// capture; only an immutable image is built from the bundled SVG bytes.
#[test]
fn every_reading_resolves_through_appkit() {
    for icon in Icon::ALL {
        let image = super::load(icon).expect("every selector reading must resolve");
        let size = image.size();
        assert!(
            size.height > 0.0 && size.width > 0.0,
            "{icon:?} has an empty size"
        );
        assert!(
            (size.height - super::SYMBOL_HEIGHT).abs() < 0.001,
            "{icon:?} is not fitted to the menu bar"
        );
        assert!(image.isTemplate(), "{icon:?} must use template ink");
    }
}

/// AppKit can accept an SVG and still draw nothing (a `currentColor` fill it
/// does not resolve, say), which would leave an empty menu-bar item. Each
/// reading is rasterized and must carry some ink, but not fill its whole box.
#[test]
fn every_reading_draws_visible_ink() {
    use objc2_app_kit::NSBitmapImageRep;
    for icon in Icon::ALL {
        let image = super::load(icon).expect("every selector reading must resolve");
        let tiff = image
            .TIFFRepresentation()
            .unwrap_or_else(|| panic!("{icon:?} does not rasterize"));
        let bitmap = NSBitmapImageRep::imageRepWithData(&tiff)
            .unwrap_or_else(|| panic!("{icon:?} raster is not a bitmap"));
        let (wide, high) = (bitmap.pixelsWide(), bitmap.pixelsHigh());
        assert!(wide > 0 && high > 0, "{icon:?} raster is empty");
        let mut inked = 0_usize;
        for x in 0..wide {
            for y in 0..high {
                if bitmap
                    .colorAtX_y(x, y)
                    .is_some_and(|color| color.alphaComponent() > 0.0)
                {
                    inked += 1;
                }
            }
        }
        let total = usize::try_from(wide * high).expect("positive raster size");
        assert!(inked > 0, "{icon:?} draws no visible ink");
        assert!(inked < total, "{icon:?} fills its whole box");
    }
}
