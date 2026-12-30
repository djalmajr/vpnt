//! The Linux tray context menu: a pure model derived from the authoritative
//! snapshot, plus the `muda` menu built from it.
//!
//! The snapshot is the only source of labels and enabled states — the host
//! keeps no tunnel state of its own (decision 9 of VPT-85: the `Menu` is
//! rebuilt and handed to the tray item with `set_menu` on every sync, so the
//! published items always match the model exactly, in order, with no stale
//! handle bookkeeping for profiles that move, appear or vanish).
//!
//! Items are addressed by stable id (`toggle:<profile-id>` and the fixed
//! ids below), never by position. A `MenuEvent` whose id the host did not
//! create — or whose profile no longer exists — resolves to `Ignore`.

use crate::{
    bridge::{Command, QuitResult, Reply, Request},
    helper::protocol::ErrorCode,
    localization::Locale,
    model::Snapshot,
    session::ConnectionState,
};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};
use tray_icon::menu::{IsMenuItem, Menu, MenuItem, PredefinedMenuItem};

/// Shared pt-BR/en-US tray catalog (`ui/src/locales/tray.json`); the
/// `Locale` codes are its keys. `quit` is not repeated here: it comes from
/// `menus.json`, which the macOS loader reads with `deny_unknown_fields`, so
/// the Linux loader reads only that one key and ignores the rest.
const TRAY_CATALOG: &str = include_str!("../../ui/src/locales/tray.json");
const MENUS_CATALOG: &str = include_str!("../../ui/src/locales/menus.json");

pub(super) const TOGGLE_PREFIX: &str = "toggle:";
pub(super) const DISCONNECT_ALL_ID: &str = "disconnect-all";
pub(super) const OPEN_PANEL_ID: &str = "open-panel";
pub(super) const PREFERENCES_ID: &str = "preferences";
pub(super) const QUIT_ID: &str = "quit";

/// The only way out through the menu: the same typed quit query the panel
/// footer sends, dispatched to the WebView. The host never exits directly.
pub(super) const QUIT_SCRIPT: &str = "window.dispatchEvent(new CustomEvent('vpnt:quit'))";
/// Preferences navigation for slice 2: dispatched after the panel opens; with
/// no listener yet the event is harmless.
pub(super) const PREFERENCES_SCRIPT: &str =
    "window.dispatchEvent(new CustomEvent('vpnt:preferences'))";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrayCatalogEntry {
    open_panel: String,
    disconnect_all: String,
    preferences: String,
    states: BTreeMap<String, String>,
}

/// Only `quit` is read, without `deny_unknown_fields`: the rest of
/// `menus.json` belongs to the macOS Edit menu loader.
#[derive(Deserialize)]
struct QuitCatalogEntry {
    quit: String,
}

/// The resolved tray-menu texts for one locale.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TrayTexts {
    pub(super) open_panel: String,
    pub(super) disconnect_all: String,
    pub(super) preferences: String,
    pub(super) quit: String,
    /// `approval_terminal_title` from the native catalog for this locale:
    /// shown in place of the state label when the current failure is
    /// `ApprovalNotReceived`.
    pub(super) approval_terminal_title: String,
    states: BTreeMap<String, String>,
}

impl TrayTexts {
    /// The label of one connection state. A catalog gap falls back to the
    /// state key itself — never to another state's label, so a profile is
    /// never presented as "Disconnected" unless it is off.
    fn state_label(&self, state: ConnectionState) -> String {
        let key = state_key(state);
        self.states
            .get(key)
            .cloned()
            .unwrap_or_else(|| key.to_owned())
    }
}

pub(super) fn messages(locale: Locale) -> Result<TrayTexts, String> {
    let mut catalogs: BTreeMap<String, TrayCatalogEntry> =
        serde_json::from_str(TRAY_CATALOG).map_err(|error| format!("tray catalog: {error}"))?;
    let entry = catalogs
        .remove(locale.code())
        .ok_or_else(|| format!("tray catalog has no {}", locale.code()))?;
    let mut menus: BTreeMap<String, QuitCatalogEntry> =
        serde_json::from_str(MENUS_CATALOG).map_err(|error| format!("menu catalog: {error}"))?;
    let quit = menus
        .remove(locale.code())
        .ok_or_else(|| format!("menu catalog has no {}", locale.code()))?
        .quit;
    Ok(TrayTexts {
        open_panel: entry.open_panel,
        disconnect_all: entry.disconnect_all,
        preferences: entry.preferences,
        quit,
        approval_terminal_title: locale.native().approval_terminal_title,
        states: entry.states,
    })
}

/// The catalog key of a state, as the panel catalog names it (`state.<key>`).
pub(super) fn state_key(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Off => "off",
        ConnectionState::Connecting => "connecting",
        ConnectionState::AwaitingApproval => "awaiting_approval",
        ConnectionState::Verifying => "verifying",
        ConnectionState::Connected => "connected",
        ConnectionState::Unresponsive => "unresponsive",
        ConnectionState::Reconnecting => "reconnecting",
        ConnectionState::Disconnecting => "disconnecting",
        ConnectionState::Dropped => "dropped",
        ConnectionState::CredentialsRejected => "credentials_rejected",
        ConnectionState::GatewayTimeout => "gateway_timeout",
        ConnectionState::MissingSecret => "missing_secret",
        ConnectionState::MissingProgram => "missing_program",
        ConnectionState::Offline => "offline",
        ConnectionState::HelperMissing => "helper_missing",
        ConnectionState::CleanupUnconfirmed => "cleanup_unconfirmed",
    }
}

/// One menu row. `profile_id` and `state` are set only on VPN rows;
/// `notice_dismissed` mirrors the host-stamped snapshot the model was built
/// from, so a model built before the stamp is visibly not the panel's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct MenuItemModel {
    pub(super) id: String,
    pub(super) label: String,
    pub(super) enabled: bool,
    pub(super) profile_id: Option<String>,
    pub(super) state: Option<ConnectionState>,
    pub(super) notice_dismissed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum MenuEntry {
    Item(MenuItemModel),
    Separator,
}

/// The whole menu as rows, in display order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct MenuModel {
    pub(super) entries: Vec<MenuEntry>,
}

impl MenuModel {
    /// Derives the menu from a snapshot: one row per VPN in snapshot order,
    /// then the fixed actions. With no VPNs the VPN section and its
    /// separator do not appear. `quit_armed` is false until the first
    /// `GetSnapshot` (parity with the macOS context item). While
    /// `quit_dialog_open` the VPN rows, "Disconnect all" and "Preferences"
    /// publish disabled (VPT-88): the panel's quit confirmation owns the
    /// screen, and acting underneath it would change what it lists;
    /// "Open panel" and "Quit" keep their state.
    pub(super) fn from_snapshot(
        snapshot: Option<&Snapshot>,
        texts: &TrayTexts,
        quit_armed: bool,
        quit_dialog_open: bool,
    ) -> Self {
        let vpns = snapshot.map_or(&[][..], |snapshot| &snapshot.vpns[..]);
        let mut entries: Vec<MenuEntry> = Vec::new();
        for vpn in vpns {
            // An approval that never arrived reads as a refused credential
            // in the state label; the failure code names it instead (the
            // same field the broker's approval notice decides on).
            let suffix = if vpn
                .failure
                .as_ref()
                .is_some_and(|failure| failure.code == ErrorCode::ApprovalNotReceived)
            {
                texts.approval_terminal_title.clone()
            } else {
                texts.state_label(vpn.state)
            };
            entries.push(MenuEntry::Item(MenuItemModel {
                id: format!("{TOGGLE_PREFIX}{}", vpn.profile.id),
                label: format!(
                    "{} — {}",
                    display_name(&vpn.profile.name, &vpn.profile.id),
                    suffix
                ),
                // The broker refuses `Toggle` in exactly these states
                // (`src/app.rs`); every other state, the transients and
                // `MissingSecret` included, stays clickable.
                enabled: !quit_dialog_open
                    && !matches!(
                        vpn.state,
                        ConnectionState::Offline
                            | ConnectionState::HelperMissing
                            | ConnectionState::MissingProgram
                    ),
                profile_id: Some(vpn.profile.id.clone()),
                state: Some(vpn.state),
                notice_dismissed: vpn.notice_dismissed,
            }));
        }
        if !vpns.is_empty() {
            entries.push(MenuEntry::Separator);
        }
        entries.push(fixed_item(
            DISCONNECT_ALL_ID,
            &texts.disconnect_all,
            !quit_dialog_open
                && vpns
                    .iter()
                    .any(|vpn| vpn.state.active() || vpn.retry_at.is_some()),
        ));
        entries.push(fixed_item(OPEN_PANEL_ID, &texts.open_panel, true));
        entries.push(fixed_item(
            PREFERENCES_ID,
            &texts.preferences,
            !quit_dialog_open,
        ));
        entries.push(MenuEntry::Separator);
        entries.push(fixed_item(QUIT_ID, &texts.quit, quit_armed));
        Self { entries }
    }

    pub(super) fn item(&self, id: &str) -> Option<&MenuItemModel> {
        self.entries.iter().find_map(|entry| match entry {
            MenuEntry::Item(item) if item.id == id => Some(item),
            _ => None,
        })
    }
}

fn fixed_item(id: &str, label: &str, enabled: bool) -> MenuEntry {
    MenuEntry::Item(MenuItemModel {
        id: id.to_owned(),
        label: label.to_owned(),
        enabled,
        profile_id: None,
        state: None,
        notice_dismissed: false,
    })
}

/// The name a row shows: control characters never reach a label, and an
/// empty name falls back to the profile id so the row is never blank.
fn display_name(name: &str, id: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control()).collect();
    if cleaned.trim().is_empty() {
        let cleaned_id: String = id.chars().filter(|c| !c.is_control()).collect();
        if cleaned_id.trim().is_empty() {
            return "VPN".to_owned();
        }
        return cleaned_id;
    }
    cleaned
}

/// What a menu click asks the host to do. `Ignore` is the only safe answer
/// to an id the host did not create, a disabled row, or a vanished profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum MenuAction {
    Toggle(String),
    DisconnectAll,
    OpenPanel,
    Preferences,
    Quit,
    Ignore,
}

/// Resolves a `MenuEvent` id against the current model — by id, never by
/// position. A `MissingSecret` row opens the panel instead of sending
/// `Toggle`, because the secret dialog lives there.
pub(super) fn resolve_action(menu_id: &str, model: &MenuModel) -> MenuAction {
    match menu_id {
        DISCONNECT_ALL_ID => fixed_action(model, DISCONNECT_ALL_ID, MenuAction::DisconnectAll),
        OPEN_PANEL_ID => fixed_action(model, OPEN_PANEL_ID, MenuAction::OpenPanel),
        PREFERENCES_ID => fixed_action(model, PREFERENCES_ID, MenuAction::Preferences),
        QUIT_ID => fixed_action(model, QUIT_ID, MenuAction::Quit),
        _ => match menu_id.strip_prefix(TOGGLE_PREFIX) {
            Some(profile_id) => match model.item(menu_id) {
                Some(item) if item.enabled && item.profile_id.as_deref() == Some(profile_id) => {
                    if item.state == Some(ConnectionState::MissingSecret) {
                        MenuAction::OpenPanel
                    } else {
                        MenuAction::Toggle(profile_id.to_owned())
                    }
                }
                _ => MenuAction::Ignore,
            },
            None => MenuAction::Ignore,
        },
    }
}

/// A fixed item acts only when the model publishes it enabled — the same
/// `enabled` criterion the VPN rows already enforce below. A direct D-Bus
/// call naming a disabled fixed id resolves to `Ignore`, never to action.
fn fixed_action(model: &MenuModel, id: &str, action: MenuAction) -> MenuAction {
    if model.item(id).is_some_and(|item| item.enabled) {
        action
    } else {
        MenuAction::Ignore
    }
}

/// Performs one resolved action through the host's own channels: commands go
/// to the actor by the same `backend.send` the panel uses, the panel opens
/// through the tray click's path, and quit/preferences are WebView events.
pub(super) fn dispatch(
    action: MenuAction,
    send: &mut dyn FnMut(Command),
    open_panel: &mut dyn FnMut(),
    script: &mut dyn FnMut(&str),
) {
    match action {
        MenuAction::Toggle(id) => send(Command::Toggle { id }),
        MenuAction::DisconnectAll => send(Command::DisconnectAll {}),
        MenuAction::OpenPanel => open_panel(),
        MenuAction::Preferences => {
            open_panel();
            script(PREFERENCES_SCRIPT);
        }
        MenuAction::Quit => script(QUIT_SCRIPT),
        MenuAction::Ignore => {}
    }
}

/// How long a menu quit waits for its WebView `RequestQuit` before the
/// tracker disarms itself (VPT-87). The dispatch-to-request hop is a
/// listener invocation plus one IPC send, so five seconds is generous.
/// No new timer: expiry is checked with the `Instant` the event loop
/// already stamps on menu/IPC events whenever the tracker next hears
/// from the quit flow (the panel polls `GetSnapshot` every 500 ms while
/// mounted), and the tracker publishes no menu state of its own, so
/// disarming lazily is observably the same as disarming on a tick.
pub(super) const MENU_QUIT_AWAITING_TIMEOUT: Duration = Duration::from_secs(5);

/// Tracks quit requests that originated from the tray menu, so their
/// `Confirm`/error reply opens the panel to show it (the Linux equivalent
/// of the macOS `quit_reply_needs_panel`). A quit the user started in the
/// panel is not tracked here: the panel is already in front of them.
#[derive(Default)]
pub(super) struct MenuQuitTracker {
    /// When the menu dispatched `vpnt:quit`; the next WebView `RequestQuit`
    /// answers it, unless the deadline passes first and this disarms.
    awaiting_since: Option<Instant>,
    pending: HashSet<String>,
}

impl MenuQuitTracker {
    pub(super) fn note_menu_quit(&mut self, now: Instant) {
        self.awaiting_since = Some(now);
    }

    fn expire_awaiting(&mut self, now: Instant) {
        if self.awaiting_since.is_some_and(|armed_at| {
            now.saturating_duration_since(armed_at) >= MENU_QUIT_AWAITING_TIMEOUT
        }) {
            self.awaiting_since = None;
        }
    }

    pub(super) fn note_request(&mut self, request: &Request, now: Instant) {
        self.expire_awaiting(now);
        if self.awaiting_since.is_some() && matches!(request.command, Command::RequestQuit { .. }) {
            self.pending.insert(request.id.clone());
            self.awaiting_since = None;
        }
    }

    /// The tracked request never reached the actor: the panel must open to
    /// say so, and nothing stays pending.
    pub(super) fn note_send_failure(&mut self, id: &str) -> bool {
        let was_pending = self.pending.remove(id);
        if was_pending {
            self.awaiting_since = None;
        }
        was_pending
    }

    /// Whether this reply is the tracked quit's confirmation or error.
    pub(super) fn needs_panel(&mut self, reply: &Reply) -> bool {
        self.pending.remove(&reply.id)
            && (matches!(reply.quit, Some(QuitResult::Confirm { .. })) || reply.error.is_some())
    }
}

/// The host's menu state: the locale's texts, whether Quit is armed, and
/// the newest stamped snapshot the model is derived from.
#[derive(Clone, Debug)]
pub(super) struct TrayMenuState {
    locale: Locale,
    texts: TrayTexts,
    quit_armed: bool,
    /// The panel's quit confirmation is on screen (VPT-88). Set when a
    /// `QuitResult::Confirm` reply is delivered to the WebView, cleared by
    /// the UI's `quit_dialog_closed` report, by `QuitResult::Exit`, or by a
    /// WebView navigation/reload (which discards the dialog with the page).
    quit_dialog_open: bool,
    snapshot: Option<Snapshot>,
}

impl Default for TrayMenuState {
    fn default() -> Self {
        Self::new(Locale::default())
    }
}

impl TrayMenuState {
    pub(super) fn new(locale: Locale) -> Self {
        Self {
            locale,
            texts: messages(locale).expect("compiled tray catalogs"),
            quit_armed: false,
            quit_dialog_open: false,
            snapshot: None,
        }
    }

    pub(super) fn model(&self) -> MenuModel {
        MenuModel::from_snapshot(
            self.snapshot.as_ref(),
            &self.texts,
            self.quit_armed,
            self.quit_dialog_open,
        )
    }

    /// Marks the confirmation open or closed from the reply about to be
    /// delivered to the WebView: `Confirm` opens it, `Exit` closes it (the
    /// app is leaving anyway). Any other reply leaves the mark alone.
    /// Returns whether the mark changed, so the caller republishes.
    pub(super) fn note_quit_reply(&mut self, reply: &Reply) -> bool {
        let was_open = self.quit_dialog_open;
        match (&reply.quit, reply.error.is_none()) {
            (Some(QuitResult::Confirm { .. }), true) => self.quit_dialog_open = true,
            (Some(QuitResult::Exit {}), true) => self.quit_dialog_open = false,
            _ => {}
        }
        self.quit_dialog_open != was_open
    }

    /// The dialog closed without exiting (the UI's report, or the WebView
    /// navigated/reloaded and discarded it): the menu returns to normal.
    /// Idempotent — a duplicate or stray report changes nothing. Returns
    /// whether the mark changed, so the caller republishes exactly then.
    pub(super) fn close_quit_dialog(&mut self) -> bool {
        let was_open = self.quit_dialog_open;
        self.quit_dialog_open = false;
        was_open
    }

    /// Records the stamped snapshot (the caller stamps the reply's snapshot
    /// first, so the menu reads exactly what the panel receives).
    pub(super) fn note_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshot = Some(snapshot);
    }

    /// Arms Quit once the renderer proved it mounted (first `GetSnapshot`).
    /// Returns whether anything changed.
    pub(super) fn arm_quit(&mut self) -> bool {
        let was_armed = self.quit_armed;
        self.quit_armed = true;
        !was_armed
    }

    /// Relabels when the effective locale changes. Returns whether anything
    /// changed.
    pub(super) fn set_locale(&mut self, locale: Locale) -> bool {
        if locale == self.locale {
            return false;
        }
        self.texts = messages(locale).expect("compiled tray catalogs");
        self.locale = locale;
        true
    }
}

/// Builds the `muda` menu for one model. On the no-op Linux platform the
/// items live in the shared snapshot the KSNI backend publishes; the
/// handles are cloned into the menu, so the holders can drop here.
pub(super) fn build_menu(model: &MenuModel) -> Result<Menu, String> {
    enum Holder {
        Item(MenuItem),
        Separator(PredefinedMenuItem),
    }
    let mut holders: Vec<Holder> = Vec::new();
    for entry in &model.entries {
        holders.push(match entry {
            MenuEntry::Item(item) => Holder::Item(MenuItem::with_id(
                item.id.clone(),
                item.label.clone(),
                item.enabled,
                None,
            )),
            MenuEntry::Separator => Holder::Separator(PredefinedMenuItem::separator()),
        });
    }
    let items: Vec<&dyn IsMenuItem> = holders
        .iter()
        .map(|holder| match holder {
            Holder::Item(item) => item as &dyn IsMenuItem,
            Holder::Separator(separator) => separator as &dyn IsMenuItem,
        })
        .collect();
    Menu::with_items(&items).map_err(|error| error.to_string())
}
