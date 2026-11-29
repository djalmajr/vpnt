//! Native Edit menu for the WebView host.
//!
//! `tao` creates no `NSMenu` and `wry` only forwards key events to
//! `NSApplication.mainMenu`, so without a main menu nothing translates
//! Cmd+V/C/X/A/Z into the standard AppKit editing actions. This module installs
//! one as `NSApp.mainMenu` using the `muda` predefined items that `tray-icon`
//! already re-exports. Each item targets `nil`, so AppKit sends `undo:`,
//! `redo:`, `cut:`, `copy:`, `paste:` and `selectAll:` down the responder chain
//! to the focused `WKWebView`, which edits the focused field itself. The
//! clipboard is never read, written or bridged here, and the web content,
//! its CSP and the IPC schema are untouched.
//!
//! The menu is built and updated on the UI thread only (`muda` asserts it).
//!
//! Besides the Edit submenu (the AppKit selectors), the application menu
//! carries a custom `MenuItem` with a fixed id, localized text and the
//! native Meta+Q accelerator. It is deliberately not a `PredefinedMenuItem::quit`:
//! that ends the process directly through AppKit, bypassing the typed quit
//! flow the footer uses. The only path out is the WebView's own quit flow —
//! the host forwards this single id from the `MenuEvent` callback.
//!
//! Because an Accessory app has no menu bar of its own, that item is not
//! reachable by click. The status item carries its own Quit `MenuItem` — a
//! distinct instance of the same fixed id (the crate maps one item instance
//! to one platform menu), no accelerator and disabled until the renderer is
//! ready — as a native context menu opened by a right click. The same
//! `MenuEvent` id rides the filter and the same WebView quit flow, so the
//! context gesture and the main menu cannot diverge.

use crate::localization::Locale;
use serde::Deserialize;
use std::collections::BTreeMap;
use tray_icon::menu::{
    ContextMenu, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu,
    accelerator::{Accelerator, Code, Modifiers},
};

/// Shared pt-BR/en-US catalog; the `Locale` codes are its keys.
const CATALOG: &str = include_str!("../../ui/src/locales/menus.json");

/// The fixed id of the custom Quit item: the only id the host forwards to
/// the WebView quit flow. No other menu id may reach it.
pub(super) const QUIT_MENU_ID: &str = "quit";

/// Keeps the event mesh pinned to the quit item — only its id is forwarded,
/// never a label, a payload or an argument.
pub(super) fn is_quit_event(event_id: &MenuId) -> bool {
    event_id.as_ref() == QUIT_MENU_ID
}

/// The native Meta+Q equivalent for the Quit item: a custom accelerator, not
/// a predefined one, so the menu item never ends the app through AppKit.
fn quit_accelerator() -> Accelerator {
    Accelerator::new(Modifiers::META, Code::KeyQ)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Messages {
    edit: String,
    undo: String,
    redo: String,
    cut: String,
    copy: String,
    paste: String,
    select_all: String,
    quit: String,
}

fn messages(locale: Locale) -> Result<Messages, String> {
    let mut catalogs: BTreeMap<String, Messages> =
        serde_json::from_str(CATALOG).map_err(|error| format!("menu catalog: {error}"))?;
    catalogs
        .remove(locale.code())
        .ok_or_else(|| format!("menu catalog has no {}", locale.code()))
}

/// Owns the installed menu so it lives as long as the event loop.
pub(super) struct EditMenu {
    /// Never read: it keeps the `NSMenu` tree and its items alive.
    _menu: Menu,
    edit: Submenu,
    undo: PredefinedMenuItem,
    redo: PredefinedMenuItem,
    cut: PredefinedMenuItem,
    copy: PredefinedMenuItem,
    paste: PredefinedMenuItem,
    select_all: PredefinedMenuItem,
    quit: MenuItem,
    /// Taken by the tray icon at install; never read back here.
    context: Option<Menu>,
    /// The status-item Quit item: the tray owns the menu, this handle keeps
    /// the label and enabled state the context gesture relabels and arms.
    context_quit: Option<MenuItem>,
    locale: Locale,
}

impl EditMenu {
    /// Installs `NSApp.mainMenu`. Must run on the main thread, inside the
    /// running event loop.
    pub(super) fn install(locale: Locale) -> Result<Self, String> {
        let text = messages(locale)?;
        let undo = PredefinedMenuItem::undo(Some(&text.undo));
        let redo = PredefinedMenuItem::redo(Some(&text.redo));
        let cut = PredefinedMenuItem::cut(Some(&text.cut));
        let copy = PredefinedMenuItem::copy(Some(&text.copy));
        let paste = PredefinedMenuItem::paste(Some(&text.paste));
        let select_all = PredefinedMenuItem::select_all(Some(&text.select_all));
        let quit = MenuItem::with_id(QUIT_MENU_ID, &text.quit, true, Some(quit_accelerator()));
        let separator = PredefinedMenuItem::separator();
        let edit = Submenu::with_items(
            &text.edit,
            true,
            &[&undo, &redo, &separator, &cut, &copy, &paste, &select_all],
        )
        .map_err(|error| error.to_string())?;
        // AppKit treats the first main-menu entry as the application menu. It
        // carries only the Quit item: Edit must not take that slot, and the
        // Quit item never ends the process through AppKit — the WebView owns
        // the typed quit flow.
        let application = Submenu::with_items(super::PRODUCT_NAME, true, &[&quit])
            .map_err(|error| error.to_string())?;
        let menu = Menu::with_items(&[&application, &edit]).map_err(|error| error.to_string())?;
        // The status-item context menu: a distinct Quit instance that starts
        // disabled, built from the same catalog resolved above. It is built
        // separately so its failure degrades to the main menu and the footer
        // staying operable, never to a dead host.
        let (context, context_quit) = {
            let item = MenuItem::with_id(QUIT_MENU_ID, &text.quit, false, None);
            match Menu::with_items(&[&item]) {
                Ok(menu) => (Some(menu), Some(item)),
                Err(error) => {
                    eprintln!("Could not create status-item menu: {error}");
                    (None, None)
                }
            }
        };
        menu.init_for_nsapp();
        Ok(Self {
            _menu: menu,
            edit,
            undo,
            redo,
            cut,
            copy,
            paste,
            select_all,
            quit,
            context,
            context_quit,
            locale,
        })
    }

    /// The status-item context menu, taken by the tray icon. `None` when the
    /// menu could not be built: the tray then carries no context menu and the
    /// main menu and the footer keep working.
    pub(super) fn take_context_menu(&mut self) -> Option<Box<dyn ContextMenu>> {
        self.context
            .take()
            .map(|menu| Box::new(menu) as Box<dyn ContextMenu>)
    }

    /// Enables the status-item Quit item once. The host calls this on the
    /// first valid snapshot request: the renderer has mounted and installed
    /// its quit listener, so the gesture cannot be lost. The guard is the
    /// item's own local state — re-arming is a no-op once enabled.
    pub(super) fn arm_context_item(&self) {
        if let Some(item) = &self.context_quit
            && !item.is_enabled()
        {
            item.set_enabled(true);
        }
    }

    /// Relabels the menu only when the effective language differs from the
    /// installed one. The key equivalents and actions are not touched.
    pub(super) fn set_locale(&mut self, locale: Locale) {
        if locale == self.locale {
            return;
        }
        let Ok(text) = messages(locale) else {
            return;
        };
        self.edit.set_text(&text.edit);
        self.undo.set_text(&text.undo);
        self.redo.set_text(&text.redo);
        self.cut.set_text(&text.cut);
        self.copy.set_text(&text.copy);
        self.paste.set_text(&text.paste);
        self.select_all.set_text(&text.select_all);
        self.quit.set_text(&text.quit);
        if let Some(item) = &self.context_quit {
            item.set_text(&text.quit);
        }
        self.locale = locale;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_language_has_a_complete_menu_catalog() {
        let english = messages(Locale::EnUs).unwrap();
        let portuguese = messages(Locale::PtBr).unwrap();
        for text in [&english, &portuguese] {
            for label in [
                &text.edit,
                &text.undo,
                &text.redo,
                &text.cut,
                &text.copy,
                &text.paste,
                &text.select_all,
            ] {
                assert!(!label.trim().is_empty());
                // `muda` reads `&` as a mnemonic marker.
                assert!(!label.contains('&'));
            }
        }
        assert_ne!(english.paste, portuguese.paste);
        assert_ne!(english.quit, portuguese.quit);
    }

    #[test]
    fn quit_item_is_localized_and_carries_the_fixed_meta_q_equivalent() {
        let english = messages(Locale::EnUs).unwrap();
        let portuguese = messages(Locale::PtBr).unwrap();
        assert_eq!(english.quit, "Quit");
        assert_eq!(portuguese.quit, "Sair");
        for text in [&english, &portuguese] {
            assert!(!text.quit.trim().is_empty());
            // `muda` reads `&` as a mnemonic marker.
            assert!(!text.quit.contains('&'));
        }
        // The equivalent is the native Meta+Q, never a predefined quit.
        assert_eq!(
            quit_accelerator(),
            Accelerator::new(Modifiers::META, Code::KeyQ)
        );
    }

    #[test]
    fn the_quit_event_filter_matches_only_the_fixed_id() {
        assert!(is_quit_event(&MenuId::new(QUIT_MENU_ID)));
        assert!(!is_quit_event(&MenuId::new("")));
        assert!(!is_quit_event(&MenuId::new("quit ")));
        assert!(!is_quit_event(&MenuId::new("quit-unconfirmed")));
        assert!(!is_quit_event(&MenuId::new("quit-fake")));
        assert!(!is_quit_event(&MenuId::new("edit")));
        assert!(!is_quit_event(&MenuId::new("menu.quit")));
    }

    #[test]
    fn catalog_keys_are_exactly_the_supported_locales() {
        let catalogs: BTreeMap<String, serde_json::Value> = serde_json::from_str(CATALOG).unwrap();
        let mut keys: Vec<_> = catalogs.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, [Locale::EnUs.code(), Locale::PtBr.code()]);
    }
}
