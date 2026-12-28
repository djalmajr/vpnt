//! Menu-bar icon: the pure selection from a [`Snapshot`] and the native AppKit
//! adapter that loads the packaged SVG it names.
//!
//! Since the decision of 2026-12-12 (VPT-81) both operating systems read the
//! same three states with the same art, the Linux SVGs in `packaging/linux`:
//! the open lock (`vpnt.svg`) means nothing verified connected, the closed
//! lock (`vpnt-one.svg`) means one or more verified tunnels of any kind, and
//! the warning triangle (`vpnt-warn.svg`) means attention. There is no count
//! and no kind in the reading.
//! Selection is pure and exhaustively tested; only [`Controller`] touches
//! AppKit.

use super::dismissed::{self, Dismissed};
use crate::model::Snapshot;
use crate::session::ConnectionState;
use objc2::rc::Retained;
use objc2::{AnyThread, MainThreadMarker};
use objc2_app_kit::{NSCellImagePosition, NSImage, NSStatusBarButton, NSStatusItem};
use objc2_foundation::{NSData, NSSize};
use std::collections::BTreeMap;
use std::collections::HashMap;
use tray_icon::TrayIcon as Tray;

#[cfg(test)]
#[path = "icon/tests.rs"]
mod tests;

/// Menu-bar items are smaller than the tray library's 22 pt custom-icon cap, so
/// an icon is fitted to 18 pt of height with its own aspect ratio.
const SYMBOL_HEIGHT: f64 = 18.0;

/// The packaged art both operating systems share (the same files the Linux
/// side embeds): open lock, closed lock and warning triangle. They are white
/// with alpha; a template image uses only the alpha.
const OPEN_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt.svg");
const CONNECTED_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt-one.svg");
const WARNING_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt-warn.svg");

/// The status item's tooltip, and the one string re-applied to make the tray
/// library refresh its click target after the image changes.
pub(crate) const TOOLTIP: &str = super::PRODUCT_NAME;

/// Side of the transparent placeholder, in pixels and in points: the same
/// 18 pt the symbols are fitted to.
const PLACEHOLDER: u32 = 18;

/// The only helper marker that proves an authoritative snapshot came from an
/// installed helper (`src/broker/snapshot.rs:123`). Anything else is unverified.
const INSTALLED: &str = "installed";

/// One menu-bar reading. Every variant names one of the packaged SVGs; there
/// is no invented fallback, because a failed load must surface as an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Icon {
    /// Nothing verified connected, or no authoritative snapshot yet.
    Open,
    /// One or more verified tunnels, of any kind.
    Connected,
    /// Attention: unresponsive, error or unverified helper.
    Warning,
}

impl Icon {
    /// Every reading the selector can produce. Creation resolves all of them, so
    /// a new variant cannot ship without art.
    pub(crate) const ALL: [Self; 3] = [Self::Open, Self::Connected, Self::Warning];

    pub(crate) fn svg(self) -> &'static [u8] {
        match self {
            Self::Open => OPEN_SVG,
            Self::Connected => CONNECTED_SVG,
            Self::Warning => WARNING_SVG,
        }
    }
}

/// Chooses the menu-bar icon for one reply.
///
/// `error` marks a failed reply. It always wins, even when the reply also
/// carries a snapshot: a failed request never proves a tunnel, so the tray must
/// not keep showing a closed lock from a possibly stale state.
///
/// `dismissed` is the set of notices the owner closed: a profile whose notice
/// is closed (identity still matching) reads as off — it is not attention and
/// it proves no tunnel.
pub(crate) fn icon_for(
    snapshot: Option<&Snapshot>,
    error: bool,
    dismissed: &HashMap<String, Dismissed>,
) -> Icon {
    if error {
        return Icon::Warning;
    }
    let Some(snapshot) = snapshot else {
        // No authoritative snapshot yet: never claim a verified tunnel.
        return Icon::Open;
    };
    // A demonstration is never presented as a real tunnel, whatever its
    // simulated states say.
    if snapshot.demo {
        return Icon::Open;
    }
    // A privileged component operation, or a helper that is not the installed
    // one ("missing", "outdated", or any marker that is not proof), is
    // attention rather than a closed lock.
    if snapshot.component_operation.is_some() || snapshot.helper != INSTALLED {
        return Icon::Warning;
    }
    let mut verified = false;
    for view in &snapshot.vpns {
        if dismissed::closed(dismissed, view) {
            continue;
        }
        match view.state {
            // Only a connected state is a verified tunnel. The reading does
            // not carry the kind (IPsec, Fortinet SSL and OpenVPN all count)
            // nor a count: one or several verified tunnels read the same
            // closed lock.
            ConnectionState::Connected => verified = true,
            // Work in progress proves no tunnel and is not a problem either: it
            // reads like Off, so the triangle is kept for what needs attention.
            ConnectionState::Off
            | ConnectionState::Connecting
            | ConnectionState::AwaitingApproval
            | ConnectionState::Verifying
            | ConnectionState::Reconnecting
            | ConnectionState::Disconnecting => {}
            // Unresponsive and error states need attention, and attention
            // outranks any verified profile.
            _ => return Icon::Warning,
        }
    }
    if verified {
        Icon::Connected
    } else {
        Icon::Open
    }
}

/// A menu-bar-sized transparent icon.
///
/// The tray library captures its click target's frame when the status item is
/// created and refreshes it only from its own setters, so the item must be born
/// with a real size. The open lock replaces this placeholder in the same
/// main-thread callback, before the first draw.
pub(crate) fn placeholder() -> Result<tray_icon::Icon, Error> {
    let rgba = vec![0_u8; (PLACEHOLDER * PLACEHOLDER * 4) as usize];
    tray_icon::Icon::from_rgba(rgba, PLACEHOLDER, PLACEHOLDER).map_err(|_| Error::Placeholder)
}

/// Owns the status item's image.
///
/// Every reading is resolved during [`Controller::new`], before a verified closed
/// lock can be shown, so art AppKit cannot load fails creation instead of leaving
/// a stale icon at runtime. After that, applying an icon only touches the cached
/// image and the typed button.
pub(crate) struct Controller {
    tray: Tray,
    button: Retained<NSStatusBarButton>,
    applied: Option<Icon>,
    images: BTreeMap<Icon, Retained<NSImage>>,
}

impl Controller {
    /// Resolves all three readings, then puts the open lock on the status item
    /// before it first draws. Art AppKit cannot load fails here.
    pub(crate) fn new(tray: Tray) -> Result<Self, Error> {
        let marker = MainThreadMarker::new().ok_or(Error::NotMainThread)?;
        let item: Retained<NSStatusItem> = tray.ns_status_item().ok_or(Error::NoStatusItem)?;
        let button = item.button(marker).ok_or(Error::NoButton)?;
        let mut images = BTreeMap::new();
        for icon in Icon::ALL {
            images.insert(icon, load(icon)?);
        }
        let mut controller = Self {
            tray,
            button,
            applied: None,
            images,
        };
        controller.apply(Icon::Open)?;
        Ok(controller)
    }

    /// Applies the icon the reply proves. An error reply shows attention.
    pub(crate) fn show(
        &mut self,
        snapshot: Option<&Snapshot>,
        error: bool,
        dismissed: &HashMap<String, Dismissed>,
    ) -> Result<(), Error> {
        self.apply(icon_for(snapshot, error, dismissed))
    }

    /// Takes the status item out of the menu bar, or makes it again with the
    /// same menu and the same reading.
    pub(crate) fn set_visible(&mut self, visible: bool) -> Result<(), Error> {
        self.tray
            .set_visible(visible)
            .map_err(|_| Error::NoStatusItem)?;
        if !visible {
            return Ok(());
        }
        let marker = MainThreadMarker::new().ok_or(Error::NotMainThread)?;
        let item = self.tray.ns_status_item().ok_or(Error::NoStatusItem)?;
        self.button = item.button(marker).ok_or(Error::NoButton)?;
        let reading = self.applied.take().unwrap_or(Icon::Open);
        self.apply(reading)
    }

    fn apply(&mut self, next: Icon) -> Result<(), Error> {
        // An unchanged reading does no work: the image is already on the button.
        if self.applied == Some(next) {
            return Ok(());
        }
        let image = self
            .images
            .get(&next)
            .ok_or(Error::MissingImage(next))?
            .clone();
        self.button.setImage(Some(&image));
        // The tray library uses the same position when it sets an image itself.
        self.button.setImagePosition(NSCellImagePosition::ImageLeft);
        // Re-applying the unchanged tooltip is the library's public way to
        // resize its click target to the button frame the new image produced.
        self.tray
            .set_tooltip(Some(TOOLTIP))
            .map_err(|_| Error::Resync)?;
        self.applied = Some(next);
        Ok(())
    }
}

/// Fits an icon to the menu bar height without changing its aspect ratio.
/// An icon that reports no height is left alone rather than divided by zero.
fn fitted(size: NSSize) -> NSSize {
    if size.height <= 0.0 {
        return size;
    }
    let scale = SYMBOL_HEIGHT / size.height;
    NSSize::new(size.width * scale, SYMBOL_HEIGHT)
}

/// Loads one packaged SVG through AppKit as a template image, scaled to the
/// menu bar with its aspect ratio preserved.
fn load(icon: Icon) -> Result<Retained<NSImage>, Error> {
    let data = NSData::with_bytes(icon.svg());
    let image = NSImage::initWithData(NSImage::alloc(), &data).ok_or(Error::MissingImage(icon))?;
    image.setSize(fitted(image.size()));
    // Template ink follows the menu-bar appearance; the SVG is white with
    // alpha, and a template image uses only the alpha.
    image.setTemplate(true);
    Ok(image)
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    NotMainThread,
    NoStatusItem,
    NoButton,
    Resync,
    Placeholder,
    MissingImage(Icon),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMainThread => f.write_str("tray icon update is not on the main thread"),
            Self::NoStatusItem => f.write_str("tray has no status item"),
            Self::NoButton => f.write_str("tray status item has no button"),
            Self::Resync => f.write_str("tray click target could not be refreshed"),
            Self::Placeholder => f.write_str("tray placeholder icon was rejected"),
            Self::MissingImage(icon) => {
                write!(f, "bundled tray SVG for {icon:?} is unavailable")
            }
        }
    }
}
