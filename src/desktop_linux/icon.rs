use super::dismissed::{self, Dismissed};
use crate::model::Snapshot;
use crate::session::ConnectionState;
use std::collections::HashMap;
use std::{
    ffi::OsStr,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// The symbolic icon the Arch package installs from `packaging/linux/vpnt.svg`
/// (see `packaging/arch/PKGBUILD`): `symbolic/apps/vpnt-symbolic.svg` in the
/// hicolor theme, plus the same file as `symbolic/apps/vpnt-symbolic` without an
/// extension. The Omarchy bar recognizes the `-symbolic` suffix and paints the
/// icon through its alpha with the bar's own foreground (`root.foreground` in
/// `/usr/share/omarchy/shell/plugins/bar/widgets/Tray.qml`), so the theme decides
/// color and opacity. It is the very same lock art, with no Omarchy palette or
/// special artwork.
const SYMBOLIC_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt.svg");
const SYMBOLIC_ONE_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt-one.svg");
const SYMBOLIC_STACK_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt-stack.svg");
const SYMBOLIC_WARN_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt-warn.svg");

/// The only helper marker that proves an authoritative snapshot came from an
/// installed helper (`src/broker/snapshot.rs`). Anything else is unverified.
const INSTALLED: &str = "installed";

/// One tray reading, chosen from the authoritative snapshot. The shapes mirror
/// the macOS vocabulary by weight rather than by kind: an open lock claims no
/// verified tunnel, one closed lock proves exactly one, the stacked pair proves
/// two or more (two profiles of the same kind count twice), and the triangle
/// marks attention. Every variant is drawn in white on a transparent field, as
/// an alpha mask the bar can tint.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum TrayState {
    /// Nothing verified connected, or no authoritative snapshot yet.
    Open,
    /// Exactly one verified tunnel.
    Single,
    /// Two or more verified tunnels.
    Stack,
    /// Attention: unresponsive, cleanup, error or unverified helper.
    Warning,
}

/// The packaged resource a state publishes under Omarchy: the extension-less
/// themed name and the exact bytes a valid installed copy must have.
pub(super) struct Symbolic {
    pub(super) name: &'static str,
    pub(super) packaged: &'static [u8],
}

impl TrayState {
    /// Every reading the selector can produce. The package installs a symbolic
    /// resource for each one, so a new variant cannot ship without art. The
    /// production path always publishes one concrete state, so this enumeration
    /// only drives the fixtures and the parity test.
    #[cfg(test)]
    pub(super) const ALL: [Self; 4] = [Self::Open, Self::Single, Self::Stack, Self::Warning];

    pub(super) fn symbolic(self) -> Symbolic {
        Symbolic {
            name: match self {
                Self::Open => "vpnt-symbolic",
                Self::Single => "vpnt-one-symbolic",
                Self::Stack => "vpnt-stack-symbolic",
                Self::Warning => "vpnt-warn-symbolic",
            },
            packaged: match self {
                Self::Open => SYMBOLIC_SVG,
                Self::Single => SYMBOLIC_ONE_SVG,
                Self::Stack => SYMBOLIC_STACK_SVG,
                Self::Warning => SYMBOLIC_WARN_SVG,
            },
        }
    }

    pub(super) fn rgba(self) -> Vec<u8> {
        match self {
            Self::Open => open_lock_rgba(),
            Self::Single => closed_lock_rgba(),
            Self::Stack => stack_rgba(),
            Self::Warning => warning_rgba(),
        }
    }

    pub(super) fn icon(self) -> Result<tray_icon::Icon, tray_icon::BadIcon> {
        tray_icon::Icon::from_rgba(self.rgba(), 32, 32)
    }
}

/// Which reading the reply proves.
///
/// `error` marks a failed reply. It always wins, even when the reply also
/// carries a snapshot: a failed request never proves a tunnel, so the tray
/// must not keep showing a closed lock from a possibly stale state.
///
/// `dismissed` is the set of notices the owner closed: a profile whose notice
/// is closed (identity still matching) reads as off — it is not attention and
/// it proves no tunnel — so the other tunnels' reading shows immediately.
pub(super) fn tray_state(
    snapshot: Option<&Snapshot>,
    error: bool,
    dismissed: &HashMap<String, Dismissed>,
) -> TrayState {
    if error {
        return TrayState::Warning;
    }
    let Some(snapshot) = snapshot else {
        // No authoritative snapshot yet: never claim a verified tunnel.
        return TrayState::Open;
    };
    // A demonstration is never presented as a real tunnel, whatever its
    // simulated states say.
    if snapshot.demo {
        return TrayState::Open;
    }
    // A privileged component operation, or a helper that is not the installed
    // one ("missing", "outdated", or any marker that is not proof), is
    // attention rather than a closed lock.
    if snapshot.component_operation.is_some() || snapshot.helper != INSTALLED {
        return TrayState::Warning;
    }
    let mut verified = 0_u32;
    for view in &snapshot.vpns {
        if dismissed::closed(dismissed, view) {
            continue;
        }
        match view.state {
            // Only a connected state is a verified tunnel; the count is per
            // profile, so two profiles of the same kind still count as two.
            ConnectionState::Connected => verified += 1,
            // Work in progress proves no tunnel and is not a problem either: it
            // reads like Off, so the triangle is kept for what needs attention.
            ConnectionState::Off
            | ConnectionState::Connecting
            | ConnectionState::AwaitingApproval
            | ConnectionState::Verifying
            | ConnectionState::Reconnecting
            | ConnectionState::Disconnecting => {}
            // Unresponsive, cleanup and error states need attention, and
            // attention outranks any verified profile.
            _ => return TrayState::Warning,
        }
    }
    match verified {
        0 => TrayState::Open,
        1 => TrayState::Single,
        _ => TrayState::Stack,
    }
}

fn paint(rgba: &mut [u8], x: i32, y: i32) {
    if (0..32).contains(&x) && (0..32).contains(&y) {
        let i = ((y * 32 + x) * 4) as usize;
        rgba[i..i + 4].copy_from_slice(&[255, 255, 255, 255]);
    }
}

fn blank() -> Vec<u8> {
    vec![0; 32 * 32 * 4]
}

fn clear(rgba: &mut [u8], x: i32, y: i32) {
    if (0..32).contains(&x) && (0..32).contains(&y) {
        let i = ((y * 32 + x) * 4) as usize;
        rgba[i..i + 4].copy_from_slice(&[0, 0, 0, 0]);
    }
}

/// The open lock kept from the first release: the same body, left stem and
/// right-open shackle the packaged `vpnt.svg` draws (pixel-identical mask, see
/// the parity test).
pub(super) fn open_lock_rgba() -> Vec<u8> {
    let mut rgba = blank();
    for y in 0_i32..32 {
        for x in 0_i32..32 {
            let body = (6..=25).contains(&x) && (15..=27).contains(&y);
            let distance = (x - 15).pow(2) + (y - 10).pow(2);
            let shackle = (36..=81).contains(&distance) && y <= 10 && x <= 22;
            let left_stem = (6..=9).contains(&x) && (9..=16).contains(&y);
            if body || shackle || left_stem {
                paint(&mut rgba, x, y);
            }
        }
    }
    rgba
}

pub(super) fn open_lock() -> Result<tray_icon::Icon, tray_icon::BadIcon> {
    TrayState::Open.icon()
}

/// One closed padlock: the upper half of the ring around `(cx, cy)` between
/// the squared radii, its two legs dropped to the body, and the body itself.
/// The single-lock art reuses the open lock's body and arch geometry with both
/// legs closed; the stack reuses the same language at a smaller scale.
fn paint_lock(
    rgba: &mut [u8],
    cx: i32,
    cy: i32,
    ring: std::ops::RangeInclusive<i32>,
    body: (i32, i32, i32, i32),
) {
    let (x0, x1, top, bottom) = body;
    for y in 0..=cy {
        for x in 0..32 {
            if ring.contains(&((x - cx).pow(2) + (y - cy).pow(2))) {
                paint(rgba, x, y);
            }
        }
    }
    for y in cy + 1..top {
        for x in 0..32 {
            if ring.contains(&(x - cx).pow(2)) {
                paint(rgba, x, y);
            }
        }
    }
    for y in top..=bottom {
        for x in x0..=x1 {
            paint(rgba, x, y);
        }
    }
}

/// One verified tunnel: the open lock's body and arch with the shackle closed
/// on both sides.
fn closed_lock_rgba() -> Vec<u8> {
    let mut rgba = blank();
    paint_lock(&mut rgba, 15, 11, 36..=81, (6, 25, 15, 27));
    rgba
}

/// Two or more verified tunnels: two smaller closed padlocks stepped up-left
/// and down-right, the stacked reading the macOS tray gives the same news.
fn stack_rgba() -> Vec<u8> {
    let mut rgba = blank();
    paint_lock(&mut rgba, 10, 6, 16..=36, (4, 16, 11, 21));
    paint_lock(&mut rgba, 19, 12, 16..=36, (13, 25, 17, 27));
    rgba
}

/// Attention: the filled triangle with the exclamation carved out, the same
/// warning vocabulary as the macOS triangle.
fn warning_rgba() -> Vec<u8> {
    let mut rgba = blank();
    for y in 5..=27 {
        let half = (y - 3) / 2;
        for x in 16 - half..=15 + half {
            paint(&mut rgba, x, y);
        }
    }
    for y in 10..=19 {
        clear(&mut rgba, 15, y);
        clear(&mut rgba, 16, y);
    }
    clear(&mut rgba, 15, 22);
    clear(&mut rgba, 16, 22);
    rgba
}

/// What the tray registers as its icon payload. `TRAY_ID`, the hit target, the
/// tooltip, the title and the click handling are identical in both cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TrayArt {
    /// Publishes the installed symbolic resource as `IconName` by absolute path,
    /// with no pixmap. The name keeps the `-symbolic` suffix, so the bar masks
    /// the artwork with its own foreground, and loading a file skips the
    /// themed-name lookup that a running shell can keep cached as a miss.
    SymbolicPath(PathBuf),
    /// Publishes the RGBA art drawn above, as it did before the Omarchy bar was
    /// asked to tint the icon.
    Pixmap,
}

/// Under Omarchy the published `IconName` is the installed symbolic file itself,
/// because the bar resolves a path without going through the themed-name lookup.
/// Anywhere else the app keeps publishing its own pixmap, with no name at all:
/// the lookups of other hosts are not what this was measured against.
pub(super) fn tray_art(omarchy: bool, alias: Option<PathBuf>) -> TrayArt {
    match (omarchy, alias) {
        (true, Some(alias)) => TrayArt::SymbolicPath(alias),
        _ => TrayArt::Pixmap,
    }
}

/// Icon theme search directories in the order the desktop lookup uses them: the
/// user's directory first, then the system ones. Following the icon theme spec,
/// `$XDG_DATA_HOME` defaults to `~/.local/share` and `$XDG_DATA_DIRS` to
/// `/usr/local/share:/usr/share`; empty and relative values are ignored.
pub(super) fn theme_icon_dirs(
    home: &Path,
    data_home: Option<&OsStr>,
    data_dirs: Option<&OsStr>,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    match data_home.map(Path::new).filter(|p| p.is_absolute()) {
        Some(dir) => roots.push(dir.to_path_buf()),
        None => roots.push(home.join(".local/share")),
    }
    match data_dirs.filter(|list| !list.is_empty()) {
        Some(list) => roots.extend(std::env::split_paths(list).filter(|p| p.is_absolute())),
        None => roots.extend([
            PathBuf::from("/usr/local/share"),
            PathBuf::from("/usr/share"),
        ]),
    }
    roots.into_iter().map(|root| root.join("icons")).collect()
}

/// The extension-less symbolic file the package installs next to
/// `<name>.svg`, as an absolute path in the first search directory that
/// holds the packaged artwork. A corrupt file cannot shadow a valid copy.
///
/// The bar receives the path in an `image://icon/<name>` URL. A `?` hides the
/// symbolic suffix from the bar, and a `%` changes the path Quickshell opens.
pub(super) fn symbolic_alias(dirs: &[PathBuf], name: &str, packaged: &[u8]) -> Option<PathBuf> {
    dirs.iter().find_map(|dir| {
        let alias = dir.join("hicolor/symbolic/apps").join(name);
        let publishable = alias.is_absolute()
            && alias
                .to_str()
                .is_some_and(|path| !path.contains(['?', '%']))
            && matches_symbolic_asset(&alias, packaged).unwrap_or(false);
        publishable.then_some(alias)
    })
}

fn matches_symbolic_asset(path: &Path, packaged: &[u8]) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    let max_bytes = packaged.len() + 1;
    let mut contents = Vec::with_capacity(max_bytes);
    file.take(max_bytes as u64).read_to_end(&mut contents)?;
    Ok(contents == packaged)
}

/// The same lookup against this machine: the caller's home and icon path, for
/// the resource that belongs to `state`.
pub(super) fn symbolic_installed(home: &Path, state: TrayState) -> Option<PathBuf> {
    let symbolic = state.symbolic();
    symbolic_alias(
        &theme_icon_dirs(
            home,
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("XDG_DATA_DIRS").as_deref(),
        ),
        symbolic.name,
        symbolic.packaged,
    )
}
