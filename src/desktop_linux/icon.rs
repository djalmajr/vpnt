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
pub(super) const SYMBOLIC_NAME: &str = "vpnt-symbolic";
const SYMBOLIC_SVG: &[u8] = include_bytes!("../../packaging/linux/vpnt.svg");

pub(super) fn open_lock_rgba() -> Vec<u8> {
    let mut rgba = vec![0; 32 * 32 * 4];
    for y in 0_i32..32 {
        for x in 0_i32..32 {
            let body = (6..=25).contains(&x) && (15..=27).contains(&y);
            let distance = (x - 15).pow(2) + (y - 10).pow(2);
            let shackle = (36..=81).contains(&distance) && y <= 10 && x <= 22;
            let left_stem = (6..=9).contains(&x) && (9..=16).contains(&y);
            if body || shackle || left_stem {
                let i = ((y * 32 + x) * 4) as usize;
                rgba[i..i + 4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }
    }
    rgba
}

pub(super) fn open_lock() -> Result<tray_icon::Icon, tray_icon::BadIcon> {
    tray_icon::Icon::from_rgba(open_lock_rgba(), 32, 32)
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
    /// Publishes the RGBA lock drawn above, as it did before the Omarchy bar was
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
/// `vpnt-symbolic.svg`, as an absolute path in the first search directory that
/// holds the packaged artwork. A corrupt file cannot shadow a valid copy.
///
/// The bar receives the path in an `image://icon/<name>` URL. A `?` hides the
/// symbolic suffix from the bar, and a `%` changes the path Quickshell opens.
pub(super) fn symbolic_alias(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().find_map(|dir| {
        let alias = dir.join("hicolor/symbolic/apps").join(name);
        let publishable = alias.is_absolute()
            && alias
                .to_str()
                .is_some_and(|path| !path.contains(['?', '%']))
            && matches_symbolic_asset(&alias).unwrap_or(false);
        publishable.then_some(alias)
    })
}

fn matches_symbolic_asset(path: &Path) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    let max_bytes = SYMBOLIC_SVG.len() + 1;
    let mut contents = Vec::with_capacity(max_bytes);
    file.take(max_bytes as u64).read_to_end(&mut contents)?;
    Ok(contents == SYMBOLIC_SVG)
}

/// The same lookup against this machine: the caller's home and icon path.
pub(super) fn symbolic_installed(home: &Path) -> Option<PathBuf> {
    symbolic_alias(
        &theme_icon_dirs(
            home,
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("XDG_DATA_DIRS").as_deref(),
        ),
        SYMBOLIC_NAME,
    )
}
