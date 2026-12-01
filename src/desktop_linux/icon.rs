use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

/// The freedesktop symbolic name the Arch package installs from
/// `packaging/linux/vpnt.svg` (see `packaging/arch/PKGBUILD`). The Omarchy bar
/// recognizes the `-symbolic` suffix and paints the icon through its alpha with
/// the bar's own foreground (`root.foreground` in
/// `/usr/share/omarchy/shell/plugins/bar/widgets/Tray.qml`), so the theme decides
/// color and opacity. It is the very same lock art, with no Omarchy palette or
/// special artwork.
pub(super) const SYMBOLIC_NAME: &str = "vpnt-symbolic";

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TrayArt {
    /// Publishes the theme name as `IconName` and no pixmap: the shell resolves
    /// the installed resource and tints it.
    Symbolic(&'static str),
    /// Publishes the RGBA lock drawn above, as before.
    Pixmap,
}

/// The Omarchy bar is the tray known to recolor the `-symbolic` names, and the
/// name only resolves once the packaged resource is installed. Anywhere else the
/// app keeps drawing its own icon.
pub(super) fn tray_art(omarchy: bool, symbolic_installed: bool) -> TrayArt {
    match (omarchy, symbolic_installed) {
        (true, true) => TrayArt::Symbolic(SYMBOLIC_NAME),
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

/// True when the symbolic resource is installed where an icon-theme lookup would
/// find it: the `symbolic/apps` context of hicolor, the fallback theme every
/// loader (the bar's image provider included) falls back to.
pub(super) fn symbolic_present(dirs: &[PathBuf], name: &str) -> bool {
    let has_contents = |path: PathBuf| {
        path.metadata()
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
    };
    dirs.iter().any(|dir| {
        let theme = dir.join("hicolor");
        has_contents(theme.join("index.theme"))
            && has_contents(theme.join("symbolic/apps").join(format!("{name}.svg")))
    })
}

/// The same lookup against this machine: the caller's home and icon path.
pub(super) fn symbolic_installed(home: &Path) -> bool {
    symbolic_present(
        &theme_icon_dirs(
            home,
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("XDG_DATA_DIRS").as_deref(),
        ),
        SYMBOLIC_NAME,
    )
}
