//! The Omarchy launcher draws `Icon=` files as plain images and never tints
//! app icons, so the monochrome package art (`packaging/linux/vpnt.svg`,
//! `fill="currentColor"`) renders black there. Under Omarchy the running app
//! keeps a tinted copy in the user icon dir, which the launcher's own index
//! scans before the system one: same art, paint replaced by the theme's menu
//! text color. The file carries a marker comment so a later run can tell our
//! copy from a user's own icon, which is never touched.

use super::omarchy;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

/// The symbolic art the package installs, with its `currentColor` paint.
const SYMBOLIC_SVG: &str = include_str!("../../packaging/linux/vpnt.svg");
const MARKER: &str = "<!-- vpnt:omarchy-launcher-icon -->";
const CURRENT_COLOR_PAINT: &str = "fill=\"currentColor\"";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    Written,
    Unchanged,
    SkippedForeign,
    SkippedSymlink,
    NoColor,
    Removed,
    Nothing,
}

/// Where the launcher looks first. Its index (`AppLibrary.qml`,
/// `iconIndexScanCommand`) scans `$HOME/.icons`, then
/// `$HOME/.local/share/icons`, then `$XDG_DATA_DIRS`; it never reads
/// `XDG_DATA_HOME`, so the copy goes where the launcher reads, not where XDG
/// would put it. `None` when the home is empty or relative: a relative path
/// would land under the working directory.
pub(super) fn target_path(home: &Path) -> Option<PathBuf> {
    home.is_absolute()
        .then(|| home.join(".local/share/icons/hicolor/scalable/apps/vpnt.svg"))
}

fn target_or_log(home: &Path) -> Option<PathBuf> {
    let target = target_path(home);
    if target.is_none() {
        eprintln!("vpnt: no absolute home for the Omarchy launcher icon, skipping it");
    }
    target
}

/// The `fill` paint (plus `fill-opacity` for a translucent color) for one
/// resolved theme color, or `None` when it is not `#rrggbb`, `rgb(...)` or
/// `rgba(...)` with channels in range.
fn paint(color: &str) -> Option<String> {
    let color = color.trim();
    if let Some(hex) = color.strip_prefix('#') {
        if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(format!("fill=\"#{}\"", hex.to_lowercase()));
        }
        return None;
    }
    let (name, inner) = color
        .strip_prefix("rgba(")
        .map(|inner| ("rgba", inner.strip_suffix(')')))
        .or_else(|| {
            color
                .strip_prefix("rgb(")
                .map(|inner| ("rgb", inner.strip_suffix(')')))
        })?;
    let inner = inner?;
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let expected = if name == "rgba" { 4 } else { 3 };
    if parts.len() != expected {
        return None;
    }
    let r: u8 = parts[0].parse().ok()?;
    let g: u8 = parts[1].parse().ok()?;
    let b: u8 = parts[2].parse().ok()?;
    let mut attribute = format!("fill=\"rgb({r}, {g}, {b})\"");
    if name == "rgba" {
        let alpha: f64 = parts[3].parse().ok()?;
        if !alpha.is_finite() || !(0.0..=1.0).contains(&alpha) {
            return None;
        }
        if alpha < 1.0 {
            attribute.push_str(&format!(" fill-opacity=\"{alpha}\""));
        }
    }
    Some(attribute)
}

/// `base` with its `currentColor` paint replaced by `color` and the marker
/// comment right after the root tag. `None` — no write — when the color does
/// not resolve or the base carries no paint to replace.
pub(super) fn render(base: &str, color: Option<&str>) -> Option<String> {
    let attribute = paint(color?)?;
    let replaced = base.replacen(CURRENT_COLOR_PAINT, &attribute, 1);
    if replaced == base {
        return None;
    }
    let root_end = replaced.find('>')?;
    Some(format!(
        "{}>\n  {MARKER}{}",
        &replaced[..root_end],
        &replaced[root_end + 1..]
    ))
}

fn carries_marker(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes).contains(MARKER)
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_atomically(target: &Path, content: &str) -> Result<(), String> {
    let dir = target
        .parent()
        .ok_or_else(|| format!("no parent for {}", target.display()))?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut attempt = None;
    for _ in 0..16 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".vpnt.svg.tmp-{}-{seq}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&candidate)
        {
            Ok(file) => {
                attempt = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    let (temp, mut file) =
        attempt.ok_or_else(|| "could not create a temp icon file".to_string())?;
    let result = (|| {
        file.write_all(content.as_bytes())
            .map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        drop(file);
        // Re-check right before the rename: a symlink swapped in meanwhile
        // must not be replaced either.
        if fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("launcher icon target is a symlink".to_string());
        }
        fs::rename(&temp, target).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Keeps `target` holding the tinted copy for `color`. A symlink or a file
/// without our marker keeps a user icon safe: it is logged once and skipped.
/// With no resolvable color nothing is written and any file is left alone.
pub(super) fn sync(target: &Path, color: Option<&str>) -> Result<Outcome, String> {
    let Some(content) = render(SYMBOLIC_SVG, color) else {
        return Ok(Outcome::NoColor);
    };
    match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            eprintln!(
                "vpnt: keeping launcher icon symlink at {}, not writing through it",
                target.display()
            );
            Ok(Outcome::SkippedSymlink)
        }
        Ok(metadata) if !metadata.is_file() => {
            eprintln!(
                "vpnt: keeping launcher icon at {} (not a regular file)",
                target.display()
            );
            Ok(Outcome::SkippedForeign)
        }
        Ok(_) => {
            let existing = fs::read(target).map_err(|e| e.to_string())?;
            if existing == content.as_bytes() {
                return Ok(Outcome::Unchanged);
            }
            if !carries_marker(&existing) {
                eprintln!(
                    "vpnt: keeping existing launcher icon at {} (not ours)",
                    target.display()
                );
                return Ok(Outcome::SkippedForeign);
            }
            // A symlink swapped in between the check and the read is caught
            // again before the rename, and rename replaces the entry itself.
            write_atomically(target, &content)?;
            Ok(Outcome::Written)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_atomically(target, &content)?;
            Ok(Outcome::Written)
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Off Omarchy a stale copy of ours is removed; anything else — a symlink, a
/// directory, a user's own file — is left exactly as it is.
pub(super) fn remove_stale(target: &Path) -> Result<Outcome, String> {
    let metadata = match fs::symlink_metadata(target) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Outcome::Nothing),
        Err(e) => return Err(e.to_string()),
    };
    if !metadata.is_file() {
        return Ok(Outcome::Nothing);
    }
    let existing = fs::read(target).map_err(|e| e.to_string())?;
    if !carries_marker(&existing) {
        return Ok(Outcome::Nothing);
    }
    fs::remove_file(target).map_err(|e| e.to_string())?;
    Ok(Outcome::Removed)
}

fn log_error(result: Result<Outcome, String>) -> Option<Outcome> {
    match result {
        Ok(outcome) => Some(outcome),
        Err(error) => {
            eprintln!("Could not update the Omarchy launcher icon: {error}");
            None
        }
    }
}

/// Startup: under Omarchy, write the tinted copy for the initial theme when
/// one resolved; otherwise remove a stale copy of ours.
pub(super) fn sync_at_startup(
    home: &Path,
    omarchy: bool,
    theme: Option<&omarchy::Theme>,
) -> Option<Outcome> {
    let target = target_or_log(home)?;
    log_error(if omarchy {
        sync(&target, theme.and_then(omarchy::Theme::launcher_icon_color))
    } else {
        remove_stale(&target)
    })
}

/// Every theme change rewrites the tint with the new menu text color.
pub(super) fn sync_on_theme(home: &Path, theme: &omarchy::Theme) -> Option<Outcome> {
    let target = target_or_log(home)?;
    log_error(sync(&target, theme.launcher_icon_color()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "vpnt-launcher-icon-{}-{name}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn target(&self) -> PathBuf {
            target_path(&self.0).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn theme_from(colors_toml: &str, shell_toml: &str) -> omarchy::Theme {
        let colors: toml::Value = colors_toml.parse().unwrap();
        let shell: toml::Value = shell_toml.parse().unwrap();
        omarchy::resolve(&colors, &shell, 0)
    }

    #[test]
    fn renders_hex_and_rgba_paints_with_the_marker() {
        let rendered = render(SYMBOLIC_SVG, Some("#FF00AA")).expect("hex renders");
        assert!(rendered.contains("fill=\"#ff00aa\""), "{rendered}");
        assert!(!rendered.contains("currentColor"), "{rendered}");
        // The marker sits right after the root tag, before any drawing.
        let root_end = rendered.find('>').unwrap();
        assert!(
            rendered[root_end + 1..].starts_with("\n  <!-- vpnt:omarchy-launcher-icon -->"),
            "{rendered}"
        );
        let translucent =
            render(SYMBOLIC_SVG, Some("rgba(255, 0, 170, 0.85)")).expect("rgba renders");
        assert!(
            translucent.contains("fill=\"rgb(255, 0, 170)\" fill-opacity=\"0.85\""),
            "{translucent}"
        );
        let opaque = render(SYMBOLIC_SVG, Some("rgba(255,0,170,1)")).expect("opaque renders");
        assert!(opaque.contains("fill=\"rgb(255, 0, 170)\""), "{opaque}");
        assert!(!opaque.contains("fill-opacity"), "{opaque}");
    }

    #[test]
    fn unresolvable_color_renders_nothing() {
        assert_eq!(render(SYMBOLIC_SVG, None), None);
        assert_eq!(render(SYMBOLIC_SVG, Some("")), None);
        assert_eq!(render(SYMBOLIC_SVG, Some("red")), None);
        assert_eq!(render(SYMBOLIC_SVG, Some("#12")), None);
        assert_eq!(render(SYMBOLIC_SVG, Some("rgba(999, 0, 0, 0.5)")), None);
        assert_eq!(render(SYMBOLIC_SVG, Some("rgba(1, 2, 3, 1.5)")), None);
        assert_eq!(render("<svg></svg>", Some("#112233")), None);
    }

    #[test]
    fn menu_text_wins_then_foreground_then_nothing() {
        let colors = "foreground='#aabbcc'\n";
        let present = theme_from(colors, "[menu]\ntext='#112233'\n[popups]\ntext='#445566'\n");
        assert_eq!(present.launcher_icon_color(), Some("#112233"));

        let absent = theme_from(colors, "[popups]\ntext='#445566'\n");
        assert_eq!(absent.launcher_icon_color(), Some("#aabbcc"));

        // A menu text that references another shell key resolves through it.
        let indirect = theme_from(
            colors,
            "[menu]\ntext='popups.text'\n[popups]\ntext='#445566'\n",
        );
        assert_eq!(indirect.launcher_icon_color(), Some("#445566"));

        let invalid = theme_from(colors, "[menu]\ntext='not-a-color'\n");
        assert_eq!(invalid.launcher_icon_color(), Some("#aabbcc"));

        let nothing = theme_from("", "");
        assert_eq!(nothing.launcher_icon_color(), None);
    }

    #[test]
    fn nothing_resolvable_writes_nothing_and_leaves_the_file_alone() {
        let temp = Temp::new("no-color");
        let target = temp.target();
        assert_eq!(sync(&target, None).unwrap(), Outcome::NoColor);
        assert!(!target.exists());

        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "ours\n<!-- vpnt:omarchy-launcher-icon -->\n").unwrap();
        assert_eq!(sync(&target, None).unwrap(), Outcome::NoColor);
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "ours\n<!-- vpnt:omarchy-launcher-icon -->\n"
        );
    }

    #[test]
    fn write_creates_dirs_atomically_and_skips_identical_content() {
        let temp = Temp::new("write");
        let target = temp.target();
        assert!(!target.parent().unwrap().exists());
        assert_eq!(sync(&target, Some("#112233")).unwrap(), Outcome::Written);
        let expected = render(SYMBOLIC_SVG, Some("#112233")).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), expected);
        // No temp file is left behind in the icon dir.
        let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, [std::ffi::OsString::from("vpnt.svg")]);

        let modified = fs::metadata(&target).unwrap().modified().unwrap();
        assert_eq!(sync(&target, Some("#112233")).unwrap(), Outcome::Unchanged);
        assert_eq!(
            fs::metadata(&target).unwrap().modified().unwrap(),
            modified,
            "identical content must not touch the file (or the launcher index)"
        );

        assert_eq!(sync(&target, Some("#445566")).unwrap(), Outcome::Written);
        let updated = fs::read_to_string(&target).unwrap();
        assert!(updated.contains("fill=\"#445566\""), "{updated}");
    }

    #[test]
    fn foreign_file_is_never_overwritten() {
        let temp = Temp::new("foreign");
        let target = temp.target();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "<svg>mine</svg>\n").unwrap();
        assert_eq!(
            sync(&target, Some("#112233")).unwrap(),
            Outcome::SkippedForeign
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "<svg>mine</svg>\n");
    }

    #[test]
    fn symlink_target_is_not_followed_or_replaced() {
        let temp = Temp::new("symlink");
        let target = temp.target();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let victim = temp.0.join("victim.svg");
        fs::write(&victim, "victim\n").unwrap();
        std::os::unix::fs::symlink(&victim, &target).unwrap();

        assert_eq!(
            sync(&target, Some("#112233")).unwrap(),
            Outcome::SkippedSymlink
        );
        assert!(
            fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "victim\n");
    }

    #[test]
    fn stale_removal_takes_only_our_marked_regular_file() {
        let temp = Temp::new("remove-stale");
        let target = temp.target();
        assert_eq!(remove_stale(&target).unwrap(), Outcome::Nothing);

        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "mine\n").unwrap();
        assert_eq!(remove_stale(&target).unwrap(), Outcome::Nothing);
        assert!(target.exists());

        let marked = render(SYMBOLIC_SVG, Some("#112233")).unwrap();
        fs::write(&target, &marked).unwrap();
        assert_eq!(remove_stale(&target).unwrap(), Outcome::Removed);
        assert!(!target.exists());

        // A symlink to a marked file is not a regular file: both stay.
        let victim = temp.0.join("marked.svg");
        fs::write(&victim, &marked).unwrap();
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        assert_eq!(remove_stale(&target).unwrap(), Outcome::Nothing);
        assert!(
            fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), marked);
    }

    #[test]
    fn target_is_the_launcher_home_dir_and_needs_an_absolute_home() {
        assert_eq!(
            target_path(Path::new("/home/u")),
            Some(PathBuf::from(
                "/home/u/.local/share/icons/hicolor/scalable/apps/vpnt.svg"
            ))
        );
        assert_eq!(target_path(Path::new("")), None);
        assert_eq!(target_path(Path::new("relative/home")), None);
        assert_eq!(sync_at_startup(Path::new(""), true, None), None);
    }

    #[test]
    fn startup_writes_under_omarchy_and_removes_ours_off_it() {
        let temp = Temp::new("startup");
        let target = temp.target();
        let theme = theme_from("foreground = \"#a9b1d6\"", "");
        assert_eq!(
            sync_at_startup(&temp.0, true, Some(&theme)),
            Some(Outcome::Written)
        );
        assert!(
            fs::read_to_string(&target)
                .unwrap()
                .contains("fill=\"#a9b1d6\"")
        );
        assert_eq!(
            sync_at_startup(&temp.0, false, Some(&theme)),
            Some(Outcome::Removed)
        );
        assert!(!target.exists());
        // Off Omarchy nothing is written, even with a theme at hand.
        assert_eq!(
            sync_at_startup(&temp.0, false, Some(&theme)),
            Some(Outcome::Nothing)
        );
        assert!(!target.exists());
    }

    #[test]
    fn a_theme_change_retints_the_copy() {
        let temp = Temp::new("theme");
        let target = temp.target();
        let first = theme_from("foreground = \"#a9b1d6\"", "");
        sync_at_startup(&temp.0, true, Some(&first));
        let next = theme_from("foreground = \"#a9b1d6\"", "[menu]\ntext = \"#112233\"");
        assert_eq!(sync_on_theme(&temp.0, &next), Some(Outcome::Written));
        let copy = fs::read_to_string(&target).unwrap();
        assert!(copy.contains("fill=\"#112233\""), "{copy}");
        assert_eq!(sync_on_theme(&temp.0, &next), Some(Outcome::Unchanged));
    }
}
