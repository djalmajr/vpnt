//! Tells the user that a new version exists. On macOS, `install` can also bring
//! the signed app of that version and swap it with the installed one, when the
//! app gives it a way to open the new one.
//!
//! The decisions (this file), the state and its schedule ([`State`]) touch
//! neither the network nor the disk: both come in through [`Fetch`] and
//! [`Store`], and [`Updates`] joins them on a thread of its own.

mod curl;
mod install;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
mod package;
mod record;
mod release;
mod service;
mod state;
#[cfg(test)]
mod tests;

pub use curl::Curl;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub(crate) use curl::has_test_feed;
#[cfg(target_os = "macos")]
pub use install::{Former, HandOver, Native, take_swap};
pub use install::{Kit, Opened, Swap, install_targets, returns};
#[cfg(target_os = "linux")]
pub use install::{Native, take_swap};
#[cfg(target_os = "linux")]
pub use linux::{Installed, Installer, Prepared, Reason};
#[cfg(target_os = "macos")]
pub use package::{Installed, Installer, Prepared, Reason};
#[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
pub(crate) use record::RECORD_LIMIT;
pub use record::{AutoRecord, Record, Store};
pub use release::{Package, Release};
pub use service::{Fetch, Publisher, Updates, open_page};
pub use state::State;

use release::parse_release;

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

/// Whether the app looks for a new version by itself.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Notify,
    Off,
    /// Check and warn as `notify`, and install by itself when idle.
    Auto,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::Off => "off",
            Self::Auto => "auto",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Idle,
    Checking,
    Current,
    Available,
    Failed,
}

/// `UpdateView` in `ui/src/model.ts`: the snapshot's `update` field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateView {
    pub mode: Mode,
    pub status: Status,
    /// Only a version newer than this app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    /// Unix seconds of the last check that got an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<u64>,
    pub notice: bool,
    /// This app can bring and install `latest` by itself. Without it, the way
    /// is the page of the release.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub installable: bool,
    /// This installation can offer the `auto` mode: an installer is present
    /// and it does not ask for a password. Always false on Linux.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub automatic: bool,
    /// The installation under way or the one that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<InstallView>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallPhase {
    /// `received` of `size` bytes arrived.
    Downloading,
    /// The package is being opened, checked and copied.
    Checking,
    /// Waiting for the confirmation; nothing changed yet.
    Ready,
    /// The VPNs are going down. It cannot be canceled from here on.
    Disconnecting,
    /// The app is being replaced and opened again.
    Installing,
    Failed,
}

/// Why nothing was replaced, or why the former app is back.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallFailure {
    Download,
    Damaged,
    Untrusted,
    /// It needs a newer system.
    System,
    /// This app cannot be replaced where it is.
    Location,
    Space,
    Install,
    /// The VPNs were not proved to be off.
    Vpn,
    /// The new version did not open.
    Restart,
    /// The person canceled the password prompt.
    Canceled,
    /// The password was refused.
    Denied,
    /// A dependency of the new version is missing.
    Dependency,
    /// Another update is already running.
    Busy,
}

/// `InstallView` in `ui/src/model.ts`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallView {
    pub version: String,
    pub phase: InstallPhase,
    pub received: u64,
    pub size: u64,
    /// The new version also brings another administrator component: macOS will
    /// ask for the password, and no VPN connects before that.
    pub component: bool,
    /// The system asks for the administrator password to install. Linux
    /// asks; macOS does not, so the field is absent there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub password: bool,
    /// With `ready`: the VPNs that the installation turns off, now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<InstallTarget>,
    /// With `failed`, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<InstallFailure>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallTarget {
    pub id: String,
    pub name: String,
    /// The app turns it on again afterwards. False for one that asks for an
    /// approval on the phone.
    pub returns: bool,
}

/// The one failure of a check or of the store. It carries no text: what the
/// network answered must reach neither a log nor the user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failed;

/// Three numbers without leading zeros, compared as numbers.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version {
    major: u32,
    minor: u32,
    patch: u32,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let mut numbers = text.split('.').map(number);
        let version = Self {
            major: numbers.next()??,
            minor: numbers.next()??,
            patch: numbers.next()??,
        };
        numbers.next().is_none().then_some(version)
    }

    /// The version of this build.
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("the package version is three numbers")
    }

    /// The release page, always built from the numbers.
    pub fn page(self) -> String {
        format!("https://github.com/djalmajr/vpnt/releases/tag/v{self}")
    }

    pub(crate) fn next_patch(self) -> Self {
        Self {
            patch: self.patch.saturating_add(1),
            ..self
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

fn number(text: &str) -> Option<u32> {
    // `u32::from_str` also takes a leading `+`.
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    let leading_zero = text.len() > 1 && text.starts_with('0');
    (digits && !leading_zero).then(|| text.parse().ok())?
}

/// Unix seconds, the unit of the log timestamps.
pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
