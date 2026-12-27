//! Tells the user that a new version exists. It downloads and installs nothing.
//!
//! The decisions (this file), the state and its schedule ([`State`]) touch
//! neither the network nor the disk: both come in through [`Fetch`] and
//! [`Store`], and [`Updates`] joins them on a thread of its own.

mod curl;
mod record;
mod service;
mod state;
#[cfg(test)]
mod tests;

pub use curl::Curl;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub(crate) use curl::has_test_feed;
#[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
pub(crate) use record::RECORD_LIMIT;
pub use record::{Record, Store};
pub use service::{Fetch, Publisher, Updates, open_page};
pub use state::State;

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
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::Off => "off",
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

/// The only three fields read from the answer of the network.
#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

/// The version of a published release. A draft, a pre-release and any tag other
/// than `vX.Y.Z` are failures.
fn parse_release(body: &[u8]) -> Result<Version, Failed> {
    // serde also reads a struct from an array.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return Err(Failed);
    }
    let release: Release = serde_json::from_slice(body).map_err(|_| Failed)?;
    if release.draft || release.prerelease {
        return Err(Failed);
    }
    release
        .tag_name
        .strip_prefix('v')
        .and_then(Version::parse)
        .ok_or(Failed)
}

/// Unix seconds, the unit of the log timestamps.
pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
