//! Brings the disk image with the system's curl, by the rules of the check:
//! fixed arguments, an empty environment and an address built by the app.
use super::{Reason, io_reason, process};
use crate::update::{
    Version,
    curl::{self, FEED},
};
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
    time::Duration,
};

const DOWNLOADS: &str = "https://github.com/djalmajr/vpnt/releases/download";
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
const TOTAL_LIMIT: Duration = Duration::from_secs(15 * 60);
/// curl gives up after this long under [`SLOWEST`] bytes per second.
const STALL_LIMIT: Duration = Duration::from_secs(30);
const SLOWEST: u32 = 1024;

pub(super) struct Source {
    pub program: PathBuf,
    /// What stands before `/v<X.Y.Z>/`; `None` when the feed of this build
    /// cannot give a package.
    pub address: Option<String>,
    pub total: Duration,
    pub stall: Duration,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            program: "/usr/bin/curl".into(),
            address: downloads(FEED),
            total: TOTAL_LIMIT,
            stall: STALL_LIMIT,
        }
    }
}

pub(super) fn downloads(feed: Option<&str>) -> Option<String> {
    let Some(feed) = feed else {
        return Some(DOWNLOADS.to_owned());
    };
    let feed = curl::address(Some(feed))?;
    Some(format!("{}/download", feed.strip_suffix("/latest")?))
}

impl Source {
    fn command(&self, version: Version, file_name: &str) -> Option<Command> {
        let base = self.address.as_deref()?;
        let scheme = if base.starts_with("https://") {
            "=https"
        } else {
            "=http"
        };
        let mut command = Command::new(&self.program);
        command
            // First, or curl reads the user's own configuration file.
            .arg("-q")
            .args(["--silent", "--globoff", "--fail"])
            .args(["--proto", scheme, "--proto-redir", scheme])
            // GitHub answers with the address of its file server.
            .args(["--location", "--max-redirs", "3"])
            .args(["--connect-timeout", &CONNECT_LIMIT.as_secs().to_string()])
            .args(["--max-time", &self.total.as_secs_f64().to_string()])
            .args(["--speed-limit", &SLOWEST.to_string()])
            .args(["--speed-time", &self.stall.as_secs().to_string()])
            .args(["--user-agent", concat!("vpnt/", env!("CARGO_PKG_VERSION"))])
            .arg("--url")
            .arg(format!("{base}/v{version}/{file_name}"));
        Some(command)
    }

    /// Writes the file to `file`, which must not exist, and reports how many
    /// bytes arrived so far. The bytes are still to be checked. More than
    /// `limit` bytes is [`Reason::Damaged`].
    pub fn fetch(
        &self,
        version: Version,
        file_name: &str,
        limit: u64,
        file: &Path,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<(), Reason> {
        let mut command = self.command(version, file_name).ok_or(Reason::Download)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)
            .map_err(|error| io_reason(&error, Reason::Download))?;
        let mut arrived = 0;
        process::read(&mut command, self.total, stop, Reason::Download, |bytes| {
            arrived += bytes.len() as u64;
            if arrived > limit {
                return Err(Reason::Damaged);
            }
            output
                .write_all(bytes)
                .map_err(|error| io_reason(&error, Reason::Download))?;
            progress(arrived);
            Ok(())
        })
    }
}
