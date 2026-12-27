//! The request, made by the system's curl: the app has no HTTPS client of its
//! own. curl gets an empty environment and fixed arguments, and everything it
//! prints is untrusted.
use super::{Failed, Fetch, Release, Version, parse_release};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

const LATEST: &str = "https://api.github.com/repos/djalmajr/vpnt/releases/latest";
/// A build made to test the update asks this address instead. The published
/// build has no setting for it.
pub(super) const FEED: Option<&str> = option_env!("VPNT_UPDATE_FEED");
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
const TOTAL_LIMIT: Duration = Duration::from_secs(20);
const BODY_LIMIT: usize = 1024 * 1024;
/// curl prints the three digits of the HTTP status after the body.
const STATUS_LENGTH: usize = 3;
/// How often a request in progress looks at its deadline and at `stop`.
const POLL: Duration = Duration::from_millis(50);

pub struct Curl {
    pub(super) program: PathBuf,
    /// `None` when the build named a feed that is not allowed: every check
    /// fails, and it never falls back to the real address.
    pub(super) address: Option<String>,
    pub(super) total: Duration,
}

impl Default for Curl {
    fn default() -> Self {
        Self {
            program: "/usr/bin/curl".into(),
            address: address(FEED),
            total: TOTAL_LIMIT,
        }
    }
}

/// Whether this build asks a test feed instead of GitHub.
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub(crate) fn has_test_feed() -> bool {
    FEED.is_some()
}

pub(super) fn address(feed: Option<&str>) -> Option<String> {
    match feed {
        None => Some(LATEST.to_owned()),
        Some(feed) => is_loopback_http(feed).then(|| feed.to_owned()),
    }
}

/// `http` on a literal loopback address. The whole authority must parse, so
/// `http://127.0.0.1:1@example.com/` is refused.
fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .parse::<SocketAddr>()
        .map(|address| address.ip())
        .or_else(|_| authority.parse::<Ipv4Addr>().map(IpAddr::V4))
        .ok()
        .or_else(|| {
            let literal = authority.strip_prefix('[')?.strip_suffix(']')?;
            literal.parse::<Ipv6Addr>().map(IpAddr::V6).ok()
        });
    url.bytes().all(|byte| byte.is_ascii_graphic()) && host.is_some_and(|host| host.is_loopback())
}

impl Curl {
    fn spawn(&self, address: &str) -> Result<Child, Failed> {
        let scheme = if address.starts_with("https://") {
            "=https"
        } else {
            "=http"
        };
        Command::new(&self.program)
            // First, or curl reads the user's own configuration file.
            .arg("-q")
            .args(["--silent", "--globoff"])
            .args(["--proto", scheme])
            .args(["--max-redirs", "0"])
            .args(["--connect-timeout", &CONNECT_LIMIT.as_secs().to_string()])
            .args(["--max-time", &self.total.as_secs_f64().to_string()])
            .args(["--header", "Accept: application/vnd.github+json"])
            .args(["--user-agent", concat!("vpnt/", env!("CARGO_PKG_VERSION"))])
            .args(["--write-out", "%{http_code}"])
            .args(["--url", address])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Failed)
    }

    /// The latest release and, when the answer names a valid one, its package.
    /// It gives up soon after `stop` is set.
    pub fn release(&mut self, stop: &AtomicBool) -> Result<Release, Failed> {
        let deadline = Instant::now() + self.total;
        let mut child = self.spawn(self.address.as_deref().ok_or(Failed)?)?;
        let answer = answer(&mut child, deadline, stop);
        if answer.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        let answer = answer?;
        let (body, status) = answer.split_last_chunk::<STATUS_LENGTH>().ok_or(Failed)?;
        if status != b"200" {
            return Err(Failed);
        }
        parse_release(body)
    }
}

impl Fetch for Curl {
    fn latest(&mut self, stop: &AtomicBool) -> Result<Version, Failed> {
        self.release(stop).map(|release| release.version)
    }
}

/// Everything curl printed, once it ended well. On a failure curl may still be
/// running.
fn answer(child: &mut Child, deadline: Instant, stop: &AtomicBool) -> Result<Vec<u8>, Failed> {
    let output = child.stdout.take().ok_or(Failed)?;
    let (send, receive) = mpsc::sync_channel(1);
    // A read of the pipe cannot be interrupted, so it has a thread. It ends at
    // the limit or when curl does.
    std::thread::Builder::new()
        .name("vpnt-update-read".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let limit = BODY_LIMIT + STATUS_LENGTH + 1;
            let read = output.take(limit as u64).read_to_end(&mut bytes);
            let _ = send.send(read.map(|_| bytes));
        })
        .map_err(|_| Failed)?;
    let in_time = || Instant::now() < deadline && !stop.load(Ordering::Acquire);
    let bytes = loop {
        match receive.recv_timeout(POLL) {
            Ok(read) => break read.map_err(|_| Failed)?,
            Err(RecvTimeoutError::Timeout) if in_time() => {}
            Err(_) => return Err(Failed),
        }
    };
    if bytes.len() > BODY_LIMIT + STATUS_LENGTH {
        return Err(Failed);
    }
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(bytes),
            Ok(None) if in_time() => std::thread::sleep(POLL / 10),
            _ => return Err(Failed),
        }
    }
}
