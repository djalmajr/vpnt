//! `vpnt ctl`: the local control channel between the CLI and the running app.
//!
//! One JSON object per line each way: a request is wrapped as
//! `{"protocol":1,"request":<bridge Request>}` and a reply as
//! `{"protocol":1,"reply":<bridge Reply>}`, with `{"protocol":1,"error":"<code>"}`
//! for listener-level refusals. The bridge request validator stays the single
//! command gate; this module only adds framing, the socket rule and routing.

mod agent_view;
pub mod client;
pub mod listener;
mod update;
#[cfg(test)]
mod wait_tests;

pub use agent_view::AttemptOptions;
pub(crate) use agent_view::MAX_WAIT_SECONDS;
pub use listener::{Listener, Pending};
pub use update::UpdateAction;

use agent_view::{Verb, run_command};

use serde::Deserialize;
use std::{
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

/// The only wire protocol version this build speaks.
pub const PROTOCOL: u32 = 1;
/// Largest request frame, newline included.
pub const MAX_FRAME: usize = 65_536;
/// Largest reply frame, newline included. A snapshot with many profiles and
/// their logs outgrows the request limit, so replies get their own bound.
pub const MAX_REPLY_FRAME: usize = 4_194_304;
/// Largest `.ovpn` document the UI accepts (`ui/src/bridge.ts`); the ctl
/// client applies the same cap before the content crosses the socket.
pub const MAX_OVPN_BYTES: usize = 32 * 1024;
const SHORT_TIMEOUT: Duration = Duration::from_secs(15);
const LONG_TIMEOUT: Duration = Duration::from_secs(135);
/// One helper install/remove exchange: the app's reply is deferred until
/// the operation finishes (its own actor expiry is 599 s), so the client
/// holds this single exchange — mirroring the UI's 610 s budget — and
/// never retries. The listener applies the matching per-command bound.
const COMPONENT_TIMEOUT: Duration = Duration::from_secs(610);
/// How long `ovpn inspect-route` waits for the snapshot-carried diagnostic
/// to leave `pending`, and how often it re-reads the snapshot meanwhile.
#[cfg(target_os = "linux")]
const ROUTE_POLL_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_os = "linux")]
const ROUTE_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// `sun_path` keeps one NUL terminator for itself; a longer path is refused,
/// never truncated. macOS keeps the smaller struct member.
const SUN_PATH_LIMIT: usize = if cfg!(target_os = "macos") { 104 } else { 108 };

/// One parsed `vpnt ctl` invocation.
#[derive(Debug)]
pub struct Invocation {
    pub action: Action,
}

#[derive(Debug)]
pub enum Action {
    Status {
        json: bool,
    },
    Connect {
        profile: String,
        options: AttemptOptions,
    },
    Disconnect {
        profile: String,
        json: bool,
    },
    ProfileGet {
        profile: String,
    },
    ProfileSetNetworks {
        profile: String,
        networks: Vec<String>,
    },
    ProfileRemove {
        profile: String,
    },
    ProfileSave {
        file: String,
        ovpn_file: Option<String>,
    },
    ProfileSetSecrets {
        profile: String,
    },
    OvpnInspect {
        file: String,
        json: bool,
    },
    OvpnInspectRoute {
        profile: String,
        destination: String,
        json: bool,
    },
    HelperStatus {
        json: bool,
    },
    HelperInstall,
    HelperRemove,
    Dismiss {
        profile: String,
    },
    CertificatesList {
        module: String,
        json: bool,
    },
    DisconnectAll {
        json: bool,
    },
    Reconnect {
        profile: String,
        options: AttemptOptions,
    },
    Probe {
        profile: String,
        json: bool,
    },
    Log {
        profile: String,
        json: bool,
    },
    PrefsGet {
        json: bool,
    },
    PrefsSet {
        patch: PrefsPatch,
    },
    Update(UpdateAction),
    Quit {
        disconnect: bool,
    },
}

/// The named preferences a `prefs set` changes; every other field is kept
/// from the snapshot fetched in the same invocation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PrefsPatch {
    pub interval: Option<u16>,
    pub notify: Option<bool>,
    pub reconnect: Option<bool>,
    pub startup: Option<bool>,
}

impl Invocation {
    /// Parses everything after `ctl`. A usage error keeps exit code 2.
    pub fn parse(args: &[String]) -> Result<Self, &'static str> {
        let Some((command, rest)) = args.split_first() else {
            return Err("Provide a vpnt ctl subcommand.");
        };
        let action = match command.as_str() {
            "status" => match rest {
                [] => Action::Status { json: false },
                [flag] if flag == "--json" => Action::Status { json: true },
                _ => return Err("Expected vpnt ctl status [--json]."),
            },
            "connect" => {
                let (profile, options) = parse_attempt(rest)?;
                Action::Connect { profile, options }
            }
            "disconnect" => {
                let (profile, json) = parse_report(rest)?;
                Action::Disconnect { profile, json }
            }
            "disconnect-all" => match rest {
                [] => Action::DisconnectAll { json: false },
                [flag] if flag == "--json" => Action::DisconnectAll { json: true },
                _ => return Err("Expected vpnt ctl disconnect-all [--json]."),
            },
            "reconnect" => {
                let (profile, options) = parse_attempt(rest)?;
                Action::Reconnect { profile, options }
            }
            "probe" => {
                let (profile, json) = parse_report(rest)?;
                Action::Probe { profile, json }
            }
            "log" => parse_log(rest)?,
            "dismiss" => Action::Dismiss {
                profile: selector(rest)?,
            },
            "helper" => parse_helper(rest)?,
            "certificates" => parse_certificates(rest)?,
            "ovpn" => parse_ovpn(rest)?,
            "prefs" => parse_prefs(rest)?,
            "update" => Action::Update(UpdateAction::parse(rest)?),
            "profile" => {
                let Some((subcommand, rest)) = rest.split_first() else {
                    return Err(
                        "Expected vpnt ctl profile get|set-networks|remove|save|set-secrets ... .",
                    );
                };
                match subcommand.as_str() {
                    "get" => Action::ProfileGet {
                        profile: selector(rest)?,
                    },
                    "save" => parse_profile_save(rest)?,
                    "set-secrets" => Action::ProfileSetSecrets {
                        profile: selector(rest)?,
                    },
                    "remove" => Action::ProfileRemove {
                        profile: selector(rest)?,
                    },
                    "set-networks" => {
                        let Some((profile, networks)) = rest.split_first() else {
                            return Err("Expected vpnt ctl profile set-networks <profile>.");
                        };
                        let profile = selector(std::slice::from_ref(profile))?;
                        Action::ProfileSetNetworks {
                            profile,
                            networks: networks.to_vec(),
                        }
                    }
                    _ => {
                        return Err(
                            "Expected vpnt ctl profile get|set-networks|remove|save|set-secrets ... .",
                        );
                    }
                }
            }
            "quit" => match rest {
                [] => Action::Quit { disconnect: false },
                [flag] if flag == "--disconnect" => Action::Quit { disconnect: true },
                _ => return Err("Expected vpnt ctl quit [--disconnect]."),
            },
            _ => return Err("Unknown vpnt ctl subcommand."),
        };
        Ok(Self { action })
    }
}

/// Exactly one non-empty profile selector.
pub(crate) fn selector(args: &[String]) -> Result<String, &'static str> {
    let [selector] = args else {
        return Err("Provide exactly one profile selector.");
    };
    if selector.is_empty() || selector.chars().any(char::is_control) {
        return Err("Provide a non-empty profile selector.");
    }
    Ok(selector.clone())
}

/// `<profile> [--wait <seconds>] [--json]`, shared by `connect` and
/// `reconnect`: the options follow the profile, in any order, each once.
fn parse_attempt(rest: &[String]) -> Result<(String, AttemptOptions), &'static str> {
    let profile = selector(&rest[..rest.len().min(1)])?;
    Ok((profile, AttemptOptions::parse(&rest[1..])?))
}

/// `<profile> [--json]`, shared by `disconnect` and `probe`.
fn parse_report(rest: &[String]) -> Result<(String, bool), &'static str> {
    match rest {
        [profile, flag] if flag == "--json" => Ok((selector(std::slice::from_ref(profile))?, true)),
        _ => Ok((selector(rest)?, false)),
    }
}

/// `vpnt ctl profile save --file <path|-> [--ovpn-file <path>]`: each flag
/// once, with a non-empty value; `-` reads stdin.
fn parse_profile_save(rest: &[String]) -> Result<Action, &'static str> {
    const USAGE: &str = "Expected vpnt ctl profile save --file <path|-> [--ovpn-file <path>].";
    let mut file = None;
    let mut ovpn_file = None;
    let mut args = rest.iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        if value.is_empty() {
            return Err(USAGE);
        }
        match flag.as_str() {
            "--file" if file.is_none() => file = Some(value.clone()),
            "--ovpn-file" if ovpn_file.is_none() => ovpn_file = Some(value.clone()),
            _ => return Err(USAGE),
        }
    }
    Ok(Action::ProfileSave {
        file: file.ok_or(USAGE)?,
        ovpn_file,
    })
}

/// `vpnt ctl helper status [--json]`, `helper install`, or
/// `helper remove --yes` (the flag is the intent carrier an agent
/// supplies in place of the panel's confirmation dialog; without it the
/// invocation is a usage error before any socket contact).
fn parse_helper(rest: &[String]) -> Result<Action, &'static str> {
    let Some((subcommand, rest)) = rest.split_first() else {
        return Err("Expected vpnt ctl helper status|install|remove --yes.");
    };
    match subcommand.as_str() {
        "status" => match rest {
            [] => Ok(Action::HelperStatus { json: false }),
            [flag] if flag == "--json" => Ok(Action::HelperStatus { json: true }),
            _ => Err("Expected vpnt ctl helper status [--json]."),
        },
        "install" => match rest {
            [] => Ok(Action::HelperInstall),
            _ => Err("Expected vpnt ctl helper install."),
        },
        "remove" => match rest {
            [flag] if flag == "--yes" => Ok(Action::HelperRemove),
            _ => Err("Expected vpnt ctl helper remove --yes."),
        },
        _ => Err("Expected vpnt ctl helper status|install|remove --yes."),
    }
}

/// `vpnt ctl certificates list --module <path> [--json]`: the module must
/// be an absolute path (the app opens it, never this client); a relative
/// or empty one is a usage error before any socket contact.
fn parse_certificates(rest: &[String]) -> Result<Action, &'static str> {
    const USAGE: &str = "Expected vpnt ctl certificates list --module <absolute-path> [--json].";
    let Some((subcommand, rest)) = rest.split_first() else {
        return Err(USAGE);
    };
    if subcommand != "list" {
        return Err(USAGE);
    }
    let mut module = None;
    let mut json = false;
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--module" if module.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                if value.is_empty() {
                    return Err(USAGE);
                }
                module = Some(value.clone());
            }
            "--json" if !json => json = true,
            _ => return Err(USAGE),
        }
    }
    let module = module.ok_or(USAGE)?;
    if !Path::new(&module).is_absolute() {
        return Err(USAGE);
    }
    Ok(Action::CertificatesList { module, json })
}

/// `vpnt ctl ovpn inspect|inspect-route ...`.
fn parse_ovpn(rest: &[String]) -> Result<Action, &'static str> {
    let Some((subcommand, rest)) = rest.split_first() else {
        return Err("Expected vpnt ctl ovpn inspect|inspect-route ... .");
    };
    match subcommand.as_str() {
        "inspect" => parse_ovpn_inspect(rest),
        "inspect-route" => parse_ovpn_inspect_route(rest),
        _ => Err("Expected vpnt ctl ovpn inspect|inspect-route ... ."),
    }
}

/// `vpnt ctl ovpn inspect-route <profile> <ipv4> [--json]`: the IPv4
/// literal is parsed here, before any socket contact; the broker still
/// validates that it is a usable unicast destination.
fn parse_ovpn_inspect_route(rest: &[String]) -> Result<Action, &'static str> {
    const USAGE: &str = "Expected vpnt ctl ovpn inspect-route <profile> <ipv4> [--json].";
    let (profile, destination, json) = match rest {
        [profile, destination] => (profile, destination, false),
        [profile, destination, flag] if flag == "--json" => (profile, destination, true),
        _ => return Err(USAGE),
    };
    let profile = selector(std::slice::from_ref(profile))?;
    let destination = destination
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| USAGE)?;
    Ok(Action::OvpnInspectRoute {
        profile,
        destination: destination.to_string(),
        json,
    })
}

/// `vpnt ctl ovpn inspect --file <path|-> [--json]`.
fn parse_ovpn_inspect(rest: &[String]) -> Result<Action, &'static str> {
    const USAGE: &str = "Expected vpnt ctl ovpn inspect --file <path|-> [--json].";
    let mut file = None;
    let mut json = false;
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--file" if file.is_none() => {
                let value = args.next().ok_or(USAGE)?;
                if value.is_empty() {
                    return Err(USAGE);
                }
                file = Some(value.clone());
            }
            "--json" if !json => json = true,
            _ => return Err(USAGE),
        }
    }
    Ok(Action::OvpnInspect {
        file: file.ok_or(USAGE)?,
        json,
    })
}

/// `vpnt ctl log <profile> [--json]`.
fn parse_log(rest: &[String]) -> Result<Action, &'static str> {
    match rest {
        [profile] => Ok(Action::Log {
            profile: selector(std::slice::from_ref(profile))?,
            json: false,
        }),
        [profile, flag] if flag == "--json" => Ok(Action::Log {
            profile: selector(std::slice::from_ref(profile))?,
            json: true,
        }),
        _ => Err("Expected vpnt ctl log <profile> [--json]."),
    }
}

/// `vpnt ctl prefs get [--json]` or `vpnt ctl prefs set <key> <value>...`.
fn parse_prefs(rest: &[String]) -> Result<Action, &'static str> {
    let Some((subcommand, rest)) = rest.split_first() else {
        return Err("Expected vpnt ctl prefs get|set ... .");
    };
    match subcommand.as_str() {
        "get" => match rest {
            [] => Ok(Action::PrefsGet { json: false }),
            [flag] if flag == "--json" => Ok(Action::PrefsGet { json: true }),
            _ => Err("Expected vpnt ctl prefs get [--json]."),
        },
        "set" => Ok(Action::PrefsSet {
            patch: parse_prefs_patch(rest)?,
        }),
        _ => Err("Expected vpnt ctl prefs get|set ... ."),
    }
}

/// The `<key> <value>` pairs of `prefs set`: an unknown key, a bad value, a
/// duplicate key or a dangling pair is a usage error.
fn parse_prefs_patch(rest: &[String]) -> Result<PrefsPatch, &'static str> {
    const USAGE: &str = "Expected vpnt ctl prefs set <key> <value> [<key> <value>...].";
    if rest.is_empty() || !rest.len().is_multiple_of(2) {
        return Err(USAGE);
    }
    let mut patch = PrefsPatch::default();
    for pair in rest.chunks(2) {
        let (key, value) = (&pair[0], &pair[1]);
        match key.as_str() {
            "interval" => {
                if patch.interval.is_some() {
                    return Err("Duplicate prefs key: interval.");
                }
                // The domain is the one the app accepts: a value it does not
                // know is a usage error, never silently replaced.
                patch.interval = Some(
                    value
                        .parse::<u16>()
                        .ok()
                        .filter(|seconds| {
                            crate::preferences::ProbeInterval::from_seconds(*seconds).is_some()
                        })
                        .ok_or("Invalid interval value; expected 10, 30 or 60.")?,
                );
            }
            "notify" => {
                if patch.notify.is_some() {
                    return Err("Duplicate prefs key: notify.");
                }
                patch.notify = Some(parse_on_off(value)?);
            }
            "reconnect" => {
                if patch.reconnect.is_some() {
                    return Err("Duplicate prefs key: reconnect.");
                }
                patch.reconnect = Some(parse_on_off(value)?);
            }
            "startup" => {
                if patch.startup.is_some() {
                    return Err("Duplicate prefs key: startup.");
                }
                patch.startup = Some(parse_on_off(value)?);
            }
            _ => return Err("Unknown prefs key."),
        }
    }
    Ok(patch)
}

fn parse_on_off(value: &str) -> Result<bool, &'static str> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("Expected on or off."),
    }
}

/// Resolves the socket path over the real environment.
pub fn socket_path() -> Result<PathBuf, &'static str> {
    resolve_socket_path(
        &|name| std::env::var_os(name),
        // SAFETY: geteuid has no memory preconditions and cannot fail.
        unsafe { libc::geteuid() },
        &directory_info,
    )
}

/// Everything the resolver needs to trust a directory, injected so tests never
/// read the real runtime directory. Only the Linux runtime directory is
/// checked; macOS resolves under `$HOME` and never reads the fields.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct DirectoryInfo {
    is_directory: bool,
    uid: u32,
    mode: u32,
}

fn directory_info(path: &Path) -> io::Result<DirectoryInfo> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path)?;
    Ok(DirectoryInfo {
        is_directory: metadata.is_dir(),
        uid: metadata.uid(),
        mode: metadata.mode(),
    })
}

fn resolve_socket_path(
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    euid: u32,
    metadata: &dyn Fn(&Path) -> io::Result<DirectoryInfo>,
) -> Result<PathBuf, &'static str> {
    #[cfg(target_os = "linux")]
    let base = {
        let base = match env("XDG_RUNTIME_DIR") {
            Some(value) => PathBuf::from(value),
            // The per-user runtime directory systemd creates for this user.
            None => PathBuf::from("/run/user").join(euid.to_string()),
        };
        if !base.is_absolute() {
            return Err("no_runtime_dir");
        }
        let info = metadata(&base).map_err(|_| "no_runtime_dir")?;
        // Another user's or a group/other accessible runtime directory lets a
        // third party replace the socket between bind and connect.
        if !info.is_directory || info.uid != euid || info.mode & 0o077 != 0 {
            return Err("no_runtime_dir");
        }
        base
    };
    #[cfg(target_os = "macos")]
    let base = {
        let _ = (euid, metadata);
        let Some(home) = env("HOME") else {
            return Err("no_runtime_dir");
        };
        let home = PathBuf::from(home);
        if !home.is_absolute() {
            return Err("no_runtime_dir");
        }
        home.join("Library").join("Application Support")
    };
    let path = base.join(crate::identifiers::APP).join("ctl.sock");
    use std::os::unix::ffi::OsStrExt;
    if path.as_os_str().as_bytes().len() >= SUN_PATH_LIMIT {
        return Err("socket_path_too_long");
    }
    Ok(path)
}

/// A frame that could not be read whole.
#[derive(Debug)]
pub(crate) enum FrameError {
    TooLarge,
    Timeout,
    Io(io::Error),
}

/// Reads one newline-terminated frame under an explicit limit. Callers who
/// must bound the whole frame by a deadline use [`read_line_deadline`];
/// this is the same reader without one.
#[allow(dead_code)]
pub(crate) fn read_line_limited<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<String, FrameError> {
    read_frame_string(reader, limit, None, &mut |_| Ok(()))
}

/// Reads one frame under `limit` against one absolute deadline: before each
/// read `prepare` receives the remaining time so the caller can bound that
/// read by it, and a deadline already reached fails with
/// [`FrameError::Timeout`] instead of starting another read.
pub(crate) fn read_line_deadline<R: Read>(
    reader: &mut R,
    limit: usize,
    deadline: Instant,
    prepare: &mut dyn FnMut(Duration) -> io::Result<()>,
) -> Result<String, FrameError> {
    read_frame_string(reader, limit, Some(deadline), prepare)
}

/// [`read_line_deadline`] for the long-lived app side, where a request frame
/// may carry a secret: the decoded line stays in a `Zeroizing<String>` until
/// its owner drops it, instead of a plain `String` copy. The short-lived CLI
/// keeps the plain-string reader above.
pub(crate) fn read_line_deadline_zeroizing<R: Read>(
    reader: &mut R,
    limit: usize,
    deadline: Instant,
    prepare: &mut dyn FnMut(Duration) -> io::Result<()>,
) -> Result<Zeroizing<String>, FrameError> {
    read_frame_string_zeroizing(reader, limit, Some(deadline), prepare)
}

fn read_frame_string<R: Read>(
    reader: &mut R,
    limit: usize,
    deadline: Option<Instant>,
    prepare: &mut dyn FnMut(Duration) -> io::Result<()>,
) -> Result<String, FrameError> {
    let mut line = read_frame_string_zeroizing(reader, limit, deadline, prepare)?;
    // Move the buffer out without copying it; the emptied wrapper that stays
    // behind zeroizes nothing.
    Ok(std::mem::take(&mut *line))
}

fn read_frame_string_zeroizing<R: Read>(
    reader: &mut R,
    limit: usize,
    deadline: Option<Instant>,
    prepare: &mut dyn FnMut(Duration) -> io::Result<()>,
) -> Result<Zeroizing<String>, FrameError> {
    let bytes = read_frame(reader, limit, deadline, prepare)?;
    if std::str::from_utf8(&bytes).is_err() {
        return Err(FrameError::Io(io::Error::from(io::ErrorKind::InvalidData)));
    }
    // Move the validated buffer into the `String` without copying it.
    let mut bytes = bytes;
    let vec = std::mem::take(&mut *bytes);
    // Already validated above; `from_utf8` takes the buffer without copying.
    String::from_utf8(vec)
        .map(Zeroizing::new)
        .map_err(|_| FrameError::Io(io::Error::from(io::ErrorKind::InvalidData)))
}

/// Reads one frame (without its newline) into a buffer reserved up front
/// for the whole limit, so the bytes never move through a reallocation:
/// a frame may carry a secret, and every reallocation would leave an
/// unzeroized copy behind in freed heap. A chunk is only appended when it
/// still fits under the limit, which the reserved capacity already covers.
fn read_frame<R: Read>(
    reader: &mut R,
    limit: usize,
    deadline: Option<Instant>,
    prepare: &mut dyn FnMut(Duration) -> io::Result<()>,
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    // Zeroizing from the first byte: an error return mid-frame (timeout, EOF,
    // too large) drops a partial frame that may hold a secret.
    let mut line = Zeroizing::new(Vec::with_capacity(limit));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(FrameError::Timeout);
            }
            match prepare(remaining) {
                Ok(()) => {}
                // macOS refuses a new socket timeout (EINVAL) once the peer
                // has closed, even with unread data still buffered. The
                // previous, longer timeout stays in force, and the read
                // below returns the buffered bytes or EOF at once.
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
                Err(error) => return Err(FrameError::Io(error)),
            }
        }
        let read = match reader.read(&mut chunk[..]) {
            Ok(read) => read,
            // A read cut off by its own timeout at the deadline is the same
            // absolute-deadline expiry, not a fresh per-read allowance.
            Err(error)
                if deadline.is_some_and(|deadline| Instant::now() >= deadline)
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                return Err(FrameError::Timeout);
            }
            Err(error) => return Err(FrameError::Io(error)),
        };
        if read == 0 {
            return Err(FrameError::Io(io::Error::from(
                io::ErrorKind::UnexpectedEof,
            )));
        }
        // The newline, when this chunk carries one, ends the frame; bytes
        // past it belong to no frame and are discarded.
        let newline = chunk[..read].iter().position(|&byte| byte == b'\n');
        match newline {
            Some(end) => {
                if line.len() + end + 1 > limit {
                    chunk[..read].zeroize();
                    return Err(FrameError::TooLarge);
                }
                line.extend_from_slice(&chunk[..end]);
            }
            None => {
                if line.len() + read >= limit {
                    chunk[..read].zeroize();
                    return Err(FrameError::TooLarge);
                }
                line.extend_from_slice(&chunk[..read]);
            }
        }
        // The stack chunk held frame bytes too; wipe what was read so no
        // plain copy survives in it past the append.
        chunk[..read].zeroize();
        if newline.is_some() {
            return Ok(line);
        }
    }
}

pub(crate) fn write_line<W: Write>(writer: &mut W, payload: &str) -> io::Result<()> {
    writer.write_all(payload.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// A listener-level refusal line, already encoded.
pub(crate) fn error_frame(code: &str) -> String {
    let code = serde_json::to_string(code).unwrap_or_else(|_| "\"invalid_request\"".to_owned());
    format!("{{\"protocol\":{},\"error\":{code}}}", PROTOCOL)
}

/// Wraps the host's reply JSON; refuses a frame that would exceed the limit.
pub(crate) fn reply_frame(reply: &str) -> Result<String, ()> {
    // One object per line: a pretty-printed reply is compacted here instead of
    // breaking the frame.
    let reply = if reply.contains(['\n', '\r']) {
        let value: serde_json::Value = serde_json::from_str(reply).map_err(|_| ())?;
        serde_json::to_string(&value).map_err(|_| ())?
    } else {
        reply.to_owned()
    };
    let frame = format!("{{\"protocol\":{},\"reply\":{reply}}}", PROTOCOL);
    if frame.len() + 1 > MAX_REPLY_FRAME {
        return Err(());
    }
    Ok(frame)
}

fn next_request_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("ctl-{}-{sequence}", std::process::id())
}

fn request_line(command: serde_json::Value) -> String {
    serde_json::json!({
        "protocol": PROTOCOL,
        "request": {
            "id": next_request_id(),
            "command": command,
        },
    })
    .to_string()
}

fn get_snapshot_line() -> String {
    request_line(serde_json::json!({"type": "get_snapshot"}))
}

fn connect_line(id: &str) -> String {
    request_line(serde_json::json!({"type": "connect", "id": id}))
}

fn disconnect_line(id: &str) -> String {
    request_line(serde_json::json!({"type": "disconnect", "id": id}))
}

fn disconnect_all_line() -> String {
    request_line(serde_json::json!({"type": "disconnect_all"}))
}

fn reconnect_line(id: &str) -> String {
    request_line(serde_json::json!({"type": "reconnect", "id": id}))
}

fn probe_line(id: &str) -> String {
    request_line(serde_json::json!({"type": "probe", "id": id}))
}

fn remove_profile_line(id: &str) -> String {
    request_line(serde_json::json!({"type": "remove_profile", "id": id}))
}

fn set_preferences_line(preferences: &serde_json::Value) -> String {
    request_line(serde_json::json!({
        "type": "set_preferences",
        "preferences": preferences,
    }))
}

fn request_quit_line(confirmed_ids: Option<&[String]>) -> String {
    // The absence of `confirmed_ids` is the selection query; only a confirmed
    // second step carries the field, with exactly the returned ids.
    match confirmed_ids {
        None => request_line(serde_json::json!({"type": "request_quit"})),
        Some(ids) => {
            request_line(serde_json::json!({"type": "request_quit", "confirmed_ids": ids}))
        }
    }
}

fn save_profile_line(profile: &serde_json::Value) -> String {
    request_line(serde_json::json!({"type": "save_profile", "profile": profile}))
}

fn save_profile_with_ovpn_line(profile: &serde_json::Value, ovpn_config: Option<&str>) -> String {
    match ovpn_config {
        Some(content) => request_line(serde_json::json!({
            "type": "save_profile",
            "profile": profile,
            "ovpn_config": content,
        })),
        None => save_profile_line(profile),
    }
}

fn inspect_ovpn_line(content: &str) -> String {
    request_line(serde_json::json!({"type": "inspect_ovpn", "content": content}))
}

fn dismiss_line(id: &str, state: &str, log_len: u32, last_timestamp: Option<u64>) -> String {
    request_line(serde_json::json!({
        "type": "dismiss",
        "id": id,
        "state": state,
        "log_len": log_len,
        "last_timestamp": last_timestamp,
    }))
}

fn install_helper_line() -> String {
    request_line(serde_json::json!({"type": "install_helper"}))
}

fn remove_helper_line() -> String {
    request_line(serde_json::json!({"type": "remove_helper"}))
}

fn list_certificates_line(module: &str) -> String {
    request_line(serde_json::json!({"type": "list_certificates", "module": module}))
}

#[cfg(target_os = "linux")]
fn inspect_ovpn_route_line(id: &str, destination: &str) -> String {
    request_line(serde_json::json!({
        "type": "inspect_ovpn_route",
        "id": id,
        "destination": destination,
    }))
}

fn save_secrets_line(id: &str, password: &str, psk: &str) -> String {
    request_line(serde_json::json!({
        "type": "save_secrets",
        "id": id,
        "password": password,
        "psk": psk,
    }))
}

/// Refuses an encoded request one byte over the frame limit, before it is
/// sent anywhere.
fn check_frame(line: &str) -> Result<(), Failure> {
    if line.len() + 1 > MAX_FRAME {
        Err(Failure::code("too_large"))
    } else {
        Ok(())
    }
}

/// Runs one invocation against the resolved socket and returns the exit code.
pub fn run(invocation: Invocation) -> i32 {
    let path = match socket_path() {
        Ok(path) => path,
        Err(code) => return report(Failure::Code(code.to_owned())),
    };
    let exchange = |line: &str, timeout: Duration| client::exchange(&path, line, timeout);
    match execute(invocation.action, &exchange).and_then(|output| write_stdout(&output)) {
        Ok(()) => 0,
        Err(failure) => {
            // The report of an attempt that did not connect still goes to
            // stdout; the exit code carries the outcome.
            if let Failure::Attempt { output, .. } = &failure
                && let Err(error) = write_stdout(output)
            {
                return report(error);
            }
            report(failure)
        }
    }
}

fn write_stdout(output: &str) -> Result<(), Failure> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(output.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|error| Failure::Io(error.to_string()))
}

fn report(failure: Failure) -> i32 {
    eprintln!("error: {}", failure.message());
    exit_code(&failure)
}

pub(crate) fn exit_code(failure: &Failure) -> i32 {
    match failure {
        Failure::Usage(_) => 2,
        // A person removes the component in the app, which warns that only a
        // restart of the Mac clears the network the VPN left. The code is that
        // of a `--wait` attempt that needs a person (`agent_view::finish`).
        Failure::Code(code) if code == "component_cleanup_unconfirmed" => 6,
        Failure::Code(_) | Failure::QuitConfirmation { .. } => 1,
        Failure::NotRunning => 3,
        Failure::Io(_) => 4,
        Failure::Attempt { exit, .. } => *exit,
    }
}

/// The one error shape every subcommand reports through.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The app or the listener answered this code; the path rule may also
    /// produce one (`no_runtime_dir`, `socket_path_too_long`).
    Code(String),
    /// No socket at all, or nobody listening on it.
    NotRunning,
    /// Local I/O, framing or a malformed answer.
    Io(String),
    /// The invocation cannot be honoured as given (a secret read from a
    /// terminal): the usage-error exit code, with the sentence to print.
    Usage(&'static str),
    /// A quit the app will not finish without confirmation (or with a
    /// changed selection): the code plus the offered targets, printed one
    /// per line after it.
    QuitConfirmation {
        code: &'static str,
        targets: Vec<QuitTarget>,
    },
    /// A `connect`/`reconnect` whose `--wait` ended without the tunnel: the
    /// exit code of that outcome, its code for stderr, and the `--json`
    /// report for stdout (empty in the text form).
    Attempt {
        exit: i32,
        code: String,
        output: String,
    },
}

impl Failure {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Code(code) | Self::Attempt { code, .. } => code.clone(),
            Self::QuitConfirmation { code, targets } => {
                let mut message = (*code).to_owned();
                for target in targets {
                    message.push_str(&format!(
                        "\n{}\t{}",
                        escape_field(&target.id),
                        escape_field(&target.name)
                    ));
                }
                message
            }
            Self::NotRunning => "VPN Tray is not running".to_owned(),
            Self::Io(message) => message.clone(),
            Self::Usage(text) => (*text).to_owned(),
        }
    }

    fn from_client(error: client::ClientError) -> Self {
        if matches!(error, client::ClientError::NotRunning) {
            Self::NotRunning
        } else {
            Self::Io(error.message())
        }
    }

    pub(crate) fn invalid_response() -> Self {
        Self::Io("invalid_response".to_owned())
    }

    fn code(code: &'static str) -> Self {
        Self::Code(code.to_owned())
    }
}

/// One reply line, or the local failure that replaced it.
type Reply = Result<String, client::ClientError>;

/// The socket, injected so the whole subcommand contract is testable without one.
type Exchange<'a> = dyn Fn(&str, Duration) -> Reply + 'a;

/// The file and stdin reads an action needs, injected so the whole
/// subcommand contract is testable without touching the real filesystem or
/// the terminal. Buffers are `Zeroizing` so secrets and imported `.ovpn`
/// content are wiped when the read is spent.
type PathRead<'a> = Box<dyn Fn(&str, usize) -> Result<Zeroizing<Vec<u8>>, Failure> + 'a>;
type StdinRead<'a> = Box<dyn Fn(usize) -> Result<Zeroizing<Vec<u8>>, Failure> + 'a>;

struct Inputs<'a> {
    read_path: PathRead<'a>,
    read_stdin: StdinRead<'a>,
    stdin_is_tty: bool,
    clock: &'a dyn agent_view::Clock,
}

impl Inputs<'_> {
    fn real() -> Self {
        Self {
            read_path: Box::new(read_path_bytes),
            read_stdin: Box::new(read_stdin_bytes),
            stdin_is_tty: io::stdin().is_terminal(),
            clock: &agent_view::SystemClock,
        }
    }
}

/// Reads one input document: `-` is stdin, anything else must name a
/// regular file. The cap is enforced while reading, so an oversize input
/// is refused without ever being held whole.
fn input_bytes(inputs: &Inputs<'_>, file: &str, cap: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    if file == "-" {
        (inputs.read_stdin)(cap)
    } else {
        (inputs.read_path)(file, cap)
    }
}

fn read_path_bytes(path: &str, cap: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    // Open once, nonblocking, then judge the descriptor that was actually
    // opened: a stat-then-open pair resolves the path twice, and a FIFO
    // swapped in between would block the open forever. `O_NONBLOCK` makes
    // that open return at once; the metadata check then refuses anything
    // that is not a regular file. No `O_NOFOLLOW`: a symlink to the user's
    // own regular file stays valid. The path is the user's own; nothing
    // expands it.
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_NONBLOCK);
    let file = options
        .open(path)
        .map_err(|_| Failure::code("input_unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Failure::code("input_unavailable"))?;
    if !metadata.is_file() {
        return Err(Failure::code("not_regular_file"));
    }
    read_capped(&mut &file, cap)
}

fn read_stdin_bytes(cap: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut stdin = io::stdin().lock();
    read_capped(&mut stdin, cap)
}

fn read_capped<R: Read>(reader: &mut R, cap: usize) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut bytes = Vec::new();
    reader
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::code("input_unavailable"))?;
    if bytes.len() > cap {
        return Err(Failure::code("too_large"));
    }
    Ok(Zeroizing::new(bytes))
}

/// Runs one action against the injected exchange so the whole subcommand
/// contract is testable without a socket.
pub(crate) fn execute(action: Action, exchange: &Exchange<'_>) -> Result<String, Failure> {
    let inputs = Inputs::real();
    execute_with(action, exchange, &inputs)
}

fn execute_with(
    action: Action,
    exchange: &Exchange<'_>,
    inputs: &Inputs<'_>,
) -> Result<String, Failure> {
    // Every JSON document the client prints passes through the escape
    // below, whatever the subcommand: text forms already escape control
    // characters field by field, and the escape leaves them untouched.
    match execute_inner(action, exchange, inputs) {
        Ok(output) => Ok(escape_json_controls(&output)),
        Err(Failure::Attempt { exit, code, output }) => Err(Failure::Attempt {
            exit,
            code,
            output: escape_json_controls(&output),
        }),
        Err(failure) => Err(failure),
    }
}

/// Replaces the control characters JSON serializers leave raw, U+007F
/// through U+009F, with `\u00xx` in the serialized text, so a value read
/// from the app cannot put a raw control character on the terminal. The
/// parsed value is unchanged, and characters above U+009F, accents and
/// emoji included, print as they were.
fn escape_json_controls(serialized: &str) -> String {
    let mut escaped = String::with_capacity(serialized.len());
    for character in serialized.chars() {
        if ('\u{7f}'..='\u{9f}').contains(&character) {
            escaped.push_str(&format!("\\u{:04x}", character as u32));
        } else {
            escaped.push(character);
        }
    }
    escaped
}

fn execute_inner(
    action: Action,
    exchange: &Exchange<'_>,
    inputs: &Inputs<'_>,
) -> Result<String, Failure> {
    match action {
        Action::Status { json } => {
            let mut snapshot = snapshot_value(exchange, SHORT_TIMEOUT)?;
            if json {
                agent_view::add_sessions(&mut snapshot, inputs.clock)?;
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&snapshot).map_err(|_| Failure::invalid_response())?
                ));
            }
            let view = SnapshotView::from_value(snapshot)?;
            let mut output = String::new();
            // A demo connection is never presented as a real tunnel.
            if view.demo {
                output.push_str("demo mode\n");
            }
            for vpn in &view.vpns {
                let profile = vpn.summary()?;
                output.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    escape_field(&profile.id),
                    escape_field(&profile.name),
                    escape_field(&profile.kind),
                    escape_field(&vpn.state)
                ));
            }
            Ok(output)
        }
        Action::Connect { profile, options } => {
            run_command(exchange, inputs.clock, &profile, Verb::Connect, options)
        }
        Action::Disconnect { profile, json } => {
            let options = AttemptOptions { wait: None, json };
            run_command(exchange, inputs.clock, &profile, Verb::Disconnect, options)
        }
        Action::DisconnectAll { json } => {
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let reply = call(exchange, &disconnect_all_line(), LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&snapshot).map_err(|_| Failure::invalid_response())?
                ));
            }
            let view = SnapshotView::from_value(snapshot)?;
            let mut output = String::new();
            for vpn in &view.vpns {
                let profile = vpn.summary()?;
                output.push_str(&format!(
                    "{}\t{}\n",
                    escape_field(&profile.id),
                    escape_field(&vpn.state)
                ));
            }
            Ok(output)
        }
        Action::Reconnect { profile, options } => {
            run_command(exchange, inputs.clock, &profile, Verb::Reconnect, options)
        }
        Action::Probe { profile, json } => {
            let options = AttemptOptions { wait: None, json };
            run_command(exchange, inputs.clock, &profile, Verb::Probe, options)
        }
        Action::ProfileRemove { profile } => {
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let id = select(&view.vpns, &profile)?;
            let reply = call(exchange, &remove_profile_line(&id), LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            // The reply snapshot no longer carries the profile; validate its
            // shape, then report the removal by the resolved id.
            let _ = SnapshotView::from_value(snapshot)?;
            Ok(format!("{}\tremoved\n", escape_field(&id)))
        }
        Action::Log { profile, json } => {
            let view = SnapshotView::from_value(snapshot_value(exchange, SHORT_TIMEOUT)?)?;
            let id = select(&view.vpns, &profile)?;
            let vpn = find_vpn(&view, &id)?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&vpn.log).map_err(|_| Failure::invalid_response())?
                ));
            }
            let entries: Vec<LogEntryView> =
                serde_json::from_value(vpn.log.clone()).map_err(|_| Failure::invalid_response())?;
            let mut output = String::new();
            // A demo history is never presented as a real tunnel's.
            if view.demo {
                output.push_str("demo mode\n");
            }
            for entry in &entries {
                let timestamp =
                    format_log_timestamp(entry.timestamp).ok_or_else(Failure::invalid_response)?;
                if let Some(test) = &entry.test {
                    output.push_str(&format!(
                        "{timestamp}\t{}\ttest:{}\n",
                        escape_field(&entry.state),
                        test.as_str()
                    ));
                    continue;
                }
                match &entry.failure {
                    Some(failure) => output.push_str(&format!(
                        "{timestamp}\t{}\t{}:{}\n",
                        escape_field(&entry.state),
                        escape_field(&failure.step),
                        escape_field(&failure.code)
                    )),
                    None => {
                        output.push_str(&format!("{timestamp}\t{}\n", escape_field(&entry.state)))
                    }
                }
            }
            Ok(output)
        }
        Action::PrefsGet { json } => {
            let view = SnapshotView::from_value(snapshot_value(exchange, SHORT_TIMEOUT)?)?;
            let preferences = view.preferences.ok_or_else(Failure::invalid_response)?;
            if json {
                let value =
                    serde_json::to_value(preferences).map_err(|_| Failure::invalid_response())?;
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&value).map_err(|_| Failure::invalid_response())?
                ));
            }
            let text = format_prefs(&preferences);
            Ok(if view.demo {
                format!("demo mode\n{text}")
            } else {
                text
            })
        }
        Action::PrefsSet { patch } => {
            use crate::preferences::{Preferences, ProbeInterval};
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let base = view.preferences.ok_or_else(Failure::invalid_response)?;
            // The complete document, like the panel composes it: the snapshot
            // values with only the named keys changed.
            let composed = Preferences {
                interval: patch
                    .interval
                    .and_then(ProbeInterval::from_seconds)
                    .unwrap_or(base.interval),
                notify: patch.notify.unwrap_or(base.notify),
                reconnect: patch.reconnect.unwrap_or(base.reconnect),
                startup: patch.startup.unwrap_or(base.startup),
            };
            let document =
                serde_json::to_value(composed).map_err(|_| Failure::invalid_response())?;
            let reply = call(exchange, &set_preferences_line(&document), LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let view = SnapshotView::from_value(snapshot)?;
            let preferences = view.preferences.ok_or_else(Failure::invalid_response)?;
            Ok(format_prefs(&preferences))
        }
        Action::Update(action) => update::run(exchange, inputs.clock, action),
        Action::ProfileGet { profile } => {
            let view = SnapshotView::from_value(snapshot_value(exchange, SHORT_TIMEOUT)?)?;
            let id = select(&view.vpns, &profile)?;
            let vpn = find_vpn(&view, &id)?;
            let pretty = serde_json::to_string_pretty(&vpn.profile)
                .map_err(|_| Failure::invalid_response())?;
            Ok(format!("{pretty}\n"))
        }
        Action::ProfileSetNetworks { profile, networks } => {
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let id = select(&view.vpns, &profile)?;
            let vpn = find_vpn(&view, &id)?;
            let mut edited: crate::model::Profile = serde_json::from_value(vpn.profile.clone())
                .map_err(|_| Failure::invalid_response())?;
            // The app validates the CIDRs; the client only replaces the list.
            edited.networks = networks;
            let value = serde_json::to_value(&edited).map_err(|_| Failure::invalid_response())?;
            let reply = call(exchange, &save_profile_line(&value), LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let saved = SnapshotView::from_value(snapshot)?;
            let vpn = find_vpn(&saved, &id)?;
            let read_back: crate::model::Profile = serde_json::from_value(vpn.profile.clone())
                .map_err(|_| Failure::invalid_response())?;
            Ok(format!(
                "{}\tnetworks={}\n",
                escape_field(&id),
                escape_field(&read_back.networks.join(","))
            ))
        }
        Action::ProfileSave { file, ovpn_file } => {
            // The documents are read and the encoded request sized before
            // any socket contact: an oversize or unparsable input never
            // reaches the app. Create vs edit is the broker's call, decided
            // by whether the document's id already exists there; the CLI
            // mints no id (the panel mints one for a blank profile, but a
            // document an agent writes carries its own).
            let profile_bytes = input_bytes(inputs, &file, MAX_FRAME)?;
            let profile_text = std::str::from_utf8(&profile_bytes)
                .map_err(|_| Failure::code("invalid_profile"))?;
            let profile: serde_json::Value =
                serde_json::from_str(profile_text).map_err(|_| Failure::code("invalid_profile"))?;
            let id = profile
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| Failure::code("invalid_profile"))?
                .to_owned();
            let ovpn_config = match &ovpn_file {
                Some(path) => {
                    let bytes = input_bytes(inputs, path, MAX_OVPN_BYTES)?;
                    if bytes.len() > MAX_OVPN_BYTES {
                        return Err(Failure::code("too_large"));
                    }
                    Some(
                        std::str::from_utf8(&bytes)
                            .map_err(|_| Failure::code("invalid_ovpn"))?
                            .to_owned(),
                    )
                }
                None => None,
            };
            let line = save_profile_with_ovpn_line(&profile, ovpn_config.as_deref());
            check_frame(&line)?;
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let reply = call(exchange, &line, LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let saved = SnapshotView::from_value(snapshot)?;
            let vpn = find_vpn(&saved, &id)?;
            let summary = vpn.summary()?;
            Ok(format!(
                "{}\t{}\n",
                escape_field(&summary.id),
                escape_field(&summary.name)
            ))
        }
        Action::ProfileSetSecrets { profile } => {
            // Secrets arrive as JSON on stdin only, never argv: a terminal
            // would echo them into scrollback and logs, so it is refused as
            // a usage error before anything is read or sent.
            if inputs.stdin_is_tty {
                return Err(Failure::Usage(
                    "Expected secrets as JSON on stdin (pipe them; a terminal is refused).",
                ));
            }
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let id = select(&view.vpns, &profile)?;
            let bytes = (inputs.read_stdin)(MAX_FRAME)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| Failure::code("invalid_secret"))?;
            let secrets: SecretsInput =
                serde_json::from_str(text).map_err(|_| Failure::code("invalid_secret"))?;
            // The parsed copy is the only one left; the raw buffer is wiped
            // here, and the line and the parsed secrets on scope exit.
            drop(bytes);
            let line = Zeroizing::new(save_secrets_line(&id, &secrets.password, &secrets.psk));
            check_frame(&line)?;
            let reply = call(exchange, &line, LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let view = SnapshotView::from_value(snapshot)?;
            let vpn = find_vpn(&view, &id)?;
            // The broker stores nothing for a kind that needs no credentials
            // (today OVPN for empty secrets) yet still answers a snapshot:
            // only claim `stored` when the reply snapshot shows a secret.
            if !vpn.has_password && !vpn.has_psk {
                return Err(Failure::code("no_secret_stored"));
            }
            Ok(format!("{}\tstored\n", escape_field(&id)))
        }
        Action::Dismiss { profile } => {
            // The identity is built from the same snapshot that resolved
            // the selector, exactly as the panel builds it, and the reply
            // is only a success when its snapshot still carries that exact
            // identity for the profile (and the state is dismissible at
            // all): a raced change means the dismissal did not take.
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let id = select(&view.vpns, &profile)?;
            let vpn = find_vpn(&view, &id)?;
            let (state, log_len, last_timestamp) = notice_identity(vpn)?;
            let line = dismiss_line(&id, &state, log_len, last_timestamp);
            let reply = call(exchange, &line, LONG_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let view = SnapshotView::from_value(snapshot)?;
            let reply_vpn = find_vpn(&view, &id)?;
            let reply_identity = notice_identity(reply_vpn)?;
            if reply_identity != (state.clone(), log_len, last_timestamp)
                || !is_dismissible_state(&state)
            {
                return Err(Failure::code("notice_changed"));
            }
            // `state` is one of the dismissible names by now.
            Ok(format!("{}\t{state}\n", escape_field(&id)))
        }
        Action::HelperInstall => {
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            // One held exchange, never retried: the deferred reply (or the
            // app's verbatim refusal code) is the outcome.
            let reply = call(exchange, &install_helper_line(), COMPONENT_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let view = SnapshotView::from_value(snapshot)?;
            helper_text(&view)
        }
        Action::HelperRemove => {
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            // The connected refusal is a macOS pre-flight: on Linux there
            // is no component flow to protect, so the request goes
            // straight to the app, which answers `unsupported` — an agent
            // must not disconnect its VPNs only to learn that. The set is
            // still evaluated on Linux (and table-tested there); only its
            // effect is macOS-only.
            #[cfg(not(target_os = "linux"))]
            if component_cleanup_unconfirmed(&view) {
                return Err(Failure::code("component_cleanup_unconfirmed"));
            }
            #[cfg(not(target_os = "linux"))]
            if component_blocked(&view) {
                return Err(Failure::code("component_busy"));
            }
            #[cfg(target_os = "linux")]
            let _blocked = component_blocked(&view) || component_cleanup_unconfirmed(&view);
            let reply = call(exchange, &remove_helper_line(), COMPONENT_TIMEOUT)?;
            let snapshot = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let view = SnapshotView::from_value(snapshot)?;
            helper_text(&view)
        }
        Action::HelperStatus { json } => {
            // A snapshot read, like `status`: allowed in demo mode, whose
            // snapshot carries the same helper fields.
            let view = SnapshotView::from_value(snapshot_value(exchange, SHORT_TIMEOUT)?)?;
            let helper = view
                .helper
                .filter(|helper| !helper.is_empty())
                .ok_or_else(Failure::invalid_response)?;
            let operation = view
                .component_operation
                .filter(|operation| !operation.is_empty());
            if json {
                let mut document = serde_json::json!({"helper": helper});
                if let Some(operation) = operation {
                    document["componentOperation"] = serde_json::Value::String(operation);
                }
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&document).map_err(|_| Failure::invalid_response())?
                ));
            }
            Ok(match operation {
                Some(operation) => {
                    format!("{}\t{}\n", escape_field(&helper), escape_field(&operation))
                }
                None => format!("{}\n", escape_field(&helper)),
            })
        }
        Action::CertificatesList { module, json } => {
            // No snapshot and no demo check: the actor intercepts
            // `ListCertificates` before the demo/broker dispatch on both
            // OSes, so the demo app answers it too (a fake module surfaces
            // the app's own `token_unavailable`). The long timeout covers
            // the app's 30 s token wait; its error codes pass through.
            let reply = call(exchange, &list_certificates_line(&module), LONG_TIMEOUT)?;
            let certificates = reply.certificates.ok_or_else(Failure::invalid_response)?;
            if json {
                if !certificates.is_array() {
                    return Err(Failure::invalid_response());
                }
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&certificates).map_err(|_| Failure::invalid_response())?
                ));
            }
            let certificates: Vec<CertView> =
                serde_json::from_value(certificates).map_err(|_| Failure::invalid_response())?;
            let mut output = String::new();
            for certificate in &certificates {
                output.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    escape_field(&certificate.id),
                    field_or_dash(certificate.subject.as_deref()),
                    field_or_dash(certificate.issuer.as_deref()),
                    field_or_dash(certificate.not_after.as_deref()),
                ));
            }
            Ok(output)
        }
        #[cfg(target_os = "linux")]
        Action::OvpnInspectRoute {
            profile,
            destination,
            json,
        } => {
            // Resolve the selector like the other verbs. In demo mode the
            // demo app has no route observation to consult (it refuses the
            // command as `unsupported`), so refuse it here as `demo_mode`
            // before sending, like the other profile verbs.
            let view = SnapshotView::from_value(snapshot_value(exchange, LONG_TIMEOUT)?)?;
            if view.demo {
                return Err(Failure::code("demo_mode"));
            }
            let id = select(&view.vpns, &profile)?;
            let reply = call(
                exchange,
                &inspect_ovpn_route_line(&id, &destination),
                LONG_TIMEOUT,
            )?;
            let first = reply.snapshot.ok_or_else(Failure::invalid_response)?;
            let diagnostic = poll_route_diagnostic(
                exchange,
                &id,
                &destination,
                first,
                ROUTE_POLL_TIMEOUT,
                ROUTE_POLL_INTERVAL,
            )?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&diagnostic).map_err(|_| Failure::invalid_response())?
                ));
            }
            let view: RouteDiagnosticView =
                serde_json::from_value(diagnostic).map_err(|_| Failure::invalid_response())?;
            Ok(format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                escape_field(&view.profile_id),
                escape_field(&view.destination),
                escape_field(&view.status),
                field_or_dash(view.interface.as_deref()),
                field_or_dash(view.coverage.as_deref()),
                field_or_dash(view.configuration.as_deref()),
            ))
        }
        #[cfg(not(target_os = "linux"))]
        Action::OvpnInspectRoute { .. } => Err(Failure::code("unsupported")),
        Action::OvpnInspect { file, json } => {
            // Read-only: no snapshot and no demo check. The Linux actor and
            // the macOS host both answer an inspect before the demo/broker
            // dispatch, so the demo app answers it too; where neither does,
            // the app's own code (today `unsupported`) passes through.
            let bytes = input_bytes(inputs, &file, MAX_OVPN_BYTES)?;
            if bytes.len() > MAX_OVPN_BYTES {
                return Err(Failure::code("too_large"));
            }
            let content = std::str::from_utf8(&bytes).map_err(|_| Failure::code("invalid_ovpn"))?;
            let line = inspect_ovpn_line(content);
            check_frame(&line)?;
            let reply = call(exchange, &line, SHORT_TIMEOUT)?;
            let ovpn = reply.ovpn.ok_or_else(Failure::invalid_response)?;
            if json {
                return Ok(format!(
                    "{}\n",
                    serde_json::to_string(&ovpn).map_err(|_| Failure::invalid_response())?
                ));
            }
            let view: OvpnView =
                serde_json::from_value(ovpn).map_err(|_| Failure::invalid_response())?;
            Ok(format!(
                "{}\t{}\t{}\n",
                escape_field(view.name.as_deref().unwrap_or_default()),
                escape_field(&view.gateway),
                view.port
            ))
        }
        Action::Quit { disconnect } => {
            // Quitting the demo app is allowed, so no snapshot/demo check.
            let first = call(exchange, &request_quit_line(None), LONG_TIMEOUT)?;
            match quit_outcome(&first)? {
                QuitOutcome::Exit => Ok(String::new()),
                QuitOutcome::Confirm(targets) if !disconnect => Err(Failure::QuitConfirmation {
                    code: "confirmation_required",
                    targets,
                }),
                QuitOutcome::Confirm(targets) => {
                    let ids: Vec<String> = targets.iter().map(|target| target.id.clone()).collect();
                    let second = call(exchange, &request_quit_line(Some(&ids)), LONG_TIMEOUT)?;
                    match quit_outcome(&second)? {
                        QuitOutcome::Exit => Ok(String::new()),
                        QuitOutcome::Confirm(targets) => Err(Failure::QuitConfirmation {
                            code: "confirmation_changed",
                            targets,
                        }),
                    }
                }
            }
        }
    }
}

/// The typed quit outcome of one reply, or a local failure when the reply
/// carries no quit mark at all.
fn quit_outcome(reply: &ReplyBody) -> Result<QuitOutcome, Failure> {
    let Some(quit) = &reply.quit else {
        return Err(Failure::invalid_response());
    };
    match quit.kind.as_str() {
        "exit" => Ok(QuitOutcome::Exit),
        "confirm" => Ok(QuitOutcome::Confirm(quit.targets.clone())),
        _ => Err(Failure::invalid_response()),
    }
}

enum QuitOutcome {
    Exit,
    Confirm(Vec<QuitTarget>),
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct QuitTarget {
    pub(crate) id: String,
    pub(crate) name: String,
}

fn snapshot_value(
    exchange: &Exchange<'_>,
    timeout: Duration,
) -> Result<serde_json::Value, Failure> {
    let reply = call(exchange, &get_snapshot_line(), timeout)?;
    reply.snapshot.ok_or_else(Failure::invalid_response)
}

fn call(exchange: &Exchange<'_>, line: &str, timeout: Duration) -> Result<ReplyBody, Failure> {
    check_frame(line)?;
    let raw = exchange(line, timeout).map_err(Failure::from_client)?;
    parse_reply(&raw)
}

#[derive(Default, Deserialize)]
struct ReplyBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    snapshot: Option<serde_json::Value>,
    #[serde(default)]
    ovpn: Option<serde_json::Value>,
    #[serde(default)]
    certificates: Option<serde_json::Value>,
    #[serde(default)]
    quit: Option<QuitReply>,
}

/// The secrets document `profile set-secrets` reads from stdin. `psk` may be
/// absent or empty (an SSL profile needs a password only); the broker
/// validates the pair against the profile kind.
#[derive(Deserialize)]
struct SecretsInput {
    password: Zeroizing<String>,
    #[serde(default)]
    psk: Zeroizing<String>,
}

/// One certificate as a `certificates list` text line reads it. Fields the
/// module did not report stay absent and print as `-`; `notBefore` is
/// accepted and ignored by the text form.
#[derive(Deserialize)]
struct CertView {
    id: String,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default, rename = "notAfter")]
    not_after: Option<String>,
}

/// The snapshot-carried answer to an `ovpn inspect-route` request. The enum
/// fields arrive already serialized in snake_case and print as received.
#[cfg(target_os = "linux")]
#[derive(Deserialize)]
struct RouteDiagnosticView {
    #[serde(rename = "profileId")]
    profile_id: String,
    destination: String,
    status: String,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    coverage: Option<String>,
    #[serde(default)]
    configuration: Option<String>,
}

/// The text form of an `ovpn inspect` reply.
#[derive(Deserialize)]
struct OvpnView {
    #[serde(default)]
    name: Option<String>,
    gateway: String,
    port: u16,
}

#[derive(Deserialize)]
struct QuitReply {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    targets: Vec<QuitTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyEnvelope {
    protocol: u32,
    #[serde(default)]
    reply: Option<ReplyBody>,
    #[serde(default)]
    error: Option<String>,
}

/// An error code comes back escaped: it is printed as the one stderr line of
/// whatever command asked, so no caller has to escape it again.
fn parse_reply(raw: &str) -> Result<ReplyBody, Failure> {
    let envelope: ReplyEnvelope =
        serde_json::from_str(raw).map_err(|_| Failure::invalid_response())?;
    if envelope.protocol != PROTOCOL {
        return Err(Failure::invalid_response());
    }
    if let Some(error) = envelope.error {
        return Err(Failure::Code(escape_field(&error)));
    }
    let reply = envelope.reply.ok_or_else(Failure::invalid_response)?;
    if let Some(error) = reply.error {
        // An `invalid_ovpn` answer carries the inspector's reason in
        // `detail` (malformed, no_remote, a forbidden directive, ...);
        // keep it so the verb diagnosing a file can print why. Every other
        // code keeps its bare form, as before.
        return Err(match (error.as_str(), &reply.detail) {
            ("invalid_ovpn", Some(detail)) if !detail.is_empty() => {
                Failure::Code(format!("invalid_ovpn: {}", escape_field(detail)))
            }
            _ => Failure::Code(escape_field(&error)),
        });
    }
    Ok(reply)
}

#[derive(Deserialize)]
struct SnapshotView {
    #[serde(default)]
    demo: bool,
    #[serde(default)]
    helper: Option<String>,
    #[serde(default, rename = "componentOperation")]
    component_operation: Option<String>,
    #[serde(default)]
    preferences: Option<crate::preferences::Preferences>,
    #[serde(default)]
    vpns: Vec<VpnEntry>,
}

#[derive(Deserialize)]
struct VpnEntry {
    /// Kept as received so `profile get` prints the app's own object.
    profile: serde_json::Value,
    state: String,
    /// Whether the app currently has this profile in a cleanup phase, as
    /// the snapshot's `cleaning` reports it; part of the set that blocks a
    /// helper removal (the UI's `componentBlocked`).
    #[serde(default)]
    cleaning: bool,
    /// Whether the app holds a password / PSK for this profile, as the
    /// snapshot's `hasPassword` / `hasPsk` report. Absent in older or
    /// fixture snapshots, where they read as not stored.
    #[serde(default, rename = "hasPassword")]
    has_password: bool,
    #[serde(default, rename = "hasPsk")]
    has_psk: bool,
    /// The number of the profile's current attempt. Kept as received, so an
    /// app without it still answers every command that does not wait.
    #[serde(default)]
    attempt: serde_json::Value,
    /// The app's note for the current state, kept as received.
    #[serde(default)]
    failure: serde_json::Value,
    /// Kept as received so `log --json` prints the app's own array; the text
    /// form parses it into [`LogEntryView`]s.
    #[serde(default)]
    log: serde_json::Value,
}

#[derive(Deserialize)]
struct LogEntryView {
    timestamp: u64,
    state: String,
    #[serde(default)]
    failure: Option<LogFailureView>,
    #[serde(default)]
    test: Option<LogTestView>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum LogTestView {
    Passed,
    NoResponse,
}

impl LogTestView {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::NoResponse => "no_response",
        }
    }
}

#[derive(Deserialize)]
struct LogFailureView {
    step: String,
    code: String,
}

#[derive(Deserialize)]
struct ProfileSummary {
    id: String,
    name: String,
    kind: String,
}

impl SnapshotView {
    fn from_value(value: serde_json::Value) -> Result<Self, Failure> {
        serde_json::from_value(value).map_err(|_| Failure::invalid_response())
    }
}

impl VpnEntry {
    fn summary(&self) -> Result<ProfileSummary, Failure> {
        serde_json::from_value(self.profile.clone()).map_err(|_| Failure::invalid_response())
    }
}

/// An exact id wins; otherwise one exact (case-sensitive) name must match.
fn select(vpns: &[VpnEntry], selector: &str) -> Result<String, Failure> {
    for vpn in vpns {
        if vpn.summary()?.id == selector {
            return Ok(selector.to_owned());
        }
    }
    let mut matched = None;
    for vpn in vpns {
        let summary = vpn.summary()?;
        if summary.name == selector {
            if matched.is_some() {
                return Err(Failure::code("ambiguous_profile"));
            }
            matched = Some(summary.id);
        }
    }
    matched.ok_or_else(|| Failure::code("not_found"))
}

fn find_vpn<'a>(view: &'a SnapshotView, id: &str) -> Result<&'a VpnEntry, Failure> {
    for vpn in &view.vpns {
        if vpn.summary()?.id == id {
            return Ok(vpn);
        }
    }
    Err(Failure::invalid_response())
}

/// One text field, escaped so a tab, newline or other control character
/// in a reported value cannot break the one-line-per-record text form:
/// tab, newline and carriage return print as `\t`, `\n` and `\r`, any
/// other control character as `\u00XX`.
fn escape_field(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\t' => escaped.push_str("\\t"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            character if character.is_control() => {
                escaped.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => escaped.push(character),
        }
    }
    escaped
}

/// The helper text line from a snapshot view: `<helper>` plus the
/// component operation when one is in flight. A snapshot without a
/// helper cannot answer a helper verb.
fn helper_text(view: &SnapshotView) -> Result<String, Failure> {
    let helper = view
        .helper
        .as_deref()
        .filter(|helper| !helper.is_empty())
        .ok_or_else(Failure::invalid_response)?;
    match view
        .component_operation
        .as_deref()
        .filter(|operation| !operation.is_empty())
    {
        Some(operation) => Ok(format!(
            "{}\t{}\n",
            escape_field(helper),
            escape_field(operation)
        )),
        None => Ok(format!("{}\n", escape_field(helper))),
    }
}

/// The dismiss identity of one profile as the panel builds it
/// (`ui/src/App.tsx`): its state, its log length and the last log entry's
/// timestamp (or none for an empty log).
fn notice_identity(vpn: &VpnEntry) -> Result<(String, u32, Option<u64>), Failure> {
    let entries: Vec<LogEntryView> =
        serde_json::from_value(vpn.log.clone()).map_err(|_| Failure::invalid_response())?;
    let log_len = u32::try_from(entries.len()).map_err(|_| Failure::invalid_response())?;
    let last_timestamp = entries.last().map(|entry| entry.timestamp);
    Ok((vpn.state.clone(), log_len, last_timestamp))
}

/// The states whose notice can be closed, mirrored from the host's
/// `dismissed::is_dismissible` contract (the ctl client is portable code
/// and does not link the host module): a dismiss in any other state
/// records nothing, so it cannot report success.
fn is_dismissible_state(state: &str) -> bool {
    matches!(
        state,
        "dropped" | "credentials_rejected" | "gateway_timeout" | "missing_program"
    )
}

/// Whether any profile is in the set the UI's `componentBlocked`
/// (`ui/src/useAppState.ts`) refuses a component change for: an active
/// state, disconnecting, or a cleanup phase. Removing the helper while
/// one of these holds would drop tunnels, so on macOS `helper remove`
/// refuses it client-side with `component_busy` before sending anything;
/// on Linux the set is evaluated but not enforced (the app answers
/// `unsupported` to the forwarded request).
fn component_blocked(view: &SnapshotView) -> bool {
    view.vpns.iter().any(|vpn| {
        vpn.cleaning
            || matches!(
                vpn.state.as_str(),
                "connecting"
                    | "awaiting_approval"
                    | "verifying"
                    | "connected"
                    | "unresponsive"
                    | "reconnecting"
                    | "disconnecting"
            )
    })
}

/// A VPN left resources the app could not confirm as removed. Removing the
/// component would leave them without a recoverer, so on macOS `helper
/// remove` refuses it client-side with `component_cleanup_unconfirmed`
/// (exit 6) before sending anything; on Linux the state is evaluated but
/// not enforced, like `component_blocked`.
fn component_cleanup_unconfirmed(view: &SnapshotView) -> bool {
    view.vpns
        .iter()
        .any(|vpn| vpn.state.as_str() == "cleanup_unconfirmed")
}

/// An absent optional field prints as `-`; a present one prints escaped.
fn field_or_dash(value: Option<&str>) -> String {
    value.map_or_else(|| "-".to_owned(), escape_field)
}

/// Re-reads the snapshot until its route diagnostic answers this request:
/// the diagnostic whose `profile_id` and `destination` both match and
/// whose status is no longer `pending`. `first` is the snapshot the
/// `inspect_ovpn_route` reply already carried, checked before any poll.
/// A diagnostic for another profile or destination (the UI asked something
/// else meanwhile) is not an answer and never stops the poll; when the
/// bound passes first, the failure is `timeout`.
#[cfg(target_os = "linux")]
fn poll_route_diagnostic(
    exchange: &Exchange<'_>,
    profile_id: &str,
    destination: &str,
    first: serde_json::Value,
    timeout: Duration,
    interval: Duration,
) -> Result<serde_json::Value, Failure> {
    let deadline = Instant::now() + timeout;
    let mut snapshot = first;
    loop {
        if let Some(diagnostic) = snapshot.get("ovpnRouteDiagnostic")
            && !diagnostic.is_null()
        {
            let view: RouteDiagnosticView = serde_json::from_value(diagnostic.clone())
                .map_err(|_| Failure::invalid_response())?;
            if view.profile_id == profile_id
                && view.destination == destination
                && view.status != "pending"
            {
                return Ok(diagnostic.clone());
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::code("timeout"));
        }
        std::thread::sleep(interval.min(remaining));
        // No read when nothing remains, and no read may run past the
        // bound: the exchange gets only what is left of it, so a stalled
        // snapshot read ends at the deadline as `timeout` (exit 1), not
        // as a transport error after a full fresh read timeout.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::code("timeout"));
        }
        snapshot = match snapshot_value(exchange, SHORT_TIMEOUT.min(remaining)) {
            Ok(snapshot) => snapshot,
            Err(_) if Instant::now() >= deadline => {
                return Err(Failure::code("timeout"));
            }
            Err(failure) => return Err(failure),
        };
    }
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn format_prefs(preferences: &crate::preferences::Preferences) -> String {
    format!(
        "interval\t{}\nnotify\t{}\nreconnect\t{}\nstartup\t{}\n",
        preferences.interval.seconds(),
        on_off(preferences.notify),
        on_off(preferences.reconnect),
        on_off(preferences.startup),
    )
}

/// A log timestamp (epoch seconds) as a local ISO-8601 instant.
fn format_log_timestamp(timestamp: u64) -> Option<String> {
    let seconds = libc::time_t::try_from(timestamp).ok()?;
    // SAFETY: `localtime_r` writes only the initialized stack-owned `tm` and
    // reads the process timezone (set from `TZ` before this process starts).
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&seconds, &mut tm).is_null() {
            return None;
        }
        Some(format_iso8601(
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            tm.tm_gmtoff,
        ))
    }
}

fn format_iso8601(
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    offset_seconds: i64,
) -> String {
    let sign = if offset_seconds < 0 { '-' } else { '+' };
    let offset = offset_seconds.unsigned_abs();
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{sign}{:02}:{:02}",
        offset / 3600,
        (offset % 3600) / 60,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const PROFILE_ALPHA: &str = r#"{"id":"fixture-a","name":"Alpha","kind":"ipsec"}"#;
    /// A whole valid `Profile`: `set-networks` round-trips it through the model.
    const FULL_PROFILE: &str = r#"{"id":"fixture-a","name":"Alpha","kind":"ipsec","gateway":"vpn.example.com","username":"alice","networks":["10.0.0.0/8"],"port":443,"certificate":"","probeHost":"probe.example.com","probePort":443,"probeMethod":"ping_tcp"}"#;
    const PROFILE_BETA: &str = r#"{"id":"fixture-b","name":"Beta","kind":"ovpn"}"#;

    fn snapshot(vpns: &str, demo: bool) -> String {
        format!(
            r#"{{"protocol":1,"reply":{{"id":"ctl-test","snapshot":{{"version":"test","demo":{demo},"helper":"idle","preferences":{{"interval":10,"notify":true,"reconnect":false,"startup":false}},"vpns":[{vpns}]}}}}}}"#
        )
    }

    fn vpn(profile: &str, state: &str) -> String {
        format!(r#"{{"profile":{profile},"state":"{state}"}}"#)
    }

    fn vpn_with_secrets(profile: &str, state: &str, has_password: bool, has_psk: bool) -> String {
        format!(
            r#"{{"profile":{profile},"state":"{state}","hasPassword":{has_password},"hasPsk":{has_psk}}}"#
        )
    }

    /// The snapshot after the app stored a password for Alpha.
    fn stored_snapshot() -> String {
        snapshot(
            &format!(
                "{}, {}",
                vpn_with_secrets(PROFILE_ALPHA, "off", true, false),
                vpn(PROFILE_BETA, "connected")
            ),
            false,
        )
    }

    fn fixture_snapshot() -> String {
        snapshot(
            &format!(
                "{},{}",
                vpn(PROFILE_ALPHA, "off"),
                vpn(PROFILE_BETA, "connected")
            ),
            false,
        )
    }

    fn demo_snapshot() -> String {
        snapshot(&vpn(PROFILE_ALPHA, "connected"), true)
    }

    fn state_reply(id: &str, state: &str) -> String {
        format!(
            r#"{{"protocol":1,"reply":{{"id":"ctl-test","snapshot":{{"version":"test","demo":false,"vpns":[{}]}}}}}}"#,
            vpn(
                &format!(r#"{{"id":"{id}","name":"Alpha","kind":"ipsec"}}"#),
                state
            )
        )
    }

    /// A scripted exchange: one queued reply line per call, recording every
    /// request line the action sends.
    struct Scripted {
        lines: Mutex<Vec<String>>,
        replies: Mutex<std::vec::IntoIter<Reply>>,
    }

    impl Scripted {
        fn new(replies: Vec<Reply>) -> Self {
            Self {
                lines: Mutex::new(Vec::new()),
                replies: Mutex::new(replies.into_iter()),
            }
        }

        fn run(&self, action: Action) -> Result<String, Failure> {
            let inputs = Inputs::real();
            self.run_with(action, &inputs)
        }

        fn run_with(&self, action: Action, inputs: &Inputs<'_>) -> Result<String, Failure> {
            execute_with(
                action,
                &|line: &str, _timeout: Duration| {
                    self.lines.lock().unwrap().push(line.to_owned());
                    self.replies
                        .lock()
                        .unwrap()
                        .next()
                        .expect("the action asked for more replies than the fixture queued")
                },
                inputs,
            )
        }

        fn lines(&self) -> Vec<String> {
            self.lines.lock().unwrap().clone()
        }
    }

    fn request_command(line: &str) -> serde_json::Value {
        let envelope: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(envelope["protocol"], 1);
        let id = envelope["request"]["id"].as_str().unwrap();
        assert!(id.starts_with("ctl-"), "{id}");
        assert!(id.len() <= 64, "{id}");
        assert!(
            id.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "{id}"
        );
        assert!(envelope["request"].get("locale").is_none(), "{line}");
        envelope["request"]["command"].clone()
    }

    #[test]
    fn invocation_parses_every_subcommand_and_rejects_usage_errors() {
        let parse = |args: &[&str]| {
            Invocation::parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        assert!(matches!(
            parse(&["status"]).unwrap().action,
            Action::Status { json: false }
        ));
        assert!(matches!(
            parse(&["status", "--json"]).unwrap().action,
            Action::Status { json: true }
        ));
        let Action::Connect { profile, .. } = parse(&["connect", "Alpha"]).unwrap().action else {
            panic!("expected connect");
        };
        assert_eq!(profile, "Alpha");
        let Action::Disconnect { profile, .. } =
            parse(&["disconnect", "fixture-a"]).unwrap().action
        else {
            panic!("expected disconnect");
        };
        assert_eq!(profile, "fixture-a");
        let Action::ProfileGet { profile } = parse(&["profile", "get", "Alpha"]).unwrap().action
        else {
            panic!("expected profile get");
        };
        assert_eq!(profile, "Alpha");
        let Action::ProfileSetNetworks { profile, networks } =
            parse(&["profile", "set-networks", "Alpha", "10.0.0.0/8"])
                .unwrap()
                .action
        else {
            panic!("expected profile set-networks");
        };
        assert_eq!(profile, "Alpha");
        assert_eq!(networks, ["10.0.0.0/8"]);
        let Action::ProfileSetNetworks { networks, .. } =
            parse(&["profile", "set-networks", "Alpha"]).unwrap().action
        else {
            panic!("expected profile set-networks");
        };
        assert!(networks.is_empty());
        assert!(matches!(
            parse(&["quit"]).unwrap().action,
            Action::Quit { disconnect: false }
        ));
        assert!(matches!(
            parse(&["quit", "--disconnect"]).unwrap().action,
            Action::Quit { disconnect: true }
        ));
        for args in [
            &[][..],
            &["bogus"][..],
            &["status", "--json", "extra"][..],
            &["status", "--verbose"][..],
            &["connect"][..],
            &["connect", ""][..],
            &["connect", "Alpha", "Beta"][..],
            &["disconnect"][..],
            &["profile"][..],
            &["profile", "bogus", "Alpha"][..],
            &["profile", "get"][..],
            &["profile", "get", "Alpha", "Beta"][..],
            &["profile", "set-networks"][..],
            &["quit", "extra"][..],
            &["quit", "--bogus"][..],
            &["quit", "--disconnect", "extra"][..],
            &["quit", "--disconnect", "--disconnect"][..],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn invocation_parses_the_new_verbs_and_rejects_their_usage_errors() {
        let parse = |args: &[&str]| {
            Invocation::parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        assert!(matches!(
            parse(&["disconnect-all"]).unwrap().action,
            Action::DisconnectAll { json: false }
        ));
        assert!(matches!(
            parse(&["disconnect-all", "--json"]).unwrap().action,
            Action::DisconnectAll { json: true }
        ));
        let Action::Reconnect { profile, .. } = parse(&["reconnect", "Beta"]).unwrap().action
        else {
            panic!("expected reconnect");
        };
        assert_eq!(profile, "Beta");
        let Action::Probe { profile, .. } = parse(&["probe", "fixture-a"]).unwrap().action else {
            panic!("expected probe");
        };
        assert_eq!(profile, "fixture-a");
        let Action::ProfileRemove { profile } =
            parse(&["profile", "remove", "Alpha"]).unwrap().action
        else {
            panic!("expected profile remove");
        };
        assert_eq!(profile, "Alpha");
        assert!(matches!(
            parse(&["log", "Alpha"]).unwrap().action,
            Action::Log { json: false, .. }
        ));
        assert!(matches!(
            parse(&["log", "Alpha", "--json"]).unwrap().action,
            Action::Log { json: true, .. }
        ));
        assert!(matches!(
            parse(&["prefs", "get"]).unwrap().action,
            Action::PrefsGet { json: false }
        ));
        assert!(matches!(
            parse(&["prefs", "get", "--json"]).unwrap().action,
            Action::PrefsGet { json: true }
        ));
        let Action::PrefsSet { patch } = parse(&[
            "prefs", "set", "interval", "60", "notify", "off", "startup", "on",
        ])
        .unwrap()
        .action
        else {
            panic!("expected prefs set");
        };
        assert_eq!(
            patch,
            PrefsPatch {
                interval: Some(60),
                notify: Some(false),
                reconnect: None,
                startup: Some(true),
            }
        );
        for args in [
            &["disconnect-all", "extra"][..],
            &["disconnect-all", "--bogus"][..],
            &["disconnect-all", "--json", "--json"][..],
            &["reconnect"][..],
            &["reconnect", "Alpha", "Beta"][..],
            &["probe"][..],
            &["probe", "Alpha", "--active"][..],
            &["profile", "remove"][..],
            &["profile", "remove", "Alpha", "Beta"][..],
            &["log"][..],
            &["log", ""][..],
            &["log", "Alpha", "--bogus"][..],
            &["log", "Alpha", "--json", "extra"][..],
            &["log", "--json", "Alpha"][..],
            &["prefs"][..],
            &["prefs", "bogus"][..],
            &["prefs", "get", "extra"][..],
            &["prefs", "get", "--bogus"][..],
            &["prefs", "set"][..],
            &["prefs", "set", "interval"][..],
            &["prefs", "set", "interval", "60", "notify"][..],
            &["prefs", "set", "bogus", "on"][..],
            &["prefs", "set", "interval", "15"][..],
            &["prefs", "set", "interval", "fast"][..],
            &["prefs", "set", "notify", "yes"][..],
            &["prefs", "set", "notify", "on", "notify", "off"][..],
            &["prefs", "set", "interval", "30", "interval", "60"][..],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn disconnect_all_prints_one_state_line_per_profile_from_the_reply() {
        let reply = snapshot(
            &format!(
                "{}, {}",
                vpn(PROFILE_ALPHA, "disconnecting"),
                vpn(PROFILE_BETA, "off")
            ),
            false,
        );
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(reply)]);
        let output = script.run(Action::DisconnectAll { json: false }).unwrap();
        assert_eq!(output, "fixture-a\tdisconnecting\nfixture-b\toff\n");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "disconnect_all"})
        );
    }

    #[test]
    fn disconnect_all_json_prints_the_reply_snapshot() {
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(fixture_snapshot())]);
        let output = script.run(Action::DisconnectAll { json: true }).unwrap();
        assert_eq!(output.lines().count(), 1);
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(printed["vpns"][0]["profile"]["id"], "fixture-a");
        assert_eq!(printed["vpns"][1]["state"], "connected");
    }

    #[test]
    fn reconnect_and_probe_send_the_resolved_id_and_print_the_state() {
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(state_reply("fixture-b", "connecting")),
        ]);
        let output = script
            .run(Action::Reconnect {
                profile: "Beta".to_owned(),
                options: AttemptOptions::default(),
            })
            .unwrap();
        assert_eq!(output, "fixture-b\tconnecting\n");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "reconnect", "id": "fixture-b"})
        );
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(state_reply("fixture-a", "connected")),
        ]);
        let output = script
            .run(Action::Probe {
                profile: "Alpha".to_owned(),
                json: false,
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tconnected\n");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "probe", "id": "fixture-a"})
        );
    }

    #[test]
    fn profile_remove_prints_removed_after_the_reply() {
        // The reply snapshot no longer carries the removed profile.
        let after = snapshot(&vpn(PROFILE_BETA, "off"), false);
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(after)]);
        let output = script
            .run(Action::ProfileRemove {
                profile: "Alpha".to_owned(),
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tremoved\n");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "remove_profile", "id": "fixture-a"})
        );
    }

    #[test]
    fn log_prints_timestamp_state_and_failure_step_code() {
        let entry_vpn = r#"{"profile":{"id":"fixture-a","name":"Alpha","kind":"ipsec"},"state":"off","log":[{"timestamp":0,"state":"off"},{"timestamp":1700000000,"state":"failed","failure":{"code":"backend_failure","step":"routes"}}]}"#;
        let script = Scripted::new(vec![Ok(snapshot(entry_vpn, false))]);
        let output = script
            .run(Action::Log {
                profile: "Alpha".to_owned(),
                json: false,
            })
            .unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2, "{output}");
        let first: Vec<&str> = lines[0].split('\t').collect();
        assert_eq!(first.len(), 2, "{output}");
        assert_eq!(first[1], "off");
        // ISO-8601 with a numeric local offset: 25 chars, `T` separator.
        assert_eq!(first[0].len(), 25, "{}", first[0]);
        assert_eq!(first[0].chars().nth(10), Some('T'));
        let second: Vec<&str> = lines[1].split('\t').collect();
        assert_eq!(second.len(), 3, "{output}");
        assert_eq!(second[1], "failed");
        assert_eq!(second[2], "routes:backend_failure");
    }

    #[test]
    fn log_prints_fortinet_login_interrupted_verbatim() {
        let entry_vpn = r#"{"profile":{"id":"fixture-a","name":"Alpha","kind":"ssl"},"state":"dropped","log":[{"timestamp":1700000000,"state":"dropped","failure":{"code":"fortinet_login_interrupted","step":"tunnel"}}]}"#;
        let script = Scripted::new(vec![Ok(snapshot(entry_vpn, false))]);
        let output = script
            .run(Action::Log {
                profile: "Alpha".to_owned(),
                json: false,
            })
            .unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 1, "{output}");
        let fields: Vec<&str> = lines[0].split('\t').collect();
        assert_eq!(fields[1], "dropped");
        assert_eq!(fields[2], "tunnel:fortinet_login_interrupted");
    }

    #[test]
    fn log_prints_test_results_in_the_third_column() {
        let entry_vpn = r#"{"profile":{"id":"fixture-a","name":"Alpha","kind":"ipsec"},"state":"connected","log":[{"timestamp":1700000000,"state":"connected","test":"passed"},{"timestamp":1700000060,"state":"connected","test":"no_response"}]}"#;
        let script = Scripted::new(vec![Ok(snapshot(entry_vpn, false))]);
        let output = script
            .run(Action::Log {
                profile: "Alpha".to_owned(),
                json: false,
            })
            .unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2, "{output}");
        for (line, expected) in lines.iter().zip(["test:passed", "test:no_response"]) {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 3, "{output}");
            assert_eq!(fields[1], "connected");
            assert_eq!(fields[2], expected);
        }
    }

    #[test]
    fn log_json_prints_the_raw_log_array() {
        let raw_log = r#"[{"timestamp":0,"state":"off"},{"timestamp":1700000000,"state":"failed","failure":{"code":"backend_failure","step":"routes"}}]"#;
        let entry_vpn = format!(r#"{{"profile":{PROFILE_ALPHA},"state":"off","log":{raw_log}}}"#);
        let script = Scripted::new(vec![Ok(snapshot(&entry_vpn, false))]);
        let output = script
            .run(Action::Log {
                profile: "Alpha".to_owned(),
                json: true,
            })
            .unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(
            printed,
            serde_json::from_str::<serde_json::Value>(raw_log).unwrap()
        );
    }

    #[test]
    fn log_timestamp_formats_the_local_offset() {
        assert_eq!(
            format_iso8601(2026, 12, 11, 10, 50, 37, -3 * 3600),
            "2026-12-11T10:50:37-03:00"
        );
        assert_eq!(
            format_iso8601(2026, 1, 2, 3, 4, 5, 0),
            "2026-01-02T03:04:05+00:00"
        );
        assert_eq!(
            format_iso8601(2026, 1, 2, 3, 4, 5, 5 * 3600 + 30 * 60),
            "2026-01-02T03:04:05+05:30"
        );
    }

    fn prefs_snapshot(preferences: &str) -> String {
        format!(
            r#"{{"protocol":1,"reply":{{"id":"ctl-test","snapshot":{{"version":"test","demo":false,"preferences":{preferences},"vpns":[]}}}}}}"#
        )
    }

    #[test]
    fn prefs_get_prints_the_four_fields_and_json_the_document() {
        let prefs = r#"{"interval":30,"notify":false,"reconnect":true,"startup":true}"#;
        let script = Scripted::new(vec![Ok(prefs_snapshot(prefs))]);
        let output = script.run(Action::PrefsGet { json: false }).unwrap();
        assert_eq!(
            output,
            "interval\t30\nnotify\toff\nreconnect\ton\nstartup\ton\n"
        );
        let script = Scripted::new(vec![Ok(prefs_snapshot(prefs))]);
        let output = script.run(Action::PrefsGet { json: true }).unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({"interval": 30, "notify": false, "reconnect": true, "startup": true})
        );
        assert_eq!(
            request_command(&script.lines()[0]),
            serde_json::json!({"type": "get_snapshot"})
        );
    }

    #[test]
    fn prefs_set_sends_the_full_document_with_only_the_named_keys_changed() {
        let base = r#"{"interval":30,"notify":false,"reconnect":true,"startup":false}"#;
        let applied = r#"{"interval":60,"notify":true,"reconnect":true,"startup":false}"#;
        let script = Scripted::new(vec![Ok(prefs_snapshot(base)), Ok(prefs_snapshot(applied))]);
        let output = script
            .run(Action::PrefsSet {
                patch: PrefsPatch {
                    interval: Some(60),
                    notify: Some(true),
                    reconnect: None,
                    startup: None,
                },
            })
            .unwrap();
        assert_eq!(
            output,
            "interval\t60\nnotify\ton\nreconnect\ton\nstartup\toff\n"
        );
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({
                "type": "set_preferences",
                "preferences": {"interval": 60, "notify": true, "reconnect": true, "startup": false},
            })
        );
    }

    #[test]
    fn read_verbs_mark_demo_data_in_their_text_output() {
        let prefs = r#"{"interval":30,"notify":false,"reconnect":true,"startup":false}"#;
        let demo = format!(
            r#"{{"protocol":1,"reply":{{"id":"ctl-test","snapshot":{{"version":"test","demo":true,"preferences":{prefs},"vpns":[]}}}}}}"#
        );
        let output = Scripted::new(vec![Ok(demo.clone())])
            .run(Action::PrefsGet { json: false })
            .unwrap();
        assert!(output.starts_with("demo mode\ninterval\t30\n"), "{output}");
        let real = Scripted::new(vec![Ok(prefs_snapshot(prefs))])
            .run(Action::PrefsGet { json: false })
            .unwrap();
        assert!(!real.contains("demo mode"), "{real}");
    }

    #[test]
    fn prefs_set_keeps_an_unchanged_interval_and_startup() {
        let base = r#"{"interval":60,"notify":true,"reconnect":false,"startup":true}"#;
        let applied = r#"{"interval":60,"notify":false,"reconnect":false,"startup":true}"#;
        let script = Scripted::new(vec![Ok(prefs_snapshot(base)), Ok(prefs_snapshot(applied))]);
        script
            .run(Action::PrefsSet {
                patch: PrefsPatch {
                    notify: Some(false),
                    ..PrefsPatch::default()
                },
            })
            .unwrap();
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({
                "type": "set_preferences",
                "preferences": {"interval": 60, "notify": false, "reconnect": false, "startup": true},
            })
        );
    }

    #[test]
    fn prefs_set_reports_startup_failure_codes_verbatim() {
        for code in ["startup_requires_approval", "startup_unavailable"] {
            let base = r#"{"interval":10,"notify":true,"reconnect":false,"startup":false}"#;
            let error_reply =
                format!(r#"{{"protocol":1,"reply":{{"id":"ctl-test","error":"{code}"}}}}"#);
            let script = Scripted::new(vec![Ok(prefs_snapshot(base)), Ok(error_reply)]);
            let failure = script
                .run(Action::PrefsSet {
                    patch: PrefsPatch {
                        startup: Some(true),
                        ..PrefsPatch::default()
                    },
                })
                .unwrap_err();
            assert_eq!(exit_code(&failure), 1);
            assert_eq!(failure.message(), code);
        }
    }

    #[test]
    fn request_lines_carry_the_bridge_command_without_a_locale() {
        assert_eq!(
            request_command(&get_snapshot_line()),
            serde_json::json!({"type": "get_snapshot"})
        );
        assert_eq!(
            request_command(&connect_line("fixture-a")),
            serde_json::json!({"type": "connect", "id": "fixture-a"})
        );
        assert_eq!(
            request_command(&disconnect_line("fixture-b")),
            serde_json::json!({"type": "disconnect", "id": "fixture-b"})
        );
        assert_eq!(
            request_command(&disconnect_all_line()),
            serde_json::json!({"type": "disconnect_all"})
        );
        assert_eq!(
            request_command(&reconnect_line("fixture-a")),
            serde_json::json!({"type": "reconnect", "id": "fixture-a"})
        );
        assert_eq!(
            request_command(&probe_line("fixture-a")),
            serde_json::json!({"type": "probe", "id": "fixture-a"})
        );
        assert_eq!(
            request_command(&remove_profile_line("fixture-a")),
            serde_json::json!({"type": "remove_profile", "id": "fixture-a"})
        );
        let preferences = serde_json::json!({
            "interval": 30, "notify": false, "reconnect": true, "startup": false
        });
        assert_eq!(
            request_command(&set_preferences_line(&preferences)),
            serde_json::json!({"type": "set_preferences", "preferences": preferences})
        );
        let profile = serde_json::json!({"id": "fixture-a", "name": "Alpha"});
        assert_eq!(
            request_command(&save_profile_line(&profile)),
            serde_json::json!({"type": "save_profile", "profile": profile})
        );
        // The unconfirmed quit carries no `confirmed_ids` field at all; the
        // confirmed step carries exactly the ids it was given.
        assert_eq!(
            request_command(&request_quit_line(None)),
            serde_json::json!({"type": "request_quit"})
        );
        assert_eq!(
            request_command(&request_quit_line(Some(&[
                "one".to_owned(),
                "two".to_owned()
            ]))),
            serde_json::json!({"type": "request_quit", "confirmed_ids": ["one", "two"]})
        );
        // Each request gets its own id.
        let first = request_command(&get_snapshot_line());
        let second = request_command(&get_snapshot_line());
        assert_eq!(first, second);
    }

    #[test]
    fn request_ids_are_distinct() {
        let id = |line: &str| -> String {
            let envelope: serde_json::Value = serde_json::from_str(line).unwrap();
            envelope["request"]["id"].as_str().unwrap().to_owned()
        };
        let first = id(&get_snapshot_line());
        let second = id(&get_snapshot_line());
        assert_ne!(first, second);
    }

    #[test]
    fn status_prints_demo_mode_first_and_one_line_per_profile() {
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let output = script.run(Action::Status { json: false }).unwrap();
        assert_eq!(output, "demo mode\nfixture-a\tAlpha\tipsec\tconnected\n");

        let script = Scripted::new(vec![Ok(fixture_snapshot())]);
        let output = script.run(Action::Status { json: false }).unwrap();
        assert_eq!(
            output,
            "fixture-a\tAlpha\tipsec\toff\nfixture-b\tBeta\tovpn\tconnected\n"
        );
    }

    #[test]
    fn status_json_prints_the_snapshot_on_one_line() {
        let script = Scripted::new(vec![Ok(fixture_snapshot())]);
        let output = script.run(Action::Status { json: true }).unwrap();
        assert_eq!(output.lines().count(), 1);
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({
                "version": "test",
                "demo": false,
                "helper": "idle",
                "preferences": {"interval": 10, "notify": true, "reconnect": false, "startup": false},
                "vpns": [
                    {"profile": {"id": "fixture-a", "name": "Alpha", "kind": "ipsec"}, "state": "off", "session": {"connectedSince": null, "connectedSeconds": null, "lastDrop": null, "needsPerson": null}},
                    {"profile": {"id": "fixture-b", "name": "Beta", "kind": "ovpn"}, "state": "connected", "session": {"connectedSince": null, "connectedSeconds": null, "lastDrop": null, "needsPerson": null}},
                ],
            })
        );
    }

    #[test]
    fn connect_resolves_a_unique_name_before_sending_the_command() {
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(state_reply("fixture-b", "connecting")),
        ]);
        let output = script
            .run(Action::Connect {
                profile: "Beta".to_owned(),
                options: AttemptOptions::default(),
            })
            .unwrap();
        assert_eq!(output, "fixture-b\tconnecting\n");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "get_snapshot"})
        );
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "connect", "id": "fixture-b"})
        );
    }

    #[test]
    fn disconnect_sends_the_resolved_id_and_prints_the_state() {
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(state_reply("fixture-a", "disconnecting")),
        ]);
        let output = script
            .run(Action::Disconnect {
                profile: "fixture-a".to_owned(),
                json: false,
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tdisconnecting\n");
        let lines = script.lines();
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "disconnect", "id": "fixture-a"})
        );
    }

    #[test]
    fn mutating_subcommands_refuse_demo_mode_before_sending_anything() {
        for action in [
            Action::Connect {
                profile: "Alpha".to_owned(),
                options: AttemptOptions::default(),
            },
            Action::Disconnect {
                profile: "Alpha".to_owned(),
                json: false,
            },
            Action::ProfileSetNetworks {
                profile: "Alpha".to_owned(),
                networks: vec!["192.0.2.0/24".to_owned()],
            },
            Action::DisconnectAll { json: false },
            Action::Reconnect {
                profile: "Alpha".to_owned(),
                options: AttemptOptions::default(),
            },
            Action::Probe {
                profile: "Alpha".to_owned(),
                json: false,
            },
            Action::ProfileRemove {
                profile: "Alpha".to_owned(),
            },
            Action::PrefsSet {
                patch: PrefsPatch {
                    interval: Some(30),
                    ..PrefsPatch::default()
                },
            },
        ] {
            let script = Scripted::new(vec![Ok(demo_snapshot())]);
            let failure = script.run(action).unwrap_err();
            assert!(
                matches!(&failure, Failure::Code(code) if code == "demo_mode"),
                "{failure:?}"
            );
            // Only the snapshot that revealed demo mode was sent.
            assert_eq!(script.lines().len(), 1);
        }
    }

    #[test]
    fn profile_get_prints_the_profile_as_received() {
        let script = Scripted::new(vec![Ok(fixture_snapshot())]);
        let output = script
            .run(Action::ProfileGet {
                profile: "Alpha".to_owned(),
            })
            .unwrap();
        let printed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({"id": "fixture-a", "name": "Alpha", "kind": "ipsec"})
        );
        assert!(output.contains("\n  "), "pretty JSON expected: {output}");
    }

    #[test]
    fn set_networks_sends_the_whole_profile_and_prints_the_read_back() {
        let before = snapshot(&vpn(FULL_PROFILE, "off"), false);
        let read_back = FULL_PROFILE.replace(
            r#""networks":["10.0.0.0/8"]"#,
            r#""networks":["192.0.2.0/24","198.51.100.0/24"]"#,
        );
        let after = snapshot(&vpn(&read_back, "off"), false);
        let script = Scripted::new(vec![Ok(before), Ok(after)]);
        let output = script
            .run(Action::ProfileSetNetworks {
                profile: "Alpha".to_owned(),
                networks: vec!["192.0.2.0/24".to_owned(), "198.51.100.0/24".to_owned()],
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tnetworks=192.0.2.0/24,198.51.100.0/24\n");
        let lines = script.lines();
        let command = request_command(&lines[1]);
        assert_eq!(command["type"], "save_profile");
        assert!(command.get("ovpn_config").is_none(), "{command}");
        assert_eq!(
            command["profile"]["networks"],
            serde_json::json!(["192.0.2.0/24", "198.51.100.0/24"])
        );
        assert_eq!(command["profile"]["id"], "fixture-a");
        assert_eq!(command["profile"]["gateway"], "vpn.example.com");
        assert_eq!(command["profile"]["probeHost"], "probe.example.com");
    }

    #[test]
    fn set_networks_with_no_cidr_sends_an_empty_list_and_prints_it() {
        let before = snapshot(&vpn(FULL_PROFILE, "off"), false);
        let cleared = FULL_PROFILE.replace(r#""networks":["10.0.0.0/8"]"#, r#""networks":[]"#);
        let after = snapshot(&vpn(&cleared, "off"), false);
        let script = Scripted::new(vec![Ok(before), Ok(after)]);
        let output = script
            .run(Action::ProfileSetNetworks {
                profile: "fixture-a".to_owned(),
                networks: Vec::new(),
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tnetworks=\n");
        let lines = script.lines();
        let command = request_command(&lines[1]);
        assert_eq!(command["type"], "save_profile");
        assert_eq!(command["profile"]["networks"], serde_json::json!([]));
    }

    fn quit_reply(quit: &str) -> String {
        format!(r#"{{"protocol":1,"reply":{{"id":"ctl-test","quit":{quit}}}}}"#)
    }

    const CONFIRM_TWO: &str = r#"{"type":"confirm","targets":[{"id":"fixture-a","name":"Alpha"},{"id":"fixture-b","name":"Beta"}]}"#;

    #[test]
    fn quit_without_connections_exits_zero_and_sends_no_confirmed_ids() {
        let script = Scripted::new(vec![Ok(quit_reply(r#"{"type":"exit"}"#))]);
        let output = script.run(Action::Quit { disconnect: false }).unwrap();
        assert_eq!(output, "");
        let lines = script.lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "request_quit"})
        );
    }

    #[test]
    fn quit_with_connections_refuses_and_lists_the_targets() {
        let script = Scripted::new(vec![Ok(quit_reply(CONFIRM_TWO))]);
        let failure = script.run(Action::Quit { disconnect: false }).unwrap_err();
        assert_eq!(exit_code(&failure), 1);
        assert_eq!(
            failure.message(),
            "confirmation_required\nfixture-a\tAlpha\nfixture-b\tBeta"
        );
        // Nothing else was sent: no disconnect, no confirmation.
        assert_eq!(script.lines().len(), 1);
    }

    #[test]
    fn quit_disconnect_confirms_with_exactly_the_returned_ids() {
        let script = Scripted::new(vec![
            Ok(quit_reply(CONFIRM_TWO)),
            Ok(quit_reply(r#"{"type":"exit"}"#)),
        ]);
        let output = script.run(Action::Quit { disconnect: true }).unwrap();
        assert_eq!(output, "");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "request_quit"})
        );
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({
                "type": "request_quit",
                "confirmed_ids": ["fixture-a", "fixture-b"],
            })
        );
    }

    #[test]
    fn quit_disconnect_on_an_immediate_exit_sends_no_second_request() {
        let script = Scripted::new(vec![Ok(quit_reply(r#"{"type":"exit"}"#))]);
        let output = script.run(Action::Quit { disconnect: true }).unwrap();
        assert_eq!(output, "");
        assert_eq!(script.lines().len(), 1);
    }

    #[test]
    fn quit_disconnect_reports_a_changed_selection_with_the_new_targets() {
        let changed = r#"{"type":"confirm","targets":[{"id":"fixture-c","name":"Gamma"}]}"#;
        let script = Scripted::new(vec![Ok(quit_reply(CONFIRM_TWO)), Ok(quit_reply(changed))]);
        let failure = script.run(Action::Quit { disconnect: true }).unwrap_err();
        assert_eq!(exit_code(&failure), 1);
        assert_eq!(failure.message(), "confirmation_changed\nfixture-c\tGamma");
        assert_eq!(script.lines().len(), 2);
    }

    #[test]
    fn a_quit_reply_without_a_quit_mark_is_a_local_failure() {
        for reply in [
            r#"{"protocol":1,"reply":{"id":"ctl-test","snapshot":{"demo":true,"vpns":[]}}}"#,
            r#"{"protocol":1,"reply":{"id":"ctl-test","quit":{"type":"bogus"}}}"#,
        ] {
            let script = Scripted::new(vec![Ok(reply.to_owned())]);
            let failure = script.run(Action::Quit { disconnect: false }).unwrap_err();
            assert!(
                matches!(&failure, Failure::Io(message) if message == "invalid_response"),
                "{reply}: {failure:?}"
            );
        }
    }

    #[test]
    fn an_ambiguous_name_and_a_missing_profile_are_distinct_codes() {
        let view = SnapshotView::from_value(serde_json::json!({
            "demo": false,
            "vpns": [
                {"profile": {"id": "fixture-a", "name": "Same", "kind": "ipsec"}, "state": "off"},
                {"profile": {"id": "fixture-b", "name": "Same", "kind": "ipsec"}, "state": "off"},
                {"profile": {"id": "fixture-c", "name": "Solo", "kind": "ipsec"}, "state": "off"},
            ],
        }))
        .unwrap();
        assert_eq!(select(&view.vpns, "fixture-a").unwrap(), "fixture-a");
        assert_eq!(select(&view.vpns, "Solo").unwrap(), "fixture-c");
        assert!(matches!(
            select(&view.vpns, "Same").unwrap_err(),
            Failure::Code(code) if code == "ambiguous_profile"
        ));
        assert!(matches!(
            select(&view.vpns, "Missing").unwrap_err(),
            Failure::Code(code) if code == "not_found"
        ));
        // Case-sensitive, like the exact-name rule.
        assert!(matches!(
            select(&view.vpns, "solo").unwrap_err(),
            Failure::Code(code) if code == "not_found"
        ));
    }

    #[test]
    fn an_answered_error_code_maps_to_exit_one() {
        for reply in [
            r#"{"protocol":1,"reply":{"id":"ctl-test","error":"not_found"}}"#,
            r#"{"protocol":1,"error":"command_not_allowed"}"#,
        ] {
            let script = Scripted::new(vec![Ok(reply.to_owned())]);
            let failure = script.run(Action::Status { json: false }).unwrap_err();
            assert!(matches!(&failure, Failure::Code(_)), "{failure:?}");
        }
        let script = Scripted::new(vec![Ok(
            r#"{"protocol":1,"reply":{"id":"ctl-test","error":"admin_busy"}}"#.to_owned(),
        )]);
        let failure = script.run(Action::Status { json: false }).unwrap_err();
        assert!(matches!(&failure, Failure::Code(code) if code == "admin_busy"));
    }

    #[test]
    fn exit_codes_follow_the_contract() {
        assert_eq!(
            exit_code(&Failure::Code("component_cleanup_unconfirmed".to_owned())),
            6
        );
        assert_eq!(exit_code(&Failure::Code("not_found".to_owned())), 1);
        assert_eq!(exit_code(&Failure::NotRunning), 3);
        assert_eq!(exit_code(&Failure::Io("timed out".to_owned())), 4);
        assert_eq!(Failure::NotRunning.message(), "VPN Tray is not running");
        assert_eq!(Failure::Code("demo_mode".to_owned()).message(), "demo_mode");
        assert_eq!(Failure::Io("timed out".to_owned()).message(), "timed out");
        assert!(matches!(
            Failure::from_client(client::ClientError::NotRunning),
            Failure::NotRunning
        ));
        assert!(matches!(
            Failure::from_client(client::ClientError::Io(std::io::Error::from(
                std::io::ErrorKind::UnexpectedEof
            ))),
            Failure::Io(_)
        ));
    }

    #[test]
    fn a_malformed_reply_is_a_local_failure() {
        for reply in [
            "not json",
            r#"{"protocol":2,"reply":{"id":"ctl-test"}}"#,
            r#"{"reply":{"id":"ctl-test"}}"#,
            r#"{"protocol":1}"#,
            r#"{"protocol":1,"reply":{"id":"ctl-test"},"extra":1}"#,
        ] {
            let script = Scripted::new(vec![Ok(reply.to_owned())]);
            let failure = script.run(Action::Status { json: true }).unwrap_err();
            assert!(
                matches!(&failure, Failure::Io(message) if message == "invalid_response"),
                "{reply}: {failure:?}"
            );
        }
    }

    #[test]
    fn a_frame_without_a_snapshot_is_a_local_failure() {
        let script = Scripted::new(vec![Ok(
            r#"{"protocol":1,"reply":{"id":"ctl-test"}}"#.to_owned()
        )]);
        let failure = script.run(Action::Status { json: false }).unwrap_err();
        assert!(matches!(&failure, Failure::Io(message) if message == "invalid_response"));
    }

    #[cfg(target_os = "linux")]
    fn dir_info(uid: u32, mode: u32) -> DirectoryInfo {
        DirectoryInfo {
            is_directory: true,
            uid,
            mode,
        }
    }

    #[cfg(target_os = "linux")]
    fn resolve_with(
        xdg: Option<&str>,
        euid: u32,
        info: Option<DirectoryInfo>,
    ) -> Result<PathBuf, &'static str> {
        let xdg = xdg.map(std::ffi::OsString::from);
        let metadata = |_: &Path| -> std::io::Result<DirectoryInfo> {
            info.as_ref()
                .map(|info| DirectoryInfo {
                    is_directory: info.is_directory,
                    uid: info.uid,
                    mode: info.mode,
                })
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        resolve_socket_path(
            &|name| {
                if name == "XDG_RUNTIME_DIR" {
                    xdg.clone()
                } else {
                    None
                }
            },
            euid,
            &metadata,
        )
    }

    #[test]
    fn the_linux_resolver_uses_the_private_runtime_directory() {
        #[cfg(target_os = "linux")]
        {
            let expected = PathBuf::from("/run/user/1000")
                .join(crate::identifiers::APP)
                .join("ctl.sock");
            assert_eq!(
                resolve_with(Some("/run/user/1000"), 1000, Some(dir_info(1000, 0o40700))).unwrap(),
                expected
            );
            // Unset falls back to the systemd per-user directory, same checks.
            assert_eq!(
                resolve_with(None, 1000, Some(dir_info(1000, 0o40000))).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn the_linux_resolver_refuses_an_untrusted_runtime_directory() {
        #[cfg(target_os = "linux")]
        for (xdg, info) in [
            // Relative is never a runtime directory.
            (Some("run/user/1000"), Some(dir_info(1000, 0o40700))),
            // Owned by another user.
            (Some("/run/user/1000"), Some(dir_info(1001, 0o40700))),
            // Group or other can reach it: the socket could be replaced.
            (Some("/run/user/1000"), Some(dir_info(1000, 0o40770))),
            (Some("/run/user/1000"), Some(dir_info(1000, 0o40701))),
            // Not a directory at all.
            (
                Some("/run/user/1000"),
                Some(DirectoryInfo {
                    is_directory: false,
                    uid: 1000,
                    mode: 0o100600,
                }),
            ),
            // Missing.
            (Some("/run/user/1000"), None),
            (None, None),
        ] {
            assert_eq!(
                resolve_with(xdg, 1000, info).unwrap_err(),
                "no_runtime_dir",
                "{xdg:?}"
            );
        }
    }

    #[test]
    fn the_resolver_refuses_a_path_at_the_sun_path_limit() {
        #[cfg(target_os = "linux")]
        {
            let suffix = format!("/{}/ctl.sock", crate::identifiers::APP);
            // One byte under the limit resolves; at it, refuse instead of truncating.
            let longest = format!("/{}", "a".repeat(SUN_PATH_LIMIT - suffix.len() - 2));
            let resolved = resolve_with(Some(&longest), 1000, Some(dir_info(1000, 0o40700)))
                .expect("a path one byte under the limit must resolve");
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(resolved.as_os_str().as_bytes().len(), SUN_PATH_LIMIT - 1);
            let too_long = format!("{longest}a");
            assert_eq!(
                resolve_with(Some(&too_long), 1000, Some(dir_info(1000, 0o40700))).unwrap_err(),
                "socket_path_too_long"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_resolver_uses_the_application_support_directory() {
        let resolve = |home: &str| {
            let home = std::ffi::OsString::from(home);
            resolve_socket_path(&|name| (name == "HOME").then(|| home.clone()), 0, &|_| {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            })
        };
        assert_eq!(
            resolve("/Users/fixture").unwrap(),
            PathBuf::from("/Users/fixture")
                .join("Library/Application Support")
                .join(crate::identifiers::APP)
                .join("ctl.sock")
        );
        assert_eq!(resolve("relative").unwrap_err(), "no_runtime_dir");
        assert_eq!(resolve("").unwrap_err(), "no_runtime_dir");
    }

    #[test]
    fn a_frame_at_the_limit_is_read_and_one_byte_over_is_refused() {
        let mut exact = vec![b'a'; MAX_FRAME - 1];
        exact.push(b'\n');
        assert_eq!(
            read_line_limited(&mut exact.as_slice(), MAX_FRAME)
                .unwrap()
                .len(),
            MAX_FRAME - 1
        );
        let mut over = vec![b'a'; MAX_FRAME];
        over.push(b'\n');
        assert!(matches!(
            read_line_limited(&mut over.as_slice(), MAX_FRAME),
            Err(FrameError::TooLarge)
        ));
        // Streaming the same bytes chunks the same answer.
        assert!(matches!(
            read_line_limited(&mut std::io::Cursor::new(vec![b'a'; MAX_FRAME]), MAX_FRAME),
            Err(FrameError::TooLarge)
        ));
        assert!(matches!(
            read_line_limited(&mut std::io::Cursor::new(Vec::new()), MAX_FRAME),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn reply_frames_respect_the_limit() {
        // A pretty-printed reply is compacted to keep one object per line.
        assert_eq!(
            reply_frame("{\"id\":\"x\",\n  \"snapshot\":{\"vpns\":[]}}").unwrap(),
            r#"{"protocol":1,"reply":{"id":"x","snapshot":{"vpns":[]}}}"#
        );
        let exact_payload = "x".repeat(MAX_REPLY_FRAME - 1 - "{\"protocol\":1,\"reply\":}".len());
        assert!(reply_frame(&exact_payload).is_ok());
        let over = "x".repeat(MAX_REPLY_FRAME - "{\"protocol\":1,\"reply\":}".len());
        assert!(reply_frame(&over).is_err());
        assert_eq!(
            error_frame("timeout"),
            r#"{"protocol":1,"error":"timeout"}"#
        );
    }

    #[test]
    fn a_reply_read_uses_the_reply_limit_not_the_request_limit() {
        // About 100 KiB: over MAX_FRAME, well under MAX_REPLY_FRAME.
        let mut reply = vec![b'x'; 100_000];
        reply.push(b'\n');
        assert_eq!(
            read_line_limited(&mut reply.as_slice(), MAX_REPLY_FRAME)
                .unwrap()
                .len(),
            100_000
        );
        // One frame byte over the reply limit is still refused.
        let mut over = vec![b'x'; MAX_REPLY_FRAME];
        over.push(b'\n');
        assert!(matches!(
            read_line_limited(&mut over.as_slice(), MAX_REPLY_FRAME),
            Err(FrameError::TooLarge)
        ));
    }

    #[test]
    fn a_refused_timeout_after_the_peer_closed_still_reads_the_buffered_frame() {
        // Two chunks of buffered reply; the second prepare fails the way
        // macOS does after the peer closed (EINVAL -> InvalidInput).
        let payload = format!("{}\n", "x".repeat(6000));
        let mut data = payload.as_bytes();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut calls = 0;
        let line = read_line_deadline(&mut data, MAX_REPLY_FRAME, deadline, &mut |_| {
            calls += 1;
            if calls > 1 {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(line.len(), 6000);
        assert!(calls > 1, "the frame must span more than one read");
        // Any other prepare failure still aborts the read.
        let mut data = payload.as_bytes();
        assert!(matches!(
            read_line_deadline(&mut data, MAX_REPLY_FRAME, deadline, &mut |_| {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn a_deadline_already_reached_is_a_timeout_before_any_read() {
        let mut data: &[u8] = b" buffered\n";
        let past = Instant::now() - Duration::from_secs(1);
        assert!(matches!(
            read_line_deadline(&mut data, MAX_FRAME, past, &mut |_| Ok(())),
            Err(FrameError::Timeout)
        ));
        // With time left, the prepare hook sees a positive remaining time.
        let seen = std::sync::Mutex::new(Vec::new());
        let mut data: &[u8] = b"ok\n";
        let deadline = Instant::now() + Duration::from_secs(30);
        let line = read_line_deadline(&mut data, MAX_FRAME, deadline, &mut |remaining| {
            seen.lock().unwrap().push(remaining);
            Ok(())
        })
        .unwrap();
        assert_eq!(line, "ok");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0] > Duration::ZERO && seen[0] <= Duration::from_secs(30));
    }

    const OVPN_FIXTURE: &str = "remote vpn.example.test 1194\n<ca>\nFAKE-CA\n</ca>\n";
    const FIXTURE_PASSWORD: &str = "fixture-password";
    const GAMMA_PROFILE: &str = r#"{"id":"fixture-c","name":"Gamma","kind":"ovpn"}"#;

    fn fake_files(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(path, content)| ((*path).to_owned(), content.as_bytes().to_vec()))
            .collect()
    }

    /// In-memory inputs: named files and stdin, never the real filesystem.
    /// `read_path` reports a missing name the way the real reader reports an
    /// unreadable path; size caps stay the action's job (checked again after
    /// the read), exactly so a removed cap is caught here.
    fn fake_inputs<'a>(
        files: &'a std::collections::HashMap<String, Vec<u8>>,
        stdin: &'a [u8],
        stdin_is_tty: bool,
    ) -> Inputs<'a> {
        Inputs {
            read_path: Box::new(move |path: &str, _cap: usize| {
                files
                    .get(path)
                    .map(|bytes| Zeroizing::new(bytes.clone()))
                    .ok_or_else(|| Failure::code("input_unavailable"))
            }),
            read_stdin: Box::new(move |_cap: usize| Ok(Zeroizing::new(stdin.to_vec()))),
            stdin_is_tty,
            clock: &agent_view::SystemClock,
        }
    }

    fn ovpn_reply() -> String {
        r#"{"protocol":1,"reply":{"id":"ctl-test","ovpn":{"name":"Fixture","gateway":"vpn.example.test","port":1194}}}"#.to_owned()
    }

    /// A snapshot envelope carrying a chosen helper state and operation.
    fn helper_snapshot(helper: Option<&str>, operation: Option<&str>) -> String {
        let helper_field =
            helper.map_or(String::new(), |helper| format!(r#""helper":"{helper}","#));
        let operation_field = operation.map_or(String::new(), |operation| {
            format!(r#""componentOperation":"{operation}","#)
        });
        format!(
            r#"{{"protocol":1,"reply":{{"id":"ctl-test","snapshot":{{"version":"test","demo":false,{helper_field}{operation_field}"vpns":[]}}}}}}"#
        )
    }

    fn cert_reply(certificates: serde_json::Value) -> String {
        format!(r#"{{"protocol":1,"reply":{{"id":"ctl-test","certificates":{certificates}}}}}"#)
    }

    /// A route diagnostic object as the snapshot carries it.
    #[cfg(target_os = "linux")]
    fn route_diag(
        profile_id: &str,
        destination: &str,
        status: &str,
        interface: Option<&str>,
        coverage: Option<&str>,
        configuration: Option<&str>,
    ) -> serde_json::Value {
        let mut diagnostic = serde_json::json!({
            "profileId": profile_id,
            "destination": destination,
            "status": status,
        });
        if let Some(interface) = interface {
            diagnostic["interface"] = serde_json::json!(interface);
        }
        if let Some(coverage) = coverage {
            diagnostic["coverage"] = serde_json::json!(coverage);
        }
        if let Some(configuration) = configuration {
            diagnostic["configuration"] = serde_json::json!(configuration);
        }
        diagnostic
    }

    /// A snapshot envelope whose route diagnostic slot holds `diagnostic`
    /// (or no slot at all when it is `None`).
    #[cfg(target_os = "linux")]
    fn route_snapshot(diagnostic: Option<serde_json::Value>) -> String {
        let slot = diagnostic.map_or(String::new(), |diagnostic| {
            format!(r#","ovpnRouteDiagnostic":{diagnostic}"#)
        });
        let vpns = format!("{},{}", vpn(PROFILE_ALPHA, "off"), vpn(PROFILE_BETA, "off"));
        format!(
            r#"{{"protocol":1,"reply":{{"id":"ctl-test","snapshot":{{"version":"test","demo":false,"helper":"idle","vpns":[{vpns}]{slot}}}}}}}"#
        )
    }

    /// The snapshot value inside a `route_snapshot` envelope, for seeding
    /// the poll's first check.
    #[cfg(target_os = "linux")]
    fn route_snapshot_value(diagnostic: Option<serde_json::Value>) -> serde_json::Value {
        let envelope: serde_json::Value =
            serde_json::from_str(&route_snapshot(diagnostic)).unwrap();
        envelope["reply"]["snapshot"].clone()
    }

    #[test]
    fn invocation_parses_the_slice_c_verbs_and_rejects_their_usage_errors() {
        let parse = |args: &[&str]| {
            Invocation::parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        let Action::HelperStatus { json } = parse(&["helper", "status"]).unwrap().action else {
            panic!("expected helper status");
        };
        assert!(!json);
        let Action::HelperStatus { json } = parse(&["helper", "status", "--json"]).unwrap().action
        else {
            panic!("expected helper status json");
        };
        assert!(json);
        let Action::CertificatesList { module, json } =
            parse(&["certificates", "list", "--module", "/fixture/module.so"])
                .unwrap()
                .action
        else {
            panic!("expected certificates list");
        };
        assert_eq!(module, "/fixture/module.so");
        assert!(!json);
        let Action::CertificatesList { module, json } = parse(&[
            "certificates",
            "list",
            "--json",
            "--module",
            "/fixture/module.so",
        ])
        .unwrap()
        .action
        else {
            panic!("expected certificates list json");
        };
        assert_eq!(module, "/fixture/module.so");
        assert!(json);
        let Action::OvpnInspectRoute {
            profile,
            destination,
            json,
        } = parse(&["ovpn", "inspect-route", "Beta", "192.0.2.1"])
            .unwrap()
            .action
        else {
            panic!("expected ovpn inspect-route");
        };
        assert_eq!(profile, "Beta");
        assert_eq!(destination, "192.0.2.1");
        assert!(!json);
        let Action::OvpnInspectRoute { json, .. } =
            parse(&["ovpn", "inspect-route", "Beta", "192.0.2.1", "--json"])
                .unwrap()
                .action
        else {
            panic!("expected ovpn inspect-route json");
        };
        assert!(json);
        for args in [
            &["helper"][..],
            &["helper", "bogus"][..],
            &["helper", "status", "extra"][..],
            &["helper", "status", "--json", "--json"][..],
            &["certificates"][..],
            &["certificates", "bogus"][..],
            &["certificates", "list"][..],
            &["certificates", "list", "--json"][..],
            &["certificates", "list", "--module"][..],
            &["certificates", "list", "--module", ""][..],
            &["certificates", "list", "--module", "fixture/module.so"][..],
            &["certificates", "list", "--module", "./module.so"][..],
            &[
                "certificates",
                "list",
                "--module",
                "/fixture/a.so",
                "--module",
                "/fixture/b.so",
            ][..],
            &[
                "certificates",
                "list",
                "--module",
                "/fixture/a.so",
                "--json",
                "--json",
            ][..],
            &["certificates", "list", "--module", "/fixture/a.so", "extra"][..],
            &["certificates", "list", "/fixture/a.so"][..],
            &["ovpn", "inspect-route"][..],
            &["ovpn", "inspect-route", "Beta"][..],
            &["ovpn", "inspect-route", "Beta", "300.1.1.1"][..],
            &["ovpn", "inspect-route", "Beta", "::1"][..],
            &["ovpn", "inspect-route", "Beta", ""][..],
            &["ovpn", "inspect-route", "Beta", "192.0.2"][..],
            &["ovpn", "inspect-route", "Beta", "example.com"][..],
            &["ovpn", "inspect-route", "Beta", "192.0.2.1", "extra"][..],
            &["ovpn", "inspect-route", "Beta", "192.0.2.1", "--bogus"][..],
            &[
                "ovpn",
                "inspect-route",
                "Beta",
                "192.0.2.1",
                "--json",
                "--json",
            ][..],
            &["ovpn", "inspect-route", "192.0.2.1"][..],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn helper_status_prints_the_helper_and_operation_as_text_and_json() {
        let script = Scripted::new(vec![Ok(helper_snapshot(Some("installed"), None))]);
        let output = script.run(Action::HelperStatus { json: false }).unwrap();
        assert_eq!(output, "installed\n");
        assert_eq!(
            request_command(&script.lines()[0]),
            serde_json::json!({"type": "get_snapshot"})
        );
        let script = Scripted::new(vec![Ok(helper_snapshot(
            Some("updating"),
            Some("installing"),
        ))]);
        let output = script.run(Action::HelperStatus { json: false }).unwrap();
        assert_eq!(output, "updating\tinstalling\n");
        let script = Scripted::new(vec![Ok(helper_snapshot(Some("installed"), None))]);
        let output = script.run(Action::HelperStatus { json: true }).unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(printed, serde_json::json!({"helper": "installed"}));
        let script = Scripted::new(vec![Ok(helper_snapshot(
            Some("updating"),
            Some("installing"),
        ))]);
        let output = script.run(Action::HelperStatus { json: true }).unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({"helper": "updating", "componentOperation": "installing"})
        );
        // A snapshot without a helper cannot answer the verb.
        let script = Scripted::new(vec![Ok(helper_snapshot(None, None))]);
        let failure = script
            .run(Action::HelperStatus { json: false })
            .unwrap_err();
        assert_eq!(failure.message(), "invalid_response");
    }

    #[test]
    fn certificates_list_prints_text_and_json_and_passes_app_errors_through() {
        let certificates = serde_json::json!([
            {"id": "01ab", "subject": "CN=Bad\u{1b}Subject\tSubject\nLine\rX", "issuer": "Fixture Issuer", "notBefore": "2020-01-01T00:00:00Z", "notAfter": "2030-01-01T00:00:00Z"},
            {"id": "02cd"},
        ]);
        let script = Scripted::new(vec![Ok(cert_reply(certificates.clone()))]);
        let output = script
            .run(Action::CertificatesList {
                module: "/fixture/module.so".to_owned(),
                json: false,
            })
            .unwrap();
        // Tabs and newlines in a subject print escaped, so the text stays
        // one line per certificate; absent fields print as `-`.
        assert_eq!(
            output,
            "01ab\tCN=Bad\\u001bSubject\\tSubject\\nLine\\rX\tFixture Issuer\t2030-01-01T00:00:00Z\n02cd\t-\t-\t-\n"
        );
        assert_eq!(output.lines().count(), 2);
        let lines = script.lines();
        assert_eq!(
            lines.len(),
            1,
            "no snapshot/demo check precedes the listing"
        );
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "list_certificates", "module": "/fixture/module.so"})
        );
        let script = Scripted::new(vec![Ok(cert_reply(certificates.clone()))]);
        let output = script
            .run(Action::CertificatesList {
                module: "/fixture/module.so".to_owned(),
                json: true,
            })
            .unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(printed, certificates);
        // A token with no certificates prints nothing as text, `[]` as JSON.
        let script = Scripted::new(vec![Ok(cert_reply(serde_json::json!([])))]);
        let output = script
            .run(Action::CertificatesList {
                module: "/fixture/module.so".to_owned(),
                json: false,
            })
            .unwrap();
        assert_eq!(output, "");
        let script = Scripted::new(vec![Ok(cert_reply(serde_json::json!([])))]);
        let output = script
            .run(Action::CertificatesList {
                module: "/fixture/module.so".to_owned(),
                json: true,
            })
            .unwrap();
        assert_eq!(output, "[]\n");
        // The app's own refusal code passes through verbatim.
        let refusal = r#"{"protocol":1,"reply":{"id":"ctl-test","error":"token_unavailable"}}"#;
        let script = Scripted::new(vec![Ok(refusal.to_owned())]);
        let failure = script
            .run(Action::CertificatesList {
                module: "/fixture/module.so".to_owned(),
                json: false,
            })
            .unwrap_err();
        assert_eq!(failure.message(), "token_unavailable");
    }

    #[test]
    fn certificates_list_holds_the_long_exchange_timeout() {
        use std::sync::Arc;
        let timeouts: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_timeouts = Arc::clone(&timeouts);
        let mut replies = vec![Ok(cert_reply(serde_json::json!([])))].into_iter();
        let replies = Mutex::new(&mut replies);
        let inputs = Inputs::real();
        let output = execute_with(
            Action::CertificatesList {
                module: "/fixture/module.so".to_owned(),
                json: false,
            },
            &|_line: &str, timeout: Duration| {
                seen_timeouts.lock().unwrap().push(timeout);
                replies.lock().unwrap().next().unwrap()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(output, "");
        // The listing may wait on a token prompt (the app waits 30 s), so
        // the exchange must carry the long timeout, not the short one.
        assert_eq!(timeouts.lock().unwrap().as_slice(), [LONG_TIMEOUT]);
        assert_eq!(LONG_TIMEOUT, Duration::from_secs(135));
    }

    #[test]
    fn certificates_list_module_with_control_characters_cannot_break_the_request_line() {
        let module = "/fixture/mo\ndule\t.so";
        let script = Scripted::new(vec![Ok(cert_reply(serde_json::json!([])))]);
        script
            .run(Action::CertificatesList {
                module: module.to_owned(),
                json: false,
            })
            .unwrap();
        let lines = script.lines();
        assert!(!lines[0].contains(['\n', '\r']), "{}", lines[0]);
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "list_certificates", "module": module})
        );
        // An oversize module is refused by the frame check before any exchange.
        let huge = format!("/fixture/{}", "x".repeat(MAX_FRAME));
        let script = Scripted::new(vec![]);
        let failure = script
            .run(Action::CertificatesList {
                module: huge,
                json: false,
            })
            .unwrap_err();
        assert_eq!(failure.message(), "too_large");
        assert!(script.lines().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ovpn_inspect_route_polls_past_pending_and_foreign_diagnostics_until_ready() {
        let pending = route_diag("fixture-b", "192.0.2.1", "pending", None, None, None);
        let foreign = route_diag(
            "fixture-b",
            "198.51.100.9",
            "ready",
            Some("vpnt9"),
            Some("covered"),
            Some("applied"),
        );
        // Same destination, another profile: still not this request's
        // answer, however ready it looks.
        let foreign_same_destination = route_diag(
            "fixture-a",
            "192.0.2.1",
            "ready",
            Some("vpnt9"),
            Some("covered"),
            Some("applied"),
        );
        let ready = route_diag(
            "fixture-b",
            "192.0.2.1",
            "ready",
            Some("vpnt3"),
            Some("covered"),
            Some("applied"),
        );
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(route_snapshot(Some(pending.clone()))),
            Ok(route_snapshot(Some(foreign))),
            Ok(route_snapshot(Some(foreign_same_destination))),
            Ok(route_snapshot(Some(pending))),
            Ok(route_snapshot(Some(ready.clone()))),
        ]);
        // The verb's own bound and interval are the constants the polish
        // loop runs on; a changed constant fails here, through the verb.
        assert_eq!(ROUTE_POLL_TIMEOUT, Duration::from_secs(10));
        assert_eq!(ROUTE_POLL_INTERVAL, Duration::from_millis(250));
        let output = script
            .run(Action::OvpnInspectRoute {
                profile: "Beta".to_owned(),
                destination: "192.0.2.1".to_owned(),
                json: false,
            })
            .unwrap();
        assert_eq!(
            output,
            "fixture-b\t192.0.2.1\tready\tvpnt3\tcovered\tapplied\n"
        );
        let lines = script.lines();
        assert_eq!(lines.len(), 6, "{lines:?}");
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "get_snapshot"})
        );
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "inspect_ovpn_route", "id": "fixture-b", "destination": "192.0.2.1"})
        );
        for line in &lines[2..] {
            assert_eq!(
                request_command(line),
                serde_json::json!({"type": "get_snapshot"})
            );
        }
        // The JSON form prints the diagnostic object itself.
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(route_snapshot(Some(ready.clone()))),
        ]);
        let output = script
            .run(Action::OvpnInspectRoute {
                profile: "fixture-b".to_owned(),
                destination: "192.0.2.1".to_owned(),
                json: true,
            })
            .unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(printed, ready);
        assert_eq!(
            script.lines().len(),
            2,
            "a ready first answer needs no poll"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ovpn_inspect_route_unavailable_is_a_normal_answer() {
        let unavailable = route_diag("fixture-b", "192.0.2.1", "unavailable", None, None, None);
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(route_snapshot(Some(unavailable))),
        ]);
        let output = script
            .run(Action::OvpnInspectRoute {
                profile: "Beta".to_owned(),
                destination: "192.0.2.1".to_owned(),
                json: false,
            })
            .unwrap();
        assert_eq!(output, "fixture-b\t192.0.2.1\tunavailable\t-\t-\t-\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ovpn_inspect_route_polling_times_out_on_pending_or_foreign_diagnostics() {
        let pending = route_diag("fixture-b", "192.0.2.1", "pending", None, None, None);
        // Another profile, this very destination: foreign twice over the
        // identity the poll matches on, so the bound is what ends it.
        let foreign = route_diag(
            "fixture-a",
            "192.0.2.1",
            "ready",
            Some("vpnt9"),
            Some("covered"),
            Some("applied"),
        );
        let mut replies = Vec::new();
        for index in 0..64 {
            let diagnostic = if index % 2 == 0 {
                pending.clone()
            } else {
                foreign.clone()
            };
            replies.push(Ok(route_snapshot(Some(diagnostic))));
        }
        let lines = Mutex::new(Vec::new());
        let replies = Mutex::new(replies.into_iter());
        let exchange = |line: &str, _timeout: Duration| {
            lines.lock().unwrap().push(line.to_owned());
            replies
                .lock()
                .unwrap()
                .next()
                .expect("the poll must stop at its bound")
        };
        let failure = poll_route_diagnostic(
            &exchange,
            "fixture-b",
            "192.0.2.1",
            route_snapshot_value(Some(pending)),
            Duration::from_millis(120),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(failure.message(), "timeout");
        assert_eq!(exit_code(&failure), 1);
        assert!(!lines.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ovpn_inspect_route_stalled_poll_read_ends_at_the_bound_as_timeout() {
        let pending = route_diag("fixture-b", "192.0.2.1", "pending", None, None, None);
        // A stalled peer: every read consumes exactly the timeout it was
        // handed and then fails timed out, like the real client exchange
        // against a socket nobody answers.
        let exchange = |_line: &str, timeout: Duration| {
            std::thread::sleep(timeout);
            Err(client::ClientError::Io(io::Error::from(
                io::ErrorKind::TimedOut,
            )))
        };
        let started = Instant::now();
        let failure = poll_route_diagnostic(
            &exchange,
            "fixture-b",
            "192.0.2.1",
            route_snapshot_value(Some(pending)),
            Duration::from_millis(300),
            Duration::from_millis(10),
        )
        .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(failure.message(), "timeout");
        assert_eq!(exit_code(&failure), 1);
        // The bound, not a fresh 15 s read timeout: the scaled bound is
        // 300 ms, so anything near it proves the read was capped by the
        // remaining time and converted at the deadline.
        assert!(
            elapsed >= Duration::from_millis(250) && elapsed < Duration::from_secs(2),
            "{elapsed:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ovpn_inspect_route_refuses_demo_mode_before_sending_the_command() {
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let failure = script
            .run(Action::OvpnInspectRoute {
                profile: "Alpha".to_owned(),
                destination: "192.0.2.1".to_owned(),
                json: false,
            })
            .unwrap_err();
        assert_eq!(failure.message(), "demo_mode");
        assert_eq!(script.lines().len(), 1);
    }

    /// One vpn entry carrying a raw log array, for dismiss identities.
    fn vpn_with_log(profile: &str, state: &str, log: &str) -> String {
        format!(r#"{{"profile":{profile},"state":"{state}","log":{log}}}"#)
    }

    fn dropped_snapshot(log: &str) -> String {
        snapshot(&vpn_with_log(PROFILE_ALPHA, "dropped", log), false)
    }

    #[test]
    fn invocation_parses_the_slice_d_verbs_and_rejects_their_usage_errors() {
        let parse = |args: &[&str]| {
            Invocation::parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        let Action::Dismiss { profile } = parse(&["dismiss", "Alpha"]).unwrap().action else {
            panic!("expected dismiss");
        };
        assert_eq!(profile, "Alpha");
        assert!(matches!(
            parse(&["helper", "install"]).unwrap().action,
            Action::HelperInstall
        ));
        assert!(matches!(
            parse(&["helper", "remove", "--yes"]).unwrap().action,
            Action::HelperRemove
        ));
        for args in [
            &["dismiss"][..],
            &["dismiss", "Alpha", "extra"][..],
            &["dismiss", ""][..],
            &["helper", "install", "extra"][..],
            &["helper", "install", "--yes"][..],
            &["helper", "remove"][..],
            &["helper", "remove", "--bogus"][..],
            &["helper", "remove", "--yes", "extra"][..],
            &["helper", "remove", "--yes", "--yes"][..],
            &["helper", "bogus"][..],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn dismiss_sends_the_snapshot_identity_and_prints_the_reply_state() {
        let log = r#"[{"timestamp":7,"state":"dropped"}]"#;
        let script = Scripted::new(vec![Ok(dropped_snapshot(log)), Ok(dropped_snapshot(log))]);
        let output = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tdropped\n");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "dismiss", "id": "fixture-a", "state": "dropped", "log_len": 1, "last_timestamp": 7})
        );
        // A two-entry log sends the LAST entry's timestamp, never the
        // first: the identity is the newest log entry's.
        let two = r#"[{"timestamp":7,"state":"dropped"},{"timestamp":9,"state":"dropped"}]"#;
        let script = Scripted::new(vec![Ok(dropped_snapshot(two)), Ok(dropped_snapshot(two))]);
        let output = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tdropped\n");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "dismiss", "id": "fixture-a", "state": "dropped", "log_len": 2, "last_timestamp": 9})
        );
        // Every dismissible state dismisses successfully.
        for state in [
            "dropped",
            "credentials_rejected",
            "gateway_timeout",
            "missing_program",
        ] {
            let snap = snapshot(&vpn_with_log(PROFILE_ALPHA, state, log), false);
            let script = Scripted::new(vec![Ok(snap.clone()), Ok(snap)]);
            let output = script
                .run(Action::Dismiss {
                    profile: "Alpha".to_owned(),
                })
                .unwrap();
            assert_eq!(output, format!("fixture-a\t{state}\n"), "{state}");
            let sent = request_command(&script.lines()[1]);
            assert_eq!(sent["state"], state, "{state}");
            assert_eq!(sent["last_timestamp"], 7, "{state}");
        }
        // An empty log dismisses with a null last timestamp.
        let script = Scripted::new(vec![Ok(dropped_snapshot("[]")), Ok(dropped_snapshot("[]"))]);
        let output = script
            .run(Action::Dismiss {
                profile: "fixture-a".to_owned(),
            })
            .unwrap();
        assert_eq!(output, "fixture-a\tdropped\n");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "dismiss", "id": "fixture-a", "state": "dropped", "log_len": 0, "last_timestamp": null})
        );
    }

    #[test]
    fn dismiss_reports_notice_changed_when_the_identity_moved_or_is_not_dismissible() {
        let before = r#"[{"timestamp":7,"state":"dropped"}]"#;
        let after = r#"[{"timestamp":7,"state":"dropped"},{"timestamp":8,"state":"dropped"}]"#;
        let script = Scripted::new(vec![
            Ok(dropped_snapshot(before)),
            Ok(dropped_snapshot(after)),
        ]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap_err();
        assert_eq!(failure.message(), "notice_changed");
        assert_eq!(exit_code(&failure), 1);
        // Only the timestamp moved, same length: still a changed notice
        // (a full log is capped, so timestamp and state are all that can
        // move once it saturates).
        let ts_only = r#"[{"timestamp":8,"state":"dropped"}]"#;
        let script = Scripted::new(vec![
            Ok(dropped_snapshot(before)),
            Ok(dropped_snapshot(ts_only)),
        ]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap_err();
        assert_eq!(failure.message(), "notice_changed", "timestamp only");
        // Only the state moved, same length and timestamp.
        let state_only = snapshot(
            &vpn_with_log(PROFILE_ALPHA, "credentials_rejected", before),
            false,
        );
        let script = Scripted::new(vec![Ok(dropped_snapshot(before)), Ok(state_only)]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap_err();
        assert_eq!(failure.message(), "notice_changed", "state only");
        // A saturated 60-entry log whose last timestamp alone moved.
        let entries = |last: u64| {
            let mut all: Vec<String> = (1..60)
                .map(|i| format!("{{\"timestamp\":{i},\"state\":\"dropped\"}}"))
                .collect();
            all.push(format!("{{\"timestamp\":{last},\"state\":\"dropped\"}}"));
            format!("[{}]", all.join(","))
        };
        let script = Scripted::new(vec![
            Ok(dropped_snapshot(&entries(60))),
            Ok(dropped_snapshot(&entries(999))),
        ]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap_err();
        assert_eq!(
            failure.message(),
            "notice_changed",
            "60-entry last timestamp"
        );
        // A matching identity in a state that cannot be dismissed still
        // records nothing, so it is not a success either.
        let connected = snapshot(&vpn_with_log(PROFILE_ALPHA, "connected", before), false);
        let script = Scripted::new(vec![Ok(connected.clone()), Ok(connected)]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap_err();
        assert_eq!(failure.message(), "notice_changed");
        // Demo refuses before any dismiss is sent.
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Alpha".to_owned(),
            })
            .unwrap_err();
        assert_eq!(failure.message(), "demo_mode");
        assert_eq!(script.lines().len(), 1);
        // An unknown selector is the usual not_found, with no command sent.
        let script = Scripted::new(vec![Ok(fixture_snapshot())]);
        let failure = script
            .run(Action::Dismiss {
                profile: "Missing".to_owned(),
            })
            .unwrap_err();
        assert_eq!(failure.message(), "not_found");
        assert_eq!(script.lines().len(), 1);
    }

    #[test]
    fn helper_install_prints_the_reply_helper_and_passes_codes_through_once() {
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(helper_snapshot(Some("installed"), None)),
        ]);
        let output = script.run(Action::HelperInstall).unwrap();
        assert_eq!(output, "installed\n");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "install_helper"})
        );
        // An operation still shown in the reply snapshot prints with it.
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(helper_snapshot(Some("updating"), Some("settling"))),
        ]);
        assert_eq!(
            script.run(Action::HelperInstall).unwrap(),
            "updating\tsettling\n"
        );
        // The app's refusal passes through verbatim and is never retried:
        // exactly the snapshot and the one command cross the exchange.
        let refusal = r#"{"protocol":1,"reply":{"id":"ctl-test","error":"unsupported"}}"#;
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(refusal.to_owned())]);
        let failure = script.run(Action::HelperInstall).unwrap_err();
        assert_eq!(failure.message(), "unsupported");
        assert_eq!(script.lines().len(), 2);
        // Demo refuses before the command.
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let failure = script.run(Action::HelperInstall).unwrap_err();
        assert_eq!(failure.message(), "demo_mode");
        assert_eq!(script.lines().len(), 1);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn helper_remove_refuses_connected_and_cleaning_profiles_before_sending() {
        // Control: every profile off, the removal goes out and prints the
        // reply helper.
        let all_off = snapshot(
            &format!("{},{}", vpn(PROFILE_ALPHA, "off"), vpn(PROFILE_BETA, "off")),
            false,
        );
        let script = Scripted::new(vec![
            Ok(all_off.clone()),
            Ok(helper_snapshot(Some("missing"), None)),
        ]);
        assert_eq!(script.run(Action::HelperRemove).unwrap(), "missing\n");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "remove_helper"})
        );
        // Beta is connected in the shared fixture: refused, nothing sent.
        let script = Scripted::new(vec![Ok(fixture_snapshot())]);
        let failure = script.run(Action::HelperRemove).unwrap_err();
        assert_eq!(failure.message(), "component_busy");
        assert_eq!(exit_code(&failure), 1);
        assert_eq!(script.lines().len(), 1);
        // A cleaning profile blocks even when its state reads off.
        let cleaning = format!(r#"{{"profile":{PROFILE_ALPHA},"state":"off","cleaning":true}}"#);
        let script = Scripted::new(vec![Ok(snapshot(&cleaning, false))]);
        let failure = script.run(Action::HelperRemove).unwrap_err();
        assert_eq!(failure.message(), "component_busy");
        assert_eq!(script.lines().len(), 1);
        // A profile left in cleanup_unconfirmed refuses with its own code
        // and the needs-a-person exit, even when another profile is
        // connected: the unconfirmed cleanup wins over the busy refusal.
        let unconfirmed = format!(
            r#"{{"profile":{PROFILE_ALPHA},"state":"cleanup_unconfirmed","cleaning":false}}"#
        );
        let script = Scripted::new(vec![Ok(snapshot(
            &format!("{unconfirmed},{}", vpn(PROFILE_BETA, "connected")),
            false,
        ))]);
        let failure = script.run(Action::HelperRemove).unwrap_err();
        assert_eq!(failure.message(), "component_cleanup_unconfirmed");
        assert_eq!(exit_code(&failure), 6);
        assert_eq!(script.lines().len(), 1);
        // Demo refuses first, even though the demo profile is connected.
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let failure = script.run(Action::HelperRemove).unwrap_err();
        assert_eq!(failure.message(), "demo_mode");
        assert_eq!(script.lines().len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_remove_on_linux_skips_the_connected_refusal_and_sends() {
        // Beta is connected in the shared fixture: on Linux the remove
        // goes straight to the app (which answers `unsupported` there)
        // instead of refusing client-side with `component_busy`.
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(helper_snapshot(Some("missing"), None)),
        ]);
        assert_eq!(script.run(Action::HelperRemove).unwrap(), "missing\n");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({"type": "remove_helper"})
        );
        // A cleaning profile is likewise not a Linux pre-flight refusal.
        let cleaning = format!(r#"{{"profile":{PROFILE_ALPHA},"state":"off","cleaning":true}}"#);
        let script = Scripted::new(vec![
            Ok(snapshot(&cleaning, false)),
            Ok(helper_snapshot(Some("missing"), None)),
        ]);
        assert_eq!(script.run(Action::HelperRemove).unwrap(), "missing\n");
        assert_eq!(script.lines().len(), 2);
        // A cleanup_unconfirmed profile is likewise not a Linux refusal.
        let unconfirmed = format!(
            r#"{{"profile":{PROFILE_ALPHA},"state":"cleanup_unconfirmed","cleaning":false}}"#
        );
        let script = Scripted::new(vec![
            Ok(snapshot(&unconfirmed, false)),
            Ok(helper_snapshot(Some("missing"), None)),
        ]);
        assert_eq!(script.run(Action::HelperRemove).unwrap(), "missing\n");
        assert_eq!(script.lines().len(), 2);
    }

    #[test]
    fn component_blocked_covers_every_connection_state_and_cleaning() {
        let blocked_for = |state: &str, cleaning: bool| {
            let view = SnapshotView::from_value(serde_json::json!({
                "vpns": [{"profile": {"id": "fixture-a", "name": "Alpha", "kind": "ipsec"}, "state": state, "cleaning": cleaning}]
            }))
            .unwrap();
            component_blocked(&view)
        };
        for state in [
            "connecting",
            "awaiting_approval",
            "verifying",
            "connected",
            "unresponsive",
            "reconnecting",
            "disconnecting",
        ] {
            assert!(blocked_for(state, false), "{state} must block");
        }
        for state in [
            "off",
            "dropped",
            "credentials_rejected",
            "gateway_timeout",
            "missing_secret",
            "missing_program",
            "offline",
            "helper_missing",
            "cleanup_unconfirmed",
        ] {
            assert!(!blocked_for(state, false), "{state} must not block");
        }
        assert!(blocked_for("off", true), "cleaning must block");
        assert!(!blocked_for("off", false), "off and not cleaning");
    }

    #[test]
    fn component_cleanup_unconfirmed_covers_only_that_state() {
        let unconfirmed_for = |state: &str, cleaning: bool| {
            let view = SnapshotView::from_value(serde_json::json!({
                "vpns": [{"profile": {"id": "fixture-a", "name": "Alpha", "kind": "ipsec"}, "state": state, "cleaning": cleaning}]
            }))
            .unwrap();
            component_cleanup_unconfirmed(&view)
        };
        assert!(unconfirmed_for("cleanup_unconfirmed", false));
        assert!(unconfirmed_for("cleanup_unconfirmed", true));
        for state in [
            "off",
            "connected",
            "disconnecting",
            "dropped",
            "helper_missing",
        ] {
            assert!(!unconfirmed_for(state, false), "{state} must not match");
        }
        assert!(!component_blocked(
            &SnapshotView::from_value(serde_json::json!({
                "vpns": [{"profile": {"id": "fixture-a", "name": "Alpha", "kind": "ipsec"}, "state": "cleanup_unconfirmed", "cleaning": false}]
            }))
            .unwrap()
        ));
    }

    #[test]
    fn helper_remove_holds_one_component_exchange() {
        use std::sync::Arc;
        let timeouts: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_timeouts = Arc::clone(&timeouts);
        let all_off = snapshot(
            &format!("{},{}", vpn(PROFILE_ALPHA, "off"), vpn(PROFILE_BETA, "off")),
            false,
        );
        let mut replies = vec![Ok(all_off), Ok(helper_snapshot(Some("missing"), None))].into_iter();
        let replies = Mutex::new(&mut replies);
        let inputs = Inputs::real();
        let output = execute_with(
            Action::HelperRemove,
            &|line: &str, timeout: Duration| {
                let _ = line;
                seen_timeouts.lock().unwrap().push(timeout);
                replies.lock().unwrap().next().unwrap()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(output, "missing\n");
        assert_eq!(
            timeouts.lock().unwrap().as_slice(),
            [LONG_TIMEOUT, COMPONENT_TIMEOUT]
        );
        assert_eq!(COMPONENT_TIMEOUT, Duration::from_secs(610));
    }

    #[test]
    fn helper_install_holds_one_component_exchange() {
        use std::sync::Arc;
        let lines = Mutex::new(Vec::new());
        let timeouts: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_timeouts = Arc::clone(&timeouts);
        let mut replies = vec![
            Ok(fixture_snapshot()),
            Ok(helper_snapshot(Some("installed"), None)),
        ]
        .into_iter();
        let replies = Mutex::new(&mut replies);
        let inputs = Inputs::real();
        let output = execute_with(
            Action::HelperInstall,
            &|line: &str, timeout: Duration| {
                lines.lock().unwrap().push(line.to_owned());
                seen_timeouts.lock().unwrap().push(timeout);
                replies.lock().unwrap().next().unwrap()
            },
            &inputs,
        )
        .unwrap();
        assert_eq!(output, "installed\n");
        assert_eq!(
            timeouts.lock().unwrap().as_slice(),
            [LONG_TIMEOUT, COMPONENT_TIMEOUT]
        );
        assert_eq!(COMPONENT_TIMEOUT, Duration::from_secs(610));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn ovpn_inspect_route_is_unsupported_before_any_socket_contact_off_linux() {
        let script = Scripted::new(vec![]);
        let failure = script
            .run(Action::OvpnInspectRoute {
                profile: "Alpha".to_owned(),
                destination: "192.0.2.1".to_owned(),
                json: false,
            })
            .unwrap_err();
        assert_eq!(failure.message(), "unsupported");
        assert!(script.lines().is_empty());
    }

    #[test]
    fn invocation_parses_the_slice_b_verbs_and_rejects_their_usage_errors() {
        let parse = |args: &[&str]| {
            Invocation::parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        let Action::ProfileSave { file, ovpn_file } =
            parse(&["profile", "save", "--file", "profile.json"])
                .unwrap()
                .action
        else {
            panic!("expected profile save");
        };
        assert_eq!(file, "profile.json");
        assert_eq!(ovpn_file, None);
        let Action::ProfileSave { file, ovpn_file } =
            parse(&["profile", "save", "--ovpn-file", "vpn.ovpn", "--file", "-"])
                .unwrap()
                .action
        else {
            panic!("expected profile save with ovpn file");
        };
        assert_eq!(file, "-");
        assert_eq!(ovpn_file.as_deref(), Some("vpn.ovpn"));
        let Action::ProfileSetSecrets { profile } =
            parse(&["profile", "set-secrets", "Alpha"]).unwrap().action
        else {
            panic!("expected profile set-secrets");
        };
        assert_eq!(profile, "Alpha");
        let Action::OvpnInspect { file, json } = parse(&["ovpn", "inspect", "--file", "vpn.ovpn"])
            .unwrap()
            .action
        else {
            panic!("expected ovpn inspect");
        };
        assert_eq!(file, "vpn.ovpn");
        assert!(!json);
        let Action::OvpnInspect { file, json } =
            parse(&["ovpn", "inspect", "--json", "--file", "-"])
                .unwrap()
                .action
        else {
            panic!("expected ovpn inspect json from stdin");
        };
        assert_eq!(file, "-");
        assert!(json);
        for args in [
            &["profile", "save"][..],
            &["profile", "save", "--file"][..],
            &["profile", "save", "--file", "a.json", "--file", "b.json"][..],
            &["profile", "save", "--ovpn-file"][..],
            &["profile", "save", "--ovpn-file", "v.ovpn"][..],
            &["profile", "save", "--file", "a.json", "--ovpn-file"][..],
            &["profile", "save", "--file", "a.json", "extra"][..],
            &["profile", "save", "--bogus", "x"][..],
            &["profile", "save", "--file", ""][..],
            &["profile", "set-secrets"][..],
            &["profile", "set-secrets", "Alpha", "extra"][..],
            &["profile", "set-secrets", "Alpha", "--password", "x"][..],
            &["ovpn"][..],
            &["ovpn", "bogus"][..],
            &["ovpn", "inspect"][..],
            &["ovpn", "inspect", "--json"][..],
            &["ovpn", "inspect", "--file"][..],
            &["ovpn", "inspect", "--file", "a.ovpn", "--file", "b.ovpn"][..],
            &["ovpn", "inspect", "--file", "a.ovpn", "--json", "--json"][..],
            &["ovpn", "inspect", "--file", "a.ovpn", "extra"][..],
            &["ovpn", "inspect", "a.ovpn"][..],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn new_request_lines_carry_the_bridge_commands() {
        let profile: serde_json::Value = serde_json::from_str(GAMMA_PROFILE).unwrap();
        assert_eq!(
            request_command(&save_profile_with_ovpn_line(&profile, Some(OVPN_FIXTURE))),
            serde_json::json!({"type": "save_profile", "profile": profile, "ovpn_config": OVPN_FIXTURE})
        );
        assert_eq!(
            request_command(&save_profile_with_ovpn_line(&profile, None)),
            serde_json::json!({"type": "save_profile", "profile": profile})
        );
        assert_eq!(
            request_command(&inspect_ovpn_line(OVPN_FIXTURE)),
            serde_json::json!({"type": "inspect_ovpn", "content": OVPN_FIXTURE})
        );
        assert_eq!(
            request_command(&save_secrets_line(
                "fixture-a",
                FIXTURE_PASSWORD,
                "fixture-psk"
            )),
            serde_json::json!({"type": "save_secrets", "id": "fixture-a", "password": FIXTURE_PASSWORD, "psk": "fixture-psk"})
        );
    }

    #[test]
    fn profile_save_sends_the_document_and_ovpn_config_and_prints_id_and_name() {
        let files = fake_files(&[("gamma.json", GAMMA_PROFILE), ("vpn.ovpn", OVPN_FIXTURE)]);
        let inputs = fake_inputs(&files, b"", false);
        let after = snapshot(&vpn(GAMMA_PROFILE, "off"), false);
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(after)]);
        let output = script
            .run_with(
                Action::ProfileSave {
                    file: "gamma.json".to_owned(),
                    ovpn_file: Some("vpn.ovpn".to_owned()),
                },
                &inputs,
            )
            .unwrap();
        assert_eq!(output, "fixture-c\tGamma\n");
        let lines = script.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            request_command(&lines[1]),
            serde_json::json!({
                "type": "save_profile",
                "profile": serde_json::from_str::<serde_json::Value>(GAMMA_PROFILE).unwrap(),
                "ovpn_config": OVPN_FIXTURE,
            })
        );
        // Without --ovpn-file the command carries no ovpn_config at all.
        let script = Scripted::new(vec![
            Ok(fixture_snapshot()),
            Ok(snapshot(&vpn(GAMMA_PROFILE, "off"), false)),
        ]);
        let output = script
            .run_with(
                Action::ProfileSave {
                    file: "gamma.json".to_owned(),
                    ovpn_file: None,
                },
                &inputs,
            )
            .unwrap();
        assert_eq!(output, "fixture-c\tGamma\n");
        let command = request_command(&script.lines()[1]);
        assert!(command.get("ovpn_config").is_none(), "{command}");
    }

    #[test]
    fn profile_save_refuses_demo_mode_before_sending_the_save() {
        let files = fake_files(&[("gamma.json", GAMMA_PROFILE)]);
        let inputs = fake_inputs(&files, b"", false);
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let failure = script
            .run_with(
                Action::ProfileSave {
                    file: "gamma.json".to_owned(),
                    ovpn_file: None,
                },
                &inputs,
            )
            .unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "demo_mode"),
            "{failure:?}"
        );
        assert_eq!(script.lines().len(), 1);
    }

    #[test]
    fn profile_save_refuses_oversize_and_unparsable_documents_before_any_socket_contact() {
        let oversize = format!(
            r#"{{"id":"fixture-c","name":"{}","kind":"ovpn"}}"#,
            "x".repeat(66_000)
        );
        for (content, code) in [
            (oversize.as_str(), "too_large"),
            ("not json", "invalid_profile"),
            (r#"{"name":"Gamma"}"#, "invalid_profile"),
            (r#"{"id":""}"#, "invalid_profile"),
        ] {
            let files = fake_files(&[("gamma.json", content)]);
            let inputs = fake_inputs(&files, b"", false);
            let script = Scripted::new(vec![]);
            let failure = script
                .run_with(
                    Action::ProfileSave {
                        file: "gamma.json".to_owned(),
                        ovpn_file: None,
                    },
                    &inputs,
                )
                .unwrap_err();
            assert!(
                matches!(&failure, Failure::Code(got) if got == code),
                "{content:.40}: {failure:?}"
            );
            assert!(script.lines().is_empty(), "{content:.40}");
        }
    }

    #[test]
    fn ovpn_inspect_prints_name_gateway_port_and_the_object_as_json() {
        let files = fake_files(&[("vpn.ovpn", OVPN_FIXTURE)]);
        let inputs = fake_inputs(&files, b"", false);
        let script = Scripted::new(vec![Ok(ovpn_reply())]);
        let output = script
            .run_with(
                Action::OvpnInspect {
                    file: "vpn.ovpn".to_owned(),
                    json: false,
                },
                &inputs,
            )
            .unwrap();
        assert_eq!(output, "Fixture\tvpn.example.test\t1194\n");
        // One request only: a read-only verb makes no snapshot/demo check.
        let lines = script.lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "inspect_ovpn", "content": OVPN_FIXTURE})
        );
        let script = Scripted::new(vec![Ok(ovpn_reply())]);
        let output = script
            .run_with(
                Action::OvpnInspect {
                    file: "vpn.ovpn".to_owned(),
                    json: true,
                },
                &inputs,
            )
            .unwrap();
        let printed: serde_json::Value = serde_json::from_str(output.trim_end()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({"name": "Fixture", "gateway": "vpn.example.test", "port": 1194})
        );
        // `-` reads the same document from stdin.
        let stdin_files = fake_files(&[]);
        let stdin_inputs = fake_inputs(&stdin_files, OVPN_FIXTURE.as_bytes(), false);
        let script = Scripted::new(vec![Ok(ovpn_reply())]);
        let output = script
            .run_with(
                Action::OvpnInspect {
                    file: "-".to_owned(),
                    json: false,
                },
                &stdin_inputs,
            )
            .unwrap();
        assert_eq!(output, "Fixture\tvpn.example.test\t1194\n");
    }

    #[test]
    fn ovpn_inspect_refuses_an_oversize_document_before_any_socket_contact() {
        let oversize = "x".repeat(MAX_OVPN_BYTES + 1);
        let files = fake_files(&[("vpn.ovpn", &oversize)]);
        let inputs = fake_inputs(&files, b"", false);
        // A reply is queued so a missing cap shows up as a wrong success,
        // not as a drained fixture.
        let script = Scripted::new(vec![Ok(ovpn_reply())]);
        let failure = script
            .run_with(
                Action::OvpnInspect {
                    file: "vpn.ovpn".to_owned(),
                    json: false,
                },
                &inputs,
            )
            .unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "too_large"),
            "{failure:?}"
        );
        assert!(script.lines().is_empty());
    }

    #[test]
    fn set_secrets_stores_without_ever_printing_the_values() {
        let stdin = br#"{"password":"fixture-password","psk":"fixture-psk"}"#;
        let files = fake_files(&[]);
        let inputs = fake_inputs(&files, stdin, false);
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(stored_snapshot())]);
        let output = script
            .run_with(
                Action::ProfileSetSecrets {
                    profile: "Alpha".to_owned(),
                },
                &inputs,
            )
            .unwrap();
        assert_eq!(output, "fixture-a\tstored\n");
        assert!(!output.contains(FIXTURE_PASSWORD), "{output}");
        assert!(!output.contains("fixture-psk"), "{output}");
        assert_eq!(
            request_command(&script.lines()[1]),
            serde_json::json!({"type": "save_secrets", "id": "fixture-a", "password": FIXTURE_PASSWORD, "psk": "fixture-psk"})
        );
        // An app-side refusal reports the code only, never the secret.
        let error_reply = r#"{"protocol":1,"reply":{"id":"ctl-test","error":"invalid_secret"}}"#;
        let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(error_reply.to_owned())]);
        let failure = script
            .run_with(
                Action::ProfileSetSecrets {
                    profile: "Alpha".to_owned(),
                },
                &inputs,
            )
            .unwrap_err();
        assert_eq!(failure.message(), "invalid_secret");
        assert!(!failure.message().contains(FIXTURE_PASSWORD));
    }

    #[test]
    fn set_secrets_psk_may_be_absent_and_bad_documents_name_no_secret() {
        let files = fake_files(&[]);
        for (stdin, stored_psk) in [
            (&br#"{"password":"fixture-password"}"#[..], ""),
            (&br#"{"password":"fixture-password","psk":""}"#[..], ""),
        ] {
            let inputs = fake_inputs(&files, stdin, false);
            let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(stored_snapshot())]);
            let output = script
                .run_with(
                    Action::ProfileSetSecrets {
                        profile: "fixture-a".to_owned(),
                    },
                    &inputs,
                )
                .unwrap();
            assert_eq!(output, "fixture-a\tstored\n");
            assert_eq!(request_command(&script.lines()[1])["psk"], stored_psk);
        }
        for stdin in [
            &br#"{"password":"fixture-password""#[..],
            &br#"{"password":42}"#[..],
            &br#"{}}"#[..],
            &b"fixture-password"[..],
        ] {
            let inputs = fake_inputs(&files, stdin, false);
            let script = Scripted::new(vec![Ok(fixture_snapshot())]);
            let failure = script
                .run_with(
                    Action::ProfileSetSecrets {
                        profile: "Alpha".to_owned(),
                    },
                    &inputs,
                )
                .unwrap_err();
            assert_eq!(
                failure.message(),
                "invalid_secret",
                "{:.40}",
                String::from_utf8_lossy(stdin)
            );
            assert!(!failure.message().contains(FIXTURE_PASSWORD));
            // Only the snapshot that resolved the profile was sent.
            assert_eq!(script.lines().len(), 1);
        }
    }

    #[test]
    fn set_secrets_refuses_a_tty_as_a_usage_error_before_any_socket_contact() {
        let stdin = br#"{"password":"fixture-password"}"#;
        let files = fake_files(&[]);
        let inputs = fake_inputs(&files, stdin, true);
        let script = Scripted::new(vec![]);
        let failure = script
            .run_with(
                Action::ProfileSetSecrets {
                    profile: "Alpha".to_owned(),
                },
                &inputs,
            )
            .unwrap_err();
        assert!(matches!(&failure, Failure::Usage(_)), "{failure:?}");
        assert_eq!(exit_code(&failure), 2);
        assert!(failure.message().contains("stdin"), "{}", failure.message());
        assert!(!failure.message().contains(FIXTURE_PASSWORD));
        assert!(script.lines().is_empty());
    }

    #[test]
    fn set_secrets_refuses_demo_mode_before_reading_stdin() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let read = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&read);
        let inputs = Inputs {
            read_path: Box::new(|_path: &str, _cap: usize| Err(Failure::code("input_unavailable"))),
            read_stdin: Box::new(move |_cap: usize| {
                flag.store(true, Ordering::SeqCst);
                Ok(Zeroizing::new(
                    br#"{"password":"fixture-password"}"#.to_vec(),
                ))
            }),
            stdin_is_tty: false,
            clock: &agent_view::SystemClock,
        };
        let script = Scripted::new(vec![Ok(demo_snapshot())]);
        let failure = script
            .run_with(
                Action::ProfileSetSecrets {
                    profile: "Alpha".to_owned(),
                },
                &inputs,
            )
            .unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "demo_mode"),
            "{failure:?}"
        );
        assert!(
            !read.load(Ordering::SeqCst),
            "stdin must not be read in demo mode"
        );
        assert_eq!(script.lines().len(), 1);
    }

    #[test]
    fn the_real_reader_refuses_directories_fifos_missing_and_oversize_paths() {
        use std::os::unix::fs::DirBuilderExt;
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            % 1_000_000_000;
        let root = PathBuf::from("/tmp").join(format!("vcr{}-{nanos}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let file = root.join("doc.txt");
        std::fs::write(&file, "fixture").unwrap();
        assert_eq!(
            read_path_bytes(file.to_str().unwrap(), 16)
                .unwrap()
                .as_slice(),
            b"fixture"
        );
        for (path, code) in [
            (root.to_str().unwrap(), "not_regular_file"),
            ("/dev/null", "not_regular_file"),
            (root.join("missing").to_str().unwrap(), "input_unavailable"),
        ] {
            let failure = read_path_bytes(path, 16).unwrap_err();
            assert!(
                matches!(&failure, Failure::Code(got) if got == code),
                "{path}: {failure:?}"
            );
        }
        // A FIFO is refused on the opened descriptor, without blocking.
        let fifo = root.join("pipe");
        let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let failure = read_path_bytes(fifo.to_str().unwrap(), 16).unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "not_regular_file"),
            "{failure:?}"
        );
        let failure = read_path_bytes(file.to_str().unwrap(), 4).unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "too_large"),
            "{failure:?}"
        );
    }

    /// Builds the document whose encoded request line is exactly `target`
    /// bytes, by growing or shrinking a filler run until the measured
    /// line lands on the byte. The request id carries a global sequence
    /// whose digit count grows at powers of ten, shifting every later
    /// line by one byte, so the result is only accepted once sixteen
    /// further builds measure the same length: the action under test
    /// builds its line within the next two builds, inside that stable
    /// window.
    fn framed_at<F, M>(build: F, measure: M, target: usize) -> String
    where
        F: Fn(usize) -> String,
        M: Fn(&str) -> usize,
    {
        let mut filler = 0usize;
        'sizing: for _ in 0..32 {
            let document = loop {
                let document = build(filler);
                let len = measure(&document);
                if len == target {
                    break document;
                }
                filler = if len < target {
                    filler + (target - len)
                } else {
                    filler.saturating_sub(len - target)
                };
            };
            for _ in 0..16 {
                let len = measure(&document);
                if len != target {
                    filler = if len < target {
                        filler + (target - len)
                    } else {
                        filler.saturating_sub(len - target)
                    };
                    continue 'sizing;
                }
            }
            return document;
        }
        panic!("could not size a document to a {target}-byte line");
    }

    #[test]
    fn frame_reads_return_zeroizing_buffers() {
        // Compile-level pin: the frame reader hands back zeroizing buffers
        // (the app side of the socket must not hold a plain secret copy),
        // reserved up front for the limit so growth never reallocates.
        let mut data: &[u8] = b"fixture-secret\n";
        let bytes: Zeroizing<Vec<u8>> =
            read_frame(&mut data, MAX_FRAME, None, &mut |_| Ok(())).unwrap();
        assert_eq!(&bytes[..], b"fixture-secret");
        assert!(bytes.capacity() >= MAX_FRAME, "{}", bytes.capacity());
        let mut data: &[u8] = b"fixture-secret\n";
        let line: Zeroizing<String> = read_line_deadline_zeroizing(
            &mut data,
            MAX_FRAME,
            Instant::now() + Duration::from_secs(5),
            &mut |_| Ok(()),
        )
        .unwrap();
        assert_eq!(line.as_str(), "fixture-secret");
    }

    #[test]
    fn profile_save_frame_bound_is_checked_against_the_encoded_line() {
        let document = |filler: usize| {
            format!(
                r#"{{"id":"fixture-c","name":"{}","kind":"ovpn"}}"#,
                "x".repeat(filler)
            )
        };
        let measure = |doc: &str| {
            let profile: serde_json::Value = serde_json::from_str(doc).unwrap();
            save_profile_line(&profile).len()
        };
        for target in [MAX_FRAME - 1, MAX_FRAME] {
            let doc = framed_at(document, measure, target);
            assert!(doc.len() <= MAX_FRAME, "raw document over its read cap");
            let files = fake_files(&[("gamma.json", &doc)]);
            let inputs = fake_inputs(&files, b"", false);
            if target < MAX_FRAME {
                let script = Scripted::new(vec![
                    Ok(snapshot(&vpn(GAMMA_PROFILE, "off"), false)),
                    Ok(snapshot(&vpn(GAMMA_PROFILE, "off"), false)),
                ]);
                let output = script
                    .run_with(
                        Action::ProfileSave {
                            file: "gamma.json".to_owned(),
                            ovpn_file: None,
                        },
                        &inputs,
                    )
                    .unwrap();
                assert!(output.starts_with("fixture-c\t"), "{output:.40}");
                let lines = script.lines();
                assert_eq!(lines.len(), 2);
                assert_eq!(lines[1].len(), target);
            } else {
                let script = Scripted::new(vec![]);
                let failure = script
                    .run_with(
                        Action::ProfileSave {
                            file: "gamma.json".to_owned(),
                            ovpn_file: None,
                        },
                        &inputs,
                    )
                    .unwrap_err();
                assert!(
                    matches!(&failure, Failure::Code(code) if code == "too_large"),
                    "{failure:?}"
                );
                assert!(script.lines().is_empty(), "no line may be exchanged");
            }
        }
    }

    #[test]
    fn set_secrets_frame_bound_is_checked_against_the_encoded_line() {
        let document =
            |filler: usize| format!(r#"{{"password":"{}","psk":""}}"#, "x".repeat(filler));
        let measure = |doc: &str| {
            let secrets: SecretsInput = serde_json::from_str(doc).unwrap();
            save_secrets_line("fixture-a", secrets.password.as_str(), secrets.psk.as_str()).len()
        };
        for target in [MAX_FRAME - 1, MAX_FRAME] {
            let doc = framed_at(document, measure, target);
            assert!(doc.len() <= MAX_FRAME, "raw document over its read cap");
            let files = fake_files(&[]);
            let inputs = fake_inputs(&files, doc.as_bytes(), false);
            if target < MAX_FRAME {
                let script = Scripted::new(vec![Ok(fixture_snapshot()), Ok(stored_snapshot())]);
                let output = script
                    .run_with(
                        Action::ProfileSetSecrets {
                            profile: "Alpha".to_owned(),
                        },
                        &inputs,
                    )
                    .unwrap();
                assert_eq!(output, "fixture-a\tstored\n");
                let lines = script.lines();
                assert_eq!(lines.len(), 2);
                assert_eq!(lines[1].len(), target);
            } else {
                let script = Scripted::new(vec![Ok(fixture_snapshot())]);
                let failure = script
                    .run_with(
                        Action::ProfileSetSecrets {
                            profile: "Alpha".to_owned(),
                        },
                        &inputs,
                    )
                    .unwrap_err();
                assert!(
                    matches!(&failure, Failure::Code(code) if code == "too_large"),
                    "{failure:?}"
                );
                // Only the resolving snapshot went out; the oversize
                // secrets line was never exchanged.
                let lines = script.lines();
                assert_eq!(lines.len(), 1);
                assert_eq!(
                    request_command(&lines[0]),
                    serde_json::json!({"type": "get_snapshot"})
                );
            }
        }
    }

    #[test]
    fn ovpn_inspect_frame_bound_is_checked_against_the_encoded_line() {
        // Each control byte costs one raw byte but six encoded bytes
        // (`\u0001`), so the encoded line can reach the frame bound while
        // the document stays far under the `.ovpn` read cap. The filler
        // count is the encoded size: control bytes contribute six each
        // and the trailing `x` run the remainder, so every length is
        // reachable exactly.
        let document =
            |filler: usize| format!("{}{}", "\u{1}".repeat(filler / 6), "x".repeat(filler % 6));
        let measure = |doc: &str| inspect_ovpn_line(doc).len();
        for target in [MAX_FRAME - 1, MAX_FRAME] {
            let doc = framed_at(document, measure, target);
            assert!(doc.len() <= MAX_OVPN_BYTES, "raw document over its cap");
            let files = fake_files(&[("vpn.ovpn", &doc)]);
            let inputs = fake_inputs(&files, b"", false);
            if target < MAX_FRAME {
                let script = Scripted::new(vec![Ok(ovpn_reply())]);
                script
                    .run_with(
                        Action::OvpnInspect {
                            file: "vpn.ovpn".to_owned(),
                            json: false,
                        },
                        &inputs,
                    )
                    .unwrap();
                let lines = script.lines();
                assert_eq!(lines.len(), 1);
                assert_eq!(lines[0].len(), target);
            } else {
                let script = Scripted::new(vec![]);
                let failure = script
                    .run_with(
                        Action::OvpnInspect {
                            file: "vpn.ovpn".to_owned(),
                            json: false,
                        },
                        &inputs,
                    )
                    .unwrap_err();
                assert!(
                    matches!(&failure, Failure::Code(code) if code == "too_large"),
                    "{failure:?}"
                );
                assert!(script.lines().is_empty(), "no line may be exchanged");
            }
        }
    }

    #[test]
    fn call_refuses_an_oversize_line_from_a_slice_a_action() {
        // `connect` is a slice A verb: it resolves the selector, then sends
        // through `call`, whose frame check must refuse an oversize line
        // before the exchange carries it.
        let huge_id = "x".repeat(MAX_FRAME);
        let profile = format!(r#"{{"id":"{huge_id}","name":"Huge","kind":"ipsec"}}"#);
        let script = Scripted::new(vec![Ok(snapshot(&vpn(&profile, "off"), false))]);
        let failure = script
            .run(Action::Connect {
                profile: huge_id,
                options: AttemptOptions::default(),
            })
            .unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "too_large"),
            "{failure:?}"
        );
        let lines = script.lines();
        assert_eq!(lines.len(), 1, "only the resolving snapshot may go out");
        assert_eq!(
            request_command(&lines[0]),
            serde_json::json!({"type": "get_snapshot"})
        );
    }

    #[test]
    fn set_secrets_for_an_ovpn_profile_with_empty_secrets_reports_no_secret_stored() {
        let files = fake_files(&[]);
        let inputs = fake_inputs(&files, br#"{"password":"","psk":""}"#, false);
        let before = snapshot(&vpn(GAMMA_PROFILE, "off"), false);
        let after = snapshot(&vpn_with_secrets(GAMMA_PROFILE, "off", false, false), false);
        let script = Scripted::new(vec![Ok(before.clone()), Ok(after)]);
        let failure = script
            .run_with(
                Action::ProfileSetSecrets {
                    profile: "Gamma".to_owned(),
                },
                &inputs,
            )
            .unwrap_err();
        // Nothing was stored for this OVPN profile, so `stored` would lie.
        assert_eq!(failure.message(), "no_secret_stored");
        assert_eq!(exit_code(&failure), 1);
        assert_eq!(script.lines().len(), 2);
        // Control: a reply snapshot that does hold a secret says `stored`.
        let stored = snapshot(&vpn_with_secrets(GAMMA_PROFILE, "off", false, true), false);
        let script = Scripted::new(vec![Ok(before), Ok(stored)]);
        let output = script
            .run_with(
                Action::ProfileSetSecrets {
                    profile: "Gamma".to_owned(),
                },
                &inputs,
            )
            .unwrap();
        assert_eq!(output, "fixture-c\tstored\n");
    }

    #[test]
    fn ovpn_inspect_carries_the_reply_detail_for_invalid_ovpn() {
        let files = fake_files(&[("vpn.ovpn", OVPN_FIXTURE)]);
        let inputs = fake_inputs(&files, b"", false);
        let detailed = r#"{"protocol":1,"reply":{"id":"ctl-test","error":"invalid_ovpn","detail":"no_remote"}}"#;
        let script = Scripted::new(vec![Ok(detailed.to_owned())]);
        let failure = script
            .run_with(
                Action::OvpnInspect {
                    file: "vpn.ovpn".to_owned(),
                    json: false,
                },
                &inputs,
            )
            .unwrap_err();
        assert_eq!(failure.message(), "invalid_ovpn: no_remote");
        assert_eq!(exit_code(&failure), 1);
        // Without a detail the code stays bare, as before.
        let bare = r#"{"protocol":1,"reply":{"id":"ctl-test","error":"invalid_ovpn"}}"#;
        let script = Scripted::new(vec![Ok(bare.to_owned())]);
        let failure = script
            .run_with(
                Action::OvpnInspect {
                    file: "vpn.ovpn".to_owned(),
                    json: false,
                },
                &inputs,
            )
            .unwrap_err();
        assert_eq!(failure.message(), "invalid_ovpn");
    }

    #[test]
    fn a_fifo_path_is_refused_without_blocking_on_open() {
        // The single nonblocking open returns at once even with no writer;
        // the descriptor check then refuses the FIFO. (If the open blocked,
        // this test would hang rather than fail.)
        use std::os::unix::fs::DirBuilderExt;
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            % 1_000_000_000;
        let root = PathBuf::from("/tmp").join(format!("vcf{}-{nanos}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let fifo = root.join("pipe");
        let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let failure = read_path_bytes(fifo.to_str().unwrap(), 16).unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "not_regular_file"),
            "{failure:?}"
        );
        // A symlink to a regular file stays valid; a symlink to the FIFO
        // is refused the same way.
        let file = root.join("doc.txt");
        std::fs::write(&file, "fixture").unwrap();
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(
            read_path_bytes(link.to_str().unwrap(), 16)
                .unwrap()
                .as_slice(),
            b"fixture"
        );
        let fifo_link = root.join("fifo-link");
        std::os::unix::fs::symlink(&fifo, &fifo_link).unwrap();
        let failure = read_path_bytes(fifo_link.to_str().unwrap(), 16).unwrap_err();
        assert!(
            matches!(&failure, Failure::Code(code) if code == "not_regular_file"),
            "{failure:?}"
        );
    }

    #[test]
    fn short_and_long_deadlines_match_the_contract() {
        assert_eq!(SHORT_TIMEOUT, Duration::from_secs(15));
        assert_eq!(LONG_TIMEOUT, Duration::from_secs(135));
    }
}
