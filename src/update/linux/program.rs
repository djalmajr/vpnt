//! The one administrator program that installs a signed Linux package.
//!
//! The caller is hostile: it chooses every input byte and the moment it
//! closes. The program takes no argument and no path from the caller, checks
//! the signature before reading the package, works only on a private copy
//! in a root-owned folder it locks, and installs that copy through a
//! separate `systemd-run` unit so the install survives the caller dying.
//! The installed version after the install, not the install's exit code,
//! decides the result.

use super::manifest::{self, Manifest, Refusal, SIGNATURE_SIZE};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, fs::OpenOptionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Exit codes of the program. 126 and 127 belong to `pkexec` and are never
/// used here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitCode {
    Installed,
    Signature,
    Format,
    Package,
    PkgInfo,
    NotInstalled,
    NotNewer,
    Dependency,
    Busy,
    System,
    NotChanged,
    Usage,
}

impl ExitCode {
    pub fn code(self) -> i32 {
        match self {
            Self::Installed => 0,
            Self::Signature => 10,
            Self::Format => 11,
            Self::Package => 12,
            Self::PkgInfo => 13,
            Self::NotInstalled => 14,
            Self::NotNewer => 15,
            Self::Dependency => 16,
            Self::Busy => 17,
            Self::System => 18,
            Self::NotChanged => 20,
            Self::Usage => 64,
        }
    }

    /// The code this program returns, or `None` for one it never uses.
    pub fn from_code(code: i32) -> Option<Self> {
        [
            Self::Installed,
            Self::Signature,
            Self::Format,
            Self::Package,
            Self::PkgInfo,
            Self::NotInstalled,
            Self::NotNewer,
            Self::Dependency,
            Self::Busy,
            Self::System,
            Self::NotChanged,
            Self::Usage,
        ]
        .into_iter()
        .find(|variant| variant.code() == code)
    }

    fn message(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Signature => "bad signature",
            Self::Format => "bad manifest",
            Self::Package => "bad package",
            Self::PkgInfo => "package does not match the manifest",
            Self::NotInstalled => "vpnt is not installed by pacman",
            Self::NotNewer => "package is not a newer version",
            Self::Dependency => "missing dependency",
            Self::Busy => "another update is in progress",
            Self::System => "system failure",
            Self::NotChanged => "installed version did not change",
            Self::Usage => "usage: vpnt-update",
        }
    }
}

/// Every path, owner, key and deadline the program uses. The binary uses
/// only [`production_config`]; tests pass temporary folders and fake tools.
#[derive(Clone, Debug)]
pub struct Config {
    pub pacman: PathBuf,
    pub bsdtar: PathBuf,
    pub vercmp: PathBuf,
    pub systemd_run: PathBuf,
    pub systemctl: PathBuf,
    pub work_dir: PathBuf,
    pub db_lock: PathBuf,
    pub expected_owner: u32,
    pub keys: Vec<[u8; 32]>,
    pub input_timeout: Duration,
    pub query_timeout: Duration,
}

pub fn production_config() -> Config {
    Config {
        pacman: PathBuf::from("/usr/bin/pacman"),
        bsdtar: PathBuf::from("/usr/bin/bsdtar"),
        vercmp: PathBuf::from("/usr/bin/vercmp"),
        systemd_run: PathBuf::from("/usr/bin/systemd-run"),
        systemctl: PathBuf::from("/usr/bin/systemctl"),
        work_dir: PathBuf::from("/run/vpnt-update"),
        db_lock: PathBuf::from("/var/lib/pacman/db.lck"),
        expected_owner: 0,
        keys: manifest::KEYS.to_vec(),
        input_timeout: Duration::from_secs(120),
        query_timeout: Duration::from_secs(10),
    }
}

const UNIT: &str = "vpnt-update.service";
const COPY_PREFIX: &str = "package-";
const COPY_SUFFIX: &str = ".pkg.tar.zst";
const UNIT_POLL: Duration = Duration::from_millis(200);
const PKGINFO_LIMIT: usize = 64 * 1024;
const READ_BUFFER: usize = 64 * 1024;

fn report(code: ExitCode) {
    if code != ExitCode::Installed {
        let _ = writeln!(io::stderr(), "vpnt-update: {}", code.message());
    }
}

/// The entry point of the binary. Usage and the effective uid are checked
/// before a single byte of the input is read.
pub fn run(args: &[OsString], euid: u32, input: &File, config: &Config) -> ExitCode {
    if !args.is_empty() || euid != 0 {
        report(ExitCode::Usage);
        return ExitCode::Usage;
    }
    let deadline = Instant::now() + config.input_timeout;
    let fd = input.as_raw_fd();
    let mut signature = [0; SIGNATURE_SIZE];
    if read_exact(fd, &mut signature, deadline).is_err() {
        return done(ExitCode::Package);
    }
    let mut length = [0; 2];
    if read_exact(fd, &mut length, deadline).is_err() {
        return done(ExitCode::Package);
    }
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > manifest::MANIFEST_LIMIT {
        return done(ExitCode::Format);
    }
    let mut text = vec![0; length];
    if read_exact(fd, &mut text, deadline).is_err() {
        return done(ExitCode::Package);
    }
    let manifest = match manifest::open(&text, &signature, &config.keys) {
        Ok(manifest) => manifest,
        Err(Refusal::Signature) => return done(ExitCode::Signature),
        Err(Refusal::Format) => return done(ExitCode::Format),
    };
    // The work folder is created only after the signature has passed.
    let dir = match open_work_dir(config) {
        Ok(dir) => dir,
        Err(code) => return done(code),
    };
    finish(config, dir, manifest, fd, deadline)
}

fn done(code: ExitCode) -> ExitCode {
    report(code);
    code
}

/// Streams the package into a fresh private copy, checks it, installs it
/// and re-reads the installed version. [`CopyGuard`] deletes the copy on the
/// way out, unless an installation may still read it.
fn finish(config: &Config, dir: File, manifest: Manifest, fd: i32, deadline: Instant) -> ExitCode {
    let code = finish_locked(config, dir, &manifest, fd, deadline);
    done(code)
}

fn finish_locked(
    config: &Config,
    _dir: File,
    manifest: &Manifest,
    fd: i32,
    deadline: Instant,
) -> ExitCode {
    // The caller can kill this program and leave the unit installing: its copy
    // stays where it is until the unit ends.
    if let Err(code) = require_idle(config) {
        return code;
    }
    let (copy_path, mut copy) = match create_copy(&config.work_dir) {
        Ok(created) => created,
        Err(code) => return code,
    };
    let guard = CopyGuard(&copy_path);
    if let Err(code) = stream_package(&mut copy, manifest, fd, deadline) {
        return code;
    }
    drop(copy);
    let pkginfo = match read_pkginfo(config, &copy_path, manifest.version()) {
        Ok(pkginfo) => pkginfo,
        Err(code) => return code,
    };
    let installed = match installed_version(config) {
        Ok(installed) => installed,
        Err(code) => return code,
    };
    if let Err(code) = require_newer(config, manifest.version(), &installed) {
        return code;
    }
    if let Err(code) = check_dependencies(config, &pkginfo.depends) {
        return code;
    }
    if let Err(code) = require_idle(config) {
        return code;
    }
    match install(config, &copy_path) {
        Ok(true) => {}
        // The next request removes it, once no installation is running.
        Ok(false) => std::mem::forget(guard),
        Err(code) => return code,
    }
    match installed_version(config) {
        Ok(version) if version == manifest.version() => ExitCode::Installed,
        _ => ExitCode::NotChanged,
    }
}

/// Deletes the copy when the scope ends, whatever the outcome was.
struct CopyGuard<'a>(&'a Path);

impl Drop for CopyGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

/// Neither another `pacman` nor an installation of ours is running.
fn require_idle(config: &Config) -> Result<(), ExitCode> {
    match fs::symlink_metadata(&config.db_lock) {
        Ok(_) => return Err(ExitCode::Busy),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(ExitCode::System),
    }
    match is_installing(config) {
        Some(false) => Ok(()),
        Some(true) => Err(ExitCode::Busy),
        None => Err(ExitCode::System),
    }
}

/// `None` when systemd does not say.
fn is_installing(config: &Config) -> Option<bool> {
    // The exit code is not zero for a unit that is not active.
    let outcome = query(
        config,
        &config.systemctl,
        &["is-active", UNIT],
        PKGINFO_LIMIT,
    )
    .ok()?;
    match outcome.stdout.trim_ascii() {
        b"inactive" | b"failed" | b"unknown" => Some(false),
        b"" => None,
        _ => Some(true),
    }
}

fn open_work_dir(config: &Config) -> Result<File, ExitCode> {
    let path = &config.work_dir;
    let c_path = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| ExitCode::System)?;
    // SAFETY: c_path is a live NUL-terminated path; mkdir only creates.
    let created = unsafe { libc::mkdir(c_path.as_ptr(), 0o700) };
    if created != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(ExitCode::System);
        }
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ExitCode::System)?;
    let meta = dir.metadata().map_err(|_| ExitCode::System)?;
    if !meta.is_dir() || meta.uid() != config.expected_owner || meta.mode() & 0o7777 != 0o700 {
        return Err(ExitCode::System);
    }
    // SAFETY: dir is a live descriptor; LOCK_NB never blocks.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            ExitCode::Busy
        } else {
            ExitCode::System
        });
    }
    Ok(dir)
}

/// A new file with a name of its own, so that nothing ever writes to a path
/// that an installation may be reading. What a killed run left goes away here.
fn create_copy(work_dir: &Path) -> Result<(PathBuf, File), ExitCode> {
    for entry in fs::read_dir(work_dir).map_err(|_| ExitCode::System)? {
        let entry = entry.map_err(|_| ExitCode::System)?;
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(COPY_PREFIX.as_bytes()) {
            fs::remove_file(entry.path()).map_err(|_| ExitCode::System)?;
        }
    }
    let mut random = [0_u8; 16];
    // SAFETY: random is live and writable for its length.
    let read = unsafe { libc::getrandom(random.as_mut_ptr().cast(), random.len(), 0) };
    if usize::try_from(read) != Ok(random.len()) {
        return Err(ExitCode::System);
    }
    let name = u128::from_ne_bytes(random);
    let path = work_dir.join(format!("{COPY_PREFIX}{name:032x}{COPY_SUFFIX}"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| ExitCode::System)?;
    Ok((path, file))
}

fn stream_package(
    copy: &mut File,
    manifest: &Manifest,
    fd: i32,
    deadline: Instant,
) -> Result<(), ExitCode> {
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let mut buffer = [0; READ_BUFFER];
    while written < manifest.size() {
        let want = usize::try_from((manifest.size() - written).min(READ_BUFFER as u64))
            .map_err(|_| ExitCode::System)?;
        match read_chunk(fd, &mut buffer[..want], deadline) {
            Ok(0) | Err(()) => return Err(ExitCode::Package),
            Ok(read) => {
                copy.write_all(&buffer[..read])
                    .map_err(|_| ExitCode::System)?;
                hasher.update(&buffer[..read]);
                written += read as u64;
            }
        }
    }
    // The input must end here: one more byte is a refusal, an open pipe
    // that never closes runs into the single deadline.
    match read_chunk(fd, &mut [0; 1], deadline) {
        Ok(0) => {}
        _ => return Err(ExitCode::Package),
    }
    if hasher.finalize().as_slice() != manifest.sha256() {
        return Err(ExitCode::Package);
    }
    Ok(())
}

pub(super) struct PkgInfo {
    pub(super) depends: Vec<String>,
}

fn read_pkginfo(config: &Config, copy: &Path, expected_version: &str) -> Result<PkgInfo, ExitCode> {
    let copy = copy.to_str().ok_or(ExitCode::PkgInfo)?.to_owned();
    let Some(outcome) = query(
        config,
        &config.bsdtar,
        &["-xOf", &copy, ".PKGINFO"],
        PKGINFO_LIMIT,
    )
    .ok()
    .filter(|outcome| outcome.success) else {
        return Err(ExitCode::PkgInfo);
    };
    parse_pkginfo(&outcome.stdout, expected_version)
}

pub(super) fn parse_pkginfo(output: &[u8], expected_version: &str) -> Result<PkgInfo, ExitCode> {
    let Ok(text) = std::str::from_utf8(output) else {
        return Err(ExitCode::PkgInfo);
    };
    let mut pkgname = Vec::new();
    let mut pkgver = Vec::new();
    let mut arch = Vec::new();
    let mut depends = Vec::new();
    for line in text.split('\n') {
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        match key {
            "pkgname" => pkgname.push(value),
            "pkgver" => pkgver.push(value),
            "arch" => arch.push(value),
            "depend" => depends.push(value.to_owned()),
            _ => {}
        }
    }
    if single_value(&pkgname) != Some("vpnt")
        || single_value(&pkgver) != Some(expected_version)
        || single_value(&arch) != Some("x86_64")
    {
        return Err(ExitCode::PkgInfo);
    }
    Ok(PkgInfo { depends })
}

fn single_value<'a>(values: &[&'a str]) -> Option<&'a str> {
    if values.len() == 1 {
        values.first().copied()
    } else {
        None
    }
}

fn installed_version(config: &Config) -> Result<String, ExitCode> {
    let Some(outcome) = query(config, &config.pacman, &["-Q", "vpnt"], PKGINFO_LIMIT)
        .ok()
        .filter(|outcome| outcome.success)
    else {
        return Err(ExitCode::NotInstalled);
    };
    let Ok(text) = std::str::from_utf8(&outcome.stdout) else {
        return Err(ExitCode::NotInstalled);
    };
    let mut parts = text.split_whitespace();
    let (Some(name), Some(version), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ExitCode::NotInstalled);
    };
    if name != "vpnt" || !valid_pkgver(version) {
        return Err(ExitCode::NotInstalled);
    }
    Ok(version.to_owned())
}

fn valid_pkgver(text: &str) -> bool {
    let Some((version, revision)) = text.split_once('-') else {
        return false;
    };
    if revision.is_empty()
        || !revision.bytes().all(|byte| byte.is_ascii_digit())
        || (revision.len() > 1 && revision.starts_with('0'))
    {
        return false;
    }
    let Ok(revision) = revision.parse::<u32>() else {
        return false;
    };
    let Some(parsed) = crate::update::Version::parse(version) else {
        return false;
    };
    (1..=65535).contains(&revision) && format!("{parsed}-{revision}") == text
}

fn require_newer(config: &Config, new: &str, installed: &str) -> Result<(), ExitCode> {
    let outcome = query(config, &config.vercmp, &[new, installed], PKGINFO_LIMIT)
        .ok()
        .filter(|outcome| outcome.success)
        .ok_or(ExitCode::System)?;
    match outcome.stdout.trim_ascii() {
        b"1" => Ok(()),
        b"0" | b"-1" => Err(ExitCode::NotNewer),
        _ => Err(ExitCode::System),
    }
}

fn check_dependencies(config: &Config, depends: &[String]) -> Result<(), ExitCode> {
    for depend in depends {
        let Some(outcome) = query(config, &config.pacman, &["-T", depend], PKGINFO_LIMIT)
            .ok()
            .filter(|outcome| outcome.success)
        else {
            return Err(ExitCode::Dependency);
        };
        if !outcome.stdout.is_empty() {
            return Err(ExitCode::Dependency);
        }
    }
    Ok(())
}

/// Whether the installation surely ended. Without that, `pacman` may still read
/// the copy.
fn install(config: &Config, copy: &Path) -> Result<bool, ExitCode> {
    let copy = copy.to_str().ok_or(ExitCode::System)?;
    let mut command = base_command(&config.systemd_run);
    command.args([
        "--quiet",
        "--wait",
        "--collect",
        "--unit=vpnt-update",
        "--",
        config.pacman.to_str().ok_or(ExitCode::System)?,
        "-U",
        "--noconfirm",
        "--",
        copy,
    ]);
    // Nobody reads it, and a full pipe would stop the wait.
    command.stdout(Stdio::null());
    let mut child = command.spawn().map_err(|_| ExitCode::System)?;
    // The installed version after this decides the result, not the exit
    // code of the unit; a wait error is decided by the re-read too.
    // Killed, it says nothing about the unit, which may even start later.
    let mut has_run = child.wait().is_ok_and(|status| status.code().is_some());
    let mut give_up = Instant::now() + config.query_timeout;
    loop {
        match is_installing(config) {
            Some(true) => {
                has_run = true;
                give_up = Instant::now() + config.query_timeout;
            }
            Some(false) if has_run => return Ok(true),
            _ if Instant::now() >= give_up => return Ok(false),
            _ => {}
        }
        std::thread::sleep(UNIT_POLL);
    }
}

struct Outcome {
    success: bool,
    stdout: Vec<u8>,
}

/// Runs one query with a clean environment, an empty input, a fixed
/// working folder and the query deadline. A program that runs past the
/// deadline, prints more than `limit`, or cannot be started is refused by
/// the caller with that call's code.
fn query(config: &Config, program: &Path, args: &[&str], limit: usize) -> Result<Outcome, ()> {
    let mut command = base_command(program);
    command.args(args);
    let mut child = command.spawn().map_err(|_| ())?;
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    };
    let deadline = Instant::now() + config.query_timeout;
    let mut output = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        if Instant::now() >= deadline {
            stop_child(&mut child);
            return Err(());
        }
        let mut ready = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: stdout is a live descriptor in a live structure.
        let ready = unsafe { libc::poll(&mut ready, 1, 50) };
        if ready < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            stop_child(&mut child);
            return Err(());
        }
        if ready == 0 {
            continue;
        }
        match stdout.read(&mut buffer) {
            Ok(0) => match child.try_wait() {
                Ok(Some(status)) => {
                    return Ok(Outcome {
                        success: status.success(),
                        stdout: output,
                    });
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => {
                    stop_child(&mut child);
                    return Err(());
                }
            },
            Ok(read) if output.len() + read > limit => {
                stop_child(&mut child);
                return Err(());
            }
            Ok(read) => output.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                stop_child(&mut child);
                return Err(());
            }
        }
    }
}

fn stop_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn base_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: the umask change is single-threaded child setup before exec.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    command
}

/// Reads exactly `buffer.len()` bytes, waiting on `poll` with the single
/// deadline. Any short read, error or timeout is one failure.
fn read_exact(fd: i32, buffer: &mut [u8], deadline: Instant) -> Result<(), ()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(());
        }
        let mut ready = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd is a live descriptor in a live structure.
        let ready = unsafe {
            libc::poll(
                &mut ready,
                1,
                i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX),
            )
        };
        if ready == 0 {
            return Err(());
        }
        if ready < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(());
        }
        // SAFETY: buffer[filled..] is live and writable for its length.
        let read = unsafe {
            libc::read(
                fd,
                buffer[filled..].as_mut_ptr() as *mut libc::c_void,
                buffer.len() - filled,
            )
        };
        if read > 0 {
            filled += read as usize;
        } else if read < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        } else {
            return Err(());
        }
    }
    Ok(())
}

/// Reads one chunk, waiting on `poll` with the single deadline. Returns 0
/// only at end of input.
fn read_chunk(fd: i32, buffer: &mut [u8], deadline: Instant) -> Result<usize, ()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(());
    }
    let mut ready = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: fd is a live descriptor in a live structure.
    let ready = unsafe {
        libc::poll(
            &mut ready,
            1,
            i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX),
        )
    };
    if ready == 0 {
        return Err(());
    }
    if ready < 0 {
        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            return read_chunk(fd, buffer, deadline);
        }
        return Err(());
    }
    // SAFETY: buffer is live and writable for its length.
    let read = unsafe { libc::read(fd, buffer.as_mut_ptr() as *mut libc::c_void, buffer.len()) };
    if read >= 0 {
        Ok(read as usize)
    } else if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
        read_chunk(fd, buffer, deadline)
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests;
