//! Linux coordination between the writers of VPN network state.
//!
//! Every entry in the registry is named by its claim key: the generation
//! that created it, or the helper-owned `TunName` for OpenVPN. Entries are
//! created, published, suspended and withdrawn under the writer lock. An
//! empty entry is pending or legacy state: it always blocks new setup. A
//! payload that validates against the private `vpnt-lease` schema is a
//! ready claim carrying the tunnel kind and the effective route/DNS scope
//! of that installation (see [`scope`]). Any other non-empty payload is
//! malformed state and also blocks new setup. Payloads are evidence only
//! for the validated filename they are stored under: they carry no owner
//! identity and never establish liveness. A ready claim is persisted
//! state, so a restart cannot treat it as live: the caller must first pair
//! every claim with one of its own live sessions and withdraw stale
//! generations under the lock. Before admitting a sibling over a ready
//! claim, the caller must prove under the same guard that no live local
//! session owns the claim's key and that [`LeaseState::blocks_setup`] is
//! false. [`LeaseScope::conflicts`] is the conservative comparison. A
//! writer can make a narrower route exception only by corroborating it in
//! the kernel. Pending, legacy or malformed entries always block admission.
use std::{
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crate::netd::protocol::TunName;

#[path = "netlease/scope.rs"]
mod scope;

pub use crate::coexistence::{LeaseScope, RouteRange};
use scope::PAYLOAD_LIMIT;
#[cfg(test)]
use scope::{MAX_DNS_DOMAINS, MAX_GATEWAYS, MAX_ROUTES};

const DIRECTORY: &str = "/run/vpnt";
const LOCK: &CStr = c"network-write.lock";
const REGISTRY: &CStr = c"tunnel-leases";
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Tunnel kind carried by a published claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeaseKind {
    /// IPsec (XFRM interface) tunnel planned by `vpnt-tunneld`.
    Ipsec,
    /// Fortinet (pppd) tunnel planned by `vpnt-tunneld`.
    Fortinet,
    /// OpenVPN tun device owned by the `vpnt-helper` netd.
    Openvpn,
}

impl LeaseKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ipsec => "ipsec",
            Self::Fortinet => "fortinet",
            Self::Openvpn => "openvpn",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "ipsec" => Some(Self::Ipsec),
            "fortinet" => Some(Self::Fortinet),
            "openvpn" => Some(Self::Openvpn),
            _ => None,
        }
    }
}

/// Validated typed claim published under one lease key. The claim is
/// evidence only for that filename and never establishes liveness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseClaim {
    /// Lease key (registry filename) the payload was validated under.
    pub name: String,
    /// Kind of tunnel that published the claim.
    pub kind: LeaseKind,
    /// Effective route and DNS scope of the installation.
    pub scope: LeaseScope,
}

/// Registry snapshot taken while holding the writer lock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseState {
    /// Validated ready claims, ascending by name.
    pub ready: Vec<LeaseClaim>,
    /// Empty (pending or legacy) markers, ascending by name.
    pub pending: Vec<String>,
    /// Entries whose payload failed validation, ascending by name.
    pub malformed: Vec<String>,
}

impl LeaseState {
    /// Whether any entry must still block new setup: pending, legacy or
    /// malformed state never became a demonstrable claim.
    pub fn blocks_setup(&self) -> bool {
        !(self.pending.is_empty() && self.malformed.is_empty())
    }
}

pub struct NetworkLock;

impl NetworkLock {
    /// Acquire the shared network writer lock before the absolute deadline.
    pub fn acquire(deadline: Instant) -> io::Result<NetworkGuard> {
        Self::acquire_at(Path::new(DIRECTORY), 0, 0, deadline)
    }

    #[cfg(test)]
    pub(crate) fn acquire_test(path: &Path, deadline: Instant) -> io::Result<NetworkGuard> {
        // SAFETY: geteuid has no preconditions.
        unsafe { Self::acquire_at(path, libc::geteuid(), libc::getegid(), deadline) }
    }

    /// Read the registry as a reader that may not wait for a writer: the same
    /// validated directory and lock file the writer uses, taken shared and
    /// never created here. `Ok(None)` means the read holds no registry
    /// evidence: a writer holds the lock at this instant, or no writer has ever
    /// run (no lock file, so no registry either). A caller on a read-only path
    /// must treat that as the absence of evidence, never as the absence of
    /// tunnels.
    ///
    /// The `read` closure gets a [`RegistryView`] — the classified state and the
    /// reading of one instance's record, with no mutation reachable from it —
    /// and the shared lock is dropped when it returns: a reader cannot keep the
    /// lock, so whatever it returns must not depend on a lock it no longer
    /// holds. Kernel queries belong after this call, not inside it.
    ///
    /// The expectations are the writer's, taken from the reader's own effective
    /// credentials: for the daemon (uid 0, the owner `acquire` requires) they
    /// are the same check.
    pub(crate) fn peek_with<T>(
        path: &Path,
        read: impl FnOnce(&RegistryView<'_>) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        // SAFETY: geteuid and getegid have no preconditions.
        let guard = match unsafe { Self::peek_at(path, libc::geteuid(), libc::getegid()) }? {
            Some(guard) => guard,
            None => return Ok(None),
        };
        read(&RegistryView {
            guard: &guard,
            path,
        })
        .map(Some)
    }

    fn peek_at(path: &Path, owner: u32, group: u32) -> io::Result<Option<NetworkGuard>> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let meta = directory.metadata()?;
        require(meta.is_dir() && meta.uid() == owner && meta.mode() & 0o022 == 0)?;
        // The reader never creates the lock: an absent lock file means no
        // writer state exists to read.
        let lock = match open_at(&directory, LOCK, libc::O_RDONLY, 0) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        validate_file(&lock, owner, false)?;
        // SAFETY: lock is a live descriptor; LOCK_SH with LOCK_NB never blocks.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            // A writer at this instant: the round simply holds no evidence.
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return Ok(None);
            }
            return Err(error);
        }
        Ok(Some(NetworkGuard {
            directory,
            owner,
            group,
            _lock: lock,
        }))
    }

    fn acquire_at(
        path: &Path,
        owner: u32,
        group: u32,
        deadline: Instant,
    ) -> io::Result<NetworkGuard> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let meta = directory.metadata()?;
        require(meta.is_dir() && meta.uid() == owner && meta.mode() & 0o022 == 0)?;

        // Inspect an existing entry without opening a device or following links.
        // The validated parent excludes replacement by unprivileged callers.
        match open_at(&directory, LOCK, libc::O_PATH, 0) {
            Ok(existing) => validate_file(&existing, owner, false)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let lock = open_at(&directory, LOCK, libc::O_CREAT | libc::O_NONBLOCK, 0o600)?;
        validate_file(&lock, owner, false)?;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // SAFETY: lock is a live descriptor; this call never blocks.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                return Ok(NetworkGuard {
                    directory,
                    owner,
                    group,
                    _lock: lock,
                });
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::WouldBlock => thread::sleep(remaining.min(POLL_INTERVAL)),
                io::ErrorKind::Interrupted => {}
                _ => return Err(error),
            }
        }
    }
}

/// Closing the private flock descriptor releases the lock, including on unwind.
pub struct NetworkGuard {
    directory: File,
    owner: u32,
    group: u32,
    _lock: File,
}

/// A reader's view of the registry, held only while the shared lock is held.
/// It exposes the classified state and the reading of one instance's record,
/// and no mutation: an effect on the registry or on the network needs a
/// writer's `NetworkGuard`, which only `acquire` hands out. The view borrows
/// the lock, so a caller cannot hold it past the read it was made for.
pub(crate) struct RegistryView<'g> {
    guard: &'g NetworkGuard,
    path: &'g Path,
}

impl RegistryView<'_> {
    /// The registry exactly as a writer would classify it, with the admission's
    /// own fail-closed reading of a malformed entry.
    pub(crate) fn lease_state(&self) -> io::Result<LeaseState> {
        self.guard.lease_state()
    }

    /// Read one instance's record while the shared lock excludes a writer. The
    /// caller names the record directory and brings its own read of the path,
    /// which sees no mutation method here.
    pub(crate) fn read_record<T>(
        &self,
        records: &str,
        generation: &str,
        read: impl FnOnce(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        read(&self.path.join(records).join(generation))
    }
}

impl NetworkGuard {
    /// Any entry blocks admission. Invalid entries fail closed even if a
    /// different valid entry also exists.
    pub fn tunnels_present(&self) -> io::Result<bool> {
        let Some(dir) = self.registry(false)? else {
            return Ok(false);
        };
        let mut entries = DirectoryEntries::new(&dir)?;
        let mut present = false;
        while let Some(name) = entries.next()? {
            if name == c"." || name == c".." {
                continue;
            }
            require(valid_name(name))?;
            self.validate_entry(&dir, name)?;
            present = true;
        }
        Ok(present)
    }

    /// Publish an empty lease atomically. A sync error after creation leaves
    /// the marker in place so readers continue to block admission.
    pub fn register(&self, name: &str) -> io::Result<()> {
        let name = lease_name(name)?;
        let dir = self.registry(true)?.ok_or(io::ErrorKind::NotFound)?;
        let file = open_at(
            &dir,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        validate_file(&file, self.owner, true)?;
        file.sync_all()?;
        dir.sync_all()?;
        self.directory.sync_all()
    }

    /// Enumerate the registry under the lock: ready claims, pending or
    /// legacy markers and malformed entries. Unsafe filesystem state (a
    /// link, a foreign owner, loose modes, an unexpected file kind) fails
    /// closed like `tunnels_present`. The result is persisted state only:
    /// pairing a claim with a live session, and any coexistence decision over
    /// ready claims, belongs to the caller (see the module docs).
    pub fn lease_state(&self) -> io::Result<LeaseState> {
        let Some(dir) = self.registry(false)? else {
            return Ok(LeaseState::default());
        };
        let mut entries = DirectoryEntries::new(&dir)?;
        let mut state = LeaseState::default();
        while let Some(name) = entries.next()? {
            if name == c"." || name == c".." {
                continue;
            }
            require(valid_name(name))?;
            self.validate_entry(&dir, name)?;
            let mut file = open_at(&dir, name, libc::O_RDONLY, 0)?;
            validate_file(&file, self.owner, true)?;
            let key = lease_key(name)?;
            let mut payload = Vec::new();
            io::Read::by_ref(&mut file)
                .take(PAYLOAD_LIMIT as u64 + 1)
                .read_to_end(&mut payload)?;
            if payload.is_empty() {
                state.pending.push(key);
            } else if payload.len() > PAYLOAD_LIMIT {
                state.malformed.push(key);
            } else {
                match scope::decode(&payload, &key) {
                    Some((kind, scope)) => state.ready.push(LeaseClaim {
                        name: key,
                        kind,
                        scope,
                    }),
                    None => state.malformed.push(key),
                }
            }
        }
        state.ready.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        state.pending.sort_unstable();
        state.malformed.sort_unstable();
        Ok(state)
    }

    /// Turn this key's existing pending marker into a typed claim carrying
    /// the effective scope. The marker must already exist (`register`
    /// first): the protective entry is never absent while a setup is in
    /// flight. The payload is written in place under the lock, so the marker
    /// is never removed or replaced: a crash between the first byte and the
    /// sync leaves an empty or partial entry, and both keep blocking
    /// admission (fail closed). An OpenVPN claim additionally requires a
    /// validated `TunName` key and a nonzero `tun_ifindex`; the other kinds
    /// forbid one. Recovery is `withdraw` of the stale key plus a fresh
    /// registration; publish refuses to overwrite a valid foreign claim
    /// (`AlreadyExists`) or malformed state (`PermissionDenied`) and
    /// converges on `Ok` when a retry meets the very payload it wrote.
    pub fn publish(&self, name: &str, kind: LeaseKind, scope: &LeaseScope) -> io::Result<()> {
        let name = lease_name(name)?;
        if kind == LeaseKind::Openvpn
            && TunName::parse(name.to_str().map_err(|_| invalid())?).is_err()
        {
            return Err(invalid());
        }
        let payload = scope::encode(kind, scope)?;
        let dir = self.registry(false)?.ok_or(io::ErrorKind::NotFound)?;
        self.validate_entry(&dir, &name)?;
        let mut file = open_at(&dir, &name, libc::O_RDWR, 0)?;
        validate_file(&file, self.owner, true)?;
        let mut current = Vec::new();
        io::Read::by_ref(&mut file)
            .take(PAYLOAD_LIMIT as u64 + 1)
            .read_to_end(&mut current)?;
        if !current.is_empty() {
            return if current == payload {
                Ok(())
            } else if scope::decode(&current, lease_key(&name)?.as_str()).is_some() {
                Err(io::ErrorKind::AlreadyExists.into())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            };
        }
        file.write_all(&payload)?;
        file.sync_all()
    }

    /// Return this key's validated claim to the pending empty state, before
    /// any teardown or reconfiguration write. The entry is never removed:
    /// `set_len(0)` leaves the same validated marker, whose empty payload
    /// keeps blocking admission, so no crash window shows a missing marker.
    /// A missing entry is an idempotent no-op (matching `withdraw`, whose
    /// completed-withdrawal repeat is safe); the caller owns the
    /// missing-marker policy of its own flow. Malformed state is not a
    /// validated claim and is refused, never silently erased: recovery of
    /// unvalidated content stays withdraw plus re-registration by name.
    pub fn suspend(&self, name: &str) -> io::Result<()> {
        let name = lease_name(name)?;
        let Some(dir) = self.registry(false)? else {
            return Ok(());
        };
        match self.validate_entry(&dir, &name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        let mut file = open_at(&dir, &name, libc::O_RDWR, 0)?;
        validate_file(&file, self.owner, true)?;
        let mut current = Vec::new();
        io::Read::by_ref(&mut file)
            .take(PAYLOAD_LIMIT as u64 + 1)
            .read_to_end(&mut current)?;
        if current.is_empty() {
            return Ok(());
        }
        if scope::decode(&current, lease_key(&name)?.as_str()).is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        file.set_len(0)?;
        file.sync_all()
    }

    /// Withdraw only a validated entry. Repeating a completed withdrawal is safe.
    pub fn withdraw(&self, name: &str) -> io::Result<()> {
        let name = lease_name(name)?;
        let Some(dir) = self.registry(false)? else {
            return Ok(());
        };
        match self.validate_entry(&dir, &name) {
            Ok(()) => {
                // SAFETY: dir is live and name is a validated single component.
                if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        dir.sync_all()
    }

    fn registry(&self, create: bool) -> io::Result<Option<File>> {
        if create {
            // SAFETY: directory is live and REGISTRY is a single component.
            if unsafe { libc::mkdirat(self.directory.as_raw_fd(), REGISTRY.as_ptr(), 0o700) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
        }
        let dir = match open_at(&self.directory, REGISTRY, libc::O_DIRECTORY, 0) {
            Ok(dir) => dir,
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let meta = dir.metadata()?;
        require(
            meta.is_dir()
                && meta.uid() == self.owner
                && meta.gid() == self.group
                && meta.mode() & 0o7777 == 0o700,
        )?;
        Ok(Some(dir))
    }

    fn validate_entry(&self, dir: &File, name: &CStr) -> io::Result<()> {
        let entry = open_at(dir, name, libc::O_PATH, 0)?;
        validate_file(&entry, self.owner, true)
    }
}

fn require(valid: bool) -> io::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

fn validate_file(file: &File, owner: u32, lease: bool) -> io::Result<()> {
    let meta = file.metadata()?;
    let mode = meta.mode() & 0o7777;
    let permissions = if lease {
        mode == 0o600
    } else {
        mode & 0o7077 == 0
    };
    require(meta.is_file() && meta.uid() == owner && meta.nlink() == 1 && permissions)
}

fn valid_name(name: &CStr) -> bool {
    let bytes = name.to_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn lease_name(name: &str) -> io::Result<CString> {
    CString::new(name)
        .ok()
        .filter(|name| valid_name(name))
        .ok_or_else(invalid)
}

fn lease_key(name: &CStr) -> io::Result<String> {
    Ok(name.to_str().map_err(|_| invalid())?.to_owned())
}

fn open_at(parent: &File, name: &CStr, flags: libc::c_int, mode: libc::c_uint) -> io::Result<File> {
    // SAFETY: parent is live and name is a NUL-terminated single component.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor and File takes ownership.
    Ok(unsafe { File::from_raw_fd(fd) })
}

struct DirectoryEntries(*mut libc::DIR);

impl DirectoryEntries {
    fn new(dir: &File) -> io::Result<Self> {
        let scan = open_at(dir, c".", libc::O_DIRECTORY, 0)?;
        // SAFETY: scan is live and ownership transfers to the stream on success.
        let stream = unsafe { libc::fdopendir(scan.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = scan.into_raw_fd();
        Ok(Self(stream))
    }

    fn next(&mut self) -> io::Result<Option<&CStr>> {
        // SAFETY: errno is thread-local and self owns a valid directory stream.
        unsafe {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(self.0);
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(0) {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            Ok(Some(CStr::from_ptr((*entry).d_name.as_ptr())))
        }
    }
}

impl Drop for DirectoryEntries {
    fn drop(&mut self) {
        // SAFETY: this stream is owned exclusively by self.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(test)]
#[path = "netlease_tests.rs"]
mod tests;
