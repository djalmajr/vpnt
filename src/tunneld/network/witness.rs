//! Private, immutable IPsec ownership evidence for cleanup.
//!
//! A versioned, bounded record of the normalized selectors the backend
//! accepted in `select_routes`, published next to the receipt in the same
//! private generation directory. This slice only defines and persists the
//! schema: nothing here creates or removes routes, leases or receipts, and
//! the receipt remains the authority for the generation's operations.
use super::super::protocol::CidrV4;
use super::{
    MAX_IPSEC_ROUTES, MAX_REQID, Namespace, Receipt, SetupCancellation, contains, invalid,
    valid_generation,
};
use crate::netlease::NetworkGuard;
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};

/// The published basename. The witness lives in the same private directory
/// as the receipt.
pub const WITNESS: &str = "witness.json";
/// The reserved temp name. A residual temp is rejected on read.
pub const WITNESS_TEMP: &str = "witness.tmp";

/// The only version this schema writes and accepts. Any other version is a
/// typed error, never an inference.
const VERSION: u32 = 1;

/// The smallest cap that fits the schema: 64 selectors in their largest
/// canonical form plus the fixed identity fields (about 2.9 KiB worst case).
const MAX_WITNESS_BYTES: usize = 4096;

/// The typed evidence record. Deliberately without `Debug` or `Display`:
/// outputs never carry the evidence.
pub struct Witness {
    generation: String,
    boot: String,
    netns: (u64, u64),
    reqid: u16,
    if_id: u32,
    vip: Ipv4Addr,
    selectors: Vec<CidrV4>,
}

impl Witness {
    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn boot(&self) -> &str {
        &self.boot
    }

    pub fn netns(&self) -> (u64, u64) {
        self.netns
    }

    pub fn reqid(&self) -> u16 {
        self.reqid
    }

    pub fn if_id(&self) -> u32 {
        self.if_id
    }

    pub fn vip(&self) -> Ipv4Addr {
        self.vip
    }

    pub fn selectors(&self) -> &[CidrV4] {
        &self.selectors
    }

    /// Build the witness from a receipt whose selectors were just accepted
    /// by `select_routes`. Re-validates the semantics the caller guarantees:
    /// nonempty, no duplicates, within the plan cap, a valid virtual IP and
    /// a coherent reqid/if_id pair.
    fn from_receipt(receipt: &Receipt, vip: Ipv4Addr) -> io::Result<Self> {
        validate_selectors(&receipt.routes)?;
        validate_vip(vip)?;
        Ok(Self {
            generation: receipt.generation.clone(),
            boot: receipt.boot.clone(),
            netns: receipt.netns,
            reqid: receipt.reqid,
            if_id: receipt.if_id,
            vip,
            selectors: receipt.routes.clone(),
        })
    }

    fn to_file(&self) -> WitnessFile {
        WitnessFile {
            version: VERSION,
            backend: Backend::Ipsec,
            generation: self.generation.clone(),
            boot: self.boot.clone(),
            netns: self.netns,
            reqid: self.reqid,
            if_id: self.if_id,
            vip: self.vip,
            selectors: self.selectors.clone(),
        }
    }
}

/// The on-disk schema. Version one binds the IPsec backend only.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WitnessFile {
    version: u32,
    backend: Backend,
    generation: String,
    boot: String,
    netns: (u64, u64),
    reqid: u16,
    if_id: u32,
    vip: Ipv4Addr,
    selectors: Vec<CidrV4>,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Backend {
    Ipsec,
}

/// Semantics shared with the file reader: nonempty, no duplicates and
/// within the plan cap.
fn validate_selectors(selectors: &[CidrV4]) -> io::Result<()> {
    if selectors.is_empty() || selectors.len() > MAX_IPSEC_ROUTES {
        return Err(invalid("witness selectors out of range"));
    }
    if selectors
        .iter()
        .enumerate()
        .any(|(index, selected)| selectors[..index].contains(selected))
    {
        return Err(invalid("witness selectors contain duplicates"));
    }
    Ok(())
}

/// The same rejection as `install_checked`: the virtual IPv4 must be a
/// valid host.
fn validate_vip(vip: Ipv4Addr) -> io::Result<()> {
    if CidrV4::new(vip, 32).is_err() {
        return Err(invalid("invalid virtual IPv4"));
    }
    Ok(())
}

/// Validate a decoded file against the current namespace and the durable
/// plan, and return the typed record. Identity, the version and the fields
/// are all checked here; nothing is inferred.
fn from_file(
    file: WitnessFile,
    directory: &Path,
    plan: &Receipt,
    namespace: &Namespace,
) -> io::Result<Witness> {
    if file.version != VERSION {
        return Err(invalid("unsupported witness version"));
    }
    if !valid_generation(&file.generation)
        || directory.file_name().and_then(|name| name.to_str()) != Some(&file.generation)
        || file.generation != plan.generation
    {
        return Err(invalid("witness identity does not match generation"));
    }
    if file.boot != namespace.boot
        || file.netns != namespace.id
        || file.boot != plan.boot
        || file.netns != plan.netns
    {
        return Err(invalid("witness identity does not match this namespace"));
    }
    if file.reqid == 0
        || file.reqid > MAX_REQID
        || file.if_id != u32::from(file.reqid)
        || file.reqid != plan.reqid
        || file.if_id != plan.if_id
    {
        return Err(invalid("witness identity does not match the plan"));
    }
    validate_vip(file.vip)?;
    if let Some(planned_vip) = plan.vip {
        if file.vip != planned_vip {
            return Err(invalid("witness vip does not match the plan"));
        }
    }
    validate_selectors(&file.selectors)?;
    if !file
        .selectors
        .iter()
        .all(|selected| plan.routes.iter().any(|route| contains(route, selected)))
    {
        return Err(invalid("witness selectors do not match the plan"));
    }
    Ok(Witness {
        generation: file.generation,
        boot: file.boot,
        netns: file.netns,
        reqid: file.reqid,
        if_id: file.if_id,
        vip: file.vip,
        selectors: file.selectors,
    })
}

/// The receipt's identity must tie the witness to the private generation
/// directory: valid generation, name match and coherent reqid/if_id.
fn validate_receipt_directory(directory: &Path, receipt: &Receipt) -> io::Result<()> {
    if !valid_generation(&receipt.generation)
        || directory.file_name().and_then(|name| name.to_str()) != Some(&receipt.generation)
        || receipt.reqid == 0
        || receipt.reqid > MAX_REQID
        || receipt.if_id != u32::from(receipt.reqid)
    {
        return Err(invalid("receipt identity does not match directory"));
    }
    Ok(())
}

/// Abort before and after every blocking step, from the absolute deadline
/// and the existing cancellation check. This never takes the effects
/// guard: publication is deliberately outside it.
fn step(deadline: Instant, cancel: &SetupCancellation) -> io::Result<()> {
    cancel.check()?;
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(())
}

/// Anchor witness operations to the daemon's private generation directory.
fn open_private_directory(
    directory: &Path,
    deadline: Instant,
    cancel: &SetupCancellation,
) -> io::Result<File> {
    step(deadline, cancel)?;
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)?;
    step(deadline, cancel)?;
    let metadata = dir.metadata()?;
    step(deadline, cancel)?;
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o7777 != 0o700 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(dir)
}

/// Open a single component of a validated directory through its fd.
fn open_at(directory: &File, name: &str, flags: libc::c_int) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: directory is live and name is a NUL-terminated single component.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor and File takes ownership.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Exclusive-create the temp file in the validated directory.
fn create_exclusive_temp(directory: &File, name: &str) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: directory is a live descriptor and name is a NUL-terminated
    // single component.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor and File takes ownership.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Best-effort removal of the exclusive temp this call created. A
/// residual temp made by an earlier interrupted publish is never touched.
fn unlink_temp(directory: &File) -> io::Result<()> {
    let name =
        CString::new(WITNESS_TEMP).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: directory is a live descriptor and name is a validated single
    // component.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Atomically publish `intermediate` as `target` without replacing anything,
/// anchored to the private directory. The destination is byte-identical on
/// collision; the durable evidence is never replaced.
fn rename_no_replace(directory: &File, intermediate: &str, target: &str) -> io::Result<()> {
    let intermediate =
        CString::new(intermediate).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let target = CString::new(target).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: both names are valid C strings and no outstanding aliases.
    if unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            intermediate.as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Publish the witness for `receipt` in the same private directory as the
/// receipt. The write is exclusive, the content is durable and the
/// destination is never replaced. This operation deliberately does not
/// take the NetworkGuard: the generation owner publishes before re-acquiring
/// the lock, and the caller re-acquires the guard for the read side. An
/// in-progress syscall may still finish after the deadline: this function
/// never promises to interrupt one.
pub fn publish(
    directory: &Path,
    receipt: &Receipt,
    vip: Ipv4Addr,
    deadline: Instant,
    cancel: &SetupCancellation,
) -> io::Result<()> {
    step(deadline, cancel)?;
    let witness = Witness::from_receipt(receipt, vip)?;
    validate_receipt_directory(directory, receipt)?;
    let dir = open_private_directory(directory, deadline, cancel)?;
    let mut file = create_exclusive_temp(&dir, WITNESS_TEMP)?;
    let mut renamed = false;
    let result = (|| {
        step(deadline, cancel)?;
        file.write_all(&serde_json::to_vec(&witness.to_file())?)?;
        step(deadline, cancel)?;
        file.sync_all()?;
        step(deadline, cancel)?;
        rename_no_replace(&dir, WITNESS_TEMP, WITNESS)?;
        renamed = true;
        step(deadline, cancel)?;
        dir.sync_all()?;
        step(deadline, cancel)
    })();
    if result.is_err() && !renamed {
        // Best-effort cleanup of the exclusive temp this call created.
        // A residual temp made by an earlier interrupted publish is never
        // touched, and it is refused by readers with its content preserved.
        let _ = unlink_temp(&dir);
    }
    result
}

/// Read and validate the witness for `plan`'s generation. Absence is an
/// explicit `None` (compatible with receipts from before the witness
/// existed) — and, like every other step, comes only after the deadline
/// checks, from a valid directory. A residual temp, a broken file, a
/// divergent identity or an unsupported version is a typed error.
pub fn load(
    directory: &Path,
    _guard: &NetworkGuard,
    plan: &Receipt,
    deadline: Instant,
    cancel: &SetupCancellation,
) -> io::Result<Option<Witness>> {
    let dir = open_private_directory(directory, deadline, cancel)?;
    let existing_temp = open_at(&dir, WITNESS_TEMP, libc::O_PATH);
    step(deadline, cancel)?;
    match existing_temp {
        Ok(_) => return Err(invalid("witness temp file is residual")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let opened = open_at(&dir, WITNESS, libc::O_RDONLY | libc::O_NONBLOCK);
    step(deadline, cancel)?;
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    step(deadline, cancel)?;
    let dir_meta = dir.metadata()?;
    step(deadline, cancel)?;
    if !meta.is_file()
        || meta.uid() != dir_meta.uid()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err(invalid("unprotected witness"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_WITNESS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    step(deadline, cancel)?;
    if bytes.len() > MAX_WITNESS_BYTES {
        return Err(invalid("witness exceeds limit"));
    }
    let file: WitnessFile =
        serde_json::from_slice(&bytes).map_err(|_| invalid("invalid witness document"))?;
    step(deadline, cancel)?;
    let namespace = Namespace::current()?;
    step(deadline, cancel)?;
    from_file(file, directory, plan, &namespace).map(Some)
}
