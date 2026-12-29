use super::*;
use crate::helper::{paths, server::caller::Caller};
use std::{
    ffi::{CStr, OsString},
    os::fd::{FromRawFd, OwnedFd},
};
pub(super) mod channel;
/// Activation derives its payload from the root-owned staging executable, never
/// a caller-supplied path, uid, environment variable or working directory.
pub fn activate_staged() -> Result<Outcome, Error> {
    root()?;
    let executable = std::env::current_exe().map_err(|_| Error::UntrustedPath)?;
    let directory = executable
        .parent()
        .and_then(Path::parent)
        .ok_or(Error::UntrustedPath)?;
    let staging = Path::new(crate::helper::paths::STAGING);
    if directory.parent() != Some(staging) || executable != directory.join("adapters/installer") {
        return Err(Error::UntrustedPath);
    }
    let payload = Payload::inspect(directory, 0)?;
    if directory.file_name().and_then(|n| n.to_str()) != Some(&payload.summary().id) {
        return Err(Error::Integrity);
    }
    minimum(&payload.summary().minimum_macos)?;
    system().activate(&payload)
}

/// The standalone installer has not created or aliased stdin yet.
///
/// # Safety
/// FD 0 must be unowned; this consumes its anonymous Unix capability once.
pub unsafe fn remove_inherited() -> Result<(), Error> {
    root()?;
    if std::env::current_exe().map_err(|_| Error::UntrustedPath)? != Path::new(paths::INSTALLER) {
        return Err(Error::UntrustedPath);
    }
    if unsafe { libc::fcntl(0, libc::F_GETFD) } < 0 {
        return Err(Error::PermissionDenied);
    }
    let caller =
        Caller::from_fd(unsafe { OwnedFd::from_raw_fd(0) }).map_err(|_| Error::PermissionDenied)?;
    let sudo_uid = crate::helper::server::caller::sudo_uid_from(|key| std::env::var_os(key));
    channel::serve(caller, &mut system(), channel::Action::Remove { sudo_uid })
}

/// Serve enrollment on the authenticated capability inherited by the helper.
pub(crate) fn enroll_inherited(caller: Caller, sudo_uid: Option<OsString>) -> Result<(), Error> {
    admitted_root()?;
    if std::env::current_exe().map_err(|_| Error::UntrustedPath)? != Path::new(paths::HELPER) {
        return Err(Error::UntrustedPath);
    }
    channel::serve(caller, &mut system(), channel::Action::Enroll { sudo_uid })
}

// Test seam: lets a fixture pass the root check so the installed-executable
// check after it is reachable. Only compiled into tests; other builds call
// `root()` unchanged.
#[cfg(test)]
thread_local! {
    pub(super) static ROOT_ADMITTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn admitted_root() -> Result<(), Error> {
    #[cfg(test)]
    if ROOT_ADMITTED.get() {
        return Ok(());
    }
    root()
}

pub(super) fn account(uid: u32) -> Result<bool, Error> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut storage = [0u8; 16_384];
    let mut result = std::ptr::null_mut();
    // SAFETY: getpwuid_r receives a writable passwd, output pointer and buffer.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            storage.as_mut_ptr().cast(),
            storage.len(),
            &mut result,
        )
    };
    let returned_uid = (status == 0 && !result.is_null()).then(|| {
        // SAFETY: a successful non-null result initialized the passwd record.
        unsafe { entry.assume_init() }.pw_uid
    });
    account_result(uid, status, returned_uid)
}

// getpwuid_r returns success with a null result for a missing account.
// Every nonzero status, including an undersized buffer, is inconclusive.
pub(super) fn account_result(
    uid: u32,
    status: libc::c_int,
    returned_uid: Option<u32>,
) -> Result<bool, Error> {
    match (status, returned_uid) {
        (0, None) => Ok(false),
        (0, Some(found)) if found == uid => Ok(true),
        _ => Err(Error::AccountLookup),
    }
}
pub(crate) fn admit_uid(uid: u32) -> Result<(String, bool), Error> {
    root()?;
    admitted_details(&Tree::system(), uid)
}
#[cfg(test)]
pub(super) fn admit(tree: &Tree, uid: u32) -> Result<(), Error> {
    admitted_build(tree, uid).map(|_| ())
}
#[cfg(test)]
pub(super) fn admitted_build(tree: &Tree, uid: u32) -> Result<String, Error> {
    admitted_details(tree, uid).map(|(build, _)| build)
}
pub(super) fn admitted_details(tree: &Tree, uid: u32) -> Result<(String, bool), Error> {
    payload::files::directory(&tree.state, tree.owner, true)?;
    if Journal::pending(tree)? {
        return Err(Error::RecoveryRequired);
    }
    let receipt = Receipt::load(tree)?.ok_or(Error::Conflict)?;
    if receipt.app_version != crate::identifiers::COMPONENT_VERSION
        || !receipt.users.contains_key(&uid)
    {
        return Err(Error::PermissionDenied);
    }
    if !tree.account_exists(uid)? {
        return Err(Error::PermissionDenied);
    }
    receipt.verify(tree)?;
    let sole_owner = receipt.users.len() == 1 && receipt.users.contains_key(&uid);
    Ok((receipt.build, sole_owner))
}
fn minimum(required: &str) -> Result<(), Error> {
    let mut bytes = [0u8; 64];
    let mut len = bytes.len();
    if unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || len > bytes.len()
    {
        return Err(Error::Incompatible);
    }
    let actual = CStr::from_bytes_until_nul(&bytes[..len])
        .map_err(|_| Error::Incompatible)?
        .to_str()
        .map_err(|_| Error::Incompatible)?;
    fn parts(s: &str) -> Result<[u32; 3], Error> {
        if !tree::version_ok(s) {
            return Err(Error::Incompatible);
        }
        let mut parts = [0; 3];
        for (i, p) in s.split('.').enumerate() {
            parts[i] = p.parse().map_err(|_| Error::Incompatible)?;
        }
        Ok(parts)
    }
    if parts(actual)? < parts(required)? {
        return Err(Error::Incompatible);
    }
    Ok(())
}
