use super::*;
use crate::{
    helper::{paths, runtime::Runtime},
    install::{
        bundle::{Component, signed_policy},
        payload, valid_hash,
    },
};
use std::{fs::File, path::Path, process::Command};
const MAX_PACKAGE: u64 = 300 * 1024 * 1024;
/// The group `admin` of macOS, whose accounts sudo accepts.
const ADMIN: libc::c_int = 80;
const UPDATE_SCRIPT: &str = include_str!("update.sh");
pub(super) struct Plan {
    pub command: Command,
    kind: Kind,
    component: Option<Component>,
    package: Option<File>,
    #[cfg(test)]
    fixture: bool,
}
impl Plan {
    pub fn admit(kind: Kind, by_password: bool) -> Result<Self, Error> {
        let component = if kind == Kind::Install {
            Some(Component::current().map_err(|_| Error::Untrusted)?)
        } else {
            None
        };
        let (command, package) = match kind {
            Kind::Install => {
                let component = component.as_ref().ok_or(Error::Untrusted)?;
                if by_password {
                    let team = component.signed_team().ok_or(Error::Untrusted)?;
                    let file = component.open_package().map_err(|_| Error::Untrusted)?;
                    let size = file.metadata().map_err(|_| Error::Untrusted)?.len();
                    let command = update_command(&component.metadata().package_sha256, size, team)
                        .ok_or(Error::Untrusted)?;
                    (command, Some(file))
                } else {
                    (install_command(component.package()), None)
                }
            }
            Kind::Remove => {
                removal_admission()?;
                (remove_command(), None)
            }
            Kind::Enroll => {
                enrollment_admission()?;
                (enroll_command(), None)
            }
        };
        Ok(Self {
            command,
            kind,
            component,
            package,
            #[cfg(test)]
            fixture: false,
        })
    }
    pub fn revalidate(&self) -> Result<(), Error> {
        #[cfg(test)]
        if self.fixture {
            return Ok(());
        }
        if let Some(c) = &self.component {
            c.revalidate().map_err(|_| Error::Untrusted)
        } else if self.kind == Kind::Enroll {
            enrollment_admission()
        } else {
            removal_admission()
        }
    }
    pub fn installed(&self) -> Result<Receipt, Error> {
        #[cfg(test)]
        if self.fixture {
            return Ok(Receipt::Installed {
                helper_sha256: "a".repeat(64),
            });
        }
        let component = self.component.as_ref().ok_or(Error::Untrusted)?;
        Runtime::verify_helper().map_err(|_| Error::Untrusted)?;
        let bytes = payload::files::read(Path::new(paths::HELPER), 0, 64 * 1024 * 1024)
            .map_err(|_| Error::Untrusted)?;
        if !helper_matches(&bytes, &component.metadata().helper_sha256) {
            return Err(Error::Incompatible);
        }
        Ok(Receipt::Installed {
            helper_sha256: component.metadata().helper_sha256.clone(),
        })
    }
    pub fn take_package(&mut self) -> Option<File> {
        self.package.take()
    }
    #[cfg(test)]
    pub fn fixture(kind: Kind, command: Command) -> Self {
        Self {
            command,
            kind,
            component: None,
            package: None,
            fixture: true,
        }
    }
    #[cfg(test)]
    pub fn fixture_update(kind: Kind, command: Command, package: File) -> Self {
        Self {
            command,
            kind,
            component: None,
            package: Some(package),
            fixture: true,
        }
    }
}
pub(super) fn helper_matches(bytes: &[u8], expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes)) == expected
}
pub(super) fn password_eligible_for(signed: bool, askpass_ok: bool, admin: bool) -> bool {
    signed && askpass_ok && admin
}
/// Whether an installation started now asks for the password instead of opening
/// the Installer. Known before the admission, so the interface never names the
/// wrong window.
pub(super) fn password_eligible() -> bool {
    password_eligible_for(
        signed_policy().is_some(),
        Runtime::verify_askpass().is_ok(),
        account_groups(unsafe { libc::getuid() }, 64).is_some_and(|groups| groups.contains(&ADMIN)),
    )
}
/// Every group of the account, nested ones included, asked by its numeric uid.
/// `room` is only the first guess: macOS answers -1, without errno and without
/// the real total, when an account has more groups than that.
pub(super) fn account_groups(uid: u32, room: usize) -> Option<Vec<libc::c_int>> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut storage = [0u8; 16_384];
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid for its length and lives past the call.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            storage.as_mut_ptr().cast(),
            storage.len(),
            &mut found,
        )
    };
    if status != 0 || found.is_null() {
        return None;
    }
    // SAFETY: a found entry is initialized; its name points into `storage`.
    let (name, primary) = unsafe { ((*found).pw_name, (*found).pw_gid) };
    let mut room = room.max(1);
    while room <= 65_536 {
        let mut groups = vec![0 as libc::c_int; room];
        let mut count = libc::c_int::try_from(room).ok()?;
        // SAFETY: `name` is a C string in `storage`; `groups` has `count` places.
        let status = unsafe {
            libc::getgrouplist(name, primary.cast_signed(), groups.as_mut_ptr(), &mut count)
        };
        if status >= 0 {
            groups.truncate(usize::try_from(count).ok()?);
            return Some(groups);
        }
        room *= 4;
    }
    None
}
pub(super) fn update_command(hash: &str, size: u64, team: &str) -> Option<Command> {
    if !valid_hash(hash)
        || size == 0
        || size > MAX_PACKAGE
        || team.len() != 10
        || !team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return None;
    }
    let mut c = Command::new("/usr/bin/sudo");
    c.args(["-A", "-k", "--", "/bin/sh", "-c", UPDATE_SCRIPT, "vpnt"])
        .arg(hash)
        .arg(size.to_string())
        .arg(team);
    Some(c)
}
fn enrollment_admission() -> Result<(), Error> {
    Runtime::verify_helper()
        .and_then(|_| Runtime::verify_askpass())
        .map_err(|_| Error::Untrusted)
}
fn removal_admission() -> Result<(), Error> {
    Runtime::verify_installer()
        .and_then(|_| Runtime::verify_askpass())
        .map_err(|_| Error::Untrusted)
}
pub(super) fn install_command(package: &Path) -> Command {
    let mut c = Command::new("/usr/bin/open");
    c.args(["-W", "-n", "-b", "com.apple.installer"])
        .arg(package);
    c
}
pub(super) fn remove_command() -> Command {
    let mut c = Command::new("/usr/bin/sudo");
    c.args(["-A", "-k", "--", paths::INSTALLER, "remove"]);
    c
}
pub(super) fn enroll_command() -> Command {
    let mut c = Command::new("/usr/bin/sudo");
    c.args(["-A", "-k", "--", paths::HELPER, "enroll"]);
    c
}
