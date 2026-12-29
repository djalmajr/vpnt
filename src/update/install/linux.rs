//! The installation on Linux: the package is handed to the administrator
//! program, and the new app reopens itself through the main loop.
use super::{Failed, InstallFailure, Kit, Opened, Package, Swap, Version};
use crate::update::linux::installer::{Installed, Installer, Prepared, Reason};
use std::sync::atomic::AtomicBool;

/// The running app, when it is the installed one.
pub struct Native {
    installer: Installer,
}

impl Native {
    pub fn current() -> Option<Self> {
        Some(Self {
            installer: Installer::current().ok()?,
        })
    }

    #[cfg(test)]
    pub(super) fn with_installer(installer: Installer) -> Self {
        Self { installer }
    }
}

/// `None` when it was asked to stop.
fn failure(reason: Reason) -> Option<InstallFailure> {
    Some(match reason {
        Reason::Download => InstallFailure::Download,
        Reason::Damaged => InstallFailure::Damaged,
        Reason::Untrusted => InstallFailure::Untrusted,
        Reason::Location => InstallFailure::Location,
        Reason::Space => InstallFailure::Space,
        Reason::Install => InstallFailure::Install,
        Reason::Canceled => InstallFailure::Canceled,
        Reason::Denied => InstallFailure::Denied,
        Reason::Dependency => InstallFailure::Dependency,
        Reason::Busy => InstallFailure::Busy,
        Reason::Stopped => return None,
    })
}

impl Kit for Native {
    type Prepared = Prepared;
    type Installed = Installed;

    fn clean(&mut self, keep: Option<Version>) {
        self.installer.clean(keep);
    }

    fn prepare(
        &mut self,
        package: &Package,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<Prepared, Option<InstallFailure>> {
        self.installer
            .prepare(package, progress, stop)
            .map_err(failure)
    }

    fn changes_component(&mut self, _prepared: &Prepared) -> bool {
        false
    }

    fn asks_password(&self) -> bool {
        true
    }

    fn write_record(&mut self, swap: &Swap) -> Result<(), Failed> {
        let folder = self.installer.private_folder().map_err(|_| Failed)?;
        super::record::write(folder.path(), swap).map_err(|_| Failed)?;
        Ok(())
    }

    fn remove_record(&mut self) {
        if let Some(folder) = self.installer.open_private_folder() {
            let _ = super::record::remove(&folder.join(super::record::PARTIAL));
            let _ = super::record::remove(&folder.join(super::record::RECORD));
        }
    }

    fn install(&mut self, prepared: Prepared) -> Result<Installed, Option<InstallFailure>> {
        prepared.install().map_err(failure)
    }

    fn open(&mut self, _installed: &Installed) -> Opened {
        Opened::Up
    }

    fn undo(&mut self, _installed: Installed) -> Result<(), Failed> {
        Err(Failed)
    }

    fn finish(&mut self, _installed: Installed) {}
}
