//! The installation on macOS: the package piece, the record on the disk and
//! the hand-over to the new app.
use super::{Failed, InstallFailure, Kit, Opened, Package, Swap, Version};
use crate::{
    install::bundle::signed_policy,
    update::package::{Installed, Installer, Prepared, Reason},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

/// The record of the last swap, in the private folder of the downloads.
pub(super) const RECORD: &str = "swap.json";
const PARTIAL: &str = "swap.json.partial";

/// Opens the new app, already in the place of this one.
pub trait HandOver: Send {
    /// Which version the new app must have, before [`Self::open`].
    fn expect(&mut self, _version: Version) {}
    /// Blocks until one of the two answers is certain.
    fn open(&mut self, installed: &Installed) -> Opened;
}

pub struct Native {
    installer: Installer,
    hand_over: Box<dyn HandOver>,
}

impl Native {
    /// For the running app. `None` when it cannot be replaced where it is, when
    /// the build has no team or when there is nothing to open the new app.
    pub fn current(hand_over: Option<Box<dyn HandOver>>) -> Option<Self> {
        Self::when(signed_policy().is_some(), hand_over, Installer::current)
    }

    pub(in crate::update) fn when(
        has_team: bool,
        hand_over: Option<Box<dyn HandOver>>,
        installer: impl FnOnce() -> Result<Installer, Reason>,
    ) -> Option<Self> {
        let hand_over = hand_over.filter(|_| has_team)?;
        Some(Self {
            installer: installer().ok()?,
            hand_over,
        })
    }
}

/// `None` when it was asked to stop.
pub(in crate::update) fn failure(reason: Reason) -> Option<InstallFailure> {
    Some(match reason {
        Reason::Download => InstallFailure::Download,
        Reason::Damaged => InstallFailure::Damaged,
        Reason::Untrusted => InstallFailure::Untrusted,
        Reason::System => InstallFailure::System,
        Reason::Location => InstallFailure::Location,
        Reason::Space => InstallFailure::Space,
        Reason::Install => InstallFailure::Install,
        Reason::Stopped => return None,
    })
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Puts the whole record in place at once, readable only by the user.
fn write(folder: &Path, swap: &Swap) -> io::Result<()> {
    let partial = folder.join(PARTIAL);
    remove(&partial)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(&serde_json::to_vec(swap)?)?;
    file.sync_all()?;
    fs::rename(&partial, folder.join(RECORD))?;
    File::open(folder)?.sync_all()
}

#[cfg(test)]
pub(super) fn write_record_for_test(folder: &Path, swap: &Swap) {
    write(folder, swap).unwrap();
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

    fn changes_component(&mut self, prepared: &Prepared) -> bool {
        prepared.changes_component()
    }

    fn write_record(&mut self, swap: &Swap) -> Result<(), Failed> {
        let folder: PathBuf = self.installer.private_folder().map_err(|_| Failed)?;
        write(&folder, swap).map_err(|_| Failed)?;
        self.hand_over.expect(swap.to);
        Ok(())
    }

    fn remove_record(&mut self) {
        if let Ok(folder) = self.installer.private_folder() {
            let _ = remove(&folder.join(PARTIAL));
            let _ = remove(&folder.join(RECORD));
        }
    }

    fn install(&mut self, prepared: Prepared) -> Result<Installed, Option<InstallFailure>> {
        prepared.install().map_err(failure)
    }

    fn open(&mut self, installed: &Installed) -> Opened {
        self.hand_over.open(installed)
    }

    fn undo(&mut self, installed: Installed) -> Result<(), Failed> {
        installed.undo().map_err(|_| Failed)
    }

    fn finish(&mut self, installed: Installed) {
        // What stays goes with the cleaning of the next start.
        let _ = installed.finish();
    }
}

#[cfg(test)]
mod tests;
