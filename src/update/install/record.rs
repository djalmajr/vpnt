//! The record of a swap on the disk, whole or absent at any moment.
use super::Swap;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

/// The record of the last swap, in the private folder of the downloads.
pub(super) const RECORD: &str = "swap.json";
pub(super) const PARTIAL: &str = "swap.json.partial";

pub(super) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Puts the whole record in place at once, readable only by the user.
pub(super) fn write(folder: &Path, swap: &Swap) -> io::Result<()> {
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
