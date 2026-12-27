//! What makes an app acceptable, and whether a folder is still the same app.
use super::{Reason, Signature, plist::Dictionary};
use crate::{identifiers, update::Version};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

const INFO: &str = "Contents/Info.plist";
const EXECUTABLE: &str = "Contents/MacOS/vpnt";
const INFO_LIMIT: u64 = 1024 * 1024;
const COMPONENT: &str = "Contents/Resources/Component/component.json";
const COMPONENT_LIMIT: u64 = 8192;

/// The rule for an app that will replace this one.
#[derive(Clone)]
pub(super) struct Rule {
    pub signature: Arc<dyn Signature>,
    pub system: [u32; 3],
}

impl Rule {
    pub fn check(&self, app: &Path, version: Version) -> Result<(), Reason> {
        if !is_folder(app) || !self.signature.app(app) {
            return Err(Reason::Untrusted);
        }
        // Read only now: the signature covers it.
        let info = info(app).ok_or(Reason::Untrusted)?;
        if !is_ours(&info) || info.text("CFBundleShortVersionString") != Some(version.to_string()) {
            return Err(Reason::Untrusted);
        }
        let minimum = info.text("LSMinimumSystemVersion");
        match minimum.as_deref().and_then(system_version) {
            Some(minimum) if minimum <= self.system => Ok(()),
            _ => Err(Reason::System),
        }
    }
}

/// A real folder, not a link to one.
pub(super) fn is_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

pub(super) fn is_ours(info: &Dictionary) -> bool {
    info.text("CFBundleIdentifier").as_deref() == Some(identifiers::APP)
}

pub(super) fn info(app: &Path) -> Option<Dictionary> {
    Dictionary::parse(&read(&app.join(INFO), INFO_LIMIT)?)
}

/// The build of the administrator component inside the app.
pub(super) fn component(app: &Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Component {
        build: String,
    }
    let bytes = read(&app.join(COMPONENT), COMPONENT_LIMIT)?;
    let component: Component = serde_json::from_slice(&bytes).ok()?;
    Some(component.build)
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = open(path).ok()?;
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// A regular file, never through a link in its last part.
pub(super) fn open(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        // Without the last flag a pipe would block here.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// One to three numbers; the absent ones are zero.
pub(super) fn system_version(text: &str) -> Option<[u32; 3]> {
    let mut version = [0; 3];
    let mut places = version.iter_mut();
    for part in text.split('.') {
        *places.next()? = crate::update::number(part)?;
    }
    Some(version)
}

/// The version of the running macOS.
pub(super) fn running_system() -> Option<[u32; 3]> {
    let mut buffer = [0u8; 64];
    let mut length = buffer.len();
    // SAFETY: the name ends in NUL, and the call writes at most `length` bytes.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return None;
    }
    let text = buffer[..length].split(|byte| *byte == 0).next()?;
    system_version(std::str::from_utf8(text).ok()?)
}

/// Tells an app from any other put in its place, and from the same folder with
/// another executable or another `Info.plist` written into it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Identity {
    folder: (u64, u64),
    files: [(u64, u64, i64, i64); 2],
}

impl Identity {
    pub fn of(app: &Path) -> Option<Self> {
        let folder = fs::symlink_metadata(app).ok()?;
        let file = |name| {
            let file = fs::symlink_metadata(app.join(name)).ok()?;
            Some((file.ino(), file.size(), file.mtime(), file.mtime_nsec()))
        };
        Some(Self {
            folder: (folder.dev(), folder.ino()),
            files: [file(INFO)?, file(EXECUTABLE)?],
        })
    }
}
