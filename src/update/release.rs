//! What is read from the answer about the latest release. Everything in it is
//! untrusted, and no address from it is ever used.
use super::{Failed, Version};
use serde::Deserialize;
use serde_json::value::RawValue;

const PACKAGE_LIMIT: u64 = 200 * 1024 * 1024;

/// The disk image of one version, as the release announces it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Package {
    version: Version,
    size: u64,
    sha256: [u8; 32],
}

impl Package {
    pub fn version(&self) -> Version {
        self.version
    }

    /// The exact size of the download, in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// The name of the package, always built from the numbers. On Linux the
    /// build number is always 1.
    pub(super) fn file_name(version: Version) -> String {
        #[cfg(target_os = "linux")]
        {
            format!("vpnt-{version}-1-x86_64.pkg.tar.zst")
        }
        #[cfg(not(target_os = "linux"))]
        {
            format!("VPN-Tray-v{version}.dmg")
        }
    }
}

/// A published release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Release {
    pub version: Version,
    /// `None` when the release has no valid package: it can still be announced.
    pub package: Option<Package>,
}

#[derive(Deserialize)]
struct Answer {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

/// Read apart from [`Answer`], so that a bad list does not hide the version.
#[derive(Deserialize)]
struct Assets<'a> {
    #[serde(borrow)]
    assets: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    // GitHub answers null for a file sent before it had digests.
    digest: Option<String>,
}

/// One JSON object; serde would also read a struct from an array.
fn object<'a, T: Deserialize<'a>>(text: &'a [u8]) -> Option<T> {
    if text.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(text).ok()
}

/// A published release. A draft, a pre-release and any tag other than `vX.Y.Z`
/// are failures.
pub(super) fn parse_release(body: &[u8]) -> Result<Release, Failed> {
    let answer: Answer = object(body).ok_or(Failed)?;
    if answer.draft || answer.prerelease {
        return Err(Failed);
    }
    let version = answer
        .tag_name
        .strip_prefix('v')
        .and_then(Version::parse)
        .ok_or(Failed)?;
    Ok(Release {
        version,
        package: parse_package(body, version),
    })
}

/// The one asset with the name of this version. One malformed asset refuses the
/// whole list. On Linux the manifest and its signature must also be there,
/// once each; without them the version is announced without a package.
fn parse_package(body: &[u8], version: Version) -> Option<Package> {
    let expected = Package::file_name(version);
    let mut found = None;
    let mut manifest = 0;
    let mut signature = 0;
    for asset in object::<Assets>(body)?.assets {
        let asset: Asset = object(asset.get().as_bytes())?;
        if asset.name == expected {
            if found.replace(asset).is_some() {
                return None;
            }
        } else if cfg!(target_os = "linux") && asset.name == format!("{expected}.manifest") {
            manifest += 1;
            if manifest > 1 {
                return None;
            }
        } else if cfg!(target_os = "linux") && asset.name == format!("{expected}.manifest.sig") {
            signature += 1;
            if signature > 1 {
                return None;
            }
        }
    }
    if cfg!(target_os = "linux") && (manifest != 1 || signature != 1) {
        return None;
    }
    let asset = found?;
    (1..=PACKAGE_LIMIT).contains(&asset.size).then_some(())?;
    Some(Package {
        version,
        size: asset.size,
        sha256: digest(&asset.digest?)?,
    })
}

fn digest(text: &str) -> Option<[u8; 32]> {
    let digits = text.strip_prefix("sha256:")?.as_bytes();
    let mut bytes = [0; 32];
    if digits.len() != 2 * bytes.len() {
        return None;
    }
    for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks().0) {
        let nibble = |digit: u8| char::from(digit).to_digit(16);
        *byte = (nibble(*high)? * 16 + nibble(*low)?) as u8;
    }
    Some(bytes)
}
