//! Read-only binding between a packaged host, and its component.
//!
//! The local mode binds the embedded component to the exact host bytes through
//! `hostSha256` (manifest format 1). Distribution bundles are rewritten by
//! `codesign`, so a build configured with `VPNT_MACOS_DEVELOPER_ID_TEAM`
//! compiles in the signed policy instead: format 2 carries no host digest and
//! the running .app is validated natively (see [`signed`]). The policy is the
//! one compiled into this binary; failure never falls back to the other mode.
use super::{Error, valid_hash};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component as Part, Path, PathBuf},
};

pub(crate) mod signed;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Metadata {
    pub format: u32,
    // Holds the component version (native/component-version); the JSON field name is unchanged.
    pub app_version: String,
    pub build: String,
    #[serde(rename = "minimumMacOS")]
    pub minimum_macos: String,
    /// Format 1 must carry the digest, format 2 must omit the field entirely.
    /// Only absence decodes to `None`: an explicit JSON null still fails the
    /// inner string deserializer, so no manifest can fake an omitted field.
    #[serde(
        default,
        deserialize_with = "host_digest",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_sha256: Option<String>,
    pub package_sha256: String,
    pub helper_sha256: String,
    pub installer_sha256: String,
    pub askpass_sha256: String,
}

fn host_digest<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <String as serde::Deserialize>::deserialize(deserializer).map(Some)
}

enum Mode {
    Local { host_sha256: String },
    Signed(&'static str),
}

pub struct Component {
    package: PathBuf,
    executable: PathBuf,
    bundle: PathBuf,
    principal: u32,
    metadata: Metadata,
    seal: String,
    mode: Mode,
}
impl Component {
    pub fn current() -> Result<Self, Error> {
        let uid = unsafe { libc::getuid() };
        if uid == 0 || unsafe { libc::geteuid() } != uid {
            return Err(Error::PermissionDenied);
        }
        Self::at_executable(&std::env::current_exe().map_err(|_| Error::Io)?, uid)
    }
    fn at_executable(executable: &Path, uid: u32) -> Result<Self, Error> {
        Self::admit(executable, uid, signed_policy())
    }
    fn admit(executable: &Path, uid: u32, team: Option<&'static str>) -> Result<Self, Error> {
        super::policy::account(uid)?;
        let macos = executable.parent().ok_or(Error::UntrustedPath)?;
        let contents = macos.parent().ok_or(Error::UntrustedPath)?;
        let bundle = contents.parent().ok_or(Error::UntrustedPath)?;
        if executable.file_name().is_none_or(|n| n != "vpnt")
            || macos.file_name().is_none_or(|n| n != "MacOS")
            || contents.file_name().is_none_or(|n| n != "Contents")
            || bundle.extension().is_none_or(|n| n != "app")
        {
            return Err(Error::UntrustedPath);
        }
        let directory = contents.join("Resources/Component");
        let bytes = read(&directory.join("component.json"), uid, 8192)?;
        let metadata: Metadata =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidManifest)?;
        // The compiled policy, never the manifest, selects the mode; the mode
        // is the format+host pair, each mode accepts only its own shape and a
        // mismatch is Incompatible, never a fallback to the other mode.
        if team.is_some() {
            if metadata.format != 2 || metadata.host_sha256.is_some() {
                return Err(Error::Incompatible);
            }
        } else if metadata.format != 1 || metadata.host_sha256.is_none() {
            return Err(Error::Incompatible);
        }
        if metadata.app_version != crate::identifiers::COMPONENT_VERSION {
            return Err(Error::Incompatible);
        }
        let parts = metadata.minimum_macos.split('.').collect::<Vec<_>>();
        if !(2..=3).contains(&parts.len())
            || parts
                .iter()
                .any(|p| p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()))
            || [
                &metadata.build,
                &metadata.package_sha256,
                &metadata.helper_sha256,
                &metadata.installer_sha256,
                &metadata.askpass_sha256,
            ]
            .into_iter()
            .chain(metadata.host_sha256.iter())
            .any(|h| !valid_hash(h))
        {
            return Err(Error::InvalidManifest);
        }
        let mode = match (team, metadata.host_sha256.clone()) {
            (Some(team), _) => Mode::Signed(team),
            (None, Some(host_sha256)) => Mode::Local { host_sha256 },
            // Unreachable for a manifest that passed the mode check above;
            // fail closed rather than trust the shape again.
            (None, None) => return Err(Error::InvalidManifest),
        };
        let result = Self {
            package: directory.join("component.pkg"),
            executable: executable.into(),
            bundle: bundle.into(),
            principal: uid,
            metadata,
            seal: hash(&bytes),
            mode,
        };
        result.revalidate()?;
        Ok(result)
    }
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
    pub fn package(&self) -> &Path {
        &self.package
    }
    pub fn signed_team(&self) -> Option<&'static str> {
        match &self.mode {
            Mode::Signed(team) => Some(team),
            Mode::Local { .. } => None,
        }
    }
    pub fn open_package(&self) -> Result<fs::File, Error> {
        open_trusted(&self.package, self.principal, 300 * 1024 * 1024)
    }
    pub fn revalidate(&self) -> Result<(), Error> {
        let uid = self.principal;
        // Signed admission is re-checked here on every revalidate, including
        // the consumer's revalidate right before opening the Installer.
        let stale = match &self.mode {
            Mode::Local { host_sha256 } => {
                hash(&read(&self.executable, uid, 128 * 1024 * 1024)?) != *host_sha256
            }
            Mode::Signed(team) => {
                // codesign rewrote the host bytes, so no digest is possible;
                // the file itself is still re-checked (type, links, mode, ACL,
                // ownership) before the native validation below.
                open_trusted(&self.executable, uid, 128 * 1024 * 1024)?;
                signed::verify(&self.bundle, &self.executable, team)?;
                false
            }
        };
        if hash(&read(
            &self.package.with_file_name("component.json"),
            uid,
            8192,
        )?) != self.seal
            || stale
            || hash(&read(&self.package, uid, 300 * 1024 * 1024)?) != self.metadata.package_sha256
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

/// The Team ID compiled into this binary by `build.rs` (empty when unset or on
/// non-prd builds). Runtime environment, manifest fields and CLI flags cannot
/// select the signed policy.
pub(crate) fn signed_policy() -> Option<&'static str> {
    let team = env!("VPNT_MACOS_DEVELOPER_ID_TEAM");
    (team.len() == 10
        && team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    .then_some(team)
}

fn hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
/// The trusted-open half of `read`: absolute clean path, every parent safe,
/// regular single-link non-group/other-writable file owned by the principal or
/// root within the size limit and without ACL write grants. Signed admission
/// uses this alone for the host executable, whose bytes `codesign` rewrote and
/// which must not be digested.
fn open_trusted(path: &Path, uid: u32, limit: u64) -> Result<fs::File, Error> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| !matches!(p, Part::RootDir | Part::Normal(_)))
    {
        return Err(Error::UntrustedPath);
    }
    for parent in path.parent().ok_or(Error::UntrustedPath)?.ancestors() {
        directory(parent, uid)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::UntrustedPath)?;
    let m = file.metadata().map_err(|_| Error::Io)?;
    if !m.is_file()
        || (m.uid() != uid && m.uid() != 0)
        || m.nlink() != 1
        || m.mode() & 0o7022 != 0
        || m.len() > limit
    {
        return Err(Error::UntrustedPath);
    }
    crate::fs_permissions::check_file(&file, false).map_err(|_| Error::UntrustedPath)?;
    Ok(file)
}

fn read(path: &Path, uid: u32, limit: u64) -> Result<Vec<u8>, Error> {
    let file = open_trusted(path, uid, limit)?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Integrity);
    }
    Ok(bytes)
}

fn directory(path: &Path, uid: u32) -> Result<(), Error> {
    let m = fs::symlink_metadata(path).map_err(|_| Error::UntrustedPath)?;
    // The system Applications directory is normally root:admin 0775. The app
    // and every descendant must still belong to root/current uid without ACL
    // mutation grants; this exception never applies to component/helper files.
    let applications = matches!(
        path.to_str(),
        Some("/Applications" | "/System/Volumes/Data/Applications")
    ) && m.uid() == 0
        && m.gid() == 80
        && m.mode() & 0o7777 == 0o775;
    if !m.is_dir() || (m.uid() != uid && m.uid() != 0) || (m.mode() & 0o7022 != 0 && !applications)
    {
        return Err(Error::UntrustedPath);
    }
    crate::fs_permissions::check_path(path, false).map_err(|_| Error::UntrustedPath)
}

#[cfg(test)]
mod tests;
