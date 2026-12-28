use std::path::{Path, PathBuf};

pub const HELPER: &str = env!("VPNT_HELPER_PATH");
pub const ASKPASS: &str = env!("VPNT_ASKPASS_PATH");
pub const INSTALLER: &str = env!("VPNT_INSTALLER_PATH");
pub const STAGING: &str = env!("VPNT_STAGING_PATH");
pub const PINENTRY: &str = env!("VPNT_PINENTRY_PATH");
pub const PPP_SUPERVISOR: &str = env!("VPNT_PPP_SUPERVISOR_PATH");
/// Private base for per-session OVPN directories created by the helper.
/// The installer does not create it. On macOS the helper does, at each
/// runtime start under the controller lock (`helper/server.rs`, through
/// `connection::controller::ensure_ovpn_base`): mkdir 0700 owned by root when
/// absent, and an existing entry that is not exactly that is refused, never
/// repaired. At startup, `helper/ovpn_recovery.rs` removes session
/// directories that no fence references when the full fence inventory
/// validates; untrusted or unexpected entries are left in place and logged.
/// `validate_base` uses `canonicalize()`, which refuses a missing base, so the
/// directory must exist before a session starts.
pub fn ovpn_sessions_directory() -> PathBuf {
    Path::new(STATE).join("ovpn")
}
pub const USERS: &str = "/Library/Application Support/vpnt/users";
pub const STATE: &str = "/Library/Application Support/vpnt";

pub fn fence_directory(uid: u32) -> PathBuf {
    Path::new(STATE).join("fences").join(uid.to_string())
}

pub fn runtime_directory() -> PathBuf {
    PathBuf::from(env!("VPNT_RUNTIME_PATH")).join(crate::identifiers::COMPONENT_VERSION)
}

pub fn user_directory(uid: u32) -> Option<PathBuf> {
    (uid != 0).then(|| PathBuf::from(USERS).join(uid.to_string()))
}

/// Production callers pass the controller's validated STATE directory;
/// fixtures pass their own controller root without touching installed state.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn charon_log(state: &Path) -> PathBuf {
    state.join("logs").join("charon.log")
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn openfortivpn_log(state: &Path) -> PathBuf {
    state.join("logs").join("openfortivpn.log")
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn openvpn_log(state: &Path) -> PathBuf {
    state.join("logs").join("openvpn.log")
}

pub(crate) fn cleanup_log(state: &Path) -> PathBuf {
    state.join("logs").join("cleanup.log")
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn helper_log(state: &Path) -> PathBuf {
    state.join("logs").join("helper.log")
}
