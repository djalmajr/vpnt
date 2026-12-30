//! Shared application contracts, independent of the desktop event loop.

pub mod app;
#[cfg(feature = "desktop")]
pub mod assets;
pub mod bridge;
pub mod cli;
pub mod coexistence;
#[cfg(all(test, unix))]
mod coexistence_systems_tests;
#[cfg(unix)]
pub mod connection;
#[cfg(unix)]
pub mod ctl;
#[cfg(all(target_os = "macos", feature = "desktop"))]
pub mod desktop;
#[cfg(all(target_os = "linux", feature = "desktop"))]
#[path = "desktop_linux/mod.rs"]
pub mod desktop;
#[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
mod desktop_actor;
#[cfg(any(target_os = "macos", target_os = "linux", all(unix, test)))]
mod diagnostic_sink;
#[cfg(unix)]
mod fs_permissions;
pub mod helper;
pub mod identifiers;
#[cfg(unix)]
pub mod install;
#[cfg(target_os = "macos")]
pub mod keychain;
pub mod localization;
#[cfg(unix)]
pub mod mcp;
pub mod model;
#[cfg(target_os = "linux")]
pub mod netd;
#[cfg(target_os = "linux")]
pub mod netlease;
pub mod notifications;
pub mod preferences;
#[cfg(feature = "desktop")]
pub mod preview;
#[cfg(target_os = "linux")]
pub mod secret_service;
pub mod secrets;
pub mod session;
#[cfg(target_os = "linux")]
pub mod single_instance;
#[cfg(unix)]
pub mod storage;
#[cfg(target_os = "linux")]
pub mod tunnel_policy;
#[cfg(target_os = "linux")]
pub mod tunneld;
pub mod update;
// The single fixture-script writer for unit tests, covered by its own
// fork-concurrency oracle; the integration-test helper includes the writer's
// file (src/test_support/writer.rs) instead of copying it.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod test_support;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod broker;

// Shared generated-input support for the protocol property tests.
// Declared last: the macOS component is compared byte for byte, so a
// new line in the middle of this file would move its saved line numbers.
#[cfg(test)]
mod tear_support;
