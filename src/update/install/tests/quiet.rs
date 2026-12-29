//! The quiet installation: hidden until it disconnects, adopted by the
//! person, dropped silently when it fails before that.
use super::super::state::Installation;
use crate::update::{InstallFailure, InstallPhase, Package, Version, release::parse_release};
use std::sync::{Arc, Mutex};

fn pkg(text: &str) -> Package {
    let name = if cfg!(target_os = "linux") {
        format!("vpnt-{text}-1-x86_64.pkg.tar.zst")
    } else {
        format!("VPN-Tray-v{text}.dmg")
    };
    let mut assets = vec![serde_json::json!({
        "name": name, "size": 5, "digest": format!("sha256:{}", "ab".repeat(32)),
    })];
    if cfg!(target_os = "linux") {
        assets.push(
            serde_json::json!({"name": format!("{name}.manifest"), "size": 1, "digest": null}),
        );
        assets.push(
            serde_json::json!({"name": format!("{name}.manifest.sig"), "size": 1, "digest": null}),
        );
    }
    parse_release(
        serde_json::json!({
            "tag_name": format!("v{text}"), "draft": false, "prerelease": false, "assets": assets,
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
    .package
    .unwrap()
}

fn enabled() -> (Installation, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let log = {
        let lines = lines.clone();
        Box::new(move |line: String| lines.lock().unwrap().push(line))
    };
    let mut installation = Installation::default();
    installation.enable(log, true);
    (installation, lines)
}

fn start_quiet(installation: &mut Installation, text: &str) {
    let package = pkg(text);
    assert_eq!(installation.install_quiet(text, Some(&package)), Ok(()));
}

#[test]
fn a_quiet_installation_is_hidden_until_it_disconnects() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    assert_eq!(installation.view(), None);
    assert_eq!(
        installation.quiet(),
        Some((Version::parse("0.6.1").unwrap(), InstallPhase::Downloading))
    );
    let job = installation.begin().unwrap();
    installation.arrived(job.ticket, 5);
    assert_eq!(installation.view(), None);
    installation.prepared(job.ticket, false, false);
    assert_eq!(installation.view(), None);
    installation.disconnecting(vec![]);
    assert_eq!(
        installation.view().unwrap().phase,
        InstallPhase::Disconnecting
    );
}

#[test]
fn the_person_adopts_the_same_quiet_version_or_replaces_it_with_another() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    let package = pkg("0.6.1");
    assert_eq!(installation.install("0.6.1", Some(&package)), Ok(()));
    assert_eq!(
        installation.view().unwrap().phase,
        InstallPhase::Downloading
    );
    // A quiet installation of another version is dropped for the new one.
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    let later = pkg("0.6.2");
    assert_eq!(installation.install("0.6.2", Some(&later)), Ok(()));
    assert_eq!(installation.view().unwrap().version, "0.6.2");
    assert_eq!(installation.quiet(), None);
}

#[test]
fn the_person_never_confirms_a_quiet_one_but_the_app_does() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    let job = installation.begin().unwrap();
    installation.prepared(job.ticket, false, false);
    assert_eq!(installation.confirmable("0.6.1"), Err("unavailable"));
    assert_eq!(installation.confirmable_by_app("0.6.1"), Ok(()));
    // The non-quiet installation confirms as before.
    let (mut installation, _) = enabled();
    let package = pkg("0.6.1");
    assert_eq!(installation.install("0.6.1", Some(&package)), Ok(()));
    let job = installation.begin().unwrap();
    installation.prepared(job.ticket, false, false);
    assert_eq!(installation.confirmable("0.6.1"), Ok(()));
}

#[test]
fn cancel_keeps_a_quiet_one_running() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    assert_eq!(installation.cancel(), Ok(()));
    assert_eq!(
        installation.quiet().map(|(version, _)| version),
        Some(Version::parse("0.6.1").unwrap())
    );
}

#[test]
fn a_quiet_failure_before_disconnecting_is_dropped_silently() {
    let (mut installation, lines) = enabled();
    start_quiet(&mut installation, "0.6.1");
    let job = installation.begin().unwrap();
    installation.failed(job.ticket, Some(InstallFailure::Download), "");
    assert_eq!(installation.view(), None);
    assert_eq!(installation.quiet(), None);
    assert_eq!(
        installation.take_quiet_failed(),
        Some(Version::parse("0.6.1").unwrap())
    );
    assert_eq!(installation.take_quiet_failed(), None);
    assert!(
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("phase=failed reason=download"))
    );
}

#[test]
fn a_quiet_failure_from_disconnecting_stays_visible() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    let job = installation.begin().unwrap();
    installation.prepared(job.ticket, false, false);
    installation.disconnecting(vec![]);
    installation.proved(false);
    assert_eq!(installation.view().unwrap().phase, InstallPhase::Failed);
    assert_eq!(installation.take_quiet_failed(), None);
}

#[test]
fn install_quiet_refuses_while_the_persons_installation_is_present() {
    let (mut installation, _) = enabled();
    let package = pkg("0.6.1");
    assert_eq!(installation.install("0.6.1", Some(&package)), Ok(()));
    assert_eq!(
        installation.install_quiet("0.6.1", Some(&package)),
        Err("unavailable")
    );
    assert_eq!(
        installation.view().unwrap().phase,
        InstallPhase::Downloading
    );
    let job = installation.begin().unwrap();
    installation.failed(job.ticket, Some(InstallFailure::Download), "");
    assert_eq!(installation.view().unwrap().phase, InstallPhase::Failed);
    assert_eq!(
        installation.install_quiet("0.6.1", Some(&package)),
        Err("unavailable")
    );
    assert_eq!(installation.view().unwrap().phase, InstallPhase::Failed);
}

#[test]
fn install_quiet_refuses_while_a_failed_quiet_one_is_still_visible() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    let job = installation.begin().unwrap();
    installation.prepared(job.ticket, false, false);
    installation.disconnecting(vec![]);
    installation.proved(false);
    assert_eq!(installation.view().unwrap().phase, InstallPhase::Failed);
    let package = pkg("0.6.1");
    assert_eq!(
        installation.install_quiet("0.6.1", Some(&package)),
        Err("unavailable")
    );
    assert_eq!(installation.view().unwrap().phase, InstallPhase::Failed);
}

#[test]
fn discard_quiet_drops_only_a_hidden_one() {
    let (mut installation, _) = enabled();
    start_quiet(&mut installation, "0.6.1");
    installation.discard_quiet();
    assert_eq!(installation.view(), None);
    assert_eq!(installation.quiet(), None);
}
