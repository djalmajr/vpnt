//! The Linux `Kit` over fake tools: the real `Updates` thread, the real
//! `Installer` and the real package check, with curl, pacman, bsdtar and
//! pkexec replaced by scripts.
use super::super::linux::Native;
use crate::{
    identifiers,
    update::{
        Failed, Fetch, InstallFailure, InstallPhase, Kit, Opened, Package, Record, Release, Store,
        Updates, Version, release::parse_release,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const PACKAGE_BYTES: &[u8] = b"vpnt-package-bytes-for-tests";
const PATIENCE: Duration = Duration::from_secs(15);

fn old() -> Version {
    Version::current()
}

fn new() -> Version {
    Version::current().next_patch()
}

fn pkgver(version: Version) -> String {
    format!("{version}-1")
}

struct Scenario {
    root: PathBuf,
    bin: PathBuf,
    caches: PathBuf,
    key: SigningKey,
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Scenario {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp/vpt189d");
        fs::create_dir_all(&base).unwrap();
        let root = base.join(format!("linux-kit-{}-{count}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("bin");
        let caches = root.join("caches");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&caches).unwrap();
        let mut seed = [0; 32];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        let scenario = Scenario {
            root,
            bin,
            caches,
            key: SigningKey::from_bytes(&seed),
        };
        scenario.write_tools();
        fs::write(scenario.bin.join("state"), format!("{}\n", pkgver(old()))).unwrap();
        fs::write(scenario.bin.join("pkginfo"), pkginfo(&pkgver(new()))).unwrap();
        scenario.serve(PACKAGE_BYTES);
        scenario
    }

    fn write_tools(&self) {
        write_script(
            &self.bin.join("curl"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/curl.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/curl.log"; done
printf '\n' >> "$dir/curl.log"
url=""
for a in "$@"; do url="$a"; done
case "$url" in
 *.manifest.sig) cat -- "$dir/sig.bin" ;;
 *.manifest) cat -- "$dir/manifest.txt" ;;
 *.pkg.tar.zst) cat -- "$dir/package.bin" ;;
 *) exit 1 ;;
esac
"#,
        );
        write_script(
            &self.bin.join("pacman"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/pacman.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/pacman.log"; done
printf '\n' >> "$dir/pacman.log"
case "${1:-}" in
 -Qoq) printf 'vpnt\n'; exit 0 ;;
 -Q) printf 'vpnt %s\n' "$(cat "$dir/state")"; exit 0 ;;
 -T) exit 0 ;;
 *) exit 1 ;;
esac
"#,
        );
        write_script(
            &self.bin.join("bsdtar"),
            r#"#!/bin/sh
dir=$(dirname "$0")
cat -- "$dir/pkginfo"
"#,
        );
        write_script(
            &self.bin.join("pkexec"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/pkexec.log"
cat > "$dir/pkexec.stdin"
if [ -f "$dir/pkexec_exit" ]; then exit "$(cat "$dir/pkexec_exit")"; fi
exit 0
"#,
        );
        fs::write(self.bin.join("helper"), b"dummy").unwrap();
    }

    fn serve(&self, package: &[u8]) {
        fs::write(self.bin.join("package.bin"), package).unwrap();
        let pkgver = pkgver(new());
        let name = format!("vpnt-{pkgver}-x86_64.pkg.tar.zst");
        let mut digest = Sha256::new();
        digest.update(package);
        let sha: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let text = format!(
            "vpnt-linux-update-v1\nfile={name}\npkgname=vpnt\npkgver={pkgver}\narch=x86_64\nsize={}\nsha256={sha}\n",
            package.len()
        )
        .into_bytes();
        let signature = self.key.sign(&text).to_bytes();
        fs::write(self.bin.join("manifest.txt"), &text).unwrap();
        fs::write(self.bin.join("sig.bin"), signature).unwrap();
    }

    fn installer(&self) -> crate::update::Installer {
        // SAFETY: it has no preconditions.
        let user = unsafe { libc::getuid() };
        crate::update::Installer::for_test(
            old(),
            user,
            self.caches.clone(),
            self.bin.join("pacman"),
            self.bin.join("bsdtar"),
            self.bin.join("pkexec"),
            self.bin.join("helper"),
            vec![*self.key.verifying_key().as_bytes()],
            self.bin.join("curl"),
            Some("https://github.com/djalmajr/vpnt/releases/download".to_owned()),
            Duration::from_secs(5),
        )
    }

    fn native(&self) -> Native {
        Native::with_installer(self.installer())
    }

    fn folder(&self) -> PathBuf {
        self.caches.join(identifiers::APP).join("update")
    }

    fn record_file(&self) -> PathBuf {
        self.folder().join("swap.json")
    }

    fn flag(&self, name: &str, text: &str) {
        fs::write(self.bin.join(name), text).unwrap();
    }
}

fn pkginfo(pkgver: &str) -> String {
    format!("pkgname = vpnt\npkgver = {pkgver}\narch = x86_64\ndepend = glibc\ndepend = openssl\n")
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn package_of(version: Version, bytes: &[u8]) -> Package {
    let mut digest = Sha256::new();
    digest.update(bytes);
    let sha: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("vpnt-{}-x86_64.pkg.tar.zst", pkgver(version));
    let answer = serde_json::json!({
        "tag_name": format!("v{version}"), "draft": false, "prerelease": false,
        "assets": [
            {"name": name, "size": bytes.len(), "digest": format!("sha256:{sha}")},
            {"name": format!("{name}.manifest"), "size": 1, "digest": null},
            {"name": format!("{name}.manifest.sig"), "size": 1, "digest": null},
        ],
    });
    parse_release(answer.to_string().as_bytes())
        .unwrap()
        .package
        .expect("package")
}

fn release_of(version: Version, bytes: &[u8]) -> Release {
    let mut digest = Sha256::new();
    digest.update(bytes);
    let sha: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("vpnt-{}-x86_64.pkg.tar.zst", pkgver(version));
    parse_release(
        serde_json::json!({
            "tag_name": format!("v{version}"),
            "draft": false,
            "prerelease": false,
            "assets": [
                {"name": name, "size": bytes.len(), "digest": format!("sha256:{sha}")},
                {"name": format!("{name}.manifest"), "size": 1, "digest": null},
                {"name": format!("{name}.manifest.sig"), "size": 1, "digest": null},
            ],
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

struct MemoryStore(Arc<Mutex<Option<Record>>>);
impl Store for MemoryStore {
    fn load(&mut self) -> Option<Record> {
        *self.0.lock().unwrap()
    }
    fn save(&mut self, record: &Record) -> Result<(), Failed> {
        *self.0.lock().unwrap() = Some(*record);
        Ok(())
    }
    fn load_auto(&mut self) -> crate::update::AutoRecord {
        crate::update::AutoRecord::default()
    }
    fn save_auto(&mut self, _: &crate::update::AutoRecord) -> Result<(), Failed> {
        Ok(())
    }
}

struct Only(Release);
impl Fetch for Only {
    fn latest(&mut self, _stop: &AtomicBool) -> Result<Release, Failed> {
        Ok(self.0.clone())
    }
}

fn updates_for(scenario: &Scenario) -> Updates {
    Updates::start(
        Box::new(MemoryStore(Arc::new(Mutex::new(None)))),
        Only(release_of(new(), PACKAGE_BYTES)),
        |_| {},
    )
    .unwrap()
    .with_installer(scenario.native())
}

fn wait_phase(updates: &Updates, wanted: InstallPhase) -> crate::update::InstallView {
    let until = Instant::now() + PATIENCE;
    loop {
        let view = updates
            .publisher()
            .view()
            .install
            .expect("an installation is under way");
        if view.phase == wanted {
            return view;
        }
        assert!(
            Instant::now() < until,
            "never reached {wanted:?}, last: {view:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn start_and_confirm(scenario: &Scenario) -> Updates {
    let mut updates = updates_for(scenario);
    // Ask for the check now: the first automatic one waits thirty seconds.
    updates
        .dispatch(&crate::bridge::Command::CheckUpdate {})
        .unwrap()
        .unwrap();
    let until = Instant::now() + PATIENCE;
    while !updates.publisher().view().installable {
        assert!(Instant::now() < until, "the release was never announced");
        std::thread::sleep(Duration::from_millis(5));
    }
    updates
        .dispatch(&crate::bridge::Command::InstallUpdate {
            version: new().to_string(),
        })
        .unwrap()
        .unwrap();
    let view = wait_phase(&updates, InstallPhase::Ready);
    assert_eq!(view.version, new().to_string());
    assert!(view.password, "the Linux kit asks for the password");
    updates.confirmable(&new().to_string()).unwrap();
    updates.disconnecting(vec!["office".into(), "site".into()]);
    updates.proved(true);
    updates
}

#[test]
fn a_successful_install_opens_and_leaves_the_record_for_the_new_app() {
    let scenario = Scenario::new();
    let updates = start_and_confirm(&scenario);
    let until = Instant::now() + PATIENCE;
    while !updates.take_opened() {
        assert!(Instant::now() < until, "the new app never opened");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(updates.take_returning(), Vec::<String>::new());
    let record: crate::update::Swap =
        serde_json::from_slice(&fs::read(scenario.record_file()).unwrap()).unwrap();
    assert_eq!((record.from, record.to), (old(), new()));
    assert_eq!(record.again, ["office", "site"]);
    assert!(!record.component);
    assert_eq!(
        fs::read_to_string(scenario.bin.join("pkexec.log"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    drop(updates);
}

#[test]
fn a_canceled_password_fails_with_canceled_and_removes_the_record() {
    let scenario = Scenario::new();
    scenario.flag("pkexec_exit", "126");
    let updates = start_and_confirm(&scenario);
    let view = wait_phase(&updates, InstallPhase::Failed);
    assert_eq!(view.reason, Some(InstallFailure::Canceled));
    assert!(!scenario.record_file().exists());
    assert_eq!(
        updates.take_returning(),
        vec!["office".to_owned(), "site".to_owned()]
    );
    drop(updates);
}

#[test]
fn a_failed_install_removes_the_record_and_returns_the_vpns() {
    let scenario = Scenario::new();
    scenario.flag("pkexec_exit", "1");
    let updates = start_and_confirm(&scenario);
    let view = wait_phase(&updates, InstallPhase::Failed);
    assert_eq!(view.reason, Some(InstallFailure::Install));
    assert!(!scenario.record_file().exists());
    assert_eq!(
        updates.take_returning(),
        vec!["office".to_owned(), "site".to_owned()]
    );
    drop(updates);
}

#[test]
fn the_kit_writes_and_removes_a_private_record_and_never_changes_the_component() {
    let scenario = Scenario::new();
    let mut native = scenario.native();
    let swap = crate::update::Swap {
        from: old(),
        to: new(),
        process: std::process::id(),
        at: 1_800_000_000,
        again: vec!["office".into()],
        component: false,
    };
    let prepared = native
        .prepare(
            &package_of(new(), PACKAGE_BYTES),
            &mut |_: u64| {},
            &AtomicBool::new(false),
        )
        .unwrap();
    assert!(!native.changes_component(&prepared));
    assert!(
        native.asks_password(),
        "Linux installs ask for the password"
    );
    native.write_record(&swap).unwrap();
    let metadata = fs::metadata(scenario.record_file()).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let read: crate::update::Swap =
        serde_json::from_slice(&fs::read(scenario.record_file()).unwrap()).unwrap();
    assert_eq!(read, swap);
    native.remove_record();
    assert!(!scenario.record_file().exists());
    assert!(!scenario.folder().join("swap.json.partial").exists());
    let installed = native.install(prepared).unwrap();
    assert_eq!(native.open(&installed), Opened::Up);
    assert!(native.undo(installed).is_err());
}

#[test]
fn take_swap_reads_the_record_from_the_cache_folder_once() {
    use std::os::unix::fs::PermissionsExt;
    let scenario = Scenario::new();
    // The running app is the version `to`: the record of the former one.
    let swap = crate::update::Swap {
        from: Version::parse("0.5.0").unwrap(),
        to: old(),
        process: std::process::id(),
        at: crate::update::unix_seconds(),
        again: vec!["office".into()],
        component: false,
    };
    fs::create_dir_all(scenario.folder()).unwrap();
    fs::set_permissions(scenario.folder(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(scenario.record_file(), serde_json::to_vec(&swap).unwrap()).unwrap();
    fs::set_permissions(scenario.record_file(), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        super::super::arrival::take_swap_from(&scenario.caches),
        Some(swap)
    );
    assert!(!scenario.record_file().exists());
    assert_eq!(
        super::super::arrival::take_swap_from(&scenario.caches),
        None
    );
}

#[cfg(feature = "desktop")]
#[test]
fn only_a_kit_attached_by_with_installer_makes_the_service_installable() {
    let scenario = Scenario::new();
    let announce = |updates: &mut Updates| {
        updates
            .dispatch(&crate::bridge::Command::CheckUpdate {})
            .unwrap()
            .unwrap();
        let until = Instant::now() + PATIENCE;
        while updates.publisher().view().latest.is_none() {
            assert!(Instant::now() < until, "the release was never announced");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let mut updates = crate::desktop::preferences::with_installer(
        updates_for_kit(&scenario),
        Some(scenario.native()),
    );
    announce(&mut updates);
    assert!(
        updates.publisher().view().installable,
        "a kit was attached but the service is not installable"
    );
    let mut updates =
        crate::desktop::preferences::with_installer(updates_for_kit(&scenario), None::<Native>);
    announce(&mut updates);
    assert!(
        !updates.publisher().view().installable,
        "without a kit the service must stay a notice only"
    );
}

#[cfg(feature = "desktop")]
fn updates_for_kit(_scenario: &Scenario) -> Updates {
    Updates::start(
        Box::new(MemoryStore(Arc::new(Mutex::new(None)))),
        Only(release_of(new(), PACKAGE_BYTES)),
        |_| {},
    )
    .unwrap()
}

#[test]
fn a_stopped_preparation_is_not_a_failure() {
    let scenario = Scenario::new();
    let mut native = scenario.native();
    let stop = AtomicBool::new(true);
    let result = native.prepare(&package_of(new(), PACKAGE_BYTES), &mut |_: u64| {}, &stop);
    assert!(
        matches!(result, Err(None)),
        "a stopped preparation must be None, not a failure"
    );
}
