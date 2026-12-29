use super::{
    Installer, Reason, Tools,
    download::Source,
    program::{self, Config, ExitCode},
};
use crate::{
    identifiers,
    update::{Package, Version, release::parse_release},
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt as _,
        fs::PermissionsExt as _,
        io::{AsRawFd as _, FromRawFd as _},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const OLD: &str = "0.6.0";
const NEW: &str = "0.7.0";
const OLD_PKGVER: &str = "0.6.0-1";
const NEW_PKGVER: &str = "0.7.0-1";
const PACKAGE_BYTES: &[u8] = b"vpnt-package-bytes-for-tests";

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Scenario {
    root: PathBuf,
    bin: PathBuf,
    caches: PathBuf,
    key: SigningKey,
    package: Vec<u8>,
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Scenario {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp/vpt189c");
        fs::create_dir_all(&base).unwrap();
        let root = base.join(format!("linux-installer-{}-{n}", std::process::id()));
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
            root: root.clone(),
            bin,
            caches,
            key: SigningKey::from_bytes(&seed),
            package: PACKAGE_BYTES.to_vec(),
        };
        scenario.write_tools();
        fs::write(scenario.bin.join("state"), format!("{OLD_PKGVER}\n")).unwrap();
        fs::write(
            scenario.bin.join("install_version"),
            format!("{NEW_PKGVER}\n"),
        )
        .unwrap();
        fs::write(scenario.bin.join("pkginfo"), pkginfo(NEW_PKGVER)).unwrap();
        scenario.serve(&scenario.package.clone(), NEW_PKGVER);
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
env | sed -E 's/=.*//' >> "$dir/curl.env"
if [ -f "$dir/curl_fail" ]; then exit 1; fi
if [ -f "$dir/swap_folder" ]; then
  folder=$(cat "$dir/swap_folder"); rm "$dir/swap_folder"
  mv "$folder" "$folder-moved"; ln -s "$dir/../elsewhere" "$folder"; fi
url=""
for a in "$@"; do url="$a"; done
case "$url" in
 *.manifest.sig) cat -- "$dir/sig.bin" ;;
 *.manifest)
   if [ -f "$dir/manifest_oversize" ]; then head -c 1025 /dev/zero; else cat -- "$dir/manifest.txt"; fi ;;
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
 -Qoq)
   if [ -f "$dir/qoq_fail" ]; then exit 1; fi
   if [ -f "$dir/qoq_wrong" ]; then printf 'other\n'; else printf 'vpnt\n'; fi
   if [ -f "$dir/qoq_long" ]; then head -c 5000 /dev/zero | tr '\0' '\n'; fi
   exit 0 ;;
 -Q)
   if [ -f "$dir/q_fail" ]; then exit 1; fi
   printf 'vpnt %s\n' "$(cat "$dir/state")"; exit 0 ;;
 -T)
   if [ -f "$dir/missing_deps" ] && grep -qxF -- "$2" "$dir/missing_deps"; then
     printf 'missing %s\n' "$2"; exit 1; fi
   exit 0 ;;
 -U)
   last=""
   for a in "$@"; do last="$a"; done
   cp -- "$last" "$dir/received.pkg" 2>/dev/null || exit 1
   if [ -f "$dir/install_fail" ]; then exit 1; fi
   if [ -f "$dir/install_version" ]; then cp -- "$dir/install_version" "$dir/state"; fi
   exit 0 ;;
 *) exit 1 ;;
esac
"#,
        );
        write_script(
            &self.bin.join("bsdtar"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/bsdtar.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/bsdtar.log"; done
printf '\n' >> "$dir/bsdtar.log"
if [ -f "$dir/bsdtar_fail" ]; then exit 1; fi
if [ -f "$dir/change_stored" ]; then printf changed > "$(cat "$dir/change_stored")"; fi
cat -- "$2" > "$dir/bsdtar.read"
cat -- "$dir/pkginfo"
"#,
        );
        write_script(
            &self.bin.join("pkexec"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/pkexec.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/pkexec.log"; done
printf '\n' >> "$dir/pkexec.log"
printf '%s\n' "$@" > "$dir/pkexec.args"
env | sed -E 's/=.*//' > "$dir/pkexec.env"
pwd > "$dir/pkexec.cwd"
if [ -f "$dir/pkexec_no_read" ]; then
  if [ -f "$dir/pkexec_exit" ]; then exit "$(cat "$dir/pkexec_exit")"; fi
  exit 0
fi
cat > "$dir/pkexec.stdin"
if [ -f "$dir/pkexec_install_then_signal" ] && [ -f "$dir/install_version" ]; then
  cp -- "$dir/install_version" "$dir/state"; kill -9 $$; fi
if [ -f "$dir/pkexec_signal" ]; then kill -9 $$; fi
if [ -f "$dir/pkexec_install" ] && [ -f "$dir/install_version" ]; then
  cp -- "$dir/install_version" "$dir/state"; fi
if [ -f "$dir/pkexec_exit" ]; then exit "$(cat "$dir/pkexec_exit")"; fi
exit 0
"#,
        );
        write_script(
            &self.bin.join("vercmp"),
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ -f "$dir/vercmp_result" ]; then cat "$dir/vercmp_result"; exit 0; fi
if [ "$1" = "$2" ]; then printf '0\n'; exit 0; fi
if [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$2" ]; then printf '1\n'; else printf -- '-1\n'; fi
"#,
        );
        write_script(
            &self.bin.join("systemd-run"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/systemd-run.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/systemd-run.log"; done
printf '\n' >> "$dir/systemd-run.log"
while [ $# -gt 0 ]; do if [ "$1" = "--" ]; then shift; break; fi; shift; done
if [ $# -eq 0 ]; then exit 1; fi
exec "$@"
"#,
        );
        write_script(
            &self.bin.join("systemctl"),
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ -f "$dir/unit_silent" ]; then exit 1; fi
if [ "$*" != "is-active vpnt-update.service" ]; then exit 1; fi
if [ -f "$dir/unit_state" ]; then cat "$dir/unit_state"; exit 0; fi
printf 'inactive\n'; exit 3
"#,
        );
        fs::write(self.bin.join("helper"), b"dummy").unwrap();
    }

    /// What curl serves for the package, and the manifest signed for it.
    fn serve(&self, package: &[u8], pkgver: &str) {
        fs::write(self.bin.join("package.bin"), package).unwrap();
        let (text, signature) = self.manifest_for(package, pkgver);
        fs::write(self.bin.join("manifest.txt"), &text).unwrap();
        fs::write(self.bin.join("sig.bin"), signature).unwrap();
    }

    /// Only the package bytes curl serves; manifest and signature stay.
    fn serve_package_only(&self, package: &[u8]) {
        fs::write(self.bin.join("package.bin"), package).unwrap();
    }

    fn manifest_for(&self, hashed: &[u8], pkgver: &str) -> (Vec<u8>, Vec<u8>) {
        let mut digest = Sha256::new();
        digest.update(hashed);
        let sha: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let text = format!(
            "vpnt-linux-update-v1\nfile=vpnt-{pkgver}-x86_64.pkg.tar.zst\npkgname=vpnt\npkgver={pkgver}\narch=x86_64\nsize={}\nsha256={sha}\n",
            hashed.len()
        )
        .into_bytes();
        let signature = self.key.sign(&text).to_bytes();
        (text, signature.to_vec())
    }

    fn installer(&self) -> Installer {
        Installer::at(
            Version::parse(OLD).unwrap(),
            unsafe { libc::getuid() },
            self.caches.clone(),
            Tools {
                pacman: self.bin.join("pacman"),
                bsdtar: self.bin.join("bsdtar"),
                pkexec: self.bin.join("pkexec"),
                helper: self.bin.join("helper"),
                keys: vec![*self.key.verifying_key().as_bytes()],
                source: Source {
                    program: self.bin.join("curl"),
                    address: Some("https://github.com/djalmajr/vpnt/releases/download".to_owned()),
                    ..Source::default()
                },
                query_timeout: Duration::from_secs(5),
            },
        )
    }

    fn folder(&self) -> PathBuf {
        self.caches.join(identifiers::APP).join("update")
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.bin.join(name)).unwrap_or_default()
    }

    fn flag(&self, name: &str) {
        fs::write(self.bin.join(name), b"").unwrap();
    }

    fn write_flag(&self, name: &str, text: &str) {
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

fn package_of(version: &str, bytes: &[u8]) -> Package {
    let mut digest = Sha256::new();
    digest.update(bytes);
    let sha: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("vpnt-{version}-1-x86_64.pkg.tar.zst");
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

fn prepare(scenario: &Scenario, package: &Package) -> Result<super::Prepared, Reason> {
    let mut progress = |_: u64| {};
    scenario
        .installer()
        .prepare(package, &mut progress, &AtomicBool::new(false))
}

fn prepare_ok(scenario: &Scenario, package: &Package) -> super::Prepared {
    prepare(scenario, package).unwrap()
}

/// Curl calls for the package itself, not for its manifest or signature.
fn package_downloads(scenario: &Scenario) -> usize {
    scenario
        .log("curl.log")
        .lines()
        .filter(|line| line.ends_with(".pkg.tar.zst"))
        .count()
}

fn expect_reason<T>(result: Result<T, Reason>, expected: Reason) {
    match result {
        Err(reason) => assert_eq!(reason, expected),
        Ok(_) => panic!("expected {expected:?}, got Ok"),
    }
}

fn pkexec_input(scenario: &Scenario) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let input = fs::read(scenario.bin.join("pkexec.stdin")).unwrap();
    let (signature, rest) = input.split_at(64);
    let length = u16::from_be_bytes(rest[..2].try_into().unwrap()) as usize;
    let (text, package) = rest[2..].split_at(length);
    (signature.to_vec(), text.to_vec(), package.to_vec())
}

#[test]
fn prepare_downloads_and_checks_everything_without_pkexec() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let mut arrived = Vec::new();
    let prepared = {
        let mut progress = |bytes| arrived.push(bytes);
        scenario
            .installer()
            .prepare(&package, &mut progress, &AtomicBool::new(false))
            .unwrap()
    };
    assert_eq!(prepared.version(), Version::parse(NEW).unwrap());
    assert!(!prepared.changes_component());
    assert_eq!(arrived.last(), Some(&package.size()));
    assert!(arrived.iter().all(|bytes| *bytes <= package.size()));
    let curl = scenario.log("curl.log");
    assert!(curl.contains(".manifest\n"), "{curl}");
    assert!(curl.contains(".manifest.sig"), "{curl}");
    assert_eq!(package_downloads(&scenario), 1, "{curl}");
    assert!(scenario.log("pacman.log").contains("-Qoq /usr/bin/vpnt"));
    assert!(scenario.log("bsdtar.log").contains(".PKGINFO"));
    let pacman = scenario.log("pacman.log");
    assert!(
        pacman.contains("-T glibc") && pacman.contains("-T openssl"),
        "{pacman}"
    );
    assert!(!scenario.bin.join("pkexec.stdin").exists());
    assert_eq!(
        fs::read(
            scenario
                .folder()
                .join(format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst"))
        )
        .unwrap(),
        scenario.package
    );
    drop(prepared);
}

#[test]
fn not_newer_is_untrusted_before_anything_runs() {
    for version in [OLD, "0.5.0"] {
        let scenario = Scenario::new();
        let package = package_of(version, b"bytes");
        expect_reason(prepare(&scenario, &package), Reason::Untrusted);
        assert!(scenario.log("curl.log").is_empty());
        assert!(scenario.log("pacman.log").is_empty());
        assert!(scenario.log("bsdtar.log").is_empty());
    }
}

#[test]
fn pacman_not_installing_vpnt_is_location_before_download() {
    for flag in ["qoq_fail", "qoq_wrong"] {
        let scenario = Scenario::new();
        scenario.flag(flag);
        let package = package_of(NEW, &scenario.package);
        expect_reason(prepare(&scenario, &package), Reason::Location);
        assert!(scenario.log("curl.log").is_empty(), "{flag}");
    }
}

#[test]
fn manifest_with_a_byte_changed_is_untrusted_without_package_download() {
    let scenario = Scenario::new();
    let mut manifest = fs::read(scenario.bin.join("manifest.txt")).unwrap();
    manifest[10] ^= 0xff;
    fs::write(scenario.bin.join("manifest.txt"), manifest).unwrap();
    let package = package_of(NEW, &scenario.package);
    expect_reason(prepare(&scenario, &package), Reason::Untrusted);
    assert_eq!(
        package_downloads(&scenario),
        0,
        "{}",
        scenario.log("curl.log")
    );
}

/// Everything else matches: only the signature tells that it is not ours.
#[test]
fn manifest_signed_by_another_key_is_untrusted_without_package_download() {
    let scenario = Scenario::new();
    let stranger = Scenario::new();
    let (text, signature) = stranger.manifest_for(&scenario.package, NEW_PKGVER);
    assert_eq!(text, fs::read(scenario.bin.join("manifest.txt")).unwrap());
    fs::write(scenario.bin.join("sig.bin"), signature).unwrap();
    let package = package_of(NEW, &scenario.package);
    expect_reason(prepare(&scenario, &package), Reason::Untrusted);
    assert_eq!(package_downloads(&scenario), 0);
}

#[test]
fn manifest_for_another_version_is_untrusted_without_package_download() {
    let scenario = Scenario::new();
    let (text, signature) = scenario.manifest_for(&scenario.package, "0.7.1-1");
    fs::write(scenario.bin.join("manifest.txt"), text).unwrap();
    fs::write(scenario.bin.join("sig.bin"), signature).unwrap();
    let package = package_of(NEW, &scenario.package);
    expect_reason(prepare(&scenario, &package), Reason::Untrusted);
    assert_eq!(package_downloads(&scenario), 0);
}

#[test]
fn manifest_digest_different_from_github_is_damaged_without_package() {
    let scenario = Scenario::new();
    // Same length, different bytes: only the digest differs.
    let other = vec![b'X'; scenario.package.len()];
    let (text, signature) = scenario.manifest_for(&other, NEW_PKGVER);
    fs::write(scenario.bin.join("manifest.txt"), text).unwrap();
    fs::write(scenario.bin.join("sig.bin"), signature).unwrap();
    let package = package_of(NEW, &scenario.package);
    expect_reason(prepare(&scenario, &package), Reason::Damaged);
    assert_eq!(package_downloads(&scenario), 0);
}

#[test]
fn package_with_wrong_digest_is_damaged_and_not_kept() {
    let scenario = Scenario::new();
    let mut served = scenario.package.clone();
    served[0] ^= 0xff;
    scenario.serve_package_only(&served);
    let package = package_of(NEW, &scenario.package);
    expect_reason(prepare(&scenario, &package), Reason::Damaged);
    let folder = scenario.folder();
    assert!(
        !folder
            .join(format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst"))
            .exists()
    );
    let left = fs::read_dir(&folder)
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().ends_with(".partial"))
        })
        .unwrap_or(false);
    assert!(!left, "no .partial may remain");
}

#[test]
fn stored_package_is_reused_without_a_new_download() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    drop(prepare_ok(&scenario, &package));
    let before = package_downloads(&scenario);
    drop(prepare_ok(&scenario, &package));
    assert_eq!(
        package_downloads(&scenario),
        before,
        "stored package must not be downloaded again"
    );
}

#[test]
fn stored_package_with_wrong_digest_is_downloaded_again() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    drop(prepare_ok(&scenario, &package));
    fs::write(
        scenario
            .folder()
            .join(format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst")),
        b"corrupt",
    )
    .unwrap();
    drop(prepare_ok(&scenario, &package));
    assert_eq!(package_downloads(&scenario), 2);
}

/// Another program of the person put something else in its place.
#[test]
fn stored_package_that_is_a_link_or_a_pipe_is_downloaded_again() {
    for is_pipe in [false, true] {
        let scenario = Scenario::new();
        let package = package_of(NEW, &scenario.package);
        drop(prepare_ok(&scenario, &package));
        let stored = scenario
            .folder()
            .join(format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst"));
        let elsewhere = scenario.root.join("elsewhere");
        fs::rename(&stored, &elsewhere).unwrap();
        if is_pipe {
            let path = CString::new(stored.as_os_str().as_bytes()).unwrap();
            // SAFETY: the path is a live string that ends in zero.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        } else {
            std::os::unix::fs::symlink(&elsewhere, &stored).unwrap();
        }
        // Opening a pipe may wait forever for its other end.
        let installer = scenario.installer();
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let found = installer.prepare(&package, &mut |_| {}, &AtomicBool::new(false));
            let _ = send.send(found.map(drop));
        });
        let found = receive.recv_timeout(Duration::from_secs(20));
        assert_eq!(found, Ok(Ok(())), "pipe: {is_pipe}");
        assert_eq!(package_downloads(&scenario), 2, "pipe: {is_pipe}");
        assert!(fs::symlink_metadata(&stored).unwrap().is_file());
        assert_eq!(fs::read(&elsewhere).unwrap(), scenario.package);
    }
}

#[test]
fn missing_dependency_is_dependency_without_pkexec() {
    let scenario = Scenario::new();
    scenario.write_flag("missing_deps", "glibc\n");
    let package = package_of(NEW, &scenario.package);
    expect_reason(prepare(&scenario, &package), Reason::Dependency);
    assert!(!scenario.bin.join("pkexec.stdin").exists());
    assert!(scenario.log("pacman.log").contains("-T glibc"));
}

#[test]
fn pkginfo_mismatch_and_bsdtar_failure_are_untrusted() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("pkginfo"), pkginfo("0.9.0-1")).unwrap();
    expect_reason(
        prepare(&scenario, &package_of(NEW, &scenario.package)),
        Reason::Untrusted,
    );
    let scenario = Scenario::new();
    scenario.flag("bsdtar_fail");
    expect_reason(
        prepare(&scenario, &package_of(NEW, &scenario.package)),
        Reason::Untrusted,
    );
}

#[test]
fn stop_during_package_download_is_stopped_without_partial() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let stop = AtomicBool::new(false);
    let mut progress = |_| stop.store(true, Ordering::Release);
    let found = scenario.installer().prepare(&package, &mut progress, &stop);
    expect_reason(found, Reason::Stopped);
    let left = fs::read_dir(scenario.folder())
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().ends_with(".partial"))
        })
        .unwrap_or(false);
    assert!(!left, "no .partial may remain");
}

#[test]
fn oversized_manifest_is_damaged() {
    let scenario = Scenario::new();
    scenario.flag("manifest_oversize");
    expect_reason(
        prepare(&scenario, &package_of(NEW, &scenario.package)),
        Reason::Damaged,
    );
}

#[test]
fn install_success_sends_the_bytes_the_program_expects() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let prepared = prepare_ok(&scenario, &package);
    let installed = prepared.install().unwrap();
    assert_eq!(installed.version(), Version::parse(NEW).unwrap());
    let (signature, text, sent) = pkexec_input(&scenario);
    assert_eq!(signature.len(), 64);
    assert_eq!(text, fs::read(scenario.bin.join("manifest.txt")).unwrap());
    assert_eq!(sent, scenario.package);
    // The same input, through the real program with fake tools.
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let mut write = unsafe { File::from_raw_fd(fds[1]) };
    write.write_all(&signature).unwrap();
    write.write_all(&(text.len() as u16).to_be_bytes()).unwrap();
    write.write_all(&text).unwrap();
    write.write_all(&sent).unwrap();
    drop(write);
    let config = Config {
        pacman: scenario.bin.join("pacman"),
        bsdtar: scenario.bin.join("bsdtar"),
        vercmp: scenario.bin.join("vercmp"),
        systemd_run: scenario.bin.join("systemd-run"),
        systemctl: scenario.bin.join("systemctl"),
        work_dir: scenario.root.join("work"),
        db_lock: scenario.root.join("db.lck"),
        expected_owner: unsafe { libc::getuid() },
        keys: vec![*scenario.key.verifying_key().as_bytes()],
        input_timeout: Duration::from_secs(5),
        query_timeout: Duration::from_secs(5),
    };
    assert_eq!(program::run(&[], 0, &read, &config), ExitCode::Installed);
    let _ = Instant::now();
}

#[test]
fn install_maps_every_program_code() {
    for (code, expected) in [
        (126, Reason::Canceled),
        (127, Reason::Denied),
        (10, Reason::Untrusted),
        (11, Reason::Untrusted),
        (13, Reason::Untrusted),
        (15, Reason::Untrusted),
        (12, Reason::Damaged),
        (14, Reason::Location),
        (16, Reason::Dependency),
        (17, Reason::Busy),
    ] {
        let scenario = Scenario::new();
        scenario.write_flag("pkexec_exit", &format!("{code}\n"));
        let prepared = prepare_ok(&scenario, &package_of(NEW, &scenario.package));
        expect_reason(prepared.install(), expected);
    }
}

#[test]
fn install_unknown_code_asks_pacman() {
    let scenario = Scenario::new();
    scenario.flag("pkexec_install");
    scenario.write_flag("pkexec_exit", "99\n");
    let prepared = prepare_ok(&scenario, &package_of(NEW, &scenario.package));
    assert_eq!(
        prepared.install().unwrap().version(),
        Version::parse(NEW).unwrap()
    );
    let scenario = Scenario::new();
    scenario.write_flag("pkexec_exit", "99\n");
    let prepared = prepare_ok(&scenario, &package_of(NEW, &scenario.package));
    expect_reason(prepared.install(), Reason::Install);
}

#[test]
fn install_signal_after_pacman_is_installed_and_without_it_is_install() {
    let scenario = Scenario::new();
    scenario.flag("pkexec_install_then_signal");
    let prepared = prepare_ok(&scenario, &package_of(NEW, &scenario.package));
    assert_eq!(
        prepared.install().unwrap().version(),
        Version::parse(NEW).unwrap()
    );
    let scenario = Scenario::new();
    scenario.flag("pkexec_signal");
    let prepared = prepare_ok(&scenario, &package_of(NEW, &scenario.package));
    expect_reason(prepared.install(), Reason::Install);
}

/// What the shell of the fake `pkexec` adds by itself: `dash` only the first,
/// `bash` the three.
const SHELL_NAMES: [&str; 3] = ["PWD", "SHLVL", "_"];

#[test]
fn pkexec_gets_fixed_arguments_an_empty_environment_and_root() {
    let scenario = Scenario::new();
    let prepared = prepare_ok(&scenario, &package_of(NEW, &scenario.package));
    prepared.install().unwrap();
    assert_eq!(
        fs::read_to_string(scenario.bin.join("pkexec.args"))
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        [
            "--disable-internal-agent",
            scenario.bin.join("helper").to_str().unwrap()
        ]
    );
    let env_text = fs::read_to_string(scenario.bin.join("pkexec.env")).unwrap();
    let names: Vec<_> = env_text
        .lines()
        .filter(|name| !SHELL_NAMES.contains(name))
        .collect();
    assert!(names.is_empty(), "{names:?}");
    assert_eq!(
        fs::read_to_string(scenario.bin.join("pkexec.cwd")).unwrap(),
        "/\n"
    );
}

#[test]
fn install_sends_the_checked_descriptor_not_the_replaced_path() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let prepared = prepare_ok(&scenario, &package);
    let path = scenario
        .folder()
        .join(format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst"));
    let replacement = path.with_extension("replacement");
    fs::write(&replacement, b"replaced bytes").unwrap();
    fs::rename(&replacement, &path).unwrap();
    prepared.install().unwrap();
    assert_eq!(pkexec_input(&scenario).2, scenario.package);
}

#[test]
fn bytes_that_were_checked_cannot_change() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let stored = scenario
        .folder()
        .join(format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst"));
    // The same file, changed in place before and after the last check.
    scenario.write_flag("change_stored", stored.to_str().unwrap());
    let prepared = prepare_ok(&scenario, &package);
    assert_eq!(fs::read(&stored).unwrap(), b"changed");
    assert_eq!(
        fs::read(scenario.bin.join("bsdtar.read")).unwrap(),
        scenario.package
    );
    // Any process of the person can open the memory by this path.
    let memory = format!("/proc/self/fd/{}", prepared.checked.as_raw_fd());
    let mut opened = fs::OpenOptions::new().write(true).open(&memory).unwrap();
    assert!(opened.write_all(b"changed").is_err());
    assert!(opened.set_len(0).is_err());
    prepared.install().unwrap();
    assert_eq!(pkexec_input(&scenario).2, scenario.package);
}

/// Another folder takes the name of ours during the first download.
#[test]
fn folder_swapped_during_the_download_changes_nothing_outside() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let name = format!("vpnt-{NEW}-1-x86_64.pkg.tar.zst");
    let elsewhere = scenario.root.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let theirs = elsewhere.join(format!("{name}.partial"));
    fs::write(&theirs, b"theirs").unwrap();
    let folder = scenario.folder();
    scenario.write_flag("swap_folder", folder.to_str().unwrap());
    drop(prepare_ok(&scenario, &package));
    assert!(fs::symlink_metadata(&folder).unwrap().is_symlink());
    assert_eq!(fs::read(&theirs).unwrap(), b"theirs");
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
    let moved = folder.with_file_name("update-moved");
    assert_eq!(fs::read(moved.join(name)).unwrap(), scenario.package);
}

#[test]
fn stop_ends_the_check_of_the_bytes() {
    let scenario = Scenario::new();
    let path = scenario.root.join("bytes");
    fs::write(&path, &scenario.package).unwrap();
    let package = package_of(NEW, &scenario.package);
    let check = |stop| {
        let mut file = File::open(&path).unwrap();
        super::verify(
            &mut file,
            package.size(),
            package.sha256(),
            &AtomicBool::new(stop),
        )
    };
    drop(check(false).unwrap());
    expect_reason(check(true), Reason::Stopped);
}

#[test]
fn a_system_failure_creating_or_sealing_the_memory_is_install() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    let sha = package.sha256();
    fs::write(scenario.root.join("bytes"), &scenario.package).unwrap();
    let check = |make_memory: fn() -> std::io::Result<File>,
                 seal_it: fn(&File) -> std::io::Result<()>| {
        let mut file = File::open(scenario.root.join("bytes")).unwrap();
        super::verify_with(
            &mut file,
            package.size(),
            sha,
            &AtomicBool::new(false),
            make_memory,
            seal_it,
        )
    };
    let refuse = || Err::<File, _>(std::io::Error::from_raw_os_error(libc::EINVAL));
    expect_reason(check(refuse, super::seal), Reason::Install);
    let full = || Err::<File, _>(std::io::Error::from_raw_os_error(libc::ENOSPC));
    expect_reason(check(full, super::seal), Reason::Space);
    // The seal failing is an install failure too, and a digest that does
    // not match stays damaged.
    let mut file = File::open(scenario.root.join("bytes")).unwrap();
    expect_reason(
        super::verify_with(
            &mut file,
            package.size(),
            sha,
            &AtomicBool::new(false),
            super::memory,
            |_| Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
        ),
        Reason::Install,
    );
    let mut file = File::open(scenario.root.join("bytes")).unwrap();
    let other = [0u8; 32];
    expect_reason(
        super::verify_with(
            &mut file,
            package.size(),
            &other,
            &AtomicBool::new(false),
            super::memory,
            super::seal,
        ),
        Reason::Damaged,
    );
}

#[test]
fn tools_that_print_too_much_are_refused() {
    let scenario = Scenario::new();
    let package = package_of(NEW, &scenario.package);
    // Without its size, each of the two answers would be good.
    let long = pkginfo(NEW_PKGVER) + &"# note\n".repeat(10_000);
    scenario.write_flag("pkginfo", &long);
    expect_reason(prepare(&scenario, &package), Reason::Untrusted);
    scenario.write_flag("pkginfo", &pkginfo(NEW_PKGVER));
    scenario.flag("qoq_long");
    expect_reason(prepare(&scenario, &package), Reason::Location);
    fs::remove_file(scenario.bin.join("qoq_long")).unwrap();
    drop(prepare_ok(&scenario, &package));
}

#[test]
fn interrupted_write_is_not_the_result() {
    let large = vec![b'x'; 200_000];
    for (code, expected) in [(0, None), (126, Some(Reason::Canceled))] {
        let scenario = Scenario::new();
        scenario.serve(&large, NEW_PKGVER);
        scenario.flag("pkexec_no_read");
        scenario.write_flag("pkexec_exit", &format!("{code}\n"));
        let prepared = prepare_ok(&scenario, &package_of(NEW, &large));
        let found = prepared.install();
        match expected {
            None => assert_eq!(found.unwrap().version(), Version::parse(NEW).unwrap()),
            Some(reason) => expect_reason(found, reason),
        }
    }
}

#[test]
fn current_is_location_when_not_installed_at_usr_bin_vpnt() {
    assert!(matches!(Installer::current(), Err(Reason::Location)));
}

#[test]
fn private_folder_is_0700_and_refuses_a_link() {
    let scenario = Scenario::new();
    let installer = scenario.installer();
    let folder = scenario.folder();
    fs::create_dir_all(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    drop(installer.private_folder().unwrap());
    assert_eq!(
        fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
        0o700
    );
    // Replace the folder with a link to a real folder.
    let target = scenario.root.join("elsewhere");
    fs::create_dir(&target).unwrap();
    fs::remove_dir(&folder).unwrap();
    std::os::unix::fs::symlink(&target, &folder).unwrap();
    expect_reason(installer.private_folder(), Reason::Download);
}

#[test]
fn clean_keeps_only_the_named_version_and_never_follows_links() {
    let scenario = Scenario::new();
    let folder = scenario.folder();
    fs::create_dir_all(&folder).unwrap();
    let names = |version: &str| {
        [
            format!("vpnt-{version}-1-x86_64.pkg.tar.zst"),
            format!("vpnt-{version}-1-x86_64.pkg.tar.zst.manifest"),
            format!("vpnt-{version}-1-x86_64.pkg.tar.zst.manifest.sig"),
            format!("vpnt-{version}-1-x86_64.pkg.tar.zst.partial"),
        ]
    };
    for version in ["0.6.1", "0.7.0", "0.8.0"] {
        for name in names(version) {
            fs::write(folder.join(name), b"x").unwrap();
        }
    }
    fs::write(folder.join("README"), b"keep").unwrap();
    fs::write(folder.join("vpnt-foo.pkg.tar.zst"), b"keep").unwrap();
    let outside = scenario.root.join("outside");
    fs::write(&outside, b"outside").unwrap();
    std::os::unix::fs::symlink(&outside, folder.join("vpnt-0.9.0-1-x86_64.pkg.tar.zst")).unwrap();
    scenario
        .installer()
        .clean(Some(Version::parse(NEW).unwrap()));
    for name in names(NEW) {
        assert!(folder.join(&name).exists(), "{name} must stay");
    }
    for version in ["0.6.1", "0.8.0"] {
        for name in names(version) {
            assert!(!folder.join(&name).exists(), "{name} must go");
        }
    }
    assert!(folder.join("README").exists());
    assert!(folder.join("vpnt-foo.pkg.tar.zst").exists());
    assert!(!folder.join("vpnt-0.9.0-1-x86_64.pkg.tar.zst").exists());
    assert_eq!(fs::read(&outside).unwrap(), b"outside");
    scenario.installer().clean(None);
    for name in names(NEW) {
        assert!(
            !folder.join(&name).exists(),
            "{name} must go with keep none"
        );
    }
}

#[test]
fn clean_does_not_follow_a_linked_download_folder() {
    let scenario = Scenario::new();
    let parent = scenario.caches.join(identifiers::APP);
    fs::create_dir_all(&parent).unwrap();
    let target = scenario.root.join("real-update");
    fs::create_dir_all(&target).unwrap();
    let file = target.join("vpnt-0.6.1-1-x86_64.pkg.tar.zst");
    fs::write(&file, b"x").unwrap();
    std::os::unix::fs::symlink(&target, parent.join("update")).unwrap();
    scenario.installer().clean(None);
    assert!(file.exists());
}
