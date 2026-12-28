use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs,
    os::unix::{fs::PermissionsExt as _, io::FromRawFd as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const INSTALLED: &str = "0.6.0-1";
const NEW: &str = "0.7.0-1";
const PACKAGE: &[u8] = b"vpnt-package-bytes-for-tests";

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Scenario {
    root: PathBuf,
    bin: PathBuf,
    work: PathBuf,
    db_lock: PathBuf,
    key: SigningKey,
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Scenario {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("vpnt-update-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        write_script(
            &bin.join("pacman"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/pacman.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/pacman.log"; done
printf '\n' >> "$dir/pacman.log"
if [ -f "$dir/pacman_sleep" ] && [ "$1" = "-Q" ]; then sleep "$(cat "$dir/pacman_sleep")"; fi
case "${1:-}" in
 -Q)
   if [ -f "$dir/q_fail" ]; then exit 1; fi
   if [ ! -f "$dir/state" ]; then exit 1; fi
   printf 'vpnt %s\n' "$(cat "$dir/state")"
   ;;
 -T)
   if [ -f "$dir/missing_deps" ] && grep -qxF -- "$2" "$dir/missing_deps" 2>/dev/null; then
     printf 'missing %s\n' "$2"; exit 1
   fi
   exit 0
   ;;
 -U)
   last=""
   for a in "$@"; do last="$a"; done
   cp -- "$last" "$dir/received.pkg" 2>/dev/null || exit 1
   if [ -f "$dir/install_fail" ]; then exit 1; fi
   if [ -f "$dir/install_version" ]; then cp -- "$dir/install_version" "$dir/state"; fi
   exit 0
   ;;
 *) exit 1 ;;
esac
"#,
        );
        write_script(
            &bin.join("bsdtar"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/bsdtar.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/bsdtar.log"; done
printf '\n' >> "$dir/bsdtar.log"
if [ -f "$dir/bsdtar_fail" ]; then exit 1; fi
if [ -f "$dir/lock_meanwhile" ]; then cp "$dir/lock_meanwhile" "$dir/../db.lck"; fi
cat -- "$dir/pkginfo"
"#,
        );
        write_script(
            &bin.join("vercmp"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/vercmp.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/vercmp.log"; done
printf '\n' >> "$dir/vercmp.log"
if [ -f "$dir/vercmp_result" ]; then cat "$dir/vercmp_result"; exit 0; fi
if [ "$1" = "$2" ]; then printf '0\n'; exit 0; fi
if [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$2" ]; then printf '1\n'; else printf -- '-1\n'; fi
"#,
        );
        write_script(
            &bin.join("systemd-run"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/systemd-run.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/systemd-run.log"; done
printf '\n' >> "$dir/systemd-run.log"
while [ $# -gt 0 ]; do if [ "$1" = "--" ]; then shift; break; fi; shift; done
if [ $# -eq 0 ]; then exit 1; fi
if [ -f "$dir/systemd_hold" ]; then sleep "$(cat "$dir/systemd_hold")"; fi
rm -f "$dir/unit_state"
exec "$@"
"#,
        );
        write_script(
            &bin.join("systemctl"),
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ -f "$dir/unit_silent" ]; then exit 1; fi
if [ "$*" != "is-active vpnt-update.service" ]; then exit 1; fi
if [ -f "$dir/unit_state" ]; then cat "$dir/unit_state"; exit 0; fi
printf 'inactive\n'; exit 3
"#,
        );
        fs::write(bin.join("state"), format!("{INSTALLED}\n")).unwrap();
        fs::write(bin.join("install_version"), format!("{NEW}\n")).unwrap();
        fs::write(bin.join("pkginfo"), pkginfo(NEW)).unwrap();
        let mut seed = [0; 32];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        Scenario {
            root: root.clone(),
            bin,
            work: root.join("work"),
            db_lock: root.join("db.lck"),
            key: SigningKey::from_bytes(&seed),
        }
    }

    fn config(&self) -> Config {
        Config {
            pacman: self.bin.join("pacman"),
            bsdtar: self.bin.join("bsdtar"),
            vercmp: self.bin.join("vercmp"),
            systemd_run: self.bin.join("systemd-run"),
            systemctl: self.bin.join("systemctl"),
            work_dir: self.work.clone(),
            db_lock: self.db_lock.clone(),
            expected_owner: unsafe { libc::getuid() },
            keys: vec![*self.key.verifying_key().as_bytes()],
            input_timeout: Duration::from_secs(5),
            query_timeout: Duration::from_secs(5),
        }
    }

    fn input(&self, package: &[u8], version: &str) -> Vec<u8> {
        self.input_for_sha(package, package, version)
    }

    fn input_for_sha(&self, sent: &[u8], hashed: &[u8], version: &str) -> Vec<u8> {
        let package = sent;
        let mut digest = Sha256::new();
        digest.update(hashed);
        let sha: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let text = format!(
            "vpnt-linux-update-v1\nfile=vpnt-{version}-x86_64.pkg.tar.zst\npkgname=vpnt\npkgver={version}\narch=x86_64\nsize={}\nsha256={sha}\n",
            package.len()
        )
        .into_bytes();
        let signature = self.key.sign(&text).to_bytes();
        let mut input = signature.to_vec();
        input.extend_from_slice(&(text.len() as u16).to_be_bytes());
        input.extend_from_slice(&text);
        input.extend_from_slice(package);
        input
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.bin.join(name)).unwrap_or_default()
    }

    fn installed_calls(&self) -> usize {
        self.log("pacman.log").matches("CALL -U").count()
    }

    fn copy_present(&self) -> bool {
        fs::read_dir(&self.work).is_ok_and(|mut entries| entries.next().is_some())
    }

    fn assert_no_install(&self) {
        assert_eq!(self.installed_calls(), 0, "pacman -U must not run");
        assert!(
            !self.bin.join("received.pkg").exists(),
            "no package may be handed over"
        );
        assert!(!self.copy_present(), "the copy must not remain");
    }
}

fn pkginfo(version: &str) -> String {
    format!("pkgname = vpnt\npkgver = {version}\narch = x86_64\ndepend = glibc\ndepend = openssl\n")
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn pipe() -> (File, File) {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let write = unsafe { File::from_raw_fd(fds[1]) };
    (read, write)
}

fn run_bytes(config: &Config, input: &[u8]) -> ExitCode {
    let (read, mut write) = pipe();
    write.write_all(input).unwrap();
    drop(write);
    let code = run(&[], 0, &read, config);
    drop(read);
    code
}

fn run_scenario(scenario: &Scenario) -> ExitCode {
    run_bytes(&scenario.config(), &scenario.input(PACKAGE, NEW))
}

#[test]
fn fixed_production_values() {
    let config = production_config();
    assert_eq!(config.pacman, Path::new("/usr/bin/pacman"));
    assert_eq!(config.bsdtar, Path::new("/usr/bin/bsdtar"));
    assert_eq!(config.vercmp, Path::new("/usr/bin/vercmp"));
    assert_eq!(config.systemd_run, Path::new("/usr/bin/systemd-run"));
    assert_eq!(config.systemctl, Path::new("/usr/bin/systemctl"));
    assert_eq!(config.work_dir, Path::new("/run/vpnt-update"));
    assert_eq!(config.db_lock, Path::new("/var/lib/pacman/db.lck"));
    assert_eq!(config.expected_owner, 0);
    assert_eq!(config.keys, manifest::KEYS.to_vec());
    assert_eq!(config.input_timeout, Duration::from_secs(120));
    assert_eq!(config.query_timeout, Duration::from_secs(10));
}

#[test]
fn usage_rejects_arguments_and_non_root_before_reading() {
    let scenario = Scenario::new();
    let mut config = scenario.config();
    config.input_timeout = Duration::from_secs(5);
    for (args, euid) in [
        (vec![OsString::from("x")], 0),
        (Vec::new(), unsafe { libc::getuid() }),
    ] {
        let (read, _write) = pipe();
        let started = Instant::now();
        assert_eq!(run(&args, euid, &read, &config), ExitCode::Usage);
        assert!(started.elapsed() < Duration::from_secs(1), "must not read");
        assert!(!scenario.work.exists(), "no work folder on usage");
    }
}

#[test]
fn bad_signature_is_10_and_creates_nothing() {
    let scenario = Scenario::new();
    let other = SigningKey::from_bytes(&[7; 32]);
    let mut config = scenario.config();
    config.keys = vec![*other.verifying_key().as_bytes()];
    let mut input = scenario.input(PACKAGE, NEW);
    input[0] ^= 0xff;
    assert_eq!(run_bytes(&config, &input), ExitCode::Signature);
    assert!(!scenario.work.exists());
    scenario.assert_no_install();
}

#[test]
fn signed_format_is_11_and_creates_nothing() {
    let scenario = Scenario::new();
    // A truly signed but malformed text: sign a bad text with the key.
    let text = b"vpnt-linux-update-v2\npkgname=vpnt\n";
    let signature = scenario.key.sign(text).to_bytes();
    let mut input = signature.to_vec();
    input.extend_from_slice(&(text.len() as u16).to_be_bytes());
    input.extend_from_slice(text);
    input.extend_from_slice(PACKAGE);
    assert_eq!(run_bytes(&scenario.config(), &input), ExitCode::Format);
    assert!(!scenario.work.exists());
    scenario.assert_no_install();
    // A length outside 1..=1024 is a format refusal before any text.
    for length in [0u16, 1025] {
        let mut header = vec![0; 64];
        header[0] = 1;
        header.extend_from_slice(&length.to_be_bytes());
        assert_eq!(run_bytes(&scenario.config(), &header), ExitCode::Format);
    }
}

#[test]
fn package_sha_mismatch_is_12_and_no_install() {
    let scenario = Scenario::new();
    let mut flipped = PACKAGE.to_vec();
    flipped[0] ^= 0xff;
    assert_eq!(
        run_bytes(
            &scenario.config(),
            &scenario.input_for_sha(&flipped, PACKAGE, NEW)
        ),
        ExitCode::Package
    );
    scenario.assert_no_install();
}

#[test]
fn package_extra_byte_is_12_and_no_install() {
    let scenario = Scenario::new();
    let mut input = scenario.input(PACKAGE, NEW);
    input.push(b'x');
    assert_eq!(run_bytes(&scenario.config(), &input), ExitCode::Package);
    scenario.assert_no_install();
}

#[test]
fn package_short_is_12_and_no_install() {
    let scenario = Scenario::new();
    let mut input = scenario.input(PACKAGE, NEW);
    input.truncate(input.len() - 1);
    assert_eq!(run_bytes(&scenario.config(), &input), ExitCode::Package);
    scenario.assert_no_install();
}

#[test]
fn input_timeout_is_12_without_reading_past_deadline() {
    let scenario = Scenario::new();
    let mut config = scenario.config();
    config.input_timeout = Duration::from_millis(200);
    let (read, _write) = pipe();
    let started = Instant::now();
    assert_eq!(run(&[], 0, &read, &config), ExitCode::Package);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!scenario.work.exists());
}

#[test]
fn single_deadline_not_per_read() {
    let scenario = Scenario::new();
    let mut config = scenario.config();
    config.input_timeout = Duration::from_millis(200);
    let input = scenario.input(PACKAGE, NEW);
    let (read, write) = pipe();
    let writer = std::thread::spawn(move || {
        let mut write = write;
        for chunk in input.chunks(16) {
            if write.write_all(chunk).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(60));
        }
    });
    assert_eq!(run(&[], 0, &read, &config), ExitCode::Package);
    let _ = writer.join();
    assert!(!scenario.work.exists());
    scenario.assert_no_install();
}

#[test]
fn success_installs_through_systemd_run_and_copies_bytes() {
    let scenario = Scenario::new();
    assert_eq!(run_scenario(&scenario), ExitCode::Installed);
    let expected = format!(
        "CALL --quiet --wait --collect --unit=vpnt-update -- {} -U --noconfirm -- {}/package-",
        scenario.bin.join("pacman").display(),
        scenario.work.display()
    );
    let log = scenario.log("systemd-run.log");
    let name = log.trim().strip_prefix(&expected).expect(&log);
    let digits = name.strip_suffix(".pkg.tar.zst").expect(&log);
    assert_eq!(digits.len(), 32, "{log}");
    assert!(digits.bytes().all(|byte| byte.is_ascii_hexdigit()), "{log}");
    assert_eq!(
        fs::read(scenario.bin.join("received.pkg")).unwrap(),
        PACKAGE
    );
    assert_eq!(
        fs::read_to_string(scenario.bin.join("state"))
            .unwrap()
            .trim(),
        NEW
    );
    assert!(!scenario.copy_present());
}

#[test]
fn stale_copy_is_removed_and_replaced() {
    let scenario = Scenario::new();
    fs::create_dir_all(&scenario.work).unwrap();
    fs::set_permissions(&scenario.work, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(scenario.work.join("package-0.pkg.tar.zst"), b"stale junk").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::Installed);
    assert_eq!(
        fs::read(scenario.bin.join("received.pkg")).unwrap(),
        PACKAGE
    );
    assert!(!scenario.copy_present());
}

#[test]
fn pkginfo_mismatches_are_13() {
    for (name, text) in [
        ("pkgver mismatch", pkginfo("0.9.0-1")),
        ("wrong arch", pkginfo(NEW).replace("x86_64", "aarch64")),
        (
            "duplicate pkgname",
            format!("pkgname = vpnt\n{}", pkginfo(NEW)),
        ),
        (
            "missing pkgname",
            pkginfo(NEW).replace("pkgname = vpnt\n", ""),
        ),
        ("wrong pkgname", pkginfo(NEW).replace("vpnt", "other")),
    ] {
        let scenario = Scenario::new();
        fs::write(scenario.bin.join("pkginfo"), text).unwrap();
        assert_eq!(run_scenario(&scenario), ExitCode::PkgInfo, "{name}");
        scenario.assert_no_install();
    }
}

#[test]
fn bsdtar_failure_is_13() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("bsdtar_fail"), b"").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::PkgInfo);
    scenario.assert_no_install();
}

#[test]
fn pacman_query_failure_is_14() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("q_fail"), b"").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::NotInstalled);
    scenario.assert_no_install();
}

#[test]
fn query_timeout_is_killed_and_refused() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("pacman_sleep"), "3\n").unwrap();
    let mut config = scenario.config();
    config.query_timeout = Duration::from_millis(200);
    let started = Instant::now();
    assert_eq!(
        run_bytes(&config, &scenario.input(PACKAGE, NEW)),
        ExitCode::NotInstalled
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    scenario.assert_no_install();
}

#[test]
fn equal_and_lower_versions_are_15() {
    for result in ["0\n", "-1\n"] {
        let scenario = Scenario::new();
        fs::write(scenario.bin.join("vercmp_result"), result).unwrap();
        assert_eq!(run_scenario(&scenario), ExitCode::NotNewer, "{result}");
        scenario.assert_no_install();
    }
}

#[test]
fn missing_dependency_is_16() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("missing_deps"), "glibc\n").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::Dependency);
    scenario.assert_no_install();
}

#[test]
fn db_lock_is_17_and_preserved() {
    let scenario = Scenario::new();
    fs::write(&scenario.db_lock, b"held\n").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::Busy);
    assert_eq!(fs::read(&scenario.db_lock).unwrap(), b"held\n");
    scenario.assert_no_install();
}

/// A killed run left its unit installing: its copy must stay as it is.
#[test]
fn running_unit_is_17_and_its_copy_stays() {
    for state in ["active\n", "activating\n", "deactivating\n"] {
        let scenario = Scenario::new();
        fs::create_dir_all(&scenario.work).unwrap();
        fs::set_permissions(&scenario.work, fs::Permissions::from_mode(0o700)).unwrap();
        let other = scenario.work.join("package-0.pkg.tar.zst");
        fs::write(&other, b"being read").unwrap();
        fs::write(scenario.bin.join("unit_state"), state).unwrap();
        assert_eq!(run_scenario(&scenario), ExitCode::Busy, "{state}");
        assert_eq!(fs::read(&other).unwrap(), b"being read");
        assert_eq!(fs::read_dir(&scenario.work).unwrap().count(), 1);
        assert_eq!(scenario.installed_calls(), 0);
    }
}

#[test]
fn silent_systemd_is_18() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("unit_silent"), b"").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::System);
    scenario.assert_no_install();
}

/// `systemd-run` can die before the unit: the copy is there until it ends, and
/// the version is read only then.
#[test]
fn copy_stays_until_the_unit_ends() {
    let scenario = Scenario::new();
    write_script(
        &scenario.bin.join("systemd-run"),
        r#"#!/bin/sh
dir=$(dirname "$0")
printf 'active\n' > "$dir/unit_state"
while [ "$1" != "--" ]; do shift; done; shift
(sleep 0.6; "$@"; rm "$dir/unit_state") >/dev/null 2>&1 &
kill -9 $$
"#,
    );
    assert_eq!(run_scenario(&scenario), ExitCode::Installed);
    assert_eq!(
        fs::read(scenario.bin.join("received.pkg")).unwrap(),
        PACKAGE
    );
    assert!(!scenario.copy_present());
}

/// `systemd-run` dies, and `unit` is what goes on without it.
fn run_with_killed_wait(scenario: &Scenario, unit: &str, limit: Duration) -> ExitCode {
    let script = format!(
        r#"#!/bin/sh
dir=$(dirname "$0")
while [ "$1" != "--" ]; do shift; done; shift
{unit}
kill -9 $$
"#
    );
    write_script(&scenario.bin.join("systemd-run"), &script);
    let mut config = scenario.config();
    config.query_timeout = limit;
    let (read, mut write) = pipe();
    write.write_all(&scenario.input(PACKAGE, NEW)).unwrap();
    drop(write);
    run(&[], 0, &read, &config)
}

#[test]
fn unit_that_starts_after_the_wait_died_is_waited_for() {
    let scenario = Scenario::new();
    let unit = r#"(sleep 0.4; echo active > "$dir/unit_state"; sleep 0.4; "$@"; rm "$dir/unit_state") >/dev/null 2>&1 &"#;
    let code = run_with_killed_wait(&scenario, unit, Duration::from_secs(5));
    assert_eq!(code, ExitCode::Installed);
    assert!(!scenario.copy_present());
}

#[test]
fn systemd_that_does_not_answer_for_a_moment_is_asked_again() {
    let scenario = Scenario::new();
    let unit = r#"echo active > "$dir/unit_state"; touch "$dir/unit_silent"
(sleep 0.4; rm "$dir/unit_silent"; sleep 0.4; "$@"; rm "$dir/unit_state") >/dev/null 2>&1 &"#;
    let code = run_with_killed_wait(&scenario, unit, Duration::from_secs(5));
    assert_eq!(code, ExitCode::Installed);
    assert!(!scenario.copy_present());
}

/// Nobody can say whether `pacman` still reads the copy.
#[test]
fn copy_stays_when_the_end_is_not_certain() {
    for unit in [r#"touch "$dir/unit_silent""#, ":"] {
        let scenario = Scenario::new();
        let code = run_with_killed_wait(&scenario, unit, Duration::from_millis(300));
        assert_eq!(code, ExitCode::NotChanged, "{unit}");
        assert!(scenario.copy_present(), "{unit}");
        let _ = fs::remove_file(scenario.bin.join("unit_silent"));
        write_script(&scenario.bin.join("systemd-run"), "#!/bin/sh\nexit 1\n");
        assert_eq!(run_scenario(&scenario), ExitCode::NotChanged, "{unit}");
        assert!(!scenario.copy_present(), "{unit}");
    }
}

#[test]
fn unreadable_comparison_is_18() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("vercmp_result"), "?\n").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::System);
    scenario.assert_no_install();
}

/// Another `pacman` starts while the package is being checked.
#[test]
fn db_lock_that_appears_during_the_checks_is_17() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("lock_meanwhile"), b"held\n").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::Busy);
    assert_eq!(fs::read(&scenario.db_lock).unwrap(), b"held\n");
    scenario.assert_no_install();
}

/// The mask, the folder and the environment belong to the whole process, so
/// this one runs [`children_of_a_hostile_caller`] in a process of its own.
#[test]
fn children_get_nothing_from_the_caller() {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "--ignored", "--nocapture"])
        .arg("update::linux::program::tests::children_of_a_hostile_caller")
        .env("LD_LIBRARY_PATH", "/hostile")
        .current_dir(std::env::temp_dir());
    // SAFETY: umask is safe between fork and exec.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        });
    }
    let output = command.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
}

#[test]
#[ignore = "run by children_get_nothing_from_the_caller"]
fn children_of_a_hostile_caller() {
    let scenario = Scenario::new();
    let tools = ["pacman", "bsdtar", "vercmp", "systemd-run", "systemctl"];
    for tool in tools {
        let path = scenario.bin.join(tool);
        let body = fs::read_to_string(&path).unwrap();
        let probe = r#"#!/bin/sh
{ umask; pwd; env | sed -E '/^(PATH|LC_ALL)=/!s/=.*//'; } > "$(dirname "$0")/seen-$(basename "$0")"
"#;
        write_script(&path, &body.replacen("#!/bin/sh\n", probe, 1));
    }
    assert_eq!(run_scenario(&scenario), ExitCode::Installed);
    for tool in tools {
        let seen = scenario.log(&format!("seen-{tool}"));
        let mut lines = seen.lines();
        assert_eq!(lines.next(), Some("0022"), "{tool}: {seen}");
        assert_eq!(lines.next(), Some("/"), "{tool}: {seen}");
        // The shell of the fixture adds these: `dash` only the first, `bash`
        // the three. Only names are kept: a failure must not print a value of
        // the machine.
        let mut names: Vec<_> = lines
            .filter(|name| !["PWD", "SHLVL", "_"].contains(name))
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["LC_ALL=C", "PATH=/usr/bin"], "{tool}");
    }
}

#[test]
fn work_dir_symlink_is_18_and_not_followed() {
    let scenario = Scenario::new();
    let target = scenario.root.join("target");
    fs::create_dir_all(&target).unwrap();
    // The target passes the owner and mode checks, so only O_NOFOLLOW
    // can refuse the shortcut.
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&target, &scenario.work).unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::System);
    assert!(fs::read_dir(&target).unwrap().next().is_none());
    scenario.assert_no_install();
}

#[test]
fn work_dir_wrong_mode_is_18() {
    let scenario = Scenario::new();
    fs::create_dir_all(&scenario.work).unwrap();
    fs::set_permissions(&scenario.work, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::System);
    assert!(!scenario.copy_present());
    scenario.assert_no_install();
}

#[test]
fn work_dir_wrong_owner_is_18() {
    let scenario = Scenario::new();
    fs::create_dir_all(&scenario.work).unwrap();
    fs::set_permissions(&scenario.work, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = scenario.config();
    config.expected_owner = 999_999;
    assert_eq!(
        run_bytes(&config, &scenario.input(PACKAGE, NEW)),
        ExitCode::System
    );
    scenario.assert_no_install();
}

#[test]
fn install_failure_keeps_old_version_is_20() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("install_fail"), b"").unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::NotChanged);
    assert_eq!(scenario.installed_calls(), 1);
    assert!(!scenario.copy_present());
}

#[test]
fn install_success_but_version_unchanged_is_20() {
    let scenario = Scenario::new();
    fs::write(
        scenario.bin.join("install_version"),
        format!("{INSTALLED}\n"),
    )
    .unwrap();
    assert_eq!(run_scenario(&scenario), ExitCode::NotChanged);
    assert_eq!(scenario.installed_calls(), 1);
    assert!(!scenario.copy_present());
}

#[test]
fn concurrent_requests_one_installs_other_is_17() {
    let scenario = Scenario::new();
    fs::write(scenario.bin.join("systemd_hold"), "1\n").unwrap();
    let config = scenario.config();
    let input = scenario.input(PACKAGE, NEW);
    let (read_a, write_a) = pipe();
    let input_a = input.clone();
    let config_a = config.clone();
    let first = std::thread::spawn(move || {
        let mut write = write_a;
        write.write_all(&input_a).unwrap();
        drop(write);
        run(&[], 0, &read_a, &config_a)
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !scenario.bin.join("systemd-run.log").exists() {
        assert!(Instant::now() < deadline, "first request never installed");
        std::thread::sleep(Duration::from_millis(10));
    }
    let (read_b, mut write_b) = pipe();
    write_b.write_all(&input).unwrap();
    drop(write_b);
    let second = run(&[], 0, &read_b, &config);
    let first = first.join().unwrap();
    assert_eq!(first, ExitCode::Installed);
    assert_eq!(second, ExitCode::Busy);
    assert_eq!(scenario.installed_calls(), 1);
    assert!(!scenario.copy_present());
}

#[test]
fn polkit_action_contract() {
    let text = include_str!("../../../../packaging/linux/dev.djalmajr.vpnt.update.policy");
    assert!(text.starts_with("<?xml"), "xml declaration");
    // polkit ignores a file with another root, and says nothing.
    assert!(text.contains("\n<!DOCTYPE policyconfig PUBLIC\n"));
    assert!(text.contains("\n<policyconfig>\n"));
    assert!(text.ends_with("\n</policyconfig>\n"));
    assert!(text.contains(r#"<action id="dev.djalmajr.vpnt.update">"#));
    assert!(text.contains("<allow_any>no</allow_any>"));
    assert!(text.contains("<allow_inactive>no</allow_inactive>"));
    assert!(text.contains("<allow_active>auth_admin</allow_active>"));
    assert!(!text.contains("auth_admin_keep"));
    assert!(!text.contains("allow_gui"));
    assert!(text.contains(
        r#"<annotate key="org.freedesktop.policykit.exec.path">/usr/lib/vpnt/vpnt-update</annotate>"#
    ));
    assert!(text.contains("<icon_name>vpnt</icon_name>"));
    assert!(text.contains("<message>Authentication is required to update VPN Tray</message>"));
    assert!(text.contains(
        r#"<message xml:lang="pt_BR">Digite a senha para atualizar o VPN Tray</message>"#
    ));
    assert!(text.contains("<description>Update VPN Tray</description>"));
    assert!(text.contains(r#"<description xml:lang="pt_BR">Atualizar o VPN Tray</description>"#));
    assert_eq!(text.matches(r#"xml:lang="pt_BR""#).count(), 2);
}
