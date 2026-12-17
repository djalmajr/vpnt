use super::*;
use std::{
    os::unix::fs::symlink,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    home: PathBuf,
    uid: u32,
}
impl Fixture {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!(
            "vpnt-user-diagnostics-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(home.join("Library")).unwrap();
        fs::create_dir(home.join("Library/Application Support")).unwrap();
        Self {
            home,
            uid: unsafe { libc::geteuid() },
        }
    }
    fn directory(&self) -> PathBuf {
        self.home
            .join("Library/Application Support")
            .join(crate::identifiers::APP)
    }
    fn file(&self) -> PathBuf {
        self.directory().join("diagnostics.txt")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.home);
    }
}
#[test]
fn terminal_detection_covers_failed_attempts_and_cleanup_without_spurious_requests() {
    for state in [
        State::Off,
        State::Dropped,
        State::CredentialsRejected,
        State::GatewayTimeout,
        State::MissingProgram,
    ] {
        assert!(ended(State::Connecting, false, state, false), "{state:?}");
        assert!(
            ended(State::Disconnecting, false, state, false),
            "{state:?}"
        );
        assert!(ended(state, true, state, false), "cleanup {state:?}");
        assert!(!ended(state, false, state, false), "unchanged {state:?}");
    }
    for active in [
        State::Connecting,
        State::Connected,
        State::Unresponsive,
        State::Reconnecting,
    ] {
        assert!(!ended(active, false, active, false), "active {active:?}");
    }
}

#[test]
fn private_file_is_atomically_replaced_and_contains_the_rendered_logs() {
    let _: fn(&str) -> io::Result<()> = save;
    let f = Fixture::new();
    let log = Log {
        name: "charon.log".into(),
        status: Status::Present,
        modified: Some(123),
        lines: 1,
        text: "redacted\n".into(),
    };
    let data = render(DiagnosticsStatus::Ready, &[log]);
    assert!(data.contains("== charon.log (1 linhas, hora de modificação: 123)"));
    assert!(data.contains("redacted\n"));
    save_at(&f.home, f.uid, &data).unwrap();
    let first = fs::metadata(f.file()).unwrap();
    assert_eq!(first.mode() & 0o7777, 0o600);
    assert_eq!(first.uid(), f.uid);
    assert_eq!(fs::metadata(f.directory()).unwrap().mode() & 0o7777, 0o700);
    save_at(&f.home, f.uid, "second\n").unwrap();
    assert_ne!(first.ino(), fs::metadata(f.file()).unwrap().ino());
    assert_eq!(fs::read_to_string(f.file()).unwrap(), "second\n");
    assert_eq!(fs::read_dir(f.directory()).unwrap().count(), 1);
}
#[test]
fn check_target_rejects_foreign_file_owner_after_directory_admission() {
    let f = Fixture::new();
    save_at(&f.home, f.uid, "fixture diagnostic\n").unwrap();
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(f.directory())
        .unwrap();
    valid_dir(&dir, f.uid, true).expect("fixture bundle directory must be admitted");
    let actual = fs::metadata(f.file()).unwrap();
    assert_eq!(actual.uid(), f.uid);
    assert_eq!(actual.mode() & 0o7777, 0o600);
    assert_eq!(actual.nlink(), 1);
    let expected = Some((actual.dev(), actual.ino()));
    assert_eq!(check_target(&dir, f.uid).unwrap(), expected);
    let other_uid = f
        .uid
        .checked_add(1)
        .expect("fixture UID must have a different value");
    let refused = check_target(&dir, other_uid);
    assert!(
        refused.is_err(),
        "file owned by another UID must be refused"
    );
    assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(check_target(&dir, f.uid).unwrap(), expected);
    assert_eq!(fs::read(f.file()).unwrap(), b"fixture diagnostic\n");
}

#[test]
fn storage_refuses_symlinks_modes_hardlinks_and_wrong_owner() {
    for case in [
        "library-link",
        "support-link",
        "bundle-link",
        "file-link",
        "directory-mode",
        "file-mode",
        "file-hardlink",
        "owner",
    ] {
        let f = Fixture::new();
        let sentinel = f.home.join("sentinel");
        fs::write(&sentinel, b"unchanged").unwrap();
        match case {
            "library-link" => {
                fs::remove_dir(f.home.join("Library/Application Support")).unwrap();
                fs::remove_dir(f.home.join("Library")).unwrap();
                symlink(&sentinel, f.home.join("Library")).unwrap();
            }
            "support-link" => {
                fs::remove_dir(f.home.join("Library/Application Support")).unwrap();
                symlink(&sentinel, f.home.join("Library/Application Support")).unwrap();
            }
            "bundle-link" => symlink(&sentinel, f.directory()).unwrap(),
            _ => {
                save_at(&f.home, f.uid, "before\n").unwrap();
                match case {
                    "file-link" => {
                        fs::remove_file(f.file()).unwrap();
                        symlink(&sentinel, f.file()).unwrap();
                    }
                    "directory-mode" => {
                        fs::set_permissions(f.directory(), fs::Permissions::from_mode(0o755))
                            .unwrap()
                    }
                    "file-mode" => {
                        fs::set_permissions(f.file(), fs::Permissions::from_mode(0o644)).unwrap()
                    }
                    "file-hardlink" => fs::hard_link(f.file(), f.home.join("alias")).unwrap(),
                    _ => {}
                }
            }
        }
        let uid = if case == "owner" {
            f.uid.wrapping_add(1)
        } else {
            f.uid
        };
        assert!(save_at(&f.home, uid, "should not write").is_err(), "{case}");
        assert_eq!(fs::read(sentinel).unwrap(), b"unchanged");
    }
}
fn max_log_text() -> String {
    use crate::helper::diagnostics::{MAX_LOG_BYTES, MAX_LOG_LINES};
    // Exatamente `MAX_LOG_LINES` linhas terminadas em '\n' e
    // `MAX_LOG_BYTES` bytes: o máximo que o validador do protocolo aceita
    // por log, derivado das constantes de origem (helper/diagnostics.rs)
    // para acompanhar qualquer mudança delas.
    let bytes = MAX_LOG_BYTES as usize;
    assert!(bytes >= MAX_LOG_LINES, "fixture needs at least 1 byte/line");
    let payload = bytes - MAX_LOG_LINES;
    let base = payload / MAX_LOG_LINES;
    let remainder = payload % MAX_LOG_LINES;
    let mut text = String::with_capacity(bytes);
    for i in 0..MAX_LOG_LINES {
        text.push_str(&"a".repeat(base + usize::from(i < remainder)));
        text.push('\n');
    }
    assert_eq!(text.len(), bytes);
    assert_eq!(text.lines().count(), MAX_LOG_LINES);
    text
}
fn header_len(name: &str, lines: usize, modified: u64) -> usize {
    format!("== {name} ({lines} linhas, hora de modificação: {modified})\n").len()
}
fn derived_ceiling() -> usize {
    use crate::helper::diagnostics::{LOG_NAMES, MAX_LOG_BYTES, MAX_LOG_LINES};
    let longest_header = LOG_NAMES
        .iter()
        .map(|name| header_len(name, MAX_LOG_LINES, u64::MAX))
        .max()
        .unwrap();
    LOG_NAMES.len() * (MAX_LOG_BYTES as usize + longest_header)
}
#[test]
fn full_bundle_of_eight_max_logs_is_saved() {
    use crate::helper::diagnostics::{LOG_NAMES, MAX_LOG_BYTES, MAX_LOG_LINES};
    let f = Fixture::new();
    let text = max_log_text();
    let logs: Vec<Log> = LOG_NAMES
        .iter()
        .map(|name| Log {
            name: (*name).into(),
            status: Status::Present,
            modified: Some(u64::MAX),
            lines: MAX_LOG_LINES,
            text: text.clone(),
        })
        .collect();
    let rendered = render(DiagnosticsStatus::Ready, &logs);
    // Conta do maior bundle aceito pelo validador: um log por nome, cada um
    // com `MAX_LOG_BYTES` de texto + cabeçalho.
    let expected: usize = LOG_NAMES
        .iter()
        .map(|name| MAX_LOG_BYTES as usize + header_len(name, MAX_LOG_LINES, u64::MAX))
        .sum();
    assert_eq!(rendered.len(), expected);
    assert!(expected > 400_000, "bundle cheio excede o teto antigo");
    assert!(expected <= derived_ceiling());
    assert!(expected <= MAX_DIAGNOSTICS_BYTES);
    save_at(&f.home, f.uid, &rendered).unwrap();
    assert_eq!(fs::read_to_string(f.file()).unwrap(), rendered);
}
#[test]
fn largest_bundle_the_validator_accepts_fits_the_broker_ceiling() {
    use crate::helper::diagnostics::{LOG_NAMES, MAX_LOG_BYTES, MAX_LOG_LINES};
    use crate::helper::protocol::{Message, read_message, write_message};
    let f = Fixture::new();
    let text = max_log_text();
    assert_eq!(text.len(), MAX_LOG_BYTES as usize);
    assert_eq!(text.lines().count(), MAX_LOG_LINES);
    let logs: Vec<Log> = LOG_NAMES
        .iter()
        .map(|name| Log {
            name: (*name).into(),
            status: Status::Present,
            modified: Some(u64::MAX),
            lines: MAX_LOG_LINES,
            text: text.clone(),
        })
        .collect();
    // O maior bundle nos limites do validador passa pela validação do
    // protocolo (write/read_message) e cabe no teto do broker derivado das
    // mesmas constantes — sem literal repetido em nenhum dos três lugares.
    let message = Message::Diagnostics {
        id: "diag-1".into(),
        status: DiagnosticsStatus::Ready,
        logs: logs.clone(),
    };
    let mut bytes = Vec::new();
    write_message(&mut bytes, &message).unwrap();
    let accepted = read_message(&mut &bytes[..])
        .expect("validator must accept the bundle at its maxima")
        .expect("complete frame");
    assert!(matches!(accepted, Message::Diagnostics { .. }));
    let rendered = render(DiagnosticsStatus::Ready, &logs);
    assert!(rendered.len() <= MAX_DIAGNOSTICS_BYTES);
    assert!(rendered.len() <= derived_ceiling());
    save_at(&f.home, f.uid, &rendered).unwrap();
    assert_eq!(fs::read_to_string(f.file()).unwrap(), rendered);
}
#[test]
fn save_at_refuses_text_above_the_derived_ceiling() {
    let f = Fixture::new();
    let too_big = "a".repeat(derived_ceiling() + 1);
    assert!(save_at(&f.home, f.uid, &too_big).is_err());
    assert!(!f.file().exists());
}
#[test]
fn failed_save_does_not_leave_the_previous_file_in_place() {
    let f = Fixture::new();
    save_at(&f.home, f.uid, "previous attempt\n").unwrap();
    assert_eq!(fs::read_to_string(f.file()).unwrap(), "previous attempt\n");
    let too_big = "a".repeat(derived_ceiling() + 1);
    assert!(save_at(&f.home, f.uid, &too_big).is_err());
    assert!(
        !f.file().exists(),
        "arquivo anterior não pode passar pelo da tentativa nova"
    );
}
#[test]
fn failed_save_removes_previous_even_when_bundle_dir_mode_was_loosened() {
    let f = Fixture::new();
    save_at(&f.home, f.uid, "previous attempt\n").unwrap();
    fs::set_permissions(f.directory(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(save_at(&f.home, f.uid, "should not write").is_err());
    assert!(!f.file().exists());
}
#[test]
fn replacing_during_read_never_exposes_partial_content() {
    let f = Fixture::new();
    let old = "a".repeat(32_768);
    let new = "b".repeat(32_768);
    save_at(&f.home, f.uid, &old).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let path = f.file();
    std::thread::scope(|scope| {
        struct Stop(Arc<AtomicBool>);
        impl Drop for Stop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let finish = Stop(stop.clone());
        let done = stop.clone();
        let old_reader = old.clone();
        let new_reader = new.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let reader = scope.spawn(move || {
            assert_eq!(fs::read(&path).unwrap(), old_reader.as_bytes());
            ready_tx.send(()).unwrap();
            let mut samples = 1;
            while !done.load(Ordering::Acquire) {
                let bytes = fs::read(&path).unwrap();
                assert!(bytes == old_reader.as_bytes() || bytes == new_reader.as_bytes());
                samples += 1;
            }
            samples
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        for i in 0..20 {
            save_at(&f.home, f.uid, if i % 2 == 0 { &new } else { &old }).unwrap();
        }
        drop(finish);
        assert!(reader.join().unwrap() > 0);
    });
}
