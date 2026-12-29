//! The record that the former app left, as the new one reads it.
#[cfg(target_os = "macos")]
use super::super::arrival::{Former, folder};
use super::super::{arrival::take, record::write_record_for_test};
use crate::update::{Swap, Version};
use std::{
    ffi::CString,
    fs,
    os::unix::fs::symlink,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
#[cfg(target_os = "macos")]
use std::{path::Path, process::Command};
use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

const NOW: u64 = 1_800_000_000;

struct Folder(PathBuf);
impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let count = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("vpnt-arrival-{}-{count}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn record(&self) -> PathBuf {
        self.0.join("swap.json")
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn user() -> u32 {
    // SAFETY: it has no preconditions.
    unsafe { libc::geteuid() }
}

fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn taken(folder: &Folder) -> Option<Result<Swap, &'static str>> {
    take(&folder.0, user(), version("0.6.0"), NOW)
}

fn text(from: &str, to: &str, at: u64) -> String {
    format!(
        r#"{{"from":"{from}","to":"{to}","process":4242,"at":{at},"again":["office"],"component":true}}"#
    )
}

/// The outcome of a record with these bytes, which is gone afterwards.
fn outcome(bytes: &[u8]) -> Result<Swap, &'static str> {
    let folder = Folder::new();
    fs::write(folder.record(), bytes).unwrap();
    let taken = taken(&folder).expect("there was a record");
    assert!(!folder.record().exists());
    assert_eq!(self::taken(&folder), None, "it is used once");
    taken
}

fn refusal(bytes: &[u8]) -> &'static str {
    outcome(bytes).unwrap_err()
}

#[test]
fn a_record_of_the_former_app_is_used_once_and_is_gone() {
    let folder = Folder::new();
    assert_eq!(taken(&folder), None);
    let swap = Swap {
        from: version("0.5.0"),
        to: version("0.6.0"),
        process: 4242,
        at: NOW - 3,
        again: vec!["office".into(), "site".into()],
        component: false,
    };
    // As the former app writes it.
    write_record_for_test(&folder.0, &swap);
    assert!(folder.record().exists());
    assert_eq!(taken(&folder), Some(Ok(swap)));
    assert!(!folder.record().exists());
    assert_eq!(taken(&folder), None);
}

#[cfg(target_os = "macos")]
#[test]
fn a_record_is_read_where_the_former_app_writes_it() {
    let expected = format!(
        "/Users/someone/Library/Caches/{}/update",
        crate::identifiers::APP
    );
    assert_eq!(folder(Path::new("/Users/someone")), Path::new(&expected));
}

#[test]
fn a_record_of_another_version_is_refused() {
    assert!(outcome(text("0.5.0", "0.6.0", NOW).as_bytes()).is_ok());
    for (from, to) in [
        ("0.5.0", "0.6.1"),
        ("0.5.0", "0.5.9"),
        ("0.6.0", "0.6.0"),
        ("0.7.0", "0.6.0"),
    ] {
        let record = text(from, to, NOW);
        assert_eq!(refusal(record.as_bytes()), "version", "{record}");
    }
}

#[test]
fn a_record_from_the_future_or_older_than_ten_minutes_is_refused() {
    for (at, used) in [
        (NOW, true),
        (NOW - 600, true),
        (NOW - 601, false),
        (NOW + 1, false),
        (0, false),
        (u64::MAX, false),
    ] {
        let found = outcome(text("0.5.0", "0.6.0", at).as_bytes());
        assert_eq!(found.is_ok(), used, "{at}");
        assert!(used || found == Err("time"));
    }
}

#[test]
fn a_record_in_any_other_format_is_refused() {
    let good = text("0.5.0", "0.6.0", NOW);
    let list = format!(r#"["0.5.0","0.6.0",1,{NOW},[],true]"#);
    for bad in [
        "",
        "{}",
        "null",
        &list,
        &good.replace(r#""component""#, r#""x":1,"component""#),
        &good.replace(r#""component":true"#, r#""component":1"#),
        &good.replace(r#","component":true"#, ""),
        &good.replace("0.5.0", "0.5"),
        &good.replace("4242", "-1"),
        &good.replace(r#"["office"]"#, r#""office""#),
        &good.replace(r#"["office"]"#, r#"[1]"#),
        &good[..good.len() - 1],
        &format!("{good}{good}"),
    ] {
        assert_eq!(refusal(bad.as_bytes()), "format", "{bad}");
    }
}

#[test]
fn a_record_has_at_most_64_kib() {
    let good = text("0.5.0", "0.6.0", NOW);
    // Spaces at the end are part of the format of JSON.
    let sized = |size: usize| good.clone() + &" ".repeat(size - good.len());
    assert!(outcome(sized(65_536).as_bytes()).is_ok());
    assert_eq!(refusal(sized(65_537).as_bytes()), "size");
}

#[test]
fn a_record_that_is_not_a_file_of_the_user_is_refused() {
    let good = text("0.5.0", "0.6.0", NOW);
    // A link to a good record goes, and what it names stays.
    let folder = Folder::new();
    let other = folder.0.join("other");
    fs::write(&other, &good).unwrap();
    symlink(&other, folder.record()).unwrap();
    assert_eq!(taken(&folder), Some(Err("file")));
    assert!(fs::symlink_metadata(folder.record()).is_err());
    assert!(other.exists());

    // A pipe, which nobody writes to, does not hold the start of the app.
    let folder = Folder::new();
    let path = CString::new(folder.record().to_str().unwrap()).unwrap();
    // SAFETY: the path is live and ends in NUL.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let started = Instant::now();
    assert_eq!(taken(&folder), Some(Err("file")));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!folder.record().exists());

    // A folder cannot be removed as a record, and is not one.
    let folder = Folder::new();
    fs::create_dir(folder.record()).unwrap();
    assert_eq!(taken(&folder), Some(Err("removal")));

    // The file of another user.
    let folder = Folder::new();
    fs::write(folder.record(), &good).unwrap();
    let found = take(&folder.0, user() + 1, version("0.6.0"), NOW);
    assert_eq!(found, Some(Err("file")));
}

#[test]
fn a_record_that_cannot_be_removed_is_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new();
    fs::write(folder.record(), text("0.5.0", "0.6.0", NOW)).unwrap();
    let mode = |mode| fs::set_permissions(&folder.0, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let found = taken(&folder);
    mode(0o700);
    assert_eq!(found, Some(Err("removal")));
}

/// Someone else goes on replacing and removing the record while it is taken.
/// What comes out was in one whole file, and the format is always checked.
#[test]
fn a_record_replaced_during_the_read_is_one_of_the_two() {
    let folder = Folder::new();
    let (good, bad) = (text("0.5.0", "0.6.0", NOW), text("0.5.0", "0.6.0", NOW + 9));
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let partial = folder.0.join("partial");
            while !stop.load(Ordering::Relaxed) {
                for text in [&good, &bad] {
                    fs::write(&partial, text).unwrap();
                    fs::rename(&partial, folder.record()).unwrap();
                }
                let _ = fs::remove_file(folder.record());
                let _ = symlink(&partial, folder.record());
            }
        });
        // The other thread ends also when an assertion fails.
        let _end = Ending(&stop);
        for _ in 0..3000 {
            if let Some(found) = taken(&folder) {
                assert!(
                    matches!(&found, Ok(swap) if swap.at == NOW)
                        || matches!(found, Err("time" | "file" | "removal")),
                    "{found:?}"
                );
            }
        }
    });
}

struct Ending<'a>(&'a std::sync::atomic::AtomicBool);
impl Drop for Ending<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Every rule at once, over generated records: used only when all hold.
#[test]
fn tear_a_record_is_used_only_when_every_rule_holds() {
    let case = (
        gens::vec(gens::u32_range(0..=2), 6..=6),
        gens::u32_range(0..=1300),
        gens::vec(gens::u32_range(0..=60), 0..=6),
        gens::u32_range(0..=9),
    );
    property(case, |_cx, (numbers, age, again, spoiled)| {
        let of = |at: usize| format!("{}.{}.{}", numbers[at], numbers[at + 1], numbers[at + 2]);
        let (from, to) = (of(0), of(3));
        let at = NOW + 300 - u64::from(age);
        let again: Vec<_> = again.iter().map(|id| format!("vpn-{id}")).collect();
        let mut record = serde_json::json!({
            "from": from, "to": to, "process": 7, "at": at, "again": again, "component": false,
        });
        match spoiled {
            0 => record["extra"] = 1.into(),
            1 => drop(record.as_object_mut().unwrap().remove("again")),
            2 => record["at"] = "now".into(),
            _ => {}
        }
        let running = "1.1.1";
        let folder = Folder::new();
        fs::write(folder.record(), record.to_string()).unwrap();
        let found = take(&folder.0, user(), version(running), NOW);
        prop_assert!(!folder.record().exists());
        let older = (numbers[0], numbers[1], numbers[2]) < (1, 1, 1);
        // From 300 s in the future to 1000 s ago.
        let good = spoiled > 2 && to == running && older && (300..=900).contains(&age);
        let found = found.expect("there was a record");
        prop_assert_eq!(found.is_ok(), good);
        if let Ok(swap) = found {
            prop_assert_eq!(swap.again, again);
        }
    })
    .runs(2000)
    .check();
}

#[cfg(target_os = "macos")]
#[test]
fn the_component_waits_until_the_former_app_left() {
    let second = Duration::from_secs(1);
    let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let mut former = Former::new(child.id());
    let started = Instant::now();
    assert!(!former.has_left());
    std::thread::sleep(second * 3 / 2);
    assert!(!former.has_left(), "it still runs");
    child.kill().unwrap();
    child.wait().unwrap();
    // Its session at the component needs a moment to end.
    assert!(!former.has_left());
    while !former.has_left() {
        assert!(started.elapsed() < second * 10);
        std::thread::sleep(second / 50);
    }
    assert!(started.elapsed() >= second * 5 / 2);
    // Numbers that name no other process.
    for process in [0, u32::MAX, std::process::id()] {
        let mut former = Former::new(process);
        assert!(!former.has_left());
        std::thread::sleep(second * 11 / 10);
        assert!(former.has_left(), "{process}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_former_app_that_stays_holds_the_component_for_thirty_seconds() {
    let started = Instant::now();
    let mut former = Former::new(1);
    let mut before = Former::ending_in(1, Duration::from_millis(300));
    assert!(!before.has_left() && !former.has_left());
    std::thread::sleep(Duration::from_millis(400));
    assert!(before.has_left());
    assert!(!former.has_left());
    assert_eq!(former.left_to_wait(started), Duration::from_secs(30));
}
