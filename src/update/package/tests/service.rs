//! The installation of the running app over this piece: the real thread, the
//! real record and the real swap.
use super::{super::Reason, fixture::*};
use crate::{
    bridge::Command,
    test_support::write_script,
    update::{
        Failed, Fetch, HandOver, InstallFailure, InstallPhase, Installed, Kit, Native, Opened,
        Record, Release, Store, Swap, Updates, Version, unix_seconds,
    },
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const RECORD: &str = "swap.json";

struct NoStore;
impl Store for NoStore {
    fn load(&mut self) -> Option<Record> {
        None
    }
    fn save(&mut self, _: &Record) -> Result<(), Failed> {
        Ok(())
    }
    fn load_auto(&mut self) -> crate::update::AutoRecord {
        crate::update::AutoRecord::default()
    }
    fn save_auto(&mut self, _: &crate::update::AutoRecord) -> Result<(), Failed> {
        Ok(())
    }
}

struct Announced(Release);
impl Fetch for Announced {
    fn latest(&mut self, _: &AtomicBool) -> Result<Release, Failed> {
        Ok(self.0.clone())
    }
}

fn announced() -> Release {
    let package = package_of(NEW, new_image());
    Release {
        version: package.version(),
        package: Some(package),
    }
}

/// The app in place, and the text and the mode of the record.
type Seen = (&'static str, String, u32);

/// Answers `Opened`, and writes down which app was in place and the record.
struct Opener {
    answer: Opened,
    app: PathBuf,
    record: PathBuf,
    seen: Arc<Mutex<Option<Seen>>>,
}
impl HandOver for Opener {
    fn open(&mut self, _: &Installed) -> Opened {
        let record = fs::read_to_string(&self.record).unwrap();
        let mode = fs::metadata(&self.record).unwrap().permissions().mode();
        *self.seen.lock().unwrap() = Some((whole(&self.app), record, mode & 0o777));
        self.answer
    }
}

struct Never;
impl HandOver for Never {
    fn open(&mut self, _: &Installed) -> Opened {
        unreachable!()
    }
}

fn native(desk: Desk, hand_over: impl HandOver + 'static) -> (Native, Folder) {
    let Desk {
        folder, installer, ..
    } = desk;
    let native = Native::when(true, Some(Box::new(hand_over)), || Ok(installer));
    (native.unwrap(), folder)
}

/// A service that already asks for the installation of the new version.
fn started(native: Native) -> Updates {
    let updates = Updates::start(Box::new(NoStore), Announced(announced()), |_| {}).unwrap();
    let mut updates = updates.with_installer(native);
    updates.dispatch(&Command::CheckUpdate {});
    wait(|| updates.publisher().view().installable);
    let version = NEW.to_owned();
    let install = Command::InstallUpdate { version };
    assert_eq!(updates.dispatch(&install), Some(Ok(())));
    updates
}

fn wait(mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < until, "it takes too long");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait_phase(updates: &Updates, phase: InstallPhase) {
    wait(|| {
        let install = updates.publisher().view().install.unwrap();
        assert!(
            install.phase != InstallPhase::Failed || phase == InstallPhase::Failed,
            "{install:?}"
        );
        install.phase == phase
    });
}

#[test]
fn an_app_installs_only_with_a_team_a_place_and_a_way_to_open_the_new_one() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let hand_over = || Some(Box::new(Never) as Box<dyn HandOver>);
    let refused = || Err(Reason::Location);
    assert!(Native::when(true, None, refused).is_none());
    assert!(Native::when(true, hand_over(), refused).is_none());
    let unreachable = || panic!("nothing to look for without a team");
    assert!(Native::when(false, hand_over(), unreachable).is_none());
    assert!(Native::when(true, None, unreachable).is_none());
    assert!(Native::when(true, hand_over(), || Ok(desk.installer)).is_some());
    // The tests have no team.
    assert!(Native::current(hand_over()).is_none());
}

#[test]
fn the_service_swaps_the_app_with_the_record_in_place() {
    let site = Site::bytes(new_image());
    for answer in [Opened::Up, Opened::DidNotOpen] {
        let desk = Desk::new(&site, Fake::new(|_, _| true));
        let (app, hidden) = (desk.app(), desk.hidden());
        let record = desk.cache().join(RECORD);
        let seen = Arc::new(Mutex::new(None::<Seen>));
        let opener = Opener {
            answer,
            app: app.clone(),
            record: record.clone(),
            seen: seen.clone(),
        };
        let (native, _folder) = native(desk, opener);
        let updates = started(native);
        wait_phase(&updates, InstallPhase::Ready);
        assert_eq!(whole(&app), OLD);
        assert!(!record.exists());

        let before = unix_seconds();
        updates.disconnecting(vec!["office".into()]);
        updates.proved(true);
        match answer {
            Opened::Up => wait(|| updates.take_opened()),
            Opened::DidNotOpen => wait_phase(&updates, InstallPhase::Failed),
        }
        let (version, text, mode) = seen.lock().unwrap().take().unwrap();
        assert_eq!((version, mode), (NEW, 0o600));
        let swap: Swap = serde_json::from_str(&text).unwrap();
        assert!((before..=unix_seconds()).contains(&swap.at));
        let expected = format!(
            r#"{{"from":"{}","to":"{NEW}","process":{},"at":{},"again":["office"],"component":true}}"#,
            Version::current(),
            std::process::id(),
            swap.at
        );
        assert_eq!(text, expected);
        // The former app is back, or it is gone and the record waits.
        let up = answer == Opened::Up;
        assert_eq!(whole(&app), if up { NEW } else { OLD });
        assert_eq!(record.exists(), up);
        assert!(!hidden.exists());
        if !up {
            let install = updates.publisher().view().install.unwrap();
            assert_eq!(install.reason, Some(InstallFailure::Restart));
            assert_eq!(updates.take_returning(), ["office"]);
        }
    }
}

#[test]
fn a_record_that_cannot_be_written_or_stays_from_before_is_handled() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let cache = desk.cache();
    let (mut native, _folder) = native(desk, Never);
    let swap = Swap {
        from: Version::parse(OLD).unwrap(),
        to: Version::parse(NEW).unwrap(),
        process: 1,
        at: 2,
        again: vec![],
        component: false,
    };
    // One from before is replaced, also when another process left a link.
    fs::create_dir_all(&cache).unwrap();
    let outside = cache.join("outside");
    fs::write(&outside, "kept").unwrap();
    for name in [RECORD, "swap.json.partial"] {
        std::os::unix::fs::symlink(&outside, cache.join(name)).unwrap();
    }
    assert_eq!(native.write_record(&swap), Ok(()));
    let text = fs::read(cache.join(RECORD)).unwrap();
    assert_eq!(serde_json::from_slice::<Swap>(&text).unwrap(), swap);
    assert_eq!(fs::read_to_string(&outside).unwrap(), "kept");
    native.remove_record();
    assert!(!cache.join(RECORD).exists());

    fs::create_dir(cache.join(RECORD)).unwrap();
    assert_eq!(native.write_record(&swap), Err(Failed));
    // The cleaning of the start does not take the record from its reader.
    fs::remove_dir(cache.join(RECORD)).unwrap();
    native.write_record(&swap).unwrap();
    native.clean(None);
    assert!(cache.join(RECORD).exists());
}

/// A zombie still answers signal 0, so this is false until the reap.
fn is_gone(pid: i32) -> bool {
    // SAFETY: signal 0 only checks whether the process exists.
    unsafe { libc::kill(pid, 0) != 0 }
}

#[test]
fn no_curl_is_left_2_seconds_after_a_cancel_or_the_end_of_the_app() {
    type End = fn(Updates);
    let ends: [End; 3] = [
        |mut updates| {
            updates.dispatch(&Command::CancelUpdate {});
            std::thread::sleep(Duration::from_secs(2));
        },
        // The answer of a quit, right before the process exits.
        |updates| {
            updates.publisher().end();
            std::mem::forget(updates);
        },
        drop,
    ];
    let site = Site::bytes(new_image());
    for (index, end) in ends.into_iter().enumerate() {
        let mut desk = Desk::new(&site, Fake::new(|_, _| true));
        let curl = desk.folder.path("curl");
        let script =
            "#!/bin/sh\necho $$ > \"$0.new\"\n/bin/mv \"$0.new\" \"$0.pid\"\nexec /bin/sleep 60\n";
        write_script(&curl, script);
        desk.installer.source.program = curl;
        let pid = desk.folder.path("curl.pid");
        let (native, _folder) = native(desk, Never);
        let updates = started(native);
        wait(|| pid.exists());
        let pid = fs::read_to_string(pid).unwrap().trim().parse().unwrap();
        assert!(!is_gone(pid));
        let start = Instant::now();
        end(updates);
        if index == 1 {
            // Nothing runs after this in the real app.
            assert!(is_gone(pid));
        }
        while !is_gone(pid) {
            assert!(start.elapsed() < Duration::from_secs(2), "{index}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn every_reason_has_its_failure_and_a_stop_has_none() {
    let site = Site::bytes(new_image());
    let stop = AtomicBool::new(true);
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let (mut stopped, _folder) = native(desk, Never);
    let package = package_of(NEW, new_image());
    let found = stopped.prepare(&package, &mut |_| {}, &stop).map(|_| ());
    assert_eq!(found, Err(None));
    stop.store(false, Ordering::Release);
    for (reason, failure) in [
        (Reason::Download, Some(InstallFailure::Download)),
        (Reason::Damaged, Some(InstallFailure::Damaged)),
        (Reason::Untrusted, Some(InstallFailure::Untrusted)),
        (Reason::System, Some(InstallFailure::System)),
        (Reason::Location, Some(InstallFailure::Location)),
        (Reason::Space, Some(InstallFailure::Space)),
        (Reason::Install, Some(InstallFailure::Install)),
        (Reason::Stopped, None),
    ] {
        assert_eq!(crate::update::install::failure(reason), failure);
    }
}

#[test]
fn the_component_is_compared_and_a_kept_package_reports_its_size() {
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    desk.installer.hdiutil = quick_hdiutil(&desk.folder);
    let place = "Contents/Resources/Component/component.json";
    let old = desk.app().join(place);
    let new = desk.folder.path("volume/VPN Tray.app").join(place);
    let build = |name: &str| format!(r#"{{"format":2,"build":"{name}"}}"#);
    let long = format!("{}{}", build("a"), " ".repeat(8192));
    let package = package_of(NEW, new_image());
    let stop = AtomicBool::new(false);
    for (former, brought, changes) in [
        (build("a"), build("a"), false),
        (build("a"), build("b"), true),
        (build("a"), "{}".into(), true),
        ("{}".into(), "{}".into(), true),
        (long.clone(), long, true),
    ] {
        fs::write(&old, &former).unwrap();
        fs::write(&new, &brought).unwrap();
        let mut arrived = 0;
        let mut progress = |bytes| arrived = bytes;
        let prepared = desk.installer.prepare(&package, &mut progress, &stop);
        let changed = prepared.unwrap().changes_component();
        assert_eq!(changed, changes, "{former} {brought}");
        // From the second time on the package is the kept one.
        assert_eq!(arrived, package.size());
    }
    assert_eq!(site.asked().len(), 1);
}
