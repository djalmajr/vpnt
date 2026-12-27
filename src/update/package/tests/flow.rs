//! The whole path, from the announced package to the swapped app.
use super::{
    super::{Prepared, Reason},
    fixture::*,
};
use crate::{identifiers::APP, test_support::write_script, update::Version};
use std::{
    ffi::CString,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const IMAGE: &str = "VPN-Tray-v9.8.7.dmg";
/// In the order of the work: the last one belongs to the installation.
const QUESTIONS: [&str; 4] = ["image", "app in the image", "copy", "copy"];

fn prepare(desk: &Desk) -> Result<Prepared, Reason> {
    let package = package_of(NEW, new_image());
    desk.installer
        .prepare(&package, &mut |_| {}, &AtomicBool::new(false))
}

fn flags(path: &Path) -> u32 {
    let path = CString::new(text(path)).unwrap();
    // SAFETY: the path ends in NUL and the output is a live structure.
    unsafe {
        let mut volume: libc::statfs = std::mem::zeroed();
        assert_eq!(libc::statfs(path.as_ptr(), &mut volume), 0);
        volume.f_flags
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn an_update_is_checked_swapped_undone_and_finished() {
    let site = Site::bytes(new_image());
    let mounted = Arc::new(Mutex::new(None));
    let seen = mounted.clone();
    let desk = Desk::new(
        &site,
        Fake::new(move |question, path| {
            if question == "app in the image" {
                *seen.lock().unwrap() = Some((flags(path), mode(path.parent().unwrap())));
            }
            true
        }),
    );
    let package = package_of(NEW, new_image());
    let mut arrived = 0;
    let stop = AtomicBool::new(false);
    let prepared = desk
        .installer
        .prepare(&package, &mut |bytes| arrived = bytes, &stop)
        .unwrap();
    assert_eq!(arrived, new_image().len() as u64);
    assert_eq!(prepared.version().to_string(), NEW);
    assert_eq!(site.asked(), ["/download/v9.8.7/VPN-Tray-v9.8.7.dmg"]);
    assert_eq!(desk.signature.asked(), QUESTIONS[..3]);

    // The image was read only and hidden, and it is no longer attached.
    let (flags, _) = mounted.lock().unwrap().unwrap();
    assert_ne!(flags & libc::MNT_RDONLY as u32, 0);
    assert_ne!(flags & libc::MNT_DONTBROWSE as u32, 0);
    assert_eq!(desk.folder.attached(), [""; 0]);
    // Only the checked image stays, in a folder closed to others.
    assert_eq!(desk.cached(), [IMAGE]);
    assert_eq!(mode(&desk.cache()), 0o700);

    // The copy waits on the same volume, and the installed app is untouched.
    let (app, hidden) = (desk.app(), desk.hidden());
    assert_eq!(whole(&hidden.join("VPN Tray.app")), NEW);
    assert_eq!(mode(&hidden), 0o700);
    let volume = |path: &Path| fs::metadata(path).unwrap().dev();
    assert_eq!(volume(&hidden), volume(&app));
    assert_eq!(whole(&app), OLD);

    let installed = prepared.install().unwrap();
    assert_eq!(desk.signature.asked(), QUESTIONS);
    assert_eq!(whole(&app), NEW);
    assert_eq!(whole(&hidden.join("VPN Tray.app")), OLD);
    installed.undo().unwrap();
    desk.assert_untouched();

    // The kept image is checked again, and not downloaded again.
    let installed = prepare(&desk).unwrap().install().unwrap();
    assert_eq!(desk.signature.asked(), [QUESTIONS, QUESTIONS].concat());
    assert_eq!(site.asked().len(), 1);
    installed.finish().unwrap();
    assert_eq!(whole(&app), NEW);
    assert!(!hidden.exists());
}

#[test]
fn a_refusal_at_any_check_stops_there_and_changes_nothing() {
    let site = Site::bytes(new_image());
    for refused in 0..QUESTIONS.len() {
        let mut count = 0;
        let desk = Desk::new(
            &site,
            Fake::new(move |_, _| {
                count += 1;
                count != refused + 1
            }),
        );
        let found = prepare(&desk).and_then(|prepared| prepared.install());
        assert_eq!(
            found.map(|_| ()).err(),
            Some(Reason::Untrusted),
            "{refused}"
        );
        assert_eq!(desk.signature.asked(), QUESTIONS[..=refused]);
        desk.assert_untouched();
        // A refused image is not kept.
        assert_eq!(desk.cached().len(), usize::from(refused > 0), "{refused}");
    }
}

#[test]
fn a_damaged_image_is_neither_verified_nor_opened() {
    let mut other = new_image().to_vec();
    *other.last_mut().unwrap() ^= 1;
    let other: &'static [u8] = other.leak();
    let short = &new_image()[..new_image().len() - 1];
    for bytes in [other, short] {
        let site = Site::bytes(bytes);
        let mut desk = Desk::new(&site, Fake::new(|_, _| true));
        let hdiutil = desk.folder.path("hdiutil");
        write_script(&hdiutil, "#!/bin/sh\necho \"$@\" >> \"$0.log\"\nexit 1\n");
        desk.installer.hdiutil = hdiutil;
        assert_eq!(prepare(&desk).map(|_| ()).err(), Some(Reason::Damaged));
        assert_eq!(desk.signature.asked(), [""; 0]);
        assert!(!desk.folder.path("hdiutil.log").exists());
        assert_eq!(desk.cached(), [""; 0]);
        desk.assert_untouched();
    }
}

#[test]
fn an_untrusted_image_is_not_opened() {
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|question, _| question != "image"));
    let hdiutil = desk.folder.path("hdiutil");
    write_script(&hdiutil, "#!/bin/sh\necho \"$@\" >> \"$0.log\"\nexit 1\n");
    desk.installer.hdiutil = hdiutil;
    assert_eq!(prepare(&desk).map(|_| ()).err(), Some(Reason::Untrusted));
    assert!(!desk.folder.path("hdiutil.log").exists());
}

#[test]
fn a_kept_image_that_changed_is_downloaded_again() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    drop(prepare(&desk).unwrap());
    desk.assert_untouched();
    let image = desk.cache().join(IMAGE);
    let mut bytes = fs::read(&image).unwrap();
    bytes[100] ^= 1;
    fs::write(&image, bytes).unwrap();
    drop(prepare(&desk).unwrap());
    assert_eq!(site.asked().len(), 2);
    assert_eq!(fs::read(&image).unwrap(), new_image());

    // A link in its place is replaced, and what it points to stays.
    let target = desk.folder.path("target");
    fs::rename(&image, &target).unwrap();
    symlink(&target, &image).unwrap();
    drop(prepare(&desk).unwrap());
    assert_eq!(site.asked().len(), 3);
    assert!(fs::symlink_metadata(&image).unwrap().is_file());
    assert_eq!(fs::read(&target).unwrap(), new_image());
}

#[test]
fn the_image_is_detached_after_every_failure() {
    // It attaches the image and then says that it failed.
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    let hdiutil = desk.folder.path("hdiutil");
    let script =
        "#!/bin/sh\necho \"$@\" >> \"$0.log\"\n/usr/bin/hdiutil \"$@\" && [ \"$1\" != attach ]\n";
    write_script(&hdiutil, script);
    desk.installer.hdiutil = hdiutil;
    assert_eq!(prepare(&desk).map(|_| ()).err(), Some(Reason::Install));
    assert!(!desk.cache().join("mount").exists());
    desk.assert_untouched();
    let (cache, log) = (desk.cache(), desk.folder.path("hdiutil.log"));
    let expected = format!(
        "attach -readonly -nobrowse -noautoopen -mountpoint {0}/mount {0}/{IMAGE}",
        text(&cache)
    );
    let log = fs::read_to_string(log).unwrap();
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("attach -"))
            .collect::<Vec<_>>(),
        [expected]
    );

    // Right bytes that are not an image.
    let site = Site::bytes(b"not an image");
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let package = package_of(NEW, b"not an image");
    let stop = AtomicBool::new(false);
    let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
    assert_eq!(found.map(|_| ()).err(), Some(Reason::Install));
    assert!(!desk.cache().join("mount").exists());
    desk.assert_untouched();

    // A copy that fails halfway.
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    let ditto = desk.folder.path("ditto");
    write_script(&ditto, "#!/bin/sh\n/bin/mkdir \"$2\"\nexit 1\n");
    desk.installer.ditto = ditto;
    assert_eq!(prepare(&desk).map(|_| ()).err(), Some(Reason::Install));
    desk.assert_untouched();
}

#[test]
fn an_image_left_attached_by_a_crash_does_not_block_the_next_run() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    drop(prepare(&desk).unwrap());
    let image = desk.cache().join(IMAGE);
    let mount = desk.cache().join("mount");
    let attach = || {
        attach(&image, &mount);
        assert_eq!(desk.folder.attached(), [text(&image)]);
    };
    attach();
    drop(prepare(&desk).unwrap());
    desk.assert_untouched();
    attach();
    desk.installer.clean(Version::parse(NEW));
    desk.assert_untouched();
    assert_eq!(desk.cached(), [IMAGE]);
}

#[test]
fn a_link_in_the_image_is_not_the_app() {
    let bytes: &'static [u8] = make_image(|content| {
        make_app(&content.join("Real.app"), NEW);
        symlink("Real.app", content.join("VPN Tray.app")).unwrap();
    })
    .leak();
    let site = Site::bytes(bytes);
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let package = package_of(NEW, bytes);
    let stop = AtomicBool::new(false);
    let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
    assert_eq!(found.map(|_| ()).err(), Some(Reason::Untrusted));
    assert_eq!(desk.signature.asked(), ["image"]);
    desk.assert_untouched();
}

#[test]
fn an_app_changed_since_the_start_is_not_replaced() {
    type Change = fn(&Path);
    let changes: [Change; 3] = [
        // Another copy of the same app, put there by somebody else.
        |app| {
            fs::rename(app, app.with_file_name("Old.app")).unwrap();
            make_app(app, OLD);
        },
        |app| fs::write(app.join("Contents/MacOS/vpnt"), "executable of 2.0.0").unwrap(),
        |app| fs::remove_dir_all(app).unwrap(),
    ];
    let site = Site::bytes(new_image());
    for (index, change) in changes.into_iter().enumerate() {
        let desk = Desk::new(&site, Fake::new(|_, _| true));
        let prepared = prepare(&desk).unwrap();
        change(&desk.app());
        let before = desk.app().exists().then(|| tree(&desk.app()));
        let found = prepared.install().map(|_| ()).err();
        assert_eq!(found, Some(Reason::Install), "{index}");
        let after = desk.app().exists().then(|| tree(&desk.app()));
        assert_eq!(after, before, "{index}");
        assert!(!desk.hidden().exists());
    }
}

#[test]
fn a_failed_swap_changes_nothing_and_an_undo_needs_the_whole_old_app() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let apps = desk.folder.path("Apps");
    let prepared = prepare(&desk).unwrap();
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o555)).unwrap();
    let found = prepared.install().map(|_| ()).err();
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(found, Some(Reason::Install));
    assert_eq!(whole(&desk.app()), OLD);

    let installed = prepare(&desk).unwrap().install().unwrap();
    let old = desk.hidden().join("VPN Tray.app/Contents/Info.plist");
    fs::remove_file(old).unwrap();
    assert_eq!(installed.undo(), Err(Reason::Install));
    assert_eq!(whole(&desk.app()), NEW);
}

#[test]
fn an_app_changed_during_the_last_check_is_not_replaced() {
    let site = Site::bytes(new_image());
    let target = Arc::new(Mutex::new(None::<std::path::PathBuf>));
    let (place, mut count) = (target.clone(), 0);
    let desk = Desk::new(
        &site,
        Fake::new(move |_, _| {
            count += 1;
            if count == QUESTIONS.len() {
                let app = place.lock().unwrap().clone().unwrap();
                fs::write(app.join("Contents/MacOS/vpnt"), "executable of 2.0.0").unwrap();
            }
            true
        }),
    );
    *target.lock().unwrap() = Some(desk.app());
    let found = prepare(&desk).unwrap().install().map(|_| ()).err();
    assert_eq!(found, Some(Reason::Install));
    assert_eq!(desk.signature.asked(), QUESTIONS);
    let executable = desk.app().join("Contents/MacOS/vpnt");
    assert_eq!(fs::read(executable).unwrap(), b"executable of 2.0.0");
    assert!(!desk.hidden().exists());
}

/// Changes the place after the swap: the undo must leave all as it finds it.
fn undo_after(change: impl Fn(&Path)) {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let installed = prepare(&desk).unwrap().install().unwrap();
    change(&desk.app());
    let before = tree(&desk.folder.path("Apps"));
    assert_eq!(installed.undo(), Err(Reason::Install));
    assert_eq!(tree(&desk.folder.path("Apps")), before);
    assert_eq!(whole(&desk.hidden().join("VPN Tray.app")), OLD);
}

#[test]
fn an_undo_leaves_an_app_put_there_by_hand() {
    undo_after(|app| {
        fs::remove_dir_all(app).unwrap();
        // Even the same version is not the folder that was installed.
        make_app(app, NEW);
    });
}

#[test]
fn an_undo_leaves_a_place_that_was_emptied() {
    undo_after(|app| fs::remove_dir_all(app).unwrap());
}

#[test]
fn an_undo_leaves_an_app_changed_in_place() {
    undo_after(|app| fs::write(app.join("Contents/MacOS/vpnt"), "executable of 2.0.0").unwrap());
}

#[test]
fn a_failed_removal_of_the_old_app_is_told_and_the_new_one_stays() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let installed = prepare(&desk).unwrap().install().unwrap();
    fs::set_permissions(desk.hidden(), fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(installed.finish(), Err(Reason::Install));
    assert!(desk.hidden().exists());
    assert_eq!(whole(&desk.app()), NEW);
}

#[test]
fn a_stop_at_any_check_ends_the_work_there() {
    let site = Site::bytes(new_image());
    for stopped in 0..3 {
        let stop = Arc::new(AtomicBool::new(false));
        let (setter, mut count) = (stop.clone(), 0);
        let desk = Desk::new(
            &site,
            Fake::new(move |_, _| {
                setter.store(count == stopped, Ordering::Release);
                count += 1;
                true
            }),
        );
        let package = package_of(NEW, new_image());
        let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
        assert_eq!(found.map(|_| ()).err(), Some(Reason::Stopped), "{stopped}");
        assert_eq!(desk.signature.asked(), QUESTIONS[..=stopped]);
        desk.assert_untouched();
    }
    let asked = site.asked().len();
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let package = package_of(NEW, new_image());
    let stop = AtomicBool::new(true);
    let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
    assert_eq!(found.map(|_| ()).err(), Some(Reason::Stopped));
    assert_eq!(site.asked().len(), asked);
}

#[test]
fn a_full_volume_is_a_reason_of_its_own() {
    let volume = Folder::new();
    let (disk, mount) = (volume.path("disk.dmg"), volume.path("disk"));
    fs::create_dir(&mount).unwrap();
    let kind = ["-size", "3m", "-fs", "HFS+", "-volname", "Small"];
    let create = [&["create", "-quiet"], &kind[..], &[text(&disk)]].concat();
    tool("/usr/bin/hdiutil", &create);
    let attach = [
        "attach",
        "-nobrowse",
        "-mountpoint",
        text(&mount),
        text(&disk),
    ];
    tool("/usr/bin/hdiutil", &attach);

    // Bytes that no compression makes smaller.
    let bytes: &'static [u8] = make_image(|content| {
        let app = content.join("VPN Tray.app");
        make_app(&app, NEW);
        let file = format!("of={}", text(&app.join("Contents/Resources/big")));
        tool("/bin/dd", &["if=/dev/urandom", &file, "bs=1m", "count=6"]);
    })
    .leak();
    let site = Site::bytes(bytes);
    let package = package_of(NEW, bytes);
    let stop = AtomicBool::new(false);
    let mut found = Vec::new();
    for small in ["Apps", "Caches"] {
        let mut desk = Desk::new(&site, Fake::new(|_, _| true));
        let place = mount.join(small);
        fs::create_dir(&place).unwrap();
        let (app, caches) = match small {
            "Apps" => (place.join("My VPN.app"), desk.folder.path("Caches")),
            _ => (desk.app(), place.clone()),
        };
        if small == "Apps" {
            make_app(&app, OLD);
        }
        let source = std::mem::take(&mut desk.installer.source);
        let (user, running) = (desk.installer.user, desk.installer.running);
        desk.installer =
            super::super::Installer::at(&app, &caches, user, running, desk.signature.clone())
                .unwrap();
        desk.installer.source = source;
        let prepared = desk.installer.prepare(&package, &mut |_| {}, &stop);
        found.push(prepared.map(|_| ()).err());
        assert_eq!(whole(&app), OLD);
        // The partial copy or download is gone.
        assert_eq!(fs::read_dir(app.parent().unwrap()).unwrap().count(), 1);
        let update = caches.join(APP).join("update");
        let kept = fs::read_dir(update).unwrap().count();
        assert_eq!(kept, usize::from(small == "Apps"));
    }
    tool("/usr/bin/hdiutil", &["detach", "-force", text(&mount)]);
    assert_eq!(found, [Some(Reason::Space), Some(Reason::Space)]);
}

#[test]
fn the_cleaning_removes_only_what_this_module_creates() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let outside = desk.folder.path("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), "kept").unwrap();
    // Nothing there yet: it creates nothing either.
    desk.installer.clean(None);
    assert_eq!(fs::read_dir(desk.folder.path("Caches")).unwrap().count(), 0);

    // After a swap the crash leaves the old app in the hidden folder.
    drop(prepare(&desk).unwrap().install().unwrap());
    symlink(&outside, desk.hidden().join("link")).unwrap();
    let cache = desk.cache();
    let ours = [
        "VPN-Tray-v9.8.6.dmg",
        "VPN-Tray-v9.8.7.dmg.partial",
        "VPN-Tray-v10.0.0.dmg.partial",
    ];
    let others = [
        "VPN-Tray-v9.8.dmg",
        "VPN-Tray-v09.8.6.dmg",
        "VPN-Tray-v9.8.6.dmg.partial.partial",
        "VPN-Tray-v9.8.6.zip",
        "vpn-tray-v9.8.5.dmg",
        "notes.txt",
    ];
    for name in ours.iter().chain(&others) {
        fs::write(cache.join(name), "x").unwrap();
    }
    symlink(outside.join("file"), cache.join("VPN-Tray-v9.8.4.dmg")).unwrap();
    symlink(&outside, cache.join("VPN-Tray-v9.8.3.dmg")).unwrap();
    fs::create_dir(cache.join("mount")).unwrap();
    let neighbour = desk.folder.path("Apps/.other.update");
    fs::create_dir(&neighbour).unwrap();

    desk.installer.clean(Version::parse(NEW));
    let mut kept: Vec<_> = others.iter().copied().chain([IMAGE]).collect();
    kept.sort_unstable();
    assert_eq!(desk.cached(), kept);
    assert!(!desk.hidden().exists() && neighbour.exists());
    assert_eq!(whole(&desk.app()), NEW);
    assert_eq!(fs::read_to_string(outside.join("file")).unwrap(), "kept");

    desk.installer.clean(None);
    assert!(!desk.cached().contains(&IMAGE.to_owned()));

    // A link in the place of a folder is not entered.
    fs::write(outside.join(IMAGE), "kept").unwrap();
    fs::remove_dir_all(&cache).unwrap();
    symlink(&outside, &cache).unwrap();
    symlink(&outside, desk.hidden()).unwrap();
    desk.installer.clean(None);
    assert!(outside.join(IMAGE).exists() && outside.join("file").exists());
    assert_eq!(prepare(&desk).map(|_| ()).err(), Some(Reason::Download));
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 2);
}
