//! Images that a former run left attached, whatever happened to their files.
use super::{super::Reason, fixture::*};
use crate::{test_support::write_script, update::Version};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tiny_http::Response;

const WHOLE: &str = "VPN-Tray-v9.8.7.dmg";
/// Between two questions about the same thing.
const PAUSE: Duration = Duration::from_millis(300);
const PARTIAL: &str = "VPN-Tray-v9.8.7.dmg.partial";

/// Has both versions.
fn site() -> Site {
    Site::new(|url| {
        let next = url.contains(NEXT);
        Response::from_data(if next { next_image() } else { new_image() }).boxed()
    })
}

fn prepare(desk: &Desk, version: &str) -> Option<Reason> {
    let bytes = match version {
        NEXT => next_image(),
        _ => new_image(),
    };
    let package = package_of(version, bytes);
    let stop = AtomicBool::new(false);
    let prepared = desk.installer.prepare(&package, &mut |_| {}, &stop);
    if prepared.is_ok() {
        assert_eq!(whole(&desk.hidden().join("VPN Tray.app")), version);
    }
    prepared.map(|_| ()).err()
}

/// A desk with an image called `name` in the folder of the downloads.
fn desk_with(site: &Site, name: &str) -> (Desk, PathBuf) {
    let desk = Desk::new(site, Fake::new(|_, _| true));
    fs::create_dir_all(desk.cache()).unwrap();
    let image = desk.cache().join(name);
    fs::write(&image, new_image()).unwrap();
    (desk, image)
}

/// Attached at our mount folder or elsewhere, cleaned with and without a
/// package to keep, and found by the preparation of another version.
fn is_detached(name: &str, at_our_mount: bool, removed: bool) {
    let site = site();
    let (desk, image) = desk_with(&site, name);
    let mount = match at_our_mount {
        true => desk.cache().join("mount"),
        false => desk.folder.path("elsewhere"),
    };
    let leave = || {
        fs::write(&image, new_image()).unwrap();
        // The cleaning removes only our own mount folder.
        let _ = fs::remove_dir(&mount);
        attach(&image, &mount);
        if removed {
            fs::remove_file(&image).unwrap();
        }
        assert_eq!(desk.folder.attached(), [text(&image)]);
    };
    leave();
    desk.installer.clean(None);
    assert_eq!(desk.folder.attached(), [""; 0]);
    assert_eq!(desk.cached(), [""; 0]);
    leave();
    desk.installer.clean(Version::parse(NEW));
    assert_eq!(desk.folder.attached(), [""; 0]);
    let kept = name == WHOLE && !removed;
    assert_eq!(desk.cached(), if kept { vec![WHOLE] } else { vec![] });
    leave();
    assert_eq!(prepare(&desk, NEXT), None);
    desk.assert_untouched();
}

#[test]
fn a_whole_image_on_our_mount_is_detached() {
    is_detached(WHOLE, true, false);
}

#[test]
fn a_whole_image_elsewhere_is_detached() {
    is_detached(WHOLE, false, false);
}

#[test]
fn a_partial_image_on_our_mount_is_detached() {
    is_detached(PARTIAL, true, false);
}

#[test]
fn a_partial_image_elsewhere_is_detached() {
    is_detached(PARTIAL, false, false);
}

#[test]
fn an_image_without_its_file_on_our_mount_is_detached() {
    is_detached(WHOLE, true, true);
}

#[test]
fn an_image_without_its_file_elsewhere_is_detached() {
    is_detached(WHOLE, false, true);
}

#[test]
fn an_image_of_any_name_on_our_mount_is_detached() {
    let site = site();
    let (desk, _) = desk_with(&site, WHOLE);
    let image = desk.folder.path("renamed.dmg");
    fs::write(&image, new_image()).unwrap();
    attach(&image, &desk.cache().join("mount"));
    desk.installer.clean(None);
    desk.assert_untouched();
    assert!(image.exists());
    attach(&image, &desk.cache().join("mount"));
    assert_eq!(prepare(&desk, NEW), None);
    desk.assert_untouched();
}

#[test]
fn an_image_of_someone_else_stays_attached() {
    let site = site();
    let (desk, ours) = desk_with(&site, WHOLE);
    let cache = desk.cache();
    fs::create_dir(cache.join("inside")).unwrap();
    let mut others = [
        // A name like ours in our folder, and our name in other folders.
        cache.join("VPN-Tray-v9.8.dmg"),
        cache.join("VPN-Tray-v9.8.7.copy.dmg"),
        cache.join("inside").join(WHOLE),
        desk.folder.path(WHOLE),
    ];
    others.sort();
    for (index, image) in others.iter().enumerate() {
        fs::write(image, new_image()).unwrap();
        attach(image, &desk.folder.path(&format!("mount{index}")));
    }
    let attached = || {
        let mut found = desk.folder.attached();
        found.sort();
        found
    };
    let expected = others.each_ref().map(|path| text(path).to_owned());
    assert_eq!(attached(), expected);
    // Ours goes and the others stay.
    attach(&ours, &cache.join("mount"));
    assert!(attached().contains(&text(&ours).to_owned()));
    desk.installer.clean(None);
    assert_eq!(attached(), expected);
    assert_eq!(prepare(&desk, NEXT), None);
    assert_eq!(attached(), expected);
    assert!(others.iter().all(|image| image.exists()));
    for index in 0..others.len() {
        let mount = desk.folder.path(&format!("mount{index}"));
        tool("/usr/bin/hdiutil", &["detach", "-force", text(&mount)]);
    }
}

/// The attach of an app that ended completes after the cleaning, which removed
/// the file unless it was the one to keep. Then `version` is prepared.
fn late_attach(keep: Option<&str>, version: &str) {
    let site = site();
    let (desk, image) = desk_with(&site, WHOLE);
    let mount = desk.cache().join("mount");
    desk.installer.clean(keep.and_then(Version::parse));
    assert_eq!(image.exists(), keep.is_some());
    fs::write(&image, new_image()).unwrap();
    attach(&image, &mount);
    if keep.is_none() {
        fs::remove_file(&image).unwrap();
    }
    assert_eq!(desk.folder.attached(), [text(&image)]);
    assert_eq!(prepare(&desk, version), None);
    desk.assert_untouched();
    assert!(!mount.exists());
}

#[test]
fn an_attach_that_completes_during_the_last_question_is_seen() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    let mount = desk.cache().join("mount");
    fs::create_dir(&mount).unwrap();
    // It answers first, so its list does not have the image.
    let script = format!(
        "[ \"$1\" = info ] && ! /bin/mkdir \"$0.1\" 2> /dev/null && /bin/mkdir \"$0.2\" 2> /dev/null && {{ /usr/bin/hdiutil info -plist; exec /usr/bin/hdiutil attach -readonly -nobrowse -mountpoint '{}' '{}' > /dev/null; }}",
        text(&mount),
        text(&image)
    );
    altered(&mut desk, &script);
    desk.installer.clean(None);
    assert_eq!(calls(&desk), ["info", "info", "detach", "info", "info"]);
    desk.assert_untouched();
    assert_eq!(desk.cached(), [""; 0]);
}

#[test]
fn a_late_attach_without_its_file_does_not_block_another_version() {
    late_attach(None, NEXT);
}

#[test]
fn a_late_attach_without_its_file_does_not_block_the_same_version() {
    late_attach(None, NEW);
}

#[test]
fn a_late_attach_of_a_kept_file_does_not_block_another_version() {
    late_attach(Some(NEW), NEXT);
}

#[test]
fn a_late_attach_of_a_kept_file_does_not_block_the_same_version() {
    late_attach(Some(NEW), NEW);
}

/// The real hdiutil after `first`, with every call written down.
fn altered(desk: &mut Desk, first: &str) -> PathBuf {
    let program = desk.folder.path("hdiutil");
    let script =
        format!("#!/bin/sh\necho \"$1\" >> \"$0.log\"\n{first}\nexec /usr/bin/hdiutil \"$@\"\n");
    write_script(&program, &script);
    std::mem::replace(&mut desk.installer.hdiutil, program)
}

fn calls(desk: &Desk) -> Vec<String> {
    let log = fs::read_to_string(desk.folder.path("hdiutil.log")).unwrap();
    log.lines().map(str::to_owned).collect()
}

#[test]
fn an_image_that_cannot_be_detached_keeps_its_file_and_stops_the_next_update() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    attach(&image, &desk.cache().join("mount"));
    let real = altered(&mut desk, "[ \"$1\" = detach ] && exit 1");
    desk.installer.clean(None);
    assert_eq!(desk.folder.attached(), [text(&image)]);
    assert_eq!(fs::read(&image).unwrap(), new_image());
    assert_eq!(prepare(&desk, NEXT), Some(Reason::Install));
    assert!(!calls(&desk).contains(&"attach".to_owned()));
    assert!(!desk.hidden().exists());
    assert_eq!(whole(&desk.app()), OLD);
    // The next cleaning can do it.
    desk.installer.hdiutil = real;
    desk.installer.clean(None);
    desk.assert_untouched();
    assert_eq!(desk.cached(), [""; 0]);
}

#[test]
fn without_an_answer_no_file_is_removed_and_no_image_is_opened() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    altered(&mut desk, "[ \"$1\" = info ] && exit 1");
    let start = Instant::now();
    desk.installer.clean(None);
    assert_eq!(calls(&desk), ["info"; 4]);
    assert!(start.elapsed() >= PAUSE * 3);
    assert!(image.exists());
    assert_eq!(prepare(&desk, NEXT), Some(Reason::Install));
    assert!(calls(&desk).iter().all(|call| call == "info"));
}

#[test]
fn a_failed_detach_is_tried_again() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    attach(&image, &desk.cache().join("mount"));
    let twice = "[ \"$1\" = detach ] && { /bin/mkdir \"$0.1\" || /bin/mkdir \"$0.2\"; } 2> /dev/null && exit 1";
    altered(&mut desk, twice);
    desk.installer.clean(None);
    assert_eq!(
        calls(&desk),
        [
            "info", "detach", "info", "detach", "info", "detach", "info", "info"
        ]
    );
    desk.assert_untouched();
    assert_eq!(desk.cached(), [""; 0]);
}

/// hdiutil first gives these answers, each with our image and its entities or
/// without any image, and then the real ones.
fn answers(desk: &mut Desk, image: &Path, given: &[Option<&str>]) {
    let path = text(image);
    let mut first = String::new();
    for (index, entities) in given.iter().enumerate() {
        let list = desk.folder.path(&format!("list{index}"));
        let images = entities.map_or(String::new(), |entities| {
            format!("<dict><key>image-path</key><string>{path}</string>{entities}</dict>")
        });
        let answer = format!(
            "<plist version=\"1.0\"><dict><key>images</key><array>{images}</array></dict></plist>"
        );
        fs::write(&list, answer).unwrap();
        first += &format!(
            "[ \"$1\" = info ] && /bin/mkdir \"$0.{index}\" 2> /dev/null && exec /bin/cat '{}'\n",
            text(&list)
        );
    }
    altered(desk, &first);
}

const DEVICE: &str = "<key>system-entities</key><array><dict><key>dev-entry</key><string>/dev/disk9999</string></dict></array>";

/// Our image is listed like this in some answers and then goes by itself: the
/// cleaning asks this often, with a pause after each answer but the last.
fn is_waited_for(given: &[Option<&str>], asked: usize) {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    answers(&mut desk, &image, given);
    let start = Instant::now();
    desk.installer.clean(None);
    assert_eq!(calls(&desk), vec!["info"; asked]);
    assert!(start.elapsed() >= PAUSE * (asked as u32 - 1));
    assert_eq!(desk.cached(), [""; 0]);
}

#[test]
fn an_image_that_is_still_being_attached_is_waited_for() {
    is_waited_for(&[Some("")], 3);
}

#[test]
fn a_device_that_goes_by_itself_is_not_detached() {
    // Its number may already be the one of an image of someone else.
    is_waited_for(&[Some(DEVICE)], 3);
    is_waited_for(&[Some(DEVICE), Some(""), Some(DEVICE)], 5);
    is_waited_for(&[Some(DEVICE), None, Some(DEVICE)], 5);
}

#[test]
fn one_answer_without_our_image_is_not_believed() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    attach(&image, &desk.folder.path("elsewhere"));
    answers(&mut desk, &image, &[None]);
    let start = Instant::now();
    desk.installer.clean(None);
    assert_eq!(calls(&desk), ["info", "info", "detach", "info", "info"]);
    assert!(start.elapsed() >= PAUSE * 2);
    desk.assert_untouched();
    assert_eq!(desk.cached(), [""; 0]);
}

#[test]
fn an_image_on_our_mount_is_detached_even_when_no_answer_has_it() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    attach(&image, &desk.cache().join("mount"));
    answers(&mut desk, &image, &[None; 20]);
    desk.installer.clean(None);
    assert_eq!(calls(&desk), ["info", "detach", "info", "info"]);
    desk.assert_untouched();
    // The image that a preparation opens too.
    assert_eq!(prepare(&desk, NEXT), None);
    desk.assert_untouched();
}

#[test]
fn every_image_of_ours_is_detached_at_once() {
    let site = site();
    let (mut desk, image) = desk_with(&site, WHOLE);
    attach(&image, &desk.folder.path("one"));
    let partial = desk.cache().join(PARTIAL);
    fs::write(&partial, next_image()).unwrap();
    attach(&partial, &desk.folder.path("other"));
    altered(&mut desk, "");
    desk.installer.clean(None);
    assert_eq!(calls(&desk), ["info", "detach", "detach", "info", "info"]);
    desk.assert_untouched();
}

#[test]
fn a_stop_does_not_wait_for_an_answer_of_hdiutil() {
    let site = site();
    let (mut desk, _) = desk_with(&site, WHOLE);
    altered(&mut desk, "[ \"$1\" = info ] && exec /bin/sleep 60");
    let package = package_of(NEW, new_image());
    let stop = AtomicBool::new(false);
    let start = Instant::now();
    let found = std::thread::scope(|scope| {
        scope.spawn(|| {
            let asked = desk.folder.path("hdiutil.log");
            while !asked.exists() && start.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(20));
            }
            stop.store(true, Ordering::Release);
        });
        let prepared = desk.installer.prepare(&package, &mut |_| {}, &stop);
        prepared.map(|_| ()).err()
    });
    assert_eq!(found, Some(Reason::Stopped));
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(calls(&desk), ["info"]);
}

#[test]
fn an_image_without_a_mounted_volume_is_detached_by_its_device() {
    let site = site();
    let (desk, image) = desk_with(&site, WHOLE);
    let attach = ["attach", "-readonly", "-nomount", text(&image)];
    tool("/usr/bin/hdiutil", &attach);
    assert_eq!(desk.folder.attached(), [text(&image)]);
    desk.installer.clean(None);
    desk.assert_untouched();
    assert_eq!(desk.cached(), [""; 0]);
}
