//! What is accepted, one piece at a time.
use super::{
    super::{
        Installer, Native, Reason, Signature, app_of, bundle::Rule, bundle::running_system,
        bundle::system_version, download::downloads, is_owned_by,
    },
    fixture::*,
};
use crate::{identifiers::APP, install::bundle::signed, update::Version};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

#[test]
fn the_address_is_built_by_the_app() {
    let real = "https://github.com/djalmajr/vpnt/releases/download";
    assert_eq!(downloads(None).as_deref(), Some(real));
    assert_eq!(
        downloads(Some("http://127.0.0.1:8765/a/latest")).as_deref(),
        Some("http://127.0.0.1:8765/a/download")
    );
    for feed in [
        "http://127.0.0.1:8765/latest.json",
        "http://127.0.0.1:8765/latest/",
        "http://127.0.0.1:8765",
        "http://192.0.2.1/latest",
        "https://127.0.0.1/latest",
        "",
    ] {
        assert_eq!(downloads(Some(feed)), None, "{feed}");
    }
}

#[test]
fn an_app_is_a_signed_folder_with_our_identifier_the_version_and_a_known_system() {
    let folder = Folder::new();
    let app = folder.path("VPN Tray.app");
    let signature = Fake::new(|_, _| true);
    let rule = Rule {
        signature: signature.clone(),
        system: [26, 1, 0],
    };
    let check = |app: &Path| rule.check(app, Version::parse(NEW).unwrap());
    make_app(&app, NEW);
    assert_eq!(check(&app), Ok(()));

    let info = |identifier: &str, version: &str, minimum: &str| {
        let entries = [
            ("CFBundleIdentifier", identifier),
            ("CFBundleShortVersionString", version),
            ("LSMinimumSystemVersion", minimum),
        ];
        fs::write(app.join("Contents/Info.plist"), plist(&entries)).unwrap();
        check(&app)
    };
    for minimum in ["10.15", "26", "26.0", "26.0.9", "26.1", "26.1.0"] {
        assert_eq!(info(APP, NEW, minimum), Ok(()), "{minimum}");
    }
    for minimum in [
        "26.1.1", "26.2", "27", "27.0.0", "", "26.x", "26.1.0.0", "+1",
    ] {
        assert_eq!(info(APP, NEW, minimum), Err(Reason::System), "{minimum}");
    }
    for version in [OLD, "9.8.8", "9.8.70", "9.8", "v9.8.7", ""] {
        let found = info(APP, version, "10.15");
        assert_eq!(found, Err(Reason::Untrusted), "{version}");
    }
    let longer = format!("{APP}.other");
    for identifier in ["com.example.app", &longer, ""] {
        let found = info(identifier, NEW, "10.15");
        assert_eq!(found, Err(Reason::Untrusted), "{identifier}");
    }

    let file = app.join("Contents/Info.plist");
    fs::write(&file, "not a list").unwrap();
    assert_eq!(check(&app), Err(Reason::Untrusted));
    fs::write(&file, plist(&[]).replace("dict", "array")).unwrap();
    assert_eq!(check(&app), Err(Reason::Untrusted));
    // A list that is not a regular file is not read, even when it is good.
    assert_eq!(info(APP, NEW, "10.15"), Ok(()));
    fs::rename(&file, folder.path("Info.plist")).unwrap();
    symlink(folder.path("Info.plist"), &file).unwrap();
    assert_eq!(check(&app), Err(Reason::Untrusted));
    fs::remove_file(&file).unwrap();
    tool("/usr/bin/mkfifo", &[text(&file)]);
    assert_eq!(check(&app), Err(Reason::Untrusted));

    // A link to a good app is not looked at any further.
    let other = folder.path("other.app");
    make_app(&other, NEW);
    let link = folder.path("link.app");
    symlink(&other, &link).unwrap();
    let asked = signature.asked().len();
    assert_eq!(check(&link), Err(Reason::Untrusted));
    assert_eq!(signature.asked().len(), asked);
    assert_eq!(check(&other), Ok(()));
    *signature.answer.lock().unwrap() = Box::new(|_, _| false);
    assert_eq!(check(&other), Err(Reason::Untrusted));
}

#[test]
fn the_running_system_is_the_one_of_the_system_tool() {
    let expected = tool("/usr/bin/sw_vers", &["-productVersion"]);
    assert_eq!(running_system(), system_version(expected.trim()));
    assert!(running_system().is_some());
}

#[test]
fn both_rules_need_apple_our_developer_id_team_and_the_notarization() {
    let team = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = TESTTEAM01 and notarized";
    assert_eq!(
        signed::compiled_update_requirements("TESTTEAM01"),
        Some([format!("identifier \"{APP}\" and {team}"), team.to_owned()])
    );
}

#[test]
fn the_system_refuses_an_unsigned_and_an_ad_hoc_app_and_image() {
    let folder = Folder::new();
    let app = folder.path("VPN Tray.app");
    make_app(&app, NEW);
    fs::copy("/bin/ls", app.join("Contents/MacOS/vpnt")).unwrap();
    let image = folder.path("image.dmg");
    fs::write(&image, new_image()).unwrap();
    let native = Native(Some("TESTTEAM01"));
    let [of_apps, of_images] = signed::compiled_update_requirements("TESTTEAM01").unwrap();
    assert!(!native.app(&app));
    assert_eq!(signed::last_rule(), Some(of_apps));
    assert!(!native.image(&image));
    assert_eq!(signed::last_rule(), Some(of_images));
    for path in [&app, &image] {
        let arguments = ["--force", "--sign", "-", "--timestamp=none", text(path)];
        tool("/usr/bin/codesign", &arguments);
    }
    assert!(!native.app(&app) && !native.image(&image));
}

#[test]
fn only_a_bundle_of_ours_that_can_be_replaced_has_a_location() {
    let folder = Folder::new();
    let caches = folder.path("Caches");
    fs::create_dir(&caches).unwrap();
    let user = fs::metadata(&caches).unwrap().uid();
    let owned = |app: &Path, user: u32| {
        let signature = Fake::new(|_, _| true);
        let running = Version::parse(OLD).unwrap();
        let found = Installer::at(app, &caches, user, running, signature);
        found.map(|_| ()).err()
    };
    let at = |app: &Path| owned(app, user);
    let app = folder.path("Apps/My VPN.app");
    make_app(&app, OLD);
    assert_eq!(at(&app), None);

    // The app of another user.
    assert_eq!(owned(&app, user + 1), Some(Reason::Location));

    assert_eq!(at(&folder.path("Apps/None.app")), Some(Reason::Location));
    let link = folder.path("Apps/Link.app");
    symlink(&app, &link).unwrap();
    assert_eq!(at(&link), Some(Reason::Location));

    let translocated = folder.path("AppTranslocation/0A1B/d/VPN Tray.app");
    make_app(&translocated, OLD);
    assert_eq!(at(&translocated), Some(Reason::Location));

    let other = folder.path("Apps/Other.app");
    make_app(&other, OLD);
    let info = plist(&[("CFBundleIdentifier", "com.example.app")]);
    fs::write(other.join("Contents/Info.plist"), info).unwrap();
    assert_eq!(at(&other), Some(Reason::Location));

    let apps = folder.path("Apps");
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(at(&app), Some(Reason::Location));
    fs::set_permissions(&apps, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(at(&app), None);

    // The app opened straight from its disk image.
    let image = folder.path("image.dmg");
    fs::write(&image, new_image()).unwrap();
    let mount = folder.path("mount");
    fs::create_dir(&mount).unwrap();
    let place = ["-readonly", "-nobrowse", "-mountpoint", text(&mount)];
    let attach = [&["attach"], &place[..], &[text(&image)]].concat();
    tool("/usr/bin/hdiutil", &attach);
    let found = at(&mount.join("VPN Tray.app"));
    tool("/usr/bin/hdiutil", &["detach", "-force", text(&mount)]);
    assert_eq!(found, Some(Reason::Location));
}

#[test]
fn only_what_this_user_owns_is_mine() {
    let folder = Folder::new();
    fs::write(folder.path("file"), "").unwrap();
    let user = fs::metadata(&folder.0).unwrap().uid();
    assert!(is_owned_by(&folder.path("file"), user));
    for other in ["/usr", "/private/var/none"] {
        assert!(!is_owned_by(Path::new(other), user), "{other}");
    }
}

/// The folder around the downloads is a volume that belongs to `OTHER`, and
/// anyone can write in it. What is created there is of this user.
fn prepare_in_the_folder_of_another(expected: Option<u32>) -> (Option<Reason>, usize) {
    let volume = Folder::new();
    let disk = volume.path("disk.dmg");
    let kind = ["-size", "20m", "-fs", "HFS+", "-volname", "Other"];
    let owner = ["-uid", OTHER, "-mode", "777", text(&disk)];
    let create = [&["create", "-quiet"], &kind[..], &owner].concat();
    tool("/usr/bin/hdiutil", &create);
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    let parent = desk.folder.path("Caches").join(APP);
    fs::create_dir(&parent).unwrap();
    let place = ["-nobrowse", "-owners", "on", "-mountpoint", text(&parent)];
    let attach = [&["attach"], &place[..], &[text(&disk)]].concat();
    tool("/usr/bin/hdiutil", &attach);
    if let Some(user) = expected {
        desk.installer.user = user;
    }
    let package = package_of(NEW, new_image());
    let stop = AtomicBool::new(false);
    let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
    let found = found.map(|_| ()).err();
    let owner = fs::metadata(&parent).unwrap().uid().to_string();
    tool("/usr/bin/hdiutil", &["detach", "-force", text(&parent)]);
    assert_eq!(owner, OTHER);
    desk.assert_untouched();
    (found, site.asked().len())
}

const OTHER: &str = "12345";

#[test]
fn the_folder_around_the_downloads_must_be_of_this_user() {
    let found = prepare_in_the_folder_of_another(None);
    assert_eq!(found, (Some(Reason::Download), 0));
}

#[test]
fn the_folder_of_the_downloads_must_be_of_the_same_user() {
    // The parent is the one of the expected user, and the folder is not.
    let found = prepare_in_the_folder_of_another(Some(OTHER.parse().unwrap()));
    assert_eq!(found, (Some(Reason::Download), 0));
}

#[test]
fn the_running_app_is_replaced_by_its_user_and_only_by_a_newer_version() {
    let folder = Folder::new();
    let app = folder.path("Apps/My VPN.app");
    make_app(&app, OLD);
    fs::create_dir_all(folder.path("Library/Caches")).unwrap();
    let executable = app.join("Contents/MacOS/vpnt");
    let installer = Installer::running(&executable, &folder.0, Fake::new(|_, _| true)).unwrap();
    assert_eq!(installer.app, app);
    assert_eq!(installer.caches, folder.path("Library/Caches"));
    assert_eq!(
        installer.user.to_string(),
        tool("/usr/bin/id", &["-u"]).trim()
    );
    assert_eq!(installer.running.to_string(), env!("CARGO_PKG_VERSION"));
}

/// An installation of 9.8.7 that is asked for `version`.
fn refuse_what_is_not_newer(version: &str) {
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    desk.installer.running = Version::parse(NEW).unwrap();
    let package = package_of(version, new_image());
    let stop = AtomicBool::new(false);
    let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
    assert_eq!(found.map(|_| ()).err(), Some(Reason::Untrusted));
    assert_eq!(site.asked(), [""; 0]);
    assert_eq!(desk.signature.asked(), [""; 0]);
    assert_eq!(fs::read_dir(desk.folder.path("Caches")).unwrap().count(), 0);
    desk.assert_untouched();
}

#[test]
fn an_older_version_is_refused_before_any_request() {
    refuse_what_is_not_newer("9.8.6");
}

#[test]
fn the_same_version_is_refused_before_any_request() {
    refuse_what_is_not_newer(NEW);
}

#[test]
fn a_version_one_patch_newer_is_prepared() {
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    desk.installer.running = Version::parse("9.8.6").unwrap();
    let package = package_of(NEW, new_image());
    let stop = AtomicBool::new(false);
    let prepared = desk.installer.prepare(&package, &mut |_| {}, &stop);
    assert_eq!(prepared.unwrap().version().to_string(), NEW);
}

#[test]
fn a_kept_image_of_an_older_version_is_not_used() {
    let site = Site::bytes(new_image());
    let mut desk = Desk::new(&site, Fake::new(|_, _| true));
    let package = package_of(NEW, new_image());
    let stop = AtomicBool::new(false);
    drop(
        desk.installer
            .prepare(&package, &mut |_| {}, &stop)
            .unwrap(),
    );
    let (kept, asked) = (desk.cached(), desk.signature.asked());
    // The user installed a newer one by hand.
    desk.installer.running = Version::parse(NEXT).unwrap();
    let found = desk.installer.prepare(&package, &mut |_| {}, &stop);
    assert_eq!(found.map(|_| ()).err(), Some(Reason::Untrusted));
    assert_eq!(desk.signature.asked(), asked);
    assert_eq!(desk.cached(), kept);
    desk.assert_untouched();
}

#[test]
fn the_running_test_is_not_a_bundle() {
    assert_eq!(Installer::current().map(|_| ()), Err(Reason::Location));
    let app = Path::new("/Applications/VPN Tray.app");
    assert_eq!(app_of(&app.join("Contents/MacOS/vpnt")), Some(app));
    for path in [
        "/Applications/VPN Tray/Contents/MacOS/vpnt",
        "/Applications/VPN Tray.app/Contents/Helpers/vpnt",
        "/Applications/VPN Tray.app/Other/MacOS/vpnt",
        "/usr/bin/vpnt",
        "/vpnt",
    ] {
        assert_eq!(app_of(Path::new(path)), None, "{path}");
    }
}

#[test]
fn a_build_without_a_team_downloads_nothing() {
    let site = Site::bytes(new_image());
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let package = package_of(NEW, new_image());
    let installer = installer(&desk.folder, &site, Arc::new(Native(None)));
    let stop = Default::default();
    let found = installer.prepare(&package, &mut |_| {}, &stop).map(|_| ());
    assert_eq!(found, Err(Reason::Untrusted));
    assert_eq!(site.asked(), [""; 0]);
    assert_eq!(fs::read_dir(desk.folder.path("Caches")).unwrap().count(), 0);
    desk.assert_untouched();
}

#[test]
fn the_work_can_move_to_a_thread() {
    fn moves<T: Send + 'static>() {}
    moves::<Installer>();
    moves::<super::super::Prepared>();
    moves::<super::super::Installed>();
}

#[test]
fn the_reasons_are_a_closed_list_of_names() {
    let names = [
        (Reason::Download, "download"),
        (Reason::Damaged, "damaged"),
        (Reason::Untrusted, "untrusted"),
        (Reason::System, "system"),
        (Reason::Location, "location"),
        (Reason::Space, "space"),
        (Reason::Stopped, "stopped"),
        (Reason::Install, "install"),
    ];
    for (reason, name) in names {
        assert_eq!(serde_json::to_value(reason).unwrap(), name);
    }
}
