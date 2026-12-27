use super::{super::Native, fixture::*};
use crate::update::Version;
use std::{collections::BTreeSet, fs, sync::Arc, time::Instant};

#[test]
#[ignore = "needs a published image in VPNT_TEST_UPDATE_IMAGE, its version in VPNT_TEST_UPDATE_VERSION, its team in VPNT_TEST_DEVELOPER_ID_TEAM and a build with VPNT_CHANNEL=prd"]
fn a_published_package_replaces_another_app_when_supplied() {
    let variable = |name: &str| std::env::var(name).expect(name);
    let bytes: &'static [u8] = fs::read(variable("VPNT_TEST_UPDATE_IMAGE")).unwrap().leak();
    let version = variable("VPNT_TEST_UPDATE_VERSION");
    let team: &'static str = variable("VPNT_TEST_DEVELOPER_ID_TEAM").leak();
    let site = Site::bytes(bytes);
    let desk = Desk::new(&site, Fake::new(|_, _| true));
    let package = package_of(&version, bytes);
    let stop = Default::default();
    let app = desk.app();

    // The same package under the rule of another team.
    let mut foreign = installer(&desk.folder, &site, Arc::new(Native(Some("TESTTEAM01"))));
    // The published version may be older than the one of the other tests.
    foreign.running = Version::parse("0.0.1").unwrap();
    let found = foreign.prepare(&package, &mut |_| {}, &stop).map(|_| ());
    println!("another team: {found:?}");
    assert_eq!(found, Err(super::super::Reason::Untrusted));
    desk.assert_untouched();

    let mut installer = installer(&desk.folder, &site, Arc::new(Native(Some(team))));
    installer.running = foreign.running;
    let mut arrived = 0;
    let start = Instant::now();
    let prepared = installer
        .prepare(&package, &mut |bytes| arrived = bytes, &stop)
        .unwrap();
    println!("prepared: {arrived} bytes in {:?}", start.elapsed());
    let start = Instant::now();
    let installed = prepared.install().unwrap();
    println!("installed in {:?}", start.elapsed());

    // The tools of the system agree about what is in place now.
    let info = text(&app.join("Contents/Info.plist")).to_owned();
    let print = ["-c", "Print :CFBundleShortVersionString", &info];
    assert_eq!(tool("/usr/libexec/PlistBuddy", &print).trim(), version);
    let verify = ["--verify", "--strict", "--deep", "-R=notarized", text(&app)];
    tool("/usr/bin/codesign", &verify);
    let attributes: BTreeSet<_> = tool("/usr/bin/xattr", &["-r", text(&app)])
        .lines()
        .map(|line| line.rsplit(' ').next().unwrap().to_owned())
        .collect();
    println!("version {version}, codesign: valid and notarized");
    println!("attributes: {attributes:?}");
    assert!(!attributes.contains("com.apple.quarantine"));

    installed.undo().unwrap();
    desk.assert_untouched();
    println!("undone: the old app is back");
    let again = installer.prepare(&package, &mut |_| {}, &stop).unwrap();
    again.install().unwrap().finish().unwrap();
    assert!(!desk.hidden().exists());
    tool("/usr/bin/codesign", &verify);
    println!(
        "installed again from the kept image: {} downloads",
        site.asked().len()
    );
}
