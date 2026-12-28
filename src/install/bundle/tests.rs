use super::*;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
struct Fixture {
    root: PathBuf,
    executable: PathBuf,
    component: PathBuf,
    metadata: Metadata,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::current_dir()
            .unwrap()
            .join("output/fixtures")
            .join(format!(
                "vpnt-app-bundle-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let executable = root.join("vpnt.app/Contents/MacOS/vpnt");
        let component = root.join("vpnt.app/Contents/Resources/Component");
        fs::create_dir_all(executable.parent().unwrap()).unwrap();
        fs::create_dir_all(&component).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&executable, b"fictional host bytes").unwrap();
        // This layer checks binding of bytes, not package format. Real native
        // archive admission belongs to the package/app integration tests.
        fs::write(component.join("component.pkg"), b"fictional package bytes").unwrap();
        let metadata = Metadata {
            format: 1,
            app_version: crate::identifiers::COMPONENT_VERSION.into(),
            build: "a".repeat(64),
            minimum_macos: "26.0".into(),
            host_sha256: Some(digest(b"fictional host bytes")),
            package_sha256: digest(b"fictional package bytes"),
            helper_sha256: "b".repeat(64),
            installer_sha256: "c".repeat(64),
            askpass_sha256: "d".repeat(64),
        };
        let result = Self {
            root,
            executable,
            component,
            metadata,
        };
        result.write();
        result
    }
    fn write(&self) {
        fs::write(
            self.component.join("component.json"),
            serde_json::to_vec(&self.metadata).unwrap(),
        )
        .unwrap();
    }
    fn admit(&self) -> Result<Component, Error> {
        Component::at_executable(&self.executable, unsafe { libc::getuid() })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn packaged_component_is_bound_to_the_running_host_and_unchanged_bytes() {
    let f = Fixture::new();
    let component = f
        .admit()
        .expect("the packaged host must admit its fixed component");
    assert_eq!(component.metadata(), &f.metadata);
    assert_eq!(component.package(), f.component.join("component.pkg"));
    component.revalidate().unwrap();
    fs::write(
        f.component.join("component.pkg"),
        b"modified package bytes!",
    )
    .unwrap();
    assert_eq!(component.revalidate(), Err(Error::Integrity));
    assert!(matches!(f.admit(), Err(Error::Integrity)));
}

#[test]
fn open_package_uses_the_trusted_opener_and_local_mode_has_no_team() {
    let f = Fixture::new();
    let component = f.admit().unwrap();
    assert_eq!(component.signed_team(), None);
    let mut bytes = Vec::new();
    component
        .open_package()
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"fictional package bytes");
    let other = f.root.join("other.pkg");
    fs::write(&other, b"replaced").unwrap();
    fs::remove_file(f.component.join("component.pkg")).unwrap();
    std::os::unix::fs::symlink(&other, f.component.join("component.pkg")).unwrap();
    assert!(matches!(
        component.open_package(),
        Err(Error::UntrustedPath)
    ));
}

#[test]
fn version_schema_and_digest_fields_cannot_select_another_component() {
    for case in [
        "uid",
        "version",
        "format",
        "digest",
        "minimum",
        "unknown",
        "duplicate",
    ] {
        let mut f = Fixture::new();
        match case {
            "version" => f.metadata.app_version = "0.0.0".into(),
            "format" => f.metadata.format = 2,
            "digest" => f.metadata.installer_sha256 = "f".repeat(63),
            "minimum" => f.metadata.minimum_macos = "26..0".into(),
            _ => {}
        }
        f.write();
        let path = f.component.join("component.json");
        let mut bytes = fs::read(&path).unwrap();
        if case == "uid" {
            bytes.splice(1..1, b"\"uid\":601,".iter().copied());
        } else if case == "unknown" {
            bytes.splice(1..1, b"\"package\":\"/tmp/other.pkg\",".iter().copied());
        } else if case == "duplicate" {
            bytes.splice(1..1, b"\"format\":1,".iter().copied());
        }
        fs::write(&path, &bytes).unwrap();
        if case == "uid" {
            assert!(matches!(f.admit(), Err(Error::InvalidManifest)));
        } else {
            assert!(f.admit().is_err(), "{case}");
        }
        assert_eq!(
            fs::read(path).unwrap(),
            bytes,
            "admission is read-only/{case}"
        );
    }
}

#[test]
fn changing_host_or_rewriting_metadata_after_admission_invalidates_the_original_seal() {
    for case in ["host", "metadata", "coordinated"] {
        let mut f = Fixture::new();
        let component = f.admit().unwrap();
        if case == "host" {
            fs::write(&f.executable, b"a different host").unwrap();
        } else if case == "metadata" {
            f.metadata.build = "e".repeat(64);
            f.write();
        } else {
            let bytes = b"changed package and matching new metadata";
            fs::write(f.component.join("component.pkg"), bytes).unwrap();
            f.metadata.package_sha256 = digest(bytes);
            f.write();
        }
        assert_eq!(component.revalidate(), Err(Error::Integrity));
        if case == "host" {
            assert!(matches!(f.admit(), Err(Error::Integrity)));
        }
    }
}

#[test]
fn linked_special_writable_or_oversized_bundle_inputs_are_rejected_without_reading_forever() {
    for case in [
        "link",
        "hardlink",
        "fifo",
        "mode",
        "parent",
        "group-parent",
        "size",
    ] {
        let f = Fixture::new();
        let path = f.component.join("component.pkg");
        match case {
            "link" => {
                let bytes = f.root.join("other.pkg");
                fs::rename(&path, &bytes).unwrap();
                std::os::unix::fs::symlink(bytes, &path).unwrap();
            }
            "hardlink" => fs::hard_link(&path, f.root.join("other.pkg")).unwrap(),
            "fifo" => {
                fs::remove_file(&path).unwrap();
                let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
                assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            }
            "mode" => fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap(),
            "parent" => {
                fs::set_permissions(&f.component, fs::Permissions::from_mode(0o777)).unwrap()
            }
            "group-parent" => {
                fs::set_permissions(&f.component, fs::Permissions::from_mode(0o775)).unwrap()
            }
            "size" => fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(300 * 1024 * 1024 + 1)
                .unwrap(),
            _ => unreachable!(),
        }
        assert!(matches!(f.admit(), Err(Error::UntrustedPath)), "{case}");
    }
}

#[test]
fn executable_layout_cannot_redirect_to_a_debug_binary_or_linked_bundle() {
    let f = Fixture::new();
    fs::copy(&f.executable, f.executable.with_file_name("another-app")).unwrap();
    for path in [
        f.root.join("target/debug/vpnt"),
        f.executable.with_file_name("another-app"),
        f.root.join("vpnt.app/Contents/MacOS/../MacOS/vpnt"),
    ] {
        assert!(
            Component::at_executable(&path, unsafe { libc::getuid() }).is_err(),
            "{}",
            path.display()
        );
    }
    let linked = f.root.join("linked.app");
    std::os::unix::fs::symlink(f.root.join("vpnt.app"), &linked).unwrap();
    assert!(matches!(
        Component::at_executable(&linked.join("Contents/MacOS/vpnt"), unsafe {
            libc::getuid()
        }),
        Err(Error::UntrustedPath)
    ));
}

#[test]
fn bundle_admission_rejects_extended_write_grants_on_the_package_or_its_directory() {
    for directory in [true, false] {
        let f = Fixture::new();
        let path = if directory {
            f.component.clone()
        } else {
            f.component.join("component.pkg")
        };
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "everyone allow write"])
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
        assert!(matches!(f.admit(), Err(Error::UntrustedPath)));
    }
}

#[test]
fn native_applications_parent_is_admitted_without_weakening_bundle_directory_permissions() {
    // Native read-only evidence for the normal root:admin 0775 parent. No app
    // or setting is created in Applications by this test.
    directory(Path::new("/Applications"), unsafe { libc::getuid() }).unwrap();
    let f = Fixture::new();
    fs::set_permissions(&f.component, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        directory(&f.component, unsafe { libc::getuid() }),
        Err(Error::UntrustedPath)
    );
}

const TEST_TEAM: &str = "TESTTEAM01";
const INFO_PLIST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleExecutable</key><string>vpnt</string>
	<key>CFBundleIdentifier</key><string>dev.vpnt.test.admission</string>
	<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
	<key>CFBundleName</key><string>vpnt</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleVersion</key><string>1</string>
</dict>
</plist>
"#;

fn codesign(args: &[&str]) {
    let status = std::process::Command::new("/usr/bin/codesign")
        .args(args)
        .status()
        .expect("codesign is part of every macOS host");
    assert!(status.success(), "codesign {args:?}");
}

fn admit_under(f: &Fixture, team: Option<&'static str>) -> Result<(), Error> {
    Component::admit(&f.executable, unsafe { libc::getuid() }, team).map(|_| ())
}

fn as_v2(f: &mut Fixture) {
    f.metadata.format = 2;
    f.metadata.host_sha256 = None;
    f.write();
}

#[test]
fn compiled_policy_selects_the_mode_and_neither_mode_accepts_the_other_format() {
    // Control: the unchanged format 1 manifest still admits locally.
    let f = Fixture::new();
    assert!(admit_under(&f, None).is_ok());
    // The local mode keeps rejecting every host-less or format 2 shape.
    let mut f = Fixture::new();
    as_v2(&mut f);
    assert_eq!(admit_under(&f, None), Err(Error::Incompatible));
    let mut f = Fixture::new();
    f.metadata.host_sha256 = None;
    f.write();
    assert_eq!(admit_under(&f, None), Err(Error::Incompatible));
    // format 2 carrying hostSha256 is not a format 2 manifest in either mode.
    let mut f = Fixture::new();
    f.metadata.format = 2;
    f.write();
    assert_eq!(admit_under(&f, None), Err(Error::Incompatible));
    assert_eq!(
        admit_under(&f, Some(TEST_TEAM)),
        Err(Error::Incompatible),
        "signed mode with a format 1 host digest must not fall back"
    );
    // An explicit null host digest is malformed, not absent.
    let mut f = Fixture::new();
    f.metadata.host_sha256 = None;
    f.write();
    let path = f.component.join("component.json");
    let mut bytes = fs::read(&path).unwrap();
    bytes.splice(1..1, b"\"hostSha256\":null,".iter().copied());
    fs::write(&path, &bytes).unwrap();
    assert_eq!(admit_under(&f, None), Err(Error::InvalidManifest));
    // A Team ID in the manifest is unknown data: the compiled constant rules.
    let mut f = Fixture::new();
    as_v2(&mut f);
    let path = f.component.join("component.json");
    let mut bytes = fs::read(&path).unwrap();
    bytes.splice(1..1, b"\"teamId\":\"TESTTEAM01\",".iter().copied());
    fs::write(&path, &bytes).unwrap();
    assert_eq!(
        admit_under(&f, Some(TEST_TEAM)),
        Err(Error::InvalidManifest)
    );
    // A legacy uid and any unknown field are rejected in the signed shape.
    for field in [
        b"\"uid\":601,".as_slice(),
        b"\"package\":\"/tmp/other.pkg\",",
    ] {
        let mut f = Fixture::new();
        as_v2(&mut f);
        let path = f.component.join("component.json");
        let mut bytes = fs::read(&path).unwrap();
        bytes.splice(1..1, field.iter().copied());
        fs::write(&path, &bytes).unwrap();
        assert_eq!(
            admit_under(&f, Some(TEST_TEAM)),
            Err(Error::InvalidManifest)
        );
    }
    // Signed mode on an unsigned bundle: integrity, never a fallback to the
    // local mode (which would demand a host digest this manifest lacks).
    let mut f = Fixture::new();
    as_v2(&mut f);
    assert_eq!(admit_under(&f, Some(TEST_TEAM)), Err(Error::Integrity));
}

#[test]
fn signed_bundle_validation_rejects_unsigned_foreign_and_ad_hoc_code() {
    let mut f = Fixture::new();
    as_v2(&mut f);
    fs::write(f.root.join("vpnt.app/Contents/Info.plist"), INFO_PLIST).unwrap();
    let bundle = f.root.join("vpnt.app");
    // A real Mach-O signed by Apple: a foreign identity for the compiled rule.
    fs::copy("/bin/ls", &f.executable).unwrap();
    assert_eq!(
        super::signed::verify_bundle(&bundle, TEST_TEAM),
        Err(Error::Integrity)
    );
    // The same binary with its signature stripped is rejected too.
    codesign(&["--remove-signature", f.executable.to_str().unwrap()]);
    assert_eq!(
        super::signed::verify_bundle(&bundle, TEST_TEAM),
        Err(Error::Integrity)
    );
    // Required by the brief: a v2 admission whose bundle is only ad-hoc signed
    // is rejected, and the rejection arrives through the admission entry point.
    codesign(&[
        "--force",
        "--sign",
        "-",
        "--timestamp=none",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(
        super::signed::verify_bundle(&bundle, TEST_TEAM),
        Err(Error::Integrity)
    );
    assert_eq!(admit_under(&f, Some(TEST_TEAM)), Err(Error::Integrity));
    // The compiled TN3127 rule itself parses as an Apple requirement.
    assert!(super::signed::requirement_parses(TEST_TEAM));
}

#[test]
fn signed_self_binding_rejects_the_running_test_process() {
    // Negative proofs for the process binding: this process is the cargo test
    // harness, not a Developer ID .app of the compiled team, so both the path
    // mismatch (foreign executable) and the real running path must fail closed.
    let f = Fixture::new();
    assert_eq!(
        super::signed::verify_self(&f.executable, TEST_TEAM),
        Err(Error::Integrity)
    );
    let running = std::env::current_exe().unwrap();
    assert_eq!(
        super::signed::verify_self(&running, TEST_TEAM),
        Err(Error::Integrity)
    );
}

#[test]
fn the_enforced_requirement_pins_the_compiled_team_and_no_other() {
    // Without a Developer ID identity no native positive can run here, so the
    // proof reads back the requirement Security compiled from the policy text
    // and that both validity checks receive, and compares all of it: every
    // clause is a conjunction and the team is the exact last token.
    let expected = |team: &str| {
        format!(
            "identifier \"{}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = {team}",
            crate::identifiers::APP
        )
    };
    for team in [TEST_TEAM, "OTHERTEAM2"] {
        assert_eq!(
            super::signed::compiled_requirement(team).as_deref(),
            Some(expected(team).as_str())
        );
    }
}

#[test]
#[ignore = "needs a release-signed app in VPNT_TEST_SIGNED_APP and its team in VPNT_TEST_DEVELOPER_ID_TEAM"]
fn an_externally_signed_developer_id_app_proves_the_bundle_positive_when_supplied() {
    // Positive Developer ID proof needs the project's official signing
    // identity. Run with --ignored and both variables set; a missing variable
    // fails instead of passing without a check.
    let app = std::env::var("VPNT_TEST_SIGNED_APP").expect("VPNT_TEST_SIGNED_APP");
    let team = std::env::var("VPNT_TEST_DEVELOPER_ID_TEAM").expect("VPNT_TEST_DEVELOPER_ID_TEAM");
    assert!(
        super::signed::verify_bundle(Path::new(&app), &team).is_ok(),
        "an official Developer ID app must verify"
    );
}

#[test]
fn component_version_is_admitted_and_the_one_of_0_6_0_is_incompatible() {
    // The default fixture carries the component version and is admitted.
    let admitted = Fixture::new();
    assert!(admitted.admit().is_ok());
    assert_eq!(
        admitted.metadata.app_version,
        crate::identifiers::COMPONENT_VERSION
    );

    // The component.json of 0.6.0 carried the version of its app. It is refused
    // as incompatible, before any install is offered.
    let mut fixture = Fixture::new();
    fixture.metadata.app_version = "0.6.0".into();
    fixture.write();
    assert!(matches!(fixture.admit(), Err(Error::Incompatible)));
}
