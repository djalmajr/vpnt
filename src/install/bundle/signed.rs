//! Native Developer ID admission of the running .app (signed distribution).
//!
//! The Team ID arrives only as the constant compiled by `build.rs` from
//! `VPNT_MACOS_DEVELOPER_ID_TEAM`; the manifest, the runtime environment and
//! CLI flags never select this policy. Per TN3127 a distribution signature
//! must chain to the Apple root through a Developer ID CA (certificate 1
//! extension 1.2.840.113635.100.6.2.6) to a Developer ID Application leaf
//! (leaf extension 1.2.840.113635.100.6.1.13), carry the compiled Team ID as
//! the leaf subject OU and pin the fixed application identifier. Ad-hoc
//! signatures have no chain, foreign identities fail the leaf rules and v1
//! signatures cannot pass the strict bundle validation, so all three are
//! rejected here. Every failure maps to `Error::Integrity` and none of them
//! falls back to the local mode.
use super::Error;
use crate::identifiers;
use core_foundation::{
    base::{CFRelease, CFTypeID, CFTypeRef, OSStatus, TCFType},
    dictionary::CFDictionaryRef,
    string::{CFString, CFStringRef},
    url::{CFURL, CFURLRef},
};
use security_framework_sys::code_signing as sys;
use std::{ffi::c_void, fs, path::Path};

/// TN3127 Developer ID CA certificate extension (intermediate).
const DEVELOPER_ID_CA_OID: &str = "1.2.840.113635.100.6.2.6";
/// TN3127 Developer ID Application leaf certificate extension.
const DEVELOPER_ID_LEAF_OID: &str = "1.2.840.113635.100.6.1.13";

/// All bundle resources and every architecture are validated, nested code is
/// followed, bundle validation is strict (which rejects v1 signatures whose
/// resources are not sealed in the v2 envelope) and certificate revocation is
/// enforced. No flag here can be traded for a cheaper check.
const STRICT: sys::SecCSFlags = sys::kSecCSCheckAllArchitectures
    | sys::kSecCSCheckNestedCode
    | sys::kSecCSStrictValidate
    | sys::kSecCSEnforceRevocationChecks;

// The declared security-framework/security-framework-sys crates do not bind
// these Security/CoreFoundation symbols; they live in the already-linked
// frameworks, so the slice declares the closed set it calls (with the CF
// pointer types core-foundation re-exports) instead of adding a dependency.
unsafe extern "C" {
    fn SecCodeCopyStaticCode(
        code: sys::SecCodeRef,
        flags: sys::SecCSFlags,
        static_code: *mut sys::SecStaticCodeRef,
    ) -> OSStatus;
    fn SecCodeCopySigningInformation(
        code: sys::SecStaticCodeRef,
        flags: sys::SecCSFlags,
        information: *mut CFDictionaryRef,
    ) -> OSStatus;
    fn CFDictionaryGetValue(dictionary: CFDictionaryRef, key: CFTypeRef) -> *const c_void;
    fn CFGetTypeID(value: CFTypeRef) -> CFTypeID;
    fn CFURLGetTypeID() -> CFTypeID;
    static kSecCodeInfoMainExecutable: CFStringRef;
}

/// SecCode.h kSecCSSigningInformation.
const SIGNING_INFORMATION: sys::SecCSFlags = 1 << 1;

/// Any code of the team, whatever its identifier.
fn team_text(team: &str) -> String {
    format!(
        "anchor apple generic and certificate 1[field.{DEVELOPER_ID_CA_OID}] /* exists */ and certificate leaf[field.{DEVELOPER_ID_LEAF_OID}] /* exists */ and certificate leaf[subject.OU] = \"{team}\""
    )
}

fn requirement_text(team: &str) -> String {
    format!(
        "identifier \"{}\" and {}",
        identifiers::APP,
        team_text(team)
    )
}

/// What an update brings from the network.
#[derive(Clone, Copy)]
pub(crate) enum Update {
    App,
    /// The disk image around the app. Its identifier changes with every release.
    Image,
}

/// The one rule of each kind: ours and notarized.
fn update_requirement(kind: Update, team: &str) -> Result<Requirement, Error> {
    let ours = match kind {
        Update::App => requirement_text(team),
        Update::Image => team_text(team),
    };
    Requirement::compile(&format!("{ours} and notarized"))
}

pub(super) struct Requirement(sys::SecRequirementRef);

impl Requirement {
    fn parse(team: &str) -> Result<Self, Error> {
        Self::compile(&requirement_text(team))
    }

    fn compile(text: &str) -> Result<Self, Error> {
        let text = CFString::new(text);
        let mut requirement: sys::SecRequirementRef = std::ptr::null_mut();
        let status = unsafe {
            sys::SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut requirement)
        };
        if status != 0 || requirement.is_null() {
            return Err(Error::Integrity);
        }
        Ok(Self(requirement))
    }
}

impl Drop for Requirement {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0 as *const c_void) };
    }
}

/// Strict static validation of the whole .app (resources, architectures,
/// nested code, revocation) against the compiled Developer ID rule.
pub(super) fn verify_bundle(bundle: &Path, team: &str) -> Result<(), Error> {
    verify_static(bundle, true, &Requirement::parse(team)?)
}

/// The strict validation of [`verify_bundle`] with the rule of an update.
pub(crate) fn verify_update(kind: Update, path: &Path, team: &str) -> Result<(), Error> {
    let directory = matches!(kind, Update::App);
    verify_static(path, directory, &update_requirement(kind, team)?)
}

fn verify_static(path: &Path, directory: bool, requirement: &Requirement) -> Result<(), Error> {
    let url = CFURL::from_path(path, directory).ok_or(Error::Integrity)?;
    let mut code: sys::SecStaticCodeRef = std::ptr::null_mut();
    if unsafe { sys::SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), 0, &mut code) } != 0
        || code.is_null()
    {
        return Err(Error::Integrity);
    }
    let status = check_validity(code, STRICT, requirement);
    unsafe { CFRelease(code as *const c_void) };
    if status != 0 {
        return Err(Error::Integrity);
    }
    Ok(())
}

fn check_validity(
    code: sys::SecStaticCodeRef,
    flags: sys::SecCSFlags,
    requirement: &Requirement,
) -> OSStatus {
    #[cfg(test)]
    tests::PASSED.set(Some((flags, read_back(requirement))));
    unsafe { sys::SecStaticCodeCheckValidity(code, flags, requirement.0) }
}

/// The rule that the last check of this thread gave to the system.
#[cfg(test)]
pub(crate) fn last_rule() -> Option<String> {
    tests::PASSED.take()?.1
}

/// Binds the validated policy to the process that is running: the guest code
/// of this very process must expose the admitted executable as its main
/// executable (SecCodeCopyPath on a hosted app reports the .app root, so the
/// exact executable comes from the static code's signing information) and the
/// running code must itself satisfy the compiled Developer ID rule. A
/// spurious `current_exe` or a swapped binary after launch can therefore not
/// carry a signed admission.
pub(super) fn verify_self(executable: &Path, team: &str) -> Result<(), Error> {
    let requirement = Requirement::parse(team)?;
    let mut code: sys::SecCodeRef = std::ptr::null_mut();
    if unsafe { sys::SecCodeCopySelf(0, &mut code) } != 0 || code.is_null() {
        return Err(Error::Integrity);
    }
    let result = (|| {
        let mut static_code: sys::SecStaticCodeRef = std::ptr::null_mut();
        if unsafe { SecCodeCopyStaticCode(code, 0, &mut static_code) } != 0 || static_code.is_null()
        {
            return Err(Error::Integrity);
        }
        let running = (|| {
            let mut information: CFDictionaryRef = std::ptr::null();
            if unsafe {
                SecCodeCopySigningInformation(static_code, SIGNING_INFORMATION, &mut information)
            } != 0
                || information.is_null()
            {
                return None;
            }
            let running = (|| {
                let url = unsafe {
                    CFDictionaryGetValue(information, kSecCodeInfoMainExecutable as CFTypeRef)
                };
                if url.is_null() || unsafe { CFGetTypeID(url) } != unsafe { CFURLGetTypeID() } {
                    return None;
                }
                unsafe { CFURL::wrap_under_get_rule(url as CFURLRef) }.to_path()
            })();
            unsafe { CFRelease(information as *const c_void) };
            running
        })();
        unsafe { CFRelease(static_code as *const c_void) };
        if fs::canonicalize(running.ok_or(Error::Integrity)?)
            .ok()
            .as_deref()
            != fs::canonicalize(executable).ok().as_deref()
        {
            return Err(Error::Integrity);
        }
        if unsafe { sys::SecCodeCheckValidity(code, 0, requirement.0) } != 0 {
            return Err(Error::Integrity);
        }
        Ok(())
    })();
    unsafe { CFRelease(code as *const c_void) };
    result
}

/// Full signed-policy check used on admission and on every revalidate (the
/// consumer revalidates right before opening the Installer).
pub(super) fn verify(bundle: &Path, executable: &Path, team: &str) -> Result<(), Error> {
    verify_bundle(bundle, team)?;
    verify_self(executable, team)
}

#[cfg(test)]
pub(super) fn requirement_parses(team: &str) -> bool {
    Requirement::parse(team).is_ok()
}

#[cfg(test)]
unsafe extern "C" {
    fn SecRequirementCopyString(
        requirement: sys::SecRequirementRef,
        flags: sys::SecCSFlags,
        text: *mut CFStringRef,
    ) -> OSStatus;
}

/// The text Security reads back from the compiled requirement that
/// `verify_bundle` and `verify_self` pass to the validity checks, so a test can
/// prove which Team ID the policy actually enforces.
#[cfg(test)]
pub(super) fn compiled_requirement(team: &str) -> Option<String> {
    read_back(&Requirement::parse(team).ok()?)
}

/// The same for the two rules of an update: the app, then the image.
#[cfg(test)]
pub(crate) fn compiled_update_requirements(team: &str) -> Option<[String; 2]> {
    let read = |kind| read_back(&update_requirement(kind, team).ok()?);
    Some([read(Update::App)?, read(Update::Image)?])
}

#[cfg(test)]
fn read_back(requirement: &Requirement) -> Option<String> {
    let mut text: CFStringRef = std::ptr::null();
    if unsafe { SecRequirementCopyString(requirement.0, 0, &mut text) } != 0 || text.is_null() {
        return None;
    }
    Some(unsafe { CFString::wrap_under_create_rule(text) }.to_string())
}

/// What each verification really hands to the system.
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Passed = Option<(sys::SecCSFlags, Option<String>)>;

    thread_local! {
        /// The flags and the rule of the last check in this thread.
        pub(super) static PASSED: RefCell<Passed> = const { RefCell::new(None) };
    }

    /// Every architecture, nested code, strict and revocation, by the numbers
    /// of `SecStaticCode.h` and `CSCommon.h`.
    const ALL_CHECKS: u32 = 1 | 1 << 3 | 1 << 4 | 1 << 30;
    const TEAM: &str = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = TESTTEAM01";

    /// Refuses this very program, which has no Developer ID.
    fn passed(verify: impl Fn(&Path, &str) -> Result<(), Error>) -> (u32, String) {
        let program = std::env::current_exe().unwrap();
        assert!(verify(&program, "TESTTEAM01").is_err());
        let (flags, rule) = PASSED.take().expect("the system was asked");
        (flags, rule.unwrap())
    }

    #[test]
    fn the_app_of_an_update_gets_every_check_and_its_whole_rule() {
        let (flags, rule) = passed(|path, team| verify_update(Update::App, path, team));
        assert_eq!(flags, ALL_CHECKS);
        let identifier = identifiers::APP;
        assert_eq!(
            rule,
            format!("identifier \"{identifier}\" and {TEAM} and notarized")
        );
    }

    #[test]
    fn the_image_of_an_update_gets_every_check_and_its_whole_rule() {
        let (flags, rule) = passed(|path, team| verify_update(Update::Image, path, team));
        assert_eq!(flags, ALL_CHECKS);
        assert_eq!(rule, format!("{TEAM} and notarized"));
    }

    #[test]
    fn the_rule_of_the_component_keeps_every_check_and_needs_no_notarization() {
        let (flags, rule) = passed(verify_bundle);
        assert_eq!(flags, ALL_CHECKS);
        let identifier = identifiers::APP;
        assert_eq!(rule, format!("identifier \"{identifier}\" and {TEAM}"));
    }
}
