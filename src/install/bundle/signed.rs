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

/// The rule for an app that arrived from the network: ours and notarized.
fn update_app_text(team: &str) -> String {
    format!("{} and notarized", requirement_text(team))
}

/// The rule for the disk image around it, whose identifier changes with every
/// release.
fn update_image_text(team: &str) -> String {
    format!("{} and notarized", team_text(team))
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

/// [`verify_bundle`] and notarized, for the app of an update.
pub(crate) fn verify_update_app(bundle: &Path, team: &str) -> Result<(), Error> {
    verify_static(bundle, true, &Requirement::compile(&update_app_text(team))?)
}

/// The same for the disk image that carries it.
pub(crate) fn verify_update_image(image: &Path, team: &str) -> Result<(), Error> {
    verify_static(
        image,
        false,
        &Requirement::compile(&update_image_text(team))?,
    )
}

fn verify_static(path: &Path, directory: bool, requirement: &Requirement) -> Result<(), Error> {
    let url = CFURL::from_path(path, directory).ok_or(Error::Integrity)?;
    let mut code: sys::SecStaticCodeRef = std::ptr::null_mut();
    if unsafe { sys::SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), 0, &mut code) } != 0
        || code.is_null()
    {
        return Err(Error::Integrity);
    }
    let status = unsafe { sys::SecStaticCodeCheckValidity(code, STRICT, requirement.0) };
    unsafe { CFRelease(code as *const c_void) };
    if status != 0 {
        return Err(Error::Integrity);
    }
    Ok(())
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
    let read = |text: String| read_back(&Requirement::compile(&text).ok()?);
    Some([read(update_app_text(team))?, read(update_image_text(team))?])
}

#[cfg(test)]
fn read_back(requirement: &Requirement) -> Option<String> {
    let mut text: CFStringRef = std::ptr::null();
    if unsafe { SecRequirementCopyString(requirement.0, 0, &mut text) } != 0 || text.is_null() {
        return None;
    }
    Some(unsafe { CFString::wrap_under_create_rule(text) }.to_string())
}
