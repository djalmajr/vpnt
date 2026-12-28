//! Immutable build identity. Python and build.rs read native/identifier-channels.conf.
pub const CHANNEL: &str = env!("VPNT_CHANNEL");
pub const BASE: &str = env!("VPNT_BASE");
pub const APP: &str = env!("VPNT_APP_ID");
pub const CREDENTIALS: &str = env!("VPNT_CREDENTIALS_ID");
pub const RUNTIME: &str = env!("VPNT_RUNTIME_ID");
pub const COMPONENT: &str = env!("VPNT_COMPONENT_ID");
pub const POLICY_PREFIX: &str = env!("VPNT_POLICY_PREFIX");
pub const POLICY_ALIAS: &str = env!("VPNT_POLICY_ALIAS");
/// The component's own version, from `native/component-version` via
/// `build.rs`. It is independent of the app version (`CARGO_PKG_VERSION`):
/// a new app with the same component version needs no new installation.
pub const COMPONENT_VERSION: &str = env!("VPNT_COMPONENT_VERSION");

/// The rule of `build.rs`, compiled here because Cargo runs no test of a build
/// script.
#[cfg(test)]
#[path = "../native/component_version.rs"]
mod component_version;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiled_identity_and_consumers_follow_the_selected_channel() {
        let expected = match CHANNEL {
            "dev" => "dev.djalmajr.vpnt-dev",
            "prd" => "dev.djalmajr.vpnt",
            _ => panic!("unknown build channel"),
        };
        assert_eq!(BASE, expected);
        for id in [APP, CREDENTIALS, RUNTIME, COMPONENT] {
            assert!(id.starts_with(&format!("{BASE}.")));
        }
        for path in [
            crate::helper::paths::HELPER,
            crate::helper::paths::ASKPASS,
            crate::helper::paths::INSTALLER,
            crate::helper::paths::STAGING,
            crate::helper::paths::PINENTRY,
            crate::helper::paths::PPP_SUPERVISOR,
            env!("VPNT_RUNTIME_PATH"),
        ] {
            assert!(path.starts_with(&format!("/Library/PrivilegedHelperTools/{BASE}.")));
        }
        assert_eq!(POLICY_PREFIX, BASE.replace(['.', '-'], "_"));
        assert_eq!(POLICY_ALIAS, POLICY_PREFIX.to_uppercase());
        assert_eq!(
            crate::helper::paths::runtime_directory(),
            std::path::Path::new(env!("VPNT_RUNTIME_PATH")).join(COMPONENT_VERSION)
        );
    }

    #[test]
    fn component_version_accepts_three_numbers_with_an_optional_final_newline() {
        for (raw, version) in [
            ("1.0.0", "1.0.0"),
            ("1.0.0\n", "1.0.0"),
            ("0.0.0", "0.0.0"),
            ("10.20.30\n", "10.20.30"),
        ] {
            assert_eq!(component_version::parse(raw).as_deref(), Ok(version));
        }
    }

    #[test]
    fn component_version_refuses_malformed_content_with_its_reason() {
        const PARTS: &str = "the version must have exactly three dot-separated numbers";
        const LINES: &str = "the file must have exactly one line";
        for (raw, reason) in [
            ("", "the file is empty"),
            ("\n", "the file has an empty line"),
            ("1.0\n", PARTS),
            ("1.0.0.0\n", PARTS),
            ("01.0.0\n", "\"01\" has a leading zero"),
            ("1.00.0\n", "\"00\" has a leading zero"),
            ("1.0.0-rc\n", "\"0-rc\" is not a number"),
            ("1.0.0-rc.1\n", PARTS),
            ("1.0.0\n2.0.0\n", LINES),
            ("1.0.0\n\n", LINES),
            ("1.0.0\r\n", LINES),
            (" 1.0.0\n", "\" 1\" is not a number"),
            ("1.0.0 \n", "\"0 \" is not a number"),
            ("1..0\n", "\"\" is not a number"),
        ] {
            assert_eq!(
                component_version::parse(raw),
                Err(reason.to_owned()),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn component_version_comes_from_the_single_source_file() {
        let file = include_str!("../native/component-version");
        assert_eq!(COMPONENT_VERSION, file.strip_suffix('\n').unwrap_or(file));
        assert_ne!(
            COMPONENT_VERSION,
            env!("CARGO_PKG_VERSION"),
            "with equal numbers, no test sees one used in place of the other"
        );
        let parts: Vec<&str> = COMPONENT_VERSION.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        }));
    }
}
