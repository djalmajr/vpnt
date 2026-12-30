//! App-scoped user defaults and login-item effects. Constructed only by the
//! non-demo desktop actor; no effect is applied when saved values are loaded.
use super::{
    hand_over::{Host as MainLoop, Passage},
    login_item,
};
use crate::{
    preferences::{Preferences, host::*},
    update::{self, Curl, HandOver, Record, Swap, Updates},
};
use objc2::rc::Retained;
use objc2_foundation::{NSBundle, NSString, NSUserDefaults};

const KEY: &str = "vpnt.native.preferences.v1";
const UPDATE_KEY: &str = "vpnt.native.update.v1";
const UPDATE_AUTO_KEY: &str = "vpnt.native.update.auto.v1";
const BUNDLE: &str = crate::identifiers::APP;
struct Native {
    defaults: Retained<NSUserDefaults>,
    login: Option<login_item::Adapter>,
}
/// The update record, in the same domain as the preferences.
struct UpdateStore {
    defaults: Retained<NSUserDefaults>,
    domain: String,
}
fn bundled() -> bool {
    NSBundle::mainBundle()
        .bundleIdentifier()
        .is_some_and(|value| value.to_string() == BUNDLE)
}
/// The update service of the installed app; an unbundled binary has none.
pub(super) fn updates(host: impl MainLoop + 'static) -> Option<Updates> {
    if !bundled() {
        return None;
    }
    let store = UpdateStore {
        defaults: NSUserDefaults::standardUserDefaults(),
        domain: BUNDLE.into(),
    };
    let updates = Updates::start(Box::new(store), Curl::default(), update::open_page).ok()?;
    Some(match update::Native::current(hand_over(host)) {
        Some(kit) => updates.with_installer(kit),
        None => updates,
    })
}
/// What opens the new app after an update. Without it the app announces a new
/// version and does not install it.
fn hand_over(host: impl MainLoop + 'static) -> Option<Box<dyn HandOver>> {
    Some(Box::new(Passage::current(host)?))
}
/// What the former version left for this one, once. An unbundled binary never
/// comes from an update.
pub(super) fn swap() -> Option<Swap> {
    if bundled() { update::take_swap() } else { None }
}
impl update::Store for UpdateStore {
    fn load(&mut self) -> Option<Record> {
        let value = self
            .defaults
            .persistentDomainForName(&NSString::from_str(&self.domain))?
            .objectForKey(&NSString::from_str(UPDATE_KEY))?
            .downcast::<NSString>()
            .ok()?;
        if value.length() > update::RECORD_LIMIT {
            return None;
        }
        Record::decode(value.to_string().as_bytes())
    }
    fn save(&mut self, record: &Record) -> Result<(), update::Failed> {
        let value = record.encode()?;
        // SAFETY: both arguments are owned Foundation strings. Only the fixed
        // update key is written.
        unsafe {
            self.defaults.setObject_forKey(
                Some(&NSString::from_str(&value)),
                &NSString::from_str(UPDATE_KEY),
            );
        }
        Ok(())
    }
    fn load_auto(&mut self) -> update::AutoRecord {
        let Some(value) = self
            .defaults
            .persistentDomainForName(&NSString::from_str(&self.domain))
            .and_then(|domain| domain.objectForKey(&NSString::from_str(UPDATE_AUTO_KEY)))
            .and_then(|value| value.downcast::<NSString>().ok())
        else {
            return update::AutoRecord::default();
        };
        if value.length() > update::RECORD_LIMIT {
            return update::AutoRecord::default();
        }
        update::AutoRecord::decode(value.to_string().as_bytes()).unwrap_or_default()
    }
    fn save_auto(&mut self, auto: &update::AutoRecord) -> Result<(), update::Failed> {
        let value = auto.encode()?;
        // SAFETY: both arguments are owned Foundation strings. Only the fixed
        // auto update key is written.
        unsafe {
            self.defaults.setObject_forKey(
                Some(&NSString::from_str(&value)),
                &NSString::from_str(UPDATE_AUTO_KEY),
            );
        }
        Ok(())
    }
}
pub(super) fn current_bundle() -> Result<Box<dyn Host>, Error> {
    if !bundled() {
        return Err(Error::StartupUnavailable);
    }
    Coordinator::restore(Native {
        defaults: NSUserDefaults::standardUserDefaults(),
        login: login_item::Adapter::current_bundle().ok(),
    })
    .map(|host| Box::new(host) as Box<dyn Host>)
}
fn status(value: login_item::Status) -> StartupStatus {
    match value {
        login_item::Status::Enabled => StartupStatus::Enabled,
        login_item::Status::RequiresApproval => StartupStatus::RequiresApproval,
        login_item::Status::NotRegistered | login_item::Status::NotFound => StartupStatus::Disabled,
    }
}
impl Backend for Native {
    fn load(&mut self) -> Result<Option<Preferences>, Error> {
        // Read the persistent app domain directly: standardUserDefaults search
        // fallbacks (arguments/global/registration) cannot supply opt-in flags.
        let Some(domain) = self
            .defaults
            .persistentDomainForName(&NSString::from_str(BUNDLE))
        else {
            return Ok(None);
        };
        let Some(value) = domain.objectForKey(&NSString::from_str(KEY)) else {
            return Ok(None);
        };
        let value = value.downcast::<NSString>().map_err(|_| Error::Storage)?;
        if value.length() > 1024 {
            return Err(Error::Storage);
        }
        decode(&value.to_string()).map(Some)
    }
    fn save(&mut self, preferences: Preferences) -> Result<(), Error> {
        let value = serde_json::to_string(&preferences).map_err(|_| Error::Storage)?;
        // SAFETY: both arguments are owned Foundation strings. Only the fixed
        // app preference key is written; this contains no profile or secret.
        unsafe {
            self.defaults
                .setObject_forKey(Some(&NSString::from_str(&value)), &NSString::from_str(KEY));
        }
        Ok(())
    }
    fn startup_status(&mut self) -> StartupStatus {
        self.login
            .as_ref()
            .and_then(|login| login.status().ok())
            .map(status)
            .unwrap_or(StartupStatus::Unavailable)
    }
    fn set_startup(&mut self, enabled: bool) -> Result<StartupStatus, StartupFailure> {
        let Some(login) = &self.login else {
            return Err(StartupFailure { observed: None });
        };
        login.set_enabled(enabled).map(status).map_err(|error| {
            let observed = match error {
                login_item::Error::Failed { observed } => observed.map(status),
                login_item::Error::Unavailable => None,
            };
            StartupFailure { observed }
        })
    }
}
fn decode(value: &str) -> Result<Preferences, Error> {
    if value.len() > 1024 {
        return Err(Error::Storage);
    }
    let value: serde_json::Value = serde_json::from_str(value).map_err(|_| Error::Storage)?;
    if !value.is_object() {
        return Err(Error::Storage);
    }
    serde_json::from_value(value).map_err(|_| Error::Storage)
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_unbundled_binary_cannot_open_app_defaults_or_login_item_effects() {
        assert!(super::current_bundle().is_err());
    }
    /// A preferences file of its own under the temporary directory.
    struct Domain(std::path::PathBuf);
    impl Domain {
        fn new(label: &str) -> Self {
            let name = format!("vpnt-update-{label}-{}", std::process::id());
            Self(std::env::temp_dir().join(name))
        }
        fn store(&self) -> super::UpdateStore {
            use objc2::AllocAnyThread;
            let domain = self.0.to_str().unwrap().to_owned();
            let name = super::NSString::from_str(&domain);
            super::UpdateStore {
                defaults: super::NSUserDefaults::initWithSuiteName(
                    super::NSUserDefaults::alloc(),
                    Some(&name),
                )
                .unwrap(),
                domain,
            }
        }
        fn put(&self, key: &str, value: &str) {
            // SAFETY: both arguments are owned Foundation strings.
            unsafe {
                self.store().defaults.setObject_forKey(
                    Some(&super::NSString::from_str(value)),
                    &super::NSString::from_str(key),
                );
            }
        }
        fn text(&self, key: &str) -> Option<String> {
            let key = super::NSString::from_str(key);
            let value = self.store().defaults.stringForKey(&key)?;
            Some(value.to_string())
        }
    }
    impl Drop for Domain {
        fn drop(&mut self) {
            let name = super::NSString::from_str(self.0.to_str().unwrap());
            self.store().defaults.removePersistentDomainForName(&name);
            let _ = std::fs::remove_file(self.0.with_extension("plist"));
        }
    }
    #[test]
    fn the_update_record_round_trips_beside_untouched_preferences() {
        use crate::update::{Mode, Record, Store, Version};
        let domain = Domain::new("round-trip");
        let preferences = r#"{"interval":30,"notify":false,"reconnect":true,"startup":false}"#;
        domain.put("vpnt.native.preferences.v1", preferences);
        assert_eq!(domain.store().load(), None);
        for mode in [Mode::Notify, Mode::Off] {
            for snoozed in [None, Version::parse("0.10.2")] {
                let record = Record { mode, snoozed };
                domain.store().save(&record).unwrap();
                assert_eq!(domain.store().load(), Some(record));
            }
        }
        assert_eq!(
            domain.text("vpnt.native.update.v1").unwrap(),
            r#"{"mode":"off","snoozed":"0.10.2"}"#
        );
        assert_eq!(
            domain.text("vpnt.native.preferences.v1").unwrap(),
            preferences
        );
    }
    #[test]
    fn the_auto_record_round_trips_beside_the_update_record() {
        use crate::update::{AutoRecord, Store, Version};
        let domain = Domain::new("auto-round-trip");
        assert_eq!(domain.store().load_auto(), AutoRecord::default());
        for auto in [
            AutoRecord {
                on: true,
                tried: Some(Version::parse("0.8.1").unwrap()),
            },
            AutoRecord {
                on: false,
                tried: None,
            },
            AutoRecord {
                on: true,
                tried: None,
            },
        ] {
            domain.store().save_auto(&auto).unwrap();
            assert_eq!(domain.store().load_auto(), auto);
        }
        assert_eq!(
            domain.text("vpnt.native.update.auto.v1").unwrap(),
            r#"{"on":true}"#
        );
        // The stored update record never holds `auto`.
        let _ = domain.store().save_auto(&AutoRecord {
            on: true,
            tried: None,
        });
        let text = domain.text("vpnt.native.update.v1");
        assert!(text.is_none() || !text.unwrap().contains("auto"));
    }
    #[test]
    fn an_invalid_auto_record_loads_as_off_with_no_tried() {
        use crate::update::{AutoRecord, Store, Version};
        let domain = Domain::new("auto-invalid");
        let long = format!(r#"{{"on":true}}{}"#, " ".repeat(1014));
        assert_eq!(long.len(), 1025);
        for invalid in [
            "",
            "{}",
            r#"{"on":true,"tried":"0.8.1","extra":1}"#,
            r#"{"on":"yes"}"#,
            r#"{"on":true,"tried":5}"#,
            r#"{"on":true,"tried":[1]}"#,
            r#"["on"]"#,
            r#"{"on":true} {}"#,
            &long,
        ] {
            domain.put("vpnt.native.update.auto.v1", invalid);
            assert_eq!(
                domain.store().load_auto(),
                AutoRecord::default(),
                "{invalid}"
            );
        }
        let valid = r#"{"on":true,"tried":"0.8.1"}"#;
        let padded = format!("{valid}{}", " ".repeat(1024 - valid.len()));
        domain.put("vpnt.native.update.auto.v1", &padded);
        assert_eq!(
            domain.store().load_auto(),
            AutoRecord {
                on: true,
                tried: Some(Version::parse("0.8.1").unwrap()),
            }
        );
    }
    #[test]
    fn an_invalid_update_record_loads_as_none_and_is_replaced() {
        use crate::update::{Record, Store};
        let domain = Domain::new("invalid");
        let long = format!(r#"{{"mode":"off"}}{}"#, " ".repeat(1011));
        assert_eq!(long.len(), 1025);
        for invalid in ["", "{}", r#"{"mode":"auto"}"#, &long] {
            domain.put("vpnt.native.update.v1", invalid);
            assert_eq!(domain.store().load(), None);
        }
        domain.put("vpnt.native.update.v1", &long[..1024]);
        assert!(domain.store().load().is_some());
        domain.store().save(&Record::default()).unwrap();
        assert_eq!(domain.store().load(), Some(Record::default()));
    }
    #[test]
    fn an_unbundled_binary_has_no_update_service() {
        assert!(super::updates(crate::desktop::hand_over::NoHost).is_none());
    }
    #[test]
    fn this_app_has_a_way_to_open_the_new_one() {
        // Only the place and the team are still missing here: see
        // `update::Native::current`.
        assert!(super::hand_over(crate::desktop::hand_over::NoHost).is_some());
    }
    #[test]
    fn saved_preferences_use_the_closed_object_schema_and_bounded_decoder() {
        let valid = r#"{"interval":30,"notify":false,"reconnect":true,"startup":false}"#;
        assert_eq!(super::decode(valid).unwrap().interval.seconds(), 30);
        for invalid in [
            "[30,false,true,false]",
            "{}",
            r#"{"interval":45,"notify":false,"reconnect":true,"startup":false}"#,
            r#"{"interval":30,"notify":false,"reconnect":true,"startup":false,"path":"foreign"}"#,
        ] {
            assert!(super::decode(invalid).is_err());
        }
        assert!(super::decode(&" ".repeat(1025)).is_err());
    }
}
