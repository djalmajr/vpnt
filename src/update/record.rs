//! The saved choices about updates. They are a record of their own because an
//! older app refuses a field it does not know in `Preferences`.
use super::{Failed, Mode, Version};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Largest saved record, the same bound as the saved preferences.
pub(crate) const RECORD_LIMIT: usize = 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Only the stored form: `notify` or `off`. The effective mode `auto`
    /// is kept in [`AutoRecord`] and never written here, so an older app
    /// still reads this record.
    #[serde(
        serialize_with = "serialize_stored_mode",
        deserialize_with = "deserialize_stored_mode"
    )]
    pub mode: Mode,
    /// The highest version the user asked not to be told about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed: Option<Version>,
}

fn serialize_stored_mode<S: Serializer>(mode: &Mode, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(match mode {
        Mode::Auto | Mode::Notify => "notify",
        Mode::Off => "off",
    })
}

fn deserialize_stored_mode<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Mode, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "notify" => Ok(Mode::Notify),
        "off" => Ok(Mode::Off),
        _ => Err(de::Error::custom("not a stored mode")),
    }
}

impl Record {
    pub fn encode(&self) -> Result<String, Failed> {
        serde_json::to_string(self).map_err(|_| Failed)
    }

    /// `None` for anything but one bounded object of the closed shape.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > RECORD_LIMIT || bytes.trim_ascii_start().first() != Some(&b'{') {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }
}

/// The separate record of the `auto` mode, in its own key and file.
/// `tried` is the highest version an automatic attempt already made; it
/// only grows, and it never hides the notice.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRecord {
    pub on: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tried: Option<Version>,
}

impl AutoRecord {
    pub fn encode(&self) -> Result<String, Failed> {
        serde_json::to_string(self).map_err(|_| Failed)
    }

    /// `None` for anything but one bounded object of the closed shape.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > RECORD_LIMIT || bytes.trim_ascii_start().first() != Some(&b'{') {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?)
            .ok_or_else(|| de::Error::custom("not a version"))
    }
}

/// Where the record lives. A missing, unreadable or invalid one loads as
/// `None`, which means the defaults; the next `save` replaces it.
pub trait Store {
    fn load(&mut self) -> Option<Record>;
    fn save(&mut self, record: &Record) -> Result<(), Failed>;

    /// The separate `auto` record. Invalid, unreadable or absent reads as
    /// `on: false` with no `tried`.
    fn load_auto(&mut self) -> AutoRecord;

    /// Writes the separate `auto` record, with the same guarantees as
    /// [`Self::save`].
    fn save_auto(&mut self, auto: &AutoRecord) -> Result<(), Failed>;
}
