//! The saved choices about updates. They are a record of their own because an
//! older app refuses a field it does not know in `Preferences`.
use super::{Failed, Mode, Version};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Largest saved record, the same bound as the saved preferences.
pub(crate) const RECORD_LIMIT: usize = 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub mode: Mode,
    /// The highest version the user asked not to be told about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snoozed: Option<Version>,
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
}
