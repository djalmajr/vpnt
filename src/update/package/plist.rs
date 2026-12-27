//! Property lists, read by the system. A value of another type is an absent one.
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    data::CFData,
    dictionary::CFDictionary,
    propertylist::{create_with_data, kCFPropertyListImmutable},
    string::CFString,
};
use std::ffi::c_void;

pub(super) struct Dictionary(CFDictionary);

impl Dictionary {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let data = CFData::from_buffer(bytes);
        let (list, _) = create_with_data(data, kCFPropertyListImmutable).ok()?;
        // SAFETY: the call above gave a new object that is not null.
        Self::new(&unsafe { CFType::wrap_under_create_rule(list) })
    }

    fn new(value: &CFType) -> Option<Self> {
        value.downcast::<CFDictionary>().map(Self)
    }

    fn value(&self, key: &str) -> Option<CFType> {
        let key = CFString::new(key);
        self.0.find(key.as_CFTypeRef()).map(|value| object(*value))
    }

    pub fn text(&self, key: &str) -> Option<String> {
        Some(self.value(key)?.downcast::<CFString>()?.to_string())
    }

    /// The dictionaries of an array.
    pub fn list(&self, key: &str) -> Vec<Self> {
        let Some(array) = self
            .value(key)
            .and_then(|value| value.downcast::<CFArray>())
        else {
            return Vec::new();
        };
        array
            .iter()
            .filter_map(|value| Self::new(&object(*value)))
            .collect()
    }
}

fn object(value: *const c_void) -> CFType {
    // SAFETY: the containers of a property list hold only live objects.
    unsafe { CFType::wrap_under_get_rule(value) }
}
