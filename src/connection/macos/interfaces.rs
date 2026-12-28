use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Interface {
    pub name: String,
    pub index: u32,
    pub flags: u32,
    pub addresses: BTreeSet<IpAddr>,
}
impl Interface {
    pub fn usable_ppp(&self) -> bool {
        self.index != 0
            && self.flags & libc::IFF_UP as u32 != 0
            && self.flags & libc::IFF_POINTOPOINT as u32 != 0
            && self.flags & libc::IFF_LOOPBACK as u32 == 0
    }

    /// A foreign interface that carries a VIP is tolerated only when it is an
    /// active point-to-point tunnel: UP, POINTOPOINT and not loopback. The
    /// caller still decides whether the interface is foreign (a different
    /// name from the owned target).
    pub fn tolerated_foreign(&self) -> bool {
        self.flags & libc::IFF_UP as u32 != 0
            && self.flags & libc::IFF_POINTOPOINT as u32 != 0
            && self.flags & libc::IFF_LOOPBACK as u32 == 0
    }
}

/// Snapshot before spawning a client. Production never creates interfaces here.
#[derive(Clone, Debug, Default)]
pub struct Interfaces {
    pub(super) entries: BTreeMap<String, Interface>,
}
impl Interfaces {
    pub(crate) fn index(&self, name: &str) -> Option<u32> {
        self.entries.get(name).map(|interface| interface.index)
    }

    pub fn read() -> io::Result<Self> {
        Self::read_resolving(|name| {
            let Ok(c_name) = CString::new(name) else {
                return 0;
            };
            // SAFETY: the freshly built C string remains live with the call.
            unsafe { libc::if_nametoindex(c_name.as_ptr()) }
        })
    }

    fn read_resolving(resolve: impl FnMut(&str) -> u32) -> io::Result<Self> {
        let mut list = ptr::null_mut();
        // SAFETY: getifaddrs initializes a linked list owned until freeifaddrs.
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return Err(io::Error::last_os_error());
        }
        struct List(*mut libc::ifaddrs);
        impl Drop for List {
            fn drop(&mut self) {
                // SAFETY: this owner frees the list returned by getifaddrs once.
                unsafe { libc::freeifaddrs(self.0) }
            }
        }
        let owned = List(list);
        let mut current = owned.0;
        let mut raw = Vec::new();
        let mut count = 0;
        while !current.is_null() {
            count += 1;
            if count > 16_384 {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            // SAFETY: current is an entry of the live getifaddrs list.
            let entry = unsafe { &*current };
            if entry.ifa_name.is_null() {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            // SAFETY: getifaddrs supplies a NUL-terminated interface name.
            let name = unsafe { CStr::from_ptr(entry.ifa_name) };
            let text = name
                .to_str()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            if text.is_empty() || text.len() >= libc::IFNAMSIZ {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            // SAFETY: this entry and its native sockaddr belong to the live list.
            let link_index = unsafe { link_index(entry.ifa_addr) };
            // SAFETY: this entry and its native sockaddr belong to the live list.
            let address = unsafe { address(entry.ifa_addr) };
            raw.push(RawEntry {
                name: text.into(),
                flags: entry.ifa_flags,
                link_index,
                address,
            });
            current = entry.ifa_next;
        }
        Self::build(raw, resolve)
    }

    fn build(entries: Vec<RawEntry>, mut resolve: impl FnMut(&str) -> u32) -> io::Result<Self> {
        // The AF_LINK entry may come after the addresses, so collect the
        // indexes first. Two different indexes for one name are invalid.
        let mut links: BTreeMap<String, u32> = BTreeMap::new();
        for entry in &entries {
            if let Some(index) = entry.link_index {
                match links.get(&entry.name) {
                    Some(known) if *known != index => {
                        return Err(io::Error::from(io::ErrorKind::InvalidData));
                    }
                    Some(_) => {}
                    None => {
                        links.insert(entry.name.clone(), index);
                    }
                }
            }
        }
        let mut result = Self::default();
        for entry in entries {
            // One fallback per name, however many addresses carry it: each one
            // is three system calls, and a VPN is checked every second.
            let index = match result.entries.get(&entry.name) {
                Some(known) => known.index,
                None => match links.get(&entry.name) {
                    Some(index) => *index,
                    None => {
                        let resolved = resolve(&entry.name);
                        if resolved == 0 {
                            return Err(io::Error::from(io::ErrorKind::NotFound));
                        }
                        resolved
                    }
                },
            };
            let interface = result
                .entries
                .entry(entry.name.clone())
                .or_insert_with(|| Interface {
                    name: entry.name.clone(),
                    index,
                    flags: entry.flags,
                    addresses: BTreeSet::new(),
                });
            if interface.flags != entry.flags {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            if let Some(address) = entry.address {
                interface.addresses.insert(address);
            }
        }
        Ok(result)
    }
    pub(super) fn previously_up(&self, interface: &Interface) -> bool {
        self.entries.values().any(|before| {
            (before.name == interface.name || before.index == interface.index)
                && before.flags & libc::IFF_UP as u32 != 0
        })
    }
}

/// One entry of the native list, already parsed. The order is not kept
/// beyond the entries themselves: the AF_LINK entry may come after the
/// addresses of the same name.
struct RawEntry {
    name: String,
    flags: u32,
    link_index: Option<u32>,
    address: Option<IpAddr>,
}

/// The index of a usable AF_LINK entry. A null address, a declared length
/// shorter than the struct, or index 0 leaves the caller to fall back.
pub(super) unsafe fn link_index(value: *const libc::sockaddr) -> Option<u32> {
    if value.is_null() {
        return None;
    }
    // SAFETY: caller supplies a native sockaddr with a valid header.
    let header = unsafe { &*value };
    if header.sa_family as i32 != libc::AF_LINK
        || (header.sa_len as usize) < std::mem::size_of::<libc::sockaddr_dl>()
    {
        return None;
    }
    // SAFETY: header family and length describe sockaddr_dl.
    let link = unsafe { &*value.cast::<libc::sockaddr_dl>() };
    (link.sdl_index != 0).then_some(link.sdl_index as u32)
}

/// The caller must supply a native sockaddr of its declared size/family.
pub(super) unsafe fn address(value: *const libc::sockaddr) -> Option<IpAddr> {
    if value.is_null() {
        return None;
    }
    // SAFETY: caller supplies a native sockaddr with a valid header.
    let header = unsafe { &*value };
    match header.sa_family as i32 {
        libc::AF_INET if header.sa_len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: header family and length describe sockaddr_in.
            let address = unsafe { &*value.cast::<libc::sockaddr_in>() };
            Some(IpAddr::V4(Ipv4Addr::from(
                address.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 if header.sa_len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: header family and length describe sockaddr_in6.
            let address = unsafe { &*value.cast::<libc::sockaddr_in6>() };
            let mut bytes = address.sin6_addr.s6_addr;
            // Darwin may embed a scope zone in a link-local KAME address.
            if bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 && address.sin6_scope_id != 0 {
                bytes[2] = 0;
                bytes[3] = 0;
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(name: &str, flags: u32, link_index: Option<u32>, address: Option<IpAddr>) -> RawEntry {
        RawEntry {
            name: name.into(),
            flags,
            link_index,
            address,
        }
    }

    #[test]
    fn read_uses_link_entries_and_never_resolves_when_every_name_has_one() {
        let mut asked: Vec<String> = Vec::new();
        let interfaces = Interfaces::read_resolving(|name| {
            asked.push(name.to_owned());
            let c_name = CString::new(name).unwrap();
            // SAFETY: a freshly built NUL-terminated name.
            unsafe { libc::if_nametoindex(c_name.as_ptr()) }
        })
        .unwrap();
        assert!(!interfaces.entries.is_empty());
        assert_eq!(asked, Vec::<String>::new(), "no name may need a fallback");
        for (name, interface) in &interfaces.entries {
            let c_name = CString::new(name.as_str()).unwrap();
            // SAFETY: a freshly built NUL-terminated name.
            let expected = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            assert_ne!(expected, 0);
            assert_eq!(interface.index, expected, "index for {name}");
        }
    }

    #[test]
    fn link_entry_after_addresses_is_used_without_resolving() {
        let mut asked: Vec<String> = Vec::new();
        let interfaces = Interfaces::build(
            vec![
                raw(
                    "en0",
                    libc::IFF_UP as u32,
                    None,
                    Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                ),
                raw("en0", libc::IFF_UP as u32, Some(7), None),
                raw("lo0", libc::IFF_LOOPBACK as u32, Some(1), None),
            ],
            |name| {
                asked.push(name.to_owned());
                99
            },
        )
        .unwrap();
        assert_eq!(asked, Vec::<String>::new());
        assert_eq!(interfaces.entries["en0"].index, 7);
        assert_eq!(interfaces.entries["en0"].addresses.len(), 1);
        assert_eq!(interfaces.entries["lo0"].index, 1);
    }

    #[test]
    fn each_name_keeps_its_own_link_index() {
        let interfaces = Interfaces::build(
            vec![
                raw("lo0", libc::IFF_UP as u32, Some(1), None),
                raw("en0", libc::IFF_UP as u32, Some(2), None),
            ],
            |_| 99,
        )
        .unwrap();
        assert_eq!(interfaces.entries["lo0"].index, 1);
        assert_eq!(interfaces.entries["en0"].index, 2);
    }

    #[test]
    fn names_without_a_link_entry_fall_back_once() {
        let mut asked: Vec<String> = Vec::new();
        let interfaces = Interfaces::build(
            vec![
                raw("eth0", libc::IFF_UP as u32, None, None),
                raw(
                    "eth0",
                    libc::IFF_UP as u32,
                    None,
                    Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))),
                ),
                raw("eth1", libc::IFF_UP as u32, None, None),
            ],
            |name| {
                asked.push(name.to_owned());
                if name == "eth0" { 42 } else { 43 }
            },
        )
        .unwrap();
        assert_eq!(asked, vec!["eth0".to_owned(), "eth1".to_owned()]);
        assert_eq!(interfaces.entries["eth0"].index, 42);
        assert_eq!(interfaces.entries["eth1"].index, 43);
    }

    #[test]
    fn a_name_with_two_different_link_indexes_is_refused() {
        let error = Interfaces::build(
            vec![
                raw("en0", libc::IFF_UP as u32, Some(3), None),
                raw("en0", libc::IFF_UP as u32, Some(4), None),
            ],
            |_| 99,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_name_with_different_flags_is_refused() {
        let error = Interfaces::build(
            vec![
                raw("en0", libc::IFF_UP as u32, Some(3), None),
                raw(
                    "en0",
                    libc::IFF_UP as u32 | libc::IFF_BROADCAST as u32,
                    Some(3),
                    None,
                ),
            ],
            |_| 99,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_fallback_returning_zero_is_not_found() {
        let error = Interfaces::build(vec![raw("en9", libc::IFF_UP as u32, None, None)], |_| 0)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn link_index_accepts_only_a_full_nonzero_af_link_entry() {
        let mut link = libc::sockaddr_dl {
            sdl_len: std::mem::size_of::<libc::sockaddr_dl>() as u8,
            sdl_family: libc::AF_LINK as u8,
            sdl_index: 9,
            sdl_type: 0,
            sdl_nlen: 0,
            sdl_alen: 0,
            sdl_slen: 0,
            sdl_data: [0; 12],
        };
        assert_eq!(
            unsafe { link_index(&link as *const _ as *const libc::sockaddr) },
            Some(9)
        );
        link.sdl_len = 3;
        assert_eq!(
            unsafe { link_index(&link as *const _ as *const libc::sockaddr) },
            None
        );
        link.sdl_len = std::mem::size_of::<libc::sockaddr_dl>() as u8;
        link.sdl_index = 0;
        assert_eq!(
            unsafe { link_index(&link as *const _ as *const libc::sockaddr) },
            None
        );
        assert_eq!(unsafe { link_index(ptr::null()) }, None);
        // The port of an IPv6 address sits where a link entry has its index.
        // SAFETY: sockaddr_in6 has no invalid all-zero bit patterns.
        let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        address.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
        address.sin6_family = libc::AF_INET6 as u8;
        address.sin6_port = 9;
        assert_eq!(
            unsafe { link_index(&address as *const _ as *const libc::sockaddr) },
            None
        );
    }
}
