//! The same pairs of VPNs through the rules of both systems.
//!
//! Linux side: the comparison every privileged writer runs before touching
//! the routes, with the exception they share: a narrower range of Fortinet or
//! IPsec inside a broader one of OpenVPN, once the broad route is proved to be
//! in the kernel. How each writer proves it on a live system has its own
//! tests, and so has the address that Fortinet and IPsec may share.
//!
//! macOS side: the real route coordinator over a table in memory, with the
//! servers its controllers publish. Only OpenVPN publishes one: Fortinet and
//! IPsec tie their socket to the physical interface, so a route of another
//! VPN does not cut them off. Two things never reach the coordinator: DNS
//! names, which macOS does not compare, and the local address, which it checks
//! elsewhere and accepts on another active point-to-point interface.
//!
//! A row where the systems differ carries the reason: it is a choice, and a
//! change on either side has to come here and say so.
use crate::coexistence::{LeaseScope, RouteRange};
use crate::connection::routes::{
    Backend, Coordinator, Error, Key, NextHop, Owner, Presence, Route,
};
use std::{collections::BTreeMap, net::Ipv4Addr};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Ipsec,
    Fortinet,
    Openvpn,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Decision {
    Together,
    Refused,
}
use Decision::{Refused, Together};

#[derive(Clone, Copy)]
struct Vpn {
    kind: Kind,
    server: &'static str,
    local: &'static str,
    routes: &'static [&'static str],
    domain: Option<&'static str>,
}

const EVERYTHING: &[&str] = &["0.0.0.0/1", "128.0.0.0/1"];

/// The VPN that is on. Each case changes only what it is about.
const ON: Vpn = Vpn {
    kind: Kind::Openvpn,
    server: "203.0.113.10",
    local: "10.90.0.2",
    routes: &["10.0.0.0/8"],
    domain: None,
};
/// The VPN that is turned on afterwards.
const NEW: Vpn = Vpn {
    kind: Kind::Fortinet,
    server: "198.51.100.20",
    local: "10.91.0.2",
    routes: &["172.16.0.0/16"],
    domain: None,
};

struct Case {
    name: &'static str,
    on: Vpn,
    new: Vpn,
    /// The routes of the VPN that is on are in the system table.
    present: bool,
    /// Routes of the system besides the default one.
    system: &'static [&'static str],
    linux: Decision,
    macos: Decision,
    /// Why the systems differ; empty when they agree.
    choice: &'static str,
}

const BASE: Case = Case {
    name: "",
    on: ON,
    new: NEW,
    present: true,
    system: &[],
    linux: Together,
    macos: Together,
    choice: "",
};

const BOUND: &str = "macOS ties the Fortinet and IPsec socket to the physical interface";

const CASES: &[Case] = &[
    Case {
        name: "separate networks",
        ..BASE
    },
    Case {
        name: "both servers behind the same physical exit",
        new: Vpn {
            server: ON.server,
            ..NEW
        },
        ..BASE
    },
    Case {
        name: "a narrower network inside a broad one",
        new: Vpn {
            routes: &["10.20.30.0/24"],
            ..NEW
        },
        ..BASE
    },
    Case {
        name: "a broad network of OpenVPN around a narrower one that is on",
        on: Vpn {
            kind: Kind::Ipsec,
            routes: &["10.20.30.0/24"],
            ..ON
        },
        new: Vpn {
            kind: Kind::Openvpn,
            routes: &["10.0.0.0/8"],
            ..NEW
        },
        ..BASE
    },
    Case {
        name: "a narrower network inside a broad one of Fortinet",
        on: Vpn {
            kind: Kind::Fortinet,
            ..ON
        },
        new: Vpn {
            kind: Kind::Ipsec,
            routes: &["10.20.30.0/24"],
            ..NEW
        },
        linux: Refused,
        choice: "Linux proves a broad route in the kernel only for OpenVPN",
        ..BASE
    },
    Case {
        name: "the same destination",
        new: Vpn {
            routes: &["10.0.0.0/8"],
            ..NEW
        },
        linux: Refused,
        macos: Refused,
        ..BASE
    },
    Case {
        name: "the new VPN takes the path to the OpenVPN server",
        new: Vpn {
            routes: EVERYTHING,
            ..NEW
        },
        on: Vpn {
            routes: &["10.20.0.0/16"],
            ..ON
        },
        linux: Refused,
        macos: Refused,
        ..BASE
    },
    Case {
        name: "the new VPN takes the path to the Fortinet server",
        on: Vpn {
            kind: Kind::Fortinet,
            routes: &["10.20.0.0/16"],
            ..ON
        },
        new: Vpn {
            kind: Kind::Openvpn,
            routes: EVERYTHING,
            ..NEW
        },
        linux: Refused,
        choice: BOUND,
        ..BASE
    },
    Case {
        name: "the new VPN takes the path to the IPsec server",
        on: Vpn {
            kind: Kind::Ipsec,
            routes: &["10.20.0.0/16"],
            ..ON
        },
        new: Vpn {
            kind: Kind::Openvpn,
            routes: EVERYTHING,
            ..NEW
        },
        linux: Refused,
        choice: BOUND,
        ..BASE
    },
    Case {
        name: "a route of the system narrower than the new one keeps the server",
        new: Vpn {
            routes: &["203.0.0.0/16"],
            ..NEW
        },
        system: &["203.0.113.0/24"],
        linux: Refused,
        choice: "macOS compares with the route that carries the server today",
        ..BASE
    },
    Case {
        name: "the VPN that is on covers the server of the new one",
        on: Vpn {
            routes: EVERYTHING,
            ..ON
        },
        linux: Refused,
        choice: "macOS protects the VPN that is on, not the one being turned on",
        ..BASE
    },
    Case {
        name: "the same DNS name",
        on: Vpn {
            domain: Some("corp.example"),
            ..ON
        },
        new: Vpn {
            domain: Some("corp.example"),
            ..NEW
        },
        linux: Refused,
        choice: "macOS publishes the DNS of each VPN on its own",
        ..BASE
    },
    Case {
        name: "the same local address",
        new: Vpn {
            local: ON.local,
            ..NEW
        },
        linux: Refused,
        choice: "macOS accepts the address on another point-to-point interface",
        ..BASE
    },
    Case {
        name: "a narrower network inside a broad one missing from the system",
        new: Vpn {
            routes: &["10.20.30.0/24"],
            ..NEW
        },
        present: false,
        linux: Refused,
        choice: "macOS does not require the broad route to be in the table",
        ..BASE
    },
];

fn range(text: &str) -> RouteRange {
    let (address, prefix) = text.split_once('/').unwrap();
    RouteRange::new(address.parse().unwrap(), prefix.parse().unwrap()).unwrap()
}

fn scope(vpn: &Vpn) -> LeaseScope {
    let mut routes: Vec<_> = vpn.routes.iter().map(|route| range(route)).collect();
    routes.push(RouteRange::new(vpn.local.parse().unwrap(), 32).unwrap());
    LeaseScope {
        routes,
        gateways: vec![vpn.server.parse().unwrap()],
        dns_domains: vpn.domain.iter().map(|name| (*name).to_owned()).collect(),
        default_dns: false,
        tun_ifindex: None,
    }
}

fn linux(case: &Case) -> Decision {
    let (on, new) = (&case.on, &case.new);
    // The broad side has to be OpenVPN and the narrow one something else.
    let excused = |broad: &Vpn, narrow: &Vpn, a: &RouteRange, b: &RouteRange| {
        broad.kind == Kind::Openvpn && narrow.kind != Kind::Openvpn && a.nests(b)
    };
    let refused = scope(new).conflicts_except_routes(&scope(on), |ours, theirs| {
        case.present && (excused(on, new, theirs, ours) || excused(new, on, ours, theirs))
    });
    if refused { Refused } else { Together }
}

#[derive(Default)]
struct Table(BTreeMap<Key, Route>);

impl Backend for Table {
    type Receipt = Key;
    fn existing(&mut self, key: Key) -> Result<Option<Route>, Error> {
        Ok(self.0.get(&key).copied())
    }
    fn current_prefix(&mut self, server: Ipv4Addr) -> Result<Option<u8>, Error> {
        Ok(self
            .0
            .keys()
            .filter(|key| key.scope == 0 && key.network.contains(server.into()))
            .map(|key| key.network.prefix())
            .max())
    }
    fn create(&mut self, route: Route) -> Result<Key, Error> {
        self.0.insert(route.key, route);
        Ok(route.key)
    }
    fn receipt_state(&mut self, receipt: &Key) -> Result<Presence, Error> {
        Ok(if self.0.contains_key(receipt) {
            Presence::Owned
        } else {
            Presence::Absent
        })
    }
    fn remove(&mut self, receipt: &Key) -> Result<(), Error> {
        self.0.remove(receipt);
        Ok(())
    }
}

fn plan(routes: &[&str], interface: u16) -> Vec<Route> {
    routes
        .iter()
        .map(|network| Route {
            key: Key {
                network: network.parse().unwrap(),
                scope: 0,
            },
            interface,
            next_hop: NextHop::Interface,
        })
        .collect()
}

fn owner(profile: &str) -> Owner {
    Owner {
        uid: 501,
        profile: profile.into(),
        generation: 1,
    }
}

fn macos(case: &Case) -> Decision {
    let mut routes = Coordinator::new(Table::default()).unwrap();
    for route in plan(&["0.0.0.0/0"], 7)
        .into_iter()
        .chain(plan(case.system, 7))
    {
        routes.backend_mut().0.insert(route.key, route);
    }
    let _on = routes
        .acquire(owner("on"), &plan(case.on.routes, 40))
        .unwrap();
    // The controllers publish the server of an OpenVPN and of nothing else.
    if case.on.kind == Kind::Openvpn {
        routes.publish_server(owner("on"), Some(case.on.server.parse().unwrap()));
    }
    if !case.present {
        for route in plan(case.on.routes, 40) {
            routes.backend_mut().0.remove(&route.key);
        }
    }
    let before = routes.backend_mut().0.clone();
    match routes.acquire(owner("new"), &plan(case.new.routes, 41)) {
        Ok(_) => Together,
        Err(error) => {
            assert!(
                matches!(error.reason, Error::Conflict | Error::PathConflict),
                "{}: {:?}",
                case.name,
                error.reason
            );
            assert_eq!(
                routes.backend_mut().0,
                before,
                "{}: a refusal changed a route",
                case.name
            );
            Refused
        }
    }
}

#[test]
fn each_system_decides_every_pair_as_written() {
    for case in CASES {
        assert_eq!(linux(case), case.linux, "Linux: {}", case.name);
        assert_eq!(macos(case), case.macos, "macOS: {}", case.name);
    }
}

#[test]
fn a_difference_between_the_systems_always_has_a_reason() {
    for case in CASES {
        assert_eq!(
            case.linux != case.macos,
            !case.choice.is_empty(),
            "{}",
            case.name
        );
        // macOS is never the stricter one.
        assert!(
            case.linux == Refused || case.macos == Together,
            "{}",
            case.name
        );
    }
}
