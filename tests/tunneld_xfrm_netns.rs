#![cfg(target_os = "linux")]
//! Exercises the writer against real iproute2 in a private user and network namespace.
use std::{
    fs::{self, DirBuilder},
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, RawFd},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    process::{Command, Output},
    time::{Duration, Instant},
};

// Compile the same writer without exposing runtime internals as public APIs.
use vpnt::netd;

#[allow(dead_code)]
#[path = "../src/coexistence.rs"]
mod coexistence;
#[allow(dead_code)]
#[path = "../src/netlease.rs"]
mod netlease;
#[allow(dead_code)]
#[path = "../src/tunneld/network.rs"]
mod network;
#[allow(dead_code)]
#[path = "../src/tunneld/observer.rs"]
mod observer;
#[allow(dead_code)]
mod protocol {
    use std::net::Ipv4Addr;

    pub use vpnt::tunneld::protocol::CidrV4;

    // The probe types are crate-private in the library; the writer test only
    // needs them to carry the observed scope, so it keeps minimal stand-ins.
    pub struct Generation(String);

    impl Generation {
        pub fn parse(text: String) -> Option<Self> {
            (!text.is_empty()).then_some(Self(text))
        }
    }

    pub struct ProbeBinding {
        pub generation: Generation,
        pub ifindex: u32,
        pub local: Ipv4Addr,
        pub routes: Vec<CidrV4>,
    }

    impl ProbeBinding {
        pub fn new(
            generation: Generation,
            ifindex: u32,
            local: Ipv4Addr,
            routes: Vec<CidrV4>,
        ) -> Option<Self> {
            Some(Self {
                generation,
                ifindex,
                local,
                routes,
            })
        }
    }
}

const OPT_IN: &str = "VPNT_TEST_NETNS";
const PARENT_NS: &str = "VPNT_XFRM_PARENT_NETNS";

fn namespace_id() -> (u64, u64) {
    let status = fs::metadata("/proc/self/ns/net").unwrap();
    (status.dev(), status.ino())
}

fn netns() -> String {
    let (dev, ino) = namespace_id();
    format!("{dev}:{ino}")
}

/// Wait for the socket to be readable or the deadline to elapse. Reads only
/// the readiness signal; the payload stays unread and never interpreted.
fn await_readable(fd: RawFd, deadline: Instant) {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pollfd is live and points at a live, non-blocking socket
        // descriptor; the timeout is bounded.
        let ready = unsafe { libc::poll(&mut pollfd, 1, remaining.as_millis() as i32) };
        if ready > 0 {
            return;
        }
        if ready == 0 {
            return;
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            panic!("could not poll passive observer: {error}");
        }
    }
}

fn ip(args: &[&str]) -> Output {
    let output = Command::new("/usr/bin/ip")
        .args(args)
        .env_clear()
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn isolated_xfrm_writer_creates_and_removes_kernel_objects() {
    if std::env::var(OPT_IN).as_deref() != Ok("1") {
        eprintln!("set {OPT_IN}=1 to exercise the XFRM writer in a private netns");
        return;
    }
    let Ok(parent_ns) = std::env::var(PARENT_NS) else {
        let result = Command::new("/usr/bin/unshare")
            .args(["-Urn", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "isolated_xfrm_writer_creates_and_removes_kernel_objects",
                "--nocapture",
            ])
            .env_clear()
            .env(OPT_IN, "1")
            .env(PARENT_NS, netns())
            .env("TMPDIR", std::env::temp_dir())
            .status()
            .unwrap();
        assert!(result.success(), "namespace fixture: {result}");
        return;
    };
    assert_ne!(netns(), parent_ns, "must run in a new network namespace");
    let mapping = fs::read_to_string("/proc/self/uid_map").unwrap();
    let mapping: Vec<_> = mapping.split_whitespace().collect();
    assert!(matches!(mapping.as_slice(), ["0", _, "1"]), "{mapping:?}");

    let generation = "0123456789abcdef0123456789abcdef";
    // Arm the passive observer in the same validated namespace with the
    // identity measured by this guard and the synthetic fixture generation,
    // before any further action. The arm verifies the kernel assigned exactly
    // the five documented group memberships; a pass with nothing queued since
    // arming must report quiet.
    let mut observer = observer::Observer::arm(namespace_id(), generation).unwrap();
    assert_eq!(observer.generation(), generation);
    assert_eq!(observer.sequence(), 0);
    let initial = observer.drain();
    assert!(
        initial.quiet(),
        "initial pass must be quiet, got {initial:?}"
    );

    ip(&["link", "add", "dummy0", "type", "dummy"]);
    ip(&["link", "set", "dev", "dummy0", "up"]);
    // A normal change of the synthetic link performed by the fixture must be
    // observed as an invalidation. Bounded by a deadline; readiness only is
    // waited for, no payload is read or interpreted and no traffic is sent.
    let deadline = Instant::now() + Duration::from_secs(2);
    let observed = loop {
        let outcome = observer.drain();
        assert!(outcome.loss.is_none(), "lost observation: {outcome:?}");
        if outcome.frames > 0 {
            break outcome;
        }
        await_readable(observer.watch_fd().as_raw_fd(), deadline);
        if Instant::now() >= deadline {
            break outcome;
        }
    };
    assert!(
        observed.frames > 0 && observer.sequence() > 0,
        "expected a datagram and invalidation after the link change, got {observed:?}"
    );
    drop(observer);

    ip(&["addr", "add", "192.0.2.2/24", "dev", "dummy0"]);

    let root = std::env::temp_dir().join(format!("vpnt-xfrm-netns-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = Temp(root);
    let guard =
        netlease::NetworkLock::acquire_test(&root.0, Instant::now() + Duration::from_secs(1))
            .unwrap();
    let directory = root.0.join(generation);
    DirBuilder::new().mode(0o700).create(&directory).unwrap();
    let backend = network::Network::default();
    let remote = "192.0.2.1".parse().unwrap();
    let vip = "10.99.0.2".parse().unwrap();
    let routes = ["10.20.0.0/15", "172.16.0.0/12"]
        .into_iter()
        .map(network::parse_cidr)
        .collect::<io::Result<Vec<_>>>()
        .unwrap();
    let mut receipt = backend
        .plan(&guard, generation, remote, &[remote], routes)
        .unwrap();
    guard.register(generation).unwrap();
    receipt.save(&directory, &guard).unwrap();
    backend
        .install(&guard, &directory, &mut receipt, vip, &[remote])
        .unwrap();

    let routes = ip(&[
        "-4", "-j", "-d", "route", "show", "table", "main", "dev", "vpnti1",
    ]);
    let rows: serde_json::Value = serde_json::from_slice(&routes.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|r| r["protocol"] == "boot")
    );

    // This fixture has no charon. Seed the SAD and SPD entries a dead producer
    // would leave, alongside foreign objects with both distinct and reused IDs.
    for (src, dst, spi, reqid, id) in [
        ("192.0.2.1", "192.0.2.2", "0x126", "1", "1"),
        ("192.0.2.2", "192.0.2.1", "0x127", "1", "1"),
        ("192.0.2.1", "192.0.2.2", "0x129", "2", "2"),
        ("192.0.2.77", "192.0.2.2", "0x12a", "1", "1"),
    ] {
        ip(&[
            "xfrm",
            "state",
            "add",
            "src",
            src,
            "dst",
            dst,
            "proto",
            "esp",
            "spi",
            spi,
            "reqid",
            reqid,
            "if_id",
            id,
            "mode",
            "tunnel",
            "aead",
            "rfc4106(gcm(aes))",
            "0x0123456789abcdef0123456789abcdef01234567",
            "128",
        ]);
    }
    let states = ip(&["xfrm", "state", "list", "nokeys"]);
    let states = String::from_utf8(states.stdout).unwrap();
    for spi in ["0x00000126", "0x00000127", "0x00000129", "0x0000012a"] {
        assert!(states.contains(spi), "{states}");
    }

    for (direction, id, route, remote) in [
        ("out", "1", "10.20.0.0/15", "192.0.2.1"),
        ("in", "1", "10.20.0.0/15", "192.0.2.1"),
        ("fwd", "1", "10.20.0.0/15", "192.0.2.1"),
        ("out", "2", "10.20.0.0/15", "192.0.2.1"),
        ("out", "1", "172.16.0.0/12", "192.0.2.77"),
        ("out", "1", "10.50.0.0/16", "192.0.2.1"),
    ] {
        let (src, dst, outer_src, outer_dst) = if direction == "out" {
            ("10.99.0.2/32", route, "192.0.2.2", remote)
        } else {
            (route, "10.99.0.2/32", remote, "192.0.2.2")
        };
        ip(&[
            "xfrm", "policy", "add", "src", src, "dst", dst, "dir", direction, "if_id", id, "tmpl",
            "src", outer_src, "dst", outer_dst, "proto", "esp", "mode", "tunnel",
        ]);
    }
    let receipt = network::Receipt::load(&directory, &guard).unwrap();
    assert!(backend.verify_xfrm_clear(&receipt).is_err());
    assert!(backend.clean(&guard, &directory, &receipt, None).is_err());
    assert!(guard.tunnels_present().unwrap());

    let states = ip(&["xfrm", "state", "list", "nokeys"]);
    let states = String::from_utf8(states.stdout).unwrap();
    for spi in ["0x00000129", "0x0000012a"] {
        assert!(states.contains(spi), "{states}");
    }
    for spi in ["0x00000126", "0x00000127"] {
        assert!(!states.contains(spi), "{states}");
    }

    let policies = ip(&["xfrm", "policy", "list"]);
    let policies = String::from_utf8(policies.stdout).unwrap();
    assert_eq!(policies.matches("if_id 0x2").count(), 1, "{policies}");
    assert_eq!(policies.matches("if_id 0x1").count(), 2, "{policies}");
    assert!(policies.contains("172.16.0.0/12"), "{policies}");
    assert!(policies.contains("10.50.0.0/16"), "{policies}");
    assert!(policies.contains("192.0.2.77"), "{policies}");

    ip(&[
        "xfrm",
        "state",
        "delete",
        "dst",
        "192.0.2.2",
        "proto",
        "esp",
        "spi",
        "0x12a",
    ]);
    for route in ["172.16.0.0/12", "10.50.0.0/16"] {
        ip(&[
            "xfrm",
            "policy",
            "delete",
            "src",
            "10.99.0.2/32",
            "dst",
            route,
            "dir",
            "out",
            "if_id",
            "1",
        ]);
    }
    backend.clean(&guard, &directory, &receipt, None).unwrap();
    backend.verify_xfrm_clear(&receipt).unwrap();
    guard.withdraw(generation).unwrap();
    assert!(!guard.tunnels_present().unwrap());

    let links = ip(&["-j", "link", "show"]);
    let links: serde_json::Value = serde_json::from_slice(&links.stdout).unwrap();
    assert!(
        links
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["ifname"] == "dummy0")
    );
    assert!(
        links
            .as_array()
            .unwrap()
            .iter()
            .all(|l| l["ifname"] != "vpnti1")
    );
}

/// Raw stdout of an ip invocation; errors propagate instead of panicking,
/// so the marked proof can see the kernel's verdict.
fn ip_bytes(args: &[&str]) -> io::Result<Vec<u8>> {
    let output = Command::new("/usr/bin/ip")
        .args(args)
        .env_clear()
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ip {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(output.stdout)
}

/// The shared opt-in guard of the native fixture: the same gate, the same
/// re-execution into a fresh user/network namespace and the same identity
/// checks — namespace different from the parent and the single-mapped UID
/// before any fixture mutation. Returns true when called in the child
/// namespace and the caller should proceed; false in the parent, which must
/// wait for the child and then return.
fn enter_namespace(test_name: &str) -> bool {
    if std::env::var(OPT_IN).as_deref() != Ok("1") {
        eprintln!("set {OPT_IN}=1 to exercise the XFRM writer in a private netns");
        return false;
    }
    let Ok(parent_ns) = std::env::var(PARENT_NS) else {
        let result = Command::new("/usr/bin/unshare")
            .args(["-Urn", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env_clear()
            .env(OPT_IN, "1")
            .env(PARENT_NS, netns())
            .env("TMPDIR", std::env::temp_dir())
            .status()
            .unwrap();
        assert!(result.success(), "namespace fixture: {result}");
        return false;
    };
    assert_ne!(netns(), parent_ns, "must run in a new network namespace");
    let mapping = fs::read_to_string("/proc/self/uid_map").unwrap();
    let mapping: Vec<_> = mapping.split_whitespace().collect();
    assert!(matches!(mapping.as_slice(), ["0", _, "1"]), "{mapping:?}");
    true
}

#[test]
fn isolated_openvpn_broad_route_preserves_proven_xfrm_destinations() {
    use vpnt::netd::{
        iproute::{Backend, IpRoute},
        protocol::{Config, Dns, Route, TunName},
    };
    use vpnt::netlease::{LeaseClaim, LeaseKind, LeaseScope, RouteRange};

    if !enter_namespace("isolated_openvpn_broad_route_preserves_proven_xfrm_destinations") {
        return;
    }
    let generation = "0123456789abcdef0123456789abcdef";
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "vpnti1", "type", "xfrm", "if_id", "1"]);
    ip(&[
        "link",
        "set",
        "vpnti1",
        "alias",
        &format!("vpnt:{generation}"),
    ]);
    ip(&["link", "set", "vpnti1", "up"]);
    ip(&[
        "addr",
        "add",
        "10.99.0.2/32",
        "dev",
        "vpnti1",
        "noprefixroute",
    ]);
    ip(&[
        "route",
        "add",
        "10.50.60.0/24",
        "dev",
        "vpnti1",
        "proto",
        "boot",
        "scope",
        "link",
    ]);

    let routes = [
        RouteRange::new("10.50.60.0".parse().unwrap(), 24).unwrap(),
        RouteRange::new("10.99.0.2".parse().unwrap(), 32).unwrap(),
    ];
    let partner = LeaseClaim {
        name: generation.into(),
        kind: LeaseKind::Ipsec,
        scope: LeaseScope {
            routes: routes.to_vec(),
            ..LeaseScope::default()
        },
    };
    let backend = IpRoute::with_paths(
        "/usr/bin/ip".into(),
        "/usr/bin/true".into(),
        Duration::from_secs(2),
    );
    assert!(backend.proves_partner_routes(&partner, &routes).unwrap());
    let name = TunName::parse("vpnt0").unwrap();
    let config = Config {
        name: name.clone(),
        address: "10.200.0.2".parse().unwrap(),
        prefix: 24,
        mtu: 1500,
        routes: vec![Route {
            network: "10.0.0.0".parse().unwrap(),
            prefix: 8,
        }],
        dns: Dns {
            servers: vec![],
            domains: vec![],
        },
        transport: None,
    };
    let lookup = |destination| -> serde_json::Value {
        serde_json::from_slice(&ip(&["-j", "route", "get", destination]).stdout).unwrap()
    };
    backend.create_tun(&name, 0).unwrap();
    backend.configure(&config).unwrap();
    assert!(backend.proves_partner_routes(&partner, &routes).unwrap());
    assert_eq!(lookup("10.50.60.8")[0]["dev"], "vpnti1");
    assert_eq!(lookup("10.70.80.8")[0]["dev"], "vpnt0");
    assert_eq!(lookup("10.99.0.2")[0]["type"], "local");

    backend.delete_tun(&name).unwrap();
    assert_eq!(lookup("10.50.60.8")[0]["dev"], "vpnti1");
    backend.create_tun(&name, 0).unwrap();
    backend.configure(&config).unwrap();
    ip(&["link", "del", "vpnti1"]);
    assert_eq!(lookup("10.50.60.8")[0]["dev"], "vpnt0");
    assert!(!backend.proves_partner_routes(&partner, &routes).unwrap());
    backend.delete_tun(&name).unwrap();
}

/// The premise the Fortinet nesting exception rests on, proved in an isolated
/// namespace with the production writer: a helper TUN the daemon really created
/// and configured shows in the kernel exactly in the row and the link shape the
/// planning requires, and the kernel's own longest-prefix rule keeps a session's
/// host route above that broad route. The control is the same superprefix over
/// an interface no claim names, which carries no helper mark at all.
#[test]
fn isolated_helper_route_leaves_the_fortinet_host_route_on_top() {
    use vpnt::netd::{
        iproute::{Backend, IpRoute},
        protocol::{Config, Dns, Route as Pushed, TunName},
    };
    if !enter_namespace("isolated_helper_route_leaves_the_fortinet_host_route_on_top") {
        return;
    }
    ip(&["link", "set", "lo", "up"]);
    let backend = IpRoute::with_paths(
        "/usr/bin/ip".into(),
        "/usr/bin/true".into(),
        Duration::from_secs(2),
    );
    let name = TunName::parse("vpnt0").unwrap();
    backend.create_tun(&name, 0).unwrap();
    backend
        .configure(&Config {
            name: name.clone(),
            address: "10.200.0.2".parse().unwrap(),
            prefix: 24,
            mtu: 1500,
            routes: vec![Pushed {
                network: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            }],
            dns: Dns {
                servers: vec![],
                domains: vec![],
            },
            transport: None,
        })
        .unwrap();
    let rows = |args: &[&str]| -> Vec<serde_json::Value> {
        serde_json::from_slice(&ip(args).stdout).expect("iproute2 JSON")
    };
    // Every field the planning reads off the row, as the kernel reports it for
    // the route the helper's own writer added: direct, link scope, the protocol
    // of the routes the writers add, in the main table, no source address that
    // would tie it to one of the tunnel's own addresses.
    let broad = rows(&["-j", "-d", "route", "show", "table", "main"])
        .into_iter()
        .find(|row| row["dst"] == "10.0.0.0/8")
        .expect("the broad route the helper writer added");
    assert_eq!(broad["dev"], "vpnt0");
    assert_eq!(broad["type"], "unicast");
    assert_eq!(broad["protocol"], "boot");
    assert_eq!(broad["scope"], "link");
    assert!(broad.get("gateway").is_none(), "{broad}");
    assert!(broad.get("prefsrc").is_none(), "{broad}");
    // And off the link the corroborated claim has to name: a tun the inventory
    // reports under the helper mark, with the index the claim carries.
    let tun = rows(&["-j", "-d", "link", "show"])
        .into_iter()
        .find(|link| link["ifname"] == "vpnt0")
        .expect("the helper tun");
    assert_eq!(tun["linkinfo"]["info_kind"], "tun");
    assert_eq!(tun["ifalias"], "vpnt-helper");
    assert!(
        tun["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "UP"),
        "{tun}"
    );
    let ifindex = tun["ifindex"].as_u64().unwrap() as u32;
    let reported = backend
        .existing()
        .unwrap()
        .into_iter()
        .find(|entry| entry.name.as_str() == "vpnt0")
        .expect("the tun the inventory reports");
    assert_eq!(reported.ifindex.get(), ifindex);
    assert!(reported.is_tun && reported.owned, "{reported:?}");
    // The session's own host route, installed the way the planning installs it,
    // wins over the helper's broader route, and the rest of the broad
    // destination keeps going through the helper tunnel.
    ip(&["link", "add", "vpntd1", "type", "dummy"]);
    ip(&["link", "set", "vpntd1", "up"]);
    ip(&[
        "route",
        "add",
        "10.20.5.5/32",
        "dev",
        "vpntd1",
        "proto",
        "boot",
        "scope",
        "link",
    ]);
    let lookup = |destination: &str| -> serde_json::Value {
        serde_json::from_slice(&ip(&["-4", "-j", "route", "get", destination]).stdout).unwrap()
    };
    assert_eq!(lookup("10.20.5.5")[0]["dev"], "vpntd1");
    assert_eq!(lookup("10.70.80.8")[0]["dev"], "vpnt0");
    // Removing the session's own effect leaves the helper route standing: the
    // address goes back to the broad route and the helper keeps its own path.
    ip(&["route", "del", "10.20.5.5/32", "dev", "vpntd1"]);
    assert_eq!(lookup("10.20.5.5")[0]["dev"], "vpnt0");
    assert_eq!(lookup("10.200.0.2")[0]["type"], "local");
    // Control: the same superprefix over an interface no claim names, which the
    // inventory reports with neither the tun kind nor the helper mark.
    ip(&["link", "add", "vpnt9", "type", "dummy"]);
    ip(&["link", "set", "vpnt9", "up"]);
    ip(&[
        "route",
        "add",
        "11.0.0.0/8",
        "dev",
        "vpnt9",
        "proto",
        "boot",
        "scope",
        "link",
    ]);
    let foreign = backend
        .existing()
        .unwrap()
        .into_iter()
        .find(|entry| entry.name.as_str() == "vpnt9")
        .expect("the interface no claim names");
    assert!(!foreign.is_tun && !foreign.owned, "{foreign:?}");
    backend.delete_tun(&name).unwrap();
}

/// An isolated positive control of the IPsec path per mark class: the same
/// writer, the same synthetic topology and addresses as the original control,
/// plus one admitted marked rule of selection in the same (main) table, one
/// protected route set in XFRM and the shared read proof driven by this
/// test. No traffic, peer or host action; the namespace dies with the child.
#[test]
fn isolated_ipsec_marked_path_positive_control() {
    if !enter_namespace("isolated_ipsec_marked_path_positive_control") {
        return;
    }

    let generation = "0123456789abcdef0123456789abcdef";
    let remote = "203.0.113.1".parse().unwrap();
    let vip = "10.99.0.2".parse().unwrap();
    let routes = ["10.20.0.0/15", "172.16.0.0/12"]
        .into_iter()
        .map(network::parse_cidr)
        .collect::<io::Result<Vec<_>>>()
        .unwrap();

    ip(&["link", "add", "dummy0", "type", "dummy"]);
    ip(&["link", "set", "dev", "dummy0", "up"]);
    ip(&["addr", "add", "192.0.2.2/24", "dev", "dummy0"]);
    // Benchmark-only link and gateway. The fixture never sends packets.
    ip(&[
        "route",
        "add",
        "203.0.113.1/32",
        "via",
        "192.0.2.1",
        "dev",
        "dummy0",
    ]);
    // The one admitted marked rule of selection in the same (main) table as
    // the protected routes. Everything else in the namespace stays standard:
    // the three standard rules and no auxiliary table.
    ip(&["rule", "add", "fwmark", "0x80000", "table", "main"]);

    let root = std::env::temp_dir().join(format!("vpnt-xfrm-netns-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = Temp(root);
    let guard =
        netlease::NetworkLock::acquire_test(&root.0, Instant::now() + Duration::from_secs(1))
            .unwrap();
    let directory = root.0.join(generation);
    DirBuilder::new().mode(0o700).create(&directory).unwrap();
    let backend = network::Network::default();
    let mut receipt = backend
        .plan(&guard, generation, remote, &[remote], routes.clone())
        .unwrap();
    guard.register(generation).unwrap();
    receipt.save(&directory, &guard).unwrap();
    backend
        .install(&guard, &directory, &mut receipt, vip, &[remote])
        .unwrap();

    // The active proof, with an explicit deadline: the link (present, up,
    // addressed), the transport (the proved egress identity) and the
    // authorized inventory (the admitted rules plus the protected scope),
    // every read under the same deadline.
    let deadline = Instant::now() + Duration::from_secs(60);
    backend
        .prove_active_scope(&receipt, vip, &[remote], Some(deadline), None)
        .unwrap();

    // An observable two-class proof: the shared marked read proof itself,
    // driven by this test. Every query the plan issues is recorded, so the
    // zero and the marked class provably reach the native selection.
    let dump = ip_bytes(&["-4", "-j", "-d", "route", "show", "table", "all"]).unwrap();
    // The admission gate's protected scope is only consulted for auxiliary
    // tables; this namespace has none, so the empty scope is the exact input.
    let inventory = network::check_ipv4_rules(ip_bytes, &[]).unwrap();
    assert_eq!(
        inventory.marked_rules(),
        &[(u32::MAX, 0x80000)],
        "the single admitted marked rule of selection"
    );
    let requested: Vec<(u32, u8)> = routes.iter().map(network::route_key).collect();
    let interface = format!("vpnti{}", receipt.reqid);
    let proof =
        network::MarkedRouteProof::from_dump(&dump, &requested, &inventory, remote).unwrap();
    let mut observed: Vec<Vec<String>> = Vec::new();
    proof
        .run(
            &interface,
            "dummy0",
            Ipv4Addr::new(192, 0, 2, 2),
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            |args| {
                observed.push(args.iter().map(|arg| arg.to_string()).collect());
                ip_bytes(args)
            },
        )
        .unwrap();
    assert!(
        observed
            .iter()
            .any(|args| args.iter().any(|arg| arg.as_str() == "mark")),
        "the marked class must reach the proof: {observed:?}"
    );
    assert!(
        observed
            .iter()
            .all(|args| !args.iter().any(|arg| arg.as_str() == "mark")
                || args.iter().any(|arg| arg.as_str() == "524288")),
        "marked queries carry the exact mark of the admitted class: {observed:?}"
    );
    assert!(
        observed
            .iter()
            .all(|args| args.iter().any(|arg| arg.as_str() == "route")),
        "every query is a real route selection: {observed:?}"
    );
    let zero = observed
        .iter()
        .filter(|args| !args.iter().any(|arg| arg.as_str() == "mark"))
        .count();
    let marked = observed
        .iter()
        .filter(|args| args.iter().any(|arg| arg.as_str() == "mark"))
        .count();
    assert_eq!(
        zero, 2,
        "the zero class must probe the two protected ranges: {observed:?}"
    );
    assert!(
        marked >= 3,
        "the marked class must probe both ranges and the marked egress: {observed:?}"
    );
    assert!(
        observed
            .iter()
            .any(|args| args.contains(&remote.to_string()) && args.contains(&"524288".to_string())),
        "the marked egress query must reach the proof: {observed:?}"
    );
}

/// The native maintenance control: the marked topology of the positive
/// control, whose writer-registered route is then removed. The post-init
/// change is observed by the passive observer with a bounded wait, and the
/// production proof must then refuse the scope. Cleanup must remove the
/// receipt's objects while the fixture transport device survives. No
/// traffic, connection, collision or host action; the namespace dies with
/// the child.
#[test]
fn isolated_ipsec_route_removal_reaction() {
    if !enter_namespace("isolated_ipsec_route_removal_reaction") {
        return;
    }

    let generation = "0123456789abcdef0123456789abcdef";
    let remote = "192.0.2.1".parse().unwrap();
    let vip = "10.99.0.2".parse().unwrap();
    let routes = ["10.20.0.0/15", "172.16.0.0/12"]
        .into_iter()
        .map(network::parse_cidr)
        .collect::<io::Result<Vec<_>>>()
        .unwrap();

    ip(&["link", "add", "dummy0", "type", "dummy"]);
    ip(&["link", "set", "dev", "dummy0", "up"]);
    ip(&["addr", "add", "192.0.2.2/24", "dev", "dummy0"]);
    // The one admitted marked rule of selection, same as the positive
    // control; nothing else about the namespace is changed.
    ip(&["rule", "add", "fwmark", "0x80000", "table", "main"]);

    let root = std::env::temp_dir().join(format!("vpnt-xfrm-netns-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = Temp(root);
    let guard =
        netlease::NetworkLock::acquire_test(&root.0, Instant::now() + Duration::from_secs(1))
            .unwrap();
    let directory = root.0.join(generation);
    DirBuilder::new().mode(0o700).create(&directory).unwrap();
    let backend = network::Network::default();
    let mut receipt = backend
        .plan(&guard, generation, remote, &[remote], routes)
        .unwrap();
    guard.register(generation).unwrap();
    receipt.save(&directory, &guard).unwrap();
    backend
        .install(&guard, &directory, &mut receipt, vip, &[remote])
        .unwrap();

    // The active proof, with an explicit deadline, before any maintenance.
    let deadline = Instant::now() + Duration::from_secs(60);
    backend
        .prove_active_scope(&receipt, vip, &[remote], Some(deadline), None)
        .unwrap();

    // Arm the passive observer only after the session is installed and the
    // proof has passed: no event is expected yet, so the queue must be quiet.
    let mut observer = observer::Observer::arm(namespace_id(), generation).unwrap();
    assert_eq!(observer.generation(), generation);
    assert_eq!(observer.sequence(), 0);
    let initial = observer.drain();
    assert!(
        initial.quiet(),
        "initial pass must be quiet, got {initial:?}"
    );

    // Maintenance: remove the route this fixture's writer registered, with
    // the same command shape the writer used to install it.
    let interface = format!("vpnti{}", receipt.reqid);
    ip(&[
        "-4",
        "route",
        "del",
        "10.20.0.0/15",
        "dev",
        interface.as_str(),
        "table",
        "main",
        "proto",
        "boot",
        "scope",
        "link",
    ]);

    // Observe the post-initialization change with a bounded wait; the
    // readiness signal is polled, never a blind sleep, and no payload is
    // read or interpreted and no traffic is sent.
    let observer_deadline = Instant::now() + Duration::from_secs(2);
    let observed = loop {
        let outcome = observer.drain();
        assert!(outcome.loss.is_none(), "lost observation: {outcome:?}");
        if outcome.frames > 0 {
            break outcome;
        }
        await_readable(observer.watch_fd().as_raw_fd(), observer_deadline);
        if Instant::now() >= observer_deadline {
            break outcome;
        }
    };
    assert!(
        observed.frames > 0 && observer.sequence() > 0,
        "expected a change after the route removal, got {observed:?}"
    );

    // The scope is no longer complete: the production proof must refuse it
    // for the route-count reason, not the deadline.
    let negative_deadline = Instant::now() + Duration::from_secs(60);
    let error = backend
        .prove_active_scope(&receipt, vip, &[remote], Some(negative_deadline), None)
        .unwrap_err();
    assert!(
        error.kind() == io::ErrorKind::InvalidData
            && error
                .to_string()
                .contains("network configuration confirmation failed"),
        "the scope must no longer pass the active proof after the route removal: {error}"
    );

    // Cleanup: the receipt's objects are gone, the fixture transport device
    // survives. No witness exists for this fixture receipt, so the compatible
    // path applies, as the release itself calls it in this file (58816bc).
    backend.clean(&guard, &directory, &receipt, None).unwrap();
    backend.verify_xfrm_clear(&receipt).unwrap();

    let links = ip(&["-j", "link", "show"]);
    let links: serde_json::Value = serde_json::from_slice(&links.stdout).unwrap();
    assert!(
        links
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["ifname"] == "dummy0")
    );
    assert!(
        links
            .as_array()
            .unwrap()
            .iter()
            .all(|l| l["ifname"] != "vpnti1")
    );
}
