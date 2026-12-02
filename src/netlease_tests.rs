use super::*;
use std::{
    fs::{self, DirBuilder, Permissions},
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

fn ips<const N: usize>(list: [&str; N]) -> Vec<Ipv4Addr> {
    list.map(|text| text.parse().unwrap()).to_vec()
}

fn rr(text: &str) -> RouteRange {
    let (address, prefix) = text.split_once('/').unwrap();
    RouteRange::new(address.parse().unwrap(), prefix.parse().unwrap()).unwrap()
}

fn sc<const R: usize, const G: usize, const D: usize>(
    routes: [&str; R],
    gateways: [&str; G],
    dns_domains: [&str; D],
    default_dns: bool,
) -> LeaseScope {
    LeaseScope {
        routes: routes.iter().map(|route| rr(route)).collect(),
        gateways: ips(gateways),
        dns_domains: dns_domains
            .iter()
            .map(|domain| (*domain).to_owned())
            .collect(),
        default_dns,
        tun_ifindex: None,
    }
}

fn write_entry(registry: &Path, name: &str, payload: &[u8]) {
    let path = registry.join(name);
    fs::write(&path, payload).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
}

const VALID_IPSEC: &str = r#"{"v":1,"kind":"ipsec","routes":["10.0.0.0/8"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#;
const VALID_OVPN: &str = r#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":9}"#;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "vpnt-netlease-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn acquire(&self, wait: Duration) -> io::Result<NetworkGuard> {
        NetworkLock::acquire_test(&self.0, Instant::now() + wait)
    }

    fn lock(&self) -> NetworkGuard {
        self.acquire(Duration::from_secs(1)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn creates_private_stable_lock_and_releases_on_drop_and_unwind() {
    let f = Fixture::new();
    let path = f.0.join("network-write.lock");
    let lock = f.lock();
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    // Independent open file descriptions contend even within one process.
    let start = Instant::now();
    let wait = Duration::from_millis(30);
    assert!(matches!(f.acquire(wait), Err(e) if e.kind() == io::ErrorKind::TimedOut));
    assert!(start.elapsed() >= wait);
    drop(lock);
    assert!(
        std::panic::catch_unwind(|| {
            let _lock = f.lock();
            panic!("unwind while holding lock");
        })
        .is_err()
    );
    let _lock = f.lock();
    assert_eq!(fs::metadata(path).unwrap().ino(), meta.ino());
}

#[test]
fn rejects_insecure_lock_or_parent() {
    let f = Fixture::new();
    let path = f.0.join("network-write.lock");
    let target = f.0.join("target");
    fs::write(&target, []).unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
    symlink(&target, &path).unwrap();
    let wait = Duration::from_millis(100);
    assert!(f.acquire(wait).is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert!(f.acquire(wait).is_err());
    fs::remove_file(&target).unwrap();
    for mode in [0o640, 0o602] {
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        assert!(f.acquire(wait).is_err());
    }
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    let meta = fs::metadata(&path).unwrap();
    assert!(
        validate_file(
            &File::open(&path).unwrap(),
            meta.uid().wrapping_add(1),
            false
        )
        .is_err()
    );
    assert!(
        NetworkLock::acquire_at(
            &f.0,
            meta.uid().wrapping_add(1),
            meta.gid(),
            Instant::now() + wait
        )
        .is_err()
    );
    for mode in [0o720, 0o702] {
        fs::set_permissions(&f.0, Permissions::from_mode(mode)).unwrap();
        assert!(f.acquire(wait).is_err());
    }
    fs::set_permissions(&f.0, Permissions::from_mode(0o700)).unwrap();
    symlink(&f.0, &target).unwrap();
    assert!(NetworkLock::acquire_test(&target, Instant::now() + wait).is_err());
    drop(f.lock());
}

#[test]
fn publish_and_withdraw_use_canonical_private_entries() {
    let f = Fixture::new();
    let registry = f.0.join("tunnel-leases");
    let guard = f.lock();
    assert!(!guard.tunnels_present().unwrap());
    assert!(!registry.exists());
    for name in [
        "",
        ".",
        "Uppercase",
        "other/file",
        "é",
        "bad\0id",
        &"a".repeat(65),
    ] {
        assert_eq!(
            guard.register(name).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            guard.withdraw(name).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(!registry.exists());
    let name = "a".repeat(64);
    guard.register(&name).unwrap();
    assert!(guard.tunnels_present().unwrap());
    assert_eq!(fs::metadata(&registry).unwrap().mode() & 0o7777, 0o700);
    let meta = fs::metadata(registry.join(&name)).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(
        guard.register(&name).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::metadata(registry.join(&name)).unwrap().ino(),
        meta.ino()
    );
    guard.withdraw(&name).unwrap();
    guard.withdraw(&name).unwrap();
    assert!(!guard.tunnels_present().unwrap());
    assert!(registry.is_dir());
}

#[test]
fn registry_rejects_unsafe_directory_and_any_unsafe_entry() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    symlink(&f.0, &registry).unwrap();
    assert!(guard.tunnels_present().is_err());
    fs::remove_file(&registry).unwrap();
    DirBuilder::new().mode(0o700).create(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(guard.tunnels_present().is_err());
    fs::set_permissions(&registry, Permissions::from_mode(0o700)).unwrap();
    guard.register("valid").unwrap();
    let invalid = registry.join("invalid");
    symlink("valid", &invalid).unwrap();
    assert!(guard.tunnels_present().is_err());
    assert!(guard.withdraw("invalid").is_err());
    assert!(fs::symlink_metadata(&invalid).unwrap().is_symlink());
    fs::remove_file(&invalid).unwrap();
    fs::create_dir(&invalid).unwrap();
    assert!(guard.tunnels_present().is_err());
    fs::remove_dir(&invalid).unwrap();
    fs::hard_link(registry.join("valid"), &invalid).unwrap();
    assert!(guard.tunnels_present().is_err());
    fs::remove_file(&invalid).unwrap();
    fs::write(&invalid, []).unwrap();
    fs::set_permissions(&invalid, Permissions::from_mode(0o640)).unwrap();
    assert!(guard.tunnels_present().is_err());
    fs::remove_file(&invalid).unwrap();
    fs::rename(registry.join("valid"), registry.join("Invalid")).unwrap();
    assert!(guard.tunnels_present().is_err());
}

#[test]
fn empty_legacy_markers_stay_pending_and_block_setup() {
    let f = Fixture::new();
    let guard = f.lock();
    assert_eq!(guard.lease_state().unwrap(), LeaseState::default());
    guard.register("gen-a").unwrap();
    let state = guard.lease_state().unwrap();
    assert_eq!(state.pending, ["gen-a"]);
    assert!(state.ready.is_empty());
    assert!(state.malformed.is_empty());
    assert!(state.blocks_setup());
    assert!(guard.tunnels_present().unwrap());
}

#[test]
fn full_fortinet_gateway_set_survives_publication() {
    let fixture = Fixture::new();
    let guard = fixture.lock();
    let scope = LeaseScope {
        gateways: (1..=23)
            .map(|host| Ipv4Addr::new(192, 0, 2, host))
            .collect(),
        ..sc(["10.0.0.0/8"], [], ["example.test"], false)
    };
    guard.register("gen-f").unwrap();
    guard.publish("gen-f", LeaseKind::Fortinet, &scope).unwrap();

    let state = guard.lease_state().unwrap();
    assert!(!state.blocks_setup());
    assert_eq!(state.ready[0].scope, scope);
}

#[test]
fn publish_transitions_pending_in_place_and_retries_converge() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    let scope = sc(
        ["192.0.2.0/24", "10.0.0.0/8", "2.0.0.0/8"],
        ["198.51.100.2", "10.0.0.1", "2.0.0.1"],
        ["lab.example", "corp.example"],
        false,
    );
    assert_eq!(
        guard
            .publish("gen-a", LeaseKind::Ipsec, &scope)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    assert!(!registry.exists());
    guard.register("gen-a").unwrap();
    let inode = fs::metadata(registry.join("gen-a")).unwrap().ino();
    guard.publish("gen-a", LeaseKind::Ipsec, &scope).unwrap();
    let stored = fs::read(registry.join("gen-a")).unwrap();
    // Canonical order is numeric on addresses, lexicographic on domains.
    assert_eq!(
        stored,
        br#"{"v":1,"kind":"ipsec","routes":["2.0.0.0/8","10.0.0.0/8","192.0.2.0/24"],"gateways":["2.0.0.1","10.0.0.1","198.51.100.2"],"dns_domains":["corp.example","lab.example"],"default_dns":false,"tun_ifindex":null}"#
    );
    // The protective marker was never removed or replaced: same inode, one
    // link, no staging files in the registry.
    let meta = fs::metadata(registry.join("gen-a")).unwrap();
    assert_eq!(meta.ino(), inode);
    assert_eq!(meta.nlink(), 1);
    let mut names: Vec<String> = fs::read_dir(&registry)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["gen-a"]);
    // Order- and duplicate-independent retry converges on the same payload.
    guard
        .publish(
            "gen-a",
            LeaseKind::Ipsec,
            &sc(
                ["10.0.0.0/8", "2.0.0.0/8", "192.0.2.0/24", "10.0.0.0/8"],
                ["10.0.0.1", "2.0.0.1", "198.51.100.2"],
                ["lab.example", "lab.example", "corp.example"],
                false,
            ),
        )
        .unwrap();
    assert_eq!(fs::read(registry.join("gen-a")).unwrap(), stored);
    let state = guard.lease_state().unwrap();
    assert!(state.pending.is_empty());
    assert!(state.malformed.is_empty());
    assert_eq!(state.ready.len(), 1);
    assert_eq!(state.ready[0].name, "gen-a");
    assert_eq!(state.ready[0].kind, LeaseKind::Ipsec);
    assert_eq!(
        state.ready[0]
            .scope
            .routes
            .iter()
            .map(|range| (range.network(), range.prefix()))
            .collect::<Vec<_>>(),
        [
            (rr("2.0.0.0/8").network(), 8),
            (rr("10.0.0.0/8").network(), 8),
            (rr("192.0.2.0/24").network(), 24)
        ]
    );
    assert_eq!(
        state.ready[0].scope.gateways,
        ips(["2.0.0.1", "10.0.0.1", "198.51.100.2"])
    );
    assert_eq!(
        state.ready[0].scope.dns_domains,
        ["corp.example", "lab.example"]
    );
    assert!(!state.ready[0].scope.default_dns);
    assert_eq!(state.ready[0].scope.tun_ifindex, None);
    assert!(!state.blocks_setup());
    // Existing callers keep blocking on any entry, ready claims included.
    assert!(guard.tunnels_present().unwrap());
    // A published claim is immutable under its generation name.
    assert_eq!(
        guard
            .publish(
                "gen-a",
                LeaseKind::Fortinet,
                &sc(["198.51.100.0/24"], ["203.0.113.9"], [], false)
            )
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(registry.join("gen-a")).unwrap(), stored);
}

#[test]
fn inventory_lists_two_kinds_and_withdrawal_touches_only_its_generation() {
    let f = Fixture::new();
    let guard = f.lock();
    let ipsec = sc(["10.0.0.0/8"], ["198.51.100.2"], ["corp.example"], false);
    // Built in canonical order: the decoded claim must compare equal to it.
    let fortinet = sc(["172.16.0.0/12"], ["203.0.113.4", "203.0.113.5"], [], true);
    guard.register("ipsec-gen").unwrap();
    guard
        .publish("ipsec-gen", LeaseKind::Ipsec, &ipsec)
        .unwrap();
    guard.register("fortinet-gen").unwrap();
    guard
        .publish("fortinet-gen", LeaseKind::Fortinet, &fortinet)
        .unwrap();
    let state = guard.lease_state().unwrap();
    assert!(state.pending.is_empty());
    assert!(state.malformed.is_empty());
    assert_eq!(
        state
            .ready
            .iter()
            .map(|claim| claim.name.as_str())
            .collect::<Vec<_>>(),
        ["fortinet-gen", "ipsec-gen"]
    );
    assert_eq!(
        state
            .ready
            .iter()
            .map(|claim| claim.kind)
            .collect::<Vec<_>>(),
        [LeaseKind::Fortinet, LeaseKind::Ipsec]
    );
    assert_eq!(state.ready[0].scope, fortinet);
    assert_eq!(state.ready[1].scope, ipsec);
    assert!(!state.blocks_setup());
    assert!(guard.tunnels_present().unwrap());
    // Independent withdrawal: the sibling claim survives, still blocking.
    guard.withdraw("ipsec-gen").unwrap();
    let state = guard.lease_state().unwrap();
    assert_eq!(state.ready.len(), 1);
    assert_eq!(state.ready[0].name, "fortinet-gen");
    assert_eq!(state.ready[0].kind, LeaseKind::Fortinet);
    assert_eq!(state.ready[0].scope, fortinet);
    assert!(guard.tunnels_present().unwrap());
    guard.withdraw("fortinet-gen").unwrap();
    assert_eq!(guard.lease_state().unwrap(), LeaseState::default());
    assert!(!guard.tunnels_present().unwrap());
}

#[test]
fn malformed_registry_state_blocks_even_beside_valid_claims() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    guard.register("valid").unwrap();
    // The ready anchor is a canonical ipsec claim written straight to disk.
    write_entry(&registry, "valid", VALID_IPSEC.as_bytes());
    let payloads: [(&str, &[u8]); _] = [
        ("bad-version", br#"{"v":2,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("bare-number", b"42"),
        ("dns-desc-order", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["b.test","a.test"],"default_dns":false,"tun_ifindex":null}"#),
        ("dns-duplicate", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["a.test","a.test"],"default_dns":false,"tun_ifindex":null}"#),
        ("dns-empty-string", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[""],"default_dns":false,"tun_ifindex":null}"#),
        ("domain-edge-hyphen", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["-a.test"],"default_dns":false,"tun_ifindex":null}"#),
        ("domain-empty-label", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["a..b"],"default_dns":false,"tun_ifindex":null}"#),
        ("domain-space", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["exa mple.test"],"default_dns":false,"tun_ifindex":null}"#),
        ("domain-underscore", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["a_b.test"],"default_dns":false,"tun_ifindex":null}"#),
        ("domain-upper", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":["Example.test"],"default_dns":false,"tun_ifindex":null}"#),
        ("dup-field", br#"{"v":1,"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-broadcast", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["255.255.255.255"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-desc-order", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.3","198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-duplicate", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2","198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-empty", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":[],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-loopback", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["127.0.0.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-multicast", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["224.0.0.5"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("gw-unspecified", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["0.0.0.0"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("ifindex-float", br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":9.5}"#),
        ("ifindex-negative", br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":-9}"#),
        ("ifindex-overflow", br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":4294967296}"#),
        ("ifindex-string", br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":"9"}"#),
        ("ipsec-ifindex", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":7}"#),
        ("kind-unknown", br#"{"v":1,"kind":"wireguard","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("kind-upper", br#"{"v":1,"kind":"IPSEC","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("missing-fields", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":[],"default_dns":false}"#),
        ("not-object", b"[1,2,3]"),
        ("null-literal", b"null"),
        ("old-text-format", b"vpnt-lease/1\nkind=ipsec\ngw=192.0.2.1\n"),
        ("openvpn-null-ifindex", br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("openvpn-zero-ifindex", br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":0}"#),
        ("route-double-slash", br#"{"v":1,"kind":"ipsec","routes":["10.0.0.0/8/8"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-empty", br#"{"v":1,"kind":"ipsec","routes":[""],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-no-prefix", br#"{"v":1,"kind":"ipsec","routes":["10.0.0.0"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-noncanonical", br#"{"v":1,"kind":"ipsec","routes":["10.0.0.1/8"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-over-prefix", br#"{"v":1,"kind":"ipsec","routes":["10.0.0.0/33"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-zero-octet", br#"{"v":1,"kind":"ipsec","routes":["010.0.0.0/8"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-zero-prefix", br#"{"v":1,"kind":"ipsec","routes":["0.0.0.0/0"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("route-zero-prefix-digits", br#"{"v":1,"kind":"ipsec","routes":["10.0.0.0/08"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#),
        ("spacing", br#"{"v": 1, "kind": "ipsec", "routes": [], "gateways": ["198.51.100.2"], "dns_domains": [], "default_dns": false, "tun_ifindex": null}"#),
        ("trailing-garbage", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null} {}"#),
        ("truncated-json", br#"{"v":1,"kind":"ipsec","routes":["10.0.0.0/8"],"gatewa"#),
        ("unknown-field", br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null,"owner":1000}"#),
    ];
    for (name, payload) in payloads {
        write_entry(&registry, name, payload);
    }
    write_entry(&registry, "oversized", &vec![b'x'; PAYLOAD_LIMIT + 1]);
    write_entry(&registry, "partial-write", &VALID_OVPN.as_bytes()[..24]);
    // The openvpn payload is only valid under a TunName key.
    write_entry(&registry, "gen-o", VALID_OVPN.as_bytes());
    // A route count past the contract bound never becomes compatible.
    let many: Vec<String> = (0..289).map(|i| format!("10.{}.0.0/16", i + 1)).collect();
    write_entry(
        &registry,
        "route-count-bounds",
        format!(
            r#"{{"v":1,"kind":"ipsec","routes":[{}],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}}"#,
            many.iter().map(|r| format!(r#""{r}""#)).collect::<Vec<_>>().join(",")
        )
        .as_bytes(),
    );
    let state = guard.lease_state().unwrap();
    assert_eq!(state.malformed.len(), payloads.len() + 4);
    for (name, _) in payloads {
        assert!(state.malformed.iter().any(|entry| entry == name), "{name}");
    }
    for name in ["oversized", "partial-write", "gen-o", "route-count-bounds"] {
        assert!(state.malformed.iter().any(|entry| entry == name), "{name}");
    }
    assert_eq!(state.ready.len(), 1);
    assert_eq!(state.ready[0].name, "valid");
    assert!(state.pending.is_empty());
    // Fail closed: malformed state blocks setup even beside valid claims.
    assert!(state.blocks_setup());
    assert!(guard.tunnels_present().unwrap());
    // Publishing or suspending over malformed state is refused, never repaired.
    for name in ["unknown-field", "oversized", "gen-o"] {
        assert_eq!(
            guard
                .publish(name, LeaseKind::Ipsec, &sc([], ["192.0.2.9"], [], false))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
            "{name}"
        );
        assert_eq!(
            guard.suspend(name).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "{name}"
        );
    }
    // Recovery is withdrawal by generation name, then re-registration.
    guard.withdraw("unknown-field").unwrap();
    guard.register("unknown-field").unwrap();
    assert_eq!(
        fs::metadata(registry.join("unknown-field")).unwrap().len(),
        0
    );
    guard
        .publish(
            "unknown-field",
            LeaseKind::Ipsec,
            &sc(["192.0.2.0/24"], ["192.0.2.9"], [], false),
        )
        .unwrap();
    let state = guard.lease_state().unwrap();
    assert!(!state.malformed.contains(&"unknown-field".to_owned()));
    assert_eq!(state.ready.len(), 2);
    assert!(state.blocks_setup()); // still surrounded by malformed entries
}

#[test]
fn publish_rejects_unusable_inputs_before_touching_the_entry() {
    let f = Fixture::new();
    let guard = f.lock();
    guard.register("gen-b").unwrap();
    let mut too_many_routes = Vec::new();
    for index in 0..MAX_ROUTES + 1 {
        too_many_routes.push(
            RouteRange::new(Ipv4Addr::new(10, (index >> 8) as u8, index as u8, 0), 24).unwrap(),
        );
    }
    let mut too_many_gateways = Vec::new();
    for index in 0..=MAX_GATEWAYS as u8 {
        too_many_gateways.push(Ipv4Addr::new(203, 0, 113, index + 1));
    }
    let too_many_domains: Vec<String> = (0..=MAX_DNS_DOMAINS)
        .map(|index| format!("d{index}.test"))
        .collect();
    let long_label = "a".repeat(64);
    for bad in [
        sc([], [], [], false),
        sc(["10.0.0.0/8"], ["0.0.0.0"], [], false),
        sc(["10.0.0.0/8"], ["127.0.0.1"], [], false),
        sc(["10.0.0.0/8"], ["224.0.0.5"], [], false),
        sc(["10.0.0.0/8"], ["255.255.255.255"], [], false),
        LeaseScope {
            routes: too_many_routes,
            gateways: ips(["198.51.100.2"]),
            dns_domains: vec![],
            default_dns: false,
            tun_ifindex: None,
        },
        LeaseScope {
            routes: vec![],
            gateways: too_many_gateways,
            dns_domains: vec![],
            default_dns: false,
            tun_ifindex: None,
        },
        LeaseScope {
            routes: vec![],
            gateways: ips(["198.51.100.2"]),
            dns_domains: too_many_domains,
            default_dns: false,
            tun_ifindex: None,
        },
        sc(["10.0.0.0/8"], ["198.51.100.2"], ["Example.test"], false),
        sc(["10.0.0.0/8"], ["198.51.100.2"], ["-a.test"], false),
        sc(["10.0.0.0/8"], ["198.51.100.2"], ["a..b"], false),
        sc(["10.0.0.0/8"], ["198.51.100.2"], ["a_b.test"], false),
        sc(["10.0.0.0/8"], ["198.51.100.2"], [&long_label], false),
    ] {
        assert_eq!(
            guard
                .publish("gen-b", LeaseKind::Ipsec, &bad)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        guard
            .publish(
                "Bad Name",
                LeaseKind::Ipsec,
                &sc([], ["192.0.2.1"], [], false)
            )
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    // The marker is still pending and publishable afterwards.
    let state = guard.lease_state().unwrap();
    assert_eq!(state.pending, ["gen-b"]);
    assert_eq!(
        fs::metadata(f.0.join("tunnel-leases/gen-b")).unwrap().len(),
        0
    );
    guard
        .publish(
            "gen-b",
            LeaseKind::Ipsec,
            &sc(["10.0.0.0/8"], ["198.51.100.2"], [], false),
        )
        .unwrap();
    assert_eq!(
        fs::read(f.0.join("tunnel-leases/gen-b")).unwrap(),
        br#"{"v":1,"kind":"ipsec","routes":["10.0.0.0/8"],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":null}"#
    );
}

#[test]
fn route_range_normalizes_and_bounds() {
    let wide = rr("10.1.2.3/8");
    assert_eq!(wide.network(), rr("10.0.0.0/8").network());
    assert_eq!(wide.prefix(), 8);
    assert!(wide.contains(Ipv4Addr::new(10, 255, 255, 255)));
    assert!(!wide.contains(Ipv4Addr::new(11, 0, 0, 0)));
    let host = rr("203.0.113.7/32");
    assert!(host.contains(Ipv4Addr::new(203, 0, 113, 7)));
    assert!(!host.contains(Ipv4Addr::new(203, 0, 113, 8)));
    for prefix in [0, 33, 64, 255] {
        assert_eq!(
            RouteRange::new(Ipv4Addr::new(10, 0, 0, 0), prefix)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    // The full-space (root) projection covers every address exactly once.
    let low = rr("0.0.0.0/1");
    let high = rr("128.0.0.0/1");
    for address in [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(127, 255, 255, 255),
        Ipv4Addr::new(128, 0, 0, 0),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(
            low.contains(address) ^ high.contains(address),
            "{address} missed the projection"
        );
    }
    assert!(low.overlaps(&rr("127.0.0.1/32")));
    assert!(!low.overlaps(&high));
    assert!(low.overlaps(&low));
    assert!(!rr("10.0.0.0/8").overlaps(&rr("11.0.0.0/8")));
    assert!(rr("10.0.0.0/8").overlaps(&rr("10.255.0.0/16")));
}

#[test]
fn root_scope_projection_conflicts_with_every_capture() {
    let root = sc(
        ["0.0.0.0/1", "128.0.0.0/1"],
        ["203.0.113.1"],
        ["corp.example"],
        false,
    );
    let sibling = sc(["10.5.0.0/16"], ["198.51.100.2"], ["lab.example"], false);
    assert!(root.conflicts(&sibling));
    assert!(sibling.conflicts(&root));
    // Even a route-less sibling conflicts: the projection captures its gateway.
    let routeless = sc([], ["198.51.100.2"], [], false);
    assert!(root.conflicts(&routeless));
    assert!(routeless.conflicts(&root));
    // Control: a scope that captures nothing conflicts with nothing.
    let empty = sc([], [], [], false);
    assert!(!root.conflicts(&empty));
    assert!(!empty.conflicts(&root));
}

#[test]
fn reverse_gateway_capture_conflicts() {
    // A route range over the sibling's physical gateway captures its transport.
    let watcher = sc(["198.51.100.7/32"], ["203.0.113.1"], [], false);
    let walker = sc(["10.9.0.0/16"], ["198.51.100.7"], [], false);
    assert!(watcher.conflicts(&walker));
    assert!(walker.conflicts(&watcher));
    // Gateway-to-gateway equality, the common physical egress, is permitted.
    let twin = sc(["10.2.0.0/16"], ["203.0.113.1"], [], false);
    assert!(!watcher.conflicts(&twin));
    assert!(!twin.conflicts(&watcher));
    // Route identity over distinct space does not conflict.
    assert!(!watcher.conflicts(&sc(["10.9.0.0/16"], ["203.0.113.9"], [], false)));
}

#[test]
fn dns_conflicts_use_label_suffix_and_global() {
    let parent = sc([], [], ["example.com"], false);
    let child = sc([], [], ["sub.example.com"], false);
    assert!(parent.conflicts(&child));
    assert!(child.conflicts(&parent));
    assert!(parent.conflicts(&sc([], [], ["example.com"], false)));
    // A non-label substring is not a routing suffix.
    let stranger = sc([], [], ["notexample.com"], false);
    assert!(!parent.conflicts(&stranger));
    assert!(!stranger.conflicts(&parent));
    assert!(!parent.conflicts(&sc([], [], ["other.org"], false)));
    // Global DNS claims conflict with any DNS claim of the other side.
    let global = sc([], [], [], true);
    assert!(global.conflicts(&parent));
    assert!(parent.conflicts(&global));
    assert!(global.conflicts(&sc([], [], [], true)));
    // Global alone against a DNS-free scope does not conflict.
    assert!(!global.conflicts(&sc(["10.9.0.0/16"], ["203.0.113.2"], [], false)));
    assert!(!sc([], [], [], false).conflicts(&parent));
}

#[test]
fn openvpn_claims_require_tun_name_key_and_nonzero_ifindex() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    let base = |tun_ifindex| LeaseScope {
        routes: vec![rr("10.64.0.1/32")],
        gateways: ips(["198.51.100.1"]),
        dns_domains: vec![],
        default_dns: false,
        tun_ifindex,
    };
    // Names that cannot back an OpenVPN claim are refused before any state.
    for name in ["gen-x", "vpnt", "vpnt07", "vpnt100", "vpntA", "tun0"] {
        assert_eq!(
            guard
                .publish(name, LeaseKind::Openvpn, &base(Some(9)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
            "{name}"
        );
    }
    guard.register("vpnt7").unwrap();
    for missing in [None, Some(0)] {
        assert_eq!(
            guard
                .publish("vpnt7", LeaseKind::Openvpn, &base(missing))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for kind in [LeaseKind::Ipsec, LeaseKind::Fortinet] {
        assert_eq!(
            guard
                .publish("vpnt7", kind, &base(Some(9)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    guard
        .publish("vpnt7", LeaseKind::Openvpn, &base(Some(9)))
        .unwrap();
    let state = guard.lease_state().unwrap();
    assert_eq!(state.ready[0].name, "vpnt7");
    assert_eq!(state.ready[0].kind, LeaseKind::Openvpn);
    assert_eq!(state.ready[0].scope.tun_ifindex, Some(9));
    assert_eq!(
        fs::read(registry.join("vpnt7")).unwrap(),
        VALID_OVPN.as_bytes()
    );
    // The ifindex also has to be nonzero and kind-consistent on disk.
    write_entry(
        &registry,
        "ipsec-i",
        br#"{"v":1,"kind":"ipsec","routes":[],"gateways":["198.51.100.2"],"dns_domains":[],"default_dns":false,"tun_ifindex":3}"#,
    );
    guard.register("gen-p").unwrap();
    guard
        .publish(
            "gen-p",
            LeaseKind::Ipsec,
            &sc([], ["198.51.100.2"], [], false),
        )
        .unwrap();
    guard.suspend("gen-p").unwrap();
    write_entry(
        &registry,
        "gen-p",
        br#"{"v":1,"kind":"openvpn","routes":["10.64.0.1/32"],"gateways":["198.51.100.1"],"dns_domains":[],"default_dns":false,"tun_ifindex":0}"#,
    );
    let state = guard.lease_state().unwrap();
    assert!(state.malformed.iter().any(|entry| entry == "ipsec-i"));
    assert!(state.malformed.iter().any(|entry| entry == "gen-p"));
}

#[test]
fn suspend_returns_ready_claim_to_pending_without_gap() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    // Nothing exists yet: suspend is an idempotent no-op, matching withdraw.
    guard.suspend("gen-s").unwrap();
    assert!(!registry.exists());
    guard.register("gen-s").unwrap();
    let inode = fs::metadata(registry.join("gen-s")).unwrap().ino();
    let first = sc(["10.0.0.0/8"], ["198.51.100.2"], [], false);
    guard.publish("gen-s", LeaseKind::Ipsec, &first).unwrap();
    guard.suspend("gen-s").unwrap();
    // The protective marker stays in place: same inode, one link, now empty.
    let meta = fs::metadata(registry.join("gen-s")).unwrap();
    assert_eq!(meta.ino(), inode);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.len(), 0);
    let state = guard.lease_state().unwrap();
    assert_eq!(state.pending, ["gen-s"]);
    assert!(state.ready.is_empty());
    assert!(state.blocks_setup());
    assert!(guard.tunnels_present().unwrap());
    // Reconfiguration republishes into the retained marker without a register.
    let second = sc(["192.0.2.0/24"], ["198.51.100.2"], ["corp.example"], false);
    guard.publish("gen-s", LeaseKind::Ipsec, &second).unwrap();
    assert_eq!(guard.lease_state().unwrap().ready[0].scope, second);
    // Suspend is safe to repeat, and after withdrawal again a no-op.
    guard.suspend("gen-s").unwrap();
    guard.suspend("gen-s").unwrap();
    guard.withdraw("gen-s").unwrap();
    guard.suspend("gen-s").unwrap();
}

#[test]
fn suspend_refuses_unvalidated_and_unsafe_entries() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    guard.register("gen-v").unwrap();
    guard
        .publish(
            "gen-v",
            LeaseKind::Ipsec,
            &sc([], ["198.51.100.2"], [], false),
        )
        .unwrap();
    let link = registry.join("linked");
    symlink("gen-v", &link).unwrap();
    assert!(guard.suspend("linked").is_err());
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    fs::remove_file(&link).unwrap();
    write_entry(&registry, "gen-m", &VALID_OVPN.as_bytes()[..24]);
    assert_eq!(
        guard.suspend("gen-m").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    // Unvalidated content survives the refusal untouched.
    assert_eq!(
        fs::read(registry.join("gen-m")).unwrap(),
        &VALID_OVPN.as_bytes()[..24]
    );
    let state = guard.lease_state().unwrap();
    assert_eq!(state.ready.len(), 1);
    assert_eq!(state.ready[0].name, "gen-v");
}

#[test]
fn lease_state_fails_closed_on_unsafe_entries() {
    let f = Fixture::new();
    let guard = f.lock();
    let registry = f.0.join("tunnel-leases");
    guard.register("gen-c").unwrap();
    guard
        .publish(
            "gen-c",
            LeaseKind::Ipsec,
            &sc([], ["198.51.100.2"], [], false),
        )
        .unwrap();
    let link = registry.join("linked");
    symlink("gen-c", &link).unwrap();
    assert!(guard.lease_state().is_err());
    assert!(
        guard
            .publish(
                "linked",
                LeaseKind::Ipsec,
                &sc([], ["192.0.2.5"], [], false)
            )
            .is_err()
    );
    assert!(guard.suspend("linked").is_err());
    fs::remove_file(&link).unwrap();
    let duplicate = registry.join("duplicated");
    fs::hard_link(registry.join("gen-c"), &duplicate).unwrap();
    assert!(guard.lease_state().is_err());
    fs::remove_file(&duplicate).unwrap();
    // The real claim survived every refusal.
    let state = guard.lease_state().unwrap();
    assert_eq!(state.ready.len(), 1);
    assert_eq!(state.ready[0].name, "gen-c");
}
