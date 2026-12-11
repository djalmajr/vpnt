use super::*;
use crate::netd::protocol::{Request, parse_request};
use serde_json::json;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

fn config(servers: &str, domains: &str) -> Config {
    let wire = format!(
        r#"{{"op":"configure","ifname":"vpnt0","address":"10.9.0.2","prefix":24,"mtu":1400,"routes":[{{"network":"10.0.0.0","prefix":8}},{{"network":"172.16.0.0","prefix":12}}],"dns":{{"servers":{servers},"domains":{domains}}}}}"#
    );
    let Request::Configure(c) = parse_request(format!("{wire}\n").as_bytes()).unwrap() else {
        panic!()
    };
    c.validate().unwrap()
}

#[test]
fn narrower_partner_routes_require_live_owned_link_and_exact_kernel_shape() {
    let name = "0123456789abcdef0123456789abcdef";
    let partner = LeaseClaim {
        kind: LeaseKind::Fortinet,
        name: name.into(),
        scope: Default::default(),
    };
    let links = json!([{
        "ifname": "vpntp1", "ifindex": 17, "ifalias": format!("vpnt:{name}"),
        "link_type": "ppp", "flags": ["UP", "POINTOPOINT"]
    }]);
    let routes = json!([
        {"dst":"10.50.60.0/24", "dev":"vpntp1", "table":"main", "type":"unicast",
         "protocol":"boot", "scope":"link"},
        {"dst":"10.99.0.2", "dev":"vpntp1", "table":"local", "type":"local",
         "protocol":"kernel", "scope":"host", "prefsrc":"10.99.0.2"},
    ]);
    let expected = [
        RouteRange::new("10.50.60.0".parse().unwrap(), 24).unwrap(),
        RouteRange::new("10.99.0.2".parse().unwrap(), 32).unwrap(),
    ];
    let matches = |links: &serde_json::Value, routes: &serde_json::Value| {
        let links: Vec<PartnerLink> = serde_json::from_value(links.clone()).unwrap();
        let routes: Vec<PartnerRoute> = serde_json::from_value(routes.clone()).unwrap();
        partner_routes_match(&links, &routes, &partner, &expected)
    };
    assert!(matches(&links, &routes));
    let mut bad = links.clone();
    bad[0]["ifalias"] = json!("vpnt:fedcba9876543210fedcba9876543210");
    assert!(!matches(&bad, &routes));
    let mut bad = links.clone();
    bad[0]["flags"] = json!(["POINTOPOINT"]);
    assert!(!matches(&bad, &routes));
    let mut bad = routes.clone();
    bad[0]["gateway"] = json!("192.0.2.1");
    assert!(!matches(&links, &bad));
    let mut bad = routes.clone();
    // A peer's technical kernel route is never a precedented destination.
    bad[1]["table"] = json!("main");
    bad[1]["scope"] = json!("link");
    bad[1]["type"] = json!("unicast");
    assert!(!matches(&links, &bad));
    let mut bad = routes.clone();
    bad.as_array_mut().unwrap().push(routes[0].clone());
    assert!(!matches(&links, &bad));
    let mut bad = routes.clone();
    let mut competitor = routes[0].clone();
    competitor["dev"] = json!("eth0");
    bad.as_array_mut().unwrap().push(competitor);
    assert!(!matches(&links, &bad));
}
#[test]
fn exact_argv_and_dns_branches() {
    let name = TunName::parse("vpnt0").unwrap();
    assert_eq!(
        create_args(&name, 1234),
        [
            "tuntap", "add", "dev", "vpnt0", "mode", "tun", "user", "1234"
        ]
    );
    assert_eq!(
        alias_args(&name),
        ["link", "set", "dev", "vpnt0", "alias", "vpnt-helper"]
    );
    assert_eq!(
        exact_route_args("10.0.0.0/8"),
        [
            "-j",
            "route",
            "show",
            "exact",
            "10.0.0.0/8",
            "table",
            "main"
        ]
    );
    assert_eq!(delete_args(&name), ["link", "del", "dev", "vpnt0"]);
    assert_eq!(existing_args(), ["-j", "-d", "link", "show"]);
    let c = config(r#"["10.200.0.1","1.1.1.1"]"#, r#"["corp","example.org"]"#);
    let commands = configure_commands(&c);
    let actual: Vec<_> = commands
        .iter()
        .map(|c| (c.dns, c.args.iter().map(String::as_str).collect::<Vec<_>>()))
        .collect();
    assert_eq!(
        actual,
        vec![
            (false, vec!["addr", "flush", "dev", "vpnt0"]),
            (false, vec!["route", "flush", "dev", "vpnt0"]),
            (
                false,
                vec!["link", "set", "dev", "vpnt0", "mtu", "1400", "up"]
            ),
            (false, vec!["addr", "add", "10.9.0.2/24", "dev", "vpnt0"]),
            (false, vec!["route", "add", "10.0.0.0/8", "dev", "vpnt0"]),
            (false, vec!["route", "add", "172.16.0.0/12", "dev", "vpnt0"]),
            (true, vec!["revert", "vpnt0"]),
            (true, vec!["dns", "vpnt0", "10.200.0.1", "1.1.1.1"]),
            (true, vec!["domain", "vpnt0", "~corp", "~example.org"]),
            (true, vec!["default-route", "vpnt0", "false"]),
        ]
    );
    // Servers without domains: the old routing domains are cleared by the
    // revert and none are set again.
    let commands = configure_commands(&config(r#"["1.1.1.1"]"#, "[]"));
    let dns: Vec<_> = commands
        .iter()
        .filter(|c| c.dns)
        .map(|c| c.args.iter().map(String::as_str).collect::<Vec<_>>())
        .collect();
    assert_eq!(
        dns,
        vec![
            vec!["revert", "vpnt0"],
            vec!["dns", "vpnt0", "1.1.1.1"],
            vec!["default-route", "vpnt0", "true"],
        ]
    );
    let commands = configure_commands(&config("[]", "[]"));
    assert_eq!(commands.len(), 7);
    assert!(commands.last().unwrap().dns);
    assert_eq!(commands.last().unwrap().args, ["revert", "vpnt0"]);
}
#[test]
fn existing_filters_names_and_rejects_malformed_output() {
    let names=parse_existing(r#"[{"ifindex":42,"ifname":"vpnt0"},{"ifindex":42,"ifname":"eth0"},{"ifindex":42,"ifname":"vpnt99"},{"ifindex":42,"ifname":"vpnt00"},{"ifindex":42,"ifname":"vpnt123"},{"ifindex":42,"ifname":"vpnt١"}]"#.as_bytes()).unwrap();
    assert_eq!(
        names
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["vpnt0", "vpnt99"]
    );
    for bytes in [
        b"{}".as_slice(),
        b"garbage",
        b"[{}]",
        br#"[{"ifname":"vpnt0"}]"#,
        br#"[{"ifindex":0,"ifname":"vpnt0"}]"#,
        b"[{\"ifname\":3}]",
        b"[{\"ifname\":\"vpnt0\"},{}]",
    ] {
        assert!(parse_existing(bytes).is_err());
    }
}
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "vpnt-netd-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.0.join(name);
        crate::test_support::write_script(&path, &format!("#!/bin/sh\n{body}\n"));
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn execution_stops_on_failure_and_delete_ignores_dns_failure() {
    let f = Fixture::new();
    let log = f.0.join("argv");
    let ip = f.script(
        "ip",
        &format!(
            "printf '%s\\n' \"$*\" >> '{}'\n[ \"$1 $2\" != 'route flush' ]",
            log.display()
        ),
    );
    let dns = f.script("dns", "exit 9");
    let backend = IpRoute::with_paths(ip, dns, Duration::from_secs(1));
    let error = backend.configure(&config("[]", "[]")).unwrap_err();
    assert!(error.to_string().contains("ip"));
    assert!(error.to_string().contains('1'));
    assert_eq!(
        fs::read_to_string(&log).unwrap(),
        "addr flush dev vpnt0\nroute flush dev vpnt0\n"
    );
    backend
        .delete_tun(&TunName::parse("vpnt0").unwrap())
        .unwrap();
    assert!(
        fs::read_to_string(&log)
            .unwrap()
            .ends_with("link del dev vpnt0\n")
    );
}
#[test]
fn runner_clears_environment_captures_output_and_does_not_echo_stderr() {
    let f = Fixture::new();
    let ip=f.script("ip", "[ \"$LC_ALL\" = C ] || exit 2\n[ -z \"${HOME+x}\" ] || exit 3\n[ -z \"${XDG_CONFIG_HOME+x}\" ] || exit 4\n[ -z \"${TMPDIR+x}\" ] || exit 5\n[ -z \"${USERPROFILE+x}\" ] || exit 6\nprintf '[{\"ifindex\":42,\"ifname\":\"vpnt0\"}]'");
    let backend = IpRoute::with_paths(ip, f.0.join("unused"), Duration::from_secs(1));
    assert_eq!(backend.existing().unwrap()[0].name.as_str(), "vpnt0");
    let bad = f.script("bad", "printf 'private-client-input' >&2\nexit 7");
    let backend = IpRoute::with_paths(bad, f.0.join("unused"), Duration::from_secs(1));
    let message = backend.existing().unwrap_err().to_string();
    assert!(!message.contains("private-client-input"));
    assert!(message.len() <= 256);
}
#[test]
fn runner_enforces_deadline_and_drains_full_pipes() {
    let f = Fixture::new();
    let ip = f.script("ip", "while :; do :; done");
    let backend = IpRoute::with_paths(ip, f.0.join("unused"), Duration::from_millis(30));
    let start = Instant::now();
    assert_eq!(
        backend.existing().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    let ip=f.script("flood","i=0; while [ \"$i\" -lt 10000 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n' >&2; i=$((i+1)); done\nprintf '[]'");
    assert!(
        IpRoute::with_paths(ip, f.0.join("unused"), Duration::from_secs(3))
            .existing()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn backend_revalidates_public_config_before_any_effect() {
    let f = Fixture::new();
    let ip = f.script("never", "exit 99");
    let backend = IpRoute::with_paths(ip.clone(), ip, Duration::from_secs(1));
    let mut c = config("[]", "[]");
    c.mtu = 575;
    assert_eq!(
        backend.configure(&c).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn create_marks_tun_and_rolls_back_if_alias_fails() {
    for fail_rollback in [false, true] {
        let f = Fixture::new();
        let log = f.0.join("argv");
        let name = TunName::parse("vpnt0").unwrap();
        let ip = f.script(
            "ip",
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
case "$1 $2" in
    "-j -d") printf '%s' '[{{"ifindex":67,"ifname":"vpnt0","linkinfo":{{"info_kind":"tun"}}}}]' ;;
    "link set") exit 3 ;;
    "link del") exit {} ;;
esac"#,
                log.display(),
                u8::from(fail_rollback)
            ),
        );
        let backend = IpRoute::with_paths(ip, f.0.join("unused"), Duration::from_secs(1));
        let err = backend.create_tun(&name, 1000).unwrap_err();
        let partial = err
            .get_ref()
            .and_then(|err| err.downcast_ref::<PartialCreate>());
        if fail_rollback {
            let partial = partial.expect("create and rollback failed");
            assert_eq!(partial.ifindex.get(), 67);
            assert!(partial.alias.to_string().contains("status: 3"));
            assert!(partial.rollback.to_string().contains("status: 1"));
        } else {
            assert!(partial.is_none());
        }
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "tuntap add dev vpnt0 mode tun user 1000\n-j -d link show dev vpnt0\nlink set dev vpnt0 alias vpnt-helper\nlink del dev vpnt0\n"
        );
    }
}
#[test]
fn exact_route_lookup_controls_add_and_preserves_foreign_routes() {
    let f = Fixture::new();
    let log = f.0.join("argv");
    let answers = f.0.join("routes");
    let ip = f.script(
        "ip",
        &format!(
            "printf '%s\n' \"$*\" >> '{}'\nif [ \"$1\" = -j ]; then /usr/bin/cat '{}'; fi",
            log.display(),
            answers.display()
        ),
    );
    let dns = f.script("dns", "exit 0");
    let backend = IpRoute::with_paths(ip, dns, Duration::from_secs(1));
    let mut config = config("[]", "[]");
    config.routes.truncate(1);
    for (response, conflict, add) in [
        ("[]", false, true),
        (r#"[{"dev":"vpnt0"}]"#, false, false),
        (r#"[{"dev":"vpnt0"},{"dev":"lo"}]"#, true, false),
        (r#"[{"type":"blackhole"}]"#, true, false),
    ] {
        fs::write(&answers, response).unwrap();
        fs::write(&log, "").unwrap();
        let result = backend.configure(&config);
        if conflict {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        } else {
            result.unwrap();
        }
        let commands = fs::read_to_string(&log).unwrap();
        let expected = "addr flush dev vpnt0\nroute flush dev vpnt0\nlink set dev vpnt0 mtu 1400 up\naddr add 10.9.0.2/24 dev vpnt0\n-j route show exact 10.0.0.0/8 table main\n";
        assert_eq!(
            commands,
            if add {
                format!("{expected}route add 10.0.0.0/8 dev vpnt0\n")
            } else {
                expected.to_string()
            }
        );
    }
}

#[test]
fn only_tun_with_exact_alias_is_owned() {
    let entries = parse_existing(br#"[{"ifindex":42,"ifname":"vpnt0","ifalias":"vpnt-helper","linkinfo":{"info_kind":"tun"}},{"ifindex":42,"ifname":"vpnt1","linkinfo":{"info_kind":"tun"}},{"ifindex":42,"ifname":"vpnt2","ifalias":"vpnt-helper","linkinfo":{"info_kind":"dummy"}},{"ifindex":42,"ifname":"vpnt3","ifalias":"vpnt-helper-extra","linkinfo":{"info_kind":"tun"}}]"#).unwrap();
    assert_eq!(
        entries
            .into_iter()
            .map(|entry| entry.owned)
            .collect::<Vec<_>>(),
        [true, false, false, false]
    );
}

#[test]
fn transport_egress_parses_kernel_shapes() {
    let destination: std::net::Ipv4Addr = "198.51.100.7".parse().unwrap();
    assert_eq!(
        route_get_args(destination),
        ["-j", "-4", "route", "get", "198.51.100.7"]
    );
    // Routed destination: egress device plus the next hop to compare against.
    assert_eq!(
        parse_route_get(
            br#"[{"from":"192.0.2.1","to":"198.51.100.7","via":"192.0.2.2","dev":"wlan0"}]"#
        )
        .unwrap(),
        Some(Egress {
            dev: "wlan0".to_string(),
            via: Some("192.0.2.2".parse().unwrap()),
            src: None,
        })
    );
    // The current iproute2 JSON names the same next hop `gateway` and adds
    // the IPv4 preferred source: both are physical facts to protect.
    assert_eq!(
        parse_route_get(
            br#"[{"dst":"198.51.100.7","gateway":"10.66.0.2","dev":"vpnt7","prefsrc":"10.66.0.1","flags":[]}]"#
        )
        .unwrap(),
        Some(Egress {
            dev: "vpnt7".to_string(),
            via: Some("10.66.0.2".parse().unwrap()),
            src: Some("10.66.0.1".parse().unwrap()),
        })
    );
    // On-link: device only, no next hop.
    assert_eq!(
        parse_route_get(br#"[{"to":"198.51.100.7","dev":"lo"}]"#).unwrap(),
        Some(Egress {
            dev: "lo".to_string(),
            via: None,
            src: None,
        })
    );
    // No route entry, or output without a device, proves nothing.
    assert_eq!(parse_route_get(b"[]").unwrap(), None);
    assert_eq!(
        parse_route_get(br#"[{"to":"198.51.100.7"}]"#).unwrap(),
        None
    );
    assert_eq!(
        parse_route_get(br#"[{"to":"198.51.100.7","dev":""}]"#).unwrap(),
        None
    );
    // More than one answer is an ambiguous observation, never proof.
    assert_eq!(
        parse_route_get(
            br#"[{"to":"198.51.100.7","dev":"eth0"},{"to":"198.51.100.7","dev":"eth1"}]"#
        )
        .unwrap(),
        None
    );
    // Hostile next-hop or source text is a failure, never trusted metadata.
    assert!(parse_route_get(br#"[{"to":"198.51.100.7","via":"not-an-ip","dev":"lo"}]"#).is_err());
    assert!(parse_route_get(br#"[{"to":"198.51.100.7","dev":"lo","prefsrc":"nope"}]"#).is_err());
    assert!(parse_route_get(br#"{"dev":"lo"}"#).is_err());
    assert!(parse_route_get(b"not json").is_err());
}

#[test]
fn transport_egress_maps_command_outcomes() {
    // A nonzero status (no route/unreachable) proves nothing but is not a
    // backend failure.
    let failing = IpRoute::with_paths(
        "/usr/bin/false".into(),
        "/usr/bin/false".into(),
        Duration::from_secs(5),
    );
    assert_eq!(
        failing
            .transport_egress("198.51.100.7".parse().unwrap())
            .unwrap(),
        None
    );
    // A missing binary stays a backend failure, never an absent proof.
    let missing = IpRoute::with_paths(
        "/nonexistent/vpnt-ip".into(),
        "/nonexistent/vpnt-resolvectl".into(),
        Duration::from_secs(5),
    );
    assert!(
        missing
            .transport_egress("198.51.100.7".parse().unwrap())
            .is_err()
    );
}
