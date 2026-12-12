use super::*;
fn pairs(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    [
        ("ifconfig_local", "10.81.0.2"),
        ("ifconfig_netmask", "255.255.255.0"),
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(|(k, v)| (k.into(), v.into()))
    .collect()
}
#[test]
fn complete_environment_and_duplicates() {
    let c = from_env(&pairs(&[
        ("tun_mtu", "1500"),
        ("trusted_ip", "198.51.100.2"),
        ("route_network_1", "10.0.0.0"),
        ("route_netmask_1", "255.0.0.0"),
        ("route_network_2", "10.0.0.0"),
        ("route_netmask_2", "255.0.0.0"),
        ("foreign_option_1", "dhcp-option DNS 10.81.0.1"),
        ("foreign_option_2", "dhcp-option DOMAIN Example.TEST"),
        ("ifconfig_ipv6_local", "fd00::1"),
    ]))
    .unwrap();
    assert_eq!(c.address, Ipv4Addr::new(10, 81, 0, 2));
    assert_eq!(c.prefix, 24);
    assert_eq!(c.mtu, Some(1500));
    assert_eq!(
        c.routes,
        vec![Route {
            network: Ipv4Addr::new(10, 0, 0, 0),
            prefix: 8
        }]
    );
    assert_eq!(c.dns_servers, vec![Ipv4Addr::new(10, 81, 0, 1)]);
    assert_eq!(c.dns_domains, vec!["example.test"]);
    assert_eq!(c.server, Some(Ipv4Addr::new(198, 51, 100, 2)));
    assert_eq!(c.device, None);
}
#[test]
fn absent_device_never_rejects_the_up_block() {
    let c = from_env(&pairs(&[])).unwrap();
    assert_eq!(c.device, None);
    let with_other_keys = from_env(&pairs(&[("dev_type", "tun")])).unwrap();
    assert_eq!(with_other_keys.device, None);
}
#[test]
fn device_is_read_validated_and_shown_in_debug() {
    let c = from_env(&pairs(&[
        ("dev", "vpn-0_1.t"),
        ("route_network_1", "10.23.5.0"),
        ("route_netmask_1", "255.255.255.0"),
        ("foreign_option_1", "dhcp-option DNS 10.81.0.53"),
        (
            "foreign_option_2",
            "dhcp-option DOMAIN private.example.test",
        ),
    ]))
    .unwrap();
    assert_eq!(c.device.as_deref(), Some("vpn-0_1.t"));
    let debug = format!("{c:?}");
    assert!(debug.contains("vpn-0_1.t"));
    assert!(!debug.contains("10.81.0.2"), "address leaked");
    assert!(!debug.contains("10.23.5.0"), "route leaked");
    assert!(!debug.contains("10.81.0.53"), "DNS server leaked");
    assert!(!debug.contains("private.example.test"), "DNS domain leaked");
    for bad in [
        "",
        &"a".repeat(16),
        "vpn/0",
        "vpn 0",
        "vpn:0",
        "vpn\u{00e9}",
    ] {
        assert_eq!(
            from_env(&pairs(&[("dev", bad)])),
            Err(NetworkError::Malformed),
            "dev={bad:?}"
        );
    }
}
#[test]
fn rejects_bad_networks() {
    assert_eq!(from_env(&[]), Err(NetworkError::MissingAddress));
    assert_eq!(
        from_env(&[
            ("ifconfig_local".into(), "10.0.0.1".into()),
            ("ifconfig_remote".into(), "10.0.0.2".into())
        ]),
        Err(NetworkError::UnsupportedTopology)
    );
    assert_eq!(
        from_env(&pairs(&[("ifconfig_netmask", "255.0.255.0")])),
        Err(NetworkError::InvalidAddress)
    );
    for (net, mask, error) in [
        ("10.0.0.1", "255.0.0.0", NetworkError::InvalidRoute),
        ("0.0.0.0", "0.0.0.0", NetworkError::DefaultRoute),
        ("0.0.0.0", "128.0.0.0", NetworkError::DefaultRoute),
        ("10.0.0.0", "254.0.0.0", NetworkError::DefaultRoute),
        (
            "198.51.100.0",
            "255.255.255.0",
            NetworkError::RouteCoversServer,
        ),
    ] {
        assert_eq!(
            from_env(&pairs(&[
                ("trusted_ip", "198.51.100.1"),
                ("route_network_1", net),
                ("route_netmask_1", mask)
            ])),
            Err(error)
        );
    }
    assert_eq!(
        from_env(&pairs(&[("route_network_257", "10.0.0.0")])),
        Err(NetworkError::TooLarge)
    );
    assert_eq!(
        from_env(&pairs(&[
            ("foreign_option_1", "dhcp-option DNS 10.0.0.1"),
            ("foreign_option_2", "dhcp-option DNS 10.0.0.2"),
            ("foreign_option_3", "dhcp-option DNS 10.0.0.3"),
            ("foreign_option_4", "dhcp-option DNS 10.0.0.4"),
            ("foreign_option_5", "dhcp-option DNS 10.0.0.5")
        ])),
        Err(NetworkError::InvalidDns)
    );
    assert_eq!(
        from_env(&pairs(&[(
            "foreign_option_1",
            "dhcp-option DOMAIN -bad.test"
        )])),
        Err(NetworkError::InvalidDns)
    );
    assert_eq!(from_env(&pairs(&[("tun_mtu", "575")])).unwrap().mtu, None);
}

#[test]
fn route_and_environment_bounds() {
    let mut data = pairs(&[]);
    for n in 1..=257 {
        data.push((format!("route_network_{n}"), "10.0.0.0".into()));
        data.push((format!("route_netmask_{n}"), "255.0.0.0".into()));
    }
    assert_eq!(from_env(&data), Err(NetworkError::TooLarge));
    let many = vec![("unknown".to_string(), "value".to_string()); 1025];
    assert_eq!(from_env(&many), Err(NetworkError::TooLarge));
}

#[test]
fn oversized_numeric_indices_are_rejected_and_unknown_keys_ignored() {
    for stem in ["route_network_", "route_netmask_", "foreign_option_"] {
        for suffix in ["9".repeat(80), "257".to_string()] {
            let mut env = pairs(&[]);
            env.push((format!("{stem}{suffix}"), "ignored".into()));
            assert_eq!(
                from_env(&env),
                Err(NetworkError::TooLarge),
                "{stem}{suffix}"
            );
        }
        let mut env = pairs(&[]);
        env.push((format!("{stem}1x"), "ignored".into()));
        assert!(from_env(&env).is_ok(), "{stem}1x");
    }
    let mut env = pairs(&[]);
    env.push((
        "foreign_option_256".into(),
        "dhcp-option DNS 10.0.0.1".into(),
    ));
    assert_eq!(from_env(&env).unwrap().dns_servers.len(), 1);
}

#[test]
fn refusal_summary_keeps_only_server_address_and_routes() {
    let pairs: Vec<(String, String)> = [
        ("common_name", "someone"),
        ("username", "someone"),
        ("route_netmask_1", "255.255.0.0"),
        ("route_network_1", "161.148.0.0"),
        ("trusted_ip", "161.148.93.9"),
        ("ifconfig_local", "172.24.63.131"),
        ("ifconfig_netmask", "255.255.192.0"),
        ("X509_0_CN", "someone"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(
        refusal_summary(&pairs),
        "trusted_ip=161.148.93.9 ifconfig_local=172.24.63.131 \
         ifconfig_netmask=255.255.192.0 route_1=161.148.0.0/255.255.0.0"
    );
    let long = vec![("trusted_ip".to_string(), "9".repeat(500))];
    assert_eq!(refusal_summary(&long), "trusted_ip=invalid");
}

#[test]
fn refusal_summary_keeps_the_server_and_orders_and_caps_long_route_lists() {
    let mut pairs = vec![("trusted_ip".to_string(), "161.148.93.9".to_string())];
    for n in (1..=70).rev() {
        pairs.push((format!("route_network_{n}"), format!("10.{n}.0.0")));
        pairs.push((format!("route_netmask_{n}"), "255.255.0.0".to_string()));
    }
    let summary = refusal_summary(&pairs);
    assert!(summary.starts_with("trusted_ip=161.148.93.9 route_1=10.1.0.0/255.255.0.0 route_2="));
    assert!(summary.contains("route_64=10.64.0.0/255.255.0.0"));
    assert!(!summary.contains("route_65="));
    assert!(summary.ends_with("+6 more routes"), "{summary}");
}

#[test]
fn refusal_summary_reads_the_block_like_the_parser_and_never_prints_peer_text() {
    let pairs: Vec<(String, String)> = [
        ("trusted_ip", "1.1.1.1"),
        ("trusted_ip", "2.2.2.2"),
        ("ifconfig_local", "1.1.1.1\r\u{1b}[2J"),
        ("route_network_0", "10.0.0.0"),
        ("route_network_+1", "9.9.9.9"),
        ("route_network_1", "10.0.0.0 trusted_ip=6.6.6.6"),
        ("route_netmask_1", "255.0.0.0"),
        ("route_network_2", "10.2.0.0"),
        ("route_netmask_3", "255.255.0.0"),
        ("route_network_999999999999999999999999", "10.9.0.0"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(
        refusal_summary(&pairs),
        "trusted_ip=2.2.2.2 ifconfig_local=invalid route_1=invalid/255.0.0.0 \
         route_2=10.2.0.0/? route_3=?/255.255.0.0 route_index_out_of_range"
    );
}
