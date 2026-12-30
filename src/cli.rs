#[derive(Debug)]
pub enum Options {
    #[cfg(target_os = "linux")]
    Helper(crate::helper::server::Mode),
    #[cfg(target_os = "linux")]
    TunnelPolicy {
        profile_id: String,
        dns_servers: Vec<std::net::Ipv4Addr>,
        fortinet_local_cidr: Option<crate::tunneld::protocol::CidrV4>,
    },
    #[cfg(target_os = "linux")]
    OvpnRouteCheck {
        interface: crate::netd::protocol::TunName,
        destination: std::net::Ipv4Addr,
        port: u16,
    },
    Help,
    Version,
    InspectComponent,
    #[cfg(unix)]
    Ctl(crate::ctl::Invocation),
    #[cfg(unix)]
    Mcp,
    App {
        demo: bool,
        show: bool,
    },
    DemoServer {
        port: u16,
    },
}

pub const USAGE: &str = "vpnt [--demo] [--show]\nvpnt --demo-server <port>\nvpnt --inspect-component\nvpnt --help\nvpnt --version";
pub const CTL_USAGE: &str = "vpnt ctl status [--json] | connect <profile> [--wait <seconds>] [--json] | disconnect <profile> [--json] | disconnect-all [--json] | reconnect <profile> [--wait <seconds>] [--json] | probe <profile> [--json] | profile get <profile> | profile set-networks <profile> [<ipv4-cidr>...] | profile remove <profile> | profile save --file <path|-> [--ovpn-file <path>] | profile set-secrets <profile> | ovpn inspect --file <path|-> [--json] | ovpn inspect-route <profile> <ipv4> [--json] | helper status [--json] | helper install | helper remove --yes (refuses while a profile is active, disconnecting or cleaning; a profile with an unconfirmed cleanup needs a person, in the app) | dismiss <profile> (clears the tray alert and the card notice) | certificates list --module <path> [--json] | log <profile> [--json] | prefs get [--json] | prefs set <key> <value> [<key> <value>...] | update check [--json] | update mode [notify|auto|off] [--json] | quit [--disconnect] | update install [--json] (refuses while a VPN is on; Ctrl-C stops this command, not the installation)";
#[cfg(unix)]
pub const MCP_USAGE: &str = r#"vpnt mcp (MCP server over stdio, for AI agents; the VPN Tray app must be open)
  Tools: vpn_status, vpn_log, vpn_connect, vpn_reconnect, vpn_disconnect, vpn_probe, app_quit
  Not available: passwords, PSK, PIN, approvals, creating, changing or removing profiles, preferences, certificates, the privileged component, app updates, disconnecting all VPNs at once
  Client configuration: {"command": "vpnt", "args": ["mcp"]}"#;
#[cfg(target_os = "linux")]
pub const TUNNEL_POLICY_USAGE: &str =
    "vpnt tunnel-policy <profile-id> [--dns-server <ipv4>]... [--fortinet-local-cidr <ipv4-cidr>]";
#[cfg(target_os = "linux")]
pub const OVPN_ROUTE_CHECK_USAGE: &str = "vpnt ovpn-route-check <vpnt-interface> <ipv4> <tcp-port>";

pub fn parse(args: &[String]) -> Result<Options, &'static str> {
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("helper") {
        let args: Vec<std::ffi::OsString> =
            args[1..].iter().map(std::ffi::OsString::from).collect();
        return crate::helper::server::Mode::parse(&args)
            .map(Options::Helper)
            .ok_or("Unknown argument.");
    }
    #[cfg(unix)]
    if let [command, rest @ ..] = args
        && command == "ctl"
    {
        return crate::ctl::Invocation::parse(rest).map(Options::Ctl);
    }
    #[cfg(unix)]
    if let [command, rest @ ..] = args
        && command == "mcp"
    {
        return if rest.is_empty() {
            Ok(Options::Mcp)
        } else {
            Err("vpnt mcp takes no arguments.")
        };
    }
    #[cfg(target_os = "linux")]
    if let [command, rest @ ..] = args
        && command == "tunnel-policy"
    {
        let [profile_id, flags @ ..] = rest else {
            return Err("Provide a tunnel policy profile ID.");
        };
        if !crate::model::valid_profile_id(profile_id) {
            return Err("Invalid tunnel policy profile ID.");
        }
        let (pairs, remainder) = flags.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err("Provide each tunnel policy option with one value.");
        }
        let mut dns_servers = Vec::new();
        let mut fortinet_local_cidr = None;
        for [flag, value] in pairs {
            match flag.as_str() {
                "--dns-server" if dns_servers.len() < 4 => dns_servers.push(
                    value
                        .parse()
                        .map_err(|_| "Invalid DNS server IPv4 address.")?,
                ),
                "--dns-server" => return Err("Provide up to four --dns-server <ipv4> options."),
                "--fortinet-local-cidr" if fortinet_local_cidr.is_none() => {
                    fortinet_local_cidr = Some(
                        value
                            .parse()
                            .map_err(|_| "Invalid canonical Fortinet local IPv4 CIDR.")?,
                    );
                }
                "--fortinet-local-cidr" => {
                    return Err("Provide --fortinet-local-cidr <ipv4-cidr> at most once.");
                }
                _ => {
                    return Err(
                        "Expected --dns-server <ipv4> or --fortinet-local-cidr <ipv4-cidr>.",
                    );
                }
            }
        }
        return Ok(Options::TunnelPolicy {
            profile_id: profile_id.clone(),
            dns_servers,
            fortinet_local_cidr,
        });
    }
    #[cfg(target_os = "linux")]
    if let [command, rest @ ..] = args
        && command == "ovpn-route-check"
    {
        let [interface, destination, port] = rest else {
            return Err("Provide the vpnt interface, destination IPv4 and TCP port.");
        };
        let name = crate::netd::protocol::TunName::parse(interface)
            .map_err(|_| "Invalid vpnt interface name.")?;
        // A literal unicast IPv4 only, under the same rule the transport
        // metadata obeys; a name is never resolved here.
        let destination = destination
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .filter(|address| crate::netd::protocol::supported_transport(*address))
            .ok_or("Invalid destination IPv4 address.")?;
        let port: u16 = port.parse().map_err(|_| "Invalid TCP port.")?;
        if port == 0 {
            return Err("Invalid TCP port.");
        }
        return Ok(Options::OvpnRouteCheck {
            interface: name,
            destination,
            port,
        });
    }
    if args == ["--help"] || args == ["-h"] {
        return Ok(Options::Help);
    }
    if args == ["--version"] {
        return Ok(Options::Version);
    }
    if args == ["--inspect-component"] {
        return Ok(Options::InspectComponent);
    }
    if args.first().map(String::as_str) == Some("--demo-server") {
        if args.len() != 2 {
            return Err("Provide a loopback demo server port.");
        }
        // 0 asks for an ephemeral port; explicit ports keep their current behavior.
        let port = args[1]
            .parse::<u16>()
            .map_err(|_| "Invalid demo server port.")?;
        return Ok(Options::DemoServer { port });
    }
    if args.len() <= 2
        && args
            .iter()
            .all(|arg| matches!(arg.as_str(), "--demo" | "--show"))
    {
        return Ok(Options::App {
            demo: args.iter().any(|arg| arg == "--demo"),
            show: args.iter().any(|arg| arg == "--show"),
        });
    }
    Err("Unknown argument.")
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn parse_fixture(args: &[&str]) -> Result<Options, &'static str> {
        parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn accepts_repeated_tunnel_policy_dns_server_flags() {
        let Options::TunnelPolicy {
            profile_id,
            dns_servers,
            fortinet_local_cidr,
        } = parse_fixture(&[
            "tunnel-policy",
            "fixture-policy",
            "--dns-server",
            "192.0.2.53",
            "--dns-server",
            "198.51.100.53",
        ])
        .unwrap()
        else {
            panic!("expected tunnel-policy options");
        };
        assert_eq!(profile_id, "fixture-policy");
        assert_eq!(
            dns_servers,
            [
                std::net::Ipv4Addr::new(192, 0, 2, 53),
                std::net::Ipv4Addr::new(198, 51, 100, 53),
            ]
        );
        assert_eq!(fortinet_local_cidr, None);
    }

    #[test]
    fn accepts_one_canonical_fortinet_local_cidr_with_dns_servers_in_any_order() {
        for args in [
            &[
                "tunnel-policy",
                "fixture-policy",
                "--fortinet-local-cidr",
                "10.99.0.0/24",
                "--dns-server",
                "192.0.2.53",
            ][..],
            &[
                "tunnel-policy",
                "fixture-policy",
                "--dns-server",
                "192.0.2.53",
                "--fortinet-local-cidr",
                "10.99.0.0/24",
            ],
        ] {
            let Options::TunnelPolicy {
                dns_servers,
                fortinet_local_cidr,
                ..
            } = parse_fixture(args).unwrap()
            else {
                panic!("expected tunnel-policy options");
            };
            assert_eq!(dns_servers, [std::net::Ipv4Addr::new(192, 0, 2, 53)]);
            assert_eq!(fortinet_local_cidr, Some("10.99.0.0/24".parse().unwrap()));
        }
    }

    #[test]
    fn rejects_malformed_tunnel_policy_arguments() {
        for args in [
            &["tunnel-policy"][..],
            &["tunnel-policy", "../fixture"],
            &["tunnel-policy", "fixture", "--dns-server"],
            &["tunnel-policy", "fixture", "--server", "192.0.2.53"],
            &["tunnel-policy", "fixture", "--dns-server", "2001:db8::53"],
            &["tunnel-policy", "fixture", "--dns-server", "'192.0.2.53'"],
            &["tunnel-policy", "fixture", "--fortinet-local-cidr"],
            &[
                "tunnel-policy",
                "fixture",
                "--fortinet-local-cidr",
                "10.99.0.1/24",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--fortinet-local-cidr",
                "10.99.0.0/7",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--fortinet-local-cidr",
                "10.99.0.0/024",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--fortinet-local-cidr",
                "169.254.0.0/16",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--fortinet-local-cidr",
                "10.99.0.0/24 ",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--fortinet-local-cidr",
                "10.99.0.0/24",
                "--fortinet-local-cidr",
                "10.98.0.0/24",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--dns-server",
                "192.0.2.53 trailing",
            ],
            &[
                "tunnel-policy",
                "fixture",
                "--dns-server",
                "192.0.2.1",
                "--dns-server",
                "192.0.2.2",
                "--dns-server",
                "192.0.2.3",
                "--dns-server",
                "192.0.2.4",
                "--dns-server",
                "192.0.2.5",
            ],
        ] {
            assert!(parse_fixture(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn accepts_ephemeral_and_explicit_demo_server_ports() {
        let Options::DemoServer { port: ephemeral } =
            parse_fixture(&["--demo-server", "0"]).unwrap()
        else {
            panic!("expected demo-server options");
        };
        assert_eq!(ephemeral, 0);
        let Options::DemoServer { port: explicit } =
            parse_fixture(&["--demo-server", "4180"]).unwrap()
        else {
            panic!("expected demo-server options");
        };
        assert_eq!(explicit, 4180);
    }

    #[test]
    fn rejects_invalid_demo_server_ports() {
        for args in [
            &["--demo-server", "not-a-port"][..],
            &["--demo-server", "-1"][..],
            &["--demo-server", "65536"][..],
            &["--demo-server", "1.5"][..],
            &["--demo-server"][..],
            &["--demo-server", "4180", "extra"][..],
        ] {
            assert!(parse_fixture(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn accepts_ovpn_route_check_targets_at_the_accepted_boundaries() {
        for (interface, destination, port) in [
            ("vpnt1", "192.0.2.7", "1"),
            ("vpnt9", "198.51.100.7", "443"),
            ("vpnt99", "203.0.113.9", "65535"),
        ] {
            let Options::OvpnRouteCheck {
                interface: name,
                destination: address,
                port: number,
            } = parse_fixture(&["ovpn-route-check", interface, destination, port]).unwrap()
            else {
                panic!("{interface} {destination} {port}");
            };
            assert_eq!(name.as_str(), interface);
            assert_eq!(address.to_string(), destination);
            assert_eq!(number.to_string(), port);
        }
    }

    #[test]
    fn rejects_invalid_ovpn_route_check_arguments() {
        for args in [
            // Missing or extra positional values.
            &["ovpn-route-check"][..],
            &["ovpn-route-check", "vpnt7"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", "443", "extra"][..],
            // The interface must be a helper-shaped vpnt TUN name.
            &["ovpn-route-check", "tun0", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "eth0", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "vpnt", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "vpnt01", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "vpnt123", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "vpnt1x", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "vpnt1 ", "198.51.100.7", "443"][..],
            &["ovpn-route-check", "vpnt1;rm", "198.51.100.7", "443"][..],
            // The destination must be a literal unicast IPv4, never a name.
            &["ovpn-route-check", "vpnt7", "example.com", "443"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100", "443"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7 ", "443"][..],
            &["ovpn-route-check", "vpnt7", "10.0.0.0/8", "443"][..],
            &["ovpn-route-check", "vpnt7", "2001:db8::1", "443"][..],
            &["ovpn-route-check", "vpnt7", "0.0.0.0", "443"][..],
            &["ovpn-route-check", "vpnt7", "127.0.0.1", "443"][..],
            &["ovpn-route-check", "vpnt7", "224.0.0.1", "443"][..],
            &["ovpn-route-check", "vpnt7", "255.255.255.255", "443"][..],
            // The port must be decimal, 1 through 65535.
            &["ovpn-route-check", "vpnt7", "198.51.100.7", ""][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", "0"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", "-1"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", "65536"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", "443x"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", " 443"][..],
            &["ovpn-route-check", "vpnt7", "198.51.100.7", "1.5"][..],
        ] {
            assert!(parse_fixture(args).is_err(), "{args:?}");
        }
    }
}
