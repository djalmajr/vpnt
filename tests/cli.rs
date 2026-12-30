use std::process::Command;

// Mutation captured: treating an invalid preview port as the default unexpectedly starts a server.
// Port 0 is valid now: it asks the OS for an ephemeral port, so it is covered by the
// demo-server startup fixture rather than by this rejection test.
#[test]
fn invalid_arguments_are_rejected_without_starting_the_app() {
    for args in [
        vec!["--demo-server", "not-a-port"],
        vec!["--demo-server", "-1"],
        vec!["--demo-server", "65536"],
        vec!["--unknown"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    }
}

#[cfg(target_os = "linux")]
mod ovpn_route_check {
    use std::path::Path;
    use std::process::{Command, Stdio};

    use vpnt::netd::iproute::{Backend, IpRoute};

    /// A helper-shaped vpnt TUN name the kernel inventory proves absent on
    /// this host: the probe must keep it unproven, never attest a tunnel.
    /// The absence is proved through the same inventory the probe reads, so
    /// the fixture never assumes a name is missing.
    fn absent_vpnt_interface() -> String {
        let backend = IpRoute::system();
        let links = Backend::existing(&backend)
            .expect("the kernel link inventory must be readable to prove absence");
        (0..100)
            .rev()
            .map(|index| format!("vpnt{index}"))
            .find(|name| !links.iter().any(|link| link.name.as_str() == name))
            .expect("the fixture needs an unused vpnt interface name")
    }

    #[test]
    fn ovpn_route_check_prints_the_whole_report_with_a_newline() {
        let interface = absent_vpnt_interface();
        let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .args(["ovpn-route-check", &interface, "198.51.100.7", "443"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        // The whole stdout contract: one JSON report, terminated by a newline.
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!(
                "{{\"interface\":\"{interface}\",\"destination\":\"198.51.100.7\",\"port\":443,\"egress\":null,\"tcp\":\"not_attempted\",\"openvpn_up\":\"unknown\"}}\n"
            )
        );
    }

    #[test]
    fn ovpn_route_check_rejects_bad_arguments_without_probing() {
        for args in [
            // Missing or extra positional values.
            vec!["ovpn-route-check"],
            vec!["ovpn-route-check", "vpnt7"],
            vec!["ovpn-route-check", "vpnt7", "198.51.100.7"],
            vec!["ovpn-route-check", "vpnt7", "198.51.100.7", "443", "extra"],
            // The interface must be a helper-shaped vpnt TUN name.
            vec!["ovpn-route-check", "tun0", "198.51.100.7", "443"],
            // The destination must be a literal usable unicast IPv4.
            vec!["ovpn-route-check", "vpnt7", "example.com", "443"],
            vec!["ovpn-route-check", "vpnt7", "127.0.0.1", "443"],
            // The port must be decimal, 1 through 65535.
            vec!["ovpn-route-check", "vpnt7", "198.51.100.7", "0"],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
                .args(args.clone())
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            assert!(output.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("ovpn-route-check"), "{args:?}: {stderr}");
        }
    }

    #[test]
    fn ovpn_route_check_reports_a_failed_stdout_write() {
        // /dev/full fails every write without consuming disk or privilege.
        let dev_full = Path::new("/dev/full");
        if !dev_full.exists() {
            eprintln!("/dev/full is unavailable; the write-failure contract is not exercised here");
            return;
        }
        let interface = absent_vpnt_interface();
        let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .args(["ovpn-route-check", &interface, "198.51.100.7", "443"])
            .stdout(Stdio::from(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(dev_full)
                    .unwrap(),
            ))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Could not write the route check report."),
            "{stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn ctl_arguments_are_rejected_before_the_app_or_the_socket_is_touched() {
    for args in [
        &["ctl"][..],
        &["ctl", "bogus"][..],
        &["ctl", "connect"][..],
        &["ctl", "connect", "alpha", "extra"][..],
        &["ctl", "disconnect"][..],
        &["ctl", "status", "--json", "extra"][..],
        &["ctl", "status", "--verbose"][..],
        &["ctl", "profile"][..],
        &["ctl", "profile", "bogus", "alpha"][..],
        &["ctl", "profile", "get"][..],
        &["ctl", "profile", "set-networks"][..],
        &["ctl", "quit", "extra"][..],
        &["ctl", "quit", "--bogus"][..],
        &["ctl", "quit", "--disconnect", "extra"][..],
        &["ctl", "disconnect-all", "extra"][..],
        &["ctl", "disconnect-all", "--bogus"][..],
        &["ctl", "reconnect"][..],
        &["ctl", "reconnect", "alpha", "extra"][..],
        &["ctl", "probe"][..],
        &["ctl", "probe", "alpha", "--active"][..],
        &["ctl", "profile", "remove"][..],
        &["ctl", "profile", "remove", "alpha", "extra"][..],
        &["ctl", "log"][..],
        &["ctl", "log", "alpha", "--bogus"][..],
        &["ctl", "prefs"][..],
        &["ctl", "prefs", "bogus"][..],
        &["ctl", "prefs", "get", "extra"][..],
        &["ctl", "prefs", "set"][..],
        &["ctl", "prefs", "set", "interval"][..],
        &["ctl", "prefs", "set", "interval", "15"][..],
        &["ctl", "prefs", "set", "bogus", "on"][..],
        &["ctl", "prefs", "set", "notify", "yes"][..],
        &["ctl", "prefs", "set", "notify", "on", "notify", "off"][..],
        &["ctl", "profile", "save"][..],
        &["ctl", "profile", "save", "--file"][..],
        &[
            "ctl", "profile", "save", "--file", "a.json", "--file", "b.json",
        ][..],
        &["ctl", "profile", "set-secrets"][..],
        &["ctl", "profile", "set-secrets", "alpha", "extra"][..],
        &["ctl", "ovpn"][..],
        &["ctl", "ovpn", "inspect"][..],
        &["ctl", "ovpn", "inspect", "--json"][..],
        &["ctl", "ovpn", "inspect", "--file"][..],
        &["ctl", "helper"][..],
        &["ctl", "helper", "bogus"][..],
        &["ctl", "helper", "status", "extra"][..],
        &["ctl", "helper", "status", "--json", "--json"][..],
        &["ctl", "certificates"][..],
        &["ctl", "certificates", "list"][..],
        &["ctl", "certificates", "list", "--module"][..],
        &["ctl", "certificates", "list", "--module", ""][..],
        &[
            "ctl",
            "certificates",
            "list",
            "--module",
            "fixture/module.so",
        ][..],
        &[
            "ctl",
            "certificates",
            "list",
            "--module",
            "/fixture/module.so",
            "extra",
        ][..],
        &["ctl", "ovpn", "inspect-route"][..],
        &["ctl", "ovpn", "inspect-route", "Alpha"][..],
        &["ctl", "ovpn", "inspect-route", "Alpha", "300.1.1.1"][..],
        &["ctl", "ovpn", "inspect-route", "Alpha", "::1"][..],
        &["ctl", "ovpn", "inspect-route", "Alpha", ""][..],
        &["ctl", "dismiss"][..],
        &["ctl", "dismiss", "Alpha", "extra"][..],
        &["ctl", "helper", "install", "extra"][..],
        &["ctl", "helper", "remove"][..],
        &["ctl", "helper", "remove", "--bogus"][..],
        &["ctl", "helper", "remove", "--yes", "extra"][..],
        &[
            "ctl",
            "ovpn",
            "inspect-route",
            "Alpha",
            "192.0.2.1",
            "extra",
        ][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("vpnt ctl status [--json]"),
            "{args:?}: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn help_lists_the_ctl_usage_line() {
    let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(
            "vpnt ctl status [--json] | connect <profile> [--wait <seconds>] [--json] | disconnect <profile> [--json] | disconnect-all [--json] | reconnect <profile> [--wait <seconds>] [--json] | probe <profile> [--json] | profile get <profile> | profile set-networks <profile> [<ipv4-cidr>...] | profile remove <profile> | profile save --file <path|-> [--ovpn-file <path>] | profile set-secrets <profile> | ovpn inspect --file <path|-> [--json] | ovpn inspect-route <profile> <ipv4> [--json] | helper status [--json] | helper install | helper remove --yes (refuses while a profile is active, disconnecting or cleaning; a profile with an unconfirmed cleanup needs a person, in the app) | dismiss <profile> (clears the tray alert and the card notice) | certificates list --module <path> [--json] | log <profile> [--json] | prefs get [--json] | prefs set <key> <value> [<key> <value>...] | update check [--json] | update mode [notify|auto|off] [--json] | quit [--disconnect]"
        ),
        "{stdout}"
    );
}

#[cfg(unix)]
const MCP_TOOLS: [&str; 7] = [
    "vpn_status",
    "vpn_log",
    "vpn_connect",
    "vpn_reconnect",
    "vpn_disconnect",
    "vpn_probe",
    "app_quit",
];

#[cfg(unix)]
#[test]
fn mcp_takes_no_arguments() {
    for args in [
        &["mcp", "extra"][..],
        &["mcp", "--help"][..],
        &["mcp", ""][..],
        &["mcp", "--demo"][..],
    ] {
        // With stdin at its end, a server that started would exit with 0.
        let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("vpnt mcp takes no arguments.\n"),
            "{args:?}: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn help_and_readme_describe_the_mcp_server() {
    let output = Command::new(env!("CARGO_BIN_EXE_vpnt"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    let readme = include_str!("../README.md");
    for text in [help.as_str(), readme] {
        assert!(text.contains("vpnt mcp"), "{text}");
        assert!(
            text.contains(r#"{"command": "vpnt", "args": ["mcp"]}"#),
            "{text}"
        );
        for tool in MCP_TOOLS {
            assert!(text.contains(tool), "{tool}");
        }
    }
    assert!(help.contains(
        "Not available: passwords, PSK, PIN, approvals, creating, changing or removing profiles, preferences, certificates, the privileged component, app updates, disconnecting all VPNs at once"
    ));
}
