use super::*;

const MINIMAL: &str = "remote vpn.example.test\n<ca>\nFAKE-CA\n</ca>\n";

fn append(line: &str) -> String {
    format!("{MINIMAL}{line}\n")
}

#[test]
fn remote_cert_tls_requires_exact_server_role() {
    for value in ["client", "", "server extra", "SERVER"] {
        assert_eq!(
            inspect(append(&format!("remote-cert-tls {value}")).as_bytes()).unwrap_err(),
            ImportError::Forbidden("remote-cert-tls".into())
        );
    }
    assert!(inspect(append("remote-cert-tls server").as_bytes()).is_ok());
    assert!(inspect(MINIMAL.as_bytes()).is_ok());
}

#[test]
fn control_channel_timers_are_accepted() {
    // Provider profiles tune TLS retransmission and key transition windows.
    for line in ["tls-timeout 2", "tran-window 3600", "hand-window 60"] {
        let inspected = inspect(append(line).as_bytes()).unwrap();
        assert!(
            inspected.normalized.ends_with(&format!("{line}\n")),
            "{line}"
        );
    }
}

#[test]
fn provider_shape_normalizes_and_extracts_metadata() {
    let input = concat!(
        "  # Name: Rede de teste \r\n",
        "# Description: synthetic\r# Servers: synthetic\r\n",
        "# Date: 2026-11-18\r\n# Signature: placeholder\r\n\r\n",
        "client\r\nremote \"vpn.example.test\" 1195 udp  \r\n",
        "--remote 192.0.2.1 443 tcp-client\r\n",
        "<ca>\r\nFAKE-CA\r\n</ca>\r\n",
        "<tls-crypt>\r\nFAKE-TLS-CRYPT\r\n</tls-crypt>"
    );
    let inspected = inspect(input.as_bytes()).unwrap();
    assert_eq!(inspected.name.as_deref(), Some("Rede de teste"));
    assert_eq!(
        inspected.remotes,
        [
            Remote {
                host: "vpn.example.test".into(),
                port: 1195,
                proto: Some(Proto::Udp)
            },
            Remote {
                host: "192.0.2.1".into(),
                port: 443,
                proto: Some(Proto::Tcp)
            },
        ]
    );
    assert_eq!(
        inspected.normalized,
        concat!(
            "  # Name: Rede de teste\n",
            "# Description: synthetic\n# Servers: synthetic\n",
            "# Date: 2026-11-18\n# Signature: placeholder\n\n",
            "client\nremote \"vpn.example.test\" 1195 udp\n",
            "--remote 192.0.2.1 443 tcp-client\n",
            "<ca>\nFAKE-CA\n</ca>\n",
            "<tls-crypt>\nFAKE-TLS-CRYPT\n</tls-crypt>\n"
        )
    );
    assert_eq!(inspect(MINIMAL.as_bytes()).unwrap().remotes[0].port, 1194);
}

#[test]
fn forbidden_directives_include_only_their_names() {
    for (line, expected) in [
        ("up /bin/sh secret-marker", "up"),
        ("down /bin/sh", "down"),
        ("script-security 2", "script-security"),
        ("plugin some-module", "plugin"),
        ("log some-file", "log"),
        ("cd some-directory", "cd"),
        ("config some-file", "config"),
        ("management 127.0.0.1 5555", "management"),
        ("management-client", "management-client"),
        ("tls-version-max 1.2", "tls-version-max"),
        ("ca some-file", "ca"),
        ("cert some-file", "cert"),
        ("tls-auth some-file", "tls-auth"),
        ("tls-crypt some-file", "tls-crypt"),
        ("tls-crypt-v2 some-file", "tls-crypt-v2"),
        ("extra-certs some-file", "extra-certs"),
        ("pkcs11-providers some-file", "pkcs11-providers"),
        ("<key>", "key"),
        ("<connection>", "connection"),
        ("setenv opt up some-file", "setenv opt"),
        ("--setenv \"opt\" up some-file", "setenv opt"),
        // Not a directive we know: the detail is the fixed `forbidden`.
        ("unknown-directive some-value", "forbidden"),
        ("--up /bin/sh", "up"),
        ("ignore-unknown-option up\nup /bin/sh", "up"),
    ] {
        assert_eq!(
            inspect(append(line).as_bytes()).unwrap_err(),
            ImportError::Forbidden(expected.into()),
            "{line}"
        );
    }
    assert!(inspect(append("ignore-unknown-option up").as_bytes()).is_ok());
}

#[test]
fn forbidden_details_hide_words_that_are_not_directive_names() {
    // A base64 fragment outside a PEM block must not reach the detail.
    let base64_like = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A".repeat(2);
    assert_eq!(base64_like.len(), 64);
    assert_eq!(
        inspect(append(&base64_like).as_bytes()).unwrap_err(),
        ImportError::Forbidden("forbidden".into())
    );
    // Uppercase, underscore and over-long tokens are not directive names.
    for word in [
        "UP".to_owned(),
        "Secret".to_owned(),
        "foo_bar".to_owned(),
        "a".repeat(33),
    ] {
        assert_eq!(
            inspect(append(&word).as_bytes()).unwrap_err(),
            ImportError::Forbidden("forbidden".into()),
            "{word}"
        );
    }
    // A block tag is filtered through the same rule.
    assert_eq!(
        inspect(append("<KEY>").as_bytes()).unwrap_err(),
        ImportError::Forbidden("forbidden".into())
    );
    // A 32-byte lowercase word is directive-shaped but is not a directive name,
    // so it gets the fixed detail; real directives keep their names.
    assert_eq!(
        inspect(append(&"a".repeat(32)).as_bytes()).unwrap_err(),
        ImportError::Forbidden("forbidden".into())
    );
    assert_eq!(
        inspect(append("up /bin/sh").as_bytes()).unwrap_err(),
        ImportError::Forbidden("up".into())
    );
}

#[test]
fn malformed_block_boundaries_and_directive_quoting_are_rejected() {
    for line in [
        "<tls-crypt>\nFAKE",
        "<tls-auth>\n<ca>\n</ca>\n</tls-auth>",
        "<ca>\n</tls-crypt>",
        "<ca>\n</ca> trailing",
        "</ca>",
        "setenv 4name value",
        "setenv bad-name value",
        "setenv",
        "setenv TEST \"unterminated",
        "setenv TEST 'unterminated",
        "verify-x509-name foo\\",
    ] {
        assert_eq!(
            inspect(append(line).as_bytes()).unwrap_err(),
            ImportError::Malformed,
            "{line}"
        );
    }
    assert!(inspect(append("setenv _Test2 \"quoted value\" # comment").as_bytes()).is_ok());
}

#[test]
fn input_size_encoding_and_line_boundaries() {
    assert_eq!(
        inspect(&vec![b' '; 256 * 1024 + 1]).unwrap_err(),
        ImportError::TooLarge
    );
    assert_eq!(inspect(b"\xff").unwrap_err(), ImportError::NotUtf8);
    assert_eq!(
        inspect(append("# comment\0").as_bytes()).unwrap_err(),
        ImportError::Malformed
    );
    let comment = format!("#{}", "x".repeat(253));
    assert!(inspect(append(&comment).as_bytes()).is_ok());
    assert_eq!(
        inspect(append(&(comment + "x")).as_bytes()).unwrap_err(),
        ImportError::Malformed
    );
}

#[test]
fn required_remote_and_ca_and_remote_validation() {
    assert_eq!(
        inspect(b"<ca>\nFAKE\n</ca>\n").unwrap_err(),
        ImportError::NoRemote
    );
    assert_eq!(
        inspect(b"remote vpn.example.test\n").unwrap_err(),
        ImportError::MissingBlock("ca")
    );
    for line in [
        "remote",
        "remote vpn.example.test 0",
        "remote vpn.example.test 65536",
        "remote vpn.example.test +1",
        "remote bad_name",
        "remote \"two words\"",
        "remote 2001:db8::1",
        "remote vpn.example.test 443 bad",
        "remote vpn.example.test 443 udp extra",
    ] {
        assert_eq!(
            inspect(append(line).as_bytes()).unwrap_err(),
            ImportError::Malformed,
            "{line}"
        );
    }
}

#[test]
fn first_name_in_header_and_only_valid_names() {
    let input = |header: &str| format!("{header}\n{MINIMAL}");
    let result = |header: &str| inspect(input(header).as_bytes()).unwrap().name;
    assert_eq!(
        result("; a comment\n# Name: First\n# Name: Second").as_deref(),
        Some("First")
    );
    assert_eq!(result("# Name: invalid\tname\n# Name: Second"), None);
    assert_eq!(
        result(&format!("# Name: {}", "é".repeat(120)))
            .unwrap()
            .chars()
            .count(),
        120
    );
    assert_eq!(result(&format!("# Name: {}", "x".repeat(121))), None);
    assert_eq!(
        inspect(append("# Name: late").as_bytes()).unwrap().name,
        None
    );
}

#[test]
fn diagnostics_do_not_include_profile_data() {
    let fixture = append("<tls-crypt>\nFAKE-TLS-SECRET-MARKER\n</tls-crypt>");
    let inspected = inspect(fixture.as_bytes()).unwrap();
    assert!(!format!("{inspected:?}").contains("FAKE-TLS-SECRET-MARKER"));
    let invalid = format!("{fixture}up DO-NOT-LOG-ARGUMENT\n");
    let error = inspect(invalid.as_bytes()).unwrap_err();
    for diagnostic in [format!("{error}"), format!("{error:?}")] {
        assert!(!diagnostic.contains("DO-NOT-LOG-ARGUMENT"));
        assert!(!diagnostic.contains("FAKE-TLS-SECRET-MARKER"));
    }
}

#[test]
fn control_characters_are_refused_even_in_comments() {
    for control in [0x00u8, 0x01, 0x1b, 0x7f] {
        let mut content = b"remote vpn.example.test 1194\n# note ".to_vec();
        content.push(control);
        content.extend_from_slice(b"\n<ca>\nx\n</ca>\n");
        assert!(
            matches!(inspect(&content), Err(ImportError::Malformed)),
            "control 0x{control:02x} was accepted"
        );
    }
    let tabs = b"remote vpn.example.test 1194\r\n#\tnote\r\n<ca>\nx\n</ca>\n";
    assert!(inspect(tabs).is_ok());
}

#[test]
fn accepted_profiles_escape_to_at_most_twice_their_size_in_json() {
    let mut content = "remote vpn.example.test 1194\n<ca>\nx\n</ca>\n".to_owned();
    while content.len() + 200 <= MAX_PROFILE_BYTES {
        content.push_str(&format!("#{}\n", "\"\\é".repeat(49)));
    }
    let inspected = inspect(content.as_bytes()).unwrap();
    let escaped = serde_json::to_string(&inspected.normalized).unwrap();
    assert!(escaped.len() <= 2 * inspected.normalized.len() + 2);
}

// A word taken from the profile only reaches the `Forbidden` detail when it is
// a name the closed list knows; every test here goes through `inspect`.

fn detail(line: &str) -> String {
    match inspect(append(line).as_bytes()).unwrap_err() {
        ImportError::Forbidden(name) => name,
        other => panic!("{line}: expected a Forbidden detail, got {other:?}"),
    }
}

// A word that is not a known directive never reaches the detail, however
// directive-shaped it is.
#[test]
fn words_that_are_not_known_directives_get_the_fixed_detail() {
    // A static key body line pasted without its `<tls-crypt>` header.
    assert_eq!(detail("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), "forbidden");
    // A secret the operator pasted as a line of its own.
    assert_eq!(detail("hunter2"), "forbidden");
    // An unknown lowercase directive, and the same word behind `--`.
    assert_eq!(detail("unknown-directive some-value"), "forbidden");
    assert_eq!(detail("--unknown-directive some-value"), "forbidden");
    // Shape alone is not enough: a run of the shortest possible name.
    assert_eq!(detail(&"a".repeat(32)), "forbidden");
    // A block tag outside the closed list is filtered through the same list.
    assert_eq!(detail("<dh>"), "forbidden");
    assert_eq!(detail("<tls-crypt-v3>"), "forbidden");
}

// Every name of the refused constant keeps its own name, iterated from the
// constant so a name added there without a case here fails.
#[test]
fn every_refused_directive_keeps_its_name() {
    assert_eq!(
        super::REFUSED.len(),
        27,
        "a name was added to REFUSED without a case here"
    );
    for name in super::REFUSED {
        assert_eq!(detail(&format!("{name} some-value")), *name, "{name}");
        assert_eq!(detail(&format!("--{name} some-value")), *name, "--{name}");
    }
}

// The inline block names are in the closed list, and the block forms the
// parser refuses by name keep theirs.
#[test]
fn inline_block_names_keep_their_names() {
    // `ca` is an inline tag with a file form: the name survives.
    assert_eq!(detail("ca some-file"), "ca");
    // `cert` and `key` are blocks the parser refuses; they keep their names.
    for tag in ["cert", "key"] {
        assert_eq!(detail(&format!("<{tag}>")), *tag, "{tag}");
    }
    // Every other inline tag is accepted as a block, so its name never reaches
    // a `Forbidden` detail; the profile still needs its `ca`.
    for tag in super::INLINE.iter().filter(|tag| **tag != "ca") {
        let profile = format!(
            "remote vpn.example.test\n<ca>\nFAKE-CA\n</ca>\n<{tag}>\nFAKE-BLOCK\n</{tag}>\n"
        );
        assert!(inspect(profile.as_bytes()).is_ok(), "{tag}: {profile:?}");
    }
}

// An allowed directive the parser still refuses in a position or with a value
// it does not accept keeps its own name.
#[test]
fn allowed_directive_refused_by_its_value_keeps_its_name() {
    assert_eq!(
        detail("remote-cert-tls client"),
        "remote-cert-tls",
        "an allowed name refused in a refused position"
    );
    assert_eq!(detail("setenv opt up file"), "setenv opt");
}

// A block tag the parser refuses whose name is an allowed directive (and not
// an inline tag or a refused name) keeps its name: only `allowed` puts it in
// the closed list.
#[test]
fn refused_block_named_after_an_allowed_directive_keeps_its_name() {
    for tag in ["remote", "client", "tls-client", "dev", "proto"] {
        assert!(!super::REFUSED.contains(&tag) && !super::INLINE.contains(&tag));
        assert_eq!(detail(&format!("<{tag}>")), tag, "{tag}");
    }
}
