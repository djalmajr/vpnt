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
    assert!(inspect(append("setenv UV_Test2 \"quoted value\" # comment").as_bytes()).is_ok());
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

#[test]
fn setenv_keeps_only_known_names_with_the_value_intact() {
    for line in [
        "setenv FORWARD_COMPATIBLE 1",
        "setenv PUSH_PEER_INFO 1",
        "setenv SERVER_POLL_TIMEOUT 60",
        "setenv CLIENT_CERT client",
        "setenv GENERIC_CONFIG on",
        "setenv FRIENDLY_NAME \"my vpn\"",
        "setenv UV_FOO \"a b\"",
        "setenv UV_ bare-prefix",
        "setenv IV_BAR value",
        "setenv IV_ bare-prefix",
        "--setenv UV_Quoted \"a b\" # note",
    ] {
        let inspected = inspect(append(line).as_bytes()).unwrap();
        assert!(
            inspected.normalized.ends_with(&format!("{line}\n")),
            "{line}: normalized was {:?}",
            inspected.normalized
        );
        let again = inspect(inspected.normalized.as_bytes()).unwrap();
        assert_eq!(again.normalized, inspected.normalized, "{line}");
    }
}

#[test]
fn setenv_drops_unknown_names_without_refusing_the_import() {
    // Names that steer a program OpenVPN runs, plus any other name: the line
    // leaves the normalized text and the import continues.
    for name in [
        "BASH_ENV",
        "ENV",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "PATH",
        "OPENSSL_CONF",
        "FOO",
        "_Test2",
        "uv_foo",
        "iv_bar",
        "UV",
        "IV",
        "HOME",
        "LD_LIBRARY_PATH",
    ] {
        let line = format!("setenv {name} secret-value");
        let inspected = inspect(append(&line).as_bytes()).unwrap();
        assert!(
            !inspected.normalized.contains("setenv"),
            "{name}: line survived in {:?}",
            inspected.normalized
        );
        assert!(!inspected.normalized.contains("secret-value"), "{name}");
        let again = inspect(inspected.normalized.as_bytes()).unwrap();
        assert_eq!(again.normalized, inspected.normalized, "{name}");
    }
    // The `--` form and a trailing comment drop the whole line too.
    for line in ["--setenv BASH_ENV /tmp/evil", "setenv PATH /evil # note"] {
        let inspected = inspect(append(line).as_bytes()).unwrap();
        assert!(!inspected.normalized.contains("setenv"), "{line}");
    }
}

#[test]
fn setenv_inside_an_inline_block_is_not_a_directive() {
    let profile = "remote vpn.example.test\n<ca>\nsetenv BASH_ENV /tmp/evil\n</ca>\n";
    let inspected = inspect(profile.as_bytes()).unwrap();
    assert!(inspected.normalized.contains("setenv BASH_ENV /tmp/evil\n"));
}

#[test]
fn dev_and_dev_type_are_validated() {
    for line in [
        "dev tun",
        "dev tun0",
        "dev utun3",
        "dev tun-1.a_b",
        "dev-type tun",
    ] {
        assert!(inspect(append(line).as_bytes()).is_ok(), "{line}");
    }
    // An explicit type wins over the name, in either order.
    for lines in ["dev tap0\ndev-type tun", "dev-type tun\ndev tap0"] {
        assert!(inspect(append(lines).as_bytes()).is_ok(), "{lines}");
    }
    // 15 characters is the longest accepted name.
    let longest = "a".repeat(15);
    assert!(inspect(append(&format!("dev {longest}")).as_bytes()).is_ok());
    for (line, expected) in [
        ("dev tap0", "dev"),
        ("dev tap", "dev"),
        ("dev null", "dev"),
        ("dev ../x", "dev"),
        ("dev", "dev"),
        ("dev tun extra", "dev"),
        ("dev ", "dev"),
        ("--dev tap0", "dev"),
        ("dev-type tap", "dev-type"),
        ("dev-type TUN", "dev-type"),
        ("dev-type", "dev-type"),
        ("dev-type tun extra", "dev-type"),
        ("--dev-type null", "dev-type"),
    ] {
        assert_eq!(
            inspect(append(line).as_bytes()).unwrap_err(),
            ImportError::Forbidden(expected.into()),
            "{line}"
        );
    }
    // 16 characters is one too many.
    let too_long = "a".repeat(16);
    assert_eq!(
        inspect(append(&format!("dev {too_long}")).as_bytes()).unwrap_err(),
        ImportError::Forbidden("dev".into())
    );
    // A character outside the set is refused the same way.
    assert_eq!(
        inspect(append("dev tun*").as_bytes()).unwrap_err(),
        ImportError::Forbidden("dev".into())
    );
}

#[test]
fn dropping_setenv_keeps_a_profile_at_the_size_limit() {
    // A profile at exactly the limit whose dropped setenv line leaves the
    // stored text shorter than the input: both limits still hold.
    let mut content = String::from(MINIMAL);
    content.push_str("setenv BASH_ENV /tmp/evil\n");
    while content.len() + 3 <= MAX_PROFILE_BYTES {
        content.push_str("#x\n");
    }
    if content.len() + 2 == MAX_PROFILE_BYTES {
        content.push_str("#\n");
    } else if content.len() + 1 == MAX_PROFILE_BYTES {
        content.push(' ');
    }
    assert_eq!(content.len(), MAX_PROFILE_BYTES);
    let inspected = inspect(content.as_bytes()).unwrap();
    assert!(!inspected.normalized.contains("setenv"));
    assert!(inspected.normalized.len() < MAX_PROFILE_BYTES);
    let again = inspect(inspected.normalized.as_bytes()).unwrap();
    assert_eq!(again.normalized, inspected.normalized);
}

// ---------------------------------------------------------------------------
// VPT-152: tear-pbt properties. The expected values come from what the
// generator wrote, never from `REFUSED`, `INLINE`, `allowed` or a production
// constant. See `tear_inputs.md`.

use tear_pbt::prelude::*;

/// Largest profile, in bytes, and longest line, without its line end.
const PROFILE_LIMIT: usize = 32 * 1024;
const LINE_LIMIT: usize = 254;

/// Directives that run a program, load a library, read or write a file, or
/// open the management channel. Written from the OpenVPN manual as the obligation.
const DANGEROUS: &[&str] = &[
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "auth-user-pass-verify",
    "client-connect",
    "client-disconnect",
    "client-crresponse",
    "learn-address",
    "tls-crypt-v2-verify",
    "script-security",
    "plugin",
    "iproute",
    "pkcs11-providers",
    "management",
    "management-client",
    "management-external-key",
    "config",
    "cd",
    "chroot",
    "daemon",
    "log",
    "log-append",
    "writepid",
    "status",
    "auth-user-pass",
    "askpass",
    "ca",
    "capath",
    "cert",
    "key",
    "pkcs12",
    "dh",
    "secret",
    "crl-verify",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "tls-export-cert",
    "replay-persist",
    "tmp-dir",
    "dns-updown",
    "dev-node",
    "engine",
    "providers",
    "auth-gen-token-secret",
    "client-config-dir",
    "ifconfig-pool-persist",
    "http-proxy",
    "socks-proxy",
    "port-share",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Eol {
    Lf,
    Crlf,
    Cr,
}

#[derive(Clone, Debug)]
struct RemoteSpec {
    host: &'static str,
    /// The port, and the protocol word with whether it means TCP.
    port: Option<(u16, Option<(&'static str, bool)>)>,
    quote: &'static str,
    dashes: bool,
}

impl RemoteSpec {
    fn line(&self) -> String {
        let Self { host, quote, .. } = self;
        let dashes = if self.dashes { "--" } else { "" };
        let mut line = format!("{dashes}remote {quote}{host}{quote}");
        if let Some((port, proto)) = self.port {
            line.push_str(&format!("\t{port}"));
            if let Some((word, _)) = proto {
                line.push_str(&format!(" {word}"));
            }
        }
        line
    }

    fn expected(&self) -> Remote {
        Remote {
            host: self.host.into(),
            // OpenVPN's registered port when the profile names none.
            port: self.port.map_or(1194, |(port, _)| port),
            proto: self
                .port
                .and_then(|(_, proto)| proto)
                .map(|(_, tcp)| if tcp { Proto::Tcp } else { Proto::Udp }),
        }
    }
}

#[derive(Clone, Debug)]
enum Item {
    Blank,
    Comment(String),
    Plain(&'static str),
    Remote(RemoteSpec),
    Block(&'static str, Vec<&'static str>),
}

/// A valid profile: optional name header, generated items, and one remote and
/// one `ca` block at generated places.
#[derive(Clone, Debug)]
struct Sample {
    name: Option<String>,
    items: Vec<Item>,
    remote: (usize, RemoteSpec),
    ca_at: usize,
    /// Blanks around the lines and line ends, used in rotation.
    pads: Vec<(&'static str, &'static str)>,
    eols: Vec<Eol>,
    last_eol: bool,
}

#[derive(Clone, Debug)]
struct Line {
    text: String,
    /// A line inserted before this one lands inside a block.
    in_block: bool,
}

impl Sample {
    fn ordered(&self) -> Vec<Item> {
        let mut items = self.items.clone();
        let at = self.remote.0 % (items.len() + 1);
        items.insert(at, Item::Remote(self.remote.1.clone()));
        let at = self.ca_at % (items.len() + 1);
        items.insert(at, Item::Block("ca", vec!["FAKE-CA"]));
        items
    }

    fn lines(&self) -> Vec<Line> {
        let mut lines = Vec::new();
        let mut push = |text: String, in_block| lines.push(Line { text, in_block });
        if let Some(name) = &self.name {
            push(format!("# Name: {name}"), false);
        }
        for item in self.ordered() {
            match item {
                Item::Blank => push(String::new(), false),
                Item::Comment(text) => push(text, false),
                Item::Plain(text) => push(text.into(), false),
                Item::Remote(remote) => push(remote.line(), false),
                Item::Block(tag, body) => {
                    push(format!("<{tag}>"), false);
                    for text in body {
                        push(text.into(), true);
                    }
                    push(format!("</{tag}>"), true);
                }
            }
        }
        lines
    }

    fn remotes(&self) -> Vec<Remote> {
        self.ordered()
            .iter()
            .filter_map(|item| match item {
                Item::Remote(remote) => Some(remote.expected()),
                _ => None,
            })
            .collect()
    }

    /// The bytes to import and the text the reader must store for them: the
    /// same lines, each ended by LF and without blanks at its end.
    fn render(&self, lines: &[Line]) -> (Vec<u8>, String) {
        let (mut raw, mut stored) = (String::new(), String::new());
        for (index, line) in lines.iter().enumerate() {
            let (lead, trail) = self.pads[index % self.pads.len()];
            let full = format!("{lead}{}{trail}", line.text);
            let mut eol = self.eols[index % self.eols.len()];
            if full.is_empty() && raw.ends_with('\r') && eol == Eol::Lf {
                // CR + LF would be one line end, not two.
                eol = Eol::Cr;
            }
            raw.push_str(&full);
            if index + 1 < lines.len() || self.last_eol || full.is_empty() {
                raw.push_str(match eol {
                    Eol::Lf => "\n",
                    Eol::Crlf => "\r\n",
                    Eol::Cr => "\r",
                });
            }
            if !line.text.is_empty() {
                stored.push_str(lead);
                stored.push_str(&line.text);
            }
            stored.push('\n');
        }
        (raw.into_bytes(), stored)
    }
}

fn remote_spec() -> Gen<RemoteSpec> {
    let host = gens::constant_from([
        "vpn.example.test",
        "192.0.2.1",
        "a-b.example.test",
        "x",
        "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.test",
    ]);
    let port = gens::frequency([
        (3, gens::constant_from([1u16, 443, 1194, 65535])),
        (1, gens::u16_range(1..=65535)),
    ]);
    let proto = gens::constant_from([
        ("udp", false),
        ("udp4", false),
        ("udp6", false),
        ("tcp", true),
        ("tcp-client", true),
        ("tcp4-client", true),
        ("tcp6-client", true),
    ]);
    gens::tuple((
        host,
        gens::option(gens::tuple((port, gens::option(proto)))),
        gens::constant_from(["", "\"", "'"]),
        gens::bool(),
    ))
    .map(|(host, port, quote, dashes)| RemoteSpec {
        host,
        port,
        quote,
        dashes,
    })
}

fn text_char() -> Gen<char> {
    gens::frequency([
        (6, gens::char_range('a'..='z')),
        (1, gens::constant_from(['"', '\\', '<', '#', '\'', ' '])),
        (1, gens::constant_from(['é', '漢'])),
    ])
}

fn item() -> Gen<Item> {
    let comment = gens::tuple((
        gens::constant_from(["#", ";"]),
        gens::string_of(text_char(), 0..=16),
    ))
    // The dots keep the text free of blanks at its end and of `# Name:`.
    .map(|(mark, text)| Item::Comment(format!("{mark}.{text}.")));
    let plain = gens::constant_from([
        "client",
        "dev tun",
        "nobind",
        "--persist-tun",
        "remote-cert-tls server",
        "cipher AES-256-GCM",
        "tls-version-min 1.2",
        "setenv UV_FOO \"a b\" # note",
        "ignore-unknown-option up",
    ])
    .map(Item::Plain);
    let body = gens::constant_from([
        "FAKE-BODY",
        "",
        "up /bin/fake",
        "--plugin fake.so",
        "remote inside.example.test 1",
        "# Name: inside",
    ]);
    let block = gens::tuple((
        gens::constant_from(["tls-crypt", "tls-auth", "tls-crypt-v2", "extra-certs", "ca"]),
        gens::vec(body, 0..=3),
    ))
    .map(|(tag, body)| Item::Block(tag, body));
    gens::frequency([
        (1, gens::constant(Item::Blank)),
        (2, comment),
        (3, plain),
        (2, remote_spec().map(Item::Remote)),
        (2, block),
    ])
}

fn sample() -> Gen<Sample> {
    let pad = gens::tuple((
        gens::constant_from(["", " ", "\t", "\t "]),
        gens::constant_from(["", " ", "\t", " \t"]),
    ));
    gens::tuple((
        // A shown name has at most 120 characters.
        gens::option(gens::frequency([
            (3, gens::string_of(gens::char_range('a'..='z'), 1..=8)),
            (1, gens::usize_range(118..=120).map(|len| "é".repeat(len))),
        ])),
        gens::vec(item(), 0..=6),
        gens::tuple((gens::usize_range(0..=6), remote_spec())),
        gens::usize_range(0..=7),
        gens::vec(pad, 1..=3),
        gens::vec(gens::constant_from([Eol::Lf, Eol::Crlf, Eol::Cr]), 1..=3),
        gens::bool(),
    ))
    .map(
        |(name, items, remote, ca_at, pads, eols, last_eol)| Sample {
            name,
            items,
            remote,
            ca_at,
            pads,
            eols,
            last_eol,
        },
    )
}

/// The smallest sample, for pinned cases.
fn plain_sample() -> Sample {
    Sample {
        name: None,
        items: vec![],
        remote: (
            0,
            RemoteSpec {
                host: "vpn.example.test",
                port: None,
                quote: "",
                dashes: false,
            },
        ),
        ca_at: 0,
        pads: vec![("", "")],
        eols: vec![Eol::Lf],
        last_eol: false,
    }
}

/// One change to a valid input. Positions wrap around the input length.
#[derive(Clone, Debug)]
enum Edit {
    Swap(usize, u8),
    Insert(usize, u8),
    Remove(usize),
    Cut(usize),
}

impl Edit {
    fn apply(&self, bytes: &mut Vec<u8>) {
        let len = bytes.len().max(1);
        match *self {
            Self::Swap(at, byte) if !bytes.is_empty() => bytes[at % len] = byte,
            Self::Insert(at, byte) => bytes.insert(at % (bytes.len() + 1), byte),
            Self::Remove(at) if !bytes.is_empty() => {
                bytes.remove(at % len);
            }
            Self::Cut(at) => bytes.truncate(at % len),
            _ => {}
        }
    }
}

fn edit() -> Gen<Edit> {
    let at = || gens::usize_range(0..=1023);
    let byte = || {
        gens::frequency([
            (2, gens::u8_range(0..=255)),
            (1, gens::constant_from(*b"\n\r\t <>/#-\"'\\\0")),
        ])
    };
    gens::one_of([
        gens::tuple((at(), byte())).map(|(at, byte)| Edit::Swap(at, byte)),
        gens::tuple((at(), byte())).map(|(at, byte)| Edit::Insert(at, byte)),
        at().map(Edit::Remove),
        at().map(Edit::Cut),
    ])
}

/// [E3] on any accepted input: the stored text is a fixed point.
fn assert_stable(first: &Inspected) {
    let again = inspect(first.normalized.as_bytes());
    prop_assert!(
        again.is_ok(),
        "normalizado-aceito: the stored text was refused: {again:?}"
    );
    let again = again.unwrap();
    prop_assert_eq!(
        &again.normalized,
        &first.normalized,
        "normalizado-estavel: text"
    );
    prop_assert_eq!(&again.name, &first.name, "normalizado-estavel: name");
    prop_assert_eq!(
        &again.remotes,
        &first.remotes,
        "normalizado-estavel: remotes"
    );
}

/// [E1] No byte sequence brings the reader down, and what it accepts obeys
/// the limits and is stable.
#[tear_pbt::test]
fn tear_profile_survives_any_bytes() {
    let raw = gens::frequency([
        (4, gens::bytes_len(0..=64)),
        (
            1,
            gens::tuple((
                gens::u8_range(0..=255),
                gens::usize_range(PROFILE_LIMIT - 2..=PROFILE_LIMIT + 2),
            ))
            .map(|(byte, len)| vec![byte; len]),
        ),
    ])
    .label("raw");
    let edited = gens::tuple((sample(), edit()))
        .map(|(sample, edit)| {
            let mut bytes = sample.render(&sample.lines()).0;
            edit.apply(&mut bytes);
            bytes
        })
        .label("edited");
    property(
        gens::frequency([(1, raw), (3, edited)]),
        |cx, bytes| match inspect(&bytes) {
            Ok(inspected) => {
                cx.collect("accepted");
                prop_assert!(
                    bytes.len() <= PROFILE_LIMIT && inspected.normalized.len() <= PROFILE_LIMIT,
                    "limite-do-perfil: accepted {} bytes, stored {}",
                    bytes.len(),
                    inspected.normalized.len()
                );
                prop_assert!(
                    inspected
                        .normalized
                        .lines()
                        .all(|line| line.len() <= LINE_LIMIT),
                    "limite-da-linha: a longer line was accepted"
                );
                assert_stable(&inspected);
            }
            Err(error) => cx.collect(match error {
                ImportError::TooLarge => "refused: TooLarge",
                ImportError::NotUtf8 => "refused: NotUtf8",
                ImportError::Forbidden(_) => "refused: Forbidden",
                ImportError::Malformed => "refused: Malformed",
                ImportError::NoRemote => "refused: NoRemote",
                ImportError::MissingBlock(_) => "refused: MissingBlock",
            }),
        },
    )
    .check();
}

/// [E3] A generated profile is accepted, keeps its name, its remotes in order
/// and its text, and the stored text is a fixed point.
#[tear_pbt::test]
fn tear_profile_normalized_is_stable() {
    property(sample(), |cx, sample| {
        let (raw, stored) = sample.render(&sample.lines());
        let result = inspect(&raw);
        prop_assert!(result.is_ok(), "perfil-valido-aceito: {result:?}");
        let inspected = result.unwrap();
        cx.collect(format!("remotes: {}", inspected.remotes.len()));
        cx.collect(if sample.last_eol {
            "last line ended"
        } else {
            "last line open"
        });
        prop_assert_eq!(
            &inspected.remotes,
            &sample.remotes(),
            "remotes-do-perfil: generated remotes, in order"
        );
        prop_assert_eq!(&inspected.name, &sample.name, "nome-do-perfil");
        prop_assert_eq!(
            &inspected.normalized,
            &stored,
            "texto-normalizado: LF line ends and no blanks at the end of a line"
        );
        assert_stable(&inspected);
    })
    .check();
}

/// Where the reader stands against its two limits.
#[derive(Clone, Debug)]
enum Near {
    /// Total bytes of the imported file.
    Total(usize),
    /// Total bytes of a file without its last line end and with nothing to
    /// trim: the stored text is one byte longer.
    OpenEnd(usize),
    /// Bytes of one comment line, and blanks after it that do not count.
    Line(usize, usize),
}

/// [E1] The size limits hold on both sides, one byte at a time.
#[tear_pbt::test]
fn tear_profile_limits_are_exact() {
    let near = gens::one_of([
        gens::usize_range(PROFILE_LIMIT - 3..=PROFILE_LIMIT + 3).map(Near::Total),
        gens::usize_range(PROFILE_LIMIT - 2..=PROFILE_LIMIT + 1).map(Near::OpenEnd),
        gens::tuple((
            gens::usize_range(LINE_LIMIT - 2..=LINE_LIMIT + 2),
            gens::usize_range(0..=3),
        ))
        .map(|(len, blanks)| Near::Line(len, blanks)),
    ]);
    property(gens::tuple((sample(), near)), |cx, (mut sample, near)| {
        if let Near::OpenEnd(_) = near {
            sample.pads = vec![("", "")];
            sample.eols = vec![Eol::Lf];
            sample.last_eol = false;
        }
        let (mut raw, mut stored) = sample.render(&sample.lines());
        let expected = match near {
            Near::Total(total) | Near::OpenEnd(total) => {
                // Comment lines in front fill the file up to `total` bytes.
                let mut filler = String::new();
                while filler.len() + raw.len() < total {
                    let missing = total - raw.len() - filler.len();
                    let take = missing.min(200);
                    // One byte left is a blank line.
                    let mark = if take > 1 { "#" } else { "" };
                    filler.push_str(&format!("{mark}{}\n", "x".repeat(take.saturating_sub(2))));
                }
                raw.splice(0..0, filler.bytes());
                stored.insert_str(0, &filler);
                prop_assert_eq!(raw.len(), total, "fixture: file size");
                (total > PROFILE_LIMIT || stored.len() > PROFILE_LIMIT)
                    .then_some(ImportError::TooLarge)
            }
            Near::Line(len, blanks) => {
                let line = format!("#{}", "x".repeat(len - 1));
                raw.splice(0..0, format!("{line}{}\n", " ".repeat(blanks)).bytes());
                stored.insert_str(0, &format!("{line}\n"));
                (len > LINE_LIMIT).then_some(ImportError::Malformed)
            }
        };
        cx.collect(match (&near, &expected) {
            (Near::Total(_), None) => "total: fits",
            (Near::Total(_), Some(_)) => "total: exceeds",
            (Near::OpenEnd(_), None) => "open end: fits",
            (Near::OpenEnd(_), Some(_)) => "open end: exceeds",
            (Near::Line(..), None) => "line: fits",
            (Near::Line(..), Some(_)) => "line: exceeds",
        });
        let result = inspect(&raw);
        match expected {
            Some(error) => prop_assert_eq!(result.err(), Some(error), "limite-recusado: {near:?}"),
            None => {
                prop_assert!(result.is_ok(), "limite-aceito: {near:?} gave {result:?}");
                prop_assert_eq!(
                    &result.unwrap().normalized,
                    &stored,
                    "limite-aceito: stored text"
                );
            }
        }
    })
    .check();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Outside,
    Comment,
    InBlock,
}

#[derive(Clone, Debug)]
struct Injection {
    place: Place,
    at: usize,
    lead: &'static str,
    dashes: bool,
    word: &'static str,
    args: &'static str,
}

/// [E2] A dangerous directive is refused on every line outside a block, and
/// only there: a comment or a block body with the same words changes nothing.
#[tear_pbt::test]
fn tear_profile_refuses_dangerous_directives_anywhere() {
    let injection = gens::tuple((
        gens::frequency([
            (4, gens::constant(Place::Outside)),
            (1, gens::constant(Place::Comment)),
            (1, gens::constant(Place::InBlock)),
        ]),
        gens::usize_range(0..=31),
        gens::constant_from(["", " ", "\t", " \t "]),
        gens::bool(),
        gens::constant_from(DANGEROUS.iter().copied()),
        gens::constant_from([
            "",
            " /bin/fake",
            "\t\"fake file\" 1",
            " \"unterminated",
            " # note",
            "\t",
        ]),
    ))
    .map(|(place, at, lead, dashes, word, args)| Injection {
        place,
        at,
        lead,
        dashes,
        word,
        args,
    });
    property(gens::tuple((sample(), injection)), |cx, (sample, inj)| {
        let mut lines = sample.lines();
        // Every index where a new line lands in the wanted place; after the
        // last line is outside too, because every block is closed.
        let spots: Vec<usize> = (0..=lines.len())
            .filter(|&index| {
                lines.get(index).is_some_and(|line| line.in_block) == (inj.place == Place::InBlock)
            })
            .collect();
        let spot = spots[inj.at % spots.len()];
        let after_block = lines[..spot].iter().any(|line| line.in_block);
        let Injection {
            lead, word, args, ..
        } = inj;
        let mark = if inj.place == Place::Comment { "#" } else { "" };
        let dashes = if inj.dashes { "--" } else { "" };
        lines.insert(
            spot,
            Line {
                text: format!("{mark}{lead}{dashes}{word}{args}")
                    .trim_end()
                    .to_owned(),
                in_block: inj.place == Place::InBlock,
            },
        );
        let (raw, stored) = sample.render(&lines);
        let result = inspect(&raw);
        cx.collect(match (inj.place, after_block) {
            (Place::Outside, false) => "outside, before any block",
            (Place::Outside, true) => "outside, after a block",
            (Place::Comment, _) => "comment",
            (Place::InBlock, _) => "in a block",
        });
        if inj.place == Place::Outside {
            let Err(ImportError::Forbidden(detail)) = &result else {
                prop_assert!(false, "proibida-recusada: {word} gave {result:?}");
                return;
            };
            prop_assert!(
                detail == word || detail == "forbidden",
                "proibida-detalhe: {word} was reported as {detail}"
            );
        } else {
            prop_assert!(
                result.is_ok(),
                "texto-nao-e-diretiva: {word} in {:?} gave {result:?}",
                inj.place
            );
            let inspected = result.unwrap();
            prop_assert_eq!(
                &inspected.remotes,
                &sample.remotes(),
                "texto-nao-e-diretiva: remotes"
            );
            prop_assert_eq!(&inspected.name, &sample.name, "texto-nao-e-diretiva: name");
            prop_assert_eq!(
                &inspected.normalized,
                &stored,
                "texto-nao-e-diretiva: stored text"
            );
        }
    })
    // Planted defect: a dangerous directive accepted once the `ca` block closed.
    .example((
        plain_sample(),
        Injection {
            place: Place::Outside,
            at: 1,
            lead: "",
            dashes: false,
            word: "up",
            args: "",
        },
    ))
    .check();
}

/// Where the fictitious secret sits; `{}` is the secret. The first list is
/// refused at that line, the second is accepted.
const SECRET_REFUSED: &[&str] = &[
    "{}",
    "--{}",
    "{} value",
    "<{}>",
    "</{}>",
    "up {}",
    "up \"{}",
    "remote {}_ 1194",
    "remote vpn.example.test {}",
    "remote vpn.example.test 1194 {}",
    "remote-cert-tls {}",
    "setenv opt {}",
    "setenv {}- value",
    "verify-x509-name \"{}",
    "verify-x509-name {}\\",
    "<tls-crypt>\n<{}\n</tls-crypt>",
    "<tls-crypt>\n{}",
];
const SECRET_ACCEPTED: &[&str] = &[
    "# {}",
    "setenv FOO {}",
    "verify-x509-name \"{}\"",
    "<tls-crypt>\n{}\n</tls-crypt>",
];

/// [E4] A secret pasted anywhere never reaches a diagnostic: neither the
/// `Display` nor the `Debug` of the error, nor the `Debug` of `Inspected`.
#[tear_pbt::test]
fn tear_profile_diagnostics_hide_the_secret() {
    let secret = gens::one_of([
        gens::string_of(gens::char_from(Charset::Alphanumeric), 8..=40).map(|s| format!("zq{s}")),
        gens::string_of(gens::char_range('a'..='f'), 8..=32).map(|s| format!("0{s}")),
        gens::string_of(gens::char_range('a'..='z'), 2..=8).map(|s| format!("zq-{s}-zq")),
    ]);
    let shape = gens::one_of([
        gens::constant_from(SECRET_REFUSED.iter().map(|shape| (*shape, false))),
        gens::constant_from(SECRET_ACCEPTED.iter().map(|shape| (*shape, true))),
    ]);
    // An accepted line may be followed by an error of another line.
    property(
        gens::tuple((secret, shape, gens::bool())),
        |cx, (secret, (shape, accepted), broken)| {
            let mut input = append(&shape.replace("{}", &secret));
            if broken {
                input.push_str("remote\n");
            }
            let result = inspect(input.as_bytes());
            prop_assert_eq!(
                result.is_ok(),
                accepted && !broken,
                "fixture: {shape:?} gave {result:?}"
            );
            cx.collect(if result.is_ok() {
                "accepted"
            } else {
                "refused"
            });
            let mut shown = format!("{result:?}");
            if let Err(error) = &result {
                shown.push_str(&error.to_string());
            }
            prop_assert!(
                !shown.contains(&secret),
                "segredo-no-diagnostico: {shape:?} showed {shown}"
            );
        },
    )
    .check();
}

/// [E3] A `setenv` line outside an inline block keeps its line only when its
/// name is one of the fixed names or starts with `UV_` or `IV_` in exact
/// case. A well-formed name outside the list drops the whole line and the
/// import continues; a malformed name or `opt` is refused. The expected
/// names are written here from the obligation, not read from production.
#[tear_pbt::test]
fn tear_profile_setenv_only_keeps_known_names() {
    fn known(name: &str) -> bool {
        matches!(
            name,
            "FORWARD_COMPATIBLE"
                | "PUSH_PEER_INFO"
                | "SERVER_POLL_TIMEOUT"
                | "CLIENT_CERT"
                | "GENERIC_CONFIG"
                | "FRIENDLY_NAME"
        ) || name.starts_with("UV_")
            || name.starts_with("IV_")
    }
    let injection = gens::tuple((
        gens::usize_range(0..=31),
        gens::bool(),
        gens::constant_from([
            "BASH_ENV",
            "ENV",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "OPENSSL_CONF",
            "FOO",
            "_Test",
            "UV_FOO",
            "IV_BAR",
            "UV_",
            "IV_",
            "uv_foo",
            "iv_bar",
            "UV",
            "FORWARD_COMPATIBLE",
            "GENERIC_CONFIG",
            "opt",
            "4bad",
            "bad-name",
        ]),
        gens::constant_from(["bar", "\"a b\"", "x", "a\\ b"]),
    ));
    property(
        gens::tuple((sample(), injection)),
        |cx, (sample, (at, dashes, name, value))| {
            let mut lines = sample.lines();
            // Only spots outside a block: inside one, `setenv` is body text.
            // A spot at the end of the list lands after the last line, which is
            // outside too, because every block is closed.
            // Past the `# Name:` header when there is one: a directive before
            // it ends the header, so the first and second passes would read the
            // name differently for a reason this property does not test.
            let spots: Vec<usize> = (usize::from(sample.name.is_some())..=lines.len())
                .filter(|&index| index == lines.len() || !lines[index].in_block)
                .collect();
            let spot = spots[at % spots.len()];
            let text = format!("{}setenv {name} {value}", if dashes { "--" } else { "" });
            lines.insert(
                spot,
                Line {
                    text,
                    in_block: false,
                },
            );
            let (raw, stored) = sample.render(&lines);
            let result = inspect(&raw);
            cx.collect(match (name, known(name)) {
                ("opt", _) => "opt refused",
                ("4bad", _) | ("bad-name", _) => "malformed refused",
                (_, true) => "known kept",
                (_, false) => "unknown dropped",
            });
            if name == "opt" {
                prop_assert_eq!(
                    result.err(),
                    Some(ImportError::Forbidden("setenv opt".into())),
                    "setenv-opt: {name}"
                );
            } else if matches!(name, "4bad" | "bad-name") {
                prop_assert_eq!(
                    result.err(),
                    Some(ImportError::Malformed),
                    "setenv-malformado: {name}"
                );
            } else {
                let inspected =
                    result.unwrap_or_else(|error| panic!("setenv-aceito: {name} gave {error:?}"));
                // `stored` has one line per input line, in the same order, so
                // dropping the inserted line removes exactly `spot` from it.
                let expected: String = if known(name) {
                    stored.clone()
                } else {
                    stored
                        .lines()
                        .enumerate()
                        .filter(|(index, _)| *index != spot)
                        .map(|(_, line)| format!("{line}\n"))
                        .collect()
                };
                prop_assert_eq!(
                    &inspected.normalized,
                    &expected,
                    "setenv-normalizado: {name} kept={}",
                    known(name)
                );
                assert_stable(&inspected);
            }
        },
    )
    .check();
}
