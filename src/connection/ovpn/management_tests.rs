use super::*;
use std::io::Cursor;

#[test]
fn pk_sign_keeps_the_whole_algorithm_after_the_first_comma() {
    // Mutation captured: splitting at the last comma drops hashalg and saltlen.
    let event = parse(b">PK_SIGN:AAEC,RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest\r\n");
    assert_eq!(
        event,
        Event::Sign {
            data: vec![0, 1, 2],
            algorithm: Some("RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest".into()),
        }
    );
}

#[test]
fn pk_sign_from_an_old_client_protocol_has_no_algorithm() {
    assert_eq!(
        parse(b">PK_SIGN:AAEC\n"),
        Event::Sign {
            data: vec![0, 1, 2],
            algorithm: None
        }
    );
}

#[test]
fn pk_sign_without_decodable_data_is_malformed() {
    // Mutation captured: accepting empty data would ask the token to sign nothing.
    assert_eq!(
        parse(b">PK_SIGN:,RSA_PKCS1_PADDING\n"),
        Event::UnreadableSign
    );
    assert_eq!(
        parse(b">PK_SIGN:%%%,RSA_PKCS1_PADDING\n"),
        Event::UnreadableSign
    );
}

#[test]
fn exiting_after_a_refused_authorization_reports_auth_failure() {
    // The line a real server sent when it refused the profile.
    let Event::State(state) = parse(b">STATE:1794850171,EXITING,auth-failure,,,,,\r\n") else {
        panic!("expected a state");
    };
    assert_eq!(state.phase, Phase::Exiting);
    assert_eq!(state.reason, Some(Reason::AuthFailure));
    // The remote address belongs to CONNECTED only; this real line carries none.
    assert_eq!(state.remote_ipv4, None);
}

#[test]
fn connected_carries_the_tunnel_address_and_no_failure_reason() {
    // Mutation captured: deriving a reason for every phase would read
    // "SUCCESS" as a failure.
    let Event::State(state) =
        parse(b">STATE:1794850320,CONNECTED,SUCCESS,10.8.0.6,198.51.100.7,1195,,\n")
    else {
        panic!("expected a state");
    };
    assert_eq!(state.phase, Phase::Connected);
    assert_eq!(state.reason, None);
    assert_eq!(state.tunnel_ipv4, Some(Ipv4Addr::new(10, 8, 0, 6)));
    // The real line's fifth field is the optional remote server address
    // (management documentation: shown for CONNECTED, since OpenVPN 2.1).
    assert_eq!(state.remote_ipv4, Some(Ipv4Addr::new(198, 51, 100, 7)));
}

#[test]
fn remote_ipv4_is_captured_only_for_connected_and_only_as_ipv4() {
    // Absent field: the state stands, the remote stays None.
    let Event::State(state) = parse(b">STATE:1794850320,CONNECTED,SUCCESS,10.8.0.6\n") else {
        panic!("expected a state");
    };
    assert_eq!(state.tunnel_ipv4, Some(Ipv4Addr::new(10, 8, 0, 6)));
    assert_eq!(state.remote_ipv4, None);
    // Hostile values: a hostname, IPv6, an out-of-range octet and an empty
    // field all become None without disturbing the rest of the state.
    for remote in ["vpn.example.test", "2001:db8::1", "198.51.100.256", ""] {
        let line = format!(">STATE:1794850320,CONNECTED,SUCCESS,10.8.0.6,{remote},1195,,\n");
        let Event::State(state) = parse(line.as_bytes()) else {
            panic!("expected a state");
        };
        assert_eq!(state.remote_ipv4, None, "{remote}");
        assert_eq!(
            state.tunnel_ipv4,
            Some(Ipv4Addr::new(10, 8, 0, 6)),
            "{remote}"
        );
        assert_eq!(state.phase, Phase::Connected, "{remote}");
    }
    // Other phases never capture the field, even when the line carries one.
    let Event::State(state) =
        parse(b">STATE:1794850400,RECONNECTING,ping-restart,10.8.0.6,198.51.100.7,1195,,\n")
    else {
        panic!("expected a state");
    };
    assert_eq!(state.phase, Phase::Reconnecting);
    assert_eq!(state.reason, Some(Reason::PingRestart));
    assert_eq!(state.remote_ipv4, None);
}

#[test]
fn reconnecting_after_a_ping_timeout_reports_ping_restart() {
    let Event::State(state) = parse(b">STATE:1794850400,RECONNECTING,ping-restart,,,,,\n") else {
        panic!("expected a state");
    };
    assert_eq!(
        (state.phase, state.reason),
        (Phase::Reconnecting, Some(Reason::PingRestart))
    );
}

#[test]
fn state_without_a_numeric_timestamp_is_malformed() {
    assert_eq!(
        parse(b">STATE:soon,CONNECTED,SUCCESS,,,,,\n"),
        Event::Malformed
    );
}

#[test]
fn hold_certificate_and_fatal_requests_are_recognized() {
    assert_eq!(parse(b">HOLD:Waiting for hold release:0\n"), Event::Hold);
    assert_eq!(parse(b">NEED-CERTIFICATE:vpnt\n"), Event::NeedCertificate);
    assert_eq!(parse(b">FATAL:cannot open tun\n"), Event::Fatal);
}

#[test]
fn replies_and_informational_lines_are_ignored() {
    for line in [
        &b">INFO:OpenVPN Management Interface Version 5\n"[..],
        b">LOG:1794850171,I,Initialization Sequence Completed\n",
        b"SUCCESS: real-time state notification set to ON\n",
        b"ERROR: unknown command\n",
        b"END\n",
    ] {
        assert_eq!(parse(line), Event::Ignored);
    }
}

#[test]
fn non_utf8_lines_are_malformed() {
    assert_eq!(parse(b">HOLD:\xff\n"), Event::Malformed);
}

#[test]
fn read_line_refuses_a_line_longer_than_the_bound() {
    // Mutation captured: dropping the length check accepts the oversized line
    // (the take() bound itself is exercised by the session test).
    let mut reader = Cursor::new(vec![b'a'; MAX_LINE + 10]);
    let error = read_line(&mut reader, &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn read_line_accepts_a_line_at_the_bound_and_then_reports_end_of_stream() {
    let mut bytes = vec![b'a'; MAX_LINE - 1];
    bytes.push(b'\n');
    let mut reader = Cursor::new(bytes);
    let mut line = Vec::new();
    assert_eq!(read_line(&mut reader, &mut line).unwrap(), ReadLine::Line);
    assert_eq!(line.len(), MAX_LINE);
    line.clear();
    assert_eq!(read_line(&mut reader, &mut line).unwrap(), ReadLine::End);
}

/// A socket whose read timeout passes between two pieces of the stream.
struct Interrupted(std::collections::VecDeque<io::Result<&'static [u8]>>);

impl Read for Interrupted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let piece = self.0.pop_front().unwrap_or(Ok(b""))?;
        buffer[..piece.len()].copy_from_slice(piece);
        Ok(piece.len())
    }
}

#[test]
fn read_line_completes_a_line_a_timeout_split_and_keeps_the_last_one() {
    let timeout = || Err(io::ErrorKind::WouldBlock.into());
    let mut reader = io::BufReader::new(Interrupted(
        [
            Ok(b">HOLD:one\n>STA".as_slice()),
            timeout(),
            timeout(),
            Ok(b"TE:2,AUTH\n"),
            timeout(),
            Ok(b">FATAL:last"),
        ]
        .into(),
    ));
    let mut line = Vec::new();
    let mut read = |expected, text: &[u8]| {
        assert_eq!(read_line(&mut reader, &mut line).unwrap(), expected);
        assert_eq!(line, text);
        if expected == ReadLine::Line {
            line.clear();
        }
    };
    read(ReadLine::Line, b">HOLD:one\n");
    read(ReadLine::Timeout, b">STA");
    read(ReadLine::Timeout, b">STA");
    read(ReadLine::Line, b">STATE:2,AUTH\n");
    read(ReadLine::Timeout, b"");
    read(ReadLine::Line, b">FATAL:last");
    read(ReadLine::End, b"");
}

#[test]
fn signature_is_base64_in_64_column_lines_closed_by_end() {
    // Mutation captured: without the END line openvpn keeps waiting.
    let command = signature(&[7; 100]);
    let lines: Vec<&str> = command.lines().collect();
    assert_eq!(lines.first(), Some(&"pk-sig"));
    assert_eq!(lines.last(), Some(&"END"));
    assert_eq!(
        lines[1..lines.len() - 1]
            .iter()
            .map(|line| line.len())
            .collect::<Vec<_>>(),
        [64, 64, 8]
    );
    assert_eq!(
        STANDARD.decode(lines[1..lines.len() - 1].concat()).unwrap(),
        [7; 100]
    );
}

#[test]
fn certificate_is_a_pem_block_inside_the_certificate_command() {
    let command = certificate(&[1, 2, 3]);
    assert_eq!(
        command,
        "certificate\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\nEND\n"
    );
}

#[test]
fn updown_events() {
    assert_eq!(parse(b">UPDOWN:UP\n"), Event::Up);
    assert_eq!(parse(b">UPDOWN:DOWN\n"), Event::Down);
    assert_eq!(
        parse(b">UPDOWN:ENV,dev=vpnt0\n"),
        Event::Env {
            key: "dev".into(),
            value: "vpnt0".into()
        }
    );
    assert_eq!(parse(b">UPDOWN:ENV,END\n"), Event::EnvEnd);
    assert_eq!(parse(b">UPDOWN:ENV,=x\n"), Event::MalformedEnv);
    assert_eq!(parse(b">UPDOWN:ENV,broken\n"), Event::MalformedEnv);
    assert_eq!(parse(b">UPDOWN:ENV\n"), Event::MalformedEnv);
    assert_eq!(parse(b">UPDOWN:SOMETHING\n"), Event::MalformedEnv);
}

#[test]
fn sign_debug_shows_the_size_of_the_data_only() {
    let event = parse(b">PK_SIGN:AAEC,RSA_PKCS1_PADDING\n");
    assert_eq!(
        format!("{event:?}"),
        r#"Sign { data: <3 bytes>, algorithm: Some("RSA_PKCS1_PADDING") }"#
    );
}

#[test]
fn environment_debug_redacts_value() {
    let event = parse(b">UPDOWN:ENV,probe_key=synthetic_private_value\n");
    let debug = format!("{event:?}");
    assert!(debug.contains("probe_key"));
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("synthetic_private_value"));
    assert_eq!(parse(b">UPDOWN:ENV,foo=\xff\n"), Event::MalformedEnv);
}

// ---------------------------------------------------------------------------
// VPT-152: tear-pbt properties. The expected events are the ones the generator
// wrote as lines. See `tear_inputs.md`.

use io::BufReader;
use tear_pbt::prelude::*;

/// Longest line the driver accepts, line end included.
const LINE_LIMIT: usize = 16 * 1024;

/// Delivers the bytes in the generated piece sizes, in rotation, as a socket
/// may.
struct Pieces {
    bytes: Vec<u8>,
    at: usize,
    sizes: Vec<usize>,
    turn: usize,
}

impl Read for Pieces {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = self.sizes[self.turn % self.sizes.len()];
        self.turn += 1;
        let left = &self.bytes[self.at..];
        let count = size.min(buffer.len()).min(left.len());
        buffer[..count].copy_from_slice(&left[..count]);
        self.at += count;
        Ok(count)
    }
}

/// A message of the protocol, with the event it must become.
#[derive(Clone, Debug)]
enum Message {
    Up,
    Down,
    EnvEnd,
    Env(String, String),
    Hold,
    Connected([u8; 4]),
    Refused,
    NeedCertificate,
    Sign(Vec<u8>, Option<&'static str>),
    Fatal,
    Info(String),
}

impl Message {
    fn line(&self) -> String {
        match self {
            Self::Up => ">UPDOWN:UP".into(),
            Self::Down => ">UPDOWN:DOWN".into(),
            Self::EnvEnd => ">UPDOWN:ENV,END".into(),
            Self::Env(key, value) => format!(">UPDOWN:ENV,{key}={value}"),
            Self::Hold => ">HOLD:Waiting for hold release:0".into(),
            Self::Connected([a, b, c, d]) => {
                format!(">STATE:1794850320,CONNECTED,SUCCESS,{a}.{b}.{c}.{d},198.51.100.7,1195,,")
            }
            Self::Refused => ">STATE:1794850171,EXITING,auth-failure,,,,,".into(),
            Self::NeedCertificate => ">NEED-CERTIFICATE:vpnt".into(),
            Self::Sign(data, algorithm) => {
                let algorithm = algorithm.map_or(String::new(), |name| format!(",{name}"));
                format!(">PK_SIGN:{}{algorithm}", STANDARD.encode(data))
            }
            Self::Fatal => ">FATAL:cannot open tun".into(),
            Self::Info(text) => format!(">INFO:{text}"),
        }
    }

    fn event(&self) -> Event {
        match self {
            Self::Up => Event::Up,
            Self::Down => Event::Down,
            Self::EnvEnd => Event::EnvEnd,
            Self::Env(key, value) => Event::Env {
                key: key.clone(),
                value: value.clone(),
            },
            Self::Hold => Event::Hold,
            Self::Connected(address) => Event::State(State {
                phase: Phase::Connected,
                reason: None,
                tunnel_ipv4: Some(Ipv4Addr::from(*address)),
                remote_ipv4: Some(Ipv4Addr::new(198, 51, 100, 7)),
            }),
            Self::Refused => Event::State(State {
                phase: Phase::Exiting,
                reason: Some(Reason::AuthFailure),
                tunnel_ipv4: None,
                remote_ipv4: None,
            }),
            Self::NeedCertificate => Event::NeedCertificate,
            Self::Sign(data, algorithm) => Event::Sign {
                data: data.clone(),
                algorithm: algorithm.map(str::to_owned),
            },
            Self::Fatal => Event::Fatal,
            Self::Info(_) => Event::Ignored,
        }
    }
}

fn message() -> Gen<Message> {
    let word = |len| gens::string_of(gens::char_range('a'..='z'), len);
    let value = gens::string_of(
        gens::constant_from(['a', '1', '=', ',', ':', '>', ' ', 'é']),
        0..=12,
    );
    gens::one_of([
        gens::constant_from([
            Message::Up,
            Message::Down,
            Message::EnvEnd,
            Message::Hold,
            Message::Refused,
            Message::NeedCertificate,
            Message::Fatal,
        ]),
        gens::tuple((word(1..=6), value)).map(|(key, value)| Message::Env(key, value)),
        gens::tuple((
            gens::u8_range(0..=255),
            gens::u8_range(0..=255),
            gens::u8_range(0..=255),
            gens::u8_range(0..=255),
        ))
        .map(|(a, b, c, d)| Message::Connected([a, b, c, d])),
        gens::tuple((
            gens::bytes_len(1..=40),
            gens::constant_from([None, Some("RSA_PKCS1_PSS_PADDING,hashalg=SHA256")]),
        ))
        .map(|(data, algorithm)| Message::Sign(data, algorithm)),
        word(0..=12).map(Message::Info),
    ])
}

#[derive(Clone, Debug)]
enum Sent {
    /// A protocol message.
    Message(Message),
    /// The same text behind something else, or without its `>`.
    Unmarked(&'static str, Message),
    /// A line of this many bytes, line end included.
    Long(usize),
}

impl Sent {
    fn text(&self, eol: &str) -> String {
        match self {
            Self::Message(message) => format!("{}{eol}", message.line()),
            Self::Unmarked(before, message) => format!("{before}{}{eol}", &message.line()[1..]),
            Self::Long(len) => format!("{}{eol}", "a".repeat(len - eol.len())),
        }
    }
}

/// [E6] The lines and events do not depend on how the bytes are cut; a line
/// over the limit is refused; only a line that starts with `>` is an event.
#[tear_pbt::test]
fn tear_management_lines_do_not_depend_on_pieces() {
    let sent = gens::frequency([
        (5, message().map(Sent::Message)),
        (
            3,
            gens::tuple((
                gens::constant_from(["", " >", "\t>", "x>", "SUCCESS: >", "\u{feff}>", "\r>"]),
                message(),
            ))
            .map(|(before, message)| Sent::Unmarked(before, message)),
        ),
        (
            1,
            gens::usize_range(LINE_LIMIT - 2..=LINE_LIMIT + 2).map(Sent::Long),
        ),
    ]);
    let sizes = gens::vec(
        gens::frequency([
            (3, gens::usize_range(1..=7)),
            (1, gens::usize_range(1000..=20_000)),
        ]),
        1..=4,
    );
    property(
        gens::tuple((
            gens::vec(
                gens::tuple((sent, gens::constant_from(["\n", "\r\n"]))),
                0..=8,
            ),
            sizes,
            gens::constant_from([1usize, 16, 8192]),
            // Whether the stream ends without the last line end.
            gens::bool(),
        )),
        |cx, (sent, sizes, capacity, open_end)| {
            let mut texts: Vec<String> = sent.iter().map(|(sent, eol)| sent.text(eol)).collect();
            if open_end && let Some(last) = texts.last_mut() {
                last.pop();
            }
            let mut reader = BufReader::with_capacity(
                capacity,
                Pieces {
                    bytes: texts.concat().into_bytes(),
                    at: 0,
                    sizes,
                    turn: 0,
                },
            );
            let mut line = Vec::new();
            for ((sent, _), text) in sent.iter().zip(&texts) {
                let result = read_line(&mut reader, &mut line);
                if text.len() > LINE_LIMIT {
                    cx.collect("line over the limit");
                    let kind = result.err().map(|error| error.kind());
                    prop_assert_eq!(
                        kind,
                        Some(io::ErrorKind::InvalidData),
                        "linha-longa-recusada: {} bytes",
                        text.len()
                    );
                    // The session ends here, as in the driver loop.
                    return;
                }
                prop_assert!(
                    matches!(result, Ok(ReadLine::Line)),
                    "linha-entregue: {} bytes gave {result:?}",
                    text.len()
                );
                let line = std::mem::take(&mut line);
                prop_assert!(
                    line == text.as_bytes(),
                    "linha-igual: {} bytes sent, {} read",
                    text.len(),
                    line.len()
                );
                let event = parse(&line);
                match sent {
                    Sent::Message(message) => {
                        cx.collect("marked");
                        prop_assert_eq!(event, message.event(), "linha-vira-evento: {text:?}");
                    }
                    Sent::Unmarked(..) => {
                        cx.collect("unmarked");
                        prop_assert!(
                            matches!(event, Event::Ignored | Event::Malformed),
                            "sem-marca-nao-e-evento: {text:?} gave {event:?}"
                        );
                    }
                    Sent::Long(_) => {
                        cx.collect("line at the limit");
                        prop_assert_eq!(event, Event::Ignored, "linha-longa-ignorada");
                    }
                }
            }
            prop_assert!(
                matches!(read_line(&mut reader, &mut line), Ok(ReadLine::End)),
                "fim-do-fluxo: a line that was not sent"
            );
        },
    )
    // Planted defect: a line without `>` parsed as an event.
    .example((
        vec![(Sent::Unmarked("", Message::Up), "\n")],
        vec![1],
        1,
        false,
    ))
    .check();
}

/// [E1] No byte sequence brings the reader or the parser down, and bytes that
/// do not start with `>` are never an event.
#[tear_pbt::test]
fn tear_management_survives_any_bytes() {
    let at = || gens::usize_range(0..=255);
    let byte = || {
        gens::frequency([
            (2, gens::u8_range(0..=255)),
            (1, gens::constant_from(*b">:,=\r\n\0")),
        ])
    };
    let raw = gens::bytes_len(0..=64).label("raw");
    // swap, insert, remove, cut
    let edited = gens::tuple((message(), gens::usize_range(0..=3), at(), byte()))
        .map(|(message, kind, at, byte)| {
            let mut bytes = format!("{}\n", message.line()).into_bytes();
            let at = at % bytes.len();
            match kind {
                0 => bytes[at] = byte,
                1 => bytes.insert(at, byte),
                2 => {
                    bytes.remove(at);
                }
                _ => bytes.truncate(at),
            }
            bytes
        })
        .label("edited");
    property(gens::frequency([(1, raw), (3, edited)]), |cx, bytes| {
        let mut reader = Cursor::new(&bytes);
        let (mut line, mut seen) = (Vec::new(), Vec::new());
        while read_line(&mut reader, &mut line).unwrap() == ReadLine::Line {
            let line = std::mem::take(&mut line);
            seen.extend_from_slice(&line);
            for event in [parse(&line), parse(&bytes)] {
                cx.collect(match event {
                    Event::Ignored => "refused: Ignored",
                    Event::Malformed | Event::MalformedEnv | Event::UnreadableSign => {
                        "refused: malformed"
                    }
                    _ => "accepted",
                });
            }
            let event = parse(&line);
            prop_assert!(
                line.starts_with(b">") || matches!(event, Event::Ignored | Event::Malformed),
                "sem-marca-nao-e-evento: {line:?} gave {event:?}"
            );
        }
        prop_assert_eq!(&seen, &bytes, "bytes-entregues: lines joined");
    })
    .check();
}

/// Lines with a fictitious secret at `{}` in a place the event promises not to
/// show: `Env` redacts its value and every other event here keeps no text.
/// An `Env` key and a decoded `PK_SIGN` are shown by design and stay out.
const SECRET_LINES: &[&str] = &[
    ">UPDOWN:ENV,password={}",
    ">UPDOWN:ENV,{}",
    ">UPDOWN:{}",
    ">STATE:1794850171,EXITING,{},,,,,",
    ">STATE:1794850171,{},x,,,,,",
    ">STATE:{},CONNECTED,SUCCESS,,,,,",
    ">STATE:1794850320,CONNECTED,SUCCESS,{},{},1195,,",
    ">HOLD:{}",
    ">NEED-CERTIFICATE:{}",
    ">PK_SIGN:%{},RSA_PKCS1_PADDING",
    ">FATAL:{}",
    ">INFO:{}",
    ">{}:x",
    "{}",
    "ERROR: {}",
];

/// [E4] A secret in a line never shows in the `Debug` of the event nor in the
/// error of a line over the limit; the redacted value still reaches the driver.
#[tear_pbt::test]
fn tear_management_diagnostics_hide_the_secret() {
    let secret = gens::string_of(gens::char_from(Charset::Alphanumeric), 6..=24)
        .map(|text| format!("zq{text}"));
    property(
        gens::tuple((
            gens::constant_from(SECRET_LINES.iter().copied()),
            secret,
            gens::constant_from([0usize, LINE_LIMIT]),
            gens::bool(),
        )),
        |cx, (shape, secret, padding, bad_utf8)| {
            let mut bytes = shape.replace("{}", &secret).into_bytes();
            if bad_utf8 {
                bytes.push(0xff);
            }
            bytes.resize(bytes.len() + padding, b'a');
            bytes.push(b'\n');
            let mut line = Vec::new();
            let shown = match read_line(&mut Cursor::new(&bytes), &mut line) {
                Ok(_) => {
                    cx.collect(if bad_utf8 { "not UTF-8" } else { "event" });
                    let event = parse(&line);
                    if shape.contains("password") && !bad_utf8 {
                        prop_assert!(
                            matches!(&event, Event::Env { value, .. } if *value == secret),
                            "valor-entregue: the driver needs the value"
                        );
                    }
                    format!("{event:?}")
                }
                Err(error) => {
                    cx.collect("line over the limit");
                    format!("{error} {error:?}")
                }
            };
            prop_assert!(
                !shown.contains(&secret),
                "segredo-no-diagnostico: {shape:?} showed {shown}"
            );
        },
    )
    .check();
}
