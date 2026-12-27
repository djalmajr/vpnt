//! VPT-148: generated input against the readers. See `src/tear_protocols.md`.
use super::*;
use crate::model::{OvpnSettings, OvpnTls, Profile};
use std::{io::BufReader, ops::Range};
use tear_pbt::prelude::*;

const NAMES: [&str; 3] = ["one", "b-2", "Z9"];

/// The properties below use the constants, so the numbers are fixed here.
#[test]
fn frame_limits_are_128_kib_and_1_mib() {
    assert_eq!((MAX_REQUEST_BYTES, MAX_MESSAGE_BYTES), (131_072, 1_048_576));
}

/// A valid request in plain values: `Command` is neither `Clone` nor
/// comparable, and the generated values are what the reader must return.
/// The secrets are made up.
#[derive(Clone, Debug)]
enum Spec {
    Snapshot,
    #[cfg(unix)]
    Diagnostics,
    VerifyCleanup(&'static str),
    Connect {
        id: &'static str,
        generation: u64,
        seconds: u16,
        password: String,
        psk: String,
    },
    Disconnect(&'static str, u64),
    Probe(&'static str, u64),
    SetProbeInterval(u16),
    #[cfg(target_os = "linux")]
    OvpnRouteEvidence(&'static str, u64, u8),
    #[cfg(unix)]
    SignReply {
        id: u64,
        profile: &'static str,
        generation: u64,
        epoch: u64,
        result: Signed,
    },
}

#[cfg(unix)]
#[derive(Clone, Debug)]
enum Signed {
    Certificate(Vec<u8>),
    Signature(Vec<u8>),
    Error(SignReplyError),
}

/// The request ID is fixed text plus a generated digit.
type Sent = (u8, Spec);

fn interval(seconds: u16) -> ProbeInterval {
    ProbeInterval::from_seconds(seconds).unwrap()
}

fn encode_request(sent: &Sent) -> Vec<u8> {
    let command = match &sent.1 {
        Spec::Snapshot => Command::Snapshot {},
        #[cfg(unix)]
        Spec::Diagnostics => Command::Diagnostics {},
        Spec::VerifyCleanup(profile) => Command::VerifyCleanup {
            profile: profile.to_string(),
        },
        Spec::Connect {
            id,
            generation,
            seconds,
            password,
            psk,
        } => Command::Connect {
            id: id.to_string(),
            generation: *generation,
            interval: interval(*seconds),
            credentials: Credentials {
                password: password.as_str().into(),
                psk: psk.as_str().into(),
            },
        },
        Spec::Disconnect(id, generation) => Command::Disconnect {
            id: id.to_string(),
            generation: *generation,
        },
        Spec::Probe(id, generation) => Command::Probe {
            id: id.to_string(),
            generation: *generation,
        },
        Spec::SetProbeInterval(seconds) => Command::SetProbeInterval {
            interval: interval(*seconds),
        },
        #[cfg(target_os = "linux")]
        Spec::OvpnRouteEvidence(profile, generation, host) => Command::OvpnRouteEvidence {
            profile: profile.to_string(),
            generation: *generation,
            destination: Ipv4Addr::new(192, 0, 2, *host),
        },
        #[cfg(unix)]
        Spec::SignReply {
            id,
            profile,
            generation,
            epoch,
            result,
        } => Command::SignReply {
            id: *id,
            profile: profile.to_string(),
            generation: *generation,
            epoch: *epoch,
            result: match result {
                Signed::Certificate(der) => SignReplyResult::Certificate(CertificateReply {
                    certificate: WireBase64(strict_base64().encode(der)),
                }),
                Signed::Signature(bytes) => SignReplyResult::Signature(SignatureReply {
                    signature: WireBase64(strict_base64().encode(bytes)),
                }),
                Signed::Error(error) => SignReplyResult::Error(ErrorReply { error: *error }),
            },
        },
    };
    let request = Request {
        id: format!("request-{}", sent.0),
        command,
    };
    encoded(|line| write_request(line, &request))
}

fn encoded(write: impl FnOnce(&mut Vec<u8>) -> Result<(), ProtocolError>) -> Vec<u8> {
    let mut line = Vec::new();
    write(&mut line).unwrap();
    line
}

impl Spec {
    fn label(&self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            #[cfg(unix)]
            Self::Diagnostics => "diagnostics",
            Self::VerifyCleanup(_) => "verify_cleanup",
            Self::Connect { .. } => "connect",
            Self::Disconnect(..) => "disconnect",
            Self::Probe(..) => "probe",
            Self::SetProbeInterval(_) => "set_probe_interval",
            #[cfg(target_os = "linux")]
            Self::OvpnRouteEvidence(..) => "ovpn_route_evidence",
            #[cfg(unix)]
            Self::SignReply { .. } => "sign_reply",
        }
    }

    /// Every decoded field against the generated value.
    fn check(&self, command: &Command) {
        match (self, command) {
            (Self::Snapshot, Command::Snapshot {}) => {}
            #[cfg(unix)]
            (Self::Diagnostics, Command::Diagnostics {}) => {}
            (Self::VerifyCleanup(sent), Command::VerifyCleanup { profile }) => {
                prop_assert_eq!(profile, sent, "round-trip-profile");
            }
            (
                Self::Connect {
                    id,
                    generation,
                    seconds,
                    password,
                    psk,
                },
                Command::Connect {
                    id: got_id,
                    generation: got_generation,
                    interval,
                    credentials,
                },
            ) => {
                prop_assert_eq!(got_id, id, "round-trip-id");
                prop_assert_eq!(got_generation, generation, "round-trip-generation");
                prop_assert_eq!(interval.seconds(), *seconds, "round-trip-interval");
                prop_assert_eq!(
                    credentials.password.expose(),
                    password,
                    "round-trip-password"
                );
                prop_assert_eq!(credentials.psk.expose(), psk, "round-trip-psk");
            }
            (Self::Disconnect(sent, number), Command::Disconnect { id, generation })
            | (Self::Probe(sent, number), Command::Probe { id, generation }) => {
                prop_assert_eq!(id, sent, "round-trip-id");
                prop_assert_eq!(generation, number, "round-trip-generation");
            }
            (Self::SetProbeInterval(seconds), Command::SetProbeInterval { interval }) => {
                prop_assert_eq!(interval.seconds(), *seconds, "round-trip-interval");
            }
            #[cfg(target_os = "linux")]
            (
                Self::OvpnRouteEvidence(sent, number, host),
                Command::OvpnRouteEvidence {
                    profile,
                    generation,
                    destination,
                },
            ) => {
                prop_assert_eq!(profile, sent, "round-trip-profile");
                prop_assert_eq!(generation, number, "round-trip-generation");
                prop_assert_eq!(destination.octets(), [192, 0, 2, *host], "round-trip-host");
            }
            #[cfg(unix)]
            (
                Self::SignReply {
                    id,
                    profile,
                    generation,
                    epoch,
                    result,
                },
                Command::SignReply {
                    id: got_id,
                    profile: got_profile,
                    generation: got_generation,
                    epoch: got_epoch,
                    result: got,
                },
            ) => {
                prop_assert_eq!(got_id, id, "round-trip-id");
                prop_assert_eq!(got_profile, profile, "round-trip-profile");
                prop_assert_eq!(got_generation, generation, "round-trip-generation");
                prop_assert_eq!(got_epoch, epoch, "round-trip-epoch");
                match (result, got) {
                    (Signed::Certificate(der), SignReplyResult::Certificate(reply)) => {
                        let got = reply.certificate.decode();
                        prop_assert_eq!(got.as_ref(), Ok(der), "round-trip-certificate");
                    }
                    (Signed::Signature(bytes), SignReplyResult::Signature(reply)) => {
                        let got = reply.signature.decode();
                        prop_assert_eq!(got.as_ref(), Ok(bytes), "round-trip-signature");
                    }
                    (Signed::Error(error), SignReplyResult::Error(reply)) => prop_assert_eq!(
                        format!("{:?}", reply.error),
                        format!("{error:?}"),
                        "round-trip-error"
                    ),
                    _ => prop_assert!(false, "round-trip-result: {result:?} became {got:?}"),
                }
            }
            _ => prop_assert!(false, "round-trip-kind: {self:?} came back as {command:?}"),
        }
    }
}

fn names() -> Gen<&'static str> {
    gens::constant_from(NAMES)
}

/// Characters that JSON escapes or that delimit it, one of them multi-byte.
fn text(length: std::ops::RangeInclusive<usize>) -> Gen<String> {
    gens::string_of(
        gens::constant_from(['a', '"', '\\', 'é', '{', '}', ',', ':', ' ']),
        length,
    )
}

/// A `u64` from `minimum`, with the values where a narrower type (or a JSON
/// number read as a double) would change it.
fn numbers(minimum: u64) -> Gen<u64> {
    let edges = [
        minimum,
        1 << 8,
        1 << 16,
        1 << 32,
        (1 << 53) + 1,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    gens::frequency([
        (1, gens::u64_range(minimum..=3)),
        (2, gens::constant_from(edges)),
        (1, gens::u64_range(minimum..=u64::MAX)),
    ])
}

/// The password and the PSK. Without a password, only both empty is valid.
fn passwords() -> Gen<(String, String)> {
    gens::frequency([
        (3, gens::tuple((text(1..=8), text(0..=8)))),
        (1, gens::constant((String::new(), String::new()))),
    ])
}

fn requests() -> Gen<Sent> {
    let generation = || numbers(1);
    let seconds = || gens::constant_from([10, 30, 60]);
    let connect = gens::tuple((names(), generation(), seconds(), passwords())).map(
        |(id, generation, seconds, (password, psk))| Spec::Connect {
            id,
            generation,
            seconds,
            password,
            psk,
        },
    );
    let command = gens::frequency([
        (1, gens::constant(Spec::Snapshot)),
        #[cfg(unix)]
        (1, gens::constant(Spec::Diagnostics)),
        (1, names().map(Spec::VerifyCleanup)),
        (4, connect),
        (
            1,
            gens::tuple((names(), generation())).map(|(id, number)| Spec::Disconnect(id, number)),
        ),
        (
            1,
            gens::tuple((names(), generation())).map(|(id, number)| Spec::Probe(id, number)),
        ),
        (1, seconds().map(Spec::SetProbeInterval)),
        #[cfg(target_os = "linux")]
        (
            1,
            gens::tuple((names(), generation(), gens::u8_range(1..=254)))
                .map(|(id, number, host)| Spec::OvpnRouteEvidence(id, number, host)),
        ),
        #[cfg(unix)]
        (4, sign_replies()),
    ]);
    gens::tuple((gens::u8_range(0..=9), command))
}

#[cfg(unix)]
fn sign_replies() -> Gen<Spec> {
    let bytes = || gens::vec(gens::u8_range(0..=255), 1..=12);
    let result = gens::one_of([
        bytes().map(Signed::Certificate),
        bytes().map(Signed::Signature),
        gens::constant_from([
            SignReplyError::Canceled,
            SignReplyError::Unsupported,
            SignReplyError::PinRequired,
            SignReplyError::Unavailable,
        ])
        .map(Signed::Error),
    ]);
    gens::tuple((numbers(0), names(), numbers(1), numbers(0), result)).map(
        |(id, profile, generation, epoch, result)| Spec::SignReply {
            id,
            profile,
            generation,
            epoch,
            result,
        },
    )
}

/// Names and addresses that `Profile::validate` takes for a host.
fn hosts() -> Gen<&'static str> {
    gens::constant_from(["vpn.example", "192.0.2.7", "2001:db8::1", "A-1"])
}

fn ovpn_settings() -> Gen<OvpnSettings> {
    let bytes = gens::vec(gens::u8_range(0..=255), 1..=4);
    let module = gens::constant_from(["/opt/fake/token.so", "/opt/f \"é\"/token.dylib"]);
    let tls = gens::constant_from([OvpnTls::Pkcs1Only, OvpnTls::Any]);
    gens::tuple((bytes, module, tls)).map(|(bytes, module, tls)| OvpnSettings {
        certificate_id: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
        module: module.to_owned(),
        tls,
    })
}

fn profiles() -> Gen<Profile> {
    let kind = gens::constant_from([VpnKind::Ssl, VpnKind::Ipsec, VpnKind::Ovpn]);
    let networks = gens::vec(gens::constant_from(["10.1.0.0/16", "192.0.2.0/24"]), 0..=2);
    let domains = gens::unique_vec(gens::constant_from(["corp.example", "x-1.test"]), 0..=2);
    let port = || gens::u16_range(23..=u16::MAX);
    let method = gens::constant_from(["tcp", "ping_tcp"]);
    // 64 hexadecimal digits in both cases, or none.
    let certificate = gens::option(gens::u8_range(0..=255)).map(|byte| {
        byte.map_or_else(String::new, |byte| {
            format!("{byte:02x}{byte:02X}").repeat(16)
        })
    });
    let names = gens::tuple((kind, names(), text(1..=6), networks, domains));
    let gateway = gens::tuple((hosts(), port(), certificate, ovpn_settings()));
    let probe = gens::tuple((hosts(), port(), method));
    gens::tuple((names, gateway, probe)).map(
        |(
            (kind, id, label, networks, domains),
            (gateway, port, certificate, settings),
            (probe_host, probe_port, probe_method),
        )| {
            // Each kind takes only some of the fields.
            let ovpn = kind == VpnKind::Ovpn;
            let owned = |list: Vec<&str>| list.into_iter().map(str::to_owned).collect();
            Profile {
                id: id.to_owned(),
                // A name of blanks alone is invalid.
                name: format!("n{label}"),
                kind,
                gateway: gateway.to_owned(),
                username: if ovpn { String::new() } else { label },
                networks: owned(networks),
                dns_domains: if kind == VpnKind::Ipsec {
                    vec![]
                } else {
                    owned(domains)
                },
                port,
                certificate: if ovpn { String::new() } else { certificate },
                probe_host: probe_host.to_owned(),
                probe_port,
                probe_method: probe_method.to_owned(),
                ovpn: ovpn.then_some(settings),
            }
        },
    )
}

#[derive(Clone, Debug)]
enum Admin {
    Save(Box<Profile>, Option<&'static str>),
    Remove(&'static str),
}

fn admins() -> Gen<Admin> {
    let config = gens::option(gens::constant_from(["client\n", "dev tun\n# \"x\"\n"]));
    gens::frequency([
        (
            3,
            gens::tuple((profiles(), config))
                .map(|(profile, config)| Admin::Save(Box::new(profile), config)),
        ),
        (1, names().map(Admin::Remove)),
    ])
}

fn encode_admin(sent: &Admin) -> Vec<u8> {
    let request = AdminRequest {
        id: "admin-1".to_owned(),
        command: match sent {
            Admin::Save(profile, config) => AdminCommand::SaveProfile {
                profile: Profile::clone(profile),
                ovpn_config: config.map(str::to_owned),
            },
            Admin::Remove(id) => AdminCommand::RemoveProfile { id: id.to_string() },
        },
    };
    encoded(|line| write_admin_request(line, &request))
}

#[derive(Clone, Copy, Debug)]
enum Edit {
    Replace(u8),
    Insert(u8),
    Remove,
    Cut,
}

/// Input for a reader. `Edited` and `Padded` start from a valid line,
/// since pure bytes almost never get past the JSON parser.
#[derive(Clone, Debug)]
enum Input<S> {
    Raw(Vec<u8>),
    Edited {
        from: S,
        at: usize,
        edit: Edit,
    },
    /// Spaces before the LF up to `over` bytes past the limit: still
    /// valid JSON, so only the size can refuse it.
    Padded {
        from: S,
        over: isize,
    },
}

fn inputs<S: Clone + std::fmt::Debug + 'static>(valid: Gen<S>) -> Gen<Input<S>> {
    // Blanks and digits often keep the line valid, so both sides are reached.
    let byte = || {
        gens::frequency([
            (3, gens::constant(b' ')),
            (2, gens::u8_range(b'0'..=b'9')),
            (2, gens::constant_from(*b"a\"{}[],:\\\n")),
            (1, gens::u8_range(0..=255)),
        ])
    };
    let edit = gens::frequency([
        (3, byte().map(Edit::Replace)),
        (3, byte().map(Edit::Insert)),
        (2, gens::constant(Edit::Remove)),
        (1, gens::constant(Edit::Cut)),
    ]);
    gens::frequency([
        (2, gens::vec(byte(), 0..=64).map(Input::Raw)),
        (
            6,
            gens::tuple((valid.clone(), gens::usize_range(0..=600), edit))
                .map(|(from, at, edit)| Input::Edited { from, at, edit }),
        ),
        (
            2,
            gens::tuple((valid, gens::isize_range(-2..=2)))
                .map(|(from, over)| Input::Padded { from, over }),
        ),
    ])
}

impl<S> Input<S> {
    /// `limit` counts the whole line, LF included.
    fn bytes(&self, limit: usize, encode: impl Fn(&S) -> Vec<u8>) -> Vec<u8> {
        match self {
            Self::Raw(bytes) => bytes.clone(),
            Self::Edited { from, at, edit } => {
                let mut line = encode(from);
                let at = at % line.len();
                match edit {
                    Edit::Replace(byte) => line[at] = *byte,
                    Edit::Insert(byte) => line.insert(at, *byte),
                    Edit::Remove => drop(line.remove(at)),
                    Edit::Cut => line.truncate(at),
                }
                line
            }
            Self::Padded { from, over } => {
                let mut line = encode(from);
                line.pop();
                line.resize(limit.strict_add_signed(*over) - 1, b' ');
                line.push(b'\n');
                line
            }
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Raw(_) => "raw",
            Self::Edited { .. } => "edited",
            Self::Padded { over: 1.., .. } => "too long",
            Self::Padded { .. } => "at the limit",
        }
    }
}

/// Where each object of a well-formed JSON text opens, and the span of
/// each `"key":value` member. Textual, because a map cannot repeat a key.
fn members(text: &str) -> (Vec<usize>, Vec<Range<usize>>) {
    let bytes = text.as_bytes();
    let (mut opens, mut spans, mut stack) = (vec![], vec![], vec![]);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while bytes[i] != b'"' {
                    i += 1 + usize::from(bytes[i] == b'\\');
                }
            }
            b'{' => {
                opens.push(i + 1);
                stack.push(Some(i + 1));
            }
            b'[' => stack.push(None),
            b',' => {
                if let Some(Some(start)) = stack.last_mut() {
                    spans.push(*start..i);
                    *start = i + 1;
                }
            }
            b'}' | b']' => {
                if let Some(Some(start)) = stack.pop() {
                    spans.push(start..i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (opens, spans)
}

/// Every way of opening a closed form, one at a time: an unknown field in
/// each object, each field repeated, and each proper prefix.
/// No object of these requests is empty.
fn opened_forms(text: &str, value: &str) -> Vec<(&'static str, String)> {
    let spliced = |at: usize, piece: String| format!("{}{piece}{}", &text[..at], &text[at..]);
    let (opens, spans) = members(text);
    let unknown = opens.into_iter().map(|at| {
        (
            "unknown-field",
            spliced(at, format!("\"unknown_field\":{value},")),
        )
    });
    let repeated = spans.into_iter().map(|span| {
        (
            "repeated-field",
            spliced(span.end, format!(",{}", &text[span])),
        )
    });
    let truncated = (0..text.len())
        .filter(|end| text.is_char_boundary(*end))
        .map(|end| ("truncated", text[..end].to_owned()));
    unknown.chain(repeated).chain(truncated).collect()
}

fn unknown_values() -> Gen<&'static str> {
    gens::constant_from(["0", "null", "\"x\"", "{}", "[]"])
}

/// A stream that hands over at most the next generated size per read.
struct Chunks<'a> {
    left: &'a [u8],
    sizes: Vec<usize>,
    turn: usize,
}

impl<'a> Chunks<'a> {
    fn new(left: &'a [u8], sizes: Vec<usize>) -> Self {
        Self {
            left,
            sizes,
            turn: 0,
        }
    }
}

impl std::io::Read for Chunks<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let size = self.sizes[self.turn % self.sizes.len()].min(buffer.len());
        self.turn += 1;
        std::io::Read::read(&mut self.left, &mut buffer[..size])
    }
}

fn sizes() -> Gen<Vec<usize>> {
    gens::vec(gens::usize_range(1..=40), 1..=6)
}

type Frame = Result<Option<Vec<u8>>, ProtocolError>;

/// What each input form must give for a framed reader. `read` returns the
/// second encoding of an accepted value, `empty` is the answer to no bytes,
/// and `version` says whether a refusal may be about the version.
fn check_reader<S>(
    cx: &mut PropCx,
    input: &Input<S>,
    limit: usize,
    encode: impl Fn(&S) -> Vec<u8>,
    read: impl Fn(&[u8]) -> Frame,
    empty: Frame,
    version: bool,
) {
    // These limits do not count the LF.
    let bytes = input.bytes(limit + 1, &encode);
    let result = read(&bytes);
    let side = match &result {
        Ok(Some(_)) => "accepted",
        Ok(None) => "end of stream",
        Err(_) => "refused",
    };
    cx.collect(format!("{}: {side}", input.label()));
    if let Input::Padded { from, over } = input {
        if *over > 0 {
            prop_assert_eq!(result, Err(ProtocolError::TooLarge), "size-refused");
        } else {
            prop_assert_eq!(result, Ok(Some(encode(from))), "size-accepted");
        }
        return;
    }
    if bytes.is_empty() {
        prop_assert_eq!(result, empty, "empty-stream");
        return;
    }
    if !bytes.contains(&b'\n') {
        prop_assert_eq!(
            result,
            Err(ProtocolError::Truncated),
            "unterminated-refused"
        );
        return;
    }
    match result {
        Ok(again) => {
            prop_assert!(again.is_some(), "frame-is-not-eof");
            // Whatever is accepted can be said again by the encoder.
            prop_assert_eq!(
                read(again.as_ref().unwrap()),
                Ok(again),
                "accepted-is-stable"
            );
        }
        // The administration reader also sees what follows the first LF, so
        // an unterminated rest is a second valid refusal there; an edited
        // version digit is one for messages.
        Err(error) => prop_assert!(
            error == ProtocolError::InvalidRequest
                || (error == ProtocolError::Truncated && !bytes.ends_with(b"\n"))
                || (version && error == ProtocolError::UnsupportedVersion),
            "refusal-code: {error:?}"
        ),
    }
}

fn next_request(reader: &mut impl BufRead) -> Frame {
    let request = read_request(reader)?;
    Ok(request.map(|request| encoded(|line| write_request(line, &request))))
}

#[tear_pbt::test]
fn tear_helper_request_parser_takes_any_bytes() {
    property(inputs(requests()), |cx, input| {
        let bytes = input.bytes(MAX_REQUEST_BYTES, encode_request);
        let result = parse_request(&bytes);
        let side = if result.is_ok() {
            "accepted"
        } else {
            "refused"
        };
        cx.collect(format!("{}: {side}", input.label()));
        let again = result.map(|request| encoded(|line| write_request(line, &request)));
        match (&input, again) {
            (Input::Padded { over: 1.., .. }, again) => {
                prop_assert_eq!(again, Err(ProtocolError::TooLarge), "size-refused");
            }
            (Input::Padded { from, .. }, again) => {
                prop_assert_eq!(again, Ok(encode_request(from)), "size-accepted");
            }
            (_, Ok(again)) => {
                let second = parse_request(&again)
                    .map(|request| encoded(|line| write_request(line, &request)));
                prop_assert_eq!(second, Ok(again), "accepted-is-stable");
            }
            (_, Err(error)) => {
                prop_assert_eq!(error, ProtocolError::InvalidRequest, "refusal-code");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn tear_helper_request_reader_takes_any_bytes() {
    property(inputs(requests()), |cx, input| {
        let read = |mut bytes: &[u8]| next_request(&mut bytes);
        check_reader(
            cx,
            &input,
            MAX_REQUEST_BYTES,
            encode_request,
            read,
            Ok(None),
            false,
        );
    })
    .check();
}

#[tear_pbt::test]
fn tear_helper_admin_reader_takes_any_bytes() {
    property(inputs(admins()), |cx, input| {
        let read = |mut bytes: &[u8]| {
            let request = read_admin_request(&mut bytes)?;
            Ok(Some(encoded(|line| write_admin_request(line, &request))))
        };
        let empty = Err(ProtocolError::InvalidRequest);
        check_reader(
            cx,
            &input,
            MAX_REQUEST_BYTES,
            encode_admin,
            read,
            empty,
            false,
        );
    })
    .check();
}

#[tear_pbt::test]
fn tear_helper_message_reader_takes_any_bytes() {
    #[derive(Clone, Debug)]
    enum Reply {
        AdminReady,
        Snapshot(Box<Profile>, u64),
        Accepted(&'static str),
        Failed(&'static str),
        Changed(&'static str, u64, u32),
        Fatal,
        #[cfg(target_os = "linux")]
        OvpnRouteEvidence(&'static str, u64),
        #[cfg(unix)]
        SignRequest(&'static str, u64, u8),
    }
    fn encode(reply: &Reply) -> Vec<u8> {
        let version = "0.0.0".to_owned();
        let message = match reply {
            Reply::AdminReady => Message::AdminReady {
                protocol_version: VERSION,
                version,
            },
            Reply::Snapshot(profile, generation) => Message::Snapshot {
                id: "snapshot-1".to_owned(),
                protocol_version: VERSION,
                version,
                build: None,
                profiles: vec![Profile::clone(profile)],
                connections: vec![TunnelStatus {
                    id: profile.id.clone(),
                    generation: *generation,
                    state: ConnectionState::Connected,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                }],
            },
            Reply::Accepted(id) => Message::Accepted { id: id.to_string() },
            Reply::Failed(id) => Message::Failed {
                id: id.to_string(),
                error: ErrorCode::ProfileBusy,
            },
            Reply::Changed(id, generation, failures) => Message::Changed {
                profile_id: id.to_string(),
                generation: *generation,
                state: ConnectionState::Unresponsive,
                failures: *failures,
                cleaning: false,
                failure: None,
            },
            Reply::Fatal => Message::Fatal {
                error: ErrorCode::Unavailable,
            },
            #[cfg(target_os = "linux")]
            Reply::OvpnRouteEvidence(profile, generation) => Message::OvpnRouteEvidence {
                id: "route-1".to_owned(),
                profile: profile.to_string(),
                generation: *generation,
                destination: Ipv4Addr::new(192, 0, 2, 9),
                interface: Some("tun0".to_owned()),
                coverage: RouteCoverage::Covered,
                configuration: RouteConfiguration::Applied,
            },
            #[cfg(unix)]
            Reply::SignRequest(profile, generation, byte) => Message::SignRequest {
                id: 7,
                profile: profile.to_string(),
                generation: *generation,
                epoch: 1,
                op: SignOperation::Sign(SignFields::Pss(PssOperation {
                    op: SignOperationName::Sign,
                    padding: PssPaddingName::Pss,
                    hash: PssHashName::Sha256,
                    data: WireBase64(strict_base64().encode([*byte; 32])),
                })),
            },
        };
        encoded(|line| write_message(line, &message))
    }
    let named = || gens::tuple((names(), gens::u64_range(1..=3)));
    let replies = gens::one_of([
        gens::constant(Reply::AdminReady),
        gens::tuple((profiles(), gens::u64_range(0..=3)))
            .map(|(profile, generation)| Reply::Snapshot(Box::new(profile), generation)),
        names().map(Reply::Accepted),
        names().map(Reply::Failed),
        gens::tuple((named(), gens::u32_range(1..=3)))
            .map(|((id, generation), failures)| Reply::Changed(id, generation, failures)),
        gens::constant(Reply::Fatal),
        #[cfg(target_os = "linux")]
        named().map(|(id, generation)| Reply::OvpnRouteEvidence(id, generation)),
        #[cfg(unix)]
        gens::tuple((named(), gens::u8_range(0..=255)))
            .map(|((id, generation), byte)| Reply::SignRequest(id, generation, byte)),
    ]);
    property(inputs(replies), |cx, input| {
        let read = |mut bytes: &[u8]| {
            let message = read_message(&mut bytes)?;
            Ok(message.map(|message| encoded(|line| write_message(line, &message))))
        };
        check_reader(cx, &input, MAX_MESSAGE_BYTES, encode, read, Ok(None), true);
    })
    .check();
}

#[tear_pbt::test]
fn tear_helper_request_round_trips() {
    property(requests(), |cx, sent| {
        cx.collect(sent.1.label());
        let line = encode_request(&sent);
        let request = read_request(&mut &line[..]);
        prop_assert!(
            matches!(request, Ok(Some(_))),
            "round-trip-accepted: {request:?}"
        );
        let request = request.unwrap().unwrap();
        prop_assert_eq!(
            request.id,
            format!("request-{}", sent.0),
            "round-trip-request-id"
        );
        sent.1.check(&request.command);
        let again = encoded(|line| write_request(line, &request));
        prop_assert_eq!(again, line, "round-trip-bytes");
    })
    .check();
}

#[tear_pbt::test]
fn tear_helper_admin_round_trips() {
    property(admins(), |cx, sent| {
        let line = encode_admin(&sent);
        let request = read_admin_request(&mut &line[..]);
        prop_assert!(request.is_ok(), "round-trip-accepted: {:?}", request.err());
        let request = request.unwrap();
        prop_assert_eq!(request.id, "admin-1", "round-trip-request-id");
        match (&sent, &request.command) {
            (
                Admin::Save(sent, config),
                AdminCommand::SaveProfile {
                    profile,
                    ovpn_config,
                },
            ) => {
                cx.collect(format!("save {:?}", sent.kind));
                prop_assert_eq!(profile, &**sent, "round-trip-profile");
                prop_assert_eq!(ovpn_config.as_deref(), *config, "round-trip-config");
            }
            (Admin::Remove(sent), AdminCommand::RemoveProfile { id }) => {
                cx.collect("remove");
                prop_assert_eq!(id, sent, "round-trip-id");
            }
            _ => prop_assert!(false, "round-trip-kind: {sent:?}"),
        }
        let again = encoded(|line| write_admin_request(line, &request));
        prop_assert_eq!(again, line, "round-trip-bytes");
    })
    .check();
}

fn check_closed(line: &[u8], value: &str, read: impl Fn(&[u8]) -> Option<ProtocolError>) {
    prop_assert_eq!(read(line), None, "closed-form-control");
    let text = std::str::from_utf8(line).unwrap().trim_end();
    for (rule, text) in opened_forms(text, value) {
        let result = read(format!("{text}\n").as_bytes());
        prop_assert_eq!(
            result,
            Some(ProtocolError::InvalidRequest),
            "{rule}: {text}"
        );
    }
}

#[tear_pbt::test]
fn tear_helper_request_form_is_closed() {
    property((requests(), unknown_values()), |cx, (sent, value)| {
        cx.collect(sent.1.label());
        check_closed(&encode_request(&sent), value, |mut bytes| {
            read_request(&mut bytes).err()
        });
    })
    // Caught `Credentials` without `deny_unknown_fields`.
    .example((
        (
            0,
            Spec::Connect {
                id: "one",
                generation: 1,
                seconds: 10,
                password: "a".to_owned(),
                psk: String::new(),
            },
        ),
        "0",
    ))
    .check();
}

#[tear_pbt::test]
fn tear_helper_admin_form_is_closed() {
    property((admins(), unknown_values()), |cx, (sent, value)| {
        cx.collect(match &sent {
            Admin::Save(profile, _) => format!("save {:?}", profile.kind),
            Admin::Remove(_) => "remove".to_owned(),
        });
        let line = encode_admin(&sent);
        check_closed(&line, value, |mut bytes| {
            read_admin_request(&mut bytes).err()
        });
        let twice = line.repeat(2);
        let result = read_admin_request(&mut &twice[..]).err();
        prop_assert_eq!(
            result,
            Some(ProtocolError::InvalidRequest),
            "second-document"
        );
    })
    .check();
}

/// Two frames on one stream, read until the stream ends or cannot go on.
#[tear_pbt::test]
fn tear_helper_request_frames_survive_chunks() {
    fn frames(mut reader: impl BufRead) -> Vec<Frame> {
        let mut seen = vec![];
        loop {
            seen.push(next_request(&mut reader));
            if !matches!(
                seen.last(),
                Some(Ok(Some(_)) | Err(ProtocolError::InvalidRequest))
            ) {
                return seen;
            }
        }
    }
    let buffer = gens::usize_range(1..=32);
    property(
        (inputs(requests()), requests(), sizes(), buffer),
        |cx, (first, second, sizes, buffer)| {
            let mut stream = first.bytes(MAX_REQUEST_BYTES + 1, encode_request);
            let end = stream.iter().position(|&byte| byte == b'\n');
            let one_line = end.map(|end| end + 1) == Some(stream.len());
            stream.extend(encode_request(&second));
            let whole = frames(&stream[..]);
            let chunked = frames(BufReader::with_capacity(
                buffer,
                Chunks::new(&stream, sizes),
            ));
            prop_assert_eq!(&chunked, &whole, "chunks-same-result");
            let too_long = matches!(first, Input::Padded { over: 1.., .. });
            cx.collect(match &whole[0] {
                Ok(_) => "first accepted",
                Err(_) if too_long => "first too long",
                Err(_) => "first refused",
            });
            if one_line && !too_long {
                // Accepted or refused, a complete frame leaves the next intact.
                let rest = [Ok(Some(encode_request(&second))), Ok(None)];
                prop_assert_eq!(&whole[1..], &rest[..], "next-frame-intact");
            }
        },
    )
    .check();
}
