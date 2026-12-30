//! VPT-148: generated input against the readers. See `src/tear_protocols.md`.
use super::*;
use crate::model::{OvpnSettings, OvpnTls, Profile};
use crate::tear_support::*;
use std::io::BufReader;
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
    profile_with(names())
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
    property(inputs(requests(), 600), |cx, input| {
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
    property(inputs(requests(), 600), |cx, input| {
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
    property(inputs(admins(), 600), |cx, input| {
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

/// A valid message in plain values: `Message` is neither `Clone` nor
/// comparable, and the generated values are what the reader must return.
/// The optional fields (`build`, `failure`, `cleaning`, `interface`)
/// are drawn present and absent.
#[derive(Clone, Debug)]
enum Reply {
    AdminReady(String),
    PreviousSessionFinishing(String),
    Snapshot {
        id: String,
        version: String,
        build: Option<String>,
        profiles: Vec<Profile>,
        connections: Vec<StatusSpec>,
    },
    #[cfg(unix)]
    Diagnostics {
        id: &'static str,
        status: DiagnosticsStatus,
    },
    Accepted(&'static str),
    Failed(&'static str, ErrorCode),
    Changed {
        profile_id: &'static str,
        generation: u64,
        progress: Progress,
    },
    Fatal(ErrorCode),
    #[cfg(target_os = "linux")]
    OvpnRouteEvidence {
        id: &'static str,
        profile: &'static str,
        generation: u64,
        host: u8,
        interface: Option<String>,
        coverage: RouteCoverage,
        configuration: RouteConfiguration,
    },
    #[cfg(unix)]
    SignRequest {
        id: u64,
        profile: &'static str,
        generation: u64,
        epoch: u64,
        op: OpSpec,
    },
}

#[derive(Clone, Debug)]
struct StatusSpec {
    id: String,
    generation: u64,
    progress: Progress,
}

#[derive(Clone, Debug)]
struct Progress {
    state: ConnectionState,
    failures: u32,
    cleaning: bool,
    failure: Option<FailureNote>,
}

#[cfg(unix)]
#[derive(Clone, Debug)]
enum OpSpec {
    Certificate,
    Pkcs1(Vec<u8>),
    Pss(PssHashName, Vec<u8>),
}

const MESSAGE_CODES: [ErrorCode; 18] = [
    ErrorCode::InvalidRequest,
    ErrorCode::UntrustedConfiguration,
    ErrorCode::ProfileNotFound,
    ErrorCode::ProfileBusy,
    ErrorCode::InvalidSecret,
    ErrorCode::ApprovalNotReceived,
    ErrorCode::TokenModuleMissing,
    ErrorCode::TokenModuleRefused,
    ErrorCode::MissingProgram,
    ErrorCode::PermissionDenied,
    ErrorCode::Unavailable,
    ErrorCode::BackendFailure,
    ErrorCode::PolicyReapprovalRequired,
    ErrorCode::FortinetLocalAddressDenied,
    ErrorCode::TunnelLeasePresent,
    ErrorCode::FortinetRouteConflict,
    ErrorCode::VpnPathConflict,
    ErrorCode::FortinetLoginInterrupted,
];

const STEPS: [Step; 9] = [
    Step::Profile,
    Step::Runtime,
    Step::Egress,
    Step::Spawn,
    Step::Tunnel,
    Step::Routes,
    Step::Dns,
    Step::Verify,
    Step::Health,
];

fn failure_notes() -> Gen<FailureNote> {
    gens::tuple((
        gens::constant_from(MESSAGE_CODES),
        gens::constant_from(STEPS),
        gens::option(gens::tuple((
            gens::constant_from(["192.0.2.9", "10.1.0.1"]),
            gens::constant_from(["tun0", "eth0"]),
        ))),
    ))
    .map(|(code, step, conflict)| FailureNote {
        code,
        step,
        conflict: conflict.map(|(address, interface)| AddressConflict {
            address: address.to_owned(),
            interface: interface.to_owned(),
        }),
    })
}

/// Progress coherent with `read_message`: `Unresponsive` carries 1..=3
/// failures, every other state carries none, and cleanup or a failure
/// note only end a failed attempt.
fn progress() -> Gen<Progress> {
    gens::frequency([
        (
            3,
            gens::constant_from([
                ConnectionState::Off,
                ConnectionState::Connecting,
                ConnectionState::AwaitingApproval,
                ConnectionState::Verifying,
                ConnectionState::Connected,
                ConnectionState::Reconnecting,
                ConnectionState::Disconnecting,
                ConnectionState::MissingSecret,
                ConnectionState::Offline,
                ConnectionState::HelperMissing,
                ConnectionState::CleanupUnconfirmed,
            ])
            .map(|state| Progress {
                state,
                failures: 0,
                cleaning: false,
                failure: None,
            }),
        ),
        (
            1,
            gens::u32_range(1..=3).map(|failures| Progress {
                state: ConnectionState::Unresponsive,
                failures,
                cleaning: false,
                failure: None,
            }),
        ),
        (
            2,
            gens::tuple((
                gens::constant_from([
                    ConnectionState::Dropped,
                    ConnectionState::CredentialsRejected,
                    ConnectionState::GatewayTimeout,
                    ConnectionState::MissingProgram,
                ]),
                gens::constant_from([false, true]),
                gens::option(failure_notes()),
            ))
            .map(|(state, cleaning, failure)| Progress {
                state,
                failures: 0,
                cleaning,
                failure,
            }),
        ),
    ])
}

impl Reply {
    fn label(&self) -> String {
        match self {
            Self::AdminReady(_) => "admin_ready".to_owned(),
            Self::PreviousSessionFinishing(_) => "previous_session_finishing".to_owned(),
            Self::Snapshot { build, .. } => {
                format!(
                    "snapshot:{}",
                    if build.is_some() { "build" } else { "no-build" }
                )
            }
            #[cfg(unix)]
            Self::Diagnostics { status, .. } => format!("diagnostics:{status:?}"),
            Self::Accepted(_) => "accepted".to_owned(),
            Self::Failed(_, _) => "failed".to_owned(),
            Self::Changed { progress, .. } => match (progress.cleaning, &progress.failure) {
                (true, _) => "changed:cleaning".to_owned(),
                (false, Some(_)) => "changed:failure".to_owned(),
                _ => "changed:plain".to_owned(),
            },
            Self::Fatal(_) => "fatal".to_owned(),
            #[cfg(target_os = "linux")]
            Self::OvpnRouteEvidence { interface, .. } => {
                format!(
                    "ovpn_route_evidence:{}",
                    if interface.is_some() {
                        "interface"
                    } else {
                        "no-interface"
                    }
                )
            }
            #[cfg(unix)]
            Self::SignRequest { op, .. } => match op {
                OpSpec::Certificate => "sign:certificate".to_owned(),
                OpSpec::Pkcs1(_) => "sign:pkcs1".to_owned(),
                OpSpec::Pss(hash, _) => format!("sign:pss:{hash:?}"),
            },
        }
    }

    fn encode(&self) -> Vec<u8> {
        let message = match self {
            Self::AdminReady(version) => Message::AdminReady {
                protocol_version: VERSION,
                version: version.clone(),
            },
            Self::PreviousSessionFinishing(version) => Message::PreviousSessionFinishing {
                protocol_version: VERSION,
                version: version.clone(),
            },
            Self::Snapshot {
                id,
                version,
                build,
                profiles,
                connections,
            } => Message::Snapshot {
                id: id.clone(),
                protocol_version: VERSION,
                version: version.clone(),
                build: build.clone(),
                profiles: profiles.clone(),
                connections: connections
                    .iter()
                    .map(|status| TunnelStatus {
                        id: status.id.clone(),
                        generation: status.generation,
                        state: status.progress.state,
                        failures: status.progress.failures,
                        cleaning: status.progress.cleaning,
                        failure: status.progress.failure.clone(),
                    })
                    .collect(),
            },
            #[cfg(unix)]
            Self::Diagnostics { id, status } => Message::Diagnostics {
                id: id.to_string(),
                status: *status,
                logs: if *status == DiagnosticsStatus::Ready {
                    crate::helper::diagnostics::LOG_NAMES
                        .iter()
                        .map(|name| crate::helper::diagnostics::Log {
                            name: (*name).to_owned(),
                            status: crate::helper::diagnostics::Status::Present,
                            modified: Some(1),
                            lines: 1,
                            text: "safe\n".to_owned(),
                        })
                        .collect()
                } else {
                    Vec::new()
                },
            },
            Self::Accepted(id) => Message::Accepted { id: id.to_string() },
            Self::Failed(id, error) => Message::Failed {
                id: id.to_string(),
                error: *error,
            },
            Self::Changed {
                profile_id,
                generation,
                progress,
            } => Message::Changed {
                profile_id: profile_id.to_string(),
                generation: *generation,
                state: progress.state,
                failures: progress.failures,
                cleaning: progress.cleaning,
                failure: progress.failure.clone(),
                test: None,
            },
            Self::Fatal(error) => Message::Fatal { error: *error },
            #[cfg(target_os = "linux")]
            Self::OvpnRouteEvidence {
                id,
                profile,
                generation,
                host,
                interface,
                coverage,
                configuration,
            } => Message::OvpnRouteEvidence {
                id: id.to_string(),
                profile: profile.to_string(),
                generation: *generation,
                destination: Ipv4Addr::new(192, 0, 2, *host),
                interface: interface.clone(),
                coverage: *coverage,
                configuration: *configuration,
            },
            #[cfg(unix)]
            Self::SignRequest {
                id,
                profile,
                generation,
                epoch,
                op,
            } => Message::SignRequest {
                id: *id,
                profile: profile.to_string(),
                generation: *generation,
                epoch: *epoch,
                op: match op {
                    OpSpec::Certificate => SignOperation::Certificate(CertificateOperation {
                        op: CertificateOperationName::Certificate,
                    }),
                    OpSpec::Pkcs1(data) => SignOperation::Sign(SignFields::Pkcs1(Pkcs1Operation {
                        op: SignOperationName::Sign,
                        padding: Pkcs1PaddingName::Pkcs1,
                        data: WireBase64(strict_base64().encode(data)),
                    })),
                    OpSpec::Pss(hash, data) => SignOperation::Sign(SignFields::Pss(PssOperation {
                        op: SignOperationName::Sign,
                        padding: PssPaddingName::Pss,
                        hash: *hash,
                        data: WireBase64(strict_base64().encode(data)),
                    })),
                },
            },
        };
        encoded(|line| write_message(line, &message))
    }

    /// Every decoded field against the generated value.
    fn check(&self, message: &Message) {
        match (self, message) {
            (
                Self::AdminReady(sent),
                Message::AdminReady {
                    protocol_version,
                    version,
                },
            )
            | (
                Self::PreviousSessionFinishing(sent),
                Message::PreviousSessionFinishing {
                    protocol_version,
                    version,
                },
            ) => {
                prop_assert_eq!(protocol_version, &VERSION, "round-trip-protocol-version");
                prop_assert_eq!(version, sent, "round-trip-version");
            }
            (
                Self::Snapshot {
                    id,
                    version,
                    build,
                    profiles,
                    connections,
                },
                Message::Snapshot {
                    id: got_id,
                    protocol_version,
                    version: got_version,
                    build: got_build,
                    profiles: got_profiles,
                    connections: got_connections,
                },
            ) => {
                prop_assert_eq!(got_id, id, "round-trip-id");
                prop_assert_eq!(protocol_version, &VERSION, "round-trip-protocol-version");
                prop_assert_eq!(got_version, version, "round-trip-version");
                prop_assert_eq!(got_build, build, "round-trip-build");
                prop_assert_eq!(got_profiles, profiles, "round-trip-profiles");
                prop_assert_eq!(
                    got_connections.len(),
                    connections.len(),
                    "round-trip-connections"
                );
                for (sent, got) in connections.iter().zip(got_connections) {
                    prop_assert_eq!(got.id, sent.id, "round-trip-connection-id");
                    prop_assert_eq!(got.generation, sent.generation, "round-trip-generation");
                    check_progress(&sent.progress, got);
                }
            }
            (
                Self::Diagnostics { id, status },
                Message::Diagnostics {
                    id: got_id,
                    status: got_status,
                    logs,
                },
            ) => {
                prop_assert_eq!(got_id, id, "round-trip-id");
                prop_assert_eq!(got_status, status, "round-trip-status");
                prop_assert_eq!(
                    logs.len(),
                    if *status == DiagnosticsStatus::Ready {
                        8
                    } else {
                        0
                    },
                    "round-trip-logs"
                );
                for (log, name) in logs.iter().zip(crate::helper::diagnostics::LOG_NAMES) {
                    prop_assert_eq!(log.name, name, "round-trip-log-name");
                    prop_assert_eq!(
                        log.status,
                        crate::helper::diagnostics::Status::Present,
                        "round-trip-log-status"
                    );
                    prop_assert_eq!(log.modified, Some(1), "round-trip-log-modified");
                    prop_assert_eq!(log.lines, 1, "round-trip-log-lines");
                    prop_assert_eq!(log.text, "safe\n", "round-trip-log-text");
                }
            }
            (Self::Accepted(sent), Message::Accepted { id }) => {
                prop_assert_eq!(id, sent, "round-trip-id");
            }
            (Self::Failed(sent, code), Message::Failed { id, error }) => {
                prop_assert_eq!(id, sent, "round-trip-id");
                prop_assert_eq!(error, code, "round-trip-error");
            }
            (
                Self::Changed {
                    profile_id,
                    generation,
                    progress,
                },
                Message::Changed {
                    profile_id: got_id,
                    generation: got_generation,
                    state,
                    failures,
                    cleaning,
                    failure,
                    test,
                },
            ) => {
                prop_assert_eq!(got_id, profile_id, "round-trip-profile");
                prop_assert_eq!(got_generation, generation, "round-trip-generation");
                prop_assert_eq!(state, &progress.state, "round-trip-state");
                prop_assert_eq!(failures, &progress.failures, "round-trip-failures");
                prop_assert_eq!(cleaning, &progress.cleaning, "round-trip-cleaning");
                prop_assert_eq!(failure, &progress.failure, "round-trip-failure");
                prop_assert_eq!(test, &None, "round-trip-test");
            }
            (Self::Fatal(sent), Message::Fatal { error }) => {
                prop_assert_eq!(error, sent, "round-trip-error");
            }
            #[cfg(target_os = "linux")]
            (
                Self::OvpnRouteEvidence {
                    id,
                    profile,
                    generation,
                    host,
                    interface,
                    coverage,
                    configuration,
                },
                Message::OvpnRouteEvidence {
                    id: got_id,
                    profile: got_profile,
                    generation: got_generation,
                    destination,
                    interface: got_interface,
                    coverage: got_coverage,
                    configuration: got_configuration,
                },
            ) => {
                prop_assert_eq!(got_id, id, "round-trip-id");
                prop_assert_eq!(got_profile, profile, "round-trip-profile");
                prop_assert_eq!(got_generation, generation, "round-trip-generation");
                prop_assert_eq!(destination.octets(), [192, 0, 2, *host], "round-trip-host");
                prop_assert_eq!(got_interface, interface, "round-trip-interface");
                prop_assert_eq!(got_coverage, coverage, "round-trip-coverage");
                prop_assert_eq!(got_configuration, configuration, "round-trip-configuration");
            }
            (
                Self::SignRequest {
                    id,
                    profile,
                    generation,
                    epoch,
                    op,
                },
                Message::SignRequest {
                    id: got_id,
                    profile: got_profile,
                    generation: got_generation,
                    epoch: got_epoch,
                    op: got,
                },
            ) => {
                prop_assert_eq!(got_id, id, "round-trip-id");
                prop_assert_eq!(got_profile, profile, "round-trip-profile");
                prop_assert_eq!(got_generation, generation, "round-trip-generation");
                prop_assert_eq!(got_epoch, epoch, "round-trip-epoch");
                match (op, got) {
                    (OpSpec::Certificate, SignOperation::Certificate(operation)) => {
                        prop_assert!(
                            matches!(operation.op, CertificateOperationName::Certificate),
                            "round-trip-operation"
                        );
                    }
                    (OpSpec::Pkcs1(sent), SignOperation::Sign(SignFields::Pkcs1(got))) => {
                        prop_assert!(
                            matches!(got.op, SignOperationName::Sign),
                            "round-trip-operation"
                        );
                        prop_assert!(
                            matches!(got.padding, Pkcs1PaddingName::Pkcs1),
                            "round-trip-padding"
                        );
                        prop_assert_eq!(got.data.decode().as_ref(), Ok(sent), "round-trip-data");
                    }
                    (OpSpec::Pss(sent_hash, sent), SignOperation::Sign(SignFields::Pss(got))) => {
                        prop_assert!(
                            matches!(got.op, SignOperationName::Sign),
                            "round-trip-operation"
                        );
                        prop_assert!(
                            matches!(got.padding, PssPaddingName::Pss),
                            "round-trip-padding"
                        );
                        prop_assert!(
                            std::mem::discriminant(&got.hash) == std::mem::discriminant(sent_hash),
                            "round-trip-hash"
                        );
                        prop_assert_eq!(got.data.decode().as_ref(), Ok(sent), "round-trip-data");
                    }
                    _ => prop_assert!(false, "round-trip-op: {op:?} came back as {got:?}"),
                }
            }
            _ => prop_assert!(false, "round-trip-kind: {self:?} came back as {message:?}"),
        }
    }
}

fn check_progress(sent: &Progress, got: &TunnelStatus) {
    prop_assert_eq!(got.state, sent.state, "round-trip-state");
    prop_assert_eq!(got.failures, sent.failures, "round-trip-failures");
    prop_assert_eq!(got.cleaning, sent.cleaning, "round-trip-cleaning");
    prop_assert_eq!(got.failure, sent.failure, "round-trip-failure");
}

/// The `profile_with` generator with a drawn ID, for snapshots whose
/// connection IDs must match the profiles they name.
fn profile_with(id: Gen<&'static str>) -> Gen<Profile> {
    let kind = gens::constant_from([VpnKind::Ssl, VpnKind::Ipsec, VpnKind::Ovpn]);
    let networks = gens::vec(gens::constant_from(["10.1.0.0/16", "192.0.2.0/24"]), 0..=2);
    let domains = gens::unique_vec(gens::constant_from(["corp.example", "x-1.test"]), 0..=2);
    let port = || gens::u16_range(23..=u16::MAX);
    let method = gens::constant_from(["tcp", "ping_tcp"]);
    let certificate = gens::option(gens::u8_range(0..=255)).map(|byte| {
        byte.map_or_else(String::new, |byte| {
            format!("{byte:02x}{byte:02X}").repeat(16)
        })
    });
    let names = gens::tuple((kind, id, text(1..=6), networks, domains));
    let gateway = gens::tuple((hosts(), port(), certificate, ovpn_settings()));
    let probe = gens::tuple((hosts(), port(), method));
    gens::tuple((names, gateway, probe)).map(
        |(
            (kind, id, label, networks, domains),
            (gateway, port, certificate, settings),
            (probe_host, probe_port, probe_method),
        )| {
            let ovpn = kind == VpnKind::Ovpn;
            let owned = |list: Vec<&str>| list.into_iter().map(str::to_owned).collect();
            Profile {
                id: id.to_owned(),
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

fn snapshots() -> Gen<Reply> {
    gens::unique_vec(names(), 0..=2).flat_map(|ids| {
        let build = gens::option(gens::u8_range(0..=255))
            .map(|byte| byte.map(|byte| format!("{byte:02x}").repeat(32)));
        // Connections name a profile, so they are drawn from the
        // profiles actually generated, not from the candidate IDs.
        let rest: Gen<(Vec<Profile>, Vec<StatusSpec>)> = if ids.is_empty() {
            gens::constant((Vec::new(), Vec::new()))
        } else {
            let profile =
                gens::constant_from(ids.clone()).flat_map(|id| profile_with(gens::constant(id)));
            let profiles = gens::unique_vec_by(profile, 0..=ids.len(), |profile: &Profile| {
                profile.id.clone()
            });
            profiles.flat_map(|profiles| {
                let ids: Vec<String> = profiles.iter().map(|profile| profile.id.clone()).collect();
                if ids.is_empty() {
                    return gens::constant((profiles, Vec::new()));
                }
                let connection =
                    gens::tuple((gens::constant_from(ids.clone()), numbers(1), progress())).map(
                        |(id, generation, progress)| StatusSpec {
                            id: id.to_owned(),
                            generation,
                            progress,
                        },
                    );
                let connections =
                    gens::unique_vec_by(connection, 0..=ids.len(), |status: &StatusSpec| {
                        status.id.clone()
                    });
                connections.map(move |connections| (profiles.clone(), connections))
            })
        };
        gens::tuple((build, rest)).map(|(build, (profiles, connections))| Reply::Snapshot {
            id: "snapshot-1".to_owned(),
            version: "0.0.0".to_owned(),
            build,
            profiles,
            connections,
        })
    })
}

#[cfg(unix)]
fn diagnostics() -> Gen<Reply> {
    gens::constant_from([
        DiagnosticsStatus::Ready,
        DiagnosticsStatus::Shared,
        DiagnosticsStatus::Unavailable,
    ])
    .map(|status| Reply::Diagnostics {
        id: "diag-1",
        status,
    })
}

/// The SHA-256 DigestInfo header (RFC 8017 §9.2) a PKCS#1 DigestInfo
/// input starts with; the digest itself is generated after it.
const SHA256_DIGEST_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

#[cfg(unix)]
fn sign_requests() -> Gen<Reply> {
    let bytes = |length: usize| gens::vec(gens::u8_range(0..=255), length..=length);
    let pss = gens::constant_from([
        PssHashName::Sha256,
        PssHashName::Sha384,
        PssHashName::Sha512,
    ])
    .flat_map(move |hash| {
        let length = match hash {
            PssHashName::Sha256 => 32,
            PssHashName::Sha384 => 48,
            PssHashName::Sha512 => 64,
        };
        bytes(length).map(move |data| OpSpec::Pss(hash, data))
    });
    let pkcs1 = bytes(32).map(|digest| {
        let mut data = SHA256_DIGEST_INFO.to_vec();
        data.extend(digest);
        OpSpec::Pkcs1(data)
    });
    let op = gens::frequency([
        (1, gens::constant(OpSpec::Certificate)),
        (1, pkcs1),
        (2, pss),
    ]);
    gens::tuple((numbers(0), names(), numbers(1), numbers(0), op)).map(
        |(id, profile, generation, epoch, op)| Reply::SignRequest {
            id,
            profile,
            generation,
            epoch,
            op,
        },
    )
}

fn messages() -> Gen<Reply> {
    gens::frequency([
        (1, text(1..=8).map(Reply::AdminReady)),
        (1, text(1..=8).map(Reply::PreviousSessionFinishing)),
        (2, snapshots()),
        #[cfg(unix)]
        (1, diagnostics()),
        (1, names().map(Reply::Accepted)),
        (
            1,
            gens::tuple((names(), gens::constant_from(MESSAGE_CODES)))
                .map(|(id, error)| Reply::Failed(id, error)),
        ),
        (
            2,
            gens::tuple((names(), numbers(1), progress())).map(
                |(profile_id, generation, progress)| Reply::Changed {
                    profile_id,
                    generation,
                    progress,
                },
            ),
        ),
        (1, gens::constant_from(MESSAGE_CODES).map(Reply::Fatal)),
        #[cfg(target_os = "linux")]
        (
            1,
            gens::tuple((
                names(),
                names(),
                numbers(0),
                gens::u8_range(1..=254),
                gens::option(gens::constant_from(["tun0", "eth0"])),
                gens::constant_from([
                    RouteCoverage::Unknown,
                    RouteCoverage::NotObserved,
                    RouteCoverage::Covered,
                    RouteCoverage::NotCovered,
                ]),
                gens::constant_from([
                    RouteConfiguration::Unknown,
                    RouteConfiguration::NotAttempted,
                    RouteConfiguration::ParserRejected,
                    RouteConfiguration::LocalRejected,
                    RouteConfiguration::HelperRejected,
                    RouteConfiguration::Applied,
                    RouteConfiguration::Withdrawn,
                ]),
            ))
            .map(
                |(id, profile, generation, host, interface, coverage, configuration)| {
                    Reply::OvpnRouteEvidence {
                        id,
                        profile,
                        generation,
                        host,
                        interface: interface.map(str::to_owned),
                        coverage,
                        configuration,
                    }
                },
            ),
        ),
        #[cfg(unix)]
        (2, sign_requests()),
    ])
}

#[tear_pbt::test]
fn tear_helper_message_reader_takes_any_bytes() {
    property(inputs(messages(), 600), |cx, input| {
        let read = |mut bytes: &[u8]| {
            let message = read_message(&mut bytes)?;
            Ok(message.map(|message| encoded(|line| write_message(line, &message))))
        };
        check_reader(
            cx,
            &input,
            MAX_MESSAGE_BYTES,
            Reply::encode,
            read,
            Ok(None),
            true,
        );
    })
    .check();
}

#[tear_pbt::test]
fn tear_helper_message_round_trips() {
    let mut property = property(messages(), |cx, reply| {
        cx.collect(reply.label());
        if let Reply::Snapshot { connections, .. } = &reply {
            if connections
                .iter()
                .any(|status| status.progress.failure.is_some())
            {
                cx.collect("snapshot:failure-note");
            }
            if connections.iter().any(|status| status.progress.cleaning) {
                cx.collect("snapshot:cleaning");
            }
        }
        let line = reply.encode();
        let message = read_message(&mut &line[..]);
        prop_assert!(
            matches!(message, Ok(Some(_))),
            "round-trip-accepted: {message:?}"
        );
        let message = message.unwrap().unwrap();
        reply.check(&message);
        let again = encoded(|line| write_message(line, &message));
        prop_assert_eq!(again, line, "round-trip-bytes");
    });
    // Every variant and every optional field, present and absent.
    let mut covers = vec![
        "admin_ready",
        "previous_session_finishing",
        "snapshot:build",
        "snapshot:no-build",
        "snapshot:failure-note",
        "snapshot:cleaning",
        "accepted",
        "failed",
        "changed:plain",
        "changed:cleaning",
        "changed:failure",
        "fatal",
    ];
    #[cfg(unix)]
    covers.extend([
        "diagnostics:Ready",
        "diagnostics:Shared",
        "diagnostics:Unavailable",
        "sign:certificate",
        "sign:pkcs1",
        "sign:pss:Sha256",
        "sign:pss:Sha384",
        "sign:pss:Sha512",
    ]);
    #[cfg(target_os = "linux")]
    covers.extend([
        "ovpn_route_evidence:interface",
        "ovpn_route_evidence:no-interface",
    ]);
    for label in covers {
        property = property.cover(label, 0.0);
    }
    property.check();
}

#[tear_pbt::test]
fn tear_helper_message_form_is_closed() {
    property((messages(), unknown_values()), |cx, (reply, value)| {
        cx.collect(reply.label());
        check_closed(&reply.encode(), value, |mut bytes| {
            read_message(&mut bytes).err()
        });
        // An object replaced by a list, and text after the object.
        let line = reply.encode();
        let text = std::str::from_utf8(&line).unwrap().trim_end();
        let array = format!("[{}]", &text[1..text.len() - 1]);
        prop_assert_eq!(
            read_message(&mut format!("{array}\n").as_bytes()).err(),
            Some(ProtocolError::InvalidRequest),
            "array-not-object: {array}"
        );
        prop_assert_eq!(
            read_message(&mut format!("{text} x\n").as_bytes()).err(),
            Some(ProtocolError::InvalidRequest),
            "text-after-object: {text}"
        );
    })
    .check();
}

fn next_message(reader: &mut impl BufRead) -> Frame {
    let message = read_message(reader)?;
    Ok(message.map(|message| encoded(|line| write_message(line, &message))))
}

/// Two message frames on one stream, read until the stream ends or a
/// frame cannot go on.
#[tear_pbt::test]
fn tear_helper_message_frames_survive_chunks() {
    fn frames(mut reader: impl BufRead) -> Vec<Frame> {
        let mut seen = vec![];
        loop {
            seen.push(next_message(&mut reader));
            if !matches!(
                seen.last(),
                Some(
                    Ok(Some(_))
                        | Err(ProtocolError::InvalidRequest)
                        | Err(ProtocolError::UnsupportedVersion)
                )
            ) {
                return seen;
            }
        }
    }
    let buffer = gens::usize_range(1..=32);
    property(
        (inputs(messages(), 600), messages(), sizes(), buffer),
        |cx, (first, second, sizes, buffer)| {
            let mut stream = first.bytes(MAX_MESSAGE_BYTES + 1, Reply::encode);
            let end = stream.iter().position(|&byte| byte == b'\n');
            let one_line = end.map(|end| end + 1) == Some(stream.len());
            stream.extend(Reply::encode(&second));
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
                let rest = [Ok(Some(Reply::encode(&second))), Ok(None)];
                prop_assert_eq!(&whole[1..], &rest[..], "next-frame-intact");
            }
        },
    )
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
        (inputs(requests(), 600), requests(), sizes(), buffer),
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
