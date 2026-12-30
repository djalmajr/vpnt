//! Private pipe protocol. Runtime commands cannot modify administrative policy.
#[cfg(unix)]
use crate::connection::ovpn::signing::{Hash, Padding};
#[cfg(target_os = "linux")]
use crate::netd::protocol::supported_transport;
use crate::{
    model::{Profile, VpnKind, valid_profile_id},
    preferences::ProbeInterval,
    secrets::Credentials,
    session::ConnectionState,
};
#[cfg(unix)]
use base64::{
    Engine as _,
    alphabet::STANDARD,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
#[cfg(unix)]
use serde::de::{Deserializer, Error as DeserializeError};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fmt;
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::{
    collections::HashSet,
    io::{BufRead, Write},
    net::IpAddr,
};
use zeroize::Zeroizing;

pub const VERSION: u32 = 3;
/// Backwards-compatible capability/version carried by the initial snapshot ID.
/// A v3 helper treats it as an ordinary opaque request ID and echoes it.
pub const WAIT_CAPABILITY_SNAPSHOT_ID: &str = "snapshot-wait-v1";
pub const CLEANUP_PROBE_SNAPSHOT_ID: &str = "snapshot-cleanup-v1";
pub const CLEANUP_ACK_SNAPSHOT_ID: &str = "snapshot-cleanup-ack-v1";
/// Same probe/ack pattern as cleanup: only an app that sends this snapshot ID
/// receives failure notes; the helper answers with the ack ID. A helper that
/// predates it echoes the probe ID and never sends a note.
pub const FAILURE_NOTE_PROBE_SNAPSHOT_ID: &str = "failure-note-v1";
pub const FAILURE_NOTE_ACK_SNAPSHOT_ID: &str = "failure-note-ack-v1";
/// Same probe/ack pattern, carrying the v2 note category: only an app that
/// sends this snapshot ID receives failure notes that may carry the new
/// category; the helper answers with the v2 ack ID. A helper that predates
/// it echoes the probe ID and never sends a note.
pub const FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID: &str = "failure-note-v2";
pub const FAILURE_NOTE_V2_ACK_SNAPSHOT_ID: &str = "failure-note-ack-v2";
/// Same probe/ack pattern, carrying the note's address conflict: only an app
/// that sends this snapshot ID receives notes that may carry `conflict`;
/// the helper answers with the v3 ack ID. A helper that predates it echoes
/// the probe ID and the app falls back to the v2 probe.
pub const FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID: &str = "failure-note-v3";
pub const FAILURE_NOTE_V3_ACK_SNAPSHOT_ID: &str = "failure-note-ack-v3";
/// Same probe/ack pattern, carrying the token-module codes: only an app that
/// sends this snapshot ID receives failure notes that may carry
/// `TokenModuleMissing` or `TokenModuleRefused`, and a `Changed` may carry
/// the result of a tunnel test the person asked for (`test`); the helper
/// answers with the v4 ack ID. A helper that predates it echoes the probe ID
/// and the app falls back to the v3 probe, which carries no test result.
pub const FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID: &str = "failure-note-v4";
pub const FAILURE_NOTE_V4_ACK_SNAPSHOT_ID: &str = "failure-note-ack-v4";
/// Same probe/ack pattern as cleanup, limited to the Linux runtime: only an
/// app that sends this snapshot ID to a helper that answers with the ack ID
/// may send the private route-evidence command. A helper that predates it
/// echoes the probe ID and the app never sends the command.
pub const OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID: &str = "snapshot-ovpn-route-evidence-v1";
pub const OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID: &str = "snapshot-ovpn-route-evidence-ack-v1";
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Encoded-length ceilings for the remote signer: 16 KiB certificate DER,
/// 512 B signature and the 83 B SHA-512 DigestInfo openvpn can send.
#[cfg(unix)]
pub const SIGN_CERT_MAX_B64: usize = 21_848;
#[cfg(unix)]
pub const SIGN_SIGNATURE_MAX_B64: usize = 684;
#[cfg(unix)]
pub const SIGN_DATA_MAX_B64: usize = 112;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    Io,
    InvalidRequest,
    TooLarge,
    Truncated,
    UnsupportedVersion,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: String,
    pub command: Command,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Snapshot {},
    #[cfg(unix)]
    Diagnostics {},
    VerifyCleanup {
        profile: String,
    },
    Connect {
        id: String,
        generation: u64,
        interval: ProbeInterval,
        credentials: Credentials,
    },
    Disconnect {
        id: String,
        generation: u64,
    },
    Probe {
        id: String,
        generation: u64,
    },
    /// Global probe cadence for this UID/controller. It carries no credential,
    /// profile or network authority; the closed interval type is the only value.
    SetProbeInterval {
        interval: ProbeInterval,
    },
    /// Private query for one literal IPv4 destination of one OpenVPN
    /// generation. It starts no attempt, changes no route and probes no TCP;
    /// the wire carries no CIDR list and no raw parser detail.
    #[cfg(target_os = "linux")]
    OvpnRouteEvidence {
        profile: String,
        generation: u64,
        destination: Ipv4Addr,
    },
    /// App to component. No pending signature request may exist when this
    /// arrives in this slice; the runtime answers `InvalidRequest`.
    #[cfg(unix)]
    SignReply {
        id: u64,
        profile: String,
        generation: u64,
        epoch: u64,
        #[serde(deserialize_with = "deserialize_json_object")]
        result: SignReplyResult,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRequest {
    pub id: String,
    pub command: AdminCommand,
}

// One command is decoded per admin request; boxing the profile would only
// move the allocation and touch every constructor.
#[allow(clippy::large_enum_variant)]
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminCommand {
    SaveProfile {
        profile: Profile,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ovpn_config: Option<String>,
    },
    RemoveProfile {
        id: String,
    },
}

impl AdminCommand {
    /// Validates a bridge save before it is sent across the administration channel.
    pub fn for_save(profile: Profile, ovpn_config: Option<String>) -> Result<Self, &'static str> {
        if ovpn_config.is_some() && profile.kind != VpnKind::Ovpn {
            return Err("invalid_profile");
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if ovpn_config.is_some() {
            return Err("unsupported");
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let ovpn_config = ovpn_config
            .map(|text| {
                crate::connection::ovpn::profile::inspect(text.as_bytes())
                    .map(|config| config.normalized)
                    .map_err(|_| "invalid_ovpn")
            })
            .transpose()?;
        profile.validate()?;
        Ok(Self::SaveProfile {
            profile,
            ovpn_config,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    UntrustedConfiguration,
    ProfileNotFound,
    ProfileBusy,
    InvalidSecret,
    ApprovalNotReceived,
    TokenModuleMissing,
    TokenModuleRefused,
    MissingProgram,
    PermissionDenied,
    Unavailable,
    BackendFailure,
    PolicyReapprovalRequired,
    FortinetLocalAddressDenied,
    TunnelLeasePresent,
    FortinetRouteConflict,
    VpnPathConflict,
    FortinetLoginInterrupted,
}

/// Step of a local attempt where its failure was born.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Profile,
    Runtime,
    Egress,
    Spawn,
    Tunnel,
    Routes,
    Dns,
    Verify,
    Health,
}

/// The refused address and the interface that already holds it, from one
/// refusal predicate's own pair. `address` is the `IpAddr` display form.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddressConflict {
    pub address: String,
    pub interface: String,
}

impl AddressConflict {
    /// The pair crosses the pipe only when the interface name is a kernel
    /// shape: 1–15 bytes of `[A-Za-z0-9._-]`. Anything else is `None` and
    /// the note stays without a conflict.
    pub fn checked(address: IpAddr, interface: &str) -> Option<Self> {
        if interface.is_empty()
            || interface.len() > 15
            || !interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return None;
        }
        Some(Self {
            address: address.to_string(),
            interface: interface.to_owned(),
        })
    }

    /// The receiving side's check of a pair read from the wire: the address
    /// must parse as an IP and the interface must pass the same shape as
    /// `checked`. A pair that fails is dropped, never shown; the rest of the
    /// note stays valid.
    pub fn validated(&self) -> Option<Self> {
        let address = self.address.parse::<IpAddr>().ok()?;
        Self::checked(address, &self.interface)
    }
}

/// The helper's note on a failed attempt. A new attempt clears it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FailureNote {
    pub code: ErrorCode,
    pub step: Step,
    /// Present only on a v3-negotiated peer and only for the address
    /// refusal; never rebuilt from the profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<AddressConflict>,
}

/// The result of a tunnel test the person asked for, sent once in a
/// `Changed` after the V4 probe/ack. Automatic probes never carry one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestResult {
    Passed,
    NoResponse,
}

/// Internal emission level for failure notes on the wire. Not serialized; it
/// tracks a single helper connection. A successful acknowledgement can raise
/// the level for that connection.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum FailureNoteLevel {
    None,
    V1,
    V2,
    V3,
    V4,
}

#[cfg(unix)]
impl FailureNoteLevel {
    /// At frame formation, not when the note is stored: `None` omits the note,
    /// `V1` delivers every note with the new categories translated to
    /// `BackendFailure` (step preserved), `V2` and `V3` deliver the note with
    /// the codes that only `V4` knows translated the same way, and `V4`
    /// delivers the whole value. The conflict is stripped below `V3`: an older
    /// peer never sees the key.
    pub(crate) fn project_note(self, note: FailureNote) -> Option<FailureNote> {
        match self {
            FailureNoteLevel::None => None,
            FailureNoteLevel::V1 => Some(FailureNote {
                code: self.project_error(note.code),
                step: note.step,
                conflict: None,
            }),
            FailureNoteLevel::V2 => Some(FailureNote {
                code: self.project_error(note.code),
                step: note.step,
                conflict: None,
            }),
            FailureNoteLevel::V3 => Some(FailureNote {
                code: self.project_error(note.code),
                step: note.step,
                conflict: note.conflict,
            }),
            FailureNoteLevel::V4 => Some(note),
        }
    }
    /// The approval category never leaves a peer that has not negotiated v2,
    /// and the token-module codes, the VPN path-conflict code and the Fortinet
    /// login-interrupted code never leave a peer that has not negotiated v4,
    /// including without any note capability at all; every other code passes
    /// through unchanged at any level.
    pub(crate) fn project_error(self, error: ErrorCode) -> ErrorCode {
        let degraded = (self < FailureNoteLevel::V2 && error == ErrorCode::ApprovalNotReceived)
            || (self < FailureNoteLevel::V4
                && matches!(
                    error,
                    ErrorCode::TokenModuleMissing
                        | ErrorCode::TokenModuleRefused
                        | ErrorCode::VpnPathConflict
                        | ErrorCode::FortinetLoginInterrupted
                ));
        if degraded {
            ErrorCode::BackendFailure
        } else {
            error
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelStatus {
    pub id: String,
    pub generation: u64,
    pub state: ConnectionState,
    /// Consecutive failed traffic probes. Only `Unresponsive` carries 1..=3.
    pub failures: u32,
    #[serde(default)]
    pub cleaning: bool,
    /// Sent only after `FAILURE_NOTE_PROBE_SNAPSHOT_ID`; absent from older helpers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<FailureNote>,
}

/// No variant contains credentials or raw client output.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    // `version` holds the component version (native/component-version), not the app version.
    AdminReady {
        protocol_version: u32,
        version: String,
    },
    // `version` holds the component version (native/component-version), not the app version.
    PreviousSessionFinishing {
        protocol_version: u32,
        version: String,
    },
    // `version` holds the component version (native/component-version), not the app version.
    Snapshot {
        id: String,
        protocol_version: u32,
        version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        build: Option<String>,
        profiles: Vec<Profile>,
        connections: Vec<TunnelStatus>,
    },
    #[cfg(unix)]
    Diagnostics {
        id: String,
        status: DiagnosticsStatus,
        logs: Vec<super::diagnostics::Log>,
    },
    Accepted {
        id: String,
    },
    Failed {
        id: String,
        error: ErrorCode,
    },
    Changed {
        profile_id: String,
        generation: u64,
        state: ConnectionState,
        failures: u32,
        #[serde(default)]
        cleaning: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure: Option<FailureNote>,
        /// The result of a tunnel test the person asked for, sent once in
        /// the `Changed` of that result and only after the V4 probe/ack
        /// above. Absent on every other `Changed` and on `Snapshot`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        test: Option<TestResult>,
    },
    Fatal {
        error: ErrorCode,
    },
    /// Correlated answer to `OvpnRouteEvidence`: only the states the worker's
    /// observation distinguishes. `interface` names the attempt's own
    /// interface while it is active, never a name rebuilt from the profile.
    #[cfg(target_os = "linux")]
    OvpnRouteEvidence {
        id: String,
        profile: String,
        generation: u64,
        destination: Ipv4Addr,
        interface: Option<String>,
        coverage: RouteCoverage,
        configuration: RouteConfiguration,
    },
    /// Component to app. The app never signs in this slice.
    #[cfg(unix)]
    SignRequest {
        id: u64,
        profile: String,
        generation: u64,
        epoch: u64,
        #[serde(deserialize_with = "deserialize_json_object")]
        op: SignOperation,
    },
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticsStatus {
    Ready,
    Shared,
    Unavailable,
}

/// Observed coverage of the queried destination in the latest UP, before any
/// union with profile routes. `Unknown` means this generation has no
/// observation at all.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCoverage {
    Unknown,
    NotObserved,
    Covered,
    NotCovered,
}

/// Where the network configuration of this generation stands. Only states the
/// worker's observation distinguishes; raw details and CIDR lists never
/// cross the wire.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteConfiguration {
    /// No confirmed result, including while configuration is in flight.
    Unknown,
    NotAttempted,
    ParserRejected,
    LocalRejected,
    HelperRejected,
    Applied,
    Withdrawn,
}

/// Strict base64 text. `Debug` shows only its length: a certificate DER from
/// ICP-Brasil carries the subject's CPF, so neither bytes nor text is logged.
#[cfg(unix)]
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct WireBase64<const LIMIT: usize>(String);

#[cfg(unix)]
impl<const LIMIT: usize> WireBase64<LIMIT> {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn decode(&self) -> Result<Vec<u8>, ProtocolError> {
        strict_base64()
            .decode(self.0.as_bytes())
            .map_err(|_| ProtocolError::InvalidRequest)
    }
}

#[cfg(unix)]
impl<const LIMIT: usize> fmt::Debug for WireBase64<LIMIT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WireBase64").field(&self.0.len()).finish()
    }
}

#[cfg(unix)]
impl<'de, const LIMIT: usize> Deserialize<'de> for WireBase64<LIMIT> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() || text.len() > LIMIT {
            return Err(DeserializeError::custom("invalid encoded length"));
        }
        strict_base64()
            .decode(text.as_bytes())
            .map_err(|_| DeserializeError::custom("invalid base64"))?;
        Ok(Self(text))
    }
}

#[cfg(unix)]
fn strict_base64() -> GeneralPurpose {
    GeneralPurpose::new(
        &STANDARD,
        GeneralPurposeConfig::new()
            .with_encode_padding(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
            .with_decode_allow_trailing_bits(false),
    )
}

/// `untagged` enums also accept positional sequences for their struct
/// variants. Both signer fields are closed objects on the wire: only a map is
/// accepted, so arrays, strings, numbers and null are refused. The entries are
/// handed on as they arrive, never collected into a map first, so a repeated
/// key reaches the derived decoder, which refuses it like the rest of the
/// protocol does, and `deny_unknown_fields` still applies.
#[cfg(unix)]
fn deserialize_json_object<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct ObjectVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
}

#[cfg(unix)]
pub type CertificateBytes = WireBase64<SIGN_CERT_MAX_B64>;
#[cfg(unix)]
pub type SignatureBytes = WireBase64<SIGN_SIGNATURE_MAX_B64>;
#[cfg(unix)]
pub type SignDataBytes = WireBase64<SIGN_DATA_MAX_B64>;

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateOperationName {
    Certificate,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignOperationName {
    Sign,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pkcs1PaddingName {
    Pkcs1,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PssPaddingName {
    Pss,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PssHashName {
    Sha256,
    Sha384,
    Sha512,
}

#[cfg(unix)]
impl PssHashName {
    fn padding(self) -> Padding {
        match self {
            Self::Sha256 => Padding::Pss(Hash::Sha256),
            Self::Sha384 => Padding::Pss(Hash::Sha384),
            Self::Sha512 => Padding::Pss(Hash::Sha512),
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateOperation {
    pub op: CertificateOperationName,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs1Operation {
    pub op: SignOperationName,
    pub padding: Pkcs1PaddingName,
    pub data: SignDataBytes,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PssOperation {
    pub op: SignOperationName,
    pub padding: PssPaddingName,
    pub hash: PssHashName,
    pub data: SignDataBytes,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SignFields {
    Pkcs1(Pkcs1Operation),
    Pss(PssOperation),
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SignOperation {
    Certificate(CertificateOperation),
    Sign(SignFields),
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignReplyError {
    Canceled,
    Unsupported,
    PinRequired,
    Unavailable,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateReply {
    pub certificate: CertificateBytes,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureReply {
    pub signature: SignatureBytes,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorReply {
    pub error: SignReplyError,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SignReplyResult {
    Certificate(CertificateReply),
    Signature(SignatureReply),
    Error(ErrorReply),
}

#[cfg(unix)]
fn validate_sign_operation(op: &SignOperation) -> Result<(), ProtocolError> {
    let SignOperation::Sign(fields) = op else {
        return Ok(());
    };
    let (padding, data) = match fields {
        SignFields::Pkcs1(fields) => (Padding::Pkcs1, &fields.data),
        SignFields::Pss(fields) => (fields.hash.padding(), &fields.data),
    };
    let bytes = data.decode()?;
    if !padding.accepts(&bytes) {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

#[cfg(unix)]
fn validate_sign_result(result: &SignReplyResult) -> Result<(), ProtocolError> {
    match result {
        SignReplyResult::Certificate(reply) => reply.certificate.decode().map(|_| ()),
        SignReplyResult::Signature(reply) => reply.signature.decode().map(|_| ()),
        SignReplyResult::Error(_) => Ok(()),
    }
}

pub fn parse_request(bytes: &[u8]) -> Result<Request, ProtocolError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    let request: Request =
        serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidRequest)?;
    if !valid_profile_id(&request.id) {
        return Err(ProtocolError::InvalidRequest);
    }
    match &request.command {
        Command::Snapshot {} => {}
        #[cfg(unix)]
        Command::Diagnostics {} => {}
        Command::VerifyCleanup { profile } if valid_profile_id(profile) => {}
        Command::VerifyCleanup { .. } => return Err(ProtocolError::InvalidRequest),
        Command::SetProbeInterval { .. } => {}
        Command::Connect {
            id,
            generation,
            credentials,
            ..
        } => {
            validate_operation(id, *generation)?;
            // The root runtime additionally checks PSK requirements against its
            // own stored profile type, never a type supplied by this request.
            credentials
                .validate_shape()
                .map_err(|_| ProtocolError::InvalidRequest)?;
        }
        Command::Disconnect { id, generation } | Command::Probe { id, generation } => {
            validate_operation(id, *generation)?
        }
        #[cfg(target_os = "linux")]
        Command::OvpnRouteEvidence {
            profile,
            generation,
            destination,
        } => {
            validate_operation(profile, *generation)?;
            // A literal usable unicast IPv4 only, under the same rule the
            // transport metadata obeys; a name is never resolved here.
            if !supported_transport(*destination) {
                return Err(ProtocolError::InvalidRequest);
            }
        }
        #[cfg(unix)]
        Command::SignReply {
            profile,
            generation,
            result,
            ..
        } => {
            validate_operation(profile, *generation)?;
            validate_sign_result(result)?;
        }
    }
    Ok(request)
}

pub fn read_request(reader: &mut impl BufRead) -> Result<Option<Request>, ProtocolError> {
    read_frame(reader, MAX_REQUEST_BYTES)?
        .map(|bytes| parse_request(&bytes))
        .transpose()
}

pub fn read_admin_request(reader: &mut impl BufRead) -> Result<AdminRequest, ProtocolError> {
    let bytes = read_frame(reader, MAX_REQUEST_BYTES)?.ok_or(ProtocolError::InvalidRequest)?;
    // Administration is one-shot. Check EOF before returning anything that a
    // caller could execute, so a second document cannot follow a first mutation.
    if read_frame(reader, MAX_REQUEST_BYTES)?.is_some() {
        return Err(ProtocolError::InvalidRequest);
    }
    let request: AdminRequest =
        serde_json::from_slice(&bytes).map_err(|_| ProtocolError::InvalidRequest)?;
    if !valid_profile_id(&request.id) {
        return Err(ProtocolError::InvalidRequest);
    }
    match &request.command {
        AdminCommand::SaveProfile { profile, .. } => profile
            .validate()
            .map_err(|_| ProtocolError::InvalidRequest)?,
        AdminCommand::RemoveProfile { id } if valid_profile_id(id) => {}
        AdminCommand::RemoveProfile { .. } => return Err(ProtocolError::InvalidRequest),
    }
    Ok(request)
}

pub fn read_message(reader: &mut impl BufRead) -> Result<Option<Message>, ProtocolError> {
    let Some(bytes) = read_frame(reader, MAX_MESSAGE_BYTES)? else {
        return Ok(None);
    };
    let message: Message = match serde_json::from_slice(&bytes) {
        Ok(message) => message,
        Err(_) => {
            // An older helper's body predates this version's field set, so a
            // shape error would mask the skew (a v2 snapshot has no
            // `failures`). Classify from the raw version before rejecting the
            // shape; current-version bodies must still satisfy the strict
            // schema below and are never accepted through this branch.
            if version_skew(&bytes) {
                return Err(ProtocolError::UnsupportedVersion);
            }
            return Err(ProtocolError::InvalidRequest);
        }
    };
    match &message {
        Message::AdminReady {
            protocol_version,
            version,
        }
        | Message::PreviousSessionFinishing {
            protocol_version,
            version,
        } => {
            if *protocol_version != VERSION {
                return Err(ProtocolError::UnsupportedVersion);
            }
            if version.len() > 64 {
                return Err(ProtocolError::InvalidRequest);
            }
        }
        Message::Snapshot {
            id,
            protocol_version,
            version,
            build,
            profiles,
            connections,
        } => {
            if *protocol_version != VERSION {
                return Err(ProtocolError::UnsupportedVersion);
            }
            let mut ids = HashSet::new();
            let mut running = HashSet::new();
            if !valid_profile_id(id)
                || version.len() > 64
                || build
                    .as_ref()
                    .is_some_and(|value| !crate::install::valid_hash(value))
                || profiles.len() > 64
                || profiles
                    .iter()
                    .any(|profile| profile.validate().is_err() || !ids.insert(&profile.id))
                || connections.iter().any(|status| {
                    !ids.contains(&status.id)
                        || !running.insert(&status.id)
                        || !coherent_progress(
                            status.state,
                            status.failures,
                            status.cleaning,
                            status.failure.is_some(),
                        )
                })
            {
                return Err(ProtocolError::InvalidRequest);
            }
        }
        #[cfg(unix)]
        Message::Diagnostics { id, status, logs } => {
            use super::diagnostics::{LOG_NAMES, MAX_LOG_BYTES, MAX_LOG_LINES, Status};
            let names = LOG_NAMES;
            if !valid_profile_id(id)
                || (*status != DiagnosticsStatus::Ready && !logs.is_empty())
                || (*status == DiagnosticsStatus::Ready
                    && (logs.len() != names.len()
                        || logs.iter().zip(names).any(|(log, name)| {
                            log.name != name
                                || log.text.len() > MAX_LOG_BYTES as usize
                                || log.lines > MAX_LOG_LINES
                                || log.text.lines().count() != log.lines
                                || (log.status != Status::Present
                                    && (!log.text.is_empty()
                                        || log.modified.is_some()
                                        || log.lines != 0))
                        })))
            {
                return Err(ProtocolError::InvalidRequest);
            }
        }
        #[cfg(unix)]
        Message::SignRequest {
            profile,
            generation,
            op,
            ..
        } => {
            validate_operation(profile, *generation)?;
            validate_sign_operation(op)?;
        }
        Message::Accepted { id } | Message::Failed { id, .. } if !valid_profile_id(id) => {
            return Err(ProtocolError::InvalidRequest);
        }
        #[cfg(target_os = "linux")]
        Message::OvpnRouteEvidence { id, profile, .. }
            if !valid_profile_id(id) || !valid_profile_id(profile) =>
        {
            return Err(ProtocolError::InvalidRequest);
        }
        Message::Changed {
            profile_id,
            generation,
            state,
            failures,
            cleaning,
            failure,
            ..
        } => {
            validate_operation(profile_id, *generation)?;
            if !coherent_progress(*state, *failures, *cleaning, failure.is_some()) {
                return Err(ProtocolError::InvalidRequest);
            }
        }
        _ => {}
    }
    Ok(Some(message))
}

pub fn write_request(writer: &mut impl Write, request: &Request) -> Result<(), ProtocolError> {
    write_frame(writer, request, MAX_REQUEST_BYTES)
}

pub fn write_admin_request(
    writer: &mut impl Write,
    request: &AdminRequest,
) -> Result<(), ProtocolError> {
    write_frame(writer, request, MAX_REQUEST_BYTES)
}

pub fn write_message(writer: &mut impl Write, message: &Message) -> Result<(), ProtocolError> {
    write_frame(writer, message, MAX_MESSAGE_BYTES)
}

fn validate_operation(id: &str, generation: u64) -> Result<(), ProtocolError> {
    if !valid_profile_id(id) || generation == 0 {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

/// Every state except `Unresponsive` means zero consecutive traffic failures.
/// `Unresponsive` always follows at least one actual failed probe, so a counter
/// outside 1..=3 (including zero) is an incoherent wire payload. Cleanup and a
/// failure note belong only to the states a failed attempt ends in.
fn coherent_progress(state: ConnectionState, failures: u32, cleaning: bool, noted: bool) -> bool {
    if (cleaning || noted)
        && !matches!(
            state,
            ConnectionState::Dropped
                | ConnectionState::CredentialsRejected
                | ConnectionState::GatewayTimeout
                | ConnectionState::MissingProgram
        )
    {
        return false;
    }
    match state {
        ConnectionState::Unresponsive => (1..=3).contains(&failures),
        _ => failures == 0,
    }
}

/// True only for a versioned frame (`snapshot`/`admin_ready`) whose numeric
/// `protocol_version` differs from this build's. Every other malformed shape
/// stays `InvalidRequest`; this probe never accepts a body.
fn version_skew(bytes: &[u8]) -> bool {
    // Ignore the per-version body, while keeping serde's duplicate-field
    // rejection for the two fields used to classify the version.
    #[derive(Deserialize)]
    struct Header {
        #[serde(rename = "type")]
        kind: String,
        protocol_version: u64,
    }
    let Ok(header) = serde_json::from_slice::<Header>(bytes) else {
        return false;
    };
    matches!(header.kind.as_str(), "snapshot" | "admin_ready")
        && header.protocol_version != u64::from(VERSION)
}

fn read_frame(
    reader: &mut impl BufRead,
    limit: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, ProtocolError> {
    let mut frame = Zeroizing::new(Vec::new());
    loop {
        let available = reader.fill_buf().map_err(|_| ProtocolError::Io)?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(ProtocolError::Truncated)
            };
        }
        let end = available.iter().position(|byte| *byte == b'\n');
        let length = end.unwrap_or(available.len());
        if length > limit - frame.len() {
            return Err(ProtocolError::TooLarge);
        }
        frame.extend_from_slice(&available[..length]);
        reader.consume(length + usize::from(end.is_some()));
        if end.is_some() {
            return if frame.is_empty() {
                Err(ProtocolError::InvalidRequest)
            } else {
                Ok(Some(frame))
            };
        }
    }
}

fn write_frame(
    writer: &mut impl Write,
    value: &impl Serialize,
    limit: usize,
) -> Result<(), ProtocolError> {
    let mut bytes =
        Zeroizing::new(serde_json::to_vec(value).map_err(|_| ProtocolError::InvalidRequest)?);
    if bytes.len() > limit {
        return Err(ProtocolError::TooLarge);
    }
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .and_then(|()| writer.flush())
        .map_err(|_| ProtocolError::Io)
}

#[cfg(test)]
#[path = "protocol_tear_tests.rs"]
mod tear_tests;

#[cfg(test)]
mod cleanup_tests {
    use super::*;
    #[test]
    fn approval_not_received_serializes_as_the_closed_key() {
        assert_eq!(
            serde_json::to_value(ErrorCode::ApprovalNotReceived).unwrap(),
            serde_json::json!("approval_not_received")
        );
        assert_eq!(
            serde_json::from_value::<ErrorCode>(serde_json::json!("approval_not_received"))
                .unwrap(),
            ErrorCode::ApprovalNotReceived
        );
        let note = FailureNote {
            code: ErrorCode::ApprovalNotReceived,
            step: Step::Tunnel,
            conflict: None,
        };
        assert_eq!(
            serde_json::to_value(&note).unwrap(),
            serde_json::json!({"code":"approval_not_received","step":"tunnel"})
        );
        assert_eq!(
            serde_json::from_value::<FailureNote>(serde_json::json!({
                "code": "approval_not_received",
                "step": "tunnel"
            }))
            .unwrap(),
            note
        );
    }
    #[cfg(unix)]
    #[test]
    fn failure_note_level_projects_only_the_new_category() {
        let note = FailureNote {
            code: ErrorCode::ApprovalNotReceived,
            step: Step::Health,
            conflict: None,
        };
        assert_eq!(FailureNoteLevel::None.project_note(note.clone()), None);
        assert_eq!(
            FailureNoteLevel::V1.project_note(note.clone()),
            Some(FailureNote {
                code: ErrorCode::BackendFailure,
                step: Step::Health,
                conflict: None,
            })
        );
        assert_eq!(
            FailureNoteLevel::V2.project_note(note.clone()),
            Some(note.clone())
        );
        for level in [
            FailureNoteLevel::None,
            FailureNoteLevel::V1,
            FailureNoteLevel::V2,
            FailureNoteLevel::V3,
            FailureNoteLevel::V4,
        ] {
            assert_eq!(
                level.project_error(ErrorCode::ProfileBusy),
                ErrorCode::ProfileBusy,
                "legacy codes pass through at {level:?}"
            );
        }
        assert_eq!(
            FailureNoteLevel::None.project_error(ErrorCode::ApprovalNotReceived),
            ErrorCode::BackendFailure
        );
        assert_eq!(
            FailureNoteLevel::V1.project_error(ErrorCode::ApprovalNotReceived),
            ErrorCode::BackendFailure
        );
        assert_eq!(
            FailureNoteLevel::V2.project_error(ErrorCode::ApprovalNotReceived),
            ErrorCode::ApprovalNotReceived
        );
    }
    #[test]
    fn token_module_codes_serialize_as_the_closed_keys() {
        for (code, key) in [
            (ErrorCode::TokenModuleMissing, "token_module_missing"),
            (ErrorCode::TokenModuleRefused, "token_module_refused"),
        ] {
            assert_eq!(serde_json::to_value(code).unwrap(), serde_json::json!(key));
            assert_eq!(
                serde_json::from_value::<ErrorCode>(serde_json::json!(key)).unwrap(),
                code
            );
            let note = FailureNote {
                code,
                step: Step::Tunnel,
                conflict: None,
            };
            assert_eq!(
                serde_json::to_value(&note).unwrap(),
                serde_json::json!({"code": key, "step": "tunnel"})
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn token_module_codes_project_like_the_new_category() {
        for code in [ErrorCode::TokenModuleMissing, ErrorCode::TokenModuleRefused] {
            let note = FailureNote {
                code,
                step: Step::Tunnel,
                conflict: None,
            };
            assert_eq!(FailureNoteLevel::None.project_note(note.clone()), None);
            assert_eq!(
                FailureNoteLevel::V1.project_note(note.clone()),
                Some(FailureNote {
                    code: ErrorCode::BackendFailure,
                    step: Step::Tunnel,
                    conflict: None,
                }),
                "{code:?} must degrade at V1"
            );
            // Below v4 the codes degrade to the generic failure, step kept.
            for level in [
                FailureNoteLevel::V1,
                FailureNoteLevel::V2,
                FailureNoteLevel::V3,
            ] {
                assert_eq!(
                    level.project_note(note.clone()),
                    Some(FailureNote {
                        code: ErrorCode::BackendFailure,
                        step: Step::Tunnel,
                        conflict: None,
                    }),
                    "{code:?} must degrade at {level:?}"
                );
                assert_eq!(
                    level.project_error(code),
                    ErrorCode::BackendFailure,
                    "{code:?} must degrade at {level:?}"
                );
            }
            assert_eq!(
                FailureNoteLevel::V4.project_note(note.clone()),
                Some(note.clone())
            );
            assert_eq!(
                FailureNoteLevel::V4.project_error(code),
                code,
                "{code:?} passes at V4"
            );
            // The approval category still gates at v2, not at v4.
            assert_eq!(
                FailureNoteLevel::V3.project_error(ErrorCode::ApprovalNotReceived),
                ErrorCode::ApprovalNotReceived
            );
        }
    }
    #[test]
    fn vpn_path_conflict_serializes_as_the_closed_key() {
        assert_eq!(
            serde_json::to_value(ErrorCode::VpnPathConflict).unwrap(),
            serde_json::json!("vpn_path_conflict")
        );
        assert_eq!(
            serde_json::from_value::<ErrorCode>(serde_json::json!("vpn_path_conflict")).unwrap(),
            ErrorCode::VpnPathConflict
        );
        let note = FailureNote {
            code: ErrorCode::VpnPathConflict,
            step: Step::Routes,
            conflict: None,
        };
        assert_eq!(
            serde_json::to_value(&note).unwrap(),
            serde_json::json!({"code": "vpn_path_conflict", "step": "routes"})
        );
    }
    #[cfg(unix)]
    #[test]
    fn vpn_path_conflict_degrades_below_v4_and_passes_at_v4() {
        let note = FailureNote {
            code: ErrorCode::VpnPathConflict,
            step: Step::Routes,
            conflict: None,
        };
        assert_eq!(FailureNoteLevel::None.project_note(note.clone()), None);
        for level in [
            FailureNoteLevel::V1,
            FailureNoteLevel::V2,
            FailureNoteLevel::V3,
        ] {
            assert_eq!(
                level.project_note(note.clone()),
                Some(FailureNote {
                    code: ErrorCode::BackendFailure,
                    step: Step::Routes,
                    conflict: None,
                }),
                "must degrade at {level:?}"
            );
            assert_eq!(
                level.project_error(ErrorCode::VpnPathConflict),
                ErrorCode::BackendFailure
            );
        }
        assert_eq!(FailureNoteLevel::V4.project_note(note.clone()), Some(note));
        assert_eq!(
            FailureNoteLevel::V4.project_error(ErrorCode::VpnPathConflict),
            ErrorCode::VpnPathConflict
        );
    }
    #[test]
    fn fortinet_login_interrupted_serializes_as_the_closed_key() {
        let code = ErrorCode::FortinetLoginInterrupted;
        assert_eq!(
            serde_json::to_value(code).unwrap(),
            serde_json::json!("fortinet_login_interrupted")
        );
        assert_eq!(
            serde_json::from_value::<ErrorCode>(serde_json::json!("fortinet_login_interrupted"))
                .unwrap(),
            code
        );
        let note = FailureNote {
            code,
            step: Step::Tunnel,
            conflict: None,
        };
        assert_eq!(
            serde_json::to_value(&note).unwrap(),
            serde_json::json!({"code": "fortinet_login_interrupted", "step": "tunnel"})
        );
    }
    #[cfg(unix)]
    #[test]
    fn fortinet_login_interrupted_projects_like_a_v4_only_code() {
        let note = FailureNote {
            code: ErrorCode::FortinetLoginInterrupted,
            step: Step::Tunnel,
            conflict: None,
        };
        assert_eq!(FailureNoteLevel::None.project_note(note.clone()), None);
        for level in [
            FailureNoteLevel::V1,
            FailureNoteLevel::V2,
            FailureNoteLevel::V3,
        ] {
            assert_eq!(
                level.project_note(note.clone()),
                Some(FailureNote {
                    code: ErrorCode::BackendFailure,
                    step: Step::Tunnel,
                    conflict: None,
                }),
                "must degrade at {level:?}"
            );
            assert_eq!(
                level.project_error(ErrorCode::FortinetLoginInterrupted),
                ErrorCode::BackendFailure,
                "must degrade at {level:?}"
            );
        }
        assert_eq!(
            FailureNoteLevel::V4.project_note(note.clone()),
            Some(note.clone())
        );
        assert_eq!(
            FailureNoteLevel::V4.project_error(ErrorCode::FortinetLoginInterrupted),
            ErrorCode::FortinetLoginInterrupted,
            "passes at V4"
        );
    }
    #[cfg(unix)]
    #[test]
    fn conflict_survives_v3_and_is_stripped_below_it() {
        let conflict = AddressConflict {
            address: "192.0.2.2".to_owned(),
            interface: "en0".to_owned(),
        };
        let note = FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(conflict.clone()),
        };
        assert_eq!(
            FailureNoteLevel::V3.project_note(note.clone()),
            Some(note.clone())
        );
        for level in [FailureNoteLevel::V1, FailureNoteLevel::V2] {
            let projected = level.project_note(note.clone()).expect("a note at V1/V2");
            assert_eq!(projected.conflict, None, "conflict leaks at {level:?}");
            assert_eq!(projected.code, ErrorCode::BackendFailure);
            assert_eq!(projected.step, Step::Tunnel);
        }
        assert_eq!(FailureNoteLevel::None.project_note(note), None);
    }
    #[test]
    fn conflict_round_trips_and_refuses_unknown_fields() {
        let note = FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Tunnel,
            conflict: Some(AddressConflict {
                address: "2001:db8::10".to_owned(),
                interface: "utun6".to_owned(),
            }),
        };
        let wire = serde_json::to_value(&note).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "code": "backend_failure",
                "step": "tunnel",
                "conflict": {"address": "2001:db8::10", "interface": "utun6"}
            })
        );
        assert_eq!(serde_json::from_value::<FailureNote>(wire).unwrap(), note);
        // A plain note never carries the key, so an exact-JSON assertion on
        // notes without a conflict keeps passing.
        let plain = FailureNote {
            code: ErrorCode::BackendFailure,
            step: Step::Routes,
            conflict: None,
        };
        assert_eq!(
            serde_json::to_value(plain).unwrap(),
            serde_json::json!({"code":"backend_failure","step":"routes"})
        );
        // The conflict schema is as closed as its neighbours.
        let hostile = serde_json::json!({
            "address": "192.0.2.2",
            "interface": "en0",
            "profile": "reconstructed"
        });
        assert!(serde_json::from_value::<AddressConflict>(hostile).is_err());
        let hostile_note = serde_json::json!({
            "code": "backend_failure",
            "step": "tunnel",
            "conflict": {"address": "192.0.2.2", "interface": "en0", "routes": []}
        });
        assert!(serde_json::from_value::<FailureNote>(hostile_note).is_err());
    }
    #[test]
    fn checked_conflict_accepts_only_kernel_shaped_interface_names() {
        let address = "192.0.2.2".parse().unwrap();
        for name in ["utun6", "en0", "ppp0", "awdl0", "a".repeat(15).as_str()] {
            let conflict = AddressConflict::checked(address, name)
                .unwrap_or_else(|| panic!("{name:?} is a kernel shape"));
            assert_eq!(conflict.address, "192.0.2.2");
            assert_eq!(conflict.interface, name);
        }
        for name in [
            "",
            "utun6utun6utun66", // 16 bytes
            "utun 6",           // space
            "utun/6",           // slash
            "utuné",            // non-ASCII
            "utun\u{0}6",       // NUL
            "UTUN~6",           // outside the allowed set
        ] {
            assert_eq!(
                AddressConflict::checked(address, name),
                None,
                "{name:?} is not a kernel shape"
            );
        }
        // The address is the IpAddr display form, both families.
        let v6 = "2001:db8::10".parse().unwrap();
        assert_eq!(
            AddressConflict::checked(v6, "utun6").unwrap().address,
            "2001:db8::10"
        );
    }
    #[test]
    fn hostile_failure_note_frames_are_refused() {
        let changed = |failure: &str| {
            format!(
                "{{\"type\":\"changed\",\"profile_id\":\"one\",\"generation\":1,\"state\":\"dropped\",\"failures\":0,\"failure\":{failure}}}\n"
            )
        };
        // The closed key itself is accepted at the current version.
        assert!(
            read_message(
                &mut changed("{\"code\":\"approval_not_received\",\"step\":\"tunnel\"}").as_bytes()
            )
            .is_ok()
        );
        for hostile in [
            // Unknown code: the closed enum refuses it, never filters it.
            changed("{\"code\":\"approval_pending_forever\",\"step\":\"tunnel\"}"),
            // Invalid step (the note's level-like discriminator).
            changed("{\"code\":\"approval_not_received\",\"step\":\"tunnel_forever\"}"),
            // A free-text field on the closed note object.
            changed(
                "{\"code\":\"approval_not_received\",\"step\":\"tunnel\",\"comment\":\"see logs\"}",
            ),
            // The code as a non-string shape.
            changed("{\"code\":7,\"step\":\"tunnel\"}"),
        ] {
            assert_eq!(
                read_message(&mut hostile.as_bytes()).err(),
                Some(ProtocolError::InvalidRequest),
                "hostile frame must be refused: {hostile}"
            );
        }
        // Text beyond the frame ceiling is refused before parsing.
        let oversized = format!(
            "{{\"type\":\"changed\",\"profile_id\":\"{}\",\"generation\":1,\"state\":\"dropped\",\"failures\":0}}\n",
            "a".repeat(MAX_MESSAGE_BYTES)
        );
        assert_eq!(
            read_message(&mut oversized.as_bytes()).err(),
            Some(ProtocolError::TooLarge)
        );
        // A known-shape snapshot carrying the note but an overlong version
        // string is refused like every other overlong identity text.
        let long_version = format!(
            "{{\"type\":\"snapshot\",\"id\":\"x\",\"protocol_version\":{VERSION},\"version\":\"{}\",\"profiles\":[],\"connections\":[]}}\n",
            "v".repeat(65)
        );
        assert_eq!(
            read_message(&mut long_version.as_bytes()).err(),
            Some(ProtocolError::InvalidRequest)
        );
    }
    #[test]
    fn previous_session_finishing_requires_a_compatible_protocol_version() {
        let frame = format!(
            "{{\"type\":\"previous_session_finishing\",\"protocol_version\":{VERSION},\"version\":\"0.1.0\"}}\n"
        );
        assert!(read_message(&mut frame.as_bytes()).is_ok());
        let wrong = frame.replace(
            &format!("\"protocol_version\":{VERSION}"),
            "\"protocol_version\":999",
        );
        assert!(read_message(&mut wrong.as_bytes()).is_err());
    }
    #[test]
    fn snapshot_build_accepts_legacy_and_valid_hash_but_rejects_malformed_identity() {
        for (field, expected) in [
            (String::new(), true),
            (format!(",\"build\":\"{}\"", "a".repeat(64)), true),
            (format!(",\"build\":\"{}\"", "G".repeat(64)), false),
            (String::from(",\"build\":\"short\""), false),
        ] {
            let body = format!(
                "{{\"type\":\"snapshot\",\"id\":\"x\",\"protocol_version\":{VERSION},\"version\":\"0.1.0\",\"profiles\":[],\"connections\":[]{field}}}\n"
            );
            assert_eq!(
                read_message(&mut body.as_bytes()).is_ok(),
                expected,
                "field {field}"
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn diagnostics_request_never_accepts_a_path_or_uid_override() {
        assert!(parse_request(br#"{"id":"x","command":{"type":"diagnostics"}}"#).is_ok());
        for body in [
            r#"{"id":"x","command":{"type":"diagnostics","path":"/tmp/log"}}"#,
            r#"{"id":"x","command":{"type":"diagnostics","uid":501}}"#,
            r#"{"id":"x","command":{"type":"diagnostics","profile":"another"}}"#,
            r#"{"id":"x","uid":501,"command":{"type":"diagnostics"}}"#,
        ] {
            assert!(parse_request(body.as_bytes()).is_err(), "{body}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn diagnostics_reply_rejects_wrong_order_duplicate_oversize_and_partial_items() {
        let names = [
            "openfortivpn.log",
            "openfortivpn.previous.log",
            "charon.log",
            "charon.previous.log",
            "openvpn.log",
            "openvpn.previous.log",
            "helper.log",
            "helper.previous.log",
        ];
        let logs: Vec<_> = names
            .iter()
            .map(|name| super::super::diagnostics::Log {
                name: (*name).into(),
                status: super::super::diagnostics::Status::Present,
                modified: Some(1),
                lines: 1,
                text: "safe\n".into(),
            })
            .collect();
        fn roundtrip(
            logs: Vec<super::super::diagnostics::Log>,
        ) -> Result<Option<Message>, ProtocolError> {
            let message = Message::Diagnostics {
                id: "diag-1".into(),
                status: DiagnosticsStatus::Ready,
                logs,
            };
            let mut bytes = vec![];
            write_message(&mut bytes, &message).unwrap();
            read_message(&mut &bytes[..])
        }
        assert!(roundtrip(logs.clone()).is_ok());
        for count in [4, 6, 7] {
            assert!(
                roundtrip(logs[..count].to_vec()).is_err(),
                "{count} entries must be refused"
            );
        }
        let mut nine = logs.clone();
        nine.push(logs[logs.len() - 1].clone());
        assert!(roundtrip(nine).is_err(), "9 entries must be refused");
        let mut wrong_order = logs.clone();
        wrong_order.swap(0, 2);
        assert!(roundtrip(wrong_order).is_err());
        let mut duplicate = logs.clone();
        duplicate[1].name = duplicate[0].name.clone();
        assert!(roundtrip(duplicate).is_err());
        let mut oversize = logs.clone();
        oversize[0].text = "x".repeat(super::super::diagnostics::MAX_LOG_BYTES as usize + 1);
        oversize[0].lines = 1;
        assert!(roundtrip(oversize).is_err());
        // Boundary derived from the source constants: exactly the
        // collector's per-log maxima must still be accepted, so raising
        // those constants moves the validator with them.
        let mut at_bytes_max = logs.clone();
        at_bytes_max[0].text = "x".repeat(super::super::diagnostics::MAX_LOG_BYTES as usize);
        at_bytes_max[0].lines = 1;
        assert!(roundtrip(at_bytes_max).is_ok());
        let mut at_lines_max = logs.clone();
        at_lines_max[0].text = "a\n".repeat(super::super::diagnostics::MAX_LOG_LINES);
        at_lines_max[0].lines = super::super::diagnostics::MAX_LOG_LINES;
        assert!(roundtrip(at_lines_max).is_ok());
        let mut over_lines_max = logs.clone();
        over_lines_max[0].text = "a\n".repeat(super::super::diagnostics::MAX_LOG_LINES + 1);
        over_lines_max[0].lines = super::super::diagnostics::MAX_LOG_LINES + 1;
        assert!(roundtrip(over_lines_max).is_err());
        let mut missing = logs;
        missing[0].status = super::super::diagnostics::Status::Missing;
        assert!(roundtrip(missing).is_err());
    }
    #[test]
    fn cleanup_status_round_trips_and_refuses_cleaning_on_active_states() {
        for state in [
            ConnectionState::GatewayTimeout,
            ConnectionState::CredentialsRejected,
            ConnectionState::Dropped,
            ConnectionState::MissingProgram,
        ] {
            for cleaning in [true, false] {
                let message = Message::Changed {
                    profile_id: "fixture".into(),
                    generation: 1,
                    state,
                    failures: 0,
                    cleaning,
                    failure: None,
                    test: None,
                };
                let mut bytes = vec![];
                write_message(&mut bytes, &message).unwrap();
                assert!(
                    matches!(read_message(&mut &bytes[..]).unwrap(), Some(Message::Changed { state: actual, cleaning: c, .. }) if actual == state && c == cleaning)
                );
            }
        }
        for state in [
            ConnectionState::Off,
            ConnectionState::Connected,
            ConnectionState::Disconnecting,
            ConnectionState::Connecting,
            ConnectionState::Unresponsive,
        ] {
            assert!(!coherent_progress(
                state,
                if state == ConnectionState::Unresponsive {
                    1
                } else {
                    0
                },
                true,
                false
            ));
        }
        let status: TunnelStatus =
            serde_json::from_str(r#"{"id":"fixture","generation":1,"state":"off","failures":0}"#)
                .unwrap();
        assert!(!status.cleaning);
    }

    #[test]
    fn a_test_result_serializes_only_when_present() {
        for (test, expected) in [
            (Some(TestResult::Passed), "\"test\":\"passed\""),
            (Some(TestResult::NoResponse), "\"test\":\"no_response\""),
        ] {
            let message = Message::Changed {
                profile_id: "fixture".into(),
                generation: 1,
                state: ConnectionState::Connected,
                failures: 0,
                cleaning: false,
                failure: None,
                test,
            };
            let mut bytes = vec![];
            write_message(&mut bytes, &message).unwrap();
            let frame = String::from_utf8(bytes).unwrap();
            assert!(frame.contains(expected), "{frame}");
            let Some(Message::Changed { test: read, .. }) =
                read_message(&mut &frame.as_bytes()[..]).unwrap()
            else {
                panic!("changed expected");
            };
            assert_eq!(read, test);
        }
        let message = Message::Changed {
            profile_id: "fixture".into(),
            generation: 1,
            state: ConnectionState::Connected,
            failures: 0,
            cleaning: false,
            failure: None,
            test: None,
        };
        let mut bytes = vec![];
        write_message(&mut bytes, &message).unwrap();
        assert!(
            !String::from_utf8(bytes).unwrap().contains("\"test\""),
            "without a result the key is absent"
        );
    }
}

#[cfg(all(test, unix))]
mod sign_protocol_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use serde_json::{Value, json};

    fn encoded(bytes: &[u8]) -> String {
        B64.encode(bytes)
    }

    /// SHA-512 DigestInfo: the largest input `Padding::accepts` allows for PKCS#1.
    fn digest_info_sha512() -> Vec<u8> {
        let mut data = vec![
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ];
        data.extend(std::iter::repeat_n(7, 64));
        assert_eq!(data.len(), 83);
        data
    }

    fn sign_frame_fields(profile: &str, generation: u64, op: Value) -> String {
        json!({
            "type": "sign_request",
            "id": 7,
            "profile": profile,
            "generation": generation,
            "epoch": 9,
            "op": op
        })
        .to_string()
    }

    fn sign_frame(op: Value) -> String {
        sign_frame_fields("one", 1, op)
    }

    fn reply_frame_fields(profile: &str, generation: u64, result: Value) -> String {
        json!({
            "id": "req-1",
            "command": {
                "type": "sign_reply",
                "id": 7,
                "profile": profile,
                "generation": generation,
                "epoch": 9,
                "result": result
            }
        })
        .to_string()
    }

    fn reply_frame(result: Value) -> String {
        reply_frame_fields("one", 1, result)
    }

    fn pkcs1_op(data: &str) -> Value {
        json!({ "op": "sign", "padding": "pkcs1", "data": data })
    }

    fn read_sign(frame: &str) -> Result<Option<Message>, ProtocolError> {
        let mut framed = frame.to_owned();
        framed.push('\n');
        read_message(&mut framed.as_bytes())
    }

    fn parse_reply(frame: &str) -> Result<Request, ProtocolError> {
        parse_request(frame.as_bytes())
    }

    fn with_field(mut value: Value, key: &str, extra: Value) -> Value {
        value.as_object_mut().unwrap().insert(key.into(), extra);
        value
    }

    fn invalid_request<T>(result: Result<T, ProtocolError>) {
        assert!(matches!(result, Err(ProtocolError::InvalidRequest)));
    }

    #[test]
    fn operation_forms_round_trip_with_exact_json() {
        let digest = digest_info_sha512();
        let digest_b64 = encoded(&digest);
        let pss_data = [0x11u8; 48];
        let pss_b64 = encoded(&pss_data);
        let cases = [
            (
                SignOperation::Certificate(CertificateOperation {
                    op: CertificateOperationName::Certificate,
                }),
                json!({ "op": "certificate" }),
            ),
            (
                SignOperation::Sign(SignFields::Pkcs1(Pkcs1Operation {
                    op: SignOperationName::Sign,
                    padding: Pkcs1PaddingName::Pkcs1,
                    data: WireBase64(digest_b64.clone()),
                })),
                json!({ "op": "sign", "padding": "pkcs1", "data": digest_b64 }),
            ),
            (
                SignOperation::Sign(SignFields::Pss(PssOperation {
                    op: SignOperationName::Sign,
                    padding: PssPaddingName::Pss,
                    hash: PssHashName::Sha384,
                    data: WireBase64(pss_b64.clone()),
                })),
                json!({
                    "op": "sign",
                    "padding": "pss",
                    "hash": "sha384",
                    "data": pss_b64
                }),
            ),
        ];
        for (op, expected_op) in cases {
            let message = Message::SignRequest {
                id: 7,
                profile: "one".into(),
                generation: 1,
                epoch: 9,
                op,
            };
            let expected = json!({
                "type": "sign_request",
                "id": 7,
                "profile": "one",
                "generation": 1,
                "epoch": 9,
                "op": expected_op
            });
            assert_eq!(serde_json::to_value(&message).unwrap(), expected);
            let mut bytes = Vec::new();
            write_message(&mut bytes, &message).unwrap();
            let parsed = read_message(&mut &bytes[..]).unwrap().unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), expected);
        }
    }

    #[test]
    fn result_forms_round_trip_with_exact_json() {
        let signature = encoded(&[0x22u8; 64]);
        let cases = [
            (
                SignReplyResult::Certificate(CertificateReply {
                    certificate: WireBase64("MAA=".into()),
                }),
                json!({ "certificate": "MAA=" }),
            ),
            (
                SignReplyResult::Signature(SignatureReply {
                    signature: WireBase64(signature.clone()),
                }),
                json!({ "signature": signature }),
            ),
            (
                SignReplyResult::Error(ErrorReply {
                    error: SignReplyError::Canceled,
                }),
                json!({ "error": "canceled" }),
            ),
            (
                SignReplyResult::Error(ErrorReply {
                    error: SignReplyError::Unsupported,
                }),
                json!({ "error": "unsupported" }),
            ),
            (
                SignReplyResult::Error(ErrorReply {
                    error: SignReplyError::PinRequired,
                }),
                json!({ "error": "pin_required" }),
            ),
            (
                SignReplyResult::Error(ErrorReply {
                    error: SignReplyError::Unavailable,
                }),
                json!({ "error": "unavailable" }),
            ),
        ];
        for (result, expected_result) in cases {
            let request = Request {
                id: "req-1".into(),
                command: Command::SignReply {
                    id: 7,
                    profile: "one".into(),
                    generation: 1,
                    epoch: 9,
                    result,
                },
            };
            let expected = json!({
                "id": "req-1",
                "command": {
                    "type": "sign_reply",
                    "id": 7,
                    "profile": "one",
                    "generation": 1,
                    "epoch": 9,
                    "result": expected_result
                }
            });
            assert_eq!(serde_json::to_value(&request).unwrap(), expected);
            let mut bytes = Vec::new();
            write_request(&mut bytes, &request).unwrap();
            let parsed = parse_request(&bytes).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), expected);
        }
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        let digest = encoded(&digest_info_sha512());
        let operations = [
            json!({ "op": "certificate" }),
            pkcs1_op(&digest),
            json!({
                "op": "sign",
                "padding": "pss",
                "hash": "sha256",
                "data": encoded(&[0u8; 32])
            }),
        ];
        for op in operations {
            assert!(read_sign(&sign_frame(op.clone())).is_ok());
            invalid_request(read_sign(&sign_frame(with_field(op, "extra", json!(1)))));
        }
        let mut message: Value =
            serde_json::from_str(&sign_frame(json!({"op":"certificate"}))).unwrap();
        message
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(1));
        invalid_request(read_sign(&message.to_string()));

        let results = [
            json!({ "certificate": "MAA=" }),
            json!({ "signature": "MAA=" }),
            json!({ "error": "canceled" }),
        ];
        for result in results {
            assert!(parse_reply(&reply_frame(result.clone())).is_ok());
            invalid_request(parse_reply(&reply_frame(with_field(
                result,
                "extra",
                json!(1),
            ))));
        }
        let mut request: Value =
            serde_json::from_str(&reply_frame(json!({"error":"canceled"}))).unwrap();
        request
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(1));
        invalid_request(parse_request(request.to_string().as_bytes()));
        request.as_object_mut().unwrap().remove("extra");
        request["command"]
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(1));
        invalid_request(parse_request(request.to_string().as_bytes()));
    }

    #[test]
    fn pkcs1_hash_pss_sha1_and_crossed_tags_are_rejected() {
        invalid_request(read_sign(&sign_frame(json!({
            "op": "sign",
            "padding": "pkcs1",
            "hash": "sha256",
            "data": encoded(&digest_info_sha512())
        }))));
        invalid_request(read_sign(&sign_frame(json!({
            "op": "sign",
            "padding": "pss",
            "hash": "sha1",
            "data": encoded(&[0u8; 20])
        }))));
        for op in [
            json!({ "op": "sign" }),
            json!({
                "op": "certificate",
                "padding": "pkcs1",
                "data": encoded(&digest_info_sha512())
            }),
            json!({ "op": "certificate", "hash": "sha256" }),
            json!({
                "op": "sign",
                "padding": "pss",
                "hash": "sha512",
                "data": "MAA="
            }),
        ] {
            invalid_request(read_sign(&sign_frame(op)));
        }
        assert!(
            read_sign(&sign_frame(json!({
                "op": "sign",
                "padding": "pss",
                "hash": "sha256",
                "data": encoded(&[0u8; 32])
            })))
            .is_ok()
        );
    }

    #[test]
    fn encoded_length_limits_accept_exactly_and_reject_over_limit_and_empty() {
        let cert = vec![0x30u8; 16 * 1024];
        let cert_b64 = encoded(&cert);
        assert_eq!(cert_b64.len(), SIGN_CERT_MAX_B64);
        assert!(parse_reply(&reply_frame(json!({ "certificate": cert_b64.clone() }))).is_ok());
        invalid_request(parse_reply(&reply_frame(json!({
            "certificate": format!("{cert_b64}A")
        }))));
        let over_cert = encoded(&vec![0x30u8; 16 * 1024 + 3]);
        assert_eq!(over_cert.len(), 21_852);
        invalid_request(parse_reply(&reply_frame(
            json!({ "certificate": over_cert }),
        )));

        let signature = vec![0x55u8; 512];
        let signature_b64 = encoded(&signature);
        assert_eq!(signature_b64.len(), SIGN_SIGNATURE_MAX_B64);
        assert!(parse_reply(&reply_frame(json!({ "signature": signature_b64.clone() }))).is_ok());
        invalid_request(parse_reply(&reply_frame(json!({
            "signature": format!("{signature_b64}A")
        }))));
        let over_signature = encoded(&vec![0x55u8; 514]);
        assert_eq!(over_signature.len(), 688);
        invalid_request(parse_reply(&reply_frame(
            json!({ "signature": over_signature }),
        )));

        let data_b64 = encoded(&digest_info_sha512());
        assert_eq!(data_b64.len(), SIGN_DATA_MAX_B64);
        assert!(read_sign(&sign_frame(pkcs1_op(&data_b64))).is_ok());
        invalid_request(read_sign(&sign_frame(pkcs1_op(&format!("{data_b64}A")))));
        let over_data = encoded(&[0x30u8; 85]);
        assert_eq!(over_data.len(), 116);
        invalid_request(read_sign(&sign_frame(pkcs1_op(&over_data))));

        invalid_request(parse_reply(&reply_frame(json!({ "certificate": "" }))));
        invalid_request(parse_reply(&reply_frame(json!({ "signature": "" }))));
        invalid_request(read_sign(&sign_frame(pkcs1_op(""))));
    }

    #[test]
    fn non_strict_base64_is_rejected_in_certificate_signature_and_data() {
        for bad in ["MA A=", "MAA=\n", "MAA", "MAA==", "AB=="] {
            invalid_request(parse_reply(&reply_frame(json!({ "certificate": bad }))));
            invalid_request(parse_reply(&reply_frame(json!({ "signature": bad }))));
            invalid_request(read_sign(&sign_frame(pkcs1_op(bad))));
        }
        assert!(parse_reply(&reply_frame(json!({ "certificate": "MAA=" }))).is_ok());
        assert!(parse_reply(&reply_frame(json!({ "signature": "MAA=" }))).is_ok());
        assert!(read_sign(&sign_frame(pkcs1_op(&encoded(&digest_info_sha512())))).is_ok());
    }

    #[test]
    fn data_must_satisfy_padding_accepts() {
        let digest = digest_info_sha512();
        assert!(read_sign(&sign_frame(pkcs1_op(&encoded(&digest)))).is_ok());
        let mut wrong_prefix = digest.clone();
        wrong_prefix[0] = 0x31;
        invalid_request(read_sign(&sign_frame(pkcs1_op(&encoded(&wrong_prefix)))));
        invalid_request(read_sign(&sign_frame(pkcs1_op(&encoded(&digest[..82])))));
        assert!(
            read_sign(&sign_frame(json!({
                "op": "sign",
                "padding": "pss",
                "hash": "sha256",
                "data": encoded(&[0x33u8; 32])
            })))
            .is_ok()
        );
        for len in [31usize, 33] {
            invalid_request(read_sign(&sign_frame(json!({
                "op": "sign",
                "padding": "pss",
                "hash": "sha256",
                "data": encoded(&vec![0x33u8; len])
            }))));
        }
    }

    #[test]
    fn sign_fields_accept_only_json_objects() {
        let pss_data = encoded(&[0x33u8; 32]);
        assert!(read_sign(&sign_frame(json!({ "op": "certificate" }))).is_ok());
        assert!(
            read_sign(&sign_frame(json!({
                "op": "sign", "padding": "pss", "hash": "sha256", "data": pss_data
            })))
            .is_ok()
        );
        for op in [
            json!(["certificate"]),
            json!(["sign", "pss", "sha256", pss_data]),
            json!(null),
            json!("certificate"),
        ] {
            invalid_request(read_sign(&sign_frame(op)));
        }
        assert!(parse_reply(&reply_frame(json!({ "error": "canceled" }))).is_ok());
        assert!(parse_reply(&reply_frame(json!({ "certificate": "MAA=" }))).is_ok());
        for result in [json!(["canceled"]), json!(["MAA="]), json!(null), json!(1)] {
            invalid_request(parse_reply(&reply_frame(result)));
        }
    }

    #[test]
    fn a_repeated_key_inside_op_or_result_is_refused() {
        // json! cannot repeat a key, so the frames are written by hand. Each
        // pair differs only in the repetition, which proves the frame itself
        // is otherwise valid.
        let pss = encoded(&[0x33u8; 32]);
        let other = encoded(&[0x44u8; 32]);
        let op = |inner: &str| {
            format!(
                r#"{{"type":"sign_request","id":7,"profile":"one","generation":1,"epoch":9,"op":{{{inner}}}}}"#
            )
        };
        let single = format!(r#""op":"sign","padding":"pss","hash":"sha256","data":"{pss}""#);
        assert!(read_sign(&op(&single)).is_ok());
        for repeated in [
            format!(r#"{single},"data":"{other}""#),
            format!(r#"{single},"hash":"sha256""#),
            format!(r#"{single},"padding":"pss""#),
            r#""op":"certificate","op":"certificate""#.to_string(),
        ] {
            invalid_request(read_sign(&op(&repeated)));
        }
        let result = |inner: &str| {
            format!(
                r#"{{"id":"req-1","command":{{"type":"sign_reply","id":7,"profile":"one","generation":1,"epoch":9,"result":{{{inner}}}}}}}"#
            )
        };
        assert!(parse_reply(&result(r#""error":"canceled""#)).is_ok());
        assert!(parse_reply(&result(r#""certificate":"MAA=""#)).is_ok());
        for repeated in [
            r#""error":"canceled","error":"unavailable""#,
            r#""certificate":"MAA=","certificate":"MAA=""#,
            r#""signature":"MAA=","signature":"MAA=""#,
        ] {
            invalid_request(parse_reply(&result(repeated)));
        }
    }

    #[test]
    fn pss_hash_names_map_to_their_exact_digest_lengths() {
        for (hash, len) in [("sha256", 32usize), ("sha384", 48), ("sha512", 64)] {
            let data = encoded(&vec![0x33u8; len]);
            assert!(
                read_sign(&sign_frame(json!({
                    "op": "sign", "padding": "pss", "hash": hash, "data": data
                })))
                .is_ok(),
                "{hash}/{len} must be accepted"
            );
            for (other, wrong_len) in [("sha256", 32usize), ("sha384", 48), ("sha512", 64)] {
                if other == hash {
                    continue;
                }
                invalid_request(read_sign(&sign_frame(json!({
                    "op": "sign", "padding": "pss", "hash": hash,
                    "data": encoded(&vec![0x33u8; wrong_len])
                }))));
            }
        }
    }

    #[test]
    fn sign_messages_require_valid_profile_and_nonzero_generation() {
        let op = pkcs1_op(&encoded(&digest_info_sha512()));
        for profile in ["", "bad id", "../etc"] {
            invalid_request(read_sign(&sign_frame_fields(profile, 1, op.clone())));
            invalid_request(parse_reply(&reply_frame_fields(
                profile,
                1,
                json!({ "error": "canceled" }),
            )));
        }
        invalid_request(read_sign(&sign_frame_fields("one", 0, op.clone())));
        invalid_request(parse_reply(&reply_frame_fields(
            "one",
            0,
            json!({ "error": "canceled" }),
        )));
        assert!(read_sign(&sign_frame(op)).is_ok());
        assert!(parse_reply(&reply_frame(json!({ "error": "canceled" }))).is_ok());
    }

    #[test]
    fn debug_never_shows_certificate_signature_or_sign_data() {
        let personal = b"subject=123.456.789-00";
        let personal_b64 = encoded(personal);
        let digest = digest_info_sha512();
        let data_b64 = encoded(&digest);
        let request = Message::SignRequest {
            id: 7,
            profile: "one".into(),
            generation: 1,
            epoch: 9,
            op: SignOperation::Sign(SignFields::Pkcs1(Pkcs1Operation {
                op: SignOperationName::Sign,
                padding: Pkcs1PaddingName::Pkcs1,
                data: WireBase64(data_b64.clone()),
            })),
        };
        let reply = Request {
            id: "req-1".into(),
            command: Command::SignReply {
                id: 7,
                profile: "one".into(),
                generation: 1,
                epoch: 9,
                result: SignReplyResult::Certificate(CertificateReply {
                    certificate: WireBase64(personal_b64.clone()),
                }),
            },
        };
        let request_debug = format!("{request:?}");
        let reply_debug = format!("{reply:?}");
        assert!(!request_debug.contains(&data_b64));
        assert!(!request_debug.contains(&format!("{digest:?}")));
        assert!(!reply_debug.contains(&personal_b64));
        assert!(!reply_debug.contains(&format!("{personal:?}")));
        assert!(request_debug.contains("WireBase64("));
        assert!(reply_debug.contains("WireBase64("));
    }

    #[test]
    fn largest_valid_sign_reply_is_below_64_kib() {
        let der = vec![0x30u8; 16 * 1024];
        let request = Request {
            id: "req-1".into(),
            command: Command::SignReply {
                id: 7,
                profile: "one".into(),
                generation: 1,
                epoch: 9,
                result: SignReplyResult::Certificate(CertificateReply {
                    certificate: WireBase64(encoded(&der)),
                }),
            },
        };
        let mut bytes = Vec::new();
        write_request(&mut bytes, &request).unwrap();
        assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());
        assert!(parse_request(&bytes).is_ok());
    }
}
