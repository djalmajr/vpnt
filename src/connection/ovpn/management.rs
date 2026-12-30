//! The subset of the OpenVPN management protocol the OVPN driver speaks.
//! Lines from openvpn are untrusted: they are parsed into typed events with a
//! hard length bound. An event keeps only the values the driver needs, and
//! its `Debug` never shows an environment value or the data to sign.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fmt,
    io::{self, BufRead, Read},
    net::Ipv4Addr,
};

/// Longest line accepted from openvpn. A PK_SIGN payload is a few hundred
/// bytes; anything near this bound is not a message the driver understands.
pub const MAX_LINE: usize = 16 * 1024;

pub const VERSION: &str = "version 3\n";
pub const STATE_ON: &str = "state on\n";
pub const HOLD_RELEASE: &str = "hold release\n";
pub const TERMINATE: &str = "signal SIGTERM\n";
/// Restarts the negotiation in place, with a fresh session id, when a
/// reconnect has made no progress: the server discards packets that arrive
/// from a new source address after the egress route changes.
pub const SIGNAL_USR1: &str = "signal SIGUSR1\n";

#[derive(Clone, Eq, PartialEq)]
pub enum Event {
    Up,
    Down,
    Env {
        key: String,
        value: String,
    },
    EnvEnd,
    MalformedEnv,
    Hold,
    State(State),
    NeedCertificate,
    Sign {
        data: Vec<u8>,
        algorithm: Option<String>,
    },
    /// A PK_SIGN whose data cannot be decoded; it still needs an answer.
    UnreadableSign,
    Fatal,
    Ignored,
    Malformed,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env { key, .. } => f
                .debug_struct("Env")
                .field("key", key)
                .field("value", &"<redacted>")
                .finish(),
            Self::State(state) => f.debug_tuple("State").field(state).finish(),
            Self::Sign { data, algorithm } => f
                .debug_struct("Sign")
                .field("data", &format_args!("<{} bytes>", data.len()))
                .field("algorithm", algorithm)
                .finish(),
            Self::Up => f.write_str("Up"),
            Self::Down => f.write_str("Down"),
            Self::EnvEnd => f.write_str("EnvEnd"),
            Self::MalformedEnv => f.write_str("MalformedEnv"),
            Self::Hold => f.write_str("Hold"),
            Self::NeedCertificate => f.write_str("NeedCertificate"),
            Self::UnreadableSign => f.write_str("UnreadableSign"),
            Self::Fatal => f.write_str("Fatal"),
            Self::Ignored => f.write_str("Ignored"),
            Self::Malformed => f.write_str("Malformed"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub phase: Phase,
    pub reason: Option<Reason>,
    pub tunnel_ipv4: Option<Ipv4Addr>,
    /// Remote server address observed on a CONNECTED notification: the
    /// management documentation lists it as the optional fifth field,
    /// present since OpenVPN 2.1. Absent, unparseable or non-IPv4 values
    /// stay None; other phases never carry it.
    pub remote_ipv4: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Connecting,
    Wait,
    Auth,
    GetConfig,
    AssignIp,
    AddRoutes,
    Connected,
    Reconnecting,
    Exiting,
    Other,
}

/// Why openvpn left or restarted a session, from the STATE description.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    AuthFailure,
    TlsError,
    PingRestart,
    /// openvpn stopped on an internal error (>FATAL).
    Fatal,
    Other,
}

/// Parses one line obtained from `read_line`, which bounds its length.
pub fn parse(line: &[u8]) -> Event {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let Ok(line) = std::str::from_utf8(line) else {
        return if line.starts_with(b">UPDOWN:ENV,") {
            Event::MalformedEnv
        } else {
            Event::Malformed
        };
    };
    let Some((kind, payload)) = line.strip_prefix('>').and_then(|rest| rest.split_once(':')) else {
        return Event::Ignored;
    };
    match kind {
        "UPDOWN" => match payload {
            "UP" => Event::Up,
            "DOWN" => Event::Down,
            "ENV,END" => Event::EnvEnd,
            _ => match payload.strip_prefix("ENV,").and_then(|s| s.split_once('=')) {
                Some((key, value)) if !key.is_empty() => Event::Env {
                    key: key.into(),
                    value: value.into(),
                },
                // Any other UPDOWN line is a broken record: inside an UP block it
                // must invalidate the block, never close it with partial pairs.
                _ => Event::MalformedEnv,
            },
        },
        "HOLD" => Event::Hold,
        "STATE" => state(payload).map_or(Event::Malformed, Event::State),
        "NEED-CERTIFICATE" => Event::NeedCertificate,
        "PK_SIGN" => sign(payload),
        "FATAL" => Event::Fatal,
        _ => Event::Ignored,
    }
}

fn state(payload: &str) -> Option<State> {
    let mut fields = payload.split(',');
    fields.next()?.parse::<u64>().ok()?;
    let phase = match fields.next()? {
        "CONNECTING" | "RESOLVE" | "TCP_CONNECT" => Phase::Connecting,
        "WAIT" => Phase::Wait,
        "AUTH" | "AUTH_PENDING" => Phase::Auth,
        "GET_CONFIG" => Phase::GetConfig,
        "ASSIGN_IP" => Phase::AssignIp,
        "ADD_ROUTES" => Phase::AddRoutes,
        "CONNECTED" => Phase::Connected,
        "RECONNECTING" => Phase::Reconnecting,
        "EXITING" => Phase::Exiting,
        _ => Phase::Other,
    };
    let description = fields.next().unwrap_or_default();
    let reason = matches!(phase, Phase::Reconnecting | Phase::Exiting).then(|| match description {
        "auth-failure" => Reason::AuthFailure,
        "tls-error" => Reason::TlsError,
        "ping-restart" => Reason::PingRestart,
        _ => Reason::Other,
    });
    let tunnel_ipv4 = fields.next().and_then(|address| address.parse().ok());
    // The fifth field of a CONNECTED notification is the optional remote
    // server address (management documentation: shown for CONNECTED,
    // present since OpenVPN 2.1). Other phases never carry it, so for
    // them the parser stops where it always did.
    let remote_ipv4 = if phase == Phase::Connected {
        fields.next().and_then(|address| address.parse().ok())
    } else {
        None
    };
    Some(State {
        phase,
        reason,
        tunnel_ipv4,
        remote_ipv4,
    })
}

fn sign(payload: &str) -> Event {
    let (data, algorithm) = match payload.split_once(',') {
        Some((data, algorithm)) => (data, Some(algorithm.to_owned())),
        None => (payload, None),
    };
    match STANDARD.decode(data) {
        Ok(data) if !data.is_empty() => Event::Sign { data, algorithm },
        _ => Event::UnreadableSign,
    }
}

/// What one read of the management socket produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadLine {
    Line,
    /// The read timeout of the socket passed. The bytes read so far stay in
    /// the caller's buffer, and the next read completes the line.
    Timeout,
    End,
}

/// Reads one line of at most MAX_LINE bytes into `line`, after what a timeout
/// left there. The caller clears `line` once it has used it. A longer line is
/// an error, so a misbehaving peer cannot grow the buffer.
pub fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<ReadLine> {
    let room = (MAX_LINE + 1).saturating_sub(line.len()) as u64;
    let read = reader.by_ref().take(room).read_until(b'\n', line);
    if line.len() > MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "management line too long",
        ));
    }
    match read {
        Ok(_) if line.is_empty() => Ok(ReadLine::End),
        // The end of the stream also ends the last line.
        Ok(_) => Ok(ReadLine::Line),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(ReadLine::Timeout)
        }
        Err(error) => Err(error),
    }
}

pub fn certificate(der: &[u8]) -> String {
    let mut command = String::from("certificate\n-----BEGIN CERTIFICATE-----\n");
    push_wrapped(&mut command, der);
    command.push_str("-----END CERTIFICATE-----\nEND\n");
    command
}

pub fn signature(signature: &[u8]) -> String {
    let mut command = String::from("pk-sig\n");
    push_wrapped(&mut command, signature);
    command.push_str("END\n");
    command
}

fn push_wrapped(command: &mut String, bytes: &[u8]) {
    let encoded = STANDARD.encode(bytes);
    for chunk in encoded.as_bytes().chunks(64) {
        // Base64 output is ASCII, so every chunk is valid UTF-8.
        command.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        command.push('\n');
    }
}

#[cfg(test)]
#[path = "management_tests.rs"]
mod tests;
