//! Inspection of untrusted client profiles before handing them to OpenVPN.
use std::{fmt, net::Ipv4Addr};

const MAX_PROFILE_BYTES: usize = 32 * 1024;
// OpenVPN's 256-byte option line buffer also needs the LF and trailing NUL.
const MAX_LINE_BYTES: usize = 254;
const INLINE: &[&str] = &["ca", "tls-crypt", "tls-auth", "tls-crypt-v2", "extra-certs"];

#[derive(Debug, Eq, PartialEq)]
pub enum ImportError {
    TooLarge,
    NotUtf8,
    Forbidden(String),
    Malformed,
    NoRemote,
    MissingBlock(&'static str),
}

pub struct Inspected {
    pub name: Option<String>,
    pub remotes: Vec<Remote>,
    pub normalized: String,
}

impl fmt::Debug for Inspected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inspected")
            .field("normalized_len", &self.normalized.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub proto: Option<Proto>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("profile too large"),
            Self::NotUtf8 => f.write_str("profile is not UTF-8"),
            Self::Forbidden(name) => write!(f, "forbidden directive: {name}"),
            Self::Malformed => f.write_str("malformed profile"),
            Self::NoRemote => f.write_str("no remote"),
            Self::MissingBlock(block) => write!(f, "missing inline {block} block"),
        }
    }
}

impl std::error::Error for ImportError {}

pub fn inspect(content: &[u8]) -> Result<Inspected, ImportError> {
    if content.len() > MAX_PROFILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    let input = std::str::from_utf8(content).map_err(|_| ImportError::NotUtf8)?;
    // A profile is text: besides tab and line ends, control characters (even
    // in comments) are refused. This also keeps the JSON escape of an
    // accepted profile within twice its size (only quotes and backslashes
    // grow), which the bridge and admin frame limits rely on.
    if content
        .iter()
        .any(|&byte| byte.is_ascii_control() && !matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return Err(ImportError::Malformed);
    }
    let lines = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut normalized = String::with_capacity(lines.len() + 1);
    let mut name = None;
    let mut saw_name = false;
    let mut header = true;
    let mut remotes = Vec::new();
    let mut block = None;
    let mut has_ca = false;
    let mut names_tap = false;
    let mut says_tun = false;

    for line in lines.split_terminator('\n') {
        let line = line.trim_end_matches([' ', '\t']);
        if line.len() > MAX_LINE_BYTES {
            return Err(ImportError::Malformed);
        }
        let trimmed = line.trim_start_matches([' ', '\t']);

        if let Some(open) = block {
            normalized.push_str(line);
            normalized.push('\n');
            if closing_tag(trimmed) == Some(open) {
                has_ca |= open == "ca";
                block = None;
            } else if trimmed.starts_with('<') || has_syntax_control(trimmed) {
                // Tag-like boundaries must be exact. In particular, a close
                // tag followed by more text cannot hide subsequent directives.
                return Err(ImportError::Malformed);
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            normalized.push_str(line);
            normalized.push('\n');
            if header
                && !saw_name
                && let Some(raw_name) = trimmed.strip_prefix("# Name:")
            {
                saw_name = true;
                let candidate = raw_name.trim_matches(' ');
                if !candidate.is_empty()
                    && candidate.chars().count() <= 120
                    && !candidate.chars().any(char::is_control)
                {
                    name = Some(candidate.to_owned());
                }
            }
            continue;
        }
        header = false;
        if has_syntax_control(trimmed) {
            return Err(ImportError::Malformed);
        }

        if trimmed.starts_with('<') {
            normalized.push_str(line);
            normalized.push('\n');
            let tag = trimmed
                .strip_prefix('<')
                .and_then(|tag| tag.strip_suffix('>'))
                .filter(|tag| directive_name(tag))
                .ok_or(ImportError::Malformed)?;
            if !INLINE.contains(&tag) {
                return Err(ImportError::Forbidden(forbidden_detail(tag)));
            }
            block = Some(tag);
            continue;
        }

        let (word, rest) = trimmed
            .find([' ', '\t'])
            .map_or((trimmed, ""), |offset| trimmed.split_at(offset));
        let directive = word.strip_prefix("--").unwrap_or(word);
        if !directive_name(directive) {
            return Err(ImportError::Malformed);
        }
        if !allowed(directive) {
            return Err(ImportError::Forbidden(forbidden_detail(directive)));
        }
        let args = arguments(rest)?;
        // A setenv line with a name outside the allowlist leaves the
        // normalized text instead of refusing the import: the app runs no
        // user script, so such a line would have no effect. Every other
        // directive keeps its line.
        let mut keep = true;
        match directive {
            "remote" => remotes.push(parse_remote(&args)?),
            "setenv" => keep = check_setenv(&args)?,
            "dev" => names_tap |= check_dev(&args)?,
            "dev-type" => {
                check_dev_type(&args)?;
                says_tun = true;
            }
            "remote-cert-tls" if args.as_slice() != ["server"] => {
                return Err(ImportError::Forbidden("remote-cert-tls".into()));
            }
            _ => {}
        }
        if keep {
            normalized.push_str(line);
            normalized.push('\n');
        }
    }

    if block.is_some() {
        return Err(ImportError::Malformed);
    }
    // OpenVPN takes the type from the name only without a `dev-type`.
    if names_tap && !says_tun {
        return Err(ImportError::Forbidden("dev".into()));
    }
    if remotes.is_empty() {
        return Err(ImportError::NoRemote);
    }
    if !has_ca {
        return Err(ImportError::MissingBlock("ca"));
    }
    // Normalizing can add a final newline. The limit holds for the stored text
    // too, so inspecting the normalized text again accepts it.
    if normalized.len() > MAX_PROFILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    Ok(Inspected {
        name,
        remotes,
        normalized,
    })
}

fn closing_tag(line: &str) -> Option<&str> {
    line.strip_prefix("</")?.strip_suffix('>')
}

fn has_syntax_control(line: &str) -> bool {
    line.bytes()
        .any(|byte| byte.is_ascii_control() && byte != b'\t')
}

fn directive_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// OpenVPN directives this parser refuses by name: the ones that run a program,
/// read or write a file outside the profile, or expose the tunnel management
/// channel. Every name here is one the parser or its tests already refused.
/// Adding a name means the parser (or a test of it) refuses that directive by
/// name today; the shape of the word is not the criterion.
const REFUSED: &[&str] = &[
    "up",
    "down",
    "script-security",
    "plugin",
    "pkcs11-providers",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "tls-verify",
    "management",
    "config",
    "cd",
    "chroot",
    "daemon",
    "log",
    "log-append",
    "writepid",
    "status",
    // Refused by name in the tests of this module (`profile_tests.rs`):
    // `management-client` is the management channel without a port,
    // `tls-version-max` is the counterpart of the accepted `tls-version-min`,
    // `cert` and `key` are the blocks that carry the client certificate and its
    // private key, and `<connection>` is the profile section name the tests
    // already refuse.
    "management-client",
    "tls-version-max",
    "cert",
    "key",
    "connection",
];

/// A word taken from the profile only reaches the `Forbidden` detail when it is
/// a name we know: one `allowed` accepts (asked of `allowed`, never of a copy
/// of its list), one of the `INLINE` block tags, or one of `REFUSED`. Anything
/// else becomes the fixed `forbidden` detail, so a word that is merely
/// directive-shaped but not a directive — a hex line of a static key body pasted
/// without its header, a password like `hunter2`, an unknown lowercase
/// directive — never reaches the UI or `vpnt ctl`.
fn forbidden_detail(word: &str) -> String {
    let known = REFUSED.contains(&word) || INLINE.contains(&word) || allowed(word);
    if known {
        word.to_owned()
    } else {
        "forbidden".to_owned()
    }
}

fn allowed(name: &str) -> bool {
    matches!(
        name,
        "client"
            | "tls-client"
            | "pull"
            | "dev"
            | "dev-type"
            | "proto"
            | "remote"
            | "remote-random"
            | "resolv-retry"
            | "nobind"
            | "float"
            | "connect-retry"
            | "connect-retry-max"
            | "server-poll-timeout"
            | "explicit-exit-notify"
            | "persist-key"
            | "persist-tun"
            | "ping"
            | "ping-restart"
            | "ping-exit"
            | "keepalive"
            | "hand-window"
            | "tls-timeout"
            | "tran-window"
            | "reneg-sec"
            | "remote-cert-tls"
            | "verify-x509-name"
            | "cipher"
            | "data-ciphers"
            | "data-ciphers-fallback"
            | "auth"
            | "tls-version-min"
            | "tls-cipher"
            | "tls-ciphersuites"
            | "key-direction"
            | "auth-nocache"
            | "topology"
            | "tun-mtu"
            | "mssfix"
            | "fragment"
            | "sndbuf"
            | "rcvbuf"
            | "comp-lzo"
            | "compress"
            | "allow-compression"
            | "verb"
            | "mute"
            | "mute-replay-warnings"
            | "setenv"
            | "ignore-unknown-option"
            | "push-peer-info"
    )
}

fn arguments(input: &str) -> Result<Vec<String>, ImportError> {
    let mut chars = input.chars().peekable();
    let mut args = Vec::new();
    while let Some(first) = chars.next() {
        if matches!(first, ' ' | '\t') {
            continue;
        }
        if matches!(first, '#' | ';') {
            break;
        }

        let quote = matches!(first, '\'' | '"').then_some(first);
        let mut current = if quote.is_some() {
            chars.next()
        } else {
            Some(first)
        };
        let mut arg = String::new();
        loop {
            match current {
                None if quote.is_some() => return Err(ImportError::Malformed),
                None => break,
                Some(ch) if Some(ch) == quote => {
                    if chars
                        .peek()
                        .is_some_and(|ch| !matches!(ch, ' ' | '\t' | '#' | ';'))
                    {
                        return Err(ImportError::Malformed);
                    }
                    break;
                }
                Some(' ' | '\t') if quote.is_none() => break,
                Some('\'' | '"') if quote.is_none() => return Err(ImportError::Malformed),
                Some('\\') if quote != Some('\'') => {
                    let escaped = chars
                        .next()
                        .filter(|ch| matches!(ch, '\\' | '"' | ' ' | '\t'));
                    arg.push(escaped.ok_or(ImportError::Malformed)?);
                }
                Some(ch) => arg.push(ch),
            }
            current = chars.next();
        }
        args.push(arg);
    }
    Ok(args)
}

/// Whether a `setenv` line with this name stays in the normalized text.
/// OpenVPN passes the variables to the programs it runs, so only names the
/// app itself uses, or a user variable under a fixed prefix, may stay. The
/// prefix check is case-sensitive: `uv_` is not `UV_`.
fn setenv_allowed(name: &str) -> bool {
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

/// Returns whether the line stays in the normalized text. A malformed name
/// and `setenv opt` are still refused; a well-formed name outside the
/// allowlist only drops its line.
fn check_setenv(args: &[String]) -> Result<bool, ImportError> {
    let name = args.first().ok_or(ImportError::Malformed)?;
    if name == "opt" {
        return Err(ImportError::Forbidden("setenv opt".to_owned()));
    }
    let mut bytes = name.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(ImportError::Malformed);
    }
    Ok(setenv_allowed(name))
}

/// Returns whether the name alone would select a tap device.
fn check_dev(args: &[String]) -> Result<bool, ImportError> {
    let [name] = args else {
        return Err(ImportError::Forbidden("dev".into()));
    };
    if name.is_empty()
        || name.len() > 15
        || name == "null"
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ImportError::Forbidden("dev".into()));
    }
    Ok(name.starts_with("tap"))
}

fn check_dev_type(args: &[String]) -> Result<(), ImportError> {
    if !matches!(args, [name] if name == "tun") {
        return Err(ImportError::Forbidden("dev-type".into()));
    }
    Ok(())
}

fn parse_remote(args: &[String]) -> Result<Remote, ImportError> {
    let [host, optional @ ..] = args else {
        return Err(ImportError::Malformed);
    };
    if !valid_host(host) || optional.len() > 2 {
        return Err(ImportError::Malformed);
    }
    let port = match optional.first() {
        None => 1194,
        Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or(ImportError::Malformed)?,
        Some(_) => return Err(ImportError::Malformed),
    };
    let proto = match optional.get(1).map(String::as_str) {
        None => None,
        Some("udp" | "udp4" | "udp6") => Some(Proto::Udp),
        Some("tcp" | "tcp-client" | "tcp4-client" | "tcp6-client") => Some(Proto::Tcp),
        Some(_) => return Err(ImportError::Malformed),
    };
    Ok(Remote {
        host: host.clone(),
        port,
        proto,
    })
}

fn valid_host(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && !(host.contains('.')
            && host
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.'))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
