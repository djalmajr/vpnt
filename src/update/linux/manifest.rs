//! The signed manifest of a Linux package. Everything in it is untrusted:
//! the signature is checked over the exact bytes first, and only then are
//! the fields read. No network, no disk, no process.

use super::super::Version;
use ed25519_dalek::{Signature, VerifyingKey};

/// The current key and the spare, in bytes. Base64:
/// `AtLQ/RWID/T44XMzxaLtaTbU//9/yaRvhyaN9SQpayU=` and
/// `CsRi3ndNaqet3pV0UONaYYchIxxxmYzvehbdTpZ0HKo=`.
pub const KEYS: [[u8; 32]; 2] = [
    [
        0x02, 0xd2, 0xd0, 0xfd, 0x15, 0x88, 0x0f, 0xf4, 0xf8, 0xe1, 0x73, 0x33, 0xc5, 0xa2, 0xed,
        0x69, 0x36, 0xd4, 0xff, 0xff, 0x7f, 0xc9, 0xa4, 0x6f, 0x87, 0x26, 0x8d, 0xf5, 0x24, 0x29,
        0x6b, 0x25,
    ],
    [
        0x0a, 0xc4, 0x62, 0xde, 0x77, 0x4d, 0x6a, 0xa7, 0xad, 0xde, 0x95, 0x74, 0x50, 0xe3, 0x5a,
        0x61, 0x87, 0x21, 0x23, 0x1c, 0x71, 0x99, 0x8c, 0xef, 0x7a, 0x16, 0xdd, 0x4e, 0x96, 0x74,
        0x1c, 0xaa,
    ],
];

pub const MANIFEST_LIMIT: usize = 1024;
pub const SIGNATURE_SIZE: usize = 64;
pub const PACKAGE_LIMIT: u64 = 200 * 1024 * 1024;

const MAGIC: &str = "vpnt-linux-update-v1";

/// A manifest that passed the signature and the format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    file: String,
    /// The `pkgver`, with the build number.
    version: String,
    size: u64,
    sha256: [u8; 32],
}

impl Manifest {
    pub fn file(&self) -> &str {
        &self.file
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

/// Why a manifest was refused. A bad signature hides a bad format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Signature,
    Format,
}

/// Check `signature` over the exact bytes of `text` with any key in `keys`,
/// and only then read the fields. Empty or oversized text and a signature of
/// the wrong size are [`Refusal::Signature`]. A key that is not a valid
/// public key simply does not count.
pub fn open(text: &[u8], signature: &[u8], keys: &[[u8; 32]]) -> Result<Manifest, Refusal> {
    if text.is_empty() || text.len() > MANIFEST_LIMIT || signature.len() != SIGNATURE_SIZE {
        return Err(Refusal::Signature);
    }
    let mut buffer = [0; SIGNATURE_SIZE];
    buffer.copy_from_slice(signature);
    let signature = Signature::from_bytes(&buffer);
    let verified = keys.iter().any(|key| {
        VerifyingKey::from_bytes(key)
            .is_ok_and(|verifying| verifying.verify_strict(text, &signature).is_ok())
    });
    if !verified {
        return Err(Refusal::Signature);
    }
    parse(text)
}

/// Exactly seven lines, each ended by a LF, and nothing after the last one.
fn parse(text: &[u8]) -> Result<Manifest, Refusal> {
    if !text.ends_with(b"\n") || text.iter().any(|byte| *byte > 127 || *byte == b' ') {
        return Err(Refusal::Format);
    }
    let lines: Vec<&[u8]> = text[..text.len() - 1]
        .split(|byte| *byte == b'\n')
        .collect();
    if lines.len() != 7 || lines.iter().any(|line| line.contains(&b'\r')) {
        return Err(Refusal::Format);
    }
    if lines[0] != MAGIC.as_bytes() {
        return Err(Refusal::Format);
    }
    let file = field(lines[1], "file")?;
    let pkgname = field(lines[2], "pkgname")?;
    let pkgver = field(lines[3], "pkgver")?;
    let arch = field(lines[4], "arch")?;
    let size = field(lines[5], "size")?;
    let sha256 = field(lines[6], "sha256")?;
    if pkgname != b"vpnt" || arch != b"x86_64" {
        return Err(Refusal::Format);
    }
    let pkgver = std::str::from_utf8(pkgver).map_err(|_| Refusal::Format)?;
    let (version_text, revision_text) = pkgver.split_once('-').ok_or(Refusal::Format)?;
    let version = Version::parse(version_text).ok_or(Refusal::Format)?;
    let revision = decimal(revision_text, 1, 65535).ok_or(Refusal::Format)?;
    let version = format!("{version}-{revision}");
    if version != pkgver {
        return Err(Refusal::Format);
    }
    let file = std::str::from_utf8(file).map_err(|_| Refusal::Format)?;
    if file != format!("vpnt-{version}-x86_64.pkg.tar.zst") {
        return Err(Refusal::Format);
    }
    let size = std::str::from_utf8(size).map_err(|_| Refusal::Format)?;
    let size = decimal(size, 1, PACKAGE_LIMIT).ok_or(Refusal::Format)?;
    Ok(Manifest {
        file: file.to_owned(),
        version,
        size,
        sha256: digest(sha256)?,
    })
}

fn field<'a>(line: &'a [u8], name: &str) -> Result<&'a [u8], Refusal> {
    line.strip_prefix(name.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"="))
        .ok_or(Refusal::Format)
}

/// Decimal digits, no sign and no leading zero, inside `low..=high`.
fn decimal(text: &str, low: u64, high: u64) -> Option<u64> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    let value = text.parse().ok()?;
    (low..=high).contains(&value).then_some(value)
}

/// Sixty-four lowercase hex digits, nothing else.
fn digest(text: &[u8]) -> Result<[u8; 32], Refusal> {
    let mut bytes = [0; 32];
    if text.len() != 2 * bytes.len() {
        return Err(Refusal::Format);
    }
    for (byte, [high, low]) in bytes.iter_mut().zip(text.as_chunks().0) {
        *byte = nibble(*high)? * 16 + nibble(*low)?;
    }
    Ok(bytes)
}

fn nibble(byte: u8) -> Result<u8, Refusal> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Refusal::Format),
    }
}

#[cfg(test)]
mod tests;
