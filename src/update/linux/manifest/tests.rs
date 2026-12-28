use super::{KEYS, MANIFEST_LIMIT, PACKAGE_LIMIT, Refusal, SIGNATURE_SIZE, open};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use std::{fs::File, io::Read};

const SHA: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A disposable key, from the system randomness. Nothing is stored.
fn fresh() -> SigningKey {
    let mut seed = [0; 32];
    File::open("/dev/urandom")
        .unwrap()
        .take(32)
        .read_exact(&mut seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}

fn public(key: &SigningKey) -> [u8; 32] {
    *key.verifying_key().as_bytes()
}

fn signed(key: &SigningKey, text: &[u8]) -> [u8; SIGNATURE_SIZE] {
    key.sign(text).to_bytes()
}

fn manifest_text(pkgver: &str, size: u64, sha: &[u8; 32]) -> Vec<u8> {
    format!(
        "vpnt-linux-update-v1\nfile=vpnt-{pkgver}-x86_64.pkg.tar.zst\npkgname=vpnt\npkgver={pkgver}\narch=x86_64\nsize={size}\nsha256={}\n",
        hex(sha)
    )
    .into_bytes()
}

#[test]
fn keys_match_the_base64_texts() {
    let texts = [
        "AtLQ/RWID/T44XMzxaLtaTbU//9/yaRvhyaN9SQpayU=",
        "CsRi3ndNaqet3pV0UONaYYchIxxxmYzvehbdTpZ0HKo=",
    ];
    for (key, text) in KEYS.iter().zip(texts) {
        assert_eq!(&STANDARD.decode(text).unwrap(), key);
    }
    assert_ne!(KEYS[0], KEYS[1]);
}

/// Generated with a disposable OpenSSL key, kept here only as a public key,
/// the text and the signature:
/// `openssl genpkey -algorithm ED25519 -out key.pem`
/// `openssl pkeyutl -sign -inkey key.pem -rawin -in manifest.txt -out sig.bin`
/// `openssl pkey -pubout -outform DER -in key.pem` (last 32 bytes).
#[test]
fn openssl_manifest_opens() {
    const TEXT: &str = "vpnt-linux-update-v1\nfile=vpnt-0.7.0-1-x86_64.pkg.tar.zst\npkgname=vpnt\npkgver=0.7.0-1\narch=x86_64\nsize=4799332\nsha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    let mut public = [0; 32];
    public.copy_from_slice(
        &STANDARD
            .decode("kAWSbncj6dRMa6qx+YlJ28ahODcAgqZEidsMJgwI7A8=")
            .unwrap(),
    );
    let signature = unhex(
        "983d87164bfb8dd4d0d5797ec0569b1807d38dd56fd664cdd0ca4ef6d620154a5403e993d6ebb3592cacb17b404ca16ee4a215886585e31b09c0cb4e1e0c8c03",
    );
    let manifest = open(TEXT.as_bytes(), &signature, &[public]).unwrap();
    assert_eq!(manifest.file(), "vpnt-0.7.0-1-x86_64.pkg.tar.zst");
    assert_eq!(manifest.version(), "0.7.0-1");
    assert_eq!(manifest.size(), 4_799_332);
    let mut expected = [0; 32];
    expected.copy_from_slice(&unhex(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ));
    assert_eq!(manifest.sha256(), &expected);
}

#[test]
fn second_key_opens_and_foreign_key_does_not() {
    let (first, second, foreign) = (fresh(), fresh(), fresh());
    let text = manifest_text("0.7.0-1", 4_799_332, &SHA);
    let by_second = signed(&second, &text);
    assert!(open(&text, &by_second, &[public(&first), public(&second)]).is_ok());
    assert!(open(&text, &by_second, &[public(&second)]).is_ok());
    assert_eq!(
        open(&text, &by_second, &[public(&first), public(&foreign)]),
        Err(Refusal::Signature)
    );
    assert_eq!(
        open(&text, &signed(&first, &text), &[]),
        Err(Refusal::Signature)
    );
}

#[test]
fn invalid_key_bytes_do_not_block_the_others() {
    let key = fresh();
    let text = manifest_text("0.7.0-1", 4_799_332, &SHA);
    let signature = signed(&key, &text);
    assert!(open(&text, &signature, &[[0xff; 32], public(&key)]).is_ok());
    assert_eq!(
        open(&text, &signature, &[[0xff; 32]]),
        Err(Refusal::Signature)
    );
}

/// With the identity point as the key, `R = B` and `S = 1` satisfy the plain
/// verification of any text. Only the strict one refuses it.
#[test]
fn small_order_key_opens_nothing() {
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut forged = [0; SIGNATURE_SIZE];
    forged[0] = 0x58;
    forged[1..32].fill(0x66);
    forged[32] = 1;
    let text = manifest_text("0.7.0-1", 4_799_332, &SHA);
    assert_eq!(open(&text, &forged, &[identity]), Err(Refusal::Signature));
}

#[test]
fn bad_signatures_are_signature_refusals() {
    let key = fresh();
    let text = manifest_text("0.7.0-1", 4_799_332, &SHA);
    let signature = signed(&key, &text);
    // A signature by another key.
    assert_eq!(
        open(&text, &signed(&fresh(), &text), &[public(&key)]),
        Err(Refusal::Signature)
    );
    // One byte of the signature changed.
    let mut changed = signature;
    changed[0] ^= 0xff;
    assert_eq!(
        open(&text, &changed, &[public(&key)]),
        Err(Refusal::Signature)
    );
    // A signature of the wrong size.
    assert_eq!(
        open(&text, &signature[..63], &[public(&key)]),
        Err(Refusal::Signature)
    );
    let mut longer = signature.to_vec();
    longer.push(0);
    assert_eq!(
        open(&text, &longer, &[public(&key)]),
        Err(Refusal::Signature)
    );
    // Empty text.
    assert_eq!(
        open(&[], &signed(&key, &[]), &[public(&key)]),
        Err(Refusal::Signature)
    );
    // Text over the limit, signed truly.
    let oversized = vec![b'x'; MANIFEST_LIMIT + 1];
    assert_eq!(
        open(&oversized, &signed(&key, &oversized), &[public(&key)]),
        Err(Refusal::Signature)
    );
    // One byte of the text changed, with the old signature.
    let mut changed_text = text.clone();
    changed_text[10] ^= 0xff;
    assert_eq!(
        open(&changed_text, &signature, &[public(&key)]),
        Err(Refusal::Signature)
    );
}

#[test]
fn malformed_text_with_bad_signature_is_signature() {
    assert_eq!(
        open(b"not a manifest\n", &[0; SIGNATURE_SIZE], &[[0; 32]]),
        Err(Refusal::Signature)
    );
}

#[test]
fn format_refusals_are_signed_truly() {
    let key = fresh();
    let valid = String::from_utf8(manifest_text("0.7.0-1", 4_799_332, &SHA)).unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("extra line", format!("{valid}extra=1\n").into_bytes()),
        ("blank line after last", format!("{valid}\n").into_bytes()),
        (
            "missing line",
            valid
                .lines()
                .filter(|line| !line.starts_with("arch="))
                .fold(String::new(), |text, line| text + line + "\n")
                .into_bytes(),
        ),
        (
            "duplicate line",
            valid.replace("arch=x86_64", "pkgname=vpnt").into_bytes(),
        ),
        (
            "out of order",
            {
                let mut lines: Vec<&str> = valid.lines().collect();
                lines.swap(5, 6);
                lines.join("\n") + "\n"
            }
            .into_bytes(),
        ),
        ("cr", valid.replace('\n', "\r\n").into_bytes()),
        (
            "space",
            valid.replace("pkgname=vpnt", "pkgname=vpnt ").into_bytes(),
        ),
        (
            "nul",
            valid.replace("pkgname=vpnt", "pkgname=vpnt\0").into_bytes(),
        ),
        (
            "missing final lf",
            valid.as_bytes()[..valid.len() - 1].to_vec(),
        ),
        (
            "non-ascii",
            valid
                .replace("pkgname=vpnt", &format!("pkgname=vpnt{}", char::from(0x80)))
                .into_bytes(),
        ),
        (
            "wrong magic",
            valid
                .replace("vpnt-linux-update-v1", "vpnt-linux-update-v2")
                .into_bytes(),
        ),
        (
            "wrong pkgname",
            valid.replace("pkgname=vpnt", "pkgname=other").into_bytes(),
        ),
        (
            "wrong arch",
            valid.replace("arch=x86_64", "arch=aarch64").into_bytes(),
        ),
        (
            "pkgver leading zero",
            manifest_text("0.07.0-1", 4_799_332, &SHA),
        ),
        (
            "pkgver revision zero",
            manifest_text("0.7.0-0", 4_799_332, &SHA),
        ),
        (
            "pkgver revision too big",
            manifest_text("0.7.0-65536", 4_799_332, &SHA),
        ),
        (
            "pkgver revision leading zero",
            manifest_text("0.7.0-01", 4_799_332, &SHA),
        ),
        (
            "pkgver revision leading zero, canonical file",
            valid
                .replace("pkgver=0.7.0-1", "pkgver=0.7.0-01")
                .into_bytes(),
        ),
        (
            "pkgver without revision",
            manifest_text("0.7.0", 4_799_332, &SHA),
        ),
        (
            "pkgver four parts",
            manifest_text("0.7.0.1-1", 4_799_332, &SHA),
        ),
        (
            "file mismatch",
            valid
                .replace(
                    "file=vpnt-0.7.0-1-x86_64.pkg.tar.zst",
                    "file=vpnt-0.7.1-1-x86_64.pkg.tar.zst",
                )
                .into_bytes(),
        ),
        (
            "size zero",
            valid.replace("size=4799332", "size=0").into_bytes(),
        ),
        (
            "size above limit",
            valid
                .replace("size=4799332", &format!("size={}", PACKAGE_LIMIT + 1))
                .into_bytes(),
        ),
        (
            "size leading zero",
            valid.replace("size=4799332", "size=04799332").into_bytes(),
        ),
        (
            "size plus sign",
            valid.replace("size=4799332", "size=+4799332").into_bytes(),
        ),
        (
            "size empty",
            valid.replace("size=4799332", "size=").into_bytes(),
        ),
        (
            "sha uppercase",
            valid
                .replace(&hex(&SHA), &hex(&SHA).to_uppercase())
                .into_bytes(),
        ),
        (
            "sha short",
            valid.replace(&hex(&SHA), &hex(&SHA)[..63]).into_bytes(),
        ),
        (
            "sha non-hex",
            valid
                .replace(&hex(&SHA), &format!("g{}", &hex(&SHA)[1..]))
                .into_bytes(),
        ),
        (
            "empty file",
            valid
                .replace("file=vpnt-0.7.0-1-x86_64.pkg.tar.zst", "file=")
                .into_bytes(),
        ),
    ];
    for (name, text) in cases {
        assert_eq!(
            open(&text, &signed(&key, &text), &[public(&key)]),
            Err(Refusal::Format),
            "{name}"
        );
    }
}

#[test]
fn boundary_values_open() {
    let key = fresh();
    for (pkgver, size) in [
        ("0.0.0-1", 1),
        ("1.2.3-65535", PACKAGE_LIMIT),
        ("0.7.0-1", 4_799_332),
    ] {
        let text = manifest_text(pkgver, size, &SHA);
        let manifest = open(&text, &signed(&key, &text), &[public(&key)]).unwrap();
        assert_eq!(manifest.version(), pkgver);
        assert_eq!(manifest.size(), size);
        assert_eq!(manifest.file(), format!("vpnt-{pkgver}-x86_64.pkg.tar.zst"));
        assert_eq!(manifest.sha256(), &SHA);
    }
}

mod tear {
    use super::*;
    use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

    fn reserialize(manifest: &super::super::Manifest) -> Vec<u8> {
        format!(
            "vpnt-linux-update-v1\nfile={}\npkgname=vpnt\npkgver={}\narch=x86_64\nsize={}\nsha256={}\n",
            manifest.file(),
            manifest.version(),
            manifest.size(),
            hex(manifest.sha256())
        )
        .into_bytes()
    }

    #[tear_pbt::test]
    fn tear_generated_valid_manifest_opens() {
        let key = fresh();
        let spec = gens::tuple((
            gens::u16_range(0..=12),
            gens::u16_range(0..=12),
            gens::u16_range(0..=12),
            gens::u16_range(1..=65535),
            gens::u64_range(1..=PACKAGE_LIMIT),
            gens::vec(gens::u8_range(0..=255), 32..=32),
        ));
        property(spec, |_, (major, minor, patch, revision, size, sha)| {
            let Ok(sha): Result<[u8; 32], _> = sha.try_into() else {
                return;
            };
            let pkgver = format!("{major}.{minor}.{patch}-{revision}");
            let text = manifest_text(&pkgver, size, &sha);
            let opened = open(&text, &signed(&key, &text), &[public(&key)]);
            prop_assert!(opened.is_ok());
            let Ok(manifest) = opened else {
                return;
            };
            prop_assert_eq!(manifest.file(), format!("vpnt-{pkgver}-x86_64.pkg.tar.zst"));
            prop_assert_eq!(manifest.version(), pkgver);
            prop_assert_eq!(manifest.size(), size);
            prop_assert_eq!(manifest.sha256(), &sha);
        })
        .runs(32)
        .check();
    }

    #[tear_pbt::test]
    fn tear_mutated_signed_pair_never_opens() {
        let key = fresh();
        let text = manifest_text("0.7.0-1", 4_799_332, &SHA);
        let signature = signed(&key, &text);
        let spec = gens::tuple((
            gens::u8_range(0..=4),
            gens::usize_range(0..=2_000),
            gens::u8_range(0..=255),
        ));
        property(spec, |_, (kind, position, byte)| {
            let (mut mutated_text, mut mutated_signature) = (text.clone(), signature.to_vec());
            match kind {
                // Change one byte of the text.
                0 => mutated_text[position % text.len()] ^= 0xff,
                // Take bytes off the text.
                1 => mutated_text.truncate(position % text.len()),
                // Put a byte into the text.
                2 => mutated_text.insert(position % (text.len() + 1), byte),
                // Change one byte of the signature.
                3 => mutated_signature[position % SIGNATURE_SIZE] ^= 0xff,
                // Put a byte into the signature.
                _ => mutated_signature.push(byte),
            }
            prop_assert!(mutated_text != text || mutated_signature != signature);
            prop_assert!(open(&mutated_text, &mutated_signature, &[public(&key)]).is_err());
        })
        .runs(64)
        .check();
    }

    /// A few bytes of a valid text changed, and the result signed again: it gets
    /// past the signature and the first line, which random bytes never do.
    #[tear_pbt::test]
    fn tear_edited_text_signed_again_opens_only_in_its_own_form() {
        const BYTES: &[u8] = b"0123456789abcdefABCDEFvpnt=-.+_ \r\n\0\xff";
        let key = fresh();
        let text = manifest_text("0.7.0-1", 4_799_332, &SHA);
        let edit = gens::tuple((
            gens::u8_range(0..=2),
            gens::usize_range(0..=text.len() - 1),
            gens::usize_range(0..=BYTES.len() - 1),
        ));
        property(gens::vec(edit, 1..=3), |_, edits| {
            let mut edited = text.clone();
            for (kind, position, byte) in edits {
                let position = position % edited.len();
                match kind {
                    0 => edited[position] = BYTES[byte],
                    1 => edited.insert(position, BYTES[byte]),
                    _ => drop(edited.remove(position)),
                }
            }
            match open(&edited, &signed(&key, &edited), &[public(&key)]) {
                Err(refusal) => prop_assert_eq!(refusal, Refusal::Format),
                Ok(manifest) => prop_assert_eq!(reserialize(&manifest), edited),
            }
        })
        .runs(512)
        .check();
    }

    #[tear_pbt::test]
    fn tear_arbitrary_signed_bytes_never_panic_and_roundtrip() {
        let key = fresh();
        property(
            gens::vec(gens::u8_range(0..=255), 0..=1_200),
            |_, bytes| match open(&bytes, &signed(&key, &bytes), &[public(&key)]) {
                Err(_) => {}
                Ok(manifest) => prop_assert_eq!(reserialize(&manifest), bytes),
            },
        )
        .runs(64)
        .check();
    }
}
