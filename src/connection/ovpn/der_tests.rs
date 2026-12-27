use super::*;
#[cfg(target_os = "linux")]
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut result = vec![tag];
    if value.len() < 128 {
        result.push(value.len() as u8);
    } else {
        let size = (value.len() as u32).to_be_bytes();
        let start = size.iter().position(|byte| *byte != 0).unwrap();
        result.push(0x80 | (4 - start) as u8);
        result.extend_from_slice(&size[start..]);
    }
    result.extend_from_slice(value);
    result
}

fn sequence(values: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &values.concat())
}

fn name(oid_last: u8, value_tag: u8, value: &[u8]) -> Vec<u8> {
    sequence(&[tlv(
        0x31,
        &sequence(&[tlv(6, &[0x55, 4, oid_last]), tlv(value_tag, value)]),
    )])
}

fn certificate(subject: Vec<u8>, body_tail: Vec<u8>) -> Vec<u8> {
    sequence(&[
        sequence(&[
            tlv(2, &[1]),
            sequence(&[]),
            name(3, 0x13, b"Issuer"),
            sequence(&[tlv(0x17, b"491231235959Z"), tlv(0x18, b"20500228000000Z")]),
            subject,
            body_tail,
        ]),
        sequence(&[]),
        tlv(3, &[0]),
    ])
}

#[test]
fn valid_fields_and_name_encodings() {
    for (tag, value, expected) in [
        (0x0c, "Ágata".as_bytes(), "Ágata"),
        (0x13, b"Printable".as_slice(), "Printable"),
        (0x16, b"IA5".as_slice(), "IA5"),
        (0x1e, b"\x00\xc1\x00g".as_slice(), "Ág"),
    ] {
        let parsed = read_certificate(&certificate(name(3, tag, value), vec![]));
        assert_eq!(parsed.subject.as_deref(), Some(expected));
        assert_eq!(parsed.issuer.as_deref(), Some("Issuer"));
        assert_eq!(parsed.not_before.as_deref(), Some("2049-12-31T23:59:59Z"));
        assert_eq!(parsed.not_after.as_deref(), Some("2050-02-28T00:00:00Z"));
    }
    let parsed = read_certificate(&certificate(name(10, 0x13, b"Fallback"), vec![]));
    assert_eq!(parsed.subject.as_deref(), Some("Fallback"));
}

#[test]
fn hostile_lengths_and_truncations_do_not_expose_any_fields() {
    let input = certificate(name(3, 0x0c, b"Visible"), vec![]);
    assert_eq!(read_certificate(&input).subject.as_deref(), Some("Visible"));
    for len in 0..input.len() {
        assert_eq!(
            read_certificate(&input[..len]),
            Fields::default(),
            "cut at {len}"
        );
    }
    for header in [
        vec![0x30, 0x82, 0x01, 0x00],
        vec![0x30, 0x80],
        vec![0x30, 0x85, 1, 0, 0, 0, 0],
    ] {
        let mut malformed = header;
        malformed.extend_from_slice(&input[2..]);
        assert_eq!(read_certificate(&malformed), Fields::default());
    }
    let large = |size| certificate(name(3, 0x0c, b"Visible"), tlv(4, &vec![0; size]));
    let overhead = large(60_000).len() - 60_000;
    let boundary = large(64 * 1024 - overhead);
    assert_eq!(boundary.len(), 64 * 1024);
    assert_eq!(
        read_certificate(&boundary).subject.as_deref(),
        Some("Visible")
    );
    let oversized = large(64 * 1024 + 1 - overhead);
    assert_eq!(oversized.len(), 64 * 1024 + 1);
    assert_eq!(read_certificate(&oversized), Fields::default());
}

#[test]
fn constructed_depth_is_bounded_even_in_ignored_tbs_fields() {
    let nested = |depth: usize| (0..depth).fold(tlv(5, &[]), |child, _| sequence(&[child]));
    let ordinary = certificate(name(3, 0x0c, b"Visible"), nested(5));
    assert_eq!(
        read_certificate(&ordinary).subject.as_deref(),
        Some("Visible")
    );
    let deep = certificate(name(3, 0x0c, b"Visible"), nested(9));
    assert_eq!(read_certificate(&deep), Fields::default());
}

#[test]
fn bytes_left_after_an_attribute_value_hide_the_name() {
    // The value is one element short of its attribute: what is left is a valid
    // NULL, so only the leftover itself says that "Visible" is not the name.
    let attribute = sequence(&[tlv(6, &[0x55, 4, 3]), tlv(0x0c, b"Visible"), tlv(5, &[])]);
    let parsed = read_certificate(&certificate(sequence(&[tlv(0x31, &attribute)]), vec![]));
    assert_eq!(parsed.subject, None);
    assert_eq!(parsed.issuer.as_deref(), Some("Issuer"));
}

#[test]
fn control_names_are_rejected_and_long_names_are_capped_by_characters() {
    for bytes in [b"before\x00after".as_slice(), b"before\nafter".as_slice()] {
        let parsed = read_certificate(&certificate(name(3, 0x0c, bytes), vec![]));
        assert_eq!(parsed.subject, None);
        assert_eq!(parsed.issuer.as_deref(), Some("Issuer"));
    }
    let name_text = "é".repeat(201);
    let parsed = read_certificate(&certificate(name(3, 0x0c, name_text.as_bytes()), vec![]));
    assert_eq!(parsed.subject.unwrap().chars().count(), 200);
}

// The oracle prints dates with `-dateopt`, an OpenSSL 3 option. macOS ships
// LibreSSL as `openssl`, and OVPN profiles only connect on Linux.
#[cfg(target_os = "linux")]
#[test]
fn openssl_generated_certificates_match_displayed_names_and_dates() {
    match Command::new("openssl").arg("version").output() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: openssl is not on PATH");
            return;
        }
        result => assert!(result.unwrap().status.success()),
    }
    for (cn, days, expected_end) in [("Example", "2", 0x17), ("Ágata", "15000", 0x18)] {
        // Only the certificate leaves the process. OpenSSL discards the synthetic key.
        let generated = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-utf8",
                "-subj",
                &format!("/O=Example Org/CN={cn}"),
                "-days",
                days,
                "-keyout",
                "/dev/null",
                "-outform",
                "DER",
            ])
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "openssl req: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let mut outer = expect(&mut generated.stdout.as_slice(), SEQUENCE).unwrap();
        let mut tbs = expect(&mut outer, SEQUENCE).unwrap();
        if tbs.first() == Some(&0xa0) {
            expect(&mut tbs, 0xa0).unwrap();
        }
        for tag in [2, SEQUENCE, SEQUENCE] {
            expect(&mut tbs, tag).unwrap();
        }
        let mut dates = expect(&mut tbs, SEQUENCE).unwrap();
        assert_eq!(read(&mut dates).unwrap().tag, 0x17);
        assert_eq!(read(&mut dates).unwrap().tag, expected_end);
        let info = read_certificate(&generated.stdout);
        let mut display = Command::new("openssl")
            .args([
                "x509",
                "-inform",
                "DER",
                "-noout",
                "-subject",
                "-issuer",
                "-startdate",
                "-enddate",
                "-dateopt",
                "iso_8601",
                "-nameopt",
                "utf8",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        display
            .stdin
            .take()
            .unwrap()
            .write_all(&generated.stdout)
            .unwrap();
        let display = display.wait_with_output().unwrap();
        assert!(display.status.success());
        let text = std::str::from_utf8(&display.stdout).unwrap();
        let get = |prefix| {
            text.lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap()
                .trim()
        };
        for (prefix, actual) in [("subject=", &info.subject), ("issuer=", &info.issuer)] {
            assert_eq!(actual.as_deref(), Some(cn));
            assert!(
                get(prefix).contains(&format!("CN={cn}"))
                    || get(prefix).contains(&format!("CN = {cn}")),
                "{text}"
            );
        }
        assert_eq!(
            info.not_before.as_deref(),
            Some(get("notBefore=").replace(' ', "T").as_str())
        );
        assert_eq!(
            info.not_after.as_deref(),
            Some(get("notAfter=").replace(' ', "T").as_str())
        );
        let end_year = info.not_after.unwrap()[..4].parse::<u16>().unwrap();
        assert_eq!(end_year >= 2050, expected_end == 0x18);
    }
}

// ---------------------------------------------------------------------------
// VPT-152: tear-pbt properties. The expected fields are the ones the generator
// wrote in the certificate. See `tear_inputs.md`.

use tear_pbt::prelude::*;

/// Largest certificate the reader accepts, in bytes.
const CERTIFICATE_LIMIT: usize = 64 * 1024;
/// Longest displayed name, in characters.
const NAME_LIMIT: usize = 200;

#[derive(Clone, Debug)]
struct NameText {
    tag: u8,
    text: String,
}

impl NameText {
    fn encoded(&self) -> Vec<u8> {
        if self.tag == 0x1e {
            self.text
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect()
        } else {
            self.text.clone().into_bytes()
        }
    }

    /// A name with a control character is not shown; a long one is cut.
    fn shown(&self) -> Option<String> {
        let clean = !self.text.chars().any(char::is_control);
        clean.then(|| self.text.chars().take(NAME_LIMIT).collect())
    }
}

/// A distinguished name: an optional organization before the common name, or
/// an organization alone.
#[derive(Clone, Debug)]
struct Dn {
    organization: Option<NameText>,
    common: Option<NameText>,
}

impl Dn {
    fn encoded(&self) -> Vec<u8> {
        let one = |oid, text: &Option<NameText>| {
            text.as_ref().map_or(vec![], |text| {
                // `name` wraps one attribute in the outer sequence; its
                // contents are the SET to join with the other attribute.
                let whole = name(oid, text.tag, &text.encoded());
                let header = if whole[1] < 0x80 {
                    2
                } else {
                    2 + usize::from(whole[1] & 0x7f)
                };
                whole[header..].to_vec()
            })
        };
        sequence(&[one(10, &self.organization), one(3, &self.common)])
    }

    fn shown(&self) -> Option<String> {
        self.common
            .as_ref()
            .or(self.organization.as_ref())
            .and_then(NameText::shown)
    }

    /// Whether `text` is one of the texts written in this name.
    fn holds(&self, text: &str) -> bool {
        [&self.common, &self.organization]
            .into_iter()
            .flatten()
            .any(|own| own.shown().as_deref() == Some(text))
    }
}

/// Year, month, day, hour, minute, second.
type Moment = (u32, u32, u32, u32, u32, u32);

fn encode_time(generalized: bool, (y, mo, d, h, mi, s): Moment) -> Vec<u8> {
    let rest = format!("{mo:02}{d:02}{h:02}{mi:02}{s:02}Z");
    if generalized {
        tlv(0x18, format!("{y:04}{rest}").as_bytes())
    } else {
        tlv(0x17, format!("{:02}{rest}", y % 100).as_bytes())
    }
}

fn show_time((y, mo, d, h, mi, s): Moment) -> String {
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

#[derive(Clone, Debug)]
struct Cert {
    version: bool,
    issuer: Dn,
    subject: Dn,
    not_before: (bool, Moment),
    not_after: (bool, Moment),
    /// Bytes in the public key field.
    key: usize,
}

impl Cert {
    fn encoded(&self) -> Vec<u8> {
        let algorithm = || {
            sequence(&[
                tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]),
                tlv(5, &[]),
            ])
        };
        let version = if self.version {
            tlv(0xa0, &tlv(2, &[2]))
        } else {
            vec![]
        };
        sequence(&[
            sequence(&[
                version,
                tlv(2, &[1]),
                algorithm(),
                self.issuer.encoded(),
                sequence(&[
                    encode_time(self.not_before.0, self.not_before.1),
                    encode_time(self.not_after.0, self.not_after.1),
                ]),
                self.subject.encoded(),
                sequence(&[algorithm(), tlv(3, &vec![0; self.key])]),
            ]),
            algorithm(),
            tlv(3, &[0; 9]),
        ])
    }

    fn shown(&self) -> Fields {
        Fields {
            subject: self.subject.shown(),
            issuer: self.issuer.shown(),
            not_before: Some(show_time(self.not_before.1)),
            not_after: Some(show_time(self.not_after.1)),
        }
    }
}

fn name_text() -> Gen<NameText> {
    let ascii = || {
        gens::frequency([
            (8, gens::char_range('a'..='z')),
            (2, gens::constant_from(['0', '1', ' ', '<', '~'])),
        ])
    };
    let accented = || gens::frequency([(3, ascii()), (1, gens::constant_from(['é', 'Á', '漢']))]);
    let wide = || gens::frequency([(8, accented()), (1, gens::constant('🔑'))]);
    let sized = |tag: u8, ch: Gen<char>, control: Vec<char>| {
        gens::tuple((
            gens::string_of(ch, 0..=12),
            // Lengths around the display limit and the long length form.
            gens::frequency([
                (5, gens::constant(0usize)),
                (1, gens::usize_range(120..=130)),
                (1, gens::usize_range(195..=201)),
            ]),
            gens::frequency([
                (6, gens::constant(None)),
                (1, gens::constant_from(control).map(Some)),
            ]),
            gens::usize_range(0..=12),
        ))
        .map(move |(mut text, extra, control, at)| {
            if let Some(control) = control {
                let at = text
                    .char_indices()
                    .map(|(index, _)| index)
                    .nth(at)
                    .unwrap_or(text.len());
                text.insert(at, control);
            }
            text.push_str(&"n".repeat(extra));
            NameText { tag, text }
        })
    };
    let ascii_control = || vec!['\0', '\n', '\u{1b}', '\u{7f}'];
    let any_control = || vec!['\0', '\n', '\u{1b}', '\u{7f}', '\u{85}'];
    gens::one_of([
        sized(0x0c, wide(), any_control()),
        sized(0x13, ascii(), ascii_control()),
        sized(0x16, ascii(), ascii_control()),
        sized(0x1e, accented(), any_control()),
    ])
}

fn dn() -> Gen<Dn> {
    gens::frequency([
        (
            3,
            name_text().map(|common| Dn {
                organization: None,
                common: Some(common),
            }),
        ),
        (
            1,
            name_text().map(|organization| Dn {
                organization: Some(organization),
                common: None,
            }),
        ),
        (
            2,
            gens::tuple((name_text(), name_text())).map(|(organization, common)| Dn {
                organization: Some(organization),
                common: Some(common),
            }),
        ),
    ])
}

fn moment() -> Gen<(bool, Moment)> {
    let year = gens::one_of([
        // The two-digit form covers 1950 to 2049 only.
        gens::tuple((gens::constant(false), gens::u32_range(1950..=2049))),
        gens::tuple((gens::constant(true), gens::u32_range(1..=9999))),
    ]);
    gens::tuple((
        year,
        gens::u32_range(1..=12),
        gens::u32_range(1..=28),
        gens::u32_range(0..=23),
        gens::u32_range(0..=59),
        gens::u32_range(0..=59),
    ))
    .map(|((generalized, y), mo, d, h, mi, s)| (generalized, (y, mo, d, h, mi, s)))
}

fn cert() -> Gen<Cert> {
    gens::tuple((
        gens::bool(),
        dn(),
        dn(),
        moment(),
        moment(),
        gens::constant_from([0usize, 32, 140, 270]),
    ))
    .map(
        |(version, issuer, subject, not_before, not_after, key)| Cert {
            version,
            issuer,
            subject,
            not_before,
            not_after,
            key,
        },
    )
}

/// The smallest certificate the search shrinks to, for the pinned case.
fn plain_cert() -> Cert {
    let dn = || Dn {
        organization: None,
        common: Some(NameText {
            tag: 0x0c,
            text: "\0".into(),
        }),
    };
    Cert {
        version: false,
        issuer: dn(),
        subject: dn(),
        not_before: (false, (1950, 1, 1, 0, 0, 0)),
        not_after: (false, (1950, 1, 1, 0, 0, 0)),
        key: 0,
    }
}

/// Whatever the input, a shown text has no control character and is bounded.
fn assert_displayable(fields: &Fields) {
    for text in [
        &fields.subject,
        &fields.issuer,
        &fields.not_before,
        &fields.not_after,
    ]
    .into_iter()
    .flatten()
    {
        prop_assert!(
            !text.chars().any(char::is_control),
            "sem-caractere-de-controle: {text:?}"
        );
        prop_assert!(
            text.chars().count() <= NAME_LIMIT,
            "nome-limitado: {} characters",
            text.chars().count()
        );
    }
}

/// [E1] No byte sequence brings the reader down, and nothing it shows has a
/// control character.
#[tear_pbt::test]
fn tear_der_survives_any_bytes() {
    let at = || gens::usize_range(0..=1023);
    let byte = || gens::u8_range(0..=255);
    let raw = gens::frequency([
        (4, gens::bytes_len(0..=64)),
        (
            1,
            gens::tuple((
                gens::constant_from([0x30u8, 0x31, 0x00, 0x82, 0xff]),
                gens::usize_range(CERTIFICATE_LIMIT - 1..=CERTIFICATE_LIMIT + 1),
            ))
            .map(|(byte, len)| vec![byte; len]),
        ),
    ])
    .label("raw");
    // swap, insert, remove, cut
    let edited = gens::tuple((cert(), gens::usize_range(0..=3), at(), byte()))
        .map(|(cert, kind, at, byte)| {
            let mut bytes = cert.encoded();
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
        let fields = read_certificate(&bytes);
        cx.collect(if fields == Fields::default() {
            "refused"
        } else {
            "accepted"
        });
        assert_displayable(&fields);
    })
    .check();
}

/// [E5] The reader returns exactly the generated fields, up to the size limit
/// and never above it.
#[tear_pbt::test]
fn tear_der_reads_the_generated_fields() {
    // Bytes above the limit, or `None` for a certificate of its own size.
    let size = gens::frequency([
        (4, gens::constant(None)),
        (1, gens::i32_range(-2..=2).map(Some)),
    ]);
    property(gens::tuple((cert(), size)), |cx, (mut cert, size)| {
        let mut fits = true;
        if let Some(over) = size {
            // The key grows until the certificate has the wanted size; with
            // this many bytes every enclosing length has two octets.
            cert.key = 60_000;
            let wanted = CERTIFICATE_LIMIT.saturating_add_signed(over as isize);
            cert.key += wanted - cert.encoded().len();
            prop_assert_eq!(cert.encoded().len(), wanted, "fixture: certificate size");
            fits = over <= 0;
        }
        let fields = read_certificate(&cert.encoded());
        cx.collect(match (size.is_some(), fits) {
            (false, _) => "ordinary size",
            (true, true) => "near the limit: fits",
            (true, false) => "near the limit: exceeds",
        });
        cx.collect(if fields.subject.is_some() {
            "subject shown"
        } else {
            "subject hidden"
        });
        assert_displayable(&fields);
        let expected = if fits {
            cert.shown()
        } else {
            Fields::default()
        };
        prop_assert_eq!(fields, expected, "campos-gerados: {size:?}");
    })
    .check();
}

/// One length octet of a well-formed encoding.
struct LengthOctet {
    offset: usize,
    /// For the last octet of an element: what to add so that the element
    /// swallows its next sibling whole and the tree stays well formed.
    absorb: Option<u8>,
}

fn length_octets(bytes: &[u8], base: usize, found: &mut Vec<LengthOctet>) {
    let mut at = 0;
    let mut previous = None;
    while at < bytes.len() {
        let constructed = bytes[at] & 0x20 != 0;
        let first = usize::from(bytes[at + 1]);
        let extra = if first < 0x80 { 0 } else { first & 0x7f };
        found.extend((at + 1..=at + 1 + extra).map(|offset| LengthOctet {
            offset: base + offset,
            absorb: None,
        }));
        let last = found.len() - 1;
        let start = at + 2 + extra;
        let len = if extra == 0 {
            first
        } else {
            bytes[at + 2..start]
                .iter()
                .fold(0, |len, byte| len * 256 + usize::from(*byte))
        };
        let end = start + len;
        if let Some((octet, value, limit)) = previous {
            let grown: usize = value + end - at;
            if grown <= limit {
                let found: &mut LengthOctet = &mut found[octet];
                found.absorb = u8::try_from(end - at).ok();
            }
        }
        let limit = if extra == 0 { 0x7f } else { 0xff };
        previous = Some((last, usize::from(bytes[at + 1 + extra]), limit));
        if constructed {
            length_octets(&bytes[start..end], base + start, found);
        }
        at = end;
    }
}

#[derive(Clone, Debug)]
enum Damage {
    /// Adds to one length octet, both picked by position.
    Length(usize, u8),
    /// Grows one element over its next sibling, picked by position.
    Absorb(usize),
    /// Keeps only this many bytes.
    Cut(usize),
}

/// [E5] With a changed length the reader shows the right field or nothing;
/// a cut certificate shows nothing.
#[tear_pbt::test]
fn tear_der_damaged_lengths_show_no_foreign_text() {
    let damage = gens::frequency([
        (
            4,
            gens::tuple((
                gens::usize_range(0..=95),
                gens::one_of([
                    gens::u8_range(1..=16),
                    gens::u8_range(240..=255),
                    gens::u8_range(1..=255),
                ]),
            ))
            .map(|(at, delta)| Damage::Length(at, delta)),
        ),
        (4, gens::usize_range(0..=31).map(Damage::Absorb)),
        (1, gens::usize_range(0..=2047).map(Damage::Cut)),
    ]);
    property(gens::tuple((cert(), damage)), |cx, (cert, damage)| {
        let mut bytes = cert.encoded();
        let mut octets = Vec::new();
        length_octets(&bytes, 0, &mut octets);
        match damage {
            Damage::Length(at, delta) => {
                let at = octets[at % octets.len()].offset;
                bytes[at] = bytes[at].wrapping_add(delta);
            }
            Damage::Absorb(at) => {
                octets.retain(|octet| octet.absorb.is_some());
                let octet = &octets[at % octets.len()];
                bytes[octet.offset] += octet.absorb.unwrap();
            }
            Damage::Cut(len) => bytes.truncate(len % bytes.len()),
        }
        let fields = read_certificate(&bytes);
        cx.collect(match (&damage, fields == Fields::default()) {
            (Damage::Length(..), true) => "length: nothing",
            (Damage::Length(..), false) => "length: some fields",
            (Damage::Absorb(_), true) => "absorb: nothing",
            (Damage::Absorb(_), false) => "absorb: some fields",
            (Damage::Cut(_), _) => "cut",
        });
        assert_displayable(&fields);
        if matches!(damage, Damage::Cut(_)) {
            prop_assert_eq!(&fields, &Fields::default(), "cortado-nada: {damage:?}");
        }
        for (field, shown, own) in [
            ("subject", &fields.subject, &cert.subject),
            ("issuer", &fields.issuer, &cert.issuer),
        ] {
            if let Some(text) = shown {
                prop_assert!(
                    own.holds(text),
                    "texto-fora-dos-campos: {field} showed {text:?} after {damage:?}"
                );
            }
        }
        let right = cert.shown();
        for (field, shown, right) in [
            ("not_before", &fields.not_before, &right.not_before),
            ("not_after", &fields.not_after, &right.not_after),
        ] {
            prop_assert!(
                shown.is_none() || shown == right,
                "data-fora-dos-campos: {field} showed {shown:?} after {damage:?}"
            );
        }
    })
    // Planted defect: a length above what is left clamped instead of refused.
    .example((plain_cert(), Damage::Cut(70)))
    .check();
}
