//! Shared generated-input support for the protocol property tests in
//! `netd`, `tunneld` and `helper`. Only what the three copies said the
//! same; each reader's `check_reader` stays in its own file, where the
//! error type and the framing rule differ.

use std::ops::Range;
use tear_pbt::prelude::*;

#[derive(Clone, Copy, Debug)]
pub enum Edit {
    Replace(u8),
    Insert(u8),
    Remove,
    Cut,
}

/// Input for a reader. `Edited` and `Padded` start from a valid line,
/// since pure bytes almost never get past the JSON parser.
#[derive(Clone, Debug)]
pub enum Input<S> {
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

pub fn inputs<S: Clone + std::fmt::Debug + 'static>(valid: Gen<S>, max_at: usize) -> Gen<Input<S>> {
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
            gens::tuple((valid.clone(), gens::usize_range(0..=max_at), edit))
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
    pub fn bytes(&self, limit: usize, encode: impl Fn(&S) -> Vec<u8>) -> Vec<u8> {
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

    pub fn label(&self) -> &'static str {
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
pub fn members(text: &str) -> (Vec<usize>, Vec<Range<usize>>) {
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
pub fn opened_forms(text: &str, value: &str) -> Vec<(&'static str, String)> {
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

pub fn unknown_values() -> Gen<&'static str> {
    gens::constant_from(["0", "null", "\"x\"", "{}", "[]"])
}

/// A stream that hands over at most the next generated size per read.
pub struct Chunks<'a> {
    pub left: &'a [u8],
    sizes: Vec<usize>,
    turn: usize,
}

impl<'a> Chunks<'a> {
    pub fn new(left: &'a [u8], sizes: Vec<usize>) -> Self {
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

pub fn sizes() -> Gen<Vec<usize>> {
    gens::vec(gens::usize_range(1..=40), 1..=6)
}
