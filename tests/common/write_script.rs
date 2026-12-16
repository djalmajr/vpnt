//! Writes fixture scripts from a child process.
//!
//! The implementation lives once in `src/test_support.rs`; this file includes
//! that same file so every integration binary gets the identical writer — and
//! the identical fork-concurrency oracle, which compiles here because these
//! binaries are test harnesses — instead of a second copy that could regress
//! unnoticed. The three-argument `write_script` below is the name the test
//! binaries have always called; it forwards to the included implementation.

use std::path::Path;

// The included file is shared with the library's unit tests: a given binary
// may not use every item (for instance the two-argument `write_script` where
// only the oracle calls it), and the shared copy must not fail a `-D
// warnings` clippy on that account.
#[allow(dead_code)]
mod support {
    include!("../../src/test_support.rs");
}

/// Writes `content` to `path` as an executable with Unix mode `mode`, from a
/// child process: the ETXTBSY-safe writer of `src/test_support.rs`, reached
/// here under the historical three-argument name of the integration helper.
pub fn write_script(path: &Path, content: &str, mode: u32) {
    support::write_script_with_mode(path, content, mode)
}
