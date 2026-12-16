// The single fixture-script writer. The library's unit tests reach it through
// src/test_support.rs, and the integration-test helper includes this file
// (tests/common/write_script.rs) instead of keeping a copy. Inner doc comments
// do not survive that include, so this header is a plain comment.
use std::{path::Path, process::Command};

/// Writes `content` to `path` as a 0700 executable, from a child process.
///
/// Writing it in this process would hold a write descriptor until it closes,
/// and a test thread that forks meanwhile copies that descriptor into a child
/// that keeps it until its own exec. Executing the script in that window fails
/// with ETXTBSY. The child below holds the only write descriptor, and it has
/// exited, closing it, when this returns.
pub(crate) fn write_script(path: &Path, content: &str) {
    write_script_with_mode(path, content, 0o700);
}

/// Like [`write_script`], but sets explicit Unix mode bits on the fixture.
///
/// The `chmod` runs in the same short-lived child as the write, so the caller
/// still has no write descriptor when it executes the script. Fixtures that
/// assert or require a mode other than 0700 use this variant.
pub(crate) fn write_script_with_mode(path: &Path, content: &str, mode: u32) {
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            r#"umask 077 && printf '%s' "$3" > "$1" && chmod "$2" "$1""#,
            "sh",
        ])
        .arg(path)
        .arg(format!("{mode:o}"))
        .arg(content)
        .status()
        .expect("/bin/sh writes the fixture script");
    assert!(
        status.success(),
        "writing {} ended with {status}",
        path.display()
    );
}
