//! Writes fixture scripts from a child process: the integration-test
//! counterpart of the library's `test_support::write_script`, which lives
//! behind `#[cfg(all(test, target_os = "linux"))]` and so is invisible to
//! these test binaries.
//!
//! Writing a script in this process would hold a write descriptor until it
//! closes, and a test thread that forks meanwhile copies that descriptor
//! into a child that keeps it until its own exec. Executing the script in
//! that window fails with ETXTBSY. The child below holds the only write
//! descriptor, and it has exited, closing it, when this returns. The content
//! goes through the shell's argv, bounded to 128 KiB per argument on Linux;
//! these fixtures are far below that.

use std::{path::Path, process::Command};

/// Writes `content` to `path` and sets it executable with Unix mode `mode`.
pub fn write_script(path: &Path, content: &str, mode: u32) {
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
