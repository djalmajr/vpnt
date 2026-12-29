#[cfg(target_os = "linux")]
fn main() {
    use std::os::unix::io::FromRawFd;
    // The caller's mask must not decide the mode of the work folder.
    // SAFETY: umask has no memory preconditions, and no thread runs yet.
    unsafe { libc::umask(0o077) };
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    // SAFETY: standalone process before threads; fd 0 is the caller's input
    // and is duplicated so the program reads it as a file that no child
    // inherits.
    let dup = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        std::process::exit(18);
    }
    let stdin = unsafe { std::fs::File::from_raw_fd(dup) };
    // SAFETY: geteuid has no memory preconditions.
    let euid = unsafe { libc::geteuid() };
    let code = vpnt::update::linux::program::run(
        &args,
        euid,
        &stdin,
        &vpnt::update::linux::program::production_config(),
    );
    std::process::exit(code.code());
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vpnt-update: not available on this platform");
    std::process::exit(64);
}
