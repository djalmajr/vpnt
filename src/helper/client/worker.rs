use super::{Error, State};
use crate::helper::protocol::{self, Message, Request};
use std::{
    io::{BufReader, Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const DEADLINE: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
pub(super) fn verify_runtime_authorization(
    mut command: Command,
    budget: Duration,
    state: &State,
    stop: &AtomicBool,
) -> Result<(), Error> {
    let mut child = command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Unavailable)?;
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return match status.code() {
                    Some(0) => Ok(()),
                    Some(_) => Err(Error::EnrollmentRequired),
                    None => Err(Error::Unavailable),
                };
            }
            Ok(None) if !stop.load(Ordering::Acquire) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                // This child only lists policy and never owns a VPN session.
                // Report the timeout before reaping. The worker stays owned
                // until the probe exits, and never opens the runtime channel.
                if let Ok(mut fault) = state.fault.lock() {
                    *fault = Some(Error::Unavailable);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Unavailable);
            }
        }
    }
}

/// Stdio of the `vpnt helper runtime` child. Stdout stays null on every
/// platform. On Linux the child inherits the app's stderr, so its panics
/// and `eprintln!` reach a terminal instead of vanishing into `/dev/null`
/// (the ENGINE lines themselves go to the helper log file; see
/// `connection::controller::engine`). Everywhere else stderr stays null.
pub(super) fn configure_runtime_stdio(command: &mut Command) {
    command.stdout(Stdio::null());
    #[cfg(target_os = "linux")]
    command.stderr(Stdio::inherit());
    #[cfg(not(target_os = "linux"))]
    command.stderr(Stdio::null());
}

pub(super) fn run(
    mut command: Command,
    requests: Receiver<Request>,
    output: SyncSender<Message>,
    stop: Arc<AtomicBool>,
    state: Arc<State>,
    admit: impl FnOnce(&State, &AtomicBool) -> Result<(), Error>,
) {
    if stop.load(Ordering::Acquire) {
        state.finished.store(true, Ordering::Release);
        return;
    }
    if let Err(error) = admit(&state, &stop) {
        // The broker may send its first request after this worker has exited.
        // Publish the admission fault before dropping its request receiver.
        if let Ok(mut fault) = state.fault.lock() {
            *fault = Some(error);
        }
        drop(requests);
        state.finished.store(true, Ordering::Release);
        return;
    }
    let result = (|| {
        let (mut stream, capability) = UnixStream::pair().map_err(|_| Error::Unavailable)?;
        stream
            .set_nonblocking(true)
            .map_err(|_| Error::Unavailable)?;
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(capability)));
        configure_runtime_stdio(&mut command);
        #[cfg(target_os = "linux")]
        super::linux_inherit_session(&mut command);
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut child = command.spawn().map_err(|_| Error::Unavailable)?;
        drop(command); // close the parent's duplicate of the inherited endpoint
        let result = pump(&mut stream, &requests, &output, &stop);
        if let Err(error) = result {
            if let Ok(mut fault) = state.fault.lock() {
                *fault = Some(error);
            }
            stop.store(true, Ordering::Release);
        }
        let _ = stream.shutdown(Shutdown::Both);
        drop(stream);
        drop(requests); // queued credentials cannot outlive channel retirement
        // Even a protocol error only revokes admission. Keep/reap our direct
        // child without a kill deadline; its root cleanup owns the resource proof.
        let waited = child.wait().map_err(|_| Error::Unavailable);
        result.and(waited.map(|_| ()))
    })();
    if let Err(error) = result
        && let Ok(mut fault) = state.fault.lock()
    {
        *fault = Some(error);
    }
    state.finished.store(true, Ordering::Release);
}
fn pump(
    stream: &mut UnixStream,
    requests: &Receiver<Request>,
    output: &SyncSender<Message>,
    stop: &AtomicBool,
) -> Result<(), Error> {
    let mut incoming = Vec::new();
    let mut began = None;
    let mut waiting_previous = false;
    let mut sending: Option<(Zeroizing<Vec<u8>>, usize, Instant)> = None;
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        if sending.is_none() {
            match requests.try_recv() {
                Ok(request) => {
                    let mut frame = Zeroizing::new(Vec::new());
                    protocol::write_request(&mut *frame, &request)
                        .map_err(|_| Error::Unavailable)?;
                    sending = Some((frame, 0, Instant::now() + DEADLINE));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Ok(()),
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some((bytes, offset, deadline)) = &mut sending {
            if Instant::now() >= *deadline {
                return Err(Error::Unavailable);
            }
            match stream.write(&bytes[*offset..]) {
                Ok(0) => return Err(Error::Unavailable),
                Ok(count) => {
                    *offset += count;
                    if *offset == bytes.len() {
                        sending = None;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(Error::Unavailable),
            }
        }
        for _ in 0..8 {
            let mut chunk = [0; 8192];
            let count = match stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(if waiting_previous && incoming.is_empty() {
                        Error::PreviousSessionFinishing
                    } else {
                        Error::Unavailable
                    });
                }
                Ok(count) => count,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Unavailable),
            };
            for byte in &chunk[..count] {
                if began.is_none() {
                    began = Some(Instant::now() + DEADLINE);
                }
                if *byte == b'\n' {
                    let mut frame = std::mem::take(&mut incoming);
                    frame.push(b'\n');
                    let message = protocol::read_message(&mut BufReader::new(frame.as_slice()))
                        .map_err(|e| {
                            if e == protocol::ProtocolError::UnsupportedVersion {
                                Error::Incompatible
                            } else {
                                Error::Unavailable
                            }
                        })?
                        .ok_or(Error::Unavailable)?;
                    waiting_previous = matches!(
                        &message,
                        Message::PreviousSessionFinishing { version, .. }
                            if version == crate::identifiers::COMPONENT_VERSION
                    );
                    output.try_send(message).map_err(|_| Error::Unavailable)?;
                    began = None;
                } else {
                    if incoming.len() >= protocol::MAX_MESSAGE_BYTES {
                        return Err(Error::Unavailable);
                    }
                    incoming.push(*byte);
                }
            }
        }
        if began.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(Error::Unavailable);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// Runs a shell that records where its fd 1 and fd 2 point, under the
    /// given stdio configuration, and returns the two recorded targets.
    fn fd_targets(configure: impl FnOnce(&mut Command)) -> (String, String) {
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let out1 = std::env::temp_dir().join(format!("vpnt-fd1-{}-{unique}", std::process::id()));
        let out2 = std::env::temp_dir().join(format!("vpnt-fd2-{}-{unique}", std::process::id()));
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            // Save copies of fd 1/2 first: redirecting readlink itself
            // would change the very fd being probed.
            "exec 4>&1 5>&2; readlink /proc/self/fd/4 > \"$1\"; readlink /proc/self/fd/5 > \"$2\"; echo e4-marker >&2",
            "sh",
        ]);
        command.arg(&out1).arg(&out2);
        configure(&mut command);
        assert!(command.status().unwrap().success());
        let targets = (
            std::fs::read_to_string(&out1).unwrap(),
            std::fs::read_to_string(&out2).unwrap(),
        );
        let _ = std::fs::remove_file(&out1);
        let _ = std::fs::remove_file(&out2);
        (targets.0.trim().to_owned(), targets.1.trim().to_owned())
    }

    #[test]
    fn linux_runtime_child_inherits_stderr_and_keeps_stdout_null() {
        // Control: the probe discriminates /dev/null from an inherited fd.
        let (stdout, stderr) = fd_targets(|command| {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        });
        assert_eq!(stdout, "/dev/null");
        assert_eq!(stderr, "/dev/null", "control child must have null stderr");
        // The runtime configuration: stdout null, stderr inherited (never
        // /dev/null), so panics and eprintln! reach the app's stderr.
        let (stdout, stderr) = fd_targets(configure_runtime_stdio);
        assert_eq!(stdout, "/dev/null");
        assert_ne!(
            stderr, "/dev/null",
            "runtime child stderr must be inherited"
        );
        assert!(!stderr.is_empty(), "inherited stderr target must resolve");
    }
}
