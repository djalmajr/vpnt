//! Runs one system program with fixed arguments, an empty environment and a
//! time limit. No program outlives its call.
use super::Reason;
use std::{
    io::Read,
    os::fd::AsRawFd,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// How often a running program is checked against its deadline and `stop`.
const POLL: Duration = Duration::from_millis(50);

/// Killed and reaped on every way out. Both calls do nothing to a program that
/// was already reaped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn halt(stop: &AtomicBool) -> Result<(), Reason> {
    if stop.load(Ordering::Acquire) {
        return Err(Reason::Stopped);
    }
    Ok(())
}

/// Runs a program whose output does not matter. `failure` is the reason when it
/// does not end well in time.
pub(super) fn run(
    command: &mut Command,
    limit: Duration,
    stop: &AtomicBool,
    failure: Reason,
) -> Result<(), Reason> {
    let child = command.stdout(Stdio::null());
    finish(
        spawn(child, failure)?,
        Instant::now() + limit,
        stop,
        failure,
    )
}

/// The same, handing over what the program prints as it arrives.
pub(super) fn read(
    command: &mut Command,
    limit: Duration,
    stop: &AtomicBool,
    failure: Reason,
    mut take: impl FnMut(&[u8]) -> Result<(), Reason>,
) -> Result<(), Reason> {
    let deadline = Instant::now() + limit;
    let mut running = spawn(command.stdout(Stdio::piped()), failure)?;
    let mut output = running.0.stdout.take().ok_or(failure)?;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        halt(stop)?;
        if Instant::now() >= deadline {
            return Err(failure);
        }
        let mut ready = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live descriptor in one live structure.
        if unsafe { libc::poll(&mut ready, 1, POLL.as_millis() as libc::c_int) } <= 0 {
            // A signal or no data yet: both checks above come again.
            continue;
        }
        match output.read(&mut buffer).map_err(|_| failure)? {
            0 => return finish(running, deadline, stop, failure),
            length => take(&buffer[..length])?,
        }
    }
}

fn spawn(command: &mut Command, failure: Reason) -> Result<Running, Reason> {
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(Running)
        .map_err(|_| failure)
}

fn finish(
    mut running: Running,
    deadline: Instant,
    stop: &AtomicBool,
    failure: Reason,
) -> Result<(), Reason> {
    loop {
        match running.0.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(None) if Instant::now() < deadline => halt(stop)?,
            _ => return Err(failure),
        }
        std::thread::sleep(POLL / 10);
    }
}
