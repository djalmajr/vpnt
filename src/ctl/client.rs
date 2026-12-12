//! The `vpnt ctl` side of the socket: one request line out, one reply line in.

use std::{
    io::{self, Write},
    path::Path,
    time::{Duration, Instant},
};

use crate::helper::local_socket::{Budget, connect_deadline};

/// Why one ctl call did not produce a reply line.
pub(crate) enum ClientError {
    /// No socket, or nobody listening on it.
    NotRunning,
    /// Local I/O or framing failure.
    Io(io::Error),
}

impl ClientError {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::NotRunning => "VPN Tray is not running".to_owned(),
            Self::Io(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                "timed out".to_owned()
            }
            Self::Io(error) => error.to_string(),
        }
    }
}

/// Sends one framed request and reads the framed reply, all inside `timeout`:
/// one absolute deadline bounds the connect, the write and every reply read,
/// so a peer that drips one byte at a time cannot stretch the exchange past
/// the per-command budget.
pub(crate) fn exchange(path: &Path, line: &str, timeout: Duration) -> Result<String, ClientError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ClientError::Io(io::Error::from(io::ErrorKind::TimedOut)))?;
    let budget = Budget::until(deadline, None).map_err(ClientError::Io)?;
    let stream = connect_deadline(path, &budget).map_err(map_connect)?;
    // `connect_deadline` leaves the descriptor nonblocking; the socket
    // timeouts below require blocking mode.
    stream.set_nonblocking(false).map_err(ClientError::Io)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ClientError::Io(io::Error::from(io::ErrorKind::TimedOut)));
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(ClientError::Io)?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(ClientError::Io)?;
    let mut writer = &stream;
    writer
        .write_all(line.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .map_err(ClientError::Io)?;
    let mut reader = &stream;
    crate::ctl::read_line_deadline(
        &mut reader,
        crate::ctl::MAX_REPLY_FRAME,
        deadline,
        &mut |remaining| stream.set_read_timeout(Some(remaining)),
    )
    .map_err(|error| match error {
        crate::ctl::FrameError::TooLarge => ClientError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame_too_large",
        )),
        crate::ctl::FrameError::Timeout => {
            ClientError::Io(io::Error::from(io::ErrorKind::TimedOut))
        }
        crate::ctl::FrameError::Io(error) => ClientError::Io(error),
    })
}

fn map_connect(error: io::Error) -> ClientError {
    match error.kind() {
        // The socket file is missing or nobody is listening on it.
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ClientError::NotRunning,
        _ => ClientError::Io(error),
    }
}
