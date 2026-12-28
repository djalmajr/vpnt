use super::*;
use crate::helper::server::caller::sudo_uid_matches_peer;
use crate::install::protocol::{FORMAT, Reply, Request};
use std::{
    ffi::OsString,
    io::{Read, Write},
    time::{Duration, Instant},
};

pub(in crate::install::engine) enum Action {
    Remove { sudo_uid: Option<OsString> },
    Enroll { sudo_uid: Option<OsString> },
}

pub(in crate::install::engine) fn serve(
    mut caller: Caller,
    executor: &mut Executor,
    action: Action,
) -> Result<(), Error> {
    caller.stream.set_nonblocking(true).map_err(|_| Error::Io)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    write(
        &mut caller.stream,
        &Reply::Ready {
            format: FORMAT,
            version: crate::identifiers::COMPONENT_VERSION.into(),
        },
        deadline,
    )?;
    let request = (|| {
        let mut bytes = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            if Instant::now() >= deadline {
                return Err(Error::InvalidRequest);
            }
            match caller.stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    bytes.extend_from_slice(&buffer[..n]);
                    if bytes.len() > 4096 {
                        return Err(Error::InvalidRequest);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(_) => return Err(Error::InvalidRequest),
            }
        }
        if bytes.last() != Some(&b'\n')
            || (matches!(action, Action::Enroll { .. }) && !bytes.ends_with(b"}\n"))
        {
            return Err(Error::InvalidRequest);
        }
        let request: Request = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidRequest)?;
        if request.id.is_empty()
            || request.id.len() > 64
            || !request
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidRequest);
        }
        Ok(request)
    })();
    let reply = match request {
        Ok(Request { id }) => {
            let uid = caller.uid;
            // Refuse before the executor opens the store, the controller
            // lock or any privileged program: the account sudo authenticated
            // must be the account that created this socket.
            let identity_matches = match &action {
                Action::Remove { sudo_uid } | Action::Enroll { sudo_uid } => {
                    sudo_uid_matches_peer(uid, sudo_uid.as_deref())
                }
            };
            let result = if !identity_matches {
                Err(Error::PermissionDenied)
            } else {
                match &action {
                    Action::Remove { .. } => executor.remove(uid),
                    Action::Enroll { .. } => executor.enroll(uid),
                }
            };
            match result {
                Ok(outcome) => match action {
                    Action::Remove { .. } => Reply::Removed {
                        id,
                        component_present: outcome.files != 0,
                    },
                    Action::Enroll { .. } => Reply::Enrolled { id, uid },
                },
                Err(error) => Reply::Failed {
                    id: Some(id),
                    error,
                },
            }
        }
        Err(error) => Reply::Failed { id: None, error },
    };
    write(
        &mut caller.stream,
        &reply,
        Instant::now() + Duration::from_secs(5),
    )?;
    drop(caller.stream);
    Ok(())
}
fn write(
    stream: &mut std::os::unix::net::UnixStream,
    reply: &Reply,
    deadline: Instant,
) -> Result<(), Error> {
    let mut bytes = serde_json::to_vec(reply).map_err(|_| Error::Io)?;
    bytes.push(b'\n');
    let mut written = 0;
    while written < bytes.len() {
        if Instant::now() >= deadline {
            return Err(Error::Io);
        }
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(Error::Io),
            Ok(n) => written += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}
