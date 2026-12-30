//! The app-side end of the control socket, portable across the desktop hosts.
//!
//! [`Listener::spawn`] binds the socket, authenticates each peer, validates the
//! frame through the bridge request parser, allowlists the command and hands
//! the request to the host callback. The host answers by sending the
//! serialized bridge `Reply` JSON on `Pending::reply`; this module wraps it and
//! closes the connection.

use std::{
    collections::HashSet,
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde::Deserialize;
use zeroize::Zeroizing;

const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(130);
/// How long a helper install/remove reply may take: the app defers that
/// reply until the operation finishes (its actor expiry is 599 s), so
/// those two commands get this bound instead of the flat one above. One
/// connection thread waits at most this long for such a reply.
const COMPONENT_REPLY_TIMEOUT: Duration = Duration::from_secs(610);
/// Threads serving connections at once; the next peer is told `busy`.
const MAX_CONNECTIONS: usize = 16;

/// One accepted request, handed to the host callback.
pub struct Pending {
    /// The request id, already validated by the bridge parser.
    pub id: String,
    /// The inner bridge `Request` JSON exactly as it arrived. Zeroizing:
    /// a `save_secrets` body carries the secret in plain text, and this
    /// process is long-lived, so the buffer is wiped when it is spent —
    /// the same rule the WebView path applies at its edge.
    pub body: Zeroizing<String>,
    /// Where the host sends the serialized bridge `Reply` JSON.
    pub reply: SyncSender<String>,
}

/// A bound control socket and its accept thread.
pub struct Listener {
    path: PathBuf,
    identity: (u64, u64),
    stop: Arc<AtomicBool>,
    state: Arc<ListenerState>,
    accept: Option<JoinHandle<()>>,
}

/// How long dropping the listener waits for connection threads to finish
/// writing their replies before unlinking the socket. Bounded so a peer
/// still waiting on a host answer cannot hold the app's exit open.
const STOP_WAIT: Duration = Duration::from_secs(1);

impl Listener {
    /// Binds `path` and starts one accept thread.
    ///
    /// A stale socket file (nobody listening) is replaced; a live one is left
    /// alone and reported as `AddrInUse`. `submit` receives every allowed
    /// request; the host sends the reply JSON on `Pending::reply`.
    pub fn spawn(path: &Path, submit: impl Fn(Pending) + Send + 'static) -> io::Result<Listener> {
        spawn_with(path, crate::helper::local_socket::peer_uid, submit)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        // A reply already handed to a connection thread (the host's exit
        // path: deliver, then stop, then the loop ends the process) must
        // reach its client before the process can end it: wait, bounded,
        // for the in-flight connections to write and flush. A connection
        // thread drops its slot only when it returns, after its write.
        let deadline = Instant::now() + STOP_WAIT;
        while self.state.connections.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        // Unlink only the socket this listener bound: a replacement path at
        // the same name belongs to whoever created it.
        let ours = fs::symlink_metadata(&self.path)
            .map(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
            .unwrap_or(false);
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn spawn_with<U, S>(path: &Path, peer_uid: U, submit: S) -> io::Result<Listener>
where
    U: Fn(&UnixStream) -> io::Result<u32> + Send + Sync + 'static,
    S: Fn(Pending) + Send + 'static,
{
    let path = std::path::absolute(path)?;
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    ensure_private_directory(parent)?;
    let listener = bind_private_socket(&path)?;
    let metadata = fs::symlink_metadata(&path)?;
    let identity = (metadata.dev(), metadata.ino());
    let listener = Arc::new(listener);
    let stop = Arc::new(AtomicBool::new(false));
    let state = Arc::new(ListenerState {
        inflight: Mutex::new(HashSet::new()),
        connections: AtomicUsize::new(0),
    });
    let state_dir = state.clone();
    let listener_state = state.clone();
    let accept_listener = listener.clone();
    let accept_stop = stop.clone();
    let peer_uid = Arc::new(peer_uid);
    // The callback runs from the connection threads; the lock is held only for
    // the hand-off itself, never for the reply wait.
    let submit = Arc::new(Mutex::new(submit));
    // SAFETY: geteuid has no memory preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let accept = thread::Builder::new()
        .name("vpnt-ctl-listener".to_owned())
        .spawn(move || {
            accept_loop(
                &accept_listener,
                &accept_stop,
                euid,
                &peer_uid,
                &submit,
                &state_dir,
            );
        });
    let accept = match accept {
        Ok(accept) => accept,
        Err(error) => {
            let _ = fs::remove_file(&path);
            return Err(error);
        }
    };
    Ok(Listener {
        path: path.clone(),
        identity,
        stop,
        state: listener_state,
        accept: Some(accept),
    })
}

struct ListenerState {
    inflight: Mutex<HashSet<String>>,
    connections: AtomicUsize,
}

/// Releases its in-flight id on every exit path, panic included.
struct InflightGuard<'a> {
    state: &'a ListenerState,
    id: String,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut inflight) = self.state.inflight.lock() {
            inflight.remove(&self.id);
        }
    }
}

/// Releases its connection slot on every exit path, panic included.
struct ConnectionGuard {
    state: Arc<ListenerState>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.state.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Creates the socket directory with mode 0700, refusing one that another user
/// owns or that group/other can reach. The single-instance lock lives in
/// this same directory, so it reuses this check instead of copying it.
pub(crate) fn ensure_private_directory(directory: &Path) -> io::Result<()> {
    // SAFETY: geteuid has no memory preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let refuse = |metadata: &fs::Metadata| {
        !metadata.is_dir() || metadata.uid() != euid || metadata.mode() & 0o077 != 0
    };
    match fs::symlink_metadata(directory) {
        Ok(metadata) if refuse(&metadata) => Err(io::ErrorKind::PermissionDenied.into()),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match fs::DirBuilder::new().mode(0o700).create(directory) {
                Ok(()) => fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?,
                // Another copy opening at the same time created it first: the
                // same checks below decide whether it can be used.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let metadata = fs::symlink_metadata(directory)?;
            if refuse(&metadata) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Binds the socket, replacing a stale socket file but never a live listener.
fn bind_private_socket(path: &Path) -> io::Result<UnixListener> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            match UnixStream::connect(path) {
                // A peer answers: a second app instance must not steal it.
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error)
                    if !matches!(
                        error.raw_os_error(),
                        Some(libc::ECONNREFUSED) | Some(libc::ENOENT)
                    ) =>
                {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
                Err(_) => {}
            }
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // No process-wide umask: the socket is bound inside a directory only
    // this uid can reach, and the chmod below fixes its mode at 0600.
    let listener = UnixListener::bind(path)?;
    if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

fn accept_loop<U, S>(
    listener: &UnixListener,
    stop: &AtomicBool,
    euid: u32,
    peer_uid: &Arc<U>,
    submit: &Arc<Mutex<S>>,
    state: &Arc<ListenerState>,
) where
    U: Fn(&UnixStream) -> io::Result<u32> + Send + Sync + 'static,
    S: Fn(Pending) + Send + 'static,
{
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                // Cap live connection threads: past the limit the peer is
                // told `busy` and closed, with no thread spawned.
                if state.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    state.connections.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(REQUEST_READ_TIMEOUT));
                    let _ = write_error(&stream, "busy");
                    continue;
                }
                let slot = ConnectionGuard {
                    state: state.clone(),
                };
                let peer_uid = peer_uid.clone();
                let submit = submit.clone();
                let state = state.clone();
                // A connection that panics or stalls only costs its own thread.
                let _ = thread::Builder::new()
                    .name("vpnt-ctl-connection".to_owned())
                    .spawn(move || {
                        let _slot = slot;
                        handle_connection(
                            stream,
                            euid,
                            peer_uid.as_ref(),
                            submit.as_ref(),
                            state.as_ref(),
                        )
                    });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

fn handle_connection<U, S>(
    stream: UnixStream,
    euid: u32,
    peer_uid: &U,
    submit: &Mutex<S>,
    state: &ListenerState,
) where
    U: Fn(&UnixStream) -> io::Result<u32>,
    S: Fn(Pending),
{
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(REQUEST_READ_TIMEOUT));
    // One absolute deadline for the whole request line, from accept: a peer
    // sending one byte at a time is still cut off when it expires, because
    // each read is bounded by the time remaining, not a fresh allowance.
    let deadline = Instant::now() + REQUEST_READ_TIMEOUT;
    // Only the same user may talk; a mismatch or a failure closes silently.
    if !matches!(peer_uid(&stream), Ok(uid) if uid == euid) {
        return;
    }
    let line = match crate::ctl::read_line_deadline_zeroizing(
        &mut (&stream),
        crate::ctl::MAX_FRAME,
        deadline,
        &mut |remaining| stream.set_read_timeout(Some(remaining)),
    ) {
        Ok(line) => line,
        Err(crate::ctl::FrameError::TooLarge) => {
            let _ = write_error(&stream, "frame_too_large");
            return;
        }
        Err(crate::ctl::FrameError::Timeout) => {
            let _ = write_error(&stream, "timeout");
            return;
        }
        Err(crate::ctl::FrameError::Io(_)) => {
            let _ = write_error(&stream, "invalid_request");
            return;
        }
    };
    let body = match serde_json::from_str::<WireRequest>(&line) {
        Ok(envelope) if envelope.protocol == crate::ctl::PROTOCOL => {
            Zeroizing::new(envelope.request.get().to_owned())
        }
        _ => {
            let _ = write_error(&stream, "invalid_request");
            return;
        }
    };
    // The envelope copy is spent once the body slice is taken; the body
    // copy is the one handed on and wiped when the router is done with it.
    drop(line);
    let request = match crate::bridge::parse_request(body.as_str()) {
        Ok(request) => request,
        Err(_) => {
            let _ = write_error(&stream, "invalid_request");
            return;
        }
    };
    if !allowed(&request.command) {
        let _ = write_error(&stream, "command_not_allowed");
        return;
    }
    let id = request.id;
    // One reply per id: a second in-flight request with the same id could
    // otherwise have its answer delivered to the first client.
    let inserted = match state.inflight.lock() {
        Ok(mut inflight) => inflight.insert(id.clone()),
        Err(_) => false,
    };
    if !inserted {
        let _ = write_error(&stream, "invalid_request");
        return;
    }
    // The id leaves the registry when this guard drops, whatever path the
    // host callback or the reply wait takes from here, panic included.
    let _inflight = InflightGuard {
        state,
        id: id.clone(),
    };
    let (reply, replies) = mpsc::sync_channel::<String>(1);
    {
        let submit = submit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        submit(Pending {
            id: id.clone(),
            body,
            reply,
        });
    }
    match replies.recv_timeout(reply_timeout(&request.command)) {
        Ok(reply) => match crate::ctl::reply_frame(&reply) {
            Ok(frame) => {
                let _ = crate::ctl::write_line(&mut (&stream), &frame);
            }
            Err(()) => {
                let _ = write_error(&stream, "frame_too_large");
            }
        },
        // The host dropped its sender without answering.
        Err(RecvTimeoutError::Disconnected) => {}
        Err(RecvTimeoutError::Timeout) => {
            let _ = write_error(&stream, "timeout");
        }
    }
}

fn write_error(stream: &UnixStream, code: &str) -> io::Result<()> {
    let mut writer = stream;
    crate::ctl::write_line(&mut writer, &crate::ctl::error_frame(code))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest<'a> {
    protocol: u32,
    // Borrowed from the line, never materialised: a `save_secrets` request
    // would otherwise build a plain `serde_json::Value` tree holding the
    // secret in ordinary strings. The raw text is exactly the value serde
    // validated, whatever the key order or spacing.
    #[serde(borrow)]
    request: &'a serde_json::value::RawValue,
}

/// The reply wait for one parsed command: helper install/remove replies
/// are deferred until the operation completes, everything else answers
/// within the flat bound. Chosen from the command already parsed above;
/// the wire carries no timeout.
fn reply_timeout(command: &crate::bridge::Command) -> Duration {
    match command {
        crate::bridge::Command::InstallHelper {} | crate::bridge::Command::RemoveHelper {} => {
            COMPONENT_REPLY_TIMEOUT
        }
        _ => REPLY_TIMEOUT,
    }
}

/// A confirmation of an update that turns no VPN off: an agent never does it
/// this way.
pub(crate) fn confirms_without_vpns(command: &crate::bridge::Command) -> bool {
    matches!(
        command,
        crate::bridge::Command::ConfirmUpdate { confirmed_ids, .. } if confirmed_ids.is_empty()
    )
}

/// Only these bridge commands may cross the socket.
fn allowed(command: &crate::bridge::Command) -> bool {
    matches!(
        command,
        crate::bridge::Command::GetSnapshot {}
            | crate::bridge::Command::Connect { .. }
            | crate::bridge::Command::Disconnect { .. }
            | crate::bridge::Command::SaveProfile { .. }
            | crate::bridge::Command::SaveSecrets { .. }
            | crate::bridge::Command::InspectOvpn { .. }
            | crate::bridge::Command::ListCertificates { .. }
            | crate::bridge::Command::DisconnectAll {}
            | crate::bridge::Command::Reconnect { .. }
            | crate::bridge::Command::Probe { .. }
            | crate::bridge::Command::RemoveProfile { .. }
            | crate::bridge::Command::SetPreferences { .. }
            | crate::bridge::Command::Dismiss { .. }
            | crate::bridge::Command::InstallHelper {}
            | crate::bridge::Command::RemoveHelper {}
            | crate::bridge::Command::RequestQuit { .. }
            | crate::bridge::Command::CheckUpdate {}
            | crate::bridge::Command::SetUpdateMode { .. }
            | crate::bridge::Command::InstallUpdate { .. }
            | crate::bridge::Command::CancelUpdate {}
    ) || {
        // The show-panel variant exists only on Linux, like its host
        // handler; a second copy uses it over the local channel only.
        #[cfg(target_os = "linux")]
        {
            matches!(command, crate::bridge::Command::ShowPanel {})
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    } || confirms_without_vpns(command)
        || {
            // The route-inspect variant exists only on Linux, like its broker arm.
            #[cfg(target_os = "linux")]
            {
                matches!(command, crate::bridge::Command::InspectOvpnRoute { .. })
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A private root under the system temp directory, removed when the test
    /// ends (including when an assertion panics).
    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            // Short on every host: a macOS temp_dir() would push the socket
            // path past the 104-byte `sun_path` limit.
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let _ = label;
            let path = PathBuf::from("/tmp").join(format!(
                "vcl{}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                nanos % 1_000_000
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }

        fn socket(&self) -> PathBuf {
            self.path.join(crate::identifiers::APP).join("ctl.sock")
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn request(id: &str, command: &str) -> String {
        format!(r#"{{"protocol":1,"request":{{"id":"{id}","command":{command}}}}}"#)
    }

    fn connect(path: &Path) -> UnixStream {
        let stream = UnixStream::connect(path).expect("the listener must be reachable");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }

    fn send(stream: &UnixStream, line: &str) {
        let mut writer = stream;
        crate::ctl::write_line(&mut writer, line).unwrap();
    }

    fn receive(stream: &UnixStream) -> String {
        let mut reader = stream;
        // Replies travel under the reply limit, not the request limit.
        crate::ctl::read_line_limited(&mut reader, crate::ctl::MAX_REPLY_FRAME)
            .expect("one reply line")
    }

    fn unreachable_submit(pending: Pending) {
        let _ = pending.reply.send(String::from(r#"{"id":"ignored"}"#));
    }

    #[test]
    fn same_uid_round_trip_hands_the_request_and_reply_over() {
        let root = TempRoot::new("round-trip");
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&received);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            recorded
                .lock()
                .unwrap()
                .push((pending.id.clone(), (*pending.body).clone()));
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[]}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let stream = connect(listener.path());
        // Id before command: the body must arrive in the order it was sent,
        // never re-encoded.
        send(
            &stream,
            &request("ctl-test-1", r#"{"type":"get_snapshot"}"#),
        );
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"reply":{"id":"ctl-test-1","snapshot":{"demo":false,"vpns":[]}}}"#
        );
        let received = received.lock().unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].0, "ctl-test-1");
        assert_eq!(
            received[0].1,
            r#"{"id":"ctl-test-1","command":{"type":"get_snapshot"}}"#
        );
    }

    #[test]
    fn pending_body_is_a_zeroizing_string() {
        // Compile-level pin: handing a `save_secrets` body to the host must
        // stay in a buffer that wipes itself, never a plain `String`.
        let (reply, _replies) = mpsc::sync_channel(1);
        let pending = Pending {
            id: "ctl-test-types".to_owned(),
            body: Zeroizing::new("fixture-body".to_owned()),
            reply,
        };
        let body: &Zeroizing<String> = &pending.body;
        assert_eq!(body.as_str(), "fixture-body");
    }

    #[test]
    fn a_request_body_with_spaces_around_the_colon_is_handed_over_verbatim() {
        // The raw slice path: whitespace before the value is not part of
        // the body, and the rest arrives byte for byte.
        let root = TempRoot::new("spaced-request");
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&received);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            recorded.lock().unwrap().push((*pending.body).clone());
            let _ = pending.reply.send(format!(r#"{{"id":"{}"}}"#, pending.id));
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            r#"{"protocol":1,"request" : {"id":"ctl-test-spaced","command":{"type":"get_snapshot"}}}"#,
        );
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"reply":{"id":"ctl-test-spaced"}}"#
        );
        let received = received.lock().unwrap();
        assert_eq!(
            received[0],
            r#"{"id":"ctl-test-spaced","command":{"type":"get_snapshot"}}"#
        );
    }

    #[test]
    fn envelope_shapes_are_judged_by_serde_and_never_smuggle_a_command() {
        // The body is the exact value serde validated: key order, spacing and
        // escaped key names are accepted; duplicates, extra keys, a non-object
        // request and a nested "request" token are refused or stay inert.
        let root = TempRoot::new("envelope-shapes");
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&received);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            recorded.lock().unwrap().push((*pending.body).clone());
            let _ = pending.reply.send(format!(r#"{{"id":"{}"}}"#, pending.id));
        })
        .unwrap();
        let snapshot = r#"{"id":"ctl-test-shape","command":{"type":"get_snapshot"}}"#;
        let accepted = [
            format!(r#"{{"request":{snapshot},"protocol":1}}"#),
            format!("{{ \"protocol\" : 1 , \"request\" :\t{snapshot} }} \r"),
            format!(r#"{{"protocol":1,"\u0072equest":{snapshot}}}"#),
        ];
        for line in &accepted {
            let stream = connect(listener.path());
            send(&stream, line);
            assert_eq!(
                receive(&stream),
                r#"{"protocol":1,"reply":{"id":"ctl-test-shape"}}"#,
                "{line}"
            );
        }
        let refused = [
            format!(r#"{{"protocol":1,"request":{snapshot},"request":{snapshot}}}"#),
            format!(r#"{{"protocol":1,"request":{snapshot},"extra":true}}"#),
            r#"{"protocol":1,"request":[1]}"#.to_owned(),
            r#"{"protocol":1,"request":null}"#.to_owned(),
            r#"{"protocol":1,"\u0072equest":{"x":{"request":{"id":"ctl-test-q","command":{"type":"request_quit"}}}}}"#.to_owned(),
        ];
        for line in &refused {
            let stream = connect(listener.path());
            send(&stream, line);
            assert_eq!(
                receive(&stream),
                r#"{"protocol":1,"error":"invalid_request"}"#,
                "{line}"
            );
        }
        let received = received.lock().unwrap();
        assert_eq!(received.len(), accepted.len());
        assert!(received.iter().all(|body| body == snapshot), "{received:?}");
    }

    #[test]
    fn a_foreign_peer_uid_gets_no_reply() {
        let root = TempRoot::new("foreign-uid");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = spawn_with(
            &root.socket(),
            |_: &UnixStream| Ok(u32::MAX),
            move |pending: Pending| {
                calls.fetch_add(1, Ordering::SeqCst);
                unreachable_submit(pending);
            },
        )
        .unwrap();
        let stream = connect(listener.path());
        let mut writer = &stream;
        // The server may close before the request is fully written.
        if let Err(error) = crate::ctl::write_line(
            &mut writer,
            &request("ctl-test-2", r#"{"type":"get_snapshot"}"#),
        ) {
            assert_eq!(
                error.kind(),
                io::ErrorKind::BrokenPipe,
                "unexpected error: {error}"
            );
        }
        let mut reader = &stream;
        let mut buffer = [0u8; 64];
        // A close with unread bytes still buffered arrives as a reset; either
        // way no reply line may come back.
        match reader.read(&mut buffer) {
            Ok(0) => {}
            Ok(read) => panic!("the foreign peer must be closed without a reply, got {read} bytes"),
            Err(error) => assert_eq!(
                error.kind(),
                io::ErrorKind::ConnectionReset,
                "unexpected error: {error}"
            ),
        }
        assert_eq!(submitted.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_command_outside_the_allowlist_never_reaches_the_host() {
        let root = TempRoot::new("allowlist");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            calls.fetch_add(1, Ordering::SeqCst);
            unreachable_submit(pending);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(&stream, &request("ctl-test-3", r#"{"type":"quit"}"#));
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"error":"command_not_allowed"}"#
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn request_quit_is_allowed_and_its_reply_reaches_the_client() {
        let root = TempRoot::new("request-quit");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            calls.fetch_add(1, Ordering::SeqCst);
            let reply = format!(r#"{{"id":"{}","quit":{{"type":"exit"}}}}"#, pending.id);
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request("ctl-test-quit", r#"{"type":"request_quit"}"#),
        );
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"reply":{"id":"ctl-test-quit","quit":{"type":"exit"}}}"#
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_socket_takes_the_update_commands_and_refuses_the_ones_of_the_window() {
        let root = TempRoot::new("update");
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            let reply = format!(r#"{{"id":"{}"}}"#, pending.id);
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let refused = r#"{"protocol":1,"error":"command_not_allowed"}"#;
        let taken = r#"{"protocol":1,"reply":{"id":"ctl-test-update"}}"#;
        for (command, expected) in [
            (r#"{"type":"check_update"}"#, taken),
            (r#"{"type":"set_update_mode","mode":"off"}"#, taken),
            (r#"{"type":"open_release"}"#, refused),
            (r#"{"type":"snooze_update","version":"0.6.1"}"#, refused),
            (r#"{"type":"set_draft","open":true}"#, refused),
            (r#"{"type":"install_update","version":"0.6.1"}"#, taken),
            (r#"{"type":"cancel_update"}"#, taken),
            (
                r#"{"type":"confirm_update","version":"0.6.1","confirmed_ids":[]}"#,
                taken,
            ),
            // An agent never turns a VPN off this way.
            (
                r#"{"type":"confirm_update","version":"0.6.1","confirmed_ids":["one"]}"#,
                refused,
            ),
        ] {
            let stream = connect(listener.path());
            send(&stream, &request("ctl-test-update", command));
            assert_eq!(receive(&stream), expected, "{command}");
        }
    }

    #[test]
    fn the_new_ctl_commands_are_allowed_and_reach_the_host() {
        let root = TempRoot::new("new-verbs");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            calls.fetch_add(1, Ordering::SeqCst);
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[]}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        for (index, command) in [
            r#"{"type":"disconnect_all"}"#,
            r#"{"type":"reconnect","id":"fixture-a"}"#,
            r#"{"type":"probe","id":"fixture-a"}"#,
            r#"{"type":"remove_profile","id":"fixture-a"}"#,
            r#"{"type":"save_secrets","id":"fixture-a","password":"fixture-password","psk":""}"#,
            r#"{"type":"inspect_ovpn","content":"remote vpn.example.test 1194\n<ca>\nFAKE-CA\n</ca>\n"}"#,
            r#"{"type":"list_certificates","module":"/fixture/module.so"}"#,
            r#"{"type":"dismiss","id":"fixture-a","state":"dropped","log_len":1,"last_timestamp":7}"#,
            r#"{"type":"install_helper"}"#,
            r#"{"type":"remove_helper"}"#,
            r#"{"type":"set_preferences","preferences":{"interval":30,"notify":false,"reconnect":true,"startup":false}}"#,
        ]
        .iter()
        .enumerate()
        {
            let stream = connect(listener.path());
            let id = format!("ctl-test-new-{index}");
            send(&stream, &request(&id, command));
            let expected = format!(
                r#"{{"protocol":1,"reply":{{"id":"{id}","snapshot":{{"demo":false,"vpns":[]}}}}}}"#
            );
            assert_eq!(receive(&stream), expected, "{command}");
        }
        assert_eq!(submitted.load(Ordering::SeqCst), 11);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn show_panel_is_allowed_and_reaches_the_host() {
        let root = TempRoot::new("show-panel");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            calls.fetch_add(1, Ordering::SeqCst);
            let reply = format!(r#"{{"id":"{}"}}"#, pending.id);
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request("ctl-test-show", r#"{"type":"show_panel"}"#),
        );
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"reply":{"id":"ctl-test-show"}}"#
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 1);
        // Extra fields are refused by the bridge parser before the allowlist.
        let stream = connect(listener.path());
        send(
            &stream,
            &request("ctl-test-show-extra", r#"{"type":"show_panel","extra":1}"#),
        );
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"error":"invalid_request"}"#
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn helper_component_commands_get_the_long_reply_timeout() {
        assert_eq!(
            reply_timeout(&crate::bridge::Command::InstallHelper {}),
            Duration::from_secs(610)
        );
        assert_eq!(
            reply_timeout(&crate::bridge::Command::RemoveHelper {}),
            Duration::from_secs(610)
        );
        assert_eq!(
            reply_timeout(&crate::bridge::Command::GetSnapshot {}),
            Duration::from_secs(130)
        );
        assert_eq!(
            reply_timeout(&crate::bridge::Command::DisconnectAll {}),
            REPLY_TIMEOUT
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inspect_ovpn_route_is_allowed_and_reaches_the_host() {
        let root = TempRoot::new("inspect-route");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            calls.fetch_add(1, Ordering::SeqCst);
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[]}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request(
                "ctl-test-route",
                r#"{"type":"inspect_ovpn_route","id":"fixture-b","destination":"192.0.2.1"}"#,
            ),
        );
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"reply":{"id":"ctl-test-route","snapshot":{"demo":false,"vpns":[]}}}"#
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn stop_waits_for_a_reply_still_being_answered_and_gives_up_after_its_bound() {
        // A connection still waiting on its host answer keeps the stop open
        // until the answer is written (the exit reply on its way), and an
        // answer that never comes holds the stop for the bound, not longer.
        let root = TempRoot::new("stop-wait");
        let slot: Arc<Mutex<Option<Pending>>> = Arc::new(Mutex::new(None));
        let captured = Arc::clone(&slot);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            *captured.lock().unwrap() = Some(pending);
        })
        .unwrap();
        let held = |id: &str| {
            let stream = connect(listener.path());
            send(&stream, &request(id, r#"{"type":"get_snapshot"}"#));
            for _ in 0..500 {
                if slot.lock().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let pending = slot
                .lock()
                .unwrap()
                .take()
                .expect("the request must reach the host");
            (stream, pending)
        };
        let (late_stream, late) = held("ctl-test-late");
        let answer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            let reply = format!(r#"{{"id":"{}"}}"#, late.id);
            let _ = late.reply.send(reply);
        });
        let started = Instant::now();
        drop(listener);
        let waited = started.elapsed();
        answer.join().unwrap();
        assert!(
            waited >= Duration::from_millis(250),
            "stop returned after {waited:?}, before the late answer was written"
        );
        assert!(
            waited < STOP_WAIT + Duration::from_millis(500),
            "{waited:?}"
        );
        late_stream.set_nonblocking(true).unwrap();
        let mut reader = &late_stream;
        assert_eq!(
            crate::ctl::read_line_limited(&mut reader, crate::ctl::MAX_REPLY_FRAME).unwrap(),
            r#"{"protocol":1,"reply":{"id":"ctl-test-late"}}"#
        );

        let root = TempRoot::new("stop-bound");
        let slot: Arc<Mutex<Option<Pending>>> = Arc::new(Mutex::new(None));
        let captured = Arc::clone(&slot);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            *captured.lock().unwrap() = Some(pending);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request("ctl-test-never", r#"{"type":"get_snapshot"}"#),
        );
        for _ in 0..500 {
            if slot.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _never = slot
            .lock()
            .unwrap()
            .take()
            .expect("the request must reach the host");
        let started = Instant::now();
        drop(listener);
        let waited = started.elapsed();
        assert!(waited >= STOP_WAIT, "{waited:?}");
        assert!(
            waited < STOP_WAIT + Duration::from_millis(500),
            "{waited:?}"
        );
        drop(stream);
    }

    #[test]
    fn a_reply_handed_off_before_stop_is_fully_readable_after_the_listener_drops() {
        // The delivery-before-exit contract at the listener level: the host
        // has sent its reply and immediately stops the listener (the way
        // `ctl::stop` precedes the loop exit). The stop must not return
        // until the connection thread has written the frame, so the client
        // reads the whole line at once, not a later partial write.
        let root = TempRoot::new("deliver-before-stop");
        let slot: Arc<Mutex<Option<Pending>>> = Arc::new(Mutex::new(None));
        let captured = Arc::clone(&slot);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            *captured.lock().unwrap() = Some(pending);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request(
                "ctl-test-quit-stop",
                r#"{"type":"request_quit","confirmed_ids":["fixture-a"]}"#,
            ),
        );
        // Wait until the listener handed the request to the host.
        for _ in 0..500 {
            if slot.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let pending = slot
            .lock()
            .unwrap()
            .take()
            .expect("the request must reach the host");
        let reply = format!(r#"{{"id":"{}","quit":{{"type":"exit"}}}}"#, pending.id);
        pending.reply.send(reply).unwrap();
        // Stop at once, before reading anything.
        drop(listener);
        // Reading without blocking proves the frame was already written when
        // the stop returned: a stop that returns early leaves the client
        // waiting on a write that may never come once the process exits.
        stream.set_nonblocking(true).unwrap();
        let mut reader = &stream;
        assert_eq!(
            crate::ctl::read_line_limited(&mut reader, crate::ctl::MAX_REPLY_FRAME).unwrap(),
            r#"{"protocol":1,"reply":{"id":"ctl-test-quit-stop","quit":{"type":"exit"}}}"#
        );
    }

    #[test]
    fn malformed_json_is_refused() {
        let root = TempRoot::new("malformed");
        let listener = Listener::spawn(&root.socket(), unreachable_submit).unwrap();
        for line in [
            "{not json}",
            r#"{"request":{"id":"ctl-test-4","command":{"type":"get_snapshot"}}}"#,
            r#"{"protocol":2,"request":{"id":"ctl-test-4","command":{"type":"get_snapshot"}}}"#,
            r#"{"protocol":1,"request":{"id":"ctl-test-4","command":{"type":"get_snapshot","extra":1}}}"#,
            r#"{"protocol":1,"request":{},"extra":1}"#,
        ] {
            let stream = connect(listener.path());
            send(&stream, line);
            assert_eq!(
                receive(&stream),
                r#"{"protocol":1,"error":"invalid_request"}"#,
                "{line}"
            );
        }
    }

    #[test]
    fn a_frame_over_the_limit_is_refused() {
        let root = TempRoot::new("oversize");
        let submitted = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&submitted);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            calls.fetch_add(1, Ordering::SeqCst);
            unreachable_submit(pending);
        })
        .unwrap();
        let stream = connect(listener.path());
        let mut writer = &stream;
        writer
            .write_all(&vec![b'a'; crate::ctl::MAX_FRAME])
            .unwrap();
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"error":"frame_too_large"}"#
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_duplicate_in_flight_id_is_refused() {
        let root = TempRoot::new("duplicate");
        let slot: Arc<Mutex<Option<Pending>>> = Arc::new(Mutex::new(None));
        let captured = Arc::clone(&slot);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            *captured.lock().unwrap() = Some(pending);
        })
        .unwrap();
        let first = connect(listener.path());
        let line = request("ctl-test-dup", r#"{"type":"get_snapshot"}"#);
        send(&first, &line);
        // Wait until the listener took the first request, so its id is in flight.
        for _ in 0..500 {
            if slot.lock().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            slot.lock().unwrap().is_some(),
            "the first request must reach the host"
        );
        let second = connect(listener.path());
        send(&second, &line);
        assert_eq!(
            receive(&second),
            r#"{"protocol":1,"error":"invalid_request"}"#
        );
        // Releasing the host's sender ends the first connection.
        *slot.lock().unwrap() = None;
        drop(first);
    }

    #[test]
    fn a_client_that_never_sends_a_newline_is_answered_after_the_read_deadline() {
        let root = TempRoot::new("read-deadline");
        let listener = Listener::spawn(&root.socket(), unreachable_submit).unwrap();
        let stream = connect(listener.path());
        // The listener answers once its own 5 s request deadline expires.
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut writer = &stream;
        writer.write_all(b"{\"protocol\":1").unwrap();
        assert_eq!(receive(&stream), r#"{"protocol":1,"error":"timeout"}"#);
    }

    #[test]
    fn the_bridge_id_limit_is_enforced_on_the_socket() {
        let root = TempRoot::new("id-limit");
        let listener = Listener::spawn(&root.socket(), |pending: Pending| {
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[]}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let longest = "a".repeat(64);
        let stream = connect(listener.path());
        send(&stream, &request(&longest, r#"{"type":"get_snapshot"}"#));
        assert!(
            receive(&stream).contains(&longest),
            "a 64-character id must be accepted"
        );
        let over = "a".repeat(65);
        let stream = connect(listener.path());
        send(&stream, &request(&over, r#"{"type":"get_snapshot"}"#));
        assert_eq!(
            receive(&stream),
            r#"{"protocol":1,"error":"invalid_request"}"#
        );
    }

    #[test]
    fn a_stale_socket_file_is_replaced() {
        let root = TempRoot::new("stale");
        let path = root.socket();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        // std leaves the socket file behind when the listener is dropped.
        drop(UnixListener::bind(&path).unwrap());
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        let listener = Listener::spawn(&path, |pending: Pending| {
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[]}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request("ctl-test-stale", r#"{"type":"get_snapshot"}"#),
        );
        assert!(receive(&stream).starts_with(r#"{"protocol":1,"reply":"#));
    }

    #[test]
    fn a_live_socket_is_never_stolen() {
        let root = TempRoot::new("live");
        let path = root.socket();
        let first = Listener::spawn(&path, unreachable_submit).unwrap();
        let error = Listener::spawn(&path, unreachable_submit)
            .err()
            .expect("a second listener must be refused");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        drop(first);
    }

    #[test]
    fn drop_unlinks_only_the_socket_it_bound() {
        let root = TempRoot::new("drop-guard");
        let path = root.socket();
        let listener = Listener::spawn(&path, unreachable_submit).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        drop(listener);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
    }

    #[test]
    fn a_successful_spawn_creates_a_0700_directory_and_a_0600_socket() {
        let root = TempRoot::new("fs-modes");
        let listener = Listener::spawn(&root.socket(), unreachable_submit).unwrap();
        let directory = root.socket().parent().unwrap().to_path_buf();
        assert_eq!(
            fs::symlink_metadata(&directory).unwrap().mode() & 0o777,
            0o700,
            "{}",
            directory.display()
        );
        assert_eq!(
            fs::symlink_metadata(listener.path()).unwrap().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn a_group_accessible_existing_directory_is_refused_and_untouched() {
        let root = TempRoot::new("fs-dir-755");
        let directory = root.socket().parent().unwrap().to_path_buf();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        let error = Listener::spawn(&root.socket(), unreachable_submit)
            .err()
            .expect("a 0755 directory must be refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            fs::symlink_metadata(&directory).unwrap().mode() & 0o777,
            0o755,
            "the refused directory must be left untouched"
        );
        assert!(fs::symlink_metadata(root.socket()).is_err());
    }

    #[test]
    fn a_regular_file_at_the_socket_path_is_refused_and_untouched() {
        let root = TempRoot::new("fs-regular");
        let directory = root.socket().parent().unwrap().to_path_buf();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.socket(), b"keep-me").unwrap();
        let error = Listener::spawn(&root.socket(), unreachable_submit)
            .err()
            .expect("a regular file at the socket path must be refused");
        // bind_private_socket refuses every non-socket path as AlreadyExists.
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(root.socket()).unwrap(), b"keep-me");
    }

    #[test]
    fn a_symlink_at_the_socket_path_is_refused_and_its_target_untouched() {
        let root = TempRoot::new("fs-symlink");
        let directory = root.socket().parent().unwrap().to_path_buf();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let target = root.path.join("target.txt");
        fs::write(&target, b"target-bytes").unwrap();
        std::os::unix::fs::symlink(&target, root.socket()).unwrap();
        let error = Listener::spawn(&root.socket(), unreachable_submit)
            .err()
            .expect("a symlink at the socket path must be refused");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let metadata = fs::symlink_metadata(root.socket()).unwrap();
        assert!(metadata.file_type().is_symlink(), "the symlink must remain");
        assert_eq!(fs::read_link(root.socket()).unwrap(), target);
        assert_eq!(fs::read(&target).unwrap(), b"target-bytes");
    }

    #[test]
    fn a_slow_drip_client_is_cut_off_by_the_absolute_deadline() {
        let root = TempRoot::new("slow-drip");
        let listener = Listener::spawn(&root.socket(), unreachable_submit).unwrap();
        let stream = connect(listener.path());
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let started = Instant::now();
        let mut writer = &stream;
        // One byte every 500 ms, never a newline: a per-read timeout would
        // renew itself on every byte and never fire within this window.
        while started.elapsed() < Duration::from_secs(7) {
            if writer.write_all(b"x").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
        // The 20 s read timeout set above still bounds this read: macOS
        // refuses a new timeout (EINVAL) once the peer has closed.
        assert_eq!(receive(&stream), r#"{"protocol":1,"error":"timeout"}"#);
        assert!(
            started.elapsed() < Duration::from_secs(7),
            "the absolute 5 s deadline must answer within 7 s, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_panicking_submit_frees_the_in_flight_id() {
        let root = TempRoot::new("panic-frees-id");
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("the host callback exploded");
            }
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[]}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let line = request("ctl-test-panic", r#"{"type":"get_snapshot"}"#);
        let first = connect(listener.path());
        send(&first, &line);
        // The panicked connection thread ends without a reply.
        let mut reader = &first;
        let mut buffer = [0u8; 64];
        match reader.read(&mut buffer) {
            Ok(0) => {}
            Ok(read) => panic!("the panicked connection must close silently, got {read} bytes"),
            Err(error) => assert_eq!(
                error.kind(),
                io::ErrorKind::ConnectionReset,
                "unexpected error: {error}"
            ),
        }
        // The same id is no longer in flight: it must be served, not refused
        // as a duplicate.
        let second = connect(listener.path());
        send(&second, &line);
        assert_eq!(
            receive(&second),
            r#"{"protocol":1,"reply":{"id":"ctl-test-panic","snapshot":{"demo":false,"vpns":[]}}}"#
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_seventeenth_connection_is_told_busy() {
        let root = TempRoot::new("busy");
        let listener = Listener::spawn(&root.socket(), unreachable_submit).unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let stream = connect(listener.path());
            let mut writer = &stream;
            writer.write_all(b"{").unwrap();
            held.push(stream);
        }
        // Let the accept loop register all sixteen connection threads.
        thread::sleep(Duration::from_millis(300));
        let seventeenth = connect(listener.path());
        seventeenth
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(receive(&seventeenth), r#"{"protocol":1,"error":"busy"}"#);
        drop(seventeenth);
        // More refusals than there are slots: a refusal must not keep one.
        for _ in 0..MAX_CONNECTIONS + 4 {
            let refused = connect(listener.path());
            refused
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            assert_eq!(receive(&refused), r#"{"protocol":1,"error":"busy"}"#);
        }
        drop(held);
        // Closing the held connections ends their threads (each sees EOF),
        // so their slots come back and the next connections are served.
        let deadline = std::time::Instant::now() + Duration::from_secs(7);
        loop {
            let stream = connect(listener.path());
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            send(
                &stream,
                &request("ctl-test-after-busy", r#"{"type":"get_snapshot"}"#),
            );
            let answer = receive(&stream);
            if answer != r#"{"protocol":1,"error":"busy"}"# {
                assert_eq!(answer, r#"{"protocol":1,"reply":{"id":"ignored"}}"#);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "slots never came back"
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn a_reply_over_the_request_limit_but_under_the_reply_limit_goes_through() {
        let root = TempRoot::new("big-reply");
        let listener = Listener::spawn(&root.socket(), move |pending: Pending| {
            let padding = "x".repeat(100_000);
            let reply = format!(
                r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[],"padding":"{padding}"}}}}"#,
                pending.id
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap();
        let stream = connect(listener.path());
        send(
            &stream,
            &request("ctl-test-big-reply", r#"{"type":"get_snapshot"}"#),
        );
        let reply = receive(&stream);
        assert!(
            reply.len() > crate::ctl::MAX_FRAME,
            "the reply must exceed the request limit: {}",
            reply.len()
        );
        let parsed: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(
            parsed["reply"]["snapshot"]["padding"]
                .as_str()
                .unwrap()
                .len(),
            100_000
        );
    }

    #[test]
    fn copies_opening_together_all_accept_the_new_directory() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("vpnt-dir-{}-{nanos}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        for round in 0..200 {
            let directory = base.join(round.to_string());
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                let copies: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            ensure_private_directory(&directory)
                        })
                    })
                    .collect();
                for copy in copies {
                    copy.join().unwrap().unwrap();
                }
            });
        }
        fs::remove_dir_all(&base).unwrap();
    }
}
