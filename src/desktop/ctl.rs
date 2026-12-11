//! The host side of the local control channel: a `vpnt ctl` request enters the
//! same actor the WebView's requests do, and its answer goes back on the
//! socket that asked, never to the WebView or the tray.
//!
//! Both desktop hosts include this file (`mod ctl;` in `src/desktop/mod.rs` and
//! `#[path = "../desktop/ctl.rs"] mod ctl;` in `src/desktop_linux/mod.rs`), the
//! way `dismissed.rs` is shared, so the routing contract exists once.

use crate::{
    bridge::{Command, Reply, Request, parse_request},
    ctl::{Listener, Pending},
};
use std::{collections::HashMap, sync::mpsc::SyncSender};

/// Binds the control socket for the running app and forwards every accepted
/// request to `submit`, which hands it to the event loop.
///
/// A missing runtime directory or an occupied socket never stops the app: one
/// line on stderr and the app runs without `vpnt ctl`.
pub(crate) fn start(submit: impl Fn(Pending) + Send + 'static) -> Option<Listener> {
    let path = match crate::ctl::socket_path() {
        Ok(path) => path,
        Err(code) => {
            eprintln!("vpnt: ctl listener unavailable: {code}");
            return None;
        }
    };
    match Listener::spawn(&path, submit) {
        Ok(listener) => Some(listener),
        Err(error) => {
            eprintln!("vpnt: ctl listener unavailable: {error}");
            None
        }
    }
}

/// One map from a request id to the socket waiting for its answer.
#[derive(Default)]
pub(crate) struct Router {
    pending: HashMap<String, SyncSender<String>>,
}

impl Router {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Answers one listener request, forwarding an allowed one to the actor.
    ///
    /// `send` is the host's actor entry (`Backend::send` on Linux,
    /// `Worker::send` on macOS). It is called only for an allowed request whose
    /// id is not already in flight, and its answer is routed by [`Self::route`].
    pub(crate) fn submit(
        &mut self,
        pending: Pending,
        send: impl FnOnce(Request) -> Result<(), ()>,
    ) {
        let Pending { id, body, reply } = pending;
        let request = match parse_request(&body) {
            Ok(request) => request,
            Err(_) => {
                answer(reply, &Reply::error(id, "invalid_request"));
                return;
            }
        };
        // Defense in depth: the listener allowlist refused everything else, and
        // this keeps the host honest if that list ever changes.
        if !allowed(&request.command) {
            answer(reply, &Reply::error(id, "command_not_allowed"));
            return;
        }
        if self.pending.contains_key(&id) {
            answer(reply, &Reply::error(id, "invalid_request"));
            return;
        }
        // Registered before the send: the actor may answer before it returns.
        self.pending.insert(id.clone(), reply);
        if send(request).is_err() {
            // The request never reached the actor: its answer will not arrive,
            // and the entry must not wait for it.
            if let Some(reply) = self.pending.remove(&id) {
                answer(reply, &Reply::error(id, "backend_unavailable"));
            }
        }
    }

    /// Delivers one actor reply to its waiting socket; true when the reply
    /// belongs to `vpnt ctl` and must not reach the WebView, the tray or the
    /// exit path.
    pub(crate) fn route(&mut self, reply: &Reply) -> bool {
        let Some(sender) = self.pending.remove(&reply.id) else {
            return false;
        };
        if let Ok(json) = serde_json::to_string(reply) {
            // A closed channel only ends that one answer; the listener's own
            // deadline closes the connection.
            let _ = sender.try_send(json);
        }
        true
    }
}

/// The only commands that cross the control socket; the listener enforces the
/// same list before the request reaches this host.
fn allowed(command: &Command) -> bool {
    matches!(
        command,
        Command::GetSnapshot {}
            | Command::Connect { .. }
            | Command::Disconnect { .. }
            | Command::SaveProfile { .. }
    )
}

fn answer(sender: SyncSender<String>, reply: &Reply) {
    if let Ok(json) = serde_json::to_string(reply) {
        let _ = sender.try_send(json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, Receiver},
    };

    /// One listener request plus the receiver its answer arrives on.
    fn request(id: &str, command: serde_json::Value) -> (Pending, Receiver<String>) {
        let (reply, replies) = mpsc::sync_channel(1);
        let body = serde_json::json!({"id": id, "command": command}).to_string();
        (
            Pending {
                id: id.to_owned(),
                body,
                reply,
            },
            replies,
        )
    }

    fn request_body(id: &str, body: &str) -> (Pending, Receiver<String>) {
        let (reply, replies) = mpsc::sync_channel(1);
        (
            Pending {
                id: id.to_owned(),
                body: body.to_owned(),
                reply,
            },
            replies,
        )
    }

    fn forwarded(requests: &Arc<Mutex<Vec<Request>>>) -> usize {
        requests.lock().unwrap().len()
    }

    fn recorded() -> Arc<Mutex<Vec<Request>>> {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn reply_line(replies: &Receiver<String>) -> serde_json::Value {
        let line = replies
            .try_recv()
            .expect("the request must be answered by now");
        serde_json::from_str(&line).expect("every answer is one JSON object")
    }

    #[test]
    fn a_submitted_request_is_forwarded_once_and_its_reply_is_delivered_byte_for_byte() {
        let mut router = Router::new();
        let (pending, replies) = request("ctl-test-1", serde_json::json!({"type": "get_snapshot"}));
        let requests = recorded();
        let handle = Arc::clone(&requests);
        router.submit(pending, move |request| {
            handle.lock().unwrap().push(request);
            Ok(())
        });
        assert_eq!(forwarded(&requests), 1);
        assert!(matches!(
            requests.lock().unwrap()[0].command,
            Command::GetSnapshot {}
        ));

        let reply = Reply::from_result("ctl-test-1".to_owned(), Err("not_found"));
        assert!(router.route(&reply));
        assert_eq!(
            replies.try_recv().unwrap(),
            serde_json::to_string(&reply).unwrap()
        );
        // Served once: the entry is gone, so a second answer finds nothing.
        assert!(!router.route(&reply));
        assert!(replies.try_recv().is_err());
    }

    #[test]
    fn a_reply_with_an_unknown_id_is_not_consumed() {
        let mut router = Router::new();
        let (pending, replies) = request("ctl-test-2", serde_json::json!({"type": "get_snapshot"}));
        router.submit(pending, |_request| Ok(()));
        // A WebView reply keeps its own path: the ctl map never eats it.
        assert!(!router.route(&Reply::error("ui-7".to_owned(), "not_found")));
        assert!(!router.route(&Reply::error("ctl-test-9".to_owned(), "not_found")));
        assert!(router.route(&Reply::error("ctl-test-2".to_owned(), "not_found")));
        assert_eq!(reply_line(&replies)["id"], "ctl-test-2");
    }

    #[test]
    fn entries_are_routed_by_id_in_any_order() {
        let mut router = Router::new();
        let (first, first_replies) =
            request("ctl-test-3", serde_json::json!({"type": "get_snapshot"}));
        let (second, second_replies) =
            request("ctl-test-4", serde_json::json!({"type": "get_snapshot"}));
        router.submit(first, |_request| Ok(()));
        router.submit(second, |_request| Ok(()));
        assert!(router.route(&Reply::error("ctl-test-4".to_owned(), "not_found")));
        assert!(router.route(&Reply::error("ctl-test-3".to_owned(), "not_found")));
        assert_eq!(reply_line(&second_replies)["id"], "ctl-test-4");
        assert_eq!(reply_line(&first_replies)["id"], "ctl-test-3");
    }

    #[test]
    fn an_actor_send_failure_answers_backend_unavailable_and_leaves_no_entry() {
        let mut router = Router::new();
        let (pending, replies) = request(
            "ctl-test-5",
            serde_json::json!({"type": "connect", "id": "fixture-a"}),
        );
        router.submit(pending, |_request| Err(()));
        let value = reply_line(&replies);
        assert_eq!(value["id"], "ctl-test-5");
        assert_eq!(value["error"], "backend_unavailable");
        // No entry survives a failed send.
        assert!(!router.route(&Reply::error("ctl-test-5".to_owned(), "not_found")));
    }

    #[test]
    fn a_duplicate_in_flight_id_answers_invalid_request_and_never_reaches_the_actor() {
        let mut router = Router::new();
        let (first, first_replies) =
            request("ctl-test-6", serde_json::json!({"type": "get_snapshot"}));
        router.submit(first, |_request| Ok(()));
        let (second, second_replies) =
            request("ctl-test-6", serde_json::json!({"type": "get_snapshot"}));
        let sends = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&sends);
        router.submit(second, move |_request| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(sends.load(Ordering::SeqCst), 0);
        assert_eq!(reply_line(&second_replies)["error"], "invalid_request");
        // The first request still owns the id and gets its own answer.
        assert!(router.route(&Reply::error("ctl-test-6".to_owned(), "not_found")));
        assert_eq!(reply_line(&first_replies)["id"], "ctl-test-6");
    }

    #[test]
    fn a_disallowed_command_answers_command_not_allowed_and_is_never_forwarded() {
        let mut router = Router::new();
        for command in [
            serde_json::json!({"type": "quit"}),
            serde_json::json!({"type": "request_quit"}),
            serde_json::json!({"type": "install_helper"}),
            serde_json::json!({"type": "hide"}),
            serde_json::json!({"type": "set_demo_state", "id": "fixture-a", "state": "off"}),
            serde_json::json!({"type": "resize", "height": 480}),
        ] {
            let (pending, replies) = request("ctl-test-7", command.clone());
            let sends = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&sends);
            router.submit(pending, move |_request| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            assert_eq!(sends.load(Ordering::SeqCst), 0, "{command}");
            assert_eq!(
                reply_line(&replies)["error"],
                "command_not_allowed",
                "{command}"
            );
        }
        // Nothing was registered, so no reply can be consumed later.
        assert!(!router.route(&Reply::error("ctl-test-7".to_owned(), "not_found")));
    }

    #[test]
    fn an_invalid_request_body_never_reaches_the_actor() {
        let mut router = Router::new();
        for body in [
            "not a request",
            r#"{"id":"ctl-test-8","command":{"type":"unknown"}}"#,
            r#"{"id":"ctl-test-8","command":{"type":"get_snapshot"},"extra":1}"#,
            r#"{"id":"ctl test 8","command":{"type":"get_snapshot"}}"#,
        ] {
            let (pending, replies) = request_body("ctl-test-8", body);
            let sends = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&sends);
            router.submit(pending, move |_request| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            assert_eq!(sends.load(Ordering::SeqCst), 0, "{body}");
            let value = reply_line(&replies);
            assert_eq!(value["id"], "ctl-test-8", "{body}");
            assert_eq!(value["error"], "invalid_request", "{body}");
        }
    }

    #[test]
    fn a_reply_whose_receiver_is_gone_is_consumed_without_growing_the_map() {
        let mut router = Router::new();
        let (pending, replies) =
            request("ctl-test-10", serde_json::json!({"type": "get_snapshot"}));
        router.submit(pending, |_request| Ok(()));
        // The connection closed (its own deadline): the stored sender fails.
        drop(replies);
        assert!(router.route(&Reply::error("ctl-test-10".to_owned(), "not_found")));
        assert!(!router.route(&Reply::error("ctl-test-10".to_owned(), "not_found")));
    }
}

/// The end-to-end contract on the host that can run it: a real actor (demo),
/// the real listener on a temporary socket and the router in between.
#[cfg(all(test, target_os = "linux"))]
mod integration {
    use super::*;
    use crate::desktop::backend::Backend;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
        sync::mpsc,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    /// A private root under the system temp directory, removed with the test.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "vpnt-ctl-host-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn socket(&self) -> PathBuf {
            self.0.join(crate::identifiers::APP).join("ctl.sock")
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_ctl_snapshot_request_answers_from_the_real_actor() {
        let root = TempRoot::new("status");
        let (submit, submitted) = mpsc::channel::<Pending>();
        let listener = Listener::spawn(&root.socket(), move |pending| {
            // The event loop's `UserEvent::Ctl` hand-off, driven inline here.
            let _ = submit.send(pending);
        })
        .expect("the control listener must bind");

        let (replies, answered) = mpsc::channel::<Reply>();
        let backend = Backend::new(true, move |reply| {
            let _ = replies.send(reply);
        })
        .expect("the demo actor must start");
        let mut router = Router::new();

        let path = listener.path().to_path_buf();
        let client = std::thread::spawn(move || {
            crate::ctl::client::exchange(
                &path,
                r#"{"protocol":1,"request":{"id":"ctl-test-status","command":{"type":"get_snapshot"}}}"#,
                Duration::from_secs(5),
            )
        });

        let pending = submitted
            .recv_timeout(Duration::from_secs(5))
            .expect("the listener must hand the request to the host");
        assert_eq!(pending.id, "ctl-test-status");
        router.submit(pending, |request| backend.send(request, Instant::now()));
        let reply = answered
            .recv_timeout(Duration::from_secs(5))
            .expect("the actor must answer");
        assert!(router.route(&reply), "the reply belongs to the ctl request");

        let line = match client.join().unwrap() {
            Ok(line) => line,
            Err(error) => panic!(
                "the ctl client must read the reply line: {}",
                error.message()
            ),
        };
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["protocol"], 1);
        assert_eq!(value["reply"]["id"], "ctl-test-status");
        assert_eq!(value["reply"]["snapshot"]["demo"], true);
    }
}
