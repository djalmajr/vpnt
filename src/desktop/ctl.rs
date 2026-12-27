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

/// Stops the listener, unlinking its socket. A missing listener (the bind
/// failed, or the loop already destroyed it) is a no-op.
pub(crate) fn stop(listener: &mut Option<Listener>) {
    drop(listener.take());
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
    /// id is not already in flight, and its answer is routed by [`Self::deliver`].
    /// The macOS host answers metadata itself and calls `submit_with_metadata`.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn submit(
        &mut self,
        pending: Pending,
        send: impl FnOnce(Request) -> Result<(), ()>,
    ) {
        self.submit_with_metadata(pending, send, |_request| None);
    }

    /// [`Self::submit`] with a host metadata hook: when `metadata` answers a
    /// request synchronously, that answer goes straight to the waiting
    /// socket and the actor is never asked. The macOS host uses this for the
    /// requests its WebView IPC handler answers itself (today
    /// `InspectOvpn`, which the macOS actor would otherwise refuse as
    /// `unsupported`); Linux passes no hook because its actor already
    /// intercepts the same metadata before dispatch.
    pub(crate) fn submit_with_metadata(
        &mut self,
        pending: Pending,
        send: impl FnOnce(Request) -> Result<(), ()>,
        metadata: impl FnOnce(&Request) -> Option<Reply>,
    ) {
        let Pending { id, body, reply } = pending;
        // The two id namespaces stay apart: only a `ctl-` id may enter this
        // router, so a WebView id can never be consumed here. Refused before
        // the body is parsed any further.
        if !id.starts_with("ctl-") {
            answer(reply, &Reply::error(id, "invalid_request"));
            return;
        }
        let request = match parse_request(body.as_str()) {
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
        if let Some(metadata_reply) = metadata(&request) {
            answer(reply, &metadata_reply);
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

    /// Delivers one actor reply: a registered `ctl-` id is consumed here and
    /// sent to its waiting socket, so it never reaches the WebView or the
    /// tray. Any other reply goes to `otherwise` unchanged, with whatever
    /// handling the host puts there.
    ///
    /// Returns whether the consumed ctl reply authorizes exit
    /// (`crate::bridge::exit_authorized`): the host then runs the same exit
    /// steps it runs for a WebView exit, after the reply above has been
    /// handed to the waiting socket. A reply routed to `otherwise` reports
    /// `false` here; that closure keeps its own exit handling.
    pub(crate) fn deliver(&mut self, reply: Reply, otherwise: impl FnOnce(Reply)) -> bool {
        let Some(sender) = self.pending.remove(&reply.id) else {
            otherwise(reply);
            return false;
        };
        let authorized = crate::bridge::exit_authorized(&reply);
        if let Ok(json) = serde_json::to_string(&reply) {
            // A closed channel only ends that one answer; the listener's own
            // deadline closes the connection.
            let _ = sender.try_send(json);
        }
        authorized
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
            | Command::SaveSecrets { .. }
            | Command::InspectOvpn { .. }
            | Command::ListCertificates { .. }
            | Command::DisconnectAll {}
            | Command::Reconnect { .. }
            | Command::Probe { .. }
            | Command::RemoveProfile { .. }
            | Command::SetPreferences { .. }
            | Command::Dismiss { .. }
            | Command::InstallHelper {}
            | Command::RemoveHelper {}
            | Command::RequestQuit { .. }
            | Command::CheckUpdate {}
            | Command::SetUpdateMode { .. }
            | Command::InstallUpdate { .. }
            | Command::CancelUpdate {}
    ) || crate::ctl::listener::confirms_without_vpns(command)
        || {
            // The route-inspect variant exists only on Linux, like its broker arm.
            #[cfg(target_os = "linux")]
            {
                matches!(command, Command::InspectOvpnRoute { .. })
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        }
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
                body: zeroize::Zeroizing::new(body),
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
                body: zeroize::Zeroizing::new(body.to_owned()),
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
        let expected = serde_json::to_string(&reply).unwrap();
        let otherwise_calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&otherwise_calls);
        router.deliver(reply, move |_reply| {
            count.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(otherwise_calls.load(Ordering::SeqCst), 0);
        assert_eq!(replies.try_recv().unwrap(), expected);
        // Served once: the entry is gone, so a second answer reaches the
        // host's own handling, unchanged, and never the socket again.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        router.deliver(
            Reply::from_result("ctl-test-1".to_owned(), Err("not_found")),
            move |reply| record.lock().unwrap().push(reply),
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            serde_json::to_string(&seen[0]).unwrap(),
            expected,
            "the unregistered reply reaches `otherwise` unchanged"
        );
        assert!(replies.try_recv().is_err());
    }

    #[test]
    fn a_reply_with_an_unknown_id_reaches_otherwise_unchanged() {
        let mut router = Router::new();
        let (pending, replies) = request("ctl-test-2", serde_json::json!({"type": "get_snapshot"}));
        router.submit(pending, |_request| Ok(()));
        // A WebView reply keeps its own path: the ctl map never eats it.
        let seen = Arc::new(Mutex::new(Vec::new()));
        for id in ["ui-7", "ctl-test-9"] {
            let expected = Reply::error(id.to_owned(), "not_found");
            let expected_json = serde_json::to_string(&expected).unwrap();
            let record = Arc::clone(&seen);
            router.deliver(expected, move |reply| record.lock().unwrap().push(reply));
            let seen_now = seen.lock().unwrap();
            assert_eq!(
                serde_json::to_string(seen_now.last().unwrap()).unwrap(),
                expected_json,
                "{id} must reach `otherwise` unchanged"
            );
        }
        assert!(replies.try_recv().is_err());
        router.deliver(
            Reply::error("ctl-test-2".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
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
        router.deliver(
            Reply::error("ctl-test-4".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
        router.deliver(
            Reply::error("ctl-test-3".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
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
        // No entry survives a failed send: a late reply reaches `otherwise`.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        router.deliver(
            Reply::error("ctl-test-5".to_owned(), "not_found"),
            move |reply| record.lock().unwrap().push(reply),
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(replies.try_recv().is_err());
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
        router.deliver(
            Reply::error("ctl-test-6".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
        assert_eq!(reply_line(&first_replies)["id"], "ctl-test-6");
    }

    #[test]
    fn a_disallowed_command_answers_command_not_allowed_and_is_never_forwarded() {
        let mut router = Router::new();
        for command in [
            serde_json::json!({"type": "quit"}),
            serde_json::json!({"type": "hide"}),
            serde_json::json!({"type": "set_demo_state", "id": "fixture-a", "state": "off"}),
            serde_json::json!({"type": "resize", "height": 480}),
            // The closed-dialog report is a WebView-to-host signal (VPT-88):
            // the ctl must not fake it, so it stays off the allowlist.
            serde_json::json!({"type": "quit_dialog_closed"}),
            serde_json::json!({"type": "open_release"}),
            serde_json::json!({"type": "snooze_update", "version": "0.6.1"}),
            serde_json::json!({"type": "confirm_update", "version": "0.6.1", "confirmed_ids": ["fixture-a"]}),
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
        // Nothing was registered, so no reply can be consumed later: it
        // reaches the host's own handling instead.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        router.deliver(
            Reply::error("ctl-test-7".to_owned(), "not_found"),
            move |reply| record.lock().unwrap().push(reply),
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_new_ctl_commands_are_forwarded_to_the_actor() {
        for command in [
            serde_json::json!({"type": "disconnect_all"}),
            serde_json::json!({"type": "reconnect", "id": "fixture-a"}),
            serde_json::json!({"type": "probe", "id": "fixture-a"}),
            serde_json::json!({"type": "remove_profile", "id": "fixture-a"}),
            serde_json::json!({"type": "save_secrets", "id": "fixture-a", "password": "fixture-password", "psk": ""}),
            serde_json::json!({"type": "inspect_ovpn", "content": "remote vpn.example.test 1194\n<ca>\nFAKE-CA\n</ca>\n"}),
            serde_json::json!({"type": "list_certificates", "module": "/fixture/module.so"}),
            serde_json::json!({"type": "dismiss", "id": "fixture-a", "state": "dropped", "log_len": 1, "last_timestamp": 7}),
            serde_json::json!({"type": "install_helper"}),
            serde_json::json!({"type": "remove_helper"}),
            serde_json::json!({"type": "set_preferences", "preferences": {"interval": 30, "notify": false, "reconnect": true, "startup": false}}),
            serde_json::json!({"type": "check_update"}),
            serde_json::json!({"type": "set_update_mode", "mode": "off"}),
            serde_json::json!({"type": "install_update", "version": "0.6.1"}),
            serde_json::json!({"type": "cancel_update"}),
            serde_json::json!({"type": "confirm_update", "version": "0.6.1", "confirmed_ids": []}),
        ] {
            let mut router = Router::new();
            let (pending, replies) = request("ctl-test-new", command.clone());
            let requests = recorded();
            let handle = Arc::clone(&requests);
            router.submit(pending, move |request| {
                handle.lock().unwrap().push(request);
                Ok(())
            });
            assert_eq!(forwarded(&requests), 1, "{command}");
            router.deliver(
                Reply::error("ctl-test-new".to_owned(), "not_found"),
                |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
            );
            assert_eq!(reply_line(&replies)["error"], "not_found", "{command}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inspect_ovpn_route_is_forwarded_to_the_actor() {
        let mut router = Router::new();
        let (pending, replies) = request(
            "ctl-test-route",
            serde_json::json!({"type": "inspect_ovpn_route", "id": "fixture-b", "destination": "192.0.2.1"}),
        );
        let requests = recorded();
        let handle = Arc::clone(&requests);
        router.submit(pending, move |request| {
            handle.lock().unwrap().push(request);
            Ok(())
        });
        assert_eq!(forwarded(&requests), 1);
        assert!(matches!(
            requests.lock().unwrap()[0].command,
            Command::InspectOvpnRoute { .. }
        ));
        router.deliver(
            Reply::error("ctl-test-route".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
        assert_eq!(reply_line(&replies)["error"], "not_found");
    }

    #[test]
    fn a_metadata_hook_answers_inspect_ovpn_synchronously_without_the_actor() {
        // The macOS host contract: a command its WebView handler answers
        // synchronously never reaches the actor from the socket either, and
        // the waiting socket gets the same answer. Through plain `submit`
        // (the Linux host) the same request is forwarded, where the actor
        // intercepts it itself.
        let content = "remote vpn.example.test 1194\n<ca>\nFAKE-CA\n</ca>\n";
        let mut router = Router::new();
        let (pending, replies) = request(
            "ctl-test-meta-1",
            serde_json::json!({"type": "inspect_ovpn", "content": content}),
        );
        let sends = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&sends);
        router.submit_with_metadata(
            pending,
            move |_request| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            |request| crate::bridge::ovpn::reply(&request.id, &request.command),
        );
        assert_eq!(
            sends.load(Ordering::SeqCst),
            0,
            "the actor must not be asked"
        );
        let value = reply_line(&replies);
        assert_eq!(value["id"], "ctl-test-meta-1");
        assert_eq!(value["ovpn"]["gateway"], "vpn.example.test");
        assert_eq!(value["ovpn"]["port"], 1194);
        assert!(value.get("error").is_none(), "{value}");
        // Nothing stayed registered: a late actor answer reaches the host.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        router.deliver(
            Reply::error("ctl-test-meta-1".to_owned(), "unsupported"),
            move |reply| record.lock().unwrap().push(reply),
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
        // Plain submit forwards the same command to the actor untouched.
        let (pending, replies) = request(
            "ctl-test-meta-2",
            serde_json::json!({"type": "inspect_ovpn", "content": content}),
        );
        let requests = recorded();
        let handle = Arc::clone(&requests);
        router.submit(pending, move |request| {
            handle.lock().unwrap().push(request);
            Ok(())
        });
        assert_eq!(forwarded(&requests), 1);
        assert!(matches!(
            requests.lock().unwrap()[0].command,
            Command::InspectOvpn { .. }
        ));
        router.deliver(
            Reply::error("ctl-test-meta-2".to_owned(), "unsupported"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
        assert_eq!(reply_line(&replies)["error"], "unsupported");
    }

    #[test]
    fn deliver_reports_exit_only_for_an_exit_authorized_ctl_reply() {
        use crate::bridge::{QuitResult, QuitTargetView};
        let mut router = Router::new();
        // A confirmation from a ctl request_quit does not authorize exit,
        // and is not routed to `otherwise`.
        let (pending, replies) = request(
            "ctl-test-quit-1",
            serde_json::json!({"type": "request_quit"}),
        );
        let requests = recorded();
        let handle = Arc::clone(&requests);
        router.submit(pending, move |request| {
            handle.lock().unwrap().push(request);
            Ok(())
        });
        assert_eq!(forwarded(&requests), 1);
        assert!(matches!(
            requests.lock().unwrap()[0].command,
            Command::RequestQuit {
                confirmed_ids: None
            }
        ));
        let confirm = Reply::confirm_quit(
            "ctl-test-quit-1".to_owned(),
            crate::app::App::demo().snapshot(),
            vec![QuitTargetView {
                id: "fixture-a".to_owned(),
                name: "Alpha".to_owned(),
            }],
        );
        assert!(
            !router.deliver(confirm, |_reply| panic!(
                "a ctl reply must not reach `otherwise`"
            )),
            "a confirmation must not report exit"
        );
        assert_eq!(reply_line(&replies)["quit"]["type"], "confirm");
        // An errored exit mark does not authorize exit either.
        let (pending, replies) = request(
            "ctl-test-quit-2",
            serde_json::json!({"type": "request_quit", "confirmed_ids": ["fixture-a"]}),
        );
        router.submit(pending, |_request| Ok(()));
        let exit_with_error = Reply {
            id: "ctl-test-quit-2".to_owned(),
            error: Some("backend_unavailable".to_owned()),
            quit: Some(QuitResult::Exit {}),
            ..Reply::default()
        };
        assert!(
            !router.deliver(exit_with_error, |_reply| panic!(
                "a ctl reply must not reach `otherwise`"
            )),
            "an exit mark carrying an error must not report exit"
        );
        assert_eq!(reply_line(&replies)["error"], "backend_unavailable");
        // The typed exit from a confirmed ctl request_quit reports exit, and
        // the reply still reached its socket.
        let (pending, replies) = request(
            "ctl-test-quit-3",
            serde_json::json!({"type": "request_quit", "confirmed_ids": ["fixture-a"]}),
        );
        router.submit(pending, |_request| Ok(()));
        let exit = Reply::exit_quit(
            "ctl-test-quit-3".to_owned(),
            crate::app::App::demo().snapshot(),
        );
        assert!(
            router.deliver(exit, |_reply| panic!(
                "a ctl reply must not reach `otherwise`"
            )),
            "an exit-authorized ctl reply must report exit"
        );
        assert_eq!(reply_line(&replies)["quit"]["type"], "exit");
        // An exit-authorized reply that no ctl request owns is not consumed:
        // it goes to `otherwise` (whose own exit handling closes the host)
        // and reports `false` here, so the host never exits twice.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        assert!(!router.deliver(
            Reply::exit_quit("ui-9".to_owned(), crate::app::App::demo().snapshot()),
            move |reply| record.lock().unwrap().push(reply)
        ));
        assert_eq!(seen.lock().unwrap().len(), 1);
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
        router.deliver(
            Reply::error("ctl-test-10".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        router.deliver(
            Reply::error("ctl-test-10".to_owned(), "not_found"),
            move |reply| record.lock().unwrap().push(reply),
        );
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_request_whose_id_does_not_start_with_ctl_is_refused_without_reaching_the_actor() {
        let mut router = Router::new();
        for id in ["ui-1", "ctltest-1", "CTL-1", "ctl"] {
            let (pending, replies) = request(id, serde_json::json!({"type": "get_snapshot"}));
            let sends = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&sends);
            router.submit(pending, move |_request| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            assert_eq!(sends.load(Ordering::SeqCst), 0, "{id}");
            let value = reply_line(&replies);
            assert_eq!(value["id"], id, "{id}");
            assert_eq!(value["error"], "invalid_request", "{id}");
        }
        // Nothing was registered for the refused WebView id: its reply still
        // reaches the host's own handling, never this router's socket.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        router.deliver(Reply::error("ui-1".to_owned(), "not_found"), move |reply| {
            record.lock().unwrap().push(reply)
        });
        assert_eq!(seen.lock().unwrap().len(), 1);
        // A `ctl-` id still registers, forwards and is answered on its socket.
        let (pending, replies) = request(
            "ctl-test-prefix",
            serde_json::json!({"type": "get_snapshot"}),
        );
        let sends = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&sends);
        router.submit(pending, move |_request| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(sends.load(Ordering::SeqCst), 1);
        router.deliver(
            Reply::error("ctl-test-prefix".to_owned(), "not_found"),
            |_reply| panic!("a registered ctl reply must not reach `otherwise`"),
        );
        assert_eq!(reply_line(&replies)["id"], "ctl-test-prefix");
    }

    /// A private root for a socket-file test, removed with the test.
    struct StopRoot(std::path::PathBuf);

    impl StopRoot {
        fn new() -> Self {
            #[cfg(unix)]
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            use std::time::{SystemTime, UNIX_EPOCH};
            // Short on every host and independent of the checkout: the
            // socket path must stay under the 104-byte macOS limit.
            let base = std::path::PathBuf::from("/tmp");
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = base.join(format!(
                "vcs{}-{}",
                std::process::id(),
                nanos % 1_000_000_000
            ));
            #[cfg(unix)]
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            #[cfg(not(unix))]
            std::fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for StopRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn stop_unlinks_the_socket_and_is_a_noop_on_none() {
        let root = StopRoot::new();
        let socket = root.0.join("ctl.sock");
        let mut listener =
            Some(Listener::spawn(&socket, |_pending| {}).expect("the listener must bind"));
        assert!(socket.exists(), "the bound socket file must be there");
        stop(&mut listener);
        assert!(listener.is_none());
        assert!(
            !socket.exists(),
            "stop must unlink the socket file a normal quit leaves behind"
        );
        // No listener (bind failed, or the loop already stopped it): a no-op.
        stop(&mut listener);
        assert!(listener.is_none());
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

    /// A private root under `.tmp/vpt72` (kept short so the socket path stays
    /// under the 108-byte limit), removed with the test.
    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(_label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                % 1_000_000;
            let path = PathBuf::from("/tmp").join(format!("vci{}-{nanos}", std::process::id()));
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
        router.deliver(reply, |_reply| {
            panic!("a registered ctl reply must not reach `otherwise`")
        });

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

    #[test]
    fn a_ctl_list_certificates_request_reaches_the_actor_intercept() {
        // The demo actor answers `ListCertificates` itself, before its demo
        // dispatch (which would refuse `unsupported`): a ctl request for a
        // nonexistent fixture module therefore surfaces the listing's own
        // `token_unavailable`, proving the socket path reaches the actor
        // intercept at `desktop_actor.rs` on this host. The forwarding half
        // of the same contract is `the_new_ctl_commands_are_forwarded...`.
        let root = TempRoot::new("certificates");
        let (submit, submitted) = mpsc::channel::<Pending>();
        let listener = Listener::spawn(&root.socket(), move |pending| {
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
                r#"{"protocol":1,"request":{"id":"ctl-test-certs","command":{"type":"list_certificates","module":"/fixture/module.so"}}}"#,
                Duration::from_secs(5),
            )
        });

        let pending = submitted
            .recv_timeout(Duration::from_secs(5))
            .expect("the listener must hand the request to the host");
        assert_eq!(pending.id, "ctl-test-certs");
        router.submit(pending, |request| backend.send(request, Instant::now()));
        let reply = answered
            .recv_timeout(Duration::from_secs(5))
            .expect("the actor must answer");
        router.deliver(reply, |_reply| {
            panic!("a registered ctl reply must not reach `otherwise`")
        });

        let line = match client.join().unwrap() {
            Ok(line) => line,
            Err(error) => panic!(
                "the ctl client must read the reply line: {}",
                error.message()
            ),
        };
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["protocol"], 1);
        assert_eq!(value["reply"]["id"], "ctl-test-certs");
        assert_eq!(
            value["reply"]["error"], "token_unavailable",
            "the actor intercept, not the demo `unsupported`, answered: {value}"
        );
    }
}
