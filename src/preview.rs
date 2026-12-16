use crate::{
    app::{App, DemoQuitProgress},
    assets::{CONTENT_SECURITY_POLICY, asset},
    bridge::{Command, Reply, normalize_legacy_quit, parse_request},
};
use std::{
    io::{Cursor, Read},
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Response, Server};
use zeroize::Zeroizing;

/// The interactive budget the hosts use for an interactive request
/// (RequestQuit). The handler is synchronous — the whole flow runs inside
/// the request — so this deadline is the stale-request guard, identical to
/// the host's, and never fires on a healthy demo.
const INTERACTIVE_BUDGET: Duration = Duration::from_secs(119);

/// Explicit demo server for browser validation. It never constructs a real VPN backend.
pub fn serve(port: u16) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = Server::http((std::net::Ipv4Addr::LOCALHOST, port))?;
    let mut app = App::demo();
    let bound = server
        .server_addr()
        .to_ip()
        .ok_or_else(|| std::io::Error::other("Demo server did not bind to an IP address."))?;
    // The ready banner reports the address the server bound, not the requested port.
    println!("vpnt demo: http://{}", bound);
    let expected_host = bound.to_string();
    let expected_origin = format!("http://{expected_host}");
    for mut request in server.incoming_requests() {
        let host = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("Host"))
            .map(|header| header.value.as_str());
        let origin = request
            .headers()
            .iter()
            .find(|header| header.field.equiv("Origin"));
        if host != Some(expected_host.as_str())
            || origin.is_some_and(|header| header.value.as_str() != expected_origin)
        {
            let _ = request.respond(Response::empty(403));
            continue;
        }
        if request.method() == &Method::Post && request.url() == "/api/command" {
            let content_type = request
                .headers()
                .iter()
                .find(|header| header.field.equiv("Content-Type"));
            if !content_type.is_some_and(|header| {
                header
                    .value
                    .as_str()
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim() == "application/json")
            }) {
                let _ = request.respond(Response::empty(415));
                continue;
            }
            let mut body = Zeroizing::new(String::new());
            if request
                .as_reader()
                .take(65537)
                .read_to_string(&mut body)
                .is_err()
            {
                let _ = request.respond(Response::empty(400));
                continue;
            }
            let reply = match handle_command(&mut app, &body) {
                Ok(reply) => reply,
                Err(()) => {
                    let _ = request.respond(Response::empty(400));
                    continue;
                }
            };
            let _ = request.respond(
                Response::from_string(serde_json::to_string(&reply)?)
                    .with_header(Header::from_bytes("Content-Type", "application/json").unwrap()),
            );
        } else if request.method() == &Method::Get {
            if let Some((mime, body)) = asset(request.url()) {
                let response = Response::new(
                    200.into(),
                    vec![
                        Header::from_bytes("Content-Type", mime).unwrap(),
                        Header::from_bytes("Content-Security-Policy", CONTENT_SECURITY_POLICY)
                            .unwrap(),
                    ],
                    Cursor::new(body),
                    Some(body.len()),
                    None,
                );
                let _ = request.respond(response);
            } else {
                let _ = request.respond(Response::empty(404));
            }
        } else {
            let _ = request.respond(Response::empty(405));
        }
    }
    Ok(())
}

/// One request answered synchronously against the demo state. `Err(())`
/// means the request could not be parsed, which the caller answers 400.
/// The reply shape mirrors the hosts, including the typed `quit` contract.
fn handle_command(app: &mut App, body: &str) -> Result<Reply, ()> {
    let mut input = parse_request(body).map_err(|_| ())?;
    // A legacy Quit is a selection query, never an automatic confirmation:
    // normalize it before anything else sees the request.
    input.command = normalize_legacy_quit(input.command);
    let id = input.id.clone();
    let confirmed_ids = match &input.command {
        Command::RequestQuit { confirmed_ids } => Some(confirmed_ids.as_deref()),
        _ => None,
    };
    if let Some(confirmed) = confirmed_ids {
        let now = Instant::now();
        let expires = now + INTERACTIVE_BUDGET;
        return Ok(match app.begin_quit(confirmed, now, expires) {
            Ok(DemoQuitProgress::Ready) => {
                let snapshot = app.snapshot_at(now);
                Reply::exit_quit(id, snapshot)
            }
            Ok(DemoQuitProgress::NeedsConfirmation(targets)) => {
                let snapshot = app.snapshot_at(now);
                Reply::confirm_quit(id, snapshot, targets)
            }
            Ok(DemoQuitProgress::Waiting(pending)) => {
                // The handler never sleeps or invents a deadline: the
                // simulation's own calendar settles the quit. Exit is
                // authorized only by the same proof the live path uses.
                match app.advance_preview_quit(&pending, now, expires) {
                    Ok(true) => {
                        let snapshot = app.snapshot_at(now);
                        Reply::exit_quit(id, snapshot)
                    }
                    // Advance completed the stops but the proof did not
                    // conclude — the caller keeps the session.
                    Ok(false) => Reply::error(id, "backend_unavailable"),
                    Err(code) => Reply::error(id, code),
                }
            }
            Err(code) => Reply::error(id, code),
        });
    }
    let reply = crate::bridge::ovpn::reply(&id, &input.command)
        .unwrap_or_else(|| Reply::from_result(id, app.dispatch(input.command)));
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::QuitResult;
    use crate::session::ConnectionState;

    /// The existing request JSON shape the WebView sends.
    fn json_request(command: &str) -> String {
        format!(r#"{{"id":"req-1","command":{command}}}"#)
    }

    #[test]
    fn first_quit_asks_for_confirmation_with_the_demo_names() {
        let mut app = App::demo();
        handle_command(
            &mut app,
            &json_request(r#"{"type":"connect","id":"cluster"}"#),
        )
        .unwrap();
        let reply = handle_command(&mut app, &json_request(r#"{"type":"request_quit"}"#)).unwrap();
        assert_eq!(reply.id, "req-1");
        assert!(reply.error.is_none());
        let Some(QuitResult::Confirm { targets }) = reply.quit else {
            panic!("expected a confirm, got {:?}", reply.quit);
        };
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "cluster");
        assert_eq!(targets[0].name, "Cluster");
        // The initial confirmation does not disconnect.
        let snapshot = reply.snapshot.unwrap();
        assert_eq!(snapshot.vpns[0].state, ConnectionState::Connecting);
        assert!(snapshot.demo);
    }

    #[test]
    fn confirmation_with_a_stale_id_returns_the_new_list() {
        let mut app = App::demo();
        handle_command(
            &mut app,
            &json_request(r#"{"type":"connect","id":"cluster"}"#),
        )
        .unwrap();
        app.snapshot_at(Instant::now() + Duration::from_millis(1200));
        let reply = handle_command(
            &mut app,
            &json_request(r#"{"type":"request_quit","confirmed_ids":["office"]}"#),
        )
        .unwrap();
        assert!(reply.error.is_none());
        let Some(QuitResult::Confirm { targets }) = reply.quit else {
            panic!("expected a confirm, got {:?}", reply.quit);
        };
        // The authoritative selection is re-asked, never the stale id.
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "cluster");
        assert_eq!(targets[0].name, "Cluster");
        // The stale confirmation must not disconnect.
        assert_eq!(
            reply.snapshot.unwrap().vpns[0].state,
            ConnectionState::Connected
        );
    }

    #[test]
    fn terminal_exit_reply_carries_demo_snapshot_with_all_targets_off() {
        let mut app = App::demo();
        handle_command(
            &mut app,
            &json_request(r#"{"type":"connect","id":"cluster"}"#),
        )
        .unwrap();
        app.snapshot_at(Instant::now() + Duration::from_millis(1200));
        let reply = handle_command(
            &mut app,
            &json_request(r#"{"type":"request_quit","confirmed_ids":["cluster"]}"#),
        )
        .unwrap();
        assert_eq!(reply.id, "req-1");
        assert!(reply.error.is_none());
        assert_eq!(reply.quit, Some(QuitResult::Exit {}));
        let snapshot = reply.snapshot.expect("the exit carries the snapshot");
        assert!(snapshot.demo);
        assert!(
            snapshot
                .vpns
                .iter()
                .all(|vpn| vpn.state == ConnectionState::Off)
        );
        // The same preview keeps serving the demo after the exit result;
        // the exit means completion in the simulation, not closure of the server.
        let after = handle_command(&mut app, &json_request(r#"{"type":"get_snapshot"}"#))
            .unwrap()
            .snapshot
            .unwrap();
        assert!(
            after
                .vpns
                .iter()
                .all(|vpn| vpn.state == ConnectionState::Off)
        );
    }

    #[test]
    fn quit_dialog_closed_is_ok_and_changes_nothing() {
        let mut app = App::demo();
        handle_command(
            &mut app,
            &json_request(r#"{"type":"connect","id":"cluster"}"#),
        )
        .unwrap();
        let reply =
            handle_command(&mut app, &json_request(r#"{"type":"quit_dialog_closed"}"#)).unwrap();
        assert_eq!(reply.id, "req-1");
        assert!(reply.error.is_none());
        assert!(reply.quit.is_none(), "not a quit outcome");
        let snapshot = reply.snapshot.expect("ok carries the snapshot");
        // The connection the dialog was about is untouched.
        assert_eq!(snapshot.vpns[0].state, ConnectionState::Connecting);
    }

    #[test]
    fn legacy_quit_is_a_selection_query_and_confirms_with_demo_names() {
        let mut app = App::demo();
        handle_command(
            &mut app,
            &json_request(r#"{"type":"connect","id":"cluster"}"#),
        )
        .unwrap();
        let reply = handle_command(&mut app, &json_request(r#"{"type":"quit"}"#)).unwrap();
        assert!(reply.error.is_none());
        let Some(QuitResult::Confirm { targets }) = reply.quit else {
            panic!("expected a confirm, got {:?}", reply.quit);
        };
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "cluster");
        assert_eq!(
            reply.snapshot.unwrap().vpns[0].state,
            ConnectionState::Connecting
        );
    }

    #[test]
    fn ending_without_proof_is_refused_and_keeps_the_session() {
        let mut app = App::demo();
        handle_command(
            &mut app,
            &json_request(r#"{"type":"set_demo_state","id":"cluster","state":"disconnecting"}"#),
        )
        .unwrap();
        let reply = handle_command(&mut app, &json_request(r#"{"type":"request_quit"}"#)).unwrap();
        // The teardown has no scheduled event: the simulation cannot
        // complete it, the session is kept, and exit is never authorized.
        assert_eq!(reply.error, Some("backend_unavailable".to_string()));
        assert!(reply.quit.is_none());
        assert!(reply.snapshot.is_none());
        // The session survives the refused quit.
        let snapshot = handle_command(&mut app, &json_request(r#"{"type":"get_snapshot"}"#))
            .unwrap()
            .snapshot
            .unwrap();
        assert_eq!(snapshot.vpns[0].state, ConnectionState::Disconnecting);
    }

    #[test]
    fn quit_with_no_active_session_exits_with_the_demo_snapshot() {
        let mut app = App::demo();
        let reply = handle_command(&mut app, &json_request(r#"{"type":"request_quit"}"#)).unwrap();
        assert!(reply.error.is_none());
        assert_eq!(reply.quit, Some(QuitResult::Exit {}));
        let snapshot = reply.snapshot.unwrap();
        assert!(snapshot.demo);
        assert!(
            snapshot
                .vpns
                .iter()
                .all(|vpn| vpn.state == ConnectionState::Off)
        );
    }

    #[test]
    fn other_commands_keep_their_dispatch_behavior() {
        let mut app = App::demo();
        let reply = handle_command(
            &mut app,
            &json_request(r#"{"type":"connect","id":"cluster"}"#),
        )
        .unwrap();
        assert_eq!(reply.id, "req-1");
        assert!(reply.error.is_none());
        assert!(reply.quit.is_none());
        let snapshot = reply.snapshot.unwrap();
        assert!(snapshot.demo);
        assert_eq!(snapshot.vpns[0].state, ConnectionState::Connecting);
    }

    #[test]
    fn malformed_bodies_return_an_error_without_touching_the_state() {
        let mut app = App::demo();
        assert!(handle_command(&mut app, "").is_err());
        assert!(
            handle_command(&mut app, r#"{"id":"","command":{"type":"get_snapshot"}}"#).is_err()
        );
        // The stop is untouched.
        let snapshot = handle_command(&mut app, &json_request(r#"{"type":"get_snapshot"}"#))
            .unwrap()
            .snapshot
            .unwrap();
        assert!(
            snapshot
                .vpns
                .iter()
                .all(|vpn| vpn.state == ConnectionState::Off)
        );
    }
}
