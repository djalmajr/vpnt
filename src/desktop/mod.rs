/// Product name shown in the window title and the tray tooltip.
const PRODUCT_NAME: &str = "VPN Tray";

/// The local control channel shared with the Linux host: the same file,
/// included so both hosts route a `vpnt ctl` request into the same actor.
mod ctl;
mod dismissed;
mod edit_menu;
mod external_quit;
mod hand_over;
mod icon;
mod login_item;
mod notifications;
mod placement;
mod popover;
mod preferences;
mod worker;

use crate::{
    assets::{CONTENT_SECURITY_POLICY, asset},
    bridge::{Command, QuitResult, Reply, parse_request, trusted_origin},
    model::Snapshot,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, atomic::Ordering},
};
use tao::{
    dpi::LogicalSize,
    event::{Event, StartCause, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::macos::{ActivationPolicy, EventLoopExtMacOS},
    window::{Window, WindowBuilder},
};
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent, menu::MenuEvent};
use wry::{NewWindowResponse, WebViewBuilder, http::Response};
use zeroize::Zeroizing;

enum UserEvent {
    /// The click's cursor anchor is read inside the callback, not here.
    Tray(TrayIconEvent, placement::Anchor),
    /// The native menu's fixed Quit event: a query for the typed quit flow,
    /// with no payload, never confirmed ids, never an automatic close. The
    /// anchor is the menu-click cursor position, kept for the panel
    /// confirmation or error that opens at it.
    MenuQuit(placement::Anchor),
    /// The external quit hook's delivery (macOS): AppKit returned
    /// `NSTerminateLater` for an external `terminate:` — AppleScript quit,
    /// logout, shutdown. The host starts the teardown-with-proof and answers
    /// AppKit when the actor's reply arrives; the WebView never sees this
    /// exchange.
    ExternalQuit,
    Ipc(Zeroizing<String>, std::time::Instant),
    /// One `vpnt ctl` request, handed over by the control listener.
    Ctl(crate::ctl::Pending),
    /// The new version is about to be opened, or did not open.
    HandOver(hand_over::Request),
    /// A reply that may carry the authoritative snapshot.
    Reply(Reply),
    /// A reply to a metadata request: the webview receives it, the tray keeps
    /// the reading it already has.
    Metadata(Reply),
}

/// Requests the actor answers from a metadata source; their answer never
/// carries the authoritative snapshot.
fn metadata_request(command: &Command) -> bool {
    matches!(command, Command::ListCertificates { .. })
}

/// Routes one actor reply by the request it answers: a metadata answer is
/// delivered without taking the snapshot path that moves the tray icon.
fn reply_event(reply: Reply, pending: &Mutex<HashSet<String>>) -> UserEvent {
    let metadata = pending
        .lock()
        .map(|mut pending| pending.remove(&reply.id))
        .unwrap_or(false);
    if metadata {
        UserEvent::Metadata(reply)
    } else {
        UserEvent::Reply(reply)
    }
}

/// Shows or hides the window and reports it to the actor in the same
/// place, so no call site forgets the second half. The actor hears of it
/// before the window shows and after it hides: it never takes a window that
/// is on the screen for a closed one.
fn set_visibility(window: &Window, presence: &Arc<crate::desktop_actor::Presence>, visible: bool) {
    if visible {
        presence.window.store(true, Ordering::SeqCst);
    }
    window.set_visible(visible);
    if !visible {
        presence.window.store(false, Ordering::SeqCst);
    }
}

fn quit_reply_needs_panel(reply: &Reply, pending: &mut HashSet<String>) -> bool {
    pending.remove(&reply.id)
        && (matches!(reply.quit, Some(QuitResult::Confirm { .. })) || reply.error.is_some())
}

pub fn run(demo: bool, show: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    event_loop.set_activation_policy(ActivationPolicy::Accessory);
    let proxy = event_loop.create_proxy();
    let tray_proxy = proxy.clone();
    let menu_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event, placement::capture()));
    }));
    // The only menu id the host forwards: a query for the same requestQuit
    // the footer uses. It carries no arguments — never confirmed ids, never
    // a close — and it never reaches the actor. The anchor is read at the
    // moment the item is clicked, not when the reply opens the panel.
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if edit_menu::is_quit_event(event.id()) {
            let _ = menu_proxy.send_event(UserEvent::MenuQuit(placement::capture()));
        }
    }));
    // The external quit hook (VPT-79 stage 2): AppKit's
    // `applicationShouldTerminate:` added to tao's delegate class, so an
    // external quit — AppleScript `quit`, logout, shutdown — returns
    // `NSTerminateLater` and routes through the teardown-with-proof instead
    // of the immediate-termination default. Installed after the event loop
    // is built (tao installed the delegate there) and before `run`, so no
    // quit can arrive unhooked. A failure never stops the app: one
    // diagnostic line and the previous behaviour.
    let external_app = match external_quit::install(proxy.clone()) {
        Ok(app) => {
            external_quit::diagnostic("external quit hook installed".into());
            Some(app)
        }
        Err(error) => {
            external_quit::diagnostic(format!(
                "external quit hook unavailable ({error}); external quits keep the default behaviour"
            ));
            None
        }
    };
    let window = WindowBuilder::new()
        .with_title(PRODUCT_NAME)
        .with_inner_size(LogicalSize::new(
            320.0,
            f64::from(placement::DEFAULT_HEIGHT),
        ))
        .with_visible(false)
        .with_transparent(true)
        .with_decorations(false)
        .with_always_on_top(true)
        .with_resizable(false)
        .build(&event_loop)?;
    let reply_proxy = event_loop.create_proxy();
    let pending_metadata = Arc::new(Mutex::new(HashSet::new()));
    let reply_metadata = pending_metadata.clone();
    let passage_proxy = event_loop.create_proxy();
    let host = hand_over::MainLoop(move |request| {
        let event = UserEvent::HandOver(request);
        passage_proxy.send_event(event).is_ok()
    });
    let application = worker::Worker::new(demo, host, move |reply| {
        let _ = reply_proxy.send_event(reply_event(reply, &reply_metadata));
    })?;
    // This host drives the actor's presence: the automatic mode acts
    // only while the window is hidden and no form is open.
    let presence = application.presence.clone();
    presence.window.store(show, Ordering::SeqCst);
    presence.active.store(true, Ordering::SeqCst);
    let navigation_presence = presence.clone();
    let webview = WebViewBuilder::new()
        .with_transparent(true)
        .with_custom_protocol("vpnt".into(), |_id, request| {
            let (mime, body, status) =
                if request.uri().host() == Some("localhost") && request.method() == "GET" {
                    asset(request.uri().path())
                        .map(|(mime, body)| (mime, body, 200))
                        .unwrap_or(("text/plain", &b"Not found"[..], 404))
                } else {
                    ("text/plain", &b"Forbidden"[..], 403)
                };
            Response::builder()
                .status(status)
                .header("Content-Type", mime)
                .header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
                .body(std::borrow::Cow::Borrowed(body))
                .unwrap()
        })
        .with_url("vpnt://localhost/index.html")
        .with_ipc_handler(move |request| {
            let trusted = trusted_origin(&request.uri().to_string());
            let body = Zeroizing::new(request.into_body());
            if trusted && body.len() <= 65536 {
                let _ = proxy.send_event(UserEvent::Ipc(body, std::time::Instant::now()));
            }
        })
        .with_navigation_handler(move |url| {
            // A reload starts the page over: whatever was typed is gone.
            if url == "vpnt://localhost/index.html" {
                navigation_presence.draft.store(false, Ordering::SeqCst);
            }
            trusted_origin(&url)
        })
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .build(&window)?;
    popover::round_corners(&window, &webview)?;
    // The local control socket lives as long as the event loop: bound after the
    // actor exists and unlinked on the way out. A bind failure never stops the
    // app, so a second instance or an unwritable home only prints one line.
    let ctl_proxy = event_loop.create_proxy();
    let listen = move || {
        let proxy = ctl_proxy.clone();
        ctl::start(move |pending| {
            let _ = proxy.send_event(UserEvent::Ctl(pending));
        })
    };
    let mut ctl_listener = listen();
    let mut ctl_router = ctl::Router::new();
    let mut icons = None;
    let mut native_edit = None;
    let mut open = false;
    let mut pending_quit = HashSet::new();
    // The pending external quit (VPT-79) lives in the shared
    // `external_quit::PendingExternalQuit` — the single source of truth the
    // IMP reads — not here: the host drives it through `begin`,
    // `handle_reply` and `send_failed`, and every answer releases it.
    // Cursor at the last open, and the height the web UI last asked for.
    let mut anchor = None;
    let mut height = placement::DEFAULT_HEIGHT;
    // The newest authoritative snapshot, for the dismiss path that re-applies
    // the icon before the next reply arrives.
    let mut last_snapshot: Option<Snapshot> = None;
    // Notices the owner closed, keyed by profile id, each with the identity of
    // the notice the app recorded as closed.
    let mut dismissed_notices: HashMap<String, dismissed::Dismissed> = HashMap::new();
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                // Cmd+V/C/X/A/Z reach the focused field through AppKit's
                // responder chain only when a main menu binds them. The status
                // item's context menu is taken over by the tray; it starts
                // disabled and is armed once the renderer has mounted.
                match edit_menu::EditMenu::install(Default::default()) {
                    Ok(menu) => native_edit = Some(menu),
                    Err(error) => eprintln!("Could not create edit menu: {error}"),
                }
                let context_menu = native_edit
                    .as_mut()
                    .and_then(|menu| menu.take_context_menu());
                if let Err(error) = create_tray(&mut icons, context_menu) {
                    eprintln!("Could not create tray icon: {error}");
                    ctl::stop(&mut ctl_listener);
                    *control_flow = ControlFlow::Exit;
                }
                if show {
                    anchor = Some(placement::capture());
                    reposition(&window, anchor, height);
                    set_visibility(&window, &presence, true);
                    window.set_focus();
                    open = true;
                }
            }
            // Left click toggles the panel. Right click only opens the native
            // context menu — the event still arrives, and never changes the
            // visibility flag.
            Event::UserEvent(UserEvent::Tray(
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                },
                click,
            )) => {
                open = !open;
                if open {
                    // Every open re-reads the clicked screen.
                    anchor = Some(click);
                    reposition(&window, anchor, height);
                }
                set_visibility(&window, &presence, open);
                if open {
                    window.set_focus();
                }
            }
            Event::UserEvent(UserEvent::MenuQuit(click_anchor)) => {
                // The menu-click anchor drives the confirmation or error panel
                // when it opens at the menu's screen; it never moves the panel
                // by itself, and a hidden panel only re-anchors then.
                if !open {
                    anchor = Some(click_anchor);
                }
                // The fixed event the UI listens to: the same quit flow the
                // footer uses, without any menu-supplied argument.
                let _ =
                    webview.evaluate_script("window.dispatchEvent(new CustomEvent('vpnt:quit'))");
            }
            Event::UserEvent(UserEvent::ExternalQuit) => {
                // The hook posted only while no external quit was pending,
                // so this arm starts exactly one teardown per
                // `NSTerminateLater`: thin wiring over the shared pending
                // state, which holds the id the actor echoes back and the
                // guard that answers AppKit once, on every path, and
                // releases on every answer. The WebView never sees this
                // exchange, and the id never joins `pending_quit`: the
                // typed flow and the external flow cannot consume the same
                // reply.
                if let Some(state) = external_quit::pending_state()
                    && !state.is_begun()
                    && let Some(app) = &external_app
                {
                    let id = external_quit::external_quit_request_id();
                    state.begin(
                        id.clone(),
                        external_quit::TerminateGuard::new(external_quit::AppKitSink::new(
                            app.clone(),
                        )),
                    );
                    if application
                        .send_external_quit(id, std::time::Instant::now())
                        .is_err()
                    {
                        // The request never reached the actor: answer
                        // AppKit `false` and release, so the next
                        // `terminate:` starts a fresh teardown. The
                        // system's force-quit is the backstop; the proof
                        // discipline is never violated.
                        state.send_failed();
                        external_quit::diagnostic(
                            "external quit could not reach the actor: staying open".into(),
                        );
                    }
                }
            }
            Event::UserEvent(UserEvent::Ipc(body, received)) => {
                if let Ok(mut request) = parse_request(&body) {
                    // The first valid snapshot request is the renderer's
                    // bootstrap signal: the quit listener is installed, so the
                    // status-item gesture can arm. One-shot and idempotent.
                    if matches!(request.command, Command::GetSnapshot { .. })
                        && let Some(menu) = native_edit.as_mut()
                    {
                        menu.arm_context_item();
                    }
                    // A legacy Quit from a WebView is a selection query, never
                    // an automatic confirmation: normalize it before anything
                    // else sees the request.
                    request.command = crate::bridge::normalize_legacy_quit(request.command);
                    // The request carries the UI's effective language; the
                    // menu relabels only when it changes.
                    if let (Some(menu), Some(locale)) = (native_edit.as_mut(), request.locale) {
                        menu.set_locale(locale);
                    }
                    if synchronous_metadata(&request.command)
                        && let Some(reply) =
                            crate::bridge::ovpn::reply(&request.id, &request.command)
                    {
                        if let Ok(json) = serde_json::to_string(&reply) {
                            let _ =
                                webview.evaluate_script(&format!("window.__vpntReply?.({json})"));
                        }
                        // Metadata replies do not change the authoritative tray snapshot.
                        return;
                    }
                    // The closed-dialog report has no macOS effect: answer ok
                    // here, before the actor/broker, with the snapshot the
                    // tray already holds. It never enters the broker queue
                    // and never changes the snapshot.
                    if matches!(request.command, Command::QuitDialogClosed {}) {
                        let reply = Reply {
                            id: request.id.clone(),
                            snapshot: last_snapshot.clone(),
                            ..Reply::default()
                        };
                        if let Ok(json) = serde_json::to_string(&reply) {
                            let _ =
                                webview.evaluate_script(&format!("window.__vpntReply?.({json})"));
                        }
                        return;
                    }
                    if matches!(request.command, Command::Hide {}) {
                        open = false;
                        set_visibility(&window, &presence, false);
                    }
                    if matches!(request.command, Command::OpenProject {}) {
                        // The bridge accepts no URL or executable from the webview.
                        std::thread::spawn(|| {
                            let _ = std::process::Command::new("/usr/bin/open")
                                .arg("https://github.com/djalmajr/vpnt")
                                .status();
                        });
                    }
                    if let Command::Resize { height: requested } = request.command {
                        height = requested;
                        reposition(&window, anchor, height);
                    }
                    let quit_request = matches!(request.command, Command::RequestQuit { .. });
                    if let Command::Dismiss {
                        id,
                        state,
                        log_len,
                        last_timestamp,
                    } = &request.command
                    {
                        // The close is recorded here (and the command then
                        // follows to the actor, like resize), so the tray
                        // follows the notice the webview closed. Dismiss
                        // never touches the pending quit state: it is not a
                        // quit request, and it does not authorize exit.
                        dismissed::record(
                            &mut dismissed_notices,
                            id,
                            *state,
                            *log_len,
                            *last_timestamp,
                        );
                        show_icon(
                            &mut icons,
                            last_snapshot.as_ref(),
                            false,
                            &dismissed_notices,
                        );
                    }
                    let id = request.id.clone();
                    if quit_request {
                        pending_quit.insert(id.clone());
                    }
                    let metadata = metadata_request(&request.command);
                    if metadata && let Ok(mut pending) = pending_metadata.lock() {
                        // Recorded before the send: the actor may answer first.
                        pending.insert(id.clone());
                    }
                    if application.send(request, received).is_err() {
                        if quit_request {
                            pending_quit.remove(&id);
                        }
                        if metadata && let Ok(mut pending) = pending_metadata.lock() {
                            pending.remove(&id);
                        }
                        let reply = Reply::error(id, "backend_unavailable");
                        // A failed metadata request proves nothing about the tunnel.
                        if !metadata {
                            // A failed request is never a verified tunnel.
                            show_icon(
                                &mut icons,
                                reply.snapshot.as_ref(),
                                reply.error.is_some(),
                                &dismissed_notices,
                            );
                        }
                        // A quit request that never reaches the actor must not be
                        // read as silence: keep the app open and readable.
                        if quit_request && !open {
                            reposition(&window, anchor, height);
                            set_visibility(&window, &presence, true);
                            window.set_focus();
                            open = true;
                        }
                        if let Ok(json) = serde_json::to_string(&reply) {
                            let _ =
                                webview.evaluate_script(&format!("window.__vpntReply?.({json})"));
                        }
                    }
                }
            }
            Event::UserEvent(UserEvent::Ctl(pending)) => {
                // The listener allowlist already refused everything a client may
                // not do; the router re-checks it, keeps the answer on its own
                // socket and feeds the same actor the WebView uses. Metadata
                // the WebView handler answers synchronously (`InspectOvpn`)
                // is answered here too, from the same source, instead of
                // reaching the actor's `unsupported` arm; everything else,
                // `SaveProfile` with its `ovpn_config` included, follows to
                // the actor exactly as a WebView save does.
                ctl_router.submit_with_metadata(
                    pending,
                    |request| {
                        // A dismiss over the socket records and re-applies
                        // the icon before it is forwarded, exactly like the
                        // WebView dismiss arm above; the request then
                        // follows to the actor as a no-op there.
                        if let Command::Dismiss {
                            id,
                            state,
                            log_len,
                            last_timestamp,
                        } = &request.command
                        {
                            dismissed::record(
                                &mut dismissed_notices,
                                id,
                                *state,
                                *log_len,
                                *last_timestamp,
                            );
                            show_icon(
                                &mut icons,
                                last_snapshot.as_ref(),
                                false,
                                &dismissed_notices,
                            );
                        }
                        application.send(request, std::time::Instant::now())
                    },
                    |request| {
                        if synchronous_metadata(&request.command) {
                            crate::bridge::ovpn::reply(&request.id, &request.command)
                        } else {
                            None
                        }
                    },
                );
            }
            // The new app is in the place of this one: this one goes out of
            // sight before it opens. Nothing here waits.
            Event::UserEvent(UserEvent::HandOver(hand_over::Request::GiveWay(answer))) => {
                open = false;
                set_visibility(&window, &presence, false);
                show_tray(&mut icons, false);
                if let Err(std::sync::mpsc::SendError(listener)) = answer.send(ctl_listener.take())
                {
                    // Too late: nothing will be opened.
                    ctl_listener = listener;
                    show_tray(&mut icons, true);
                }
            }
            Event::UserEvent(UserEvent::HandOver(hand_over::Request::ComeBack(answer))) => {
                if ctl_listener.is_none() {
                    ctl_listener = listen();
                }
                show_tray(&mut icons, true);
                let _ = answer.send(());
            }
            Event::UserEvent(UserEvent::Reply(reply)) => {
                // The external quit's answer never reaches the webview, the
                // tray or the ctl sockets: the shared pending state answers
                // it here and nowhere else, and an unrelated reply leaves the
                // pending state untouched and takes the normal path below.
                if let Some(state) = external_quit::pending_state() {
                    match state.handle_reply(&reply, || ctl::stop(&mut ctl_listener)) {
                        external_quit::ReplyOutcome::Unrelated => {}
                        external_quit::ReplyOutcome::Terminate => {
                            // The teardown is proven: the control socket was
                            // stopped before the pending state answered
                            // AppKit `true` and released. Let AppKit complete
                            // termination, and keep the exit idempotent.
                            *control_flow = ControlFlow::Exit;
                            return;
                        }
                        external_quit::ReplyOutcome::Refuse => {
                            // Answered `false`: the app stays open and
                            // readable.
                            external_quit::diagnostic(format!(
                                "external quit refused ({}): staying open",
                                reply.error.as_deref().unwrap_or("malformed reply")
                            ));
                            return;
                        }
                    }
                }
                // A ctl answer belongs to the socket that asked: `deliver`
                // consumes it there, so it never reaches the webview or the
                // tray. Everything in the closure is the WebView reply's own
                // handling, unchanged and in the same order; an
                // exit-authorized ctl reply reports `true` after delivery
                // and runs the same exit steps below.
                let ctl_exit = ctl_router.deliver(reply, |mut reply| {
                    // The tray follows the same reply the webview receives, before
                    // it is serialized. The snapshot is kept so a dismiss can
                    // re-apply the icon before the next reply, and the closed
                    // notices are pruned against it. After pruning, the
                    // snapshot is stamped with the shared dismissal verdict
                    // (VPT-83) so the panel reads the same dismissal as the
                    // tray; the stamped reply is the one serialized below.
                    if let Some(snapshot) = &reply.snapshot {
                        last_snapshot = Some(snapshot.clone());
                        dismissed::prune(&mut dismissed_notices, snapshot);
                    }
                    if let Some(snapshot) = &mut reply.snapshot {
                        dismissed::stamp(snapshot, &dismissed_notices);
                    }
                    show_icon(
                        &mut icons,
                        reply.snapshot.as_ref(),
                        reply.error.is_some(),
                        &dismissed_notices,
                    );
                    // A typed confirmation, or a quit request that errored, is
                    // readable in the panel: when the window is closed, open it
                    // first — the reply is never delivered silently to a hidden
                    // webview. A metadata answer or an unrelated reply keeps the
                    // window hidden.
                    let readable = quit_reply_needs_panel(&reply, &mut pending_quit);
                    if readable && !open {
                        reposition(&window, anchor, height);
                        set_visibility(&window, &presence, true);
                        window.set_focus();
                        open = true;
                    }
                    if let Ok(json) = serde_json::to_string(&reply) {
                        let _ = webview.evaluate_script(&format!("window.__vpntReply?.({json})"));
                    }
                    // The reply is delivered first; only the typed exit mark,
                    // with no error, authorizes the close.
                    if crate::bridge::exit_authorized(&reply) {
                        ctl::stop(&mut ctl_listener);
                        *control_flow = ControlFlow::Exit;
                    }
                });
                if ctl_exit {
                    ctl::stop(&mut ctl_listener);
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::Metadata(reply)) => {
                // A ctl answer can never be a metadata answer (its allowlist
                // excludes them), and a WebView one is never consumed here:
                // `deliver` routes each to its own path.
                let ctl_exit = ctl_router.deliver(reply, |reply| {
                    // A metadata answer never updates the authoritative tray snapshot.
                    if let Ok(json) = serde_json::to_string(&reply) {
                        let _ = webview.evaluate_script(&format!("window.__vpntReply?.({json})"));
                    }
                });
                if ctl_exit {
                    ctl::stop(&mut ctl_listener);
                    *control_flow = ControlFlow::Exit;
                }
            }

            Event::WindowEvent {
                event: WindowEvent::Focused(false) | WindowEvent::CloseRequested,
                ..
            } => {
                open = false;
                set_visibility(&window, &presence, false);
            }
            Event::LoopDestroyed => {
                // A normal quit unlinks the control socket; a crash leaves a
                // stale file that the next start's bind replaces.
                ctl::stop(&mut ctl_listener);
            }
            _ => {}
        }
    });
}

/// Certificate listing can wait on the token module, so it runs in the actor;
/// this callback answers only metadata that cannot block.
fn synchronous_metadata(command: &Command) -> bool {
    !matches!(command, Command::ListCertificates { .. })
}

/// Places the panel under `anchor` on its screen; without an anchor, or when
/// AppKit placement fails, only the size follows the request.
fn reposition(window: &Window, anchor: Option<placement::Anchor>, height: u32) {
    if let Some(anchor) = anchor {
        match placement::apply(window, anchor, height) {
            Ok(()) => return,
            Err(error) => eprintln!("Could not place popover: {error}"),
        }
    }
    window.set_inner_size(LogicalSize::new(320, height.clamp(180, 720)));
}

/// Builds the status item at menu-bar size and puts the open lock on it, before
/// the item first draws and before any snapshot proves otherwise. The context
/// menu is the status item's only reachable Quit gesture: left click toggles
/// the panel, right click opens the menu without touching the visibility flag.
fn create_tray(
    icons: &mut Option<icon::Controller>,
    context_menu: Option<Box<dyn tray_icon::menu::ContextMenu>>,
) -> Result<(), String> {
    let placeholder = icon::placeholder().map_err(|error| error.to_string())?;
    let mut builder = TrayIconBuilder::new()
        .with_icon_templated(placeholder)
        .with_tooltip(icon::TOOLTIP)
        .with_menu_on_left_click(false);
    if let Some(menu) = context_menu {
        // Right click shows the context menu (the default); the left click
        // toggles the panel and never opens the menu.
        builder = builder.with_menu(menu);
    }
    let tray = builder.build().map_err(|error| error.to_string())?;
    *icons = Some(icon::Controller::new(tray).map_err(|error| error.to_string())?);
    Ok(())
}

/// Takes the status item out of the menu bar or puts it back.
fn show_tray(icons: &mut Option<icon::Controller>, visible: bool) {
    if let Some(Err(error)) = icons.as_mut().map(|icons| icons.set_visible(visible)) {
        eprintln!("Could not update tray icon: {error}");
    }
}

/// Applies the reply's icon, reporting a symbol AppKit cannot resolve instead of
/// keeping a stale reading silently.
fn show_icon(
    icons: &mut Option<icon::Controller>,
    snapshot: Option<&Snapshot>,
    error: bool,
    dismissed: &HashMap<String, dismissed::Dismissed>,
) {
    let Some(controller) = icons else {
        return;
    };
    if let Err(error) = controller.show(snapshot, error, dismissed) {
        eprintln!("Could not update tray icon: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unrelated_reply_cannot_consume_a_pending_quit() {
        let mut pending = HashSet::from(["quit-fixture".into()]);
        let poll = Reply::error("poll-fixture".into(), "backend_unavailable");
        let quit = Reply::error("quit-fixture".into(), "backend_unavailable");
        assert!(!quit_reply_needs_panel(&poll, &mut pending));
        assert!(quit_reply_needs_panel(&quit, &mut pending));
        assert!(!quit_reply_needs_panel(&quit, &mut pending));
        assert!(pending.is_empty());
    }

    #[test]
    fn the_window_callback_answers_only_metadata_that_cannot_block() {
        assert!(!synchronous_metadata(&Command::ListCertificates {
            module: "/fixture/token.dylib".into()
        }));
        assert!(synchronous_metadata(&Command::InspectOvpn {
            content: "<ca>fixture</ca>".into()
        }));
    }

    #[test]
    fn a_certificate_listing_reply_never_moves_the_tray_icon() {
        use crate::{
            app::App,
            bridge::{CertificateView, Request},
            keychain::MacKeychain,
            model::VpnKind,
            session::ConnectionState,
        };
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };

        // A verified SSL tunnel is on the tray before any listing runs.
        let mut snapshot = App::demo().snapshot();
        snapshot.demo = false;
        snapshot.helper = "installed";
        snapshot.vpns.truncate(1);
        snapshot.vpns[0].profile.kind = VpnKind::Ssl;
        snapshot.vpns[0].state = ConnectionState::Connected;
        let prior = icon::icon_for(Some(&snapshot), false, &std::collections::HashMap::new());
        assert_eq!(prior, icon::Icon::Connected);

        // The real actor answers a listing the webview asks for.
        let (tx, rx) = mpsc::channel();
        let application = worker::Worker::spawn::<MacKeychain>(
            || (None, None),
            move |reply| {
                let _ = tx.send(reply);
            },
        )
        .unwrap();
        let pending = Mutex::new(HashSet::new());
        let ask = |id: &str, module: &str| {
            let command = Command::ListCertificates {
                module: module.into(),
            };
            assert!(metadata_request(&command));
            // The IPC arm records the id before the send.
            pending.lock().unwrap().insert(id.to_owned());
            application
                .send(
                    Request {
                        id: id.into(),
                        locale: None,
                        command,
                    },
                    Instant::now(),
                )
                .unwrap();
        };
        ask("listing-error", "relative.dylib");
        let failed = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(failed.error.as_deref(), Some("invalid_module"));
        assert!(failed.snapshot.is_none());
        // The selector this reply skips would have moved the icon.
        assert_eq!(
            icon::icon_for(
                failed.snapshot.as_ref(),
                failed.error.is_some(),
                &std::collections::HashMap::new()
            ),
            icon::Icon::Warning
        );
        assert!(matches!(
            reply_event(failed, &pending),
            UserEvent::Metadata(_)
        ));

        // The success shape the actor returns when the module answers.
        let listed = Reply {
            id: "listing-ok".into(),
            certificates: Some(vec![CertificateView {
                id: "000aff".into(),
                subject: Some("subject".into()),
                issuer: None,
                not_before: None,
                not_after: None,
            }]),
            ..Reply::default()
        };
        pending.lock().unwrap().insert("listing-ok".into());
        assert_eq!(
            icon::icon_for(
                listed.snapshot.as_ref(),
                listed.error.is_some(),
                &std::collections::HashMap::new()
            ),
            icon::Icon::Open
        );
        assert!(matches!(
            reply_event(listed, &pending),
            UserEvent::Metadata(_)
        ));

        // The control: a snapshot reply still takes the tray path.
        let event = reply_event(
            Reply::from_result("snapshot".into(), Ok(snapshot)),
            &pending,
        );
        let UserEvent::Reply(reply) = &event else {
            panic!("a snapshot reply must move the tray");
        };
        assert_eq!(
            icon::icon_for(
                reply.snapshot.as_ref(),
                reply.error.is_some(),
                &std::collections::HashMap::new()
            ),
            prior
        );
        drop(application);
    }

    #[test]
    fn the_typed_exit_reply_is_the_only_reply_that_closes_the_host() {
        use crate::{
            app::App,
            bridge::{QuitResult, QuitTargetView, exit_authorized, normalize_legacy_quit},
        };
        let snapshot = App::demo().snapshot();

        // A valid exit, carrying the normal snapshot, authorizes the close.
        let exit = Reply::exit_quit("exit".into(), snapshot.clone());
        assert!(exit_authorized(&exit));

        // A confirmation with fictional targets does not.
        let confirm = Reply::confirm_quit(
            "confirm".into(),
            snapshot.clone(),
            vec![
                QuitTargetView {
                    id: "one".into(),
                    name: "One".into(),
                },
                QuitTargetView {
                    id: "two".into(),
                    name: "Two".into(),
                },
            ],
        );
        assert!(!exit_authorized(&confirm));

        // An error never authorizes the close.
        let error = Reply::error("error".into(), "backend_unavailable");
        assert!(!exit_authorized(&error));

        // The common result of any other action cannot close the host either.
        let common = Reply::from_result("common".into(), Ok(snapshot.clone()));
        assert!(!exit_authorized(&common));

        // Hostile synthetic replies: the typed exit mark with an error attached,
        // or a confirmation with an error attached, never authorize the close.
        let exit_with_error = Reply {
            error: Some("backend_unavailable".into()),
            quit: Some(QuitResult::Exit {}),
            snapshot: Some(snapshot.clone()),
            ..Reply::default()
        };
        assert!(!exit_authorized(&exit_with_error));
        let confirm_with_error = Reply {
            error: Some("backend_unavailable".into()),
            quit: Some(QuitResult::Confirm {
                targets: vec![QuitTargetView {
                    id: "one".into(),
                    name: "One".into(),
                }],
            }),
            snapshot: Some(snapshot.clone()),
            ..Reply::default()
        };
        assert!(!exit_authorized(&confirm_with_error));

        // The legacy WebView call is retired at the boundary: it normalizes to
        // a selection query with no confirmed ids -- never an automatic
        // confirmation -- while the typed variants pass through unchanged.
        let normalized = normalize_legacy_quit(Command::Quit {});
        assert!(matches!(
            normalized,
            Command::RequestQuit {
                confirmed_ids: None
            }
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::RequestQuit {
                confirmed_ids: None,
            }),
            Command::RequestQuit {
                confirmed_ids: None
            }
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::RequestQuit {
                confirmed_ids: Some(vec!["one".into(), "two".into()]),
            }),
            Command::RequestQuit {
                confirmed_ids: Some(ids)
            } if ids.len() == 2 && ids[0] == "one" && ids[1] == "two"
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::GetSnapshot {}),
            Command::GetSnapshot {}
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::Hide {}),
            Command::Hide {}
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::OpenProject {}),
            Command::OpenProject {}
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::Resize { height: 320 }),
            Command::Resize { height: 320 }
        ));

        // The typed exit remains the only close: a reply to the normalized
        // legacy request that asks for confirmation with targets does not
        // close the host, and neither does a typed confirmation with an error.
        let legacy_confirm = Reply::confirm_quit(
            "legacy-query".into(),
            snapshot.clone(),
            vec![QuitTargetView {
                id: "one".into(),
                name: "One".into(),
            }],
        );
        assert!(!exit_authorized(&legacy_confirm));
    }
}
