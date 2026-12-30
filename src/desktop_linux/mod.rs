const PRODUCT_NAME: &str = "VPN Tray";
// DESIGN.md, Conflicting visual priorities: --panel-min-height: 480px.
const DEFAULT_HEIGHT: u32 = 480;
/// The Linux shell always identifies itself, with or without Omarchy. The UI
/// uses this marker instead of navigator.platform or a user agent.
const PLATFORM_SCRIPT: &str = "document.documentElement.dataset.platform='linux';";

fn initialization_script(omarchy_script: Option<String>) -> String {
    let mut script = PLATFORM_SCRIPT.to_owned();
    if let Some(omarchy_script) = omarchy_script {
        script.push_str(&omarchy_script);
    }
    script
}
/// StatusNotifierItem Id. Trays such as Omarchy's pin items by this Id, so it
/// must not change between runs (tray-icon's default embeds the process id).
const TRAY_ID: &str = "vpnt";
/// Desktop entry id of the panel window under Omarchy on Hyprland. GTK 3 copies
/// the program name into the window id the dock looks up, and this id matches
/// `packaging/linux/dev.djalmajr.vpnt.panel.desktop`, a `NoDisplay` entry that
/// keeps the opened popover out of the dock without hiding the launcher.
const PANEL_APP_ID: &str = "dev.djalmajr.vpnt.panel";

/// Program name of the panel process, chosen before GTK initializes. Outside
/// Omarchy on Hyprland the window keeps the default `vpnt` identity; the
/// GApplication identity (tao builds it with app id `None`) and the tray Id are
/// untouched either way.
fn panel_prgname(omarchy: bool, hyprland: bool) -> &'static str {
    if omarchy && hyprland {
        PANEL_APP_ID
    } else {
        "vpnt"
    }
}

mod backend;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use backend::Backend as TestBackend;
/// The local control channel shared with macOS: the same file, included so
/// both hosts route a `vpnt ctl` request into the same actor.
#[path = "../desktop/ctl.rs"]
mod ctl;
/// The dismissal identity contract shared with macOS: the same file, included
/// directly so both hosts record and match a closed notice identically. Its
/// tests exercise the macOS selector and run only there.
#[path = "../desktop/dismissed.rs"]
mod dismissed;
mod icon;
mod launcher_icon;
mod omarchy;
mod placement;
pub(crate) mod preferences;
#[cfg(test)]
mod tests;
mod tray_menu;

use crate::{
    assets::{CONTENT_SECURITY_POLICY, asset},
    bridge::{Command, Reply, Request, parse_request, trusted_origin},
    diagnostic_sink::{BROKER, Sink},
    model::Snapshot,
};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tao::{
    dpi::LogicalSize,
    event::{Event, StartCause, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    platform::unix::{WindowBuilderExtUnix, WindowExtUnix},
    window::{Window, WindowBuilder},
};
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent, menu::MenuEvent};
use wry::{NewWindowResponse, WebViewBuilder, WebViewBuilderExtUnix, http::Response};
use zeroize::Zeroizing;

enum UserEvent {
    Tray(TrayIconEvent, Option<placement::Anchor>),
    /// One tray-menu click, by the item's stable id. Resolving the id is
    /// the loop's work, never the global handler's.
    Menu(String),
    Ipc(Zeroizing<String>, Instant),
    /// One `vpnt ctl` request, handed over by the control listener.
    Ctl(crate::ctl::Pending),
    /// The WebView is navigating (initial load, reload, or a new URL): the
    /// page state — including any quit confirmation (VPT-88) — is gone.
    Navigated,
    /// Boxed: a snapshot is much larger than any other event.
    Reply(Box<Reply>),
    Theme(omarchy::Theme),
    Show {
        generation: u64,
        height: u32,
        anchor: Option<placement::Anchor>,
    },
    Placed {
        generation: u64,
        height: u32,
        anchor: Option<placement::Anchor>,
    },
}

/// Whether a ctl body is the internal show-panel request. The Linux host
/// answers it itself, before the router: it opens the panel, never the
/// actor. Extra fields are refused by the bridge parser.
fn is_show_panel_request(body: &str) -> bool {
    matches!(
        parse_request(body),
        Ok(request) if matches!(request.command, Command::ShowPanel {})
    )
}

pub fn run(demo: bool, show: bool) -> Result<(), Box<dyn std::error::Error>> {
    // Children inherited across an update `exec` are collected before
    // any child of this image is created.
    crate::single_instance::start_inherited_reaper();
    // A normal copy takes the instance lock before window, tray, backend
    // or any child; when another copy holds it, the decision asks that
    // copy to show the panel (retrying the lock first) and this copy
    // exits 0 instead of opening a second one. `--demo` never locks.
    let mut instance_lock = None;
    if !demo {
        match crate::single_instance::acquire_or_show() {
            crate::single_instance::SingleInstanceDecision::Open(lock) => {
                instance_lock = lock;
            }
            crate::single_instance::SingleInstanceDecision::Shown => return Ok(()),
            crate::single_instance::SingleInstanceDecision::AlreadyOpen => {
                eprintln!("VPN Tray is already open.");
                return Ok(());
            }
        }
    }
    let _instance_lock = instance_lock;
    // The detection picks the program name, so it runs before GTK initializes:
    // building the event loop initializes GTK, which reads the prgname once.
    let detected = omarchy::detect(
        std::env::var_os("OMARCHY_PATH")
            .as_deref()
            .map(std::path::Path::new),
        std::path::Path::new("/usr/share/omarchy"),
    );
    glib::set_prgname(Some(panel_prgname(detected, placement::hyprland())));
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    // The Omarchy bar tints the `-symbolic` icon it can resolve, so under it the
    // theme owns the icon's color and contrast, live across theme changes. The
    // tray starts on the open lock (no snapshot has proved anything yet) and the
    // reading follows every authoritative reply; see `Tray::publish`.
    let initial_theme = if detected {
        let theme_proxy = event_loop.create_proxy();
        omarchy::start(omarchy::Paths::new(&home), move |theme| {
            let _ = theme_proxy.send_event(UserEvent::Theme(theme));
        })?
    } else {
        None
    };
    // The Omarchy launcher does not tint app icons, so the running app keeps
    // its user-dir copy tinted with the menu text color (and drops a stale
    // one off Omarchy). Cosmetic only: it never fails startup.
    launcher_icon::sync_at_startup(&home, detected, initial_theme.as_ref());
    let proxy = event_loop.create_proxy();
    let generation = Arc::new(placement::Generation::default());
    let placement_proxy = event_loop.create_proxy();
    let positioner = placement::Positioner::new(
        Arc::clone(&generation),
        detected,
        move |generation, height, anchor, opening| {
            let event = if opening {
                UserEvent::Show {
                    generation,
                    height,
                    anchor,
                }
            } else {
                UserEvent::Placed {
                    generation,
                    height,
                    anchor,
                }
            };
            let _ = placement_proxy.send_event(event);
        },
    )?;
    let tray_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event, placement::capture()));
    }));
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::Menu(event.id().as_ref().to_owned()));
    }));
    let window = WindowBuilder::new()
        .with_title(PRODUCT_NAME)
        .with_inner_size(LogicalSize::new(320, DEFAULT_HEIGHT))
        .with_visible(false)
        .with_transparent(true)
        .with_decorations(false)
        .with_always_on_top(true)
        .with_resizable(false)
        .with_skip_taskbar(true)
        .with_rgba_visual(true)
        .build(&event_loop)?;
    // Cloned before the IPC handler below moves `proxy`: a navigation
    // (initial load, reload) reports itself here so the host can drop the
    // quit-confirmation mark the discarded page carried (VPT-88).
    let navigation_proxy = proxy.clone();
    let mut webview_builder = WebViewBuilder::new();
    let omarchy_script = if detected {
        Some(initial_theme.as_ref().map_or_else(
            || "document.documentElement.dataset.desktop='omarchy';".to_owned(),
            omarchy::script,
        ))
    } else {
        None
    };
    let script = initialization_script(omarchy_script);
    webview_builder = webview_builder.with_initialization_script(script.as_str());
    let webview = webview_builder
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
                let _ = proxy.send_event(UserEvent::Ipc(body, Instant::now()));
            }
        })
        .with_navigation_handler(move |url| {
            navigation_decision(&url, || {
                let _ = navigation_proxy.send_event(UserEvent::Navigated);
            })
        })
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .build_gtk(window.default_vbox().expect("default GTK box"))?;
    let reply_proxy = event_loop.create_proxy();
    let backend = backend::Backend::new(demo, move |reply| {
        let _ = reply_proxy.send_event(UserEvent::Reply(Box::new(reply)));
    })?;
    // The local control socket lives as long as the event loop: bound after the
    // actor exists and unlinked on the way out. A bind failure never stops the
    // app, so a second instance or an unwritable runtime directory only prints
    // one line.
    let ctl_proxy = event_loop.create_proxy();
    let mut ctl_listener = ctl::start(move |pending| {
        let _ = ctl_proxy.send_event(UserEvent::Ctl(pending));
    });
    let mut ctl_router = ctl::Router::new();
    let mut tray: Option<Tray> = None;
    let mut open = false;
    let mut opening = 0;
    let mut anchor = None;
    let mut height = DEFAULT_HEIGHT;
    let mut last_focus_hide = None;
    let mut deadline: Option<Instant> = None;
    let mut visible = false;
    let mut menu_quit = tray_menu::MenuQuitTracker::default();
    let mut menu_request_seq: u64 = 0;
    let mut restart = false;
    let original_args: Vec<String> = std::env::args().collect();
    event_loop.run(move |event, _, control_flow| {
        *control_flow = deadline.map_or(ControlFlow::Wait, ControlFlow::WaitUntil);
        match event {
            Event::NewEvents(StartCause::Init) => {
                match Tray::new(detected, home.clone()) {
                    Ok(created) => tray = Some(created),
                    Err(error) => {
                        eprintln!("Could not create tray icon: {error}");
                        ctl::stop(&mut ctl_listener);
                        *control_flow = ControlFlow::Exit;
                        return;
                    }
                }
                if show {
                    let current = placement::advance(&generation);
                    opening = current;
                    let queued = reposition(
                        &window,
                        &positioner,
                        placement::click_request(current, None, height),
                    );
                    open = true;
                    if queued {
                        deadline = Some(Instant::now() + Duration::from_millis(400));
                    } else {
                        window.set_visible(true);
                        window.set_focus();
                        visible = true;
                    }
                }
            }
            // With the menu attached the host opens it on the right click
            // itself: no right-click `Click` reaches this loop any more.
            Event::UserEvent(UserEvent::Tray(
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                },
                click,
            )) => {
                if !open && suppress_click(last_focus_hide, Instant::now()) {
                    return;
                }
                open = !open;
                let current = placement::advance(&generation);
                let mut queued = false;
                if open {
                    opening = current;
                    anchor = click;
                    queued = reposition(
                        &window,
                        &positioner,
                        placement::click_request(current, click, height),
                    );
                }
                if open && queued {
                    deadline = Some(Instant::now() + Duration::from_millis(400));
                } else {
                    deadline = None;
                    window.set_visible(open);
                    visible = open;
                    if open {
                        window.set_focus();
                    }
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) => {
                let model = match &tray {
                    Some(tray) => tray.menu_model(),
                    None => tray_menu::TrayMenuState::default().model(),
                };
                let action = tray_menu::resolve_action(&id, &model);
                tray_menu::dispatch(
                    action,
                    &mut |command: Command| {
                        menu_request_seq += 1;
                        let request = Request {
                            id: format!("tray-menu-{menu_request_seq}"),
                            command,
                            locale: None,
                        };
                        let request_id = request.id.clone();
                        if backend.send(request, Instant::now()).is_err() {
                            if let Some(tray) = &mut tray {
                                tray.note_send_failure(&request_id);
                            }
                            send_reply(&webview, &Reply::error(request_id, "backend_unavailable"));
                        }
                    },
                    &mut || {
                        open_panel_window(
                            &window,
                            &positioner,
                            &generation,
                            &mut anchor,
                            &mut opening,
                            &mut open,
                            &mut visible,
                            &mut deadline,
                            height,
                        );
                    },
                    &mut |script: &str| {
                        if script == tray_menu::QUIT_SCRIPT {
                            menu_quit.note_menu_quit(Instant::now());
                        }
                        let _ = webview.evaluate_script(script);
                    },
                );
            }
            Event::UserEvent(UserEvent::Ipc(body, received)) => {
                if let Ok(mut request) = parse_request(&body) {
                    // A legacy Quit from a WebView is a selection query, never
                    // an automatic confirmation: normalize it before anything
                    // else sees the request.
                    request.command = crate::bridge::normalize_legacy_quit(request.command);
                    menu_quit.note_request(&request, received);
                    // The first valid snapshot request proves the renderer
                    // mounted its quit listener: the menu's Quit arms.
                    if matches!(request.command, Command::GetSnapshot { .. })
                        && let Some(tray) = &mut tray
                    {
                        tray.arm_quit();
                    }
                    if let Some(locale) = request.locale
                        && let Some(tray) = &mut tray
                    {
                        tray.set_locale(locale);
                    }
                    if matches!(request.command, Command::Hide {}) {
                        placement::advance(&generation);
                        open = false;
                        visible = false;
                        deadline = None;
                        window.set_visible(false);
                    }
                    if matches!(request.command, Command::OpenProject {}) {
                        std::thread::spawn(|| {
                            let _ = std::process::Command::new("/usr/bin/xdg-open")
                                .arg("https://github.com/djalmajr/vpnt")
                                .status();
                        });
                    }
                    if let Command::Resize { height: requested } = request.command {
                        height = requested;
                        let current = placement::advance(&generation);
                        if open && !visible {
                            opening = current;
                            reposition(
                                &window,
                                &positioner,
                                placement::click_request(current, anchor, height),
                            );
                        } else if open {
                            resize_visible(
                                &window,
                                &positioner,
                                placement::resize_request(current, opening, anchor, height),
                            );
                        } else {
                            fix_height(&window, placement::unplaced_height(height));
                        }
                    }
                    // The UI reports the quit confirmation closed without
                    // exiting (cancel, X/Esc, the error notice): unmark and
                    // republish before the command goes to the actor, which
                    // answers it ok without touching the broker (VPT-88).
                    if let Some(tray) = &mut tray {
                        tray.note_ipc_request(&request.command);
                    }
                    if let Some(tray) = &mut tray {
                        tray.note_request(&request);
                    }
                    let id = request.id.clone();
                    if backend.send(request, received).is_err() {
                        if let Some(tray) = &mut tray {
                            tray.note_send_failure(&id);
                        }
                        // A menu quit that never reached the actor must not
                        // vanish into a hidden panel.
                        if menu_quit.note_send_failure(&id) {
                            open_panel_window(
                                &window,
                                &positioner,
                                &generation,
                                &mut anchor,
                                &mut opening,
                                &mut open,
                                &mut visible,
                                &mut deadline,
                                height,
                            );
                        }
                        send_reply(&webview, &Reply::error(id, "backend_unavailable"));
                    }
                }
            }
            Event::UserEvent(UserEvent::Ctl(pending)) => {
                // The internal show-panel request from a second copy is
                // answered here, before the router: it opens the panel
                // (an already-open panel is only focused) and never
                // reaches the actor.
                if is_show_panel_request(pending.body.as_str()) {
                    open_panel_window(
                        &window,
                        &positioner,
                        &generation,
                        &mut anchor,
                        &mut opening,
                        &mut open,
                        &mut visible,
                        &mut deadline,
                        height,
                    );
                    let reply = Reply {
                        id: pending.id.clone(),
                        ..Reply::default()
                    };
                    if let Ok(json) = serde_json::to_string(&reply) {
                        let _ = pending.reply.send(json);
                    }
                } else {
                    // The listener allowlist has already refused everything the UI
                    // may do that a client may not; the router re-checks it, keeps
                    // the reply on its own socket and feeds the same actor. A
                    // dismiss crossing the socket records and republishes the
                    // tray before it is forwarded, exactly like a WebView
                    // dismiss (`note_ctl_request`).
                    ctl_router.submit(pending, |request| {
                        if let Some(tray) = &mut tray {
                            let Tray {
                                item,
                                omarchy,
                                home,
                                published,
                                routes,
                                menu: _,
                            } = tray;
                            dispatch_ctl_request(
                                routes,
                                |state| publish_tray_state(item, *omarchy, home, published, state),
                                request,
                                |request| backend.send(request, Instant::now()),
                            )
                        } else {
                            backend.send(request, Instant::now())
                        }
                    });
                }
            }
            Event::UserEvent(UserEvent::Reply(reply)) => {
                // A ctl answer belongs to the socket that asked: `deliver`
                // consumes it there, so it never reaches the webview or the
                // tray. Everything in the closure is the WebView reply's own
                // handling, unchanged and in the same order; an
                // exit-authorized ctl reply reports `true` after delivery
                // and runs the same exit steps below.
                let ctl_exit = ctl_router.deliver(*reply, |mut reply| {
                    // The reply is dispatched first; only the typed exit mark,
                    // with no error, authorizes the close. The pending placement
                    // generation is invalidated before the loop exits.
                    let exit = crate::bridge::exit_authorized(&reply);
                    if let Some(tray) = &mut tray {
                        tray.note_reply(&mut reply);
                    }
                    // A menu quit's confirmation or error is readable only
                    // in the panel: open it before the reply is delivered
                    // to a webview that may be hidden.
                    if menu_quit.needs_panel(&reply) {
                        open_panel_window(
                            &window,
                            &positioner,
                            &generation,
                            &mut anchor,
                            &mut opening,
                            &mut open,
                            &mut visible,
                            &mut deadline,
                            height,
                        );
                    }
                    send_reply(&webview, &reply);
                    if exit {
                        restart = restart_decision(&reply);
                        placement::advance(&generation);
                        ctl::stop(&mut ctl_listener);
                        *control_flow = ControlFlow::Exit;
                    }
                });
                if ctl_exit {
                    placement::advance(&generation);
                    ctl::stop(&mut ctl_listener);
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::Navigated) => {
                // A fresh page has no quit dialog: unmark (and republish,
                // when it was marked) so a reload cannot strand the menu
                // disabled (VPT-88). Only an allowed navigation gets here
                // (`navigation_decision`).
                if let Some(tray) = &mut tray {
                    tray.note_navigation();
                }
            }
            Event::UserEvent(UserEvent::Theme(theme)) => {
                let _ = webview.evaluate_script(&omarchy::script(&theme));
                launcher_icon::sync_on_theme(&home, &theme);
            }
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                if show_decision(
                    open,
                    visible,
                    true,
                    deadline.is_some_and(|at| Instant::now() >= at),
                ) == ShowDecision::Show
                {
                    deadline = None;
                    window.set_visible(true);
                    window.set_focus();
                    visible = true;
                }
            }
            Event::UserEvent(UserEvent::Show {
                generation: placed,
                height: placed_height,
                anchor: used_anchor,
            }) => {
                let decision = show_decision(
                    open,
                    visible,
                    placement::current(&generation) == placed,
                    true,
                );
                if decision != ShowDecision::Ignore {
                    if anchor.is_none() {
                        anchor = used_anchor;
                    }
                    if decision == ShowDecision::Show {
                        fix_height(&window, placed_height);
                        window.set_visible(true);
                        window.set_focus();
                        visible = true;
                        deadline = None;
                    }
                    resize_visible(
                        &window,
                        &positioner,
                        placement::resize_request(placed, opening, anchor, height),
                    );
                }
            }
            Event::UserEvent(UserEvent::Placed {
                generation: placed,
                height,
                anchor: used_anchor,
            }) => {
                let current = placement::current(&generation);
                apply_placed(&window, current, placed, height, &mut anchor, used_anchor);
            }
            Event::WindowEvent {
                event: WindowEvent::Focused(false) | WindowEvent::CloseRequested,
                ..
            } => {
                if open {
                    last_focus_hide = Some(Instant::now());
                }
                placement::advance(&generation);
                open = false;
                visible = false;
                deadline = None;
                window.set_visible(false);
            }
            Event::LoopDestroyed => {
                // A normal quit unlinks the control socket; a crash leaves a
                // stale file that the next start's bind replaces.
                ctl::stop(&mut ctl_listener);
                if restart {
                    restart_process(&original_args);
                }
            }
            _ => {}
        }
        if !matches!(*control_flow, ControlFlow::Exit) {
            *control_flow = deadline.map_or(ControlFlow::Wait, ControlFlow::WaitUntil);
        }
        let _ = &tray;
    });
}

#[derive(Debug, PartialEq)]
enum ShowDecision {
    Ignore,
    Show,
    Reposition,
}

fn show_decision(open: bool, visible: bool, current: bool, ready: bool) -> ShowDecision {
    if !open || !current || !ready {
        ShowDecision::Ignore
    } else if visible {
        ShowDecision::Reposition
    } else {
        ShowDecision::Show
    }
}

/// Only the exit the update thread generated reopens the app. Any other
/// exit-authorized reply is a quit the person asked for.
fn restart_decision(reply: &Reply) -> bool {
    crate::bridge::exit_authorized(reply) && reply.id == crate::desktop_actor::UPDATE_EXIT
}

/// The arguments of the reopening process: the same ones, without `--show`.
fn restart_command_args(original: &[String]) -> Vec<String> {
    let mut args = vec!["/usr/bin/vpnt".to_owned()];
    args.extend(
        original
            .iter()
            .skip(1)
            .filter(|arg| *arg != "--show")
            .cloned(),
    );
    args
}

/// Replaces this process with the new app, same pid and environment.
/// A failed `exec` only logs a line: the process exits as it would have.
fn restart_process(original: &[String]) {
    let args = restart_command_args(original);
    let _ = replace_process(&args[0], &args[1..]);
    (&BROKER).record("vpnt: update: restart=failed".to_owned());
}

/// Returns only when it fails.
fn replace_process(program: &str, args: &[String]) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    // The graphics libraries leave descriptors open for whoever comes next, and
    // each update would add its own.
    let flags = libc::CLOSE_RANGE_CLOEXEC as libc::c_int;
    // SAFETY: it only marks the descriptors to close when `exec` succeeds.
    unsafe { libc::close_range(3, libc::c_uint::MAX, flags) };
    std::process::Command::new(program).args(args).exec()
}

/// Opens and focuses the panel (the menu's "Open panel" path): an already
/// open panel is only focused, never toggled closed. The placement goes
/// through the same queue the tray click uses.
#[allow(
    clippy::too_many_arguments,
    reason = "the panel state the event loop already keeps apart"
)]
fn open_panel_window(
    window: &Window,
    positioner: &placement::Positioner,
    generation: &Arc<placement::Generation>,
    anchor: &mut Option<placement::Anchor>,
    opening: &mut u64,
    open: &mut bool,
    visible: &mut bool,
    deadline: &mut Option<Instant>,
    height: u32,
) {
    if *open {
        window.set_focus();
        return;
    }
    *open = true;
    let current = placement::advance(generation);
    *opening = current;
    let queued = reposition(
        window,
        positioner,
        placement::click_request(current, *anchor, height),
    );
    if queued {
        *deadline = Some(Instant::now() + Duration::from_millis(400));
    } else {
        *deadline = None;
        window.set_visible(true);
        *visible = true;
        window.set_focus();
    }
}

fn accept_placement(
    current: u64,
    placed: u64,
    height: u32,
    anchor: &mut Option<placement::Anchor>,
    used_anchor: Option<placement::Anchor>,
) -> Option<u32> {
    let height = placement::applied_height(current, placed, height)?;
    if anchor.is_none() {
        *anchor = used_anchor;
    }
    Some(height)
}

/// Size operations of the panel window. The resize sequence goes through this
/// trait so tests can record its order without a display.
trait PanelWindow {
    /// Asks GTK for this height. On a visible floating window, Hyprland treats it
    /// as a client resize and keeps the window's center.
    fn set_height(&self, height: u32);
    fn release_bounds(&self);
    fn fix_bounds(&self, height: u32);
}

impl PanelWindow for Window {
    fn set_height(&self, height: u32) {
        self.set_inner_size(LogicalSize::new(320, height));
    }

    fn release_bounds(&self) {
        self.set_min_inner_size(None::<LogicalSize<u32>>);
        self.set_max_inner_size(None::<LogicalSize<u32>>);
        self.set_resizable(true);
    }

    fn fix_bounds(&self, height: u32) {
        let fixed = LogicalSize::new(320, height);
        self.set_min_inner_size(Some(fixed));
        self.set_max_inner_size(Some(fixed));
        self.set_resizable(false);
    }
}

/// Where placement requests go: the Hyprland positioner, or a test double.
trait Placer {
    fn supported(&self) -> bool;
    fn send(&self, request: placement::PlacementRequest) -> Result<(), ()>;
}

impl Placer for placement::Positioner {
    fn supported(&self) -> bool {
        placement::Positioner::supported(self)
    }

    fn send(&self, request: placement::PlacementRequest) -> Result<(), ()> {
        placement::Positioner::send(self, request)
    }
}

fn fix_height(window: &impl PanelWindow, height: u32) {
    window.set_height(height);
    window.fix_bounds(height);
}

/// Sizes the hidden panel and queues its placement; false when nothing will
/// answer and the caller shows it at once.
fn reposition(
    window: &impl PanelWindow,
    positioner: &impl Placer,
    request: placement::PlacementRequest,
) -> bool {
    let height = placement::unplaced_height(request.requested);
    window.release_bounds();
    window.set_height(height);
    if !positioner.supported() || positioner.send(request).is_err() {
        window.fix_bounds(height);
        false
    } else {
        true
    }
}

/// Resizes the visible panel through Hyprland, which keeps a floating window's
/// center when the client changes its own size. A GTK window still fixed at the
/// old height turns the compositor's resize down and commits the old size back,
/// so the panel grows around its center and slides under the bar. The bounds are
/// released and GTK is not resized here; `apply_placed` fixes them at the applied
/// height.
fn resize_visible(
    window: &impl PanelWindow,
    positioner: &impl Placer,
    request: placement::PlacementRequest,
) {
    if positioner.supported() {
        window.release_bounds();
        if positioner.send(request).is_ok() {
            return;
        }
    }
    fix_height(window, placement::unplaced_height(request.requested));
}

/// Fixes the panel at the height the positioner applied, or at the requested one
/// when it failed; a stale generation changes nothing.
fn apply_placed(
    window: &impl PanelWindow,
    current: u64,
    placed: u64,
    height: u32,
    anchor: &mut Option<placement::Anchor>,
    used_anchor: Option<placement::Anchor>,
) {
    if let Some(height) = accept_placement(current, placed, height, anchor, used_anchor) {
        fix_height(window, height);
    }
}

/// The tray identity for the chosen art. Both branches keep `TRAY_ID`, the tooltip,
/// the title, the plain left click and the attached context menu (the host
/// opens it on the right click); only the icon payload changes. In the locked tray-icon 0.26.1 KSNI backend `with_native_icon` is the
/// `IconName` path: it publishes the name and clears the pixmap, which is what lets
/// the Omarchy bar mask the icon with the bar's foreground. The name under Omarchy
/// is the installed file itself, so the bar reads it from disk instead of going
/// through a themed lookup a running shell can keep cached as a miss.
fn tray_builder(
    art: &icon::TrayArt,
    menu: Option<Box<dyn tray_icon::menu::ContextMenu>>,
) -> Result<TrayIconBuilder, String> {
    let mut builder = TrayIconBuilder::new()
        .with_id(TRAY_ID)
        .with_tooltip(PRODUCT_NAME)
        .with_title(PRODUCT_NAME)
        .with_menu_on_left_click(false);
    if let Some(menu) = menu {
        builder = builder.with_menu(menu);
    }
    match art {
        icon::TrayArt::SymbolicPath(path) => {
            Ok(builder
                .with_native_icon(tray_icon::NativeIcon::from_name(path.display().to_string())))
        }
        icon::TrayArt::Pixmap => {
            Ok(builder.with_icon(icon::open_lock().map_err(|error| error.to_string())?))
        }
    }
}

/// The live tray item and its reading. The item is created once, with the open
/// lock — before any snapshot can claim a tunnel — and every later reading only
/// replaces the payload (`set_native_icon` / `set_icon` on the same item), so
/// the KSNI id, the click target and the tooltip never change. Under Omarchy
/// the payload is the verified extension-less `-symbolic` file for the reading,
/// re-looked-up and content-checked on every publish: a missing or corrupted
/// variant switches to that reading's RGBA pixmap instead of claiming art the
/// bar cannot load. Anywhere else the pixmap is what always was.
struct Tray {
    item: tray_icon::TrayIcon,
    omarchy: bool,
    home: PathBuf,
    /// The last payload published: an unchanged reading does no work.
    published: Option<(icon::TrayState, icon::TrayArt)>,
    routes: TrayRoutes,
    /// The context-menu state derived from the stamped snapshots.
    menu: tray_menu::TrayMenuState,
}

/// What one event proves to the tray's reading.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    /// Nothing this event carries speaks for the reading: it stays as it is.
    Keep,
    /// Publish this reading now.
    Publish(icon::TrayState),
}

/// The pure half of the tray: which reading each request and reply proves,
/// without a tray item or a display to talk to. `Tray` only applies what this
/// decides, so every routing rule is testable as a plain function (tests).
#[derive(Default)]
struct TrayRoutes {
    /// The newest authoritative snapshot, so a dismissal re-applies the reading
    /// of the remaining tunnels before the next reply arrives.
    last_snapshot: Option<Snapshot>,
    /// Notices the owner closed, keyed by profile id (shared contract in
    /// `dismissed`).
    dismissed_notices: HashMap<String, dismissed::Dismissed>,
    /// Request ids whose answer comes from a metadata source: certificate
    /// listings and OpenVPN inspections. Their replies are delivered to the
    /// webview but never move the tray, in success or in failure.
    pending_metadata: HashSet<String>,
}

/// The tray note a ctl request makes before it reaches the actor: only a
/// `Dismiss` is forwarded to `TrayRoutes::note_request` — the same note
/// the WebView arm makes — so a socket dismiss records the closed notice
/// and republishes the tray exactly like a panel dismiss. Every other
/// ctl command keeps its route untouched: a metadata command noted here
/// would park its id in `pending_metadata`, and a ctl reply never passes
/// `note_reply`, the one place that removes it. Extracted from the ctl
/// arm so the host-level contract is testable without a tray item or an
/// event loop (tests below).
fn note_ctl_request(routes: &mut TrayRoutes, request: &Request) -> Route {
    match request.command {
        Command::Dismiss { .. } => routes.note_request(request),
        _ => Route::Keep,
    }
}

/// The ctl arm's dispatch, extracted so the publish step is testable with
/// a recording publisher instead of a real tray item: note the request,
/// publish whatever reading that proves, then hand the request to the
/// actor through `send`. Dropping the publish call fails the dispatch
/// test below.
fn dispatch_ctl_request(
    routes: &mut TrayRoutes,
    mut publish: impl FnMut(icon::TrayState),
    request: Request,
    send: impl FnOnce(Request) -> Result<(), ()>,
) -> Result<(), ()> {
    if let Route::Publish(state) = note_ctl_request(routes, &request) {
        publish(state);
    }
    send(request)
}

/// One tray publish against borrowed fields, so the ctl arm can lend the
/// publisher disjoint fields of `Tray` while `routes` is borrowed
/// separately. `Tray::publish` is this same body over `&mut self`.
fn publish_tray_state(
    item: &mut tray_icon::TrayIcon,
    omarchy: bool,
    home: &Path,
    published: &mut Option<(icon::TrayState, icon::TrayArt)>,
    state: icon::TrayState,
) {
    let art = Tray::art_for(omarchy, home, state);
    if *published == Some((state, art.clone())) {
        return;
    }
    let result = match &art {
        icon::TrayArt::SymbolicPath(path) => item
            .set_native_icon(Some(tray_icon::NativeIcon::from_name(
                path.display().to_string(),
            )))
            .map_err(|error| error.to_string()),
        icon::TrayArt::Pixmap => state
            .icon()
            .map_err(|error| error.to_string())
            .and_then(|icon| item.set_icon(Some(icon)).map_err(|e| e.to_string())),
    };
    match result {
        Ok(()) => *published = Some((state, art)),
        Err(error) => eprintln!("Could not update tray icon: {error}"),
    }
}

impl TrayRoutes {
    /// The reading the newest snapshot proves right now.
    fn reading(&self) -> icon::TrayState {
        icon::tray_state(self.last_snapshot.as_ref(), false, &self.dismissed_notices)
    }

    /// Records what the request answers before it is sent: metadata answers are
    /// recognized by id when they come back, and a closed notice is recorded
    /// here so the tray follows the notice the webview closed immediately —
    /// the dismissed profile reads as off at once, and the reading of the
    /// remaining tunnels shows before the next reply.
    fn note_request(&mut self, request: &Request) -> Route {
        if matches!(
            request.command,
            Command::InspectOvpn { .. } | Command::ListCertificates { .. }
        ) {
            self.pending_metadata.insert(request.id.clone());
        }
        if let Command::Dismiss {
            id,
            state,
            log_len,
            last_timestamp,
        } = &request.command
        {
            // An ineligible state is refused by the contract, exactly as on
            // macOS: only a closed eligible notice reads the profile as off.
            dismissed::record(
                &mut self.dismissed_notices,
                id,
                *state,
                *log_len,
                *last_timestamp,
            );
            return Route::Publish(self.reading());
        }
        Route::Keep
    }

    /// The request never reached the actor: its answer will not arrive, and a
    /// failed request proves no tunnel.
    fn note_send_failure(&mut self, id: &str) -> Route {
        if self.pending_metadata.remove(id) {
            return Route::Keep;
        }
        Route::Publish(icon::TrayState::Warning)
    }

    /// Routes one actor reply. A metadata answer never moves the reading. A
    /// reply carrying the snapshot replaces it and prunes the closed notices
    /// against it. A failed reply is attention whatever it carries. A reply
    /// with neither snapshot nor error (a resize echo, a hide) proves nothing
    /// either way: the snapshot is kept and the reading stays put. A
    /// snapshot-carrying reply is also stamped with the shared dismissal
    /// verdict (VPT-83), strictly after `prune`, so the panel the caller
    /// sends it to reads the same dismissal as the tray.
    fn note_reply(&mut self, reply: &mut Reply) -> Route {
        if self.pending_metadata.remove(&reply.id) {
            return Route::Keep;
        }
        if let Some(snapshot) = &reply.snapshot {
            self.last_snapshot = Some(snapshot.clone());
            dismissed::prune(&mut self.dismissed_notices, snapshot);
        }
        if let Some(snapshot) = &mut reply.snapshot {
            dismissed::stamp(snapshot, &self.dismissed_notices);
        }
        if reply.snapshot.is_some() || reply.error.is_some() {
            return Route::Publish(icon::tray_state(
                reply.snapshot.as_ref(),
                reply.error.is_some(),
                &self.dismissed_notices,
            ));
        }
        Route::Keep
    }
}

#[cfg(test)]
#[test]
fn ctl_request_note_records_a_dismiss_before_the_actor_sees_it() {
    use crate::session::ConnectionState::Dropped;
    let profile: crate::model::Profile = serde_json::from_str(
        r#"{"id":"b","name":"profile b","kind":"ssl","gateway":"vpn.example.com","username":"user.name","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"}"#,
    )
    .unwrap();
    let snapshot = Snapshot {
        version: "0.0.0-test",
        component_version: crate::identifiers::COMPONENT_VERSION,
        demo: false,
        helper: "installed",
        component_operation: None,
        enrollment: None,
        preferences: crate::preferences::Preferences::default(),
        vpns: vec![crate::model::VpnView {
            cleaning: false,
            cleanup_verifying: false,
            profile,
            attempt: 0,
            state: Dropped,
            failure: None,
            notice_dismissed: false,
            retry_at: None,
            test: None,
            has_password: true,
            has_psk: true,
            log: vec![crate::model::LogEntry {
                timestamp: 7,
                state: Dropped,
                failure: None,
                restored: false,
                test: None,
            }],
        }],
        ovpn_route_diagnostics_available: None,
        ovpn_route_diagnostic: None,
        update: None,
    };
    let mut routes = TrayRoutes::default();
    let mut reply = Reply {
        id: "r1".to_owned(),
        snapshot: Some(snapshot),
        ..Reply::default()
    };
    assert_eq!(
        routes.note_reply(&mut reply),
        Route::Publish(icon::TrayState::Warning)
    );
    let request = Request {
        id: "ctl-d1".to_owned(),
        command: Command::Dismiss {
            id: "b".to_owned(),
            state: Dropped,
            log_len: 1,
            last_timestamp: Some(7),
        },
        locale: None,
    };
    // The ctl pre-send note alone closes the notice: the reading drops the
    // warning before any reply, and the recorded identity is the sent one.
    assert_eq!(
        note_ctl_request(&mut routes, &request),
        Route::Publish(icon::TrayState::Open)
    );
    assert_eq!(
        routes.dismissed_notices.get("b"),
        Some(&dismissed::Dismissed {
            state: Dropped,
            log_len: 1,
            last_timestamp: Some(7),
        })
    );
}

#[cfg(test)]
#[test]
fn ctl_dispatch_publishes_a_dismiss_and_forwards_every_request() {
    use crate::session::ConnectionState::Dropped;
    let mut routes = TrayRoutes::default();
    let mut published: Vec<icon::TrayState> = Vec::new();
    let mut sent: Vec<String> = Vec::new();
    let dismiss = Request {
        id: "ctl-1".to_owned(),
        command: Command::Dismiss {
            id: "b".to_owned(),
            state: Dropped,
            log_len: 1,
            last_timestamp: Some(7),
        },
        locale: None,
    };
    let result = dispatch_ctl_request(
        &mut routes,
        |state| published.push(state),
        dismiss,
        |request| {
            sent.push(request.id.clone());
            Ok(())
        },
    );
    assert_eq!(result, Ok(()));
    // The publish the ctl arm makes through the publisher, then the
    // forward to the actor — dropping either half fails here.
    assert_eq!(published, [icon::TrayState::Open]);
    assert_eq!(sent, ["ctl-1"]);
    assert!(routes.dismissed_notices.contains_key("b"));
    // Metadata commands through ctl publish nothing and leave nothing
    // pending: their replies never pass `note_reply`, so a pending id
    // recorded here would leak for the life of the app.
    for command in [
        Command::ListCertificates {
            module: "/fixture/module.so".to_owned(),
        },
        Command::InspectOvpn {
            content: "remote vpn.example.test 1194".to_owned(),
        },
    ] {
        published.clear();
        sent.clear();
        let request = Request {
            id: "ctl-meta".to_owned(),
            command,
            locale: None,
        };
        let result = dispatch_ctl_request(
            &mut routes,
            |state| published.push(state),
            request,
            |request| {
                sent.push(request.id.clone());
                Ok(())
            },
        );
        assert_eq!(result, Ok(()));
        assert!(published.is_empty(), "metadata must not move the tray");
        assert_eq!(sent, ["ctl-meta"]);
        assert!(
            routes.pending_metadata.is_empty(),
            "a ctl metadata request must leave nothing pending"
        );
    }
}

/// Routes one reply and returns the snapshot the tray menu must sync from:
/// the reply's own snapshot after `TrayRoutes::note_reply` stamped the
/// dismissals into it — never a clone taken before the stamp. A kept route
/// (metadata, snapshot-free) syncs nothing. Extracted from `Tray::note_reply`
/// so the stamp ordering is testable without a tray item (tests).
fn note_reply_for_menu(routes: &mut TrayRoutes, reply: &mut Reply) -> (Route, Option<Snapshot>) {
    let route = routes.note_reply(reply);
    let snapshot = if route != Route::Keep {
        reply.snapshot.clone()
    } else {
        None
    };
    (route, snapshot)
}

/// The reply arm's whole tray composition (VPT-88), extracted like
/// `note_reply_for_menu` so it is testable without a tray item: route the
/// reply, let the quit mark follow it (`Confirm` without error marks,
/// `Exit` clears), and sync the menu from the stamped snapshot when the
/// reply carries one — exactly once — or when only the mark changed. The
/// caller republishes exactly when the returned flag says so, before it
/// publishes the reading route; dropping the mark or the sync decision
/// fails the host tests.
fn dispatch_reply_to_tray(
    routes: &mut TrayRoutes,
    menu: &mut tray_menu::TrayMenuState,
    reply: &mut Reply,
) -> (Route, bool) {
    let (route, snapshot) = note_reply_for_menu(routes, reply);
    // The quit mark follows the reply this same event delivers to the
    // WebView (VPT-88): Confirm disables the gated items, Exit clears.
    let dialog_changed = menu.note_quit_reply(reply);
    let sync_menu = if let Some(snapshot) = snapshot {
        menu.note_snapshot(snapshot);
        true
    } else {
        dialog_changed
    };
    (route, sync_menu)
}

/// The IPC arm's quit-dialog note (VPT-88): a `QuitDialogClosed` report
/// unmarks the confirmation; any other command leaves the mark alone.
/// Returns whether the caller must republish the menu — exactly when a
/// mark was actually cleared, so a stray or duplicate report (or any
/// other command) republishes nothing.
fn note_ipc_quit_dialog_closed(menu: &mut tray_menu::TrayMenuState, command: &Command) -> bool {
    matches!(command, Command::QuitDialogClosed {}) && menu.close_quit_dialog()
}

/// The navigation arm's note (VPT-88): only an allowed navigation reaches
/// it (see `navigation_decision`), and a fresh page carries no dialog, so
/// it unmarks. Returns whether the caller must republish — exactly when a
/// mark was cleared; the initial load of an unmarked menu changes nothing.
fn note_navigation_for_menu(menu: &mut tray_menu::TrayMenuState) -> bool {
    menu.close_quit_dialog()
}

/// The WebView navigation gate (VPT-88): the trusted-origin criterion
/// decides both the verdict returned to the WebView and whether the host
/// hears about the navigation at all. A refused attempt leaves the
/// current page — and its dialog — intact, so it must not unmark; only an
/// allowed navigation discards the page and reports it.
fn navigation_decision(url: &str, navigated: impl FnOnce()) -> bool {
    let allowed = trusted_origin(url);
    if allowed {
        navigated();
    }
    allowed
}

impl Tray {
    fn new(omarchy: bool, home: PathBuf) -> Result<Self, String> {
        let art = Self::art_for(omarchy, &home, icon::TrayState::Open);
        let menu_state = tray_menu::TrayMenuState::default();
        let initial_menu = tray_menu::build_menu(&menu_state.model())?;
        let item = tray_builder(&art, Some(Box::new(initial_menu)))?
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            item,
            omarchy,
            home,
            published: Some((icon::TrayState::Open, art)),
            routes: TrayRoutes::default(),
            menu: menu_state,
        })
    }

    fn note_request(&mut self, request: &Request) {
        if let Route::Publish(state) = self.routes.note_request(request) {
            self.publish(state);
        }
    }

    fn note_send_failure(&mut self, id: &str) {
        if let Route::Publish(state) = self.routes.note_send_failure(id) {
            self.publish(state);
        }
    }

    fn note_reply(&mut self, reply: &mut Reply) {
        let (route, sync_menu) = dispatch_reply_to_tray(&mut self.routes, &mut self.menu, reply);
        if sync_menu {
            self.sync_menu();
        }
        if let Route::Publish(state) = route {
            self.publish(state);
        }
    }

    fn menu_model(&self) -> tray_menu::MenuModel {
        self.menu.model()
    }

    /// The IPC quit-dialog report (VPT-88): unmarks and republishes when
    /// it cleared a mark; every other command leaves the menu alone.
    fn note_ipc_request(&mut self, command: &Command) {
        if note_ipc_quit_dialog_closed(&mut self.menu, command) {
            self.sync_menu();
        }
    }

    /// A permitted navigation discarded the page (VPT-88): unmarks and
    /// republishes when a mark was set, so a reload cannot strand the
    /// menu disabled.
    fn note_navigation(&mut self) {
        if note_navigation_for_menu(&mut self.menu) {
            self.sync_menu();
        }
    }

    /// Rebuilds the context menu from the current model and hands it to the
    /// tray item; the KSNI backend republishes from the new snapshot.
    fn sync_menu(&mut self) {
        match tray_menu::build_menu(&self.menu.model()) {
            Ok(menu) => self.item.set_menu(Some(Box::new(menu))),
            Err(error) => eprintln!("Could not update tray menu: {error}"),
        }
    }

    fn arm_quit(&mut self) {
        if self.menu.arm_quit() {
            self.sync_menu();
        }
    }

    fn set_locale(&mut self, locale: crate::localization::Locale) {
        if self.menu.set_locale(locale) {
            self.sync_menu();
        }
    }

    fn art_for(omarchy: bool, home: &Path, state: icon::TrayState) -> icon::TrayArt {
        let alias = omarchy
            .then(|| icon::symbolic_installed(home, state))
            .flatten();
        icon::tray_art(omarchy, alias)
    }

    /// Applies the reading the reply proves, replacing the payload of the same
    /// item. An unchanged payload is skipped; a rejected publish keeps the
    /// previous payload recorded, so the next event retries it.
    fn publish(&mut self, state: icon::TrayState) {
        publish_tray_state(
            &mut self.item,
            self.omarchy,
            &self.home,
            &mut self.published,
            state,
        );
    }
}

fn suppress_click(hidden_at: Option<Instant>, now: Instant) -> bool {
    hidden_at.is_some_and(|time| now.saturating_duration_since(time) <= Duration::from_millis(400))
}

fn send_reply(webview: &wry::WebView, reply: &Reply) {
    if let Ok(json) = serde_json::to_string(reply) {
        let _ = webview.evaluate_script(&format!("window.__vpntReply?.({json})"));
    }
}
