//! The external quit hook (VPT-79 stage 2): AppKit's `applicationShouldTerminate:`
//! added at startup to the tao delegate's class, so an external quit —
//! AppleScript `quit`, logout, shutdown — returns `NSTerminateLater` and
//! routes through the same teardown-with-proof as the typed quit, instead of
//! taking AppKit's immediate-termination default.
//!
//! Option A of the VPT-79 survey: `class_addMethod` on `[NSApp delegate]`'s
//! class, installed after the event loop is built (tao installed its delegate
//! there) and before the loop runs, so no quit can arrive unhooked. The IMP
//! is a plain function, so the hook state — the event-loop proxy that
//! receives the delivery and the pending flag — lives in a process-wide
//! `OnceLock`; the class is process-private to this app and the hook is
//! installed once.
//!
//! The host side (in `super`) handles `UserEvent::ExternalQuit` by starting
//! the actor's external quit and answering AppKit through a [`TerminateGuard`]
//! when the reply arrives: the reply is answered exactly once, on every path,
//! and never reaches the WebView, the tray or the ctl sockets.
//!
//! Cmd+Q and the menu Quit are a custom `MenuEvent`, not `terminate:`: they
//! keep the typed flow with confirmation and never come through this module.

use std::{
    ffi::CStr,
    fmt,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use crate::{
    bridge::{QuitResult, Reply},
    diagnostic_sink::{BROKER, Sink},
};
use objc2::{
    MainThreadMarker,
    ffi::class_addMethod,
    rc::Retained,
    runtime::{AnyClass, AnyObject, Imp, ProtocolObject, Sel},
    sel,
};
use objc2_app_kit::{NSApplication, NSApplicationDelegate, NSApplicationTerminateReply};
use tao::event_loop::EventLoopProxy;

use super::UserEvent;

/// The IMP's type encoding: the `NSUInteger` return (`NSApplicationTerminateReply`
/// is `NSUInteger`, `Q` at 64-bit), then self, the selector and the one
/// `NSApplication` sender argument. The same convention the objc2 class
/// builder uses (`method_type_encoding`: return, `@`, `:`, args).
const TYPES: &CStr = c"Q@:@";

/// The hook state the IMP reads: the event-loop proxy that receives the
/// delivery and the flag that keeps a second `terminate:` from starting a
/// second teardown. Installed once at startup; the app is single-instance
/// and the delegate class is process-private.
struct HookState {
    proxy: EventLoopProxy<UserEvent>,
    pending: AtomicBool,
}

static HOOK_STATE: OnceLock<HookState> = OnceLock::new();

/// Why the hook could not be installed. The caller records one diagnostic
/// line and continues without it: the app keeps its previous behaviour.
#[derive(Debug)]
pub enum InstallError {
    /// The main application or its delegate is not there yet: tao installs
    /// the delegate at event loop build, so this means the loop is not built.
    NotReady,
    /// The delegate's class already answers `applicationShouldTerminate:` —
    /// a future tao implementing it itself. The hook never replaces it.
    AlreadyImplemented,
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotReady => f.write_str("the application delegate is not installed yet"),
            Self::AlreadyImplemented => {
                f.write_str("the delegate class already answers applicationShouldTerminate:")
            }
        }
    }
}

/// The AppKit reply and whether the host must start the teardown, for one
/// `terminate:` delivery. Pure: no AppKit, no event loop.
///
/// `NSTerminateLater` is the reply on both branches — the app is never
/// terminated immediately while an external quit may need proof — and only
/// the first delivery posts `UserEvent::ExternalQuit`: while an external
/// quit is already pending, the second and later deliveries return
/// `NSTerminateLater` without posting again.
pub fn hook_decision(pending: bool) -> (NSApplicationTerminateReply, bool) {
    (NSApplicationTerminateReply::TerminateLater, !pending)
}

/// Maps one actor reply to the AppKit answer for the pending external quit.
///
/// The pending id with the typed exit mark (no error) answers `true`; the
/// pending id with an error answers `false` — an exit mark carried with an
/// error never authorizes the close, the same discipline
/// `crate::bridge::exit_authorized` applies. Any other id is not the
/// external quit's and is never answered here (`None`): an unrelated reply
/// must never answer the external quit.
///
/// A pending-id reply that is neither the exit mark nor an error answers
/// `false` too: the actor's external arm only answers exit or error, and a
/// malformed shape must not leave AppKit waiting nor reach the WebView.
pub fn reply_answer(reply: &Reply, pending_id: &str) -> Option<bool> {
    if reply.id != pending_id {
        return None;
    }
    if reply.error.is_some() {
        return Some(false);
    }
    Some(matches!(reply.quit, Some(QuitResult::Exit {})))
}

/// The AppKit answer channel. Production calls
/// `replyToApplicationShouldTerminate:`; tests fake it.
pub trait TerminateSink {
    fn answer(&mut self, terminate: bool);
}

/// The production sink: the shared application object answers AppKit.
pub struct AppKitSink {
    app: Retained<NSApplication>,
}

impl AppKitSink {
    pub fn new(app: Retained<NSApplication>) -> Self {
        Self { app }
    }
}

impl TerminateSink for AppKitSink {
    fn answer(&mut self, terminate: bool) {
        self.app.replyToApplicationShouldTerminate(terminate);
    }
}

/// Answers the pending `NSTerminateLater` exactly once, on every path.
///
/// A second answer is a no-op; dropping an unanswered guard answers `false`,
/// so a panic or an early return never leaves AppKit waiting.
pub struct TerminateGuard {
    sink: Box<dyn TerminateSink>,
    answered: bool,
}

impl TerminateGuard {
    pub fn new(sink: impl TerminateSink + 'static) -> Self {
        Self {
            sink: Box::new(sink),
            answered: false,
        }
    }

    /// Answers AppKit; a second call is a no-op.
    pub fn answer(&mut self, terminate: bool) {
        if self.answered {
            return;
        }
        self.answered = true;
        self.sink.answer(terminate);
    }
}

impl Drop for TerminateGuard {
    fn drop(&mut self) {
        if !self.answered {
            self.sink.answer(false);
        }
    }
}

/// The mechanism `install()` uses: add the method to `class`. Returns `false`
/// when the class already answers the selector — the add is never a replace.
fn add_terminate_method(class: *mut AnyClass) -> bool {
    // The same conversion the objc2 method machinery uses: the typed IMP
    // coerces to a fn pointer, then to the signature-erased `Imp`.
    let typed: unsafe extern "C-unwind" fn(
        &AnyObject,
        Sel,
        &NSApplication,
    ) -> NSApplicationTerminateReply = application_should_terminate;
    // SAFETY: the typed function is exactly the selector's signature — the
    // `NSUInteger` return, self, the selector and the `NSApplication` sender
    // — which is what `TYPES` above encodes.
    let imp: Imp = unsafe { std::mem::transmute(typed) };
    // SAFETY: `class` is a live Objective-C class the caller owns; the
    // selector is a static of this module and `TYPES` is a static CStr. The
    // runtime appends the method to the class's method list; nothing here
    // frees or mutates the class itself.
    unsafe {
        class_addMethod(
            class,
            sel!(applicationShouldTerminate:),
            imp,
            TYPES.as_ptr(),
        )
        .as_bool()
    }
}

/// Installs `applicationShouldTerminate:` on the tao delegate's class.
///
/// Must run on the main thread, after the event loop is built (tao installed
/// its delegate at `EventLoop::new`) and before `run`, so no quit can arrive
/// unhooked. On success returns the shared application the reply sinks
/// answer through. On failure the caller records one diagnostic line and
/// continues without the hook.
pub fn install(proxy: EventLoopProxy<UserEvent>) -> Result<Retained<NSApplication>, InstallError> {
    let main_thread = MainThreadMarker::new().ok_or(InstallError::NotReady)?;
    let app = NSApplication::sharedApplication(main_thread);
    let delegate = app.delegate().ok_or(InstallError::NotReady)?;
    // The class is tao's process-private `TaoAppDelegateParent`; the hook
    // extends it, never replaces it. The fully-qualified `AsRef` picks the
    // protocol object's own Objective-C object view; `as_ref` alone is
    // ambiguous between the protocol re-cast and the object cast.
    let class: &AnyClass =
        <ProtocolObject<dyn NSApplicationDelegate> as AsRef<AnyObject>>::as_ref(&*delegate).class();
    // The state must exist before the method can run: the IMP reads it the
    // moment a `terminate:` arrives. A second install would keep the first
    // proxy; the host installs once, at startup.
    let _ = HOOK_STATE.set(HookState {
        proxy,
        pending: AtomicBool::new(false),
    });
    // SAFETY: `class` outlives the call — it is the class of the delegate
    // `app` retains, and the app is process-wide.
    if !add_terminate_method(std::ptr::from_ref(class).cast_mut()) {
        return Err(InstallError::AlreadyImplemented);
    }
    Ok(app)
}

/// The IMP AppKit invokes for `applicationShouldTerminate:` on the main
/// thread. Pure decision ([`hook_decision`]): `NSTerminateLater` on every
/// delivery; only the first delivery posts `UserEvent::ExternalQuit`, so a
/// second `terminate:` while a quit is pending cannot start a second
/// teardown.
///
/// # Safety
/// AppKit invokes this with a valid delegate receiver, selector and
/// `NSApplication` sender. [`install`] sets the hook state before the method
/// becomes reachable.
unsafe extern "C-unwind" fn application_should_terminate(
    _this: &AnyObject,
    _cmd: Sel,
    _sender: &NSApplication,
) -> NSApplicationTerminateReply {
    let Some(state) = HOOK_STATE.get() else {
        // Unreachable in practice: install() sets the state before the
        // method is added. Never terminate blindly if it is somehow unset.
        return NSApplicationTerminateReply::TerminateLater;
    };
    let (reply, post) = hook_decision(state.pending.load(Ordering::Relaxed));
    if post && !state.pending.swap(true, Ordering::Relaxed) {
        // A closed loop means the app is already going down; the Later
        // still holds termination until the host's guard answers.
        let _ = state.proxy.send_event(UserEvent::ExternalQuit);
    }
    reply
}

/// The request id for one external quit: the same `prefix-<pid>-<seq>` shape
/// the ctl client uses (`crate::ctl::next_request_id`), so an external id can
/// never collide with a WebView (`ui-<n>`) or ctl (`ctl-<pid>-<n>`) id. The
/// actor echoes it back and the host correlates by it.
pub fn external_quit_request_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("external-quit-{}-{sequence}", std::process::id())
}

/// Records one line through the app's diagnostic sink. The queue is settled
/// first — [`crate::diagnostic_sink::StderrSink::prepare`] is idempotent and never blocks on the
/// writer — so the line is admitted even when the broker has not prepared
/// the sink yet (demo mode, or the startup race between the actor thread and
/// this install path). On macOS the broker prepares the same sink with
/// stderr, so the destination is unchanged.
pub fn diagnostic(line: String) {
    BROKER.prepare(std::io::stderr);
    let mut sink = &BROKER;
    sink.record(line);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::App;
    use objc2::{ClassType, declare::ClassBuilder, runtime::NSObject};
    use std::sync::{Arc, Mutex};

    /// The fake reply sink: records every answer in order, standing in for
    /// `replyToApplicationShouldTerminate:`.
    struct RecordingSink {
        log: Arc<Mutex<Vec<bool>>>,
    }

    impl TerminateSink for RecordingSink {
        fn answer(&mut self, terminate: bool) {
            self.log.lock().unwrap().push(terminate);
        }
    }

    /// E1: the hook defers every delivery — `NSTerminateLater` on both
    /// branches — and only the first (not-pending) delivery posts.
    #[test]
    fn the_hook_defers_every_delivery_and_posts_only_the_first() {
        // Not pending: NSTerminateLater and post.
        let (reply, post) = hook_decision(false);
        assert_eq!(reply, NSApplicationTerminateReply::TerminateLater);
        assert!(post, "the first delivery must post ExternalQuit");
        // Pending: NSTerminateLater without posting a second request.
        let (reply, post) = hook_decision(true);
        assert_eq!(reply, NSApplicationTerminateReply::TerminateLater);
        assert!(!post, "a pending quit must not post a second request");
    }

    /// E2: only the pending external id answers AppKit — exit `true`, error
    /// `false`, any other id `None`.
    #[test]
    fn only_the_pending_external_id_answers_appkit() {
        let pending = "external-quit-42";
        let snapshot = App::demo().snapshot();

        // The pending id with the typed exit mark answers true.
        let exit = Reply::exit_quit(pending.into(), snapshot.clone());
        assert_eq!(reply_answer(&exit, pending), Some(true));

        // The pending id with an error answers false.
        let error = Reply::error(pending.into(), "backend_unavailable");
        assert_eq!(reply_answer(&error, pending), Some(false));

        // The hostile combination: the exit mark carried with an error never
        // authorizes the close, the same discipline the typed path uses.
        let exit_with_error = Reply {
            id: pending.into(),
            error: Some("backend_unavailable".into()),
            quit: Some(QuitResult::Exit {}),
            snapshot: Some(snapshot.clone()),
            ..Reply::default()
        };
        assert_eq!(reply_answer(&exit_with_error, pending), Some(false));

        // Any other id — exit or error — is never the external quit's.
        let other_exit = Reply::exit_quit("ui-1".into(), snapshot.clone());
        assert_eq!(reply_answer(&other_exit, pending), None);
        let other_error = Reply::error("quit-fixture".into(), "backend_unavailable");
        assert_eq!(reply_answer(&other_error, pending), None);

        // A pending-id reply that is neither the exit mark nor an error still
        // answers: false keeps the app open instead of leaving AppKit
        // waiting, and the reply never reaches the WebView.
        let malformed = Reply {
            id: pending.into(),
            ..Reply::default()
        };
        assert_eq!(reply_answer(&malformed, pending), Some(false));
    }

    /// E3: the guard answers AppKit exactly once — a second answer is a
    /// no-op.
    #[test]
    fn the_guard_answers_appkit_exactly_once() {
        let log = Arc::new(Mutex::new(Vec::new()));
        {
            let mut guard = TerminateGuard::new(RecordingSink {
                log: Arc::clone(&log),
            });
            guard.answer(true);
            // A second answer is a no-op: AppKit hears once per
            // NSTerminateLater, whatever path reaches it again.
            guard.answer(false);
        }
        assert_eq!(*log.lock().unwrap(), vec![true]);
    }

    /// E3: dropping an unanswered guard answers `false` — a panic or an
    /// early return never leaves AppKit waiting.
    #[test]
    fn dropping_an_unanswered_guard_answers_false() {
        let log = Arc::new(Mutex::new(Vec::new()));
        {
            let _guard = TerminateGuard::new(RecordingSink {
                log: Arc::clone(&log),
            });
            // Dropped while unanswered: the Drop impl answers false.
        }
        assert_eq!(*log.lock().unwrap(), vec![false]);
    }

    /// The install mechanism: the real `class_addMethod` call `install()`
    /// makes, on a fixture class of our own — no AppKit application and no
    /// tao delegate involved. The add succeeds on a class that does not
    /// answer the selector; the second add is the failure the brief
    /// describes — the selector is already present — and must be reported,
    /// never a replace.
    #[test]
    fn the_hook_adds_the_selector_once_and_refuses_a_class_that_has_it() {
        let class = ClassBuilder::new(c"VpntExternalQuitFixture", NSObject::class())
            .expect("the fixture class registers")
            .register();
        let raw = std::ptr::from_ref(class).cast_mut();
        assert!(add_terminate_method(raw), "the first add must succeed");
        assert!(
            !add_terminate_method(raw),
            "the second add must refuse: the selector is already present"
        );
    }

    /// The request id never collides with the WebView (`ui-<n>`) or ctl
    /// (`ctl-<pid>-<n>`) shapes, and two ids of one process differ.
    #[test]
    fn the_external_request_id_is_unique_and_foreign_to_the_other_shapes() {
        let first = external_quit_request_id();
        let second = external_quit_request_id();
        assert_ne!(first, second);
        assert!(first.starts_with("external-quit-"));
        assert!(first.contains(&format!("-{}", std::process::id())));
    }
}
