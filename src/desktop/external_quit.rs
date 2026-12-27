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
//! receives the delivery and the pending external quit — lives in a
//! process-wide `OnceLock`; the class is process-private to this app and the
//! hook is installed once.
//!
//! The pending state has one source of truth: [`PendingExternalQuit`] holds
//! the flag the IMP reads, the request id and the guard. The host side (in
//! `super`) handles `UserEvent::ExternalQuit` by beginning a teardown in it,
//! and every answer — `true`, `false`, or the guard's drop — releases the
//! state before or at the moment it answers, so a refused or failed external
//! quit never strands the next `terminate:` delivery. The reply is answered
//! exactly once and never reaches the WebView, the tray or the ctl sockets.
//!
//! Cmd+Q and the menu Quit are a custom `MenuEvent`, not `terminate:`: they
//! keep the typed flow with confirmation and never come through this module.

use std::{
    ffi::CStr,
    fmt,
    sync::{
        Mutex, OnceLock, PoisonError,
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
/// delivery and the single source of truth for the pending external quit.
/// Installed once at startup; the app is single-instance and the delegate
/// class is process-private.
struct HookState {
    proxy: EventLoopProxy<UserEvent>,
    pending: PendingExternalQuit,
}

static HOOK_STATE: OnceLock<HookState> = OnceLock::new();

/// The host's view of the pending state the IMP reads: `None` until
/// [`install`] succeeds — the hook unavailable means no delivery ever posts,
/// so the host never answers one either.
pub fn pending_state() -> Option<&'static PendingExternalQuit> {
    HOOK_STATE.get().map(|state| &state.pending)
}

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
pub trait TerminateSink: Send {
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

// SAFETY: `Retained<NSApplication>` is `!Send` only because it holds raw
// pointers. This sink is created on the main thread (the event-loop
// handler's `ExternalQuit` arm) and answered only on the main thread:
// AppKit delivers `terminate:` there, and every answer path —
// `handle_reply`, `send_failed` and the guard's drop — runs in the
// event-loop handler; in production the process-wide static is never
// dropped, and the tests answer through the `Send` fake sink. The `Send`
// bound exists only so the guard can live in the `Sync` static the IMP
// reads; the main-thread discipline is what makes it sound.
unsafe impl Send for AppKitSink {}

/// Answers the pending `NSTerminateLater` exactly once, on every path.
///
/// A second answer is a no-op; dropping an unanswered guard answers `false`,
/// so a panic or an early return never leaves AppKit waiting.
pub struct TerminateGuard {
    /// `Send` because the guard travels inside [`PendingExternalQuit`], which
    /// lives in the process-wide static the IMP reads.
    sink: Box<dyn TerminateSink + Send>,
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

/// What one actor reply does to a pending external quit — the host's only
/// decision over the reply. [`ReplyOutcome::Unrelated`] leaves the pending
/// state untouched and returns the reply to its normal path; the other two
/// have answered AppKit and released the pending state.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplyOutcome {
    /// The reply is not the pending external quit's: nothing answered,
    /// nothing released.
    Unrelated,
    /// The pending quit's exit mark: AppKit answered `true`, the teardown is
    /// proven, and the host exits.
    Terminate,
    /// The pending quit answered `false` — a refusal, an error or a
    /// malformed shape: the app stays open.
    Refuse,
}

/// The payload of one pending external quit: the request id the actor echoes
/// back and the guard that answers AppKit's `NSTerminateLater` exactly once,
/// on every path.
struct PendingPayload {
    id: String,
    guard: TerminateGuard,
}

/// The single source of truth for an external quit that is pending: the flag
/// the IMP reads, the request id and the guard, in one type, so no path can
/// answer AppKit without releasing the state.
///
/// Every answer — [`Self::handle_reply`] (`true` or `false`),
/// [`Self::send_failed`] (`false`) or the guard's drop — releases the flag
/// before or at the moment it answers, so the next `terminate:` delivery
/// claims again and starts a fresh teardown instead of hanging AppKit.
///
/// Threading: the IMP and the host's event-loop handler both run on the main
/// thread (AppKit delivers `terminate:` there; tao runs the loop there), so
/// the mutex is never actually contended. The state still lives in the
/// process-wide [`HOOK_STATE`] static the IMP reads, so it must be `Sync`:
/// the flag is atomic (the claim is a single CAS, no ordering question) and
/// the payload requires a `Send` sink — [`TerminateSink`] carries the bound,
/// and the production sink's `Send` is the documented main-thread-only
/// contract on [`AppKitSink`].
pub struct PendingExternalQuit {
    /// The flag: claimed by the first `terminate:` delivery, released by
    /// every answer. The IMP reads it through [`Self::is_claimed`].
    claimed: AtomicBool,
    /// The id and guard of the teardown in flight, if any.
    payload: Mutex<Option<PendingPayload>>,
}

impl PendingExternalQuit {
    /// An idle state: no delivery claimed, no teardown in flight.
    pub fn new() -> Self {
        Self {
            claimed: AtomicBool::new(false),
            payload: Mutex::new(None),
        }
    }

    /// The flag for one `terminate:` delivery: `true` while a teardown is
    /// claimed, so a second delivery must not post again.
    pub fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::Relaxed)
    }

    /// The IMP's claim for one delivery: the CAS `false → true`, `true`
    /// exactly for the first delivery of a teardown. While it returns
    /// `false`, the delivery posts nothing.
    pub fn claim(&self) -> bool {
        !self.claimed.swap(true, Ordering::Relaxed)
    }

    /// Whether a teardown is in flight: the host's gate before it begins one
    /// (the hook posts only while no teardown is pending).
    pub fn is_begun(&self) -> bool {
        self.payload
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// The host begins the teardown for a claimed delivery: stores the id
    /// the actor echoes back and the guard. Called only while
    /// [`Self::is_begun`] is `false`; defensively, a second `begin` replaces
    /// the payload — the replaced guard answers `false`, so even that path
    /// releases AppKit.
    pub fn begin(&self, id: String, guard: TerminateGuard) {
        *self.payload.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(PendingPayload { id, guard });
    }

    /// One actor reply against the pending state: unrelated → untouched;
    /// ours → answer AppKit and release. The matching reply releases the
    /// flag before the guard answers, so the next `terminate:` delivery can
    /// claim again. On a proven exit, `before_terminate` runs before AppKit
    /// is answered `true`: answering may complete termination at once, so
    /// the host's own cleanup (the ctl socket) must already be done.
    pub fn handle_reply(&self, reply: &Reply, before_terminate: impl FnOnce()) -> ReplyOutcome {
        let pending = {
            let mut payload = self.payload.lock().unwrap_or_else(PoisonError::into_inner);
            let ours = payload
                .as_ref()
                .is_some_and(|pending| reply.id == pending.id);
            if !ours {
                // Nothing in flight, or the reply belongs to another flow:
                // the pending state stays untouched and the reply returns to
                // its normal path.
                return ReplyOutcome::Unrelated;
            }
            payload.take()
        };
        let Some(PendingPayload { id, mut guard }) = pending else {
            // Unreachable: only the `Some` arm above reaches past the match.
            return ReplyOutcome::Unrelated;
        };
        // Ours: release the pending state before the answer — the next
        // `terminate:` delivery must be able to claim again.
        self.claimed.store(false, Ordering::Relaxed);
        // The id matched, so the answer is always `Some`; `None` is the
        // defensive default: never leave AppKit waiting.
        let terminate = reply_answer(reply, &id).unwrap_or(false);
        if terminate {
            before_terminate();
        }
        guard.answer(terminate);
        if terminate {
            ReplyOutcome::Terminate
        } else {
            ReplyOutcome::Refuse
        }
    }

    /// The request never reached the actor: answer `false` and release, so
    /// the next `terminate:` delivery starts a fresh teardown.
    pub fn send_failed(&self) {
        let pending = self
            .payload
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(PendingPayload { mut guard, .. }) = pending {
            // Release before the answer, like every other answer.
            self.claimed.store(false, Ordering::Relaxed);
            guard.answer(false);
        }
    }
}

impl Drop for PendingExternalQuit {
    fn drop(&mut self) {
        // Dropping the state while a teardown is pending is one of the
        // answers: release the flag, then let the guard's drop answer
        // `false` — AppKit is never left waiting.
        self.claimed.store(false, Ordering::Relaxed);
        if let Some(PendingPayload { guard, .. }) = self
            .payload
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            drop(guard);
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
        pending: PendingExternalQuit::new(),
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
    // The single source of truth reads the same state the host drives:
    // `claim` is the CAS that gates the post, and every answer releases it,
    // so a refused or failed external quit never strands this delivery.
    let (reply, post) = on_delivery(&state.pending);
    if post {
        // A closed loop means the app is already going down; the Later
        // still holds termination until the host's guard answers.
        let _ = state.proxy.send_event(UserEvent::ExternalQuit);
    }
    reply
}

/// The IMP's decision for one `terminate:` delivery, through the state the
/// host drives: the pure [`hook_decision`] on the flag, then the claim CAS
/// that gates the post. Returns the reply and whether this delivery posts
/// `UserEvent::ExternalQuit`. The tests call this same function.
fn on_delivery(pending: &PendingExternalQuit) -> (NSApplicationTerminateReply, bool) {
    let (reply, post) = hook_decision(pending.is_claimed());
    (reply, post && pending.claim())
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

    /// The IMP's decision for one `terminate:` delivery, through the same
    /// state the host drives: the pure [`hook_decision`] on the flag, then
    /// the claim CAS that gates the post. Returns whether the delivery
    /// posts `UserEvent::ExternalQuit`.
    fn deliver(state: &PendingExternalQuit) -> bool {
        let (reply, post) = on_delivery(state);
        assert_eq!(reply, NSApplicationTerminateReply::TerminateLater);
        post
    }

    /// A proven exit runs the host's cleanup before AppKit is answered
    /// `true` (answering may complete termination at once), and a refusal
    /// never runs it.
    #[test]
    fn the_host_cleanup_runs_before_the_terminate_answer_and_never_on_refusal() {
        struct OrderSink {
            events: Arc<Mutex<Vec<&'static str>>>,
        }
        impl TerminateSink for OrderSink {
            fn answer(&mut self, terminate: bool) {
                self.events.lock().unwrap().push(if terminate {
                    "answer-true"
                } else {
                    "answer-false"
                });
            }
        }
        let state = PendingExternalQuit::new();
        let events = Arc::new(Mutex::new(Vec::new()));

        assert!(deliver(&state));
        let refused_id = external_quit_request_id();
        state.begin(
            refused_id.clone(),
            TerminateGuard::new(OrderSink {
                events: Arc::clone(&events),
            }),
        );
        let refused = Reply::error(refused_id, "admin_busy");
        let cleanup = Arc::clone(&events);
        assert_eq!(
            state.handle_reply(&refused, || cleanup.lock().unwrap().push("cleanup")),
            ReplyOutcome::Refuse
        );
        assert_eq!(*events.lock().unwrap(), vec!["answer-false"]);

        assert!(deliver(&state));
        let exit_id = external_quit_request_id();
        state.begin(
            exit_id.clone(),
            TerminateGuard::new(OrderSink {
                events: Arc::clone(&events),
            }),
        );
        let exit = Reply::exit_quit(exit_id, App::demo().snapshot());
        let cleanup = Arc::clone(&events);
        assert_eq!(
            state.handle_reply(&exit, || cleanup.lock().unwrap().push("cleanup")),
            ReplyOutcome::Terminate
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["answer-false", "cleanup", "answer-true"]
        );
    }

    /// E1: quit → refused (`false`) → quit again. The refusal answers
    /// AppKit `false` and releases the pending state, so the second
    /// delivery posts a new `ExternalQuit` and gets its own answer.
    #[test]
    fn a_refused_external_quit_releases_the_state_so_the_next_delivery_answers_again() {
        let state = PendingExternalQuit::new();

        // The first delivery: claims, posts, and the host begins the
        // teardown with the id the actor echoes back.
        assert!(deliver(&state), "the first delivery posts");
        let first_id = external_quit_request_id();
        let first_log = Arc::new(Mutex::new(Vec::new()));
        state.begin(
            first_id.clone(),
            TerminateGuard::new(RecordingSink {
                log: Arc::clone(&first_log),
            }),
        );
        assert!(state.is_begun());

        // The actor refuses (`admin_busy`): the reply answers `false` and
        // releases the pending state — the stuck flag the review found.
        let refused = Reply::error(first_id, "admin_busy");
        assert_eq!(state.handle_reply(&refused, || {}), ReplyOutcome::Refuse);
        assert_eq!(*first_log.lock().unwrap(), vec![false]);
        assert!(!state.is_begun(), "the refusal releases the state");

        // The second `terminate:` delivery: the released state claims
        // again, so it posts a new `ExternalQuit`...
        assert!(
            deliver(&state),
            "the second delivery must post after a refusal"
        );

        // ...and gets its own answer, through its own id and guard.
        let second_id = external_quit_request_id();
        let second_log = Arc::new(Mutex::new(Vec::new()));
        state.begin(
            second_id.clone(),
            TerminateGuard::new(RecordingSink {
                log: Arc::clone(&second_log),
            }),
        );
        let exit = Reply::exit_quit(second_id, App::demo().snapshot());
        assert_eq!(state.handle_reply(&exit, || {}), ReplyOutcome::Terminate);
        assert_eq!(*second_log.lock().unwrap(), vec![true]);
        // The first cycle answered exactly once: the refusal, not twice.
        assert_eq!(*first_log.lock().unwrap(), vec![false]);
    }

    /// E2: quit → send failure → quit again. The failed send answers
    /// AppKit `false` and releases, so the next delivery posts and gets
    /// its own answer.
    #[test]
    fn a_failed_send_releases_the_state_so_the_next_delivery_answers_again() {
        let state = PendingExternalQuit::new();

        // The first delivery claims and posts; the host begins the
        // teardown...
        assert!(deliver(&state));
        let first_log = Arc::new(Mutex::new(Vec::new()));
        state.begin(
            external_quit_request_id(),
            TerminateGuard::new(RecordingSink {
                log: Arc::clone(&first_log),
            }),
        );

        // ...and the request never reaches the actor: the host reports
        // the failure, which answers `false` and releases the state.
        state.send_failed();
        assert_eq!(*first_log.lock().unwrap(), vec![false]);
        assert!(!state.is_begun(), "the failed send releases the state");

        // The second delivery posts again, and its own teardown is
        // answered.
        assert!(
            deliver(&state),
            "the second delivery must post after a failure"
        );
        let second_id = external_quit_request_id();
        let second_log = Arc::new(Mutex::new(Vec::new()));
        state.begin(
            second_id.clone(),
            TerminateGuard::new(RecordingSink {
                log: Arc::clone(&second_log),
            }),
        );
        let exit = Reply::exit_quit(second_id, App::demo().snapshot());
        assert_eq!(state.handle_reply(&exit, || {}), ReplyOutcome::Terminate);
        assert_eq!(*second_log.lock().unwrap(), vec![true]);
    }

    /// E3: an unrelated reply while pending leaves the pending state
    /// intact, and the later matching reply answers it. A second delivery
    /// inside the window posts nothing (E5 in the window).
    #[test]
    fn an_unrelated_reply_leaves_the_pending_state_intact_until_the_matching_reply() {
        let state = PendingExternalQuit::new();
        assert!(deliver(&state));
        let pending_id = external_quit_request_id();
        let log = Arc::new(Mutex::new(Vec::new()));
        state.begin(
            pending_id.clone(),
            TerminateGuard::new(RecordingSink {
                log: Arc::clone(&log),
            }),
        );

        // An unrelated reply — a WebView poll's error — must not answer
        // AppKit nor consume the pending state.
        // Nor run the host's cleanup: the ctl socket stays up while the app
        // stays open.
        let cleanups = Arc::new(Mutex::new(0_u32));
        let unrelated = Reply::error("ui-1".into(), "backend_unavailable");
        let counter = Arc::clone(&cleanups);
        assert_eq!(
            state.handle_reply(&unrelated, || *counter.lock().unwrap() += 1),
            ReplyOutcome::Unrelated
        );
        assert!(
            log.lock().unwrap().is_empty(),
            "an unrelated reply must not answer AppKit"
        );
        assert_eq!(
            *cleanups.lock().unwrap(),
            0,
            "an unrelated reply must not run the host's cleanup"
        );
        assert!(state.is_begun(), "the pending state must stay");
        assert!(state.is_claimed());
        assert!(
            !deliver(&state),
            "a second delivery while pending posts nothing"
        );

        // The later matching reply answers it: exit mark `true`, then
        // released.
        let exit = Reply::exit_quit(pending_id, App::demo().snapshot());
        let counter = Arc::clone(&cleanups);
        assert_eq!(
            state.handle_reply(&exit, || *counter.lock().unwrap() += 1),
            ReplyOutcome::Terminate
        );
        assert_eq!(*log.lock().unwrap(), vec![true]);
        assert_eq!(
            *cleanups.lock().unwrap(),
            1,
            "the matching exit cleans up once"
        );
        assert!(!state.is_begun());
    }

    /// E4: dropping the state while pending answers `false` once — a
    /// panic or an early return never leaves AppKit waiting.
    #[test]
    fn dropping_the_pending_state_answers_false_once() {
        let log = Arc::new(Mutex::new(Vec::new()));
        {
            let state = PendingExternalQuit::new();
            assert!(deliver(&state));
            state.begin(
                external_quit_request_id(),
                TerminateGuard::new(RecordingSink {
                    log: Arc::clone(&log),
                }),
            );
            // Dropped while pending, unanswered: the state's drop
            // releases the flag and the guard's drop answers.
        }
        // Answered exactly once: the guard's drop, not a second answer.
        assert_eq!(*log.lock().unwrap(), vec![false]);
    }

    /// E5: a second (and third) delivery while one teardown is truly
    /// pending posts nothing — unchanged from before — and only an answer
    /// releases the state for the next delivery.
    #[test]
    fn a_second_delivery_while_pending_posts_nothing_until_an_answer_releases() {
        let state = PendingExternalQuit::new();
        assert!(deliver(&state), "the first delivery posts");
        let pending_id = external_quit_request_id();
        state.begin(
            pending_id.clone(),
            TerminateGuard::new(RecordingSink {
                log: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        assert!(!deliver(&state), "the second delivery posts nothing");
        assert!(!deliver(&state), "and neither does a third");

        // The answer releases: only then does the next delivery post.
        let refused = Reply::error(pending_id, "admin_busy");
        assert_eq!(state.handle_reply(&refused, || {}), ReplyOutcome::Refuse);
        assert!(deliver(&state), "after the release the next delivery posts");
    }
}
