use super::*;
use std::{
    sync::{
        atomic::AtomicUsize,
        mpsc::{self, Receiver, Sender},
    },
    thread,
};

/// Mutable fixture state behind the runtime's quit contract. The fixture is
/// a channel-style marker runtime: the tests drive the selection, the
/// conclusion and the errors, and watch the call order.
struct FixtureQuitState {
    targets: Vec<(String, String)>,
    error: Option<&'static str>,
    pending: bool,
    concluded: bool,
    finalized: bool,
    admin_in_progress: bool,
    calls: Vec<&'static str>,
    /// The deadlines the actor passed to `begin_external_quit`, in order.
    external_deadlines: Vec<Instant>,
    /// Drives the regression the actor's `NeedsConfirmation` refusal on the
    /// external arm exists for: the fixture returns a confirmation outcome
    /// on demand.
    external_needs_confirmation: bool,
    /// How many times what the former app left was dropped.
    arrivals_dropped: usize,
}

type SharedQuitState = Arc<std::sync::Mutex<FixtureQuitState>>;

struct FixtureRuntime {
    polls: Arc<AtomicUsize>,
    automatic: Arc<AtomicUsize>,
    idle_calls: Arc<AtomicUsize>,
    started: Sender<(u64, Locale)>,
    completions: Receiver<(u64, ResultSnapshot)>,
    stopped: Sender<()>,
    quit: SharedQuitState,
}
impl Drop for FixtureRuntime {
    fn drop(&mut self) {
        let _ = self.stopped.send(());
    }
}
impl Runtime for FixtureRuntime {
    fn poll(&mut self) {
        self.polls.fetch_add(1, Ordering::Relaxed);
        self.quit.lock().unwrap().calls.push("poll");
    }

    fn take_admin_result(&mut self) -> Option<(u64, ResultSnapshot)> {
        self.completions.try_recv().ok()
    }

    fn take_component_result(&mut self) -> Option<(u64, ResultSnapshot)> {
        None
    }

    fn observe_request(&mut self, _: &Request) {}

    fn starting(&self) -> bool {
        false
    }

    fn begin_change(
        &mut self,
        command: Command,
        locale: Locale,
        _: Instant,
    ) -> Result<u64, &'static str> {
        let Command::RemoveProfile { id } = command else {
            return Err("invalid_request");
        };
        let token = match id.as_str() {
            "one" => 7,
            "two" => 8,
            _ => return Err("invalid_request"),
        };
        self.started.send((token, locale)).unwrap();
        Ok(token)
    }

    fn dispatch(&mut self, command: Command, _: Instant) -> ResultSnapshot {
        assert!(matches!(
            command,
            Command::GetSnapshot {} | Command::Disconnect { .. }
        ));
        Ok(snapshot())
    }

    fn perform_automatic(&mut self, _: impl Fn() -> bool) {
        self.automatic.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&mut self) -> Snapshot {
        self.quit.lock().unwrap().calls.push("snapshot");
        snapshot()
    }

    fn admin_in_progress(&self) -> bool {
        self.quit.lock().unwrap().admin_in_progress
    }

    fn begin_quit(
        &mut self,
        confirmed: Option<&[String]>,
        _expires: Instant,
    ) -> Result<QuitBeginOutcome, &'static str> {
        let mut state = self.quit.lock().unwrap();
        state.calls.push("begin_quit");
        if let Some(code) = state.error {
            return Err(code);
        }
        let targets = state.targets.clone();
        if targets.is_empty() {
            return Ok(QuitBeginOutcome::Ready);
        }
        let Some(ids) = confirmed else {
            return Ok(QuitBeginOutcome::NeedsConfirmation(
                targets
                    .iter()
                    .map(|(id, name)| QuitTargetView {
                        id: id.clone(),
                        name: name.clone(),
                    })
                    .collect(),
            ));
        };
        let exact = ids.len() == targets.len()
            && targets
                .iter()
                .all(|(id, _)| ids.iter().any(|candidate| candidate == id));
        if !exact {
            return Ok(QuitBeginOutcome::NeedsConfirmation(
                targets
                    .iter()
                    .map(|(id, name)| QuitTargetView {
                        id: id.clone(),
                        name: name.clone(),
                    })
                    .collect(),
            ));
        }
        state.pending = true;
        state.concluded = false;
        state.finalized = false;
        Ok(QuitBeginOutcome::Waiting(QuitHandle::fixture()))
    }

    fn begin_external_quit(&mut self, expires: Instant) -> Result<QuitBeginOutcome, &'static str> {
        let mut state = self.quit.lock().unwrap();
        state.calls.push("begin_external_quit");
        state.external_deadlines.push(expires);
        // Mirrors the broker's proof gate: an expired deadline errors even
        // before the selection is read.
        if Instant::now() >= expires {
            return Err("backend_unavailable");
        }
        if let Some(code) = state.error {
            return Err(code);
        }
        // The external entry never returns NeedsConfirmation: the live
        // selection is the confirmation. The flag drives the regression the
        // actor's refusal arm exists for.
        if state.external_needs_confirmation {
            return Ok(QuitBeginOutcome::NeedsConfirmation(
                state
                    .targets
                    .iter()
                    .map(|(id, name)| QuitTargetView {
                        id: id.clone(),
                        name: name.clone(),
                    })
                    .collect(),
            ));
        }
        if state.targets.is_empty() {
            return Ok(QuitBeginOutcome::Ready);
        }
        state.pending = true;
        state.concluded = false;
        state.finalized = false;
        Ok(QuitBeginOutcome::Waiting(QuitHandle::fixture()))
    }

    fn poll_quit(&mut self, _pending: &QuitHandle, expires: Instant) -> Result<bool, &'static str> {
        let mut state = self.quit.lock().unwrap();
        state.calls.push("poll_quit");
        // Mirrors the broker's quit_guard: an expired deadline ends the wait
        // with an error, whatever the teardown state.
        if Instant::now() >= expires {
            state.pending = false;
            return Err("backend_unavailable");
        }
        if let Some(code) = state.error {
            state.pending = false;
            return Err(code);
        }
        if state.concluded {
            state.pending = false;
        }
        Ok(state.concluded)
    }

    fn finalize_quit(&mut self) -> Snapshot {
        let mut state = self.quit.lock().unwrap();
        state.calls.push("finalize_quit");
        state.finalized = true;
        state.pending = false;
        snapshot()
    }

    fn operation_in_progress(&self) -> bool {
        self.quit.lock().unwrap().admin_in_progress
    }
    fn idle_for_update(&mut self, _: Instant) -> bool {
        self.idle_calls.fetch_add(1, Ordering::Relaxed);
        true
    }
    fn begin_update(
        &mut self,
        _: &[String],
        _: Instant,
    ) -> Result<UpdateStop<QuitHandle>, &'static str> {
        Ok(UpdateStop::Waiting {
            again: Vec::new(),
            pending: None,
        })
    }
    fn poll_update(&mut self, _: Option<&QuitHandle>, _: Instant) -> Result<bool, &'static str> {
        Ok(true)
    }
    fn come_back(&mut self, ids: Vec<String>) {
        assert!(ids.is_empty());
    }
    fn connect_returning(&mut self) {}
    fn drop_arrival(&mut self) {
        self.quit.lock().unwrap().arrivals_dropped += 1;
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        demo: false,
        helper: "installed",
        update: None,
        ..App::demo().snapshot()
    }
}

struct Fixture {
    actor: Option<Actor>,
    replies: Receiver<Reply>,
    started: Receiver<(u64, Locale)>,
    completions: Sender<(u64, ResultSnapshot)>,
    stopped: Receiver<()>,
    polls: Arc<AtomicUsize>,
    automatic: Arc<AtomicUsize>,
    idle_calls: Arc<AtomicUsize>,
    quit: SharedQuitState,
}

impl Fixture {
    fn new() -> Self {
        Self::with_updates(|| None)
    }

    fn with_updates(updates: impl FnOnce() -> Option<Updates> + Send + 'static) -> Self {
        let (started, begins) = mpsc::channel();
        let (complete, completions) = mpsc::channel();
        let (stop, stopped) = mpsc::channel();
        let (reply, replies) = mpsc::channel();
        let polls = Arc::new(AtomicUsize::new(0));
        let automatic = Arc::new(AtomicUsize::new(0));
        let idle_calls = Arc::new(AtomicUsize::new(0));
        let quit = Arc::new(std::sync::Mutex::new(FixtureQuitState {
            targets: Vec::new(),
            error: None,
            pending: false,
            concluded: false,
            finalized: false,
            admin_in_progress: false,
            calls: Vec::new(),
            external_deadlines: Vec::new(),
            external_needs_confirmation: false,
            arrivals_dropped: 0,
        }));
        let runtime = FixtureRuntime {
            polls: polls.clone(),
            automatic: automatic.clone(),
            idle_calls: idle_calls.clone(),
            started,
            completions,
            stopped: stop,
            quit: quit.clone(),
        };
        let actor = Actor::spawn_service(
            move || (None, Some(runtime)),
            updates,
            move |response| {
                let _ = reply.send(response);
            },
            list_certificates,
            LISTING_TIMEOUT,
        )
        .unwrap();
        Self {
            actor: Some(actor),
            replies,
            started: begins,
            completions: complete,
            stopped,
            polls,
            automatic,
            idle_calls,
            quit,
        }
    }

    /// The current fixture selection, driving begin_quit's outcome.
    fn set_quit_targets(&self, targets: Vec<(String, String)>) {
        let mut state = self.quit.lock().unwrap();
        state.targets = targets;
    }

    fn conclude_quit(&self) {
        self.quit.lock().unwrap().concluded = true;
    }

    fn set_quit_error(&self, code: Option<&'static str>) {
        self.quit.lock().unwrap().error = code;
    }

    fn set_admin_in_progress(&self, in_progress: bool) {
        self.quit.lock().unwrap().admin_in_progress = in_progress;
    }

    fn quit_calls(&self) -> Vec<&'static str> {
        self.quit.lock().unwrap().calls.clone()
    }

    fn quit_finalized(&self) -> bool {
        self.quit.lock().unwrap().finalized
    }

    fn quit_pending(&self) -> bool {
        self.quit.lock().unwrap().pending
    }

    fn set_external_needs_confirmation(&self, on: bool) {
        self.quit.lock().unwrap().external_needs_confirmation = on;
    }

    fn external_deadline(&self) -> Instant {
        let deadlines = self.quit.lock().unwrap().external_deadlines.clone();
        assert_eq!(
            deadlines.len(),
            1,
            "the external entry begins exactly once: {deadlines:?}"
        );
        deadlines[0]
    }

    fn automatic_calls(&self) -> usize {
        self.automatic.load(Ordering::Relaxed)
    }

    fn idle_calls(&self) -> usize {
        self.idle_calls.load(Ordering::Relaxed)
    }

    fn claim_presence(&self) {
        let actor = self.actor.as_ref().unwrap();
        actor.presence.active.store(true, Ordering::SeqCst);
    }

    fn send(&self, id: &str, command: Command) {
        let actor = self.actor.as_ref().unwrap();
        actor
            .send(
                Request {
                    id: id.into(),
                    command,
                    locale: Some(Locale::PtBr),
                },
                Instant::now(),
            )
            .unwrap();
    }

    fn quit_request(&self, id: &str, confirmed_ids: Option<Vec<String>>) {
        self.send(id, Command::RequestQuit { confirmed_ids });
    }

    fn external_quit(&self, id: &str, received: Instant) {
        self.actor
            .as_ref()
            .unwrap()
            .send_external_quit(id.into(), received)
            .unwrap();
    }

    fn reply(&self) -> Reply {
        self.replies.recv_timeout(Duration::from_secs(2)).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.actor.take());
        let _ = self.stopped.recv_timeout(Duration::from_secs(2));
    }
}

#[test]
fn actor_polls_without_requests_and_replies_to_get_snapshot() {
    let fixture = Fixture::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixture.polls.load(Ordering::Relaxed) < 3 {
        assert!(Instant::now() < deadline, "actor did not poll while idle");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        fixture
            .actor
            .as_ref()
            .unwrap()
            .idle_cycles
            .load(Ordering::Acquire)
            >= 2
    );
    fixture.send("snapshot", Command::GetSnapshot {});
    let reply = fixture.reply();
    assert_eq!(reply.id, "snapshot");
    assert!(reply.error.is_none());
    assert_eq!(reply.snapshot.unwrap().helper, "installed");
}

#[test]
fn quit_dialog_closed_is_answered_ok_without_reaching_the_runtime_dispatch() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(vec![("one".into(), "One".into())]);
    fixture.send("closed", Command::QuitDialogClosed {});
    let reply = fixture.reply();
    assert_eq!(reply.id, "closed");
    assert!(reply.error.is_none(), "answered ok: {:?}", reply.error);
    assert!(reply.snapshot.is_some(), "ok carries the current snapshot");
    assert!(
        reply.quit.is_none(),
        "a dialog report is never a quit outcome"
    );
    // The fixture runtime's dispatch asserts on anything but GetSnapshot/
    // Disconnect, so reaching here already proves the actor intercepted it
    // before dispatch; the quit contract was never entered either.
    assert!(!fixture.quit_finalized());
    assert!(
        !fixture
            .quit_calls()
            .iter()
            .any(|call| *call == "begin_quit" || *call == "finalize_quit"),
        "no quit entered: {:?}",
        fixture.quit_calls()
    );
}

#[test]
fn actor_correlates_administrative_replies_by_token_out_of_order() {
    let fixture = Fixture::new();
    fixture.send("first-admin", Command::RemoveProfile { id: "one".into() });
    fixture.send("second-admin", Command::RemoveProfile { id: "two".into() });
    assert_eq!(
        fixture
            .started
            .recv_timeout(Duration::from_secs(2))
            .unwrap(),
        (7, Locale::PtBr)
    );
    assert_eq!(
        fixture
            .started
            .recv_timeout(Duration::from_secs(2))
            .unwrap(),
        (8, Locale::PtBr)
    );

    fixture.send("snapshot", Command::GetSnapshot {});
    assert_eq!(fixture.reply().id, "snapshot");
    fixture.completions.send((999, Ok(snapshot()))).unwrap();
    fixture.completions.send((8, Err("profile_busy"))).unwrap();
    fixture.completions.send((7, Ok(snapshot()))).unwrap();
    let second = fixture.reply();
    assert_eq!(second.id, "second-admin");
    assert_eq!(second.error.as_deref(), Some("profile_busy"));
    let first = fixture.reply();
    assert_eq!(first.id, "first-admin");
    assert!(first.snapshot.is_some());
}

#[test]
fn blocked_certificate_listing_does_not_block_actor() {
    let (started, _begins) = mpsc::channel();
    let (complete, completions) = mpsc::channel();
    let (stop, stopped) = mpsc::channel();
    let (reply, replies) = mpsc::channel();
    let (list_started, list_begins) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let polls = Arc::new(AtomicUsize::new(0));
    let automatic = Arc::new(AtomicUsize::new(0));
    let quit = Arc::new(std::sync::Mutex::new(FixtureQuitState {
        targets: Vec::new(),
        error: None,
        pending: false,
        concluded: false,
        finalized: false,
        admin_in_progress: false,
        calls: Vec::new(),
        external_deadlines: Vec::new(),
        external_needs_confirmation: false,
        arrivals_dropped: 0,
    }));
    let runtime = FixtureRuntime {
        polls: polls.clone(),
        automatic: automatic.clone(),
        idle_calls: Arc::new(AtomicUsize::new(0)),
        started,
        completions,
        stopped: stop,
        quit: quit.clone(),
    };
    let actor = Actor::spawn_with_listing(
        move || (None, Some(runtime)),
        move |r| {
            let _ = reply.send(r);
        },
        move |id, _| {
            let _ = list_started.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3));
            Reply::error(id, "token_unavailable")
        },
    )
    .unwrap();
    let send = |id: &str, command| {
        actor
            .send(
                Request {
                    id: id.into(),
                    command,
                    locale: None,
                },
                Instant::now(),
            )
            .unwrap()
    };
    send(
        "listing",
        Command::ListCertificates {
            module: "/fixture.so".into(),
        },
    );
    list_begins.recv_timeout(Duration::from_secs(2)).unwrap();
    let before = polls.load(Ordering::Relaxed);
    send("snapshot", Command::GetSnapshot {});
    send("disconnect", Command::Disconnect { id: "one".into() });
    send(
        "duplicate",
        Command::ListCertificates {
            module: "/fixture.so".into(),
        },
    );
    let a = replies.recv_timeout(Duration::from_millis(500));
    let b = replies.recv_timeout(Duration::from_millis(500));
    let duplicate = replies.recv_timeout(Duration::from_millis(500));
    let after = polls.load(Ordering::Relaxed);
    let _ = release.send(());
    let listing = replies.recv_timeout(Duration::from_secs(2));
    drop(actor);
    drop(complete);
    let _ = stopped.recv_timeout(Duration::from_secs(2));
    let ids = [a.unwrap().id, b.unwrap().id];
    assert_eq!(ids, ["snapshot", "disconnect"]);
    let duplicate = duplicate.unwrap();
    assert_eq!(duplicate.id, "duplicate");
    assert_eq!(duplicate.error.as_deref(), Some("token_unavailable"));
    assert!(after > before, "poll must continue during listing");
    assert_eq!(listing.unwrap().id, "listing");
}

#[test]
fn actor_listing_reports_an_untrusted_module_distinctly() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("vpnt-actor-module-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let module = dir.join("token.so");
    std::fs::write(&module, b"not a library").unwrap();
    std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o664)).unwrap();
    let reply = super::list_certificates("one".into(), module.to_string_lossy().into_owned());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(reply.id, "one");
    assert_eq!(reply.error.as_deref(), Some("untrusted_module"));
    assert!(reply.certificates.is_none());
}

#[test]
fn the_production_listing_deadline_is_thirty_seconds() {
    // The injectable deadline is a test seam: production keeps 30 s.
    assert_eq!(LISTING_TIMEOUT, Duration::from_secs(30));
}

#[test]
fn a_listing_that_misses_its_deadline_reports_once_and_discards_the_late_answer() {
    let (reply, replies) = mpsc::channel();
    let (started, begins) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let calls = Arc::new(AtomicUsize::new(0));
    let provider_calls = calls.clone();
    let actor = Actor::spawn_with_listing_timeout::<FixtureRuntime>(
        || (None, None),
        move |r| {
            let _ = reply.send(r);
        },
        move |id, _| {
            if provider_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = started.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
                Reply::error(id, "late_answer")
            } else {
                Reply {
                    id,
                    ..Reply::default()
                }
            }
        },
        Duration::from_millis(100),
    )
    .unwrap();
    let list = |id: &str| {
        actor
            .send(
                Request {
                    id: id.into(),
                    locale: None,
                    command: Command::ListCertificates {
                        module: "/fixture.so".into(),
                    },
                },
                Instant::now(),
            )
            .unwrap()
    };
    list("listing");
    begins.recv_timeout(Duration::from_secs(2)).unwrap();
    let timed_out = replies.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(timed_out.id, "listing");
    assert_eq!(timed_out.error.as_deref(), Some("token_unavailable"));
    // The exclusion holds until the provider returns.
    list("busy");
    let busy = replies.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(busy.id, "busy");
    assert_eq!(busy.error.as_deref(), Some("token_unavailable"));
    release.send(()).unwrap();
    let mut accepted = None;
    for attempt in 0..100 {
        thread::sleep(Duration::from_millis(20));
        assert!(
            replies.try_recv().is_err(),
            "the late answer must never reach the webview"
        );
        list(&format!("after-{attempt}"));
        let response = replies.recv_timeout(Duration::from_secs(2)).unwrap();
        if response.error.is_none() {
            accepted = Some(response);
            break;
        }
        assert_eq!(response.error.as_deref(), Some("token_unavailable"));
    }
    let accepted = accepted.expect("the slot must be free once the provider returns");
    assert!(accepted.id.starts_with("after-"));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(actor);
}

#[test]
fn a_listing_reply_carries_hex_ids_and_optional_metadata() {
    use crate::connection::ovpn::pkcs11::CertificateInfo;
    let view = certificate_view(CertificateInfo {
        id: vec![0x00, 0x0a, 0xff],
        subject: Some("subject".into()),
        issuer: None,
        not_before: Some("Oct  1 00:00:00 2026 GMT".into()),
        not_after: None,
    });
    assert_eq!(view.id, "000aff");
    assert_eq!(view.subject.as_deref(), Some("subject"));
    assert_eq!(view.issuer, None);
    assert_eq!(view.not_before.as_deref(), Some("Oct  1 00:00:00 2026 GMT"));
    assert_eq!(view.not_after, None);

    let other = certificate_view(CertificateInfo {
        id: vec![0x01, 0x10],
        subject: None,
        issuer: Some("issuer".into()),
        not_before: None,
        not_after: Some("Nov  1 00:00:00 2026 GMT".into()),
    });
    assert_eq!(other.id, "0110");
    assert_eq!(other.subject, None);
    assert_eq!(other.issuer.as_deref(), Some("issuer"));
    assert_eq!(other.not_before, None);
    assert_eq!(other.not_after.as_deref(), Some("Nov  1 00:00:00 2026 GMT"));
}

#[test]
fn a_listing_reply_carries_every_certificate_the_provider_returns() {
    use crate::connection::ovpn::pkcs11::CertificateInfo;
    let reply = list_certificates_with("listing".into(), "/fixture/token.so".into(), |module| {
        assert_eq!(module, std::path::Path::new("/fixture/token.so"));
        Ok(vec![
            CertificateInfo {
                id: vec![0x01, 0x0a],
                subject: Some("first subject".into()),
                issuer: None,
                not_before: None,
                not_after: Some("Nov  1 00:00:00 2026 GMT".into()),
            },
            CertificateInfo {
                id: vec![0xff, 0x00],
                subject: None,
                issuer: Some("second issuer".into()),
                not_before: Some("Oct  1 00:00:00 2026 GMT".into()),
                not_after: None,
            },
        ])
    });
    assert_eq!(reply.id, "listing");
    assert_eq!(reply.error, None);
    let certificates = reply
        .certificates
        .expect("the reply must carry every certificate the provider returned");
    assert_eq!(certificates.len(), 2);
    let first = &certificates[0];
    assert_eq!(first.id, "010a");
    assert_eq!(first.subject.as_deref(), Some("first subject"));
    assert_eq!(first.issuer, None);
    assert_eq!(first.not_before, None);
    assert_eq!(first.not_after.as_deref(), Some("Nov  1 00:00:00 2026 GMT"));
    let second = &certificates[1];
    assert_eq!(second.id, "ff00");
    assert_eq!(second.subject, None);
    assert_eq!(second.issuer.as_deref(), Some("second issuer"));
    assert_eq!(
        second.not_before.as_deref(),
        Some("Oct  1 00:00:00 2026 GMT")
    );
    assert_eq!(second.not_after, None);
}

#[test]
fn the_actor_delivers_the_certificates_the_provider_returns() {
    use crate::connection::ovpn::pkcs11::CertificateInfo;
    let (reply, replies) = mpsc::channel();
    let actor = Actor::spawn_with_listing::<FixtureRuntime>(
        || (None, None),
        move |r| {
            let _ = reply.send(r);
        },
        |id, module| {
            list_certificates_with(id, module, |_| {
                Ok(vec![
                    CertificateInfo {
                        id: vec![0x02],
                        subject: Some("tunnel".into()),
                        issuer: None,
                        not_before: None,
                        not_after: None,
                    },
                    CertificateInfo {
                        id: vec![0x03, 0x04],
                        subject: None,
                        issuer: Some("authority".into()),
                        not_before: Some("Oct  1 00:00:00 2026 GMT".into()),
                        not_after: None,
                    },
                ])
            })
        },
    )
    .unwrap();
    actor
        .send(
            Request {
                id: "listing".into(),
                locale: None,
                command: Command::ListCertificates {
                    module: "/fixture.so".into(),
                },
            },
            Instant::now(),
        )
        .unwrap();
    let delivered = replies.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(delivered.id, "listing");
    assert_eq!(delivered.error, None);
    let certificates = delivered
        .certificates
        .expect("the reply the actor hands out must carry the provider's certificates");
    assert_eq!(
        certificates
            .iter()
            .map(|view| view.id.as_str())
            .collect::<Vec<_>>(),
        ["02", "0304"]
    );
    assert_eq!(certificates[0].subject.as_deref(), Some("tunnel"));
    assert_eq!(certificates[1].issuer.as_deref(), Some("authority"));
    assert_eq!(
        certificates[1].not_before.as_deref(),
        Some("Oct  1 00:00:00 2026 GMT")
    );
    drop(actor);
}

#[test]
fn an_invalid_module_is_refused_while_another_listing_holds_the_slot() {
    let (reply, replies) = mpsc::channel();
    let (started, begins) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let actor = Actor::spawn_with_listing::<FixtureRuntime>(
        || (None, None),
        move |r| {
            let _ = reply.send(r);
        },
        move |id, _| {
            let _ = started.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            Reply::error(id, "token_unavailable")
        },
    )
    .unwrap();
    let list = |id: &str, module: &str| {
        actor
            .send(
                Request {
                    id: id.into(),
                    locale: None,
                    command: Command::ListCertificates {
                        module: module.into(),
                    },
                },
                Instant::now(),
            )
            .unwrap()
    };
    list("busy", "/fixture.so");
    begins.recv_timeout(Duration::from_secs(2)).unwrap();
    list("invalid", "relative.so");
    let refused = replies.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(refused.id, "invalid");
    assert_eq!(refused.error.as_deref(), Some("invalid_module"));
    // The busy listing still owns the slot and answers only after the release.
    release.send(()).unwrap();
    let busy = replies.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(busy.id, "busy");
    assert_eq!(busy.error.as_deref(), Some("token_unavailable"));
    drop(actor);
}

// ── Typed RequestQuit: confirm/exit/error replies through the actor ─────────

fn quit_targets(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(id, name)| (id.to_string(), name.to_string()))
        .collect()
}

/// Wait until the actor takes the request: the fixture learns it from its
/// own pending flag, not from a reply (the confirmed request has none).
fn wait_for_pending(fixture: &Fixture) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !fixture.quit_pending() {
        assert!(
            Instant::now() < deadline,
            "the actor must accept the quit into the pending state"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_request_quit_without_vpn_exits_directly() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(vec![]);
    fixture.quit_request("quit", None);
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(reply.error.is_none());
    let quit = reply
        .quit
        .expect("the confirm reply must carry a quit marker");
    assert!(matches!(quit, crate::bridge::QuitResult::Exit {}));
    assert!(reply.snapshot.is_some());
    let calls = fixture.quit_calls();
    let begin = calls.iter().position(|call| *call == "begin_quit").unwrap();
    let finalize = calls
        .iter()
        .position(|call| *call == "finalize_quit")
        .unwrap();
    assert!(
        begin < finalize,
        "finalization follows the begin: {calls:?}"
    );
    assert!(fixture.quit_finalized());
}

#[test]
fn a_request_quit_asks_for_confirmation_and_carries_the_snapshot() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One"), ("two", "Two")]));
    fixture.quit_request("quit", None);
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(reply.error.is_none());
    let Some(crate::bridge::QuitResult::Confirm { targets }) = reply.quit else {
        panic!("expected a confirm reply, got {:?}", reply.quit);
    };
    assert_eq!(
        targets,
        vec![
            QuitTargetView {
                id: "one".into(),
                name: "One".into()
            },
            QuitTargetView {
                id: "two".into(),
                name: "Two".into()
            }
        ]
    );
    assert!(reply.snapshot.is_some());
}

#[test]
fn a_request_quit_waits_for_the_teardown_and_serves_snapshots_during_it() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", Some(vec!["one".into()]));
    // No reply for the confirmed request yet: the teardown is in flight.
    assert!(fixture.replies.try_recv().is_err());
    wait_for_pending(&fixture);
    // Snapshots stay answerable during the wait.
    fixture.send("snapshot", Command::GetSnapshot {});
    let snapshot_reply = fixture.reply();
    assert_eq!(snapshot_reply.id, "snapshot");
    assert!(snapshot_reply.error.is_none());
    assert!(snapshot_reply.snapshot.is_some());
    assert!(snapshot_reply.quit.is_none());
    // The confirmed request's first exit is the reply after conclusion.
    fixture.conclude_quit();
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(reply.error.is_none());
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    assert!(reply.snapshot.is_some());
    assert!(fixture.quit_finalized());
    assert!(fixture.quit_calls().contains(&"finalize_quit"));
    // The wait settled; no second exit is emitted.
    assert!(fixture.replies.try_recv().is_err());
}

#[test]
fn a_mutable_request_is_refused_while_the_quit_is_pending() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", Some(vec!["one".into()]));
    wait_for_pending(&fixture);
    fixture.send("mutate", Command::Disconnect { id: "one".into() });
    let reply = fixture.reply();
    assert_eq!(reply.id, "mutate");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    assert!(reply.snapshot.is_none());
    // The guard is about change, not intent: `SetPreferences` with either
    // `reconnect` value, `Probe` and `SetDemoState` all refuse too.
    fixture.send(
        "prefs-on",
        Command::SetPreferences {
            preferences: crate::preferences::Preferences {
                reconnect: true,
                ..Default::default()
            },
        },
    );
    let reply = fixture.reply();
    assert_eq!(reply.id, "prefs-on");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    fixture.send(
        "prefs-off",
        Command::SetPreferences {
            preferences: crate::preferences::Preferences {
                reconnect: false,
                ..Default::default()
            },
        },
    );
    let reply = fixture.reply();
    assert_eq!(reply.id, "prefs-off");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    fixture.send("probe", Command::Probe { id: "one".into() });
    let reply = fixture.reply();
    assert_eq!(reply.id, "probe");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    fixture.send(
        "demo-state",
        Command::SetDemoState {
            id: "one".into(),
            state: crate::session::ConnectionState::Connected,
        },
    );
    let reply = fixture.reply();
    assert_eq!(reply.id, "demo-state");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    // Snapshots remain served while the request is refused.
    fixture.send("snapshot", Command::GetSnapshot {});
    assert_eq!(fixture.reply().id, "snapshot");
    fixture.conclude_quit();
    let exit = fixture.reply();
    assert_eq!(exit.id, "quit");
    assert!(matches!(
        exit.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
}

#[test]
fn the_exit_reply_is_sent_after_the_finalization_without_a_new_poll() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", Some(vec!["one".into()]));
    wait_for_pending(&fixture);
    fixture.conclude_quit();
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    let calls = fixture.quit_calls();
    let last_proof = calls.iter().rposition(|call| *call == "poll_quit").unwrap();
    assert_eq!(
        calls.get(last_proof + 1),
        Some(&"finalize_quit"),
        "finalization must follow the proof with no poll in between: {calls:?}"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| **call == "finalize_quit")
            .count(),
        1,
        "exactly one finalization must happen: {calls:?}"
    );
}

#[test]
fn a_request_quit_error_preserves_the_actor() {
    let fixture = Fixture::new();
    fixture.set_quit_error(Some("unavailable"));
    fixture.quit_request("quit", None);
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    assert!(reply.quit.is_none());
    // The actor is still responsive after the error.
    fixture.set_quit_error(None);
    fixture.set_quit_targets(vec![]);
    fixture.send("snapshot", Command::GetSnapshot {});
    let snapshot = fixture.reply();
    assert_eq!(snapshot.id, "snapshot");
    assert!(snapshot.error.is_none());
}

#[test]
fn a_request_quit_is_refused_while_admin_is_in_progress() {
    let fixture = Fixture::new();
    fixture.set_admin_in_progress(true);
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", None);
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert_eq!(reply.error.as_deref(), Some("admin_busy"));
    assert!(reply.quit.is_none());
    assert!(!fixture.quit_pending());
}

#[test]
fn a_request_quit_with_an_expired_deadline_is_refused() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    let actor = fixture.actor.as_ref().unwrap();
    actor
        .send(
            Request {
                id: "quit".into(),
                command: Command::RequestQuit {
                    confirmed_ids: None,
                },
                locale: None,
            },
            // Older than the actor's 119-second interactive budget.
            Instant::now() - Duration::from_secs(130),
        )
        .unwrap();
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none());
}

#[test]
fn a_confirmed_request_quit_error_preserves_the_actor() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", Some(vec!["one".into()]));
    wait_for_pending(&fixture);
    fixture.set_quit_error(Some("backend_unavailable"));
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none());
    assert!(!fixture.quit_pending());
    // The actor still answers after the wait was torn down.
    fixture.send("snapshot", Command::GetSnapshot {});
    assert_eq!(fixture.reply().id, "snapshot");
}

// ── External quit entry: the host-only applicationShouldTerminate: path ────

#[test]
fn the_production_external_quit_deadline_is_twenty_five_seconds() {
    // The external entry answers the system's termination sequence inside
    // the logout grace period; the menu path keeps the 119 s budget.
    assert_eq!(EXTERNAL_QUIT_TIMEOUT, Duration::from_secs(25));
}

#[test]
fn the_proof_of_an_update_has_twenty_five_seconds() {
    assert_eq!(UPDATE_PROOF_TIMEOUT, Duration::from_secs(25));
}

#[test]
fn the_external_quit_stops_every_active_vpn_without_confirmation_and_exits() {
    // [E1] The live selection is the confirmation: no NeedsConfirmation
    // reply ever, the teardown runs to proof, then the exit reply.
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One"), ("two", "Two")]));
    fixture.external_quit("external-quit", Instant::now());
    assert!(
        fixture.replies.try_recv().is_err(),
        "the external entry must not reply before the proof"
    );
    wait_for_pending(&fixture);
    fixture.conclude_quit();
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert!(reply.error.is_none());
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    assert!(reply.snapshot.is_some());
    assert!(fixture.quit_finalized());
    let calls = fixture.quit_calls();
    assert!(
        calls.contains(&"begin_external_quit"),
        "the external entry must use its own begin: {calls:?}"
    );
    assert!(
        !calls.contains(&"begin_quit"),
        "the external entry must never reach the typed begin_quit: {calls:?}"
    );
}

#[test]
fn the_external_quit_with_no_vpn_exits_at_once() {
    // [E2]
    let fixture = Fixture::new();
    fixture.set_quit_targets(vec![]);
    fixture.external_quit("external-quit", Instant::now());
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert!(reply.error.is_none());
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    assert!(reply.snapshot.is_some());
    assert!(fixture.quit_finalized());
    assert!(fixture.quit_calls().contains(&"begin_external_quit"));
}

#[test]
fn the_external_quit_error_keeps_the_app_open_and_preserves_the_actor() {
    // [E3]
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.set_quit_error(Some("backend_unavailable"));
    fixture.external_quit("external-quit", Instant::now());
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none(), "an error is never an exit");
    // The actor is still responsive after the error.
    fixture.set_quit_error(None);
    fixture.set_quit_targets(vec![]);
    fixture.send("snapshot", Command::GetSnapshot {});
    let snapshot = fixture.reply();
    assert_eq!(snapshot.id, "snapshot");
    assert!(snapshot.error.is_none());
}

#[test]
fn the_external_quit_error_mid_teardown_keeps_the_app_open() {
    // [E3] helper lost / proof missing while the teardown is in flight.
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.external_quit("external-quit", Instant::now());
    wait_for_pending(&fixture);
    fixture.set_quit_error(Some("backend_unavailable"));
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none());
    assert!(!fixture.quit_pending());
    // The actor still answers after the wait was torn down.
    fixture.send("snapshot", Command::GetSnapshot {});
    assert_eq!(fixture.reply().id, "snapshot");
}

#[test]
fn the_external_quit_is_refused_while_a_quit_is_pending() {
    // The external entry is a mutation: the pending-quit guard covers it.
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", Some(vec!["one".into()]));
    wait_for_pending(&fixture);
    fixture.external_quit("external-quit", Instant::now());
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("unavailable"));
    assert!(reply.quit.is_none());
    fixture.conclude_quit();
    let exit = fixture.reply();
    assert_eq!(exit.id, "quit");
    assert!(matches!(
        exit.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
}

#[test]
fn the_external_quit_is_refused_while_admin_is_in_progress() {
    let fixture = Fixture::new();
    fixture.set_admin_in_progress(true);
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.external_quit("external-quit", Instant::now());
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("admin_busy"));
    assert!(reply.quit.is_none());
    assert!(!fixture.quit_pending());
}

/// Whatever the answer of a quit is, the VPNs of the former app stay off. The
/// question about the VPNs that are on is not a quit yet.
#[test]
fn a_quit_drops_what_the_former_app_left_also_when_it_is_refused() {
    let dropped = |ask: &dyn Fn(&Fixture)| {
        let fixture = Fixture::new();
        fixture.set_quit_targets(quit_targets(&[("one", "One")]));
        ask(&fixture);
        fixture.reply();
        fixture.quit.lock().unwrap().arrivals_dropped > 0
    };
    assert!(dropped(&|fixture| {
        fixture.set_admin_in_progress(true);
        fixture.external_quit("quit", Instant::now());
    }));
    assert!(dropped(&|fixture| {
        fixture.set_admin_in_progress(true);
        fixture.quit_request("quit", None);
    }));
    assert!(dropped(&|fixture| {
        fixture.quit.lock().unwrap().error = Some("backend_unavailable");
        fixture.quit_request("quit", None);
    }));
    assert!(!dropped(&|fixture| fixture.quit_request("quit", None)));
}

#[test]
fn the_external_quit_is_refused_after_its_deadline() {
    // [E4] Older than the actor's 25-second external budget: the entry is
    // refused before the runtime is touched.
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.external_quit("external-quit", Instant::now() - Duration::from_secs(26));
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none());
    assert!(!fixture.quit_pending());
}

#[test]
fn an_external_quit_that_never_concludes_ends_in_backend_unavailable() {
    // The pending wait must hold the entry's own 25 s deadline, not the
    // typed path's 119 s budget: a receipt just inside the budget makes the
    // entry acceptable, and the fixture's poll_quit honours the deadline the
    // actor passes. A wait that never concludes must end in
    // backend_unavailable within about a second, not at 119 s.
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    let received = Instant::now() - Duration::from_secs(24);
    fixture.external_quit("external-quit", received);
    wait_for_pending(&fixture);
    assert_eq!(
        fixture.external_deadline(),
        received + Duration::from_secs(25),
        "the actor must pass the external deadline into the runtime"
    );
    let reply = fixture
        .replies
        .recv_timeout(Duration::from_secs(2))
        .expect("the external wait must end with a reply within its budget");
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none(), "an expired wait is never an exit");
    assert!(!fixture.quit_finalized());
    assert!(!fixture.quit_pending());
}

#[test]
fn the_external_quit_refuses_a_needs_confirmation_outcome() {
    // A NeedsConfirmation outcome from the runtime on the external arm is a
    // refusal, never an exit: the entry regressed to the typed path.
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.set_external_needs_confirmation(true);
    fixture.external_quit("external-quit", Instant::now());
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
    assert!(reply.quit.is_none(), "a refused entry is never an exit");
    assert!(!fixture.quit_finalized());
    assert!(!fixture.quit_pending());
    // The actor is still responsive after the refusal.
    fixture.set_external_needs_confirmation(false);
    fixture.send("snapshot", Command::GetSnapshot {});
    assert_eq!(fixture.reply().id, "snapshot");
}

#[test]
fn the_external_quit_mapping_refuses_needs_confirmation() {
    // The pure mapping the external arm rests on: a confirmation progress
    // is refused, a ready progress finalizes. The Waiting arm needs a
    // broker-built pending quit and is covered by the actor tests.
    assert!(matches!(
        external_quit_outcome(crate::broker::QuitProgress::Ready),
        Ok(QuitBeginOutcome::Ready)
    ));
    let refused = external_quit_outcome(crate::broker::QuitProgress::NeedsConfirmation(vec![
        crate::broker::QuitTarget {
            id: "one".into(),
            name: "One".into(),
        },
    ]));
    assert!(
        matches!(refused, Err("backend_unavailable")),
        "a confirmation progress must be refused, got {refused:?}"
    );
}

// ── Demo path through the actor ─────────────────────────────────────────────

/// A demo-mode actor: the simulated App, driven through the real actor thread
/// and channel replies. Only the quit replies are asserted here.
struct DemoActor {
    actor: Actor,
    replies: Receiver<Reply>,
}
impl DemoActor {
    fn new() -> Self {
        let (reply, replies) = mpsc::channel();
        let actor = Actor::spawn_with::<FixtureRuntime>(
            move || (Some(App::demo()), None),
            move |response| {
                let _ = reply.send(response);
            },
        )
        .unwrap();
        Self { actor, replies }
    }

    fn send(&self, id: &str, command: Command) {
        self.actor
            .send(
                Request {
                    id: id.into(),
                    command,
                    locale: Some(Locale::PtBr),
                },
                Instant::now(),
            )
            .unwrap();
    }

    fn quit_request(&self, id: &str, confirmed_ids: Option<Vec<String>>) {
        self.send(id, Command::RequestQuit { confirmed_ids });
    }

    fn external_quit(&self, id: &str) {
        self.actor
            .send_external_quit(id.into(), Instant::now())
            .unwrap();
    }

    fn reply(&self) -> Reply {
        self.replies.recv_timeout(Duration::from_secs(5)).unwrap()
    }
}
// The demo actor is dropped when the test ends: dropping the Actor drops
// the sync channel, which retires the actor thread.

#[test]
fn the_demo_quit_exits_directly_with_no_active_session() {
    let fixture = DemoActor::new();
    fixture.quit_request("quit", None);
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(reply.error.is_none());
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    let snapshot = reply
        .snapshot
        .expect("an exit reply must carry the snapshot");
    assert!(snapshot.demo);
}

#[test]
fn the_demo_quit_confirms_and_exits_after_the_simulated_teardown() {
    let fixture = DemoActor::new();
    // Fictional state: one session active in the demo.
    fixture.send(
        "activate",
        Command::SetDemoState {
            id: "cluster".into(),
            state: crate::session::ConnectionState::Connected,
        },
    );
    assert_eq!(fixture.reply().id, "activate");
    fixture.quit_request("quit", None);
    let confirm = fixture.reply();
    assert_eq!(confirm.id, "quit");
    let Some(crate::bridge::QuitResult::Confirm { targets }) = confirm.quit else {
        panic!("expected a confirm reply, got {:?}", confirm.quit);
    };
    assert_eq!(
        targets,
        vec![QuitTargetView {
            id: "cluster".into(),
            name: "Cluster".into()
        }]
    );
    assert!(confirm.snapshot.is_some());
    fixture.quit_request("quit", Some(vec!["cluster".into()]));
    // The simulated disconnect completes on its own schedule; the actor
    // keeps serving the loop meanwhile.
    let exit = fixture.reply();
    assert_eq!(exit.id, "quit");
    assert!(matches!(
        exit.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    let snapshot = exit
        .snapshot
        .expect("an exit reply must carry the snapshot");
    assert_eq!(snapshot.vpns[0].state, crate::session::ConnectionState::Off);
}

#[test]
fn the_demo_external_quit_exits_after_the_simulated_teardown_without_confirmation() {
    let fixture = DemoActor::new();
    // Fictional state: one session active in the demo.
    fixture.send(
        "activate",
        Command::SetDemoState {
            id: "cluster".into(),
            state: crate::session::ConnectionState::Connected,
        },
    );
    assert_eq!(fixture.reply().id, "activate");
    fixture.external_quit("external-quit");
    // No confirmation reply: the simulated teardown runs to proof and the
    // exit reply is the first and only one.
    let exit = fixture.reply();
    assert_eq!(exit.id, "external-quit");
    assert!(exit.error.is_none());
    assert!(matches!(
        exit.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    let snapshot = exit
        .snapshot
        .expect("an exit reply must carry the snapshot");
    assert_eq!(snapshot.vpns[0].state, crate::session::ConnectionState::Off);
}

#[test]
fn the_demo_external_quit_with_no_session_exits_at_once() {
    let fixture = DemoActor::new();
    fixture.external_quit("external-quit");
    let reply = fixture.reply();
    assert_eq!(reply.id, "external-quit");
    assert!(reply.error.is_none());
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
}

#[test]
fn automatic_execution_is_suspended_while_the_quit_is_pending() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", Some(vec!["one".into()]));
    wait_for_pending(&fixture);
    let before = fixture.automatic_calls();
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        fixture.automatic_calls(),
        before,
        "background work must not run while a quit pends"
    );
    fixture.conclude_quit();
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
}

#[test]
fn a_selection_query_without_confirmation_does_not_suspend_the_automatic() {
    let fixture = Fixture::new();
    fixture.set_quit_targets(quit_targets(&[("one", "One")]));
    fixture.quit_request("quit", None);
    let reply = fixture.reply();
    assert_eq!(reply.id, "quit");
    assert!(reply.error.is_none());
    assert!(matches!(
        reply.quit,
        Some(crate::bridge::QuitResult::Confirm { .. })
    ));
    // The unconfirmed query is never a mutation: no teardown is pending, so
    // the background automatic must keep running after the reply. Bounded
    // wait on the counter, not a fixed sleep.
    let before = fixture.automatic_calls();
    let deadline = Instant::now() + Duration::from_secs(3);
    while fixture.automatic_calls() == before {
        assert!(
            Instant::now() < deadline,
            "the automatic must keep running after the query"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

mod updates {
    use super::*;
    use crate::update::{AutoRecord, Failed, Fetch, Mode, Record, Release, State, Store, Version};
    use std::sync::atomic::AtomicBool;

    struct NoStore;
    impl Store for NoStore {
        fn load(&mut self) -> Option<Record> {
            None
        }
        fn save(&mut self, _: &Record) -> Result<(), Failed> {
            Ok(())
        }
        fn load_auto(&mut self) -> AutoRecord {
            AutoRecord::default()
        }
        fn save_auto(&mut self, _: &AutoRecord) -> Result<(), Failed> {
            Ok(())
        }
    }

    /// A network that never answers until the test does.
    struct Dead {
        asked: Sender<()>,
        answers: Receiver<Version>,
    }
    impl Fetch for Dead {
        fn latest(&mut self, _: &AtomicBool) -> Result<Release, Failed> {
            self.asked.send(()).map_err(|_| Failed)?;
            let version = self.answers.recv().map_err(|_| Failed)?;
            Ok(Release {
                version,
                package: None,
            })
        }
    }

    fn fixture() -> (Fixture, Receiver<()>, Sender<Version>) {
        let (asked, requests) = mpsc::channel();
        let (answer, answers) = mpsc::channel();
        let fixture = Fixture::with_updates(move || {
            Updates::start(Box::new(NoStore), Dead { asked, answers }, |_| {}).ok()
        });
        (fixture, requests, answer)
    }

    fn ask(fixture: &Fixture, id: &str, command: Command) -> Reply {
        let actor = fixture.actor.as_ref().unwrap();
        let request = Request {
            id: id.into(),
            command,
            locale: None,
        };
        actor.send(request, Instant::now()).unwrap();
        let reply = fixture.replies.recv_timeout(Duration::from_secs(2));
        let reply = reply.expect("the network must not delay an answer");
        assert_eq!(reply.id, id);
        reply
    }

    fn update(reply: &Reply) -> serde_json::Value {
        assert_eq!(reply.error, None);
        serde_json::to_value(reply).unwrap()["snapshot"]["update"].clone()
    }

    #[test]
    fn a_dead_network_delays_no_answer_and_the_window_and_the_socket_share_one_check() {
        let (fixture, requests, answer) = fixture();
        let checking = serde_json::json!({"mode": "notify", "status": "checking", "notice": false});
        let first = ask(&fixture, "ui-1", Command::CheckUpdate {});
        assert_eq!(update(&first), checking);
        requests.recv_timeout(Duration::from_secs(5)).unwrap();
        let second = ask(&fixture, "ctl-1", Command::CheckUpdate {});
        assert_eq!(update(&second), checking);
        let id = "one".to_owned();
        for (name, command) in [
            ("ui-2", Command::GetSnapshot {}),
            ("ui-3", Command::Disconnect { id }),
            ("ui-4", Command::QuitDialogClosed {}),
        ] {
            assert_eq!(update(&ask(&fixture, name, command)), checking, "{name}");
        }
        answer.send(Version::parse("999.0.1").unwrap()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let found = loop {
            let found = update(&ask(&fixture, "ui-5", Command::GetSnapshot {}));
            if found["status"] != "checking" {
                break found;
            }
            assert!(Instant::now() < until);
        };
        assert_eq!(found["status"], "available");
        assert_eq!(found["latest"], "999.0.1");
        assert_eq!(found["notice"], true);
        assert!(requests.recv_timeout(Duration::from_millis(100)).is_err());
        let snoozed = ask(
            &fixture,
            "ui-6",
            Command::SnoozeUpdate {
                version: "999.0.1".into(),
            },
        );
        assert_eq!(update(&snoozed)["notice"], false);
    }

    #[test]
    fn a_dead_network_does_not_delay_the_quit() {
        let (fixture, requests, _answer) = fixture();
        ask(&fixture, "ui-1", Command::CheckUpdate {});
        requests.recv_timeout(Duration::from_secs(5)).unwrap();
        let quit = Command::RequestQuit {
            confirmed_ids: None,
        };
        let reply = ask(&fixture, "ui-2", quit);
        assert_eq!(reply.quit, Some(crate::bridge::QuitResult::Exit {}));
    }

    #[test]
    fn a_pending_quit_refuses_a_change_of_the_saved_choices() {
        let (fixture, _requests, answer) = fixture();
        // Without a pending quit, both commands below would be accepted.
        answer.send(Version::parse("999.0.1").unwrap()).unwrap();
        ask(&fixture, "ui-1", Command::CheckUpdate {});
        let until = Instant::now() + Duration::from_secs(5);
        while update(&ask(&fixture, "ui-1", Command::GetSnapshot {}))["latest"] != "999.0.1" {
            assert!(Instant::now() < until);
        }
        fixture.set_quit_targets(vec![("one".into(), "One".into())]);
        let quit = Request {
            id: "quit".into(),
            command: Command::RequestQuit {
                confirmed_ids: Some(vec!["one".into()]),
            },
            locale: None,
        };
        let actor = fixture.actor.as_ref().unwrap();
        actor.send(quit, Instant::now()).unwrap();
        let version = "999.0.1".to_owned();
        for command in [
            Command::SetUpdateMode { mode: Mode::Off },
            Command::SnoozeUpdate { version },
        ] {
            let reply = ask(&fixture, "ui-1", command);
            assert_eq!(reply.error.as_deref(), Some("unavailable"));
        }
    }

    #[test]
    fn without_the_service_the_field_is_absent_and_the_commands_are_unsupported() {
        let fixture = Fixture::with_updates(|| None);
        let version = "999.0.1".to_owned();
        for command in [
            Command::CheckUpdate {},
            Command::SetUpdateMode { mode: Mode::Off },
            Command::SnoozeUpdate { version },
            Command::OpenRelease {},
        ] {
            let reply = ask(&fixture, "ui-1", command);
            assert_eq!(reply.error.as_deref(), Some("unsupported"));
        }
        let reply = ask(&fixture, "ui-2", Command::GetSnapshot {});
        let json = serde_json::to_value(reply).unwrap();
        assert_eq!(json["snapshot"]["helper"], "installed");
        assert!(json["snapshot"].get("update").is_none());
    }

    #[test]
    fn idle_turns_never_ask_the_broker_without_something_to_decide() {
        // In `notify`, and in `auto` with no version announced, two
        // hundred idle turns must not reach `idle_for_update` — and so
        // not `quit_gate` — once more than before the trigger existed.
        for on in [false, true] {
            let auto = AutoRecord { on, tried: None };
            let fixture = Fixture::with_updates(move || {
                let state = State::new_with_auto(
                    Version::current(),
                    Record::default(),
                    auto,
                    Instant::now(),
                );
                Updates::with_state_no_threads(state, Box::new(NoStore), |_| {}).ok()
            });
            fixture.claim_presence();
            // The limit is on a turn that never comes, not on the speed of
            // the machine: 200 turns take 4 s at best, and more under load.
            let (mut seen, mut moved) = (0, Instant::now());
            while seen < 200 {
                let turns = fixture
                    .actor
                    .as_ref()
                    .unwrap()
                    .idle_cycles
                    .load(Ordering::Acquire);
                if turns != seen {
                    (seen, moved) = (turns, Instant::now());
                }
                assert!(
                    moved.elapsed() < Duration::from_secs(10),
                    "the actor stopped turning after {seen} turns"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(fixture.idle_calls(), 0, "on={on}");
        }
    }

    #[test]
    fn the_demo_never_starts_the_service() {
        let (reply, replies) = mpsc::channel();
        let actor = Actor::spawn_service::<FixtureRuntime>(
            || (Some(App::demo()), None),
            || panic!("the demo must not build a service that calls the network"),
            move |response| {
                let _ = reply.send(response);
            },
            list_certificates,
            LISTING_TIMEOUT,
        )
        .unwrap();
        let request = Request {
            id: "ui-1".into(),
            command: Command::CheckUpdate {},
            locale: None,
        };
        actor.send(request, Instant::now()).unwrap();
        let reply = replies.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(update(&reply)["status"], "available");
    }
}
