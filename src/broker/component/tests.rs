use super::*;
use crate::{
    helper::client::tests::Peer, install::client::tests::enrollment_peer, secrets::SecretError,
};
use std::{
    fs,
    panic::Location,
    process::Command as Process,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
mod lifecycle;
struct Secrets(Arc<AtomicUsize>);
impl SecretStore for Secrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        Err(SecretError::Unavailable)
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        Ok(())
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
#[track_caller]
fn wait_stage(stage: &str, mut check: impl FnMut() -> bool) {
    // Hang guard only. Every condition below is reachable: the fixture marks
    // its read loop before the broker arms the 5 s startup deadline, the
    // installer publishes `prepared` before waiting for `proceed`, and the
    // test sets the busy state before polling.
    let started = Instant::now();
    let end = started + Duration::from_secs(60);
    while !check() {
        assert!(
            Instant::now() < end,
            "{stage}: component broker condition timed out after {:?} at {}",
            started.elapsed(),
            Location::caller()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
/// Compatibility for the lifecycle submodule, whose waits are outside this
/// slice; it still gets stage, elapsed time and caller through `wait_stage`.
#[track_caller]
fn wait(check: impl FnMut() -> bool) {
    wait_stage("component lifecycle condition", check)
}
/// The fixture writes `.started` from inside its read loop; the broker's
/// startup deadline is armed only after this returns.
fn flow_peer() -> Peer {
    let peer = Peer::new("flow");
    let marker = peer.marker.with_extension("started");
    wait_stage("runtime fixture read loop", || marker.exists());
    peer
}

#[test]
fn component_install_refuses_live_or_cleaning_connections_before_admission() {
    let mut peer = flow_peer();
    let root = peer.root().to_owned();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    // The installed snapshot triggers two capability queries. Their replies
    // carry the fixture's `off` state and would overwrite the states this test
    // forces below if they arrived during `begin_component`. The local
    // fixture answers at once, so the wait keeps the 3.5 s bound the first
    // admission used to impose on these polls: one 3 s pause fits, a slower
    // `poll` does not.
    let replies = Instant::now();
    wait_stage("initial capability replies", || {
        broker.poll();
        broker.cleanup_probe.is_none() && broker.failure_probe.is_none()
    });
    assert!(
        replies.elapsed() <= Duration::from_millis(3500),
        "initial capability replies took {:?}, limit 3.5 s",
        replies.elapsed()
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    broker.component.connect = Box::new(move |_, _, _, _| {
        observed.fetch_add(1, Ordering::Relaxed);
        Err(ComponentError::Unavailable)
    });
    for state in [
        State::Connecting,
        State::Verifying,
        State::Connected,
        State::Unresponsive,
        State::Reconnecting,
        State::Disconnecting,
    ] {
        broker.connections.get_mut("one").unwrap().view.state = state;
        assert_eq!(
            broker.begin_component(
                Command::InstallHelper {},
                Locale::EnUs,
                Instant::now() + Duration::from_millis(3500)
            ),
            Err("component_busy"),
            "state: {state:?}"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(!peer.retiring());
    }
    let connection = broker.connections.get_mut("one").unwrap();
    connection.view.state = State::Dropped;
    connection.view.cleaning = true;
    assert_eq!(
        broker.begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_millis(3500)
        ),
        Err("component_busy")
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    broker.connections.get_mut("one").unwrap().view.cleaning = false;
    assert_eq!(
        broker.begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_millis(3500)
        ),
        Err("component_unconfirmed")
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(!peer.retiring());
    drop(broker);
    // `Peer::drop` waits only 3 s for the worker; observe cleanup first.
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn component_install_rechecks_activity_after_admission_before_runtime_handoff() {
    let mut peer = flow_peer();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let root = peer.root().to_owned();
    let script = root.join("must-not-start.py");
    fs::write(
        &script,
        "import pathlib,sys\npathlib.Path(sys.argv[1]).joinpath('must-not-start').touch()\n",
    )
    .unwrap();
    let directory = root.clone();
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        if kind == Kind::Enroll {
            return Operation::fixture(
                kind,
                enrollment_peer(&directory, "enrolled", false),
                id,
                locale,
                expires,
            );
        }
        let mut command = Process::new("/usr/bin/python3");
        command.arg(&script).arg(&directory);
        Operation::fixture(kind, command, id, locale, expires)
    });
    let token = broker
        .begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            // Guard for fixture preparation, not the property under test: the
            // installer stays prepared until the recheck calls `proceed`.
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
    wait_stage("installer prepared", || {
        broker.component.current.as_ref().unwrap().client.prepared()
    });
    broker.connections.get_mut("one").unwrap().view.state = State::Connecting;
    broker.poll_component();
    let (actual, result) = broker
        .take_component_result()
        .expect("an already-prepared install must reject activity on this poll");
    assert_eq!(actual, token);
    assert_eq!(result.unwrap_err(), "component_busy");
    assert!(!peer.retiring());
    assert!(!root.join("must-not-start").exists());
    wait_stage("component operation cleared", || {
        broker.poll();
        !broker.component_busy()
    });
    assert_eq!(broker.snapshot().helper, "installed");
    drop(broker);
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn component_remove_refuses_cleanup_unconfirmed_before_admission() {
    let mut peer = flow_peer();
    let root = peer.root().to_owned();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let replies = Instant::now();
    wait_stage("initial capability replies", || {
        broker.poll();
        broker.cleanup_probe.is_none() && broker.failure_probe.is_none()
    });
    assert!(
        replies.elapsed() <= Duration::from_millis(3500),
        "initial capability replies took {:?}, limit 3.5 s",
        replies.elapsed()
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    broker.component.connect = Box::new(move |_, _, _, _| {
        observed.fetch_add(1, Ordering::Relaxed);
        Err(ComponentError::Unavailable)
    });
    broker.connections.get_mut("one").unwrap().view.state = State::CleanupUnconfirmed;
    assert_eq!(
        broker.begin_component(
            Command::RemoveHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_millis(3500)
        ),
        Err("component_cleanup_unconfirmed")
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    // Control: the same refusal path admits a removal once no VPN is left
    // unconfirmed, so the new error is the guard and not a blanket refusal.
    broker.connections.get_mut("one").unwrap().view.state = State::Off;
    assert_eq!(
        broker.begin_component(
            Command::RemoveHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_millis(3500)
        ),
        Err("component_unconfirmed")
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    drop(broker);
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn component_install_admits_cleanup_unconfirmed_so_the_new_component_can_recover_it() {
    let mut peer = flow_peer();
    let root = peer.root().to_owned();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let replies = Instant::now();
    wait_stage("initial capability replies", || {
        broker.poll();
        broker.cleanup_probe.is_none() && broker.failure_probe.is_none()
    });
    assert!(
        replies.elapsed() <= Duration::from_millis(3500),
        "initial capability replies took {:?}, limit 3.5 s",
        replies.elapsed()
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    broker.component.connect = Box::new(move |_, _, _, _| {
        observed.fetch_add(1, Ordering::Relaxed);
        Err(ComponentError::Unavailable)
    });
    broker.connections.get_mut("one").unwrap().view.state = State::CleanupUnconfirmed;
    // Install and update are both `Kind::Install`: admission is attempted
    // (the fixture's refusal surfaces as `component_unconfirmed`), not
    // refused up front as `component_busy`.
    assert_eq!(
        broker.begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_millis(3500)
        ),
        Err("component_unconfirmed")
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    drop(broker);
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn cleanup_unanswered_refuses_install_and_remove_with_component_busy() {
    let mut peer = flow_peer();
    let root = peer.root().to_owned();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let replies = Instant::now();
    wait_stage("initial capability replies", || {
        broker.poll();
        broker.cleanup_probe.is_none() && broker.failure_probe.is_none()
    });
    assert!(
        replies.elapsed() <= Duration::from_millis(3500),
        "initial capability replies took {:?}, limit 3.5 s",
        replies.elapsed()
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    broker.component.connect = Box::new(move |_, _, _, _| {
        observed.fetch_add(1, Ordering::Relaxed);
        Err(ComponentError::Unavailable)
    });
    // The helper refused a connect because cleanup has not ended and has
    // not answered the question about it yet; the card reads as off.
    broker.connections.get_mut("one").unwrap().view.state = State::Off;
    broker.cleanup_refused = true;
    broker.cleanup_probe = Some(std::collections::BTreeMap::new());
    assert!(broker.cleanup_unanswered());
    for (name, command) in [
        ("install", Command::InstallHelper {}),
        ("remove", Command::RemoveHelper {}),
    ] {
        assert_eq!(
            broker.begin_component(
                command,
                Locale::EnUs,
                Instant::now() + Duration::from_millis(3500)
            ),
            Err("component_busy"),
            "command: {name}"
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    // Control: once the question is answered the admission goes through.
    broker.cleanup_probe = None;
    assert!(!broker.cleanup_unanswered());
    assert_eq!(
        broker.begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_millis(3500)
        ),
        Err("component_unconfirmed")
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    drop(broker);
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn component_remove_rechecks_cleanup_unconfirmed_in_admitting() {
    let mut peer = flow_peer();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let root = peer.root().to_owned();
    let script = root.join("must-not-start-remove.py");
    fs::write(
        &script,
        "import pathlib,sys\npathlib.Path(sys.argv[1]).joinpath('must-not-start-remove').touch()\n",
    )
    .unwrap();
    let directory = root.clone();
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        if kind == Kind::Enroll {
            return Operation::fixture(
                kind,
                enrollment_peer(&directory, "enrolled", false),
                id,
                locale,
                expires,
            );
        }
        let mut command = Process::new("/usr/bin/python3");
        command.arg(&script).arg(&directory);
        Operation::fixture(kind, command, id, locale, expires)
    });
    let token = broker
        .begin_component(
            Command::RemoveHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
    wait_stage("remover prepared", || {
        broker.component.current.as_ref().unwrap().client.prepared()
    });
    broker.connections.get_mut("one").unwrap().view.state = State::CleanupUnconfirmed;
    broker.poll_component();
    let (actual, result) = broker
        .take_component_result()
        .expect("an already-prepared removal must reject cleanup unconfirmed on this poll");
    assert_eq!(actual, token);
    assert_eq!(result.unwrap_err(), "component_cleanup_unconfirmed");
    assert!(!peer.retiring());
    assert!(!root.join("must-not-start-remove").exists());
    wait_stage("component operation cleared", || {
        broker.poll();
        !broker.component_busy()
    });
    drop(broker);
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn component_install_rechecks_cleanup_unanswered_in_admitting() {
    let mut peer = flow_peer();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let root = peer.root().to_owned();
    let script = root.join("must-not-start-install.py");
    fs::write(
        &script,
        "import pathlib,sys\npathlib.Path(sys.argv[1]).joinpath('must-not-start-install').touch()\n",
    )
    .unwrap();
    let directory = root.clone();
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        if kind == Kind::Enroll {
            return Operation::fixture(
                kind,
                enrollment_peer(&directory, "enrolled", false),
                id,
                locale,
                expires,
            );
        }
        let mut command = Process::new("/usr/bin/python3");
        command.arg(&script).arg(&directory);
        Operation::fixture(kind, command, id, locale, expires)
    });
    let token = broker
        .begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
    wait_stage("installer prepared", || {
        broker.component.current.as_ref().unwrap().client.prepared()
    });
    broker.cleanup_refused = true;
    broker.cleanup_probe = Some(std::collections::BTreeMap::new());
    assert!(broker.cleanup_unanswered());
    broker.poll_component();
    let (actual, result) = broker.take_component_result().expect(
        "an already-prepared install must reject an unanswered cleanup question on this poll",
    );
    assert_eq!(actual, token);
    assert_eq!(result.unwrap_err(), "component_busy");
    assert!(!peer.retiring());
    assert!(!root.join("must-not-start-install").exists());
    wait_stage("component operation cleared", || {
        broker.poll();
        !broker.component_busy()
    });
    drop(broker);
    wait_stage("runtime worker cleanup", || peer.cleaned());
    drop(peer);
    assert!(!root.exists(), "fixture peer did not finish and clean up");
}

#[test]
fn installation_waits_for_runtime_cleanup_then_for_its_child_and_a_fresh_authenticated_snapshot() {
    let mut old = flow_peer();
    let mut new = flow_peer();
    let removes = Arc::new(AtomicUsize::new(0));
    let mut broker = Broker::new(Some(old.take()), Secrets(removes.clone()));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let attempts = calls.clone();
    let mut next = Some(new.take());
    broker.retry = Some(retry::Retry::fixture(move || {
        attempts.fetch_add(1, Ordering::Relaxed);
        next.take().ok_or(Error::Unavailable)
    }));
    let root = old.root().to_owned();
    let script = root.join("install.py");
    fs::write(&script,"import pathlib,sys,time\np=pathlib.Path(sys.argv[1])\nassert (p/'peer.cleaned').exists()\n(p/'component_started').touch()\ndeadline=time.monotonic()+5\nwhile not (p/'component_release').exists() and time.monotonic()<deadline:time.sleep(0.005)\nassert (p/'component_release').exists()\n(p/'component_finished').touch()\n").unwrap();
    let directory = root.clone();
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        if kind == Kind::Enroll {
            return Operation::fixture(
                kind,
                enrollment_peer(&directory, "enrolled", false),
                id,
                locale,
                expires,
            );
        }
        let mut command = Process::new("/usr/bin/python3");
        command.arg(&script).arg(&directory);
        Operation::fixture(kind, command, id, locale, expires)
    });
    let token = broker
        .begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            // Guard for cleanup + preparation + child spawn: 3 s pause < 15 s.
            Instant::now() + Duration::from_secs(15),
        )
        .expect("install must start through the asynchronous component flow");
    wait_stage("installer child started", || {
        broker.poll();
        root.join("component_started").exists()
    });
    assert!(old.cleaned());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert!(broker.take_component_result().is_none());
    let snapshot = broker
        .dispatch(
            Command::GetSnapshot {},
            Instant::now() + Duration::from_millis(3500),
        )
        .unwrap();
    assert_eq!(snapshot.helper, "missing");
    assert_eq!(
        serde_json::to_value(&snapshot).unwrap()["componentOperation"],
        "installing"
    );
    assert!(
        broker
            .begin_component(
                Command::RemoveHelper {},
                Locale::PtBr,
                Instant::now() + Duration::from_secs(2)
            )
            .is_err()
    );
    fs::write(root.join("component_release"), b"").unwrap();
    let mut result = None;
    wait_stage("installer completion after release", || {
        broker.poll();
        result = broker.take_component_result();
        result.is_some()
    });
    let (got, done) = result.unwrap();
    assert_eq!(got, token);
    assert_eq!(done.unwrap().helper, "installed");
    assert!(root.join("component_finished").exists());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(removes.load(Ordering::Relaxed), 0);
}

#[test]
fn installation_requires_a_fresh_installed_snapshot_even_if_old_session_was_installed() {
    struct Release(std::path::PathBuf);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = fs::write(&self.0, b"");
        }
    }

    let mut old = flow_peer();
    let mut new = flow_peer();
    let mut broker = Broker::new(Some(old.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let old_epoch = broker.epoch;
    assert!(broker.ready);
    let mut next = Some(new.take());
    broker.retry = Some(retry::Retry::fixture(move || {
        next.take().ok_or(Error::Unavailable)
    }));
    let root = old.root().to_owned();
    let script = root.join("fresh-snapshot-install.py");
    fs::write(&script, "import pathlib,sys,time\np=pathlib.Path(sys.argv[1])\n(p/'started').touch()\ndeadline=time.monotonic()+10\nwhile not (p/'release').exists() and time.monotonic()<deadline: time.sleep(0.005)\nassert (p/'release').exists()\n").unwrap();
    let release = Release(root.join("release"));
    let directory = root.clone();
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        if kind == Kind::Enroll {
            return Operation::fixture(
                kind,
                enrollment_peer(&directory, "enrolled", false),
                id,
                locale,
                expires,
            );
        }
        let mut command = Process::new("/usr/bin/python3");
        command.arg(&script).arg(&directory);
        Operation::fixture(kind, command, id, locale, expires)
    });
    let token = broker
        .begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(8),
        )
        .unwrap();
    wait_stage("fresh installer started", || {
        broker.poll();
        root.join("started").exists()
    });
    assert!(old.cleaned());
    assert_eq!(broker.epoch, old_epoch);
    fs::write(&release.0, b"").unwrap();
    wait_stage("installer verifying fresh snapshot", || {
        broker.poll_component();
        assert!(
            broker.take_component_result().is_none(),
            "old installed snapshot must not confirm installation"
        );
        broker
            .component
            .current
            .as_ref()
            .is_some_and(|op| op.phase == Phase::Verifying)
    });
    assert_eq!(broker.epoch, old_epoch);
    assert_eq!(broker.component.current.as_ref().unwrap().epoch, old_epoch);
    // Inject the retained snapshot after the installer has finished. No new runtime has been admitted at this point.
    broker.helper = "installed";
    broker.ready = true;
    broker.poll_component();
    assert!(
        broker.take_component_result().is_none(),
        "old installed snapshot must not confirm the access"
    );
    let mut completion = None;
    wait_stage("fresh installer completion", || {
        broker.poll();
        completion = broker.take_component_result();
        completion.is_some()
    });
    let (actual, result) = completion.unwrap();
    assert_eq!(actual, token);
    assert_eq!(result.unwrap().helper, "installed");
    assert!(broker.ready);
    assert!(broker.epoch > old_epoch);
}

#[test]
fn previous_session_finishing_installer_error_round_trips_and_maps_distinctly() {
    let reply = crate::install::protocol::Reply::Failed {
        id: Some("fixture".into()),
        error: crate::install::Error::PreviousSessionFinishing,
    };
    let wire = serde_json::to_vec(&reply).unwrap();
    let decoded: crate::install::protocol::Reply = serde_json::from_slice(&wire).unwrap();
    assert!(matches!(
        decoded,
        crate::install::protocol::Reply::Failed {
            error: crate::install::Error::PreviousSessionFinishing,
            ..
        }
    ));
    assert_eq!(
        map_error(ComponentError::Rejected(
            crate::install::Error::PreviousSessionFinishing
        )),
        "previous_session_finishing"
    );
    assert_eq!(
        map_error(ComponentError::Rejected(crate::install::Error::Busy)),
        "component_busy"
    );
}

#[test]
fn enrollment_probe_refusal_requires_authorization_while_other_failures_do_not() {
    let secrets = || Secrets(Arc::new(AtomicUsize::new(0)));
    let retry = retry::Retry::fixture(|| Err(Error::Unavailable));
    let mut unavailable = Broker::reconnecting(retry, secrets());
    assert_eq!(unavailable.snapshot().enrollment, None);

    let mut denied = Some(crate::helper::client::tests::denied_runtime_probe());
    let retry = retry::Retry::fixture(move || denied.take().ok_or(Error::Unavailable));
    let mut broker = Broker::reconnecting(retry, secrets());
    wait_stage("probe is retired", || {
        broker.poll();
        broker.dead
    });
    let view = serde_json::to_value(broker.snapshot()).unwrap();
    assert_eq!(view["enrollment"], "required");
    assert_eq!(view["helper"], "missing");
    assert!(!broker.ready);
    assert_eq!(
        broker
            .dispatch(
                Command::Connect { id: "one".into() },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap_err(),
        "backend_unavailable"
    );
    assert_eq!(
        broker
            .begin_admin(
                Command::RemoveProfile { id: "one".into() },
                Locale::EnUs,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap_err(),
        "backend_unavailable"
    );
    assert!(
        broker
            .dispatch(
                Command::SetPreferences {
                    preferences: broker.preferences,
                },
                Instant::now() + Duration::from_secs(2),
            )
            .is_ok()
    );
}

#[test]
fn enrollment_refusal_keeps_required_then_retry_waits_for_fresh_runtime() {
    let mut next = flow_peer();
    let root = next.root().to_owned();
    let mut clients = [
        crate::helper::client::tests::denied_runtime_probe(),
        next.take(),
    ]
    .into_iter();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let retry = retry::Retry::fixture(move || {
        count.fetch_add(1, Ordering::Relaxed);
        clients.next().ok_or(Error::Unavailable)
    });
    let mut broker = Broker::reconnecting(retry, Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("cold authorization probe refused", || {
        broker.snapshot().enrollment == Some(Enrollment::Required)
    });
    // Release the held refusal child even when an assertion below panics:
    // it exits on the marker and is reaped instead of outliving the test.
    struct ReleaseRefusal(std::path::PathBuf);
    impl Drop for ReleaseRefusal {
        fn drop(&mut self) {
            let _ = fs::write(self.0.join("refusal-release"), b"");
        }
    }
    let _release_on_drop = ReleaseRefusal(root.clone());
    let peer_root = root.clone();
    let mut enroll_calls = 0usize;
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        assert_eq!(kind, Kind::Enroll);
        enroll_calls += 1;
        if enroll_calls == 1 {
            // Refusal peer that stays alive after replying: it closes the
            // channel (EOF lets the exchange publish its error) and then
            // waits for the release marker before exiting.
            let mut command = Process::new("/usr/bin/python3");
            command
                .args([
                    "-c",
                    r#"import json,pathlib,socket,sys,time
root=pathlib.Path(sys.argv[1])
channel=socket.socket(fileno=0)
def send(reply):
    channel.sendall((json.dumps(reply)+'\n').encode())
send(dict(type='ready',format=1,version=sys.argv[2]))
request=json.loads(channel.makefile('rb').read())
assert set(request)=={'id'}
send(dict(type='failed',id=request['id'],error='identity_mismatch'))
try:
    channel.shutdown(socket.SHUT_WR)
except OSError:
    pass
channel.close()
deadline=time.monotonic()+60
while not (root/'refusal-release').exists() and time.monotonic()<deadline:
    time.sleep(0.005)
"#,
                ])
                .arg(&peer_root)
                .arg(crate::identifiers::COMPONENT_VERSION);
            return Operation::fixture(kind, command, id, locale, expires);
        }
        assert_eq!(enroll_calls, 2, "at most two explicit attempts");
        Operation::fixture(
            kind,
            enrollment_peer(&peer_root, "already_enrolled", false),
            id,
            locale,
            expires,
        )
    });
    let start = |broker: &mut Broker<Secrets>| {
        broker
            .begin_component(
                Command::EnrollHelper {},
                Locale::PtBr,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
    };
    let first = start(&mut broker);
    assert_eq!(broker.snapshot().enrollment, Some(Enrollment::Pending));
    let completion = |broker: &mut Broker<Secrets>| {
        let mut result = None;
        wait_stage("native authorization reply", || {
            broker.poll();
            result = broker.take_component_result();
            result.is_some()
        });
        result.unwrap()
    };
    let (token, error) = completion(&mut broker);
    assert_eq!(token, first);
    assert_eq!(error.unwrap_err(), "enroll_unconfirmed");
    // The refusal is reported while the enroll child is still alive: the
    // worker publishes the exchange error at EOF, before reaping the child
    // (`install/client/worker.rs:74`), and `poll_component` keeps a
    // reported operation current — `settling`, still busy — until the
    // client finishes (`component.rs:224`). The held fixture makes that
    // window deterministic, where the unheld peer left it to scheduling:
    // a retry in the window is rightly refused, and the broker clears
    // only once the child exits and is reaped.
    assert!(
        broker.component_busy(),
        "reported refusal must retain exclusion while the child lives"
    );
    assert_eq!(
        serde_json::to_value(broker.snapshot()).unwrap()["componentOperation"],
        "settling"
    );
    assert_eq!(
        broker.begin_component(
            Command::EnrollHelper {},
            Locale::PtBr,
            Instant::now() + Duration::from_secs(5)
        ),
        Err("component_busy")
    );
    fs::write(root.join("refusal-release"), b"").unwrap();
    wait_stage("refused enrollment operation cleared", || {
        broker.poll();
        !broker.component_busy()
    });
    assert_eq!(broker.snapshot().enrollment, Some(Enrollment::Required));
    assert_ne!(broker.snapshot().helper, "installed");
    assert_eq!(attempts.load(Ordering::Relaxed), 1);

    let second = start(&mut broker);
    let (token, result) = completion(&mut broker);
    assert_eq!(token, second);
    let snapshot = result.unwrap();
    assert_eq!(snapshot.helper, "installed");
    assert_eq!(snapshot.enrollment, None);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
}

#[test]
fn updating_cancel_shows_updating_then_clears_busy_and_allows_a_retry() {
    let mut peer = flow_peer();
    let mut broker = Broker::new(Some(peer.take()), Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("initial installed snapshot", || {
        broker.snapshot().helper == "installed"
    });
    let root = peer.root().to_owned();
    let package = root.join("component.pkg");
    fs::write(&package, b"fixture-package").unwrap();
    let script = root.join("update.py");
    fs::write(
        &script,
        "import pathlib,sys,time\np=pathlib.Path(sys.argv[1])\n(p/'calls').write_text('1')\nsys.stdin.buffer.read()\n(p/'started').touch()\ndeadline=time.monotonic()+30\nwhile not (p/'release').exists() and time.monotonic()<deadline:time.sleep(0.005)\nraise SystemExit(1)\n",
    )
    .unwrap();
    let directory = root.clone();
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        let mut command = Process::new("/usr/bin/python3");
        command.arg(&script).arg(&directory);
        let file = fs::File::open(&package).unwrap();
        Operation::fixture_update(kind, command, file, id, locale, expires)
    });
    let token = broker
        .begin_component(
            Command::InstallHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
    wait_stage("updating child started", || {
        broker.poll();
        root.join("started").exists()
    });
    assert_eq!(
        serde_json::to_value(broker.snapshot()).unwrap()["componentOperation"],
        "updating"
    );
    assert!(broker.component_busy());
    fs::write(root.join("release"), b"").unwrap();
    let mut result = None;
    wait_stage("cancelled update completes", || {
        broker.poll();
        result = broker.take_component_result();
        result.is_some()
    });
    let (got, outcome) = result.unwrap();
    assert_eq!(got, token);
    assert_eq!(outcome.unwrap_err(), "component_canceled");
    wait_stage("cancelled update clears busy", || {
        broker.poll();
        !broker.component_busy()
    });
    assert!(
        serde_json::to_value(broker.snapshot())
            .unwrap()
            .get("componentOperation")
            .is_none()
    );
    // The button is ready: a new request is admitted.
    assert!(
        broker
            .begin_component(
                Command::InstallHelper {},
                Locale::EnUs,
                Instant::now() + Duration::from_secs(30),
            )
            .is_ok()
    );
    broker.component.close();
    drop(broker);
    drop(peer);
}

#[test]
fn enrolled_reply_is_unconfirmed_if_the_runtime_probe_still_refuses_access() {
    let peer = flow_peer();
    let root = peer.root().to_owned();
    let mut clients = [
        crate::helper::client::tests::denied_runtime_probe(),
        crate::helper::client::tests::denied_runtime_probe(),
    ]
    .into_iter();
    let retry = retry::Retry::fixture(move || clients.next().ok_or(Error::Unavailable));
    let mut broker = Broker::reconnecting(retry, Secrets(Arc::new(AtomicUsize::new(0))));
    wait_stage("first refusal", || {
        broker.snapshot().enrollment == Some(Enrollment::Required)
    });
    broker.component.connect = Box::new(move |kind, id, locale, expires| {
        Operation::fixture(
            kind,
            enrollment_peer(&root, "enrolled", false),
            id,
            locale,
            expires,
        )
    });
    let expected_id = broker
        .begin_component(
            Command::EnrollHelper {},
            Locale::EnUs,
            Instant::now() + Duration::from_secs(20),
        )
        .unwrap();
    let mut result = None;
    wait_stage("denied probe must return promptly after enrollment", || {
        broker.poll();
        result = broker.take_component_result();
        result.is_some()
    });
    let (actual_id, result) = result.unwrap();
    assert_eq!(actual_id, expected_id);
    assert_eq!(result.unwrap_err(), "enroll_unconfirmed");
    let snapshot = broker.snapshot();
    assert_ne!(snapshot.helper, "installed");
    assert_eq!(snapshot.enrollment, Some(Enrollment::Required));
}
