use super::*;
use std::{
    path::PathBuf,
    sync::atomic::AtomicU64,
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn denied_runtime_probe() -> Client {
    let mut probe = Command::new("/bin/sh");
    probe.args(["-c", "exit 1"]);
    Client::startup_with_probe(
        probe,
        Command::new("/fixture/denied-runtime-must-not-start"),
        Duration::from_secs(2),
    )
    .unwrap()
}

#[test]
fn enrollment_probe_uses_fixed_args_and_gates_runtime_on_exit_status() {
    struct Marker(PathBuf);
    impl Drop for Marker {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let command = runtime_probe_command();
    assert_eq!(command.get_program(), "/usr/bin/sudo");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        ["-n", "-l", "--", paths::HELPER, "runtime"]
    );
    let output = std::env::current_dir().unwrap().join("output/fixtures");
    std::fs::create_dir_all(&output).unwrap();
    let marker = Marker(output.join(format!(
        "helper-probe-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    let runtime = || {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", r#"printf started > "$1"; exec /bin/cat"#, "fixture"])
            .arg(&marker.0);
        command
    };
    let shell = |source: &str| {
        let mut probe = Command::new("/bin/sh");
        probe
            .args(["-c", source])
            .env("VPNT_MUST_NOT_REACH_PROBE", "fictional");
        probe
    };
    let mut hanging = Command::new("/bin/sleep");
    hanging.arg("30");
    for (probe, budget, expected) in [
        (
            shell("printf 'authorized'; exit 2"),
            Duration::from_secs(2),
            Error::EnrollmentRequired,
        ),
        (
            shell("kill -TERM $$"),
            Duration::from_secs(2),
            Error::Unavailable,
        ),
        (
            Command::new("/fixture/probe-not-present"),
            Duration::from_secs(2),
            Error::Unavailable,
        ),
        (hanging, Duration::from_millis(50), Error::Unavailable),
    ] {
        let mut client = Client::startup_with_probe(probe, runtime(), budget).unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            if let Err(error) = client.poll() {
                assert_eq!(error, expected);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "probe did not report {expected:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        while !client.finished() {
            assert!(Instant::now() < deadline, "probe child did not reap");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!marker.0.exists(), "runtime launched after {expected:?}");
    }

    let mut client = Client::startup_with_probe(
        shell(
            r#"test -z "${VPNT_MUST_NOT_REACH_PROBE+x}" || exit 4
                 if read -r line; then exit 5; fi
                 printf 'denied' >&2; exit 0"#,
        ),
        runtime(),
        Duration::from_secs(2),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while !marker.0.exists() {
        client.poll().unwrap();
        assert!(
            Instant::now() < deadline,
            "authorized runtime did not launch"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    client.close();
    while !client.finished() {
        assert!(Instant::now() < deadline, "runtime child did not reap");
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(crate) struct Peer {
    client: Option<Client>,
    state: Arc<State>,
    root: PathBuf,
    pub marker: PathBuf,
}
impl Peer {
    pub fn new(mode: &str) -> Self {
        let root = std::env::current_dir()
            .unwrap()
            .join("output/fixtures")
            .join(format!(
                "helper-client-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(root.parent().unwrap()).unwrap();
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let marker = root.join("peer");
        let mut command = Command::new("/usr/bin/python3");
        command
            .arg("-c")
            // The real server handles a closed writer by stopping its reader
            // and joining cleanup. Mirror that behavior when the fake peer's
            // response races an intentional channel close.
            .arg(
                r#"import pathlib, runpy, sys, time
script, mode, marker, version = sys.argv[1:]
if mode == 'forced-broken-pipe':
    import socket
    def fail_send(*args, **kwargs):
        raise BrokenPipeError('fixture closed writer')
    socket.socket.sendall = fail_send
sys.argv = [script, mode, marker, version]
try:
    runpy.run_path(script, run_name='__main__')
except (BrokenPipeError, ConnectionResetError):
    pathlib.Path(marker + '.retiring').touch()
    if mode in ('malformed', 'retiring'):
        until = time.monotonic() + 5
        while not pathlib.Path(marker + '.allow_cleanup').exists() and time.monotonic() < until:
            time.sleep(0.005)
    time.sleep(0.15)
    pathlib.Path(marker + '.cleaned').touch()
"#,
            )
            .arg(
                std::env::current_dir()
                    .unwrap()
                    .join("tests/fixtures/helper-client/peer.py"),
            )
            .arg(mode)
            .arg(&marker)
            // The worker scrubs the child environment, so the fixture learns
            // the current version from a harness-controlled argument.
            .arg(crate::identifiers::COMPONENT_VERSION)
            .env("VPNT_MUST_NOT_REACH_HELPER", "fictional");
        let client = Client::fixture(command).unwrap();
        let state = client.state.clone();
        Self {
            client: Some(client),
            state,
            root,
            marker,
        }
    }
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }
    pub fn take(&mut self) -> Client {
        self.client.take().unwrap()
    }
    pub fn advance(&self) {
        std::fs::write(self.marker.with_extension("advance"), b"").unwrap();
    }
    pub fn retiring(&self) -> bool {
        self.marker.with_extension("retiring").exists()
    }
    pub fn cleaned(&self) -> bool {
        self.marker.with_extension("cleaned").exists()
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        // Release the fixture barrier even when a negative oracle panics.
        let _ = std::fs::write(self.marker.with_extension("allow_cleanup"), b"");
        if let Some(c) = &mut self.client {
            c.close();
        }
        let until = Instant::now() + Duration::from_secs(3);
        while !self.state.finished.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        if self.state.finished.load(Ordering::Acquire) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}
fn wait(mut test: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(4);
    while !test() {
        assert!(Instant::now() < until, "helper client condition timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}
#[test]
fn a_private_child_receives_the_request_and_shutdown_waits_for_its_cleanup_without_killing_it() {
    let mut peer = Peer::new("flow");
    let mut client = peer.take();
    client
        .send(Request {
            id: "first".into(),
            command: super::super::protocol::Command::Snapshot {},
        })
        .unwrap();
    let mut got = false;
    wait(|| {
        got |= client
            .poll()
            .unwrap()
            .iter()
            .any(|m| matches!(m,Message::Snapshot {id,..} if id=="first"));
        got
    });
    client.close();
    wait(|| peer.retiring());
    assert!(!client.finished(), "EOF is not a cleanup exit receipt");
    wait(|| client.finished());
    assert!(peer.cleaned());
}
#[test]
fn fixture_peer_still_cleans_up_when_its_response_hits_a_closed_writer() {
    let mut peer = Peer::new("forced-broken-pipe");
    let mut client = peer.take();
    client
        .send(Request {
            id: "snapshot-cleanup-v1".into(),
            command: super::super::protocol::Command::Snapshot {},
        })
        .unwrap();
    wait(|| peer.cleaned());
    assert!(peer.retiring());
    client.close();
    wait(|| client.finished());
}
#[test]
fn malformed_and_incompatible_replies_fail_the_channel_instead_of_becoming_snapshots() {
    for (mode, expected) in [
        ("protocol", Error::Incompatible),
        ("old", Error::Incompatible),
        ("malformed", Error::Unavailable),
    ] {
        let mut peer = Peer::new(mode);
        let mut client = peer.take();
        client
            .send(Request {
                id: "first".into(),
                command: super::super::protocol::Command::Snapshot {},
            })
            .unwrap();
        wait(|| matches!(client.poll(),Err(e) if e==expected));
        if mode == "malformed" {
            wait(|| peer.retiring());
            assert!(
                !client.finished(),
                "protocol failure must reach the app while cleanup remains pending"
            );
            std::fs::write(peer.marker.with_extension("allow_cleanup"), b"").unwrap();
        }
        assert!(
            client
                .send(Request {
                    id: "later".into(),
                    command: super::super::protocol::Command::Snapshot {}
                })
                .is_err()
        );
        wait(|| client.finished());
        assert!(peer.cleaned());
    }
}

#[test]
fn a_genuine_protocol_two_helper_is_incompatible_and_receives_no_connect_command() {
    // `old2` sends a real v2 snapshot: its connections have no `failures`
    // field, so the frame fails the current typed shape before the version is
    // read. The helper client must still classify it as incompatible.
    let mut peer = Peer::new("old2");
    let mut client = peer.take();
    client
        .send(Request {
            id: "first".into(),
            command: super::super::protocol::Command::Snapshot {},
        })
        .unwrap();
    // Take the first terminal channel result and compare it, so a wrong
    // classification fails on the value instead of a waiter deadline.
    let deadline = Instant::now() + Duration::from_secs(4);
    let error = loop {
        match client.poll() {
            Ok(_) => {}
            Err(error) => break error,
        }
        assert!(
            Instant::now() < deadline,
            "helper client produced no terminal error"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(error, Error::Incompatible);
    // The channel is terminally failed: a credential-bearing request cannot be
    // written after the skew is detected.
    assert!(
        client
            .send(Request {
                id: "connect".into(),
                command: super::super::protocol::Command::Connect {
                    id: "one".into(),
                    generation: 1,
                    interval: crate::preferences::ProbeInterval::TEN,
                    credentials: crate::secrets::Credentials {
                        password: "fictional-client-secret".into(),
                        psk: "".into(),
                    },
                },
            })
            .is_err()
    );
    wait(|| client.finished());
    assert!(peer.cleaned());
    let commands =
        std::fs::read_to_string(peer.marker.with_extension("commands")).unwrap_or_default();
    assert!(
        !commands.lines().any(|command| command == "connect"),
        "an incompatible helper must never receive a connect command"
    );
}
