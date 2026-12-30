//! A real openvpn client and server in two network namespaces joined by
//! two veth pairs, so the client can reach the server from two different
//! source addresses and switch between them with `ip route replace`.
//! Everything happens inside `unshare -r -n`; the host network is never
//! touched. The client is driven over its management socket, which is
//! what lets the test swap the route on the first signature request and
//! send `signal SIGUSR1` through the same channel the app uses.
//!
//! Runs only when both `VPNT_TEST_NETNS=1` and `VPNT_TEST_OPENVPN` are
//! set; without either, every test returns early and proves nothing.
//! The deadlines are short (`hand-window 20`, `tls-timeout 2`) so each
//! scenario finishes well under a minute. The tests measure, they do not
//! presume the hypothesis: a fast recovery is printed as such.

#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "ovpn_session/fixture.rs"]
mod fixture;

use fixture::{Fixture, KeyFileSigner};
use std::{
    fs,
    io::{BufReader, Write},
    net::Ipv4Addr,
    os::unix::fs::DirBuilderExt,
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    process::{Child, Command, ExitStatus},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use vpnt::connection::ovpn::{
    management::{self, Event, Phase, Reason},
    session::{
        ConfigSource, Launch, Progress, RestartPolicy, Session, Signatures, Signer, StallRestart,
    },
    signing::Padding,
};

const CHILD: &str = "VPNT_RECONNECT_CHILD";
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 1);
const CLIENT_A: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 1);
const CLIENT_B: Ipv4Addr = Ipv4Addr::new(10, 11, 0, 1);

fn ip(args: &[&str]) -> std::process::Output {
    let output = Command::new("/usr/bin/ip")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn ns_ip(holder_pid: u32, args: &[&str]) -> std::process::Output {
    let output = Command::new("/usr/bin/nsenter")
        .args(["-t", &holder_pid.to_string(), "-n", "/usr/bin/ip"])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "nsenter ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Two net namespaces joined by two veth pairs. The server namespace
/// holds `SERVER` on both server ends, so ARP answers on either pair;
/// the client namespace starts routed through egress A and can be
/// switched to egress B with one route replace.
struct Topology {
    holder: Child,
}

impl Topology {
    fn new() -> Self {
        ip(&["link", "set", "lo", "up"]);
        let holder = Command::new("/usr/bin/unshare")
            .args(["-n", "sleep", "120"])
            .spawn()
            .unwrap();
        let pid = holder.id();
        ns_ip(pid, &["link", "set", "lo", "up"]);
        ip(&[
            "link", "add", "ethA", "type", "veth", "peer", "name", "srvA",
        ]);
        ip(&[
            "link", "add", "ethB", "type", "veth", "peer", "name", "srvB",
        ]);
        ip(&["link", "set", "srvA", "netns", &pid.to_string()]);
        ip(&["link", "set", "srvB", "netns", &pid.to_string()]);
        ip(&["link", "set", "ethA", "up"]);
        ip(&["link", "set", "ethB", "up"]);
        ip(&["addr", "add", &format!("{CLIENT_A}/24"), "dev", "ethA"]);
        ip(&["addr", "add", &format!("{CLIENT_B}/24"), "dev", "ethB"]);
        ip(&[
            "route",
            "add",
            "10.30.0.0/24",
            "dev",
            "ethA",
            "src",
            &CLIENT_A.to_string(),
        ]);
        ns_ip(pid, &["link", "set", "srvA", "up"]);
        ns_ip(pid, &["link", "set", "srvB", "up"]);
        ns_ip(
            pid,
            &["addr", "add", &format!("{SERVER}/24"), "dev", "srvA"],
        );
        ns_ip(
            pid,
            &["addr", "add", &format!("{SERVER}/24"), "dev", "srvB"],
        );
        ns_ip(pid, &["addr", "add", "10.10.0.2/24", "dev", "srvA"]);
        ns_ip(pid, &["addr", "add", "10.11.0.2/24", "dev", "srvB"]);
        Self { holder }
    }

    fn holder_pid(&self) -> u32 {
        self.holder.id()
    }

    fn swap_to_b(&self) {
        ip(&[
            "route",
            "replace",
            "10.30.0.0/24",
            "dev",
            "ethB",
            "src",
            &CLIENT_B.to_string(),
        ]);
    }

    fn swap_to_a(&self) {
        ip(&[
            "route",
            "replace",
            "10.30.0.0/24",
            "dev",
            "ethA",
            "src",
            &CLIENT_A.to_string(),
        ]);
    }

    /// The server's answers to the current client address are dropped on
    /// its side, so the client keeps its route and only loses packets.
    fn cut_replies(&self) {
        let client = format!("{CLIENT_B}/32");
        ns_ip(self.holder_pid(), &["route", "add", "blackhole", &client]);
    }

    fn restore_replies(&self) {
        let client = format!("{CLIENT_B}/32");
        ns_ip(self.holder_pid(), &["route", "del", "blackhole", &client]);
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        let _ = self.holder.kill();
        let _ = self.holder.wait();
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
enum What {
    State(Phase, Option<Reason>),
    Sign,
    Hold,
    Up,
    Down,
    Fatal,
    Signal,
}

#[derive(Clone, Debug)]
struct Recorded {
    at: Duration,
    what: What,
}

struct Client {
    child: Option<Child>,
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    signer: KeyFileSigner,
    started: Instant,
    sign_delay_first: Duration,
    signs: usize,
}

impl Client {
    fn start(
        fixture: &Fixture,
        config: &PathBuf,
        socket: &PathBuf,
        sign_delay_first: Duration,
    ) -> Self {
        let listener = UnixListener::bind(socket).unwrap();
        let mut command = Command::new(&fixture.openvpn);
        command
            .arg("--config")
            .arg(config)
            .arg("--management")
            .arg(socket)
            .args(["unix", "--management-client", "--management-hold"])
            .args(["--management-up-down", "--management-external-cert", "vpnt"])
            .args(["--management-external-key", "pkcs1", "pss"])
            .args([
                "--route-noexec",
                "--ifconfig-noexec",
                "--remote-cert-tls",
                "server",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = command.spawn().unwrap();
        let started = Instant::now();
        let (mut stream, _) = listener.accept().unwrap();
        let _ = fs::remove_file(socket);
        let reader_stream = stream.try_clone().unwrap();
        reader_stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let _ = stream.write_all(management::VERSION.as_bytes());
        let _ = stream.write_all(management::STATE_ON.as_bytes());
        Self {
            child: Some(child),
            stream,
            reader: BufReader::new(reader_stream),
            signer: fixture.signer(),
            started,
            sign_delay_first,
            signs: 0,
        }
    }

    fn send(&mut self, text: &str) {
        let _ = self.stream.write_all(text.as_bytes());
    }

    /// Drives the management channel until `stop` accepts a record or
    /// `deadline` elapses. `on_first_sign` runs before the first
    /// signature is answered (the route swap); with
    /// `signal_after_first_sign`, a `signal SIGUSR1` is sent that long
    /// after the first sign was seen.
    fn drive_until(
        &mut self,
        deadline: Duration,
        stop: &mut dyn FnMut(&Recorded) -> bool,
        on_first_sign: &mut dyn FnMut(&mut Self),
        signal_after_first_sign: Option<Duration>,
    ) -> Vec<Recorded> {
        let ends = self.started + deadline;
        let mut events = Vec::new();
        let mut first_sign_seen = false;
        let mut signal_at: Option<Instant> = None;
        let mut line = Vec::new();
        loop {
            if Instant::now() >= ends {
                break;
            }
            if let Some(at) = signal_at
                && Instant::now() >= at
                && !matches!(
                    events.last(),
                    Some(Recorded {
                        what: What::Signal,
                        ..
                    })
                )
            {
                self.send("signal SIGUSR1\n");
                events.push(Recorded {
                    at: self.started.elapsed(),
                    what: What::Signal,
                });
                signal_at = None;
            }
            match management::read_line(&mut self.reader, &mut line) {
                Ok(management::ReadLine::Line) => {}
                Ok(management::ReadLine::Timeout) => continue,
                _ => break,
            }
            let event = management::parse(&line);
            line.clear();
            let recorded = match event {
                Event::State(state) => Some(Recorded {
                    at: self.started.elapsed(),
                    what: What::State(state.phase, state.reason),
                }),
                Event::Hold => {
                    self.send(management::HOLD_RELEASE);
                    Some(Recorded {
                        at: self.started.elapsed(),
                        what: What::Hold,
                    })
                }
                Event::Up => Some(Recorded {
                    at: self.started.elapsed(),
                    what: What::Up,
                }),
                Event::Down => Some(Recorded {
                    at: self.started.elapsed(),
                    what: What::Down,
                }),
                Event::Fatal => Some(Recorded {
                    at: self.started.elapsed(),
                    what: What::Fatal,
                }),
                Event::NeedCertificate => {
                    if let Ok(der) = self.signer.certificate() {
                        self.send(&management::certificate(&der));
                    }
                    None
                }
                Event::Sign { data, algorithm } => {
                    if !first_sign_seen {
                        first_sign_seen = true;
                        on_first_sign(self);
                        if let Some(delay) = signal_after_first_sign {
                            signal_at = Some(Instant::now() + delay);
                        }
                    }
                    self.signs += 1;
                    if self.signs == 1 && !self.sign_delay_first.is_zero() {
                        thread::sleep(self.sign_delay_first);
                    }
                    match Padding::from_request(algorithm.as_deref())
                        .ok()
                        .filter(|padding| padding.accepts(&data))
                    {
                        Some(padding) => match self.signer.sign(padding, &data) {
                            Ok(signature) => self.send(&management::signature(&signature)),
                            Err(_) => self.send(management::TERMINATE),
                        },
                        None => self.send(management::TERMINATE),
                    }
                    Some(Recorded {
                        at: self.started.elapsed(),
                        what: What::Sign,
                    })
                }
                Event::UnreadableSign => {
                    self.send(management::TERMINATE);
                    None
                }
                Event::Env { .. }
                | Event::EnvEnd
                | Event::MalformedEnv
                | Event::Malformed
                | Event::Ignored => None,
            };
            if let Some(recorded) = recorded {
                let done = stop(&recorded);
                events.push(recorded);
                if done {
                    break;
                }
            }
        }
        events
    }

    fn stop(mut self) -> ExitStatus {
        self.send(management::TERMINATE);
        let Some(mut child) = self.child.take() else {
            panic!("client already reaped");
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => {
                    let _ = child.kill();
                    return child.wait().unwrap();
                }
                Err(error) => panic!("waiting for openvpn client: {error}"),
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Plan {
    Control,
    SwapOnSign,
    SwapBeforeStart,
    SlowSign,
    SwapOnSignThenSignal,
    TcpSwapOnSign,
}

fn port_for_process() -> u16 {
    27000 + ((std::process::id() % 250) as u16 * 2)
}

fn run_scenario(name: &str, plan: Plan) {
    let topology = Topology::new();
    let Some(fixture) = Fixture::new(name) else {
        panic!("{name}: VPNT_TEST_OPENVPN is required inside the namespace");
    };
    let server_port = port_for_process();
    let tcp = plan == Plan::TcpSwapOnSign;
    let (client_proto, server_proto) = if tcp {
        ("tcp-client", "tcp-server")
    } else {
        ("udp4", "udp4")
    };
    let server_log = fixture.path("server.log");
    let client_log = fixture.path("client.log");
    let extra = format!(
        "hand-window 20\ntls-timeout 2\nlog {}\n",
        client_log.display()
    );
    let config = fixture.client_config_for(SERVER, server_port, client_proto, &extra);
    let server = fixture.server_on(
        SERVER,
        server_proto,
        server_port,
        None,
        Ipv4Addr::new(10, 81, 0, 2),
        Some(&server_log),
        Some(topology.holder_pid()),
    );
    thread::sleep(Duration::from_millis(200));
    let socket = PathBuf::from(
        std::env::var_os("VPNT_RECONNECT_SOCKDIR").expect("parent sets the socket directory"),
    )
    .join("mgmt");
    let mut client = Client::start(
        &fixture,
        &config,
        &socket,
        if plan == Plan::SlowSign {
            Duration::from_secs(8)
        } else {
            Duration::ZERO
        },
    );
    if plan == Plan::SwapBeforeStart {
        // The management hold is still unreleased, so the client has
        // sent nothing: this swap precedes the first packet either way.
        topology.swap_to_b();
    }
    let mut hook = |_client: &mut Client| {
        if matches!(
            plan,
            Plan::SwapOnSign | Plan::SwapOnSignThenSignal | Plan::TcpSwapOnSign
        ) {
            topology.swap_to_b();
        }
    };
    let deadline = match plan {
        Plan::Control | Plan::SwapBeforeStart => Duration::from_secs(15),
        Plan::SlowSign => Duration::from_secs(30),
        _ => Duration::from_secs(60),
    };
    let events = client.drive_until(
        deadline,
        &mut |recorded: &Recorded| matches!(recorded.what, What::State(Phase::Connected, _)),
        &mut hook,
        if plan == Plan::SwapOnSignThenSignal {
            Some(Duration::from_secs(3))
        } else {
            None
        },
    );
    let signs = client.signs;
    let status = client.stop();
    let server_log_text = fs::read_to_string(&server_log).unwrap_or_default();
    drop(server);
    // Keep the openvpn logs outside the fixture directory, which Drop
    // removes: they are the evidence for what the server registered.
    let preserve = PathBuf::from(
        std::env::var_os("VPNT_RECONNECT_SOCKDIR").expect("parent sets the socket directory"),
    );
    let _ = fs::copy(&server_log, preserve.join("server.log"));
    let _ = fs::copy(&client_log, preserve.join("client.log"));
    let connected = events
        .iter()
        .find(|event| matches!(event.what, What::State(Phase::Connected, _)));
    let first_sign = events.iter().find(|event| matches!(event.what, What::Sign));
    let signal = events
        .iter()
        .find(|event| matches!(event.what, What::Signal));
    println!(
        "MEASURE {name} proto={client_proto} signs={signs} connected={:?} first_sign={:?} signal={:?} events={events:?}",
        connected.map(|event| event.at),
        first_sign.map(|event| event.at),
        signal.map(|event| event.at),
    );
    if let (Some(sign), Some(connected)) = (first_sign, connected) {
        println!(
            "MEASURE {name} sign_to_connected={:?}",
            connected.at.saturating_sub(sign.at)
        );
    }
    if let (Some(signal), Some(connected)) = (signal, connected) {
        println!(
            "MEASURE {name} signal_to_connected={:?}",
            connected.at.saturating_sub(signal.at)
        );
    }
    let connected_at = connected.map(|event| event.at).unwrap_or_else(|| {
        panic!("{name}: never connected within {deadline:?}; events: {events:?}")
    });
    assert!(status.success(), "{name}: openvpn exited with {status}");
    // The measured behavior, with slack for a busy machine: a swap
    // after the first server packet stalls until the hand-window and
    // the restart signs again; the signal skips the wait; a swap before
    // any packet, and an 8 s signature, cost no stall at all.
    match plan {
        Plan::Control | Plan::SwapBeforeStart => assert!(
            connected_at < Duration::from_secs(5),
            "{name}: connected at {connected_at:?}, expected no stall"
        ),
        Plan::SwapOnSign | Plan::TcpSwapOnSign => {
            assert!(
                connected_at >= Duration::from_secs(15),
                "{name}: connected at {connected_at:?}, expected the hand-window stall"
            );
            assert_eq!(signs, 2, "{name}: the restart must sign again");
        }
        Plan::SwapOnSignThenSignal => {
            assert!(
                connected_at < Duration::from_secs(10),
                "{name}: connected at {connected_at:?} after the signal"
            );
            assert_eq!(signs, 2, "{name}: the restart must sign again");
        }
        Plan::SlowSign => assert!(
            connected_at >= Duration::from_secs(8) && connected_at < Duration::from_secs(20),
            "{name}: connected at {connected_at:?}, the 8 s signature must be absorbed"
        ),
    }
    assert!(!server_log_text.is_empty(), "{name}: server log is empty");
}

#[derive(Clone, Copy, PartialEq)]
enum ProductionPlan {
    /// Swap the egress back mid-negotiation on the reconnect: the stall
    /// restart must recover the negotiation well inside `hand-window 60`.
    Swap,
    /// Delay the second signature 25 s: the clock must not run while the
    /// approval is pending, and the negotiation must finish as signed.
    SlowSign,
    /// Lose every packet from the server for 22 s after the second
    /// signature, on the same route: openvpn recovers by itself, and a
    /// restart would only cost one more approval.
    Loss,
}

/// Counts signatures and delays one of them, so the test thread can swap
/// the egress while the driver is inside the signer, the way a phone
/// approval holds a real negotiation.
#[derive(Clone)]
struct CountingSigner {
    inner: KeyFileSigner,
    delay_on: usize,
    delay: Duration,
    signs: Arc<Mutex<usize>>,
}

impl Signer for CountingSigner {
    fn certificate(&mut self) -> Result<Vec<u8>, vpnt::connection::ovpn::session::SignError> {
        self.inner.certificate()
    }

    fn sign(
        &mut self,
        padding: Padding,
        data: &[u8],
    ) -> Result<Vec<u8>, vpnt::connection::ovpn::session::SignError> {
        let count = {
            let mut count = self.signs.lock().unwrap();
            *count += 1;
            *count
        };
        if count == self.delay_on {
            thread::sleep(self.delay);
        }
        self.inner.sign(padding, data)
    }
}

/// Drives the production `Session` (stall restart enabled, Linux
/// restart policy) instead of a hand-written management driver: the
/// first connection goes through, the egress swap makes the silence
/// deadline restart the negotiation, and the second negotiation is
/// then stalled (Swap), approved slowly (SlowSign) or cut off (Loss).
fn run_production(name: &str, plan: ProductionPlan) {
    let topology = Topology::new();
    let Some(fixture) = Fixture::new(name) else {
        panic!("{name}: VPNT_TEST_OPENVPN is required inside the namespace");
    };
    let server_port = port_for_process();
    // Swap needs the silence deadline beyond the 15 s stall clock but
    // short enough for the test; SlowSign needs it beyond the 25 s
    // signature, so OpenVPN's own deadline cannot restart the
    // negotiation while the approval is pending.
    let ping_restart = match plan {
        ProductionPlan::Swap => 25,
        ProductionPlan::SlowSign | ProductionPlan::Loss => 35,
    };
    let config = fixture.client_config_for(
        SERVER,
        server_port,
        "udp4",
        &format!("hand-window 60\ntls-timeout 2\nping 2\nping-restart {ping_restart}\n"),
    );
    let server_log = fixture.path("server.log");
    let server = fixture.server_on(
        SERVER,
        "udp4",
        server_port,
        None,
        Ipv4Addr::new(10, 81, 0, 2),
        Some(&server_log),
        Some(topology.holder_pid()),
    );
    thread::sleep(Duration::from_millis(200));
    let signer = CountingSigner {
        inner: fixture.signer(),
        delay_on: 2,
        delay: match plan {
            ProductionPlan::Swap | ProductionPlan::Loss => Duration::from_secs(2),
            ProductionPlan::SlowSign => Duration::from_secs(25),
        },
        signs: Arc::new(Mutex::new(0)),
    };
    let signs = Arc::clone(&signer.signs);
    let started = Instant::now();
    let session = Session::start_with_stall(
        Launch {
            openvpn: fixture.openvpn.clone(),
            config: ConfigSource::Path(config),
            dev: None,
            signatures: Signatures::Any,
            extra: Vec::new(),
            env: Vec::new(),
            log: None,
        },
        signer,
        std::path::Path::new("/tmp"),
        RestartPolicy::Caller,
        StallRestart::enabled(),
    )
    .unwrap();
    let deadline = started
        + match plan {
            ProductionPlan::Swap => Duration::from_secs(70),
            ProductionPlan::SlowSign | ProductionPlan::Loss => Duration::from_secs(75),
        };
    let mut connected = 0usize;
    let mut approvals = 0usize;
    let mut restarting = 0usize;
    let mut second_approval_at: Option<Instant> = None;
    let mut second_connected_at: Option<Instant> = None;
    let mut cut_until: Option<Instant> = None;
    while Instant::now() < deadline && second_connected_at.is_none() {
        if cut_until.is_some_and(|until| Instant::now() >= until) {
            topology.restore_replies();
            cut_until = None;
        }
        match session.progress().recv_timeout(Duration::from_millis(100)) {
            Ok(Progress::Restarting { epoch, .. }) => {
                restarting += 1;
                session.release_restart_hold(epoch);
            }
            Ok(Progress::State(state)) if state.phase == Phase::Connected => {
                connected += 1;
                if connected == 1 {
                    // The swap makes the server discard the pings from
                    // the new source, so the silence deadline restarts
                    // the negotiation after 25 s.
                    topology.swap_to_b();
                } else {
                    second_connected_at = Some(Instant::now());
                }
            }
            Ok(Progress::AwaitingApproval) => {
                approvals += 1;
                if approvals == 2 {
                    second_approval_at = Some(Instant::now());
                    match plan {
                        ProductionPlan::Swap => topology.swap_to_a(),
                        ProductionPlan::Loss => {
                            topology.cut_replies();
                            cut_until = Some(Instant::now() + Duration::from_secs(22));
                        }
                        ProductionPlan::SlowSign => {}
                    }
                }
            }
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(error) => panic!("{name}: progress channel ended: {error}"),
        }
    }
    let second_connected_at = second_connected_at.unwrap_or_else(|| {
        panic!(
            "{name}: never connected twice within {:?}; signs={} restarting={} approvals={}",
            deadline.saturating_duration_since(started),
            *signs.lock().unwrap(),
            restarting,
            approvals
        )
    });
    session.stop().unwrap();
    let outcome = session.wait().unwrap();
    drop(server);
    let signs = *signs.lock().unwrap();
    let stall_window = second_approval_at
        .map(|at| second_connected_at.saturating_duration_since(at))
        .expect("second approval was seen");
    println!(
        "PRODUCTION {name} signs={signs} restarting={restarting} approvals={approvals} stall_window={stall_window:?}"
    );
    assert!(
        outcome.status.success(),
        "{name}: openvpn exited with {}",
        outcome.status
    );
    match plan {
        ProductionPlan::Swap => {
            assert_eq!(signs, 3, "{name}: the stall restart must sign again");
            assert_eq!(restarting, 2, "{name}: ping restart plus stall restart");
            assert!(
                stall_window >= Duration::from_secs(10) && stall_window < Duration::from_secs(20),
                "{name}: second connection took {stall_window:?} after the second approval, expected the 15 s stall restart, not the 25 s ping-restart or the 60 s hand-window"
            );
        }
        ProductionPlan::SlowSign => {
            assert_eq!(
                signs, 2,
                "{name}: no restart may fire while the signature is pending"
            );
            assert_eq!(restarting, 1, "{name}: only the ping restart may happen");
            assert!(
                stall_window >= Duration::from_secs(25) && stall_window < Duration::from_secs(45),
                "{name}: second connection took {stall_window:?} after the second approval, expected the 25 s signature to be absorbed"
            );
        }
        ProductionPlan::Loss => {
            assert_eq!(
                signs, 2,
                "{name}: lost packets must not ask for a signature"
            );
            assert_eq!(restarting, 1, "{name}: only the ping restart may happen");
            assert!(
                stall_window >= Duration::from_secs(20) && stall_window < Duration::from_secs(45),
                "{name}: second connection took {stall_window:?}, expected it to outlast the 22 s cut"
            );
        }
    }
    assert!(
        !fs::read_to_string(&server_log)
            .unwrap_or_default()
            .is_empty(),
        "{name}: server log is empty"
    );
}

fn enter(test_name: &str) {
    if std::env::var_os(CHILD).is_some() {
        let mapping = fs::read_to_string("/proc/self/uid_map").unwrap();
        let fields: Vec<_> = mapping.split_whitespace().collect();
        assert_eq!(
            fields.len(),
            3,
            "expected a single mapped uid, got {mapping:?}"
        );
        assert_eq!(fields[0], "0");
        assert_eq!(fields[2], "1");
        match test_name {
            "production_stall_restart_recovers_after_route_swap" => {
                run_production(test_name, ProductionPlan::Swap);
                return;
            }
            "production_stall_restart_waits_for_slow_signature" => {
                run_production(test_name, ProductionPlan::SlowSign);
                return;
            }
            "production_packet_loss_keeps_the_negotiation" => {
                run_production(test_name, ProductionPlan::Loss);
                return;
            }
            _ => {}
        }
        let plan = match test_name {
            "control_reconnects_without_route_swap" => Plan::Control,
            "route_swap_after_first_server_packet" => Plan::SwapOnSign,
            "route_swap_before_first_server_packet" => Plan::SwapBeforeStart,
            "slow_signature_still_completes" => Plan::SlowSign,
            "management_signal_after_route_swap" => Plan::SwapOnSignThenSignal,
            "route_swap_after_first_server_packet_tcp" => Plan::TcpSwapOnSign,
            other => panic!("unknown scenario {other}"),
        };
        run_scenario(test_name, plan);
        return;
    }
    if std::env::var("VPNT_TEST_NETNS").as_deref() != Ok("1") {
        eprintln!("skipped: set VPNT_TEST_NETNS=1 to run the isolated fixture");
        return;
    }
    if std::env::var_os("VPNT_TEST_OPENVPN").is_none() {
        eprintln!("skipped: set VPNT_TEST_OPENVPN to an openvpn binary");
        return;
    }
    for tool in ["/usr/bin/unshare", "/usr/bin/ip", "/usr/bin/nsenter"] {
        if !PathBuf::from(tool).exists() {
            eprintln!("skipped: {tool} is not available");
            return;
        }
    }
    let tmpdir = std::env::current_dir().unwrap().join(".tmp").join(format!(
        "ovpn-reconnect-netns-{test_name}-{}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&tmpdir).unwrap();
    // The management socket lives in its own short directory: any
    // fixture or test-name path under the worktree is too long for
    // sun_path, so the directory is just a counter in this process.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let number = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let sockdir = std::env::current_dir().unwrap().join(".tmp").join(format!(
        "rs{}-{}",
        std::process::id(),
        number
    ));
    fs::DirBuilder::new().mode(0o700).create(&sockdir).unwrap();
    let mut command = Command::new("/usr/bin/unshare");
    command.args(["-r", "-n", "--kill-child"]);
    command.arg(std::env::current_exe().unwrap());
    command.args(["--exact", test_name, "--nocapture"]);
    command.env(CHILD, "1");
    command.env("VPNT_TEST_NETNS", "1");
    command.env(
        "VPNT_TEST_OPENVPN",
        std::env::var_os("VPNT_TEST_OPENVPN").unwrap(),
    );
    if let Some(ssl) = std::env::var_os("VPNT_TEST_OPENSSL") {
        command.env("VPNT_TEST_OPENSSL", ssl);
    }
    command.env("TMPDIR", &tmpdir);
    command.env("VPNT_RECONNECT_SOCKDIR", &sockdir);
    let status = command.status().unwrap();
    assert!(status.success(), "unshare fixture failed: {status}");
}

#[test]
fn control_reconnects_without_route_swap() {
    enter("control_reconnects_without_route_swap");
}

#[test]
fn route_swap_after_first_server_packet() {
    enter("route_swap_after_first_server_packet");
}

#[test]
fn route_swap_before_first_server_packet() {
    enter("route_swap_before_first_server_packet");
}

#[test]
fn slow_signature_still_completes() {
    enter("slow_signature_still_completes");
}

#[test]
fn management_signal_after_route_swap() {
    enter("management_signal_after_route_swap");
}

#[test]
fn route_swap_after_first_server_packet_tcp() {
    enter("route_swap_after_first_server_packet_tcp");
}

#[test]
fn production_stall_restart_recovers_after_route_swap() {
    enter("production_stall_restart_recovers_after_route_swap");
}

#[test]
fn production_stall_restart_waits_for_slow_signature() {
    enter("production_stall_restart_waits_for_slow_signature");
}

#[test]
fn production_packet_loss_keeps_the_negotiation() {
    enter("production_packet_loss_keeps_the_negotiation");
}
