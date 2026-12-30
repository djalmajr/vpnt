//! Dispatch-level proof of the private route-evidence query through the real
//! engine channel and parser: capability fallback, validation, correlation,
//! the normal dispatch -> response path, the generation/kind gates and the
//! stale-worker interleaving. The simulated attempt installs its observation
//! exactly the way `OvpnAttempt` does, through the worker's cell, so the
//! query reads the real publication path.
use super::super::dispatch::dispatch_with_diagnostics;
use super::*;
use crate::{
    connection::controller::ovpn_route_evidence::{Configuration, Observation, Prefix},
    helper::protocol::{
        Command, ErrorCode, Message, OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID,
        OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID, RouteConfiguration, RouteCoverage,
    },
    model::{OvpnSettings, Profile, VpnKind},
    preferences::ProbeInterval,
    secrets::{Credentials, Secret},
};
use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver},
    },
};

/// Per (profile, generation) scripted behaviour of the simulated attempt.
#[derive(Default)]
struct EvidenceSpec {
    /// The observation the attempt installs, when it keeps one.
    observation: Option<Observation>,
    /// `start` waits for this before returning, so a test can interleave a
    /// late old attempt with a moved generation.
    block: Option<Receiver<()>>,
    /// `start` fails once the block releases.
    fail: bool,
}

#[derive(Default)]
struct EvidenceKernel {
    specs: BTreeMap<(String, u64), EvidenceSpec>,
    started: BTreeSet<(String, u64)>,
    /// The metadata refresh behind a snapshot request fails while this is set.
    fail_profiles: bool,
}

/// The OpenVPN credentials are empty on both secrets, which the shared
/// fixture does not accept; the query needs only a live generation to read.
struct EvidenceFactory(Arc<Mutex<EvidenceKernel>>);
impl Factory for EvidenceFactory {
    type Attempt = EvidenceAttempt;
    fn supports(&self, kind: VpnKind) -> bool {
        matches!(kind, VpnKind::Ovpn | VpnKind::Ssl)
    }
    fn profiles(&self) -> Result<Option<Vec<Profile>>, ErrorCode> {
        if self.0.lock().unwrap().fail_profiles {
            return Err(ErrorCode::Unavailable);
        }
        Ok(None)
    }
    fn create(
        &self,
        profile: Profile,
        _: u32,
        generation: u64,
        _: Credentials,
        _: Arc<AtomicBool>,
    ) -> Self::Attempt {
        let key = (profile.id.clone(), generation);
        let mut kernel = self.0.lock().unwrap();
        let mut evidence = None;
        let mut block = None;
        let mut fail = false;
        if let Some(spec) = kernel.specs.get_mut(&key) {
            evidence = spec
                .observation
                .clone()
                .map(|observation| Arc::new(Mutex::new(observation)));
            block = spec.block.take();
            fail = spec.fail;
        }
        EvidenceAttempt {
            kernel: self.0.clone(),
            key: key.clone(),
            evidence,
            block,
            fail,
        }
    }
    fn idle(&self) -> bool {
        true
    }
}

struct EvidenceAttempt {
    kernel: Arc<Mutex<EvidenceKernel>>,
    key: (String, u64),
    evidence: Option<Arc<Mutex<Observation>>>,
    block: Option<Receiver<()>>,
    fail: bool,
}
impl Attempt for EvidenceAttempt {
    fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
        self.kernel.lock().unwrap().started.insert(self.key.clone());
        if let Some(receiver) = &self.block {
            // The test interleaves while the old attempt is still starting;
            // the release decides when it ends, never a duration.
            let _ = receiver.recv();
        }
        if self.fail {
            return Err(Failure::at(Step::Tunnel));
        }
        Ok(())
    }
    fn ready(&mut self) -> Result<bool, Failure> {
        Ok(true)
    }
    fn healthy(&mut self) -> Result<(), Failure> {
        Ok(())
    }
    fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
        Ok(true)
    }
    fn cleanup(&mut self) -> bool {
        true
    }
    fn route_evidence(&self) -> Option<Arc<Mutex<Observation>>> {
        self.evidence.clone()
    }
}

fn evidence_harness(profiles: Vec<Profile>, kernel: Arc<Mutex<EvidenceKernel>>) -> Harness {
    let (input, requests) = mpsc::sync_channel(64);
    let (output, receiver) = mpsc::sync_channel(64);
    let timing = Timing {
        connect: Duration::from_secs(5),
        probe: Duration::from_secs(1),
        interval: Duration::from_secs(60),
        health: Duration::from_millis(2),
        poll: Duration::from_millis(2),
    };
    let worker = thread::spawn(move || {
        run(
            EvidenceFactory(kernel),
            501,
            profiles,
            requests,
            output,
            timing,
        )
    });
    Harness {
        input: Some(input),
        output: receiver,
        kernel: Arc::new(Mutex::new(Kernel::default())),
        worker: Some(worker),
        seen: vec![],
        next_request: 0,
    }
}

fn ovpn_profile(id: &str) -> Profile {
    let mut profile = profile(id);
    profile.kind = VpnKind::Ovpn;
    // A valid OpenVPN profile carries its settings and none of the fields
    // the SSL shape keeps.
    profile.username = String::new();
    profile.networks = Vec::new();
    profile.certificate = String::new();
    profile.ovpn = Some(OvpnSettings {
        certificate_id: "01".into(),
        module: "/fixture.so".into(),
        tls: Default::default(),
    });
    profile
}

fn script(kernel: &Arc<Mutex<EvidenceKernel>>, profile: &str, generation: u64, spec: EvidenceSpec) {
    kernel
        .lock()
        .unwrap()
        .specs
        .insert((profile.to_owned(), generation), spec);
}

fn started(kernel: &Arc<Mutex<EvidenceKernel>>, profile: &str, generation: u64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let started = kernel
            .lock()
            .unwrap()
            .started
            .contains(&(profile.to_owned(), generation));
        if started {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the attempt {profile}/{generation} never started"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

fn spec_observation(
    interface: Option<&str>,
    routes: &[(Ipv4Addr, u8)],
    configuration: Configuration,
) -> Observation {
    let mut observation = Observation::fresh();
    observation.interface = interface.map(str::to_owned);
    observation.routes = Some(
        routes
            .iter()
            .map(|(network, prefix)| Prefix::new(*network, *prefix))
            .collect(),
    );
    observation.configuration = configuration;
    observation
}

/// The OpenVPN credentials are empty on both secrets.
fn connect_ovpn(harness: &mut Harness, id: &str, generation: u64) -> String {
    harness.command(Command::Connect {
        id: id.into(),
        generation,
        interval: ProbeInterval::TEN,
        credentials: Credentials {
            password: Secret::from(""),
            psk: Secret::from(""),
        },
    })
}

/// The dispatch must have processed the connect before an observation is
/// read: the generation change clears any terminal classification.
fn connected_ovpn(harness: &mut Harness, id: &str, generation: u64) -> String {
    let connecting = connect_ovpn(harness, id, generation);
    harness.wait(|h| {
        h.seen
            .iter()
            .any(|message| matches!(message, Message::Accepted { id } if *id == connecting))
    });
    connecting
}

/// The capability probe: the app advertises itself, the helper answers with
/// the ack id, and only then may the query be sent.
fn advertise_evidence(harness: &mut Harness) {
    harness
        .input
        .as_ref()
        .unwrap()
        .send(Request {
            id: OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    harness.wait(|h| {
        h.seen.iter().any(|message| {
            matches!(
                message,
                Message::Snapshot { id, .. } if id == OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID
            )
        })
    });
}

fn has_evidence_answer(harness: &Harness, id: &str) -> bool {
    harness.seen.iter().any(|message| {
        matches!(
            message,
            Message::OvpnRouteEvidence { id: found, .. } if found == id
        )
    })
}

fn evidence_answer<'a>(harness: &'a Harness, id: &str) -> &'a Message {
    harness
        .seen
        .iter()
        .find(|message| {
            matches!(
                message,
                Message::OvpnRouteEvidence { id: found, .. } if found == id
            )
        })
        .unwrap_or_else(|| panic!("no evidence answer for {id}"))
}

fn query(harness: &mut Harness, profile: &str, generation: u64, destination: &str) -> String {
    harness.command(Command::OvpnRouteEvidence {
        profile: profile.into(),
        generation,
        destination: destination.parse().unwrap(),
    })
}

fn assert_unknown(message: &Message) {
    let Message::OvpnRouteEvidence {
        interface,
        coverage,
        configuration,
        ..
    } = message
    else {
        panic!("expected an evidence answer");
    };
    assert_eq!(interface.as_deref(), None, "no interface without data");
    assert_eq!(*coverage, RouteCoverage::Unknown);
    assert_eq!(*configuration, RouteConfiguration::Unknown);
}

/// The answer's wire shape, captured so a test can assert after the last
/// blocking worker was released: an assertion that unwinds with a worker
/// still blocked would deadlock the harness drop instead of failing.
fn answer_shape(message: &Message) -> (Option<String>, RouteCoverage, RouteConfiguration) {
    let Message::OvpnRouteEvidence {
        interface,
        coverage,
        configuration,
        ..
    } = message
    else {
        panic!("expected an evidence answer");
    };
    (interface.clone(), *coverage, *configuration)
}

fn assert_unknown_shape(shape: &(Option<String>, RouteCoverage, RouteConfiguration)) {
    let (interface, coverage, configuration) = shape;
    assert_eq!(interface.as_deref(), None, "no interface without data");
    assert_eq!(*coverage, RouteCoverage::Unknown);
    assert_eq!(*configuration, RouteConfiguration::Unknown);
}

#[test]
fn ovpn_route_evidence_answers_through_the_normal_dispatch_path() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    script(
        &kernel,
        "evidence-a",
        1,
        EvidenceSpec {
            observation: Some(spec_observation(
                Some("vpnt1"),
                &[("198.51.100.0".parse().unwrap(), 24)],
                Configuration::Applied,
            )),
            ..Default::default()
        },
    );
    let mut harness = evidence_harness(
        vec![ovpn_profile("evidence-a"), ovpn_profile("evidence-b")],
        kernel.clone(),
    );
    advertise_evidence(&mut harness);
    connected_ovpn(&mut harness, "evidence-a", 1);
    connected_ovpn(&mut harness, "evidence-b", 1);
    started(&kernel, "evidence-a", 1);
    // The queried destination inside the observed UP route.
    let covered = query(&mut harness, "evidence-a", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &covered));
    let Message::OvpnRouteEvidence {
        id,
        profile,
        generation,
        destination,
        interface,
        coverage,
        configuration,
    } = evidence_answer(&harness, &covered)
    else {
        unreachable!("matched above");
    };
    // The answer stays correlated with the request id and carries the
    // attempt's own interface, never a name from the profile.
    assert_eq!(id, &covered);
    assert_eq!(profile, "evidence-a");
    assert_eq!(generation, &1);
    assert_eq!(destination.to_string(), "198.51.100.7");
    assert_eq!(interface.as_deref(), Some("vpnt1"));
    assert_eq!(*coverage, RouteCoverage::Covered);
    assert_eq!(*configuration, RouteConfiguration::Applied);
    // The same observation answers a destination outside the routes.
    let elsewhere = query(&mut harness, "evidence-a", 1, "10.9.0.1");
    harness.wait(|h| has_evidence_answer(h, &elsewhere));
    let Message::OvpnRouteEvidence {
        coverage,
        configuration,
        ..
    } = evidence_answer(&harness, &elsewhere)
    else {
        unreachable!("matched above");
    };
    assert_eq!(*coverage, RouteCoverage::NotCovered);
    assert_eq!(*configuration, RouteConfiguration::Applied);
    // A generation whose attempt installed no observation stays unknown,
    // without data of another profile.
    let blind = query(&mut harness, "evidence-b", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &blind));
    assert_unknown(evidence_answer(&harness, &blind));
}

#[test]
fn ovpn_route_evidence_falls_back_without_the_capability() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    let mut harness = evidence_harness(vec![ovpn_profile("evidence-c")], kernel);
    connected_ovpn(&mut harness, "evidence-c", 1);
    // No probe was sent: the future broker never learns the capability, and
    // a query that arrives anyway gets the controlled fallback.
    let refused = query(&mut harness, "evidence-c", 1, "198.51.100.7");
    harness.wait(|h| {
        h.seen.iter().any(|message| {
            matches!(
                message,
                Message::Failed { id, error: ErrorCode::Unavailable } if *id == refused
            )
        })
    });
    assert!(
        !harness
            .seen
            .iter()
            .any(|message| matches!(message, Message::OvpnRouteEvidence { .. })),
        "no answer may leave without the negotiated capability"
    );
}

#[test]
fn ovpn_route_evidence_rejects_invalid_queries_at_dispatch() {
    // The wire layer already refuses these shapes; dispatch keeps its own
    // validation so a request from any path cannot bypass it.
    struct QueryFactory;
    impl Factory for QueryFactory {
        type Attempt = FixtureAttempt;
        fn create(
            &self,
            _: Profile,
            _: u32,
            _: u64,
            _: Credentials,
            _: Arc<AtomicBool>,
        ) -> Self::Attempt {
            unreachable!("a query never creates an attempt")
        }
        fn idle(&self) -> bool {
            true
        }
    }
    let mut slots = BTreeMap::from([(
        "evidence-d".to_owned(),
        Slot {
            profile: ovpn_profile("evidence-d"),
            generation: 1,
            state: ConnectionState::Off,
            failures: 0,
            cleaning: false,
            failure: None,
            test: None,
            evidence_terminal: None,
            interval: ProbeClock::new(Duration::from_secs(10)),
            worker: None,
            pending: None,
        },
    )]);
    let mut output = VecDeque::new();
    let mut diagnostics = Vec::new();
    let interval = ProbeClock::new(Duration::from_secs(10));
    let mut run = |command| {
        dispatch_with_diagnostics(
            Request {
                id: "request".into(),
                command,
            },
            &QueryFactory,
            &mut slots,
            &mut output,
            &interval,
            false,
            crate::helper::protocol::FailureNoteLevel::None,
            true,
            &mut crate::diagnostic_sink::Memory(&mut diagnostics),
        );
        std::mem::take(&mut output)
    };
    // An unknown profile, generation zero, a malformed profile and a
    // non-unicast destination are all refused; none answers with evidence.
    for command in [
        Command::OvpnRouteEvidence {
            profile: "evidence-absent".into(),
            generation: 1,
            destination: "198.51.100.7".parse().unwrap(),
        },
        Command::OvpnRouteEvidence {
            profile: "evidence-d".into(),
            generation: 0,
            destination: "198.51.100.7".parse().unwrap(),
        },
        Command::OvpnRouteEvidence {
            profile: "../evidence-d".into(),
            generation: 1,
            destination: "198.51.100.7".parse().unwrap(),
        },
        Command::OvpnRouteEvidence {
            profile: "evidence-d".into(),
            generation: 1,
            destination: "0.0.0.0".parse().unwrap(),
        },
        Command::OvpnRouteEvidence {
            profile: "evidence-d".into(),
            generation: 1,
            destination: "127.0.0.1".parse().unwrap(),
        },
    ] {
        let output = run(command);
        assert_eq!(output.len(), 1, "must refuse: {output:?}");
        assert!(
            matches!(
                output.front(),
                Some(Message::Failed { id, error })
                    if id == "request" && matches!(error, ErrorCode::InvalidRequest | ErrorCode::ProfileNotFound)
            ),
            "must refuse: {output:?}"
        );
    }
}

#[test]
fn ovpn_route_evidence_never_crosses_generations_or_kinds() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    let (release_tx, release_rx) = mpsc::channel::<()>();
    // The old attempt is still starting (blocked, observation already
    // installed) when the generation moves.
    script(
        &kernel,
        "evidence-e",
        1,
        EvidenceSpec {
            observation: Some(spec_observation(
                Some("vpnt5"),
                &[("198.51.100.0".parse().unwrap(), 24)],
                Configuration::Applied,
            )),
            block: Some(release_rx),
            ..Default::default()
        },
    );
    script(
        &kernel,
        "evidence-e",
        2,
        EvidenceSpec {
            observation: Some(spec_observation(
                Some("vpnt6"),
                &[("203.0.113.0".parse().unwrap(), 24)],
                Configuration::Applied,
            )),
            ..Default::default()
        },
    );
    let mut harness = evidence_harness(
        vec![ovpn_profile("evidence-e"), profile("evidence-ssl")],
        kernel.clone(),
    );
    advertise_evidence(&mut harness);
    connected_ovpn(&mut harness, "evidence-e", 1);
    started(&kernel, "evidence-e", 1);
    // The generation moves while the old attempt is still starting late.
    connected_ovpn(&mut harness, "evidence-e", 2);
    // The new generation's query never receives the old interface or
    // prefixes, and it does not wait for the old worker's release. The
    // answers are captured before the release, so a red mutation fails
    // cleanly instead of deadlocking the harness drop.
    let stale = query(&mut harness, "evidence-e", 2, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &stale));
    let stale_answer = answer_shape(evidence_answer(&harness, &stale));
    // The stale generation stays unknown too.
    let outdated = query(&mut harness, "evidence-e", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &outdated));
    let outdated_answer = answer_shape(evidence_answer(&harness, &outdated));
    // A kind without an OpenVPN attempt never answers with evidence.
    harness.command(Command::Connect {
        id: "evidence-ssl".into(),
        generation: 1,
        interval: ProbeInterval::TEN,
        credentials: Credentials {
            password: Secret::from("fixture-password"),
            psk: Secret::from(""),
        },
    });
    let foreign = query(&mut harness, "evidence-ssl", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &foreign));
    let foreign_answer = answer_shape(evidence_answer(&harness, &foreign));
    // Only after every answer above is captured does the old attempt end.
    drop(release_tx);
    started(&kernel, "evidence-e", 2);
    let fresh = query(&mut harness, "evidence-e", 2, "203.0.113.9");
    harness.wait(|h| has_evidence_answer(h, &fresh));
    let fresh_answer = answer_shape(evidence_answer(&harness, &fresh));
    // Disconnect moves the generation and clears any classification.
    harness.command(Command::Disconnect {
        id: "evidence-e".into(),
        generation: 3,
    });
    let after = query(&mut harness, "evidence-e", 3, "203.0.113.9");
    harness.wait(|h| has_evidence_answer(h, &after));
    let after_answer = answer_shape(evidence_answer(&harness, &after));
    assert_unknown_shape(&stale_answer);
    assert_unknown_shape(&outdated_answer);
    assert_unknown_shape(&foreign_answer);
    let (interface, coverage, _) = fresh_answer;
    assert_eq!(interface.as_deref(), Some("vpnt6"));
    assert_eq!(coverage, RouteCoverage::Covered);
    assert_unknown_shape(&after_answer);
}

#[test]
fn ovpn_route_evidence_old_termination_publishes_nothing_to_the_new_generation() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    let (release_tx, release_rx) = mpsc::channel::<()>();
    script(
        &kernel,
        "evidence-b",
        1,
        EvidenceSpec {
            observation: Some(spec_observation(
                Some("vpnt-old"),
                &[("198.51.100.0".parse().unwrap(), 24)],
                Configuration::ParserRejected,
            )),
            block: Some(release_rx),
            fail: true,
        },
    );
    let mut harness = evidence_harness(vec![ovpn_profile("evidence-b")], kernel.clone());
    advertise_evidence(&mut harness);
    connected_ovpn(&mut harness, "evidence-b", 1);
    started(&kernel, "evidence-b", 1);
    // The generation moves before the old attempt terminates in error.
    connected_ovpn(&mut harness, "evidence-b", 2);
    drop(release_tx);
    // The new generation runs with no observation of its own: an empty cell
    // is unknown data, never the old termination's classification.
    started(&kernel, "evidence-b", 2);
    let stale = query(&mut harness, "evidence-b", 2, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &stale));
    assert_unknown(evidence_answer(&harness, &stale));
    let outdated = query(&mut harness, "evidence-b", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &outdated));
    assert_unknown(evidence_answer(&harness, &outdated));
}

#[test]
fn ovpn_route_evidence_legitimate_conclusion_retains_only_the_classification() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    script(
        &kernel,
        "evidence-c",
        1,
        EvidenceSpec {
            observation: Some(spec_observation(
                Some("vpnt-c"),
                &[("198.51.100.0".parse().unwrap(), 24)],
                Configuration::ParserRejected,
            )),
            fail: true,
            ..Default::default()
        },
    );
    let mut harness = evidence_harness(vec![ovpn_profile("evidence-c")], kernel);
    advertise_evidence(&mut harness);
    let connecting = connected_ovpn(&mut harness, "evidence-c", 1);
    // The failed attempt of the current generation is joined and reported.
    harness.wait(|h| {
        h.seen
            .iter()
            .any(|message| matches!(message, Message::Failed { id, .. } if *id == connecting))
    });
    // The query keeps only the terminal classification of this generation:
    // no CIDRs, no interface.
    let terminal = query(&mut harness, "evidence-c", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &terminal));
    let Message::OvpnRouteEvidence {
        interface,
        coverage,
        configuration,
        ..
    } = evidence_answer(&harness, &terminal)
    else {
        unreachable!("matched above");
    };
    assert_eq!(interface.as_deref(), None, "no interface after the join");
    assert_eq!(*coverage, RouteCoverage::NotObserved);
    assert_eq!(*configuration, RouteConfiguration::ParserRejected);
}

#[test]
fn ovpn_route_evidence_reports_not_observed_before_an_up() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    script(
        &kernel,
        "evidence-f",
        1,
        EvidenceSpec {
            observation: Some(Observation::fresh()),
            ..Default::default()
        },
    );
    let mut harness = evidence_harness(vec![ovpn_profile("evidence-f")], kernel.clone());
    advertise_evidence(&mut harness);
    connected_ovpn(&mut harness, "evidence-f", 1);
    started(&kernel, "evidence-f", 1);
    // The attempt installed its observation but no UP arrived: coverage
    // stays not observed and the configuration was not attempted yet.
    let waiting = query(&mut harness, "evidence-f", 1, "198.51.100.7");
    harness.wait(|h| has_evidence_answer(h, &waiting));
    let Message::OvpnRouteEvidence {
        interface,
        coverage,
        configuration,
        ..
    } = evidence_answer(&harness, &waiting)
    else {
        unreachable!("matched above");
    };
    assert_eq!(interface.as_deref(), None);
    assert_eq!(*coverage, RouteCoverage::NotObserved);
    assert_eq!(*configuration, RouteConfiguration::NotAttempted);
}

#[test]
fn a_refused_refresh_never_arms_the_route_evidence() {
    let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
    kernel.lock().unwrap().fail_profiles = true;
    let mut harness = evidence_harness(vec![ovpn_profile("evidence-g")], kernel.clone());
    // The app advertises the probe, but the refresh behind it fails: the
    // helper answers with `Failed` under the ack id and must not arm the
    // capability.
    harness
        .input
        .as_ref()
        .unwrap()
        .send(Request {
            id: OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID.into(),
            command: Command::Snapshot {},
        })
        .unwrap();
    harness.wait(|h| {
        h.seen.iter().any(|message| {
            matches!(
                message,
                Message::Failed { id, .. } if id == OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID
            )
        })
    });
    // Without a Snapshot ack no evidence query is served, even one that names
    // a generation the runtime never had.
    let refused = query(&mut harness, "evidence-g", 1, "198.51.100.7");
    harness.wait(|h| {
        h.seen.iter().any(|message| {
            matches!(
                message,
                Message::Failed { id, error: ErrorCode::Unavailable } if *id == refused
            )
        })
    });
    assert!(
        !harness
            .seen
            .iter()
            .any(|message| matches!(message, Message::OvpnRouteEvidence { .. })),
        "no evidence answer may leave after a refused refresh"
    );
}

#[test]
fn ovpn_route_evidence_the_join_keeps_only_a_refusal_classification() {
    // A joined attempt publishes a terminal classification only for a
    // legitimate refusal; application or withdrawal certainties, and an
    // unconfirmed operation, become unknown.
    for (configuration, expected_coverage, expected) in [
        (
            Configuration::Applied,
            RouteCoverage::Unknown,
            RouteConfiguration::Unknown,
        ),
        (
            Configuration::Withdrawn,
            RouteCoverage::Unknown,
            RouteConfiguration::Unknown,
        ),
        (
            Configuration::Unknown,
            RouteCoverage::Unknown,
            RouteConfiguration::Unknown,
        ),
        (
            Configuration::NotAttempted,
            RouteCoverage::Unknown,
            RouteConfiguration::Unknown,
        ),
        (
            Configuration::LocalRejected,
            RouteCoverage::NotObserved,
            RouteConfiguration::LocalRejected,
        ),
        (
            Configuration::HelperRejected,
            RouteCoverage::NotObserved,
            RouteConfiguration::HelperRejected,
        ),
        (
            Configuration::ParserRejected,
            RouteCoverage::NotObserved,
            RouteConfiguration::ParserRejected,
        ),
    ] {
        let kernel = Arc::new(Mutex::new(EvidenceKernel::default()));
        script(
            &kernel,
            "evidence-g",
            1,
            EvidenceSpec {
                observation: Some(spec_observation(
                    Some("vpnt-g"),
                    &[("198.51.100.0".parse().unwrap(), 24)],
                    configuration,
                )),
                fail: true,
                ..Default::default()
            },
        );
        let mut harness = evidence_harness(vec![ovpn_profile("evidence-g")], kernel);
        advertise_evidence(&mut harness);
        let connecting = connected_ovpn(&mut harness, "evidence-g", 1);
        harness.wait(|h| {
            h.seen
                .iter()
                .any(|message| matches!(message, Message::Failed { id, .. } if *id == connecting))
        });
        let terminal = query(&mut harness, "evidence-g", 1, "198.51.100.7");
        harness.wait(|h| has_evidence_answer(h, &terminal));
        let Message::OvpnRouteEvidence {
            interface,
            coverage,
            configuration,
            ..
        } = evidence_answer(&harness, &terminal)
        else {
            unreachable!("matched above");
        };
        assert_eq!(interface.as_deref(), None, "{expected:?}");
        assert_eq!(*coverage, expected_coverage, "{expected:?}");
        assert_eq!(*configuration, expected);
    }
}
