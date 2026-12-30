//! Property tests (tear-pbt) of the controller engine's exit deadline and of
//! the slot's generation bookkeeping, without threads.
//!
//! The generated action sequence runs on the test thread in order, against the
//! real structures (`ExitRequested`, `Deadline` built by the production
//! `Deadline::process`, `Slot::worker_progress`, `Slot::apply_progress`,
//! `dispatch`). The only scoped thread is the inert `Finished` stand-in that
//! `Worker.thread` requires: `ScopedJoinHandle` cannot be built any other way,
//! and `engine/dispatch_tests.rs` already uses the same stand-in. It returns
//! at once and never interleaves. Real concurrency (the engine loop with its
//! worker threads) is out of this slice — see `engine_model_tests.md`.

use super::dispatch::dispatch_with_diagnostics;
use super::*;
use crate::{diagnostic_sink::Memory, helper::protocol::Step, preferences::ProbeInterval};
// Selective on purpose: `tear_pbt::prelude::*` also exports a `Profile` that
// would collide with `model::Profile` coming from `super::*`.
use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

struct InertAttempt;

impl Attempt for InertAttempt {
    fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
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
}

struct InertFactory;

impl Factory for InertFactory {
    type Attempt = InertAttempt;
    fn create(
        &self,
        _: Profile,
        _: u32,
        _: u64,
        _: Credentials,
        _: Arc<AtomicBool>,
    ) -> Self::Attempt {
        InertAttempt
    }
    fn idle(&self) -> bool {
        true
    }
}

fn profile(id: &str) -> Profile {
    serde_json::from_value(serde_json::json!({"id":id,"name":id,"kind":"ssl","gateway":"vpn.example.test","username":"fictional","networks":[],"port":443,"certificate":"","probeHost":"10.20.0.15","probePort":8443,"probeMethod":"tcp"})).unwrap()
}

fn credentials() -> Credentials {
    Credentials {
        password: "fictional".into(),
        psk: "".into(),
    }
}

fn note() -> FailureNote {
    FailureNote {
        code: ErrorCode::BackendFailure,
        step: Step::Health,
        conflict: None,
    }
}

#[derive(Clone, Debug)]
enum ExitAction {
    /// One exit request: the first one wins, the rest must not move it.
    Request,
    /// Read the deadline without requesting anything.
    Check,
}

/// The exit deadline built by the production path (`RunOptions::new` uses
/// `Deadline::process` with `worker::CLEANUP_BUDGET`): `ExitRequested::request`
/// (`worker.rs`) stamps the first request and never moves it afterwards, and
/// the engine's `Deadline` wraps the very same request. The action `_exit`
/// behind `Deadline::process` only runs inside `watch`, which nothing here
/// calls.
#[tear_pbt::test]
fn tear_exit_deadline_first_request_wins() {
    property(
        gens::vec(
            gens::one_of([
                gens::constant(ExitAction::Request),
                gens::constant(ExitAction::Check),
            ]),
            0..=10,
        ),
        |cx, actions| {
            let exit = Arc::new(ExitRequested::new(worker::CLEANUP_BUDGET));
            let deadline = Deadline::process(Arc::clone(&exit));
            let mut first: Option<Instant> = None;
            for action in &actions {
                match action {
                    ExitAction::Request => {
                        cx.collect("request");
                        exit.request();
                        let at = exit.at();
                        prop_assert!(
                            at.is_some(),
                            "deadline: the first request stamps an instant"
                        );
                        match first {
                            None => first = at,
                            Some(first) => prop_assert_eq!(
                                at,
                                Some(first),
                                "deadline: repeated requests never move at()"
                            ),
                        }
                    }
                    ExitAction::Check => {
                        cx.collect("check");
                        prop_assert_eq!(exit.at(), first, "deadline: reads never move at() either");
                    }
                }
                prop_assert_eq!(
                    deadline.exit.at(),
                    exit.at(),
                    "deadline: the wrapper shares the first-request instant"
                );
                prop_assert_eq!(
                    deadline.exit.budget(),
                    worker::CLEANUP_BUDGET,
                    "deadline: the production cleanup budget"
                );
                prop_assert_eq!(
                    deadline.margin,
                    DEADLINE_MARGIN,
                    "deadline: the production margin"
                );
            }
            cx.collect(if first.is_some() {
                "requested"
            } else {
                "never-requested"
            });
        },
    )
    // Pega o defeito de gravar `at` a cada pedido: o segundo pedido move o
    // instante do primeiro. Este exemplo é o pin do defeito plantado — com o
    // defeito no código ele falha antes de qualquer caso aleatório, então o
    // Tear não emite token tpbt2 para ele (README).
    .example(vec![ExitAction::Request, ExitAction::Request])
    .check();
}

/// The contract documented at the `DEADLINE_MARGIN` declaration (`engine.rs`):
/// the watchdog fires at the first request + `CLEANUP_BUDGET` +
/// `DEADLINE_MARGIN` — `watch` sums exactly those three — and the production
/// deadline totals 25 s. No firing-instant helper exists to call, so the
/// total is asserted on the components the production constructor wires.
#[test]
fn deadline_firing_total_is_budget_plus_margin_25s() {
    let deadline = Deadline::process(Arc::new(ExitRequested::new(worker::CLEANUP_BUDGET)));
    assert_eq!(
        deadline.exit.budget() + deadline.margin,
        Duration::from_secs(25),
        "the documented firing total: request + 20 s + 5 s"
    );
    assert_eq!(deadline.exit.budget(), worker::CLEANUP_BUDGET);
    assert_eq!(deadline.margin, DEADLINE_MARGIN);
    // Each part on its own: a change that keeps only the 25 s total (margin 6 s,
    // budget 19 s) still breaks the documented 20 s + 5 s.
    assert_eq!(
        deadline.exit.budget(),
        Duration::from_secs(20),
        "the documented cleanup budget: 20 s"
    );
    assert_eq!(
        deadline.margin,
        Duration::from_secs(5),
        "the documented margin: 5 s"
    );
}

fn test_slot<'scope>() -> Slot<'scope> {
    Slot {
        profile: profile("one"),
        generation: 1,
        state: ConnectionState::Connected,
        failures: 0,
        cleaning: false,
        failure: None,
        test: None,
        #[cfg(target_os = "linux")]
        evidence_terminal: None,
        interval: ProbeClock::new(Duration::from_secs(10)),
        worker: None,
        pending: None,
    }
}

fn test_progress(test: Option<crate::helper::protocol::TestResult>) -> Progress {
    Progress {
        state: ConnectionState::Connected,
        failures: 0,
        cleaning: false,
        failure: None,
        test,
    }
}

fn changed_test(
    slot: &mut Slot<'_>,
    level: FailureNoteLevel,
) -> Option<crate::helper::protocol::TestResult> {
    match slot.changed(level) {
        Message::Changed { test, .. } => test,
        _ => panic!("changed expected"),
    }
}

#[test]
fn a_test_result_goes_out_once_and_only_at_v4() {
    use crate::helper::protocol::TestResult;
    let mut slot = test_slot();
    slot.apply_progress(test_progress(Some(TestResult::Passed)));
    assert_eq!(
        changed_test(&mut slot, FailureNoteLevel::V4),
        Some(TestResult::Passed)
    );
    assert_eq!(
        changed_test(&mut slot, FailureNoteLevel::V4),
        None,
        "a result goes out once"
    );
    slot.apply_progress(test_progress(Some(TestResult::NoResponse)));
    assert_eq!(
        changed_test(&mut slot, FailureNoteLevel::V3),
        None,
        "below V4 the key is absent"
    );
    assert_eq!(
        changed_test(&mut slot, FailureNoteLevel::V4),
        None,
        "a dropped result is not held"
    );
}

#[test]
fn a_status_without_a_result_keeps_an_unsent_one() {
    use crate::helper::protocol::TestResult;
    let mut slot = test_slot();
    slot.apply_progress(test_progress(Some(TestResult::Passed)));
    slot.apply_progress(test_progress(None));
    assert_eq!(
        changed_test(&mut slot, FailureNoteLevel::V4),
        Some(TestResult::Passed)
    );
}

#[test]
fn a_queued_result_outlives_the_state_it_came_with() {
    use crate::helper::protocol::TestResult;
    let queued = |generation, test| Message::Changed {
        profile_id: "one".into(),
        generation,
        state: ConnectionState::Connected,
        failures: 0,
        cleaning: false,
        failure: None,
        test,
    };
    let mut slot = test_slot();
    let generation = slot.generation;
    slot.apply_progress(Progress {
        state: ConnectionState::Unresponsive,
        failures: 2,
        cleaning: false,
        failure: None,
        test: None,
    });
    let slots = BTreeMap::from([("one".to_owned(), slot)]);
    let result = Some(TestResult::NoResponse);
    assert!(superseded(&queued(generation, None), &slots));
    assert!(!superseded(&queued(generation, result), &slots));
    assert!(superseded(&queued(generation + 1, result), &slots));
}

#[test]
fn a_generation_change_discards_an_unsent_test_result() {
    use crate::helper::protocol::TestResult;
    let commands = [
        Command::Disconnect {
            id: "one".into(),
            generation: 2,
        },
        Command::Connect {
            id: "one".into(),
            generation: 2,
            interval: ProbeInterval::TEN,
            credentials: credentials(),
        },
    ];
    for command in commands {
        let mut slots: BTreeMap<String, Slot<'_>> = BTreeMap::from([("one".into(), {
            let mut slot = test_slot();
            slot.apply_progress(test_progress(Some(TestResult::Passed)));
            slot
        })]);
        let interval = ProbeClock::new(Duration::from_secs(10));
        let mut outgoing = VecDeque::new();
        let mut diagnostics = Vec::new();
        dispatch_with_diagnostics(
            Request {
                id: "one".into(),
                command,
            },
            &InertFactory,
            &mut slots,
            &mut outgoing,
            &interval,
            false,
            FailureNoteLevel::V4,
            false,
            &mut Memory(&mut diagnostics),
        );
        // The `Changed` of the command must not carry the old result:
        // the generation moved before it was emitted.
        assert!(
            outgoing.iter().any(|message| matches!(
                message,
                Message::Changed { test, .. } if test.is_none()
            )),
            "the generation change discards the unsent result"
        );
        assert!(
            !outgoing
                .iter()
                .any(|message| matches!(message, Message::Changed { test: Some(_), .. })),
            "no emitted Changed carries the old result"
        );
    }
}

#[derive(Clone, Debug)]
enum SlotAction {
    /// The live worker publishes a coalesced status into its own signal cell.
    Publish {
        failures: u8,
        state: ConnectionState,
    },
    /// The current worker reports an unconfirmed cleanup with its note: the
    /// loop applies the state but never the note. Only the current worker
    /// reports it here; a stale worker's report would take the loop's
    /// documented disconnect-cleanup exception instead.
    CleanupUnconfirmed,
    /// `Connect` at the next generation: dispatch admits it and moves the slot.
    Connect,
    /// `Disconnect` at the next generation.
    Disconnect,
    /// `Connect` at the slot's own generation: dispatch must reject it.
    StaleConnect,
}

/// The slot publishes only the current generation's progress: a stale worker's
/// status never reaches the slot, the current generation never loses its
/// progress (the third failure included), every admitted command is checked
/// against the real dispatch, and the applied fields are the published ones —
/// minus the note of the cleanup-unconfirmed state.
#[tear_pbt::test]
fn tear_slot_publishes_only_current_generation() {
    let publish = gens::tuple((
        gens::u8_range(0..=3),
        gens::one_of([
            gens::constant(ConnectionState::Connecting),
            gens::constant(ConnectionState::Verifying),
            gens::constant(ConnectionState::Connected),
            gens::constant(ConnectionState::Unresponsive),
        ]),
    ))
    .map(|(failures, state)| SlotAction::Publish { failures, state });
    let action = gens::frequency([
        (4, publish),
        (1, gens::constant(SlotAction::CleanupUnconfirmed)),
        (2, gens::constant(SlotAction::Connect)),
        (1, gens::constant(SlotAction::Disconnect)),
        (1, gens::constant(SlotAction::StaleConnect)),
    ]);
    property(gens::vec(action, 0..=12), |cx, actions| {
        thread::scope(|scope| {
            let canceled = Arc::new(AtomicBool::new(false));
            let worker = Worker {
                generation: 0,
                request: "connect".into(),
                signals: Signals {
                    canceled: canceled.clone(),
                    probe: Arc::new(AtomicBool::new(false)),
                    state: Arc::new(Mutex::new(None)),
                    exit: Arc::new(ExitRequested::new(worker::CLEANUP_BUDGET)),
                },
                #[cfg(target_os = "linux")]
                evidence: Arc::new(std::sync::OnceLock::new()),
                // The inert stand-in: `Worker.thread` only ever joins it, and
                // nothing here runs the engine loop that would.
                thread: scope.spawn(|| Finished {
                    state: ConnectionState::Off,
                    error: None,
                    step: None,
                    conflict: None,
                }),
            };
            let mut slots: BTreeMap<String, Slot<'_>> = BTreeMap::from([(
                "one".into(),
                Slot {
                    profile: profile("one"),
                    generation: 0,
                    state: ConnectionState::Off,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                    test: None,
                    #[cfg(target_os = "linux")]
                    evidence_terminal: None,
                    interval: ProbeClock::new(Duration::from_secs(10)),
                    worker: Some(worker),
                    pending: None,
                },
            )]);
            let interval = ProbeClock::new(Duration::from_secs(10));
            let factory = InertFactory;
            let mut diagnostics = Vec::new();
            let mut next_generation = 1_u64;
            // What the cell owes the slot since the last read, and what the
            // slot must hold: the last applied current progress, or the values
            // the real dispatch itself settled for an admitted command.
            let mut unread: Option<Progress> = None;
            let mut settled = (ConnectionState::Off, 0_u32, false, None::<FailureNote>);
            for action in &actions {
                match action {
                    SlotAction::Publish { failures, state } => {
                        let failures = u32::from(*failures);
                        let progress = Progress {
                            state: *state,
                            failures,
                            cleaning: false,
                            failure: (failures > 0).then_some(note()),
                            test: None,
                        };
                        cx.collect("publish");
                        if failures == 3 {
                            cx.collect("third-failure");
                        }
                        let slot = slots.get_mut("one").unwrap();
                        *slot
                            .worker
                            .as_ref()
                            .unwrap()
                            .signals
                            .state
                            .lock()
                            .unwrap_or_else(|error| error.into_inner()) = Some(progress.clone());
                        unread = Some(progress);
                    }
                    SlotAction::CleanupUnconfirmed => {
                        let current = slots.get("one").is_some_and(|slot| {
                            slot.worker
                                .as_ref()
                                .is_some_and(|worker| worker.generation == slot.generation)
                        });
                        if !current {
                            // A stale worker's cleanup report would answer the
                            // loop's disconnect-cleanup exception; the harness
                            // only publishes the current worker's own report.
                            cx.collect("cleanup-stale-skipped");
                        } else {
                            cx.collect("cleanup-unconfirmed");
                            let progress = Progress {
                                state: ConnectionState::CleanupUnconfirmed,
                                failures: 3,
                                cleaning: false,
                                failure: Some(note()),
                                test: None,
                            };
                            let slot = slots.get_mut("one").unwrap();
                            *slot
                                .worker
                                .as_ref()
                                .unwrap()
                                .signals
                                .state
                                .lock()
                                .unwrap_or_else(|error| error.into_inner()) =
                                Some(progress.clone());
                            unread = Some(progress);
                        }
                    }
                    SlotAction::Connect | SlotAction::Disconnect => {
                        let generation = next_generation;
                        next_generation += 1;
                        cx.collect("generation-move");
                        let command = if matches!(action, SlotAction::Connect) {
                            Command::Connect {
                                id: "one".into(),
                                generation,
                                interval: ProbeInterval::TEN,
                                credentials: credentials(),
                            }
                        } else {
                            Command::Disconnect {
                                id: "one".into(),
                                generation,
                            }
                        };
                        let mut outgoing = VecDeque::new();
                        dispatch_with_diagnostics(
                            Request {
                                id: "one".into(),
                                command,
                            },
                            &factory,
                            &mut slots,
                            &mut outgoing,
                            &interval,
                            false,
                            FailureNoteLevel::None,
                            false,
                            &mut Memory(&mut diagnostics),
                        );
                        // The acceptance oracle, per action: dispatch answers
                        // every admitted command with `Accepted` + the slot's
                        // own status (`dispatch.rs` tail), and the slot must
                        // have moved to the requested generation.
                        let answered: Vec<Message> = outgoing.drain(..).collect();
                        prop_assert_eq!(
                            answered.len(),
                            2,
                            "generation: an admitted command answers exactly Accepted + Changed"
                        );
                        let slot = slots.get("one").unwrap();
                        match &answered[..] {
                            [
                                Message::Accepted { id },
                                Message::Changed {
                                    profile_id,
                                    generation: answered_generation,
                                    state,
                                    failures,
                                    cleaning,
                                    failure,
                                    ..
                                },
                            ] => {
                                prop_assert_eq!(
                                    id,
                                    "one",
                                    "generation: the acceptance names the request"
                                );
                                prop_assert_eq!(
                                    profile_id,
                                    "one",
                                    "generation: the status names the profile"
                                );
                                prop_assert_eq!(
                                    *answered_generation,
                                    slot.generation,
                                    "generation: the status carries the moved generation"
                                );
                                prop_assert_eq!(
                                    *state,
                                    slot.state,
                                    "generation: the status carries the settled state"
                                );
                                prop_assert_eq!(
                                    *failures,
                                    slot.failures,
                                    "generation: the status carries the settled failures"
                                );
                                prop_assert_eq!(
                                    *cleaning,
                                    slot.cleaning,
                                    "generation: the status carries the settled cleaning"
                                );
                                prop_assert_eq!(
                                    failure,
                                    &slot.failure,
                                    "generation: the status carries the settled note"
                                );
                            }
                            _ => {
                                panic!("generation: an admitted command answers Accepted + Changed")
                            }
                        }
                        prop_assert_eq!(
                            slot.generation,
                            generation,
                            "generation: the admitted command moved the slot"
                        );
                        // Dispatch itself wrote the slot (it resets the failure
                        // count and moves the generation): take its values as
                        // the new baseline instead of modelling them.
                        settled = (
                            slot.state,
                            slot.failures,
                            slot.cleaning,
                            slot.failure.clone(),
                        );
                    }
                    SlotAction::StaleConnect => {
                        cx.collect("stale-rejected");
                        let before = slots.get("one").unwrap().generation;
                        let mut outgoing = VecDeque::new();
                        dispatch_with_diagnostics(
                            Request {
                                id: "one".into(),
                                command: Command::Connect {
                                    id: "one".into(),
                                    generation: before,
                                    interval: ProbeInterval::TEN,
                                    credentials: credentials(),
                                },
                            },
                            &factory,
                            &mut slots,
                            &mut outgoing,
                            &interval,
                            false,
                            FailureNoteLevel::None,
                            false,
                            &mut Memory(&mut diagnostics),
                        );
                        let answered: Vec<Message> = outgoing.drain(..).collect();
                        let rejected = answered.iter().any(|message| {
                            matches!(
                                message,
                                Message::Failed {
                                    error: ErrorCode::InvalidRequest,
                                    ..
                                }
                            )
                        });
                        prop_assert!(
                            rejected,
                            "generation: a command at the slot's own generation is rejected"
                        );
                        prop_assert_eq!(
                            answered.len(),
                            1,
                            "generation: the rejection answers exactly one failure"
                        );
                        prop_assert_eq!(
                            slots.get("one").unwrap().generation,
                            before,
                            "generation: a rejected command moves nothing"
                        );
                    }
                }
                // The engine's own read of the worker's cell, then the loop's
                // apply of what it publishes: the same `Slot::apply_progress`
                // the `run_with_exit` loop calls.
                let (published, stale) = {
                    let slot = slots.get_mut("one").unwrap();
                    let stale = slot
                        .worker
                        .as_ref()
                        .is_some_and(|worker| worker.generation != slot.generation);
                    (slot.worker_progress(), stale)
                };
                match published {
                    Some(progress) => {
                        prop_assert!(
                            !stale,
                            "generation: a stale worker's progress never reaches the slot"
                        );
                        let expected = unread.take();
                        prop_assert!(
                            expected.is_some(),
                            "generation: a publication always answers a publish"
                        );
                        prop_assert_eq!(
                            progress,
                            expected.unwrap(),
                            "generation: the slot sees exactly what the worker last published"
                        );
                        slots
                            .get_mut("one")
                            .unwrap()
                            .apply_progress(progress.clone());
                        // The applied fields are the published ones — the state
                        // travels without its note only on the cleanup-
                        // unconfirmed state.
                        let slot = slots.get("one").unwrap();
                        prop_assert_eq!(
                            slot.state,
                            progress.state,
                            "generation: the applied state is the published one"
                        );
                        prop_assert_eq!(
                            slot.failures,
                            progress.failures,
                            "generation: the applied failures are the published ones"
                        );
                        prop_assert_eq!(
                            slot.cleaning,
                            progress.cleaning,
                            "generation: the applied cleaning is the published one"
                        );
                        let expected_failure =
                            if progress.state == ConnectionState::CleanupUnconfirmed {
                                None
                            } else {
                                progress.failure.clone()
                            };
                        prop_assert_eq!(
                            slot.failure,
                            expected_failure,
                            "generation: the applied note follows the published state"
                        );
                        settled = (
                            slot.state,
                            slot.failures,
                            slot.cleaning,
                            slot.failure.clone(),
                        );
                        cx.collect("published");
                    }
                    None => {
                        if unread.is_some() {
                            prop_assert!(
                                stale,
                                "generation: the current generation never loses its progress"
                            );
                            cx.collect("stale-dropped");
                            unread = None;
                        }
                        let slot = slots.get("one").unwrap();
                        prop_assert_eq!(
                            (
                                slot.state,
                                slot.failures,
                                slot.cleaning,
                                slot.failure.clone()
                            ),
                            settled,
                            "generation: nothing but the current generation writes the slot"
                        );
                        if settled.1 == 3 {
                            cx.collect("third-failure-held");
                        }
                    }
                }
            }
            let slot = slots.get("one").unwrap();
            prop_assert_eq!(
                slot.failures,
                settled.1,
                "generation: the slot keeps the third failure until the next attempt"
            );
        })
    })
    .check();
}
