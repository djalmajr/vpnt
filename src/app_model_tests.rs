//! VPT-125 C4 — property tests (tear-pbt) of the demo queue and of the
//! `Session` behind it, without threads and without real time.
//!
//! The generated action sequences run in process against the real `App`
//! (`dispatch_at`, `snapshot_at`, `begin_quit`, `poll_quit`,
//! `advance_preview_quit`): the demo never leaves this module, so no helper,
//! socket or sleep is involved. The only injected seam is `App::deadline_clock`
//! (`app.rs`), pointed at a thread-local clock the actions move, which lets the
//! quit deadline pass without waiting for it.
//!
//! The oracle is the contract, not a second implementation: every assertion
//! reads what `Snapshot`, the quit results and the demo's own calendar expose
//! before and after one action, and the preview property compares the app with
//! a twin driven by the same actions. See `app_model_tests.md`.

use super::{App, Completion, ConnectionState, DemoPendingQuit, DemoQuitProgress};
use crate::bridge::Command;
use crate::model::Snapshot;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};
// Selective on purpose: `tear_pbt::prelude::*` also exports a `Profile` that
// would collide with the `model::Profile` the `Command` variants carry.
use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

/// The demo's two sample profiles, in the order `App::demo` pushes them.
const PROFILES: [&str; 2] = ["cluster", "office"];
/// The demo quit deadline every property starts with.
const QUIT_BUDGET: Duration = Duration::from_secs(60);
/// Reasons the demo refuses a command with (`App::dispatch_at`).
const REFUSALS: [&str; 6] = [
    "unavailable",
    "profile_busy",
    "not_implemented",
    "unsupported",
    "invalid_profile",
    "not_found",
];

thread_local! {
    /// The wall clock the demo quit deadlines are measured against while a
    /// property runs. The `ExpireDeadline` action moves it past `expires`.
    static DEADLINE_NOW: Cell<Instant> = Cell::new(Instant::now());
    /// The scripted reads the deadline clock makes inside the action now
    /// running, in order: every read pops the next entry, so one call can see
    /// the deadline pass between two of its checks. Empty means every read
    /// falls back to `DEADLINE_NOW`. Thread-local, and cleared at the start of
    /// every action, so it never leaks across actions, properties or threads.
    static DEADLINE_SCRIPT: RefCell<VecDeque<Instant>> = const { RefCell::new(VecDeque::new()) };
}

fn controlled_deadline_clock() -> Instant {
    DEADLINE_SCRIPT.with(|script| match script.borrow_mut().pop_front() {
        Some(read) => read,
        None => DEADLINE_NOW.with(|now| now.get()),
    })
}

/// A scheduled completion, by name: `Completion` has no `PartialEq`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Event {
    TunnelReady,
    ProbePassed,
    ProbeFailed,
    Stopped,
    UnexpectedExit,
    CredentialsRejected,
    GatewayTimeout,
}

fn event(completion: Completion) -> Event {
    match completion {
        Completion::TunnelReady => Event::TunnelReady,
        Completion::ProbePassed => Event::ProbePassed,
        Completion::ProbeFailed => Event::ProbeFailed,
        Completion::Stopped => Event::Stopped,
        Completion::UnexpectedExit => Event::UnexpectedExit,
        Completion::CredentialsRejected => Event::CredentialsRejected,
        Completion::GatewayTimeout => Event::GatewayTimeout,
    }
}

/// One profile as the model sees it: what the snapshot shows, the generation
/// the session is at, and the calendar the demo still owes it.
#[derive(Clone, Debug, PartialEq)]
struct Obs {
    state: ConnectionState,
    generation: u64,
    log: Vec<ConnectionState>,
    /// `(event, at, generation)`, in the order `App::scheduled` keeps them.
    calendar: Vec<(Event, Instant, u64)>,
}

fn observe(app: &App) -> Vec<Obs> {
    PROFILES
        .iter()
        .map(|id| {
            let connection = app
                .connections
                .iter()
                .find(|connection| connection.profile.id == *id)
                .unwrap_or_else(|| panic!("the demo keeps {id}"));
            Obs {
                state: connection.session.state(),
                generation: connection.session.generation(),
                log: connection.log.iter().map(|entry| entry.state).collect(),
                calendar: app
                    .scheduled
                    .iter()
                    .filter(|scheduled| scheduled.id == *id)
                    .map(|scheduled| {
                        (
                            event(scheduled.completion),
                            scheduled.at,
                            scheduled.generation,
                        )
                    })
                    .collect(),
            }
        })
        .collect()
}

fn states(snapshot: &Snapshot) -> Vec<ConnectionState> {
    snapshot.vpns.iter().map(|vpn| vpn.state).collect()
}

/// The ids the snapshot shows as active — the selection the quit dialog is
/// built from.
fn selection(snapshot: &Snapshot) -> Vec<String> {
    snapshot
        .vpns
        .iter()
        .filter(|vpn| vpn.state.active())
        .map(|vpn| vpn.profile.id.clone())
        .collect()
}

fn teardowns(obs: &[Obs]) -> Vec<usize> {
    obs.iter()
        .enumerate()
        .filter(|(_, entry)| {
            matches!(
                entry.state,
                ConnectionState::Disconnecting | ConnectionState::CleanupUnconfirmed
            )
        })
        .map(|(index, _)| index)
        .collect()
}

fn index_of(id: &str) -> usize {
    PROFILES
        .iter()
        .position(|profile| *profile == id)
        .unwrap_or_else(|| panic!("the demo knows {id}"))
}

/// The calendar entries one action consumed.
fn drained(before: &[Obs], after: &[Obs], index: usize) -> Vec<(Event, Instant, u64)> {
    before[index]
        .calendar
        .iter()
        .filter(|entry| !after[index].calendar.contains(entry))
        .copied()
        .collect()
}

/// How the confirmation the model sent to `begin_quit` differs from the
/// selection the snapshot showed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum QuitKind {
    /// No confirmation at all: the dialog has not answered.
    None,
    /// The exact ids of the selection.
    Exact,
    /// Ids that differ from the selection.
    Wrong,
}

#[derive(Clone, Debug)]
enum Action {
    /// Move the demo clock forward.
    Tick(u16),
    Connect {
        profile: usize,
    },
    Disconnect {
        profile: usize,
    },
    Toggle {
        profile: usize,
    },
    Reconnect {
        profile: usize,
    },
    Probe {
        profile: usize,
    },
    DisconnectAll,
    /// `snapshot_at` at the current simulated time.
    Snapshot,
    /// `begin_quit` while the dialog has not answered.
    QuitNone,
    /// `begin_quit` with the exact ids the snapshot shows.
    QuitExact,
    /// `begin_quit` with a confirmation that differs from the selection.
    QuitWrong,
    /// `poll_quit` on the pending quit the app holds.
    PollQuit,
    /// `advance_preview_quit` on the pending quit the app holds.
    AdvancePreview,
    /// Move the deadline clock past `expires`, or back inside it.
    ExpireDeadline(bool),
    /// `begin_quit` while the deadline clock passes inside the call: the
    /// scripted clock reads inside the deadline at the entry check and past
    /// `expires` at the per-target check.
    ExpireDeadlineMidQuit,
}

/// The demo commands the queue generates: the connection ones, with no cancel
/// variant in the bridge to generate.
fn command_of(action: &Action) -> Option<Command> {
    match action {
        Action::Connect { profile } => Some(Command::Connect {
            id: PROFILES[*profile].into(),
        }),
        Action::Disconnect { profile } => Some(Command::Disconnect {
            id: PROFILES[*profile].into(),
        }),
        Action::Toggle { profile } => Some(Command::Toggle {
            id: PROFILES[*profile].into(),
        }),
        Action::Reconnect { profile } => Some(Command::Reconnect {
            id: PROFILES[*profile].into(),
        }),
        Action::Probe { profile } => Some(Command::Probe {
            id: PROFILES[*profile].into(),
        }),
        Action::DisconnectAll => Some(Command::DisconnectAll {}),
        _ => None,
    }
}

fn profile_gen() -> tear_pbt::gens::Gen<usize> {
    gens::one_of([gens::constant(0usize), gens::constant(1usize)])
}

fn tick_gen() -> tear_pbt::gens::Gen<Action> {
    gens::u16_range(0..=900).map(Action::Tick)
}

fn action_gen() -> tear_pbt::gens::Gen<Action> {
    gens::frequency([
        (
            4,
            profile_gen().map(|index| Action::Connect { profile: index }),
        ),
        (
            3,
            profile_gen().map(|index| Action::Disconnect { profile: index }),
        ),
        (
            2,
            profile_gen().map(|index| Action::Toggle { profile: index }),
        ),
        (
            2,
            profile_gen().map(|index| Action::Reconnect { profile: index }),
        ),
        (
            1,
            profile_gen().map(|index| Action::Probe { profile: index }),
        ),
        (1, gens::constant(Action::DisconnectAll)),
        (2, gens::constant(Action::Snapshot)),
        (4, tick_gen()),
        (2, gens::constant(Action::QuitNone)),
        (3, gens::constant(Action::QuitExact)),
        (2, gens::constant(Action::QuitWrong)),
        (3, gens::constant(Action::PollQuit)),
        (1, gens::constant(Action::AdvancePreview)),
        (
            1,
            gens::one_of([
                gens::constant(Action::ExpireDeadline(true)),
                gens::constant(Action::ExpireDeadline(false)),
            ]),
        ),
        // No random weight for `ExpireDeadlineMidQuit` on purpose: the two
        // published replay tokens record this generator's shape, and a new
        // variant would widen it and invalidate them (ReplayMismatch). The
        // pinned example below carries the discriminating case.
    ])
}

/// A confirmation that is not the selection: it differs from what the snapshot
/// showed in both directions when there is more than one target — one dropped,
/// one id the demo does not have added — and by an extra id when the selection
/// is a single profile.
fn wrong_confirmation(ids: &[String]) -> Vec<String> {
    let mut wrong: Vec<String> = if ids.len() > 1 {
        ids.iter().skip(1).cloned().collect()
    } else {
        ids.to_vec()
    };
    wrong.push("absent".into());
    wrong
}

/// The demo queue: connect, disconnect, toggle, reconnect, probe and the
/// simulated calendar run in order, and the quit contract holds over them.
///
/// Invariants, after every action:
///
/// 1. a profile's generation never decreases, and no calendar entry outlives
///    the generation it was scheduled at;
/// 2. a stale scheduled completion changes nothing: when an action consumes
///    only entries of an older generation, the state and the log stay as they
///    were;
/// 3. at most one operation per profile in flight: the same completion is never
///    scheduled twice for one generation, and a pending quit names each profile
///    at most once;
/// 4. `begin_quit` asks for the selection when it has none or a wrong one and
///    stops nothing in that case; the exact confirmation returns `Waiting`
///    whose stops are the selection plus the teardowns already in flight, each
///    at the generation the app is at;
/// 5. `poll_quit` concludes only when every stop is Off at its recorded
///    generation, nothing is active and no teardown remains;
/// 6. past `expires` on the deadline clock both quit calls return
///    `Err("backend_unavailable")` and change nothing, and inside it they never
///    refuse.
#[tear_pbt::test]
fn tear_demo_queue_order_and_generations() {
    property(gens::vec(action_gen(), 0..=16), |cx, actions| {
        let base = Instant::now();
        let expires = base + QUIT_BUDGET;
        let mut sim = base;
        let mut app = App::demo();
        app.deadline_clock = controlled_deadline_clock;
        DEADLINE_NOW.with(|now| now.set(base));
        DEADLINE_SCRIPT.with(|script| script.borrow_mut().clear());
        let mut expired = false;
        // The pending quit the app holds, and what the last quit call answered.
        let mut pending: Option<DemoPendingQuit> = None;
        // What the last quit call answered, and the selection or the pending
        // stops it was asked about.
        type Quit = (
            Result<DemoQuitProgress, &'static str>,
            Vec<String>,
            QuitKind,
        );
        type Proof = (Result<bool, &'static str>, Vec<(String, u64)>);
        let mut quit: Option<Quit> = None;
        let mut polled: Option<(Result<bool, &'static str>, DemoPendingQuit)> = None;
        let mut advanced: Option<Proof> = None;
        for action in &actions {
            // A scripted clock never survives the action that set it,
            // whatever that action consumed of it.
            DEADLINE_SCRIPT.with(|script| script.borrow_mut().clear());
            let before_snapshot = app.snapshot_at(sim);
            let before = observe(&app);
            let before_states = states(&before_snapshot);
            match action {
                Action::Tick(millis) => sim += Duration::from_millis(u64::from(*millis)),
                Action::ExpireDeadline(past) => {
                    expired = *past;
                    DEADLINE_NOW.with(|now| {
                        now.set(if *past {
                            expires + Duration::from_millis(1)
                        } else {
                            base
                        })
                    });
                    cx.collect(if *past {
                        "deadline-past"
                    } else {
                        "deadline-inside"
                    });
                }
                Action::Snapshot => cx.collect("snapshot"),
                Action::QuitNone | Action::QuitExact | Action::QuitWrong => {
                    let ids = selection(&before_snapshot);
                    let confirmed: Option<Vec<String>> = match action {
                        Action::QuitNone => None,
                        Action::QuitExact => Some(ids.clone()),
                        _ => Some(wrong_confirmation(&ids)),
                    };
                    let kind = match action {
                        Action::QuitNone => QuitKind::None,
                        Action::QuitExact => QuitKind::Exact,
                        _ => QuitKind::Wrong,
                    };
                    quit = Some((
                        app.begin_quit(confirmed.as_deref(), sim, expires),
                        ids,
                        kind,
                    ));
                }
                Action::PollQuit => match pending.clone() {
                    Some(held) => polled = Some((app.poll_quit(&held, sim, expires), held)),
                    None => cx.collect("no-pending"),
                },
                Action::AdvancePreview => match pending.clone() {
                    Some(held) => {
                        let stops = held.stops.clone();
                        advanced = Some((app.advance_preview_quit(&held, sim, expires), stops));
                    }
                    None => cx.collect("no-pending"),
                },
                Action::ExpireDeadlineMidQuit => {
                    let ids = selection(&before_snapshot);
                    if ids.is_empty() {
                        cx.collect("midquit-no-selection");
                    } else {
                        cx.collect("midquit");
                        // The entry check reads inside the deadline; the
                        // per-target check reads past it, inside one call.
                        DEADLINE_SCRIPT.with(|script| {
                            script
                                .borrow_mut()
                                .extend([base, expires + Duration::from_millis(1)]);
                        });
                        expired = true;
                        quit = Some((
                            app.begin_quit(Some(&ids), sim, expires),
                            ids,
                            QuitKind::Exact,
                        ));
                        // The call saw the deadline pass: keep the clock past
                        // for the actions that follow, as the flag says.
                        DEADLINE_NOW.with(|now| now.set(expires + Duration::from_millis(1)));
                    }
                }
                action => {
                    let command =
                        command_of(action).expect("the remaining actions carry a command");
                    match app.dispatch_at(command, sim) {
                        Ok(_) => cx.collect("dispatched"),
                        Err(error) => {
                            cx.collect("dispatch-refused");
                            prop_assert!(
                                REFUSALS.contains(&error),
                                "dispatch: the demo refuses a command for a known reason"
                            );
                        }
                    }
                }
            }
            let after_snapshot = app.snapshot_at(sim);
            let after = observe(&app);
            let after_states = states(&after_snapshot);
            // 1. generations move forward, and the calendar stays inside them.
            // 3. one operation per profile in flight.
            for index in 0..PROFILES.len() {
                prop_assert!(
                    after[index].generation >= before[index].generation,
                    "generation: a profile's generation never goes back"
                );
                prop_assert!(
                    after[index]
                        .calendar
                        .iter()
                        .all(|entry| entry.2 <= after[index].generation),
                    "generation: no calendar entry outlives its generation"
                );
                let mut seen = BTreeSet::new();
                for entry in &after[index].calendar {
                    prop_assert!(
                        seen.insert(*entry),
                        "queue: the same completion is never scheduled twice"
                    );
                }
            }
            // 2. a stale scheduled completion changes nothing.
            let moves_the_generation = !matches!(
                action,
                Action::Tick(_)
                    | Action::Snapshot
                    | Action::QuitNone
                    | Action::QuitWrong
                    | Action::PollQuit
                    | Action::AdvancePreview
                    | Action::ExpireDeadline(_)
            );
            if !moves_the_generation {
                for index in 0..PROFILES.len() {
                    let consumed = drained(&before, &after, index);
                    if consumed.is_empty() {
                        continue;
                    }
                    if consumed
                        .iter()
                        .all(|entry| entry.2 != before[index].generation)
                    {
                        cx.collect("stale-ignored");
                        prop_assert_eq!(
                            after[index].state,
                            before[index].state,
                            "queue: a stale scheduled completion never moves the state"
                        );
                        prop_assert_eq!(
                            after[index].log,
                            before[index].log,
                            "queue: a stale scheduled completion appends nothing"
                        );
                    } else {
                        cx.collect("fresh-completion");
                    }
                }
            }
            // 4., 5. and 6. the quit contract.
            if let Some((result, ids, kind)) = &quit {
                // The confirmation decides the answer before its content is
                // read: only the exact one requests the simulated disconnects.
                let refused = matches!(result, Err("backend_unavailable"));
                match kind {
                    QuitKind::Exact if !ids.is_empty() && !refused => prop_assert!(
                        matches!(result, Ok(DemoQuitProgress::Waiting(_))),
                        "quit: the exact confirmation requests the disconnects"
                    ),
                    QuitKind::None | QuitKind::Wrong if !ids.is_empty() => prop_assert!(
                        !matches!(result, Ok(DemoQuitProgress::Waiting(_))),
                        "quit: a missing or a wrong confirmation stops nothing"
                    ),
                    _ => {}
                }
                match result {
                    Err("backend_unavailable") => {
                        prop_assert!(
                            expired,
                            "quit: only a past deadline refuses, never inside it"
                        );
                        cx.collect("quit-refused");
                        prop_assert_eq!(
                            &after_states,
                            &before_states,
                            "quit: a refused quit changes nothing"
                        );
                        prop_assert_eq!(
                            &observe(&app),
                            &before,
                            "quit: a refused quit reschedules nothing"
                        );
                    }
                    Err(other) => panic!("quit: the only refusal is the deadline, got {other}"),
                    Ok(DemoQuitProgress::Ready) => {
                        cx.collect("quit-ready");
                        prop_assert!(!expired, "quit: inside the deadline never refuses");
                        prop_assert!(
                            selection(&after_snapshot).is_empty(),
                            "quit: Ready with an active session"
                        );
                        prop_assert!(
                            teardowns(&after).is_empty(),
                            "quit: Ready with a teardown in flight"
                        );
                        prop_assert_eq!(
                            &after_states,
                            &before_states,
                            "quit: Ready requests nothing"
                        );
                    }
                    Ok(DemoQuitProgress::NeedsConfirmation(targets)) => {
                        cx.collect("quit-confirm");
                        prop_assert!(!expired, "quit: inside the deadline never refuses");
                        prop_assert!(
                            !ids.is_empty(),
                            "quit: the confirmation names the selection"
                        );
                        let named: Vec<&str> =
                            targets.iter().map(|target| target.id.as_str()).collect();
                        prop_assert_eq!(
                            named,
                            ids.iter().map(String::as_str).collect::<Vec<_>>(),
                            "quit: the dialog re-asks the selection the snapshot showed"
                        );
                        prop_assert_eq!(
                            &after_states,
                            &before_states,
                            "quit: an unanswered quit stops nothing"
                        );
                        prop_assert_eq!(
                            &observe(&app),
                            &before,
                            "quit: an unanswered quit schedules nothing"
                        );
                    }
                    Ok(DemoQuitProgress::Waiting(held)) => {
                        cx.collect("quit-waiting");
                        prop_assert!(!expired, "quit: inside the deadline never refuses");
                        let mut expected: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
                        for index in teardowns(&before) {
                            prop_assert!(
                                expected.insert(PROFILES[index]),
                                "quit: a teardown is awaited once"
                            );
                        }
                        let mut named: BTreeSet<&str> = BTreeSet::new();
                        for (id, generation) in &held.stops {
                            prop_assert!(
                                named.insert(id.as_str()),
                                "quit: one pending stop per profile"
                            );
                            let index = index_of(id);
                            prop_assert_eq!(
                                *generation,
                                after[index].generation,
                                "quit: the stop is recorded at the generation the app is at"
                            );
                            prop_assert_eq!(
                                after[index].state,
                                ConnectionState::Disconnecting,
                                "quit: a recorded stop is disconnecting"
                            );
                        }
                        prop_assert_eq!(
                            named,
                            expected,
                            "quit: the stops are the selection plus the teardowns in flight"
                        );
                        pending = Some(held.clone());
                    }
                }
                quit = None;
            }
            if let Some((result, held)) = &polled {
                match result {
                    Err("backend_unavailable") => {
                        prop_assert!(
                            expired,
                            "quit: only a past deadline refuses, never inside it"
                        );
                        cx.collect("poll-refused");
                        prop_assert_eq!(
                            &after_states,
                            &before_states,
                            "quit: a refused poll changes nothing"
                        );
                        prop_assert_eq!(
                            &observe(&app),
                            &before,
                            "quit: a refused poll reschedules nothing"
                        );
                    }
                    Err(other) => {
                        panic!("poll_quit: the only refusal is the deadline, got {other}")
                    }
                    Ok(true) => {
                        cx.collect("quit-concluded");
                        prop_assert!(!expired, "quit: inside the deadline never refuses");
                        for (id, generation) in &held.stops {
                            let index = index_of(id);
                            prop_assert_eq!(
                                after[index].state,
                                ConnectionState::Off,
                                "quit: a concluded quit leaves every stop Off"
                            );
                            prop_assert_eq!(
                                after[index].generation,
                                *generation,
                                "quit: a concluded quit keeps the recorded generation"
                            );
                        }
                        prop_assert!(
                            selection(&after_snapshot).is_empty(),
                            "quit: a concluded quit leaves nothing active"
                        );
                        prop_assert!(
                            teardowns(&after).is_empty(),
                            "quit: a concluded quit leaves no teardown pending"
                        );
                    }
                    Ok(false) => {
                        cx.collect("quit-pending");
                        prop_assert!(
                            !expired,
                            "quit: inside the deadline never refuses, even pending"
                        );
                    }
                }
                polled = None;
            }
            if let Some((result, stops)) = &advanced {
                match result {
                    Ok(concluded) => {
                        cx.collect(if *concluded {
                            "preview-concluded"
                        } else {
                            "preview-pending"
                        });
                        prop_assert!(!expired, "quit: inside the deadline never refuses");
                        if *concluded {
                            for (id, generation) in stops {
                                let index = index_of(id);
                                prop_assert_eq!(
                                    after[index].state,
                                    ConnectionState::Off,
                                    "quit: an advanced quit leaves every stop Off"
                                );
                                prop_assert_eq!(
                                    after[index].generation,
                                    *generation,
                                    "quit: an advanced quit keeps the recorded generation"
                                );
                            }
                            prop_assert!(
                                selection(&after_snapshot).is_empty(),
                                "quit: an advanced quit leaves nothing active"
                            );
                            prop_assert!(
                                teardowns(&after).is_empty(),
                                "quit: an advanced quit leaves no teardown pending"
                            );
                        }
                    }
                    Err("backend_unavailable") => {
                        cx.collect("preview-refused");
                        if !expired {
                            // No calendar for a stop: the simulation refuses and
                            // keeps the session as it was.
                            prop_assert_eq!(
                                &after_states,
                                &before_states,
                                "quit: a refused advance changes nothing"
                            );
                            prop_assert_eq!(
                                &observe(&app),
                                &before,
                                "quit: a refused advance reschedules nothing"
                            );
                        }
                    }
                    Err(other) => {
                        panic!(
                            "advance_preview_quit: the only refusal is the deadline, got {other}"
                        )
                    }
                }
                advanced = None;
            }
        }
    })
    // The discriminating case for the stale calendar: a reconnect moves the
    // generation while the first attempt's completions are still scheduled, so
    // both of them land on a newer session and must be ignored. Pinned, so the
    // planted defect fails before the random phase (README).
    .example(vec![
        Action::Connect { profile: 0 },
        Action::Tick(50),
        Action::Reconnect { profile: 0 },
        Action::Tick(650),
        Action::Tick(50),
        Action::Tick(350),
        Action::Tick(50),
    ])
    // The discriminating case for the concluded proof: a quit that stopped the
    // only target it was given concludes only while nothing else is up, so a
    // session connected after the quit keeps the proof from concluding.
    .example(vec![
        Action::Connect { profile: 1 },
        Action::Tick(1200),
        Action::QuitExact,
        Action::Tick(300),
        Action::Connect { profile: 0 },
        Action::PollQuit,
    ])
    // The discriminating case for the per-target deadline check: the clock
    // passes inside `begin_quit`, so the entry check sees inside the deadline
    // and the per-target check refuses with the state unchanged. Pinned, so
    // the suppression at the per-target check fails before the random phase
    // (README).
    .example(vec![
        Action::Connect { profile: 0 },
        Action::Tick(1200),
        Action::ExpireDeadlineMidQuit,
    ])
    // The discriminating case for the `poll_quit` deadline check: the clock is
    // past when the poll runs while the pending stop is still in flight, so
    // the poll refuses instead of collecting the pending case.
    .example(vec![
        Action::Connect { profile: 0 },
        Action::Tick(1200),
        Action::QuitExact,
        Action::ExpireDeadline(true),
        Action::PollQuit,
    ])
    .check();
}

/// The preview advance is the live path with the clock stepped: it never waits
/// and it agrees with `snapshot_at` up to the same simulated time followed by
/// `poll_quit`, on a twin driven by the same actions.
#[tear_pbt::test]
fn tear_preview_advance_equals_stepping_the_clock() {
    let setup = gens::vec(
        gens::frequency([
            (
                4,
                profile_gen().map(|index| Action::Connect { profile: index }),
            ),
            (
                3,
                profile_gen().map(|index| Action::Disconnect { profile: index }),
            ),
            (
                2,
                profile_gen().map(|index| Action::Toggle { profile: index }),
            ),
            (
                2,
                profile_gen().map(|index| Action::Reconnect { profile: index }),
            ),
            (
                1,
                profile_gen().map(|index| Action::Probe { profile: index }),
            ),
            (2, gens::constant(Action::Snapshot)),
            (4, tick_gen()),
        ]),
        0..=8,
    );
    property((setup, gens::bool()), |cx, (setup, quit)| {
        let base = Instant::now();
        let expires = base + QUIT_BUDGET;
        let mut sim = base;
        let mut apps = [App::demo(), App::demo()];
        for app in &mut apps {
            app.deadline_clock = controlled_deadline_clock;
        }
        DEADLINE_NOW.with(|now| now.set(base));
        DEADLINE_SCRIPT.with(|script| script.borrow_mut().clear());
        for action in &setup {
            if let Action::Tick(millis) = action {
                sim += Duration::from_millis(u64::from(*millis));
                continue;
            }
            if command_of(action).is_none() {
                continue;
            }
            for app in &mut apps {
                let command = command_of(action).expect("a connection command");
                match app.dispatch_at(command, sim) {
                    Ok(_) => {}
                    Err(error) => prop_assert!(
                        REFUSALS.contains(&error),
                        "dispatch: the demo refuses a command for a known reason"
                    ),
                }
            }
        }
        if !quit {
            cx.collect("no-quit");
            return;
        }
        let ids = selection(&apps[0].snapshot_at(sim));
        if ids.is_empty() {
            cx.collect("no-selection");
            return;
        }
        let live = apps[0].begin_quit(Some(&ids), sim, expires);
        let twin = apps[1].begin_quit(Some(&ids), sim, expires);
        prop_assert_eq!(
            &live,
            &twin,
            "quit: the two demos answer the same selection alike"
        );
        let DemoQuitProgress::Waiting(held) =
            live.expect("the exact confirmation of a non-empty selection waits")
        else {
            cx.collect("quit-not-waiting");
            return;
        };
        let before = observe(&apps[0]);
        // The stop time the model expects: the latest scheduled `Stopped` of
        // the pending stops, read from the calendar the app held before the
        // advance — never from what the advance consumed, or the oracle would
        // follow the implementation to a wrong `at`. A stop without a
        // scheduled completion is the one refusal the advance makes.
        let mut step_to: Option<Instant> = None;
        let mut uncallable = false;
        for (id, generation) in &held.stops {
            let index = index_of(id);
            match before[index]
                .calendar
                .iter()
                .filter(|(entry, _, entry_generation)| {
                    *entry == Event::Stopped && *entry_generation == *generation
                })
                .map(|(_, entry_at, _)| *entry_at)
                .max()
            {
                Some(stop_at) => step_to = Some(step_to.map_or(stop_at, |prev| prev.max(stop_at))),
                None => uncallable = true,
            }
        }
        let advanced = apps[0].advance_preview_quit(&held, sim, expires);
        let Some(step_to) = step_to.filter(|_| !uncallable) else {
            prop_assert!(
                matches!(advanced, Err("backend_unavailable")),
                "preview: a stop without a scheduled completion is refused"
            );
            cx.collect("preview-refused");
            prop_assert_eq!(
                observe(&apps[0]),
                before,
                "preview: a refused advance changes nothing"
            );
            return;
        };
        let stepped = apps[1].snapshot_at(step_to);
        let polled = apps[1].poll_quit(&held, step_to, expires);
        match (&advanced, &polled) {
            (Ok(concluded), Ok(other)) => {
                cx.collect(if *concluded {
                    "preview-concluded"
                } else {
                    "preview-pending"
                });
                prop_assert_eq!(
                    concluded,
                    other,
                    "preview: advancing the clock is stepping it, then polling"
                );
            }
            // The calendar the model read completes every stop and the
            // deadline never passes in this property, so any refusal here is
            // a divergence, not the contract's refusal.
            (advanced, polled) => panic!(
                "preview: the calendar completes every stop, got advanced={advanced:?}, polled={polled:?}"
            ),
        }
        prop_assert_eq!(
            observe(&apps[0]),
            observe(&apps[1]),
            "preview: the advanced demo and the stepped twin end alike"
        );
        // The advanced app's snapshot is the stepped twin's snapshot: the
        // `Snapshot` itself has no `PartialEq`, so the states its vpns show
        // are compared — the view the UI reads at the same simulated time.
        prop_assert_eq!(
            states(&apps[0].snapshot_at(step_to)),
            states(&stepped),
            "preview: the advanced demo's snapshot is the stepped twin's snapshot"
        );
    })
    // The discriminating case for the advance's stop time: the pending stop
    // completes 200 ms after `begin_quit`, so the expected `at` comes from the
    // calendar the model read before the advance — stepping to the caller's
    // time instead would leave the stop in flight and the proof unconcluded.
    .example((vec![Action::Connect { profile: 0 }, Action::Tick(1200)], true))
    .check();
}
