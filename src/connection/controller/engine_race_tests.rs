//! Real-thread race test of the engine loop, with a fake `Factory`.
//!
//! Two emitter threads fire `Connect`/`Disconnect` at one or two profiles
//! against the real `run` loop, behind a barrier before each round, while the
//! worker threads run. The `Factory` records one global order of `create`,
//! `start` and `cleanup` per attempt, and `tear_pbt` generates the two
//! scripts and the failures of each attempt. The invariants must hold in
//! every interleaving:
//!
//! - no two live attempts of the same profile: a new `create` only after
//!   the previous attempt's `cleanup` returned;
//! - every command gets exactly one dispatch answer (`Accepted` or
//!   `Failed`); an admitted command may then get one worker-outcome
//!   `Failed`, and never a second `Accepted`;
//! - `Changed` generations never go backwards, and a live state
//!   (`Verifying`/`Connected`/`Unresponsive`) is only published for the
//!   generation of the last accepted `Connect` — the documented
//!   disconnect-cleanup exception publishes a stale worker's state only as
//!   `CleanupUnconfirmed`, never a live state (`engine.rs` `worker_progress`);
//! - at the end every attempt was cleaned exactly once and the engine
//!   returned.
//!
//! The thread interleaving does not repeat from the seed: the seed fixes the
//! scripts and the failures, not the order the threads take. A failure
//! prints the global order recorded, which is what the case can be read from.
//!
//! The patience is only a hang bound, like `PATIENCE` in
//! `src/update/install/tests/stage.rs`. The default round runs few cases
//! (`.runs(10)`); the long round is `PBT_MAX_RUNS=2000`. Shrinking is off:
//! a failing case is reported with its global order, and a hang must not
//! pay the patience again for every shrink trial.

use super::*;
use std::sync::{
    Barrier, Mutex as StdMutex,
    atomic::{AtomicU64, Ordering as AtomicOrdering},
    mpsc,
};
use tear_pbt::{gens, property};

/// 120 s: only a hang bound, never an ordering device.
const PATIENCE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailKind {
    Ok,
    StartFail,
    ReadyFail,
}

#[derive(Clone, Copy, Debug)]
struct Plan {
    fail: FailKind,
    cleanup_retry: bool,
    /// The attempt stays in `start` for a while, so a replacement can be
    /// dispatched while it is still live.
    slow_start: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogKind {
    Create,
    Start,
    CleanupBegin,
    CleanupEnd,
}

#[derive(Clone, Debug)]
struct LogEvent {
    profile: String,
    generation: u64,
    kind: LogKind,
}

type GlobalLog = Arc<StdMutex<Vec<LogEvent>>>;

fn log(log: &GlobalLog, profile: &str, generation: u64, kind: LogKind) {
    log.lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(LogEvent {
            profile: profile.to_string(),
            generation,
            kind,
        });
}

fn dump(log: &GlobalLog) -> String {
    let events = log.lock().unwrap_or_else(|error| error.into_inner());
    events
        .iter()
        .enumerate()
        .map(|(i, event)| {
            format!(
                "{i}: {:?} {} generation {}",
                event.kind, event.profile, event.generation
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct RaceFactory {
    log: GlobalLog,
    plans: Arc<StdMutex<std::collections::HashMap<(String, u64), Plan>>>,
}

impl Factory for RaceFactory {
    type Attempt = RaceAttempt;

    fn create(
        &self,
        profile: Profile,
        _uid: u32,
        generation: u64,
        _credentials: Credentials,
        _canceled: Arc<AtomicBool>,
    ) -> Self::Attempt {
        log(&self.log, &profile.id, generation, LogKind::Create);
        let plan = self
            .plans
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(profile.id.clone(), generation))
            .copied()
            .unwrap_or(Plan {
                fail: FailKind::Ok,
                cleanup_retry: false,
                slow_start: false,
            });
        RaceAttempt {
            log: self.log.clone(),
            profile_id: profile.id,
            generation,
            plan,
            cleanup_calls: 0,
        }
    }

    fn idle(&self) -> bool {
        true
    }
}

struct RaceAttempt {
    log: GlobalLog,
    profile_id: String,
    generation: u64,
    plan: Plan,
    cleanup_calls: usize,
}

impl Attempt for RaceAttempt {
    fn start(&mut self, _canceled: &AtomicBool, _expires: Instant) -> Result<(), Failure> {
        log(&self.log, &self.profile_id, self.generation, LogKind::Start);
        if self.plan.slow_start {
            std::thread::sleep(Duration::from_millis(15));
        }
        if self.plan.fail == FailKind::StartFail {
            return Err(Failure::at(Step::Tunnel));
        }
        Ok(())
    }

    fn ready(&mut self) -> Result<bool, Failure> {
        if self.plan.fail == FailKind::ReadyFail {
            return Err(Failure::at(Step::Tunnel));
        }
        Ok(true)
    }

    fn healthy(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn probe(&mut self, _canceled: &AtomicBool, _timeout: Duration) -> Result<bool, Failure> {
        Ok(true)
    }

    fn cleanup(&mut self) -> bool {
        log(
            &self.log,
            &self.profile_id,
            self.generation,
            LogKind::CleanupBegin,
        );
        self.cleanup_calls += 1;
        if self.plan.cleanup_retry && self.cleanup_calls == 1 {
            return false;
        }
        log(
            &self.log,
            &self.profile_id,
            self.generation,
            LogKind::CleanupEnd,
        );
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

#[derive(Clone, Debug, PartialEq, Eq)]
enum RaceCommand {
    Connect,
    Disconnect,
}

#[derive(Clone, Debug)]
struct ScriptCommand {
    profile: usize,
    command: RaceCommand,
    plan: Plan,
}

/// What an emitter sent, by request id: the answer scan needs the command
/// behind each `Accepted`.
type Sent = Arc<StdMutex<std::collections::HashMap<String, (String, u64, RaceCommand)>>>;

/// The ids the engine has answered, so an emitter can pace its next round on
/// a real answer instead of on a sleep.
type Answered = Arc<(
    StdMutex<std::collections::HashSet<String>>,
    std::sync::Condvar,
)>;

/// One barrier wait per round, then one command when the script has one.
/// Both emitters wait every round, so a short script still releases the
/// other one.
#[allow(
    clippy::too_many_arguments,
    reason = "the shared state of the two emitters travels with the round"
)]
fn dispatch_script(
    script: Vec<ScriptCommand>,
    rounds: usize,
    barrier: Arc<Barrier>,
    sender: mpsc::SyncSender<Request>,
    generations: Arc<[AtomicU64; 2]>,
    plans: Arc<StdMutex<std::collections::HashMap<(String, u64), Plan>>>,
    sent: Sent,
    answered: Answered,
    deadline: Instant,
    ids: [&str; 2],
) {
    // Both emitters wait at every round's barrier, even after stopping:
    // a partner that left early would hang the other one here.
    let mut stopped = false;
    for round in 0..rounds {
        barrier.wait();
        if stopped {
            continue;
        }
        let Some(command) = script.get(round) else {
            continue;
        };
        let profile_id = ids[command.profile];
        let generation = generations[command.profile].fetch_add(1, AtomicOrdering::SeqCst) + 1;
        plans
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert((profile_id.to_string(), generation), command.plan);
        let request_id = format!("{profile_id}-{generation}");
        sent.lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                request_id.clone(),
                (profile_id.to_string(), generation, command.command.clone()),
            );
        let request = Request {
            id: request_id.clone(),
            command: match command.command {
                RaceCommand::Connect => Command::Connect {
                    id: profile_id.to_string(),
                    generation,
                    interval: crate::preferences::ProbeInterval::TEN,
                    credentials: credentials(),
                },
                RaceCommand::Disconnect => Command::Disconnect {
                    id: profile_id.to_string(),
                    generation,
                },
            },
        };
        if sender.send(request).is_err() {
            // The engine went away: stop sending, keep waiting at the
            // remaining barriers.
            stopped = true;
            continue;
        }
        // Pace on the answer: the next round only fires once this command
        // was answered, so a replacement can arrive while this attempt is
        // still live. No sleep forces any order.
        let (answered_lock, answered_wake) = &*answered;
        let mut answered_set = answered_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while !answered_set.contains(&request_id) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                // The case patience is spent: stop sending, keep waiting
                // at the remaining barriers.
                stopped = true;
                break;
            }
            let (guard, timeout) = answered_wake
                .wait_timeout(answered_set, remaining)
                .unwrap_or_else(|error| error.into_inner());
            answered_set = guard;
            if timeout.timed_out() {
                // No answer within the patience: stop sending, keep
                // waiting at the remaining barriers. The engine patience
                // below records the hang.
                stopped = true;
                break;
            }
        }
    }
}

fn run_case(scripts: (Vec<ScriptCommand>, Vec<ScriptCommand>), violations: &mut Vec<String>) {
    let ids: [&str; 2] = ["one", "two"];
    let log: GlobalLog = Arc::new(StdMutex::new(Vec::new()));
    let plans: Arc<StdMutex<std::collections::HashMap<(String, u64), Plan>>> =
        Arc::new(StdMutex::new(std::collections::HashMap::new()));
    let sent: Sent = Arc::new(StdMutex::new(std::collections::HashMap::new()));
    let (input, requests) = mpsc::sync_channel::<Request>(256);
    let (output, receiver) = mpsc::sync_channel::<Message>(256);
    let factory = RaceFactory {
        log: log.clone(),
        plans: plans.clone(),
    };
    let timing = Timing {
        connect: Duration::from_secs(5),
        probe: Duration::from_secs(1),
        interval: Duration::from_secs(60),
        health: Duration::from_millis(2),
        poll: Duration::from_millis(2),
    };
    let engine = std::thread::spawn(move || {
        run(
            factory,
            501,
            vec![profile("one"), profile("two")],
            requests,
            output,
            timing,
        )
    });
    let messages: Arc<StdMutex<Vec<Message>>> = Arc::new(StdMutex::new(Vec::new()));
    let answered: Answered = Arc::new((
        StdMutex::new(std::collections::HashSet::new()),
        std::sync::Condvar::new(),
    ));
    let collected = messages.clone();
    let answered_reader = answered.clone();
    let reader = std::thread::spawn(move || {
        while let Ok(message) = receiver.recv() {
            if let Message::Accepted { id } | Message::Failed { id, .. } = &message {
                answered_reader
                    .0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .insert(id.clone());
                answered_reader.1.notify_all();
            }
            collected
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(message);
        }
    });
    let rounds = scripts.0.len().max(scripts.1.len());
    // One patience for the whole case: per-round waits would multiply a
    // hang by the number of rounds.
    let deadline = Instant::now() + PATIENCE;
    let barrier = Arc::new(Barrier::new(2));
    let generations = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
    let first = std::thread::spawn({
        let barrier = barrier.clone();
        let generations = generations.clone();
        let plans = plans.clone();
        let sent = sent.clone();
        let answered = answered.clone();
        let sender = input.clone();
        move || {
            dispatch_script(
                scripts.0,
                rounds,
                barrier,
                sender,
                generations,
                plans,
                sent,
                answered,
                deadline,
                ids,
            )
        }
    });
    let second = std::thread::spawn({
        let barrier = barrier.clone();
        let generations = generations.clone();
        let plans = plans.clone();
        let sent = sent.clone();
        let answered = answered.clone();
        let sender = input.clone();
        move || {
            dispatch_script(
                scripts.1,
                rounds,
                barrier,
                sender,
                generations,
                plans,
                sent,
                answered,
                deadline,
                ids,
            )
        }
    });
    let _ = first.join();
    let _ = second.join();
    drop(input);
    while !engine.is_finished() {
        if Instant::now() >= deadline {
            violations.push(format!(
                "engine did not return within {PATIENCE:?}; global order:\n{}",
                dump(&log)
            ));
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if let Err(error) = engine.join() {
        violations.push(format!(
            "engine thread panicked: {error:?}; global order:\n{}",
            dump(&log)
        ));
        return;
    }
    let _ = reader.join();
    // No lock is held while verifying: the checks below call `dump(&log)`,
    // which locks the log again.
    let messages = std::mem::take(&mut *messages.lock().unwrap_or_else(|error| error.into_inner()));
    let sent = std::mem::take(&mut *sent.lock().unwrap_or_else(|error| error.into_inner()));
    // Copied, not taken: `dump` still has to print the order.
    let events = log
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();

    // 1. One live attempt per profile: create only after the previous
    //    cleanup ended, and every attempt cleaned exactly once.
    let mut open: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut creates: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut ends: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for event in events.iter() {
        match event.kind {
            LogKind::Create => {
                let previous = open.insert(event.profile.clone(), event.generation);
                if let Some(previous) = previous {
                    violations.push(format!(
                        "two live attempts of {}: create generation {} while generation {previous} is open; global order:\n{}",
                        event.profile,
                        event.generation,
                        dump(&log)
                    ));
                }
                *creates.entry(event.profile.clone()).or_default() += 1;
            }
            LogKind::Start => {
                if open.get(&event.profile) != Some(&event.generation) {
                    violations.push(format!(
                        "start of {} generation {} with no matching create; global order:\n{}",
                        event.profile,
                        event.generation,
                        dump(&log)
                    ));
                }
            }
            LogKind::CleanupBegin => {
                if open.get(&event.profile) != Some(&event.generation) {
                    violations.push(format!(
                        "cleanup of {} generation {} with no open attempt; global order:\n{}",
                        event.profile,
                        event.generation,
                        dump(&log)
                    ));
                }
            }
            LogKind::CleanupEnd => {
                if open.remove(&event.profile) != Some(event.generation) {
                    violations.push(format!(
                        "cleanup end of {} generation {} without an open attempt; global order:\n{}",
                        event.profile,
                        event.generation,
                        dump(&log)
                    ));
                }
                *ends.entry(event.profile.clone()).or_default() += 1;
            }
        }
    }
    for (profile_id, generation) in &open {
        violations.push(format!(
            "attempt {profile_id} generation {generation} was never cleaned; global order:\n{}",
            dump(&log)
        ));
    }
    if creates != ends {
        violations.push(format!(
            "attempts created {creates:?} but cleaned {ends:?}; global order:\n{}",
            dump(&log)
        ));
    }

    // 2. Exactly one dispatch answer per command: the first `Accepted` or
    //    `Failed` for its id. An admitted command may then get one more
    //    `Failed` when its attempt ends in failure (the worker outcome),
    //    and never a second `Accepted`.
    let mut answers: std::collections::HashMap<String, Vec<&Message>> =
        std::collections::HashMap::new();
    for message in messages.iter() {
        match message {
            Message::Accepted { id } | Message::Failed { id, .. } => {
                answers.entry(id.clone()).or_default().push(message);
            }
            _ => {}
        }
    }
    for (id, list) in &answers {
        let accepted = list
            .iter()
            .filter(|message| matches!(message, Message::Accepted { .. }))
            .count();
        if accepted > 1 {
            violations.push(format!(
                "command {id} accepted {accepted} times; global order:\n{}",
                dump(&log)
            ));
        }
        if list.len() > 2 {
            violations.push(format!(
                "command {id} answered {} times, more than dispatch + outcome; global order:\n{}",
                list.len(),
                dump(&log)
            ));
        }
        if matches!(list[0], Message::Failed { .. }) && list.len() > 1 {
            violations.push(format!(
                "rejected command {id} got a second answer after its dispatch failure; global order:\n{}",
                dump(&log)
            ));
        }
    }
    for id in sent.keys() {
        if !answers.contains_key(id) {
            violations.push(format!(
                "command {id} got no answer; global order:\n{}",
                dump(&log)
            ));
        }
    }

    // 3. Changed generations never go backwards, and a live state is only
    //    published for the last accepted Connect's generation.
    let mut max_generation: std::collections::HashMap<String, u64> =
        std::collections::HashMap::new();
    let mut last_accepted: std::collections::HashMap<String, (RaceCommand, u64)> =
        std::collections::HashMap::new();
    for message in messages.iter() {
        match message {
            Message::Accepted { id } => {
                if let Some((profile_id, generation, command)) = sent.get(id) {
                    last_accepted.insert(profile_id.clone(), (command.clone(), *generation));
                }
            }
            Message::Changed {
                profile_id,
                generation,
                state,
                ..
            } => {
                let previous = max_generation.get(profile_id).copied().unwrap_or(0);
                if *generation < previous {
                    violations.push(format!(
                        "Changed for {profile_id} goes back to generation {generation} after {previous}; global order:\n{}",
                        dump(&log)
                    ));
                }
                max_generation.insert(profile_id.clone(), (*generation).max(previous));
                if matches!(
                    state,
                    ConnectionState::Verifying
                        | ConnectionState::Connected
                        | ConnectionState::Unresponsive
                ) {
                    match last_accepted.get(profile_id) {
                        Some((RaceCommand::Connect, accepted)) if *accepted == *generation => {}
                        other => violations.push(format!(
                            "live state {state:?} of {profile_id} generation {generation} while the last accepted command was {other:?}; global order:\n{}",
                            dump(&log)
                        )),
                    }
                }
            }
            _ => {}
        }
    }
}

#[tear_pbt::test]
fn tear_engine_two_emitters() {
    let command = gens::tuple((
        gens::u8_range(0..=1),
        gens::one_of([
            gens::constant(RaceCommand::Connect),
            gens::constant(RaceCommand::Disconnect),
        ]),
        gens::one_of([
            gens::constant(FailKind::Ok),
            gens::constant(FailKind::StartFail),
            gens::constant(FailKind::ReadyFail),
        ]),
        gens::bool(),
        gens::bool(),
    ))
    .map(
        |(profile, command, fail, cleanup_retry, slow_start)| ScriptCommand {
            profile: profile as usize,
            command,
            plan: Plan {
                fail,
                cleanup_retry,
                slow_start,
            },
        },
    );
    let script = gens::vec(command, 0..=8);
    property(gens::tuple((script.clone(), script)), |cx, scripts| {
        cx.collect("case");
        let mut violations = Vec::new();
        run_case(scripts, &mut violations);
        tear_pbt::prop_assert!(
            violations.is_empty(),
            "engine race invariants broken:\n{}",
            violations.join("\n")
        );
    })
    .runs(10)
    // A hang costs one patience; shrinking would pay it again per trial.
    .max_shrink_trials(0)
    .check();
}
