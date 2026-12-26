//! What an agent needs to know about one VPN: the closed state classes, the
//! `session` summary derived from the snapshot's log, and the bounded wait
//! of `connect`/`reconnect`. Everything here is read from the snapshot the
//! app already sends; nothing asks the app for more.

use super::{
    Exchange, Failure, LONG_TIMEOUT, SHORT_TIMEOUT, SnapshotView, VpnEntry, call, client,
    escape_field, find_vpn, get_snapshot_line, parse_reply, select, snapshot_value,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// How often a wait reads the snapshot again.
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// The tail of the deadline kept for the last read, so that read still has
/// time to be answered without running past the deadline.
const LAST_READ_BUDGET: Duration = Duration::from_millis(100);
/// The app keeps this many log entries per profile and drops the oldest
/// (`transition` in `src/broker/mod.rs`).
const LOG_CAPACITY: usize = 60;
const MAX_WAIT_SECONDS: u64 = 600;

/// The options after the profile in `connect` and `reconnect`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AttemptOptions {
    pub wait: Option<Duration>,
    pub json: bool,
}

impl AttemptOptions {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        const USAGE: &str =
            "Expected vpnt ctl connect|reconnect <profile> [--wait <seconds 1-600>] [--json].";
        let mut options = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--wait" if options.wait.is_none() => {
                    let value = args.next().ok_or(USAGE)?;
                    // `u64::from_str` also takes a leading `+`.
                    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(USAGE);
                    }
                    let seconds = value
                        .parse::<u64>()
                        .ok()
                        .filter(|seconds| (1..=MAX_WAIT_SECONDS).contains(seconds))
                        .ok_or(USAGE)?;
                    options.wait = Some(Duration::from_secs(seconds));
                }
                "--json" if !options.json => options.json = true,
                option if option.starts_with("--") => return Err(USAGE),
                _ => return Err("Provide exactly one profile selector."),
            }
        }
        Ok(options)
    }
}

/// Time as the wait and the session summary see it, injected so no test
/// sleeps or reads the real clock.
pub(super) trait Clock {
    fn now(&self) -> Instant;
    /// Wall clock, in Unix seconds, the unit of the log timestamps.
    fn unix_seconds(&self) -> u64;
    fn sleep(&self, duration: Duration);
}

pub(super) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn unix_seconds(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Class {
    Connected,
    InProgress,
    /// Every other state, one this version does not know included.
    Failed,
}

fn classify(state: &str) -> Class {
    match state {
        "connected" => Class::Connected,
        "connecting" | "awaiting_approval" | "verifying" | "unresponsive" | "reconnecting"
        | "disconnecting" => Class::InProgress,
        _ => Class::Failed,
    }
}

fn failure_code(failure: &Value) -> Option<&str> {
    failure
        .get("code")
        .and_then(Value::as_str)
        .filter(|code| !code.is_empty())
}

/// The closed reason a person has to act, or `None`.
fn needs_person(state: &str, failure: &Value) -> Option<&'static str> {
    match state {
        "awaiting_approval" => return Some("approval"),
        "missing_secret" | "credentials_rejected"
            if failure_code(failure) != Some("approval_not_received") =>
        {
            return Some("credentials");
        }
        "helper_missing" | "missing_program" => return Some("component"),
        _ => {}
    }
    if classify(state) != Class::Failed {
        return None;
    }
    match failure_code(failure) {
        Some("approval_not_received") => Some("approval"),
        Some("policy_reapproval_required") => Some("policy"),
        _ => None,
    }
}

/// The `session` object of one VPN.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Session<'a> {
    connected_since: Option<u64>,
    connected_seconds: Option<u64>,
    last_drop: Option<LastDrop<'a>>,
    needs_person: Option<&'static str>,
}

#[derive(Serialize)]
struct LastDrop<'a> {
    timestamp: u64,
    state: &'a str,
    failure: Option<&'a Value>,
}

/// A log that is absent or not an array reads as empty.
fn entries(log: &Value) -> &[Value] {
    log.as_array().map_or(&[], Vec::as_slice)
}

fn entry_state(entry: &Value) -> Option<&str> {
    entry.get("state").and_then(Value::as_str)
}

fn entry_timestamp(entry: &Value) -> Option<u64> {
    entry.get("timestamp").and_then(Value::as_u64)
}

fn is_up(state: &str) -> bool {
    matches!(state, "connected" | "unresponsive")
}

fn object(value: &Value) -> Option<&Value> {
    value.is_object().then_some(value)
}

impl<'a> Session<'a> {
    fn new(state: &str, failure: &Value, log: &'a Value, now: u64) -> Self {
        let log = entries(log);
        let connected_since = connected_since(state, log);
        Self {
            connected_since,
            // A clock that went back must not produce a negative duration.
            connected_seconds: connected_since.map(|since| now.saturating_sub(since)),
            last_drop: log.iter().rev().find_map(|entry| {
                let state = entry_state(entry)?;
                if state == "off" || classify(state) != Class::Failed {
                    return None;
                }
                Some(LastDrop {
                    timestamp: entry_timestamp(entry)?,
                    state,
                    failure: entry.get("failure").and_then(object),
                })
            }),
            needs_person: needs_person(state, failure),
        }
    }
}

fn connected_since(state: &str, log: &[Value]) -> Option<u64> {
    if !is_up(state) {
        return None;
    }
    let start = log
        .iter()
        .rposition(|entry| !entry_state(entry).is_some_and(is_up))
        .map_or(0, |last_other| last_other + 1);
    // The app dropped what came before a full log's first entry, so a period
    // that reaches it began at an unknown time.
    if start == 0 && log.len() >= LOG_CAPACITY {
        return None;
    }
    log[start..]
        .iter()
        .find(|entry| entry_state(entry) == Some("connected"))
        .and_then(entry_timestamp)
}

/// Adds `session` to each item of `vpns`; the rest of the snapshot is
/// printed as received.
pub(super) fn add_sessions(snapshot: &mut Value, clock: &dyn Clock) -> Result<(), Failure> {
    let now = clock.unix_seconds();
    let Some(vpns) = snapshot.get_mut("vpns").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for vpn in vpns {
        let Some(vpn) = vpn.as_object_mut() else {
            continue;
        };
        let session = {
            let field = |name: &str| vpn.get(name).unwrap_or(&Value::Null);
            serde_json::to_value(Session::new(
                field("state").as_str().unwrap_or_default(),
                field("failure"),
                field("log"),
                now,
            ))
            .map_err(|_| Failure::invalid_response())?
        };
        vpn.insert("session".to_owned(), session);
    }
    Ok(())
}

/// Follows the profile's log to tell a `connected` of the requested attempt
/// from any other one. The snapshot has no attempt number, so this relies on
/// what the app guarantees about its reply (`src/broker/commands.rs`):
///
/// - A `reconnect`, or a `connect` on an inactive profile, enters
///   `reconnecting`/`connecting` before the reply snapshot is built
///   (`submit_with_send` calls `set_state`), and every state change appends
///   one log entry. So an attempt this command started shows that state in
///   the reply, with a new last entry in the log.
/// - A `connect` on an active profile starts nothing and answers with the
///   state that was already there, `connected` included. Its log has no new
///   entry, and no later `connected` belongs to this command.
/// - The reply comes before the helper accepts the attempt. When the helper
///   refuses it, the app puts the previous state back (`Message::Failed` in
///   `src/broker/mod.rs`), so the entry after the start repeats the state
///   before it, and a `connected` there may be the old tunnel.
///
/// When the log cannot prove the attempt, a `connected` does not count. What
/// the snapshot cannot show is another client replacing this attempt while
/// it is still in progress, or starting one between the two exchanges of
/// this command: the helper itself repeats `connecting` and `reconnecting`
/// inside one attempt, so a second start in the log is not evidence of a
/// second attempt.
struct Attempt {
    log: Vec<Value>,
    phase: Phase,
}

enum Phase {
    /// The reply showed a new start; `previous` is the state before it.
    Started {
        previous: String,
    },
    /// The attempt left its first state, and not back to the previous one.
    Underway,
    Unproven,
}

impl Attempt {
    fn requested(before: &VpnEntry, reply: &VpnEntry) -> Self {
        let log = entries(&reply.log).to_vec();
        let new = appended(entries(&before.log), &log).unwrap_or(&[]);
        let started = matches!(reply.state.as_str(), "connecting" | "reconnecting")
            && new.last().and_then(entry_state) == Some(reply.state.as_str());
        let phase = if started {
            let previous = log
                .iter()
                .rev()
                .nth(1)
                .and_then(entry_state)
                .unwrap_or(&before.state)
                .to_owned();
            Phase::Started { previous }
        } else {
            Phase::Unproven
        };
        Self { log, phase }
    }

    fn observe(&mut self, vpn: &VpnEntry) {
        let log = entries(&vpn.log).to_vec();
        match appended(&self.log, &log) {
            // The log restarted: the app or its helper session did too.
            None => self.phase = Phase::Unproven,
            Some(new) => {
                if let (Phase::Started { previous }, Some(first)) = (&self.phase, new.first()) {
                    self.phase = if entry_state(first) == Some(previous.as_str()) {
                        Phase::Unproven
                    } else {
                        Phase::Underway
                    };
                }
            }
        }
        self.log = log;
    }

    fn connected(&self, vpn: &VpnEntry) -> bool {
        classify(&vpn.state) == Class::Connected && matches!(self.phase, Phase::Underway)
    }
}

/// The entries `new` has after the ones it shares with `old`, or `None` when
/// `new` does not continue `old`. Only a full log may have lost its oldest
/// entries.
fn appended<'a>(old: &[Value], new: &'a [Value]) -> Option<&'a [Value]> {
    let droppable = if new.len() >= LOG_CAPACITY {
        old.len()
    } else {
        1
    };
    if old.is_empty() {
        return Some(new);
    }
    (0..droppable).find_map(|dropped| new.strip_prefix(&old[dropped..]))
}

/// How one `connect`/`reconnect` ended.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Requested,
    Connected,
    Failed,
    Timeout,
    NeedsPerson,
}

#[derive(Serialize)]
struct Report<'a> {
    id: &'a str,
    name: &'a str,
    state: &'a str,
    outcome: Outcome,
    failure: Option<&'a Value>,
    session: Session<'a>,
}

/// `connect` and `reconnect`: resolve the selector (refusing demo mode
/// there), send the command once, and with `--wait` follow the attempt by
/// reading snapshots until it ends or the deadline passes.
pub(super) fn run_attempt(
    exchange: &Exchange<'_>,
    clock: &dyn Clock,
    profile: &str,
    line: fn(&str) -> String,
    options: AttemptOptions,
) -> Result<String, Failure> {
    let deadline = options.wait.map(|wait| clock.now() + wait);
    // The whole command shares one deadline: no exchange may outlast it.
    let budget = || match deadline {
        None => Ok(LONG_TIMEOUT),
        Some(deadline) => match deadline.saturating_duration_since(clock.now()) {
            Duration::ZERO => Err(Failure::Io("timed out".to_owned())),
            left => Ok(LONG_TIMEOUT.min(left)),
        },
    };
    let view = SnapshotView::from_value(snapshot_value(exchange, budget()?)?)?;
    if view.demo {
        return Err(Failure::code("demo_mode"));
    }
    let id = select(&view.vpns, profile)?;
    let reply = call(exchange, &line(&id), budget()?)?;
    let mut current =
        SnapshotView::from_value(reply.snapshot.ok_or_else(Failure::invalid_response)?)?;
    let Some(deadline) = deadline else {
        return finish(
            &id,
            find_vpn(&current, &id)?,
            Outcome::Requested,
            options,
            clock,
        );
    };
    let mut attempt = Attempt::requested(find_vpn(&view, &id)?, find_vpn(&current, &id)?);
    loop {
        let vpn = find_vpn(&current, &id)?;
        let left = deadline.saturating_duration_since(clock.now());
        let person = needs_person(&vpn.state, &vpn.failure).is_some();
        let outcome = if attempt.connected(vpn) {
            Some(Outcome::Connected)
        } else if classify(&vpn.state) == Class::Failed {
            Some(if person {
                Outcome::NeedsPerson
            } else {
                Outcome::Failed
            })
        } else if left <= LAST_READ_BUDGET {
            // An approval may still arrive while there is time left.
            Some(if person {
                Outcome::NeedsPerson
            } else {
                Outcome::Timeout
            })
        } else {
            None
        };
        if let Some(outcome) = outcome {
            return finish(&id, vpn, outcome, options, clock);
        }
        clock.sleep(POLL_INTERVAL.min(left - LAST_READ_BUDGET));
        let left = deadline.saturating_duration_since(clock.now());
        if left.is_zero() {
            continue;
        }
        let raw = match exchange(&get_snapshot_line(), SHORT_TIMEOUT.min(left)) {
            Ok(raw) => raw,
            // The deadline cut this read short: the last state read stands.
            Err(client::ClientError::Io(error))
                if clock.now() >= deadline
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                continue;
            }
            Err(error) => return Err(Failure::from_client(error)),
        };
        // A refused read says nothing about the attempt, so it must not end
        // with the exit code of a failed one.
        let reply = parse_reply(&raw).map_err(|failure| match failure {
            Failure::Code(code) => Failure::Io(code),
            other => other,
        })?;
        current = SnapshotView::from_value(reply.snapshot.ok_or_else(Failure::invalid_response)?)?;
        attempt.observe(find_vpn(&current, &id)?);
    }
}

fn finish(
    id: &str,
    vpn: &VpnEntry,
    outcome: Outcome,
    options: AttemptOptions,
    clock: &dyn Clock,
) -> Result<String, Failure> {
    let output = if options.json {
        let report = Report {
            id,
            name: &vpn.summary()?.name,
            state: &vpn.state,
            outcome,
            failure: object(&vpn.failure),
            session: Session::new(&vpn.state, &vpn.failure, &vpn.log, clock.unix_seconds()),
        };
        format!(
            "{}\n",
            serde_json::to_string(&report).map_err(|_| Failure::invalid_response())?
        )
    } else {
        String::new()
    };
    let reason = || escape_field(failure_code(&vpn.failure).unwrap_or(&vpn.state));
    let (exit, code) = match outcome {
        Outcome::Requested | Outcome::Connected if options.json => return Ok(output),
        Outcome::Requested | Outcome::Connected => return Ok(format!("{id}\t{}\n", vpn.state)),
        Outcome::Failed => (1, reason()),
        Outcome::Timeout => (5, "wait_timeout".to_owned()),
        Outcome::NeedsPerson if vpn.state == "awaiting_approval" => {
            (6, "needs_person:approval".to_owned())
        }
        Outcome::NeedsPerson => (6, reason()),
    };
    Err(Failure::Attempt { exit, code, output })
}
