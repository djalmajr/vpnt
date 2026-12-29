//! What an agent needs to know about one VPN: the closed state classes, the
//! `session` summary derived from the snapshot's log, and the bounded wait
//! of `connect`/`reconnect`. Everything here is read from the snapshot the
//! app already sends; nothing asks the app for more.

use super::{
    Exchange, Failure, LONG_TIMEOUT, SHORT_TIMEOUT, SnapshotView, VpnEntry, call, client,
    connect_line, disconnect_line, escape_field, find_vpn, get_snapshot_line, parse_reply,
    probe_line, reconnect_line, select, snapshot_value,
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
pub(crate) const MAX_WAIT_SECONDS: u64 = 600;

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
        let effective = effective_log(log);
        let connected_since = connected_since(state, &effective, log.len());
        Self {
            connected_since,
            // A clock that went back must not produce a negative duration.
            connected_seconds: connected_since.map(|since| now.saturating_sub(since)),
            last_drop: effective.iter().rev().find_map(|entry| {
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

/// The history with the attempts a refusal put back removed. A `restored`
/// entry repeats the state from before the attempt, and only the entries a
/// request writes on its own (`connecting`, `reconnecting`, `disconnecting`)
/// right before it belong to that attempt. A state the service reported in
/// the meantime is real and stays.
fn effective_log<'a>(log: &'a [Value]) -> Vec<&'a Value> {
    let mut kept: Vec<&'a Value> = Vec::with_capacity(log.len());
    for entry in log {
        if entry.get("restored").and_then(Value::as_bool) == Some(true) {
            while kept.last().is_some_and(|last| {
                let state = entry_state(last);
                state != entry_state(entry)
                    && matches!(state, Some("connecting" | "reconnecting" | "disconnecting"))
            }) {
                kept.pop();
            }
            continue;
        }
        kept.push(entry);
    }
    kept
}

fn connected_since(state: &str, log: &[&Value], history_len: usize) -> Option<u64> {
    if !is_up(state) {
        return None;
    }
    let start = log
        .iter()
        .rposition(|entry| !entry_state(entry).is_some_and(is_up))
        .map_or(0, |last_other| last_other + 1);
    // The app dropped what came before a full log's first entry, so a period
    // that reaches it began at an unknown time.
    if start == 0 && history_len >= LOG_CAPACITY {
        return None;
    }
    log[start..]
        .iter()
        .find(|entry| entry_state(entry) == Some("connected"))
        .and_then(|entry| entry_timestamp(entry))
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

/// The one-profile commands that answer with a [`Report`].
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Verb {
    Connect,
    Reconnect,
    Disconnect,
    Probe,
}

impl Verb {
    fn line(self, id: &str) -> String {
        match self {
            Self::Connect => connect_line(id),
            Self::Reconnect => reconnect_line(id),
            Self::Disconnect => disconnect_line(id),
            Self::Probe => probe_line(id),
        }
    }
}

/// The attempt a wait follows, by the snapshot's `attempt` number.
///
/// The app gives each accepted request a new number before it builds the
/// reply (`submit_with_send` in `src/broker/commands.rs`), so the reply
/// carries the number of the attempt this command made. When the helper
/// refuses the request, the app puts the previous number and state back
/// (`Message::Failed` in `src/broker/mod.rs`); the reply may already show
/// that. A `connect` on an active profile makes no attempt: the number stays
/// and the wait follows the attempt already there.
struct Attempt {
    verb: Verb,
    /// The number before the command.
    before: u64,
    /// The number to follow, or `None` when the reply shows that this
    /// command has no attempt.
    number: Option<u64>,
}

/// What one snapshot says about the followed attempt.
enum Verdict {
    /// Still in progress, `awaiting_approval` included.
    Running,
    Ended(Ending),
}

impl Attempt {
    fn requested(verb: Verb, before: &VpnEntry, reply: &VpnEntry) -> Result<Self, Failure> {
        let was_active = classify(&before.state) != Class::Failed;
        let (before, number) = (attempt_number(before)?, attempt_number(reply)?);
        let followed = match verb {
            // A tunnel that is up in the reply was up before the command.
            Verb::Reconnect => number != before && classify(&reply.state) != Class::Connected,
            // On an active profile the number stays: that attempt is followed,
            // even when it ended before the reply was built.
            _ => number != before || was_active,
        };
        Ok(Self {
            verb,
            before,
            number: followed.then_some(number),
        })
    }

    fn judge(&self, vpn: &VpnEntry) -> Result<Verdict, Failure> {
        let number = attempt_number(vpn)?;
        let class = classify(&vpn.state);
        // `connect` asks for the tunnel to be up, whoever brought it up.
        if self.verb == Verb::Connect && class == Class::Connected {
            return Ok(Verdict::Ended(Ending::Connected));
        }
        if self.number != Some(number) {
            // The app itself gives up before the helper starts anything:
            // these states are the answer to this command, not a restored
            // one.
            let own = matches!(vpn.state.as_str(), "missing_secret" | "missing_program");
            return Ok(Verdict::Ended(if number != self.before {
                Ending::Replaced
            } else if own {
                Ending::Failed
            } else {
                Ending::Refused
            }));
        }
        Ok(match class {
            Class::Connected => Verdict::Ended(Ending::Connected),
            Class::Failed => Verdict::Ended(Ending::Failed),
            Class::InProgress => Verdict::Running,
        })
    }
}

/// The app always sends the number; one that does not is an older version
/// still open, or answers something this client cannot follow.
fn attempt_number(vpn: &VpnEntry) -> Result<u64, Failure> {
    vpn.attempt
        .as_u64()
        .ok_or_else(|| Failure::Io("unsupported_app_version".to_owned()))
}

/// Why a command stopped following its attempt.
#[derive(Clone, Copy)]
enum Ending {
    /// No `--wait`: the reply is the whole answer.
    Requested,
    Connected,
    Failed,
    /// The helper refused the request and the previous state is back.
    Refused,
    /// The profile is on an attempt this command did not make.
    Replaced,
    Timeout,
}

/// The `outcome` of a [`Report`].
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

/// `connect`, `reconnect`, `disconnect` and `probe`: resolve the selector
/// (refusing demo mode there), send the command once, and with `--wait`
/// follow the attempt by reading snapshots until it ends or the deadline
/// passes.
pub(super) fn run_command(
    exchange: &Exchange<'_>,
    clock: &dyn Clock,
    profile: &str,
    verb: Verb,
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
    let before = find_vpn(&view, &id)?;
    if options.wait.is_some() {
        // A wait that could not follow its attempt must not start one.
        attempt_number(before)?;
    }
    let reply = call(exchange, &verb.line(&id), budget()?)?;
    let mut current =
        SnapshotView::from_value(reply.snapshot.ok_or_else(Failure::invalid_response)?)?;
    let Some(deadline) = deadline else {
        let vpn = find_vpn(&current, &id)?;
        return finish(&id, vpn, Ending::Requested, options, clock);
    };
    let attempt = Attempt::requested(verb, before, find_vpn(&current, &id)?)?;
    loop {
        let vpn = find_vpn(&current, &id)?;
        let left = deadline.saturating_duration_since(clock.now());
        match attempt.judge(vpn)? {
            Verdict::Ended(ending) => return finish(&id, vpn, ending, options, clock),
            Verdict::Running if left <= LAST_READ_BUDGET => {
                return finish(&id, vpn, Ending::Timeout, options, clock);
            }
            Verdict::Running => {}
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
    }
}

fn finish(
    id: &str,
    vpn: &VpnEntry,
    ending: Ending,
    options: AttemptOptions,
    clock: &dyn Clock,
) -> Result<String, Failure> {
    let person = needs_person(&vpn.state, &vpn.failure).is_some();
    let note = || escape_field(failure_code(&vpn.failure).unwrap_or(&vpn.state));
    let (outcome, error) = match ending {
        Ending::Requested => (Outcome::Requested, None),
        Ending::Connected => (Outcome::Connected, None),
        Ending::Failed if person => (Outcome::NeedsPerson, Some((6, note()))),
        Ending::Failed => (Outcome::Failed, Some((1, note()))),
        Ending::Refused => (Outcome::Failed, Some((1, "attempt_refused".to_owned()))),
        Ending::Replaced => (Outcome::Failed, Some((1, "attempt_replaced".to_owned()))),
        // The only state in progress that needs a person: the approval could
        // still arrive while there was time left.
        Ending::Timeout if person => (
            Outcome::NeedsPerson,
            Some((6, "needs_person:approval".to_owned())),
        ),
        Ending::Timeout => (Outcome::Timeout, Some((5, "wait_timeout".to_owned()))),
    };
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
    } else if error.is_none() {
        format!("{}\t{}\n", escape_field(id), escape_field(&vpn.state))
    } else {
        String::new()
    };
    match error {
        None => Ok(output),
        Some((exit, code)) => Err(Failure::Attempt { exit, code, output }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn session_json(state: &str, log: Value) -> Value {
        serde_json::to_value(Session::new(state, &Value::Null, &log, 1_000)).unwrap()
    }

    /// VPT-165 E4: a refused reconnect while Connected leaves a `restored`
    /// Connected entry after the optimistic Reconnecting entry. The
    /// connection was up since the first Connected entry.
    #[test]
    fn restored_reconnect_keeps_connected_since() {
        let log = json!([
            {"timestamp": 100, "state": "connected"},
            {"timestamp": 200, "state": "reconnecting"},
            {"timestamp": 300, "state": "connected", "restored": true}
        ]);
        assert_eq!(session_json("connected", log)["connectedSince"], json!(100));
    }

    /// VPT-165 E4: a refused connect after a real drop leaves a `restored`
    /// Dropped entry; the last drop is the real one, with its failure.
    #[test]
    fn restored_connect_keeps_last_drop() {
        let log = json!([
            {"timestamp": 50, "state": "dropped", "failure": {"code": "backend_failure", "step": "tunnel"}},
            {"timestamp": 100, "state": "connecting"},
            {"timestamp": 200, "state": "dropped", "failure": {"code": "backend_failure", "step": "tunnel"}, "restored": true}
        ]);
        let drop = session_json("dropped", log)["lastDrop"].clone();
        assert_eq!(
            drop,
            json!({
                "timestamp": 50,
                "state": "dropped",
                "failure": {"code": "backend_failure", "step": "tunnel"}
            })
        );
    }

    /// VPT-165: a drop the service reported while the refused request was
    /// still unanswered is real, also with two refusals and a full history.
    #[test]
    fn a_real_drop_during_a_refused_attempt_stays() {
        let failure = json!({"code": "backend_failure", "step": "tunnel"});
        let tail = [
            json!({"timestamp": 101, "state": "connecting"}),
            json!({"timestamp": 102, "state": "off"}),
            json!({"timestamp": 103, "state": "dropped", "failure": failure}),
            json!({"timestamp": 104, "state": "off", "restored": true}),
        ];
        let again = [
            json!({"timestamp": 105, "state": "connecting"}),
            json!({"timestamp": 106, "state": "off", "restored": true}),
        ];
        let filler = |count: u64| (1..=count).map(|t| json!({"timestamp": t, "state": "off"}));
        for log in [
            tail.to_vec(),
            [tail.to_vec(), again.to_vec()].concat(),
            filler(54)
                .chain(tail.clone())
                .chain(again.clone())
                .collect(),
        ] {
            let drop = &session_json("off", Value::Array(log))["lastDrop"];
            assert_eq!(drop["timestamp"], json!(103));
            assert_eq!(drop["failure"], failure);
        }
    }

    /// VPT-165: with several periods in the history, a refusal goes back to
    /// the last one, also when two requests were refused in a row.
    #[test]
    fn a_refusal_goes_back_to_the_last_period() {
        let log = json!([
            {"timestamp": 100, "state": "connected"},
            {"timestamp": 200, "state": "dropped"},
            {"timestamp": 300, "state": "connected"},
            {"timestamp": 400, "state": "reconnecting"},
            {"timestamp": 500, "state": "connected", "restored": true},
            {"timestamp": 600, "state": "disconnecting"},
            {"timestamp": 700, "state": "reconnecting"},
            {"timestamp": 800, "state": "connected", "restored": true}
        ]);
        let session = session_json("connected", log);
        assert_eq!(session["connectedSince"], json!(300));
        assert_eq!(session["lastDrop"]["timestamp"], json!(200));
    }

    /// VPT-165 E5: a real reconnect (no `restored` mark) starts a new
    /// period, and a real drop after a restored segment is the last drop.
    #[test]
    fn real_reconnect_and_real_drop_move_the_session_values() {
        let log = json!([
            {"timestamp": 100, "state": "connected"},
            {"timestamp": 200, "state": "reconnecting"},
            {"timestamp": 300, "state": "connected"}
        ]);
        assert_eq!(session_json("connected", log)["connectedSince"], json!(300));
        let log = json!([
            {"timestamp": 100, "state": "connected"},
            {"timestamp": 200, "state": "reconnecting"},
            {"timestamp": 300, "state": "connected", "restored": true},
            {"timestamp": 400, "state": "dropped"}
        ]);
        let session = session_json("dropped", log);
        assert_eq!(session["lastDrop"]["timestamp"], json!(400));
        assert!(session["connectedSince"].is_null());
    }

    /// VPT-165 boundary: a restored entry with no earlier entry of the
    /// same state in a full history leaves `connectedSince` unknown.
    #[test]
    fn restored_entry_without_earlier_same_state_in_full_history_is_unknown() {
        let mut log = Vec::new();
        for timestamp in 1..=59u64 {
            log.push(json!({"timestamp": timestamp, "state": "connected"}));
        }
        log.push(json!({
            "timestamp": 60,
            "state": "connected",
            "restored": true
        }));
        assert_eq!(
            session_json("connected", Value::Array(log))["connectedSince"],
            Value::Null
        );
    }
}
