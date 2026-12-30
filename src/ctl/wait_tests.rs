//! `connect`/`reconnect` with `--wait` and `--json`, and the `session` of
//! `status --json`, through `Invocation::parse` and `execute_with` with a
//! scripted app and a clock that never sleeps for real.

use super::{Failure, Inputs, Invocation, agent_view::Clock, client::ClientError, execute_with};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;

struct FakeClock {
    base: Instant,
    elapsed: Cell<Duration>,
    unix: u64,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
            unix: NOW,
        }
    }
    fn advance(&self, duration: Duration) {
        self.elapsed.set(self.elapsed.get() + duration);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant {
        self.base + self.elapsed.get()
    }
    fn unix_seconds(&self) -> u64 {
        self.unix
    }
    fn sleep(&self, duration: Duration) {
        assert!(!duration.is_zero(), "a wait must not spin");
        self.advance(duration);
    }
}

/// One scripted answer of the app.
enum Step {
    Vpn(Value),
    Raw(String),
    NotRunning,
    Broken,
    /// The read uses its whole timeout and then fails, as a stalled app does.
    Stall,
}

struct App {
    clock: FakeClock,
    steps: RefCell<VecDeque<Step>>,
    /// Answers every read after the script ends.
    last: RefCell<Option<Value>>,
    /// Each command type with its start and its timeout.
    calls: RefCell<Vec<(String, Duration, Duration)>>,
}

impl App {
    fn new(steps: Vec<Step>) -> Self {
        Self {
            clock: FakeClock::new(),
            steps: RefCell::new(steps.into()),
            last: RefCell::new(None),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn states(vpns: Vec<Value>) -> Self {
        Self::new(vpns.into_iter().map(Step::Vpn).collect())
    }

    fn exchange(&self, line: &str, timeout: Duration) -> Result<String, ClientError> {
        let request: Value = serde_json::from_str(line).unwrap();
        self.calls.borrow_mut().push((
            request["request"]["command"]["type"]
                .as_str()
                .unwrap()
                .to_owned(),
            self.clock.elapsed.get(),
            timeout,
        ));
        let step = self.steps.borrow_mut().pop_front().unwrap_or_else(|| {
            Step::Vpn(
                self.last
                    .borrow()
                    .clone()
                    .expect("a read before any scripted state"),
            )
        });
        match step {
            Step::Vpn(vpn) => {
                *self.last.borrow_mut() = Some(vpn.clone());
                Ok(json!({"protocol": 1, "reply": {"id": "x", "snapshot": {
                    "demo": false, "vpns": [vpn],
                }}})
                .to_string())
            }
            Step::Raw(raw) => Ok(raw),
            Step::NotRunning => Err(ClientError::NotRunning),
            Step::Broken => Err(ClientError::Io(io::Error::other("fixture read error"))),
            Step::Stall => {
                self.clock.advance(timeout);
                Err(ClientError::Io(io::Error::from(io::ErrorKind::WouldBlock)))
            }
        }
    }

    fn run(&self, args: &[&str]) -> Result<String, Failure> {
        self.run_reading(args, "")
    }

    /// As `run`, with `input` as the content of any file and of stdin.
    fn run_reading(&self, args: &[&str], input: &str) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let read = || Ok(Zeroizing::new(input.as_bytes().to_vec()));
        let inputs = Inputs {
            read_path: Box::new(move |_, _| read()),
            read_stdin: Box::new(move |_| read()),
            stdin_is_tty: false,
            clock: &self.clock,
        };
        execute_with(
            Invocation::parse(&args).unwrap().action,
            &|line: &str, timeout: Duration| self.exchange(line, timeout),
            &inputs,
        )
    }

    fn sent(&self, command: &str) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|(kind, _, _)| kind == command)
            .count()
    }
}

/// Alpha in `state` on attempt number `attempt`; the log has one entry per name, one second apart.
fn vpn(attempt: u64, state: &str, log: &[&str]) -> Value {
    let log: Vec<Value> = log
        .iter()
        .enumerate()
        .map(|(index, state)| json!({"timestamp": 1_000 + index, "state": state}))
        .collect();
    json!({
        "profile": {"id": "a", "name": "Alpha", "kind": "ipsec"},
        "attempt": attempt,
        "state": state,
        "log": log,
    })
}

fn failed(attempt: u64, state: &str, log: &[&str], code: &str) -> Value {
    let mut vpn = vpn(attempt, state, log);
    vpn["failure"] = json!({"code": code, "step": "tunnel"});
    vpn
}

/// Exit code, stderr line and stdout of a run that must not succeed.
fn ended(result: Result<String, Failure>) -> (i32, String, String) {
    let failure = result.unwrap_err();
    let output = match &failure {
        Failure::Attempt { output, .. } => output.clone(),
        _ => String::new(),
    };
    (super::exit_code(&failure), failure.message(), output)
}

fn report(output: &str) -> Value {
    assert!(output.ends_with('\n'), "{output:?}");
    assert_eq!(output.lines().count(), 1, "{output:?}");
    serde_json::from_str(output.trim_end()).unwrap()
}

#[test]
fn wait_ends_when_the_requested_attempt_connects() {
    let app = App::states(vec![
        vpn(1, "off", &[]),
        vpn(2, "connecting", &["connecting"]),
        vpn(2, "awaiting_approval", &["connecting", "awaiting_approval"]),
        vpn(
            2,
            "connecting",
            &["connecting", "awaiting_approval", "connecting"],
        ),
        vpn(
            2,
            "connected",
            &[
                "connecting",
                "awaiting_approval",
                "connecting",
                "verifying",
                "connected",
            ],
        ),
    ]);
    assert_eq!(
        app.run(&["connect", "Alpha", "--wait", "30"]).unwrap(),
        "a\tconnected\n"
    );
    assert_eq!(app.sent("connect"), 1);
    // Three reads, 500 ms apart, after the reply.
    let starts: Vec<u128> = app.calls.borrow()[2..]
        .iter()
        .map(|(_, start, _)| start.as_millis())
        .collect();
    assert_eq!(starts, [500, 1000, 1500]);
}

#[test]
fn wait_json_reports_the_connected_session_on_one_line() {
    let app = App::states(vec![
        vpn(1, "connected", &["connecting", "verifying", "connected"]),
        vpn(
            2,
            "reconnecting",
            &["connecting", "verifying", "connected", "reconnecting"],
        ),
        vpn(
            2,
            "connected",
            &[
                "connecting",
                "verifying",
                "connected",
                "reconnecting",
                "verifying",
                "connected",
            ],
        ),
    ]);
    let output = app
        .run(&["reconnect", "Alpha", "--json", "--wait", "30"])
        .unwrap();
    assert_eq!(
        output,
        "{\"id\":\"a\",\"name\":\"Alpha\",\"state\":\"connected\",\"outcome\":\"connected\",\"failure\":null,\"session\":{\"connectedSince\":1005,\"connectedSeconds\":1799998995,\"lastDrop\":null,\"needsPerson\":null}}\n"
    );
    assert_eq!(app.sent("reconnect"), 1);
}

#[test]
fn connect_on_a_connected_profile_succeeds_at_once() {
    let app = App::states(vec![
        vpn(4, "connected", &["connected"]),
        vpn(4, "connected", &["connected"]),
    ]);
    let output = app
        .run(&["connect", "Alpha", "--wait", "30", "--json"])
        .unwrap();
    assert_eq!(
        output,
        "{\"id\":\"a\",\"name\":\"Alpha\",\"state\":\"connected\",\"outcome\":\"connected\",\"failure\":null,\"session\":{\"connectedSince\":1000,\"connectedSeconds\":1799999000,\"lastDrop\":null,\"needsPerson\":null}}\n"
    );
    assert_eq!(app.calls.borrow().len(), 2, "no read after the reply");
    assert_eq!(app.sent("connect"), 1);
}

#[test]
fn connect_follows_the_attempt_already_in_progress_to_its_end() {
    for running in [
        "connecting",
        "awaiting_approval",
        "verifying",
        "unresponsive",
        "reconnecting",
    ] {
        let joined = |end: Value| {
            App::states(vec![
                vpn(4, running, &[running]),
                vpn(4, running, &[running]),
                vpn(4, "verifying", &[running, "verifying"]),
                end,
            ])
        };
        let app = joined(vpn(4, "connected", &[running, "verifying", "connected"]));
        assert_eq!(
            app.run(&["connect", "Alpha", "--wait", "9"]).unwrap(),
            "a\tconnected\n",
            "{running}"
        );
        assert_eq!(app.sent("connect"), 1);
        let app = joined(vpn(4, "dropped", &[running, "verifying", "dropped"]));
        assert_eq!(
            ended(app.run(&["connect", "Alpha", "--wait", "9"])),
            (1, "dropped".to_owned(), String::new()),
            "{running}"
        );
    }
    // Still `unresponsive` at the deadline is a timeout, not a success.
    let app = App::states(vec![vpn(4, "unresponsive", &["connected", "unresponsive"])]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "2"])),
        (5, "wait_timeout".to_owned(), String::new())
    );
}

#[test]
fn a_joined_attempt_that_ends_before_the_reply_reports_its_own_failure() {
    let app = App::states(vec![
        vpn(4, "connecting", &["connecting"]),
        failed(4, "dropped", &["connecting", "dropped"], "backend_failure"),
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "9"])),
        (1, "backend_failure".to_owned(), String::new())
    );
    // The same reply on a profile that was not active is a refusal.
    let app = App::states(vec![
        failed(4, "dropped", &["dropped"], "backend_failure"),
        failed(4, "dropped", &["dropped"], "backend_failure"),
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "9"])),
        (1, "attempt_refused".to_owned(), String::new())
    );
}

/// The states whose `reconnect` the log could not prove before the snapshot
/// carried the attempt number: each of them connected and still ended as a
/// timeout.
#[test]
fn reconnect_succeeds_where_the_log_shows_no_new_start() {
    // Already `reconnecting`: the app adds no log entry for the new attempt.
    let same_state = vec![
        vpn(4, "reconnecting", &["reconnecting"]),
        vpn(5, "reconnecting", &["reconnecting"]),
        vpn(5, "verifying", &["reconnecting", "verifying"]),
        vpn(5, "connected", &["reconnecting", "verifying", "connected"]),
    ];
    // Over an attempt in progress whose state the new attempt repeats.
    let over = |state: &str| {
        vec![
            vpn(4, state, &[state]),
            vpn(5, "reconnecting", &[state, "reconnecting"]),
            vpn(5, state, &[state, "reconnecting", state]),
            vpn(5, "connected", &[state, "reconnecting", state, "connected"]),
        ]
    };
    // `verifying` lost: the helper keeps only its latest state.
    let lost_verifying = vec![
        vpn(4, "connected", &["connected"]),
        vpn(5, "reconnecting", &["connected", "reconnecting"]),
        vpn(5, "connected", &["connected", "reconnecting", "connected"]),
    ];
    for script in [
        same_state,
        over("connecting"),
        over("awaiting_approval"),
        over("verifying"),
        lost_verifying,
    ] {
        let label = format!("{script:?}");
        let app = App::states(script);
        assert_eq!(
            app.run(&["reconnect", "Alpha", "--wait", "9"]).unwrap(),
            "a\tconnected\n",
            "{label}"
        );
        assert_eq!(app.sent("reconnect"), 1);
    }
}

#[test]
fn a_refused_reconnect_ends_at_once_with_the_old_tunnel_in_the_report() {
    let old = vpn(4, "connected", &["connected"]);
    let started = vpn(5, "reconnecting", &["connected", "reconnecting"]);
    let restored = vpn(4, "connected", &["connected", "reconnecting", "connected"]);
    for (script, calls) in [
        (vec![old.clone(), started, restored.clone()], 3),
        // The refusal can already be in the reply.
        (vec![old, restored], 2),
    ] {
        let app = App::states(script);
        assert_eq!(
            ended(app.run(&["reconnect", "Alpha", "--wait", "9", "--json"])),
            (
                1,
                "attempt_refused".to_owned(),
                format!(
                    "{{\"id\":\"a\",\"name\":\"Alpha\",\"state\":\"connected\",\"outcome\":\"failed\",\"failure\":null,\"session\":{{\"connectedSince\":1002,\"connectedSeconds\":{},\"lastDrop\":null,\"needsPerson\":null}}}}\n",
                    NOW - 1_002
                )
            )
        );
        assert_eq!(app.calls.borrow().len(), calls);
        assert_eq!(app.sent("reconnect"), 1);
    }
}

#[test]
fn a_reconnect_refused_in_the_reply_does_not_follow_the_old_attempt() {
    let app = App::states(vec![
        vpn(4, "connecting", &["connecting"]),
        vpn(
            4,
            "connecting",
            &["connecting", "reconnecting", "connecting"],
        ),
        vpn(4, "connected", &["reconnecting", "connecting", "connected"]),
    ]);
    assert_eq!(
        ended(app.run(&["reconnect", "Alpha", "--wait", "9"])),
        (1, "attempt_refused".to_owned(), String::new())
    );
    assert_eq!(app.calls.borrow().len(), 2);
}

#[test]
fn a_refused_connect_does_not_report_the_failure_it_restored() {
    // The note belongs to the attempt before this command.
    let old = failed(
        4,
        "credentials_rejected",
        &["credentials_rejected"],
        "backend_failure",
    );
    let app = App::states(vec![
        old.clone(),
        vpn(5, "connecting", &["credentials_rejected", "connecting"]),
        old,
    ]);
    let (exit, code, output) = ended(app.run(&["connect", "Alpha", "--wait", "9", "--json"]));
    assert_eq!((exit, code.as_str()), (1, "attempt_refused"));
    assert_eq!(report(&output)["outcome"], "failed");
}

#[test]
fn a_missing_program_reported_with_the_previous_number_needs_a_person() {
    // On macOS the app puts the number back and keeps this state.
    let app = App::states(vec![
        vpn(4, "off", &[]),
        vpn(5, "connecting", &["connecting"]),
        vpn(4, "missing_program", &["connecting", "missing_program"]),
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "9"])),
        (6, "missing_program".to_owned(), String::new())
    );
}

#[test]
fn an_attempt_replaced_by_another_ends_at_once() {
    for state in [
        "reconnecting",
        "verifying",
        "disconnecting",
        "off",
        "dropped",
    ] {
        for verb in ["connect", "reconnect"] {
            let app = App::states(vec![
                vpn(4, "off", &[]),
                vpn(5, "connecting", &["connecting"]),
                vpn(6, state, &["connecting", state]),
            ]);
            let (exit, code, output) = ended(app.run(&[verb, "Alpha", "--wait", "9", "--json"]));
            assert_eq!((exit, code.as_str()), (1, "attempt_replaced"), "{state}");
            assert_eq!(report(&output)["outcome"], "failed");
            assert_eq!(report(&output)["state"], state);
            assert_eq!(app.calls.borrow().len(), 3);
            assert_eq!(app.sent(verb), 1);
        }
    }
}

#[test]
fn a_replacement_that_is_already_connected_satisfies_connect_but_not_reconnect() {
    let script = || {
        App::states(vec![
            vpn(4, "off", &[]),
            vpn(5, "connecting", &["connecting"]),
            vpn(6, "connected", &["connecting", "reconnecting", "connected"]),
        ])
    };
    assert_eq!(
        script().run(&["connect", "Alpha", "--wait", "9"]).unwrap(),
        "a\tconnected\n"
    );
    let (exit, code, output) =
        ended(script().run(&["reconnect", "Alpha", "--wait", "9", "--json"]));
    assert_eq!((exit, code.as_str()), (1, "attempt_replaced"));
    assert_eq!(report(&output)["state"], "connected");
    assert_eq!(report(&output)["outcome"], "failed");
}

#[test]
fn a_reconnect_answered_with_a_tunnel_already_up_is_not_its_own_attempt() {
    // Another client connected between the two exchanges, and the helper
    // refused this command before the reply was built.
    let app = App::states(vec![
        vpn(4, "off", &[]),
        vpn(5, "connected", &["connecting", "connected"]),
    ]);
    assert_eq!(
        ended(app.run(&["reconnect", "Alpha", "--wait", "9"])),
        (1, "attempt_replaced".to_owned(), String::new())
    );
    assert_eq!(app.calls.borrow().len(), 2);
}

#[test]
fn a_profile_removed_and_created_again_does_not_inherit_the_wait() {
    // The new profile counts from zero.
    let app = App::states(vec![
        vpn(4, "connected", &["connected"]),
        vpn(5, "reconnecting", &["connected", "reconnecting"]),
        vpn(1, "connected", &["connecting", "connected"]),
    ]);
    assert_eq!(
        ended(app.run(&["reconnect", "Alpha", "--wait", "9"])),
        (1, "attempt_replaced".to_owned(), String::new())
    );
}

#[test]
fn an_app_without_the_attempt_number_is_refused_before_the_command() {
    let without = |attempt: Option<Value>| {
        let mut vpn = vpn(1, "off", &[]);
        match attempt {
            None => drop(vpn.as_object_mut().unwrap().remove("attempt")),
            Some(attempt) => vpn["attempt"] = attempt,
        }
        vpn
    };
    for verb in ["connect", "reconnect"] {
        for attempt in [
            None,
            Some(Value::Null),
            Some(json!(-1)),
            Some(json!(1.5)),
            Some(json!("1")),
        ] {
            let app = App::states(vec![without(attempt.clone())]);
            assert_eq!(
                ended(app.run(&[verb, "Alpha", "--wait", "9", "--json"])),
                (4, "unsupported_app_version".to_owned(), String::new()),
                "{attempt:?}"
            );
            assert_eq!(app.sent(verb), 0, "no command may go out");
            assert_eq!(app.calls.borrow().len(), 1);
            // Without `--wait` the same app is served as before.
            let app = App::states(vec![without(attempt)]);
            assert_eq!(app.run(&[verb, "Alpha"]).unwrap(), "a\toff\n");
            assert_eq!(app.sent(verb), 1);
        }
    }
}

#[test]
fn disconnect_and_probe_report_the_request_as_json() {
    for (verb, state) in [("disconnect", "disconnecting"), ("probe", "connected")] {
        let script = || {
            App::states(vec![
                vpn(4, "connected", &["verifying", "connected"]),
                vpn(5, state, &["verifying", state]),
            ])
        };
        let app = script();
        let printed = report(&app.run(&[verb, "Alpha", "--json"]).unwrap());
        let since = (verb == "probe").then_some(1_001);
        assert_eq!(
            printed,
            json!({
                "id": "a", "name": "Alpha", "state": state, "outcome": "requested",
                "failure": null,
                "session": {
                    "connectedSince": since,
                    "connectedSeconds": since.map(|since| NOW - since),
                    "lastDrop": null,
                    "needsPerson": null,
                },
            })
        );
        assert_eq!(app.sent(verb), 1);
        assert_eq!(app.calls.borrow().len(), 2);
        assert_eq!(
            script().run(&[verb, "Alpha"]).unwrap(),
            format!("a\t{state}\n")
        );
        for bad in [
            &["Alpha", "--wait", "5"][..],
            &["Alpha", "--json", "--json"][..],
            &["--json", "Alpha"][..],
            &["Alpha", "--bogus"][..],
        ] {
            let args: Vec<String> = [&[verb], bad]
                .concat()
                .iter()
                .map(|arg| (*arg).to_owned())
                .collect();
            assert!(Invocation::parse(&args).is_err(), "{args:?}");
        }
    }
}

#[test]
fn a_failed_attempt_has_exit_one_and_the_failure_code() {
    let script = || {
        App::states(vec![
            vpn(1, "off", &[]),
            vpn(2, "connecting", &["connecting"]),
            failed(2, "dropped", &["connecting", "dropped"], "backend_failure"),
        ])
    };
    let (exit, code, output) = ended(script().run(&["connect", "Alpha", "--wait", "9", "--json"]));
    assert_eq!((exit, code.as_str()), (1, "backend_failure"));
    let printed = report(&output);
    assert_eq!(printed["outcome"], "failed");
    assert_eq!(
        printed["failure"],
        json!({"code": "backend_failure", "step": "tunnel"})
    );
    assert_eq!(printed["session"]["needsPerson"], Value::Null);
    // Without `--json` the same end prints nothing on stdout.
    assert_eq!(
        ended(script().run(&["connect", "Alpha", "--wait", "9"])),
        (1, "backend_failure".to_owned(), String::new())
    );
}

#[test]
fn a_vpn_path_conflict_fails_like_a_route_conflict_with_exit_one() {
    // Like `fortinet_route_conflict`, the code passes through unchanged:
    // exit 1, the failure kept in `--json`, and no person to act.
    let app = App::states(vec![
        vpn(1, "off", &[]),
        vpn(2, "connecting", &["connecting"]),
        failed(
            2,
            "dropped",
            &["connecting", "dropped"],
            "vpn_path_conflict",
        ),
    ]);
    let (exit, code, output) = ended(app.run(&["connect", "Alpha", "--wait", "9", "--json"]));
    assert_eq!((exit, code.as_str()), (1, "vpn_path_conflict"));
    let printed = report(&output);
    assert_eq!(printed["outcome"], "failed");
    assert_eq!(
        printed["failure"],
        json!({"code": "vpn_path_conflict", "step": "tunnel"})
    );
    assert_eq!(printed["session"]["needsPerson"], Value::Null);
}

#[test]
fn a_failure_without_a_note_reports_the_state_name() {
    for state in [
        "off",
        "dropped",
        "gateway_timeout",
        "offline",
        "cleanup_unconfirmed",
        "a_later_state",
    ] {
        let app = App::states(vec![
            vpn(1, "off", &[]),
            vpn(2, "connecting", &["connecting"]),
            vpn(2, state, &["connecting", state]),
        ]);
        let (exit, code, _) = ended(app.run(&["connect", "Alpha", "--wait", "9"]));
        assert_eq!((exit, code.as_str()), (1, state));
        assert_eq!(app.calls.borrow().len(), 3, "{state} must end the wait");
    }
}

#[test]
fn a_failure_only_a_person_can_solve_has_exit_six() {
    for (state, code, reason) in [
        ("missing_secret", None, "credentials"),
        ("credentials_rejected", None, "credentials"),
        (
            "credentials_rejected",
            Some("approval_not_received"),
            "approval",
        ),
        (
            "credentials_rejected",
            Some("backend_failure"),
            "credentials",
        ),
        ("helper_missing", None, "component"),
        ("missing_program", None, "component"),
        ("dropped", Some("policy_reapproval_required"), "policy"),
    ] {
        let log = ["connecting", state];
        let end = code.map_or_else(|| vpn(2, state, &log), |code| failed(2, state, &log, code));
        let app = App::states(vec![
            vpn(1, "off", &[]),
            vpn(2, "connecting", &["connecting"]),
            end,
        ]);
        let (exit, message, output) =
            ended(app.run(&["connect", "Alpha", "--wait", "9", "--json"]));
        assert_eq!((exit, message.as_str()), (6, code.unwrap_or(state)));
        let printed = report(&output);
        assert_eq!(printed["outcome"], "needs_person", "{state}");
        assert_eq!(printed["session"]["needsPerson"], reason, "{state}");
    }
}

#[test]
fn a_missing_secret_in_the_reply_ends_the_wait_at_once() {
    // The app makes no attempt without the secret, so the number stays
    // (`a_missing_secret_keeps_the_attempt` in the broker's tests).
    for verb in ["connect", "reconnect"] {
        for before in ["off", "missing_secret"] {
            let app = App::states(vec![
                vpn(4, before, &[before]),
                vpn(4, "missing_secret", &[before, "missing_secret"]),
            ]);
            let (exit, code, output) = ended(app.run(&[verb, "Alpha", "--wait", "9", "--json"]));
            assert_eq!(
                (exit, code.as_str()),
                (6, "missing_secret"),
                "{verb} from {before}"
            );
            assert_eq!(report(&output)["outcome"], "needs_person");
            assert_eq!(report(&output)["session"]["needsPerson"], "credentials");
            assert_eq!(app.sent(verb), 1);
            assert_eq!(app.calls.borrow().len(), 2);
        }
    }
}

#[test]
fn an_attempt_still_running_at_the_deadline_has_exit_five() {
    for state in [
        "connecting",
        "verifying",
        "unresponsive",
        "reconnecting",
        "disconnecting",
    ] {
        let app = App::states(vec![
            vpn(1, "off", &[]),
            vpn(2, "connecting", &["connecting"]),
            vpn(2, state, &["connecting", state]),
        ]);
        let (exit, code, output) = ended(app.run(&["connect", "Alpha", "--wait", "2", "--json"]));
        assert_eq!((exit, code.as_str()), (5, "wait_timeout"), "{state}");
        assert_eq!(report(&output)["outcome"], "timeout");
        assert_eq!(report(&output)["state"], state);
    }
}

#[test]
fn a_pending_approval_waits_for_the_deadline_and_then_needs_a_person() {
    let app = App::states(vec![
        vpn(1, "off", &[]),
        vpn(2, "connecting", &["connecting"]),
        vpn(2, "awaiting_approval", &["connecting", "awaiting_approval"]),
    ]);
    let (exit, code, output) = ended(app.run(&["connect", "Alpha", "--wait", "2", "--json"]));
    assert_eq!((exit, code.as_str()), (6, "needs_person:approval"));
    assert_eq!(report(&output)["outcome"], "needs_person");
    assert_eq!(report(&output)["session"]["needsPerson"], "approval");
    // The last read starts just inside the deadline, not at the first sight
    // of the pending approval.
    let last = app.calls.borrow().last().unwrap().1;
    assert!(
        last >= Duration::from_millis(1_800) && last < Duration::from_secs(2),
        "{last:?}"
    );
}

#[test]
fn an_app_that_goes_away_during_the_wait_keeps_its_exit_codes() {
    for (step, exit, message) in [
        (Step::NotRunning, 3, "VPN Tray is not running"),
        (Step::Broken, 4, "fixture read error"),
        (Step::Raw("not json".to_owned()), 4, "invalid_response"),
        (
            Step::Raw(r#"{"protocol":1,"error":"busy"}"#.to_owned()),
            4,
            "busy",
        ),
    ] {
        let app = App::new(vec![
            Step::Vpn(vpn(1, "off", &[])),
            Step::Vpn(vpn(2, "connecting", &["connecting"])),
            step,
        ]);
        assert_eq!(
            ended(app.run(&["connect", "Alpha", "--wait", "9", "--json"])),
            (exit, message.to_owned(), String::new())
        );
        assert_eq!(app.sent("connect"), 1);
        assert_eq!(app.calls.borrow().len(), 3, "a failed read is not retried");
    }
}

#[test]
fn no_exchange_may_outlast_the_deadline() {
    let app = App::states(vec![
        vpn(1, "off", &[]),
        vpn(2, "connecting", &["connecting"]),
    ]);
    assert_eq!(ended(app.run(&["connect", "Alpha", "--wait", "3"])).0, 5);
    for (command, start, timeout) in app.calls.borrow().iter() {
        assert!(
            *start + *timeout <= Duration::from_secs(3),
            "{command} at {start:?} with {timeout:?}"
        );
    }
    assert_eq!(app.sent("connect"), 1);

    // A read the deadline cuts short is the deadline, not a read error.
    let app = App::new(vec![
        Step::Vpn(vpn(1, "off", &[])),
        Step::Vpn(vpn(2, "connecting", &["connecting"])),
        Step::Stall,
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "3"])),
        (5, "wait_timeout".to_owned(), String::new())
    );
    assert_eq!(app.clock.elapsed.get(), Duration::from_secs(3));

    // A read that stalls with time left is still a read error.
    let app = App::new(vec![
        Step::Vpn(vpn(1, "off", &[])),
        Step::Vpn(vpn(2, "connecting", &["connecting"])),
        Step::Stall,
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "600"])),
        (4, "timed out".to_owned(), String::new())
    );
}

#[test]
fn json_without_wait_reports_the_request_and_never_polls() {
    let app = App::states(vec![
        vpn(1, "off", &[]),
        vpn(2, "connecting", &["connecting"]),
    ]);
    let output = app.run(&["connect", "Alpha", "--json"]).unwrap();
    assert_eq!(
        output,
        "{\"id\":\"a\",\"name\":\"Alpha\",\"state\":\"connecting\",\"outcome\":\"requested\",\"failure\":null,\"session\":{\"connectedSince\":null,\"connectedSeconds\":null,\"lastDrop\":null,\"needsPerson\":null}}\n"
    );
    assert_eq!(app.calls.borrow().len(), 2);
}

#[test]
fn without_options_the_output_is_the_state_line() {
    for verb in ["connect", "reconnect"] {
        let app = App::states(vec![
            vpn(1, "off", &[]),
            vpn(1, "missing_secret", &["missing_secret"]),
        ]);
        assert_eq!(app.run(&[verb, "Alpha"]).unwrap(), "a\tmissing_secret\n");
        assert_eq!(app.sent(verb), 1);
        assert_eq!(app.calls.borrow().len(), 2);
    }
}

#[test]
fn errors_before_an_attempt_stay_on_stderr_with_their_codes() {
    let busy = r#"{"protocol":1,"reply":{"id":"x","error":"profile_busy"}}"#;
    let demo = r#"{"protocol":1,"reply":{"id":"x","snapshot":{"demo":true,"vpns":[]}}}"#;
    for (steps, exit, message) in [
        (vec![Step::NotRunning], 3, "VPN Tray is not running"),
        (vec![Step::Raw(demo.to_owned())], 1, "demo_mode"),
        (
            vec![Step::Vpn(
                json!({"profile": {"id": "b", "name": "Beta", "kind": "ssl"}, "state": "off"}),
            )],
            1,
            "not_found",
        ),
        (
            vec![Step::Vpn(vpn(1, "off", &[])), Step::Raw(busy.to_owned())],
            1,
            "profile_busy",
        ),
    ] {
        assert_eq!(
            ended(App::new(steps).run(&["reconnect", "Alpha", "--wait", "5", "--json"])),
            (exit, message.to_owned(), String::new())
        );
    }
}

#[test]
fn attempt_options_are_bounded_and_given_once() {
    let parse = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        Invocation::parse(&args)
    };
    for verb in ["connect", "reconnect"] {
        for good in [
            &["--wait", "1"][..],
            &["--wait", "600", "--json"][..],
            &["--json", "--wait", "30"][..],
        ] {
            assert!(
                parse(&[&[verb, "Alpha"], good].concat()).is_ok(),
                "{good:?}"
            );
        }
        for bad in [
            &["--wait"][..],
            &["--wait", "0"][..],
            &["--wait", "601"][..],
            &["--wait", "-1"][..],
            &["--wait", "+5"][..],
            &["--wait", "1.5"][..],
            &["--wait", ""][..],
            &["--wait", "99999999999999999999999"][..],
            &["--wait", "5", "--wait", "5"][..],
            &["--json", "--json"][..],
            &["--bogus"][..],
        ] {
            assert!(
                parse(&[&[verb, "Alpha"], bad].concat()).is_err(),
                "{verb} {bad:?}"
            );
        }
        assert!(parse(&[verb]).is_err());
    }
}

/// The `session` that `status --json` prints for one VPN.
fn session(vpn: Value, unix: u64) -> Value {
    let mut app = App::states(vec![vpn.clone()]);
    app.clock.unix = unix;
    let mut printed = report(&app.run(&["status", "--json"]).unwrap());
    let session = printed["vpns"][0]
        .as_object_mut()
        .unwrap()
        .remove("session")
        .unwrap();
    assert_eq!(
        printed,
        json!({"demo": false, "vpns": [vpn]}),
        "only `session` may be added"
    );
    session
}

#[test]
fn session_measures_the_current_period_across_unresponsive_probes() {
    let log = [
        "connecting",
        "verifying",
        "connected",
        "unresponsive",
        "connected",
        "unresponsive",
    ];
    assert_eq!(
        session(vpn(2, "unresponsive", &log), 1_102),
        json!({
            "connectedSince": 1_002,
            "connectedSeconds": 100,
            "lastDrop": null,
            "needsPerson": null,
        })
    );
    // The period begins at `connected`, not at a failed first probe.
    let log = ["verifying", "unresponsive", "connected"];
    assert_eq!(
        session(vpn(2, "connected", &log), 1_102)["connectedSince"],
        1_002
    );
    let log = ["verifying", "unresponsive"];
    assert_eq!(
        session(vpn(2, "unresponsive", &log), 1_102)["connectedSince"],
        Value::Null
    );
}

#[test]
fn session_of_a_full_log_without_the_start_is_unknown() {
    let up: Vec<&str> = std::iter::repeat_n(["connected", "unresponsive"], 30)
        .flatten()
        .collect();
    let unknown = session(vpn(2, "unresponsive", &up), NOW);
    assert_eq!(unknown["connectedSince"], Value::Null);
    assert_eq!(unknown["connectedSeconds"], Value::Null);
    // One entry less, or a visible start, and the period is known again.
    assert_eq!(
        session(vpn(2, "connected", &up[..59]), NOW)["connectedSince"],
        1_000
    );
    let mut visible = up;
    visible[0] = "verifying";
    visible[1] = "connected";
    assert_eq!(
        session(vpn(2, "unresponsive", &visible), NOW)["connectedSince"],
        1_001
    );
}

#[test]
fn session_reports_the_last_drop_but_never_a_requested_off() {
    let mut up = vpn(
        2,
        "connected",
        &[
            "gateway_timeout",
            "connecting",
            "connected",
            "dropped",
            "off",
            "connecting",
            "connected",
        ],
    );
    up["log"][3]["failure"] = json!({"code": "backend_failure", "step": "routes"});
    let printed = session(up, NOW);
    assert_eq!(
        printed["lastDrop"],
        json!({
            "timestamp": 1_003,
            "state": "dropped",
            "failure": {"code": "backend_failure", "step": "routes"},
        })
    );
    assert_eq!(printed["connectedSince"], 1_006);
    let off = session(vpn(2, "off", &["connected", "disconnecting", "off"]), NOW);
    assert_eq!(off["lastDrop"], Value::Null);
    assert_eq!(off["connectedSince"], Value::Null);
    assert_eq!(
        session(vpn(2, "dropped", &["dropped"]), NOW)["lastDrop"],
        json!({"timestamp": 1_000, "state": "dropped", "failure": null})
    );
}

#[test]
fn session_never_goes_negative_when_the_clock_went_back() {
    let printed = session(vpn(2, "connected", &["verifying", "connected"]), 500);
    assert_eq!(printed["connectedSince"], 1_001);
    assert_eq!(printed["connectedSeconds"], 0);
}

#[test]
fn hostile_snapshots_give_null_or_a_typed_error() {
    let empty = json!({
        "connectedSince": null, "connectedSeconds": null, "lastDrop": null, "needsPerson": null,
    });
    let profile = json!({"id": "a", "name": "Al\npha", "kind": "ipsec"});
    for log in [
        Value::Null,
        json!("text"),
        json!([1, null, {}]),
        json!([{"timestamp": -5, "state": "connected"}]),
        json!([{"timestamp": "soon", "state": "connected"}]),
        json!([{"timestamp": 5, "state": 7}]),
    ] {
        assert_eq!(
            session(
                json!({"profile": profile, "state": "connected", "log": log}),
                NOW
            ),
            empty,
            "{log}"
        );
    }
    let no_log = json!({"profile": profile, "state": "connected"});
    assert_eq!(session(no_log.clone(), NOW), empty);

    // The wait needs no log, and a line break in the name stays escaped
    // inside the one line.
    let mut running = no_log.clone();
    running["attempt"] = json!(3);
    let mut requested = running.clone();
    requested["attempt"] = json!(4);
    requested["state"] = json!("reconnecting");
    let mut up = requested.clone();
    up["state"] = json!("connected");
    let app = App::states(vec![running, requested, up]);
    let output = app
        .run(&["reconnect", "a", "--wait", "5", "--json"])
        .unwrap();
    assert_eq!(report(&output)["name"], "Al\npha");

    // A line break in an unknown state cannot add a line to stderr.
    let app = App::states(vec![
        vpn(1, "off", &[]),
        vpn(2, "connecting", &["connecting"]),
        vpn(2, "new\nstate", &["connecting", "new\nstate"]),
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "9"])),
        (1, "new\\nstate".to_owned(), String::new())
    );

    // The profile can vanish during the wait.
    let gone = r#"{"protocol":1,"reply":{"id":"x","snapshot":{"demo":false,"vpns":[]}}}"#;
    let app = App::new(vec![
        Step::Vpn(vpn(1, "off", &[])),
        Step::Vpn(vpn(2, "connecting", &["connecting"])),
        Step::Raw(gone.to_owned()),
    ]);
    assert_eq!(
        ended(app.run(&["connect", "Alpha", "--wait", "9"])),
        (4, "invalid_response".to_owned(), String::new())
    );
}

/// Socket text that would break the line, colour the terminal, or start a
/// control sequence with the one-character CSI.
const HOSTILE: &str = "x\n\u{1b}[31m\u{9b}";
const ESCAPED: &str = "x\\n\\u001b[31m\\u009b";

#[test]
fn an_error_code_from_the_socket_is_escaped_once() {
    let refused = |code: &str| Step::Raw(json!({"protocol": 1, "error": code}).to_string());
    let answered = |code: &str| {
        Step::Raw(json!({"protocol": 1, "reply": {"id": "x", "error": code}}).to_string())
    };
    let started = || {
        vec![
            Step::Vpn(vpn(1, "off", &[])),
            Step::Vpn(vpn(2, "connecting", &["connecting"])),
        ]
    };
    for error in [refused, answered] {
        // During the wait, and as the first answer of any command.
        let mut steps = started();
        steps.push(error(HOSTILE));
        assert_eq!(
            ended(App::new(steps).run(&["connect", "Alpha", "--wait", "9"])),
            (4, ESCAPED.to_owned(), String::new())
        );
        for args in [&["connect", "Alpha", "--wait", "9"][..], &["status"][..]] {
            assert_eq!(
                ended(App::new(vec![error(HOSTILE)]).run(args)),
                (1, ESCAPED.to_owned(), String::new())
            );
        }
    }
    let detail = json!({"protocol": 1, "reply": {
        "id": "x", "error": "invalid_ovpn", "detail": HOSTILE,
    }});
    assert_eq!(
        ended(
            App::new(vec![Step::Raw(detail.to_string())])
                .run_reading(&["ovpn", "inspect", "--file", "a.ovpn"], "client")
        ),
        (1, format!("invalid_ovpn: {ESCAPED}"), String::new())
    );
    // The code of a failure in the snapshot has its own path to stderr.
    let mut steps = started();
    steps.push(Step::Vpn(failed(2, "dropped", &["dropped"], HOSTILE)));
    assert_eq!(
        ended(App::new(steps).run(&["connect", "Alpha", "--wait", "9"])),
        (1, ESCAPED.to_owned(), String::new())
    );
}

#[test]
fn text_output_escapes_every_field_from_the_socket() {
    let snapshot = |vpn: Value| {
        Step::Raw(
            json!({"protocol": 1, "reply": {"id": "x", "snapshot": {"demo": false, "vpns": [vpn]}}})
                .to_string(),
        )
    };
    // The selector refuses control characters, so the name selects the id.
    let entry = |state: &str| {
        json!({
            "profile": {
                "id": HOSTILE, "name": "Alpha", "kind": "ssl", "gateway": "vpn.example.test",
                "username": "fixture", "networks": [HOSTILE], "port": 443, "certificate": "",
                "probeHost": "192.0.2.1", "probePort": 8443, "probeMethod": "tcp",
            },
            "state": state,
            "hasPassword": true,
            "log": [
                {"timestamp": 0, "state": HOSTILE},
                {"timestamp": 0, "state": HOSTILE, "failure": {"step": HOSTILE, "code": HOSTILE}},
            ],
        })
    };
    let state_line = format!("{ESCAPED}\t{ESCAPED}\n");
    for args in [
        &["connect", "Alpha"][..],
        &["reconnect", "Alpha"][..],
        &["disconnect", "Alpha"][..],
        &["probe", "Alpha"][..],
        &["disconnect-all"][..],
    ] {
        let app = App::new(vec![snapshot(entry("off")), snapshot(entry(HOSTILE))]);
        assert_eq!(app.run(args).unwrap(), state_line, "{args:?}");
    }
    for (args, input, state, expected) in [
        (
            &["profile", "remove", "Alpha"][..],
            "",
            "off",
            format!("{ESCAPED}\tremoved\n"),
        ),
        (
            &["profile", "set-networks", "Alpha", "192.0.2.0/24"][..],
            "",
            "off",
            format!("{ESCAPED}\tnetworks={ESCAPED}\n"),
        ),
        (
            &["profile", "set-secrets", "Alpha"][..],
            r#"{"password":"fixture"}"#,
            "off",
            format!("{ESCAPED}\tstored\n"),
        ),
        (
            &["dismiss", "Alpha"][..],
            "",
            "dropped",
            format!("{ESCAPED}\tdropped\n"),
        ),
    ] {
        let app = App::new(vec![snapshot(entry(state)), snapshot(entry(state))]);
        assert_eq!(app.run_reading(args, input).unwrap(), expected, "{args:?}");
    }
    // The first field is the local time, which depends on the machine.
    let log = App::new(vec![snapshot(entry("off"))])
        .run(&["log", "Alpha"])
        .unwrap();
    let fields: Vec<&str> = log
        .lines()
        .map(|line| line.split_once('\t').unwrap().1)
        .collect();
    assert_eq!(
        fields,
        [
            ESCAPED.to_owned(),
            format!("{ESCAPED}\t{ESCAPED}:{ESCAPED}")
        ]
    );

    let named = json!({
        "profile": {"id": HOSTILE, "name": HOSTILE, "kind": HOSTILE}, "state": HOSTILE,
    });
    assert_eq!(
        App::new(vec![snapshot(named.clone())])
            .run(&["status"])
            .unwrap(),
        format!("{ESCAPED}\t{ESCAPED}\t{ESCAPED}\t{ESCAPED}\n")
    );
    assert_eq!(
        App::new(vec![snapshot(entry("off")), snapshot(named)])
            .run_reading(
                &["profile", "save", "--file", "a.json"],
                &json!({"id": HOSTILE}).to_string()
            )
            .unwrap(),
        state_line
    );
    let ovpn = json!({"protocol": 1, "reply": {"id": "x", "ovpn": {
        "name": HOSTILE, "gateway": HOSTILE, "port": 1194,
    }}});
    assert_eq!(
        App::new(vec![Step::Raw(ovpn.to_string())])
            .run_reading(&["ovpn", "inspect", "--file", "a.ovpn"], "client")
            .unwrap(),
        format!("{ESCAPED}\t{ESCAPED}\t1194\n")
    );
    let helper = |fields: Value| {
        let mut snapshot = json!({"demo": false, "vpns": []});
        snapshot
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        Step::Raw(json!({"protocol": 1, "reply": {"id": "x", "snapshot": snapshot}}).to_string())
    };
    for (fields, expected) in [
        (json!({"helper": HOSTILE}), format!("{ESCAPED}\n")),
        (
            json!({"helper": HOSTILE, "componentOperation": HOSTILE}),
            state_line.clone(),
        ),
    ] {
        let read = App::new(vec![helper(fields.clone())]);
        assert_eq!(read.run(&["helper", "status"]).unwrap(), expected);
        let install = App::new(vec![helper(json!({})), helper(fields)]);
        assert_eq!(install.run(&["helper", "install"]).unwrap(), expected);
    }
    #[cfg(target_os = "linux")]
    {
        let mut reply = json!({"protocol": 1, "reply": {"id": "x", "snapshot": {
            "demo": false, "vpns": [entry("connected")],
        }}});
        reply["reply"]["snapshot"]["ovpnRouteDiagnostic"] = json!({
            "profileId": HOSTILE, "destination": "192.0.2.9", "status": HOSTILE,
            "interface": HOSTILE, "coverage": HOSTILE, "configuration": HOSTILE,
        });
        let app = App::new(vec![
            snapshot(entry("connected")),
            Step::Raw(reply.to_string()),
        ]);
        assert_eq!(
            app.run(&["ovpn", "inspect-route", "Alpha", "192.0.2.9"])
                .unwrap(),
            format!("{ESCAPED}\t192.0.2.9\t{ESCAPED}\t{ESCAPED}\t{ESCAPED}\t{ESCAPED}\n")
        );
    }
    let certificates = json!({"protocol": 1, "reply": {"id": "x", "certificates": [{
        "id": HOSTILE, "subject": HOSTILE, "issuer": HOSTILE, "notAfter": HOSTILE,
    }]}});
    assert_eq!(
        App::new(vec![Step::Raw(certificates.to_string())])
            .run(&["certificates", "list", "--module", "/fixture/module.so"])
            .unwrap(),
        format!("{ESCAPED}\t{ESCAPED}\t{ESCAPED}\t{ESCAPED}\n")
    );
    let quit = json!({"protocol": 1, "reply": {"id": "x", "quit": {
        "type": "confirm", "targets": [{"id": HOSTILE, "name": HOSTILE}],
    }}});
    assert_eq!(
        ended(App::new(vec![Step::Raw(quit.to_string())]).run(&["quit"])),
        (
            1,
            format!("confirmation_required\n{ESCAPED}\t{ESCAPED}"),
            String::new()
        )
    );
}

/// Escaping is for control characters only: accents, spaces, quotes and
/// backslashes reach the reader, and the profile selection, as they are.
#[test]
fn ordinary_text_is_printed_and_selected_as_it_is() {
    let name = "São João  – \"Ação\" \\ é 日本 🙂 /:;'";
    let vpn = json!({"profile": {"id": "a", "name": name, "kind": "ssl"}, "state": "off"});
    let app = App::states(vec![vpn.clone()]);
    assert_eq!(
        app.run(&["status"]).unwrap(),
        format!("a\t{name}\tssl\toff\n")
    );
    let app = App::states(vec![vpn.clone(), vpn]);
    assert_eq!(app.run(&["connect", name]).unwrap(), "a\toff\n");
    let error = json!({"protocol": 1, "error": name});
    assert_eq!(
        ended(App::new(vec![Step::Raw(error.to_string())]).run(&["status"])),
        (1, name.to_owned(), String::new())
    );
}
