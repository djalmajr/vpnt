//! `vpnt ctl update`: asks the running app for a new version and reads or
//! changes whether it looks for one by itself.
use super::{
    Exchange, Failure, LONG_TIMEOUT, SHORT_TIMEOUT, agent_view::Clock, call, client,
    get_snapshot_line, parse_reply, request_line,
};
use crate::update::{Mode, Status, UpdateView, Version};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{io, time::Duration};

/// The app gives its own request 20 s, and this command may join one.
const CHECK_LIMIT: Duration = Duration::from_secs(40);
const POLL_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateAction {
    Check { json: bool },
    Mode { set: Option<Mode>, json: bool },
}

impl UpdateAction {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        const USAGE: &str =
            "Expected vpnt ctl update check [--json] | update mode [notify|off] [--json].";
        let (args, json) = match args {
            [args @ .., flag] if flag == "--json" => (args, true),
            args => (args, false),
        };
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(match words[..] {
            ["check"] => Self::Check { json },
            ["mode"] => Self::Mode { set: None, json },
            ["mode", "notify"] => Self::Mode {
                set: Some(Mode::Notify),
                json,
            },
            ["mode", "off"] => Self::Mode {
                set: Some(Mode::Off),
                json,
            },
            _ => return Err(USAGE),
        })
    }
}

/// The part of the snapshot these commands read.
#[derive(Deserialize)]
struct View {
    version: String,
    #[serde(default)]
    demo: bool,
    #[serde(default)]
    update: Option<UpdateView>,
}

impl View {
    fn from_reply(snapshot: Option<Value>) -> Result<Self, Failure> {
        snapshot
            .and_then(|snapshot| serde_json::from_value(snapshot).ok())
            .ok_or_else(Failure::invalid_response)
    }

    /// An app without the field has no update service.
    fn update(&self) -> Result<&UpdateView, Failure> {
        self.update
            .as_ref()
            .ok_or_else(|| Failure::code("unsupported"))
    }
}

pub(super) fn run(
    exchange: &Exchange<'_>,
    clock: &dyn Clock,
    action: UpdateAction,
) -> Result<String, Failure> {
    match action {
        UpdateAction::Check { json } => check(exchange, clock, json),
        UpdateAction::Mode { set: None, json } => {
            let view =
                View::from_reply(call(exchange, &get_snapshot_line(), SHORT_TIMEOUT)?.snapshot)?;
            let text = mode_text(&view, json)?;
            Ok(if view.demo && !json {
                format!("demo mode\n{text}")
            } else {
                text
            })
        }
        UpdateAction::Mode {
            set: Some(mode),
            json,
        } => {
            refuse_before_sending(exchange, LONG_TIMEOUT)?;
            let line = request_line(serde_json::json!({"type": "set_update_mode", "mode": mode}));
            let view = View::from_reply(call(exchange, &line, LONG_TIMEOUT)?.snapshot)?;
            mode_text(&view, json)
        }
    }
}

/// The demo knows no real version, and an app without the service cannot
/// answer.
fn refuse_before_sending(exchange: &Exchange<'_>, timeout: Duration) -> Result<(), Failure> {
    let view = View::from_reply(call(exchange, &get_snapshot_line(), timeout)?.snapshot)?;
    if view.demo {
        return Err(Failure::code("demo_mode"));
    }
    view.update().map(|_| ())
}

fn mode_text(view: &View, json: bool) -> Result<String, Failure> {
    let mode = view.update()?.mode;
    if json {
        return line(&serde_json::json!({"mode": mode}));
    }
    Ok(format!("{}\n", mode.name()))
}

fn check(exchange: &Exchange<'_>, clock: &dyn Clock, json: bool) -> Result<String, Failure> {
    let deadline = clock.now() + CHECK_LIMIT;
    let left = || deadline.saturating_duration_since(clock.now());
    refuse_before_sending(exchange, SHORT_TIMEOUT)?;
    let request = request_line(serde_json::json!({"type": "check_update"}));
    let mut view = View::from_reply(call(exchange, &request, SHORT_TIMEOUT)?.snapshot)?;
    while view.update()?.status == Status::Checking {
        clock.sleep(POLL_INTERVAL.min(left()));
        if left().is_zero() {
            break;
        }
        let raw = match exchange(&get_snapshot_line(), SHORT_TIMEOUT.min(left())) {
            Ok(raw) => raw,
            // The deadline cut this read short: the last answer stands.
            Err(client::ClientError::Io(error))
                if left().is_zero()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                break;
            }
            Err(error) => return Err(Failure::from_client(error)),
        };
        // A refused read says nothing about the check, so it must not end with
        // the exit code of a failed one.
        let reply = parse_reply(&raw).map_err(|failure| match failure {
            Failure::Code(code) => Failure::Io(code),
            other => other,
        })?;
        view = View::from_reply(reply.snapshot)?;
    }
    report(&view, json)
}

/// The `--json` document of `update check`; an absent value is `null`.
#[derive(Serialize)]
struct Report {
    version: String,
    status: Status,
    latest: Option<String>,
    url: Option<String>,
    mode: Mode,
}

fn report(view: &View, json: bool) -> Result<String, Failure> {
    let update = view.update()?;
    let version = Version::parse(&view.version).ok_or_else(Failure::invalid_response)?;
    let latest = match &update.latest {
        Some(latest) => Some(Version::parse(latest).ok_or_else(Failure::invalid_response)?),
        None => None,
    };
    let document = Report {
        version: version.to_string(),
        status: update.status,
        latest: latest.map(|latest| latest.to_string()),
        url: latest.map(Version::page),
        mode: update.mode,
    };
    let document = if json {
        line(&document)?
    } else {
        String::new()
    };
    let failure = |exit, code: &str| {
        Err(Failure::Attempt {
            exit,
            code: code.to_owned(),
            output: document.clone(),
        })
    };
    match (update.status, latest) {
        (Status::Checking, _) => failure(5, "wait_timeout"),
        (Status::Failed, _) => failure(1, "failed"),
        _ if json => Ok(document),
        (Status::Available, Some(latest)) => {
            Ok(format!("available\t{latest}\t{}\n", latest.page()))
        }
        (Status::Current, None) => Ok(format!("current\t{version}\n")),
        _ => Err(Failure::invalid_response()),
    }
}

fn line(document: &impl Serialize) -> Result<String, Failure> {
    serde_json::to_string(document)
        .map(|text| format!("{text}\n"))
        .map_err(|_| Failure::invalid_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::client::ClientError;
    use serde_json::json;
    use std::{cell::Cell, time::Instant};

    struct FakeClock {
        base: Instant,
        elapsed: Cell<Duration>,
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.base + self.elapsed.get()
        }
        fn unix_seconds(&self) -> u64 {
            unreachable!("no command here reads the wall clock")
        }
        fn sleep(&self, duration: Duration) {
            assert!(!duration.is_zero(), "a wait must not spin");
            self.elapsed.set(self.elapsed.get() + duration);
        }
    }

    /// Runs `update check` against an app that answers `status(elapsed)`, and
    /// returns the outcome, the time it took and the commands it sent.
    fn check(
        json: bool,
        answer: impl Fn(Duration, Duration) -> Result<Value, io::ErrorKind>,
    ) -> (Result<String, Failure>, Duration, Vec<String>) {
        let clock = FakeClock {
            base: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
        };
        let sent = std::cell::RefCell::new(Vec::new());
        let outcome = run(
            &|line, timeout| {
                let request: Value = serde_json::from_str(line).unwrap();
                let command = &request["request"]["command"]["type"];
                sent.borrow_mut().push(command.as_str().unwrap().to_owned());
                match answer(clock.elapsed.get(), timeout) {
                    Ok(reply) => Ok(json!({"protocol": 1, "reply": reply}).to_string()),
                    Err(kind) => {
                        clock.elapsed.set(clock.elapsed.get() + timeout);
                        Err(ClientError::Io(kind.into()))
                    }
                }
            },
            &clock,
            UpdateAction::Check { json },
        );
        (outcome, clock.elapsed.get(), sent.into_inner())
    }

    fn reply(status: &str) -> Value {
        json!({"id": "x", "snapshot": {"version": "0.5.0", "demo": false, "vpns": [],
            "update": {"mode": "off", "status": status, "notice": false}}})
    }

    #[test]
    fn a_check_is_sent_once_and_followed_until_it_ends() {
        let (outcome, elapsed, sent) = check(false, |elapsed, _| {
            Ok(reply(if elapsed < Duration::from_secs(39) {
                "checking"
            } else {
                "current"
            }))
        });
        assert_eq!(outcome.unwrap(), "current\t0.5.0\n");
        assert_eq!(elapsed, Duration::from_secs(39));
        assert_eq!(sent[..3], ["get_snapshot", "check_update", "get_snapshot"]);
        assert_eq!(
            sent.iter().filter(|name| *name == "check_update").count(),
            1
        );
    }

    #[test]
    fn a_check_that_does_not_end_stops_at_40_seconds_with_exit_5() {
        let stalled = |elapsed: Duration, _| {
            if elapsed < Duration::from_secs(30) {
                Ok(reply("checking"))
            } else {
                Err(io::ErrorKind::TimedOut)
            }
        };
        let running = |_, _| Ok(reply("checking"));
        for (outcome, elapsed, _) in [check(true, running), check(true, stalled)] {
            let Err(Failure::Attempt { exit, code, output }) = outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!((exit, code.as_str()), (5, "wait_timeout"));
            assert_eq!(
                output,
                "{\"version\":\"0.5.0\",\"status\":\"checking\",\"latest\":null,\"url\":null,\"mode\":\"off\"}\n"
            );
            assert_eq!(elapsed, Duration::from_secs(40));
        }
    }

    #[test]
    fn a_refused_read_is_not_reported_as_a_failed_check() {
        let (outcome, _, _) = check(false, |elapsed, _| {
            Ok(if elapsed.is_zero() {
                reply("checking")
            } else {
                json!({"id": "x", "error": "backend_unavailable"})
            })
        });
        assert!(matches!(outcome, Err(Failure::Io(code)) if code == "backend_unavailable"));
    }
}
