//! `vpnt ctl update`: asks the running app for a new version, reads or changes
//! whether it looks for one by itself, and makes it install the new version.
use super::{
    Exchange, Failure, LONG_TIMEOUT, QuitTarget, SHORT_TIMEOUT, agent_view::Clock, call, client,
    get_snapshot_line, parse_reply, request_line,
};
use crate::{
    session::ConnectionState,
    update::{InstallPhase, InstallView, Mode, Status, UpdateView, Version},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{self, Write},
    time::{Duration, Instant},
};

/// The app gives its own request 20 s, and this command may join one.
const CHECK_LIMIT: Duration = Duration::from_secs(40);
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Above the limits of the app: 15 minutes to download and 5 to copy.
const PREPARE_LIMIT: Duration = Duration::from_secs(30 * 60);
/// From the confirmation to the answer of the new app.
const RESTART_LIMIT: Duration = Duration::from_secs(90);
/// Waiting for the person to type the password in the system window.
const PASSWORD_LIMIT: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateAction {
    Check { json: bool },
    Mode { set: Option<Mode>, json: bool },
    Install { json: bool },
}

impl UpdateAction {
    pub(super) fn parse(args: &[String]) -> Result<Self, &'static str> {
        const USAGE: &str = "Expected vpnt ctl update check [--json] | update mode [notify|auto|off] [--json] | update install [--json].";
        let (args, json) = match args {
            [args @ .., flag] if flag == "--json" => (args, true),
            args => (args, false),
        };
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(match words[..] {
            ["check"] => Self::Check { json },
            ["install"] => Self::Install { json },
            ["mode"] => Self::Mode { set: None, json },
            ["mode", "notify"] => Self::Mode {
                set: Some(Mode::Notify),
                json,
            },
            ["mode", "auto"] => Self::Mode {
                set: Some(Mode::Auto),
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
    /// Read only by `install`.
    #[serde(default)]
    vpns: Value,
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
        UpdateAction::Check { json } => report(&check(exchange, clock)?, json),
        UpdateAction::Install { json } => install(exchange, clock, json, &mut |phase| {
            // The outcome does not depend on somebody reading this.
            let _ = writeln!(io::stderr(), "{phase}");
        }),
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

/// Makes one check, or joins the one running, and gives the app after it.
fn check(exchange: &Exchange<'_>, clock: &dyn Clock) -> Result<View, Failure> {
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
            Err(client::ClientError::Io(error)) if left().is_zero() && is_timeout(&error) => break,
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
    Ok(view)
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

impl View {
    /// The VPNs that an installation would turn off.
    fn active(&self) -> Result<Vec<QuitTarget>, Failure> {
        #[derive(Deserialize)]
        struct Vpn {
            profile: QuitTarget,
            state: ConnectionState,
        }
        let vpns = Vec::<Vpn>::deserialize(&self.vpns).map_err(|_| Failure::invalid_response())?;
        let active = vpns.into_iter().filter(|vpn| vpn.state.active());
        Ok(active.map(|vpn| vpn.profile).collect())
    }

    /// The installation of `version`, if it is still the one of the app.
    fn installation(&self, version: &str) -> Option<&InstallView> {
        let install = self.update.as_ref()?.install.as_ref()?;
        (install.version == version).then_some(install)
    }
}

/// The `--json` document of `update install`; an absent value is `null`.
#[derive(Clone, Serialize)]
struct Installation {
    /// `current`, `installed`, or why it is neither.
    status: String,
    from: String,
    to: Option<String>,
    /// macOS will ask for the password of the administrator component.
    component: bool,
    /// The system asks for the administrator password to install.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    password: bool,
}

impl Installation {
    fn ended(&self, exit: i32, code: &str, json: bool) -> Failure {
        let document = Self {
            status: code.to_owned(),
            ..self.clone()
        };
        let output = if json {
            line(&document)
        } else {
            Ok(String::new())
        };
        match output {
            Ok(output) => Failure::Attempt {
                exit,
                code: code.to_owned(),
                output,
            },
            Err(failure) => failure,
        }
    }
}

/// A VPN is on: this command turns none off.
fn refuse_active(targets: Vec<QuitTarget>) -> Result<(), Failure> {
    if targets.is_empty() {
        return Ok(());
    }
    Err(Failure::QuitConfirmation {
        code: "profile_busy",
        targets,
    })
}

/// Installs the latest version and waits for the new app. What the app does
/// goes on when this command is interrupted.
fn install(
    exchange: &Exchange<'_>,
    clock: &dyn Clock,
    json: bool,
    follow: &mut dyn FnMut(&str),
) -> Result<String, Failure> {
    let view = check(exchange, clock)?;
    let update = view.update()?;
    let from = Version::parse(&view.version).ok_or_else(Failure::invalid_response)?;
    let mut document = Installation {
        status: "current".into(),
        from: from.to_string(),
        to: None,
        component: false,
        password: false,
    };
    // The outcomes of `update check`.
    match update.status {
        Status::Available | Status::Current => {}
        Status::Checking => return Err(document.ended(5, "wait_timeout", json)),
        Status::Failed => return Err(document.ended(1, "failed", json)),
        Status::Idle => return Err(Failure::invalid_response()),
    }
    let Some(latest) = &update.latest else {
        return if json {
            line(&document)
        } else {
            Ok(format!("current\t{from}\n"))
        };
    };
    let to = Version::parse(latest)
        .ok_or_else(Failure::invalid_response)?
        .to_string();
    document.to = Some(to.clone());
    if !update.installable {
        return Err(Failure::code("unsupported"));
    }
    refuse_active(view.active()?)?;

    let command = serde_json::json!({"type": "install_update", "version": to});
    let mut view =
        View::from_reply(call(exchange, &request_line(command), SHORT_TIMEOUT)?.snapshot)?;
    let deadline = clock.now() + PREPARE_LIMIT;
    let mut shown = None;
    loop {
        // Somebody canceled it in the window.
        let install = view
            .installation(&to)
            .ok_or_else(|| document.ended(1, "operation_canceled", json))?;
        document.component = install.component;
        document.password = install.password;
        show(install, &mut shown, follow);
        match install.phase {
            InstallPhase::Failed => return Err(failed(&document, install, json)),
            InstallPhase::Ready => break,
            // Confirmed in the window.
            InstallPhase::Disconnecting | InstallPhase::Installing => break,
            InstallPhase::Downloading | InstallPhase::Checking => {}
        }
        if clock.now() >= deadline {
            return Err(document.ended(5, "wait_timeout", json));
        }
        clock.sleep(POLL_INTERVAL);
        view = View::from_reply(call(exchange, &get_snapshot_line(), SHORT_TIMEOUT)?.snapshot)?;
    }

    let confirmed = clock.now();
    if view.installation(&to).map(|install| install.phase) == Some(InstallPhase::Ready) {
        refuse_active(view.active()?)?;
        let command =
            serde_json::json!({"type": "confirm_update", "version": to, "confirmed_ids": []});
        view = View::from_reply(call(exchange, &request_line(command), SHORT_TIMEOUT)?.snapshot)?;
    }
    // While the app says that the system waits for the password, the 90 s start
    // over at each answer, up to a limit. Silence is the app that closed: it has
    // the whole 90 s, also right before the limit.
    let mut deadline = confirmed + RESTART_LIMIT;
    let mut password_deadline: Option<Instant> = None;
    loop {
        if view.version == to {
            document.status = "installed".into();
            return installed(&document, json);
        }
        let install = view
            .installation(&to)
            .ok_or_else(|| document.ended(1, "operation_canceled", json))?;
        document.password = install.password;
        show(install, &mut shown, follow);
        if install.password && install.phase == InstallPhase::Installing {
            let now = clock.now();
            let limit = *password_deadline.get_or_insert_with(|| {
                follow("The system asks for the administrator password.");
                now + PASSWORD_LIMIT
            });
            if now >= limit {
                return Err(document.ended(5, "wait_timeout", json));
            }
            deadline = now + RESTART_LIMIT;
        }
        if install.phase == InstallPhase::Failed {
            return Err(failed(&document, install, json));
        }
        view = loop {
            let left = deadline.saturating_duration_since(clock.now());
            if left.is_zero() {
                return Err(document.ended(5, "wait_timeout", json));
            }
            clock.sleep(POLL_INTERVAL.min(left));
            let left = deadline.saturating_duration_since(clock.now());
            // One app leaves and the other comes: until then nobody answers, or
            // the answer stops in the middle.
            if !left.is_zero()
                && let Ok(raw) = exchange(&get_snapshot_line(), SHORT_TIMEOUT.min(left))
                && let Ok(reply) = parse_reply(&raw)
            {
                break View::from_reply(reply.snapshot)?;
            }
        };
    }
}

fn show(install: &InstallView, shown: &mut Option<InstallPhase>, follow: &mut dyn FnMut(&str)) {
    if shown.replace(install.phase) != Some(install.phase) && install.phase != InstallPhase::Failed
    {
        follow(install.phase.name());
    }
}

fn failed(document: &Installation, install: &InstallView, json: bool) -> Failure {
    match install.reason {
        Some(reason) => document.ended(1, reason.name(), json),
        None => Failure::invalid_response(),
    }
}

fn installed(document: &Installation, json: bool) -> Result<String, Failure> {
    if json {
        return line(document);
    }
    let to = document.to.as_deref().unwrap_or_default();
    let mut text = format!("installed\t{}\t{to}\n", document.from);
    if document.component {
        text.push_str("macOS will ask for the password to update the administrator component.\n");
    }
    Ok(text)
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
    fn update_mode_parses_auto_and_its_usage_names_it() {
        assert_eq!(
            UpdateAction::parse(&["mode".into(), "auto".into()]).unwrap(),
            UpdateAction::Mode {
                set: Some(Mode::Auto),
                json: false,
            }
        );
        assert_eq!(
            UpdateAction::parse(&["mode".into(), "auto".into(), "--json".into()]).unwrap(),
            UpdateAction::Mode {
                set: Some(Mode::Auto),
                json: true,
            }
        );
        assert!(UpdateAction::parse(&["mode".into(), "bogus".into()]).is_err());
    }

    #[test]
    fn update_mode_auto_sends_auto_and_prints_it() {
        let clock = FakeClock {
            base: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
        };
        let sent = std::cell::RefCell::new(Vec::new());
        let outcome = run(
            &|line, _timeout| {
                let request: Value = serde_json::from_str(line).unwrap();
                let command = request["request"]["command"].clone();
                sent.borrow_mut().push(command.to_string());
                let mode = command.get("mode").and_then(Value::as_str).unwrap_or("off");
                Ok(json!({"protocol": 1, "reply": {"id": "x", "snapshot": {
                    "version": "0.5.0", "demo": false, "vpns": [],
                    "update": {"mode": mode, "status": "current", "notice": false}
                }}})
                .to_string())
            },
            &clock,
            UpdateAction::Mode {
                set: Some(Mode::Auto),
                json: false,
            },
        );
        assert_eq!(outcome.unwrap(), "auto\n");
        assert!(
            sent.borrow()
                .iter()
                .any(|line| line.contains(r#""mode":"auto""#))
        );
    }

    #[test]
    fn update_mode_auto_unsupported_is_an_error() {
        let clock = FakeClock {
            base: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
        };
        let outcome = run(
            &|line, _timeout| {
                let request: Value = serde_json::from_str(line).unwrap();
                if request["request"]["command"]["type"] == "set_update_mode" {
                    return Ok(json!({"protocol": 1, "reply": {"id": "x",
                        "error": "unsupported"}})
                    .to_string());
                }
                Ok(json!({"protocol": 1, "reply": {"id": "x", "snapshot": {
                    "version": "0.5.0", "demo": false, "vpns": [],
                    "update": {"mode": "off", "status": "current", "notice": false}
                }}})
                .to_string())
            },
            &clock,
            UpdateAction::Mode {
                set: Some(Mode::Auto),
                json: false,
            },
        );
        assert!(
            matches!(outcome, Err(Failure::Code(ref code)) if code == "unsupported"),
            "{outcome:?}"
        );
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

    /// Runs `update install` against an app that answers by the time and by the
    /// command. Gives the outcome, the time and the phases that were shown.
    fn follow(
        answer: impl Fn(Duration, &str) -> Option<Value>,
    ) -> (Result<String, Failure>, Duration, Vec<String>) {
        follow_json(answer, false)
    }

    fn follow_json(
        answer: impl Fn(Duration, &str) -> Option<Value>,
        json: bool,
    ) -> (Result<String, Failure>, Duration, Vec<String>) {
        let clock = FakeClock {
            base: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
        };
        let mut shown = Vec::new();
        let outcome = install(
            &|line, timeout| {
                assert!(!timeout.is_zero());
                let request: Value = serde_json::from_str(line).unwrap();
                let command = &request["request"]["command"]["type"];
                match answer(clock.elapsed.get(), command.as_str().unwrap()) {
                    Some(snapshot) => {
                        let reply = json!({"id": "x", "snapshot": snapshot});
                        Ok(json!({"protocol": 1, "reply": reply}).to_string())
                    }
                    None => Err(ClientError::NotRunning),
                }
            },
            &clock,
            json,
            &mut |phase| shown.push(phase.to_owned()),
        );
        (outcome, clock.elapsed.get(), shown)
    }

    fn app(version: &str, phase: Option<&str>) -> Option<Value> {
        app_password(version, phase, false)
    }

    fn app_password(version: &str, phase: Option<&str>, password: bool) -> Option<Value> {
        let mut update = json!({"mode": "off", "status": "available", "latest": "0.6.1",
            "notice": false, "installable": true});
        if let Some(phase) = phase {
            let mut install = json!({"version": "0.6.1", "phase": phase, "received": 1,
                "size": 1, "component": false});
            if password {
                install["password"] = json!(true);
            }
            update["install"] = install;
        }
        Some(json!({"version": version, "demo": false, "vpns": [], "update": update}))
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn the_new_app_has_90_seconds_after_the_confirmation() {
        // The package takes 20 minutes, and the new app `restart` seconds.
        let run = |restart: u64| {
            follow(move |elapsed, command| {
                let back = 20 * MINUTE + Duration::from_secs(restart);
                match command {
                    "confirm_update" => app("0.5.0", Some("disconnecting")),
                    "install_update" => app("0.5.0", Some("downloading")),
                    _ if elapsed.is_zero() => app("0.5.0", None),
                    _ if elapsed < 20 * MINUTE => app("0.5.0", Some("downloading")),
                    _ if elapsed == 20 * MINUTE => app("0.5.0", Some("ready")),
                    _ if elapsed < back => None,
                    _ => app("0.6.1", None),
                }
            })
        };
        let (outcome, elapsed, shown) = run(89);
        assert_eq!(outcome.unwrap(), "installed\t0.5.0\t0.6.1\n");
        assert_eq!(elapsed, 20 * MINUTE + Duration::from_secs(89));
        assert_eq!(shown, ["downloading", "ready", "disconnecting"]);
        let (outcome, elapsed, _) = run(91);
        assert!(
            matches!(&outcome, Err(Failure::Attempt { exit: 5, code, .. }) if code == "wait_timeout"),
            "{outcome:?}"
        );
        assert_eq!(elapsed, 20 * MINUTE + Duration::from_secs(90));
    }

    /// Ready at 10 s; the new app answers after `password_for` seconds in
    /// `installing` with `password`, or never.
    fn password_run(
        password_for: Option<Duration>,
    ) -> (Result<String, Failure>, Duration, Vec<String>) {
        follow_json(
            move |elapsed, command| {
                assert!(elapsed < 12 * MINUTE, "it never gives up");
                let back = password_for
                    .map(|for_| Duration::from_secs(10) + for_)
                    .unwrap_or(Duration::MAX);
                match command {
                    "confirm_update" => app("0.5.0", Some("disconnecting")),
                    "install_update" => app("0.5.0", Some("downloading")),
                    _ if elapsed.is_zero() => app("0.5.0", None),
                    _ if elapsed < Duration::from_secs(10) => app("0.5.0", Some("downloading")),
                    _ if elapsed == Duration::from_secs(10) => app("0.5.0", Some("ready")),
                    _ if elapsed < back => app_password("0.5.0", Some("installing"), true),
                    _ => app("0.6.1", None),
                }
            },
            true,
        )
    }

    #[test]
    fn the_password_wait_runs_past_90_seconds_and_reports_password() {
        // 100 s in the system window: past the 90 s of the new app.
        let (outcome, elapsed, shown) = password_run(Some(Duration::from_secs(100)));
        assert_eq!(
            outcome.unwrap(),
            "{\"status\":\"installed\",\"from\":\"0.5.0\",\"to\":\"0.6.1\",\"component\":false,\"password\":true}\n"
        );
        assert_eq!(elapsed, Duration::from_secs(110));
        assert_eq!(
            shown,
            [
                "downloading",
                "ready",
                "disconnecting",
                "installing",
                "The system asks for the administrator password.",
            ]
        );
    }

    #[test]
    fn the_password_wait_stops_at_10_minutes() {
        let (outcome, elapsed, _) = password_run(None);
        assert!(
            matches!(&outcome, Err(Failure::Attempt { exit: 5, code, .. }) if code == "wait_timeout"),
            "{outcome:?}"
        );
        assert_eq!(
            elapsed,
            Duration::from_secs(10) + Duration::from_millis(500) + 10 * MINUTE
        );
    }

    #[test]
    fn a_password_right_before_the_limit_leaves_90_seconds_to_the_new_app() {
        let closed = Duration::from_secs(10) + 10 * MINUTE;
        let opened = closed + Duration::from_secs(80);
        let (outcome, elapsed, _) = follow(move |elapsed, command| match command {
            "confirm_update" => app("0.5.0", Some("disconnecting")),
            "install_update" => app("0.5.0", Some("downloading")),
            _ if elapsed.is_zero() => app("0.5.0", None),
            _ if elapsed < Duration::from_secs(10) => app("0.5.0", Some("downloading")),
            _ if elapsed == Duration::from_secs(10) => app("0.5.0", Some("ready")),
            _ if elapsed < closed => app_password("0.5.0", Some("installing"), true),
            _ if elapsed < opened => None,
            _ => app("0.6.1", None),
        });
        assert_eq!(outcome.unwrap(), "installed\t0.5.0\t0.6.1\n");
        assert_eq!(elapsed, opened);
    }

    #[test]
    fn after_the_password_the_new_app_has_90_seconds() {
        // The app closes at 110 s, or goes on without the password, and the new
        // one never answers.
        for closed in [true, false] {
            let (outcome, elapsed, _) = follow(move |elapsed, command| match command {
                "confirm_update" => app("0.5.0", Some("disconnecting")),
                "install_update" => app("0.5.0", Some("downloading")),
                _ if elapsed.is_zero() => app("0.5.0", None),
                _ if elapsed < Duration::from_secs(10) => app("0.5.0", Some("downloading")),
                _ if elapsed == Duration::from_secs(10) => app("0.5.0", Some("ready")),
                _ if elapsed < Duration::from_secs(110) => {
                    app_password("0.5.0", Some("installing"), true)
                }
                _ if closed => None,
                _ => app("0.5.0", Some("installing")),
            });
            assert!(
                matches!(&outcome, Err(Failure::Attempt { exit: 5, code, .. }) if code == "wait_timeout"),
                "{outcome:?}"
            );
            // The last answer about the password came at 109.5 s.
            assert_eq!(elapsed, Duration::from_millis(199_500), "closed: {closed}");
        }
    }

    #[test]
    fn a_preparation_that_never_ends_is_left_after_30_minutes() {
        let (outcome, elapsed, _) =
            follow(|_, command| app("0.5.0", (command != "check_update").then_some("checking")));
        assert!(
            matches!(&outcome, Err(Failure::Attempt { exit: 5, code, .. }) if code == "wait_timeout"),
            "{outcome:?}"
        );
        assert_eq!(elapsed, 30 * MINUTE);
    }

    #[test]
    fn a_failure_after_the_confirmation_is_the_outcome() {
        let (outcome, _, _) = follow(|elapsed, command| match command {
            "install_update" => app("0.5.0", Some("ready")),
            "confirm_update" => app("0.5.0", Some("installing")),
            _ if elapsed.is_zero() => app("0.5.0", None),
            _ => {
                let mut app = app("0.5.0", Some("failed")).unwrap();
                app["update"]["install"]["reason"] = json!("vpn");
                Some(app)
            }
        });
        assert!(
            matches!(&outcome, Err(Failure::Attempt { exit: 1, code, .. }) if code == "vpn"),
            "{outcome:?}"
        );
    }
}
