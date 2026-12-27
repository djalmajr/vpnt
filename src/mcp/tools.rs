//! The tools: what each one tells the client, the arguments it takes and the
//! `vpnt ctl` action it stands for.

use crate::ctl::{self, Action, AttemptOptions, Failure, MAX_WAIT_SECONDS};
use serde_json::{Map, Value, json};
use std::time::Duration;

/// Short enough for a client that gives up on a call after 60 seconds.
const DEFAULT_WAIT_SECONDS: u64 = 45;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Tool {
    Status,
    Log,
    Connect,
    Reconnect,
    Disconnect,
    Probe,
    Quit,
}

impl Tool {
    pub(super) const ALL: [Self; 7] = [
        Self::Status,
        Self::Log,
        Self::Connect,
        Self::Reconnect,
        Self::Disconnect,
        Self::Probe,
        Self::Quit,
    ];

    pub(super) fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tool| tool.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Status => "vpn_status",
            Self::Log => "vpn_log",
            Self::Connect => "vpn_connect",
            Self::Reconnect => "vpn_reconnect",
            Self::Disconnect => "vpn_disconnect",
            Self::Probe => "vpn_probe",
            Self::Quit => "app_quit",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Status => {
                "Lists the VPN profiles with their state, session and log. Changes nothing."
            }
            Self::Log => "Returns the state history of one VPN profile. Changes nothing.",
            Self::Connect => {
                "Connects one VPN profile and waits for the tunnel. Kind ovpn sends an approval \
                 request to a person's phone: ask first if the person is there, and never connect \
                 it in an unattended task. On a profile already connecting, waits for that \
                 attempt. A timeout or a cancelled call does not stop the attempt: it continues \
                 in the app until vpn_disconnect."
            }
            Self::Reconnect => {
                "Drops the tunnel of one VPN profile, connects it again and waits for the tunnel. \
                 Kind ovpn asks a person for approval, as in vpn_connect. \
                 A timeout or a cancelled call does not stop the attempt: it continues in the app \
                 until vpn_disconnect."
            }
            Self::Disconnect => {
                "Disconnects one VPN profile, for every program on this computer. Returns when \
                 the app accepts the request; vpn_status shows when the tunnel is down."
            }
            Self::Probe => {
                "Asks the app to test now whether traffic passes through one VPN profile. The \
                 test can change the state that the app reports. Returns when the app accepts the \
                 request; vpn_status shows the result."
            }
            Self::Quit => {
                "Closes the VPN Tray app. With active VPNs, it refuses and returns them unless \
                 disconnect is true, which disconnects them all first."
            }
        }
    }

    fn annotations(self) -> Value {
        let changes = |destructive: bool, idempotent: bool| {
            json!({
                "readOnlyHint": false,
                "destructiveHint": destructive,
                "idempotentHint": idempotent,
            })
        };
        match self {
            Self::Status | Self::Log => json!({"readOnlyHint": true}),
            Self::Connect => changes(false, true),
            Self::Reconnect => changes(true, false),
            Self::Disconnect => changes(true, true),
            // Not read-only: after an unconfirmed cleanup, a probe asks the
            // component to check it again, and any probe can change the state.
            Self::Probe => changes(false, true),
            Self::Quit => changes(true, false),
        }
    }

    pub(super) fn definition(self) -> Value {
        let profile = json!({
            "type": "string",
            "minLength": 1,
            "description": "The id or the exact name of a profile, as in vpn_status.",
        });
        let (properties, required) = match self {
            Self::Status => (json!({}), json!([])),
            Self::Log | Self::Disconnect | Self::Probe => {
                (json!({"profile": profile}), json!(["profile"]))
            }
            Self::Connect | Self::Reconnect => (
                json!({
                    "profile": profile,
                    "wait_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_WAIT_SECONDS,
                        "default": DEFAULT_WAIT_SECONDS,
                        "description": "How long to wait for the tunnel.",
                    },
                }),
                json!(["profile"]),
            ),
            Self::Quit => (
                json!({
                    "disconnect": {
                        "type": "boolean",
                        "default": false,
                        "description": "Disconnect the active VPNs and quit.",
                    },
                }),
                json!([]),
            ),
        };
        json!({
            "name": self.name(),
            "description": self.description(),
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false,
            },
            "annotations": self.annotations(),
        })
    }

    /// The action for these arguments, or the sentence that refuses them. The
    /// sentence is fixed: a client may have sent a secret by mistake.
    pub(super) fn action(self, arguments: &Map<String, Value>) -> Result<Action, &'static str> {
        let mut arguments = Arguments(arguments.clone());
        let action = match self {
            Self::Status => Action::Status { json: true },
            Self::Log => Action::Log {
                profile: arguments.profile()?,
                json: true,
            },
            Self::Connect => Action::Connect {
                profile: arguments.profile()?,
                options: arguments.options()?,
            },
            Self::Reconnect => Action::Reconnect {
                profile: arguments.profile()?,
                options: arguments.options()?,
            },
            Self::Disconnect => Action::Disconnect {
                profile: arguments.profile()?,
                json: true,
            },
            Self::Probe => Action::Probe {
                profile: arguments.profile()?,
                json: true,
            },
            Self::Quit => Action::Quit {
                disconnect: arguments.disconnect()?,
            },
        };
        if arguments.0.is_empty() {
            Ok(action)
        } else {
            Err("There is an argument that this tool does not have.")
        }
    }

    /// The `tools/call` result of what `vpnt ctl` answered.
    pub(super) fn result(self, outcome: Result<String, Failure>) -> Value {
        let (is_error, text) = match outcome.and_then(|output| self.document(&output)) {
            Ok(text) => (false, text),
            Err(failure) => (true, failure_document(&failure)),
        };
        // `document` parsed the same text, and the other one is built here.
        let structured: Value = serde_json::from_str(&text).unwrap_or_default();
        json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
            "isError": is_error,
        })
    }

    /// The output of the command as one JSON object: `structuredContent` was
    /// always an object before 2026-07-28.
    fn document(self, output: &str) -> Result<String, Failure> {
        let output = output.trim_end();
        let text = match self {
            Self::Log => format!("{{\"log\":{output}}}"),
            // `vpnt ctl quit` prints nothing when the app accepts.
            Self::Quit => "{}".to_owned(),
            _ => output.to_owned(),
        };
        match serde_json::from_str(&text) {
            Ok(Value::Object(_)) => Ok(text),
            _ => Err(Failure::invalid_response()),
        }
    }
}

/// The code is what `vpnt ctl` prints after `error:`, and `exitCode` its exit
/// code.
fn failure_document(failure: &Failure) -> String {
    let code = match failure {
        Failure::QuitConfirmation { code, .. } => (*code).to_owned(),
        _ => failure.message(),
    };
    let mut document = json!({"error": {"code": code, "exitCode": ctl::exit_code(failure)}});
    match failure {
        Failure::QuitConfirmation { targets, .. } => {
            document["targets"] = targets
                .iter()
                .map(|target| json!({"id": target.id, "name": target.name}))
                .collect();
        }
        Failure::Attempt { output, .. } => {
            if let Ok(report) = serde_json::from_str(output) {
                document["report"] = report;
            }
        }
        _ => {}
    }
    document.to_string()
}

/// Each argument is taken out as it is read; what is left is unknown.
struct Arguments(Map<String, Value>);

impl Arguments {
    fn profile(&mut self) -> Result<String, &'static str> {
        match self.0.remove("profile") {
            Some(Value::String(profile)) => ctl::selector(&[profile]),
            _ => Err("profile must be a string with the id or the name of a profile."),
        }
    }

    fn options(&mut self) -> Result<AttemptOptions, &'static str> {
        let seconds = match self.0.remove("wait_seconds") {
            None => DEFAULT_WAIT_SECONDS,
            Some(value) => integer(&value)
                .filter(|seconds| (1..=MAX_WAIT_SECONDS).contains(seconds))
                .ok_or("wait_seconds must be an integer from 1 to 600.")?,
        };
        Ok(AttemptOptions {
            wait: Some(Duration::from_secs(seconds)),
            json: true,
        })
    }

    fn disconnect(&mut self) -> Result<bool, &'static str> {
        match self.0.remove("disconnect") {
            None => Ok(false),
            Some(Value::Bool(disconnect)) => Ok(disconnect),
            Some(_) => Err("disconnect must be true or false."),
        }
    }
}

/// In JSON Schema, `45.0` is an integer too.
fn integer(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|number| number.fract() == 0.0 && (0.0..=1e9).contains(number))
            .map(|number| number as u64)
    })
}
