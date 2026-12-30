use crate::{
    model::{Profile, Snapshot, valid_profile_id},
    preferences::Preferences,
    secrets::Secret,
    session::ConnectionState,
};
use serde::{Deserialize, Serialize};

pub mod ovpn;
mod preferences;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: String,
    pub command: Command,
    #[serde(default)]
    pub locale: Option<crate::localization::Locale>,
}

// One command is decoded per bridge request; boxing the profile would only
// move the allocation and touch every constructor.
#[allow(clippy::large_enum_variant)]
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    // Empty struct variants reject extra fields; serde unit variants do not.
    GetSnapshot {},
    Connect {
        id: String,
    },
    Disconnect {
        id: String,
    },
    Toggle {
        id: String,
    },
    Reconnect {
        id: String,
    },
    DisconnectAll {},
    Probe {
        id: String,
    },
    SaveProfile {
        profile: Profile,
        #[serde(default)]
        ovpn_config: Option<String>,
    },
    InspectOvpn {
        content: String,
    },
    /// Explicit, on-demand route check for one OpenVPN profile: the broker
    /// validates the IPv4 unicast destination and answers through the
    /// snapshot. Linux-only, like the runtime observation it reads.
    #[cfg(target_os = "linux")]
    InspectOvpnRoute {
        id: String,
        destination: String,
    },
    ListCertificates {
        module: String,
    },
    RemoveProfile {
        id: String,
    },
    SaveSecrets {
        id: String,
        password: Secret,
        psk: Secret,
    },
    SetDemoState {
        id: String,
        state: ConnectionState,
    },
    SetPreferences {
        #[serde(deserialize_with = "preferences::deserialize")]
        preferences: Preferences,
    },
    InstallHelper {},
    EnrollHelper {},
    RemoveHelper {},
    Hide {},
    OpenProject {},
    Quit {},
    /// The typed quit contract: the absence of `confirmed_ids` asks the app
    /// for the current selection, the presence returns the exact ids of the
    /// dialog. The broker owns the selection and duplicate comparison.
    RequestQuit {
        #[serde(default)]
        confirmed_ids: Option<Vec<String>>,
    },
    /// The UI reports that the quit confirmation (or its error) closed
    /// without exiting: the host answers ok before the broker and the
    /// command has no effect beyond unmarking the dialog on Linux.
    QuitDialogClosed {},
    Resize {
        height: u32,
    },
    Dismiss {
        id: String,
        state: ConnectionState,
        log_len: u32,
        last_timestamp: Option<u64>,
    },
    /// Starts a check for a new version or joins the one running. The answer
    /// is immediate; the outcome comes in a later snapshot.
    CheckUpdate {},
    /// Hides the notice of the snapshot's present `latest`.
    SnoozeUpdate {
        version: String,
    },
    SetUpdateMode {
        mode: crate::update::Mode,
    },
    /// Opens the page of the present `latest`. The host builds the address.
    OpenRelease {},
    /// Brings the present `latest` and checks it, with the VPNs still up. It
    /// stops at `ready`. Asked again for the same version, it changes nothing,
    /// or tries again after a failure.
    InstallUpdate {
        version: String,
    },
    /// Turns off the VPNs of `targets` and replaces the app. Refused with
    /// `update_changed` when `confirmed_ids` is not exactly that list any more.
    ConfirmUpdate {
        version: String,
        confirmed_ids: Vec<String>,
    },
    /// Goes back to the notice. The package that was already checked is kept.
    CancelUpdate {},
    /// The window reports whether a form is open, so the automatic mode
    /// knows the person is typing. Answered like `GetSnapshot`: no state
    /// changes, no intent, and the automatic mode may act again once it
    /// closes. It is not a `ctl` or MCP command.
    SetDraft {
        open: bool,
    },
    /// Internal, Linux-only: a second copy of the app asks the running one
    /// to show its panel. Accepted only over the local control channel and
    /// handled by the Linux host before the actor; never a `vpnt ctl` or
    /// MCP command, and never forwarded to the broker.
    #[cfg(target_os = "linux")]
    ShowPanel {},
}

/// The typed quit outcome carried by a confirmation or finalization reply.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuitResult {
    /// The selection must be confirmed before any change is requested.
    Confirm { targets: Vec<QuitTargetView> },
    /// The teardown finished: the app is finalizing.
    Exit {},
}

/// One session the quit would disconnect — the same id and name the broker
/// reports, as the dialog shows them.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuitTargetView {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Reply {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ovpn: Option<OvpnInspection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates: Option<Vec<CertificateView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quit: Option<QuitResult>,
}

#[derive(Debug, Serialize)]
pub struct OvpnInspection {
    pub name: Option<String>,
    pub gateway: String,
    pub port: u16,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateView {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

impl Reply {
    pub fn error(id: String, code: &str) -> Self {
        Self {
            id,
            error: Some(code.into()),
            ..Self::default()
        }
    }

    pub fn from_result(id: String, result: Result<Snapshot, &'static str>) -> Self {
        match result {
            Ok(snapshot) => Self {
                id,
                snapshot: Some(snapshot),
                ..Self::default()
            },
            Err(error) => Self::error(id, error),
        }
    }

    /// The confirmation reply: the current selection, and the normal snapshot.
    pub fn confirm_quit(id: String, snapshot: Snapshot, targets: Vec<QuitTargetView>) -> Self {
        Self {
            id,
            snapshot: Some(snapshot),
            quit: Some(QuitResult::Confirm { targets }),
            ..Self::default()
        }
    }

    /// The finalization reply: the normal snapshot, and the typed exit mark.
    pub fn exit_quit(id: String, snapshot: Snapshot) -> Self {
        Self {
            id,
            snapshot: Some(snapshot),
            quit: Some(QuitResult::Exit {}),
            ..Self::default()
        }
    }
}

/// The legacy WebView call for a quit, retired at the host boundary: an old
/// client sends `Quit {}` meaning an unconfirmed selection query, never an
/// automatic confirmation. Normalize it to the typed request with no
/// confirmed ids before it reaches the actor; the broker keeps the legacy
/// variant for its own internal paths.
#[cfg(any(test, feature = "desktop"))]
pub(crate) fn normalize_legacy_quit(command: Command) -> Command {
    match command {
        Command::Quit {} => Command::RequestQuit {
            confirmed_ids: None,
        },
        command => command,
    }
}

/// The only reply-borne mark that authorizes the host to close: the typed exit,
/// never carried with an error. Any other reply -- the common result of any
/// action, a confirmation with targets, an error or a metadata answer --
/// leaves the host running.
#[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
pub(crate) fn exit_authorized(reply: &Reply) -> bool {
    reply.error.is_none() && matches!(reply.quit, Some(QuitResult::Exit {}))
}

pub fn parse_request(body: &str) -> Result<Request, &'static str> {
    if body.len() > 128 * 1024 {
        return Err("invalid_request");
    }
    let request: Request = serde_json::from_str(body).map_err(|_| "invalid_request")?;
    if request.id.is_empty()
        || request.id.len() > 64
        || !request
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid_request");
    }
    if let Command::RequestQuit { confirmed_ids } = &request.command
        && confirmed_ids
            .as_ref()
            .is_some_and(|ids| ids.iter().any(|id| !valid_profile_id(id)))
    {
        return Err("invalid_request");
    }
    Ok(request)
}

pub fn trusted_origin(origin: &str) -> bool {
    matches!(origin, "vpnt://localhost/index.html" | "vpnt://localhost/")
}

#[cfg(test)]
mod explicit_intent_tests {
    use super::*;

    #[test]
    fn parser_accepts_explicit_intent_and_keeps_toggle_legacy() {
        for kind in ["connect", "disconnect", "toggle"] {
            let request = parse_request(&format!(
                r#"{{"id":"request-1","command":{{"type":"{kind}","id":"one"}}}}"#
            ))
            .unwrap();
            match (kind, request.command) {
                ("connect", Command::Connect { id })
                | ("disconnect", Command::Disconnect { id })
                | ("toggle", Command::Toggle { id }) => assert_eq!(id, "one"),
                _ => panic!("wrong typed command"),
            }
        }
    }

    #[test]
    fn parser_rejects_missing_extra_and_unknown_intent_fields() {
        for command in [
            r#"{"type":"connect"}"#,
            r#"{"type":"disconnect"}"#,
            r#"{"type":"connect","id":"one","desired":true}"#,
            r#"{"type":"disconnect","id":"one","generation":1}"#,
            r#"{"type":"disconnect","id":"one","password":"fictional"}"#,
            r#"{"type":"set_desired_state","id":"one"}"#,
        ] {
            assert!(
                parse_request(&format!(r#"{{"id":"request-1","command":{command}}}"#)).is_err()
            );
        }
        assert!(
            parse_request(
                r#"{"id":"request-1","command":{"type":"connect","id":"one"},"extra":true}"#
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_accepts_show_panel_and_rejects_extra_fields() {
        let request =
            parse_request(r#"{"id":"request-1","command":{"type":"show_panel"}}"#).unwrap();
        assert!(matches!(request.command, Command::ShowPanel {}));
        for command in [
            r#"{"type":"show_panel","extra":1}"#,
            r#"{"type":"show_panel","show":true}"#,
        ] {
            assert!(
                parse_request(&format!(r#"{{"id":"request-1","command":{command}}}"#)).is_err(),
                "{command}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_accepts_the_ovpn_route_intent_and_rejects_extra_fields() {
        let request = parse_request(
            r#"{"id":"request-1","command":{"type":"inspect_ovpn_route","id":"one","destination":"192.0.2.1"}}"#,
        )
        .unwrap();
        let Command::InspectOvpnRoute { id, destination } = request.command else {
            panic!("wrong typed command");
        };
        assert_eq!(id, "one");
        assert_eq!(destination, "192.0.2.1");
        // The broker validates the id and the IPv4; the shape stays exact.
        for command in [
            r#"{"type":"inspect_ovpn_route","id":"one"}"#,
            r#"{"type":"inspect_ovpn_route","destination":"192.0.2.1"}"#,
            r#"{"type":"inspect_ovpn_route","id":"one","destination":"192.0.2.1","generation":3}"#,
        ] {
            assert!(
                parse_request(&format!(r#"{{"id":"request-1","command":{command}}}"#)).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn parser_accepts_request_quit_with_and_without_confirmation() {
        let unconfirmed =
            parse_request(r#"{"id":"request-1","command":{"type":"request_quit"}}"#).unwrap();
        let Command::RequestQuit { confirmed_ids } = unconfirmed.command else {
            panic!("wrong typed command");
        };
        assert_eq!(confirmed_ids, None);
        let confirmed = parse_request(
            r#"{"id":"request-1","command":{"type":"request_quit","confirmed_ids":["one","two"]}}"#,
        )
        .unwrap();
        let Command::RequestQuit {
            confirmed_ids: Some(ids),
        } = confirmed.command
        else {
            panic!("wrong typed command");
        };
        assert_eq!(ids, vec!["one".to_string(), "two".to_string()]);
        // An empty confirmation list is a valid empty selection.
        let empty = parse_request(
            r#"{"id":"request-1","command":{"type":"request_quit","confirmed_ids":[]}}"#,
        )
        .unwrap();
        let Command::RequestQuit {
            confirmed_ids: Some(ids),
        } = empty.command
        else {
            panic!("wrong typed command");
        };
        assert!(ids.is_empty());
    }

    #[test]
    fn parser_rejects_invalid_request_quit_ids_and_extra_fields() {
        let rejected = [
            r#"{"type":"request_quit","confirmed_ids":["bad id"]}"#,
            r#"{"type":"request_quit","confirmed_ids":["ok","bad id"]}"#,
            r#"{"type":"request_quit","confirmed_ids":["ok"],"extra":true}"#,
            r#"{"type":"request_quit","confirmedIds":["ok"]}"#,
            r#"{"type":"request_quit","confirmed_ids":"one"}"#,
        ];
        for command in rejected {
            assert!(
                parse_request(&format!(r#"{{"id":"request-1","command":{command}}}"#)).is_err(),
                "{command}"
            );
        }
        assert!(
            parse_request(
                r#"{"id":"request-1","command":{"type":"request_quit","confirmed_ids":["ok"]},"extra":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn parser_accepts_quit_dialog_closed_and_rejects_extra_fields() {
        let request =
            parse_request(r#"{"id":"request-1","command":{"type":"quit_dialog_closed"}}"#).unwrap();
        assert!(matches!(request.command, Command::QuitDialogClosed {}));
        // Hostile shapes: an empty struct variant rejects any extra field,
        // including a smuggled confirmation list.
        for command in [
            r#"{"type":"quit_dialog_closed","extra":1}"#,
            r#"{"type":"quit_dialog_closed","confirmed_ids":[]}"#,
            r#"{"type":"quit_dialog_closed","confirmed_ids":["one"]}"#,
        ] {
            assert!(
                parse_request(&format!(r#"{{"id":"request-1","command":{command}}}"#)).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn parser_refuses_the_external_quit_like_an_unknown_action() {
        // [E5] The external quit entry (the macOS applicationShouldTerminate:
        // hook) is host-only: it is not part of the IPC grammar — it is an
        // actor-internal message, not a bridge command — and the parser
        // refuses every shape the WebView could use to ask for it, exactly
        // like an unknown action.
        let unknown = parse_request(r#"{"id":"request-1","command":{"type":"no_such_action"}}"#);
        assert_eq!(unknown.err().unwrap(), "invalid_request");
        for command in [
            r#"{"type":"external_quit"}"#,
            r#"{"type":"ExternalQuit"}"#,
            r#"{"type":"externalQuit"}"#,
            r#"{"type":"external_quit","confirmed_ids":["one"]}"#,
            r#"{"type":"external_quit","confirmed_ids":[]}"#,
            r#"{"type":"external_quit","extra":1}"#,
        ] {
            let refused = parse_request(&format!(r#"{{"id":"request-1","command":{command}}}"#));
            assert_eq!(refused.err().unwrap(), "invalid_request", "{command}");
        }
    }

    #[test]
    fn quit_replies_carry_typed_confirm_and_exit_with_snapshots() {
        let snapshot = crate::app::App::demo().snapshot();
        let targets = vec![QuitTargetView {
            id: "one".to_string(),
            name: "One".to_string(),
        }];
        let confirm = Reply::confirm_quit("request-1".to_string(), snapshot.clone(), targets);
        let json = serde_json::to_value(&confirm).unwrap();
        assert_eq!(json["snapshot"]["version"], snapshot.version);
        assert_eq!(json["quit"]["type"], "confirm");
        assert_eq!(json["quit"]["targets"][0]["id"], "one");
        assert_eq!(json["quit"]["targets"][0]["name"], "One");
        assert!(json["error"].is_null());
        let exit = Reply::exit_quit("request-1".to_string(), snapshot.clone());
        let json = serde_json::to_value(&exit).unwrap();
        assert_eq!(json["quit"]["type"], "exit");
        assert_eq!(json["snapshot"]["version"], snapshot.version);
        // Legacy replies keep the same JSON shape: no quit key, no snapshot error.
        let legacy = Reply::from_result(
            "request-1".to_string(),
            Ok(crate::app::App::demo().snapshot()),
        );
        assert!(serde_json::to_value(legacy).unwrap().get("quit").is_none());
        assert!(
            serde_json::to_value(Reply::error("request-1".to_string(), "backend_unavailable"))
                .unwrap()
                .get("quit")
                .is_none()
        );
    }

    #[test]
    fn legacy_quit_normalizes_to_a_selection_query_and_preserves_typed_variants() {
        // The legacy JSON shape is still accepted, and normalizes to the typed
        // selection query with no confirmed ids -- never an automatic confirm.
        let legacy = parse_request(r#"{"id":"request-1","command":{"type":"quit"}}"#).unwrap();
        assert!(matches!(legacy.command, Command::Quit {}));
        let Command::RequestQuit {
            confirmed_ids: None,
        } = normalize_legacy_quit(legacy.command)
        else {
            panic!("a legacy Quit must normalize to the selection query");
        };
        // The typed variant and every other command pass through unchanged.
        let unconfirmed =
            parse_request(r#"{"id":"request-1","command":{"type":"request_quit"}}"#).unwrap();
        assert!(matches!(
            normalize_legacy_quit(unconfirmed.command),
            Command::RequestQuit {
                confirmed_ids: None
            }
        ));
        let confirmed = parse_request(
            r#"{"id":"request-1","command":{"type":"request_quit","confirmed_ids":["one","two"]}}"#,
        )
        .unwrap();
        let Command::RequestQuit {
            confirmed_ids: Some(ids),
        } = normalize_legacy_quit(confirmed.command)
        else {
            panic!("a confirmed request_quit must normalize to itself");
        };
        assert_eq!(ids, vec!["one".to_string(), "two".to_string()]);
        assert!(matches!(
            normalize_legacy_quit(Command::GetSnapshot {}),
            Command::GetSnapshot {}
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::Hide {}),
            Command::Hide {}
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::OpenProject {}),
            Command::OpenProject {}
        ));
        assert!(matches!(
            normalize_legacy_quit(Command::Resize { height: 320 }),
            Command::Resize { height: 320 }
        ));
    }
}
