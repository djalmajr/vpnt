//! Every command in every phase, with its answer and the phase after it.
use super::stage::*;
use crate::{
    bridge::{Command, QuitResult},
    preferences::Preferences,
    session::ConnectionState as State,
    update::{InstallFailure, InstallPhase as Phase},
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const PHASES: [&str; 7] = [
    "none",
    "downloading",
    "checking",
    "ready",
    "disconnecting",
    "installing",
    "failed",
];

/// At least one row for each command, by the name it has in a request; one
/// column for each of [`PHASES`]. A column is the answer, and the phase after
/// it when it is another one.
const TABLE: [(&str, [&str; 7]); 37] = [
    (
        "install_update latest",
        [
            "ok > downloading",
            "ok",
            "ok",
            "ok",
            "ok",
            "ok",
            "ok > downloading",
        ],
    ),
    (
        "install_update another",
        [
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
        ],
    ),
    (
        "cancel_update",
        [
            "ok",
            "ok > none",
            "ok > none",
            "ok > none",
            "unavailable",
            "unavailable",
            "ok > none",
        ],
    ),
    (
        "confirm_update exact",
        [
            "unavailable",
            "unavailable",
            "unavailable",
            "ok > disconnecting",
            "unavailable",
            "unavailable",
            "unavailable",
        ],
    ),
    (
        "confirm_update other list",
        [
            "unavailable",
            "unavailable",
            "unavailable",
            "update_changed",
            "unavailable",
            "unavailable",
            "unavailable",
        ],
    ),
    (
        "confirm_update another",
        [
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
            "unavailable",
        ],
    ),
    ("get_snapshot", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    ("check_update", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    (
        "set_update_mode",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "connect",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "disconnect",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "set_preferences",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "remove_profile",
        [
            "profile_busy",
            "profile_busy",
            "profile_busy",
            "profile_busy",
            "unavailable",
            "unavailable",
            "profile_busy",
        ],
    ),
    (
        "request_quit",
        [
            "confirm",
            "confirm",
            "confirm",
            "confirm",
            "unavailable",
            "unavailable",
            "confirm",
        ],
    ),
    (
        "request_quit confirmed",
        [
            "exit > none",
            "exit > none",
            "exit > none",
            "exit > none",
            "unavailable",
            "unavailable",
            "exit > none",
        ],
    ),
    (
        "external quit",
        [
            "exit > none",
            "exit > none",
            "exit > none",
            "exit > none",
            "exit > none",
            "exit > none",
            "exit > none",
        ],
    ),
    (
        "toggle",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "reconnect",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "disconnect_all",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "probe",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "save_profile",
        [
            "profile_busy",
            "profile_busy",
            "profile_busy",
            "profile_busy",
            "unavailable",
            "unavailable",
            "profile_busy",
        ],
    ),
    (
        "save_secrets",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "set_demo_state",
        [
            "invalid_request",
            "invalid_request",
            "invalid_request",
            "invalid_request",
            "unavailable",
            "unavailable",
            "invalid_request",
        ],
    ),
    (
        "install_helper",
        [
            "component_busy",
            "component_busy",
            "component_busy",
            "component_busy",
            "unavailable",
            "unavailable",
            "component_busy",
        ],
    ),
    (
        "enroll_helper",
        [
            "invalid_request",
            "invalid_request",
            "invalid_request",
            "invalid_request",
            "unavailable",
            "unavailable",
            "invalid_request",
        ],
    ),
    (
        "remove_helper",
        [
            "component_busy",
            "component_busy",
            "component_busy",
            "component_busy",
            "unavailable",
            "unavailable",
            "component_busy",
        ],
    ),
    (
        "snooze_update",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    (
        "quit",
        ["ok", "ok", "ok", "ok", "unavailable", "unavailable", "ok"],
    ),
    ("open_release", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    (
        "inspect_ovpn",
        [
            "unsupported",
            "unsupported",
            "unsupported",
            "unsupported",
            "unsupported",
            "unsupported",
            "unsupported",
        ],
    ),
    (
        "list_certificates",
        [
            "token_unavailable",
            "token_unavailable",
            "token_unavailable",
            "token_unavailable",
            "token_unavailable",
            "token_unavailable",
            "token_unavailable",
        ],
    ),
    ("hide", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    ("open_project", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    ("resize", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    ("dismiss", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
    (
        "quit_dialog_closed",
        ["ok", "ok", "ok", "ok", "ok", "ok", "ok"],
    ),
    // A form report changes nothing, and is accepted during the swap.
    ("set_draft", ["ok", "ok", "ok", "ok", "ok", "ok", "ok"]),
];

fn name(phase: Option<Phase>) -> &'static str {
    match phase {
        None => "none",
        Some(Phase::Downloading) => "downloading",
        Some(Phase::Checking) => "checking",
        Some(Phase::Ready) => "ready",
        Some(Phase::Disconnecting) => "disconnecting",
        Some(Phase::Installing) => "installing",
        Some(Phase::Failed) => "failed",
    }
}

fn at(phase: &str) -> Stage {
    let mut stage = Stage::new();
    stage.up("site");
    match phase {
        "none" => stage.announce(release(&next(), true)),
        "downloading" => {
            stage.install();
            // The thread took it, so what follows is not its beginning.
            stage.wait_for(&Event::Prepare(next()));
        }
        "checking" => {
            stage.install();
            stage.order(Order::Bytes(SIZE));
            stage.wait(Some(Phase::Checking));
        }
        "ready" => stage.ready(),
        "disconnecting" => {
            stage.ready();
            assert_eq!(stage.confirm(&["site"]), "ok");
        }
        "installing" => {
            stage.ready();
            stage.swap();
        }
        _ => {
            stage.install();
            stage.order(Order::Refused(Some(InstallFailure::Download)));
            stage.wait(Some(Phase::Failed));
        }
    }
    assert_eq!(name(stage.phase()), phase);
    stage
}

/// The fields of each request. The first word of `row` is its type.
fn command(row: &str) -> Command {
    let vpn = |id: &str| json!({"id": id});
    let confirm = |version: String, id: &str| json!({"version": version, "confirmed_ids": [id]});
    let mut request = match row {
        "install_update latest" | "snooze_update" => json!({"version": next()}),
        "install_update another" => json!({"version": later()}),
        "confirm_update exact" => confirm(next(), "site"),
        "confirm_update other list" => confirm(next(), "office"),
        "confirm_update another" => confirm(later(), "site"),
        "set_update_mode" => json!({"mode": "off"}),
        "connect" => vpn("spare"),
        "disconnect" | "toggle" | "reconnect" | "probe" | "remove_profile" => vpn("site"),
        "save_profile" => json!({"profile": profile("site", "ssl")}),
        "save_secrets" => json!({"id": "site", "password": "fictional", "psk": ""}),
        "set_demo_state" => json!({"id": "site", "state": "off"}),
        "set_preferences" => json!({"preferences": Preferences::default()}),
        "request_quit confirmed" => json!({"confirmed_ids": ["site"]}),
        "inspect_ovpn" => json!({"content": ""}),
        "list_certificates" => json!({"module": "/nonexistent/module.so"}),
        "resize" => json!({"height": 400}),
        "set_draft" => json!({"open": true}),
        "dismiss" => json!({"id": "site", "state": "off", "log_len": 0, "last_timestamp": null}),
        _ => json!({}),
    };
    request["type"] = row.split(' ').next().into();
    serde_json::from_value(request).unwrap_or_else(|error| panic!("{row}: {error}"))
}

fn answer(stage: &mut Stage, row: &str, expected: &str) -> String {
    let id = match row {
        "external quit" => stage.external_quit(),
        row => stage.send(command(row)),
    };
    let until = Instant::now() + Duration::from_secs(10);
    let reply = loop {
        if let Some(reply) = stage.answer(&id, Duration::from_millis(20)) {
            break reply;
        }
        assert!(Instant::now() < until, "no answer to {row}");
        if expected.starts_with("exit") {
            // This quit answers when the VPNs are off.
            stage.all_off();
        }
    };
    match (reply.error, reply.quit) {
        (Some(code), _) => code,
        (None, Some(QuitResult::Exit {})) => "exit".into(),
        (None, Some(QuitResult::Confirm { .. })) => "confirm".into(),
        (None, None) => "ok".into(),
    }
}

#[test]
fn every_command_has_its_answer_in_every_phase() {
    let mut wrong = Vec::new();
    for (command, row) in TABLE {
        for (phase, expected) in PHASES.into_iter().zip(row) {
            let mut stage = at(phase);
            let before = stage.events();
            let answer = answer(&mut stage, command, expected);
            let after = name(stage.phase());
            let found = match after == phase {
                true => answer,
                false => format!("{answer} > {after}"),
            };
            // `none > none` of a quit says that nothing is left either.
            let expected = expected
                .strip_suffix(" > none")
                .filter(|_| phase == "none")
                .unwrap_or(expected);
            if found != expected {
                wrong.push(format!("{command} in {phase}: {found}, not {expected}"));
            }
            // Between the proof and the end of the swap nothing connects.
            if matches!(phase, "disconnecting" | "installing") {
                stage.settle();
                assert_eq!(stage.connects(), [], "{command} in {phase}");
            }
            // A refusal changes nothing.
            if matches!(answer_code(&found), "unavailable" | "update_changed") {
                assert_eq!(stage.events(), before, "{command} in {phase}");
                assert_eq!(stage.vpn("spare").connects, 0);
                let sent = usize::from(matches!(phase, "disconnecting" | "installing"));
                assert_eq!(stage.vpn("site").disconnects, sent, "{command} in {phase}");
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn every_command_has_a_row_in_the_table() {
    // The refusal of an unknown type names every type there is.
    let unknown = serde_json::from_str::<Command>(r#"{"type":"?"}"#);
    let unknown = unknown.err().unwrap().to_string();
    let (_, types) = unknown.split_once("expected one of ").unwrap();
    let types: BTreeSet<_> = types.split('`').skip(1).step_by(2).collect();
    assert!(types.contains("get_snapshot") && types.contains("cancel_update"));
    let rows = TABLE.iter().filter(|(row, _)| *row != "external quit");
    let rows: BTreeSet<_> = rows
        .map(|(row, _)| row.split(' ').next().unwrap())
        .collect();
    assert_eq!(rows, types);
}

fn answer_code(found: &str) -> &str {
    found.split(' ').next().unwrap()
}

#[test]
fn a_vpn_under_way_is_still_the_state_the_table_starts_from() {
    // The control of the table: `site` really was on in each column before the
    // installation turned it off.
    assert_eq!(at("ready").vpn("site").state, State::Connected);
    assert_eq!(at("disconnecting").vpn("site").state, State::Disconnecting);
    assert_eq!(at("installing").vpn("site").state, State::Off);
}
