//! Every command in every phase, with its answer and the phase after it.
use super::stage::*;
use crate::{
    bridge::{Command, QuitResult},
    session::ConnectionState as State,
    update::{InstallFailure, InstallPhase as Phase, Mode},
};
use std::time::Duration;

const PHASES: [&str; 7] = [
    "none",
    "downloading",
    "checking",
    "ready",
    "disconnecting",
    "installing",
    "failed",
];

/// One row for each command; one column for each of [`PHASES`]. A column is
/// the answer, and the phase after it when it is another one.
const TABLE: [(&str, [&str; 7]); 16] = [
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
            "unavailable",
            "exit > none",
        ],
    ),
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
        "downloading" => stage.install(),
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

fn answer(stage: &mut Stage, command: &str) -> String {
    let confirm = |version: String, id: &str| Command::ConfirmUpdate {
        version,
        confirmed_ids: vec![id.into()],
    };
    let quit = |confirmed_ids| Command::RequestQuit { confirmed_ids };
    let site = || "site".to_owned();
    let id = match command {
        "external quit" => stage.external_quit(),
        command => stage.send(match command {
            "install_update latest" => Command::InstallUpdate { version: next() },
            "install_update another" => Command::InstallUpdate { version: later() },
            "cancel_update" => Command::CancelUpdate {},
            "confirm_update exact" => confirm(next(), "site"),
            "confirm_update other list" => confirm(next(), "office"),
            "confirm_update another" => confirm(later(), "site"),
            "get_snapshot" => Command::GetSnapshot {},
            "check_update" => Command::CheckUpdate {},
            "set_update_mode" => Command::SetUpdateMode { mode: Mode::Off },
            "connect" => Command::Connect { id: "spare".into() },
            "disconnect" => Command::Disconnect { id: site() },
            "set_preferences" => Command::SetPreferences {
                preferences: Default::default(),
            },
            "remove_profile" => Command::RemoveProfile { id: site() },
            "request_quit" => quit(None),
            "request_quit confirmed" => quit(Some(vec![site()])),
            other => panic!("{other}"),
        }),
    };
    let mut reply = stage.answer(&id, Duration::from_millis(20));
    if reply.is_none() {
        // A quit answers when the VPNs are off.
        stage.all_off();
        reply = stage.answer(&id, Duration::from_secs(5));
    }
    let reply = reply.expect("an answer");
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
            let answer = answer(&mut stage, command);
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
