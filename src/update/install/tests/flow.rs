use super::stage::*;
use crate::{
    bridge::{Command, QuitResult},
    broker::Broker,
    helper::admin_client::Admin,
    install::client::Operation,
    session::ConnectionState as State,
    update::{InstallFailure as Failure, InstallPhase as Phase, Swap, Version, unix_seconds},
};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

const SECOND: Duration = Duration::from_secs(1);

fn installation(version: String) -> Command {
    Command::InstallUpdate { version }
}

/// The identifiers and `returns` of the targets.
fn targets(stage: &mut Stage) -> Vec<(String, bool)> {
    let targets = stage.installation().unwrap().targets;
    let targets = targets.into_iter();
    targets.map(|target| (target.id, target.returns)).collect()
}

fn owned(targets: &[(&str, bool)]) -> Vec<(String, bool)> {
    let targets = targets.iter();
    targets
        .map(|(id, returns)| ((*id).into(), *returns))
        .collect()
}

// Decisions 1 and 2.

#[test]
fn only_the_latest_version_with_a_package_can_be_installed() {
    let mut stage = Stage::new();
    assert!(!stage.view().installable);
    assert_eq!(stage.code(installation(next())), "unavailable");

    stage.announce(release(&next(), false));
    assert!(!stage.view().installable);
    assert_eq!(stage.code(installation(next())), "unavailable");

    stage.announce(release(&later(), true));
    assert!(stage.view().installable);
    for other in [next(), format!("v{}", later()), String::new()] {
        assert_eq!(stage.code(installation(other)), "unavailable");
    }
    assert_eq!(stage.events(), []);
    stage.ok(installation(later()));
    stage.wait_for(&Event::Prepare(later()));
    let install = stage.installation().unwrap();
    assert_eq!((install.version, install.size), (later(), SIZE));
}

#[test]
fn a_newer_version_does_not_change_the_installation_under_way() {
    let mut stage = Stage::new();
    stage.install();
    stage.announce(release(&later(), true));
    assert_eq!(stage.code(installation(later())), "unavailable");
    stage.ok(installation(next()));
    assert_eq!(stage.installation().unwrap().version, next());
    stage.order(Order::Refused(Some(Failure::Damaged)));
    stage.wait(Some(Phase::Failed));
    assert_eq!(stage.installation().unwrap().reason, Some(Failure::Damaged));
    // Now only the present latest can start.
    assert_eq!(stage.code(installation(next())), "unavailable");
    stage.ok(installation(later()));
    stage.wait_for(&Event::Prepare(later()));
    let install = stage.installation().unwrap();
    assert_eq!((install.version, install.reason), (later(), None));
    let prepared = stage.events();
    let prepared = prepared.iter().filter(|e| matches!(e, Event::Prepare(_)));
    assert_eq!(prepared.count(), 2);
}

// Decision 3.

#[test]
fn the_bytes_never_go_back_and_the_phase_follows_them() {
    let mut stage = Stage::new();
    stage.install();
    for (bytes, received, phase) in [
        (300, 300, Phase::Downloading),
        (200, 300, Phase::Downloading),
        (999, 999, Phase::Downloading),
        (5000, 1000, Phase::Checking),
        (10, 1000, Phase::Checking),
    ] {
        stage.order(Order::Bytes(bytes));
        stage.wait_idle();
        let install = stage.installation().unwrap();
        assert_eq!((install.received, install.phase), (received, phase));
    }
}

#[test]
fn a_cancel_stops_the_preparation_and_the_next_one_waits_for_it() {
    let mut stage = Stage::new();
    stage.install();
    stage.wait_for(&Event::Prepare(next()));
    stage.ok(Command::CancelUpdate {});
    assert_eq!(stage.phase(), None);
    stage.ok(installation(next()));
    stage.order(Order::Prepared);
    stage.wait(Some(Phase::Ready));
    stage.ok(Command::CancelUpdate {});
    stage.wait_for(&Event::CopyRemoved);
    let prepare = || Event::Prepare(next());
    assert_eq!(
        stage.events(),
        [
            Event::Clean(Some(next())),
            prepare(),
            Event::Stopped,
            prepare(),
            Event::CopyRemoved,
        ]
    );
    assert_eq!(stage.desk.lock().most_preparing, 1);
    assert_eq!(stage.phase(), None);
    assert!(stage.view().installable);
}

#[test]
fn the_end_of_the_app_stops_the_preparation_before_the_exit() {
    let mut stage = Stage::new();
    stage.install();
    stage.wait_for(&Event::Prepare(next()));
    let quit = Command::RequestQuit {
        confirmed_ids: None,
    };
    assert_eq!(stage.ask(quit).quit, Some(QuitResult::Exit {}));
    assert_eq!(stage.count(&Event::Stopped), 1);

    // The same for an app that goes without a quit.
    let mut stage = Stage::new();
    stage.install();
    stage.wait_for(&Event::Prepare(next()));
    let desk = stage.desk.clone();
    stage.leave();
    let until = Instant::now() + 2 * SECOND;
    while !desk.lock().events.contains(&Event::Stopped) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
}

// Decision 4.

#[test]
fn the_leftovers_go_once_at_their_time_or_before_the_first_preparation() {
    let later_on = |clean_after| {
        Stage::with(Setup {
            clean_after,
            ..Setup::default()
        })
    };
    // The clock starts before the stage, so a slow machine only adds time.
    let start = Instant::now();
    let mut stage = later_on(SECOND / 5);
    // Nothing is known about versions, so no package is kept.
    stage.wait_for(&Event::Clean(None));
    assert!(start.elapsed() >= SECOND / 5);
    stage.install();
    stage.wait_for(&Event::Prepare(next()));
    assert_eq!(stage.events(), [Event::Clean(None), Event::Prepare(next())]);

    let mut stage = later_on(SECOND);
    stage.install();
    stage.wait_for(&Event::Prepare(next()));
    std::thread::sleep(SECOND * 6 / 5);
    stage.ok(Command::CancelUpdate {});
    stage.ok(installation(next()));
    stage.order(Order::Prepared);
    stage.wait(Some(Phase::Ready));
    let cleaned = Event::Clean(Some(next()));
    assert_eq!(stage.events()[0], cleaned);
    assert_eq!(stage.count(&cleaned), 1);
    assert_eq!(stage.count(&Event::Clean(None)), 0);
    assert_eq!(super::super::CLEAN_AFTER, 30 * SECOND);
}

// Decision 5.

#[test]
fn a_preparation_that_was_asked_to_stop_is_not_a_failure() {
    let mut stage = Stage::new();
    stage.install();
    stage.order(Order::Refused(None));
    stage.wait(None);
    for reason in [
        Failure::Download,
        Failure::Damaged,
        Failure::Untrusted,
        Failure::System,
        Failure::Location,
        Failure::Space,
        Failure::Install,
    ] {
        stage.ok(installation(next()));
        stage.order(Order::Refused(Some(reason)));
        stage.wait(Some(Phase::Failed));
        assert_eq!(stage.installation().unwrap().reason, Some(reason));
    }
}

// Decision 6.

#[test]
fn the_targets_are_the_present_vpns_and_say_which_ones_return() {
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("token");
    stage.install();
    assert_eq!(targets(&mut stage), []);
    stage.order(Order::Prepared);
    stage.wait(Some(Phase::Ready));
    assert_eq!(
        targets(&mut stage),
        owned(&[("office", true), ("token", false)])
    );
    stage.ok(Command::Connect { id: "site".into() });
    stage.change("office", State::Dropped);
    let present = owned(&[("site", true), ("token", false)]);
    assert_eq!(targets(&mut stage), present);
    // The quit would turn the same ones off.
    let quit = Command::RequestQuit {
        confirmed_ids: None,
    };
    let Some(QuitResult::Confirm { targets: asked }) = stage.ask(quit).quit else {
        panic!("a quit with VPNs asks");
    };
    let asked: Vec<_> = asked.into_iter().map(|target| target.id).collect();
    assert_eq!(asked, ["site", "token"]);
}

#[test]
fn a_vpn_returns_only_with_all_of_its_secrets() {
    use super::super::returns;
    let app = crate::app::App::demo().snapshot();
    let mut vpn = app.vpns[0].clone();
    use crate::model::VpnKind::{Ipsec, Ovpn, Ssl};
    for (kind, password, psk, expected) in [
        (Ipsec, true, true, true),
        (Ipsec, true, false, false),
        (Ipsec, false, true, false),
        (Ssl, true, false, true),
        (Ssl, false, false, false),
        (Ovpn, true, true, false),
        (Ovpn, false, false, false),
    ] {
        vpn.profile.kind = kind;
        (vpn.has_password, vpn.has_psk) = (password, psk);
        assert_eq!(returns(&vpn), expected, "{kind:?} {password} {psk}");
    }
}

// Decision 7.

#[test]
fn the_confirmed_list_is_compared_as_a_set() {
    for (ids, expected) in [
        (&["office", "site"][..], "ok"),
        (&["site", "office"], "ok"),
        (&["site", "office", "site"], "ok"),
        (&[], "update_changed"),
        (&["site"], "update_changed"),
        (&["site", "site"], "update_changed"),
        (&["office", "site", "token"], "update_changed"),
        (&["office", "nobody"], "update_changed"),
    ] {
        let mut stage = Stage::new();
        stage.up("office");
        stage.up("site");
        stage.ready();
        assert_eq!(stage.confirm(ids), expected, "{ids:?}");
        let sent = usize::from(expected == "ok");
        assert_eq!(stage.vpn("office").disconnects, sent, "{ids:?}");
        assert_eq!(stage.vpn("site").disconnects, sent, "{ids:?}");
        let phase = [Phase::Ready, Phase::Disconnecting][sent];
        assert_eq!(stage.phase(), Some(phase), "{ids:?}");
    }
    // Without a VPN only the empty list is the present one.
    let mut stage = Stage::new();
    stage.ready();
    assert_eq!(stage.confirm(&["site"]), "update_changed");
    assert_eq!(stage.confirm(&[]), "ok");
    stage.wait_for(&Event::Swap);
}

#[test]
fn a_confirmation_waits_for_the_administrator() {
    fn sleeping() -> std::process::Command {
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("20");
        command
    }
    let mut stage = Stage::with(Setup {
        broker: |client, secrets, _| {
            Broker::administrative_fixture(client, secrets, |request, locale, expires| {
                Admin::fixture(sleeping(), request, locale, expires)
            })
        },
        ..Setup::default()
    });
    stage.up("site");
    stage.ready();
    stage.send(Command::RemoveProfile { id: "spare".into() });
    assert_eq!(stage.confirm(&["site"]), "admin_busy");
    assert_eq!(stage.vpn("site").disconnects, 0);
    assert_eq!(stage.phase(), Some(Phase::Ready));

    let mut stage = Stage::with(Setup {
        broker: |client, secrets, helpers| {
            Broker::component_fixture(
                client,
                secrets,
                |kind, id, locale, expires| {
                    Operation::fixture(kind, sleeping(), id, locale, expires)
                },
                move || next_helper(&helpers),
            )
        },
        ..Setup::default()
    });
    stage.ready();
    stage.send(Command::InstallHelper {});
    assert_eq!(stage.confirm(&[]), "admin_busy");
    assert_eq!(stage.count(&Event::Swap), 0);
}

// Decision 8.

#[test]
fn the_swap_waits_until_every_vpn_is_off() {
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("site");
    stage.ready();
    assert_eq!(stage.confirm(&["office", "site"]), "ok");
    stage.change("office", State::Off);
    stage.idle();
    assert_eq!(stage.phase(), Some(Phase::Disconnecting));
    // It comes back by itself, late: that is not off, and nothing reconnects.
    stage.change("site", State::Unresponsive);
    stage.idle();
    assert_eq!(stage.phase(), Some(Phase::Disconnecting));
    assert_eq!(stage.connects(), []);
    assert_eq!(stage.count(&Event::Swap), 0);
    stage.change("site", State::Off);
    stage.wait_for(&Event::Swap);
    assert_eq!(stage.phase(), Some(Phase::Installing));
    stage.idle();
    assert_eq!(stage.connects(), []);
}

#[test]
fn without_a_proof_nothing_is_replaced_and_the_vpns_return() {
    // The time is over.
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("site");
    stage.up("token");
    stage.ready();
    assert_eq!(stage.confirm(&["office", "site", "token"]), "ok");
    stage.change("office", State::Off);
    stage.change("token", State::Off);
    stage.proof_expired.store(true, Ordering::Release);
    stage.wait(Some(Phase::Failed));
    assert_eq!(stage.installation().unwrap().reason, Some(Failure::Vpn));
    stage.settle();
    // `site` is still going down: it returns when it is off.
    assert_eq!(stage.connects(), [("office", 1)]);
    stage.change("site", State::Off);
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1), ("site", 1)]);
    stage.wait_for(&Event::CopyRemoved);
    assert_eq!(stage.count(&Event::Swap), 0);

    // The helper is lost.
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    assert_eq!(stage.confirm(&["site"]), "ok");
    stage.lose_helper();
    stage.wait(Some(Phase::Failed));
    assert_eq!(stage.installation().unwrap().reason, Some(Failure::Vpn));

    // The second disconnect cannot be sent.
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("site");
    stage.ready();
    stage.jam(1);
    assert_eq!(stage.confirm(&["office", "site"]), "ok");
    stage.deaf = false;
    assert_eq!(stage.phase(), Some(Phase::Failed));
    assert_eq!(stage.installation().unwrap().reason, Some(Failure::Vpn));
    stage.change("office", State::Off);
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1)]);
    assert_eq!(stage.vpn("site").state, State::Connected);
}

// Decision 9.

#[test]
fn a_quit_of_the_system_takes_over_the_disconnects() {
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    assert_eq!(stage.confirm(&["site"]), "ok");
    let quit = stage.external_quit();
    assert!(stage.answer(&quit, SECOND / 20).is_none());
    assert_eq!(stage.phase(), None);
    stage.change("site", State::Off);
    let reply = stage.answer(&quit, 5 * SECOND).unwrap();
    assert_eq!(reply.quit, Some(QuitResult::Exit {}));
    assert_eq!(stage.vpn("site").disconnects, 1);
    stage.wait_for(&Event::CopyRemoved);
    assert_eq!(stage.count(&Event::Swap), 0);
    assert_eq!(stage.connects(), []);
}

/// A quit of the system does not wait for the step under way, whatever it is,
/// and nothing of the installation goes on in the app that leaves.
#[test]
fn a_quit_of_the_system_leaves_at_once_in_every_step_of_the_swap() {
    for step in ["record", "swap", "open", "finish", "undo", "record removed"] {
        let mut stage = Stage::new();
        stage.up("site");
        stage.ready();
        {
            let mut desk = stage.desk.lock();
            match step {
                "record" => desk.hold_record = true,
                "finish" => desk.held = Some(Event::Finish),
                "undo" => desk.held = Some(Event::Undo),
                "record removed" => desk.held = Some(Event::RecordRemoved),
                _ => {}
            }
        }
        assert_eq!(stage.confirm(&["site"]), "ok");
        stage.all_off();
        stage.wait(Some(Phase::Installing));
        match step {
            "record" => {}
            "swap" => stage.wait_for(&Event::Swap),
            "open" => {
                stage.order(Order::Swapped);
                stage.wait_for(&Event::Open);
            }
            "finish" => {
                stage.order(Order::Swapped);
                stage.order(Order::Up);
                stage.wait_for(&Event::Finish);
            }
            _ => {
                stage.order(Order::Swapped);
                stage.order(Order::DidNotOpen);
                stage.wait_for(&Event::Undo);
                if step == "record removed" {
                    stage.wait_for(&Event::RecordRemoved);
                }
            }
        }
        // The person cannot quit meanwhile, only the system.
        let confirmed_ids = None;
        assert_eq!(
            stage.code(Command::RequestQuit { confirmed_ids }),
            "unavailable"
        );
        let asked = Instant::now();
        let quit = stage.external_quit();
        let reply = stage.answer(&quit, 5 * SECOND).expect(step);
        assert_eq!((reply.error, reply.quit), (None, Some(QuitResult::Exit {})));
        assert!(
            asked.elapsed() < SECOND / 2,
            "{step}: {:?}",
            asked.elapsed()
        );
        assert_eq!(stage.phase(), None, "{step}");
        // The step ends while the app is still leaving.
        {
            let mut desk = stage.desk.lock();
            desk.held = None;
            desk.hold_record = false;
        }
        if matches!(step, "record" | "swap") {
            stage.order(Order::NotSwapped(Some(Failure::Install)));
        } else if step == "open" {
            stage.order(Order::DidNotOpen);
        }
        stage.settle();
        assert_eq!(stage.connects(), [], "{step}");
        assert!(stage.stray.is_empty(), "{step}: {:?}", stage.stray);
    }
}

#[test]
fn a_pending_quit_refuses_the_confirmation() {
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    stage.send(Command::RequestQuit {
        confirmed_ids: Some(vec!["site".into()]),
    });
    assert_eq!(stage.confirm(&["site"]), "unavailable");
    assert_eq!(stage.confirm(&[]), "unavailable");
    assert_eq!(stage.vpn("site").disconnects, 1);
}

// Decisions 10 and 11.

#[test]
fn the_record_comes_before_the_swap_and_names_the_vpns_to_turn_on() {
    for same_component in [false, true] {
        let mut stage = Stage::new();
        stage.desk.lock().same_component = same_component;
        for id in ["office", "site", "token"] {
            stage.up(id);
        }
        // It waits for the automatic redial.
        stage.change("office", State::Dropped);
        stage.ready();
        assert_eq!(stage.installation().unwrap().component, !same_component);
        let before = unix_seconds();
        stage.swap();
        let events = stage.events();
        let [.., Event::Wrote(swap), Event::Swap] = &events[..] else {
            panic!("{events:?}");
        };
        assert!((before..=unix_seconds()).contains(&swap.at));
        assert_eq!(
            *swap,
            Swap {
                from: Version::current(),
                to: Version::parse(&next()).unwrap(),
                process: std::process::id(),
                at: swap.at,
                again: vec!["office".into(), "site".into()],
                component: !same_component,
            }
        );
    }
}

#[test]
fn a_vpn_without_its_secret_or_that_the_person_turned_off_is_not_in_the_record() {
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("site");
    stage.ok(Command::Disconnect { id: "site".into() });
    stage.change("site", State::Off);
    // Without a saved secret the app never sent this connect.
    stage.ok(Command::Connect { id: "bare".into() });
    stage.ready();
    stage.swap();
    let events = stage.events();
    let again = events.iter().find_map(|event| match event {
        Event::Wrote(swap) => Some(swap.again.clone()),
        _ => None,
    });
    assert_eq!(again.unwrap(), ["office"]);
}

#[test]
fn without_the_record_nothing_is_swapped() {
    let mut stage = Stage::new();
    stage.desk.lock().cannot_write = true;
    stage.up("site");
    stage.ready();
    assert_eq!(stage.confirm(&["site"]), "ok");
    stage.all_off();
    stage.wait(Some(Phase::Failed));
    assert_eq!(stage.installation().unwrap().reason, Some(Failure::Install));
    stage.settle();
    assert_eq!(stage.connects(), [("site", 1)]);
    stage.wait_for(&Event::CopyRemoved);
    assert_eq!(stage.count(&Event::Swap), 0);
}

// Decision 12.

#[test]
fn after_a_failed_swap_each_vpn_of_the_list_is_connected_once() {
    let mut stage = Stage::new();
    for id in ["office", "site", "token"] {
        stage.up(id);
    }
    stage.change("site", State::Dropped);
    stage.ready();
    stage.swap();
    stage.order(Order::NotSwapped(Some(Failure::Install)));
    stage.wait(Some(Phase::Failed));
    assert_eq!(stage.installation().unwrap().reason, Some(Failure::Install));
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1), ("site", 1)]);
    assert_eq!(stage.count(&Event::RecordRemoved), 1);
    // A refusal does not repeat it either.
    stage.change("office", State::CredentialsRejected);
    stage.settle();
    stage.idle();
    assert_eq!(stage.connects(), [("office", 1), ("site", 1)]);
}

#[test]
fn after_the_loss_of_the_helper_each_vpn_of_the_list_is_connected_once() {
    // The helper is back at once, or only after the failure was shown.
    for shown in [false, true] {
        let mut stage = Stage::new();
        for id in ["office", "site", "token"] {
            stage.up(id);
        }
        stage.ready();
        assert_eq!(stage.confirm(&["office", "site", "token"]), "ok");
        stage.lose_helper();
        if shown {
            stage.wait(Some(Phase::Failed));
            stage.idle();
            assert_eq!(stage.card("site").state, State::HelperMissing);
            assert_eq!(stage.connects(), []);
        }
        stage.new_helper();
        stage.wait(Some(Phase::Failed));
        assert_eq!(stage.installation().unwrap().reason, Some(Failure::Vpn));
        stage.settle();
        stage.idle();
        assert_eq!(stage.connects(), [("office", 1), ("site", 1)]);
        assert_eq!(stage.count(&Event::Swap), 0);
    }
}

#[test]
fn a_helper_lost_before_or_after_the_disconnects_owes_only_the_vpns_of_the_list() {
    // Before the confirmation: there is no proof, so nothing begins.
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    stage.lose_helper();
    assert_eq!(stage.confirm(&["site"]), "backend_unavailable");
    assert_eq!(stage.confirm(&[]), "backend_unavailable");
    assert_eq!(stage.phase(), Some(Phase::Ready));
    stage.new_helper();
    assert_eq!(stage.confirm(&[]), "ok");
    stage.wait_for(&Event::Swap);
    stage.order(Order::NotSwapped(Some(Failure::Install)));
    stage.wait(Some(Phase::Failed));
    stage.settle();
    assert_eq!(stage.connects(), []);

    // During the swap, and back only after it failed.
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    stage.swap();
    stage.lose_helper();
    stage.order(Order::NotSwapped(Some(Failure::Install)));
    stage.wait(Some(Phase::Failed));
    stage.settle();
    assert_eq!(stage.connects(), []);
    stage.new_helper();
    stage.settle();
    assert_eq!(stage.connects(), [("site", 1)]);

    // After one of the two came back: only the other one is still owed.
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("site");
    stage.ready();
    assert_eq!(stage.confirm(&["office", "site"]), "ok");
    stage.change("office", State::Off);
    stage.proof_expired.store(true, Ordering::Release);
    stage.wait(Some(Phase::Failed));
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1)]);
    stage.lose_helper();
    stage.new_helper();
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1), ("site", 1)]);
}

#[test]
fn a_vpn_that_the_keychain_keeps_off_says_why_on_its_card() {
    use crate::{
        helper::protocol::{ErrorCode, Step},
        secrets::SecretError,
    };
    let denied = (State::Dropped, Some(ErrorCode::PermissionDenied));
    let unavailable = (State::Dropped, Some(ErrorCode::Unavailable));
    for (refusal, (state, code)) in [
        (SecretError::Denied, denied),
        (SecretError::Unavailable, unavailable),
        (SecretError::Missing, (State::MissingSecret, None)),
    ] {
        for lost in [false, true] {
            let mut stage = Stage::new();
            stage.up("site");
            stage.ready();
            if lost {
                assert_eq!(stage.confirm(&["site"]), "ok");
                stage.lose_helper();
            } else {
                stage.swap();
                stage.order(Order::NotSwapped(Some(Failure::Install)));
            }
            *stage.secrets.refusal.lock().unwrap() = Some(refusal);
            if lost {
                stage.new_helper();
            }
            stage.wait(Some(Phase::Failed));
            stage.settle();
            // It stays there, also when the keychain answers again.
            *stage.secrets.refusal.lock().unwrap() = None;
            stage.settle();
            stage.idle();
            let card = stage.card("site");
            assert_eq!(card.state, state, "{refusal:?} {lost}");
            let failure = card.failure.map(|failure| (failure.code, failure.step));
            assert_eq!(failure, code.map(|code| (code, Step::Profile)));
            let last = card.log.last().unwrap();
            assert_eq!(last.state, state);
            assert_eq!(last.failure.as_ref().map(|failure| failure.code), code);
            assert_eq!(stage.connects(), []);
            // The person can still turn it on.
            stage.ok(Command::Connect { id: "site".into() });
            assert_eq!(stage.connects(), [("site", 1)]);
            assert_eq!(stage.card("site").failure, None);
        }
    }
}

#[test]
fn a_vpn_that_was_decided_or_removed_meanwhile_does_not_return() {
    let start = || {
        let mut stage = Stage::new();
        stage.up("office");
        stage.up("site");
        stage.ready();
        assert_eq!(stage.confirm(&["office", "site"]), "ok");
        stage.proof_expired.store(true, Ordering::Release);
        stage.wait(Some(Phase::Failed));
        stage
    };
    // The person asked for `site` to stay off while it was going down.
    let mut stage = start();
    stage.ok(Command::Disconnect { id: "site".into() });
    stage.change("site", State::Off);
    stage.change("office", State::Off);
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1)]);

    let mut stage = start();
    stage.ok(Command::DisconnectAll {});
    stage.all_off();
    stage.settle();
    assert_eq!(stage.connects(), []);

    // Saving something decides nothing about the VPN.
    let mut stage = start();
    let preferences = Default::default();
    stage.ok(Command::SetPreferences { preferences });
    stage.all_off();
    stage.settle();
    assert_eq!(stage.connects(), [("office", 1), ("site", 1)]);

    // `office` dropped, and its profile went away during the disconnects.
    let mut stage = Stage::new();
    stage.up("office");
    stage.up("site");
    stage.change("office", State::Dropped);
    stage.ready();
    stage.hold_probe();
    assert_eq!(stage.confirm(&["site"]), "ok");
    stage.remove("office");
    stage.all_off();
    stage.wait_for(&Event::Swap);
    stage.order(Order::NotSwapped(Some(Failure::Install)));
    stage.wait(Some(Phase::Failed));
    stage.settle();
    assert_eq!(stage.connects(), [("site", 1)]);
}

#[test]
fn a_vpn_that_now_asks_for_an_approval_does_not_return() {
    // The profile changes before the confirmation, or after it.
    for before in [true, false] {
        let mut stage = Stage::new();
        stage.up("office");
        stage.up("site");
        stage.change("office", State::Dropped);
        stage.ready();
        stage.hold_probe();
        if before {
            stage.turn_into_certificate("office");
        }
        assert_eq!(stage.confirm(&["site"]), "ok");
        if !before {
            stage.turn_into_certificate("office");
        }
        stage.all_off();
        stage.wait_for(&Event::Swap);
        let events = stage.events();
        let Some(Event::Wrote(swap)) = events.get(events.len() - 2) else {
            panic!("{events:?}");
        };
        assert_eq!(swap.again.contains(&"office".to_owned()), !before);
        stage.order(Order::NotSwapped(Some(Failure::Install)));
        stage.wait(Some(Phase::Failed));
        stage.settle();
        assert_eq!(stage.connects(), [("site", 1)]);
    }
}

#[test]
fn a_vpn_that_still_has_to_return_is_in_the_next_installation() {
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    assert_eq!(stage.confirm(&["site"]), "ok");
    stage.proof_expired.store(true, Ordering::Release);
    stage.wait(Some(Phase::Failed));
    stage.proof_expired.store(false, Ordering::Release);
    stage.ok(installation(next()));
    stage.order(Order::Prepared);
    stage.wait(Some(Phase::Ready));
    // It is still going down, so it is not a target.
    assert_eq!(stage.confirm(&[]), "ok");
    stage.all_off();
    stage.wait_for(&Event::Swap);
    let events = stage.events();
    let Some(Event::Wrote(swap)) = events.get(events.len() - 2) else {
        panic!("{events:?}");
    };
    assert_eq!(swap.again, ["site"]);
    assert_eq!(stage.connects(), []);
}

// The new app, through the actor.

fn left_by_the_former(again: &[&str]) -> Swap {
    Swap {
        from: Version::parse("0.0.1").unwrap(),
        to: Version::current(),
        process: 0,
        at: unix_seconds(),
        again: again.iter().map(|id| (*id).to_owned()).collect(),
        component: false,
    }
}

#[test]
fn the_new_app_turns_on_the_vpns_of_the_record_through_the_actor() {
    let broker = |client, secrets, _| {
        Broker::fixture(client, secrets)
            .expecting_build("fixture")
            .arriving(Some(left_by_the_former(&["office", "site", "token"])))
    };
    // With another component nothing is turned on; the control is below.
    for (build, expected) in [
        (Some("another"), &[][..]),
        (Some("fixture"), &[("office", 1), ("site", 1)]),
    ] {
        let mut stage = Stage::with(Setup {
            broker,
            build,
            ..Setup::default()
        });
        stage.settle();
        stage.idle();
        assert_eq!(stage.connects(), expected);
    }
}

#[test]
fn a_vpn_that_the_former_app_left_is_in_the_next_record() {
    let mut stage = Stage::with(Setup {
        broker: |client, secrets, _| {
            Broker::fixture(client, secrets)
                .expecting_build("fixture")
                .arriving(Some(left_by_the_former(&["office", "token"])))
        },
        // The component is still another one, so nothing is on yet.
        build: Some("another"),
        ..Setup::default()
    });
    stage.ready();
    assert_eq!(stage.confirm(&[]), "ok");
    stage.wait_for(&Event::Swap);
    let events = stage.events();
    let Some(Event::Wrote(swap)) = events.get(events.len() - 2) else {
        panic!("{events:?}");
    };
    assert_eq!(swap.again, ["office"]);
}

#[test]
fn the_targets_stay_in_the_same_order() {
    let mut stage = Stage::new();
    // Not the order of the identifiers.
    for id in ["token", "site", "office", "spare"] {
        stage.up(id);
    }
    stage.ready();
    let expected = ["office", "site", "spare", "token"];
    for turn in 0..40 {
        // What happens to a VPN that stays on does not change its place.
        if turn % 4 == 1 {
            stage.change("office", State::Unresponsive);
        }
        if turn % 4 == 3 {
            stage.change("office", State::Connected);
        }
        let targets = targets(&mut stage);
        let ids: Vec<_> = targets.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, expected);
    }
}

// Decision 13.

#[test]
fn when_the_new_app_is_up_this_one_leaves() {
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    stage.swap();
    stage.order(Order::Swapped);
    stage.order(Order::Up);
    let reply = stage.exit();
    assert_eq!((reply.error, reply.quit), (None, Some(QuitResult::Exit {})));
    let events = stage.events();
    assert_eq!(
        events[events.len() - 3..],
        [Event::Swap, Event::Open, Event::Finish]
    );
    // The new app reads the record, and turns the VPNs on.
    assert_eq!(stage.count(&Event::RecordRemoved), 0);
    stage.settle();
    assert_eq!(stage.connects(), []);
    assert!(stage.answer("update-exit", SECOND / 20).is_none());
}

#[test]
fn when_the_new_app_does_not_open_the_former_one_is_back() {
    for cannot_undo in [false, true] {
        let mut stage = Stage::new();
        stage.desk.lock().cannot_undo = cannot_undo;
        stage.up("site");
        stage.ready();
        stage.swap();
        stage.order(Order::Swapped);
        stage.order(Order::DidNotOpen);
        stage.wait(Some(Phase::Failed));
        assert_eq!(stage.installation().unwrap().reason, Some(Failure::Restart));
        stage.settle();
        assert_eq!(stage.connects(), [("site", 1)]);
        let events = stage.events();
        assert_eq!(
            events[events.len() - 4..],
            [Event::Swap, Event::Open, Event::Undo, Event::RecordRemoved]
        );
        let detail = if cannot_undo { " undo=failed" } else { "" };
        let line = format!(
            "vpnt: update: version={} phase=failed reason=restart{detail}",
            next()
        );
        assert_eq!(*stage.log.lock().unwrap().last().unwrap(), line);
        assert!(stage.stray.is_empty(), "the app stays");
    }
}

// Decision 17.

#[test]
fn the_log_has_one_line_for_each_change_and_nothing_about_the_vpns() {
    let mut stage = Stage::new();
    stage.up("site");
    stage.ready();
    stage.ok(installation(next()));
    stage.ok(Command::CancelUpdate {});
    stage.ok(installation(next()));
    stage.order(Order::Bytes(10));
    stage.order(Order::Bytes(20));
    stage.order(Order::Prepared);
    stage.wait(Some(Phase::Ready));
    stage.swap();
    stage.order(Order::NotSwapped(Some(Failure::Untrusted)));
    stage.wait(Some(Phase::Failed));
    let lines: Vec<_> = [
        "downloading",
        "checking",
        "ready",
        "none",
        "downloading",
        "checking",
        "ready",
        "disconnecting",
        "installing",
        "failed reason=untrusted",
    ]
    .iter()
    .map(|phase| format!("vpnt: update: version={} phase={phase}", next()))
    .collect();
    assert_eq!(*stage.log.lock().unwrap(), lines);
}
