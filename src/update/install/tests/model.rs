//! Any sequence of commands, bytes, answers and changes of the VPNs, against
//! the real actor, broker and thread. The model knows only the contract.
use super::stage::*;
use crate::{
    bridge::{Command, QuitResult},
    session::ConnectionState as State,
    update::{InstallFailure as Failure, InstallPhase as Phase, Version},
};
use std::{collections::BTreeSet, sync::atomic::Ordering, time::Duration};
use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

/// The VPNs that take part; `spare` only helps to remove another one.
const ACTORS: [&str; 4] = ["bare", "office", "site", "token"];
/// The ones that the app can turn on by itself.
const RETURN: [&str; 2] = ["office", "site"];
const FAILURES: [Failure; 7] = [
    Failure::Download,
    Failure::Damaged,
    Failure::Untrusted,
    Failure::System,
    Failure::Location,
    Failure::Space,
    Failure::Install,
];

/// What a run reached.
#[derive(Debug, Default, Eq, PartialEq)]
struct Reached {
    swaps: usize,
    returned: Vec<&'static str>,
    /// The new app is up, and this one left.
    is_up: bool,
    phase: Option<Phase>,
    reason: Option<Failure>,
    received: u64,
}

struct Model {
    phase: Option<Phase>,
    version: String,
    latest: String,
    received: u64,
    reason: Option<Failure>,
    /// Dropped by themselves, so the app is waiting to connect them.
    waiting: BTreeSet<&'static str>,
    /// Turned off by the installation, and still to come back.
    again: BTreeSet<&'static str>,
    /// The same list when the installation began: the record has it.
    listed: BTreeSet<&'static str>,
    /// The stand-in is inside the swap, or already inside the hand-over.
    opening: bool,
    swaps: usize,
    /// The swap of this installation is already counted and checked.
    is_swapping: bool,
    quit: Option<String>,
    /// The helper is gone.
    is_lost: bool,
    /// It went while a VPN was not off, or before it said which cleanup it
    /// refused a VPN for: only another one proves the contrary.
    is_unproved: bool,
    returned: Vec<&'static str>,
    is_up: bool,
    /// The mode is `auto`: only then may the app act alone.
    is_auto: bool,
    /// The step that just ran asked for the installation: the phase
    /// change is the person's, not the automatic mode's.
    asked: bool,
}

/// On, or still going down.
fn is_on(vpn: &Vpn) -> bool {
    vpn.state.active() || vpn.state == State::Disconnecting
}

/// Every VPN is off, and the app knows it: after a refusal, the helper still has
/// to say which cleanup it was about.
fn is_all_off(stage: &Stage) -> bool {
    stage.probe.is_none() && !stage.vpns.iter().any(is_on)
}

fn text(ids: &BTreeSet<&'static str>) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

impl Model {
    fn new(is_auto: bool) -> Self {
        Self {
            phase: None,
            version: String::new(),
            latest: next(),
            received: 0,
            reason: None,
            waiting: BTreeSet::new(),
            again: BTreeSet::new(),
            listed: BTreeSet::new(),
            opening: false,
            swaps: 0,
            is_swapping: false,
            quit: None,
            is_lost: false,
            is_unproved: false,
            returned: Vec::new(),
            is_up: false,
            is_auto,
            asked: false,
        }
    }

    fn busy(&self) -> bool {
        matches!(self.phase, Some(Phase::Disconnecting | Phase::Installing))
    }

    /// What the app has to turn on after an installation that starts now.
    fn list(&self, stage: &Stage) -> BTreeSet<&'static str> {
        let active = stage.vpns.iter().filter(|vpn| vpn.state.active());
        let active = active.map(|vpn| vpn.id).filter(|id| RETURN.contains(id));
        let mut list: BTreeSet<_> = active.collect();
        list.extend(self.waiting.iter().chain(&self.again));
        list
    }

    /// The person decided about `id`.
    fn decided(&mut self, id: &str) {
        self.waiting.remove(id);
        self.again.remove(id);
    }

    fn fail(&mut self, reason: Failure) {
        self.phase = Some(Phase::Failed);
        self.reason = Some(reason);
    }

    /// A quit that nothing refuses. The app leaves when every VPN is off.
    fn leave(&mut self, stage: &mut Stage, id: String) {
        if self.is_unproved {
            let reply = stage.answer(&id, PATIENCE).unwrap();
            prop_assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
            return;
        }
        // From here on no VPN comes back, also when the quit fails.
        self.waiting.clear();
        self.again.clear();
        self.quit = Some(id);
    }

    /// Follows what the app does by itself, and checks that it had to.
    fn follow(&mut self, stage: &mut Stage) {
        if self.phase == Some(Phase::Disconnecting) && is_all_off(stage) {
            // Everything is off: the swap begins, with its record before it.
            stage.wait(Some(Phase::Installing));
            self.phase = Some(Phase::Installing);
        }
        if self.phase != Some(Phase::Installing) {
            self.is_swapping = false;
        } else if !self.is_swapping {
            self.is_swapping = true;
            self.swaps += 1;
            let until = std::time::Instant::now() + PATIENCE;
            while stage.count(&Event::Swap) < self.swaps {
                prop_assert!(std::time::Instant::now() < until, "the swap never began");
                std::thread::yield_now();
            }
            let events = stage.events();
            let [.., Event::Wrote(swap), Event::Swap] = &events[..] else {
                panic!("no record right before the swap: {events:?}");
            };
            prop_assert_eq!(&swap.again, &text(&self.listed));
            prop_assert_eq!(swap.to, Version::parse(&self.version).unwrap());
        }
    }
}

/// The state of every VPN, with the number of connects the helper saw.
fn connects(stage: &Stage) -> Vec<(&'static str, usize)> {
    stage
        .vpns
        .iter()
        .map(|vpn| (vpn.id, vpn.connects))
        .collect()
}

/// The order the phases move in.
fn rank(phase: Phase) -> u8 {
    match phase {
        Phase::Downloading => 0,
        Phase::Checking => 1,
        Phase::Ready => 2,
        Phase::Disconnecting => 3,
        Phase::Installing => 4,
        Phase::Failed => 5,
    }
}

/// What has to hold whenever the app acts alone.
fn alone(stage: &Stage, model: &Model) {
    prop_assert!(model.is_auto, "the app acted alone outside `auto`");
    prop_assert!(
        !stage.presence.window.load(Ordering::SeqCst),
        "automatic started with the window open"
    );
    prop_assert!(
        !stage.presence.draft.load(Ordering::SeqCst),
        "automatic started with a draft open"
    );
    prop_assert!(
        is_all_off(stage),
        "automatic started with a VPN on, going down or being cleaned up"
    );
}

/// Adopts what the app did by itself since the last look: a phase
/// ahead of the model is the automatic mode's start or confirmation,
/// which may only happen with the person away, no VPN on, no cleanup
/// question open, and — at the swap — no different component. A view
/// behind the model is the thread not having taken the order yet.
fn sync(stage: &mut Stage, model: &mut Model) {
    if let Some(install) = stage.installation() {
        if Some(install.phase) != model.phase
            && (model.phase.is_none() || rank(install.phase) > rank(model.phase.unwrap()))
        {
            let automatic = (install.phase == Phase::Downloading && model.phase.is_none())
                || (install.phase == Phase::Disconnecting
                    && model.phase != Some(Phase::Disconnecting));
            if automatic {
                prop_assert!(!model.asked, "the person's action did not take effect");
                alone(stage, model);
                if install.phase == Phase::Disconnecting {
                    prop_assert!(
                        stage.desk.lock().same_component,
                        "automatic started with a different component"
                    );
                    let list = model.list(stage);
                    (model.listed, model.again) = (list.clone(), list);
                    model.waiting.clear();
                }
            }
            model.phase = Some(install.phase);
            model.version = install.version;
            model.received = install.received;
            if install.phase == Phase::Failed {
                model.reason = install.reason;
            }
        }
    } else if model.phase.is_some() {
        prop_assert!(!model.asked, "the person's installation vanished");
        model.phase = None;
    }
}

/// One action of the sequence. Gives the VPN that the person connected.
fn step(stage: &mut Stage, model: &mut Model, kind: u16, value: u16) -> Option<&'static str> {
    sync(stage, model);
    model.follow(stage);
    let pick = |ids: &[&'static str]| ids[usize::from(value) % ids.len()];
    let refused = model.busy() || model.quit.is_some();
    match kind {
        // The commands of the installation.
        0..=5 => {
            let version = if value.is_multiple_of(4) {
                later()
            } else {
                next()
            };
            let same = !matches!(model.phase, None | Some(Phase::Failed));
            let expected = if model.quit.is_some() {
                "unavailable"
            } else if same && version == model.version {
                "ok"
            } else if !same && version == model.latest {
                model.phase = Some(Phase::Downloading);
                (model.version, model.received, model.reason) = (version.clone(), 0, None);
                "ok"
            } else {
                "unavailable"
            };
            let actual = stage.code(Command::InstallUpdate {
                version: version.clone(),
            });
            if actual != expected {
                // The automatic mode started the quiet run between the
                // look and the command; the person adopted it. It may have
                // started a while ago, hidden: a VPN that came up since then
                // does not stop a download, only the swap.
                prop_assert!(model.is_auto, "the app acted alone outside `auto`");
                prop_assert_eq!(actual, "ok");
                prop_assert_eq!(expected, "unavailable");
                let install = stage.installation();
                prop_assert_eq!(
                    install
                        .as_ref()
                        .map(|install| (install.phase, install.version.clone())),
                    Some((Phase::Downloading, version.clone()))
                );
                model.phase = Some(Phase::Downloading);
                (model.version, model.received, model.reason) = (version.clone(), 0, None);
            }
            model.asked = actual == "ok";
        }
        6 => {
            let expected = if refused { "unavailable" } else { "ok" };
            if !refused {
                model.phase = None;
            }
            prop_assert_eq!(stage.code(Command::CancelUpdate {}), expected);
        }
        7..=12 => {
            let active = stage.active();
            let mut ids = active.clone();
            match value % 8 {
                0 => ids.push("nobody".into()),
                1 => drop(ids.pop()),
                2 => ids.extend(active.first().cloned()),
                3 => ids.reverse(),
                _ => {}
            }
            let exact = ids.iter().collect::<BTreeSet<_>>() == active.iter().collect();
            let expected = if model.quit.is_some() || model.phase != Some(Phase::Ready) {
                "unavailable"
            } else if model.is_unproved {
                "backend_unavailable"
            } else if !exact {
                "update_changed"
            } else {
                "ok"
            };
            let disconnects =
                |stage: &Stage| -> usize { stage.vpns.iter().map(|vpn| vpn.disconnects).sum() };
            let (list, before) = (model.list(stage), disconnects(stage));
            let command = Command::ConfirmUpdate {
                version: model.version.clone(),
                confirmed_ids: ids,
            };
            let actual = stage.code(command);
            if actual != expected {
                // The automatic mode confirmed between the look and
                // the command; the person's confirmation came too late.
                alone(stage, model);
                prop_assert_eq!(actual, "unavailable");
                prop_assert_eq!(expected, "ok");
                prop_assert_eq!(
                    stage.installation().map(|install| install.phase),
                    Some(Phase::Disconnecting)
                );
                (model.listed, model.again) = (list.clone(), list);
                model.waiting.clear();
                model.phase = Some(Phase::Disconnecting);
                model.asked = false;
                return None;
            }
            model.asked = expected == "ok";
            if expected == "ok" {
                model.phase = Some(Phase::Disconnecting);
                (model.listed, model.again) = (list.clone(), list);
                model.waiting.clear();
                prop_assert_eq!(disconnects(stage), before + active.len());
            } else {
                prop_assert_eq!(disconnects(stage), before);
            }
        }
        // The package.
        13..=14 if model.phase == Some(Phase::Downloading) => {
            stage.order(Order::Bytes(u64::from(value)));
            model.received = model.received.max(u64::from(value).min(SIZE));
            if model.received == SIZE {
                model.phase = Some(Phase::Checking);
            }
            stage.wait_idle();
        }
        15..=22 if matches!(model.phase, Some(Phase::Downloading | Phase::Checking)) => {
            if value.is_multiple_of(5) {
                let reason = FAILURES[usize::from(value / 5) % FAILURES.len()];
                stage.order(Order::Refused(Some(reason)));
                model.fail(reason);
            } else {
                stage.order(Order::Prepared);
                (model.phase, model.received) = (Some(Phase::Ready), SIZE);
            }
        }
        // The end of the swap and of the hand-over.
        15..=22 if model.phase == Some(Phase::Installing) => {
            if model.opening && value.is_multiple_of(3) {
                stage.order(Order::Up);
                model.is_up = true;
                model.quit = Some("update-exit".into());
            } else if model.opening {
                stage.order(Order::DidNotOpen);
                model.fail(Failure::Restart);
                model.opening = false;
            } else if value.is_multiple_of(2) {
                stage.order(Order::NotSwapped(Some(Failure::Install)));
                model.fail(Failure::Install);
            } else {
                stage.order(Order::Swapped);
                model.opening = true;
            }
        }
        // The proof ends without success.
        23 if model.phase == Some(Phase::Disconnecting) => {
            stage.proof_expired.store(true, Ordering::Release);
            model.fail(Failure::Vpn);
        }
        // The person and the VPNs.
        24..=29 => {
            let id = pick(&ACTORS);
            if !stage.exists(id) {
                return None;
            }
            let state = stage.vpn(id).state;
            let (command, expected) = if value.is_multiple_of(3) {
                (Command::Disconnect { id: id.into() }, "ok")
            } else if state == State::Disconnecting {
                (Command::Connect { id: id.into() }, "unavailable")
            } else {
                (Command::Connect { id: id.into() }, "ok")
            };
            let expected = match (refused, model.is_lost) {
                (true, _) => "unavailable",
                (false, true) => "backend_unavailable",
                (false, false) => expected,
            };
            prop_assert_eq!(stage.code(command), expected);
            if !refused {
                model.decided(id);
                if model.is_lost {
                    return None;
                }
                // `bare` has no secret: its connect ends inside the app.
                let connected = !value.is_multiple_of(3) && !state.active() && id != "bare";
                return (connected && state != State::Disconnecting).then_some(id);
            }
        }
        30..=39 => {
            let id = pick(&ACTORS);
            if !stage.exists(id) {
                return None;
            }
            match (stage.vpn(id).state, value % 3) {
                (State::Connecting, _) => stage.change(id, State::Connected),
                // It ends, or it comes back when nobody expects it.
                (State::Disconnecting, 0) => stage.change(id, State::Connected),
                (State::Disconnecting, _) => stage.change(id, State::Off),
                (State::Connected, 0) if !refused => {
                    stage.change(id, State::Dropped);
                    if RETURN.contains(&id) {
                        model.waiting.insert(id);
                    }
                }
                _ => {}
            }
        }
        40 if stage.probe.is_none() && !refused && stage.vpn("spare").state == State::Off => {
            stage.hold_probe();
        }
        41 => {
            // A profile that changed since the question stays.
            let id = pick(&ACTORS);
            let known = stage
                .probe
                .as_ref()
                .and_then(|probe| probe.iter().find(|(known, _)| *known == id).copied());
            if known.is_some_and(|(_, at)| stage.vpn(id).generation == at)
                && !stage.vpn(id).state.active()
                && stage.vpn(id).state != State::Disconnecting
            {
                stage.remove(id);
                model.waiting.remove(id);
                model.again.remove(id);
            } else if known.is_some() {
                stage.answer_probe();
            }
        }
        42 => {
            // A newer version, or the same one again.
            model.latest = if value.is_multiple_of(2) {
                later()
            } else {
                next()
            };
            stage.announce(release(&model.latest, true));
        }
        43 => {
            // The background would work here.
            stage.idle();
        }
        44 if !refused => {
            // The VPNs go down and the app leaves.
            let ids = stage.active();
            let id = stage.send(Command::RequestQuit {
                confirmed_ids: Some(ids),
            });
            model.leave(stage, id);
        }
        45 => {
            let id = stage.external_quit();
            if model.quit.is_some() {
                let reply = stage.answer(&id, PATIENCE).unwrap();
                prop_assert_eq!(reply.error.as_deref(), Some("unavailable"));
            } else {
                if model.busy() {
                    model.phase = None;
                }
                model.leave(stage, id);
            }
        }
        46 if !model.is_lost => {
            model.is_lost = true;
            model.is_unproved = !is_all_off(stage);
            stage.lose_helper();
            // Nobody waits for the redial any more, but what the installation
            // turned off is still owed.
            model.waiting.clear();
            if let Some(quit) = model.quit.take() {
                let reply = stage.answer(&quit, PATIENCE).unwrap();
                prop_assert_eq!(reply.error.as_deref(), Some("backend_unavailable"));
            }
            if model.phase == Some(Phase::Disconnecting) {
                model.fail(Failure::Vpn);
            }
        }
        47 if model.is_lost => {
            stage.new_helper();
            (model.is_lost, model.is_unproved) = (false, false);
        }
        // The person, and the turns in which the app acts alone.
        48 => {
            stage.window(value.is_multiple_of(2));
        }
        49 => {
            stage.draft(value.is_multiple_of(2));
        }
        50 => {
            stage.turns(1);
        }
        _ => {}
    }
    None
}

/// Checks the whole contract after one action. `false` when the app left.
fn check(
    stage: &mut Stage,
    model: &mut Model,
    before: &[(&'static str, usize)],
    connected: Option<&'static str>,
) -> bool {
    stage.pump();
    if let Some(quit) = model.quit.clone() {
        let off = is_all_off(stage);
        let patience = Duration::from_millis(if off { 5000 } else { 0 });
        let reply = stage.answer(&quit, patience);
        prop_assert_eq!(reply.is_some(), off);
        if let Some(reply) = reply {
            prop_assert_eq!(reply.quit, Some(QuitResult::Exit {}));
            prop_assert_eq!(stage.count(&Event::Swap), model.swaps);
            // A profile may have left the list with the last answer.
            let after = connects(stage);
            let is_same = after.iter().all(|vpn| before.contains(vpn));
            prop_assert!(is_same, "a VPN came back in a quit");
            return false;
        }
    }
    sync(stage, model);
    model.asked = false;
    if model.phase != Some(Phase::Disconnecting) {
        stage.wait(model.phase);
    }
    if model.phase == Some(Phase::Failed) {
        stage.proof_expired.store(false, Ordering::Release);
    }
    stage.settle();
    model.follow(stage);

    // Only the person connects a VPN, or the app one that it owes.
    let open = !model.busy() && model.quit.is_none() && !model.is_lost;
    for (id, connects) in connects(stage) {
        let before = before.iter().find(|(other, _)| *other == id).unwrap().1;
        let by_the_app = connects - before - usize::from(connected == Some(id));
        let state = stage.vpn(id).state;
        if !(open && model.again.contains(id)) {
            prop_assert_eq!(by_the_app, 0, "{} {:?}", id, model.phase);
        } else if by_the_app == 1 {
            model.returned.push(id);
            model.again.remove(id);
        } else {
            prop_assert_eq!(by_the_app, 0, "{} came back twice", id);
            prop_assert!(is_on(stage.vpn(id)), "{id} stays {state:?}");
            if state.active() {
                // It came up by itself.
                model.again.remove(id);
            }
        }
    }

    let install = stage.installation();
    prop_assert_eq!(install.as_ref().map(|install| install.phase), model.phase);
    if let Some(install) = install {
        prop_assert_eq!(install.reason.is_some(), install.phase == Phase::Failed);
        if install.phase == Phase::Failed {
            prop_assert_eq!(install.reason, model.reason);
        }
        prop_assert_eq!(&install.version, &model.version);
        prop_assert_eq!(install.received, model.received);
        let targets: Vec<_> = install.targets.iter().map(|t| t.id.clone()).collect();
        let active = stage.active();
        let expected = if install.phase == Phase::Ready {
            active
        } else {
            vec![]
        };
        prop_assert_eq!(targets, expected);
    }
    prop_assert_eq!(stage.count(&Event::Swap), model.swaps);
    prop_assert!(stage.desk.lock().most_preparing <= 1);
    true
}

/// Random actions alone rarely get past the confirmation, so most cases begin
/// with some of these: VPNs that are on, one that dropped, the package checked,
/// the confirmation, and everything off.
const BEGINNING: [(u16, u16); 12] = [
    (24, 1),
    (30, 1),
    (24, 2),
    (30, 2),
    (24, 7),
    (30, 7),
    (30, 9),
    (0, 1),
    (15, 1),
    (7, 4),
    (30, 2),
    (30, 7),
];
/// How many of them, and what comes next: the swap fails, the hand-over begins,
/// it opens, it does not, the proof does not come in time, the bytes seem to go
/// back, the helper is lost during the disconnects or during the swap and
/// another one answers, or everything is off before the helper says which
/// cleanup it refused a VPN for.
const ENDS: [(usize, &[(u16, u16)]); 9] = [
    (12, &[(15, 2)]),
    (12, &[(15, 1)]),
    (12, &[(15, 1), (15, 0)]),
    (12, &[(15, 1), (15, 1)]),
    (10, &[(23, 0), (30, 2)]),
    (8, &[(13, 500), (13, 200)]),
    (10, &[(46, 0), (43, 0), (47, 0)]),
    (12, &[(46, 0), (15, 2), (47, 0)]),
    (9, &[(40, 0), (7, 4), (30, 2), (30, 7), (41, 0), (15, 2)]),
];

/// Plays the first `begun` actions of the beginning and then `actions`, and
/// checks the contract after each one.
fn play(auto: bool, begun: usize, actions: impl IntoIterator<Item = (u16, u16)>) -> Reached {
    let mut stage = Stage::new();
    if auto {
        stage.auto();
    }
    stage.announce(release(&next(), true));
    let mut model = Model::new(auto);
    let begun = BEGINNING.iter().take(begun).copied();
    for (kind, value) in begun.chain(actions) {
        let before = connects(&stage);
        let connected = step(&mut stage, &mut model, kind, value);
        if !check(&mut stage, &mut model, &before, connected) {
            break;
        }
    }
    Reached {
        swaps: model.swaps,
        returned: model.returned,
        is_up: model.is_up,
        phase: model.phase,
        reason: model.reason,
        received: model.received,
    }
}

#[test]
fn each_end_of_the_model_reaches_what_it_is_for() {
    let both = || vec!["office", "site"];
    let failed = |swaps, reason| Reached {
        swaps,
        returned: both(),
        phase: Some(Phase::Failed),
        reason: Some(reason),
        received: SIZE,
        ..Reached::default()
    };
    let swapping = |is_up| Reached {
        swaps: 1,
        is_up,
        phase: Some(Phase::Installing),
        received: SIZE,
        ..Reached::default()
    };
    let downloading = Reached {
        phase: Some(Phase::Downloading),
        received: 500,
        ..Reached::default()
    };
    let expected = [
        failed(1, Failure::Install),
        swapping(false),
        swapping(true),
        failed(1, Failure::Restart),
        failed(0, Failure::Vpn),
        downloading,
        failed(0, Failure::Vpn),
        failed(1, Failure::Install),
        failed(1, Failure::Install),
    ];
    for ((begun, end), expected) in ENDS.into_iter().zip(expected) {
        assert_eq!(play(false, begun, end.iter().copied()), expected, "{end:?}");
    }
}

#[test]
fn tear_an_installation_swaps_only_with_every_vpn_off_and_brings_them_back() {
    let action = gens::u32_range(0..=51 * 1200 - 1);
    let action = action.map(|n| ((n % 51) as u16, (n / 51) as u16));
    let begun = gens::usize_range(0..=BEGINNING.len() + ENDS.len());
    let cases = (gens::u16_range(0..=1), begun, gens::vec(action, 0..=40));
    // What each end reaches is proved above, once and always: here nothing
    // depends on how many cases reach it.
    property(cases, |_cx, (auto, begun, actions)| {
        let (begun, end) = match begun.checked_sub(BEGINNING.len() + 1) {
            Some(end) => ENDS[end],
            None => (begun, &[][..]),
        };
        play(auto % 2 == 0, begun, end.iter().copied().chain(actions));
    })
    .slow_case_ms(None)
    .runs(256)
    .check();
}
