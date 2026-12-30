//! The new app after an update: the real broker, with a scripted helper and a
//! scripted installation of the component.
use super::*;
use crate::desktop_actor::observe_request_for_test;
#[cfg(target_os = "macos")]
use crate::install::client::{Kind, Operation};
use crate::{
    localization::Locale,
    secrets::SecretError,
    update::{Swap, Version},
};
#[cfg(target_os = "macos")]
use std::{collections::BTreeSet, process::Command as Process};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
};
#[cfg(target_os = "macos")]
use tear_pbt::{gens, prop_assert, prop_assert_eq, property};

#[cfg(target_os = "macos")]
const MINUTE: Duration = Duration::from_secs(60);
const BUILD: &str = "fixture";
/// `bare` has no saved secret and `token` asks for an approval. `absent` is in
/// the records and is not a profile.
const PROFILES: [(&str, &str); 5] = [
    ("bare", "ssl"),
    ("office", "ipsec"),
    ("site", "ssl"),
    ("spare", "ssl"),
    ("token", "ovpn"),
];
#[cfg(target_os = "macos")]
const LISTABLE: [&str; 6] = ["bare", "office", "site", "spare", "token", "absent"];

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct Secrets {
    loads: Arc<AtomicUsize>,
}
#[cfg(target_os = "linux")]
impl Secrets {
    fn failing(_fail: SecretError) -> Self {
        Self {
            loads: Arc::new(AtomicUsize::new(0)),
        }
    }
}
#[cfg(target_os = "linux")]
impl SecretStore for Secrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        Err(SecretError::Denied)
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        Ok(())
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        Ok(())
    }
}

struct Store;
impl SecretStore for Store {
    fn contains(&self, id: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(id != "bare")
    }
    fn load(&self, id: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        if id == "bare" {
            return Err(SecretError::Missing);
        }
        Ok(Credentials {
            password: "fictional-client-secret".into(),
            psk: "fictional-psk".into(),
        })
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        Ok(())
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        Ok(())
    }
}

/// What the app finds when it calls the component.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Component {
    Ready,
    /// The one of the former version.
    Former,
    Missing,
    /// It fails now, and that says nothing about which one it is.
    Failing,
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);
impl Sink for Lines {
    fn record(&mut self, line: String) {
        self.0.lock().unwrap().push(line);
    }
}

/// Only a hang reaches it, also on a busy machine.
const PATIENCE: Duration = Duration::from_secs(120);

struct Shared {
    component: Component,
    session: Option<(Receiver<protocol::Request>, SyncSender<Message>)>,
    /// The languages of the installations that were asked for.
    installations: Vec<Locale>,
}

struct World {
    broker: Broker<Store>,
    shared: Arc<Mutex<Shared>>,
    may_start: Arc<AtomicBool>,
    folder: PathBuf,
    log: Lines,
    #[cfg(target_os = "macos")]
    now: Duration,
    /// The gateway of `office`, which the person may change.
    gateway: &'static str,
    /// Every connect that reached the helper.
    connects: Vec<String>,
}

impl Drop for World {
    fn drop(&mut self) {
        // The installation under way ends.
        let _ = std::fs::write(self.folder.join("end"), "1");
        self.broker.component.close();
        let until = Instant::now() + PATIENCE;
        while self.broker.component.busy() && Instant::now() < until {
            self.broker.poll();
            std::thread::sleep(Duration::from_millis(1));
            self.broker.take_component_result();
        }
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn profile(id: &str, kind: &str, gateway: &str) -> crate::model::Profile {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": id, "kind": kind, "gateway": gateway, "username": "fixture",
        "networks": [], "port": 443, "certificate": "", "probeHost": "192.0.2.1",
        "probePort": 8443, "probeMethod": "tcp"
    }))
    .unwrap()
}

fn record(again: &[&str], component: bool) -> Swap {
    Swap {
        from: Version::parse("0.0.1").unwrap(),
        to: Version::current(),
        process: 0,
        at: 0,
        again: again.iter().map(|id| (*id).to_owned()).collect(),
        component,
    }
}

impl World {
    fn new(component: Component, swap: Option<Swap>) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let count = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("vpnt-arriving-{}-{count}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir(&folder).unwrap();
        let shared = Arc::new(Mutex::new(Shared {
            component,
            session: None,
            installations: Vec::new(),
        }));
        let may_start = Arc::new(AtomicBool::new(true));
        let (seen, hold) = (shared.clone(), may_start.clone());
        let connect = move || {
            let mut shared = seen.lock().unwrap();
            match shared.component {
                Component::Missing => Err(Error::Missing),
                Component::Failing => Err(Error::Unavailable),
                _ => {
                    let (requests, asked) = mpsc::sync_channel(64);
                    let (answers, messages) = mpsc::sync_channel(64);
                    shared.session = Some((asked, answers));
                    Ok(Client::fixture_channels(requests, messages))
                }
            }
        };
        let hold: Hold = Box::new(move || hold.load(Ordering::Acquire));
        let retry = retry::Retry::fixture(connect).held(Some(hold));
        let mut broker = Broker::new(None, Store);
        broker.retry = Some(retry);
        broker.dead = true;
        broker.test_arrival_now = Some(Duration::from_secs(1000));
        let log = Lines::default();
        broker.diagnostic_output = Box::new(log.clone());
        #[cfg(target_os = "macos")]
        {
            let (seen, directory) = (shared.clone(), folder.clone());
            broker.component.connect = Box::new(move |kind, id, locale, expires| {
                let mut command = Process::new("/bin/sh");
                if kind == Kind::Install {
                    seen.lock().unwrap().installations.push(locale);
                    let _ = std::fs::remove_file(directory.join("end"));
                    let script = "while [ ! -s \"$1\" ]; do sleep 0.005; done; exit $(cat \"$1\")";
                    command
                        .args(["-c", script, "sh"])
                        .arg(directory.join("end"));
                } else {
                    let version = crate::identifiers::COMPONENT_VERSION;
                    let ready = format!(r#"{{"type":"ready","format":1,"version":"{version}"}}"#);
                    // SAFETY: it has no preconditions.
                    let uid = unsafe { libc::getuid() };
                    let done = format!(r#"{{"type":"enrolled","id":"{id}","uid":{uid}}}"#);
                    let script = "echo \"$1\" >&0; cat >/dev/null; echo \"$2\" >&0";
                    command.args(["-c", script, "sh", &ready, &done]);
                }
                Operation::fixture(kind, command, id, locale, expires)
            });
        }
        Self {
            broker: broker.expecting_build(BUILD).arriving(swap),
            shared,
            may_start,
            folder,
            log,
            #[cfg(target_os = "macos")]
            now: Duration::from_secs(1000),
            gateway: "vpn.example.test",
            connects: Vec::new(),
        }
    }

    /// The helper answers everything that was asked.
    fn serve(&mut self) {
        // A stand-in for a session never says that it ended.
        if self.broker.dead {
            self.broker.client = None;
        }
        let shared = self.shared.lock().unwrap();
        let Some((requests, answers)) = &shared.session else {
            return;
        };
        for request in requests.try_iter() {
            let answer = match request.command {
                protocol::Command::Snapshot {} => {
                    let id = match request.id.as_str() {
                        protocol::CLEANUP_PROBE_SNAPSHOT_ID => protocol::CLEANUP_ACK_SNAPSHOT_ID,
                        protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID => {
                            protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
                        }
                        id => id,
                    };
                    let former = shared.component == Component::Former;
                    let known = |id: &str| {
                        let connection = self.broker.connections.get(id);
                        connection
                            .filter(|_| self.broker.ready)
                            .map_or((0, State::Off), |c| (c.generation, c.view.state))
                    };
                    Message::Snapshot {
                        id: id.into(),
                        protocol_version: protocol::VERSION,
                        version: if former {
                            "0.0.1"
                        } else {
                            crate::identifiers::COMPONENT_VERSION
                        }
                        .into(),
                        build: Some(BUILD.into()),
                        profiles: PROFILES
                            .iter()
                            .map(|(id, kind)| {
                                let office = *id == "office";
                                let gateway = if office {
                                    self.gateway
                                } else {
                                    "vpn.example.test"
                                };
                                profile(id, kind, gateway)
                            })
                            .collect(),
                        connections: PROFILES
                            .iter()
                            .map(|(id, _)| protocol::TunnelStatus {
                                id: (*id).into(),
                                generation: known(id).0,
                                state: known(id).1,
                                failures: 0,
                                cleaning: false,
                                failure: None,
                            })
                            .collect(),
                    }
                }
                protocol::Command::Connect { id, .. } => {
                    self.connects.push(id);
                    Message::Accepted { id: request.id }
                }
                _ => Message::Accepted { id: request.id },
            };
            let _ = answers.send(answer);
        }
    }

    /// One turn of the actor.
    fn turn(&mut self) {
        self.broker.poll();
        self.serve();
        self.broker.take_component_result();
        self.broker.continue_arrival();
        self.serve();
    }

    fn settle(&mut self) {
        let until = Instant::now() + PATIENCE;
        let mut quiet = 0;
        // The attempts to reach the component wait up to 20 ms at first.
        while quiet < 4 {
            self.turn();
            let shared = self.shared.lock().unwrap();
            let settled = match shared.component {
                Component::Ready => self.broker.ready || !self.may_start.load(Ordering::Acquire),
                _ => true,
            };
            drop(shared);
            let running = self.broker.component.busy() && self.folder.join("end").exists();
            quiet = if settled && !running { quiet + 1 } else { 0 };
            assert!(Instant::now() < until, "it does not settle");
            if quiet == 0 {
                self.broker.wake_for_test();
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Until the first snapshot, without a turn of the list.
    fn get_ready(&mut self) {
        let until = Instant::now() + PATIENCE;
        while !self.broker.ready {
            assert!(Instant::now() < until, "it does not get ready");
            self.broker.poll();
            self.serve();
        }
    }

    #[cfg(target_os = "macos")]
    fn pass(&mut self, time: Duration) {
        self.now += time;
        self.broker.test_arrival_now = Some(self.now);
    }

    #[cfg(target_os = "macos")]
    fn speak(&mut self) {
        self.broker.set_locale(Locale::PtBr);
    }

    /// A command of the person, by the calls of the actor.
    fn person(&mut self, kind: &str, id: &str) -> bool {
        let command = || match kind {
            "connect" => Command::Connect { id: id.into() },
            "disconnect" => Command::Disconnect { id: id.into() },
            "toggle" => Command::Toggle { id: id.into() },
            "reconnect" => Command::Reconnect { id: id.into() },
            "remove_profile" => Command::RemoveProfile { id: id.into() },
            "disconnect_all" => Command::DisconnectAll {},
            "install_helper" => Command::InstallHelper {},
            "remove_helper" => Command::RemoveHelper {},
            other => panic!("{other}"),
        };
        let request = crate::bridge::Request {
            id: "ui".into(),
            command: command(),
            locale: None,
        };
        observe_request_for_test(&mut self.broker, &request);
        let expires = Instant::now() + Duration::from_secs(60);
        #[cfg(target_os = "macos")]
        let done = if kind == "install_helper" {
            self.broker
                .begin_component(command(), Locale::EnUs, expires)
                .is_ok()
        } else {
            self.broker.dispatch(command(), expires).is_ok()
        };
        #[cfg(target_os = "linux")]
        let done = self.broker.dispatch(command(), expires).is_ok();
        self.serve();
        done
    }

    fn installations(&self) -> usize {
        self.shared.lock().unwrap().installations.len()
    }

    /// The installation under way ends, and with it the password question.
    #[cfg(target_os = "macos")]
    fn end_installation(&mut self, installed: bool) {
        if installed {
            self.shared.lock().unwrap().component = Component::Ready;
        }
        let code = if installed { "0" } else { "1" };
        std::fs::write(self.folder.join("end"), code).unwrap();
        self.settle();
    }

    fn changed(&mut self, id: &str, state: State) {
        let generation = self.broker.connections[id].generation;
        let message = Message::Changed {
            profile_id: id.into(),
            generation,
            state,
            failures: 0,
            cleaning: false,
            failure: None,
            test: None,
        };
        let shared = self.shared.lock().unwrap();
        shared.session.as_ref().unwrap().1.send(message).unwrap();
        drop(shared);
        self.turn();
    }

    fn lines(&self) -> Vec<String> {
        let lines = self.log.0.lock().unwrap();
        let lines = lines
            .iter()
            .filter_map(|line| line.strip_prefix("vpnt: update: "));
        lines.map(str::to_owned).collect()
    }
}

#[test]
fn the_runtime_continue_arrival_turns_the_vpns_on() {
    // Through the desktop actor's trait, not the broker method alone: the
    // actor is what calls it on Linux.
    use crate::desktop_actor::Runtime;
    let mut world = World::new(Component::Ready, Some(record(&["site"], false)));
    world.get_ready();
    Runtime::continue_arrival(&mut world.broker);
    world.serve();
    assert_eq!(world.connects, ["site"]);
}

/// The helper turns `site` off at the end, so only the list tells whether it
/// is still to return.
#[test]
fn what_the_person_does_before_the_return_is_theirs() {
    for (command, by_the_person) in [
        ("disconnect", 0),
        ("connect", 1),
        ("toggle", 1),
        ("reconnect", 1),
        ("disconnect_all", 0),
    ] {
        let mut world = World::new(Component::Ready, Some(record(&["office", "site"], false)));
        world.get_ready();
        world.person(command, "site");
        world.broker.poll();
        let connection = world.broker.connections.get_mut("site").unwrap();
        connection.view.state = State::Off;
        connection.pending = None;
        world.settle();
        let count = |id: &str| world.connects.iter().filter(|other| *other == id).count();
        assert_eq!(count("site"), by_the_person, "{command}");
        let others = if command == "disconnect_all" { 0 } else { 1 };
        assert_eq!(count("office"), others, "{command}");
    }
}

/// It goes off before the next turn of the list.
#[test]
fn a_vpn_that_goes_off_at_once_is_not_turned_on_again() {
    let mut world = World::new(Component::Ready, Some(record(&["site"], false)));
    world.get_ready();
    world.broker.continue_arrival();
    world.serve();
    assert_eq!(world.connects, ["site"]);
    world.changed("site", State::Off);
    world.settle();
    assert_eq!(world.connects, ["site"]);
}

#[test]
fn an_update_without_another_component_turns_the_vpns_on_once() {
    let again = ["office", "site", "token", "bare", "absent"];
    let mut world = World::new(Component::Ready, Some(record(&again, false)));
    world.settle();
    assert_eq!(world.connects, ["office", "site"]);
    assert_eq!(world.lines(), ["step=vpns_on count=2"]);
    // They drop, and what brings them back is the preference, not the list.
    world.changed("site", State::Off);
    world.settle();
    assert_eq!(world.connects.len(), 2);
    assert_eq!(world.installations(), 0);
}

#[cfg(target_os = "macos")]
#[test]
fn a_component_that_changed_is_asked_for_once_and_then_the_vpns_turn_on() {
    for component in [Component::Former, Component::Missing] {
        let mut world = World::new(component, Some(record(&["office", "site"], true)));
        world.speak();
        world.settle();
        assert_eq!(world.installations(), 1, "{component:?}");
        assert_eq!(world.connects, [""; 0]);
        world.end_installation(true);
        assert_eq!(world.connects, ["office", "site"]);
        assert_eq!(world.installations(), 1);
        let shared = world.shared.lock().unwrap();
        assert_eq!(shared.installations, [Locale::PtBr]);
        drop(shared);
        assert_eq!(
            world.lines(),
            ["step=component_asked", "step=vpns_on count=2"]
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_component_is_asked_for_only_when_the_record_and_the_real_state_say_so() {
    // The record does not say so.
    let mut world = World::new(Component::Former, Some(record(&["site"], false)));
    world.speak();
    world.settle();
    assert_eq!((world.installations(), world.connects.len()), (0, 0));
    // The component is already the right one.
    let mut world = World::new(Component::Ready, Some(record(&["site"], true)));
    world.speak();
    world.settle();
    assert_eq!(world.installations(), 0);
    assert_eq!(world.connects, ["site"]);
    // It only fails for now.
    let mut world = World::new(Component::Failing, Some(record(&["site"], true)));
    world.speak();
    world.settle();
    assert_eq!(world.installations(), 0);
    world.shared.lock().unwrap().component = Component::Ready;
    world.settle();
    assert_eq!(
        (world.installations(), &world.connects[..]),
        (0, &["site".to_owned()][..])
    );
    // Without a record nothing happens.
    let mut world = World::new(Component::Former, None);
    world.speak();
    world.settle();
    assert_eq!(world.installations(), 0);
}

#[cfg(target_os = "macos")]
#[test]
fn a_canceled_password_is_not_asked_for_again() {
    let mut world = World::new(Component::Former, Some(record(&["site"], true)));
    world.speak();
    world.settle();
    world.end_installation(false);
    for _ in 0..3 {
        world.pass(MINUTE);
        world.settle();
    }
    assert_eq!((world.installations(), world.connects.len()), (1, 0));
    assert_eq!(world.broker.snapshot().helper, "outdated");
    // The person presses the button of the screen, and the VPN comes back.
    assert!(world.person("install_helper", ""));
    world.settle();
    world.end_installation(true);
    assert_eq!(world.installations(), 2);
    assert_eq!(world.connects, ["site"]);
}

#[cfg(target_os = "macos")]
#[test]
fn the_password_is_not_asked_for_after_the_person_did_it() {
    let mut world = World::new(Component::Former, Some(record(&["site"], true)));
    world.settle();
    assert_eq!(world.installations(), 0, "no language yet");
    assert!(world.person("install_helper", ""));
    world.speak();
    world.settle();
    world.end_installation(false);
    world.settle();
    assert_eq!(world.installations(), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn the_question_waits_ten_seconds_for_the_language() {
    let mut world = World::new(Component::Former, Some(record(&[], true)));
    world.pass(Duration::from_millis(9_999));
    world.settle();
    assert_eq!(world.installations(), 0);
    world.pass(Duration::from_millis(1));
    world.settle();
    assert_eq!(world.installations(), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn nothing_is_turned_on_after_fifteen_minutes() {
    for (time, expected) in [
        (15 * MINUTE - Duration::from_millis(1), 1),
        (15 * MINUTE, 0),
    ] {
        let mut world = World::new(Component::Former, Some(record(&["site"], true)));
        world.speak();
        world.settle();
        world.pass(time);
        world.end_installation(true);
        assert_eq!(world.connects.len(), expected, "{time:?}");
    }
    // Nor is the password asked for.
    let mut world = World::new(Component::Failing, Some(record(&["site"], true)));
    world.speak();
    world.settle();
    world.pass(15 * MINUTE);
    world.shared.lock().unwrap().component = Component::Former;
    world.settle();
    assert_eq!(world.installations(), 0);
}

#[test]
fn a_record_with_more_vpns_than_profiles_turns_nothing_on() {
    let six = ["office", "site", "spare", "a", "b", "c"];
    for (again, expected) in [(&six[..5], 3), (&six[..], 0)] {
        let mut world = World::new(Component::Ready, Some(record(again, false)));
        world.settle();
        assert_eq!(world.connects.len(), expected);
        let line = world.lines().pop().unwrap();
        assert_eq!(line == "record=refused reason=profiles", expected == 0);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn what_the_person_does_to_a_vpn_takes_it_out_of_the_list() {
    for command in [
        "connect",
        "disconnect",
        "toggle",
        "reconnect",
        "remove_profile",
    ] {
        let mut world = World::new(Component::Former, Some(record(&["office", "site"], true)));
        world.speak();
        world.settle();
        world.person(command, "site");
        world.end_installation(true);
        assert_eq!(world.connects, ["office"], "{command}");
    }
    for command in ["disconnect_all", "remove_helper"] {
        let mut world = World::new(Component::Former, Some(record(&["office", "site"], true)));
        world.speak();
        world.settle();
        world.person(command, "site");
        world.end_installation(true);
        assert_eq!(world.connects, [""; 0], "{command}");
    }
    let mut world = World::new(Component::Former, Some(record(&["office", "site"], true)));
    world.speak();
    world.settle();
    world.broker.drop_arrival();
    world.end_installation(true);
    assert_eq!(world.connects, [""; 0], "a quit");
}

/// The component is ready, and the first VPN keeps the others waiting: the
/// keychain would. Here each turn turns one on, so the profile changes between
/// two of them.
#[test]
fn a_profile_that_changed_meanwhile_leaves_the_list() {
    for changed in [false, true] {
        let again = ["bare", "office", "site"];
        let mut world = World::new(Component::Ready, Some(record(&again, false)));
        world.get_ready();
        // `office` is cleaning up, so it waits.
        let connection = world.broker.connections.get_mut("office").unwrap();
        connection.view.cleaning = true;
        world.broker.continue_arrival();
        world.serve();
        assert_eq!(world.connects, ["site"]);
        let connection = world.broker.connections.get_mut("office").unwrap();
        connection.view.cleaning = false;
        if changed {
            connection.view.profile.gateway = "other.example.test".into();
        }
        world.broker.continue_arrival();
        world.serve();
        assert_eq!(world.connects.len(), if changed { 1 } else { 2 });
    }
}

#[test]
fn a_later_drop_follows_the_automatic_reconnect() {
    for reconnect in [false, true] {
        let mut world = World::new(Component::Ready, Some(record(&["site"], false)));
        world.broker.test_now = Some(Instant::now());
        world.broker.preferences.reconnect = reconnect;
        world.settle();
        world.changed("site", State::Connected);
        world.changed("site", State::Dropped);
        world.broker.test_now = Some(Instant::now() + Duration::from_secs(16));
        world.broker.perform_automatic(|| true);
        world.serve();
        let expected = if reconnect { 2 } else { 1 };
        assert_eq!(world.connects.len(), expected);
    }
}

#[test]
fn the_component_is_not_called_before_it_may() {
    let mut world = World::new(Component::Ready, Some(record(&["site"], false)));
    world.may_start.store(false, Ordering::Release);
    for _ in 0..20 {
        world.turn();
    }
    assert!(world.shared.lock().unwrap().session.is_none());
    world.may_start.store(true, Ordering::Release);
    world.settle();
    assert_eq!(world.connects, ["site"]);
}

/// Until then nobody knows whether the component is there. "missing" would open
/// the screen of the first use, and its button would ask for the password.
#[cfg(target_os = "macos")]
#[test]
fn the_component_is_not_called_missing_while_the_former_app_leaves() {
    let start = |hold: Option<Hold>| {
        let sink = Arc::new(diagnostic_sink::StderrSink::new("fixture-broker"));
        let retry = retry::Retry::fixture(|| Err(Error::Missing));
        TEST_STARTUP.with(|startup| *startup.borrow_mut() = Some((sink, retry)));
        Broker::runtime_when(Store, hold)
    };
    let may_start = Arc::new(AtomicBool::new(false));
    let hold = may_start.clone();
    let mut broker = start(Some(Box::new(move || hold.load(Ordering::Acquire))));
    for _ in 0..3 {
        assert_eq!(broker.snapshot().helper, "previous_session_finishing");
    }
    let expires = Instant::now() + Duration::from_secs(599);
    assert_eq!(
        broker.begin_component(Command::InstallHelper {}, Locale::PtBr, expires),
        Err("previous_session_finishing")
    );
    may_start.store(true, Ordering::Release);
    assert_eq!(broker.snapshot().helper, "missing");
    // The controls: nothing to wait for.
    assert_eq!(start(None).helper, "missing");
    assert_eq!(start(Some(Box::new(|| true))).helper, "missing");
}

/// The profile is compared with the one of before the loss.
#[test]
fn a_profile_that_changed_during_a_loss_leaves_the_list() {
    for changed in [false, true] {
        let mut world = World::new(Component::Ready, Some(record(&["office"], false)));
        world.get_ready();
        // The broker reads it only when it is about to connect.
        let error = protocol::ErrorCode::Unavailable;
        let shared = world.shared.clone();
        let session = shared.lock().unwrap().session.take().unwrap();
        session.1.send(Message::Fatal { error }).unwrap();
        world.broker.continue_arrival();
        assert!(!world.broker.ready && world.broker.is_arriving("office"));
        if changed {
            world.gateway = "other.example.test";
        }
        world.settle();
        let expected: &[&str] = if changed { &[] } else { &["office"] };
        assert_eq!(world.connects, expected);
    }
}

#[test]
fn a_refused_keychain_does_not_count_as_turned_on() {
    let secrets = Secrets::failing(SecretError::Denied);
    let mut world = World::new(Component::Ready, None);
    world.settle();
    let mut broker = Broker::new(None, secrets.clone()).expecting_build(BUILD);
    let log = Lines::default();
    broker.diagnostic_output = Box::new(log.clone());
    broker.ready = true;
    broker.helper = "installed";
    broker.connections = std::mem::take(&mut world.broker.connections);
    let mut broker = broker.arriving(Some(record(&["site"], false)));
    broker.continue_arrival();
    broker.continue_arrival();
    broker.continue_arrival();
    assert_eq!(secrets.loads.load(Ordering::Relaxed), 1, "tried once");
    let card = &broker.connections["site"].view;
    let note = card.failure.as_ref().map(|note| (note.code, note.step));
    let denied = (
        protocol::ErrorCode::PermissionDenied,
        protocol::Step::Profile,
    );
    assert_eq!((card.state, note), (State::Dropped, Some(denied)));
    let lines = log.0.lock().unwrap();
    assert!(
        lines.contains(&"vpnt: update: step=vpns_on count=0".into()),
        "{lines:?}"
    );
}

/// Generated sequences: the component gets ready, fails or is canceled, the
/// person acts, time passes and the app quits.
#[cfg(target_os = "macos")]
#[test]
fn tear_the_new_app_turns_each_vpn_on_at_most_once_and_asks_at_most_once() {
    static TURNED_ON: AtomicUsize = AtomicUsize::new(0);
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let step = gens::u32_range(0..=16 * 20 - 1);
    let case = (
        gens::u32_range(0..=3),
        gens::u32_range(0..=1),
        gens::u32_range(0..=63),
        gens::vec(step, 0..=9),
    );
    let report = property(case, |_cx, (state, changes, listed, steps)| {
        let states = [
            Component::Former,
            Component::Former,
            Component::Missing,
            Component::Ready,
        ];
        let first = states[state as usize];
        let changes = changes == 1;
        let again: Vec<_> = LISTABLE
            .into_iter()
            .enumerate()
            .filter(|(at, _)| listed & (1 << at) != 0)
            .map(|(_, id)| id)
            .collect();
        let mut world = World::new(first, Some(record(&again, changes)));
        // More identifiers than profiles.
        let too_many = again.len() > PROFILES.len();
        // The ones that may still be turned on by the app.
        let mut owed: BTreeSet<_> = again.iter().copied().collect();
        owed.retain(|id| ["office", "site", "spare"].contains(id) && !too_many);
        let mut may_ask = changes && first != Component::Ready;
        let mut ready = first == Component::Ready;
        let (mut spoke, mut passed) = (false, Duration::ZERO);
        let (mut by_app, mut by_person) = (0, 0);
        let mut running = false;

        for step in std::iter::once(None).chain(steps.into_iter().map(Some)) {
            let before = world.connects.len();
            let mut personal: Option<&str> = None;
            if let Some(step) = step {
                let id = PROFILES[(step / 16) as usize % PROFILES.len()].0;
                match step % 16 {
                    0 | 1 => {
                        spoke = true;
                        world.speak();
                    }
                    2 => {
                        owed.remove(id);
                        world.person("connect", id);
                        personal = Some(id);
                    }
                    3 => {
                        owed.remove(id);
                        world.person("disconnect", id);
                    }
                    4 => {
                        owed.clear();
                        world.person("disconnect_all", "");
                    }
                    5 => {
                        let time = MINUTE * (1 + step / 16);
                        passed += time;
                        world.pass(time);
                    }
                    6 => {
                        owed.clear();
                        may_ask = false;
                        world.broker.drop_arrival();
                    }
                    7..=10 if running => {
                        running = false;
                        let installed = step % 16 < 10;
                        ready |= installed;
                        if passed >= 15 * MINUTE {
                            owed.clear();
                        }
                        world.end_installation(installed);
                    }
                    11 if !running && !ready => {
                        may_ask = false;
                        if world.person("install_helper", "") {
                            by_person += 1;
                            running = true;
                        }
                    }
                    _ => {}
                }
            }
            if passed >= 15 * MINUTE {
                owed.clear();
                may_ask = false;
            }
            world.settle();
            // The password: only when it may be asked for, and then at once.
            let speaks = spoke || passed >= Duration::from_secs(10);
            if may_ask && speaks && !running && !ready {
                may_ask = false;
                running = true;
                by_app += 1;
                ASKED.fetch_add(1, Ordering::Relaxed);
            }
            prop_assert_eq!(world.installations(), by_app + by_person);
            prop_assert!(by_app <= 1);
            // The VPNs: none before the component, then all that are owed.
            let mut turned_on: Vec<_> = world.connects[before..].to_vec();
            if let Some(id) = personal
                && let Some(at) = turned_on.iter().position(|found| found == id)
            {
                turned_on.remove(at);
            }
            let mut expected = Vec::new();
            if ready && !running {
                expected.extend(owed.iter().map(|id| (*id).to_owned()));
                owed.clear();
            }
            TURNED_ON.fetch_add(expected.len(), Ordering::Relaxed);
            prop_assert_eq!(turned_on, expected);
        }
    })
    .slow_case_ms(None)
    .runs(256)
    .check();
    if report.runs >= 256 {
        assert!(TURNED_ON.load(Ordering::Relaxed) > 0 && ASKED.load(Ordering::Relaxed) > 0);
    }
}
