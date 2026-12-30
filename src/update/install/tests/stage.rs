//! The real actor, the real broker and the real thread of the installation.
//! The helper and the package are stand-ins that the test drives.
use crate::{
    bridge::{Command, QuitResult, Reply, Request},
    broker::Broker,
    desktop_actor::{Actor, Presence},
    helper::{
        client::{Client, Error as HelperError},
        protocol::{self, ErrorCode, Message},
    },
    install::client::Error as ComponentError,
    model::{Profile, VpnKind, VpnView},
    secrets::{Credentials, SecretError, SecretStore},
    session::ConnectionState as State,
    update::{
        Failed, Fetch, InstallFailure, InstallPhase, InstallView, Kit, Mode, Opened, Package,
        Record, Release, Status, Store, Swap, UpdateView, Updates, Version, release::parse_release,
    },
};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender, SyncSender},
    },
    time::{Duration, Instant},
};

pub const SIZE: u64 = 1000;
/// Only a hang reaches it, also on a busy machine.
pub const PATIENCE: Duration = Duration::from_secs(120);

pub fn next() -> String {
    Version::current().next_patch().to_string()
}

pub fn later() -> String {
    Version::current().next_patch().next_patch().to_string()
}

/// A release as GitHub announces it.
pub fn release(version: &str, with_package: bool) -> Release {
    let asset = serde_json::json!({
        "name": format!("VPN-Tray-v{version}.dmg"), "size": SIZE,
        "digest": format!("sha256:{}", "ab".repeat(32)),
    });
    let assets = if with_package { vec![asset] } else { vec![] };
    let body = serde_json::json!({
        "tag_name": format!("v{version}"), "draft": false, "prerelease": false, "assets": assets,
    });
    parse_release(body.to_string().as_bytes()).unwrap()
}

// The stand-in for the package.

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    Clean(Option<String>),
    Prepare(String),
    /// The preparation saw its stop.
    Stopped,
    /// A checked copy went away without a swap.
    CopyRemoved,
    Wrote(Swap),
    RecordRemoved,
    Swap,
    Open,
    Undo,
    Finish,
}

pub enum Order {
    Bytes(u64),
    Prepared,
    Refused(Option<InstallFailure>),
    Swapped,
    NotSwapped(Option<InstallFailure>),
    Up,
    DidNotOpen,
}

#[derive(Default)]
pub struct DeskState {
    orders: VecDeque<Order>,
    pub events: Vec<Event>,
    pub cannot_write: bool,
    pub cannot_undo: bool,
    pub same_component: bool,
    /// This step does not end while it is here.
    pub held: Option<Event>,
    /// The same for the record, whose contents are not known before.
    pub hold_record: bool,
    preparing: usize,
    pub most_preparing: usize,
    waiting: bool,
    closed: bool,
}

#[derive(Default)]
pub struct Desk {
    state: Mutex<DeskState>,
    changed: Condvar,
}

impl Desk {
    pub fn lock(&self) -> MutexGuard<'_, DeskState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every order was taken, and the one before the last wait was obeyed.
    fn is_idle(&self) -> bool {
        let state = self.lock();
        state.waiting && state.orders.is_empty()
    }

    fn log(&self, event: Event) {
        self.lock().events.push(event);
    }

    /// Writes the step down, and stays in it while it is held.
    fn enter(&self, event: Event) -> MutexGuard<'_, DeskState> {
        let mut state = self.lock();
        state.events.push(event.clone());
        while !state.closed && state.held.as_ref() == Some(&event) {
            let waited = self.changed.wait_timeout(state, Duration::from_millis(1));
            state = waited.unwrap().0;
        }
        state
    }

    /// The next order; `None` when it was asked to stop.
    fn order(&self, stop: &AtomicBool) -> Option<Order> {
        let mut state = self.lock();
        loop {
            if stop.load(Ordering::Acquire) || state.closed {
                return None;
            }
            let order = state.orders.pop_front();
            state.waiting = order.is_none();
            if let Some(order) = order {
                return Some(order);
            }
            let waited = self.changed.wait_timeout(state, Duration::from_millis(1));
            state = waited.unwrap().0;
        }
    }
}

pub struct Stand(pub Arc<Desk>);

pub struct Copy {
    desk: Arc<Desk>,
    swapped: bool,
}

impl Drop for Copy {
    fn drop(&mut self) {
        if !self.swapped {
            self.desk.log(Event::CopyRemoved);
        }
    }
}

impl Kit for Stand {
    type Prepared = Copy;
    type Installed = ();

    fn clean(&mut self, keep: Option<Version>) {
        self.0
            .log(Event::Clean(keep.map(|version| version.to_string())));
    }

    fn prepare(
        &mut self,
        package: &Package,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<Copy, Option<InstallFailure>> {
        {
            let mut state = self.0.lock();
            state
                .events
                .push(Event::Prepare(package.version().to_string()));
            state.preparing += 1;
            state.most_preparing = state.most_preparing.max(state.preparing);
        }
        let found = loop {
            match self.0.order(stop) {
                Some(Order::Bytes(bytes)) => progress(bytes),
                Some(Order::Prepared) => {
                    progress(package.size());
                    break Ok(Copy {
                        desk: self.0.clone(),
                        swapped: false,
                    });
                }
                Some(Order::Refused(reason)) => break Err(reason),
                Some(_) => panic!("not an order for a preparation"),
                None => {
                    self.0.log(Event::Stopped);
                    break Err(None);
                }
            }
        };
        self.0.lock().preparing -= 1;
        found
    }

    fn changes_component(&mut self, _: &Copy) -> bool {
        !self.0.lock().same_component
    }

    fn asks_password(&self) -> bool {
        false
    }

    fn write_record(&mut self, swap: &Swap) -> Result<(), Failed> {
        if self.0.lock().cannot_write {
            return Err(Failed);
        }
        let mut state = self.0.lock();
        state.events.push(Event::Wrote(swap.clone()));
        while state.hold_record && !state.closed {
            let waited = self.0.changed.wait_timeout(state, Duration::from_millis(1));
            state = waited.unwrap().0;
        }
        Ok(())
    }

    fn remove_record(&mut self) {
        drop(self.0.enter(Event::RecordRemoved));
    }

    fn install(&mut self, mut copy: Copy) -> Result<(), Option<InstallFailure>> {
        self.0.log(Event::Swap);
        match self.0.order(&AtomicBool::new(false)) {
            Some(Order::Swapped) => {
                copy.swapped = true;
                Ok(())
            }
            Some(Order::NotSwapped(reason)) => Err(reason),
            Some(_) => panic!("not an order for a swap"),
            None => Err(None),
        }
    }

    fn open(&mut self, (): &()) -> Opened {
        self.0.log(Event::Open);
        match self.0.order(&AtomicBool::new(false)) {
            Some(Order::Up) => Opened::Up,
            Some(Order::DidNotOpen) | None => Opened::DidNotOpen,
            Some(_) => panic!("not an order for the hand-over"),
        }
    }

    fn undo(&mut self, (): ()) -> Result<(), Failed> {
        let state = self.0.enter(Event::Undo);
        if state.cannot_undo {
            Err(Failed)
        } else {
            Ok(())
        }
    }

    fn finish(&mut self, (): ()) {
        drop(self.0.enter(Event::Finish));
    }
}

// The rest of the world.

struct Feed(Receiver<Result<Release, Failed>>);

impl Fetch for Feed {
    fn latest(&mut self, _: &AtomicBool) -> Result<Release, Failed> {
        self.0.recv().map_err(|_| Failed)?
    }
}

struct NoStore;

impl Store for NoStore {
    fn load(&mut self) -> Option<Record> {
        None
    }
    fn save(&mut self, _: &Record) -> Result<(), Failed> {
        Ok(())
    }
    fn load_auto(&mut self) -> crate::update::AutoRecord {
        crate::update::AutoRecord::default()
    }
    fn save_auto(&mut self, _: &crate::update::AutoRecord) -> Result<(), Failed> {
        Ok(())
    }
}

/// `bare` has no saved secret, and the others only while `refusal` is `None`.
#[derive(Clone, Default)]
pub struct Secrets {
    pub refusal: Arc<Mutex<Option<SecretError>>>,
}

impl SecretStore for Secrets {
    fn contains(&self, id: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(id != "bare")
    }
    fn load(&self, id: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        if id == "bare" {
            return Err(SecretError::Missing);
        }
        if let Some(refusal) = *self.refusal.lock().unwrap() {
            return Err(refusal);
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

/// One VPN as the helper really has it.
pub struct Vpn {
    pub id: &'static str,
    kind: &'static str,
    pub state: State,
    pub generation: u64,
    pub connects: usize,
    pub disconnects: usize,
}

pub const VPNS: [(&str, &str); 5] = [
    ("bare", "ssl"),
    ("office", "ipsec"),
    ("site", "ssl"),
    ("spare", "ssl"),
    ("token", "ovpn"),
];

pub fn profile(id: &str, kind: &str) -> Profile {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": format!("Name of {id}"), "kind": kind,
        "gateway": "vpn.example.test", "username": "fixture", "networks": [],
        "port": 443, "certificate": "", "probeHost": "192.0.2.1", "probePort": 8443,
        "probeMethod": "tcp"
    }))
    .unwrap()
}

/// The helpers that answer after the first one was lost.
pub type Helpers = Receiver<Client>;

pub fn next_helper(helpers: &Helpers) -> Result<Client, HelperError> {
    helpers.try_recv().map_err(|_| HelperError::Missing)
}

pub struct Setup {
    pub clean_after: Duration,
    pub broker: fn(Client, Secrets, Helpers) -> Broker<Secrets>,
    pub build: Option<&'static str>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            clean_after: Duration::from_secs(3600),
            // The component operations never leave the test.
            broker: |client, secrets, helpers| {
                Broker::component_fixture(
                    client,
                    secrets,
                    |_, _, _, _| Err(ComponentError::Rejected(crate::install::Error::Busy)),
                    move || next_helper(&helpers),
                )
            },
            build: None,
        }
    }
}

pub struct Stage {
    actor: Option<Actor>,
    /// The host's presence, as the actor reads it.
    pub presence: Arc<Presence>,
    replies: Receiver<Reply>,
    requests: Receiver<protocol::Request>,
    helper: Option<SyncSender<Message>>,
    helpers: Sender<Client>,
    /// What the keychain answers.
    pub secrets: Secrets,
    jam: SyncSender<protocol::Request>,
    pub vpns: Vec<Vpn>,
    /// The next connect of this VPN is refused as busy.
    refused: Option<&'static str>,
    hold_probe: bool,
    /// The helper reads nothing for now.
    pub deaf: bool,
    /// The generations of a held question about every profile.
    pub probe: Option<Vec<(&'static str, u64)>>,
    feed: Sender<Result<Release, Failed>>,
    pub desk: Arc<Desk>,
    pub log: Arc<Mutex<Vec<String>>>,
    pub proof_expired: Arc<AtomicBool>,
    asked: usize,
    /// The build of the helper.
    build: Option<String>,
    /// Answers that no request of the test waits for.
    pub stray: Vec<Reply>,
}

impl Drop for Stage {
    fn drop(&mut self) {
        self.desk.lock().closed = true;
        drop(self.actor.take());
    }
}

impl Stage {
    pub fn new() -> Self {
        Self::with(Setup::default())
    }

    pub fn with(setup: Setup) -> Self {
        let (reply, replies) = mpsc::channel();
        let (request, requests) = mpsc::sync_channel(64);
        let jam = request.clone();
        let (helper, messages) = mpsc::sync_channel(256);
        let (feed, answers) = mpsc::channel();
        let (helpers, next_ones) = mpsc::channel();
        let secrets = Secrets::default();
        let keychain = secrets.clone();
        let desk = Arc::new(Desk::default());
        let log = Arc::new(Mutex::new(Vec::new()));
        let proof_expired = Arc::new(AtomicBool::new(false));
        let (kit, lines, expired) = (Stand(desk.clone()), log.clone(), proof_expired.clone());
        let clean_at = Instant::now() + setup.clean_after;
        let actor = Actor::spawn_with_updates(
            move || {
                let client = Client::fixture_channels(request, messages);
                (None, Some((setup.broker)(client, keychain, next_ones)))
            },
            move || {
                let log = move |line| lines.lock().unwrap().push(line);
                let mut updates = Updates::start(Box::new(NoStore), Feed(answers), |_| {})
                    .unwrap()
                    .with_kit(kit, Box::new(log), clean_at);
                updates.proof_expired = expired;
                Some(updates)
            },
            move |answer| {
                let _ = reply.send(answer);
            },
        )
        .unwrap();
        let vpns = VPNS.map(|(id, kind)| Vpn {
            id,
            kind,
            state: State::Off,
            generation: 0,
            connects: 0,
            disconnects: 0,
        });
        let presence = actor.presence.clone();
        presence.active.store(true, Ordering::SeqCst);
        let mut stage = Self {
            actor: Some(actor),
            presence,
            replies,
            requests,
            helper: Some(helper),
            helpers,
            secrets,
            jam,
            vpns: vpns.into(),
            refused: None,
            hold_probe: false,
            deaf: false,
            probe: None,
            feed,
            desk,
            log,
            proof_expired,
            asked: 0,
            build: setup.build.map(str::to_owned),
            stray: Vec::new(),
        };
        stage.view();
        let preferences = serde_json::json!({"interval": 10, "notify": false, "reconnect": true, "startup": false});
        let preferences = serde_json::from_value(preferences).unwrap();
        stage.ok(Command::SetPreferences { preferences });
        stage
    }

    /// The window goes away without a quit.
    pub fn leave(&mut self) {
        drop(self.actor.take());
    }

    // The helper.

    fn tell(&self, message: Message) {
        if let Some(helper) = &self.helper {
            helper.send(message).unwrap();
        }
    }

    fn describe(&self, id: &str, vpns: &[&Vpn]) {
        let connections = vpns.iter().map(|vpn| protocol::TunnelStatus {
            id: vpn.id.into(),
            generation: vpn.generation,
            state: vpn.state,
            failures: 0,
            cleaning: false,
            failure: None,
        });
        self.tell(Message::Snapshot {
            id: id.into(),
            protocol_version: protocol::VERSION,
            version: crate::identifiers::COMPONENT_VERSION.into(),
            build: self.build.clone(),
            profiles: vpns.iter().map(|vpn| profile(vpn.id, vpn.kind)).collect(),
            connections: connections.collect(),
        });
    }

    /// Reads what the app asked the helper for, and obeys.
    pub fn pump(&mut self) {
        if self.deaf {
            return;
        }
        while let Ok(request) = self.requests.try_recv() {
            match request.command {
                protocol::Command::Snapshot {} => {
                    let id = match request.id.as_str() {
                        protocol::CLEANUP_PROBE_SNAPSHOT_ID if self.hold_probe => {
                            self.hold_probe = false;
                            let known = self.vpns.iter().map(|vpn| (vpn.id, vpn.generation));
                            self.probe = Some(known.collect());
                            continue;
                        }
                        protocol::CLEANUP_PROBE_SNAPSHOT_ID => protocol::CLEANUP_ACK_SNAPSHOT_ID,
                        protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID => {
                            protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
                        }
                        id => id,
                    };
                    self.describe(id, &self.vpns.iter().collect::<Vec<_>>());
                }
                protocol::Command::Connect { id, generation, .. } => {
                    if self.refused.take_if(|refused| *refused == id).is_some() {
                        let error = ErrorCode::ProfileBusy;
                        self.tell(Message::Failed {
                            id: request.id,
                            error,
                        });
                        continue;
                    }
                    let vpn = self.vpn(&id);
                    vpn.generation = generation;
                    vpn.state = State::Connecting;
                    vpn.connects += 1;
                    self.tell(Message::Accepted { id: request.id });
                }
                protocol::Command::Disconnect { id, generation } => {
                    let vpn = self.vpn(&id);
                    vpn.generation = generation;
                    vpn.state = State::Disconnecting;
                    vpn.disconnects += 1;
                    self.tell(Message::Accepted { id: request.id });
                }
                _ => {}
            }
        }
    }

    pub fn vpn(&mut self, id: &str) -> &mut Vpn {
        self.vpns.iter_mut().find(|vpn| vpn.id == id).unwrap()
    }

    pub fn exists(&self, id: &str) -> bool {
        self.vpns.iter().any(|vpn| vpn.id == id)
    }

    pub fn active(&self) -> Vec<String> {
        let active = self.vpns.iter().filter(|vpn| vpn.state.active());
        active.map(|vpn| vpn.id.to_owned()).collect()
    }

    pub fn connects(&self) -> Vec<(&'static str, usize)> {
        let connected = self.vpns.iter().filter(|vpn| vpn.connects > 0);
        connected.map(|vpn| (vpn.id, vpn.connects)).collect()
    }

    /// The tunnel changed, and the app knows.
    pub fn change(&mut self, id: &str, state: State) {
        let vpn = self.vpn(id);
        vpn.state = state;
        let generation = vpn.generation;
        self.tell(Message::Changed {
            profile_id: id.into(),
            generation,
            state,
            failures: if state == State::Unresponsive { 3 } else { 0 },
            cleaning: false,
            failure: None,
            test: None,
        });
        self.view();
    }

    pub fn up(&mut self, id: &str) {
        self.ok(Command::Connect { id: id.into() });
        self.change(id, State::Connected);
        self.vpn(id).connects = 0;
    }

    /// Every VPN that was told to stop is off.
    pub fn all_off(&mut self) {
        for (id, _) in VPNS {
            if self.exists(id) && self.vpn(id).state == State::Disconnecting {
                self.change(id, State::Off);
            }
        }
    }

    /// The app asks about every profile, and the answer waits.
    pub fn hold_probe(&mut self) {
        self.hold_probe = true;
        self.refused = Some("spare");
        self.ok(Command::Connect { id: "spare".into() });
        for _ in 0..3 {
            self.view();
        }
        assert!(self.probe.is_some());
    }

    /// The held answer comes, without the profile `id`.
    pub fn remove(&mut self, id: &str) {
        self.vpns.retain(|vpn| vpn.id != id);
        self.answer_probe();
    }

    /// The held answer comes, with every profile as it is now.
    pub fn answer_probe(&mut self) {
        self.probe.take().expect("a held question");
        let vpns: Vec<_> = self.vpns.iter().collect();
        self.describe(protocol::CLEANUP_ACK_SNAPSHOT_ID, &vpns);
        self.view();
    }

    /// The held answer comes, and the profile `id` now uses a certificate.
    pub fn turn_into_certificate(&mut self, id: &str) {
        self.probe.take().expect("a held question");
        self.vpn(id).kind = "ovpn";
        let vpns: Vec<_> = self.vpns.iter().collect();
        self.describe(protocol::CLEANUP_ACK_SNAPSHOT_ID, &vpns);
        self.view();
    }

    /// The app can send only `requests` more to the helper, which is deaf.
    pub fn jam(&mut self, requests: usize) {
        self.pump();
        for _ in requests..64 {
            let command = protocol::Command::SetProbeInterval {
                interval: crate::preferences::ProbeInterval::TEN,
            };
            let id = "jam".into();
            self.jam.send(protocol::Request { id, command }).unwrap();
        }
        self.deaf = true;
    }

    /// The helper dies.
    pub fn lose_helper(&mut self) {
        self.tell(Message::Fatal {
            error: ErrorCode::Unavailable,
        });
        self.helper = None;
        self.probe = None;
        for vpn in &mut self.vpns {
            vpn.state = State::HelperMissing;
        }
        self.view();
    }

    /// Another helper answers after the loss. It knows no VPN that is on.
    pub fn new_helper(&mut self) {
        let (request, requests) = mpsc::sync_channel(64);
        let (helper, messages) = mpsc::sync_channel(256);
        self.jam = request.clone();
        self.requests = requests;
        self.helper = Some(helper);
        for vpn in &mut self.vpns {
            (vpn.state, vpn.generation) = (State::Off, 0);
        }
        let client = Client::fixture_channels(request, messages);
        self.helpers.send(client).unwrap();
        let until = Instant::now() + PATIENCE;
        while self.card("spare").state == State::HelperMissing {
            assert!(Instant::now() < until, "the app never took the helper");
        }
    }

    // The person.

    pub fn send(&mut self, command: Command) -> String {
        self.asked += 1;
        let id = format!("ui-{}", self.asked);
        let request = Request {
            id: id.clone(),
            command,
            locale: None,
        };
        self.actor
            .as_ref()
            .unwrap()
            .send(request, Instant::now())
            .unwrap();
        id
    }

    pub fn external_quit(&mut self) -> String {
        self.asked += 1;
        let id = format!("quit-{}", self.asked);
        let actor = self.actor.as_ref().unwrap();
        actor
            .send_external_quit(id.clone(), Instant::now())
            .unwrap();
        id
    }

    /// The answer to `id`, when it comes in `patience`.
    pub fn answer(&mut self, id: &str, patience: Duration) -> Option<Reply> {
        let until = Instant::now() + patience;
        loop {
            self.pump();
            if let Some(at) = self.stray.iter().position(|reply| reply.id == id) {
                self.pump();
                return Some(self.stray.remove(at));
            }
            match self.replies.recv_timeout(Duration::from_millis(1)) {
                Ok(reply) => self.stray.push(reply),
                Err(_) if Instant::now() >= until => return None,
                Err(_) => {}
            }
        }
    }

    pub fn ask(&mut self, command: Command) -> Reply {
        let id = self.send(command);
        self.answer(&id, PATIENCE).expect("an answer")
    }

    /// `ok`, or the code of the error.
    pub fn code(&mut self, command: Command) -> String {
        self.ask(command).error.unwrap_or_else(|| "ok".into())
    }

    pub fn ok(&mut self, command: Command) {
        assert_eq!(self.code(command), "ok");
    }

    /// What the window shows about one VPN.
    pub fn card(&mut self, id: &str) -> VpnView {
        let vpns = self.ask(Command::GetSnapshot {}).snapshot.unwrap().vpns;
        vpns.into_iter().find(|vpn| vpn.profile.id == id).unwrap()
    }

    pub fn view(&mut self) -> UpdateView {
        let reply = self.ask(Command::GetSnapshot {});
        reply.snapshot.unwrap().update.unwrap()
    }

    pub fn installation(&mut self) -> Option<InstallView> {
        self.view().install
    }

    pub fn phase(&mut self) -> Option<InstallPhase> {
        self.installation().map(|install| install.phase)
    }

    pub fn wait(&mut self, phase: Option<InstallPhase>) {
        let until = Instant::now() + PATIENCE;
        loop {
            let found = self.phase();
            if found == phase {
                return;
            }
            assert!(Instant::now() < until, "{found:?} never became {phase:?}");
        }
    }

    pub fn wait_for(&mut self, event: &Event) {
        let until = Instant::now() + PATIENCE;
        while self.count(event) == 0 {
            let events = self.events();
            assert!(Instant::now() < until, "no {event:?} in {events:?}");
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    pub fn order(&self, order: Order) {
        self.desk.lock().orders.push_back(order);
        self.desk.changed.notify_all();
    }

    /// The preparation obeyed every order.
    pub fn wait_idle(&self) {
        let until = Instant::now() + PATIENCE;
        while !self.desk.is_idle() {
            assert!(Instant::now() < until, "nobody takes the orders");
            std::thread::yield_now();
        }
    }

    pub fn events(&self) -> Vec<Event> {
        self.desk.lock().events.clone()
    }

    pub fn count(&self, event: &Event) -> usize {
        self.events().iter().filter(|found| *found == event).count()
    }

    /// The network answers a check.
    pub fn announce(&mut self, release: Release) {
        let version = release.version.to_string();
        self.ok(Command::CheckUpdate {});
        self.feed.send(Ok(release)).unwrap();
        let until = Instant::now() + PATIENCE;
        loop {
            let view = self.view();
            if view.status != Status::Checking {
                assert_eq!(view.latest, Some(version));
                return;
            }
            assert!(Instant::now() < until);
        }
    }

    pub fn install(&mut self) {
        let version = next();
        self.announce(release(&version, true));
        self.ok(Command::InstallUpdate { version });
        self.wait(Some(InstallPhase::Downloading));
    }

    pub fn ready(&mut self) {
        self.install();
        self.order(Order::Prepared);
        self.wait(Some(InstallPhase::Ready));
    }

    pub fn confirm(&mut self, ids: &[&str]) -> String {
        self.code(Command::ConfirmUpdate {
            version: next(),
            confirmed_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        })
    }

    /// Confirms the present VPNs and proves that they are off.
    pub fn swap(&mut self) {
        let active = self.active();
        let ids: Vec<_> = active.iter().map(String::as_str).collect();
        assert_eq!(self.confirm(&ids), "ok");
        self.all_off();
        self.wait_for(&Event::Swap);
    }

    /// Enough turns of the actor for everything that is due.
    pub fn settle(&mut self) {
        for _ in 0..8 {
            self.view();
        }
    }

    /// Long enough without a request for the work of the background.
    pub fn idle(&mut self) {
        std::thread::sleep(Duration::from_millis(45));
        self.view();
    }

    /// Takes the answer that makes the app leave after an update.
    pub fn exit(&mut self) -> Reply {
        self.answer("update-exit", PATIENCE).expect("the exit")
    }

    /// The automatic mode, with a component that never changes.
    pub fn auto(&mut self) {
        self.desk.lock().same_component = true;
        self.ok(Command::SetUpdateMode { mode: Mode::Auto });
    }

    /// The window, as the host reports it.
    pub fn window(&self, visible: bool) {
        self.presence.window.store(visible, Ordering::SeqCst);
    }

    /// A form open or closed, as the window reports it.
    pub fn draft(&mut self, open: bool) {
        self.ok(Command::SetDraft { open });
    }

    /// `turns` idle turns of the actor, each past its 20 ms wait.
    pub fn turns(&mut self, turns: usize) {
        self.pump();
        for _ in 0..turns {
            std::thread::sleep(Duration::from_millis(30));
            self.view();
        }
    }

    /// The automatic mode, announced, with the person away.
    pub fn automatic_ready(&mut self) {
        self.auto();
        self.announce(release(&next(), true));
        self.window(false);
    }
}

/// The automatic trigger: with the person away and nothing on, the
/// quiet run starts by itself and the swap begins; one condition at a
/// time keeps it from starting, and the notice stays.
fn installs_and_leaves(stage: &mut Stage) {
    stage.turns(3);
    stage.wait_for(&Event::Prepare(next()));
    stage.order(Order::Prepared);
    // The confirmation comes on the next idle turn, without waiting
    // for the person: the swap begins by itself.
    stage.wait_for(&Event::Swap);
    stage.order(Order::Swapped);
    stage.order(Order::Up);
    let reply = stage.exit();
    assert_eq!(reply.quit, Some(QuitResult::Exit {}));
}

#[test]
fn automatic_installs_only_when_the_window_is_closed() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.window(true);
    stage.turns(4);
    assert_eq!(stage.count(&Event::Prepare(next())), 0);
    assert!(stage.view().notice);
    stage.window(false);
    installs_and_leaves(&mut stage);
}

#[test]
fn automatic_installs_only_without_a_draft() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.draft(true);
    stage.turns(4);
    assert_eq!(stage.count(&Event::Prepare(next())), 0);
    assert!(stage.view().notice);
    stage.draft(false);
    installs_and_leaves(&mut stage);
}

#[test]
fn automatic_installs_only_with_every_vpn_off() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.up("office");
    stage.turns(4);
    assert_eq!(stage.count(&Event::Prepare(next())), 0);
    assert!(stage.view().notice);
    stage.ok(Command::Disconnect {
        id: "office".into(),
    });
    stage.change("office", State::Off);
    installs_and_leaves(&mut stage);
}

#[test]
fn automatic_installs_only_without_a_cleanup_question() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.hold_probe();
    stage.turns(4);
    assert_eq!(stage.count(&Event::Prepare(next())), 0);
    assert!(stage.view().notice);
    stage.answer_probe();
    installs_and_leaves(&mut stage);
}

#[test]
fn automatic_installs_only_without_a_vpn_waiting_to_redial() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.up("office");
    stage.change("office", State::Dropped);
    stage.turns(4);
    assert_eq!(stage.count(&Event::Prepare(next())), 0);
    assert!(stage.view().notice);
    stage.change("office", State::Off);
    installs_and_leaves(&mut stage);
}

#[test]
fn leaving_the_automatic_mode_discards_the_copy_it_prepared() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.turns(3);
    stage.wait_for(&Event::Prepare(next()));
    // The person opens the window and changes the mode there.
    stage.window(true);
    stage.order(Order::Prepared);
    stage.ok(Command::SetUpdateMode { mode: Mode::Notify });
    stage.turns(3);
    assert_eq!(stage.count(&Event::CopyRemoved), 0);
    stage.window(false);
    stage.turns(3);
    stage.wait_for(&Event::CopyRemoved);
    assert_eq!(stage.count(&Event::Swap), 0);
    assert!(stage.view().notice);
}

#[test]
fn a_person_command_during_the_swap_is_refused() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.turns(3);
    stage.wait_for(&Event::Prepare(next()));
    stage.order(Order::Prepared);
    stage.wait_for(&Event::Swap);
    assert_eq!(stage.phase(), Some(InstallPhase::Installing));
    assert_eq!(
        stage.code(Command::Connect {
            id: "office".into()
        }),
        "unavailable"
    );
    // `SetDraft` is still accepted while the swap runs.
    stage.draft(true);
    stage.order(Order::Swapped);
    stage.order(Order::Up);
    let reply = stage.exit();
    assert_eq!(reply.quit, Some(QuitResult::Exit {}));
}

#[test]
fn automatic_confirms_through_the_app_not_the_person() {
    let mut stage = Stage::new();
    stage.automatic_ready();
    stage.turns(3);
    stage.wait_for(&Event::Prepare(next()));
    stage.order(Order::Prepared);
    // The confirmation is the app's, with no VPNs: the installation
    // leaves `Ready` on the next idle turns without a person's click.
    stage.turns(3);
    assert_eq!(stage.phase(), Some(InstallPhase::Installing));
    assert_eq!(stage.count(&Event::Swap), 1);
}
