//! The whole Linux update, through the real actor: the real `Updates`
//! thread and the real `Kit` over fake tools, and a broker with a scripted
//! helper. An IPsec, a Fortinet (ssl) and an OpenVPN start connected.
use super::super::linux::Native;
use crate::{
    bridge::{Command, Reply, Request},
    broker::Broker,
    desktop_actor::Actor,
    helper::{
        client::Client,
        protocol::{self, Message},
    },
    model::{Profile, VpnKind},
    secrets::{Credentials, SecretError, SecretStore},
    session::ConnectionState as State,
    update::{
        Fetch, InstallFailure, InstallPhase, Record, Release, Store, Updates, Version,
        release::parse_release,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::{Duration, Instant},
};

const PACKAGE_BYTES: &[u8] = b"vpnt-package-bytes-for-tests";
const PATIENCE: Duration = Duration::from_secs(15);
const VPNS: [(&str, &str); 3] = [("office", "ipsec"), ("fortinet", "ssl"), ("token", "ovpn")];

fn old() -> Version {
    Version::current()
}

fn new() -> Version {
    Version::current().next_patch()
}

fn pkgver(version: Version) -> String {
    format!("{version}-1")
}

fn profile(id: &str, kind: &str) -> Profile {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": id, "kind": kind, "gateway": "vpn.example.test",
        "username": "fixture", "networks": [], "port": 443, "certificate": "",
        "probeHost": "192.0.2.1", "probePort": 8443, "probeMethod": "tcp",
    }))
    .unwrap()
}

#[derive(Clone)]
struct Secrets;
impl SecretStore for Secrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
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

#[derive(Clone, Debug)]
struct Vpn {
    id: &'static str,
    kind: &'static str,
    state: State,
    generation: u64,
    connects: usize,
    disconnects: usize,
}

impl Vpn {
    fn new(id: &'static str, kind: &'static str) -> Self {
        Self {
            id,
            kind,
            state: State::Off,
            generation: 0,
            connects: 0,
            disconnects: 0,
        }
    }
}

/// Fake tools and a signed package, as in `linux.rs`.
#[derive(Clone)]
struct Scenario {
    root: PathBuf,
    bin: PathBuf,
    caches: PathBuf,
    key: SigningKey,
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Scenario {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp/vpt189d");
        fs::create_dir_all(&base).unwrap();
        let root = base.join(format!("linux-flow-{}-{count}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bin = root.join("bin");
        let caches = root.join("caches");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&caches).unwrap();
        let mut seed = [0; 32];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        let scenario = Scenario {
            root,
            bin,
            caches,
            key: SigningKey::from_bytes(&seed),
        };
        scenario.write_tools();
        fs::write(scenario.bin.join("state"), format!("{}\n", pkgver(old()))).unwrap();
        fs::write(scenario.bin.join("pkginfo"), pkginfo(&pkgver(new()))).unwrap();
        scenario.serve(PACKAGE_BYTES);
        scenario
    }

    fn write_tools(&self) {
        write_script(
            &self.bin.join("curl"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/curl.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/curl.log"; done
printf '\n' >> "$dir/curl.log"
url=""
for a in "$@"; do url="$a"; done
case "$url" in
 *.manifest.sig) cat -- "$dir/sig.bin" ;;
 *.manifest) cat -- "$dir/manifest.txt" ;;
 *.pkg.tar.zst) cat -- "$dir/package.bin" ;;
 *) exit 1 ;;
esac
"#,
        );
        write_script(
            &self.bin.join("pacman"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/pacman.log"
for a in "$@"; do printf ' %s' "$a" >> "$dir/pacman.log"; done
printf '\n' >> "$dir/pacman.log"
case "${1:-}" in
 -Qoq) printf 'vpnt\n'; exit 0 ;;
 -Q) printf 'vpnt %s\n' "$(cat "$dir/state")"; exit 0 ;;
 -T) exit 0 ;;
 *) exit 1 ;;
esac
"#,
        );
        write_script(
            &self.bin.join("bsdtar"),
            "#!/bin/sh\ndir=$(dirname \"$0\")\ncat -- \"$dir/pkginfo\"\n",
        );
        write_script(
            &self.bin.join("pkexec"),
            r#"#!/bin/sh
dir=$(dirname "$0")
printf 'CALL' >> "$dir/pkexec.log"
cat > "$dir/pkexec.stdin"
# The folder goes with the scenario: without it, nobody will say go.
if [ -f "$dir/pkexec_hold" ]; then while [ -d "$dir" ] && [ ! -f "$dir/pkexec_go" ]; do sleep 0.01; done; fi
if [ -f "$dir/pkexec_exit" ]; then exit "$(cat "$dir/pkexec_exit")"; fi
exit 0
"#,
        );
        fs::write(self.bin.join("helper"), b"dummy").unwrap();
    }

    fn serve(&self, package: &[u8]) {
        fs::write(self.bin.join("package.bin"), package).unwrap();
        let pkgver = pkgver(new());
        let name = format!("vpnt-{pkgver}-x86_64.pkg.tar.zst");
        let mut digest = Sha256::new();
        digest.update(package);
        let sha: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let text = format!(
            "vpnt-linux-update-v1\nfile={name}\npkgname=vpnt\npkgver={pkgver}\narch=x86_64\nsize={}\nsha256={sha}\n",
            package.len()
        )
        .into_bytes();
        let signature = self.key.sign(&text).to_bytes();
        fs::write(self.bin.join("manifest.txt"), &text).unwrap();
        fs::write(self.bin.join("sig.bin"), signature).unwrap();
    }

    fn installer(&self) -> crate::update::Installer {
        // SAFETY: it has no preconditions.
        let user = unsafe { libc::getuid() };
        crate::update::Installer::for_test(
            old(),
            user,
            self.caches.clone(),
            self.bin.join("pacman"),
            self.bin.join("bsdtar"),
            self.bin.join("pkexec"),
            self.bin.join("helper"),
            vec![*self.key.verifying_key().as_bytes()],
            self.bin.join("curl"),
            Some("https://github.com/djalmajr/vpnt/releases/download".to_owned()),
            Duration::from_secs(5),
        )
    }

    fn record_file(&self) -> PathBuf {
        self.caches
            .join(crate::identifiers::APP)
            .join("update")
            .join("swap.json")
    }

    fn flag(&self, name: &str, text: &str) {
        fs::write(self.bin.join(name), text).unwrap();
    }

    fn pkexec_calls(&self) -> usize {
        fs::read_to_string(self.bin.join("pkexec.log"))
            .unwrap_or_default()
            .lines()
            .count()
    }
}

fn pkginfo(pkgver: &str) -> String {
    format!("pkgname = vpnt\npkgver = {pkgver}\narch = x86_64\ndepend = glibc\ndepend = openssl\n")
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn release_of(version: Version, bytes: &[u8]) -> Release {
    let mut digest = Sha256::new();
    digest.update(bytes);
    let sha: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("vpnt-{}-x86_64.pkg.tar.zst", pkgver(version));
    parse_release(
        serde_json::json!({
            "tag_name": format!("v{version}"),
            "draft": false,
            "prerelease": false,
            "assets": [
                {"name": name, "size": bytes.len(), "digest": format!("sha256:{sha}")},
                {"name": format!("{name}.manifest"), "size": 1, "digest": null},
                {"name": format!("{name}.manifest.sig"), "size": 1, "digest": null},
            ],
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

struct Only(Release);
impl Fetch for Only {
    fn latest(&mut self, _stop: &AtomicBool) -> Result<Release, crate::update::Failed> {
        Ok(self.0.clone())
    }
}

struct MemoryStore(Arc<Mutex<Option<Record>>>);
impl Store for MemoryStore {
    fn load(&mut self) -> Option<Record> {
        *self.0.lock().unwrap()
    }
    fn save(&mut self, record: &Record) -> Result<(), crate::update::Failed> {
        *self.0.lock().unwrap() = Some(*record);
        Ok(())
    }
    fn load_auto(&mut self) -> crate::update::AutoRecord {
        crate::update::AutoRecord::default()
    }
    fn save_auto(&mut self, _: &crate::update::AutoRecord) -> Result<(), crate::update::Failed> {
        Ok(())
    }
}

/// The actor, with its helper served by the test.
struct Stage {
    actor: Option<Actor>,
    replies: Receiver<Reply>,
    requests: Receiver<protocol::Request>,
    helper: SyncSender<Message>,
    vpns: Vec<Vpn>,
    next_id: u64,
}

impl Drop for Stage {
    fn drop(&mut self) {
        drop(self.actor.take());
    }
}

impl Stage {
    fn new(scenario: &Scenario) -> Self {
        let (reply, replies) = mpsc::channel();
        let (request, requests) = mpsc::sync_channel(64);
        let (helper, messages) = mpsc::sync_channel(256);
        let installer = scenario.installer();
        let actor = Actor::spawn_with_updates(
            move || {
                let client = Client::fixture_channels(request, messages);
                (None, Some(Broker::fixture(client, Secrets)))
            },
            move || {
                let updates = Updates::start(
                    Box::new(MemoryStore(Arc::new(Mutex::new(None)))),
                    Only(release_of(new(), PACKAGE_BYTES)),
                    |_| {},
                )
                .unwrap();
                Some(crate::desktop::preferences::with_installer(
                    updates,
                    Some(Native::with_installer(installer)),
                ))
            },
            move |answer| {
                let _ = reply.send(answer);
            },
        )
        .unwrap();
        Self {
            actor: Some(actor),
            replies,
            requests,
            helper,
            vpns: VPNS.iter().map(|(id, kind)| Vpn::new(id, kind)).collect(),
            next_id: 0,
        }
    }

    fn send(&mut self, command: Command) -> Reply {
        self.next_id += 1;
        let id = format!("flow-{}", self.next_id);
        self.actor
            .as_ref()
            .unwrap()
            .send(
                Request {
                    id: id.clone(),
                    command,
                    locale: None,
                },
                Instant::now(),
            )
            .unwrap();
        let reply = self
            .replies
            .recv_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("no reply for {id}"));
        assert_eq!(reply.id, id);
        reply
    }

    fn ok(&mut self, command: Command) -> Reply {
        let reply = self.send(command);
        assert!(reply.error.is_none(), "{reply:?}");
        reply
    }

    fn tell(&self, message: Message) {
        self.helper.send(message).unwrap();
    }

    fn describe(&self, id: &str) {
        let connections = self.vpns.iter().map(|vpn| protocol::TunnelStatus {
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
            build: None,
            profiles: self
                .vpns
                .iter()
                .map(|vpn| profile(vpn.id, vpn.kind))
                .collect(),
            connections: connections.collect(),
        });
    }

    /// Reads what the app asked the helper for, and obeys.
    fn pump(&mut self) {
        while let Ok(request) = self.requests.try_recv() {
            match request.command {
                protocol::Command::Snapshot {} => {
                    let id = match request.id.as_str() {
                        protocol::CLEANUP_PROBE_SNAPSHOT_ID => protocol::CLEANUP_ACK_SNAPSHOT_ID,
                        protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID => {
                            protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
                        }
                        id => id,
                    };
                    self.describe(id);
                }
                protocol::Command::Connect { id, generation, .. } => {
                    let vpn = self.vpn_mut(&id);
                    vpn.generation = generation;
                    vpn.state = State::Connecting;
                    vpn.connects += 1;
                    self.tell(Message::Accepted { id: request.id });
                }
                protocol::Command::Disconnect { id, generation } => {
                    let vpn = self.vpn_mut(&id);
                    vpn.generation = generation;
                    vpn.state = State::Disconnecting;
                    vpn.disconnects += 1;
                    self.tell(Message::Accepted { id: request.id });
                }
                _ => {}
            }
        }
    }

    fn vpn_mut(&mut self, id: &str) -> &mut Vpn {
        self.vpns.iter_mut().find(|vpn| vpn.id == id).unwrap()
    }

    fn vpn(&self, id: &str) -> &Vpn {
        self.vpns.iter().find(|vpn| vpn.id == id).unwrap()
    }

    fn change(&mut self, id: &str, state: State) {
        let generation = {
            let vpn = self.vpn_mut(id);
            vpn.state = state;
            vpn.generation
        };
        self.tell(Message::Changed {
            profile_id: id.into(),
            generation,
            state,
            failures: 0,
            cleaning: false,
            failure: None,
            test: None,
        });
        self.view();
    }

    fn view(&mut self) -> crate::model::Snapshot {
        self.pump();
        let reply = self.ok(Command::GetSnapshot {});
        reply.snapshot.expect("a snapshot")
    }

    fn up(&mut self, id: &str) {
        self.ok(Command::Connect { id: id.into() });
        self.pump();
        self.change(id, State::Connected);
    }

    fn ready(&mut self) {
        // The first automatic check waits thirty seconds: ask for it.
        self.ok(Command::CheckUpdate {});
        let until = Instant::now() + PATIENCE;
        while !self
            .view()
            .update
            .as_ref()
            .is_some_and(|update| update.installable)
        {
            assert!(Instant::now() < until, "the release was never announced");
            std::thread::sleep(Duration::from_millis(5));
        }
        self.ok(Command::InstallUpdate {
            version: new().to_string(),
        });
        let until = Instant::now() + PATIENCE;
        loop {
            let install = self
                .view()
                .update
                .and_then(|update| update.install)
                .expect("an installation");
            if install.phase == InstallPhase::Ready {
                return;
            }
            assert!(Instant::now() < until, "never ready: {install:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn confirm(&mut self) {
        self.ok(Command::ConfirmUpdate {
            version: new().to_string(),
            confirmed_ids: VPNS.iter().map(|(id, _)| (*id).to_owned()).collect(),
        });
        // The actor disconnects each VPN and proves it, one by one.
        let until = Instant::now() + PATIENCE;
        loop {
            self.pump();
            let pending: Vec<&str> = self
                .vpns
                .iter()
                .filter(|vpn| vpn.state == State::Disconnecting)
                .map(|vpn| vpn.id)
                .collect();
            if pending.is_empty() {
                break;
            }
            for id in pending {
                self.change(id, State::Off);
            }
            assert!(Instant::now() < until, "the VPNs never went off");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn connects(&self) -> BTreeMap<&'static str, usize> {
        self.vpns.iter().map(|vpn| (vpn.id, vpn.connects)).collect()
    }
}

/// A fresh broker, as the new app starts: the record, then the VPNs.
struct ArrivalDesk {
    broker: Broker<Secrets>,
    requests: Receiver<protocol::Request>,
    helper: SyncSender<Message>,
    vpns: Vec<Vpn>,
}

impl ArrivalDesk {
    fn new(swap: crate::update::Swap) -> Self {
        let (request, requests) = mpsc::sync_channel(64);
        let (helper, messages) = mpsc::sync_channel(256);
        let broker = Broker::fixture(Client::fixture_channels(request, messages), Secrets)
            .expecting_build("fixture")
            .arriving(Some(swap));
        Self {
            broker,
            requests,
            helper,
            vpns: VPNS.iter().map(|(id, kind)| Vpn::new(id, kind)).collect(),
        }
    }

    fn pump(&mut self) {
        while let Ok(request) = self.requests.try_recv() {
            match request.command {
                protocol::Command::Snapshot {} => {
                    let id = match request.id.as_str() {
                        protocol::CLEANUP_PROBE_SNAPSHOT_ID => protocol::CLEANUP_ACK_SNAPSHOT_ID,
                        protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID => {
                            protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
                        }
                        id => id,
                    };
                    let connections = self.vpns.iter().map(|vpn| protocol::TunnelStatus {
                        id: vpn.id.into(),
                        generation: vpn.generation,
                        state: vpn.state,
                        failures: 0,
                        cleaning: false,
                        failure: None,
                    });
                    self.helper
                        .send(Message::Snapshot {
                            id: id.into(),
                            protocol_version: protocol::VERSION,
                            version: crate::identifiers::COMPONENT_VERSION.into(),
                            build: Some("fixture".into()),
                            profiles: self
                                .vpns
                                .iter()
                                .map(|vpn| profile(vpn.id, vpn.kind))
                                .collect(),
                            connections: connections.collect(),
                        })
                        .unwrap();
                }
                protocol::Command::Connect { id, generation, .. } => {
                    let vpn = self.vpns.iter_mut().find(|vpn| vpn.id == id).unwrap();
                    vpn.generation = generation;
                    vpn.state = State::Connecting;
                    vpn.connects += 1;
                    self.helper
                        .send(Message::Accepted { id: request.id })
                        .unwrap();
                }
                protocol::Command::Disconnect { id, generation, .. } => {
                    let vpn = self.vpns.iter_mut().find(|vpn| vpn.id == id).unwrap();
                    vpn.state = State::Off;
                    let accepted = Message::Accepted { id: request.id };
                    self.helper.send(accepted).unwrap();
                    let off = Message::Changed {
                        profile_id: id,
                        generation,
                        state: State::Off,
                        failures: 0,
                        cleaning: false,
                        failure: None,
                        test: None,
                    };
                    self.helper.send(off).unwrap();
                }
                _ => {}
            }
        }
    }

    fn get_ready(&mut self) {
        let until = Instant::now() + PATIENCE;
        while self.broker.snapshot().helper != "installed" {
            assert!(Instant::now() < until, "the new broker never got ready");
            self.broker.poll();
            self.pump();
        }
    }

    fn turn(&mut self) {
        self.broker.poll();
        self.pump();
        self.broker.continue_arrival();
        self.pump();
    }

    /// By the calls of the actor.
    fn person_disconnects(&mut self, id: &str) {
        let request = Request {
            id: "ui".into(),
            command: Command::Disconnect { id: id.into() },
            locale: None,
        };
        crate::desktop_actor::observe_request_for_test(&mut self.broker, &request);
        let _ = self
            .broker
            .dispatch(request.command, Instant::now() + Duration::from_secs(60));
        self.pump();
    }
}

#[test]
fn a_successful_update_reopens_and_the_new_app_turns_the_vpns_on_once() {
    let scenario = Scenario::new();
    let mut stage = Stage::new(&scenario);
    stage.ready();
    for (id, _) in VPNS {
        stage.up(id);
    }
    assert!(stage.vpns.iter().all(|vpn| vpn.state == State::Connected));
    stage.confirm();
    // The exit reply of the update, and only that one, reopens the app.
    let reply = stage
        .replies
        .recv_timeout(PATIENCE)
        .expect("the exit reply");
    assert_eq!(reply.id, crate::desktop_actor::UPDATE_EXIT);
    assert!(reply.error.is_none());
    assert_eq!(scenario.pkexec_calls(), 1);
    for (id, _) in VPNS {
        assert_eq!(
            (stage.vpn(id).state, stage.vpn(id).disconnects),
            (State::Off, 1),
            "{id}"
        );
    }
    let swap: crate::update::Swap =
        serde_json::from_slice(&fs::read(scenario.record_file()).unwrap()).unwrap();
    assert_eq!((swap.from, swap.to), (old(), new()));
    let mut again: Vec<&str> = swap.again.iter().map(String::as_str).collect();
    again.sort_unstable();
    assert_eq!(again, ["fortinet", "office"], "only the ones that return");
    assert!(!swap.component);
    // The new app: each returning VPN once, the OpenVPN never.
    let mut desk = ArrivalDesk::new(swap);
    desk.get_ready();
    for _ in 0..20 {
        desk.turn();
    }
    let connects: BTreeMap<&str, usize> =
        desk.vpns.iter().map(|vpn| (vpn.id, vpn.connects)).collect();
    assert_eq!(
        connects,
        BTreeMap::from([("fortinet", 1), ("office", 1), ("token", 0)])
    );
}

#[test]
fn a_canceled_password_returns_the_vpns_in_the_same_app() {
    let scenario = Scenario::new();
    scenario.flag("pkexec_exit", "126");
    let mut stage = Stage::new(&scenario);
    stage.ready();
    for (id, _) in VPNS {
        stage.up(id);
    }
    let before = stage.connects();
    stage.confirm();
    let until = Instant::now() + PATIENCE;
    loop {
        let install = stage
            .view()
            .update
            .and_then(|update| update.install)
            .expect("an installation");
        if install.phase == InstallPhase::Failed {
            assert_eq!(install.reason, Some(InstallFailure::Canceled));
            break;
        }
        assert!(Instant::now() < until, "never failed: {install:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!scenario.record_file().exists());
    // The app stays: the returning VPNs come back, once each.
    let until = Instant::now() + PATIENCE;
    loop {
        stage.pump();
        stage.view();
        let connects = stage.connects();
        if connects["office"] == before["office"] + 1
            && connects["fortinet"] == before["fortinet"] + 1
        {
            break;
        }
        assert!(
            Instant::now() < until,
            "the VPNs never came back: {connects:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(stage.connects()["token"], before["token"]);
}

#[test]
fn asking_to_quit_during_the_installation_does_not_reopen() {
    let scenario = Scenario::new();
    scenario.flag("pkexec_hold", "");
    let mut stage = Stage::new(&scenario);
    stage.ready();
    for (id, _) in VPNS {
        stage.up(id);
    }
    stage.confirm();
    let until = Instant::now() + PATIENCE;
    while scenario.pkexec_calls() == 0 {
        assert!(Instant::now() < until, "pkexec was never called");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The typed quit is refused while the swap is busy; the exit that
    // matters is the external one, which takes the place of the swap.
    stage
        .actor
        .as_ref()
        .unwrap()
        .send_external_quit("quit-1".into(), Instant::now())
        .unwrap();
    let quit = stage
        .replies
        .recv_timeout(PATIENCE)
        .expect("the exit reply");
    assert_eq!(quit.id, "quit-1");
    assert_ne!(quit.id, crate::desktop_actor::UPDATE_EXIT);
    assert!(matches!(
        quit.quit,
        Some(crate::bridge::QuitResult::Exit {})
    ));
    scenario.flag("pkexec_go", "");
}

#[test]
fn a_disconnect_before_the_return_keeps_the_vpn_off_in_the_new_app() {
    let scenario = Scenario::new();
    let mut stage = Stage::new(&scenario);
    stage.ready();
    for (id, _) in VPNS {
        stage.up(id);
    }
    stage.confirm();
    let _exit = stage
        .replies
        .recv_timeout(PATIENCE)
        .expect("the exit reply");
    let swap: crate::update::Swap =
        serde_json::from_slice(&fs::read(scenario.record_file()).unwrap()).unwrap();
    let mut desk = ArrivalDesk::new(swap);
    desk.get_ready();
    desk.person_disconnects("fortinet");
    for _ in 0..20 {
        desk.turn();
    }
    let connects: BTreeMap<&str, usize> =
        desk.vpns.iter().map(|vpn| (vpn.id, vpn.connects)).collect();
    assert_eq!(
        connects,
        BTreeMap::from([("fortinet", 0), ("office", 1), ("token", 0)])
    );
}
