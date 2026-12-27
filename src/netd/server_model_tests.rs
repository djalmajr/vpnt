//! VPT-151: one property over the real netd server with up to four clients
//! (two of uid 1000, two of uid 1001) acting in any generated order.
//!
//! The expected state comes only from what the server already answered: which
//! client received which name, and which close answered `Ok`. Every step waits
//! for its answer (or joins the server thread), so the sequence is the order.
//! See `server_model_tests.md`.

use super::*;
use std::collections::BTreeSet;
use tear_pbt::prelude::*;

/// Generous on purpose: no step waits for a deadline, so these only keep a
/// loaded machine from failing the property.
const AMPLE: Duration = Duration::from_secs(120);
/// How long a failed case waits for a session thread before leaving it behind.
const ABANDON: Duration = Duration::from_secs(5);

/// `client` and `name` are picks, reduced over the live clients and over every
/// name delivered so far, whoever holds it now.
#[derive(Clone, Debug)]
enum Action {
    Connect { uid: u32 },
    Open { client: usize },
    Configure { client: usize, name: usize },
    Close { client: usize, name: usize },
    Disconnect { client: usize },
}

fn action_gen() -> Gen<Action> {
    let client = || gens::usize_range(0..=3);
    // Four clients hold at most two names each.
    let name = || gens::usize_range(0..=7);
    gens::frequency([
        (
            3,
            gens::constant_from([1000, 1001]).map(|uid| Action::Connect { uid }),
        ),
        (6, client().map(|client| Action::Open { client })),
        (
            3,
            gens::tuple((client(), name()))
                .map(|(client, name)| Action::Configure { client, name }),
        ),
        (
            5,
            gens::tuple((client(), name())).map(|(client, name)| Action::Close { client, name }),
        ),
        (2, client().map(|client| Action::Disconnect { client })),
    ])
}

struct Client {
    /// Never reused, so a later client is not mistaken for an earlier one.
    id: usize,
    uid: u32,
    wire: Option<Wire>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Client {
    /// Close the socket and wait for the server to finish this session.
    fn hang_up(&mut self) -> thread::Result<()> {
        drop(self.wire.take());
        self.thread.take().map_or(Ok(()), |thread| thread.join())
    }
    fn send(&mut self, request: &str) -> Response {
        exchange(self.wire.as_mut().expect("live client"), request)
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        // Also on a failed assert: no session outlives its case. A session that
        // is itself stuck is left behind, so the failure is still reported.
        drop(self.wire.take());
        if thread::panicking() {
            let deadline = Instant::now() + ABANDON;
            while self.thread.as_ref().is_some_and(|t| !t.is_finished()) {
                if Instant::now() >= deadline {
                    self.thread.take();
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = self.hang_up();
    }
}

struct World {
    // Dropped before the fixture, which removes the directory they use.
    clients: Vec<Client>,
    next_id: usize,
    /// Every distinct name an `Opened` answer delivered, in order.
    delivered: Vec<String>,
    /// Delivered names not yet closed with `Ok` nor lost with their client.
    holder: HashMap<String, usize>,
    f: Fixture,
}
impl World {
    fn new() -> Self {
        let mut f = Fixture::with_timeouts(AMPLE, AMPLE, AMPLE);
        let server = Arc::get_mut(&mut f.server).expect("no session yet");
        server.lock_timeout = AMPLE;
        server.open_lock_timeout = AMPLE;
        Self {
            clients: Vec::new(),
            next_id: 0,
            delivered: Vec::new(),
            holder: HashMap::new(),
            f,
        }
    }

    fn events(&self) -> Vec<String> {
        self.f.fake.events.lock().unwrap().clone()
    }

    fn apply(&mut self, cx: &mut PropCx, action: &Action) {
        match *action {
            Action::Connect { uid } => self.connect(cx, uid),
            _ if self.clients.is_empty() => cx.collect("no client: skipped"),
            Action::Open { client } => self.open(cx, client % self.clients.len()),
            Action::Disconnect { client } => {
                cx.collect("disconnect");
                self.disconnect(client % self.clients.len());
            }
            Action::Configure { .. } | Action::Close { .. } if self.delivered.is_empty() => {
                cx.collect("no name: skipped");
            }
            Action::Configure { client, name } => {
                let name = self.delivered[name % self.delivered.len()].clone();
                self.configure(cx, client % self.clients.len(), &name);
            }
            Action::Close { client, name } => {
                let name = self.delivered[name % self.delivered.len()].clone();
                self.close(cx, client % self.clients.len(), &name);
            }
        }
        self.check_no_orphan();
    }

    fn connect(&mut self, cx: &mut PropCx, uid: u32) {
        // The obligation: 2 connections per user and 8 in total. Two users
        // never reach 8, so here only the user's own quota can refuse.
        let below_quota = self.clients.iter().filter(|c| c.uid == uid).count() < 2;
        cx.collect(if below_quota {
            "connect: below quota"
        } else {
            "connect: above quota"
        });
        let (wire, thread) = self.f.connection(uid);
        wire.get_ref().set_read_timeout(Some(AMPLE)).unwrap();
        let accepted = thread.is_some();
        let mut client = Client {
            id: self.next_id,
            uid,
            wire: Some(wire),
            thread,
        };
        prop_assert_eq!(
            accepted,
            below_quota,
            "cota-volta: uid {uid} accepted (left) against below its quota (right)"
        );
        if accepted {
            hello(client.wire.as_mut().unwrap());
            self.next_id += 1;
            self.clients.push(client);
        } else {
            let rest = read_line(client.wire.as_mut().unwrap()).unwrap();
            prop_assert!(
                rest.is_empty(),
                "cota-volta: a refused connection got {rest:?}"
            );
        }
    }

    fn open(&mut self, cx: &mut PropCx, index: usize) {
        let before = self.events();
        let (id, uid) = (self.clients[index].id, self.clients[index].uid);
        let held = self.holder.values().filter(|holder| **holder == id).count();
        let response = self.clients[index].send(OPEN);
        // The obligation: 2 interfaces per session.
        if held >= 2 {
            cx.collect("open: above limit");
            prop_assert!(
                matches!(response, Response::Error(ErrorCode::Limit)),
                "limite-por-sessao: open with {held} interfaces answered {response:?}"
            );
            prop_assert_eq!(
                self.events(),
                before,
                "limite-por-sessao: a refused open reached the backend"
            );
            return;
        }
        cx.collect("open: below limit");
        let Response::Opened(name) = response else {
            prop_assert!(
                false,
                "abre-abaixo-do-limite: open with {held} interfaces answered {response:?}"
            );
            return;
        };
        let name = name.to_string();
        prop_assert!(
            !self.holder.contains_key(&name),
            "nome-unico: {name} was delivered while a live client holds it"
        );
        if self.delivered.contains(&name) {
            cx.collect("open: name delivered again");
        } else {
            self.delivered.push(name.clone());
        }
        let mut expected = before;
        expected.push(format!("create {name} {uid}"));
        prop_assert_eq!(
            self.events(),
            expected,
            "abre-abaixo-do-limite: backend events"
        );
        self.holder.insert(name, id);
    }

    fn configure(&mut self, cx: &mut PropCx, index: usize, name: &str) {
        let before = self.events();
        let owned = self.collect_target(cx, "configure", index, name);
        let response = self.clients[index].send(&configure(name));
        if owned {
            prop_assert!(
                matches!(response, Response::Ok),
                "dono-configura: {name} answered {response:?}"
            );
            let mut expected = before;
            expected.push(format!("configure {name}"));
            prop_assert_eq!(self.events(), expected, "dono-configura: backend events");
        } else {
            self.check_not_owned(&response, &before, "configure", name);
        }
    }

    fn close(&mut self, cx: &mut PropCx, index: usize, name: &str) {
        let before = self.events();
        let owned = self.collect_target(cx, "close", index, name);
        let response = self.clients[index].send(&close_tun(name));
        if owned {
            prop_assert!(
                matches!(response, Response::Ok),
                "dono-fecha: {name} answered {response:?}"
            );
            self.holder.remove(name);
        } else {
            self.check_not_owned(&response, &before, "close", name);
        }
    }

    fn collect_target(&self, cx: &mut PropCx, action: &str, index: usize, name: &str) -> bool {
        let holder = self.holder.get(name).copied();
        let owned = holder == Some(self.clients[index].id);
        let target = match holder {
            _ if owned => "own",
            Some(_) => "of another client",
            None => "already gone",
        };
        cx.collect(format!("{action}: {target}"));
        owned
    }

    fn check_not_owned(&self, response: &Response, before: &[String], action: &str, name: &str) {
        prop_assert!(
            matches!(response, Response::Error(ErrorCode::NotOwned)),
            "so-o-dono: {action} of {name} by a client without it answered {response:?}"
        );
        prop_assert_eq!(
            self.events(),
            before,
            "so-o-dono: a refused {action} of {name} reached the backend"
        );
    }

    fn disconnect(&mut self, index: usize) {
        let mut client = self.clients.remove(index);
        let ended = client.hang_up();
        prop_assert!(ended.is_ok(), "queda-limpa: the session thread panicked");
        self.holder.retain(|_, holder| *holder != client.id);
    }

    fn check_no_orphan(&self) {
        let names = self.f.fake.names.lock().unwrap();
        let existing: BTreeSet<&str> = names.iter().map(TunName::as_str).collect();
        let held: BTreeSet<&str> = self.holder.keys().map(String::as_str).collect();
        prop_assert_eq!(
            existing,
            held,
            "sem-orfa: interfaces in the backend (left) against held by live clients (right)"
        );
    }

    fn finish(&mut self) {
        while !self.clients.is_empty() {
            self.disconnect(0);
            self.check_no_orphan();
        }
        let left = self.f.fake.names.lock().unwrap().clone();
        prop_assert!(left.is_empty(), "fim-limpo: interfaces left: {left:?}");
        let reserved = self.f.server.reserved.lock().unwrap().clone();
        prop_assert!(
            reserved.is_empty(),
            "fim-limpo: names still reserved: {reserved:?}"
        );
        let leases = self.f.leases();
        prop_assert!(
            leases.ready.is_empty() && leases.pending.is_empty() && leases.malformed.is_empty(),
            "fim-limpo: leases left: {leases:?}"
        );
    }
}

#[tear_pbt::test]
fn tear_netd_clients_in_any_order() {
    property(gens::vec(action_gen(), 0..=12), |cx, actions| {
        let mut world = World::new();
        // One client per user from the start, so few steps go to waste. The
        // empty server stays reachable through `Disconnect`.
        world.connect(cx, 1000);
        world.connect(cx, 1001);
        for action in &actions {
            world.apply(cx, action);
        }
        world.finish();
    })
    // Catches a close without the owner check: uid 1001 deleted uid 1000's TUN.
    .example(vec![
        Action::Open { client: 0 },
        Action::Close { client: 1, name: 0 },
    ])
    // Catches a lost quota slot: rare in the random phase (1 seed in 8 missed it).
    .example(vec![
        Action::Connect { uid: 1001 },
        Action::Disconnect { client: 1 },
        Action::Connect { uid: 1001 },
    ])
    // Catches a drop that frees every slot of the user: under half the seeds saw it.
    .example(vec![
        Action::Connect { uid: 1000 },
        Action::Disconnect { client: 0 },
        Action::Connect { uid: 1000 },
        Action::Connect { uid: 1000 },
    ])
    // Reaches a fifth name, which twelve random steps rarely do.
    .example(vec![
        Action::Connect { uid: 1000 },
        Action::Connect { uid: 1001 },
        Action::Open { client: 0 },
        Action::Open { client: 0 },
        Action::Open { client: 1 },
        Action::Open { client: 1 },
        Action::Open { client: 2 },
        Action::Close { client: 3, name: 4 },
    ])
    .check();
}
