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
    Connect {
        uid: u32,
    },
    Open {
        client: usize,
    },
    Configure {
        client: usize,
        name: usize,
    },
    Close {
        client: usize,
        name: usize,
    },
    Disconnect {
        client: usize,
    },
    /// Arm the one-shot `fail_delete` of the `Fake`: the next delete the
    /// server attempts fails, then the failure is spent.
    ArmDeleteFailure,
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
        (2, gens::constant(Action::ArmDeleteFailure)),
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
    /// Names held by each live client, in the order they were opened, so a
    /// drop with an armed delete failure knows which name the one-shot
    /// failure takes first.
    held_order: Vec<(usize, String)>,
    /// Whether the next delete attempt will fail (`fail_delete` armed).
    delete_armed: bool,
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
            held_order: Vec::new(),
            delete_armed: false,
            f,
        }
    }

    fn events(&self) -> Vec<String> {
        self.f.fake.events.lock().unwrap().clone()
    }

    fn apply(&mut self, cx: &mut PropCx, action: &Action) {
        match *action {
            Action::ArmDeleteFailure => {
                cx.collect("delete failure: armed");
                self.f.fake.fail_delete.store(true, Ordering::SeqCst);
                self.delete_armed = true;
            }
            Action::Connect { uid } => self.connect(cx, uid),
            _ if self.clients.is_empty() => cx.collect("no client: skipped"),
            Action::Open { client } => self.open(cx, client % self.clients.len()),
            Action::Disconnect { client } => {
                cx.collect("disconnect");
                self.disconnect(cx, client % self.clients.len());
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
        // Pending names whose link still exists: an Open retries them
        // inline before creating, one delete event each.
        let mut pending_present: Vec<String> = self
            .f
            .server
            .pending
            .lock()
            .unwrap()
            .keys()
            .filter(|pending| self.f.fake.names.lock().unwrap().contains(*pending))
            .map(|pending| pending.as_str().to_owned())
            .collect();
        pending_present.sort_unstable();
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
        for pending_name in &pending_present {
            expected.push(format!("delete {pending_name}"));
        }
        expected.push(format!("create {name} {uid}"));
        prop_assert_eq!(
            self.events(),
            expected,
            "abre-abaixo-do-limite: backend events"
        );
        self.holder.insert(name.clone(), id);
        self.held_order.push((id, name));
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
        if owned && self.delete_armed {
            // The delete failed: the interface stays, the name stays
            // reserved and the owner keeps the interface, so a later close
            // without the failure succeeds. The failure is spent.
            cx.collect("close: delete fails");
            prop_assert!(
                matches!(response, Response::Error(ErrorCode::Backend)),
                "fechar-com-falha: {name} answered {response:?}"
            );
            let mut expected = before;
            expected.push(format!("delete {name}"));
            prop_assert_eq!(self.events(), expected, "fechar-com-falha: backend events");
            let parsed = TunName::parse(name).unwrap();
            prop_assert!(
                self.f.server.reserved.lock().unwrap().contains(&parsed),
                "fechar-com-falha: {name} was released"
            );
            prop_assert!(
                self.f.fake.names.lock().unwrap().contains(&parsed),
                "fechar-com-falha: {name} is gone"
            );
            self.delete_armed = false;
        } else if owned {
            prop_assert!(
                matches!(response, Response::Ok),
                "dono-fecha: {name} answered {response:?}"
            );
            self.holder.remove(name);
            self.held_order.retain(|entry| entry.1 != name);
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

    fn disconnect(&mut self, cx: &mut PropCx, index: usize) {
        let mut client = self.clients.remove(index);
        let held: Vec<String> = self
            .held_order
            .iter()
            .filter(|(id, _)| *id == client.id)
            .map(|(_, name)| name.clone())
            .collect();
        let armed_with_names = self.delete_armed && !held.is_empty();
        let ended = client.hang_up();
        prop_assert!(ended.is_ok(), "queda-limpa: the session thread panicked");
        self.held_order.retain(|(id, _)| *id != client.id);
        self.holder.retain(|_, holder| *holder != client.id);
        if armed_with_names {
            // The one-shot failure takes the first held name: its delete is
            // deferred to the cleanup queue and the name stays reserved
            // until the queue proves the link gone. The other held names
            // are deleted by the session drop itself.
            let first = TunName::parse(&held[0]).unwrap();
            if self.f.server.pending.lock().unwrap().contains_key(&first) {
                prop_assert!(
                    self.f.server.reserved.lock().unwrap().contains(&first),
                    "queda-com-falha: {} was released without cleanup",
                    held[0]
                );
                prop_assert!(
                    self.f.fake.names.lock().unwrap().contains(&first),
                    "queda-com-falha: {} is gone before cleanup",
                    held[0]
                );
                // Drain through a probe Open by a live client below its
                // limit: Open retries pending cleanups inline, before
                // creating, instead of waiting for the background delay.
                // With no such client, wait for the background queue.
                match self.clients.iter().position(|client| {
                    self.holder
                        .values()
                        .filter(|holder| **holder == client.id)
                        .count()
                        < 2
                }) {
                    Some(probe) => {
                        self.open(cx, probe);
                        if !self.f.server.pending.lock().unwrap().is_empty() {
                            wait_for_cleanup(|| self.f.server.pending.lock().unwrap().is_empty());
                        }
                    }
                    None => {
                        wait_for_cleanup(|| self.f.server.pending.lock().unwrap().is_empty());
                    }
                }
            }
            // The queue is empty: the probe Open may legitimately reuse
            // the cleaned name, so absence is checked by `check_no_orphan`
            // against the holder, not here.
            prop_assert!(
                self.f.server.pending.lock().unwrap().is_empty(),
                "queda-com-falha: cleanup of {} did not converge",
                held[0]
            );
            self.delete_armed = false;
        }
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

    fn finish(&mut self, cx: &mut PropCx) {
        while !self.clients.is_empty() {
            self.disconnect(cx, 0);
            self.check_no_orphan();
        }
        let left = self.f.fake.names.lock().unwrap().clone();
        prop_assert!(left.is_empty(), "fim-limpo: interfaces left: {left:?}");
        let reserved = self.f.server.reserved.lock().unwrap().clone();
        prop_assert!(
            reserved.is_empty(),
            "fim-limpo: names still reserved: {reserved:?}"
        );
        prop_assert!(
            self.f.server.pending.lock().unwrap().is_empty(),
            "fim-limpo: cleanup still pending"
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
        world.finish(cx);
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
    // A failed close keeps the interface and the owner; the next close
    // without the failure succeeds.
    .example(vec![
        Action::Open { client: 0 },
        Action::ArmDeleteFailure,
        Action::Close { client: 0, name: 0 },
        Action::Configure { client: 0, name: 0 },
        Action::Close { client: 0, name: 0 },
    ])
    // A drop with a failing delete defers the first name to the cleanup
    // queue, which then cleans it, and the name can be delivered again.
    .example(vec![
        Action::Open { client: 0 },
        Action::ArmDeleteFailure,
        Action::Disconnect { client: 0 },
        Action::Open { client: 1 },
    ])
    .check();
}

/// One short sequence per client, run on its own thread. Configure and
/// Close name `vpnt<n>`: whether the name is this client's own is known
/// from this client's own `Opened` answers, so the expectation does not
/// depend on the order the other clients run in.
#[derive(Clone, Debug)]
enum ConcurrentAction {
    Open,
    Configure { name: usize },
    Close { name: usize },
}

fn concurrent_action_gen() -> Gen<ConcurrentAction> {
    let name = || gens::usize_range(0..=7);
    gens::frequency([
        (6, gens::constant(ConcurrentAction::Open)),
        (3, name().map(|name| ConcurrentAction::Configure { name })),
        (5, name().map(|name| ConcurrentAction::Close { name })),
    ])
}

#[derive(Clone, Debug)]
struct ClientPlan {
    uid: u32,
    actions: Vec<ConcurrentAction>,
}

fn client_plan_gen() -> Gen<ClientPlan> {
    gens::tuple((
        gens::constant_from([1000, 1001]),
        gens::vec(concurrent_action_gen(), 0..=6),
    ))
    .map(|(uid, actions)| ClientPlan { uid, actions })
}

fn concurrent_check(condition: bool, message: impl Into<String>) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

/// Exchange a phase (c) request, recording the interval between the
/// send and the answer. The interval is the overlap evidence: two
/// requests of different clients overlap when their intervals cross.
/// No rendezvous forces a crossing and there is no deadline to wait
/// out; a failure is an error, never a label.
fn timed_exchange(
    wire: &mut Wire,
    request: &str,
    intervals: &std::sync::Mutex<Vec<(usize, Instant, Instant)>>,
    client: usize,
) -> Result<Response, String> {
    let start = Instant::now();
    wire.get_mut()
        .write_all(request.as_bytes())
        .map_err(|error| format!("request {request:?} write failed: {error}"))?;
    let line =
        read_line(wire).map_err(|error| format!("request {request:?} read failed: {error}"))?;
    let end = Instant::now();
    intervals.lock().unwrap().push((client, start, end));
    decode_response(&line).map_err(|error| format!("request {request:?} bad answer: {error:?}"))
}

fn run_concurrent_actions(
    wire: &mut Wire,
    plan: &ClientPlan,
    live: &std::sync::Mutex<std::collections::HashSet<String>>,
    intervals: &std::sync::Mutex<Vec<(usize, Instant, Instant)>>,
    client: usize,
) -> Result<Vec<String>, String> {
    let mut labels = Vec::new();
    let mut held: std::collections::HashSet<String> = std::collections::HashSet::new();
    let result = (|| -> Result<Vec<String>, String> {
        for action in &plan.actions {
            match *action {
                ConcurrentAction::Open => {
                    if held.len() >= 2 {
                        labels.push("open: above limit".to_owned());
                        let response = timed_exchange(wire, OPEN, intervals, client)?;
                        concurrent_check(
                            matches!(response, Response::Error(ErrorCode::Limit)),
                            format!(
                                "limite-por-sessao: open with {} interfaces answered {response:?}",
                                held.len()
                            ),
                        )?;
                    } else {
                        labels.push("open: below limit".to_owned());
                        let response = timed_exchange(wire, OPEN, intervals, client)?;
                        let Response::Opened(name) = response else {
                            return Err(format!(
                                "abre-abaixo-do-limite: open with {} interfaces answered {response:?}",
                                held.len()
                            ));
                        };
                        let name = name.to_string();
                        // A name still registered live belongs to a client
                        // that has not started its close: the server must not
                        // deliver it again.
                        concurrent_check(
                            live.lock().unwrap().insert(name.clone()),
                            format!("nome-unico: {name} delivered while live"),
                        )?;
                        held.insert(name);
                    }
                }
                ConcurrentAction::Configure { name } => {
                    let target = format!("vpnt{name}");
                    let own = held.contains(&target);
                    labels.push(format!(
                        "configure: {}",
                        if own { "own" } else { "of another or none" }
                    ));
                    let response = timed_exchange(wire, &configure(&target), intervals, client)?;
                    if own {
                        concurrent_check(
                            matches!(response, Response::Ok),
                            format!("dono-configura: {target} answered {response:?}"),
                        )?;
                    } else {
                        concurrent_check(
                            matches!(response, Response::Error(ErrorCode::NotOwned)),
                            format!("so-o-dono: configure of {target} answered {response:?}"),
                        )?;
                    }
                }
                ConcurrentAction::Close { name } => {
                    let target = format!("vpnt{name}");
                    if held.contains(&target) {
                        labels.push("close: own".to_owned());
                        // Unregister before the request: the server only
                        // re-delivers a name after the delete, so a later
                        // delivery is not a duplicate, and a delivery while
                        // this close is still in flight is.
                        live.lock().unwrap().remove(&target);
                        let response =
                            timed_exchange(wire, &close_tun(&target), intervals, client)?;
                        concurrent_check(
                            matches!(response, Response::Ok),
                            format!("dono-fecha: {target} answered {response:?}"),
                        )?;
                        held.remove(&target);
                    } else {
                        labels.push("close: of another or none".to_owned());
                        let response =
                            timed_exchange(wire, &close_tun(&target), intervals, client)?;
                        concurrent_check(
                            matches!(response, Response::Error(ErrorCode::NotOwned)),
                            format!("so-o-dono: close of {target} answered {response:?}"),
                        )?;
                    }
                }
            }
        }
        Ok(labels)
    })();
    // Unregister what is still held before the caller drops the wire:
    // the server deletes on drop, and a later delivery of the same name
    // is then a reuse, not a duplicate.
    for name in &held {
        live.lock().unwrap().remove(name);
    }
    result
}

/// One client of the simultaneous property, paired in series on the
/// main thread: the client wire and the server end it was accepted
/// from, for exactly this plan's uid. `dispatch` runs later, on its
/// own thread, so the pairing never crosses between clients.
struct ConcurrentPair {
    uid: u32,
    actions: Vec<ConcurrentAction>,
    wire: Option<Wire>,
    server_stream: Option<UnixStream>,
    session: Option<thread::JoinHandle<()>>,
}

/// Phase (c) worker: released with the other accepted clients, runs
/// the sequence, then hangs up.
fn run_concurrent_worker(
    wire: Wire,
    plan: ClientPlan,
    barrier: Arc<std::sync::Barrier>,
    live: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    intervals: Arc<std::sync::Mutex<Vec<(usize, Instant, Instant)>>>,
    client: usize,
) -> Result<Vec<String>, String> {
    barrier.wait();
    let mut wire = wire;
    let result = run_concurrent_actions(&mut wire, &plan, &live, &intervals, client);
    drop(wire);
    result
}

#[tear_pbt::test]
fn tear_netd_clients_at_the_same_time() {
    property(gens::vec(client_plan_gen(), 2..=4), |cx, plans| {
        let attempts = [1000, 1001]
            .into_iter()
            .map(|uid| (uid, plans.iter().filter(|plan| plan.uid == uid).count()))
            .collect::<HashMap<u32, usize>>();
        let mut fixture = Fixture::with_timeouts(AMPLE, AMPLE, AMPLE);
        let server = Arc::get_mut(&mut fixture.server).expect("no session yet");
        server.lock_timeout = AMPLE;
        server.open_lock_timeout = AMPLE;
        let fixture = Arc::new(fixture);

        // Pairs in series: connect and accept one by one, keeping the
        // client wire, the server end and the uid together. No client
        // has left yet, so the admission quota below is exact.
        let mut pairs: Vec<ConcurrentPair> = Vec::new();
        for plan in &plans {
            let client = UnixStream::connect(&fixture.path).unwrap();
            client.set_read_timeout(Some(AMPLE)).unwrap();
            let (server_stream, _) = fixture.listener.accept().unwrap();
            pairs.push(ConcurrentPair {
                uid: plan.uid,
                actions: plan.actions.clone(),
                wire: Some(BufReader::new(client)),
                server_stream: Some(server_stream),
                session: None,
            });
        }

        // Phase (a): every `dispatch` runs together behind a barrier.
        // Admission is decided here, and only here.
        let barrier = Arc::new(std::sync::Barrier::new(pairs.len()));
        let mut dispatch_threads = Vec::new();
        for pair in pairs.iter_mut() {
            let server_stream = pair.server_stream.take().expect("server end");
            let uid = pair.uid;
            let barrier = Arc::clone(&barrier);
            let server = Arc::clone(&fixture.server);
            dispatch_threads.push(thread::spawn(move || {
                barrier.wait();
                server.dispatch(server_stream, move |_| Ok(uid))
            }));
        }
        for (pair, thread) in pairs.iter_mut().zip(dispatch_threads) {
            pair.session = thread.join().expect("dispatch thread panicked");
        }
        for (uid, attempts) in &attempts {
            let admitted = pairs
                .iter()
                .filter(|pair| pair.uid == *uid && pair.session.is_some())
                .count();
            prop_assert_eq!(
                admitted,
                (*attempts).min(2),
                "cota-por-usuario: uid {uid} admitted a different number of connections"
            );
        }

        // Phase (b): every wire is still open. Accepted clients answer
        // the hello; refused admissions read the end of the stream.
        for pair in pairs.iter_mut() {
            let mut wire = pair.wire.take().expect("client wire");
            if pair.session.is_some() {
                wire.get_mut().write_all(HELLO.as_bytes()).unwrap();
                let line = read_line(&mut wire).unwrap();
                let response = decode_response(&line).unwrap();
                prop_assert!(
                    matches!(response, Response::Version(1)),
                    "hello answered {response:?}"
                );
            } else {
                let line = read_line(&mut wire).unwrap();
                prop_assert!(
                    line.is_empty(),
                    "cota-por-usuario: a refused connection got a line"
                );
            }
            pair.wire = Some(wire);
        }

        // Phase (c): only the accepted clients, released together.
        let live = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let intervals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let accepted: Vec<usize> = pairs
            .iter()
            .enumerate()
            .filter(|(_, pair)| pair.session.is_some())
            .map(|(index, _)| index)
            .collect();
        let barrier = Arc::new(std::sync::Barrier::new(accepted.len()));
        let mut workers = Vec::new();
        for &index in &accepted {
            let wire = pairs[index].wire.take().expect("accepted wire");
            let plan = ClientPlan {
                uid: pairs[index].uid,
                actions: std::mem::take(&mut pairs[index].actions),
            };
            let barrier = Arc::clone(&barrier);
            let live = Arc::clone(&live);
            let intervals = Arc::clone(&intervals);
            workers.push(thread::spawn(move || {
                run_concurrent_worker(wire, plan, barrier, live, intervals, index)
            }));
        }
        for (worker, index) in workers.into_iter().zip(accepted) {
            let Ok(result) = worker.join() else {
                prop_assert!(false, "concurrent client {index} panicked");
                continue;
            };
            match result {
                Ok(labels) => {
                    for label in labels {
                        cx.collect(label);
                    }
                }
                Err(error) => prop_assert!(false, "concurrent client {index}: {error}"),
            }
        }
        for pair in pairs.iter_mut() {
            if let Some(session) = pair.session.take() {
                prop_assert!(
                    session.join().is_ok(),
                    "queda-limpa: the session thread panicked"
                );
            }
        }
        // Overlap is measured, not forced: the label is collected only
        // when the recorded intervals of two different clients cross.
        // The `.cover("overlap", 0.0)` below requires at least one case
        // in the whole run to have crossed.
        let intervals = intervals.lock().unwrap();
        let crossed = intervals
            .iter()
            .enumerate()
            .any(|(i, (first, start, end))| {
                intervals
                    .iter()
                    .skip(i + 1)
                    .any(|(other, other_start, other_end)| {
                        *other != *first && start < other_end && other_start < end
                    })
            });
        if crossed {
            cx.collect("overlap");
        }
        drop(intervals);
        prop_assert!(
            fixture.fake.names.lock().unwrap().is_empty(),
            "fim-limpo: interfaces left"
        );
        prop_assert!(
            fixture.server.reserved.lock().unwrap().is_empty(),
            "fim-limpo: names still reserved"
        );
        prop_assert!(
            fixture.server.pending.lock().unwrap().is_empty(),
            "fim-limpo: cleanup still pending"
        );
        let leases = fixture.leases();
        prop_assert!(
            leases.ready.is_empty() && leases.pending.is_empty() && leases.malformed.is_empty(),
            "fim-limpo: leases left: {leases:?}"
        );
    })
    // Four attempts for one user: exactly two are admitted, together.
    .example(vec![
        ClientPlan {
            uid: 1000,
            actions: vec![ConcurrentAction::Open],
        },
        ClientPlan {
            uid: 1000,
            actions: vec![ConcurrentAction::Open],
        },
        ClientPlan {
            uid: 1000,
            actions: vec![ConcurrentAction::Open],
        },
        ClientPlan {
            uid: 1000,
            actions: vec![ConcurrentAction::Open],
        },
    ])
    // Two users opening together: names must not collide.
    .example(vec![
        ClientPlan {
            uid: 1000,
            actions: vec![ConcurrentAction::Open, ConcurrentAction::Open],
        },
        ClientPlan {
            uid: 1001,
            actions: vec![ConcurrentAction::Open, ConcurrentAction::Open],
        },
        ClientPlan {
            uid: 1000,
            actions: vec![ConcurrentAction::Open],
        },
        ClientPlan {
            uid: 1001,
            actions: vec![ConcurrentAction::Open],
        },
    ])
    // One client opens, configures and closes while the other aims at
    // the same name: whoever holds it is the only one allowed.
    .example(vec![
        ClientPlan {
            uid: 1000,
            actions: vec![
                ConcurrentAction::Open,
                ConcurrentAction::Configure { name: 0 },
                ConcurrentAction::Close { name: 0 },
            ],
        },
        ClientPlan {
            uid: 1001,
            actions: vec![
                ConcurrentAction::Close { name: 0 },
                ConcurrentAction::Configure { name: 0 },
            ],
        },
    ])
    .cover("overlap", 0.0)
    .check();
}
