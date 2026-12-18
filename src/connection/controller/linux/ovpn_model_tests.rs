//! Property-based (tear-pbt) coverage of the Linux `OvpnAttempt` event
//! machine: `process`/`phase` driven by a generated sequence of tunnel
//! events and `ready()`/`healthy()`/`phase()` calls. The sequence is applied
//! to a real `OvpnAttempt` wired to the shared `FakeNetwork`/`FakeTunnel`
//! from `ovpn_tests.rs`.
//!
//! Oracle rule (VPT-122 correction 1): every expected value comes only from
//! the generated sequence and from what `FakeNetwork`/`FakeTunnel` observed
//! (configs, withdrawals, hold releases) or from the call's own result —
//! never from a mutable `OvpnAttempt` field (`authenticated`,
//! `config_withdrawn`, `down`, `reconnect_started`, `phase`), and no
//! assertion sits inside a condition a broken production path could skip.
//!
//! Run: `cargo test --locked --lib tear_` (short `pr` profile, 100 cases).
//! Long round: `PBT_PROFILE=nightly cargo test --locked --lib tear_`.
use super::tests::{Observed, attempt, profile, pushed_network};
use super::*;
use crate::connection::ovpn::management::State;
use std::sync::{Arc, Mutex};
use tear_pbt::prelude::*;

/// One tunnel event the model can deliver, mapped 1:1 to a `Progress`.
#[derive(Clone, Debug)]
enum TunEv {
    Up,
    Down,
    Approval,
    Restart(u64),
    Refuse,
    Connected,
}

/// How the model drains the tunnel queue: `ready()` (connect path) or
/// `healthy()` (health path, `process(false)`).
#[derive(Clone, Debug)]
enum Drain {
    Ready,
    Healthy,
}

/// One model step: optionally deliver an event, drain, and optionally expire
/// the reconnect grace by rewinding `reconnect_started` (E4 — the production
/// clock is never changed).
#[derive(Clone, Debug)]
struct Act {
    ev: Option<TunEv>,
    drain: Drain,
    expire: bool,
}

/// The reconnect-grace state the sequence implies, tracked from the actions
/// alone: `Closed` (no window open), `Active` (a Restarting opened a fresh
/// grace) or `Expired` (the test rewound `reconnect_started`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grace {
    Closed,
    Active,
    Expired,
}

fn tag(ev: &TunEv) -> &'static str {
    match ev {
        TunEv::Up => "up",
        TunEv::Down => "down",
        TunEv::Approval => "approval",
        TunEv::Restart(_) => "restarting",
        TunEv::Refuse => "refused",
        TunEv::Connected => "connected",
    }
}

/// The withdrawal shape `withdraw_config` applies: routes and DNS all empty.
/// An applied UP (or a Connected re-apply) carries the pushed network and is
/// never this shape, so the two are told apart from `FakeNetwork` alone.
fn is_withdrawal(config: &Config) -> bool {
    config.routes.is_empty() && config.dns.servers.is_empty() && config.dns.domains.is_empty()
}

/// `(configs observed, withdrawals observed)` — the external oracle input.
fn snapshot(observed: &Arc<Mutex<Observed>>) -> (usize, usize) {
    let s = observed.lock().unwrap();
    let withdrawals = s.configs.iter().filter(|c| is_withdrawal(c)).count();
    (s.configs.len(), withdrawals)
}

fn act_gen() -> Gen<Act> {
    // Epochs are spaced so a released `epoch + 1` can never collide with a
    // delivered epoch: the identity invariant stays discriminating.
    let epoch = gens::constant_from([10u64, 20, 30]);
    let ev = gens::frequency([
        (3, gens::constant(TunEv::Up)),
        (2, gens::constant(TunEv::Down)),
        (1, gens::constant(TunEv::Approval)),
        (3, epoch.map(TunEv::Restart)),
        (2, gens::constant(TunEv::Refuse)),
        (2, gens::constant(TunEv::Connected)),
    ]);
    let drain = gens::frequency([
        (2, gens::constant(Drain::Ready)),
        (2, gens::constant(Drain::Healthy)),
    ]);
    gens::tuple((gens::option(ev), drain, gens::bool_with_prob(0.15)))
        .map(|(ev, drain, expire)| Act { ev, drain, expire })
}

#[tear_pbt::test]
fn tear_ovpn_attempt_progress() {
    property(gens::vec(act_gen(), 0..=8), |cx, acts| {
        // Each case builds a fresh attempt: no state leaks between cases.
        let (mut a, observed) = attempt(profile(), vec![], None);
        let mut delivered_epochs: Vec<u64> = Vec::new();
        let mut restarts_delivered = 0usize;
        // Model state, derived only from the sequence and the observations.
        let mut window_open = false;
        let mut window_withdrawals = 0usize;
        let mut down_pending = false;
        let mut grace = Grace::Closed;
        for act in &acts {
            if let Some(ev) = &act.ev {
                cx.collect(tag(ev));
            }
            if act.expire {
                cx.collect("expire");
            }
            let (configs_before, _) = snapshot(&observed);

            if act.expire {
                // E4: expire the grace the way `ovpn_tests.rs` does — rewind
                // `reconnect_started`, never touching the production clock.
                a.reconnect_started = Some(Instant::now() - RECONNECT_GRACE);
                grace = Grace::Expired;
            }
            if let Some(ev) = &act.ev {
                let progress = match ev {
                    TunEv::Up => Progress::Up(pushed_network()),
                    TunEv::Down => Progress::Down,
                    TunEv::Approval => Progress::AwaitingApproval,
                    TunEv::Restart(e) => {
                        restarts_delivered += 1;
                        delivered_epochs.push(*e);
                        Progress::Restarting {
                            state: State {
                                phase: Phase::Reconnecting,
                                reason: None,
                                tunnel_ipv4: None,
                                remote_ipv4: None,
                            },
                            epoch: *e,
                        }
                    }
                    TunEv::Refuse => Progress::Refused(SignError::Canceled),
                    TunEv::Connected => Progress::State(State {
                        phase: Phase::Connected,
                        reason: None,
                        tunnel_ipv4: None,
                        remote_ipv4: None,
                    }),
                };
                a.tunnel.as_mut().unwrap().events.push_back(progress);
            }
            let result = match act.drain {
                Drain::Ready => a.ready(),
                Drain::Healthy => a.healthy().map(|_| false),
            };
            let phase = a.phase();

            // What this step added, told apart by shape from the outside.
            let (configs_after, withdrawals_after) = snapshot(&observed);
            let added: Vec<Config> = {
                let s = observed.lock().unwrap();
                s.configs[configs_before..].to_vec()
            };
            let added_withdrawals = added.iter().filter(|c| is_withdrawal(c)).count();
            let added_applied = added.len() - added_withdrawals;

            // E3a/F1: a cancelled refusal always comes back as an error —
            // and its classification comes from the configs FakeNetwork saw:
            // the first config ever received is an applied UP, so an empty
            // list means the approval never arrived.
            if matches!(act.ev, Some(TunEv::Refuse)) {
                let want = if configs_after == 0 {
                    ErrorCode::ApprovalNotReceived
                } else {
                    ErrorCode::InvalidSecret
                };
                match &result {
                    Err(f) => {
                        prop_assert_eq!(
                            f.state,
                            ConnectionState::CredentialsRejected,
                            "recusa-estado: esperado CredentialsRejected, veio {:?}",
                            f.state
                        );
                        prop_assert_eq!(
                            f.error,
                            want,
                            "recusa-classificacao: {} configs observadas, erro esperado {:?}, veio {:?}",
                            configs_after,
                            want,
                            f.error
                        );
                    }
                    Ok(_) => prop_assert!(
                        false,
                        "recusa-devolve-erro: Refused(Canceled) drenado devolveu Ok"
                    ),
                }
            }

            // Identity: the hold is only ever released with an epoch a
            // Restarting actually delivered — never a local counter or +1.
            for (e, _) in observed.lock().unwrap().holds.iter() {
                prop_assert!(
                    delivered_epochs.contains(e),
                    "hold-epoch: release com epoch {} que nenhum Restarting entregou",
                    e
                );
            }

            // E3b/F1: a Restarting withdraws routes and DNS at most once per
            // window. A window opens on the first Restarting after an applied
            // config and closes when a config is applied again; the count
            // comes from the observed configs, never from the flag.
            if matches!(act.ev, Some(TunEv::Restart(_))) && configs_after > 0 {
                if !window_open {
                    window_open = true;
                    window_withdrawals = 0;
                }
                window_withdrawals += added_withdrawals;
                prop_assert!(
                    window_withdrawals <= 1,
                    "retirada-unica: janela de Restart com {} retiradas observadas",
                    window_withdrawals
                );
            }
            if added_applied > 0 {
                // An applied config (UP or Connected re-apply) closes the
                // window before the open-window check below.
                window_open = false;
            }
            if window_open {
                let last = observed.lock().unwrap().configs.last().cloned();
                prop_assert!(
                    last.as_ref().is_none_or(is_withdrawal),
                    "retirada-observada: janela aberta mas a ultima config observada nao e a retirada"
                );
            }
            prop_assert!(
                withdrawals_after <= restarts_delivered,
                "retirada-techo: {} retiradas para {} Restarting entregues",
                withdrawals_after,
                restarts_delivered
            );

            // E5/F2: the Down effect is checked from outside — a health-path
            // UP after a Down (no applied UP since) must reach FakeNetwork.
            if matches!(act.ev, Some(TunEv::Up))
                && matches!(act.drain, Drain::Healthy)
                && down_pending
            {
                prop_assert!(
                    configs_after > configs_before,
                    "reaplica-apos-down: UP com down pendente nao reconfigurou ({} -> {})",
                    configs_before,
                    configs_after
                );
            }
            if matches!(act.ev, Some(TunEv::Down)) {
                down_pending = true;
            }
            if added_applied > 0 {
                // An applied UP clears the pending Down, as production does.
                down_pending = false;
            }

            // E3d/F2 grace: inside a fresh window `phase()` must still report
            // the reconnect; only then does the post-expiry exclusion mean
            // anything. The grace state comes from the actions, not the field.
            if matches!(act.ev, Some(TunEv::Restart(_))) && grace == Grace::Closed {
                grace = Grace::Active;
            }
            if matches!(act.ev, Some(TunEv::Connected)) {
                grace = Grace::Closed;
            }
            match grace {
                Grace::Active => prop_assert!(
                    phase == Some(ConnectionState::Reconnecting)
                        || phase == Some(ConnectionState::AwaitingApproval),
                    "graca-ativa: phase {:?} numa janela de reconexao dentro da graca",
                    phase
                ),
                Grace::Expired => prop_assert!(
                    phase != Some(ConnectionState::Reconnecting)
                        && phase != Some(ConnectionState::AwaitingApproval),
                    "graca-expirada: phase {:?} depois de expirar a graca",
                    phase
                ),
                Grace::Closed => {}
            }
        }
    })
    // Pinned counterexample for the planted defect E5 (removing `|| self.down`
    // from the UP arm): a health-path UP after a Down must re-apply the network.
    // Also kills `Down => self.down = false` (the Down effect is asserted here).
    .example(vec![
        Act {
            ev: Some(TunEv::Down),
            drain: Drain::Ready,
            expire: false,
        },
        Act {
            ev: Some(TunEv::Up),
            drain: Drain::Healthy,
            expire: false,
        },
    ])
    // Review F1 probe: an UP the health path does not apply (nothing down,
    // nothing withdrawn) must not authenticate — the refusal after it is the
    // approval that never arrived. Also kills ignoring `Refused(Canceled)`
    // and swapping `approval_not_received()` for `rejected(Step::Tunnel)`.
    .example(vec![
        Act {
            ev: Some(TunEv::Up),
            drain: Drain::Healthy,
            expire: false,
        },
        Act {
            ev: Some(TunEv::Refuse),
            drain: Drain::Ready,
            expire: false,
        },
    ])
    // Review F1 probe: two Restarting in one window withdraw once. Also kills
    // zeroing `config_withdrawn` after the withdrawal, `phase() = None`, and
    // releasing the hold with `epoch.wrapping_add(1)`.
    .example(vec![
        Act {
            ev: Some(TunEv::Up),
            drain: Drain::Ready,
            expire: false,
        },
        Act {
            ev: Some(TunEv::Restart(10)),
            drain: Drain::Ready,
            expire: false,
        },
        Act {
            ev: Some(TunEv::Restart(10)),
            drain: Drain::Ready,
            expire: false,
        },
    ])
    .check();
}
