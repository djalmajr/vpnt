//! Property-based (tear-pbt) coverage of the Linux `OvpnAttempt` event
//! machine: `process`/`phase` driven by a generated sequence of tunnel
//! events and `ready()`/`healthy()`/`phase()` calls. The sequence is applied
//! to a real `OvpnAttempt` wired to the shared `FakeNetwork`/`FakeTunnel`
//! from `ovpn_tests.rs`; every assertion reads state the real code exposes
//! (its fields, the returned `Failure`, and what `FakeNetwork` observed).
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

/// Withdrawals `FakeNetwork` observed: configure calls whose routes and DNS
/// are all empty (the withdrawal shape `withdraw_config` applies).
fn withdrawals(observed: &Arc<Mutex<Observed>>) -> usize {
    observed
        .lock()
        .unwrap()
        .configs
        .iter()
        .filter(|c| c.routes.is_empty() && c.dns.servers.is_empty() && c.dns.domains.is_empty())
        .count()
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
        for act in &acts {
            if let Some(ev) = &act.ev {
                cx.collect(tag(ev));
            }
            if act.expire {
                cx.collect("expire");
            }
            // Snapshot the real state before the step.
            let down_before = a.down;
            let withdrawn_before = a.config_withdrawn;
            let with_before = withdrawals(&observed);
            let configs_before = observed.lock().unwrap().configs.len();

            if act.expire {
                // E4: expire the grace the way `ovpn_tests.rs` does — rewind
                // `reconnect_started`, never touching the production clock.
                a.reconnect_started = Some(Instant::now() - RECONNECT_GRACE);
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

            // E3a: a cancelled refusal before the first applied UP is the
            // approval that never arrived; after it, the credential refusal.
            if let Err(f) = result {
                prop_assert_eq!(
                    f.state,
                    ConnectionState::CredentialsRejected,
                    "recusa-estado: esperado CredentialsRejected, veio {:?}",
                    f.state
                );
                let want = if a.authenticated {
                    ErrorCode::InvalidSecret
                } else {
                    ErrorCode::ApprovalNotReceived
                };
                prop_assert_eq!(
                    f.error,
                    want,
                    "recusa-classificacao: authenticated={} mas o erro foi {:?}",
                    a.authenticated,
                    f.error
                );
            }

            // E3c/identity: the hold is only ever released with an epoch a
            // Restarting actually delivered — never a local counter or +1.
            for (e, _) in observed.lock().unwrap().holds.iter() {
                prop_assert!(
                    delivered_epochs.contains(e),
                    "hold-epoch: release com epoch {} que nenhum Restarting entregou",
                    e
                );
            }

            // E3b: a Restarting withdraws routes and DNS at most once per
            // window; an open window never withdraws again, and withdrawals
            // never exceed the Restarting events delivered.
            let with_after = withdrawals(&observed);
            let withdrawn_after = a.config_withdrawn;
            if withdrawn_before && withdrawn_after {
                prop_assert_eq!(
                    with_after, with_before,
                    "retirada-unica: a janela abriu uma retirada com config_withdrawn ja true"
                );
            }
            prop_assert!(
                with_after <= restarts_delivered,
                "retirada-techo: {} retiradas para {} Restarting entregues",
                with_after,
                restarts_delivered
            );
            if a.config_withdrawn {
                let last = observed.lock().unwrap().applied.clone();
                prop_assert!(
                    last.is_none_or(|c| c.routes.is_empty()
                        && c.dns.servers.is_empty()
                        && c.dns.domains.is_empty()),
                    "flag-retirada: config_withdrawn=true mas a ultima config aplicada nao e a retirada"
                );
            }

            // E5 catcher: an UP drained by the health path while the tunnel
            // is down must re-apply the network (the `|| self.down` arm).
            if matches!(act.ev, Some(TunEv::Up))
                && matches!(act.drain, Drain::Healthy)
                && down_before
            {
                let len = observed.lock().unwrap().configs.len();
                prop_assert!(
                    len > configs_before,
                    "reaplica-apos-down: UP com down=true nao reconfigurou ({} -> {})",
                    configs_before,
                    len
                );
                prop_assert!(!a.down, "reaplica-apos-down: down ficou true apos o UP aplicado");
            }

            // E3d: once the grace has expired, the old window no longer
            // reports Reconnecting/AwaitingApproval.
            if act.expire && !matches!(act.ev, Some(TunEv::Restart(_))) {
                prop_assert!(
                    phase != Some(ConnectionState::Reconnecting)
                        && phase != Some(ConnectionState::AwaitingApproval),
                    "graca-expirada: phase {:?} depois de expirar a graca",
                    phase
                );
            }
        }
    })
    // Pinned counterexample for the planted defect E5 (removing `|| self.down`
    // from the UP arm): a health-path UP after a Down must re-apply the network.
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
    .check();
}
