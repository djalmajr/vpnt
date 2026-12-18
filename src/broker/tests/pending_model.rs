//! VPT-121 — DST do ciclo de vida da operação pendente do broker (tear-pbt).
//!
//! Gera uma sequência curta de ações (submit otimista, respostas do helper e
//! notas `Changed`) e as aplica ao `Broker` real, no próprio processo, sem
//! `Peer`, sem socket e sem threads. As invariantes são conferidas sobre o
//! estado que o broker expõe depois de cada ação.
//!
//! Costura: `Client::fixture_channels` (já existente sob `cfg(test)`) dá um
//! `Client` in-process; o `send` de `submit_with_send` é falso e registra o
//! que foi "enviado". O broker nasce de `Broker::new` com o snapshot inicial
//! do helper, o mesmo idiom de `tests/recovery.rs`.

use super::*;
use crate::model::Profile;
use crate::secrets::SecretError;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, SyncSender};
use tear_pbt::prelude::*;

const PROFILES: [&str; 2] = ["alpha", "bravo"];
/// Id que nenhum submit desta sequência alcança: `next` cresce um por submit
/// e as sequências têm no máximo 10 ações.
const UNKNOWN_REQUEST: &str = "operation-1000000";

#[derive(Clone, Debug)]
enum Action {
    /// Connect manual, submetido só fora do estado ativo — o mesmo guarda do
    /// `Command::Connect` em `commands.rs`.
    Connect {
        profile: usize,
    },
    Disconnect {
        profile: usize,
    },
    /// `Accepted` para o pedido que o perfil tem pendente agora.
    Accept {
        profile: usize,
    },
    /// `Failed` para o pedido pendente agora; `busy` escolhe o erro.
    Fail {
        profile: usize,
        busy: bool,
    },
    /// `Accepted`/`Failed` com um id nunca submetido: deve ser ignorado.
    Unknown {
        accept: bool,
    },
    /// Nota `Changed` com deslocamento de geração: 0 é a geração atual,
    /// negativos são velhas (ignoradas), positivos são novas (rejeitadas).
    Changed {
        profile: usize,
        offset: i32,
        state: State,
        failures: u32,
        cleaning: bool,
        note: Option<protocol::FailureNote>,
    },
}

/// O que o broker registrou no pendente antes da resposta chegar.
struct PendingView {
    id: String,
    previous: (u64, State, Option<FailureView>),
    accepted: bool,
}

fn profile_gen() -> Gen<usize> {
    gens::usize_range(0..=1)
}

fn note_gen() -> Gen<Option<protocol::FailureNote>> {
    gens::one_of([
        gens::constant(None),
        gens::constant(Some(protocol::FailureNote {
            code: protocol::ErrorCode::ApprovalNotReceived,
            step: protocol::Step::Tunnel,
            conflict: None,
        })),
        gens::constant(Some(protocol::FailureNote {
            code: protocol::ErrorCode::BackendFailure,
            step: protocol::Step::Spawn,
            conflict: None,
        })),
    ])
}

fn action_gen() -> Gen<Action> {
    let changed_state = gens::one_of([
        gens::constant(State::Connected),
        gens::constant(State::Dropped),
        gens::constant(State::Off),
        gens::constant(State::Connecting),
        gens::constant(State::Unresponsive),
    ]);
    gens::frequency([
        (4, profile_gen().map(|profile| Action::Connect { profile })),
        (
            3,
            profile_gen().map(|profile| Action::Disconnect { profile }),
        ),
        (3, profile_gen().map(|profile| Action::Accept { profile })),
        (
            5,
            gens::tuple((
                profile_gen(),
                gens::one_of([gens::constant(false), gens::constant(true)]),
            ))
            .map(|(profile, busy)| Action::Fail { profile, busy }),
        ),
        (1, gens::bool().map(|accept| Action::Unknown { accept })),
        (
            6,
            gens::tuple((
                profile_gen(),
                gens::one_of([
                    gens::constant(0),
                    gens::constant(-1),
                    gens::constant(-2),
                    gens::constant(1),
                ]),
                changed_state,
                gens::u32_range(0..=2),
                gens::bool(),
                note_gen(),
            ))
            .map(|(profile, offset, state, failures, cleaning, note)| {
                Action::Changed {
                    profile,
                    offset,
                    state,
                    failures,
                    cleaning,
                    note,
                }
            }),
        ),
    ])
}

#[derive(Default)]
struct PendingSecrets;

impl SecretStore for PendingSecrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        Ok(true)
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        Ok(Credentials {
            password: "fixture-secret".into(),
            psk: "fixture-psk".into(),
        })
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        Ok(())
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        Ok(())
    }
}

fn fixture_profile(id: &str) -> Profile {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "name": format!("Fixture {id}"),
        "kind": "ssl",
        "gateway": "vpn.example.test",
        "username": "fixture",
        "networks": [],
        "port": 443,
        "certificate": "",
        "probeHost": "192.0.2.1",
        "probePort": 8443,
        "probeMethod": "tcp",
    }))
    .unwrap()
}

struct PendingFixture {
    broker: Broker<PendingSecrets>,
    /// O que o `send` falso recebeu, na ordem: cada submit otimista.
    sent: Rc<RefCell<Vec<(String, protocol::Command)>>>,
    // As outras pontas do canal fixture vivem aqui: se caíssem, o
    // `Client::send` do bootstrap falharia.
    _requests: Receiver<protocol::Request>,
    _messages: SyncSender<Message>,
}

impl PendingFixture {
    fn new() -> Self {
        let (requests, rx) = mpsc::sync_channel(32);
        let (messages, out) = mpsc::sync_channel(64);
        let mut fixture = Self {
            broker: Broker::new(
                Some(Client::fixture_channels(requests, out)),
                PendingSecrets,
            ),
            sent: Rc::new(RefCell::new(Vec::new())),
            _requests: rx,
            _messages: messages,
        };
        fixture.bootstrap();
        fixture
    }

    /// O snapshot inicial do helper, antes de `ready`: é ele que monta as
    /// conexões e liga o broker, como no primeiro frame real. As notas de
    /// falha exigem a capability negociada, que um ack daria.
    fn bootstrap(&mut self) {
        let snapshot = Message::Snapshot {
            id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
            protocol_version: protocol::VERSION,
            version: env!("CARGO_PKG_VERSION").into(),
            build: None,
            profiles: PROFILES.into_iter().map(fixture_profile).collect(),
            connections: PROFILES
                .into_iter()
                .map(|id| protocol::TunnelStatus {
                    id: id.into(),
                    generation: 0,
                    state: State::Off,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                })
                .collect(),
        };
        assert_eq!(
            self.broker.receive(snapshot),
            Ok(()),
            "snapshot inicial do helper"
        );
        assert!(self.broker.ready, "broker pronto após o snapshot inicial");
        self.broker.failure_capable = true;
    }

    /// Submete pelo caminho de produção (`submit_with_send`) com um `send`
    /// falso que só registra; a geração avança como em `commands.rs`.
    fn submit(
        &mut self,
        id: &str,
        command: protocol::Command,
        optimistic: State,
    ) -> Result<(), &'static str> {
        let generation = self.broker.connections[id].generation + 1;
        let sent = Rc::clone(&self.sent);
        self.broker.submit_with_send(
            id,
            generation,
            command,
            Some(optimistic),
            move |_: &Client, request| {
                sent.borrow_mut()
                    .push((request.id.clone(), request.command));
                Ok(())
            },
        )
    }
}

/// O que os dois perfis expõem, para comparar antes e depois de uma resposta.
fn observe(fx: &PendingFixture) -> Vec<(&'static str, State, Option<FailureView>, u64)> {
    PROFILES
        .iter()
        .map(|id| {
            let c = &fx.broker.connections[*id];
            (*id, c.view.state, c.view.failure.clone(), c.generation)
        })
        .collect()
}

fn submitted_profile(command: &protocol::Command) -> Option<&str> {
    match command {
        protocol::Command::Connect { id, .. } | protocol::Command::Disconnect { id, .. } => {
            Some(id)
        }
        _ => None,
    }
}

/// Um único pendente por perfil: se há pendente, é o último pedido
/// submetido para ele — o broker nunca guarda dois.
fn check_single_pending(fx: &PendingFixture) {
    for id in PROFILES {
        let c = &fx.broker.connections[id];
        let sent = fx.sent.borrow();
        let last = sent
            .iter()
            .rev()
            .find(|(_, command)| submitted_profile(command) == Some(id));
        match (c.pending.as_ref(), last) {
            (None, _) => {}
            (Some(pending), Some((sent_id, _))) => {
                prop_assert_eq!(&pending.id, sent_id, "um-unico-pendente-por-perfil: {id}")
            }
            (Some(_), None) => {
                prop_assert!(
                    false,
                    "um-unico-pendente-por-perfil: pendente sem submit em {id}"
                )
            }
        }
    }
}

fn apply_action(fx: &mut PendingFixture, cx: &mut PropCx, action: &Action) {
    match action {
        Action::Connect { profile } => {
            let id = PROFILES[*profile];
            let (old_gen, old_state, old_failure) = {
                let c = &fx.broker.connections[id];
                (c.generation, c.view.state, c.view.failure.clone())
            };
            if old_state == State::Disconnecting || old_state.active() {
                // O mesmo guarda do braço `Command::Connect`: enquanto há um
                // connect em andamento (estado ativo), não se submete outro.
                cx.collect("connect-recusado-estado");
                return;
            }
            let generation = match old_gen.checked_add(1) {
                Some(generation) => generation,
                None => {
                    cx.collect("geracao-esgotada");
                    return;
                }
            };
            let command = protocol::Command::Connect {
                id: id.into(),
                generation,
                interval: fx.broker.preferences.interval,
                credentials: Credentials {
                    password: "fixture-secret".into(),
                    psk: "fixture-psk".into(),
                },
            };
            let res = fx.submit(id, command, State::Connecting);
            prop_assert_eq!(res, Ok(()), "connect-submit-aceito");
            cx.collect("connect-submit");
            let c = &fx.broker.connections[id];
            prop_assert!(c.pending.is_some(), "connect-submit-escreveu-pendente");
            let pending = c.pending.as_ref().unwrap();
            prop_assert_eq!(
                c.view.state,
                State::Connecting,
                "connect-otimista-renderizado"
            );
            prop_assert_eq!(c.generation, generation, "connect-geracao-avancou");
            prop_assert!(!pending.accepted, "connect-pendente-nao-aceito");
            prop_assert_eq!(
                (pending.previous.0, pending.previous.1, &pending.previous.2),
                (old_gen, old_state, &old_failure),
                "connect-registra-previous"
            );
            let last_id = fx
                .sent
                .borrow()
                .last()
                .expect("send falso registrou")
                .0
                .clone();
            prop_assert_eq!(&last_id, &pending.id, "connect-pendente-e-o-ultimo-enviado");
        }
        Action::Disconnect { profile } => {
            let id = PROFILES[*profile];
            let (old_gen, old_state, old_failure) = {
                let c = &fx.broker.connections[id];
                (c.generation, c.view.state, c.view.failure.clone())
            };
            let command = protocol::Command::Disconnect {
                id: id.into(),
                generation: old_gen + 1,
            };
            let res = fx.submit(id, command, State::Disconnecting);
            prop_assert_eq!(res, Ok(()), "disconnect-submit-aceito");
            cx.collect("disconnect-submit");
            let c = &fx.broker.connections[id];
            prop_assert!(c.pending.is_some(), "disconnect-submit-escreveu-pendente");
            let pending = c.pending.as_ref().unwrap();
            prop_assert_eq!(
                c.view.state,
                State::Disconnecting,
                "disconnect-otimista-renderizado"
            );
            prop_assert_eq!(c.generation, old_gen + 1, "disconnect-geracao-avancou");
            prop_assert!(!pending.accepted, "disconnect-pendente-nao-aceito");
            prop_assert_eq!(
                (pending.previous.0, pending.previous.1, &pending.previous.2),
                (old_gen, old_state, &old_failure),
                "disconnect-registra-previous"
            );
        }
        Action::Accept { profile } => {
            let id = PROFILES[*profile];
            let captured = fx.broker.connections[id]
                .pending
                .as_ref()
                .map(|p| PendingView {
                    id: p.id.clone(),
                    previous: (p.previous.0, p.previous.1, p.previous.2.clone()),
                    accepted: p.accepted,
                });
            let Some(captured) = captured else {
                cx.collect("accept-sem-pendente");
                return;
            };
            let (before_gen, state) = {
                let c = &fx.broker.connections[id];
                (c.generation, c.view.state)
            };
            let res = fx.broker.receive(Message::Accepted { id: captured.id });
            prop_assert_eq!(res, Ok(()), "accept-receive-ok");
            cx.collect("accept");
            let c = &fx.broker.connections[id];
            prop_assert!(
                c.pending.as_ref().is_some_and(|p| p.accepted),
                "accepted-marca-o-pendente"
            );
            prop_assert_eq!(c.generation, before_gen, "accepted-nao-avanca-geracao");
            prop_assert_eq!(c.view.state, state, "accepted-nao-muda-estado");
        }
        Action::Fail { profile, busy } => {
            let id = PROFILES[*profile];
            let captured = fx.broker.connections[id]
                .pending
                .as_ref()
                .map(|p| PendingView {
                    id: p.id.clone(),
                    previous: (p.previous.0, p.previous.1, p.previous.2.clone()),
                    accepted: p.accepted,
                });
            let Some(captured) = captured else {
                cx.collect("fail-sem-pendente");
                return;
            };
            let (cur_gen, cur_state) = {
                let c = &fx.broker.connections[id];
                (c.generation, c.view.state)
            };
            let error = if *busy {
                protocol::ErrorCode::ProfileBusy
            } else {
                protocol::ErrorCode::BackendFailure
            };
            let res = fx.broker.receive(Message::Failed {
                id: captured.id,
                error,
            });
            prop_assert_eq!(res, Ok(()), "fail-receive-ok");
            cx.collect(if *busy { "fail-busy" } else { "fail-comum" });
            let c = &fx.broker.connections[id];
            prop_assert!(c.pending.is_none(), "failed-consome-o-pendente");
            if captured.accepted {
                // Falha tardia não reverte o connect já aceito: o estado
                // otimista e a geração ficam onde estão.
                prop_assert_eq!(
                    c.view.state,
                    cur_state,
                    "failed-depois-de-accepted-nao-reverte-estado"
                );
                prop_assert_eq!(
                    c.generation,
                    cur_gen,
                    "failed-depois-de-accepted-nao-reverte-geracao"
                );
            } else {
                prop_assert_eq!(
                    c.view.state,
                    captured.previous.1,
                    "failed-antes-de-accepted-restaura-estado"
                );
                prop_assert_eq!(
                    c.view.failure,
                    captured.previous.2,
                    "failed-antes-de-accepted-restaura-falha"
                );
                prop_assert_eq!(
                    c.generation,
                    captured.previous.0,
                    "failed-antes-de-accepted-restaura-geracao"
                );
            }
        }
        Action::Unknown { accept } => {
            let before = observe(fx);
            let res = fx.broker.receive(if *accept {
                Message::Accepted {
                    id: UNKNOWN_REQUEST.into(),
                }
            } else {
                Message::Failed {
                    id: UNKNOWN_REQUEST.into(),
                    error: protocol::ErrorCode::BackendFailure,
                }
            });
            prop_assert_eq!(res, Ok(()), "resposta-desconhecida-ok");
            cx.collect("resposta-desconhecida");
            prop_assert_eq!(observe(fx), before, "resposta-desconhecida-ignorada");
        }
        Action::Changed {
            profile,
            offset,
            state,
            failures,
            cleaning,
            note,
        } => {
            let id = PROFILES[*profile];
            let cur = fx.broker.connections[id].generation;
            let Some(target) = (cur as i64)
                .checked_add(i64::from(*offset))
                .and_then(|g| u64::try_from(g).ok())
            else {
                cx.collect("changed-geracao-invalida");
                return;
            };
            let before = {
                let c = &fx.broker.connections[id];
                (
                    c.generation,
                    c.view.state,
                    c.view.failure.clone(),
                    c.view.cleaning,
                    c.failures,
                )
            };
            let res = fx.broker.receive(Message::Changed {
                profile_id: id.into(),
                generation: target,
                state: *state,
                failures: *failures,
                cleaning: *cleaning,
                failure: note.clone(),
            });
            cx.collect(if target < cur {
                "changed-velha"
            } else if target == cur {
                "changed-atual"
            } else {
                "changed-futura"
            });
            let c = &fx.broker.connections[id];
            if target < cur {
                prop_assert_eq!(res, Ok(()), "changed-velha-ok");
                prop_assert_eq!(
                    (
                        c.generation,
                        c.view.state,
                        c.view.failure.clone(),
                        c.view.cleaning,
                        c.failures
                    ),
                    before,
                    "changed-geracao-velha-ignorada"
                );
            } else if target == cur {
                prop_assert_eq!(res, Ok(()), "changed-atual-ok");
                prop_assert_eq!(c.view.state, *state, "changed-geracao-atual-aplica-estado");
                prop_assert_eq!(
                    c.view.failure,
                    note.clone().map(FailureView::from),
                    "changed-geracao-atual-aplica-falha"
                );
                prop_assert_eq!(
                    c.view.cleaning,
                    *cleaning,
                    "changed-geracao-atual-aplica-cleaning"
                );
                prop_assert_eq!(
                    c.failures,
                    *failures,
                    "changed-geracao-atual-aplica-failures"
                );
                prop_assert_eq!(c.generation, cur, "changed-atual-nao-avanca-geracao");
            } else {
                prop_assert_eq!(res, Err(()), "changed-futura-rejeitada");
                prop_assert_eq!(
                    (
                        c.generation,
                        c.view.state,
                        c.view.failure.clone(),
                        c.view.cleaning,
                        c.failures
                    ),
                    before,
                    "changed-futura-nao-muda-nada"
                );
            }
        }
    }
}

#[tear_pbt::test]
fn tear_pending_operation_lifecycle() {
    property(gens::vec(action_gen(), 0..=10), |cx, actions| {
        let mut fx = PendingFixture::new();
        for action in &actions {
            apply_action(&mut fx, cx, action);
            check_single_pending(&fx);
        }
    })
    // Pega o defeito E3: `Failed` depois de `Accepted` não pode reverter o
    // connect aceito (aqui o estado voltaria a Off).
    .example(vec![
        Action::Connect { profile: 0 },
        Action::Accept { profile: 0 },
        Action::Fail {
            profile: 0,
            busy: false,
        },
    ])
    .check();
}
