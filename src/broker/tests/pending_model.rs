//! VPT-121 — DST do ciclo de vida da operação pendente do broker (tear-pbt).
//!
//! Gera uma sequência curta de ações (submit pelo **dispatch real** do
//! broker, respostas do helper e notas `Changed`) e as aplica ao `Broker`
//! real, no próprio processo, sem `Peer`, sem socket e sem threads. As
//! invariantes são conferidas sobre o estado que o broker expõe depois de
//! cada ação, com a transição exata antes/depois.
//!
//! Costura: `Client::fixture_channels` (já existente sob `cfg(test)`) dá um
//! `Client` in-process; o dispatch usa o `Client::send` de produção e o teste
//! drena o canal de pedidos a cada ação para conferir por fora o que foi
//! "enviado". O broker nasce de `Broker::new` com o snapshot inicial do
//! helper, o mesmo idiom de `tests/recovery.rs`. Nenhuma guarda de produção
//! é copiada para o teste: os guards do dispatch decidem enviados/recusados.

use super::*;
use crate::model::Profile;
use crate::secrets::SecretError;
use std::sync::mpsc::{self, Receiver, SyncSender};
use tear_pbt::prelude::*;

const PROFILES: [&str; 2] = ["alpha", "bravo"];
/// Id que nenhum submit desta sequência alcança: `next` cresce um por pedido
/// e as sequências têm no máximo 10 ações.
const UNKNOWN_REQUEST: &str = "operation-1000000";

#[derive(Clone, Debug)]
enum Action {
    /// Connect pelo dispatch real (`Command::Connect`), com os guards de
    /// produção; o teste só confere o resultado por fora.
    Connect { profile: usize },
    /// Disconnect pelo dispatch real (`Command::Disconnect`).
    Disconnect { profile: usize },
    /// `Accepted` para o pedido que o perfil tem pendente agora.
    Accept { profile: usize },
    /// `Failed` para o pedido pendente agora; `busy` escolhe o erro.
    Fail { profile: usize, busy: bool },
    /// `Accepted`/`Failed` com um id nunca submetido: deve ser ignorado.
    Unknown { accept: bool },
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

/// O pendente inteiro, como o broker o guarda: nada fica de fora.
#[derive(Clone, Debug, PartialEq)]
struct PendingObs {
    id: String,
    diagnostic_command: Option<&'static str>,
    previous: (u64, State, Option<FailureView>),
    accepted: bool,
}

/// A visão completa de um perfil: todos os campos que um braço do `receive`
/// pode mudar, mais o pendente, o contador de transições e o log inteiro com
/// o carimbo de cada entrada, `(timestamp, state, failure)` (`LogEntry` em
/// `model.rs`). O `timestamp` é tempo real: só é conferido por igualdade com
/// o que já estava no log ou contra o relógio lido em volta da ação, nunca
/// contra um valor calculado no teste.
#[derive(Clone, Debug, PartialEq)]
struct ViewObs {
    state: State,
    failure: Option<FailureView>,
    cleaning: bool,
    failures: u32,
    generation: u64,
    pending: Option<PendingObs>,
    transitions: u64,
    log: Vec<(u64, State, Option<FailureView>)>,
    /// Episódio da política de reconexão (`behavior.rs`, `Policy::snapshot`):
    /// `(generation, notified, queued, attempted, notice held)`.
    policy: (u64, bool, bool, Option<u64>, bool),
}

fn observe(fx: &PendingFixture) -> [ViewObs; 2] {
    PROFILES.map(|id| {
        let c = &fx.broker.connections[id];
        ViewObs {
            state: c.view.state,
            failure: c.view.failure.clone(),
            cleaning: c.view.cleaning,
            failures: c.failures,
            generation: c.generation,
            pending: c.pending.as_ref().map(|p| PendingObs {
                id: p.id.clone(),
                diagnostic_command: p.diagnostic_command,
                previous: (p.previous.0, p.previous.1, p.previous.2.clone()),
                accepted: p.accepted,
            }),
            transitions: c.transitions,
            log: c
                .view
                .log
                .iter()
                .map(|e| (e.timestamp, e.state, e.failure.clone()))
                .collect(),
            policy: c.policy.snapshot(),
        }
    })
}

/// Campos que cada ação afirma um a um. `transitions` e o log não entram:
/// têm contrato próprio (`check_transition_contract`), lido só do antes e do
/// depois observados, sem reimplementar `transition`.
#[derive(Clone, Debug, PartialEq)]
struct Core {
    state: State,
    failure: Option<FailureView>,
    cleaning: bool,
    failures: u32,
    generation: u64,
    pending: Option<PendingObs>,
}

fn core(view: &ViewObs) -> Core {
    Core {
        state: view.state,
        failure: view.failure.clone(),
        cleaning: view.cleaning,
        failures: view.failures,
        generation: view.generation,
        pending: view.pending.clone(),
    }
}

fn core_all(views: &[ViewObs; 2]) -> [Core; 2] {
    [core(&views[0]), core(&views[1])]
}

/// Contrato de `transition` (mod.rs:765-788) afirmado só do antes/depois
/// observado: se o estado da visão mudou, `transitions` sobe exatamente 1 e o
/// log ganha exatamente uma entrada no fim, com `(state, failure)` iguais aos
/// da visão depois da ação e o carimbo dentro do relógio lido em volta da
/// ação; as entradas anteriores ficam idênticas, horário incluído; se o
/// estado não mudou, `transitions` e o log inteiro — cada entrada com o
/// horário que já tinha — ficam iguais. Sequências têm no máximo 10 ações e o
/// log nasce vazio, então o teto de 60 entradas (mod.rs:785-786) não é
/// alcançado.
fn check_transition_contract(
    before: &[ViewObs; 2],
    after: &[ViewObs; 2],
    clock: std::ops::RangeInclusive<u64>,
) {
    for (index, id) in PROFILES.iter().enumerate() {
        let (b, a) = (&before[index], &after[index]);
        if b.state != a.state {
            // A entrada nova é carimbada durante a ação: o carimbo só é
            // conferido contra o relógio lido em volta da ação, nunca contra
            // um valor calculado no teste.
            let stamped = a.log.last().map(|entry| entry.0);
            prop_assert!(
                stamped.is_some_and(|t| clock.contains(&t)),
                "log-entrada-final-carimbada-durante-a-acao: {id} {stamped:?} fora de {clock:?}",
            );
            // A política acompanha a transição: o episódio passa para a
            // geração da conexão e, fora de Unresponsive, recomeça.
            let (generation, notified, queued, attempted, notice) = a.policy;
            prop_assert_eq!(
                generation,
                a.generation,
                "politica-segue-a-geracao-da-transicao: {id}"
            );
            if a.state != State::Unresponsive {
                prop_assert!(
                    !notified && !queued && !notice,
                    "politica-recomeca-fora-de-unresponsive: {id} {:?}",
                    a.policy
                );
            }
            if a.state == State::Connected {
                prop_assert_eq!(attempted, None, "politica-connected-limpa-tentativa: {id}");
            }
            prop_assert_eq!(
                a.transitions,
                b.transitions + 1,
                "transitions-sobe-exatamente-1: {id}"
            );
            prop_assert_eq!(
                a.log.len(),
                b.log.len() + 1,
                "log-ganha-exatamente-uma-entrada: {id}"
            );
            prop_assert_eq!(
                &a.log[..b.log.len()],
                &b.log[..],
                "log-entradas-anteriores-iguais: {id}"
            );
            prop_assert_eq!(
                a.log.last().map(|entry| (&entry.1, &entry.2)),
                Some((&a.state, &a.failure)),
                "log-entrada-final-igual-a-visao: {id}"
            );
        } else {
            prop_assert_eq!(
                a.transitions,
                b.transitions,
                "transitions-igual-sem-mudanca-de-estado: {id}"
            );
            prop_assert_eq!(a.log, b.log, "log-igual-sem-mudanca-de-estado: {id}");
        }
    }
}

/// Um comando manual recusado não muda nada, salvo a interrupção da
/// reconexão automática (`interrupt_automatic`, automatic.rs): o perfil alvo
/// em Unresponsive tem o episódio marcado como tentado nesta geração.
fn check_refused_manual(before: &[ViewObs; 2], after: &[ViewObs; 2], target: usize, label: &str) {
    for index in 0..2 {
        let (b, a) = (&before[index], &after[index]);
        let mut expected = b.clone();
        if index == target && b.state == State::Unresponsive {
            let (generation, notified, _, _, notice) = b.policy;
            expected.policy = (generation, notified, false, Some(b.generation), notice);
        }
        prop_assert_eq!(a, &expected, "{label}: {index}");
    }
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
        gens::constant(State::CleanupUnconfirmed),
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
pub(super) struct PendingSecrets;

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
    /// Pedidos que o `Client::send` de produção mandou ao canal do fixture;
    /// o teste drena a cada ação e confere por fora o que foi enviado.
    requests: Receiver<protocol::Request>,
    /// A outra ponta do canal de mensagens vive aqui: se caísse, o
    /// `Client::send` do bootstrap falharia.
    _messages: SyncSender<Message>,
    /// O pendente esperado por perfil, dado o que a sequência já fez: o
    /// broker nunca pode guardar outro, nem um que a sequência não abriu.
    expected_pending: [Option<String>; 2],
    /// O connect ainda em andamento por perfil (enviado, sem `Failed` do id
    /// e sem veredito inativo do helper na geração atual): dois connects
    /// em andamento no mesmo perfil reprovam.
    open_connect: [Option<String>; 2],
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
            requests: rx,
            _messages: messages,
            expected_pending: [None, None],
            open_connect: [None, None],
        };
        fixture.bootstrap();
        fixture
    }

    /// O snapshot inicial do helper, antes de `ready`: é ele que monta as
    /// conexões e liga o broker, como no primeiro frame real. As notas de
    /// falha exigem a capability negociada, que um ack daria. Os probes que
    /// o snapshot dispara saem no dreno seguinte.
    fn bootstrap(&mut self) {
        let snapshot = Message::Snapshot {
            id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
            protocol_version: protocol::VERSION,
            version: crate::identifiers::COMPONENT_VERSION.into(),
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
        self.drain();
    }

    /// O que o `send` de produção enviou desde o último dreno.
    fn drain(&mut self) -> Vec<protocol::Request> {
        self.requests.try_iter().collect()
    }

    fn dispatch(&mut self, command: Command) -> Result<Snapshot, &'static str> {
        // Prazo folgado só para o `Instant::now() >= expires` do dispatch não
        // disparar; nenhuma asserção depende do relógio.
        self.broker
            .dispatch(command, Instant::now() + Duration::from_secs(30))
    }
}

/// O perfil dono de um pedido enviado, quando o pedido é Connect/Disconnect.
fn submitted_profile(command: &protocol::Command) -> Option<&str> {
    match command {
        protocol::Command::Connect { id, .. } | protocol::Command::Disconnect { id, .. } => {
            Some(id)
        }
        _ => None,
    }
}

/// Um único pendente por perfil, e ele é exatamente o que a sequência abriu
/// e nenhuma resposta desconhecida tirou: `(None, _)` não é sucesso
/// automático — um pendente some só com a ação que o tira (`Failed` do id
/// dele, ou um submit novo que o substitui).
fn check_expected_pending(fx: &PendingFixture) {
    for (index, id) in PROFILES.iter().enumerate() {
        let actual = fx.broker.connections[*id]
            .pending
            .as_ref()
            .map(|p| p.id.clone());
        prop_assert_eq!(
            &actual,
            &fx.expected_pending[index],
            "um-unico-pendente-por-perfil: {id}"
        );
    }
}

/// A geração atual mudou para um estado inativo (que não seja o teardown):
/// o helper deu veredito da tentativa, então o connect em andamento acabou.
fn concludes_connect(state: State) -> bool {
    !state.active() && state != State::Disconnecting
}

fn apply_action(fx: &mut PendingFixture, cx: &mut PropCx, action: &Action) {
    // Contrato de `transitions`/log para a ação inteira, lido só do antes e
    // do depois observados (vale para os ramos que retornam cedo também).
    let before = observe(fx);
    let start = unix_now();
    apply_action_inner(fx, cx, action);
    let end = unix_now();
    check_transition_contract(&before, &observe(fx), start..=end);
}

/// O relógio de parede que carimba as entradas do log.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn apply_action_inner(fx: &mut PendingFixture, cx: &mut PropCx, action: &Action) {
    match action {
        Action::Connect { profile } => {
            let index = *profile;
            let id = PROFILES[index];
            let before = observe(fx);
            let was_open = fx.open_connect[index].is_some();
            let was_teardown = before[index].state == State::Disconnecting;
            let res = fx.dispatch(Command::Connect { id: id.into() });
            let sent = fx.drain();
            let connects: Vec<&protocol::Request> = sent
                .iter()
                .filter(|request| {
                    matches!(request.command, protocol::Command::Connect { .. })
                        && submitted_profile(&request.command) == Some(id)
                })
                .collect();
            let old = before[index].clone();
            // Contrato positivo, lido do estado observado antes da ação. A
            // fixture tem o broker pronto, nenhum componente ocupado, nenhuma
            // edição, segredos presentes e o canal de envio sempre aberto;
            // nela, um Connect de perfil inativo sai sempre, salvo em
            // teardown (`Disconnecting`, guarda do dispatch) e com a limpeza
            // não confirmada (`CleanupUnconfirmed`, `profile_busy` em
            // `connect_guarded`). Sem isso, uma recusa indevida passaria como
            // "recusado, nada mudou".
            let must_send =
                !old.state.active() && !was_teardown && old.state != State::CleanupUnconfirmed;
            match (res.is_ok(), connects.as_slice()) {
                (true, [request]) => {
                    // Enviado: o pedido aparece no send e há um pendente com
                    // esse id, com a transição otimista exata.
                    cx.collect("connect-enviado");
                    // E o inverso: só sai nesses casos (ativo, teardown e
                    // limpeza não confirmada recusam).
                    prop_assert!(
                        must_send,
                        "connect-so-sai-de-perfil-inativo-livre: {:?}",
                        old.state
                    );
                    if let protocol::Command::Connect {
                        id: sent_id,
                        generation,
                        ..
                    } = &request.command
                    {
                        prop_assert_eq!(sent_id.as_str(), id, "connect-pedido-do-perfil");
                        prop_assert_eq!(*generation, old.generation + 1, "connect-pedido-geracao");
                    }
                    let pending = fx.broker.connections[id].pending.as_ref();
                    prop_assert_eq!(
                        pending.map(|p| p.id.as_str()),
                        Some(request.id.as_str()),
                        "connect-pendente-e-o-enviado"
                    );
                    let pending = pending.unwrap();
                    prop_assert!(!pending.accepted, "connect-pendente-nao-aceito");
                    prop_assert_eq!(
                        pending.diagnostic_command,
                        Some("connect"),
                        "connect-diagnostico"
                    );
                    prop_assert_eq!(
                        (pending.previous.0, pending.previous.1, &pending.previous.2),
                        (old.generation, old.state, &old.failure),
                        "connect-registra-previous"
                    );
                    // Nunca dois connects em andamento: um segundo Connect só
                    // sai depois que o anterior foi concluído (Failed do id,
                    // ou veredito inativo do helper na geração atual) — e
                    // nunca durante um teardown em curso (Disconnecting),
                    // que disputa a limpeza com a nova tentativa.
                    prop_assert!(
                        !was_open,
                        "dois-connects-em-andamento: {id} já tinha connect em andamento"
                    );
                    prop_assert!(
                        !was_teardown,
                        "connect-nao-enviado-em-teardown: {id} está em Disconnecting"
                    );
                    let mut expected = core_all(&before);
                    expected[index] = Core {
                        state: State::Connecting,
                        failure: None,
                        cleaning: false,
                        failures: 0,
                        generation: old.generation + 1,
                        pending: Some(PendingObs {
                            id: request.id.clone(),
                            diagnostic_command: Some("connect"),
                            previous: (old.generation, old.state, old.failure.clone()),
                            accepted: false,
                        }),
                    };
                    prop_assert_eq!(core_all(&observe(fx)), expected, "connect-transicao-exata");
                    fx.expected_pending[index] = Some(request.id.clone());
                    if !was_open {
                        fx.open_connect[index] = Some(request.id.clone());
                    }
                }
                (true, []) => {
                    // Recusado pelo guarda de estado ativo do dispatch
                    // (commands.rs): nada enviado, estado inalterado.
                    cx.collect("connect-recusado-estado");
                    prop_assert!(
                        !must_send,
                        "connect-de-perfil-inativo-sai-sempre: {:?}",
                        old.state
                    );
                    check_refused_manual(
                        &before,
                        &observe(fx),
                        index,
                        "connect-recusado-nada-mudou",
                    );
                }
                (false, []) => {
                    // Recusado com código (por exemplo Disconnecting): nada
                    // enviado, estado inalterado.
                    cx.collect("connect-recusado-erro");
                    prop_assert!(
                        !must_send,
                        "connect-de-perfil-inativo-sai-sempre: {:?}",
                        old.state
                    );
                    check_refused_manual(
                        &before,
                        &observe(fx),
                        index,
                        "connect-recusado-nada-mudou",
                    );
                }
                _ => prop_assert!(
                    false,
                    "connect-saida-inesperada: ok={} connect_requests={}",
                    res.is_ok(),
                    connects.len()
                ),
            }
        }
        Action::Disconnect { profile } => {
            let index = *profile;
            let id = PROFILES[index];
            let before = observe(fx);
            let res = fx.dispatch(Command::Disconnect { id: id.into() });
            let sent = fx.drain();
            let disconnects: Vec<&protocol::Request> = sent
                .iter()
                .filter(|request| {
                    matches!(request.command, protocol::Command::Disconnect { .. })
                        && submitted_profile(&request.command) == Some(id)
                })
                .collect();
            let old = before[index].clone();
            match (res.is_ok(), disconnects.as_slice()) {
                (true, [request]) => {
                    cx.collect("disconnect-enviado");
                    if let protocol::Command::Disconnect {
                        id: sent_id,
                        generation,
                    } = &request.command
                    {
                        prop_assert_eq!(sent_id.as_str(), id, "disconnect-pedido-do-perfil");
                        prop_assert_eq!(
                            *generation,
                            old.generation + 1,
                            "disconnect-pedido-geracao"
                        );
                    }
                    let pending = fx.broker.connections[id].pending.as_ref();
                    prop_assert_eq!(
                        pending.map(|p| p.id.as_str()),
                        Some(request.id.as_str()),
                        "disconnect-pendente-e-o-enviado"
                    );
                    let pending = pending.unwrap();
                    prop_assert!(!pending.accepted, "disconnect-pendente-nao-aceito");
                    prop_assert_eq!(
                        pending.diagnostic_command,
                        Some("disconnect"),
                        "disconnect-diagnostico"
                    );
                    prop_assert_eq!(
                        (pending.previous.0, pending.previous.1, &pending.previous.2),
                        (old.generation, old.state, &old.failure),
                        "disconnect-registra-previous"
                    );
                    let mut expected = core_all(&before);
                    expected[index] = Core {
                        state: State::Disconnecting,
                        failure: None,
                        cleaning: false,
                        failures: 0,
                        generation: old.generation + 1,
                        pending: Some(PendingObs {
                            id: request.id.clone(),
                            diagnostic_command: Some("disconnect"),
                            previous: (old.generation, old.state, old.failure.clone()),
                            accepted: false,
                        }),
                    };
                    prop_assert_eq!(
                        core_all(&observe(fx)),
                        expected,
                        "disconnect-transicao-exata"
                    );
                    fx.expected_pending[index] = Some(request.id.clone());
                }
                (true, []) | (false, []) => {
                    // O dispatch não tem guarda de estado para Disconnect: na
                    // fixture (broker pronto, sem edição, canal de envio sempre
                    // aberto) ele sai sempre. Uma recusa é defeito.
                    cx.collect("disconnect-recusado");
                    prop_assert!(
                        false,
                        "disconnect-sai-sempre-com-broker-pronto: {:?}",
                        old.state
                    );
                    check_refused_manual(
                        &before,
                        &observe(fx),
                        index,
                        "disconnect-recusado-nada-mudou",
                    );
                }
                _ => prop_assert!(
                    false,
                    "disconnect-saida-inesperada: ok={} disconnect_requests={}",
                    res.is_ok(),
                    disconnects.len()
                ),
            }
        }
        Action::Accept { profile } => {
            let index = *profile;
            let before = observe(fx);
            let Some(pending) = before[index].pending.clone() else {
                cx.collect("accept-sem-pendente");
                prop_assert_eq!(observe(fx), before, "accept-sem-pendente-nada-mudou");
                return;
            };
            let res = fx.broker.receive(Message::Accepted { id: pending.id });
            prop_assert_eq!(res, Ok(()), "accept-receive-ok");
            cx.collect("accept");
            // Exato: só `accepted` vira true; o resto da visão não muda.
            let mut expected = core_all(&before);
            expected[index]
                .pending
                .as_mut()
                .expect("pendente afirmado acima")
                .accepted = true;
            prop_assert_eq!(
                core_all(&observe(fx)),
                expected,
                "accepted-so-marca-o-pendente"
            );
        }
        Action::Fail { profile, busy } => {
            let index = *profile;
            let id = PROFILES[index];
            let before = observe(fx);
            let Some(pending) = before[index].pending.clone() else {
                cx.collect("fail-sem-pendente");
                prop_assert_eq!(observe(fx), before, "fail-sem-pendente-nada-mudou");
                return;
            };
            let error = if *busy {
                protocol::ErrorCode::ProfileBusy
            } else {
                protocol::ErrorCode::BackendFailure
            };
            let start = unix_now();
            let res = fx.broker.receive(Message::Failed {
                id: pending.id.clone(),
                error,
            });
            let end = unix_now();
            prop_assert_eq!(res, Ok(()), "fail-receive-ok");
            cx.collect(if *busy { "fail-busy" } else { "fail-comum" });
            let mut expected = core_all(&before);
            let before_cleaning = expected[index].cleaning;
            let before_failures = expected[index].failures;
            if pending.accepted {
                // Falha tardia: não reverte o connect aceito nem toca em
                // nada além de tirar o pendente (cleaning e falhas ficam).
                expected[index].pending = None;
                prop_assert_eq!(
                    fx.broker.connections[id].view.cleaning,
                    before_cleaning,
                    "failed-depois-de-accepted-nao-altera-cleaning"
                );
            } else {
                // Falha antes do Accepted: restaura exatamente o estado, a
                // falha e a geração de antes do submit. `failures` só
                // sobrevive quando o estado restaurado é Unresponsive
                // (regra de `transition`, mod.rs).
                let restored_failures = if pending.previous.1 == State::Unresponsive {
                    before_failures
                } else {
                    0
                };
                expected[index] = Core {
                    state: pending.previous.1,
                    failure: pending.previous.2.clone(),
                    cleaning: false,
                    failures: restored_failures,
                    generation: pending.previous.0,
                    pending: None,
                };
            }
            prop_assert_eq!(core_all(&observe(fx)), expected, "failed-transicao-exata");
            // Antes da leitura abaixo, que atualiza a política e esconderia
            // uma restauração que a deixou para trás.
            check_transition_contract(&before, &observe(fx), start..=end);
            // No app, todo comando aceito termina em `refresh_actions`, que
            // reabre o aviso do perfil restaurado para Unresponsive. A leitura
            // de estado faz isso aqui, para que a próxima ação, talvez em outro
            // perfil, não pareça ter mudado este.
            let read = fx.dispatch(Command::GetSnapshot {});
            prop_assert!(read.is_ok(), "leitura-depois-da-falha-ok");
            prop_assert_eq!(
                core_all(&observe(fx)),
                expected,
                "leitura-depois-da-falha-so-atualiza-a-politica"
            );
            fx.expected_pending[index] = None;
            if fx.open_connect[index].as_deref() == Some(pending.id.as_str()) {
                fx.open_connect[index] = None;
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
            // Nem pendente nem visão: id desconhecido não casa com nada.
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
            let index = *profile;
            let id = PROFILES[index];
            let before = observe(fx);
            let cur = before[index].generation;
            let Some(target) = (cur as i64)
                .checked_add(i64::from(*offset))
                .and_then(|g| u64::try_from(g).ok())
            else {
                cx.collect("changed-geracao-invalida");
                return;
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
            if target < cur {
                // Velha: ignorada, tudo igual — inclusive o pendente.
                prop_assert_eq!(res, Ok(()), "changed-velha-ok");
                prop_assert_eq!(observe(fx), before, "changed-geracao-velha-ignorada");
            } else if target == cur {
                // Atual: aplicada sobre o estado, sem tocar no pendente.
                prop_assert_eq!(res, Ok(()), "changed-atual-ok");
                let pending_before = before[index].pending.clone();
                let mut expected = core_all(&before);
                expected[index] = Core {
                    state: *state,
                    failure: note.clone().map(FailureView::from),
                    cleaning: *cleaning,
                    failures: *failures,
                    generation: cur,
                    pending: pending_before,
                };
                prop_assert_eq!(
                    core_all(&observe(fx)),
                    expected,
                    "changed-geracao-atual-aplicada"
                );
                if concludes_connect(*state) {
                    // Veredito inativo do helper na geração atual: a tentativa
                    // em andamento acabou (é o cenário do follow-up E5).
                    if fx.open_connect[index].is_some() {
                        cx.collect("connect-concluido-por-changed");
                        fx.open_connect[index] = None;
                    }
                }
            } else {
                // Futura: rejeitada, nada muda — inclusive o pendente.
                prop_assert_eq!(res, Err(()), "changed-futura-rejeitada");
                prop_assert_eq!(observe(fx), before, "changed-futura-nao-muda-nada");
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
            check_expected_pending(&fx);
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
    // Connect concluído por `Changed` inativo na geração atual: o segundo
    // Connect precisa sair (caminho raro na fase aleatória, ~2%).
    .example(vec![
        Action::Connect { profile: 0 },
        Action::Changed {
            profile: 0,
            offset: 0,
            state: State::Off,
            failures: 0,
            cleaning: false,
            note: None,
        },
        Action::Connect { profile: 0 },
    ])
    // Nota `Changed` com o estado já vigente depois de uma transição: o
    // retorno antecipado de `transition` não pode tocar no log — cada
    // entrada inteira, carimbo incluído, fica igual (VPT-129).
    .example(vec![
        Action::Connect { profile: 0 },
        Action::Changed {
            profile: 0,
            offset: 0,
            state: State::Connecting,
            failures: 0,
            cleaning: false,
            note: None,
        },
    ])
    // Disconnect recusado devolve o perfil a Unresponsive; um Connect sem
    // efeito no outro perfil não pode levar a culpa pelo aviso reaberto
    // (contraexemplo do CI, semente 7297850092175459973).
    .example(vec![
        Action::Connect { profile: 1 },
        Action::Changed {
            profile: 0,
            offset: 0,
            state: State::Connected,
            failures: 0,
            cleaning: false,
            note: None,
        },
        Action::Changed {
            profile: 1,
            offset: 0,
            state: State::Unresponsive,
            failures: 0,
            cleaning: false,
            note: None,
        },
        Action::Disconnect { profile: 1 },
        Action::Fail {
            profile: 1,
            busy: false,
        },
        Action::Connect { profile: 0 },
    ])
    // Limpeza não confirmada: a recusa do Connect (`profile_busy`) é legítima.
    .example(vec![
        Action::Changed {
            profile: 0,
            offset: 0,
            state: State::CleanupUnconfirmed,
            failures: 0,
            cleaning: false,
            note: None,
        },
        Action::Connect { profile: 0 },
    ])
    .check();
}
