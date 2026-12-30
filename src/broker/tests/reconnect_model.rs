//! VPT-123 — DST da reconexão automática do broker e da sua disputa com a
//! ação manual (tear-pbt).
//!
//! Gera uma sequência curta de ações e as aplica ao `Broker` real, no
//! próprio processo, sem `Peer`, sem socket e sem threads: notas `Changed`
//! (geração atual / velha / nova), troca de preferências e comandos manuais
//! pelo dispatch real, execução da fila (`perform_automatic`) e respostas
//! `Accepted`/`Failed` ao pedido enviado. As invariantes são conferidas após
//! cada ação sobre o que o broker expõe: o canal de pedidos drenado, o
//! notifier falso e o episódio da política (`Policy::snapshot`) — em toda
//! ação, inclusive nas que não mudam o estado (herança do VPT-121).
//!
//! Costura: as mesmas de `pending_model.rs` (`Client::fixture_channels`,
//! `Broker::new` com o snapshot inicial do helper, `PendingSecrets`); o
//! notifier falso é local porque `automatic_support` só compila no macOS.
//! Nenhum caminho de produção é mudado; `interrupt_automatic` e
//! `perform_automatic` rodam na ordem que o desktop actor usa
//! (`observe_request` antes do dispatch, `desktop_actor.rs`).

use super::*;
use crate::broker::automatic::Action as QueuedAction;
use crate::model::Profile;
use crate::notifications::{Notice, Notifier};
use crate::preferences::ProbeInterval;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tear_pbt::prelude::*;

use super::pending_model::PendingSecrets;

const PROFILES: [&str; 2] = ["alpha", "bravo"];

#[derive(Clone, Debug)]
enum Action {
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
    /// Preferências (notify/reconnect) pelo dispatch real
    /// (`Command::SetPreferences`), na ordem do actor: todo comando passa
    /// antes pelo `observe_request` (`src/desktop_actor.rs`); o que
    /// interrompe é regra da produção (`interrupt_automatic`), não do
    /// teste.
    SetPreferences { notify: bool, reconnect: bool },
    /// Comando manual, na ordem do actor: todo comando passa antes pelo
    /// `observe_request` do desktop actor (`src/desktop_actor.rs`) e
    /// Connect/Disconnect são interrompidos de novo pelo próprio
    /// `Broker::dispatch` depois do `poll` (`commands.rs`). A escolha de
    /// quais comandos interrompem fica com a produção.
    Manual {
        profile: usize,
        command: ManualCommand,
    },
    /// Executa a fila (`perform_automatic`); `current` decide o fechamento.
    Run { current: Current },
    /// Responde ao pedido pendente do perfil com `Accepted` ou `Failed`.
    Respond { profile: usize, accept: bool },
    /// Forma o episódio de um perfil Unresponsive na geração atual: um
    /// Reconnect manual (avança a geração) e `Changed` com `failures` 1, 2
    /// e 3; `close` gera um passo final de fila (`Run` sempre verdadeiro).
    /// Continua gerada — perfil, presença e intercalação com as outras
    /// ações variam — e cada passo passa pelas mesmas invariantes de uma
    /// ação comum.
    Episode { profile: usize, close: bool },
}

#[derive(Clone, Copy, Debug)]
enum ManualCommand {
    Connect,
    Disconnect,
    Toggle,
    Reconnect,
    DisconnectAll,
    InstallHelper,
    RemoveHelper,
}

#[derive(Clone, Copy, Debug)]
enum Current {
    /// `current()` sempre verdadeiro: a fila anda.
    Always,
    /// Verdadeiro na entrada de `perform_automatic`, falso no
    /// `connect_guarded`: `operation_canceled` antes de enviar, e o `defer`
    /// libera nova tentativa na mesma geração.
    CancelAfterStart,
    /// Sempre falso: `perform_automatic` sai antes de tocar a fila.
    Never,
}

/// A visão de um perfil depois de cada ação: o que os invariantes leem,
/// incluindo o episódio da política (`Policy::snapshot`).
#[derive(Clone, Debug, PartialEq)]
struct Obs {
    state: State,
    failure: Option<FailureView>,
    cleaning: bool,
    failures: u32,
    generation: u64,
    pending: Option<(String, bool)>,
    transitions: u64,
    /// `(generation, notified, queued, attempted, notice guardado)`.
    policy: (u64, bool, bool, Option<u64>, bool),
}

fn observe(fx: &ReconnectFixture) -> [Obs; 2] {
    PROFILES.map(|id| {
        let c = &fx.broker.connections[id];
        Obs {
            state: c.view.state,
            failure: c.view.failure.clone(),
            cleaning: c.view.cleaning,
            failures: c.failures,
            generation: c.generation,
            pending: c.pending.as_ref().map(|p| (p.id.clone(), p.accepted)),
            transitions: c.transitions,
            policy: c.policy.snapshot(),
        }
    })
}

fn observe_one(fx: &ReconnectFixture, index: usize) -> Obs {
    observe(fx)[index].clone()
}

/// Gerações dos Reconnect que a fila guarda de um perfil.
fn reconnects_in_queue(fx: &ReconnectFixture, id: &str) -> Vec<u64> {
    fx.broker
        .automatic
        .iter()
        .filter_map(|action| match action {
            QueuedAction::Reconnect {
                id: queued,
                generation,
            } if queued == id => Some(*generation),
            _ => None,
        })
        .collect()
}

fn all_reconnects_in_queue(fx: &ReconnectFixture) -> Vec<(String, u64)> {
    fx.broker
        .automatic
        .iter()
        .filter_map(|action| match action {
            QueuedAction::Reconnect { id, generation } => Some((id.clone(), *generation)),
            _ => None,
        })
        .collect()
}

/// Os avisos (Notify/Approval) que a fila guarda, por perfil e tipo — a
/// obrigação de preservação de uma ação manual dirigida lê antes e depois.
fn queued_notices(fx: &ReconnectFixture) -> Vec<(String, &'static str)> {
    fx.broker
        .automatic
        .iter()
        .filter_map(|action| match action {
            QueuedAction::Notify { id, .. } => Some((id.clone(), "notify")),
            QueuedAction::Approval { id, kind, .. } => Some((
                id.clone(),
                match kind {
                    crate::broker::approval_notice::ApprovalKind::Start => "approval-start",
                    crate::broker::approval_notice::ApprovalKind::Terminal => "approval-terminal",
                },
            )),
            QueuedAction::Dropped { id, kind, .. } => Some((id.clone(), kind.suffix())),
            QueuedAction::Reconnect { .. } => None,
        })
        .collect()
}

/// Invariantes válidas para toda ação, sobre o que o broker expõe:
///
/// - a política acompanha a geração da conexão (`Policy::state` roda em
///   toda transição);
/// - política enfileirada (`queued`) ⇒ presença de um Reconnect do perfil na
///   fila, e no máximo um Reconnect por perfil na fila;
/// - token guardado ⇒ episódio notificado;
/// - estado Connected limpa a tentativa do episódio;
/// - todo aviso recém-entregue tem o token vivo no momento da entrega (o
///   `perform_automatic` rechecka o token antes de entregar).
fn check_invariants(fx: &mut ReconnectFixture) {
    for (index, id) in PROFILES.iter().enumerate() {
        let view = observe_one(fx, index);
        let (generation, notified, queued, attempted, notice) = view.policy;
        let policy = view.policy;
        prop_assert_eq!(
            generation,
            view.generation,
            "politica-segue-a-geracao-da-conexao: {id} política={generation} conexão={}",
            view.generation
        );
        let in_queue = reconnects_in_queue(fx, id);
        if queued {
            prop_assert!(
                !in_queue.is_empty(),
                "politica-enfileirada-presenca-na-fila: {id} sem Reconnect na fila"
            );
        }
        prop_assert!(
            in_queue.len() <= 1,
            "um-reconnect-por-perfil-na-fila: {id} {in_queue:?}"
        );
        prop_assert!(
            !notice || notified,
            "token-guardado-implica-notificado: {id} {policy:?}"
        );
        if view.state == State::Connected {
            prop_assert_eq!(
                attempted,
                None,
                "politica-connected-limpa-tentativa: {id} {policy:?}"
            );
        }
    }
    let sent = fx.notifier.sent();
    for delivered in &sent[fx.checked_deliveries..] {
        prop_assert!(
            delivered.current.load(Ordering::Acquire),
            "token-vivo-na-entrega: {}",
            delivered.id
        );
    }
    fx.checked_deliveries = sent.len();
}

/// Um comando manual que endereça o perfil (ou todos) tira o Reconnect
/// pendente da fila e marca a política como tentada na geração de antes,
/// mesmo que o dispatch recuse a ação depois. No Linux os comandos de
/// InstallHelper/RemoveHelper terminam em `unsupported` sem fazer trabalho e
/// não descartam nada; no macOS eles são trabalho real e descartam. Quem não
/// é endereçado mantém fila e política intactos.
fn check_manual_discard(
    fx: &ReconnectFixture,
    before: &[Obs; 2],
    after: &[Obs; 2],
    queue_before: &[(String, u64)],
    notices_before: &[(String, &'static str)],
    command: ManualCommand,
    profile: usize,
) {
    let addresses_all = matches!(
        command,
        ManualCommand::DisconnectAll | ManualCommand::InstallHelper | ManualCommand::RemoveHelper
    );
    // Preservação (F1): a ação manual dirigida mantém na fila os avisos
    // (Notify/Approval) já enfileirados — para o perfil endereçado e para
    // os outros; só o Reconnect do perfil endereçado sai. Vale em todos os
    // ramos, inclusive no retorno antecipado dos helpers do Linux.
    let notices_after = queued_notices(fx);
    for (id, kind) in notices_before {
        prop_assert!(
            notices_after
                .iter()
                .any(|(queued, queued_kind)| queued == id && queued_kind == kind),
            "manual-mantem-aviso-na-fila: {id} {kind} {:?}",
            notices_after
        );
    }
    #[cfg(target_os = "linux")]
    if matches!(
        command,
        ManualCommand::InstallHelper | ManualCommand::RemoveHelper
    ) {
        // Linux: o comando não endereça perfil nenhum — fila e política
        // ficam exatamente como estavam.
        for (index, id) in PROFILES.iter().enumerate() {
            let expected: Vec<u64> = queue_before
                .iter()
                .filter(|(queued, _)| queued == id)
                .map(|(_, generation)| *generation)
                .collect();
            prop_assert_eq!(
                after[index].policy,
                before[index].policy,
                "helper-linux-nao-marca-tentado: {id} {:?} {:?}",
                after[index].policy,
                before[index].policy
            );
            prop_assert_eq!(
                reconnects_in_queue(fx, id),
                expected,
                "helper-linux-mantem-a-fila: {id}"
            );
        }
        return;
    }
    for index in 0..2 {
        let (b, a) = (&before[index], &after[index]);
        let id = PROFILES[index];
        if !addresses_all && index != profile {
            // Perfil não endereçado: a interrupção não o toca — geração e
            // tentativa ficam, o aviso/episódio só podem ligar (um refresh
            // seguinte pode enfileirar trabalho novo legítimo, p.ex. depois
            // de um `Failed` que restaurou o perfil) e a fila não perde
            // nenhuma entrada antiga.
            let (b_gen, b_notified, b_queued, b_attempted, b_notice) = b.policy;
            let (a_gen, a_notified, a_queued, a_attempted, a_notice) = a.policy;
            prop_assert_eq!(a_gen, b_gen, "manual-nao-enderecado-geracao: {id}");
            prop_assert_eq!(
                a_attempted,
                b_attempted,
                "manual-nao-enderecado-tentativa: {id}"
            );
            prop_assert!(
                !b_notified || a_notified,
                "manual-nao-enderecado-notificado: {id}"
            );
            prop_assert!(
                !b_queued || a_queued,
                "manual-nao-enderecado-enfileirado: {id}"
            );
            prop_assert!(!b_notice || a_notice, "manual-nao-enderecado-token: {id}");
            let kept: Vec<u64> = reconnects_in_queue(fx, id);
            for generation in queue_before
                .iter()
                .filter(|(queued, _)| queued == id)
                .map(|(_, generation)| *generation)
            {
                prop_assert!(
                    kept.contains(&generation),
                    "manual-nao-enderecado-mantem-a-fila: {id} geração {generation} {:?}",
                    all_reconnects_in_queue(fx)
                );
            }
            continue;
        }
        if b.state == State::Unresponsive {
            prop_assert_eq!(
                a.policy.3,
                Some(b.generation),
                "manual-descarta-marca-tentado: {id} {:?} {:?}",
                a.policy,
                b.policy
            );
            prop_assert!(
                reconnects_in_queue(fx, id).is_empty(),
                "manual-descarta-tira-reconnect-da-fila: {id} {:?}",
                all_reconnects_in_queue(fx)
            );
        }
    }
}

/// `SetPreferences` com reconnect desligado interrompe todos os perfis
/// (alvo `None`, `automatic.rs`): os Unresponsive têm o episódio marcado
/// como tentado e saem da fila. O aviso sobrevive à interrupção.
fn check_set_preferences_discard(fx: &ReconnectFixture, before: &[Obs; 2]) {
    for (index, id) in PROFILES.iter().enumerate() {
        if before[index].state != State::Unresponsive {
            continue;
        }
        let after = observe_one(fx, index);
        prop_assert_eq!(
            after.policy.3,
            Some(before[index].generation),
            "set-preferences-off-marca-tentado: {id} {:?} {:?}",
            after.policy,
            before[index].policy
        );
        prop_assert!(
            reconnects_in_queue(fx, id).is_empty(),
            "set-preferences-off-tira-reconnect-da-fila: {id} {:?}",
            all_reconnects_in_queue(fx)
        );
    }
}

fn profile_gen() -> Gen<usize> {
    gens::usize_range(0..=1)
}

fn state_gen() -> Gen<State> {
    gens::frequency([
        (3, gens::constant(State::Unresponsive)),
        (2, gens::constant(State::AwaitingApproval)),
        (2, gens::constant(State::CredentialsRejected)),
        (1, gens::constant(State::Connected)),
        (1, gens::constant(State::Dropped)),
        (1, gens::constant(State::Off)),
        (1, gens::constant(State::Connecting)),
        (1, gens::constant(State::CleanupUnconfirmed)),
    ])
}

fn failures_gen() -> Gen<u32> {
    gens::one_of([
        gens::constant(0),
        gens::constant(1),
        gens::constant(2),
        gens::constant(3),
        gens::constant(3),
        gens::constant(3),
        gens::constant(4),
    ])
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
    let changed = gens::tuple((
        profile_gen(),
        gens::one_of([
            gens::constant(0),
            gens::constant(0),
            gens::constant(-1),
            gens::constant(-1),
            gens::constant(1),
        ]),
        state_gen(),
        failures_gen(),
        gens::bool(),
        note_gen(),
    ))
    .map(
        |(profile, offset, state, failures, cleaning, note)| Action::Changed {
            profile,
            offset,
            state,
            failures,
            cleaning,
            note,
        },
    );
    let manual = gens::tuple((
        profile_gen(),
        gens::frequency([
            (2, gens::constant(ManualCommand::Connect)),
            (2, gens::constant(ManualCommand::Disconnect)),
            (2, gens::constant(ManualCommand::Toggle)),
            (1, gens::constant(ManualCommand::Reconnect)),
            (2, gens::constant(ManualCommand::DisconnectAll)),
            (2, gens::constant(ManualCommand::InstallHelper)),
            (2, gens::constant(ManualCommand::RemoveHelper)),
        ]),
    ))
    .map(|(profile, command)| Action::Manual { profile, command });
    gens::frequency([
        (6, changed),
        (
            5,
            gens::frequency([
                (3, gens::constant((true, true))),
                (1, gens::constant((false, true))),
                (2, gens::constant((true, false))),
                (1, gens::constant((false, false))),
            ])
            .map(|(notify, reconnect)| Action::SetPreferences { notify, reconnect }),
        ),
        (8, manual),
        (
            9,
            gens::one_of([
                gens::constant(Current::Always),
                gens::constant(Current::Always),
                gens::constant(Current::Always),
                gens::constant(Current::Always),
                gens::constant(Current::Always),
                gens::constant(Current::Always),
                gens::constant(Current::CancelAfterStart),
                gens::constant(Current::Never),
                gens::constant(Current::Never),
            ])
            .map(|current| Action::Run { current }),
        ),
        (
            5,
            gens::tuple((profile_gen(), gens::bool()))
                .map(|(profile, accept)| Action::Respond { profile, accept }),
        ),
        (
            8,
            gens::tuple((
                profile_gen(),
                gens::frequency([(3, gens::constant(true)), (2, gens::constant(false))]),
            ))
            .map(|(profile, close)| Action::Episode { profile, close }),
        ),
    ])
}

#[derive(Clone)]
struct Delivered {
    id: String,
    current: Arc<AtomicBool>,
}

/// Notifier falso que registra cada `Notice` entregue (o trait de produção é
/// `crate::notifications::Notifier`; `Broker::with_notifier` o monta).
#[derive(Clone, Default)]
struct RecordingNotifier(Arc<Mutex<Vec<Delivered>>>);

impl RecordingNotifier {
    fn sent(&self) -> Vec<Delivered> {
        self.0.lock().unwrap().clone()
    }
}

impl Notifier for RecordingNotifier {
    fn send(&mut self, notice: Notice) {
        self.0.lock().unwrap().push(Delivered {
            id: notice.id,
            current: notice.current,
        });
    }
}

fn fixture_profile(id: &str, kind: &str) -> Profile {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "name": format!("Fixture {id}"),
        "kind": kind,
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

struct ReconnectFixture {
    broker: Broker<PendingSecrets>,
    /// Pedidos que o `Client::send` de produção mandou ao canal do fixture;
    /// o teste drena a cada ação e conta por fora o que foi enviado.
    requests: Receiver<protocol::Request>,
    /// A outra ponta do canal de mensagens vive aqui: se caísse, o
    /// `Client::send` do bootstrap falharia.
    _messages: SyncSender<Message>,
    notifier: RecordingNotifier,
    /// Connects automáticos enviados pelo `perform_automatic`, por
    /// (perfil, geração do pedido): no máximo um por par.
    auto_connects: BTreeMap<(String, u64), usize>,
    /// Quantos avisos já tiveram o token conferido na entrega.
    checked_deliveries: usize,
}

impl ReconnectFixture {
    fn new() -> Self {
        Self::with_profiles(&PROFILES.map(|id| (id, "ssl")))
    }

    fn with_profiles(profiles: &[(&str, &str)]) -> Self {
        let (requests, rx) = mpsc::sync_channel(32);
        let (messages, out) = mpsc::sync_channel(64);
        let notifier = RecordingNotifier::default();
        let mut fixture = Self {
            broker: Broker::new(
                Some(Client::fixture_channels(requests, out)),
                PendingSecrets,
            )
            .with_notifier(Box::new(notifier.clone())),
            requests: rx,
            _messages: messages,
            notifier,
            auto_connects: BTreeMap::new(),
            checked_deliveries: 0,
        };
        fixture.bootstrap(profiles);
        fixture
    }

    /// O snapshot inicial do helper, antes de `ready`: é ele que monta as
    /// conexões e liga o broker, como no primeiro frame real (mesmo idiom de
    /// `pending_model.rs`). As conexões nascem com `has_password`
    /// (`SecretStore::contains` verdadeiro), sem o qual o Reconnect não
    /// passaria.
    fn bootstrap(&mut self, profiles: &[(&str, &str)]) {
        let snapshot = Message::Snapshot {
            id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
            protocol_version: protocol::VERSION,
            version: crate::identifiers::COMPONENT_VERSION.into(),
            build: None,
            profiles: profiles
                .iter()
                .map(|(id, kind)| fixture_profile(id, kind))
                .collect(),
            connections: profiles
                .iter()
                .map(|(id, _)| protocol::TunnelStatus {
                    id: (*id).into(),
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
        // Preferências ligadas no início da sequência (o card protege a
        // cadeia episódio → fila → entrega/envio); o app real restaura as
        // preferências pelo host, aqui é um dispatch de SetPreferences.
        let res = self.dispatch(Command::SetPreferences {
            preferences: Preferences {
                interval: ProbeInterval::TEN,
                notify: true,
                reconnect: true,
                startup: false,
            },
        });
        assert!(res.is_ok(), "preferências iniciais");
        self.drain();
    }

    /// O que o `send` de produção enviou desde o último dreno.
    fn drain(&mut self) -> Vec<protocol::Request> {
        self.requests.try_iter().collect()
    }

    /// Drena e conta os Connects automáticos por (perfil, geração do
    /// pedido).
    fn drain_and_count_auto_connects(&mut self) {
        for request in self.drain() {
            if let protocol::Command::Connect { id, generation, .. } = request.command {
                *self.auto_connects.entry((id, generation)).or_default() += 1;
            }
        }
    }

    fn auto_connect_count(&self, id: &str, generation: u64) -> usize {
        self.auto_connects
            .get(&(id.to_string(), generation))
            .copied()
            .unwrap_or(0)
    }

    fn auto_connect_total(&self) -> usize {
        self.auto_connects.values().sum()
    }

    /// Prazo folgado só para o `Instant::now() >= expires` do dispatch não
    /// disparar; nenhuma asserção depende do relógio.
    fn dispatch(&mut self, command: Command) -> Result<Snapshot, &'static str> {
        self.broker
            .dispatch(command, Instant::now() + Duration::from_secs(30))
    }

    /// Preferências pelo dispatch real, na ordem do desktop actor: todo
    /// comando passa antes pelo `observe_request` (`src/desktop_actor.rs`).
    /// A fixture não copia a regra de quais comandos interrompem — com
    /// `reconnect` ligado a interrupção é no-op na própria produção
    /// (`interrupt_automatic`, `automatic.rs`).
    fn set_preferences(&mut self, notify: bool, reconnect: bool) -> Result<Snapshot, &'static str> {
        actor_observe_request(self, || Command::SetPreferences {
            preferences: fixture_preferences(notify, reconnect),
        });
        let command = Command::SetPreferences {
            preferences: fixture_preferences(notify, reconnect),
        };
        let res = self.dispatch(command);
        self.drain();
        if res.is_ok() {
            assert_eq!(self.broker.preferences.notify, notify, "notify aplicado");
            assert_eq!(
                self.broker.preferences.reconnect, reconnect,
                "reconnect aplicado"
            );
        }
        res
    }

    /// Comando manual na ordem do desktop actor: todo comando passa antes
    /// pelo `observe_request` (`src/desktop_actor.rs`) — inclusive
    /// Connect/Disconnect, que o próprio `Broker::dispatch` interrompe de
    /// novo depois do `poll` (`commands.rs`). A fixture não copia a regra
    /// de quais comandos interrompem — isso fica com a produção.
    fn manual(&mut self, command: ManualCommand, profile: usize) -> Result<Snapshot, &'static str> {
        actor_observe_request(self, || manual_command(command, profile));
        self.dispatch(manual_command(command, profile))
    }

    fn run(&mut self, current: Current) {
        let calls = Cell::new(0usize);
        self.broker.perform_automatic(|| {
            let n = calls.get();
            calls.set(n + 1);
            match current {
                Current::Always => true,
                Current::Never => false,
                Current::CancelAfterStart => n == 0,
            }
        });
        self.drain_and_count_auto_connects();
    }

    fn changed(
        &mut self,
        profile: usize,
        generation: u64,
        state: State,
        failures: u32,
        cleaning: bool,
        failure: Option<protocol::FailureNote>,
    ) -> Result<(), ()> {
        self.broker.receive(Message::Changed {
            profile_id: PROFILES[profile].into(),
            generation,
            state,
            failures,
            cleaning,
            failure,
            test: None,
        })
    }

    /// Um episódio Unresponsive na geração `generation`, com o contador de
    /// falhas dado (atalho das fixtures fixas).
    fn unresponsive(&mut self, profile: usize, generation: u64, failures: u32) {
        let res = self.changed(
            profile,
            generation,
            State::Unresponsive,
            failures,
            false,
            None,
        );
        self.drain();
        assert_eq!(res, Ok(()), "nota Changed aplicada");
    }
}

fn fixture_preferences(notify: bool, reconnect: bool) -> Preferences {
    Preferences {
        interval: ProbeInterval::TEN,
        notify,
        reconnect,
        startup: false,
    }
}

fn manual_command(command: ManualCommand, profile: usize) -> Command {
    let id = PROFILES[profile];
    match command {
        ManualCommand::Connect => Command::Connect { id: id.into() },
        ManualCommand::Disconnect => Command::Disconnect { id: id.into() },
        ManualCommand::Toggle => Command::Toggle { id: id.into() },
        ManualCommand::Reconnect => Command::Reconnect { id: id.into() },
        ManualCommand::DisconnectAll => Command::DisconnectAll {},
        ManualCommand::InstallHelper => Command::InstallHelper {},
        ManualCommand::RemoveHelper => Command::RemoveHelper {},
    }
}

/// A disputa manual passa pelo `observe_request` de produção do desktop
/// actor (`src/desktop_actor.rs`): a costura só de teste delega ao trait
/// privado `Runtime` que o ator usa, sem lógica própria. Todo comando —
/// inclusive Connect e Disconnect, que o `Broker::dispatch` interrompe de
/// novo depois do `poll` (ordem de produção, `commands.rs`) — passa por
/// aqui antes do dispatch; quais comandos interrompem é regra da produção.
///
/// Lacuna de cfg (ver Open questions do relatório): `desktop_actor` só
/// existe com a feature `desktop` (`src/lib.rs`), enquanto este módulo
/// também compila no teste do macOS sem ela (`src/broker/tests.rs`);
/// nesse perfil a fixture mantém a chamada direta a
/// `interrupt_automatic` — a mesma chamada que o `observe_request` faz
/// por dentro.
#[cfg(feature = "desktop")]
fn actor_observe_request(fx: &mut ReconnectFixture, build: impl FnOnce() -> Command) {
    crate::desktop_actor::observe_request_for_test(
        &mut fx.broker,
        &crate::bridge::Request {
            id: "reconnect-model".into(),
            command: build(),
            locale: None,
        },
    )
}

#[cfg(not(feature = "desktop"))]
fn actor_observe_request(fx: &mut ReconnectFixture, build: impl FnOnce() -> Command) {
    fx.broker.interrupt_automatic(&build());
}

/// O helper põe `Accepted` na fila antes de qualquer nota da geração nova (fim
/// de `dispatch`, em `engine/dispatch.rs`), e só recusa sem aceitar o pedido
/// que não começou. Sem isto, uma nota seguida de recusa devolveria a geração
/// antiga, e a tentativa seguinte reusaria um número já visto.
fn accept_before_note(fx: &mut ReconnectFixture, cx: &mut PropCx, profile: usize) {
    let c = &fx.broker.connections[PROFILES[profile]];
    let Some(id) = c
        .pending
        .as_ref()
        .filter(|pending| !pending.accepted && pending.previous.0 != c.generation)
        .map(|pending| pending.id.clone())
    else {
        return;
    };
    cx.collect("aceito-antes-da-nota");
    let res = fx.broker.receive(Message::Accepted { id });
    prop_assert_eq!(res, Ok(()), "aceito-antes-da-nota-ok");
}

/// Aplica uma ação ao broker e confere as invariantes do card.
fn apply_action(fx: &mut ReconnectFixture, cx: &mut PropCx, action: &Action) {
    let before = observe(fx);
    match action {
        Action::Changed {
            profile,
            offset,
            state,
            failures,
            cleaning,
            note,
        } => {
            let cur = before[*profile].generation;
            let Some(target) = (cur as i64)
                .checked_add(i64::from(*offset))
                .and_then(|g| u64::try_from(g).ok())
            else {
                cx.collect("changed-geracao-invalida");
                return;
            };
            if target == cur {
                accept_before_note(fx, cx, *profile);
            }
            let before = observe(fx);
            let res = fx.changed(*profile, target, *state, *failures, *cleaning, note.clone());
            fx.drain();
            if target < cur {
                // Velha: ignorada, tudo igual — inclusive a política.
                cx.collect("changed-velha");
                prop_assert_eq!(res, Ok(()), "changed-velha-ok");
                prop_assert_eq!(observe(fx), before, "changed-velha-ignorada");
            } else if target == cur {
                // Atual: a nota do helper é a verdade da visão, na geração
                // atual, sem tocar o pendente.
                cx.collect("changed-atual");
                prop_assert_eq!(res, Ok(()), "changed-atual-ok");
                let after = observe_one(fx, *profile);
                prop_assert_eq!(after.state, *state, "changed-atual-estado");
                prop_assert_eq!(
                    &after.failure,
                    &note.clone().map(FailureView::from),
                    "changed-atual-falha"
                );
                prop_assert_eq!(after.failures, *failures, "changed-atual-failures");
                prop_assert_eq!(after.cleaning, *cleaning, "changed-atual-cleaning");
                prop_assert_eq!(after.generation, cur, "changed-atual-geracao");
                prop_assert_eq!(
                    after.pending,
                    before[*profile].pending,
                    "changed-atual-pendente"
                );
            } else {
                // Nova: rejeitada, nada muda — inclusive a política.
                cx.collect("changed-nova");
                prop_assert_eq!(res, Err(()), "changed-nova-rejeitada");
                prop_assert_eq!(observe(fx), before, "changed-nova-nao-muda-nada");
            }
        }
        Action::SetPreferences { notify, reconnect } => {
            let command = Command::SetPreferences {
                preferences: Preferences {
                    interval: ProbeInterval::TEN,
                    notify: *notify,
                    reconnect: *reconnect,
                    startup: false,
                },
            };
            // O desktop actor passa todo comando antes pelo
            // `observe_request` (na ordem do actor: a costura de teste
            // delega ao trait `Runtime`); com reconnect ligado a
            // interrupção é no-op na produção (`interrupt_automatic`),
            // então o resultado da ação não muda.
            actor_observe_request(fx, || Command::SetPreferences {
                preferences: fixture_preferences(*notify, *reconnect),
            });
            let res = fx.dispatch(command);
            fx.drain();
            prop_assert!(res.is_ok(), "set-preferences-ok");
            cx.collect(if *reconnect {
                "set-preferences-reconnect-ligado"
            } else {
                "set-preferences-reconnect-desligado"
            });
            prop_assert_eq!(
                fx.broker.preferences.notify,
                *notify,
                "set-preferences-notify"
            );
            prop_assert_eq!(
                fx.broker.preferences.reconnect,
                *reconnect,
                "set-preferences-reconnect"
            );
            if !*reconnect {
                check_set_preferences_discard(fx, &before);
            }
        }
        Action::Manual { profile, command } => {
            let queue_before = all_reconnects_in_queue(fx);
            let notices_before = queued_notices(fx);
            let res = fx.manual(*command, *profile);
            fx.drain();
            cx.collect(match command {
                ManualCommand::Connect => "manual-connect",
                ManualCommand::Disconnect => "manual-disconnect",
                ManualCommand::Toggle => "manual-toggle",
                ManualCommand::Reconnect => "manual-reconnect",
                ManualCommand::DisconnectAll => "manual-disconnect-all",
                ManualCommand::InstallHelper => "manual-install-helper",
                ManualCommand::RemoveHelper => "manual-remove-helper",
            });
            #[cfg(target_os = "linux")]
            if matches!(
                command,
                ManualCommand::InstallHelper | ManualCommand::RemoveHelper
            ) {
                prop_assert_eq!(
                    res.as_ref().err(),
                    Some(&"unsupported"),
                    "helper-linux-recusado"
                );
            }
            #[cfg(target_os = "macos")]
            if matches!(
                command,
                ManualCommand::InstallHelper | ManualCommand::RemoveHelper
            ) {
                // Recusado pelo dispatch (`not_implemented`), mas o
                // `interrupt_automatic` do actor já descartou o trabalho.
                prop_assert_eq!(
                    res.as_ref().err(),
                    Some(&"not_implemented"),
                    "helper-macos-recusado"
                );
            }
            let after = observe(fx);
            check_manual_discard(
                fx,
                &before,
                &after,
                &queue_before,
                &notices_before,
                *command,
                *profile,
            );
            if res.is_err() {
                // Recusado: nada além da interrupção da reconexão muda.
                for index in 0..2 {
                    let (b, a) = (&before[index], &after[index]);
                    prop_assert_eq!(
                        a.state,
                        b.state,
                        "manual-recusado-estado: {}",
                        PROFILES[index]
                    );
                    prop_assert_eq!(
                        &a.failure,
                        &b.failure,
                        "manual-recusado-falha: {}",
                        PROFILES[index]
                    );
                    prop_assert_eq!(
                        a.cleaning,
                        b.cleaning,
                        "manual-recusado-cleaning: {}",
                        PROFILES[index]
                    );
                    prop_assert_eq!(
                        a.failures,
                        b.failures,
                        "manual-recusado-failures: {}",
                        PROFILES[index]
                    );
                    prop_assert_eq!(
                        a.generation,
                        b.generation,
                        "manual-recusado-geracao: {}",
                        PROFILES[index]
                    );
                    prop_assert_eq!(
                        &a.pending,
                        &b.pending,
                        "manual-recusado-pendente: {}",
                        PROFILES[index]
                    );
                }
            }
        }
        Action::Run { current } => {
            let queue_before = all_reconnects_in_queue(fx);
            let connects_before = fx.auto_connect_total();
            fx.run(*current);
            match current {
                Current::Always => {
                    cx.collect("run-current-verdadeiro");
                    if fx.auto_connect_total() > connects_before {
                        cx.collect("auto-connect-enviado");
                    }
                    if fx.notifier.sent().len() > fx.checked_deliveries {
                        cx.collect("aviso-entregue");
                    }
                }
                Current::CancelAfterStart => {
                    cx.collect("run-current-cancelado");
                    // `operation_canceled` acontece antes de enviar: nada sai
                    // pelo canal.
                    prop_assert_eq!(
                        fx.auto_connect_total(),
                        connects_before,
                        "cancel-nao-envia-connect"
                    );
                }
                Current::Never => {
                    cx.collect("run-current-falso");
                    prop_assert_eq!(observe(fx), before, "run-current-falso-nada-muda");
                    prop_assert_eq!(
                        all_reconnects_in_queue(fx),
                        queue_before,
                        "run-current-falso-fila-igual"
                    );
                }
            }
        }
        Action::Episode { profile, close } => {
            cx.collect("episode-formada");
            // Sub-sequência gerada, não roteiro fixo: cada passo passa por
            // `apply_action`, com as próprias invariantes. O Reconnect
            // manual avança a geração (o episódio não nasce na geração 0)
            // e as notas sobem `failures` até o 3 exato do enfileiramento;
            // `close` acrescenta um passo gerado de fila.
            let id = PROFILES[*profile];
            let pre_generation = fx.broker.connections[id].generation;
            let reconnect_on = fx.broker.preferences.reconnect;
            let connects_before = fx.auto_connect_total();
            let delivered_before = fx.notifier.sent().len();
            for failures in [1, 2, 3] {
                let step = if failures == 1 {
                    Action::Manual {
                        profile: *profile,
                        command: ManualCommand::Reconnect,
                    }
                } else {
                    Action::Changed {
                        profile: *profile,
                        offset: 0,
                        state: State::Unresponsive,
                        failures,
                        cleaning: false,
                        note: None,
                    }
                };
                apply_action(fx, cx, &step);
            }
            if *close {
                apply_action(
                    fx,
                    cx,
                    &Action::Run {
                        current: Current::Always,
                    },
                );
                // Obrigação de vivacidade do episódio gerado: com a
                // tentativa aceita (a geração avançou) e reconnect ligado,
                // o passo de fila tem de produzir o efeito do episódio —
                // entregar o aviso ou enviar o Connect automático.
                if reconnect_on && fx.broker.connections[id].generation > pre_generation {
                    prop_assert!(
                        fx.auto_connect_total() > connects_before
                            || fx.notifier.sent().len() > delivered_before,
                        "episode-close-produce-entrega-ou-envio: {id} geração {} → {} fila {:?}",
                        pre_generation,
                        fx.broker.connections[id].generation,
                        all_reconnects_in_queue(fx)
                    );
                }
            }
        }
        Action::Respond { profile, accept } => {
            let Some(pending) = before[*profile].pending.clone() else {
                cx.collect("respond-sem-pendente");
                fx.drain();
                prop_assert_eq!(observe(fx), before, "respond-sem-pendente-nada-muda");
                return;
            };
            let (id, _) = pending;
            let accepted_id = id.clone();
            let res = fx.broker.receive(if *accept {
                Message::Accepted { id: id.clone() }
            } else {
                Message::Failed {
                    id,
                    error: protocol::ErrorCode::BackendFailure,
                }
            });
            fx.drain();
            prop_assert_eq!(res, Ok(()), "respond-receive-ok");
            let after = observe_one(fx, *profile);
            if *accept {
                cx.collect("respond-accept");
                prop_assert_eq!(
                    after.pending,
                    Some((accepted_id, true)),
                    "respond-accept-marca-o-pendente"
                );
            } else {
                cx.collect("respond-fail");
                prop_assert_eq!(after.pending, None, "respond-fail-tira-o-pendente");
            }
        }
    }
    check_invariants(fx);
}

/// A conta "um por geração" lida direto do mapa de Connects automáticos:
/// nenhum par (perfil, geração do pedido) pode ter mais de um.
fn check_auto_connect_budget(fx: &ReconnectFixture) {
    for ((id, generation), count) in &fx.auto_connects {
        prop_assert!(
            *count <= 1,
            "um-connect-automatico-por-perfil-e-geracao: {id} geração {generation} enviados {count}"
        );
    }
}

#[tear_pbt::test]
fn tear_reconnect_automatic_vs_manual() {
    property(gens::vec(action_gen(), 0..=14), |cx, actions| {
        let mut fx = ReconnectFixture::new();
        for action in &actions {
            apply_action(&mut fx, cx, action);
            check_auto_connect_budget(&fx);
        }
    })
    // Pega o defeito plantado E3 (ignorar `attempted != Some(generation)`
    // em `behavior.rs`): o Connect manual em Unresponsive interrompe o
    // episódio, mas o refresh seguinte refila o Reconnect na mesma geração.
    .example(vec![
        Action::Manual {
            profile: 1,
            command: ManualCommand::Connect,
        },
        Action::Changed {
            profile: 1,
            offset: 0,
            state: State::Unresponsive,
            failures: 3,
            cleaning: false,
            note: None,
        },
        Action::SetPreferences {
            notify: false,
            reconnect: true,
        },
        Action::Manual {
            profile: 1,
            command: ManualCommand::Connect,
        },
    ])
    // VPT-180 (semente 283): uma nota da geração nova seguida de recusa. O
    // helper aceita antes da nota, então a recusa encontra o pedido já aceito
    // e só o retira, sem devolver a geração. A segunda queda usa uma geração
    // nova, que religa.
    .example(vec![
        Action::Episode {
            profile: 1,
            close: true,
        },
        Action::SetPreferences {
            notify: false,
            reconnect: true,
        },
        Action::Manual {
            profile: 1,
            command: ManualCommand::Connect,
        },
        Action::Respond {
            profile: 1,
            accept: false,
        },
        Action::Episode {
            profile: 1,
            close: true,
        },
    ])
    // VPT-180, segundo ponto: a recusa da geração 2 já informada devolvia a
    // 1, e a ação em outro perfil trocava a entrada velha da fila pela atual.
    .example(vec![
        Action::Episode {
            profile: 1,
            close: true,
        },
        Action::Episode {
            profile: 1,
            close: true,
        },
        Action::Run {
            current: Current::CancelAfterStart,
        },
        Action::Respond {
            profile: 1,
            accept: false,
        },
        Action::Manual {
            profile: 0,
            command: ManualCommand::Connect,
        },
    ])
    .check();
}

// ---------------------------------------------------------------------------
// Testes fixos: cada um mata um mutante nomeado da seção Mutations do card e
// prova as obrigações que a propriedade só confere por invariantes.
// ---------------------------------------------------------------------------

/// Obrigação positiva (mata `refresh_actions` nunca enfileira,
/// `perform_automatic` nunca envia e o aviso nunca é entregue): um episódio
/// Unresponsive com `failures` 3 enfileira aviso e Reconnect, e a fila
/// entregue anda um por vez: o aviso primeiro, o Connect automático depois.
/// Unresponsive repetido com `failures` subindo mantém o episódio sem
/// transição (a herança do VPT-121: a política é observada em toda ação).
#[test]
fn reconnect_episode_queues_notice_then_reconnect() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(true, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    let view = observe_one(&fx, 0);
    assert!(view.policy.1, "notified liga no episódio");
    assert!(view.policy.2, "queued liga no episódio");
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "o Reconnect fica na fila"
    );
    let transitions = view.transitions;
    fx.unresponsive(0, 1, 4);
    let view = observe_one(&fx, 0);
    assert!(
        view.policy.1 && view.policy.2,
        "failures subindo mantém o episódio"
    );
    assert_eq!(view.transitions, transitions, "mesmo estado sem transição");
    // O envio automático exige `failures == 3` exato: o helper volta ao
    // contador 3 antes da fila andar.
    fx.unresponsive(0, 1, 3);
    fx.run(Current::Always);
    let sent = fx.notifier.sent();
    assert_eq!(sent.len(), 1, "o aviso é entregue uma vez");
    assert_eq!(sent[0].id, "alpha-1", "o aviso é do perfil e da geração");
    assert!(sent[0].current.load(Ordering::Acquire), "o token está vivo");
    assert_eq!(fx.auto_connect_total(), 0, "o aviso não envia Connect");
    fx.run(Current::Always);
    assert_eq!(
        fx.auto_connect_count("alpha", 2),
        1,
        "o passo seguinte da fila envia o Connect automático (geração do pedido 2)"
    );
    let after_run = observe_one(&fx, 0);
    assert_eq!(
        after_run.state,
        State::Reconnecting,
        "connect automático otimista"
    );
    assert_eq!(
        after_run.generation, 2,
        "a geração avança no connect automático"
    );
    assert_eq!(
        after_run.policy.3,
        Some(1),
        "tentativa marcada na geração do episódio"
    );
    assert!(!after_run.policy.2, "a fila esvazia");
    assert!(
        reconnects_in_queue(&fx, "alpha").is_empty(),
        "sem Reconnect pendente"
    );
}

/// Um Connect automático por perfil e geração, mesmo com a geração voltando
/// atrás: mata o defeito plantado E3 (ignorar `attempted != Some(generation)`
/// em `behavior.rs`). Com o defeito, o `Changed` depois do `Failed` refila o
/// episódio e o passo seguinte envia outro Connect na mesma geração.
#[test]
fn reconnect_one_automatic_connect_per_generation_across_failed_restore() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    fx.run(Current::Always);
    assert_eq!(
        fx.auto_connect_count("alpha", 2),
        1,
        "primeiro e único Connect automático"
    );
    let pending_id = fx.broker.connections["alpha"]
        .pending
        .as_ref()
        .expect("pedido pendente do connect automático")
        .id
        .clone();
    fx.broker
        .receive(Message::Failed {
            id: pending_id,
            error: protocol::ErrorCode::BackendFailure,
        })
        .unwrap();
    fx.drain();
    let restored = observe_one(&fx, 0);
    assert_eq!(
        restored.generation, 1,
        "o Failed restaura a geração do submit"
    );
    assert_eq!(
        restored.state,
        State::Unresponsive,
        "o Failed restaura o estado"
    );
    fx.unresponsive(0, 1, 3);
    fx.run(Current::Always);
    fx.run(Current::Always);
    assert_eq!(
        fx.auto_connect_total(),
        1,
        "a mesma geração não recebe um segundo Connect automático"
    );
    assert!(
        reconnects_in_queue(&fx, "alpha").is_empty(),
        "a fila não refila o episódio já tentado"
    );
}

/// Manual descarta mesmo quando o dispatch recuse: Connect em Unresponsive
/// é recusado pelo guarda de estado ativo e nada é enviado, mas a interrupção
/// já tirou o Reconnect da fila e marcou a tentativa. Mata os mutantes
/// `interrupt_automatic` nunca descarta e nunca chama `tried` (e também E3,
/// que refila na mesma geração).
#[test]
fn reconnect_manual_connect_on_unresponsive_interrupts_without_sending() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "precondição: fila com o episódio"
    );
    let res = fx.manual(ManualCommand::Connect, 0);
    fx.drain();
    let after = observe_one(&fx, 0);
    assert!(
        res.is_ok(),
        "Connect em Unresponsive sai sem erro (estado ativo)"
    );
    assert_eq!(after.generation, 1, "a recusa não avança a geração");
    assert_eq!(
        after.state,
        State::Unresponsive,
        "a recusa não muda o estado"
    );
    assert_eq!(after.policy.3, Some(1), "a interrupção marca a tentativa");
    assert!(
        reconnects_in_queue(&fx, "alpha").is_empty(),
        "a interrupção tira o Reconnect da fila"
    );
    assert_eq!(fx.auto_connect_total(), 0, "nenhum Connect automático saiu");
    assert!(fx.drain().is_empty(), "a recusa não envia pedido");
}

/// Token revogado nunca chega ao notifier: o aviso enfileirado é revogado
/// quando a preferência desliga e o episódio continua o mesmo (geração,
/// estado e preferência ligada de novo antes da entrega). Mata o mutante
/// "a entrega ignora o token" (`!token.load(...)` fora do braço Notify); o
/// controle de entrega está em `reconnect_episode_queues_notice_then_reconnect`.
#[test]
fn reconnect_notice_revoked_when_preference_cycles() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(true, false).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 0);
    assert_eq!(
        fx.broker.automatic.len(),
        1,
        "precondição: o aviso está na fila"
    );
    fx.set_preferences(false, false).unwrap();
    fx.set_preferences(true, false).unwrap();
    assert_eq!(
        fx.broker.automatic.len(),
        1,
        "o aviso revogado continua na fila"
    );
    fx.run(Current::Always);
    assert_eq!(
        fx.notifier.sent().len(),
        0,
        "o aviso revogado não é entregue"
    );
}

/// `operation_canceled` antes de enviar não conta como enviado e o `defer`
/// libera nova tentativa na mesma geração; `current` falso na entrada não
/// toca a fila. Borda do card (`defer` depois de `operation_canceled`).
#[test]
fn reconnect_defer_after_operation_canceled_retries_once() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    let before = observe(&fx);
    fx.run(Current::CancelAfterStart);
    let after = observe(&fx);
    assert_eq!(fx.auto_connect_total(), 0, "cancelado antes de enviar");
    assert_eq!(after[0].policy.3, None, "o defer libera a tentativa");
    assert!(after[0].policy.2, "o defer mantém o episódio enfileirado");
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "a tentativa volta para a fila"
    );
    fx.run(Current::Never);
    assert_eq!(observe(&fx), before, "current falso não muda nada");
    fx.run(Current::Always);
    assert_eq!(
        fx.auto_connect_count("alpha", 2),
        1,
        "a nova tentativa enviada é única"
    );
    assert_eq!(
        fx.auto_connect_total(),
        1,
        "um Connect automático no episódio"
    );
}

/// Borda `failures == 3` exato: 1, 2 e 4 não enfileiram (4 sobre um episódio
/// já enfileirado não refila), e Unresponsive repetido sem mudança de estado
/// não conta transição.
#[test]
fn reconnect_failures_boundary_three_only() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    for failures in [1, 2] {
        fx.unresponsive(0, 1, failures);
        assert!(
            reconnects_in_queue(&fx, "alpha").is_empty(),
            "failures {failures} não enfileira"
        );
    }
    fx.unresponsive(0, 1, 3);
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "failures 3 enfileira"
    );
    let transitions = observe_one(&fx, 0).transitions;
    fx.unresponsive(0, 1, 4);
    let after = observe_one(&fx, 0);
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "failures 4 não refila"
    );
    assert_eq!(after.transitions, transitions, "mesmo estado sem transição");
    assert_eq!(after.failures, 4, "a nota atualiza o contador");
}

/// Borda `generation == 0`: o episódio não nasce na geração inicial — nem
/// aviso nem Reconnect, mesmo com failures 3 e as preferências ligadas.
#[test]
fn reconnect_generation_zero_never_queues() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(true, true).unwrap();
    fx.unresponsive(0, 0, 3);
    let view = observe_one(&fx, 0);
    assert_eq!(view.generation, 0, "continua na geração 0");
    assert_eq!(view.state, State::Unresponsive, "a nota é aplicada");
    assert!(fx.broker.automatic.is_empty(), "geração 0 nunca enfileira");
    assert_eq!(
        view.policy,
        (0, false, false, None, false),
        "política limpa"
    );
}

/// A política acompanha a geração da conexão em toda ação e Connected limpa
/// a tentativa, inclusive em transição de mesmo estado. Mata os mutantes
/// `self.generation = 0` em `Policy::state`, tirar `c.policy.state` da
/// `transition` e `tried` em transição Connected de mesmo estado.
#[test]
fn reconnect_policy_follows_generation_and_connected_clears_attempt() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    assert_eq!(
        observe_one(&fx, 0).policy.0,
        1,
        "a política acompanha a geração do connect manual"
    );
    fx.unresponsive(0, 1, 3);
    fx.run(Current::Always);
    assert_eq!(
        observe_one(&fx, 0).policy.3,
        Some(1),
        "tentativa marcada no envio"
    );
    assert_eq!(
        observe_one(&fx, 0).policy.0,
        2,
        "a política acompanha a geração depois do envio automático"
    );
    fx.changed(0, 2, State::Connected, 0, false, None).unwrap();
    fx.drain();
    let view = observe_one(&fx, 0);
    assert_eq!(
        view.policy,
        (2, false, false, None, false),
        "Connected limpa o episódio"
    );
    fx.changed(0, 2, State::Connected, 0, false, None).unwrap();
    fx.drain();
    let view = observe_one(&fx, 0);
    assert_eq!(
        view.policy.3, None,
        "mesmo estado Connected não volta a marcar tentativa"
    );
    assert_eq!(
        view.policy.0, 2,
        "a política continua na geração da conexão"
    );
}

/// O `Failed` restaura a transição para Connected sem refresh depois: a
/// limpeza da tentativa no restore continua valendo (mata o mutante
/// `c.policy.tried(c.generation)` em transição Connected).
#[test]
fn reconnect_failed_restore_to_connected_clears_attempt() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.changed(0, 1, State::Connected, 0, false, None).unwrap();
    fx.drain();
    let res = fx.manual(ManualCommand::Disconnect, 0);
    fx.drain();
    assert!(res.is_ok(), "disconnect sai do Connected");
    let pending_id = fx.broker.connections["alpha"]
        .pending
        .as_ref()
        .expect("pedido pendente do disconnect")
        .id
        .clone();
    fx.broker
        .receive(Message::Failed {
            id: pending_id,
            error: protocol::ErrorCode::BackendFailure,
        })
        .unwrap();
    fx.drain();
    let view = observe_one(&fx, 0);
    assert_eq!(
        view.state,
        State::Connected,
        "o Failed restaura o Connected"
    );
    assert_eq!(view.generation, 1, "o Failed restaura a geração");
    assert_eq!(
        view.policy.3, None,
        "o restore para Connected limpa a tentativa"
    );
    assert_eq!(view.policy.0, 1, "a política volta à geração restaurada");
}

/// `SetPreferences` com reconnect desligado passa pelo `observe_request` do
/// actor (`src/desktop_actor.rs`): interrompe o episódio Unresponsive — marca
/// a tentativa e tira o Reconnect da fila — antes do dispatch; o aviso
/// sobrevive à interrupção.
#[test]
fn reconnect_set_preferences_off_interrupts_unresponsive_episodes() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "precondição: episódio na fila"
    );
    fx.set_preferences(true, false).unwrap();
    let view = observe_one(&fx, 0);
    assert_eq!(view.policy.3, Some(1), "a interrupção marca a tentativa");
    assert!(
        reconnects_in_queue(&fx, "alpha").is_empty(),
        "a interrupção tira o Reconnect da fila"
    );
    assert_eq!(
        fx.broker.automatic.len(),
        1,
        "o aviso sobrevive à interrupção"
    );
}

/// Linux: InstallHelper/RemoveHelper terminam em `unsupported` sem fazer
/// trabalho e não descartam nada — fila e política intactas. Mata o mutante
/// "interrupt_automatic descarta também no InstallHelper do Linux".
#[cfg(target_os = "linux")]
#[test]
fn reconnect_linux_helper_commands_keep_the_pending_reconnect() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    let before = observe_one(&fx, 0);
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "precondição: episódio na fila"
    );
    for command in [ManualCommand::InstallHelper, ManualCommand::RemoveHelper] {
        let res = fx.manual(command, 0);
        fx.drain();
        assert_eq!(
            res.as_ref().err(),
            Some(&"unsupported"),
            "{command:?} recusado no Linux"
        );
        let after = observe_one(&fx, 0);
        assert_eq!(
            after.policy, before.policy,
            "{command:?} não marca tentativa"
        );
        assert_eq!(
            reconnects_in_queue(&fx, "alpha"),
            vec![1],
            "{command:?} mantém o Reconnect pendente"
        );
    }
}

/// macOS: o comando de helper é trabalho real — o `interrupt_automatic` do
/// actor descarta (alvo nenhum endereça todos os perfis) mesmo que o dispatch
/// recuse depois (`not_implemented`).
#[cfg(target_os = "macos")]
#[test]
fn reconnect_macos_helper_commands_interrupt_despite_recusal() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(false, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.unresponsive(0, 1, 3);
    assert_eq!(
        reconnects_in_queue(&fx, "alpha"),
        vec![1],
        "precondição: episódio na fila"
    );
    let res = fx.manual(ManualCommand::InstallHelper, 0);
    fx.drain();
    assert_eq!(
        res.as_ref().err(),
        Some(&"not_implemented"),
        "dispatch recusa"
    );
    let after = observe_one(&fx, 0);
    assert_eq!(after.policy.3, Some(1), "a interrupção marca a tentativa");
    assert!(
        reconnects_in_queue(&fx, "alpha").is_empty(),
        "a interrupção tira o Reconnect"
    );
}

/// Obrigação positiva de `Approval` (F1): um perfil em `AwaitingApproval`
/// com `notify` ligado enfileira o aviso de approval-start no refresh, e o
/// `perform_automatic` o entrega ao notifier; o id do Notice termina em
/// `approval-start`. Mata os mutantes "refresh nunca enfileira Approval"
/// (`automatic.rs`) e "perform_automatic suprime o braço Approval".
#[test]
fn reconnect_approval_start_notice_queued_and_delivered() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(true, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.changed(0, 1, State::AwaitingApproval, 0, false, None)
        .unwrap();
    fx.drain();
    assert_eq!(
        queued_notices(&fx),
        vec![("alpha".to_string(), "approval-start")],
        "o aviso de approval-start fica enfileirado uma vez"
    );
    fx.run(Current::Always);
    let sent = fx.notifier.sent();
    assert_eq!(sent.len(), 1, "o aviso é entregue uma vez");
    assert_eq!(
        sent[0].id, "alpha-1-approval-start",
        "o id do Notice termina em approval-start"
    );
    assert!(
        sent[0].current.load(Ordering::Acquire),
        "o token está vivo na entrega"
    );
    assert!(
        fx.broker.automatic.is_empty(),
        "a fila esvazia depois da entrega"
    );
}

/// Obrigação positiva de `Approval` terminal (F1): `CredentialsRejected`
/// com `failure.code == ApprovalNotReceived` enfileira e entrega o aviso
/// terminal; o id do Notice termina em `approval-terminal`.
#[test]
fn reconnect_approval_terminal_notice_queued_and_delivered() {
    let mut fx = ReconnectFixture::new();
    fx.set_preferences(true, true).unwrap();
    fx.manual(ManualCommand::Connect, 0).unwrap();
    fx.drain();
    fx.changed(
        0,
        1,
        State::CredentialsRejected,
        0,
        false,
        Some(protocol::FailureNote {
            code: protocol::ErrorCode::ApprovalNotReceived,
            step: protocol::Step::Tunnel,
            conflict: None,
        }),
    )
    .unwrap();
    fx.drain();
    assert_eq!(
        queued_notices(&fx),
        vec![("alpha".to_string(), "approval-terminal")],
        "o aviso terminal fica enfileirado para approval_not_received"
    );
    fx.run(Current::Always);
    let sent = fx.notifier.sent();
    assert_eq!(sent.len(), 1, "o aviso é entregue uma vez");
    assert_eq!(
        sent[0].id, "alpha-1-approval-terminal",
        "o id do Notice termina em approval-terminal"
    );
    assert!(
        sent[0].current.load(Ordering::Acquire),
        "o token está vivo na entrega"
    );
    assert!(
        fx.broker.automatic.is_empty(),
        "a fila esvazia depois da entrega"
    );
}

/// Preservação de avisos por ação manual dirigida (F1): Connect,
/// Disconnect e Reconnect dirigidos a um perfil mantêm na fila os avisos
/// Notify e Approval já enfileirados para esse perfil e para os outros;
/// só o Reconnect do perfil endereçado sai (`automatic.rs`, braço
/// `Action::Notify { .. } | Action::Approval { .. } => true`). Mata os
/// mutantes de descarte dirigido do braço Notify e do braço Approval.
#[test]
fn reconnect_manual_action_keeps_queued_notices() {
    for command in [
        ManualCommand::Connect,
        ManualCommand::Disconnect,
        ManualCommand::Reconnect,
    ] {
        // Cenário 1: o perfil endereçado (alpha) segura o Notify do seu
        // episódio; o outro (bravo) segura um Approval.
        let mut fx = ReconnectFixture::new();
        fx.set_preferences(true, true).unwrap();
        fx.manual(ManualCommand::Connect, 0).unwrap();
        fx.drain();
        fx.unresponsive(0, 1, 3);
        fx.manual(ManualCommand::Connect, 1).unwrap();
        fx.drain();
        fx.changed(1, 1, State::AwaitingApproval, 0, false, None)
            .unwrap();
        fx.drain();
        assert_eq!(
            queued_notices(&fx),
            vec![
                ("alpha".to_string(), "notify"),
                ("bravo".to_string(), "approval-start"),
            ],
            "precondição: os avisos estão enfileirados"
        );
        assert_eq!(
            reconnects_in_queue(&fx, "alpha"),
            vec![1],
            "precondição: o Reconnect de alpha está na fila"
        );
        let res = fx.manual(command, 0);
        fx.drain();
        assert!(res.is_ok(), "{command:?} aceito");
        assert!(
            reconnects_in_queue(&fx, "alpha").is_empty(),
            "{command:?} tira o Reconnect de alpha"
        );
        assert_eq!(
            queued_notices(&fx),
            vec![
                ("alpha".to_string(), "notify"),
                ("bravo".to_string(), "approval-start"),
            ],
            "{command:?} mantém o Notify de alpha e o Approval de bravo"
        );

        // Cenário 2: o perfil endereçado (alpha) segura o Approval; o
        // outro (bravo) segura o Notify e o Reconnect do episódio.
        let mut fx = ReconnectFixture::new();
        fx.set_preferences(true, true).unwrap();
        fx.manual(ManualCommand::Connect, 0).unwrap();
        fx.drain();
        fx.changed(0, 1, State::AwaitingApproval, 0, false, None)
            .unwrap();
        fx.drain();
        fx.manual(ManualCommand::Connect, 1).unwrap();
        fx.drain();
        fx.unresponsive(1, 1, 3);
        assert_eq!(
            queued_notices(&fx),
            vec![
                ("alpha".to_string(), "approval-start"),
                ("bravo".to_string(), "notify"),
            ],
            "precondição: os avisos estão enfileirados"
        );
        let res = fx.manual(command, 0);
        fx.drain();
        assert!(res.is_ok(), "{command:?} aceito");
        assert_eq!(
            queued_notices(&fx),
            vec![
                ("alpha".to_string(), "approval-start"),
                ("bravo".to_string(), "notify"),
            ],
            "{command:?} mantém o Approval de alpha e o Notify de bravo"
        );
        assert_eq!(
            reconnects_in_queue(&fx, "bravo"),
            vec![1],
            "{command:?} não toca o Reconnect do outro perfil"
        );
    }
}

/// Uma nota do helper enfileirada não engole a interrupção do comando
/// manual (F2, `actor-order-bypass`): com `Changed(Off)` na geração do
/// episódio no canal do helper, o `observe_request` do actor interrompe
/// Connect e Disconnect antes do `dispatch` — a política fica marcada como
/// tentada na geração de antes da nota — e o `poll` do dispatch só lê a
/// nota depois (`src/desktop_actor.rs`, `src/broker/commands.rs`). A
/// interrupção pós-`poll` do dispatch, sozinha, já veria o perfil `Off` e
/// não marcaria nada (a fixture antiga deixava `attempted` em `None`); a
/// ordem real marca `Some(1)`. Mata o mutante que tira Connect/Disconnect
/// da interrupção do `observe_request`, que passou nos 15 testes antes
/// deste teste.
#[test]
fn reconnect_queued_helper_note_does_not_swallow_the_manual_interrupt() {
    for command in [ManualCommand::Connect, ManualCommand::Disconnect] {
        let mut fx = ReconnectFixture::new();
        fx.set_preferences(true, true).unwrap();
        fx.manual(ManualCommand::Connect, 0).unwrap();
        fx.drain();
        fx.unresponsive(0, 1, 3);
        assert_eq!(
            reconnects_in_queue(&fx, "alpha"),
            vec![1],
            "{command:?}: precondição — o episódio está na fila"
        );
        // A nota entra pela outra ponta do canal do helper (onde o
        // `Client::send` de produção escreveria), na geração atual do
        // episódio: só o `poll` do dispatch a lê, depois da interrupção do
        // actor.
        fx._messages
            .send(Message::Changed {
                profile_id: "alpha".into(),
                generation: 1,
                state: State::Off,
                failures: 0,
                cleaning: false,
                failure: None,
                test: None,
            })
            .unwrap();
        let res = fx.manual(command, 0);
        fx.drain();
        assert!(res.is_ok(), "{command:?} aceito");
        let after = observe_one(&fx, 0);
        assert_eq!(
            after.policy.3,
            Some(1),
            "{command:?}: a política fica marcada como tentada na geração anterior à nota"
        );
        assert!(
            reconnects_in_queue(&fx, "alpha").is_empty(),
            "{command:?}: a interrupção tira o Reconnect da fila"
        );
        // A nota foi aplicada e o comando correu depois dela: geração 1
        // vira `Off` e o comando avança para a geração 2.
        assert_eq!(
            after.generation, 2,
            "{command:?}: o comando correu depois da nota (geração 2)"
        );
        assert_eq!(
            after.state,
            if matches!(command, ManualCommand::Connect) {
                State::Connecting
            } else {
                State::Disconnecting
            },
            "{command:?}: estado otimista depois da nota"
        );
    }
}

#[path = "redial_model.rs"]
mod redial;
