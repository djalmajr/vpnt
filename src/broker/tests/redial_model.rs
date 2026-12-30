//! VPT-157 — a VPN que caiu volta sozinha (parte de `reconnect_model.rs`).
//!
//! Usa a mesma fixture: `Broker` real, dispatch real, `observe_request` do
//! actor e o canal de pedidos drenado. O relógio das esperas fica congelado
//! em `Broker::test_now` e só anda quando o teste manda. Os intervalos, o
//! limite e a classe de cada falha estão escritos aqui a partir do cartão,
//! sem ler a tabela da produção.

use super::*;
use crate::secrets::Credentials;
use protocol::{ErrorCode as Code, Step};

/// alpha, bravo e office religam; token usa certificado e aprovação no
/// celular; office não distingue senha recusada de rede curta.
const VPNS: [(&str, &str); 4] = [
    ("alpha", "ssl"),
    ("bravo", "ssl"),
    ("token", "ovpn"),
    ("office", "ipsec"),
];
const TOKEN: usize = 2;
const OFFICE: usize = 3;
/// Segundos de espera antes da 1ª, 2ª, ... 10ª tentativa.
const WAITS: [u64; 10] = [15, 30, 60, 120, 300, 300, 300, 300, 300, 300];
const LONG: Duration = Duration::from_secs(6 * 60 * 60);
const TICK: Duration = Duration::from_millis(1);

fn secs(value: u64) -> Duration {
    Duration::from_secs(value)
}

fn note(code: Code, step: Step) -> Option<protocol::FailureNote> {
    Some(protocol::FailureNote {
        code,
        step,
        conflict: None,
    })
}

struct Fx {
    base: ReconnectFixture,
    ids: Vec<&'static str>,
}

impl Fx {
    fn new(vpns: &[(&'static str, &'static str)]) -> Self {
        let mut base = ReconnectFixture::with_profiles(vpns);
        base.broker.test_now = Some(Instant::now());
        Self {
            base,
            ids: vpns.iter().map(|(id, _)| *id).collect(),
        }
    }

    fn advance(&mut self, by: Duration) {
        let now = self.base.broker.test_now.expect("relógio congelado");
        self.base.broker.test_now = Some(now + by);
    }

    fn state(&self, vpn: usize) -> State {
        self.base.broker.connections[self.ids[vpn]].view.state
    }

    fn generation(&self, vpn: usize) -> u64 {
        self.base.broker.connections[self.ids[vpn]].generation
    }

    fn command(&mut self, build: impl Fn() -> Command) -> Result<Snapshot, &'static str> {
        actor_observe_request(&mut self.base, &build);
        let result = self.base.dispatch(build());
        self.base.drain();
        result
    }

    /// Nota do helper na geração atual do perfil.
    fn helper(
        &mut self,
        vpn: usize,
        state: State,
        cleaning: bool,
        failure: Option<protocol::FailureNote>,
    ) {
        let generation = self.generation(vpn);
        self.helper_at(vpn, generation, state, cleaning, failure);
    }

    fn helper_at(
        &mut self,
        vpn: usize,
        generation: u64,
        state: State,
        cleaning: bool,
        failure: Option<protocol::FailureNote>,
    ) {
        self.base
            .broker
            .receive(Message::Changed {
                profile_id: self.ids[vpn].into(),
                generation,
                state,
                failures: 0,
                cleaning,
                failure,
                test: None,
            })
            .expect("nota aceita");
        self.base.drain();
    }

    /// Queda comum: a sessão acaba e a limpeza da rede já terminou.
    fn drop_vpn(&mut self, vpn: usize) {
        self.helper(
            vpn,
            State::Dropped,
            false,
            note(Code::BackendFailure, Step::Health),
        );
    }

    fn up(&mut self, vpn: usize) {
        let id = self.ids[vpn];
        self.command(|| Command::Connect { id: id.into() })
            .expect("connect manual");
        self.helper(vpn, State::Connected, false, None);
    }

    /// Resposta do helper ao pedido pendente do perfil.
    fn reply(&mut self, vpn: usize, error: Option<Code>) {
        let id = self.pending(vpn);
        self.base
            .broker
            .receive(match error {
                Some(error) => Message::Failed { id, error },
                None => Message::Accepted { id },
            })
            .unwrap();
        self.base.drain();
    }

    fn pending(&self, vpn: usize) -> String {
        self.base.broker.connections[self.ids[vpn]]
            .pending
            .as_ref()
            .expect("pedido pendente")
            .id
            .clone()
    }

    /// Um ciclo ocioso do actor; devolve os Connects que ele enviou.
    fn cycle(&mut self, current: Current) -> Vec<String> {
        let calls = Cell::new(0usize);
        self.base.broker.perform_automatic(|| {
            calls.set(calls.get() + 1);
            match current {
                Current::Always => true,
                Current::Never => false,
                Current::CancelAfterStart => calls.get() == 1,
            }
        });
        let mut sent = Vec::new();
        for request in self.base.drain() {
            match request.command {
                protocol::Command::Connect { id, generation, .. } => {
                    assert_eq!(
                        generation, self.base.broker.connections[&id].generation,
                        "o Connect leva a geração nova"
                    );
                    sent.push(id);
                }
                _ => panic!("o ciclo ocioso só envia Connect"),
            }
        }
        assert!(sent.len() <= 1, "no máximo um Connect por ciclo: {sent:?}");
        sent
    }

    /// Ciclos ociosos bastantes para esvaziar avisos e esperas vencidas.
    fn cycles(&mut self) -> Vec<String> {
        (0..10).flat_map(|_| self.cycle(Current::Always)).collect()
    }

    fn notices(&self, suffix: &str) -> usize {
        self.base
            .notifier
            .sent()
            .iter()
            .filter(|notice| notice.id.ends_with(suffix))
            .count()
    }

    /// Nada é enviado antes de `wait`; em `wait`, exatamente um Connect.
    fn expect_attempt_after(&mut self, vpn: usize, wait: Duration) {
        assert!(self.cycles().is_empty(), "nada sai na hora da queda");
        self.advance(wait - TICK);
        assert!(self.cycles().is_empty(), "nada sai antes de {wait:?}");
        self.advance(TICK);
        assert_eq!(self.cycles(), [self.ids[vpn]], "um Connect em {wait:?}");
        assert_eq!(self.state(vpn), State::Reconnecting);
    }

    fn expect_silence(&mut self, why: &str) {
        for _ in 0..3 {
            self.advance(LONG);
            assert!(self.cycles().is_empty(), "{why}: não pode religar");
        }
    }
}

/// [A1] Queda depois de `Connected`: um Connect aos 15 s, nada antes, e
/// nenhum outro enquanto a tentativa corre. O estado fica `Dropped`.
#[test]
fn reconnect_drop_sends_one_connect_after_fifteen_seconds() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    assert_eq!(fx.state(0), State::Dropped, "a espera aparece como Dropped");
    fx.expect_attempt_after(0, secs(15));
    fx.expect_silence("tentativa em andamento");
    assert!(
        fx.base.notifier.sent().is_empty(),
        "uma queda sendo religada não avisa"
    );
}

/// [A2] Sequência inteira de esperas, dez tentativas e um aviso no fim.
#[test]
fn reconnect_drop_follows_every_wait_and_stops_after_ten_attempts() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    for wait in WAITS {
        assert_eq!(fx.notices("drop-gave-up"), 0, "ainda tentando");
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        fx.drop_vpn(0);
    }
    fx.expect_silence("limite de dez tentativas");
    fx.drop_vpn(0);
    fx.expect_silence("nota repetida depois do limite");
    let sent = fx.base.notifier.sent();
    assert_eq!(sent.len(), 1, "um aviso só");
    assert_eq!(sent[0].id, "alpha-11-drop-gave-up");
    assert!(sent[0].current.load(Ordering::Acquire));
    fx.up(0);
    assert!(
        !sent[0].current.load(Ordering::Acquire),
        "o aviso perde a validade quando a VPN volta"
    );
}

/// [A2] `Connected` zera a contagem: a queda seguinte espera 15 s de novo.
#[test]
fn reconnect_drop_connected_restarts_the_waits() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    for wait in [15, 30, 60] {
        fx.expect_attempt_after(0, secs(wait));
        fx.drop_vpn(0);
    }
    fx.expect_attempt_after(0, secs(120));
    fx.helper(0, State::Connected, false, None);
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(15));
}

/// Uma tentativa que sobe sem resposta é trocada pela regra de sempre, mas
/// nunca chegou a `Connected`: a contagem continua de onde estava.
#[test]
fn reconnect_drop_unresponsive_attempt_keeps_the_count() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(15));
    let generation = fx.generation(0);
    fx.base.unresponsive(0, generation, 3);
    assert_eq!(fx.cycles(), ["alpha"], "regra atual dos 3 testes");
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(30));
}

/// [A3] A primeira tentativa que falha nunca entra em repetição.
#[test]
fn reconnect_first_attempt_that_fails_never_repeats() {
    for (state, failure) in [
        (State::Dropped, note(Code::BackendFailure, Step::Tunnel)),
        (
            State::GatewayTimeout,
            note(Code::BackendFailure, Step::Tunnel),
        ),
        (State::Offline, None),
        (State::CredentialsRejected, None),
    ] {
        let mut fx = Fx::new(&VPNS);
        fx.command(|| Command::Connect { id: "alpha".into() })
            .unwrap();
        fx.helper(0, State::Verifying, false, None);
        fx.helper(0, state, false, failure);
        fx.expect_silence("nunca esteve Connected");
        assert!(fx.base.notifier.sent().is_empty(), "{state:?} sem aviso");
    }
}

/// [A3] Falhas passageiras, na queda e na tentativa: esperam e repetem.
#[test]
fn reconnect_drop_passing_failures_repeat() {
    for (state, failure) in [
        (State::Dropped, note(Code::BackendFailure, Step::Tunnel)),
        (State::Dropped, note(Code::Unavailable, Step::Runtime)),
        (State::Dropped, None),
        (
            State::GatewayTimeout,
            note(Code::BackendFailure, Step::Tunnel),
        ),
        (State::Offline, None),
    ] {
        let mut fx = Fx::new(&VPNS);
        fx.up(0);
        fx.helper(0, state, false, failure.clone());
        fx.expect_attempt_after(0, secs(15));
        fx.helper(0, state, false, failure);
        fx.expect_attempt_after(0, secs(30));
        assert!(fx.base.notifier.sent().is_empty(), "{state:?} sem aviso");
    }
}

/// [A3] Falhas que não se resolvem repetindo param na hora, com um aviso,
/// tanto na queda quanto numa tentativa.
#[test]
fn reconnect_drop_permanent_failures_stop_at_once() {
    let mut cases: Vec<(State, Option<protocol::FailureNote>)> = [
        Code::UntrustedConfiguration,
        Code::PermissionDenied,
        Code::PolicyReapprovalRequired,
        Code::ProfileNotFound,
        Code::InvalidSecret,
        Code::InvalidRequest,
        Code::FortinetLocalAddressDenied,
        Code::FortinetRouteConflict,
        Code::VpnPathConflict,
        Code::TunnelLeasePresent,
        Code::MissingProgram,
        Code::ApprovalNotReceived,
    ]
    .map(|code| (State::Dropped, note(code, Step::Tunnel)))
    .to_vec();
    cases.extend([
        (
            State::CredentialsRejected,
            note(Code::BackendFailure, Step::Tunnel),
        ),
        (
            State::MissingProgram,
            note(Code::MissingProgram, Step::Runtime),
        ),
        (State::CleanupUnconfirmed, None),
    ]);
    for (state, failure) in cases {
        for attempt in [false, true] {
            let why = format!("{state:?} {failure:?} tentativa={attempt}");
            let mut fx = Fx::new(&VPNS);
            fx.up(0);
            if attempt {
                fx.drop_vpn(0);
                fx.expect_attempt_after(0, secs(15));
            }
            fx.helper(0, state, false, failure.clone());
            fx.helper(0, state, false, failure.clone());
            fx.expect_silence(&why);
            assert_eq!(fx.notices("drop-gave-up"), 1, "{why}");
            assert_eq!(fx.base.notifier.sent().len(), 1, "{why}: um aviso só");
        }
    }
}

/// Senha apagada: a tentativa vira `MissingSecret` sem enviar nada e para.
#[test]
fn reconnect_drop_missing_secret_stops_with_one_notice() {
    struct Forgotten;
    impl SecretStore for Forgotten {
        fn contains(&self, _: &str, _: VpnKind) -> Result<bool, crate::secrets::SecretError> {
            Ok(true)
        }
        fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, crate::secrets::SecretError> {
            Err(crate::secrets::SecretError::Missing)
        }
        fn save(
            &self,
            _: &str,
            _: VpnKind,
            _: &Credentials,
        ) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
        fn remove(&self, _: &str, _: VpnKind) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
    }
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    // A senha some do cofre durante a espera: o resto do broker é o mesmo.
    let (requests, rx) = mpsc::sync_channel(32);
    let (_messages, out) = mpsc::sync_channel(64);
    let notifier = RecordingNotifier::default();
    let mut broker = Broker::new(Some(Client::fixture_channels(requests, out)), Forgotten)
        .with_notifier(Box::new(notifier.clone()));
    broker.connections = std::mem::take(&mut fx.base.broker.connections);
    broker.preferences = fx.base.broker.preferences;
    broker.ready = true;
    broker.test_now = fx.base.broker.test_now.map(|now| now + secs(15));
    rx.try_iter().count();
    for _ in 0..5 {
        broker.perform_automatic(|| true);
        broker.test_now = broker.test_now.map(|now| now + LONG);
    }
    assert_eq!(broker.connections["alpha"].view.state, State::MissingSecret);
    assert_eq!(rx.try_iter().count(), 0, "nada é enviado sem senha");
    let ids: Vec<_> = notifier.sent().into_iter().map(|n| n.id).collect();
    assert_eq!(ids, ["alpha-1-drop-gave-up"]);
}

/// O fim de uma tentativa IPsec que pode ser senha recusada ou rede curta.
fn ambiguous(fx: &mut Fx) {
    fx.helper(
        0,
        State::Dropped,
        false,
        note(Code::BackendFailure, Step::Tunnel),
    );
}

/// [E3] IPsec não tem código próprio para senha recusada: a falha ambígua
/// repete duas vezes e para na terceira, com um aviso. A queda não conta.
#[test]
fn reconnect_ipsec_possible_refused_password_stops_at_the_third() {
    let mut fx = Fx::new(&[("office", "ipsec")]);
    fx.up(0);
    ambiguous(&mut fx);
    for wait in [15, 30, 60] {
        assert_eq!(fx.notices("drop-gave-up"), 0, "ainda tentando");
        fx.expect_attempt_after(0, secs(wait));
        // Nota da geração anterior: não é o fim desta tentativa.
        let old = fx.generation(0) - 1;
        for _ in 0..3 {
            fx.helper_at(
                0,
                old,
                State::Dropped,
                false,
                note(Code::BackendFailure, Step::Tunnel),
            );
        }
        // O mesmo fim chega duas vezes: com limpeza e depois dela.
        fx.helper(
            0,
            State::Dropped,
            true,
            note(Code::BackendFailure, Step::Tunnel),
        );
        ambiguous(&mut fx);
    }
    fx.expect_silence("a senha pode ter sido recusada três vezes");
    assert_eq!(fx.notices("drop-gave-up"), 1);
    assert_eq!(fx.base.notifier.sent().len(), 1, "um aviso só");
}

/// [E3] Falha passageira no meio não zera a conta das ambíguas.
#[test]
fn reconnect_ipsec_passing_failure_keeps_the_refusal_count() {
    let mut fx = Fx::new(&[("office", "ipsec")]);
    fx.up(0);
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(15));
    ambiguous(&mut fx);
    fx.expect_attempt_after(0, secs(30));
    fx.helper(
        0,
        State::GatewayTimeout,
        false,
        note(Code::BackendFailure, Step::Tunnel),
    );
    fx.expect_attempt_after(0, secs(60));
    ambiguous(&mut fx);
    fx.expect_attempt_after(0, secs(120));
    fx.helper(
        0,
        State::Dropped,
        false,
        note(Code::BackendFailure, Step::Egress),
    );
    fx.expect_attempt_after(0, secs(300));
    assert_eq!(fx.notices("drop-gave-up"), 0);
    ambiguous(&mut fx);
    fx.expect_silence("terceira falha ambígua");
    assert_eq!(fx.notices("drop-gave-up"), 1);
}

/// [E3] `Connected` recomeça a conta das ambíguas.
#[test]
fn reconnect_ipsec_connected_restarts_the_refusal_count() {
    let mut fx = Fx::new(&[("office", "ipsec")]);
    fx.up(0);
    fx.drop_vpn(0);
    for wait in [15, 30] {
        fx.expect_attempt_after(0, secs(wait));
        ambiguous(&mut fx);
    }
    fx.expect_attempt_after(0, secs(60));
    fx.helper(0, State::Connected, false, None);
    fx.drop_vpn(0);
    for wait in [15, 30] {
        fx.expect_attempt_after(0, secs(wait));
        ambiguous(&mut fx);
    }
    assert_eq!(fx.notices("drop-gave-up"), 0);
    fx.expect_attempt_after(0, secs(60));
    ambiguous(&mut fx);
    fx.expect_silence("terceira depois do Connected");
    assert_eq!(fx.notices("drop-gave-up"), 1);
}

/// Um login Fortinet interrompido, no fim de uma tentativa automática.
fn interrupted(fx: &mut Fx) {
    fx.helper(
        0,
        State::Dropped,
        false,
        note(Code::FortinetLoginInterrupted, Step::Tunnel),
    );
}

/// Uma queda comum do túnel Fortinet: sem o código de interrupção.
fn tunnel_drop(fx: &mut Fx) {
    fx.helper(
        0,
        State::Dropped,
        false,
        note(Code::BackendFailure, Step::Tunnel),
    );
}

/// [E1] Três logins interrompidos em tentativas automáticas param a
/// religação, com o aviso de desistência: a queda inicial não conta, como na
/// senha ambígua do IPsec, e a terceira tentativa não sai.
#[test]
fn reconnect_fortinet_login_interrupted_stops_at_the_third() {
    let mut fx = Fx::new(&[("alpha", "ssl")]);
    fx.up(0);
    interrupted(&mut fx);
    for wait in [15, 30, 60] {
        assert_eq!(fx.notices("drop-gave-up"), 0, "ainda tentando");
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        interrupted(&mut fx);
    }
    fx.expect_silence("três logins interrompidos");
    assert_eq!(fx.notices("drop-gave-up"), 1);
    assert_eq!(fx.base.notifier.sent().len(), 1, "um aviso só");
}

/// [E2] Quedas comuns do túnel Fortinet continuam com dez tentativas, mesmo
/// com duas interrupções misturadas: nem a queda comum nem a interrupção
/// inicial esgotam o limite baixo.
#[test]
fn reconnect_fortinet_common_drops_keep_the_ten_attempt_limit() {
    let mut fx = Fx::new(&[("alpha", "ssl")]);
    fx.up(0);
    interrupted(&mut fx);
    let ends = [
        Some(true),
        Some(false),
        Some(true),
        Some(false),
        Some(false),
        Some(false),
        Some(false),
        Some(false),
        Some(false),
        Some(false),
    ];
    for (wait, interrupted_end) in WAITS.into_iter().zip(ends) {
        assert_eq!(fx.notices("drop-gave-up"), 0, "ainda tentando");
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        if interrupted_end == Some(true) {
            interrupted(&mut fx);
        } else {
            tunnel_drop(&mut fx);
        }
    }
    fx.expect_silence("limite de dez tentativas");
    assert_eq!(fx.notices("drop-gave-up"), 1);
    assert_eq!(fx.base.notifier.sent().len(), 1, "um aviso só");
}

/// [E3] Uma queda comum no meio não zera a conta: a terceira interrupção para
/// a religação mesmo com a queda entre elas.
#[test]
fn reconnect_fortinet_common_drop_keeps_the_interruption_count() {
    let mut fx = Fx::new(&[("alpha", "ssl")]);
    fx.up(0);
    interrupted(&mut fx);
    let ends = [interrupted, tunnel_drop, interrupted, interrupted];
    for (wait, end) in WAITS.into_iter().zip(ends) {
        assert_eq!(fx.notices("drop-gave-up"), 0, "ainda tentando");
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        end(&mut fx);
    }
    fx.expect_silence("três interrupções com uma queda comum no meio");
    assert_eq!(fx.notices("drop-gave-up"), 1);
}

/// [E3] `Connected` recomeça a conta das interrupções Fortinet.
#[test]
fn reconnect_fortinet_connected_restarts_the_interruption_count() {
    let mut fx = Fx::new(&[("alpha", "ssl")]);
    fx.up(0);
    interrupted(&mut fx);
    for wait in [15, 30] {
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        interrupted(&mut fx);
    }
    fx.expect_attempt_after(0, secs(60));
    fx.helper(0, State::Connected, false, None);
    interrupted(&mut fx);
    for wait in [15, 30] {
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        interrupted(&mut fx);
    }
    assert_eq!(fx.notices("drop-gave-up"), 0);
    fx.expect_attempt_after(0, secs(60));
    fx.reply(0, None);
    interrupted(&mut fx);
    fx.expect_silence("terceira depois do Connected");
    assert_eq!(fx.notices("drop-gave-up"), 1);
}

/// Uma interrupção num perfil que não é Fortinet não entra na conta.
#[test]
fn reconnect_login_interrupted_on_ipsec_does_not_spend_the_refusal_count() {
    let mut fx = Fx::new(&[("office", "ipsec")]);
    fx.up(0);
    interrupted(&mut fx);
    for wait in [15, 30, 60, 120] {
        fx.expect_attempt_after(0, secs(wait));
        fx.reply(0, None);
        interrupted(&mut fx);
    }
    assert_eq!(fx.notices("drop-gave-up"), 0);
}

/// [A4] VPN com token caída: um aviso e nenhum Connect, em nenhum fim.
#[test]
fn reconnect_token_vpn_drop_only_notifies_once() {
    for (state, failure) in [
        (State::Dropped, note(Code::BackendFailure, Step::Health)),
        (
            State::GatewayTimeout,
            note(Code::BackendFailure, Step::Tunnel),
        ),
        (
            State::CredentialsRejected,
            note(Code::InvalidSecret, Step::Tunnel),
        ),
        (State::Offline, None),
    ] {
        let mut fx = Fx::new(&VPNS);
        fx.up(TOKEN);
        fx.helper(TOKEN, state, true, failure.clone());
        fx.helper(TOKEN, state, false, failure);
        fx.expect_silence("a VPN com token espera a pessoa");
        let ids: Vec<_> = fx.base.notifier.sent().into_iter().map(|n| n.id).collect();
        assert_eq!(ids, ["token-1-drop-approval"], "{state:?}");
    }
}

/// [A4] A aprovação que não chegou já tem aviso: o da queda não repete.
#[test]
fn reconnect_token_missed_approval_keeps_its_single_notice() {
    let mut fx = Fx::new(&VPNS);
    fx.up(TOKEN);
    fx.helper(
        TOKEN,
        State::CredentialsRejected,
        false,
        note(Code::ApprovalNotReceived, Step::Tunnel),
    );
    fx.expect_silence("a VPN com token espera a pessoa");
    let ids: Vec<_> = fx.base.notifier.sent().into_iter().map(|n| n.id).collect();
    assert_eq!(ids, ["token-1-approval-terminal"]);
}

/// Decisão 5: em `Unresponsive` a VPN com token continua como antes — o aviso
/// de sempre e nenhum Connect, porque o perfil não tem senha guardada.
#[test]
fn reconnect_token_vpn_unresponsive_still_only_notifies() {
    let mut fx = Fx::new(&VPNS);
    fx.up(TOKEN);
    fx.base
        .broker
        .receive(Message::Changed {
            profile_id: "token".into(),
            generation: 1,
            state: State::Unresponsive,
            failures: 3,
            cleaning: false,
            failure: None,
            test: None,
        })
        .unwrap();
    fx.expect_silence("a VPN com token espera a pessoa");
    let ids: Vec<_> = fx.base.notifier.sent().into_iter().map(|n| n.id).collect();
    assert_eq!(ids, ["token-1"]);
}

fn save_secrets(id: &str) -> Command {
    Command::SaveSecrets {
        id: id.into(),
        password: "fixture-secret".into(),
        psk: "".into(),
    }
}

/// [A5] Cada ação no perfil acaba com a espera dele e só dele. A ação passa
/// só pela interrupção do actor: vale mesmo que o comando seja recusado.
#[test]
fn reconnect_user_action_ends_only_the_wait_of_its_profile() {
    type Build = fn() -> Command;
    let actions: [(&str, Build); 7] = [
        ("connect", || Command::Connect { id: "alpha".into() }),
        ("disconnect", || Command::Disconnect { id: "alpha".into() }),
        ("toggle", || Command::Toggle { id: "alpha".into() }),
        ("reconnect", || Command::Reconnect { id: "alpha".into() }),
        ("remove", || Command::RemoveProfile { id: "alpha".into() }),
        ("save-secrets", || save_secrets("alpha")),
        ("save-profile", || Command::SaveProfile {
            profile: fixture_profile("alpha", "ssl"),
            ovpn_config: None,
        }),
    ];
    for (name, build) in actions {
        let mut fx = Fx::new(&VPNS);
        for vpn in [0, 1] {
            fx.up(vpn);
            fx.drop_vpn(vpn);
        }
        fx.advance(secs(10));
        actor_observe_request(&mut fx.base, build);
        fx.advance(secs(5));
        assert_eq!(fx.cycles(), ["bravo"], "{name}: só bravo mantém a espera");
        fx.expect_silence(name);
        assert!(fx.base.notifier.sent().is_empty(), "{name}: sem aviso");
        // O direito volta com um novo Connected.
        fx.up(0);
        fx.drop_vpn(0);
        fx.expect_attempt_after(0, secs(15));
    }
}

/// [E4] Salvar com a VPN ligada mantém o direito: a queda seguinte religa em
/// 15 s. Durante uma tentativa, salvar acaba com ela e com as próximas.
#[test]
fn reconnect_saving_with_the_vpn_up_keeps_the_right() {
    let save_profile = || Command::SaveProfile {
        profile: fixture_profile("alpha", "ssl"),
        ovpn_config: None,
    };
    for secrets in [true, false] {
        let save = |fx: &mut Fx| {
            if secrets {
                fx.command(|| save_secrets("alpha")).expect("senha salva");
            } else {
                // O actor interrompe e entrega o comando à administração.
                actor_observe_request(&mut fx.base, save_profile);
            }
        };
        let mut fx = Fx::new(&VPNS);
        fx.up(0);
        save(&mut fx);
        fx.drop_vpn(0);
        fx.expect_attempt_after(0, secs(15));
        save(&mut fx);
        fx.drop_vpn(0);
        fx.expect_silence("salvou durante a tentativa");

        let mut fx = Fx::new(&VPNS);
        fx.up(0);
        fx.drop_vpn(0);
        save(&mut fx);
        fx.expect_silence("salvou durante a espera");
    }
}

/// [E4] As outras ações encerram o direito também com a VPN ligada, mesmo
/// recusadas: só a interrupção do actor roda aqui.
#[test]
fn reconnect_other_actions_with_the_vpn_up_end_the_right() {
    type Build = fn() -> Command;
    let actions: [(&str, bool, Build); 6] = [
        ("disconnect", false, || Command::Disconnect {
            id: "alpha".into(),
        }),
        ("toggle", false, || Command::Toggle { id: "alpha".into() }),
        ("reconnect", false, || Command::Reconnect {
            id: "alpha".into(),
        }),
        ("remove", false, || Command::RemoveProfile {
            id: "alpha".into(),
        }),
        ("disconnect-all", true, || Command::DisconnectAll {}),
        ("quit", true, || Command::Quit {}),
    ];
    for (name, everyone, build) in actions {
        let mut fx = Fx::new(&VPNS);
        fx.up(0);
        fx.up(1);
        actor_observe_request(&mut fx.base, build);
        fx.drop_vpn(0);
        fx.drop_vpn(1);
        fx.advance(secs(15));
        let expected: &[&str] = if everyone { &[] } else { &["bravo"] };
        assert_eq!(fx.cycles(), expected, "{name}");
        fx.expect_silence(name);
    }
}

/// `Connect` numa VPN já ligada não faz nada, então mantém o direito. Na
/// espera ele toma o lugar dela: sai um Connect só, o da pessoa.
#[test]
fn reconnect_connect_keeps_the_right_of_a_vpn_that_is_up() {
    let connect = |fx: &mut Fx| {
        fx.command(|| Command::Connect { id: "alpha".into() })
            .expect("connect aceito")
    };
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    connect(&mut fx);
    assert_eq!(fx.generation(0), 1, "nada é enviado com a VPN ligada");
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(15));

    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    connect(&mut fx);
    assert_eq!(fx.generation(0), 2, "o Connect da pessoa saiu");
    fx.expect_silence("o Connect da pessoa está em andamento");
    fx.drop_vpn(0);
    fx.expect_silence("a tentativa da pessoa falhou");
    assert_eq!(fx.generation(0), 2, "um Connect só");

    // Pedido recusado na espera: a interrupção do actor já acabou com ela.
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    actor_observe_request(&mut fx.base, || Command::Connect { id: "alpha".into() });
    fx.expect_silence("a pessoa pediu para conectar");
}

/// Snapshot do helper depois de salvar: todos caídos na geração 1.
fn saved_snapshot(id: String, vpns: &[(&str, &str)]) -> Message {
    Message::Snapshot {
        id,
        protocol_version: protocol::VERSION,
        version: crate::identifiers::COMPONENT_VERSION.into(),
        build: None,
        profiles: vpns
            .iter()
            .map(|(id, kind)| fixture_profile(id, kind))
            .collect(),
        connections: vpns
            .iter()
            .map(|(id, _)| protocol::TunnelStatus {
                id: (*id).into(),
                generation: 1,
                state: State::Dropped,
                failures: 0,
                cleaning: false,
                failure: None,
            })
            .collect(),
    }
}

/// A queda que chega depois da interrupção do `SaveProfile` e antes do
/// `poll` de quem salva: a espera nasce com a edição já pedida.
fn drop_while_saving(fx: &mut Fx, kind: &'static str) {
    fx.base
        ._messages
        .send(Message::Changed {
            profile_id: "alpha".into(),
            generation: 1,
            state: State::Dropped,
            failures: 0,
            cleaning: false,
            failure: None,
            test: None,
        })
        .unwrap();
    actor_observe_request(&mut fx.base, || Command::SaveProfile {
        profile: fixture_profile("alpha", kind),
        ovpn_config: None,
    });
}

/// O perfil que vira `Ovpn` com a espera aberta nunca é religado: sairia um
/// pedido no celular que ninguém fez. A espera termina com um aviso só.
#[test]
fn reconnect_wait_of_a_profile_that_became_a_token_vpn_only_notifies() {
    for overdue in [false, true] {
        let mut fx = Fx::new(&[("alpha", "ssl")]);
        fx.up(0);
        drop_while_saving(&mut fx, "ovpn");
        fx.base.broker.poll();
        assert_eq!(fx.state(0), State::Dropped);
        if overdue {
            fx.advance(secs(15));
        }
        fx.base.broker.cleanup_probe = Some([("alpha".to_string(), 1)].into());
        fx.base
            .broker
            .receive(saved_snapshot(
                protocol::CLEANUP_ACK_SNAPSHOT_ID.into(),
                &[("alpha", "ovpn")],
            ))
            .unwrap();
        fx.base.drain();
        assert_eq!(
            fx.base.broker.connections["alpha"].view.profile.kind,
            VpnKind::Ovpn
        );
        fx.expect_silence("a VPN agora usa token");
        fx.drop_vpn(0);
        fx.expect_silence("queda repetida");
        assert_eq!(
            fx.base.broker.connections["alpha"].policy.redial.due(),
            None,
            "a espera terminou"
        );
        let ids: Vec<_> = fx.base.notifier.sent().into_iter().map(|n| n.id).collect();
        assert_eq!(ids, ["alpha-1-drop-approval"], "vencida={overdue}");
    }
}

/// Perfil em edição com a espera vencida: não envia, não gasta a tentativa e
/// não segura a vez da outra VPN, que venceu depois. A edição passa pelo
/// `begin_admin` real. O prazo acima de 120 s é recusado pelo cliente da
/// administração antes de criar processo, e a edição fica aberta até o
/// snapshot de confirmação. No macOS o cliente exige o componente instalado.
#[cfg(target_os = "linux")]
#[test]
fn reconnect_profile_being_edited_holds_only_its_own_wait() {
    let vpns = [("alpha", "ssl"), ("bravo", "ssl")];
    let mut fx = Fx::new(&vpns);
    fx.up(0);
    fx.up(1);
    drop_while_saving(&mut fx, "ssl");
    fx.base
        .broker
        .begin_admin(
            Command::SaveProfile {
                profile: fixture_profile("alpha", "ssl"),
                ovpn_config: None,
            },
            crate::localization::Locale::PtBr,
            Instant::now() + secs(600),
        )
        .expect("a VPN já caiu: a edição começa");
    let until = Instant::now() + secs(20);
    let refresh = loop {
        fx.base.broker.poll();
        if let Some(request) = fx.base.drain().pop() {
            assert!(matches!(request.command, protocol::Command::Snapshot {}));
            break request.id;
        }
        assert!(Instant::now() < until, "a edição não pediu o snapshot");
        std::thread::sleep(TICK);
    };
    assert!(fx.base.broker.editing("alpha"));

    fx.advance(secs(1));
    fx.drop_vpn(1);
    fx.advance(secs(15));
    assert_eq!(fx.cycles(), ["bravo"], "bravo não espera a edição de alpha");
    fx.expect_silence("alpha em edição");
    assert_eq!(fx.state(0), State::Dropped);

    fx.base
        .broker
        .receive(saved_snapshot(refresh, &vpns))
        .unwrap();
    fx.base.broker.poll();
    fx.base.drain();
    assert!(!fx.base.broker.editing("alpha"));
    assert_eq!(fx.cycles(), ["alpha"], "a espera vencida sai agora");
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(30));
}

/// [E1] Saída decidida que depois vence ou falha: o app fica aberto e a VPN
/// que já estava caída não volta sozinha. Só pedir a saída não cancela.
#[test]
fn reconnect_decided_quit_that_fails_ends_the_wait_of_a_dropped_vpn() {
    let late = || Instant::now() + secs(30);
    for external in [false, true] {
        for unsent in [false, true] {
            let why = format!("externa={external} envio-falhou={unsent}");
            let mut fx = Fx::new(&VPNS);
            fx.up(0);
            fx.drop_vpn(0);
            fx.up(1);
            let kept =
                unsent.then(|| std::mem::replace(&mut fx.base.requests, mpsc::sync_channel(1).1));
            drop(kept);
            let started = if external {
                fx.base.broker.begin_external_quit(late())
            } else {
                fx.base.broker.begin_quit(Some(&["bravo".into()]), late())
            };
            fx.base.drain();
            if unsent {
                assert_eq!(started, Err("backend_unavailable"), "{why}");
            } else {
                let Ok(QuitProgress::Waiting(pending)) = started else {
                    panic!("{why}: a saída devia esperar o desligamento");
                };
                assert!(
                    fx.base.broker.poll_quit(&pending, Instant::now()).is_err(),
                    "{why}: a saída venceu"
                );
            }
            assert_eq!(
                fx.base.broker.connections["alpha"].policy.redial.due(),
                None,
                "{why}"
            );
            fx.expect_silence(&why);
            assert!(fx.base.notifier.sent().is_empty(), "{why}: sem aviso");
        }
    }

    // Sem VPN ligada a saída não pede confirmação: espera a limpeza.
    let mut fx = Fx::new(&VPNS);
    let failure = note(Code::BackendFailure, Step::Health);
    fx.up(0);
    fx.helper(0, State::Dropped, true, failure.clone());
    let started = fx.base.broker.begin_quit(None, late());
    assert!(matches!(started, Ok(QuitProgress::Waiting(_))));
    fx.helper(0, State::Dropped, false, failure);
    fx.expect_silence("saindo durante a limpeza");

    // Controle: pedir, sem confirmar a lista certa, mantém a espera.
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.up(1);
    for confirmed in [None, Some(["alpha".to_string()])] {
        let asked = fx
            .base
            .broker
            .begin_quit(confirmed.as_ref().map(|ids| &ids[..]), late());
        assert!(matches!(asked, Ok(QuitProgress::NeedsConfirmation(_))));
    }
    fx.expect_attempt_after(0, secs(15));
}

/// [A5] Desligar todas, sair e desligar a preferência acabam com todas as
/// esperas; ligar a preferência com a VPN já caída não religa.
#[test]
fn reconnect_global_action_ends_every_wait() {
    type Build = fn() -> Command;
    let actions: [(&str, Build); 3] = [
        ("disconnect-all", || Command::DisconnectAll {}),
        ("quit", || Command::Quit {}),
        ("preference-off", || Command::SetPreferences {
            preferences: fixture_preferences(true, false),
        }),
    ];
    for (name, build) in actions {
        let mut fx = Fx::new(&VPNS);
        for vpn in [0, 1] {
            fx.up(vpn);
            fx.drop_vpn(vpn);
        }
        actor_observe_request(&mut fx.base, build);
        fx.command(|| Command::SetPreferences {
            preferences: fixture_preferences(true, true),
        })
        .unwrap();
        fx.expect_silence(name);
        assert!(fx.base.notifier.sent().is_empty(), "{name}: sem aviso");
    }
}

/// Sair pelo caminho tipado chega ao broker só em `finalize_quit`.
#[test]
fn reconnect_finished_quit_ends_every_wait_without_a_notice() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.base.broker.finalize_quit();
    fx.expect_silence("o app saiu");
    assert!(fx.base.notifier.sent().is_empty());
}

/// Com a preferência desligada na queda nada muda, e ligar depois não
/// religa. Desligar e ligar com a VPN de pé mantém o direito.
#[test]
fn reconnect_preference_is_read_when_the_vpn_drops() {
    let set = |fx: &mut Fx, reconnect: bool| {
        fx.command(|| Command::SetPreferences {
            preferences: fixture_preferences(true, reconnect),
        })
        .unwrap();
    };
    let mut fx = Fx::new(&VPNS);
    set(&mut fx, false);
    for vpn in [0, TOKEN] {
        fx.up(vpn);
        fx.drop_vpn(vpn);
    }
    set(&mut fx, true);
    fx.expect_silence("já estava caída");
    assert!(fx.base.notifier.sent().is_empty(), "nada muda desligado");

    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    set(&mut fx, false);
    set(&mut fx, true);
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(15));
}

/// Avisos sob a preferência `notify`: desligada, a política para em silêncio.
#[test]
fn reconnect_drop_notices_follow_the_notify_preference() {
    let mut fx = Fx::new(&VPNS);
    fx.command(|| Command::SetPreferences {
        preferences: fixture_preferences(false, true),
    })
    .unwrap();
    fx.up(TOKEN);
    fx.drop_vpn(TOKEN);
    fx.up(0);
    fx.helper(0, State::CredentialsRejected, false, None);
    fx.expect_silence("parou");
    assert!(fx.base.notifier.sent().is_empty());

    // Desligar antes da entrega revoga o aviso já enfileirado.
    let mut fx = Fx::new(&VPNS);
    fx.up(TOKEN);
    fx.drop_vpn(TOKEN);
    for notify in [false, true] {
        fx.command(|| Command::SetPreferences {
            preferences: fixture_preferences(notify, true),
        })
        .unwrap();
    }
    fx.expect_silence("aviso revogado");
    assert!(fx.base.notifier.sent().is_empty());
}

/// O comando que chega enquanto o Connect automático é enviado cancela o
/// envio; a espera continua vencida até a interrupção acabar com ela.
#[test]
fn reconnect_command_during_the_automatic_send_wins() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.advance(secs(15));
    assert!(fx.cycle(Current::CancelAfterStart).is_empty());
    assert_eq!(fx.state(0), State::Dropped);
    fx.command(|| Command::Disconnect { id: "alpha".into() })
        .unwrap();
    fx.helper(0, State::Off, false, None);
    fx.expect_silence("a pessoa desligou");

    // Controle: sem comando, o envio cancelado não gasta a tentativa.
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.advance(secs(15));
    assert!(fx.cycle(Current::CancelAfterStart).is_empty());
    assert_eq!(fx.cycles(), ["alpha"]);
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(30));
}

/// Uma nota lida pelo `poll` do próprio dispatch não devolve o direito: a
/// interrupção veio antes dela, e o comando vale.
#[test]
fn reconnect_connected_note_before_the_toggle_does_not_restore_the_right() {
    let mut fx = Fx::new(&VPNS);
    fx.command(|| Command::Connect { id: "alpha".into() })
        .unwrap();
    fx.base
        ._messages
        .send(Message::Changed {
            profile_id: "alpha".into(),
            generation: 1,
            state: State::Connected,
            failures: 0,
            cleaning: false,
            failure: None,
            test: None,
        })
        .unwrap();
    fx.command(|| Command::Toggle { id: "alpha".into() })
        .unwrap();
    assert_eq!(fx.state(0), State::Disconnecting);
    fx.drop_vpn(0);
    fx.expect_silence("a pessoa desligou");
}

/// O comando recusado também vale quando a nota só chega no `poll` dele.
#[test]
fn reconnect_refused_toggle_ends_the_right_it_just_read() {
    for dropped in [false, true] {
        let mut fx = Fx::new(&VPNS);
        fx.command(|| Command::Connect { id: "alpha".into() })
            .unwrap();
        let mut states = vec![State::Connected];
        states.extend(dropped.then_some(State::Dropped));
        for state in states {
            fx.base
                ._messages
                .send(Message::Changed {
                    profile_id: "alpha".into(),
                    generation: 1,
                    state,
                    failures: 0,
                    cleaning: false,
                    failure: None,
                    test: None,
                })
                .unwrap();
        }
        // Canal de pedidos fechado: o helper não recebe o comando.
        fx.base.requests = mpsc::sync_channel(1).1;
        let refused = fx.command(|| Command::Toggle { id: "alpha".into() });
        assert_eq!(refused.err(), Some("backend_unavailable"));
        if !dropped {
            fx.drop_vpn(0);
        }
        assert_eq!(fx.state(0), State::Dropped);
        assert_eq!(
            fx.base.broker.connections["alpha"].policy.redial.due(),
            None,
            "a pessoa mandou outra coisa"
        );
    }
}

/// O Connect que nem sai do app conta como tentativa e espera a seguinte.
#[test]
fn reconnect_unsent_attempt_spends_its_turn() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    let open = std::mem::replace(&mut fx.base.requests, mpsc::sync_channel(1).1);
    drop(open);
    for wait in WAITS {
        fx.advance(secs(wait) - TICK);
        let before = fx.base.broker.connections["alpha"].policy.redial.due();
        fx.cycles();
        assert_eq!(
            fx.base.broker.connections["alpha"].policy.redial.due(),
            before,
            "antes da hora nada muda"
        );
        fx.advance(TICK);
        fx.cycles();
    }
    assert_eq!(fx.state(0), State::Dropped);
    let ids: Vec<_> = fx.base.notifier.sent().into_iter().map(|n| n.id).collect();
    assert_eq!(ids, ["alpha-1-drop-gave-up"], "dez tentativas e um aviso");
}

/// Desligar recusado pelo helper devolve o `Connected` de antes, que não é
/// um novo `Connected`: a queda seguinte não religa.
#[test]
fn reconnect_refused_disconnect_does_not_restore_the_right() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.command(|| Command::Disconnect { id: "alpha".into() })
        .unwrap();
    fx.reply(0, Some(Code::BackendFailure));
    assert_eq!(fx.state(0), State::Connected);
    fx.command(|| Command::GetSnapshot {}).unwrap();
    fx.drop_vpn(0);
    fx.expect_silence("a pessoa pediu para desligar");
}

/// Decisão 4: limpeza em andamento segura o envio sem gastar tentativa.
#[test]
fn reconnect_drop_waits_for_the_network_cleanup() {
    let mut fx = Fx::new(&VPNS);
    let failure = note(Code::BackendFailure, Step::Health);
    fx.up(0);
    fx.helper(0, State::Dropped, true, failure.clone());
    fx.expect_silence("limpeza em andamento");
    fx.helper(0, State::Dropped, false, failure);
    assert_eq!(fx.cycles(), ["alpha"], "a espera já tinha vencido");
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(30));
}

/// Decisão 4: `ProfileBusy` espera de novo sem gastar tentativa, na nota e
/// na recusa do pedido; outra recusa conta, e a definitiva para.
#[test]
fn reconnect_busy_profile_waits_without_spending_an_attempt() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    for _ in 0..12 {
        fx.expect_attempt_after(0, secs(15));
        fx.helper(
            0,
            State::Dropped,
            false,
            note(Code::ProfileBusy, Step::Profile),
        );
        fx.expect_attempt_after(0, secs(15));
        fx.reply(0, Some(Code::ProfileBusy));
        assert_eq!(fx.state(0), State::Dropped);
    }
    fx.expect_attempt_after(0, secs(15));
    fx.reply(0, Some(Code::BackendFailure));
    fx.expect_attempt_after(0, secs(30));
    fx.reply(0, Some(Code::InvalidSecret));
    fx.expect_silence("recusa definitiva");
    assert_eq!(fx.notices("drop-gave-up"), 1);
}

/// Sem nota no `Dropped`, o código só vem no `Failed` do pedido aceito.
#[test]
fn reconnect_drop_failed_reply_brings_the_permanent_code() {
    for (error, repeats) in [
        (Code::PermissionDenied, false),
        (Code::BackendFailure, true),
    ] {
        let mut fx = Fx::new(&VPNS);
        fx.up(0);
        fx.drop_vpn(0);
        fx.expect_attempt_after(0, secs(15));
        fx.reply(0, None);
        fx.helper(0, State::Dropped, false, None);
        fx.reply(0, Some(error));
        if repeats {
            fx.expect_attempt_after(0, secs(30));
        } else {
            fx.expect_silence("senha recusada");
        }
        assert_eq!(fx.notices("drop-gave-up"), usize::from(!repeats));
    }
}

/// [A7] Notas de uma geração velha não contam, não zeram e não disparam.
#[test]
fn reconnect_old_generation_notes_change_nothing() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.expect_attempt_after(0, secs(15));
    assert_eq!(fx.generation(0), 2);
    let failure = note(Code::BackendFailure, Step::Health);
    fx.helper_at(0, 1, State::Dropped, false, failure.clone());
    fx.expect_silence("a tentativa atual não terminou");
    fx.drop_vpn(0);
    fx.helper_at(0, 1, State::Connected, false, None);
    fx.helper_at(0, 1, State::CredentialsRejected, false, None);
    fx.expect_attempt_after(0, secs(30));
    assert!(fx.base.notifier.sent().is_empty());
}

/// Decisão 2: o túnel sem resposta que termina também é uma queda, antes ou
/// depois da reconexão automática dos 3 testes.
#[test]
fn reconnect_unresponsive_tunnel_that_ends_is_a_drop() {
    for failures in [2, 3] {
        let mut fx = Fx::new(&VPNS);
        fx.up(0);
        fx.base.unresponsive(0, 1, failures);
        assert_eq!(fx.cycles().len(), usize::from(failures == 3));
        fx.drop_vpn(0);
        fx.expect_attempt_after(0, secs(15));
        assert_eq!(fx.notices("drop-gave-up"), 0);
    }
}

/// Helper perdido durante a espera: para, com um aviso entregue mesmo sem
/// helper. Com a VPN de pé não havia espera: nenhum aviso novo.
#[test]
fn reconnect_lost_helper_ends_the_wait_with_one_notice() {
    let mut fx = Fx::new(&VPNS);
    fx.up(0);
    fx.drop_vpn(0);
    fx.up(1);
    fx.base.broker.lost(false);
    fx.expect_silence("helper perdido");
    let ids: Vec<_> = fx.base.notifier.sent().into_iter().map(|n| n.id).collect();
    assert_eq!(ids, ["alpha-1-drop-gave-up"]);
}

// ---------------------------------------------------------------------------
// Propriedade: o cartão escrito como um livro-caixa por perfil, comparado com
// o que o broker envia e avisa.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum End {
    Passing,
    Timeout,
    /// `BackendFailure` em `Tunnel`: no IPsec pode ser senha recusada.
    Ambiguous,
    Busy,
    Rejected,
    Untrusted,
}

#[derive(Clone, Debug)]
enum Step157 {
    /// Connect manual e `Connected`, se o perfil não estiver conectado.
    Up(usize),
    /// Conecta e cai: a espera começa, no meio das outras ações.
    Fall(usize),
    /// Cai, espera e tenta: deixa a tentativa em andamento.
    Attempt(usize),
    /// `Connected` na geração atual, sem ação manual.
    Arrive(usize),
    /// Fim da sessão ou da tentativa, na geração atual.
    Ends(usize, End),
    /// Nota da geração anterior: `Connected` ou `Dropped`.
    Stale(usize, bool),
    Advance(u64),
    /// Ciclos ociosos; falso cancela cada envio no meio.
    Idle(bool),
    Manual(usize, ManualCommand),
    Reconnect(bool),
    /// Salva a senha do perfil.
    Save(usize),
    /// Várias rodadas: vence a espera, tenta e termina de novo assim.
    Rounds(usize, usize, End),
    /// Conecta office, cai e repete falhas ambíguas.
    Refusals(usize),
    /// Conecta, cai e termina a tentativa de um jeito que não se repete.
    Fatal(usize, End),
}

#[derive(Clone, Copy, Debug)]
enum Book {
    /// Sem direito de religar.
    Closed,
    Working,
    Down {
        since: Instant,
        tries: usize,
    },
    Attempt {
        tries: usize,
    },
}

struct Ledger {
    books: [Book; 4],
    /// Tentativas ambíguas de office desde o último `Connected`.
    refused: usize,
    reconnect: bool,
    gave_up: usize,
    approvals: usize,
}

impl Ledger {
    fn connected(&mut self, vpn: usize) {
        self.books[vpn] = Book::Working;
        if vpn == OFFICE {
            self.refused = 0;
        }
    }

    fn ends(&mut self, vpn: usize, end: End, now: Instant) {
        let (first, tries) = match self.books[vpn] {
            Book::Closed => return,
            Book::Working => (true, 0),
            Book::Attempt { tries } => (true, tries),
            Book::Down { tries, .. } => (false, tries),
        };
        if vpn == TOKEN {
            self.books[vpn] = Book::Closed;
            self.approvals += usize::from(self.reconnect);
            return;
        }
        if !self.reconnect {
            self.books[vpn] = Book::Closed;
            return;
        }
        let attempt = matches!(self.books[vpn], Book::Attempt { .. });
        if vpn == OFFICE && attempt && matches!(end, End::Ambiguous) {
            self.refused += 1;
        }
        let tries = match end {
            End::Ambiguous if vpn == OFFICE && attempt && self.refused == 3 => {
                self.books[vpn] = Book::Closed;
                self.gave_up += 1;
                return;
            }
            End::Rejected | End::Untrusted => {
                self.books[vpn] = Book::Closed;
                self.gave_up += 1;
                return;
            }
            _ if !first => return,
            End::Busy => tries.max(1) - 1,
            End::Passing | End::Timeout | End::Ambiguous => tries,
        };
        self.books[vpn] = if tries == 10 {
            self.gave_up += 1;
            Book::Closed
        } else {
            Book::Down { since: now, tries }
        };
    }

    fn due(&self, now: Instant) -> Vec<usize> {
        (0..4)
            .filter(|vpn| {
                matches!(self.books[*vpn], Book::Down { since, tries }
                    if now >= since + secs(WAITS[tries]))
            })
            .collect()
    }
}

fn end(fx: &mut Fx, vpn: usize, end: End) {
    let (state, failure) = match end {
        End::Passing => (State::Dropped, note(Code::BackendFailure, Step::Health)),
        End::Timeout => (
            State::GatewayTimeout,
            note(Code::BackendFailure, Step::Tunnel),
        ),
        End::Ambiguous => (State::Dropped, note(Code::BackendFailure, Step::Tunnel)),
        End::Busy => (State::Dropped, note(Code::ProfileBusy, Step::Profile)),
        End::Rejected => (
            State::CredentialsRejected,
            note(Code::BackendFailure, Step::Tunnel),
        ),
        End::Untrusted => (
            State::Dropped,
            note(Code::UntrustedConfiguration, Step::Profile),
        ),
    };
    fx.helper(vpn, state, false, failure);
}

fn apply(fx: &mut Fx, book: &mut Ledger, cx: &mut PropCx, step: &Step157) {
    let now = fx.base.broker.test_now.unwrap();
    match step {
        Step157::Up(vpn) => {
            if fx.state(*vpn) == State::Connected {
                return;
            }
            if fx.state(*vpn) == State::Disconnecting {
                fx.helper(*vpn, State::Off, false, None);
            }
            fx.up(*vpn);
            book.connected(*vpn);
        }
        Step157::Arrive(vpn) => {
            let state = fx.state(*vpn);
            if !state.active() || state == State::Connected {
                return;
            }
            if matches!(book.books[*vpn], Book::Attempt { .. }) {
                cx.collect("tentativa-conectou");
            }
            fx.helper(*vpn, State::Connected, false, None);
            book.connected(*vpn);
        }
        Step157::Ends(vpn, kind) => {
            // O helper só anuncia um fim do que ele tinha em andamento; um fim
            // repetido na mesma geração também é aceito.
            if matches!(fx.state(*vpn), State::Off | State::Disconnecting) {
                return;
            }
            if !matches!(book.books[*vpn], Book::Closed) {
                cx.collect(match kind {
                    End::Passing | End::Timeout => "queda-passageira",
                    End::Ambiguous if *vpn == OFFICE => "falha-ambigua",
                    End::Ambiguous => "queda-passageira",
                    End::Busy => "perfil-ocupado",
                    End::Rejected | End::Untrusted => "falha-definitiva",
                });
                if *vpn == TOKEN {
                    cx.collect("queda-com-token");
                }
            }
            end(fx, *vpn, *kind);
            let refused = book.refused;
            book.ends(*vpn, *kind, now);
            if refused == 2 && book.refused == 3 {
                cx.collect("terceira-ambigua");
            }
        }
        Step157::Stale(vpn, connected) => {
            let generation = fx.generation(*vpn);
            if generation == 0 {
                return;
            }
            cx.collect("nota-velha");
            let state = if *connected {
                State::Connected
            } else {
                State::Dropped
            };
            fx.helper_at(*vpn, generation - 1, state, false, None);
        }
        Step157::Advance(seconds) => fx.advance(secs(*seconds)),
        Step157::Idle(true) => {
            let expected = book.due(now);
            let mut sent = fx.cycles();
            sent.sort();
            let names: Vec<String> = expected.iter().map(|v| fx.ids[*v].to_string()).collect();
            prop_assert_eq!(&sent, &names, "envia-so-o-que-venceu: {:?}", book.books);
            for vpn in expected {
                cx.collect("connect-automatico");
                if let Book::Down { tries, .. } = book.books[vpn] {
                    if tries >= 4 {
                        cx.collect("quinta-tentativa-ou-mais");
                    }
                    book.books[vpn] = Book::Attempt { tries: tries + 1 };
                }
            }
        }
        Step157::Idle(false) => {
            for _ in 0..4 {
                let sent = fx.cycle(Current::CancelAfterStart);
                prop_assert!(sent.is_empty(), "envio-cancelado-nao-sai: {sent:?}");
            }
        }
        Step157::Manual(vpn, command) => {
            let targets = if matches!(command, ManualCommand::DisconnectAll) {
                0..4
            } else {
                *vpn..*vpn + 1
            };
            for target in targets {
                if matches!(book.books[target], Book::Down { .. }) {
                    cx.collect("acao-manual-na-espera");
                }
                if matches!(
                    (command, book.books[target]),
                    (ManualCommand::Connect, Book::Working)
                ) {
                    cx.collect("connect-ja-ligada");
                    continue;
                }
                book.books[target] = Book::Closed;
            }
            let id = fx.ids[*vpn];
            let _ = fx.command(|| match command {
                ManualCommand::Connect => Command::Connect { id: id.into() },
                ManualCommand::Disconnect => Command::Disconnect { id: id.into() },
                ManualCommand::Toggle => Command::Toggle { id: id.into() },
                ManualCommand::Reconnect => Command::Reconnect { id: id.into() },
                _ => Command::DisconnectAll {},
            });
        }
        Step157::Reconnect(on) => {
            fx.command(|| Command::SetPreferences {
                preferences: fixture_preferences(true, *on),
            })
            .unwrap();
            book.reconnect = *on;
            if !on {
                for entry in &mut book.books {
                    if !matches!(entry, Book::Working) {
                        *entry = Book::Closed;
                    }
                }
            }
        }
        Step157::Fall(vpn) => {
            for step in [Step157::Up(*vpn), Step157::Ends(*vpn, End::Passing)] {
                apply(fx, book, cx, &step);
            }
        }
        Step157::Attempt(vpn) => {
            for step in [
                Step157::Fall(*vpn),
                Step157::Advance(15),
                Step157::Idle(true),
            ] {
                apply(fx, book, cx, &step);
            }
        }
        Step157::Save(vpn) => {
            match book.books[*vpn] {
                Book::Working => cx.collect("salvou-ligada"),
                Book::Closed => {}
                Book::Down { .. } | Book::Attempt { .. } => {
                    cx.collect("salvou-na-espera");
                    book.books[*vpn] = Book::Closed;
                }
            }
            let id = fx.ids[*vpn];
            let saved = fx.command(|| Command::SaveSecrets {
                id: id.into(),
                password: "fixture-secret".into(),
                psk: if *vpn == OFFICE { "fixture-psk" } else { "" }.into(),
            });
            // O perfil com token não tem senha para salvar: é recusado.
            prop_assert_eq!(saved.is_ok(), *vpn != TOKEN, "senha-salva");
        }
        Step157::Refusals(rounds) => {
            for step in [
                Step157::Fall(OFFICE),
                Step157::Rounds(OFFICE, *rounds, End::Ambiguous),
            ] {
                apply(fx, book, cx, &step);
            }
        }
        Step157::Fatal(vpn, kind) => {
            for step in [Step157::Attempt(*vpn), Step157::Ends(*vpn, *kind)] {
                apply(fx, book, cx, &step);
            }
        }
        Step157::Rounds(vpn, rounds, kind) => {
            for _ in 0..*rounds {
                for step in [
                    Step157::Advance(300),
                    Step157::Idle(true),
                    Step157::Ends(*vpn, *kind),
                ] {
                    apply(fx, book, cx, &step);
                }
            }
        }
    }
}

fn step_gen() -> Gen<Step157> {
    let vpn = || gens::usize_range(0..=3);
    let ends = gens::frequency([
        (4, gens::constant(End::Passing)),
        (2, gens::constant(End::Timeout)),
        (4, gens::constant(End::Ambiguous)),
        (2, gens::constant(End::Busy)),
        (1, gens::constant(End::Rejected)),
        (1, gens::constant(End::Untrusted)),
    ]);
    let manual = gens::one_of([
        gens::constant(ManualCommand::Connect),
        gens::constant(ManualCommand::Disconnect),
        gens::constant(ManualCommand::Toggle),
        gens::constant(ManualCommand::Reconnect),
        gens::constant(ManualCommand::DisconnectAll),
    ]);
    gens::frequency([
        (4, vpn().map(Step157::Up)),
        (6, vpn().map(Step157::Fall)),
        (5, vpn().map(Step157::Attempt)),
        (5, vpn().map(Step157::Arrive)),
        (
            8,
            gens::tuple((vpn(), ends)).map(|(vpn, end)| Step157::Ends(vpn, end)),
        ),
        (
            2,
            gens::tuple((vpn(), gens::bool())).map(|(vpn, up)| Step157::Stale(vpn, up)),
        ),
        (
            6,
            gens::one_of([1, 14, 15, 30, 60, 120, 300].map(gens::constant)).map(Step157::Advance),
        ),
        (
            7,
            gens::frequency([(5, gens::constant(true)), (1, gens::constant(false))])
                .map(Step157::Idle),
        ),
        (
            8,
            gens::tuple((vpn(), manual)).map(|(vpn, command)| Step157::Manual(vpn, command)),
        ),
        (
            1,
            gens::frequency([(2, gens::constant(true)), (1, gens::constant(false))])
                .map(Step157::Reconnect),
        ),
        (
            4,
            gens::tuple((
                vpn(),
                gens::usize_range(1..=11),
                gens::one_of([End::Passing, End::Ambiguous].map(gens::constant)),
            ))
            .map(|(vpn, rounds, end)| Step157::Rounds(vpn, rounds, end)),
        ),
        (6, vpn().map(Step157::Save)),
        (4, gens::usize_range(1..=4).map(Step157::Refusals)),
        (
            3,
            gens::tuple((
                vpn(),
                gens::one_of([End::Rejected, End::Untrusted].map(gens::constant)),
            ))
            .map(|(vpn, end)| Step157::Fatal(vpn, end)),
        ),
    ])
}

#[tear_pbt::test]
fn tear_reconnect_after_drop() {
    property(gens::vec(step_gen(), 6..=24), |cx, steps| {
        let mut fx = Fx::new(&VPNS);
        let mut book = Ledger {
            books: [Book::Closed; 4],
            refused: 0,
            reconnect: true,
            gave_up: 0,
            approvals: 0,
        };
        for step in &steps {
            apply(&mut fx, &mut book, cx, step);
            // Entrega o que está na fila sem mexer nas esperas: o envio é
            // cancelado, o aviso não.
            for _ in 0..4 {
                let sent = fx.cycle(Current::CancelAfterStart);
                prop_assert!(sent.is_empty(), "envio-cancelado-nao-sai: {sent:?}");
            }
            prop_assert_eq!(
                fx.notices("drop-gave-up"),
                book.gave_up,
                "um-aviso-por-desistencia: {step:?}"
            );
            prop_assert_eq!(
                fx.notices("drop-approval"),
                book.approvals,
                "um-aviso-por-queda-com-token: {step:?}"
            );
        }
        if book.gave_up > 0 {
            cx.collect("desistiu");
        }
    })
    .check();
}
