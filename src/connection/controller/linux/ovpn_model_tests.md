# ovpn_model_tests — propriedade Tear do `OvpnAttempt` (Linux)

Propriedade `tear-pbt` (`#[tear_pbt::test]`) sobre a máquina de eventos do
`OvpnAttempt` do Linux (`process`/`phase`), alimentada por uma sequência
gerada de eventos do túnel (UP, Down, AwaitingApproval, Restarting{epoch},
Refused(Canceled), Connected) e de chamadas `ready()`/`healthy()`/`phase()`,
aplicada ao attempt real com os falsos `FakeNetwork`/`FakeTunnel` de
`ovpn_tests.rs`. A graça de reconexão é expirada recuando `reconnect_started`
para `Instant::now() - RECONNECT_GRACE`; o relógio de produção não é tocado.

Regra do oráculo (correção 1 do VPT-122): o valor esperado vem só da
sequência gerada e do que `FakeNetwork`/`FakeTunnel` observaram (configurações,
retiradas, holds) ou do resultado da própria chamada — nunca de campo mutável
do `OvpnAttempt` (`authenticated`, `config_withdrawn`, `down`,
`reconnect_started`, `phase`).

## Invariantes

- `recusa-devolve-erro`/`recusa-estado`/`recusa-classificacao`: um
  Refused(Canceled) drenado sempre devolve erro; o estado é
  `CredentialsRejected`; o código vem das configurações observadas — sem
  configuração alguma (o primeiro configure é um UP aplicado), a aprovação
  nunca chegou (`ApprovalNotReceived`); com UP aplicado, recusa de credencial
  (`InvalidSecret`).
- `hold-epoch`: o restart-hold só é liberado com o epoch de um Restarting
  entregue — nunca um contador local nem `epoch + 1`.
- `retirada-unica`/`retirada-observada`/`retirada-techo`: uma janela abre no
  primeiro Restarting depois de uma configuração aplicada e fecha quando uma
  configuração é aplicada de novo; dentro da janela há no máximo uma retirada
  de rota/DNS, e a última configuração observada é a retirada; as retiradas
  nunca excedem os Restarting entregues.
- `reaplica-apos-down`: depois de um Down (sem UP aplicado no meio), um UP
  drenado pelo caminho de saúde tem de chegar ao `FakeNetwork`.
- `graca-ativa`/`graca-expirada`: numa janela aberta, antes de expirar,
  `phase()` informa Reconnecting ou AwaitingApproval; depois de expirar, não
  informa mais.

## Como rodar

```sh
# rodada curta (perfil `pr`, 100 casos) — roda no job de CI que já cobre o módulo
cargo test --locked --lib tear_

# esta propriedade especificamente
cargo test --locked --lib connection::controller::linux::ovpn::model_tests

# rodada longa (perfil `nightly`, 1000 casos)
PBT_PROFILE=nightly cargo test --locked --lib tear_
```

## Defeito plantado (E5) e replay

Tirar o `|| self.down` da condição do UP em `process` (hoje
`if ready || self.down || self.config_withdrawn`) derruba
`reaplica-apos-down`. O contraexemplo mínimo encolhido (fixado com
`.example(...)` na propriedade, que roda primeiro):

```
[Act { ev: Some(Down), drain: Ready, expire: false },
 Act { ev: Some(Up), drain: Healthy, expire: false }]
```

Como o `.example` fixado reprova antes da busca aleatória, o Tear não emite
token `tpbt2_…`; a semente e a linha de replay que ele imprime (reproduzidas
uma vez com o defeito plantado):

```
PBT_SEED=438365740565035982 cargo test -p vpnt connection::controller::linux::ovpn::model_tests::tear_ovpn_attempt_progress -- --exact
```

(O token `tpbt2_VFB…` da rodada anterior vinha da busca aleatória pré-correção;
o `.example` fixado passou a ser o replay determinístico.)

`.tear-failures/` é local e ignorado pelo git; os contraexemplos fixados ficam
no teste.
