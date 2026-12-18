# ovpn_model_tests — propriedade Tear do `OvpnAttempt` (Linux)

Propriedade `tear-pbt` (`#[tear_pbt::test]`) sobre a máquina de eventos do
`OvpnAttempt` do Linux (`process`/`phase`), alimentada por uma sequência
gerada de eventos do túnel (UP, Down, AwaitingApproval, Restarting{epoch},
Refused(Canceled), Connected) e de chamadas `ready()`/`healthy()`/`phase()`,
aplicada ao attempt real com os falsos `FakeNetwork`/`FakeTunnel` de
`ovpn_tests.rs`. A graça de reconexão é expirada recuando `reconnect_started`
para `Instant::now() - RECONNECT_GRACE`; o relógio de produção não é tocado.

## Invariantes

- `recusa-estado`/`recusa-classificacao`: recusa cancelada antes do primeiro
  UP aplicado é `ApprovalNotReceived`; depois dele, `InvalidSecret`; o estado
  é sempre `CredentialsRejected`.
- `hold-epoch`: o restart-hold só é liberado com o epoch do `Restarting` que o
  abriu — nunca um contador local nem `epoch + 1`.
- `retirada-unica`/`retirada-techo`/`flag-retirada`: um Restarting retira
  rota e DNS no máximo uma vez por janela; as retiradas nunca excedem os
  Restarting entregues; `config_withdrawn` só fica true com a última config
  aplicada sendo a retirada.
- `reaplica-apos-down`: um UP drenado pelo caminho de saúde com `down` ativo
  reaplica a rede (braço `|| self.down`).
- `graca-expirada`: depois de expirar a graça, `phase()` não informa mais
  Reconnecting/AwaitingApproval da janela antiga.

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
`if ready || self.down || self.config_withdrawn`) derruba a invariante
`reaplica-apos-down`. O contraexemplo mínimo encolhido (fixado com
`.example(...)` na propriedade):

```
[Act { ev: Some(Down), drain: Ready, expire: false },
 Act { ev: Some(Up), drain: Healthy, expire: false }]
```

Token `tpbt2_…` e linha de replay que o reproduzem:

```
PBT_REPLAY=tpbt2_VFBCVAIAWns8GVL7UOEBAwFMY29ubmVjdGlvbjo6Y29udHJvbGxlcjo6bGludXg6Om92cG46Om1vZGVsX3Rlc3RzOjp0ZWFyX292cG5fYXR0ZW1wdF9wcm9ncmVzcwIzc3JjL2Nvbm5lY3Rpb24vY29udHJvbGxlci9saW51eC9vdnBuX21vZGVsX3Rlc3RzLnJzAxAzSylSLzI-AvG48bfjfUqOCwECAAECAAEGAAACAAACAAECAAECAAAGAAECAAACAAACAAwAAAsBAAsCAAUEAQQDAQIDAgEDAwECBQUEBgQDBgIDBwEDCAHIz356 cargo test -p vpnt connection::controller::linux::ovpn::model_tests::tear_ovpn_attempt_progress -- --exact
```

`.tear-failures/` é local e ignorado pelo git; o token fixado fica no teste.
