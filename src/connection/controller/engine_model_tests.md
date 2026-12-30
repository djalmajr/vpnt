# engine_model_tests — propriedades Tear do engine do controlador

Propriedades `tear-pbt` (sem threads) das duas regras do engine recortadas no
VPT-124, aplicadas em sequência gerada sobre as estruturas reais
(`ExitRequested`/`Deadline` e `Slot::worker_progress`/`dispatch`):

- `tear_exit_deadline_first_request_wins` — o primeiro pedido de saída vence:
  `at()` é carimbado no primeiro `ExitRequested::request` e nunca se move
  depois dele (pedidos e leituras repetidos não mudam o instante); o prazo é
  construído pelo caminho de produção (`Deadline::process` com
  `worker::CLEANUP_BUDGET`, como `RunOptions::new`), e o `Deadline` embrulha o
  mesmo pedido (`deadline.exit`), com budget e margin de produção. O teste
  comum `deadline_firing_total_is_budget_plus_margin_25s` fixa o contrato do
  disparo: primeiro pedido + `CLEANUP_BUDGET` + `DEADLINE_MARGIN` = 25 s
  (a ação `_exit` só roda no `watch`, que nenhum dos dois chama).
- `tear_slot_publishes_only_current_generation` — o slot publica só o
  progresso da geração atual: progresso de worker velho não chega ao slot nem
  o escreve; o progresso da geração atual nunca se perde (a terceira falha
  incluída); todo comando admitido é conferido contra a resposta real do
  dispatch (`Accepted` + `Changed` com a geração movida); comando na geração
  do próprio slot é rejeitado (`InvalidRequest`, uma resposta, nada escrito);
  e o apply é o `Slot::apply_progress` de produção — os campos aplicados são
  os publicados, e o estado `CleanupUnconfirmed` viaja sem a nota.

A única thread é o stand-in inerte de `Finished` que `Worker.thread` exige
(`ScopedJoinHandle` só existe via `Scope::spawn`; o mesmo stand-in que
`engine/dispatch_tests.rs` já usa). Concorrência real (o loop do engine com as
threads do worker) saiu deste arquivo para `engine_race_tests.rs`
(`tear_engine_two_emitters`): duas threads emissoras atrás de uma barreira,
uma `Factory` falsa com ordem global de `create`/`start`/`cleanup`, e as
invariantes de uma tentativa viva por perfil, de uma resposta por comando e de
publicação só da geração atual. A intercalação das threads não se repete
a partir da semente: a semente fixa os roteiros e as falhas, e a falha
imprime a ordem global registrada, que é o que permite entender o caso.

Fora do escopo segue: duas threads de worker do mesmo perfil ao mesmo tempo
(nunca ocorrem — o laço só lança com `slot.worker` vazio), e a busca longa
desse teste (`PBT_MAX_RUNS`), que é da suíte, não deste arquivo.

## Como rodar

```sh
cargo test --locked --lib engine_model_tests   # as duas propriedades (perfil pr, 100 casos)
cargo test --locked --lib tear_                # todas as propriedades tear do repo
PBT_PROFILE=nightly cargo test --locked --lib engine_model_tests   # rodada longa (1000 casos)
```

## Defeito plantado (E3) e replay

Plantar gravar `at` a cada pedido — em `ExitRequested::request`
(`src/connection/controller/worker.rs`), tirar o `if at.is_none()` — faz a
propriedade falhar no contraexemplo mínimo `[Request, Request]` (o segundo
pedido move o instante do primeiro). O defeito foi revertido em seguida.

O contraexemplo está fixado com `.example(...)` na propriedade, então com o
defeito plantado ele falha pelo exemplo pinado antes de qualquer caso
aleatório: o relatório do Tear não emite token `tpbt2_…` para essa falha e
imprime a replay por semente:

```text
Replay seed: PBT_SEED=14730316817693749249 cargo test -p vpnt connection::controller::engine::engine_model_tests::tear_exit_deadline_first_request_wins -- --exact
```

O `.example` é o pin do defeito plantado; a semente acima reproduz a campanha
completa em que o exemplo falhou. `.tear-failures/` é local e ignorado pelo
git (`.gitignore`); falhas salvas reproduzem primeiro no `cargo test`
seguinte e são descartadas quando passam.