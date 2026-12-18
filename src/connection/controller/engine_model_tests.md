# engine_model_tests — propriedades Tear do engine do controlador

Propriedades `tear-pbt` (sem threads) das duas regras do engine recortadas no
VPT-124, aplicadas em sequência gerada sobre as estruturas reais
(`ExitRequested`/`Deadline` e `Slot::worker_progress`/`dispatch`):

- `tear_exit_deadline_first_request_wins` — o primeiro pedido de saída vence:
  `at()` é carimbado no primeiro `ExitRequested::request` e nunca se move
  depois dele (pedidos e leituras repetidos não mudam o instante); o
  `Deadline` do engine embrulha o mesmo pedido (`deadline.exit`), com budget e
  margin intactos.
- `tear_slot_publishes_only_current_generation` — o slot publica só o
  progresso da geração atual: progresso de worker velho não chega ao slot nem
  o escreve; o progresso da geração atual nunca se perde (a terceira falha
  incluída); comando na geração do próprio slot é rejeitado
  (`InvalidRequest`) e não escreve o slot.

A única thread é o stand-in inerte de `Finished` que `Worker.thread` exige
(`ScopedJoinHandle` só existe via `Scope::spawn`; o mesmo stand-in que
`engine/dispatch_tests.rs` já usa). Concorrência real (o loop do engine com as
threads do worker) fica fora — ver `## Open questions` do relatório do slice.

## Como rodar

```sh
cargo test --locked --lib engine_model_tests   # as duas propriedades (perfil pr, 100 casos)
cargo test --locked --lib tear_                # todas as propriedades tear do repo
PBT_PROFILE=nightly cargo test --locked --lib engine_model_tests   # rodada longa (1000 casos)
```

## Defeito plantado (E3) e replay

Plantar gravar `at` a cada pedido — em `ExitRequested::request`
(`src/connection/controller/worker.rs`), tirar o `if at.is_none()` — faz a
propriedade falhar e encolher para o contraexemplo mínimo
`[Request, Request]` (o segundo pedido move o instante do primeiro). O defeito
foi revertido em seguida; o contraexemplo está fixado com `.example(...)` na
propriedade.

Token gerado:

```text
tpbt2_VFBCVAIAt3meu04tdkMBAwFZY29ubmVjdGlvbjo6Y29udHJvbGxlcjo6ZW5naW5lOjplbmdpbmVfbW9kZWxfdGVzdHM6OnRlYXJfZXhpdF9kZWFkbGluZV9maXJzdF9yZXF1ZXN0X3dpbnMCL3NyYy9jb25uZWN0aW9uL2NvbnRyb2xsZXIvZW5naW5lX21vZGVsX3Rlc3RzLnJzAxDUO4q3WSGmm2i8PWLTVLrUBQECAAACAAECAAACAAACAAYAAAUBAAUCAAIDAQECAgIDAwGaxKBz
```

Linha de replay (reproduz o caso com o defeito plantado):

```sh
PBT_REPLAY=tpbt2_VFBCVAIAt3meu04tdkMBAwFZY29ubmVjdGlvbjo6Y29udHJvbGxlcjo6ZW5naW5lOjplbmdpbmVfbW9kZWxfdGVzdHM6OnRlYXJfZXhpdF9kZWFkbGluZV9maXJzdF9yZXF1ZXN0X3dpbnMCL3NyYy9jb25uZWN0aW9uL2NvbnRyb2xsZXIvZW5naW5lX21vZGVsX3Rlc3RzLnJzAxDUO4q3WSGmm2i8PWLTVLrUBQECAAACAAECAAACAAACAAYAAAUBAAUCAAIDAQECAgIDAwGaxKBz cargo test -p vpnt connection::controller::engine::engine_model_tests::tear_exit_deadline_first_request_wins -- --exact
```

`.tear-failures/` é local e ignorado pelo git (`.gitignore`); falhas salvas
reproduzem primeiro no `cargo test` seguinte e são descartadas quando passam.