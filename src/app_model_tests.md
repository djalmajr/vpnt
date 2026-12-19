# VPT-125 C4 — fila da demo e `Session` sob Tear (`app_model_tests.rs`)

`app_model_tests.rs` gera sequências curtas de ações (Connect, Disconnect,
Toggle, Reconnect, Probe, DisconnectAll pelo `dispatch_at` real; avanço do
relógio simulado; `snapshot_at`; `begin_quit` sem confirmação, com a
confirmação exata e com uma confirmação errada; `poll_quit`;
`advance_preview_quit`; e o relógio de prazo passado para depois de
`expires` — `ExpireDeadlineMidQuit` faz o relógio passar dentro de uma única
chamada de `begin_quit`) e as aplica ao `App` demo real, no próprio processo —
sem threads, sem relógio real, sem sleep e sem helper. O `Session` (`src/session.rs`) é
exercido através da fila: é ele que guarda geração e transições.

A costura de produção é só `App::deadline_clock` (`src/app.rs`): as três
checagens de prazo — `begin_quit`, o laço de confirmação e `poll_quit`, hoje
`src/app.rs:386`, `:415` e `:436` — leem esse ponteiro em vez de
`Instant::now`. Em produção ele é `Instant::now` (`App::default`), então o
comportamento não muda; os testes o apontam para um
relógio por *thread-local* que a ação `ExpireDeadline` move. A ação
`ExpireDeadlineMidQuit` ainda grava uma sequência de leituras nesse relógio
(igual *thread-local*, limpa no início de cada ação), para que uma chamada veja
o prazo passar entre a checagem de entrada e a checagem por alvo. O relógio
**simulado** (`now` de cada chamada) continua sendo o das schedules — as
conclusões agendadas não usam `deadline_clock`.

O oráculo é o contrato, não uma segunda implementação: cada asserção lê o que
o `Snapshot`, o resultado do quit e a própria agenda (`App::scheduled`)
expostos antes e depois de uma ação. A geração de cada perfil, ausente no
`Snapshot`, é lida do `Session` (`app.connections[..].session.generation()`),
o mesmo dado que `DemoPendingQuit::stops` carrega.

## Invariantes

Conferidas após cada ação da fila:

- `generation` de um perfil nunca diminui, e nenhuma entrada da agenda
  sobrevive à geração em que foi agendada;
- uma conclusão **stale** não muda nada: quando uma ação consome só entradas de
  uma geração mais velha, o estado e o log ficam exatamente como estavam (o
  `.example` fixado é `[Connect 0, Tick 50, Reconnect 0, Tick 650, Tick 50,
  Tick 350, Tick 50]`: as conclusões do primeiro connect caem na sessão do
  reconnect);
- no máximo uma operação em andamento por perfil: a mesma conclusão nunca é
  agendada duas vezes para a mesma geração, e um quit pendente nomeia cada
  perfil uma vez;
- `begin_quit` sem confirmação ou com confirmação errada (um alvo fora e um id
  inexistente dentro; um id a mais quando há um só alvo) nunca devolve
  `Waiting` e não para nada; a confirmação exata devolve `Waiting` cujos stops
  são a seleção mais os teardowns já em voo, cada um na geração que o app está
  segurando;
- `poll_quit` só conclui (`Ok(true)`) quando cada stop está `Off` na geração
  registrada, nada está ativo e nenhum teardown resta;
- com o relógio de prazo depois de `expires`, `begin_quit` e `poll_quit`
  devolvem `Err("backend_unavailable")` e não mudam estado; dentro do prazo
  nenhum dos dois recusa. Cada uma das três checagens de prazo tem um
  contraexemplo fixado que a discrimina sozinha (mutantes (c), (c2) e (c3));

`tear_preview_advance_equals_stepping_the_clock` compara dois apps movidos
pelas mesmas ações: `advance_preview_quit` num, e no outro `snapshot_at` até o
mesmo tempo simulado seguido de `poll_quit`. O tempo esperado é calculado a
partir dos stops do quit e da agenda lida **antes** do advance — nunca do que o
advance consumiu, para o oráculo não seguir a implementação até um `at` errado;
um stop sem conclusão agendada é a recusa esperada (`Err`). O booleano, o estado
final e o snapshot do app avançado — comparado diretamente com o snapshot do
gêmeo passo — têm de coincidir. Isso é o que prova que o advance não espera nem
inventa tempo: ele é o caminho ao vivo com o relógio passo. ("Nunca dorme"
também é leitura de código: `advance_preview_quit` só chama `tick` e
`poll_quit`.)

## Como rodar

```sh
cargo +1.99.0 test --locked --lib app::app_model_tests
cargo +1.99.0 test --locked --lib app::            # os testes da demo, sem mudança
cargo +1.99.0 test --locked --lib tear_            # todos os Tear do repo
PBT_PROFILE=nightly cargo +1.99.0 test --locked --lib tear_   # rodada longa
```

Não há passo novo na CI: os testes rodam nos jobs `cargo test --locked --lib`
e `--all-targets --all-features` que já existem (não há passo dedicado para
`pending_model` nem `model_tests` em `.github/workflows/check.yml`).

## Defeitos plantados e replay

Como nos outros testes de modelo do repo, o defeito é plantado à mão, num
`soho mutation-copy` guarded por `soho mutation-guard`, com
`CARGO_TARGET_DIR=<cópia>/target` e `PBT_FAILURE_DIR=none`. Os quatro
mutantes e o que cada um deixou aparecer:

| Mutante | Onde | Contraexemplo |
|---|---|---|
| (a) tirar o cheque de geração em `Session::complete` | `src/session.rs` | `[Connect 0, Tick 50, Reconnect 0, Tick 650, Tick 50, Tick 350, Tick 50]` |
| (b) `begin_quit` aceitar confirmação não exata (sem o cheque de tamanho) | `src/app.rs` | `[Connect 0, QuitWrong]` |
| (c) o primeiro cheque de prazo de `begin_quit` lendo `now` em vez de `deadline_clock` | `src/app.rs` | `[ExpireDeadline(true), QuitNone]` |
| (c2) o cheque de prazo por alvo de `begin_quit` lendo `now` | `src/app.rs` | `[Connect 0, Tick 1200, ExpireDeadlineMidQuit]` |
| (c3) o cheque de prazo de `poll_quit` lendo `now` | `src/app.rs` | `[Connect 0, Tick 1200, QuitExact, ExpireDeadline(true), PollQuit]` |
| (d) `poll_quit` sem o cheque de "nada ativo" | `src/app.rs` | `[Connect 1, Tick 1200, QuitExact, Tick 300, Connect 0, PollQuit]` |
| (e) `advance_preview_quit` avançando para `now` em vez da agenda | `src/app.rs` | na propriedade do preview: `(vec![Connect 0, Tick 1200], true)` |

(a), (d), (c2) e (c3) têm o contraexemplo fixado como `.example(...)` na
propriedade da fila, e (e) na do preview, então falham antes da busca
aleatória e o Tear imprime semente, não token:

```text
PBT_SEED=5202108512491762698 cargo test -p vpnt app::app_model_tests::tear_demo_queue_order_and_generations -- --exact
PBT_SEED=10149849256548527615 cargo test -p vpnt app::app_model_tests::tear_demo_queue_order_and_generations -- --exact
```

(b) e (c) saíram da busca aleatória e têm token. O token de (b) foi corrompido
ao ser transcrito para este arquivo na primeira rodada (CRC mismatch,
`InvalidReplayToken`); abaixo ele é copiado direto do log
`vpt125c4-impl-20261219T120408.mut-b-token-replay.log`. Os dois tokens e as
duas sementes de (a) e (d) foram reproduzidos contra seus mutantes, na cópia
guardada da rodada de correção (logs
`vpt125c4-impl-20261219T124042.replay-*.log`), todos com `AssertionFailed`:

```sh
PBT_REPLAY=tpbt2_VFBCVAIA30p7_-3reasBAwE7YXBwOjphcHBfbW9kZWxfdGVzdHM6OnRlYXJfZGVtb19xdWV1ZV9vcmRlcl9hbmRfZ2VuZXJhdGlvbnMCFnNyYy9hcHBfbW9kZWxfdGVzdHMucnMDEKGEy4PhFf1nu824KVllfz4GAQIAAA4AAAIAAQIACg4AAAIABwAABgEABgIAAwMBAgMCAQIDAgMEAV7-T-k cargo test -p vpnt app::app_model_tests::tear_demo_queue_order_and_generations -- --exact
PBT_REPLAY=tpbt2_VFBCVAIAi4MyHXR-JZMBAwE7YXBwOjphcHBfbW9kZWxfdGVzdHM6OnRlYXJfZGVtb19xdWV1ZV9vcmRlcl9hbmRfZ2VuZXJhdGlvbnMCFnNyYy9hcHBfbW9kZWxfdGVzdHMucnMDEKGEy4PhFf1nu824KVllfz4GAQIADQ4AAAIAAQIACA4AAAIABwAABgEABgIAAwMBAgMCAQIDAgMEAR5Wzmk cargo test -p vpnt app::app_model_tests::tear_demo_queue_order_and_generations -- --exact
```

`.tear-failures/` é local e ignorado pelo git; nas cópias de mutação rode com
`PBT_FAILURE_DIR=none`.

## Fora do escopo

- Não há comando de cancel na demo (`Command` em `src/bridge.rs`): o
  cancelamento de uma conexão em voo é o `Disconnect`, que é o que a fila
  gera. Nada foi inventado.
- Evidência simulada: nada aqui prova uma VPN real, nem toca helper, rede ou
  `vpnt --demo-server`.