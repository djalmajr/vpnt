# VPT-123 — reconexão automática contra a ação manual (tear-pbt)

`reconnect_model.rs` gera uma sequência curta de ações (notas `Changed` na
geração atual / velha / nova, troca de preferências, comandos manuais pelo
dispatch real, execução da fila com `current` verdadeiro, falso ou cancelado
no meio, e respostas `Accepted`/`Failed`) e as aplica ao `Broker` real, no
próprio processo — sem `Peer`, sem socket, sem threads e sem tempo real.

Invariantes conferidas sobre o estado que o broker expõe (canal de pedidos
drenado, notifier falso e `Policy::snapshot`), após **toda** ação:

- **um por geração:** no máximo um Connect automático enviado por perfil e
  por geração; `operation_canceled` antes de enviar não conta e o `defer`
  libera uma nova tentativa na mesma geração;
- **manual descarta:** ação manual que endereça o perfil (ou todos) tira o
  Reconnect pendente da fila e marca a política como tentada, mesmo que o
  dispatch recuse a ação depois; quem não é endereçado mantém fila e
  política. No Linux, InstallHelper/RemoveHelper não descartam nada
  (`unsupported`); no macOS descartam (trabalho real do component);
- **token revogado:** aviso cujo token foi revogado (episódio saiu, geração
  mudou, preferência desligada) nunca chega ao notifier, e todo aviso
  entregue tem o token vivo na entrega;
- **herança do VPT-121:** a política é observada em toda ação, inclusive nas
  que não mudam o estado (Unresponsive repetido com `failures` subindo liga
  `notified`/`queued` sem transição); a política acompanha a geração da
  conexão e Connected limpa a tentativa;
- bordas do card: `failures == 3` exato (1, 2 e 4 não enfileiram; 4 não
  refila), `generation == 0` nunca enfileira, `Changed` de geração velha é
  ignorado e o de geração nova é rejeitado.

Os testes fixos do arquivo provam as obrigações positivas (a fila enfileira,
a fila entrega o aviso, o segundo passo envia o Connect, o `defer` recomeça)
e cada um mata um mutante nomeado do card.

## Como rodar

```sh
cargo test --locked --lib broker::reconnect_model          # Linux
cargo test --locked --lib broker::tests::reconnect_model   # macOS
cargo test --locked --lib tear_                            # todos os Tear do repo
```

Rodada longa (perfil `nightly`, 1.000 casos):

```sh
PBT_PROFILE=nightly cargo test --locked --lib tear_
```

## Defeito plantado

Plantar o defeito do card em `src/broker/behavior.rs` (ignorar
`self.attempted != Some(generation)` na condição de enfileiramento, linha
59) derruba a propriedade em `manual-descarta-tira-reconnect-da-fila`; o
encolhimento chega em
`[Manual Connect, Changed Unresponsive/3, SetPreferences reconnect, Manual Connect]`
(perfil bravo) e o token é:

```text
tpbt2_VFBCVAIAoVYOLWLzWIgBAwE7YnJva2VyOjpyZWNvbm5lY3RfbW9kZWw6OnRlYXJfcmVjb25uZWN0X2F1dG9tYXRpY192c19tYW51YWwCI3NyYy9icm9rZXIvdGVzdHMvcmVjb25uZWN0X21vZGVsLnJzAxDHHNVrQHyzAFXVrwgozLsBFQECAAIFAAECAAAJAAECAAAFAAECAAAEAAAIAAMGAAACAAADAAECAAEFAAACAAECAAECAAIFAAECAAAJAAACABQAABUBABUCAAQDAQMEAgIDAwECBAgDBQcEBgYDBwEDCAEDCQEDCwECDAQDDQMEDgICEAQDEQMEEgIDEwEiEEIc
```

Replay (com o defeito plantado):

```sh
PBT_REPLAY=tpbt2_VFBCVAIAoVYOLWLzWIgBAwE7YnJva2VyOjpyZWNvbm5lY3RfbW9kZWw6OnRlYXJfcmVjb25uZWN0X2F1dG9tYXRpY192c19tYW51YWwCI3NyYy9icm9rZXIvdGVzdHMvcmVjb25uZWN0X21vZGVsLnJzAxDHHNVrQHyzAFXVrwgozLsBFQECAAIFAAECAAAJAAECAAAFAAECAAAEAAAIAAMGAAACAAADAAECAAEFAAACAAECAAECAAIFAAECAAAJAAACABQAABUBABUCAAQDAQMEAgIDAwECBAgDBQcEBgYDBwEDCAEDCQEDCwECDAQDDQMEDgICEAQDEQMEEgIDEwEiEEIc cargo test -p vpnt broker::reconnect_model::tear_reconnect_automatic_vs_manual -- --exact
```

O token saiu de uma busca com `PBT_SEED=1` (a fase aleatória do perfil `pr`,
100 casos, não alcança a cadeia sozinha). Com o contraexemplo mínimo fixado
como `.example(...)`, o Tear reprova antes da fase aleatória e não emite
token novo: a linha que ele imprime é
`PBT_SEED=17975003308739754334 cargo test -p vpnt broker::reconnect_model::tear_reconnect_automatic_vs_manual -- --exact`
(log `vpt123-impl-20261219T120508.plant-e3-example.log`); o token acima
continua reproduzindo (verificado, log
`vpt123-impl-20261219T120508.plant-e3-replay.log`). Com o defeito plantado,
os testes fixos
`reconnect_one_automatic_connect_per_generation_across_failed_restore` e
`reconnect_manual_connect_on_unresponsive_interrupts_without_sending` também
reprovam. `.tear-failures/` é local e ignorado pelo git; nas cópias de
mutação rode com `PBT_FAILURE_DIR=none`.