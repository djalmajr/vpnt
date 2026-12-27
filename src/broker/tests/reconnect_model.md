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
  dispatch recuse a ação depois; quem não é endereçado mantém a fila (sem
  perder entrada) e a política (geração/tentativa iguais; aviso e episódio
  só podem ligar). Todo comando manual — inclusive Connect/Disconnect — e
  `SetPreferences` passam antes pelo `observe_request` do actor
  (`src/desktop_actor.rs`); o teste não copia a regra de quais comandos
  interrompem — isso fica com a produção (`interrupt_automatic`, com
  reconnect ligado a interrupção de `SetPreferences` é no-op). No Linux,
  InstallHelper/RemoveHelper não
  descartam nada (`unsupported`); no macOS descartam (trabalho real do
  component);
- **aviso preservado:** a ação manual dirigida mantém na fila os avisos
  Notify/Approval já enfileirados — para o perfil endereçado e para os
  outros (`automatic.rs`, braço `Action::Notify { .. } | Action::Approval
  { .. } => true`); só o Reconnect do perfil endereçado sai. Coberto pela
  invariante `manual-mantem-aviso-na-fila` da propriedade e pelos testes
  fixos `reconnect_manual_action_keeps_queued_notices` (Connect, Disconnect
  e Reconnect) e pelos positivos de approval
  `reconnect_approval_start_notice_queued_and_delivered` /
  `reconnect_approval_terminal_notice_queued_and_delivered` (AwaitingApproval
  enfileira e entrega `approval-start`; CredentialsRejected com
  `approval_not_received` enfileira e entrega `approval-terminal`);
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

Alcance (regra de 19/12, `_rules/testing.md`): o gerador forma episódios
(`Action::Episode` — sub-sequência gerada de Reconnect manual + `Changed`
com `failures` 1, 2 e 3, com passo final de fila `close` gerado), as
preferências ligam no bootstrap e os pesos cobrem a cadeia
episódio → fila → entrega/envio: no perfil `pr` (100 casos),
`auto-connect-enviado` e `aviso-entregue` aparecem em ≥10% dos casos (na
medida de 15% e 37% de `final-stats.log`; sementes 0–4 e sorteios aleatórios
dão 12–24% e 31–52%), nenhum outro rótulo abaixo de 5%. A ação `close`
também carrega a obrigação de vivacidade
`episode-close-produce-entrega-ou-envio`: o episódio gerado com reconnect
ligado e tentativa aceita tem de entregar o aviso ou enviar o Connect.

Os testes fixos do arquivo provam as obrigações positivas (a fila enfileira,
a fila entrega o aviso, o segundo passo envia o Connect, o `defer` recomeça,
os avisos de approval são enfileirados e entregues, uma nota `Changed`
enfileirada no canal do helper não engole a interrupção do comando manual) e
cada um mata um mutante nomeado do card.

A disputa manual passa pelo `observe_request` de produção do desktop actor:
a costura só de teste `desktop_actor::observe_request_for_test` (sob
`#[cfg(test)]`) delega ao trait privado `Runtime` que o ator usa, sem lógica
própria; Connect e Disconnect também passam por ele antes do dispatch — e o
`Broker::dispatch` os interrompe de novo depois do `poll` (`commands.rs`), a
ordem de produção. Com uma nota `Changed` enfileirada no canal do helper, a
interrupção pré-dispatch é o que marca a tentativa na geração de antes da
nota: o teste fixo
`reconnect_queued_helper_note_does_not_swallow_the_manual_interrupt` prova
isso e mata o mutante que tira Connect/Disconnect da interrupção do
`observe_request`.

**Ordem do helper (VPT-180):** ele põe `Accepted` na fila antes de qualquer nota
da geração nova, e só recusa sem aceitar um pedido que não começou. O modelo
aceita o pedido pendente antes de entregar a nota. Sem isso, ele sorteava uma
nota seguida de recusa, a geração voltava atrás, e a queda seguinte reusava um
número que a política já tinha marcado como tentado: 1,5% das sementes
reprovavam por uma sequência que o helper não produz.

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
`self.attempted != Some(generation)` na condição de enfileiramento, em
`Policy::observe`) derruba a propriedade em `manual-descarta-tira-reconnect-da-fila`; o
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
100 casos, não alcançava a cadeia sozinha — corrigido no passo de alcance
de 19/12: hoje a fase aleatória acha o defeito sem o `.example`, em 5 de 5
sementes `PBT_SEED=1..5`, 100 casos e sem `PBT_MAX_RUNS`, logs
`vpt123-impl-20261219T145137.e2d-seed*.log`). Com o contraexemplo mínimo
fixado como `.example(...)`, o Tear reprova antes da fase aleatória e não
emite token novo: a linha que ele imprime é
`PBT_SEED=17975003308739754334 cargo test -p vpnt broker::reconnect_model::tear_reconnect_automatic_vs_manual -- --exact`
(log `vpt123-impl-20261219T120508.plant-e3-example.log`); o token acima
continua reproduzindo (verificado, log
`vpt123-impl-20261219T120508.plant-e3-replay.log`). Com o defeito plantado,
os testes fixos
`reconnect_one_automatic_connect_per_generation_across_failed_restore` e
`reconnect_manual_connect_on_unresponsive_interrupts_without_sending` também
reprovam. `.tear-failures/` é local e ignorado pelo git; nas cópias de
mutação rode com `PBT_FAILURE_DIR=none`.

## Distribuição dos rótulos (perfil `pr`, 100 casos)

Da medida final (`vpt123-impl-20261219T145137.final-stats.log`, `PBT_STATS=1`):

```text
changed-atual 61% · run-current-verdadeiro 60% · manual-reconnect 56% ·
episode-formada 53% · aviso-entregue 37% · respond-sem-pendente 36% ·
set-preferences-reconnect-ligado 31% · set-preferences-reconnect-desligado 24% ·
changed-nova 17% · manual-install-helper 17% · manual-disconnect 16% ·
manual-remove-helper 16% · auto-connect-enviado 15% · run-current-falso 15% ·
changed-geracao-invalida 14% · manual-disconnect-all 14% · manual-toggle 14% ·
run-current-cancelado 14% · changed-velha 13% · manual-connect 12% ·
respond-accept 12% · respond-fail 12%
```

# VPT-157 — a VPN que caiu volta sozinha

`redial_model.rs` é um módulo de `reconnect_model.rs` e usa a mesma fixture.
O relógio das esperas fica congelado em `Broker::test_now` e só anda quando o
teste manda: nenhuma asserção depende do tempo real. A propriedade
`tear_reconnect_after_drop` mantém um livro-caixa por perfil, escrito a partir
do cartão, e o compara com o que o broker envia e avisa. Os intervalos e o
limite estão escritos no teste, sem ler a tabela da produção.

São quatro perfis: dois que religam, um com token e um IPsec, que não
distingue senha recusada de rede curta.

Invariantes, conferidas depois de cada passo:

- **só o que venceu:** os ciclos ociosos enviam um Connect para cada perfil
  com a espera vencida e nenhum para os outros
  (`envia-so-o-que-venceu`). A mesma igualdade cobre os dois sentidos: não
  enviar cedo e não deixar de enviar;
- **envio cancelado não sai** e não gasta a tentativa
  (`envio-cancelado-nao-sai`);
- **um aviso por desistência** (`um-aviso-por-desistencia`): limite de dez
  tentativas ou falha que não se resolve repetindo;
- **no máximo três falhas ambíguas no IPsec:** a terceira tentativa que pode
  ter tido a senha recusada para com o aviso. A queda não conta, a falha
  passageira no meio não zera e só `Connected` recomeça a conta;
- **token só avisa** (`um-aviso-por-queda-com-token`): um aviso por queda e
  nenhum Connect;
- a ação manual fecha a conta do perfil endereçado e não mexe nas outras;
- salvar a senha ou pedir `Connect` com a VPN ligada mantém o direito; na
  espera ou na tentativa, acaba com ele;
- a nota de geração velha não muda a conta.

O que a propriedade não gera, coberto por teste fixo no mesmo arquivo: limpeza
em andamento, helper perdido, preferência `notify` desligada, resposta
`Failed`, `Unresponsive`, senha ausente, salvar o perfil e a saída do app
(decidida que falha ou vence, e só pedida), perfil em edição e perfil que
vira token durante a espera.

```sh
cargo test --locked --all-features --lib reconnect
PBT_PROFILE=nightly cargo test --locked --all-features --lib tear_reconnect_after_drop
```

## Defeito plantado da queda

Fazer a ação em um perfil cancelar a espera de todos (chamar
`connection.policy.redial.forget()` antes do filtro de alvo em
`interrupt_automatic`, `src/broker/automatic.rs`) derruba a propriedade em
`envia-so-o-que-venceu`. O encolhimento chega em
`[Up(0), Up(0), Up(0), Up(0), Up(1), Attempt(0)]`: outra ação
apaga a espera de `alpha`. Replay, com o defeito plantado:

```sh
PBT_REPLAY=tpbt2_VFBCVAIAr8rqocGAN0UBAwE6YnJva2VyOjpyZWNvbm5lY3RfbW9kZWw6OnJlZGlhbDo6dGVhcl9yZWNvbm5lY3RfYWZ0ZXJfZHJvcAIgc3JjL2Jyb2tlci90ZXN0cy9yZWRpYWxfbW9kZWwucnMDEIi_26eDyu1CoaYSen6qoUgTAAEAAA4AAAQAAAEAAA4AAAQAAAEAAA4AAAQAAAEAAA4AAAQAAAEAAA4AAQQAAAEAAg4AAAQAAAIADgAAEwEAEwIAAwMBAgIDAwMEAgIGAwMHAgIJAwMKAgIMAwMNAgIPAwMQAsuY-MI cargo test --all-features -p vpnt broker::reconnect_model::redial::tear_reconnect_after_drop -- --exact
```

## Alcance dos rótulos da queda (perfil `pr`, 100 casos)

Medida de 27/12/2026 (`PBT_STATS=1`):

```text
queda-passageira 95% · connect-automatico 79% · desistiu 54% ·
queda-com-token 48% · falha-ambigua 46% · falha-definitiva 35% ·
terceira-ambigua 27% · acao-manual-na-espera 14% · salvou-na-espera 14% ·
nota-velha 12% · quinta-tentativa-ou-mais 9% · salvou-ligada 9% ·
tentativa-conectou 7% · perfil-ocupado 5% · connect-ja-ligada 2%
```

`connect-ja-ligada` fica abaixo de 5% numa rodada curta; o teste fixo
`reconnect_connect_keeps_the_right_of_a_vpn_that_is_up` cobre o caso.
A falha passageira que zera a conta das ambíguas só é morta pelo teste fixo
`reconnect_ipsec_passing_failure_keeps_the_refusal_count`.
