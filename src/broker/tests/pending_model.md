# VPT-121 — ciclo da operação pendente do broker (tear-pbt)

`pending_model.rs` gera uma sequência curta de ações (submit otimista de
Connect/Disconnect, `Accepted`, `Failed` com `ProfileBusy` e erro comum,
notas `Changed` na geração atual / velha / futura e respostas com id
inexistente) e as aplica ao `Broker` real, no próprio processo — sem `Peer`,
sem socket, sem threads e sem tempo real.

Invariantes conferidas sobre o estado que o broker expõe, após cada ação:

- `Failed` **antes** do `Accepted` restaura exatamente o estado, a falha e a
  geração registrados em `Pending::previous` no submit;
- `Failed` **depois** do `Accepted` não muda nada além de tirar o pendente;
- `Changed` de geração **menor** que a atual é ignorado; o da geração atual é
  aplicado; o de geração futura é rejeitado — em nenhum caso o pendente é
  tocado;
- Connect/Disconnect passam pelo **dispatch real** (`Broker::dispatch`): o
  teste não copia as guardas, só confere por fora o resultado — enviado (o
  pedido aparece no `send` e há pendente com esse id) ou recusado (nada
  enviado, estado inalterado);
- nunca há dois connects em andamento no mesmo perfil: um único pendente por
  perfil, um segundo Connect só sai depois que o anterior foi concluído
  (`Failed` do id, ou veredito inativo do helper na geração atual) e nenhum
  Connect é submetido durante teardown (`Disconnecting`);
- dois pedidos sem resposta: um `Reconnect` (ou um `Disconnect`) enviado
  antes da resposta do anterior deixa o anterior na fila do pendente atual.
  `Accepted`/`Failed` respondem o mais antigo sem resposta: o `Accepted` da
  fila só tira o pedido dela, e o `Failed` da fila só entrega o `previous`
  da recusada ao pedido seguinte da fila, sem tocar no estado ou na
  geração; as duas recusas devolvem o perfil ao estado e à geração de
  antes do primeiro pedido (VPT-182);
- id inexistente em `Accepted`/`Failed` é ignorado: nem pendente nem visão
  mudam.
- cada transição de estado sobe `transitions` em 1 e acrescenta ao log uma
  entrada com o estado e a falha da visão, carimbada com o relógio lido em
  volta da ação; as entradas anteriores do log ficam idênticas, carimbo
  incluído; sem mudança de estado o log inteiro fica igual, cada entrada com
  o horário que já tinha; a política de reconexão acompanha a geração da
  transição e recomeça fora de `Unresponsive`; um comando manual recusado só
  muda a interrupção da reconexão automática do perfil alvo.

## Fora do escopo

A política de reconexão (`Policy`, `behavior.rs`) só é conferida nas ações
que mudam o estado: a política de reconexão é o assunto do VPT-123. O
horário das entradas antigas do log estava fora da propriedade por decisão do
dono em 18/12/2026, depois da verificação pontual da revisão 3; o VPT-129 o
trouxe para dentro (invariante do log acima): o prefixo fica idêntico, com
horário, a entrada nova é carimbada dentro do relógio lido em volta da ação e,
sem mudança de estado, o log inteiro fica igual, com horário.

## Como rodar

```sh
cargo test --locked --lib broker::pending_model   # Linux
cargo test --locked --lib broker::tests::pending_model   # macOS
cargo test --locked --lib tear_                   # todos os Tear do repo
```

Rodada longa (perfil `nightly`, 1.000 casos):

```sh
PBT_PROFILE=nightly cargo test --locked --lib tear_
```

## Defeito plantado

Plantar `if true` no lugar de `if !pending.accepted` no braço `Message::Failed`
(`src/broker/mod.rs`) derruba a propriedade em
`failed-transicao-exata`; o encolhimento chega em
`[Connect, Accept, Fail]` (perfil 0) e o token é:

```text
tpbt2_VFBCVAIAEIWi1HpFqisBAwE3YnJva2VyOjpwZW5kaW5nX21vZGVsOjp0ZWFyX3BlbmRpbmdfb3BlcmF0aW9uX2xpZmVjeWNsZQIhc3JjL2Jyb2tlci90ZXN0cy9wZW5kaW5nX21vZGVsLnJzAxBeo2zJs2kzwG6tom-MPeSpCwECAAAGAAACAAECAAIGAAACAAECAAMGAAACAAACAAACAAoAAAsBAAsCAAMDAQICAwMDBAICBgQDBwMECAIDCQFEppx7
```

Replay (com o defeito plantado):

```sh
PBT_REPLAY=tpbt2_VFBCVAIAEIWi1HpFqisBAwE3YnJva2VyOjpwZW5kaW5nX21vZGVsOjp0ZWFyX3BlbmRpbmdfb3BlcmF0aW9uX2xpZmVjeWNsZQIhc3JjL2Jyb2tlci90ZXN0cy9wZW5kaW5nX21vZGVsLnJzAxBeo2zJs2kzwG6tom-MPeSpCwECAAAGAAACAAECAAIGAAACAAECAAMGAAACAAACAAACAAoAAAsBAAsCAAMDAQICAwMDBAICBgQDBwMECAIDCQFEppx7 cargo test -p vpnt broker::pending_model::tear_pending_operation_lifecycle -- --exact
```

O contraexemplo mínimo está fixado como `.example(...)` na propriedade. Com o
exemplo fixado, o Tear reprova antes da fase aleatória e não emite token novo:
a linha que ele imprime é
`PBT_SEED=16062544050725336664 cargo test -p vpnt broker::pending_model::tear_pending_operation_lifecycle -- --exact`
(log `vpt121-impl-20261218T172437.plant-e3.log`); o token acima continua
reproduzindo (verificado após a correção da revisão).
`.tear-failures/` é local e ignorado pelo git; nas cópias de mutação rode com
`PBT_FAILURE_DIR=none`.

## Contraexemplo do CI (27/12/2026)

A semente 7297850092175459973 reprovou `connect-recusado-nada-mudou` no CI do
macOS. O produto estava certo: todo comando aceito termina em `refresh_actions`,
que reabre o aviso do perfil devolvido a `Unresponsive` por um Disconnect
recusado. O modelo só via essa mudança no comando seguinte e a atribuía ao
Connect sem efeito do outro perfil. Agora ele lê o estado logo depois da falha,
e a sequência está fixada como `.example(...)`.
