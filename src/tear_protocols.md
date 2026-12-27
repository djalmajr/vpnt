# Propriedades Tear dos leitores de pedidos

Propriedades `tear-pbt` sobre os três protocolos que os serviços com
privilégio leem de um cliente local:

- `src/netd/protocol_tests.rs`, módulo `tear`;
- `src/tunneld/protocol_tests.rs`, módulo `tear`;
- `src/helper/protocol_tear_tests.rs`.

Os nomes e segredos gerados são fictícios.

## Invariantes

- **Bytes quaisquer** (`…_takes_any_bytes`): bytes puros, linhas válidas com
  um byte trocado, inserido, removido ou cortadas, e linhas válidas
  preenchidas com espaços até perto do limite. Nenhuma derruba o leitor; até
  o limite a linha preenchida é aceita, acima dele vem a recusa do módulo
  (`size-accepted`, `size-refused`); sem LF é recusada
  (`unterminated-refused`); a recusa é um dos erros do módulo
  (`refusal-code`); o que é aceito pode ser escrito e lido de novo
  (`accepted-is-stable`).
- **Ida e volta** (`…_round_trips`): o pedido escrito pelo codificador de
  produção volta com o mesmo tipo e os mesmos campos, e a segunda codificação
  é igual à primeira (`round-trip-…`). Números de 64 bits vão até o máximo,
  com os valores de borda. No `netd`, o MTU ausente no texto vira 1500
  (`absent-mtu-…`).
- **Forma fechada** (`…_form_is_closed`): em cada pedido gerado, um campo
  desconhecido em cada objeto, cada campo repetido e cada prefixo são
  recusados (`unknown-field`, `repeated-field`, `truncated`, `missing-lf`).
  No `netd` e no `tunneld`, também um LF no meio da linha (`inner-lf`); na
  administração do `helper`, um segundo documento (`second-document`).
- **Quadro partido** (`…_survives_chunks`): em pedaços ou inteiro, o
  resultado é o mesmo (`chunks-same-result`). O `read_control` do `tunneld`
  não consome nada depois do LF (`bytes-after-lf-stay`); no `helper`, o
  quadro seguinte continua legível (`next-frame-intact`).

As propriedades usam as constantes de limite da produção. O número de cada
uma fica fixado num teste comum por módulo: `line_limit_is_64_kib`,
`line_limit_is_16_kib` e `frame_limits_are_128_kib_and_1_mib`.

A forma fechada e a ida e volta cobrem os pedidos. As respostas e mensagens
entram só em "bytes quaisquer".

## Como rodar

```sh
# rodada curta (perfil `pr`, 100 casos); `PBT_STATS=1` mostra o alcance
cargo test --locked --lib tear_

# só um protocolo
cargo test --locked --lib tear_netd
cargo test --locked --lib tear_tunneld
cargo test --locked --lib tear_helper

# rodada longa (perfil `nightly`, 1000 casos)
PBT_PROFILE=nightly cargo test --locked --lib tear_
```

## Defeitos plantados e replay

Cada contraexemplo mínimo está fixado com `.example(...)` e roda primeiro.
O replay só falha com o defeito plantado de novo; sem ele, passa.

`netd`: `parse_request` sem a checagem de `MAX_LINE` derruba
`size-refused`. Contraexemplo: `Padded { from: OpenTun, over: 1 }`.

```sh
PBT_REPLAY=tpbt2_VFBCVAIAAUZgXSnhO30BAwFFbmV0ZDo6cHJvdG9jb2w6OnRlc3RzOjp0ZWFyOjp0ZWFyX25ldGRfcmVxdWVzdF9yZWFkZXJfdGFrZXNfYW55X2J5dGVzAhpzcmMvbmV0ZC9wcm90b2NvbF90ZXN0cy5ycwMQOBM2X6mLlVdwfwpcUvgc3gMCAwABBAADBQIEAAADAwADBAECAwEBajsT4w cargo test -p vpnt netd::protocol::tests::tear::tear_netd_request_reader_takes_any_bytes -- --exact
```

`tunneld`: `read_control` consumindo um byte depois do LF derruba
`bytes-after-lf-stay`. Contraexemplo:
`(Padded { from: Hello(1), over: 0 }, [0], [1])`.

```sh
PBT_REPLAY=tpbt2_VFBCVAIA-UG81aUmx14BAwFKdHVubmVsZDo6cHJvdG9jb2w6OnRlc3RzOjp0ZWFyOjp0ZWFyX3R1bm5lbGRfY29udHJvbF9mcmFtZV9zdXJ2aXZlc19jaHVua3MCHXNyYy90dW5uZWxkL3Byb3RvY29sX3Rlc3RzLnJzAxDgiyuVL6MRX1JxSmOxSXhaCQACAAAHAAACAAECAACAAgAAAgAAAQAAKAAAAgAJAAADAwADAwECAAMDAQMDAgMCAAYDAQYDAgYCcOvJ_w cargo test -p vpnt tunneld::protocol::tests::tear::tear_tunneld_control_frame_survives_chunks -- --exact
```

`helper`: `Credentials` (`src/secrets.rs`) sem `deny_unknown_fields` derruba
`unknown-field`. Contraexemplo: um `Connect` com senha `a` e PSK vazia.

```sh
PBT_REPLAY=tpbt2_VFBCVAIAAxkeFdZKI4UBAwFAaGVscGVyOjpwcm90b2NvbDo6dGVhcl90ZXN0czo6dGVhcl9oZWxwZXJfcmVxdWVzdF9mb3JtX2lzX2Nsb3NlZAIhc3JjL2hlbHBlci9wcm90b2NvbF90ZWFyX3Rlc3RzLnJzAxCfU81AnxSdXAnpCoZhmqzqDAAKAAMJAAADAAADAAADAAADAAACAAABAAAJAAACAAACAAAFAA8AAAsEAAsDAQoEAgkDAgEDAwIDBQEDBgUEBwQBBwMCBwIDCAEBCgEACwEDCwHTFKTe cargo test -p vpnt helper::protocol::tear_tests::tear_helper_request_form_is_closed -- --exact
```

`.tear-failures/` é local e ignorado pelo git. Em cópias de mutação, use
`PBT_FAILURE_DIR=none`.
