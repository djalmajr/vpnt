# server_model_tests — propriedade Tear do `netd` com vários clientes

`tear_netd_clients_in_any_order` aplica uma sequência gerada de até 12 ações ao
servidor real (`Server::dispatch`, socket Unix e protocolo JSON), com o
`Fixture` e o `Fake` de `server_tests.rs`. Há até quatro clientes vivos, dois do
usuário 1000 e dois do 1001. Cada caso começa com um cliente de cada usuário.

As ações são conectar, abrir, configurar, fechar e desconectar. Configurar e
fechar miram qualquer nome já entregue, inclusive os de outro cliente e os já
fechados. Cada passo espera a resposta, ou o fim da thread da sessão, então a
sequência é serial. O estado esperado vem só do que o servidor já respondeu.

## Invariantes

- `sem-orfa`: as interfaces do `Fake` são exatamente as entregues por `Opened` e
  ainda não fechadas nem perdidas com a queda do dono. Conferida a cada passo,
  inclusive nas quedas do fim.
- `so-o-dono`: configurar ou fechar interface de outro, ou já fechada, responde
  `NotOwned` e não gera evento no backend.
- `nome-unico`: `Opened` não devolve um nome que esteja com um cliente vivo.
- `cota-volta`: conectar abaixo de 2 conexões do usuário é aceito, e acima é
  recusado, em qualquer ordem de quedas.
- `fim-limpo`: depois de desconectar todos, não resta interface, nome reservado
  nem registro de lease.
- `abre-abaixo-do-limite`, `limite-por-sessao`, `dono-configura` e `dono-fecha`:
  o pedido permitido é atendido e chega ao backend. A terceira interface da
  sessão responde `Limit`.

Fora da propriedade: o limite de 8 conexões no total (dois usuários chegam a 4;
veja `ninth_connection_closes_and_hello_deadline_expires`), falha do backend e
pedidos simultâneos.

## Como rodar

```sh
cargo test --locked --lib tear_netd

# rodada longa
PBT_PROFILE=nightly cargo test --locked --lib tear_netd

# alcance de cada ação
PBT_STATS=1 cargo test --locked --lib tear_netd -- --nocapture
```

## Defeito plantado e replay

O defeito é retirar a checagem `!self.owned.contains(&name)` de
`Request::CloseTun`, em `server.rs`. A propriedade falha em `so-o-dono` com o
contraexemplo mínimo, hoje fixado com `.example(...)`:

```
[Open { client: 0 }, Close { client: 1, name: 0 }]
```

O segundo `.example(...)` pega uma vaga de cota que não volta depois da queda
(`Drop` de `OwnedSlot` sem efeito), ordem rara na busca aleatória.

O terceiro pega a queda de uma conexão que libera todas as vagas do usuário, e o
quarto mira o quinto nome entregue, raro em 12 ações.

Com o defeito plantado, esta linha reproduz a falha:

```sh
PBT_REPLAY=tpbt2_VFBCVAIAmI5KVvMSaIUBAwFAbmV0ZDo6c2VydmVyOjp0ZXN0czo6bW9kZWxfdGVzdHM6OnRlYXJfbmV0ZF9jbGllbnRzX2luX2FueV9vcmRlcgIec3JjL25ldGQvc2VydmVyX21vZGVsX3Rlc3RzLnJzAxCxGorFpHVZaJ_XfF0A4Jx1CAECAAEFAAAEAAECAAMFAAEEAAAIAAACAAcAAAgBAAgCAAMDAQICAwQDBAMEBQJnTdZl cargo test -p vpnt netd::server::tests::model_tests::tear_netd_clients_in_any_order -- --exact
```

O token vale enquanto os geradores não mudarem. `.tear-failures/` é local e
ignorado pelo git; o contraexemplo que importa fica fixado no teste.
