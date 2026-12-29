# server_model_tests — propriedade Tear do `netd` com vários clientes

`tear_netd_clients_in_any_order` aplica uma sequência gerada de até 12 ações ao
servidor real (`Server::dispatch`, socket Unix e protocolo JSON), com o
`Fixture` e o `Fake` de `server_tests.rs`. Há até quatro clientes vivos, dois do
usuário 1000 e dois do 1001. Cada caso começa com um cliente de cada usuário.

As ações são conectar, abrir, configurar, fechar, desconectar e armar a
falha ao apagar (`ArmDeleteFailure`, o `fail_delete` de uso único do `Fake`).
Configurar e fechar miram qualquer nome já entregue, inclusive os de outro
cliente e os já fechados. Cada passo espera a resposta, ou o fim da thread da
sessão, então a sequência é serial. O estado esperado vem só do que o
servidor já respondeu.

## Falha ao apagar

Com a falha armada, um fechar do dono responde erro de backend, a interface
permanece no `Fake`, o nome permanece reservado e o dono continua dono:
configurar continua aceito e um novo fechar, já sem a falha, dá certo. Um
fechar de outro cliente continua respondendo `NotOwned`. Uma queda do dono
com a falha armada adia o primeiro nome ao guarda de limpeza (`pending`):
o nome fica reservado e a interface existe até a fila provar a limpeza. O
dreno usa um `Open` de sonda de um cliente vivo abaixo do limite, que
limpa a fila na linha (`retry_inline`), ou, sem cliente de sonda,
`wait_for_cleanup` com prazo, como em `server_tests.rs`. Depois do dreno a
fila está vazia e o nome pode ser entregue de novo. A segunda propriedade
abaixo não arma falha.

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

## Pedidos simultâneos

`tear_netd_clients_at_the_same_time` gera 2 a 4 tentativas, cada uma com seu
usuário e sua sequência curta de abrir, configurar e fechar. Os pares são
feitos em série na thread principal — conectar e aceitar um por um,
guardando fio do cliente, ponta do servidor e usuário juntos — e só o
`Server::dispatch` roda ao mesmo tempo, numa thread por par, atrás de uma
barreira. Depois das admissões decididas, com todos os fios ainda abertos,
cada um confere o seu lado: aceito responde ao `hello`, recusado lê o fim
do fluxo. Só então os aceitos largam juntos, atrás de outra barreira, e
fazem a sequência. A cota é conferida sobre o resultado da admissão, por
usuário, exatamente `min(tentativas, 2)`: ninguém saiu ainda, então a
contagem não depende de vaga que voltou. Cada thread decide o esperado
só pelas suas próprias respostas `Opened`: configurar ou fechar um nome
que não é dela responde `NotOwned`, e a terceira abertura da sessão
responde `Limit`. Um registro compartilhado de nomes vivos, retirado
antes de um fechar e ao desligar, prova `nome-unico` também quando um
nome volta a ser entregue depois de uma limpeza. A sobreposição é medida
no tempo: cada pedido da fase de sequência guarda o instante do envio e
o da resposta, e o rótulo `overlap` só é coletado quando os intervalos
de dois clientes diferentes se cruzam; `.cover("overlap", 0.0)` exige ao
menos um caso cruzado na corrida. Nenhum erro vira rótulo: toda resposta
inesperada reprova com a mensagem do que veio. Ao fim, não resta
interface, nome reservado, limpeza pendente nem registro de lease.

Fora da propriedade: o limite de 8 conexões no total (dois usuários chegam a 4;
veja `ninth_connection_closes_and_hello_deadline_expires`) e falha do backend
em criar ou configurar.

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
