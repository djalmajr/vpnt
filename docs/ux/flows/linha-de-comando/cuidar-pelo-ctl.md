---
id: cuidar-pelo-ctl
name: Cuidar das VPNs com vpnt ctl
goal: ver, ligar, conferir e desligar VPNs pelo terminal, ou por um agente
start: VPN Tray aberto, com as VPNs "Matriz" (desligada) e "Escritório" cadastradas
result: cada comando diz o que aconteceu pela saída e pelo código de saída
entry: "vpnt --help"
files:
  - src/cli.rs
  - "src/ctl/**/*.rs"
  - src/desktop/ctl.rs
surfaces:
  - command:status
  - command:connect
  - command:disconnect
  - command:reconnect
  - command:log
  - command:dismiss
  - command:helper status
  - command:profile get
  - command:quit
---

## Objetivo

Operar o app aberto sem usar a tela, e decidir pelo código de saída.

## Passos (cada passo é um comando, o código de saída e a saída)

1. `vpnt ctl status` → código 0, uma linha por VPN com id, nome, tipo e estado.
2. `vpnt ctl helper status` → código 0, imprime `installed`.
3. `vpnt ctl profile get Matriz` → código 0, imprime o perfil em JSON, como o app o tem.
4. `vpnt ctl connect Matriz --wait 30` → código 0 quando a VPN liga, e imprime o id e `connected`.
5. `vpnt ctl connect Matriz --wait 30`, com a senha faltando → código 6 e `missing_secret`: precisa de uma pessoa.
6. `vpnt ctl connect Matriz --wait 2`, com a VPN ainda conectando no fim do prazo → código 5 e `wait_timeout`.
7. `vpnt ctl log Matriz` → código 0, uma linha por mudança de estado, com o passo e o código da falha quando houver.
8. `vpnt ctl reconnect Matriz` → código 0, imprime o id e o estado novo.
9. `vpnt ctl dismiss Matriz`, depois de uma queda → código 0, imprime o id e `dropped`, e o aviso é fechado.
10. `vpnt ctl connect Filial`, que não existe → código 1 e `not_found`.
11. `vpnt ctl disconnect Matriz` → código 0, imprime o id e `disconnecting`.
12. `vpnt ctl quit`, com uma VPN ligada → código 1 e `confirmation_required`, com a lista das VPNs, e o app continua aberto.
13. `vpnt ctl status`, com o app fechado → código 3 e "VPN Tray is not running".

## Resultado esperado

Nenhum comando fica sem resposta, e nenhum erro sai com código 0.

## Criteria

- **C1** `vpnt ctl status` sai com 0 e mostra uma linha por VPN com id, nome, tipo e estado.
- **C2** `vpnt ctl helper status` sai com 0 e imprime `installed`.
- **C3** `vpnt ctl profile get` sai com 0 e imprime o perfil em JSON, sem segredo.
- **C4** `vpnt ctl connect --wait` sai com 0 quando a VPN liga, com 5 e `wait_timeout` quando o prazo acaba e com 6 e `missing_secret` quando falta uma pessoa.
- **C5** `vpnt ctl reconnect` sai com 0 e imprime o id e o estado novo.
- **C6** `vpnt ctl dismiss`, depois de uma queda, sai com 0, imprime o id e `dropped` e fecha o aviso.
- **C7** `vpnt ctl disconnect` sai com 0 e imprime o id e `disconnecting`.
- **C8** `vpnt ctl connect` de um perfil que não existe sai com 1 e `not_found`, e `vpnt ctl quit` com uma VPN ligada sai com 1 e `confirmation_required`, com a lista das VPNs.
