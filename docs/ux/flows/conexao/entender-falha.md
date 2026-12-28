---
id: entender-falha
name: Entender uma falha e agir
goal: saber por que a VPN não ligou e o que fazer
start: a VPN "Escritório" tentou ligar e falhou nas rotas
result: a pessoa viu em que passo falhou e tentou de novo, trocou a senha ou fechou o aviso
entry: "painel do VPN Tray"
files:
  - ui/src/components/VpnCard.tsx
  - ui/src/screens/Log.tsx
  - ui/src/components/SecretsDialog.tsx
  - src/broker/diagnostics.rs
  - src/broker/approval_notice.rs
  - src/broker/automatic.rs
  - src/broker/retry.rs
  - src/broker/snapshot.rs
  - src/notifications.rs
surfaces:
  - screen:panel
  - screen:log
---

## Objetivo

Ler o motivo da falha no cartão, conferir o histórico e escolher a ação certa.

## Passos (cada passo é uma ação na tela e o resultado esperado)

1. (`panel`) **Ler o aviso do cartão "Escritório"** → ele diz "Não foi possível ligar: falhou em rotas. Veja o Log.", com "Reconectar" e "Ver log".
2. (`panel`) **Clicar em "Ver log"** → a tela "Log" abre na aba "Escritório", e a última linha diz "A conexão caiu · rotas".
3. (`log`) **Clicar na aba de outra VPN** → o histórico passa a ser o dela.
4. (`log`) **Voltar ao painel e clicar em "Reconectar"** → o app pede para reconectar "Escritório".
5. (`panel`) **Se o servidor recusar a senha, ler o aviso** → ele diz "O servidor recusou o usuário ou a senha.", com "Tentar de novo" e "Trocar senha".
6. (`panel`) **Clicar em "Trocar senha"** → abre "Segredos de Escritório", com "Guardar e conectar".
7. (`panel`) **Clicar em "Fechar aviso"** → o aviso some, o cartão diz "Desligado" e o interruptor recebe o foco.

## Resultado esperado

O aviso fechado não volta para a mesma falha. Uma falha nova mostra um aviso novo.
