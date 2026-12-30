---
id: ligar-desligar
name: Ligar e desligar uma VPN
goal: alcançar a rede da VPN e depois sair dela
start: componente instalado, VPN "Matriz" cadastrada com os segredos guardados e desligada
result: a VPN fica ligada enquanto é usada e volta a "Desligado"
entry: "painel do VPN Tray"
files:
  - ui/src/components/VpnCard.tsx
  - ui/src/commandFlow.ts
  - ui/src/useAppState.ts
  - src/broker/mod.rs
  - src/broker/commands.rs
  - "src/connection/**/*.rs"
  - src/session.rs
surfaces:
  - screen:panel
---

## Objetivo

Ligar a VPN pelo interruptor do cartão, cancelar uma espera e desligar.

## Passos (cada passo é uma ação na tela e o resultado esperado)

1. (`panel`) **Clicar no interruptor de "Matriz", que diz "Desligado"** → o app pede para conectar essa VPN, sem sair do painel.
2. (`panel`) **Olhar o cartão durante a espera** → ele diz "Conectando…", o interruptor não responde e aparece "Cancelar".
3. (`panel`) **Clicar em "Cancelar"** → o app pede para desligar essa VPN e continua no painel.
4. (`panel`) **Clicar no interruptor de novo e esperar o teste do túnel** → o cartão passa por "Conectado · testando o túnel…" e termina em "Conectado".
5. (`panel`) **Clicar no interruptor, agora ligado** → o app pede para desligar essa VPN.
6. (`panel`) **Olhar o cartão até o fim** → ele diz "Desligando…", com o interruptor sem resposta, e termina em "Desligado".

## Resultado esperado

O cartão diz "Desligado" e o interruptor pode ser usado de novo.

## Criteria

- **C1** Clicar no interruptor de uma VPN desligada pede para conectar e a pessoa continua no painel.
- **C2** Durante a espera, o cartão diz "Conectando…", o interruptor não responde e aparece "Cancelar".
- **C3** Clicar em "Cancelar" pede para desligar a VPN e a pessoa continua no painel.
- **C4** Ao ligar, o cartão passa por "Conectado · testando o túnel…" e termina em "Conectado".
- **C5** Clicar no interruptor ligado pede para desligar a VPN e o cartão termina em "Desligado".
