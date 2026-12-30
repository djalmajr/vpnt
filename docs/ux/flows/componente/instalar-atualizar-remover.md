---
id: instalar-atualizar-remover
name: Instalar, atualizar e remover o componente de administrador
goal: dar ao app o acesso que liga túneis, mantê-lo atualizado e retirá-lo
start: macOS, app aberto pela primeira vez, sem componente e sem VPN cadastrada
result: o componente foi instalado, atualizado e removido, cada vez só depois de um pedido da pessoa
entry: "tela de boas-vindas do VPN Tray"
files:
  - ui/src/screens/Onboarding.tsx
  - ui/src/screens/Preferences.tsx
  - ui/src/components/ComponentDialog.tsx
  - ui/src/useAppState.ts
  - "src/install/**/*.rs"
  - src/broker/component.rs
  - src/broker/admin.rs
  - src/helper/admin_client.rs
  - "src/helper/admin_client/**/*.rs"
surfaces:
  - screen:onboarding
  - screen:panel
  - screen:preferences
---

## Objetivo

Passar pelo ciclo de vida do componente sem perder perfis nem derrubar uma VPN em uso.

## Passos (cada passo é uma ação na tela e o resultado esperado)

1. (`onboarding`) **Abrir o app** → a tela diz "Falta um passo" e oferece só "Instalar".
2. (`onboarding`) **Clicar em "Instalar"** → um único pedido é enviado, o botão fica ocupado e o app manda concluir no Instalador do macOS.
3. (`onboarding`) **Concluir a instalação** → sem VPN cadastrada, o app abre "Nova VPN".
4. (`panel`) **Com um componente antigo, clicar em "Atualizar"** → um único pedido é enviado, sem sair do painel. Se o componente assinado já está instalado, a janela de senha do macOS é usada uma vez (`updating`) e o app instala o pacote; na primeira instalação, o Instalador do macOS abre (`installing`).
5. (`panel`) **Se a atualização não for confirmada, clicar em "Tentar de novo"** → o app mostra o erro e envia um novo pedido só depois do clique. Cancelar na janela de senha não abre o Instalador: a operação termina como cancelada e o botão fica pronto.
6. (`panel`) **Tentar atualizar com uma VPN ligada** → "Atualizar" está desabilitado e o app diz "Desligue as VPNs ativas para atualizar."
7. (`preferences`) **Clicar em "Remover"** → abre "Remover o componente de VPN?" e nenhum pedido é enviado ainda.
8. (`preferences`) **Confirmar em "Remover"** → o app envia o pedido, e o diálogo espera a autorização do macOS com os dois botões desabilitados.

## Resultado esperado

"Acesso de administrador" diz "Componente não instalado", e os perfis continuam na lista.

## Criteria

- **C1** Na primeira abertura, sem componente, a tela diz "Falta um passo" e oferece só "Instalar".
- **C2** Clicar em "Instalar" envia um único pedido e o botão fica ocupado.
- **C3** Com uma VPN ligada, "Atualizar" está desabilitado e a tela diz "Desligue as VPNs ativas para atualizar."
- **C4** Clicar em "Remover" abre a confirmação sem enviar pedido ainda.
- **C5** Confirmar "Remover" envia o pedido e o diálogo espera a autorização do macOS com os botões desabilitados.
- **C6** Depois de remover, "Acesso de administrador" diz "Componente não instalado" e os perfis continuam na lista.
