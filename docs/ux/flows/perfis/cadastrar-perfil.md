---
id: cadastrar-perfil
name: Cadastrar um perfil de VPN
goal: guardar os dados de uma VPN para poder ligá-la pelo app
start: componente instalado e nenhuma VPN cadastrada
result: a VPN "Matriz" aparece no painel, com a senha e a chave guardadas no chaveiro
entry: "painel do VPN Tray"
files:
  - ui/src/screens/Profile.tsx
  - ui/src/profileDefaults.ts
  - ui/src/shellExpression.ts
  - ui/src/components/SecretsDialog.tsx
  - src/broker/admin.rs
  - src/broker/commands.rs
  - src/model.rs
  - src/storage.rs
  - src/secrets.rs
  - src/keychain.rs
surfaces:
  - screen:panel
  - screen:new
  - screen:profile
---

## Objetivo

Cadastrar uma VPN IPsec IKEv2 e guardar os segredos dela sem escrevê-los em um arquivo.

## Passos (cada passo é uma ação na tela e o resultado esperado)

1. (`panel`) **Clicar em "Adicionar VPN"** → a tela "Nova VPN" pede "Escolha o tipo".
2. (`new`) **Clicar em "IPsec IKEv2"** → o formulário abre sem nenhum aviso, com "Salvar" desabilitado.
3. (`profile`) **Preencher o nome "Matriz", o gateway `vpn.example.com` e o endereço de teste `192.0.2.5`** → "Salvar" fica habilitado e nenhum campo mostra erro.
4. (`profile`) **Apagar o nome** → o campo mostra "Informe um nome." e "Salvar" volta a ficar desabilitado.
5. (`profile`) **Escrever "Matriz" de novo e clicar em "Salvar"** → o app volta à tela de onde a pessoa veio e o perfil é gravado com os dados digitados.
6. (`panel`) **Clicar em "Detalhes de Matriz"** → o perfil abre e a seção "Segredos" diz "Não informada" para a senha e para a chave.
7. (`profile`) **Clicar em "Informar"** → abre "Segredos de Matriz", com o aviso de que ficam no chaveiro do sistema.
8. (`profile`) **Preencher a chave e a senha e clicar em "Guardar"** → o diálogo fecha e a seção "Segredos" diz "Guardada no chaveiro".

## Resultado esperado

O painel lista "Matriz". Nenhum segredo está no arquivo do perfil.

## Criteria

- **C1** Clicar em "Adicionar VPN" abre a tela "Nova VPN" pedindo a escolha do tipo.
- **C2** Escolher o tipo abre o formulário com "Salvar" desabilitado e sem nenhum aviso.
- **C3** Com nome, gateway e endereço de teste preenchidos, "Salvar" fica habilitado e nenhum campo mostra erro.
- **C4** Apagar o nome mostra "Informe um nome." e "Salvar" volta a ficar desabilitado.
- **C5** Salvar grava o perfil e volta à tela de onde a pessoa veio.
- **C6** Informar chave e senha fecha o diálogo e a seção "Segredos" passa a dizer "Guardada no chaveiro".
- **C7** Nenhum segredo fica no arquivo do perfil.
