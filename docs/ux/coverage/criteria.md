# Mapa de critérios

Cada linha liga um critério de uma jornada ao teste que o prova, ou diz que
falta. `test` só aparece quando o teste citado afirma o critério; `gap` diz
o que falta. Camadas: `unit` (corredor de testes), `e2e` (demonstração no
navegador), `ctl-integration` (`vpnt ctl` contra app de fixture) e `tear`
(modelo Tear).

## ligar-desligar

| Critério | Estado | Camada | Arquivo | Teste | Nota |
| --- | --- | --- | --- | --- | --- |
| C1 | test | e2e | `ui/e2e/tests/demo-panel.e2e.ts` | `connects a demo profile and shows the connected state` | O interruptor liga e o cartão mostra "Connected". |
| C2 | test | e2e | `ui/e2e/tests/demo-phases.e2e.ts` | `connecting disables the switch and Cancel ends it at off` | Interruptor desabilitado de verdade e "Cancel" visível durante "connecting". |
| C3 | test | e2e | `ui/e2e/tests/demo-phases.e2e.ts` | `connecting disables the switch and Cancel ends it at off` | O clique real em "Cancel" leva o estado a "off". |
| C4 | gap | e2e |  |  | Nenhum teste segura o estado "verifying" ("testando o túnel…"); só o "Connected" final é provado. |
| C5 | test | e2e | `ui/e2e/tests/demo-panel.e2e.ts` | `disconnects a demo profile and shows it idle` | O mesmo interruptor desliga e o cartão volta a "Disconnected". |

## cadastrar-perfil

| Critério | Estado | Camada | Arquivo | Teste | Nota |
| --- | --- | --- | --- | --- | --- |
| C1 | gap | e2e |  |  | Nenhum teste abre "Nova VPN" a partir de "Adicionar VPN"; `demo-profile-form` só confere a porta após trocar o tipo em Preferências. |
| C2 | test | unit | `ui/src/profileValidation.test.tsx` | `` ${locale}: um formulário novo intocado não cobra nenhum campo `` | Formulário novo sem aviso e com "Salvar" desabilitado. |
| C2 | gap | unit |  |  | Falta provar que a escolha do tipo é o que abre o formulário. |
| C3 | gap | unit |  |  | O preenchimento válido só é exercitado dentro do teste do nome em branco; nenhum teste nomeia o formulário preenchido. |
| C4 | test | unit | `ui/src/profileValidation.test.tsx` | `` ${locale}: o nome em branco mostra o aviso e bloqueia salvar `` | Nome em branco mostra "Informe um nome." e desabilita "Salvar". |
| C5 | test | unit | `ui/src/profileOrigin.test.tsx` | `` ${locale} ${origin}: salvar retorna à origem `` | Salvar envia `save_profile` e volta à tela de origem. |
| C6 | test | e2e | `ui/e2e/tests/demo-secrets.e2e.ts` | `stores the key and the password of an IPsec VPN from its profile` | Após guardar, a seção diz "Stored in the keychain" e o diálogo fecha. |
| C7 | gap | unit |  |  | A demonstração prova que a resposta não carrega os valores; falta prova de que o arquivo do perfil não os guarda. |

## entender-falha

| Critério | Estado | Camada | Arquivo | Teste | Nota |
| --- | --- | --- | --- | --- | --- |
| C1 | test | unit | `ui/src/approvalNotice.test.tsx` | `outra falha dropped segue o texto genérico e Reconectar` | O aviso diz "Could not connect: failed at tunnel. See the Log." com Reconectar. |
| C2 | gap | e2e |  |  | "Ver log" e a aba são provados em `demo-secrets`; a última linha da queda não é conferida. |
| C3 | test | e2e | `ui/e2e/tests/demo-secrets.e2e.ts` | `changes a refused password and connects` | O cartão diz que o servidor recusou a senha e oferece "Change password". |
| C4 | test | e2e | `ui/e2e/tests/demo-secrets.e2e.ts` | `changes a refused password and connects` | O diálogo de segredos abre com "Store and connect". |
| C5 | test | unit | `ui/src/linuxNotices.test.tsx` | `en-US: dismissing a typed notice hides it and the card reads off` | Fechar esconde o aviso, o cartão lê "Disconnected" e o foco vai ao interruptor. |
| C6 | test | unit | `ui/src/helpHintsLog.test.tsx` | `duas VPNs mantêm abas e relação entre seleção e painel` | Duas abas, com o painel ligado à aba selecionada. |

## instalar-atualizar-remover

| Critério | Estado | Camada | Arquivo | Teste | Nota |
| --- | --- | --- | --- | --- | --- |
| C1 | test | unit | `ui/src/componentUi.test.tsx` | `onboarding has only a full width Install action` | Só uma ação, "Instalar", na tela inicial. |
| C2 | test | unit | `ui/src/profileOrigin.test.tsx` | `Onboarding instala em um clique sem confirmação` | Um clique envia um `install_helper` e o botão fica ocupado. |
| C3 | test | unit | `ui/src/profileOrigin.test.tsx` | `VPN ativa em outro perfil também bloqueia Update` | "Update" desabilitado e o texto de bloqueio com uma VPN ligada. |
| C4 | test | unit | `ui/src/componentUi.test.tsx` | `Remove requests confirmation without sending a command` | A confirmação é pedida sem nenhum comando enviado. |
| C5 | test | unit | `ui/src/componentUi.test.tsx` | `RemoveDialog: espera com spinner dentro do Remover` | No estado de espera, o diálogo mostra o pendente com o spinner no botão primário. |
| C6 | gap | unit |  |  | Nenhum teste confere "Componente não instalado" com os perfis preservados após a remoção. |

## cuidar-pelo-ctl

| Critério | Estado | Camada | Arquivo | Teste | Nota |
| --- | --- | --- | --- | --- | --- |
| C1 | test | ctl-integration | `tests/ctl.rs` | `status_prints_one_line_per_profile_and_exits_zero` | Uma linha por perfil e código 0. |
| C2 | test | ctl-integration | `tests/ctl.rs` | `helper_status_prints_the_helper_state_as_text_and_json` | Imprime o estado do helper em texto e JSON. |
| C3 | test | ctl-integration | `tests/ctl.rs` | `profile_get_prints_the_profile_and_no_secret` | JSON do perfil, sem segredo, mesmo com segredos no app. |
| C4 | test | ctl-integration | `tests/ctl.rs` | `connect_wait_exits_zero_when_the_attempt_connects` | Liga dentro do prazo e sai com 0. |
| C4 | test | ctl-integration | `tests/ctl.rs` | `connect_wait_exits_five_when_the_deadline_passes` | Prazo vencido sai com 5 e `wait_timeout`. |
| C4 | test | ctl-integration | `tests/ctl.rs` | `connect_wait_exits_six_when_a_person_has_to_act` | Falta de segredo sai com 6 e `missing_secret`. |
| C5 | test | ctl-integration | `tests/ctl.rs` | `reconnect_and_probe_send_the_resolved_id_and_print_the_state` | Imprime o id resolvido e o estado novo com código 0. |
| C6 | test | ctl-integration | `tests/ctl.rs` | `dismiss_sends_the_identity_and_prints_the_state_when_unchanged` | Imprime o id e o estado quando nada muda. |
| C7 | test | ctl-integration | `tests/ctl.rs` | `disconnect_sends_the_id_of_the_named_profile_and_prints_its_state` | Imprime `disconnecting` com código 0. |
| C8 | test | ctl-integration | `tests/ctl.rs` | `disconnect_and_profile_get_fail_with_the_code_of_the_cause` | Perfil inexistente sai com 1 e `not_found`. |
| C8 | test | ctl-integration | `tests/ctl.rs` | `quit_against_a_confirm_reply_exits_one_and_lists_the_targets_on_stderr` | `quit` com VPN ligada sai com 1 e lista os alvos no erro. |
