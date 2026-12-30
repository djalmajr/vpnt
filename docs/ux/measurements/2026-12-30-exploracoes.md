# Explorações das jornadas, 30/12/2026

Cinco jornadas de `docs/ux/flows`, no commit `bdaa04d`, só na demonstração (`vpnt --demo-server`). Um modelo percorreu as telas com `e2e explore`, e cada achado foi repetido à mão antes de contar. Nenhuma VPN real, instalador ou componente foi usado.

| Jornada | Como terminou | O que ficou de fora |
|---|---|---|
| Ligar e desligar | 20 passos, no limite | — |
| Entender uma falha | 20 passos, no limite | — |
| Cadastrar um perfil | 20 passos, no limite | — |
| Instalar, atualizar e remover | 19 passos | instalar, atualizar e remover o componente, que a demonstração não tem |
| Cuidar pelo `ctl` | não explorada | a demonstração não atende o `ctl`; ele tem só os testes de integração |

## Achados

| Achado | Vale para o app | Destino |
|---|---|---|
| Ao trocar um perfil salvo para OpenVPN, o erro do gateway cobre o rótulo e pede um campo que a tela não tem | sim, desde a 0.5.0 | VPT-209 |
| Dois perfis podem ter o mesmo nome | sim | VPT-210 |
| `999.999.1.1` é aceito como endereço | sim | VPT-210 |
| "Verificar de novo" e "Atualizar" sem efeito num estado forçado | só na demonstração | nenhum |
| Log vazio depois de uma queda forçada | só na demonstração | nenhum |
| "Ver o que mudou" sem efeito | só na demonstração; no app, abre a página da versão | nenhum |
| Tab não sai do menu Opções; Escape não fecha o Log; a oferta de versão continua depois de escolher "Não verificar" | sim | comportamento mantido |

## Limites

- Não há registro destas explorações na ferramenta de medição: a configuração do projeto não tem uma fonte para elas, só para os testes prontos.
- Os três primeiros roteiros pararam no limite de passos, então há variações que ninguém percorreu.
