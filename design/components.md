## Components

Na espera após a queda (VPT-178, 2026-12-30), com “Reconectar sozinho” ligado, o
retrato traz `retry_at` e o cartão mostra a hora da próxima tentativa: no aviso
de `dropped` e `gateway_timeout`, depois do motivo, com `retryNotice`, e os
botões `tryNow` (principal) e `stopTrying` no lugar de Reconectar/Tentar de novo
e Ver log; com o aviso fechado, a linha de estado mostra `retryLine` com ponto
cinza e `stopTrying` à direita, no estilo de Cancelar e sem spinner; em
`offline`, a linha mantém “Sem rede no computador” e ganha `stopTrying`. Durante
a limpeza, `tryNow` fica `aria-disabled` e `stopTrying` funciona; se a hora
passa e a limpeza ainda segura a tentativa, a hora sai do texto; depois de
`stopTrying`, o foco vai ao interruptor do cartão. “Desligar tudo” fica ativo
também quando só há VPN esperando, na tela e na bandeja, e cancela a espera.

Por indicação do Djalma em 2026-12-30 (VPT-144), o resultado de um teste do
túnel pedido pela pessoa aparece na linha do cartão em `Connected` e em
`Verifying`: em curso, o texto `state.verifying`, com o interruptor esmaecido
como em `verifying` mas ainda operável; passou, `testPassed` com ponto verde;
não passou, `testNoResponse` com ponto laranja (`warning-text`). O nome
acessível do interruptor continua sendo o do estado. O resultado fica dez
segundos e some sozinho; em `Unresponsive` o aviso atual não muda. No Log, a
entrada do teste mostra só a hora e `logTestPassed` ou `logTestNoResponse`,
sem o estado. O teste automático não escreve no cartão nem no Log.

Por indicação do Djalma em 2026-11-17, o cartão de limpeza não confirmada apresenta o aviso e a ação “Conferir de novo”, com loader durante a solicitação.

Por indicação do Djalma em 2026-11-16, com uma sessão anterior terminando, o painel avisa com loader e não oferece instalar.

Por indicação do Djalma em 2026-11-15, só o interruptor do cartão liga ou
desliga, emitindo connect/disconnect explícitos conforme o snapshot. É um
botão com aria-pressed e nome acessível formado por nome do perfil e estado
traduzido. Sem resposta, o interruptor desliga; Reconectar continua no aviso.
Com senha pendente, o interruptor abre o diálogo de segredos, sem aviso extra.
Durante conexão e reconexão, o interruptor fica indisponível e só Cancelar
cancela; limpeza e estados desabilitados também bloqueiam o interruptor.
O estado continua vindo do snapshot autoritativo, sem atualização otimista.

O corpo não é clicável: só o icon-button com chevron à direita do
interruptor abre o perfil, com nome traduzido “Detalhes de {name}”.
Não há botões aninhados nem segundo foco no corpo. Quando há Notice de aviso
ou erro, a linha de status não aparece; o nome acessível do interruptor ainda
contém o estado. Sem Notice, a linha mostra o ponto na cor do estado, na mesma
caixa e centro; depois que o aviso fechável é fechado — inclusive quando
o host o reporta fechado (`noticeDismissed`) —, a linha usa `state.off`
e `muted`; durante conexão e reconexão, o spinner fica dentro do botão
Cancelar, antes do rótulo, e há um único spinner por cartão.
Cancelar é um botão real com foco próprio, menu-hover, raio de controle e
recuo horizontal space-xs.

Na espera de aprovação OpenVPN (correção VPT-58, 2026-12-01), a orientação não
antecede a evidência: sem confirmação de entrega de uma solicitação ao celular,
o estado `awaiting_approval` não reescreve o cartão. A linha de status mantém o
texto `state.connecting` e o interruptor conserva esse nome acessível, com
Cancelar e o spinner desde o primeiro instante, sem timer: por mais que a
assinatura PKCS#11 demore, o texto de aprovação nunca aparece por conta própria
e a espera é neutra do começo ao fim. O apoio é o `Help` compartilhado, ao lado
do rótulo na linha de status: a dica abre por ponteiro ou foco, fecha com
Escape e usa o texto traduzido `ovpnApprovalHint` como nome acessível, sem
`title`, sem controle novo e sem token visual novo. A mera espera jamais abre a
dica nem injeta a ordem de aprovar na linha de status. Espera, cancelamento,
saída e objeto de perfil seguem o snapshot: ao terminar a espera (conclusão,
cancelamento, recusa ou expiração) ou ao desmontar o cartão, uma dica aberta sai
do DOM junto, e uma espera nova não herda dica aberta. O estado autoritativo, as
ações, os estilos e os prazos de autenticação seguem o snapshot. A neutralização
é específica do OpenVPN: outro protocolo que chegue a esse estado mantém o
rótulo `state.awaiting_approval` e não recebe a ajuda, e o estado atual dos
demais protocolos segue o contrato existente.

A seção Segredos do perfil conserva uma linha de status por segredo e usa
um único botão no cabeçalho: Trocar quando algum segredo aplicável existe,
Informar quando nenhum existe. O mesmo diálogo atende IPsec (PSK e senha) e
SSL (senha).

Nesse diálogo, Cancelar e Escape fecham na hora, também enquanto ele guarda. A
resposta que chega depois não conecta nem fecha outro diálogo; o que já estava a
caminho fica guardado, e uma conexão já pedida segue. Com o diálogo aberto, o
erro do comando dele aparece dentro dele, num `Notice` `error` acima das ações,
com `role="alert"`, e não na página atrás; sai quando a pessoa digita ou tenta
de novo, e o que foi digitado fica. Se o diálogo já fechou, o erro aparece na
página. Um `Notice` conserva a cor do próprio tom dentro de qualquer diálogo.

Por correção do Djalma em 2026-12-18 (VPT-131), o formulário do perfil cobra
campo a campo o que o host cobra em `Profile::validate`, nunca mais estrito:
nome em branco, porta fora de 1–65535, rede que não é CIDR canônico (no
máximo 64), porta TCP do teste de túnel fora de 1–65535 ou igual a 22,
certificado SSL que não é vazio nem 64 dígitos hexadecimais e domínios
internos inválidos, em número maior que 8 ou repetidos. O aviso sai sob o
campo só depois que ele é editado — um formulário novo, intocado, não é
cobrado — com `aria-invalid="true"` e `aria-describedby` ligando o controle ao
texto `field-error`, e Salvar fica indisponível enquanto qualquer
campo estiver inválido. Gateway e endereço do teste seguem aceitando nome de
host e avisam no campo quando o host recusaria o valor. Cada tipo de VPN guarda
a própria porta: um tipo ainda não aberto começa na porta padrão dele, e voltar
a um tipo restaura a porta digitada, salva ou lida do `.ovpn` (VPT-143). O
aviso do host continua a última linha: `invalid_profile` ganhou texto próprio no
catálogo. Só na criação, uma dica informa que a senha e a chave são informadas
no cartão da VPN depois de salvar. A porta é recusada também com casa decimal,
e gateway e endereço do teste leem IPv6 pela mesma regra do próprio
formulário, nunca pelo leitor de endereços do navegador. Só no formulário
novo, com Salvar desabilitado por campo obrigatório vazio, uma linha discreta
de `hint` com `role="status"`, acima de Salvar, lista só os vazios do tipo
escolhido, na ordem da tela e com os rótulos já exibidos; o endereço do teste
aparece como "Endereço do teste". Um campo preenchido com valor inválido já
tem o próprio erro e não entra na linha, que não aparece em perfil salvo.
IPsec e Fortinet compartilham o gateway digitado; o do OpenVPN vem só do
`.ovpn` (salvo ou último importado). Ir e voltar de tipo sem digitar não é
mudança nem anuncia rascunho.

Preferências, perfis, log e confirmações ocupam o mesmo popover. Controles têm
nome acessível, foco visível e caminho por teclado. Diálogos usam dialog nativo,
com foco contido e Escape para cancelar. As confirmações de remover o
componente e o perfil mostram o Icon loader girando dentro do botão primário,
antes do rótulo, com o botão indisponível e `aria-busy`;
o texto de espera anunciado como status continua, sem spinner. O Cancelar
segue bloqueado porque a operação do helper não pode ser cancelada por ali.
O loader compartilhado tem trilha circular completa em `dim-opacity` e arco de
90° em `currentColor`, centrados em 12,12 no viewBox de 24. Sua caixa CSS mede
14 px (`icon-spinner`), não encolhe e gira pelo centro da borda; o botão usa
flex para manter ícone e texto alinhados. Respeita movimento reduzido.

O rodapé fica sempre visível na base do painel, inclusive em perfil e log,
fora de panel-content, a área rolável do conteúdo do painel. O flex reserva a
altura real do rodapé, sem sobrepor o conteúdo; a janela curta limita o painel ao viewport.
A versão usa font-control (12 px), o token pequeno existente. O menu conserva
seu portal e a reserva temporária de altura.
Por decisão do Djalma em 2026-11-19, o `Header` compartilhado também fica fixo,
no topo da superfície rolável, em todos os hosts. Ele usa `position: sticky`
com `top: 0`, fundo `surface` e `z-index: 1`: continua no fluxo e na ordem de
Tab, não muda cor, espaço nem fonte, e cobre o conteúdo que passa por baixo sem
encobrir o menu nem a dica (`z-index: 2`, ambos em portal no `body`). Só o miolo
da tela rola; o rodapé continua fora dessa área.
Voltar e as rotas do rodapé usam a mesma guarda de alterações pendentes do
perfil, inclusive na criação: confirmar descarte segue ao destino escolhido;
continuar editando preserva o formulário. Durante salvar, essas saídas ficam
indisponíveis. O perfil lembra a origem Home ou Preferências: Voltar, descarte
confirmado, salvar e remoção retornam à origem. A criação carrega a origem pela
escolha de tipo; sem origem, retorna à Home.

As quatro linhas não triviais das Preferências usam o componente compartilhado
`Help`: ícone de interrogação ao lado do rótulo, com tamanho `icon-help` de
12 px e cor `secondary`, como na referência ai-usagebar. A dica abre por
ponteiro e foco, fecha com Escape e usa o texto traduzido como nome acessível,
sem `title`. O portal no `body` acompanha rolagem e resize; o posicionamento
colide com o viewport com margem `space-md`, invertendo o lado quando preciso.
A largura máxima `hint-max-width` de 200 px e o fundo `hint-bg` vêm da
referência, pois não havia papéis equivalentes. O texto reutiliza `white` no
claro e `text` no escuro. Reutiliza texto de controle, raio pequeno, sombra
de menu e recuo `space-sm`/`space-md`.
A altura e a largura também respeitam o viewport menos duas margens; a dica
rola se não couber. Não há seta nem token de deslocamento adicional.

O menu de opções é um componente compartilhado (`Menu`, `MenuItem`,
`MenuSeparator`) sobre o mesmo primitivo Radix da referência
(`@radix-ui/react-dropdown-menu` 2.1.24, MIT): `Root` não modal, `Trigger` como
botão real com o rótulo traduzido e o ícone `down`, `Content` dentro de
`Portal`. O primitivo cuida de ancoragem viva, Escape e clique fora, navegação
por teclado, itens desabilitados, retorno de foco ao gatilho (exceto quando a
saída foi um clique fora) e limpeza; não há ARIA menu feito à mão, coordenada de
menu nem listeners globais. A medição de DOM é só de tamanho: o tamanho da janela
pedida ao host (conteúdo intrínseco do menu e distância do gatilho à borda do
painel); a posição do menu continua sendo do Radix. As linhas são `div` emitidas pelo primitivo e
estilizadas por `data-highlighted` (realce cinza no ponteiro e no teclado) e
`data-disabled` (não interativo, sem realce); o separador é a `div`
`role="separator"` do primitivo. Cada ação atual tem ícone do vocabulário
existente; nenhuma ação nova é criada.

Controles compartilhados seguem os papéis do ai-usagebar: texto de controle de
12 px, recuo horizontal de 10 px e preenchimento explícito no hover; o botão
primário e o de perigo preenchido recebem brilho 1.08 no hover
(`hover-brightness`), um token e não um valor solto.

O controle de seleção é o componente compartilhado `Select`, que embrulha um
`<select>` nativo real — mesmas props, valor controlado, `onChange`, `disabled`,
`aria-label` e opções — num `span.select-control` não interativo, sem tabstop
próprio. O ícone `down` compartilhado é `aria-hidden` e não captura ponteiro,
então clique, foco, teclado e o rótulo implícito de `field` continuam no
elemento nativo.

Por correção do Djalma em 2026-11-13, uma espera do Host não pode parecer
indisponibilidade permanente: `Toggle` e `Select` aceitam `busy`, que mantém o
bloqueio nativo (o elemento continua desabilitado de verdade e expõe
`aria-busy` enquanto durar) sem aplicar `dim-opacity` nem trocar a cor para
`secondary`. Só o `disabled` explícito e permanente usa a atenuação;
`disabled` junto com `busy` mantém a aparência permanente. Durante o `busy`, o
seletor conserva `control-height`, `control-x`, `font-control`, o raio de
controle e o ícone `down`; o interruptor conserva `switch-width`,
`switch-height`, `switch-knob`, `switch-inset` e o raio derivado. O único sinal
adicional é o cursor de progresso — sem texto novo no catálogo, spinner ou
mudança de layout. Nenhum valor otimista aparece: o estado marcado continua
vindo do snapshot autoritativo.

Por indicação do Djalma em 2026-11-15, toda linha clicável com hover dentro
de grupos (perfis em Preferências, tipos na criação) preenche a linha inteira
até as bordas do grupo, com o raio do cartão acompanhando o contêiner nos
cantos da primeira e da última linha. O foco visível continua visível.

Por correção do Djalma em 2026-11-16, o acesso de administrador instalado
usa três colunas: título e versão na primeira linha, explicação na segunda,
e lixeira à direita centralizada verticalmente nas duas linhas; as demais
`Row` continuam como estão. A versão é a
do componente, que tem número próprio, e não a do app. O botão reutiliza `icon-button` com cor neutra do
tema e nome acessível e `title` traduzidos de Remover. O clique abre a
mesma confirmação de remoção; não há rótulo separado de remoção.
Por indicação do Djalma em 2026-11-16, Instalar e Atualizar agem em um clique
no aviso, no onboarding ou nas Preferências; a autorização é a do Instalador do
macOS. O botão mostra o loader no lugar até a confirmação do componente. Com
VPN ativa, desligando ou em limpeza, fica indisponível e pede para desligá-la.
Remover mantém a confirmação.

Por indicação do Djalma em 2026-11-16, o seletor de perfis do Log é um
controle segmentado, inclusive com um só perfil: trilho `control`, segmentos
por conteúdo, seleção elevada em `surface` e texto dos demais em `secondary`.
Mantém tablist e foco por teclado. Nomes que não cabem encolhem com reticências,
sem rolagem do trilho, e o nome inteiro fica no `title`.

Por indicação do Djalma em 2026-11-15, a ação de copiar o Log usa `icon-button`
à direita na mesma linha do nome do perfil ou das abas. O botão fica fora do
`tablist`, com nome acessível e `title` traduzidos; após copiar, o ícone muda
para check e o nome traduzido informa que foi copiado. Sem linhas de log, não
há ação de cópia. O rodapé conserva apenas o texto das últimas 60 linhas.
Reutiliza o alvo de clique dos ícones de cabeçalho (`control-height`), sem novos
tokens, e mantém o fluxo atual de cópia e de seleção das abas.

### Aviso de versão nova e grupo Atualizações

O aviso (VPT-154) é um `Notice` `info` logo abaixo do cabeçalho do painel,
antes de qualquer outro aviso e dos cartões, só quando o host manda
`update.notice`. Tem o título em 600. Com `update.installable`, vêm o link “Ver
o que mudou”, que abre a página, e as ações “Atualizar” (primária,
`install_update`) e “Depois”, que esconde aquela versão. Sem `installable`, são
duas ações, nesta ordem: “Ver a versão” (primária), que abre a página, e
“Depois”. Num
`Notice` `info`, a ação sem destaque usa a cor `text`, não a cor do aviso; nos
tons `warn` e `error`, continua herdando a do aviso. Se o aviso sai da página
com o foco dentro dele, o foco vai ao primeiro controle do painel. O anúncio
vem de uma região `role="status"` visualmente oculta, montada em todas as
telas: trocar de tela não repete o anúncio, e o aviso não toma o foco.

Em Preferências, o grupo “Atualizações” fica entre “Geral” e “Teste do túnel” e
só existe quando o snapshot traz `update`. A primeira linha escolhe o modo num
`Select`, com `busy` enquanto salva. Entre “Avisar” e “Não verificar”, a opção
“Atualizar sozinho” só aparece quando o snapshot traz `update.automatic`, ou
quando o modo guardado já é `auto` — assim a tela não mostra um valor errado.
Com `auto` escolhido, a dica da linha é “Com as VPNs desligadas”, e o “?” conta
o resto: a janela tem de estar fechada e sem formulário pela metade, e uma
versão que precise da senha do Mac só vira aviso. O “?” aparece junto com a
opção. O aviso de versão nova e o botão “Atualizar” seguem iguais no modo
`auto`. A segunda mostra a versão do app, o estado como dica e um botão só: com
versão nova, a mesma ação do aviso (“Atualizar” ou “Ver a versão”); nos demais
estados, “Verificar agora”. Durante a verificação, e enquanto uma preferência é
salva, o botão usa `aria-disabled`, que conserva o foco do teclado, e mantém
rótulo e lugar. Enquanto o modo é salvo, os outros controles que gravam no app
também ficam `busy`: um comando mais novo descartaria a resposta do primeiro e,
com ela, a mensagem de uma recusa. A idade da última conferência usa uma unidade
só (s, min, h ou d) e avança sozinha.

### Diálogo da atualização

Um `Dialog` só, em qualquer tela, enquanto o snapshot traz `update.install`. O
passo vem sempre do snapshot; a interface não guarda o passo.

| `phase` | Título | Corpo | Ações |
|---|---|---|---|
| `downloading` | Atualizando para a X | Icon loader e “Baixando: 6 de 15 MB” | Cancelar |
| `checking` | Atualizando para a X | Icon loader e “Conferindo…” | Cancelar |
| `ready` | Atualizar para a X? | um parágrafo por consequência ou, sem nenhuma, “O app vai fechar e reabrir.” Com `password`, um parágrafo a mais depois dos das VPNs diz que o sistema vai pedir a senha de administrador, e “O app vai fechar e reabrir.” não aparece | Cancelar; “Desligar e atualizar” ou, sem VPN a desligar, “Atualizar” |
| `disconnecting`, `installing` | Atualizando para a X | Icon loader e o passo. Com `password`, em `installing` o passo diz para autorizar na janela do sistema | nenhuma |
| `failed`, nova tentativa ajuda | A atualização falhou | motivo, a versão que continua funcionando e o link “Baixar à mão” | Fechar; “Tentar de novo” |
| `failed`, nos outros casos | A atualização falhou | motivo e a versão que continua funcionando | Fechar; “Baixar à mão” |

Os números são em MB (milhão de bytes), arredondados, e não recuam no mesmo
download; sem tamanho, o texto é “Baixando…”. A linha de andamento usa
`progress-line`: o loader em `blue` e o texto em `secondary`.

A pergunta diz por que uma VPN fica desligada só quando ela é OpenVPN (nova
aprovação no celular); as outras têm uma frase própria, sem motivo. Com
`component`, “As VPNs só ligam depois disso.” aparece sempre. Nas falhas `vpn`,
`install`, `restart`, `canceled`, `denied`, `dependency` e `busy`, um segundo
parágrafo diz que as VPNs desligadas voltam sozinhas, menos a que precisa de
aprovação no celular ou de uma senha. As quatro últimas têm “Tentar de novo”:
senha não informada, sistema que não autorizou, pacote que falta no sistema e
outra instalação em andamento.

A ação principal (a da direita na pergunta e na falha) só aceita clique ou tecla
depois de 600 ms com o mesmo passo, a mesma versão e a mesma lista de VPNs na
tela; na falha, também o mesmo motivo. Até lá usa `aria-disabled`, sem mudar de
lugar nem perder o foco. Um aperto que começou em outra tela ou durante a espera
não vale, por mais que dure; o que não virou clique não afeta o clique seguinte.
A ordem das VPNs na lista não conta como mudança. Fechar e abrir o painel
recomeça a espera. Cancelar, Fechar e Escape nunca esperam.

“Baixar à mão” abre a página e, se ela foi aceita, sai da falha; recusada, o
diálogo fica com a mensagem. Na falha, a ação principal é a da direita.

Escape equivale a Cancelar e, na falha, a Fechar (`cancel_update`); em
`disconnecting` e `installing` não faz nada. Ao abrir, o foco vai à primeira
ação; se um passo tira o botão focado, vai à primeira ação do passo novo ou, sem
ações, ao diálogo, que não desenha o anel de foco: o anel é dos controles. Ao
fechar, volta para onde estava ou, se aquele controle saiu
da página, ao primeiro controle do painel. Uma região `role="status"` oculta,
dentro do diálogo, anuncia cada passo uma vez, sem os bytes. Se a lista de VPNs
mudou, sozinha ou na resposta `update_changed`, o diálogo fica, com a lista nova
e um `role="alert"`, que sai no próximo clique aceito.
Os passos sem botão, e a espera dos diálogos de sair, de remover uma VPN e de
remover o componente, usam `noWayOut` no `Dialog`, sem `aria-busy="true"`: um
leitor de tela pode calar a região dentro dele.
Um erro de comando aparece dentro do diálogo, não no painel atrás dele.

A operação do componente usa `installing` só quando o Instalador do macOS abre.
Quando o componente já está instalado e o caminho de senha é usado, o snapshot
traz `updating`: o botão fica ocupado, a janela de senha do macOS é o passo a
concluir e o aviso usa o texto de `componentUpdatePending`. Entre o clique e o
primeiro snapshot, o aviso é `componentUpdateStarting`, que não diz qual janela
abre. Os dois valores
bloqueiam a mesma forma (`!!snapshot.componentOperation`); o fim da operação
volta ao estado anterior e a mensagem de falha de hoje, com o botão pronto
para tentar de novo.

### Edição por teclado (menu Editar nativo)

Os atalhos padrão de edição (⌘Z, ⇧⌘Z, ⌘X, ⌘C, ⌘V, ⌘A) vêm do menu Editar nativo
do aplicativo (Desfazer, Refazer, Recortar, Copiar, Colar, Selecionar Tudo), que
envia os seletores padrão ao responder em foco, sem alvo explícito. A WebView e
seus campos de texto continuam sendo o responder; a UI não lê nem escreve a
área de transferência por JavaScript, não intercepta teclas e não ganha IPC ou
permissão nova. Os rótulos vêm do catálogo compartilhado pt-BR/en-US e seguem
o idioma já validado do host. Sem novos tokens nem alteração visual da UI.

### Ícone da barra de menus

Usar os mesmos três SVGs empacotados do Linux (`packaging/linux/vpnt.svg`,
`vpnt-one.svg` e `vpnt-warn.svg`) como imagens de template, acompanhando a
aparência da barra: cadeado aberto quando nenhum túnel está verificado,
cadeado fechado para um ou mais túneis verificados de qualquer família
(IPsec, Fortinet SSL ou OpenVPN, sem contagem) e o triângulo de alerta para
erro, túnel sem resposta ou componente não verificado. Por decisão do Djalma
em 2026-12-12 (VPT-81), Linux e macOS compartilham as três leituras e a mesma
arte; não se usam mais SF Symbols nesta leitura. Por correção do Djalma em 2026-11-14, estados em andamento
(conectando, verificando, reconectando, desconectando) não são alerta: leem como
desligado e não fecham o cadeado.
Somente o snapshot autoritativo do helper instalado pode fechar o cadeado;
demonstração mantém o cadeado aberto. Preservar a proporção em 18 pt de altura.
