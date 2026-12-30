# Variante Linux Omarchy

O tema aplica-se somente quando o shell define `data-desktop="omarchy"` em `<html>`; `data-omarchy-mode` escolhe os fallbacks claro ou escuro e o esquema nativo. As propriedades do shell são consumidas por `var()`, portanto alterações ao vivo propagam sem recarga. Outros desktops conservam o contrato existente. A exceção de layout abaixo é independente do tema.

## Exceção de layout no Linux

Vale para **todo** shell com `data-platform="linux"`, com ou sem `data-desktop="omarchy"`; este último continua regendo só as cores e a geometria do tema. Em 2026-11-19, o app real no Omarchy mostrou uma segunda barra de rolagem na janela, além da rolagem de navegação em `.panel-content`. O recorte adotado é só:

```css
:root[data-platform="linux"] { overflow: hidden; }
```

Sem `height: 100%` e sem regra no `body`: `html` e `body` permanecem em fluxo natural. A navegação rola em `.panel-content`, acima do rodapé, que não faz parte da superfície rolável. Os portais do menu Options e da dica acessível moram no `body` e usam `position: fixed` (Radix Popper com `strategy: "fixed"` e `help-tooltip`), então não dependem de um contexto de rolagem na raiz; o limite final é o recorte físico da janela do host. Ao abrir o menu, a janela recebe uma reserva temporária de altura, liberada ao fechar; se faltar altura física, o conteúdo rola em `.panel-content` e o rodapé continua visível. Nenhum token novo entra nesta exceção. A prova nativa com o app instalado continua pendente; veja os passos manuais no relatório da rodada.

Por decisão do Djalma em 2026-11-19, o teto de 720 px não se aplica ao Linux: o
mesmo token existente é reescrito sob `:root[data-platform="linux"]` para
`--panel-max-height: 100vh`, e `ui/src/panelSizing.ts` não limita o pedido ao
teto quando o marcador está presente. A UI pede a altura natural do conteúdo,
com piso em `panel-min-height` (480 px) e sem teto de 720; o host limita só pelo
piso de 180 px e pela altura disponível calculada em `frame_with_gap` (altura do
monitor menos áreas reservadas, margem e gap). A reserva temporária do menu
continua valendo. Quando o conteúdo passa da altura disponível, só o miolo rola:
o cabeçalho é sticky (com `scroll-padding-top` igual à altura do cabeçalho mais
`space-sm`, para o foco por teclado não parar sob ele; no WebKit o caminho de
foco para alguns pixels antes do padding, medido no macOS e no Linux) e o rodapé fica fora da superfície rolável
em todos os hosts. Sem geometria do monitor (posicionador ausente ou com falha),
o host não sabe a altura disponível e mantém o teto de 720 px
(`placement::unplaced_height`). No macOS nada muda: o teto de 720 px continua.

## Ícone simbólico na bandeja

Por indicação do Djalma em 2026-12-01, a bandeja sob o Omarchy segue o padrão da
bandeja do Omarchy: o mesmo ícone do produto e a aparência determinada pelo tema.
O mecanismo é o do próprio shell, sem paleta nem arte especial do Omarchy.

- O recurso de cada leitura é a arte do vpnt daquela leitura: `vpnt.svg` (cadeado
  aberto), `vpnt-one.svg` (um ou mais túneis verificados, sem contagem nem
  família) e `vpnt-warn.svg` (alerta), todas em `packaging/linux`. Por decisão do
  Djalma em 2026-12-12 (VPT-81), o macOS usa os mesmos três SVGs como imagens
  template na barra de menus: a mesma arte nos dois sistemas. Rasterizadas em 32×32, suas
  máscaras alpha coincidem pixel a pixel com as máscaras de 1.024 pixels que
  `icon::TrayState::rgba` desenha (o cadeado aberto são os mesmos 347 opacos de
  sempre, sem semi-transparência), então o desenho preservado é o mesmo nos dois
  caminhos, por leitura.
- O PKGBUILD instala cada arte duas vezes em `usr/share/icons/hicolor/symbolic/apps`:
  como `<nome>.svg`, o recurso temático de sempre, e como `<nome>`, o mesmo arquivo
  sem extensão (`vpnt-symbolic`, `vpnt-one-symbolic`, `vpnt-warn-symbolic`).
  Hicolor é o tema de reserva de toda busca por nome,
  inclusive a do provedor de imagens da barra.
- Quando `omarchy::detect` reconhece o Omarchy, o tray procura, **para a leitura
  atual**, o arquivo sem extensão nos diretórios do caminho de ícones
  (`$XDG_DATA_HOME`, `$XDG_DATA_DIRS`, com os padrões da spec). Para uma cópia da
  arte empacotada daquela leitura em caminho absoluto, UTF-8 e sem `?` nem `%`,
  registra **o caminho absoluto dele** como `IconName` por `with_native_icon`. A
  versão travada (`tray-icon 0.26.1`, KSNI) publica esse nome e esvazia o
  `IconPixmap`. Um `?` esconde o sufixo da regra de cor da barra, e um `%` altera o
  caminho que o Quickshell abre. Recursos inválidos e caminhos incompatíveis são
  pulados. Sem cópia utilizável daquela leitura, publica-se o pixmap RGBA dela —
  uma variante corrompida não arrasta as outras.
- Fora do Omarchy, publica-se o pixmap RGBA da leitura, sem nome nenhum: o que foi
  medido aqui é o comportamento da barra do Omarchy, e nenhum outro host é
  instado a resolver um nome.
- A troca de leitura é dinâmica e substitui só o payload do item (`set_icon` /
  `set_native_icon` no mesmo `TrayIcon`): o item criado no arranque com a leitura
  aberta é o único do processo, e a busca do alias e a checagem de conteúdo se
  refazem a cada publicação, de modo que arte instalada ou corrompida depois do
  arranque é seguida sem reabrir o app.
- Por que o caminho e não o nome `vpnt-symbolic`: no shell já em execução, a busca
  pelo nome temático ficou registrada como ausente e não se refaz no mesmo
  processo — é o quadrado liso do relatório, com `Could not load icon
  vpnt-symbolic` no log. Um caminho é lido do disco, e a URL `image://icon//…`
  dele é nova para a barra, portanto a reserva envenenada não o alcança.
- O caminho convencional (`IconThemePath`) exigiria patch na dependência: o
  backend KSNI do `tray-icon 0.26.1` (`src/platform_impl/ksni/mod.rs:181`) não
  implementa `icon_theme_path`, que fica no vazio padrão do ksni
  (`ksni-0.3.7/src/lib.rs:151`); `set_icon_theme_path` só existe no backend
  libappindicator. Um nome terminado em `.svg` perderia o sufixo que a regra da
  barra lê, daí o arquivo sem extensão.
- O `Tray.qml` da barra reconhece o sufixo `-symbolic` (`iconIsSymbolic`) e pinta
  `root.foreground` — o texto da barra, `[bar].text` — através da máscara alpha do
  ícone (`TrayIcon`). O caminho publicado termina em `-symbolic`, então a regra vale
  nele. Cor, contraste e opacidade ficam com o tema e se refazem na troca de tema
  sem reabrir o app.
- Invariantes nos dois caminhos: identificação `TRAY_ID` (`vpnt`), alvo de clique,
  tooltip, título, o clique esquerdo que abre o painel e o menu do clique direito
  (seção abaixo). Nenhum token novo entra aqui; as
  janelas, os catálogos, os perfis e o estado dos túneis não mudam.

### Prova do caminho simbólico

Sonda de pixel real: Quickshell aninhado (`qs 0.3.2.r7.g2b4501a`, o instalado
aqui), D-Bus de sessão privado, `HOME` e tema privados, o widget `Tray.qml` da
barra instalado renderizado ao pé da letra, o app de verdade no barramento, e o slot
da bandeja capturado e medido pixel a pixel (`Image.grabToImage`). O tema da sonda põe
`[bar].text = #ff00aa` e um verde discrepante em `colors.toml/foreground`, para que
uma fonte errada de cor aparecesse nos pixels. Em `.soho/vpt59/probe/`:

| caso | publicado | `Could not load icon` | pixels |
| --- | --- | --- | --- |
| `path-present` | `IconName` = caminho absoluto do alias, `IconPixmap` vazio | 0 | cadeado, 30,54% do slot, 4 cantos transparentes, tinta `#ff00aa` |
| `no-alias` | `IconName` vazio, `IconPixmap` 1× 32×32 RGBA | 0 | cadeado, 27,08%, 4 cantos, tinta `#ffffff` (a desenhada) |
| `alias-hostile` (diretório com `%`) | idem ao de cima | 0 | idem ao de cima |
| Alias corrompido | `IconName` vazio, `IconPixmap` 1× 32×32 RGBA | 0 | cadeado desenhado pelo app |

A URL que a barra pediu foi `image://icon//<caminho>/vpnt-symbolic`, com
`iconIsSymbolic` verdadeiro; a máscara GPU do mesmo arquivo, medida à parte, é
idêntica pixel a pixel aos 347 de 1.024 pixels da arte. O controle anterior à
checagem de conteúdo reproduziu o quadrado com um aviso de carga para o caminho
do alias. O aviso da barra real identificava o nome temático.

Aceite das quatro leituras então vigentes (host Omarchy do Djalma, 2026-12-01,
no candidato desta fatia; desde a decisão de 2026-12-12, VPT-81, as leituras são
três — aberto, fechado para um ou mais túneis e alerta — com os mesmos três SVGs
no Linux e no macOS): as quatro transições e a dispensa com reapresentação rodaram no
pipeline GTK/Tray real com D-Bus privado e snapshots sintéticos — zero, um, dois
perfis da mesma família, alerta, alias inválido → pixmap e volta ao simbólico,
painel oculto incluído; o pixmap ARGB publicado no D-Bus coincidiu nos 1.024
pixels com a máscara empilhada e o ID do item SNI não mudou em nenhuma troca. A
receita Arch com o PKGBUILD das oito entradas simbólicas foi construída e o
pacote conferido contra os SVGs de `packaging/linux`.

## Menu do clique direito na bandeja

Por decisão do Djalma em 2026-12-14 (VPT-85), o clique direito no ícone da bandeja
no Linux abre o menu do protótipo (`design/build-proto.mjs`, "Menu do clique
direito"). O host SNI decide o gesto: o clique esquerdo chama `Activate` e chega ao
app como clique, que abre o painel; o clique direito abre o dbusmenu que o item
publica. Antes desta decisão o item publicava um dbusmenu vazio, e a barra do
Omarchy mostrava um menu em branco.

- Ordem: uma linha por VPN, na ordem dos perfis, como `<nome> — <estado>`;
  separador; "Desligar tudo"; "Abrir painel"; "Preferências"; separador; "Sair".
  Sem perfis, a seção de VPNs e o primeiro separador não aparecem.
- O estado de cada linha é o mesmo que o painel mostra, lido do snapshot
  autoritativo; o host não guarda estado próprio de túnel. Nenhuma linha diz
  "Desligado" para um estado que não é desligado.
- Clicar numa VPN envia o comando tipado `Toggle` ao actor: a direção (ligar ou
  desligar) sai do estado atual do túnel, não do rótulo do menu. O cartão do
  painel, por sua vez, envia `connect` ou `disconnect` conforme o estado que
  mostra. A linha fica
  desabilitada nos estados que o broker recusa (offline, helper ausente, programa
  ausente); sem segredo, o clique abre o painel, onde está o diálogo.
- "Desligar tudo" fica desabilitado quando nenhuma VPN está ligada. "Abrir painel"
  abre e foca o painel, sem alternar. "Preferências" abre o painel na página de
  preferências.
- "Sair" segue o mesmo fluxo tipado do painel e do macOS, com a confirmação de
  fechar com VPN ligada (VPT-46): o menu nunca encerra o processo direto, e o
  painel abre quando a saída pede confirmação ou falha.
- Os rótulos vêm dos catálogos compartilhados pt-BR/en-US e seguem o idioma
  efetivo. No macOS o menu de contexto do item continua só com "Sair".

## Ícone do lançador

O lançador do Omarchy (Quickshell, `AppLibrary.qml`) desenha o arquivo do `Icon=` como uma imagem comum, sem tingir ícones de aplicativo pelo tema; com a arte monocromática `fill="currentColor"` do pacote, o cadeado aparecia preto sobre qualquer fundo. Duas peças resolvem cada ambiente:

- **Todo desktop:** o pacote instala também um ícone colorido do aplicativo, `packaging/linux/vpnt-app.svg` (quadrado azul com escudo branco e cadeado, derivado de `assets/macos/AppIcon.svg`), em `usr/share/icons/hicolor/scalable/apps/vpnt.svg`. As instalações simbólicas continuam, byte a byte, da arte monocromática `packaging/linux/vpnt.svg`, e os dois `.desktop` mantêm `Icon=vpnt`.
- **Omarchy:** o índice do lançador procura primeiro `~/.local/share/icons` e só depois o diretório do sistema. Quando `omarchy::detect` reconhece o Omarchy, o app em execução mantém ali uma cópia monocromática tingida em `$HOME/.local/share/icons/hicolor/scalable/apps/vpnt.svg`, sem depender de `XDG_DATA_HOME`: o índice do lançador lê `$HOME/.icons`, `$HOME/.local/share/icons` e `$XDG_DATA_DIRS`, nunca `XDG_DATA_HOME`. Na cópia, o `fill="currentColor"` é substituído pela cor do texto do menu do tema (`[menu] text` do `shell.toml` mesclado, resolvido como `[popups]`; sem ela, o `foreground` do `colors.toml`). Sem um `HOME` absoluto, nada é escrito. A escrita acontece no arranque com o tema inicial e a cada `UserEvent::Theme`, de forma atômica (temporário no mesmo diretório e rename), e é pulada quando o conteúdo já é idêntico, para não tocar o índice do lançador à toa. Sem cor resolúvel, nada é escrito e o arquivo existente fica como está.

A cópia traz o comentário `<!-- vpnt:omarchy-launcher-icon -->` logo após a tag raiz, que a identifica como nossa. Nunca seguimos nem substituímos um symlink no destino, e um arquivo sem o marcador — um ícone do próprio usuário — nunca é sobrescrito: a escrita é pulada e registrada no log a cada tentativa (arranque e troca de tema). Fora do Omarchy, no arranque, a cópia só é removida se for um arquivo regular com o marcador; symlink, diretório ou arquivo alheio permanecem intactos. Erros dessa manutenção cosmética são registrados e nunca derrubam o arranque. A lógica vive em `src/desktop_linux/launcher_icon.rs`, com a cor exposta por `Theme::launcher_icon_color` em `omarchy.rs`, sem alterar as variáveis CSS do painel.

## Mapa de cores

`<original>` representa o último fallback da coluna à direita (claro / escuro). Valores iguais em ambos são repetidos. Os nomes são os tokens de cor de `styles.css`.

| Token | Propriedade e cadeia | Fallback final claro / escuro |
| --- | --- | --- |
| `--surface` | `var(--omarchy-popup-background, var(--omarchy-background, <original>))` | `#ffffff` / `#1e1e1e` |
| `--card` | `var(--omarchy-lighter-background, var(--omarchy-background, <original>))` | `#f2f2f2` / `#292929` |
| `--menu` | `var(--omarchy-popup-background, var(--omarchy-background, <original>))` | `#ffffff` / `#2b2b2b` |
| `--separator` | `color-mix(in srgb, var(--omarchy-foreground, var(--omarchy-popup-text, <original>)) 25%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `rgba(0, 0, 0, 0.1)` / `rgba(255, 255, 255, 0.1)` |
| `--text` | `var(--omarchy-popup-text, var(--omarchy-foreground, <original>))` | `rgba(0, 0, 0, 0.85)` / `rgba(255, 255, 255, 0.85)` |
| `--secondary` | `var(--omarchy-foreground, var(--omarchy-popup-text, <original>))` | `rgba(0, 0, 0, 0.55)` / `rgba(255, 255, 255, 0.55)` |
| `--disabled` | `color-mix(in srgb, var(--text) 55%, var(--surface))` | `rgba(0, 0, 0, 0.55)` / `rgba(255, 255, 255, 0.55)` |
| `--control` | `color-mix(in srgb, var(--omarchy-foreground, var(--omarchy-popup-text, <original>)) 4%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `rgba(0, 0, 0, 0.06)` / `rgba(255, 255, 255, 0.08)` |
| `--control-hover` | `color-mix(in srgb, var(--omarchy-foreground, var(--omarchy-popup-text, <original>)) 8%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `rgba(0, 0, 0, 0.1)` / `rgba(255, 255, 255, 0.14)` |
| `--menu-hover` | `color-mix(in srgb, var(--omarchy-foreground, var(--omarchy-popup-text, <original>)) 8%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `rgba(0, 0, 0, 0.06)` / `rgba(255, 255, 255, 0.1)` |
| `--field` | `var(--omarchy-dark-background, var(--omarchy-background, <original>))` | `#ffffff` / `#1e1e1e` |
| `--switch-off` | `var(--omarchy-muted, var(--omarchy-selection, <original>))` | `#d9d9d9` / `#454545` |
| `--blue` | `var(--omarchy-blue, var(--omarchy-accent, <original>))` | `#007aff` / `#0a84ff` |
| `--action` | `var(--omarchy-accent, var(--omarchy-blue, <original>))` | `#0066d6` / `#0a69d1` |
| `--link` | `var(--omarchy-blue, var(--omarchy-accent, <original>))` | `#0062cc` / `#5cadff` |
| `--green` | `var(--omarchy-green, var(--omarchy-accent, <original>))` | `#34c759` / `#30d158` |
| `--orange` | `var(--omarchy-orange, var(--omarchy-yellow, <original>))` | `#ff9500` / `#ff9f0a` |
| `--orange-text` | `var(--omarchy-orange, var(--omarchy-yellow, <original>))` | `#8f4c00` / `#ffb340` |
| `--red` | `var(--omarchy-red, var(--omarchy-accent, <original>))` | `#ff3b30` / `#ff453a` |
| `--red-text` | `var(--omarchy-red, var(--omarchy-accent, <original>))` | `#b8221a` / `#ff8f87` |
| `--red-fill` | `var(--omarchy-red, var(--omarchy-accent, <original>))` | `#c92a20` / `#c92a20` |
| `--gray` | `var(--omarchy-muted, var(--omarchy-foreground, <original>))` | `#a3a3a3` / `#7a7a7a` |
| `--warn-bg` | `color-mix(in srgb, var(--omarchy-yellow, var(--omarchy-foreground, <original>)) 15%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `#fff1d6` / `#3b2c12` |
| `--warn-fg` | `var(--omarchy-yellow, var(--omarchy-foreground, <original>))` | `#7a4a00` / `#ffc266` |
| `--error-bg` | `color-mix(in srgb, var(--omarchy-red, var(--omarchy-foreground, <original>)) 15%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `#ffe5e3` / `#3e1f1c` |
| `--error-fg` | `var(--omarchy-red, var(--omarchy-foreground, <original>))` | `#a8201a` / `#ff9a91` |
| `--info-bg` | `color-mix(in srgb, var(--omarchy-blue, var(--omarchy-foreground, <original>)) 15%, var(--omarchy-popup-background, var(--omarchy-background, <original>)))` | `#e3f0ff` / `#14283d` |
| `--info-fg` | `var(--omarchy-blue, var(--omarchy-foreground, <original>))` | `#00529e` / `#7cbcff` |
| `--white` | `var(--omarchy-dark-background, var(--omarchy-background, <original>))` | `#ffffff` / `#ffffff` |
| `--scrim` | `color-mix(in srgb, var(--omarchy-dark-background, var(--omarchy-background, <original>)) 50%, transparent)` | `rgb(0 0 0 / 24%)` / `rgb(0 0 0 / 24%)` |
| `--hint-bg` | `var(--omarchy-lighter-background, var(--omarchy-background, <original>))` | `#4a4a4a` / `#383838` |

## Misturas

Separador usa 25% do foreground sobre o fundo do popup; controles normais usam 4%, e hover de controles e menu 8%, para distinguir camadas mantendo a paleta. Aviso, erro e informação usam respectivamente 15% de amarelo, vermelho e azul sobre o fundo do popup, preservando a cor sem competir com o texto. O scrim usa 50% do fundo escuro com transparência. Essas misturas acompanham o tema; se uma propriedade faltar, suas cadeias usam o fallback da tabela. O `::placeholder` de `input` e `textarea` usa 70% de `--text` sobre `--field`: o exemplo tem contraste menor com o fundo do campo que o valor digitado (mais apagado, não necessariamente mais claro), e fica em 4,5:1 ou mais nas paletas padrão e na do Omarchy de referência, sem trocar `--text` nem `--secondary`. Essa mistura vive em `styles.css` e vale para todos os hosts, inclusive o macOS. `--disabled` usa 55% de `--text` sobre `--surface`: no Omarchy `--secondary` é o próprio `foreground`, então um botão desligado pintado com `--secondary` tinha a mesma cor de texto que um botão ligado; a mistura o separa do texto ligado e do texto de um botão primário ligado. No realce, `--secondary` vira `--text` (ver `DESIGN.md`): medido em 27/12/2026, a aba não selecionada tinha 4,31:1 no claro e 3,85:1 no escuro, e a descrição na linha de tipo de VPN, 4,46:1 nos dois temas, com o texto de 55% sobre o fundo realçado.

## Geometria e animação

O painel não tem borda no CSS: ele é uma janela do Hyprland, que já desenha a borda com a cor do tema e `general:border_size` (hoje 2 px). Decisão do Djalma, 16/11/2026: a borda própria era redundante. `--omarchy-border-width` e `--omarchy-popup-border` continuam injetadas, sem uso no contorno externo. O raio externo usa `--omarchy-radius` (fallback 0 px). Os raios internos `sm`, `control`, `card`, `panel` e `popover`, além do switch, seu botão e abas, seguem o mesmo raio; isso evita cantos residuais quando o tema é reto. O posicionador nativo calcula o respiro como metade de `general:gaps_out` do Hyprland, hoje 5 px abaixo da barra e nas laterais, e soma `general:border_size`, porque o Hyprland desenha a borda da janela por fora da geometria, enquanto o cartão do Omarchy a desenha por dentro. Assim o espaço visível entre a barra e a borda fica igual ao dos popovers do Omarchy (hoje a janela fica a 7 px). Não é margem CSS. A entrada usa fade pela regra de janela `popin 100%`. Num workspace flutuante, o Omarchy carrega o plugin hyprbars e desenha uma barra de título de 30 px acima de cada janela. Acima do painel, essa barra ficava atrás da barra do topo e aparecia como uma faixa no respiro. Por isso, a regra de abertura pede `hyprbars:no_bar` enquanto o plugin está carregado. Quando a altura muda com o painel visível, quem redimensiona e reposiciona a janela é o Hyprland. Antes disso, o GTK solta os limites de tamanho. O Hyprland mantém o centro de uma janela flutuante que muda o próprio tamanho; se o GTK seguisse preso à altura antiga, recusaria o pedido e o painel cresceria em torno do centro, subindo para trás da barra.

O clique na bandeja define onde o painel abre. Sem clique (app aberto de novo pelo menu, `vpnt --show`), ele abre no fim da barra do monitor onde está o mouse, onde ficam os ícones da bandeja. Se o mouse estiver sobre a barra, vale a posição dele ao longo dela. Depois de um clique na bandeja, uma nova abertura sem clique repete o lugar desse clique. Sem barra em cima nem embaixo, o painel vai para a borda mais próxima do mouse.

## Identidade da janela e a dock da barra

Sob Omarchy com Hyprland, o processo do painel define `dev.djalmajr.vpnt.panel` como program name antes de inicializar o GTK (`panel_prgname` em `src/desktop_linux/mod.rs`). O GTK 3 copia o program name no id que a dock consulta (`Dock.qml`, `DockModel.js`): a janela só entra na dock quando o id casa uma entrada desktop visível. A entrada correspondente, `packaging/linux/dev.djalmajr.vpnt.panel.desktop`, é empacotada com `NoDisplay=true`, então abrir o popover pela bandeja não acrescenta ícone à dock nem ao app grid, e o lançador normal segue sendo `vpnt.desktop`, que permanece visível. Fora desse ambiente o processo mantém o program name `vpnt`. A identidade da bandeja (`TRAY_ID`) e a do GApplication (criado sem app id) não mudam. As regras de janela do Hyprland — preparação, abertura e alternativas, todas geradas de `WINDOW_MATCH_TABLE` em `src/desktop_linux/placement.rs` — casam as duas classes (`vpnt` e `dev.djalmajr.vpnt.panel`, com os pontos escapados) e o título `VPN Tray`, para continuarem valendo com qualquer uma das identidades.

## Contraste no tema atual

Calculado pela luminância relativa sRGB e razão `(L_clara + 0,05) / (L_escura + 0,05)`, incluindo misturas sRGB de 15%. Fundo do popup `#1a1b26`, texto `#a9b1d6`, cartão `#24283b` e texto em botões preenchidos `#13141c`.

| Par texto / fundo | Razão |
| --- | ---: |
| Texto / painel | 8,10:1 |
| Texto / cartão ou dica | 6,90:1 |
| Secundário / painel | 8,10:1 |
| Link / painel | 6,79:1 |
| Aviso / aviso | 6,36:1 |
| Erro / erro | 5,11:1 |
| Informação / informação | 5,25:1 |
| Texto / botão primário | 7,29:1 |
| Texto / botão destrutivo preenchido | 6,93:1 |

Esses pares atingem 4,5:1 no tema atual. Outros temas e combinações não foram medidos; o shell fornece cores arbitrárias e não garante contraste.

## Contrato preservado

Tipografia, espaçamento interno, dimensões, estados, acessibilidade, conteúdo e comportamento seguem `DESIGN.md`. A exceção específica Omarchy é o mapa de cores e a geometria descritos acima. O recorte da raiz vale só com `data-platform="linux"`. A cor do `::placeholder` é a única regra compartilhada com o macOS e os outros Linux; fora isso, o visual deles não é alterado.
