# VPN Tray

Ícone de bandeja (tray) para ligar, desligar e acompanhar VPNs no macOS, no
Windows e no Linux, com a mesma interface nos três.

> No macOS, conexão testada com gateways reais: IPsec IKEv2, SSL da Fortinet e
> OpenVPN com token PKCS#11, inclusive os três ligados ao mesmo tempo pelo app
> no canal `prd` (25/11/2026). O aplicativo foi lançado na versão 0.1.0, e a
> abertura no login e a entrega de notificações seguem sem aceite completo. No
> Linux, IPsec IKEv2 e SSL da Fortinet pelo serviço `vpnt-tunneld` e OpenVPN
> pelo helper de rede, com pacote para Arch e aceite real registrado em
> 27–28/11/2026; a vigilância do roteamento durante a sessão e a limpeza com
> prova de parada têm evidência de fixtures e namespace isolado e ainda
> dependem de aceite manual. Windows: não iniciado. O estado de cada camada,
> com a evidência nativa, simulada, de fixture e a validação com gateways
> reais, está em [`VALIDATION.md`](VALIDATION.md).

## Proposta

- **Host em Rust**, um binário único, com `tao` (laço de eventos), `tray-icon`
  (ícone na barra ou bandeja) e `wry` (webview nativa do sistema: WKWebView,
  WebView2 ou WebKitGTK).
- **Interface web única** no popover, igual nos três sistemas.
- **Idiomas da interface:** português do Brasil (`pt-BR`) e inglês dos Estados
  Unidos (`en-US`). O protótipo visual permanece em português.
- **Perfis de VPN** configuráveis. Os primeiros tipos previstos são IPsec IKEv2
  (strongSwan) e SSL VPN da Fortinet (openfortivpn).
- **Estado real do túnel**: além de saber se o cliente está rodando, o VPN Tray
  testa se o tráfego passa. Um túnel que parece ligado mas não responde
  aparece como "sem resposta", com a opção de reconectar.
- **Segredos só no chaveiro do sistema**, nunca em arquivo nem em argumento de
  linha de comando.

## Servidor MCP para agentes

`vpnt mcp` é um servidor [MCP](https://modelcontextprotocol.io) por stdio, no
Linux e no macOS. Com ele, um agente vê o estado das VPNs e liga, religa ou
desliga uma delas. O VPN Tray precisa estar aberto: cada ferramenta executa o
comando equivalente do `vpnt ctl` e devolve o JSON dele. Há duas diferenças de
forma: o histórico do `vpn_log` vem dentro de `log`, e o `app_quit` aceito
devolve um objeto vazio, porque o `vpnt ctl quit` não imprime nada.

Para registrar o servidor num cliente MCP, use:

```json
{"command": "vpnt", "args": ["mcp"]}
```

| Ferramenta | Argumentos | O que faz |
|---|---|---|
| `vpn_status` | nenhum | Mostra os perfis, com o estado, a sessão e o histórico de cada um |
| `vpn_log` | `profile` | Mostra o histórico de estados de um perfil |
| `vpn_connect` | `profile`, `wait_seconds` | Liga um perfil e espera o túnel |
| `vpn_reconnect` | `profile`, `wait_seconds` | Derruba o túnel, liga de novo e espera |
| `vpn_disconnect` | `profile` | Pede ao app para desligar um perfil, sem esperar o túnel cair |
| `vpn_probe` | `profile` | Pede ao app um teste de tráfego agora |
| `app_quit` | `disconnect` | Fecha o app. Com VPN ligada, recusa e devolve os perfis ligados; com `disconnect: true`, desliga todas as VPNs ligadas antes de fechar |

`profile` aceita o id ou o nome exato do perfil. `wait_seconds` vai de 1 a 600;
sem ele, a espera é de 45 segundos. Depois que o app recebe o pedido, cancelar a
chamada ou deixar o prazo acabar não interrompe a tentativa: ela continua no app,
e `vpn_disconnect` a encerra. O servidor executa até 8 chamadas ao mesmo tempo.
Quando um comando falha, o resultado traz `error`, com o código do `vpnt ctl` em
`code` e o código de saída dele em `exitCode`.

Ficam de fora do servidor: senha, PSK, PIN e aprovação; criar, mudar ou remover
perfil; preferências; certificados; o componente privilegiado; atualizar o app; e
desligar todas as VPNs sem fechar o app. Essas ações ficam no app, e parte delas também no
`vpnt ctl`.

### Skill para agentes

`skills/vpnt/SKILL.md` ensina a um agente o que as ferramentas não dizem: quando
religar uma VPN, quando parar e chamar uma pessoa e como não derrubar a VPN de
outra sessão. Ela serve com o servidor MCP ou só com o `vpnt ctl`. Para usar,
copie a pasta `skills/vpnt` para a pasta de skills do seu agente. No Claude Code:
`~/.claude/skills/vpnt`.

## Desenvolvimento no macOS

O canal é fixado no build por `VPNT_CHANNEL`: sem a variável, Cargo e todos
os scripts macOS usam `dev`; produção exige `VPNT_CHANNEL=prd`. Valores vazios
ou diferentes de `dev`/`prd` são recusados. A fonte comum é
`native/identifier-channels.conf`, lida por `build.rs` e
`scripts/macos/identifiers.py`:

| Canal | Domínio | Base DNS reversa |
| --- | --- | --- |
| `dev` (padrão) | `vpnt-dev.djalmajr.dev` | `dev.djalmajr.vpnt-dev` |
| `prd` (explícito) | `vpnt.djalmajr.dev` | `dev.djalmajr.vpnt` |

App, helper, runtime, staging, adaptadores, pacote do componente, serviço de
credenciais e domínio de preferências derivam dessa base, preservando seus
sufixos. Login e notificações admitem o bundle do canal compilado. Os arquivos
sudoers normalizam pontos/hífens da base para `_` (sudo ignora arquivos com
ponto); seus aliases usam a mesma base normalizada em maiúsculas. O nome
visível do aplicativo permanece VPN Tray. Não há migração de instalações
anteriores.

Para preparar produção futuramente, use a mesma seleção em toda a cadeia:

```bash
export VPNT_CHANNEL=prd VPNT_BUILD_PROFILE=release
cargo build --release --locked --bins
python3 scripts/macos/build-askpass.py
python3 scripts/macos/build-runtime.py
python3 scripts/macos/prepare-installation.py
python3 scripts/macos/package-installation.py --payload "target/vpnt-installation/ID_DO_PAYLOAD"
python3 scripts/macos/package-app.py --output "target/prd/VPN Tray.app" --component-payload "target/vpnt-installation/ID_DO_PAYLOAD"
```

Os empacotadores leem uma seção Mach-O gravada no build para recusar binários
de outro canal, sem executá-los. Recompile também o runtime ao trocar o canal;
um manifesto do outro canal é recusado. As saídas locais padrão continuam em
`target/`; use `--output`/`--binary` no empacotador do app para conservar builds
dos dois canais. `build-askpass.py` respeita `CARGO_TARGET_DIR`, e o preparador
aceita `--build-dir CAMINHO/PERFIL` para os adaptadores de um build isolado, com
`PERFIL` igual a `release` numa versão publicada.

**Limite de coexistência:** o estado privilegiado em
`/Library/Application Support/vpnt` (perfis, locks, admissões, recibo e journal)
continua compartilhado e exige uma decisão separada antes de instalar os dois
canais juntos. Os testes de separação cobrem identificadores, ferramentas,
serviço de credenciais e política, sem afirmar isolamento desse estado.
O charon grava nesse estado `logs/charon.log` (só root, 0600, nível máximo 2,
`enc = 0` para suprimir o dump de payload decifrado no erro de padding) e conserva
a tentativa anterior em `logs/charon.previous.log`, com teto de 8 MiB por arquivo.
O openfortivpn grava `logs/openfortivpn.log` (só root, 0600, mesma rotação para `logs/openfortivpn.previous.log` e mesmo teto de 8 MiB), com cada linha redigida para `[linha redigida]` quando contiver possível segredo e linhas longas registradas como `[linha longa descartada]`.
O limite de escrita do processo interrompe o crescimento do log sem encerrar o
charon; identidades, endereços e mensagens do peer podem aparecer no diagnóstico.
O helper registra recusas de limpeza em `logs/cleanup.log` (só root, 0600, até 8 MiB), com motivo estável, id interno do perfil e número da tentativa, quando o motivo muda ou a cada 30 s. Ao terminar uma tentativa, o app tenta gravar as caudas redigidas em `~/Library/Application Support/<bundle id>/diagnostics.txt`; o helper só lê esses logs quando o recibo verificado registra exclusivamente o usuário conectado. Logs antigos não têm proveniência por usuário; uma instalação antes compartilhada pode conter histórico de outro usuário.

Requer Rust 1.99, Bun 1.4.4, Xcode Command Line Tools e Python 3.11 ou superior
para empacotar. Compile a interface antes do Rust: seus arquivos entram no binário.

```bash
cd ui
bun install --frozen-lockfile
bun run build
cd ..
cargo build --locked
cargo run -- --demo --show
```

O modo `--demo` oferece perfis fictícios, transições e seleção dos 14 estados.
Os cadastros e as senhas de demonstração ficam apenas na memória; não use dados
reais nele. Idioma e tema persistem como preferências locais da interface.
Sem `--demo`, um worker separado atende a UI, consulta o helper e usa o chaveiro
do usuário. O cliente preparado verifica o executável fixo e invoca somente
`sudo -n -- /Library/PrivilegedHelperTools/dev.djalmajr.vpnt-dev.helper runtime`, com canal
duplex anônimo herdado em FD 0. Sem o componente ele apresenta o primeiro uso.
Instalar/remover exige ação e confirmação explícitas; nunca ocorre ao abrir o
app. O snapshot do helper informa o build verificado do recibo; o app o compara
com o componente embutido e oferece Atualizar se diferir ou faltar no helper
antigo. A atualização usa o mesmo Installer, sem remoção prévia. O broker recusa
o pedido quando observa túnel ativo ou limpeza, e volta a verificar antes de
entregar o controller; a observação não é uma barreira atômica contra eventos
que ainda não chegaram. O motor conserva o lock e o veto de reservas IPsec.
Cadastro/remoção de perfis usa o canal administrativo separado descrito
abaixo. A integração do componente tem provas com processos fictícios; seu
caminho instalado ainda precisa de validação privilegiada.
Essa ligação está compilada e testada com um subprocesso fictício, sem execução
de sudo, elevação ou conexão VPN real.

Para exercitar a mesma UI e a ponte de comandos no navegador:

```bash
cargo run -- --demo-server 4178
```

Abra `http://127.0.0.1:4178`. Esse servidor só atende o modo de demonstração
no loopback e não constrói um backend de VPN real.

Para criar um pacote de desenvolvimento local, sem instalar:

```bash
python3 scripts/macos/package-app.py
python3 scripts/macos/build-askpass.py
open "target/VPN Tray.app" --args --demo --show
```

O pacote é gerado em `target/VPN Tray.app`, sem assinatura nem notarização, com o
ícone de `assets/macos/AppIcon.icns`. Depois de editar `assets/macos/AppIcon.svg`,
regenere o `.icns` com `python3 scripts/macos/build-app-icon.py` (requer
`rsvg-convert`). Use
`--replace` para substituir um pacote anterior do VPN Tray nesse destino. Isso
não instala programas de VPN, componentes privilegiados ou regras do sudoers.
O askpass é produzido separadamente em `target/debug/vpnt-askpass`, sem instalar
ou executar sudo. O build verifica sua recusa a um pai não autorizado. O gate adicional
`python3 scripts/macos/check-askpass.py` compila esse adaptador e exercita a
identidade do pai com syscalls injetados e mutações em cópia temporária, sem
abrir diálogo nem executar sudo. O askpass consulta o início exato do pai por
`sysctl(KERN_PROC_PID)` e conserva os checks de pai direto e caminho de sudo;
isso evita depender da consulta `proc_pidinfo` que foi recusada para o processo
root no ensaio local. O salvamento nativo e o fluxo de senha com esse adaptador
ainda precisam de validação no componente instalado.
Novos perfis usam porta remota 500 para IPsec e 443 para SSL; o campo é editável
nos dois tipos. Abrir um perfil existente ou trocar seu tipo conserva a porta
escolhida. Nenhuma configuração existente é migrada automaticamente.

A ação do cartão carrega direção explícita: `connect` para ligar e
`disconnect` para cancelar/desligar o perfil apresentado. Assim, um estado que
muda entre o clique e o despacho não converte um pedido de desligamento em uma
nova conexão. O comando `toggle` continua no contrato legado; os novos caminhos
de cartão e de salvar senha/conectar usam os comandos direcionais.

Os checks e os limites de evidência estão em [`VALIDATION.md`](VALIDATION.md).

Os clientes VPN também podem ser preparados em um runtime separado, ainda sem
instalação. Esse build usa Python 3.12 ou superior, o compilador do Xcode e as
instalações locais de `openssl@4` e GNU `m4`:

```bash
python3 scripts/macos/build-runtime.py
```

O script compila strongSwan 6.1.0 com plugins incorporados e openfortivpn 1.24.1
a partir de fontes verificadas, com bibliotecas em `target/vpnt-runtime`.
pkgconf, autoconf e automake são compilados só em `target/build-tools`. As fontes
baixadas têm SHA-256 fixado; os programas do Homebrew permanecem intactos.
O manifest registra hashes, licenças, destino futuro e a versão mínima de macOS
exigida pelos binários produzidos. Esse runtime ainda não faz parte do `.app`
de demonstração nem é instalado pelo script.

O payload de instalação também pode ser preparado e inspecionado localmente:

```bash
cargo build --locked --bins
python3 scripts/macos/build-askpass.py
python3 scripts/macos/prepare-installation.py
```

O preparador gera `target/vpnt-installation/<sha256>`, com helper, pinentry,
supervisor PPP, askpass, inspetor, runtime e política sudoers. O manifesto vincula
versão e hashes. O inspetor Rust confere o conjunto inteiro,
os binários Mach-O, as dependências e a política antes de admitir o payload.
O payload não pertence a um UID: o componente instalado serve à máquina, e
cada conta se autoriza depois (veja “Contas autorizadas”).
Repetir a preparação reutiliza somente um build idêntico e íntegro; uma cópia
corrompida é recusada.

A política preparada usa digest dos executáveis e argumentos exatos: runtime
sem senha, administração/remoção com senha, sem PTY nem registro de IO. Sua
sintaxe é validada com `visudo` somente no arquivo de fixture. Isso não comprova
os privilégios efetivos da máquina. Os modos `inspect` e `policy` de
`vpnt-install` são apenas de leitura e recusados sob root. A saída do preparador
declara `installationPerformed=false`; não instala nem concede acesso.

O executor Rust de ativação/remoção usa um journal privado, backups com hash,
recibo de instalação e o mesmo lock persistente do controlador. Suspende as
políticas antes de trocar arquivos e só as habilita depois dos binários e do
recibo. Repetição preserva os arquivos idênticos; falhas observadas desfazem a
transação e encerramento abrupto permite recuperação na próxima tentativa.
Remover um usuário conserva o componente para os demais; a última remoção
preserva perfis, segredos e inodes dos locks. Adulterações são recusadas.

Essas operações têm testes em árvores privadas do usuário comum. O modo root
`activate` só admite o próprio executável em staging fixo, pertencente a root;
`remove` só recebe a identidade pelo canal Unix anônimo herdado. Não há override
de path/UID pela linha de comando ou ambiente. O helper também exige recibo
íntegro, usuário registrado e ausência de transação pendente antes de servir.
O pacote de desenvolvimento do componente pode ser produzido e auditado a
partir do payload admitido, ainda sem instalar:

```bash
python3 scripts/macos/package-installation.py --payload "target/vpnt-installation/ID_DO_PAYLOAD"
```

Ele fica em `target/vpnt-packages/<id>/vpnt-component-<versão>.pkg`.
O script extrai o produto e confere scripts, payload, hashes, destino, modos e
ownership `root:wheel` gravados no BOM. Exige domínio do sistema, volume de boot,
arquitetura e macOS mínimo admitidos, sem relocação. O payload do pacote só
aponta ao staging versionado; o postinstall preparado ativa o executável fixo.
Repetir reutiliza apenas uma saída íntegra; corrupção é recusada. `--verify`
audita um pacote existente contra o mesmo payload. O pacote é verificado como
sem assinatura no modo local.

O Installer local já concluiu a gravação dos executáveis admitidos, com hashes
e permissões conferidos. A chamada expirou durante a autenticação humana; após
fechar o Installer, o app retomou o helper e Preferências exibiu “Componente
instalado”. A navegação após confirmação tardia foi corrigida e validada na
WKWebView isolada; não houve segunda instalação real para repetir esse caso.
Veja os limites e os comandos de reprodução em `VALIDATION.md`.

O `.pkg` instala somente o componente privilegiado. Ele não abre o app nem
ativa a abertura no login: o ícone da bandeja só aparece depois que o VPN Tray
é aberto. A opção “Abrir ao iniciar a sessão” (Open at login, em Preferências) controla
apenas logins futuros e muda somente por ação explícita do usuário.

O app tem um menu Editar nativo com as ações padrão do sistema (desfazer,
refazer, recortar, copiar, colar e selecionar tudo). Os atalhos usuais de edição
(⌘Z, ⇧⌘Z, ⌘X, ⌘C, ⌘V, ⌘A) são encaminhados ao responder nativo em foco;
o host não lê a área de transferência nem cria uma ponte em JavaScript. O usuário
confirmou colar nos dois campos de segredo no app nativo atualizado, em uma
demonstração com texto fictício. Os demais atalhos ainda precisam de aceite
nativo; veja `VALIDATION.md`.

Para incluir esse componente no próprio `.app`, use o payload admitido:

```bash
python3 scripts/macos/package-app.py --replace --component-payload "target/vpnt-installation/ID_DO_PAYLOAD"
"target/VPN Tray.app/Contents/MacOS/vpnt" --inspect-component
```

O empacotador audita o `.pkg` antes de copiá-lo e vincula seus hashes à versão,
ao usuário atual e aos bytes do host. O comando de inspeção deriva a localização
do executável atual e só lê os arquivos; não aceita path/UID alternativo nem
abre o Installer. Um pacote ausente, alterado ou de outro usuário é recusado.
O mínimo do `.app` passa a considerar o componente incluído, atualmente macOS
26.0 no runtime local preparado. Sem essa opção, o pacote simples para demo
continua disponível.

### Componente e distribuição assinada

Para preparar a distribuição no macOS, use o canal `prd` e compile o host com
o identificador de equipe Apple que assina o app. Use o nome completo da
identidade Developer ID Application para assinar o runtime, os adaptadores e
o app. O `.pkg` usa a identidade Developer ID Installer e o SHA-256 do seu
certificado folha. As opções abaixo recebem identificadores públicos.

```bash
export VPNT_CHANNEL=prd VPNT_BUILD_PROFILE=release VPNT_MACOS_DEVELOPER_ID_TEAM="$APP_TEAM"
cargo build --release --locked --bins
python3 scripts/macos/build-askpass.py
python3 scripts/macos/build-runtime.py --app-identity "$APP_IDENTITY"
python3 scripts/macos/prepare-installation.py --app-identity "$APP_IDENTITY"
python3 scripts/macos/package-app.py --component-payload "$PAYLOAD" \
    --developer-team "$APP_TEAM" \
    --app-identity "$APP_IDENTITY" --installer-identity "$INSTALLER_IDENTITY" \
    --installer-cert-sha256 "$INSTALLER_CERT_SHA256"
```

`PAYLOAD` é o caminho retornado pelo preparador. O componente não é preparado
para uma conta: o pacote é admitido para a máquina e cada conta se autoriza
separadamente. A admissão confere o selo do app, a equipe compilada e o hash
do pacote.

### Contas autorizadas

A política de autorização tem dois níveis. `policy/enroll` permite a `%admin`
executar somente `<helper> enroll`, com senha. `policy/<uid>` permite `runtime`
sem senha e `admin`/`remove` com senha, somente para aquela conta.

A instalação encadeia a autorização da conta que a iniciou. Para outra conta
administradora, abra o VPN Tray nela e use “Autorizar esta conta”: o app
executa `/usr/bin/sudo -A -k -- <helper> enroll`, e o diálogo do macOS pede a
senha. O app detecta o acesso com `/usr/bin/sudo -n -l -- <helper> runtime`;
enquanto a conta não estiver autorizada, o aviso de autorização bloqueia
túneis e a edição de perfis. Contas que deixaram de existir são retiradas na
operação seguinte. Remover uma conta mantém o acesso das demais; remover a
última desinstala o componente.

### Release do macOS

O workflow [`release-macos.yml`](.github/workflows/release-macos.yml) roda com
uma tag `v*` empurrada, desde que ela aponte para um commit alcançável da
`main`, ou por `workflow_dispatch` com a tag informada. Ele confere a
proveniência da tag e os insumos, constrói a UI e os binários, importa os
certificados, assina o runtime, prepara o payload, assina e embute o
componente, notariza e grampeia o app, gera e assina o
`VPN-Tray-<tag>.dmg`, notariza e grampeia o disco, avalia com `spctl` e
`stapler` e anexa o `.dmg` a um release draft.

Não publique o draft enquanto o job estiver enviando o artefato: publique
somente depois que o job terminar verde.

Os insumos ficam no repositório, sem valores neste arquivo: secrets
`APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`,
`APPLE_API_KEY_P8_BASE64`, `APPLE_API_KEY`, `APPLE_API_ISSUER`,
`APPLE_INSTALLER_CERTIFICATE`, `APPLE_INSTALLER_CERTIFICATE_PASSWORD`; e
variables `APPLE_TEAM_ID`, `APPLE_INSTALLER_CERT_SHA256`. Configure com
`gh secret set NOME < arquivo` e `gh variable set NOME --body "…"`. O `.p12`
é exportado com `openssl pkcs12 -export -legacy`, incluindo certificado,
chave e o intermediário Developer ID G2.

Recomendação para o dono do repositório (o workflow não usa environment
hoje): proteger as tags `v*` com uma ruleset e guardar os secrets da Apple em
um environment do GitHub com reviewer obrigatório restrito a tags.

Sem os certificados, qualquer Mac confere o disco entregue:

```bash
xcrun stapler validate "VPN-Tray-<tag>.dmg"
spctl --assess --type install --verbose=4 "VPN-Tray-<tag>.dmg"
```

Os botões de instalar/remover abrem uma confirmação bilíngue. A instalação
preparada valida o pacote incluído, aguarda o controlador anterior encerrar e
abre somente esse pacote no Installer. Conclua ou cancele lá e feche sua janela:
o app aguarda o processo, confere o helper esperado e exige uma sessão nova
compatível antes de confirmar sucesso. A remoção preparada usa somente
`sudo -A -k -- /Library/PrivilegedHelperTools/dev.djalmajr.vpnt-dev.install remove`, com canal
anônimo, recibo e saída confirmados. Perfis e credenciais são mantidos.
Prazo vencido não encerra o Installer/helper à força nem repete a operação;
enquanto o filho vive, o app mostra a espera e recusa outra alteração. Sair
mantém a retomada desativada. Testes de processos e navegador usam apenas
componentes fictícios; não executam esses comandos reais.

O build aplica [`charon-private-pid.patch`](scripts/macos/patches/charon-private-pid.patch)
à fonte verificada do strongSwan. Ele acrescenta `charon.vpnt_pid_file` para que
o helper possa usar um PID privado por perfil. O manifest registra o hash do
patch, e a admissão Rust exige essa mesma versão. Configuração, socket, credenciais
e recursos de rede por perfil ainda dependem da integração do driver.

A primeira parte do controle IPsec reserva `reqid` na faixa manual Darwin de
1 a 16383, sem truncar identidades, e prepara mensagens VICI por UID/perfil/geração.
A reserva só é
liberada quando o observador confirma produtor encerrado e recursos ausentes;
drop ou resposta VICI não comprovam esse estado. Senha e PSK entram apenas nas
mensagens `load-shared` em memória. O produtor nativo preparado cria uma admissão
privada antes do spawn, confere o processo original e o peer PID/UID do socket,
e conserva tentativas incertas após encerramento. Seus testes executam um
programa C fictício; o parser original do strongSwan verifica separadamente a
configuração gerada, sem executar charon. O despacho local já reúne o ledger,
o controle, VIPs, sonda e rotas de usuário no Driver IPsec. Essa composição
compila e passa pelos fixtures; sua aceitação com daemon e túnel reais ainda
não foi executada.

O codec PF_KEY Darwin já interpreta metadados de SA/política produzidos pelo
SDK, com saída sem payloads de chaves. O consumidor da extensão NAT-T também
é conferido contra fonte fixada do strongSwan. São testes de datagramas
fictícios; ainda não leem tabelas do kernel nem comprovam ausência de recursos.

O leitor preparado limita pedidos a SADB_DUMP/SPDDUMP, com socket por consulta,
prazo absoluto e cancelamento. O coletor confere sequência e respostas extras,
limpa o buffer bruto e só devolve metadados após o término do protocolo.
Seus testes usam o mesmo send/recvmsg em sockets Unix com um peer C do SDK.
Quarenta e uma mutações nomeadas e um recibo de 261 hashes acompanham esse
caminho; a prova nativa de MSG_CTRUNC e a atomicidade entre a criação do
descritor e o spawn de filhos, antes do uso em runtime, continuam pendentes.
O término observado não garante completude das tabelas ou autoriza liberar
recursos. O backend produtivo atual usa kernel-libipsec e ledger de recursos
retidos, sem depender desse leitor PF_KEY.

Preferências nativas estão em integração. A UI envia o documento validado de
intervalo (10/30/60 segundos), notificações, reconexão e abertura no login ao
broker; idioma e tema continuam locais à interface. No bundle admitido, o host
usa o domínio persistente do próprio app e consulta o estado do login item
(ServiceManagement, macOS 13+). Carregar uma escolha salva não registra o app:
registro e remoção dependem de uma alteração explícita. Aprovação pendente do
sistema nunca é apresentada como registro concluído.

O protocolo 3 leva o intervalo ao helper e publica a contagem de falhas de
tráfego por geração, limitada a três. A política preparada pode notificar uma
vez por episódio e, se habilitada, tentar reconectar após três falhas, sem
repetir uma tentativa recusada na mesma geração. Uma ação manual enfileirada
interrompe a reconexão automática antes do envio após a leitura de segredos.
Com a mesma preferência, uma VPN que funcionava e caiu volta sozinha: espera
15 s, 30 s, 1 min, 2 min e depois 5 min entre as tentativas, até dez. Para antes
quando repetir não resolve, como numa senha recusada, e avisa. No IPsec, a senha
recusada chega sem código próprio: três falhas que possam ser isso encerram as
tentativas. Depois que cai, a VPN que pede aprovação no celular não é religada
pelo app, que só avisa. Numa falha curta, o próprio OpenVPN pode retomar a sessão
e pedir outra aprovação.
Notificações usam o catálogo bilíngue e um token revogável. O modo demo mantém
apenas simulação em memória e não constrói esses adaptadores nativos.

Os gates focados usam processos fictícios, um chaveiro descartável e backends
injetados. A composição revisada passou nos testes e no empacotamento local. Persistência no bundle, registro real no
login, permissão/entrega de notificações e reconexão de VPN real não foram
executados. Esses limites estão detalhados em `VALIDATION.md`.

O executor de instalação e remoção também exige ausência de admissões IPsec
pendentes antes de recuperar o journal ou modificar componentes. Um lock livre
ou uma fase Stopped não comprovam cleanup. O executor preserva a admissão e
recusa a operação; sua reconciliação pertence à camada de VPN.

O patch [`openfortivpn-no-routes.patch`](scripts/macos/patches/openfortivpn-no-routes.patch)
impede a remoção corretiva de uma rota quando `--no-routes` está ativo. O driver
SSL usa rotas e DNS desativados no cliente para que o controlador cuide dos
recursos que autorizou. A camada de processo está implementada; propriedade da
interface e probe nativo são consumidos pelo controlador preparado em Rust,
ligados em código ao helper e ao broker normal. O vínculo PPP combina registros do `configd`, processos de pai/filho
verificados e observação de saída pelo kernel. O probe exige interface e origem
explícitas, com ping e fallback TCP. Os fixtures usam loopback e interfaces
sintéticas; não provam PPP ou tráfego VPN. Aplicação/cleanup de recursos reais,
helper instalado e prova da integração completa continuam pendentes.

O transporte SSL recebe um vínculo de saída selecionado por leitura nativa da
rota, ligado ao ID, hostname e porta do perfil. O patch
[`openfortivpn-bound-transport.patch`](scripts/macos/patches/openfortivpn-bound-transport.patch)
fixa o IP escolhido, preserva o hostname de TLS e exige `IP_BOUND_IF` junto ao
bind da origem no macOS. Não há fallback sem vínculo. A prova atual usa o
consumidor C real em loopback e consultas somente de leitura; não demonstra
tráfego Fortinet nem coexistência com rotas de um túnel real.

O controle de rotas tem um coordenador de leases por UID, perfil e geração,
com compartilhamento, conflitos exatos, extensão após PPP e rollback. O plano
de túnel completo usa pares `/1` e bloqueia a família IP sem suporte. A leitura
nativa consulta a tabela e faz somente `RTM_GET`; os testes de aplicação e
remoção usam um kernel simulado. O lock global do controlador tem testes de
exclusão real entre processos e validação de inode/permissões/ACL; a fábrica
produtiva exige root e um arquivo persistente preparado pela instalação.
O controlador e o entrypoint preparado do helper já o consomem. Há um vínculo PPP por descritor
e um escritor separado de `ADD`, ambos preparados para exigir root, o lock e
a interface comprovada. Seus testes usam ioctls simulados e um consumidor C
da ABI Darwin em sockets Unix privados: nenhuma retenção PPP ou escrita real
de rota foi executada. O backend SSL já liga esses componentes ao coordenador,
autoriza UID/perfil/geração, relê a chave exata da rota e retém recibos incertos.
Só fecha sua referência após os dois processos saírem e só termina o cleanup
após conferir redes planejadas, empréstimos e rotas implícitas dos endereços.
O backend prepara uma UTUN própria para a família IP ausente no túnel completo,
desativa entrada/saída antes de atribuir um endereço privado e usa rotas blackhole.
Falhas parciais conservam metadados de cleanup e impedem nova admissão até a
remoção observada. A liberação fecha só os descritores próprios.
Os fluxos do backend usam tabela e ciclo de vida simulados; os pedidos UTUN e
de endereço têm fixtures e consumidor C independente do SDK. Watches de
processos e leitura nativa têm evidência separada. Execução privilegiada,
bloqueio de tráfego real e ligação instalada ao helper/UI continuam pendentes;
detalhes em `VALIDATION.md`.

O controlador SSL usa um worker por perfil, gerações crescentes, cancelamento
compartilhado, leases e revalidação após o probe. Reconectar aguarda o cleanup
anterior; fechar o canal cancela os workers e aguarda também a fila de recursos
de cadastros que falharam. Estados de worker são mantidos em memória de forma
limitada; saída lenta não bloqueia o cancelamento. Os testes passam pelo codec
real, coordenador e processos de teste próprios, com rede e PPP simuladas.
O adaptador root está compilado e ligado ao broker normal, mas não foi executado
como root nem validado por uma conexão da UI.
O canal herdado já observa o cliente, o supervisor e o filho PPP desde as
barreiras anteriores ao exec, conservando os três watches originais. Falhas
após spawn mantêm o driver e seus recibos. Se houve permissão antes de descobrir
a interface, o cleanup compara interfaces/rotas com a observação anterior:
recursos novos sem atribuição segura mantêm pendência, sem remoção por palpite.

O executável `vpnt-helper` aceita somente `runtime`, `admin` ou `enroll`,
exige UID real e efetivo root e um socketpair anônimo herdado em FD 0. O UID do
peer vem do kernel; SUDO_UID e campos de UID do IPC não selecionam o storage.
Em `runtime` e `admin`, somente uma conta já autorizada no recibo entra; em
`enroll`, a regra `%admin` do sudo exige senha, e a conta autorizada é a do
UID autenticado pelo sudo, que precisa coincidir com a do peer. O modo runtime
chama o controlador SSL
e, quando o domínio nativo é admitido, IPsec, sob o lock global; admin lê um documento e EOF antes de salvar/remover perfil.
A administração disputa uma reserva persistente por perfil, sem tomar o lock
de rede: um perfil em uso é recusado e os demais podem ser editados. O controlador
conserva a reserva até comprovar cleanup, inclusive se o worker falhar.
Antes de iniciar, relê o perfil sob essa reserva. Snapshot atualiza os metadados
inativos sem interromper os ativos; a Factory anuncia IPsec somente quando
o domínio nativo verificado está disponível. Leitura e escrita rodam fora do controlador, com filas e
prazos limitados; EOF/sinais encerram admissões e aguardam cleanup. Há testes de
socket, arquivos/flock reais de fixture e controlador com rede simulada.
O binário faz parte do payload que pode ser incluído no .app. A regra por
conta autoriza `runtime` sem senha e `admin`/`remove` com senha; a instalação
real e a prova privilegiada desses caminhos continuam pendentes.

O broker exige snapshot inicial compatível antes de consultar os indicadores
de segredos; lê credenciais somente ao conectar/reconectar por ação explícita.
Só eventos da geração atual do helper podem informar conexão. Accepted não
significa túnel conectado, e perda do canal não significa cleanup concluído.
O cliente fecha o socket e aguarda seu filho próprio sem matá-lo; a falha chega
à UI antes dessa espera. A retomada preparada espera esse filho e tenta um canal
novo com intervalo crescente de um a 30 segundos. Exige novo snapshot e uma
nova ação para conectar, sem repetir operações ou recarregar credenciais.
O lock do helper continua exigido: saída do launcher não prova cleanup de rede.
Salvar/remover perfis usa outro worker e um único comando fixo:
`sudo -A -k -- /Library/PrivilegedHelperTools/dev.djalmajr.vpnt-dev.helper admin`.
O cliente valida helper e askpass em paths root fixos. O adaptador gráfico
AppKit usa os mesmos catálogos pt-BR/en-US da UI; a senha da conta só vai para
o pipe privado do sudo. O protocolo 3 exige AdminReady compatível antes de enviar
um documento com EOF; pedidos expirados não são repetidos após autorização tardia.
A UI continua atendendo comandos de outros perfis. Sucesso exige saída do filho
próprio e snapshot correlacionado no runtime. Só depois da remoção confirmada
são apagados os segredos; falha no chaveiro é reportada como resultado parcial.
Nenhuma dessas provas usa autenticação real. `-k` ignora o cache quando a política
exige senha; a futura regra administrativa deve exigir PASSWD. PTY e registro
de IO ainda precisam ser configurados e validados na instalação.
A prova nativa atual do chaveiro usa uma base descartável
com credenciais fictícias enviadas ao peer de teste, sem usar VPN pessoal.

O runtime inclui uma cópia dos certificados públicos de
`SystemRootCertificates.keychain`, conferida e incluída no inventário. A exportação
pode precisar de acesso ao Security.framework fora do sandbox; uma lista vazia
interrompe o build. Chaveiros pessoais não são usados para esse bundle.

O binário auxiliar `vpnt-pinentry` também é compilado e incluído no payload,
sem instalar. Ele recebe a senha por um socket anônimo
herdado do filho SSL que o helper iniciou, sem servidor de senhas no filesystem.
A camada de processo SSL e o caminho compilado do helper já consomem esse
transporte. A instalação e a prova privilegiada completa pela UI seguem pendentes.

O binário separado `vpnt-pppd` prepara a supervisão do filho PPP. Ele aceita
somente a lista fixa de argumentos, exige root e um canal herdado em FD 4,
autoriza supervisor e filho antes do exec, conserva o PTY e espera o filho
próprio antes de emitir seu recibo final. Não encaminha os canais de senha e
controle ao programa PPP. Os testes executam forks, sinais e watches reais,
com um payload fictício no lugar de `/usr/sbin/pppd`. Esse componente
já está ligado ao runtime e ao controlador preparados, mas não está instalado.
O receptor autentica UID, programa, pai e identidade nativa antes de conceder
cada permissão; EOF ou recibo final não substituem os watches de saída.
O runtime recompilado exige o patch e o hash desse caminho fixo. A admissão
recusa opções, hooks ou segredos globais que poderiam interferir na sessão,
incluindo postoptions, opções por TTY e arquivos do home root. Não os lê ou
altera. O comando interno desativa ACSP/DHCP, proxy ARP e persistência.
A execução privilegiada e a prova de remoção dos recursos reais continuam
pendentes. Não foi executado o pppd do sistema.

### Integração atual: kernel-libipsec e interface retida

O runtime privado preparado compila strongSwan 6.1.0 com `kernel-libipsec` e
`kernel-pfroute`, sem `kernel-pfkey`, e aplica seis patches fixos: PID privado,
enquadramento do utun, respeito a `install_routes`, pipe de vida do pai,
transferência do descritor do utun por canal herdado e proteção opcional dos
sockets UDP. O manifest declara o
backend e os hashes exatos; a admissão recusa inventário diferente. O mínimo
macOS do manifest é metadado do build local, não um novo mínimo do projeto.

O produtor guarda o filho original antes de qualquer etapa que possa falhar,
confere sua identidade e registra a admissão antes de receber o descritor. O
canal é de uso único e vinculado à alocação do filho; cancelamento durante o
handoff encerra aquela tentativa. O plugin fecha o canal logo após enviar.
O receptor aceita esse término depois do primeiro datagrama válido e continua
recusando mensagens extras. Descritores recusados são fechados, com prova de
EOF nos fixtures; um número de descritor fechado não serve como identidade.

`take_interface` devolve uma interface retida somente após correlacionar o
descritor recebido com a observação do filho pelo SDK e com o nome/índice da
interface. O tipo não é clonável nem serializável e não concede autoridade de
rota ou VIP. Sua referência precisa ser fechada durante o início do cleanup,
após a parada do produtor e antes de esperar a interface desaparecer. A prova
positiva de utun continua sintética; os testes nativos usam objetos comuns.

Antes de enviar configuração ou credencial, o controle VICI exige a lista
efetiva de plugins e recusa backend ausente, PF_KEY, duplicatas ou listas
malformadas. `UserspaceObserver` separa a ocupação anterior ao initiate da
ausência completa necessária ao release. Ele exige um ledger completo do
domínio IPsec. O ledger e o Driver já estão ligados ao despacho local: a
admissão retém o produtor original e seus metadados, pins e obrigações de
rotas até confirmação de parada e ausência. `KernelClaims` mantém seu contrato completo e
não recebe uma implementação vazia para simular sucesso.

O sexto patch acrescenta proteção opcional aos sockets UDP do charon: vincula
cada socket ao índice de saída capturado e aplica BYPASS local nas duas direções,
antes do bind, recusando qualquer falha. O gate permanente
`python3 scripts/macos/check-protected-udp.py` compila a unidade original inteira
e intercepta as chamadas de política para conferir o ABI e as falhas. Isso não
prova a eficácia da política no kernel. A opção permanece desligada por padrão;
o caminho produtivo preparado exige a seleção de saída validada e habilita a
proteção somente para o índice capturado.

A seleção de saída IPsec já possui um tipo não serializável que captura a
interface existente, o endereço de origem e a rota específica do gateway.
A revalidação consulta o escopo da interface capturada, sem refazer DNS nem
seguir as novas rotas globais do túnel. O seletor nativo usa UDP somente para
consultar a origem, sem enviar datagramas. `prepare_bound` constrói a configuração
a partir desse tipo e da reserva, sem aceitar endpoints ou configuração
arbitrários. O spawn e cada abertura revalidam a saída original, sem fallback.
As esperas pelos mutexes de admissão, produtor e lease respeitam o mesmo prazo e
cancelamento; syscalls já em voo não são interrompíveis. A seleção continua sem
conceder autoridade de rota.

A preparação de VIPs já consome a interface retida, preserva o pin e registra
toda a intenção de endereço em caso de falha parcial. Antes de cada atribuição,
ela recusa endereços existentes e confere novamente a interface; depois,
verifica endereços, flags e cópias em interfaces estrangeiras. O adaptador exige
UID real e efetivo de root antes de tentar o ioctl. O Driver liga a operação
à admissão e ao produtor originais, com o mesmo prazo absoluto e cancelamento;
a prova positiva no utun real continua pendente.

A seleção de SAs admite sobreposição de rekey somente quando os candidatos
ativos concordam nos endpoints, VIPs e seletores, escolhendo o maior child ID.
O plano exige cobertura completa das redes solicitadas pelos seletores
negociados; cobertura parcial é recusada. Isso é política de metadados, sem
prova de posse, tráfego ou túnel conectado.

O controle já oferece um consumidor que reúne snapshot VICI completo, seleção
compatível e cobertura negociada, com o mesmo prazo e cancelamento. A sonda
IPsec reutiliza DNS, origem e tráfego da sonda SSL; confere a interface retida e
a observação do produtor original antes e depois do handshake, sem reiniciar o
prazo. O retorno de tráfego, sozinho, não autoriza o estado conectado.

O backend de rotas preparado aceita a interface configurada e o peer original,
preserva recibos após tentativas de ADD e não possui DELETE por chave. Sua fila
UTUN mantém o pin até confirmar a parada do produtor; depois verifica ausência
de interface, rotas explícitas/implícitas e aliases. A fila PPP permanece
passiva. Rotas de um endereço compartilhado só são preservadas com endereço e
índice estrangeiros observados, incluindo uma rota LOCAL no loopback correto.
A adaptação ao UTUN real continua sem prova positiva; os consumidores executados
usam sockets locais e estruturas do SDK.

O despacho consulta a capacidade efetiva da Factory antes de validar segredos
ou alterar a geração ativa. A Factory nativa oferece SSL e oferece IPsec
quando seu domínio verificado foi admitido. Os testes do controlador usam
adaptadores privados; isso não prova a conexão nativa. Um pedido recusado
não cancela a conexão anterior. A visão de ausência do UTUN já captura toda a
intenção de VIPs e os endereços observados, inclusive link-local implícito, a
partir do mesmo pin validado antes e depois do snapshot. Ela observa apenas o
UTUN conhecido, sem bloquear por uma nova rota PPP alheia. A origem desses
metadados no UTUN configurado ainda tem prova estática, sem positivo nativo.

O prazo de conexão já inclui a inicialização e toda a espera pela interface,
sem reiniciar após start. Cancelamento tem precedência sobre prazo vencido;
um ready tardio não chega à sonda. O timeout continua repetindo a limpeza até
sua confirmação. A sonda de tráfego possui orçamento próprio; chamadas
síncronas já em voo são conferidas ao retornar, sem promessa de interrupção.

O Driver IPsec local compõe reserva de perfil/namespace, produtor original,
controle VICI, VIPs, leases de rotas e sonda. A limpeza preserva claims
incertos e só conclui após as obrigações de recursos. Erro depois da
configuração encerra a geração e entra em cleanup; não repete setup parcial.
Falha de integridade de runtime/controlador mantém claims e pins bloqueados
até recuperação confiável. A instalação e aceitação privilegiadas continuam
pendentes; nenhum túnel real é declarado validado.

O codec/leitor PF_KEY permanece histórico e somente leitura; o backend de
usuário não depende dele. Nenhum teste atual prova túnel conectado, tráfego,
cleanup real ou coexistência com uma VPN existente. Os checks reproduzíveis e
os estados PASS/NOT RUN estão em `VALIDATION.md`.


## `vpnt ctl update`

O app pergunta ao GitHub, a cada hora, se há uma versão nova. Por si só ele apenas
avisa: nada é baixado nem instalado sem um pedido seu. No macOS, o app assinado
que está numa pasta onde pode ser trocado também instala a versão nova. No
Linux, o app instalado pelo pacote também instala a versão nova: o sistema pede
a senha de administrador uma vez e o `pacman` faz a troca. Com o app aberto:

- `vpnt ctl update check [--json]` pergunta agora e espera a resposta por até
  40 s. O texto é `available`, a versão e a página dela, ou `current` e a versão
  do app. O JSON traz `version`, `status`, `latest`, `url` e `mode`; sem versão
  nova, `latest` e `url` são `null`. A saída é 0 com resposta, 1 se a consulta
  falhou e 5 se o prazo acabou.
- `vpnt ctl update mode [notify|auto|off] [--json]` mostra ou muda o modo. Com `off`
  o app não pergunta sozinho; `update check` continua funcionando. Com `auto`, o
  app instala sozinho quando está ocioso, sem pedir senha; esse modo não existe no Linux.
- `vpnt ctl update install [--json]` baixa, confere e instala a versão nova, e
  espera até 90 s, depois da confirmação, que ela abra e responda. No Linux,
  enquanto o app espera a senha do sistema, os 90 s não correm: contam a partir
  da última resposta assim, e a espera pela senha tem teto de 10 min. Não
  desliga nenhuma VPN: com alguma ligada, o comando é recusado com `profile_busy`.
  As fases saem no stderr. O texto final é `installed`, a versão anterior e a
  nova; o JSON traz `status`, `from`, `to` e `component`, e `password` quando o
  sistema pediu a senha. Sem versão nova, a saída é `current` e o código é 0. O
  código é 1 se a instalação falhou e 5 se o prazo acabou. Ctrl-C não cancela o
  que o app já está fazendo.

No macOS, na troca, o app atual sai da barra de menus, abre o novo e só termina
quando o novo responde. Se em 20 s ele não responder, é encerrado e a versão
anterior volta. No Linux, o app fecha e reabre no mesmo lugar, e não há volta
automática à versão anterior. O app novo religa sozinho, uma vez, as VPNs que a
atualização desligou, menos as OpenVPN. Quando o componente de administrador
também muda, o macOS pede a senha antes disso.

No Linux, os motivos `canceled`, `denied`, `dependency` e `busy` dizem, na
ordem, que a senha não foi informada, que o sistema não autorizou a troca, que
um pacote que a versão nova exige falta no sistema e que outra instalação está
em andamento. Neles as VPNs que desligaram voltam no mesmo app e dá para tentar
de novo.

O pedido é feito pelo `/usr/bin/curl` e não leva dado do usuário. No modo de
demonstração nenhum pedido é feito, e `check` e a troca de modo são recusados
com `demo_mode`.

## Proposta visual

O arquivo [`vpnt.fig`](vpnt.fig), na raiz do projeto, abre no OpenPencil.
O protótipo está organizado em dez páginas nomeadas:

| Página | Conteúdo |
|---|---|
| 0 · Componentes claros | 42 componentes principais do tema claro |
| 0 · Componentes escuros | 42 componentes principais do tema escuro |
| 1 · Painel | 11 situações do popover, incluindo falha, ausência de rede e primeiro cadastro |
| 2 · Estados do cartão | 14 estados de uma VPN e a ação esperada em cada um |
| 3 · Preferências e perfis | Preferências, cadastro, perfis IPsec e SSL VPN, erros e sobre |
| 4 · Primeiro uso | Instalação do componente de administrador, falha e atualização |
| 5 · Log e diálogos | Log cheio, vazio e carregando; senhas e confirmações |
| 6 · Ícone e menu | Cinco estados do ícone em barras clara e escura e menu de contexto |
| 7 · Tema escuro | Painel e seleção das demais telas no tema escuro |
| 8 · Cartão no tema escuro | Os mesmos 14 estados do cartão no tema escuro |

As telas usam instâncias dos componentes das páginas 0. Os nomes, endereços e
usuários apresentados são fictícios. O arquivo é uma proposta estática: não
estabelece conexões de VPN.

A fonte do protótipo é [`design/build-proto.mjs`](design/build-proto.mjs).
Para gerar um novo documento, com o OpenPencil aberto em um documento vazio e
ativo:

```bash
bun design/build-proto.mjs
bunx @open-pencil/cli documents save --path vpnt.fig
```

O gerador substitui o conteúdo das páginas que ele cria no documento ativo.
Para validar o arquivo salvo:

```bash
bunx @open-pencil/cli info vpnt.fig --json
bunx @open-pencil/cli lint vpnt.fig --json
```

Os critérios de revisão visual, componentes e reprodução estão em
[`VALIDATION.md`](VALIDATION.md).

`proto.fig`, `design/proto.html` e `design/proto.png` são a proposta inicial,
anterior ao protótipo paginado; não são a fonte de `vpnt.fig`.

## Licença

[MIT](LICENSE).
