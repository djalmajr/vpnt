# Testes Tear da UI (VPT-125)

Testes de modelo e propriedade da UI com [`@anomaly/tear` 0.4.0](https://www.npmjs.com/package/@anomaly/tear)
(exato, sem `^`), devDependency de `ui`. Modelo: `bun run test:tear`
(replay dos tokens fixados + rodada curta de 25 runs); as propriedades rodam no
`bun test src` já existente, sem passo novo.

## O que cada teste prova

### `commandFlow.tear.ts` — modelo com concorrência (`concurrency: 2`)

Dirige o `commandFlow` real (`../src/commandFlow.ts`) pela injeção de
dependências que ele já tem: `invoke` devolve uma promessa que o host segura,
e o tape do Tear decide quando cada reply chega — dois chamadores independentes
de `poll` (o loop de 500 ms de `useAppState.ts` e o refresh de preferências,
`createPreferencesFlow` → `flow.poll`), ações do usuário (`toggle`, `prefs`) e
operações de componente (`install`, `remove`, `progress`) se intercalam com
replies fora de ordem de partida, como contra um broker lento. O host nunca
decide o que o fluxo aplica: as guardas do `commandFlow` decidem, e o modelo
só observa.

Invariantes (todas asserção nomeada, checadas a cada step em quiet):

- `applied-revision-order` — o snapshot aplicado por `receive` nunca é mais
  velho que o de comando já aplicado: replies guardados por `revision`
  (polls e ações comuns) são aplicados em ordem de partida; um `poll`
  iniciado antes de uma ação não sobrescreve o resultado dela. Dois `poll`
  de chamadores diferentes também se aplicam em ordem de partida — a correção
  do VPT-127 (sequência de poll em `commandFlow.ts`) descarta a resposta
  antiga quando um poll posterior já commitou.
- `poll-not-obsolete-by-component` — enquanto há operação de componente,
  `poll`/ação comum não aplica snapshot que ela torna obsoleto: iniciar a
  operação bumpa a revisão, então todo reply aplicado depois do início
  partiu depois dela. A comparação usa a ordem real de aplicação (posição do
  `receive` no contador global de ordem), não a ordem de entrega (F2): a
  continuação do poll pode rodar depois do início do componente mesmo com o
  reply entregue antes.
- `issued-during-component-not-applied` — comando emitido durante uma
  operação de componente não publica depois do resultado dela (a revisão
  final da operação passa por cima de quem partiu durante ela).
- `disposed-silent` — reply de `poll` nunca é aplicado após o descarte da
  tela (guarda `live()`; o lado `fail` é coberto por `commandFlow.test.ts`).
- `applied-log-complete` — o log aplicado do modelo casa com cada `receive`
  que o fluxo real executou.

Uma particularidade do modelo: cada chamador de `poll` roda um poll por vez —
o loop de produção (`useAppState.ts`, efeito de polling) encadeia
`await flow.poll(...)` antes do próximo tick de 500 ms, e o fluxo de
preferências espera o próprio refresh antes do próximo envio. Os dois
chamadores são independentes e podem voar juntos — essa intercalação é o
VPT-127, e o modelo a gera de propósito. As escolhas também pesam mais
operações de componente (a superfície de risco desta fatia); toda ação
continua oferecida.

### `../src/reconcile.test.ts` — propriedade (C2)

`reconcileRoute`/`reconcileComponentError` (funções puras de
`useAppState.ts`) com `@anomaly/tear/pbt/bun`: rota explícita nunca é
tomada por snapshot; `onboarding` só vira `panel` com snapshot real
(não-demo, sem `enrollment`) que confirma instalação; banner de erro de
componente limpa só com snapshot limpo e autoritativo; os dois são
idempotentes. Roda no `bun test src` (passo de UI já existente no CI).

## Tokens de replay fixados (regressão)

Defeito VPT-127 (produção, revelado pelo F1 da revisão de `ac2319a`): um
`poll` antigo, iniciado pelo refresh de preferências, sobrescrevia um
snapshot mais novo aplicado por outro `poll` — polls não bumpam `revision`,
e não tinham ordem própria entre si. Correção em `ui/src/commandFlow.ts`: contador de
sequência de poll (`pollSeq`/`appliedPollSeq`); a resposta de um poll é
descartada quando um poll iniciado depois já foi aplicado. Contraexemplo
achado pela busca no código sem a correção (`nice -n 19 tear test
tear/commandFlow.tear.ts --runs 1500`), encolhido a 2 steps: `[start | start]`
→ `[deliver 2 ok | deliver 1 ok]` (os dois callers de poll ao mesmo tempo).
Falha `applied-revision-order` sem a correção; passa com ela. Replay no gate
(`ui/package.json`, script `test:tear`):

```sh
cd ui
bunx tear test tear/commandFlow.tear.ts --test command-flow \
  --replay tpbt1_VFBCVAEBjgYY7C335MUCAAAIAAAAAgECAAEIAAAHCgAAAAIBAgAFCgBKZq28
```

Defeito plantado M1 (remoção da checagem `started !== revision` de `poll`,
agora em `commandFlow.ts:102`). Token regenerado após a mudança do modelo
(o token antigo gravava outra sequência): busca de 300 runs na cópia com M1,
encolhido a 2 steps: `start poll` → `[start install | deliver poll ok]`,
falha `poll-not-obsolete-by-component` na ordem real de aplicação. Roda no
gate e falha se a guarda voltar a não existir:

```sh
cd ui
bunx tear test tear/commandFlow.tear.ts --test command-flow \
  --replay tpbt1_VFBCVAEBkh-z2byubc0CAAAIAAAAAQACAAADCQAAAAIBAgAGCQCNDgEm
```

Defeito plantado M2 (remoção do `revision += 1` no fim de operação de
componente, o bump que protege o resultado do componente): token regenerado
após a mudança do modelo, busca de 1000 runs, encolhido a 5 steps
(`issued-during-component-not-applied`), fora do gate mas reproduzível:

```sh
cd ui
bunx tear test tear/commandFlow.tear.ts --test command-flow \
  --replay tpbt1_VFBCVAEBtjhwyE3NzwwFAAQIAAAAAQACAAACCgAAAAEAAgAAAgwAAAABAAIAAAcOAAAAAQACAAAJDAAAAAEAAgBi2o4N
```

## Como reproduzir os defeitos plantados

Em cópia descartável (`soho mutation-copy` + `soho mutation-guard`), com
`ui/node_modules` instalado na cópia:

1. **M1**: em `ui/src/commandFlow.ts` (linha ~102), trocar
   `if (!live() || started !== revision || appliedPollSeq > seq) {` por
   `if (!live() || appliedPollSeq > seq) {`. Busca:
   `nice -n 19 ./node_modules/.bin/tear test tear/commandFlow.tear.ts --runs 300`
   → falha `poll-not-obsolete-by-component` (token acima, 2 steps); o replay
   do token no código com M1 falha e no código corrigido passa. Na ordem
   `[deliver poll | start install]` (probe `vpt125-impl-20261218T170028.probe-f2-application-order.mjs`,
   dirigindo `flowHost` + `checkInvariants` exportados) a invariante também
   reprova com M1 plantado — a comparação é a ordem real de aplicação (F2).
2. **M2**: no mesmo arquivo, remover `revision += 1;` do `finally` da
   operação de componente. Busca: `--runs 1000` → falha
   `issued-during-component-not-applied` (token acima, 5 steps).
3. **M3** (VPT-127): desfazer a correção — remover `|| appliedPollSeq > seq`
   da guarda e o `appliedPollSeq = seq` pós-`receive`, e o `&& appliedPollSeq
   <= seq` do `catch`. O token do VPT-127 reprova (`applied-revision-order`),
   o teste unitário `commandFlow.test.ts` ("VPT-127: a poll started earlier
   cannot overwrite a newer poll's snapshot") reprova, e o probe do revisor
   (`vpt125-rev-20261218T164325.probe-preferences-poll-timer.mjs`, adaptado)
   volta a observar `refresh-old` aplicado depois de `effect-new`.
4. **M4**: em `ui/src/useAppState.ts`, `reconcileRoute` reconstrói a rota
   `profile` sem `origin` (`{ page: "profile", id, kind }`). A propriedade de
   `reconcile.test.ts` reprova — os exemplos fixados com `.example(...)` e as
   variantes geradas (`origin`, `kind`, `id`) cobrem o campo perdido.

Depois de cada defeito: replay do token na cópia com o defeito (falha),
reverter (conferir `shasum -a 256` contra o original) e replay no código
corrigido (passa). Nunca deixar defeito plantado no código.

Um artefato encontrado no caminho, já corrigido no modelo: a primeira busca
do M2 "achou" um contraexemplo de dois polls sobrepostos entregues fora de
ordem — à época tratada como impossível. A revisão de `ac2319a` (F1) mostrou
que a produção realmente produz: o refresh de preferências é um segundo chamador
independente de `flow.poll` (`useAppState.ts` `refresh`), e o VPT-127 é
justamente a resposta antiga desse chamador sobrescrevendo um snapshot mais
novo. O modelo agora representa os dois callers (exclusão apenas por
chamador), e o token do VPT-127 fixa a intercalação.

## Como rodar o gate

```sh
cd ui && bun run test:tear
```

Replay dos dois tokens fixados (M1 e VPT-127) + 25 runs do modelo
(`maxSteps: 16` no arquivo). No
CI, o passo `UI checks: tear model tests (replay + short round)` do job
`light-checks` (gated em `selection.ui`, `working-directory: ui`) roda esse
script logo depois de lint/typecheck/unit. Line nova em `VALIDATION.md`:
`tear-ui`. Falhas de propriedade gravam em `.tear-failures/` (gitignored);
testes de modelo imprimem o token no log.

Para regerar um token após mudar o modelo: plantar o defeito (M1/M2/M3
acima), rodar a busca, colar o `replay:` impresso; com o modelo final,
validar o token no código correto (exit 0) antes de fixá-lo.
