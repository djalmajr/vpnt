# Testes Tear da UI (VPT-125)

Testes de modelo e propriedade da UI com [`@anomaly/tear` 0.4.0](https://www.npmjs.com/package/@anomaly/tear)
(exato, sem `^`), devDependency de `ui`. Modelo: `bun run test:tear`
(replay do token fixado + rodada curta de 25 runs); as propriedades rodam no
`bun test src` já existente, sem passo novo.

## O que cada teste prova

### `commandFlow.tear.ts` — modelo com concorrência (`concurrency: 2`)

Dirige o `commandFlow` real (`../src/commandFlow.ts`) pela injeção de
dependências que ele já tem: `invoke` devolve uma promessa que o host segura,
e o tape do Tear decide quando cada reply chega — sondagem do snapshot
(`poll`, o loop de 500 ms de `useAppState.ts`), ação do usuário (`toggle`,
`prefs`) e operação de componente (`install`, `remove`, `progress`) se
intercalam com replies fora de ordem de partida, como contra um broker lento.
O host nunca decide o que o fluxo aplica: as guardas do `commandFlow`
decidem, e o modelo só observa.

Invariantes (todas asserção nomeada, checadas a cada step em quiet):

- `applied-revision-order` — o snapshot aplicado por `receive` nunca é mais
  velho que o de comando já aplicado: replies guardados por `revision`
  (polls e ações comuns) são aplicados em ordem de partida; um `poll`
  iniciado antes de uma ação não sobrescreve o resultado dela.
- `poll-not-obsolete-by-component` — enquanto há operação de componente,
  `poll`/ação comum não aplica snapshot que ela torna obsoleto: iniciar a
  operação bumpa a revisão, então todo reply aplicado depois do início
  partiu depois dela.
- `issued-during-component-not-applied` — comando emitido durante uma
  operação de componente não publica depois do resultado dela (a revisão
  final da operação passa por cima de quem partiu durante ela).
- `disposed-silent` — reply de `poll` nunca é aplicado após o descarte da
  tela (guarda `live()`; o lado `fail` é coberto por `commandFlow.test.ts`).
- `applied-log-complete` — o log aplicado do modelo casa com cada `receive`
  que o fluxo real executou.

Uma particularidade do modelo: só um `poll` por vez — o loop de produção
(`useAppState.ts`, efeito de polling) encadeia `await flow.poll(...)` antes
do próximo tick de 500 ms, então dois polls nunca voam juntos; eles
compartilham uma revisão e ambos seriam aplicados na ordem dos replies. As
escolhas também pesam mais operações de componente (a superfície de risco
desta fatia); toda ação continua oferecida.

### `../src/reconcile.test.ts` — propriedade (C2)

`reconcileRoute`/`reconcileComponentError` (funções puras de
`useAppState.ts`) com `@anomaly/tear/pbt/bun`: rota explícita nunca é
tomada por snapshot; `onboarding` só vira `panel` com snapshot real
(não-demo, sem `enrollment`) que confirma instalação; banner de erro de
componente limpa só com snapshot limpo e autoritativo; os dois são
idempotentes. Roda no `bun test src` (passo de UI já existente no CI).

## Token de replay fixado (regressão)

Contraexemplo real do defeito plantado M1 (remoção da checagem
`started !== revision` de `poll`, `commandFlow.ts:94`), achado pela busca
(`nice -n 19 tear test tear/commandFlow.tear.ts --runs 200`) e encolhido a 2
steps: `start poll` → `[start install | deliver poll ok]`. Com o defeito o
poll obsoleto é aplicado; sem ele, descartado. O replay roda no gate
(`ui/package.json`, script `test:tear`) e falha se a guarda voltar a não
existir:

```sh
cd ui
bunx tear test tear/commandFlow.tear.ts --test command-flow \
  --replay tpbt1_VFBCVAEB1vbgYTnIFL8CAAAHAAAAAQACAAACCAAAAAIBAgAFCAAOuTuc
```

Segundo defeito plantado, M2 (remoção do `revision += 1` no fim de operação
de componente, o bump que protege o resultado do componente): token da busca
de 1000 runs, encolhido a 3 steps (`[start install | start toggle]` →
`deliver install ok` → `deliver toggle ok`), fora do gate mas reproduzível:

```sh
cd ui
bunx tear test tear/commandFlow.tear.ts --test command-flow \
  --replay tpbt1_VFBCVAEBrRWyGHg5Xm4DAAMHAAAAAgECAAEHAAAGCwAAAAEAAgAABgkAAAABAAIAqHzRkQ
```

## Como reproduzir os defeitos plantados

Em cópia descartável (`soho mutation-copy` + `soho mutation-guard`), com
`ui/node_modules` instalado na cópia:

1. **M1**: em `ui/src/commandFlow.ts` (linha ~94), trocar
   `if (!live() || started !== revision) return false;` por
   `if (!live()) return false;`. Busca:
   `nice -n 19 ./node_modules/.bin/tear test tear/commandFlow.tear.ts --runs 200`
   → falha `poll-not-obsolete-by-component`; `bun test src` na mesma cópia
   falha em 3 testes (`commandFlow.test.ts`: "a poll started before
   cancellation…", "component progress survives…";
   `preferencesFlow.test.ts`: "uma resposta antiga de poll…").
2. **M2**: no mesmo arquivo, remover `revision += 1;` do `finally` da
   operação de componente. Busca: `--runs 1000` → falha
   `issued-during-component-not-applied`; `bun test src` falha em
   "component progress survives another action and keeps its final result"
   (`commandFlow.test.ts:219`).

Depois de cada defeito: replay do token na cópia com o defeito (falha),
reverter (conferir `shasum -a 256` contra o original) e replay no código
corrigido (passa). Nunca deixar defeito plantado no código.

Um artefato encontrado no caminho, já corrigido no modelo: a primeira busca
do M2 "achou" um contraexemplo de dois polls sobrepostos entregues fora de
ordem — situação que a produção não produce (polls encadeados) — e o token
falhava também no código correto. O modelo agora impede dois polls voando
juntos (escolhas + host), e a busca passou a exigir a invariante
`issued-during-component-not-applied`, que nada cobria antes.

## Como rodar o gate

```sh
cd ui && bun run test:tear
```

Replay do token fixado + 25 runs do modelo (`maxSteps: 16` no arquivo). No
CI, o passo `UI checks: tear model tests (replay + short round)` do job
`light-checks` (gated em `selection.ui`, `working-directory: ui`) roda esse
script logo depois de lint/typecheck/unit. Line nova em `VALIDATION.md`:
`tear-ui`. Falhas de propriedade gravam em `.tear-failures/` (gitignored);
testes de modelo imprimem o token no log.

Para regerar um token após mudar o modelo: plantar o defeito (M1/M2 acima),
rodar a busca, colar o `replay:` impresso; com o modelo final, validar o
token no código correto (exit 0) antes de fixá-lo.
