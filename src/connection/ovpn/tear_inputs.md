# tear_inputs — propriedades Tear dos leitores do OpenVPN

Propriedades `tear-pbt` sobre os três leitores que tratam dados de fora:
`profile.rs` (`inspect`), `der.rs` (`read_certificate`) e `management.rs`
(`read_line` e `parse`). O valor esperado vem do que o gerador escreveu, nunca
das listas ou constantes da produção. Nomes, hosts e segredos são fictícios.

## O que cada propriedade cobre

`profile_tests.rs`:

- `tear_profile_survives_any_bytes`: bytes puros ou um perfil válido com um
  byte trocado, inserido, removido ou cortado não derrubam o leitor. O que ele
  aceita respeita os limites e é estável.
- `tear_profile_normalized_is_stable`: um perfil gerado é aceito com o nome, os
  `remotes` na ordem e o texto esperados; `inspect(normalized)` devolve o mesmo.
- `tear_profile_limits_are_exact`: 32 KiB por perfil (importado e guardado) e
  254 bytes por linha, dos dois lados do limite.
- `tear_profile_refuses_dangerous_directives_anywhere`: uma diretiva perigosa
  em qualquer linha fora de bloco dá `Forbidden`; em comentário ou dentro de
  bloco, o mesmo texto não muda nada. A lista `DANGEROUS` é escrita no teste.
- `tear_profile_diagnostics_hide_the_secret`: o segredo não aparece no erro
  (`Display` e `Debug`) nem no `Debug` de `Inspected`.

`der_tests.rs`:

- `tear_der_survives_any_bytes`: nada derruba o leitor nem mostra caractere de
  controle.
- `tear_der_reads_the_generated_fields`: os campos gerados voltam iguais, até
  64 KiB; acima disso, nada.
- `tear_der_damaged_lengths_show_no_foreign_text`: com um comprimento alterado,
  cada campo é um dos textos daquele nome ou nada; cortado, nada.

`management_tests.rs`:

- `tear_management_lines_do_not_depend_on_pieces`: as linhas e os eventos são os
  enviados, seja qual for o corte dos bytes; linha acima de 16 KiB é recusada;
  linha que não começa com `>` nunca é evento.
- `tear_management_survives_any_bytes`: bytes quaisquer não derrubam a leitura.
- `tear_management_diagnostics_hide_the_secret`: o segredo não aparece no
  `Debug` do evento nem no erro. Ficam fora a chave de `Env` e o `Sign`
  decodificado, que o `Debug` mostra de propósito.

## Como rodar

```sh
# rodada curta (perfil `pr`, 100 casos por propriedade)
cargo test --locked --lib connection::ovpn

# rodada longa (perfil `nightly`, 1000 casos por propriedade)
PBT_PROFILE=nightly cargo test --locked --lib connection::ovpn

# alcance de cada propriedade
PBT_STATS=1 cargo test --locked --lib connection::ovpn -- --nocapture --test-threads=1
```

## Defeitos plantados e replay

Um por leitor. O contraexemplo mínimo está fixado com `.example(...)` e roda
primeiro. O token reprova com o defeito plantado e passa no código atual.

`profile.rs`: aceitar a diretiva perigosa depois que o bloco `ca` fechou
(`if !allowed(directive) && !has_ca`). Cai em `proibida-recusada`.

```sh
PBT_REPLAY=tpbt2_VFBCVAIAUxvwVkRFStsBAwFUY29ubmVjdGlvbjo6b3Zwbjo6cHJvZmlsZTo6dGVzdHM6OnRlYXJfcHJvZmlsZV9yZWZ1c2VzX2Rhbmdlcm91c19kaXJlY3RpdmVzX2FueXdoZXJlAiRzcmMvY29ubmVjdGlvbi9vdnBuL3Byb2ZpbGVfdGVzdHMucnMDECplK0APHydwf6Dkc6hWlUoWAAIAAAIAAAcAAAUAAAIAAAMAAAIAAAgAAAEAAAQAAAQAAAIAAAEAAAMAAAIAAAIAAAMAASAAAAQAAAIAACwAAAYAFwAAFgQAFgQAEAMAAQEBAQQCBQQDBAMDAQMEAQMFAQEIBAIIAwQJAgMJAQMKAQEMAwIMAgMNAQQQBgMQAQMSAQMUAQMVAS7hfU8 \
  cargo test --locked --all-features --lib connection::ovpn::profile::tests::tear_profile_refuses_dangerous_directives_anywhere -- --exact
```

`der.rs`: reduzir ao que resta um comprimento maior que o resto
(`let length = length.min(rest.len())`). Cai em `cortado-nada`.

```sh
PBT_REPLAY=tpbt2_VFBCVAIAzgaMLZAjwJ8BAwFLY29ubmVjdGlvbjo6b3Zwbjo6ZGVyOjp0ZXN0czo6dGVhcl9kZXJfZGFtYWdlZF9sZW5ndGhzX3Nob3dfbm9fZm9yZWlnbl90ZXh0AiBzcmMvY29ubmVjdGlvbi9vdnBuL2Rlcl90ZXN0cy5ycwMQXr_O8PhzDk_UjLpLR3muVCAAAgAAAwAABAAAAgAAAwABAgAABQAADQAAAwAABAAAAgAAAwABAgAABQAADQAAAgAAZAAADAAAHAAAGAAAPAAAPAAAAgAAZAAADAAAHAAAGAAAPAAAPAAABAACAwBGgBAAGQAAIAQAIAQAHgMBBwMCBgQDBQEDAQMEAQMFAgMGAQMIBwMJBgQKBQEKAQMLAQMMAgMNAQQPBwMPAgQQAQQWBwMWAgQXAQMdAQMeArqUaeI \
  cargo test --locked --all-features --lib connection::ovpn::der::tests::tear_der_damaged_lengths_show_no_foreign_text -- --exact
```

`management.rs`: ler como evento a linha sem `>`
(`line.strip_prefix('>').or(Some(line))`). Cai em `sem-marca-nao-e-evento`.

```sh
PBT_REPLAY=tpbt2_VFBCVAIA9X8QKVeutLABAwFSY29ubmVjdGlvbjo6b3Zwbjo6bWFuYWdlbWVudDo6dGVzdHM6OnRlYXJfbWFuYWdlbWVudF9saW5lc19kb19ub3RfZGVwZW5kX29uX3BpZWNlcwInc3JjL2Nvbm5lY3Rpb24vb3Zwbi9tYW5hZ2VtZW50X3Rlc3RzLnJzAxCAycpDELobWs1hsRcMmdCsDQECAAEDAAAHAAAFAAAHAAACAAACAAABAAACAAAHAAACAAADAAACAA8AAA0EAA0BAAcCAAYEAQUDAQQEAgMDAgEDAwIDBAEDBQEBBwQCBwMDCAIDCwGctDAQ \
  cargo test --locked --all-features --lib connection::ovpn::management::tests::tear_management_lines_do_not_depend_on_pieces -- --exact
```

`.tear-failures/` é local e ignorado pelo git.
