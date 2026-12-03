# Benchmarks com gabarito

Mede se o Sentinel encontra falhas reais e se aprova o que deveria aprovar, contra aplicações vulneráveis de
propósito cujo gabarito é conhecido. Os alvos de referência dos testes de integração são escritos junto com os
verificadores e provam que o código faz o que o autor pretendia; o benchmark prova contra software de terceiros.

## VAmPI (`benchmarks/vampi`)

- Alvo: `erev0s/vampi`, fixado por digest em `ground-truth.json`. O interruptor `vulnerable=1/0` da própria imagem
  gera a mesma API com e sem as falhas condicionais, o que dá gabarito positivo **e** negativo.
- Gabarito: derivado do código-fonte extraído da imagem e conferido por requisição. Casos `incidental: true` não
  estão na lista oficial do VAmPI e só entram depois de verificados; nunca para acomodar um resultado.
- Execução: `scripts/benchmark-vampi.ps1` sobe os dois modos em loopback (15100 vulnerável, 15101 seguro),
  extrai o código da imagem para `.local/benchmark/vampi-src` e roda `VampiBenchmarkTests` pela suíte local.
  `-AssistOpenApi` envia também a spec como `openapi.yml`, para separar "não achou a spec" de "não detecta".
  Resultados em `.local/benchmark/results/<data>-asis|-assisted` (fora do Git e fora do disco C:).
- Cada modo roda: análise de fontes, auditoria passiva, ativa na rota protegida, ativa no login (com
  `auth-brute`) e autenticada com duas identidades (com `auth-enum` e `auth-lockout`; a credencial primária
  declara os contratos `Enumeration` e `Lockout`, este com 30 tentativas na conta `name1` do próprio VAmPI). O banco do VAmPI é recriado antes de cada
  auditoria; `/createdb` fica fora do escopo porque é destrutivo.
- Repontuar sem tocar no alvo: `SENTINEL_BENCHMARK_RESCORE=<pasta>` com o filtro `Repontuar`.

## Pontuação

| Resultado | Significado |
|---|---|
| Detected | falha presente e um controle mapeado deu Failed no local certo |
| WronglyApproved | falha presente e o controle mapeado deu Passed — o pior erro |
| FalsePositive | falha ausente e o controle mapeado deu Failed |
| CorrectlyApproved | falha ausente e o controle deu Passed |
| NotEvaluated | nenhum resultado conclusivo do controle mapeado |
| NotCovered | nenhum controle do catálogo cobre o caso |

Falhas que não casam com nenhum caso aparecem como "sem caso no gabarito" para triagem manual.
