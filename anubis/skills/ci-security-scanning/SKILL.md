---
name: ci-security-scanning
description: "Gate de seguranca em pipeline de CI: scan rapido por diff que devolve exit-code nao-zero diante de vulnerabilidade e reprova o build"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Ci Security Scanning

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Dentro de um pipeline de CI, para travar merge ou deploy quando uma mudança
introduz vulnerabilidade. Roda em modo quick/diff, headless e falhando fechado:
só os arquivos tocados pela mudança são testados e, achando vulnerabilidade
provada, o exit-code não-zero derruba o build. É o gate rápido do dia a dia, não
a varredura ampla - essa vem pela cadência noturna descrita mais abaixo.

## Pré-requisitos / escopo
- Repo/alvo dentro do escopo; base Git válida para o diff.
- Execução não-interativa (`-n`) e budget curto.

## Procedimento
1. Recorte pelo diff: `anubis scan -n --scan-mode quick --diff --diff-base origin/master --target ./repo`.
2. Concentre-se nos arquivos alterados e no que eles afetam (SAST assistido mais
   os checks de maior sinal).
3. Ingira scanners externos quando existirem (`anubis ingest --scanner semgrep|sarif|nuclei`).
4. Devolva exit-code não-zero havendo finding provado, o que faz o pipeline
   falhar.

### Resolva a base do diff com robustez
Resolva a base real do PR em vez de cravar `origin/main`. Use a variável de base
do seu CI quando houver (no GitHub Actions, `origin/${{ github.base_ref }}`);
não havendo, derive do `origin/HEAD`. Mantenha `fetch-depth: 0` no checkout para
o diff conseguir resolver. E falhe ALTO se a base não resolver, em vez de
estreitar o escopo calado: um palpite como `HEAD~1` pegaria só o último commit de
um branch de vários commits e deixaria os anteriores passarem batido - exatamente
o tipo de buraco que o gate deveria fechar.

### Não falhe aberto
Exit-code zero quer dizer "nenhuma vulnerabilidade validada NO QUE FOI
ANALISADO", e não "build seguro". Se o budget estourar antes de cobrir o diff
inteiro, a varredura encerra cedo e ainda assim pode sair com zero. Por isso, em
pipeline que trava merge:
- Dê budget com folga real; para um diff `quick` costuma bastar, aumente em diff
  grande.
- Confirme que a rodada concluiu (status concluído, não cortado por teto) e
  compare o custo gasto contra o budget; se foi até o limite, aumente e rode de
  novo.
- Com gate por severidade (`--fail-on high`), um build que passou NÃO é
  relatório sem findings: os de severidade menor seguem registrados nos
  artefatos.

### Exit-codes
- `0` passou (nada validado no que foi analisado).
- não-zero por finding (com `--fail-on`, ao menos um na severidade ou acima).
- erro de setup (config/sandbox) é uma falha distinta de "achou finding".

### Publicação e cadência
Gere SARIF para anotar o PR e suba o arquivo para o code scanning do provedor
(ex.: `codeql-action/upload-sarif` no GitHub). Agende varredura `standard`
noturna e `deep` para candidato a release: o gate de PR por diff fecha a
regressão da mudança, mas não substitui a passada ampla periódica, que pega o que
nenhum diff isolado toca.

## Evidência a capturar
Evidência verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao
finding; sem evidência, não marque como provado.

## Saída esperada
Relatório SARIF para anotar o PR mais o exit-code que reprova o build se houver
vulnerabilidade.
