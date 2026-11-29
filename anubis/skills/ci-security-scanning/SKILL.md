---
name: ci-security-scanning
description: "Gate de seguranca em pipeline de CI: scan rapido por diff que retorna exit-code nao-zero diante de vulnerabilidade, reprovando o build"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Ci Security Scanning

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Dentro de um pipeline de CI, para barrar merge ou deploy quando uma mudança introduz vulnerabilidade. Roda em modo quick/diff, headless e falhando fechado.

## Pré-requisitos / escopo
- Repo/alvo dentro do escopo; base Git válida para o diff.
- Execução não-interativa (`-n`) e budget curto.

## Procedimento
A ideia é gastar pouco e falhar fechado: o scan olha só o que a mudança tocou e, achando vulnerabilidade provada, devolve exit-code não-zero para o CI reprovar o build.

1. Recorte pelo diff: `anubis scan -n --scan-mode quick --diff --diff-base origin/master --target ./repo`.
2. Concentre-se nos arquivos alterados e no que eles afetam (SAST assistido mais os checks de maior sinal).
3. Ingira scanners externos quando existirem (`anubis ingest --scanner semgrep|sarif|nuclei`).
4. Retorne exit-code não-zero havendo finding provado, o que faz o pipeline falhar.

## Evidência a capturar
Evidência verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao finding; sem evidência, não marque como provado.

## Saída esperada
Relatório SARIF para anotar o PR mais o exit-code que reprova o build se houver vulnerabilidade.
