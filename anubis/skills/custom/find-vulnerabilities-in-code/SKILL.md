---
name: find-vulnerabilities-in-code
description: "Descoberta de vulnerabilidades no codigo-fonte (SAST assistido): segue fonte ate sink, confirma com o contexto e elimina falso-positivo"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Find Vulnerabilities In Code

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em alvo white-box com codigo-fonte disponivel, quando o objetivo e encontrar
vulnerabilidade real e explicavel, e nao apenas despejar alertas de ferramenta.

## Pré-requisitos / escopo
- Codigo-fonte in-scope; sandbox com opengrep, ast-grep e tree-sitter.

## Procedimento
O fluxo parte de um inventario amplo e vai afunilando ate os poucos candidatos que
realmente se sustentam.

1. Inventarie linguagens, frameworks e todos os pontos de entrada: rotas, handlers,
   jobs e CLI.
2. Rode o SAST, junte os candidatos e ingira tudo no dual-graph.
3. Para cada candidato, trace a fonte (input nao-confiavel) ate o sink (query, exec,
   filesystem, template) e verifique se existe sanitizacao de verdade ao longo do
   caminho.
4. Derrube os falso-positivos com base no contexto (ver `source-aware-sast`) e ordene
   o que sobra por impacto.
5. Quando possivel, confirme de forma dinamica com um PoC.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
Findings com arquivo:linha, o caminho de fonte ate sink, a severidade e a condicao
exata que dispara a falha.
