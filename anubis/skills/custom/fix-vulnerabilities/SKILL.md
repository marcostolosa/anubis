---
name: fix-vulnerabilities
description: "Remediacao: constroi o patch minimo e seguro para um finding ja provado e confirma que ele corrige sem quebrar o comportamento legitimo"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Fix Vulnerabilities

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Depois que um finding ja esta provado, para propor a correcao (apply_patch) no
codigo-fonte autorizado.

## Pré-requisitos / escopo
- Codigo in-scope e gravavel no sandbox; finding ja provado.

## Procedimento
Corrigir bem e atacar a causa, nao o sintoma, e mexer o minimo possivel.

1. Localize a causa-raiz: o ponto exato onde a confianca e violada, nao so onde o erro
   aparece.
2. Faca o patch mais enxuto que resolve, aplicando parametrizacao, escape ou validacao
   na borda certa, sem alterar comportamento legitimo.
3. Prefira defesa na origem (query parametrizada, allowlist) a filtro superficial que
   so disfarca o problema.
4. Valide duas coisas: o PoC para de funcionar e os testes existentes continuam
   passando (ver `fix-verification`).
5. Registre o que mudou e o risco residual que sobra.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
O diff proposto, mais a verificacao de que o PoC foi mitigado e de que nada obvio
quebrou.
