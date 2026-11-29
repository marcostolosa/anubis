---
name: patch-diff
description: "Analise de patch/diff para n-day: compara duas versoes, isola a correcao e deriva a condicao de vulnerabilidade que ela fecha"
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Patch Diff

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando existem duas versoes do alvo autorizado, uma antes e outra depois de uma
correcao, e o objetivo e entender (n-day) a vulnerabilidade que foi fechada.

## Pré-requisitos / escopo
- Artefatos e versoes in-scope; ferramentas de diff e decompilacao adequadas ao tipo
  de alvo.

## Procedimento
A correcao e o mapa: ela aponta exatamente o que o fornecedor considerou perigoso.
Trabalhe de tras para frente, da mudanca ate a condicao que a motivou.

1. Alinhe as duas versoes e gere o diff, de fonte ou de binario, filtrando o ruido para
   destacar as mudancas com cara de seguranca.
2. Isole a funcao ou o trecho corrigido e entenda o que a correcao passou a exigir ou
   validar.
3. Derive a pre-condicao da vulnerabilidade: a entrada ou o estado que o patch agora
   bloqueia e que antes passava.
4. Em alvo autorizado ainda sem patch, monte um PoC controlado para confirmar a
   hipotese.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
A descricao da vulnerabilidade corrigida, a condicao que a dispara e, onde houver
autorizacao, um PoC.
