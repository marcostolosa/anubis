---
name: reverse-engineering
description: "Engenharia reversa de artefato compilado (binario, app, firmware, bundle) para entender o funcionamento, achar logica sensivel e guiar a exploracao"
license: Apache-2.0
metadata:
  author: anubis
  category: re
---

# Reverse Engineering

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando ha um artefato compilado in-scope (binario, mobile, firmware, bundle JS) cuja
logica interna precisa ser compreendida.

## Pré-requisitos / escopo
- Artefato in-scope; ferramentas de RE conforme o tipo de alvo.

## Procedimento
O trabalho vai da visao externa do artefato ate o fluxo interno que interessa, e so
entao parte para a validacao.

1. Faca a triagem: tipo, arquitetura, protecoes aplicadas, strings e simbolos.
2. Localize a logica sensivel: autenticacao, criptografia, parsing de input e segredos
   embutidos.
3. Decompile as funcoes-chave, anote-as e reconstrua o fluxo relevante.
4. Use analise dinamica (trace, instrumentacao) quando ela ajudar a confirmar uma
   hipotese.
5. Derive os vetores (input malformado, segredo extraido) e confirme com um PoC
   autorizado.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
O entendimento do artefato, a logica sensivel mapeada e os vetores ou PoC quando
aplicaveis.
