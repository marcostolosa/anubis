---
name: reverse-engineering
description: "Engenharia reversa de artefato compilado (binario, app, firmware, bundle) para entender o funcionamento, achar logica sensivel e guiar a exploracao"
license: Apache-2.0
metadata:
  author: anubis
  category: re
---

# Reverse Engineering

> So opere com autorizacao. Tudo aqui vale somente dentro do escopo/RoE carregado em
> ``anubis.guard``. Deu em alvo fora de escopo: pare na hora.

## Quando usar
Quando ha um artefato compilado in-scope (binario, mobile, firmware, bundle JS) e a
logica interna precisa ser compreendida antes de atacar. Serve tanto para entender uma
feature fechada quanto para achar o ponto onde um input malformado ou um segredo
embutido vira vetor. Se o alvo e codigo-fonte legivel, use a skill de SAST source-aware
em vez desta.

## Pré-requisitos / escopo
- Artefato in-scope; ferramentas de RE conforme o tipo de alvo.

## Procedimento
O trabalho vai da visao externa do artefato ate o fluxo interno que interessa, e so
entao parte para a validacao. Nao mergulhe na primeira funcao sem antes saber o tipo de
alvo e o que voce procura: a triagem evita horas gastas no lugar errado.

1. Faca a triagem: tipo, arquitetura, protecoes aplicadas, strings e simbolos. As
   strings e os imports ja apontam onde mora cripto, rede e manipulacao de arquivo.
2. Localize a logica sensivel: autenticacao, criptografia, parsing de input e segredos
   embutidos. Priorize o que tem superficie de ataque, nao o que e so interessante.
3. Decompile as funcoes-chave, anote-as e reconstrua o fluxo relevante. Renomeie
   simbolos conforme entende cada um, para o grafo de chamadas ficar legivel na proxima
   passada.
4. Use analise dinamica (trace, instrumentacao) quando ela ajudar a confirmar uma
   hipotese. Prefira estatica para mapear e dinamica para fechar duvida pontual; rodar
   o artefato sem um ponto de verificacao claro so gera ruido.
5. Derive os vetores (input malformado, segredo extraido) e confirme com um PoC
   autorizado. O achado so vale quando a hipotese tirada da estatica se reproduz na
   pratica.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado. Para RE,
inclua tambem o trecho decompilado anotado e o endereco/funcao de onde a conclusao saiu,
para que outro operador consiga chegar ao mesmo ponto.

## Saída esperada
O entendimento do artefato, a logica sensivel mapeada e os vetores ou PoC quando
aplicaveis, com o caminho da triagem ate a conclusao registrado.
