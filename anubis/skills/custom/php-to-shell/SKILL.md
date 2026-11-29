---
name: php-to-shell
description: "Encadeamento de exploracao em aplicacoes PHP ate execucao de comando: upload, LFI/RFI, deserializacao e wrappers"
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Php To Shell

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em alvo PHP in-scope com um vetor plausivel de RCE, quando o objetivo e converter um
primitivo (upload, include, unserialize) em shell.

## Pré-requisitos / escopo
- Aplicacao PHP in-scope; proxy de evidencia de pe.

## Procedimento
Cada primitivo tem um caminho conhecido ate a execucao. A tarefa e identificar qual
primitivo o alvo expoe e fechar a cadeia ate um comando controlado.

1. Mapeie os primitivos disponiveis: upload, include dinamico (LFI/RFI), `unserialize`
   sobre input e wrappers (`php://`, `phar://`, `data://`).
2. No upload, derrube a validacao fraca (extensao, MIME, magic bytes) e encontre um
   lugar onde o arquivo seja executado.
3. No LFI para RCE, recorra a log poisoning, wrappers e sessao; use RFI quando
   `allow_url_include` estiver ligado.
4. Na deserializacao, procure uma gadget chain (POP) que termine em execucao.
5. Prove com um comando controlado (por exemplo `id`), capture a evidencia e nao saia
   do escopo.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
RCE comprovada com PoC e evidencia, e a cadeia de exploracao documentada ponta a ponta.
