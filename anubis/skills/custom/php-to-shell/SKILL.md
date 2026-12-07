---
name: php-to-shell
description: "Cadeia de exploracao em alvos PHP ate RCE: upload, LFI/RFI, deserializacao e wrappers, convertendo um primitivo em shell"
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Php To Shell

> So opere com autorizacao. Tudo aqui vale somente dentro do escopo/RoE carregado em
> ``anubis.guard``. Deu em alvo fora de escopo: pare na hora.

## Quando usar
Alvo PHP in-scope onde ja existe um vetor plausivel de RCE e o que falta e transformar
um primitivo (upload, include, unserialize) em execucao de comando. Se o alvo so expoe
leitura de arquivo ou SSRF sem caminho ate PHP, isto nao e o lugar: trate o primitivo
na skill correspondente e volte aqui quando houver um gancho de execucao.

## Pré-requisitos / escopo
- Aplicacao PHP in-scope; proxy de evidencia de pe.

## Procedimento
Cada primitivo tem um caminho conhecido ate a execucao. O trabalho e identificar qual
primitivo o alvo expoe e fechar a cadeia ate um comando sob seu controle. Pense sempre
em dois pontos: como o input entra e onde ele e interpretado como PHP ou executado.

1. Mapeie os primitivos disponiveis: upload, include dinamico (LFI/RFI), `unserialize`
   sobre input e wrappers (`php://`, `phar://`, `data://`). Levante onde o input do
   usuario toca cada um deles antes de atacar.
2. No upload, derrube a validacao fraca (extensao, MIME, magic bytes) e encontre um
   lugar onde o arquivo seja executado. Extensao sozinha raramente basta: confirme que
   o diretorio de upload serve PHP e nao esta so guardando o arquivo como estatico.
3. No LFI para RCE, recorra a log poisoning, wrappers e sessao; use RFI quando
   `allow_url_include` estiver ligado. `php://filter` tambem serve para ler fonte e
   achar o proximo gancho quando a execucao direta nao sai de primeira.
4. Na deserializacao, procure uma gadget chain (POP) que termine em execucao. Comece
   pelas classes com `__wakeup`, `__destruct` e `__toString` carregadas no contexto.
5. Prove com um comando controlado (por exemplo `id`), capture a evidencia e nao saia
   do escopo. Um unico comando benigno e suficiente para marcar o finding como provado;
   nao escale alem do necessario.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado. Prenda a
request que entregou o payload junto da response que mostra o comando rodando, para que
a cadeia fique auditavel ponta a ponta.

## Saída esperada
RCE comprovada com PoC e evidencia, e a cadeia de exploracao documentada ponta a ponta:
o primitivo de entrada, o pivot ate execucao e o comando que fechou o loop.
