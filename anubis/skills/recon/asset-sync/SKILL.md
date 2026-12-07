---
name: asset-sync
description: "Sincroniza com uma plataforma externa de ASM: importa o inventario de assets ja catalogado la fora e mantem o dual-graph do run em dia a partir dele, sempre recortado pela RoE."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Asset Sync

> Opere somente com autorizacao. Tudo aqui vale apenas dentro do escopo e da RoE
> carregados em ``anubis.guard``. Tocou em alvo fora de escopo, pare na hora.

## Quando usar
Use quando o alvo ja mantem um inventario externo de assets (uma plataforma de
ASM, por exemplo) e o caminho esperto e alimentar o grafo do run a partir desse
inventario em vez de redescobrir tudo do zero. Encare isso como uma injecao de
cabeca de pista, nao como substituto do recon proprio: o que a plataforma lista
voce reconcilia com o que o run descobriu, e os dois se cruzam.

## Pré-requisitos / escopo
- Acesso autorizado a fonte externa. So entram no grafo os assets que estao
  dentro da RoE; o resto fica de fora, mesmo que a plataforma liste.

## Procedimento
1. Puxe o inventario da fonte: hosts, dominios, servicos e tags.
2. Filtre pelo escopo da RoE (in/out) e descarte tudo que cair fora. Esse corte
   vem antes de qualquer ingest: um asset out-of-scope nao pode sequer encostar no
   grafo.
3. Normalize e faca ingest no dual-graph usando IDs deterministicos, para que a
   deduplicacao aconteca por identidade. Sem ID deterministico voce reimporta o
   mesmo host como se fosse novo a cada sync e o grafo incha com duplicata.
4. Marque origem e confianca de cada asset e reconcilie com o que o recon proprio
   do run ja tinha encontrado. Asset que aparece nas duas pontas (plataforma e
   recon ativo) merece confianca mais alta; asset que so a plataforma lista entra
   com a ressalva de que ainda precisa ser confirmado vivo.

## Evidência a capturar
Evidencia verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao
finding correspondente. Sem evidencia, o finding nao e marcado como provado.

## Saída esperada
O dual-graph enriquecido com os assets in-scope vindos da fonte externa, sem
duplicatas.
