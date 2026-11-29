---
name: asset-sync
description: "Sincronizacao com uma plataforma externa de ASM: importa o inventario de assets ja existente e mantem o dual-graph do run atualizado, sempre filtrado pela RoE."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Asset Sync

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando ja existe um inventario externo de assets (uma plataforma de ASM) e voce
quer alimentar e manter o grafo do run a partir dele, em vez de redescobrir tudo
do zero.

## Pré-requisitos / escopo
- Acesso autorizado a fonte externa. So entram no grafo os assets que estao
  dentro da RoE.

## Procedimento
1. Puxe o inventario da fonte: hosts, dominios, servicos e tags.
2. Filtre pelo escopo da RoE (in/out) e descarte tudo que cair fora.
3. Normalize e faca ingest no dual-graph usando IDs deterministicos, para que a
   deduplicacao aconteca por identidade.
4. Marque origem e confianca de cada asset e reconcilie com o que o recon proprio
   do run ja tinha encontrado.

## Evidência a capturar
Evidencia verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao
finding correspondente. Sem evidencia, o finding nao e marcado como provado.

## Saída esperada
O dual-graph enriquecido com os assets in-scope vindos da fonte externa, sem
duplicatas.
