---
name: bbot-recon
description: "Recon automatizado de superficie externa (subdominios, portas, servicos, tecnologias) com ingestao dos resultados no dual-graph."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Bbot Recon

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o objetivo e enumerar a superficie externa de um alvo in-scope de forma
ampla: descobrir os assets antes de qualquer tentativa de exploracao.

## Pré-requisitos / escopo
- Dominio ou host in-scope, e um sandbox com subfinder, naabu, httpx e dnsx.

## Procedimento
1. Enumere subdominios e resolva (subfinder/dnsx), respeitando o wildcard de
   escopo.
2. Descubra portas e servicos (naabu/nmap) nos hosts in-scope.
3. Faca fingerprint HTTP (httpx): titulo, tecnologia, status e redirecionamento.
4. Normalize e faca ingest no dual-graph com IDs deterministicos (`add_asset`).
5. Marque como out-of-scope tudo que a RoE exclui e nao explore fora dela.

## Evidência a capturar
Evidencia verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao
finding correspondente. Sem evidencia, o finding nao e marcado como provado.

## Saída esperada
Os assets (hosts, subdominios, portas, servicos e tecnologias) gravados no grafo,
prontos para as fases seguintes.
