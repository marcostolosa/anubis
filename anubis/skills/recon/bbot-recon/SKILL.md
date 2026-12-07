---
name: bbot-recon
description: "Recon automatizado de superficie externa (subdominios, portas, servicos, tecnologias) com os resultados ingeridos no dual-graph."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Bbot Recon

> Opere somente com autorizacao. Tudo aqui vale apenas dentro do escopo e da RoE
> carregados em ``anubis.guard``. Tocou em alvo fora de escopo, pare na hora.

## Quando usar
Use quando a tarefa e enumerar a superficie externa de um alvo in-scope em
largura: voce quer um mapa dos assets antes de pensar em exploracao. E a primeira
passada do engajamento, a que transforma um dominio solto num conjunto de hosts,
portas e servicos que as fases seguintes vao atacar.

## Pré-requisitos / escopo
- Dominio ou host in-scope, e um sandbox com subfinder, naabu, httpx e dnsx.

## Procedimento
1. Enumere subdominios e resolva (subfinder/dnsx), respeitando o wildcard de
   escopo. Resolver aqui ja descarta o que e NXDOMAIN e evita carregar nome morto
   para as etapas de porta.
2. Descubra portas e servicos (naabu/nmap) nos hosts in-scope. O naabu faz a
   varredura rapida; use nmap quando precisar de deteccao de servico e versao mais
   detalhada numa porta que interessa.
3. Faca fingerprint HTTP (httpx): titulo, tecnologia, status e redirecionamento.
   O redirect importa: um host que joga tudo para outro dominio pode estar fora do
   escopo no destino, entao leia a cadeia antes de seguir.
4. Normalize e faca ingest no dual-graph com IDs deterministicos (`add_asset`).
   ID deterministico garante que a mesma porta no mesmo host nao vire duas entradas
   quando voce rodar o recon de novo.
5. Marque como out-of-scope tudo que a RoE exclui e nao explore fora dela. Na
   duvida sobre um asset limitrofe, trate como out ate confirmar que esta dentro.

## Evidência a capturar
Evidencia verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao
finding correspondente. Sem evidencia, o finding nao e marcado como provado.

## Saída esperada
Os assets (hosts, subdominios, portas, servicos e tecnologias) gravados no grafo,
prontos para as fases seguintes.
