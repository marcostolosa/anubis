---
name: web-app-penetration-testing
description: Pentest de aplicacao web contra alvo autorizado. Mapeia a superficie (crawling autenticado e nao autenticado, parametros, APIs internas), modela confianca (papeis, tenants, fronteiras de sessao) e valida cada classe de vulnerabilidade com PoC real e evidencia HTTP vinculada. Use quando o alvo for uma aplicacao web (SPA, server-rendered ou hibrida) dentro do escopo e o pedido for pentest, hacking autorizado ou "encontre vulnerabilidades" no app.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Pentest de aplicacao web

> Uso autorizado apenas. Confirme escopo/RoE validos (anubis.guard) antes de
> qualquer requisicao. Alvo ou host fora de escopo: pare.

## Quando usar
Pedido de pentest sobre uma aplicacao web autorizada. Complementa a skill
`penetration-testing` (fluxo-mae) com o detalhe do dominio web.

## Pre-requisitos / escopo
- Escopo carregado: dominios/subdominios in-scope, credenciais de teste por papel,
  janela de testes e autorizacao assinada.
- Sandbox ativo e proxy de evidencia de pe para gravar requisicao/resposta.
- Pelo menos um conjunto de credenciais por nivel de privilegio quando o app
  tiver autenticacao (necessario para IDOR, BFLA e escalonamento).

## Procedimento
1. **Mapa da superficie.** Crawle o app com e sem sessao. Catalogue rotas,
   formularios, endpoints XHR/fetch, WebSockets e APIs internas. Extraia
   parametros de query, corpo, headers e cookies. Registre cada endpoint como
   asset no grafo.
2. **Modelo de confianca.** Liste papeis, tenants e estados de sessao. Para cada
   recurso sensivel anote quem deveria poder le-lo e escreve-lo; essas fronteiras
   viram as hipoteses de controle de acesso.
3. **Autenticacao e sessao.** Teste login, logout, reset de senha, MFA, fixacao e
   rotacao de sessao, atributos de cookie (HttpOnly, Secure, SameSite) e expiracao.
4. **Controle de acesso.** Troque identificadores entre contas (IDOR), invoque
   funcoes de papel superior com sessao inferior (BFLA) e cruze tenants. Prove o
   acesso indevido com a resposta completa.
5. **Injecao e processamento de entrada.** Avalie SQL/NoSQL, comando, template
   (SSTI), XXE, deserializacao e upload de arquivo nos pontos onde a entrada
   alcanca um interpretador. Use as skills de classe (`owasp-top-10-testing`).
6. **Client-side.** Teste XSS (refletido, armazenado, DOM), CSRF, clickjacking,
   open redirect e postMessage inseguro.
7. **Logica de negocio.** Abuse fluxos multi-etapa, corrida, manipulacao de preco
   e quantidade, e maquinas de estado quebraveis.
8. **Confirmacao.** Reproduza cada hipotese confirmada de forma deterministica e
   anexe a evidencia antes de registrar o finding.

## Scripts de referencia
- Crawling e descoberta: `katana`, `gospider`, `hakrawler`, `ffuf`, `arjun`.
- Scanners de apoio (sinal, nao prova): `nuclei`, `dalfox`, `sqlmap`, `wapiti`.
- Proxy e replay: `mitmproxy` para gravar e reenviar requisicoes com mutacao.

## Evidencia a capturar
Requisicao e resposta HTTP verbatim por finding, incluindo headers e corpo; os
passos minimos de reproducao; a sessao ou conta usada; e, quando aplicavel, o
PoC executavel ou a payload exata. Vincule a evidencia ao finding no grafo.

## Saida esperada
Lista de findings verificados (status `verified` ou `reproducible`), cada um com
severidade, CVSS, classificacao OWASP e evidencia vinculada. A superficie
coberta e as lacunas conhecidas ficam registradas no coverage ledger.
