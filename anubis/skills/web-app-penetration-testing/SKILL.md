---
name: web-app-penetration-testing
description: "Pentest de aplicacao web autorizada: mapeia a superficie, modela a confianca entre papeis e tenants e confirma cada classe de vulnerabilidade com PoC real e evidencia HTTP vinculada ao grafo"
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Pentest de aplicacao web

> Uso autorizado apenas. Confirme escopo/RoE validos (anubis.guard) antes de
> qualquer requisicao. Alvo ou host fora de escopo: pare.

## Quando usar
Quando o alvo e uma aplicacao web no escopo (SPA, server-rendered ou hibrida) e
o pedido e pentest, hacking autorizado ou "ache as vulnerabilidades" do app.
Aqui mora o detalhe do dominio web; quem conduz o engajamento de ponta a ponta
continua sendo o fluxo-mae `penetration-testing`. Esta skill e o aprofundamento
web dele, nao um substituto.

## Pré-requisitos / escopo
- Escopo carregado: dominios e subdominios in-scope, credencial de teste por
  papel, janela de testes e autorizacao assinada.
- Sandbox ativo e proxy de evidencia de pe para gravar requisicao e resposta.
- Pelo menos um conjunto de credenciais por nivel de privilegio quando o app
  tiver autenticacao; sem isso nao da para testar IDOR, BFLA nem escalonamento,
  que e justamente onde esta o impacto alto.

## Procedimento
O caminho vai do mapa ate a confirmacao: primeiro entenda o que o app expoe e
quem deveria poder fazer o que, depois ataque cada fronteira e feche apenas o
que for reproduzido de forma deterministica, com evidencia anexada. Hipotese sem
reproducao fica como hipotese.

1. **Superficie.** Crawle com sessao e sem sessao. Catalogue rota, formulario,
   endpoint XHR/fetch, WebSocket e API interna; extraia parametro de query,
   corpo, header e cookie. Cada endpoint vira asset no grafo.
2. **Modelo de confianca.** Liste papeis, tenants e estados de sessao. Para cada
   recurso sensivel, anote quem deveria le-lo e quem deveria escreve-lo; essas
   fronteiras sao as hipoteses de controle de acesso que voce vai bater.
3. **Autenticacao e sessao.** Teste login, logout, reset de senha, MFA, fixacao
   e rotacao de sessao, atributos de cookie (HttpOnly, Secure, SameSite) e
   expiracao.
4. **Controle de acesso.** Troque identificador entre contas (IDOR), chame
   funcao de papel superior com sessao inferior (BFLA) e cruze tenants. Prove o
   acesso indevido com a resposta completa, nao so com o status code.
5. **Injecao e processamento de entrada.** Avalie SQL/NoSQL, comando, SSTI, XXE,
   desserializacao e upload de arquivo onde a entrada chega a um interpretador;
   apoie-se nas skills de classe (`owasp-top-10-testing`).
6. **Client-side.** Teste XSS (refletido, armazenado, DOM), CSRF, clickjacking,
   open redirect e postMessage inseguro.
7. **Logica de negocio.** Abuse fluxo multi-etapa, corrida, manipulacao de preco
   e de quantidade, e maquina de estados que da pra quebrar.
8. **Confirmacao.** Reproduza cada hipotese confirmada de forma deterministica e
   anexe a evidencia antes de registrar o finding.

### Ferramental de apoio
- Crawling e descoberta: `katana`, `gospider`, `hakrawler`, `ffuf`, `arjun`.
- Scanners (sinal, nao prova): `nuclei`, `dalfox`, `sqlmap`, `wapiti`.
- Proxy e replay: `mitmproxy` para gravar e reenviar request com mutacao.

O que o scanner aponta e ponto de partida, nunca o finding: so vira achado
depois de reproduzido a mao, com a request e a resposta guardadas.

## Evidência a capturar
Requisicao e resposta HTTP verbatim por finding, com header e corpo; os passos
minimos de reproducao; a sessao ou conta usada; e, quando cabe, o PoC executavel
ou a payload exata. Vincule a evidencia ao finding no grafo.

## Saída esperada
Lista de findings verificados (status `verified` ou `reproducible`), cada um com
severidade, CVSS, classificacao OWASP e evidencia vinculada. A superficie coberta
e as lacunas conhecidas ficam registradas no coverage ledger.
