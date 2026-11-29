---
name: application-security-testing
description: "Avaliacao de AppSec fim a fim (web/API/mobile/thick client) cobrindo authn/authz, logica de negocio, injecao e exposicao de dados, com orquestracao das skills especificas"
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Application Security Testing

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo é uma aplicação inteira, não apenas um endpoint isolado. Esta skill coordena as skills de classe específica (xss, ssrf, idor, sql-injection, business-logic, authentication-jwt, oauth e afins) numa avaliação ampla.

## Pré-requisitos / escopo
- Engajamento com escopo e janela válidos em ``anubis.guard.scope``.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.

## Procedimento
A avaliação parte de um mapa da aplicação e desce por camada de risco, delegando a cada classe de vulnerabilidade à skill correspondente. Nada entra no relatório sem prova.

1. Mapeie a superfície: rotas, parâmetros, papéis, fluxos de autenticação, uploads e integrações.
2. AuthN/AuthZ: sessão, tokens (JWT/OAuth) e privilégio vertical/horizontal (ver `idor`, `broken-function-level-authorization`).
3. Injeção e processamento: `sql-injection`, `nosql-injection`, `ssti`, `xxe`, `ssrf`, `rce`, conforme a stack.
4. Lógica de negócio: pagamento, cupons, limites e race conditions (`business-logic`, `race-conditions`).
5. Exposição e configuração: `information-disclosure`, headers, CORS e segredos.
6. Comprove cada finding com PoC e evidência vinculada; sem prova, não sinalize.

## Evidência a capturar
Evidência verbatim de cada passo (requests/responses, outputs, PoC) vinculada ao finding; sem evidência, não marque como provado.

## Saída esperada
Findings provados com severidade/CVSS/OWASP e evidência; cobertura por área de risco no dual-graph.
