---
name: api-security-testing
description: Testes de seguranca de API cobrindo o OWASP API Security Top 10 (2023) contra APIs REST, GraphQL e gRPC autorizadas. Valida BOLA e BFLA cruzando identificadores e papeis, autenticacao quebrada, exposicao excessiva de dados, consumo irrestrito de recursos, mass assignment, SSRF e ma configuracao, provando cada falha com requisicao/resposta vinculada. Use depois do recon de API (api-recon), quando a superficie e as fronteiras de autorizacao ja estao mapeadas.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Testes de seguranca de API (OWASP API Top 10 2023)

> Uso autorizado apenas. Confirme escopo/RoE (anubis.guard). Rotas e hosts fora
> de escopo nao sao tocados.

## Quando usar
Exploracao de APIs ja mapeadas pela skill `api-recon`. Foca nas classes de risco
proprias de API, onde o controle de acesso em nivel de objeto e de funcao e o
vetor dominante.

## Pre-requisitos / escopo
- Mapa de rotas e arvore de permissoes vindos do recon.
- Credenciais por papel (anonimo, usuario, privilegiado) e, se multi-tenant, pelo
  menos duas contas de tenants distintos.
- Sandbox e proxy de evidencia ativos.

## Procedimento
1. **API1 BOLA.** Troque identificadores de objeto entre contas e tenants. Se a
   resposta devolve o objeto de outro dono, prove com a resposta completa.
2. **API2 Autenticacao quebrada.** Teste emissao e validacao de token, algoritmo
   de JWT (confusao de algoritmo, kid, aceitacao de none), expiracao e revogacao.
3. **API3 Autorizacao em nivel de propriedade.** Exposicao excessiva de campos na
   resposta e mass assignment em campos nao previstos na requisicao.
4. **API4 Consumo irrestrito de recursos.** Falta de limite de taxa, paginacao
   abusavel, operacoes caras; em GraphQL, profundidade e batching de query.
5. **API5 BFLA.** Invoque funcoes administrativas com token de papel inferior.
6. **API6 Acesso irrestrito a fluxos de negocio sensiveis.** Automatize fluxos que
   deveriam ter atrito (compra, convite, reset) e meca o impacto.
7. **API7 SSRF.** Parametros que aceitam URL ou referencia externa; teste alcance
   interno e a metadados de nuvem dentro do escopo.
8. **API8 Ma configuracao.** CORS permissivo, metodos HTTP extras, headers
   ausentes, verbosidade de erro.
9. **API9 Inventario improprio.** Versoes antigas, ambientes de teste expostos e
   rotas sombra/zumbi herdadas do recon.
10. **API10 Consumo inseguro de APIs de terceiros.** Confianca cega em respostas
    de upstream; teste quando o alvo encadeia APIs externas.

## Scripts de referencia
- JWT: `jwt_tool`. GraphQL: introspeccao e ferramentas de batching.
- Replay e mutacao: `mitmproxy`; fuzzing de parametro: `ffuf`, `arjun`.
- Sinal: `nuclei` com templates de API.

## Evidencia a capturar
Por finding: requisicao/resposta verbatim, as duas identidades/contas envolvidas
em casos de BOLA/BFLA, passos de reproducao e, quando aplicavel, o PoC ou payload.

## Saida esperada
Findings verificados mapeados ao OWASP API Top 10, cada um com severidade, CVSS e
evidencia vinculada, e a cobertura por categoria registrada no grafo.
