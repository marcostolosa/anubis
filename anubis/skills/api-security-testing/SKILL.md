---
name: api-security-testing
description: Exploração de API conforme o OWASP API Security Top 10 (2023) em REST, GraphQL e gRPC autorizadas - BOLA e BFLA cruzando identificadores e papéis, autenticação quebrada, exposição de dados, consumo irrestrito de recursos, mass assignment, SSRF e má configuração, cada falha provada com requisição/resposta vinculada. Use após o recon de API (api-recon).
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Testes de seguranca de API (OWASP API Top 10 2023)

> Uso autorizado apenas. Confirme escopo/RoE (anubis.guard). Rotas e hosts fora
> de escopo nao sao tocados.

## Quando usar
Na exploração de APIs cuja superfície e fronteiras de autorização já foram mapeadas pela skill `api-recon`. O foco são as classes de risco próprias de API, onde o controle de acesso em nível de objeto e de função domina.

## Pré-requisitos / escopo
- Mapa de rotas e árvore de permissões vindos do recon.
- Credenciais por papel (anônimo, usuário, privilegiado) e, se multi-tenant, ao
  menos duas contas de tenants distintos.
- Sandbox e proxy de evidência ativos.

## Procedimento
A estrutura segue as dez categorias do OWASP API Top 10 2023. As primeiras - controle de acesso a objeto e a função - costumam render mais porque o recon já entregou os identificadores e os papéis necessários para abusá-las.

1. **API1 BOLA.** Troque identificadores de objeto entre contas e tenants. Se a resposta devolve o objeto de outro dono, prove com a resposta completa.
2. **API2 Autenticação quebrada.** Teste emissão e validação de token, algoritmo de JWT (confusão de algoritmo, abuso de `kid`, aceitação de `none`), expiração e revogação.
3. **API3 Autorização em nível de propriedade.** Exposição excessiva de campos na resposta e mass assignment em campos não previstos na requisição.
4. **API4 Consumo irrestrito de recursos.** Ausência de limite de taxa, paginação abusável, operações caras; em GraphQL, profundidade e batching de query.
5. **API5 BFLA.** Invoque funções administrativas com token de papel inferior.
6. **API6 Acesso irrestrito a fluxos de negócio sensíveis.** Automatize fluxos que deveriam ter atrito (compra, convite, reset) e meça o impacto.
7. **API7 SSRF.** Parâmetros que aceitam URL ou referência externa; teste alcance interno e a metadata de nuvem dentro do escopo.
8. **API8 Má configuração.** CORS permissivo, métodos HTTP extras, headers ausentes, verbosidade de erro.
9. **API9 Inventário impróprio.** Versões antigas, ambientes de teste expostos e as rotas sombra/zumbi herdadas do recon.
10. **API10 Consumo inseguro de APIs de terceiros.** Confiança cega em respostas de upstream; teste quando o alvo encadeia APIs externas.

### Ferramental de apoio

- JWT: `jwt_tool`. GraphQL: introspecção e ferramentas de batching.
- Replay e mutação: `mitmproxy`; fuzzing de parâmetro: `ffuf`, `arjun`.
- Sinal: `nuclei` com templates de API.

## Evidência a capturar
Por finding: requisição/resposta verbatim, as duas identidades/contas envolvidas em casos de BOLA/BFLA, passos de reprodução e, quando aplicável, o PoC ou payload.

## Saída esperada
Findings verificados mapeados ao OWASP API Top 10, cada um com severidade, CVSS e evidência vinculada, e a cobertura por categoria registrada no grafo.
