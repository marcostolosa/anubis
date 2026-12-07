---
name: api-security-testing
description: Exploração de API seguindo o OWASP API Security Top 10 (2023) em REST, GraphQL e gRPC autorizadas - BOLA e BFLA trocando identificador e papel, autenticação quebrada, exposição de dado, consumo irrestrito de recurso, mass assignment, SSRF e má configuração, cada falha comprovada com requisição/resposta vinculada. Use depois do recon de API (api-recon).
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Testes de seguranca de API (OWASP API Top 10 2023)

> Uso autorizado e nada além disso. Confirme escopo/RoE (anubis.guard). Rota e host fora
> de escopo não são tocados.

## Quando usar
Na exploração de API cuja superfície e cujas fronteiras de autorização já saíram mapeadas
pela skill `api-recon`. Aqui o foco são as classes de risco próprias de API: não existe
superfície renderizada para crawlear, o bug que interessa é de autorização muito mais do
que de injeção, e o mesmo endpoint responde diferente dependendo do token.

## Pré-requisitos / escopo
- Mapa de rotas e árvore de permissões, prontos, vindos do recon.
- Credenciais por papel (anônimo, usuário, privilegiado) e, se for multi-tenant, pelo
  menos duas contas em tenants distintos.
- Sandbox e proxy de evidência de pé.

### Insumos a reunir (API quase não se testa no escuro)
| Insumo | Por que importa |
| --- | --- |
| Schema (OpenAPI/Swagger, coleção Postman, introspecção GraphQL, `.proto` gRPC) | Transforma chute em enumeração completa de endpoints. Maior ganho isolado de cobertura. |
| Dois conjuntos de credenciais/tokens, idealmente em tenants distintos | BOLA/IDOR só se PROVA acessando o objeto do tenant A com o token do tenant B. |
| Um token de baixo e um de alto privilégio | Necessário para provar BFLA (um `user` chamando rota admin). |
| IDs de objeto de exemplo | Deixa testar adulteração de id já, sem caçar identificadores válidos. |
| Rotas fora de escopo | Pagamento, broadcast de notificação, admin destrutivo. |
| Rate limit / WAF à frente | Evita queimar budget em requisição estrangulada; informe para o teste se adaptar. |

Falta algum desses? Peça ao operador. Não invente token nem teste API que o cliente não
tem.

## Procedimento
A spec entra como ALVO, não como texto colado na instrução: OpenAPI/Swagger (`.json`/`.yaml`)
e coleção Postman entram direto e já dão a lista real de endpoints; um `.proto` não é
alvo, mande como arquivo de apoio. O roteiro segue as dez categorias do OWASP API
Top 10 2023. As primeiras - controle de acesso a objeto e a função - costumam render
mais, justamente porque o recon já te entregou o identificador e o papel que elas pedem.

1. **API1 BOLA.** Troque o identificador de objeto entre conta e entre tenant. Se a resposta trouxer o objeto de outro dono, comprove com a resposta inteira, não com um trecho.
2. **API2 Autenticação quebrada.** Ataque emissão e validação de token, algoritmo de JWT (confusão de algoritmo, abuso de `kid`, aceitação de `none`), expiração e revogação.
3. **API3 Autorização em nível de propriedade.** Campo de mais na resposta (exposição excessiva) e mass assignment metendo campo não previsto na requisição.
4. **API4 Consumo irrestrito de recurso.** Falta de rate limit, paginação abusável, operação cara; em GraphQL, profundidade e batching de query.
5. **API5 BFLA.** Chame função administrativa usando token de papel inferior.
6. **API6 Acesso irrestrito a fluxo de negócio sensível.** Automatize o fluxo que deveria ter atrito (compra, convite, reset) e meça o estrago.
7. **API7 SSRF.** Parâmetro que aceita URL ou referência externa; teste alcance interno e a metadata de nuvem, sempre dentro do escopo.
8. **API8 Má configuração.** CORS frouxo, método HTTP a mais, header ausente, erro verboso demais.
9. **API9 Inventário impróprio.** Versão antiga, ambiente de teste exposto e a rota sombra/zumbi que o recon já tinha apontado.
10. **API10 Consumo inseguro de API de terceiro.** Confiança cega na resposta do upstream; teste quando o alvo encadeia API externa.

### Especificidades por tecnologia
- **Postman:** o export da coleção serve como alvo; dá para puxar ao vivo usando a chave
  de API do Postman no ambiente.
- **gRPC:** aponte o endpoint e mande a definição como arquivo de apoio ao sandbox; só
  `.json`/`.yaml`/`.yml` contam como alvo.
- **GraphQL:** aponte o endpoint e diga se a introspecção está ligada; peça teste de
  batching/aliasing, limite de profundidade/complexidade e autorização por campo.
- **Credencial longa:** use arquivo de instrução e mantenha o token fora do histórico
  de shell e de qualquer arquivo versionado.

### Ferramental de apoio
- JWT: `jwt_tool`. GraphQL: introspecção e ferramenta de batching.
- Replay e mutação: `mitmproxy`; fuzzing de parâmetro: `ffuf`, `arjun`.
- Sinal: `nuclei` com template de API.

## Verificação
Antes de reportar, abra cada finding e dê REPLAY na requisição exata que o provou (por
exemplo, com `curl`); em finding de autorização, confirme que a resposta traz mesmo o
dado do outro tenant, e não um 200 vazio que não prova nada.

## Evidência a capturar
Por finding: requisição/resposta na íntegra, as duas identidades/contas em jogo nos casos
de BOLA/BFLA, os passos de reprodução e, quando couber, o PoC ou o payload.

## Saída esperada
Findings verificados e mapeados ao OWASP API Top 10, cada um com severidade, CVSS e
evidência vinculada, mais a cobertura por categoria registrada no grafo. Remedie com
`fix-vulnerabilities` (conserte a checagem de autorização, não o endpoint isolado) e
mantenha o teste rodando de forma contínua com `ci-security-scanning`.
