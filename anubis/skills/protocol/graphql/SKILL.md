---
name: graphql
description: Teste de seguranca para APIs GraphQL - autorizacao no nivel de resolver, abuso de alias/batching, manipulacao de input/cursor, diretivas, federation e persisted queries.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# GraphQL

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo expoe uma API GraphQL. O que mais rende nao e o transporte HTTP em
si, e sim a autorizacao por resolver: campo filho que assume a checagem do pai,
batching por alias que fura rate limit e expoe inconsistencia de auth, e
subgraphs de federation que confiam no gateway.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### O que compoe a superficie
- **Operacoes**: queries, mutations, subscriptions, persisted queries / APQ.
- **Transportes**: HTTP POST/GET (`application/json` ou `application/graphql`),
  WebSocket (graphql-ws, graphql-transport-ws), multipart para upload.
- **Schema**: introspection (`__schema`, `__type`), diretivas (`@defer`,
  `@stream`, `@auth`, `@private`), scalars customizados (Upload, JSON, DateTime),
  construcoes Relay (global node ID, connection/cursor, interface/union).
- **Arquitetura**: federation (Apollo, GraphQL Mesh) com `_service` e
  `_entities`, e a fronteira de auth entre gateway e subgraph.

### Recon
Localize o endpoint:

```
POST /graphql         {"query":"{__typename}"}
POST /api/graphql     {"query":"{__typename}"}
POST /v1/graphql      {"query":"{__typename}"}
POST /gql             {"query":"{__typename}"}
GET  /graphql?query={__typename}
```

Veja se GraphiQL/Playground esta exposto com credencial habilitada (cross-origin
com cookie vaza dado por ponte postMessage). Com introspection ligada, puxe o
schema inteiro:

```graphql
{__schema{types{name fields{name args{name}}}}}
```

Com introspection desligada, infira o schema: sondagem de `__typename`, erros de
field suggestion (envie nomes quase certos), erros "Expected one of" (valor de
enum), erros de coercao de tipo (estrutura do campo) e taxonomia de erro (codigo
diferente para campo inexistente versus nao autorizado revela existencia).
Mapeie operacoes raiz, tipos, interfaces/unions, diretivas e scalars; marque os
campos sensiveis (email, token, role, billing, API key, flag de admin, URL de
arquivo) e os caminhos em cascata onde o resolver filho pode pular auth.

### Falhas centrais

**Bypass de autorizacao**
- IDOR no nivel de campo, comparando objeto proprio e de terceiro numa so request
  via alias:
  ```graphql
  query {
    own: order(id:"OWNED_ID") { id total owner { email } }
    foreign: order(id:"FOREIGN_ID") { id total owner { email } }
  }
  ```
- Resolver filho que assume validacao do pai:
  ```graphql
  query { user(id:"FOREIGN") { id privateData { secrets } } }
  ```
- Resolucao de node no Relay: decodifique o global ID base64 e troque o par
  tipo/id (`node(id:"VXNlcjoxMjM=")`); confirme que a auth por tipo roda dentro
  do resolver e que o filtro de connection (owner/tenant) vale antes da
  paginacao - cursor adulterado nao pode cruzar fronteira de propriedade.
- Mutation: update parcial com semantica de JSON Merge Patch furando validacao,
  ou campo extra repassado para a logica downstream.

**Batching e alias**
- Enumeracao por alias numa unica request fura rate limit por request e expoe
  auth inconsistente por campo:
  ```graphql
  query { u1:user(id:"1"){email} u2:user(id:"2"){email} }
  ```
- Batching em array (quando suportado) gera falha parcial e fura limites.

**Manipulacao de input e cursor**
- Confusao de tipo (`{id:123}` vs `{id:"123"}`, `{id:[123]}` vs `{id:null}`,
  `{id:0}` vs `{id:-1}`) e chaves duplicadas (`{"id":1,"id":2}`), cuja
  precedencia de parser varia; teste tambem valor default de argumento.
- Campo extra em objeto de input pode ser repassado ao resolver/downstream.
- Decodifique o cursor (em geral base64) para manipular offset/ID, pular filtro e
  cruzar fronteira de propriedade.

**Diretivas e complexidade**
- `@defer`/`@stream` podem devolver dado protegido na entrega incremental
  (confirme que o servidor suporta); `@auth`/`@private` costumam anotar intencao
  sem aplicar controle - verifique a checagem real em cada caminho.
- Fragment bomb (`fragment x on User { friends { ...x } }`) e selection set largo
  testam limite de profundidade/complexidade, analisador de custo e timeout.

**Federation**
- Exposicao de SDL (`{ _service { sdl } }`) e materializacao de entidade:
  ```graphql
  query { _entities(representations:[{__typename:"User", id:"TARGET_ID"}])
    { ... on User { email roles } } }
  ```
  O gateway pode aplicar auth; o subgraph pode nao aplicar. Procure IDOR entre
  subgraphs por checagem de propriedade inconsistente.

**Subscription, persisted query e outros canais**
- Subscription: auth so no handshake e nao por mensagem, inscricao em canal de
  outro usuario via filtro, vazamento de evento entre tenants.
- Persisted query/APQ: hash vazado de bundle do cliente, replay de operacao
  privilegiada com variavel do atacante, bruteforce de hash; valide se o
  mapeamento hash->operacao aplica allowlist de principal e de operacao.
- CORS/CSRF: cookie-auth com query GET viabiliza CSRF em mutation; GraphiQL
  cross-origin com credencial vaza dado; falta de SameSite e de validacao de
  origin.
- Upload multipart: multiplos scalars Upload, path traversal no filename,
  content-type inesperado, chunk acima do tamanho, e propriedade/escopo
  server-side das URLs devolvidas.

### Evasao de WAF
- Remodele a query: comentario e block string (`"""..."""`), escape Unicode,
  indirecao por alias/fragment, variavel JSON versus arg inline, troca
  GET/POST/`application/graphql`.
- Fragment splitting divide campo entre fragments para furar assinatura ingenua:
  ```graphql
  fragment a on User { email }
  fragment b on User { password }
  query { me { ...a ...b } }
  ```
- Confusao de cache: CDN sem `Vary` em `Authorization`, variavel que muda a chave
  de cache, comportamento 304/206 vazando resposta parcial.

### Como testar
1. Fingerprint do endpoint, transporte, stack (Apollo, Hasura) e exposicao de
   GraphiQL.
2. Monte o grafo de tipos por introspection ou inferencia.
3. Matriz de principal: tokens para unauth, user, premium e admin, com ao menos
   um ID de objeto valido por sujeito.
4. Varra os campos: cada resolver com ID proprio versus de terceiro via alias na
   mesma request.
5. Paridade de transporte: mesma auth em HTTP, WebSocket e persisted query.
6. Sonde federation (`_service`, `_entities`) e feche os casos de borda (cursor,
   `@defer`/`@stream`, subscription, upload).

### O que vale como prova
- Requests pareadas (owner vs non-owner) mostrando acesso nao autorizado.
- Bypass no nivel de resolver: checagem no pai presente, campo filho expoe dado.
- Paridade de transporte provada (HTTP e WebSocket para a mesma operacao).
- Bypass de federation: `_entities` acessando dado sem auth no subgraph.
- Payload minimo com selection set e formato de variavel exatos, e o caminho de
  resolver que ficou sem enforcement documentado.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
