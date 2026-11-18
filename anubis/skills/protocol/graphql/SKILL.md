---
name: graphql
description: Teste de segurança em GraphQL cobrindo introspection, injeção em resolver, ataques de batching e bypass de autorização
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/protocols/graphql.md
---

# GraphQL

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança em GraphQL cobrindo introspection, injeção em resolver, ataques de batching e bypass de autorização

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança para APIs GraphQL. O foco é autorização no nível de resolver, controle de acesso a campos/edges, abuso de batching e fronteiras de confiança em federation.

### Superfície de ataque

**Operações**
- Queries, mutations, subscriptions
- Persisted queries / Automatic Persisted Queries (APQ)

**Transportes**
- HTTP POST/GET com `application/json` ou `application/graphql`
- WebSocket: protocolos graphql-ws, graphql-transport-ws
- Multipart para upload de arquivos

**Recursos do schema**
- Introspection (`__schema`, `__type`)
- Diretivas: `@defer`, `@stream`, diretivas de auth customizadas (@auth, @private)
- Scalars customizados: Upload, JSON, DateTime
- Relay: IDs globais de node, connections/cursors, interfaces/unions

**Arquitetura**
- Federation (Apollo, GraphQL Mesh): `_service`, `_entities`
- Fronteiras de autorização entre gateway e subgraph

### Reconhecimento

**Descoberta de endpoint**
```
POST /graphql         {"query":"{__typename}"}
POST /api/graphql     {"query":"{__typename}"}
POST /v1/graphql      {"query":"{__typename}"}
POST /gql             {"query":"{__typename}"}
GET  /graphql?query={__typename}
```

Verifique exposição de GraphiQL/Playground com credenciais habilitadas (cross-origin com cookies vaza dados por pontes postMessage).

**Obtenção do schema**

Se a introspection estiver habilitada:
```graphql
{__schema{types{name fields{name args{name}}}}}
```

Se estiver desabilitada, inferira o schema por:
- Sondagens de `__typename` em campos candidatos
- Erros de field suggestion (envie nomes quase certos para colher sugestões)
- Erros "Expected one of" que revelam valores de enum
- Erros de coerção de tipo que expõem a estrutura do campo
- Taxonomia de erros: códigos diferentes para "unknown field" vs "unauthorized field" revelam existência

**Mapeamento do schema**

Mapeie: operações raiz, tipos de objeto, interfaces/unions, diretivas, scalars customizados. Identifique campos sensíveis: email, tokens, roles, billing, API keys, flags de admin, URLs de arquivo. Anote caminhos em cascata onde resolvers filhos podem pular auth sob a suposição do pai.

### Vulnerabilidades centrais

#### Bypass de autorização

**IDOR no nível de campo**

Teste com aliases comparando objetos próprios e de terceiros numa única requisição:
```graphql
query {
  own: order(id:"OWNED_ID") { id total owner { email } }
  foreign: order(id:"FOREIGN_ID") { id total owner { email } }
}
```

**Lacunas em resolvers de edge/filho**

O resolver pai checa auth, o resolver filho assume que já foi validado:
```graphql
query {
  user(id:"FOREIGN") {
    id
    privateData { secrets }  # Child may skip auth check
  }
}
```

**Resolução de node no Relay**

Decodifique IDs globais base64, troque pares tipo/id:
```graphql
query {
  node(id:"VXNlcjoxMjM=") { ... on User { email } }
}
```
Garanta que a autorização por tipo seja aplicada dentro dos resolvers. Verifique se os filtros de connection (owner/tenant) valem antes da paginação; adulterar cursor não pode cruzar fronteira de propriedade.

**Bypass via mutation**
- Sondar mutations de update parcial que furam a validação (semântica de JSON Merge Patch)
- Testar mutations que aceitam campos extras repassados para a lógica downstream

#### Batching e abuso de alias

**Enumeração por aliases**
```graphql
query {
  u1:user(id:"1"){email}
  u2:user(id:"2"){email}
  u3:user(id:"3"){email}
}
```
Fura rate limit por requisição; expõe inconsistência de auth por campo vs por requisição.

**Batching em array**

Se suportado (não padrão), envie múltiplas operações para obter falhas parciais e furar limites.

#### Manipulação de input

**Confusão de tipo**
```
{id: 123}      vs {id: "123"}
{id: [123]}    vs {id: null}
{id: 0}        vs {id: -1}
```

**Chaves duplicadas**
```json
{"id": 1, "id": 2}
```
A precedência do parser varia; pode furar a validação. Teste também valores default de argumento.

**Campos extras**

Envie chaves inesperadas em objetos de input; o backend pode repassá-las aos resolvers ou à lógica downstream.

#### Manipulação de cursor

Decodifique os cursors (normalmente base64) para:
- Manipular offsets/IDs
- Pular filtros
- Cruzar fronteiras de propriedade

#### Abuso de diretivas

**@defer/@stream**
```graphql
query {
  me { id }
  ... @defer { adminPanel { secrets } }
}
```
Pode devolver dados protegidos na entrega incremental. Confirme que o servidor suporta entrega incremental.

**Diretivas customizadas**

@auth, @private e similares costumam anotar intenção sem aplicar controle — verifique a checagem real em cada caminho de resolver.

#### Ataques de complexidade

**Fragment bombs**
```graphql
fragment x on User { friends { ...x } }
query { me { ...x } }
```
Teste limites de profundidade/complexidade, analisadores de custo de query e timeouts.

**Selection sets largos**

Abuse de selection sets e fragments para forçar overfetch de subcampos sensíveis.

#### Exploração de federation

**Exposição de SDL**
```graphql
query { _service { sdl } }
```

**Materialização de entidade**
```graphql
query {
  _entities(representations:[
    {__typename:"User", id:"TARGET_ID"}
  ]) { ... on User { email roles } }
}
```
O gateway pode aplicar auth; os resolvers do subgraph podem não aplicar. Procure IDOR entre subgraphs por checagem de propriedade inconsistente.

#### Segurança de subscription

- Autorização só no handshake, não por mensagem
- Inscrição em canais de outros usuários via argumentos de filtro
- Vazamento de eventos entre tenants
- Abuso de argumentos de filtro em resolvers de subscription para referenciar IDs de terceiros

#### Abuso de persisted query

- Hashes de APQ vazados de bundles do cliente
- Replay de operações privilegiadas com variáveis do atacante
- Bruteforce de hash para operações comuns
- Validar se o mapeamento hash→operação aplica allowlist de principal e de operação

#### CORS e CSRF

- Auth por cookie com queries GET viabiliza CSRF em mutations via parâmetros de query
- GraphiQL/Playground cross-origin com credenciais vaza dados
- Falta de SameSite e de validação de origin

#### Upload de arquivos

Spec multipart do GraphQL:
- Múltiplos scalars Upload
- Truques de filename/path traversal
- Content-types inesperados, chunks acima do tamanho
- Propriedade/escopo no server-side para as URLs devolvidas

### Evasão de WAF

**Remodelagem da query**
- Comentários e block strings (`"""..."""`)
- Escapes Unicode
- Indireção por alias/fragment
- Variáveis JSON vs args inline
- GET vs POST vs `application/graphql`

**Fragment splitting**

Divida campos entre fragments e spreads inline para furar assinaturas ingênuas:
```graphql
fragment a on User { email }
fragment b on User { password }
query { me { ...a ...b } }
```

### Técnicas de bypass

**Troca de transporte**
```
Content-Type: application/json
Content-Type: application/graphql
Content-Type: multipart/form-data
GET with query params
```

**Timing e rate limit**
- Multiplexação HTTP/2 e reuso de conexão para alargar janelas de timing
- Batching para furar rate limit

**Truques de nomenclatura**
- Variações de caixa/underscore
- Homoglifos Unicode (depende do servidor)
- Aliases mascarando nomes de campo sensíveis

**Confusão de cache**
- Cache de CDN sem Vary em Authorization
- Manipulação de variáveis que afeta a chave de cache
- Redirects e comportamentos 304/206 vazando respostas parciais

### Metodologia de teste

1. **Fingerprint** - Identifique endpoints, transportes, stack (Apollo, Hasura, etc.) e exposição de GraphiQL
2. **Mapeamento de schema** - Introspection ou inferência para montar o grafo de tipos completo
3. **Matriz de principal** - Colete tokens para papéis unauth, user, premium e admin com pelo menos um ID de objeto válido por sujeito
4. **Varredura de campos** - Teste cada resolver com IDs próprios vs de terceiros via aliases na mesma requisição
5. **Paridade de transporte** - Confirme a mesma auth em HTTP, WebSocket e persisted queries
6. **Sondagem de federation** - Teste `_service` e `_entities` em busca de lacunas de auth no subgraph
7. **Casos de borda** - Cursors, @defer/@stream, subscriptions, upload de arquivos

### Requisitos de validação

- Requisições pareadas (owner vs non-owner) mostrando acesso não autorizado
- Bypass no nível de resolver: checagem no pai presente, campo filho expõe dados
- Prova de paridade de transporte: HTTP e WebSocket para a mesma operação
- Bypass de federation: `_entities` acessando dados sem auth no subgraph
- Payloads mínimos com selection sets e formatos de variável exatos
- Documente os caminhos exatos de resolver que ficaram sem enforcement

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
