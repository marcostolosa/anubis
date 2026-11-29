---
name: nosql-injection
description: Injeção de operador e de estrutura em stores NoSQL - bypass de auth no MongoDB, extração cega por regex, SSJS via $where, e superfícies de Redis/Elasticsearch/DynamoDB/CouchDB/Neo4j/GraphQL
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# NoSQL Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a aplicação passa input do usuário para uma query NoSQL e o engine o interpreta de
forma mais ampla do que o desenvolvedor esperava. Diferente de SQLi, o foco aqui é
injeção de operador (`$gt`, `$regex`, `$where` do MongoDB) ou de estrutura (embutir
sub-documentos JSON). MongoDB é o alvo dominante, mas Redis, Elasticsearch, DynamoDB,
Cassandra, CouchDB e Neo4j têm superfícies próprias, e resolvers GraphQL que repassam
variáveis direto para um filtro de backend são o vetor transversal mais comum.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Payloads de DoS (ReDoS, `$in` gigante, loop `$where`)
  só com autorização explícita; extração cega deve ser limitada e reversível.

## Procedimento
Comece determinando o formato do input e se os operadores sobrevivem até o banco.
Endpoints que aceitam `application/json` recebem objetos de operador diretamente; os que
aceitam `application/x-www-form-urlencoded` convertem a notação de colchete
`username[$ne]=x` em `{username: {$ne: 'x'}}` em muitos frameworks (Express `body-parser`,
PHP). Faça fingerprint enviando JSON malformado e notação de colchete, procurando erros
(`MongoError`, `CastError`, `ValidationError`) e nomes de collection/campo em stack
traces. A sonda decisiva é o operador: se `{"username": {"$gt": ""}, "password": {"$gt":
""}}` muda a resposta ou passa a autenticação, a injeção está confirmada.

### MongoDB

O bypass de auth clássico contra `findOne({username, password})` casa o primeiro
documento em que ambos os campos são não-nulos (tipicamente o admin):

```json
{"username": {"$ne": null}, "password": {"$ne": null}}
```

Em form data: `username[$ne]=invalid&password[$ne]=invalid`. Variações úteis incluem
`{"username": "admin", "password": {"$gt": ""}}`, `$regex: ".*"` e
`$in: ["admin","administrator","root"]`. Quando o resultado não é refletido mas é
observável (booleano, redirect, timing), extraia campo caractere a caractere com `$regex`
(`{"password": {"$regex": "^a"}}`, `^b`, ...), fazendo busca binária no espaço de
caracteres: cerca de 7 requests por caractere contra 94 na busca linear. Funciona em
qualquer campo string (token, código de reset, API key).

JavaScript server-side é o caminho de maior impacto quando habilitado. `$where` está
desabilitado por default no MongoDB 7.0+, mas as versões 4.4-6.x o depreciaram deixando
`javascriptEnabled` com default `true`, então instâncias pré-7.0 seguem exploráveis a
menos que endurecidas:

```json
{"$where": "function(){return this.role == 'admin'}"}
{"$where": "function(){return this.username == 'admin' && sleep(2000)}"}
```

No segundo caso `sleep()` retorna undefined (falsy), então nenhum documento volta;
observe a latência como oráculo de timing. `$function` e `$accumulator` (4.4+) rodam JS em
agregações, mas precisam viver dentro de um contexto de expressão (`$expr`, `$project`,
`$addFields`), úteis quando `$where` é filtrado na camada de query mas os pipelines
continuam influenciáveis. Os stages `$match`/`$lookup`/`$project` aceitam os mesmos
operadores de `find()`; `$lookup.from` controlado pelo usuário é o de maior impacto, pois
pivota a query para outra collection e exfiltra dado cross-tenant. Confirme o estado de
SSJS com `db.adminCommand({getParameter: 1, javascriptEnabled: 1})` antes de investir em
`$where`/`$function`.

### Outros stores

**Redis.** Comandos montados por concatenação (`f"SET {k} {v}"`) permitem injeção de
protocolo RESP com `\r\n`: `key\r\nSET backdoor attacker\r\nSET dummy`.

**Elasticsearch.** `query_string`/`simple_query_string` aceitam sintaxe Lucene: `q=*`
(todos os documentos), `q=role:admin` (filtro por campo), `q=_exists_:password_hash`
(sonda de existência). Se o `source` de um script Painless em `_update` é controlado,
injete Painless arbitrário.

**DynamoDB / Cassandra.** PartiQL permite expandir a query (`WHERE username = 'x' OR
'1'='1'`). CQL tem forma de SQL e segue o padrão SQLi quando concatenado em vez de bound
via `session.prepare()`, mas sem `SLEEP`/OOB nativo: a detecção é só booleana/por erro
(`' OR '1'='1' ALLOW FILTERING --`).

**CouchDB.** Selectors Mango em `_find` aceitam operadores no formato MongoDB
(`{"selector": {"role": {"$regex": "^admin"}}}`). Se o input flui para `views.<name>.map`
de um design doc, o JS roda server-side a cada query de view. Sonde também
`_all_docs?include_docs=true` e configurações de admin party antes do trabalho de payload.

**Neo4j.** Input concatenado em Cypher em vez de passado como `$param`
(`MATCH (u:User {name: '{name}'})`) permite injeção
(`name = x'}) RETURN u UNION MATCH (u:User) RETURN u //`). Com procedures APOC habilitadas
(`dbms.security.procedures.unrestricted`), `apoc.load.json` dá SSRF/fetch externo,
`apoc.cypher.run` dá execução dinâmica e `dbms.security.listUsers()` enumera usuário em
Community Edition mal configurada.

**GraphQL.** Resolvers que repassam variáveis a um filtro NoSQL são o vetor encadeado.
Com `$input` chegando a `db.users.findOne(input)`, envie
`{"input": {"username": "admin", "password": {"$ne": ""}}}` e use introspection
(`__schema`, `__type`) para enumerar quais input types aceitam objetos arbitrários.

### Bypasses

Coerção de tipo (`{"$gt": [""]}`, mistura string/objeto na mesma request para disparar
ramos do parser); encoding (URL-encode dos colchetes `username%5B%24ne%5D=x`, encode duplo
para WAF na frente de backend que parseia JSON); operadores alternativos quando `$ne` é
filtrado (`$nin`, `$exists:false`, `$type`, `$not` embrulhando outro, `$expr` com `$ne`);
e manipulação de estrutura (chave com ponto `{"a.b":"c"}` vs objeto aninhado, embrulho de
operador em array vs objeto, prototype pollution com `__proto__`/`constructor.prototype`
em bodies JSON consumidos por query builders, e `$options:"i"` ampliando matches que
filtros case-sensitive deixam passar). DocumentDB aceita payloads MongoDB sem alteração.

### Fluxo e validação

Ordem prática: identifique endpoints de login/search/filter/lookup; determine o formato
do input; envie sondas de erro; tente injeção de operador contra o login; confirme o
oráculo booleano; extraia dado às cegas por `$regex`; teste `$where`/timing em versões
antigas; sonde endpoints de agregação; cubra os stores não-MongoDB; e teste resolvers
GraphQL com introspection.

Para validar, demonstre o bypass de auth (login passa para a primeira conta/arbitrária),
extraia um secret verificável (hash de senha, reset token, API key) por `$regex`, mostre
pelo menos dois operadores distintos funcionando para descartar coincidência, entregue
antes/depois (request normal 401, injetada 200) e, para `$where`, o diferencial de timing
com/sem `sleep()`. Descarte como falso positivo o query builder que converte input para
string antes (Mongoose em modo `strict`), a sanitização que remove chaves de operador, o
endpoint que casta `password` para string (operador vira `[object Object]`) e a diferença
de resposta causada por erro de validação em vez de execução real do operador.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy, com request normal (401) e injetada (200),
- o secret extraído por `$regex` ou o diferencial de timing de `$where`, mais pelo menos
  dois operadores distintos funcionando,
- PoC mínimo com os passos de reprodução.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidência vinculada. Só conte como achado o operador que de fato executa no engine, não a
anomalia de validação.
