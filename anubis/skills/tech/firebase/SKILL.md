---
name: firebase
description: Segurança de apps Firebase - regras de Firestore/Realtime Database/Storage, Auth, Cloud Functions e problemas de confiança no lado cliente
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Firebase

> Só opere dentro do escopo e das regras de engajamento carregados em
> ``anubis.guard``. Qualquer alvo que não esteja explicitamente in-scope
> está fora: nesse caso, pare antes de tocar em qualquer coisa.

## Quando usar
Puxe esta skill quando o alvo é construído sobre Firebase. O peso está nas regras de Firestore e Realtime Database, na exposição de Cloud Storage, nas Functions callable/onRequest que confiam no input do cliente e na validação incorreta de ID token. Como boa parte da lógica roda no browser, o enforcement de verdade tem que estar nas regras e no código server-side - e é exatamente aí que você ataca.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Parta do princípio de que o cliente é hostil e que a lógica embutida no bundle não protege nada. O que protege são as regras (Firestore, Realtime DB, Storage) e o código das Functions. Teste bancos, Storage, Auth/App Check e Functions como um conjunto, não isoladamente - e lembre que o Admin SDK ignora as regras por completo, logo toda checagem de ownership/tenant tem que estar codificada na função.

### Superfície de ataque

- **Bancos**: Firestore (documentos/coleções, regras, REST/SDK), Realtime Database (árvore JSON, regras), Cloud Storage (regras, URLs assinadas).
- **Auth**: ID tokens, custom claims, providers anônimo/sign-in; atestação de App Check (e seus limites).
- **Servidor**: Cloud Functions (onCall/onRequest, triggers) e Admin SDK (ignora as regras).
- **Infra**: rewrites de Hosting, CDN/cache, CORS.

### Arquitetura

**Endpoints**
- Firestore REST: `https://firestore.googleapis.com/v1/projects/<project>/databases/(default)/documents/<path>`
- Realtime DB: `https://<project>.firebaseio.com/.json`
- GCS JSON API: `https://storage.googleapis.com/storage/v1/b/<bucket>`
- Regras do Firebase Storage: `https://firebasestorage.googleapis.com/v0/b/<bucket>/o`

O Cloud Storage tem **duas portas com motores de autorização diferentes**:

| Porta de entrada | Motor de autorização |
| --- | --- |
| `storage.googleapis.com/<bucket>/<object>` e `/storage/v1/b/<bucket>` | IAM do GCS e ACLs por objeto |
| `firebasestorage.googleapis.com/v0/b/<bucket>/o` | Firebase Storage Security Rules |

Um `403` numa URL do GCS não prova que as regras do Firebase Storage negam acesso - são motores separados. Teste sempre as duas portas, sempre.

**Auth** - ID tokens assinados pelo Google (iss `accounts.google.com` ou `securetoken.google.com/<project>`), audience `<project>`/`<app-id>`, identidade em `sub`/`uid`. Os motores de regras são independentes para Firestore, Realtime DB e Storage, e Functions sob Admin SDK não passam por regra nenhuma. Guarde isso: cada motor é uma avaliação separada e cada um erra por conta própria.

### Alvos de alto valor

Coleções do Firestore com dado sensível (users, orders, payments); raiz e nós de topo do Realtime DB; buckets de Storage com arquivo privado; Functions que concedem roles ou emitem URL assinada; rotas de admin/staff e endpoints que concedem privilégio; funções de export/relatório que geram saída assinada.

### Reconhecimento

Config do projeto no bundle do cliente:
```javascript
// apiKey, authDomain, projectId, appId, storageBucket, messagingSenderId
firebase.apps[0].options
```
Reúna os principals do engajamento (não autenticado; anônimo, se habilitado; usuário A e usuário B; staff/admin, se houver) e capture o ID token de cada um. Sem essa matriz de identidades você não consegue provar acesso cruzado depois.

### Vulnerabilidades-chave

#### Regras do Firestore

A regra de ouro: regra não é filtro. A query precisa carregar, ela mesma, as restrições que tornam a regra verdadeira para todo documento retornado - se a regra depende de um campo que a query não filtra, o acesso é negado inteiro, não parcialmente. Falhas comuns:

- `allow read: if request.auth != null` - qualquer usuário autenticado lê tudo.
- `allow write: if request.auth != null` - escrita em massa liberada.
- Sem validação por campo (dá para enfiar `isAdmin`/`role`/`tenantId` no payload).
- `ownerId`/`orgId` vindo do cliente em vez de `resource.data.ownerId == request.auth.uid`.
- Regra de list ampla demais em coleção raiz (a checagem por doc até existe, mas o list ainda vaza).

Padrões seguros (é isso que você quer ver no código; a ausência deles é o finding):
```javascript
// Restrict write fields
request.resource.data.keys().hasOnly(['field1', 'field2', 'field3'])

// Enforce ownership
resource.data.ownerId == request.auth.uid &&
request.resource.data.ownerId == request.auth.uid

// Org membership check
exists(/databases/(default)/documents/orgs/$(org)/members/$(request.auth.uid))
```

Testes: rode as mesmas queries como usuário A e usuário B e faça diff de contagem e de IDs; tente leitura cross-tenant com `where orgId == otherOrg` e também sem filtro de org; no caminho de escrita, faça set/patch de `ownerId`/`orgId` estrangeiro e tente inverter flags de privilégio.

#### Queries do Firestore

Use REST para contornar as restrições que o SDK impõe no cliente; sonde requisitos de índice composto (a UI pode esconder a falta de cobertura de regra); explore queries de `collectionGroup`, que frequentemente furam regras escritas por coleção; e use `startAt`/`endAt`/`in`/`array-contains` para tatear as bordas das regras e os cursores de paginação.

#### Realtime Database

Regra mal configurada no Realtime DB costuma expor árvores JSON inteiras de uma vez. Sonde `https://<project>.firebaseio.com/.json` com e sem auth; confirme se as regras usam `auth.uid` e checagens granulares de caminho; desconfie de `.read`/`.write: true` ou `auth != null` em nó de topo (herança derrama para toda a subárvore); e tente escrever nos nós que carregam privilégio (roles, membership de org).

#### Cloud Storage

Problemas recorrentes: leitura pública em bucket/caminho sensível; URL assinada com TTL longo, sem controle de content-disposition e reutilizável entre tenants; list exposta (`/o?prefix=` enumera as chaves); e regra do Firebase Storage com leitura/escrita sem auth ou ampla demais.

Sonde a porta das regras do Firebase Storage **à parte** do IAM e das ACLs do GCS:

1. List sem auth: `GET https://firebasestorage.googleapis.com/v0/b/<bucket>/o?prefix=<known-prefix>`
2. Leitura sem auth de um caminho de objeto conhecido.
3. Escrita/upload sem auth num objeto de teste com nome único.
4. Repita list/read/write como principal anônimo quando o sign-in anônimo estiver habilitado.
5. Repita a matriz inteira como usuário autenticado de baixo privilégio.

Escrita importa tanto quanto leitura e vive sendo esquecida nos testes. Registre status, corpo e existência do objeto depois de cada tentativa; e limpe só os objetos de teste que o próprio principal criou, nunca dado real.

Ao revisar o código das regras, sinalize:
- `allow read, write: if request.time < timestamp.date(...)` - o gate temporal do modo de teste do console, que caduca e abre tudo.
- catch-alls `{allPaths=**}`.
- `request.auth != null` como único gate.
- checagens de presença de claim (`request.auth.token.roles.size() > 0`) sem validar qual role ou qual tenant.

Regras de Storage usam semântica de OR entre os matches: um match permissivo posterior reabre um caminho que um anterior negou. Revise todo caminho que casa, não só o deny que parece mais específico.

**Descoberta de bucket** - extraia `storageBucket` de `firebase.apps[0].options` e os `NEXT_PUBLIC_FIREBASE_*` dos bundles, e teste as convenções `<project>.appspot.com` e `<project>.firebasestorage.app`.

**ACL e IAM são checagens separadas** - varra as ACLs de objeto por `allUsers`/`allAuthenticatedUsers` (inclusive objetos tornados públicos por `makePublic()` ou `public: true`, que sobrevivem ao endurecimento das regras do Firebase em prefixos antigos); cheque o IAM do bucket pelos mesmos principals; veja se o Uniform Bucket-Level Access está desligado (se estiver, ACL legada de objeto volta a importar); e considere cache de CDN de objeto antes público, forçando cache-bust ao verificar revogação.

Testes: GET sem auth em objeto do GCS via HTTPS, conferindo `Content-Type` e `Content-Disposition: attachment`; gere e reutilize URL assinada entre contas e caminhos, variando caixa e codificação; faça upload de HTML/SVG e cheque `X-Content-Type-Options: nosniff` e execução de script.

#### Cloud Functions

`onCall` fornece `context.auth` automaticamente; `onRequest` obriga você a verificar o ID token na mão. Sob Admin SDK não existe regra, então ownership/tenant tem que morar no código da função. Falhas comuns: confiar em `uid`/`orgId` vindo do corpo em vez de `context.auth`; não verificar `aud`/`iss` ao parsear o token manualmente no `onRequest`; CORS amplo demais liberando cross-origin com credenciais; e triggers (`onCreate`/`onWrite`) que concedem role a partir de conteúdo de documento controlado pelo cliente.

Testes: chame `onCall` e `onRequest` com tokens variados esperando decisão idêntica; crie doc forjado para disparar função que concede privilégio; tente SSRF via Functions para endpoints de projeto/metadata.

#### Auth e token

Verificação exigida em toda entrada: issuer, audience (projeto), assinatura (JWKS do Google), expiração e, opcionalmente, vínculo com App Check. Armadilhas: aceitar qualquer JWT bem assinado mas de audience/projeto errado; confiar em `uid`/IDs do corpo em vez de `context.auth.uid`; misturar session cookie e ID token sem verificar os dois caminhos com o mesmo rigor; e custom claims copiadas para um doc e depois tratadas como confiáveis pela app (deixam de ser verdade no momento em que a role muda). Testes: replay de token entre ambientes/projetos esperando rejeição estrita de `aud`/`iss`; chamadas às Functions com e sem `Authorization`, conferindo se a decisão é a mesma.

#### App Check

App Check é anti-abuso, não autorização - não substitui controle de acesso. Bypasses: chamada REST direta aos endpoints googleapis com ID token funciona independentemente de App Check; e engenharia reversa do app mobile hooka o cliente e reusa o fluxo de ID token sem atestação. Teste: compare SDK vs REST com e sem headers de App Check e confirme que nenhuma autorização elevada vem só por conta do App Check estar presente.

#### Isolamento de tenant

Apps multi-tenant (`orgs/<orgId>/...`) devem derivar o tenant do contexto do servidor (doc de membership ou custom claim), nunca do payload do cliente. Teste: varie header/subdomínio/query de org com o token fixo e verifique que o servidor nega o cross-tenant; nas funções de export/relatório, garanta que as queries rodam no escopo do chamador e não num escopo passado no request.

### Técnicas de bypass

Troca de content-type (JSON vs form vs multipart) para cair em caminhos de código alternativos no `onRequest`; poluição de parâmetro/campo (chave JSON duplicada, last-one-wins em muitos parsers) para enfiar campo de privilégio; cache/CDN com rewrites de Hosting que indexam respostas sem `Authorization` nem header de tenant; e janelas de corrida escrevendo e lendo antes de os enforcements em background (triggers) terminarem.

### Enumeração cega

Firestore: formato do erro, contagem de documentos e ETag/tamanho permitem inferir existência. Storage: deltas de tamanho/tempo nas tentativas de URL assinada vazam validade. Functions: tempo constante vs mensagem variável revela os ramos de autorização.

### Metodologia de teste

1. **Extrair config** - projeto e bucket, dos bundles e do código.
2. **Obter principals** - tokens para não autenticado, anônimo, usuário A/B e admin quando autorizado.
3. **Montar matriz** - Recurso x Ação x Principal em Firestore/Realtime/Storage/Functions.
4. **Exercitar as duas portas do Storage** - regras do Firebase Storage à parte das URLs de IAM/ACL do GCS.
5. **SDK vs REST** - cada ação pelos dois caminhos, caçando lacuna de paridade.
6. **Semear IDs** - comece pelos list/query para colher caminhos de documento e objeto.
7. **Cross-principal** - troque caminhos de documento, tenants e IDs de usuário entre os principals.

### Revisão whitebox das regras

Inspecione `firebase.json`, `.firebaserc`, scripts de deploy, config de CI e IaC atrás das declarações `storage.rules`/`firestore.rules`. Se `firebase.json` não tem bloco `storage`/`firestore`, ou o arquivo de regras referenciado não está na árvore, trate as regras em produção como não gerenciadas e force a matriz de sonda ao vivo - a ausência de IaC de regras já é finding por si só; nunca conclua que não há o que revisar só porque o arquivo sumiu. Correlacione os arquivos de regras configurados com os identificadores de projeto e bucket realmente implantados: regra de outro projeto não estabelece proteção na produção que você está testando.

### Ferramentas

- SDK + REST: httpie/curl + jq; emulador do Firebase e Rules Playground para iterar rápido sem tocar em produção.
- Regras: scripts que sondam padrões comuns (`auth != null`, falta de validação de campo).
- Functions: fuzz no `onRequest` com content-types variados e `Authorization` ausente/forjado.
- Storage: enumere prefixos; teste geração e reuso de URL assinada.

### Requisitos de validação

- Queries do Firestore de owner vs não-owner mostrando acesso não autorizado ou vazamento de metadata.
- Leitura/list/escrita no Firebase Storage sem auth, anônima ou de baixo privilégio além do escopo previsto, com requisição mínima reproduzível e os deltas observados.
- Acesso por ACL de objeto ou IAM de bucket do GCS além do escopo, incluindo persistência de objeto público depois de mudança de regra.
- Function aceitando identidade forjada/estrangeira (`aud`/`iss` errados) ou confiando em `uid`/`orgId` do cliente.
- Requisições mínimas reproduzíveis com as roles/tokens usados e os deltas observados.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
