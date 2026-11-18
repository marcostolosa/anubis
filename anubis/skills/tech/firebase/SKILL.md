---
name: firebase
description: Teste de segurança Firebase cobrindo Firestore, regras de Storage, Realtime Database, Auth, Functions e problemas de confiança no lado cliente
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/technologies/firebase.md
---

# Firebase

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança Firebase cobrindo Firestore, regras de Storage, Realtime Database, Auth, Functions e problemas de confiança no lado cliente

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança para aplicações Firebase. Foco em regras de Firestore/Realtime Database, exposição de Cloud Storage, Functions callable/onRequest que confiam no input do cliente e validação incorreta de ID token.

### Superfície de ataque

**Bancos de dados**
- Firestore (documentos/coleções, regras, REST/SDK)
- Realtime Database (árvore JSON, regras)
- Cloud Storage (regras, URLs assinadas)

**Autenticação**
- ID tokens do Auth, custom claims, providers anônimos/sign-in
- Atestação do App Check (e seus limites)

**Lado servidor**
- Cloud Functions (onCall/onRequest, triggers)
- Admin SDK (ignora as regras)

**Infraestrutura**
- Rewrites do Hosting, CDN/cache, CORS

### Arquitetura

**Endpoints**
- Firestore REST: `https://firestore.googleapis.com/v1/projects/<project>/databases/(default)/documents/<path>`
- Realtime DB: `https://<project>.firebaseio.com/.json`
- GCS JSON API: `https://storage.googleapis.com/storage/v1/b/<bucket>`
- API de regras do Firebase Storage: `https://firebasestorage.googleapis.com/v0/b/<bucket>/o`

O Cloud Storage tem duas portas de entrada com motores de autorização diferentes:

| Porta de entrada | Motor de autorização |
| --- | --- |
| `storage.googleapis.com/<bucket>/<object>` e `/storage/v1/b/<bucket>` | IAM do GCS e ACLs por objeto |
| `firebasestorage.googleapis.com/v0/b/<bucket>/o` | Firebase Storage Security Rules |

Um `403` vindo de uma URL do GCS não prova que as regras do Firebase Storage negam acesso. Sempre teste as duas portas.

**Auth**
- ID tokens assinados pelo Google (iss: `accounts.google.com` ou `securetoken.google.com/<project>`)
- Audience: `<project>` ou `<app-id>`, identidade em `sub`/`uid`
- Motores de regras: separados para Firestore, Realtime DB e Storage
- Functions ignoram as regras quando usam o Admin SDK

### Alvos de alto valor

- Coleções do Firestore com dados sensíveis (users, orders, payments)
- Raiz e nós de alto nível do Realtime Database
- Buckets do Cloud Storage com arquivos privados
- Cloud Functions (especialmente triggers que concedem roles ou emitem URLs assinadas)
- Rotas de admin/staff e endpoints que concedem privilégio
- Funções de export/relatório que geram saídas assinadas

### Reconhecimento

**Extrair a config do projeto**

Do bundle do cliente:
```javascript
// apiKey, authDomain, projectId, appId, storageBucket, messagingSenderId
firebase.apps[0].options
```

**Obter principals**
- Não autenticado
- Anônimo (se habilitado)
- Usuário básico A, usuário B
- Staff/admin (se disponível)

Capture o ID token de cada um.

### Vulnerabilidades-chave

#### Regras do Firestore

Regras não são filtros — uma query precisa incluir as restrições que tornam a regra verdadeira para todos os documentos retornados.

**Falhas comuns**
- `allow read: if request.auth != null` — qualquer usuário autenticado lê todos os dados
- `allow write: if request.auth != null` — acesso de escrita em massa
- Falta de validação por campo (permite adicionar campos `isAdmin`/`role`/`tenantId`)
- Uso de `ownerId`/`orgId` fornecidos pelo cliente em vez de `resource.data.ownerId == request.auth.uid`
- Regras de list amplas demais em coleções raiz (existe checagem por doc, mas o list ainda vaza)

**Padrões seguros**
```javascript
// Restrict write fields
request.resource.data.keys().hasOnly(['field1', 'field2', 'field3'])

// Enforce ownership
resource.data.ownerId == request.auth.uid &&
request.resource.data.ownerId == request.auth.uid

// Org membership check
exists(/databases/(default)/documents/orgs/$(org)/members/$(request.auth.uid))
```

**Testes**
- Compare resultados dos usuários A/B nas mesmas queries; faça diff de contagem e de IDs
- Leituras entre tenants: `where orgId == otherOrg`; tente queries sem filtro de org
- Caminho de escrita: set/patch com `ownerId`/`orgId` estrangeiros; tente inverter flags de privilégio

#### Queries do Firestore

- Use REST para evitar as restrições do SDK no lado cliente
- Sonda os requisitos de índice composto (queries guiadas pela UI podem esconder cobertura de regra ausente)
- Explore queries de `collectionGroup` que podem ignorar regras por coleção
- Use `startAt`/`endAt`/`in`/`array-contains` para sondar as bordas das regras e cursores de paginação

#### Realtime Database

- Regras mal configuradas frequentemente expõem árvores JSON inteiras
- Sonda `https://<project>.firebaseio.com/.json` com e sem auth
- Confirme que as regras usam `auth.uid` e checagens granulares de caminho
- Evite `.read/.write: true` ou `auth != null` em nós de alto nível
- Tente escrever em nós que carregam privilégio (roles, membership de org)

#### Cloud Storage

**Problemas comuns**
- Leitura pública em buckets/caminhos sensíveis
- URLs assinadas com TTL longo, sem controle de content-disposition, reutilizáveis entre tenants
- Operações de list expostas: `/o?prefix=` enumera chaves de objeto
- Regras do Firebase Storage permitindo leitura e escrita sem autenticação ou amplas demais

**Checagens das regras do Firebase Storage**

Sonda a porta das regras separadamente do IAM e das ACLs do GCS:

1. List sem autenticação: `GET https://firebasestorage.googleapis.com/v0/b/<bucket>/o?prefix=<known-prefix>`
2. Leitura sem autenticação de um caminho de objeto conhecido
3. Escrita/upload sem autenticação em um objeto de teste com nome único
4. Repita list, read e write como principal de auth anônima quando o sign-in anônimo estiver habilitado
5. Repita a mesma matriz como usuário autenticado de baixo privilégio

Acesso de escrita é tão importante quanto acesso de leitura e é rotineiramente esquecido. Registre status, corpo da resposta e existência do objeto após cada tentativa; limpe apenas os objetos de teste que o principal de teste criou.

Revise o código das regras quando estiver disponível e sinalize:

- `allow read, write: if request.time < timestamp.date(...)` — o gate temporal comum do modo de teste do console
- catch-alls `{allPaths=**}`
- `request.auth != null` como único gate de autorização
- checagens de presença de claim como `request.auth.token.roles.size() > 0` sem validação de role ou tenant

Regras de Storage usam semântica de OR entre matches: um match permissivo posterior pode reabrir um caminho que um match anterior negou. Revise todo caminho que casa, não apenas o deny de aparência mais específica.

**Descoberta de bucket**

- Extraia `storageBucket` de `firebase.apps[0].options` e os valores `NEXT_PUBLIC_FIREBASE_*` nos bundles JavaScript e no código.
- Verifique as convenções de bucket `<project>.appspot.com` e `<project>.firebasestorage.app`.

**Checagens de ACL e IAM são separadas**

- Varra as ACLs de objeto em busca de `allUsers` e `allAuthenticatedUsers`, incluindo objetos tornados públicos por `makePublic()` do Admin SDK ou por writers usando `public: true`. ACLs públicas por objeto persistem depois que as regras do Firebase são endurecidas e podem permanecer em prefixos antigos.
- Verifique o IAM do bucket em busca de `allUsers` e `allAuthenticatedUsers`.
- Verifique se o Uniform Bucket-Level Access está desabilitado; ACLs legadas por objeto importam quando ele está desligado.
- Considere o cache de CDN de objetos antes públicos; force cache-bust ao verificar uma revogação.

**Testes**
- GET em caminhos de objeto do GCS via HTTPS sem auth; verifique `Content-Type` e `Content-Disposition: attachment`
- Gere e reutilize URLs assinadas entre contas e caminhos; tente variantes de maiúsculas/codificação de URL
- Faça upload de HTML/SVG e verifique `X-Content-Type-Options: nosniff`; confira execução de script

#### Cloud Functions

`onCall` fornece `context.auth` automaticamente; `onRequest` precisa verificar ID tokens explicitamente. O Admin SDK ignora as regras — toda checagem de ownership/tenant tem que estar no código.

**Falhas comuns**
- Confiar no `uid`/`orgId` do corpo da requisição em vez de `context.auth`
- Falta de verificação de `aud`/`iss` ao fazer parse manual de tokens
- CORS amplo demais permitindo requisições cross-origin com credenciais
- Triggers (onCreate/onWrite) concedendo roles com base em conteúdo de documento controlado pelo cliente

**Testes**
- Chame endpoints onCall e onRequest com tokens variados; espere decisões idênticas
- Crie docs forjados para disparar funções que concedem privilégio
- Tente SSRF via Functions para endpoints de projeto/metadata

#### Problemas de Auth e token

**Requisitos de verificação**
- Issuer, audience (projeto), assinatura (JWKS do Google), expiração
- Opcionalmente, vínculo com App Check quando usado

**Armadilhas**
- Aceitar qualquer JWT com assinatura válida mas audience/projeto errado
- Confiar em `uid`/IDs de conta do corpo da requisição em vez de `context.auth.uid`
- Misturar session cookies e ID tokens sem verificar os dois caminhos de forma equivalente
- Custom claims copiadas para docs e depois confiadas pelo código da aplicação

**Testes**
- Replay de tokens entre ambientes/projetos; espere rejeição estrita de `aud`/`iss`
- Chame Functions com e sem Authorization; verifique checagens idênticas

#### App Check

App Check não substitui autorização.

**Bypasses**
- Chamadas REST direto nos endpoints googleapis com ID token funcionam independentemente do App Check
- Engenharia reversa mobile: hook no cliente e reutilização dos fluxos de ID token sem atestação

**Testes**
- Compare comportamento SDK vs REST com e sem headers de App Check
- Confirme que não há autorização elevada só por App Check

#### Isolamento de tenant

As aplicações costumam implementar modelos multi-tenant (`orgs/<orgId>/...`). Vincule o tenant a partir do contexto do servidor (doc de membership ou custom claim), não do payload do cliente.

**Testes**
- Varie header/subdomínio/query de org mantendo o token fixo; verifique se o servidor nega acesso entre tenants
- Functions de export/relatório: garanta que as queries rodam no escopo do chamador

### Técnicas de bypass

- Troca de content-type: JSON vs form vs multipart para atingir caminhos alternativos de código no onRequest
- Poluição de parâmetro/campo: chaves JSON duplicadas (last-one-wins em muitos parsers); enfie campos de privilégio
- Cache/CDN: rewrites do Hosting que indexam respostas sem Authorization nem headers de tenant
- Janelas de corrida: escreva e leia antes que os enforcements em background terminem

### Enumeração cega

- Firestore: use formato de erro, contagem de documentos, ETag/tamanho para inferir existência
- Storage: diferenças de tamanho/tempo nas tentativas de URL assinada vazam validade
- Functions: comparações de tempo constante vs mensagens variáveis revelam ramos de autorização

### Metodologia de teste

1. **Extrair config** - Obtenha a config do projeto e do bucket de storage nos bundles do cliente e no código
2. **Obter principals** - Colete tokens para não autenticado, anônimo, usuário A/B e admin quando autorizado
3. **Montar matriz** - Recurso × Ação × Principal em Firestore/Realtime/Storage/Functions
4. **Exercitar as duas portas do Storage** - Teste os endpoints de regras do Firebase Storage separadamente das URLs de IAM/ACL do GCS
5. **SDK vs REST** - Execute cada ação pelos dois caminhos para detectar lacunas de paridade
6. **Semear IDs** - Comece pelos caminhos de list/query para coletar caminhos de documento e objeto
7. **Cross-principal** - Troque caminhos de documento, tenants e IDs de usuário entre principals

### Revisão whitebox das regras

- Inspecione `firebase.json`, `.firebaserc`, scripts de deploy, configuração de CI e código de infraestrutura em busca das declarações `storage.rules` / `firestore.rules`.
- Se `firebase.json` não tem bloco `storage` nem `firestore`, ou o arquivo de regras referenciado não está na árvore, trate as regras em produção como não gerenciadas e force a matriz de sonda ao vivo. A ausência de IaC de regras já é um finding; nunca conclua que não há nada a revisar.
- Correlacione os arquivos de regras configurados com os identificadores de projeto e bucket implantados. Um arquivo de regras de outro projeto não estabelece proteção em produção.

### Ferramentas

- SDK + REST: httpie/curl + jq para REST; emulador do Firebase e Rules Playground para iteração rápida
- Análise de regras: scripts que sondam padrões comuns (`auth != null`, falta de validação de campo)
- Functions: fuzz no onRequest com content-types variados e Authorization ausente/forjado
- Storage: enumere prefixos; teste geração e reuso de URL assinada

### Requisitos de validação

- Queries do Firestore de owner vs não-owner mostrando acesso não autorizado ou vazamento de metadata
- Leitura/list/escrita no Firebase Storage sem autenticação, anônima ou de baixo privilégio além do escopo previsto, com requisições mínimas reproduzíveis e os deltas observados
- Acesso por ACL de objeto ou IAM de bucket do GCS além do escopo previsto, incluindo persistência de objeto público após mudança nas regras
- Function aceitando identidade forjada/estrangeira (`aud`/`iss` errados) ou confiando no `uid`/`orgId` do cliente
- Requisições mínimas reproduzíveis com as roles/tokens usados e os deltas observados

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
