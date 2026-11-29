---
name: supabase
description: Segurança de apps Supabase - Row Level Security, PostgREST, Edge Functions e exposição de service key
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Supabase

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo roda sobre Supabase. O foco está em RLS com escopo errado, RPCs inseguras, chave `service_role` vazada, política de Storage frouxa e Edge Functions que confiam em header sem amarrar issuer/audience/tenant.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Boa parte da autorização vive em políticas de banco e no código das Edge Functions. A chave `service_role` ignora RLS e nunca pode chegar ao cliente; todo controle de ownership/tenant precisa estar na política ou no código do servidor.

### Superfície de ataque

- **Acesso a dados**: PostgREST (CRUD de tabela, filtros, embeds, RPC), GraphQL (pg_graphql sobre o schema do Postgres com RLS), Realtime (replicação, canais de broadcast/presence).
- **Storage**: buckets, objetos, URL assinada, política pública/privada.
- **Auth**: GoTrue - JWTs, cookie/sessão, magic link, fluxo OAuth.
- **Servidor**: Edge Functions (Deno) chamando o Supabase com segredo.

### Arquitetura

**Endpoints**
- REST: `https://<ref>.supabase.co/rest/v1/<table>`
- RPC: `https://<ref>.supabase.co/rest/v1/rpc/<fn>`
- Storage: `https://<ref>.supabase.co/storage/v1`
- GraphQL: `https://<ref>.supabase.co/graphql/v1`
- Realtime: `wss://<ref>.supabase.co/realtime/v1`
- Auth: `https://<ref>.supabase.co/auth/v1`
- Functions: `https://<ref>.functions.supabase.co/`

**Headers**
- `apikey: <publishable-or-secret-key>` - identifica o componente da app; as chaves JWT legadas `anon`/`service_role` ainda podem coexistir.
- `Authorization: Bearer <JWT>` - amarra o contexto do usuário.

**Roles** - `anon` e `authenticated` são os padrões; `service_role` ignora RLS e nunca deve chegar ao cliente. `auth.uid()` devolve o UUID do usuário atual a partir do JWT: política nunca deve confiar em ID vindo do cliente em vez do contexto do servidor.

#### API keys e signing keys

- Chave opaca começa com `sb_publishable_` ou `sb_secret_`; decodificar como JWT não classifica. Procure os dois formatos em bundle, config de servidor e resposta. Publishable é para cliente público; secret usa `service_role` e ignora RLS. Um 401 de browser para chave secret vazada não é revogação - a restrição de browser usa `User-Agent` e não impede uso server-side.
- Criar chave nova não desabilita a legada. Após migração, teste se a credencial antiga `anon`/`service_role` ainda é aceita; revogar no dashboard é ação separada. Confira formatos suportados e status de migração/depreciação nas configs do projeto e na doc atual ([API keys](https://supabase.com/docs/guides/getting-started/api-keys)).
- Edge Functions usam JWT de usuário em `Authorization` e API key em `apikey`. Verifique o comportamento de `verify_jwt` da plataforma implantada com a doc atual e requisição controlada, inclusive API key em qualquer header; passar numa checagem de plataforma com chave publishable não estabelece usuário autenticado. Teste se o handler verifica a identidade do usuário antes de usar um cliente privilegiado. Por outro lado, `verify_jwt=false` com verificação explícita de chave secret ou de webhook não é necessariamente público. Rastreie o modo de auth do `@supabase/server` ou a verificação customizada ([function authorization](https://supabase.com/docs/guides/functions/auth-headers)).
- Signing key assimétrica é descobrível em `/auth/v1/.well-known/jwks.json`. Teste validador customizado de API/Edge Function quanto a vínculo de issuer/algoritmo e chave em cache obsoleto após rotação/revogação. Meça o tempo de vida de cache pelos headers de resposta, config do SDK e teste de rotação controlada; confira o comportamento de revogação específico do serviço na doc atual, sem assumir que validador de plataforma e customizado compartilham cache ([signing keys](https://supabase.com/docs/guides/auth/signing-keys)).

### Alvos de alto valor

Tabela com dado sensível (users, orders, payments, PII); função RPC (principalmente `SECURITY DEFINER`); bucket de Storage com arquivo privado; Edge Function com acesso a `service_role`; endpoint de export/relatório que gera saída assinada; rota de admin/staff e endpoint que concede privilégio.

### Reconhecimento

Enumere as superfícies:
```
/rest/v1/<table>
/rest/v1/rpc/<fn>
/storage/v1/object/public/<bucket>/
/storage/v1/object/list/<bucket>?prefix=
/graphql/v1
/auth/v1
```
Reúna principals: não autenticado (só anon key), usuário A, usuário B, admin/staff se houver; e verifique se a `service_role` vazou no bundle do cliente ou em resposta de Edge Function.

### Vulnerabilidades-chave

#### Row Level Security (RLS)

Habilite RLS em toda tabela não pública; ausência ou política "permit-all" leva a exposição em massa. Falhas comuns: política checa `auth.uid()` no SELECT mas esquece UPDATE/DELETE/INSERT; falta de restrição de tenant (`org_id`/`tenant_id`) abrindo cross-tenant; política confiando em coluna do cliente (`user_id` no payload) em vez do JWT; join complexo em que a política é aplicada depois dos filtros, permitindo inferência por contagem.

```bash
# Compare row counts for two users
GET /rest/v1/<table>?select=*&Prefer=count=exact

# Cross-tenant probe
GET /rest/v1/<table>?org_id=eq.<other_org>
GET /rest/v1/<table>?or=(org_id.eq.other,org_id.is.null)

# Write-path
PATCH /rest/v1/<table>?id=eq.<foreign_id>
DELETE /rest/v1/<table>?id=eq.<foreign_id>
POST /rest/v1/<table> with foreign owner_id
```

#### PostgREST & REST

Filtros: `eq`, `neq`, `lt`, `gt`, `ilike`, `or`, `is`, `in`; embeds de relação (`select=*,profile(*)`) exploram overfetch quando resolvers pulam checagem por linha; filtro `LIKE`/`ILIKE` generoso com RLS ausente gera divulgação em massa via wildcard. Headers úteis: `Prefer: return=representation` (ecoa escritas), `Prefer: count=exact` (exposição por contagem), `Accept-Profile`/`Content-Profile` (seleciona schema).

IDOR:
```
/rest/v1/<table>?select=*&id=eq.<other_id>
/rest/v1/<table>?select=*&slug=eq.<other_slug>
/rest/v1/<table>?select=*&email=eq.<other_email>
```
Mass assignment: sem RPC, o PATCH pode atualizar coluna não pretendida - confira as colunas restritas pelas permissões/políticas do banco.

#### Funções RPC

Endpoint RPC mapeia para função SQL. `SECURITY DEFINER` ignora RLS a menos que seja codificado com cuidado; `SECURITY INVOKER` respeita o chamador. Anti-padrões: `SECURITY DEFINER` sem checagem de owner (bypass vertical/horizontal); `set search_path` deixado em public, resolvendo objeto inseguro; confiar em `user_id`/`tenant_id` do cliente em vez de `auth.uid()`.

```bash
# Call as different users with foreign IDs
POST /rest/v1/rpc/<fn> {"user_id": "<foreign_id>"}

# Remove JWT entirely
Authorization: Bearer <anon_token>
```
Verifique se a função faz checagem explícita de owner/tenant dentro do SQL.

#### Storage

Bucket público vs privado, com objetos em `storage.objects` sob política estilo RLS. Más configs:
```bash
# Public bucket with sensitive data
GET /storage/v1/object/public/<bucket>/<path>

# List prefixes without auth
GET /storage/v1/object/list/<bucket>?prefix=

# Signed URL reuse across tenants/paths
```
Abuso de Content-Type: HTML/SVG servido como `text/html` ou `image/svg+xml` - confira `X-Content-Type-Options: nosniff` e `Content-Disposition: attachment`. Confusão de caminho: caixa misturada, codificação de URL e segmento `..` podem ser rejeitados na UI mas aceitos pela API; teste diferença de normalização entre cliente e servidor.

#### Realtime

Endpoint `wss://<ref>.supabase.co/realtime/v1`. Riscos: nome de canal derivado de tabela/schema/filtro vazando atualização de outro usuário quando RLS ou guard de canal é fraco; canal de broadcast/presence permitindo join/publish entre salas sem auth. Testes: assine mudança de `public:realtime` em tabela protegida e confirme que a visibilidade segue a RLS; tente entrar em canal de outro usuário (`room:<user_id>`, `org:<org_id>`).

#### GraphQL

Endpoint `/graphql/v1` com pg_graphql e RLS. Riscos: introspection revela as relações do schema; overfetch via relação aninhada quando resolvers pulam ownership por linha; node ID global vazado e reutilizável por visualizadores diferentes. Testes: compare resposta REST vs GraphQL para o mesmo principal e query; consulte campo profundamente aninhado e verifique se a RLS se mantém em cada aresta.

#### Auth e token

GoTrue emite JWT com claims (`sub=uid`, `role`, `aud=authenticated`). Exige: issuer, audience, expiração, assinatura, contexto de tenant. Armadilhas: token em localStorage (exfiltração via XSS); tratar `apikey` como identidade (ela tem escopo de projeto, não de usuário); expor `service_role` no bundle ou em resposta de Edge Function; gestão ruim de refresh token gerando sessão de vida longa. Testes: replay de token entre serviços checando pinning de audience/issuer; token rebaixado (expirado/outra audience) contra endpoint customizado.

#### Edge Functions

Função Deno muitas vezes inicializa o cliente Supabase com `service_role`. Riscos: confiar em Authorization/apikey sem verificar o JWT contra issuer/audience; CORS wildcard com credenciais e Authorization refletido; SSRF via fetch; segredo exposto por trace de erro ou log. Testes: chame com e sem Authorization e compare; tente ID de recurso estrangeiro no payload e veja se o servidor re-deriva usuário/tenant do JWT; tente alcançar endpoint interno (serviço de metadata) via fetch da função.

#### Isolamento de tenant

Toda query deve fazer join ou filtrar por `tenant_id`/`org_id` derivado do JWT, não do input do cliente. Testes: altere subdomínio/header/caminho seletor de tenant com o tenant do JWT constante; nas funções de export/relatório, confirme que as queries rodam no escopo do chamador.

### Técnicas de bypass

Troca de content-type (`application/json` ↔ `application/x-www-form-urlencoded` ↔ `multipart/form-data`); poluição de parâmetro (chave duplicada em JSON/query - o PostgREST escolhe a última/primeira conforme o parser); sondagem de paridade GraphQL vs REST (proteção costuma divergir, busque o caminho mais fraco); janela de corrida com escrita paralela para furar atualização de ownership pós-insert.

### Enumeração cega

`Prefer: count=exact` e diff de ETag/tamanho inferem linha não autorizada; requisição condicional (`If-None-Match`) detecta existência de objeto; URL assinada de Storage com delta de tempo/tamanho mapeia token válido vs inválido.

### Metodologia de teste

1. **Inventarie superfícies** - REST, Storage, GraphQL, Realtime, Auth e Functions.
2. **Obtenha principals** - tokens para anon, usuário A/B, admin; verifique vazamento de `service_role`.
3. **Monte a matriz** - Recurso × Ação × Principal.
4. **REST vs GraphQL** - teste os dois para achar lacuna de paridade.
5. **Semeie IDs** - comece pelos list/search para coletar IDs.
6. **Cross-principal** - troque IDs, tenants e transportes entre principals.

### Ferramentas

- PostgREST: httpie/curl + jq; enumere tabelas; fuzz de filtros (`or=`, `ilike`, `neq`, `is.null`).
- GraphQL: graphql-inspector, voyager; query profunda para enforcement por campo.
- Realtime: cliente ws customizado; assine canal suspeito; diff de payload por principal.
- Storage: enumere as APIs de listagem de bucket; scripte padrões de URL assinada.
- Auth/JWT: jwt-cli/jose para validar audience/issuer; replay contra Edge Functions.
- Diff de política: mantenha conjuntos de requisição por role e compare entre releases.

### Requisitos de validação

- Requisição de owner vs não-owner em REST/GraphQL mostrando acesso não autorizado (conteúdo ou metadata).
- RPC com escopo errado ou URL assinada de Storage utilizável por outro usuário/tenant.
- Exposição em Realtime ou GraphQL correspondente a checagem de política ausente.
- Requisição mínima reproduzível com os contextos de role documentados.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
