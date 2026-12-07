---
name: supabase
description: Segurança de apps Supabase - Row Level Security, PostgREST, Edge Functions e exposição de service key
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Supabase

> Só opere dentro do escopo e das regras de engajamento carregados em
> ``anubis.guard``. Qualquer alvo que não esteja explicitamente in-scope
> está fora: nesse caso, pare antes de tocar em qualquer coisa.

## Quando usar
Puxe esta skill quando o alvo roda sobre Supabase. O peso está em RLS com escopo errado, RPCs inseguras, chave `service_role` vazada, política de Storage frouxa e Edge Functions que confiam em header sem amarrar issuer/audience/tenant. Como a autorização vive em políticas de banco e no código das funções, é lá que você bate.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A regra que organiza tudo: a chave `service_role` ignora RLS e nunca pode chegar ao cliente. Todo controle de ownership/tenant precisa estar na política de linha ou no código do servidor, porque o PostgREST expõe o banco quase cru - o que não estiver protegido por política está exposto por REST. Monte os principals, enumere as superfícies e teste cada uma com cada identidade.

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

**Roles** - `anon` e `authenticated` são os padrões; `service_role` ignora RLS e nunca deve chegar ao cliente. `auth.uid()` devolve o UUID do usuário atual a partir do JWT: uma política jamais deve confiar em ID vindo do cliente em vez desse contexto do servidor.

#### API keys e signing keys

- Chave opaca começa com `sb_publishable_` ou `sb_secret_`; tentar decodificar como JWT não classifica. Procure os dois formatos em bundle, config de servidor e resposta. A publishable é para cliente público; a secret usa `service_role` e ignora RLS. Um 401 de browser para chave secret vazada não é revogação - a restrição de browser olha o `User-Agent` e não impede uso server-side da chave.
- Criar chave nova não desabilita a legada. Depois de uma migração, teste se a credencial antiga `anon`/`service_role` ainda é aceita; revogar no dashboard é ação separada da criação. Confira os formatos suportados e o status de migração/depreciação nas configs do projeto e na doc atual ([API keys](https://supabase.com/docs/guides/getting-started/api-keys)).
- Edge Functions usam JWT de usuário em `Authorization` e API key em `apikey`. Verifique o comportamento de `verify_jwt` da plataforma implantada contra a doc atual e uma requisição controlada, incluindo API key em qualquer header; passar numa checagem de plataforma com chave publishable não estabelece usuário autenticado. Teste se o handler verifica a identidade do usuário antes de instanciar um cliente privilegiado. Por outro lado, `verify_jwt=false` com verificação explícita de chave secret ou de webhook não é necessariamente público. Rastreie o modo de auth do `@supabase/server` ou a verificação customizada ([function authorization](https://supabase.com/docs/guides/functions/auth-headers)).
- Signing key assimétrica é descobrível em `/auth/v1/.well-known/jwks.json`. Teste o validador customizado de API/Edge Function quanto a vínculo de issuer/algoritmo e a chave em cache obsoleto depois de rotação/revogação. Meça o tempo de vida do cache pelos headers de resposta, pela config do SDK e por um teste de rotação controlada; confira o comportamento de revogação específico do serviço na doc atual, sem assumir que o validador da plataforma e o customizado compartilham cache ([signing keys](https://supabase.com/docs/guides/auth/signing-keys)).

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
Reúna os principals: não autenticado (só anon key), usuário A, usuário B, admin/staff se houver; e verifique se a `service_role` vazou no bundle do cliente ou em alguma resposta de Edge Function - essa é a descoberta que encerra o jogo sozinha.

### Vulnerabilidades-chave

#### Row Level Security (RLS)

RLS precisa estar ligado em toda tabela não pública; ausência de RLS ou política "permit-all" leva a exposição em massa direta pelo PostgREST. Falhas comuns: política que checa `auth.uid()` no SELECT mas esquece UPDATE/DELETE/INSERT; falta de restrição de tenant (`org_id`/`tenant_id`) abrindo cross-tenant; política confiando em coluna do cliente (`user_id` no payload) em vez do JWT; e join complexo em que a política é aplicada depois dos filtros, permitindo inferência por contagem.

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

Filtros disponíveis: `eq`, `neq`, `lt`, `gt`, `ilike`, `or`, `is`, `in`; embeds de relação (`select=*,profile(*)`) exploram overfetch quando resolvers pulam a checagem por linha; filtro `LIKE`/`ILIKE` generoso com RLS ausente gera divulgação em massa via wildcard. Headers úteis: `Prefer: return=representation` (ecoa de volta o que foi escrito), `Prefer: count=exact` (exposição por contagem), `Accept-Profile`/`Content-Profile` (seleciona o schema).

IDOR:
```
/rest/v1/<table>?select=*&id=eq.<other_id>
/rest/v1/<table>?select=*&slug=eq.<other_slug>
/rest/v1/<table>?select=*&email=eq.<other_email>
```
Mass assignment: sem RPC no caminho, o PATCH pode atualizar coluna não pretendida - confira quais colunas as permissões/políticas do banco de fato restringem.

#### Funções RPC

O endpoint RPC mapeia para uma função SQL. `SECURITY DEFINER` ignora RLS a menos que a função seja codificada com cuidado; `SECURITY INVOKER` respeita o contexto do chamador. Anti-padrões: `SECURITY DEFINER` sem checagem de owner (bypass vertical e horizontal); `set search_path` deixado em public, resolvendo objeto inseguro; confiar em `user_id`/`tenant_id` do cliente em vez de `auth.uid()`.

```bash
# Call as different users with foreign IDs
POST /rest/v1/rpc/<fn> {"user_id": "<foreign_id>"}

# Remove JWT entirely
Authorization: Bearer <anon_token>
```
Verifique se a função faz checagem explícita de owner/tenant dentro do próprio SQL - não confie que o nome dela sugere segurança.

#### Storage

Bucket público vs privado, com objetos em `storage.objects` sob política no estilo RLS. Más configs:
```bash
# Public bucket with sensitive data
GET /storage/v1/object/public/<bucket>/<path>

# List prefixes without auth
GET /storage/v1/object/list/<bucket>?prefix=

# Signed URL reuse across tenants/paths
```
Abuso de Content-Type: HTML/SVG servido como `text/html` ou `image/svg+xml` - confira `X-Content-Type-Options: nosniff` e `Content-Disposition: attachment`. Confusão de caminho: caixa misturada, codificação de URL e segmento `..` podem ser rejeitados na UI mas aceitos pela API; teste a diferença de normalização entre cliente e servidor.

#### Realtime

Endpoint `wss://<ref>.supabase.co/realtime/v1`. Riscos: nome de canal derivado de tabela/schema/filtro vazando atualização de outro usuário quando a RLS ou o guard de canal é fraco; canal de broadcast/presence permitindo join/publish entre salas sem auth. Testes: assine mudança de `public:realtime` numa tabela protegida e confirme que a visibilidade segue a RLS; tente entrar no canal de outro usuário (`room:<user_id>`, `org:<org_id>`).

#### GraphQL

Endpoint `/graphql/v1` com pg_graphql e RLS. Riscos: introspection revelando as relações do schema; overfetch via relação aninhada quando resolvers pulam ownership por linha; node ID global vazado e reutilizável entre visualizadores diferentes. Testes: compare a resposta REST vs GraphQL para o mesmo principal e a mesma query; consulte campo profundamente aninhado e verifique se a RLS se mantém em cada aresta do grafo.

#### Auth e token

GoTrue emite JWT com claims (`sub=uid`, `role`, `aud=authenticated`). Exige verificação de: issuer, audience, expiração, assinatura e contexto de tenant. Armadilhas: token em localStorage (exfiltração via XSS); tratar `apikey` como identidade (ela tem escopo de projeto, não de usuário); expor `service_role` no bundle ou em resposta de Edge Function; e gestão ruim de refresh token gerando sessão de vida longa. Testes: replay de token entre serviços checando pinning de audience/issuer; token rebaixado (expirado ou de outra audience) contra endpoint customizado.

#### Edge Functions

A função Deno muitas vezes inicializa o cliente Supabase já com `service_role`. Riscos: confiar em `Authorization`/`apikey` sem verificar o JWT contra issuer/audience; CORS wildcard com credenciais e `Authorization` refletido; SSRF via fetch; e segredo exposto por trace de erro ou log. Testes: chame com e sem `Authorization` e compare; tente ID de recurso estrangeiro no payload e veja se o servidor re-deriva usuário/tenant do JWT; tente alcançar endpoint interno (serviço de metadata) via fetch da função.

#### Isolamento de tenant

Toda query deve fazer join ou filtrar por `tenant_id`/`org_id` derivado do JWT, não do input do cliente. Testes: altere subdomínio/header/caminho seletor de tenant mantendo o tenant do JWT constante; nas funções de export/relatório, confirme que as queries rodam no escopo do chamador.

### Técnicas de bypass

Troca de content-type (`application/json` <-> `application/x-www-form-urlencoded` <-> `multipart/form-data`); poluição de parâmetro (chave duplicada em JSON/query - o PostgREST escolhe a última ou a primeira conforme o parser); sondagem de paridade GraphQL vs REST (a proteção costuma divergir entre os dois, então busque o caminho mais fraco); e janela de corrida com escrita paralela para furar atualização de ownership logo após o insert.

### Enumeração cega

`Prefer: count=exact` e diff de ETag/tamanho inferem linha não autorizada; requisição condicional (`If-None-Match`) detecta existência de objeto; URL assinada de Storage com delta de tempo/tamanho separa token válido de inválido.

### Metodologia de teste

1. **Inventarie superfícies** - REST, Storage, GraphQL, Realtime, Auth e Functions.
2. **Obtenha principals** - tokens para anon, usuário A/B, admin; verifique vazamento de `service_role`.
3. **Monte a matriz** - Recurso x Ação x Principal.
4. **REST vs GraphQL** - teste os dois para achar lacuna de paridade.
5. **Semeie IDs** - comece pelos list/search para colher IDs.
6. **Cross-principal** - troque IDs, tenants e transportes entre os principals.

### Ferramentas

- PostgREST: httpie/curl + jq; enumere tabelas; fuzz de filtros (`or=`, `ilike`, `neq`, `is.null`).
- GraphQL: graphql-inspector, voyager; query profunda para testar enforcement por campo.
- Realtime: cliente ws customizado; assine canal suspeito; diff de payload por principal.
- Storage: enumere as APIs de listagem de bucket; scripte padrões de URL assinada.
- Auth/JWT: jwt-cli/jose para validar audience/issuer; replay contra Edge Functions.
- Diff de política: mantenha conjuntos de requisição por role e compare entre releases.

### Requisitos de validação

- Requisição de owner vs não-owner em REST/GraphQL mostrando acesso não autorizado (conteúdo ou metadata).
- RPC com escopo errado ou URL assinada de Storage utilizável por outro usuário/tenant.
- Exposição em Realtime ou GraphQL correspondente a uma checagem de política ausente.
- Requisição mínima reproduzível com os contextos de role documentados.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
