---
name: supabase
description: Teste de segurança Supabase cobrindo Row Level Security, PostgREST, Edge Functions e exposição de service key
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/technologies/supabase.md
---

# Supabase

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança Supabase cobrindo Row Level Security, PostgREST, Edge Functions e exposição de service key

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança para aplicações Supabase. Foco em Row Level Security (RLS) com escopo errado, RPCs inseguras, chaves `service_role` vazadas, políticas de Storage frouxas e Edge Functions que confiam em headers sem vincular a issuer/audience/tenant.

### Superfície de ataque

**Acesso a dados**
- PostgREST: CRUD de tabela, filtros, embeddings, RPC (funções remotas)
- GraphQL: pg_graphql sobre o schema do Postgres com interação de RLS
- Realtime: assinaturas de replicação, canais de broadcast/presence

**Storage**
- Buckets, objetos, URLs assinadas, políticas públicas/privadas

**Autenticação**
- Auth (GoTrue): JWTs, cookie/sessão, magic links, fluxos OAuth

**Lado servidor**
- Edge Functions (Deno): código server-side chamando o Supabase com segredos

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
- `apikey: <publishable-or-secret-key>` - identifica o componente da aplicação; chaves JWT legadas `anon` / `service_role` ainda podem coexistir
- `Authorization: Bearer <JWT>` - vincula o contexto do usuário

**Roles**
- `anon`, `authenticated` - roles padrão
- `service_role` - ignora RLS, nunca pode ser exposta ao cliente

**Princípio-chave**
`auth.uid()` devolve o UUID do usuário atual a partir do JWT. Políticas nunca devem confiar em IDs fornecidos pelo cliente em vez do contexto do servidor.

#### API keys e signing keys

- Chaves opacas começam com `sb_publishable_` ou `sb_secret_`; decodificar como JWT não as classifica. Procure os dois formatos em bundles, configuração de servidor e respostas. Chaves publishable são feitas para clientes públicos; chaves secret usam `service_role` e ignoram RLS. Um 401 de browser para uma chave secret vazada não é revogação: a restrição de browser usa `User-Agent` e não impede uso server-side.
- Criar chaves novas não desabilita as legadas. Após a migração, teste se a credencial antiga `anon` / `service_role` continua aceita; revogar no dashboard é ação separada. Verifique formatos de chave suportados e status de migração/depreciação nas configurações do projeto e na documentação atual do Supabase ([API keys](https://supabase.com/docs/guides/getting-started/api-keys)).
- Edge Functions usam JWT de usuário em `Authorization` e API key em `apikey`. Verifique o comportamento de `verify_jwt` da plataforma implantada com a documentação atual e requisições controladas, incluindo API keys em qualquer um dos headers; passar numa checagem da plataforma com uma chave publishable não estabelece usuário autenticado. Teste se o handler verifica a identidade do usuário antes de usar um cliente privilegiado. Por outro lado, `verify_jwt=false` com verificação explícita de chave secret ou de webhook não é necessariamente público. Rastreie o modo de auth configurado do `@supabase/server` ou a verificação customizada ([function authorization](https://supabase.com/docs/guides/functions/auth-headers)).
- Signing keys assimétricas são descobríveis em `/auth/v1/.well-known/jwks.json`. Teste validadores customizados de API/Edge Function quanto a vínculo de issuer/algoritmo e chaves em cache obsoleto após rotação/revogação. Meça os tempos de vida de cache pelos headers de resposta, configuração do SDK e testes de rotação controlada; confira o comportamento de revogação específico do serviço na documentação atual em vez de assumir que validadores de plataforma e customizados compartilham cache ([signing keys](https://supabase.com/docs/guides/auth/signing-keys)).

### Alvos de alto valor

- Tabelas com dados sensíveis (users, orders, payments, PII)
- Funções RPC (especialmente `SECURITY DEFINER`)
- Buckets de Storage com arquivos privados
- Edge Functions com acesso a `service_role`
- Endpoints de export/relatório gerando saídas assinadas
- Rotas de admin/staff e endpoints que concedem privilégio

### Reconhecimento

**Enumerar superfícies**
```
/rest/v1/<table>
/rest/v1/rpc/<fn>
/storage/v1/object/public/<bucket>/
/storage/v1/object/list/<bucket>?prefix=
/graphql/v1
/auth/v1
```

**Obter principals**
- Não autenticado (só anon key)
- Usuário básico A, usuário B
- Admin/staff (se disponível)
- Verifique se a chave `service_role` vazou no bundle do cliente ou em respostas de Edge Function

### Vulnerabilidades-chave

#### Row Level Security (RLS)

Habilite RLS em toda tabela não pública; ausência ou políticas "permit-all" → exposição em massa.

**Falhas comuns**
- Políticas checam `auth.uid()` no SELECT mas esquecem UPDATE/DELETE/INSERT
- Falta de restrição de tenant (`org_id`/`tenant_id`) permite acesso entre tenants
- Políticas confiam em colunas fornecidas pelo cliente (`user_id` no payload) em vez do JWT
- Joins complexos em que a política é aplicada depois dos filtros, permitindo inferência por contagem

**Testes**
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

**Filtros**
- `eq`, `neq`, `lt`, `gt`, `ilike`, `or`, `is`, `in`
- Embeds de relação: `select=*,profile(*)` - explora overfetch se os resolvers pulam checagem por linha
- Vazamento por busca: filtros `LIKE`/`ILIKE` generosos combinados com RLS ausente → divulgação em massa via queries com wildcard

**Headers**
- `Prefer: return=representation` - ecoa escritas
- `Prefer: count=exact` - exposição por contagem
- `Accept-Profile`/`Content-Profile` - seleciona o schema

**Padrões de IDOR**
```
/rest/v1/<table>?select=*&id=eq.<other_id>
/rest/v1/<table>?select=*&slug=eq.<other_slug>
/rest/v1/<table>?select=*&email=eq.<other_email>
```

**Mass assignment**
- Se RPC não é usado, o PATCH pode atualizar colunas não pretendidas
- Verifique as colunas restritas via permissões/políticas do banco

#### Funções RPC

Endpoints RPC mapeiam para funções SQL. `SECURITY DEFINER` ignora RLS a menos que seja codificado com cuidado; `SECURITY INVOKER` respeita o chamador.

**Anti-padrões**
- `SECURITY DEFINER` + falta de checagem de owner → bypass vertical/horizontal
- `set search_path` deixado em public; a função resolve objetos inseguros
- Confiar em `user_id`/`tenant_id` fornecidos pelo cliente em vez de `auth.uid()`

**Testes**
```bash
# Call as different users with foreign IDs
POST /rest/v1/rpc/<fn> {"user_id": "<foreign_id>"}

# Remove JWT entirely
Authorization: Bearer <anon_token>
```
Verifique se as funções fazem checagem explícita de owner/tenant dentro do SQL.

#### Storage

**Buckets**
- Público vs privado; objetos em `storage.objects` com políticas no estilo RLS

**Más configurações**
```bash
# Public bucket with sensitive data
GET /storage/v1/object/public/<bucket>/<path>

# List prefixes without auth
GET /storage/v1/object/list/<bucket>?prefix=

# Signed URL reuse across tenants/paths
```

**Abuso de Content-Type**
- Upload de HTML/SVG servido como `text/html` ou `image/svg+xml`
- Verifique `X-Content-Type-Options: nosniff` e `Content-Disposition: attachment`

**Confusão de caminho**
- Maiúsculas misturadas, codificação de URL e segmentos `..` podem ser rejeitados na UI mas aceitos pela API
- Teste diferenças de normalização de caminho entre a validação do cliente e o tratamento do servidor

#### Realtime

**Endpoint**: `wss://<ref>.supabase.co/realtime/v1`

**Riscos**
- Nomes de canal derivados de tabela/schema/filtros vazando atualizações de outros usuários quando RLS ou guards de canal são fracos
- Canais de broadcast/presence permitindo join/publish entre salas sem auth

**Testes**
- Assine mudanças de `public:realtime` em tabelas protegidas; confirme que a visibilidade acompanha a RLS
- Tente entrar em canais de outros usuários: `room:<user_id>`, `org:<org_id>`

#### GraphQL

**Endpoint**: `/graphql/v1` usando pg_graphql com RLS

**Riscos**
- Introspection revela as relações do schema
- Overfetch via relações aninhadas em que os resolvers pulam a checagem de ownership por linha
- Node IDs globais vazados e reutilizáveis por visualizadores diferentes

**Testes**
- Compare respostas REST vs GraphQL para o mesmo principal e formato de query
- Consulte campos profundamente aninhados; verifique se a RLS se mantém em cada aresta

#### Auth e tokens

GoTrue emite JWTs com claims (`sub=uid`, `role`, `aud=authenticated`).

**Requisitos de verificação**
- Issuer, audience, expiração, assinatura, contexto de tenant

**Armadilhas**
- Guardar tokens em localStorage → exfiltração via XSS
- Tratar `apikey` como identidade (ela tem escopo de projeto, não de usuário)
- Expor a chave `service_role` no bundle do cliente ou em respostas de Edge Function
- Gestão ruim de refresh token gerando sessões de vida longa além do TTL previsto

**Testes**
- Replay de tokens entre serviços; verifique pinning de audience/issuer
- Tente tokens rebaixados (expirados/outra audience) contra endpoints customizados

#### Edge Functions

Funções baseadas em Deno muitas vezes inicializam o cliente Supabase com `service_role`.

**Riscos**
- Confiar nos headers Authorization/apikey sem verificar o JWT contra issuer/audience
- CORS: origens wildcard com credenciais; Authorization refletido nas respostas
- SSRF via fetch; segredos expostos por traces de erro ou logs

**Testes**
- Chame funções com e sem Authorization; compare o comportamento
- Tente IDs de recurso estrangeiros nos payloads; verifique se o servidor re-deriva usuário/tenant do JWT
- Tente alcançar endpoints internos (serviços de metadata) via fetch da função

#### Isolamento de tenant

Garanta que toda query faça join ou filtre por `tenant_id`/`org_id` derivado do contexto do JWT, não do input do cliente.

**Testes**
- Altere subdomínio/header/caminho seletor de tenant mantendo o tenant do JWT constante
- Endpoints de export/relatório: confirme que as queries rodam no escopo do chamador

### Técnicas de bypass

- Troca de content-type: `application/json` ↔ `application/x-www-form-urlencoded` ↔ `multipart/form-data`
- Poluição de parâmetro: chaves duplicadas em JSON/query (o PostgREST escolhe a última/primeira conforme o parser)
- Sondagem de paridade GraphQL+REST: as proteções costumam divergir; busque pelo caminho mais fraco
- Janelas de corrida: escritas paralelas para furar atualizações de ownership pós-insert

### Enumeração cega

- Use `Prefer: count=exact` e diffs de ETag/tamanho para inferir linhas não autorizadas
- Requisições condicionais (`If-None-Match`) para detectar existência de objeto
- URLs assinadas de Storage: deltas de tempo/tamanho para mapear tokens válidos vs inválidos

### Metodologia de teste

1. **Inventarie superfícies** - Mapeie os endpoints REST, Storage, GraphQL, Realtime, Auth e Functions
2. **Obtenha principals** - Colete tokens para anon, usuário A/B, admin; verifique vazamento de `service_role`
3. **Monte a matriz** - Recurso × Ação × Principal
4. **REST vs GraphQL** - Teste os dois para achar lacunas de paridade
5. **Semeie IDs** - Comece pelos endpoints de list/search para coletar IDs
6. **Cross-principal** - Troque IDs, tenants e transportes entre principals

### Ferramentas

- PostgREST: httpie/curl + jq; enumere tabelas; faça fuzz de filtros (`or=`, `ilike`, `neq`, `is.null`)
- GraphQL: graphql-inspector, voyager; queries profundas para enforcement por campo
- Realtime: cliente ws customizado; assine canais suspeitos; faça diff de payload por principal
- Storage: enumere as APIs de listagem de bucket; scripte padrões de URL assinada
- Auth/JWT: jwt-cli/jose para validar audience/issuer; replay contra Edge Functions
- Diff de política: mantenha conjuntos de requisição por role; compare resultados entre releases

### Requisitos de validação

- Requisições de owner vs não-owner em REST/GraphQL mostrando acesso não autorizado (conteúdo ou metadata)
- RPC com escopo errado ou URL assinada de Storage utilizável por outro usuário/tenant
- Exposição em Realtime ou GraphQL correspondendo a checagens de política ausentes
- Requisições mínimas reproduzíveis com os contextos de role documentados

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
