---
name: fastapi
description: Playbook de teste de segurança para aplicações FastAPI, cobrindo ASGI, injeção de dependência e vulnerabilidades de API
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/frameworks/fastapi.md
---

# FastAPI

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Playbook de teste de segurança para aplicações FastAPI, cobrindo ASGI, injeção de dependência e vulnerabilidades de API

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança em aplicações FastAPI/Starlette. Foco em falhas de injeção de dependência, brechas de middleware e deriva de autorização entre routers e channels.

### Superfície de ataque

**Componentes centrais**
- Middlewares ASGI: CORS, TrustedHost, ProxyHeaders, Session, exception handlers, eventos de lifespan
- Routers e sub-apps: prefixos/tags de APIRouter, apps montadas (StaticFiles, admin), `include_router`, caminhos versionados
- Injeção de dependência: `Depends`, `Security`, `OAuth2PasswordBearer`, `HTTPBearer`, scopes

**Tratamento de dados**
- Modelos Pydantic: v1/v2, unions/Annotated, validators customizados, política de campos extra, coerção
- Operações de arquivo: UploadFile, File, FileResponse, mounts StaticFiles
- Templates: renderização com Jinja2Templates

**Channels**
- HTTP (sync/async), WebSocket, SSE/StreamingResponse
- BackgroundTasks e filas de task

**Deploy**
- Uvicorn/Gunicorn, reverse proxies/CDN, terminação TLS, confiança em headers

### Alvos de alto valor

- `/openapi.json`, `/docs`, `/redoc` em produção (mapa completo da superfície de ataque, securitySchemes, URLs de servidor)
- Fluxos de auth: endpoints de token, pontes sessão/cookie, OAuth device/PKCE
- Routers de admin/staff, rotas atrás de feature flag, endpoints com `include_in_schema=False`
- Upload/download de arquivo, endpoints de import/export/relatório, geradores de URL assinada
- Endpoints WebSocket (notificações, canais de admin, comandos)
- Endpoints de job em background (`/jobs/{id}`, `/tasks/{id}/result`)
- Subapps montadas (UI de admin, navegadores de storage, metrics/health)

### Reconhecimento

**Mineração de OpenAPI**
```
GET /openapi.json
GET /docs
GET /redoc
GET /api/openapi.json
GET /internal/openapi.json
```

Extraia: paths, parâmetros, securitySchemes, scopes, servers. Endpoints com `include_in_schema=False` não aparecem - faça fuzzing com base nos prefixos descobertos e em nomes comuns de admin/debug.

**Mapeamento de dependências**

Para cada rota, identifique:
- Dependências no nível do router (aplicadas a todas as rotas)
- Dependências no nível da rota (por endpoint)
- Quais dependências aplicam auth vs apenas fazem parse do input

### Vulnerabilidades principais

#### Autenticação e autorização

**Brechas de injeção de dependência**
- Rotas sem as dependências de segurança que outras rotas têm
- `Depends` usado no lugar de `Security` (ignora enforcement de scope)
- Presença de token tratada como autenticação, sem verificação de assinatura
- `OAuth2PasswordBearer` só devolve a string do token - confirme que as rotas não tratam a presença como auth

**Uso indevido de JWT**
- Decode sem verify: teste tokens sem assinatura, tokens assinados pelo atacante
- Confusão de algoritmo: uso cruzado HS256/RS256 se não houver pinning
- Injeção do header `kid` em caminhos customizados de lookup de chave
- Falta de validação de issuer/audience, reuso de token entre serviços

**Fraquezas de sessão**
- SessionMiddleware com `secret_key` fraca
- Session fixation via assinatura previsível
- Auth por cookie sem proteção CSRF

**OAuth/OIDC**
- Fluxos device/PKCE: verifique enforcement estrito de PKCE S256 e de state/nonce

#### Controle de acesso

**IDOR via dependências**
- IDs de objeto em path/query não validados contra o chamador
- Headers de tenant confiados sem vínculo com o usuário autenticado
- BackgroundTasks agindo sobre IDs sem revalidar o dono no momento da execução
- Pipelines de export/import com IDOR e vazamento entre tenants

**Bypass de scope**
- Satisfação mínima de scope (qualquer token válido é aceito)
- Inconsistência de enforcement de scope entre router e rota

#### Tratamento de input

**Exploração de Pydantic**
- Coerção de tipo: strings para ints/bools, strings vazias para None, casos de borda de truthiness
- Campos extra: `extra = "allow"` permite injetar campos de controle (role, ownerId, scope)
- Tipos union e `Annotated`: monte formas que caiam em ramos de validação não intencionais

**Troca de Content-Type**
```
application/json ↔ application/x-www-form-urlencoded ↔ multipart/form-data
```
Content types diferentes caem em validators ou caminhos de código diferentes (diferenciais de parser).

**Manipulação de parâmetros**
- Variações de caixa em nomes de header/cookie
- Parâmetros duplicados explorando a precedência da DI
- Override de método via `X-HTTP-Method-Override` (upstream respeita, app não)

#### CORS e CSRF

**Configuração incorreta de CORS**
- `allow_origin_regex` amplo demais
- Reflexo de Origin sem validação
- Requisições com credenciais e origens permissivas
- Verifique o delta entre preflight e requisição real

**Exposição a CSRF**
- Sem CSRF nativo no FastAPI/Starlette
- Auth por cookie sem validação de origem
- Atributo SameSite ausente

#### Confiança em proxy e host

**Spoofing de header**
- ProxyHeadersMiddleware sem fronteira de rede: falsifique `X-Forwarded-For/Proto` para influenciar auth/gating por IP
- Ausência de TrustedHostMiddleware: envenenamento de Host header em links de reset de senha, geração de URL absoluta
- Confusão de cache key: falta de Vary em Authorization/Cookie/Tenant

#### Vulnerabilidades server-side

**Template injection (Jinja2)**
```python
{{7*7}}  # Arithmetic confirmation
{{cycler.__init__.__globals__['os'].popen('id').read()}}  # RCE
```
Cheque configuração de autoescape e filtros/globals customizados.

**SSRF**
- URLs fornecidas pelo usuário em imports, previews, validação de webhooks
- Teste: loopback, RFC1918, IPv6, redirects, DNS rebinding, controle de header
- Comportamento de biblioteca (httpx/requests): política de redirect, encaminhamento de header, suporte a protocolo
- Contrabando de protocolo: `file://`, `ftp://`, shims tipo gopher se houver clientes customizados

**Upload de arquivo**
- Path traversal em `UploadFile.filename` com caracteres de controle
- Falta de enforcement do root de storage, seguimento de symlink
- Varie codificações de filename, dot segments, bytes tipo NUL
- Verifique caminhos de storage e URLs servidas

#### Segurança de WebSocket

- Falta de autenticação por conexão
- WebSocket cross-origin sem validação de origem
- IDOR de tópico/channel (inscrição nos canais de outros usuários)
- Autorização só no handshake, não por mensagem

#### Apps montadas

Sub-apps em `/admin`, `/static`, `/metrics` podem escapar dos middlewares globais. Verifique paridade de enforcement de auth em todos os mounts.

#### Stacks alternativas

- Se GraphQL (Strawberry/Graphene) estiver montado: valide autorização no nível do resolver, IDOR em node/global IDs
- Se houver SQLModel/SQLAlchemy: procure uso de query raw e brechas de autorização em nível de linha

### Técnicas de bypass

- Troca de content-type para atravessar validators alternativos
- Duplicação de parâmetro e variantes de caixa explorando a precedência da DI
- Confusão de método via proxies (`X-HTTP-Method-Override`)
- Janelas de race em transições de estado validadas por dependência (emitir token e então mutar com requisições paralelas)

### Metodologia de teste

1. **Enumerar** - Buscar o OpenAPI, diferenciar com fuzzing de 404 para endpoints ocultos
2. **Teste de matriz** - Testar cada rota em: não autenticado/usuário/admin × HTTP/WebSocket × JSON/form/multipart
3. **Análise de dependência** - Mapear quais dependências aplicam auth e quais só fazem parse do input
4. **Cross-environment** - Comparar dev/stage/prod quanto a middleware e exposição de docs
5. **Consistência de channel** - Verificar a mesma autorização em HTTP e WebSocket para operações equivalentes

### Requisitos de validação

- Requisições lado a lado mostrando acesso não autorizado (dono vs não dono, cross-tenant)
- Prova cross-channel (HTTP e WebSocket para a mesma regra)
- Manipulação de header/proxy mostrando desfecho alterado (Host/XFF/CORS)
- Payloads mínimos para template injection, SSRF, uso indevido de token com oráculos seguros/OAST
- Documentar os caminhos exatos de dependência (nível de router, nível de rota) que perderam o enforcement

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
