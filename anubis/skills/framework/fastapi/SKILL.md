---
name: fastapi
description: Playbook de seguranca para aplicacoes FastAPI/Starlette, cobrindo ASGI, injecao de dependencia e falhas de autorizacao em API
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# FastAPI

> Só opere dentro do escopo e das regras de engajamento carregados em
> ``anubis.guard``. Qualquer alvo que não esteja explicitamente in-scope
> está fora: nesse caso, pare antes de tocar em qualquer coisa.

## Quando usar
Em aplicacoes FastAPI/Starlette, quando a avaliacao precisa cobrir falhas de injecao de
dependencia, brechas de middleware e deriva de autorizacao entre routers e channels.
Puxe esta skill sempre que o alvo for FastAPI ou Starlette puro.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
O eixo de tudo no FastAPI e que a autorizacao mora na injecao de dependencia. Entao uma
rota que esquece uma dependencia de seguranca, ou usa `Depends` onde devia usar
`Security`, abre a porta sem erro visivel nenhum - nao ha excecao, nao ha log, a rota
simplesmente nao checa. O trabalho central e mapear, por rota, quais dependencias de
fato aplicam auth e quais apenas fazem parse de input, e caçar a inconsistencia.

### Superficie de ataque

**Nucleo**
- Middlewares ASGI: CORS, TrustedHost, ProxyHeaders, Session, exception handlers,
  eventos de lifespan
- Routers e sub-apps: prefixos/tags de APIRouter, apps montadas (StaticFiles, admin),
  `include_router`, caminhos versionados
- Injecao de dependencia: `Depends`, `Security`, `OAuth2PasswordBearer`, `HTTPBearer`,
  scopes

**Tratamento de dados**
- Modelos Pydantic: v1/v2, unions/Annotated, validators customizados, politica de campo
  extra, coercao
- Arquivo: UploadFile, File, FileResponse, mounts StaticFiles
- Templates: render com Jinja2Templates

**Channels**
- HTTP (sync/async), WebSocket, SSE/StreamingResponse
- BackgroundTasks e filas de task

**Deploy**
- Uvicorn/Gunicorn, reverse proxies/CDN, terminacao TLS, confianca em headers

### Alvos de alto valor

- `/openapi.json`, `/docs`, `/redoc` em producao (mapa completo da superficie,
  securitySchemes, URLs de servidor)
- Fluxos de auth: endpoints de token, pontes sessao/cookie, OAuth device/PKCE
- Routers de admin/staff, rotas atras de feature flag, endpoints com
  `include_in_schema=False`
- Upload/download, import/export/relatorio, geradores de URL assinada
- Endpoints WebSocket (notificacoes, canais de admin, comandos)
- Endpoints de job em background (`/jobs/{id}`, `/tasks/{id}/result`)
- Subapps montadas (UI de admin, navegadores de storage, metrics/health)

### Reconhecimento

**Mineracao de OpenAPI**
```
GET /openapi.json
GET /docs
GET /redoc
GET /api/openapi.json
GET /internal/openapi.json
```

Extraia paths, parametros, securitySchemes, scopes e servers. Endpoints com
`include_in_schema=False` nao aparecem no schema - fuzz a partir dos prefixos
descobertos e de nomes comuns de admin/debug para achar o que ficou escondido.

**Mapeamento de dependencias** - para cada rota, identifique:
- Dependencias no nivel do router (aplicadas a todas as rotas)
- Dependencias no nivel da rota (por endpoint)
- Quais aplicam auth versus quais so fazem parse de input

### Vulnerabilidades principais

#### Autenticacao e autorizacao

**Brechas de injecao de dependencia**
- Rota sem as dependencias de seguranca que as outras rotas do mesmo recurso tem
- `Depends` no lugar de `Security` (ignora o enforcement de scope)
- Presenca de token tratada como autenticacao, sem verificar a assinatura
- `OAuth2PasswordBearer` so devolve a string do token - confirme que a rota nao trata a
  mera presenca como auth

**Uso indevido de JWT**
- Decode sem verify: teste token sem assinatura e token assinado pelo atacante
- Confusao de algoritmo: uso cruzado HS256/RS256 sem pinning
- Injecao do header `kid` em caminho customizado de lookup de chave
- Falta de validacao de issuer/audience, reuso de token entre servicos

**Sessao**
- SessionMiddleware com `secret_key` fraca
- Session fixation via assinatura previsivel
- Auth por cookie sem protecao CSRF

**OAuth/OIDC**
- Fluxo device/PKCE: verifique enforcement estrito de PKCE S256 e de state/nonce

#### Controle de acesso

**IDOR via dependencias**
- ID de objeto em path/query nao validado contra o chamador
- Header de tenant confiado sem vinculo com o usuario autenticado
- BackgroundTasks agindo sobre IDs sem revalidar o dono na execucao
- Pipeline de export/import com IDOR e vazamento entre tenants

**Bypass de scope**
- Satisfacao minima de scope (qualquer token valido aceito)
- Enforcement de scope inconsistente entre router e rota

#### Tratamento de input

**Exploracao de Pydantic**
- Coercao de tipo: string para int/bool, string vazia para None, casos de borda de
  truthiness
- Campo extra: `extra = "allow"` permite injetar campo de controle (role, ownerId,
  scope)
- Union e `Annotated`: monte formas que caiam em ramo de validacao nao pretendido

**Troca de Content-Type**
```
application/json ↔ application/x-www-form-urlencoded ↔ multipart/form-data
```
Content types diferentes caem em validators ou caminhos de codigo diferentes
(diferencial de parser).

**Manipulacao de parametro**
- Variacao de caixa em nome de header/cookie
- Parametro duplicado explorando a precedencia da DI
- Override de metodo via `X-HTTP-Method-Override` (upstream respeita, app nao)

#### CORS e CSRF

**CORS mal configurado**
- `allow_origin_regex` amplo demais
- Reflexo de Origin sem validacao
- Requisicao com credencial e origem permissiva
- Verifique o delta entre preflight e requisicao real

**Exposicao a CSRF**
- FastAPI/Starlette nao tem CSRF nativo
- Auth por cookie sem validacao de origem
- Atributo SameSite ausente

#### Confianca em proxy e host

**Spoofing de header**
- ProxyHeadersMiddleware sem fronteira de rede: falsifique `X-Forwarded-For/Proto` para
  influenciar auth ou gating por IP
- Sem TrustedHostMiddleware: envenenamento de Host header em link de reset e geracao de
  URL absoluta
- Confusao de cache key: falta de Vary em Authorization/Cookie/Tenant

#### Server-side

**Template injection (Jinja2)**
```python
{{7*7}}  # Arithmetic confirmation
{{cycler.__init__.__globals__['os'].popen('id').read()}}  # RCE
```
Cheque autoescape e filtros/globals customizados.

**SSRF**
- URL fornecida pelo usuario em import, preview e validacao de webhook
- Teste: loopback, RFC1918, IPv6, redirect, DNS rebinding, controle de header
- Comportamento da lib (httpx/requests): politica de redirect, encaminhamento de header,
  suporte a protocolo
- Contrabando de protocolo: `file://`, `ftp://`, shims tipo gopher com cliente
  customizado

**Upload de arquivo**
- Path traversal em `UploadFile.filename` com caractere de controle
- Falta de enforcement do root de storage, seguimento de symlink
- Varie codificacao de filename, dot segments e bytes tipo NUL
- Verifique caminhos de storage e URLs servidas

#### WebSocket

- Falta de autenticacao por conexao
- WebSocket cross-origin sem validacao de origem
- IDOR de topico/channel (inscricao nos canais de outros)
- Autorizacao so no handshake, nao por mensagem

#### Apps montadas

Sub-apps em `/admin`, `/static`, `/metrics` podem escapar dos middlewares globais.
Verifique paridade de enforcement de auth em todos os mounts - middleware do app pai
nao garante cobertura do app montado.

#### Stacks alternativas

- GraphQL (Strawberry/Graphene) montado: valide autorizacao no nivel do resolver e IDOR
  em node/global IDs
- SQLModel/SQLAlchemy: procure query raw e brecha de autorizacao em nivel de linha

### Tecnicas de bypass

- Troca de content-type para cair em validator alternativo
- Parametro duplicado e variante de caixa explorando a precedencia da DI
- Confusao de metodo via proxy (`X-HTTP-Method-Override`)
- Janela de race em transicao de estado validada por dependencia (emitir token e mutar
  com requisicoes paralelas)

### Metodologia de teste

1. **Enumerar** - buscar o OpenAPI, diferenciar com fuzzing de 404 os endpoints ocultos
2. **Matriz de teste** - cada rota em nao autenticado/usuario/admin x HTTP/WebSocket x
   JSON/form/multipart
3. **Analise de dependencia** - mapear quais dependencias aplicam auth e quais so fazem
   parse
4. **Cross-environment** - comparar dev/stage/prod quanto a middleware e exposicao de
   docs
5. **Consistencia de channel** - mesma autorizacao em HTTP e WebSocket para operacao
   equivalente

### Requisitos de validacao

- Requisicoes lado a lado mostrando acesso nao autorizado (dono versus nao dono,
  cross-tenant)
- Prova cross-channel (HTTP e WebSocket para a mesma regra)
- Manipulacao de header/proxy alterando o desfecho (Host/XFF/CORS)
- Payload minimo para template injection, SSRF e uso indevido de token, com oraculo
  seguro ou OAST
- Documentar os caminhos exatos de dependencia (nivel de router, nivel de rota) que
  perderam o enforcement

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
