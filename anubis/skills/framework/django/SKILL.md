---
name: django
description: Playbook de seguranca para aplicacoes Django e DRF, cobrindo injecao via ORM, ordem de middleware, falhas de auth/sessao e problemas de template
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Django

> Só opere dentro do escopo e das regras de engajamento carregados em
> ``anubis.guard``. Qualquer alvo que não esteja explicitamente in-scope
> está fora: nesse caso, pare antes de tocar em qualquer coisa.

## Quando usar
Em aplicacoes web Django e APIs Django REST Framework (DRF), quando a avaliacao precisa
cobrir uso indevido de ORM e SQL raw, ordem de middleware, brechas em permission
classes e configuracao de sessao/auth em views, admin e channels. Em resumo: sempre que
o alvo for Django, independentemente de quanto os defaults parecam seguros.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Os defaults do Django ajudam de verdade (CSRF por middleware, auto-escape no template),
mas o risco quase nunca mora neles: entra pelo DRF, por SQL raw, por permissions
customizadas e por settings de deploy. A tatica base e testar todo endpoint com um
principal de cada papel e validar o enforcement no nivel do objeto e no nivel do
queryset, nao apenas a presenca de autenticacao. Autenticado nao e autorizado.

### Superficie de ataque

**Nucleo**
- Roteamento (`urls.py`), views de classe e de funcao, a pilha de middleware
- ORM (filtros de QuerySet), SQL raw, `extra()`, `RawSQL`, annotations
- Templates (Django template language, Jinja2 quando configurado)
- Forms, ModelForms, serializers (DRF)

**Autenticacao**
- Session framework, `AuthenticationMiddleware`, `@login_required`,
  `permission_classes` do DRF
- Token auth, JWT (djangorestframework-simplejwt), integracoes OAuth
- Django admin (`/admin/`), flags staff/superuser

**Deploy**
- `DEBUG=True` exposto, `ALLOWED_HOSTS`, vazamento de `SECRET_KEY`
- Serving de static/media, reverse proxies, ASGI (Channels, Daphne, Uvicorn)

### Alvos de alto valor

- `/admin/` - brute force, credential stuffing, IDOR em objetos do admin
- Endpoints de API com permission classes inconsistentes entre ViewSets
- Upload (`FileField`, `ImageField`), import/export (django-import-export)
- Busca e filtro via `filter()`, objetos `Q` ou SQL raw
- Reset de senha, verificacao de e-mail, tokens de convite
- Consumers WebSocket (Channels) com auth mais fraca que o equivalente HTTP
- Disparo de task Celery aceitando IDs de usuario sem checar dono

### Reconhecimento

**Fingerprint**
```
curl -I https://target/ -H "Cookie: sessionid=test"
# X-Frame-Options, Set-Cookie (sessionid, csrftoken), header Server
GET /admin/login/
GET /api/  /api/v1/  /swagger/  /api/schema/
```
O par de cookies `sessionid`/`csrftoken` e a rota `/admin/login/` entregam o framework
de cara; o header `Server` e a presenca de `/static/admin/` confirmam.

**Vazamento de settings (com `DEBUG=True` ou mal configurado)**
- A pagina de debug amarela expoe `SECRET_KEY`, credenciais de banco e apps instalados
- `/static/` e paginas de erro com stack trace revelando caminhos e queries ORM

**OpenAPI / DRF**
```
GET /api/schema/
GET /swagger.json
```
Mapeie endpoints, classes de autenticacao e permission classes por rota - o schema
costuma listar rotas que a UI nunca linka.

### Vulnerabilidades principais

#### Autenticacao e autorizacao

**Brechas em permission class**
- ViewSet com `list` protegido, mas `retrieve`/`update` sem `permission_classes`
- Permissions customizadas que checam autenticacao e nao checam dono do objeto (IDOR)
- `@api_view` sem permissions explicitas, herdando defaults permissivos
- Acoes de admin ou management commands customizados sem checagem de staff

**Sessao**
- `SESSION_COOKIE_SECURE=False` em site HTTPS; `HttpOnly` ausente
- Session fixation quando a session key nao rotaciona no login
- `SECRET_KEY` fraca ou vazada -> forja de cookie de sessao
  (`django.contrib.sessions.backends.signed_cookies`)

**JWT (simplejwt)**
- Confusao RS256->HS256 se o pinning de algoritmo estiver mal configurado
- Falta de blacklist de `user_id`/`token` no logout
- Rotacao de refresh token nao forcada

#### Injecao

**SQL injection via ORM** - padroes vulneraveis, mais comuns em codigo legado:
```python
User.objects.raw(f"SELECT * FROM auth_user WHERE username = '{user_input}'")
User.objects.extra(where=[f"username = '{user_input}'"])
```
Teste: `' OR 1=1 --`, payloads time-based, sintaxe especifica do banco. O ORM parametriza
por padrao; o furo aparece quando alguem concatena string em `raw()`/`extra()`/`RawSQL`.

**Filter backends do DRF**
- `django-filter` com exposicao insegura de campos: `?username__icontains=` em colunas
  nao previstas
- Injecao de ordenacao via `?ordering=` sem whitelist de campos

**Template injection** - templates Django escapam por padrao; o risco sobe com:
```python
mark_safe(user_input)
|safe filter in templates
Template(user_input).render(...)  # SSTI if user controls template source
```
Backend Jinja2 sem autoescape: `{{7*7}}`, gadgets de RCE com sandbox mal configurado.

#### CSRF

- `@csrf_exempt` em views que mudam estado
- Auth por sessao no DRF sem enforcement de CSRF em metodos unsafe
- Cookie CSRF nao definido (`CSRF_USE_SESSIONS`, origens confiaveis mal configuradas)
- `CSRF_TRUSTED_ORIGINS` amplo demais

**Teste:** POST cross-origin com o cookie de sessao da vitima; endpoints JSON com auth
de sessao.

#### IDOR e mass assignment

**Serializers do DRF**
- `fields = '__all__'` expondo `is_staff`, `is_superuser`, `role`, `balance`
- `read_only_fields` ausente em campos sensiveis de ModelSerializer
- Escrita aninhada atualizando foreign keys entre tenants

**Nivel de objeto**
- `get_object()` sem filtrar o queryset por `request.user`
- View generica com `queryset = Model.objects.all()` e permissions fracas

#### Manipulacao de arquivo

- `MEDIA_ROOT` servido direto em DEBUG ou via nginx mal configurado
- Path traversal em view de download que usa caminho fornecido pelo usuario
- Upload de SVG/HTML servido com `Content-Type` que habilita XSS
- Falta de validacao de tamanho/tipo no upload

#### SSRF

- `requests.get(user_url)` em webhook, preview e features de import
- Task Celery buscando URL de usuario no servidor
- Teste loopback, IPs de metadata e cadeias de redirect

#### Host header / reset de senha

- `ALLOWED_HOSTS = ['*']` ou padroes de subdominio permissivos
- E-mail de reset montado a partir do header `Host` -> link de reset envenenado
- Cache poisoning via header Host nao chaveado em pagina cacheada

#### Django admin

- Caminho `/admin/` padrao com credencial fraca
- Override de `has_add_permission` / `has_change_permission` com bug de logica
- ModelAdmin expondo campo sensivel em list_display ou export

#### Channels / WebSocket

- Consumer que aceita conexao sem paridade de sessao/auth com o HTTP
- Nome de grupo derivado de input do usuario -> inscricao nos canais de outros
- Falta de validacao de origin no handshake WebSocket

### Tecnicas de bypass

- Content negotiation: JSON versus form data batendo em parser/permission paths
  diferentes
- Override de metodo HTTP ou rota com trailing slash levando a outra view
- Parameter pollution: campo `id` duplicado na query e no body
- Race em transicoes de estado (resgate de cupom, inventario) via requisicoes paralelas
- API versionada (`/api/v1/` versus `/api/v2/`) com auth mais fraca na versao antiga

### Metodologia de teste

1. **Mapear superficie** - URLs, schema DRF, admin, caminhos static/media
2. **Matriz de auth** - nao autenticado/usuario/staff para cada endpoint e metodo
3. **Dono do objeto** - trocar IDs entre duas contas em toda rota CRUD
4. **Auditoria de serializer** - achar campos sensiveis gravaveis e relacoes aninhadas
5. **Ordem de middleware** - confirmar que a auth roda antes da logica de negocio;
   checar CSRF nas APIs de sessao
6. **Paridade de channel** - mesma autorizacao no WebSocket e no equivalente REST
7. **Revisao de settings (white-box)** - DEBUG, ALLOWED_HOSTS, SECRET_KEY, flags de
   sessao/cookie

### Validacao

1. Requisicoes lado a lado provando acesso nao autorizado (IDOR, escalada de
   privilegio)
2. PoC de CSRF executando mudanca de estado com a sessao da vitima (endpoints
   autenticados por sessao)
3. SQLi ou template injection com oraculo deterministico (erro, timing ou equivalente a
   `7*7`)
4. Documentar a view/serializer/permission class onde o enforcement falhou
5. Mostrar capacidade de admin ou staff obtida a partir de contexto de usuario comum,
   quando aplicavel

### Falsos positivos

- `queryset.filter(user=request.user)` aplicado de forma consistente, inclusive em
  rotas aninhadas
- Permission class de nivel de objeto validando o dono corretamente em todas as acoes
- `DEBUG=False` e paginas de erro genericas, sem vazamento de settings, ja confirmados
- `mark_safe` usado apenas em conteudo confiavel gerado no servidor
- CSRF corretamente aplicado em todos os metodos unsafe autenticados por sessao

### Impacto

- Account takeover via forja de sessao ou envenenamento de reset de senha
- Escalada de privilegio horizontal/vertical via IDOR e mass assignment
- Vazamento de dados via ORM/SQL injection ou campos excessivos no serializer
- Comprometimento do servidor via SSTI, pickle em cache (quando usado) ou SSRF para
  servicos internos

### Dicas de operador

1. ViewSets do DRF costumam proteger `list` e esquecer `destroy` ou rotas customizadas
   com `@action`
2. Verifique subclasses de `APIView` sem `permission_classes` - descuido frequente
3. Teste `?format=` e as respostas HTML da browsable API para CSRF na auth de sessao
4. `django.contrib.admin` usa auth separada - nao suponha que a auth da API cobre o
   admin
5. Compare consumers WebSocket ASGI com as permissions REST do mesmo recurso

### Ferramental

Analise estatica e o caminho mais rapido ate os sinks acima em escopo white-box. O
sandbox traz `python`/`pipx`, `opengrep`, `bandit`, `ast-grep` e `ripgrep`.

- **bandit** (pre-instalado) - linter de seguranca Python; sinaliza `mark_safe`,
  `extra()`, `RawSQL`, `subprocess`, crypto fraca e segredo hardcoded: `bandit -r . -ll`
- **opengrep** (pre-instalado) com as rules Django embarcadas - mais sinal que o
  bandit para bug especifico de framework (`.extra()`, `RawSQL`, `|safe`,
  `csrf_exempt`, `ALLOWED_HOSTS=['*']`):
  `opengrep scan --config /opt/opengrep-rules/python/django --json --quiet .`
- **pip-audit** (PyPA) - scanner de CVE em dependencia para versao conhecida-vulneravel
  de Django/DRF/simplejwt: `pipx install pip-audit && pip-audit -r requirements.txt`
- **ast-grep** (pre-instalado) - grep estrutural rapido para chamada de risco sem rodar
  o SAST completo: `ast-grep run -p 'mark_safe($X)' -l python`

Para o caminho `SECRET_KEY` -> forja de signed-cookie/reset-token descrito em Sessao, o
proprio `django.core.signing` e a "ferramenta": com a chave vazada voce cunha valores
validos de `signing.dumps()` (cookie de sessao, token de reset de senha e RCE de sessao
com backend `PickleSerializer`).

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
