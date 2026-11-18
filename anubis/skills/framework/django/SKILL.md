---
name: django
description: Playbook de teste de segurança para aplicações Django, cobrindo injeção via ORM, brechas de middleware, falhas de auth/sessão e problemas de template
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/frameworks/django.md
---

# Django

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Playbook de teste de segurança para aplicações Django, cobrindo injeção via ORM, brechas de middleware, falhas de auth/sessão e problemas de template

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança em aplicações web Django e APIs Django REST Framework (DRF). Foco em uso indevido de ORM/query raw, ordem de middleware, brechas em permission classes e configuração de sessão/auth em views, admin e channels.

### Superfície de ataque

**Componentes centrais**
- Roteamento de URL (`urls.py`), views baseadas em classe e em função, pilha de middleware
- ORM (filtros de QuerySet), SQL raw, `extra()`, `RawSQL`, annotations
- Templates (Django template language, Jinja2 se configurado)
- Forms, ModelForms, serializers (DRF)

**Autenticação**
- Session framework, `AuthenticationMiddleware`, `@login_required`, `permission_classes` do DRF
- Token auth, JWT (djangorestframework-simplejwt), integrações OAuth
- Django admin (`/admin/`), flags staff/superuser

**Deploy**
- Exposição de `DEBUG=True`, `ALLOWED_HOSTS`, vazamento de `SECRET_KEY`
- Serving de static/media, reverse proxies, ASGI (Channels, Daphne, Uvicorn)

### Alvos de alto valor

- `/admin/` — brute force, credential stuffing, IDOR em objetos do admin
- Endpoints de API com permission classes misturadas entre ViewSets
- Upload de arquivo (`FileField`, `ImageField`), import/export (django-import-export)
- Endpoints de busca/filtro usando `filter()`, objetos `Q` ou SQL raw
- Reset de senha, verificação de e-mail, tokens de convite
- Consumers WebSocket (Django Channels) com auth mais fraca que o equivalente HTTP
- Disparos de task Celery aceitando IDs de usuário sem checagem de dono

### Reconhecimento

**Fingerprint**
```
curl -I https://target/ -H "Cookie: sessionid=test"
# X-Frame-Options, Set-Cookie (sessionid, csrftoken), header Server
GET /admin/login/
GET /api/  /api/v1/  /swagger/  /api/schema/
```

**Vazamento de settings (com `DEBUG=True` ou mal configurado)**
- Página de debug amarela expõe `SECRET_KEY`, credenciais de banco, apps instalados
- `/static/`, páginas de erro com stack trace revelando caminhos e queries ORM

**OpenAPI / DRF**
```
GET /api/schema/
GET /swagger.json
```
Mapeie endpoints, classes de autenticação e permission classes por rota.

### Vulnerabilidades principais

#### Autenticação e autorização

**Brechas em permission class**
- ViewSet com `list` protegido, mas `retrieve`/`update` sem `permission_classes`
- Permissions customizadas que checam autenticação e não checam dono do objeto (IDOR)
- `@api_view` sem permissions explícitas herdando defaults permissivos
- Ações de admin ou management commands customizados sem checagem de staff

**Problemas de sessão**
- `SESSION_COOKIE_SECURE=False` em sites HTTPS; `HttpOnly` ausente
- Session fixation se a session key não rotaciona no login
- `SECRET_KEY` fraca ou vazada → forja de cookies de sessão (`django.contrib.sessions.backends.signed_cookies`)

**JWT (simplejwt)**
- Confusão RS256→HS256 se o pinning de algoritmo estiver mal configurado
- Ausência de blacklist de `user_id`/`token` no logout
- Rotação de refresh token não forçada

#### Injeção

**SQL injection via ORM**
Padrões vulneráveis (mais comuns em código legado):
```python
User.objects.raw(f"SELECT * FROM auth_user WHERE username = '{user_input}'")
User.objects.extra(where=[f"username = '{user_input}'"])
```
Teste: `' OR 1=1 --`, payloads time-based, sintaxe específica do banco.

**Filter backends do DRF**
- `django-filter` com exposição insegura de campos: `?username__icontains=` em colunas não previstas
- Injeção de ordenação via `?ordering=` se faltar whitelist de campos

**Template injection**
Templates Django escapam por padrão; o risco sobe com:
```python
mark_safe(user_input)
|safe filter in templates
Template(user_input).render(...)  # SSTI if user controls template source
```
Backend Jinja2 sem autoescape: `{{7*7}}`, gadgets de RCE se o sandbox estiver mal configurado.

#### CSRF

- `@csrf_exempt` em views que mudam estado
- Autenticação por sessão no DRF sem enforcement de CSRF em métodos unsafe
- Cookie CSRF não definido (`CSRF_USE_SESSIONS`, origens confiáveis mal configuradas)
- `CSRF_TRUSTED_ORIGINS` amplo demais

**Teste:** POST cross-origin com o cookie de sessão da vítima; endpoints JSON com auth de sessão.

#### IDOR e mass assignment

**Serializers do DRF**
- `fields = '__all__'` expondo `is_staff`, `is_superuser`, `role`, `balance`
- `read_only_fields` ausente em campos sensíveis de ModelSerializer
- Escritas aninhadas atualizando foreign keys entre tenants

**Permissions em nível de objeto**
- `get_object()` sem filtrar o queryset por request.user
- Views genéricas com `queryset = Model.objects.all()` e permissions fracas

#### Manipulação de arquivo

- `MEDIA_ROOT` servido direto em DEBUG ou via nginx mal configurado
- Path traversal em views customizadas de download usando caminhos fornecidos pelo usuário
- Uploads SVG/HTML servidos com `Content-Type` que habilita XSS
- Falta de validação de tamanho/tipo no upload

#### SSRF

- `requests.get(user_url)` em webhooks, preview, features de import
- Tasks Celery buscando URLs de usuário server-side
- Teste loopback, IPs de metadata, cadeias de redirect

#### Host header / reset de senha

- `ALLOWED_HOSTS = ['*']` ou padrões de subdomínio permissivos
- E-mails de reset de senha montados a partir do header `Host` → links de reset envenenados
- Cache poisoning via header Host não chaveado em páginas cacheadas

#### Django admin

- Caminho `/admin/` padrão com credenciais fracas
- Overrides de `has_add_permission` / `has_change_permission` com bugs de lógica
- ModelAdmin expondo campos sensíveis em list_display ou export

#### Channels / WebSocket

- Consumer aceita conexão sem paridade de sessão/auth com o HTTP
- Nome de grupo derivado de input do usuário → inscrição nos canais de outros usuários
- Falta de validação de origin no handshake WebSocket

### Técnicas de bypass

- Content negotiation: JSON vs form data batendo em parser/permission paths diferentes
- Override de método HTTP ou rota com trailing slash levando a outra view
- Parameter pollution: campos `id` duplicados na query e no body
- Race em transições de estado (resgate de cupom, inventário) via requisições paralelas
- API versionada (`/api/v1/` vs `/api/v2/`) com auth mais fraca na versão antiga

### Metodologia de teste

1. **Mapear superfície** — URLs, schema DRF, admin, caminhos static/media
2. **Matriz de auth** — não autenticado/usuário/staff para cada endpoint e método
3. **Dono do objeto** — trocar IDs entre duas contas de usuário em toda rota CRUD
4. **Auditoria de serializer** — identificar campos sensíveis graváveis e relações aninhadas
5. **Ordem de middleware** — confirmar que auth roda antes da lógica de negócio; checar CSRF nas APIs de sessão
6. **Paridade de channel** — mesma autorização nas ações WebSocket que nos equivalentes REST
7. **Revisão de settings (white-box)** — DEBUG, ALLOWED_HOSTS, SECRET_KEY, flags de sessão/cookie

### Validação

1. Requisições lado a lado provando acesso não autorizado (IDOR, escalada de privilégio)
2. PoC de CSRF executando mudança de estado com a sessão da vítima (para endpoints autenticados por sessão)
3. SQLi/template injection com oráculo determinístico (erro, timing ou equivalente a `7*7`)
4. Documentar view/serializer/permission class onde o enforcement falhou
5. Mostrar capacidade de admin ou staff obtida a partir de contexto de usuário comum, quando aplicável

### Falsos positivos

- `queryset.filter(user=request.user)` aplicado de forma consistente, inclusive em rotas aninhadas
- Permission class de nível de objeto validando corretamente o dono em todas as ações
- `DEBUG=False` e páginas de erro genéricas sem vazamento de settings confirmadas
- `mark_safe` usado apenas em conteúdo confiável gerado no servidor
- CSRF corretamente aplicado em todos os métodos unsafe autenticados por sessão

### Impacto

- Account takeover via forja de sessão ou envenenamento de reset de senha
- Escalada de privilégio horizontal/vertical via IDOR e mass assignment
- Vazamento de dados via ORM/SQL injection ou campos excessivos no serializer
- Comprometimento do servidor via SSTI, pickle em cache (se usado) ou SSRF para serviços internos

### Dicas de operador

1. ViewSets do DRF costumam proteger `list` e esquecer `destroy` ou rotas customizadas com `@action`
2. Verifique subclasses de `APIView` sem `permission_classes` — descuido frequente
3. Teste `?format=` e respostas HTML da browsable API para CSRF na auth de sessão
4. `django.contrib.admin` usa auth separada — não assuma que a auth da API cobre o admin
5. Compare consumers WebSocket ASGI contra as permissions REST do mesmo recurso

### Ferramental

Análise estática é o caminho mais rápido para chegar aos sinks acima em escopo white-box. O sandbox traz `python`/`pipx`, `semgrep`, `bandit`, `ast-grep` e `ripgrep`.

- **bandit** (pré-instalado) — linter de segurança Python; sinaliza `mark_safe`, `extra()`, `RawSQL`, `subprocess`, crypto fraca, segredos hardcoded: `bandit -r . -ll`
- **semgrep** (pré-instalado) com o ruleset Django — mais sinal que bandit para bugs específicos de framework (`.extra()`, `RawSQL`, `|safe`, `csrf_exempt`, `ALLOWED_HOSTS=['*']`): `semgrep --config p/django .`
- **pip-audit** (PyPA) — scanner de CVE em dependências para versões conhecidas-vulneráveis de Django/DRF/simplejwt: `pipx install pip-audit && pip-audit -r requirements.txt`
- **ast-grep** (pré-instalado) — grep estrutural rápido para chamadas de risco sem rodar SAST completo: `ast-grep run -p 'mark_safe($X)' -l python`

Para o caminho `SECRET_KEY` → forja de signed-cookie/reset-token descrito em Problemas de sessão, o próprio `django.core.signing` é a "ferramenta": com a chave vazada você cunha valores válidos de `signing.dumps()` (cookies de sessão, tokens de reset de senha e RCE de sessão com backend `PickleSerializer`).

### Resumo

Os defaults do Django ajudam (middleware de CSRF, auto-escape de template), mas DRF, SQL raw, permissions customizadas e settings de deploy introduzem brechas frequentes. Teste todo endpoint com principais separados por papel e valide o enforcement em nível de objeto nos querysets, não apenas a presença de autenticação.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
