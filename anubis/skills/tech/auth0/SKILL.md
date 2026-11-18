---
name: auth0
description: Teste de segurança de tenant Auth0 cobrindo rules/actions mal configuradas, escalada de scope, bypass de MFA e confusão de token entre aplicações
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/technologies/auth0.md
---

# Auth0

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança de tenant Auth0 cobrindo rules/actions mal configuradas, escalada de scope, bypass de MFA e confusão de token entre aplicações

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Má configuração de Auth0 abre caminho para account takeover, acesso a dados entre tenants e escalada de privilégio por meio de Rules/Actions, configurações frouxas de aplicação, autorização de API fraca e bugs de aceitação de token nas aplicações consumidoras. Teste tanto a configuração do tenant Auth0 quanto a forma como as APIs downstream validam tokens emitidos pelo Auth0.

### Superfície de ataque

**Componentes do Auth0**
- Aplicações: SPA, Regular Web, Native, Machine-to-Machine (M2M)
- APIs (Resource Servers): identifiers, scopes, RBAC, permissions
- Connections: database, social, enterprise (SAML/OIDC)
- Rules (legado) e Actions (post-login, pre-user-registration, credentials exchange)
- Organizations (multi-tenant B2B), roles, permissions
- Universal Login, domínios customizados, scripts de database customizado

**Tipos de token**
- ID Token (OIDC), Access Token (JWT ou opaco), Refresh Token
- Tokens da Management API, tokens de client credentials (M2M)
- PAR, fluxos PKCE para clientes públicos

**Gestão**
- Auth0 Management API (`/api/v2/`)
- Configurações do tenant, attack protection, políticas de MFA, detecção de anomalia
- Logs streaming, hooks, prompts customizados

### Reconhecimento

**Descoberta de tenant**
```
# From app config, JS bundles, mobile apps
domain: tenant.us.auth0.com / tenant.eu.auth0.com / login.customdomain.com
client_id, audience, scope values in authorize URLs
```

**Descoberta OIDC**
```
GET https://TENANT.auth0.com/.well-known/openid-configuration
GET https://TENANT.auth0.com/.well-known/jwks.json
```

**Userinfo autenticado** (exige bearer access token — requisição sem autenticação retorna 401)
```
GET https://TENANT.auth0.com/userinfo
Authorization: Bearer <access_token>
```

**Fingerprint da aplicação**
- Redirecionamento de login para `https://TENANT.auth0.com/authorize?client_id=...`
- `auth0-js`, `@auth0/auth0-spa-js`, `auth0-react` nos bundles de frontend
- Parâmetro `audience` da API nas requisições de token

**Exposição da Management API**
- Credenciais M2M vazadas com os scopes `read:users`, `update:users`, `create:users`
- Management API chamada pelo browser (má configuração de CORS)

### Vulnerabilidades-chave

#### Configuração da aplicação

**Más configurações de Callback URL / Origin**
- Allowed Callback URLs com wildcard ou amplas demais: `https://app.com/*`, `http://localhost:*`
- Allowed Logout URLs, Web Origins, origens CORS permissivas demais
- Sequestro de custom scheme em app nativo (`com.app://callback`)

**Configurações de token**
- ID Token usado como access token de API (confusão de audience/scope)
- Rotação de refresh token desabilitada; TTL longo demais
- Downgrade do algoritmo de assinatura quando RS256 não é exigido downstream

#### Autorização de API (Resource Server)

**Ausência de enforcement de scope/RBAC**
- API aceita qualquer access token válido sem a claim `scope` ou `permissions` exigida
- RBAC habilitado no Auth0 mas a API não chama `/userinfo` nem valida o array `permissions`
- `audience` errada aceita — token da App A funciona na API da App B

**Teste:**
```
# Token for audience A used against API B
Authorization: Bearer <token_with_audience_A>
```

#### Abuso de Rules e Actions

**Injeção em Rule/Action post-login**
- Rules que adicionam claims com base em metadata de usuário não validada:
  ```javascript
  user.app_metadata.role = 'admin'  // if user can set app_metadata via signup/API
  ```
- Manipulação de `context.authorization` em Actions
- Segredos no código da Rule expostos a admins do tenant ou via vazamento da Management API

**Actions de signup / registro**
- `pre-user-registration` que não bloqueia e-mail descartável nem auto-atribuição de role
- Vinculação de conta via conexão social sem e-mail verificado → account takeover

#### Organizations (multi-tenancy B2B)

- Falta de validação de `org_id` na API — usuário da Org A acessa dados da Org B
- Fluxos de convite aceitando domínios de e-mail do atacante
- Membership da organização não revalidada após troca de role

#### Bypass de MFA

- MFA não exigido na Management API nem em aplicações de alto risco
- Cookie de remember-browser pula o step-up em ações sensíveis
- Desafio de MFA só no Universal Login, mas a API aceita tokens de password-grant sem MFA
- Códigos de recuperação / força bruta nos endpoints de enrollment

#### Vetores de account takeover

- Link de reset de senha não invalidado após o uso; tokens de reset previsíveis
- Verificação de e-mail não exigida antes de ações sensíveis
- Troca de senha sem re-auth nem MFA
- Vinculação do IdP social do atacante à conta da vítima (mesmo e-mail, não verificado)

#### Management API

- App M2M com scopes excessivos: `delete:users`, `update:users_app_metadata`
- Token da Management API no JavaScript de frontend ou no app mobile
- Rate limiting ausente em enumeração de `/api/v2/users`

#### Scripts de database customizado

- Script de login customizado com SQL injection na busca de username
- Script `get_user` devolvendo campos de perfil em excesso
- Scripts com credenciais hardcoded ou hashing fraco

### Técnicas avançadas

**Confusão de token entre aplicações**
- Mesmo `client_secret` reutilizado entre ambientes (dev/prod)
- Múltiplas APIs compartilhando chaves de assinatura sem validação de `aud`

**Resource Owner Password Grant (se habilitado)**
- Grant legado habilitado — username/password direto no token endpoint, pulando o MFA do Universal Login

**Impersonation / delegação**
- Recursos de `act_as` ou delegação mal configurados (recursos legados em tenants antigos)

### Metodologia de teste

1. **Extraia a config do tenant** — Domain, client_id, audience, scopes a partir do app
2. **Matriz de callback/origin** — Faça fuzz nas Allowed Callback URLs e Web Origins
3. **Validação de token** — Troque audiences, remova scopes, tokens expirados, chaves de assinatura erradas
4. **Fronteira de org** — Dois usuários de orgs distintas acessando recursos org-scoped um do outro
5. **Política de MFA** — Ações sensíveis sem step-up; caminhos de API que pulam o MFA
6. **Management API** — Cace credenciais M2M vazadas; teste as fronteiras de scope
7. **Rules/Actions** — Rastreie injeção de claim a partir de `user_metadata` / `app_metadata`

### Validação

1. Demonstre account takeover ou acesso cross-org com abuso de token/callback/metadata
2. Mostre a API aceitando token sem o scope/permission/audience exigido
3. PoC de bypass de MFA em fluxo protegido da aplicação
4. Documente a causa raiz na configuração do Auth0 (Rule, config da Application, RBAC da API)
5. Entregue a cadeia authorize → callback → requisição à API com evidência

### Falsos positivos

- A validação de Callback URL rejeita todas as tentativas de fuzz de forma consistente
- A API valida `aud`, `iss`, `scope`/`permissions` em toda requisição
- MFA exigido via Action do Auth0 em todo login para apps sensíveis
- `app_metadata` gravável só por admin via Management API, não pelo signup do usuário
- O recurso Organizations vincula corretamente `org_id` no token e a API exige isso

### Impacto

- Account takeover completo em todas as aplicações conectadas ao Auth0
- Vazamento de dados entre tenants em implantações B2B com orgs
- Escalada de privilégio via injeção de metadata/claim em Rules
- Enumeração/modificação massiva de usuários por abuso da Management API

### Dicas de campo

1. Sempre capture a URL de authorize completa — `audience` e `scope` revelam os alvos de API
2. Decodifique o JWT do access token — confira as claims `permissions`, `scope`, `org_id`, `https://.../roles`
3. Teste tenants de dev/stage separadamente — as regras de callback costumam ser mais fracas
4. Combine com as skills `oauth` e `authentication_jwt` para testar a camada de fluxo/token
5. Credenciais M2M da Management API em logs de CI são de alto valor — procure no GitHub, buckets, artefatos

### Resumo

A segurança do Auth0 abrange a configuração do tenant (callbacks, MFA, Rules) e a validação de token nas APIs downstream (`aud`, `scope`, `permissions`, `org_id`). Um Universal Login perfeitamente configurado falha se a API aceita tokens sem exigir o modelo de autorização do Auth0.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
