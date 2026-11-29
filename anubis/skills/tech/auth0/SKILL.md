---
name: auth0
description: Segurança de tenant Auth0 - Rules/Actions mal configuradas, escalada de scope, bypass de MFA e confusão de token entre aplicações
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Auth0

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo usa Auth0 como identity provider. Dois planos importam juntos: a configuração do tenant (callbacks, MFA, Rules/Actions, Organizations) e a forma como as APIs downstream validam os tokens que o Auth0 emite. Um Universal Login impecável não salva nada se a API aceita token sem exigir o modelo de autorização do Auth0.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Má configuração de Auth0 abre account takeover, acesso cross-tenant e escalada de privilégio por Rules/Actions, configs frouxas de aplicação, authz de API fraca e bugs de aceitação de token nas aplicações consumidoras.

### Superfície de ataque

**Componentes do tenant**
- Aplicações: SPA, Regular Web, Native, Machine-to-Machine (M2M)
- APIs (Resource Servers): identifiers, scopes, RBAC, permissions
- Connections: database, social, enterprise (SAML/OIDC)
- Rules (legado) e Actions (post-login, pre-user-registration, credentials exchange)
- Organizations (B2B multi-tenant), roles, permissions
- Universal Login, domínios customizados, scripts de database customizado

**Tokens**
- ID Token (OIDC), Access Token (JWT ou opaco), Refresh Token
- Tokens da Management API, tokens de client credentials (M2M)
- PAR, fluxos PKCE para clients públicos

**Gestão**
- Management API (`/api/v2/`), configs do tenant, attack protection, políticas de MFA, detecção de anomalia, log streaming, hooks e prompts customizados

### Reconhecimento

**Descoberta de tenant** - saia dos app configs, bundles JS e apps mobile:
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

**Userinfo** (precisa de bearer access token; sem auth retorna 401)
```
GET https://TENANT.auth0.com/userinfo
Authorization: Bearer <access_token>
```

**Fingerprint da aplicação** - redirect de login para `https://TENANT.auth0.com/authorize?client_id=...`, as libs `auth0-js`/`@auth0/auth0-spa-js`/`auth0-react` nos bundles, e o parâmetro `audience` nas requisições de token.

**Exposição da Management API** - credenciais M2M vazadas com scopes como `read:users`/`update:users`/`create:users`, ou a Management API chamada pelo browser por CORS mal configurado.

### Vulnerabilidades-chave

#### Configuração da aplicação

- **Callback/Origin frouxos**: Allowed Callback URLs com wildcard ou amplas demais (`https://app.com/*`, `http://localhost:*`), Allowed Logout URLs, Web Origins e CORS permissivos, sequestro de custom scheme em app nativo (`com.app://callback`).
- **Configuração de token**: ID Token usado como access token de API (confusão de audience/scope), rotação de refresh token desligada ou TTL exagerado, downgrade do algoritmo de assinatura quando RS256 não é exigido downstream.

#### Autorização de API (Resource Server)

- A API aceita qualquer access token válido sem a claim `scope`/`permissions` exigida.
- RBAC habilitado no Auth0, mas a API não consulta `/userinfo` nem valida o array `permissions`.
- `audience` errada aceita: token da App A funciona na API da App B.

```
# Token for audience A used against API B
Authorization: Bearer <token_with_audience_A>
```

#### Rules e Actions

Injeção em post-login a partir de metadata não validada:
```javascript
user.app_metadata.role = 'admin'  // if user can set app_metadata via signup/API
```
Também: manipulação de `context.authorization` em Actions, e segredos embutidos no código da Rule expostos a admins do tenant ou por vazamento da Management API. Nas Actions de signup, procure `pre-user-registration` que não barra e-mail descartável nem auto-atribuição de role, e vinculação de conta via social connection sem e-mail verificado (vira account takeover).

#### Organizations (B2B multi-tenant)

- API sem validação de `org_id`: usuário da Org A alcança dados da Org B.
- Fluxo de convite aceitando domínios de e-mail do atacante.
- Membership não revalidada após troca de role.

#### Bypass de MFA

- MFA não exigido na Management API nem em apps de alto risco.
- Cookie de remember-browser pulando o step-up em ações sensíveis.
- Desafio só no Universal Login enquanto a API aceita tokens de password-grant sem MFA.
- Força bruta ou códigos de recuperação nos endpoints de enrollment.

#### Account takeover

- Link de reset de senha não invalidado após o uso; token de reset previsível.
- Verificação de e-mail dispensada antes de ações sensíveis.
- Troca de senha sem re-auth nem MFA.
- Vinculação do IdP social do atacante à conta da vítima (mesmo e-mail, não verificado).

#### Management API

- App M2M com scopes excessivos (`delete:users`, `update:users_app_metadata`).
- Token da Management API no frontend JS ou no app mobile.
- Ausência de rate limiting na enumeração de `/api/v2/users`.

#### Scripts de database customizado

- Login customizado com SQL injection na busca de username.
- `get_user` devolvendo campos de perfil em excesso.
- Scripts com credencial hardcoded ou hashing fraco.

### Técnicas avançadas

- **Confusão de token entre apps**: mesmo `client_secret` reaproveitado entre dev/prod; várias APIs compartilhando chave de assinatura sem validar `aud`.
- **Resource Owner Password Grant** (se habilitado): grant legado que leva username/password direto ao token endpoint, pulando o MFA do Universal Login.
- **Impersonation/delegação**: recursos de `act_as` ou delegação mal configurados (coisa de tenant antigo).

### Metodologia de teste

1. **Config do tenant** - extraia domain, client_id, audience e scopes do app.
2. **Callback/origin** - faça fuzz nas Allowed Callback URLs e Web Origins.
3. **Validação de token** - troque audiences, remova scopes, use tokens expirados e chaves de assinatura erradas.
4. **Fronteira de org** - dois usuários de orgs distintas tentando recursos org-scoped um do outro.
5. **MFA** - ações sensíveis sem step-up; caminhos de API que pulam o MFA.
6. **Management API** - cace credenciais M2M vazadas e teste as fronteiras de scope.
7. **Rules/Actions** - rastreie injeção de claim a partir de `user_metadata`/`app_metadata`.

### Validação

1. Demonstre account takeover ou acesso cross-org via abuso de token/callback/metadata.
2. Mostre a API aceitando token sem o scope/permission/audience exigido.
3. PoC de bypass de MFA num fluxo protegido.
4. Documente a causa raiz na config do Auth0 (Rule, config da Application, RBAC da API).
5. Entregue a cadeia authorize → callback → requisição à API com evidência.

### Falsos positivos

- A validação de Callback URL rejeita todo fuzz de forma consistente.
- A API valida `aud`, `iss` e `scope`/`permissions` em toda requisição.
- MFA exigido via Action em todo login dos apps sensíveis.
- `app_metadata` gravável só por admin via Management API, nunca pelo signup.
- Organizations vincula `org_id` no token corretamente e a API exige esse vínculo.

### Impacto

- Account takeover em todas as aplicações conectadas ao Auth0.
- Vazamento cross-tenant em deployments B2B com orgs.
- Escalada de privilégio por injeção de metadata/claim em Rules.
- Enumeração ou modificação em massa de usuários via Management API.

### Dicas de campo

1. Capture sempre a URL de authorize completa: `audience` e `scope` revelam os alvos de API.
2. Decodifique o access token e confira `permissions`, `scope`, `org_id` e `https://.../roles`.
3. Teste tenants de dev/stage à parte - as regras de callback costumam ser mais fracas.
4. Combine com as skills `oauth` e `authentication_jwt` para a camada de fluxo/token.
5. Credencial M2M da Management API em log de CI é ouro - procure no GitHub, em buckets e em artefatos.

### Resumo

A segurança do Auth0 vive em duas camadas: a config do tenant (callbacks, MFA, Rules) e a validação de token nas APIs downstream (`aud`, `scope`, `permissions`, `org_id`). Teste as duas - uma delas limpa não compensa a outra.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
