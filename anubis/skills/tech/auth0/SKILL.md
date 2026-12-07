---
name: auth0
description: Segurança de tenant Auth0 - Rules/Actions mal configuradas, escalada de scope, bypass de MFA e confusão de token entre aplicações
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Auth0

> Só opere dentro do escopo e das regras de engajamento carregados em
> ``anubis.guard``. Qualquer alvo que não esteja explicitamente in-scope
> está fora: nesse caso, pare antes de tocar em qualquer coisa.

## Quando usar
Puxe esta skill quando o alvo delega identidade ao Auth0. A avaliação tem dois planos que andam juntos e precisam ser atacados em paralelo: de um lado a configuração do tenant (callbacks, políticas de MFA, Rules/Actions, Organizations); do outro, a forma como cada API downstream valida os tokens que o Auth0 emite. Um Universal Login blindado não serve de nada se o Resource Server a jusante aceita token sem reaplicar o modelo de autorização - e, na prática, é nessa segunda camada que a maioria dos furos aparece.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Tenant mal configurado se traduz direto em account takeover, acesso cross-tenant e escalada de privilégio. Os vetores recorrentes: Rules/Actions que confiam em metadata controlável, configs de aplicação frouxas, autorização fraca no Resource Server e bugs de aceitação de token nas aplicações que consomem o Auth0. Trabalhe a superfície inteira, não só a tela de login.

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

**Descoberta de tenant** - o tenant vaza sozinho: minere os app configs, os bundles JS e os apps mobile:
```
# From app config, JS bundles, mobile apps
domain: tenant.us.auth0.com / tenant.eu.auth0.com / login.customdomain.com
client_id, audience, scope values in authorize URLs
```
Com domínio customizado, confirme qual tenant real está por trás comparando o `iss` do token com o host do `authorize`.

**Descoberta OIDC** - o discovery document entrega os endpoints (`token_endpoint`, `authorization_endpoint`, `jwks_uri`, grants e algoritmos suportados) sem pedir nada:
```
GET https://TENANT.auth0.com/.well-known/openid-configuration
GET https://TENANT.auth0.com/.well-known/jwks.json
```

**Userinfo** (precisa de bearer access token; sem auth retorna 401)
```
GET https://TENANT.auth0.com/userinfo
Authorization: Bearer <access_token>
```

**Fingerprint da aplicação** - o redirect de login aponta para `https://TENANT.auth0.com/authorize?client_id=...`; nos bundles aparecem as libs `auth0-js`/`@auth0/auth0-spa-js`/`auth0-react`; e o parâmetro `audience` nas requisições ao token endpoint diz qual API o client está mirando. Guarde essa `audience`: ela é o nome do Resource Server que você vai testar depois.

**Exposição da Management API** - procure credencial M2M vazada com scopes do tipo `read:users`/`update:users`/`create:users`, ou a própria Management API sendo chamada pelo browser por causa de CORS mal configurado. Credencial de Management API é a joia da coroa do tenant: com ela você lê e edita qualquer usuário.

### Vulnerabilidades-chave

#### Configuração da aplicação

- **Callback/Origin frouxos**: Allowed Callback URLs com wildcard ou amplas demais (`https://app.com/*`, `http://localhost:*`), Allowed Logout URLs, Web Origins e CORS permissivos, e sequestro de custom scheme em app nativo (`com.app://callback`). Cada entrada permissiva é um ponto onde o `code`/token pode ser redirecionado para fora.
- **Configuração de token**: ID Token usado como access token de API (confusão clássica de audience/scope), rotação de refresh token desligada ou TTL exagerado, e downgrade do algoritmo de assinatura quando o downstream não exige RS256.

#### Autorização de API (Resource Server)

- A API aceita qualquer access token válido sem exigir a claim `scope`/`permissions` esperada - token de um fluxo serve em endpoint que devia pedir permissão específica.
- RBAC ligado no Auth0, mas a API nunca consulta `/userinfo` nem valida o array `permissions` que o Auth0 injeta no token.
- `audience` errada aceita: token emitido para a App A passa na API da App B.

```
# Token for audience A used against API B
Authorization: Bearer <token_with_audience_A>
```

#### Rules e Actions

Injeção em post-login a partir de metadata não validada:
```javascript
user.app_metadata.role = 'admin'  // if user can set app_metadata via signup/API
```
O ponto é: se o usuário consegue gravar `app_metadata` (pelo signup ou por uma API própria) e uma Rule/Action copia esse valor para uma claim de autorização, o privilégio vem de graça. Some a isso: manipulação de `context.authorization` dentro de Actions, e segredos embutidos no código da Rule que ficam visíveis para admins do tenant ou vazam junto com a Management API. Nas Actions de signup, revise a `pre-user-registration` que não barra e-mail descartável nem auto-atribuição de role, e a vinculação de conta via social connection sem e-mail verificado - esta última vira account takeover direto.

#### Organizations (B2B multi-tenant)

- API sem validação de `org_id`: usuário da Org A alcança dados da Org B porque o backend confia no token sem amarrar a organização.
- Fluxo de convite aceitando domínios de e-mail do atacante.
- Membership não revalidada depois de troca de role, deixando janela com permissão antiga.

#### Bypass de MFA

- MFA não exigido na Management API nem nos apps de alto risco.
- Cookie de remember-browser pulando o step-up em ações sensíveis.
- Desafio presente só no Universal Login enquanto a API aceita token de password-grant sem MFA.
- Força bruta ou abuso de códigos de recuperação nos endpoints de enrollment.

#### Account takeover

- Link de reset de senha não invalidado depois do uso; token de reset previsível.
- Verificação de e-mail dispensada antes de ações sensíveis.
- Troca de senha sem re-auth nem MFA.
- Vinculação do IdP social do atacante à conta da vítima (mesmo e-mail, não verificado) - account linking é um dos caminhos mais limpos de ATO no Auth0.

#### Management API

- App M2M com scopes excessivos (`delete:users`, `update:users_app_metadata`).
- Token da Management API caindo no frontend JS ou no app mobile.
- Ausência de rate limiting na enumeração de `/api/v2/users`.

#### Scripts de database customizado

- Login customizado com SQL injection na busca de username.
- `get_user` devolvendo campos de perfil em excesso.
- Scripts com credencial hardcoded ou hashing fraco.

### Técnicas avançadas

- **Confusão de token entre apps**: mesmo `client_secret` reaproveitado entre dev/prod; várias APIs compartilhando chave de assinatura sem validar `aud`. Token de um ambiente vira chave mestra do outro.
- **Resource Owner Password Grant** (se habilitado): grant legado que leva username/password direto ao token endpoint, pulando o MFA do Universal Login inteiro.
- **Impersonation/delegação**: recursos de `act_as` ou delegação mal configurados, resquício de tenant antigo.

### Metodologia de teste

1. **Config do tenant** - extraia domain, client_id, audience e scopes do app.
2. **Callback/origin** - faça fuzz nas Allowed Callback URLs e Web Origins procurando redirect aberto.
3. **Validação de token** - troque audiences, remova scopes, use token expirado e chave de assinatura errada; veja o que a API ainda aceita.
4. **Fronteira de org** - dois usuários de orgs distintas tentando recursos org-scoped um do outro.
5. **MFA** - ações sensíveis sem step-up; caminhos de API que pulam o MFA do Universal Login.
6. **Management API** - cace credencial M2M vazada e teste as fronteiras de scope de cada token.
7. **Rules/Actions** - rastreie injeção de claim a partir de `user_metadata`/`app_metadata` até a decisão de autorização.

### Validação

1. Demonstre account takeover ou acesso cross-org via abuso de token/callback/metadata.
2. Mostre a API aceitando token sem o scope/permission/audience exigido.
3. PoC de bypass de MFA num fluxo que deveria estar protegido.
4. Documente a causa raiz na config do Auth0 (a Rule, a config da Application ou o RBAC da API específicos).
5. Entregue a cadeia completa authorize -> callback -> requisição à API, com evidência em cada salto.

### Falsos positivos

- A validação de Callback URL rejeita todo fuzz de forma consistente.
- A API valida `aud`, `iss` e `scope`/`permissions` em toda requisição.
- MFA exigido via Action em todo login dos apps sensíveis.
- `app_metadata` gravável só por admin via Management API, nunca pelo signup.
- Organizations vincula `org_id` no token corretamente e a API exige esse vínculo.

### Impacto

- Account takeover em todas as aplicações conectadas ao Auth0.
- Vazamento cross-tenant em deployments B2B com Organizations.
- Escalada de privilégio por injeção de metadata/claim em Rules/Actions.
- Enumeração ou modificação em massa de usuários via Management API.

### Dicas de campo

1. Capture sempre a URL de authorize completa: `audience` e `scope` revelam os alvos de API.
2. Decodifique o access token e confira `permissions`, `scope`, `org_id` e a claim de roles namespaced (`https://.../roles`).
3. Teste tenants de dev/stage à parte - as regras de callback costumam ser mais frouxas lá do que em produção.
4. Combine com as skills `oauth` e `authentication_jwt` para cobrir a camada de fluxo e de token.
5. Credencial M2M da Management API em log de CI é ouro - procure no GitHub, em buckets e em artefatos de build.

### Resumo

A segurança do Auth0 mora em duas camadas: a config do tenant (callbacks, MFA, Rules/Actions) e a validação de token nas APIs downstream (`aud`, `scope`, `permissions`, `org_id`). Teste as duas. Uma delas limpa nunca compensa a outra, e o furo quase sempre está na que você ainda não olhou.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
