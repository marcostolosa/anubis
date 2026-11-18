---
name: oauth
description: Teste de segurança em fluxos OAuth 2.0 e OIDC cobrindo manipulação de redirect, vazamento de token, bypass de PKCE e má configuração de cliente
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/protocols/oauth.md
---

# OAuth 2.0 / OIDC

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança em fluxos OAuth 2.0 e OIDC cobrindo manipulação de redirect, vazamento de token, bypass de PKCE e má configuração de cliente

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Falhas em OAuth e OIDC costumam abrir caminho para account takeover, roubo de token e confusão de token entre clientes. Trate cada redirect, identificador de cliente e troca de token como fronteira de autorização - não como camada de conveniência.

### Superfície de ataque

**Fluxos**
- Authorization code (com/sem PKCE)
- Implicit (legado), hybrid, device authorization, client credentials
- Rotação de refresh token, token introspection, revocation

**Endpoints**
- `/authorize`, `/token`, `/userinfo`, `/introspect`, `/revoke`, `/logout`
- `/.well-known/openid-configuration`, `/jwks.json`
- Registro dinâmico de cliente (se habilitado)

**Tipos de token**
- Authorization codes, access tokens, refresh tokens, ID tokens
- Formatos opacos vs JWT; reference tokens vs JWTs autocontidos

**Tipos de cliente**
- Clientes públicos (SPAs, mobile) vs confidenciais (server-side)
- Múltiplos redirect URIs, casamento por wildcard/pattern, custom URI schemes

### Reconhecimento

**Descoberta**
```
GET /.well-known/openid-configuration
GET /oauth2/.well-known/openid-configuration
GET /.well-known/oauth-authorization-server
```

Extraia: `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `response_types` suportados, `code_challenge_methods_supported`, `grant_types_supported`.

**Enumeração de cliente**
- Inspecione bundles JS, configs de APK/IPA mobile e repos GitHub em busca de `client_id`, redirect URIs e scopes
- Cheque mensagens de erro por dicas de validação de cliente ("invalid redirect_uri", "unregistered client")

### Vulnerabilidades centrais

#### Manipulação de redirect URI

**Cadeias de open redirect**
- Registre ou adivinhe padrões de redirect permissivos: `https://app.com/callback`, apenas prefixo de path, wildcards de subdomínio
- Teste: append de path, fragmentos, injeção de query, truques com `@`, barras encodadas, variantes com backslash

```
https://app.com/callback.evil.com
https://app.com/callback%2f..%2f@evil.com
https://app.com/callback?next=https://evil.com
com.app://callback  (mobile custom scheme)
```

**Bypass de validação de redirect URI**
- Barra final, caixa, porta, downgrade de scheme (`http` vs `https`)
- Diferenças de normalização de path entre o validador do IdP e a aplicação que consome
- Poluição do parâmetro `redirect_uri` (o primeiro ou o último vence)
- Aceitação de wildcard de subdomínio: `*.app.com` → registre `attacker.app.com` ou ache um subdomínio dangling

#### Problemas com authorization code

**Vazamento de code**
- Codes em fragmentos de URL, headers Referer, histórico do browser, logs de servidor, analytics
- Replay de code antes do vencimento; falta de enforcement de uso único
- Code enviado para o redirect_uri errado quando o binding é fraco

**Injeção de code / Mix-Up**
- Atacante inicia o fluxo, vítima conclui o login, code é entregue no redirect do atacante
- Ataque mix-up: trocar `client_id` entre as etapas authorize e token
- Falta de binding de `redirect_uri` no token endpoint

#### State e nonce

- `state` ausente, previsível ou reutilizável → CSRF no login OAuth (session fixation, account linking)
- `nonce` ausente no OIDC → injeção/replay de ID token
- `state` não vinculado à sessão do cliente ou ao verifier do PKCE

#### Bypass de PKCE

- Downgrade de `code_challenge_method`: aceitar `plain` em vez de `S256`
- Falta de exigência de PKCE em clientes públicos
- `code_verifier` não validado ou comparado case-insensitive com matching fraco
- Authorization code emitido sem challenge, token endpoint aceita qualquer verifier

#### Autenticação de cliente

**Abuso de cliente público**
- Token endpoint aceita requisições sem `client_secret` para clientes confidenciais
- Auth só por `client_id` nos endpoints de token/introspection
- Registro dinâmico com redirect URIs controladas pelo atacante

**Vazamento de secret**
- Secrets hardcoded em apps mobile, SPAs ou repos públicos
- `client_secret` aceito em query string ou registrado em access logs

#### Problemas de escopo e token

- Escalada de escopo: pedir `admin`/`offline_access`/`openid profile email` além da necessidade do app; servidor concede todos os escopos pedidos
- Refresh token não rotacionado ou reuso não detectado → acesso persistente
- Access token aceito entre serviços (falta de binding de audience/resource)
- Token introspection devolve `active:true` sem auth adequada no endpoint de introspection

#### Especificidades de OpenID Connect

- ID token aceito como access token em resource servers (confusão de token)
- `acr`, `amr`, `auth_time` não validados para requisitos de step-up
- Endpoint userinfo devolve PII sem escopo de access token correspondente
- Colisão de `sub` entre issuers quando `iss` não é validado

### Técnicas avançadas

**Vazamento via Referer**
- Embute o redirect autorizado como subrecurso numa página do atacante; colha o `code` do Referer se a policy permitir

**Abuso de device flow**
- Faça polling no endpoint `device_code` com codes adivinhados; os rate limits costumam ser lentos
- Usuário aprova um login de dispositivo iniciado pelo atacante

**Account linking**
- Login OAuth vincula a identidade do IdP do atacante à conta local da vítima sem re-auth
- Colisão de email: mesmo email vindo de provedores IdP diferentes

### Metodologia de teste

1. **Mapear fluxos** - Identifique todos os grant types, clientes e redirect URIs em uso
2. **Matriz de redirect** - Para cada cliente, fuzze a validação de redirect_uri com encoding e truques de parser
3. **CSRF** - Inicie OAuth sem `state`; troque sessões no meio do fluxo
4. **PKCE** - Replay de codes com verifier errado/ausente; faça downgrade do challenge method
5. **Troca de token** - Troque codes/tokens entre clientes; teste aceitação cross-audience
6. **Mobile/deep links** - Custom schemes, intent filters, hijacking de universal links

### Validação

1. Demonstre o roubo de authorization code ou token via manipulação de redirect ou vazamento por Referer
2. Mostre account takeover ou acesso a recursos da vítima com a sessão OAuth do atacante
3. Prove o CSRF: vítima conclui o login na sessão vinculada ao atacante sem bypass da UI de consentimento quando aplicável
4. Documente a lacuna exata de validação (binding de redirect, PKCE, state, audience)
5. Entregue a cadeia completa authorize → callback → token request com evidência de antes/depois

### Falsos positivos

- Redirect URI rejeitada de forma consistente em todas as tentativas de bypass
- Cliente público exige corretamente PKCE S256 com validação estrita do verifier
- `state`/`nonce` aplicados e vinculados; o teste de CSRF falha como esperado
- Audience/issuer do token validados corretamente no resource server
- Redirects de custom scheme exigem prova de posse do app (Android/iOS app links verificados)

### Impacto

- Account takeover completo via roubo de authorization codes ou tokens
- Acesso persistente por roubo de refresh token
- Acesso a dados entre tenants ou entre clientes via confusão de token
- Exposição de PII por vazamento de claims no userinfo ou no ID token

### Dicas de operador

1. Sempre capture a cadeia completa de redirect, incluindo os 302 intermediários
2. Compare o binding de parâmetros entre a etapa authorize e a etapa token (`redirect_uri`, `client_id`, PKCE)
3. Teste clientes web e mobile - as regras de validação costumam divergir
4. Cheque logout/revocation - tokens podem continuar válidos depois do "logout"
5. Encadeie com open redirect ou XSS no redirect_uri legítimo para exfiltrar codes

### Ferramental

O sandbox traz **jwt_tool** (já clonado em `/home/pentester/tools/jwt_tool`) e `curl` - o suficiente para o lado de token do OAuth/OIDC.

- **jwt_tool** (ticarpi) - inspeciona e adultera ID tokens / JWT access tokens: `alg:none`, confusão de chave `HS256`/`RS256`, injeção de `kid`, edição de claim (`sub`, `aud`, `iss`, `exp`):
  ```
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN>                    # decode/inspect
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X a               # alg:none
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X k -pk pub.pem   # RS256->HS256 confusion
  ```
- **curl** - conduza a cadeia authorize → callback → token na mão para controlar cada parâmetro (`redirect_uri`, `client_id`, `state`, PKCE `code_challenge`/`code_verifier`) e testar os casos de binding/downgrade acima.

Humanos costumam usar a extensão SSO **EsPReSSO** (RUB-NDS) do Burp para visualizar o fluxo; ela é só GUI, então prefira `curl` + `jwt_tool` manuais dentro do sandbox.

### Resumo

A segurança de OAuth depende de binding estrito de redirect URI, state/nonce não adivinháveis, PKCE para clientes públicos e validação consistente de audience do token. Qualquer lacuna na cadeia authorize-to-token é account takeover em potencial.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
