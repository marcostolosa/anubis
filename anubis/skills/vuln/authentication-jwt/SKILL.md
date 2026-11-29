---
name: authentication-jwt
description: Segurança de JWT e OIDC - forja de token, confusão de algoritmo e manipulação de claims
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Autenticação / JWT / OIDC

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo autentica com JWT (JWS/JWE) ou OIDC/OAuth2. Falha aqui costuma habilitar forja de token, confusão entre tipos de token, aceitação entre serviços e account takeover duradouro. A regra: não confie em header, claim nem na opacidade do token sem validação estrita amarrada a issuer, audience, chave e contexto.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A verificação precisa amarrar o token ao issuer, audience, chave e contexto de client corretos em todo caminho de aceitação. Qualquer binding ausente habilita forja ou confusão.

### Superfície de ataque

- Autenticação web/mobile/API com JWT (JWS/JWE) e OIDC/OAuth2.
- Access token vs ID token, refresh token, fluxos device/PKCE/Backchannel.
- Verificação first-party e em microsserviços, gateways e distribuição de JWKS.

### Reconhecimento

Endpoints: well-known (`/.well-known/openid-configuration`, `/oauth2/.well-known/openid-configuration`); chaves (`/jwks.json`, endpoints de rotação de chave, JWKS por tenant); auth (`/authorize`, `/token`, `/introspect`, `/revoke`, `/logout`, device code); app (`/login`, `/callback`, `/refresh`, `/me`, `/session`, `/impersonate`).

Características do token: headers `{"alg":"RS256","kid":"...","typ":"JWT","jku":"...","x5u":"...","jwk":{...}}`; claims `{"iss":"...","aud":"...","azp":"...","sub":"user","scope":"...","exp":...,"nbf":...,"iat":...}`; formatos JWS (assinado) e JWE (cifrado), atento à opção de payload não codificado (`"b64":false`) e aos headers críticos (`"crit"`).

### Vulnerabilidades-chave

#### Verificação de assinatura

- Confusão RS256→HS256: troque o alg para HS256 e use a chave pública RSA como segredo HMAC quando o algoritmo não está pinado.
- `"alg":"none"`: descarte a assinatura quando a lib aceita.
- Maleabilidade/mau uso de ECDSA: configuração fraca que aceita assinatura não canônica.

#### Manipulação de header

- **Injeção de kid**: path traversal `../../../../keys/prod.key`, injeção de SQL/comando/template na busca da chave, ou apontar para arquivo legível por todos.
- **Abuso de jku/x5u**: hospede a cadeia JWKS/X509 do atacante; sem pinning/allowlist, o servidor busca e confia nas chaves do atacante.
- **Injeção de jwk**: embuta o JWK do atacante no header; algumas libs preferem o JWK inline às chaves configuradas.
- **SSRF via busca remota de chave**: abuse do fetch da URL de JWKS para alcançar host interno.

#### Chave e cache

- TTL de cache de JWKS e rollover: aceitar chave obsoleta, explorar janela de rotação, falta de pinning de kid aceitando qualquer kty/alg correspondente.
- Ambiente misto: mesmo segredo em dev/stage/prod; reuso de chave entre tenants ou serviços.
- Fallback: verificação que passa quando o kid não é encontrado, tentando todas as chaves ou nenhuma (bug de implementação).

#### Validação de claims

- iss/aud/azp não aplicados: reuso de token entre serviços; aceitar token de qualquer issuer ou com audience errada.
- scope/roles confiados cegamente do token: o servidor não rederiva a autorização; inflação de privilégio por edição de claim quando a checagem de assinatura é fraca.
- exp/nbf/iat não aplicados ou com clock skew generoso: aceitar token expirado ou ainda não válido.
- typ/cty não aplicados: aceitar ID token onde se exigia access token (confusão de token).

#### Confusão de token e OIDC

- Access vs ID token: usar ID token contra API quando ela só verifica assinatura, não audience/typ.
- Mix-up de OIDC: confusão de redirect_uri e de client fazendo token do Client A ser resgatado no Client B.
- Downgrade de PKCE: ausência de exigência de S256; aceitar code_verifier plain ou ausente.
- state/nonce fracos: previsível ou ausente, levando a CSRF/interceptação lógica do login.
- Device/Backchannel: código e token aceitos por client ou serviço não previstos.

#### Refresh e sessão

- Rotação de refresh token não aplicada: reusar o refresh antigo indefinidamente, sem detecção de reuso.
- JWT de vida longa sem revogação: acesso persistente após logout.
- Session fixation: vincular token novo a identificador de sessão ou cookie controlado pelo atacante.

#### Transporte e armazenamento

- Token em localStorage/sessionStorage: exfiltração via XSS; trade-offs entre cookie e header com SameSite/CSRF.
- CORS inseguro: origem wildcard com requisição credenciada expondo token e resposta protegida.
- TLS e flags de cookie: falta de Secure/HttpOnly; ausência de mTLS ou binding DPoP/`cnf` permitindo replay de outro dispositivo.

### Técnicas avançadas

**Microsserviços e gateways** - mismatch de audience (serviço interno verifica assinatura mas ignora aud, aceitando token de outro serviço); confiança em header (edge/gateway injeta X-User-Id e o backend confia nele mais que nas claims); consumidor assíncrono (worker processa mensagem com bearer token mas pula a verificação no replay).

**Casos de borda de JWS** - payload não codificado (b64=false) com header crit errando os caminhos de verificação; ordem de verificação em JWT aninhado (JWT-in-JWT), com o token externo aceito enquanto as claims internas são ignoradas.

### Contextos especiais

- **Mobile**: bug de deep-link/redirect vazando code/token; bridge de WebView insegura expondo token; token em texto claro/SQLite/Keychain/SharedPrefs, acessível por backup/adb.
- **Federação SSO**: trust mal configurado entre IdPs/SPs, metadado misturado ou chave obsoleta levando à aceitação de token estrangeiro.

### Encadeamento de ataques

- XSS → roubo de token → replay entre serviços com checagem fraca de audience.
- SSRF → buscar JWKS privado → assinar token aceito por serviços internos.
- Envenenamento de Host header → envenenamento de redirect_uri do OIDC → captura de code.
- IDOR em endpoint de sessão/impersonation → emitir token para outros usuários.

### Metodologia de teste

1. **Inventarie issuers/consumers** - identity providers, API gateways, serviços, clients mobile/web.
2. **Capture tokens** - access e ID para vários papéis; anote header, claims, assinatura.
3. **Mapeie endpoints de verificação** - `/.well-known`, `/jwks.json`.
4. **Monte a matriz** - Tipo de token × Audience × Serviço; tente o uso cruzado.
5. **Mute componentes** - headers (alg, kid, jku/x5u/jwk), claims (iss/aud/azp/sub/exp), assinaturas.
6. **Verifique enforcement** - o que é de fato checado vs apenas assumido.

### Validação

1. Mostre aceitação de token forjado ou fora de contexto (alg errado, audience/issuer errado, JWKS assinado pelo atacante).
2. Demonstre confusão entre access token e ID token numa API.
3. Prove reuso de refresh token sem detecção de rotação nem revogação.
4. Confirme abuso de header (kid/jku/x5u/jwk) levando à seleção de chave sob controle do atacante.
5. Entregue evidência de owner vs non-owner com requisições idênticas que diferem só no contexto do token.

### Falsos positivos

- Token rejeitado por enforcement estrito de audience/issuer.
- Pinning de chave com allowlist de JWKS e validação TLS.
- Token de vida curta com rotação e revogação no logout.
- ID token não aceito por API que exige access token.

### Impacto

- Account takeover e persistência durável de sessão.
- Escalada de privilégio por manipulação de claim ou aceitação entre serviços.
- Acesso a dado cross-tenant ou cross-application.
- Emissão de token por chave ou endpoint controlado pelo atacante.

### Dicas de campo

1. Pine a verificação em issuer e audience; registre e compare os conjuntos de claim entre serviços.
2. Tente RS256→HS256 e `none` primeiro só se o pinning de algoritmo não estiver claro; senão, foque no controle de chave via header (kid/jku/x5u/jwk).
3. Teste reuso de token em todos os serviços; muito backend só checa assinatura, não audience/typ.
4. Explore cache de JWKS e corrida de rotação; tente chave aposentada e fallback de kid ausente.
5. Exercite fluxos OIDC com variantes de PKCE/state/nonce e clients misturados, procurando mix-up.
6. Tente a ausência de DPoP/mTLS para replicar token de dispositivo diferente.
7. Trate o refresh como superfície própria: rotação, detecção de reuso e escopo de audience.
8. Valide todo caminho de aceitação: gateway, serviço, worker, WebSocket e gRPC.
9. Prefira PoC mínimo que mostre com clareza a aceitação fora de contexto e o acesso durável.
10. Na dúvida, assuma que a verificação difere por stack (mobile vs web vs gateway) e teste cada uma.

### Ferramental

- `jwt_tool -t <url> -rh "Authorization: Bearer <token>" -M at` roda a matriz completa de ataques (alg=none, confusão RS→HS, injeção de kid, edição de claim) e reporta quais mutações o servidor ainda aceita.
- `jwt_tool <token> -C -d <wordlist>` faz brute-force de segredo HMAC quando há assinatura da família HS.
- Use `jwt_tool` para emitir um token sob uma chave sua assim que achar um caminho de aceitação (kid/jku/x5u/jwk), depois replique via `repeat_request`.

### Resumo

Toda verificação precisa amarrar o token ao issuer, audience, chave e contexto de client corretos em cada caminho de aceitação. Qualquer binding ausente abre forja ou confusão.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
