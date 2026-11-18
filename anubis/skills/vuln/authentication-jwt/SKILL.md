---
name: authentication-jwt
description: Teste de segurança de JWT e OIDC cobrindo forja de token, confusão de algoritmo e manipulação de claims
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/authentication_jwt.md
---

# Autenticação / JWT / OIDC

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança de JWT e OIDC cobrindo forja de token, confusão de algoritmo e manipulação de claims

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Falhas de JWT/OIDC frequentemente habilitam forja de token, confusão de token, aceitação entre serviços e account takeover duradouro. Não confie em headers, claims nem na opacidade do token sem validação estrita amarrada a issuer, audience, chave e contexto.

### Superfície de ataque

- Autenticação web/mobile/API usando JWT (JWS/JWE) e OIDC/OAuth2
- Access token vs ID token, refresh tokens, fluxos device/PKCE/Backchannel
- Verificação first-party e em microsserviços, gateways e distribuição de JWKS

### Reconhecimento

#### Endpoints

- Well-known: `/.well-known/openid-configuration`, `/oauth2/.well-known/openid-configuration`
- Chaves: `/jwks.json`, endpoints de rotação de chave, JWKS por tenant
- Auth: `/authorize`, `/token`, `/introspect`, `/revoke`, `/logout`, endpoints de device code
- App: `/login`, `/callback`, `/refresh`, `/me`, `/session`, `/impersonate`

#### Características do token

- Headers: `{"alg":"RS256","kid":"...","typ":"JWT","jku":"...","x5u":"...","jwk":{...}}`
- Claims: `{"iss":"...","aud":"...","azp":"...","sub":"user","scope":"...","exp":...,"nbf":...,"iat":...}`
- Formatos: JWS (assinado), JWE (cifrado). Observe a opção de payload não codificado (`"b64":false`) e os headers críticos (`"crit"`)

### Vulnerabilidades-chave

#### Verificação de assinatura

- Confusão RS256→HS256: troque o alg para HS256 e use a chave pública RSA como segredo HMAC se o algoritmo não estiver pinado
- Aceitação do algoritmo "none": defina `"alg":"none"` e descarte a assinatura se as bibliotecas aceitarem
- Maleabilidade/mau uso de ECDSA: configurações fracas de verificação que aceitam assinaturas não canônicas

#### Manipulação de header

- **Injeção de kid**: path traversal `../../../../keys/prod.key`, injeção SQL/comando/template na busca da chave, ou apontar para arquivos legíveis por todos
- **Abuso de jku/x5u**: hospede a cadeia JWKS/X509 controlada pelo atacante; se não houver pinning/allowlist, o servidor busca e confia nas chaves do atacante
- **Injeção de header jwk**: embuta o JWK do atacante no header; algumas bibliotecas preferem o JWK inline às chaves configuradas no servidor
- **SSRF via busca remota de chave**: explore o fetch da URL de JWKS para alcançar hosts internos

#### Problemas de chave e cache

- TTL de cache de JWKS e rollover de chave: aceitar chaves obsoletas; explorar janelas de rotação; falta de pinning de kid → aceitar qualquer kty/alg correspondente
- Ambientes mistos: mesmos segredos em dev/stage/prod; reuso de chave entre tenants ou serviços
- Fallbacks: verificação bem-sucedida quando o kid não é encontrado, tentando todas as chaves ou nenhuma (bugs de implementação)

#### Lacunas na validação de claims

- iss/aud/azp não aplicados: reuso de token entre serviços; aceitar tokens de qualquer issuer ou com audience errada
- scope/roles totalmente confiados do token: o servidor não rederiva a autorização; inflação de privilégio via edição de claims quando a checagem de assinatura é fraca
- exp/nbf/iat não aplicados ou tolerância grande de clock skew; aceitar tokens expirados há muito tempo ou ainda não válidos
- typ/cty não aplicados: aceitar ID token onde era exigido access token (confusão de token)

#### Confusão de token e OIDC

- Troca entre access e ID token: usar ID token contra APIs quando elas só verificam assinatura e não audience/typ
- Mix-up de OIDC: confusão de redirect_uri e de client fazendo tokens do Client A serem resgatados no Client B
- Downgrades de PKCE: ausência da exigência de S256; aceitar code_verifier plain ou ausente
- Fraquezas de state/nonce: previsível ou ausente → CSRF/interceptação lógica do login
- Fluxos Device/Backchannel: códigos e tokens aceitos por clients ou serviços não previstos

#### Refresh e sessão

- Rotação de refresh token não aplicada: reutilizar o refresh token antigo indefinidamente; sem detecção de reuso
- JWTs de vida longa sem revogação: acesso persistente após logout
- Session fixation: vincular novos tokens a identificadores de sessão ou cookies controlados pelo atacante

#### Transporte e armazenamento

- Token em localStorage/sessionStorage: suscetível a exfiltração via XSS; trade-offs entre cookie e header com SameSite/CSRF
- CORS inseguro: origens wildcard com requisições credenciadas expõem tokens e respostas protegidas
- TLS e flags de cookie: falta de Secure/HttpOnly; ausência de mTLS ou de binding DPoP/"cnf" permite replay a partir de outro dispositivo

### Técnicas avançadas

#### Microsserviços e gateways

- Mismatch de audience: serviços internos verificam a assinatura mas ignoram aud → aceitam tokens destinados a outros serviços
- Confiança em header: edge ou gateway injeta X-User-Id; o backend confia nele mais que nas claims do token
- Consumidores assíncronos: workers processam mensagens com bearer tokens mas pulam a verificação no replay

#### Casos de borda de JWS

- Payload não codificado (b64=false) com header crit: bibliotecas erram os caminhos de verificação
- Erros de ordem de verificação em JWT aninhado (JWT-in-JWT); token externo aceito enquanto as claims internas são ignoradas

### Contextos especiais

#### Mobile

- Bugs de deep-link/redirect vazam codes/tokens; bridges de WebView inseguras expõem tokens
- Token armazenado em arquivos em texto claro/SQLite/Keychain/SharedPrefs; acessível por backup/adb

#### Federação SSO

- Trust mal configurado entre múltiplos IdPs/SPs, metadados misturados ou chaves obsoletas levam à aceitação de tokens estrangeiros

### Encadeamento de ataques

- XSS → roubo de token → replay entre serviços com checagem fraca de audience
- SSRF → buscar JWKS privado → assinar tokens aceitos por serviços internos
- Envenenamento de Host header → envenenamento de redirect_uri do OIDC → captura de code
- IDOR em endpoints de sessões/impersonation → emitir tokens para outros usuários

### Metodologia de teste

1. **Inventariar issuers/consumers** - Identity providers, API gateways, serviços, clients mobile/web
2. **Capturar tokens** - Access e ID tokens para vários papéis; anote header, claims, assinatura
3. **Mapear endpoints de verificação** - `/.well-known`, `/jwks.json`
4. **Montar matriz** - Tipo de token × Audience × Serviço; tente o uso cruzado
5. **Mutar componentes** - Headers (alg, kid, jku/x5u/jwk), claims (iss/aud/azp/sub/exp), assinaturas
6. **Verificar enforcement** - O que é de fato checado vs assumido

### Validação

1. Mostre aceitação de token forjado ou fora de contexto (alg errado, audience/issuer errado, ou JWKS assinado pelo atacante)
2. Demonstre confusão entre access token e ID token em uma API
3. Prove reuso de refresh token sem detecção de rotação nem revogação
4. Confirme abuso de header (kid/jku/x5u/jwk) levando à seleção de chave sob controle do atacante
5. Forneça evidência de owner vs non-owner com requisições idênticas que diferem apenas no contexto do token

### Falsos positivos

- Token rejeitado por enforcement estrito de audience/issuer
- Pinning de chave com allowlist de JWKS e validação TLS
- Tokens de vida curta com rotação e revogação no logout
- ID token não aceito por APIs que exigem access token

### Impacto

- Account takeover e persistência durável de sessão
- Escalada de privilégio via manipulação de claims ou aceitação entre serviços
- Acesso a dados cross-tenant ou cross-application
- Emissão de tokens por chaves ou endpoints controlados pelo atacante

### Dicas de campo

1. Pine a verificação em issuer e audience; registre e compare os conjuntos de claims entre serviços
2. Tente RS256→HS256 e "none" primeiro apenas se o pinning de algoritmo não estiver claro; caso contrário foque no controle de chave via header (kid/jku/x5u/jwk)
3. Teste reuso de token em todos os serviços; muitos backends só checam a assinatura, não audience/typ
4. Explore cache de JWKS e corridas de rotação; tente chaves aposentadas e fallbacks de kid ausente
5. Exercite fluxos OIDC com variantes de PKCE/state/nonce e clients misturados; procure mix-up
6. Tente a ausência de DPoP/mTLS para replicar tokens a partir de dispositivos diferentes
7. Trate o refresh como superfície própria: rotação, detecção de reuso e escopo de audience
8. Valide todo caminho de aceitação: gateway, serviço, worker, WebSocket e gRPC
9. Prefira PoCs mínimos que mostrem com clareza a aceitação fora de contexto e o acesso durável
10. Na dúvida, assuma que a verificação difere por stack (mobile vs web vs gateway) e teste cada uma

### Ferramental

- `jwt_tool -t <url> -rh "Authorization: Bearer <token>" -M at` executa a
  matriz completa de ataques (alg=none, confusão RS→HS, injeção de kid, edição
  de claims) e reporta quais mutações o servidor ainda aceita.
- `jwt_tool <token> -C -d <wordlist>` faz brute-force de segredos HMAC quando
  há assinatura da família HS em uso.
- Use `jwt_tool` para emitir um token sob uma chave que você controla assim que
  encontrar um caminho de aceitação (kid/jku/x5u/jwk), depois replique via
  `repeat_request`.

### Resumo

A verificação precisa amarrar o token ao issuer, audience, chave e contexto de client corretos em todo caminho de aceitação. Qualquer binding ausente habilita forja ou confusão.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
