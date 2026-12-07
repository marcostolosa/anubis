---
name: authentication-jwt
description: Segurança de JWT e OIDC - forja de token, confusão de algoritmo, abuso de header de chave e manipulação de claims em todo caminho de aceitação
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Autenticação / JWT / OIDC

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use quando o alvo autentica com JWT (JWS ou JWE) ou com OIDC/OAuth2. Falha nessa camada
abre forja de token, confusão entre tipos de token, aceitação de token entre serviços e
account takeover duradouro, que não cai com troca de senha. A regra de ouro: não confie em
header, em claim nem na opacidade do token sem validação estrita presa a issuer,
audience, chave e contexto de client. Token é entrada do usuário como qualquer outra.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo precisa
  estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé sempre que houver tráfego HTTP. Tenha
  `jwt_tool`, `openssl` e um cliente OAST no ambiente.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). Brute-force
  de segredo HMAC é barulhento, então respeite o budget.

## Procedimento
A verificação precisa amarrar o token ao issuer, audience, chave e contexto de client
corretos em todo caminho de aceitação. Qualquer binding ausente habilita forja ou
confusão. Seu trabalho é achar o caminho de aceitação onde um desses amarrios some.

### Superfície de ataque

- Autenticação web, mobile e API com JWT (JWS/JWE) e OIDC/OAuth2.
- Access token vs ID token, refresh token, fluxos device code, PKCE e CIBA/backchannel.
- Verificação first-party e em microsserviços, gateways e distribuição de JWKS. Cada
  consumidor é um caminho de aceitação separado e pode validar diferente.

### Reconhecimento

Endpoints: well-known (`/.well-known/openid-configuration`,
`/oauth2/.well-known/openid-configuration`); chaves (`/jwks.json`, endpoints de rotação de
chave, JWKS por tenant); auth (`/authorize`, `/token`, `/introspect`, `/revoke`,
`/logout`, device code); app (`/login`, `/callback`, `/refresh`, `/me`, `/session`,
`/impersonate`). O documento well-known entrega `jwks_uri`, `issuer` e os algoritmos
suportados de graça, então leia-o primeiro.

Características do token: headers
`{"alg":"RS256","kid":"...","typ":"JWT","jku":"...","x5u":"...","jwk":{...}}`; claims
`{"iss":"...","aud":"...","azp":"...","sub":"user","scope":"...","exp":...,"nbf":...,"iat":...}`;
formatos JWS (assinado) e JWE (cifrado), de olho na opção de payload não codificado
(`"b64":false`) e nos headers críticos (`"crit"`). Decodifique sempre as três partes antes
de atacar: às vezes o claim que concede privilégio (`"role"`, `"admin":true`, `"groups"`)
já está exposto no payload e a assinatura é o único obstáculo.

### Vulnerabilidades-chave

#### Verificação de assinatura

- Confusão RS256 para HS256: troque o `alg` para HS256 e assine com a chave pública RSA
  (que é pública, você pega no `/jwks.json` ou extrai do certificado TLS com `openssl`)
  usada como segredo HMAC, quando o algoritmo não está pinado. A lib verifica HS256 com a
  "chave" RSA e aceita.
- `"alg":"none"` (e variantes `None`, `NONE`, `nOnE`): remova a assinatura quando a lib
  aceita algoritmo nenhum.
- Maleabilidade ou mau uso de ECDSA: configuração fraca que aceita assinatura não
  canônica, inclusive a CVE do `r=s=0` (psychic signature) em libs Java antigas.

#### Manipulação de header

- **Injeção de kid**: path traversal `../../../../keys/prod.key`, injeção de
  SQL/comando/template na busca da chave (`kid` que vira query), ou apontar para arquivo
  de conteúdo previsível e legível por todos (`/dev/null`, que vira segredo HMAC vazio, ou
  `/proc/sys/kernel/randomize_va_space`).
- **Abuso de jku/x5u**: hospede a cadeia JWKS/X509 do atacante numa URL sua; sem
  pinning/allowlist, o servidor busca e confia nas suas chaves. Teste bypass de allowlist
  com open redirect no host confiável e com truques de parsing de URL (`@`, `#`, host
  duplicado).
- **Injeção de jwk**: embuta o JWK do atacante direto no header; algumas libs preferem o
  JWK inline às chaves configuradas e assinam a confiança no próprio token.
- **SSRF via busca remota de chave**: abuse do fetch da URL de JWKS (jku/x5u) para
  alcançar host interno ou metadata de cloud.

#### Chave e cache

- TTL de cache de JWKS e rollover: aceitar chave obsoleta, explorar a janela de rotação,
  ausência de pinning de kid aceitando qualquer `kty`/`alg` que casar.
- Ambiente misto: mesmo segredo em dev/stage/prod; reuso de chave entre tenants ou
  serviços. Segredo fraco de HS256 cai no `jwt_tool` com wordlist em segundos.
- Fallback: verificação que passa quando o `kid` não é encontrado, porque a lib tenta
  todas as chaves ou nenhuma (bug de implementação clássico).

#### Validação de claims

- `iss`/`aud`/`azp` não aplicados: reuso de token entre serviços; aceitar token de
  qualquer issuer ou com audience errada.
- `scope`/`roles` confiados cegamente do token: o servidor não re-deriva a autorização a
  partir da identidade real; inflação de privilégio por edição de claim quando a checagem
  de assinatura é fraca ou ausente.
- `exp`/`nbf`/`iat` não aplicados ou com clock skew generoso demais: aceitar token
  expirado ou ainda não válido.
- `typ`/`cty` não aplicados: aceitar ID token onde se exigia access token (confusão de
  token).

#### Confusão de token e OIDC

- Access vs ID token: usar ID token contra a API quando ela só confere assinatura e não
  `aud`/`typ`.
- Mix-up de OIDC: confusão de `redirect_uri` e de client fazendo o token do Client A ser
  resgatado no Client B.
- Downgrade de PKCE: ausência de exigência de S256; aceitar `code_verifier` plain ou
  ausente, ou aceitar o code sem verifier nenhum.
- `state`/`nonce` fracos: previsível ou ausente, levando a CSRF e interceptação lógica do
  login (login CSRF, injeção de code).
- Device code e backchannel: código e token aceitos por client ou serviço não previstos.

#### Refresh e sessão

- Rotação de refresh token não aplicada: reusar o refresh antigo indefinidamente, sem
  detecção de reuso (um refresh que ainda vale depois de já ter sido trocado é RTR
  quebrado).
- JWT de vida longa sem revogação: acesso persistente depois do logout, porque logout só
  limpa cookie local e o token continua válido até o `exp`.
- Session fixation: prender token novo a identificador de sessão ou cookie controlado
  pelo atacante.

#### Transporte e armazenamento

- Token em localStorage/sessionStorage: exfiltração via XSS; pese o trade-off entre cookie
  e header, com `SameSite` e CSRF.
- CORS inseguro: origem wildcard combinada com request credenciada expondo token e
  resposta protegida a origem do atacante.
- TLS e flags de cookie: falta de `Secure`/`HttpOnly`; ausência de mTLS ou de binding
  DPoP/`cnf` permitindo replay do token em outro dispositivo.

### Técnicas avançadas

**Microsserviços e gateways**: mismatch de audience (serviço interno confere assinatura
mas ignora `aud`, aceitando token de outro serviço do mesmo emissor); confiança em header
(edge/gateway injeta `X-User-Id` e o backend confia nele acima das claims); consumidor
assíncrono (worker processa mensagem com bearer token mas pula a verificação no replay).

**Casos de borda de JWS**: payload não codificado (`b64=false`) com header `crit` errando
os caminhos de verificação (a lib valida uma coisa e usa outra); ordem de verificação em
JWT aninhado (JWT-in-JWT), com o token externo aceito enquanto as claims internas são
ignoradas. Smuggling de claim duplicada no JSON (`"aud":"bom","aud":"ruim"`) explorando
parser que pega a primeira e validador que pega a última.

### Contextos especiais

- **Mobile**: bug de deep-link/redirect vazando code ou token; bridge de WebView insegura
  expondo token ao JS carregado; token em texto claro no SQLite, Keychain mal configurado
  ou SharedPrefs, acessível por backup ou `adb`.
- **Federação SSO (SAML/OIDC)**: trust mal configurado entre IdPs/SPs, metadado misturado
  ou chave obsoleta levando à aceitação de token estrangeiro.

### Encadeamento de ataques

- XSS resultando em roubo de token resultando em replay entre serviços com checagem fraca
  de audience.
- SSRF resultando em buscar JWKS privado resultando em assinar token aceito por serviços
  internos.
- Envenenamento de Host header resultando em envenenamento de `redirect_uri` do OIDC
  resultando em captura de code.
- IDOR em endpoint de sessão/impersonation resultando em emitir token para outros
  usuários.

### Metodologia de teste

1. **Inventarie issuers e consumers**: identity providers, API gateways, serviços,
   clients mobile e web.
2. **Capture tokens**: access e ID para vários papéis; anote header, claims e assinatura.
3. **Mapeie endpoints de verificação**: `/.well-known`, `/jwks.json`.
4. **Monte a matriz**: Tipo de token x Audience x Serviço; tente o uso cruzado em cada
   célula.
5. **Mute componentes**: headers (`alg`, `kid`, `jku`/`x5u`/`jwk`), claims
   (`iss`/`aud`/`azp`/`sub`/`exp`), assinaturas.
6. **Verifique o enforcement**: o que é de fato checado contra o que é apenas assumido.

### Validação

1. Mostre aceitação de token forjado ou fora de contexto (alg errado, audience ou issuer
   errado, JWKS assinado pelo atacante).
2. Demonstre confusão entre access token e ID token numa API.
3. Prove reuso de refresh token sem detecção de rotação nem revogação.
4. Confirme abuso de header (kid/jku/x5u/jwk) levando à seleção de chave sob controle do
   atacante.
5. Entregue evidência de owner vs non-owner com requests idênticas que diferem só no
   contexto do token.

### Falsos positivos

- Token rejeitado por enforcement estrito de audience/issuer.
- Pinning de chave com allowlist de JWKS e validação TLS.
- Token de vida curta com rotação e revogação no logout.
- ID token não aceito por API que exige access token.

### Impacto

- Account takeover e persistência durável de sessão.
- Escalada de privilégio por manipulação de claim ou aceitação entre serviços.
- Acesso a dado cross-tenant ou cross-application.
- Emissão de token por chave ou endpoint sob controle do atacante.

### Dicas de campo

1. Pine a verificação em issuer e audience; registre e compare os conjuntos de claim
   entre serviços para achar o consumidor permissivo.
2. Tente RS256 para HS256 e `none` primeiro só se o pinning de algoritmo não estiver
   claro; senão, foque no controle de chave via header (kid/jku/x5u/jwk).
3. Teste reuso de token em todos os serviços; muito backend só confere assinatura, não
   audience nem typ.
4. Explore cache de JWKS e corrida de rotação; tente chave aposentada e fallback de kid
   ausente.
5. Exercite fluxos OIDC com variantes de PKCE, state e nonce e clients misturados, caçando
   mix-up.
6. Tente a ausência de DPoP/mTLS para replicar token de dispositivo diferente.
7. Trate o refresh como superfície própria: rotação, detecção de reuso e escopo de
   audience.
8. Valide todo caminho de aceitação: gateway, serviço, worker, WebSocket e gRPC.
9. Prefira PoC mínimo que mostre com clareza a aceitação fora de contexto e o acesso
   durável.
10. Na dúvida, assuma que a verificação difere por stack (mobile vs web vs gateway) e
    teste cada uma de forma isolada.

### Ferramental

- `jwt_tool -t <url> -rh "Authorization: Bearer <token>" -M at` roda a matriz completa de
  ataque (alg=none, confusão RS para HS, injeção de kid, edição de claim) e reporta quais
  mutações o servidor ainda aceita.
- `jwt_tool <token> -C -d <wordlist>` faz brute-force de segredo HMAC quando a assinatura
  é da família HS. `rockyou.txt` pega a maioria dos segredos fracos.
- Use `jwt_tool` para emitir um token sob chave sua assim que achar um caminho de
  aceitação (kid/jku/x5u/jwk), depois replique via `repeat_request`.
- Para confusão RS para HS na unha: extraia a pública com
  `openssl s_client -connect host:443 | openssl x509 -pubkey -noout > pub.pem` e assine o
  token HS256 usando `pub.pem` como segredo.

### Resumo

Toda verificação precisa amarrar o token ao issuer, audience, chave e contexto de client
corretos em cada caminho de aceitação. Qualquer binding ausente abre forja ou confusão.

## Evidência a capturar
- Request e response HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS,
classificação OWASP e evidência vinculada.
