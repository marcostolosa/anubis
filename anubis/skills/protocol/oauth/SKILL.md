---
name: oauth
description: Teste de seguranca de OAuth 2.0 e OIDC - manipulacao de redirect URI, vazamento e injecao de authorization code, state/nonce, bypass de PKCE, autenticacao de cliente e confusao de token.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# OAuth 2.0 / OIDC

> Opere somente com autorizacao. Tudo aqui vale apenas dentro do escopo e da RoE
> carregados em ``anubis.guard``. Tocou em alvo fora de escopo, pare na hora.

## Quando usar
Use quando o alvo faz login via OAuth 2.0 ou OIDC. Falha nesses fluxos quase nunca
e pequena: ela desemboca direto em account takeover, roubo de token e confusao de
token entre clientes. A postura certa e tratar todo redirect, todo identificador
de cliente e toda troca de token como fronteira de autorizacao, nunca como mera
conveniencia de UX.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### O que compoe a superficie
- **Fluxos**: authorization code (com/sem PKCE), implicit (legado), hybrid,
  device authorization, client credentials, rotacao de refresh token,
  introspection e revocation.
- **Endpoints**: `/authorize`, `/token`, `/userinfo`, `/introspect`, `/revoke`,
  `/logout`, `/.well-known/openid-configuration`, `/jwks.json` e registro
  dinamico de cliente, se habilitado.
- **Tokens**: authorization code, access, refresh e ID token; formato opaco
  versus JWT; reference token versus JWT autocontido.
- **Clientes**: publicos (SPA, mobile) versus confidenciais (server-side);
  multiplos redirect URIs, casamento por wildcard/pattern, custom URI scheme.

### Recon
Comece descobrindo a configuracao publicada:

```
GET /.well-known/openid-configuration
GET /oauth2/.well-known/openid-configuration
GET /.well-known/oauth-authorization-server
```

De la, extraia `authorization_endpoint`, `token_endpoint`,
`registration_endpoint`, `response_types`, `code_challenge_methods_supported`,
`grant_types_supported`. Em seguida enumere o cliente: `client_id`, redirect URI e
scope aparecem em bundle JS, config de APK/IPA e repo GitHub; e aproveite cada
mensagem de erro como dica de validacao ("invalid redirect_uri", "unregistered
client" dizem exatamente onde o validador aperta).

### Falhas centrais

**Redirect URI**
- Cadeia de open redirect: padrao permissivo (so prefixo de path, wildcard de
  subdominio) explorado com append de path, fragmento, injecao de query, truque
  com `@`, barra encodada e backslash:
  ```
  https://app.com/callback.evil.com
  https://app.com/callback%2f..%2f@evil.com
  https://app.com/callback?next=https://evil.com
  com.app://callback   (mobile custom scheme)
  ```
- Bypass de validacao: barra final, caixa, porta, downgrade de scheme,
  diferenca de normalizacao entre o validador do IdP e a app que consome,
  poluicao do `redirect_uri` (primeiro ou ultimo vence), wildcard de subdominio
  (`*.app.com` -> registre `attacker.app.com` ou ache subdominio dangling).

**Authorization code**
- Vazamento: code em fragmento de URL, Referer, historico do browser, log de
  servidor ou analytics; replay antes do vencimento; falta de uso unico.
- Injecao/mix-up: atacante inicia o fluxo e a vitima conclui o login entregando o
  code no redirect do atacante; troca de `client_id` entre as etapas authorize e
  token; falta de binding do `redirect_uri` no token endpoint.

**State, nonce e PKCE**
- `state` ausente/previsivel/reutilizavel -> CSRF no login (session fixation,
  account linking); `nonce` ausente no OIDC -> injecao/replay de ID token;
  `state` nao vinculado a sessao nem ao verifier do PKCE.
- PKCE: downgrade de `code_challenge_method` (aceitar `plain` no lugar de `S256`),
  PKCE nao exigido em cliente publico, `code_verifier` nao validado ou comparado
  com matching fraco, code emitido sem challenge e token endpoint aceitando
  qualquer verifier.

**Autenticacao de cliente**
- Cliente publico abusado: token endpoint aceitando request sem `client_secret`
  para cliente confidencial, auth so por `client_id`, registro dinamico com
  redirect URI do atacante.
- Vazamento de secret: hardcoded em app mobile/SPA/repo publico, ou aceito em
  query string e registrado em access log.

**Escopo, token e OIDC**
- Escalada de escopo: pedir `admin`/`offline_access`/`openid profile email` alem
  do necessario e o servidor concede tudo.
- Refresh token sem rotacao ou com reuso nao detectado -> acesso persistente;
  access token aceito entre servicos (falta de binding de audience/resource);
  introspection devolvendo `active:true` sem auth no endpoint.
- OIDC: ID token aceito como access token (confusao de token); `acr`/`amr`/
  `auth_time` nao validados para step-up; userinfo devolvendo PII sem o scope
  correspondente; colisao de `sub` entre issuers quando `iss` nao e validado.

### Tecnicas avancadas
- **Referer**: embuta o redirect autorizado como subrecurso numa pagina do
  atacante e colha o `code` do Referer se a policy permitir.
- **Device flow**: polling no `device_code` com code adivinhado (rate limit em
  geral lento); usuario aprovando um login de dispositivo iniciado pelo atacante.
- **Account linking**: login OAuth vinculando a identidade do IdP do atacante a
  conta local da vitima sem re-auth; colisao de email entre provedores.

### Como testar
1. Mapeie todos os grant types, clientes e redirect URIs em uso.
2. Fuzze a validacao de `redirect_uri` com encoding e truque de parser por
   cliente.
3. Inicie OAuth sem `state` e troque de sessao no meio do fluxo (CSRF).
4. Faca replay de code com verifier errado/ausente e downgrade do challenge
   method.
5. Troque code/token entre clientes e teste aceitacao cross-audience.
6. Teste mobile/deep link: custom scheme, tarefa filter, hijacking de universal
   link.

### O que vale como prova
- Roubo de code ou token via manipulacao de redirect ou vazamento por Referer.
- Account takeover ou acesso a recurso da vitima com a sessao OAuth do atacante.
- CSRF: vitima concluindo o login na sessao vinculada ao atacante (sem bypass da
  UI de consentimento quando aplicavel).
- A lacuna exata de validacao documentada (binding de redirect, PKCE, state,
  audience) e a cadeia completa authorize -> callback -> token com antes/depois.

### Falsos positivos
- Redirect URI rejeitada de forma consistente em toda tentativa de bypass.
- Cliente publico exigindo PKCE S256 com validacao estrita do verifier.
- `state`/`nonce` aplicados e vinculados (o teste de CSRF falha como esperado).
- Audience/issuer do token validados no resource server.
- Custom scheme exigindo prova de posse do app (app link Android/iOS verificado).

### Impacto
Account takeover completo por roubo de code/token, acesso persistente por roubo
de refresh token, acesso cross-tenant/cross-client por confusao de token e
exposicao de PII por claim vazado em userinfo ou ID token.

### Dicas de operador
1. Capture sempre a cadeia completa de redirect, incluindo os 302 intermediarios.
2. Compare o binding de parametro entre a etapa authorize e a etapa token
   (`redirect_uri`, `client_id`, PKCE).
3. Teste cliente web e mobile - as regras de validacao costumam divergir.
4. Cheque logout/revocation: o token pode seguir valido depois do "logout".
5. Encadeie com open redirect ou XSS no `redirect_uri` legitimo para exfiltrar
   code.

### Ferramental
O sandbox traz **jwt_tool** (clonado em `/home/pentester/tools/jwt_tool`) e
`curl`, e isso ja cobre o lado de token do OAuth/OIDC.

- **jwt_tool** (ticarpi) inspeciona e adultera ID token / JWT access token:
  `alg:none`, confusao de chave HS256/RS256, injecao de `kid`, edicao de claim
  (`sub`, `aud`, `iss`, `exp`):
  ```
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN>                    # decode/inspect
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X a               # alg:none
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X k -pk pub.pem   # confusao RS256->HS256
  ```
- **curl** conduz a cadeia authorize -> callback -> token na mao, para voce
  controlar cada parametro (`redirect_uri`, `client_id`, `state`, PKCE
  `code_challenge`/`code_verifier`) e testar os casos de binding/downgrade acima.

Humanos costumam usar a extensao SSO **EsPReSSO** (RUB-NDS) do Burp so para
visualizar o fluxo; como ela e apenas GUI, prefira `curl` + `jwt_tool` manuais
no sandbox.

### Resumo
A seguranca de OAuth se apoia em quatro pilares: binding estrito de redirect URI,
state/nonce que ninguem adivinha, PKCE em cliente publico e validacao consistente
de audience. Qualquer folga na cadeia authorize-to-token e um account takeover
esperando para acontecer.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
