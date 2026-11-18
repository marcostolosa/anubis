---
name: csrf
description: Teste de CSRF cobrindo bypass de token, cookies SameSite, configurações erradas de CORS e abuso de requests que mudam estado
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/csrf.md
---

# CSRF

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de CSRF cobrindo bypass de token, cookies SameSite, configurações erradas de CORS e abuso de requests que mudam estado

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Cross-site request forgery abusa da autoridade ambiente (cookies, HTTP auth) entre origens. Não dependa só de CORS; imponha tokens não reutilizáveis e checagem estrita de origem para toda mudança de estado.

### Superfície de ataque

**Tipos de sessão**
- Web apps com sessão baseada em cookie e HTTP auth
- JSON/REST, GraphQL (GET/persisted queries), endpoints de upload de arquivo

**Fluxos de autenticação**
- login/logout, troca de senha/email, toggles de MFA

**OAuth/OIDC**
- endpoints de authorize, token, logout, disconnect/connect

### Alvos de alto valor

- Mudanças de credencial e perfil (email/senha/telefone)
- Pagamento e movimentação de dinheiro, mudança de assinatura/plano
- Geração de API key/secret, rotação de PAT, chaves SSH
- Habilitar/desabilitar 2FA/TOTP; backup codes; device trust
- Conectar/desconectar OAuth; logout; exclusão de conta
- Ações de admin/staff e fluxos de impersonation
- Uploads/exclusões de arquivo; mudanças de controle de acesso

### Reconhecimento

#### Sessão e cookies

- Inspecione cookies: HttpOnly, Secure, SameSite (Strict/Lax/None)
- Lax permite cookies em GET cross-site de topo; None exige Secure
- Determine se são usados headers Authorization ou bearer tokens (geralmente não propensos a CSRF) em vez de cookies (propensos a CSRF)

#### Checagens de token e header

- Localize tokens anti-CSRF (inputs hidden, meta tags, headers customizados)
- Teste remoção, reuso entre requests, reuso entre sessões, binding a método/path
- Verifique se o servidor checa Origin e/ou Referer nas mudanças de estado
- Teste valores nulos/ausentes e cross-origin

#### Método e Content-Types

- Confirme se GET, HEAD ou OPTIONS realizam mudanças de estado
- Tente content-types simples para evitar preflight: `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`
- Sonde parsers que convertem automaticamente bodies `text/plain` ou form-encoded em JSON

#### Perfil de CORS

- Identifique `Access-Control-Allow-Origin` e `-Credentials`
- CORS permissivo demais não corrige CSRF e pode transformar CSRF em exfiltração de dados
- Teste diferenças de CORS por endpoint; comportamento de preflight vs request simples pode divergir

### Vulnerabilidades-chave

#### CSRF por navegação

- Form com auto-submit para a origem alvo; funciona quando os cookies são enviados e não há checagem de token/origem
- Navegação GET de topo pode disparar estado se o servidor usa GET de forma errada ou liga ações a callbacks GET

#### CSRF com content-type simples

- POSTs `application/x-www-form-urlencoded` e `multipart/form-data` não exigem preflight
- bodies de formulário `text/plain` podem passar pelos validadores e ser parseados server-side

#### CSRF em JSON

- Se o servidor parseia JSON a partir de bodies `text/plain` ou form-encoded, monte parâmetros para reconstruir o JSON
- Alguns frameworks aceitam chaves JSON via campos de formulário (ex.: `data[foo]=bar`) ou tratam chaves duplicadas de forma leniente

#### CSRF de login/logout

- Force logout para limpar os tokens de CSRF, depois encadeie login CSRF para prender a vítima na conta do atacante
- Login CSRF: envie as credenciais do atacante para o browser da vítima; ações posteriores ocorrem na conta do atacante

#### Fluxos OAuth/OIDC

- Abuse de endpoints authorize/logout alcançáveis via GET ou POST de formulário sem checagem de origem
- Explore SameSite relaxado em navegações de topo
- Open redirects ou validação frouxa de redirect_uri podem encadear com CSRF para forçar autorizações não intencionais

#### Endpoints de arquivo e ação

- Upload/exclusão de arquivo muitas vezes não tem checagem de token; forje requests multipart para modificar o storage
- Ações admin expostas como links POST simples são frequentemente vulneráveis a CSRF

#### CSRF em GraphQL

- Se queries/mutations são permitidas via GET ou persisted queries, explore a navegação de topo com payloads codificados
- Operações em batch podem esconder mutations dentro de uma request nominalmente segura

#### CSRF em WebSocket

- Browsers enviam cookies no handshake WebSocket
- Imponha checagem de Origin server-side; sem ela, páginas cross-site podem abrir sockets autenticados e disparar ações

### Técnicas de bypass

#### Nuance de SameSite

- Cookies Lax por default são enviados em GET cross-site de topo, mas não em POST
- Explore mudanças de estado por GET e passos de confirmação baseados em GET
- Clientes legados ou não padrão podem ignorar SameSite; valide em browsers/dispositivos

#### Ofuscação de Origin/Referer

- Sandbox/iframes podem produzir Origin nulo; alguns frameworks aceitam null incorretamente
- URLs `about:blank`/`data:` alteram o Referer
- Garanta que o servidor exige match explícito de Origin/Referer

#### Override de método

- Backends que honram `_method` ou `X-HTTP-Method-Override` podem permitir ações destrutivas por um POST simples

#### Fraquezas de token

- Aceitar tokens ausentes/vazios
- Tokens não amarrados a sessão, usuário ou path
- Tokens reutilizados indefinidamente; tokens em GET
- Cookie double-submit sem Secure/HttpOnly, ou com fontes de token previsíveis

#### Troca de content-type

- Alterne entre form, multipart e `text/plain` para alcançar caminhos de código diferentes
- Use chaves duplicadas e formatos de array para confundir parsers

#### Manipulação de header

- Remova o Referer via meta refresh ou navegue a partir de `about:blank`
- Teste aceitação de Origin nulo
- Use CORS mal configurado para adicionar headers customizados que os servidores tratam por engano como tokens de CSRF

### Contextos especiais

#### Mobile/SPA

- Deep links e WebViews embutidas podem enviar cookies automaticamente; dispare ações via intents/links forjados
- SPAs que dependem só de bearer tokens são menos propensas a CSRF, mas apps híbridos que misturam cookies e APIs ainda podem ser vulneráveis

#### Integrações

- Webhooks e ferramentas de back-office às vezes expõem GETs que mudam estado, previstos para a equipe interna
- Confirme as defesas de CSRF ali também

### Encadeamento de ataques

- CSRF + IDOR: force ações em recursos de outros usuários depois de conhecer as referências
- CSRF + Clickjacking: guie a interação do usuário para contornar confirmações de UI
- CSRF + OAuth mix-up: prenda sessões da vítima a clientes não intencionais

### Metodologia de teste

1. **Inventarie endpoints** - todos os endpoints que mudam estado, incluindo admin/staff
2. **Anote os detalhes da request** - método, content-type, se é alcançável por requests simples
3. **Avalie o modelo de sessão** - cookies com atributos SameSite, headers customizados, tokens
4. **Cheque as defesas** - tokens anti-CSRF e aplicação de Origin/Referer
5. **Tente entrega sem preflight** - POST de formulário, text/plain, multipart/form-data
6. **Teste a navegação** - navegação GET de topo
7. **Validação cross-browser** - o comportamento difere por SameSite e contexto de navegação

### Validação

1. Demonstre uma página cross-origin que dispara mudança de estado sem interação do usuário além de visitar
2. Mostre que remover o controle anti-CSRF (token/header) é aceito, ou que Origin/Referer não são verificados
3. Prove o comportamento em pelo menos dois browsers ou contextos (nav de topo vs XHR/fetch)
4. Entregue evidência de estado antes/depois para a mesma conta
5. Se existem defesas, mostre a condição exata em que elas são contornadas (content-type, method override, Origin nulo)

### Falsos positivos

- Verificação de token presente e exigida; Origin/Referer aplicados de forma consistente
- Nenhum cookie enviado em requests cross-site (SameSite=Strict, sem HTTP auth) e nenhuma mudança de estado via requests simples
- Só operações idempotentes e não sensíveis afetadas

### Impacto

- Mudanças de estado da conta (email/senha/MFA), hijack de sessão via login CSRF
- Operações financeiras, ações administrativas
- Mudanças duráveis de autorização (flips de role/permissão, rotações de chave) e perda de dados

### Dicas de operador

1. Prefira vetores sem preflight (form-encoded, multipart, text/plain) e GET de topo quando disponível
2. Teste login/logout, connect/disconnect de OAuth e account linking primeiro
3. Valide o comportamento de Origin/Referer explicitamente; não presuma que os frameworks aplicam
4. Alterne SameSite e observe diferenças entre navegação e XHR
5. Para GraphQL, tente queries GET ou persisted queries que carregam mutations
6. Sempre tente overrides de método e diferenças de parser
7. Combine com clickjacking quando confirmações visuais bloqueiam o CSRF

### Resumo

CSRF só é eliminado quando mudanças de estado exigem um secret que o atacante não consegue fornecer e o servidor verifica a origem de quem chama. Tokens e checagens de Origin têm que valer entre métodos, content-types e transportes.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
