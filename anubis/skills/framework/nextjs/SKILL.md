---
name: nextjs
description: Teste de seguranca para Next.js - deriva de autorizacao entre Edge e Node, fronteiras de cache/RSC, server actions e bypass de middleware.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Next.js

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo e uma aplicacao Next.js. A tese central: a mesma rota pode aplicar
auth de um jeito no App Router e de outro no Pages Router, no runtime Edge e no
Node, no middleware e no route handler. Essa divergencia, somada a server actions
invocaveis fora da UI e a cache que ignora identidade, e o que mais rende.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### O que compoe a superficie
- **Roteamento**: App Router (`app/`) e Pages Router (`pages/`) coexistindo;
  Route Handlers (`app/api/**`) e API routes (`pages/api/**`); `middleware.ts` na
  raiz.
- **Runtimes**: Node (API completa) e Edge (isolate V8, API restrita).
- **Render e cache**: SSR, SSG, ISR, revalidacao on-demand, RSC com cache de
  fetch, modo draft/preview.
- **Dados**: Server e Client Components, Server Actions (POST em stream com
  header `Next-Action`), `getServerSideProps`, `getStaticProps`.
- **Integracoes**: NextAuth.js (callbacks, CSRF, `callbackUrl`) e otimizacao do
  `next/image` com loaders remotos.

Alvos de maior valor: rotas protegidas por middleware (auth, geo, A/B), caminhos
de admin/staff, draft/preview, endpoints de revalidacao, payloads RSC/flight,
otimizador de imagem, callbacks do NextAuth e features so de Edge versus seus
equivalentes em Node.

### Recon
Mapeamento de rotas pelo console do browser:

```javascript
// lista todas as rotas
console.log(__BUILD_MANIFEST.sortedPages.join('\n'))
// dados buscados no servidor
JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props.pageProps
// envs publicas
Object.keys(process.env).filter(k => k.startsWith('NEXT_PUBLIC_'))
```

Artefatos de build (nomes de chunk mapeiam para rotas, ex.: `admin.js` ->
`/admin`):

```
GET /_next/static/<buildId>/_buildManifest.js
GET /_next/static/<buildId>/_ssgManifest.js
GET /_next/static/chunks/pages/
GET /_next/static/chunks/app/
```

Procure `.map` expostos em `/_next/static/` (revelam rotas, IDs de server action
e funcoes internas) e minere `main-*.js` por `pathname:`, `href:`,
`serverActions` e endpoints; grep por `API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`.
Na aba Network, procure POST com header `Next-Action` e extraia IDs de action.
Confira ainda `sitemap.xml`/`robots.txt` por caminhos internos e flags de
preview/admin escondidas so na UI.

### Falhas centrais

**Middleware**
- Header `x-middleware-subrequest` forjado (classe de CVE conhecida); sondagem de
  `x-nextjs-data`; procure 307 com `x-middleware-rewrite`/`x-nextjs-redirect`.
- Normalizacao de path: o middleware pode normalizar diferente do handler. Teste
  `/api/users`, `/api/users/`, `/api//users`, `/api/./users`.
- Parameter pollution (`?id=1&id=2`, `?filter[]=a&filter[]=b`): middleware checa
  o primeiro valor, handler usa o ultimo ou o array.

**Server Actions**
- Invoque a action fora do fluxo da UI com content-type alternativo.
- Autorizacao presumida do estado do cliente em vez de enforced no servidor.
- IDOR via referencia de objeto no payload da action.
- Mapeie IDs de action a partir de source maps para achar actions ocultas.

**RSC e cache**
- Dado vinculado ao usuario cacheado sem chave de identidade; conteudo
  personalizado servido de cache/CDN compartilhado; falta de `no-store` em fetch
  sensivel.
- Inspecione payload RSC em stream por campo sensivel serializado nas props.
- ISR: resposta stale-while-revalidate com dado de usuario/tenant; segredo fraco
  na URL de revalidacao; token revelado por Referer ou host nao validado
  disparando `revalidatePath`/`revalidateTag`; header smuggling ou variacao de
  metodo para disparar revalidacao.

**Autenticacao**
- NextAuth: `state`/`nonce`/PKCE ausente ou relaxado por provider (login CSRF,
  token mix-up); open redirect em `callbackUrl` ou hosts mal escopados;
  audience/issuer do JWT nao enforced entre rotas; reuso de token entre servicos;
  session hijacking forcando callbacks.
- Enforcement de auth divergente entre App Router e Pages Router, e entre API
  routes e Route Handlers.

**Exposicao de dado**
- Over-fetching no `__NEXT_DATA__`: objeto de usuario completo quando so o
  username era preciso, IDs internos, tokens, campos so de admin, padrao
  select-all do ORM, resposta de API encaminhada sem sanitizacao.
- Staging/dev expondo mais campo que producao; serializacao inconsistente entre
  ambientes.
- Inspecao de props:
  ```javascript
  JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props
  ```
  Procure `_metadata`, `_internal`, `__typename`, objeto sensivel aninhado.

**SSRF no otimizador de imagem**
- `images.domains`/`remotePatterns` amplos no `next.config.js`; teste host
  interno, variante IPv4/IPv6, DNS rebinding.
- Loader customizado: contrabando de protocolo por cadeia de redirect; cache
  poisoning por diferenca de normalizacao de URL afetando outros usuarios.

**Divergencia de runtime (Edge vs Node)**
- Defesa que depende de modulo so de Node e pulada no Edge; confianca em header
  difere (tratamento de `x-forwarded-*`); a mesma rota se comporta diferente
  entre runtimes.

**Cliente e preview**
- XSS: `dangerouslySetInnerHTML`, renderizador de Markdown, href/src controlado
  pelo usuario; valide cobertura de CSP/Trusted Types em SSR/CSR/hydration.
  Mismatch de hydration pode habilitar XSS baseado em gadget.
- Preview: URL/cookie secreto, segredo vazado em bundle/env do cliente, cookie de
  preview setado a partir de subdominio ou via open redirect.

### Tecnicas de bypass
- Troca de content-type (`application/json` <-> `multipart/form-data` <->
  `x-www-form-urlencoded`).
- Override de metodo (`_method`, `X-HTTP-Method-Override`, GET em endpoint de
  escrita).
- Aliasing de caixa/param e duplicacao de query afetando o parse do middleware
  versus do handler.
- Confusao de cache key no CDN/proxy (falta de `Vary` em cookie/header de auth).

### Como testar
1. Enumere via `__BUILD_MANIFEST`, source maps, artefatos de build e
   sitemap/robots.
2. Matriz de runtime: cada rota no Edge e no Node.
3. Matriz de papel: nao autenticado/usuario/admin em SSR, API routes, Route
   Handlers e Server Actions.
4. Sonde cache: tire cookie, altere `Vary`, cheque ETag para ver se respeita
   identidade.
5. Valide o middleware com variante de path e manipulacao de header.
6. Cross-router: compare autorizacao entre App Router e Pages Router.

### O que vale como prova
- Requests lado a lado mostrando acesso cross-user/tenant.
- Falha de fronteira de cache (diff de resposta, colisao de ETag).
- Server action invocada fora da UI com auth insuficiente.
- Bypass de middleware com header explicito acessando conteudo protegido.
- Paridade de runtime (enforcement inconsistente Edge vs Node).
- Rota descoberta confirmada como implantada (200/403), nao so artefato de build
  (404).
- Credencial vazada testada com chamada read-only minima; placeholder filtrado.
- `__NEXT_DATA__`: props do usuario A nao podem conter PII do usuario B; confirme
  o campo exposto fora do DOM.
- Normalizacao de path: mostre resposta diferencial (403 vs 200); redirect nao
  conta.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
