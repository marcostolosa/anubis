---
name: nextjs
description: "Teste de seguranca de Next.js: autorizacao que derrapa entre Edge e Node, fronteira de cache/RSC furada, server action invocavel fora da UI e bypass de middleware."
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Next.js

> So uso autorizado. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Puxe esta skill quando o alvo roda em Next.js. A tese: a mesma rota pode aplicar
auth de um jeito no App Router e de outro no Pages Router, de um jeito no runtime
Edge e de outro no Node, de um jeito no middleware e de outro no route handler.
Essa derrapagem, junto com server action que da pra invocar fora da UI e cache
que ignora quem e o usuario, e o que mais paga aqui.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao em dia (``anubis.guard.scope``); o alvo
  tem que estar in-scope antes de qualquer comando sair.
- Sandbox de pe; proxy de evidencia ligado sempre que houver trafego HTTP.
- Perfil de ruido e budget ja definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### O que compoe a superficie
- **Roteamento**: App Router (`app/`) e Pages Router (`pages/`) convivendo no
  mesmo projeto; Route Handlers (`app/api/**`) e API routes (`pages/api/**`);
  `middleware.ts` na raiz.
- **Runtimes**: Node (API completa) e Edge (isolate V8, API cortada).
- **Render e cache**: SSR, SSG, ISR, revalidacao on-demand, RSC com cache de
  fetch, modo draft/preview.
- **Dados**: Server e Client Components, Server Actions (POST em stream com o
  header `Next-Action`), `getServerSideProps`, `getStaticProps`.
- **Integracoes**: NextAuth.js (callbacks, CSRF, `callbackUrl`) e a otimizacao do
  `next/image` com loaders remotos.

Onde o retorno e maior: rota protegida por middleware (auth, geo, A/B), caminho
de admin/staff, draft/preview, endpoint de revalidacao, payload RSC/flight,
otimizador de imagem, callback do NextAuth, e feature que so existe no Edge
comparada ao equivalente dela no Node (e onde uma defesa some).

### Recon
Mapeie as rotas pelo console do browser:

```javascript
// lista todas as rotas
console.log(__BUILD_MANIFEST.sortedPages.join('\n'))
// dados buscados no servidor
JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props.pageProps
// envs publicas
Object.keys(process.env).filter(k => k.startsWith('NEXT_PUBLIC_'))
```

Depois va atras dos artefatos de build, onde o nome do chunk mapeia para a rota
(ex.: `admin.js` -> `/admin`):

```
GET /_next/static/<buildId>/_buildManifest.js
GET /_next/static/<buildId>/_ssgManifest.js
GET /_next/static/chunks/pages/
GET /_next/static/chunks/app/
```

Cace `.map` deixado exposto em `/_next/static/` (eles entregam rota, ID de server
action e funcao interna) e garimpe `main-*.js` por `pathname:`, `href:`,
`serverActions` e endpoints; passe um grep por `API_KEY`, `SECRET`, `TOKEN`,
`PASSWORD`. Na aba Network, pegue os POST com header `Next-Action` e extraia os
IDs de action. Feche o recon olhando `sitemap.xml`/`robots.txt` por caminho
interno e por flag de preview/admin que so aparece na UI. Guarde que rota achada
em artefato de build e pista, nao confirmacao: ela so conta depois que voce bate
nela e ve que esta de pe (ver "O que vale como prova").

### Falhas centrais

**Middleware**
- Header `x-middleware-subrequest` forjado (classe de CVE ja conhecida); sondagem
  de `x-nextjs-data`; procure 307 vindo com `x-middleware-rewrite`/
  `x-nextjs-redirect`.
- Normalizacao de path: o middleware pode normalizar o caminho de um jeito e o
  handler de outro. Teste `/api/users`, `/api/users/`, `/api//users`,
  `/api/./users` e veja se o middleware checa uma forma enquanto o handler serve
  outra.
- Parameter pollution (`?id=1&id=2`, `?filter[]=a&filter[]=b`): o middleware olha
  o primeiro valor e o handler usa o ultimo ou o array inteiro.

**Server Actions**
- Invoque a action fora do fluxo da UI, com content-type alternativo.
- Autorizacao presumida do estado do cliente, em vez de enforced no servidor.
- IDOR por referencia de objeto no payload da action.
- Mapeie os IDs de action a partir dos source maps para achar action escondida.

**RSC e cache**
- Dado preso a um usuario cacheado sem chave de identidade; conteudo
  personalizado servido de cache/CDN compartilhado; falta de `no-store` em fetch
  sensivel.
- Inspecione o payload RSC em stream atras de campo sensivel serializado dentro
  das props.
- ISR: resposta stale-while-revalidate carregando dado de usuario/tenant; segredo
  fraco na URL de revalidacao; token exposto por Referer ou por host nao validado
  disparando `revalidatePath`/`revalidateTag`; header smuggling ou variacao de
  metodo para disparar a revalidacao.

**Autenticacao**
- NextAuth: `state`/`nonce`/PKCE ausente ou relaxado por provider (login CSRF,
  token mix-up); open redirect em `callbackUrl` ou host mal escopado;
  audience/issuer do JWT nao enforced entre rotas; reuso de token entre servicos;
  session hijacking forcando os callbacks.
- Enforcement de auth divergindo entre App Router e Pages Router, e entre API
  routes e Route Handlers.

**Exposicao de dado**
- Over-fetching no `__NEXT_DATA__`: o objeto de usuario inteiro quando so o
  username era necessario, ID interno, token, campo so de admin, o default
  select-all do ORM, resposta de API repassada sem saneamento.
- Staging/dev entregando mais campo que producao; serializacao inconsistente
  entre ambientes.
- Inspecao de props:
  ```javascript
  JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props
  ```
  Procure `_metadata`, `_internal`, `__typename` e objeto sensivel aninhado.

**SSRF no otimizador de imagem**
- `images.domains`/`remotePatterns` largos demais no `next.config.js`; teste host
  interno, variante IPv4/IPv6 e DNS rebinding.
- Loader customizado: contrabando de protocolo por cadeia de redirect; cache
  poisoning por diferenca de normalizacao de URL atingindo outros usuarios.

**Divergencia de runtime (Edge vs Node)**
- Defesa que depende de modulo so-de-Node e simplesmente pulada no Edge;
  confianca em header muda (tratamento de `x-forwarded-*`); a mesma rota se
  comporta diferente conforme o runtime que a atende.

**Cliente e preview**
- XSS: `dangerouslySetInnerHTML`, renderizador de Markdown, href/src controlado
  pelo usuario; valide a cobertura de CSP/Trusted Types em SSR/CSR/hydration.
  Mismatch de hydration pode habilitar XSS baseado em gadget.
- Preview: URL/cookie secreto, segredo vazado em bundle/env do cliente, cookie de
  preview setado a partir de subdominio ou via open redirect.

### Tecnicas de bypass
- Troca de content-type (`application/json` <-> `multipart/form-data` <->
  `x-www-form-urlencoded`).
- Override de metodo (`_method`, `X-HTTP-Method-Override`, GET em endpoint de
  escrita).
- Aliasing de caixa/param e duplicacao de query mexendo no parse do middleware
  versus o do handler.
- Confusao de cache key no CDN/proxy (falta de `Vary` em cookie/header de auth).

### Como testar
1. Enumere via `__BUILD_MANIFEST`, source maps, artefatos de build e
   sitemap/robots.
2. Matriz de runtime: cada rota no Edge e no Node.
3. Matriz de papel: nao autenticado/usuario/admin em SSR, API routes, Route
   Handlers e Server Actions.
4. Sonde o cache: tire o cookie, altere o `Vary`, cheque o ETag para ver se a
   resposta respeita identidade.
5. Valide o middleware com variante de path e manipulacao de header.
6. Cross-router: compare a autorizacao entre App Router e Pages Router.

### O que vale como prova
- Requests lado a lado mostrando acesso cross-user/tenant.
- Falha de fronteira de cache (diff de resposta, colisao de ETag).
- Server action invocada fora da UI com auth insuficiente.
- Bypass de middleware com header explicito alcancando conteudo protegido.
- Paridade de runtime (enforcement inconsistente Edge vs Node).
- Rota descoberta confirmada como implantada (200/403), nao so artefato de build
  (404).
- Credencial vazada testada com chamada read-only minima; placeholder filtrado.
- `__NEXT_DATA__`: as props do usuario A nao podem conter PII do usuario B;
  confirme o campo exposto fora do DOM.
- Normalizacao de path: mostre a resposta diferencial (403 vs 200); redirect nao
  conta.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
