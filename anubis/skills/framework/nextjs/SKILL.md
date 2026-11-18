---
name: nextjs
description: Playbook de teste de segurança para Next.js, cobrindo App Router, Server Actions, RSC e vulnerabilidades do runtime Edge
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/frameworks/nextjs.md
---

# Next.js

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Playbook de teste de segurança para Next.js, cobrindo App Router, Server Actions, RSC e vulnerabilidades do runtime Edge

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança em aplicações Next.js. Foco em deriva de autorização entre runtimes (Edge/Node), fronteiras de cache, server actions e bypass de middleware.

### Superfície de ataque

**Routers**
- App Router (`app/`) e Pages Router (`pages/`) frequentemente coexistem
- Route Handlers (`app/api/**`) e API routes (`pages/api/**`)
- Middleware: `middleware.ts` na raiz do projeto

**Runtimes**
- Node.js (acesso completo à API)
- Edge (isolates V8, APIs restritas)

**Renderização e cache**
- SSR, SSG, ISR, revalidação on-demand
- RSC (React Server Components) com cache de fetch
- Modo draft/preview

**Caminhos de dados**
- Server Components, Client Components
- Server Actions (POST em stream com header `Next-Action`)
- `getServerSideProps`, `getStaticProps`

**Integrações**
- NextAuth.js (callbacks, CSRF, callbackUrl)
- Otimização do `next/image` e loaders remotos

### Alvos de alto valor

- Rotas protegidas por middleware (auth, geo, A/B)
- Caminhos de admin/staff, conteúdo draft/preview, endpoints de revalidação on-demand
- Payloads RSC e flight data, respostas em stream
- Otimizador de imagem e loaders customizados, remotePatterns/domains
- Callbacks do NextAuth (`/api/auth/callback/*`), providers de sign-in
- Features só de Edge (proteção de bot, gates por IP) e seus equivalentes em Node

### Reconhecimento

**Descoberta de rotas**

```javascript
// Browser console - list all routes
console.log(__BUILD_MANIFEST.sortedPages.join('\n'))

// Inspect server-fetched data
JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props.pageProps

// List public environment variables
Object.keys(process.env).filter(k => k.startsWith('NEXT_PUBLIC_'))
```

**Artefatos de build**
```
GET /_next/static/<buildId>/_buildManifest.js
GET /_next/static/<buildId>/_ssgManifest.js
GET /_next/static/chunks/pages/
GET /_next/static/chunks/app/
```
Nomes de chunk mapeiam para rotas (ex.: `admin.js` → `/admin`).

**Source maps**

Cheque `/_next/static/` por arquivos `.map` expostos, que revelam estrutura de rotas, IDs de server action e funções internas.

**Mineração do bundle do cliente**

Procure em main-*.js por: `pathname:`, `href:`, `__next_route__`, `serverActions`, endpoints de API. Grep por `API_KEY`, `SECRET`, `TOKEN`, `PASSWORD` para achar credenciais vazadas por acidente.

**Descoberta de Server Action**

Inspecione a aba Network por requisições POST com header `Next-Action`. Extraia IDs de action dos streams de resposta e dos dados de hydration.

**Vazamentos adicionais**
- `/sitemap.xml`, `/robots.txt`, `/sitemap-*.xml` por caminhos não intencionais de admin/interno/preview
- Bundles/env do cliente por caminhos secretos e flags de preview/admin (muitos times escondem rotas só na UI)

### Vulnerabilidades principais

#### Bypass de middleware

**Técnicas conhecidas**
- Crafting do header `x-middleware-subrequest` (bypass classe CVE)
- Sondagem de `x-nextjs-data`
- Procure 307 + headers `x-middleware-rewrite`/`x-nextjs-redirect`

**Normalização de path**
```
/api/users
/api/users/
/api//users
/api/./users
```
O middleware pode normalizar diferente dos route handlers. Teste barras duplas, trailing slash, dot segments.

**Parameter pollution**
```
?id=1&id=2
?filter[]=a&filter[]=b
```
O middleware checa o primeiro valor, o handler usa o último ou o array.

#### Server Actions

- Invocar actions fora do fluxo da UI com content-types alternativos
- Autorização presumida do estado do cliente em vez de enforced no servidor
- IDOR via referências de objeto nos payloads de action
- Mapear IDs de action a partir de source maps para descobrir actions ocultas

#### RSC e cache

**Falhas de fronteira de cache**
- Dados vinculados ao usuário cacheados sem chaves de identidade (alheios a ETag/Set-Cookie)
- Conteúdo personalizado servido a partir de cache/CDN compartilhado
- Falta de `no-store` em fetches sensíveis

**Vazamento de flight data**

Inspecione payloads RSC em stream por campos sensíveis serializados nas props.

**Problemas de ISR**
- Respostas stale-while-revalidate contendo dados específicos de usuário ou dependentes de tenant
- Segredos fracos em URLs de endpoint de revalidação on-demand
- Tokens revelados por Referer ou hosts não validados disparando `revalidatePath`/`revalidateTag`
- Header smuggling ou variações de método para disparar revalidação

#### Autenticação

**Armadilhas do NextAuth**
- state/nonce/PKCE ausentes ou relaxados por provider (login CSRF, token mix-up)
- Open redirect em `callbackUrl` ou hosts permitidos mal escopados
- Audience/issuer do JWT não enforced entre rotas
- Reuso de token entre serviços
- Session hijacking forçando callbacks

**Fronteiras de sessão**
- Enforcement de auth diferente entre App Router e Pages Router
- Inconsistência de autorização entre API routes e Route Handlers

#### Exposição de dados

**Over-fetching no __NEXT_DATA__**

Dados buscados no servidor e passados ao cliente sem renderização:
- Objetos de usuário completos quando só o username era necessário
- IDs internos, tokens, campos só de admin
- Padrões select-all do ORM expondo registros inteiros
- Respostas de API encaminhadas sem sanitização (metadata, cursores, info de debug)

**Exposição dependente de ambiente**
- Staging/dev expondo acidentalmente mais campos que produção
- Lógica de serialização inconsistente entre ambientes

**Inspeção de props**
```javascript
// Check for sensitive data in page props
JSON.parse(document.getElementById('__NEXT_DATA__').textContent).props
```
Procure por `_metadata`, `_internal`, `__typename` (GraphQL), objetos sensíveis aninhados.

#### SSRF no otimizador de imagem

**Remote patterns**
- `images.domains`/`remotePatterns` amplos no `next.config.js`
- Teste: hosts internos, variantes IPv4/IPv6, DNS rebinding

**Loaders customizados**
- Contrabando de protocolo via cadeias de redirect
- Cache poisoning via diferenças de normalização de URL afetando outros usuários

#### Divergência de runtime

**Edge vs Node**
- Defesas que dependem de módulos só de Node são puladas no Edge
- Confiança em header difere (tratamento de `x-forwarded-*`)
- A mesma rota pode se comportar diferente entre runtimes

#### Lado do cliente

**Vetores de XSS**
- `dangerouslySetInnerHTML`
- Renderizadores de Markdown
- Atributos href/src controlados pelo usuário
- Valide cobertura de CSP/Trusted Types para SSR/CSR/hydration

**Mismatches de hydration**

Diferenças de render entre servidor e cliente podem habilitar XSS baseado em gadget.

#### Modo draft/preview

- URLs/cookies secretos que habilitam preview
- Segredos de preview vazados em bundles/env do cliente
- Definição de cookies de preview a partir de subdomínios ou via open redirects

### Técnicas de bypass

- Troca de content-type: `application/json` ↔ `multipart/form-data` ↔ `application/x-www-form-urlencoded`
- Override de método: `_method`, `X-HTTP-Method-Override`, GET em endpoints que aceitam escrita
- Aliasing de caixa/param e duplicação de query afetando o parse do middleware vs do handler
- Confusão de cache key no CDN/proxy (falta de Vary em cookies/headers de auth)

### Metodologia de teste

1. **Enumerar** - Usar `__BUILD_MANIFEST`, source maps, artefatos de build, sitemap/robots para mapear todas as rotas
2. **Matriz de runtime** - Testar cada rota nos runtimes Edge e Node
3. **Matriz de papel** - Testar como não autenticado/usuário/admin em SSR, API routes, Route Handlers, Server Actions
4. **Sondagem de cache** - Verificar se o cache respeita identidade (tirar cookies, alterar headers Vary, checar ETags)
5. **Validação de middleware** - Testar variantes de path e manipulação de header para bypass
6. **Cross-router** - Comparar autorização entre caminhos do App Router e do Pages Router

### Requisitos de validação

- Requisições lado a lado mostrando acesso cross-user/tenant
- Prova de falha de fronteira de cache (diffs de resposta, colisões de ETag)
- Invocação de server action fora da UI com auth insuficiente
- Bypass de middleware com headers explícitos mostrando acesso a conteúdo protegido
- Checagens de paridade de runtime (enforcement inconsistente Edge vs Node)
- Rotas descobertas verificadas como implantadas (200/403), não apenas artefatos de build (404)
- Credenciais vazadas testadas com chamadas read-only mínimas; placeholders filtrados
- Exposição de `__NEXT_DATA__`: verificar cross-user (as props do usuário A não podem conter PII do usuário B), confirmar campos expostos fora do DOM
- Bypasses de normalização de path: mostrar respostas diferenciais (403 vs 200), redirects não contam

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
