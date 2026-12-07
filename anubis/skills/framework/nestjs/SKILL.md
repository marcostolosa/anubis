---
name: nestjs
description: "Teste de seguranca de aplicacoes NestJS: cadeia de guards com buracos, pipe de validacao frouxo, provider vazando por fronteira de modulo e auth que muda de cara entre HTTP, WebSocket e microsservico."
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# NestJS

> So uso autorizado. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Puxe esta skill quando o alvo roda em NestJS. O filao aqui e a assimetria: o
mesmo caso de uso sai por HTTP, por WebSocket e por transporte de microsservico,
e cada porta dessas aplica (ou deixa de aplicar) auth de um jeito. Some a isso o
metodo que ficou sem guard enquanto os irmaos tem, o pipe de validacao que deixa
campo passar e o provider que atravessa a fronteira de modulo sem ser visto.
Esses quatro sao o que mais paga.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao em dia (``anubis.guard.scope``); o alvo
  tem que estar in-scope antes de qualquer comando sair.
- Sandbox de pe; proxy de evidencia ligado sempre que houver trafego HTTP.
- Perfil de ruido e budget ja definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### O que compoe a superficie
Toda request no Nest passa por uma cadeia de decorators (guard, pipe,
interceptor, filter) e recebe providers por um container de DI. Cada camada
dessas e um ponto onde a protecao some ou e aplicada de forma desencontrada. Vale
mapear camada por camada antes de atacar, porque a falha quase sempre esta na
emenda entre duas delas.

- **Guards** (`@UseGuards`, `CanActivate`): leem metadata via `Reflector`; o
  `execution context` troca entre HTTP, WS e RPC. Marcadores como `@Public()`,
  `@Roles()`, `@Permissions()` e `@SetMetadata` ditam a decisao do guard.
- **Pipes** (`ValidationPipe` com `whitelist`/`transform`/`forbidNonWhitelisted`,
  `ParseIntPipe`, `ParseUUIDPipe` e customizados): coagem tipo e podem deixar
  campo escapar sem validar.
- **Interceptors e filters**: remapeiam a resposta, cacheiam e tratam excecao;
  podem vazar informacao ou entregar dado de outro usuario.
- **Modulos e DI**: fronteiras de `@Module`, escopo de provider
  (DEFAULT/REQUEST/TRANSIENT), modulos `@Global()` e dinamicos
  (`forRoot`/`forRootAsync`).
- **Controllers e transportes**: REST (`@Controller`, versionamento),
  GraphQL (`@Resolver`), gateways WS (`@WebSocketGateway`) e microsservicos
  (TCP, Redis, NATS, MQTT, gRPC, Kafka); esses ultimos quase nunca veem a auth
  do nivel HTTP.
- **Dados**: TypeORM (QueryBuilder, `.query()`, relations), Prisma
  (`$queryRaw`/`$queryRawUnsafe`), Mongoose (injecao de operador, `$where`,
  `$regex`).
- **Auth e config**: `@nestjs/passport`, `@nestjs/jwt`, sessao, `ConfigService`,
  `.env`, `@nestjs/throttler` (com `@SkipThrottle`).
- **Docs**: `@nestjs/swagger` servindo OpenAPI, DTOs e esquemas de auth.

### Onde atacar primeiro
- Swagger/OpenAPI vivo em producao (`/api`, `/api-docs`, `/api-json`, `/swagger`,
  `/docs`): entrega rota interna, depreciada e so-de-admin que a UI nunca mostra.
- Endpoints de auth: login, register, refresh, reset de senha, callback OAuth.
- Controllers marcados `@Roles('admin')` batidos com token de usuario comum.
- Upload (`FileInterceptor`/`FilesInterceptor`), gateways WS que dividem logica
  com controllers HTTP, handlers de microsservico (`@MessagePattern`,
  `@EventPattern`) que em geral vao sem guard.
- CRUD auto-gerado (`@nestjsx/crud`), jobs e cron (`@nestjs/schedule`),
  health/metrics (`@nestjs/terminus`, `/health`, `/metrics`) e o playground
  GraphQL (`/graphql`).

### Recon
Fuja atras do Swagger nos caminhos acima e puxe de la os paths, parametros, DTOs,
esquemas de auth e os valores de exemplo (os exemplos servem de payload base, ja
no formato que o backend aceita). Em seguida, controller por controller e metodo
por metodo, remonte a pilha de guards que incide sobre cada handler: os globais
(em `main.ts` ou no modulo), os de controller (`@UseGuards` na classe), os de
metodo (`@UseGuards` no handler) e os marcadores `@Public()`/`@SkipThrottle()`
que abrem buraco na protecao. Essa pilha reconstruida e o que diz onde procurar
o metodo que ficou de fora.

### Falhas centrais

**Bypass de guard**
- A ordem de execucao e global -> controller -> metodo. Metodo sem `@UseGuards`
  cujos irmaos tem e o achado numero um. Olhe tambem metodo novo enxertado em
  controller velho, que costuma nao herdar o guard que o resto da classe ganhou
  depois.
- `@Public()` aplicado largo demais fazendo o `AuthGuard` global pular tudo.
- Troca de contexto: guard que so sabe lidar com HTTP (`getRequest()`) pode
  retornar `true` por default quando o contexto e WS ou RPC. Dispare a mesma
  logica por transporte alternativo e veja se o default permissivo aparece.
- Divergencia de `Reflector`: o guard le `SetMetadata('roles', ...)` mas o
  decorator gravou `'role'` (singular); sem metadata batendo, o guard cai no
  default de permitir. `applyDecorators()` tambem consegue trocar um guard
  estrito por um permissivo sem alarde.

**Validation pipe**
- `whitelist: true` sem `forbidNonWhitelisted: true`: campo extra some calado,
  mas pode ja ter sido lido por middleware que roda antes do pipe.
- `@ValidateNested()` sem `@Type(() => ChildDto)`: o objeto aninhado nunca e
  validado. Em array, a falta de `@ValidateNested({ each: true })` da no mesmo.
- `transform: true` coage tipo (`"true"` -> `true`, `"null"` -> `null`); abuse
  das suposicoes de truthiness que a logica a jusante faz em cima disso.
- `@ValidateIf()` e grupos criam ramos onde o campo pula a validacao inteira.
- `@Param('id')` sem `ParseIntPipe`/`ParseUUIDPipe`: a string crua desce direto
  para a query do ORM.

**Auth e Passport**
- JWT: confirme `ignoreExpiration: false`, `algorithms` com pinning (sem `none`,
  sem confusao HS/RS), `secretOrKey` forte e binding de audience/issuer entre os
  servicos.
- O que `validate()` devolve vira `req.user`: se devolver o registro inteiro do
  banco, campo sensivel vaza no caminho. Com varias estrategias (JWT + sessao)
  uma pode furar a outra. Guard que responde `true` para nao autenticado a
  titulo de "auth opcional" e cilada classica.
- Estrategia local comparando string direto, em vez de bcrypt/argon2, abre timing
  attack.

**Serializacao**
- Sem `ClassSerializerInterceptor` global, campo `@Exclude()` (senha, ID interno)
  volta na resposta. `@Expose()` com grupo nao enforced por requisicao entrega
  campo que era so de admin. Relation eager de TypeORM/Prisma arrasta o grafo
  inteiro de volta.

**Interceptor**
- `CacheInterceptor` sem identidade de usuario/tenant na chave: resposta de um
  usuario e servida a outro. Teste assim: faca a request autenticada, depois a
  mesma sem auth, e veja se o dado cacheado do primeiro volta. Interceptor de
  transformacao incompleto vaza campo interno da entidade.

**Fronteira de modulo**
- `@Global()` expoe todos os providers sem import explicito; servico sensivel
  fica alcancavel a partir de modulo nao confiavel. Segredo de `forRoot` vaza via
  `ConfigService` de qualquer modulo. Provider que devia ser `Scope.REQUEST` mas
  ficou escopado como singleton por engano vaza contexto entre requests
  concorrentes.

**WebSocket e microsservico**
- Guard de HTTP nao se aplica a gateway WS: o `@UseGuards` tem que ser explicito
  la. Auth checada so em `handleConnection` (e nao por mensagem) deixa passar
  envio nao autenticado; `@SubscribeMessage()` que confia na auth da conexao e
  vulneravel por isso. Cheque tambem autorizacao de room/namespace.
- Handler `@MessagePattern`/`@EventPattern` tratado como "interno" costuma vir
  sem guard. Se o transporte (Redis, NATS, Kafka) e alcancavel pela rede, da pra
  injetar mensagem contornando toda a seguranca HTTP de uma vez. E o
  `ValidationPipe` pode estar valendo so para o lado HTTP.

**Injecao via ORM**
- TypeORM: `QueryBuilder`/`.query()` com template literal interpolado -> SQLi;
  relation escolhida por query param expoe dado.
- Mongoose: operador injetado (`{ password: { $gt: "" } }`), `$where`/`$regex`
  vindo de input.
- Prisma: interpolacao em `$queryRaw`/`$executeRaw` (quando nao e tagged
  template) e uso de `$queryRawUnsafe`.

**Rate limiting e CRUD gerado**
- `@SkipThrottle()` em login/reset/OTP. Throttler in-memory zera no restart e nao
  cobre varias instancias. Atras de proxy sem `trust proxy`, todo mundo divide o
  mesmo IP ou o header vira falsificavel.
- CRUD auto-gerado pode nao herdar o guard manual; `createMany`/`updateMany`
  furam a autorizacao por entidade; os params `filter`/`sort`/`join`/`select`
  expoem dado.

### Tecnicas de bypass
- `@Public()`/skip-metadata via decorator composto no metodo contornando o guard
  global.
- Poluicao de param de rota (`/users/123?id=456`): descubra qual `id` o guard
  honra e qual o handler usa; quando nao sao o mesmo, o guard valida um e o
  handler opera o outro.
- Versao antiga do endpoint ainda registrada sem o guard que so entrou na versao
  nova.
- `X-HTTP-Method-Override`/`_method` processado pelo Express antes dos guards.
- Troca de content-type (`x-www-form-urlencoded` no lugar de JSON) furando
  validacao escrita so para JSON.
- Exception filter que denuncia a existencia da rota por devolver erro diferente.

### Como testar
1. Enumere: Swagger/OpenAPI, controllers, resolvers e gateways.
2. Audite a pilha de guards por metodo (qual guard, pipe e interceptor em cada
   nivel).
3. Teste a matriz: cada endpoint como nao autenticado/usuario/admin x
   HTTP/WS/microsservico.
4. Sonde a validacao: campo extra, tipo errado, objeto aninhado, array.
5. Cheque paridade de transporte: a mesma operacao por HTTP, por WS e por
   microsservico.
6. Cruze fronteiras de modulo e compare os campos crus da entidade com os que a
   resposta de fato devolve.

### O que vale como prova
- Guard: request a endpoint protegido entrando sem auth, mostrando exatamente
  onde a cadeia quebra.
- Validacao: payload malformado mexendo na logica de negocio.
- Transporte: acao autorizada por HTTP mas exploravel por WS/microsservico.
- Modulo: acesso a provider/dado atravessando fronteira que nao devia.
- Serializacao: resposta trazendo campo que era excluido (senha, metadata
  interna).
- IDOR: requests lado a lado de usuarios diferentes.
- ORM: query raw com input controlado devolvendo dado nao autorizado, ou erro
  que revela a estrutura.
- Cache poisoning: resposta nao autenticada ou de outro usuario batendo igual a
  que ficou cacheada de um usuario anterior.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
