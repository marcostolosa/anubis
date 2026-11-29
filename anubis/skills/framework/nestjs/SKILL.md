---
name: nestjs
description: Teste de seguranca para aplicacoes NestJS - furos na cadeia de guards, pipes de validacao, fronteiras de modulo e auth que varia entre HTTP, WebSocket e microsservico.
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# NestJS

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo e uma aplicacao NestJS. O que mais rende aqui e a assimetria: o
mesmo caso de uso exposto por HTTP, WebSocket e transporte de microsservico com
enforcement de auth diferente em cada um, metodo sem guard onde os irmaos tem,
pipe de validacao que deixa passar e provider que vaza atravessando fronteira
de modulo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento

### O que compoe a superficie
O Nest resolve cada request por uma cadeia de decorators (guard, pipe,
interceptor, filter) e injeta providers por um container de DI. Cada uma dessas
camadas e um lugar onde a protecao pode faltar ou ser aplicada de forma
inconsistente.

- **Guards** (`@UseGuards`, `CanActivate`): leem metadata via `Reflector`; o
  `execution context` muda entre HTTP, WS e RPC. Marcadores como `@Public()`,
  `@Roles()`, `@Permissions()` e `@SetMetadata` governam o que o guard decide.
- **Pipes** (`ValidationPipe` com `whitelist`/`transform`/`forbidNonWhitelisted`,
  `ParseIntPipe`, `ParseUUIDPipe` e customizados): podem coagir tipo e deixar
  campo passar sem validar.
- **Interceptors e filters**: remapeiam resposta, fazem cache e tratam excecao -
  podem vazar informacao ou servir dado de outro usuario.
- **Modulos e DI**: fronteiras de `@Module`, escopo de provider
  (DEFAULT/REQUEST/TRANSIENT), modulos `@Global()` e dinamicos
  (`forRoot`/`forRootAsync`).
- **Controllers e transportes**: REST (`@Controller`, versionamento),
  GraphQL (`@Resolver`), gateways WS (`@WebSocketGateway`) e microsservicos
  (TCP, Redis, NATS, MQTT, gRPC, Kafka), estes ultimos quase sempre sem auth no
  nivel HTTP.
- **Dados**: TypeORM (QueryBuilder, `.query()`, relations), Prisma
  (`$queryRaw`/`$queryRawUnsafe`), Mongoose (injecao de operador, `$where`,
  `$regex`).
- **Auth e config**: `@nestjs/passport`, `@nestjs/jwt`, sessao, `ConfigService`,
  `.env`, `@nestjs/throttler` (com `@SkipThrottle`).
- **Docs**: `@nestjs/swagger` expondo OpenAPI, DTOs e esquemas de auth.

### Onde atacar primeiro
- Swagger/OpenAPI em producao (`/api`, `/api-docs`, `/api-json`, `/swagger`,
  `/docs`) - revela rotas internas, depreciadas e so de admin que nao aparecem
  na UI.
- Endpoints de auth: login, register, refresh, reset de senha, callback OAuth.
- Controllers marcados `@Roles('admin')` testados com token de usuario comum.
- Upload (`FileInterceptor`/`FilesInterceptor`), gateways WS que compartilham
  logica com controllers HTTP, handlers de microsservico (`@MessagePattern`,
  `@EventPattern`) em geral sem guard.
- CRUD auto-gerado (`@nestjsx/crud`), jobs e cron (`@nestjs/schedule`),
  health/metrics (`@nestjs/terminus`, `/health`, `/metrics`), playground
  GraphQL (`/graphql`).

### Recon
Busque o Swagger nos caminhos acima e extraia paths, parametros, DTOs, esquemas
de auth e valores de exemplo. Depois, para cada controller e metodo, monte a
pilha de guards aplicada: globais (em `main.ts` ou no modulo), de controller
(`@UseGuards` na classe), de metodo (`@UseGuards` no handler) e os marcadores
`@Public()`/`@SkipThrottle()` que furam a protecao.

### Falhas centrais

**Bypass de guard**
- Guards rodam global -> controller -> metodo. Um metodo sem `@UseGuards` cujos
  irmaos tem e o achado numero um. Procure tambem metodos novos adicionados a
  controllers antigos que nao herdaram o guard esperado.
- `@Public()` aplicado amplo demais fazendo o `AuthGuard` global pular tudo.
- Troca de contexto: guard que so trata HTTP (`getRequest()`) pode retornar
  `true` por default em WS ou RPC. Rode a mesma logica por transporte
  alternativo.
- Divergencia de `Reflector`: guard le `SetMetadata('roles', ...)` mas o decorator
  grava `'role'` (singular); sem metadata, o guard cai no default de permitir.
  `applyDecorators()` tambem pode sobrescrever um guard estrito por um permissivo.

**Validation pipe**
- `whitelist: true` sem `forbidNonWhitelisted: true`: campos extra somem em
  silencio, mas podem ja ter sido processados por middleware anterior.
- `@ValidateNested()` sem `@Type(() => ChildDto)`: o objeto aninhado nunca e
  validado. Em array, falta de `@ValidateNested({ each: true })` tem o mesmo
  efeito.
- `transform: true` coage tipo (`"true"` -> `true`, `"null"` -> `null`); explore
  suposicoes de truthiness a jusante.
- `@ValidateIf()` e grupos criam caminhos onde o campo pula a validacao inteira.
- `@Param('id')` sem `ParseIntPipe`/`ParseUUIDPipe`: string crua chega na query
  do ORM.

**Auth e Passport**
- JWT: confirme `ignoreExpiration: false`, `algorithms` com pinning (sem `none`,
  sem confusao HS/RS), `secretOrKey` forte, e binding de audience/issuer entre
  servicos.
- O retorno de `validate()` vira `req.user`: se devolve o registro inteiro do
  banco, campos sensiveis vazam. Multiplas estrategias (JWT + sessao) podem uma
  furar a outra. Guard que retorna `true` para nao autenticado como "auth
  opcional" e armadilha.
- Estrategia local comparando string direto em vez de bcrypt/argon2 abre timing
  attack.

**Serializacao**
- Sem `ClassSerializerInterceptor` global, campos `@Exclude()` (senha, ID interno)
  voltam na resposta. `@Expose()` com grupos nao enforced por requisicao expoe
  campo so de admin. Relations eager de TypeORM/Prisma expoem o grafo inteiro.

**Interceptor**
- `CacheInterceptor` sem identidade de usuario/tenant na chave: resposta de um
  usuario servida a outro. Teste request autenticada e depois nao autenticada
  pegando o dado cacheado. Interceptor de transformacao incompleto vaza campo
  interno da entidade.

**Fronteira de modulo**
- `@Global()` expoe todos os providers sem import explicito; servicos sensiveis
  ficam alcancaveis de modulo nao confiavel. Segredos de `forRoot` vazam via
  `ConfigService` em qualquer modulo. Provider marcado `Scope.REQUEST` mas
  escopado por engano como singleton vaza contexto entre requests concorrentes.

**WebSocket e microsservico**
- Guard HTTP nao vale para gateway WS: `@UseGuards` precisa ser explicito. Auth
  so em `handleConnection` (e nao por mensagem) permite envio nao autenticado;
  `@SubscribeMessage()` confiando na auth de conexao e por isso vulneravel.
  Checque autorizacao de room/namespace.
- Handlers `@MessagePattern`/`@EventPattern` tratados como "internos" costumam
  nao ter guard. Se o transporte (Redis, NATS, Kafka) e alcancavel pela rede,
  da pra injetar mensagem furando toda a seguranca HTTP. O `ValidationPipe` pode
  valer so para HTTP.

**Injecao via ORM**
- TypeORM: `QueryBuilder`/`.query()` com template literal interpolado -> SQLi;
  relations escolhidas por query param expoem dado.
- Mongoose: operador injetado (`{ password: { $gt: "" } }`), `$where`/`$regex`
  de input.
- Prisma: interpolacao em `$queryRaw`/`$executeRaw` (quando nao tagged template),
  uso de `$queryRawUnsafe`.

**Rate limiting e CRUD gerado**
- `@SkipThrottle()` em login/reset/OTP. Throttler in-memory zera no restart e nao
  cobre multiplas instancias. Atras de proxy sem `trust proxy`, todos compartilham
  IP ou o header e falsificavel.
- CRUD auto-gerado pode nao herdar guard manual; `createMany`/`updateMany` furam
  autorizacao por entidade; params `filter`/`sort`/`join`/`select` expoem dado.

### Tecnicas de bypass
- `@Public()`/skip-metadata via decorator composto no metodo furando guard global.
- Poluicao de param de rota (`/users/123?id=456`): veja qual `id` vence no guard
  e qual no handler.
- Versao antiga de endpoint ainda registrada sem o guard que foi adicionado a
  nova.
- `X-HTTP-Method-Override`/`_method` processado pelo Express antes dos guards.
- Troca de content-type (`x-www-form-urlencoded` no lugar de JSON) furando
  validacao especifica de JSON.
- Exception filter que vaza existencia de rota por erro diferenciado.

### Como testar
1. Enumere: Swagger/OpenAPI, controllers, resolvers e gateways.
2. Audite a pilha de guards por metodo (que guard, pipe e interceptor em cada
   nivel).
3. Teste a matriz: cada endpoint como nao autenticado/usuario/admin x
   HTTP/WS/microsservico.
4. Sonde a validacao: campos extra, tipo errado, objeto aninhado, array.
5. Cheque paridade de transporte: mesma operacao por HTTP, WS e microsservico.
6. Cruze fronteiras de modulo e compare campos crus da entidade com os da
   resposta.

### O que vale como prova
- Guard: request a endpoint protegido passando sem auth, mostrando onde a cadeia
  quebra.
- Validacao: payload malformado afetando a logica de negocio.
- Transporte: acao autorizada via HTTP mas exploravel via WS/microsservico.
- Modulo: acesso a provider/dado atravessando fronteira nao autorizada.
- Serializacao: resposta com campo excluido (senha, metadata interna).
- IDOR: requests lado a lado de usuarios diferentes.
- ORM: query raw com input controlado retornando dado nao autorizado, ou erro
  revelando a estrutura.
- Cache poisoning: resposta nao autenticada ou de outro usuario batendo com a
  cacheada de um usuario anterior.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
