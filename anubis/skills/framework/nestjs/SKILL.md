---
name: nestjs
description: Playbook de teste de segurança para aplicações NestJS, cobrindo guards, pipes, decorators, fronteiras de módulo e auth multi-transporte
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/frameworks/nestjs.md
---

# NestJS

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Playbook de teste de segurança para aplicações NestJS, cobrindo guards, pipes, decorators, fronteiras de módulo e auth multi-transporte

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Teste de segurança em aplicações NestJS. Foco em brechas de guard na pilha de decorators, bypass de validation pipe, vazamentos nas fronteiras de módulo e enforcement de auth inconsistente entre transportes HTTP, WebSocket e microsserviço.

### Superfície de ataque

**Pipeline de decorators**
- Guards: `@UseGuards`, `CanActivate`, execution context (HTTP/WS/RPC), metadata do `Reflector`
- Pipes: `ValidationPipe` (whitelist, transform, forbidNonWhitelisted), `ParseIntPipe`, pipes customizados
- Interceptors: mapeamento de resposta, cache, logging, timeout — podem alterar o fluxo de request/response
- Filters: exception filters que podem vazar informação
- Metadata: `@SetMetadata`, `@Public()`, `@Roles()`, `@Permissions()`

**Sistema de módulos**
- Fronteiras de `@Module`, escopo de provider (DEFAULT/REQUEST/TRANSIENT)
- Módulos dinâmicos: `forRoot`/`forRootAsync`, módulos globais
- Container de DI: overrides de provider, providers customizados

**Controllers e transportes**
- REST: `@Controller`, versionamento (URI/Header/MediaType)
- GraphQL: `@Resolver`, exposição de playground/sandbox
- WebSocket: `@WebSocketGateway`, guards de gateway, autorização de room
- Microsserviços: TCP, Redis, NATS, MQTT, gRPC, Kafka — muitas vezes sem auth no nível HTTP

**Camada de dados**
- TypeORM: repositories, QueryBuilder, queries raw, relations
- Prisma: `$queryRaw`, `$queryRawUnsafe`
- Mongoose: injeção de operador, `$where`, `$regex`

**Auth e config**
- Estratégias `@nestjs/passport`, `@nestjs/jwt`, auth baseada em sessão
- `@nestjs/config`, ConfigService, arquivos `.env`
- `@nestjs/throttler`, rate limiting com `@SkipThrottle`

**Documentação de API**
- `@nestjs/swagger`: exposição de OpenAPI, schemas de DTO, esquemas de auth

### Alvos de alto valor

- Endpoints Swagger/OpenAPI em produção (`/api`, `/api-docs`, `/api-json`, `/swagger`)
- Endpoints de auth: login, register, refresh de token, reset de senha, callbacks OAuth
- Controllers de admin decorados com `@Roles('admin')` — teste com tokens de nível usuário
- Endpoints de upload usando `FileInterceptor`/`FilesInterceptor`
- Gateways WebSocket que compartilham lógica de negócio com controllers HTTP
- Handlers de microsserviço (`@MessagePattern`, `@EventPattern`) — em geral sem guard
- Geradores CRUD (`@nestjsx/crud`) com endpoints auto-gerados
- Jobs em background e tarefas agendadas (`@nestjs/schedule`)
- Endpoints de health/metrics (`@nestjs/terminus`, `/health`, `/metrics`)
- Playground/sandbox GraphQL em produção (`/graphql`)

### Reconhecimento

**Descoberta de Swagger**
```
GET /api
GET /api-docs
GET /api-json
GET /swagger
GET /docs
GET /v1/api-docs
GET /api/v2/docs
```

Extraia: paths, schemas de parâmetro, DTOs, esquemas de auth, valores de exemplo. O Swagger pode revelar endpoints internos, rotas depreciadas e caminhos só de admin que não aparecem na UI.

**Mapeamento de guards**

Para cada controller e método, identifique:
- Guards globais (aplicados em `main.ts` ou no módulo da app)
- Guards no nível do controller (`@UseGuards` na classe)
- Guards no nível do método (`@UseGuards` em handlers individuais)
- Decorators `@Public()` ou `@SkipThrottle()` que furam a proteção

### Vulnerabilidades principais

#### Bypass de guard

**Brechas na pilha de decorators**
- Guards executam: global → controller → método. Um método sem `@UseGuards` onde os irmãos têm é o achado número 1.
- Metadata de `@Public()` fazendo o `AuthGuard` global pular o enforcement — cheque se está aplicado amplo demais.
- Métodos novos adicionados a controllers existentes sem herdar o guard esperado.

**Troca de ExecutionContext**
- Guards que tratam só contexto HTTP (`getRequest()`) podem falhar em silêncio em WebSocket ou RPC, retornando `true` por default.
- Teste a mesma lógica de negócio por transportes alternativos para achar bypasses específicos de contexto.

**Incompatibilidade de Reflector**
- Guard lê `SetMetadata('roles', [...])` mas o decorator grava `'role'` (singular) — o guard não vê metadata e cai no default de permitir.
- Composições com `applyDecorators()` sobrescrevendo acidentalmente guards mais estritos por permissivos.

#### Exploits de validation pipe

**Bypass de whitelist**
- `whitelist: true` sem `forbidNonWhitelisted: true`: propriedades extra são removidas em silêncio, mas podem já ter sido processadas por middleware/interceptor anterior.
- Falta de `@Type(() => ChildDto)` em objetos aninhados: `@ValidateNested()` sem `@Type` significa que o payload aninhado nunca é validado.
- Elementos de array: `@IsArray()` não valida elementos sem `@ValidateNested({ each: true })` e `@Type`.

**Coerção de tipo**
- `transform: true` habilita coerção implícita: strings → números, `"true"` → `true`, `"null"` → `null`.
- Explore suposições de truthiness na lógica de negócio a jusante.

**Validação condicional**
- `@ValidateIf()` e grupos de validação criando caminhos onde campos pulam a validação por completo.

**Falta de parse pipes**
- `@Param('id')` sem `ParseIntPipe`/`ParseUUIDPipe` — valores string chegam direto nas queries do ORM.

#### Auth e Passport

**Estratégia JWT**
- Confirme que `ignoreExpiration` é false e `algorithms` está com pinning (sem `none` nem confusão HS/RS)
- Valores fracos de `secretOrKey`
- Reuso de token entre serviços quando audience/issuer não é enforced

**Problemas de estratégia Passport**
- O retorno de `validate()` vira `req.user` — se devolve o registro completo do banco, campos sensíveis vazam a jusante
- Múltiplas estratégias (JWT + sessão): uma pode furar as restrições da outra
- Guards customizados retornando `true` para não autenticado como "auth opcional"

**Timing attacks**
- Comparação de string simples no lugar de bcrypt/argon2 na estratégia local

#### Vazamentos de serialização

**ClassSerializerInterceptor ausente**
- Se não aplicado globalmente, campos com `@Exclude()` (senhas, IDs internos) voltam nas respostas.
- `@Expose()` com grupos: campos só de admin expostos quando os grupos não são enforced por requisição.

**Relações circulares**
- Relações TypeORM/Prisma carregadas eager expondo o grafo inteiro de objetos sem serialização cuidadosa.

#### Abuso de interceptor

**Cache poisoning**
- `CacheInterceptor` sem identidade de usuário/tenant na cache key — respostas de um usuário servidas para outro.
- Teste: requisição autenticada, depois requisição não autenticada retornando dado cacheado.

**Mapeamento de resposta**
- Interceptors de transformação podem vazar campos internos da entidade se o mapeamento estiver incompleto.

#### Vazamentos de fronteira de módulo

**Exposição de módulo global**
- Módulos `@Global()` expõem todos os providers a todos os módulos sem imports explícitos.
- Serviços sensíveis (operações de admin, APIs internas) acessíveis a partir de módulos não confiáveis.

**Vazamento de config**
- Segredos de configuração de `forRoot`/`forRootAsync` acessíveis via injeção de `ConfigService` em qualquer módulo.

**Problemas de escopo**
- Providers com escopo de request (`Scope.REQUEST`) escopados por engano como DEFAULT (singleton) — contexto de request vaza entre requisições concorrentes.

#### Gateway WebSocket

- Guards HTTP não se aplicam automaticamente a gateways WebSocket — `@UseGuards` precisa ser explícito.
- Autenticação adiada de `handleConnection` para os handlers de mensagem permite envio de mensagem não autenticada.
- Autorização de room/namespace: usuários entrando em rooms que não deveriam acessar.
- Handlers `@SubscribeMessage()` confiando em auth de nível de conexão em vez de validação por mensagem.

#### Transporte de microsserviço

- Handlers `@MessagePattern`/`@EventPattern` em geral sem guards (considerados "internos").
- Se o transporte (Redis, NATS, Kafka) é acessível pela rede, mensagens podem ser injetadas furando toda a segurança HTTP.
- `ValidationPipe` pode estar configurado só para HTTP — payloads de microsserviço pulam a validação.

#### Injeção via ORM

**TypeORM**
- `QueryBuilder` e `.query()` com interpolação de template literal → SQL injection.
- Relations: API permitindo especificar quais relations carregar via query params.

**Mongoose**
- Injeção de operador de query: `{ password: { $gt: "" } }` via body de request não sanitizado.
- Operadores `$where` e `$regex` vindos de input do usuário.

**Prisma**
- `$queryRaw`/`$executeRaw` com interpolação de string (mas não tagged template).
- Uso de `$queryRawUnsafe`.

#### Rate limiting

- `@SkipThrottle()` em endpoints sensíveis (login, reset de senha, OTP).
- Storage in-memory do throttler: zera no restart, não funciona entre instâncias.
- Atrás de proxy sem `trust proxy`: todas as requisições compartilham o mesmo IP, ou o header é falsificável.

#### Geradores CRUD

- Endpoints CRUD auto-gerados podem não herdar configurações manuais de guard.
- Operações em lote (`createMany`, `updateMany`) furando autorização por entidade.
- Injeção de query param em bibliotecas CRUD: `filter`, `sort`, `join`, `select` expondo dados não autorizados.

### Técnicas de bypass

- `@Public()` / skip-metadata aplicado via decorators compostos no nível do método fazendo guards globais pularem por checagem de metadata no `Reflector`
- Poluição de param de rota: `/users/123?id=456` — qual `id` vence nos guards vs nos handlers?
- Roteamento por versão: a v1 do endpoint pode continuar registrada sem o guard que foi adicionado à v2
- `X-HTTP-Method-Override` ou `_method` processado pelo Express antes dos guards
- Troca de content-type: `application/x-www-form-urlencoded` no lugar de JSON para furar validação específica de JSON
- Diferenças de exception filter: guard que lança gera erro genérico que vaza informação sobre a existência da rota

### Metodologia de teste

1. **Enumerar** — Buscar Swagger/OpenAPI, mapear todos os controllers, resolvers e gateways
2. **Auditoria de guard** — Mapear a pilha de decorators por método: quais guards, pipes e interceptors são aplicados em cada nível
3. **Teste de matriz** — Testar cada endpoint em: não autenticado/usuário/admin × HTTP/WS/microsserviço
4. **Sondagem de validação** — Enviar campos extra, tipos errados, objetos aninhados, arrays para achar brechas de pipe
5. **Paridade de transporte** — Mesma operação via HTTP, WebSocket e transporte de microsserviço
6. **Fronteiras de módulo** — Checar se providers de um módulo são acessíveis sem os imports devidos
7. **Checagem de serialização** — Comparar campos crus da entidade com os campos da resposta da API

### Requisitos de validação

- Bypass de guard: requisição a endpoint protegido passando sem auth, mostrando o ponto onde a cadeia de guard quebra
- Bypass de validação: payload com campos extra/malformados afetando a lógica de negócio
- Inconsistência cross-transporte: mesma ação autorizada via HTTP mas explorável via WebSocket/microsserviço
- Vazamento de fronteira de módulo: acessar provider ou dado cruzando fronteiras de módulo não autorizadas
- Vazamento de serialização: resposta contendo campos excluídos (senhas, metadata interna)
- IDOR: requisições lado a lado de usuários diferentes mostrando acesso a dados não autorizados
- Injeção via ORM: query raw com input controlado pelo usuário retornando dados não autorizados, ou evidência por erro da estrutura da query
- Cache poisoning: resposta de requisição não autenticada ou de outro usuário batendo com a resposta cacheada de um usuário autenticado anterior

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
