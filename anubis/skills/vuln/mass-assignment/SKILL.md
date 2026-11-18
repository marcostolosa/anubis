---
name: mass-assignment
description: Teste de mass assignment para binding não autorizado de campos e escalada de privilégio via parâmetros de API
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/mass_assignment.md
---

# Mass Assignment

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de mass assignment para binding não autorizado de campos e escalada de privilégio via parâmetros de API

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Mass assignment vincula campos fornecidos pelo cliente diretamente em models/DTOs sem allowlists no nível de campo. Costuma levar a escalada de privilégio, mudança de propriedade e transições de estado não autorizadas em APIs modernas e GraphQL.

### Superfície de ataque

- REST/JSON, inputs GraphQL, bodies form-encoded e multipart
- Model binding em controllers/resolvers; helpers create/update do ORM
- Relações aninhadas graváveis, updates sparse/patch, endpoints em lote

### Reconhecimento

#### Mapa da superfície

- Controllers com binding automático (ex.: request.json → model)
- Tipos de input GraphQL espelhando models; ferramentas admin/staff expostas via API
- Schemas OpenAPI/GraphQL: descubra campos ou enums ocultos
- Bundles do cliente e apps mobile: inspecione formulários e payloads de mutation em busca de nomes de campo

#### Estratégias de parâmetro

- Campos planos: `isAdmin`, `role`, `roles[]`, `permissions[]`, `status`, `plan`, `tier`, `premium`, `verified`, `emailVerified`
- Propriedade/tenancy: `userId`, `ownerId`, `accountId`, `organizationId`, `tenantId`, `workspaceId`
- Limites/cotas: `usageLimit`, `seatCount`, `maxProjects`, `creditBalance`
- Feature flags/gates: `features`, `flags`, `betaAccess`, `allowImpersonation`
- Cobrança: `price`, `amount`, `currency`, `prorate`, `nextInvoice`, `trialEnd`

#### Variantes de formato

- Formatos alternativos: arrays vs escalares; JSON aninhado; objetos sob chaves inesperadas
- Caminhos com ponto/colchete: `profile.role`, `profile[role]`, `settings[roles][]`
- Chaves duplicadas e precedência: `{"role":"user","role":"admin"}`
- Formatos sparse/patch: JSON Patch/JSON Merge Patch; tente adicionar caminhos proibidos

#### Codificações e canais

- Content-types: `application/json`, `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`
- GraphQL: adicione campos suspeitos aos objetos de input; faça overfetch da resposta para detectar mudanças
- Batch/bulk: arrays de objetos; verifique se a allowlist por item não foi ignorada

### Vulnerabilidades principais

#### Escalada de privilégio

- Defina role/isAdmin/permissions durante signup ou atualização de perfil
- Alterne flags de admin/staff onde estiverem expostas

#### Tomada de propriedade

- Mude ownerId/accountId/tenantId para tomar posse de recursos
- Mova objetos entre usuários/tenants

#### Bypass de feature gate

- Habilite flags de premium/beta/feature pelos campos flags/features
- Eleve limites/seatCount/cotas

#### Cobrança e entitlements

- Modifique plan/price/prorate/trialEnd ou creditBalance
- Contorne a recomputação no servidor

#### Escritas aninhadas e de relação

- Serializers aninhados graváveis ou relações de ORM permitem criar ou vincular objetos relacionados além do escopo do chamador

### Técnicas avançadas

#### Especificidades de GraphQL

- Falta de authz no nível de campo em tipos de input: tente campos proibidos nos inputs de mutation
- Combine com aliasing/batching para comparar efeitos
- Use fragments para fazer overfetch dos campos alterados imediatamente após a mutation

#### Bordas de framework ORM

- **Rails**: strong parameters mal configurados ou aninhamento profundo via `accepts_nested_attributes_for`
- **Laravel**: uso indevido de $fillable/$guarded; `guarded=[]` abre tudo; casts mutando campos ocultos
- **Django REST Framework**: serializer aninhado gravável, brechas de read_only/extra_kwargs, updates parciais
- **Mongoose/Prisma**: caminhos de schema não filtrados; `select:false` não impede escrita; defaults de upsert

#### Brechas de parser e validador

- Validadores rodam depois do binding e não cobrem campos extras
- Campos desconhecidos descartados silenciosamente na resposta mas persistidos por baixo
- Allowlists inconsistentes entre mobile/web/gateway; codificações alternativas contornam o pipeline de validação

### Técnicas de bypass

#### Troca de Content-Type

- Alterne JSON ↔ form-encoded ↔ multipart ↔ text/plain; alguns caminhos de código só validam um deles

#### Variantes de caminho de chave

- Remodelagem com ponto/colchete/objeto para alcançar campos aninhados por binders diferentes

#### Caminhos em lote

- Checagens por item ignoradas em operações bulk
- Insira um único objeto malicioso dentro de um lote grande

#### Corrida e reordenação

- Faça correr duas atualizações: a primeira define o campo proibido, a segunda normaliza
- O estado final pode reter a mudança proibida

### Metodologia de teste

1. **Identifique endpoints** - Endpoints de create/update e mutations GraphQL
2. **Capture respostas** - Observe os campos retornados para montar a lista de candidatos
3. **Monte um dicionário de campos sensíveis** - Por recurso: role, isAdmin, ownerId, status, plan, limits, flags
4. **Injete candidatos** - Junto com atualizações legítimas, em todos os transportes e codificações
5. **Compare estado** - Diff antes/depois entre papéis
6. **Teste variações** - Objetos aninhados, arrays, formatos alternativos, chaves duplicadas, operações em lote

### Validação

1. Mostre uma requisição mínima em que adicionar um campo sensível muda o estado persistido para um chamador sem privilégio
2. Forneça evidência antes/depois (body da resposta, GET seguinte ou query GraphQL) provando o valor do atributo proibido
3. Demonstre consistência em pelo menos duas codificações ou canais
4. Para aninhado/bulk, mostre que campos protegidos são gravados dentro de objetos filhos ou elementos de array
5. Quantifique o impacto (ex.: troca de papel, movimento entre tenants, aumento de cota) e a reprodutibilidade

### Falsos positivos

- O servidor recomputa campos derivados (plan/price/role) ignorando a entrada do cliente
- Campos marcados como read-only e aplicados de forma consistente em todas as codificações
- Mudanças apenas do lado da UI sem efeito persistido

### Impacto

- Escalada de privilégio e acesso a funcionalidades de admin
- Tomada de recurso entre tenants ou entre contas
- Manipulação financeira/de cobrança e abuso de cota
- Bypass de política/aprovação alternando flags de verificação ou status

### Dicas de especialista

1. Monte um dicionário de campos sensíveis por recurso e faça fuzzing sistemático
2. Sempre teste formatos e codificações alternativos; muitos validadores são específicos a formato/CT
3. Em GraphQL, faça diff do recurso imediatamente após a mutation; os efeitos costumam aparecer mesmo que a mutation retorne campos filtrados
4. Inspecione SDKs/apps mobile em busca de nomes de campo ocultos e exemplos de escrita aninhada
5. Prefira PoCs mínimos que provem mudança de estado durável; evite efeitos só de UI

### Resumo

Mass assignment é eliminado com mapeamento explícito e autorização por campo. Trate todo atributo fornecido pelo cliente — especialmente inputs aninhados ou em lote — como não confiável até ser validado contra uma allowlist e o escopo do chamador.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
