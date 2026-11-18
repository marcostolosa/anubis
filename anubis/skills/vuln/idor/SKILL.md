---
name: idor
description: Teste de IDOR/BOLA para falhas de autorização no nível de objeto e acesso a dados entre contas
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/idor.md
---

# IDOR

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de IDOR/BOLA para falhas de autorização no nível de objeto e acesso a dados entre contas

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Falhas de autorização no nível de objeto (BOLA/IDOR) levam a exposição de dados entre contas e mudanças de estado não autorizadas em APIs, web, mobile e microsserviços. Trate toda referência de objeto como não confiável até estar provado que ela está amarrada a quem chama.

### Superfície de ataque

**Escopo**
- Acesso horizontal: acessar objetos de outro sujeito do mesmo tipo
- Acesso vertical: acessar objetos/ações privilegiados (só admin, só staff)
- Acesso cross-tenant: quebrar fronteiras de isolamento em sistemas multi-tenant
- Acesso cross-service: token ou contexto aceito pelo serviço errado

**Locais de referência**
- Paths, query params, bodies JSON, form-data, headers, cookies
- claims JWT, argumentos GraphQL, mensagens WebSocket, mensagens gRPC

**Formatos de identificador**
- inteiros, UUID/ULID/CUID, Snowflake, slugs
- chaves compostas (ex.: `{orgId}:{userId}`)
- tokens opacos, blobs codificados em base64/hex

**Referências de relacionamento**
- parentId, ownerId, accountId, tenantId, organization, teamId, projectId, subscriptionId

**Controles de expansão/projeção**
- `fields`, `include`, `expand`, `projection`, `with`, `select`, `populate`
- Muitas vezes contornam autorização em resolvers ou serializers

### Alvos de alto valor

- endpoints de export/backup/reporting (CSV/PDF/ZIP)
- mensageria/mailbox/notificações, logs de auditoria, activity feeds
- Billing: faturas, métodos de pagamento, transações, créditos
- registros de saúde/educação, documentos de RH, PII/PHI/PCI
- ferramentas de admin/staff, impersonation/gestão de sessão
- chaves de file/object storage (URLs assinadas S3/GCS, share links)
- jobs em background: IDs de job de import/export, resultados de task
- recursos multi-tenant: organizações, workspaces, projetos

### Reconhecimento

**Análise de parâmetro**
- Paginação/cursors: `page[offset]`, `page[limit]`, `cursor`, `nextPageToken` (muitas vezes revelam ou aceitam cross-tenant/estado)
- Endpoints de diretório/lista como semeadores: search/list/suggest/export costumam vazar IDs de objeto para exploração secundária
- Encontre params não documentados com `arjun -u <url>` (GET) ou `arjun -u <url> -m POST` -
  revela filtros ocultos como `?include_deleted=1`, `?as_user=…`, `?owner_id=…`
  que com frequência ampliam a superfície de IDOR.

**Técnicas de enumeração**
- Tipos alternativos: `{"id":123}` vs `{"id":"123"}`, arrays vs escalares, objetos vs escalares
- Valores de borda: null/vazio/0/-1/MAX_INT, notação científica, overflows
- Chaves duplicadas/poluição de parâmetro: `id=1&id=2`, chaves duplicadas em JSON `{"id":1,"id":2}` (precedência do parser)
- Caixa/aliasing: userId vs userid vs USER_ID; nomes alternativos como resourceId, targetId, account
- Travessia tipo path traversal em filesystems virtuais: `/files/user_123/../../user_456/report.csv`

**Fontes de UUID/ID opaco**
- logs, exports, bundles JS, endpoints de analytics, e-mails, atividade pública
- IDs baseados em tempo (UUIDv1, ULID) podem ser adivinháveis dentro de uma janela

### Vulnerabilidades-chave

#### Acesso horizontal e vertical

- Troque IDs de objeto entre principals usando o mesmo token para sondar acesso horizontal
- Repita com tokens de menor privilégio para sondar acesso vertical
- Mire atualizações parciais (PATCH, JSON Patch/JSON Merge Patch) para modificações não autorizadas silenciosas

#### Operações bulk e batch

- Endpoints batch (bulk update/delete) muitas vezes validam só o primeiro elemento; inclua IDs cross-tenant no meio do array
- Imports CSV/JSON referenciando IDs de objeto de terceiros (ownerId, orgId) podem contornar as checagens de criação

#### IDOR secundário

- Use endpoints de lista/busca, notificações, e-mails, webhooks e logs do cliente para coletar IDs válidos
- Faça fetch ou mutate desses objetos diretamente
- Manipulação de paginação/cursor para pular filtros e puxar páginas de outros usuários

#### Objetos de job/task

- Acesse IDs de job/task de um usuário para recuperar resultados de outro (`export/{jobId}/download`, `reports/{taskId}`)
- Cancele/aprove jobs de outra pessoa referenciando os IDs de task dela

#### File/object storage

- Paths diretos de objeto ou URLs assinadas com escopo fraco
- Tente mudar prefixo de chave, truques de content-disposition ou assinaturas antigas reutilizadas entre tenants
- Troque share tokens por tokens de outros tenants; tente variações de caixa/URL-encoding

#### GraphQL

- Imponha checagens no nível do resolver: não dependa de um gate de topo
- Verifique se resolvers de campo e de edge amarram o recurso a quem chama em cada salto
- Abuse de batching/aliases para recuperar nós de vários usuários numa request
- Padrões de node global (Relay): decodifique IDs base64 e troque os IDs crus
- Overfetching via fragments em tipos privilegiados

```graphql
query IDOR {
  me { id }
  u1: user(id: "VXNlcjo0NTY=") { email billing { last4 } }
  u2: node(id: "VXNlcjo0NTc=") { ... on User { email } }
}
```

#### Microsserviços e gateways

- Confusão de token: token com escopo para o Serviço A aceito pelo Serviço B por verificação JWT compartilhada mas sem checagem de audience/claims
- Confiança em headers: proxies reversos ou API gateways injetando/confiando em headers como `X-User-Id`, `X-Organization-Id`; tente sobrescrever ou remover
- Perda de contexto: consumidores assíncronos (filas, workers) reprocessam requests sem rechecar autorização

#### Multi-tenant

- Sonde o escopo de tenant por headers, subdomínios e path params (`X-Tenant-ID`, slug da org)
- Tente misturar a org do token com recurso de outra org
- Teste relatórios/rollups de analytics cross-tenant e views admin que agregam vários tenants

#### WebSocket

- Autorização por subscription: garanta que nomes de canal/tópico não sejam adivinháveis (`user_{id}`, `org_{id}`)
- Checagens de subscribe/publish têm que rodar server-side, não só no handshake
- Tente enviar mensagens com IDs de usuário alvo depois de assinar seus próprios canais

#### gRPC

- Campos protobuf diretos (`owner_id`, `tenant_id`) muitas vezes contornam o middleware da camada HTTP
- Valide referências via grpcurl com tokens de principals diferentes

#### Integrações

- Webhooks/callbacks referenciando objetos de terceiros (ex.: `invoice_id`) processados sem verificar a propriedade
- Importers de terceiros sincronizando dados no tenant errado por falta de binding de tenant

### Técnicas de bypass

**Parser e transporte**
- Troca de content-type: `application/json` ↔ `application/x-www-form-urlencoded` ↔ `multipart/form-data`
- Tunneling de método: `X-HTTP-Method-Override`, `_method=PATCH`; ou usar GET em endpoints que aceitam mudanças de estado incorretamente
- Chaves duplicadas em JSON/injeção de array para contornar validadores ingênuos

**Poluição de parâmetro**
- Parâmetros duplicados em query/body para influenciar a precedência server-side (`id=123&id=456`); tente as duas ordens
- Misture caixa/alias nos nomes de param para que gateway e backend discordem (userId vs userid)

**Cache e gateway**
- Confusão de chave em CDN/proxy: respostas cacheadas sem Authorization ou headers de tenant expõem objetos cacheados a outros usuários
- Manipule headers Vary e Accept
- Cadeias de redirect e comportamentos 304/206 podem vazar conteúdo entre tenants

**Janelas de corrida**
- Time-of-check vs time-of-use: mude o ID referenciado entre a validação e a execução usando requests paralelas

**Canais cegos**
- Use respostas diferenciais (status, tamanho, ETag, timing) para detectar existência
- O formato do erro costuma diferir entre objetos próprios e de terceiros
- HEAD/OPTIONS, requests condicionais (`If-None-Match`/`If-Modified-Since`) podem confirmar existência sem o conteúdo completo

### Encadeamento de ataques

- IDOR + CSRF: force vítimas a disparar mudanças não autorizadas em objetos que você descobriu
- IDOR + Stored XSS: pivote para sessões de outros usuários via dados aos quais você obteve acesso
- IDOR + SSRF: exfiltre IDs internos e depois acesse os recursos correspondentes
- IDOR + Race: contorne checagens pontuais com requests simultâneas

### Metodologia de teste

1. **Monte a matriz** - matriz Sujeito × Objeto × Ação (quem pode fazer o quê em qual recurso)
2. **Obtenha principals** - pelo menos dois: dono e não-dono (mais admin/staff se aplicável)
3. **Colete IDs** - capture ao menos um ID de objeto válido por principal a partir de endpoints de lista/busca/export
4. **Teste cross-channel** - exercite cada ação (R/W/D/Export) trocando IDs, tokens, tenants
5. **Variação de transporte** - teste em web, mobile, API, GraphQL, WebSocket, gRPC
6. **Checagem de consistência** - a mesma regra tem que valer independente de transporte, content-type, serialização ou gateway

### Validação

1. Demonstre acesso a um objeto que não pertence a quem chama (conteúdo ou metadata)
2. Mostre que a mesma request falha quando a autorização é aplicada corretamente
3. Prove consistência cross-channel: o mesmo acesso não autorizado por pelo menos dois transportes (ex.: REST e GraphQL)
4. Documente violações de fronteira de tenant (se aplicável)
5. Entregue passos reproduzíveis e evidência (requests/responses de dono vs não-dono)

### Falsos positivos

- Recursos públicos/anônimos por design
- Dados soft-privatizados cujo conteúdo já é público
- Lookups idempotentes de metadata que não revelam conteúdo sensível
- Checagens corretas de nível de linha aplicadas em todos os canais
- Array vazio / null retornado para recurso de outro usuário - enforcement silencioso, não exposição; compare com a visão do dono para confirmar que o dado realmente falta em vez de estar só escondido pelo formato da resposta

### Impacto

- Exposição de dados entre contas (PII/PHI/PCI)
- Mudanças de estado não autorizadas (transferências, mudanças de role, cancelamentos)
- Vazamentos cross-tenant violando fronteiras contratuais e regulatórias
- Risco regulatório (GDPR/HIPAA/PCI), fraude, dano reputacional

### Dicas de operador

1. Sempre teste endpoints de lista/busca/export primeiro; eles são semeadores ricos de ID
2. Monte um corpus de IDs reutilizável a partir de logs, notificações, e-mails e bundles do cliente
3. Alterne content-types e transportes; o middleware de autorização costuma diferir por stack
4. Em GraphQL, valide nas fronteiras do resolver; nunca confie que a auth do pai cobre os filhos
5. Em apps multi-tenant, varie headers de org, subdomínios e path params de forma independente
6. Verifique operações batch/bulk e endpoints de job em background; eles frequentemente pulam checagens por item
7. Inspecione gateways quanto a confiança em header e configuração de cache key
8. Trate UUIDs como não confiáveis; obtenha por OSINT/vazamentos e teste o binding
9. Use diferenciais de timing/tamanho/ETag para confirmação cega quando o conteúdo é mascarado
10. Prove o impacto com diffs precisos de antes/depois e evidência separada por role

### Resumo

A autorização tem que amarrar sujeito, ação e objeto específico em toda request, independente da opacidade do identificador ou do transporte. Se o binding falta em qualquer ponto, o sistema é vulnerável.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
