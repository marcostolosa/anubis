---
name: idor
description: Autorização em nível de objeto (BOLA/IDOR) - ler e mutar recursos de outras contas e tenants quando a referência não está presa a quem fez a chamada
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# IDOR

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use sempre que a aplicação aponta para um objeto por um identificador: seja ele path,
query string, corpo, header, claim de JWT, argumento GraphQL ou mensagem de
WebSocket/gRPC. O trabalho é provar se a autorização amarra aquele objeto a quem está
pedindo. Essa é a classe que entrega vazamento de dados entre contas, quebra de
isolamento multi-tenant e mudança de estado sem permissão. Inverta a premissa do dev:
para ele o ID é confiável porque "é difícil de adivinhar"; para você toda referência de
objeto é hostil até o binding com o chamador estar provado, não importa quão opaco o ID
pareça. UUID bonito não é controle de acesso.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); confirme o alvo
  in-scope antes de qualquer teste.
- Sandbox de pé e proxy de evidência gravando todos os pares request/response. Sem o par
  bruto lado a lado, o finding não fecha.
- Perfil de ruído/budget definido. Tenha no mínimo dois principals (dono e não-dono, mais
  admin/staff quando aplicável) para comparar respostas sem encostar em dado real de
  terceiros. O ideal são contas semeadas que você mesmo controla nos dois lados.

## Procedimento
A espinha dorsal é a matriz Sujeito x Objeto x Ação: quem pode fazer o quê sobre qual
recurso. Com pelo menos dois principals na mão, colete um ID de objeto válido por
principal a partir dos endpoints semeadores (list, search, suggest e export costumam
vazar ID a rodo) e exercite cada ação (ler, escrever, deletar, exportar) trocando IDs,
tokens e tenants. A regra de autorização tem que valer idêntica em qualquer transporte,
content-type, serialização ou gateway. A falha mora exatamente no ponto onde o binding
some em um desses saltos.

No recon, cave as referências de relacionamento (`parentId`, `ownerId`, `accountId`,
`tenantId`, `organization`, `projectId`) e os controles de expansão/projeção (`fields`,
`include`, `expand`, `projection`, `populate`), que vivem furando a autorização dentro de
resolvers e serializers porque o gate roda no objeto raiz e esquece os objetos
aninhados. Paginação e cursors (`page[offset]`, `cursor`, `nextPageToken`) às vezes
aceitam ou revelam estado cross-tenant, então decodifique o cursor (muita vez é só
base64 de `{"offset":0,"tenant":"..."}`) e adultere. Use `arjun` ou `param-miner` para
descobrir parâmetros não documentados (`?include_deleted=1`, `?as_user=`, `?owner_id=`,
`?debug=1`, `?admin=true`) que ampliam a superfície. ID opaco não é proteção: colete de
logs, exports, bundles JS, e-mails, cabeçalhos de resposta e atividade pública; e lembre
que ID baseado em tempo (UUIDv1, ULID, snowflake) carrega timestamp e às vezes MAC, então
é previsível dentro de uma janela. Sequencial então (ID autoincrement, ObjectId do
Mongo com contador) é farm aberto: enumere com `ffuf`/`wfuzz` filtrando por tamanho e
status.

### Onde o binding costuma faltar

**Horizontal e vertical.** Troque IDs entre principals usando o mesmo token (horizontal)
e repita com token de menor privilégio para alcançar recurso de papel mais alto
(vertical). Mire atualização parcial (PATCH, JSON Patch, JSON Merge Patch) para
modificação silenciosa de um campo que o fluxo de UI jamais exporia, tipo
`{"role":"admin"}` ou `{"ownerId":"<voce>"}`.

**Operações bulk e secundário.** Endpoint batch quase sempre valida só o primeiro item do
array: enfie IDs cross-tenant do segundo em diante. Import CSV/JSON referenciando
`ownerId`/`orgId` de terceiros fura checagem de criação porque o validador olha o
cabeçalho e confia no resto. No IDOR secundário, use list/search, notificações, e-mails,
webhooks e logs do próprio cliente para juntar IDs válidos e então fazer fetch/mutate
direto, ou manipular paginação para arrastar páginas de outros usuários.

**Jobs e storage.** Pegue `export/{jobId}/download` ou `reports/{taskId}` de outro
usuário; cancele ou aprove job alheio. Em file/object storage, troque o prefixo da chave,
reuse URL assinada entre tenants (a assinatura cobre o path, não a identidade de quem
baixa) e varie caixa e URL-encoding do share token. Em S3/GCS buckets com path
previsível (`/uploads/{userId}/{file}`) o traversal de userId entrega tudo.

**GraphQL.** O gate precisa estar no resolver de campo e no de edge, prendendo o recurso
ao chamador em cada salto; não confie em gate só no topo da query. Abuse de
batching/aliases para puxar nós de vários usuários numa request só (e assim escapar de
rate limit por operação), decodifique o node global ID base64 do Relay e troque o ID cru
por dentro, e faça overfetch via fragments em tipos privilegiados:

```graphql
query IDOR {
  me { id }
  u1: user(id: "VXNlcjo0NTY=") { email billing { last4 } }
  u2: node(id: "VXNlcjo0NTc=") { ... on User { email } }
}
```

Mire também mutations expostas sem gate (`updateUser(id:...)`), e inspecione o schema via
introspection (`__schema`) para achar campos sensíveis que a UI nunca chama.

**Microsserviços, multi-tenant e outros transportes.** Procure confusão de token (token do
Serviço A aceito pelo B porque compartilham a mesma chave de verificação JWT e ninguém
checa `aud`), confiança cega em header injetado pelo gateway (`X-User-Id`,
`X-Organization-Id`, `X-Tenant-Id`: tente sobrescrever, duplicar ou remover) e perda de
contexto em consumidor assíncrono que reprocessa a mensagem sem revalidar auth. Sonde o
escopo de tenant por header, por subdomínio e por path de forma independente, porque
costumam divergir. Em WebSocket, garanta que o canal não seja adivinhável (`user_{id}`) e
que o subscribe/publish seja checado server-side a cada mensagem, não só no handshake; em
gRPC, campo protobuf direto (`owner_id` no corpo) fura o middleware HTTP de autorização,
então valide com `grpcurl` e tokens diferentes.

### Bypasses e encadeamentos

Alterne content-type (JSON, form-urlencoded, multipart) e tunele método
(`X-HTTP-Method-Override`, `X-Method-Override`, `_method=PATCH`, GET em endpoint que
aceita mudança de estado) para cair em middleware de autorização diferente conforme a
stack. Polua parâmetro (`id=123&id=456` nas duas ordens; chave duplicada em JSON, que
backends resolvem como first-wins ou last-wins de forma incoerente) e misture
caixa/alias (`userId` vs `userid` vs `user_id`) para que gateway e backend discordem sobre
qual valor vale. Explore confusão de chave de cache em CDN/proxy (resposta cacheada sem
levar `Authorization`/tenant na chave e servida a outro usuário), manipulação de
`Vary`/`Accept` e comportamento de 304/206. Em corrida TOCTOU, troque o ID referenciado
entre a validação e a execução disparando requests em paralelo (HTTP/2 single-packet
attack ou `turbo intruder` espremem a janela). Quando o conteúdo volta mascarado, use
canal cego: diferença de status, de tamanho, de ETag e de timing, formato de erro
distinto entre objeto próprio e alheio (`404` para inexistente vs `403` para existente
que não é seu já entrega enumeração), e request condicional (`If-None-Match`, HEAD,
OPTIONS) para confirmar existência sem ler o corpo. Os encadeamentos fortes somam IDOR com
CSRF (força a vítima a disparar a mutação), com Stored XSS (pivota para a sessão dela),
com SSRF (exfiltra ID interno e depois acessa) e com corrida.

### Validação

Demonstre acesso a um objeto que não pertence ao chamador (conteúdo ou metadata) e mostre
que a mesma request falha quando a autorização é aplicada direito. Prove consistência
cross-channel: o mesmo acesso não autorizado por pelo menos dois transportes (REST e
GraphQL, por exemplo). Documente toda violação de fronteira de tenant. Entregue passos
reproduzíveis com request/response de dono vs não-dono lado a lado, e diff preciso de
antes/depois por papel. Descarte como falso positivo: recurso público por design; dado
soft-privado que já é público em outro lugar; lookup idempotente de metadata não
sensível; enforcement correto em todos os canais; e array vazio ou null devolvido para
recurso alheio (isso é enforcement silencioso, não exposição; confirme comparando com a
visão do dono que o dado de fato não vem, em vez de só estar escondido pelo formato da
resposta).

## Evidência a capturar
- Par request/response HTTP verbatim do proxy, de dono e de não-dono lado a lado,
- a mesma request falhando sob autorização correta, e a prova de consistência em pelo
  menos dois transportes quando aplicável,
- PoC mínimo com diff de antes/depois por papel e delimitação de tenant/escopo.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
(API1:2023 BOLA / API5:2023 BFLA) e evidência vinculada. O veredito só é vulnerável
quando o binding sujeito-ação-objeto falta em um ponto comprovado da request.
