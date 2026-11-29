---
name: idor
description: Autorização no nível de objeto (BOLA/IDOR) - acesso e mutação de recursos de outras contas e tenants quando a referência não está amarrada a quem chama
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# IDOR

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a aplicação referencia objetos por um identificador (path, query, body, header,
claim de JWT, argumento GraphQL, mensagem WebSocket/gRPC) e você precisa provar se a
autorização amarra esse objeto a quem faz a chamada. É a classe para exposição de dados
entre contas, quebra de isolamento multi-tenant e mudança de estado não autorizada.
Parta do princípio oposto ao do desenvolvedor: toda referência de objeto é não
confiável até estar provado o binding com o chamador, por mais opaco que o ID pareça.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Tenha ao menos dois principals (dono e não-dono, mais
  admin/staff se aplicável) para comparar respostas sem tocar em dados de terceiros reais.

## Procedimento
A base do trabalho é a matriz Sujeito x Objeto x Ação: quem pode fazer o quê sobre qual
recurso. Com pelo menos dois principals em mãos, colete um ID de objeto válido por
principal a partir dos endpoints semeadores (list, search, suggest, export costumam
vazar IDs) e então exercite cada ação (ler, escrever, deletar, exportar) trocando IDs,
tokens e tenants. A regra tem que valer igual em qualquer transporte, content-type,
serialização ou gateway; a falha aparece onde o binding some em algum desses pontos.

No reconhecimento, foque nas referências de relacionamento (`parentId`, `ownerId`,
`accountId`, `tenantId`, `organization`, `projectId`) e nos controles de
expansão/projeção (`fields`, `include`, `expand`, `projection`, `populate`), que com
frequência contornam a autorização em resolvers e serializers. Paginação e cursors
(`page[offset]`, `cursor`, `nextPageToken`) às vezes aceitam ou revelam estado
cross-tenant. Use `arjun` para descobrir params não documentados (`?include_deleted=1`,
`?as_user=`, `?owner_id=`) que ampliam a superfície. IDs opacos (UUID, ULID) não são
proteção: colete-os de logs, exports, bundles JS, e-mails e atividade pública, e lembre
que IDs baseados em tempo (UUIDv1, ULID) podem ser adivinháveis dentro de uma janela.

### Onde o binding costuma faltar

**Horizontal e vertical.** Troque IDs entre principals usando o mesmo token (horizontal)
e repita com token de menor privilégio (vertical). Mire atualizações parciais (PATCH,
JSON Patch/Merge Patch) para modificações silenciosas.

**Operações bulk e secundário.** Endpoints batch muitas vezes validam só o primeiro
item: inclua IDs cross-tenant no meio do array. Imports CSV/JSON referenciando
`ownerId`/`orgId` de terceiros podem furar checagens de criação. No IDOR secundário,
use list/search, notificações, e-mails, webhooks e logs do cliente para coletar IDs
válidos e então fazer fetch/mutate direto, ou manipular paginação para puxar páginas de
outros usuários.

**Jobs e storage.** Acesse `export/{jobId}/download` ou `reports/{taskId}` de outro
usuário; cancele ou aprove jobs alheios. Em file/object storage, tente mudar prefixo de
chave, reusar URLs assinadas entre tenants e variar caixa/URL-encoding de share tokens.

**GraphQL.** O gate tem que estar no resolver de campo e de edge, amarrando o recurso ao
chamador em cada salto - não confie num gate de topo. Abuse de batching/aliases para
puxar nós de vários usuários numa request, decodifique IDs base64 de node global (Relay)
e troque o ID cru, e faça overfetch via fragments em tipos privilegiados:

```graphql
query IDOR {
  me { id }
  u1: user(id: "VXNlcjo0NTY=") { email billing { last4 } }
  u2: node(id: "VXNlcjo0NTc=") { ... on User { email } }
}
```

**Microsserviços, multi-tenant e outros transportes.** Procure confusão de token (token
do Serviço A aceito pelo B por verificação JWT compartilhada sem checagem de audience),
confiança em headers injetados pelo gateway (`X-User-Id`, `X-Organization-Id`: tente
sobrescrever ou remover) e perda de contexto em consumidores assíncronos que
reprocessam sem rechecar auth. Sonde o escopo de tenant por header, subdomínio e path
de forma independente. Em WebSocket, garanta que canais não sejam adivinháveis
(`user_{id}`) e que o subscribe/publish seja checado server-side, não só no handshake;
em gRPC, campos protobuf diretos (`owner_id`) costumam furar o middleware HTTP, então
valide com `grpcurl` e tokens diferentes.

### Bypasses e encadeamentos

Alterne content-type (JSON/form/multipart) e tunele método (`X-HTTP-Method-Override`,
`_method=PATCH`, GET em endpoints que aceitam mudança de estado) para atingir
middlewares de autorização diferentes por stack. Polua parâmetros (`id=123&id=456` nas
duas ordens; chaves duplicadas em JSON) e misture caixa/alias (`userId` vs `userid`)
para que gateway e backend discordem. Explore confusão de chave de cache em CDN/proxy
(respostas sem `Authorization`/tenant servidas a outros), manipulação de `Vary`/`Accept`
e comportamentos 304/206. Em corridas TOCTOU, mude o ID referenciado entre a validação e
a execução com requests paralelas. Quando o conteúdo é mascarado, use canais cegos:
diferenciais de status, tamanho, ETag e timing, formato de erro distinto entre objeto
próprio e alheio, e requests condicionais (`If-None-Match`, HEAD/OPTIONS) para confirmar
existência. Os encadeamentos fortes combinam IDOR com CSRF (forçar a vítima a disparar a
mudança), com Stored XSS (pivotar para sessões), com SSRF (exfiltrar IDs internos e
acessá-los) e com corrida.

### Validação

Demonstre acesso a um objeto que não pertence ao chamador (conteúdo ou metadata) e
mostre que a mesma request falha quando a autorização é aplicada corretamente. Prove
consistência cross-channel: o mesmo acesso não autorizado por pelo menos dois
transportes (por exemplo REST e GraphQL). Documente violações de fronteira de tenant.
Entregue passos reproduzíveis com requests/responses de dono vs não-dono lado a lado, e
diffs precisos de antes/depois por papel. Descarte como falso positivo o recurso público
por design, o dado soft-privado já público, o lookup idempotente de metadata não
sensível, o enforcement correto em todos os canais e o array vazio/null retornado para
recurso alheio (é enforcement silencioso, não exposição - confirme comparando com a visão
do dono que o dado realmente falta, em vez de só estar oculto pelo formato da resposta).

## Evidência a capturar
- Par request/response HTTP verbatim do proxy, de dono e de não-dono lado a lado,
- a mesma request falhando sob autorização correta, e a prova de consistência em pelo
  menos dois transportes quando aplicável,
- PoC mínimo com diffs de antes/depois por papel e delimitação de tenant/escopo.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
e evidência vinculada. O veredito só é vulnerável quando o binding sujeito-ação-objeto
falta em algum ponto comprovado da request.
