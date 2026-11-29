---
name: mass-assignment
description: Binding automático de campos do cliente em models/DTOs sem allowlist - escalada de privilégio, tomada de propriedade e bypass de gate via REST e GraphQL
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Mass Assignment

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando um controller ou resolver faz binding automático do corpo da requisição direto em
um model/DTO sem allowlist no nível de campo. O cliente injeta atributos que não deveria
poder definir e, com isso, escala privilégio, muda a propriedade de um recurso ou força
uma transição de estado. É classe frequente em APIs REST/JSON e GraphQL modernas, em
helpers create/update de ORM e em serializers aninhados graváveis.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Prefira conta própria/descartável e PoCs mínimos que
  provem mudança de estado durável, não efeito só de UI.

## Procedimento
Comece mapeando os endpoints de create/update e as mutations GraphQL que fazem binding
automático, e monte a lista de campos candidatos observando o que a resposta retorna,
além dos schemas OpenAPI/GraphQL e dos bundles web/mobile em busca de nomes de campo e
exemplos de escrita aninhada. A hipótese de trabalho: campos derivados/sensíveis que o
servidor deveria recomputar talvez sejam aceitos crus do cliente.

Monte um dicionário por recurso. Os campos planos de maior retorno são os de privilégio
(`isAdmin`, `role`, `roles[]`, `permissions[]`, `status`, `plan`, `tier`, `verified`,
`emailVerified`), de propriedade/tenancy (`userId`, `ownerId`, `accountId`,
`organizationId`, `tenantId`, `workspaceId`), de limites (`usageLimit`, `seatCount`,
`maxProjects`, `creditBalance`), de feature gate (`features`, `flags`, `betaAccess`,
`allowImpersonation`) e de cobrança (`price`, `amount`, `currency`, `prorate`,
`trialEnd`). Teste-os em variantes de formato: array vs escalar, JSON aninhado, objeto
sob chave inesperada, caminhos com ponto/colchete (`profile.role`, `profile[role]`,
`settings[roles][]`), chaves duplicadas com precedência (`{"role":"user","role":"admin"}`)
e formatos sparse/patch (JSON Patch/Merge Patch adicionando caminhos proibidos).

### Onde o binding escapa

O impacto concreto vem de escalada de privilégio (definir role/isAdmin/permissions no
signup ou update de perfil), tomada de propriedade (mudar `ownerId`/`accountId`/`tenantId`
para apossar-se de um recurso ou movê-lo entre tenants), bypass de feature gate
(habilitar premium/beta, elevar limites/seatCount) e manipulação de cobrança/entitlement
(alterar `plan`/`price`/`prorate`/`trialEnd`/`creditBalance` contornando a recomputação
no servidor). Serializers aninhados graváveis e relações de ORM estendem isso: permitem
criar ou vincular objetos relacionados fora do escopo do chamador.

As bordas de framework são onde o bug nasce. Em Rails, strong parameters mal
configurados e `accepts_nested_attributes_for` com aninhamento profundo; em Laravel, uso
indevido de `$fillable`/`$guarded` (`guarded=[]` abre tudo) e casts mutando campos
ocultos; em Django REST Framework, serializer aninhado gravável e brechas de
`read_only`/`extra_kwargs` em updates parciais; em Mongoose/Prisma, caminhos de schema
não filtrados, `select:false` que não impede escrita e defaults de upsert. Some os
problemas de pipeline: validadores que rodam depois do binding e não cobrem campos
extras, campos descartados silenciosamente na resposta mas persistidos por baixo, e
allowlists inconsistentes entre mobile/web/gateway.

### Bypasses

Alterne content-type (JSON, form-encoded, multipart, text/plain), porque alguns caminhos
de código só validam um deles. Remodele a chave (ponto/colchete/objeto) para alcançar o
campo aninhado por um binder diferente. Em operações bulk, insira um único objeto
malicioso dentro de um lote grande, já que a checagem por item costuma ser ignorada. E
teste corrida/reordenação: faça correr duas atualizações, a primeira definindo o campo
proibido e a segunda normalizando, apostando que o estado final retém a mudança.

### Fluxo e validação

Ordem prática: identifique os endpoints create/update e as mutations; capture as
respostas para montar a lista de candidatos; monte o dicionário de campos sensíveis por
recurso; injete os candidatos junto de atualizações legítimas em todos os transportes e
codificações; faça diff do estado antes/depois entre papéis; e teste as variações
(aninhado, array, formato alternativo, chaves duplicadas, bulk).

Para validar, mostre uma requisição mínima em que adicionar um campo sensível muda o
estado persistido para um chamador sem privilégio, com evidência antes/depois (body da
resposta, GET seguinte ou query GraphQL) provando o valor do atributo proibido. Em
GraphQL, faça diff do recurso logo após a mutation, porque o efeito costuma aparecer
mesmo quando a mutation retorna campos filtrados. Demonstre consistência em pelo menos
duas codificações ou canais, e para aninhado/bulk mostre campos protegidos gravados
dentro de objetos filhos ou elementos de array. Quantifique o impacto (troca de papel,
movimento entre tenants, aumento de cota). Descarte como falso positivo o servidor que
recomputa campos derivados ignorando o cliente, o campo read-only aplicado de forma
consistente em todas as codificações e a mudança só de UI sem efeito persistido.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy com o campo sensível injetado,
- a prova antes/depois (body, GET seguinte ou query GraphQL) do atributo proibido
  persistido, em pelo menos duas codificações/canais,
- PoC mínimo com os passos de reprodução e o impacto quantificado.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidência vinculada. O veredito só é vulnerável quando há mudança de estado durável para
um chamador sem o privilégio correspondente.
