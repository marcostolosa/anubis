---
name: mass-assignment
description: Binding automatico de campos do cliente em models/DTOs sem allowlist - escalada de privilegio, tomada de propriedade e bypass de gate via REST e GraphQL, com dicionario de campos e bordas de framework
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Mass Assignment

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use quando um controller ou resolver faz binding automático do corpo da requisição direto
num model/DTO sem allowlist no nível de campo. O cliente injeta atributo que não deveria
poder definir e, com isso, escala privilégio, muda a propriedade de um recurso ou força uma
transição de estado. É classe frequente em API REST/JSON e GraphQL modernas, em helper
create/update de ORM e em serializer aninhado gravável. O apelido autoexplicativo:
"autobinding vulnerability", porque o framework liga o JSON ao objeto sem perguntar quais
campos o chamador tinha direito de setar.

A premissa que você inverte: o dev confia que "o front só manda os campos do formulário".
Você manda os campos que o front nunca mandaria e vê quais o servidor aceita e persiste.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Prefira conta própria/descartável e PoCs mínimos que
  provem mudança de estado durável, não efeito só de UI.
- Dois papéis para comparar (básico e privilegiado) e a visão de leitura do recurso (GET ou
  query GraphQL) para confirmar o que de fato foi gravado.

## Procedimento
Comece mapeando os endpoints de create/update e as mutations GraphQL que fazem binding
automático, e monte a lista de campos candidatos observando o que a resposta devolve, mais
os schemas OpenAPI/GraphQL e os bundles web/mobile em busca de nome de campo e exemplo de
escrita aninhada. A hipótese de trabalho: campo derivado ou sensível que o servidor deveria
recomputar talvez seja aceito cru do cliente. Um truque que acelera: faça um GET do recurso,
copie a resposta inteira, mude o campo sensível e devolva no PUT/PATCH - o servidor
frequentemente aceita de volta o que ele mesmo serializou.

Monte um dicionário por recurso. Os campos planos de maior retorno:

- Privilégio: `isAdmin`, `admin`, `role`, `roles[]`, `permissions[]`, `scopes[]`,
  `status`, `plan`, `tier`, `verified`, `emailVerified`, `isStaff`, `superuser`.
- Propriedade/tenancy: `userId`, `ownerId`, `accountId`, `organizationId`, `tenantId`,
  `workspaceId`, `createdBy`.
- Limites: `usageLimit`, `seatCount`, `maxProjects`, `creditBalance`, `quota`,
  `rateLimit`.
- Feature gate: `features`, `flags`, `betaAccess`, `allowImpersonation`, `internal`.
- Cobrança: `price`, `amount`, `currency`, `prorate`, `trialEnd`, `discount`, `paid`.
- Metadados de segurança: `id` (sobrescrever para colidir com recurso alheio), `createdAt`,
  `mfaEnabled`, `passwordHash` (raro, mas letal quando pega).

Teste-os em variantes de formato, porque o binder que valida um formato nem sempre valida o
outro: array vs escalar; JSON aninhado; objeto sob chave inesperada; caminho com
ponto/colchete (`profile.role`, `profile[role]`, `settings[roles][]`); chave duplicada com
precedência (`{"role":"user","role":"admin"}`, aposte no last-wins); e formato sparse/patch
(JSON Patch `[{"op":"add","path":"/role","value":"admin"}]` e JSON Merge Patch adicionando
caminho proibido).

### Onde o binding escapa

O impacto concreto vem de quatro frentes:

- Escalada de privilégio: setar `role`/`isAdmin`/`permissions` no signup ou no update de
  perfil.
- Tomada de propriedade: mudar `ownerId`/`accountId`/`tenantId` para apossar-se de um
  recurso ou movê-lo entre tenants.
- Bypass de feature gate: habilitar premium/beta, elevar `seatCount`/limites.
- Manipulação de cobrança/entitlement: alterar `plan`/`price`/`prorate`/`trialEnd`/
  `creditBalance` contornando a recomputação no servidor.

Serializer aninhado gravável e relação de ORM estendem tudo isso: permitem criar ou vincular
objeto relacionado fora do escopo do chamador (criar um `membership` admin junto do update
de usuário, por exemplo).

As bordas de framework são onde o bug nasce:

- **Rails:** strong parameters mal configurados, `permit!` largado, e
  `accepts_nested_attributes_for` com aninhamento profundo que deixa gravar associação
  inteira.
- **Laravel:** uso indevido de `$fillable`/`$guarded` (`protected $guarded = []` abre
  tudo), `Model::unguard()` e cast que muta campo oculto.
- **Django REST Framework:** serializer aninhado gravável, `fields = '__all__'`, e brecha de
  `read_only`/`extra_kwargs` em update parcial (PATCH).
- **Spring (Java):** `@ModelAttribute`/data binder sem `setDisallowedFields`, binding de
  propriedade aninhada.
- **Node (Express/Mongoose/Prisma):** `new Model(req.body)`, `Object.assign(doc, req.body)`,
  caminho de schema não filtrado, `select:false` que esconde na leitura mas não impede
  escrita, e default de upsert.

Some os problemas de pipeline: validador que roda depois do binding e não cobre campo extra;
campo descartado silenciosamente na resposta mas persistido por baixo (por isso você sempre
confirma com um GET); e allowlist inconsistente entre mobile, web e gateway.

### Bypasses

Alterne content-type (JSON, form-encoded, multipart, `text/plain`), porque alguns caminhos
de código só validam um deles. Remodele a chave (ponto/colchete/objeto aninhado) para
alcançar o campo por um binder diferente daquele que a allowlist cobre. Em operação bulk,
insira um único objeto malicioso dentro de um lote grande, já que a checagem por item
costuma olhar só o primeiro elemento. E teste corrida/reordenação: dispare duas atualizações
em paralelo, a primeira setando o campo proibido e a segunda normalizando os campos
legítimos, apostando que o estado final retém a mudança proibida.

### Fluxo e validação

Ordem prática: identifique os endpoints create/update e as mutations; capture as respostas
para montar a lista de candidatos; monte o dicionário de campos sensíveis por recurso;
injete os candidatos junto de atualização legítima em todos os transportes e codificações;
faça diff do estado antes/depois entre papéis; e teste as variações (aninhado, array,
formato alternativo, chave duplicada, bulk).

Para validar, mostre uma requisição mínima em que adicionar um campo sensível muda o estado
persistido para um chamador sem privilégio, com evidência antes/depois (body da resposta,
GET seguinte ou query GraphQL) provando o valor do atributo proibido. Em GraphQL, faça diff
do recurso logo após a mutation, porque o efeito costuma aparecer mesmo quando a mutation
retorna só campos filtrados. Demonstre consistência em pelo menos duas codificações ou
canais, e para aninhado/bulk mostre o campo protegido gravado dentro de objeto filho ou
elemento de array. Quantifique o impacto (troca de papel, movimento entre tenants, aumento
de cota, crédito criado).

Descarte como falso positivo: o servidor que recomputa o campo derivado ignorando o cliente;
o campo read-only aplicado de forma consistente em todas as codificações; e a mudança só de
UI sem efeito persistido (o campo volta no body mas some no próximo GET).

## Evidência a capturar
- Par request/response HTTP verbatim do proxy com o campo sensível injetado,
- a prova antes/depois (body, GET seguinte ou query GraphQL) do atributo proibido
  persistido, em pelo menos duas codificações/canais,
- PoC mínimo com os passos de reprodução e o impacto quantificado.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
(API6:2023 / API3:2023) e evidência vinculada. O veredito só é vulnerável quando há mudança
de estado durável para um chamador sem o privilégio correspondente.
