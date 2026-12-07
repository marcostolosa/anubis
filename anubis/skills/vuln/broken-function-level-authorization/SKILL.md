---
name: broken-function-level-authorization
description: BFLA - falha de autorizacao em nivel de acao entre endpoints, funcoes administrativas, transportes e fluxos de background em APIs REST, GraphQL, gRPC e WebSocket
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Broken Function Level Authorization (BFLA)

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use quando o alvo expõe ações que deveriam ser restritas por papel ou por feature e você
quer provar se um chamador consegue invocar função a que não tem direito: endpoints,
mutations, métodos RPC, eventos de socket, ferramenta administrativa. BFLA é a prima da
IDOR, mas a pergunta é outra: IDOR pergunta "posso tocar NESTE objeto?"; BFLA pergunta
"posso executar ESTA ação?". O bug mora onde o enforcement diverge entre transportes,
gateways e papéis, ou onde o serviço acredita numa dica que veio do cliente.

A regra que você vai provar quebrada: autorização precisa amarrar sujeito × ação no
serviço que executa a ação, em toda requisição e mensagem. Gate de UI, cadeia de middleware
da borda ou etapa anterior do fluxo não substituem checagem em nível de função. O dev
costuma confiar que "a tela não mostra o botão" ou que "o gateway já barrou"; você chama o
backend direto e vê o que sobra.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).
- No mínimo dois principals com papéis diferentes (básico e admin/staff) e, de
  preferência, contas semeadas que você controla dos dois lados. Sem o papel baixo e o
  papel alto para comparar, o veredito não fecha.

## Procedimento
BFLA é falha de autorização em nível de ação. Amarre sujeito × ação na fronteira do serviço
que executa a ação e prove onde esse binding some em um salto de transporte, encoding ou
camada.

### Superfície de ataque

- Authz vertical: ação privilegiada/admin/só-staff alcançável por usuário básico.
- Gate de feature: toggle aplicado na borda ou na UI, não nos serviços centrais.
- Deriva de transporte: REST vs GraphQL vs gRPC vs WebSocket com checagem inconsistente.
- Confiança no gateway: backend acreditando em `X-User-Id`/`X-Role`/`X-Org` injetado por
  proxy/edge.
- Worker/job em background que executa a ação sem rechecar authz.
- Rota legacy ou versão antiga (`/v1` vs `/v2`, mobile vs web) com cadeia de middleware
  mais fraca que a rota atual.

Ações de alto valor para mirar: mudança de papel/permissão, impersonation/sudo,
convite/aceite em org; aprovar/estornar/creditar, override de preço/plano; export/relatório,
exclusão de dado, suspensão/reativação de conta; toggle de feature flag, ajuste de
quota/grant, mudança de licença/seat; configs de segurança (reset de 2FA, override de
verificação de email/telefone). Toda ação que move dinheiro, muda privilégio ou apaga dado
entra primeiro na lista.

### Reconhecimento

Enumere a superfície inteira, não só o que a UI do seu papel mostra:

- Console e API de admin/staff, ferramenta de suporte, endpoint interno exposto pelo
  gateway.
- Botão oculto e caminho de UI desabilitado (atrás de feature flag) que ainda mapeia para
  endpoint vivo. Puxe os bundles JS e procure as rotas que o seu papel não renderiza.
- Schema GraphQL completo via introspection (`__schema`, `__type`), inclusive mutation e
  campo/tipo marcados só-admin; descritor gRPC via server reflection
  (`grpcurl -plaintext host list`).
- Client mobile revelando endpoint ou papel extra no bundle, em string ou em log de rede.
- Documentação OpenAPI/Swagger, incluindo a versão interna, que às vezes lista rota que a
  UI nunca chama.

Sinais de que vale cavar: 401/403 na UI mas 200 na chamada direta à API; status code
diferente entre transportes para a mesma ação; ação que funciona por job em background mas é
negada na chamada direta; e, principalmente, mudar só um header (role/org/tenant) alterando
o acesso sem trocar o token - isso grita confiança cega em header.

### Vulnerabilidades-chave

**Deriva de verbo e aliases.** Método alternativo atingindo a mesma ação (GET executando
mudança de estado; diferenças entre POST, PUT e PATCH; `X-HTTP-Method-Override`,
`X-Method-Override`, `_method=`); endpoint alternativo que executa a mesma ação com checagem
mais fraca (legacy vs v2, mobile vs web, interno vs público).

**Mismatch entre borda e núcleo.** A borda bloqueia mas o RPC do serviço central aceita
direto. Alcance o serviço interno por rota exposta ou por SSRF e veja se ele reaplica authz;
quando o gateway injeta header de identidade, forneça headers conflitantes
(`X-User-Id` do atacante vs claim do token da vítima) e observe a precedência.

**Bypass de feature flag.** Gate checado no cliente: chame o backend direto. Mutation
só-admin exposta mas escondida da UI: invoque pela ferramenta GraphQL ou pelo gRPC.

**Caminhos de job em lote.** Crie um job de export/import onde a criação é permitida mas
`finalize`/`approve` não tem authz própria, e finalize o job de um terceiro. Replique
webhook ou tarefa em background que executa ação privilegiada sem verificar o chamador.

**Caminhos por Content-Type.** Handler JSON vs form vs multipart com stacks de middleware
diferentes: mande a ação pelo parser mais permissivo.

### Técnicas avançadas

**GraphQL.** A checagem precisa estar no resolver de cada mutation e campo; não assuma que a
auth do topo cobre mutation aninhada ou campo admin. Abuse de alias e batching para enfiar
campo privilegiado numa request só e, de quebra, driblar rate limit por operação; persisted
query às vezes pula as transformações de auth que rodam no parse normal.

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
  b: setFeatureFlag(user:$id, flag:"impersonation", value:true){ ok }
}
```

**gRPC.** Auth por método via interceptor precisa validar audience e roles; teste gRPC
direto com token de papel inferior. Reflection lista serviço e método, então chame o método
admin que o gateway HTTP escondia:

```text
grpcurl -plaintext host list
grpcurl -H "authorization: Bearer <token_basico>" -d '{"id":"..."}' host admin.UserService/Promote
```

**WebSocket.** Auth só no handshake é armadilha clássica: garanta authz por mensagem no
evento privilegiado. Entre num canal padrão com token básico e tente emitir a ação restrita
depois:

```json
{"type":"admin:impersonate","userId":"victim-123"}
```

**Multi-tenant.** Ação que exige admin de tenant aplicada só por header ou subdomínio: tente
a ação admin cross-tenant trocando o seletor (`X-Tenant-Id`, subdomínio, `?org=`) com o
mesmo token.

**Microsserviços.** RPC interno confiando na checagem upstream: alcance-o por endpoint
exposto ou por SSRF e confirme se cada serviço reaplica authz em vez de confiar no vizinho.

### Técnicas de bypass

- **Confiança em header.** Forneça `X-User-Id`/`X-Role`/`X-Organization`; remova ou
  contradiga as claims do token e observe qual fonte vence. Teste também duplicação de
  header (dois `X-Role`, borda lê o primeiro, backend lê o último).
- **Sombreamento de rota.** Rota legacy/alternativa (`/admin/v1` vs `/v2/admin`,
  `/internal/...`) que pula a nova cadeia de middleware.
- **Idempotência e retry.** Repita ou replique o endpoint `finalize`/`approve` que aplica
  estado sem rechecar o ator a cada chamada.
- **Confusão de cache key.** Decisão de authz cacheada na borda gerando reuso cross-user;
  teste com `Vary`, troca de sessão e resposta servida de cache.
- **Case e alias de parâmetro.** `role` vs `Role` vs `user_role` para que gateway e backend
  discordem sobre qual campo decide.

### Metodologia de teste

1. **Matriz Ator × Ação.** Unauth, básico, premium, staff/admin; enumere cada ação por
   papel e marque o esperado.
2. **Obtenha token/sessão** para cada papel.
3. **Exercite cada ação** em todos os transportes e encodings (JSON, form, multipart),
   incluindo override de método.
4. **Varie header e seletor** de org/tenant/projeto; teste atrás do gateway e direto no
   serviço.
5. **Inclua fluxo de background:** criação/finalização de job, webhook, fila; confirme se há
   revalidação do ator.

### Validação

1. Mostre um principal de menor privilégio invocando com sucesso uma ação restrita (mesmos
   inputs), enquanto o papel correto também tem sucesso e um papel inferior falha quando o
   controle existe.
2. Entregue evidência em ao menos dois transportes ou encodings, demonstrando o enforcement
   inconsistente.
3. Prove que remover ou alterar o gate do cliente (botão/flag) não muda o sucesso no
   backend.
4. Inclua prova de mudança de estado durável: snapshot antes/depois, log de auditoria e
   fonte autoritativa.

### Falsos positivos

- Endpoint somente-leitura rotulado como admin mas documentado como público.
- Toggle de feature intencionalmente aberto a todos os papéis para preview/beta, com
  política clara.
- Ambiente simulado em que o endpoint admin é stub sem efeito colateral.
- Ação negada no backend que só "parecia" funcionar porque a resposta era genérica; confirme
  a mudança de estado antes de reportar.

### Impacto

- Escalada de privilégio para ação admin/staff.
- Impacto monetário ou de estado: estorno, crédito ou aprovação sem autorização.
- Mudança de config em todo o tenant, impersonation ou exclusão de dado.
- Violação de compliance e auditoria por fluxo de aprovação burlado.

### Dicas de campo

1. Comece pela matriz de papel; teste cada ação com token básico vs admin em
   REST/GraphQL/gRPC.
2. Compare a stack de middleware entre rotas; a cadeia fraca costuma morar na rota legacy ou
   no encoding alternativo.
3. Inspecione o gateway atrás de injeção de header de identidade; nunca confie na identidade
   que o cliente ou o proxy fornece.
4. Trate job e webhook como cidadão de primeira classe: `finalize`/`approve` precisa rechecar
   o ator, não só a existência do job.
5. Prefira PoC mínimo: uma requisição que seta um campo privilegiado ou invoca um método
   admin com token básico, com o diff de estado ao lado.

### Resumo

A autorização precisa amarrar o ator à ação específica na fronteira do serviço, em toda
requisição e mensagem. Gate de UI, gateway e etapa anterior não substituem checagem em nível
de função - e o finding fecha quando o papel baixo executa a ação e o estado muda de verdade.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- a mesma ação em pelo menos dois transportes/encodings mostrando o enforcement
  inconsistente, com papel baixo tendo sucesso e papel inferior falhando onde há controle,
- resultado observado que prova o impacto (mudança de estado durável, dado vazado, bypass),
  com snapshot antes/depois e log de auditoria.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS,
classificação OWASP (API5:2023 BFLA) e evidência vinculada, provando mudança de estado
durável por um chamador sem o direito correspondente.
