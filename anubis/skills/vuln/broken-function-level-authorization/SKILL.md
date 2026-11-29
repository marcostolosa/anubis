---
name: broken-function-level-authorization
description: BFLA - falha de autorização em nível de ação entre endpoints, funções administrativas e operações de API
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Broken Function Level Authorization (BFLA)

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo expõe ações que deveriam ser restritas por papel ou feature, e você quer saber se um chamador consegue invocar funções às quais não tem direito - endpoints, mutations, ferramentas administrativas. Aparece quando o enforcement difere entre transportes, gateways ou papéis, ou quando o serviço confia em dica vinda do client.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
BFLA é falha de autorização em nível de ação. A regra: amarre sujeito × ação no serviço que executa a ação. Gate de UI, gateway ou etapa anterior não substitui checagem em nível de função.

### Superfície de ataque

- Authz vertical: ação privilegiada/admin/só-staff alcançável por usuário básico.
- Gate de feature: toggle aplicado na borda/UI, não nos serviços centrais.
- Deriva de transporte: REST vs GraphQL vs gRPC vs WebSocket com checagem inconsistente.
- Confiança no gateway: backend confiando em X-User-Id/X-Role injetado por proxy/edge.
- Worker/job em background executando ação sem rechecar authz.

Ações de alto valor para mirar: mudança de papel/permissão, impersonation/sudo, convite/aceite em org; aprovar/estornar/creditar, override de preço/plano; export/relatório, exclusão de dado, suspensão/reativação de conta; toggle de feature flag, ajuste de quota/grant, mudança de licença/seat; configs de segurança (reset de 2FA, override de verificação de email/telefone).

### Reconhecimento

Enumere a superfície: console e API de admin/staff, ferramenta de suporte, endpoint interno exposto pelo gateway; botão oculto e caminho de UI desabilitado (atrás de feature flag) que ainda mapeia para endpoint vivo; schema GraphQL (mutation e campo/tipo só-admin) e descritor gRPC via reflection; client mobile revelando endpoint/papel extra no bundle ou em log de rede.

Sinais de que vale investigar: 401/403 na UI mas 200 na chamada direta à API; status code diferente entre transportes; ação que funciona por job em background mas é negada na chamada direta; mudar só header (role/org) alterando o acesso sem trocar o token.

### Vulnerabilidades-chave

**Deriva de verbo e aliases** - método alternativo (GET executando mudança de estado; diferenças POST vs PUT vs PATCH; X-HTTP-Method-Override/_method); endpoint alternativo executando a mesma ação com checagem mais fraca (legacy vs v2, mobile vs web).

**Mismatch entre borda e núcleo** - a borda bloqueia mas o RPC do serviço central aceita direto (chame o serviço interno por rota exposta ou SSRF); header de identidade injetado pelo gateway sobrepondo as claims do token (forneça headers conflitantes para testar a precedência).

**Bypass de feature flag** - gate checado no client (chame o backend direto); mutation só-admin exposta mas escondida na UI (invoque via ferramenta GraphQL ou gRPC).

**Caminhos de job em lote** - crie job de export/import onde a criação é permitida mas finalize/approve não tem authz, e finalize job de terceiro; replique webhook/tarefa em background que executa ação privilegiada sem verificar o chamador.

**Caminhos por Content-Type** - handler JSON vs form vs multipart com middlewares diferentes: envie a ação pelo parser mais permissivo.

### Técnicas avançadas

**GraphQL** - checagem em nível de resolver por mutation/campo; não assuma que a auth do topo cobre mutation aninhada ou campo admin. Abuse de alias/batching para enfiar campo privilegiado; persisted query às vezes pula as transformações de auth.

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
}
```

**gRPC** - auth por método via interceptor precisa aplicar audience/roles; teste gRPC direto com token de papel inferior. Reflection lista serviço/método; chame método admin que o gateway escondeu.

**WebSocket** - auth só no handshake: garanta authz por mensagem em evento privilegiado (ex.: `admin:impersonate`). Tente emitir ação privilegiada depois de entrar em canal padrão.

**Multi-tenant** - ação que exige admin de tenant aplicada só por header/subdomínio: tente ação admin cross-tenant trocando o seletor com o mesmo token.

**Microsserviços** - RPC interno confiando na checagem upstream: alcance-o por endpoint exposto ou SSRF e verifique se cada serviço reaplica authz.

### Técnicas de bypass

- **Confiança em header**: forneça X-User-Id/X-Role/X-Organization; remova ou contradiga as claims do token e observe qual fonte vence.
- **Sombreamento de rota**: rota legacy/alternativa (`/admin/v1` vs `/v2/admin`) que pula a nova cadeia de middleware.
- **Idempotência e retry**: repita ou replique endpoint finalize/approve que aplica estado sem rechecar o ator a cada chamada.
- **Confusão de cache key**: decisão de authz cacheada na borda gerando reuso cross-user; teste com Vary e troca de sessão.

### Metodologia de teste

1. **Matriz Ator × Ação** - unauth, básico, premium, staff/admin; enumere ação por papel.
2. **Obtenha token/sessão** - para cada papel.
3. **Exercite cada ação** - em todos os transportes e encodings (JSON, form, multipart), incluindo override de método.
4. **Varie header e seletor** - org/tenant/projeto; teste atrás do gateway vs direto no serviço.
5. **Inclua fluxo de background** - criação/finalização de job, webhook, fila; confirme a revalidação.

### Validação

1. Mostre um principal de menor privilégio invocando com sucesso uma ação restrita (mesmos inputs), enquanto o papel correto também tem sucesso e outro papel inferior falha.
2. Entregue evidência em ao menos dois transportes ou encodings demonstrando enforcement inconsistente.
3. Demonstre que remover/alterar gate do client (botão/flag) não muda o sucesso no backend.
4. Inclua prova de mudança de estado durável: snapshot antes/depois, log de auditoria e fonte autoritativa.

### Falsos positivos

- Endpoint somente-leitura rotulado como admin mas documentado publicamente.
- Toggle de feature intencionalmente aberto a todos os papéis para preview/beta, com política clara.
- Ambiente simulado em que o endpoint admin é stub sem efeito colateral.

### Impacto

- Escalada de privilégio para ação admin/staff.
- Impacto monetário/de estado: estorno/crédito/aprovação sem autorização.
- Mudança de config em todo o tenant, impersonation ou exclusão de dado.
- Violação de compliance e auditoria por fluxo de aprovação burlado.

### Dicas de campo

1. Comece pela matriz de papel; teste cada ação com token básico vs admin em REST/GraphQL/gRPC.
2. Compare a stack de middleware entre rotas; cadeia fraca costuma morar em rota legacy ou encoding alternativo.
3. Inspecione gateway em busca de injeção de header de identidade; nunca confie na identidade fornecida pelo client.
4. Trate job/webhook como cidadão de primeira classe: finalize/approve precisa rechecar o ator.
5. Prefira PoC mínimo: uma requisição que vira um campo privilegiado ou invoca um método admin com token básico.

### Resumo

A autorização precisa amarrar o ator à ação específica na fronteira do serviço, em toda requisição e mensagem. Gate de UI, gateway e etapa anterior não substituem checagem em nível de função.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
