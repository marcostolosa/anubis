---
name: broken-function-level-authorization
description: Teste de BFLA para falhas de autorização em nível de ação entre endpoints, funções administrativas e operações de API
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/broken_function_level_authorization.md
---

# Broken Function Level Authorization (BFLA)

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de BFLA para falhas de autorização em nível de ação entre endpoints, funções administrativas e operações de API

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
BFLA é falha de autorização em nível de ação: o chamador invoca funções (endpoints, mutations, ferramentas administrativas) às quais não tem direito. Aparece quando o enforcement difere entre transportes, gateways ou papéis, ou quando serviços confiam em dicas do client. Amarre sujeito × ação no serviço que executa a ação.

### Superfície de ataque

- Authz vertical: ações privilegiadas/admin/somente-staff alcançáveis por usuários básicos
- Gates de feature: toggles aplicados na borda/UI, não nos serviços centrais
- Deriva de transporte: REST vs GraphQL vs gRPC vs WebSocket com checagens inconsistentes
- Confiança no gateway: backends confiam em X-User-Id/X-Role injetados por proxies/edges
- Workers/jobs em background executando ações sem rechecar authz

### Ações de alto valor

- Mudanças de papel/permissão, impersonation/sudo, convite/aceite em organizações
- Aprovar/estornar/creditar/emitir crédito, override de preço/plano
- Geração de export/relatório, exclusão de dados, suspensão/reativação de conta
- Toggles de feature flag, ajustes de quota/grant, mudanças de licença/seat
- Configurações de segurança: reset de 2FA, override de verificação de email/telefone

### Reconhecimento

#### Enumeração de superfície

- Consoles e APIs de admin/staff, ferramentas de suporte, endpoints internos expostos via gateway
- Botões ocultos e caminhos de UI desabilitados (atrás de feature flag) mapeados para endpoints ainda vivos
- Schemas GraphQL: mutations e campos/tipos somente-admin; descritores de serviço gRPC (reflection)
- Clients mobile costumam revelar endpoints/papéis extras nos bundles do app ou em logs de rede

#### Sinais

- 401/403 na UI mas 200 via chamada direta à API; status codes diferentes entre transportes
- Ações funcionam via jobs em background quando a chamada direta é negada
- Alterar apenas headers (role/org) muda o acesso sem trocar o token

### Vulnerabilidades-chave

#### Deriva de verbo e aliases

- Métodos alternativos: GET executando mudança de estado; diferenças POST vs PUT vs PATCH; X-HTTP-Method-Override/_method
- Endpoints alternativos executando a mesma ação com checagens mais fracas (legacy vs v2, mobile vs web)

#### Mismatch entre borda e núcleo

- A borda bloqueia a ação mas o RPC do serviço central aceita direto; chame o serviço interno via rota de API exposta ou SSRF
- Headers de identidade injetados pelo gateway sobrepõem claims do token; forneça headers conflitantes para testar a precedência

#### Bypass de feature flag

- Gates de feature checados no client; chame os endpoints do backend direto
- Mutations somente-admin expostas mas escondidas na UI; invoque via ferramentas GraphQL ou gRPC

#### Caminhos de job em lote

- Crie jobs de export/import onde a criação é permitida mas finalize/approve não tem authz; finalize jobs de terceiros
- Replique endpoints de webhooks/tarefas em background que executam ações privilegiadas sem verificar o chamador

#### Caminhos por Content-Type

- Handlers JSON vs form vs multipart usando middlewares diferentes: envie a ação pelo parser mais permissivo

### Técnicas avançadas

#### GraphQL

- Checagens em nível de resolver por mutation/campo; não assuma que a auth de topo cobre mutations aninhadas ou campos admin
- Abuse de aliases/batching para enfiar campos privilegiados; persisted queries às vezes pulam as transformações de auth

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
}
```

#### gRPC

- Auth em nível de método via interceptors precisa aplicar audience/roles; teste gRPC direto com tokens de papel inferior
- Reflection lista serviços/métodos; chame métodos admin que o gateway escondeu

#### WebSocket

- Auth apenas no handshake: garanta autorização por mensagem em eventos privilegiados (ex.: admin:impersonate)
- Tente emitir ações privilegiadas depois de entrar em canais padrão

#### Multi-tenant

- Ações que exigem admin do tenant aplicadas só por header/subdomínio; tente ações admin cross-tenant trocando seletores com o mesmo token

#### Microsserviços

- RPCs internos confiam nas checagens upstream; alcance-os por endpoints expostos ou SSRF; verifique se cada serviço reaplica authz

### Técnicas de bypass

#### Confiança em header

- Forneça headers X-User-Id/X-Role/X-Organization; remova ou contradiga claims do token; observe qual fonte vence

#### Sombreamento de rota

- Rotas legacy/alternativas (ex.: /admin/v1 vs /v2/admin) que pulam as novas cadeias de middleware

#### Idempotência e retries

- Repita ou replique endpoints finalize/approve que aplicam estado sem checar o ator em cada chamada

#### Confusão de cache key

- Decisões de autorização cacheadas na borda levando a reuso cross-user; teste com Vary e troca de sessão

### Metodologia de teste

1. **Monte a matriz Ator × Ação** - Unauth, básico, premium, staff/admin; enumere ações por papel
2. **Obtenha tokens/sessões** - Para cada papel
3. **Exercite cada ação** - Em todos os transportes e encodings (JSON, form, multipart), incluindo overrides de método
4. **Varie headers e seletores** - Org/tenant/projeto; teste atrás do gateway vs direto no serviço
5. **Inclua fluxos de background** - Criação/finalização de job, webhooks, filas; confirme a revalidação

### Validação

1. Mostre um principal de menor privilégio invocando com sucesso uma ação restrita (mesmos inputs) enquanto o papel correto também obtém sucesso e outro papel inferior falha
2. Forneça evidência em pelo menos dois transportes ou encodings demonstrando enforcement inconsistente
3. Demonstre que remover/alterar gates do client (botões/flags) não afeta o sucesso no backend
4. Inclua prova de mudança de estado durável: snapshots antes/depois, logs de auditoria e fontes autoritativas

### Falsos positivos

- Endpoints somente-leitura rotulados como admin mas documentados publicamente
- Toggles de feature intencionalmente abertos a todos os papéis para preview/beta com política clara
- Ambientes simulados onde endpoints admin são stubs sem efeito colateral

### Impacto

- Escalada de privilégio para ações admin/staff
- Impacto monetário/de estado: estornos/créditos/aprovações sem autorização
- Mudanças de configuração em todo o tenant, impersonation ou exclusão de dados
- Violações de compliance e auditoria por fluxos de aprovação burlados

### Dicas de campo

1. Comece pela matriz de papéis; teste cada ação com token básico vs admin em REST/GraphQL/gRPC
2. Compare stacks de middleware entre rotas; cadeias fracas costumam existir em rotas legacy ou encodings alternativos
3. Inspecione gateways em busca de injeção de header de identidade; nunca confie na identidade fornecida pelo client
4. Trate jobs/webhooks como cidadãos de primeira classe: finalize/approve precisa rechecar o ator
5. Prefira PoCs mínimos: uma requisição que vira um campo privilegiado ou invoca um método admin com token básico

### Resumo

A autorização precisa amarrar o ator à ação específica na fronteira do serviço, em toda requisição e mensagem. Gates de UI, gateways ou etapas anteriores não substituem checagens em nível de função.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
