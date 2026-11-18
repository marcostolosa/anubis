---
name: business-logic
description: Teste de lógica de negócio para bypass de workflow, manipulação de estado e violação de invariantes de domínio
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/business_logic.md
---

# Business Logic Flaws

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de lógica de negócio para bypass de workflow, manipulação de estado e violação de invariantes de domínio

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Falhas de lógica de negócio exploram funcionalidade prevista para violar invariantes de domínio: mover dinheiro sem pagar, ultrapassar limites, reter privilégios ou furar revisões. Exigem um modelo do negócio, não só payloads.

### Superfície de ataque

- Lógica financeira: precificação, descontos, pagamentos, reembolsos, créditos, chargebacks
- Ciclo de vida da conta: signup, upgrade/downgrade, trial, suspensão, exclusão
- Autorização por lógica: feature gates, transições de papel, fluxos de aprovação
- Cotas/limites: limites de taxa/uso, estoque, entitlements, licenciamento de assentos
- Isolamento multi-tenant: vazamento de dados ou ações entre organizações
- Fluxos orientados a evento: jobs, webhooks, sagas, compensações, idempotência

### Alvos de alto valor

- Precificação/carrinho: trava de preço, quote to order, cálculo de imposto/frete
- Engines de desconto: empilhamento, exclusividade mútua, escopo (carrinho vs item), aplicação de uma vez por usuário
- Pagamentos: sequências auth/capture/void/refund, parciais, split de tenders, chargebacks, chaves de idempotência
- Créditos/gift cards/vouchers: emissão, resgate, reversão, expiração, transferibilidade
- Assinaturas: proração, upgrade/downgrade, extensão de trial, contagem de assentos, reporte de medição
- Reembolsos/devoluções/RMAs: parciais multi-item, taxas de restocking, bordas de janela de devolução
- Operações de admin/staff: impersonation, ajustes manuais, emissão de crédito/reembolso, flags de conta
- Cotas/limites: uso diário/mensal, reservas de estoque, contadores de uso de feature

### Reconhecimento

#### Mapeamento do workflow

- Derive endpoints da UI e dos logs de proxy/rede; mapeie chamadas de API ocultas/não documentadas, especialmente endpoints de finalize/confirm
- Identifique tokens/flags: stepToken, paymentIntentId, orderStatus, reviewState, approvalId; teste reuso entre usuários/sessões
- Documente invariantes: conservação de valor (saldo do ledger), unicidade (idempotência), monotonicidade (contadores não decrescentes), exclusividade (uma assinatura ativa)

#### Superfície de entrada

- Campos ocultos e totais calculados no cliente; o servidor deve recomputar a partir de fontes confiáveis
- Codificações e formatos alternativos: arrays em vez de escalares, objetos com chaves inesperadas, null/vazio/0/negativo, notação científica
- Seletores de negócio: moeda, locale, timezone, região de imposto; varie para disparar mudanças de arredondamento e conjunto de regras

#### Eixos de estado e tempo

- Replays: reenvie requisições de finalize/confirm obsoletas
- Fora de ordem: chame finalize antes do verify; reembolse antes do capture; cancele depois do ship
- Janelas de tempo: viradas de fim de dia/mês, horário de verão, períodos de carência, bordas de expiração de trial

### Vulnerabilidades principais

#### Abuso de máquina de estados

- Pule ou reordene etapas via chamadas diretas de API; verifique se o servidor impõe as pré-condições em cada transição
- Reexecute etapas anteriores com parâmetros alterados (ex.: troque o preço depois da aprovação mas antes do capture)
- Divida uma única ação restrita em várias sub-ações abaixo do limite (fatiamento de limite)

#### Concorrência e idempotência

- Paralelize operações idênticas para contornar checagens atômicas (create, apply, redeem, transfer)
- Abuse da idempotência: chave com escopo por path mas não por principal → reutilize chaves de outros usuários; ou idempotência guardada apenas em cache
- Reprocessamento de mensagem: workers de fila reexecutam tarefas em retry sem guardas idempotentes; cause fulfillment/reembolso duplicado

#### Numérico e moeda

- Arredondamento de ponto flutuante vs decimal; arredondamento/truncamento favorecendo o atacante nas bordas
- Arbitragem entre moedas: compre na moeda A, reembolse em B a taxas obsoletas; arredondamento de imposto por item vs por pedido
- Valores negativos, preço zero, limites de frete grátis, guardrails de mínimo/máximo

#### Cotas, limites e estoque

- Off-by-one e resets ligados a janela de tempo (UTC vs local); pré-aqueça em T-1s e dispare em T+1s
- Vazamento de reserva/hold: reserve várias, complete uma, liberação não imposta; inconsistências na lógica de backorder
- Contadores distribuídos sem consistência forte permitindo duplo consumo

#### Reembolsos e chargebacks

- Duplo reembolso: reembolse via UI e pela ferramenta de suporte; reembolsos parciais somando acima do valor capturado
- Reembolso após consumo do benefício (bens digitais baixados, itens enviados) por falta de checagem pós-consumo

#### Feature gates e papéis

- Feature flags aplicadas no cliente ou na borda mas não nos serviços centrais; nomes de toggle adivinhados ou fallback para habilitado por padrão
- Transições de papel deixando capacidades obsoletas (manter premium após downgrade; manter endpoints admin após despromoção)

### Técnicas avançadas

#### Sagas orientadas a evento

- Brechas de saga/compensação: dispare a compensação sem o sucesso original; ou execute o sucesso duas vezes sem compensação
- Padrões Outbox/Inbox sem idempotência → efeitos colaterais duplicados a jusante
- Jobs de cron/backfill operando fora da autorização de tempo de requisição; mutam estado amplamente

#### Fronteiras de microsserviço

- Divergência de premissa entre serviços: um serviço valida o total, outro confia nos line items; altere entre as chamadas
- Confiança em header: serviços internos confiando em X-Role ou X-User-Id vindos de bordas não confiáveis
- Janelas de falha parcial: ações em duas fases onde a fase 1 commit sem a fase 2, deixando estado intermediário explorável

#### Isolamento multi-tenant

- Contadores e créditos com escopo de tenant atualizados sem a chave de tenant no where-clause; vazamento entre organizações
- Visões agregadas de admin permitindo ações que impactam outros tenants por falta de imposição por tenant

### Técnicas de bypass

- Troca de content-type (JSON/form/multipart) para atingir caminhos de código diferentes
- Alternância de método (GET executando mudança de estado; overrides via X-HTTP-Method-Override)
- Recomputação no cliente: totais, impostos, descontos calculados no cliente e aceitos pelo servidor
- Diferenciais de cache/gateway: decisões obsoletas de CDN/APIM que não consideram a identidade

### Contextos especiais

#### E-commerce

- Empilhe descontos incompatíveis via aplicação paralela; remova o item qualificador depois de aplicado o desconto; mantenha o frete grátis após mudar o carrinho
- Modifique a faixa de frete após o quote; abuse das devoluções para ficar com o produto e o reembolso

#### Banco/Fintech

- Divida transferências para contornar o limite por transação; inconsistências entre caminho agendado e instantâneo
- Explore períodos de carência em holds/autorizações para sacar de novo antes da liquidação

#### SaaS/B2B

- Licenciamento de assentos: corra na atribuição de assentos para exceder os comprados; checagens de licença obsoletas em tarefas de background
- Medição de uso: reporte uso atrasado ou duplicado para evitar cobrança ou consumir em excesso

### Encadeamento de ataques

- Lógica de negócio + corrida: duplique benefícios antes de as atualizações de estado ocorrerem
- Lógica de negócio + IDOR: opere sobre recursos alheios quando um vazamento de workflow revela IDs
- Lógica de negócio + CSRF: force uma vítima a completar uma sequência sensível de etapas

### Metodologia de teste

1. **Enumere a máquina de estados** - Por workflow crítico (estados, transições, pré/pós-condições); anote os invariantes
2. **Monte a matriz Ator × Ação × Recurso** - Não autenticado, usuário básico, premium, staff/admin; identifique as ações por papel
3. **Teste as transições** - Pular etapa, repetir, reordenar, mutação tardia
4. **Introduza variância** - Tempo, concorrência, canal (mobile/web/API/GraphQL), content-types
5. **Valide as fronteiras de persistência** - Todos os serviços, filas e jobs reimpõem os invariantes

### Validação

1. Mostre uma violação de invariante (ex.: dois reembolsos para uma cobrança, estoque negativo, cotas excedidas)
2. Forneça evidência lado a lado do fluxo pretendido vs abusado com o mesmo principal
3. Demonstre durabilidade: o estado indesejado persiste e é observável em fontes autoritativas (ledger, e-mails, visões de admin)
4. Quantifique o impacto por ação e em escala (perda unitária × repetições viáveis)

### Falsos positivos

- Comportamento promocional explicitamente permitido pela política (trials documentados, créditos de cortesia)
- Inconsistências apenas visuais sem mudança de estado durável ou explorável
- Operações exclusivas de admin com auditoria e aprovações adequadas

### Impacto

- Perda financeira direta (fraude, arbitragem, reembolso em excesso, consumo não pago)
- Violações regulatórias/contratuais (exatidão de cobrança, proteção ao consumidor)
- Negação de estoque/serviço a usuários legítimos por esgotamento de recurso
- Retenção de privilégio ou acesso não autorizado a recursos premium

### Dicas de especialista

1. Comece pelos invariantes e pelos ledgers, não pela UI - prove que a conservação de valor quebra
2. Teste com tempo e concorrência; muitos bugs só aparecem sob pressão
3. Recompute os totais no servidor; nunca aceite matemática do cliente - sinalize quando observar o contrário
4. Trate idempotência e retries como cidadãos de primeira classe: verifique escopo e persistência da chave
5. Sonde workers de background e webhooks em separado; costumam pular auth e checagens de regra
6. Valide os gates de papel/feature no serviço que muta o estado, não apenas na borda
7. Explore as bordas de fim de período (fim de mês, fim de trial, horário de verão) para issues de arredondamento e janela
8. Use PoCs mínimos e auditáveis que demonstrem mudança de estado durável e a perda exata
9. Encadeie com testes de autorização (IDOR/acesso no nível de função) para amplificar o impacto
10. Na dúvida, mapeie a máquina de estados; as brechas aparecem onde as transições não têm guardas no servidor

### Resumo

Segurança de lógica de negócio é a imposição de invariantes de domínio sob sequenciamento, timing e entradas adversariais. Se alguma etapa confia no cliente ou em etapas anteriores, espere abuso.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
