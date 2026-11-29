---
name: business-logic
description: Abuso de funcionalidade legítima para quebrar invariantes de domínio - bypass de workflow, manipulação de estado, concorrência e fraude financeira
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Business Logic Flaws

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a falha não está num payload, mas na regra: o sistema faz exatamente o que foi
programado e, mesmo assim, deixa mover dinheiro sem pagar, estourar limites, manter
privilégio que já deveria ter caído ou furar uma aprovação. Esse tipo de bug exige um
modelo do negócio (estados, transições, invariantes), não uma lista de injeções. Use
esta skill sempre que houver fluxo financeiro, ciclo de vida de conta, cota, aprovação
ou qualquer sequência de etapas em que uma possa confiar demais na anterior ou no cliente.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Como esses testes disparam ações reais (cobranças,
  reembolsos, consumo de estoque), trabalhe em conta própria/descartável sempre que
  possível e mantenha PoCs mínimos e auditáveis.

## Procedimento
O ponto de partida é sempre mapear a máquina de estados do workflow crítico e anotar
seus invariantes: conservação de valor (o ledger fecha), unicidade (idempotência),
monotonicidade (contadores não andam para trás) e exclusividade (uma assinatura ativa
por vez). As brechas aparecem onde uma transição não tem guarda no servidor. Comece
pelos ledgers e invariantes, não pela UI, e prove que a conservação de valor quebra.

### Onde procurar

A superfície de maior valor concentra dinheiro e privilégio: precificação, carrinho e
cálculo de imposto/frete; engines de desconto (empilhamento, exclusividade mútua,
escopo carrinho vs item, uso único por usuário); sequências de pagamento
(auth/capture/void/refund, parciais, split de tenders, chargebacks, chaves de
idempotência); créditos, gift cards e vouchers (emissão, resgate, reversão, expiração);
assinaturas (proração, upgrade/downgrade, trial, assentos, medição); reembolsos e RMAs;
operações de admin/staff (impersonation, ajuste manual, emissão de crédito, flags de
conta); e cotas/limites de uso, estoque e entitlements. Isolamento multi-tenant e
fluxos orientados a evento (jobs, webhooks, sagas, compensações) também moram aqui.

No reconhecimento, derive endpoints da UI e dos logs de proxy, com atenção especial aos
de finalize/confirm ocultos ou não documentados. Identifique tokens e flags de fluxo
(`stepToken`, `paymentTarefaId`, `orderStatus`, `reviewState`, `approvalId`) e teste
reuso entre usuários e sessões. Na entrada, lembre que totais calculados no cliente e
campos ocultos têm que ser recomputados no servidor a partir de fontes confiáveis, e
varie codificações e formatos (array vs escalar, objeto com chave inesperada,
null/vazio/0/negativo, notação científica) e seletores de negócio (moeda, locale,
timezone, região de imposto) para disparar mudanças de arredondamento e de conjunto de
regras. Some a isso os eixos de estado e tempo: replay de requisições obsoletas de
finalize, chamadas fora de ordem (finalize antes do verify, refund antes do capture,
cancel depois do ship) e bordas de tempo (virada de dia/mês, horário de verão, carência,
expiração de trial).

### Classes de abuso

**Máquina de estados.** Pule ou reordene etapas via chamadas diretas de API e verifique
se cada transição impõe suas pré-condições. Reexecute etapas anteriores com parâmetros
alterados (trocar o preço depois da aprovação e antes do capture). Fatie uma ação
restrita em várias sub-ações abaixo do limite.

**Concorrência e idempotência.** Paralelize operações idênticas para contornar checagens
atômicas (create, apply, redeem, transfer). Abuse de chaves de idempotência com escopo
por path mas não por principal (reutilize a chave de outro usuário), ou guardadas só em
cache. Workers de fila que reprocessam tarefas em retry sem guarda idempotente causam
fulfillment e reembolso duplicados.

**Numérico e moeda.** Diferença entre ponto flutuante e decimal, e arredondamento/
truncamento que favorece o atacante nas bordas. Arbitragem entre moedas (compre em A,
reembolse em B a taxa obsoleta), arredondamento de imposto por item vs por pedido,
valores negativos, preço zero e bordas de frete grátis.

**Cotas, limites e estoque.** Off-by-one e resets atrelados a janela de tempo (UTC vs
local): pré-aqueça em T-1s e dispare em T+1s. Vazamento de reserva (reserve várias,
complete uma, liberação não imposta) e contadores distribuídos sem consistência forte
permitindo duplo consumo.

**Reembolsos e chargebacks.** Duplo reembolso pela UI e pela ferramenta de suporte;
parciais que somam acima do valor capturado; reembolso depois do benefício já consumido
(bem digital baixado, item enviado) por falta de checagem pós-consumo.

**Feature gates e papéis.** Flags aplicadas só no cliente ou na borda, nomes de toggle
adivinhados ou default habilitado; transições de papel que deixam capacidade obsoleta
(premium após downgrade, endpoint admin após despromoção).

### Técnicas avançadas e encadeamentos

Em arquiteturas orientadas a evento, procure brechas de saga/compensação (dispare a
compensação sem o sucesso original, ou execute o sucesso duas vezes sem compensação),
padrões outbox/inbox sem idempotência e jobs de cron/backfill que operam fora da
autorização de tempo de requisição. Nas fronteiras de microsserviço, explore a
divergência de premissa (um serviço valida o total, outro confia nos line items -
altere entre as chamadas), confiança em headers internos (`X-Role`, `X-User-Id` vindos
de borda não confiável) e janelas de falha parcial em ações de duas fases. No
multi-tenant, procure contadores e créditos atualizados sem a chave de tenant no
where-clause e views agregadas de admin que agem sobre outros tenants.

Bypasses comuns: troca de content-type (JSON/form/multipart) para atingir caminhos de
código diferentes; alternância de método (GET que muda estado, override via
`X-HTTP-Method-Override`); recomputação no cliente aceita pelo servidor; e decisões
obsoletas de CDN/APIM que ignoram a identidade. Em e-commerce, empilhe descontos
incompatíveis em paralelo, remova o item qualificador depois do desconto aplicado e
abuse de devoluções para ficar com produto e reembolso. Em banco/fintech, divida
transferências para furar o limite por transação e explore carência de holds para sacar
de novo antes da liquidação. Em SaaS, corra na atribuição de assentos e reporte
medição atrasada ou duplicada. Os encadeamentos mais fortes combinam lógica de negócio
com corrida (duplicar benefício antes da atualização de estado), com IDOR (operar sobre
recurso alheio quando o fluxo vaza IDs) e com CSRF (forçar a vítima a completar uma
sequência sensível).

### Fluxo e validação

Trabalhe assim: enumere a máquina de estados por workflow crítico com seus invariantes;
monte a matriz Ator x Ação x Recurso (anônimo, usuário básico, premium, staff/admin);
teste as transições (pular, repetir, reordenar, mutar tarde); introduza variância de
tempo, concorrência, canal (mobile/web/API/GraphQL) e content-type; e verifique se
todos os serviços, filas e jobs reimpõem os invariantes, não só a borda.

Para validar, mostre uma violação de invariante concreta (dois reembolsos para uma
cobrança, estoque negativo, cota excedida), com evidência lado a lado do fluxo previsto
vs abusado usando o mesmo principal. Prove durabilidade: o estado indesejado persiste e
é observável em fonte autoritativa (ledger, e-mail, view de admin), não só na UI.
Quantifique o impacto por ação e em escala (perda unitária x repetições viáveis).
Descarte como falso positivo o comportamento promocional permitido por política, a
inconsistência apenas visual e a operação de admin com auditoria e aprovação adequadas.
O impacto real vai de perda financeira direta (fraude, arbitragem, reembolso em excesso,
consumo não pago) a violação regulatória/contratual, negação de serviço por esgotamento
de recurso e retenção de privilégio.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy,
- evidência da violação de invariante em fonte autoritativa (ledger, e-mail, view de
  admin) mostrando o estado antes e depois com o mesmo principal,
- PoC mínimo e auditável com os passos de reprodução e a perda exata por ação e em
  escala.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
e evidência vinculada, quantificando a perda e provando mudança de estado durável.
