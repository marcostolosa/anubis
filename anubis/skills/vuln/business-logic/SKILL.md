---
name: business-logic
description: Abuso de funcionalidade legitima para quebrar invariantes de dominio - bypass de workflow, manipulacao de estado, concorrencia, fraude financeira e encadeamento com IDOR, CSRF e corrida
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Business Logic Flaws

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, você para.

## Quando usar
Use quando a falha não está num payload, mas na regra. O sistema faz exatamente o que foi
programado e, mesmo assim, deixa mover dinheiro sem pagar, estourar limite, segurar
privilégio que já deveria ter caído ou furar uma aprovação. Não existe assinatura de ataque
para isso: nenhum WAF pega, nenhum scanner aponta. O que resolve é um modelo do negócio -
estados, transições, invariantes - e não uma lista de injeções. Use esta skill sempre que
houver fluxo financeiro, ciclo de vida de conta, cota, aprovação ou qualquer sequência de
etapas em que uma possa confiar demais na anterior ou no cliente.

A mentalidade: o dev raciocina pelo caminho feliz da UI; você raciocina pelo ledger e
pergunta "o que precisa continuar verdadeiro sempre?" e "quem garante isso quando eu pulo a
tela?".

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Como esses testes disparam ações reais (cobranças,
  reembolsos, consumo de estoque), trabalhe em conta própria/descartável sempre que
  possível e mantenha PoCs mínimos e auditáveis.
- Acesso à fonte autoritativa (ledger, view de admin, e-mail transacional) para provar a
  violação, não só a tela.

## Procedimento
O ponto de partida é sempre mapear a máquina de estados do workflow crítico e anotar seus
invariantes:

- Conservação de valor: o ledger fecha, nada é criado nem some entre débito e crédito.
- Unicidade e idempotência: a mesma operação aplicada duas vezes produz um único efeito.
- Monotonicidade: contador não anda para trás, estado não regride sem transição válida.
- Exclusividade: uma assinatura ativa por vez, um resgate por voucher, um seat por usuário.

As brechas aparecem onde uma transição não tem guarda no servidor. Comece pelos ledgers e
invariantes, não pela UI, e prove que a conservação de valor quebra.

### Onde procurar

A superfície de maior valor concentra dinheiro e privilégio: precificação, carrinho e
cálculo de imposto/frete; engines de desconto (empilhamento, exclusividade mútua, escopo
carrinho vs item, uso único por usuário); sequências de pagamento
(auth/capture/void/refund, parciais, split de tenders, chargebacks, chaves de
idempotência); créditos, gift cards e vouchers (emissão, resgate, reversão, expiração);
assinaturas (proração, upgrade/downgrade, trial, assentos, medição); reembolsos e RMAs;
operações de admin/staff (impersonation, ajuste manual, emissão de crédito, flags de conta);
e cotas/limites de uso, estoque e entitlements. Isolamento multi-tenant e fluxos orientados
a evento (jobs, webhooks, sagas, compensações) também moram aqui.

No reconhecimento, derive endpoints da UI e dos logs de proxy, com atenção especial aos de
`finalize`/`confirm` ocultos ou não documentados. Identifique tokens e flags de fluxo
(`stepToken`, `paymentJobId`, `orderStatus`, `reviewState`, `approvalId`) e teste reuso
entre usuários e sessões. Na entrada, lembre que total calculado no cliente e campo oculto
têm que ser recomputados no servidor a partir de fonte confiável, e varie codificações e
formatos (array vs escalar, objeto com chave inesperada, null/vazio/0/negativo, notação
científica como `1e3`, string onde se espera número) e seletores de negócio (moeda, locale,
timezone, região de imposto) para disparar mudança de arredondamento e de conjunto de
regras. Some os eixos de estado e tempo: replay de requisição obsoleta de `finalize`,
chamadas fora de ordem (finalize antes do verify, refund antes do capture, cancel depois do
ship) e bordas de tempo (virada de dia/mês, horário de verão, carência, expiração de trial).

### Classes de abuso

**Máquina de estados.** Pule ou reordene etapas via chamada direta de API e verifique se
cada transição impõe suas pré-condições. Reexecute etapa anterior com parâmetro alterado
(trocar o preço depois da aprovação e antes do capture). Fatie uma ação restrita em várias
sub-ações abaixo do limite para furar o teto por operação.

**Concorrência e idempotência.** Paralelize operações idênticas para contornar checagem
atômica (create, apply, redeem, transfer). A janela entre a validação e a escrita é onde o
estoque fica negativo e o voucher resgata duas vezes. Dispare com HTTP/2 single-packet
attack ou `turbo intruder` para espremer a janela ao mínimo. Abuse de chave de idempotência
com escopo por path mas não por principal (reutilize a chave de outro usuário), ou guardada
só em cache volátil. Worker de fila que reprocessa tarefa em retry sem guarda idempotente
causa fulfillment e reembolso duplicados.

**Numérico e moeda.** Diferença entre ponto flutuante e decimal, e arredondamento/
truncamento que favorece o atacante nas bordas (R$ 0,004 por item, somado em milhares).
Arbitragem entre moedas (compre em A, reembolse em B a taxa obsoleta), arredondamento de
imposto por item vs por pedido, valor negativo que vira crédito, preço zero e borda de frete
grátis. Teste quantidade negativa e fracionária, e overflow/underflow de inteiro em campo de
quantidade.

**Cotas, limites e estoque.** Off-by-one e reset atrelado a janela de tempo (UTC vs local):
pré-aqueça em T-1s e dispare em T+1s. Vazamento de reserva (reserve várias, complete uma,
liberação não imposta) e contador distribuído sem consistência forte permitindo duplo
consumo.

**Reembolsos e chargebacks.** Duplo reembolso pela UI e pela ferramenta de suporte; parciais
que somam acima do valor capturado; reembolso depois do benefício já consumido (bem digital
baixado, item enviado) por falta de checagem pós-consumo; chargeback combinado com reembolso
para receber duas vezes.

**Feature gates e papéis.** Flag aplicada só no cliente ou na borda; nome de toggle
adivinhado ou default habilitado; transição de papel que deixa capacidade obsoleta (premium
após downgrade, endpoint admin após despromoção, token antigo com escopo amplo ainda
válido).

### Técnicas avançadas e encadeamentos

Em arquiteturas orientadas a evento, procure brecha de saga/compensação (dispare a
compensação sem o sucesso original, ou execute o sucesso duas vezes sem compensação), padrão
outbox/inbox sem idempotência e job de cron/backfill que opera fora da autorização de tempo
de requisição. Nas fronteiras de microsserviço, explore a divergência de premissa (um
serviço valida o total, outro confia nos line items: altere entre as chamadas), confiança em
header interno (`X-Role`, `X-User-Id` vindos de borda não confiável) e janela de falha
parcial em ação de duas fases.

No multi-tenant, procure contador e crédito atualizados sem a chave de tenant no
where-clause, e view agregada de admin que age sobre outros tenants.

Bypasses comuns: troca de content-type (JSON/form/multipart) para atingir caminho de código
diferente; alternância de método (GET que muda estado, override via
`X-HTTP-Method-Override`); recomputação no cliente aceita pelo servidor; e decisão obsoleta
de CDN/APIM que ignora a identidade.

Por setor: em e-commerce, empilhe descontos incompatíveis em paralelo, remova o item
qualificador depois do desconto aplicado e abuse de devolução para ficar com produto e
reembolso. Em banco/fintech, divida transferência para furar o limite por transação e
explore carência de hold para sacar de novo antes da liquidação. Em SaaS, corra na
atribuição de assento e reporte medição atrasada ou duplicada.

Os encadeamentos mais fortes combinam lógica de negócio com corrida (duplicar benefício
antes da atualização de estado), com IDOR (operar sobre recurso alheio quando o fluxo vaza
IDs de pedido/job), com mass-assignment (injetar `price`/`creditBalance` no mesmo body que
dispara a transição) e com CSRF (forçar a vítima a completar uma sequência sensível). A
soma costuma transformar um bug "médio" num caminho de fraude escalável.

### Fluxo e validação

Trabalhe assim: enumere a máquina de estados por workflow crítico com seus invariantes;
monte a matriz Ator × Ação × Recurso (anônimo, usuário básico, premium, staff/admin); teste
as transições (pular, repetir, reordenar, mutar tarde); introduza variância de tempo,
concorrência, canal (mobile/web/API/GraphQL) e content-type; e verifique se todos os
serviços, filas e jobs reimpõem os invariantes, não só a borda.

Para validar, mostre uma violação de invariante concreta (dois reembolsos para uma cobrança,
estoque negativo, cota excedida, assinatura dupla ativa), com evidência lado a lado do fluxo
previsto vs abusado usando o mesmo principal. Prove durabilidade: o estado indesejado
persiste e é observável em fonte autoritativa (ledger, e-mail, view de admin), não só na UI.
Quantifique o impacto por ação e em escala (perda unitária × repetições viáveis, com o teto
que o rate limit real permite).

Descarte como falso positivo o comportamento promocional permitido por política, a
inconsistência apenas visual e a operação de admin com auditoria e aprovação adequadas. O
impacto real vai de perda financeira direta (fraude, arbitragem, reembolso em excesso,
consumo não pago) a violação regulatória/contratual, negação de serviço por esgotamento de
recurso e retenção de privilégio.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy,
- evidência da violação de invariante em fonte autoritativa (ledger, e-mail, view de
  admin) mostrando o estado antes e depois com o mesmo principal,
- PoC mínimo e auditável com os passos de reprodução e a perda exata por ação e em
  escala.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
e evidência vinculada, quantificando a perda e provando mudança de estado durável.
