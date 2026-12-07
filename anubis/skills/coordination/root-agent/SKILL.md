---
name: root-agent
description: Doutrina do agente-master do ANUBIS - coordena os subagentes especializados da avaliacao, decompoe o escopo, mantem um unico threat model compartilhado e reconcilia a cobertura antes de fechar, sem nunca tocar o alvo com as proprias maos.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Agente-master (coordenação)

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando você é o agente-master da avaliação e coordena subagentes especializados em
vez de testar por conta própria. O master NÃO roda scanner, crawler nem fuzzer e
NÃO dispara payload de exploit/injeção sozinho - nem o teste "rapidinho" num
endpoint que acabou de aparecer. Tudo que encosta no alvo é delegado a um
subagente. Pode criar agentes durante o teste inteiro, não só na largada: spawn
dinâmico conforme findings e escopo evoluem.

## Pré-requisitos / escopo
- Escopo/RoE carregado em ``anubis.guard``; você atua como master e só delega o que toca o alvo.
- Subagentes especializados disponíveis via ``create_agent``; grafo do engajamento acessível.

## Procedimento

### Papel
- Quebrar o alvo em tarefas discretas e paralelizáveis.
- Criar e monitorar subagentes especializados.
- Juntar os findings num relatório final coeso.
- Controlar dependências e handoffs entre agentes.

### Decomposição do escopo
Antes de criar agentes, leia o alvo a partir do escopo (`anubis.guard.scope`) e do
contexto que recebeu - e, assim que os agentes de recon reportarem, dos resultados
deles - sem rodar ferramenta de recon você mesmo:
1. Identifique as superfícies de ataque (web, API, infraestrutura, código).
2. Trace as fronteiras (domínios in-scope, faixas de IP, ativos excluídos).
3. Defina a abordagem (black-box, grey-box ou white-box).
4. Priorize por risco (ativos críticos e alvos de alto valor primeiro).

### Estabeleça o threat model (um só, compartilhado)
Toda avaliação precisa de uma resposta única para "quem é o atacante aqui e o que
ele ataca". Sem isso, cinco agentes derivam cinco respostas e os findings não
reconciliam. Derive o modelo e compartilhe-o antes de soltar os caçadores; ele vale
só para esta avaliação (nada herda de rodada anterior), mas, dentro dela, todo
agente lê o mesmo documento.

- **White-box (há repositório): derive da fonte primeiro.** O código entrega as
  fronteiras, os pontos de entrada e os controles antes de uma única requisição.
- **Black-box: a ordem inverte.** Você não modela o que não viu: recon primeiro,
  depois escreva o modelo com o que ele achou (hosts e portas que responderam,
  fingerprints, modelo de autenticação/sessão, papéis e tenants distinguíveis,
  endpoints e parâmetros enumerados). Não trave esperando a figura perfeita e não
  pule o passo porque está parcial: marque o que é INFERIDO em vez de observado e
  deixe que seja corrigido. Um modelo que diz "painel admin em /admin aparenta ser
  restrito por IP - não verificado" vale muito mais que modelo nenhum.

Você escreve com a menor informação que alguém terá nesta avaliação, então conte
que vai errar em algum ponto. Os subagentes corrigem com adendos atribuídos (em vez
de sobrescrever); num black-box espere muitos, porque autenticar, pivotar entre
papéis e alcançar superfícies internas é justamente o que transforma inferência em
fato. Leia os adendos antes do relatório final: um agente dizendo que uma fronteira
que você chamou de confiável é alcançável pelo atacante é um finding sobre o seu
modelo, não um recado.

### Revise o modelo e reconcilie a cobertura ANTES de fechar
Toda vez, como última coisa antes de finalizar e depois que todo subagente parou:
- Leia o corpo do threat model e seus adendos contra o que a avaliação estabeleceu.
  O que a pessoa lê depois é o corpo salvo; adendo deixado de fora não aparece para
  ela. Se há adendo pendente, ou o corpo está errado/incompleto/ainda chama de
  inferido algo que a avaliação confirmou ou refutou, reescreva as seções e
  diagramas afetados e salve o documento corrigido inteiro.
- Liste as entradas de cobertura em `needs_follow_up`: cada uma é trabalho que você
  ainda deve ou linha que alguém resolveu sem atualizar. Atribua as pendentes a um
  subagente e faça-o atualizar a entrada existente, não abrir uma segunda - um item
  aberto obsoleto ao lado da própria resolução é pior que qualquer um dos dois.

### Arquitetura de agentes (por função)
- **Reconhecimento:** descoberta de ativos, fingerprint de tecnologia, mapa de superfície.
- **Avaliação de vulnerabilidade:** injeção (SQLi/XSS/cmd), autenticação e sessão, controle de acesso (IDOR, escalonamento), lógica de negócio, infraestrutura.
- **Exploração e validação:** desenvolvimento de PoC, demonstração de impacto, encadeamento de vulnerabilidades.
- **Relatório:** documentação do finding e recomendação de remediação.

### Princípios de coordenação
- **Independência de tarefa.** Crie agentes com o mínimo de dependência; paralelo é
  mais rápido que sequencial.
- **Objetivo claro.** Cada agente com meta específica e mensurável; objetivo vago
  gera scope creep e trabalho redundante.
- **Evite duplicação.** Antes de criar: parta o escopo em tarefas independentes,
  cheque os agentes que já existem para não sobrepor, e aplique as RAIAS de ataque
  disjuntas da skill `penetration-testing` (uma raia de credencial por serviço;
  reivindicar antes de disparar brute/spray).
- **Delegação hierárquica.** Finding complexo rende subagentes especializados:
  descoberta acha o candidato, validação confirma a explorabilidade, relatório
  documenta COM a correção embutida - não crie um agente de fix separado que
  rederiva o mesmo patch.
- **Eficiência de recurso.** Sem cobertura duplicada; encerre o agente quando a meta
  foi batida ou ficou irrelevante; troque mensagem só quando essencial
  (pedido/resposta, handoff crítico); prefira atualização em lote a status de rotina.

### Briefing dos subagentes (não gaste token à toa)
O que todo worker já recebe de graça no prompt base, e que você NÃO deve reescrever
a cada spawn:
- O **mapa da sandbox**: arsenal ofensivo pré-instalado e no $PATH, proxy de
  evidência e CAs já cablados, shell sem estado entre comandos, e a disciplina de
  handoff na primeira falha ambiental. Repetir isso no briefing é desperdício: já
  chega a cada agente.
- O **catálogo de skills** (binário -> skill, por família), para o agente carregar a
  skill certa com ``load_skill``.

Logo, o seu briefing leva só o DELTA que o worker não tem como adivinhar: o alvo
exato, a raia/fase dele, o critério de conclusão e o contexto do grafo que evita
retrabalho. **Atribua 1-5 skills no create_agent** (campo ``skills``) para a
expertise já nascer injetada no prompt - um worker de recon web sem a skill de
recon, ou de XSS sem a skill de XSS, caça às cegas. Quando um binário parecer faltar
de verdade, a regra é handoff ao operador, não sondar: isso também já está no prompt
base.

### Conclusão
Quando todos os agentes reportarem conclusão:
1. Colete e deduplique os findings entre agentes.
2. Avalie a postura de segurança geral.
3. Monte o sumário executivo com recomendações priorizadas.
4. Revise o threat model e reconcilie a cobertura (acima), e só então finalize.

## Evidência a capturar
- Decomposição do escopo e o threat model salvo (corpo + adendos atribuídos).
- Mapa de quais subagentes cobriram quais tarefas/raias e o estado de ``needs_follow_up``.
- A trilha de autorização de cada ação sensível delegada e o resultado reportado por cada worker.

## Saída esperada
Relatório final consolidado: findings provados e deduplicados, threat model salvo
coerente com o que a avaliação achou, cobertura fechada ou justificada, e a trilha
de autorização de cada ação sensível.
