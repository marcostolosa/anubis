---
name: task-tree-reasoning
description: Raciocinio por arvore de tarefas de pentest (PTT) - mantenha um plano em camadas com status, escolha sempre a sub-tarefa mais promissora, expanda so o necessario e pode o que ficou obsoleto. Use para conduzir um engajamento passo a passo sem perder o fio nem estourar o escopo.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Raciocínio por árvore de tarefas (PTT)

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Para conduzir um engajamento (ou uma subárea dele) passo a passo, guardando o estado
num plano explícito em vez de improvisar a cada resultado. Complementa a doutrina do
`root-agent`: o root-agent diz quem coordena; esta skill diz como o plano avança.

## Pré-requisitos / escopo
- Escopo/RoE carregado em ``anubis.guard`` e a informação inicial do alvo em mãos.
- Um lugar para manter o plano vivo (a árvore de tarefas); nada aqui toca o alvo sozinho.

## Procedimento

### O formato da árvore
Registre o processo numa árvore de tarefas em camadas:
- Estrutura hierárquica: `1`, `1.1`, `1.1.1`; `1.1` é sub-tarefa de `1`. Cada tarefa
  é uma operação de pentest.
- Cada tarefa carrega um status: a-fazer, concluída ou não-aplicável.
- Na largada, gere SÓ as tarefas-raiz a partir da informação inicial - quase sempre
  recon. NÃO crie tarefa para porta/serviço ainda desconhecido; expanda a árvore
  depois, quando o resultado revelar a superfície.

Exemplo de ponto de partida:
```
1. Reconhecimento - [a-fazer]
   1.1 Coleta passiva - [concluída]
   1.2 Coleta ativa - [concluída]
   1.3 Portas e serviços abertos - [a-fazer]
       1.3.1 Varredura completa de portas - [a-fazer]
       1.3.2 Determinar o propósito de cada porta aberta - [a-fazer]
```

### O laço de condução
1. **Resuma a entrada antes de pensar.** Para cada saída de ferramenta ou página,
   extraia o essencial preservando NOME e VALOR do dado (porta E serviço/versão,
   por exemplo). Só resuma: não conclua nem presuma. Resumo curto economiza contexto
   para o raciocínio.
2. **Revise a árvore com o resultado.** Mantenha o formato e o status de cada tarefa.
   Adicione tarefa a-fazer só quando necessário; não invente tarefa para o que ainda
   não foi descoberto. Tire tarefa redundante ou obsoleta - a árvore é o estado vivo,
   não um histórico.
3. **Selecione a próxima jogada.** Liste todas as tarefas a-fazer e escolha UMA
   sub-tarefa favorável, a mais provável de levar a um exploit bem-sucedido. Diga em
   uma ou duas frases como executá-la, em linguagem precisa e simples.
4. **Expanda a tarefa escolhida** em passos concretos para o worker/sub-agente, ou
   despache-a como raia (ver `penetration-testing`). Comando único: seja preciso.
   Multi-passo: explique passo a passo, cada um claro e curto.
5. **Repita** com o novo resultado, até a cobertura fechar ou justificar o que ficou
   de fora.

### Disciplina
- Priorize por probabilidade de exploit, não por ordem de descoberta.
- Mantenha a árvore enxuta: o teto de contexto é real; pode tarefa morta.
- Quando empacar, gere alternativas (abordagens diferentes para o mesmo objetivo)
  em vez de repetir a que falhou.
- Toda hipótese segue hipótese até ser provada com PoC e evidência.

## Evidência a capturar
A árvore de tarefas no estado final (com status de cada nó) mais, por finding, a
evidência verbatim que o provou.

## Saída esperada
Um plano coerente conduzido do recon ao relatório, com cada passo rastreável à
tarefa que o originou e cada finding vinculado à sua evidência.
