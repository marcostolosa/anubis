---
name: edr-analysis-re
description: "Engenharia reversa de controles de endpoint (EDR/telemetria) para medir cobertura de deteccao em red team autorizado"
license: Apache-2.0
metadata:
  author: anubis
  category: post-exploit
---

# Edr Analysis Re

> So com autorizacao. Fora do escopo/RoE carregado em ``anubis.guard`` nada
> aqui se aplica. Bateu em alvo fora de escopo, para na hora.

## Quando usar
Em red team autorizado, quando a pergunta e simples: quanto a telemetria e o EDR do
ambiente realmente enxergam deste host? O proposito aqui e medir deteccao e devolver
isso pra defesa. Nao e produzir evasao generica pra uso malicioso, e a saida nunca e
uma receita de burla solta: e um mapa de cobertura amarrado as acoes que voce executou.

## Pré-requisitos / escopo
- Autorizacao explicita de red team dentro do escopo; o host e os binarios envolvidos
  precisam estar in-scope. Mexer com sensor de endpoint fora do escopo nao e opcao.
- Postura avaliativa/defensiva do inicio ao fim: o entregavel e o mapa de cobertura e a
  lista de gaps a reportar, nao a tecnica de contorno em si. Se um gap so faz sentido
  como "como escapar", ele vira recomendacao de tuning, nao passo a passo de evasao.

## Procedimento
Trate o endpoint como um sensor: o trabalho e descobrir o que ele registra e, mais
importante, o que passa batido. Cada acao sua e um estimulo controlado; a telemetria
gerada e a resposta que voce esta medindo.

1. Inventarie os sensores em uso antes de qualquer coisa: servicos, drivers, hooks e os
   mecanismos de coleta de evento. Saber por onde o dado entra define o que da pra
   observar e o que esta cego por construcao.
2. Para cada acao sua, anote a telemetria que ela gera, separando por categoria:
   processo, rede, arquivo e registro. Faca isso acao por acao, senao voce nao consegue
   atribuir depois qual evento veio de qual TTP.
3. Confronte os TTPs contra essa telemetria: marque quais foram observados e quais nao
   deixaram rastro nenhum. O que nao aparece em evento algum e justamente o gap que
   interessa a defesa.
4. Transforme cada gap numa recomendacao defensiva concreta de tuning de deteccao, sempre
   acompanhada da evidencia que mostra o ponto cego. Gap sem evidencia e so suposicao e
   nao entra no relatorio.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado. No contexto
de EDR, a evidencia e dos dois lados: o que o sensor registrou (evento capturado) e a
ausencia demonstrada quando ele nao registrou nada (o que caracteriza o gap).

## Saída esperada
Um mapa da cobertura de deteccao do endpoint e as recomendacoes de melhoria, escritos
para serem entregues ao time de defesa.
