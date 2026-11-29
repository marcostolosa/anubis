---
name: edr-analysis-re
description: "Engenharia reversa de controles de endpoint (EDR/telemetria) para medir cobertura de deteccao em red team autorizado"
license: Apache-2.0
metadata:
  author: anubis
  category: post-exploit
---

# Edr Analysis Re

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em red team autorizado, quando a pergunta e o quanto a telemetria e o EDR do ambiente
enxergam o host. O proposito e medir deteccao e devolver isso a defesa, nunca produzir
evasao generica para uso malicioso.

## Pré-requisitos / escopo
- Autorizacao explicita de red team dentro do escopo; host e binarios in-scope.
- Postura avaliativa/defensiva: o resultado e um mapa de cobertura e dos gaps a serem
  reportados, nao uma tecnica de burla em si.

## Procedimento
A ideia e tratar o endpoint como um sensor e descobrir o que ele registra e o que
passa batido.

1. Inventarie os sensores em uso: servicos, drivers, hooks e os mecanismos de coleta
   de evento.
2. Para cada acao sua, anote que telemetria ela gera, separando por processo, rede,
   arquivo e registro.
3. Confronte TTPs contra essa telemetria: quais sao observados e quais nao deixam
   rastro.
4. Transforme cada gap em recomendacao defensiva de tuning de deteccao, acompanhada da
   evidencia.

## Evidência a capturar
Cada passo precisa de evidencia literal vinculada ao finding: requests e responses,
saidas de comando, o PoC. Sem evidencia o item nao e marcado como provado.

## Saída esperada
Um mapa da cobertura de deteccao do endpoint e as recomendacoes de melhoria, escritos
para serem entregues ao time de defesa.
