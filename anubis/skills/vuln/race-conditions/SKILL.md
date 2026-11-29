---
name: race-conditions
description: Exploracao de concorrencia - TOCTOU, double-spend, bypass de quota e manipulacao de estado concorrente - via requests paralelas sincronizadas e provando mudanca de estado duravel
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Race Conditions

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Em qualquer caminho que leia-modifique-escreva estado ou que tenha fases (check, reserve, commit) com lacuna entre elas. Trate todo fluxo multi-etapa como concorrente num sentido adversarial: se nao ha atomicidade, isolamento ou idempotencia, requests paralelas acabam quebrando a invariante.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Comece modelando o que o fluxo promete manter: conservacao de valor, unicidade, um teto. Depois localize onde ele le e escreve esse estado (app, DB, cache). Estabeleca a baseline com request unica, dispare N requests paralelas identicas e observe os deltas. A partir dai e aumentar o paralelismo, apertar o timing e provar que a mudanca persiste.

### Onde abrir janela

Os pontos classicos: sequencias read-modify-write sem atomicidade; operacoes em fases (check -> reserve -> commit); fluxos entre servicos com consistencia eventual (sagas, jobs assincronos); e rate limits ou quotas aplicados so na borda.

Alvos que valem a pena:
- Pagamentos: auth/capture/refund/void, creditos e pontos, gift cards.
- Cupons e descontos: codigo de uso unico, acumulo, limite por usuario.
- Quotas e limites: uso de API, reserva de estoque, contagem de seats, votos.
- Auth: consumo de OTP e token de reset, emissao de sessao, confianca de dispositivo.
- Storage: finalize de upload multipart, versoes, geracao de share-link.
- Jobs de background: criacao/finalizacao de export/import, cancelamento e aprovacao.
- Mutations e operacoes em lote de GraphQL, acoes via WebSocket.

### Reconhecimento

Procure sequencias explicitas ("checar saldo e debitar", "validar cupom e aplicar"). Marcadores de concorrencia otimista (ETag/If-Match, campo de versao, `updatedAt`) sinalizam onde ha janela. Examine suporte a idempotency-key: qual o escopo (path vs principal), o TTL e onde fica persistida (cache vs DB). Mapeie as etapas entre servicos: quando o estado e escrito versus publicado, e que retries ou compensacoes existem.

Sinais de que ha corrida: request sequencial falha mas a paralela passa; linhas duplicadas, contador negativo, emissao em excesso; respostas com formato ou tempo distinto entre simultaneo e sequencial; multiplos 2xx para a mesma intencao e correlation IDs ausentes ou repetidos.

### Classes de bug

**Sincronizacao das requests.** Use multiplexacao HTTP/2 para disparar muitas requests numa conexao ja aquecida; na tecnica de last-byte sync, mantenha as requests abertas e libere o byte final junto. Pre-estabeleca sessao, cookie e TLS para tirar o jitter.

**Idempotencia e dedup.** Reutilize a mesma key entre principals ou paths quando o escopo for frouxo; bata no endpoint antes de o store de idempotencia ser escrito (janela cache-before-commit); explore dedup que so descarta a resposta enquanto os efeitos colaterais (email, credito) continuam.

**Atomicidade.** Lost update em incrementos read-modify-write sem statement atomico no DB; fluxo two-phase que comita sucesso antes de a validacao terminar; checagem de unicidade fora de um indice unico, que gera duplicata sob carga.

**Entre servicos.** Lacuna de tempo em saga/compensacao; agir no Servico B antes de a escrita do Servico A ficar visivel; tempestade de retries com entrega at-least-once sem consumidor idempotente.

**Rate limit e quota.** Enforcement por IP ou por conexao (burle com varios IPs/sessoes); contador nao atomico ou shardeado de forma inconsistente (mande rajada antes de propagar).

**Concorrencia otimista.** Omita If-Match/ETag quando opcional; mande versao obsoleta se o servidor a ignora; campo de versao aceito mas nao validado em todos os caminhos (REST vs GraphQL).

**Isolamento de banco.** Anomalias de READ COMMITTED/REPEATABLE READ (phantoms, sequencias nao serializaveis); corrida de upsert contra checagem de existencia ingenua; granularidade de lock errada (linha vs tabela, lock so in-process).

**Locks distribuidos.** Lock Redis sem NX/EX ou sem fencing token deixa varios vencedores; lock em memoria de um unico no que voce burla batendo em outro no ou regiao.

### Tecnicas de bypass

Distribua entre IPs, sessoes e contas para fugir de throttle por entidade. Troque metodo, content-type ou endpoint que disparam a mesma mudanca por caminhos de codigo diferentes. Provoque timeout de proposito para gerar retries com efeito colateral duplicado. Degrade o alvo (payload grande, endpoint lento) para alargar a janela.

### Contextos especiais

GraphQL: mutations paralelas e operacoes em lote burlam guards por mutation; aliases e persisted queries escondem varias mudancas numa request so. WebSocket: autorizacao e idempotencia precisam valer por mensagem, nao so no handshake. Storage: finalize paralelo em multipart cria objeto duplicado ou corrompido; pre-signed URL reusada em concorrencia. Auth: consumo concorrente de token de uso unico (reset, magic link) pode emitir varias sessoes se o consume nao for atomico.

### Encadeamento

Race somado a logica de negocio quebra invariantes (double-refund, fatiamento de limite). Com IDOR, le ou modifica recurso de terceiro antes de a checagem de ownership terminar. Com CSRF, dispara acoes paralelas a partir da vitima. Com cache, re-serve estado privilegiado obsoleto apos mudanca concorrente.

### Validacao

1. Request unica negada, mas N concorrentes passam onde so uma deveria.
2. Mudanca de estado duravel comprovada (lancamento em ledger, contagem de estoque, mudanca de role/flag).
3. Reproduzivel sob sincronizacao controlada (HTTP/2, last-byte sync) em varias execucoes.
4. Evidencia em mais de um canal (REST e GraphQL) quando cabe.
5. Estado antes/depois e o conjunto exato de requests usado.

Na pratica: prefira HTTP/2 com conexao aquecida mais last-byte sync; comece pequeno (N de 5 a 20) e so depois escale, porque ruido demais mascara a janela; valide em latencia parecida com producao, ja que algumas corridas so aparecem sob carga; e use correlation IDs para provar o entrelacamento.

### Falsos positivos

- Operacao de fato idempotente, com ETag/versao aplicada ou constraint unica.
- Transacao serializavel, advisory lock ou fila correta.
- Glitch so visual, sem mudanca duravel.
- Rate limit que rejeita o excesso com contador atomico.

### Impacto

Perda financeira (double spend, emissao excessiva de credito/estorno), bypass de politica e limite (quota, token de uso unico, seats), corrupcao de integridade e de trilha de auditoria, e erro de privilegio por atualizacao concorrente.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
