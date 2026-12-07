---
name: race-conditions
description: Exploracao de concorrencia - TOCTOU, double-spend, bypass de quota e manipulacao de estado concorrente - com requests paralelas sincronizadas e prova de mudanca de estado duravel
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Race Conditions

> Uso autorizado apenas. Nada aqui vale fora do escopo e das regras de engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo, voce para na hora.

## Quando usar
Use em qualquer caminho que leia-modifique-escreva estado, ou que tenha fase (check, reserve,
commit) com lacuna de tempo entre elas. Encare todo fluxo multi-etapa como concorrente num
sentido adversarial: se nao existe atomicidade, isolamento nem idempotencia, um punhado de
requests paralelas acaba quebrando a invariante que o dev achou que estava protegida. A regra
de bolso: toda vez que o codigo "verifica e depois age" em dois passos separados, tem janela.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo valido (``anubis.guard.scope``). O alvo precisa estar
  in-scope antes de qualquer comando.
- Sandbox ativo, e proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``). Lembre que race
  gera lixo de estado: combine antes como limpar o que ficar pendurado.

## Procedimento
Comeca modelando o que o fluxo promete manter: conservacao de valor, unicidade, um teto. Depois
localiza onde ele le e escreve esse estado (app, banco, cache). Estabelece a baseline com uma
request unica, dispara N requests paralelas identicas e observa os deltas. Dai e aumentar o
paralelismo, apertar o timing e provar que a mudanca persiste de verdade, nao foi so um glitch
de tela. Ferramenta pratica: Turbo Intruder com o template de `race.py`, ou o single-packet
attack quando der; fora do mundo HTTP, um script com threads ou `asyncio` disparando em barreira.

### Onde abrir janela

Os pontos classicos: sequencia read-modify-write sem statement atomico; operacao em fases
(check -> reserve -> commit); fluxo entre servicos com consistencia eventual (saga, job
assincrono); e rate limit ou quota aplicado so na borda.

Alvo que vale a pena:
- Pagamento: auth/capture/refund/void, credito e ponto, gift card, split de valor.
- Cupom e desconto: codigo de uso unico, acumulo indevido, limite por usuario.
- Quota e limite: uso de API, reserva de estoque, contagem de seat, voto, like, follow.
- Auth: consumo de OTP e de token de reset, emissao de sessao, confianca de dispositivo, MFA.
- Storage: finalize de upload multipart, versao, geracao de share-link.
- Job de background: criacao e finalizacao de export/import, cancelamento e aprovacao.
- GraphQL: mutation e operacao em lote. WebSocket: acao por mensagem.

### Reconhecimento

Procure sequencia explicita ("checar saldo e debitar", "validar cupom e aplicar", "conferir
estoque e reservar"). Marcador de concorrencia otimista (ETag/If-Match, campo de versao,
`updatedAt`, `rowversion`) sinaliza onde tem janela. Examine suporte a idempotency-key: qual o
escopo (por path ou por principal), o TTL e onde fica persistida (cache ou banco). Mapeie as
etapas entre servicos: quando o estado e escrito versus quando e publicado, e que retry ou
compensacao existem.

Sinal de que tem corrida: request sequencial falha mas a paralela passa; linha duplicada,
contador negativo, emissao em excesso; resposta com formato ou tempo diferente entre o
simultaneo e o sequencial; varios 2xx pra mesma intencao; e correlation ID ausente ou repetido.

### Classes de bug

**Sincronizacao das requests.** Use multiplexacao de HTTP/2 pra disparar muita request numa
conexao ja aquecida. Na tecnica de last-byte sync, mantenha todas as requests abertas segurando
o ultimo byte e libere esse byte de todas juntas, pra elas chegarem ao servidor no mesmo tick.
Em HTTP/2, o single-packet attack poe varias requests num unico pacote TCP e elimina o jitter de
rede quase todo. Pre-estabeleca sessao, cookie e handshake TLS antes de atirar.

**Idempotencia e dedup.** Reutilize a mesma key entre principals ou paths quando o escopo for
frouxo. Bata no endpoint antes de o store de idempotencia ser escrito (janela cache-before-commit,
quando a chave e gravada depois do efeito colateral). Explore dedup que so descarta a resposta
enquanto o efeito colateral (email, credito, webhook) continua rodando.

**Atomicidade.** Lost update em incremento read-modify-write sem statement atomico no banco
(`UPDATE ... SET x = x + 1` versus ler, somar em memoria e escrever de volta). Fluxo two-phase
que comita sucesso antes de a validacao terminar. Checagem de unicidade feita em query separada
em vez de constraint unica no banco, que gera duplicata sob carga.

**Entre servicos.** Lacuna de tempo em saga ou compensacao. Agir no Servico B antes de a escrita
do Servico A ficar visivel (ler replica stale). Tempestade de retry com entrega at-least-once
sem consumidor idempotente, gerando efeito duplicado.

**Rate limit e quota.** Enforcement por IP ou por conexao (burle com varios IPs, sessoes ou
contas). Contador nao atomico ou shardeado de forma inconsistente (mande a rajada antes de o
valor propagar entre os shards ou entre as replicas de cache).

**Concorrencia otimista.** Omita If-Match/ETag quando ele e opcional. Mande versao obsoleta se o
servidor a ignora em vez de rejeitar. Campo de versao aceito num caminho e ignorado em outro
(REST valida, GraphQL nao).

**Isolamento de banco.** Anomalia de READ COMMITTED e de REPEATABLE READ (phantom, write skew,
sequencia nao serializavel). Corrida de upsert contra checagem de existencia ingenua.
Granularidade de lock errada (lock de linha versus de tabela, lock so in-process que nao vale
entre instancias).

**Lock distribuido.** Lock de Redis sem `NX`/`EX` ou sem fencing token deixa varios vencedores
pegarem o mesmo recurso. Lock em memoria de um unico no voce burla batendo em outro no, outra
regiao ou outro pod atras do balanceador.

### Tecnicas de bypass

Distribua entre IP, sessao e conta pra fugir de throttle por entidade. Troque metodo,
content-type ou endpoint que disparam a mesma mudanca por caminhos de codigo diferentes (as
vezes o `PUT` valida e o `PATCH` nao). Provoque timeout de proposito pra gerar retry com efeito
colateral duplicado. Degrade o alvo (payload grande, endpoint lento, campo que forca join
pesado) pra alargar a janela de tempo.

### Contextos especiais

GraphQL: mutation paralela e operacao em lote burlam guard que vale por mutation isolada; alias
e persisted query escondem varias mudancas numa request so (dez aliases da mesma mutation num
request). WebSocket: autorizacao e idempotencia precisam valer por mensagem, nao so no
handshake. Storage: finalize paralelo de multipart cria objeto duplicado ou corrompido;
pre-signed URL reusada em concorrencia. Auth: consumo concorrente de token de uso unico (reset,
magic link, OTP) pode emitir varias sessoes se o consume nao for atomico, e MFA que valida o
codigo mas reusa antes de invalidar deixa brute force concorrente passar.

### Encadeamento

Race somado a logica de negocio quebra invariante (double-refund, fatiamento de limite,
transferencia que credita dois e debita um). Com IDOR, le ou modifica recurso de terceiro antes
de a checagem de ownership terminar. Com CSRF, dispara acao paralela a partir da vitima. Com
cache, re-serve estado privilegiado obsoleto depois de uma mudanca concorrente.

### Validacao

1. Request unica negada, mas N concorrentes passam onde so uma deveria.
2. Mudanca de estado duravel comprovada (lancamento no ledger, contagem de estoque, mudanca de
   role ou de flag) que sobrevive a um refresh e a uma nova sessao.
3. Reproduzivel sob sincronizacao controlada (HTTP/2, last-byte sync, single-packet) em varias
   execucoes, nao uma sorte isolada.
4. Evidencia em mais de um canal (REST e GraphQL) quando couber.
5. Estado antes e depois, mais o conjunto exato de requests usado.

Na pratica: prefira HTTP/2 com conexao aquecida e last-byte sync (ou single-packet quando o
alvo aceita); comece pequeno (N de 5 a 20) e so depois escale, porque ruido demais mascara a
janela; valide em latencia parecida com producao, ja que algumas corridas so aparecem sob carga;
e use correlation ID pra provar o entrelacamento das requests.

### Falsos positivos

- Operacao de fato idempotente, com ETag/versao aplicada ou constraint unica no banco.
- Transacao serializavel, advisory lock ou fila correta por tras.
- Glitch so visual, sem mudanca duravel (a tela some no refresh).
- Rate limit que rejeita o excesso com contador atomico.

### Impacto

Perda financeira (double spend, emissao excessiva de credito ou estorno), bypass de politica e
de limite (quota, token de uso unico, seat), corrupcao de integridade e de trilha de auditoria,
e erro de privilegio por atualizacao concorrente de role.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy), incluindo o lote
  concorrente.
- PoC minimo executavel (script de sincronizacao ou config do Turbo Intruder) e os passos
  exatos de reproducao.
- Resultado observado que prova o impacto: estado antes e depois, dado vazado, execucao ou
  bypass, com correlation IDs.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao
OWASP e evidencia vinculada. Sem mudanca de estado duravel comprovada, nao e finding, e ruido.
