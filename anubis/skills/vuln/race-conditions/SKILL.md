---
name: race-conditions
description: Teste de race condition para bugs de TOCTOU, double-spend e manipulação de estado concorrente
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/race_conditions.md
---

# Race Conditions

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de race condition para bugs de TOCTOU, double-spend e manipulação de estado concorrente

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Bugs de concorrência habilitam mudanças duplicadas de estado, bypass de quota, abuso financeiro e erros de privilégio. Trate todo read-modify-write e todo fluxo multi-etapa como concorrente em sentido adversarial.

### Superfície de ataque

**Read-Modify-Write**
- Sequências sem atomicidade ou sem locking adequado

**Operações multi-etapa**
- Check → reserve → commit com lacunas entre as fases

**Fluxos entre serviços**
- Sagas, jobs assíncronos com consistência eventual

**Rate limits e quotas**
- Controles implementados apenas na borda

### Alvos de alto valor

- Pagamentos: auth/capture/refund/void; créditos/pontos de fidelidade; gift cards
- Cupons/descontos: códigos de uso único, checagens de acúmulo, limites por usuário
- Quotas/limites: uso de API, reservas de estoque, contagem de seats, limite de votos
- Fluxos de auth: reset de senha/consumo de OTP, emissão de sessão, confiança de dispositivo
- Armazenamento de arquivo/objeto: finalize de multipart, escrita de versões, geração de share-link
- Jobs em background: endpoints de criação/finalização de export/import; cancelamento/aprovação de job
- Mutations GraphQL e operações em lote; ações via WebSocket

### Reconhecimento

#### Identificar janelas de corrida

- Procure sequências explícitas: "checar saldo e depois debitar", "verificar cupom e depois aplicar", "checar estoque e depois comprar"
- Fique atento a marcadores de concorrência otimista: ETag/If-Match, campos de versão, checagens de updatedAt
- Examine o suporte a idempotency-key: escopo (path vs principal), TTL e persistência (cache vs DB)
- Mapeie etapas entre serviços: quando o estado é escrito vs publicado, quais retries/compensações existem

#### Sinais

- Requisição sequencial falha mas a paralela funciona
- Linhas duplicadas, contadores negativos, emissão excessiva ou agregados inconsistentes
- Formatos/tempos de resposta distintos para requisições simultâneas vs sequenciais
- Logs de auditoria fora de ordem; múltiplos 2xx para a mesma intenção; correlation IDs ausentes ou duplicados

### Vulnerabilidades-chave

#### Sincronização de requisições

- Multiplexação HTTP/2 para concorrência apertada; envie muitas requisições em conexões já aquecidas
- Sincronização de último byte: mantenha requisições abertas e libere o byte final simultaneamente
- Aquecimento de conexão: pré-estabeleça sessões, cookies e TLS para remover jitter

#### Bypass de idempotência e dedup

- Reutilize a mesma idempotency key entre principals/paths diferentes se o escopo for inadequado
- Bata no endpoint antes de o store de idempotência ser escrito (janelas cache-before-commit)
- Dedup em nível de app descarta só a resposta enquanto os efeitos colaterais (emails/créditos) continuam ocorrendo

#### Lacunas de atomicidade

- Lost update: incrementos read-modify-write sem statements atômicos no DB
- Fluxos two-phase parciais: sucesso commitado antes da validação terminar
- Checagens de unicidade fora de um índice único/upsert: cria duplicatas sob carga

#### Corridas entre serviços

- Lacunas de tempo em saga/compensação: executar a compensação sem impedir o caminho de sucesso original
- Janelas de consistência eventual: agir no Serviço B antes de a escrita do Serviço A ficar visível
- Tempestade de retries: efeitos colaterais duplicados por entrega at-least-once sem consumidores idempotentes

#### Rate limits e quotas

- Enforcement por IP ou por conexão: burle com múltiplos IPs/sessões
- Atualizações de contador não atômicas ou shardeadas de forma inconsistente; envie rajadas antes de os contadores propagarem

#### Evasão de concorrência otimista

- Omita If-Match/ETag quando opcionais; forneça versões obsoletas se o servidor as ignora
- Campos de versão aceitos mas não validados em todos os caminhos de código (ex.: GraphQL vs REST)

#### Isolamento de banco

- Explore anomalias de READ COMMITTED/REPEATABLE READ: phantoms, sequências não serializáveis
- Corridas de upsert: use índices únicos com ON CONFLICT/UPSERT adequado ou explore checagens de existência ingênuas
- Problemas de granularidade de lock: linha vs tabela; locks de aplicação mantidos só in-process

#### Locks distribuídos

- Locks Redis sem NX/EX ou sem fencing tokens permitem múltiplos vencedores
- Locks guardados em memória em um único nó; burle batendo em outros nós/regiões

### Técnicas de bypass

- Distribua entre IPs, sessões e contas de usuário para evadir throttles por entidade
- Troque métodos/content-types/endpoints que disparam a mesma mudança de estado por caminhos de código diferentes
- Provoque timeouts de propósito para gerar retries que causam efeitos colaterais duplicados
- Degrade o alvo (payloads grandes, endpoints lentos) para alargar as janelas de corrida

### Contextos especiais

#### GraphQL

- Mutations paralelas e operações em lote podem burlar guards por mutation
- Garanta idempotência e atomicidade em nível de resolver
- Persisted queries e aliases podem esconder múltiplas mudanças de estado em uma requisição

#### WebSocket

- Autorização e idempotência por mensagem precisam se sustentar
- Emits concorrentes podem criar duplicatas se só o handshake é checado

#### Arquivos e storage

- Finalize/complete paralelos em uploads multipart podem criar objetos duplicados ou corrompidos
- Reutilize pre-signed URLs de forma concorrente

#### Fluxos de auth

- Consumo concorrente de tokens de uso único (códigos de reset, magic links) para emitir múltiplas sessões
- Verifique se o consume é atômico

### Encadeamento de ataques

- Race + lógica de negócio: violar invariantes (double-refund, fatiamento de limite)
- Race + IDOR: modificar ou ler recursos de terceiros antes de as checagens de ownership terminarem
- Race + CSRF: disparar ações paralelas a partir da vítima para amplificar efeitos
- Race + caching: caches obsoletos re-servem estados privilegiados após mudanças concorrentes

### Metodologia de teste

1. **Modele as invariantes** - Conservação de valor, unicidade, máximos de cada fluxo
2. **Identifique reads/writes** - Onde ocorrem (serviço, DB, cache)
3. **Baseline** - Requisições únicas para estabelecer o comportamento esperado
4. **Requisições concorrentes** - Dispare requisições paralelas com inputs idênticos; observe os deltas
5. **Escale e sincronize** - Aumente o paralelismo, use HTTP/2, alinhe o timing (last-byte sync)
6. **Cross-channel** - Teste em web, API, GraphQL, WebSocket
7. **Confirme a durabilidade** - Verifique se as mudanças de estado persistem e são reproduzíveis

### Validação

1. Requisição única negada; N requisições concorrentes funcionam onde só 1 deveria
2. Mudança de estado durável comprovada (lançamentos em ledger, contagens de estoque, mudanças de papel/flag)
3. Reproduzível sob sincronização controlada (HTTP/2, last-byte sync) em múltiplas execuções
4. Evidência em vários canais (ex.: REST e GraphQL) quando aplicável
5. Inclua o estado antes/depois e o conjunto exato de requisições usadas

### Falsos positivos

- Operações realmente idempotentes com checagens de ETag/versão aplicadas ou constraints únicas
- Transações serializáveis ou advisory locks/filas corretas
- Glitches apenas visuais sem mudança durável de estado
- Rate limits que rejeitam o excesso com contadores atômicos

### Impacto

- Perda financeira (double spend, emissão excessiva de créditos/estornos)
- Bypass de política/limite (quotas, tokens de uso único, contagem de seats)
- Corrupção de integridade de dados e inconsistências na trilha de auditoria
- Erros de privilégio ou papel por atualizações concorrentes

### Dicas de campo

1. Prefira HTTP/2 com conexões aquecidas; adicione last-byte sync para precisão
2. Comece pequeno (N=5-20), depois escale; ruído demais pode mascarar a janela
3. Mire caminhos read-modify-write e endpoints com idempotency keys
4. Compare REST vs GraphQL vs WebSocket; as proteções costumam diferir
5. Procure lacunas entre serviços (filas, jobs, webhooks) e semântica de retry
6. Cheque constraints únicas e uso de upsert; evite depender de checagens pré-insert
7. Use correlation IDs e logs para provar o entrelaçamento concorrente
8. Alargue janelas adicionando carga ao servidor ou dependências de backend lentas
9. Valide em latência parecida com produção; algumas corridas só aparecem sob carga real
10. Documente conjuntos mínimos e repetíveis de requisições que demonstrem impacto durável

### Resumo

Segurança de concorrência é propriedade de todo caminho que muta estado. Se qualquer caminho carece de atomicidade, isolamento adequado ou idempotência, requisições paralelas vão eventualmente quebrar invariantes.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
