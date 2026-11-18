---
name: api-spec-testing
description: Pentest de API guiado por spec - exercite sistematicamente cada endpoint de um inventário OpenAPI/Swagger/Postman já ingerido, atrás de falhas de authz, injection e lógica de negócio
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/custom/api_spec_testing.md
---

# API Spec Testing

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Pentest de API guiado por spec - exercite sistematicamente cada endpoint de um inventário OpenAPI/Swagger/Postman já ingerido, atrás de falhas de authz, injection e lógica de negócio

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Quando o alvo é uma especificação de API (OpenAPI 3.x, Swagger 2.0 ou uma coleção
Postman), a tarefa raiz a lista em **API Specifications** com o caminho do arquivo
de spec no workspace e a(s) base URL(s) autorizada(s). Leia o arquivo de spec
primeiro e monte seu próprio inventário de endpoints a partir dele - cada operação
com método, path, parâmetros, schema do request-body (resolvendo `$ref`/`allOf`) e
esquema de auth. Não redescubra a superfície por crawling. Percorra o inventário
operação por operação e comprove os achados contra a(s) base URL(s) vivas, que
estão autorizadas no escopo.

### Metodologia

**1. Estabeleça a linha de base do contrato.** Para cada endpoint, envie uma
requisição bem formada e aderente ao schema declarado e registre a resposta normal
(status, shape, exigência de auth). Essa linha de base é contra o que todo caso de
abuso é comparado.

**2. Enumere a cobertura.** Rastreie cada `METHOD path` do inventário e marque como
testado. Irmãos implícitos e não documentados também valem sondagem (ex.: se existe
`GET /users/{id}`, tente `PUT`/`DELETE`/`PATCH` no mesmo path mesmo quando a spec os
omite - specs subdocumentam operações de escrita com rotina).

**3. Priorize por risco.** Leituras/escritas escopadas por objeto, exports,
operações admin/staff e tudo que toque billing, auth ou PII primeiro.

### O que testar por endpoint

Teste a faixa completa de fraquezas de API em cada operação, guiado pelo que o
contrato revela - não trate o que segue como checklist exaustivo. As classes de
maior rendimento em APIs são falhas de **autorização**, já que a spec entrega os
identificadores de objeto e as fronteiras de privilégio para abusar: exemplos
incluem BOLA/IDOR (troque `{id}`/`accountId`/`tenantId` entre duas contas), BFLA
(operações privilegiadas com token de menor privilégio) e auth ausente/quebrada
(replay com o token removido ou expirado contra endpoints cuja auth declarada exige
um). Além de autorização, use os parâmetros e o body schema declarados como ponto de
partida para mass assignment e exposição excessiva de dados, injection e
type-confusion em todo parâmetro, e abuso de lógica de negócio multi-etapa e de
rate-limit - e siga o contrato onde ele sugerir mais alguma coisa que valha sondar.

### Validação

Um achado só é real depois de reproduzido contra a base URL viva com um par
request/response concreto. Capture a requisição HTTP exata (método, path, headers,
body) e a resposta que comprova impacto (dados de outra conta, ação privilegiada
bem-sucedida, payload injetado executando). Prefira diffs de duas contas para
achados de autorização: mesma requisição, token diferente, sucesso não autorizado.

### Dicas

- A(s) base URL(s) da spec são alvos autorizados - mande tráfego real.
- Templates de path usam `{param}`; substitua por valores reais da sua linha de base.
- Em coleções Postman, valores de exemplo salvos e variáveis de ambiente são pistas
  fortes de inputs válidos - use-os para passar rápido pela validação.
- Mantenha uma tabela de cobertura em andamento para que nenhuma operação do
  inventário seja pulada.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
