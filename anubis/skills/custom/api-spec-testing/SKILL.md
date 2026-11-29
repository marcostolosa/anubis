---
name: api-spec-testing
description: Pentest de API guiado por spec - monte o inventário de endpoints a partir de um OpenAPI/Swagger/Postman já ingerido e exercite cada operação contra a base URL viva, atrás de authz, injection e lógica de negócio
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# API Spec Testing

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo é uma especificação de API (OpenAPI 3.x, Swagger 2.0 ou coleção Postman) e você quer varrer sistematicamente cada endpoint do contrato, em vez de redescobrir a superfície por crawling.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A tarefa raiz lista a spec em **API Specifications**, com o caminho do arquivo no workspace e a(s) base URL(s) autorizada(s). Leia a spec primeiro e monte seu próprio inventário de endpoints a partir dela - cada operação com método, path, parâmetros, schema do request-body (resolvendo `$ref`/`allOf`) e esquema de auth. Não redescubra a superfície por crawling. Depois percorra o inventário operação por operação e comprove os achados contra a(s) base URL(s) vivas, que estão autorizadas no escopo.

### Metodologia

**1. Linha de base do contrato.** Para cada endpoint, envie uma requisição bem formada, aderente ao schema declarado, e registre a resposta normal (status, shape, exigência de auth). Todo caso de abuso é comparado contra essa linha de base.

**2. Cobertura.** Rastreie cada `METHOD path` do inventário e marque como testado. Irmãos implícitos e não documentados também valem sondagem - se existe `GET /users/{id}`, tente `PUT`/`DELETE`/`PATCH` no mesmo path mesmo quando a spec os omite, porque specs subdocumentam operações de escrita com rotina.

**3. Prioridade por risco.** Leitura/escrita escopada por objeto, exports, operações admin/staff e tudo que toque billing, auth ou PII vêm primeiro.

### O que testar por endpoint

Cubra a faixa completa de fraquezas de API em cada operação, guiado pelo que o contrato revela - sem tratar o que segue como checklist exaustivo. As classes de maior rendimento são as de **autorização**, porque a spec já entrega os identificadores de objeto e as fronteiras de privilégio: BOLA/IDOR (trocar `{id}`/`accountId`/`tenantId` entre duas contas), BFLA (operação privilegiada com token de menor privilégio) e auth ausente/quebrada (replay com token removido ou expirado contra endpoints cuja auth declarada exige um). Além da autorização, use os parâmetros e o body schema declarados como ponto de partida para mass assignment e exposição excessiva de dados, injection e type-confusion em todo parâmetro, e abuso de lógica de negócio multi-etapa e de rate-limit - e siga o contrato onde ele apontar algo mais que valha sondar.

### Validação

Um achado só é real depois de reproduzido contra a base URL viva com um par request/response concreto. Capture a requisição HTTP exata (método, path, headers, body) e a resposta que comprova impacto (dados de outra conta, ação privilegiada bem-sucedida, payload injetado executando). Para achado de autorização, prefira diff de duas contas: mesma requisição, token diferente, sucesso não autorizado.

### Dicas

- A(s) base URL(s) da spec são alvos autorizados - mande tráfego real.
- Templates de path usam `{param}`; substitua por valores reais da sua linha de base.
- Em coleção Postman, valor de exemplo salvo e variável de ambiente são pistas fortes de input válido - use-os para passar rápido pela validação.
- Mantenha uma tabela de cobertura em andamento para nenhuma operação do inventário ficar de fora.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
