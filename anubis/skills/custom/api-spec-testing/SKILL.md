---
name: api-spec-testing
description: Pentest de API guiado por spec - monte o inventario de endpoints a partir de um OpenAPI/Swagger/Postman ja ingerido e exercite cada operacao contra a base URL viva, atras de authz, injection e logica de negocio
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# API Spec Testing

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo é uma especificação de API (OpenAPI 3.x, Swagger 2.0 ou coleção Postman) e você quer varrer de forma sistemática cada endpoint do contrato, em vez de redescobrir a superfície por crawling. O contrato já te entrega o mapa: método, path, parâmetros, shape do body e esquema de auth. Isso vira cobertura mensurável, sem o ruído de adivinhar rotas.

Não é o modo certo quando não há spec confiável, quando a spec está muito defasada do que roda em produção (nesse caso trate-a como pista, não como verdade) ou quando o alvo é uma UI sem API documentada.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A tarefa raiz lista a spec em **API Specifications**, com o caminho do arquivo no workspace e a(s) base URL(s) autorizada(s). Leia a spec primeiro e monte seu próprio inventário de endpoints a partir dela - cada operação com método, path, parâmetros, schema do request-body (resolvendo `$ref`/`allOf`) e esquema de auth. Não redescubra a superfície por crawling. Depois percorra o inventário operação por operação e comprove os achados contra a(s) base URL(s) vivas, que estão autorizadas no escopo.

Ao resolver o schema, não pare no primeiro `$ref`: siga a cadeia inteira, e junte `allOf`/`anyOf`/`oneOf` para saber todos os campos que o endpoint aceita de verdade, não só os que o exemplo mostra. É nos campos que a spec cita de passagem (role, `is_admin`, `owner_id`, `price`, `status`) que mora o mass assignment. Anote também os `securitySchemes` e quais operações declaram `security: []` (auth desligada no contrato) contra as que exigem token.

### Metodologia

**1. Linha de base do contrato.** Para cada endpoint, envie uma requisição bem formada, aderente ao schema declarado, e registre a resposta normal (status, shape, exigência de auth). Todo caso de abuso é comparado contra essa linha de base. Guarde o par request/response da base: sem ele você não consegue provar que o comportamento abusivo é desvio, e não o funcionamento esperado. Repare na diferença entre 401 (sem credencial válida) e 403 (credencial válida, sem permissão): confundir os dois esconde falha de authz.

**2. Cobertura.** Rastreie cada `METHOD path` do inventário e marque como testado. Irmãos implícitos e não documentados também valem sondagem - se existe `GET /users/{id}`, tente `PUT`/`DELETE`/`PATCH` no mesmo path mesmo quando a spec os omite, porque specs subdocumentam operações de escrita com rotina. Vale ainda testar `OPTIONS` para ver métodos permitidos vazando no header `Allow`, e variações de versão no path (`/v1/` vs `/v2/`) quando o contrato só documenta uma.

**3. Prioridade por risco.** Leitura/escrita escopada por objeto, exports, operações admin/staff e tudo que toque billing, auth ou PII vêm primeiro. Comece pelas operações de escrita (`POST`/`PUT`/`PATCH`/`DELETE`) que mudam estado: são as de maior impacto e as que a spec menos descreve. Endpoints de leitura escopados por `{id}` são o atalho natural para BOLA.

### O que testar por endpoint

Cubra a faixa completa de fraquezas de API em cada operação, guiado pelo que o contrato revela - sem tratar o que segue como checklist exaustivo. As classes de maior rendimento são as de **autorização**, porque a spec já entrega os identificadores de objeto e as fronteiras de privilégio: BOLA/IDOR (trocar `{id}`/`accountId`/`tenantId` entre duas contas), BFLA (operação privilegiada com token de menor privilégio) e auth ausente/quebrada (replay com token removido ou expirado contra endpoints cuja auth declarada exige um). Além da autorização, use os parâmetros e o body schema declarados como ponto de partida para mass assignment e exposição excessiva de dados, injection e type-confusion em todo parâmetro, e abuso de lógica de negócio multi-etapa e de rate-limit - e siga o contrato onde ele apontar algo mais que valha sondar.

Como operar cada classe sem perder o fio:

- **BOLA/IDOR**: tenha duas contas de mesmo nível (A e B). Pegue um objeto de B pela conta B, depois peça o mesmo identificador com o token de A. Sucesso = finding. Teste identificador no path, na query, no body e em header (ex.: `X-Account-Id`), porque o servidor pode confiar num e ignorar outro. Identificador sequencial numérico é alvo fácil; UUID exige vazá-lo antes por outro endpoint.
- **BFLA**: pegue uma operação que a spec marca como admin/staff e dispare-a com o token de usuário comum. Teste também promover a si mesmo (mudar role no corpo de um update de perfil).
- **Auth quebrada**: remova o header de auth, mande token expirado, troque `Bearer` por token de outra API do mesmo escopo, e teste algoritmo `none` ou chave fraca quando for JWT.
- **Mass assignment e exposição excessiva**: injete no body os campos sensíveis que você mapeou do schema completo mesmo que a spec não os liste como editáveis; na resposta, procure campos a mais do que a UI usaria (hash de senha, token interno, flags).
- **Injection e type-confusion**: envie em cada parâmetro payload de SQL/NoSQL/comando/template conforme o backend, e quebre o tipo declarado (string onde espera inteiro, array onde espera string, objeto aninhado onde espera escalar) para disparar erro verboso ou parsing frouxo.
- **Lógica e rate-limit**: repita etapas de fluxo multi-etapa fora de ordem, repita a mesma operação em paralelo (race) e dispare em volume as rotas sensíveis (login, reset, OTP) para medir se há limite.

### Validação

Um achado só é real depois de reproduzido contra a base URL viva com um par request/response concreto. Capture a requisição HTTP exata (método, path, headers, body) e a resposta que comprova impacto (dados de outra conta, ação privilegiada bem-sucedida, payload injetado executando). Para achado de autorização, prefira diff de duas contas: mesma requisição, token diferente, sucesso não autorizado. Guarde os dois lados do diff (a chamada legítima de B e a chamada de A alcançando o recurso de B) para o leitor não precisar refazer o teste. Um 200 sozinho não basta: mostre que o corpo retornado é de fato dado de outra conta, e não um objeto vazio ou genérico.

### Dicas

- A(s) base URL(s) da spec são alvos autorizados - mande tráfego real.
- Templates de path usam `{param}`; substitua por valores reais da sua linha de base.
- Em coleção Postman, valor de exemplo salvo e variável de ambiente são pistas fortes de input válido - use-os para passar rápido pela validação.
- Mantenha uma tabela de cobertura em andamento para nenhuma operação do inventário ficar de fora.
- Passe o tráfego pelo proxy de evidência: ele fica com o par request/response bruto que vira a prova do finding, sem você reconstruir à mão.
- Reaproveite entre endpoints o token e o objeto que você já criou: o `id` que um `POST` devolve é a entrada do `GET`/`DELETE` seguinte, e é também o identificador que a outra conta vai tentar alcançar no teste de BOLA.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
