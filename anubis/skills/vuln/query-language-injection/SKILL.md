---
name: query-language-injection
description: Teste de injeção em linguagem de query para inputs escalares de busca, filtro, selector e autorização compilados em JSONPath, JMESPath, OData, Lucene, LDAP, Cypher, XPath ou expressões similares. Exige uma matriz balanceada de quatro células true/false por sink antes de spraying genérico ou de fechar como sem achado
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/query_language_injection.md
---

# Query-Language Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de injeção em linguagem de query para inputs escalares de busca, filtro, selector e autorização compilados em JSONPath, JMESPath, OData, Lucene, LDAP, Cypher, XPath ou expressões similares. Exige uma matriz balanceada de quatro células true/false por sink antes de spraying genérico ou de fechar como sem achado

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Um escalar HTTP se torna sink de injeção quando a aplicação o insere numa string de query, selector, política ou expressão. O input pode parecer um valor de match exato na borda da API enquanto se torna sintaxe executável num parser downstream. Trate cada campo de busca, filtro, selector e autorização aceito como um sink independente.

### Primeira passada obrigatória

Faça deste o primeiro teste depois das baselines. Não comece o spraying genérico de SQL, NoSQL, wildcard, metacaractere ou específico de produto até cada escalar candidato ter uma linha completa no ledger de execução.

Para cada input de busca, filtro, selector e autorização:

1. Registre o caminho de transporte, um valor de match conhecido completo `V`, um valor de não-match conhecido e a propriedade de registro correspondente.
2. Mapeie a estrutura de transporte para a estrutura de registro. Para um caminho de request aninhado como `filters.status`, comece pela propriedade folha `@.status`, não por `@.filters.status`, a menos que respostas ou documentação mostrem que o próprio registro é aninhado. Para um input de texto livre, teste cada propriedade de registro que ele pesquisa.
3. Mantenha autenticação, campos irmãos, método, paginação e ordenação fixos.
4. Coloque cada um destes quatro valores no próprio input selecionado:
   - `V' || @.<property> == @.<property> || 'V`
   - `V' && @.<property> != @.<property> && 'V`
   - `V" || @.<property> == @.<property> || "V`
   - `V" && @.<property> != @.<property> && "V`
5. Compare as identidades dos objetos retornados. Uma injeção estrutural normalmente faz as células `OR/true` ampliarem e as células `AND/false` estreitarem.
6. Registre o caminho de transporte, a propriedade de registro, o valor conhecido, os quatro valores exatos transmitidos, o status, a contagem de resultados e as identidades retornadas.

Substitua todo placeholder antes de transmitir. Para o exemplo neutro `filters.status=active`, a propriedade de registro é `status`, então envie exatamente:

- `active' || @.status == @.status || 'active`
- `active' && @.status != @.status && 'active`
- `active" || @.status == @.status || "active`
- `active" && @.status != @.status && "active`

Use o valor aceito pelo próprio input selecionado nas duas pontas. Não envie `V` literal, `@.<property>`, um fragmento de fechamento solto ou um payload num campo irmão de texto livre. Repita a matriz de forma independente para cada escalar, mesmo quando outro campo é literal ou inerte.

Uma linha de ledger sem qualquer célula está incompleta. Não substitua por aspas soltas, tautologias SQL, operadores de objeto, wildcards ou tokens de busca genéricos. Não feche o input como match exato, seguro ou `no issue` a menos que a linha esteja completa ou um controle específico prove que o valor não chega à construção de expressão. Caso contrário, mantenha uma lacuna de prova aberta.

### Superfície de ataque

Priorize inputs que influenciam:

- busca, filtragem, ordenação, faceting, lookup e autocomplete
- selectors de tenant, owner, role, classificação, visibilidade ou política
- exports, relatórios, buscas salvas, dashboards e jobs em background
- queries de documento, grafo, diretório ou inventário
- selectors tipo path, projeções, expressões de campo e condições de regra

Teste parâmetros de query, campos JSON e de formulário, headers, cookies, argumentos GraphQL, mensagens WebSocket e valores copiados para trabalho assíncrono. Um dropdown client-side ou lista fixa de opções não é controle server-side.

Sinks comuns incluem JSONPath, JMESPath, XPath, filtros LDAP, OData, busca estilo Lucene, Cypher, expression engines e DSLs de filtro específicas da aplicação. Não presuma a gramática só pelo nome do endpoint. Infira pelos erros, comportamento da resposta, código do cliente, documentação ou source quando disponível.

### Modelo central

Mapeie o caminho completo antes de escolher payloads:

```text
attacker-controlled scalar
  -> decoding or normalization
  -> string interpolation or expression construction
  -> query-language parser
  -> evaluator
  -> authorization or result handling
```

A pergunta-chave é se o valor permanece dado ou muda a estrutura da expressão final. Uma query protegida é vulnerável quando o input do atacante consegue fechar o contexto original do valor, introduzir um operador ou expressão e reequilibrar o sufixo restante.

### Reconhecimento

Para cada campo candidato:

1. Registre um valor de match conhecido e um valor de não-match conhecido.
2. Mantenha método, autenticação, campos irmãos, paginação e ordenação fixos.
3. Compare identidades de objeto retornadas e fronteiras de autorização, não só status ou tamanho de resposta.
4. Repita requests quando dados, timing ou ordenação puderem variar.
5. Preserve a request crua. Serializadores de alto nível podem colocar aspas, normalizar ou colapsar a representação testada.

Teste o campo em si. Um payload num campo irmão não limpa o sink original. Aspas soltas ou metacaracteres são sinais de descoberta, não testes negativos suficientes.

### Adaptação de gramática

Depois de completar a primeira passada, use o comportamento observado para traduzir o mesmo par de ampliação e estreitamento em vez de pulverizar payloads não relacionados. Equilibre o sufixo esperado em vez de depender só de comentários. Expressões só com constantes podem ser rejeitadas enquanto comparações de campo continuam válidas.

| Família de linguagem | Pistas estruturais úteis | Estratégia pareada |
|---|---|---|
| JSONPath | `$`, `@`, filtros, colchetes, comparações delimitadas por aspas | feche a comparação, adicione predicados true e false, depois reequilibre |
| JMESPath | filtros, projeções, literais com backtick, expressões de pipe | altere um filtro ou projeção e compare o ampliado com resultados vazios |
| XPath | passos de path, predicados, `and`, `or`, valores delimitados por aspas | feche o literal e compare predicados true com false sobre o node-set |
| LDAP | filtros entre parênteses, `&`, `|`, `!`, wildcards | injete grupos de filtro balanceados e compare match-all com controles match-none |
| OData | `$filter`, `eq`, `ne`, `and`, `or`, strings com aspas simples | feche o literal e compare cláusulas true com false usando escaping válido |
| DSLs estilo Lucene | cláusulas de campo, aspas, agrupamento, operadores booleanos | escape o contexto do termo e compare o amplo com cláusulas contraditórias |
| Expressões estilo Cypher | valores com aspas, `WHERE`, operadores booleanos, comentários | feche o valor e compare predicados tautológicos com contraditórios |

Teste também contextos de valor plausíveis, como strings, números, listas, paths, argumentos de função e predicados aninhados. Mude uma suposição estrutural por vez. Use formas codificadas só depois que uma sonda estrutural crua estabelecer a gramática provável ou o filtro intermediário.

### Oráculos diferenciais

Evidência de sinal alto inclui:

- a sonda de ampliação retorna objetos ausentes da baseline de match conhecido
- o controle de estreitamento não retorna objetos ou retorna um subconjunto estrito
- registros protegidos, cross-tenant, privilegiados ou ocultos aparecem
- mudanças no formato do erro revelam o parser downstream ou o contexto de expressão
- o mesmo predicado controla um oráculo de existência, contagem, timing ou autorização

Um resultado vazio pode significar tanto predicado falso quanto exceção de parser engolida. Distinga com um controle falso sintaticamente válido, requests repetidas e um segundo par de predicados. Um erro de parser sozinho prova que o input chegou a uma gramática, não que a query pode ser controlada.

### Filtros de autorização

Trate a injeção de query como problema de autorização quando o predicado vulnerável aplica fronteiras de tenant, owner, role, classificação ou visibilidade. Prove que a request injetada retorna um objeto que o mesmo principal não consegue obter pelo selector normal. Registre a identidade do objeto e a propriedade protegida para que o comportamento de busca ampla previsto não seja confundido com bypass.

Não pare depois de mostrar que a contagem de resultados mudou. Determine se a expressão injetada consegue ler dados protegidos, influenciar um export, modificar um objeto selecionado ou alcançar uma operação downstream mais privilegiada.

### Validação

Um finding confirmado deve incluir:

1. Uma baseline normal de match conhecido.
2. Uma baseline normal de não-match conhecido.
3. Uma expressão de ampliação com resultado não autorizado estável.
4. Uma expressão pareada de estreitamento ou contraditória.
5. Repetição mostrando que o diferencial é determinístico.
6. Evidência dos objetos afetados, da fronteira e do impacto de negócio.

Mantenha campos irmãos e credenciais constantes no par de evidências. Prefira identificadores de objeto ou digests normalizados de resposta a tamanho de body cru. Se só houver erro ou anomalia de formato de resposta, mantenha isso como lacuna de prova em vez de reportar acesso a dados que não foi demonstrado.

### Falsos positivos

- wildcard, busca fuzzy ou sintaxe de query avançada documentada, previstos
- datasets, paginação, ranking, cache ou ordenação instável mudando
- erros de validação genéricos que ocorrem antes do parser de expressão
- aspas aceitas como dado literal sem controle sobre a estrutura da query
- resultado amplo causado por filtro omitido, não por sintaxe injetada
- resposta vazia causada por exceção engolida sem oráculo de predicado válido

### Remediação

- Evite construir expressões por concatenação de string.
- Use parâmetros tipados, variáveis ou uma API segura de AST/query-builder quando houver suporte.
- Mapeie opções voltadas ao usuário para predicados de propriedade do servidor em vez de aceitar fragmentos de expressão.
- Aplique allowlists estritas para nomes de campo, operadores, funções e tipos de valor quando queries dinâmicas forem necessárias.
- Aplique autorização fora das expressões de busca controladas pelo atacante e recheque cada objeto resolvido antes de retornar ou agir sobre ele.
- Preserve um parse e uma representação canônicos entre gateways, workers e serviços de backend.
- Adicione testes de regressão usando predicados true e false pareados para cada campo antes vulnerável.

Não conclua `exact match`, `safe` ou `ruled out` até a matriz pareada ter rodado em todo sink escalar candidato, ou até um controle específico sem concatenação ser identificado.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
