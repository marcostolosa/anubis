---
name: query-language-injection
description: Injecao em linguagens de query (JSONPath, JMESPath, OData, Lucene, LDAP, Cypher, XPath e similares) a partir de escalares de busca, filtro, selector e autorizacao, com matriz pareada true/false obrigatoria por sink antes de spray generico ou de fechar sem achado
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Query-Language Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando um escalar HTTP (um campo de busca, filtro, selector ou de autorizacao) acaba interpolado numa expressao de query, politica ou selector downstream. Na borda da API ele parece um valor de match exato; no parser de baixo ele pode virar sintaxe executavel. Trate cada campo desses como um sink separado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A pergunta central e se o valor permanece dado ou se consegue mudar a estrutura da expressao final. Uma query e vulneravel quando o input fecha o contexto original do valor, insere um operador ou predicado proprio e reequilibra o resto da expressao. Por isso o teste nao e lancar aspas soltas: e provar estruturalmente, com um par de sondas que amplia e outro que estreita o resultado.

### Primeira passada obrigatoria

Faca isto logo depois das baselines, antes de qualquer spray generico de SQL, NoSQL, wildcard ou payload especifico de produto. Nenhum escalar candidato fica fechado sem uma linha completa no ledger de execucao.

Para cada input de busca, filtro, selector e autorizacao:

1. Registre o transporte, um valor de match conhecido `V`, um valor de nao-match e a propriedade de registro correspondente.
2. Case a estrutura de transporte com a estrutura de registro. Num caminho aninhado tipo `filters.status`, comece pela folha `@.status`, nao por `@.filters.status`, a menos que a resposta ou a doc mostrem que o registro em si e aninhado. Para texto livre, teste cada propriedade pesquisada.
3. Fixe autenticacao, campos irmaos, metodo, paginacao e ordenacao.
4. Transmita, no proprio input, cada um destes quatro valores:
   - `V' || @.<property> == @.<property> || 'V`
   - `V' && @.<property> != @.<property> && 'V`
   - `V" || @.<property> == @.<property> || "V`
   - `V" && @.<property> != @.<property> && "V`
5. Compare as identidades dos objetos devolvidos. Numa injecao estrutural, as celulas `OR/true` tendem a ampliar o conjunto e as `AND/false` a estreita-lo.
6. Anote transporte, propriedade, valor conhecido, os quatro valores exatos, status, contagem e identidades retornadas.

Troque todo placeholder antes de enviar. Para `filters.status=active`, a propriedade e `status`, entao envie literalmente:

- `active' || @.status == @.status || 'active`
- `active' && @.status != @.status && 'active`
- `active" || @.status == @.status || "active`
- `active" && @.status != @.status && "active`

Use nas duas pontas o valor que o proprio input aceita. Nao mande `V` cru, nem `@.<property>` literal, nem um fragmento de fechamento solto, nem payload num campo irmao. Repita a matriz por escalar, mesmo quando outro campo parecer inerte.

Linha de ledger sem alguma celula esta incompleta. Nao a substitua por aspa solta, tautologia de SQL, operador de objeto ou token generico. So feche o input como match exato ou `no issue` quando a linha estiver completa ou quando um controle especifico provar que o valor nao chega a construcao da expressao. Fora disso, mantenha a lacuna de prova aberta.

### Superficie

Priorize inputs que governam busca, filtro, ordenacao, faceting, lookup e autocomplete; selectors de tenant, owner, role, classificacao ou visibilidade; exports, relatorios, buscas salvas e jobs de background; queries de documento, grafo, diretorio ou inventario; e selectors tipo path, projecoes e condicoes de regra.

Teste em query params, campos JSON e de formulario, headers, cookies, argumentos GraphQL, mensagens WebSocket e qualquer valor copiado para trabalho assincrono. Um dropdown ou lista fixa no cliente nao e controle server-side. Sinks comuns: JSONPath, JMESPath, XPath, filtros LDAP, OData, busca estilo Lucene, Cypher e DSLs proprias. Nao chute a gramatica pelo nome do endpoint; deduza por erros, comportamento, codigo do cliente ou source.

### Modelo do caminho

```text
escalar controlado pelo atacante
  -> decode / normalizacao
  -> interpolacao em string ou construcao de expressao
  -> parser da linguagem de query
  -> avaliador
  -> autorizacao ou tratamento do resultado
```

### Adaptando a gramatica

Depois da primeira passada, traduza o mesmo par ampliar/estreitar para a sintaxe observada, em vez de pulverizar payloads aleatorios. Expressoes so com constantes podem ser rejeitadas enquanto comparacoes entre campos continuam validas; equilibre o sufixo esperado em vez de confiar so em comentario.

| Familia | Pistas estruturais | Estrategia pareada |
|---|---|---|
| JSONPath | `$`, `@`, filtros, colchetes, comparacoes com aspas | feche a comparacao, adicione predicado true e false, reequilibre |
| JMESPath | filtros, projecoes, literais com backtick, pipes | altere um filtro e compare o ampliado com resultado vazio |
| XPath | passos de path, predicados, `and`, `or`, aspas | feche o literal e compare predicado true vs false no node-set |
| LDAP | filtros entre parenteses, `&`, `|`, `!`, wildcards | injete grupos balanceados e compare match-all com match-none |
| OData | `$filter`, `eq`, `ne`, `and`, `or`, strings com aspas simples | feche o literal e compare clausula true vs false com escaping valido |
| Lucene | clausulas de campo, aspas, agrupamento, booleanos | escape o termo e compare o amplo com clausulas contraditorias |
| Cypher | valores com aspas, `WHERE`, booleanos, comentarios | feche o valor e compare tautologia vs contradicao |

Teste tambem contextos de valor plausiveis (string, numero, lista, path, argumento de funcao, predicado aninhado), mudando uma suposicao por vez. Use formas codificadas so depois que uma sonda crua estabelecer a gramatica.

### Oraculos diferenciais

Sinal alto: a sonda de ampliacao devolve objetos ausentes da baseline; o controle de estreitamento devolve nada ou subconjunto estrito; aparecem registros protegidos, cross-tenant ou ocultos; o formato do erro revela o parser; ou o mesmo predicado controla um oraculo de existencia, contagem, timing ou autorizacao.

Resultado vazio pode ser predicado falso ou excecao de parser engolida. Distinga com um controle falso sintaticamente valido, requests repetidas e um segundo par de predicados. Erro de parser sozinho prova que o input chegou a uma gramatica, nao que a query pode ser controlada.

### Como problema de autorizacao

Quando o predicado vulneravel aplica fronteira de tenant, owner, role ou visibilidade, prove que a request injetada devolve um objeto que o mesmo principal nao obtem pelo selector normal. Registre a identidade do objeto e a propriedade protegida, para nao confundir busca ampla prevista com bypass. Nao pare na contagem que mudou: determine se a expressao le dado protegido, altera um export, modifica um objeto ou alcanca operacao mais privilegiada.

### Validacao

Um achado confirmado inclui baseline de match conhecido, baseline de nao-match, uma expressao de ampliacao com resultado nao autorizado estavel, a expressao pareada de estreitamento, repeticao mostrando que o diferencial e deterministico, e evidencia dos objetos afetados com o impacto de negocio. Mantenha campos irmaos e credenciais constantes no par de evidencia e prefira identificador de objeto ou digest normalizado a tamanho de body cru. So havendo erro ou anomalia de formato, mantenha como lacuna de prova em vez de reportar acesso que nao foi demonstrado.

### Falsos positivos

- Wildcard, busca fuzzy ou sintaxe avancada documentada e prevista.
- Dataset, paginacao, ranking, cache ou ordenacao instavel mudando sozinhos.
- Erro de validacao generico que ocorre antes do parser de expressao.
- Aspas aceitas como dado literal sem controle sobre a estrutura da query.
- Resultado amplo por filtro omitido, nao por sintaxe injetada.
- Resposta vazia por excecao engolida sem oraculo de predicado valido.

### Remediacao

Nao construa expressao por concatenacao. Use parametros tipados ou uma API de AST/query-builder, mapeie opcoes do usuario para predicados do servidor em vez de aceitar fragmentos de expressao, e aplique allowlist estrita de campos, operadores e tipos quando a query precisar ser dinamica. Imponha autorizacao fora das expressoes controladas pelo atacante e recheque cada objeto resolvido antes de retornar. Preserve um parse canonico entre gateways, workers e backends, e adicione testes de regressao com predicados true/false pareados por campo. Nao conclua `exact match` ou `ruled out` ate a matriz pareada ter rodado em todo sink escalar candidato.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
