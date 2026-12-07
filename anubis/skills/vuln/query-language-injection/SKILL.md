---
name: query-language-injection
description: Injeção em linguagens de query (JSONPath, JMESPath, OData, Lucene, LDAP, Cypher, XPath e DSLs proprietárias) a partir de escalares de busca, filtro, selector e autorização, com matriz pareada true/false obrigatória por sink antes de qualquer spray genérico ou de fechar o campo sem achado
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Query-Language Injection

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo não está no escopo, pare.

## Quando usar
Use quando um escalar HTTP (campo de busca, filtro, selector ou valor de autorização)
termina interpolado dentro de uma expressão de query, política ou selector lá embaixo. Na
borda da API ele parece um valor de match exato, inofensivo; no parser de baixo nível ele
pode virar sintaxe executável. A regra que não falha: trate cada um desses campos como um
sink separado, com sua própria gramática, porque dois campos do mesmo endpoint podem cair em
parsers diferentes.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo tem que
  estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé sempre que houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). Predicado que
  amplia resultado pode varrer tabela inteira: mantenha a paginação curta na fase de prova.

## Procedimento
A pergunta que organiza tudo é uma só: o valor continua sendo dado, ou ele consegue mudar a
estrutura da expressão final? Uma query é vulnerável quando o input fecha o contexto
original do valor, injeta um operador ou predicado próprio e reequilibra o resto da
expressão para que ela continue parseável. Por isso o teste não é jogar aspa solta e torcer
por um erro: é prova estrutural, com um par de sondas que amplia o resultado e outro que o
estreita, deterministicamente.

### Primeira passada obrigatória

Faça isto logo depois de levantar as baselines, antes de qualquer spray genérico de SQL,
NoSQL, wildcard ou payload específico de produto. Nenhum escalar candidato pode ser dado por
fechado sem uma linha completa no ledger de execução. Essa disciplina é o que separa um
achado reproduzível de um "parece que não deu".

Para cada input de busca, filtro, selector e autorização:

1. Registre o transporte, um valor de match conhecido `V`, um valor de não-match e a
   propriedade de registro correspondente.
2. Case a estrutura de transporte com a estrutura de registro. Num caminho aninhado tipo
   `filters.status`, comece pela folha `@.status`, não por `@.filters.status`, a menos que a
   resposta ou a doc mostrem que o próprio registro é aninhado. Para texto livre, teste cada
   propriedade que entra na busca.
3. Fixe autenticação, campos irmãos, método, paginação e ordenação. Qualquer um deles
   mexendo sozinho contamina o diferencial.
4. Transmita, no próprio input, cada um destes quatro valores:
   - `V' || @.<property> == @.<property> || 'V`
   - `V' && @.<property> != @.<property> && 'V`
   - `V" || @.<property> == @.<property> || "V`
   - `V" && @.<property> != @.<property> && "V`
5. Compare as identidades dos objetos devolvidos. Numa injeção estrutural, as células
   `OR/true` tendem a ampliar o conjunto e as `AND/false` a estreitá-lo. A comparação de
   campo contra ele mesmo (`@.x == @.x`) é sempre verdadeira e `@.x != @.x` sempre falsa, sem
   depender de constante que o parser possa recusar.
6. Anote transporte, propriedade, valor conhecido, os quatro valores exatos, status,
   contagem e as identidades retornadas.

Troque todo placeholder antes de enviar. Para `filters.status=active`, a propriedade é
`status`, então mande literalmente:

- `active' || @.status == @.status || 'active`
- `active' && @.status != @.status && 'active`
- `active" || @.status == @.status || "active`
- `active" && @.status != @.status && "active`

Use nas duas pontas o valor que o próprio input aceita. Não mande `V` cru, nem `@.<property>`
literal com os sinais de menor e maior, nem um fragmento de fechamento solto, nem payload num
campo irmão. Repita a matriz por escalar, mesmo quando outro campo parecer inerte: parser
inerte num campo não diz nada sobre o vizinho.

Linha de ledger sem alguma célula está incompleta. Não a substitua por aspa solta, tautologia
de SQL, operador de objeto ou token genérico. Só feche o input como match exato ou `no issue`
quando a linha estiver completa, ou quando um controle específico provar que o valor não
chega à construção da expressão. Fora disso, mantenha a lacuna de prova aberta e sinalizada;
"não testei direito" não é "está seguro".

### Superfície

Priorize os inputs que governam busca, filtro, ordenação, faceting, lookup e autocomplete;
selectors de tenant, owner, role, classificação ou visibilidade (são os que viram bypass de
autorização); exports, relatórios, buscas salvas e jobs de background; queries de documento,
grafo, diretório ou inventário; e selectors tipo path, projeções e condições de regra.

Teste em query params, campos JSON, campos de formulário, headers, cookies, argumentos
GraphQL, mensagens WebSocket e qualquer valor copiado para trabalho assíncrono. Dropdown ou
lista fixa no cliente não é controle server-side: duplique o request fora do browser e mande o
valor que o front nunca ofereceria. Sinks que mais aparecem: JSONPath, JMESPath, XPath,
filtros LDAP, OData, busca estilo Lucene/Elasticsearch, Cypher e DSLs caseiras de filtro. Não
chute a gramática pelo nome do endpoint; deduza por mensagem de erro, comportamento, código do
cliente ou source em white-box.

### Modelo do caminho

```text
escalar controlado pelo atacante
  -> decode / normalização
  -> interpolação em string ou construção de expressão
  -> parser da linguagem de query
  -> avaliador
  -> autorização ou tratamento do resultado
```

Cada seta é um ponto onde um filtro pode existir ou faltar. O bug mora na seta de
interpolação, mas o impacto se decide na última.

### Adaptando a gramática

Depois da primeira passada, traduza o mesmo par ampliar/estreitar para a sintaxe que você
observou, em vez de pulverizar payload aleatório. Expressão só com constante às vezes é
rejeitada enquanto comparação entre campos continua válida; por isso equilibre o sufixo
esperado pelo parser em vez de confiar só em comentário de fim de linha, que nem toda
gramática tem.

| Família | Pistas estruturais | Estratégia pareada |
|---|---|---|
| JSONPath | `$`, `@`, filtros, colchetes, comparações com aspas | feche a comparação, adicione predicado true e false, reequilibre |
| JMESPath | filtros, projeções, literais com backtick, pipes | altere um filtro e compare o ampliado contra resultado vazio |
| XPath | passos de path, predicados, `and`, `or`, aspas | feche o literal e compare predicado true contra false no node-set; tente `or '1'='1'` e `count(//*)` |
| LDAP | filtros entre parênteses, `&`, `|`, `!`, wildcards | injete grupos balanceados e compare match-all `)(uid=*)` contra match-none; cuidado com null byte que trunca filtro |
| OData | `$filter`, `eq`, `ne`, `and`, `or`, strings com aspas simples | feche o literal e compare cláusula true contra false com escaping válido (aspa simples dobrada) |
| Lucene | cláusulas de campo, aspas, agrupamento, booleanos | escape o termo e compare o amplo (`*:*`) contra cláusulas contraditórias |
| Cypher | valores com aspas, `WHERE`, booleanos, comentários `//` | feche o valor e compare tautologia contra contradição; `UNION`/`MATCH` para pivotar |

Teste também os contextos de valor plausíveis (string, número, lista, path, argumento de
função, predicado aninhado), mudando uma suposição por vez. Use forma codificada só depois que
a sonda crua já tiver estabelecido a gramática; encoding cedo demais mascara o próprio
diferencial que você está procurando.

### Oráculos diferenciais

Sinal alto: a sonda de ampliação devolve objetos que não estavam na baseline; o controle de
estreitamento devolve nada ou um subconjunto estrito; aparecem registros protegidos,
cross-tenant ou ocultos; o formato do erro revela o parser; ou o mesmo predicado controla um
oráculo de existência, contagem, timing ou autorização. Quando não há reflexo, timing é
oráculo válido: um predicado que força full scan contra um que resolve por índice muda a
latência de forma mensurável, desde que você repita e descarte jitter.

Resultado vazio pode ser predicado falso de verdade ou exceção de parser engolida pelo
backend. Distinga com um controle falso que seja sintaticamente válido, requests repetidos e
um segundo par de predicados independente. Erro de parser sozinho só prova que o input chegou
a uma gramática, não que você controla a query.

### Como problema de autorização

Quando o predicado vulnerável aplica fronteira de tenant, owner, role ou visibilidade, a prova
tem que ser esta: o request injetado devolve um objeto que o mesmo principal não obtém pelo
selector normal. Registre a identidade do objeto e a propriedade protegida, para não confundir
busca ampla já prevista com bypass real. Não pare na contagem que mudou: determine se a
expressão lê dado protegido, altera um export, modifica um objeto ou alcança operação mais
privilegiada. Contagem diferente sem saber o que vazou é lead, não finding.

### Validação

Um achado confirmado inclui: baseline de match conhecido, baseline de não-match, uma expressão
de ampliação com resultado não autorizado estável, a expressão pareada de estreitamento,
repetição mostrando que o diferencial é determinístico, e evidência dos objetos afetados com o
impacto de negócio associado. Mantenha campos irmãos e credenciais constantes no par de
evidência e prefira identificador de objeto ou digest normalizado a tamanho de body cru, que
varia por bobagem. Havendo só erro ou anomalia de formato, mantenha como lacuna de prova em
vez de reportar um acesso que você não demonstrou.

### Falsos positivos

- Wildcard, busca fuzzy ou sintaxe avançada documentada e prevista pelo produto.
- Dataset, paginação, ranking, cache ou ordenação instável mudando o conjunto sozinhos.
- Erro de validação genérico que acontece antes do parser de expressão.
- Aspa aceita como dado literal, sem nenhum controle sobre a estrutura da query.
- Resultado amplo porque um filtro foi omitido, não porque você injetou sintaxe.
- Resposta vazia por exceção engolida, sem oráculo de predicado válido por trás.

### Remediação

Não construa expressão por concatenação, ponto. Use parâmetro tipado ou uma API de
AST/query-builder; mapeie opção do usuário para predicado do servidor em vez de aceitar
fragmento de expressão; e aplique allowlist estrita de campo, operador e tipo quando a query
precisar ser dinâmica de fato. Imponha autorização fora das expressões controladas pelo
atacante e recheque cada objeto resolvido antes de devolver. Preserve um parse canônico entre
gateway, worker e backend, porque divergência de parse entre camadas é meio caminho para o
bug. Adicione teste de regressão com predicado true/false pareado por campo. E não conclua
`exact match` nem `ruled out` enquanto a matriz pareada não tiver rodado em todo sink escalar
candidato.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass), com a identidade
  dos objetos que não deveriam ter vindo.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS,
classificação OWASP e evidência vinculada.
