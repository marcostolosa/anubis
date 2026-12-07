---
name: sqlmap
description: Como apontar o sqlmap no alvo certo, rodar sem prompt interativo e seguir os fluxos de confirmação e enumeração de SQL injection sem fazer barulho à toa.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do sqlmap

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo caiu fora do escopo, para na hora.

## Quando usar
Quando você precisa confirmar e explorar SQL injection: montar a sintaxe de alvo
do sqlmap, deixar ele rodando em modo não interativo dentro do pipeline e tocar
os fluxos de validação e enumeração sem travar em pergunta de terminal. Serve
tanto para a checagem rápida de um parâmetro suspeito quanto para o dump
cirúrgico de uma tabela depois que a injeção já está provada. Se você ainda não
tem sinal nenhum de que o ponto é injetável, o sqlmap não substitui o teste
manual: use-o para automatizar o que a sua análise já apontou.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  tem que estar in-scope antes de qualquer comando. Injeção de SQL mexe no banco
  do alvo, então o escopo aqui não é formalidade.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP, para
  que todo request/response da ferramenta fique registrado.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). O
  sqlmap escala rápido em volume de requisições conforme você sobe level/risk.
- Tenha em mãos o contexto autenticado que você validou no manual (cookie,
  headers, token) para o sqlmap bater no mesmo estado de sessão que você já viu
  responder.

## Procedimento
Docs oficiais:
- https://github.com/sqlmapproject/sqlmap/wiki/usage
- https://sqlmap.org

Sintaxe canônica:
`sqlmap -u "<target_url_with_params>" [options]`

Flags de alto sinal:
- `-u, --url <url>` URL alvo
- `-r <request_file>` entrada de request HTTP bruto (ideal para reproduzir
  exatamente um request capturado no proxy, com headers e corpo já prontos)
- `-p <param>` testa parâmetro(s) específico(s)
- `--batch` modo não interativo (assume o default em toda pergunta)
- `--level <1-5>` profundidade dos testes (sobe o número de parâmetros e lugares
  testados, incluindo headers e cookies)
- `--risk <1-3>` perfil de risco do payload (risk 3 inclui payloads mais
  pesados, como `OR`-based, que podem alterar dados; use com cuidado)
- `--threads <n>` concorrência
- `--technique <letters>` seleção de técnica: `B` (boolean-blind), `E`
  (error-based), `U` (union), `S` (stacked queries), `T` (time-blind), `Q`
  (inline query). Restringir a técnica encurta a bateria e reduz ruído.
- `--dbms <nome>` fixa o SGBD (ex.: `MySQL`, `PostgreSQL`, `Microsoft SQL
  Server`) quando você já sabe qual é, pulando a fase de fingerprint
- `--forms` parseia e testa formulários da página alvo
- `--cookie <cookie>` e `--headers <headers>` contexto autenticado
- `--data <string>` corpo de request POST (ex.: `user=admin&pass=test`)
- `--timeout <seconds>` e `--retries <n>` estabilidade de transporte
- `--tamper <scripts>` evasão de WAF/filtro de entrada (encadeie com vírgula,
  ex.: `--tamper=space2comment,between`)
- `--random-agent` randomiza o user-agent
- `--proxy <url>` manda o tráfego por um proxy (ex.: o proxy de evidência)
- `--ignore-proxy` ignora o proxy configurado no ambiente
- `--dbs`, `-D <db> --tables`, `-D <db> -T <table> --columns`, `-D <db> -T <table> -C <cols> --dump`
- `--current-user`, `--current-db`, `--is-dba` enumeração de contexto rápida
  (quem é o usuário, qual o banco atual, se tem privilégio de DBA)
- `--dump-all` despeja o banco inteiro (ruidoso e pesado; evite como primeira
  jogada)
- `--flush-session` limpa o estado de scan em cache
- `--fresh-queries` ignora o cache de resultados de query sem apagar a sessão
  inteira

Baseline seguro para agente em automação:
`sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5 --timeout 10 --retries 1 --random-agent`

Padrões comuns:
- Checagem baseline de injeção:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5`
- Teste de parâmetro POST:
  `sqlmap -u "https://target.tld/login" --data "user=admin&pass=test" -p pass --batch --level 2 --risk 1`
- Teste dirigido por formulário:
  `sqlmap -u "https://target.tld/login" --forms --batch --level 2 --risk 1 --random-agent`
- Reproduzir request bruto capturado no proxy:
  `sqlmap -r request.txt -p id --batch --level 2 --risk 1`
- Enumerar DBs:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch --dbs`
- Enumerar tabelas da DB:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch -D appdb --tables`
- Dumpar colunas selecionadas:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch -D appdb -T users -C id,email,role --dump`
- Contexto de privilégio:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch --current-user --current-db --is-dba`

Regras críticas de correção:
- Sempre inclua `--batch` em automação para não travar em prompt interativo.
- Mantenha o parâmetro alvo explícito com `-p` sempre que der; sem isso o sqlmap
  pode varrer todos os parâmetros do request e estourar o budget de ruído.
- Use `--flush-session` quando retestar depois de mudar request, cookie ou
  profile; cache velho leva a conclusão errada.
- Comece conservador (`--level 1-2`, `--risk 1`) e só escale quando o resultado
  pedir. Level/risk alto é a principal fonte de tráfego alto e de alteração de
  dados.
- Fixe `--dbms` quando já souber o banco: pula fingerprint e corta uma leva de
  requisições desnecessárias.

Regras de uso:
- Mantenha o contexto autenticado (`--cookie`/`--headers`) alinhado com o estado
  da sua validação manual; sessão expirada gera falso negativo.
- Prefira extração estreita (`-D/-T/-C`) em vez de sair com dump amplo de cara.
  Peça só as colunas que a hipótese do laudo exige.
- Não rode `-h`/`--help` durante a execução normal, a menos que seja de fato
  necessário.
- Se o alvo for produção, prefira técnicas não destrutivas (`B`/`T`/`U`) e evite
  `S` (stacked queries) e risk 3 sem autorização explícita para isso.

Recuperação de falha:
- Se o resultado do sqlmap conflitar com o teste manual, rode de novo com
  `--flush-session` para descartar cache.
- Se estiver apanhando de WAF/filtro, reduza `--threads` e teste cadeias de
  `--tamper` específicas para aquele SGBD; não vá no `--tamper` genérico por
  default.
- Se a detecção inicial perder uma injeção que você suspeita existir, suba
  `--level` e `--risk` de forma gradual e, se souber a técnica provável, force
  com `--technique`.
- Se time-based estiver dando resultado instável por latência, aumente
  `--time-sec` (o atraso base do teste cego por tempo) para separar sinal de
  ruído de rede.

Em caso de dúvida, consulte web_search com:
`site:github.com/sqlmapproject/sqlmap/wiki/usage sqlmap <flag>`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versão da ferramenta.
- O payload que confirmou a injeção e a técnica que funcionou (boolean, error,
  union, time, stacked), para o laudo não depender só de "o sqlmap disse que
  sim".
- Assets e achados registrados no ``asset_graph`` (parâmetro injetável, SGBD,
  bancos e tabelas enumerados).

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) com os
pontos de injeção confirmados, o SGBD identificado e o que foi enumerado, mais
hipóteses priorizadas por exposição e por impacto da extração possível.
