---
name: scopesentry
description: "Operar uma plataforma ScopeSentry (projetos, tarefas, templates, assets, nodes) pelo endpoint MCP: criar e acompanhar scans, consultar assets e vulnerabilidades e ler resultados sem precisar do codigo-fonte local. Use quando a tarefa exigir operacoes contra uma instancia de ScopeSentry ja no ar."
license: Apache-2.0
metadata:
  author: anubis
  category: tooling
---

# ScopeSentry (uso via MCP)

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo nao esta no escopo, pare antes de rodar qualquer coisa.

## Quando usar
Quando ja existe uma instancia de ScopeSentry implantada e a tarefa precisa operar
nela: disparar um scan, consultar um asset ou ler um resultado. A conexao e feita
pelo endpoint MCP da plataforma, entao nao e preciso ter o codigo-fonte clonado nem
rodar a ferramenta localmente; voce conversa com a instancia remota como se fosse um
cliente dela. Pense neste skill como o "controle remoto" da plataforma: toda
descoberta de ativos e varredura acontece nos nodes do ScopeSentry, e aqui voce
comanda e colhe os resultados.

## Pré-requisitos / escopo
- Servico alcancavel: a interface web responde em `http://<host>` e o endpoint MCP em
  `http://<host>/mcp` (ajuste se houver um proxy reverso na frente alterando o caminho).
  Confirme que o host responde antes de supor que o problema esta na chave.
- API Key gerada na pagina de gestao de API Key da interface web. E uma string no
  formato `ssk_...`, exibida uma unica vez na criacao, entao guarde no momento. Ela vai
  para o MCP no header `X-API-Key: ssk_...` ou `Authorization: Bearer ssk_...`. Nunca
  commite nem logue essa chave em lugar nenhum.
- Depois de configurar o servidor MCP no cliente, confirme que as ferramentas
  (`list_projects`, `list_assets` e as demais) aparecem na lista; se nao aparecem, a
  conexao ou a autenticacao nao subiu, e nao adianta tentar chamar as ferramentas.

## Ferramentas (visão geral)
| Ferramenta | Função |
| --- | --- |
| `list_projects` / `list_projects_data` | Árvore de projetos por tag (com IDs) / lista paginada pesquisável |
| `get_project` / `create_project` | Detalhe / criação de projeto |
| `list_tasks` / `get_task` | Lista de tarefas de scan / detalhe |
| `list_scan_templates` / `get_scan_template` / `create_scan_template` | Templates de scan |
| `list_plugin_modules` / `list_plugins` | Módulos do pipeline / plugins (com hash e parâmetro padrão) |
| `create_scan_task` | Criar tarefa de scan |
| `list_assets` / `count_assets` | Consultar assets (paginado) / contar (`/api/assets/common/total`) |
| `get_asset_detail` / `add_asset_tag` | Detalhe de asset ou vuln / adicionar tag |
| `list_nodes` | Lista de nodes de scan |

Para responder "quantos no total", use `count_assets` (que aceita a mesma sintaxe de
`search`/`filter` do `list_assets`) em vez de paginar o `list_assets` so para somar:
contar paginando e lento e desperdica chamadas. Leia sempre a descricao (o schema) de
cada ferramenta para saber exatamente quais parametros ela aceita, porque este skill
cobre o fluxo, mas o schema e a fonte da verdade para os campos.

## Procedimento
Os fluxos abaixo sao os roteiros de operacao mais comuns. Para os parametros exatos de
cada chamada, consulte a visao geral de ferramentas acima e o schema de cada uma.

### Consultar assets por projeto
Quando a consulta ja esta restrita a um projeto, inclua `filter.project` para estreitar
o escopo e evitar que a plataforma varra dados de todos os projetos (o que deixa a
resposta lenta). Pegue o ObjectID do projeto com `list_projects` ou
`list_projects_data` e passe esse ID em `filter.project`: sempre o ObjectID, nunca o
nome de exibicao, porque o filtro nao resolve nome para ID.

### Criar tarefa de scan
1. `list_nodes` para descobrir os nomes dos nodes que estao online (so node online
   executa; apontar para node offline deixa a tarefa parada).
2. `list_scan_templates` para reaproveitar um template existente, ou
   `create_scan_template` para montar um novo; em ambos os casos o que importa e obter
   o ObjectID do template.
3. `create_scan_task`: `name` e `node` sao obrigatorios; `template` recebe o ObjectID
   (nao o nome). A origem do alvo vai em `targetSource`, que define de onde vem a lista
   de alvos: `general` (alvos digitados direto em `target`), `project`, `asset`,
   `RootDomain`, `subdomain`, `UrlScan`, ou os `*Source`. Nos modos por origem, use
   `search` quando `targetTp=search` e `targetIds` quando `targetTp=select`.

### Coleta completa a partir de domínio-raiz (dois estágios)
As tarefas distribuidas sao despachadas por alvo unico. Se voce passa um dominio-raiz
como alvo, o node que pegou esse alvo fica responsavel por rodar todos os modulos de
follow-up para cada subdominio que descobrir, o que concentra carga num node so e
produz lentidao e erro. O padrao robusto e quebrar em duas fases:
1. **Estágio 1 - só subdomínios.** `targetSource: general`, `target` com todos os
   dominios-raiz (um por linha), e um template que contenha apenas `SubdomainScan` e
   `SubdomainSecurity`. Espere terminar acompanhando com `get_task`.
2. **Estágio 2 - módulos de follow-up.** `targetSource: subdomain`,
   `search: task=="<nome-da-tarefa-do-estagio-1>"`, e um template com port scan, asset
   mapping, vuln scan e o que mais for necessario. Agora cada subdominio e despachado
   como alvo independente, o que distribui a carga entre os nodes e melhora o
   paralelismo. E a diferenca entre um scan que trava e um que escala.

### Criar template de scan
Use `list_plugin_modules` para os nomes dos modulos; `list_plugins` (que da para
filtrar por `module`) para pegar o `hash` e o `parameter` padrao de cada plugin; e
`create_scan_template` mapeando cada "modulo -> array de hashes de plugin". O template
e, no fundo, essa escolha de quais plugins rodam em cada modulo do pipeline.

## Consulta de assets (`list_assets` / `count_assets`)
Tipos (`asset_type`): `asset`, `RootDomain`, `subdomain`, `app`, `mp`, `UrlScan`,
`SensitiveResult`, `DirScanResult`, `crawler`, `vulnerability`, `PageMonitoring`,
`IPAsset`, `SubdomainTakerResult` (aliases: `web`->asset, `vuln`->vulnerability,
`ip`->IPAsset, `url`->UrlScan). Parâmetros: `pageIndex`/`pageSize` (padrão 1/20),
`search`, `filter` (combináveis), `sort` (só UrlScan/DirScanResult, por `length`),
`sid` (só SensitiveResult). Escolher o `asset_type` certo e o primeiro passo: cada
tipo tem campos proprios, e consultar o tipo errado devolve vazio sem erro.

### DSL de `search` (não é SQL)
| Operador | Significado | Índice |
| --- | --- | --- |
| `=` | match fuzzy (regex) | sem índice |
| `==` | match exato | usa índice |
| `!=` | excluir | - |
| `&&` / `\|\|` | AND / OR | - |

A pegadinha central aqui e desempenho ligado a indice. Campos como `domain`, `ip`,
`port` e `title` sao indexados, mas o indice so entra em acao com `==` (match exato)
ou com prefixo ancorado em `^` (ex.: `domain=^example.com`). Usar `=` sozinho vira
regex fuzzy, que ignora o indice e fica lento numa base grande. Os campos `tag`,
`task` e `rootDomain` existem em todos os tipos. O `project` NAO entra no `search`:
ele vai em `filter.project`. Exemplos de consulta:
`domain==www.example.com && port==443`, `ip==192.168.1.1`, `level==high`
(para vulnerability), `task=="nome-da-tarefa"`.

### `filter` (filtro exato, JSON)
No `filter`, varios valores na mesma chave significam OR entre eles, e chaves
diferentes significam AND entre si. Chaves disponiveis: `project` (ObjectID, nunca o
nome), `task` (nome da tarefa), `port`, `service`, `app`, `icon`, `statuscode`,
`status`, `level` (critical/high/medium/low/info), `type`, `color`, `sname`, `tags`.
Exemplo combinando `search` e `filter`:
```json
{"asset_type":"asset","search":"domain=^example && port==443","filter":{"project":["<ObjectID>"]},"pageIndex":1,"pageSize":10}
```

## Dicas de desempenho
A base do ScopeSentry pode ficar grande, e consulta mal formada trava. As tres
alavancas que mais ajudam: quando houver projeto, sempre inclua `filter.project` para
nao varrer tudo; prefira `==` ou o prefixo `^` em campos indexados e reserve o `=`
fuzzy para quando for realmente necessario; e reduza o `pageSize` quando a consulta
estiver demorando, pedindo menos registros por vez. Para contagens, lembre de usar
`count_assets` em vez de paginar o `list_assets`.

## Solução de problemas
| Sintoma | Correção |
| --- | --- |
| Sem ferramentas MCP | Cheque URL, API Key e se o ScopeSentry está no ar |
| 401 / 403 | Recrie/substitua a API Key |
| Asset não encontrado | `filter.project` precisa ser ObjectID; não ponha projeto no search |
| Falha ao criar template/tarefa | `template` = ObjectID; `node` = nome de node online |
| Consulta lenta/travada | Adicione `filter.project`; use `==`/`^`; reduza `pageSize` |

Leitura rapida da tabela: a maior parte dos problemas cai em tres causas, ID trocado
por nome (template, projeto), node offline, ou consulta sem indice. Antes de culpar a
plataforma, confira se os ObjectIDs estao corretos e se o node escolhido esta online.
Para 401/403, o caminho e recriar a chave, porque a `ssk_...` so aparece uma vez e
pode ter sido truncada no copia-e-cola.

## Evidência a capturar
Para cada finding lido da plataforma, vincule ao finding no dual-graph o detalhe do
asset ou da vulnerabilidade, incluindo request/response quando a plataforma os expuser.
Sem essa evidencia concreta, nao marque o finding como provado: a plataforma reporta,
mas a prova vem do par request/response ou do detalhe do asset anexado.

## Saída esperada
Scans criados e acompanhados ate concluir (via `get_task`), e assets e
vulnerabilidades consultados e ingeridos no fluxo do engajamento, cada um com sua
evidencia vinculada no grafo. O resultado util nao e "o scan rodou", e sim os assets
e findings trazidos para dentro do engajamento prontos para a proxima decisao.
