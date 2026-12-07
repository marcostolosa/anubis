---
name: python
description: Rode Python pelo exec_command no sandbox do SDK. Use o modulo caido_api embutido na imagem para dirigir o proxy Caido (listar, inspecionar e repetir requisicoes) a partir de script Python.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Python no sandbox

> Uso autorizado apenas. O que está aqui só vale dentro do escopo/RoE carregados
> em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando você precisa de lógica que o shell não entrega bem: parsear resposta,
montar payload que depende de estado anterior, iterar sobre o tráfego já
capturado, assinar/forjar token, ou automatizar um PoC que vai rodar várias vezes.
Rode tudo via `exec_command`. Use o módulo `caido_api`, já na imagem, quando o
script precisar ler o tráfego do proxy ou reproduzir requisição capturada direto
do Python, sem sair para o shell.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  tem que estar in-scope antes de qualquer comando que toque a rede.
- Sandbox de pé; proxy de evidência (Caido) rodando quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). Loop
  Python que dispara requisição é fácil de deixar barulhento: controle a taxa e o
  número de tentativas.

## Procedimento
Use `exec_command` para Python. Não existe executor Python separado no SDK.

Prefira escrever script reutilizável em arquivo `.py` e rodar com
`python3 <nome>.py`. Para transformação pontual e curta, `python3 -c` ou um
here-document pequeno resolve, mas qualquer coisa com mais de uma ou duas linhas
fica mais limpa e mais fácil de reexecutar num arquivo.

O parâmetro `shell` do `exec_command` serve para trocar de shell POSIX
(`bash`/`zsh`/`sh`), não para escolher interpretador. Coloque a invocação do
interpretador no `cmd`: `cmd="python3 -c '...'"`, não `shell=python3, cmd="..."`.
O atalho `shell=<interpreter>` quebra de formas sutis: `python3` só funciona com
`login=False` (porque o SDK acrescenta `-l`/`-i`), e outros interpretadores
(`node`, `ruby`, `perl`) usam `-e` em vez de `-c`, então falham mesmo com
`login=False`. Na dúvida, mantenha o padrão `cmd="python3 arquivo.py"`.

### Automação do proxy a partir do Python

A imagem do sandbox inclui um módulo `caido_api` instalado. Importe-o
explicitamente quando o código Python precisar acessar o tráfego ou o replay do
Caido:

```python
from caido_api import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
```

Todos os helpers são async. Use-os dentro de `asyncio.run(...)` ou de uma função
async:

```python
import asyncio

from caido_api import list_requests, view_request


async def main():
    posts = await list_requests(
        httpql_filter='req.method.eq:"POST" AND req.path.cont:"/api/"',
        first=50,
    )
    candidates = []
    for edge in posts.edges:
        request_id = edge.node.request.id
        body = await view_request(request_id, part="request")
        raw = body.request.raw.decode("utf-8", errors="replace")
        if "id=" in raw or "user=" in raw:
            candidates.append(request_id)

    print(f"{len(candidates)} candidates")
    print(candidates[:10])


asyncio.run(main())
```

Helpers disponíveis:

- `list_requests(httpql_filter=, first=50, after=, sort_by=, sort_order=, scope_id=)` retorna um `Connection` paginado por cursor do Caido SDK. O `httpql_filter` é a linguagem de filtro do Caido (`req.method.eq`, `req.path.cont`, `resp.code.eq` etc.): filtre no servidor em vez de puxar tudo e filtrar em Python, que é mais lento e pesa no proxy.
- `view_request(request_id, part="request")` retorna um objeto de requisição do Caido SDK com os bytes brutos de request/response. Use `part="response"` para o corpo da resposta. Lembre de decodificar com `errors="replace"`, porque corpo binário quebra o `.decode()` estrito.
- `repeat_request(request_id, modifications={...})` reproduz uma requisição capturada depois de modificar `url`, `params`, `headers`, `body` ou `cookies`. É o caminho central para teste de IDOR, de parâmetro e de header: pegue uma requisição legítima já capturada e varie um campo por vez.
- `list_sitemap(scope_id=, parent_id=, depth="DIRECT", page=1)` percorre a árvore de requisições da superfície descoberta no Caido. Omita `parent_id` para os domínios raiz; passe um id de entrada com `depth="DIRECT"` ou `"ALL"` para aprofundar. Bom para mapear a árvore de endpoints sem revarrer o alvo.
- `view_sitemap_entry(entry_id)` retorna uma entrada mais as 30 requisições relacionadas mais recentes.
- `scope_rules(action, allowlist=, denylist=, scope_id=, scope_name=)` gerencia os escopos do Caido. Use com cuidado: mexer em escopo afeta o que o proxy captura e pode deixar tráfego fora de escopo entrar na evidência.

Paginação: `list_requests` e `list_sitemap` paginam por cursor; para varrer tudo,
siga o `after` do `Connection` em vez de pedir um `first` gigante, que estoura
memória e tempo.

Para requisição arbitrária e pontual (sondar um endpoint novo, bater numa API
externa in-scope), use `exec_command` com `curl` / `httpx` / `requests`. A env
`HTTP_PROXY` do sandbox roteia esse tráfego pelo Caido automaticamente, então ele
aparece em `list_requests` e você pode usar `repeat_request` para reproduzir e
modificar qualquer um. Ou seja: mesmo o que você dispara fora do módulo volta a
ser visível e replayável pelo proxy.

### Fluxo de trabalho

Para trabalho iterativo de exploit, coloque o código em arquivo:

```text
1. Crie ou edite um script único da tarefa (ex.: `poc_<task-id>.py`, para não
   sobrescrever arquivo do projeto nem o script de outro agente) com apply_patch.
2. Rode com exec_command: `python3 poc_<task-id>.py`.
3. Edite e rode de novo até o proof-of-concept ficar confiável.
```

Dê nome com o id da tarefa justamente para que vários agentes rodando em paralelo
não colidam no mesmo arquivo. Mantenha o script sob `/workspace` ou `/work` quando
ele for virar evidência reexecutável.

### Instalando pacotes extras

O Python do sandbox vive em `/app/.venv`, que é o virtualenv ativo (`python3` /
`pip` já resolvem para ele). As bibliotecas comuns abaixo estão **pré-instaladas**,
importe direto, sem etapa de instalação: `requests`, `httpx`, `beautifulsoup4`
(`bs4`), `lxml`, `pyjwt` (`jwt`), `cryptography`. Entre elas estão as peças que
mais aparecem em PoC de web: `requests`/`httpx` para HTTP, `bs4`/`lxml` para
parsear HTML, `pyjwt` e `cryptography` para mexer em token e assinatura.

Para adicionar uma dependência pontual para um script de exploit, use `uv` (já está
na imagem e é bem mais rápido que o pip):

```bash
uv pip install --python /app/.venv/bin/python <package>
```

`pip install <package>` puro também funciona porque o venv está ativo. Instale
antes de importar, para o script não falhar com `ModuleNotFoundError`. Se uma
instalação falhar repetidas vezes, não insista no loop: confira o nome do pacote,
tente a alternativa equivalente ou escreva a lógica com o que já vem na imagem.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta (inclua a versão da lib quando ela for central
  ao PoC, por exemplo a do `pyjwt` numa forja de token),
- O script `.py` que produziu o resultado, salvo para reexecução,
- Assets descobertos (hosts, endpoints, parâmetros, tokens) registrados no
  ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses
priorizadas por exposição, cada uma amarrada ao script e à saída que a sustentam.
