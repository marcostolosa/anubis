---
name: python
description: Rode Python via exec_command no sandbox do SDK. Use o módulo caido_api embutido na imagem para automatizar o proxy Caido a partir de scripts Python.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/python.md
---

# Python no sandbox

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Rode Python via exec_command no sandbox do SDK. Use o módulo caido_api embutido na
imagem para automatizar o proxy Caido a partir de scripts Python.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use `exec_command` para Python. Não existe um executor Python separado.

Prefira escrever scripts reutilizáveis em um arquivo `.py` e rodá-los com
`python3 <name>.py`. Para transformações pontuais curtas, `python3 -c` ou um
here-document pequeno resolve.

O parâmetro `shell` do `exec_command` serve para trocar de shell POSIX
(`bash`/`zsh`/`sh`), não para escolher interpretador. Coloque a invocação do
interpretador no `cmd`: `cmd="python3 -c '...'"`, não
`shell=python3, cmd="..."`. O atalho `shell=<interpreter>` quebra de formas
sutis — `python3` só funciona com `login=False` (porque o SDK adiciona
`-l`/`-i`), e outros interpretadores (`node`, `ruby`, `perl`) usam `-e` e não
`-c`, então falham mesmo com `login=False`.

### Automação do proxy a partir do Python

A imagem do sandbox inclui um módulo `caido_api` instalado. Importe-o
explicitamente quando o código Python precisar de acesso ao tráfego ou ao replay
do Caido:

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

- `list_requests(httpql_filter=, first=50, after=, sort_by=, sort_order=, scope_id=)` retorna um `Connection` paginado por cursor do Caido SDK.
- `view_request(request_id, part="request")` retorna um objeto de requisição do Caido SDK com os bytes brutos de request/response.
- `repeat_request(request_id, modifications={...})` reproduz uma requisição capturada depois de modificar `url`, `params`, `headers`, `body` ou `cookies`.
- `list_sitemap(scope_id=, parent_id=, depth="DIRECT", page=1)` percorre a visão de árvore de requisições da superfície descoberta no Caido. Omita `parent_id` para domínios raiz; passe um id de entrada com `depth="DIRECT"` ou `"ALL"` para aprofundar.
- `view_sitemap_entry(entry_id)` retorna uma entrada mais as 30 requisições relacionadas mais recentes.
- `scope_rules(action, allowlist=, denylist=, scope_id=, scope_name=)` gerencia os escopos do Caido.

Para requisições arbitrárias pontuais (por exemplo, sondar um endpoint novo ou
bater em uma API externa), use `exec_command` com `curl` / `httpx` / `requests`.
A env `HTTP_PROXY` do sandbox roteia todo esse tráfego pelo Caido
automaticamente, então ele aparece em `list_requests` e você pode usar
`repeat_request` para reproduzir e modificar qualquer um deles.

### Fluxo de trabalho

Para trabalho iterativo de exploit, coloque o código em um arquivo:

```text
1. Crie ou edite um script único da tarefa (ex.: `poc_<task-id>.py`, para não
   sobrescrever um arquivo do projeto nem o script de outro agente) com `apply_patch`.
2. Rode com `exec_command`: `python3 poc_<task-id>.py`.
3. Edite e rode de novo até o proof-of-concept ficar confiável.
```

### Instalando pacotes extras

O Python do sandbox vive em `/app/.venv`, que é o virtualenv ativo
(`python3` / `pip` já resolvem para ele). As bibliotecas comuns abaixo estão
**pré-instaladas** — importe direto, sem etapa de instalação:
`requests`, `httpx`, `beautifulsoup4` (`bs4`), `lxml`, `pyjwt` (`jwt`),
`cryptography`.

Para adicionar uma dependência pontual para um script de exploit, use `uv` (já
está na imagem e é bem mais rápido que o pip):

```bash
uv pip install --python /app/.venv/bin/python <package>
```

`pip install <package>` puro também funciona porque o venv está ativo. Instale
antes de importar, para os scripts não falharem com `ModuleNotFoundError`.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
