---
name: gospider
description: "Crawler web rapido com o gospider: coleta de links, forms, JS e fontes externas (wayback, commoncrawl, virustotal) com profundidade e concorrencia configuraveis."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do gospider

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Mapear a superficie web de um alvo (URLs, endpoints, parametros, arquivos JS) para alimentar fuzzers e scanners.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/jaeles-project/gospider

Sintaxe canonica:
`gospider -s <url> -o <dir> [flags]`

Flags de alto sinal:
- `-s <url> site unico`
- `-S <file> lista de sites`
- `-o <dir> diretorio de saida`
- `-c <n> requisicoes concorrentes`
- `-d <n> profundidade`
- `-t <n> threads`
- `--other-source usa fontes externas (wayback/otx/commoncrawl)`
- `--subs inclui subdominios`
- `-a coleta de arquivos de arquivo (archive)`
- `--js extrai URLs de arquivos JS`
- `--blacklist <regex> ignora padroes`
- `--cookie <c> sessao`

Baseline seguro para agente em automacao:
`gospider -s https://target -o gospider -c 10 -d 3 --other-source --subs`

Padroes comuns:
- Crawl padrao: `gospider -s https://target -o gospider -c 10 -d 3`
- Superficie ampla: `gospider -s https://target -o gospider -c 10 -d 3 --other-source --subs --js`

Regras de uso:
- Controle `-c`/`-d` para respeitar o budget de ruido.
- Use `--blacklist` para evitar logout/delete e ruido de assets estaticos.
- Encaminhe as URLs coletadas para httpx-toolkit/ffuf/dalfox.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Inventario de URLs, endpoints, parametros e arquivos JS, registrado como assets para as proximas etapas.
