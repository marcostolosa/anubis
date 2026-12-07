---
name: dirsearch
description: "Brute force de caminhos web com o dirsearch, com extensoes, filtros de status/tamanho/texto, recursao e saida JSON pronta pro pipeline."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do dirsearch

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo caiu fora do escopo, para na hora.

## Quando usar
Quando voce quer descobrir arquivos e diretorios web (incluindo backups,
arquivos de config e endpoints de API) com filtragem fina de status e saida
estruturada, sem montar o encanamento na mao. O dirsearch ja vem com wordlist
curada, extensoes sensatas e recursao embutida, entao e a jogada rapida para uma
varredura ampla. Quando precisar fuzzar uma posicao especifica do request ou
controlar filtro no detalhe, passe pro ffuf; para recursao muito agressiva e
rapida, feroxbuster.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/maurosoria/dirsearch

Sintaxe canonica:
`dirsearch -u <url> [flags]`

Flags de alto sinal:
- `-u <url>` alvo
- `-w <wordlist>` wordlist (opcional; o dirsearch ja traz uma por default)
- `-e <ext>` extensoes (ex.: `php,asp,js`)
- `-f` forca as extensoes em toda palavra da wordlist, nao so nas que tem placeholder
- `-x <codes>` exclui status (ex.: `400,404,500`)
- `-i <codes>` inclui status (so reporta esses)
- `-t <n>` threads
- `-r` recursivo
- `--recursion-depth <n>` profundidade maxima da recursao
- `--format=<simple|plain|json|xml|md|csv|html>` formato de saida
- `-o <file>` arquivo de saida
- `--exclude-sizes <s>` exclui por tamanho (ex.: `0B,123B`)
- `--exclude-texts <t>` exclui respostas que contenham um texto (mata pagina de erro customizada)
- `--exclude-regexps <re>` exclui por regex no conteudo
- `-H <header>` header customizado (repetivel)
- `--cookie <cookie>` contexto autenticado
- `--user-agent <ua>` / `--random-agent` controle de User-Agent
- `--proxy <url>` manda o trafego por proxy (ex.: proxy de evidencia)
- `--timeout <s>` e `--delay <s>` estabilidade e espacamento de requests
- `--full-url` imprime a URL completa nos resultados

Baseline seguro para agente em automacao:
`dirsearch -u https://target -e php,asp,aspx,jsp,html,js,json,bak -t 30 -x 400,404,500,502,503 --format=json -o dirsearch.json`

Padroes comuns:
- Scan padrao com saida JSON: `dirsearch -u https://target -e php,js,json -x 404 --format=json -o dirsearch.json`
- Recursivo focado em API: `dirsearch -u https://target/api -e json -r --recursion-depth 2 -t 20 --format=json -o dirsearch_api.json`
- Autenticado via cookie:
  `dirsearch -u https://target -e php,js,json --cookie 'session=...' -x 404 --format=json -o dirsearch_auth.json`
- Via proxy de evidencia:
  `dirsearch -u https://target -e php,js,json --proxy http://127.0.0.1:48080 -x 404 --format=json -o dirsearch_proxy.json`
- Cortando pagina de erro soft-200 por texto:
  `dirsearch -u https://target -e php,js --exclude-texts 'Nao encontrado' --format=json -o dirsearch.json`

Regras de uso:
- Sempre exclua status ruidosos (`-x 404,...`) para reduzir falso positivo; se o
  alvo responde 200 para tudo, combine com `--exclude-sizes` ou
  `--exclude-texts` no tamanho/texto da pagina de erro.
- Mantenha threads conservadoras e respeite o budget de ruido; use `--delay` em
  alvo sensivel a WAF.
- Use `--format=json -o` para alimentar o pipeline de forma deterministica.
- Mantenha recursao limitada com `--recursion-depth`; recursao sem teto em site
  grande vira varredura infinita.

Recuperacao de falha:
- Se os resultados vierem poluidos de 200 falsos, aperte `--exclude-sizes`,
  `--exclude-texts` ou `--exclude-regexps` em vez de so olhar status.
- Se o alvo cair ou acionar bloqueio, reduza `-t`, suba `--timeout` e adicione
  `--delay`.
- Se nao achar nada mas voce suspeita que ha conteudo, troque a wordlist com
  `-w` por uma maior e amplie a lista de extensoes com `-e`/`-f`.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versao da ferramenta.
- Para cada endpoint: status, tamanho e, quando sensivel, a resposta que
  confirma o conteudo (via proxy).
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de endpoints validos com status/tamanho, registrados como assets e
priorizados para analise, com backups, arquivos de config e endpoints de API
destacados para o passo seguinte.
