---
name: ffuf
description: Sintaxe de fuzzing do ffuf com estratégia de matcher/filter e defaults não interativos.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do ffuf

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe de fuzzing do ffuf com estratégia de matcher/filter e defaults não
interativos.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).
- Carregue `wordlists`: as listas (`common.txt`, `raft-medium-directories.txt`,
  subdominios DNS, etc.) ja estao em caminhos fixos no sandbox - use-os, nao saia
  procurando onde ficam.

## Procedimento
Docs oficiais:
- https://github.com/ffuf/ffuf

Sintaxe canônica:
`ffuf -w <wordlist> -u <url_with_FUZZ> [flags]`

Flags de alto sinal:
- `-u <url>` URL alvo contendo `FUZZ`
- `-w <wordlist>` wordlist de entrada (aceita mapeamento `KEYWORD` via `-w file:KEYWORD`)
- `-mc <codes>` casa status codes
- `-fc <codes>` filtra status codes
- `-fs <size>` filtra por tamanho do corpo
- `-ac` auto-calibração
- `-t <n>` threads
- `-rate <n>` taxa de requisições
- `-timeout <seconds>` timeout HTTP
- `-x <proxy_url>` proxy upstream (HTTP/SOCKS)
- `-ignore-body` pula o download do corpo da resposta
- `-noninteractive` desativa o modo console interativo
- `-recursion` e `-recursion-depth <n>` descoberta recursiva
- `-H <header>` headers customizados
- `-X <method>` e `-d <body>` para fuzzing fora de GET
- `-o <file> -of <json|ejson|md|html|csv|ecsv>` saída estruturada

Baseline seguro para agente em automação:
`ffuf -w wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403,405 -ac -t 20 -rate 50 -timeout 10 -noninteractive -of json -o ffuf.json`

Padrões comuns:
- Fuzzing básico de path:
  `ffuf -w /path/wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403 -ac -t 40 -rate 200 -noninteractive`
- Fuzzing de vhost:
  `ffuf -w vhosts.txt -u https://target.tld -H 'Host: FUZZ.target.tld' -fs 0 -ac -noninteractive`
- Fuzzing de valor de parâmetro:
  `ffuf -w values.txt -u 'https://target.tld/search?q=FUZZ' -mc all -fs 0 -ac -t 30 -noninteractive`
- Fuzzing de corpo POST:
  `ffuf -w payloads.txt -u https://target.tld/login -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=admin&password=FUZZ' -fc 401 -noninteractive`
- Descoberta recursiva:
  `ffuf -w dirs.txt -u https://target.tld/FUZZ -recursion -recursion-depth 2 -ac -t 30 -noninteractive`
- Execução instrumentada por proxy:
  `ffuf -w wordlist.txt -u https://target.tld/FUZZ -x http://127.0.0.1:48080 -mc 200,301,302,403 -ac -noninteractive`

Regras críticas de correção:
- `FUZZ` precisa aparecer exatamente no ponto de mutação em URL/header/body.
- Se usar `-w file:KEYWORD`, esse mesmo `KEYWORD` precisa estar presente em URL/header/body.
- Sempre inclua `-noninteractive` na execução por agente/script, para impedir que o modo console do ffuf engula os comandos de shell seguintes.
- Salve a saída estruturada com `-of json -o <file>` para parsing determinístico.

Regras de uso:
- Prefira estratégia explícita de matcher/filter (`-mc`/`-fc`/`-fs`) em vez de saída só com defaults.
- Comece conservador (`-rate`, `-t`) e escale apenas se a tolerância do alvo for conhecida.
- Não use `-h`/`--help` durante a execução normal, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se o ffuf cair em modo interativo, envie `C-c` e rode de novo com `-noninteractive`.
- Se o ruído de resposta estiver alto demais, aperte `-mc/-fc/-fs` em vez de aumentar a carga.
- Se o runtime estiver longo demais, reduza `-rate/-t` e aperte o escopo.

Em caso de dúvida, consulte web_search com:
`site:github.com/ffuf/ffuf <flag> README`

Ferramenta alternativa para enumeração de path/arquivo: `dirsearch -u <url> -e php,html,js,json`
vem com wordlists curadas, defaults sensatos e recursão embutida. Recorra ao
ffuf quando precisar de fuzzing cirúrgico em qualquer posição de entrada
(header, body, vhost) ou de controle fino de filtro; recorra ao dirsearch para
uma varredura ampla e rápida, sem setup.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
