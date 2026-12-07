---
name: ffuf
description: Fuzzing com ffuf em qualquer posição de entrada (path, header, body, vhost, parâmetro), com estratégia certa de matcher/filter e defaults que não travam a automação.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do ffuf

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo caiu fora do escopo, para na hora.

## Quando usar
Quando você precisa de fuzzing cirúrgico: injetar `FUZZ` em um ponto exato do
request (path, header, corpo, vhost, valor de parâmetro) e controlar fino quais
respostas contam, via matcher e filter. O ffuf é a ferramenta de precisão da
caixa. Para varredura ampla de diretório sem setup, o dirsearch resolve mais
rápido; traga o ffuf quando o gobuster/dirsearch não chegam na posição de
entrada que você quer atacar, ou quando o ruído de resposta exige filtro por
tamanho/palavra/linha.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  tem que estar in-scope antes de qualquer comando.
- Sandbox ativo e proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). O
  ffuf satura o alvo rápido se você soltar `-rate`/`-t` sem limite.
- Carregue `wordlists`: as listas (`common.txt`, `raft-medium-directories.txt`,
  subdomínios DNS, etc.) já estão em caminhos fixos no sandbox. Use-as, não saia
  procurando onde ficam.

## Procedimento
Docs oficiais:
- https://github.com/ffuf/ffuf

Sintaxe canônica:
`ffuf -w <wordlist> -u <url_with_FUZZ> [flags]`

Flags de alto sinal:
- `-u <url>` URL alvo contendo `FUZZ`
- `-w <wordlist>` wordlist de entrada (aceita mapeamento `KEYWORD` via `-w file:KEYWORD`, o que permite múltiplas listas com keywords distintas no mesmo request)
- `-mc <codes>` casa status codes (aceita `all` para não filtrar por status)
- `-ms <size>`, `-ml <lines>`, `-mw <words>` casa por tamanho, linhas ou palavras da resposta
- `-fc <codes>` filtra status codes
- `-fs <size>` filtra por tamanho do corpo
- `-fw <words>` e `-fl <lines>` filtra por contagem de palavras ou de linhas (útil quando o tamanho oscila mas o layout do erro é constante)
- `-fr <regex>` filtra por regex no conteúdo da resposta
- `-ac` auto-calibração (o ffuf manda requests-isca para aprender o padrão de resposta falsa e filtrar sozinho)
- `-acc <string>` auto-calibração com valores customizados que você define
- `-t <n>` threads
- `-rate <n>` taxa de requisições (teto por segundo; mais previsível que só mexer em threads)
- `-p <delay>` atraso entre requests (ex.: `-p 0.1` ou faixa `-p 0.1-0.5`) para abaixar a assinatura de velocidade
- `-timeout <seconds>` timeout HTTP
- `-x <proxy_url>` proxy upstream (HTTP/SOCKS)
- `-replay-proxy <url>` reenvia só os hits que casaram para um proxy (manda o achado pro proxy de evidência sem jogar o scan inteiro nele)
- `-ignore-body` pula o download do corpo da resposta (mais rápido quando você só quer status/tamanho de header)
- `-noninteractive` desativa o modo console interativo
- `-recursion` e `-recursion-depth <n>` descoberta recursiva
- `-H <header>` headers customizados (repetível)
- `-X <method>` e `-d <body>` para fuzzing fora de GET
- `-maxtime <s>` e `-maxtime-job <s>` teto de tempo total e por job de recursão
- `-se` para na primeira resposta com erro de servidor (spurious), evitando varrer um alvo que caiu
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
- Descoberta de nome de parâmetro (GET):
  `ffuf -w params.txt -u 'https://target.tld/page?FUZZ=test' -fs 0 -ac -noninteractive`
- Fuzzing de corpo POST:
  `ffuf -w payloads.txt -u https://target.tld/login -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=admin&password=FUZZ' -fc 401 -noninteractive`
- Dois wordlists com keywords (clusterbomb por default):
  `ffuf -w users.txt:USER -w pass.txt:PASS -u https://target.tld/login -X POST -d 'u=USER&p=PASS' -fc 401 -noninteractive`
- Descoberta recursiva:
  `ffuf -w dirs.txt -u https://target.tld/FUZZ -recursion -recursion-depth 2 -ac -t 30 -noninteractive`
- Execução instrumentada por proxy:
  `ffuf -w wordlist.txt -u https://target.tld/FUZZ -x http://127.0.0.1:48080 -mc 200,301,302,403 -ac -noninteractive`
- Só os hits para o proxy de evidência:
  `ffuf -w wordlist.txt -u https://target.tld/FUZZ -replay-proxy http://127.0.0.1:48080 -mc 200,301,302 -ac -noninteractive`

Regras críticas de correção:
- `FUZZ` precisa aparecer exatamente no ponto de mutação, seja na URL, no header
  ou no body.
- Se usar `-w file:KEYWORD`, esse mesmo `KEYWORD` tem que estar presente em
  URL/header/body. Keyword sem ponto de injeção não fuzza nada.
- Sempre inclua `-noninteractive` na execução por agente/script, para o modo
  console do ffuf não engolir os comandos de shell seguintes.
- Salve a saída estruturada com `-of json -o <file>` para parsing determinístico
  pelo pipeline.
- `-mc all` desliga o filtro por status; nesse caso você precisa de um filtro de
  tamanho/palavra/linha (`-fs`/`-fw`/`-fl`) ou de `-ac` para o resultado não
  virar lixo de milhares de linhas.

Regras de uso:
- Prefira estratégia explícita de matcher/filter (`-mc`/`-fc`/`-fs`/`-fw`/`-fl`)
  em vez de confiar só nos defaults. O filtro certo é o que separa achado de
  ruído.
- Quando o alvo responde com página de erro "200 soft" (status 200 para
  qualquer path), use `-ac` ou case/filtre por tamanho e palavra, não por
  status.
- Comece conservador (`-rate`, `-t`) e escale só quando a tolerância do alvo for
  conhecida. Em alvo sensível a WAF, use `-p` para espaçar os requests.
- Não rode `-h`/`--help` na execução normal, a menos que seja de fato
  necessário.

Recuperação de falha:
- Se o ffuf cair em modo interativo, mande `C-c` e rode de novo com
  `-noninteractive`.
- Se o ruído de resposta estiver alto demais, aperte `-mc/-fc/-fs/-fw/-fl` ou
  ligue `-ac`, em vez de aumentar a carga.
- Se o runtime estiver longo demais, reduza `-rate/-t`, aperte o escopo e
  considere `-maxtime` para cortar o scan num teto de tempo.
- Se o alvo começar a devolver 5xx em série, use `-se` para parar e investigue
  antes de insistir.

Em caso de dúvida, consulte web_search com:
`site:github.com/ffuf/ffuf <flag> README`

Ferramenta alternativa para enumeração de path/arquivo: `dirsearch -u <url> -e php,html,js,json`
vem com wordlists curadas, defaults sensatos e recursão embutida. Recorra ao
ffuf quando precisar de fuzzing cirúrgico em qualquer posição de entrada
(header, body, vhost, nome de parâmetro) ou de controle fino de filtro; recorra
ao dirsearch para uma varredura ampla e rápida, sem setup.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versão da ferramenta.
- Para cada hit relevante: status, tamanho, palavras e linhas da resposta, para
  justificar por que o filtro deixou passar.
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e
hipóteses priorizadas por exposição, com cada achado trazendo o par
comando+filtro que o produziu, para ser reproduzível.
