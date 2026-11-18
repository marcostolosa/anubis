---
name: katana
description: Sintaxe do crawler Katana, comportamento de depth/js/known-files e controles de concorrência estáveis.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/katana.md
---

# Playbook CLI do Katana

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sintaxe do crawler Katana, comportamento de depth/js/known-files e controles de
concorrência estáveis.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/opensource/katana/usage
- https://docs.projectdiscovery.io/opensource/katana/running
- https://github.com/projectdiscovery/katana

Sintaxe canônica:
`katana [flags]`

Flags de alto sinal:
- `-u, -list <url|file>` URL(s) alvo
- `-d, -depth <n>` profundidade do crawl
- `-jc, -js-crawl` parseia endpoints descobertos em JavaScript
- `-jsl, -jsluice` parsing mais profundo de JS (consome memória)
- `-kf, -known-files <all|robotstxt|sitemapxml>` modo de crawl de arquivos conhecidos
- `-proxy <http|socks5 proxy>` proxy explícito
- `-c, -concurrency <n>` fetchers concorrentes
- `-p, -parallelism <n>` alvos de entrada concorrentes
- `-rl, -rate-limit <n>` limite de taxa de requisições
- `-timeout <seconds>` timeout da requisição
- `-ct, -crawl-duration <s|m|h|d>` tempo máximo de crawl do alvo
- `-retry <n>` número de retries
- `-mdp, -max-domain-pages <n>` teto de páginas por domínio (default: ilimitado)
- `-fsu, -filter-similar` colapsa URLs parecidas (ex.: /users/123 e /users/456)
- `-fs, -field-scope <dn|rdn|fqdn|regex>` escopo do crawl (default `rdn` = domínio raiz + TODOS os subdomínios)
- `-f, -field <url|path|...>` emite só um campo (ex.: `-f url` para uma lista de URLs pura)
- `-or, -omit-raw` omite request/response bruto da saída JSONL
- `-ob, -omit-body` omite o corpo da resposta da saída JSONL
- `-mrs, -max-response-size <bytes>` teto de bytes lidos por resposta (default 4194304)
- `-ef, -extension-filter <list>` exclusões de extensão
- `-tlsi, -tls-impersonate` impersonation JA3/TLS experimental
- `-hl, -headless` habilita crawl híbrido headless
- `-sc, -system-chrome` usa o Chrome local no modo headless
- `-ho, -headless-options <csv>` opções extras do Chrome (por exemplo proxy-server)
- `-nos, -no-sandbox` roda o Chrome headless com no-sandbox
- `-noi, -no-incognito` desativa o modo incognito no modo headless
- `-cdd, -chrome-data-dir <dir>` persiste o profile/sessão do browser
- `-xhr, -xhr-extraction` inclui endpoints XHR na saída JSONL
- `-silent`, `-j, -jsonl`, `-o <file>` controles de saída

Baseline seguro para agente em automação:
`mkdir -p crawl && katana -u https://target.tld -d 3 -ct 10m -mdp 2000 -fsu -jc -kf robotstxt -c 10 -p 10 -rl 50 -timeout 10 -retry 1 -ef png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,map -silent -j -o crawl/katana.jsonl`

Padrões comuns:
- Baseline de crawl rápido:
  `katana -u https://target.tld -d 3 -jc -silent`
- Crawl mais profundo com consciência de JS (alvo estreitado; mantenha limitado no tempo):
  `katana -u https://target.tld -d 5 -ct 15m -jc -jsl -kf all -c 10 -p 10 -rl 50 -o katana_urls.txt`
- Execução multi-alvo com saída JSONL:
  `katana -list urls.txt -d 3 -jc -silent -j -o katana.jsonl`
- Crawl headless com o Chrome local:
  `katana -u https://target.tld -hl -sc -nos -xhr -j -o crawl/katana_headless.jsonl`
- Crawl headless através de proxy:
  `katana -u https://target.tld -hl -sc -ho proxy-server=http://127.0.0.1:48080 -j -o crawl/katana_proxy.jsonl`

Regras críticas de correção:
- `-kf` precisa vir seguido de um de `all`, `robotstxt` ou `sitemapxml`.
- Use `-hl`, como documentado, para o modo headless.
- `-proxy` espera uma única string de URL de proxy (por exemplo `http://127.0.0.1:8080`).
- `-ho` espera opções do Chrome separadas por vírgula (exemplo: `-ho --disable-gpu,proxy-server=http://127.0.0.1:8080`).
- Para `-kf`, mantenha depth de pelo menos `-d 3` para que os arquivos conhecidos sejam cobertos por completo.
- Se for gravar em arquivo, garanta que o diretório pai exista antes do `-o`.

Mantendo a saída pequena (o katana NÃO tem teto de páginas por default, então dimensione o volume):
- Limite escopo e volume: `-fs fqdn` (ou regex em `-cs`/`-cos`) para o crawl não vagar por todos os subdomínios, `-mdp <n>` para limitar páginas por domínio, `-fsu` para colapsar URLs quase idênticas, e `-ct`/`-d` para limitar tempo e profundidade.
- Encolha cada registro: o JSONL default é verboso. Se você só precisa de endpoints, emita uma lista de URLs pura com `-f url` em vez de `-j`. Se precisar de JSONL, descarte as partes pesadas com `-or` (omite raw) e `-ob` (omite corpo), e baixe `-mrs` para limitar bytes por resposta.
- Reserve `-jsl` / `-kf all` / `-d` mais alto para um alvo específico e estreitado — eles multiplicam a saída rápido em sites grandes.
- Reduza, depois apague: quando o crawl terminar, extraia só o que você precisa (por exemplo `katana ... -f url -o urls.txt` ou `sort -u` numa lista de URLs, ou uma nota curta dos paths interessantes) e remova o arquivo/diretório bruto do crawl. Não deixe crawls brutos grandes parados depois de destilá-los.
- Confira o tamanho (`du -sh <out>`); se estiver fora de proporção para o escopo, aperte `-fs`/`-mdp`/`-fsu`/`-d`/`-ct` e rode de novo em vez de manter.

Regras de uso:
- Mantenha `-d`, `-c`, `-p` e `-rl` explícitos para execuções reprodutíveis.
- Use `-ef` cedo para reduzir ruído de arquivos estáticos antes do fuzzing.
- Prefira `-proxy` às variáveis de ambiente de proxy quando só o tráfego do Katana deve passar pelo proxy.
- Use `-hc` apenas para diagnóstico pontual, não em loops rotineiros de crawl.
- Não use `-h`/`--help` em execuções rotineiras, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se o crawl demorar demais, reduza `-d` e, opcionalmente, adicione `-ct`.
- Se a memória disparar, desative `-jsl` e reduza `-c/-p`.
- Se o headless falhar com erros de Chrome, remova `-sc` ou instale o Chrome do sistema.
- Se a saída estiver ruidosa, aperte o escopo e adicione filtros `-ef`.

Em caso de dúvida, consulte web_search com:
`site:docs.projectdiscovery.io katana <flag> usage`

Crawlers complementares / extratores de endpoint JS no sandbox:
- `gospider -s https://target.tld -d 3 -c 10 -t 20` — crawler alternativo;
  pega coisas que o Katana perde em sites esquisitos; use como segunda
  passada quando a saída do Katana parecer magra.
- `~/tools/JS-Snooper/js_snooper.sh <domain>` e
  `~/tools/jsniper.sh/jsniper.sh <domain>` — os dois recebem um domínio puro e
  fazem a própria descoberta de arquivos JS internamente (o jsniper dirige httpx +
  katana + templates de arquivo do nuclei). Recorra a eles quando quiser uma
  varredura rápida de "ache endpoints/chaves/segredos em qualquer JS que este
  domínio serve" sem montar o encanamento na mão.

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
