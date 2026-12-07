---
name: gobuster
description: "Descoberta de conteudo/diretorios, DNS e vhosts por forca de wordlist com o Gobuster, controlando threads, extensoes, filtro de status e tamanho, com saida pro pipeline."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do gobuster

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo caiu fora do escopo, para na hora.

## Quando usar
Quando você quer enumerar diretorios, arquivos, subdominios (via DNS) ou vhosts
de um alvo web a partir de wordlists (seclists em /usr/share/seclists). O
gobuster e rapido e direto para uma varredura ampla de conteudo ou de DNS. Para
fuzzing fino em posicao especifica (header, body, nome de parametro) ou recursao
profunda com filtro pesado, prefira ffuf/feroxbuster; o gobuster brilha na
varredura simples e de alto throughput quando voce so quer saber "o que existe
aqui".

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``). O
  gobuster manda muita requisicao em pouco tempo, entao calibre `-t` conforme o
  alvo.

## Procedimento
Docs oficiais:
- https://github.com/OJ/gobuster

Sintaxe canonica:
`gobuster <dir|dns|vhost|fuzz> [flags]`

Modos:
- `dir -u <url>` descoberta de conteudo (diretorios e arquivos)
- `dns -d <dominio>` brute de subdominios
- `vhost -u <url>` brute de virtual hosts (mesmo IP, Host header diferente)
- `fuzz -u <url com FUZZ>` modo de fuzzing por keyword `FUZZ`

Flags de alto sinal:
- `-w <wordlist>` wordlist (obrigatorio)
- `-t <n>` threads
- `-x <ext>` extensoes no modo dir (ex.: `php,html,js`)
- `-k` ignora erro de certificado TLS
- `-b <codes>` blacklist de status (modo dir)
- `-s <codes>` whitelist de status (modo dir)
- `-r` segue redirects
- `-o <file>` arquivo de saida
- `-q` saida silenciosa (sem banner/progresso)
- `-a <user-agent>` define o User-Agent
- `-H <header>` header customizado (repetivel, ex.: autenticacao)
- `-c <cookies>` cookies para contexto autenticado
- `--timeout <dur>` timeout por requisicao (ex.: `10s`)
- `-f` acrescenta `/` ao final de cada palavra (modo dir)
- `-e` imprime a URL completa dos achados em vez do caminho relativo
- `--exclude-length <len>` descarta respostas de um tamanho dado (mata pagina de erro de tamanho fixo)
- No modo dns: `-i` mostra os IPs resolvidos, `-c` mostra CNAME, `--wildcard` lida com dominios que resolvem tudo
- No modo vhost: `--append-domain` acrescenta o dominio base a cada palavra da wordlist

Baseline seguro para agente em automacao:
`gobuster dir -u https://target -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 40 -k -x php,html,js -o gobuster.txt`

Padroes comuns:
- Conteudo web: `gobuster dir -u https://target -w <wordlist> -t 40 -k -o gobuster.txt`
- Conteudo web com extensoes e filtro de tamanho:
  `gobuster dir -u https://target -w <wordlist> -t 40 -k -x php,html,js --exclude-length 1234 -o gobuster.txt`
- Conteudo web autenticado:
  `gobuster dir -u https://target -w <wordlist> -t 40 -k -c 'session=...' -H 'Authorization: Bearer ...' -o gobuster.txt`
- Subdominios: `gobuster dns -d target.tld -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -t 40 -o gobuster_dns.txt`
- Subdominios mostrando IP:
  `gobuster dns -d target.tld -w <wordlist> -t 40 -i --wildcard -o gobuster_dns.txt`
- Vhosts: `gobuster vhost -u https://target -w <wordlist> --append-domain -o gobuster_vhost.txt`

Regras de uso:
- Comece com wordlist media e threads moderadas; so suba `-t` se o alvo aguentar
  sem cair nem acionar WAF.
- Use `-k` em alvos com TLS self-signed; use `-b`/`-s` para filtrar ruido por
  status e `--exclude-length` quando o alvo devolve pagina de erro com status
  200 e tamanho constante.
- Prefira sempre `-o` para salvar a saida e alimentar o pipeline.
- No modo vhost, `--append-domain` e quase sempre necessario para a palavra da
  wordlist virar um Host valido (`palavra.target.tld`).
- No modo dns, trate wildcard DNS com `--wildcard` para nao coletar subdominio
  falso.

Recuperacao de falha:
- Se tudo vier como 200 (soft 404), combine filtro de status (`-b`) com
  `--exclude-length` no tamanho da pagina de erro.
- Se o alvo derrubar a conexao, reduza `-t` e aumente `--timeout`.
- Se o modo dns nao achar nada mas voce suspeita que existe, cheque wildcard e
  troque a wordlist de subdominios por uma maior.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versao da ferramenta.
- Para cada achado: caminho/subdominio/vhost, status e tamanho da resposta.
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de caminhos/subdominios/vhosts validos registrados como assets,
priorizados por codigo de status e tamanho de resposta, com os itens sensiveis
(areas administrativas, arquivos expostos, subdominios internos) sinalizados
para o passo seguinte.
