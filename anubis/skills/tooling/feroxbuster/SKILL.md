---
name: feroxbuster
description: "Descoberta de conteudo recursiva com o feroxbuster: forca bruta de diretorios e arquivos em alvos web, rapido e recursivo por padrao, com filtros de status/tamanho/palavra/linha."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do feroxbuster

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo caiu fora do escopo, para na hora.

## Quando usar
Quando voce quer descobrir diretorios e arquivos nao linkados num alvo web
(areas administrativas, backups, `.git`, endpoints de API) e o diferencial e a
recursao automatica: ao achar um diretorio, o feroxbuster desce dentro dele
sozinho. E rapido e recursivo por padrao, servindo de alternativa ou complemento
ao gobuster e ao dirsearch. Rode depois do fingerprint, com uma wordlist
adequada ao stack do alvo. Para fuzzing cirurgico em posicao especifica, use
ffuf; para varredura simples sem recursao, gobuster.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host
  precisa estar in-scope.
- `feroxbuster` disponivel no sandbox. Confirme com `feroxbuster --version`.
- Wordlists em `/usr/share/seclists` (ex.: Discovery/Web-Content/).
- Perfil de ruido e budget definidos. A recursao automatica multiplica as
  requisicoes rapido, entao decida ate onde descer antes de disparar.

## Procedimento
Docs oficiais:
- https://github.com/epi052/feroxbuster

Sintaxe canonica:
`feroxbuster -u <url> -w <wordlist> [flags]`

Flags de alto sinal:
- `-u <url>` URL alvo
- `-w <wordlist>` wordlist de entrada
- `-x <ext>` extensoes (ex.: `php,txt,bak,zip`)
- `-t <n>` threads concorrentes
- `-d <n>` profundidade de recursao (default 4; `-d 1` desliga a recursao)
- `-r` segue redirects
- `-k` ignora erro de certificado TLS (insecure)
- `-C <codes>` filtra (descarta) status codes
- `-s <codes>` so reporta esses status codes (match)
- `-S <size>` filtra por tamanho da resposta
- `-W <words>` filtra por contagem de palavras
- `-N <lines>` filtra por contagem de linhas
- `-H <header>` header customizado (repetivel, ex.: autenticacao)
- `-b <cookie>` cookies para contexto autenticado
- `-X <method>` metodo HTTP
- `--proxy <url>` manda o trafego por proxy (ex.: proxy de evidencia)
- `--rate-limit <n>` teto de requisicoes por segundo por host
- `--scan-limit <n>` numero maximo de scans recursivos simultaneos
- `--dont-scan <regex>` nao entra em caminhos que casem o padrao (evita vagar por lixo)
- `-o <file>` saida em texto
- `--json` emite a saida em JSON (combine com `-o`)
- `-q` saida silenciosa (bom para script)

Exemplos:
```
feroxbuster -u https://<alvo> -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
feroxbuster -u https://<alvo> -x php,txt,bak,zip -t 50      # extensoes + threads
feroxbuster -u https://<alvo> -d 2 -r                       # profundidade de recursao, segue redirect
feroxbuster -u https://<alvo> -C 404,403 -S 0               # filtra status e tamanho (ruido)
feroxbuster -u https://<alvo> --rate-limit 50               # teto de requisicoes por segundo
feroxbuster -u https://<alvo> --dont-scan 'logout|static'   # nao recursa em caminhos inuteis
feroxbuster -u https://<alvo> --proxy http://127.0.0.1:8080 # pelo proxy de evidencia
feroxbuster -u https://<alvo> -o ferox.json --json          # salva saida estruturada
```

Baseline seguro para agente em automacao:
`feroxbuster -u https://<alvo> -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -x php,html,js -t 40 -d 2 -k -C 404 --rate-limit 50 -o ferox.json --json`

Regras de uso:
- Ajuste `-t` (threads) ao alvo: agressivo demais derruba ou aciona WAF; comece
  moderado e use `--rate-limit` para limitar por segundo, que e mais previsivel
  do que so mexer em threads.
- Controle a recursao: `-d` define ate onde descer e `--scan-limit` limita
  quantos scans recursivos rodam de uma vez. Use `--dont-scan` para nao entrar
  em logout, estaticos e outros caminhos sem valor.
- Filtre ruido com `-C` (status) e `-S`/`-W`/`-N` (tamanho/palavras/linhas) para
  sobrar achado real; quando o alvo devolve soft-404 com status 200, filtre por
  tamanho ou palavra, nao por status.
- Confirme manualmente cada hit sensivel (ex.: `.git/`, `backup.zip`) pelo proxy
  antes de reportar.

Recuperacao de falha:
- Se a recursao explodir o volume, baixe `-d`, aperte `--scan-limit` e adicione
  `--dont-scan`.
- Se o alvo cair ou bloquear, reduza `-t` e aplique `--rate-limit`.
- Se o resultado vier poluido de soft-200, filtre por `-S`/`-W`/`-N` no padrao
  da pagina de erro.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- O caminho descoberto, mais status/tamanho e a resposta que confirma o conteudo
  sensivel (via proxy), com timestamp, vinculado ao finding.
- Comando exato e versao da ferramenta.

## Saída esperada
Mapa de diretorios e arquivos ocultos do alvo, com os caminhos sensiveis (areas
administrativas, `.git`, backups, endpoints de API) triados e registrados no
grafo para o passo seguinte.
