---
name: dnsx
description: "Playbook de CLI do dnsx (ProjectDiscovery): resolução e enumeração DNS em massa com registros A/AAAA/CNAME/NS/TXT/MX, PTR reverso, brute de subdomínio e saída JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do dnsx

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE que está carregado em
> ``anubis.guard``. Alvo fora de escopo = parou na hora.

## Quando usar
O dnsx é o resolvedor de massa do pipeline: ele pega uma lista grande de subdomínios
e resolve tudo em paralelo, extrai os registros que interessam (A, AAAA, CNAME, NS,
TXT, MX), faz PTR reverso de ranges de IP e ainda roda brute de subdomínio com
wordlist. É a ponte entre a enumeração passiva do `subfinder` e o port scan: só
host que resolve de fato vale a pena mandar para `naabu`/`nmap`/`httpx`, e o dnsx é
quem faz essa triagem. Ele também é a sua defesa contra wildcard DNS, que pode inflar
o resultado de brute com centenas de falsos hits. Aqui estão a sintaxe, os tipos de
registro, o PTR, o brute e a validação de wildcard.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando; sem isso, não roda nada.
- Sandbox ativo e proxy de evidência de pé sempre que houver tráfego HTTP para
  interceptar.
- Perfil de ruído e budget já escolhidos (``quiet``/``balanced``/``aggressive``).
  O `-rl` controla a carga sobre o resolver; brute pesado é o que mais gera volume.

## Procedimento
Documentação oficial:
- https://docs.projectdiscovery.io/tools/dnsx
- https://github.com/projectdiscovery/dnsx

Sintaxe canônica:
`dnsx [flags]`

### Flags de alto sinal
Entrada:
- `-l <file>` lista de hosts/domínios a resolver
- `-d <domain>` domínio-base para brute de subdomínio
- `-w <wordlist>` wordlist usada no brute (combina com `-d`)

Tipos de registro e consulta:
- `-a` registros A (IPv4)
- `-aaaa` registros AAAA (IPv6)
- `-cname` registros CNAME (ótimo para flagrar takeover de subdomínio)
- `-ns` registros NS
- `-txt` registros TXT (SPF, verificações, vazamento de infra)
- `-mx` registros MX
- `-ptr` PTR reverso (nome a partir do IP)
- `-recon` atalho que consulta os principais tipos de registro de uma vez
- `-resp` inclui o valor da resposta no output (sem isso você vê só o host)
- `-resp-only` imprime só os valores resolvidos, sem o host de origem

Resolver, taxa e wildcard:
- `-r <resolvers>` resolvers customizados (arquivo ou lista separada por vírgula)
- `-rl <n>` rate limit (consultas por segundo)
- `-t <n>` número de threads concorrentes
- `-retry <n>` tentativas por consulta
- `-wd <domain>` liga a filtragem de wildcard para o domínio informado

Saída:
- `-silent` saída limpa, só os resultados
- `-json` saída em JSONL
- `-o <file>` arquivo de saída

### Baseline seguro para agente em automação
`dnsx -l subdomains.txt -a -resp -silent -json -o dnsx.json`

### Padrões comuns
- Resolver uma lista de subdomínios: `dnsx -l subdomains.txt -a -resp -silent -json -o dnsx.json`
- Brute de subdomínio com wordlist: `dnsx -d target.tld -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -a -silent -o dnsx_brute.txt`
- Brute com filtro de wildcard ligado (evita inflar o resultado): `dnsx -d target.tld -w wordlist.txt -a -wd target.tld -silent -o dnsx_brute.txt`
- PTR reverso de um range de IPs: `dnsx -l ips.txt -ptr -resp -silent`
- Varredura de CNAME em busca de takeover: `dnsx -l subdomains.txt -cname -resp -silent -json -o dnsx_cname.json`

### Regras de uso
- Defina `-rl` para não estourar o resolver e use `-silent` em automação para manter o
  output parseável.
- Valide wildcard antes de confiar em qualquer resultado de brute: sem `-wd`, um domínio
  com wildcard faz toda palavra da wordlist "resolver" e você entope o pipeline de lixo.
- Respeite a ordem do fluxo: encadeie depois do `subfinder` (resolve o que ele achou) e
  antes de `naabu`/`httpx-toolkit` (só manda para scan o que resolveu).
- Prefira resolvers confiáveis via `-r` quando os padrões estiverem lentos ou censurando
  respostas.

### Recuperação de falha
- Brute devolvendo host demais e tudo apontando para o mesmo IP: é wildcard; religue com `-wd`.
- Resolução lenta ou com timeout: reduza `-t`/`-rl` ou troque os resolvers com `-r`.
- Resultado vazio onde deveria ter host: confirme que escolheu o tipo de registro certo
  (`-a` para IPv4, `-aaaa` para IPv6) e que a entrada tem os hosts esperados.

Em caso de dúvida sobre uma flag, pesquise com o nome da ferramenta e a flag em questão.

## Evidência a capturar
- Saída bruta da ferramenta junto com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Hosts resolvidos com os respectivos registros, prontos para port scan e probing HTTP,
registrados no asset_graph.
