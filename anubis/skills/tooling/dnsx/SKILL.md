---
name: dnsx
description: "Resolucao e enumeracao DNS em massa com o dnsx do ProjectDiscovery: registros A/AAAA/CNAME/NS/TXT/MX, PTR e brute, com saida JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do dnsx

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Resolver listas de subdominios, extrair registros DNS, fazer PTR reverso e validar wildcard antes de passar hosts aos scanners.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/tools/dnsx
- https://github.com/projectdiscovery/dnsx

Sintaxe canonica:
`dnsx [flags]`

Flags de alto sinal:
- `-l <file> lista de hosts/dominios`
- `-d <domain> dominio para brute`
- `-resp inclui a resposta`
- `-a / -aaaa / -cname / -ns / -txt / -mx tipo de registro`
- `-ptr PTR reverso`
- `-rl <n> rate limit`
- `-silent saida limpa`
- `-json saida JSONL`
- `-o <file> saida`
- `-w <wordlist> wordlist para brute de subdominio`

Baseline seguro para agente em automacao:
`dnsx -l subdomains.txt -a -resp -silent -json -o dnsx.json`

Padroes comuns:
- Resolver lista: `dnsx -l subdomains.txt -a -resp -silent -json -o dnsx.json`
- Brute de subdominio: `dnsx -d target.tld -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -a -silent -o dnsx_brute.txt`
- PTR reverso de um range: `dnsx -l ips.txt -ptr -resp -silent`

Regras de uso:
- Defina `-rl` para nao estourar o resolver; use `-silent` em automacao.
- Valide wildcard antes de confiar em resultados de brute.
- Encadeie depois de subfinder e antes de naabu/httpx-toolkit.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Hosts resolvidos com seus registros, prontos para port scan e probing HTTP, registrados no asset_graph.
