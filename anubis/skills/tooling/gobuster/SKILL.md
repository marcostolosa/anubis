---
name: gobuster
description: "Descoberta de conteudo/diretorios, DNS e vhosts por forca de wordlist com o Gobuster, com controle de threads, extensoes e codigos de status."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do gobuster

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Enumerar diretorios, arquivos, subdominios (DNS) ou vhosts de um alvo web a partir de wordlists (seclists em /usr/share/seclists).

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/OJ/gobuster

Sintaxe canonica:
`gobuster <dir|dns|vhost|fuzz> [flags]`

Flags de alto sinal:
- `dir -u <url> descoberta de conteudo`
- `dns -d <dominio> brute de subdominios`
- `vhost -u <url> brute de virtual hosts`
- `-w <wordlist> wordlist (obrigatorio)`
- `-t <n> threads`
- `-x <ext> extensoes (php,html,js)`
- `-k ignora erro de TLS`
- `-b <codes> blacklist de status`
- `-s <codes> whitelist de status`
- `-r segue redirects`
- `-o <file> arquivo de saida`
- `-q saida silenciosa`

Baseline seguro para agente em automacao:
`gobuster dir -u https://target -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 40 -k -x php,html,js -o gobuster.txt`

Padroes comuns:
- Conteudo web: `gobuster dir -u https://target -w <wordlist> -t 40 -k -o gobuster.txt`
- Subdominios: `gobuster dns -d target.tld -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -t 40 -o gobuster_dns.txt`
- Vhosts: `gobuster vhost -u https://target -w <wordlist> --append-domain -o gobuster_vhost.txt`

Regras de uso:
- Comece com wordlist media e threads moderadas; so aumente se o alvo aguentar.
- Use `-k` em alvos com TLS self-signed; use `-b`/`-s` para filtrar ruido.
- Prefira `-o` para salvar a saida para o pipeline.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de caminhos/subdominios/vhosts validos registrados como assets, priorizados por codigo de status e tamanho de resposta.
