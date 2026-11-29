---
name: bbot
description: "Recon recursivo multi-modulo com o bbot: OSINT, enumeracao de subdominios, portas, web e coleta de evidencia, orquestrado por presets e flags de seguranca."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do bbot

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Rodar recon amplo e recursivo (subdominios, DNS, portas, web, OSINT) de forma orquestrada, comecando passivo/seguro e subindo conforme o escopo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://www.blacklanternsecurity.com/bbot/
- https://github.com/blacklanternsecurity/bbot

Sintaxe canonica:
`bbot -t <alvo> [flags]`

Flags de alto sinal:
- `-t <alvo> alvo (dominio/ip/cidr/url)`
- `-p <presets> presets (subdomain-enum, web-basic)`
- `-m <modulos> modulos especificos`
- `-f <flags> flags de modulo (safe, passive, active)`
- `-o <dir> diretorio de saida`
- `-y assume sim (nao interativo)`
- `--json evento JSON`
- `-rf <safe> exige flag de seguranca`
- `-ef <aggressive> exclui flag`

Baseline seguro para agente em automacao:
`bbot -t target.tld -p subdomain-enum web-basic -rf safe -y -o bbot_out`

Padroes comuns:
- Passivo (sem tocar no alvo): `bbot -t target.tld -p subdomain-enum -f passive -y -o bbot_out`
- Recon web seguro: `bbot -t target.tld -p subdomain-enum web-basic -rf safe -y -o bbot_out`

Regras de uso:
- Comece passivo/`safe`; so use modulos ativos/`aggressive` com autorizacao explicita.
- Respeite o escopo: `-t` deve conter apenas alvos in-scope.
- Use os assets descobertos para alimentar httpx-toolkit/nuclei/naabu.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Grafo de assets (subdominios, hosts, portas, URLs, tecnologias) consolidado no output do bbot e no asset_graph.
