---
name: dirsearch
description: "Brute force de caminhos web com o dirsearch, com extensoes, filtros de status, recursao e saida JSON para o pipeline."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do dirsearch

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Descobrir arquivos e diretorios web (incluindo backups e endpoints de API) com filtragem fina de status e saida estruturada.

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
- `-u <url> alvo`
- `-w <wordlist> wordlist`
- `-e <ext> extensoes (php,asp,js)`
- `-x <codes> exclui status`
- `-i <codes> inclui status`
- `-t <n> threads`
- `-r recursivo`
- `--format=<json|csv> formato`
- `-o <file> saida`
- `--exclude-sizes <s> exclui por tamanho`

Baseline seguro para agente em automacao:
`dirsearch -u https://target -e php,asp,aspx,jsp,html,js,json,bak -t 30 -x 400,404,500,502,503 --format=json -o dirsearch.json`

Padroes comuns:
- Scan padrao com saida JSON: `dirsearch -u https://target -e php,js,json -x 404 --format=json -o dirsearch.json`
- Recursivo focado em API: `dirsearch -u https://target/api -e json -r -t 20 --format=json -o dirsearch_api.json`

Regras de uso:
- Sempre exclua status ruidosos (`-x 404,...`) para reduzir falso positivo.
- Mantenha threads conservadoras; respeite o budget de ruido.
- Use `--format=json -o` para alimentar o pipeline.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de endpoints validos com status/tamanho, registrados como assets e priorizados para analise.
