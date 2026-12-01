---
name: cvemap
description: "Consulta estruturada ao catalogo de CVEs com o cvemap do ProjectDiscovery: filtra por produto, vendor, severidade, CWE e status de exploracao (KEV/EPSS)."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do cvemap

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Mapear CVEs relevantes para a tecnologia/versao identificada no alvo e priorizar pelas que tem exploracao conhecida.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/tools/cvemap
- https://github.com/projectdiscovery/cvemap

Sintaxe canonica:
`cvemap [flags]`

Flags de alto sinal:
- `-id <CVE> CVE especifico`
- `-product <nome> por produto`
- `-vendor <nome> por vendor`
- `-cwe <id> por classe`
- `-severity <critical,high> por severidade`
- `-ep / -kev so com exploit conhecido (EPSS/KEV)`
- `-silent saida limpa`
- `-json saida JSON`
- `-o <file> saida`
- `-limit <n> limite de resultados`

Baseline seguro para agente em automacao:
`cvemap -product apache -severity critical,high -ep -json -o cvemap.json`

Padroes comuns:
- Por produto/versao detectado: `cvemap -product <produto> -severity critical,high -json -o cvemap.json`
- So com exploracao ativa: `cvemap -product <produto> -kev -json -o cvemap_kev.json`
- Detalhe de um CVE: `cvemap -id CVE-2024-XXXXX -json`

Regras de uso:
- Parta do fingerprint real (whatweb/httpx-toolkit) para escolher produto/versao.
- Priorize `-kev`/`-ep` (exploracao conhecida) para focar o esforco.
- Confirme que a versao do alvo esta no range afetado antes de reportar.
- Achou a CVE mas NAO ha PoC/exploit publico utilizavel? Nao desista nem chute:
  carregue `patch-diff` e derive a PoC a partir do commit de correcao (compara a
  versao vulneravel com a corrigida e isola a condicao que o patch fechou).

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista priorizada de CVEs aplicaveis ao alvo com severidade e status de exploracao, registrada como hipoteses de ataque.
