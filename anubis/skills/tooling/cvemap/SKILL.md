---
name: cvemap
description: "Consulta estruturada ao catalogo de CVEs com o cvemap do ProjectDiscovery: filtra por produto, vendor, severidade, CWE e status de exploracao (KEV/EPSS) para priorizar o que de fato tem exploit."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do cvemap

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Depois que o fingerprint entregou tecnologia e versao, eu uso o cvemap para
transformar isso numa lista de CVEs priorizada. A ideia nao e despejar todo CVE
que menciona o produto, e isolar o que tem exploracao conhecida e se aplica a
versao exata do alvo. Severidade alta sem exploit publico vale menos, na pratica,
do que severidade media que esta no KEV da CISA e sendo explorada na natureza.

Puxo essa skill para:
- Cruzar produto/versao detectado com os CVEs correspondentes.
- Priorizar por exploracao real (KEV e EPSS) em vez de so por CVSS.
- Puxar o detalhe de um CVE especifico que ja apareceu em outra fonte.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- cvemap instalado (`cvemap -version`). A consulta bate na API do ProjectDiscovery,
  entao precisa de rede; alguns ambientes pedem a PDCP API key configurada.

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/tools/cvemap
- https://github.com/projectdiscovery/cvemap

Sintaxe canonica:
`cvemap [flags]`

Flags de alto sinal:
- `-id <CVE>` consulta um CVE especifico (aceita lista separada por virgula).
- `-product <nome>` / `-p <nome>` filtra por produto.
- `-vendor <nome>` / `-v <nome>` filtra por vendor.
- `-cwe <id>` filtra por classe de fraqueza (CWE).
- `-severity <lista>` / `-s <lista>` filtra por severidade (ex.: `critical,high`).
- `-cvss-score <expr>` / `-cs <expr>` filtra pela nota CVSS (ex.: `>= 9`).
- `-epss-score <expr>` / `-es <expr>` filtra pela probabilidade EPSS de exploracao.
- `-ep <expr>` / `-epss-percentile <expr>` filtra pelo percentil EPSS (quao alto
  o CVE esta no ranking de probabilidade de exploracao).
- `-kev` / `-k` mostra so os CVEs marcados pela CISA como explorados na natureza
  (Known Exploited Vulnerabilities).
- `-age <n>` filtra pela idade do CVE em dias.
- `-vstatus <status>` / `-vs <status>` filtra pelo status (confirmed, unconfirmed,
  modified, rejected, new).
- `-field <lista>` / `-f <lista>` escolhe quais campos exibir na saida de tabela.
- `-limit <n>` / `-l <n>` limita o numero de resultados.
- `-offset <n>` pagina os resultados (pula os n primeiros).
- `-json` / `-j` saida JSON (para pipeline e para o grafo).
- `-silent` saida limpa, sem banner e sem log.
- `-output <file>` / `-o <file>` grava a saida em arquivo.

Baseline seguro para agente em automacao:
`cvemap -product apache -severity critical,high -ep -json -o cvemap.json`

Padroes comuns:
- Por produto/versao detectado: `cvemap -product <produto> -severity critical,high -json -o cvemap.json`
- So com exploracao ativa (KEV): `cvemap -product <produto> -kev -json -o cvemap_kev.json`
- Priorizando por EPSS alto: `cvemap -product <produto> -es '>= 0.5' -json -o cvemap_epss.json`
- Detalhe de um CVE: `cvemap -id CVE-2024-XXXXX -json`
- Varios CVEs de uma vez: `cvemap -id CVE-2024-AAAA,CVE-2024-BBBB -json`

Regras de uso:
- Parta do fingerprint real (whatweb/httpx-toolkit) para escolher produto/versao;
  chute de produto gera lista irrelevante e queima budget.
- Priorize `-kev` e `-ep`/`-es` (exploracao conhecida/provavel) para focar o
  esforco onde ha retorno, em vez de perseguir CVSS alto sem exploit.
- Confirme que a versao do alvo esta no range afetado antes de reportar: o cvemap
  lista o CVE do produto, mas quem valida a aplicabilidade a versao sou eu.
- Use `-limit` e `-field` para manter a saida enxuta quando o produto tem
  centenas de CVEs; so suba o volume se a priorizacao exigir.
- Achou a CVE mas NAO ha PoC/exploit publico utilizavel? Nao desista nem chute:
  carregue `patch-diff` e derive a PoC a partir do commit de correcao (compara a
  versao vulneravel com a corrigida e isola a condicao que o patch fechou).

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta (`cvemap -version`),
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``), com
  o CVE, a severidade e o status de exploracao (KEV/EPSS).

## Saída esperada
Lista priorizada de CVEs aplicaveis ao alvo, com severidade e status de exploracao,
registrada como hipoteses de ataque e, quando houver exploit ou patch-diff viavel,
encadeada para a etapa de verificacao.
