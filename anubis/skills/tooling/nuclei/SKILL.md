---
name: nuclei
description: Estrutura exata do comando Nuclei, seleção de templates e controles limitados de execução em alta vazão.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/nuclei.md
---

# Playbook CLI do Nuclei

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Estrutura exata do comando Nuclei, seleção de templates e controles limitados de
execução em alta vazão.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/opensource/nuclei/running
- https://docs.projectdiscovery.io/opensource/nuclei/mass-scanning-cli
- https://github.com/projectdiscovery/nuclei

Sintaxe canônica:
`nuclei [flags]`

Flags de alto sinal:
- `-u, -target <url>` alvo único
- `-l, -list <file>` arquivo de alvos
- `-im, -input-mode <mode>` list/burp/jsonl/yaml/openapi/swagger
- `-t, -templates <path|tag>` caminho(s) de template explícito(s)
- `-tags <tag1,tag2>` executa por tag
- `-s, -severity <critical,high,...>` filtro de severidade
- `-as, -automatic-scan` scan automático mapeado por tecnologia
- `-ni, -no-interactsh` desativa requisições OAST/interactsh
- `-rl, -rate-limit <n>` teto global de taxa de requisições
- `-c, -concurrency <n>` concorrência de templates
- `-bs, -bulk-size <n>` hosts em paralelo por template
- `-timeout <seconds>` timeout da requisição
- `-retries <n>` retries
- `-stats` saída periódica de estatísticas do scan
- `-silent` saída só com findings
- `-j, -jsonl` saída JSONL
- `-o <file>` arquivo de saída

Baseline seguro para agente em automação:
`nuclei -l targets.txt -as -s critical,high -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -silent -j -o nuclei.jsonl`

Padrões comuns:
- Scan focado em severidade:
  `nuclei -u https://target.tld -s critical,high -silent -o nuclei_high.txt`
- Scan controlado dirigido por lista:
  `nuclei -l targets.txt -as -rl 50 -c 20 -bs 20 -timeout 10 -retries 1 -j -o nuclei.jsonl`
- Execução dirigida por tag:
  `nuclei -l targets.txt -tags cve,misconfig -s critical,high,medium -silent`
- Templates explícitos:
  `nuclei -l targets.txt -t http/cves/ -t dns/ -rl 30 -c 10 -bs 10 -j -o nuclei_templates.jsonl`
- Execução determinística sem OAST:
  `nuclei -l targets.txt -as -s critical,high -ni -stats -rl 30 -c 10 -bs 10 -timeout 10 -retries 1 -j -o nuclei_no_oast.jsonl`

Regras críticas de correção:
- Forneça um método de seleção de template (`-as`, `-t` ou `-tags`); evite execuções amplas sem escopo.
- Mantenha `-rl`, `-c` e `-bs` explícitos para uso previsível de recursos.
- Use `-ni` quando tráfego de saída para interactsh/OAST não é esperado ou não é permitido.
- Use saída estruturada (`-j -o <file>`) para automação.

Regras de uso:
- Comece com filtros de severidade/tags/templates para manter as execuções explicáveis.
- Mantenha os retries conservadores (`-retries 1`), a menos que a instabilidade de transporte esteja comprovada.
- Não use `-h`/`--help` na operação rotineira, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se o desempenho degradar, reduza `-c/-bs` antes de reduzir `-rl`.
- Se os findings vierem vazios sem motivo, verifique a seleção de template (`-as` versus `-t/-tags` explícitos).
- Se a duração do scan crescer, reduza o conjunto de alvos e imponha filtros mais rígidos de template/severidade.

Em caso de dúvida, consulte web_search com:
`site:docs.projectdiscovery.io nuclei <flag> running`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
