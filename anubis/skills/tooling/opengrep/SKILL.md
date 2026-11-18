---
name: opengrep
description: Estrutura exata da CLI do Opengrep, rules embarcadas offline, seleção de regras com escopo, modo taint e padrões de saída seguros para automação.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/opengrep.md
---

# Playbook CLI do Opengrep

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Estrutura exata da CLI do Opengrep, rules embarcadas offline, seleção de regras
com escopo, modo taint e padrões de saída seguros para automação.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/opengrep/opengrep
- https://github.com/opengrep/opengrep-rules

Sintaxe canônica:
`opengrep scan [flags] [targets]`

Rules embarcadas:
- `/opt/opengrep-rules` guarda o ruleset completo, um diretório por linguagem (`python`, `javascript`, `typescript`, `go`, `java`, `php`, `ruby`, …) mais `generic/secrets`, `dockerfile`, `terraform`, `yaml` e `strix` (regras escritas pela Strix, por exemplo actions do GitHub sem pin em commit SHA)
- Rules de framework ficam sob a linguagem (`python/django`, `python/flask`, `javascript/express`, …)

Flags de alto sinal:
- `--config <path>` arquivo ou diretório de regras; repita para vários
- `--taint-intrafile` taint interprocedural dentro do arquivo (segue dados entre funções do mesmo arquivo)
- `--json` / `--sarif` formato de saída
- `--output <file>` grava os findings em arquivo
- `--severity <level>` filtra por severidade (`INFO`, `WARNING`, `ERROR`)
- `--error` retorna exit code diferente de zero quando há findings
- `--quiet` suprime o ruído de progresso
- `--jobs <n>` workers paralelos
- `--timeout <seconds>` timeout por regra, por arquivo
- `--exclude <pattern>` / `--include <pattern>` filtros de path
- `--exclude-rule <rule_id>` suprime uma regra específica
- `--baseline-commit <sha>` reporta só findings introduzidos depois do baseline

Baseline seguro para agente em automação:
`opengrep scan --config /opt/opengrep-rules --taint-intrafile --json --output opengrep.json --quiet --jobs 4 --timeout 20 /workspace`

Padrões comuns:
- Scan completo do ruleset embarcado:
  `opengrep scan --config /opt/opengrep-rules --json --output opengrep.json --quiet /workspace`
- Passada focada em alta severidade:
  `opengrep scan --config /opt/opengrep-rules --severity ERROR --json --output opengrep_high.json --quiet /workspace`
- Saída SARIF:
  `opengrep scan --config /opt/opengrep-rules --sarif --output opengrep.sarif --quiet /workspace`
- Rules por linguagem ou framework:
  `opengrep scan --config /opt/opengrep-rules/python --config /opt/opengrep-rules/generic/secrets --json --output opengrep_python.json --quiet /workspace`
- Scan de diretório com escopo:
  `opengrep scan --config /opt/opengrep-rules --json --output opengrep_api.json --quiet /workspace/services/api`
- Regra customizada:
  `opengrep scan --config ./rules/my-rule.yaml --json --output opengrep_custom.json --quiet /workspace`

Regras críticas de correção:
- Sempre forneça um `--config` explícito de `/opt/opengrep-rules` ou de um arquivo de regra local. Atalhos de registry (`p/...`, `auto`) buscam regras na rede; não os use.
- O Opengrep não tem telemetria; não existe flag `--metrics`, e passar uma faz o scan falhar.
- Prefira `--json --output <file>` ou `--sarif --output <file>` para processamento downstream legível por máquina. O JSON mantém `paths.scanned` e `results[].path`.
- Mantenha o path do alvo explícito; use um path de workspace absoluto ou claramente com escopo em vez de `.` quando possível.

Regras de uso:
- Comece com o conjunto completo de `/opt/opengrep-rules`, a menos que a tarefa claramente peça um diretório de linguagem ou framework mais estreito.
- Adicione `--taint-intrafile` para caça de classes de injeção (SQLi, command injection, SSRF, path traversal) nas linguagens suportadas.
- Use `--quiet` em automação para reduzir logs ruidosos.
- Use `--jobs` e `--timeout` explicitamente para comportamento de runtime reprodutível.
- Erros `PartialParsing` em templates são normais; eles não invalidam a execução.

Recuperação de falha:
- Se os scans estiverem lentos demais, estreite o path do alvo e os diretórios de regras antes de mexer nas configurações do engine.
- Se os scans derem timeout, aumente `--timeout` com moderação ou reduza `--jobs`.
- Se a saída estiver ampla demais, ajuste o escopo de `--config`, adicione `--severity` ou exclua paths sabidamente irrelevantes.

Em caso de dúvida, consulte web_search com:
`site:github.com/opengrep/opengrep <flag>`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
