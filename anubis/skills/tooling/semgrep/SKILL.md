---
name: semgrep
description: Estrutura exata da CLI do Semgrep, scan com metrics desligado, seleção de ruleset com escopo e padrões de saída seguros para automação.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/semgrep.md
---

# Playbook CLI do Semgrep

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Estrutura exata da CLI do Semgrep, scan com metrics desligado, seleção de ruleset
com escopo e padrões de saída seguros para automação.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://semgrep.dev/docs/cli-reference
- https://semgrep.dev/docs/getting-started/cli
- https://semgrep.dev/docs/semgrep-code/semgrep-pro-engine-intro

Sintaxe canônica:
`semgrep scan [flags]`

Flags de alto sinal:
- `--config <rule_or_ruleset>` ruleset, pack do registry, arquivo de regra local ou diretório
- `--metrics=off` desativa telemetria e envio de métricas
- `--json` saída JSON
- `--sarif` saída SARIF
- `--output <file>` grava os findings em arquivo
- `--severity <level>` filtra por severidade
- `--error` retorna exit code diferente de zero quando há findings
- `--quiet` suprime o ruído de progresso
- `--jobs <n>` workers paralelos
- `--timeout <seconds>` timeout por arquivo
- `--exclude <pattern>` exclui padrão de path
- `--include <pattern>` inclui padrão de path
- `--exclude-rule <rule_id>` suprime uma regra específica
- `--baseline-commit <sha>` reporta só findings introduzidos depois do baseline
- `--pro` habilita o engine Pro se disponível
- `--oss-only` força apenas o engine OSS

Baseline seguro para agente em automação:
`semgrep scan --config p/default --metrics=off --json --output semgrep.json --quiet --jobs 4 --timeout 20 /workspace`

Padrões comuns:
- Scan de segurança default:
  `semgrep scan --config p/default --metrics=off --json --output semgrep.json --quiet /workspace`
- Passada focada em alta severidade:
  `semgrep scan --config p/default --severity ERROR --metrics=off --json --output semgrep_high.json --quiet /workspace`
- Scan orientado a OWASP:
  `semgrep scan --config p/owasp-top-ten --metrics=off --sarif --output semgrep.sarif --quiet /workspace`
- Rules por linguagem ou framework:
  `semgrep scan --config p/python --config p/secrets --metrics=off --json --output semgrep_python.json --quiet /workspace`
- Scan de diretório com escopo:
  `semgrep scan --config p/default --metrics=off --json --output semgrep_api.json --quiet /workspace/services/api`
- Checagem ou execução do engine Pro:
  `semgrep scan --config p/default --pro --metrics=off --json --output semgrep_pro.json --quiet /workspace`

Regras críticas de correção:
- Sempre inclua `--metrics=off`; o Semgrep envia telemetria por default.
- Sempre forneça um `--config` explícito; não confie em defaults vagos ou implícitos.
- Prefira `--json --output <file>` ou `--sarif --output <file>` para processamento downstream legível por máquina.
- Mantenha o path do alvo explícito; use um path de workspace absoluto ou claramente com escopo em vez de `.` quando possível.
- Se a disponibilidade do Pro importar, verifique explicitamente com um comando limitado antes de assumir que existe análise cross-file.

Regras de uso:
- Comece com `p/default`, a menos que a tarefa claramente peça um pack mais estreito.
- Adicione packs focados como `p/secrets`, `p/python` ou `p/javascript` apenas quando combinarem com a stack do alvo.
- Use `--quiet` em automação para reduzir logs ruidosos.
- Use `--jobs` e `--timeout` explicitamente para comportamento de runtime reprodutível.
- Não use `-h`/`--help` na operação rotineira, a menos que seja absolutamente necessário.

Recuperação de falha:
- Se os scans estiverem lentos demais, estreite o path do alvo e reduza os rulesets ativos antes de mexer nas configurações do engine.
- Se os scans derem timeout, aumente `--timeout` com moderação ou reduza `--jobs`.
- Se a saída estiver ampla demais, ajuste o escopo de `--config`, adicione `--severity` ou exclua paths sabidamente irrelevantes.
- Se o modo Pro falhar, rode de novo com `--oss-only` ou sem `--pro` e registre a perda de cobertura cross-file.

Em caso de dúvida, consulte web_search com:
`site:semgrep.dev semgrep <flag> cli`

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
