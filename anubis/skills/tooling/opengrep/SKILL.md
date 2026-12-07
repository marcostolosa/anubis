---
name: opengrep
description: Estrutura exata da CLI do Opengrep para analise estatica, com rules embarcadas offline, selecao de regras com escopo, modo taint intra-arquivo e padroes de saida seguros e reproduziveis para automacao.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Opengrep

> Uso autorizado apenas. Nada aqui vale fora do escopo e das Regras de Engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo = para na hora.

## Quando usar
Use o Opengrep para analise estatica baseada em padroes sobre codigo-fonte in-scope,
em muitas linguagens de uma vez. Ele e o motor de regras generico que casa padroes
sintaticos e semanticos (nao so texto, mas estrutura) e carrega um modo de taint que
segue o fluxo de dado de uma fonte ate um sink. E a escolha quando voce quer ampla
cobertura de linguagens com um unico passe e controle fino de quais regras rodam, tudo
offline a partir do ruleset embarcado.

Encaixa bem como varredura inicial de um repositorio recem-clonado, como caca dirigida a
uma classe de injecao, e como complemento de scanners especificos de linguagem (por
exemplo o bandit em Python), cobrindo padroes que eles nao pegam.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo precisa
  estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- Ruleset embarcado presente em `/opt/opengrep-rules`; confirme antes de depender dele.

## Procedimento
Docs oficiais:
- https://github.com/opengrep/opengrep
- https://github.com/opengrep/opengrep-rules

Sintaxe canonica:
`opengrep scan [flags] [targets]`

Rules embarcadas:
- `/opt/opengrep-rules` guarda o ruleset completo, um diretorio por linguagem (`python`,
  `javascript`, `typescript`, `go`, `java`, `php`, `ruby`, ...) mais `generic/secrets`,
  `dockerfile`, `terraform` e `yaml`.
- Rules de framework ficam sob a linguagem (`python/django`, `python/flask`,
  `javascript/express`, ...), uteis para mirar o stack especifico do alvo.

Flags de alto sinal:
- `--config <path>` arquivo ou diretorio de regras; repita a flag para empilhar varios
  conjuntos num mesmo scan.
- `--taint-intrafile` liga o taint interprocedural dentro do arquivo, seguindo o dado
  entre funcoes do mesmo arquivo; essencial para classes de injecao.
- `--json` / `--sarif` formato de saida legivel por maquina.
- `--output <file>` grava os findings em arquivo em vez de stdout.
- `--severity <level>` filtra por severidade (`INFO`, `WARNING`, `ERROR`).
- `--error` retorna exit code diferente de zero quando ha findings (gate de CI).
- `--quiet` suprime o ruido de progresso.
- `--jobs <n>` numero de workers paralelos.
- `--timeout <seconds>` timeout por regra, por arquivo.
- `--exclude <pattern>` / `--include <pattern>` filtros de path.
- `--exclude-rule <rule_id>` suprime uma regra especifica barulhenta.
- `--baseline-commit <sha>` reporta so os findings introduzidos depois do baseline, bom
  para focar no que mudou num diff.

Baseline seguro para agente em automacao:
`opengrep scan --config /opt/opengrep-rules --taint-intrafile --json --output opengrep.json --quiet --jobs 4 --timeout 20 /workspace`

Padroes comuns:
- Scan completo do ruleset embarcado:
  `opengrep scan --config /opt/opengrep-rules --json --output opengrep.json --quiet /workspace`
- Passada focada em alta severidade:
  `opengrep scan --config /opt/opengrep-rules --severity ERROR --json --output opengrep_high.json --quiet /workspace`
- Saida SARIF:
  `opengrep scan --config /opt/opengrep-rules --sarif --output opengrep.sarif --quiet /workspace`
- Rules por linguagem ou framework:
  `opengrep scan --config /opt/opengrep-rules/python --config /opt/opengrep-rules/generic/secrets --json --output opengrep_python.json --quiet /workspace`
- Scan de diretorio com escopo:
  `opengrep scan --config /opt/opengrep-rules --json --output opengrep_api.json --quiet /workspace/services/api`
- Regra customizada:
  `opengrep scan --config ./rules/my-rule.yaml --json --output opengrep_custom.json --quiet /workspace`
- So o que mudou desde um commit:
  `opengrep scan --config /opt/opengrep-rules --baseline-commit <sha> --json --output opengrep_diff.json --quiet /workspace`

Regras criticas de correcao:
- Sempre forneca um `--config` explicito, apontando `/opt/opengrep-rules` ou um arquivo
  de regra local. Atalhos de registry (`p/...`, `auto`) buscam regras pela rede: nao os
  use, tanto por isolamento quanto por reprodutibilidade.
- O Opengrep nao tem telemetria. Nao existe flag `--metrics`, e passar uma faz o scan
  falhar; nao a invente.
- Prefira `--json --output <file>` ou `--sarif --output <file>` para processamento
  downstream. O JSON mantem `paths.scanned` e `results[].path`, uteis para saber o que
  foi coberto e onde esta cada achado.
- Mantenha o path do alvo explicito: use um path de workspace absoluto ou claramente com
  escopo em vez de `.`, para o scan nao vazar para fora do pretendido.

Regras de uso:
- Comece com o conjunto completo de `/opt/opengrep-rules`, a menos que a tarefa peca
  claramente um diretorio de linguagem ou framework mais estreito.
- Adicione `--taint-intrafile` para caca de classes de injecao (SQLi, command injection,
  SSRF, path traversal) nas linguagens suportadas; sem ele o scan vira so casamento de
  padrao e perde o rastro do dado.
- Use `--quiet` em automacao para reduzir log ruidoso.
- Fixe `--jobs` e `--timeout` explicitamente para runtime reproduzivel entre execucoes.
- Erros `PartialParsing` em templates sao normais e nao invalidam a execucao; nao os
  trate como falha.

Recuperacao de falha:
- Scans lentos demais: estreite o path do alvo e os diretorios de regra antes de mexer
  nas configuracoes do engine.
- Timeout de scan: aumente `--timeout` com moderacao ou reduza `--jobs` para aliviar a
  pressao de memoria e CPU.
- Saida ampla demais: ajuste o escopo de `--config`, adicione `--severity` ou use
  `--exclude` em paths sabidamente irrelevantes (fixtures, vendored, build).

Em caso de duvida, consulte web_search com:
`site:github.com/opengrep/opengrep <flag>`

## Evidência a capturar
- Saida bruta da ferramenta junto do comando exato que a gerou.
- Timestamp e versao da ferramenta.
- Assets e achados descobertos registrados no ``asset_graph``.

## Saída esperada
Inventario de pontos sensiveis no grafo (arquivos, funcoes, fluxos fonte-para-sink,
parametros de entrada) e hipoteses priorizadas por exposicao e severidade, prontas para
validacao manual e para virar finding.
