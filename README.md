<div align="center">

<img src="docs/4NUB15%20Emblem.png" width="220" alt="Emblema e logotipo do 4NUB15">

**Orquestrador de agentes de offensive security para pentest, red team e bug bounty.**

`Apache-2.0` · `Python 3.12+` · uso autorizado apenas

[![CI](https://github.com/marcostolosa/anubis/actions/workflows/ci.yml/badge.svg)](https://github.com/marcostolosa/anubis/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)

</div>

> **SECURITY TOOL - AUTHORIZED USE ONLY.** O 4NUB15 só pode ser usado contra
> sistemas que você possui ou tem autorização explícita por escrito para testar
> (lab próprio, sua organização, ou programa de bug bounty/VDP dentro do escopo e
> das regras publicadas). Uso não autorizado é crime e é de sua inteira
> responsabilidade. Software fornecido "as is", sem garantia.

## O que é

4NUB15 orquestra agentes de IA especializados (recon, exploit, post-exploit,
reporter, retester) que executam ferramentas reais em sandbox, exploram e provam
vulnerabilidades em vez de apenas sinalizar, e geram relatórios com PoC, CVSS e
evidência vinculada. Dois modos sobre o mesmo motor:

- **CLI self-hosted:** roda na sua máquina, sandbox Docker, com API própria ou sua
  assinatura do Codex/Claude Code. Bug bounty, dev-loop, air-gap.
- **Cloud (PTaaS):** multi-tenant, dashboards, agendamento e relatórios. O produto comercial.

A arquitetura e o roadmap completos estão em [`INSTRUCTIONS.md`](INSTRUCTIONS.md).
O diagrama de arquitetura está em [`docs/arquitetura-anubis.html`](docs/arquitetura-anubis.html).

> Nota: o pacote Python importável é `anubis` (um módulo não pode começar com
> dígito); a marca do projeto é 4NUB15.

## Arquitetura (resumo)

```
entrada -> orquestração -> LLM (gateway) -> execução (sandbox) -> estado -> governança -> relatórios
  CLI/Cloud   Planner+Agents   LiteLLM         Docker/Kali        dual-graph   Guard      CVSS/OWASP/PoC
```

## Estrutura do repositório

| Pacote | Responsabilidade |
|---|---|
| `anubis/cli` | Entrypoint `anubis`, setup de scan, modos, viewer |
| `anubis/core` | Runner e loop agêntico, lifecycle de tarefa |
| `anubis/agents` | Factory, papéis de agente e system prompts |
| `anubis/graph` | Dual-graph (assets + exploration) e coverage |
| `anubis/llm` | Gateway LiteLLM, pool/rotação/failover, budgets |
| `anubis/tools` | Toolset dos agentes (shell, browser, proxy, ...) |
| `anubis/sandbox` | Backend Docker e imagem Kali com arsenal |
| `anubis/proxy` | MITM gravador e binding de evidência |
| `anubis/skills` | Pacotes SKILL.md e loader |
| `anubis/guard` | Escopo, approval, noise, budget, untrusted boundary, RoE |
| `anubis/mcp` | Cliente MCP (stdio/http/sse) |
| `anubis/report` | Findings, evidências e exportação JSON, CSV, Markdown, SARIF, PDF, HTML e SysReptor |
| `anubis/platform` | Multi-tenancy, RBAC, scheduling, API (open-core) |

## Instalação (dev)

```bash
pip install -e ".[dev,sandbox,mcp,db]"
anubis --help
```

## Conectar uma LLM

Por padrão, o gateway usa API via LiteLLM (`ANUBIS_LLM_BACKEND=api`). Também é
possível usar uma assinatura já disponível nos CLIs oficiais, sem copiar tokens
OAuth para o ANUBIS:

```bash
# abre o login oficial e verifica o estado (sem exibir e-mail ou token)
anubis auth login codex
anubis auth login claude
anubis auth status

# escolhe a conta apenas para este scan
anubis scan --llm codex --target https://alvo-autorizado.test --scope scope.yml
anubis scan --llm claude --target https://alvo-autorizado.test --scope scope.yml
```

Para deixar permanente, use `ANUBIS_LLM_BACKEND=codex` ou
`ANUBIS_LLM_BACKEND=claude`. O modelo da assinatura é opcional em
`ANUBIS_LLM_SUBSCRIPTION_MODEL`; vazio respeita o padrão da conta. Os CLIs são
executados sem ferramentas próprias: toda ação continua passando pelo sandbox e
pelos guards do ANUBIS.

## CI, MCP e ingestão

Os modos `quick`, `balanced` e `deep` ajustam budgets e paralelismo. Em CI,
`--diff` restringe o contexto aos arquivos alterados e falha fechado se a base
Git for inválida:

```bash
anubis scan -n --scan-mode quick --diff --diff-base origin/master \
  --target ./repo --scope scope.yml
```

MCP é opt-in. Instale o extra `mcp`, configure o JSON em
`ANUBIS_MCP_CONFIG_PATH`, liste nominalmente os servidores em
`ANUBIS_MCP_ALLOWED_SERVERS` e só então use `--mcp`. Saídas remotas são marcadas
como não confiáveis, limitadas e continuam sujeitas à RoE.

Resultados externos podem alimentar o dual-graph com IDs determinísticos:

```bash
anubis ingest --scanner semgrep --file semgrep.json --run anubis_runs/meu-run/graph.json
anubis ingest --scanner sarif --file results.sarif --run anubis_runs/meu-run/graph.json
anubis ingest --scanner nuclei --file nuclei.jsonl --run anubis_runs/meu-run/graph.json
```

## Status

O comando `anubis report` exporta findings de um run salvo. Veja o
[guia de relatórios](docs/relatorios.md) para importar no SysReptor.

Pré-alpha. Implementação por fases (ver [`INSTRUCTIONS.md`](INSTRUCTIONS.md), seção 8).
