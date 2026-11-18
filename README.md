<div align="center">

# 🐺 ANUBIS

**Orquestrador de agentes de offensive security — pentest · red team · bug bounty**

Agentes de IA que executam ferramentas reais em sandbox, **exploram e provam**
vulnerabilidades (não só sinalizam) e geram relatórios com PoC, CVSS e evidência.

`Apache-2.0` · `Python 3.12+` · **uso autorizado apenas**

</div>

> ⚠️ **SECURITY TOOL — AUTHORIZED USE ONLY.** O ANUBIS só pode ser usado contra
> sistemas que você possui ou tem autorização explícita por escrito para testar
> (lab próprio, sua organização, ou programa de bug bounty/VDP dentro do escopo e
> das regras publicadas). Uso não autorizado é crime e é de sua inteira
> responsabilidade. Software fornecido "as is", sem garantia.

---

## O que é

ANUBIS é um projeto **open source original** que orquestra múltiplos agentes
especializados (recon, exploit, post-exploit, reporter, retester) sobre um motor
comum, com dois modos:

- **ANUBIS CLI** (self-hosted) — roda na sua máquina, sandbox Docker, sua chave de LLM. Bug bounty, dev-loop, air-gap.
- **ANUBIS Cloud** (PTaaS) — multi-tenant, dashboards, agendamento, relatórios — o produto comercial.

A arquitetura e o roadmap completos estão em [`INSTRUCTIONS.md`](INSTRUCTIONS.md).
O diagrama de arquitetura está em [`docs/arquitetura-anubis.html`](docs/arquitetura-anubis.html).

## Arquitetura (resumo)

```
entrada → orquestração → LLM (gateway) → execução (sandbox) → estado → governança → relatórios
  CLI/Cloud   Planner+Agents   LiteLLM        Docker/Kali      dual-graph   Guard      CVSS/OWASP/PoC
```

## Estrutura do repositório

| Pacote | Responsabilidade |
|---|---|
| `anubis/cli` | Entrypoint `anubis`, setup de scan, modos, viewer |
| `anubis/core` | Runner e loop agêntico, lifecycle de tarefa |
| `anubis/agents` | Factory + papéis de agente + system prompts |
| `anubis/graph` | Dual-graph (assets + exploration) e coverage |
| `anubis/llm` | Gateway LiteLLM, pool/rotação/failover, budgets |
| `anubis/tools` | Toolset dos agentes (shell, browser, proxy, …) |
| `anubis/sandbox` | Backend Docker + imagem Kali com arsenal |
| `anubis/proxy` | MITM gravador + binding de evidência |
| `anubis/skills` | Pacotes SKILL.md + loader |
| `anubis/guard` | Escopo, approval, noise, budget, untrusted boundary, RoE |
| `anubis/mcp` | Cliente MCP (stdio/http/sse) |
| `anubis/report` | Findings, CVSS, OWASP, export SARIF/MD/PDF |
| `anubis/platform` | (open-core) multi-tenancy, RBAC, scheduling, API |

## Instalação (dev)

```bash
pip install -e ".[dev,sandbox,db]"
anubis --help
```

## Status

Pré-alpha — esqueleto. Implementação por fases (ver `INSTRUCTIONS.md`, seção 8).
