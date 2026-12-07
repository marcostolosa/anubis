<div align="center">

<img src="docs/emblem.png" width="220" alt="Emblema e logotipo do 4NUB15">

**Orquestrador de agentes para pentest, red team e bug bounty.**

[![CI](https://github.com/marcostolosa/anubis/actions/workflows/ci.yml/badge.svg)](https://github.com/marcostolosa/anubis/actions/workflows/ci.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=marcostolosa_anubis&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=marcostolosa_anubis)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=marcostolosa_anubis&metric=coverage)](https://sonarcloud.io/summary/new_code?id=marcostolosa_anubis)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

</div>

> **SECURITY TOOL - AUTHORIZED USE ONLY.** Use o 4NUB15 apenas contra sistemas que
> você possui ou tem autorização explícita por escrito para testar (lab próprio, sua
> organização, ou bug bounty/VDP dentro do escopo). Uso não autorizado é crime e é de
> sua inteira responsabilidade. Software "as is", sem garantia.

---

## O que é

4NUB15 é um orquestrador que coloca **agentes de IA** para rodar **ferramentas reais**
de pentest num sandbox Docker: eles fazem recon, exploram, **provam** a vulnerabilidade
com PoC e evidência capturada no alvo, e geram o relatório. Em vez de só sinalizar, o
sistema confirma - a evidência que vai pro relatório (prints, request/response, exit
code) é a que foi de fato capturada, nunca fabricada.

**Quem manda:** o **operador manda no master**, e o **master manda em tudo**. Você
(operador) dá o objetivo e as aprovações ao agente master (orchestrator); o master
planeja, despacha os agentes especializados e comanda as ferramentas e o sandbox. A
autoridade humana flui do operador para o master, e do master para o resto do time.

## O que faz

- **Agentes especializados em time:** o master coordena gerentes de estratégia (planner,
  researcher) e executores (recon, exploit, post-exploit, reporter, retester) que trabalham
  em paralelo e compartilham descobertas num mural. Cada agente já nasce com a skill certa
  do seu papel/tarefa injetada e com o mapa do sandbox, sem gastar token procurando ferramenta.
- **Ferramentas reais em sandbox:** cada ação passa pelo sandbox Docker (arsenal de
  recon, web, SAST, segredos, AD, cloud, privesc e browser), nunca no host do operador.
- **Governança (guard):** todo comando é revalidado contra a RoE/escopo; destinos fora
  do escopo são barrados por comando (inclusive IP codificado e DNS rebinding). Ações de
  alto impacto (brute-force, exploit framework, shell reverso, privesc, exfiltração)
  **pausam e pedem aprovação do operador** antes de rodar.
- **Estado durável:** um dual-graph guarda assets, tarefas e findings com cobertura, e
  todo o tráfego é gravado por um proxy de evidência.
- **Relatórios:** exporta em MD/JSON/CSV/SARIF/HTML/PDF ou envia direto ao SysReptor.
- **Dois jeitos de usar, o mesmo motor:**
  - **Portal do Consultor** - UI web (FastAPI + React) para criar engajamentos, disparar
    scans, acompanhar ao vivo e aprovar ações.
  - **CLI self-hosted** - roda na sua máquina, bom para bug bounty, dev-loop e air-gap.

## Como usar (quick start)

Precisa de **Docker**. Suba tudo com um comando:

```bash
docker compose up -d        # Postgres + Portal -> http://localhost:8000
```

Depois, no navegador em http://localhost:8000:

1. **Crie o admin** (primeiro acesso). No 1º scan o sandbox baixa a imagem pronta do
   GHCR automaticamente (nada de buildar ~20 min).
2. **Configure o LLM** em Configurações -> LLM: API key (OpenRouter/Anthropic/OpenAI/
   Google), assinatura Claude/Codex, ou um endpoint local (Ollama/LM Studio).
3. **Crie um engajamento** (cliente, escopo in/out, janela da RoE, autorizado por).
4. **Dispare um scan:** alvo URL/IP/host (blackbox) ou código-fonte via pasta/zip
   (whitebox SAST).
5. **Acompanhe ao vivo:** console dos agentes, grafo do time (mapa mental), descobertas,
   prints de PoC e histórico HTTP estilo Repeater. Quando um agente pede uma ação de
   alto impacto, você aprova (ou rejeita) no chat.
6. **Pegue o relatório:** baixe no formato que quiser ou envie ao SysReptor.

Resetar do zero: `docker compose down -v` (apaga os volumes) e suba de novo.

### Plataformas (Windows, macOS, Linux)

Roda igual nos três: tudo é container Linux (portal + sandbox), então só o host muda.

- **Windows:** Docker Desktop com backend **WSL2** (padrão). É o cenário mais comum.
- **macOS:** Docker Desktop. No Apple Silicon (M1/M2/M3) a imagem do sandbox é
  `linux/amd64` e roda **emulada** (funciona, só mais lenta).
- **Linux:** Docker Engine nativo.

Nada de caminhos ou scripts específicos de SO no runtime; os fins de linha dos scripts
são fixados em LF (`.gitattributes`) para não quebrar os containers num checkout Windows.

### Pela CLI

```bash
pip install -e ".[dev,sandbox,mcp,db]"
anubis scan --target https://alvo-autorizado.test --scope scope.yml
anubis scan --target ./repo --scope scope.yml --scan-mode deep --multi   # whitebox, multi-agente
```

`--target` é o alvo autorizado (URL, IP, host, dir, repo, OpenAPI/Postman); `--scope`
carrega a RoE. Modos `quick | balanced | deep` ajustam budget e paralelismo.

## Mais

- **Arquitetura (fluxo):** `entrada -> orquestração -> LLM -> sandbox -> estado -> guard -> relatório`.
  Cada etapa é um pacote em `anubis/` (`core`, `agents`, `llm`, `sandbox`, `graph`, `guard`, `report`).
- **Portal em tempo real** (sem rebuild a cada mudança): `make portal` sobe a API em
  `:8000` e `make web` sobe o Vite com HMR em `:5173` (proxy de `/api` para `:8000`).
  Não rode `python -m anubis.portal` no host com o portal Docker no ar (sombreia o `:8000`).
- **LLM por assinatura** (sem copiar tokens OAuth): `anubis auth login codex|claude`, depois
  `anubis scan --llm codex ...`; ou configure no Portal em Configurações -> LLM.
- **Relatórios e SysReptor:** `anubis report` exporta um run; o Portal envia os findings direto
  ao SysReptor (escolha do design). MCP e ingestão de scanners: `anubis ingest`.

> Nota: o pacote Python importável é `anubis` (um módulo não pode começar com dígito);
> a marca do projeto é 4NUB15.

## Status

Pré-alpha, em desenvolvimento ativo. CLI e Portal rodam o mesmo motor real, com o
Graph of Agents (time de agentes especializados em paralelo) como orquestração central.
