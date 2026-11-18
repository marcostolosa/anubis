# ANUBIS - INSTRUCTIONS.md

> **Orquestrador de agentes de offensive security para pentest, red team e bug bounty.**
> Projeto open source original, construído do zero, aprendendo da *arquitetura* de ARTEX e Strix e **implementando todas as suas capacidades e skills** como código próprio. Base para um serviço comercial de **PTaaS** (Pentest-as-a-Service).

---

## 0. Premissas e posição legal (ler primeiro)

- Aprendemos da arquitetura e da *metodologia* (ideias e técnicas não são protegidas por copyright) e reimplementamos (`port`) cada funcionalidade.
- Por isso, **a licença de ARTEX (AGPL-3.0) e de Strix (Apache-2.0) não nos vincula** - elas só valeriam se colássemos exatamente igual o código-fonte deles. Como tudo é original, nossa licenca vair escolha nossa.
- **Licença recomendada para PTaaS:** modelo *open-core*. Núcleo em **Apache-2.0** (adoção máxima, amigável a uso comercial e a contribuições) + camada enterprise/multi-tenant proprietária ou sob **BSL 1.1** (converte para open source após N anos). Isso permite vender o SaaS sem obrigar a abrir a plataforma inteira.
- **Skills que são playbooks em prosa (texto/metodologia)**: reescrever com nossas próprias palavras, nossos scripts e nossa estrutura. Mesmas técnicas, redação original.
- **Guarda-rails de autorização são requisito de produto, não enfeite** - ver seção 6. Sem RoE e escopo explícito, PTaaS vira risco jurídico.

---

## 1. Visão do produto

ANUBIS roda agentes de IA que executam ferramentas reais de ofensiva dentro de um sandbox  a partir do docker/compose, **exploram e provam** vulnerabilidades (não só sinalizam), e geram relatórios com PoC, CVSS e evidência capturada. Dois modos, mesmo motor:

- **ANUBIS CLI (open source, self-hosted):** roda na máquina do operador, sandbox Docker, traz sua própria LLM key. Para dev-loop local, bug bounty, air-gap.
- **ANUBIS Cloud (PTaaS comercial):** multi-tenant, dashboards de time, agendamento, conectores de rede interna, relatórios PDF/DOCX, trilha de autorização. É o produto que você vende.

Alvos suportados: diretório de código local, repositório Git, URL/app ao vivo, OpenAPI/Swagger, coleção Postman, domínio/IP (dentro do escopo).

---

## 2. O que cada referência nos ensina

### ARTEX - Go + Next.js
Plataforma autônoma de pentest "que guarda os recibos". Melhores ideias para portar:
- **Dois grafos ligados:** *asset graph* (o que existe) + *exploration graph* (o que foi tentado e por quê). É o melhor diferencial de estado do ARTEX.
- **Planner único + N workers** por tarefa; motor orientado a eventos (mudança no grafo acorda o planner, que despacha *intents*; worker reivindica um intent, executa, escreve fatos/assets/findings de volta).
- **Proxy MITM gravador** (CA própria) que **vincula cada finding a uma requisição/resposta HTTP capturada** (evidência verbatim).
- **Camada de governança:** approval gate (regras string/regex/argv-prefix), target gate opcional, *noise governor* (quiet/balanced/aggressive), budgets de token/turno, **fronteira de saída não-confiável** com marcadores nonce (anti prompt-injection).
- **Multi-provider LLM** com rotação/failover (pool).
- **Retester**: reexecuta finding e marca *Still reproducible / Fixed / Cannot confirm*.
- **ScopeSentry / BBOT ingest**: importa saída de scanners externos para o grafo.

### Strix - Python 3.12
Agentes autônomos de pentest, foco em validação com PoC. Melhores ideias para portar:
- **Graph of Agents:** agentes rodam em paralelo e compartilham descobertas; ferramenta `agents_graph` com `create_agent`, `send_message_to_agent`, `wait_for_agents`, `stop_agent`, `view_agent_graph`, `agent_finish`.
- **OpenAI Agents SDK + LiteLLM** → suporte amplo a provedores (OpenAI, Anthropic, OpenRouter, Bedrock, Vertex, Azure, Ollama/LM Studio local).
- **Sandbox Docker Kali** com arsenal pré-instalado (ver seção 5.3).
- **Proxy Caido** para interceptação/replay.
- **Toolset do agente** (ver 5.2): shell, browser (Playwright), proxy, python runtime, apply_patch, mcp, web_search, notes/todo/thinking/coverage, reporting, finish.
- **Relatórios** com CVSS + classificação OWASP, dedupe, export **SARIF 2.1.0 / Markdown / JSON / CSV / PDF**.
- **Modos de scan** (`quick`, diff/changed-files p/ CI) e saída headless com exit-code não-zero quando acha vuln (gate de CI) e deep full complete.
- **Skills** no formato SKILL.md (frontmatter `name`/`description`/`license`/`metadata` + corpo) carregadas sob demanda via `load_skill`.

### Decisões de stack do ANUBIS (síntese)
- **Linguagem:** Python 3.12+ (ecossistema de ofensiva + Agents SDK + LiteLLM + skills SKILL.md que você já usa).
- **Orquestração:** híbrido - **Graph of Agents** (Strix) para paralelismo + **planner/worker com dois grafos de estado** (ARTEX) para memória e cobertura.
- **Sandbox:** Docker base Kali.
- **Proxy de evidência:** mitmproxy ou Caido-like próprio, com binding finding↔tráfego (ARTEX).
- **Skills:** formato SKILL.md, carregadas via `load_skill`.
- **Relatórios:** CVSS + OWASP + evidência vinculada; export SARIF/MD/JSON/CSV/PDF.

---

## 3. Arquitetura do ANUBIS

```
anubis/
├── cli/                 # entrypoint `anubis`, scan setup, modos, auth, viewer
├── core/                # runner, loop agêntico, lifecycle de tarefa
├── agents/              # factory + papéis (orchestrator, recon, exploit, post-exploit, reporter, retester)
│   └── prompts/         # system prompts (.jinja) + prompt de escopo
├── graph/               # dual-graph: asset_graph + exploration_graph, coverage ledger
├── llm/                 # camada de modelo (LiteLLM), pool/rotação/failover, compaction, budget, logging
├── tools/               # toolset dos agentes (ver 5.2) - um módulo por tool
├── sandbox/             # backends Docker, cliente, bootstrap do arsenal
├── proxy/               # MITM gravador + replay + binding de evidência
├── skills/              # pacotes SKILL.md (ver 4) + loader
├── guard/               # approval gate, scope/target gate, noise governor, untrusted boundary, budgets
├── mcp/                 # cliente MCP (stdio/http/sse)
├── report/              # findings, dedupe, CVSS, OWASP, export SARIF/MD/JSON/CSV/PDF, evidência
├── enrich/              # DNS/HTTP async, ingest de scanners externos (BBOT/nuclei/etc.)
├── interface/viewer/    # mapa vivo do time de agentes + findings (web local)
├── platform/            # (open-core/enterprise) multi-tenancy, RBAC, RoE/autorização, scheduling, API REST
├── config/ · telemetry/ · utils/ · tests/ · containers/ · docs/
```

### Loop agêntico (alvo)
1. **Orchestrator/Planner** lê o `exploration_graph`, decompõe o goal em *intents*, respeitando escopo.
2. Despacha *intents* para **agentes especializados** (recon → exploit → post-exploit), em paralelo via Graph of Agents.
3. Cada agente executa tools no **sandbox**, grava fatos/assets no `asset_graph` e tentativas no `exploration_graph`.
4. **Proxy** captura tráfego; **finding recorder** vincula cada finding à evidência verbatim + CVSS + OWASP.
5. Mudança no grafo reacorda o Planner (debounce) → próxima rodada até `prove_goal`/cobertura fechar.
6. **Retester** revalida findings; **Reporter** gera o relatório final.
7. **Guard** envolve tudo: escopo, approval, budget, noise, fronteira não-confiável.

---

## 4. Inventário de SKILLS a portar (prioridade #1)

Todas reescritas como pacotes SKILL.md originais do ANUBIS (`anubis/skills/<nome>/SKILL.md` + `reference.md`/`scripts/` quando fizer sentido). União dos dois projetos completos (TODAS skills) + consolidação.

### 4.1 Portadas do ARTEX
| Skill | Função |
|---|---|
| `api-recon` | Recon de API: harvest estático/runtime de JS, mapa de rotas, árvore de permissões, "três gates" de auth |
| `api-security` | Testes de segurança de API |
| `bbot-recon` | Recon com BBOT e ingest no grafo |
| `codeaudit` | Auditoria de código-fonte (SAST assistido) |
| `edr-bypass-re` | RE voltada a entendimento de EDR (contexto autorizado/red team) |
| `patch-diff` | Análise de patch/diff para pesquisa de n-day |
| `php2shell` | Cadeias de exploração PHP → shell |
| `playwright-cli` | Automação de browser headless via Playwright |
| `rea` | Reverse engineering analysis (integra tooling de RE) |
| `scopesentry` | Sincronização de assets com ScopeSentry (ou equivalente próprio) |

### 4.2 Portadas do Strix
| Skill | Função |
|---|---|
| `penetration-testing` | Fluxo-mãe de pentest (web/API/repo/URL/IP) |
| `web-app-penetration-testing` | Pentest de aplicação web |
| `api-security-testing` | OWASP API Top 10 |
| `application-security-testing` | AppSec geral |
| `owasp-top-10-testing` | Cobertura OWASP Top 10 |
| `find-security-vulnerabilities-in-code` | SAST/descoberta em código |
| `fix-security-vulnerabilities` | Geração de patch/remediação (apply_patch) |
| `ci-security-scanning` | Gate de CI (quick/diff, exit-code) |
| `managed-pentesting` | Operação do modo cloud/gerenciado (vira a skill do seu PTaaS) |

### 4.3 Você já tem instaladas (reaproveitar como base de conteúdo)
Seu ambiente já possui uma biblioteca grande de skills `offensive-*` (AD, wifi, cloud, k8s, mobile, C2, evasão, IoT, web classes: xss/ssrf/ssti/idor/jwt/oauth/xxe, reporting, osint, etc.). **Reaproveite-as como insumo** para preencher as skills do ANUBIS mais rápido, mantendo a redação original do projeto.

> **Formato padrão do SKILL.md do ANUBIS** (frontmatter + corpo):
> ```markdown
> ---
> name: <kebab-case>
> description: <quando usar + o que faz, 1 parágrafo denso>
> license: Apache-2.0
> metadata:
>   author: anubis
>   category: recon|exploit|post-exploit|appsec|reporting|re
> ---
> # <Título>
> ## Quando usar  ## Pré-requisitos/escopo  ## Procedimento  ## Scripts de referência  ## Evidência a capturar  ## Saída esperada
> ```

---

## 5. Agentes, Tools e Arsenal

### 5.1 Papéis de agente
- `orchestrator` (planner): decompõe goal, despacha intents, mantém todolist multi-rodada.
- `recon`: enumeração de superfície (subdomínios, portas, crawling, params).
- `exploit`: valida e explora vulnerabilidades com PoC.
- `post-exploit`: pós-exploração dentro do escopo autorizado.
- `reporter`: consolida findings → relatório. (integrado com o sysreptor c/ template)
- `retester`: revalida (reproducible/fixed/cannot-confirm).
- `human-in-the-loop` (chat): operador intervém, aprova, redireciona.

### 5.2 Toolset do agente (um módulo por tool)
`shell` · `agent_browser` (Playwright) · `proxy` (interceptação/replay) · `python_runtime` (scripts de exploit) · `file_editor`/`apply_patch` · `web_search` (OSINT) · `mcp` (servidores externos) · `agents_graph` (spawn/coordenação de sub-agentes) · `graph_tools` (asset/exploration/coverage) · `notes` · `todo` · `thinking` · `threat_model` · `coverage` · `view_image` · `wait_for_user` · `finding_recorder` · `scan_ingest`/`bbot_ingest` · `reporting` · `finish`.

### 5.3 Arsenal pré-instalado no sandbox (imagem Kali com tudo que os dois usam - strix e artex)
- **Recon:** subfinder, naabu, httpx, katana, ffuf, nmap, dnsx.
- **Web:** arjun, dirsearch, wafw00f, gospider, gobuster.
- **Scanners:** nuclei, sqlmap, dalfox, wapiti, OWASP ZAP.
- **JS:** retire.js, js-beautify, eslint, jsniper.
- **SAST/secrets:** opengrep/semgrep, ast-grep, tree-sitter, bandit, trufflehog, gitleaks.
- **Auth/OOB:** jwt_tool, interactsh.
- **Supply chain:** trivy.
- **Proxy/browser:** mitmproxy (ou Caido), Playwright.

---

## 6. Guarda-rails e autorização (requisito de PTaaS)

1. **RoE/Autorização por engajamento:** todo scan exige um registro de autorização (cliente, escopo, janela, assinatura). Sem isso, o motor **recusa** o alvo.
2. **Scope gate:** linhas de escopo definem o denominador de cobertura; assets fora de escopo não são explorados. Target gate opcional recusa destino não aprovado.
3. **Approval gate:** regras string/regex/argv-prefix para comandos sensíveis; decisor registrado (human/rule/model/system).
4. **Noise governor:** perfis quiet/balanced/aggressive (rate limiting) - *best-effort*, não é fronteira de segurança.
5. **Budgets:** limites de token/turno com wrap-up forçado.
6. **Untrusted-output boundary:** saída de tool marcada com nonce (anti prompt-injection) - nunca tratada como instrução.
7. **Trilha/evidência:** tráfego cifrado em repouso; findings só "verified" com evidência vinculada.
8. **Avisos legais:** "authorized use only", responsabilidade do usuário, software "as is".

---

## 7. Camada PTaaS (comercial / open-core)
- **Multi-tenancy + RBAC** (org, time, operador, cliente).
- **Gestão de autorização/RoE** e cofre de credenciais de engajamento.
- **Agendamento** de scans contínuos e **PR review** em CI.
- **Conectores de rede interna** (scan de infra privada).
- **Dashboards** de time + **mapa vivo de agentes**.
- **Relatórios** PDF/DOCX com templates (e trilha de compliance: SOC2/ISO27001/PCI como add-on).
- **API REST** para integração e billing por scan/por token.

---

## 8. Roadmap de implementação

- **Fase 0 - Fundamentos:** repo, licença (Apache-2.0 núcleo), CI, estrutura da seção 3, config, LLM layer (LiteLLM + pool/failover).
- **Fase 1 - Motor single-agent:** sandbox Docker+Kali, toolset mínimo (shell, proxy, browser, python, notes/todo/thinking, finish), loop agêntico, proxy com binding de evidência.
- **Fase 2 - Estado & multi-agente:** dual-graph (asset/exploration) + coverage ledger; Graph of Agents (`agents_graph`); planner/worker.
- **Fase 3 - Skills:** loader `load_skill` + portar skills da seção 4 (começar por `penetration-testing`, `web-app-pentest`, `api-recon`, `owasp-top-10`).
- **Fase 4 - Guarda-rails:** scope/approval/noise/budget/untrusted boundary + RoE.
- **Fase 5 - Relatórios:** findings+CVSS+OWASP+evidência; export SARIF/MD/JSON/CSV/PDF; retester; viewer local.
- **Fase 6 - CI & MCP:** modos quick/diff, exit-code, cliente MCP, ingest de scanners externos.
- **Fase 7 - PTaaS:** multi-tenancy, RBAC, scheduling, API REST, dashboards, templates de relatório/compliance.

---

## 9. Próximos passos sugeridos
1. **Criar o repositório ANUBIS** com a estrutura da seção 3 (esqueleto + logo hacker underground profissional do anubis original +README + LICENSE Apache-2.0).
2. **Escrever a skill-creator do ANUBIS** (um gerador de SKILL.md padronizado) - já que o objetivo é portar muitas skills, vale automatizar o formato.
3. **Opcional (deep dive):** rodar `understand-anything`/`graphify` sobre subsistemas específicos quando formos implementá-los (ex.: o loop planner/worker do ARTEX, o `agents_graph` do Strix) para estudar o fluxo antes de reimplementar.
4. **Portar as 3-4 skills âncora** da Fase 3 como prova de conceito do formato.

---

