# Handoff técnico do 4NUB15

Contexto interno para o Claude e o Codex enquanto o repo estiver privado.
Na preparação do MVP público, mover as informações úteis para os guias
públicos e retirar este arquivo.

## Estado consolidado

- `master` foi atualizada até `e1ebd78`. O roadmap está em
  `INSTRUCTIONS.md` e o diagrama em `docs/arquitetura-anubis.html`.
- A CLI tem comandos de scan, listagem de skills e exportação de relatórios.
  O runner tem modos com um agente ou vários, gateway LiteLLM, sandbox
  Docker e grafo de estado salvo em JSON no modo multiagente.
- Já existem loader de skills, regras de autorização, budgets, controle
  de repetição e controle de destinos. A existência desses controles no
  código não comprova isolamento de rede nem aplicação da janela da RoE.
- A Fase 5 na `master` trouxe ordenação por severidade, helpers CVSS,
  comando `anubis report` e exportação JSON, CSV, Markdown, SARIF e PDF.
- Os dois commits da branch `origin/claude/phase-6-ci-mcp-f65f36` foram
  portados seletivamente para `feat/elite-mvp-phase6`, preservando autenticação
  por assinatura, `doctor`, relatórios, evidências e revisão manual.
- O repositório possui 77 skills e 174 testes. O CI executa Ruff, mypy em
  todo o pacote e pytest sobre Python 3.12.

## Entrega local

- Integrado o formato SysReptor ao comando existente `anubis report`.
  O exportador lê findings já salvos e gera JSON para `reptor finding`.
- O JSON nativo conserva a estrutura anterior e ganha o identificador
  `4nub15.findings/v1`. Campos opcionais continuam compatíveis com
  arquivos de run antigos.
- O guia `docs/relatorios.md` descreve o fluxo de escolha do design e
  importação. O stash criado antes do pull ainda guarda a primeira
  implementação e o handoff anterior.
- A CLI salva `findings.json` para cada scan concluído, inclusive com um só
  agente. `anubis report` e `anubis view` aceitam esse arquivo, um
  `graph.json` ou o diretório que os contém. O viewer mostra uma tabela
  de findings no terminal.
- `anubis evidence` vincula um arquivo coletado pelo operador a um finding,
  por nome, tamanho e SHA-256, e grava uma nova cópia do relatório.
  `anubis view --html` gera um documento HTML local com os findings e as
  referências de evidência. O registro manual preserva o status do finding.
- `anubis review` registra uma decisão manual com justificativa e horário
  em uma nova cópia do relatório. As decisões aparecem em JSON, Markdown,
  PDF, SARIF e HTML.
- A suíte focada de relatórios e visualização passou com 22 testes,
  incluindo a atualização do mapa após mudança no snapshot.
- `anubis review-prompt` gera texto de revisão para copiar em uma sessão
  autenticada do Claude Code ou do Codex.
- O runner agora aceita `--llm api|codex|claude`. Os backends de assinatura
  reutilizam o login dos CLIs oficiais, sem importar tokens para o ANUBIS, e
  convertem a decisão do modelo para o contrato existente de tool-calling.
- As ferramentas internas dos CLIs ficam desligadas: Codex/Claude decidem a
  próxima chamada, mas sandbox, escopo, approvals e execução continuam sob o
  controle do ANUBIS. Os smoke tests reais confirmaram `finish` estruturado nos
  dois provedores; a suíte completa passou com 174 testes.
- A Fase 6 agora inclui modos quick/balanced/deep, recorte Git fail-closed,
  MCP stdio/HTTP/SSE com opt-in, allowlist, timeout e limite de payload, além de
  ingestão Nuclei/BBOT/Semgrep/SARIF com IDs determinísticos e deduplicação.

## Pendências

- Medir latência e consumo de contexto dos CLIs de assinatura em scans longos.
  O Codex CLI carrega seu próprio contexto de agente, portanto tem overhead
  maior que uma chamada direta de API. Para escala/Cloud, manter API como
  backend padrão e tratar assinatura como opção self-hosted.
- Validar a importação em uma instância real do SysReptor com o design
  que será usado no MVP. A entrega atual gera arquivo e a importação
  continua no `reptor`, sem upload direto nem seleção de design na CLI.
- O mapa de agentes está disponível em `anubis view <run> --live`. Ele
  acompanha os snapshots do grafo pelo terminal. A frequência dos snapshots
  continua definida pelo runner, e o mapa no navegador segue no roadmap.
- A associação de evidências é feita pelo operador em arquivos já coletados.
- A plataforma Cloud/PTaaS segue no roadmap, incluindo multi-tenancy,
  RBAC, agendamento e API.

## Plano executivo para fechar o MVP

Objetivo: entregar um scan autorizado reproduzível de ponta a ponta, com
execução isolada, evidência vinculada, modos de CI e extensibilidade MCP. Um
item só pode ser marcado como concluído após teste automatizado e validação do
caminho real relevante; mocks isolados não bastam para os gates P0.

### P0 — execução real e fronteiras de segurança

- [ ] **Sandbox reproduzível:** finalizar a imagem Kali, fixar ferramentas
  essenciais e adicionar healthcheck/preflight do arsenal.
- [x] **Rede de execução (bootstrap):** criar a rede `anubis-egress` automaticamente,
  documentar a política e falhar com diagnóstico acionável quando Docker ou a
  imagem estiverem indisponíveis. A restrição por destino ainda depende do gate
  e será reforçada junto da política de egress.
- [x] **Configuração local:** carregar `.env` explicitamente e adicionar
  validação de configuração sem imprimir segredos.
- [ ] **Proxy de evidência:** rotear HTTP(S) do sandbox pelo mitmproxy, instalar
  a CA no container quando habilitado, preservar flows e ligar evidências aos
  findings sem associação manual frágil.
- [ ] **RoE efetiva:** a janela temporal já é validada; falta aplicar escopo
  também na camada de rede; parsing de comando continua sendo defesa adicional,
  não a fronteira principal.
- [ ] **Teste E2E:** subir um alvo de laboratório local, executar um scan real
  pelo Docker e comprovar teardown, escopo, evidência e relatório.

### P1 — toolset operacional e ciclo do finding

- [ ] Implementar `agent_browser`, `python_runtime`, editor de arquivo seguro,
  `finding_recorder`, `reporting`, `todo` e `wait_for_user` com schemas,
  permissões por papel e testes de boundary.
- [ ] Corrigir o lifecycle de `reporter` e `retester`, incluindo encerramento
  consistente via `agent_finish`, reteste reproducible/fixed/cannot-confirm e
  persistência no dual-graph.
- [ ] Promover notas e resultados importantes para o grafo; limitar payloads,
  concorrência e crescimento de contexto em scans longos.
- [ ] Medir latência, tokens e estabilidade de API/Codex/Claude em uma matriz
  single-agent e multiagente.

### P1 — Fase 6

- [x] Portar os commits `d54209c` e `1709e93` por subsistema, sem merge cego.
- [x] Entregar modos `quick`, `balanced`, `deep` e `diff` com comportamento
  validado, seleção de arquivos alterados e exit codes de CI estáveis.
- [x] Integrar cliente MCP stdio/HTTP/SSE com timeout, limites de payload,
  allowlist e fronteira de saída não confiável.
- [x] Integrar ingestão de Semgrep, Nuclei, SARIF e scanners externos com
  dedupe, proveniência e validação de schema.
- [ ] Adicionar workflow E2E opcional para Docker e fixtures determinísticas
  sem expor credenciais nem executar contra alvos externos.

### P2 — produto e operação

- [x] Comando `anubis doctor` para Docker, imagem, rede, CLIs de assinatura,
  mitmproxy e configuração, sem efeitos colaterais nem exposição de segredos.
- [ ] Estender `anubis doctor` com inspeção profunda e versionada das ferramentas
  do arsenal dentro da imagem.
- [ ] Viewer web local somente leitura com timeline de agentes, cobertura,
  findings e referências de evidência.
- [ ] Telemetria local opt-in, logs estruturados, redaction de segredos e
  correlação por run/agent/tool-call.
- [ ] Guia de instalação, quickstart de laboratório, troubleshooting, política
  de release e pacote versionado.
- [ ] Validar importação real no SysReptor e documentar o design suportado.

### Fase 7 — somente depois dos gates do MVP

- [ ] API REST, persistência PostgreSQL, multi-tenancy, RBAC, scheduling,
  cofre de credenciais, dashboard e trilha de auditoria da plataforma PTaaS.

## Gates obrigatórios de qualidade

- Ruff, mypy estrito, Bandit e suíte pytest verdes (174 testes em
  `feat/elite-mvp-phase6`).
- Testes negativos para bypass de escopo, autorização expirada, timeout,
  payload inválido, prompt injection em tool output e falha parcial de teardown.
- Nenhum segredo em logs, exceptions, relatórios, snapshots ou fixtures.
- Todo finding verificado deve apontar para PoC/evidência reproduzível; ausência
  de evidência mantém o finding como não verificado.
- Mudanças em sandbox, proxy ou rede exigem teste de integração real e caminho
  de cleanup idempotente.
- `master` só recebe blocos pequenos, revisáveis e com handoff atualizado.
