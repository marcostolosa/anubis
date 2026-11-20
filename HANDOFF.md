# Handoff técnico do 4NUB15

Contexto interno para o Claude e o Codex enquanto o repo estiver privado.
Na preparação do MVP público, mover as informações úteis para os guias
públicos e retirar este arquivo.

## Base do trabalho

- `master` foi atualizada até `744ad05`. O roadmap está em
  `INSTRUCTIONS.md` e o diagrama em `docs/arquitetura-anubis.html`.
- A CLI tem comandos de scan, listagem de skills e exportação de relatórios.
  O runner tem modos com um agente ou vários, gateway LiteLLM, sandbox
  Docker e grafo de estado salvo em JSON no modo multiagente.
- Já existem loader de skills, regras de autorização, budgets, controle
  de repetição e controle de destinos. A existência desses controles no
  código não comprova isolamento de rede nem aplicação da janela da RoE.
- A Fase 5 na `master` trouxe ordenação por severidade, helpers CVSS,
  comando `anubis report` e exportação JSON, CSV, Markdown, SARIF e PDF.
- A branch remota `origin/claude/phase-6-ci-mcp-f65f36` tem dois commits
  próprios até `1709e93`, com mudanças de CI, MCP e importação de
  resultados. Eles ainda não fazem parte da `master`.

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
  dois provedores; a suíte completa passou com 126 testes.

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
