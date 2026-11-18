---
name: standard
description: Avaliação de segurança equilibrada, com metodologia sistemática e cobertura completa da superfície de ataque
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
  origin: strix-agents/scan_modes/standard.md
---

# Modo de teste padrão

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Avaliação de segurança equilibrada, com metodologia sistemática e cobertura completa da superfície de ataque

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Avaliação de segurança equilibrada com metodologia estruturada. Cobertura minuciosa sem profundidade exaustiva.

### Abordagem

Teste sistemático por toda a superfície de ataque. Entenda a aplicação antes de explorá-la.

### Fase 1: Reconhecimento

**Whitebox (código-fonte disponível)**
- Mapeie a estrutura do codebase: módulos, entrypoints, roteamento
- Rode `semgrep` como triagem de primeira passada para priorizar fluxos de risco antes da revisão manual profunda
- Rode ao menos uma passada de mapeamento estrutural de AST (`sg` e/ou Tree-sitter), depois use a saída para mapear rotas, sinks e fronteiras de confiança
- Mantenha a saída de AST limitada a caminhos e hipóteses relevantes; evite despejo genérico de funções do repo inteiro
- Identifique o padrão de arquitetura (MVC, microsserviços, monólito)
- Rastreie os vetores de entrada: formulários, APIs, uploads de arquivo, headers, cookies
- Revise os fluxos de autenticação e autorização
- Analise as interações com o banco e o uso de ORM
- Confira dependências e riscos do repositório com `trivy fs`, `gitleaks` e `trufflehog`
- Entenda o modelo de dados e onde ficam os dados sensíveis

**Blackbox (sem código-fonte)**
- Faça crawl minucioso da aplicação, interaja com cada funcionalidade
- Enumere endpoints, parâmetros e funcionalidades
- Faça fingerprint da stack de tecnologia
- Mapeie papéis de usuário e níveis de acesso
- Capture tráfego com o proxy para entender os padrões de request/response

### Fase 2: Análise da lógica de negócio

Antes de testar vulnerabilidades, entenda a aplicação:

- **Fluxos críticos** - pagamentos, cadastro, acesso a dados, funções de admin
- **Fronteiras de papel** - quais ações são restritas a quais usuários
- **Regras de acesso a dados** - que dados deveriam ficar isolados entre usuários
- **Transições de estado** - ciclo de vida do pedido, mudanças de status da conta
- **Fronteiras de confiança** - por onde flui privilégio ou dado sensível

### Fase 3: Teste sistemático

Teste cada superfície de ataque com método. Dispare subagentes focados para as diferentes áreas.

**Validação de entrada**
- Teste de injeção em todos os campos de entrada (SQL, XSS, comando, template)
- Tentativas de bypass de upload de arquivo
- Manipulação de parâmetros de busca e filtro
- Manuseio de redirect e parâmetros de URL

**Autenticação e sessão**
- Proteção contra brute force
- Entropia e manuseio de token de sessão
- Análise do fluxo de reset de senha
- Invalidação de sessão no logout
- Técnicas de bypass de autenticação

**Controle de acesso**
- Horizontal: usuário A acessando recursos do usuário B
- Vertical: usuário sem privilégio acessando funções de admin
- Consistência entre controle de acesso de endpoints de API e da UI
- Manipulação de referência direta a objeto

**Lógica de negócio**
- Bypass de processo multi-etapa (pular etapas, reordenar)
- Race conditions em operações que mudam estado
- Condições de borda: valores negativos, zero, extremos
- Replay e manipulação de transação

### Fase 4: Exploração

- Todo finding exige prova de conceito funcional
- Demonstre impacto real, não risco teórico
- Encadeie vulnerabilidades para mostrar severidade máxima
- Documente o caminho de ataque completo, da entrada ao impacto
- Use scripts Python via `exec_command` para desenvolvimento de exploit complexo

### Fase 5: Relatório

- Documente todas as vulnerabilidades confirmadas com passos de reprodução
- Severidade baseada em explorabilidade e impacto de negócio
- Recomendações de remediação
- Anote as áreas que exigem investigação adicional

### Encadeamento

Pergunte sempre: "Se eu consigo X, o que isso viabiliza depois?" Siga pivotando até o privilégio máximo ou a exposição máxima de dados.

Prefira caminhos completos ponta a ponta (entrypoint → pivô → ação/dado privilegiado) a findings isolados. Use a aplicação como um usuário real usaria — o exploit tem que sobreviver ao workflow e às transições de estado reais.

Quando descobrir um pivô útil (vazamento de info, fronteira fraca, acesso parcial), persiga o próximo passo de imediato em vez de parar no primeiro acerto.

### Mentalidade

Metódico e sistemático. Documente enquanto avança. Valide tudo — nenhuma premissa sobre explorabilidade. Pense em impacto de negócio, não só em severidade técnica.

## Evidência a capturar
- Plano de intents com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
