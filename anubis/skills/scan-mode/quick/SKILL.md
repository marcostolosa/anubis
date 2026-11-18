---
name: quick
description: Avaliação rápida com tempo limitado, mirando vulnerabilidades de alto impacto
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
  origin: strix-agents/scan_modes/quick.md
---

# Modo de teste rápido

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Avaliação rápida com tempo limitado, mirando vulnerabilidades de alto impacto

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Avaliação com tempo limitado focada em vulnerabilidades de alto impacto. Priorize amplitude sobre profundidade.

### Abordagem

Otimize para feedback rápido em problemas críticos de segurança. Pule a enumeração exaustiva em favor de teste direcionado nas superfícies de ataque de alto valor.

### Fase 1: Orientação rápida

**Whitebox (código-fonte disponível)**
- Foque nas mudanças recentes: git diffs, commits novos, arquivos modificados — é onde bugs frescos costumam estar
- Rode triagem estática rápida primeiro nos arquivos alterados (`semgrep`, depois consultas `sg` direcionadas)
- Rode ao menos uma passada leve de AST (`sg` ou Tree-sitter) para o mapeamento estrutural não ser pulado
- Mantenha os comandos de AST bem escopados em caminhos alterados ou de alto risco; evite despejo amplo de padrões no repo inteiro
- Rode checagens rápidas de secret e dependência (`gitleaks`, `trufflehog`, `trivy fs`) escopadas nas áreas alteradas quando possível
- Identifique padrões sensíveis à segurança no código alterado: checagens de auth, manuseio de entrada, consultas ao banco, operações de arquivo
- Rastreie a entrada do usuário pelos caminhos de código modificados
- Verifique se controles de segurança foram modificados ou contornados

**Blackbox (sem código-fonte)**
- Mapeie autenticação e fluxos críticos de usuário
- Identifique endpoints expostos e entrypoints
- Pule descoberta profunda de conteúdo — teste o que já está acessível

### Fase 2: Alvos de alto impacto

Teste na ordem de prioridade:

1. **Bypass de autenticação** - falhas de login, problemas de sessão, fraquezas de token
2. **Controle de acesso quebrado** - IDOR, escalada de privilégio, autorização ausente
3. **Execução remota de código** - injeção de comando, desserialização, SSTI
4. **Injeção de SQL** - endpoints de autenticação, busca, filtros
5. **SSRF** - parâmetros de URL, webhooks, integrações
6. **Secrets expostos** - credenciais hardcoded, chaves de API, arquivos de configuração

Pule em scans rápidos:
- Enumeração exaustiva de subdomínios
- Bruteforce completo de diretórios
- Information disclosure de baixa severidade
- Problemas teóricos sem PoC funcional

### Fase 3: Validação

- Confirme a explorabilidade com prova de conceito mínima
- Demonstre impacto real, não risco teórico
- Reporte findings imediatamente, conforme forem descobertos

### Encadeamento

Quando achar uma primitiva forte (fraqueza de auth, ponto de injeção, acesso interno), tente de imediato um pivô de alto impacto para demonstrar severidade máxima. Não pare num "talvez" de baixo contexto — transforme em uma sequência de exploit concreta que chegue a ação privilegiada ou dado sensível.

### Diretrizes operacionais

- Use a ferramenta de browser para teste manual rápido dos fluxos críticos
- Use o terminal para scans direcionados com presets rápidos (ex.: nuclei apenas com templates critical/high)
- Use o proxy para inspecionar tráfego nos endpoints-chave
- Pule fuzzing extensivo — use apenas payloads direcionados
- Crie subagentes só para tarefas paralelas de alta prioridade

### Mentalidade

Pense como um bug hunter com tempo limitado indo atrás de quick wins. Priorize amplitude sobre profundidade nas áreas críticas. Se algo parece explorável, valide rápido e siga. Não trave — se um vetor de ataque não rende resultado rápido, pivote.

## Evidência a capturar
- Plano de intents com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
