---
name: source-aware-whitebox
description: Playbook de coordenação para teste white-box source-aware, com triagem estática e validação dinâmica
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
  origin: strix-agents/coordination/source_aware_whitebox.md
---

# Coordenação white-box source-aware

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Playbook de coordenação para teste white-box source-aware, com triagem estática e validação dinâmica

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use este playbook de coordenação quando o código-fonte do repositório estiver disponível.

### Objetivo

Aumentar a cobertura white-box combinando triagem source-aware com validação dinâmica. Ferramental source-aware é o esperado por padrão quando há código-fonte.

### Workflow recomendado

1. Monte um mapa rápido do código antes da exploração profunda, incluindo ao menos uma passada estrutural de AST (`sg` ou `tree-sitter`) escopada nos caminhos relevantes.
   - Para a baseline do `sg`, derive o `sg-targets.txt` primeiro do escopo do `semgrep.json` (`paths.scanned`, com fallback para os `results[].path` únicos) e rode `xargs ... sg run` sobre essa lista.
   - Só caia para heurística de caminho quando o escopo do semgrep não estiver disponível.
2. Rode triagem estática de primeira passada para ranquear os caminhos de alto risco.
3. Use a saída da triagem para priorizar a validação dinâmica de PoC.
4. Mantenha os findings guiados por evidência: nada de relatório sem validação.

### Stack de triagem source-aware

- `semgrep`: triagem rápida com foco em segurança e scans de padrão customizados
- `ast-grep` (`sg`): caça estrutural de padrões e mapeamento direcionado do repo
- `tree-sitter`: suporte a parsing com consciência de sintaxe para extração de símbolos e rotas
- `gitleaks` + `trufflehog`: detecção de secret complementar (cobertura de working tree e de histórico)
- `trivy fs`: checagens de dependência, misconfiguration, licença e secret

Meta de cobertura por repositório:
- uma passada de `semgrep`
- uma passada estrutural de AST (`sg` e/ou `tree-sitter`)
- uma passada de secrets (`gitleaks` e/ou `trufflehog`)
- uma passada de `trivy fs`

### Orientação de delegação para agentes

- Mantenha os agentes filhos especializados por vulnerabilidade/componente, como de praxe.
- Em subtarefas com muito código-fonte, prefira criar agentes filhos com a skill `source_aware_sast`.
- Use os findings de código para moldar payloads e a escolha de endpoints no teste dinâmico.

### Guardrails de validação

- Findings estáticos são hipóteses até serem validados.
- Evidência de exploração dinâmica continua obrigatória antes de reportar vulnerabilidade.
- Mantenha a saída de scanner concisa, deduplicada e mapeada para locais concretos do código.

## Evidência a capturar
- Plano de intents com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
