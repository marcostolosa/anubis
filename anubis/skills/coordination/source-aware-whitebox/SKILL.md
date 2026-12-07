---
name: source-aware-whitebox
description: Playbook de coordenacao para teste white-box com codigo-fonte - triagem estatica por familia de ferramenta, priorizacao dos caminhos de risco e validacao dinamica obrigatoria antes de reportar.
license: Apache-2.0
metadata:
  author: anubis
  category: orchestration
---

# Coordenação white-box source-aware

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o código-fonte do repositório está na mão e você precisa coordenar a
avaliação white-box, casando a triagem source-aware com a validação dinâmica. Tendo
a fonte, o ferramental source-aware é o esperado por padrão.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A meta é esticar a cobertura white-box: use a triagem estática para ranquear o que
vale explorar primeiro e depois confirme cada hipótese com validação dinâmica.
Finding estático é hipótese até ser provado em runtime.

### Fluxo recomendado

1. Monte um mapa rápido do código antes do mergulho, com ao menos uma passada
   estrutural de AST (`sg` ou `tree-sitter`) escopada nos caminhos relevantes.
   - Para a baseline do `sg`, derive o `sg-targets.txt` primeiro do escopo do
     `opengrep.json` (`paths.scanned`, com fallback para os `results[].path`
     únicos) e rode `xargs ... sg run` sobre essa lista.
   - Só caia para heurística de caminho quando o escopo do opengrep não estiver
     disponível.
2. Rode a triagem estática de primeira passada para ranquear os caminhos de alto
   risco.
3. Use o resultado da triagem para priorizar quais PoCs validar dinamicamente.
4. Mantenha tudo guiado por evidência: nada vira relatório sem validação.

### Stack de triagem source-aware

- `opengrep`: triagem rápida com foco em segurança e scans de padrão customizados
- `ast-grep` (`sg`): caça estrutural de padrão e mapeamento direcionado do repo
- `tree-sitter`: parsing com consciência de sintaxe para extração de símbolos e rotas
- `gitleaks` + `trufflehog`: detecção de secret complementar (working tree e histórico)
- `trivy fs`: dependência, misconfiguration, licença e secret

Meta de cobertura por repositório:
- uma passada de `opengrep`
- uma passada estrutural de AST (`sg` e/ou `tree-sitter`)
- uma passada de secrets (`gitleaks` e/ou `trufflehog`)
- uma passada de `trivy fs`

### Delegação para agentes

- Mantenha os agentes filhos especializados por vulnerabilidade/componente, como de praxe.
- Em subtarefas pesadas em código-fonte, prefira criar filhos com a skill `source_aware_sast`.
- Use os findings de código para moldar payloads e a escolha de endpoints no teste dinâmico.

### Guardrails de validação

- Finding estático é hipótese até ser validado.
- Evidência de exploração dinâmica segue obrigatória antes de reportar vulnerabilidade.
- Saída de scanner concisa, deduplicada e mapeada para locais concretos do código.

## Evidência a capturar
- Plano de tarefas com papel e objetivo de cada um,
- Resultado consolidado por worker,
- Estado final do ``exploration_graph`` e do coverage ledger.

## Saída esperada
Cobertura fechada ou justificada, com handoff explícito para a próxima rodada.
