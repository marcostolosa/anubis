---
name: bandit
description: "Analise estatica de seguranca para codigo Python com o bandit, com niveis de severidade/confianca e relatorio JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do bandit

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Encontrar padroes inseguros em codigo Python (injecao, deserializacao, uso de subprocess/eval, cripto fraca) em teste white-box.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://bandit.readthedocs.io/
- https://github.com/PyCQA/bandit

Sintaxe canonica:
`bandit -r <path> [flags]`

Flags de alto sinal:
- `-r <path> recursivo`
- `-f <json|sarif|txt> formato`
- `-o <file> saida`
- `-ll so severidade media+ (repita -l)`
- `-ii so confianca media+`
- `-x <dirs> exclui caminhos`
- `-s <IDs> pula testes`
- `-c <file> config`

Baseline seguro para agente em automacao:
`bandit -r /workspace -f json -o bandit.json -ll -ii`

Padroes comuns:
- Scan padrao: `bandit -r /workspace -f json -o bandit.json -ll`
- Excluindo testes/venv: `bandit -r /workspace -x /workspace/tests,/workspace/.venv -f json -o bandit.json -ll`

Regras de uso:
- Use `-ll -ii` para cortar ruido de baixa severidade/confianca.
- Valide cada achado no codigo antes de reportar (bandit tem falso positivo).
- Combine com opengrep para cobertura de regras mais ampla.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de issues de seguranca Python com arquivo, linha, severidade e confianca, registrada como findings.
