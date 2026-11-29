---
name: gitleaks
description: "Deteccao de segredos em codigo e historico git com o gitleaks, com regras, redaction e relatorio JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: secrets
---

# Playbook CLI do gitleaks

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Varrer repositorios, diretorios ou historico git a procura de chaves, tokens e credenciais expostas (teste white-box autorizado).

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/gitleaks/gitleaks

Sintaxe canonica:
`gitleaks <detect|dir|git> [flags]`

Flags de alto sinal:
- `--source <path> alvo`
- `--no-git trata como diretorio simples`
- `-f <fmt> formato do relatorio (json/sarif/csv)`
- `-r <file> caminho do relatorio`
- `--redact oculta o valor do segredo na saida`
- `-c <file> config de regras custom`
- `--log-opts <git> limita o range git`
- `-v verbose`

Baseline seguro para agente em automacao:
`gitleaks detect --source /workspace --no-git --redact -f json -r gitleaks.json`

Padroes comuns:
- Diretorio: `gitleaks detect --source /workspace --no-git --redact -f json -r gitleaks.json`
- Historico git completo: `gitleaks detect --source /repo --redact -f json -r gitleaks_git.json`

Regras de uso:
- Use `--redact` para nao vazar o segredo na transcricao/relatorio.
- Correlacione cada achado com o arquivo e a linha; confirme se o segredo e valido/ativo.
- Rode junto com o trufflehog para cobertura complementar.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de segredos candidatos com arquivo, linha e regra, redacted, registrada como findings para triagem/validacao.
