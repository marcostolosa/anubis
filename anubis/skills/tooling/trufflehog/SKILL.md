---
name: trufflehog
description: "Caca a segredos verificados com o trufflehog em filesystem, git, GitHub e buckets, com verificacao ativa de credenciais e saida JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: secrets
---

# Playbook CLI do trufflehog

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Encontrar segredos e, quando possivel, confirmar que ainda estao ativos (verified) em codigo, historico git ou buckets autorizados.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/trufflesecurity/trufflehog

Sintaxe canonica:
`trufflehog <filesystem|git|github|s3> <alvo> [flags]`

Flags de alto sinal:
- `filesystem <path> alvo local`
- `git <uri> repositorio`
- `github --repo <url> repo remoto`
- `--only-verified so segredos confirmados ativos`
- `--json saida JSONL`
- `--no-update nao auto-atualiza`
- `--concurrency <n> paralelismo`
- `--results=verified,unknown filtra`

Baseline seguro para agente em automacao:
`trufflehog filesystem /workspace --only-verified --json --no-update > trufflehog.json`

Padroes comuns:
- Filesystem verificado: `trufflehog filesystem /workspace --only-verified --json > trufflehog.json`
- Historico git: `trufflehog git file:///repo --only-verified --json > trufflehog_git.json`

Regras de uso:
- Prefira `--only-verified` para reduzir falso positivo em entregaveis.
- Nunca exfiltre o segredo; registre o tipo, o local e o status de verificacao.
- Combine com gitleaks; recomende rotacao imediata dos segredos ativos.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Segredos (idealmente verified) com tipo, local e status, registrados como findings e recomendacao de rotacao.
