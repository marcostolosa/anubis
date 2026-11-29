---
name: govulncheck
description: "Analise de vulnerabilidades conhecidas em codigo e binarios Go com o govulncheck, cruzando o uso real com o banco de vulns da Go."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do govulncheck

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Verificar se um projeto ou binario Go in-scope usa funcoes afetadas por vulnerabilidades conhecidas (nao so se a dependencia esta presente).

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://go.dev/doc/tutorial/govulncheck
- https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck

Sintaxe canonica:
`govulncheck [flags] <pacote|./...>`

Flags de alto sinal:
- `./... todo o modulo`
- `-json saida JSON`
- `-mode <source|binary> fonte ou binario compilado`
- `-scan <symbol|package|module> granularidade`
- `-test inclui codigo de teste`
- `-C <dir> roda em outro diretorio de modulo`

Baseline seguro para agente em automacao:
`govulncheck -json ./... > govulncheck.json`

Padroes comuns:
- Codigo-fonte do modulo: `govulncheck -json ./... > govulncheck.json`
- Binario compilado: `govulncheck -mode binary -json ./app > govulncheck_bin.json`

Regras de uso:
- Rode dentro do diretorio do modulo (com go.mod) ou use `-C`.
- Priorize vulns onde o simbolo afetado e realmente chamado (mais acionavel).
- Cruze a versao do modulo com o fix disponivel antes de reportar.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de vulnerabilidades Go efetivamente alcancaveis com modulo/simbolo afetado, registrada como findings priorizados.
