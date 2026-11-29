---
name: ast-grep
description: "Busca e reescrita estrutural de codigo por AST com o ast-grep, para padroes de vulnerabilidade multi-linguagem e regras custom."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do ast-grep

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Procurar padroes de codigo inseguro (sinks, usos perigosos de API) por estrutura e nao por regex, em varias linguagens.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://ast-grep.github.io/
- https://github.com/ast-grep/ast-grep

Sintaxe canonica:
`ast-grep <run|scan> [flags] <path>`

Flags de alto sinal:
- `run -p <padrao> busca por padrao`
- `-l <lang> linguagem (js,ts,py,go,java,...)`
- `--rewrite <novo> reescreve a ocorrencia`
- `--json saida JSON`
- `scan -r <rule.yaml> roda regras de um arquivo`
- `-A/-B <n> contexto de linhas`

Baseline seguro para agente em automacao:
`ast-grep run -p 'eval($A)' -l js --json /workspace`

Padroes comuns:
- Sink de execucao em JS: `ast-grep run -p 'eval($A)' -l js --json /workspace`
- Comando shell em Python: `ast-grep run -p 'subprocess.$M($CMD, shell=True)' -l py --json /workspace`
- Regras de um arquivo: `ast-grep scan -r rules/sinks.yaml --json /workspace`

Regras de uso:
- Prefira padroes estruturais a regex para reduzir falso positivo.
- Use `--json` para alimentar a triagem; confirme o fluxo ate a fonte.
- Escreva regras em YAML (`scan -r`) para padroes reutilizaveis do projeto.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Ocorrencias de padroes inseguros com arquivo/linha, registradas como pontos de interesse para analise de fluxo.
