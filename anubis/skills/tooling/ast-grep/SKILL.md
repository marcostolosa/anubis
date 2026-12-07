---
name: ast-grep
description: "Busca e reescrita estrutural de codigo por AST com o ast-grep: caca a padroes de vulnerabilidade multi-linguagem, sinks e usos perigosos de API, com regras custom em YAML."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do ast-grep

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando eu quero achar codigo inseguro pela estrutura da arvore sintatica (AST), e
nao por regex quebradico. Regex nao entende aninhamento, quebra de linha nem
reordenacao de argumentos; o ast-grep casa o formato real da expressao, entao
`eval(x)` e achado mesmo que esteja em varias linhas ou com espacamento diferente.

Casos tipicos em que eu puxo essa skill:
- Mapear sinks de execucao, injecao ou desserializacao num codigo-fonte que eu
  tenho (teste white-box autorizado, revisao de repo do alvo, triagem de dump).
- Varrer uma base multi-linguagem de uma vez (JS, TS, Python, Go, Java, Rust, C,
  entre outras suportadas pelo tree-sitter).
- Transformar achados em regras reutilizaveis do engajamento, versionadas junto
  com o projeto, para rodar sempre igual.
- Reescrever em massa um padrao (ex.: trocar uma chamada insegura por uma segura)
  quando a correcao faz parte do escopo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- ast-grep instalado e acessivel (`ast-grep --version`; o binario tambem atende
  pelo alias `sg` em algumas distribuicoes). Isso aqui e analise estatica local:
  nao toca na rede nem no alvo em producao, so le arquivos que eu ja tenho.

## Procedimento
Docs oficiais:
- https://ast-grep.github.io/
- https://github.com/ast-grep/ast-grep

Sintaxe canonica:
`ast-grep <run|scan> [flags] <path>`

Dois modos, duas finalidades. `run` e para busca/reescrita pontual por um padrao
na linha de comando. `scan` e para rodar um conjunto de regras em YAML (uma ou
varias), ideal para padroes recorrentes do projeto.

Flags de alto sinal:
- `run -p <padrao>` busca pelo padrao informado (sintaxe de codigo, nao regex).
- `-l <lang>` define a linguagem (js, ts, tsx, py, go, java, rust, c, cpp, ...).
- `--rewrite <novo>` substitui a ocorrencia casada pelo trecho informado.
- `-U` / `--update-all` aplica as reescritas no disco sem perguntar (sem isso o
  ast-grep so mostra o diff). So use com `--rewrite` e dentro do escopo.
- `--json` emite JSON para a triagem; aceita modo (`--json=stream` para fluxo
  linha a linha, util em pipeline de agente; `--json=pretty` para leitura humana).
- `-A <n>` / `-B <n>` / `-C <n>` mostram n linhas depois, antes ou nos dois lados
  (contexto ao redor do match).
- `scan -r <rule.yaml>` roda as regras de um arquivo YAML.
- `scan --inline-rules '<yaml>'` roda uma regra passada direto na linha, sem criar
  arquivo (bom para teste rapido de uma regra antes de versionar).
- `-c <sgconfig.yml>` aponta para o config do projeto (define pastas de regras e
  utils reutilizaveis).
- `--globs '<glob>'` inclui/exclui arquivos (ex.: `--globs '!**/test/**'` para
  nao poluir com teste).
- `--debug-query` imprime como o ast-grep interpretou o padrao; e o jeito certo
  de descobrir por que um padrao nao casou, em vez de ficar no chute.

Metavariaveis do padrao (o que de fato da poder ao ast-grep):
- `$A`, `$NOME` casam um unico no (uma expressao, um argumento). O mesmo nome
  repetido forca igualdade: `$A == $A` so casa quando os dois lados sao iguais.
- `$$$` casa zero ou mais nos (lista variavel de argumentos), ex.:
  `console.log($$$ARGS)` pega qualquer numero de argumentos.

Baseline seguro para agente em automacao:
`ast-grep run -p 'eval($A)' -l js --json /workspace`

Padroes comuns:
- Sink de execucao em JS: `ast-grep run -p 'eval($A)' -l js --json /workspace`
- Comando shell em Python: `ast-grep run -p 'subprocess.$M($CMD, shell=True)' -l py --json /workspace`
- Query SQL concatenada (indicio de SQLi) em Python: `ast-grep run -p 'cursor.execute($SQL + $X)' -l py --json /workspace`
- document.write / innerHTML com dado dinamico (indicio de XSS) em JS: `ast-grep run -p '$EL.innerHTML = $X' -l js --json /workspace`
- Regras de um arquivo: `ast-grep scan -r rules/sinks.yaml --json /workspace`
- Teste rapido de regra sem arquivo: `ast-grep scan --inline-rules 'id: eval-sink\nlanguage: js\nrule: {pattern: eval($A)}' /workspace`

Esqueleto de uma regra YAML (`scan -r`), para padroes reutilizaveis do projeto:
```
id: py-subprocess-shell-true
language: python
severity: warning
message: subprocess com shell=True permite injecao de comando
rule:
  pattern: subprocess.$M($CMD, shell=True)
```

Regras de uso:
- Prefira padroes estruturais a regex: menos falso positivo e menos falso negativo
  porque o match acompanha a sintaxe, nao o texto literal.
- Achou o sink, nao pare ali: confirme o fluxo da fonte (entrada do usuario) ate o
  sink antes de classificar como vulneravel. Sink sozinho e ponto de interesse,
  nao finding fechado.
- Use `--json` (ou `--json=stream`) para alimentar a triagem automatizada e
  manter o comando exato junto do resultado.
- Comece restringindo por linguagem (`-l`) e por pasta/glob para nao estourar o
  budget em codigo irrelevante (dependencias, build, testes).
- Antes de reescrever em massa, rode sem `-U` e revise o diff; `-U` grava no disco.
- Quando um padrao nao casar o que voce esperava, use `--debug-query` em vez de
  reescrever o padrao no escuro.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou (incluindo o padrao e
  a linguagem usados),
- Timestamp e versao da ferramenta (`ast-grep --version`),
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``), com
  arquivo e linha de cada ocorrencia.

## Saída esperada
Ocorrencias de padroes inseguros com arquivo, linha e trecho casado, registradas
como pontos de interesse para a analise de fluxo (fonte ate sink) e, quando a
correcao estiver no escopo, o diff da reescrita proposta.
