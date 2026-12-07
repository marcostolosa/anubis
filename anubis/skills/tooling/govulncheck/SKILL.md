---
name: govulncheck
description: "Analise de vulnerabilidades conhecidas em codigo e binarios Go com o govulncheck, que cruza o uso REAL de simbolos com o banco de vulnerabilidades oficial do Go para dizer o que e de fato alcancavel, nao so o que esta presente."
license: Apache-2.0
metadata:
  author: anubis
  category: sast
---

# Playbook CLI do govulncheck

> Uso autorizado apenas. Nada aqui vale fora do escopo e das Regras de Engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo = para na hora.

## Quando usar
Use quando tiver um projeto ou binario Go in-scope e precisar saber se ele chama de fato
funcoes afetadas por vulnerabilidade conhecida. O diferencial do govulncheck e esse:
ele nao se contenta em ver que a dependencia vulneravel esta no `go.mod`, ele faz
analise de alcancabilidade e so aponta a vuln quando o simbolo afetado e realmente
chamado pelo codigo. Isso corta drasticamente o ruido tipico de scanner de dependencia
e entrega um resultado muito mais acionavel.

Momentos tipicos: revisao white-box de um servico Go, triagem de um binario compilado
entregue pelo cliente quando nao se tem o fonte, ou priorizacao de patch quando a lista
de CVE do SCA generico veio inflada demais.

## Pré-requisitos / escopo
- Escopo e autorizacao validos em ``anubis.guard.scope``. O alvo precisa estar in-scope
  antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP (o govulncheck
  consulta o banco de vulns do Go em vuln.go.dev por padrao).
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- Para analise de fonte, o modulo precisa compilar: tenha o toolchain Go correto e as
  dependencias resolvidas (`go mod download`), senao a analise de alcancabilidade falha.

## Procedimento
Docs oficiais:
- https://go.dev/doc/tutorial/govulncheck
- https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck

Sintaxe canonica:
`govulncheck [flags] <pacote|./...>`

Flags de alto sinal:
- `./...` varre o modulo inteiro a partir do diretorio corrente.
- `-json` emite saida JSON em stream, apropriada para parsing e ingestao no grafo.
- `-mode <source|binary>` escolhe entre analisar o codigo-fonte (padrao, com
  alcancabilidade por simbolo) ou um binario ja compilado.
- `-scan <symbol|package|module>` ajusta a granularidade da analise; `symbol` e o mais
  preciso e padrao no modo source, `module` e o mais rapido e grosseiro.
- `-test` inclui o codigo de teste na analise.
- `-C <dir>` roda em outro diretorio de modulo sem precisar de `cd`.
- `-show <verbose>` detalha a saida de texto (nao JSON) com mais contexto da chamada.

Baseline seguro para agente em automacao:
`govulncheck -json ./... > govulncheck.json`

Padroes comuns:
- Codigo-fonte do modulo inteiro: `govulncheck -json ./... > govulncheck.json`
- Binario compilado (sem fonte): `govulncheck -mode binary -json ./app > govulncheck_bin.json`
- Rodando em outro diretorio: `govulncheck -C /caminho/do/modulo -json ./... > govulncheck.json`
- Incluindo testes: `govulncheck -test -json ./... > govulncheck_test.json`

Como ler o resultado (o ponto do govulncheck):
- O JSON diferencia vuln "chamada" (ha caminho de chamada ate o simbolo afetado) de vuln
  apenas "presente" (o modulo esta no grafo de dependencia mas o simbolo nunca e
  alcancado). Priorize sempre as chamadas: sao as que o atacante consegue acionar.
- O modo `binary` nao tem o fonte, entao a precisao de alcancabilidade por simbolo cai;
  trate o resultado dele como "possivelmente alcancavel" e confirme no fonte quando
  possivel.

Regras de uso:
- Rode de dentro do diretorio do modulo (onde esta o `go.mod`) ou use `-C`.
- Priorize vulns em que o simbolo afetado e de fato chamado; sao as mais acionaveis e as
  que justificam urgencia no relatorio.
- Cruze a versao do modulo com o fix disponivel (o campo de versao corrigida vem no
  resultado) antes de reportar, para ja entregar a recomendacao de upgrade.
- Se a analise de fonte falhar por erro de compilacao, resolva as dependencias ou caia
  para o modo `binary` e anote a limitacao.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta junto do comando exato que a gerou.
- Timestamp e versao da ferramenta, mais a data do banco de vulns consultado.
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de vulnerabilidades Go efetivamente alcancaveis, com o modulo e o simbolo afetado
e a versao corrigida, separando o que e chamado do que esta apenas presente, registrada
como findings priorizados.
