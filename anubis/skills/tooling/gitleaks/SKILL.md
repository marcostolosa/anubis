---
name: gitleaks
description: "Deteccao de segredos em codigo e no historico git com o gitleaks: chaves, tokens e credenciais expostas, com regras custom, redaction, baseline e relatorio JSON/SARIF."
license: Apache-2.0
metadata:
  author: anubis
  category: secrets
---

# Playbook CLI do gitleaks

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando eu tenho acesso ao codigo (teste white-box autorizado, repo do alvo, dump
de filesystem) e quero achar segredo vazado: chave de API, token, senha hardcoded,
chave privada, string de conexao. O diferencial do gitleaks em relacao a um grep
e varrer tambem o historico git: um segredo apagado no commit de hoje continua
vivo no commit de ontem, e e exatamente nesse ponto cego que ele brilha.

Puxo essa skill para:
- Varrer um diretorio solto como filesystem (sem historico git).
- Varrer o repositorio inteiro incluindo todo o historico de commits.
- Delimitar um range de commits (ex.: so o que mudou em um PR ou desde uma tag).
- Aplicar regras custom do engajamento e suprimir ruido conhecido via baseline.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- gitleaks instalado (`gitleaks version`). Para varrer historico, o diretorio
  precisa ser um repo git de verdade (`.git/` presente); caso contrario use o modo
  de diretorio.

## Procedimento
Docs oficiais:
- https://github.com/gitleaks/gitleaks

Sintaxe canonica:
`gitleaks <detect|dir|git> [flags]`

Entendendo os modos: `git` varre o historico de commits do repo; `dir` (tambem
grafado como `detect --no-git`) trata o caminho como arquivos soltos, sem olhar
historico. A escolha muda o que voce enxerga: use `git` para pegar segredo que ja
foi removido do codigo atual, e `dir`/`--no-git` quando nao ha historico util ou
voce so quer o estado presente dos arquivos.

Flags de alto sinal:
- `--source <path>` / `-s <path>` alvo a varrer.
- `--no-git` trata o alvo como diretorio simples (ignora o historico git).
- `-f <fmt>` / `--report-format <fmt>` formato do relatorio (json, sarif, csv).
- `-r <file>` / `--report-path <file>` caminho de saida do relatorio.
- `--redact` oculta o valor do segredo na saida e no relatorio (pode receber um
  percentual, ex.: `--redact=100`, para controlar quanto do valor some).
- `-c <file>` / `--config <file>` arquivo de regras custom (TOML).
- `--log-opts <git>` passa opcoes direto para o `git log` e limita o range
  (ex.: `--log-opts="--since=2024-01-01"` ou um range `commitA..commitB`).
- `-b <file>` / `--baseline-path <file>` ignora achados ja presentes em um
  relatorio anterior: suprime ruido conhecido e mostra so o que e novo.
- `--gitleaks-ignore-path <path>` aponta o arquivo `.gitleaksignore` com os
  fingerprints a ignorar (falsos positivos ja triados).
- `--exit-code <n>` define o codigo de saida quando ha vazamento (util em
  pipeline para decidir pass/fail).
- `--max-target-megabytes <n>` pula arquivos acima do tamanho (evita binarios
  gigantes que so queimam budget).
- `-v` / `--verbose` imprime cada achado na tela durante a varredura.

Baseline seguro para agente em automacao:
`gitleaks detect --source /workspace --no-git --redact -f json -r gitleaks.json`

Padroes comuns:
- Diretorio (sem git): `gitleaks detect --source /workspace --no-git --redact -f json -r gitleaks.json`
- Historico git completo: `gitleaks detect --source /repo --redact -f json -r gitleaks_git.json`
- Range de commits (so o novo): `gitleaks detect --source /repo --redact --log-opts="origin/main..HEAD" -f json -r gitleaks_diff.json`
- Com regras custom do engajamento: `gitleaks detect --source /repo -c regras.toml --redact -f json -r gitleaks_custom.json`
- Segundo passe suprimindo ruido ja triado: `gitleaks detect --source /repo -b gitleaks.json --redact -f json -r gitleaks_novos.json`

Regras de uso:
- Sempre `--redact` por padrao, para nao jogar o segredo na transcricao nem no
  relatorio. O que importa reportar e o tipo, o local e a validade, nao o valor.
- Correlacione cada achado com arquivo, linha e commit; depois confirme se o
  segredo ainda e valido/ativo (um achado de historico pode ja estar rotacionado).
- O gitleaks acha pelo padrao e entropia, entao gera falso positivo: triagem antes
  de reportar, e registre os FPs no `.gitleaksignore` para o proximo passe limpar.
- Rode junto com o trufflehog: o gitleaks e forte em historico git e regras, o
  trufflehog confirma se a credencial esta ativa (verified). Cobertura
  complementar, nao redundante.
- Para historico grande, delimite com `--log-opts` e pule binarios com
  `--max-target-megabytes` para manter o budget sob controle.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta (`gitleaks version`),
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``), com
  arquivo, linha, commit e regra que disparou.

## Saída esperada
Lista de segredos candidatos com arquivo, linha, commit e regra, com o valor
redacted, registrada como findings para triagem e validacao (checar se o segredo
esta ativo) e recomendacao de rotacao para os confirmados.
