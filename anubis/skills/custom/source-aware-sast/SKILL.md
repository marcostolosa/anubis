---
name: source-aware-sast
description: Playbook pratico de SAST source-aware e AST com opengrep, ast-grep, gitleaks e trivy fs, convertendo sinal estatico em teste dinamico
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Source-Aware SAST Playbook

> So opere com autorizacao. Tudo aqui vale somente dentro do escopo/RoE carregado em
> ``anubis.guard``. Deu em alvo fora de escopo: pare na hora.

## Quando usar
Quando ha muito codigo-fonte na mao e o sinal estatico e estrutural deve guiar o teste
dinamico, nao ser o veredito final. O objetivo e usar o scanner para apontar onde olhar,
e nao para fechar o laudo: todo candidato relevante ainda passa por validacao dinamica
antes de virar finding.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Rode as ferramentas da raiz do repo e concentre as saidas num diretorio de artefatos
dedicado. Manter tudo num so lugar facilita cruzar as saidas depois e anexar evidencia:

```bash
mkdir -p /workspace/.source-aware
```

### Baseline de cobertura (recomendado)

Passe este baseline uma vez por repositorio, antes de estreitar o foco. Ele cobre as
quatro frentes de uma vez (padrao estatico, estrutura, segredos e dependencia) e deixa
um retrato do repo inteiro para comparar com os scans direcionados seguintes:

```bash
ART=/workspace/.source-aware
mkdir -p "$ART"

opengrep scan --config /opt/opengrep-rules --json --output "$ART/opengrep.json" --quiet .
# Build deterministic AST targets from opengrep scope (no hardcoded path guessing)
python3 - <<'PY'
import json
from pathlib import Path

art = Path("/workspace/.source-aware")
opengrep_json = art / "opengrep.json"
targets_file = art / "sg-targets.txt"

try:
    data = json.loads(opengrep_json.read_text(encoding="utf-8"))
except Exception:
    targets_file.write_text("", encoding="utf-8")
    raise

scanned = data.get("paths", {}).get("scanned") or []
if not scanned:
    scanned = sorted(
        {
            r.get("path")
            for r in data.get("results", [])
            if isinstance(r, dict) and isinstance(r.get("path"), str) and r.get("path")
        }
    )

bounded = scanned[:4000]
targets_file.write_text("".join(f"{p}\n" for p in bounded), encoding="utf-8")
print(f"sg-targets: {len(bounded)}")
PY
xargs -r -n 200 sg run --pattern '$F($$$ARGS)' --json=stream < "$ART/sg-targets.txt" \
  > "$ART/ast-grep.json" 2> "$ART/ast-grep.log" || true
gitleaks detect --source . --report-format json --report-path "$ART/gitleaks.json" || true
trufflehog filesystem --no-update --json --no-verification . > "$ART/trufflehog.json" || true
# Keep trivy focused on vuln/misconfig (secrets already covered above) and increase timeout for large repos
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan \
  --format json --output "$ART/trivy-fs.json" . || true
```

A lista de alvos do AST sai do proprio escopo escaneado pelo opengrep, sem chutar
caminho na mao: por isso o passo em Python deriva `sg-targets.txt` do JSON em vez de
varrer diretorio cego.

### Opengrep como triagem inicial

O Opengrep e a passada default de triagem estatica (rules offline embarcadas em
`/opt/opengrep-rules`, sem registry de rede e sem telemetria):

```bash
# Ruleset completo embarcado (offline)
opengrep scan --config /opt/opengrep-rules --json \
  --output /workspace/.source-aware/opengrep.json --quiet .

# Caca de injecao: taint interprocedural dentro do arquivo
opengrep scan --config /opt/opengrep-rules --taint-intrafile --json \
  --output /workspace/.source-aware/opengrep-taint.json --quiet .
```

A passada de `--taint-intrafile` e a que entrega fluxo de fonte ate sink dentro do mesmo
arquivo: comece por ela quando a caca e de injecao, porque ela ja separa o input
controlavel do ruido de match seco. Com escopo de diff ativo, comece pelos arquivos
alterados e expanda so quando precisar.

### Busca estrutural com AST-Grep

Use `sg` para caca de codigo ciente de estrutura, que acha padrao que o grep perde por
causa de quebra de linha ou formatacao:

```bash
# Ruleless structural pass over deterministic target list (no sgconfig.yml required)
xargs -r -n 200 sg run --pattern '$F($$$ARGS)' --json=stream \
  < /workspace/.source-aware/sg-targets.txt \
  > /workspace/.source-aware/ast-grep.json 2> /workspace/.source-aware/ast-grep.log || true
```

Mire os padroes que mais rendem:
- checagem de auth ausente perto de route handlers
- construcao dinamica de comando ou query
- caminhos inseguros de deserializacao ou render de template
- operacoes de arquivo e de path influenciadas por input do usuario

### Parsing com tree-sitter

Quando o mapeamento em nivel de grep ficar ruidoso, use o CLI do tree-sitter para
parsing ciente de sintaxe:

```bash
tree-sitter parse -q <file>
```

Aproveite a saida para melhorar os mapas de rota, simbolo e sink dos scans
direcionados seguintes. A arvore sintatica diz com precisao onde comeca e termina cada
funcao e bloco, o que estreita o alvo das proximas passadas em vez de reescanear tudo.

### Secrets e supply chain

Credenciais hardcoded:

```bash
gitleaks detect --source . --report-format json --report-path /workspace/.source-aware/gitleaks.json
trufflehog filesystem --json . > /workspace/.source-aware/trufflehog.json
```

Dependencia e config no repositorio inteiro:

```bash
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan \
  --format json --output /workspace/.source-aware/trivy-fs.json . || true
```

Dependencia com CVE conhecida e a unica excecao a regra de "so reportar depois de
validacao dinamica" descrita abaixo: reporte cada uma com `create_dependency_report`
(nao `create_vulnerability_report`), definindo `advisory_cvss` pelo advisory publicado.
Carregue `load_skill(["dependency_cve_scanning"])` para o workflow SCA completo. A razao
da excecao: a CVE ja foi validada pelo mantenedor upstream, entao o que voce reporta e a
presenca da versao vulneravel, nao uma hipotese sua.

### Cobertura do lado JavaScript

Para frontends e servicos Node, empilhe estas por cima das passadas agnosticas de
linguagem:

```bash
retire --path . --outputformat json --outputpath /workspace/.source-aware/retire.json || true
eslint --no-config-lookup --rule '{"no-eval":2,"no-implied-eval":2}' \
  -f json -o /workspace/.source-aware/eslint.json . || true
```

Diante de um bundle minificado, rode `js-beautify <file>` para uma visao legivel antes
do grep, e use `jshint --reporter=unix <file>` como checagem mais leve de
sintaxe/anti-pattern quando o ESLint ficar agressivo demais. As ferramentas
`JS-Snooper` / `jsniper.sh` (em `katana.md`) sao o passo natural para minerar esses
bundles atras de candidatos a endpoint. O `--no-config-lookup` e as rules inline evitam
que o ESLint carregue a config do proprio alvo: voce quer as regras que escolheu, nao as
do projeto.

### Do sinal estatico ao exploit

1. Ordene os candidatos por impacto e explorabilidade.
2. Trace o fluxo de fonte ate sink dos principais.
3. Construa PoCs dinamicos que reproduzam o problema suspeito.
4. So reporte depois que a validacao dinamica passar.

### O que evitar

- Tratar a saida do scanner como verdade final.
- Gastar ciclos inteiros em match de padrao de baixo sinal.
- Reportar achado so de codigo-fonte, sem evidencia de validacao.

## Evidência a capturar
- Trecho de codigo/configuracao vulneravel com caminho e linha,
- Fluxo do input controlavel ate o sink,
- Requisicao de validacao dinamica quando o alvo estiver acessivel.

## Saída esperada
Findings de codigo com severidade, CVSS, CWE/OWASP, patch sugerido e evidencia
vinculada.
