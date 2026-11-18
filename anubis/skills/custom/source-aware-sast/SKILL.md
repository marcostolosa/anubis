---
name: source-aware-sast
description: Playbook prático de SAST source-aware e AST para semgrep, ast-grep, gitleaks e trivy fs
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/custom/source_aware_sast.md
---

# Source-Aware SAST Playbook

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Playbook prático de SAST source-aware e AST para semgrep, ast-grep, gitleaks e trivy fs

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill para análise source-heavy onde sinais estáticos e estruturais devem
guiar o teste dinâmico.

### Início rápido

Rode as ferramentas a partir da raiz do repo e guarde as saídas num diretório de
artefatos dedicado:

```bash
mkdir -p /workspace/.source-aware
```

### Bundle de cobertura de linha de base (recomendado)

Rode este baseline uma vez por repositório antes de estreitar a fundo:

```bash
ART=/workspace/.source-aware
mkdir -p "$ART"

semgrep scan --config p/default --config p/golang --config p/secrets \
  --metrics=off --json --output "$ART/semgrep.json" .
# Build deterministic AST targets from semgrep scope (no hardcoded path guessing)
python3 - <<'PY'
import json
from pathlib import Path

art = Path("/workspace/.source-aware")
semgrep_json = art / "semgrep.json"
targets_file = art / "sg-targets.txt"

try:
    data = json.loads(semgrep_json.read_text(encoding="utf-8"))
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

### Primeira passada com Semgrep

Use o Semgrep como passada default de triagem estática:

```bash
# Preferred deterministic profile set (works with --metrics=off)
semgrep scan --config p/default --config p/golang --config p/secrets \
  --metrics=off --json --output /workspace/.source-aware/semgrep.json .

# If you choose auto config, do not combine it with --metrics=off
semgrep scan --config auto --json --output /workspace/.source-aware/semgrep-auto.json .
```

Se o escopo de diff estiver ativo, restrinja primeiro aos arquivos alterados, depois
expanda só quando necessário.

### Mapeamento estrutural com AST-Grep

Use `sg` para caça de código ciente de estrutura:

```bash
# Ruleless structural pass over deterministic target list (no sgconfig.yml required)
xargs -r -n 200 sg run --pattern '$F($$$ARGS)' --json=stream \
  < /workspace/.source-aware/sg-targets.txt \
  > /workspace/.source-aware/ast-grep.json 2> /workspace/.source-aware/ast-grep.log || true
```

Mire padrões de alto valor como:
- checagens de auth ausentes perto de route handlers
- construção dinâmica de comando/query
- caminhos de deserialização ou execução de template inseguros
- operações de arquivo e path influenciadas por input do usuário

### Mapeamento de repo assistido por tree-sitter

Use o CLI do tree-sitter para parsing ciente de sintaxe quando o mapeamento em nível
de grep estiver ruidoso:

```bash
tree-sitter parse -q <file>
```

Use os outputs para melhorar os mapas de rota/símbolo/sink dos scans direcionados
seguintes.

### Cobertura de secrets e supply chain

Detecte credenciais hardcoded:

```bash
gitleaks detect --source . --report-format json --report-path /workspace/.source-aware/gitleaks.json
trufflehog filesystem --json . > /workspace/.source-aware/trufflehog.json
```

Rode checagens de dependência e config no repositório inteiro:

```bash
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan \
  --format json --output /workspace/.source-aware/trivy-fs.json . || true
```

Achados de dependência com CVE conhecida são a única exceção à regra de "reportar só
depois de validação dinâmica" abaixo: reporte cada um com
`create_dependency_report` (não `create_vulnerability_report`), definindo
`advisory_cvss` a partir do advisory publicado.
`load_skill(["dependency_cve_scanning"])` para o workflow SCA completo.

### Cobertura do lado JavaScript

Para frontends e serviços Node, empilhe estes por cima das passadas agnósticas de
linguagem acima:

```bash
retire --path . --outputformat json --outputpath /workspace/.source-aware/retire.json || true
eslint --no-config-lookup --rule '{"no-eval":2,"no-implied-eval":2}' \
  -f json -o /workspace/.source-aware/eslint.json . || true
```

Quando bater num bundle minificado, rode `js-beautify <file>` para uma visão legível
antes de fazer grep - e use `jshint --reporter=unix <file>` como checagem mais leve de
sintaxe/anti-pattern quando o ESLint estiver agressivo demais. As ferramentas
`JS-Snooper` / `jsniper.sh` (em `katana.md`) são o próximo passo certo para minerar
esses bundles atrás de candidatos a endpoint.

### Convertendo sinais estáticos em exploits

1. Ranqueie candidatos por impacto e explorabilidade.
2. Trace o fluxo source-to-sink dos principais candidatos.
3. Construa PoCs dinâmicos que reproduzam o problema suspeito.
4. Reporte só depois que a validação dinâmica passar.

### Anti-padrões

- Não trate a saída do scanner como verdade final.
- Não gaste ciclos inteiros em matches de padrão de baixo sinal.
- Não reporte achados só de código-fonte sem evidência de validação.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
