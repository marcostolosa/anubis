"""Porta a biblioteca de agentes do Strix (formato `.md` plano) para o formato
de SKILL.md do ANUBIS.

Origem:  ``~/.config/opencode/agents/<categoria>/<arquivo>.md``
Destino: ``anubis/skills/<categoria>/<nome>/SKILL.md``

O que o conversor faz
---------------------
1. Lê o frontmatter YAML de origem (``name`` / ``description``) e normaliza o
   nome para kebab-case.
2. Reescreve o frontmatter no contrato do ANUBIS: ``name``, ``description``,
   ``license: Apache-2.0``, ``metadata.{author,category,origin}``.
3. Impõe o esqueleto de seções do projeto:
   ``## Quando usar`` · ``## Pré-requisitos / escopo`` · ``## Procedimento`` ·
   ``## Evidência a capturar`` · ``## Saída esperada``.
4. Rebaixa em um nível todos os headings do corpo original (``##`` -> ``###``)
   para que o playbook de origem vire a subárvore de ``## Procedimento`` sem
   colidir com o esqueleto. Conteúdo técnico é preservado integralmente.
5. Pula arquivos vazios, o ``root_agent.md`` (vira prompt de papel) e o
   ``standard.md`` da raiz (persona local, não é playbook).

Uso:
    python scripts/port_strix_agents.py [--src DIR] [--dst DIR] [--dry-run]

Idempotente: reexecutar sobrescreve o destino com o mesmo resultado.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

#: categoria de origem -> (categoria ANUBIS, categoria de skill do metadata)
CATEGORY_MAP: dict[str, tuple[str, str]] = {
    "vulnerabilities": ("vuln", "exploit"),
    "tooling": ("tooling", "recon"),
    "technologies": ("tech", "appsec"),
    "frameworks": ("framework", "appsec"),
    "cloud": ("cloud", "exploit"),
    "protocols": ("protocol", "appsec"),
    "reconnaissance": ("recon", "recon"),
    "scan_modes": ("scan-mode", "orchestration"),
    "analysis": ("analysis", "reporting"),
    "custom": ("custom", "appsec"),
    "coordination": ("coordination", "orchestration"),
}

#: arquivos de origem que não viram skill (tratados fora deste script)
SKIP_FILES: set[str] = {
    "coordination/root_agent.md",  # -> anubis/agents/prompts/roles/orchestrator.jinja
    "standard.md",                 # persona local do operador, não playbook
}

#: siglas que não devem ser "title-cased"
ACRONYMS: dict[str, str] = {
    "xss": "XSS", "ssrf": "SSRF", "ssti": "SSTI", "xxe": "XXE", "rce": "RCE",
    "csrf": "CSRF", "idor": "IDOR", "jwt": "JWT", "sqli": "SQLi",
    "nosql": "NoSQL", "cve": "CVE", "sast": "SAST", "api": "API",
    "aws": "AWS", "gcp": "GCP", "k8s": "K8s", "llm": "LLM", "npx": "npx",
    "cli": "CLI", "lfi": "LFI", "rfi": "RFI", "http": "HTTP",
}

#: defaults de evidência por categoria de skill
EVIDENCE: dict[str, str] = {
    "exploit": (
        "- Requisição e resposta HTTP verbatim (par request/response do proxy),\n"
        "- PoC mínimo executável e os passos exatos de reprodução,\n"
        "- Resultado observado que prova o impacto (dado vazado, execução, bypass)."
    ),
    "recon": (
        "- Saída bruta da ferramenta com o comando exato que a gerou,\n"
        "- Timestamp e versão da ferramenta,\n"
        "- Assets descobertos registrados no ``asset_graph``."
    ),
    "appsec": (
        "- Trecho de código/configuração vulnerável com caminho e linha,\n"
        "- Fluxo do input controlável até o sink,\n"
        "- Requisição de validação dinâmica quando o alvo estiver acessível."
    ),
    "reporting": (
        "- Cálculo do score com a justificativa de cada métrica,\n"
        "- Evidência vinculada de cada finding citado,\n"
        "- Trilha de decisão (o que foi descartado e por quê)."
    ),
    "orchestration": (
        "- Plano de intents com papel e objetivo de cada um,\n"
        "- Resultado consolidado por worker,\n"
        "- Estado final do ``exploration_graph`` e do coverage ledger."
    ),
    "re": (
        "- Hash do artefato analisado,\n"
        "- Endereço/offset e o trecho relevante,\n"
        "- Cadeia de raciocínio que liga o artefato ao comportamento."
    ),
}

SAIDA: dict[str, str] = {
    "exploit": (
        "Findings verificados (status ``verified``/``reproducible``) com severidade, "
        "CVSS, classificação OWASP e evidência vinculada."
    ),
    "recon": (
        "Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e "
        "hipóteses priorizadas por exposição."
    ),
    "appsec": (
        "Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e "
        "evidência vinculada."
    ),
    "reporting": (
        "Relatório consolidado com findings deduplicados, score calibrado e export "
        "SARIF/MD/JSON/CSV/PDF."
    ),
    "orchestration": (
        "Cobertura fechada ou justificada, com handoff explícito para a próxima rodada."
    ),
    "re": "Mapa técnico do artefato com achados reproduzíveis e limitações declaradas.",
}


@dataclass
class Source:
    path: Path
    rel: str
    category_dir: str
    meta: dict
    body: str


def slugify(value: str) -> str:
    """Normaliza para kebab-case (``insecure_file_uploads`` -> ``insecure-file-uploads``)."""
    value = value.strip().lower()
    value = re.sub(r"[\s_]+", "-", value)
    value = re.sub(r"[^a-z0-9-]", "", value)
    return re.sub(r"-{2,}", "-", value).strip("-")


def titleize(slug: str) -> str:
    return " ".join(ACRONYMS.get(part, part.capitalize()) for part in slug.split("-"))


def split_frontmatter(text: str) -> tuple[dict, str]:
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            return (yaml.safe_load(parts[1]) or {}), parts[2].strip()
    return {}, text.strip()


def demote_headings(body: str) -> str:
    """``##`` -> ``###`` (até h6). Não toca em cercas de código."""
    out: list[str] = []
    fenced = False
    for line in body.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            out.append(line)
            continue
        if not fenced:
            m = re.match(r"^(#{1,5})(\s+.*)$", line)
            if m:
                out.append("#" + m.group(1) + m.group(2))
                continue
        out.append(line)
    return "\n".join(out)


def first_paragraph(body: str) -> str:
    for block in body.split("\n\n"):
        stripped = block.strip()
        if stripped and not stripped.startswith(("#", ">", "-", "*", "|", "```")):
            return " ".join(stripped.split())
    return ""


def build(src: Source) -> str:
    slug = slugify(src.meta.get("name") or src.path.stem)
    anubis_cat, meta_cat = CATEGORY_MAP[src.category_dir]

    h1 = re.search(r"^#\s+(.+)$", src.body, re.MULTILINE)
    title = h1.group(1).strip() if h1 else titleize(slug)

    description = (src.meta.get("description") or "").strip() or first_paragraph(src.body)
    if len(description) > 600:
        description = description[:597].rstrip() + "..."

    core = src.body
    if h1:
        core = core[: h1.start()] + core[h1.end():]
    core = demote_headings(core.strip())

    evidence = EVIDENCE.get(meta_cat, EVIDENCE["appsec"])
    saida = SAIDA.get(meta_cat, SAIDA["appsec"])

    fm = yaml.safe_dump(
        {
            "name": slug,
            "description": description,
            "license": "Apache-2.0",
            "metadata": {
                "author": "anubis",
                "category": meta_cat,
                "origin": f"strix-agents/{src.rel}",
            },
        },
        allow_unicode=True,
        sort_keys=False,
        width=1000,
    ).strip()

    return f"""---
{fm}
---

# {title}

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
{description}

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
{core}

## Evidência a capturar
{evidence}

## Saída esperada
{saida}
"""


def collect(src_dir: Path) -> tuple[list[Source], list[str]]:
    sources: list[Source] = []
    skipped: list[str] = []
    for path in sorted(src_dir.rglob("*.md")):
        rel = path.relative_to(src_dir).as_posix()
        if rel in SKIP_FILES or "/" not in rel:
            skipped.append(rel)
            continue
        raw = path.read_text(encoding="utf-8").strip()
        if not raw:
            skipped.append(f"{rel} (vazio)")
            continue
        meta, body = split_frontmatter(raw)
        if not body:
            skipped.append(f"{rel} (sem corpo)")
            continue
        category_dir = rel.split("/", 1)[0]
        if category_dir not in CATEGORY_MAP:
            skipped.append(f"{rel} (categoria desconhecida)")
            continue
        sources.append(Source(path=path, rel=rel, category_dir=category_dir, meta=meta, body=body))
    return sources, skipped


def main(argv: list[str] | None = None) -> int:
    repo = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--src", type=Path, default=Path.home() / ".config/opencode/agents")
    ap.add_argument("--dst", type=Path, default=repo / "anubis/skills")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    if not args.src.is_dir():
        print(f"origem inexistente: {args.src}", file=sys.stderr)
        return 2

    sources, skipped = collect(args.src)
    written = 0
    for src in sources:
        slug = slugify(src.meta.get("name") or src.path.stem)
        anubis_cat = CATEGORY_MAP[src.category_dir][0]
        out = args.dst / anubis_cat / slug / "SKILL.md"
        if args.dry_run:
            print(f"{src.rel}  ->  {out.relative_to(repo).as_posix()}")
        else:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(build(src), encoding="utf-8")
        written += 1

    print(f"\n{written} SKILL.md {'planejados' if args.dry_run else 'escritos'} em {args.dst}")
    if skipped:
        print(f"{len(skipped)} pulados:")
        for item in skipped:
            print(f"  - {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
