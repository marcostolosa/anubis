"""Verifica a passada de tradução das skills comparando com um snapshot.

Compara cada ``SKILL.md`` traduzido com a versão original em inglês e reporta
divergências de estrutura (perda de conteúdo) e resíduo de inglês no texto
corrido. Não julga estilo — só perda e vazamento.

Uso:
    python scripts/verify_translation.py --baseline DIR [--skills DIR] [--strict]

Sai com código 1 se houver divergência estrutural (com ``--strict``, também se
houver resíduo de inglês acima do limite).
"""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

SECTIONS = (
    "## Quando usar",
    "## Pré-requisitos / escopo",
    "## Procedimento",
    "## Evidência a capturar",
    "## Saída esperada",
)

#: palavras funcionais que só aparecem em inglês (evita falso positivo com pt-BR)
EN_STOPWORDS = frozenset(
    """the and with this that which when into from are is be has have its can
    should must will would any each their there these those than then only also
    more most such other may might across within without between during while
    because before after both same where what who how why does did not""".split()
)

FENCE_RE = re.compile(r"^\s*(```|~~~)", re.MULTILINE)
LIST_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+", re.MULTILINE)
INLINE_RE = re.compile(r"`[^`\n]+`")
URL_RE = re.compile(r"https?://\S+")
WORD_RE = re.compile(r"[A-Za-zÀ-ÿ']+")


@dataclass
class Report:
    rel: str
    problems: list[str]
    english_ratio: float
    fences: tuple[int, int]
    lists: tuple[int, int]


def strip_code(text: str) -> str:
    """Remove blocos cercados, código inline e URLs — sobra só prosa."""
    out: list[str] = []
    fenced = False
    for line in text.splitlines():
        if FENCE_RE.match(line):
            fenced = not fenced
            continue
        if not fenced:
            out.append(line)
    prose = "\n".join(out)
    prose = INLINE_RE.sub(" ", prose)
    return URL_RE.sub(" ", prose)


def english_ratio(text: str) -> float:
    words = [w.lower() for w in WORD_RE.findall(strip_code(text))]
    if not words:
        return 0.0
    hits = sum(1 for w in words if w in EN_STOPWORDS)
    return hits / len(words)


def frontmatter(text: str) -> tuple[dict, str]:
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            return (yaml.safe_load(parts[1]) or {}), parts[2]
    return {}, text


def check(base: Path, current: Path) -> Report:
    src_raw = base.read_text(encoding="utf-8")
    dst_raw = current.read_text(encoding="utf-8")
    src_fm, src_body = frontmatter(src_raw)
    dst_fm, dst_body = frontmatter(dst_raw)

    problems: list[str] = []

    for key in ("name", "license"):
        if src_fm.get(key) != dst_fm.get(key):
            problems.append(f"frontmatter.{key} mudou: {src_fm.get(key)!r} -> {dst_fm.get(key)!r}")

    src_meta = src_fm.get("metadata") or {}
    dst_meta = dst_fm.get("metadata") or {}
    for key in ("author", "category", "origin"):
        if src_meta.get(key) != dst_meta.get(key):
            problems.append(f"metadata.{key} mudou: {src_meta.get(key)!r} -> {dst_meta.get(key)!r}")

    if not (dst_fm.get("description") or "").strip():
        problems.append("description vazia")

    for section in SECTIONS:
        if section not in dst_body:
            problems.append(f"seção ausente: {section}")

    src_fences = len(FENCE_RE.findall(src_body))
    dst_fences = len(FENCE_RE.findall(dst_body))
    if src_fences != dst_fences:
        problems.append(f"blocos de código: {src_fences} -> {dst_fences}")

    src_lists = len(LIST_RE.findall(src_body))
    dst_lists = len(LIST_RE.findall(dst_body))
    if src_lists != dst_lists:
        problems.append(f"itens de lista: {src_lists} -> {dst_lists}")

    src_inline = len(INLINE_RE.findall(src_body))
    dst_inline = len(INLINE_RE.findall(dst_body))
    if abs(src_inline - dst_inline) > max(3, src_inline // 20):
        problems.append(f"código inline: {src_inline} -> {dst_inline}")

    return Report(
        rel="",
        problems=problems,
        english_ratio=english_ratio(dst_body),
        fences=(src_fences, dst_fences),
        lists=(src_lists, dst_lists),
    )


def main(argv: list[str] | None = None) -> int:
    repo = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, required=True, help="snapshot em inglês")
    ap.add_argument("--skills", type=Path, default=repo / "anubis/skills")
    ap.add_argument("--max-english", type=float, default=0.03)
    ap.add_argument("--strict", action="store_true", help="falha também por resíduo de inglês")
    args = ap.parse_args(argv)

    baseline = args.baseline.resolve()
    current = args.skills.resolve()

    checked = 0
    structural: list[Report] = []
    residue: list[Report] = []
    missing: list[str] = []

    for dst in sorted(current.rglob("SKILL.md")):
        rel = dst.relative_to(current)
        src = baseline / rel
        if not src.is_file():
            missing.append(f"{rel} (sem baseline)")
            continue
        report = check(src, dst)
        report.rel = rel.as_posix()
        checked += 1
        if report.problems:
            structural.append(report)
        if report.english_ratio > args.max_english:
            residue.append(report)

    print(f"verificados: {checked}")
    if missing:
        print(f"\nsem baseline ({len(missing)}):")
        for item in missing:
            print(f"  - {item}")

    if structural:
        print(f"\ndivergência estrutural ({len(structural)}):")
        for report in structural:
            print(f"  {report.rel}")
            for problem in report.problems:
                print(f"    · {problem}")
    else:
        print("\ndivergência estrutural: nenhuma")

    if residue:
        print(f"\nresíduo de inglês > {args.max_english:.0%} ({len(residue)}):")
        for report in sorted(residue, key=lambda r: -r.english_ratio):
            print(f"  {report.rel}  {report.english_ratio:.1%}")
    else:
        print("resíduo de inglês: dentro do limite")

    failed = bool(structural) or (args.strict and bool(residue))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
