"""Loader de skills (camada ②/③).

Skills são pacotes em ``anubis/skills/<nome>/SKILL.md`` (frontmatter YAML +
corpo Markdown), carregados sob demanda para o contexto do agente (tool `load_skill`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SKILLS_DIR = Path(__file__).parent


@dataclass
class Skill:
    name: str
    description: str
    path: Path
    body: str
    category: str = ""
    license: str = "Apache-2.0"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def family(self) -> str:
        """Família = primeiro diretório sob ``skills/`` (vuln, tooling, cloud, ...)."""
        try:
            return self.path.parent.relative_to(SKILLS_DIR).parts[0]
        except (ValueError, IndexError):
            return ""


def _parse(md: str) -> tuple[dict[str, Any], str]:
    """Separa frontmatter YAML (entre '---') do corpo."""
    if md.startswith("---"):
        _, fm, body = md.split("---", 2)
        return yaml.safe_load(fm) or {}, body.strip()
    return {}, md.strip()


def list_skills() -> list[Skill]:
    """Descobre todas as skills no diretório.

    Aceita os dois layouts: plano (``skills/<nome>/SKILL.md``) e agrupado por
    família (``skills/<família>/<nome>/SKILL.md``).
    """
    out: list[Skill] = []
    for skill_md in sorted(SKILLS_DIR.rglob("SKILL.md")):
        meta, body = _parse(skill_md.read_text(encoding="utf-8"))
        metadata = meta.get("metadata") or {}
        out.append(
            Skill(
                name=meta.get("name", skill_md.parent.name),
                description=meta.get("description", ""),
                path=skill_md,
                body=body,
                category=str(metadata.get("category", meta.get("category", ""))),
                license=str(meta.get("license", "Apache-2.0")),
                metadata=metadata,
            )
        )
    return out


def families() -> dict[str, list[Skill]]:
    """Skills agrupadas pela família (diretório de primeiro nível)."""
    grouped: dict[str, list[Skill]] = {}
    for skill in list_skills():
        grouped.setdefault(skill.family, []).append(skill)
    return grouped


def load_skill(name: str) -> Skill:
    for skill in list_skills():
        if skill.name == name:
            return skill
    raise KeyError(f"skill não encontrada: {name!r}")


def catalog_brief() -> str:
    """Catálogo compacto (família: nomes) para o planner saber o que delegar.

    Injetado no goal do orchestrator/worker: lista todas as skills disponíveis
    por família, para o agente escolher qual ``load_skill`` chamar conforme o que
    surge no teste - sem precisar adivinhar nomes.
    """
    grouped = families()
    lines = ["Skills disponíveis (carregue a relevante com load_skill):"]
    for family in sorted(grouped):
        names = ", ".join(sorted(s.name for s in grouped[family]))
        lines.append(f"- {family or 'geral'}: {names}")
    return "\n".join(lines)
