"""Loader de skills (camada ②/③).

Skills são pacotes em ``anubis/skills/<nome>/SKILL.md`` (frontmatter YAML +
corpo Markdown), carregados sob demanda para o contexto do agente (tool `load_skill`).
"""

from __future__ import annotations

from dataclasses import dataclass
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


def _parse(md: str) -> tuple[dict[str, Any], str]:
    """Separa frontmatter YAML (entre '---') do corpo."""
    if md.startswith("---"):
        _, fm, body = md.split("---", 2)
        return yaml.safe_load(fm) or {}, body.strip()
    return {}, md.strip()


def list_skills() -> list[Skill]:
    """Descobre todas as skills no diretório."""
    out: list[Skill] = []
    for skill_md in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        meta, body = _parse(skill_md.read_text(encoding="utf-8"))
        out.append(
            Skill(
                name=meta.get("name", skill_md.parent.name),
                description=meta.get("description", ""),
                path=skill_md,
                body=body,
            )
        )
    return out


def load_skill(name: str) -> Skill:
    for skill in list_skills():
        if skill.name == name:
            return skill
    raise KeyError(f"skill não encontrada: {name!r}")
