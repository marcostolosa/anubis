"""Testes da Fase 3: loader de skills, tool `load_skill` e comando CLI `skills`."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

import anubis.tools.builtin  # noqa: F401 - registra as tools builtin
from anubis.agents.factory import _TOOL_SCHEMAS
from anubis.agents.roles import ROLE_TOOLS, Role
from anubis.cli import main as cli_main
from anubis.skills.loader import list_skills, load_skill
from anubis.tools.base import get_tool

#: Skills ancora portadas na Fase 3 (devem existir como pacotes SKILL.md).
ANCHOR_SKILLS = {
    "penetration-testing",
    "web-app-penetration-testing",
    "api-recon",
    "owasp-top-10-testing",
    "api-security-testing",
}


def test_list_skills_descobre_ancoras() -> None:
    names = {s.name for s in list_skills()}
    assert ANCHOR_SKILLS <= names


def test_frontmatter_parseado() -> None:
    for skill in list_skills():
        assert skill.name, "name do frontmatter ausente"
        assert skill.description, f"description ausente em {skill.name}"
        assert skill.body, f"corpo vazio em {skill.name}"
        # O frontmatter nao deve vazar para o corpo.
        assert "license: Apache-2.0" not in skill.body
        assert skill.path.name == "SKILL.md"


def test_skills_sem_travessoes_longos() -> None:
    # Convencao do repo: sem em dash nem en dash no conteudo das skills.
    for skill in list_skills():
        texto = skill.path.read_text(encoding="utf-8")
        assert "—" not in texto, f"em dash em {skill.name}"
        assert "–" not in texto, f"en dash em {skill.name}"


def test_load_skill_existente() -> None:
    skill = load_skill("api-recon")
    assert skill.name == "api-recon"
    assert "Recon de API" in skill.body


def test_load_skill_inexistente() -> None:
    with pytest.raises(KeyError):
        load_skill("nao-existe")


def test_tool_load_skill_carrega() -> None:
    fn = get_tool("load_skill").fn
    out = fn(name="owasp-top-10-testing")
    assert "owasp-top-10-testing" in out
    assert "OWASP Top 10" in out


def test_tool_load_skill_erro_lista_disponiveis() -> None:
    fn = get_tool("load_skill").fn
    out = fn(name="skill-fantasma")
    assert "nao encontrada" in out
    assert "api-recon" in out  # lista as disponiveis para o agente se corrigir


def test_load_skill_registrada_e_com_schema() -> None:
    assert get_tool("load_skill").name == "load_skill"
    assert "load_skill" in _TOOL_SCHEMAS
    assert _TOOL_SCHEMAS["load_skill"]["required"] == ["name"]


def test_load_skill_nos_papeis_certos() -> None:
    for role in (Role.ORCHESTRATOR, Role.RECON, Role.EXPLOIT, Role.POST_EXPLOIT):
        assert "load_skill" in ROLE_TOOLS[role], f"load_skill ausente em {role}"


def test_cli_skills_lista() -> None:
    out = CliRunner().invoke(cli_main.app, ["skills"])
    assert out.exit_code == 0
    assert "api-recon" in out.stdout
    assert "penetration-testing" in out.stdout
