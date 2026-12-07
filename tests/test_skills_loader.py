"""Testes do loader de skills (fase 3)."""

from __future__ import annotations

from anubis.agents.factory import _render_system_prompt
from anubis.agents.roles import Role
from anubis.skills.loader import families, list_skills, load_skill

REQUIRED_SECTIONS = (
    "## Quando usar",
    "## Pré-requisitos / escopo",
    "## Procedimento",
    "## Evidência a capturar",
    "## Saída esperada",
)


def test_list_skills_encontra_biblioteca() -> None:
    skills = list_skills()
    assert len(skills) >= 70
    names = {s.name for s in skills}
    for esperado in ("xss", "ssrf", "nuclei", "aws", "graphql", "penetration-testing"):
        assert esperado in names


def test_toda_skill_tem_contrato_de_frontmatter() -> None:
    for skill in list_skills():
        assert skill.name, f"sem name: {skill.path}"
        assert skill.description, f"sem description: {skill.path}"
        assert skill.license == "Apache-2.0", f"licença fora do padrão: {skill.path}"
        assert skill.category, f"sem metadata.category: {skill.path}"
        assert skill.metadata.get("author") == "anubis", f"author errado: {skill.path}"


def test_toda_skill_tem_esqueleto_de_secoes() -> None:
    for skill in list_skills():
        for section in REQUIRED_SECTIONS:
            assert section in skill.body, f"{section!r} ausente em {skill.path}"


def test_familias_agrupam_por_diretorio() -> None:
    grouped = families()
    assert grouped["vuln"], "família vuln vazia"
    assert len(grouped["vuln"]) >= 25
    assert all(s.family == "vuln" for s in grouped["vuln"])


def test_load_skill_por_nome() -> None:
    skill = load_skill("xss")
    assert skill.category == "exploit"
    assert skill.family == "vuln"
    assert "XSS" in skill.body


def test_alias_nxc_resolve_para_netexec() -> None:
    # O binario do NetExec e `nxc`: load_skill("nxc") deve cair na skill netexec.
    assert load_skill("nxc").name == "netexec"


def test_orchestrator_alterna_papel_conforme_toolset() -> None:
    """Sem agents_graph (fase 1) o planner executa; com ele, só despacha."""
    sozinho = _render_system_prompt(Role.ORCHESTRATOR, "example.com", ["thinking", "shell"])
    assert "Fase 1: você executa" in sozinho
    assert "Você não testa" not in sozinho

    multi = _render_system_prompt(
        Role.ORCHESTRATOR, "example.com", ["thinking", "agents_graph", "finish"]
    )
    assert "Você não testa" in multi
    assert "Portado de" not in multi  # comentário Jinja não vaza pro prompt
