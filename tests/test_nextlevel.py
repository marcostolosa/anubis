"""Evolucoes "proximo nivel": workdir persistente do shell + auto-atribuicao de skills.

- ``auto_skills``: todo agente nasce com a expertise do seu papel e a skill da
  classe/tecnologia que a tarefa indica, sem o master precisar passar nada; palavra
  ambigua (``ad``) casa como TOKEN, nao substring (nao bate ``admin``).
- ``shell`` com ``workdir``: o comando enviado ao sandbox entra no diretorio
  persistente do agente, mas os guards (self-kill etc.) continuam vendo o comando
  original; sem ``workdir`` o comando passa intacto (compatibilidade).
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass

import anubis.tools.builtin  # noqa: F401 - registra as tools builtin no catalogo
from anubis.agents.factory import _TOOL_SCHEMAS, PHASE1_TOOLS
from anubis.agents.roles import (
    MAX_AUTO_SKILLS,
    ROLE_DEFAULT_SKILLS,
    ROLE_TOOLS,
    TASK_SKILL_KEYWORDS,
    Role,
    auto_skills,
)
from anubis.guard.approval import default_policy
from anubis.skills.loader import list_skills
from anubis.tools.base import get_tool
from anubis.tools.context import ToolContext, reset_context, set_context

_KNOWN = {s.name for s in list_skills()}


# -- auto_skills ------------------------------------------------------------
def test_auto_skills_injeta_base_do_papel() -> None:
    skills = auto_skills(Role.RECON, "mapear a superficie do alvo")
    assert "nmap" in skills  # base do papel recon
    assert "methodology" in skills  # doutrina base


def test_auto_skills_casa_classe_por_keyword() -> None:
    skills = auto_skills(Role.EXPLOIT, "explorar SQLi no formulario de login")
    assert "sql-injection" in skills
    assert "sqlmap" in skills
    assert "authentication-jwt" in skills  # "login" aciona auth


def test_auto_skills_explicitas_do_master_vem_primeiro() -> None:
    skills = auto_skills(Role.EXPLOIT, "testar xss refletido", explicit=["dalfox"])
    assert skills[0] == "dalfox"
    assert "xss" in skills


def test_auto_skills_ad_token_nao_casa_admin() -> None:
    # "admin" NAO deve puxar a cadeia de Active Directory (palavra ambigua "ad").
    skills = auto_skills(Role.EXPLOIT, "bypass do painel admin")
    assert "active-directory" not in skills
    # mas "AD" como token real aciona.
    ad = auto_skills(Role.RECON, "enumerar o domain controller via SMB")
    assert "active-directory" in ad
    assert "netexec" in ad


def test_auto_skills_so_nomes_do_catalogo() -> None:
    for role in Role:
        for name in auto_skills(role, "sqli xss ssrf idor jwt rce upload"):
            assert name in _KNOWN, f"{name} nao existe no catalogo"


def test_auto_skills_nomes_existem_no_catalogo() -> None:
    # Nome de skill errado em ROLE_DEFAULT_SKILLS/TASK_SKILL_KEYWORDS e descartado
    # em silencio por auto_skills, deixando o agente sem a expertise. Garante que
    # todo nome referenciado existe de fato no catalogo.
    for role, skills in ROLE_DEFAULT_SKILLS.items():
        for name in skills:
            assert name in _KNOWN, f"ROLE_DEFAULT_SKILLS[{role.value}] -> {name} nao existe"
    for keywords, skills in TASK_SKILL_KEYWORDS:
        for name in skills:
            assert name in _KNOWN, f"TASK_SKILL_KEYWORDS[{keywords[0]}] -> {name} nao existe"


def test_toda_tool_de_papel_tem_schema_explicito() -> None:
    # Tool exposta ao LLM sem schema explicito cai no fallback vazio: o modelo e
    # informado que ela nao tem argumentos e nunca passa os parametros (foi o que
    # cegou o read_output/offload). Toda tool de papel precisa de schema proprio.
    used = set(PHASE1_TOOLS)
    for names in ROLE_TOOLS.values():
        used.update(names)
    for name in sorted(used):
        assert name in _TOOL_SCHEMAS, f"tool {name!r} exposta sem schema em _TOOL_SCHEMAS"


def test_schema_nao_anuncia_parametro_que_a_tool_nao_aceita() -> None:
    # Schema que expoe um parametro ausente na funcao (foi o caso do `text` no
    # screenshot) crasha quando o modelo o envia e abre porta pra "prova" fabricada.
    # Toda propriedade de schema tem de ser um parametro aceito pela tool.
    for name, schema in _TOOL_SCHEMAS.items():
        fn = get_tool(name).fn
        sig = inspect.signature(fn)
        if any(p.kind is p.VAR_KEYWORD for p in sig.parameters.values()):
            continue  # aceita **kwargs: nao da pra validar nomes
        accepted = set(sig.parameters)
        for prop in schema.get("properties", {}):
            assert prop in accepted, f"schema de {name!r} expoe {prop!r} que a funcao nao aceita"


def test_screenshot_nao_tem_mais_campo_text() -> None:
    # Anti-fabricacao: a prova vem SEMPRE da execucao real; o campo `text` (saida
    # fornecida pelo agente) nao existe nem na funcao nem no schema.
    assert "text" not in _TOOL_SCHEMAS["screenshot"]["properties"]
    assert "text" not in inspect.signature(get_tool("screenshot").fn).parameters


def test_auto_skills_respeita_teto_no_auto() -> None:
    # Sem explicitas, o total nunca passa do teto.
    skills = auto_skills(Role.EXPLOIT, "sqli xss ssrf idor jwt oauth xxe rce upload")
    assert len(skills) <= MAX_AUTO_SKILLS


def test_auto_skills_explicitas_nunca_sao_cortadas() -> None:
    explicit = ["nmap", "httpx", "nuclei", "ffuf", "katana", "subfinder", "naabu", "dalfox"]
    skills = auto_skills(Role.RECON, "recon amplo", explicit=explicit)
    for name in explicit:
        assert name in skills


# -- shell workdir ----------------------------------------------------------
@dataclass
class _FakeExec:
    exit_code: int = 0
    output: str = "ok"


class _FakeSandbox:
    def __init__(self) -> None:
        self.calls = 0
        self.seen: list[str] = []

    def exec(self, command: str, timeout: int = 120) -> _FakeExec:
        self.calls += 1
        self.seen.append(command)
        return _FakeExec()


def _run_shell(ctx: ToolContext, command: str) -> str:
    token = set_context(ctx)
    try:
        return str(get_tool("shell").fn(command=command))
    finally:
        reset_context(token)


def test_shell_sem_workdir_passa_comando_intacto() -> None:
    sb = _FakeSandbox()
    ctx = ToolContext(sandbox=sb, approval_policy=default_policy())
    _run_shell(ctx, "nmap -sV 10.10.10.5")
    assert sb.seen == ["nmap -sV 10.10.10.5"]


def test_shell_com_workdir_entra_no_diretorio_persistente() -> None:
    sb = _FakeSandbox()
    ctx = ToolContext(
        sandbox=sb, approval_policy=default_policy(), workdir="/root/anubis/recon-1"
    )
    out = _run_shell(ctx, "nmap -sV 10.10.10.5")
    assert sb.calls == 1
    sent = sb.seen[0]
    assert "mkdir -p /root/anubis/recon-1" in sent
    assert "cd /root/anubis/recon-1" in sent
    assert sent.rstrip().endswith("nmap -sV 10.10.10.5")
    assert "exit=0" in out


def test_shell_workdir_nao_burla_os_guards() -> None:
    # O wrapper de workdir e aplicado SO na borda do exec: os guards veem o original.
    sb = _FakeSandbox()
    ctx = ToolContext(
        sandbox=sb, approval_policy=default_policy(), workdir="/root/anubis/recon-1"
    )
    out = _run_shell(ctx, "pkill -f nmap")
    assert "selfkill:deny" in out
    assert sb.calls == 0  # nem chegou ao sandbox
