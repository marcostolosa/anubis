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
    #: Nomes alternativos que tambem resolvem para esta skill no ``load_skill``
    #: (ex.: binario com nome diferente do pacote). Vem de ``metadata.aliases``.
    aliases: list[str] = field(default_factory=list)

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


#: Cache por processo das skills parseadas. Chave = assinatura (path, mtime_ns) de
#: cada SKILL.md; enquanto nenhum arquivo muda, evita reler+reparsear ~130 YAMLs a
#: cada lookup - list_skills e chamada por catalog_brief/render_skills_block/
#: load_skill/families varias vezes por scan e por spawn de worker. Uma edicao via
#: save_skill_source muda o mtime e invalida o cache na proxima chamada.
_CACHE: tuple[tuple[tuple[str, int], ...], list[Skill]] | None = None


def list_skills() -> list[Skill]:
    """Descobre todas as skills no diretório.

    Aceita os dois layouts: plano (``skills/<nome>/SKILL.md``) e agrupado por
    família (``skills/<família>/<nome>/SKILL.md``). O resultado e memoizado por
    processo e revalidado pela assinatura de mtime dos arquivos (stat, barato), entao
    o parse de YAML so refaz quando alguma skill muda em disco.
    """
    global _CACHE
    paths = sorted(SKILLS_DIR.rglob("SKILL.md"))
    signature = tuple((str(p), p.stat().st_mtime_ns) for p in paths)
    if _CACHE is not None and _CACHE[0] == signature:
        return _CACHE[1]
    out: list[Skill] = []
    for skill_md in paths:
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
                aliases=[str(a) for a in (metadata.get("aliases") or []) if a],
            )
        )
    _CACHE = (signature, out)
    return out


def families() -> dict[str, list[Skill]]:
    """Skills agrupadas pela família (diretório de primeiro nível)."""
    grouped: dict[str, list[Skill]] = {}
    for skill in list_skills():
        grouped.setdefault(skill.family, []).append(skill)
    return grouped


#: Apelidos embutidos: nome que o operador/agente costuma digitar -> nome real da
#: skill no catalogo. Util quando o binario tem um nome e o pacote outro (o NetExec
#: e invocado como ``nxc``). Aliases por frontmatter (``metadata.aliases``) tambem
#: funcionam; este mapa cobre casos em que nao da pra editar a skill agora.
_BUILTIN_ALIASES: dict[str, str] = {
    "nxc": "netexec",
}


def load_skill(name: str) -> Skill:
    skills = list_skills()
    # 1) nome exato; 2) alias declarado no frontmatter da propria skill.
    for skill in skills:
        if skill.name == name or name in skill.aliases:
            return skill
    # 3) apelido embutido (ex.: nxc -> netexec).
    target = _BUILTIN_ALIASES.get(name)
    if target is not None:
        for skill in skills:
            if skill.name == target:
                return skill
    raise KeyError(f"skill não encontrada: {name!r}")


def skill_source(name: str) -> str:
    """Devolve o conteudo bruto do SKILL.md (frontmatter + corpo) para edicao."""
    return load_skill(name).path.read_text(encoding="utf-8")


#: Secoes que todo corpo de SKILL.md precisa ter. Espelha o contrato que a suite
#: cobra (tests/test_skills_loader.py::test_toda_skill_tem_esqueleto_de_secoes):
#: assim o editor do painel nunca salva uma skill que quebraria o catalogo.
REQUIRED_SECTIONS = (
    "## Quando usar",
    "## Pré-requisitos / escopo",
    "## Procedimento",
    "## Evidência a capturar",
    "## Saída esperada",
)


def validate_source(text: str) -> str | None:
    """Valida um SKILL.md. Devolve ``None`` se ok, senao a mensagem de erro.

    Impede salvar algo quebrado. Exige o mesmo contrato que a suite cobra para
    toda skill do catalogo, entao o que passa aqui nunca derruba os testes:

    - frontmatter YAML parseavel, com ``name`` e ``description``;
    - ``license`` igual a ``Apache-2.0``;
    - ``metadata.category`` preenchido e ``metadata.author`` igual a ``anubis``;
    - corpo nao-vazio com todas as secoes obrigatorias (``## Quando usar`` ...).
    """
    if not text.lstrip().startswith("---"):
        return "frontmatter ausente: o arquivo deve comecar com '---'."
    try:
        _, front, body = text.split("---", 2)
    except ValueError:
        return "frontmatter malformado: faltam os '---' de abertura e fechamento."
    try:
        meta = yaml.safe_load(front)
    except yaml.YAMLError as exc:
        return f"YAML invalido no frontmatter: {exc}"
    if not isinstance(meta, dict):
        return "o frontmatter deve ser um mapa YAML (chave: valor)."
    if not meta.get("name"):
        return "campo obrigatorio ausente no frontmatter: name."
    if not meta.get("description"):
        return "campo obrigatorio ausente no frontmatter: description."
    if str(meta.get("license", "")) != "Apache-2.0":
        return "campo 'license' precisa ser exatamente 'Apache-2.0'."
    metadata = meta.get("metadata")
    if not isinstance(metadata, dict):
        return "bloco 'metadata' ausente ou malformado no frontmatter."
    if not metadata.get("category"):
        return "campo obrigatorio ausente no frontmatter: metadata.category."
    if str(metadata.get("author", "")) != "anubis":
        return "campo 'metadata.author' precisa ser 'anubis'."
    if not body.strip():
        return "o corpo do SKILL.md esta vazio."
    faltando = [s for s in REQUIRED_SECTIONS if s not in body]
    if faltando:
        return "secoes obrigatorias ausentes no corpo: " + ", ".join(faltando) + "."
    return None


def save_skill_source(name: str, text: str) -> None:
    """Grava o SKILL.md (apos validar). Levanta ``ValueError`` se invalido."""
    error = validate_source(text)
    if error is not None:
        raise ValueError(error)
    load_skill(name).path.write_text(text, encoding="utf-8")


def render_skills_block(names: list[str]) -> tuple[str, list[str], list[str]]:
    """Monta um bloco Markdown com o corpo das skills pedidas, para injetar no
    system prompt do agente (expertise desde o nascimento, sem precisar load_skill).

    Devolve ``(bloco, resolvidas, desconhecidas)``.
    """
    resolved: list[Skill] = []
    unknown: list[str] = []
    seen: set[str] = set()
    for name in names:
        if not name or name in seen:
            continue
        seen.add(name)
        try:
            resolved.append(load_skill(name))
        except KeyError:
            unknown.append(name)
    if not resolved:
        return "", [], unknown
    parts = [
        "## Skills carregadas (expertise ativa)",
        "Os playbooks abaixo ja estao disponiveis - NAO precisa chamar load_skill para "
        "eles. Siga-os. Para qualquer outra skill do catalogo, use load_skill.",
    ]
    for skill in resolved:
        parts.append(f"\n### skill: {skill.name}\n{skill.body}")
    return "\n".join(parts), [s.name for s in resolved], unknown


def catalog_brief() -> str:
    """Catálogo compacto (família: nomes) para o planner saber o que delegar.

    Injetado no goal do orchestrator/worker: lista todas as skills disponíveis
    por família, para o agente escolher qual ``load_skill`` chamar conforme o que
    surge no teste - sem precisar adivinhar nomes.
    """
    grouped = families()
    lines = [
        "Skills disponíveis (carregue a relevante com load_skill).",
        "ANTES de usar QUALQUER ferramenta de CLI, carregue a skill dela com "
        "load_skill para usar o binário e os parâmetros corretos - nao chute flags. "
        "Toda tool do sandbox tem skill em tooling/: recon (nmap, masscan, subfinder, "
        "naabu, dnsx, httpx-toolkit, katana, gospider, bbot, whatweb, wafw00f, "
        "cvemap, gobuster, dirsearch), scanners/exploit (nuclei, sqlmap, ffuf, "
        "wapiti, dalfox, arjun, jwt-tool, interactsh-client), SAST (semgrep, "
        "opengrep, ast-grep, bandit, trivy, govulncheck), segredos (gitleaks, "
        "trufflehog), AD/lateral (netexec/nxc, impacket, certipy, bloodhound-ce, "
        "kerbrute, enum4linux-ng), cloud (awscli, scoutsuite, prowler, pacu, "
        "enumerate-iam, kubectl, kube-hunter), bug-bounty recon (amass, gau, "
        "waybackurls, hakrawler, unfurl, qsreplace, gf, subzy, theharvester), web "
        "extra (nikto, wpscan, feroxbuster, testssl.sh), brute de rede (hydra, "
        "medusa) e proxy (mitmproxy). "
        "GATILHO AD/SMB: ao ver SMB (445/139), um DC/AD (LDAP 389, Kerberos 88) ou "
        "WinRM (5985), carregue `netexec` (e `active-directory` para a cadeia) e use "
        "`nxc` - nao deixe SMB/AD sem enumerar. "
        "Obs.: no sandbox o httpx do "
        "ProjectDiscovery e o binario `httpx-toolkit` (o `httpx` cru e o cliente "
        "python, incompativel).",
    ]
    for family in sorted(grouped):
        names = ", ".join(sorted(s.name for s in grouped[family]))
        lines.append(f"- {family or 'geral'}: {names}")
    return "\n".join(lines)
