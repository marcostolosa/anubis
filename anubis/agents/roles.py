"""Papéis de agente do ANUBIS (camada ②)."""

from __future__ import annotations

import re
from enum import StrEnum


class Role(StrEnum):
    ORCHESTRATOR = "orchestrator"  # master: autoridade, decide e despacha
    PLANNER = "planner"            # gerente: estrategia, monta o plano de tarefas
    RESEARCHER = "researcher"      # gerente: OSINT, pesquisa o que nao esta mapeado
    RECON = "recon"                # enumeração de superfície
    EXPLOIT = "exploit"            # valida e explora com PoC
    POST_EXPLOIT = "post_exploit"  # pós-exploração dentro do escopo
    REPORTER = "reporter"          # consolida findings (integra SysReptor)
    RETESTER = "retester"          # revalida: reproducible / fixed / cannot-confirm


#: Gerentes de coordenacao (abaixo do master): aconselham, nao tocam o alvo e nao
#: executam a kill chain. O master (ORCHESTRATOR) mantem a autoridade: o Planejador
#: propoe o plano e o Pesquisador traz inteligencia; quem despacha e sempre o master.
COORDINATION_ROLES: frozenset[Role] = frozenset({Role.PLANNER, Role.RESEARCHER})


#: Tools liberadas por papel (nomes conforme anubis.tools.builtin).
#:
#: Fase 2: cada agente recebe so as tools do seu papel + as de grafo. O planner
#: coordena via ``agents_graph``; os workers escrevem no dual-graph via
#: ``graph_tools`` e encerram com ``agent_finish``. Tools de fases futuras
#: (agent_browser, proxy, python_runtime, finding_recorder, reporting, todo) serao
#: adicionadas aqui quando existirem no catalogo.
#: Base comum dos workers especializados (recon/exploit/post_exploit), evitando
#: repetir a mesma tupla em tres lugares.
_WORKER_TOOLS: tuple[str, ...] = (
    "thinking", "notes", "load_skill", "shell", "read_output", "proxy_flows", "screenshot",
    "graph_tools", "agent_finish",
)

#: Fases da kill chain (O-006): stepper do cockpit + evento ``phase_changed``.
PHASES: tuple[str, ...] = ("recon", "exploit", "post-exploit", "triagem")
#: Indice da fase de cada papel em ``PHASES`` (o run avanca ate a fase mais alta ativa).
ROLE_PHASE: dict[Role, int] = {
    Role.ORCHESTRATOR: 0,
    Role.PLANNER: 0,
    Role.RESEARCHER: 0,
    Role.RECON: 0,
    Role.EXPLOIT: 1,
    Role.POST_EXPLOIT: 2,
    Role.RETESTER: 3,
    Role.REPORTER: 3,
}


#: Papeis de baixo valor cognitivo roteados para o modelo barato (model tiering,
#: P-004) quando ``LLMSettings.cheap_model`` esta definido. O REPORTER so consolida
#: findings ja provados em texto - nao precisa do modelo frontier.
CHEAP_ROLES: frozenset[Role] = frozenset({Role.REPORTER})

ROLE_TOOLS: dict[Role, tuple[str, ...]] = {
    Role.ORCHESTRATOR: (
        "thinking", "notes", "load_skill", "recall", "agents_graph", "graph_tools",
        "ask_operator", "finish",
    ),
    # Planejador: so raciocina e planeja (nao toca o alvo). Le o grafo (graph_tools
    # view), consulta o checkpoint com `recall` e entrega o plano ao master.
    Role.PLANNER: ("thinking", "notes", "load_skill", "recall", "graph_tools", "agent_finish"),
    # Pesquisador: OSINT/levantamento. Usa o shell pra pesquisa passiva, registra a
    # inteligencia no grafo, consulta o checkpoint com `recall` e entrega o brief.
    Role.RESEARCHER: (
        "thinking", "notes", "load_skill", "recall", "shell", "read_output", "graph_tools",
        "agent_finish",
    ),
    Role.RECON: _WORKER_TOOLS,
    Role.EXPLOIT: _WORKER_TOOLS,
    Role.POST_EXPLOIT: _WORKER_TOOLS,
    # Reporter: consolida o relatorio. `recall` da acesso a TODO o historico do
    # engajamento (findings/assets/notas do run + checkpoint anterior) para o report
    # sair completo, sem perder contexto do que o time fez.
    Role.REPORTER: ("thinking", "recall", "proxy_flows", "screenshot", "graph_tools", "finish"),
    # Retester: revalida findings. `recall` da o finding original e seu status (sem
    # isso, so o grafo via graph_tools) para decidir reproducible/fixed/cannot-confirm.
    Role.RETESTER: (
        "thinking", "notes", "recall", "shell", "read_output", "proxy_flows", "screenshot",
        "graph_tools", "agent_finish",
    ),
}


#: Skills-base de cada papel, injetadas no spawn mesmo quando o master nao passou
#: nenhuma - para nenhum agente nascer sem a expertise minima do seu papel (e para as
#: skills de doutrina/analise nao ficarem orfas no catalogo). Nomes conforme o
#: catalogo (anubis/skills); nomes inexistentes sao descartados em tempo de execucao.
ROLE_DEFAULT_SKILLS: dict[Role, tuple[str, ...]] = {
    Role.ORCHESTRATOR: ("methodology", "root-agent"),
    Role.PLANNER: ("methodology", "task-tree-reasoning"),
    Role.RESEARCHER: ("theharvester", "agent-memory"),
    Role.RECON: ("methodology", "nmap", "httpx", "subfinder", "naabu"),
    Role.EXPLOIT: ("methodology", "web-app-penetration-testing"),
    Role.POST_EXPLOIT: ("methodology", "linux-privesc", "windows-privesc"),
    Role.REPORTER: ("evidence-screenshots", "severity-calibration"),
    Role.RETESTER: ("fix-verification", "counterevidence"),
}

#: Gatilhos por palavra-chave na tarefa -> skills a injetar. Deixa o worker nascer com
#: a skill da CLASSE/tecnologia certa mesmo quando o master esquece de passar. A
#: palavra casa como TOKEN da tarefa (ou substring, para frases com espaco), evitando
#: falso-positivo (ex.: "ad" nao casa "admin"/"read"). Ordem: mais especifico primeiro.
TASK_SKILL_KEYWORDS: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("sqli", "sql", "sqlmap"), ("sql-injection", "sqlmap")),
    (("xss", "cross-site"), ("xss", "dalfox")),
    (("ssrf",), ("ssrf", "interactsh-client")),
    (("ssti", "template"), ("ssti",)),
    (("idor", "bola"), ("idor",)),
    (("bfla",), ("broken-function-level-authorization",)),
    (("jwt",), ("authentication-jwt", "jwt-tool")),
    (("oauth", "sso", "openid"), ("oauth",)),
    (("auth", "login", "session", "authentication"), ("authentication-jwt",)),
    (("xxe",), ("xxe",)),
    (("rce",), ("rce",)),
    (("deserialization", "deserialize"), ("insecure-deserialization",)),
    (("upload",), ("insecure-file-uploads",)),
    (("lfi", "rfi", "traversal", "path-traversal"), ("path-traversal-lfi-rfi",)),
    (("redirect",), ("open-redirect",)),
    (("csrf",), ("csrf",)),
    (("ssti",), ("ssti",)),
    (("graphql",), ("graphql",)),
    (("api", "rest", "swagger", "openapi"), ("api-security-testing", "api-recon")),
    (("smb", "ad", "kerberos", "ldap", "winrm", "active directory", "domain controller"),
     ("active-directory", "netexec")),
    (("aws",), ("aws",)),
    (("azure",), ("azure",)),
    (("gcp",), ("gcp",)),
    (("kubernetes", "k8s", "kube"), ("kubernetes",)),
    (("wordpress", "wp"), ("wpscan",)),
    (("subdomain", "takeover"), ("subdomain-takeover", "subfinder")),
    (("fuzz", "fuzzing", "directory", "content-discovery", "bruteforce-dir"),
     ("ffuf", "feroxbuster")),
    (("secret", "secrets", "leak", "credential", "gitleaks"), ("gitleaks", "trufflehog")),
    (("sast", "source", "code-review", "whitebox"),
     ("source-aware-sast", "source-aware-whitebox")),
    (("cve", "dependency", "dependencies"), ("dependency-cve-scanning", "cvemap")),
    (("privesc", "privilege"), ("linux-privesc", "windows-privesc")),
    (("race",), ("race-conditions",)),
    (("prototype",), ("prototype-pollution",)),
    (("nosql",), ("nosql-injection",)),
    (("logic",), ("business-logic",)),
    (("llm", "prompt-injection"), ("llm-prompt-injection",)),
    (("brute", "spray", "password"), ("hydra", "weak-password-detection")),
)

#: Teto de skills injetadas por agente (expertise sem estourar o prompt). As do master
#: (explicitas) tem prioridade e nunca sao cortadas.
MAX_AUTO_SKILLS = 6

_TASK_TOKEN = re.compile(r"[a-z0-9.+-]+")


def auto_skills(
    role: Role,
    task: str,
    explicit: tuple[str, ...] | list[str] | None = None,
) -> tuple[str, ...]:
    """Resolve as skills a injetar num agente: explicitas (do master) + base do papel
    + casadas por palavra-chave na tarefa, deduplicadas e limitadas a existentes no
    catalogo.

    Garante que nenhum worker nasca sem a expertise do seu papel e que a skill da
    classe/tecnologia certa entre mesmo quando o master nao a passou - sem o worker
    gastar turno redescobrindo qual skill carregar. As explicitas vem primeiro e nunca
    sao cortadas pelo teto; o resto preenche ate ``MAX_AUTO_SKILLS``.
    """
    from anubis.skills.loader import list_skills

    known = {s.name for s in list_skills()}
    task_low = (task or "").lower()
    tokens = set(_TASK_TOKEN.findall(task_low))

    ordered: list[str] = []

    def _add(names: tuple[str, ...] | list[str]) -> None:
        for n in names:
            if n and n in known and n not in ordered:
                ordered.append(n)

    # Prioridade: explicitas do master > skill da CLASSE/tecnologia que a tarefa nomeia
    # (o mais relevante) > base generica do papel (preenchimento). Assim a skill certa
    # da tarefa nunca e cortada pelo default do papel quando o teto aperta.
    _add(tuple(explicit or ()))
    n_explicit = len(ordered)
    for keywords, skills in TASK_SKILL_KEYWORDS:
        for kw in keywords:
            hit = kw in task_low if " " in kw else kw in tokens
            if hit:
                _add(skills)
                break
    _add(ROLE_DEFAULT_SKILLS.get(role, ()))

    # As explicitas (do master) nunca sao cortadas; o resto respeita o teto.
    cap = max(MAX_AUTO_SKILLS, n_explicit)
    return tuple(ordered[:cap])
