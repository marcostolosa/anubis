"""Contexto de execução das tools (camada ②).

As tools são funções simples registradas via ``@tool`` (ver anubis.tools.base) e
não recebem o estado do scan nos argumentos - esse estado (sandbox, proxy, coletor
de findings, notas) vive num :class:`ToolContext` ligado à tarefa corrente através
de um ``contextvars.ContextVar``. O runner instala o contexto antes de rodar o loop
agêntico; as tools o leem via :func:`current_context`.
"""

from __future__ import annotations

import contextvars
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from anubis.core.events import EventSink
    from anubis.core.orchestration import AgentRuntime
    from anubis.graph.models import Finding
    from anubis.graph.store import GraphStore
    from anubis.guard.approval import Policy
    from anubis.guard.budget import ScanBudget
    from anubis.guard.noise import NoiseGuard
    from anubis.guard.scope import Scope
    from anubis.proxy.recorder import Recorder
    from anubis.sandbox.docker import Sandbox


@dataclass
class ToolContext:
    """Estado da tarefa visível para as tools durante um scan.

    Na fase 2 o contexto carrega tambem o ``store`` (dual-graph compartilhado) e o
    ``runtime`` (Graph of Agents), alem do ``agent_name`` do agente que esta
    executando - cada worker instala um ``ToolContext`` proprio no seu thread, mas
    compartilha ``findings``/``notes``/``store`` com o contexto raiz.
    """

    sandbox: Sandbox | None = None
    recorder: Recorder | None = None
    #: Diretorio de evidencia do run no host (prints de PoC, flows). None = nao persiste.
    evidence_dir: Path | None = None
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    store: GraphStore | None = None
    runtime: AgentRuntime | None = None
    agent_name: str = "orchestrator"
    #: Guarda-rails (camada ⑥) compartilhados entre os workers; None = sem gate.
    approval_policy: Policy | None = None
    noise: NoiseGuard | None = None
    budget: ScanBudget | None = None
    #: Escopo/RoE do engajamento. Quando presente, o tool ``shell`` barra comando
    #: cujo destino esteja fora (ver ``anubis.guard.target_gate``).
    scope: Scope | None = None
    #: Liga o target gate por comando (default ligado; desligável para lab).
    target_gate: bool = True
    #: Egress de pesquisa (OSINT): liberado SO para o gerente ``researcher`` - ele e o
    #: unico que pesquisa a web publica (protegido pelo boundary anti prompt-injection).
    #: Os demais agentes ficam restritos ao alvo in-scope + infra das ferramentas.
    allow_web_research: bool = False
    #: Diretorio de trabalho PERSISTENTE do agente DENTRO da sandbox (ex.:
    #: /root/anubis/<agente>). O shell e stateless (cada exec reinicia o CWD), entao o
    #: tool ``shell`` entra neste diretorio a cada comando: artefatos com caminho
    #: relativo caem aqui e PERSISTEM entre comandos, sem o agente gastar token
    #: redescobrindo onde esta nem recriando pasta. None = sem workdir (comando roda no
    #: CWD default do container).
    workdir: str | None = None
    #: Checkpoint do engajamento ANTERIOR (ao continuar um run): raciocinio do time,
    #: findings provados, credenciais/assets e onde o teste parou. A tool ``recall`` o
    #: devolve para master/researcher/planner consultarem. Vazio = engajamento novo.
    prior_checkpoint: str = ""
    #: Skills usadas nesta tarefa (injetadas no spawn + carregadas via load_skill),
    #: para a contabilidade de cobertura no finish.
    skills_used: set[str] = field(default_factory=set)
    #: Canal com o operador (chat do portal). O master usa via a tool ``ask_operator``:
    #: emite a pergunta no console (events) e aguarda a resposta (poll_inbox), parando
    #: so se o operador encerrar (should_terminate). None = sem canal (CLI/worker).
    events: EventSink | None = None
    poll_inbox: Callable[[], list[str]] | None = None
    should_terminate: Callable[[], bool] | None = None
    #: Lock que protege ``findings``/``notes`` (compartilhado entre os workers, que
    #: escrevem nas mesmas listas a partir de threads distintos).
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def add_finding(self, finding: Finding) -> None:
        with self.lock:
            self.findings.append(finding)

    def add_note(self, note: str) -> None:
        with self.lock:
            self.notes.append(note)


_CURRENT: contextvars.ContextVar[ToolContext | None] = contextvars.ContextVar(
    "anubis_tool_context", default=None
)


def current_context() -> ToolContext:
    """Devolve o contexto ativo ou levanta se nenhum foi instalado."""
    ctx = _CURRENT.get()
    if ctx is None:
        raise RuntimeError("nenhum ToolContext ativo - o runner deve instalá-lo antes das tools.")
    return ctx


def set_context(ctx: ToolContext | None) -> contextvars.Token[ToolContext | None]:
    """Instala ``ctx`` como contexto ativo; devolve o token para restauração."""
    return _CURRENT.set(ctx)


def reset_context(token: contextvars.Token[ToolContext | None]) -> None:
    _CURRENT.reset(token)
