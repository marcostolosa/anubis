"""Tool `recall` - consulta TODO o historico/memoria do engajamento.

Devolve a memoria do time numa chamada so:
- o que ja foi PROVADO/mapeado/anotado NESTE run (findings, assets e notas do grafo);
- o CHECKPOINT do engajamento ANTERIOR, quando este run e uma continuacao.

Serve ao master/planner/researcher para retomar de onde paramos e ao REPORTER para
consultar tudo e montar o relatorio completo, sem perder contexto.
"""

from __future__ import annotations

from anubis.report.dedupe import dedupe_findings
from anubis.tools.base import tool
from anubis.tools.context import current_context

_MAX = 12000


@tool(
    "recall",
    "Consulta TODO o historico do engajamento (memoria do time): findings, assets e "
    "notas ja levantados neste run + o checkpoint do run anterior (se for continuacao). "
    "Use para retomar de onde paramos e, no REPORTER, para montar o relatorio completo.",
)
def recall() -> str:
    ctx = current_context()
    sections: list[str] = []

    store = getattr(ctx, "store", None)
    if store is not None:
        # Dedupe por assinatura de titulo: o board NAO mostra a mesma vuln re-reportada
        # varias vezes (cada report ganha id novo). Assim um agente que consulta o
        # historico ve que o achado JA existe e nao o reporta de novo.
        findings = dedupe_findings(store.graph.findings.values())
        if findings:
            lines = [f"FINDINGS ATE AGORA ({len(findings)}):"]
            lines += [
                f"- [{f.severity.value}] {f.title} (status: {f.status.value})"
                for f in findings[:80]
            ]
            if len(findings) > 80:
                extra = len(findings) - 80
                lines.append(f"- ... (+{extra} achados; use o REPORTER para ver todos)")
            sections.append("\n".join(lines))
        assets = list(store.graph.assets.values())
        if assets:
            lines = [f"ASSETS MAPEADOS ({len(assets)}):"]
            lines += [f"- {a.kind.value}: {a.value}" for a in assets[:40]]
            sections.append("\n".join(lines))

    notes = list(ctx.notes)
    if notes:
        lines = [f"NOTAS/FATOS DO TIME ({len(notes)}):"]
        lines += [f"- {n[:300]}" for n in notes[-40:]]
        sections.append("\n".join(lines))

    checkpoint = (ctx.prior_checkpoint or "").strip()
    if checkpoint:
        sections.append("CHECKPOINT DO ENGAJAMENTO ANTERIOR:\n" + checkpoint)

    if not sections:
        return "[recall] sem historico ainda: engajamento novo, comece pelo recon."
    return ("HISTORICO DO ENGAJAMENTO (memoria do time):\n\n" + "\n\n".join(sections))[:_MAX]
