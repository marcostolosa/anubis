"""Dedup SEMANTICO de findings via LLM.

Heuristica por titulo (ver ``anubis.report.dedupe``) so colapsa variacao mecanica
(acento, caixa, pontuacao). Quando o MESMO achado e re-reportado por agentes/turnos
diferentes com o titulo RE-ESCRITO ("Borda aceita TLS 1.0..." vs "TLS 1.0/1.1
aceitos na borda HAProxy..."), string nao casa. Aqui o LLM agrupa por SIGNIFICADO.

Seguranca do relatorio de pentest:
- O LLM trabalha por INDICE, nunca por id (nao tem como inventar/perder finding).
- A saida e VALIDADA: indice fora de faixa ou repetido e ignorado; indice nao citado
  vira grupo proprio. Logo nenhum achado some nem e duplicado pela resposta do LLM.
- De cada grupo fica o representante de MAIOR severidade / mais completo (mesma regra
  do dedupe deterministico).
- Qualquer falha (LLM indisponivel, JSON ruim) cai no dedupe deterministico: o
  resultado nunca fica pior do que sem esta etapa.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence

from anubis.graph.models import Finding
from anubis.report.dedupe import _better, dedupe_findings

_PROMPT = """Voce e um engenheiro de seguranca consolidando os achados (findings) de um \
pentest. Varios agentes reportaram os MESMOS achados com textos re-escritos de formas \
diferentes. Agrupe os indices que descrevem a MESMA vulnerabilidade: mesma causa-raiz no \
mesmo ativo/endpoint, MESMO que o titulo, o angulo, a porta citada ou o nivel de detalhe \
mudem.

Regras:
- Seja THOROUGH: se dois descrevem o mesmo problema no mesmo lugar, AGRUPE. O objetivo e \
ZERO duplicata no relatorio final.
- Mas vulnerabilidades REALMENTE diferentes (causa-raiz ou ativo distinto) NUNCA vao no \
mesmo grupo - juntar achados distintos esconde risco do cliente.
- Cada indice aparece em EXATAMENTE um grupo. Indices sozinhos viram grupo de um.
- Responda APENAS com JSON: {{"groups": [[1,4,7],[2],[3,5]]}} - listas de indices (inteiros).

Achados (indice: titulo | componente | resumo):
{items}"""


def _item_line(idx: int, finding: Finding) -> str:
    """Linha de contexto do finding para o LLM: titulo + componente afetado + resumo."""
    comp = ", ".join(finding.affected_components[:3]) if finding.affected_components else "-"
    desc = " ".join((finding.description or "").split())[:200]
    return f"{idx}: {finding.title} | {comp} | {desc}"


def _parse_groups(text: str, n: int) -> list[list[int]] | None:
    """Extrai ``groups`` do JSON da resposta; devolve None se nao der para parsear."""
    if not text:
        return None
    snippet = text.strip()
    # Tira cerca de codigo markdown, se houver.
    snippet = re.sub(r"(?:^```(?:json)?)|(?:```$)", "", snippet, flags=re.MULTILINE).strip()
    # Pega o primeiro objeto {...} da resposta.
    match = re.search(r"\{.*\}", snippet, flags=re.DOTALL)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
    except (ValueError, TypeError):
        return None
    groups = data.get("groups") if isinstance(data, dict) else None
    if not isinstance(groups, list):
        return None
    out: list[list[int]] = []
    for grp in groups:
        if not isinstance(grp, list):
            continue
        idxs = [int(x) for x in grp if isinstance(x, (int, float)) and 0 <= int(x) < n]
        if idxs:
            out.append(idxs)
    return out


def _collapse(findings: Sequence[Finding], groups: list[list[int]]) -> list[Finding]:
    """Colapsa cada grupo no representante; indice nao citado vira grupo proprio.

    Primeira ocorrencia de um indice vence (ignora repeticao), e a ordem segue a
    primeira aparicao de cada grupo na lista original.
    """
    assigned: dict[int, int] = {}  # indice do finding -> id do grupo
    for gid, grp in enumerate(groups):
        for idx in grp:
            assigned.setdefault(idx, gid)
    # Indices nao citados pelo LLM: cada um e seu proprio grupo (nada se perde).
    next_gid = len(groups)
    for idx in range(len(findings)):
        if idx not in assigned:
            assigned[idx] = next_gid
            next_gid += 1
    # Representante por grupo (maior severidade / mais completo) + ordem estavel.
    rep: dict[int, Finding] = {}
    order: list[int] = []
    for idx, finding in enumerate(findings):
        gid = assigned[idx]
        current = rep.get(gid)
        if current is None:
            rep[gid] = finding
            order.append(gid)
        elif _better(finding, current):
            rep[gid] = finding
    return [rep[gid] for gid in order]


def semantic_dedupe_findings(
    findings: Iterable[Finding], gateway: object, *, model: str | None = None
) -> list[Finding]:
    """Dedup semantico via LLM, com pre-passo deterministico e fallback seguro.

    ``gateway`` e um ``anubis.llm.gateway.LLMGateway`` (passado como ``object`` para
    nao acoplar este modulo ao import pesado). Em qualquer falha, devolve o resultado
    do dedupe deterministico - nunca pior do que o estado atual.
    """
    # Pre-passo: colapsa variacoes mecanicas -> menos itens, chamada ao LLM mais barata.
    base = dedupe_findings(list(findings))

    # Itera ate estabilizar: cada passada ve uma lista mais curta, entao pega residuais
    # que a anterior deixou passar. Para quando nao colapsa mais (ou no teto de passadas).
    for _ in range(4):
        if len(base) < 3:
            return base
        items = "\n".join(_item_line(i, f) for i, f in enumerate(base))
        messages = [{"role": "user", "content": _PROMPT.format(items=items)}]
        try:
            resp = gateway.complete(messages, model=model)  # type: ignore[attr-defined]
            groups = _parse_groups(getattr(resp, "content", "") or "", len(base))
        except Exception:  # noqa: BLE001 - qualquer falha de LLM cai no deterministico
            return base
        if not groups:
            return base
        collapsed = _collapse(base, groups)
        if len(collapsed) >= len(base):
            return collapsed  # estabilizou: nada mais a fundir
        base = collapsed
    return base
