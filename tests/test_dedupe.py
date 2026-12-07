"""Dedupe de findings por assinatura de titulo (anti quase-duplicata).

A mesma vuln re-reportada por agentes/turnos diferentes ganha id novo e titulo
re-escrito (com/sem acento, aspas, pontuacao). O dedupe colapsa isso no consumo,
mantendo o representante de maior severidade / mais completo, sem fundir achados
de titulo realmente diferente.
"""

from __future__ import annotations

from anubis.graph.models import Finding, Severity
from anubis.report.dedupe import dedupe_findings, finding_signature


def _f(fid: str, title: str, severity: Severity = Severity.MEDIUM, **kw: object) -> Finding:
    return Finding(id=fid, title=title, severity=severity, **kw)  # type: ignore[arg-type]


def test_variacao_de_acento_e_aspas_colapsa() -> None:
    fs = [
        _f("f1", 'Antivírus contornável: EICAR aceito como "limpo"'),
        _f("f2", "Antivirus contornavel: EICAR aceito como 'limpo'"),
        _f("f3", "Antivirus contornavel: EICAR aceito como limpo"),
    ]
    out = dedupe_findings(fs)
    assert len(out) == 1  # acento/aspas/pontuacao sao a mesma assinatura


def test_titulos_diferentes_nao_fundem() -> None:
    fs = [
        _f("f1", "SQL injection no login"),
        _f("f2", "XSS refletido na busca"),
    ]
    assert len(dedupe_findings(fs)) == 2


def test_mantem_maior_severidade_e_mais_completo() -> None:
    magro = _f("f1", "Bypass do rate limit", Severity.LOW)
    gordo = _f(
        "f2",
        "bypass do RATE LIMIT",
        Severity.HIGH,
        description="detalhe tecnico longo " * 10,
        cwe="CWE-799",
    )
    out = dedupe_findings([magro, gordo])
    assert len(out) == 1
    assert out[0].id == "f2"  # maior severidade vence
    assert out[0].severity is Severity.HIGH


def test_ordem_de_primeira_aparicao_preservada() -> None:
    fs = [
        _f("a", "Primeiro achado"),
        _f("b", "Segundo achado"),
        _f("c", "primeiro ACHADO"),  # dup do primeiro
    ]
    out = dedupe_findings(fs)
    assert [f.title for f in out] == ["Primeiro achado", "Segundo achado"]


def test_sem_titulo_nao_agrupa() -> None:
    # Dois findings sem titulo nao viram um so (a duvida nunca funde achados).
    fs = [_f("f1", ""), _f("f2", "")]
    assert len(dedupe_findings(fs)) == 2


def test_idempotente() -> None:
    fs = [_f("f1", "Mesmo achado"), _f("f2", "mesmo ACHADO")]
    once = dedupe_findings(fs)
    assert dedupe_findings(once) == once


def test_assinatura_normaliza() -> None:
    a = _f("f1", "Escrita cross-tenant na importação")
    b = _f("f2", "Escrita cross-tenant na importacao")
    assert finding_signature(a) == finding_signature(b)
