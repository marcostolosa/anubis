"""Diff de findings entre runs (``anubis.report.diff``)."""

from __future__ import annotations

from anubis.graph.models import Finding, Severity
from anubis.report.diff import FindingsDiff, diff_findings, render_diff


def _f(title: str, sev: Severity = Severity.MEDIUM, fid: str = "") -> Finding:
    return Finding(id=fid or title, title=title, severity=sev)


def test_diff_classifica_corrigido_aberto_e_novo() -> None:
    prev = [_f("SQLi no login"), _f("XSS refletido"), _f("Diretorio listavel")]
    curr = [_f("XSS refletido"), _f("SSRF no webhook")]
    d = diff_findings(prev, curr)
    fixed = {f.title for f in d.fixed}
    still = {f.title for f in d.still_open}
    new = {f.title for f in d.new}
    assert fixed == {"SQLi no login", "Diretorio listavel"}  # sumiram: provavel correcao
    assert still == {"XSS refletido"}  # persiste
    assert new == {"SSRF no webhook"}  # novo
    assert d.changed is True


def test_diff_casa_por_assinatura_normalizada() -> None:
    # mesmo achado com variacao mecanica de titulo nao conta como novo + corrigido
    prev = [_f("SQL Injection")]
    curr = [_f("sql injection!!")]
    d = diff_findings(prev, curr)
    assert d.fixed == []
    assert d.new == []
    assert len(d.still_open) == 1


def test_diff_sem_mudanca_quando_identico() -> None:
    itens = [_f("XSS"), _f("CSRF")]
    d = diff_findings(itens, itens)
    assert d.changed is False
    assert len(d.still_open) == 2


def test_diff_primeiro_teste_tudo_novo() -> None:
    d = diff_findings([], [_f("SSRF"), _f("IDOR")])
    assert {f.title for f in d.new} == {"SSRF", "IDOR"}
    assert d.fixed == []


def test_render_diff_resume_contagens() -> None:
    d = FindingsDiff(fixed=[_f("A")], still_open=[_f("B")], new=[_f("C"), _f("D")])
    txt = render_diff(d, when="2026-12-01")
    assert "1 corrigido(s)" in txt
    assert "1 ainda aberto(s)" in txt
    assert "2 novo(s)" in txt
    assert "2026-12-01" in txt
