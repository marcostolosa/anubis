"""Dedup semantico via LLM: colapsa o mesmo achado re-escrito, sem perder/duplicar.

O LLM trabalha por indice e a saida e validada: indice fora de faixa some, indice
nao citado vira grupo proprio, qualquer falha cai no dedup deterministico. A funcao
ITERA ate estabilizar; o gateway de teste devolve respostas em sequencia e, ao
esgotar, grupos vazios (que encerram a iteracao sem fundir mais nada).
"""

from __future__ import annotations

from typing import Any

from anubis.graph.models import Finding, Severity
from anubis.report.semantic_dedupe import semantic_dedupe_findings


class _FakeResp:
    def __init__(self, content: str) -> None:
        self.content = content


class _FakeGateway:
    """Gateway de teste: devolve respostas em sequencia; esgotou -> grupos vazios (estavel).

    Com ``boom=True`` levanta na primeira chamada, para testar o fallback.
    """

    def __init__(self, responses: list[str] | None = None, *, boom: bool = False) -> None:
        self._responses = list(responses or [])
        self._boom = boom
        self.calls = 0

    def complete(self, messages: list[dict[str, Any]], *, model: str | None = None) -> _FakeResp:
        self.calls += 1
        if self._boom:
            raise RuntimeError("LLM fora do ar")
        if self._responses:
            return _FakeResp(self._responses.pop(0))
        return _FakeResp('{"groups": []}')  # estavel: nada mais a fundir


def _f(fid: str, title: str, sev: Severity = Severity.MEDIUM, **kw: object) -> Finding:
    return Finding(id=fid, title=title, severity=sev, **kw)  # type: ignore[arg-type]


def test_colapsa_grupos_semanticos() -> None:
    fs = [
        _f("a", "Borda aceita TLS 1.0 e 1.1"),
        _f("b", "Bypass do rate limit do nginx"),
        _f("c", "TLS 1.0/1.1 aceitos na borda HAProxy"),  # = a, texto diferente
        _f("d", "SSRF de saida no SMTP"),
    ]
    gw = _FakeGateway(['{"groups": [[0, 2], [1], [3]]}'])
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 3
    titles = {f.title for f in out}
    assert "Bypass do rate limit do nginx" in titles
    assert "SSRF de saida no SMTP" in titles


def test_indice_nao_citado_vira_singleton() -> None:
    # O LLM so citou 0 e 1; o indice 2 e 3 nao podem sumir.
    fs = [_f("a", "Vuln A"), _f("b", "Vuln B"), _f("c", "Vuln C"), _f("d", "Vuln D")]
    gw = _FakeGateway(['{"groups": [[0, 1]]}'])
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 3  # A+B juntos, C e D sozinhos
    titles = {f.title for f in out}
    assert "Vuln C" in titles and "Vuln D" in titles


def test_representante_e_o_de_maior_severidade() -> None:
    fs = [
        _f("a", "Mesmo achado X", Severity.LOW),
        _f("b", "achado reescrito B", Severity.CRITICAL),
        _f("c", "achado de novo C", Severity.MEDIUM),
    ]
    gw = _FakeGateway(['{"groups": [[0, 1, 2]]}'])
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 1
    assert out[0].severity is Severity.CRITICAL


def test_itera_ate_estabilizar() -> None:
    # 1a passada (4 itens) funde 0+1 -> 3; 2a passada (3 itens) funde o residual -> 2.
    # Na 3a o loop retorna antes de chamar o LLM (len < 3), entao sao 2 chamadas.
    fs = [_f("a", "Alpha um"), _f("b", "Beta dois"), _f("c", "Gama tres"), _f("d", "Delta quatro")]
    gw = _FakeGateway(['{"groups": [[0, 1], [2], [3]]}', '{"groups": [[0, 2], [1]]}'])
    out = semantic_dedupe_findings(fs, gw)
    assert gw.calls == 2  # 2 passadas que fundem; a lista cai abaixo de 3 e para
    assert len(out) == 2


def test_fallback_quando_llm_falha() -> None:
    fs = [_f("a", "Achado Um"), _f("b", "Achado Dois"), _f("c", "Achado Tres")]
    gw = _FakeGateway(boom=True)
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 3  # LLM explode -> devolve a lista (nada fundido, nada perdido)


def test_json_malformado_cai_no_deterministico() -> None:
    fs = [_f("a", "Xis"), _f("b", "Ipsilon"), _f("c", "Zeta")]
    gw = _FakeGateway(["isso nao e json"])
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 3


def test_resposta_com_cerca_markdown() -> None:
    fs = [_f("a", "A1"), _f("b", "B2"), _f("c", "C3")]
    gw = _FakeGateway(['```json\n{"groups": [[0,1,2]]}\n```'])
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 1


def test_indice_fora_de_faixa_ignorado_sem_quebrar() -> None:
    fs = [_f("a", "A"), _f("b", "B"), _f("c", "C")]
    gw = _FakeGateway(['{"groups": [[0, 99], [1], [2]]}'])  # 99 nao existe
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 3  # nada perdido, nada duplicado


def test_resposta_com_cerca_sem_rotulo_json() -> None:
    # Cerca de codigo sem o rotulo "json" tambem e tolerada (ramo de abertura ```).
    fs = [_f("a", "A1"), _f("b", "B2"), _f("c", "C3")]
    gw = _FakeGateway(['```\n{"groups": [[0, 1, 2]]}\n```'])
    out = semantic_dedupe_findings(fs, gw)
    assert len(out) == 1
