"""Testes de hardening da Onda 4: boundary (S-005), secret_key (S-010), bind (S-009)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from anubis.core.orchestration import UNTRUSTED_OUTPUT_TOOLS
from anubis.portal.config import PortalSettings
from anubis.proxy.recorder import Recorder, RecorderError


def test_s005_proxy_e_screenshot_sao_nao_confiaveis() -> None:
    # saida derivada do alvo (proxy_flows, screenshot) passa pelo boundary com nonce
    assert {"shell", "proxy_flows", "screenshot"} <= UNTRUSTED_OUTPUT_TOOLS


def test_s010_secret_key_efemera_em_debug() -> None:
    s = PortalSettings(debug=True, secret_key="")
    assert len(s.secret_key) >= 20  # gerou uma efemera


def test_s010_secret_key_obrigatoria_em_prod() -> None:
    with pytest.raises(ValidationError):
        PortalSettings(debug=False, secret_key="")


def test_s010_secret_key_explicita_e_mantida() -> None:
    chave = "chave-fixa-de-producao"  # noqa: S105 - valor de teste, nao credencial real
    s = PortalSettings(debug=False, secret_key=chave)
    assert s.secret_key == chave


def test_s009_recorder_bind_default_loopback(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, list[str]] = {}

    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        raise OSError("nao sobe de verdade no teste")

    import anubis.proxy.recorder as recorder_mod

    monkeypatch.setattr(recorder_mod.shutil, "which", lambda _name: "/usr/bin/mitmdump")
    monkeypatch.setattr(recorder_mod.subprocess, "Popen", fake_popen)
    rec = Recorder(storage_dir=tmp_path)
    with pytest.raises(RecorderError):
        rec.start(port=18788)

    cmd = captured["cmd"]
    assert "127.0.0.1" in cmd  # bind em loopback por padrao
    assert "0.0.0.0" not in cmd  # noqa: S104 - verifica que NAO faz bind em todas as ifaces
