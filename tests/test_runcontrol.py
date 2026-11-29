"""Testes do RunControl: cursores por leitor thread-safe (C-010)."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from anubis.core.events import RunControl


def test_cursors_concorrentes_sem_crash(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox.jsonl"
    inbox.write_text(
        "\n".join(json.dumps({"to": "todos", "text": f"m{i}"}) for i in range(50)) + "\n",
        encoding="utf-8",
    )
    rc = RunControl(tmp_path)
    errors: list[Exception] = []

    def hammer(name: str) -> None:
        try:
            for _ in range(100):
                rc.poll_inbox_for(name)
                rc.peek_for(name)
        except Exception as exc:  # noqa: BLE001 - qualquer erro de corrida reprova o teste
            errors.append(exc)

    threads = [threading.Thread(target=hammer, args=(f"w{i}",)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []


def test_cada_leitor_consome_uma_vez(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox.jsonl"
    inbox.write_text(json.dumps({"to": "todos", "text": "ola"}) + "\n", encoding="utf-8")
    rc = RunControl(tmp_path)
    assert rc.poll_inbox_for("recon-1") == ["ola"]
    assert rc.poll_inbox_for("recon-1") == []  # cursor avancou: nao reentrega
    assert rc.poll_inbox_for("recon-2") == ["ola"]  # outro leitor tem cursor proprio
