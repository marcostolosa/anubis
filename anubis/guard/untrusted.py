"""Camada ⑥ - fronteira de conteudo nao-confiavel (INSTRUCTIONS secao 6).

Toda saida de ferramenta (stdout de comando, corpo HTTP, conteudo de arquivo) e
dado nao-confiavel: pode conter texto que tenta se passar por instrucao do
sistema ou do operador. Antes de voltar ao LLM, o conteudo e embrulhado entre
marcadores com um nonce aleatorio, para o agente distinguir dado de instrucao e
para que texto injetado nao consiga forjar o marcador de fechamento.
"""

from __future__ import annotations

import re
import secrets

#: Prefixos dos marcadores de fronteira (o nonce e anexado em runtime).
OPEN_PREFIX = "<<ANUBIS_UNTRUSTED "
CLOSE_PREFIX = "<<END "
_MARKER = ">>"

_ANY_MARKER = re.compile(r"<<(?:ANUBIS_UNTRUSTED|END)\b[^>]*>>")


def wrap(output: str, nonce: str | None = None) -> str:
    """Embrulha ``output`` como dado nao-confiavel entre marcadores com nonce.

    Qualquer marcador pre-existente no conteudo e neutralizado para que texto
    injetado nao feche a fronteira cedo nem forje uma nova.
    """
    nonce = nonce or secrets.token_hex(6)
    safe = _ANY_MARKER.sub("<<redacted>>", output)
    return f"{OPEN_PREFIX}{nonce}{_MARKER}\n{safe}\n{CLOSE_PREFIX}{nonce}{_MARKER}"


def is_wrapped(text: str) -> bool:
    """Diz se ``text`` ja esta embrulhado por :func:`wrap`."""
    return text.startswith(OPEN_PREFIX) and text.rstrip().endswith(_MARKER)
