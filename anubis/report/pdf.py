"""Camada ⑦ - gerador minimo de PDF (sem dependencia externa).

Produz um PDF 1.4 valido com texto em Helvetica, paginado. Nao e um motor de
layout: serve para materializar o relatorio textual de findings num arquivo PDF
portatil sem puxar uma lib pesada para o nucleo. O conteudo e codificado em
latin-1 (conjunto padrao do Helvetica); caracteres fora dele viram ``?``.
"""

from __future__ import annotations

_LINES_PER_PAGE = 52
_LEADING = 14
_FONT_SIZE = 10
_TOP = 790
_LEFT = 50


def _escape(text: str) -> str:
    out = text.encode("latin-1", errors="replace").decode("latin-1")
    return out.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _content_stream(lines: list[str]) -> bytes:
    parts = ["BT", f"/F1 {_FONT_SIZE} Tf", f"{_LEADING} TL", f"1 0 0 1 {_LEFT} {_TOP} Tm"]
    for i, line in enumerate(lines):
        if i:
            parts.append("T*")
        parts.append(f"({_escape(line)}) Tj")
    parts.append("ET")
    return "\n".join(parts).encode("latin-1")


def _paginate(lines: list[str]) -> list[list[str]]:
    if not lines:
        return [[""]]
    return [lines[i : i + _LINES_PER_PAGE] for i in range(0, len(lines), _LINES_PER_PAGE)]


def text_pdf(lines: list[str]) -> bytes:
    """Monta um PDF com ``lines`` (ja quebradas) em paginas A4-ish (612x792)."""
    pages = _paginate(lines)
    objects: list[bytes] = []

    # obj 1: catalog; obj 2: pages; obj 3: font. Paginas a partir do obj 4.
    page_obj_ids = [4 + 2 * p for p in range(len(pages))]
    content_obj_ids = [5 + 2 * p for p in range(len(pages))]

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("latin-1"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    for page_lines, content_id in zip(pages, content_obj_ids, strict=True):
        page_body = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        ).encode("latin-1")
        objects.append(page_body)
        stream = _content_stream(page_lines)
        content_body = b"<< /Length %d >>\nstream\n%b\nendstream" % (len(stream), stream)
        objects.append(content_body)

    # Reordena para casar os numeros de objeto: 1 catalog, 2 pages, 3 font, depois
    # intercalado (page, content) na ordem em que foram numerados.
    ordered: list[bytes] = [objects[0], objects[1], objects[2]]
    body_pairs = objects[3:]
    for i in range(len(pages)):
        ordered.append(body_pairs[2 * i])      # page
        ordered.append(body_pairs[2 * i + 1])  # content

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for idx, body in enumerate(ordered, start=1):
        offsets.append(len(out))
        out += f"{idx} 0 obj\n".encode("latin-1") + body + b"\nendobj\n"

    xref_pos = len(out)
    count = len(ordered) + 1
    out += f"xref\n0 {count}\n".encode("latin-1")
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode("latin-1")
    out += f"trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode(
        "latin-1"
    )
    return bytes(out)
