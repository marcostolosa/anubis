"""Testes do validador do editor de skills (painel).

Garante que ``validate_source`` bloqueia conteudo que quebraria o catalogo, ou
seja, que o contrato cobrado aqui e o mesmo de ``test_skills_loader.py``.
"""

from __future__ import annotations

from anubis.skills.loader import REQUIRED_SECTIONS, validate_source

_CORPO_OK = "\n\n".join(f"{secao}\nconteudo." for secao in REQUIRED_SECTIONS)

_SKILL_OK = f"""---
name: exemplo
description: skill de exemplo para teste
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

{_CORPO_OK}
"""


def test_skill_valida_passa() -> None:
    assert validate_source(_SKILL_OK) is None


def test_sem_frontmatter_falha() -> None:
    assert validate_source("# so corpo, sem frontmatter") is not None


def test_yaml_quebrado_falha() -> None:
    texto = "---\nname: [sem, fechar\n---\n\ncorpo"
    assert validate_source(texto) is not None


def test_sem_name_falha() -> None:
    texto = _SKILL_OK.replace("name: exemplo\n", "")
    erro = validate_source(texto)
    assert erro is not None and "name" in erro


def test_license_errada_falha() -> None:
    texto = _SKILL_OK.replace("Apache-2.0", "MIT")
    erro = validate_source(texto)
    assert erro is not None and "license" in erro


def test_author_errado_falha() -> None:
    texto = _SKILL_OK.replace("author: anubis", "author: outro")
    erro = validate_source(texto)
    assert erro is not None and "author" in erro


def test_sem_category_falha() -> None:
    texto = _SKILL_OK.replace("  category: exploit\n", "")
    erro = validate_source(texto)
    assert erro is not None and "category" in erro


def test_secao_obrigatoria_ausente_falha() -> None:
    texto = _SKILL_OK.replace("## Procedimento", "## Outra coisa")
    erro = validate_source(texto)
    assert erro is not None and "## Procedimento" in erro


def test_corpo_vazio_falha() -> None:
    texto = """---
name: exemplo
description: desc
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

"""
    assert validate_source(texto) is not None
