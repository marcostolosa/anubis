"""Cliente de envio ao SysReptor (instancia ao vivo).

Diferente de ``anubis.report.sysreptor`` (que so exporta o JSON), este cliente
cria um projeto a partir de um design e sobe os findings via API REST. Usado
pelo portal: "Enviar ao SysReptor". A URL/token/design/template ficam na config
do portal (nunca versionados).

Endpoints da API REST do SysReptor usados (todos com barra final, auth por
``Authorization: Bearer <token>``):

- ``GET /api/v1/pentestusers/self/``   valida a conexao/token.
- ``GET /api/v1/projecttypes/``        lista os designs (a API chama de "project
  types"; sao a mesma coisa que "project designs").
- ``GET /api/v1/findingtemplates/``    lista os templates de finding.
- ``POST /api/v1/pentestprojects/``    cria o projeto a partir do design.
- ``POST .../findings/`` (ou ``.../findings/fromtemplate/`` quando ha template).

As listagens sao paginadas (DRF: ``{"results": [...], "next": <url|null>}``);
``_collect`` segue o ``next`` ate o fim.
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from typing import Any

import httpx

from anubis.graph.models import Finding

#: Timeout generoso: o SysReptor pode demorar para INSTANCIAR um design (criar o
#: projeto) ou processar um finding. O connect e curto (host fora falha rapido), mas a
#: LEITURA tem folga para a operacao pesada terminar em vez de abortar em 30s.
_TIMEOUT = httpx.Timeout(connect=10.0, read=120.0, write=60.0, pool=10.0)


class SysReptorError(RuntimeError):
    """Falha ao falar com o SysReptor (rede, auth ou validacao de campo)."""


def _finding_data(finding: Finding) -> dict[str, object]:
    """Mapeia um Finding do ANUBIS para os campos de finding do design.

    Campos usados (campos padrao do design SysReptor): title, severity (enum
    direto info|low|medium|high|critical), cvss_score, external_id, description e
    evidence. Campos ausentes sao omitidos (o SysReptor aceita dados parciais).
    """
    # IDs do design (SEIDOR - Pentest Externo). Campos OBRIGATORIOS (affected_components,
    # description, recommendation) ganham um TODO quando vazios para o envio nunca falhar
    # na validacao do design. O OWASP (sem campo proprio no design) vira referencia.
    refs = list(finding.references)
    if finding.owasp:
        refs.append(f"OWASP: {finding.owasp}")
    data: dict[str, object] = {
        "title": finding.title,
        "severity": finding.severity.value,
        "external_id": finding.id,
        "affected_components": finding.affected_components or ["TODO: recurso afetado"],
        "description": finding.description or "TODO: descricao tecnica do achado",
        "recommendation": finding.recommendation or "TODO: como corrigir",
    }
    if finding.custom_id:
        data["custom_id"] = finding.custom_id
    if finding.cwe:
        data["cwe"] = finding.cwe
    if finding.cve:
        data["cve"] = finding.cve
    if finding.cvss is not None:
        data["cvss_score"] = finding.cvss
    if finding.cvss_vector:
        data["cvss"] = finding.cvss_vector
    if finding.impact:
        data["impact"] = finding.impact
    if finding.poc:
        data["reproduction_steps"] = finding.poc
    if finding.evidence:
        data["evidence"] = finding.evidence
    if refs:
        data["references"] = refs
    return data


def _offending_fields(body: object) -> list[str]:
    """Campos que o SysReptor reclamou num 400 de validacao (DRF).

    O corpo vem como ``{"data": {"cwe": ["Not a valid CWE"], ...}}`` (erros aninhados
    sob ``data``, porque enviamos ``{"data": {...}}``) ou direto ``{"campo": [...]}}``.
    Devolve as chaves cujo valor e uma lista de mensagens de erro.
    """
    out: list[str] = []
    if isinstance(body, dict):
        inner = body.get("data")
        scope = inner if isinstance(inner, dict) else body
        for key, val in scope.items():
            if isinstance(val, list) and val and all(isinstance(x, str) for x in val):
                out.append(str(key))
    return out


def _template_title(item: dict[str, Any]) -> str:
    """Titulo legivel de um finding template (traducao principal -> data.title).

    Prefere a traducao com ``is_main: true``; cai para a primeira. Sem titulo,
    devolve um rotulo com o id curto para o operador ainda conseguir escolher.
    """
    translations = item.get("translations")
    if isinstance(translations, list) and translations:
        main = next(
            (t for t in translations if isinstance(t, dict) and t.get("is_main")), None
        )
        chosen = main if main is not None else translations[0]
        if isinstance(chosen, dict):
            data = chosen.get("data")
            if isinstance(data, dict) and data.get("title"):
                return str(data["title"])
    return f"template {str(item.get('id', ''))[:8]}"


def _join_tags(tags: object) -> str:
    if isinstance(tags, list):
        return ", ".join(str(t) for t in tags if t)
    return ""


class SysReptorClient:
    """Cria projeto a partir de um design e sobe os findings."""

    def __init__(
        self,
        base_url: str,
        token: str,
        design_id: str,
        finding_template_id: str = "",
    ) -> None:
        self.base = base_url.rstrip("/")
        self.design_id = design_id
        self.finding_template_id = finding_template_id
        self._headers = {"Authorization": f"Bearer {token}"}

    def _do(self, method: str, path: str, body: object | None = None) -> httpx.Response:
        """Faz a request com timeout generoso e retenta ERROS DE CONEXAO (host fora
        transitoriamente). NAO retenta timeout de leitura num POST, para nao arriscar
        duplicar um finding (o POST pode ter chegado antes do timeout). ``path`` pode
        ser uma rota (vira base + path) ou uma URL absoluta (o ``next`` da paginacao DRF).
        """
        url = path if path.startswith("http") else f"{self.base}{path}"
        last: Exception | None = None
        for attempt in range(3):
            try:
                with httpx.Client(timeout=_TIMEOUT) as client:
                    return client.request(method, url, headers=self._headers, json=body)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
                last = exc
                time.sleep(1.5 * (attempt + 1))  # backoff curto entre tentativas de conexao
            except httpx.HTTPError as exc:
                raise SysReptorError(f"falha de rede ao falar com o SysReptor: {exc}") from exc
        raise SysReptorError(f"SysReptor inalcancavel apos 3 tentativas de conexao: {last}")

    def _request(self, method: str, path: str, body: object | None = None) -> dict[str, object]:
        resp = self._do(method, path, body)
        if resp.status_code >= 400:
            raise SysReptorError(f"SysReptor respondeu {resp.status_code}: {resp.text[:300]}")
        result = resp.json()
        if isinstance(result, dict):
            return result
        # Endpoint sem paginacao devolve lista crua: embrulha como ``results``.
        if isinstance(result, list):
            return {"results": result}
        return {"value": result}

    def _raw(self, method: str, path: str, body: object | None = None) -> tuple[int, object]:
        """Como ``_request``, mas devolve ``(status, corpo)`` sem levantar em 4xx/5xx.

        Usado pelo envio de finding, que precisa inspecionar o 400 de validacao para
        remover o campo reclamado e retentar.
        """
        resp = self._do(method, path, body)
        try:
            return resp.status_code, resp.json()
        except ValueError:
            return resp.status_code, resp.text

    def _send_finding_data(self, method: str, path: str, data: dict[str, object]) -> None:
        """Envia ``{"data": data}``; se o SysReptor recusar um CAMPO (400 de validacao),
        remove so esse campo e retenta - um campo ruim (ex.: um CWE invalido que o
        modelo inventou) nunca derruba o finding inteiro. Os valores de cwe/cve removidos
        viram referencia, para a informacao nao se perder.
        """
        attempt = dict(data)
        dropped: list[str] = []
        for _ in range(8):
            status, body = self._raw(method, path, {"data": attempt})
            if status < 400:
                return
            bad = [f for f in _offending_fields(body) if f in attempt]
            if not bad:
                raise SysReptorError(f"SysReptor respondeu {status}: {str(body)[:300]}")
            for field in bad:
                value = attempt.pop(field, None)
                dropped.append(field)
                if field in ("cwe", "cve") and value:
                    refs = attempt.setdefault("references", [])
                    if isinstance(refs, list):
                        refs.extend(value if isinstance(value, list) else [str(value)])
        raise SysReptorError(
            "SysReptor recusou o finding mesmo apos remover os campos reclamados "
            f"({', '.join(dict.fromkeys(dropped))})"
        )

    def _collect(self, path: str, *, max_pages: int = 30) -> list[dict[str, Any]]:
        """Junta todos os itens de um endpoint de lista, seguindo a paginacao."""
        items: list[dict[str, Any]] = []
        url: str | None = path
        pages = 0
        while url and pages < max_pages:
            data = self._request("GET", url)
            results = data.get("results")
            if isinstance(results, list):
                items.extend(x for x in results if isinstance(x, dict))
            nxt = data.get("next")
            url = nxt if isinstance(nxt, str) and nxt else None
            pages += 1
        return items

    def test(self) -> str:
        """Valida a conexao/token; devolve o usuario autenticado."""
        me = self._request("GET", "/api/v1/pentestusers/self/")
        return str(me.get("username") or "?")

    def list_designs(self) -> list[dict[str, str]]:
        """Lista os designs do SysReptor (project types): ``{id, name, scope}``."""
        out: list[dict[str, str]] = []
        for item in self._collect("/api/v1/projecttypes/"):
            if not item.get("id"):
                continue
            out.append(
                {
                    "id": str(item["id"]),
                    "name": str(item.get("name") or f"design {str(item['id'])[:8]}"),
                    "scope": str(item.get("scope", "")),
                }
            )
        out.sort(key=lambda d: d["name"].lower())
        return out

    def list_templates(self) -> list[dict[str, str]]:
        """Lista os finding templates do SysReptor: ``{id, name, tags}``."""
        out: list[dict[str, str]] = []
        for item in self._collect("/api/v1/findingtemplates/"):
            if not item.get("id"):
                continue
            out.append(
                {
                    "id": str(item["id"]),
                    "name": _template_title(item),
                    "tags": _join_tags(item.get("tags")),
                }
            )
        out.sort(key=lambda t: t["name"].lower())
        return out

    def project_url(self, project_id: str) -> str:
        """URL da pagina do projeto no SysReptor."""
        return f"{self.base}/projects/{project_id}/"

    def create_project(self, name: str) -> str:
        """Cria um projeto a partir do design configurado; devolve o id."""
        project = self._request(
            "POST",
            "/api/v1/pentestprojects/",
            {"name": name, "project_type": self.design_id},
        )
        project_id = project.get("id")
        if not project_id:
            raise SysReptorError("SysReptor nao retornou o id do projeto criado")
        return str(project_id)

    def _existing_external_ids(self, project_id: str) -> set[str]:
        """``external_id`` dos findings que o projeto JA tem (dedupe de reenvio)."""
        out: set[str] = set()
        for item in self._collect(f"/api/v1/pentestprojects/{project_id}/findings/"):
            data = item.get("data")
            if isinstance(data, dict) and data.get("external_id"):
                out.add(str(data["external_id"]))
        return out

    def push_findings(self, project_id: str, findings: Iterable[Finding]) -> int:
        """Sobe os findings ao projeto, PULANDO os que ja estao la (external_id).

        Devolve quantos findings NOVOS foram criados - reenviar o mesmo scan ao
        mesmo projeto nao duplica nada.
        """
        existing = self._existing_external_ids(project_id)
        created = 0
        for finding in findings:
            if finding.id in existing:
                continue
            self._create_finding(project_id, finding)
            created += 1
        return created

    def push(self, name: str, findings: Iterable[Finding]) -> str:
        """Cria o projeto do design e sobe os findings. Devolve a URL do projeto."""
        project_id = self.create_project(name)
        self.push_findings(project_id, findings)
        return self.project_url(project_id)

    def _create_finding(self, project_id: str, finding: Finding) -> None:
        """Cria um finding no projeto.

        Com ``finding_template_id`` configurado, instancia a partir do template
        (``fromtemplate``) e sobrescreve com os dados do ANUBIS; se o SysReptor
        recusar essa rota, cai para o create direto (nunca perde o finding).
        """
        data = _finding_data(finding)
        if self.finding_template_id:
            try:
                created = self._request(
                    "POST",
                    f"/api/v1/pentestprojects/{project_id}/findings/fromtemplate/",
                    {"template": self.finding_template_id, "template_language": None},
                )
                fid = created.get("id")
                if fid:
                    self._send_finding_data(
                        "PATCH",
                        f"/api/v1/pentestprojects/{project_id}/findings/{fid}/",
                        data,
                    )
                    return
            except SysReptorError:
                pass  # template indisponivel/idioma: cai para o create direto
        self._send_finding_data(
            "POST",
            f"/api/v1/pentestprojects/{project_id}/findings/",
            data,
        )
