"""Cliente de envio ao SysReptor (instancia ao vivo).

Diferente de ``anubis.report.sysreptor`` (que so exporta o JSON), este cliente
cria um projeto a partir de um design/template e sobe os findings via API REST.
Usado pelo portal: "Enviar ao SysReptor". A URL/token/design ficam na config do
portal (nunca versionados).
"""

from __future__ import annotations

from collections.abc import Iterable

import httpx

from anubis.graph.models import Finding


class SysReptorError(RuntimeError):
    """Falha ao falar com o SysReptor (rede, auth ou validacao de campo)."""


def _finding_data(finding: Finding) -> dict[str, object]:
    """Mapeia um Finding do ANUBIS para os campos de finding do design.

    Campos usados (campos padrao do design SysReptor): title, severity (enum
    direto info|low|medium|high|critical), cvss_score, external_id, description e
    evidence. Campos ausentes sao omitidos (o SysReptor aceita dados parciais).
    """
    data: dict[str, object] = {
        "title": finding.title,
        "severity": finding.severity.value,
        "external_id": finding.id,
    }
    if finding.cvss is not None:
        data["cvss_score"] = finding.cvss
    if finding.owasp:
        data["custom_id"] = finding.owasp
    if finding.description:
        data["description"] = finding.description
    if finding.poc:
        data["evidence"] = finding.poc
    return data


class SysReptorClient:
    """Cria projeto a partir de um design e sobe os findings."""

    def __init__(self, base_url: str, token: str, design_id: str) -> None:
        self.base = base_url.rstrip("/")
        self.design_id = design_id
        self._headers = {"Authorization": f"Bearer {token}"}

    def _request(self, method: str, path: str, body: object | None = None) -> dict[str, object]:
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.request(
                    method, f"{self.base}{path}", headers=self._headers, json=body
                )
        except httpx.HTTPError as exc:
            raise SysReptorError(f"falha de rede ao falar com o SysReptor: {exc}") from exc
        if resp.status_code >= 400:
            raise SysReptorError(f"SysReptor respondeu {resp.status_code}: {resp.text[:300]}")
        result: dict[str, object] = resp.json()
        return result

    def test(self) -> str:
        """Valida a conexao/token; devolve o usuario autenticado."""
        me = self._request("GET", "/api/v1/pentestusers/self/")
        return str(me.get("username") or "?")

    def list_designs(self) -> list[dict[str, str]]:
        """Lista os designs/templates do SysReptor ({id, name, scope})."""
        data = self._request("GET", "/api/v1/projecttypes/?ordering=name")
        results = data.get("results")
        items = results if isinstance(results, list) else []
        out: list[dict[str, str]] = []
        for item in items:
            if isinstance(item, dict) and item.get("id"):
                out.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item.get("name", "")),
                        "scope": str(item.get("scope", "")),
                    }
                )
        return out

    def push(self, name: str, findings: Iterable[Finding]) -> str:
        """Cria o projeto do design e sobe os findings. Devolve a URL do projeto."""
        project = self._request(
            "POST",
            "/api/v1/pentestprojects/",
            {"name": name, "project_type": self.design_id},
        )
        project_id = project.get("id")
        if not project_id:
            raise SysReptorError("SysReptor nao retornou o id do projeto criado")
        for finding in findings:
            self._request(
                "POST",
                f"/api/v1/pentestprojects/{project_id}/findings/",
                {"data": _finding_data(finding)},
            )
        return f"{self.base}/projects/{project_id}/"
