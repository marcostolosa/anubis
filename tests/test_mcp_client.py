"""Testes do cliente MCP: parse de config, registro de tools remotas, degradacao."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from anubis.mcp import client as mcp_client
from anubis.mcp.client import (
    MCPClient,
    MCPConfigError,
    MCPServerConfig,
    MCPUnavailableError,
    RemoteTool,
    load_server_configs,
    namespaced_name,
    register_remote_tools,
)
from anubis.tools.base import get_tool, registry, unregister


def test_load_server_configs_chave_servers(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "servers": {
                    "recon": {"transport": "stdio", "command": "recon-mcp", "args": ["-x"]},
                    "kb": {"transport": "http", "url": "https://kb.local/mcp"},
                }
            }
        ),
        encoding="utf-8",
    )
    configs = {c.name: c for c in load_server_configs(cfg)}
    assert set(configs) == {"recon", "kb"}
    assert configs["recon"].command == "recon-mcp"
    assert configs["kb"].transport == "http"


def test_load_server_configs_chave_mcpservers(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"s": {"command": "x"}}}), encoding="utf-8"
    )
    configs = load_server_configs(cfg)
    assert len(configs) == 1 and configs[0].transport == "stdio"


def test_load_server_configs_inexistente_vazio(tmp_path: Path) -> None:
    assert load_server_configs(tmp_path / "nao-existe.json") == []


def test_config_invalida_transporte() -> None:
    with pytest.raises(MCPConfigError):
        MCPServerConfig(name="s", transport="carrier-pigeon", command="x").validated()


def test_config_stdio_exige_command() -> None:
    with pytest.raises(MCPConfigError):
        MCPServerConfig(name="s", transport="stdio").validated()


def test_config_http_exige_url() -> None:
    with pytest.raises(MCPConfigError):
        MCPServerConfig(name="s", transport="http").validated()


def test_namespaced_name() -> None:
    assert namespaced_name("recon", "subfinder") == "recon_subfinder"


def test_register_remote_tools_registra_e_chama() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def caller(name: str, args: dict[str, Any]) -> str:
        calls.append((name, args))
        return f"ok:{name}:{args.get('q', '')}"

    tools = [
        RemoteTool(
            server="recon",
            name="subfinder",
            description="enumera subdominios",
            input_schema={"type": "object", "properties": {"q": {"type": "string"}}},
        )
    ]
    registered = register_remote_tools("recon", tools, caller)
    try:
        assert registered == ["recon_subfinder"]
        tool = get_tool("recon_subfinder")
        assert tool.schema is not None and tool.schema["type"] == "object"
        assert "mcp:recon" in tool.description
        out = tool.fn(q="example.com")
        # S-005: saida de MCP embrulhada no boundary com nonce (nao mais prefixo forjavel)
        assert out.startswith("<<ANUBIS_UNTRUSTED ")
        assert "ok:subfinder:example.com" in out
        assert calls == [("subfinder", {"q": "example.com"})]
    finally:
        for name in registered:
            unregister(name)


def test_register_remote_tools_erro_do_caller_nao_propaga() -> None:
    def caller(name: str, args: dict[str, Any]) -> str:
        raise RuntimeError("remoto caiu")

    tools = [RemoteTool(server="s", name="t", description="", input_schema={})]
    registered = register_remote_tools("s", tools, caller)
    try:
        out = get_tool("s_t").fn()
        assert out.startswith("[mcp:erro]")
        assert "s_t" in registry()  # tool existe; chamada so nao derruba o loop do agente
    finally:
        for name in registered:
            unregister(name)


def test_connect_all_degrada_sem_sdk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _no_sdk() -> Any:
        raise MCPUnavailableError("SDK de MCP ausente")

    monkeypatch.setattr(mcp_client, "_load_sdk", _no_sdk)
    client = MCPClient([MCPServerConfig(name="recon", command="recon-mcp")])
    registered = client.connect_all()
    assert registered == []
    assert "recon" in client.errors
    assert "SDK de MCP" in client.errors["recon"]


def test_connect_usa_servidor_fake_e_expoe_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    # "Servidor fake": substitui connect() para simular listagem + registro de tools.
    captured: dict[str, Any] = {}

    def fake_connect(self: MCPClient, config: MCPServerConfig) -> list[str]:
        def caller(remote_name: str, args: dict[str, Any]) -> str:
            captured["call"] = (remote_name, args)
            return "porta 80/tcp aberta"

        tools = [
            RemoteTool(
                server=config.name,
                name="portscan",
                description="scan de portas",
                input_schema={"type": "object", "properties": {}},
            )
        ]
        names = register_remote_tools(config.name, tools, caller)
        self.connections[config.name] = mcp_client.MCPConnection(
            config=config, tools=tools, registered=names
        )
        return names

    monkeypatch.setattr(MCPClient, "connect", fake_connect)
    client = MCPClient([MCPServerConfig(name="net", command="net-mcp")])
    registered = client.connect_all()
    try:
        assert registered == ["net_portscan"]
        assert "porta 80/tcp aberta" in get_tool("net_portscan").fn(target="alvo")
        assert captured["call"] == ("portscan", {"target": "alvo"})
    finally:
        for name in registered:
            unregister(name)


def test_from_settings_aplica_allowlist(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"servers": {"ok": {"command": "x"}, "fora": {"command": "y"}}}),
        encoding="utf-8",
    )
    settings = type(
        "Settings",
        (),
        {
            "mcp_config_path": cfg,
            "mcp_allowed_servers": ["ok"],
            "mcp_connect_timeout": 2.0,
            "mcp_call_timeout": 3.0,
            "mcp_max_output_bytes": 4096,
        },
    )()
    client = MCPClient.from_settings(settings)
    assert [item.name for item in client.configs] == ["ok"]
    assert client.errors == {"fora": "servidor fora de ANUBIS_MCP_ALLOWED_SERVERS"}


def test_tool_remota_limita_saida() -> None:
    tools = [RemoteTool(server="s", name="t", description="", input_schema={})]
    register_remote_tools("s", tools, lambda *_: "x" * 2000, max_output_bytes=1024)
    try:
        output = get_tool("s_t").fn()
        assert "saída truncada" in output
        assert len(output.encode()) < 1200
    finally:
        unregister("s_t")


def test_runtime_mcp_cancela_timeout() -> None:
    runtime = mcp_client._AsyncRuntime()
    try:
        with pytest.raises(MCPUnavailableError, match="timeout"):
            runtime.run(asyncio.sleep(1), timeout=0.01)
    finally:
        runtime.shutdown()
