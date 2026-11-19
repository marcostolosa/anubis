"""Cliente MCP (fase 6) - conecta a servidores MCP externos e expoe suas tools.

O ANUBIS pode usar ferramentas de servidores MCP de terceiros (scanners, bases de
conhecimento, utilitarios) como se fossem tools nativas. Os servidores sao
declarados em ``~/.anubis/mcp-servers.json`` (ou no caminho de
``settings.mcp_config_path``), com transporte ``stdio`` ou ``http``/``sse``.

Fluxo:

1. :func:`load_server_configs` le e valida o arquivo de configuracao.
2. :class:`MCPClient` conecta cada servidor, lista as tools remotas e as registra
   no catalogo do ANUBIS (:mod:`anubis.tools.base`) com o nome namespaceado
   ``<servidor>_<tool>``, carregando o schema JSON de cada uma.
3. Os agentes passam a poder chamar essas tools pelo nome namespaceado; a chamada
   e encaminhada ao servidor remoto via ``call_tool``.

O SDK de MCP (pacote ``mcp``) e importado de forma **preguicosa**: o modulo importa
mesmo sem o pacote instalado. Se o SDK faltar ao conectar, degrada com uma mensagem
clara (:class:`MCPUnavailableError`) em vez de quebrar.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from anubis.tools.base import register, unregister

#: Transportes suportados pelo cliente.
STDIO = "stdio"
HTTP = "http"
SSE = "sse"
_VALID_TRANSPORTS = frozenset({STDIO, HTTP, SSE})


class MCPUnavailableError(RuntimeError):
    """SDK de MCP ausente ou servidor inacessivel (degradacao controlada)."""


class MCPConfigError(ValueError):
    """Arquivo de configuracao de servidores MCP invalido."""


class MCPServerConfig(BaseModel):
    """Declaracao de um servidor MCP externo."""

    name: str
    transport: str = STDIO
    # stdio
    command: str = ""
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    # http / sse
    url: str = ""
    headers: dict[str, str] = Field(default_factory=dict)

    def validated(self) -> MCPServerConfig:
        """Valida a coerencia do transporte; levanta :class:`MCPConfigError`."""
        transport = self.transport.strip().lower()
        if transport not in _VALID_TRANSPORTS:
            raise MCPConfigError(
                f"servidor {self.name!r}: transporte invalido {self.transport!r} "
                f"(use {', '.join(sorted(_VALID_TRANSPORTS))})"
            )
        if transport == STDIO and not self.command:
            raise MCPConfigError(f"servidor {self.name!r}: transporte stdio exige 'command'.")
        if transport in {HTTP, SSE} and not self.url:
            raise MCPConfigError(f"servidor {self.name!r}: transporte {transport} exige 'url'.")
        return self


@dataclass
class RemoteTool:
    """Uma tool remota descoberta num servidor MCP."""

    server: str
    name: str  # nome da tool no servidor remoto
    description: str
    input_schema: dict[str, Any]

    @property
    def namespaced(self) -> str:
        """Nome exposto ao catalogo do ANUBIS: ``<servidor>_<tool>``."""
        return namespaced_name(self.server, self.name)


def namespaced_name(server: str, tool_name: str) -> str:
    """Compoe o nome namespaceado de uma tool remota."""
    return f"{server}_{tool_name}"


def load_server_configs(path: Path) -> list[MCPServerConfig]:
    """Le e valida os servidores MCP de ``path``.

    Aceita dois layouts de topo: ``{"servers": {...}}`` (nativo do ANUBIS) e
    ``{"mcpServers": {...}}`` (compativel com clientes MCP comuns). Cada entrada
    pode ter a chave ``name`` propria; na ausencia, usa a chave do dicionario.
    Arquivo inexistente devolve lista vazia (sem servidores configurados).
    """
    path = Path(path)
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MCPConfigError(f"nao foi possivel ler {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise MCPConfigError(f"{path}: raiz deve ser um objeto JSON.")

    servers_raw = raw.get("servers")
    if servers_raw is None:
        servers_raw = raw.get("mcpServers", {})
    if not isinstance(servers_raw, dict):
        raise MCPConfigError(f"{path}: 'servers'/'mcpServers' deve ser um objeto.")

    configs: list[MCPServerConfig] = []
    for key, value in servers_raw.items():
        if not isinstance(value, dict):
            raise MCPConfigError(f"{path}: servidor {key!r} deve ser um objeto.")
        data = dict(value)
        data.setdefault("name", key)
        configs.append(MCPServerConfig(**data).validated())
    return configs


def register_remote_tools(
    server: str,
    tools: Iterable[RemoteTool],
    caller: Any,
) -> list[str]:
    """Registra tools remotas no catalogo do ANUBIS com nome namespaceado.

    ``caller`` e um callable ``(nome_remoto, argumentos) -> str`` que executa a
    tool no servidor. Devolve os nomes namespaceados registrados. Separado da
    conexao para poder ser testado com um servidor falso (sem SDK/rede).
    """
    registered: list[str] = []
    for remote in tools:
        namespaced = remote.namespaced
        description = f"[mcp:{server}] {remote.description}".strip()
        schema = _normalize_schema(remote.input_schema)
        register(
            namespaced,
            description,
            _make_tool_fn(remote.name, caller),
            schema=schema,
        )
        registered.append(namespaced)
    return registered


def _make_tool_fn(remote_name: str, caller: Any) -> Any:
    """Fabrica a funcao-tool que encaminha a chamada ao servidor remoto."""

    def _fn(**kwargs: Any) -> str:
        try:
            return str(caller(remote_name, kwargs))
        except MCPUnavailableError as exc:
            return f"[mcp:erro] {exc}"
        except Exception as exc:  # noqa: BLE001 - erro remoto nao derruba o loop do agente
            return f"[mcp:erro] falha ao chamar {remote_name!r}: {exc}"

    return _fn


def _normalize_schema(schema: dict[str, Any] | None) -> dict[str, Any]:
    """Garante um schema de parametros minimamente valido (estilo OpenAI)."""
    if not schema:
        return {"type": "object", "properties": {}}
    normalized = dict(schema)
    normalized.setdefault("type", "object")
    normalized.setdefault("properties", {})
    return normalized


# ---------------------------------------------------------------------------
# Conexao real (SDK de MCP, import preguicoso).
# ---------------------------------------------------------------------------
def _load_sdk() -> Any:
    """Importa o SDK de MCP sob demanda; levanta :class:`MCPUnavailableError`."""
    try:
        import mcp as sdk
    except ImportError as exc:  # pragma: no cover - depende do ambiente
        raise MCPUnavailableError(
            "SDK de MCP ausente: instale o pacote 'mcp' (pip install mcp) para "
            "conectar a servidores MCP externos."
        ) from exc
    return sdk


class _AsyncRuntime:
    """Loop asyncio dedicado num thread, para expor chamadas MCP de forma sincrona.

    As APIs do SDK de MCP sao async; o catalogo de tools do ANUBIS e sincrono. Este
    runtime roda um event loop proprio e permite submeter corrotinas de qualquer
    thread (os workers do Graph of Agents rodam em paralelo).
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._run, name="anubis-mcp-loop", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def submit(self, coro: Any) -> Future[Any]:
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def run(self, coro: Any, timeout: float | None = None) -> Any:
        return self.submit(coro).result(timeout)

    def shutdown(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)


@dataclass
class MCPConnection:
    """Uma conexao ativa com um servidor MCP (sessao + tools remotas)."""

    config: MCPServerConfig
    tools: list[RemoteTool] = field(default_factory=list)
    registered: list[str] = field(default_factory=list)
    _session: Any = field(default=None, repr=False)
    _closer: Any = field(default=None, repr=False)


class MCPClient:
    """Gerencia conexoes a servidores MCP e o registro de suas tools.

    Uso tipico::

        client = MCPClient.from_settings(settings)
        names = client.connect_all()   # expoe <servidor>_<tool> ao catalogo
        ...
        client.close()

    Sem o SDK instalado, :meth:`connect_all` registra uma mensagem por servidor e
    segue sem derrubar o processo (degradacao controlada).
    """

    def __init__(self, configs: Sequence[MCPServerConfig]) -> None:
        self.configs = list(configs)
        self.connections: dict[str, MCPConnection] = {}
        self.errors: dict[str, str] = {}
        self._runtime: _AsyncRuntime | None = None

    @classmethod
    def from_settings(cls, settings: Any) -> MCPClient:
        """Constroi o cliente a partir de ``settings.mcp_config_path``."""
        return cls(load_server_configs(Path(settings.mcp_config_path)))

    def connect_all(self) -> list[str]:
        """Conecta todos os servidores configurados e devolve os nomes registrados.

        Falha de um servidor nao impede os demais: o erro fica em ``self.errors``.
        """
        registered: list[str] = []
        for config in self.configs:
            try:
                registered.extend(self.connect(config))
            except MCPUnavailableError as exc:
                self.errors[config.name] = str(exc)
            except Exception as exc:  # noqa: BLE001 - isola a falha por servidor
                self.errors[config.name] = f"falha ao conectar: {exc}"
        return registered

    def connect(self, config: MCPServerConfig) -> list[str]:
        """Conecta um servidor, lista suas tools e as registra no catalogo."""
        config.validated()
        sdk = _load_sdk()
        if self._runtime is None:
            self._runtime = _AsyncRuntime()
        connection = MCPConnection(config=config)
        tools = self._runtime.run(self._open(sdk, config, connection))
        connection.tools = tools

        def _caller(remote_name: str, arguments: dict[str, Any]) -> str:
            runtime = self._runtime
            session = connection._session
            if runtime is None or session is None:
                raise MCPUnavailableError(f"servidor {config.name!r} nao esta conectado")
            return _call_tool_text(runtime, session, remote_name, arguments)

        connection.registered = register_remote_tools(config.name, tools, _caller)
        self.connections[config.name] = connection
        return connection.registered

    async def _open(
        self, sdk: Any, config: MCPServerConfig, connection: MCPConnection
    ) -> list[RemoteTool]:
        """Abre a sessao MCP (stdio/http/sse), inicializa e lista as tools."""
        from contextlib import AsyncExitStack

        from mcp import ClientSession

        stack = AsyncExitStack()
        transport = config.transport.strip().lower()
        if transport == STDIO:
            from mcp import StdioServerParameters
            from mcp.client.stdio import stdio_client

            params = StdioServerParameters(
                command=config.command, args=list(config.args), env=dict(config.env) or None
            )
            read, write = await stack.enter_async_context(stdio_client(params))
        else:
            read, write = await self._open_http(stack, transport, config)

        session = await stack.enter_async_context(ClientSession(read, write))
        await session.initialize()
        connection._session = session
        connection._closer = stack
        listing = await session.list_tools()
        return [
            RemoteTool(
                server=config.name,
                name=t.name,
                description=getattr(t, "description", "") or "",
                input_schema=dict(getattr(t, "inputSchema", {}) or {}),
            )
            for t in listing.tools
        ]

    async def _open_http(
        self, stack: Any, transport: str, config: MCPServerConfig
    ) -> tuple[Any, Any]:
        """Abre o transporte HTTP streamable ou SSE e devolve (read, write)."""
        headers = dict(config.headers) or None
        if transport == SSE:
            from mcp.client.sse import sse_client

            read, write = await stack.enter_async_context(
                sse_client(config.url, headers=headers)
            )
            return read, write
        import importlib

        http_mod = importlib.import_module("mcp.client.streamable_http")
        # O nome da factory variou entre versoes do SDK; resolve de forma tolerante.
        http_client = getattr(http_mod, "streamablehttp_client", None) or getattr(
            http_mod, "streamable_http_client", None
        )
        if http_client is None:
            raise RuntimeError(
                "SDK MCP nao expoe streamablehttp_client/streamable_http_client"
            )
        read, write, _ = await stack.enter_async_context(
            http_client(config.url, headers=headers)
        )
        return read, write

    def close(self) -> None:
        """Fecha todas as conexoes e o runtime asyncio, e desregistra as tools."""
        runtime = self._runtime
        for connection in self.connections.values():
            for name in connection.registered:
                unregister(name)
            closer = connection._closer
            if closer is not None and runtime is not None:
                try:
                    runtime.run(closer.aclose())
                except Exception:  # noqa: BLE001, S110 - best-effort no teardown
                    pass
        self.connections.clear()
        if runtime is not None:
            runtime.shutdown()
            self._runtime = None


def _call_tool_text(
    runtime: _AsyncRuntime, session: Any, remote_name: str, arguments: dict[str, Any]
) -> str:
    """Chama uma tool remota e serializa o resultado em texto para o agente."""
    result = runtime.run(session.call_tool(remote_name, arguments))
    return _result_to_text(result)


def _result_to_text(result: Any) -> str:
    """Extrai texto do ``CallToolResult`` do MCP (blocos de conteudo)."""
    parts: list[str] = []
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(str(text))
            continue
        data = getattr(block, "data", None)
        if data is not None:
            parts.append(str(data))
    if not parts:
        structured = getattr(result, "structuredContent", None)
        if structured is not None:
            return json.dumps(structured, ensure_ascii=False)
    return "\n".join(parts) if parts else "(sem conteudo)"
