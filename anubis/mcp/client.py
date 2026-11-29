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
import logging
import re
import threading
from collections.abc import Iterable, Sequence
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from anubis.guard.untrusted import wrap as wrap_untrusted
from anubis.tools.base import register, unregister

logger = logging.getLogger(__name__)

#: Transportes suportados pelo cliente.
STDIO = "stdio"
HTTP = "http"
SSE = "sse"
_VALID_TRANSPORTS = frozenset({STDIO, HTTP, SSE})
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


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
        if not _SAFE_NAME.fullmatch(self.name):
            raise MCPConfigError(
                f"servidor {self.name!r}: nome deve usar apenas letras, números, _ ou -"
            )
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
    safe_tool = re.sub(r"[^A-Za-z0-9_-]", "_", tool_name)[:31]
    if not safe_tool:
        raise MCPConfigError("tool MCP sem nome válido")
    return f"{server}_{safe_tool}"[:64]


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
    *,
    max_output_bytes: int = 262_144,
) -> list[str]:
    """Registra tools remotas no catalogo do ANUBIS com nome namespaceado.

    ``caller`` e um callable ``(nome_remoto, argumentos) -> str`` que executa a
    tool no servidor. Devolve os nomes namespaceados registrados. Separado da
    conexao para poder ser testado com um servidor falso (sem SDK/rede).
    """
    remote_tools = list(tools)
    names = [remote.namespaced for remote in remote_tools]
    if len(names) != len(set(names)):
        raise MCPConfigError(f"servidor {server!r}: colisão entre nomes de tools")
    registered: list[str] = []
    for remote, namespaced in zip(remote_tools, names, strict=True):
        description = f"[mcp:{server}] {remote.description}".strip()
        schema = _normalize_schema(remote.input_schema)
        register(
            namespaced,
            description,
            _make_tool_fn(remote.name, caller, max_output_bytes=max_output_bytes),
            schema=schema,
        )
        registered.append(namespaced)
    return registered


def _make_tool_fn(remote_name: str, caller: Any, *, max_output_bytes: int) -> Any:
    """Fabrica a funcao-tool que encaminha a chamada ao servidor remoto."""

    def _fn(**kwargs: Any) -> str:
        try:
            output = str(caller(remote_name, kwargs))
            encoded = output.encode("utf-8", errors="replace")
            if len(encoded) > max_output_bytes:
                output = encoded[:max_output_bytes].decode("utf-8", errors="ignore")
                output += "\n[mcp:saída truncada pelo limite de segurança]"
            # Boundary com nonce (S-005): o prefixo de texto antigo era forjavel; o
            # wrap neutraliza marcadores embutidos e fecha com nonce.
            return wrap_untrusted(output)
        except MCPUnavailableError as exc:
            return f"[mcp:erro] {exc}"
        except Exception as exc:  # noqa: BLE001 - erro remoto nao derruba o loop do agente
            logger.debug("falha na tool MCP %s", remote_name, exc_info=exc)
            return f"[mcp:erro] falha remota ao chamar {remote_name!r}"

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
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._stop_requested = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="anubis-mcp-loop", daemon=True
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise MCPUnavailableError("runtime MCP não iniciou dentro do timeout")

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        self._ready.set()
        loop.run_until_complete(self._heartbeat())
        pending = asyncio.all_tasks(loop)
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()

    async def _heartbeat(self) -> None:
        # O tick também garante progresso em runtimes onde o wakeup cross-thread
        # do selector é atrasado pelo host/container.
        while not self._stop_requested.is_set():
            await asyncio.sleep(0.05)

    def submit(self, coro: Any) -> Future[Any]:
        loop = self._loop
        if loop is None or not self._thread.is_alive():
            raise MCPUnavailableError("runtime MCP não está ativo")
        return asyncio.run_coroutine_threadsafe(coro, loop)

    def run(self, coro: Any, timeout: float | None = None) -> Any:
        future = self.submit(coro)
        try:
            return future.result(timeout)
        except FutureTimeoutError as exc:
            future.cancel()
            raise MCPUnavailableError("operação MCP excedeu o timeout configurado") from exc

    def shutdown(self) -> None:
        loop = self._loop
        if loop is None:
            return
        self._stop_requested.set()
        self._thread.join(timeout=5)
        if self._thread.is_alive():
            logger.warning("runtime MCP não encerrou dentro do timeout")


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

    def __init__(
        self,
        configs: Sequence[MCPServerConfig],
        *,
        connect_timeout: float = 15.0,
        call_timeout: float = 60.0,
        max_output_bytes: int = 262_144,
    ) -> None:
        self.configs = list(configs)
        self.connections: dict[str, MCPConnection] = {}
        self.errors: dict[str, str] = {}
        self._runtime: _AsyncRuntime | None = None
        self.connect_timeout = connect_timeout
        self.call_timeout = call_timeout
        self.max_output_bytes = max_output_bytes

    @classmethod
    def from_settings(cls, settings: Any) -> MCPClient:
        """Constroi o cliente a partir de ``settings.mcp_config_path``."""
        configs = load_server_configs(Path(settings.mcp_config_path))
        allowed = set(settings.mcp_allowed_servers)
        refused = sorted(config.name for config in configs if config.name not in allowed)
        selected = [config for config in configs if config.name in allowed]
        client = cls(
            selected,
            connect_timeout=settings.mcp_connect_timeout,
            call_timeout=settings.mcp_call_timeout,
            max_output_bytes=settings.mcp_max_output_bytes,
        )
        for name in refused:
            client.errors[name] = "servidor fora de ANUBIS_MCP_ALLOWED_SERVERS"
        return client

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
        tools = self._runtime.run(
            self._open(sdk, config, connection), timeout=self.connect_timeout
        )
        connection.tools = tools

        def _caller(remote_name: str, arguments: dict[str, Any]) -> str:
            runtime = self._runtime
            session = connection._session
            if runtime is None or session is None:
                raise MCPUnavailableError(f"servidor {config.name!r} nao esta conectado")
            return _call_tool_text(
                runtime,
                session,
                remote_name,
                arguments,
                timeout=self.call_timeout,
            )

        connection.registered = register_remote_tools(
            config.name,
            tools,
            _caller,
            max_output_bytes=self.max_output_bytes,
        )
        self.connections[config.name] = connection
        return connection.registered

    async def _open(
        self, sdk: Any, config: MCPServerConfig, connection: MCPConnection
    ) -> list[RemoteTool]:
        """Abre a sessao MCP (stdio/http/sse), inicializa e lista as tools."""
        from contextlib import AsyncExitStack

        from mcp import ClientSession

        stack = AsyncExitStack()
        try:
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
            listing = await session.list_tools()
        except BaseException:
            await stack.aclose()
            raise
        connection._session = session
        connection._closer = stack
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
                except Exception:  # noqa: BLE001 - best-effort no teardown
                    logger.debug("falha ao fechar conexão MCP", exc_info=True)
        self.connections.clear()
        if runtime is not None:
            runtime.shutdown()
            self._runtime = None


def _call_tool_text(
    runtime: _AsyncRuntime,
    session: Any,
    remote_name: str,
    arguments: dict[str, Any],
    *,
    timeout: float | None = None,
) -> str:
    """Chama uma tool remota e serializa o resultado em texto para o agente."""
    result = runtime.run(session.call_tool(remote_name, arguments), timeout=timeout)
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
