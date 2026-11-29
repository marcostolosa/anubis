"""Contrato do sandbox Docker: rede gerenciada e limites de execução."""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from anubis.config.settings import SandboxSettings
from anubis.sandbox.docker import Sandbox, SandboxError


class _NotFound(Exception):
    pass


class _FakeNetworkManager:
    def __init__(self, exists: bool = False) -> None:
        self.exists = exists
        self.created: list[tuple[str, dict[str, object]]] = []

    def get(self, name: str) -> object:
        if not self.exists:
            raise _NotFound(name)
        return object()

    def create(self, name: str, **kwargs: object) -> object:
        self.created.append((name, kwargs))
        self.exists = True
        return object()


class _FakeContainer:
    id = "container-123"

    def stop(self, timeout: int = 5) -> None:
        pass

    def remove(self, force: bool = False) -> None:
        pass


class _FakeContainers:
    def __init__(self) -> None:
        self.kwargs: dict[str, object] = {}

    def run(self, image: str, **kwargs: object) -> _FakeContainer:
        self.kwargs = {"image": image, **kwargs}
        return _FakeContainer()


class _FakeImages:
    def __init__(self, present: bool = True) -> None:
        self.present = present
        self.pulled: list[str] = []

    def get(self, image: str) -> object:
        if not self.present:
            raise _NotFound(image)
        return SimpleNamespace(id=image)  # imagem ja presente -> sem pull

    def pull(self, image: str) -> object:
        self.pulled.append(image)
        self.present = True
        return SimpleNamespace(id=image)


class _FakeClient:
    def __init__(self, *, network_exists: bool = False, image_present: bool = True) -> None:
        self.networks = _FakeNetworkManager(network_exists)
        self.containers = _FakeContainers()
        self.images = _FakeImages(image_present)
        self.pinged = False

    def ping(self) -> bool:
        self.pinged = True
        return True

    def close(self) -> None:
        pass


def _install_fake_docker(monkeypatch: pytest.MonkeyPatch, client: _FakeClient) -> None:
    module = SimpleNamespace(
        from_env=lambda: client,
        errors=SimpleNamespace(NotFound=_NotFound, ImageNotFound=_NotFound),
    )
    monkeypatch.setitem(sys.modules, "docker", module)


def test_start_cria_rede_e_aplica_limites(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient()
    _install_fake_docker(monkeypatch, client)
    sandbox = Sandbox(
        SandboxSettings(
            network="anubis-test",
            network_internal=True,
            memory_limit="1g",
            pids_limit=128,
        )
    )

    assert sandbox.start() == "container-123"

    assert client.pinged
    assert client.networks.created[0][0] == "anubis-test"
    assert client.networks.created[0][1]["internal"] is True
    assert client.containers.kwargs["network"] == "anubis-test"
    assert client.containers.kwargs["mem_limit"] == "1g"
    assert client.containers.kwargs["pids_limit"] == 128
    assert client.containers.kwargs["cap_drop"] == ["ALL"]
    assert client.containers.kwargs["cap_add"] == ["NET_RAW", "NET_ADMIN"]


def test_start_falha_se_rede_ausente_e_autocreate_desligado(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeClient()
    _install_fake_docker(monkeypatch, client)
    sandbox = Sandbox(SandboxSettings(network="missing", auto_create_network=False))

    with pytest.raises(SandboxError, match="AUTO_CREATE_NETWORK"):
        sandbox.start()

    assert client.containers.kwargs == {}


def test_start_reutiliza_rede_existente(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(network_exists=True)
    _install_fake_docker(monkeypatch, client)

    Sandbox(SandboxSettings(network="existing")).start()

    assert client.networks.created == []


def test_start_baixa_imagem_se_ausente(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _FakeClient(network_exists=True, image_present=False)
    _install_fake_docker(monkeypatch, client)

    Sandbox(SandboxSettings(network="existing", image="ghcr.io/x/anubis-sandbox:latest")).start()

    assert client.images.pulled == ["ghcr.io/x/anubis-sandbox:latest"]
