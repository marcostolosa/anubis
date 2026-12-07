"""Camada ④ - backend de sandbox Docker (imagem Ubuntu).

Containers efêmeros por scan, com egress controlado. Toda execução de tool de
shell passa por aqui (nunca no host).

Requer o extra ``anubis-offsec[sandbox]`` (docker SDK). O import do ``docker`` é
preguiçoso para que o módulo importe mesmo sem o pacote instalado.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any

from anubis.config.settings import SandboxSettings

logger = logging.getLogger(__name__)

#: Proxy de evidencia in-sandbox: diretorio, porta e caminho da CA do mitmproxy.
_PROXY_DIR = "/work/.anubis-proxy"
_PROXY_PORT = 8080           # modo regular (clientes que honram HTTP_PROXY)
_PROXY_TPORT = 8899          # modo transparent (trafego redirecionado via iptables)
_PROXY_USER = "anubismitm"   # usuario dedicado do proxy (p/ excluir seu trafego do REDIRECT)
_PROXY_CA = f"{_PROXY_DIR}/mitm/mitmproxy-ca-cert.pem"

#: Portas web cujo trafego de SAIDA e redirecionado para o proxy transparente. Cobre
#: HTTP/HTTPS comuns + portas de app frequentes (inclui 8081, visto em alvos reais).
#: NAO inclui 8080/8899 (portas do proprio proxy) nem portas nao-web (nmap/nc seguem
#: diretos, sem passar pelo proxy que so fala HTTP).
_WEB_PORTS: tuple[int, ...] = (
    80, 443, 591, 3000, 5000, 5001, 8000, 8008, 8081, 8088,
    8443, 8888, 9000, 9090, 9200, 9443,
)


def _transparent_capture_rules(mituid: str, tport: int, web_ports: tuple[int, ...]) -> list[str]:
    """Regras iptables (nat/OUTPUT) que redirecionam as portas web para o proxy
    transparente. O trafego do PROPRIO proxy (``mituid``) e o loopback saem via RETURN
    (sem loop/duplo-proxy); as tools (root) caem no REDIRECT e viram flow capturado."""
    rules = [
        "iptables -t nat -N ANUBIS_CAP 2>/dev/null || iptables -t nat -F ANUBIS_CAP",
        "iptables -t nat -C OUTPUT -p tcp -j ANUBIS_CAP 2>/dev/null "
        "|| iptables -t nat -A OUTPUT -p tcp -j ANUBIS_CAP",
        f"iptables -t nat -A ANUBIS_CAP -m owner --uid-owner {mituid} -j RETURN",
        "iptables -t nat -A ANUBIS_CAP -o lo -j RETURN",
        "iptables -t nat -A ANUBIS_CAP -d 127.0.0.1/8 -j RETURN",
    ]
    rules += [
        f"iptables -t nat -A ANUBIS_CAP -p tcp --dport {wp} -j REDIRECT --to-ports {tport}"
        for wp in web_ports
    ]
    return rules


class SandboxError(RuntimeError):
    """Falha ao subir/operar o container do sandbox."""


@dataclass
class ExecResult:
    """Resultado de um comando no sandbox."""

    exit_code: int
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        """stdout + stderr num único bloco (o que a tool `shell` devolve)."""
        parts = []
        if self.stdout:
            parts.append(self.stdout)
        if self.stderr:
            parts.append(self.stderr if not self.stdout else f"[stderr]\n{self.stderr}")
        return "\n".join(parts).strip()


class Sandbox:
    """Container efêmero a partir de ``settings.image`` na rede ``settings.network``."""

    def __init__(self, settings: SandboxSettings) -> None:
        self.settings = settings
        self._client: Any = None  # docker.DockerClient
        self._container: Any = None  # docker.models.containers.Container
        self.container_id: str | None = None
        #: Proxy de evidencia: quando setados (pelo runner) antes de start(), o
        #: Liga o proxy de evidencia DENTRO do sandbox (ver _start_evidence_proxy).
        #: Rodar no proprio sandbox resolve os vhosts do /etc/hosts (mata o 502 do
        #: proxy no portal) e captura todo o trafego como evidencia.
        self.evidence_proxy: bool = False

    def start(self) -> str:
        """Garante a rede dedicada, sobe o container e retorna seu id."""
        try:
            import docker
        except ImportError as exc:  # pragma: no cover - depende do extra [sandbox]
            raise SandboxError(
                "docker SDK ausente - instale o extra: pip install 'anubis-offsec[sandbox]'"
            ) from exc

        environment, extra_hosts = self._proxy_runtime()
        try:
            self._client = docker.from_env()
            self._client.ping()
            self._sweep_orphans()
            self._ensure_network(docker)
            self._ensure_image(docker)
            self._container = self._client.containers.run(
                self.settings.image,
                command=["sleep", "infinity"],
                detach=True,
                network=self.settings.network,
                tty=False,
                auto_remove=False,
                cap_drop=["ALL"],
                cap_add=["NET_RAW", "NET_ADMIN"],
                security_opt=["no-new-privileges:true"],
                mem_limit=self.settings.memory_limit,
                pids_limit=self.settings.pids_limit,
                # tini como PID 1: colhe os zumbis. Sem isto, com `sleep` em PID 1,
                # processo orfao morto (Xvfb/xfreerdp/tesseract do brute force RDP)
                # vira zumbi que ninguem reap, o cgroup pids satura e o container
                # para de forkar (fork: exit 125). Com init, PID morto some de verdade.
                init=True,
                environment=environment or None,
                extra_hosts=extra_hosts or None,
                labels={
                    "io.anubis.role": "sandbox",
                    "io.anubis.ephemeral": str(self.settings.ephemeral).lower(),
                },
            )
        except Exception as exc:  # noqa: BLE001 - qualquer erro do docker vira SandboxError
            raise SandboxError(f"falha ao iniciar o sandbox: {exc}") from exc

        self.container_id = self._container.id
        if self.evidence_proxy:
            self._start_evidence_proxy()
        return self.container_id

    def _sweep_orphans(self) -> None:
        """Remove sandboxes de runs ANTERIORES que ficaram orfaos.

        Um scan morto/travado antes do teardown (ex.: engine do Docker reiniciada)
        deixa o container parado acumulando disco - o ``stop()`` normal ja remove no
        fim de um run saudavel. Aqui so mexemos nos PARADOS com o label do anubis;
        NUNCA num sandbox rodando (scan concorrente). Best-effort: falha de limpeza
        nunca derruba o start.
        """
        if self._client is None:
            return
        try:
            stale = self._client.containers.list(
                all=True,
                filters={
                    "label": "io.anubis.role=sandbox",
                    "status": ["exited", "created", "dead"],
                },
            )
        except Exception:  # noqa: BLE001 - limpeza best-effort
            return
        for cont in stale:
            with contextlib.suppress(Exception):
                cont.remove(force=True)

    def _proxy_runtime(self) -> tuple[dict[str, str], dict[str, str]]:
        """Env do container. O proxy de evidencia NAO e global: ferramentas de
        descoberta (nmap, scans de porta, ffuf, httpx, nuclei, ...) rodam DIRETO, sem
        a latencia do mitm nem poluir o historico. Para registrar uma requisicao-PoC no
        historico, o agente a manda PELO proxy explicitamente (`curl -x $ANUBIS_PROXY`),
        e so respostas 2XX entram. A CA fica confiada (envs *_CA_BUNDLE) para esse -x em
        HTTPS validar.
        """
        environment: dict[str, str] = {}
        if not self.evidence_proxy:
            return environment, {}
        environment.update(
            {
                "ANUBIS_PROXY": f"http://127.0.0.1:{_PROXY_PORT}",
                "REQUESTS_CA_BUNDLE": _PROXY_CA,
                "CURL_CA_BUNDLE": _PROXY_CA,
                "SSL_CERT_FILE": _PROXY_CA,
                "NODE_EXTRA_CA_CERTS": _PROXY_CA,
                "GIT_SSL_CAINFO": _PROXY_CA,
            }
        )
        return environment, {}

    def _start_evidence_proxy(self) -> None:
        """Sobe o mitmdump DENTRO do sandbox, capturando todo o trafego para flows.

        Dois modos no mesmo processo: REGULAR (porta 8080, pros clientes que honram
        HTTP_PROXY - curl/requests) e TRANSPARENT (porta 8899), com iptables redirecionando
        as portas web de saida para ele. O transparent fecha o furo das ferramentas que
        IGNORAM a env (httpx/nuclei/katana/ffuf/feroxbuster) - o trafego do alvo era
        perdido porque so o OSINT (proxy-aware) virava flow. Rodar no sandbox resolve os
        vhosts do /etc/hosts. Best-effort: se o modo duplo/iptables falhar, cai no proxy
        regular de hoje (sem regressao)."""
        from anubis.proxy.recorder import _FLOWLOG_ADDON

        try:
            if _FLOWLOG_ADDON.is_file():
                self.copy_in(_FLOWLOG_ADDON.read_bytes(), f"{_PROXY_DIR}/flowlog.py")
            # Usuario dedicado do proxy: permite excluir o trafego do PROPRIO proxy do
            # REDIRECT (via -m owner) sem excluir as tools (que rodam como root).
            self.exec(
                f"id -u {_PROXY_USER} >/dev/null 2>&1 || "
                f"useradd -r -s /usr/sbin/nologin {_PROXY_USER} 2>/dev/null || true",
                timeout=30,
            )
            self.exec(
                f"mkdir -p {_PROXY_DIR}/mitm && "
                f"(chown -R {_PROXY_USER} {_PROXY_DIR} 2>/dev/null || chmod -R 777 {_PROXY_DIR})",
                timeout=30,
            )
            uid = self.exec(f"id -u {_PROXY_USER} 2>/dev/null", timeout=15).stdout.strip()

            def _mitm(mode_args: str, as_user: str | None) -> None:
                cmd = (
                    f"ANUBIS_FLOWLOG={_PROXY_DIR}/flows.jsonl exec mitmdump {mode_args} "
                    f"--set confdir={_PROXY_DIR}/mitm "
                    f"--save-stream-file {_PROXY_DIR}/flows.mitm "
                    f"-s {_PROXY_DIR}/flowlog.py --quiet"
                )
                kwargs: dict[str, Any] = {"detach": True}
                if as_user:
                    kwargs["user"] = as_user
                self._container.exec_run(["sh", "-c", cmd], **kwargs)

            def _ca_ready() -> bool:
                for _ in range(20):
                    if "ok" in self.exec(f"test -f {_PROXY_CA} && echo ok", timeout=15).stdout:
                        return True
                    time.sleep(0.5)
                return False

            # Proxy em modo REGULAR apenas (porta 8080). SEM captura transparente
            # (iptables): descoberta/fuzzing roda DIRETO, sem latencia nem poluir o
            # historico. O agente manda a requisicao-PoC pelo proxy via `-x` quando quer
            # registra-la, e so respostas 2XX entram (ver flowlog).
            proxy_user = _PROXY_USER if uid else None
            _mitm(f"--mode regular@{_PROXY_PORT}", proxy_user)
            _ca_ready()

            # Confia a CA no trust store do sistema (alem das envs *_CA_BUNDLE), para o
            # `-x` em HTTPS validar.
            self.exec(
                f"cp {_PROXY_CA} /usr/local/share/ca-certificates/anubis-mitm.crt "
                "&& update-ca-certificates >/dev/null 2>&1 || true",
                timeout=60,
            )
        except Exception as exc:  # noqa: BLE001 - best-effort; nao derruba o scan
            logger.debug("falha ao subir o proxy de evidencia in-sandbox: %s", type(exc).__name__)

    def recent_flows(self, limit: int = 30) -> list[dict[str, object]]:
        """Ultimas requisicoes capturadas pelo proxy in-sandbox.

        Le o dump binario ``flows.mitm`` (escrito nativamente pelo mitmproxy, fonte
        confiavel) via mitmproxy dentro do sandbox. O script vai em base64 para
        evitar problemas de quoting/indentacao no shell.
        """
        import base64
        import json

        if self._container is None:
            return []
        n = max(1, int(limit))
        py = (
            "import json\n"
            "from mitmproxy import io as _m\n"
            "from mitmproxy.exceptions import FlowReadException\n"
            "fl=[]\n"
            "try:\n"
            f"    with open({_PROXY_DIR!r}+'/flows.mitm','rb') as fh:\n"
            "        r=_m.FlowReader(fh)\n"
            "        try:\n"
            "            for f in r.stream():\n"
            "                if getattr(f,'request',None) is not None: fl.append(f)\n"
            "        except FlowReadException: pass\n"
            "except Exception: fl=[]\n"
            f"for f in fl[-{n}:]:\n"
            "    rq=f.request; rp=getattr(f,'response',None)\n"
            "    ct=(rp.headers.get('content-type','') if rp else '')\n"
            "    print(json.dumps({'method':rq.method,'url':rq.pretty_url,"
            "'status':(rp.status_code if rp else None),"
            "'resp_len':(len(rp.raw_content or b'') if rp else 0),"
            "'content_type':ct.split(';')[0].strip()}))\n"
        )
        b64 = base64.b64encode(py.encode()).decode()
        cmd = f"python3 -c \"import base64;exec(base64.b64decode('{b64}').decode())\""
        try:
            res = self.exec(cmd, timeout=30)
        except SandboxError:
            return []
        out: list[dict[str, object]] = []
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    def copy_proxy_out(self, dest_dir: Any) -> None:
        """Copia os flows do proxy (in-sandbox) para ``dest_dir`` no host (evidencia).

        Um arquivo ainda ausente (o addon flows.jsonl pode nunca ser escrito, ja que
        a fonte confiavel e o flows.mitm nativo) e estado normal e NAO vira log: so
        um erro inesperado da copia e registrado em debug.
        """
        from pathlib import Path

        import docker.errors as _derr

        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        for fname in ("flows.mitm", "flows.jsonl"):
            try:
                self.copy_out(f"{_PROXY_DIR}/{fname}", dest / fname)
            except (_derr.NotFound, SandboxError):
                pass  # arquivo ainda nao existe no sandbox: esperado durante o run
            except Exception as exc:  # noqa: BLE001 - best-effort, nunca derruba o run
                logger.debug("flows %s nao copiados: %s", fname, type(exc).__name__)

    def copy_tree_in(self, src_dir: Any, dst: str = "/work/src") -> None:
        """Copia um diretorio do host para ``dst`` no container (codigo-fonte whitebox).

        Pula diretorios pesados/irrelevantes (node_modules, .git, venv, caches) para
        nao inchar a copia.
        """
        import io
        import tarfile
        from pathlib import Path, PurePosixPath

        if self._container is None:
            raise SandboxError("sandbox nao iniciado - chame start() antes de copy_tree_in().")
        src = Path(src_dir)
        if not src.is_dir():
            raise SandboxError(f"codigo-fonte nao e um diretorio: {src}")
        skip = {
            "node_modules", ".git", ".venv", "venv",
            "__pycache__", ".mypy_cache", ".tox", "dist",
        }
        dst_path = PurePosixPath(dst)

        def _filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
            parts = set(PurePosixPath(info.name).parts)
            return None if parts & skip else info

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            tar.add(str(src), arcname=dst_path.name, filter=_filter)
        buf.seek(0)
        self.exec(f"mkdir -p {dst_path.parent}", timeout=30)
        if not self._container.put_archive(str(dst_path.parent), buf.getvalue()):
            raise SandboxError(f"falha ao copiar codigo-fonte para o sandbox: {dst}")

    def copy_in(self, data: bytes, dst: str) -> None:
        """Escreve ``data`` em ``dst`` dentro do container (docker cp para dentro)."""
        import io
        import tarfile
        from pathlib import PurePosixPath

        if self._container is None:
            raise SandboxError("sandbox nao iniciado - chame start() antes de copy_in().")
        dst_path = PurePosixPath(dst)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo(name=dst_path.name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
        buf.seek(0)
        self.exec(f"mkdir -p {dst_path.parent}", timeout=30)
        if not self._container.put_archive(str(dst_path.parent), buf.getvalue()):
            raise SandboxError(f"falha ao copiar para o sandbox: {dst}")

    def copy_out(self, src: str, dst: Any) -> None:
        """Copia um arquivo de dentro do container para ``dst`` no host (docker cp)."""
        import io
        import tarfile
        from pathlib import Path

        if self._container is None:
            raise SandboxError("sandbox nao iniciado - chame start() antes de copy_out().")
        bits, _ = self._container.get_archive(src)
        raw = b"".join(bits)
        dst_path = Path(dst)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            files = [m for m in tar.getmembers() if m.isfile()]
            if not files:
                raise SandboxError(f"arquivo nao encontrado no sandbox: {src}")
            extracted = tar.extractfile(files[0])
            if extracted is None:
                raise SandboxError("falha ao extrair do sandbox.")
            dst_path.write_bytes(extracted.read())

    def _ensure_image(self, docker_mod: Any) -> None:
        """Garante a imagem do sandbox localmente; baixa (``docker pull``) se faltar.

        Modelo "instalar = baixar": a imagem e buildada uma vez no CI e publicada no
        registry (GHCR); o 1o run so a puxa, em vez de o usuario buildar ~20 min. Se
        ja existe local (build proprio ou pull anterior), usa direto. So baixa quando
        falta, e falha com instrucao clara se nao der (registry privado/sem rede).
        """
        image = self.settings.image
        try:
            self._client.images.get(image)
            return  # ja presente (pull anterior ou build local)
        except docker_mod.errors.ImageNotFound:
            pass
        try:
            logger.info("imagem do sandbox ausente; baixando %s ...", image)
            self._client.images.pull(image)
        except Exception as exc:  # noqa: BLE001 - rede/registry/auth -> mensagem acionavel
            raise SandboxError(
                f"imagem do sandbox {image!r} ausente e falha ao baixar ({type(exc).__name__}). "
                f"Rode `docker pull {image}` (o registry pode exigir login) ou builde local "
                f"com `docker compose build sandbox`."
            ) from exc

    def _ensure_network(self, docker_mod: Any) -> None:
        """Obtém ou cria a rede dedicada com política explícita de egress."""
        try:
            self._client.networks.get(self.settings.network)
            return
        except docker_mod.errors.NotFound:
            if not self.settings.auto_create_network:
                raise SandboxError(
                    f"rede Docker {self.settings.network!r} ausente; "
                    "crie-a ou ligue ANUBIS_SANDBOX_AUTO_CREATE_NETWORK"
                ) from None

        self._client.networks.create(
            self.settings.network,
            driver="bridge",
            internal=self.settings.network_internal,
            check_duplicate=True,
            labels={
                "io.anubis.managed": "true",
                "io.anubis.network-policy": (
                    "internal" if self.settings.network_internal else "egress"
                ),
            },
        )

    def exec(self, command: str, timeout: int = 120) -> ExecResult:
        """Executa ``command`` dentro do container e devolve stdout/stderr.

        O comando roda via ``/bin/sh -c`` sob o ``timeout(1)`` do coreutils, que
        MATA o processo no container ao estourar (exit 124). Como ``exec_run`` do
        docker SDK não tem timeout próprio, a chamada roda numa thread com um
        backstop (``join``) para que uma chamada travada nunca pendure o scan.
        """
        if self._container is None:
            raise SandboxError("sandbox não iniciado - chame start() antes de exec().")

        wrapped = ["timeout", "--signal=KILL", str(int(timeout)), "/bin/sh", "-c", command]
        box: dict[str, Any] = {}

        def _run() -> None:
            try:
                code, output = self._container.exec_run(cmd=wrapped, demux=True, tty=False)
                box["code"], box["output"] = code, output
            except Exception as exc:  # noqa: BLE001 - propagado como SandboxError na thread chamadora
                box["error"] = exc

        worker = threading.Thread(target=_run, daemon=True)
        worker.start()
        worker.join(timeout + 10)  # backstop: protege contra a própria chamada do SDK travar
        if worker.is_alive():
            return ExecResult(
                exit_code=124, stdout="", stderr=f"[timeout] comando excedeu {timeout}s"
            )
        if "error" in box:
            raise SandboxError(f"falha ao executar no sandbox: {box['error']}")

        output = box.get("output")
        stdout_b, stderr_b = output if isinstance(output, tuple) else (output, None)
        stdout = stdout_b.decode("utf-8", "replace") if stdout_b else ""
        stderr = stderr_b.decode("utf-8", "replace") if stderr_b else ""
        return ExecResult(exit_code=int(box.get("code") or 0), stdout=stdout, stderr=stderr)

    def resolve_host(self, host: str, timeout: int = 10) -> list[str]:
        """Resolve ``host`` para IPs DENTRO do sandbox (``getent``), onde vhosts e a
        DNS da VPN resolvem (ex.: um vhost do HTB que aponta para o IP do alvo). E a
        resolucao que o comando REALMENTE vai usar - fonte certa para o escopo decidir.
        ``[]`` em falha.
        """
        import ipaddress
        import shlex

        if self._container is None:
            return []
        try:
            res = self.exec(
                f"getent ahosts {shlex.quote(host)} 2>/dev/null | awk '{{print $1}}'",
                timeout=timeout,
            )
        except SandboxError:
            return []
        out: list[str] = []
        seen: set[str] = set()
        for line in res.stdout.splitlines():
            ip = line.strip()
            if not ip or ip in seen:
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            seen.add(ip)
            out.append(ip)
        return out

    def stop(self) -> None:
        """Para e descarta o container se ``ephemeral``; senão apenas para."""
        if self._container is None:
            return
        try:
            self._container.stop(timeout=5)
            if self.settings.ephemeral:
                self._container.remove(force=True)
        except Exception as exc:  # noqa: BLE001 - cleanup best-effort
            logger.debug("falha ao parar/remover sandbox: %s", type(exc).__name__)
        finally:
            self._container = None
            self.container_id = None
            if self._client is not None:
                try:
                    self._client.close()
                except Exception as exc:  # noqa: BLE001 - cleanup best-effort
                    logger.debug("falha ao fechar cliente Docker: %s", type(exc).__name__)
                self._client = None

    def __enter__(self) -> Sandbox:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
