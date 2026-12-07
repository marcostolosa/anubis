"""Testes do target gate (escopo por comando)."""

from __future__ import annotations

import pytest

from anubis.guard.scope import Scope
from anubis.guard.target_gate import canonical_ip, check_command, extract_targets


def _scope(**kwargs) -> Scope:
    base = {
        "client": "ACME",
        "in_scope": ["example.com", "*.example.com", "10.0.0.0/24"],
        "out_of_scope": ["admin.example.com"],
        "window": "02:00-06:00",
        "authorized_by": "ciso@acme.test",
    }
    base.update(kwargs)
    return Scope(**base)


# ---------------------------------------------------------------------------
# Modo PERMISSIVO (default): o gate so barra out_of_scope e IP interno (anti-SSRF);
# destino publico/externo desconhecido passa. O alvo e o IP in-scope; o sandbox e o
# controle de rede real. Modo estrito (strict=True) restaura a exigencia de in_scope.
# ---------------------------------------------------------------------------


def test_permissivo_libera_destino_publico_desconhecido() -> None:
    # Por padrao, um dominio/IP publico fora do in_scope NAO e barrado.
    assert check_command("nmap -sV 8.8.8.8", _scope()).allowed
    assert check_command("curl https://crt.sh/?q=x", _scope()).allowed


def test_permissivo_ainda_barra_out_of_scope() -> None:
    # out_of_scope e anti-SSRF NUNCA afrouxam, nem no permissivo.
    assert not check_command("curl https://admin.example.com/", _scope()).allowed
    assert not check_command("curl http://169.254.169.254/latest/", _scope()).allowed
    # IP interno RFC1918 fora do escopo: barrado quando a expansao por pivot esta
    # DESLIGADA (opt-out). Com ela ligada (default), ver o teste de pivot abaixo.
    assert not check_command(
        "curl http://192.168.0.1/", _scope(expand_on_pivot=False)
    ).allowed


def test_pivot_expansion_autoriza_rede_interna_do_kill_chain() -> None:
    # expand_on_pivot (default True): um agente de ATAQUE (nao-researcher) alcanca a
    # rede interna RFC1918 descoberta como pivot do kill chain. O floor anti-SSRF
    # (metadata de nuvem), o rebinding por NOME e o researcher (allow_web) seguem barrados;
    # out_of_scope e o opt-out (expand_on_pivot=False) tambem.
    assert check_command("curl http://10.13.37.10/", _scope()).allowed  # exploit pivota
    assert not check_command("curl http://169.254.169.254/", _scope()).allowed  # metadata (floor)
    assert not check_command(
        "curl http://10.13.37.10/", _scope(), allow_web=True
    ).allowed  # researcher de OSINT nao pivota
    assert not check_command(
        "curl http://shop.example.com/", _scope(), resolver=lambda h: ["10.13.37.10"]
    ).allowed  # rebinding por nome segue negado
    assert not check_command(
        "curl http://10.13.37.10/", _scope(expand_on_pivot=False)
    ).allowed  # opt-out: anti-SSRF restaurado


def test_vhost_do_alvo_liberado_por_resolve_e_etc_hosts() -> None:
    s = _scope(in_scope=["10.129.247.123"])
    # --resolve/Host: o vhost aparece junto do IP in-scope no mesmo comando.
    v = check_command(
        'curl -H "Host: api.alvo.htb" http://10.129.247.123/', s
    )
    assert v.allowed, v.reason
    assert "api.alvo.htb" in v.auto_scoped  # entrou no escopo como alias do alvo
    # escrita no /etc/hosts mapeando o vhost para o IP in-scope (scope novo): vira alias.
    s2 = _scope(in_scope=["10.129.247.123"])
    v2 = check_command('echo "10.129.247.123 api.alvo.htb" >> /etc/hosts', s2)
    assert v2.allowed, v2.reason
    assert "api.alvo.htb" in v2.auto_scoped


def test_printf_com_newline_nao_quebra_o_ip_in_scope() -> None:
    # `printf "http://IP\n"` colava o \n no IP; o alvo in-scope nao pode cair como fora.
    s = _scope(in_scope=["10.129.247.123"])
    assert extract_targets(r'printf "http://10.129.247.123\n" > urls.txt') == ["10.129.247.123"]
    assert check_command(r'printf "http://10.129.247.123\n" > urls.txt', s).allowed


def test_alvo_in_scope_passa() -> None:
    verdict = check_command("curl -s https://www.example.com/login", _scope())
    assert verdict.allowed, verdict.reason
    assert "www.example.com" in verdict.targets


def test_alvo_fora_do_escopo_e_negado() -> None:
    verdict = check_command("nmap -sV 8.8.8.8", _scope(), strict=True)
    assert not verdict.allowed
    assert verdict.offenders == ["8.8.8.8"]
    assert "fora do escopo" in verdict.reason


def test_exclusao_tem_precedencia_sobre_in_scope() -> None:
    """admin.example.com casa o glob *.example.com, mas está excluído."""
    verdict = check_command("ffuf -u https://admin.example.com/FUZZ", _scope())
    assert not verdict.allowed
    assert verdict.offenders == ["admin.example.com"]


def test_exclusao_vale_em_qualquer_ponto_do_engajamento() -> None:
    """Mesmo comando, mesma resposta: o gate não 'esquece' a exclusão."""
    scope = _scope()
    for _ in range(3):
        assert not check_command("curl https://admin.example.com", scope).allowed


def test_cidr_in_scope() -> None:
    assert check_command("nmap -p- 10.0.0.7", _scope()).allowed
    assert not check_command("nmap -p- 10.0.0.300", _scope(), strict=True).allowed


def test_infra_de_toolchain_e_liberada() -> None:
    verdict = check_command("pip install requests && git clone https://github.com/x/y", _scope())
    assert verdict.allowed, verdict.reason


def test_nome_de_arquivo_nao_vira_host() -> None:
    targets = extract_targets("semgrep --config auto -o report.json /tmp/out.txt")
    assert "report.json" not in targets
    assert "out.txt" not in targets
    assert check_command("cat scan.yaml > result.sarif", _scope()).allowed


def test_comando_sem_rede_passa() -> None:
    verdict = check_command("ls -la /workspace && grep -rn TODO .", _scope())
    assert verdict.allowed
    assert verdict.targets == []


def test_sem_escopo_gate_inativo() -> None:
    verdict = check_command("curl https://qualquer.coisa", None)
    assert verdict.allowed
    assert "gate inativo" in verdict.reason


def test_loopback_liberado() -> None:
    assert check_command("curl http://127.0.0.1:8080/health", _scope()).allowed


def test_ipv6_cru_extraido_e_negado() -> None:
    """IPv6 fora de URL (ex.: `nc 2001:db8::1 80`) tambem e pego pelo gate."""
    assert "2001:db8::1" in extract_targets("nc 2001:db8::1 80")
    verdict = check_command("nc 2001:db8::1 80", _scope())
    assert not verdict.allowed
    assert "2001:db8::1" in verdict.offenders


def test_timestamp_nao_vira_ipv6() -> None:
    """Falso-positivo: `12:34:56` nao e IPv6 valido -> nao e destino."""
    assert extract_targets("echo iniciado as 12:34:56") == []


def test_out_of_scope_tem_precedencia_sobre_infra() -> None:
    """Host de infra (github.com) explicitamente em out_of_scope e NEGADO."""
    scope = _scope(out_of_scope=["github.com"])
    verdict = check_command("git clone https://github.com/x/y", scope)
    assert not verdict.allowed
    assert "github.com" in verdict.offenders


def test_multiplos_offenders_no_mesmo_comando() -> None:
    verdict = check_command(
        "curl https://example.com; curl https://evil.test", _scope(), strict=True
    )
    assert not verdict.allowed
    assert verdict.offenders == ["evil.test"]


def test_ipv6_loopback_liberado() -> None:
    assert check_command("curl http://[::1]:9000", _scope()).allowed


def test_shell_usa_o_gate_antes_do_sandbox() -> None:
    """Integração: com escopo ativo, shell nega antes de precisar do sandbox."""
    from anubis.tools.builtin.shell import shell
    from anubis.tools.context import ToolContext, reset_context, set_context

    token = set_context(ToolContext(sandbox=None, scope=_scope()))
    try:
        # admin.example.com esta em out_of_scope: bloqueado mesmo no modo permissivo.
        denied = shell("curl -s https://admin.example.com/x")
        assert denied.startswith("[scope:deny]")
        # in-scope sem sandbox chega na checagem seguinte, não no gate
        allowed = shell("curl -s https://example.com")
        assert "sandbox indisponível" in allowed
    finally:
        reset_context(token)


def test_gate_desligado_no_contexto() -> None:
    from anubis.tools.builtin.shell import shell
    from anubis.tools.context import ToolContext, reset_context, set_context

    token = set_context(ToolContext(sandbox=None, scope=_scope(), target_gate=False))
    try:
        out = shell("curl -s https://evil.test/x")
        assert "scope:deny" not in out
        assert "sandbox indisponível" in out
    finally:
        reset_context(token)


@pytest.mark.parametrize(
    "command, expected",
    [
        ("curl -H 'Host: evil.test' https://example.com", "evil.test"),
        ("wget http://user:pass@evil.test/x", "evil.test"),
        ("ping -c1 192.168.0.1", "192.168.0.1"),
        ("curl https://example.com:8443/api", "example.com"),
    ],
)
def test_extracao_de_destinos(command: str, expected: str) -> None:
    assert expected in extract_targets(command)


# ---------------------------------------------------------------------------
# S-001: bypass de escopo por encoding de IP (SSRF para metadata de nuvem)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "token, expected",
    [
        ("2130706433", "127.0.0.1"),  # decimal
        ("0x7f000001", "127.0.0.1"),  # hex
        ("017700000001", "127.0.0.1"),  # octal
        ("2852039166", "169.254.169.254"),  # decimal do metadata de nuvem
        ("0xa9fea9fe", "169.254.169.254"),  # hex do metadata
        ("169.254.169.254", "169.254.169.254"),  # ja pontilhado
    ],
)
def test_canonical_ip_normaliza_encodings(token: str, expected: str) -> None:
    assert canonical_ip(token) == expected


def test_canonical_ip_ignora_nao_ip() -> None:
    assert canonical_ip("github.com") is None
    assert canonical_ip("99999999999999") is None  # fora de IPv4


def test_metadata_em_decimal_e_extraido_e_negado() -> None:
    """O furo do S-001: http://2852039166 (=169.254.169.254) agora e barrado."""
    cmd = "curl -s http://2852039166/latest/meta-data/iam/security-credentials/"
    assert "169.254.169.254" in extract_targets(cmd)
    verdict = check_command(cmd, _scope())
    assert not verdict.allowed
    assert "169.254.169.254" in verdict.offenders


def test_metadata_em_hex_e_negado() -> None:
    verdict = check_command("curl http://0xa9fea9fe/", _scope())
    assert not verdict.allowed
    assert "169.254.169.254" in verdict.offenders


# ---------------------------------------------------------------------------
# S-002: DNS rebinding (host in-scope por nome resolve para IP bloqueado)
# ---------------------------------------------------------------------------

def test_rebinding_para_metadata_e_negado() -> None:
    scope = _scope()
    # shop.example.com casa *.example.com, mas resolve para o metadata.
    verdict = check_command(
        "curl http://shop.example.com/", scope, resolver=lambda h: ["169.254.169.254"]
    )
    assert not verdict.allowed
    assert any("169.254.169.254" in o for o in verdict.offenders)


def test_rebinding_para_rfc1918_fora_de_escopo_e_negado() -> None:
    verdict = check_command(
        "curl http://shop.example.com/", _scope(), resolver=lambda h: ["172.16.0.5"]
    )
    assert not verdict.allowed


def test_host_in_scope_que_resolve_para_ip_publico_passa() -> None:
    """Resolucao legitima (IP publico) nao pode virar falso-positivo."""
    verdict = check_command(
        "curl https://www.example.com/", _scope(), resolver=lambda h: ["93.184.216.34"]
    )
    assert verdict.allowed, verdict.reason


def test_rebinding_para_cidr_in_scope_passa() -> None:
    """Se o IP resolvido esta no escopo (CIDR), nao e rebinding - passa."""
    verdict = check_command(
        "curl http://alvo.example.com/", _scope(), resolver=lambda h: ["10.0.0.9"]
    )
    assert verdict.allowed, verdict.reason


# ---------------------------------------------------------------------------
# Testes de caracterizacao de _HOSTS_FILE_RE e _etc_hosts_aliases.
#
# Fixam o comportamento ATUAL do regex de deteccao de escrita no hosts file
# antes de reagrupar os ramos da alternancia (S5850). A alternancia `|` tem a
# menor precedencia, entao o padrao ja casa (/etc/hosts\b) OU (\bhosts\b\s*$);
# estes testes provam que agrupar explicitamente com (?:...) nao muda nada.
# ---------------------------------------------------------------------------

from anubis.guard.target_gate import (  # noqa: E402
    _HOSTS_FILE_RE,
    _etc_hosts_aliases,
)


@pytest.mark.parametrize(
    "command",
    [
        'echo "1.2.3.4 x" >> /etc/hosts',
        "cat /etc/hosts",
        "cat /etc/hosts | grep alvo",
        'echo "1.2.3.4 x" >> hosts',
        "vim hosts",
        "vim hosts   ",
    ],
)
def test_hosts_file_re_casa_comportamento_atual(command: str) -> None:
    """Casos que o regex DEVE reconhecer como escrita/leitura do hosts file."""
    assert _HOSTS_FILE_RE.search(command) is not None


@pytest.mark.parametrize(
    "command",
    [
        "hosts up",  # "hosts" nao esta no fim e nao e /etc/hosts
        "echo ghosts",  # sem fronteira de palavra antes de "hosts"
        "cat /etc/hostsfile",  # sem fronteira de palavra depois de "hosts"
        "nmap -p- alvo.example.com",  # nenhuma mencao a hosts
    ],
)
def test_hosts_file_re_nao_casa_comportamento_atual(command: str) -> None:
    """Casos que o regex NAO deve reconhecer (fixam os limites atuais)."""
    assert _HOSTS_FILE_RE.search(command) is None


def test_etc_hosts_aliases_libera_nome_para_ip_in_scope() -> None:
    """IP da linha in-scope: o nome mapeado e autorizado como alias."""
    command = 'echo "10.0.0.5 api.alvo.htb" >> /etc/hosts'
    assert _etc_hosts_aliases(command, _scope()) == {"api.alvo.htb"}


def test_etc_hosts_aliases_ignora_ip_fora_de_escopo() -> None:
    """IP da linha fora de escopo: nenhum alias e liberado."""
    command = 'echo "9.9.9.9 evil.htb" >> /etc/hosts'
    assert _etc_hosts_aliases(command, _scope()) == set()


def test_etc_hosts_aliases_vazio_sem_hosts_file() -> None:
    """Sem referencia ao hosts file, a funcao retorna conjunto vazio."""
    command = 'echo "10.0.0.5 api.alvo.htb" >> /tmp/qualquer'
    assert _etc_hosts_aliases(command, _scope()) == set()
