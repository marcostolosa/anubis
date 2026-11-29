---
name: masscan
description: "Port scanning de internet-scale com o masscan: varredura assincrona de grandes ranges com controle de taxa e saida estruturada."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do masscan

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Varrer rapidamente grandes ranges de IP in-scope por portas abertas antes de um scan detalhado (nmap/naabu).

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/robertdavidgraham/masscan

Sintaxe canonica:
`masscan <ranges> -p<ports> [flags]`

Flags de alto sinal:
- `-p<ports> portas (ex: -p80,443,8080 ou -p0-65535)`
- `--rate <n> pacotes por segundo`
- `--range <cidr> alvo`
- `--excludefile <file> exclusoes`
- `-e <iface> interface`
- `--router-ip <ip> gateway`
- `--banners coleta banners`
- `-oJ <file> saida JSON`
- `-oX <file> saida XML`
- `-oL <file> saida de lista`

Baseline seguro para agente em automacao:
`masscan 10.0.0.0/24 -p80,443,8080,8443 --rate 1000 -oJ masscan.json`

Padroes comuns:
- Range com portas web: `masscan <cidr> -p80,443,8080,8443 --rate 1000 -oJ masscan.json`
- Todas as portas (lento, ruidoso): `masscan <cidr> -p0-65535 --rate 2000 -oJ masscan_full.json`

Regras de uso:
- Precisa de root/raw sockets; rode com privilegio adequado.
- Comece com `--rate` conservador; taxas altas derrubam links e geram ruido.
- Sempre use `--excludefile` para respeitar exclusoes do escopo.
- Passe as portas abertas para nmap/naabu para fingerprint detalhado.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de ip:porta abertos no range, registrada como assets e encaminhada para fingerprint de servico.
