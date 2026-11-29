---
name: wpscan
description: "Enumeracao e teste de WordPress com o WPScan: versao do core, plugins/temas vulneraveis, usuarios e brute de senha, quando o alvo roda WordPress."
license: Apache-2.0
metadata:
  author: anubis
  category: scanner
---

# Playbook CLI do WPScan

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o fingerprint (whatweb/nuclei) indicar **WordPress**. Enumera versao do core,
plugins e temas (com CVEs conhecidos), usuarios, e faz brute de senha se autorizado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host in-scope.
- `wpscan` no sandbox. Confirme com `wpscan --version`.
- Para dados de vulnerabilidade atualizados: `--api-token <TOKEN>` (WPScan API, opcional);
  sem token, a enum funciona mas sem o feed de CVE.

## Procedimento
```
wpscan --url https://<alvo>                              # deteccao basica
wpscan --url https://<alvo> --enumerate vp,vt,u          # plugins/temas vulneraveis + usuarios
wpscan --url https://<alvo> --enumerate ap,at,u --plugins-detection aggressive
wpscan --url https://<alvo> --api-token <TOKEN>          # inclui o feed de CVE
# Brute de senha (so se autorizado; cuidado com lockout):
wpscan --url https://<alvo> -U admin,users.txt -P rockyou.txt --max-threads 5
```
Regras de uso:
- `vp`/`vt` = so vulneraveis; `ap`/`at` = todos (mais barulho). Comece pelo vulneravel.
- Brute de senha so com autorizacao explicita; use `--throttle` e poucas threads.
- Roteie pelo proxy quando configurado (`--proxy http://127.0.0.1:8080`).

## Evidência a capturar
- Versao do core/plugin/tema + o CVE/refs, o usuario enumerado ou a credencial
  obtida; a request/response que confirma, timestamp, vinculado ao finding.

## Saída esperada
Inventario do WordPress (core/plugins/temas com versao e CVEs), usuarios validos e,
se autorizado, credenciais - priorizados por impacto e registrados no grafo.
