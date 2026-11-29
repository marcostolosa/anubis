---
name: theharvester
description: "OSINT de superficie com o theHarvester: coleta emails, subdominios, hosts e nomes de fontes publicas (buscadores, crt.sh, DNS) para mapear a pegada externa do alvo."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do theHarvester

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Reconhecimento passivo inicial de um dominio: emails, subdominios, hosts e nomes
expostos em fontes publicas. E OSINT (nao toca no alvo) - bom para montar a lista de
alvos e de usuarios antes de qualquer teste ativo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); mantenha a
  coleta dentro do(s) dominio(s) in-scope.
- `theHarvester` no sandbox. Confirme com `theHarvester -h`.
- Algumas fontes pedem API key (config do theHarvester); sem key, as gratuitas funcionam.

## Procedimento
```
theHarvester -d <dominio> -b all -l 500            # todas as fontes, limite de 500
theHarvester -d <dominio> -b crtsh,bing,duckduckgo # fontes especificas (sem key)
theHarvester -d <dominio> -b all -f harvest.json   # salva (json/xml)
theHarvester -d <dominio> -b all -l 500 | tee harvest.txt
```
Regras de uso:
- E passivo (OSINT): nao envia trafego ao alvo, mas respeite o escopo dos dominios.
- Cruze os subdominios achados com `subfinder`/`amass` (anew) e os emails com a lista
  de usuarios para `nxc`/`kerbrute`/`hydra` quando autorizado.

## Evidência a capturar
- As listas (emails, subdominios, hosts) e a fonte de cada item; timestamp, vinculado
  ao asset/finding no grafo.

## Saída esperada
Pegada externa do alvo: subdominios, hosts, emails e nomes de fontes publicas,
deduplicados e prontos para alimentar o recon ativo e as listas de usuario.
