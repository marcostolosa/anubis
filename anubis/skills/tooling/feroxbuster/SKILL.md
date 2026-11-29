---
name: feroxbuster
description: "Descoberta de conteudo recursiva com o feroxbuster: forca bruta de diretorios e arquivos em alvos web, rapido e recursivo, com filtros de status/tamanho."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do feroxbuster

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Descobrir diretorios e arquivos nao linkados num alvo web (admin, backups, .git,
APIs). Recursivo e rapido - alternativa/complemento ao gobuster/dirsearch. Use depois
do fingerprint, com uma wordlist adequada ao stack.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host in-scope.
- `feroxbuster` no sandbox. Confirme com `feroxbuster --version`.
- Wordlists em `/usr/share/seclists` (ex.: Discovery/Web-Content/).

## Procedimento
```
feroxbuster -u https://<alvo> -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
feroxbuster -u https://<alvo> -x php,txt,bak,zip -t 50      # extensoes + threads
feroxbuster -u https://<alvo> -d 2 -r                       # profundidade de recursao, segue redirect
feroxbuster -u https://<alvo> -C 404,403 -S 0               # filtra status e tamanho (ruido)
feroxbuster -u https://<alvo> --proxy http://127.0.0.1:8080 # pelo proxy de evidencia
feroxbuster -u https://<alvo> -o ferox.json --json          # salva saida
```
Regras de uso:
- Ajuste `-t` (threads) ao alvo: muito agressivo derruba/aciona WAF; comece moderado.
- Filtre ruido com `-C` (status) e `-S`/`-W` (tamanho/palavras) para achados reais.
- Confirme manualmente cada hit sensivel (ex.: `.git/`, `backup.zip`) antes de reportar.

## Evidência a capturar
- O caminho descoberto + status/tamanho + a resposta que confirma o conteudo
  sensivel (via proxy), timestamp, vinculado ao finding.

## Saída esperada
Mapa de diretorios/arquivos ocultos do alvo, com os caminhos sensiveis (admin, git,
backups, endpoints de API) triados e registrados no grafo para o passo seguinte.
