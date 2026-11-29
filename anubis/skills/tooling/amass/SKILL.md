---
name: amass
description: "Enumeracao de subdominios e mapeamento de superficie com o OWASP Amass: coleta passiva de fontes, brute DNS opcional e intel de ASN/dominio para ampliar o escopo externo."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Amass

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Mapear a superficie de subdominios de um alvo a fundo (mais completo que subfinder
sozinho) e descobrir dominios/ASN relacionados. Comece passivo; o modo ativo/brute so
com autorizacao, pois toca em DNS/alvo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); mantenha os
  dominios in-scope (cuidado ao expandir por ASN - pode sair do escopo).
- `amass` no sandbox. Confirme com `amass -version`.

## Procedimento
```
amass enum -passive -d <dominio> -o subs.txt        # so fontes passivas (OSINT)
amass enum -active -d <dominio> -o subs.txt          # resolve/valida (toca em DNS)
amass enum -brute -d <dominio> -w <wordlist> -o subs.txt   # brute DNS (barulhento, autorizar)
amass intel -d <dominio>                              # dominios/ASN relacionados (cuidado com escopo)
amass intel -asn <ASN>                                # faixas de um ASN
```
Regras de uso:
- Comece por `-passive`; so parta pra `-active`/`-brute` com autorizacao (gera trafego DNS).
- `amass intel` pode revelar ativos FORA do escopo - nao teste o que nao esta autorizado.
- Deduplique com `anew` e cruze com `subfinder`/`dnsx`/`httpx` para resolver e checar vivos.

## Evidência a capturar
- A lista de subdominios/dominios + a fonte; para o que for testado, o asset resolvido
  (IP/host) vinculado ao grafo; timestamp.

## Saída esperada
Lista ampla e deduplicada de subdominios in-scope (e, quando autorizado, dominios/ASN
relacionados), pronta para resolucao, probing e teste direcionado.
