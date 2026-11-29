---
name: bugbounty-recon
description: "Pipeline de recon de bug bounty: coleta de URLs historicas (gau, waybackurls), crawl (hakrawler), dedupe (anew), extracao (unfurl), patterns (gf), fuzz de parametros (qsreplace) e subdomain takeover (subzy)."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook de recon de bug bounty (URLs, crawl, takeover)

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Ampliar a superficie de um alvo web: descobrir URLs historicas e vivas, parametros
e endpoints esquecidos, e checar subdominios orfaos (takeover). Use depois de ter
os subdominios/hosts (subfinder/amass) e antes de fuzzing/scan direcionado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o dominio
  e subdominios precisam estar in-scope.
- Ferramentas no sandbox (Go): gau, waybackurls, hakrawler, unfurl, anew, qsreplace,
  gf, subzy. Confirme com `gau --help` / `subzy --help`.
- `gf` precisa dos patterns em `~/.gf` (ex.: repo tomnomnom/gf-patterns); `gf -list`.

## Procedimento
Coleta passiva de URLs (sem tocar no alvo):
```
gau <dominio> | anew urls.txt                      # AlienVault OTX + Wayback + CommonCrawl
echo <dominio> | waybackurls | anew urls.txt       # so Wayback Machine
```
Crawl ativo (toca no alvo, passa pelo proxy de evidencia):
```
echo https://<host> | hakrawler -d 2 -subs | anew urls.txt
```
Fatiar e priorizar:
```
cat urls.txt | unfurl -u domains | sort -u         # dominios/hosts das URLs
cat urls.txt | unfurl keys | sort -u               # nomes de parametros (superficie)
cat urls.txt | grep "=" | qsreplace FUZZ | sort -u # URLs com params -> marca FUZZ
```
Patterns de bug com `gf` (candidatos por classe):
```
cat urls.txt | gf xss  | qsreplace '"><svg onload=alert(1)>'
cat urls.txt | gf ssrf ; cat urls.txt | gf sqli ; cat urls.txt | gf redirect
```
Subdomain takeover:
```
subzy run --targets subs.txt --hide_fails         # checa CNAMEs orfaos (S3/GitHub/etc.)
```

Regras de uso:
- `gau`/`waybackurls` sao passivos (OSINT); `hakrawler` e ativo e deve passar pelo proxy.
- Deduplique sempre com `anew` para nao reprocessar; mantenha `urls.txt` como fonte.
- `qsreplace FUZZ` alimenta ffuf/nuclei; nao dispare payload destrutivo as cegas.
- Um takeover so e finding se voce PROVAR o controle (claim do recurso), com cuidado.

## Evidência a capturar
- As listas (`urls.txt`, params, hosts) que embasam os achados,
- Para takeover: o CNAME orfao + a prova do servico reclamavel (sem sequestrar
  recurso de terceiro fora do escopo), timestamp, vinculado ao finding.

## Saída esperada
Superficie ampliada: URLs/endpoints/parametros vivos e historicos deduplicados,
candidatos por classe (xss/ssrf/sqli/redirect) prontos pro fuzzing, e subdominios
com risco de takeover - tudo registrado no grafo.
