---
name: nikto
description: "Scanner de servidor web com o Nikto: checa arquivos/scripts perigosos, versoes desatualizadas, misconfigs e headers, como varredura ampla de baseline antes do teste direcionado."
license: Apache-2.0
metadata:
  author: anubis
  category: scanner
---

# Playbook CLI do Nikto

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Baseline rapida de um servidor web (HTTP/HTTPS): arquivos/dirs perigosos conhecidos,
scripts default, versoes velhas, headers ausentes e misconfigs. E barulhento - use
em teste autorizado, nao em stealth. Complementa o nuclei (que e mais atual e por template).

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o host
  precisa estar in-scope.
- `nikto` no sandbox. Confirme com `nikto -Version`.
- Roteie pelo proxy de evidencia quando configurado (`-useproxy http://127.0.0.1:8080`).

## Procedimento
```
nikto -h https://<alvo>                         # scan padrao (segue a porta/esquema)
nikto -h <alvo> -ssl -port 443                  # forca TLS numa porta
nikto -h https://<alvo> -Tuning 123bde          # foca categorias (ver -Tuning help)
nikto -h https://<alvo> -useproxy http://127.0.0.1:8080   # pelo proxy de evidencia
nikto -h https://<alvo> -o nikto.json -Format json        # salva saida
nikto -h https://<alvo> -maxtime 10m            # teto de tempo
```
Regras de uso:
- Barulhento: confirme a autorizacao e evite WAF/bloqueio; registre a excecao se travar.
- Valide manualmente cada item: o Nikto da falso-positivo; confirme antes de reportar.
- Use `-Tuning` para focar (ex.: `9` = SQLi, `b` = Software Identification).

## Evidência a capturar
- A linha do Nikto (OSVDB/ref + URL) que sustenta o achado + a resposta HTTP real
  que confirma (via proxy), timestamp, vinculado ao finding.

## Saída esperada
Lista de itens de baseline (arquivos/misconfigs/headers) ja triados (falso-positivo
descartado), cada achado confirmado com a request/response e registrado no grafo.
