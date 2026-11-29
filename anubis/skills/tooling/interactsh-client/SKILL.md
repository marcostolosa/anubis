---
name: interactsh-client
description: "Deteccao fora de banda (OOB) com o interactsh-client: gera um dominio de callback e observa interacoes DNS/HTTP/SMTP para provar SSRF, XXE, RCE cego e SQLi cego."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do interactsh-client

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Provar vulnerabilidades cegas/fora de banda capturando callbacks de rede disparados pelo alvo (SSRF, XXE, blind RCE/SQLi, blind XSS).

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/tools/interactsh
- https://github.com/projectdiscovery/interactsh

Sintaxe canonica:
`interactsh-client [flags]`

Flags de alto sinal:
- `-json saida JSONL das interacoes`
- `-o <file> salva as interacoes`
- `-s <server> servidor self-hosted`
- `-n <n> numero de poll antes de sair`
- `-v verbose`
- `-dns-only so interacoes DNS`
- `-pi <seg> intervalo de poll`

Baseline seguro para agente em automacao:
`interactsh-client -json -o interactsh.json`

Padroes comuns:
- Gere o payload e monitore: `interactsh-client -json -o interactsh.json` (copie o dominio impresso para dentro do payload)
- So DNS (SSRF/exfil): `interactsh-client -dns-only -json -o interactsh_dns.json`

Regras de uso:
- Copie o dominio gerado para os payloads (ex: `http://<id>.oast.pro` em SSRF, `-b` do dalfox).
- Uma interacao capturada do alvo e prova forte; anexe o registro ao finding.
- Nao reutilize o mesmo dominio entre alvos diferentes para nao misturar evidencia.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Registros de callbacks (DNS/HTTP) correlacionados ao payload e ao alvo, como prova de vulnerabilidade OOB.
