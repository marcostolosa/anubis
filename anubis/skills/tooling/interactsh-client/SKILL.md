---
name: interactsh-client
description: "Deteccao fora de banda (OOB) com o interactsh-client: gera um dominio de callback e escuta interacoes DNS/HTTP/SMTP disparadas pelo alvo, para provar SSRF, XXE, RCE cego, SQLi cego e XSS cego sem depender de resposta visivel na aplicacao."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do interactsh-client

> Uso autorizado apenas. Tudo aqui vale somente dentro do escopo e das regras de
> engajamento carregados em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Sempre que a vulnerabilidade for cega, ou seja, quando o alvo executa a injecao mas nao
devolve o resultado na resposta HTTP. O truque e fazer o proprio alvo bater num dominio
que voce controla: se o callback chega, a execucao aconteceu. Casos tipicos:
- SSRF: forcar o servidor a buscar `http://<id>.oast.pro`.
- XXE: entidade externa que resolve um dominio seu.
- RCE cego: comando que faz `nslookup`/`curl` no seu dominio.
- SQLi cego: funcao do banco que dispara DNS (ex: via UNC no SQL Server, `LOAD_FILE` em
  cenarios especificos).
- XSS cego: payload que carrega recurso do seu dominio quando um admin abre a pagina.

O callback e, muitas vezes, a prova mais forte que voce vai ter de uma classe cega:
guarde o registro inteiro.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo precisa
  estar in-scope antes de qualquer comando.
- Sandbox ativo e com saida de rede; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- Saida de DNS e HTTP liberada no sandbox; se o ambiente bloquear egress, o servidor
  publico (oast.pro etc.) nao recebe o callback e voce precisa de servidor self-hosted
  com rota valida.

## Procedimento
Docs oficiais:
- https://docs.projectdiscovery.io/tools/interactsh
- https://github.com/projectdiscovery/interactsh

Sintaxe canonica:
`interactsh-client [flags]`

Flags de alto sinal:
- `-json` saida JSONL das interacoes (uma por linha, facil de parsear).
- `-o <file>` salva as interacoes em arquivo.
- `-s <server>` usa servidor self-hosted em vez do publico.
- `-t <token>` token de autenticacao do servidor self-hosted protegido.
- `-n <n>` numero de interacoes a aguardar antes de sair.
- `-pi <seg>` intervalo de poll ao servidor.
- `-dns-only` registra apenas interacoes DNS.
- `-http-only` apenas HTTP; `-smtp-only` apenas SMTP.
- `-v` verbose (mostra o payload completo de cada interacao).
- `-nf` desliga a filtragem padrao de ruido.

Baseline seguro para agente em automacao:
`interactsh-client -json -o interactsh.json`

Padroes comuns:
- Gere o dominio e monitore: `interactsh-client -json -o interactsh.json` (copie o dominio
  que ele imprime no boot para dentro do payload).
- So DNS (SSRF e exfil, quando HTTP egress esta bloqueado no alvo): `interactsh-client
  -dns-only -json -o interactsh_dns.json`.
- Servidor proprio: `interactsh-client -s oast.seudominio.com -t <token> -json -o out.json`.

Entendendo a saida: cada registro traz o protocolo (dns/http/smtp), o subdominio unico
que foi tocado, o IP de origem (o endereco real do alvo, util para confirmar que foi ele
mesmo e nao um resolver intermediario) e o timestamp. O subdominio unico por payload e o
que liga o callback a injecao especifica que voce mandou: nunca reaproveite o mesmo
subdominio em payloads diferentes se quiser correlacao limpa.

Regras de uso:
- Copie o dominio gerado para os payloads (ex: `http://<id>.oast.pro` em SSRF, ou o `-b`
  do dalfox em blind XSS).
- Uma interacao capturada partindo do alvo e prova forte; anexe o registro bruto ao finding.
- Nao reutilize o mesmo dominio entre alvos diferentes para nao misturar evidencia.
- Deixe o cliente rodando em background enquanto dispara os payloads; blind XSS e SSRF via
  fila podem levar minutos ou horas ate o callback chegar. Nao mate o processo cedo demais.
- Separe o subdominio por hipotese: um id para o teste de SSRF, outro para o XXE, para
  saber exatamente qual injecao disparou quando o callback aparecer.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- O registro completo do callback: protocolo, subdominio, IP de origem e timestamp,
- A versao da ferramenta e o timestamp da captura,
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``), com o
  payload que originou o callback vinculado ao registro.

## Saída esperada
Registros de callbacks (DNS/HTTP/SMTP) correlacionados ao payload e ao alvo, com o IP de
origem confirmando que foi o proprio alvo que bateu, como prova direta de vulnerabilidade
fora de banda.
