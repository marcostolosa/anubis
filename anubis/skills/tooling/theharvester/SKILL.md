---
name: theharvester
description: "OSINT de pegada externa com o theHarvester: agrega emails, subdominios, hosts e nomes de fontes publicas (buscadores, crt.sh, DNS passivo) para montar o mapa externo do alvo sem encostar na infraestrutura dele."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do theHarvester

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo nao esta no escopo, pare antes de rodar qualquer coisa.

## Quando usar
No comeco do engajamento, quando ainda nao se tocou no alvo e o objetivo e levantar
rapidamente o que ja esta exposto em fontes publicas: emails corporativos,
subdominios, hosts e nomes de funcionarios. Por ser OSINT (as consultas vao para
buscadores e bases de terceiros, nao para o alvo), e a primeira peca a rodar: sai
dela a lista inicial de alvos para o recon ativo e a lista de usuarios para
eventuais tentativas de autenticacao autorizadas mais adiante.

Vale como complemento, nao substituto, dos enumeradores dedicados de subdominio:
o theHarvester e amplo e raso, cobrindo muitas fontes de uma vez, enquanto
subfinder/amass vao fundo em DNS. Rode todos e cruze os resultados.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); mesmo sendo
  passivo, mantenha a coleta restrita ao(s) dominio(s) in-scope e nao derive para
  dominios de terceiros que aparecerem nos resultados.
- `theHarvester` instalado no sandbox. Confirme com `theHarvester -h` e aproveite
  para ver quais modulos a versao instalada suporta, porque a lista de fontes muda
  entre versoes.
- Algumas fontes exigem API key configurada no arquivo de API keys do theHarvester
  (`api-keys.yaml`, tipicamente em `~/.theHarvester/`). Sem key, as fontes gratuitas
  continuam funcionando; com key, fontes como Shodan e outras devolvem bem mais.

## Procedimento
```
theHarvester -d <dominio> -b all -l 500            # todas as fontes, limite de 500
theHarvester -d <dominio> -b crtsh,bing,duckduckgo # fontes especificas (sem key)
theHarvester -d <dominio> -b all -f harvest.json   # salva (json/xml)
theHarvester -d <dominio> -b all -l 500 | tee harvest.txt
```
Leitura das flags que importam:
- `-d <dominio>`: o dominio-alvo da coleta; e o unico parametro realmente obrigatorio.
- `-b <fontes>`: as fontes (backends) a consultar. `all` varre todas; uma lista
  separada por virgula restringe as que voce quer. `crtsh` puxa certificados do
  Certificate Transparency (otimo para subdominios), e `bing`/`duckduckgo` raspam
  buscadores sem precisar de key.
- `-l <n>`: teto de resultados por fonte. Subir esse numero amplia a coleta ao custo
  de tempo e de bater em rate limit de buscador.
- `-f <arquivo>`: grava o resultado estruturado (gera `.json` e `.xml`), que e o que
  voce quer para ingerir no grafo em vez de reparsear texto.

Duas flags extras uteis que a versao atual costuma expor (confirme no `-h` local):
- `-s`/`--shodan`: consulta Shodan para enriquecer os hosts (precisa de API key).
- `-n`/`--dns-resolve` (ou equivalente de resolucao): resolve os hosts encontrados;
  na duvida sobre o nome exato da flag na sua build, confira no `theHarvester -h` em
  vez de chutar.

Regras de uso:
- E passivo (OSINT): nao envia trafego ao alvo, mas respeite o escopo dos dominios
  e nao parta para consultar dominios de terceiros so porque apareceram.
- Cruze os subdominios encontrados com `subfinder`/`amass` via `anew` para consolidar
  uma lista unica, e leve os emails para a lista de usuarios de `nxc`/`kerbrute`/`hydra`
  somente quando essas acoes estiverem autorizadas no RoE.
- Prefira salvar em JSON com `-f` e tratar dali; o texto do terminal perde a fonte de
  cada item e dificulta a rastreabilidade.

Gotchas:
- `-b all` as vezes trava ou erra numa fonte especifica (API fora do ar, mudanca de
  layout de buscador, rate limit). Se a coleta inteira parecer travada, rode fontes
  separadas para isolar a culpada em vez de reexecutar `all` repetidamente.
- Buscadores aplicam rate limit; `-l` muito alto ou execucoes em rajada podem fazer
  a fonte devolver menos, nao mais. Aumente aos poucos.
- Emails e nomes coletados sao dados de pessoas: trate como informacao sensivel do
  engajamento, nao exponha fora do grafo do alvo.

## Evidência a capturar
- As listas de emails, subdominios e hosts, com a fonte de cada item (o JSON de `-f`
  ja carrega isso), o comando exato e o timestamp. Vincule cada item ao asset
  correspondente no grafo.

## Saída esperada
A pegada externa do alvo consolidada: subdominios, hosts, emails e nomes vindos de
fontes publicas, deduplicados e prontos para alimentar tanto o recon ativo (resolucao,
probing, enumeracao) quanto as listas de usuario para fases posteriores autorizadas.
