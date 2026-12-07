---
name: bugbounty-recon
description: "Pipeline de recon de bug bounty encadeando ferramentas Go: coleta historica de URLs (gau, waybackurls), crawl ativo (hakrawler), dedupe incremental (anew), fatiamento (unfurl), classificacao por padrao (gf), marcacao de parametros para fuzz (qsreplace) e deteccao de subdomain takeover (subzy)."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook de recon de bug bounty (URLs, crawl, takeover)

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo nao esta no escopo, pare antes de rodar qualquer coisa.

## Quando usar
Quando a meta e esticar a superficie de ataque de um alvo web: resgatar URLs
historicas e confirmar quais ainda respondem, encontrar parametros e endpoints
que ficaram esquecidos no caminho, e varrer subdominios orfaos atras de takeover.
O momento certo e depois de ja ter a lista de subdominios/hosts (saida de
subfinder ou amass) e antes de partir para fuzzing e scan direcionado: este
playbook e a ponte entre "tenho os hosts" e "sei onde bater".

Na pratica isso rende tres entregas: um inventario de URLs vivas e mortas,
uma lista de parametros que viram alvo de injecao, e uma relacao de CNAMEs
suspeitos. Cada uma alimenta uma etapa diferente do engajamento.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o dominio
  e seus subdominios precisam estar in-scope. Expandir para dominios "parecidos"
  sem autorizacao e sair do escopo.
- Ferramentas instaladas no sandbox (ecossistema Go): gau, waybackurls, hakrawler,
  unfurl, anew, qsreplace, gf e subzy. Valide a presenca de cada uma com
  `gau --help` e `subzy --help` antes de montar o pipe, porque um binario ausente
  quebra a corrente silenciosamente no meio.
- `gf` depende de um diretorio de padroes em `~/.gf` (tipicamente o repo
  tomnomnom/gf-patterns clonado para la). Rode `gf -list` para confirmar quais
  patterns estao disponiveis; se `gf -list` vier vazio, os padroes nao foram
  instalados e os comandos `gf xss`/`gf ssrf` nao retornam nada util.
- Opcional, mas recomendado: `httpx` e `dnsx` no mesmo sandbox, porque a lista
  bruta de URLs/subdominios so vira sinal depois de resolver e checar quem esta vivo.

## Procedimento
Coleta passiva de URLs (nao encosta no alvo, so consulta bases publicas):
```
gau <dominio> | anew urls.txt                      # AlienVault OTX + Wayback + CommonCrawl
echo <dominio> | waybackurls | anew urls.txt       # so Wayback Machine
```
O `gau` cobre mais fontes que o `waybackurls`; rodar os dois e normal, porque cada
um pega um conjunto parcialmente diferente de URLs. O `anew` garante que apenas
linhas ineditas entrem em `urls.txt` e ainda as imprime na saida, entao da para
encadear direto em outra ferramenta sem reprocessar o que ja esta no arquivo.

Crawl ativo (gera trafego para o alvo, portanto passa pelo proxy de evidencia):
```
echo https://<host> | hakrawler -d 2 -subs | anew urls.txt
```
Aqui `-d 2` limita a profundidade de navegacao a dois niveis (segure esse numero
baixo para nao explodir o ruido) e `-subs` deixa o crawler seguir links de
subdominios do mesmo alvo em vez de descartar. Como e trafego real, o proxy de
evidencia precisa estar de pe antes de disparar.

Fatiar e priorizar o que foi coletado:
```
cat urls.txt | unfurl -u domains | sort -u         # dominios/hosts das URLs
cat urls.txt | unfurl keys | sort -u               # nomes de parametros (superficie)
cat urls.txt | grep "=" | qsreplace FUZZ | sort -u # URLs com params -> marca FUZZ
```
O `unfurl` quebra cada URL em partes (`domains`, `keys`, `paths`, `values`),
o que transforma o monte de URLs em listas acionaveis: hosts para probing e nomes
de parametro para montar hipoteses de injecao. O `-u` entrega somente valores
unicos. O `qsreplace FUZZ` troca o valor de cada parametro por um marcador `FUZZ`,
deixando a URL pronta para ser consumida por ffuf ou nuclei.

Classificacao por classe de bug com `gf` (candidatos agrupados por padrao):
```
cat urls.txt | gf xss  | qsreplace '"><svg onload=alert(1)>'
cat urls.txt | gf ssrf ; cat urls.txt | gf sqli ; cat urls.txt | gf redirect
```
Cada `gf <padrao>` aplica uma colecao de regex que destaca URLs com cara de
vulneravel aquela classe (parametros tipicos de XSS, de SSRF, de SQLi, de
open redirect). E triagem heuristica, nao prova: serve para decidir onde investir
o fuzzing primeiro.

Subdomain takeover:
```
subzy run --targets subs.txt --hide_fails         # checa CNAMEs orfaos (S3/GitHub/etc.)
```
O `subzy` compara cada CNAME com fingerprints de servicos que podem ser
reivindicados (S3, GitHub Pages, Heroku, Azure e por ai vai). `--hide_fails`
esconde os negativos e deixa so o que merece olhar. Um "VULNERABLE" aqui e
candidato, nunca conclusao: confirme manualmente antes de tratar como finding.

Regras de uso:
- `gau`/`waybackurls` sao passivos (OSINT puro); `hakrawler` e ativo e tem que
  passar pelo proxy de evidencia, porque gera requisicoes reais ao alvo.
- Deduplique sempre com `anew` para nao reprocessar; trate `urls.txt` como a fonte
  canonica e so acrescente a ele, nunca sobrescreva.
- `qsreplace FUZZ` prepara o terreno para ffuf/nuclei; nao dispare payload
  destrutivo as cegas em endpoint de delete/logout/reset.
- Um takeover so vira finding quando voce PROVA o controle (reivindica o recurso),
  e com cuidado: reivindicar recurso de terceiro fora de escopo e abuso, nao teste.

Gotchas que custam tempo:
- Wayback e CommonCrawl devolvem muita URL morta (404/410) e muito asset estatico
  (`.png`, `.css`, `.woff`). Filtre com `httpx` e com `grep -vE` de extensoes antes
  de alimentar o fuzzer, senao a maior parte do budget vai para lixo.
- URLs historicas frequentemente apontam para parametros que nao existem mais; sao
  ouro para descobrir funcionalidade antiga, mas confirme com `httpx` que ainda
  respondem antes de confiar.
- `hakrawler` sem `-subs` e com profundidade alta pode vazar para fora do host
  pretendido; mantenha o escopo apertado e revise o que entrou em `urls.txt`.
- `gf` so e tao bom quanto os patterns em `~/.gf`; se a cobertura parecer fraca,
  cheque `gf -list` e atualize o repo de patterns.

## Evidência a capturar
- As listas intermediarias (`urls.txt`, a de parametros, a de hosts) que embasam
  cada achado, com o comando exato que as gerou e o timestamp.
- Para takeover: o CNAME orfao, a prova do servico reclamavel (fingerprint que
  bateu), e, quando houver reivindicacao controlada, a evidencia de controle, sem
  jamais sequestrar recurso de terceiro fora do escopo. Vincule ao finding no grafo.

## Saída esperada
Superficie ampliada e organizada: URLs, endpoints e parametros vivos e historicos
ja deduplicados; candidatos separados por classe (xss/ssrf/sqli/redirect) prontos
para fuzzing; e a lista de subdominios com risco de takeover triada. Tudo
registrado no grafo, pronto para a proxima etapa de teste direcionado.
