---
name: bbot
description: "Recon recursivo e multi-modulo com o bbot: OSINT, enumeracao de subdominios, DNS, portas, sondagem web e coleta de evidencia, tudo orquestrado por presets e governado por flags de seguranca (safe/passive/active)."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do bbot

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo nao esta no escopo, pare antes de rodar qualquer coisa.

## Quando usar
Quando voce quer um recon amplo e recursivo num unico disparo - subdominios, DNS,
portas, web e OSINT - com o bbot orquestrando dezenas de modulos e realimentando
cada descoberta na proxima rodada. A abordagem correta e escalonada: comece
passivo/seguro para mapear sem barulho e so suba o nivel de agressividade conforme
o escopo e a autorizacao permitirem. O diferencial do bbot sobre rodar ferramentas
soltas e o encadeamento automatico: um subdominio novo vira entrada para resolucao,
porta aberta vira entrada para sondagem web, e assim por diante.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando, e a recursividade do bbot torna
  isso ainda mais critico, porque ele pode descobrir e tocar ativos sozinho.
- Sandbox ativo e proxy de evidencia de pe sempre que houver trafego HTTP, ja que os
  presets web geram requisicoes reais.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``), para
  escolher entre presets passivos e presets que varrem portas e sondam a web.

## Procedimento
Docs oficiais:
- https://www.blacklanternsecurity.com/bbot/
- https://github.com/blacklanternsecurity/bbot

Sintaxe canonica:
`bbot -t <alvo> [flags]`

Flags de alto sinal:
- `-t <alvo> alvo (dominio/ip/cidr/url)`
- `-p <presets> presets (subdomain-enum, web-basic)`
- `-m <modulos> modulos especificos`
- `-f <flags> flags de modulo (safe, passive, active)`
- `-o <dir> diretorio de saida`
- `-y assume sim (nao interativo)`
- `--json evento JSON`
- `-rf <safe> exige flag de seguranca`
- `-ef <aggressive> exclui flag`

Como esses controles se combinam, que e onde esta a potencia (e o perigo) do bbot:
- `-p <presets>` carrega conjuntos prontos de modulos. `subdomain-enum` foca em
  descoberta de subdominios; `web-basic` adiciona sondagem web leve. Dao para
  combinar varios presets no mesmo comando.
- `-m <modulos>` liga modulos individuais por nome, quando voce quer precisao em
  vez de um preset inteiro.
- `-f <flags>` seleciona modulos pela flag deles (`passive`, `safe`, `active`), uma
  forma de ligar tudo que e passivo sem listar modulo por modulo.
- `-rf <flag>` (required flags) e o freio de maos: so roda modulos que carregam
  aquela flag. `-rf safe` garante que nenhum modulo intrusivo entre, mesmo que um
  preset o incluiria.
- `-ef <flag>` (excluded flags) faz o oposto: bane modulos que tenham a flag.
  `-ef aggressive` remove o que for barulhento ou arriscado.
- `-y` roda sem perguntar (nao interativo), essencial para automacao; `--json`
  emite eventos em JSON, formato ideal para ingerir no grafo; `-o <dir>` define onde
  tudo e gravado.

Baseline seguro para agente em automacao:
`bbot -t target.tld -p subdomain-enum web-basic -rf safe -y -o bbot_out`

Padroes comuns:
- Passivo (sem tocar no alvo): `bbot -t target.tld -p subdomain-enum -f passive -y -o bbot_out`
- Recon web seguro: `bbot -t target.tld -p subdomain-enum web-basic -rf safe -y -o bbot_out`

Regras de uso:
- Comece passivo/`safe`; so use modulos ativos/`aggressive` com autorizacao explicita,
  porque a recursividade amplifica qualquer acao intrusiva.
- Respeite o escopo: `-t` deve conter apenas alvos in-scope, e convem revisar o que o
  bbot descobriu para garantir que ele nao derivou para fora dele.
- Use os assets descobertos para alimentar httpx-toolkit, nuclei e naabu nas proximas
  etapas, em vez de reenumerar do zero.

Gotchas:
- `-rf safe` e `-ef aggressive` se complementam: o primeiro so admite modulos marcados
  como seguros, o segundo remove os marcados como agressivos. Combinar os dois num
  engajamento sensivel reduz bem a chance de disparar algo intrusivo por engano.
- A saida do bbot e volumosa; a opcao `--json` facilita filtrar por tipo de evento em
  vez de ler o relatorio inteiro na mao.
- Presets podem puxar modulos que fazem port scan ou sondagem web mesmo quando voce so
  queria subdominios; confira os modulos efetivamente carregados antes de disparar num
  alvo sensivel.

Em caso de duvida sobre o nome ou efeito exato de uma flag ou modulo, consulte
web_search com o nome da ferramenta e o termo em questao, ou rode `bbot --help`,
em vez de assumir comportamento.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou (incluindo os presets e
  as flags de seguranca usadas),
- Timestamp e versao da ferramenta,
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Um grafo de assets consolidado (subdominios, hosts, portas, URLs, tecnologias),
tanto no diretorio de saida do bbot quanto no asset_graph, pronto para a triagem e
para alimentar as ferramentas de sondagem e scan da fase seguinte.
