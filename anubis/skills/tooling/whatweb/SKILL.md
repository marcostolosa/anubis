---
name: whatweb
description: "Fingerprint de tecnologias web com o whatweb: identifica CMS, frameworks, servidor, bibliotecas JS e versoes, com niveis de agressividade e saida JSON, para alimentar a selecao de CVE e de skills seguintes."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do whatweb

> Uso autorizado apenas. Tudo aqui vale somente dentro do escopo e das regras de
> engajamento carregados em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Na fase de recon de todo alvo web, assim que confirmar que ha HTTP/HTTPS respondendo. O
whatweb monta o retrato da stack (servidor, CMS, framework, linguagem, libs JS, versoes,
headers reveladores) e esse retrato e o que direciona todo o resto: sem saber que e um
WordPress 6.2 ou um Apache Struts especifico, voce testa CVE as cegas. Rode junto ou logo
depois do `wafw00f`: primeiro descobre se tem WAF, depois descobre o que o WAF protege.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo precisa
  estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/urbanadventurer/WhatWeb

Sintaxe canonica:
`whatweb [flags] <url>`

Flags de alto sinal:
- `-a <nivel>` agressividade. Os niveis validos sao 1 (stealthy, so uma requisicao),
  3 (aggressive, segue pistas com requisicoes extras) e 4 (heavy, muito mais requisicoes).
  O nivel 2 e reservado e nao se usa na pratica.
- `-v` verbose (mostra cada plugin que deu match e o porque).
- `--log-json <file>` saida JSON, o formato para o grafo consumir.
- `--log-brief <file>` saida resumida de uma linha por alvo.
- `-U <ua>` define user-agent customizado (contornar bloqueio simples por UA, ou se passar
  por navegador comum).
- `--max-threads <n>` controla a concorrencia (reduza em alvo fragil ou com WAF).
- `--header <h>` injeta header extra (cookie de sessao, host override).
- `-i <file>` le uma lista de alvos de arquivo.
- `--wait <seg>` espera entre requisicoes, para baixar a taxa.
- `--proxy <host:porta>` roteia por proxy (ex: pelo proxy de evidencia).

Baseline seguro para agente em automacao:
`whatweb -a 3 --log-json whatweb.json https://target`

Padroes comuns:
- Fingerprint padrao: `whatweb -a 3 --log-json whatweb.json https://target`
- Varios alvos: `whatweb -a 3 -i hosts.txt --log-json whatweb.json`
- Alvo fragil ou atras de WAF (mais devagar): `whatweb -a 1 --wait 2 --log-json whatweb.json https://target`
- Com sessao autenticada: `whatweb -a 3 --header "Cookie: session=..." --log-json whatweb.json https://target`

Como ler: o JSON traz cada plugin que deu match com o grau de certeza. O que vale ouro
e o par produto + versao exata, porque e isso que o cvemap e o nuclei precisam para
mapear CVE. Headers como `Server`, `X-Powered-By` e `X-Generator` costumam entregar
versao de graca; libs JS no front revelam versoes vulneraveis que o lado servidor esconde.
Rode antes e depois de autenticar quando houver login: a stack pos-login as vezes expoe
tecnologia que nao aparece na pagina publica.

Regras de uso:
- Use `-a 3` como padrao. O `-a 4` so com autorizacao, porque envia bem mais requisicoes
  e e visivel; em alvo atras de WAF, prefira `-a 1` para nao gerar bloqueio.
- Alimente o cvemap e o nuclei com o produto e a versao identificados: esse e o elo entre
  recon e exploracao.
- Registre a versao EXATA, nao so o nome do produto; e a base para escolher os proximos
  testes e para o relatorio justificar cada CVE.
- Cruze com o resultado do wafw00f: se ha WAF, parte do fingerprint pode vir filtrado ou
  falseado pelo proprio WAF (headers reescritos), entao trate versoes como indicio e
  confirme quando possivel.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``), com cada
  produto e versao gravados como atributo do alvo.

## Saída esperada
Stack do alvo (servidor, CMS, framework, linguagem, libs e versoes) registrada como
atributos de asset e usada como insumo direto para a selecao de CVE e das skills de
exploracao seguintes.
