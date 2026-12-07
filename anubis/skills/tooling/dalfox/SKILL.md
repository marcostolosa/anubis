---
name: dalfox
description: "Confirmação e exploração de XSS com o dalfox: análise de parâmetros, mining de DOM, payloads próprios e XSS cego (blind), com verificação real de execução e saída JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do dalfox

> Uso autorizado apenas. Nada aqui vale fora do escopo e das RoE carregados em
> ``anubis.guard``. Bateu num alvo fora de escopo, para na hora.

## Quando usar

Depois que o recon entregou parâmetros que refletem ou acabam no HTML/DOM, o
dalfox entra para provar o XSS: ele testa reflexão, analisa o contexto onde o
valor cai (atributo, tag, script, URI) e seleciona payload que de fato executa.
Serve para XSS refletido, armazenado (stored) e baseado em DOM, com verificação
de execução real, não só eco do payload.

Casos típicos:
- Confirmar reflexão num parâmetro de busca ou filtro que o crawling achou.
- Rodar XSS cego com callback quando a saída não aparece na resposta imediata.
- Varrer uma lista de URLs parametrizadas de uma vez atrás de pontos de injeção.

## Pré-requisitos / escopo

- Engajamento com escopo e autorização válidos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer comando.
- Sandbox de pé; proxy de evidência ativo quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).
- Para blind XSS, um domínio de callback vivo (interactsh-client ou OAST próprio)
  pronto para receber o hit fora de banda.

## Procedimento

Docs oficiais:
- https://github.com/hahwul/dalfox

Sintaxe canônica:
`dalfox <url|file|pipe|sxss> [alvo] [flags]`

Os modos mudam o que o primeiro argumento significa:
- `url` um alvo único.
- `file` uma lista de alvos em arquivo.
- `pipe` lê alvos de stdin (encaixa com `cat urls.txt | dalfox pipe`).
- `sxss` fluxo de XSS armazenado: injeta num ponto e verifica a execução em outra
  página/trigger.

### Flags de alto sinal

- `url <url> alvo único`
- `file <lista> vários alvos`
- `pipe lê de stdin`
- `-b <url> domínio de blind XSS (interactsh)`
- `-p <param> foca em um parâmetro`
- `--custom-payload <file> payloads próprios`
- `-H <header> header extra`
- `--cookie <c> cookies de sessão`
- `--mining-dom liga mining de DOM`
- `-w <n> workers`
- `--format json saída JSON`
- `-o <file> saída`

### Flags que dão controle fino (uso real)

- `--data <body>` corpo para requisições POST (testa parâmetros que só existem no corpo).
- `--proxy <url>` roteia tudo pelo proxy de evidência para capturar request/response.
- `--delay <ms>` atraso entre requisições; segura o ruído em alvo sensível.
- `--timeout <seg>` timeout por requisição.
- `--follow-redirects` segue 30x quando o ponto de injeção só aparece após redirect.
- `--user-agent <ua>` define o User-Agent (alguns alvos filtram o default).
- `--skip-bav` pula a checagem de vulnerabilidades básicas (BAV), focando só em XSS e cortando ruído.
- `--only-poc <tipo>` restringe a saída aos tipos de PoC que interessam.
- `--grep <file>` usa um padrão para extrair dado adicional da resposta.
- `--silence` reduz a saída de ruído, mantendo os achados.
- `--waf-evasion` ativa técnicas de evasão quando há WAF no caminho.

Baseline seguro para agente em automação:
`dalfox url 'https://target/search?q=FUZZ' --mining-dom --format json -o dalfox.json`

Padrões comuns:
- Parâmetro único: `dalfox url 'https://target/p?id=1' -p id --format json -o dalfox.json`
- Blind XSS com callback: `dalfox url 'https://target/p?q=1' -b https://<id>.oast.pro --format json -o dalfox.json`
- Vários alvos de um arquivo: `dalfox file urls.txt --format json -o dalfox.json`
- Alvo autenticado via proxy de evidência: `dalfox url 'https://target/p?q=1' --cookie 'session=...' --proxy http://127.0.0.1:8080 --format json -o dalfox.json`
- Parâmetro em POST: `dalfox url 'https://target/login' --data 'user=1&q=FUZZ' -p q --format json -o dalfox.json`

### Regras de uso

- Use `-b` com um domínio do interactsh-client para capturar blind XSS fora de
  banda. Sem callback vivo, o blind não prova nada.
- Passe `--cookie`/`-H` para testar áreas autenticadas dentro do escopo; sessão
  expirada derruba metade dos pontos de injeção.
- Rode pelo `--proxy` quando precisar da prova capturada; o par request/response
  no proxy é a evidência que escala.
- Entregue só achado com execução verificada; anexe a requisição que dispara.
  Reflexão sem execução é hipótese, não finding.
- Ajuste `--delay`/`-w` conforme o perfil de ruído: alvo frágil pede poucos
  workers e atraso maior.

### Encadeamento com o resto do fluxo

- A entrada vem de parâmetros descobertos (arjun) e de endpoints parametrizados
  saídos do crawling e do nuclei.
- O que o dalfox confirma vira finding de XSS pronto para o relatório; o que fica
  ambíguo volta para teste manual no proxy.

Em caso de dúvida, consulte web_search com o nome da ferramenta e a flag em questão.

## Evidência a capturar

- Saída bruta da ferramenta com o comando exato que a gerou.
- Timestamp e versão da ferramenta.
- A requisição que dispara o XSS (e o hit de callback, no caso de blind).
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada

XSS verificados com parâmetro, payload e PoC (a requisição que dispara),
registrados como findings com evidência capturada.
