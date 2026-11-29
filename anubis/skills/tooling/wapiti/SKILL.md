---
name: wapiti
description: "Scanner de vulnerabilidades web black-box com o wapiti: cobre SQLi, XSS, LFI, injecao de comando, SSRF e mais, com escopo e saida JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do wapiti

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Varredura automatizada de vulnerabilidades web em um alvo in-scope, como complemento aos testes manuais e ao nuclei.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://wapiti-scanner.github.io/
- https://github.com/wapiti-scanner/wapiti

Sintaxe canonica:
`wapiti -u <url> [flags]`

Flags de alto sinal:
- `-u <url> alvo`
- `-m <modulos> modulos (sql,xss,exec,file,ssrf,...)`
- `--scope <page|folder|domain|url> escopo do crawl`
- `-d <n> profundidade`
- `-f <json|html> formato`
- `-o <path> saida`
- `--flush-session reinicia a sessao`
- `-x <url> exclui URL`
- `-H <header> header`
- `-c <cookie> cookies`

Baseline seguro para agente em automacao:
`wapiti -u https://target --scope folder -f json -o wapiti.json`

Padroes comuns:
- Scan padrao de uma pasta: `wapiti -u https://target --scope folder -f json -o wapiti.json`
- Modulos focados: `wapiti -u https://target -m sql,xss,ssrf --scope domain -f json -o wapiti.json`

Regras de uso:
- Limite o `--scope` para nao sair do alvo autorizado.
- Passe `-c`/`-H` para cobrir areas autenticadas dentro do escopo.
- Trate os achados como hipoteses; confirme manualmente antes de reportar.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de vulnerabilidades web candidatas com URL, parametro e payload, registrada como findings para validacao.
