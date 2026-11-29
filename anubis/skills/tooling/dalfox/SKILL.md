---
name: dalfox
description: "Scanner e verificador de XSS com o dalfox: analise de parametros, mining de DOM, payloads customizados e XSS cego (blind) com saida JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do dalfox

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Confirmar e explorar XSS refletido, armazenado e baseado em DOM em parametros descobertos, com verificacao real de execucao.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/hahwul/dalfox

Sintaxe canonica:
`dalfox <url|file|pipe|sxss> [alvo] [flags]`

Flags de alto sinal:
- `url <url> alvo unico`
- `file <lista> varios alvos`
- `pipe le de stdin`
- `-b <url> dominio de blind XSS (interactsh)`
- `-p <param> foca em um parametro`
- `--custom-payload <file> payloads proprios`
- `-H <header> header extra`
- `--cookie <c> cookies de sessao`
- `--mining-dom liga mining de DOM`
- `-w <n> workers`
- `--format json saida JSON`
- `-o <file> saida`

Baseline seguro para agente em automacao:
`dalfox url 'https://target/search?q=FUZZ' --mining-dom --format json -o dalfox.json`

Padroes comuns:
- Parametro unico: `dalfox url 'https://target/p?id=1' -p id --format json -o dalfox.json`
- Blind XSS com callback: `dalfox url 'https://target/p?q=1' -b https://<id>.oast.pro --format json -o dalfox.json`
- Varios alvos de um arquivo: `dalfox file urls.txt --format json -o dalfox.json`

Regras de uso:
- Use `-b` com um dominio do interactsh-client para capturar blind XSS fora de banda.
- Passe `--cookie`/`-H` para testar areas autenticadas dentro do escopo.
- Entregue so achados com execucao verificada; anexe a requisicao/resposta.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
XSS verificados com parametro, payload e PoC (requisicao que dispara), registrados como findings com evidencia.
