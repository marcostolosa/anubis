---
name: arjun
description: "Descoberta de parametros HTTP ocultos com o arjun (GET/POST/JSON), para expor superficie de ataque nao documentada."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do arjun

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Encontrar parametros nao documentados de um endpoint (que habilitam IDOR, SSRF, injecao) antes de fuzzar valores.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/s0md3v/Arjun

Sintaxe canonica:
`arjun -u <url> [flags]`

Flags de alto sinal:
- `-u <url> endpoint alvo`
- `-m <GET|POST|JSON|XML> metodo`
- `-oJ <file> saida JSON`
- `-i <file> importa lista de URLs`
- `-w <wordlist> wordlist de parametros`
- `-t <n> threads`
- `-d <seg> delay`
- `--stable modo estavel (menos falso positivo)`
- `-H <header> header extra`

Baseline seguro para agente em automacao:
`arjun -u https://target/api/resource -m GET -oJ arjun.json`

Padroes comuns:
- Parametros GET: `arjun -u https://target/page -m GET -oJ arjun.json`
- API JSON: `arjun -u https://target/api -m JSON -oJ arjun.json`
- Varios endpoints: `arjun -i urls.txt -m GET -oJ arjun.json`

Regras de uso:
- Use `--stable` em alvos instaveis para cortar falso positivo.
- Respeite `-d`/`-t` para nao estourar o budget de ruido.
- Passe os parametros achados para dalfox/ffuf/testes manuais.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Lista de parametros ocultos por endpoint, registrada como superficie de ataque para fuzzing e testes de injecao.
