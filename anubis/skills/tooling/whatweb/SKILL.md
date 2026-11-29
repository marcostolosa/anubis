---
name: whatweb
description: "Fingerprint de tecnologias web com o whatweb: identifica CMS, frameworks, servidores, libs JS e versoes, com niveis de agressividade e saida JSON."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do whatweb

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Identificar a stack de um alvo web (servidor, CMS, framework, versao) para escolher skills/CVEs relevantes.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/urbanadventurer/WhatWeb

Sintaxe canonica:
`whatweb [flags] <url>`

Flags de alto sinal:
- `-a <1-4> nivel de agressividade`
- `-v verbose`
- `--log-json <file> saida JSON`
- `--log-brief <file> saida resumida`
- `-U <ua> user-agent custom`
- `--max-threads <n> threads`
- `--header <h> header extra`
- `-i <file> lista de alvos`

Baseline seguro para agente em automacao:
`whatweb -a 3 --log-json whatweb.json https://target`

Padroes comuns:
- Fingerprint padrao: `whatweb -a 3 --log-json whatweb.json https://target`
- Varios alvos: `whatweb -a 3 -i hosts.txt --log-json whatweb.json`

Regras de uso:
- Use `-a 3` como padrao; `-a 4` so com autorizacao (envia mais requisicoes).
- Alimente cvemap/nuclei com o produto e a versao identificados.
- Registre a versao exata; e a base para escolher os proximos testes.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Stack do alvo (servidor, CMS, framework, versoes) registrada como atributos de asset e insumo para selecao de CVE.
