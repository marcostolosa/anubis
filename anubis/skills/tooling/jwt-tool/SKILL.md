---
name: jwt-tool
description: "Teste e ataque a JSON Web Tokens com o jwt_tool: playbook de checagens, alg none, confusao de chave RS/HS, quebra de segredo HMAC e injecao de claims."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do jwt-tool

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Analisar e atacar JWTs capturados (assinatura, algoritmo, claims) dentro de teste autorizado de autenticacao/autorizacao.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://github.com/ticarpi/jwt_tool
- https://github.com/ticarpi/jwt_tool/wiki

Sintaxe canonica:
`jwt_tool <token> [flags]   # binario: jwt_tool (wrapper de jwt_tool.py)`

Flags de alto sinal:
- `-M <pb|at> modo (playbook / all tests)`
- `-X <a|k|s|i> ataque (a=alg none, k=confusao de chave, s=psychic)`
- `-C -d <wordlist> quebra o segredo HMAC por dicionario`
- `-S <segredo> assina com segredo conhecido`
- `-pk <public.pem> chave publica p/ confusao RS256->HS256`
- `-I injeta/edita claims`
- `-t <url> alvo para reenviar o token`
- `-rc <cookie>/-rh <header> onde vai o token`

Baseline seguro para agente em automacao:
`jwt_tool <JWT> -M at`

Padroes comuns:
- Bateria de testes: `jwt_tool <JWT> -M at`
- Alg none: `jwt_tool <JWT> -X a`
- Confusao RS256->HS256: `jwt_tool <JWT> -X k -pk public.pem`
- Quebra de segredo HS256: `jwt_tool <JWT> -C -d /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-100000.txt`

Regras de uso:
- Trabalhe so com tokens obtidos legitimamente no escopo do teste.
- Para confusao de chave, obtenha a chave publica real do alvo (ex: JWKS).
- Ao forjar um token, prove o impacto (acesso indevido) e anexe a requisicao.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Veredito por token (vulneravel a none/confusao/segredo fraco) com o token forjado e a requisicao que prova o impacto.
