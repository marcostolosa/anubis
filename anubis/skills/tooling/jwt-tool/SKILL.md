---
name: jwt-tool
description: "Analise e ataque a JSON Web Tokens com o jwt_tool: bateria de checagens, alg:none, confusao de chave RS/HS, quebra de segredo HMAC por dicionario, spoof de JWKS e injecao de claims para escalar privilegio."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Playbook CLI do jwt-tool

> Uso autorizado apenas. Tudo aqui vale somente dentro do escopo e das regras de
> engajamento carregados em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Sempre que capturar um JWT dentro de um teste autorizado de autenticacao ou autorizacao.
O JWT costuma ser o ponto fraco quando a aplicacao delega a ele o controle de identidade
e papel (claims como `role`, `admin`, `sub`). Os alvos classicos:
- assinatura mal validada (aceita `alg:none`, assinatura nula, ou troca de algoritmo),
- segredo HMAC fraco (quebravel por dicionario),
- confusao de chave RS256 para HS256 (o servidor usa a chave publica como se fosse segredo),
- claims manipulaveis que escalam privilegio quando a assinatura cai.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo precisa
  estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).
- Um token real obtido de forma legitima no escopo. E, para confusao de chave, a chave
  publica real do alvo (do endpoint JWKS, de um certificado TLS, ou de documentacao).

## Procedimento
Docs oficiais:
- https://github.com/ticarpi/jwt_tool
- https://github.com/ticarpi/jwt_tool/wiki

Sintaxe canonica:
`jwt_tool <token> [flags]   # binario jwt_tool, wrapper de jwt_tool.py`

Flags de alto sinal:
- `-M <modo>` modo de scan: `pb` (playbook), `at` (all tests), `cd` (dicionario), `er` (erros comuns).
- `-X <exploit>` exploit conhecido: `a` (alg:none), `n` (assinatura nula), `b` (senha em
  branco aceita), `s` (spoof/injecao de JWKS no header), `k` (confusao de chave RS->HS,
  exige `-pk`), `i` (injecao de JWKS inline).
- `-C -d <wordlist>` quebra o segredo HMAC por dicionario.
- `-S <alg>` assina o token num algoritmo (ex: `hs256`), usando o segredo de `-p` ou a
  chave de `-k`.
- `-p <segredo>` segredo/senha para assinar ou testar; `-k <keyfile>` arquivo de chave.
- `-pk <public.pem>` chave publica, usada na confusao RS256->HS256 (`-X k`).
- `-I` modo de injecao/edicao de claims, combinado com `-pc <claim>` e `-pv <valor>` para
  o payload, ou `-hc`/`-hv` para o header.
- `-t <url>` alvo para reenviar o token; `-rc <cookies>` ou `-rh <header>` dizem onde o
  token vai na requisicao; `-rb <body>` para corpo.

Baseline seguro para agente em automacao:
`jwt_tool <JWT> -M at`

Padroes comuns:
- Bateria de testes (triagem inicial): `jwt_tool <JWT> -M at`
- Alg none: `jwt_tool <JWT> -X a`
- Confusao RS256->HS256: `jwt_tool <JWT> -X k -pk public.pem`
- Quebra de segredo HS256: `jwt_tool <JWT> -C -d /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-100000.txt`
- Forjar token com segredo ja descoberto e injetar claim: `jwt_tool <JWT> -I -pc role -pv admin -S hs256 -p '<segredo>'`
- Testar o token forjado contra o endpoint: `jwt_tool <JWT> -t https://alvo/api -rh "Authorization: Bearer "`

Como ler o resultado: o `-M at` passa cada ataque e marca o que o token parece aceitar,
mas isso e so hipotese. A confirmacao vem de REENVIAR o token manipulado ao alvo (`-t`,
ou pelo proxy) e observar a aplicacao tratar voce como outro usuario ou outro papel.
Vulnerabilidade de JWT so vira finding quando o impacto e demonstrado na aplicacao, nao
quando a ferramenta diz que o token foi aceito localmente.

Regras de uso:
- Trabalhe so com tokens obtidos legitimamente no escopo do teste.
- Para confusao de chave, obtenha a chave publica REAL do alvo (JWKS em `/.well-known/`,
  certificado TLS ou doc); chave errada so gera token que o alvo rejeita.
- Ao forjar um token, prove o impacto (acesso indevido, mudanca de papel) e anexe a
  requisicao e a resposta que mostram o privilegio obtido.
- Na quebra de segredo HMAC, comece por listas pequenas e segredos obvios (nome da app,
  default de framework) antes de partir pra lista grande: segredo de dev costuma ser trivial.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- O token original e o token forjado (lado a lado), mais a requisicao e a resposta que
  provam o impacto,
- Timestamp e versao da ferramenta,
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Veredito por token (vulneravel a alg:none, assinatura nula, confusao de chave, segredo
fraco ou spoof de JWKS) com o token forjado e a requisicao/resposta que demonstram o
acesso ou a escalada de privilegio obtidos.
