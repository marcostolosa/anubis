---
name: mitmproxy
description: "Proxy de interceptacao HTTP/HTTPS com a suite mitmproxy (mitmdump/mitmweb): captura, inspeciona, modifica e reproduz trafego como evidencia."
license: Apache-2.0
metadata:
  author: anubis
  category: proxy
---

# Playbook CLI do mitmproxy

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Interceptar e registrar o trafego HTTP/HTTPS dos testes (inclusive do agent-browser) como evidencia, ou modificar requisicoes em transito.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.mitmproxy.org/stable/
- https://github.com/mitmproxy/mitmproxy

Sintaxe canonica:
`mitmdump [flags]   # headless; mitmweb = UI web; mitmproxy = TUI`

Flags de alto sinal:
- `-p <porta> porta de escuta`
- `-w <file> grava os flows`
- `-r <file> le flows gravados`
- `-s <script.py> addon/script de automacao`
- `--mode <regular|transparent|reverse:URL>`
- `--set <opcao=valor> opcoes`
- `--ssl-insecure ignora erro de cert upstream`
- `-q silencioso`

Baseline seguro para agente em automacao:
`mitmdump -p 8080 -w flows.mitm`

Padroes comuns:
- Captura headless como evidencia: `mitmdump -p 8080 -w flows.mitm`
- Reverse proxy para uma API: `mitmdump --mode reverse:https://api.target -p 8080 -w flows.mitm`
- Reproduzir/inspecionar flows salvos: `mitmdump -r flows.mitm`

Regras de uso:
- Aponte o HTTP(S)_PROXY do agent-browser/clientes para este proxy para capturar tudo.
- Instale a CA do mitmproxy no cliente para interceptar HTTPS (so no sandbox).
- Guarde o arquivo de flows; ele e a evidencia bruta da requisicao/resposta.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Arquivo de flows (requisicoes/respostas) correlacionado aos findings como evidencia reproduzivel.
