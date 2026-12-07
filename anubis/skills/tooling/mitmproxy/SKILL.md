---
name: mitmproxy
description: "Proxy de interceptacao HTTP/HTTPS com a suite mitmproxy (mitmdump/mitmweb): captura, inspeciona, modifica e reproduz trafego como evidencia."
license: Apache-2.0
metadata:
  author: anubis
  category: proxy
---

# Playbook CLI do mitmproxy

> Operacao autorizada e so. O conteudo aqui vale exclusivamente dentro do escopo e
> do RoE carregados em ``anubis.guard``. Alvo fora de escopo: encerre na hora.

## Quando usar
Para interceptar e registrar o trafego HTTP/HTTPS gerado nos testes, incluindo o do
agent-browser e de clientes de linha de comando, guardando cada par
requisicao/resposta como evidencia, ou para alterar requisicoes em transito quando a
prova exige manipular um campo antes de ele chegar ao servidor. E o proxy de
evidencia padrao in-sandbox, inclusive o fallback quando o Caido headless nao esta
disponivel.

A suite tem tres frentes: ``mitmdump`` para captura headless automatizada,
``mitmweb`` quando voce quer inspecionar flows numa UI web, e ``mitmproxy`` para a
interface de terminal interativa.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo e o proxy de evidencia de pe sempre que houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Docs oficiais:
- https://docs.mitmproxy.org/stable/
- https://github.com/mitmproxy/mitmproxy

Sintaxe canonica:
`mitmdump [flags]   # headless; mitmweb = UI web; mitmproxy = TUI`

Flags de alto sinal:
- `-p <porta>` porta de escuta do proxy
- `-w <file>` grava os flows capturados no arquivo
- `-r <file>` le flows previamente gravados (replay/inspecao)
- `-s <script.py>` carrega um addon/script de automacao
- `--mode <regular|transparent|reverse:URL>` modo de operacao do proxy
- `--set <opcao=valor>` ajusta qualquer opcao interna (combinavel varias vezes)
- `--ssl-insecure` ignora erro de certificado no lado upstream
- `-q` modo silencioso (menos saida no console)

Detalhe sobre os modos:
- ``regular`` e o padrao: os clientes apontam ``HTTP(S)_PROXY`` para o mitmproxy.
- ``transparent`` serve quando o cliente nao sabe usar proxy e o redirecionamento
  e feito na camada de rede.
- ``reverse:URL`` coloca o mitmproxy na frente de um alvo especifico, util para
  inspecionar uma API sem configurar proxy no cliente.

Baseline seguro para agente em automacao:
`mitmdump -p 8080 -w flows.mitm`

Padroes comuns:
- Captura headless como evidencia: `mitmdump -p 8080 -w flows.mitm`
- Reverse proxy para uma API: `mitmdump --mode reverse:https://api.target -p 8080 -w flows.mitm`
- Reproduzir/inspecionar flows salvos: `mitmdump -r flows.mitm`
- Automacao com addon: `mitmdump -p 8080 -s addon.py -w flows.mitm` (o script pode
  filtrar, marcar ou reescrever flows conforme a regra do teste)

Regras de uso:
- Aponte o ``HTTP(S)_PROXY`` do agent-browser e dos demais clientes para este proxy
  para que todo o trafego passe por ele.
- Instale a CA do mitmproxy no cliente para conseguir interceptar HTTPS, e somente
  dentro do sandbox. A CA e gerada na primeira execucao e fica em
  ``~/.mitmproxy/``; aponte o cliente para esse certificado.
- Guarde o arquivo de flows: ele e a evidencia bruta da requisicao e da resposta, e
  pode ser relido com ``-r`` para reconstruir o que aconteceu.
- Para HTTPS com pinning no cliente, a interceptacao vai falhar mesmo com a CA
  instalada; registre a excecao e capture a evidencia por outro meio.

Em caso de duvida, consulte web_search com o nome da ferramenta e a flag em questao.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados/assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Arquivo de flows (requisicoes/respostas) correlacionado aos findings como evidencia reproduzivel.
