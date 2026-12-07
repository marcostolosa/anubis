---
name: gospider
description: "Crawler web rapido em Go com o gospider: coleta links, formularios, arquivos JS e fontes externas (wayback, commoncrawl, virustotal) com profundidade, concorrencia e filtros configuraveis para mapear a superficie de um alvo."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do gospider

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo nao esta no escopo, pare antes de rodar qualquer coisa.

## Quando usar
Quando o objetivo e mapear a superficie web de um alvo, extraindo URLs, endpoints,
parametros e arquivos JS para abastecer os fuzzers e scanners que vem depois. E uma
peca de recon ativo: o gospider navega o site de verdade, seguindo links e
analisando respostas, entao e o passo que transforma "tenho um host vivo" em "sei
quais caminhos e parametros esse host expoe". Rode depois de ter os hosts (subfinder,
amass, httpx) e antes do fuzzing direcionado.

Comparado a coleta puramente historica (gau/waybackurls), o gospider ve o estado
atual da aplicacao e consegue achar endpoints que nunca apareceram em arquivo publico,
inclusive os referenciados dentro de arquivos JS.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando, porque o crawl gera trafego real.
- Sandbox ativo e proxy de evidencia de pe sempre que houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``), ja que
  concorrencia e profundidade altas transformam o crawler num gerador de ruido.

## Procedimento
Docs oficiais:
- https://github.com/jaeles-project/gospider

Sintaxe canonica:
`gospider -s <url> -o <dir> [flags]`

Flags de alto sinal:
- `-s <url> site unico`
- `-S <file> lista de sites`
- `-o <dir> diretorio de saida`
- `-c <n> requisicoes concorrentes`
- `-d <n> profundidade`
- `-t <n> threads`
- `--other-source usa fontes externas (wayback/otx/commoncrawl)`
- `--subs inclui subdominios`
- `-a coleta de arquivos de arquivo (archive)`
- `--js extrai URLs de arquivos JS`
- `--blacklist <regex> ignora padroes`
- `--cookie <c> sessao`

Como usar esses controles na pratica:
- `-s` crawleia um unico site; `-S <file>` processa uma lista de sites de uma vez,
  cada um numa linha. Para varios alvos, `-S` evita um loop manual.
- `-c <n>` e `-t <n>` regulam a velocidade: `-c` e o numero de requisicoes
  concorrentes por site e `-t` o numero de sites processados em paralelo. Baixe os
  dois quando o budget de ruido for apertado ou o alvo for fragil.
- `-d <n>` e a profundidade do crawl. Valores altos descobrem mais, mas o volume de
  requisicoes cresce rapido; `-d 3` ja e bastante para a maioria dos casos.
- `--other-source` liga as fontes externas (wayback, OTX, commoncrawl), misturando
  URLs historicas ao que o crawl ativo encontra. `-a` reforca a coleta vinda de
  arquivos de arquivo (archive).
- `--subs` deixa o crawler seguir subdominios do mesmo alvo em vez de descarta-los.
- `--js` extrai URLs embutidas em arquivos JavaScript, que e onde moram muitos
  endpoints de API que nao aparecem no HTML.
- `--blacklist <regex>` descarta URLs que batem no padrao (ideal para evitar logout,
  delete e assets estaticos); `--cookie <c>` injeta cookie de sessao para crawlear
  area autenticada.

Flags adicionais reais que ajudam a controlar o crawl (confira em `gospider -h` na
sua build):
- `-p <proxy>`: roteia o trafego por um proxy, util para forcar a passagem pelo proxy
  de evidencia.
- `-H "Nome: valor"`: adiciona header customizado (por exemplo um token de autorizacao).
- `--whitelist <regex>` / `--whitelist-domain <dominio>`: mantem o crawl so no que
  interessa, complemento positivo do `--blacklist`.
- `--sitemap` e `-r`: tambem leem sitemap.xml e robots.txt como fonte de caminhos.
- `-q`: modo silencioso, imprime so as URLs, bom para encadear em pipe.

Baseline seguro para agente em automacao:
`gospider -s https://target -o gospider -c 10 -d 3 --other-source --subs`

Padroes comuns:
- Crawl padrao: `gospider -s https://target -o gospider -c 10 -d 3`
- Superficie ampla: `gospider -s https://target -o gospider -c 10 -d 3 --other-source --subs --js`

Regras de uso:
- Controle `-c`/`-d` para respeitar o budget de ruido; sao os dois botoes que mais
  afetam o volume de trafego gerado.
- Use `--blacklist` para evitar logout/delete e o ruido de assets estaticos, e
  `--whitelist-domain` para nao escapar do alvo pretendido.
- Encaminhe as URLs coletadas para httpx-toolkit (quem esta vivo), ffuf (fuzzing de
  conteudo) e dalfox (teste de XSS nos parametros).

Gotchas:
- `--other-source` traz muita URL morta das bases historicas; passe o resultado por
  `httpx` antes de fuzzar, senao o budget vai para 404.
- Crawl autenticado com `--cookie` pode acionar acoes destrutivas (delete, logout,
  reset) se o `--blacklist` nao estiver cobrindo esses caminhos; monte a blacklist
  antes de rodar logado.
- Profundidade alta com `--subs` em alvo grande pode virar um crawl que nao termina;
  combine com teto de tempo e revise a saida parcial.

Em caso de duvida sobre o comportamento exato de uma flag, consulte web_search com o
nome da ferramenta e o termo, ou rode `gospider -h`, em vez de assumir.

## Evidência a capturar
- Saida bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versao da ferramenta,
- Achados e assets registrados no grafo (``asset_graph``/``exploration_graph``).

## Saída esperada
Um inventario de URLs, endpoints, parametros e arquivos JS do alvo, registrado como
assets, pronto para a resolucao com httpx e para as etapas de fuzzing e scan que
vem na sequencia.
