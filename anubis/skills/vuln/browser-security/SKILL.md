---
name: browser-security
description: Exploração que depende da máquina de estados do browser - origens, contextos de janela, postMessage, service workers, caches, XS-Leaks, navegação, CSP e traversal client-side
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Browser Security

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a explorabilidade não depende de uma injeção de HTML isolada, mas do
comportamento do próprio browser: como ele resolve origens, mantém referências
entre janelas, roteia navegação, controla workers e caches e aplica CSP. Puxe esta
skill sempre que o bug morar em uma transição de estado cross-origin, em um listener
de `postMessage`, em um service worker, em um oráculo de XS-Leak ou em traversal que
só se materializa no pipeline do browser. Para a classe principal de vulnerabilidade
em si, combine com `xss`, `oauth`, `open_redirect`, `csrf` ou `semantic_confusion`;
para um renderer Electron com preload/IPC, encadeie `electron_desktop_apps`.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); confirme o
  alvo in-scope antes de qualquer interação.
- Sandbox de pé, perfil de browser dedicado à avaliação, conta e dados
  sintéticos, allowlist explícita de alvos e, quando precisar interceptar, CA/proxy
  novos criados só para o teste.
- Perfil de ruído/budget definido. Redija tokens, cookies, conteúdo de mensagem,
  valores de storage e PII de todo log, captura e relatório. Trate URLs/headers
  gigantes, inflação de cookie, loops de redirect, exaustão de cache e timing em alta
  taxa como testes de recurso/DoS: só em lab reiniciável e com teto estrito.

## Procedimento
Exploração de browser é exploração de máquina de estados. A regra de ouro: nenhuma
checagem sobre `event.origin`, `event.source` ou uma referência de popup faz sentido
sem entender o tempo de vida e o dono daquele contexto. Então o primeiro trabalho é
sempre reconstruir o grafo de contextos; o segundo é achar uma origem e um sink
observáveis e traçar cada transformação entre eles.

Regras de higiene durante os testes: não tente falsificar o `event.origin` gerado
pelo browser - varie a URL do remetente e registre a origem serializada que o browser
entrega. Restaure qualquer API que você tenha feito monkey-patch e desregistre
workers/caches de teste ao terminar. Valide tudo no browser real; clients HTTP de
linha de comando não reproduzem semântica de origem, janela ou worker.

### O que registrar por contexto

Para cada página ou worker relevante: origem e site (incluindo transições pós
navegação); a cadeia window/opener/parent/frames e contextos nomeados retidos; flags
de sandbox, `frame-ancestors`, COOP, COEP, CORP e X-Frame-Options; controller e escopo
de service worker; acesso a cookies, local/session storage, IndexedDB e Cache API;
entradas de histórico e o tipo de cada redirect (HTTP, script, formulário, meta
refresh); exigência de user-activation; e família/versão do browser com features
experimentais ligadas. Desenhe esse grafo antes de atacar.

### Superfícies de maior retorno

**postMessage e relações de janela.** Enumere todos os senders e listeners; para cada
listener anote schema da mensagem, checagem de origem, checagem de source e os sinks
alcançáveis. Valide a origem depois do parsing e da canonicalização da URL, nunca com
regex sobre a string crua - teste IP numérico/alternativo, userinfo, path se passando
por sufixo de host e redirects. Nomes previsíveis em `window.open()` e nomes de iframe
são namespace potencialmente compartilhado: confirme reuso dentro do mesmo grupo de
contexto, cadeia de opener, estado de COOP e timing. Onde a relação de opener não for
necessária, prefira `_blank` com `noopener` ou nomes aleatórios por fluxo.

**Path traversal client-side.** Rastreie o pipeline inteiro: URL no browser, parser do
roteador, acessor de rota/query/hash, interpolação da app, `fetch`/XHR e a URL final
normalizada. Teste parâmetros de path, de query e hash separadamente, e determine onde
exatamente `%2F`, `%5C`, `%2E` e formas com encoding duplo são decodificados ou
recodificados. Instrumente `fetch`, XHR, Axios, navegação de roteador e wrappers de
fetch server-side para capturar a URL final. Só escale depois de achar o sink: API que
muda estado (impacto tipo CSRF), HTML/anexo renderizado em sink inseguro (XSS) ou fetch
server-side (SSRF). Não presuma que a mesma API se comporta igual em componente
client, componente server e route handler.

**XS-Leaks.** Inventarie sinais observáveis que dispensam ler a resposta cross-origin:
eventos load/error em script, image, stylesheet, frame, media e module; timing, reuso
de conexão, estado de cache, contagem de redirects e sucesso de navegação; contagem de
janelas/frames, foco, tamanho do histórico e dimensões de recurso; páginas de erro do
browser e comportamento por status; e headers como `Sec-Fetch-Dest`, `Sec-Fetch-Mode`
e `Origin`. Teste ORB, CORP, COEP e enforcement de MIME. Um service worker ou caminho
alternativo de fetch pode mudar os metadados de destino e, com isso, mudar se uma
resposta bloqueada vira erro de rede ou resposta vazia. Valide o oráculo nos casos
autenticado e não autenticado, com trials randomizados, quantificando separação e ruído.

**Service workers e caches.** Mapeie escopo de registro, ciclo de update, aquisição de
controller e os fetch handlers. Inspecione chaves e respostas da Cache API e veja se
HTML ou JS é servido direto de um cache gravável. Teste se um script restrito consegue
envenenar entradas de cache que depois são consumidas por uma página normal ou pelo
worker. Persistência de service worker é alto impacto, mas prove escopo de
registro/controle e sobrevivência ao update. Compare uma requisição direta de
subrecurso com a mesma via `fetch(event.request)`: destino e modo podem divergir.

**Web Workers.** Quando o script roda num worker, inventarie capacidade em vez de
descartar como baixo impacto: `fetch` same-origin com credenciais (dados e mudança de
estado), gadgets de `postMessage` para a página principal, IndexedDB/Cache API
compartilhados, construção de Blob e object URLs, imports, WebSocket e APIs do browser
disponíveis. Prove primeiro a capacidade confiável mais forte. Se a escalada exige
gesto do usuário, documente o gesto, o timing, o browser e a visibilidade em vez de
chamar de XSS zero-click.

**Navegação e redirect.** Distinga HTTP 30x, navegação por script, submissão de
formulário, meta refresh e navegação de popup. Um sandbox herdado por um novo contexto
top-level pode bloquear seletivamente formulários, scripts, popups ou navegação:
enumere o conjunto exato de flags. Quando uma página de erro nativa substitui o
documento ativo, preserve e inspecione o histórico - não presuma que a URL com erro se
perdeu. Esquemas inválidos/bloqueados e páginas de erro de WAF só interessam quando
sustentam um fluxo real.

**CSP e parsing.** Avalie a política entregue na resposta exata, cobrindo redirects e
caminhos de erro/API/estático. Mapeie nonces, hashes, `strict-dynamic`, esquemas
permitidos, gadgets confiáveis, `base-uri`, `frame-ancestors` e Trusted Types. Teste
reparos de HTML, SVG e MathML: um atributo protegido ou regra de sanitizer no namespace
HTML pode mudar de comportamento após transições de namespace. A divulgação sem script
de um nonce ou URL confiável é primitiva, não bypass - prove um segundo sink controlável
antes de alegar bypass. Para response splitting, considere se um endpoint same-origin
vira recurso de script com body/framing controlado.

**Rede local e loopback.** Identifique build, flags, estado de permissão e política
empresarial; consulte a documentação atual de Local Network Access e verifique o
comportamento real com requisições controladas - uma requisição server-side bem
sucedida não prova alcançabilidade pelo browser. Teste DNS rebinding e cadeias
browser-para-serviço-local nos estados negado e concedido, e registre qual classe de
destino foi permitida antes de alegar acesso a LAN e a localhost ([Chrome
LNA](https://developer.chrome.com/blog/local-network-access),
[permissões](https://developer.chrome.com/release-notes/145#local_network_access_split_permissions)).

**Gadgets JavaScript.** Quando a chamada direta é bloqueada, procure coerções
implícitas (`toString`, `valueOf`, iteradores, getters, proxies) e callbacks invocados
por funções de biblioteca acessíveis, em especial funções cujo `this` e argumentos o
atacante consegue moldar. Monte um harness limitado para enumerar globais e observar
leituras/chamadas de propriedade, e valide a cadeia completa até um sink perigoso
(navegação, inserção de HTML, `eval`, `Function`, API privilegiada). Não assuma que um
gadget de biblioteca é universal.

### Instrumentação e revisão de código

Num perfil controlado, envolva `fetch` e o listener de `message` só para registrar
método, origem e path - nunca bodies, valores de mensagem, credenciais ou query
strings - e restaure a API original ao final:

```javascript
const realFetch = window.fetch;
window.fetch = (...args) => {
  const input = args[0];
  const rawUrl = typeof input === 'string' ? input : input.url;
  const url = new URL(rawUrl, location.href);
  const method = args[1]?.method || input?.method || 'GET';
  console.log('fetch', {method, origin: url.origin, path: url.pathname});
  return realFetch(...args);
};
window.addEventListener('message', e => {
  const keys = e.data && typeof e.data === 'object' ? Object.keys(e.data) : [];
  console.log('message', {origin: e.origin, sourceMatches: e.source === window.opener, keys});
}, true);
```

Complemente no DevTools: initiators de rede, service workers, storage, violações de
CSP, árvore de frames e histórico. Em white-box, grepe por `postMessage` e listeners,
`window.open` e alvos nomeados, acesso a opener/parent, criação de frame e sandbox;
por APIs de roteador fluindo para `fetch`/render; por registro de SW, escritas de
Cache API, construtores de worker, Blob URLs e imports dinâmicos; por sinks de HTML
cru; e compare headers de CSP/framing entre rotas de documento, API, estático,
callback, redirect e erro.

### Fluxo e validação

Trabalhe na ordem: (1) defina o estado do browser; (2) identifique uma origem e um
sink observável; (3) trace cada transformação (parse de URL, decode do framework,
normalização do browser, destino da requisição, substituição de documento); (4) monte
controles pareados - same-origin vs cross-origin, sucesso vs erro, worker vs direto,
nome único vs previsível, path codificado vs cru; (5) prove a primitiva; (6) escale
deliberadamente para ação privilegiada, dado sensível, SSRF ou sink de DOM executável;
(7) registre a aplicabilidade em Chromium/Firefox/Safari quando a primitiva for
específica de browser; (8) declare os requisitos de interação (clique, arrasto,
permissão de popup, janela de timing, estado de login, decepção visual).

Na validação, capture o grafo de contextos e as políticas no momento do exploit;
mostre a origem exata interpretada pelo browser ou a URL final da requisição, não só a
string do atacante; para postMessage, prove origem da mensagem e ownership do
source/contexto; para XS-Leaks, repita trials e quantifique o sinal; para
workers/caches, mostre qual contexto posterior consome o dado modificado; para
traversal, capture a requisição final; e para cadeias com interação, forneça gravação
de tela ou trace de eventos determinístico.

Mantenha a explicação em termos de máquina de estados e desconfie de falso positivo:
mensagem que chega mas falha na validação antes de qualquer ação; traversal decodificado
mas que nunca chega a um sink; load/error instável por rede e não por estado protegido;
script em worker sem API sensível, estado compartilhado nem gadget na main thread;
nonce vazado sem forma de reutilizá-lo num sink executável; colisão de janela nomeada
barrada por origem, randomização, COOP ou `noopener`; e comportamento específico de
browser reportado sem a versão, flag ou interação que o habilita. Reteste
comportamentos de browser com frequência, porque mudam mais rápido que primitivas
server-side.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy (quando houver tráfego HTTP),
- grafo de contextos e políticas relevantes no instante do exploit, com a origem ou
  URL final que o browser realmente interpretou,
- PoC mínimo executável, passos de reprodução e o sinal observado que prova o impacto
  (dado vazado, execução, bypass), mais gravação/trace de eventos nas cadeias que
  dependem de interação.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP,
evidência vinculada e os requisitos de browser/interação declarados. Descarte como
falso positivo o que não sobrevive à validação de origem/estado ou ao browser alvo.
