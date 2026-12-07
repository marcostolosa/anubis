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
Puxe esta skill quando a explorabilidade não nasce de uma injeção de HTML isolada, mas do comportamento do próprio browser: como ele resolve origens, retém referências entre janelas, roteia navegação, controla workers e caches e aplica CSP. Se o bug mora numa transição de estado cross-origin, num listener de `postMessage`, num service worker, num oráculo de XS-Leak ou num traversal que só se materializa no pipeline do browser, é aqui.

Para a classe principal de vulnerabilidade em si, combine: `xss` para o sink de script, `oauth` e `open_redirect` para abuso de fluxo de janela e redirect, `csrf` para ação cross-site, `semantic_confusion` para parsing divergente de URL. Para renderer Electron com preload/IPC, encadeie `electron_desktop_apps`, o modelo de contexto muda quando `nodeIntegration` ou um bridge mal isolado entra em jogo.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); confirme o
  alvo in-scope antes de qualquer interação.
- Sandbox de pé, perfil de browser dedicado à avaliação, conta e dados
  sintéticos, allowlist explícita de alvos e, quando precisar interceptar HTTPS, CA/proxy novos criados só para o teste (nunca reutilize a CA pessoal).
- Perfil de ruído/budget definido. Redija token, cookie, conteúdo de mensagem, valor de storage e PII de todo log, captura e relatório. Trate URL/header gigante, inflação de cookie, loop de redirect, exaustão de cache e timing em alta taxa como teste de recurso/DoS: só em lab reiniciável e com teto estrito.
- Fixe build e versão exata do browser (e flags experimentais ligadas) no relatório, semântica de origem e de worker muda entre versões e o achado pode evaporar num update.

## Procedimento
Exploração de browser é exploração de máquina de estados. A regra de ouro: nenhuma checagem sobre `event.origin`, `event.source` ou uma referência de popup faz sentido sem entender o tempo de vida e o dono daquele contexto. Então o primeiro trabalho é sempre reconstruir o grafo de contextos; o segundo é achar uma origem e um sink observáveis e traçar cada transformação entre eles. Pule o grafo e você vai reportar falso positivo.

Higiene durante o teste: não tente falsificar o `event.origin` gerado pelo browser, isso é imutável; em vez disso, varie a URL do remetente e registre a origem serializada que o browser entrega. Restaure qualquer API que você tenha feito monkey-patch e desregistre worker/cache de teste ao terminar, lixo de teste deixado para trás contamina o próximo run. Valide tudo no browser real: `curl`, `httpie` e companhia não reproduzem semântica de origem, janela nem worker, são úteis só para montar o servidor do atacante.

### O que registrar por contexto

Para cada página ou worker relevante, documente: origem e site (incluindo as transições pós-navegação); a cadeia window/opener/parent/frames e os contextos nomeados retidos; flags de sandbox, `frame-ancestors`, COOP, COEP, CORP e X-Frame-Options; controller e escopo do service worker; acesso a cookie, local/session storage, IndexedDB e Cache API; entradas de histórico e o tipo de cada redirect (HTTP 30x, script, formulário, meta refresh); exigência de user-activation; e família/versão do browser com features experimentais ligadas. Desenhe esse grafo antes de atacar, de preferência como um diagrama de caixas e setas com as origens anotadas.

### Superfícies de maior retorno

**postMessage e relações de janela.** Enumere todos os senders e listeners; para cada listener anote o schema da mensagem, a checagem de origem, a checagem de source e os sinks alcançáveis. A validação de origem tem que acontecer *depois* do parsing e da canonicalização da URL, nunca com regex sobre a string crua, e aqui mora a maioria dos bugs. Teste os bypasses clássicos de checagem frouxa:

- `origin.indexOf("trusted.com") > -1` bypassado por `https://trusted.com.evil.com` ou `https://evil.com/trusted.com` ou `https://evil.com#trusted.com`.
- `origin.endsWith("trusted.com")` bypassado por `https://nottrusted.com` ou `https://eviltrusted.com`.
- `startsWith("https://trusted.com")` bypassado por `https://trusted.com.evil.com`.
- IP numérico/octal/hex, userinfo (`https://trusted.com@evil.com`), path se passando por host e redirect que troca a origem no meio do caminho.
- Listener sem checagem nenhuma de origem (`window.addEventListener('message', handler)` que usa `e.data` direto), o pior caso, e mais comum do que parece.

Nomes previsíveis em `window.open()` e nomes de iframe são namespace potencialmente compartilhado: confirme reuso dentro do mesmo grupo de contexto, cadeia de opener, estado de COOP e timing antes de alegar sequestro de janela nomeada. Onde a relação de opener não é necessária, o fix é `_blank` com `noopener` ou nome aleatório por fluxo; a ausência disso é o que você reporta.

**Path traversal client-side.** Rastreie o pipeline inteiro: URL no browser -> parser do roteador (React Router, Vue Router, etc.) -> acessor de rota/query/hash -> interpolação da app -> `fetch`/XHR -> URL final normalizada. Teste parâmetros de path, de query e de hash *separadamente*, o fragmento (`#`) nunca sai para o servidor mas é lido por JS, o que o torna ideal para DOM-based. Determine onde exatamente `%2F`, `%5C`, `%2E`, `..%2F`, `..%5C` e formas com encoding duplo (`%252F`) são decodificados ou recodificados, a divergência entre duas camadas de decode é o bug. Instrumente `fetch`, XHR, Axios, a navegação do roteador e os wrappers de fetch server-side para capturar a URL final. Só escale depois de achar o sink: API que muda estado (impacto tipo CSRF), HTML ou anexo renderizado em sink inseguro (XSS), ou fetch server-side (SSRF). Não presuma que a mesma API se comporta igual em componente client, componente server (SSR/RSC) e route handler, o decode difere entre os três.

**XS-Leaks.** Inventarie os sinais observáveis que dispensam ler a resposta cross-origin. A resposta é opaca, mas o *efeito colateral* dela vaza bit a bit:

- Eventos `load`/`error` em `script`, `img`, `link` (stylesheet), `iframe`, `video`/`audio` e `<script type=module>`.
- Timing (resposta autenticada vs não, página grande vs pequena), reuso de conexão, estado de cache (hit vs miss muda o timing), contagem de redirects e sucesso de navegação.
- Contagem de janelas/frames (`window.length`, `frames.length`), foco, tamanho do histórico (`history.length`) e dimensão de recurso.
- Página de erro do browser e comportamento por status (um 401 renderiza diferente de um 200).
- Headers de fetch metadata: `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, e o comportamento de `Origin`.
- Teste ORB (Opaque Response Blocking), CORP, COEP e enforcement de MIME, um recurso que deveria ser bloqueado mas carrega como `error` vs `net::ERR` é um oráculo.

Um service worker ou um caminho alternativo de fetch pode mudar os metadados de destino e, com isso, mudar se uma resposta bloqueada vira erro de rede ou resposta vazia, explore essa divergência. Valide o oráculo nos casos autenticado e não autenticado, com trials randomizados, quantificando a separação do sinal e o ruído (reporte a distribuição, não um único timing).

**Service workers e caches.** Mapeie escopo de registro, ciclo de update (install/activate/skipWaiting), aquisição de controller e os fetch handlers. Inspecione chave e resposta da Cache API e veja se HTML ou JS é servido direto de um cache gravável. Teste se um script restrito consegue envenenar entrada de cache que depois é consumida por uma página normal ou pelo próprio worker, cache poisoning client-side é XSS persistente que sobrevive a reload. Persistência de service worker é alto impacto (backdoor que intercepta todo fetch do escopo), mas prove escopo de registro/controle e sobrevivência ao update antes de alegar. Compare uma requisição direta de subrecurso com a mesma via `fetch(event.request)`: destino e modo podem divergir e abrir o oráculo de XS-Leak acima.

**Web Workers.** Quando o script roda num worker, inventarie a capacidade em vez de descartar como baixo impacto só porque não tem DOM: `fetch` same-origin com credenciais (lê dado e muda estado), gadget de `postMessage` para a main thread, IndexedDB/Cache API compartilhados, construção de Blob e object URL, `importScripts`, WebSocket e as APIs de browser disponíveis no escopo de worker. Prove primeiro a capacidade confiável mais forte que você tem. Se a escalada exige gesto do usuário, documente o gesto, o timing, o browser e a visibilidade, não chame de XSS zero-click o que precisa de dois cliques.

**Navegação e redirect.** Distinga HTTP 30x, navegação por script (`location =`, `location.replace`), submissão de formulário, meta refresh e navegação de popup, cada um carrega regra diferente de referrer, de activation e de herança de sandbox. Um sandbox herdado por um novo contexto top-level pode bloquear seletivamente formulário, script, popup ou navegação: enumere o conjunto exato de flags (`allow-scripts`, `allow-forms`, `allow-popups`, `allow-top-navigation`, etc.) e o que vaza entre elas. Quando uma página de erro nativa substitui o documento ativo, preserve e inspecione o histórico, não presuma que a URL com erro se perdeu, ela pode continuar em `history` e ser alcançável por `back()`. Esquema inválido/bloqueado e página de erro de WAF só interessam quando sustentam um fluxo real, não reporte um `about:blank` como achado.

**CSP e parsing.** Avalie a política entregue na resposta *exata*, cobrindo redirect e caminho de erro/API/estático, a CSP da home não é a CSP do endpoint de upload. Mapeie nonce, hash, `strict-dynamic`, esquema permitido, gadget confiável de JSONP/Angular/etc., `base-uri`, `frame-ancestors` e Trusted Types. Teste os reparos de HTML, SVG e MathML: um atributo protegido ou uma regra de sanitizer no namespace HTML pode mudar de comportamento após transição de namespace (mutation XSS via `foreignObject`, por exemplo). A divulgação sem script de um nonce ou de uma URL confiável é primitiva, não bypass, prove um segundo sink controlável antes de alegar bypass de CSP. Para response splitting, considere se um endpoint same-origin vira recurso de script com body/framing controlado (o clássico "endpoint que reflete e é carregado como script"). Falta de `base-uri` com injeção de `<base>` redireciona todo recurso relativo; falta de `frame-ancestors` reabre clickjacking.

**Rede local e loopback.** Identifique build, flags, estado de permissão e política empresarial; consulte a documentação atual de Local Network Access e verifique o comportamento real com requisição controlada, uma requisição server-side bem-sucedida não prova alcançabilidade *pelo browser da vítima*. Teste DNS rebinding (TTL baixo, troca de IP após o primeiro fetch) e cadeia browser-para-serviço-local nos estados negado e concedido, e registre qual classe de destino foi permitida antes de alegar acesso a LAN e a localhost ([Chrome LNA](https://developer.chrome.com/blog/local-network-access), [permissões](https://developer.chrome.com/release-notes/145#local_network_access_split_permissions)).

**Gadgets JavaScript.** Quando a chamada direta é bloqueada, procure coerção implícita (`toString`, `valueOf`, `Symbol.toPrimitive`, iterador, getter, Proxy) e callback invocado por função de biblioteca acessível, em especial função cujo `this` e argumentos o atacante molda. Prototype pollution que alimenta um gadget de sink é a cadeia campeã aqui: polua `Object.prototype` e procure a biblioteca que lê a propriedade poluída e a joga num `innerHTML`, num `src` ou num `eval`. Monte um harness limitado para enumerar globais e observar leitura/chamada de propriedade, e valide a cadeia completa até um sink perigoso (navegação, inserção de HTML, `eval`, `Function`, `setTimeout(string)`, API privilegiada). Não assuma que um gadget de biblioteca é universal entre versões.

### Instrumentação e revisão de código

Num perfil controlado, envolva `fetch` e o listener de `message` só para registrar método, origem e path, nunca body, valor de mensagem, credencial ou query string, e restaure a API original ao final:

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

Complemente no DevTools: initiator de rede (aba Network), service workers e storage (aba Application), violação de CSP (console e header `report-to`), árvore de frames e histórico. Em white-box, grepe com foco:

```bash
# postMessage, janelas e sandbox
rg -n "addEventListener\(['\"]message|postMessage|window\.open|\.opener|\.parent|target=|sandbox=" <roots>
# roteador fluindo para fetch/render
rg -n "useParams|useSearchParams|location\.(hash|search|pathname)|router\.(query|params)" <roots>
# workers, cache e blob
rg -n "serviceWorker\.register|caches\.(open|match)|new Worker|new SharedWorker|URL\.createObjectURL|importScripts" <roots>
# sinks de HTML cru e eval
rg -n "innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|eval\(|new Function|setTimeout\(['\"]" <roots>
```

Compare header de CSP/framing entre rota de documento, API, estático, callback, redirect e erro, a inconsistência é o achado.

### Fluxo e validação

Trabalhe na ordem: (1) defina o estado do browser; (2) identifique uma origem e um sink observável; (3) trace cada transformação (parse de URL, decode do framework, normalização do browser, destino da requisição, substituição de documento); (4) monte controles pareados (same-origin vs cross-origin, sucesso vs erro, worker vs direto, nome único vs previsível, path codificado vs cru), controle pareado é o que separa achado de coincidência; (5) prove a primitiva; (6) escale deliberadamente para ação privilegiada, dado sensível, SSRF ou sink de DOM executável; (7) registre a aplicabilidade em Chromium/Firefox/Safari quando a primitiva for específica de browser; (8) declare os requisitos de interação (clique, arrasto, permissão de popup, janela de timing, estado de login, decepção visual).

Na validação, capture o grafo de contextos e as políticas no momento do exploit; mostre a origem exata interpretada pelo browser ou a URL final da requisição, não só a string do atacante; para postMessage, prove a origem da mensagem e o ownership do source/contexto; para XS-Leak, repita trials e quantifique o sinal com distribuição; para worker/cache, mostre qual contexto posterior consome o dado modificado; para traversal, capture a requisição final no proxy; e para cadeia com interação, forneça gravação de tela ou trace de evento determinístico.

Mantenha a explicação em termos de máquina de estados e desconfie de falso positivo:

- Mensagem que chega mas falha na validação antes de qualquer ação.
- Traversal decodificado que nunca chega a um sink.
- `load`/`error` instável por rede, não por estado protegido (por isso a distribuição importa).
- Script em worker sem API sensível, sem estado compartilhado e sem gadget na main thread.
- Nonce vazado sem forma de reutilizá-lo num sink executável.
- Colisão de janela nomeada barrada por origem, randomização, COOP ou `noopener`.
- Comportamento específico de browser reportado sem a versão, flag ou interação que o habilita.

Reteste comportamento de browser com frequência, ele muda mais rápido que primitiva server-side e um achado válido vira falso positivo num ciclo de release.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy (quando houver tráfego HTTP),
- grafo de contextos e políticas relevantes no instante do exploit, com a origem ou URL final que o browser realmente interpretou (não a string crua do atacante),
- PoC mínimo executável, passos de reprodução e o sinal observado que prova o impacto (dado vazado, execução de script no DOM, bypass), mais gravação/trace de evento nas cadeias que dependem de interação, e a versão/flag do browser quando a primitiva for específica dele.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP, evidência vinculada e os requisitos de browser/interação declarados. Descarte como falso positivo o que não sobrevive à validação de origem/estado ou ao browser alvo.
