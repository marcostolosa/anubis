---
name: browser-security
description: Teste de segurança de internals do browser cobrindo relações de contexto de navegação, postMessage, path traversal client-side, XS-Leaks, service workers, Web Workers, comportamento de navegação, interações com CSP, caches e máquinas de estado cross-origin
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/browser_security.md
---

# Browser Security

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de segurança de internals do browser cobrindo relações de contexto de navegação, postMessage, path traversal client-side, XS-Leaks, service workers, Web Workers, comportamento de navegação, interações com CSP, caches e máquinas de estado cross-origin

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill quando a explorabilidade depender do comportamento do browser além de uma injeção de HTML básica. Modele origens, contextos de navegação, histórico de navegação, workers, caches, decodificação de roteador, metadados de requisição e ativação do usuário como estado explícito.

Combine esta skill com `xss`, `oauth`, `open_redirect`, `csrf` ou `semantic_confusion` quando uma dessas for a classe principal de vulnerabilidade. Para um renderer Electron com preload ou bridge IPC, carregue `electron_desktop_apps` para analisar se as transições de navegação e origem alcançam capacidade nativa.

### Fronteira de segurança

- Use um perfil de browser controlado, conta/dados sintéticos, allowlist explícita de alvos e um proxy/CA novo específico da avaliação quando a interceptação for necessária.
- Redija tokens, cookies, conteúdo de mensagens, valores de storage e dados pessoais dos logs de console, capturas, gravações e relatórios.
- Trate URLs/headers superdimensionados, inflação de cookie, loops de redirect, exaustão de cache e trials de timing em alta taxa como testes de recurso/negação de serviço; rode-os apenas com tetos estritos em lab reiniciável.
- Não tente definir nem falsificar o `event.origin` gerado pelo browser. Varie a URL do remetente e registre a origem serializada fornecida pelo browser.
- Restaure as APIs do browser que você monkey-patchou e desregistre workers/caches de teste após a validação.

### Modelo de estado do browser

Para cada página ou worker relevante, registre:

- origem e site, incluindo transições após navegação
- janela top-level, opener, parent, frames filhos, contextos nomeados e referências retidas
- flags de sandbox, `frame-ancestors` do CSP, COOP, COEP, CORP e X-Frame-Options
- controller e escopo do service worker
- acesso a storage: cookies, local/session storage, IndexedDB, Cache API
- entradas de navegação/histórico e tipo de redirect: HTTP, JavaScript, formulário, meta refresh
- requisitos de user-activation e interação
- família/versão do browser e features experimentais habilitadas

Desenhe o grafo de contextos. Checagens de segurança sobre `event.origin`, `event.source` ou uma referência de popup só fazem sentido quando o tempo de vida e o ownership daquele contexto são compreendidos.

### Superfícies de alto valor

#### postMessage e relações de janela

- Enumere listeners e senders; registre o schema da mensagem, a checagem de origem, a checagem de source e os sinks/ações alcançáveis.
- Valide origens após o parsing e a canonicalização da URL, não com regex sobre a string crua.
- Teste formas de IP numéricas/alternativas, userinfo, path se passando por sufixo de host e redirects.
- Trate nomes de alvo previsíveis em `window.open()` e nomes de iframe como entradas potencialmente compartilhadas de namespace. Confirme o reuso dentro do mesmo grupo de contexto de navegação, cadeia de opener, estado de COOP e timing relevante de navegação/mensagem.
- Verifique se um frame intermediário bloqueado deixa intacta uma relação de contexto de navegação útil.
- Use nomes aleatórios por fluxo ou `_blank` com `noopener` onde a relação de opener não for necessária.

#### Path traversal client-side

Trace o pipeline completo de origem até a requisição:

```text
browser URL -> router parser -> route/query/hash accessor -> app interpolation -> fetch/XHR -> final normalized URL
```

- Teste parâmetros de path, de query e hashes de forma independente.
- Determine exatamente onde `%2F`, `%5C`, `%2E` e formas com encoding duplo são decodificados ou recodificados.
- Instrumente `fetch`, XHR, Axios, navegação de roteador e wrappers de fetch server-side para capturar a URL final.
- Escale apenas depois de identificar o sink: API que muda estado para impacto tipo CSRF, resposta HTML/anexo renderizada em sink inseguro para XSS, ou fetch server-side para SSRF.
- Não assuma que a mesma API do framework se comporta igual em componentes client, componentes server e route handlers.

#### XS-Leaks e oráculos cross-origin

Inventarie sinais observáveis que não exigem ler a resposta cross-origin:

- eventos de load/error para elementos script, image, stylesheet, frame, media e module
- timing, reuso de conexão, estado de cache, contagem de redirects e sucesso de navegação
- contagem de janelas/frames, foco, tamanho do histórico e dimensões de recursos
- páginas de erro geradas pelo browser e comportamento dependente de status
- headers de requisição como `Sec-Fetch-Dest`, `Sec-Fetch-Mode` e `Origin`

Teste controles como ORB, CORP, COEP e enforcement de MIME. Um service worker ou caminho alternativo de fetch pode mudar os metadados de destino da requisição e, portanto, mudar se uma resposta bloqueada vira erro de rede ou resposta vazia. Valide o oráculo em casos de controle autenticado e não autenticado.

#### Service workers e caches

- Mapeie o escopo de registro do service worker, o ciclo de vida de update, a aquisição de controller e os fetch handlers.
- Inspecione as chaves e respostas da Cache API; determine se HTML ou JavaScript é servido diretamente de um cache gravável.
- Teste se um contexto de script restrito consegue envenenar entradas de cache gerenciadas pelo app que depois são consumidas por uma página normal ou service worker.
- Trate a persistência de service worker como alto impacto, mas prove o escopo de registro/controle e a sobrevivência ao update.
- Compare uma requisição direta de subrecurso com a mesma requisição via `fetch(event.request)`; o destino e o modo da requisição podem diferir.

#### Web Workers e execução de script restrita

Quando o script roda dentro de um worker, inventarie capacidades em vez de descartá-lo como baixo impacto:

- `fetch` same-origin com credenciais para acesso a dados e mudanças de estado
- gadgets de `postMessage` para a página principal
- IndexedDB e Cache API compartilhados com outros contextos same-origin
- construção de Blob e object URLs
- mecanismos de import, WebSocket e APIs específicas do browser disponíveis

Prove primeiro a capacidade confiável mais forte. Se a escalada exigir gesto do usuário, documente o gesto exato, o timing, o browser e a visibilidade em vez de chamar isso de XSS zero-click.

#### Controle de navegação e redirect

- Distinga HTTP 30x, navegação por script, submissão de formulário, meta refresh e navegação de popup.
- Teste esquemas de URL inválidos ou bloqueados e páginas de erro geradas por WAF apenas quando sustentarem um fluxo real. URLs/headers superdimensionados, inflação de header por cookie-path, limites de redirect e throttling de navegação são testes exclusivos de lab reiniciável, com limites estritos de tamanho/iteração e checagens de saúde.
- Um sandbox herdado por um novo contexto top-level pode bloquear seletivamente formulários, scripts, popups ou navegação; enumere o conjunto exato de flags.
- Preserve e inspecione o histórico quando uma página de erro nativa substitui o documento ativo; não assuma que a URL com erro se perdeu.

#### CSP e parsing do browser

- Avalie a política entregue na resposta exata, incluindo redirects e caminhos de erro/API/estático.
- Mapeie nonces, hashes, `strict-dynamic`, esquemas permitidos, gadgets de script confiáveis, `base-uri`, `frame-ancestors` e Trusted Types.
- Teste namespaces de parser e reparos em HTML, SVG e MathML. Um atributo protegido ou regra de sanitizer no namespace HTML pode se comportar diferente após transições de namespace.
- Trate a divulgação sem script de um nonce ou URL confiável como primitiva; prove um segundo sink controlável antes de alegar bypass.
- Para response splitting, considere se um endpoint same-origin pode virar um recurso de script com tamanho de body ou framing controlado.

#### Acesso à rede local e loopback

Identifique o build do browser, as flags habilitadas, o estado de permissão e a política empresarial; consulte a documentação atual de Local Network Access e verifique o comportamento real com requisições controladas. Teste DNS rebinding e cadeias browser-para-serviço-local nos estados de permissão negada e concedida. Uma requisição server-side bem-sucedida não estabelece alcançabilidade pelo browser ([Chrome LNA](https://developer.chrome.com/blog/local-network-access)).

Descubra quais nomes e aliases de permissão o alvo suporta, incluindo `local-network`, `loopback-network` e `local-network-access`. Registre qual classe de destino foi permitida antes de alegar acesso tanto a serviços de LAN quanto de localhost ([referência de permissões](https://developer.chrome.com/release-notes/145#local_network_access_split_permissions)).

#### Descoberta de gadget JavaScript

- Quando chamadas diretas são bloqueadas, inspecione coerções implícitas (`toString`, `valueOf`, iteradores, getters, proxies) e callbacks invocados por funções de biblioteca acessíveis.
- Procure funções cujo objeto `this` e argumentos possam ser moldados pelo atacante.
- Monte um harness limitado para enumerar globais alcançáveis e observar leituras/chamadas de propriedade; evite assumir que um gadget de biblioteca é universal.
- Valide a cadeia de chamada completa até um sink perigoso como navegação, inserção de HTML, `eval`, `Function` ou uma API privilegiada.

### Reconhecimento

#### Instrumentação em runtime

Instrumente em uma sessão de browser controlada:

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

Use o wrapper apenas no perfil controlado e restaure `window.fetch = realFetch` depois. Não logue bodies, valores de mensagem, credenciais nem query strings.

Inspecione também initiators de rede no DevTools, service workers, storage, violações de CSP, árvore de frames e histórico de navegação. Use o comportamento real do browser para validação; clients HTTP de linha de comando não reproduzem a semântica de origem/janela/worker.

#### Revisão de código

- Procure `postMessage`, listeners de mensagem, `window.open`, alvos nomeados, acesso a opener/parent, criação de frames e atributos de sandbox.
- Procure APIs de parâmetro de roteador fluindo para `fetch`, Axios, navegação ou renderização de HTML.
- Procure registro de service worker, escritas na Cache API, construtores de worker, Blob URLs e imports dinâmicos.
- Procure sinks de HTML cru e escape hatches de confiança em todo framework frontend suportado.
- Compare headers de CSP e de framing entre rotas de documento, API, estático, callback, redirect e erro.

### Metodologia de teste

1. **Defina o estado do browser** - Origem/site, grafo de contextos, políticas, workers, storage e ativação.
2. **Identifique uma origem e um sink observável** - Mensagem, componente de URL, entrada de cache, navegação, evento load/error ou chamada implícita.
3. **Trace as transformações** - Parsing de URL, decode do framework, normalização do browser, destino da requisição e substituição de documento.
4. **Monte controles pareados** - Same-origin/cross-origin, status sucesso/erro, worker/direto, nome de janela único/previsível, path codificado/cru.
5. **Prove a primitiva** - Transferência de dados, mudança de path, oráculo de estado, modificação de cache ou captura de contexto.
6. **Escale deliberadamente** - Encadeie para ação privilegiada, divulgação sensível, SSRF ou sink de DOM executável.
7. **Cheque cross-browser** - No mínimo registre a aplicabilidade em Chromium/Firefox/Safari quando a primitiva for específica de browser.
8. **Declare os requisitos de interação** - Clique, arrasto, permissão de popup, janela de timing, estado de login e decepção visual.

### Validação

1. Capture o grafo de contextos e as políticas relevantes no momento do exploit.
2. Mostre a origem exata interpretada pelo browser ou a URL final da requisição, não só a string fornecida pelo atacante.
3. Para postMessage, prove tanto a origem da mensagem quanto o ownership do source/contexto.
4. Para XS-Leaks, repita trials randomizados de sucesso/falha e quantifique separação e ruído.
5. Para workers/caches, mostre qual contexto posterior consome os dados modificados.
6. Para traversal client-side, capture a requisição de rede final e a resposta/ação relevante para segurança.
7. Para cadeias dependentes de interação, forneça gravação de tela ou trace determinístico de eventos.

### Falsos positivos

- Uma mensagem chega a um listener mas falha na validação de schema, origem, source ou estado antes de qualquer ação
- Um roteador decodifica caracteres de traversal mas o valor nunca chega a um sink de URL/path
- Comportamento de load/error diferente causado por rede instável e não por estado protegido
- Execução de script em worker sem API sensível, estado compartilhado, gadget na main thread ou ação relevante
- Divulgação de nonce de CSP sem forma controlável de reutilizá-lo em um sink executável
- Colisão de janela nomeada bloqueada por escopo de origem, nomes randomizados, COOP ou `noopener`
- Comportamento específico de browser reportado sem a versão, flag ou interação do usuário exigidas

### Dicas de campo

1. Trate nomes de contexto de navegação como identificadores contestáveis pelo atacante, a menos que randomizados.
2. Query parameters costumam ser decodificados automaticamente; path parameters variam por roteador e contexto de execução.
3. Compare metadados de requisição, não apenas URLs. Service workers podem alterar a semântica de destino/modo.
4. Uma checagem estrita de origem não compensa o controle do atacante sobre a referência de janela supostamente confiável.
5. Páginas de erro, redirects e frames bloqueados ainda mutam o histórico e as relações de contexto.
6. Mantenha as alegações de versão de browser estreitas e reteste; esses comportamentos mudam mais rápido que primitivas server-side.
7. Prefira uma explicação pequena de máquina de estados a um catálogo grande de payloads.

### Resumo

Exploração de browser é exploração de máquina de estados. Mapeie origens, referências de contexto, políticas, workers, storage, navegação e decodificação como um único sistema. Prove cada transição de estado com evidência do browser e então encadeie apenas as primitivas que sobrevivem ao browser alvo e às restrições de interação.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
