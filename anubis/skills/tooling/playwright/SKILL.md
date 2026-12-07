---
name: playwright
description: "Automacao de browser com Playwright + Chromium para script determinista: navegacao, interacao com formulario e JS, e captura reproduzivel de evidencia (screenshot, PDF, HTML renderizado) fiel ao estado da pagina."
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Playwright

> Uso autorizado apenas. O que está aqui só vale dentro do escopo/RoE carregados
> em ``anubis.guard``. Alvo fora de escopo: pare na hora.

## Quando usar
Quando a prova precisa de um browser de verdade e de controle fino: SPA/JS que só
renderiza no cliente, fluxo com login ou formulário, DOM pós-interação, ou
screenshot de PoC fiel ao estado exato da página. Para navegação simples dirigida
por agente, com baixo custo de token, prefira `agent-browser`; use Playwright
quando precisar de script determinista que roda igual toda vez, de espera
controlada no detalhe, ou de captura programática (screenshot, PDF, HTML) que você
vai referenciar no relatório. A diferença prática: agent-browser é ótimo para
explorar de forma interativa, Playwright é melhor para congelar um PoC
reprodutível que outra pessoa consegue reexecutar.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); a URL tem
  que estar in-scope antes de abrir.
- Sandbox de pé; o Chromium pinado fica em ``PLAYWRIGHT_BROWSERS_PATH``
  (/ms-playwright), já instalado no build. Não baixe outro.
- Proxy de evidência rodando: aponte o browser para ele para o tráfego do PoC ser
  gravado e vinculado ao finding.

## Procedimento
Docs oficiais:
- https://playwright.dev/docs/intro
- https://playwright.dev/docs/test-cli
- https://playwright.dev/docs/api/class-playwright

Duas formas de uso no sandbox:

1) CLI direto (rápido, sem escrever script):
- `playwright screenshot --full-page <url> /work/shot.png` captura a página inteira
- `playwright pdf <url> /work/page.pdf` exporta PDF (útil para prova de conteúdo longo)
- `playwright open <url>` abre para inspeção (não usar em automação headless)
- `playwright cr <url>` / `playwright wk <url>` abrem em Chromium/WebKit para inspeção
- `playwright --version` confirma a versão (registre no finding)

O subcomando `screenshot` aceita flags que valem conhecer, todas documentadas no
`playwright screenshot --help`:
- `--full-page` captura a altura total da rolagem, não só o viewport.
- `--wait-for-timeout <ms>` dá folga para o cliente renderizar antes do disparo.
- `--wait-for-selector <sel>` espera um elemento específico aparecer (mais robusto
  que tempo fixo quando você sabe o que esperar).
- `--viewport-size <w,h>` fixa a resolução, importante para reproduzir bug
  responsivo ou enquadrar uma prova visual.
- `--device "<nome>"` emula um dispositivo conhecido (por exemplo um iPhone), útil
  para provar comportamento específico de mobile.
Confirme a grafia exata com `--help` antes do primeiro uso; não invente flag de
saída.

2) Script Node determinista (preferido para PoC com interação):
```js
// poc.js  ->  node poc.js
const { chromium } = require('playwright');
(async () => {
  const browser = await chromium.launch({
    args: ['--no-sandbox'],
    proxy: { server: 'http://127.0.0.1:8080' }, // proxy de evidência in-sandbox
  });
  const page = await browser.newPage();
  await page.goto('<url_in_scope>', { waitUntil: 'networkidle' });
  // interação do PoC:
  // await page.fill('#campo', 'valor');
  // await page.click('text=Enviar');
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: '/work/poc.png', fullPage: true });
  console.log(await page.title());
  await browser.close();
})();
```

Padrões de script que rendem mais, todos API real do Playwright:
- `browser.newContext({ httpCredentials: { username, password } })` resolve HTTP
  Basic/Digest sem digitar no shell; `storageState` salva e recarrega cookies +
  localStorage entre execuções, para o PoC começar já autenticado.
- `context.route('**/alvo', route => route.continue({ ... }))` intercepta e
  modifica requisição em voo, para provar validação de servidor fraca.
- `page.on('request', ...)` e `page.on('response', ...)` registram o que a página
  disparou, bom para amarrar a cadeia do finding.
- `page.on('dialog', d => d.accept())` evita que `alert`/`confirm` travem o script.
- `page.waitForURL('**/dashboard')` confirma a navegação em vez de presumir que o
  clique logou.
- `page.setExtraHTTPHeaders({ ... })` injeta header customizado para testar bypass
  baseado em cabeçalho de confiança.
- `page.frameLocator('iframe#pay')` entra num iframe para provar clickjacking ou
  fluxo enquadrável.
Confira qualquer assinatura incerta na doc oficial antes de usar; não presuma
método que não existe.

Baseline seguro para agente (screenshot fiel, página já renderizada):
`playwright screenshot --full-page --wait-for-timeout 1500 <url_in_scope> /work/shot.png`

Regras críticas de correção:
- Rode o Chromium com `--no-sandbox` dentro do container (sem isso o launch falha),
  e SÓ dentro do sandbox. Fora do sandbox, `--no-sandbox` é um risco real, não use.
- Espere a renderização antes de capturar: `waitUntil: 'networkidle'` /
  `waitForLoadState('networkidle')`, ou `--wait-for-timeout`, ou
  `--wait-for-selector`. Screenshot imediato depois de `goto` sai em branco em SPA,
  e você perde a prova. Prefira esperar um seletor específico quando souber qual;
  `networkidle` é o pega-tudo.
- Aponte o `proxy` para o proxy de evidência (127.0.0.1:8080) para o tráfego do PoC
  ser gravado e amarrado ao finding. Sem isso, a prova visual fica solta, sem o
  tráfego que a sustenta.
- Nunca navegue para URL fora do escopo; a URL é sempre in-scope e explícita.
  Cuidado com redirect que leva para fora: fixe a URL e confira o destino.

Regras de uso:
- Salve artefato em `/work` (montado no run) para aparecer no painel de Artefatos.
- O screenshot do PoC tem que ser DEPOIS da ação que dispara a vulnerabilidade, no
  estado atual da página, nunca reabrindo a URL do zero: reabrir perde o estado que
  prova o bug.
- Reutilize o Chromium já instalado (`PLAYWRIGHT_BROWSERS_PATH`); não baixe outro,
  isso gasta tempo e banda e pode trazer versão diferente da registrada.
- Prefira seletor estável (`text=`, `role=`, `data-testid`) a seletor de estilo
  (classe CSS), que muda a cada build do front e quebra o PoC em releases futuros.

Recuperação de falha:
- `browserType.launch` falha: acrescente `--no-sandbox` e confirme o Chromium em
  `/ms-playwright` (`playwright install chromium` já rodou no build; só reinstale
  se o doctor apontar ausência real).
- Print em branco: aumente a espera (`networkidle` + timeout, ou um seletor) antes
  de capturar.
- Navegação trava: defina `page.setDefaultTimeout(<ms>)` e capture o estado parcial
  em vez de deixar o script pendurado até o timeout global.
- `Target closed` / contexto fechado: você provavelmente capturou depois do
  `browser.close()`; reordene para capturar antes de fechar.

Em caso de dúvida, consulte web_search com:
`site:playwright.dev <método ou flag>`

## Evidência a capturar
- Screenshot/PDF/HTML renderizado com o comando ou script exato que o gerou,
- Timestamp e versão (`playwright --version`),
- Flows do proxy de evidência correspondentes ao PoC, vinculados ao finding,
- Quando o PoC tem sequência (login, interação, disparo), o script `.py`/`.js`
  completo salvo em `/work`, para a prova ser reexecutável.

## Saída esperada
Evidência visual/estrutural fiel do estado da página que comprova (ou refuta) a
hipótese, pronta para o relatório com o PoC vinculado e, quando couber, com o
script reprodutível que qualquer revisor consegue rodar de novo.
