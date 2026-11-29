---
name: playwright
description: Automacao de browser com Playwright + Chromium para navegacao, interacao com formularios/JS e captura de evidencia (screenshot, HTML renderizado) de forma reproduzivel.
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook CLI do Playwright

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando a prova precisa de um browser real: SPA/JS que so renderiza no cliente,
fluxo com login/formulario, DOM pos-interacao, ou screenshot de PoC fiel ao estado
da pagina. Para navegacao simples dirigida por agente, prefira `agent-browser`; use
Playwright quando precisar de script determinista, controle fino de espera ou
captura programatica.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); a URL
  precisa estar in-scope antes de abrir.
- Sandbox ativo; o Chromium pinado fica em ``PLAYWRIGHT_BROWSERS_PATH`` (/ms-playwright).
- Proxy de evidencia de pe: aponte o browser para ele para gravar o trafego do PoC.

## Procedimento
Docs oficiais:
- https://playwright.dev/docs/intro
- https://playwright.dev/docs/test-cli
- https://playwright.dev/docs/api/class-playwright

Duas formas de uso no sandbox:

1) CLI direto (rapido, sem escrever script):
- `playwright screenshot --full-page <url> /work/shot.png` captura a pagina
- `playwright pdf <url> /work/page.pdf` exporta PDF
- `playwright open <url>` abre para inspecao (nao usar em automacao headless)
- `playwright --version` confirma versao

2) Script Node determinista (preferido para PoC com interacao):
```js
// poc.js  ->  node poc.js
const { chromium } = require('playwright');
(async () => {
  const browser = await chromium.launch({
    args: ['--no-sandbox'],
    proxy: { server: 'http://127.0.0.1:8080' }, // proxy de evidencia in-sandbox
  });
  const page = await browser.newPage();
  await page.goto('<url_in_scope>', { waitUntil: 'networkidle' });
  // interacao do PoC:
  // await page.fill('#campo', 'valor');
  // await page.click('text=Enviar');
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: '/work/poc.png', fullPage: true });
  console.log(await page.title());
  await browser.close();
})();
```

Baseline seguro para agente (screenshot fiel, pagina ja renderizada):
`playwright screenshot --full-page --wait-for-timeout 1500 <url_in_scope> /work/shot.png`

Regras criticas de correcao:
- Rode o Chromium com `--no-sandbox` dentro do container (sem ele o launch falha),
  e SO dentro do sandbox.
- Espere a renderizacao antes de capturar: `waitUntil: 'networkidle'` /
  `waitForLoadState('networkidle')` ou `--wait-for-timeout`. Screenshot imediato
  depois de `goto` sai em branco em SPA.
- Aponte o `proxy` para o proxy de evidencia (127.0.0.1:8080) para o trafego do PoC
  ser gravado e vinculado ao finding.
- Nunca navegue para URL fora do escopo; a URL e sempre in-scope e explicita.

Regras de uso:
- Salve artefatos em `/work` (montado no run) para o painel de Artefatos.
- O screenshot do PoC deve ser DEPOIS da acao que dispara a vulnerabilidade, no
  estado atual da pagina, nunca reabrindo a URL do zero.
- Reuse o Chromium ja instalado (`PLAYWRIGHT_BROWSERS_PATH`); nao baixe outro.

Recuperacao de falha:
- `browserType.launch` falha: adicione `--no-sandbox` e confirme o Chromium em
  `/ms-playwright` (`playwright install chromium` ja rodou no build).
- Print em branco: aumente a espera (`networkidle` + timeout) antes de capturar.
- Navegacao trava: defina `page.setDefaultTimeout(<ms>)` e capture o estado parcial.

Em caso de duvida, consulte web_search com:
`site:playwright.dev <metodo ou flag>`

## Evidência a capturar
- Screenshot/PDF/HTML renderizado com o comando ou script exato que o gerou,
- Timestamp e versao (`playwright --version`),
- Flows do proxy de evidencia correspondentes ao PoC, vinculados ao finding.

## Saída esperada
Evidencia visual/estrutural fiel do estado da pagina que comprova (ou refuta) a
hipotese, pronta para o relatorio com o PoC vinculado.
