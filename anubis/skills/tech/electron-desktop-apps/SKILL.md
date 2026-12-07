---
name: electron-desktop-apps
description: Teste de apps desktop Electron pelas fronteiras de confiança entre renderer, preload, IPC, main process, navegação, protocolo customizado, armazenamento, permissão e update; cobre apps empacotados, revisão de ASAR, capacidade web-to-native e cadeias de exploit próprias de Electron
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
---

# Electron Desktop Applications

> Só com autorização. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo não está in-scope, pare.

## Quando usar
Use quando o alvo for uma aplicação Electron. Outros frameworks de webview desktop
(NW.js, CEF, Tauri, Wails) levantam a mesma pergunta de fundo - confiança
web-to-native - mas as APIs de bridge, sandbox, update e processo deles são outras.
Não transporte conclusão de Electron para esses frameworks sem remapear cada um à
parte: o modelo mental vale, os detalhes não.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); confirme o
  alvo in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Segurança de Electron se reduz a uma pergunta: qual documento e qual frame alcança
qual capacidade nativa. Todo o resto é consequência disso. Encadeie esta skill com
`browser_security` (estado e navegação do browser), `xss` (injeção no renderer),
`argument_injection` (lançamento de subprocesso nativo) e `insecure_deserialization`
ou `rce` (sink no main process): o renderer costuma ser o ponto de entrada e o main
process o ponto de impacto, e a cadeia passa por preload, IPC e navegação no meio.

### Mapa de autoridade

Inventarie cada principal de segurança e as capacidades que atravessam de um para o outro:

```text
origin + document + frame
  -> renderer JavaScript
  -> preload isolated world
  -> contextBridge API
  -> IPC channel
  -> sender/argument/identity checks
  -> main process or utility process
  -> filesystem, process, credential, media, network, update, or OS action
```

Registre: versões de Electron, Chromium, Node e da aplicação; forma de empacotamento, `app.asar`, recursos não empacotados, entry point e fuses; cada `BrowserWindow`, `WebContentsView`, `<webview>`, sessão/partição e janela filha; as `webPreferences` (`preload`, `nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`, `allowRunningInsecureContent`, features experimentais, integração de subframe/worker); cada export de preload e cada consumidor de `ipcMain.handle`/`ipcMain.on`; que origens/documentos/frames alcançam cada API exportada; e protocolos customizados, deep links, helpers de navegação, permissões, downloads, armazenamento e canais de update.

Não deduza autoridade pelo nome de uma config ou de um canal. Siga uma requisição do input do renderer até o efeito colateral no main process e anote cada decisão de autorização. O que importa é o caminho real, não o rótulo: um canal chamado `safe-*` pode não validar nada, e um `webPreferences` default pode já ser inseguro na versão instalada.

### Reconhecimento do pacote

Extraia o bundle com uma implementação de ASAR revisada e com versão fixada, ou inspecione uma árvore `resources/app` já desempacotada. Localize `package.json#main`, caminhos de preload, metadata de build, versão do Electron, módulos nativos e config de update. Caçe:

```text
BrowserWindow  WebContentsView  webviewTag  webPreferences
preload  contextBridge.exposeInMainWorld  ipcRenderer
ipcMain.handle  ipcMain.on  webContents.ipc
will-navigate  will-frame-navigate  will-redirect
setWindowOpenHandler  loadURL  loadFile  openExternal
setPermissionRequestHandler  registerSchemesAsPrivileged
setAsDefaultProtocolClient  open-url  second-instance
autoUpdater  electron-updater
```

JavaScript decompilado ou empacotado é hipótese, não verdade: source maps, minificação, bindings de IPC gerados e feature flags de runtime podem mudar o comportamento instalado. Use o grep acima para localizar os pontos de autoridade e depois confirme cada um no runtime real antes de afirmar que um caminho é alcançável.

### Preload e context bridge

Um script de preload tem acesso privilegiado a Electron/Node mesmo com `nodeIntegration` desligado, e com context isolation ainda pode expor funções e valores selecionados ao main world da página. Classifique cada export: operação estreita com canal fixo e argumentos validados; canal ou nome de evento escolhido pelo chamador; exposição direta de `ipcRenderer`, módulos Node/Electron, objetos de filesystem/processo ou objetos privilegiados mutáveis; registro de callback que vaza o evento IPC cru ou objetos privilegiados; acesso a segredo/sessão/armazenamento; ou operação cuja autorização só existe no JS do renderer.

Uma bridge genérica `send(channel, ...)` ou `invoke(channel, ...)` aumenta o conjunto de capacidades candidatas, mas a lista de handlers registrados não é a ACL. Em cada handler, inspecione URL/origem de `event.senderFrame` e validação de identidade do frame, o `webContents`/janela/sessão/estado esperados, autorização de usuário/tenant e procedência da requisição, schema de argumento (caminhos, URLs, opções de comando, desserialização) e a exposição de resultado e assinaturas de evento. Existir um handler IPC não prova que um frame não confiável consiga invocá-lo com sucesso - prova só que o alvo existe; a invocação bem-sucedida e aceita é o que vira finding.

### Navegação e janelas

Web preferences pertencem a um `webContents`; navegar não converte sozinho uma janela privilegiada em aba comum. Um preload configurado pode rodar para documentos recém-carregados e expor sua bridge a conteúdo que nunca deveria recebê-la. Mapeie todas as causas de navegação: main-frame iniciada pelo usuário ou pela página (`will-navigate`), subframe (`will-frame-navigate`), redirect do servidor (`will-redirect`), novas janelas/popups (`setWindowOpenHandler`), chamadas da app a `loadURL`/`loadFile`/APIs de histórico/roteamento, e redirects de protocolo customizado e handlers de link externo. `will-navigate` não cobre toda navegação programática, então sua presença não é enforcement completo.

Faça parse das URLs candidatas com `URL` e compare regras explícitas de protocolo, origem/host, porta e caminho - nunca checagem por prefixo como `startsWith("https://trusted.example")`. Aplique a mesma política canônica a carga inicial, redirects, frames, popups, cargas programáticas e URLs abertas externamente. Antes de `shell.openExternal`, valide o scheme e o destino completo esperado pela feature, tratando `file:`, schemes customizados, argumentos de handler, credenciais em URL e codificações ambíguas como casos à parte. O erro clássico aqui é validar só a navegação disparada por clique e esquecer a programática (ou o contrário): teste os dois lados.

### Node, isolamento e sandbox

- `nodeIntegration: true` num renderer que executa script não confiável expõe capacidade Node direta e em geral transforma injeção no renderer em execução nativa.
- `contextIsolation: false` enfraquece a fronteira entre os mundos da página e do preload, mas por si só não prova execução nativa.
- `sandbox: false` tira o isolamento de processo do Chromium; determine que capacidades de preload/renderer passam a ser alcançáveis, em vez de reportar só a flag.
- `webSecurity: false`, `allowRunningInsecureContent`, features experimentais permissivas e `<webview>` inseguro mudam fronteiras de browser distintas e precisam ser rastreados até um caminho de exploit.
- `nodeIntegrationInSubFrames` e injeção de preload em frames exigem análise de sender e origem frame a frame.

Registre os defaults de cada versão do Electron: a ausência de uma config explícita pode significar comportamento diferente entre majors. Uma flag insegura só vira severidade alta quando você mostra a capacidade nativa que ela abre na prática - a flag sozinha é indício, não exploit.

### Protocolos customizados e deep links

Trate URL entregue pelo SO e linha de comando de second-instance como input controlado pelo atacante:

```text
OS handler / browser / document
  -> custom scheme or argv
  -> URL/argument parsing
  -> application router
  -> renderer navigation or native operation
```

Teste as fronteiras de autoridade e de parser: normalização de host/path, parâmetro duplicado, profundidade de codificação, caminho de arquivo, injeção de opção e roteamento entre perfis/contas. Confirme qual instância da app e qual sessão de usuário recebe o evento - em app single-instance, o argv de second-instance chega à instância já aberta e pode cruzar a sessão de outro usuário. Para schemes da própria app, registre se cada um é secure, standard, CORS-enabled, stream-capable ou privilegiado, e como isso afeta origem e armazenamento.

### Permissões, armazenamento e segredos

Mapeie os handlers de permissão da sessão (mídia, notificações, geolocalização, clipboard, captura de tela, USB/HID/serial, filesystem, protocolos externos) e verifique se a decisão usa o frame/origem solicitante e não pode ser herdada de uma janela mais confiável. Inventarie segredos e estado portador de capacidade alcançáveis do renderer ou do preload: tokens, cookies, IDs de sessão, material de recuperação e chaves de criptografia; IndexedDB, local/session storage, cookies, cache, bancos em filesystem e wrappers de keychain; portas de serviço local, named pipes, sockets Unix e material de autenticação. Criptografia em repouso não protege o dado quando o renderer consegue recuperar a chave ou pedir a uma bridge privilegiada que a decifre - o cofre só vale se a chave não estiver do lado de quem você já controla.

### Updates e extensões nativas

Trate o pipeline de update como supply chain executável: URL do feed e seleção de canal; identidade TLS, redirects, proxy e parsing de metadata; verificação de assinatura e de publisher do artefato; política de versão/rollback e estado de update escalonado; módulos nativos, binários auxiliares, instaladores e hooks pós-update. Um feed controlado pelo atacante não vira execução nativa automaticamente se há assinatura independente obrigatória do artefato; por outro lado, HTTPS não compensa falta de autenticidade do artefato nem rollback inseguro. A pergunta que separa finding de ruído: o artefato é verificado por assinatura independente do transporte, ou a confiança descansa só no TLS do feed.

### Validação

- Registre o build instalado exato, versão do Electron, preferências, preload, handler e a origem atual do documento/frame.
- Demonstre o caminho completo do input controlado (ou do estado do renderer) até a operação no main process.
- Capture os resultados da validação de sender e de argumento, não só o transporte IPC bem-sucedido.
- Reteste após navegação cross-origin, redirect, criação de frame, criação de janela e troca de sessão/perfil.
- Separe execução de script no renderer, acesso à bridge, IPC aceito, acesso a dado privilegiado, controle de filesystem/processo e execução de código nativo.

### Falsos positivos

- Existe preload ou handler, mas o documento/frame testado não o alcança.
- O canal está registrado, mas rejeita o sender, a identidade, o estado ou os argumentos.
- `contextIsolation` ou sandbox desligados sem nenhuma API privilegiada alcançável.
- A navegação é bloqueada em links do usuário mas segue possível pelo código da app, ou vice-versa.
- Página remota sem export de preload, integração Node, rota IPC nem permissão privilegiada.
- Feed de update mutável, mas todo artefato e toda transição de versão são autenticados de forma independente.
- Valor com cara de segredo limitado a dados de teste ou que não autoriza nenhuma ação downstream.

### Remediação

- Carregue a UI local da app e isole conteúdo remoto num `WebContentsView` sem privilégio ou no browser externo.
- Mantenha Node desligado, context isolation ligado e sandbox do renderer ligado.
- Exponha APIs de preload estreitas, com operações fixas e schemas estritos.
- No main process, valide cada frame de sender IPC, identidade da app, contexto de autorização e argumento.
- Faça parse e allowlist dos destinos de navegação de forma consistente em todos os caminhos.
- Restrinja permissões por sessão e por origem solicitante.
- Mantenha credenciais e chaves fora do alcance do renderer.
- Autentique metadata e artefato de update, imponha política de rollback e fixe publishers.

### Resumo

Mapeie navegação, exports de preload, checagens de sender IPC, permissões, armazenamento, protocolos e updates como um único grafo de autoridade; depois valide o caminho inteiro, do documento/frame até a operação nativa privilegiada.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
