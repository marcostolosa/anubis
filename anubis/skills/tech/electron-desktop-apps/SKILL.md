---
name: electron-desktop-apps
description: Testa aplicações desktop Electron através das fronteiras de confiança de renderer, preload, IPC, main-process, navegação, protocolo customizado, armazenamento, permissão e update; use para apps Electron empacotados, revisão de ASAR, análise de capacidade web-to-native e cadeias de exploit específicas de Electron
license: Apache-2.0
metadata:
  author: anubis
  category: appsec
  origin: strix-agents/technologies/electron_desktop_apps.md
---

# Electron Desktop Applications

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Testa aplicações desktop Electron através das fronteiras de confiança de renderer, preload, IPC, main-process, navegação, protocolo customizado, armazenamento, permissão e update; use para apps Electron empacotados, revisão de ASAR, análise de capacidade web-to-native e cadeias de exploit específicas de Electron

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use esta skill para aplicações Electron. Outros frameworks desktop de webview podem compartilhar a pergunta de alto nível sobre confiança web-to-native, mas as APIs de bridge, sandbox, update e processo são diferentes; não aplique conclusões específicas de Electron a NW.js, CEF, Tauri ou Wails sem mapear aquele framework separadamente.

Combine esta skill com `browser_security` para estado de browser e navegação, `xss` para injeção no renderer, `argument_injection` para lançamento de subprocesso nativo e `insecure_deserialization` ou `rce` para um sink no main-process.

### Mapa de arquitetura e autoridade

Inventarie cada principal de segurança e as capacidades que cruzam entre eles:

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

Registre:

- versões de Electron, Chromium, Node e da aplicação
- forma de empacotamento, `app.asar`, recursos não empacotados, entry point e fuses
- cada `BrowserWindow`, `WebContentsView`, `<webview>`, sessão/partição e janela filha
- `webPreferences`: `preload`, `nodeIntegration`, `contextIsolation`, `sandbox`, `webSecurity`, `allowRunningInsecureContent`, recursos experimentais e integração de subframe/worker
- cada export do preload e cada consumidor de `ipcMain.handle`/`ipcMain.on`
- origens/documentos/frames que alcançam cada API exportada
- protocolos customizados, deep links, helpers de navegação, permissões, downloads, armazenamento e canais de update

Não infira autoridade a partir do nome de uma configuração ou canal. Siga uma requisição do input do renderer até o efeito colateral no main-process e registre cada decisão de autorização.

### Reconhecimento do pacote e do código

Extraia o bundle da aplicação com uma implementação de ASAR revisada e com versão fixada, ou inspecione uma árvore `resources/app` já desempacotada. Localize `package.json#main`, caminhos de preload, metadata de build, versão do Electron, módulos nativos e configuração de update.

Procure por:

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

Trate JavaScript decompilado ou empacotado como hipótese quando source maps, minificação, bindings de IPC gerados ou feature flags de runtime podem mudar o comportamento instalado.

### Análise de preload e context-bridge

Um script de preload tem acesso privilegiado a Electron/Node mesmo com `nodeIntegration` desabilitado. Com context isolation, ele ainda consegue expor funções e valores selecionados para o main world da página.

Classifique cada export:

- operação estreita, com canal fixo e argumentos validados
- canal ou nome de evento escolhido pelo chamador
- exposição direta de `ipcRenderer`, módulos Node/Electron, objetos de filesystem/processo ou objetos privilegiados mutáveis
- registro de callback/evento que vaza o evento IPC cru ou objetos privilegiados
- acesso a segredo/sessão/armazenamento
- operação cuja autorização existe apenas no JavaScript do renderer

Uma bridge genérica `send(channel, ...)` ou `invoke(channel, ...)` amplia o conjunto de capacidades candidatas do renderer, mas a lista de handlers registrados não é a ACL. Para cada handler, inspecione:

- URL/origem de `event.senderFrame` e validação de identidade do frame
- `webContents`, janela, sessão/partição e estado da aplicação esperados
- autorização de usuário/tenant e procedência da requisição
- schema de argumento, caminhos, URLs, opções de comando e desserialização de objeto
- exposição de resultado e assinaturas de evento

A existência de um handler IPC não prova que um frame não confiável consiga invocá-lo com sucesso.

### Fronteiras de navegação e janela

Web preferences pertencem a um `webContents`; navegar não transforma automaticamente uma janela privilegiada em aba comum de browser. Um preload configurado pode rodar para documentos recém-carregados e expor sua bridge a conteúdo que nunca deveria recebê-la.

Mapeie todas as causas de navegação:

- navegação de main-frame iniciada pelo usuário ou pela página (`will-navigate`)
- navegação de subframe (`will-frame-navigate`)
- redirecionamentos do servidor (`will-redirect`)
- novas janelas e popups (`setWindowOpenHandler`)
- chamadas da aplicação a `loadURL`, `loadFile`, APIs de histórico ou helpers de roteamento
- redirecionamentos de protocolo customizado e handlers de link externo

`will-navigate` não cobre toda navegação programática, então a presença do evento não é enforcement completo.

Faça parse das URLs candidatas com `URL` e compare regras explícitas de protocolo, origem/host, porta e caminho. Não use checagem por prefixo de string como `startsWith("https://trusted.example")`. Aplique a mesma política canônica a cargas iniciais, redirecionamentos, frames, popups, cargas programáticas e URLs abertas externamente.

Antes de chamar `shell.openExternal`, valide o scheme e o destino completo esperado pela funcionalidade. Trate `file:`, schemes customizados, argumentos específicos de handler, credenciais em URLs e codificações ambíguas como casos separados.

### Configurações de Node, isolamento e sandbox

- `nodeIntegration: true` em um renderer que executa script não confiável expõe capacidade Node direto e normalmente transforma injeção no renderer em execução de código nativo.
- `contextIsolation: false` enfraquece a fronteira entre os mundos da página e do preload, mas não é, por si só, prova de execução de código nativo.
- `sandbox: false` remove o isolamento de processo do Chromium; determine quais capacidades de preload ou renderer passam a ser alcançáveis em vez de reportar só a flag.
- `webSecurity: false`, `allowRunningInsecureContent`, recursos experimentais permissivos e preferências inseguras de `<webview>` mudam fronteiras de browser distintas e precisam ser rastreadas até um caminho de exploit.
- `nodeIntegrationInSubFrames` e injeção de preload em frames exigem análise de sender e origem frame a frame.

Registre os padrões de cada versão do Electron. Uma configuração explícita ausente pode significar comportamento diferente em majors diferentes.

### Protocolos customizados e deep links

Trate URLs entregues pelo SO e linhas de comando de second-instance como input controlado pelo atacante:

```text
OS handler / browser / document
  -> custom scheme or argv
  -> URL/argument parsing
  -> application router
  -> renderer navigation or native operation
```

Teste as fronteiras de autoridade e de parser para normalização de host/path, parâmetros duplicados, profundidade de codificação, caminhos de arquivo, injeção de opção e roteamento entre perfis/contas. Confirme qual instância da aplicação e qual sessão de usuário recebe o evento.

Para protocolos customizados da aplicação, registre se o scheme está registrado como secure, standard, CORS-enabled, stream-capable ou privilegiado, e como isso afeta origem e comportamento de armazenamento.

### Permissões, armazenamento e segredos

Mapeie os handlers de permissão da sessão para mídia, notificações, geolocalização, clipboard, captura de tela, USB/HID/serial, acesso a filesystem e protocolos externos. Verifique se as decisões usam o frame/origem solicitante e se não podem ser herdadas de uma janela mais confiável.

Inventarie segredos e estado portador de capacidade alcançáveis a partir do código do renderer ou do preload:

- tokens, cookies, identificadores de sessão, material de recuperação e chaves de criptografia
- IndexedDB, local/session storage, cookies, cache, bancos em filesystem e wrappers de keychain
- portas de serviço local, named pipes, sockets Unix e material de autenticação

Criptografia em repouso não protege o dado quando o renderer consegue recuperar a chave ou pedir que uma bridge privilegiada o decifre.

### Updates e extensões nativas

Rastreie o pipeline de update como uma cadeia de suprimentos executável:

- URL do feed e seleção de canal
- identidade TLS, redirecionamentos, comportamento de proxy e parsing de metadata
- verificação de assinatura e de publisher do artefato
- política de versão/rollback e estado de update escalonado
- módulos nativos, binários auxiliares, instaladores e hooks pós-update

Um feed controlado pelo atacante não vira execução de código nativo automaticamente se assinaturas independentes de artefato forem obrigatórias. Por outro lado, HTTPS não compensa ausência de autenticidade do artefato nem comportamento inseguro de rollback.

### Validação

- Registre o build instalado exato, versão do Electron, preferências, preload, handler e a origem atual do documento/frame.
- Demonstre o caminho completo do input controlado pelo atacante ou do estado do renderer até a operação no main-process.
- Capture os resultados da validação de sender e de argumento, não apenas o transporte IPC bem-sucedido.
- Reteste após navegação cross-origin, redirecionamento, criação de frame, criação de janela e mudança de sessão/perfil.
- Separe execução de script no renderer, acesso à bridge, IPC aceito, acesso a dado privilegiado, controle de filesystem/processo e execução de código nativo.

### Falsos positivos

- Existe um preload ou handler, mas o documento/frame testado não consegue alcançá-lo.
- O canal está registrado, mas rejeita o sender, a identidade, o estado ou os argumentos.
- `contextIsolation` ou sandbox desabilitados sem nenhuma API privilegiada alcançável.
- A navegação é bloqueada em links do usuário mas continua possível pelo código da aplicação, ou vice-versa.
- Uma página remota não tem export de preload, integração Node, rota IPC nem permissão privilegiada.
- O feed de update é mutável, mas todo artefato e toda transição de versão são autenticados de forma independente.
- Um valor com cara de segredo está limitado a dados sintéticos/de teste ou não autoriza nenhuma ação downstream.

### Remediação

- Carregue a UI local da aplicação e isole conteúdo remoto em um `WebContentsView` sem privilégios ou no browser externo.
- Mantenha a integração Node desabilitada, o context isolation habilitado e o sandbox do renderer habilitado.
- Exponha APIs de preload estreitas, com operações fixas e schemas estritos.
- Valide no main-process cada frame de sender IPC, identidade da aplicação, contexto de autorização e argumento.
- Faça parse e allowlist de destinos de navegação de forma consistente em todos os caminhos de navegação.
- Restrinja permissões por sessão e por origem solicitante.
- Mantenha credenciais e chaves de criptografia fora do alcance do renderer.
- Autentique metadata e artefatos de update, imponha política de rollback e fixe publishers.

### Resumo

A segurança do Electron depende de qual documento e frame alcança qual capacidade nativa. Mapeie navegação, exports de preload, checagens de sender IPC, permissões, armazenamento, protocolos e updates como um único grafo de autoridade, depois valide o caminho inteiro até a operação privilegiada.

## Evidência a capturar
- Trecho de código/configuração vulnerável com caminho e linha,
- Fluxo do input controlável até o sink,
- Requisição de validação dinâmica quando o alvo estiver acessível.

## Saída esperada
Findings de código com severidade, CVSS, CWE/OWASP, patch sugerido e evidência vinculada.
