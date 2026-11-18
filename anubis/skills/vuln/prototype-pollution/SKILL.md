---
name: prototype-pollution
description: Teste de prototype pollution no cliente e no servidor cobrindo bugs de merge de objetos JavaScript, cadeias de RCE em Node.js e bypasses de filtro
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/prototype_pollution.md
---

# Prototype Pollution

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de prototype pollution no cliente e no servidor cobrindo bugs de merge de objetos JavaScript, cadeias de RCE em Node.js e bypasses de filtro

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Prototype pollution corrompe protótipos de objetos compartilhados (`Object.prototype`, `Array.prototype`, etc.), levando a bypass de lógica da aplicação, negação de serviço e - em Node.js - execução remota de código via cadeias de gadget. Teste em qualquer ponto onde entrada do usuário é mesclada em objetos sem filtragem segura de chaves.

### Superfície de ataque

**Linguagens e runtimes**
- JavaScript/TypeScript (navegador e Node.js)
- Parsers JSON que preservam chaves `__proto__`, `constructor`, `prototype`
- Template engines server-side e utilitários de merge de configuração

**Vetores de entrada**
- Bodies JSON, query strings, campos de formulário multipart
- Objetos aninhados URL-encoded (`__proto__[key]=value`)
- Mensagens WebSocket, variáveis GraphQL, formatos de importação de arquivo (JSON, YAML)

**Padrões vulneráveis**
- Deep merge/extend: `lodash.merge`, `jQuery.extend`, loops customizados de `Object.assign`
- Parsers de query: `qs`, `body-parser` com suporte a objeto aninhado
- Roteamento client-side, hidratação de estado, merges de configuração de SDK de analytics

### Vulnerabilidades principais

#### Prototype pollution no cliente

**Efeitos de gadget**
- Bypass de checagem de autorização que lê `user.isAdmin` quando poluído no protótipo
- DOM XSS via propriedades poluídas consumidas por `innerHTML`, `document.write`, loaders de script
- Manipulação de cookie/sessão se a app lê configuração de defaults poluídos

**Formatos de payload**
```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"isAdmin": true}}}
{"__proto__.polluted": "yes"}
```

**URL-encoded (estilo qs)**
```
?__proto__[isAdmin]=true
?constructor[prototype][isAdmin]=true
```

#### Prototype pollution no servidor (Node.js)

**Sinks comuns**
- `lodash.merge`, `lodash.defaultsDeep`, `deep-extend`, `merge-options`
- Parsers de Express/query que aceitam objetos aninhados
- YAML `load()` (não `safeLoad`) com chaves de protótipo
- JSON.parse → merge em objeto existente sem protótipo nulo

**Cadeias de gadget para RCE (Node.js)**
Polua propriedades consumidas por child_process, template engines ou caminhos de require:
```json
{"__proto__": {"shell": "/proc/self/exe", "argv0": "node", "NODE_OPTIONS": "--require /tmp/evil.js"}}
{"__proto__": {"outputFunctionName": "x;process.mainModule.require('child_process').execSync('id')//"}}
```

A disponibilidade dos gadgets depende das versões dos pacotes - enumere `node_modules` em varreduras white-box.

#### Bypasses de filtro

**Bypasses de sanitização de chave**
- Normalização Unicode: variantes de `__proto__`, underscores fullwidth
- Formas aninhadas: `constructor.prototype` em vez de `__proto__`
- Poluição de array: `__proto__[0]`, `[].__proto__`
- Chaves JSON `$` ou `.` em alguns parsers (operadores estilo MongoDB se sobrepõem - ver skill nosql_injection)

**Brechas de Freeze/Seal**
- Poluição antes de `Object.freeze` na instância mas não no protótipo
- Poluição afetando objetos recém-criados após o merge

### Metodologia de teste

1. **Identifique pontos de merge** - procure extend/merge/defaults/deep copy sobre objetos controlados pelo usuário
2. **Probe de base** - injete um marcador de poluição inofensivo:
   ```json
   {"__proto__": {"pollutionCanary": "yes"}}
   ```
   Verifique pelo comportamento da resposta, mensagens de erro ou requisição seguinte que leia estado compartilhado
3. **Variantes de formato** - teste `__proto__`, `constructor.prototype`, notação de colchetes aninhada
4. **Matriz de canais** - body JSON, query string, multipart, WebSocket para o mesmo endpoint
5. **Caça a gadgets (Node.js)** - mapeie chaves poluídas para sinks na árvore de dependências (ejs, pug, handlebars, wrappers de child_process)
6. **Client-side** - verifique se propriedades poluídas afetam roteamento, UI de autenticação ou sinks de DOM

### Validação

1. Demonstre uma propriedade em `Object.prototype` (ou protótipo relevante) afetando o comportamento de objetos não relacionados
2. Mostre impacto de segurança: bypass de autenticação, execução de XSS ou execução de comando no servidor com PoC mínimo
3. Prove que a poluição persiste entre requisições (servidor) ou durante o tempo de vida da página (cliente), conforme o caso
4. Documente a função de merge exata e o caminho de entrada (nome do parâmetro, content-type)
5. Confirme a correção: objetos com protótipo nulo, `Object.create(null)` ou blocklists de chave em `__proto__`/`constructor`/`prototype`

### Falsos positivos

- O parser remove `__proto__` antes do merge - a propriedade marcadora nunca aparece no protótipo
- O framework usa `Object.create(null)` para objetos de opções em todo lugar
- Chave poluída visível no eco do JSON mas nunca mesclada no grafo de objetos
- Poluição client-side bloqueada por protótipos congelados em bibliotecas modernas endurecidas (verifique se não há mudança de comportamento)
- WAF bloqueia o payload mas a codificação alternativa também é bloqueada de forma consistente

### Métodos de bypass

- Troque de `__proto__` para `constructor[prototype]` quando só um deles é filtrado
- Use notação de array: `__proto__[key]`, `[].__proto__.key`
- Troca de content-type: JSON vs `application/x-www-form-urlencoded` vs multipart
- Divida a poluição entre vários parâmetros mesclados em sequência
- Poluição de segunda ordem: armazene o payload, dispare o merge em job de background ou pipeline de exportação

### Impacto

- Bypass de autenticação/autorização via checagens de flag poluídas
- DOM XSS e comprometimento de sessão em navegadores
- Execução remota de código em Node.js por cadeias de gadget conhecidas
- Negação de serviço poluindo propriedades de protótipo amplamente lidas

### Dicas de especialista

1. Sempre confirme a poluição com uma chave canary única (`pollutionCanary_<random>`) antes de tentar gadgets de RCE
2. Em varreduras white-box, faça grep por `merge`, `extend`, `defaultsDeep`, `assign` com entrada do usuário
3. Cheque tanto o parsing da requisição quanto merges de configuração de template de resposta (segunda ordem)
4. Cadeias de gadget em Node dependem da versão - confirme a versão do pacote antes de declarar RCE
5. Combine com template injection client-side se chaves poluídas fluem para configuração de renderização

### Ferramental

A detecção é basicamente sobre formatos de payload (acima) mais alguns auxiliares leves. O sandbox tem `go` e `nuclei`; o `ppfuzz` é um binário estático único.

- **ppfuzz** (dwisiswant0) - fuzzer rápido de prototype pollution client-side (Rust, binário único); bom para disparar os formatos de URL/parametro em muitos endpoints: `ppfuzz -l urls.txt`
- **nuclei** (pré-instalado) - tem templates de prototype pollution para triagem rápida: `nuclei -u https://target -tags prototype-pollution`
- **BlackFan `client-side-prototype-pollution`** - não é ferramenta, é a **referência canônica de gadgets**: mapeia chaves poluídas para sinks concretos de DOM-XSS por biblioteca (jQuery, Popper, Wistia, etc.). Use para transformar uma poluição confirmada em impacto real.

Para caça de gadgets no servidor não existe ferramenta confiável de um clique - enumere `node_modules` no escopo white-box e case as chaves poluídas com os sinks (`ejs`/`pug` `outputFunctionName`, `child_process` `shell`/`NODE_OPTIONS`) conforme coberto acima.

### Resumo

Qualquer merge recursivo inseguro de chaves controladas pelo usuário é candidato a prototype pollution. Bloqueie as chaves `__proto__`, `constructor` e `prototype`, use objetos com protótipo nulo e valide o impacto com prova comportamental - não apenas com chaves refletidas.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
