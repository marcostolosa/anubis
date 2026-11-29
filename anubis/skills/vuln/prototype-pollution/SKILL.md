---
name: prototype-pollution
description: Deteccao de prototype pollution no cliente e no servidor, dos merges inseguros de objeto em JavaScript ate cadeias de gadget que viram RCE em Node.js, com variacoes para furar filtros de chave
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Prototype Pollution

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Sempre que a aplicacao copiar chaves vindas do usuario para dentro de um objeto JavaScript sem filtrar `__proto__`, `constructor` e `prototype`. Isso vale tanto no navegador quanto em Node.js. O sinal mais forte e qualquer rotina de merge recursivo, extend ou defaults alimentada com dado controlado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidencia de pe quando houver trafego HTTP.
- Perfil de ruido e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
A ideia e simples: se voce consegue escrever numa propriedade do prototipo compartilhado (`Object.prototype` em geral), todo objeto criado depois herda aquele valor. Dai saem bypass de logica, DoS e, em Node, execucao de codigo por gadget. O caminho de teste e sempre o mesmo: ache onde o input e mesclado, injete um marcador neutro, confirme que ele poluiu o prototipo e so entao suba para impacto real.

### Onde procurar

Runtimes e parsers:
- JavaScript/TypeScript, no browser e no Node.
- Parsers de JSON que nao descartam `__proto__`/`constructor`/`prototype`.
- Engines de template server-side e utilitarios que fundem configuracao.

Canais de entrada: corpo JSON, query string, campos multipart, objetos aninhados em URL (`__proto__[key]=value`), mensagens WebSocket, variaveis GraphQL e imports de arquivo (JSON, YAML).

Codigo tipicamente vulneravel: `lodash.merge`/`defaultsDeep`, `jQuery.extend`, loops caseiros em cima de `Object.assign`, parsers como `qs` e `body-parser` com objeto aninhado, alem de hidratacao de estado e merge de config de SDKs.

### Poluicao no cliente

Depois de poluir, os efeitos vem de gadgets: uma checagem que le `user.isAdmin` passa a enxergar `true`, uma propriedade poluida cai num sink de DOM (`innerHTML`, `document.write`, loader de script) e vira XSS, ou a app passa a ler defaults envenenados para sessao/cookie.

Formatos para injetar:
```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"isAdmin": true}}}
```
Em query no estilo `qs`:
```
?__proto__[isAdmin]=true
?constructor[prototype][isAdmin]=true
```

A referencia de ouro para transformar poluicao em DOM-XSS concreto e o repositorio BlackFan `client-side-prototype-pollution`: ele cataloga, por biblioteca (jQuery, Popper, Wistia e outras), qual chave poluida cai em qual sink.

### Poluicao no servidor (Node.js)

Sinks frequentes: `lodash.merge`/`defaultsDeep`, `deep-extend`, `merge-options`, parsers de query do Express que aceitam objeto aninhado, `YAML.load` (nao o `safeLoad`) com chaves de prototipo, e qualquer `JSON.parse` seguido de merge num objeto que nao tem prototipo nulo.

Para RCE, polua chaves que algum consumidor downstream le ao montar comando, template ou require:
```json
{"__proto__": {"shell": "/proc/self/exe", "argv0": "node", "NODE_OPTIONS": "--require /tmp/evil.js"}}
{"__proto__": {"outputFunctionName": "x;process.mainModule.require('child_process').execSync('id')//"}}
```
Quais gadgets existem depende da versao exata dos pacotes. Em teste white-box, enumere `node_modules` e so declare RCE depois de casar a chave poluida com um sink real na arvore de dependencia (ejs/pug `outputFunctionName`, `child_process` com `shell`/`NODE_OPTIONS`). Nao existe ferramenta de um clique confiavel para caca de gadget no servidor.

### Passando por filtros

Se a app tenta limpar a chave, varie a forma:
- Troque `__proto__` por `constructor.prototype` (ou vice-versa) quando so uma e filtrada.
- Notacao de array: `__proto__[0]`, `[].__proto__.key`.
- Normalizacao Unicode e underscores fullwidth que viram `__proto__` depois de normalizados.
- Chaves com `$` ou `.` aceitas por alguns parsers (se sobrepoe a operadores estilo MongoDB; ver a skill de nosql).
- Troca de content-type (JSON vs form-urlencoded vs multipart) para atingir parsers diferentes.
- Divida a poluicao entre parametros mesclados em sequencia, ou use poluicao de segunda ordem: armazene o payload e deixe um job de background disparar o merge.
- Contra prototipos congelados, verifique se a instancia foi selada mas o prototipo nao, ou se objetos criados apos o merge ainda herdam o valor.

### Ferramental

A deteccao e basicamente os formatos acima mais dois auxiliares leves ja no sandbox:
- **ppfuzz** (dwisiswant0): fuzzer rapido de poluicao client-side, binario Rust unico, bom para disparar os formatos de URL/parametro em lote: `ppfuzz -l urls.txt`.
- **nuclei**: tem templates de triagem rapida: `nuclei -u https://target -tags prototype-pollution`.

### Metodologia

1. Liste os pontos de merge (extend/merge/defaults/deep copy sobre input do usuario).
2. Injete um canary unico e inofensivo, por exemplo `{"__proto__": {"pollutionCanary_<rand>": "yes"}}`, e confirme a poluicao por mudanca de comportamento, erro ou request seguinte que leia estado compartilhado. Nunca pule essa confirmacao antes de tentar gadget.
3. Repita com `constructor.prototype` e com notacao de colchetes aninhada.
4. Rode o mesmo endpoint por canais diferentes (JSON, query, multipart, WebSocket).
5. No servidor, mapeie as chaves poluidas contra os sinks das dependencias; confirme a versao do pacote antes de afirmar RCE.
6. No cliente, veja se a propriedade poluida afeta roteamento, UI de autenticacao ou sink de DOM.

### Validacao

Um finding so fecha com: uma propriedade no prototipo afetando o comportamento de objetos nao relacionados; impacto de seguranca demonstrado (bypass de auth, XSS ou execucao de comando) com PoC minimo; prova de que a poluicao persiste entre requests (servidor) ou pela vida da pagina (cliente); e a funcao de merge exata mais o caminho de entrada (parametro, content-type) documentados.

### Falsos positivos

- O parser remove `__proto__` antes do merge e o marcador nunca aparece no prototipo.
- A app usa `Object.create(null)` para todos os objetos de opcao.
- A chave poluida aparece ecoada no JSON mas nunca e mesclada no grafo de objetos.
- Poluicao client-side bloqueada por prototipos congelados em bibliotecas endurecidas (sem mudanca de comportamento observavel).
- WAF bloqueia o payload e tambem as codificacoes alternativas, de forma consistente.

### Impacto

Bypass de autenticacao e autorizacao por flags poluidas, DOM-XSS e comprometimento de sessao no browser, RCE em Node por cadeias de gadget conhecidas, e DoS ao poluir propriedades amplamente lidas.

## Evidência a capturar
- Requisicao e resposta HTTP verbatim (par request/response do proxy),
- PoC minimo executavel e os passos exatos de reproducao,
- Resultado observado que prova o impacto (dado vazado, execucao, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificacao OWASP e evidencia vinculada.
