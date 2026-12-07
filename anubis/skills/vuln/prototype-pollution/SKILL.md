---
name: prototype-pollution
description: Detecção de prototype pollution no cliente e no servidor, dos merges inseguros de objeto em JavaScript até as cadeias de gadget que viram RCE em Node.js, com variações para furar filtros de chave
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Prototype Pollution

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo não está no escopo, pare.

## Quando usar
Use sempre que a aplicação copia chaves vindas do usuário para dentro de um objeto JavaScript
sem filtrar `__proto__`, `constructor` e `prototype`. Vale no navegador e vale no Node.js. O
sinal mais forte que você pode caçar é qualquer rotina de merge recursivo, extend ou aplicação
de defaults alimentada com dado controlado: é ali que a chave especial escapa para o protótipo
compartilhado.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo tem que estar
  in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``). Poluir propriedade
  muito lida pode derrubar a aplicação inteira (DoS): no servidor, saiba que cada request
  seguinte pode herdar o valor poluído, então prefira um canary neutro na fase de prova e evite
  poluir chave de uso geral sem necessidade.

## Procedimento
A ideia por trás é direta: se você consegue escrever numa propriedade do protótipo compartilhado
(`Object.prototype`, na maioria dos casos), todo objeto criado depois daquele momento passa a
herdar o seu valor por default. Daí saem bypass de lógica, DoS e, no Node, execução de código via
gadget. O caminho de teste é sempre o mesmo, não pule etapa: ache onde o input é mesclado, injete
um marcador neutro, confirme que ele de fato poluiu o protótipo, e só então suba para impacto
real. Declarar RCE antes de confirmar a poluição é o erro clássico que gera falso positivo.

### Onde procurar

Runtimes e parsers:
- JavaScript e TypeScript, tanto no browser quanto no Node.
- Parser de JSON que não descarta `__proto__`/`constructor`/`prototype` ao hidratar objeto.
- Engine de template server-side e utilitário que funde configuração.

Canais de entrada: corpo JSON, query string, campo multipart, objeto aninhado em URL
(`__proto__[key]=value`), mensagem WebSocket, variável GraphQL e import de arquivo (JSON, YAML,
TOML). Qualquer parser que reconstrói objeto aninhado a partir de string é candidato.

Código tipicamente vulnerável: `lodash.merge`/`lodash.defaultsDeep`/`lodash.set`,
`jQuery.extend(true, ...)`, loop caseiro em cima de `Object.assign` que recorre em objeto
aninhado, parser como `qs` e `body-parser` com objeto aninhado ligado, além de hidratação de
estado e merge de config de SDK. Versão importa: muitas dessas libs já patcharam, então em
white-box confira a versão exata no lockfile antes de apostar.

### Poluição no cliente

Depois de poluir, o efeito vem do gadget: uma checagem que lê `user.isAdmin` passa a enxergar
`true` porque o objeto herda a flag poluída, uma propriedade poluída cai num sink de DOM
(`innerHTML`, `document.write`, `src` de loader de script, `setAttribute`) e vira XSS, ou a
aplicação passa a ler default envenenado para sessão, cookie ou configuração de requisição (por
exemplo, poluir `headers` ou `url` de um cliente HTTP do front).

Formatos para injetar:
```json
{"__proto__": {"isAdmin": true}}
{"constructor": {"prototype": {"isAdmin": true}}}
```
Em query no estilo `qs`:
```
?__proto__[isAdmin]=true
?constructor[prototype][isAdmin]=true
?__proto__.isAdmin=true
```

A referência de ouro para transformar poluição em DOM-XSS concreto é o repositório BlackFan
`client-side-prototype-pollution`: ele cataloga, por biblioteca (jQuery, Popper, Wistia, Google
reCAPTCHA e outras), qual chave poluída cai em qual sink. Em vez de adivinhar o gadget, identifique
a lib carregada na página e vá direto ao gadget documentado dela. No browser, teste a poluição no
console com `Object.prototype.polluted` depois de disparar o payload: se aparece, poluiu.

### Poluição no servidor (Node.js)

Sinks frequentes: `lodash.merge`/`defaultsDeep`, `deep-extend`, `merge-options`, o parser de query
do Express que aceita objeto aninhado, `YAML.load` (não o `safeLoad`) com chave de protótipo, e
qualquer `JSON.parse` seguido de merge num objeto que não foi criado com protótipo nulo.

Para RCE, polua chaves que algum consumidor downstream lê ao montar comando, template ou require:
```json
{"__proto__": {"shell": "/proc/self/exe", "argv0": "node", "NODE_OPTIONS": "--require /tmp/evil.js"}}
{"__proto__": {"outputFunctionName": "x;process.mainModule.require('child_process').execSync('id')//"}}
{"__proto__": {"env": {"EVIL": "..."}, "stdio": [0,1,2]}}
```
A primeira cadeia explora `child_process.spawn`/`fork` lendo `shell`/`argv0`/`NODE_OPTIONS`
herdados do protótipo quando o options object não traz essas chaves explícitas. A segunda explora
o `outputFunctionName` de engines como EJS e Pug, que concatena o valor dentro da função compilada
do template e executa. Quais gadgets existem depende da versão exata dos pacotes: em teste
white-box, enumere `node_modules`, confirme versão no lockfile, e só declare RCE depois de casar a
chave poluída com um sink real na árvore de dependência (EJS/Pug `outputFunctionName`,
`child_process` lendo `shell`/`NODE_OPTIONS`). Não existe ferramenta de um clique confiável para
caça de gadget no servidor; é trabalho de mapear chave poluída contra leitura downstream.

### Passando por filtros

Se a aplicação tenta limpar a chave, varie a forma de escrevê-la:
- Troque `__proto__` por `constructor.prototype` (ou o contrário) quando só uma das duas é
  filtrada.
- Notação de array e de colchete: `__proto__[0]`, `[].__proto__.key`, `constructor[prototype][x]`.
- Normalização Unicode e underscore fullwidth que colapsam em `__proto__` depois de normalizados
  pelo parser.
- Chave com `$` ou `.` aceita por alguns parsers (sobrepõe operador estilo MongoDB; ver a skill
  de nosql-injection, que às vezes é o mesmo bug por outro ângulo).
- Troca de content-type (JSON contra form-urlencoded contra multipart) para atingir parsers
  diferentes no mesmo endpoint, já que cada um sanitiza de um jeito.
- Divida a poluição entre parâmetros mesclados em sequência, ou use poluição de segunda ordem:
  armazene o payload e deixe um job de background disparar o merge mais tarde, longe do filtro de
  entrada.
- Contra protótipo congelado, verifique se a instância foi selada mas o protótipo não, ou se
  objetos criados *depois* do merge ainda herdam o valor (o freeze pode ter vindo tarde demais).

### Ferramental

A detecção é basicamente os formatos acima mais dois auxiliares leves que já ficam no sandbox:
- **ppfuzz** (dwisiswant0): fuzzer rápido de poluição client-side, binário Rust único, bom para
  disparar os formatos de URL e de parâmetro em lote: `ppfuzz -l urls.txt`.
- **nuclei**: tem template de triagem rápida: `nuclei -u https://target -tags prototype-pollution`.

Use os dois como varredura inicial, nunca como prova: ambos sinalizam candidato, a confirmação do
canary e do gadget continua manual.

### Metodologia

1. Liste os pontos de merge (extend, merge, defaults, deep copy sobre input do usuário).
2. Injete um canary único e inofensivo, por exemplo `{"__proto__": {"pollutionCanary_<rand>":
   "yes"}}`, e confirme a poluição por mudança de comportamento, erro novo ou request seguinte que
   leia estado compartilhado. Nunca pule essa confirmação antes de tentar gadget.
3. Repita com `constructor.prototype` e com notação de colchete aninhada.
4. Rode o mesmo endpoint por canais diferentes (JSON, query, multipart, WebSocket).
5. No servidor, mapeie as chaves poluídas contra os sinks das dependências; confirme a versão do
   pacote antes de afirmar RCE.
6. No cliente, veja se a propriedade poluída afeta roteamento, UI de autenticação ou sink de DOM.

### Validação

Um finding só fecha com: uma propriedade no protótipo afetando o comportamento de objetos não
relacionados (a prova de que poluiu o protótipo compartilhado, não só um objeto local); impacto de
segurança demonstrado (bypass de auth, XSS ou execução de comando) com PoC mínimo; prova de que a
poluição persiste entre requests (no servidor) ou pela vida da página (no cliente); e a função de
merge exata mais o caminho de entrada (parâmetro, content-type) documentados. Sem o canary
confirmado, não há finding; há suspeita.

### Falsos positivos

- O parser remove `__proto__` antes do merge e o marcador nunca aparece no protótipo.
- A aplicação usa `Object.create(null)` para todos os objetos de opção (protótipo nulo, nada a
  herdar).
- A chave poluída aparece ecoada no JSON de resposta mas nunca é mesclada no grafo de objetos
  (reflexo não é poluição).
- Poluição client-side bloqueada por protótipo congelado em biblioteca endurecida, sem nenhuma
  mudança de comportamento observável.
- WAF bloqueia o payload e também todas as codificações alternativas, de forma consistente.

### Impacto

Bypass de autenticação e autorização por flag poluída, DOM-XSS e comprometimento de sessão no
browser, RCE no Node por cadeia de gadget conhecida, e DoS ao poluir propriedade amplamente lida
(que pode travar a aplicação para todos os usuários, por isso cuidado na fase de teste).

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass), incluindo a prova do
  canary herdado por objeto não relacionado.

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação
OWASP e evidência vinculada.
