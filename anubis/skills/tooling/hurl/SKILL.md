---
name: hurl
description: Cadeias de requisições HTTP reproduzíveis e revisáveis e asserções de resposta com Hurl para validação de segurança multi-etapa autorizada, casos de regressão vulnerável-versus-corrigido, valores capturados e oráculos semânticos de baixa taxa
license: Apache-2.0
metadata:
  author: anubis
  category: recon
---

# Playbook de regressão de segurança com Hurl

> Operação autorizada e só. O conteúdo aqui vale exclusivamente dentro do escopo e
> do RoE carregados em ``anubis.guard``. Alvo fora de escopo: encerre na hora.

## Quando usar
Quando uma prova de segurança precisa ser uma sessão HTTP ordenada, com requisições,
valores capturados e asserções que vão para code review e são reproduzidos de forma
determinística. É o caso de validação multi-etapa autorizada, regressão de patch
(comparar o build vulnerável com o corrigido), fluxos de autenticação com tokens
capturados e oráculos semânticos de baixa taxa de falso positivo. A vantagem do
Hurl sobre um script solto é que o arquivo `.hurl` é ao mesmo tempo o teste e a
evidência: qualquer pessoa relê exatamente o que foi enviado e o que foi afirmado.

Use quando a prova depende da ordem e do estado entre requisições. Para disparos
avulsos ou fuzzing bruto o Hurl não é a ferramenta: ele brilha em cadeias curtas,
revisáveis e repetíveis.

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use [Hurl](https://hurl.dev/) quando uma prova de segurança exigir uma sessão HTTP
ordenada cujas requisições, valores capturados e asserções devam ser revisados em
code review e reproduzidos. Ele atende bem fluxos de autenticação, redirects,
cookies, tokens CSRF, ciclos de vida de upload, regressão de patch e casos pareados
de diferencial semântico.

O Hurl envia exatamente o que o arquivo descreve, sem mágica. Ele não torna segura
uma requisição que muda estado. Antes de cada execução, revise escopo, métodos,
alvos e os segredos que serão capturados.

### Instalação

Prefira um binário de release oficial ou um pacote da distribuição. No macOS:

```bash
brew install hurl
hurl --version
```

As alternativas oficiais incluem os pacotes de release e `cargo install --locked hurl`;
veja [installation](https://hurl.dev/docs/installation.html). Sempre registre a
versão da ferramenta junto com os resultados, porque o comportamento de normalização
de URL e de parsing pode variar entre versões.

### Cadeia mínima

```hurl
# lab-regression.hurl
GET {{base_url}}/session
HTTP 200
[Captures]
csrf: xpath "string(//input[@name='csrf']/@value)"
[Asserts]
header "Content-Type" startsWith "text/html"

POST {{base_url}}/action
Content-Type: application/x-www-form-urlencoded
[FormParams]
csrf: {{csrf}}
operation: noop
HTTP 204
```

O Hurl mantém os cookies entre requisições do mesmo arquivo, então um header
`Cookie` explícito é desnecessário aqui: a sessão da primeira requisição segue viva
na segunda. É isso que permite modelar fluxos de login e CSRF sem remontar o estado
a cada passo.

Rode um caso revisado contra um alvo autorizado primeiro:

```bash
hurl --test --jobs 1 --connect-timeout 5s --max-time 15s \
  --variable base_url=https://lab.example lab-regression.hurl
```

As flags acima não são enfeite: `--test` liga o modo de asserção com relatório de
pass/fail, `--jobs 1` serializa a execução para não disparar requisições em paralelo
contra o alvo, e `--connect-timeout`/`--max-time` limitam o tempo por conexão e por
requisição, evitando que um alvo lento prenda a execução.

Quando credenciais forem necessárias, passe-as com `--secrets-file local-secrets.env`,
mantenha esse arquivo fora do controle de versão e evite saída verbose/debug que
possa expor headers ou corpos. Use `--variables-file` apenas para valores de
ambiente não secretos: a separação entre segredo e variável comum é o que mantém o
`.hurl` publicável.

### Projetando uma regressão de segurança

- Assegure o invariante de segurança, não apenas um status code: identidade negada,
  localização final normalizada, ausência/presença de um campo estrutural, estado
  do objeto inalterado ou resultado benigno exato. Um `HTTP 200` sozinho prova
  pouco.
- Capture apenas os valores necessários para as requisições seguintes. Não escreva
  tokens, dados pessoais ou corpos de resposta em relatórios versionados.
- Codifique um controle malformado mas não disparável ao lado do caso suspeito, para
  distinguir "o alvo é vulnerável" de "o teste está errado".
- Rode o mesmo arquivo contra os builds vulnerável e corrigido via `base_url` ou
  outras variáveis explícitas; a diferença no resultado é a prova da regressão.
- Mantenha métodos que mudam estado num arquivo de lab/staging claramente rotulado;
  prefira ações no-op, marcadores inertes e requisições de cleanup.
- Verifique cada passo de redirect quando a vulnerabilidade cruza fronteiras de
  roteamento, origem ou autenticação. Seguir redirects às cegas pode esconder
  justamente a transição relevante.
- Use canários únicos para que estado em cache ou pré-existente não gere falso
  positivo: um valor que só aquele teste poderia ter produzido.

### Estrutura da cadeia

Organize arquivos mais longos em torno das transições de capacidade:

```text
fingerprint -> establish session -> reach boundary -> prove primitive -> verify state -> cleanup
```

Em cada resposta, assegure a condição exigida pela requisição seguinte. Uma asserção
de sucesso só no final não explica qual premissa anterior falhou, e você perde tempo
depurando a cadeia inteira em vez do passo que quebrou.

Recursos úteis do Hurl incluem:

- captures a partir de headers, cookies, JSONPath, XPath e consultas regex
- asserções sobre status, headers, corpo, JSON/XML, redirects e timing
- opções e variáveis locais da requisição
- `--test` mais relatórios em JSON, JUnit, TAP ou HTML

Consulte o [Hurl manual](https://hurl.dev/docs/manual.html) para a sintaxe
específica da versão em vez de adivinhar uma opção. Quando precisar de um relatório
anexável, `--report-html <dir>` e `--report-junit <file>` geram artefatos prontos,
desde que redigidos (veja as regras abaixo).

### Regras de segurança

- Use um `base_url` explícito; nunca derive o destino de dados de resposta não
  confiáveis sem validar scheme, host e porta. Destino controlado pela resposta é
  rota para SSRF acidental fora do escopo.
- Revise requisições POST/PUT/PATCH/DELETE e os efeitos colaterais do lado do
  servidor antes do replay.
- Defina timeouts e retries limitados para o alvo; não transforme polling em loop de
  brute-force sem limite. O par `--max-time` com `--retry` controlado evita isso.
- Não use o Hurl para casos de parser/smuggling HTTP bruto quando a stack HTTP dele
  normaliza os bytes em teste; para isso use um harness bruto apropriado em lab
  isolado.
- Use `--path-as-is` quando segmentos literais de path `/../` ou `/./` forem o
  comportamento em teste; sem isso o tratamento de URL por baixo do Hurl pode
  normalizá-los e mascarar a vulnerabilidade.
- Redija os relatórios. Artefatos HTML/JSON/JUnit podem conter URLs de requisição,
  headers, variáveis capturadas e trechos de resposta.
- Mantenha o material de autenticação em armazenamento local de segredos e use
  contas de teste dedicadas, com privilégio mínimo, nunca credenciais de produção
  reais.

### Entregável de validação

1. arquivo `.hurl` revisado, com alvo parametrizado por variável e sem segredos embutidos
2. descrições dos ambientes vulnerável, corrigido e de controle negativo
3. asserção em cada transição de capacidade
4. resultados determinísticos com versão da ferramenta e timestamps
5. efeitos colaterais, cleanup e checagem de estado residual
6. relatório redigido, adequado para compartilhamento

## Evidência a capturar
- Saída bruta da ferramenta com o comando exato que a gerou,
- Timestamp e versão da ferramenta,
- Assets descobertos registrados no ``asset_graph``.

## Saída esperada
Inventário de assets no grafo (hosts, serviços, endpoints, parâmetros) e hipóteses priorizadas por exposição.
