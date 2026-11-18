---
name: hurl
description: Cadeias de requisições HTTP reproduzíveis e revisáveis e asserções de resposta com Hurl para validação de segurança multi-etapa autorizada, casos de regressão vulnerável-versus-corrigido, valores capturados e oráculos semânticos de baixa taxa
license: Apache-2.0
metadata:
  author: anubis
  category: recon
  origin: strix-agents/tooling/hurl.md
---

# Playbook de regressão de segurança com Hurl

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Cadeias de requisições HTTP reproduzíveis e revisáveis e asserções de resposta
com Hurl para validação de segurança multi-etapa autorizada, casos de regressão
vulnerável-versus-corrigido, valores capturados e oráculos semânticos de baixa
taxa

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Use [Hurl](https://hurl.dev/) quando uma prova de segurança exigir uma sessão HTTP
ordenada cujas requisições, valores capturados e asserções devam ser revisados em
code review e reproduzidos. Ele serve bem para fluxos de autenticação, redirects,
cookies, tokens CSRF, ciclos de vida de upload, regressão de patch e casos
pareados de diferencial semântico.

O Hurl envia exatamente o que o arquivo descreve. Ele não torna segura uma
requisição que muda estado. Revise escopo, métodos, alvos e segredos capturados
antes de cada execução.

### Instalação

Prefira um binário de release oficial ou um pacote. No macOS:

```bash
brew install hurl
hurl --version
```

As alternativas oficiais incluem pacotes de release e `cargo install --locked hurl`; veja [installation](https://hurl.dev/docs/installation.html). Registre a versão da ferramenta junto com os resultados.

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

O Hurl mantém os cookies entre requisições do mesmo arquivo, então um header `Cookie` explícito é desnecessário aqui.

Rode um caso revisado contra um alvo autorizado primeiro:

```bash
hurl --test --jobs 1 --connect-timeout 5s --max-time 15s \
  --variable base_url=https://lab.example lab-regression.hurl
```

Quando credenciais forem necessárias, passe-as com `--secrets-file local-secrets.env`, mantenha esse arquivo fora do controle de versão e evite saída verbose/debug que possa expor headers ou corpos. Use `--variables-file` apenas para valores de ambiente não secretos.

### Projetando uma regressão de segurança

- Assegure o invariante de segurança, não apenas um status code: identidade negada, localização final normalizada, ausência/presença de um campo estrutural, estado do objeto inalterado ou resultado benigno exato.
- Capture apenas os valores necessários para as requisições seguintes. Não escreva tokens, dados pessoais ou corpos de resposta em relatórios versionados.
- Codifique um controle malformado mas não disparável ao lado do caso suspeito.
- Rode o mesmo arquivo contra builds vulnerável e corrigido por meio de `base_url` ou outras variáveis explícitas.
- Mantenha métodos que mudam estado em um arquivo de lab/staging claramente rotulado; prefira ações no-op, marcadores inertes e requisições de cleanup.
- Verifique cada passo de redirect quando a vulnerabilidade cruza fronteiras de roteamento, origem ou autenticação. Seguir redirects às cegas pode esconder a transição relevante.
- Use canários únicos para que estado em cache ou pré-existente não gere falso positivo.

### Estrutura da cadeia

Organize arquivos mais longos em torno das transições de capacidade:

```text
fingerprint -> establish session -> reach boundary -> prove primitive -> verify state -> cleanup
```

Em cada resposta, assegure a condição exigida pela requisição seguinte. Uma asserção de sucesso no final não explica qual premissa anterior falhou.

Recursos úteis do Hurl incluem:

- captures a partir de headers, cookies, JSONPath, XPath e consultas regex
- asserções sobre status, headers, corpo, JSON/XML, redirects e timing
- opções e variáveis locais da requisição
- `--test` mais relatórios JSON, JUnit, TAP ou HTML

Consulte o [Hurl manual](https://hurl.dev/docs/manual.html) para a sintaxe específica da versão em vez de adivinhar uma opção.

### Regras de segurança

- Use um `base_url` explícito; nunca derive o destino de dados de resposta não confiáveis sem validar scheme, host e porta.
- Revise requisições POST/PUT/PATCH/DELETE e efeitos colaterais do lado do servidor antes do replay.
- Defina timeouts e retries limitados para o alvo; não use polling como loop de brute-force sem limite.
- Não use o Hurl para casos de parser/smuggling HTTP bruto quando a stack HTTP dele normaliza os bytes em teste; use um harness bruto apropriado em lab isolado.
- Use `--path-as-is` quando segmentos literais de path `/../` ou `/./` forem o comportamento em teste; caso contrário, o tratamento de URL por baixo do Hurl pode normalizá-los.
- Redija os relatórios. Artefatos HTML/JSON/JUnit podem conter URLs de requisição, headers, variáveis capturadas e trechos de resposta.
- Mantenha o material de autenticação em armazenamento local de segredos e use contas de teste dedicadas com privilégio mínimo.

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
