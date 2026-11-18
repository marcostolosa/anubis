---
name: header-injection
description: Teste de injeção de header HTTP cobrindo CRLF / response splitting, envenenamento de cache, confusão de Host header, fixação de cookie e smuggling de headers de proxy / forwarding
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/header_injection.md
---

# HTTP Header Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de injeção de header HTTP cobrindo CRLF / response splitting, envenenamento de cache, confusão de Host header, fixação de cookie e smuggling de headers de proxy / forwarding

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
Injeção de header transforma entrada do usuário em controle de protocolo: response splitting, envenenamento de cache, fixação de sessão, bypass de autenticação e request smuggling todos remontam a um valor de header controlado pelo servidor que não foi normalizado. O bug costuma morar nas camadas intermediárias - frameworks que copiam um valor da requisição para um header de resposta, proxies que confiam em headers de forwarding, caches chaveados em algo que o atacante influencia. Trate qualquer valor controlado pelo usuário que chegue a um header como equivalente a execução de código até prova em contrário.

### Superfície de ataque

**Formatos de entrada que chegam a headers**
- Valores de query/body/path ecoados em `Set-Cookie`, `Location`, `Content-Type`, `Content-Disposition`, `Link`, `X-*` customizados
- Headers de requisição reemitidos em respostas (Referer, User-Agent, X-Forwarded-*, IDs de correlação customizados)
- Fluxos de webhook / callback em que o servidor monta requisições de saída com URLs fornecidas pelo usuário (Host, Referer)
- Headers de e-mail de saída (To/From/Subject) preenchidos com entrada do usuário

**Padrões de código que habilitam a injeção**
- Concatenação direta de entrada do usuário em valores de header sem remover CR/LF
- Frameworks que aceitam valores de header como string e serializam verbatim (sem normalização)
- Cadeias de proxy que confiam em `X-Forwarded-*` / `Forwarded` / `X-Real-IP` definidos por um upstream que qualquer um pode forjar
- `X-HTTP-Method-Override` e headers similares de redefinição de método respeitados depois das camadas de autenticação

**Transportes e camadas de parser**
- HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 cada um faz o parse de framing de forma diferente
- CDN / proxy reverso → servidor de aplicação (onde cada lado pode discordar sobre o framing)
- Fronteiras de chunked transfer encoding e delimitadores de multipart/form-data

### Alvos de alto valor

- Fluxos de redefinição de senha e recuperação de conta (o Host header define o link enviado ao usuário)
- Endpoints de redirect de OAuth / SSO (ecos de `Location`, `redirect_uri`)
- Gateways de autenticação que confiam em `X-Forwarded-For` / `X-Real-IP` para allowlists de IP ou rate limits
- Caches de CDN / WAF (envenenar um cache público com uma resposta por usuário)
- Roteamento multi-tenant chaveado por Host ou `X-Tenant-Id`
- Endpoints de download de arquivo (`Content-Disposition` com filename derivado de entrada do usuário)
- Sistemas de notificação / e-mail de saída onde a entrada do usuário cai no header da mensagem

### Reconhecimento

#### Inventário de headers

- Enumere todo header de resposta que varia com a entrada - alterne valores de query / body / cookie e faça diff de `Set-Cookie`, `Location`, `Content-Type`, `Content-Disposition`, `ETag`, `Vary`, `X-*` customizados
- Para cada header variável, identifique o campo de origem (controlado pelo usuário vs. derivado do servidor)
- Procure headers de requisição refletidos nas respostas (Referer em páginas de erro, User-Agent em IDs de correlação, X-Forwarded-Host ecoado de volta)

#### Variantes de CR/LF e whitespace

- LF puro (`%0a`), CR puro (`%0d`), CRLF (`%0d%0a`)
- Dupla codificação (`%250d%250a`) para WAFs que decodificam uma vez só
- UTF-8 overlong de CR/LF (`%c0%8d`, `%c0%8a`) - inválido pela spec mas aceito por alguns parsers
- Separadores Unicode de linha/parágrafo (`%e2%80%a8` U+2028, `%e2%80%a9` U+2029) - às vezes convertidos para LF por intermediários
- Tab (`%09`) - a RFC 7230 permite tabs em valores de campo, útil para escapar de filtros simples de `\s+`
- Byte nulo (`%00`) - pode truncar o valor do header em alguns parsers

#### Fingerprint de parser e servidor

- `Server`, `Via`, `X-Powered-By`, `X-AspNet-Version`, `X-Served-By`, `CF-Ray`, `X-Amzn-RequestId` revelam a stack
- `Vary`, `Age`, `X-Cache`, `CF-Cache-Status` revelam a camada de cache e a composição da chave
- Mesmo payload em HTTP/1.1 vs HTTP/2 vs chunked - compare status, headers e tamanho do body para mapear diferenças de parsing
- Compare a precedência de `Host` e `X-Forwarded-Host`: envie os dois com valores diferentes e observe qual vence em redirects, links e entradas de log

### Vulnerabilidades principais

#### Response splitting e smuggling via CRLF

Injete `\r\n\r\n` para terminar a resposta atual e prefixar uma segunda resposta controlada pelo atacante. O cache ou o proxy a jusante pode chavear pela primeira resposta e servir a segunda a outros usuários.

```
GET /redirect?to=foo%0d%0aSet-Cookie:%20admin=1%0d%0a%0d%0a<html>poisoned</html> HTTP/1.1
```

Request smuggling é a mesma primitiva na camada de requisição: injetar um header que faz o proxy e o back-end discordarem sobre o framing da mensagem - mais comumente `Content-Length` e `Transfer-Encoding` conflitantes, ou dois headers `Content-Length` com valores diferentes. O back-end lê uma requisição, o front-end lê outra; os bytes que sobram viram uma requisição smuggled anexada antes da conexão da próxima vítima.

#### Envenenamento de cache

- **Entrada fora da chave → resposta chaveada**: entrada que influencia o body da resposta mas não a chave do cache (um `X-Forwarded-Host` ecoado em um link, um parâmetro de query fora da chave refletido no HTML)
- **Manipulação de `Vary`**: injete um header `Vary` para fragmentar demais o cache (com sabor de DoS) ou de menos (servir conteúdo entre usuários)
- **Envenenamento de `X-Forwarded-Proto` / `X-Forwarded-Host`**: o back-end usa esses valores para montar URLs canônicas na resposta; a CDN cacheia a resposta com links controlados pelo atacante
- **Injeção de `Cache-Control`**: troque `private` por `public` (ou vice-versa) para mudar a elegibilidade de cache; injete `max-age=999999` para envenenamento persistente, ou `max-age=0` / `no-cache` para limpar - `Age` é gerado pelo próprio cache e não é controle de freshness, nem perca tempo com ele
- **Web cache deception**: engane o cache para armazenar uma resposta autenticada numa URL de aparência pública (`/account/profile.css`) anexando uma extensão cacheável

#### Confusão de Host header

Backends frequentemente confiam em `Host` (ou `X-Forwarded-Host`) ao montar URLs absolutas - e-mails de redefinição de senha, `redirect_uri` de OAuth, tags de link canônico. Enviar um Host forjado produz um link de redefinição apontando para infraestrutura controlada pelo atacante que ainda carrega o token de redefinição da vítima.

```
POST /password-reset HTTP/1.1
Host: attacker.tld
```

Teste também: precedência entre `Host` e `X-Forwarded-Host`, bracket de IPv6 (`Host: [::1]:80`), ponto final (`Host: example.com.`) e confusão de porta (`Host: example.com:@attacker.tld`).

#### Manipulação de Cookie / Set-Cookie

- Injete `Domain=.example.com` ou `Path=/` para ampliar o escopo de um cookie definido pelo atacante
- Injete `SameSite=None; Secure` para permitir inclusão cross-site
- Injete `Max-Age=999999999` para persistência, ou `Max-Age=-1` para destruir a sessão da vítima
- Injete um cookie com o mesmo nome de um cookie de sessão real - as regras de precedência deixam um atacante no mesmo domínio sombreá-lo (cookie tossing)
- XSS por cookie refletido: se o valor do cookie é renderizado sem escape no HTML depois, o ponto de injeção é o header mas o sink é a página

#### Spoofing de headers de proxy e forwarding

A família `X-Forwarded-*` é informativa - não existe garantia de protocolo sobre quem as definiu. Qualquer aplicação que confie nelas além da fronteira que controla é explorável.

- `X-Forwarded-For: 127.0.0.1` para contornar allowlists de IP ou rate limits chaveados no IP do cliente
- `X-Forwarded-Proto: https` para satisfazer checagens de "somente HTTPS" continuando em HTTP
- `X-Forwarded-Host: attacker.tld` para as variantes de confusão de Host acima
- `X-Real-IP`, `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Forwarded` (RFC 7239) - mesma primitiva, nomes de header diferentes; dispare todos
- `X-Original-URL` / `X-Rewrite-URL` (IIS, ASP.NET) - reescrita de URL no lado do servidor depois da checagem de autenticação, bypass clássico de autenticação de painel admin

#### Confusão de Content-Type / encoding

- Injete `Content-Type: text/html` num endpoint que devolvia JSON; navegadores podem fazer sniffing e renderizar → XSS
- Injete `charset=utf-7` no `Content-Type` para XSS legado via payloads codificados em UTF-7
- Injete `Content-Disposition: inline` para converter um download em renderização na página
- Injete `Content-Encoding: gzip` sem realmente comprimir - os clientes falham na decodificação e podem revelar os bytes crus da resposta nos caminhos de erro
- A *ausência* de `X-Content-Type-Options: nosniff` é o que habilita os ataques de sniffing acima; o header é um controle de hardening, não superfície de ataque - mas se um servidor o define de forma inconsistente entre endpoints, mire nos que não definem

#### XSS via headers de resposta

- `Location: javascript:alert(1)` se o alvo do redirect é refletido sem escape (navegadores costumam bloquear, mas alguns clientes legados e hosts estilo Electron não)
- `Location: data:text/html,<script>alert(1)</script>` - mesma ressalva
- `Refresh: 0; url=javascript:alert(1)` - o header legado `Refresh` é o equivalente ao meta-refresh sem JavaScript
- XSS por header de requisição refletido: `Referer` ecoado em uma página de erro customizada, `User-Agent` ecoado em um header de debug - combine injeção de CRLF com um sink de injeção de body

#### Open redirect via headers

- `Location` é o óbvio
- `Refresh: 0; url=https://attacker.tld` - contorna alguns filtros que só olham `Location`
- `Link: <https://attacker.tld>; rel="canonical"` - geralmente informativo, mas consumido por ferramentas de SEO e alguns clientes
- `X-Accel-Redirect: /internal/file` (Nginx) - se entrada do usuário chega aqui, arquivos de uso interno passam a ser acessíveis

#### Confusão de pseudo-header e frame em HTTP/2

- HTTP/2 divide os headers em pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`) e campos regulares. Servidores que fazem downgrade para HTTP/1.1 às vezes tratam mal os valores de pseudo-header, permitindo smuggling na fronteira H2 → H1.
- HTTP/2 coloca nomes de header em minúsculas; um filtro H1 a montante sensível a caixa pode deixar passar uma variante minúscula que o back-end H2 depois aceita.
- Divisão de frames HEADERS / CONTINUATION: o payload se espalha por frames e os intermediários divergem sobre remontar ou não antes de aplicar os filtros.

### Técnicas de bypass

**Codificação**
- URL-encode (`%0d%0a`) e dupla codificação (`%250d%250a`) para WAFs que decodificam o número errado de vezes
- Misture codificações num mesmo payload: `%0d%0A`, `%0D\n`, alternando caixa
- Unicode equivalente a newline: U+2028 / U+2029 (às vezes convertidos para LF), UTF-8 overlong de CR/LF

**Bordas de normalização de header**
- Whitespace e tabs no início / fim de nomes e valores de header
- Header folding (obs-fold pela RFC 7230 - formalmente obsoleto, mas alguns parsers ainda aceitam linhas de continuação começando com whitespace)
- Headers duplicados - a RFC manda juntar com `,`; na prática os servidores escolhem o primeiro, o último, ou divergem do proxy à frente deles

**Método e override de método**
- `X-HTTP-Method-Override: PUT` (e `X-Method-Override`, `X-HTTP-Method`) para alcançar handlers que mudam estado quando o framework consulta o override antes de aplicar a autorização baseada em método
- Efetivo a partir de clientes server-side ou não-browser (curl, tooling interno, proxies server-to-server); de um navegador o header é não-safelisted e dispara preflight de CORS, então não é primitiva de CSRF por si só

**Jogos com nome de header**
- Bagunça de caixa para filtros que se baseiam em caixa exata
- Truncamento por byte nulo no nome do header (`X-Forwarded-For\x00Evil`) em parsers que param no NUL

### Metodologia de teste

1. **Inventarie headers variáveis** - enumere todo header de resposta cujo valor se move com a entrada
2. **Sonde a normalização de CR/LF** - injete `%0d%0a` (e as variantes de codificação) em cada fonte de header variável; observe se a segunda linha entra como header real
3. **Teste Host / X-Forwarded-Host** - dispare um fluxo de redefinição de senha ou qualquer fluxo que gere link com Host controlado pelo atacante; confirme o link na resposta ou no e-mail seguinte
4. **Sonde headers de forwarding** - forje `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` contra endpoints restritos por IP (admin, com rate limit)
5. **Teste a divisão entre chave de cache / conteúdo da resposta** - ache entradas que mudam o body mas não a chave do cache; confirme que uma segunda requisição de outra sessão vê a resposta envenenada
6. **Teste override de método** - `X-HTTP-Method-Override` combinado com endpoints que mudam estado, alcançáveis via POST ou GET
7. **Teste pares de request smuggling** - `Content-Length` e `Transfer-Encoding` conflitantes, dois headers `Content-Length`, chunked encoding malformado, contra qualquer par frontend → backend
8. **Cross-protocol** - repita os payloads em HTTP/1.1 e HTTP/2; compare o comportamento

### Validação

1. Mostre dois usuários (ou sessões) distintos recebendo conteúdo chaveado em header fornecido pelo atacante - prova o envenenamento de cache
2. Capture um link de redefinição de senha / OAuth apontando para host controlado pelo atacante - prova a injeção de Host
3. Demonstre o mesmo endpoint retornando decisões de autenticação diferentes com e sem header de forwarding forjado
4. Para response splitting: mostre um cache ou proxy a jusante servindo a segunda resposta injetada a uma requisição não relacionada
5. Para request smuggling: mostre uma requisição de vítima recebendo dados anexados de outra requisição (não apenas timing ou anomalia de disparo único)
6. Todo finding deve produzir um artefato durável (resposta cacheada, e-mail enviado, entrada de log, mudança de sessão) - anomalia transitória não é validação

### Falsos positivos

- Headers que variam por entrada mas estão corretamente na chave do cache (personalização intencional, Vary definido corretamente)
- `X-Forwarded-*` refletido de volta mas usado apenas para logging - não é fronteira de segurança, pode não ser explorável
- Navegadores bloqueando `Location: javascript:` ou `Location: data:` - a capacidade existe no protocolo, mas a maioria dos navegadores modernos se recusa a navegar
- CRLF aparecendo em headers de resposta mas removido por um proxy externo antes de chegar a qualquer cliente ou cache
- Indicadores de request smuggling que na verdade são pipelining normal ou comportamento de keep-alive

### Impacto

- Envenenamento de cache entre usuários (defacement, XSS, account takeover via resposta de autenticação cacheada)
- Account takeover via fluxos de redefinição de senha / OAuth com Host confundido
- Bypass de autenticação em endpoints que confiam em headers de forwarding
- Fixação de sessão e cookie tossing levando a sequestro de conta
- Open redirect para phishing / abuso de `redirect_uri` em OAuth
- Request smuggling - a requisição de uma vítima lê a resposta de outra, incluindo headers de autenticação e cookies
- Bypass de WAF / detecção via truques de nome de header e codificação

### Dicas de especialista

1. O ganho mais rápido costuma ser Host / `X-Forwarded-Host` num fluxo de redefinição de senha ou OAuth - tente primeiro, custa uma requisição
2. Para envenenamento de cache, ache primeiro a entrada *fora da chave* (header que influencia o body mas não a chave do cache); o resto vem junto
3. `X-HTTP-Method-Override` rende bem contra back-ends que roteiam por ele antes de checar autorização baseada em método - mais útil a partir de chamadores server-side / não-browser (dispara preflight de CORS no navegador, então não é primitiva de CSRF)
4. Smuggling vive na fronteira - identifique o par proxy → backend (CDN → origem, ingress → serviço) e mire na divergência de framing
5. `X-Original-URL` / `X-Rewrite-URL` contra endpoints admin de IIS / ASP.NET continua sendo bypass de alto rendimento
6. Antes de declarar um CRLF bem-sucedido, verifique se a segunda linha entrou como header real no cache ou no consumidor a jusante - muitos servidores removem CRLF em silêncio
7. Fluxos de e-mail de saída são uma superfície separada mas relacionada - entrada do usuário que cai em headers SMTP (To, Cc, Subject, Reply-To) é uma classe de injeção própria, com a mesma causa raiz

### Resumo

Injeção de header é, no fundo, uma falha de normalização: em algum ponto do caminho requisição → resposta, a entrada do usuário chegou a um valor de header sem remoção de CR/LF ou escape adequado. O impacto escala de open redirect para envenenamento de cache e depois para request smuggling, dependendo de qual componente a jusante confia no header resultante. Audite todo header cujo valor se move com a entrada e trate toda confiança em `X-Forwarded-*` / Host como fronteira de segurança que exige justificativa explícita.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
