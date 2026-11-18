---
name: http-request-smuggling
description: Teste de HTTP request smuggling cobrindo CL.TE, TE.CL, H2.CL, H2.TE e técnicas de desync em HTTP/2, com metodologia prática de detecção e exploração
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
  origin: strix-agents/vulnerabilities/http_request_smuggling.md
---

# HTTP Request Smuggling

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Teste de HTTP request smuggling cobrindo CL.TE, TE.CL, H2.CL, H2.TE e técnicas de desync em HTTP/2, com metodologia prática de detecção e exploração

## Pré-requisitos / escopo
- Engajamento com escopo e autorização válidos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer comando.
- Sandbox Kali ativo; proxy de evidência de pé quando houver tráfego HTTP.
- Perfil de ruído e budget definidos (``quiet``/``balanced``/``aggressive``).

## Procedimento
HTTP request smuggling (HRS) explora divergências entre um proxy de front-end e um servidor de back-end sobre onde uma requisição HTTP termina e a próxima começa. Quando os dois sistemas interpretam os headers `Content-Length` e `Transfer-Encoding` de forma diferente, o atacante consegue prefixar uma requisição oculta no socket do back-end, que passa a ser anexada antes da requisição do próximo usuário legítimo. O impacto vai de bypass de controles de segurança do front-end até sequestro completo de sessão entre usuários.

### Superfície de ataque

**Topologias de infraestrutura**
- CDN ou load balancer na frente do servidor de origem (Cloudflare, Nginx, HAProxy, AWS ALB)
- Cadeias de proxy reverso (Nginx → Gunicorn, HAProxy → Node.js, Varnish → Apache)
- API gateways encaminhando para microsserviços
- Front-end HTTP/2 traduzindo para back-end HTTP/1.1 (H2.CL / H2.TE)
- Servidores de tunelamento ou WAFs que terminam e reencaminham requisições

**Versões HTTP em jogo**
- HTTP/1.1: smuggling clássico CL.TE e TE.CL
- HTTP/2: H2.CL (o downgrade injeta Content-Length) e H2.TE (injeta Transfer-Encoding)
- HTTP/3: desync emergente sobre QUIC (menos comum, estágio de pesquisa)

**Divergências de parser**
- Tratamento de headers `Content-Length` duplicados
- Como `Transfer-Encoding: chunked` é tratado quando `Content-Length` também está presente
- Ofuscação do tamanho do chunk via whitespace, tab, mudança de caixa ou extensões inválidas

### Alvos de alto valor

- Controles de segurança do front-end (bypass de autenticação via desync)
- Endpoints compartilhados por muitos usuários (APIs de alto tráfego, chat, feeds)
- Endpoints que capturam requisições (busca, logging, analytics)
- Endpoints sensíveis a sessão (callbacks de autenticação, configurações de conta)
- Interfaces administrativas internas proxied pelo mesmo pool de conexões

### Conceitos centrais

#### CL.TE - front-end usa Content-Length, back-end usa Transfer-Encoding

O front-end lê `Content-Length: X` bytes e repassa. O back-end lê até o terminador de chunk `0\r\n\r\n`. O atacante anexa uma requisição oculta após o terminador `0` que o front-end considera parte do mesmo body, mas o back-end trata como nova requisição.

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 6
Transfer-Encoding: chunked

0

G
```
O `G` fica no buffer do socket do back-end e é anexado antes da requisição seguinte.

#### TE.CL - front-end usa Transfer-Encoding, back-end usa Content-Length

O front-end lê o body em chunks até o fim. O back-end lê apenas os bytes de `Content-Length`, deixando o restante no socket.

```http
POST / HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 3
Transfer-Encoding: chunked

8
SMUGGLED
0


```

#### H2.CL - front-end HTTP/2 faz downgrade para HTTP/1.1 e injeta Content-Length

HTTP/2 não tem ambiguidade entre `Content-Length` e `TE` no próprio framing. Mas quando o front-end faz downgrade para HTTP/1.1 na saída para o back-end, o atacante pode injetar um header `content-length` na requisição HTTP/2 que conflita com o tamanho real do body. Observação: `content-length` é um header HTTP/2 comum - pseudo-headers são exclusivamente `:method`, `:path`, `:authority` e `:scheme`:
```
:method POST
:path /
:authority target.com
content-type application/x-www-form-urlencoded
content-length: 0

SMUGGLED_PREFIX
```

#### H2.TE - HTTP/2 injeta o header Transfer-Encoding

Injete `transfer-encoding: chunked` nos headers HTTP/2 (o que a spec HTTP/2 proíbe, mas alguns front-ends repassam). O back-end recebe os dois headers e pode preferir TE sobre CL.

```
:method POST
:path /
transfer-encoding: chunked

0

SMUGGLED
```

### Vulnerabilidades principais

#### Bypass de controle de segurança do front-end

Um proxy de front-end aplica autenticação ou restrição de IP checando headers da requisição e liberando ou bloqueando por regra. Se um prefixo smuggled passa pelo front-end (porque, do ponto de vista dele, está enterrado no body de uma requisição anterior), o back-end o processa sem a checagem de segurança.

**Estrutura do PoC (CL.TE):**
```http
POST /not-restricted HTTP/1.1
Host: target.com
Content-Length: 100
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: target.com
X-Forwarded-Host: target.com
Content-Length: 10

x=1
```
O `GET /admin` é visto pelo back-end como requisição nova e legítima, originada do IP confiável do proxy.

#### Captura de requisição entre usuários

Envenene o socket do back-end com um prefixo de requisição parcial que capture a requisição do próximo usuário vítima (incluindo cookies, tokens e body) e a devolva na resposta de um endpoint controlado (busca, envio de comentário).

**Estrutura do PoC (captura CL.TE):**
```http
POST /search HTTP/1.1
Host: target.com
Content-Length: 120
Transfer-Encoding: chunked

0

POST /search HTTP/1.1
Host: target.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 100

q=
```
O `Content-Length: 100` do prefixo smuggled é maior que o body smuggled real, então o back-end aguarda 100 bytes - que ele retira da requisição do *próximo* usuário. O endpoint `/search` reflete a query, capturando headers e body da requisição seguinte.

#### Envenenamento da fila de respostas

Em conexões com pipelining, force uma resposta desalinhada a ser entregue ao usuário errado (response queue poisoning em HTTP/1.1). Serve para entregar conteúdo controlado pelo atacante ou roubar a resposta de outro usuário.

#### Cadeia de reflexão de requisição / envenenamento de cache

Smuggle um prefixo que atinja um endpoint cacheável com header `Host` injetado. Se o cache guarda a resposta chaveada apenas pela URL, a resposta envenenada é servida a todos os usuários que pedirem aquela URL.

#### Sequestro de handshake WebSocket

Se o proxy faz upgrade de WebSocket, uma requisição `Upgrade` smuggled pode sequestrar uma conexão WebSocket existente de um usuário seguinte.

### Técnicas de detecção

#### Detecção por timing

**CL.TE:** envie uma requisição em que o `Content-Length` está completo mas o body de `Transfer-Encoding` não tem o terminador `0\r\n\r\n`. Um back-end vulnerável a CL.TE aguarda o terminador e estoura o timeout.

```http
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 6

3
abc
X
```
Se a resposta atrasar 10-30 segundos, desync CL.TE é provável.

**TE.CL:** envie uma requisição com body chunked completo (incluindo o terminador `0\r\n\r\n`, para o front-end ficar satisfeito) mas com `Content-Length` maior do que o body realmente fornece. O back-end, usando Content-Length, aguarda os bytes restantes que nunca chegam - produzindo timeout de 10-30 segundos. Definir Content-Length *menor* que o body causa envenenamento de socket (detecção por resposta diferencial), não timeout.

#### Detecção por resposta diferencial

Envie duas requisições em sequência. Se a segunda recebe uma resposta inesperada (erro, redirect, conteúdo errado), a primeira pode ter envenenado o socket. Use uma string única no prefixo smuggled para confirmar.

#### Combinação de Content-Length + Transfer-Encoding

```http
Transfer-Encoding: xchunked        # valor não padrão, alguns FE ignoram, BE aceita
Transfer-Encoding: chunked         # espaço inicial antes do valor (byte 0x20 após dois-pontos+espaço)
Transfer-Encoding:	chunked        # caractere tab antes do valor
Transfer-Encoding: x
Transfer-Encoding: chunked         # headers TE duplicados, BE usa o último
```

### Ofuscação de Transfer-Encoding

Para forçar divergência de TE:
```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked       # espaço antes dos dois-pontos
X: X<CRLF>Transfer-Encoding: chunked # injeção de header - injete bytes CRLF reais em <CRLF>, não a string literal \r\n
Transfer-Encoding: chunked<CRLF>Transfer-Encoding: x  # TE duas vezes - injete bytes CRLF reais em <CRLF>
```

### Detecção específica para HTTP/2

- Envie requisições HTTP/2 com um header comum `content-length` injetado que difere do tamanho real do body
- Injete `transfer-encoding: chunked` nos headers HTTP/2 (proibido pela spec, mas às vezes repassado)
- Use injeção de header em HTTP/2: injete quebras de linha em valores de header se o front-end os repassa ao back-end HTTP/1.1 sem escape
- Observe se o ID da conexão HTTP/2 corresponde a uma conexão HTTP/1.1 persistente com o back-end (o reuso de conexão amplifica o impacto)

### Metodologia de teste

1. **Mapeie a cadeia de proxies** - identifique o front-end (CDN, load balancer, WAF) e o back-end (servidor de aplicação)
2. **Sonde CL.TE** - envie um probe de timing com terminador chunked inconsistente; observe o atraso
3. **Sonde TE.CL** - envie um probe de timing com body chunked completo mas Content-Length maior que o body real; observe o timeout do back-end
4. **Ofusque o header TE** - teste cada variante de ofuscação (tab, espaço extra, duplicata, valor não padrão)
5. **Confirme com resposta diferencial** - envie duas requisições idênticas em sequência rápida; se a segunda receber resposta inesperada, o socket está envenenado
6. **Tente o exploit de bypass** - monte um `GET /admin` ou endpoint restrito smuggled e observe se o back-end aceita
7. **Tente a captura** - envenene com um POST parcial apontando para um endpoint reflexivo; aguarde uma requisição seguinte para preencher o buffer
8. **Teste H2.CL/H2.TE** - repita os mesmos probes em conexões HTTP/2 se o alvo suportar HTTP/2

### Validação

1. Mostre um diferencial de timing de 10+ segundos no probe CL.TE ou TE.CL e explique o mecanismo
2. Demonstre um bypass: smuggle uma requisição para `/admin` e receba 200 onde uma requisição direta retorna 403
3. Para captura: mostre o header `Cookie` ou `Authorization` de um usuário seguinte aparecendo na resposta de um endpoint controlado
4. Confirme com uma string marcadora única no prefixo smuggled para descartar ruído de timing
5. Forneça os bytes crus exatos da requisição smuggled

### Falsos positivos

- Latência geral de rede ou atrasos de processamento no servidor sem relação com smuggling
- Servidor que fecha a conexão consistentemente após a primeira requisição (sem reuso de conexão, sem socket compartilhado)
- HTTP/2 com HTTP/2 ponta a ponta até o back-end (sem downgrade para HTTP/1.1, sem superfície de desync)
- WAF ou proxy que normaliza headers TE/CL antes de encaminhar (elimina a ambiguidade)

### Impacto

- Bypass de autenticação e autorização smugglando requisições além dos controles de acesso do front-end
- Sequestro de sessão entre usuários capturando requisições que contêm tokens de sessão
- Envenenamento de cache afetando todos os usuários de um recurso cacheado
- Acesso a serviços internos contornando restrições por IP impostas no front-end
- Entrega de XSS via envenenamento da fila de respostas em contextos de conexão compartilhada

### Dicas de especialista

1. Use a extensão HTTP Request Smuggler do Burp Suite como scanner rápido, mas sempre confirme manualmente - falso positivo é comum
2. A ofuscação de TE é o caminho mais confiável; `Transfer-Encoding: xchunked` funciona em muitos back-ends Apache/IIS
3. Mantenha os prefixos smuggled curtos durante a detecção; use o body mínimo para confirmar o desync antes de partir para ataques de captura
4. H2.CL é a variante moderna de maior impacto - muitas CDNs traduzem HTTP/2 para HTTP/1.1 e derivam `Content-Length` do header comum `content-length` enviado na requisição HTTP/2 (não é pseudo-header - injete como campo de header normal)
5. Em ataques de captura, defina o `Content-Length` do prefixo smuggled 50-100 bytes maior que seu body parcial para capturar um header de autenticação inteiro do próximo usuário
6. Teste primeiro em janelas de baixo tráfego para não afetar usuários reais; sempre obtenha autorização explícita para tentativas de captura
7. Se os probes de timing forem inconsistentes, faça pipelining de duas requisições na mesma conexão e procure troca inesperada de respostas

### Resumo

HTTP request smuggling é eliminado impondo interpretação consistente de TE/CL em cada salto da cadeia de proxies, preferindo HTTP/2 ponta a ponta e fazendo os back-ends rejeitarem ou normalizarem requisições ambíguas. No proxy, nunca repasse headers TE que não estavam na requisição original e trate CL + TE conflitantes como erro fatal.

## Evidência a capturar
- Requisição e resposta HTTP verbatim (par request/response do proxy),
- PoC mínimo executável e os passos exatos de reprodução,
- Resultado observado que prova o impacto (dado vazado, execução, bypass).

## Saída esperada
Findings verificados (status ``verified``/``reproducible``) com severidade, CVSS, classificação OWASP e evidência vinculada.
