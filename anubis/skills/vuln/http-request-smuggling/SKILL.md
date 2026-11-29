---
name: http-request-smuggling
description: Desync entre proxy e back-end sobre onde uma requisição termina - CL.TE, TE.CL, H2.CL, H2.TE e captura/bypass entre usuários
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# HTTP Request Smuggling

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando há mais de um componente HTTP na cadeia (CDN/LB/WAF na frente de um servidor de
origem) e você suspeita que eles discordam sobre onde uma requisição termina e a
próxima começa. Esse desacordo sobre `Content-Length` e `Transfer-Encoding` deixa o
atacante prefixar uma requisição oculta no socket do back-end, que é anexada antes da
requisição do próximo usuário legítimo. O impacto vai de furar controles de segurança
do front-end até sequestrar sessões entre usuários.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência registrando os bytes crus de cada requisição.
- Perfil de ruído/budget definido. Captura envenena o socket de usuários reais: rode em
  janela de baixo tráfego, obtenha autorização explícita para tentativas de captura e
  mantenha o prefixo smuggled mínimo durante a detecção.

## Procedimento
Comece mapeando a cadeia de proxies: quem é o front-end (CDN, load balancer, WAF) e
quem é o back-end (servidor de aplicação). O smuggling vive na fronteira entre eles, e
a variante depende de quem usa CL e quem usa TE, e de haver ou não downgrade de HTTP/2
para HTTP/1.1. Os alvos de maior valor são os controles de segurança do front-end, os
endpoints compartilhados por muitos usuários, os reflexivos (busca, comentário,
logging) e as interfaces internas proxiadas pelo mesmo pool de conexões.

### As quatro variantes

**CL.TE** - o front-end usa `Content-Length`, o back-end usa `Transfer-Encoding`. O
back-end lê até o terminador de chunk `0\r\n\r\n` e o que vem depois fica no socket:

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 6
Transfer-Encoding: chunked

0

G
```
O `G` é anexado à requisição seguinte no buffer do back-end.

**TE.CL** - o front-end usa `Transfer-Encoding`, o back-end usa `Content-Length`. O
back-end lê só os bytes de `Content-Length` e deixa o resto:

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

**H2.CL / H2.TE** - o framing de HTTP/2 não é ambíguo, mas no downgrade para HTTP/1.1
o atacante injeta um `content-length` que conflita com o body real (H2.CL) ou um
`transfer-encoding: chunked` que a spec proíbe mas alguns front-ends repassam (H2.TE).
Em H2.CL, lembre que `content-length` é header comum, não pseudo-header (os
pseudo-headers são só `:method`, `:path`, `:authority`, `:scheme`): injete-o como campo
normal e deixe o body real divergir dele.

### O que isso permite

Com o desync, um prefixo smuggled passa pelo front-end enterrado no body de outra
requisição e chega ao back-end sem a checagem de segurança - é o **bypass de controle
de front-end** (um `GET /admin` que, para o back-end, parece requisição legítima vinda
do IP confiável do proxy). Alongando o `Content-Length` do prefixo além do body real,
o back-end espera bytes que ele puxa da requisição do *próximo* usuário: se o prefixo
aponta para um endpoint reflexivo como `/search`, a resposta devolve cookies, tokens e
body da vítima (**captura entre usuários**). Em conexões com pipelining dá para
desalinhar a fila de respostas e entregar a resposta de um usuário a outro
(**response queue poisoning**), smugglar um prefixo para endpoint cacheável com `Host`
injetado (**envenenamento de cache**) ou, se o proxy faz upgrade de WebSocket, sequestrar
um handshake seguinte.

### Detecção

O caminho mais confiável é timing diferencial. Para **CL.TE**, envie uma requisição com
`Content-Length` completo mas sem o terminador `0\r\n\r\n` do body chunked: um back-end
vulnerável fica esperando o terminador e estoura o timeout (10 a 30s):

```http
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 6

3
abc
X
```

Para **TE.CL**, envie body chunked completo (para o front-end ficar satisfeito) mas
`Content-Length` maior que o body entrega: o back-end espera bytes que não chegam e
estoura o timeout. Definir `Content-Length` *menor* que o body envenena o socket
(detecção por resposta diferencial), não causa timeout. Confirme sempre com duas
requisições em sequência rápida: se a segunda recebe resposta inesperada, o socket foi
envenenado; use uma string marcadora única no prefixo para descartar ruído.

Para forçar divergência de TE, ofusque o header de várias formas (muitas funcionam em
Apache/IIS):

```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked           # espaco antes dos dois-pontos
Transfer-Encoding:\tchunked           # tab antes do valor
Transfer-Encoding: chunked<CRLF>Transfer-Encoding: x   # duplicado; injete bytes CRLF reais em <CRLF>
```

Em HTTP/2, injete um `content-length` comum que difere do body, injete
`transfer-encoding: chunked` (proibido pela spec), e teste injeção de quebra de linha em
valores de header caso o front-end os repasse ao back-end HTTP/1.1 sem escape. Observe
se o reuso de conexão HTTP/2 -> HTTP/1.1 persistente amplifica o impacto.

### Fluxo e validação

Ordem prática: mapeie a cadeia; sonde CL.TE e TE.CL por timing; ofusque o header TE em
cada variante; confirme com resposta diferencial; tente o bypass (`GET /admin`
smuggled); tente a captura (POST parcial para endpoint reflexivo); e repita em HTTP/2
se o alvo suportar. A extensão HTTP Request Smuggler do Burp serve como scanner rápido,
mas falso positivo é comum: confirme sempre à mão.

Para validar, mostre o diferencial de timing de 10+ segundos e explique o mecanismo; um
bypass real (`/admin` smuggled retorna 200 onde a requisição direta dá 403); ou, na
captura, o `Cookie`/`Authorization` de um usuário seguinte aparecendo na resposta do
endpoint controlado, com a string marcadora única confirmando. Forneça os bytes crus
exatos. Descarte como falso positivo a latência de rede sem relação, o servidor que
fecha a conexão após a primeira requisição (sem socket compartilhado), o caminho HTTP/2
ponta a ponta sem downgrade e o proxy que normaliza TE/CL antes de encaminhar.

## Evidência a capturar
- Os bytes crus exatos da requisição smuggled (par request/response do proxy),
- o diferencial de timing medido com explicação do mecanismo, ou o dado capturado de
  outro usuário com a string marcadora única,
- PoC mínimo e passos de reprodução, incluindo a resposta que prova o bypass (200 vs 403).

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
e evidência vinculada. Só conte como achado o desync que produz bypass, captura ou
envenenamento comprovados, nunca uma anomalia de disparo único.
