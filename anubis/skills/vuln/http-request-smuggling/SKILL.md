---
name: http-request-smuggling
description: Desync entre proxy e back-end sobre onde uma requisição termina - CL.TE, TE.CL, TE.TE, H2.CL, H2.TE, CL.0 e captura/bypass/envenenamento entre usuários
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# HTTP Request Smuggling

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo não está no escopo, pare.

## Quando usar
Use quando existe mais de um componente HTTP na cadeia (CDN, load balancer ou WAF na frente de
um servidor de origem) e você suspeita que eles discordam sobre onde uma requisição termina e a
próxima começa. Esse desacordo sobre `Content-Length` e `Transfer-Encoding` deixa o atacante
prefixar uma requisição oculta no socket do back-end, e esse prefixo é anexado antes da
requisição do próximo usuário legítimo. O impacto vai de furar o controle de segurança do
front-end até sequestrar sessão entre usuários sem tocar em credencial. Se a cadeia é um único
servidor, sem proxy no meio reusando conexão com o back-end, não há desync a procurar.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope antes de
  qualquer teste.
- Sandbox de pé e proxy de evidência registrando os bytes crus de cada requisição. Ferramenta
  que normaliza header (muitos clientes HTTP fazem isso sozinhos) inviabiliza o teste: use algo
  que mande byte a byte o que você escreveu.
- Perfil de ruído/budget definido. Captura envenena o socket de usuário real: rode em janela de
  baixo tráfego, obtenha autorização explícita para tentativa de captura, e mantenha o prefixo
  smuggled mínimo durante a fase de detecção para não contaminar quem não é seu alvo.

## Procedimento
Comece mapeando a cadeia de proxies: quem é o front-end (CDN, load balancer, WAF) e quem é o
back-end (servidor de aplicação). O smuggling vive exatamente na fronteira entre os dois, e a
variante depende de quem respeita CL, quem respeita TE, e de haver ou não downgrade de HTTP/2
para HTTP/1.1 no caminho. Os alvos de maior valor são os controles de segurança do front-end
(porque o bypass neutraliza o WAF inteiro), os endpoints compartilhados por muitos usuários, os
reflexivos (busca, comentário, logging, que devolvem o que você mandou e por isso servem de
espelho para a captura) e as interfaces internas proxiadas pelo mesmo pool de conexões.

### As variantes

**CL.TE** - o front-end usa `Content-Length`, o back-end usa `Transfer-Encoding`. O back-end lê
até o terminador de chunk `0\r\n\r\n` e o que vem depois fica no socket:

```http
POST / HTTP/1.1
Host: target.com
Content-Length: 6
Transfer-Encoding: chunked

0

G
```
O `G` fica no buffer e é anexado ao começo da próxima requisição que chegar ao back-end.

**TE.CL** - o front-end usa `Transfer-Encoding`, o back-end usa `Content-Length`. O back-end lê
só os bytes de `Content-Length` e deixa o resto no socket:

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

**TE.TE** - os dois entendem `Transfer-Encoding`, mas você ofusca o header de um jeito que faz
um deles desistir do TE e cair de volta no CL, reduzindo o caso a CL.TE ou TE.CL. Essa é a porta
quando TE puro parece respeitado nas duas pontas: o desync vem da ofuscação, não da escolha de
header.

**H2.CL / H2.TE** - o framing do HTTP/2 não é ambíguo por si, mas no downgrade para HTTP/1.1 o
atacante injeta um `content-length` que conflita com o body real (H2.CL) ou um
`transfer-encoding: chunked` que a spec proíbe mas alguns front-ends repassam assim mesmo
(H2.TE). Em H2.CL, lembre que `content-length` é header comum, não pseudo-header: os
pseudo-headers são só `:method`, `:path`, `:authority` e `:scheme`. Injete o `content-length`
como campo normal e deixe o body real divergir dele.

**CL.0** - o back-end ignora o `Content-Length` em certas rotas (tipicamente endpoint estático
ou redirect que não lê body) e trata o body inteiro como o início da próxima requisição. É um
desync de requisição única contra uma rota específica; vale varrer rotas que não deveriam ter
body quando CL.TE/TE.CL não pegam.

Além de injetar CL e TE conflitantes, teste `Transfer-Encoding` com valor inválido, duplicado ou
listado junto de `identity`, e dois `Content-Length` diferentes na mesma requisição: cada camada
escolhe um e o desacordo aparece.

### O que isso permite

Com o desync, um prefixo smuggled passa pelo front-end enterrado no body de outra requisição e
chega ao back-end sem a checagem de segurança: é o **bypass de controle de front-end**, um `GET
/admin` que para o back-end parece requisição legítima vinda do IP confiável do proxy. Alongando
o `Content-Length` do prefixo para além do body real, o back-end fica esperando bytes que ele
puxa da requisição do *próximo* usuário; se o prefixo aponta para um endpoint reflexivo como
`/search` ou um comentário, a resposta devolve cookie, token e body da vítima, que é a **captura
entre usuários**. Em conexão com pipelining dá para desalinhar a fila de respostas e entregar a
resposta de um usuário a outro (**response queue poisoning**), smugglar um prefixo para endpoint
cacheável com `Host` injetado (**envenenamento de cache** via smuggling, que persiste o veneno
para todo mundo), transformar um self-XSS ou header refletido em ataque armado contra a próxima
vítima, ou, se o proxy faz upgrade de WebSocket, sequestrar um handshake seguinte.

### Detecção

O caminho mais confiável é timing diferencial, porque não depende de reflexo. Para **CL.TE**,
mande uma requisição com `Content-Length` completo mas sem o terminador `0\r\n\r\n` do body
chunked: um back-end vulnerável fica esperando o terminador e estoura o timeout (tipicamente 10 a
30 segundos):

```http
POST / HTTP/1.1
Host: target.com
Transfer-Encoding: chunked
Content-Length: 6

3
abc
X
```

Para **TE.CL**, mande o body chunked completo (para o front-end ficar satisfeito) mas com
`Content-Length` maior que o body que você entrega: o back-end espera bytes que não chegam e
estoura o timeout. Definir `Content-Length` *menor* que o body não dá timeout, envenena o socket
(detecção por resposta diferencial, não por latência) - então saiba de antemão o que cada
direção do CL faz, para não confundir os dois sinais. Confirme sempre com duas requisições em
sequência rápida: se a segunda recebe uma resposta inesperada, o socket foi envenenado; use uma
string marcadora única no prefixo para separar o seu efeito do ruído de tráfego real.

Para forçar divergência de TE, ofusque o header de várias formas (várias ainda funcionam em
Apache, IIS e proxies antigos):

```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked           # espaco antes dos dois-pontos
Transfer-Encoding:\tchunked           # tab antes do valor
Transfer-Encoding:  chunked           # whitespace extra
Transfer-Encoding: chunked\r\nTransfer-Encoding: x   # duplicado; CRLF reais entre os dois
X: X\r\nTransfer-Encoding: chunked    # TE embutido via obs-fold
```

Em HTTP/2, injete um `content-length` comum que difere do body, injete `transfer-encoding:
chunked` (proibido pela spec no H2, mas repassado por alguns front-ends no downgrade), e teste
injeção de quebra de linha nos valores de header caso o front-end os repasse ao back-end
HTTP/1.1 sem escape - aí o H2 vira o vetor de CRLF que no H1 seria barrado. Observe se o reuso de
conexão HTTP/2 para HTTP/1.1 persistente amplifica o impacto, porque é nessa persistência que a
captura entre usuários acontece.

### Fluxo e validação

Ordem de ataque na prática: mapeie a cadeia; sonde CL.TE e TE.CL por timing; ofusque o header TE
em cada variante (TE.TE); confirme com resposta diferencial e string marcadora; tente o bypass
(`GET /admin` smuggled contra rota que direto dá 403); tente a captura (POST parcial para
endpoint reflexivo, alongando o CL); teste CL.0 em rotas sem body; e repita em HTTP/2 se o alvo
suportar. A extensão HTTP Request Smuggler do Burp serve como scanner rápido e para montar os
gadgets, mas falso positivo é comum: confirme sempre à mão e nunca reporte só com base no
scanner.

Para validar, mostre uma destas provas: o diferencial de timing de 10 segundos ou mais com a
explicação do mecanismo; um bypass real (`/admin` smuggled retorna 200 onde a requisição direta
dá 403); ou, na captura, o `Cookie`/`Authorization` de um usuário seguinte aparecendo na resposta
do endpoint que você controla, com a string marcadora única confirmando que aquele dado veio pela
sua requisição. Forneça os bytes crus exatos, porque sem eles o finding não é reproduzível.
Descarte como falso positivo: latência de rede sem relação com o payload, servidor que fecha a
conexão depois da primeira requisição (sem socket compartilhado não há a quem anexar o prefixo),
caminho HTTP/2 ponta a ponta sem downgrade e proxy que normaliza TE/CL antes de encaminhar
(reescreve o framing e mata o desacordo).

## Evidência a capturar
- Os bytes crus exatos da requisição smuggled (par request/response do proxy, sem
  normalização),
- o diferencial de timing medido com explicação do mecanismo, ou o dado capturado de outro
  usuário com a string marcadora única,
- PoC mínimo e passos de reprodução, incluindo a resposta que prova o bypass (200 contra 403).

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidência vinculada. Só conta como achado o desync que produz bypass, captura ou envenenamento
comprovados, nunca uma anomalia de disparo único que você não conseguiu reproduzir.
