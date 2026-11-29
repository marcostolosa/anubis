---
name: header-injection
description: Entrada do usuário que vira controle de protocolo HTTP - CRLF/response splitting, envenenamento de cache, confusão de Host, manipulação de cookie e abuso de headers de forwarding
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# HTTP Header Injection

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando algum valor controlado pelo usuário chega a um header HTTP sem normalização.
Essa é a causa raiz comum de response splitting, envenenamento de cache, fixação de
sessão, bypass de autenticação por header de forwarding e até request smuggling. O bug
costuma viver nas camadas intermediárias: frameworks que copiam um valor da requisição
para a resposta, proxies que confiam em `X-Forwarded-*`, caches chaveados em algo que o
atacante influencia. Trate todo valor do usuário que alcance um header como equivalente
a execução de código até prova em contrário.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Envenenamento de cache e smuggling afetam outros
  usuários: prefira janelas de baixo tráfego e confirme que produziu um artefato
  durável, não uma anomalia transitória.

## Procedimento
O primeiro passo é mapear quais headers de resposta variam com a entrada. Alterne
valores de query/body/cookie e faça diff de `Set-Cookie`, `Location`, `Content-Type`,
`Content-Disposition`, `ETag`, `Vary` e `X-*` customizados; para cada um, identifique
o campo de origem (controlado pelo usuário ou derivado do servidor) e anote headers de
requisição refletidos na resposta (Referer em páginas de erro, User-Agent em IDs de
correlação, `X-Forwarded-Host` ecoado). Em paralelo, faça fingerprint da stack e da
camada de cache (`Server`, `Via`, `X-Powered-By`, `CF-Ray`, `Vary`, `Age`, `X-Cache`,
`CF-Cache-Status`) e compare a precedência entre `Host` e `X-Forwarded-Host` enviando
os dois com valores diferentes.

A injeção propriamente dita gira em torno de quebra de linha. Teste LF puro (`%0a`), CR
puro (`%0d`) e CRLF (`%0d%0a`), e as evasões: dupla codificação (`%250d%250a`) para WAF
que decodifica uma vez só, UTF-8 overlong (`%c0%8d`, `%c0%8a`), separadores Unicode de
linha/parágrafo (`%e2%80%a8`, `%e2%80%a9`) às vezes convertidos para LF por
intermediários, tab (`%09`, permitido em valores de campo pela RFC 7230) e byte nulo
(`%00`) que trunca em alguns parsers.

### Response splitting e smuggling

Injetar `\r\n\r\n` termina a resposta atual e permite prefixar uma segunda resposta
controlada; um cache ou proxy a jusante pode chavear pela primeira e servir a segunda a
outros usuários:

```
GET /redirect?to=foo%0d%0aSet-Cookie:%20admin=1%0d%0a%0d%0a<html>poisoned</html> HTTP/1.1
```

Request smuggling é a mesma ideia na camada de requisição: injetar um header que faz
proxy e back-end discordarem sobre o framing (mais comum: `Content-Length` e
`Transfer-Encoding` conflitantes, ou dois `Content-Length` diferentes). Os bytes que
sobram viram uma requisição anexada à conexão da próxima vítima (veja a skill dedicada
`http_request_smuggling` para o aprofundamento).

### Envenenamento de cache

Procure primeiro a entrada *fora da chave*: algo que influencia o body mas não entra na
chave do cache (um `X-Forwarded-Host` ecoado num link, um parâmetro de query fora da
chave refletido no HTML). A partir daí, explore manipulação de `Vary` (fragmentar demais
vira DoS, de menos serve conteúdo entre usuários), envenenamento de `X-Forwarded-Proto`
/`X-Forwarded-Host` quando o back-end monta URLs canônicas com esses valores, injeção de
`Cache-Control` (`private`->`public`, `max-age` alto para persistência) e web cache
deception, enganando o cache para guardar uma resposta autenticada numa URL de aparência
pública como `/account/profile.css`. `Age` é gerado pelo cache e não é controle de
freshness: ignore.

### Confusão de Host e manipulação de cookie

Backends que confiam em `Host` (ou `X-Forwarded-Host`) ao montar URLs absolutas geram o
vetor mais rápido: um fluxo de redefinição de senha com Host forjado produz um link que
carrega o token da vítima e aponta para infraestrutura do atacante.

```
POST /password-reset HTTP/1.1
Host: attacker.tld
```

Teste também precedência entre `Host` e `X-Forwarded-Host`, bracket IPv6
(`Host: [::1]:80`), ponto final (`Host: example.com.`) e confusão de porta
(`Host: example.com:@attacker.tld`). Em `Set-Cookie` injetado, amplie escopo
(`Domain=.example.com`, `Path=/`), afrouxe o SameSite (`SameSite=None; Secure`),
manipule persistência (`Max-Age` alto ou `-1` para destruir a sessão) e tente cookie
tossing, sombreando um cookie de sessão real com outro de mesmo nome. Se o valor do
cookie é renderizado sem escape depois, o ponto de injeção é o header mas o sink é a página.

### Headers de forwarding, content-type e redirect

A família `X-Forwarded-*` é informativa: não há garantia de protocolo sobre quem a
definiu, então qualquer aplicação que confie nela além da fronteira que controla é
explorável. Dispare `X-Forwarded-For: 127.0.0.1` contra allowlists/rate limits por IP,
`X-Forwarded-Proto: https` para satisfazer checagens de "só HTTPS", e as variantes
`X-Real-IP`, `Client-IP`, `True-Client-IP`, `CF-Connecting-IP` e `Forwarded` (RFC 7239).
`X-Original-URL` e `X-Rewrite-URL` (IIS/ASP.NET) continuam sendo bypass clássico de
autenticação de painel admin. Em content-type, injete `text/html` num endpoint que
devolvia JSON (sniffing -> XSS), `charset=utf-7` para XSS legado, `Content-Disposition:
inline` para converter download em renderização; a ausência de `X-Content-Type-Options:
nosniff` é o que habilita esses ataques. Para redirect/XSS por header, teste
`Location: javascript:`/`data:` (bloqueado na maioria dos browsers modernos, mas não em
clients legados/Electron), o header legado `Refresh: 0; url=...` que escapa de filtros
que só olham `Location`, e `X-Accel-Redirect` (Nginx) quando a entrada chega a ele.

Override de método (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`)
alcança handlers que mudam estado quando o framework consulta o override antes da
autorização por método. É efetivo a partir de clients server-side ou não-browser
(curl, tooling interno); de um navegador o header é não-safelisted e dispara preflight
de CORS, então não é primitiva de CSRF sozinho. Em HTTP/2, explore o mau tratamento de
pseudo-headers no downgrade para HTTP/1.1, a normalização de caixa e a divisão de frames
HEADERS/CONTINUATION. Nas evasões de nome de header, tente bagunça de caixa, obs-fold
(linhas de continuação com whitespace inicial), headers duplicados (RFC manda juntar com
`,`, mas servidores escolhem o primeiro, o último ou divergem do proxy) e truncamento
por NUL (`X-Forwarded-For\x00Evil`).

### Fluxo e validação

Ordem prática: inventarie os headers variáveis; sonde a normalização de CR/LF em cada
fonte; teste `Host`/`X-Forwarded-Host` num fluxo que gera link; forje headers de
forwarding contra endpoints restritos por IP; ache a divisão entre chave de cache e
conteúdo da resposta; teste override de método contra endpoints que mudam estado; teste
pares de smuggling TE/CL; e repita tudo em HTTP/1.1 e HTTP/2 comparando o comportamento.

Para validar, exija um artefato durável: dois usuários distintos recebendo conteúdo
chaveado em header do atacante (cache poisoning); um link de redefinição/OAuth apontando
para host do atacante (confusão de Host); o mesmo endpoint retornando decisões de auth
diferentes com e sem header forjado; ou, em splitting/smuggling, uma requisição de
vítima recebendo a resposta/dados de outra. Antes de declarar CRLF bem-sucedido,
confirme que a segunda linha entrou como header real no cache ou consumidor a jusante -
muitos servidores removem CRLF em silêncio. Descarte como falso positivo o header que
varia por entrada mas está corretamente na chave, o `X-Forwarded-*` usado só para
logging, o browser recusando `Location: javascript:`, o CRLF removido por um proxy
externo e o que na verdade é pipelining/keep-alive normal. Lembre que e-mail de saída é
superfície irmã: entrada em headers SMTP (To, Cc, Subject, Reply-To) é injeção própria
com a mesma causa raiz.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy,
- o artefato durável que prova o impacto (resposta cacheada entre usuários, e-mail/link
  de reset com Host do atacante, decisão de auth divergente, requisição de vítima
  capturada),
- PoC mínimo e os passos exatos de reprodução.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
e evidência vinculada. Descarte anomalia transitória e toda reflexão de `X-Forwarded-*`
que não cruza uma fronteira de confiança real.
