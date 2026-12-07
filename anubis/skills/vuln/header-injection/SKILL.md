---
name: header-injection
description: Entrada do usuário que vira controle de protocolo HTTP - CRLF e response splitting, envenenamento de cache, confusão de Host, manipulação de cookie, abuso de headers de forwarding e override de método
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# HTTP Header Injection

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Se o alvo não está no escopo, pare.

## Quando usar
Use quando qualquer valor controlado pelo usuário chega a um header HTTP sem normalização.
Essa é a raiz comum de um monte de bug que à primeira vista parece desconexo: response
splitting, envenenamento de cache, fixação de sessão, bypass de autenticação por header de
forwarding e até request smuggling. O defeito costuma morar nas camadas do meio, não na sua
rota de negócio: framework que copia um valor do request para o response, proxy que confia em
`X-Forwarded-*`, cache chaveado em algo que o atacante consegue influenciar. A postura
correta é tratar todo valor do usuário que alcança um header como se fosse execução de código,
até você provar o contrário.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope antes de
  qualquer teste.
- Sandbox de pé e proxy de evidência gravando os pares request/response.
- Perfil de ruído/budget definido. Envenenamento de cache e smuggling atingem outros usuários:
  escolha janela de baixo tráfego e confirme que você produziu um artefato durável, não uma
  anomalia transitória que some no próximo flush do cache.

## Procedimento
O primeiro passo é mapear quais headers de resposta variam conforme a entrada. Alterne valores
de query, body e cookie e faça diff de `Set-Cookie`, `Location`, `Content-Type`,
`Content-Disposition`, `ETag`, `Vary`, `Link` e os `X-*` customizados; para cada header que se
mexe, identifique o campo de origem (controlado pelo usuário ou derivado pelo servidor) e anote
os headers de requisição que voltam refletidos na resposta (Referer em página de erro,
User-Agent em ID de correlação, `X-Forwarded-Host` ecoado num link canônico). Em paralelo, faça
o fingerprint da stack e da camada de cache (`Server`, `Via`, `X-Powered-By`, `CF-Ray`, `Vary`,
`Age`, `X-Cache`, `CF-Cache-Status`, `X-Served-By`) e compare a precedência entre `Host` e
`X-Forwarded-Host` mandando os dois com valores diferentes para ver qual o backend obedece.

A injeção em si gira em torno de quebra de linha. Teste LF puro (`%0a`), CR puro (`%0d`) e CRLF
(`%0d%0a`), e as evasões: dupla codificação (`%250d%250a`) contra WAF que decodifica uma vez só,
UTF-8 overlong (`%c0%8d`, `%c0%8a`) que parsers frouxos colapsam de volta em CR/LF, separadores
Unicode de linha e parágrafo (`%e2%80%a8`, `%e2%80%a9`) às vezes convertidos para LF por algum
intermediário, tab (`%09`, permitido em valor de campo pela RFC 7230) e byte nulo (`%00`) que
trunca em alguns parsers. O que você quer descobrir é se o CR/LF sobrevive até ser emitido como
estrutura de header de verdade, e não só ecoado como texto.

### Response splitting e smuggling

Injetar `\r\n\r\n` encerra a resposta atual e deixa você prefixar uma segunda resposta
controlada; um cache ou proxy a jusante pode chavear pela primeira e servir a segunda a outros
usuários:

```
GET /redirect?to=foo%0d%0aSet-Cookie:%20admin=1%0d%0a%0d%0a<html>poisoned</html> HTTP/1.1
```

Request smuggling é a mesma ideia uma camada abaixo, na requisição: injetar um header que faz o
proxy e o back-end discordarem sobre o framing. O caso mais comum é `Content-Length` e
`Transfer-Encoding` conflitantes, ou dois `Content-Length` com valores diferentes. Os bytes que
sobram viram uma requisição anexada à conexão da próxima vítima. O aprofundamento está na skill
dedicada `http_request_smuggling`; aqui basta reconhecer que CRLF que passa para o framing de
request já é candidato a smuggling, não só a splitting.

### Envenenamento de cache

Comece caçando a entrada que fica *fora da chave*: algo que influencia o body mas não entra na
chave do cache (um `X-Forwarded-Host` ecoado dentro de um link, um parâmetro de query fora da
chave refletido no HTML, um header custom que o backend joga na página). Essa é a base de toda
poisoning: você injeta por um input ignorado pela chave e o cache serve o resultado a todo
mundo que bate na mesma chave. A partir daí, explore manipulação de `Vary` (fragmentar demais
vira DoS do cache, de menos serve conteúdo de um usuário para outro), envenenamento de
`X-Forwarded-Proto` e `X-Forwarded-Host` quando o back-end monta URL canônica com esses valores,
injeção de `Cache-Control` (`private` virando `public`, `max-age` alto para persistir o veneno)
e web cache deception, enganando o cache para guardar uma resposta autenticada numa URL de
aparência estática como `/account/profile.css` ou `/account/profile/nonexistent.js`. `Age` é
gerado pelo cache e não é controle de freshness que você manipule: ignore como vetor, use só
como pista de fingerprint.

### Confusão de Host e manipulação de cookie

Back-end que confia em `Host` (ou em `X-Forwarded-Host`) ao montar URL absoluta entrega o vetor
mais rápido do capítulo: um fluxo de redefinição de senha com Host forjado gera um link que
carrega o token válido da vítima e aponta para a infraestrutura do atacante.

```
POST /password-reset HTTP/1.1
Host: attacker.tld
```

Teste também a precedência entre `Host` e `X-Forwarded-Host`, bracket IPv6 (`Host: [::1]:80`),
ponto final (`Host: example.com.`), Host duplicado (dois headers `Host`, para ver qual camada
pega qual) e confusão de porta/userinfo (`Host: example.com:@attacker.tld`,
`Host: example.com\n@attacker.tld`). Em `Set-Cookie` injetado, amplie escopo
(`Domain=.example.com`, `Path=/`), afrouxe o SameSite (`SameSite=None; Secure`), manipule
persistência (`Max-Age` alto para fixar, `-1` ou `Max-Age=0` para destruir a sessão) e tente
cookie tossing, sombreando um cookie de sessão real com outro de mesmo nome num path ou domínio
mais específico. Se o valor do cookie é renderizado sem escape depois, o ponto de injeção é o
header mas o sink é a página, e aí você encadeia com XSS.

### Headers de forwarding, content-type e redirect

A família `X-Forwarded-*` é meramente informativa: não existe garantia de protocolo sobre quem a
definiu, então qualquer aplicação que confie nela além da fronteira que ela mesma controla é
explorável. Dispare `X-Forwarded-For: 127.0.0.1` contra allowlist e rate limit por IP,
`X-Forwarded-Proto: https` para satisfazer checagem de "só HTTPS", e as variantes `X-Real-IP`,
`Client-IP`, `True-Client-IP`, `CF-Connecting-IP` e `Forwarded` (RFC 7239, com a sintaxe
`for=`/`host=`/`proto=`). `X-Original-URL` e `X-Rewrite-URL` (IIS/ASP.NET, mas também Symfony e
outros) seguem sendo bypass clássico de autenticação de painel admin: peça `/` e injete
`X-Original-URL: /admin` para alcançar a rota protegida contornando o controle de path do
front-end. Em content-type, injete `text/html` num endpoint que devolvia JSON (abre
MIME-sniffing que vira XSS), `charset=utf-7` para XSS legado, `Content-Disposition: inline` para
converter download em renderização no browser; a ausência de `X-Content-Type-Options: nosniff` é
o que destrava esses ataques. Para redirect e XSS por header, teste `Location: javascript:` e
`Location: data:` (bloqueados na maioria dos browsers modernos, mas vivos em cliente legado e em
Electron/webview), o header legado `Refresh: 0; url=...` que escapa de filtro que só olha
`Location`, e `X-Accel-Redirect` (Nginx) quando a entrada chega até ele e dá para apontar para
arquivo interno.

Override de método (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`) alcança
handler que muda estado quando o framework consulta o override antes de aplicar a autorização
por método, então um `GET` com override vira `DELETE`/`PUT` sem passar pela checagem que
protegeria o verbo real. Ele é efetivo a partir de cliente server-side ou não-browser (curl,
tooling interno, SSRF que você já controla); de um navegador o header é não-safelisted e dispara
preflight de CORS, então sozinho não é primitiva de CSRF. Em HTTP/2, explore o mau tratamento de
pseudo-headers no downgrade para HTTP/1.1, a normalização de caixa e a divisão de frames
HEADERS/CONTINUATION. Nas evasões de nome de header, tente bagunça de caixa (`X-fOrWaRdEd-fOr`),
obs-fold (linha de continuação começando com whitespace, oficialmente obsoleta mas ainda aceita
por servidores velhos), header duplicado (a RFC manda juntar com vírgula, mas na prática um
servidor pega o primeiro, outro o último, e o proxy diverge do back-end) e truncamento por NUL
(`X-Forwarded-For\x00Evil`).

### Fluxo e validação

Ordem de ataque na prática: inventarie os headers que variam com a entrada; sonde a
normalização de CR/LF em cada fonte (query, body, cookie, header refletido); teste
`Host`/`X-Forwarded-Host` num fluxo que gera link (reset, convite, verificação de e-mail,
OAuth); forje headers de forwarding contra endpoint restrito por IP; ache a divisão entre chave
de cache e conteúdo da resposta; teste override de método contra endpoint que muda estado; teste
os pares de smuggling TE/CL; e repita tudo em HTTP/1.1 e HTTP/2 comparando o comportamento, que
costuma divergir.

Para validar, exija um artefato durável: dois usuários distintos recebendo o conteúdo chaveado
no header do atacante (cache poisoning); um link de reset ou OAuth apontando para o host do
atacante (confusão de Host); o mesmo endpoint devolvendo decisão de auth diferente com e sem o
header forjado; ou, em splitting/smuggling, a requisição de uma vítima recebendo a resposta ou o
dado de outra. Antes de declarar CRLF bem-sucedido, confirme que a segunda linha entrou como
header de verdade no cache ou no consumidor a jusante, porque muito servidor remove CRLF em
silêncio e você fica achando que injetou quando só ecoou texto. Descarte como falso positivo: o
header que varia por entrada mas está corretamente dentro da chave do cache, o `X-Forwarded-*`
usado só para logging sem decisão de segurança atrás, o browser recusando `Location:
javascript:`, o CRLF que um proxy externo remove antes de chegar ao alvo, e o que no fundo é
pipelining ou keep-alive normal. E lembre que e-mail de saída é superfície irmã com a mesma raiz:
entrada em header SMTP (To, Cc, Bcc, Subject, Reply-To) é injeção própria, com os mesmos CRLF e o
mesmo potencial de contrabandear cabeçalho ou destinatário.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy,
- o artefato durável que prova o impacto (resposta cacheada servida entre usuários, e-mail ou
  link de reset com o Host do atacante, decisão de auth divergente com e sem header forjado,
  requisição de vítima capturada),
- PoC mínimo e os passos exatos de reprodução.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP e
evidência vinculada. Descarte anomalia transitória e toda reflexão de `X-Forwarded-*` que não
cruza uma fronteira de confiança real.
