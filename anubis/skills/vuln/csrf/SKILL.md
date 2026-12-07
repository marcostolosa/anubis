---
name: csrf
description: "Falsificacao de requisicao entre sites (CSRF): token anti-CSRF, atributos SameSite, CORS permissivo, bypass de content-type/metodo, login/logout CSRF e abuso de endpoints que mudam estado."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# CSRF

> Uso autorizado apenas. Nada aqui vale fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo, voce para.

## Quando usar
Quando o alvo mantem sessao por cookie (ou HTTP auth) e expoe acoes que mudam estado. CSRF existe quando um site terceiro consegue disparar uma dessas acoes no navegador da vitima aproveitando a credencial ambiente, sem conhecer segredo nenhum: o browser anexa o cookie sozinho, e e exatamente esse automatismo que eu exploro. Procure isso em troca de senha e email, pagamento e transferencia, geracao e rotacao de chave de API, toggle de 2FA, OAuth connect/disconnect, exclusao de conta e qualquer acao administrativa.

Se a autenticacao e por header `Authorization`/bearer que o JS seta manualmente, CSRF classico normalmente nao se aplica, porque o browser nao anexa esse header sozinho em request cross-site. Confirme o modelo de sessao antes de investir tempo.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``). O alvo
  tem que estar in-scope antes de qualquer teste.
- Sandbox ativo e proxy de evidencia de pe para capturar os pares request/response.
- Perfil de ruido/budget definido. CSRF em producao dispara acoes reais, entao teste
  em conta propria ou descartavel sempre que possivel, e nunca aponte PoC para conta
  de terceiro sem autorizacao explicita.

## Procedimento
A ideia central: toda mudanca de estado precisa exigir um segredo que o atacante nao tem (token por sessao, nao adivinhavel, amarrado ao usuario) e o servidor precisa checar de onde veio a chamada (`Origin`/`Referer`). CORS nao resolve CSRF; no maximo transforma um CSRF em exfiltracao, e muita gente confunde os dois. SameSite ajuda mas nao e bala de prata: `Lax` deixa passar GET de topo cross-site, e `None` sem mais nada deixa tudo passar.

### Levantamento do modelo de sessao

- Veja os cookies e os atributos de cada um: `HttpOnly`, `Secure`, `SameSite` (`Strict`/`Lax`/`None`). `Lax` deixa o cookie ir em navegacao GET de topo cross-site; `None` exige `Secure`. Cookie de sessao sem SameSite explicito cai no default `Lax` da maioria dos browsers modernos, o que ja mata boa parte dos CSRF via POST cross-site, mas nao os via GET de topo.
- Descubra se a autenticacao e por cookie (suscetivel) ou por header `Authorization`/bearer (em geral imune, pois o browser nao anexa sozinho).
- Localize o token anti-CSRF (input hidden, meta tag, header custom como `X-CSRF-Token`) e teste as fraquezas, uma por uma: remover o token, reaproveitar entre requests e entre sessoes, usar token de outro usuario, nao estar amarrado a sessao/usuario/metodo/path, aceitar valor vazio ou ausente, aceitar token de qualquer forma (so presente, sem validacao real), e token global por app em vez de por sessao.
- Confira se `Origin` e `Referer` sao exigidos nas acoes de estado; teste com valor nulo e com cross-origin para ver se a checagem e real ou decorativa.

### Caminhos que dispensam preflight (os mais exploraveis)

- POST de formulario com `application/x-www-form-urlencoded` e `multipart/form-data` nao acionam preflight CORS. Um `<form>` com auto-submit (`document.forms[0].submit()` no onload) ja e o PoC classico e funciona cross-origin sem pedir permissao.
- Corpo `text/plain`: alguns backends parseiam JSON a partir dele. Reconstrua o JSON com um unico campo e termine com `=` para o parser aceitar (`{"email":"x@evil.tld"}=` no corpo, content-type text/plain). Frameworks lenientes aceitam chaves JSON como campos de form (`data[foo]=bar`) ou toleram chaves duplicadas.
- GET que muda estado: se o servidor liga acao a GET (ou a callbacks GET), basta uma navegacao de topo (um `<img src>`, um redirect, um link). Esse sobrevive ate ao SameSite `Lax`.

### Alvos e encadeamentos de maior impacto

- Credencial e perfil (email, senha, telefone), pagamento, geracao/rotacao de API key e PAT, toggle de 2FA, OAuth connect/disconnect, exclusao de conta, acoes de admin, upload e exclusao de arquivo, mudancas de ACL.
- Login CSRF: force o login com credencial do atacante no browser da vitima. A vitima passa a operar logada na conta do atacante, e tudo que ela gravar (cartao, historico, documento) cai numa conta que o atacante controla.
- Logout CSRF: force o logout, que costuma limpar o token anti-CSRF; combinado com o login CSRF acima, vira cadeia completa.
- GraphQL: se queries/mutations passam por GET ou por persisted queries, carregue a mutation na navegacao de topo; batch de operacoes esconde uma mutation dentro de uma request de aparencia inofensiva.
- WebSocket (CSWSH): o browser anexa cookies no handshake; sem checagem de `Origin` no servidor, uma pagina cross-site abre socket autenticado e le/escreve dados.

### Bypasses frequentes

- SameSite `Lax` ainda permite GET de topo: ataque confirmacoes e acoes expostas por GET. Alem disso, ha a janela de 2 minutos do Chrome (`Lax-allowing-unsafe`) em que POST top-level recem-setado ainda passa, e clientes/webviews legados que ignoram SameSite.
- `Origin` nulo (iframe com `sandbox="allow-forms allow-scripts"`, `about:blank`, `data:` URL) aceito por engano quando o servidor trata ausencia de Origin como permitido; `Referer` removido via `<meta name="referrer" content="no-referrer">` ou via downgrade HTTPS para HTTP, derrotando checagem de Referer que falha aberta quando o header esta vazio.
- Override de metodo (`_method=POST`, header `X-HTTP-Method-Override`, `X-Method-Override`) deixa um POST simples (sem preflight) virar PUT/DELETE/PATCH destrutivo.
- Alternar content-type (form vs multipart vs text-plain) atinge parsers diferentes e as vezes um deles nao valida o token; double-submit cookie sem `Secure`/`HttpOnly` ou com token previsivel (da para plantar o cookie via subdominio ou injecao e casar com o valor do corpo).
- Token validado so quando presente: mandar sem o parametro passa; token nao amarrado a sessao: pegar um token valido de uma conta descartavel e usar na request contra a vitima.

## Evidência a capturar
- O par request/response HTTP verbatim (do proxy) que prova a acao executando sem o
  token ou sem checagem de origem.
- O PoC minimo autossuficiente (pagina cross-origin com form de auto-submit, ou o GET
  em `<img>`) e os passos de reproducao.
- O estado antes/depois na mesma conta provando a mudanca, idealmente confirmado em
  dois contextos (navegacao de topo vs XHR) pela nuance de SameSite, e a condicao
  exata do bypass registrada.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe OWASP
e a condicao exata do bypass (content-type usado, override de metodo, `Origin` nulo,
token ausente/reusado), com a evidencia vinculada. Descarte como falso positivo quando
token anti-CSRF e `Origin`/`Referer` sao exigidos de forma consistente em toda acao de
estado e nenhum cookie de sessao viaja em request cross-site.
