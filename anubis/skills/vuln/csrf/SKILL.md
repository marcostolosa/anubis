---
name: csrf
description: "Teste de CSRF (falsificacao de requisicao entre sites): validacao de token anti-CSRF, atributos SameSite, CORS permissivo e abuso de endpoints que mudam estado."
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# CSRF

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo mantem sessao por cookie (ou HTTP auth) e expoe acoes que mudam
estado. CSRF existe quando um site terceiro consegue disparar uma dessas acoes no
navegador da vitima aproveitando a credencial ambiente, sem conhecer segredo nenhum.
Procure por isso em troca de senha/email, pagamento, geracao de chave, 2FA, OAuth
connect/disconnect e acoes administrativas.

## Pré-requisitos / escopo
- Engajamento com escopo e autorizacao validos (``anubis.guard.scope``); o alvo
  precisa estar in-scope antes de qualquer teste.
- Sandbox ativo e proxy de evidencia de pe para capturar os pares request/response.
- Perfil de ruido/budget definido; CSRF em producao pode disparar acoes reais, entao
  teste em conta propria/descartavel sempre que possivel.

## Procedimento
A ideia central: toda mudanca de estado precisa exigir um segredo que o atacante nao
tem (token por sessao) e o servidor precisa checar de onde veio a chamada (Origin/
Referer). CORS nao resolve CSRF - no maximo transforma um CSRF em exfiltracao.

Levantamento do modelo de sessao:
- Veja os cookies e seus atributos (HttpOnly, Secure, SameSite Strict/Lax/None).
  Lax deixa o cookie ir em navegacao GET de topo cross-site; None exige Secure.
- Descubra se a autenticacao e por cookie (suscetivel) ou por header Authorization/
  bearer (em geral imune a CSRF, pois o browser nao anexa sozinho).
- Localize o token anti-CSRF (input hidden, meta tag, header custom) e teste as
  fraquezas: remover, reaproveitar entre requests/sessoes, nao estar amarrado a
  sessao/usuario/metodo/path, aceitar vazio/ausente.
- Confira se Origin e Referer sao exigidos nas acoes de estado (teste valor nulo e
  cross-origin).

Caminhos que dispensam preflight (os mais exploraveis):
- POST de formulario `application/x-www-form-urlencoded` e `multipart/form-data` nao
  acionam preflight CORS. Um form com auto-submit ja e o PoC classico.
- Corpo `text/plain`: alguns backends parseiam JSON a partir dele; reconstrua o JSON
  com um unico campo. Frameworks lenientes aceitam chaves JSON como campos de form
  (`data[foo]=bar`) ou toleram chaves duplicadas.
- GET que muda estado: se o servidor liga acao a GET (ou a callbacks GET), basta uma
  navegacao de topo.

Alvos e encadeamentos de maior impacto:
- Credencial/perfil (email/senha/telefone), pagamento, geracao/rotacao de API key e
  PAT, toggle de 2FA, OAuth connect/disconnect, exclusao de conta, acoes de admin,
  upload/exclusao de arquivo e mudancas de ACL.
- Login/logout CSRF: force o logout (limpa o token), depois faca login com credencial
  do atacante no browser da vitima - as acoes seguintes caem na conta do atacante.
- GraphQL: se queries/mutations passam por GET ou persisted queries, carregue a
  mutation na navegacao de topo; batch esconde mutation numa request aparentemente
  segura.
- WebSocket: o browser anexa cookies no handshake; sem checagem de Origin no servidor,
  uma pagina cross-site abre socket autenticado.

Bypasses frequentes:
- SameSite Lax ainda permite GET de topo - explore confirmacoes e acoes por GET; e
  clientes legados as vezes ignoram SameSite.
- Origin nulo (iframe sandbox, `about:blank`, `data:`) aceito por engano; Referer
  removido via meta refresh.
- Override de metodo (`_method`, `X-HTTP-Method-Override`) deixa um POST simples virar
  acao destrutiva.
- Alternar content-type (form/multipart/text-plain) atinge parsers diferentes;
  double-submit cookie sem Secure/HttpOnly ou com token previsivel.

## Evidência a capturar
- O par request/response HTTP verbatim (do proxy) que prova a acao sem o token/sem
  checagem de origem,
- O PoC minimo (pagina cross-origin com auto-submit) e os passos de reproducao,
- O estado antes/depois na mesma conta provando a mudanca; idealmente confirmado em
  dois navegadores/contextos (navegacao de topo vs XHR), pela nuance de SameSite.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade, CVSS, classe
OWASP e a condicao exata do bypass (content-type, override de metodo, Origin nulo),
com a evidencia vinculada. Descarte falso-positivo quando token e Origin/Referer sao
exigidos de forma consistente e nenhum cookie vai em request cross-site.
