---
name: information-disclosure
description: Vazamento de informacao que acelera exploracao - erro verboso, endpoint de debug, artefato de DVCS/backup, source map, segredo exposto e oraculo diferencial de comportamento
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Information Disclosure

> Uso autorizado apenas. Nada aqui vale fora do escopo e das regras de engajamento
> carregados em ``anubis.guard``. Alvo fora de escopo, voce para na hora.

## Quando usar
Use quando o alvo conta sobre si mesmo mais do que devia: codigo-fonte, configuracao,
identificador interno, versao exata de componente e onde ficam as fronteiras de confianca.
Esse tipo de vazamento quase nunca e o premio final. Ele e multiplicador: pega um chute e
transforma em exploit cirurgico. Encare cada byte de resposta, cada artefato e cada header
como inteligencia bruta. Mas nao confunda recon com achado: so vira finding reportavel o
que cruza uma fronteira de identidade ou tenant, ou o que sustenta uma cadeia de exploracao
concreta. Banner de versao sozinho nao e vulnerabilidade, e pista.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo valido (``anubis.guard.scope``). Confirme que o alvo
  esta in-scope antes de tocar em qualquer coisa.
- Sandbox de pe e proxy de evidencia capturando os pares request/response verbatim.
- Perfil de ruido e budget definidos. Qualquer exploracao de um vazamento deve ser minima e
  reversivel. Pare no instante em que a cadeia encosta num risco concreto, nao va alem para
  "provar mais".

## Procedimento
Ataca primeiro pelos artefatos, porque eles rendem mais rapido que payload, e monte um
harness de diff que repete a mesma requisicao como dono, como nao-dono e como anonimo,
normalizando status, tamanho de body, ETag e headers. O resto do servico e provocar falha
controlada, enumerar artefato e, acima de tudo, amarrar cada vazamento a um impacto que voce
consiga demonstrar na frente do cliente.

### Onde o vazamento se esconde

**Erro e debug.** Erro de SQL ou de ORM entrega nome de tabela, de coluna, DBMS e pedaco da
query. Stack trace entrega caminho absoluto, nome de classe, versao de framework e ate email
de dev. Sonda de template (`{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`) marca qual engine e a
stack por tras. Pagina de debug esquecida em producao e achado direto: Django com `DEBUG=True`,
Laravel Telescope e Ignition, Flask/Werkzeug com console interativo e ate PIN fraco, ASP.NET
com `customErrors Off`, Rails com stack completo em `/rails/info`. Endpoint de profiler e de
introspeccao de runtime seguem a mesma logica: `/debug/pprof` do Go, `/actuator/*` do Spring
Boot (principalmente `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`),
`/_profiler` do Symfony, `/.env` carregado pelo app, `phpinfo()`. Em stack traces de Java,
procure o nome de biblioteca e versao para cruzar com CVE depois.

**Artefato de DVCS, backup e config.** `/.git/` exposto (baixe `HEAD`, `config`, `index`,
`packed-refs` e os `objects/`, depois reconstrua a arvore com ferramenta tipo git-dumper ou
`git cat-file -p`), alem de `.svn/entries` e `.hg/` que dao o mesmo caminho para reconstruir
codigo e segredo. Arquivo `.bak`/`.old`/`~`/`.swp`/`.swo`/`.orig`/`.tmp`, dump de banco
(`.sql`, `.dump`), deploy zipado (`.zip`, `.tar.gz`, `release.tgz`) e editor que deixa swap
(`.index.php.swp` do vim) rendem o mesmo. Config classico: `web.config`, `appsettings.json`,
`settings.py`, `wp-config.php`, `.env`, `.env.local`, `config.php`, `.htpasswd`,
`id_rsa`/`id_ed25519`, `.aws/credentials`, `.npmrc`, `.dockercfg`. Config de container e cloud:
`Dockerfile`, `docker-compose.yml`, manifesto de Kubernetes, `kubeconfig`, token de service
account montado em `/var/run/secrets/kubernetes.io/`. Tudo isso vaza credencial, connection
string, host interno e segredo de assinatura de JWT, que e exatamente o que abre a proxima porta.

**Schema, bundle e metadado.** OpenAPI/Swagger (`/swagger`, `/swagger.json`, `/openapi.json`,
`/api-docs`, `/v2/api-docs`), introspeccao de GraphQL (query `__schema`, desligue pela flag se
nao vier por padrao) e server reflection de gRPC enumeram operacao escondida que a UI nao
mostra. Source map (`.js.map`) reconstroi o codigo original, comentario e ate nome de rota
interna, e muito frontend ainda publica `.map` em producao. Variavel exposta no bundle com
prefixo `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `VUE_APP_` e o blob `__NEXT_DATA__`/
`window.__INITIAL_STATE__` carregam env, ID interno e as vezes PII inteira. Header de
fingerprint (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`) e de tracing
(`X-Request-Id`, `traceparent`, `Server-Timing`) fecham o retrato da stack. Nao esqueca de
metadado de arquivo: EXIF de imagem (GPS, modelo de camera, usuario), propriedade de PDF e de
Office (autor, caminho local, versao de software, `/Creator`, `/Producer`), que caem de graca
com `exiftool`.

**Storage, observabilidade e sinal cross-origin.** Bucket S3/GCS/Azure Blob com ACL publica ou
nome adivinavel (`empresa-backup`, `empresa-prod`, `assets-internal`), listagem habilitada
(`?list-type=2`), URL assinada longeva e reutilizavel entre tenants, e endpoint de export que
devolve dado de terceiro quando voce troca o ID. Endpoint de observabilidade sem auth:
`/metrics` do Prometheus, `/actuator/env`, `/health` detalhado, `/status`, mais UI de tracing
e de log exposta (Jaeger, Zipkin, Kibana, Grafana, Spring Boot Admin) devolvendo hostname,
argumento de processo e variavel de ambiente. Politica de referrer fraca (`Referrer-Policy`
ausente ou `unsafe-url`) vaza path, query e token para o terceiro quando a vitima clica num
link externo. E CORS permissivo demais (`Access-Control-Allow-Origin` refletindo a Origin
junto de `Access-Control-Allow-Credentials: true`, ou `Access-Control-Expose-Headers`
generoso) deixa um site atacante ler resposta autenticada cross-origin.

### Oraculo diferencial e espelhamento

Boa parte do vazamento nao esta num artefato, e sim na diferenca de comportamento entre quem
pode e quem nao pode ver. Compare dono vs nao-dono vs anonimo para o mesmo recurso, olhando
status, tamanho de body, ETag, Last-Modified e Cache-Control. HEAD vs GET e requisicao
condicional (`If-None-Match`, `If-Modified-Since` devolvendo 304 vs 200) confirmam que o
recurso existe mesmo quando o conteudo e negado, isso e enumeracao de existencia. Timing
tambem e oraculo: resposta mais lenta em usuario valido delata enumeracao de conta. Cache
agnostico a identidade (chave sem `Authorization` nem tenant), `Vary` mal configurado (varia
por User-Agent mas nao por auth) e resposta 206 obsoleta vazam conteudo de um usuario para
outro, inclusive via web cache poisoning. Hardening inconsistente entre REST, GraphQL,
WebSocket e gRPC, e a divergencia SSR vs CSR (a pagina renderizada esconde campo que a mesma
API JSON devolve inteiro), sao fontes que aparecem direto.

### Rubrica de triagem

A severidade segue o impacto demonstrado, nunca o potencial:

- **Critico**: exposicao direta de segredo que da controle privilegiado amplo (chave de cloud
  com permissao de admin, segredo de assinatura de JWT, credencial de banco de producao), com
  uso validado quando for seguro validar.
- **Alto**: dado altamente sensivel, dado de outro tenant, ou credencial com acesso serio ja
  demonstrado.
- **Medio**: acesso nao autorizado a um conjunto limitado de dado genuinamente restrito, ou
  cadeia validada inteira ate uma consequencia concreta.
- **Baixo**: exposicao limitada de sensibilidade modesta.
- **Informativo / nao reportar**: dado publico por intencao, header generico, nome interno sem
  uso, versao sem exploit alcancavel, source map ou diagnostico que nao expoe segredo nem
  codigo restrito.

Nao marque Confidentiality Low no CVSS so porque a informacao ajuda no recon. C:L exige acesso
real a informacao restrita. Se um caminho, hostname, versao, schema ou valor de debug apenas
sugere uma segunda vulnerabilidade, voce tem duas saidas: ou valida a cadeia inteira e pontua
o resultado demonstrado, ou deixa C:N e nao reporta. Pista nao vira laudo.

### Cadeia e validacao

Os encadeamentos que mais pagam:

- Dump de `/.git/` ou de config -> segredo -> control plane da cloud (`aws sts
  get-caller-identity` com a chave vazada, dentro do escopo).
- Versao exata de componente -> CVE conhecida -> prova minima no componente exposto.
- Divulgacao de caminho absoluto -> LFI/path traversal mirando `settings.py`, `.env` ou chave
  privada.
- Schema de GraphQL ou OpenAPI revelando campo e mutation ocultos -> requisicao com esse campo
  confirmando ausencia de autorizacao (mass assignment, operacao administrativa exposta).
- Source map -> rota interna e nome de parametro -> fuzzing direcionado de endpoint nao documentado.

Ordem pratica de trabalho: mapeie todos os canais (web, API, GraphQL, WebSocket, gRPC, app
mobile, job, export, CDN); monte o harness de diff; dispare falha controlada (tipo malformado,
valor de borda, parametro ausente, content-type alternativo, metodo inesperado); enumere
artefato; e correlacione cada vazamento a impacto. Para validar, entregue a evidencia crua,
explique exatamente qual dado foi revelado, determine a intencao cruzando com doc e UX, tente a
exploracao minima e reversivel ou apresente a cadeia concreta passo a passo, delimite o escopo
(usuario, tenant, ambiente) e mapeie cada metrica CVSS nao-None para evidencia de exposicao,
modificacao ou interrupcao real. Jogue fora como falso positivo: doc publico intencional, erro
generico sem detalhe acionavel, campo redigido que nao muda nenhum oraculo, banner de versao sem
superficie vulneravel alcancavel e detalhe visivel so para o proprio dono que nao cruza
fronteira de identidade nem de tenant.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy, ou o artefato cru vazado, junto da explicacao de
  qual dado foi revelado e por que ele e restrito.
- Quando houver cadeia, a prova minima e reversivel que liga o vazamento a uma consequencia
  concreta (exemplo: a chave vazada autenticando contra o servico, sem modificar nada).
- PoC com o conjunto minimo de requisicoes, delimitacao de escopo e classificacao de
  sensibilidade do dado.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade pela rubrica de triagem,
CVSS, classe OWASP e evidencia vinculada. Converta vazamento em exploit preciso ou em risco
arquitetural claro e nomeado. Nao reporte dado publico nem recon solto sem cadeia validada.
