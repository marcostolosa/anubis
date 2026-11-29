---
name: information-disclosure
description: Vazamentos que aceleram exploração - erros verbosos, endpoints de debug, artefatos de DVCS/backup, source maps, segredos e oráculos diferenciais
license: Apache-2.0
metadata:
  author: anubis
  category: exploit
---

# Information Disclosure

> Uso autorizado apenas. Nada aqui se aplica fora do escopo/RoE carregado em
> ``anubis.guard``. Alvo fora de escopo = pare.

## Quando usar
Quando o alvo revela mais do que deveria sobre si: código, configuração,
identificadores internos, versões e fronteiras de confiança. Esses vazamentos raramente
são o fim em si - são amplificadores que transformam um palpite em exploit preciso.
Trate cada byte de resposta, artefato e header como inteligência em potencial, mas lembre
que nem toda informação revelada é um achado reportável: só conte o que cruza uma
fronteira de identidade/tenant ou sustenta uma cadeia concreta.

## Pré-requisitos / escopo
- Engajamento autorizado e com escopo válido (``anubis.guard.scope``); alvo in-scope
  antes de qualquer teste.
- Sandbox de pé e proxy de evidência capturando os pares request/response.
- Perfil de ruído/budget definido. Qualquer exploração de um vazamento deve ser mínima e
  reversível; pare assim que a cadeia atingir um risco concreto.

## Procedimento
Comece pelos artefatos, que rendem mais rápido que payloads, e monte um harness de diff
para comparar as mesmas requisições como dono, não-dono e anônimo, normalizando por
status, tamanho de body, ETag e headers. O resto do trabalho é disparar falhas
controladas, enumerar artefatos e, acima de tudo, correlacionar cada vazamento com um
impacto demonstrável.

### Onde os vazamentos moram

**Erros e debug.** Erros de SQL/ORM entregam tabela, coluna, DBMS e fragmentos de query;
stack traces entregam caminhos absolutos, classes, versões de framework e e-mails de
dev; sondas de template (`{{7*7}}`, `${7*7}`) identificam a stack. Páginas de debug
deixadas em produção (Django DEBUG, Laravel Telescope, Flask/Werkzeug, customErrors Off
do ASP.NET) e endpoints de profiler (`/debug/pprof`, `/actuator`, `/_profiler`) são
achados diretos.

**Artefatos de DVCS, backup e config.** `/.git/` (HEAD, config, index, objects), `.svn`,
`.hg` permitem reconstruir código e segredos; arquivos `.bak`/`.old`/`~`/`.swp`/`.tmp`,
dumps de banco e deploys zipados idem. Config clássicos (`web.config`, `appsettings.json`,
`settings.py`, `.env`, `phpinfo.php`) e de contêiner/cloud (`Dockerfile`,
`docker-compose.yml`, manifestos K8s, tokens de service account) vazam credenciais,
connection strings, hosts internos e segredos de JWT.

**Schemas, bundles e metadados.** OpenAPI/Swagger (`/swagger`, `/openapi.json`),
introspecção GraphQL e server reflection de gRPC enumeram operações ocultas. Source maps
(`.map`) revelam código original e comentários; variáveis `NEXT_PUBLIC_`/`VITE_`/
`REACT_APP_` e `__NEXT_DATA__` embutem env, IDs internos e às vezes PII. Headers de
fingerprint (`Server`, `X-Powered-By`, `X-AspNet-Version`) e de tracing (`X-Request-Id`,
`traceparent`, `Server-Timing`) completam o quadro, assim como EXIF e propriedades de
PDF/Office (autores, caminhos, versões de software).

**Storage, observabilidade e sinais cross-origin.** Buckets S3/GCS/Azure com ACL
pública ou chaves adivinháveis, URLs assinadas longevas e reutilizáveis entre tenants, e
endpoints de export que devolvem dados de terceiros. `/metrics`, `/actuator/env`,
`/health` e UIs de tracing (Jaeger, Zipkin, Kibana, Grafana) sem auth expõem hostnames e
argumentos de processo. Política de referrer fraca vaza path/query/token para terceiros,
e CORS permissivo demais (`Access-Control-Allow-Origin`, `Expose-Headers`) revela dados
cross-origin.

### Oráculos diferenciais e espelhamento

Boa parte dos vazamentos não está num artefato, e sim na diferença de comportamento.
Compare dono vs não-dono vs anônimo para o mesmo recurso acompanhando status, tamanho,
ETag, Last-Modified e Cache-Control; HEAD vs GET e requisições condicionais (304 vs 200)
confirmam existência sem conteúdo. Caches agnósticos à identidade (chave sem
`Authorization`/tenant), `Vary` mal configurado (por user-agent mas não por auth) e
respostas 206 obsoletas vazam conteúdo entre usuários. Hardening inconsistente entre
REST, GraphQL, WebSocket e gRPC, e a divergência SSR vs CSR (a página omite campos que a
API JSON inclui), são fontes recorrentes.

### Rubrica de triagem

A severidade segue o impacto demonstrado, não o potencial: Crítico para exposição direta
de segredo que dá controle privilegiado amplo, com uso validado quando seguro; Alto para
dado altamente sensível, dado entre tenants ou credencial com acesso sério demonstrado;
Médio para acesso não autorizado a conjunto limitado de dado genuinamente restrito, ou
cadeia totalmente validada até uma consequência concreta; Baixo para exposição limitada
de sensibilidade modesta; Informativo/não reportar para dado público por intenção, header
genérico, nome interno, versão sem exploit alcançável e source map/diagnóstico que não
expõe segredo nem código restrito. Não marque Confidentiality Low só porque a informação
ajuda no recon: C:L exige acesso real a informação restrita. Se um caminho, hostname,
versão, schema ou valor de debug apenas sugere uma segunda vulnerabilidade, ou valide a
cadeia inteira e pontue o resultado demonstrado, ou deixe C:N e omita o relatório.

### Cadeias e validação

Os encadeamentos típicos: dump de DVCS/config -> segredos -> control plane da cloud;
versão precisa -> CVE conhecida -> prova mínima no componente exposto; divulgação de
caminho -> LFI/traversal buscando config/chaves; schema revelando campos ocultos ->
request com esses campos confirmando ausência de autorização.

Ordem prática: mapeie os canais (web, API, GraphQL, WebSocket, gRPC, mobile, jobs,
export, CDN); estabeleça o harness de diff; dispare falhas controladas (tipos
malformados, valores de borda, params ausentes, content-types alternativos); enumere
artefatos; e correlacione cada vazamento com impacto. Para validar, forneça a evidência
crua e explique exatamente qual dado foi revelado, determine a intenção cruzando com
docs/UX, tente exploração mínima e reversível ou apresente a cadeia concreta passo a
passo, delimite o escopo (usuário, tenant, ambiente) e mapeie cada métrica CVSS não-None
para evidência de exposição, modificação ou interrupção real. Descarte como falso
positivo o doc público intencional, o erro genérico sem detalhe acionável, o campo
redigido que não muda os oráculos, o banner de versão sem superfície vulnerável e o
detalhe visível só para o dono que não cruza fronteira de identidade/tenant.

## Evidência a capturar
- Par request/response HTTP verbatim do proxy ou o artefato cru vazado, com a explicação
  de qual dado foi revelado,
- quando houver cadeia, a prova mínima e reversível que liga o vazamento a uma
  consequência concreta,
- PoC com o conjunto mínimo de requisições, delimitação de escopo e classificação de
  sensibilidade do dado.

## Saída esperada
Findings verificados (``verified``/``reproducible``) com severidade pela rubrica de
triagem, CVSS, classe OWASP e evidência vinculada. Converta vazamento em exploit preciso
ou em risco arquitetural claro; não reporte dado público nem recon sem cadeia validada.
